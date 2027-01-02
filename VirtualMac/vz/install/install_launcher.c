// Bundled supervisor. stdin is the read end of a pipe owned by the UIKit
// process. EOF requests cancellation, including when the app is terminated.
#include "../host/VZRuntimeEnvironment.h"
#include "../host/VZMemoryPolicy.h"
#include "restore_supervisor.h"
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// Only the install invocation inherits the app's diagnostic stream.
static int traceFD = -1;

// The receipt stream is independent of stderr and the stdin cancel pipe.
// Stop at the first lost byte so a later event cannot fabricate a valid prefix.
static int receiptFD = -1;

static void close_receipt(void)
{
    int saved = errno;
    if (receiptFD >= 0)
        close(receiptFD);
    receiptFD = -1;
    errno = saved;
}

static void receipt_byte(char event)
{
    int saved = errno;
    if (receiptFD >= 0) {
        ssize_t n = send(receiptFD, &event, 1, MSG_DONTWAIT);
        if (n != 1) {
            int error = n < 0 ? errno : EIO;
            close_receipt();
            launcher_event("receipt.fail stage=send byte=%c err=%d", event, error);
        } else if (event == 'E') {
            // The local send succeeded. Only the host can confirm delivery.
            launcher_event("receipt.sent byte=E");
        }
    }
    errno = saved;
}

static void begin_receipt(void)
{
    int saved = errno;
    const char *value = getenv(VZ_RECEIPT_ENV);
    if (!value) {
        // Also expected when the host has disabled the optional channel.
        launcher_event("receipt.unavailable stage=env");
    } else {
        char *end;
        errno = 0;
        long fd = strtol(value, &end, 10);
        int valid = !errno && *value >= '1' && *value <= '9' && !*end &&
                    fd > STDERR_FILENO && fd <= INT_MAX;
        unsetenv(VZ_RECEIPT_ENV);
        int noPipe = 0;
        socklen_t size = sizeof(noPipe);
        if (!valid) {
            launcher_event("receipt.fail stage=parse err=%d", EINVAL);
        } else {
            receiptFD = (int)fd;
            if (fcntl(receiptFD, F_SETFD, FD_CLOEXEC) < 0) {
                launcher_event("receipt.fail stage=fcntl err=%d", errno);
                close_receipt();
            } else if (getsockopt(receiptFD, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, &size)) {
                launcher_event("receipt.fail stage=getsockopt err=%d", errno);
                close_receipt();
            } else if (!noPipe) {
                launcher_event("receipt.fail stage=nosigpipe err=%d", EINVAL);
                close_receipt();
            } else {
                receipt_byte('E');
            }
        }
    }
    errno = saved;
}

int launcher_event(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int written = VZWriteLauncherEvent(traceFD, NULL, format, args);
    va_end(args);
    return written;
}

// Mark main before touching the receipt environment or descriptor. Emit this
// result on the socket only after E so the v1 prefix grammar stays intact.
static char begin_trace(void)
{
    int saved = errno;
    char result = 'D';
    struct stat info;
    int flags = fcntl(STDERR_FILENO, F_GETFL);
    if (flags >= 0 && (flags & O_APPEND) && !fstat(STDERR_FILENO, &info) &&
        S_ISREG(info.st_mode) && info.st_nlink == 1) {
        traceFD = STDERR_FILENO;
        result = launcher_event("entry") ? 'W' : 'F';
    }
    errno = saved;
    return result;
}

// Keep the inherited app log separate from Installer.install.log. There are
// no concurrent spawns in this process. Never pass the copy to either child.
static void preserve_trace(void)
{
    if (traceFD < 0)
        return;
    int saved = errno;
    int copy = fcntl(traceFD, F_DUPFD, 3);
    if (copy >= 0 && fcntl(copy, F_SETFD, FD_CLOEXEC) < 0) {
        close(copy);
        copy = -1;
    }
    if (copy < 0)
        launcher_event("trace.degraded");
    traceFD = copy;
    errno = saved;
}

static int check_failure(const char *stage, int error)
{
    receipt_byte('P');
    if (error)
        launcher_event("check.fail stage=%s rc=2 err=%d", stage, error);
    else
        launcher_event("check.fail stage=%s rc=2", stage);
    return 2;
}

static bool suffix(const char *value, const char *ending)
{
    size_t length = strlen(value), n = strlen(ending);
    return length > n && strcasecmp(value + length - n, ending) == 0;
}

static bool leaf(const char *name)
{
    return name && *name && strcmp(name, ".") && strcmp(name, "..") &&
        !strpbrk(name, "/\r\n");
}

static const char *under(const char *path, const char *directory)
{
    size_t n = strlen(directory);
    if (strncmp(path, directory, n) || path[n] != '/' || !path[n+1])
        return NULL;
    return path + n + 1;
}

static int openDirectory(int parent, const char *name)
{
    return openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

// Never invoke rm or follow a symlink while walking an incomplete restore.
static int removeEntry(int parent, const char *name)
{
    struct stat info;
    if (!leaf(name))
        return EINVAL;
    if (fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : errno;
    if (!S_ISDIR(info.st_mode))
        return unlinkat(parent, name, 0) ? errno : 0;
    int fd = openDirectory(parent, name);
    if (fd < 0)
        return errno;
    DIR *directory = fdopendir(fd);
    if (!directory) {
        int error = errno;
        close(fd);
        return error;
    }
    int error = 0;
    while (!error) {
        errno = 0;
        struct dirent *entry = readdir(directory);
        if (!entry) {
            error = errno;
            break;
        }
        if (leaf(entry->d_name))
            error = removeEntry(fd, entry->d_name);
    }
    closedir(directory);
    if (!error && unlinkat(parent, name, AT_REMOVEDIR))
        error = errno;
    return error;
}

static bool decimal(const char *text)
{
    return *text && strspn(text, "0123456789") == strlen(text);
}

int main(int argc, char **argv)
{
    bool deleting = argc == 3 && !strcmp(argv[1], "--delete-artifact");
    if (!deleting) {
        char entry = begin_trace();
        begin_receipt();
        receipt_byte(entry);
    }
    if (geteuid() != 0 || getegid() != 0) {
        receipt_byte('J');
        launcher_event("identity.fail rc=1");
        return 1;
    }
    receipt_byte('I');
    launcher_event("identity.ok");
    const char *root = getenv("VZ_STORAGE_ROOT");
    const char *documents = getenv("VZ_DOCUMENTS_ROOT");
    char expected[PATH_MAX], actual[PATH_MAX], base[PATH_MAX];
    if (!root || !documents || documents[0] != '/')
        return check_failure("root", 0);
    int pathError = VZChildPath(expected, sizeof(expected), "VZ_DOCUMENTS_ROOT", "VirtualMac");
    if (pathError)
        return check_failure("root", pathError);
    if (!realpath(expected, base) || !realpath(root, actual))
        return check_failure("root", errno);
    if (strcmp(base, actual))
        return check_failure("root", 0);
    int parent = openDirectory(AT_FDCWD, documents);
    if (parent < 0)
        return check_failure("documents", errno);
    int storage = openDirectory(parent, "VirtualMac");
    int storageError = storage < 0 ? errno : 0;
    close(parent);
    if (storage < 0 || strcmp(expected, root))
        return check_failure("storage", storageError);
    int images = openDirectory(storage, "Restore Images");
    int attempts = openDirectory(storage, "Installations");
    if (deleting) {
        const char *item = under(argv[2], root);
        if (!item)
            return 2;
        const char *image = under(item, "Restore Images");
        const char *attempt = under(item, "Installations");
        if (images >= 0 && leaf(image))
            return removeEntry(images, image) ? 1 : 0;
        if (attempts >= 0 && leaf(attempt))
            return removeEntry(attempts, attempt) ? 1 : 0;
        return 2;
    }
    if (argc != 8 || images < 0 || attempts < 0)
        return check_failure("args", 0);

    const char *imagePath = under(argv[1], root);
    const char *image = imagePath ? under(imagePath, "Restore Images") : NULL;
    const char *destination = under(argv[3], root);
    const char *stagePath = under(argv[2], root);
    const char *stage = stagePath ? under(stagePath, "Installations") : NULL;
    const char *separator = stage ? strchr(stage, '/') : NULL;
    if (!leaf(image) || !(suffix(image, ".ipsw") || suffix(image, ".zip")) ||
        !leaf(destination) || !suffix(destination, ".bundle") ||
        !separator || strcmp(separator, "/Staging.bundle.installing") ||
        separator - stage > NAME_MAX ||
        !decimal(argv[5]) || !decimal(argv[6]) || !decimal(argv[7]) ||
        strtoull(argv[6], NULL, 10) != VZ_RESTORE_MEMORY_BYTES)
        return check_failure("paths", 0);
    char attempt[NAME_MAX+1];
    memcpy(attempt, stage, separator - stage);
    attempt[separator - stage] = 0;
    size_t prefix = (size_t)(separator - argv[2]);
    if (!leaf(attempt) || !suffix(attempt, ".installation") ||
        strncmp(argv[2], argv[4], prefix) || strcmp(argv[4]+prefix, "/Installer.install.log"))
        return check_failure("attempt", 0);

    struct stat info;
    int directory = openDirectory(attempts, attempt);
    if (directory < 0 || fstatat(images, image, &info, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(info.st_mode) ||
        fstatat(directory, separator+1, &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT ||
        fstatat(storage, destination, &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return check_failure("files", 0);
    int log = openat(directory, "Installer.install.log",
                     O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (log < 0 || fstat(log, &info))
        return check_failure("redirect", errno);
    if (!S_ISREG(info.st_mode) || info.st_nlink != 1)
        return check_failure("redirect", 0);
    preserve_trace();
    if (dup2(log, STDOUT_FILENO) < 0 || dup2(log, STDERR_FILENO) < 0)
        return check_failure("redirect", errno);
    close(log);
    setlinebuf(stdout);
    setlinebuf(stderr);
    receipt_byte('L');
    launcher_event("log.ready");

    // This process must never use the normal boot guest policy or endpoints.
    unsetenv("VZ_GUEST_RUNTIME_POLICY");
    unsetenv("VMM_NATIVE_TOUCH_ENABLED");
    unsetenv("VMM_NATIVE_TOUCH_UUID");
    unsetenv("VZ_VMM_ENDPOINT_FILE");
    unsetenv("VZ_INSTALLATION_ENDPOINT_FILE");
    char stderrPath[PATH_MAX], tool[PATH_MAX];
    pathError = VZChildPath(stderrPath, sizeof(stderrPath), "VZ_LOG_ROOT", "restore-vmm.stderr.log");
    if (!pathError)
        pathError = VZChildPath(tool, sizeof(tool), "VZ_RUNTIME_ROOT", VZ_INSTALL_TOOL_RELATIVE);
    if (pathError)
        return check_failure("env", pathError);
    if (setenv("VZ_INSTALL_CPU_COUNT", argv[5], 1) ||
        setenv("VZ_INSTALL_STORAGE_SIZE", argv[7], 1) ||
        setenv("VZ_VMM_STDERR_LOG", stderrPath, 1) ||
        setenv("VZ_DEBUG_LOGGING", "1", 1) ||
        setenv("VMMHOOK_TRACE_USB", "0", 1) ||
        setenv("INSTALL_USB_TRACE_TRANSFERS", "0", 1) ||
        setenv("VMMHOOK_FAKE_USB", "1", 1) ||
        setenv("VMMHOOK_TRACE_IOKIT", "1", 1) ||
        setenv("VMMHOOK_TRACE_XPC_LIMIT", "200", 1))
        return check_failure("env", errno);
    struct stat toolInfo;
    if (lstat(tool, &toolInfo))
        return check_failure("tool", errno);
    if (!S_ISREG(toolInfo.st_mode))
        return check_failure("tool", 0);
    char *args[] = {tool, argv[1], argv[2], argv[3], NULL};
    launcher_event("supervise.begin");
    receipt_byte('S');
    close_receipt();
    MuxStartupExit startupExit;
    int error = supervise_restore(tool, args, &startupExit);
    launcher_event("supervise.end rc=%d err=%d", error ? 1 : 0, error);
    if (traceFD >= 3)
        close(traceFD);
    // The app stores the tail beginning with the final INSTALL_FAILED line.
    // Keep the original pipe error together with the independently observed exit.
    if (error == EPIPE && startupExit.child > 0) {
        if (WIFSIGNALED(startupExit.status)) {
            int sig = WTERMSIG(startupExit.status);
            fprintf(stderr, "INSTALL_FAILED\tinstaller: USBMux startup failed (pid=%d signal=%d%s before cleanup): %s\n",
                    startupExit.child, sig, sig == SIGKILL ? " (SIGKILL)" : "", strerror(error));
        } else {
            fprintf(stderr, "INSTALL_FAILED\tinstaller: USBMux startup failed (pid=%d exit=%d before cleanup): %s\n",
                    startupExit.child, WEXITSTATUS(startupExit.status), strerror(error));
        }
    } else if (error) {
        fprintf(stderr, "INSTALL_FAILED\tinstaller: %s\n", strerror(error));
    }
    return error ? 1 : 0;
}
