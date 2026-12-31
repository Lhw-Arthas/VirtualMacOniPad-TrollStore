// Bundled supervisor. stdin is the read end of a pipe owned by the UIKit
// process. EOF requests cancellation, including when the app is terminated.
#include "../host/VZRuntimeEnvironment.h"
#include "../host/VZMemoryPolicy.h"
#include "restore_supervisor.h"
#include <dirent.h>
#include <fcntl.h>
#include <stdbool.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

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
    if (geteuid() != 0 || getegid() != 0)
        return 1;
    const char *root = getenv("VZ_STORAGE_ROOT");
    const char *documents = getenv("VZ_DOCUMENTS_ROOT");
    char expected[PATH_MAX], actual[PATH_MAX], base[PATH_MAX];
    if (!root || !documents || documents[0] != '/' ||
        VZChildPath(expected, sizeof(expected), "VZ_DOCUMENTS_ROOT", "VirtualMac") ||
        !realpath(expected, base) || !realpath(root, actual) || strcmp(base, actual))
        return 2;
    int parent = openDirectory(AT_FDCWD, documents);
    if (parent < 0)
        return 2;
    int storage = openDirectory(parent, "VirtualMac");
    close(parent);
    if (storage < 0 || strcmp(expected, root))
        return 2;
    int images = openDirectory(storage, "Restore Images");
    int attempts = openDirectory(storage, "Installations");
    if (argc == 3 && !strcmp(argv[1], "--delete-artifact")) {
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
        return 2;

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
        return 2;
    char attempt[NAME_MAX+1];
    memcpy(attempt, stage, separator - stage);
    attempt[separator - stage] = 0;
    size_t prefix = (size_t)(separator - argv[2]);
    if (!leaf(attempt) || !suffix(attempt, ".installation") ||
        strncmp(argv[2], argv[4], prefix) || strcmp(argv[4]+prefix, "/Installer.install.log"))
        return 2;

    struct stat info;
    int directory = openDirectory(attempts, attempt);
    if (directory < 0 || fstatat(images, image, &info, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(info.st_mode) ||
        fstatat(directory, separator+1, &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT ||
        fstatat(storage, destination, &info, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
        return 2;
    int log = openat(directory, "Installer.install.log",
                     O_WRONLY | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (log < 0 || fstat(log, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
        dup2(log, STDOUT_FILENO) < 0 || dup2(log, STDERR_FILENO) < 0)
        return 2;
    close(log);
    setlinebuf(stdout);
    setlinebuf(stderr);

    // This process must never use the normal boot guest policy or endpoints.
    unsetenv("VZ_GUEST_RUNTIME_POLICY");
    unsetenv("VMM_NATIVE_TOUCH_ENABLED");
    unsetenv("VMM_NATIVE_TOUCH_UUID");
    unsetenv("VZ_VMM_ENDPOINT_FILE");
    unsetenv("VZ_INSTALLATION_ENDPOINT_FILE");
    char stderrPath[PATH_MAX], tool[PATH_MAX];
    if (VZChildPath(stderrPath, sizeof(stderrPath), "VZ_LOG_ROOT", "restore-vmm.stderr.log") ||
        VZChildPath(tool, sizeof(tool), "VZ_RUNTIME_ROOT", VZ_INSTALL_TOOL_RELATIVE) ||
        setenv("VZ_INSTALL_CPU_COUNT", argv[5], 1) ||
        setenv("VZ_INSTALL_STORAGE_SIZE", argv[7], 1) ||
        setenv("VZ_VMM_STDERR_LOG", stderrPath, 1) ||
        setenv("VZ_DEBUG_LOGGING", "1", 1) ||
        setenv("VMMHOOK_TRACE_USB", "0", 1) ||
        setenv("INSTALL_USB_TRACE_TRANSFERS", "0", 1) ||
        setenv("VMMHOOK_FAKE_USB", "1", 1) ||
        setenv("VMMHOOK_TRACE_IOKIT", "1", 1) ||
        setenv("VMMHOOK_TRACE_XPC_LIMIT", "200", 1))
        return 2;
    struct stat toolInfo;
    if (lstat(tool, &toolInfo) || !S_ISREG(toolInfo.st_mode))
        return 2;
    char *args[] = {tool, argv[1], argv[2], argv[3], NULL};
    int error = supervise_restore(tool, args);
    if (error)
        fprintf(stderr, "INSTALL_FAILED\tinstaller: %s\n", strerror(error));
    return error ? 1 : 0;
}
