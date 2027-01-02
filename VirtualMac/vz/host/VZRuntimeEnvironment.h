#ifndef VZ_RUNTIME_ENVIRONMENT_H
#define VZ_RUNTIME_ENVIRONMENT_H

#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define VZ_VMM_RELATIVE "payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine"
#define VZ_INSTALLATION_RELATIVE "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation"
#define VZ_BOOTER_RELATIVE "payload/Frameworks/Virtualization.framework/Resources/AVPBooter.vmapple2.bin"
#define VZ_LAUNCHER_RELATIVE "Install/install-launcher"
#define VZ_INSTALL_TOOL_RELATIVE "Install/install-macos"
#define VZ_MUX_TOOL_RELATIVE "Install/install-usbmuxd"
#define VZ_MUX_SOCKET "mux.sock"
#define VZ_RECEIPT_ENV "VZ_LAUNCH_RECEIPT_FD"

// Helpers and compatibility dylibs do not all link Foundation. Never fall
// back to a system-wide directory when the app has not provided a root.
static inline int VZChildPath(char *out, size_t capacity, const char *key,
                              const char *leaf)
{
    const char *root = getenv(key);
    if (!root || root[0] != '/' || !leaf)
        return EINVAL;
    int used = snprintf(out, capacity, "%s/%s", root, leaf);
    if (used < 0 || (size_t)used >= capacity)
        return ENAMETOOLONG;
    return 0;
}

static inline const char *VZChildLogPath(char out[PATH_MAX], const char *name)
{
    int error = VZChildPath(out, PATH_MAX, "VZ_LOG_ROOT", name);
    if (error) {
        errno = error;
        return "";
    }
    return out;
}

// Keep privileged writers confined to ordinary log files. Reject a replaced
// Logs directory, symlinks and multiply-linked files before writing.
static inline FILE *VZOpenLog(const char *leaf, int truncateFile)
{
    const char *directory = getenv("VZ_LOG_ROOT");
    if (!directory || directory[0] != '/' || !leaf || !*leaf ||
        strchr(leaf, '/') || !strcmp(leaf, ".") || !strcmp(leaf, ".."))
        return NULL;
    int dir = open(directory, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        return NULL;
    int fd = openat(dir, leaf, O_WRONLY | O_NONBLOCK | O_CREAT | O_NOFOLLOW |
                   O_CLOEXEC | O_APPEND, 0644);
    close(dir);
    if (fd < 0)
        return NULL;
    struct stat info;
    FILE *stream = NULL;
    if (!fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
        (!truncateFile || !ftruncate(fd, 0)))
        stream = fdopen(fd, "a");
    if (!stream)
        close(fd);
    return stream;
}

// One bounded append per event. Only the host supplies the attempt UUID.
// The launcher can report its PID before validating identity or storage paths.
static inline int VZWriteLauncherEvent(int fd, const char *attemptID,
                                        const char *format, va_list args)
{
    if (fd < 0)
        return 0;
    int saved = errno;
    int written = 0;
    char line[256];
    int prefix = attemptID
        ? snprintf(line, sizeof(line), "LCH1 a=%s ev=", attemptID)
        : snprintf(line, sizeof(line), "LCH1 p=%d ev=", (int)getpid());
    if (prefix > 0 && (size_t)prefix < sizeof(line)) {
        size_t remaining = sizeof(line) - (size_t)prefix;
        int length = vsnprintf(line + prefix, remaining, format, args);
        if (length > 0 && (size_t)length < remaining) {
            line[prefix + length] = '\n';
            size_t count = (size_t)(prefix + length + 1);
            written = write(fd, line, count) == (ssize_t)count;
        }
    }
    errno = saved;
    return written;
}

// The compound literal lives until the end of the calling block.
#define VZ_LOG_FILE(name) VZChildLogPath((char[PATH_MAX]){0}, (name))

#endif
