// Private restore lifecycle. The UIKit pipe owns this supervisor, which
// owns the mux socketpair and install-macos' separate process group.
#include "restore_supervisor.h"
#include "../host/usb_restore_bridge.h"
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

extern char **environ;
static volatile sig_atomic_t stopping;

static void stop_restore(int sig)
{
    stopping = 1;
}

static int report_failure(const char *stage, int error)
{
    launcher_event("fail stage=%s err=%d", stage, error);
    return error;
}

static int remove_socket(int dir, const char *leaf)
{
    struct stat st;
    if (fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW))
        return errno == ENOENT ? 0 : errno;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid())
        return EPERM;
    return unlinkat(dir, leaf, 0) ? errno : 0;
}

static int clear_sockets(int dir)
{
    int mux = remove_socket(dir, VZ_MUX_SOCKET);
    int usb = remove_socket(dir, VZ_USB_SOCKET);
    return mux ? mux : usb;
}

static int start_mux(pid_t *child, int *control)
{
    char path[PATH_MAX];
    int error = VZChildPath(path, sizeof(path), "VZ_RUNTIME_ROOT", VZ_MUX_TOOL_RELATIVE);
    if (error)
        return error;
    struct stat info;
    if (lstat(path, &info) || !S_ISREG(info.st_mode))
        return ENOENT;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
        return errno;
    if (fcntl(pair[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(pair[1], F_SETFD, FD_CLOEXEC) < 0)
        error = errno;
    posix_spawn_file_actions_t actions;
    if (!error && !(error = posix_spawn_file_actions_init(&actions))) {
        error = posix_spawn_file_actions_adddup2(&actions, pair[1], STDIN_FILENO);
        char *args[] = {path, NULL};
        if (!error)
            error = posix_spawn(child, path, &actions, NULL, args, environ);
        posix_spawn_file_actions_destroy(&actions);
    }
    close(pair[1]);
    if (error)
        close(pair[0]);
    else
        *control = pair[0];
    return error;
}

static int start_installer(pid_t *child, const char *tool, char **args)
{
    posix_spawnattr_t attributes;
    int error = posix_spawnattr_init(&attributes);
    if (error)
        return error;
    error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
    if (!error)
        error = posix_spawnattr_setpgroup(&attributes, 0);
    if (!error)
        error = posix_spawn(child, tool, NULL, &attributes, args, environ);
    posix_spawnattr_destroy(&attributes);
    return error;
}

static int control_failure(const char *stage, short flags, int error)
{
    launcher_event("mux.control stage=%s flags=%d err=%d", stage, flags, error);
    return error;
}

static int check_control(int mux, int timeout, bool starting)
{
    struct pollfd fds[] = {{STDIN_FILENO, POLLIN, 0}, {mux, POLLIN, 0}};
    int n = poll(fds, 2, timeout);
    if (stopping || (n > 0 && fds[0].revents)) {
        // A readable pipe can also indicate EOF. The host request and cleanup
        // events distinguish user cancellation from loss of the parent.
        short events = fds[0].revents;
        bool input = (events & (POLLIN | POLLHUP)) && !(events & (POLLERR | POLLNVAL));
        const char *source = stopping ? "signal" : (input ? "stdin" : "control");
        launcher_event("stop stage=%s err=ECANCELED", source);
        return ECANCELED;
    }
    if (n < 0 && errno != EINTR)
        return errno;
    if (n <= 0)
        return starting ? EAGAIN : 0;
    // A hangup together with POLLIN is not a live service, even with a
    // buffered R. Keep the host stop request above all mux events.
    if (starting && fds[1].revents == POLLIN) {
        char ready;
        ssize_t count = read(mux, &ready, 1);
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN)
                return EAGAIN;
            return control_failure("read", fds[1].revents, errno);
        }
        if (!count)
            return control_failure("eof", fds[1].revents, EPIPE);
        return ready == 'R' ? 0 : control_failure("byte", fds[1].revents, EPROTO);
    }
    return control_failure("poll", fds[1].revents, EPIPE);
}

// Exercise the actual public socket, plist parser and persistent BUID
// before starting the installer. The local wire header is little-endian.
static int probe_mux(int control, uint64_t deadline)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    int error = VZChildPath(address.sun_path, sizeof(address.sun_path),
                            "VZ_RUN_ROOT", VZ_MUX_SOCKET);
    if (error)
        return error;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return errno;
    static const char xml[] = "<?xml version=\"1.0\"?>"
        "<plist version=\"1.0\"><dict>"
        "<key>MessageType</key><string>ReadBUID</string></dict></plist>";
    uint32_t header[4] = {sizeof(header) + sizeof(xml) - 1, 1, 8, 1};
    unsigned char request[sizeof(header) + sizeof(xml) - 1];
    memcpy(request, header, sizeof(header));
    memcpy(request + sizeof(header), xml, sizeof(xml) - 1);
    int noPipe = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, sizeof(noPipe)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address)) ||
        fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
        error = errno;
    } else if (write(fd, request, sizeof(request)) != sizeof(request)) {
        error = EIO;
    }
    char response[4096];
    size_t used = 0, need = sizeof(header);
    while (!error && used < need) {
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= deadline) {
            error = ETIMEDOUT;
            break;
        }
        ssize_t n = read(fd, response + used, need - used);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            error = check_control(control, 10, false);
            continue;
        }
        if (n <= 0) {
            error = n ? errno : EPIPE;
            break;
        }
        used += (size_t)n;
        if (used == sizeof(header)) {
            memcpy(header, response, sizeof(header));
            need = header[0];
            if (need <= sizeof(header) || need >= sizeof(response) ||
                header[1] != 1 || header[2] != 8 || header[3] != 1)
                error = EPROTO;
        }
    }
    close(fd);
    if (error)
        return error;
    response[used] = 0;
    if (!strstr(response + sizeof(header), "<key>BUID</key>"))
        return EPROTO;
    return check_control(control, 0, false);
}

static int wait_ready(int control, int dir)
{
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 5000000000ULL;
    while (clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadline) {
        int error = check_control(control, 100, true);
        if (error == EAGAIN)
            continue;
        if (error)
            return error == ECANCELED ? error : report_failure("mux.ready", error);
        struct stat st;
        if (fstatat(dir, VZ_MUX_SOCKET, &st, AT_SYMLINK_NOFOLLOW) ||
            !S_ISSOCK(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077))
            return report_failure("mux.socket", EPERM);
        error = probe_mux(control, deadline);
        if (error && error != ECANCELED)
            return report_failure("mux.probe", error);
        return error;
    }
    return report_failure("mux.ready", ETIMEDOUT);
}

// A phase says when the mux was reaped, not who sent a signal. The installer
// group has its own wait trace and retains its original cleanup policy.
static bool reap_child(pid_t pid, int options, const char *muxPhase)
{
    int status;
    pid_t done;
    do {
        done = waitpid(pid, &status, options);
    } while (done < 0 && errno == EINTR);
    if (!done)
        return false;
    if (!muxPhase)
        return done == pid || (done < 0 && errno == ECHILD);
    if (done != pid) {
        int error = errno;
        launcher_event("mux.wait child=%d phase=%s err=%d", pid, muxPhase, error);
        return error == ECHILD;
    }
    if (WIFEXITED(status))
        launcher_event("mux.wait child=%d phase=%s exit=%d", pid, muxPhase, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        launcher_event("mux.wait child=%d phase=%s sig=%d", pid, muxPhase, WTERMSIG(status));
    else
        return false;
    return true;
}

static void terminate_child(pid_t pid, bool group)
{
    if (pid <= 0)
        return;
    pid_t target = group ? -pid : pid;
    kill(target, SIGTERM);
    for (unsigned i = 0; i < 10; ++i) {
        if (reap_child(pid, WNOHANG, group ? NULL : "term")) {
            if (group)
                kill(target, SIGKILL);
            return;
        }
        usleep(100000);
    }
    kill(target, SIGKILL);
    reap_child(pid, 0, group ? NULL : "kill");
}

static int run_session(int dir, const char *tool, char **args)
{
    pid_t mux = 0, installer = 0;
    int control = -1;
    int error = check_control(-1, 0, false);
    if (error)
        return error == ECANCELED ? error : report_failure("control", error);
    error = start_mux(&mux, &control);
    if (error)
        return report_failure("mux.start", error);
    unsetenv("VZ_PAIR_ROOT");
    launcher_event("mux.start child=%d", mux);
    error = wait_ready(control, dir);
    if (!error) {
        printf("INSTALL_USBMUX_READY pid=%d\n", mux);
        launcher_event("mux.ready child=%d", mux);
        error = start_installer(&installer, tool, args);
        if (error) {
            report_failure("installer.spawn", error);
            installer = 0;
        }
    }
    if (!error) {
        printf("INSTALL_LAUNCHED pid=%d\n", installer);
        launcher_event("installer.start child=%d", installer);
    }
    while (!error) {
        int status;
        pid_t done = waitpid(installer, &status, WNOHANG);
        if (done == installer) {
            if (WIFEXITED(status))
                launcher_event("installer.wait child=%d exit=%d", installer, WEXITSTATUS(status));
            else if (WIFSIGNALED(status))
                launcher_event("installer.wait child=%d sig=%d", installer, WTERMSIG(status));
            else
                launcher_event("installer.wait child=%d", installer);
            // Installation.xpc and the VMM inherit this private group.
            kill(-installer, SIGKILL);
            installer = 0;
            if (!WIFEXITED(status) || WEXITSTATUS(status))
                error = EIO;
            break;
        }
        if (done < 0 && errno != EINTR) {
            error = report_failure("installer.wait", errno);
            break;
        }
        error = check_control(control, 100, false);
        if (error && error != ECANCELED)
            report_failure(error == EPIPE ? "mux.live" : "control", error);
    }
    terminate_child(installer, true);
    // EOF can precede waitability. Give an exiting peer one bounded grace
    // period before closing our endpoint or sending any teardown signal.
    bool reaped = reap_child(mux, WNOHANG, "before");
    if (!reaped && error == EPIPE && !stopping) {
        usleep(50000);
        reaped = reap_child(mux, WNOHANG, "before");
    }
    close(control);
    if (!reaped)
        terminate_child(mux, false);
    if (error)
        fprintf(stderr, "INSTALL_RESTORE_STOPPED %s\n", strerror(error));
    return error;
}

int supervise_restore(const char *tool, char **args)
{
    signal(SIGTERM, stop_restore);
    signal(SIGINT, stop_restore);
    signal(SIGHUP, stop_restore);
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    int error = VZUSBBridgePath(path, sizeof(path));
    if (!error)
        error = VZChildPath(path, sizeof(path), "VZ_RUN_ROOT", VZ_MUX_SOCKET);
    if (error)
        return report_failure("supervisor.paths", error);
    if (fcntl(STDIN_FILENO, F_SETFD, FD_CLOEXEC) < 0)
        return report_failure("control", errno);
    int dir = open(getenv("VZ_RUN_ROOT"), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0)
        return report_failure("supervisor.directory", errno);
    struct stat st;
    if (fstat(dir, &st) || (st.st_mode & 0077))
        error = report_failure("supervisor.directory", EACCES);
    else if (flock(dir, LOCK_EX | LOCK_NB))
        error = report_failure("supervisor.lock", errno);
    else if ((error = clear_sockets(dir)) != 0)
        report_failure("supervisor.sockets", error);
    else {
        error = run_session(dir, tool, args);
        int cleanup = clear_sockets(dir);
        if (cleanup)
            report_failure("supervisor.cleanup", cleanup);
        if (!error)
            error = cleanup;
    }
    close(dir);
    return error;
}
