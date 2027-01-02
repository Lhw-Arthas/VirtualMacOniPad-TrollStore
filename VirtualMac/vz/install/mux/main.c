// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
// Foreground service for one restore. stdin is a private bidirectional
// socketpair to install-launcher. EOF also covers a lost supervisor.
#include "../../host/VZRuntimeEnvironment.h"
#include "../restore_supervisor.h"
#include "transport.h"
#include "pairing.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <signal.h>
#include <stdbool.h>
#include <device.h>

static volatile sig_atomic_t stopping;

static void stop_service(int sig)
{
    stopping = 1;
}

// stdout is the launcher's per-attempt log, independent of the daemon's
// stderr. Never send diagnostic bytes over the readiness socket on stdin.
static MuxEntryResult mux_event(const char *stage, int error)
{
    int saved = errno;
    MuxEntryResult result = { .outcome = 'D' };
    struct stat info;
    errno = 0;
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags >= 0 && (flags & O_APPEND) && !fstat(STDOUT_FILENO, &info) &&
        S_ISREG(info.st_mode) && info.st_nlink == 1) {
        char line[96];
        int n = snprintf(line, sizeof(line), "MUX1 p=%d stage=%s err=%d\n",
                         (int)getpid(), stage, error);
        result.outcome = 'F';
        if (n > 0 && (size_t)n < sizeof(line)) {
            result.expected = n;
            result.written = (int)write(STDOUT_FILENO, line, (size_t)n);
            if (result.written == n)
                result.outcome = 'W';
            else
                result.error = result.written < 0 ? errno : EIO;
        } else {
            result.error = EOVERFLOW;
        }
    } else {
        result.error = errno; // zero for a policy rejection without a syscall error
    }
    errno = saved;
    return result;
}

static int receipt_fd(int argc, char **argv)
{
    if (argc != 2 || !argv || !argv[1] || argv[1][0] < '1' || argv[1][0] > '9')
        return -1;
    char *end;
    errno = 0;
    long value = strtol(argv[1], &end, 10);
    if (errno || *end || value <= STDERR_FILENO || value > INT_MAX)
        return -1;
    return (int)value;
}

// Darwin dyld supplies argc and argv to initializers. Before main installs its
// signal handlers, only send on the launcher's SIGPIPE-protected descriptor.
// One-byte writes keep a lost result from consuming any part of main's 'E'.
__attribute__((constructor))
static void record_before_main(int argc, char **argv)
{
    int saved = errno;
    int fd = receipt_fd(argc, argv);
    int noPipe = 0;
    socklen_t size = sizeof(noPipe);
    bool marked = fd >= 0 && !getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, &size) &&
                  size == sizeof(noPipe) && noPipe && send(fd, "P", 1, MSG_DONTWAIT) == 1;
    MuxEntryResult result = mux_event("premain", 0);
    if (marked) {
        char outcome = (char)result.outcome;
        (void)send(fd, &outcome, 1, MSG_DONTWAIT);
    }
    errno = saved;
}

// A failed initializer receipt must not disable the independent main marker.
static int send_entry(int argc, char **argv)
{
    int fd = receipt_fd(argc, argv);
    if (fd < 0)
        return -1;
    if (send(fd, "E", 1, MSG_DONTWAIT) == 1)
        return fd;
    close(fd);
    return -1;
}

static int serve(int listener)
{
    struct fdlist fds;
    fdlist_create(&fds);
    uint64_t scan = 0;
    int error = 0;
    ssize_t sent;
    do {
        sent = write(STDIN_FILENO, "R", 1);
    } while (sent < 0 && errno == EINTR && !stopping);
    if (sent != 1) {
        error = sent < 0 ? errno : EPIPE;
        mux_event("ready.write", error);
    } else {
        mux_event("ready.sent", 0);
    }
    while (!stopping && !error) {
        uint64_t now = mstime64();
        if (now >= scan) {
            error = mux_discover();
            if (error)
                break;
            scan = now + (mux_input_fd() < 0 ? 50 : 500);
        }
        fdlist_reset(&fds);
        fdlist_add(&fds, FD_LISTEN, STDIN_FILENO, POLLIN);
        fdlist_add(&fds, FD_LISTEN, listener, POLLIN);
        if (mux_input_fd() >= 0)
            fdlist_add(&fds, FD_USB, mux_input_fd(), POLLIN);
        client_get_fds(&fds);
        now = mstime64();
        int timeout = scan > now ? (int)(scan - now) : 0;
        int ack = device_get_timeout();
        int result = poll(fds.fds, fds.count, ack < timeout ? ack : timeout);
        if (result < 0) {
            if (errno == EINTR)
                continue;
            error = errno;
            break;
        }
        if (fds.fds[0].revents)
            break;
        for (int i = 1; !error && i < fds.count; i++) {
            struct pollfd p = fds.fds[i];
            if (!p.revents)
                continue;
            if (fds.owners[i] == FD_USB) {
                error = mux_receive();
            } else if (fds.owners[i] == FD_CLIENT) {
                short events = p.revents;
                if (events & (POLLHUP | POLLERR | POLLNVAL))
                    events |= POLLIN;
                client_process(p.fd, events);
            } else if (!(p.revents & POLLIN) || client_accept(listener) < 0) {
                error = EIO;
            }
        }
        device_check_timeouts();
    }
    if (sent == 1 && error)
        mux_event("serve", error);
    fdlist_free(&fds);
    return error;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    int receipt = send_entry(argc, argv);
    signal(SIGINT, stop_service);
    signal(SIGTERM, stop_service);
    umask(0077);
    MuxEntryResult result = mux_event("entry", 0);
    if (receipt >= 0) {
        (void)send(receipt, &result, sizeof(result), MSG_DONTWAIT);
        close(receipt);
    }
    errno = 0;
    FILE *log = VZOpenLog("vz-usbmuxd.log", 1);
    if (!log) {
        mux_event("log.open", errno);
        return 1;
    }
    if (dup2(fileno(log), STDERR_FILENO) < 0) {
        mux_event("log.redirect", errno);
        fclose(log);
        return 1;
    }
    fclose(log);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    const char *stage = "path";
    int error = VZChildPath(address.sun_path, sizeof(address.sun_path),
                            "VZ_RUN_ROOT", VZ_MUX_SOCKET);
    if (!error) {
        stage = "pairing";
        error = -pairing_open();
    }
    int listener = -1;
    if (!error) {
        stage = "socket";
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener < 0)
            error = errno;
    }
    if (!error) {
        stage = "bind";
        if (bind(listener, (struct sockaddr *)&address, sizeof(address)))
            error = errno;
    }
    if (!error) {
        if (chmod(address.sun_path, 0600)) {
            stage = "chmod";
            error = errno;
        } else if (listen(listener, SOMAXCONN)) {
            stage = "listen";
            error = errno;
        } else {
            mux_event("init", 0);
            client_init();
            device_init();
            error = serve(listener);
            stage = NULL; // serve reports its own errors.
            mux_detach();
            client_shutdown();
            device_shutdown();
        }
        unlink(address.sun_path);
    }
    if (listener >= 0)
        close(listener);
    pairing_close();
    if (error) {
        if (stage)
            mux_event(stage, error);
        fprintf(stderr, "USBMux restore service: %s\n", strerror(error));
    }
    return error ? 1 : 0;
}
