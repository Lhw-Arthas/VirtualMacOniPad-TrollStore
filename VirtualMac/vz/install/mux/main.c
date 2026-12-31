// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
// Foreground service for one restore. stdin is a private bidirectional
// socketpair to install-launcher. EOF also covers a lost supervisor.
#include "../../host/VZRuntimeEnvironment.h"
#include "transport.h"
#include "pairing.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <signal.h>
#include <device.h>

static volatile sig_atomic_t stopping;

static void stop_service(int sig)
{
    stopping = 1;
}

static int serve(int listener)
{
    struct fdlist fds;
    fdlist_create(&fds);
    uint64_t scan = 0;
    int error = 0;
    if (write(STDIN_FILENO, "R", 1) != 1)
        error = EPIPE;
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
    fdlist_free(&fds);
    return error;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, stop_service);
    signal(SIGTERM, stop_service);
    umask(0077);
    FILE *log = VZOpenLog("vz-usbmuxd.log", 1);
    if (!log || dup2(fileno(log), STDERR_FILENO) < 0)
        return 1;
    fclose(log);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    int error = VZChildPath(address.sun_path, sizeof(address.sun_path),
                            "VZ_RUN_ROOT", VZ_MUX_SOCKET);
    if (!error)
        error = -pairing_open();
    int listener = -1;
    if (!error) {
        listener = socket(AF_UNIX, SOCK_STREAM, 0);
        if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof(address)))
            error = errno;
    }
    if (!error) {
        if (chmod(address.sun_path, 0600) || listen(listener, SOMAXCONN)) {
            error = errno;
        } else {
            client_init();
            device_init();
            error = serve(listener);
            mux_detach();
            client_shutdown();
            device_shutdown();
        }
        unlink(address.sun_path);
    }
    if (listener >= 0)
        close(listener);
    pairing_close();
    if (error)
        fprintf(stderr, "USBMux restore service: %s\n", strerror(error));
    return error ? 1 : 0;
}
