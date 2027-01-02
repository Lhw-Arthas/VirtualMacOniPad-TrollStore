// Private restore lifecycle. The UIKit pipe owns this supervisor, which
// owns the mux socketpair and install-macos' separate process group.
#include "restore_supervisor.h"
#include "../host/usb_restore_bridge.h"
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/resource.h>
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

// Reserve the receiver's fd number in the child for the sender, so dup2
// cannot overwrite any existing child action. Both originals are CLOEXEC.
static int prepare_receipt(posix_spawn_file_actions_t *actions, int ends[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends)) {
        ends[0] = ends[1] = -1;
        return errno;
    }
    int yes = 1;
    if (fcntl(ends[0], F_SETFD, FD_CLOEXEC) < 0 ||
        fcntl(ends[1], F_SETFD, FD_CLOEXEC) < 0 ||
        setsockopt(ends[1], SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)))
        return errno;
    char test;
    errno = 0;
    if (send(ends[1], "?", 1, MSG_DONTWAIT) != 1 ||
        recv(ends[0], &test, 1, MSG_DONTWAIT) != 1 || test != '?')
        return errno ? errno : EIO;
    return posix_spawn_file_actions_adddup2(actions, ends[1], ends[0]);
}

static bool valid_entry_result(MuxEntryResult r)
{
    if (r.expected < 0 || r.expected >= 96 || r.error < 0)
        return false;
    switch (r.outcome) {
        case 'D': return !r.expected && !r.written;
        case 'W': return r.expected > 0 && r.written == r.expected && !r.error;
        case 'F': return r.error && (r.expected ? r.written >= -1 && r.written < r.expected
                                                : r.written == 0);
        default: return false;
    }
}

// Called after the ready probe, or after teardown on failure. Never wait
// for diagnostics. A missing suffix cannot invalidate an observed entry.
static void finish_receipt(pid_t child, int fd)
{
    if (fd < 0)
        return;
    unsigned char data[2 + 1 + sizeof(MuxEntryResult) + 1];
    size_t used = 0;
    int error = 0;
    while (used < sizeof(data)) {
        ssize_t n = recv(fd, data + used, sizeof(data) - used, MSG_DONTWAIT);
        if (n <= 0) {
            error = n < 0 ? errno : 0;
            break;
        }
        used += (size_t)n;
    }
    close(fd);
    // Only consume a recognized prefix. A missing write result leaves 'E'
    // intact. Never search malformed data or the binary record for a marker.
    bool premain = used && data[0] == 'P';
    size_t offset = premain ? 1 : 0;
    const char *prelog = "unknown";
    if (premain && used > 1) {
        switch (data[1]) {
            case 'W': prelog = "W"; offset++; break;
            case 'D': prelog = "D"; offset++; break;
            case 'F': prelog = "F"; offset++; break;
        }
    }
    bool entry = used > offset && data[offset] == 'E';
    // A recognized E also fixes the end of the initializer prefix, even
    // when the later binary result is incomplete or malformed.
    const char *initState = premain ? "seen" : "unobserved";
    if (!premain && !entry && (error || used))
        initState = "unknown";
    MuxEntryResult result;
    if (!error && entry && used == offset + 1 + sizeof(result)) {
        memcpy(&result, data + offset + 1, sizeof(result));
        if (valid_entry_result(result)) {
            launcher_event("mux.diag child=%d probe=ok entry=seen log=%c err=%d written=%d expected=%d premain=%s prelog=%s",
                           child, result.outcome, result.error, result.written, result.expected,
                           initState, prelog);
            return;
        }
    }
    if (!error && used != offset + (entry ? 1 : 0))
        error = EPROTO;
    const char *state = entry ? "seen" : error ? "unknown" : "unobserved";
    launcher_event("mux.diag child=%d probe=ok entry=%s log=unknown err=%d premain=%s prelog=%s",
                   child, state, error, initState, prelog);
}

typedef struct {
    uint64_t before, after;
    bool suspended;
} MuxSpawnTimes;

// A folder in the app's shared Documents/VirtualMac lets the same installed
// build serve as its own control. Never read contents or follow a marker link.
static bool mux_suspend_requested(void)
{
    char path[PATH_MAX];
    struct stat st;
    int error = VZChildPath(path, sizeof(path), "VZ_STORAGE_ROOT", "USBMux-Suspend-Test");
    if (!error && lstat(path, &st))
        error = errno;
    if (!error && !S_ISDIR(st.st_mode))
        error = ENOTDIR;
    launcher_event("mux.gate mode=%s err=%d", error ? "normal" : "suspended",
                   error == ENOENT ? 0 : error);
    return !error;
}

static int start_mux(pid_t *child, int *control, int *receipt, int *probeError, MuxSpawnTimes *spawn)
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
    int ends[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    if (!error && !(error = posix_spawn_file_actions_init(&actions))) {
        error = posix_spawn_file_actions_adddup2(&actions, pair[1], STDIN_FILENO);
        char number[16];
        char *args[] = {path, NULL, NULL};
        if (!error) {
            *probeError = prepare_receipt(&actions, ends);
            if (!*probeError) {
                snprintf(number, sizeof(number), "%d", ends[0]);
                args[1] = number;
            } else if (ends[0] >= 0) {
                close(ends[0]);
                close(ends[1]);
                ends[0] = ends[1] = -1;
            }
            posix_spawnattr_t attributes;
            posix_spawnattr_t *attr = NULL;
            if (spawn->suspended) {
                error = posix_spawnattr_init(&attributes);
                if (!error) {
                    attr = &attributes;
                    error = posix_spawnattr_setflags(attr, POSIX_SPAWN_START_SUSPENDED);
                }
            }
            if (!error) {
                spawn->before = mach_absolute_time();
                error = posix_spawn(child, path, &actions, attr, args, environ);
                spawn->after = mach_absolute_time();
            }
            if (attr)
                posix_spawnattr_destroy(attr);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    if (ends[1] >= 0)
        close(ends[1]);
    if (error && ends[0] >= 0)
        close(ends[0]);
    if (!error)
        *receipt = ends[0];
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

// A buffered R on a closed stream is evidence only. Do not consume it,
// retry the peek or report an unexpected byte's contents.
static void record_hangup(pid_t child, int control)
{
    int saved = errno;
    char byte;
    // Bound the peek on the same clock as stage=timing. Neither timestamp
    // is the instant the peer closed its endpoint or received a signal.
    uint64_t begin = mach_absolute_time();
    ssize_t count = recv(control, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    int error = count < 0 ? errno : 0;
    uint64_t end = mach_absolute_time();
    const char *pending = count < 0 ? "unknown" : count == 0 ? "eof" : byte == 'R' ? "R" : "other";
    launcher_event("mux.startup child=%d stage=hangup pending=%s err=%d peekbegin=%llu peekend=%llu",
                   child, pending, error, (unsigned long long)begin, (unsigned long long)end);
    errno = saved;
}

// Only wait_ready supplies a positive PID. Other checks watch for closure.
static int check_control(int mux, int timeout, pid_t startingChild)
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
        return startingChild ? EAGAIN : 0;
    // A hangup together with POLLIN is not a live service, even with a
    // buffered R. Keep the host stop request above all mux events.
    if (startingChild && fds[1].revents == POLLIN) {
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
    if (startingChild && (fds[1].revents & POLLHUP) && !(fds[1].revents & (POLLERR | POLLNVAL)))
        record_hangup(startingChild, mux);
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
    } else {
        // A nonblocking stream may accept only a prefix. Share the readiness
        // deadline with the response and never resend an accepted byte.
        size_t sent = 0;
        int delay = 0;
        while (sent < sizeof(request)) {
            error = check_control(control, delay, 0);
            if (error)
                break;
            if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= deadline) {
                error = ETIMEDOUT;
                break;
            }
            ssize_t n = write(fd, request + sent, sizeof(request) - sent);
            if (n > 0) {
                sent += (size_t)n;
                delay = 0;
            } else if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                delay = errno == EAGAIN ? 10 : 0;
            } else {
                error = n < 0 ? errno : EIO;
                break;
            }
        }
        if (error && error != ECANCELED)
            launcher_event("mux.probe stage=request sent=%zu expected=%zu err=%d",
                           sent, sizeof(request), error);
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
            error = check_control(control, 10, 0);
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
    return check_control(control, 0, 0);
}

static int wait_ready(int control, int dir, pid_t child)
{
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 5000000000ULL;
    while (clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadline) {
        int error = check_control(control, 100, child);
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

// Private Darwin ABI, xnu-8792.61.2 bsd/sys/proc_info.h and sys/reason.h.
// Query only our waitable mux child, never a numeric PID after it is reaped.
typedef int (*MuxPidInfo)(int, int, uint64_t, void *, int);
enum { MuxNoteExit = 21, MuxReasonInfo = 24, MuxReasonBasic = 25, MuxReasonSignal = 2 };
typedef struct __attribute__((packed)) {
    uint32_t ns;
    uint64_t code, flags;
    uint32_t size;
} MuxBasic;
typedef struct __attribute__((packed)) {
    MuxBasic basic;
    uint64_t buffer;
} MuxDetail;
_Static_assert(sizeof(MuxBasic) == 24 && sizeof(MuxDetail) == 32, "exit reason ABI");

// kern_sig.c build_signal_reason records the current process in a flat
// OS_REASON kcdata buffer. Reject ambiguous records and never export names.
static int signal_sender(const unsigned char *data, size_t length)
{
    int32_t sender = -1;
    size_t offset = 0;
    while (length - offset >= 16) {
        uint32_t type, size;
        memcpy(&type, data + offset, 4);
        memcpy(&size, data + offset + 4, 4);
        offset += 16;
        if (size > length - offset || size % 16)
            return -1;
        if (offset == 16) {
            if (type != 0x53A20900u || size)
                return -1;
        } else if (type == 0xF19158EDu) {
            return !size && offset == length ? sender : -1;
        } else if (type == 0x36u) {
            if (sender != -1 || size != 16)
                return -1;
            memcpy(&sender, data + offset, sizeof(sender));
            if (sender < 0)
                return -1;
        } else if (type != 0x37u) {
            return -1;
        }
        offset += size;
    }
    return -1;
}

static void record_reason(pid_t pid, MuxPidInfo query)
{
    MuxBasic basic = {0};
    errno = 0;
    if (!query || query(pid, MuxReasonBasic, 0, &basic, sizeof(basic)) != sizeof(basic)) {
        int error = !query ? ENOSYS : errno ? errno : EPROTO;
        launcher_event("mux.reason child=%d stage=basic err=%d", pid, error);
        return;
    }
    launcher_event("mux.reason child=%d stage=basic ns=%u code=%llu flags=%llu size=%u",
                   pid, basic.ns, (unsigned long long)basic.code,
                   (unsigned long long)basic.flags, basic.size);
    if (basic.ns != MuxReasonSignal || basic.code != SIGKILL || !basic.size)
        return;
    unsigned char data[5120] = {0}; // Local bound, independent of the OS limit.
    MuxDetail detail = { .basic.size = basic.size, .buffer = (uintptr_t)data };
    int error = 0, sender = -1;
    errno = 0;
    if (basic.size > sizeof(data))
        error = EOVERFLOW;
    else if (query(pid, MuxReasonInfo, 0, &detail, sizeof(detail)) != sizeof(detail))
        error = errno ? errno : EPROTO;
    else if (memcmp(&detail.basic, &basic, sizeof(basic)) ||
             (sender = signal_sender(data, basic.size)) < 0)
        error = EPROTO;
    if (error)
        launcher_event("mux.reason child=%d stage=detail err=%d", pid, error);
    else
        launcher_event("mux.reason child=%d stage=detail sender=%d", pid, sender);
}

// XNU PROC_PIDNOTEEXIT reads process flags even when there is no os_reason.
// Request details alone. waitpid remains authoritative for the exit status.
static void record_exit_note(pid_t pid, MuxPidInfo query)
{
    uint32_t flags = 0;
    errno = 0;
    int count = query ? query(pid, MuxNoteExit, NOTE_EXIT_DETAIL, &flags, sizeof(flags)) : 0;
    if (count != (int)sizeof(flags)) {
        int error = !query ? ENOSYS : (count <= 0 && errno ? errno : EPROTO);
        launcher_event("mux.reason child=%d stage=note err=%d", pid, error);
        return;
    }
    // Keep all bits (including memory subtypes). Zero gives no attribution.
    launcher_event("mux.reason child=%d stage=note flags=0x%08x memory=%d cserror=%d decryptfail=%d",
                   pid, (unsigned)flags, !!(flags & NOTE_EXIT_MEMORY),
                   !!(flags & NOTE_EXIT_CSERROR), !!(flags & NOTE_EXIT_DECRYPTFAIL));
}

// xnu-8792.61.2 bsd/sys/proc_info.h: PROC_PIDT_SHORTBSDINFO with arg=1
// includes unreaped children. Only export process flags, never comm or IDs
// from the returned structure. PROC_FLAG_EXEC does not establish main entry.
enum { MuxShortBSDInfo = 13, MuxExecFlag = 0x4000 };
typedef struct {
    uint32_t pid, ppid, pgid, status;
    char comm[16];
    uint32_t flags, reserved[7];
} MuxShortBSD;
_Static_assert(sizeof(MuxShortBSD) == 64 && offsetof(MuxShortBSD, flags) == 32, "short BSD ABI");

static void record_mux_exec(pid_t pid, MuxPidInfo query)
{
    MuxShortBSD info = {0};
    errno = 0;
    int count = query ? query(pid, MuxShortBSDInfo, 1, &info, sizeof(info)) : 0;
    if (count != (int)sizeof(info) || info.pid != (uint32_t)pid || info.ppid != (uint32_t)getpid()) {
        int error = !query ? ENOSYS : (count <= 0 && errno ? errno : EPROTO);
        launcher_event("mux.startup child=%d stage=bsd err=%d", pid, error);
        return;
    }
    launcher_event("mux.startup child=%d stage=bsd flags=0x%08x exec=%d",
                   pid, (unsigned)info.flags, !!(info.flags & MuxExecFlag));
}

// Keep the kernel's raw accounting values. Small intervals can round to
// zero and time in user space can include dyld or other initializers.
static void record_mux_usage(pid_t pid, const MuxSpawnTimes *spawn, uint64_t observed)
{
#ifdef RUSAGE_INFO_V0
    typedef int (*MuxPidRusage)(pid_t, int, rusage_info_t *);
    MuxPidRusage query = (MuxPidRusage)dlsym(RTLD_DEFAULT, "proc_pid_rusage");
    struct rusage_info_v0 usage = {0};
    errno = 0;
    if (query && query(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage) == 0) {
        launcher_event("mux.startup child=%d stage=usage user=%llu system=%llu pageins=%llu",
                       pid, (unsigned long long)usage.ri_user_time,
                       (unsigned long long)usage.ri_system_time, (unsigned long long)usage.ri_pageins);
        // Raw Mach ticks. XNU records end while saving zombie usage, not
        // when the signal was sent. The parent can be descheduled at spawn.
        if (spawn)
            launcher_event("mux.startup child=%d stage=timing before=%llu after=%llu start=%llu end=%llu observed=%llu",
                           pid, (unsigned long long)spawn->before, (unsigned long long)spawn->after,
                           (unsigned long long)usage.ri_proc_start_abstime,
                           (unsigned long long)usage.ri_proc_exit_abstime, (unsigned long long)observed);
        return;
    }
    int error = !query ? ENOSYS : (errno ? errno : EPROTO);
#else
    int error = ENOTSUP;
#endif
    launcher_event("mux.startup child=%d stage=usage err=%d", pid, error);
}

// A phase says when the mux was reaped, not who sent a signal. The installer
// group has its own wait trace and retains its original cleanup policy.
static bool reap_child(pid_t pid, int options, const char *muxPhase, const MuxSpawnTimes *spawn,
                       MuxStartupExit *early)
{
    int peekError = 0;
    if (muxPhase && !strcmp(muxPhase, "before")) {
        siginfo_t info = {0};
        int rc;
        do {
            rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOWAIT | WNOHANG);
        } while (rc < 0 && errno == EINTR);
        if (rc < 0)
            peekError = errno;
        else if (!info.si_pid)
            return false;
        else if (info.si_pid != pid)
            peekError = EPROTO;
        else {
            int saved = errno;
            uint64_t observed = mach_absolute_time();
            MuxPidInfo query = (MuxPidInfo)dlsym(RTLD_DEFAULT, "proc_pidinfo");
            record_reason(pid, query);
            record_exit_note(pid, query);
            record_mux_exec(pid, query);
            record_mux_usage(pid, spawn, observed);
            errno = saved;
        }
    }
    int status;
    pid_t done;
    do {
        done = waitpid(pid, &status, options);
    } while (done < 0 && errno == EINTR);
    int waitError = done < 0 ? errno : 0;
    if (!done)
        return false;
    if (!muxPhase)
        return done == pid || (done < 0 && errno == ECHILD);
    if (peekError)
        launcher_event("mux.reason child=%d stage=peek err=%d", pid, peekError);
    if (done != pid) {
        launcher_event("mux.wait child=%d phase=%s err=%d", pid, muxPhase, waitError);
        return waitError == ECHILD;
    }
    if (WIFEXITED(status))
        launcher_event("mux.wait child=%d phase=%s exit=%d", pid, muxPhase, WEXITSTATUS(status));
    else if (WIFSIGNALED(status))
        launcher_event("mux.wait child=%d phase=%s sig=%d", pid, muxPhase, WTERMSIG(status));
    else
        return false;
    if (early && !strcmp(muxPhase, "before"))
        *early = (MuxStartupExit){ .child = pid, .status = status };
    return true;
}

static void terminate_child(pid_t pid, bool group)
{
    if (pid <= 0)
        return;
    pid_t target = group ? -pid : pid;
    kill(target, SIGTERM);
    for (unsigned i = 0; i < 10; ++i) {
        if (reap_child(pid, WNOHANG, group ? NULL : "term", NULL, NULL)) {
            if (group)
                kill(target, SIGKILL);
            return;
        }
        usleep(100000);
    }
    kill(target, SIGKILL);
    reap_child(pid, 0, group ? NULL : "kill", NULL, NULL);
}

// The test holds only this child. Observe without reaping so that the normal
// readiness, exit-reason and waitpid paths still own the actual failure.
static int resume_test_mux(pid_t pid)
{
    int error = check_control(-1, 50, 0);
    if (error)
        return error == ECANCELED ? error : report_failure("mux.gate", error);

    siginfo_t info = {0};
    int rc;
    do {
        rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WSTOPPED | WNOWAIT | WNOHANG);
    } while (rc < 0 && errno == EINTR && !stopping);
    if (stopping)
        return check_control(-1, 0, 0);
    if (rc < 0 || (info.si_pid && info.si_pid != pid))
        return report_failure("mux.gate", rc < 0 ? errno : EPROTO);

    if (info.si_pid == pid && (info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED ||
                               info.si_code == CLD_EXITED)) {
        launcher_event("mux.gate child=%d state=exited resume=skipped", pid);
        return 0;
    }
    const char *state = info.si_pid == pid && info.si_code == CLD_STOPPED ? "stopped" : "unknown";
    error = kill(pid, SIGCONT) ? errno : 0;
    launcher_event("mux.gate child=%d state=%s resume=%s err=%d",
                   pid, state, error ? "failed" : "sent", error);
    // An exit racing SIGCONT must still be diagnosed via the original channel.
    return error && error != ESRCH ? report_failure("mux.resume", error) : 0;
}

static int run_session(int dir, const char *tool, char **args, MuxStartupExit *startupExit)
{
    pid_t mux = 0, installer = 0;
    MuxSpawnTimes spawn = {0};
    int control = -1, receipt = -1, probeError = 0;
    int error = check_control(-1, 0, 0);
    if (error)
        return error == ECANCELED ? error : report_failure("control", error);
    spawn.suspended = mux_suspend_requested();
    error = start_mux(&mux, &control, &receipt, &probeError, &spawn);
    if (error)
        return report_failure("mux.start", error);
    unsetenv("VZ_PAIR_ROOT");
    launcher_event("mux.start child=%d", mux);
    if (probeError)
        launcher_event("mux.diag child=%d probe=failed entry=unknown log=unknown err=%d premain=unknown prelog=unknown",
                       mux, probeError);
    if (spawn.suspended)
        error = resume_test_mux(mux);
    if (!error)
        error = wait_ready(control, dir, mux);
    // Decide here. A later EPIPE from a running session is not a startup failure.
    MuxStartupExit *early = error == EPIPE ? startupExit : NULL;
    if (!error) {
        finish_receipt(mux, receipt);
        receipt = -1;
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
        error = check_control(control, 100, 0);
        if (error && error != ECANCELED)
            report_failure(error == EPIPE ? "mux.live" : "control", error);
    }
    terminate_child(installer, true);
    // EOF can precede waitability. Give an exiting peer one bounded grace
    // period before closing our endpoint or sending any teardown signal.
    bool reaped = reap_child(mux, WNOHANG, "before", &spawn, early);
    if (!reaped && error == EPIPE && !stopping) {
        usleep(50000);
        reaped = reap_child(mux, WNOHANG, "before", &spawn, early);
    }
    close(control);
    if (!reaped)
        terminate_child(mux, false);
    finish_receipt(mux, receipt);
    if (error)
        fprintf(stderr, "INSTALL_RESTORE_STOPPED %s\n", strerror(error));
    return error;
}

int supervise_restore(const char *tool, char **args, MuxStartupExit *startupExit)
{
    *startupExit = (MuxStartupExit){0};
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
        error = run_session(dir, tool, args, startupExit);
        int cleanup = clear_sockets(dir);
        if (cleanup)
            report_failure("supervisor.cleanup", cleanup);
        if (!error)
            error = cleanup;
    }
    close(dir);
    return error;
}
