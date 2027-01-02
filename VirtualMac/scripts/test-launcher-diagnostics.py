#!/usr/bin/env python3
"""Offline source and synthetic trace checks. Does not run the app or need a device archive."""
from itertools import product
from pathlib import Path
import os
import re
import socket
import struct
import subprocess
import sys
import unittest

VZ = Path(__file__).resolve().parents[1] / "vz"
APP = (VZ / "host/VirtualMacApp.m").read_text(encoding="utf8")
SPAWN = (VZ / "host/VZPersonaSpawn.c").read_text(encoding="utf8")
ENV = (VZ / "host/VZRuntimeEnvironment.h").read_text(encoding="utf8")
LAUNCHER = (VZ / "install/install_launcher.c").read_text(encoding="utf8")
SUPERVISOR = (VZ / "install/restore_supervisor.c").read_text(encoding="utf8")
MUX = (VZ / "install/mux/main.c").read_text(encoding="utf8")
INSTALLER = (VZ / "install/install_macos.m").read_text(encoding="utf8")
DIAGNOSTICS = (VZ / "host/VZDiagnostics.m").read_text(encoding="utf8")
CHECKS = "root documents storage args paths attempt files redirect env tool".split()
LIMIT = 8 << 20


def ordered(body, *parts):
    offset = 0
    for part in parts:
        start = body.find(part, offset)
        if start < 0:
            raise AssertionError(f"missing or out of order: {part}")
        offset = start + len(part)


def check_sources(app, env, launcher, supervisor):
    # Trace failures must never enter the control pipe or reach installer stdout.
    writer = env.split("static inline int VZWriteLauncherEvent(", 1)[1].split("\n}", 1)[0]
    ordered(writer, "if (fd < 0)", "int saved = errno", "char line[256]",
            '"LCH1 a=%s ev="', '"LCH1 p=%d ev="', "vsnprintf(",
            "(size_t)length < remaining", r"= '\n'", "write(fd,", "errno = saved")
    if writer.count("write(") != 1:
        raise AssertionError("expected a single bounded append")
    ordered(app, 'VZOpenLog("VirtualMac.log", 0)', "dup2(fileno(appLog), STDERR_FILENO)",
            "gLauncherLogFD = STDERR_FILENO")
    ordered(app, "VZLauncherPriorResult(NSString *log", 'if (!log ||', "enumerateLinesUsingBlock:",
            r'hasPrefix:@"INSTALL_SUCCEEDED\tbundle="', r'!failure && [line hasPrefix:@"INSTALL_FAILED\t"',
            '" stage=installer"', '" stage=route"', '" stage=supervisor"')
    flow = app.split("NSString *attemptID = NSUUID.UUID.UUIDString;", 1)[1].split(
        "- (void)viewDidLayoutSubviews", 1)[0]
    ordered(flow, "name, attemptID", '"begin sink=', "createDirectoryAtPath:attemptPath",
            '"start.fail stage=attempt', 'startStage = "pipe"', "pipe(control)", "FD_CLOEXEC",
            'startStage = "fcntl"', 'startStage = "actions"', "control[0], STDIN_FILENO",
            'startStage = "spawn"', "VZSpawnBundledProcessWithReceipt(&process, VZInstallLauncher, &actions, arguments, receiptFD)",
            '"start.fail stage=%s err=%d"', "return;", '"spawn.ok p=%d"', "waitpid(process,",
            "changed < 0 && errno == EINTR", "changed < 0 ? errno", "changed == process && WIFEXITED",
            "changed == process && WIFSIGNALED", "stringWithContentsOfFile:logPath",
            "VZLauncherPriorResult(existing,", "if (changed != process)", 'wait=%d err=%d',
            "else if (WIFSIGNALED(status))", "wait=%d sig=%d", "else if (WIFEXITED(status))",
            "wait=%d exit=%d", 'existing = existing ?: @""', r'INSTALL_FAILED\tlauncher exited',
            'if (![existing containsString:@"INSTALL_FAILED"])', 'fopen(logPath.fileSystemRepresentation, "a")',
            'if (!self.installationCancelling || [existing containsString:@"INSTALL_SUCCEEDED"])',
            '"cancel.cleanup p=%d"', "[self.installationTimer invalidate]", "VZRemovePaths(@[attemptPath])")
    ordered(flow, "self.installationCancelling = YES", '"cancel.request p=%d"', "close(self.installationControl)",
            "self.installationCancelling || (self.installationProcess && finished)", '@"complete"',
            '"complete p=%d"', 'rangeOfString:@"INSTALL_FAILED"', "NSBackwardsSearch",
            '@"Failure": tail', "moveItemAtPath:self.installationStagingPath")
    ordered(launcher, "static int traceFD = -1", "VZWriteLauncherEvent(traceFD, NULL,",
            "flags & O_APPEND", "S_ISREG(info.st_mode)", "info.st_nlink == 1", "traceFD = STDERR_FILENO",
            'launcher_event("entry")', "F_DUPFD, 3", "F_SETFD, FD_CLOEXEC", "close(copy)",
            "copy = -1", '"trace.degraded"', "traceFD = copy", 'check.fail stage=%s rc=2', "return 2;")
    main = launcher.split("int main(", 1)[1]
    ordered(main, '"--delete-artifact"', "if (!deleting)", "begin_trace();", "geteuid() != 0 || getegid() != 0",
            '"identity.fail rc=1"', "return 1;", '"identity.ok"', 'getenv("VZ_STORAGE_ROOT")',
            "if (deleting)", "argc != 8", "VZ_RESTORE_MEMORY_BYTES", "AT_SYMLINK_NOFOLLOW",
            "O_APPEND | O_NOFOLLOW", "info.st_nlink != 1", "preserve_trace();",
            "dup2(log, STDOUT_FILENO)", "dup2(log, STDERR_FILENO)", 'check_failure("redirect", errno)',
            "setlinebuf(stderr)", '"log.ready"', 'setenv("VZ_DEBUG_LOGGING"', '"supervise.begin"',
            "supervise_restore(tool, args, &startupExit)", '"supervise.end rc=%d err=%d"', "close(traceFD)",
            r"INSTALL_FAILED\tinstaller: %s", "return error ? 1 : 0;")
    if list(dict.fromkeys(re.findall(r'return check_failure\("([a-z]+)"', main))) != CHECKS:
        raise AssertionError("incomplete preflight diagnostics")
    ordered(supervisor, "stopping || (n > 0 && fds[0].revents)", "POLLIN | POLLHUP", "POLLERR | POLLNVAL",
            'stopping ? "signal"', 'input ? "stdin" : "control"',
            '"stop stage=%s err=ECANCELED"', "return ECANCELED;", "static int wait_ready(",
            "5000000000ULL", '"mux.ready"', '"mux.socket"', "probe_mux(control, deadline)",
            '"mux.probe"', '"mux.ready", ETIMEDOUT', "static int run_session(", "check_control(-1",
            "start_mux(", '"mux.start"', 'unsetenv("VZ_PAIR_ROOT")', '"mux.start child=%d"', "wait_ready(",
            "INSTALL_USBMUX_READY", '"mux.ready child=%d"', "start_installer(", '"installer.spawn"',
            "INSTALL_LAUNCHED", '"installer.start child=%d"', "waitpid(installer,",
            "WIFEXITED(status)", '"installer.wait child=%d exit=%d"', "WIFSIGNALED(status)",
            '"installer.wait child=%d sig=%d"', "kill(-installer, SIGKILL)", "error = EIO",
            "check_control(control, 100, 0)", '"mux.live"', "terminate_child(installer, true)",
            "close(control)", "terminate_child(mux, false)", "INSTALL_RESTORE_STOPPED",
            "LOCK_EX | LOCK_NB", "clear_sockets(dir)", "run_session(dir, tool, args, startupExit)",
            "int cleanup = clear_sockets(dir)", '"supervisor.cleanup"', "if (!error)", "error = cleanup")
    for call in re.findall(r'(?:VZHostLauncherEvent|launcher_event)\(([^;]+)\);', flow + launcher + supervisor):
        if re.search(r'argv|[Pp]ath|strerror|[Uu][Rr][Ll]\.|getenv|[Bb][Uu][Ii][Dd]|INSTALL_|[Pp]air|\.description', call):
            raise AssertionError(f"unexpected trace argument: {call}")


class SourceTests(unittest.TestCase):
    def test_current(self):
        check_sources(APP, ENV, LAUNCHER, SUPERVISOR)
        ordered(DIAGNOSTICS, "8ULL << 20", "size - limit", "!data.length", '@"VirtualMac.log"')
        ordered(INSTALLER, r"INSTALL_FAILED\tstage=", "moveItemAtPath:gStagingBundlePath",
                r"INSTALL_SUCCEEDED\tbundle=", "exit(0)", "missing bundled MobileDevice USBMux route")

    def test_mutations(self):
        for i, token in [(0, 'if (![existing containsString:@"INSTALL_FAILED"])'),
                         (0, 'changed == process && WIFSIGNALED'), (0, '"cancel.request p=%d"'),
                         (0, '@"Failure": tail'), (1, "errno = saved"), (2, "info.st_nlink != 1"),
                         (2, "dup2(log, STDERR_FILENO)"), (2, "F_SETFD, FD_CLOEXEC"),
                         (3, "terminate_child(installer, true)"), (3, 'unsetenv("VZ_PAIR_ROOT")'),
                         (3, 'if (!error)\n            error = cleanup;')]:
            with self.subTest(token=token):
                bad = [APP, ENV, LAUNCHER, SUPERVISOR]
                self.assertIn(token, bad[i])
                bad[i] = bad[i].replace(token, "")
                with self.assertRaises(AssertionError):
                    check_sources(*bad)


# Independent reference decoder for synthetic acceptance cases. Each event has
# exactly one owner. Match child records inside the host's attempt window, even
# when the child writes entry before the host reports spawn success.
HOST_EVENTS = {"begin", "spawn.ok", "start.fail", "wait", "cancel.request", "cancel.cleanup", "complete"}
RECEIPT_EVENTS = {"receipt.sent", "receipt.unavailable", "receipt.fail"}
CHILD_EVENTS = RECEIPT_EVENTS | {
    "entry", "identity.ok", "identity.fail", "check.fail", "log.ready", "supervise.begin",
    "mux.start", "mux.gate", "mux.control", "mux.ready", "mux.wait", "mux.reason", "mux.diag", "mux.startup", "mux.probe",
    "installer.start", "installer.wait", "stop", "fail",
    "supervise.end", "trace.degraded",
}


def classify(lines, attempt="A"):
    host, children, damaged = {}, [], []
    for i, line in enumerate(lines):
        if not line.startswith("LCH1 "):
            continue
        pairs = line.split()[1:]
        if not all(re.fullmatch(r"[a-z]+=[a-zA-Z0-9_.-]+", pair) for pair in pairs):
            damaged.append(i)
            continue
        row = dict(pair.split("=") for pair in pairs)
        event = row.get("ev")
        if (len(row) != len(pairs) or event not in (HOST_EVENTS if "a" in row else CHILD_EVENTS)
                or (event in {"start.fail", "check.fail", "fail", "stop", "receipt.fail", "receipt.unavailable"}
                    and "stage" not in row)
                or (event == "receipt.sent" and row.get("byte") != "E")
                or (event not in {"start.fail", "begin"} and not re.fullmatch(r"[1-9]\d*", row.get("p", "")))):
            damaged.append(i)
            continue
        row["index"] = i
        if "a" not in row:
            children.append(row)
        elif row["a"] == attempt:
            if event in host:
                return "conflict"
            host[event] = row

    begin, spawn, wait = (host.get(key) for key in ("begin", "spawn.ok", "wait"))
    if "start.fail" in host:
        return "conflict" if spawn or wait else "start." + host["start.fail"]["stage"]
    if not wait:
        return "incomplete"
    pid, end = wait["p"], wait["index"]
    if spawn and (spawn["p"] != pid or spawn["index"] >= end):
        return "conflict"
    if begin and begin["index"] >= (spawn or wait)["index"]:
        return "conflict"
    if wait.get("wait") != pid:
        return "wait.error"
    start = (begin or spawn or wait)["index"]
    rows = [row for row in children if row["p"] == pid and start < row["index"] < end]
    if "sig" in wait:
        if "exit" in wait:
            return "conflict"
        where = "unknown"
        if any(row["ev"] == "entry" for row in rows):
            where = "entry"
        elif rows and all(row["ev"] in RECEIPT_EVENTS for row in rows):
            where = "receipt"
        elif rows:
            where = "later"
        elif begin and spawn and begin.get("sink") == "ok" and not any(start < i < end for i in damaged):
            where = "no-record"
        return f"signal.{wait['sig']}.{where}"

    rc, prior = wait.get("exit"), wait.get("prior")
    if rc is None:
        return "wait.other"

    def position(event):
        row = host.get(event)
        return row["index"] if row and row["p"] == pid else -1

    request, cleanup, done = map(position, ("cancel.request", "cancel.cleanup", "complete"))
    if done >= 0 and (done <= end or cleanup >= 0 or rc != "0" or prior not in ("success", "unreadable")):
        return "conflict"
    if prior == "both" or (prior == "failure" and rc == "0"):
        return "conflict"
    if prior == "success":
        if rc != "0" or cleanup >= 0 or any(
                row["ev"] in ("stop", "fail", "identity.fail", "check.fail") or
                (row["ev"] == "installer.wait" and row.get("exit") != "0") for row in rows):
            return "conflict"
        return "success" if done >= 0 else "pending"
    for row in rows:
        event = row["ev"]
        if event == "identity.fail" and rc == "1":
            return "identity"
        if event == "check.fail" and rc == "2":
            return "check." + row["stage"]
        if event == "stop":
            if (row["stage"] == "stdin" and rc == "1" and row.get("err") == "ECANCELED"
                    and start < request < row["index"] < end < cleanup):
                return "user.cancel"
            return "stop." + row["stage"]
        if event == "fail":
            return row["stage"]
        if event == "installer.wait" and row.get("exit") != "0":
            return "installer.signal" if "sig" in row else "installer.exit." + row.get("exit", "unknown")
    if request >= 0 and cleanup >= 0:
        return "host.cancel.unconfirmed"
    if rc == "0" and prior == "none":
        return "missing.result"
    return f"exit.{rc}.unknown"


def prior_result(data):
    if data is None or (data and not data.endswith(b"\n")):
        return "unreadable", None
    try:
        rows = data.decode("utf8").splitlines()
    except UnicodeDecodeError:
        return "unreadable", None
    good = any(re.match(r"INSTALL_SUCCEEDED\tbundle=.+", row) for row in rows)
    first = next((row.split("\t", 1)[1] for row in rows if row.startswith("INSTALL_FAILED\t")), None)
    kind = None
    if first is not None:
        if first.startswith("stage="):
            kind = "installer"
        elif first == "missing bundled MobileDevice USBMux route":
            kind = "route"
        elif first.startswith("installer: "):
            kind = "supervisor"
        else:
            kind = "other"
    return ("both" if good and kind else "success" if good else "failure" if kind else "none"), kind


def pack(*lines):
    return b"".join(line.encode("ascii") + b"\n" for line in lines)


def read_event(data):
    body = data[-LIMIT:]
    if len(body) == LIMIT:
        body = body.partition(b"\n")[2]  # possibly partial first line
    return classify([line.decode("ascii", errors="replace") for line in body.split(b"\n")[:-1]])



def host(event, fields=""):
    return f"LCH1 a=A ev={event} {fields}".rstrip()


def child(event, fields=""):
    return f"LCH1 p=77 ev={event} {fields}".rstrip()


def wait(rc=1, prior="none", sig=None):
    status = f"exit={rc}" if sig is None else f"sig={sig}"
    return host("wait", f"p=77 wait=77 prior={prior} {status}")


begin = host("begin", "sink=ok")
spawn = host("spawn.ok", "p=77")
entry = child("entry")
ok = [entry, child("identity.ok"), child("log.ready"), child("supervise.begin")]
ready = ok + [child("mux.start", "child=78"), child("mux.ready", "child=78"),
              child("installer.start", "child=79")]
cancel = host("cancel.request", "p=77")
cleanup = host("cancel.cleanup", "p=77")
complete = host("complete", "p=77")
stop = child("stop", "stage=stdin err=ECANCELED")
early = child("fail", "stage=mux.probe err=71")


def trial(events=(), result=None, after=()):
    return [begin, spawn, *events, result or wait(), *after]


def cases():
    for s in ('attempt', 'pipe', 'fcntl', 'actions', 'spawn'):
        yield ('start.' + s, [begin, host('start.fail', 'stage=' + s + ' err=13')])
    yield ('signal.9.no-record', trial([], wait(sig=9)))
    yield ('signal.9.entry', [begin, entry, spawn, wait(sig=9)])
    yield ('signal.9.later', trial([child('identity.ok')], wait(sig=9)))
    yield ('signal.9.unknown', [spawn, wait(sig=9)])
    yield ('signal.9.unknown', [host('begin', 'sink=unknown'), spawn, wait(sig=9)])
    yield ('signal.9.no-record', [entry, begin, spawn, 'LCH1 p=78 ev=entry', wait(sig=9)])
    yield ('identity', trial([entry, child('identity.fail', 'rc=1')]))
    for stage in CHECKS:
        events = ok[:(3 if stage in ('env', 'tool') else 2)] + [child('check.fail', 'stage=' + stage + ' rc=2')]
        yield ('check.' + stage, trial(events, wait(2)))
    errors = [
        ('supervisor.lock', 'EWOULDBLOCK'),
        ('mux.start', 'ENOENT'),
        ('mux.ready', 'ETIMEDOUT'),
        ('mux.socket', 'EPERM'),
        ('mux.probe', 'EPROTO'),
        ('mux.live', 'EPIPE'),
        ('installer.spawn', 'ENOENT'), ('supervisor.cleanup', 'EIO')]
    for stage, err in errors:
        session = ready if stage == 'mux.live' else ok
        yield (stage, trial(session + [child('fail', f'stage={stage} err={err}')], wait(1, 'failure')))
    yield ('installer.exit.2', trial(ready + [child('installer.wait', 'child=79 exit=2')], wait(1, 'failure')))
    yield ('installer.signal', trial(ready + [child('installer.wait', 'child=79 sig=9')], wait(1, 'failure')))
    yield ('success', trial(ready + [child('installer.wait', 'child=79 exit=0')], wait(0, 'success'), [complete]))
    yield ('user.cancel', trial(ok + [cancel, child('stop', 'stage=stdin err=ECANCELED')], wait(1, 'failure'), [cleanup]))
    yield ('stop.stdin', trial(ok + [child('stop', 'stage=stdin err=ECANCELED')]))
    yield ('stop.signal', trial(ready + [child('stop', 'stage=signal err=ECANCELED')]))
    yield ('success', trial(ready + [cancel, child('installer.wait', 'child=79 exit=0')], wait(0, 'success'), [complete]))
    later = child('fail', 'stage=supervisor.cleanup err=1')
    yield ('mux.probe', trial(ok + [early, cancel, later], wait(1, 'failure'), [cleanup]))
    yield ('host.cancel.unconfirmed', trial([cancel], wait(), [cleanup]))
    yield ('missing.result', trial(ready, wait(0)))
    yield ('conflict', trial(ready, wait(1, 'success'), [complete]))
    yield ('conflict', trial(ready, wait(0, 'both'), [complete]))
    yield ('wait.error', trial(ok, host('wait', 'p=77 wait=-1 err=ECHILD')))
    yield ('exit.1.unknown', trial())
    yield ('exit.2.unknown', trial([], wait(2)))
    yield ('incomplete', [begin, spawn, entry])
    yield ('incomplete', [])


def edge_cases():
    yield ('cancel-request-after-wait', 'stop.stdin', trial(ok + [stop], wait(1, 'failure'), [cancel, cleanup]))
    yield ('cancel-request-after-stop', 'stop.stdin', trial(ok + [stop, cancel], wait(1, 'failure'), [cleanup]))
    yield ('begin-lost-entry-after-spawn', 'signal.9.entry', [spawn, entry, wait(sig=9)])
    yield ('begin-spawn-lost-with-wait', 'signal.9.unknown', [wait(sig=9)])
    yield ('truncated-event', 'signal.9.unknown', trial(['LCH1 p=77 ev=ent'], wait(sig=9)))
    yield ('partial-detached', 'signal.9.unknown', trial(['LCH1 p=77 ev'], wait(sig=9)))
    yield ('dual-status', 'conflict', trial(ok, wait(1) + ' sig=9'))
    yield ('success-before-finalize', 'pending', trial(ready, wait(0, 'success')))
    yield ('prior-mux-failure', 'conflict', trial(ok + [early], wait(0, 'success'), [complete]))
    previous = [line.replace('a=A', 'a=B') for line in trial([entry])]
    yield ('different-attempt-same-pid', 'signal.9.no-record', previous + trial([], wait(sig=9)))
    yield ('different-pid-cancel', 'stop.stdin', trial(ok + [cancel.replace('77', '78'), stop], wait(1, 'failure'), [cleanup]))
    yield ('complete-without-marker', 'conflict', trial(ready, wait(0, 'none'), [complete]))
    yield ('actual-cancel', 'user.cancel', trial(ok + [cancel, stop], wait(1, 'failure'), [cleanup]))
    yield ('success-with-late-request', 'success', trial(ready, wait(0, 'success'), [cancel, complete]))
    yield ('both-markers', 'conflict', trial(ready, wait(0, 'both'), [complete]))
    yield ('mux-failure-before-cancel', 'mux.probe', trial(ok + [early, cancel], wait(1, 'failure'), [cleanup]))
    yield ('exit-cleanup-coexist', 'conflict', trial(ready + [cancel], wait(0, 'success'), [cleanup, complete]))
    yield ('missing-mux-stage', 'exit.1.unknown', trial(ok + [child('fail')], wait(1, 'failure')))


def wire_cases():
    pad = b'X' * LIMIT + b'\n'
    e = wait(sig=9)
    return [
        (pack(begin, spawn, entry) + pad + pack(e), 'signal.9.unknown'),
        (pack(begin) + pad + pack(spawn, entry, e), 'signal.9.entry'),
        (pad + pack(begin, spawn, e), 'signal.9.no-record'),
        (pad + pack(begin, entry, spawn, e), 'signal.9.entry'),
        (pack(begin, spawn, entry, e)[:-1], 'incomplete'),
        (pack(begin, spawn) + b'LCH1 p=77 ev=\xff\n' + pack(e), 'signal.9.unknown'),
        (pack(begin, spawn) + b'unrelated \xc3\n' + pack(entry, e), 'signal.9.entry'),
        (pack(begin, spawn, entry, wait(1, 'failure')) + pack(begin.replace('A', 'B'), spawn.replace('A', 'B'), e.replace('A', 'B')), 'exit.1.unknown'),
        (pack(begin, spawn, cancel, stop, wait(1, 'failure'), cleanup), 'user.cancel'),
        (pack(begin, spawn, stop, wait(1, 'failure'), cancel, cleanup), 'stop.stdin'),
        (pack(begin, spawn, wait(0, 'success'), complete), 'success'),
        (pack(begin, spawn, wait(0, 'both'), complete), 'conflict')]


def marker_cases():
    good = 'INSTALL_SUCCEEDED\tbundle=demo.bundle'
    fail = 'INSTALL_FAILED\tstage=install\terror=example'
    mux = 'INSTALL_FAILED\tmissing bundled MobileDevice USBMux route'
    wrap = 'INSTALL_FAILED\tinstaller: Input/output error'
    return [
        (None, ('unreadable', None)), (b'', ('none', None)), (b'\xff\n', ('unreadable', None)),
        (pack(good)[:-1], ('unreadable', None)), (pack(good), ('success', None)),
        (pack(fail, wrap), ('failure', 'installer')), (pack(mux, wrap), ('failure', 'route')),
        (pack(wrap), ('failure', 'supervisor')), (pack(fail, good), ('both', 'installer')),
        (pack('RESTORE_LOAD_BEGIN\tINSTALL_SUCCEEDED.ipsw'), ('none', None)),
        (pack('INSTALL_SUCCEEDED\tbundle=INSTALL_FAILED.bundle'), ('success', None)),
        (pack('INSTALL_FAILED\tstage=install\terror=INSTALL_SUCCEEDED'), ('failure', 'installer')),
        (pack('INSTALL_SUCCEEDED\tbundle='), ('none', None)), (pack('INSTALL_SUCCEEDED_X'), ('none', None))]


def check_receipt_sources(app, launcher, spawn, env):
    ordered(app, "static int VZProbeLauncherReceipt", '*probe = "send.failed"',
            'send(sender, "?", 1, MSG_DONTWAIT)', "if (n != 1)", "return n < 0 ? errno : EIO",
            '*probe = "recv.failed"', "recv(reader, &byte, 1, MSG_DONTWAIT)",
            "if (n != 1)", "return n < 0 ? errno : EIO", "if (byte != '?')",
            '*probe = "mismatch"', "return EIO", '*probe = "ok"', "return 0;")
    ordered(app, "static int VZAddLauncherReceipt", "socketpair(AF_UNIX, SOCK_STREAM",
            "pair[0] <= STDERR_FILENO || pair[1] <= STDERR_FILENO",
            "pair[0], F_SETFD, FD_CLOEXEC", "pair[1], F_SETFD, FD_CLOEXEC",
            "pair[0], F_SETFL, O_NONBLOCK", "pair[1], F_SETFL, O_NONBLOCK",
            "SO_NOSIGPIPE", "*error = VZProbeLauncherReceipt(pair[0], pair[1], probe);",
            "if (!*error)", "adddup2(actions, pair[1], pair[0])", "if (!*error)", "*sender = pair[1]",
            "return pair[0]", "close(pair[0])", "close(pair[1])", "return -1")
    ordered(app, 'if (!state && !record[@"State"]) return;', "if (state)", 'record[@"State"] = state',
            'record[@"UpdatedAt"]',
            "static BOOL VZValidLauncherReceipt", "if (count > 5)", "if (!bytes[i] ||",
            "static void VZRecordLauncherReceipt", "char bytes[7] = {0}",
            "recv(fd, bytes + count, sizeof(bytes) - 1 - count, MSG_DONTWAIT)",
            "close(fd)", 'changed != process) status = @"wait.error"', 'fd < 0) status = @"disabled"',
            '!VZValidLauncherReceipt(bytes, count)) status = @"conflict"',
            '!eof) status = count ? @"partial" : @"unknown"', 'count ? @"received" : @"empty"',
            'bytes[0] = 0', '@"Version": @2', '@"Attempt": attemptID', '@"PID": @(process)', '@"WaitPID": @(changed)',
            '@"HostProbe": [NSString stringWithUTF8String:probe]',
            '@"Prior": [NSString stringWithUTF8String:prior]', "if (changed != process)",
            'receipt[@"WaitError"] = @(waitError)', 'else if (signalCode)',
            'receipt[@"Signal"] = @(signalCode)', 'else if (exitCode >= 0)',
            'receipt[@"ExitCode"] = @(exitCode)',
            'VZWriteInstallationAttempt(attemptPath, nil, @{@"LauncherReceipt": receipt})',
            'printf("[VirtualMac] launcher receipt', "err=%d probe=%s", "error, probe);")
    flow = app[app.index("NSString *attemptID = NSUUID.UUID.UUIDString;"):]
    ordered(flow, 'const char *receiptProbe = "skipped"', "control[0], STDIN_FILENO",
            "receiptFD = VZAddLauncherReceipt(&actions, &receiptSender, &receiptError, &receiptProbe);",
            "VZSpawnBundledProcessWithReceipt(", "close(receiptSender)",
            "if (result && receiptFD >= 0)", "close(receiptFD)", '"spawn.ok p=%d"',
            "waitpid(process,", "VZLauncherPriorResult(existing,", '"wait p=%d wait=%d sig=',
            "VZRecordLauncherReceipt(attemptID, attemptPath, process, changed, receiptFD, receiptError,",
            "waitError, exitCode, signalCode, prior, receiptProbe)",
            r"INSTALL_FAILED\tlauncher exited", "self.installationProcess = 0", '"cancel.cleanup')
    ordered(spawn, "VZSpawnBundledProcessWithReceipt(pid, process, actions, argv, -1)",
            "sizeof(keys[0]) + 2", "process == VZInstallLauncher && receiptFD > STDERR_FILENO",
            'VZ_RECEIPT_ENV "=%d"', "envp[used] = receipt;", "posix_spawn(pid, path, actions,")
    if 'getenv(VZ_RECEIPT_ENV)' in spawn or 'setenv(VZ_RECEIPT_ENV' in app:
        raise AssertionError("receipt must be per spawn")
    ordered(env, "written = write(fd, line, count) == (ssize_t)count", "errno = saved", "return written")
    ordered(launcher, "static void receipt_byte", "if (receiptFD >= 0)",
            "send(receiptFD, &event, 1, MSG_DONTWAIT)", "if (n != 1)",
            "int error = n < 0 ? errno : EIO", "close_receipt();",
            'launcher_event("receipt.fail stage=send byte=%c err=%d", event, error)',
            "else if (event == 'E')", 'launcher_event("receipt.sent byte=E")', "errno = saved",
            "static void begin_receipt", "getenv(VZ_RECEIPT_ENV)", "if (!value)",
            'launcher_event("receipt.unavailable stage=env")', "fd > STDERR_FILENO",
            "unsetenv(VZ_RECEIPT_ENV)", "if (!valid)", "receipt.fail stage=parse",
            "fcntl(receiptFD, F_SETFD, FD_CLOEXEC)", "receipt.fail stage=fcntl", "close_receipt()",
            "getsockopt(receiptFD, SOL_SOCKET, SO_NOSIGPIPE", "receipt.fail stage=getsockopt",
            "close_receipt()", "if (!noPipe)", "receipt.fail stage=nosigpipe", "close_receipt()",
            "receipt_byte('E')", "errno = saved",
            "int written = VZWriteLauncherEvent", "return written",
            "static char begin_trace", "char result = 'D'", """result = launcher_event("entry") ? 'W' : 'F'""",
            "errno = saved", "return result",
            "static int check_failure", "receipt_byte('P')", "int main(",
            '"--delete-artifact"', "if (!deleting) {", "char entry = begin_trace();", "begin_receipt();",
            "receipt_byte(entry);",
            "geteuid()", "receipt_byte('J')", "return 1", "receipt_byte('I')",
            "dup2(log, STDERR_FILENO)", "receipt_byte('L')", "receipt_byte('S')",
            "close_receipt();", "supervise_restore(tool, args, &startupExit)")


class ReceiptTests(unittest.TestCase):
    def test_wiring(self):
        check_receipt_sources(APP, LAUNCHER, SPAWN, ENV)

    def test_regressions(self):
        originals = [APP, LAUNCHER, SPAWN, ENV]
        for index, token in [(0, "pair[1], F_SETFD, FD_CLOEXEC"), (0, "SO_NOSIGPIPE"),
                             (0, "adddup2(actions, pair[1], pair[0])"), (0, "close(receiptSender)"),
                             (0, "close(receiptFD)"), (0, "if (!bytes[i] ||"),
                             (0, "VZWriteInstallationAttempt(attemptPath, nil,"),
                             (0, 'receipt[@"Signal"] = @(signalCode)'), (0, "else if (exitCode >= 0)"),
                             (1, "unsetenv(VZ_RECEIPT_ENV)"), (1, "receipt_byte('E')"),
                             (1, "MSG_DONTWAIT"), (1, "close_receipt();"),
                             (2, "receiptFD > STDERR_FILENO"), (3, "== (ssize_t)count"),
                             (0, 'send(sender, "?", 1, MSG_DONTWAIT)'), (0, "if (byte != '?')"),
                             (0, "recv(reader, &byte, 1, MSG_DONTWAIT)"), (0, "if (!*error)"),
                             (0, "VZProbeLauncherReceipt(pair[0], pair[1], probe)"), (0, '@"HostProbe"'),
                             (0, 'const char *receiptProbe = "skipped"'), (0, "probe=%s"),
                             (1, "char entry = begin_trace();"), (1, "receipt_byte(entry);"),
                             (1, "receipt.unavailable"), (1, "receipt.sent byte=E"),
                             *((1, "receipt.fail stage=" + s) for s in
                               ("parse", "fcntl", "getsockopt", "nosigpipe", "send"))]:
            with self.subTest(token=token):
                bad = originals.copy()
                self.assertIn(token, bad[index])
                bad[index] = bad[index].replace(token, "")
                with self.assertRaises(AssertionError):
                    check_receipt_sources(*bad)

    def test_transition_table(self):
        # Read the actual decoder's transitions and compare to all legitimate
        # prefixes, including death between any two writes.
        body = APP.split("static BOOL VZValidLauncherReceipt", 1)[1].split("\n}", 1)[0]
        transitions = {}
        for cases_text, allowed in re.findall(r'((?:case [^:]+: )+)allowed = "([A-Z]+)";', body):
            for key in re.findall(r"case (0|'[A-Z]'):", cases_text):
                transitions[key.strip("'")] = allowed
        self.assertEqual(set(transitions), set("0EWDIFL"))
        valid = {""}
        for trace, tail in product("WDF", ("J", "IP", "ILP", "ILS")):
            seq = "E" + trace + tail
            valid.update(seq[:n] for n in range(1, len(seq) + 1))
        self.assertEqual(len(valid), 23)

        def accepts(seq):
            last = "0"
            for event in seq:
                if event not in transitions.get(last, ""):
                    return False
                last = event
            return len(seq) <= 5

        for n in range(6):
            for seq in product("EWDFIJLSP", repeat=n):
                self.assertEqual(accepts(seq), "".join(seq) in valid, seq)
        for seq in ("E\0", "EWX", "EWILSS", "W", "EWIJP", "?", "?E", "E?"):
            self.assertFalse(accepts(seq))

    def test_probe_isolation(self):
        # Exercise handoff to a Python writer, not the iPadOS spawn actions.
        # Windows socketpair emulates the transport over TCP. Keep this test
        # offline with an anonymous pipe there and a Unix socketpair on POSIX.
        marker, = re.findall(r'send\(sender, "(.)", 1, MSG_DONTWAIT\)', APP)
        for events in (b"", b"E", b"EW", b"EDJ", b"EFIP", b"EWILP", b"EWILS"):
            if os.name == "nt":
                r, w = os.pipe()
            else:
                left, right = socket.socketpair(socket.AF_UNIX)
                r, w = left.detach(), right.detach()
            with self.subTest(events=events), os.fdopen(r, "rb", buffering=0) as reader:
                with os.fdopen(w, "wb", buffering=0) as sender:
                    self.assertEqual(sender.write(marker.encode("ascii")), 1)
                    self.assertEqual(reader.read(1), b"?")
                    subprocess.run([sys.executable, "-I", "-B", "-S", "-c",
                                    "import sys; sys.stdout.buffer.write(sys.argv[1].encode('ascii'))",
                                    events.decode("ascii")], stdout=sender, check=True, timeout=10)
                self.assertEqual(reader.read(), events)

    def test_receipt_diagnostics(self):
        # Use the actual launcher formats. These describe telemetry failures,
        # never an installer error, a user action or a successful host read.
        formats = re.findall(r'launcher_event\("(receipt\.[^"]+)"', LAUNCHER)
        self.assertEqual(len(formats), 7)
        for fmt in formats:
            args = ("E", 32) if "%c" in fmt else (9,) if "%d" in fmt else ()
            line = child(fmt % args)
            with self.subTest(event=line):
                self.assertEqual(classify([begin, entry, line, spawn, wait(sig=9)]), "signal.9.entry")
                self.assertEqual(classify(trial([line], wait(sig=9))), "signal.9.receipt")
                self.assertEqual(classify(trial([line.replace("p=77", "p=78")], wait(sig=9))),
                                 "signal.9.no-record")
                self.assertEqual(classify([line, begin, spawn, wait(sig=9), line]), "signal.9.no-record")
                self.assertEqual(classify(trial([entry, line, child("identity.fail", "rc=1")])), "identity")
                self.assertEqual(classify(trial([entry, line, early], wait(1, "failure"))), "mux.probe")
                self.assertEqual(classify(trial([entry, line, cancel, stop], wait(), [cleanup])), "user.cancel")
                self.assertEqual(classify(trial([entry, line], wait(0, "success"), [complete])), "success")
        for damaged in ("receipt.sent", "receipt.sent byte=W", "receipt.fail", "receipt.unavailable"):
            self.assertEqual(classify(trial([child(damaged)], wait(sig=9))), "signal.9.unknown")

    def test_existing_outcomes(self):
        for item in [*cases(), *edge_cases()]:
            expected, lines = item[-2:]
            idx = next((i + 1 for i, line in enumerate(lines) if "ev=wait" in line), len(lines))
            for status in ("disabled", "unknown", "empty", "partial", "received", "conflict", "wait.error"):
                summary = f"[VirtualMac] launcher receipt a=A p=77 state={status} events=- err=0"
                self.assertEqual(classify([*lines[:idx], summary, *lines[idx:]]), expected)


def mux_receipt(data, error=0):
    """Decode the main portion of the local arm64 receipt."""
    if not data:
        return ("unknown" if error else "unobserved", "unknown")
    if data[0] != ord("E"):
        return "unknown", "unknown"
    if not error and len(data) == 17:
        tag, err, written, expected = struct.unpack("<4i", data[1:])
        if err >= 0 and 0 <= expected < 96:
            if tag == ord("W") and not err and written == expected > 0:
                return "seen", "W"
            if tag == ord("D") and written == expected == 0:
                return "seen", "D"
            if tag == ord("F") and err and (written == expected == 0 or
                                            expected > 0 and -1 <= written < expected):
                return "seen", "F"
    return "seen", "unknown"


def mux_stages(data, error=0):
    """Decode only a leading constructor marker and its optional single-byte outcome."""
    prefix = re.match(rb"P([WDF])?", data)
    entry, log = mux_receipt(data[prefix.end():] if prefix else data, error)
    if prefix:
        return "seen", (prefix[1] or b"unknown").decode(), entry, log
    return ("unknown" if entry == "unknown" else "unobserved"), "unknown", entry, log


def mux_sender(data):
    """Read only the PID from a complete flat OS_REASON signal payload."""
    if len(data) > 5120 or len(data) < 32 or len(data) % 16:
        return None
    pid = None
    offset = 0
    while offset < len(data):
        kind, size, _ = struct.unpack_from("<IIQ", data, offset)
        offset += 16
        if size % 16 or size > len(data) - offset:
            return None
        if offset == 16:
            if (kind, size) != (0x53A20900, 0):
                return None
        elif kind == 0xF19158ED:
            return pid if not size and offset == len(data) else None
        elif kind == 0x36:
            if size != 16 or pid is not None:
                return None
            pid, = struct.unpack_from("<i", data, offset)
            if pid < 0:
                return None
        elif kind != 0x37:
            return None
        offset += size
    return None


class MuxTests(unittest.TestCase):
    def test_independent_receipt(self):
        ordered(SUPERVISOR, "static int prepare_receipt(", "socketpair(AF_UNIX, SOCK_STREAM",
                "ends[0], F_SETFD, FD_CLOEXEC", "ends[1], F_SETFD, FD_CLOEXEC",
                "SO_NOSIGPIPE", 'send(ends[1], "?", 1, MSG_DONTWAIT)',
                "recv(ends[0], &test, 1, MSG_DONTWAIT)", "adddup2(actions, ends[1], ends[0])",
                "static void finish_receipt(", "MSG_DONTWAIT", "close(fd)", "valid_entry_result(",
                "pair[1], STDIN_FILENO", "prepare_receipt(&actions, ends)", "args[1] = number",
                "posix_spawn(child, path,", "close(ends[1])", "error && ends[0] >= 0",
                "static int run_session(", "wait_ready(control, dir, mux)", "finish_receipt(mux, receipt)",
                "receipt = -1", "start_installer(", "terminate_child(mux, false)",
                "finish_receipt(mux, receipt)")
        ordered(MUX, "result.written = (int)write(", "result.written == n", "result.outcome = 'W'",
                "result.written < 0 ? errno : EIO", "static int send_entry(",
                'send(fd, "E", 1, MSG_DONTWAIT)', "signal(SIGPIPE, SIG_IGN)",
                "send_entry(argc, argv)", 'mux_event("entry", 0)', "send(receipt, &result,",
                "MSG_DONTWAIT", "close(receipt)", 'VZOpenLog("vz-usbmuxd.log"')

    def test_receipt_outcomes(self):
        self.assertEqual(mux_receipt(b""), ("unobserved", "unknown"))
        self.assertEqual(mux_receipt(b"", 35), ("unknown", "unknown"))
        self.assertEqual(mux_receipt(b"R"), ("unknown", "unknown"))
        for tag, err, n, size in [("D", 0, 0, 0), ("D", 9, 0, 0), ("F", 5, 4, 32),
                                  ("F", 28, -1, 32), ("F", 84, 0, 0), ("W", 0, 32, 32)]:
            wire = b"E" + struct.pack("<4i", ord(tag), err, n, size)
            self.assertEqual(mux_receipt(wire), ("seen", tag))
            for end in range(1, len(wire)):
                self.assertEqual(mux_receipt(wire[:end]), ("seen", "unknown"))
            self.assertEqual(mux_receipt(wire + b"x"), ("seen", "unknown"))
            self.assertEqual(mux_receipt(wire, 35), ("seen", "unknown"))
        for tag, err, n, size in [("W", 0, 4, 32), ("D", 0, 2, 0), ("F", 0, -1, 32),
                                  ("F", 5, 32, 32), ("W", 0, 96, 96), ("?", 0, 0, 0)]:
            wire = b"E" + struct.pack("<4i", ord(tag), err, n, size)
            self.assertEqual(mux_receipt(wire), ("seen", "unknown"))

    def test_reason_before_reap(self):
        ordered(SUPERVISOR, "MuxReasonInfo = 24, MuxReasonBasic = 25, MuxReasonSignal = 2",
                "sizeof(MuxBasic) == 24 && sizeof(MuxDetail) == 32",
                "0x53A20900u", "0xF19158EDu", "0x36u", "size != 16", "0x37u",
                "static void record_reason(pid_t pid, MuxPidInfo query)", "query(pid, MuxReasonBasic,",
                "ENOSYS", "stage=basic err=", "stage=basic ns=", "basic.ns != MuxReasonSignal",
                "basic.code != SIGKILL", "basic.size > sizeof(data)", "query(pid, MuxReasonInfo,",
                "memcmp(&detail.basic, &basic", "signal_sender(data, basic.size)",
                "stage=detail err=", "stage=detail sender=", "static bool reap_child(",
                'muxPhase && !strcmp(muxPhase, "before")', "waitid(P_PID, (id_t)pid, &info,",
                "WEXITED | WNOWAIT | WNOHANG", "errno == EINTR", "peekError = errno",
                "!info.si_pid", "return false;", "info.si_pid != pid", "peekError = EPROTO;",
                "else {", "int saved = errno;", 'dlsym(RTLD_DEFAULT, "proc_pidinfo")',
                "record_reason(pid, query);", "record_exit_note(pid, query);", "errno = saved;",
                "waitpid(pid, &status, options)", "stage=peek err=", "waitError == ECHILD")
        self.assertEqual(SUPERVISOR.count("record_reason(pid, query);"), 1)
        self.assertEqual(SUPERVISOR.count("record_exit_note(pid, query);"), 1)
        self.assertEqual(SUPERVISOR.count("waitpid(pid,"), 1)

    def test_exit_note_query(self):
        self.assertIn("#include <sys/event.h>", SUPERVISOR)
        self.assertIn("MuxNoteExit = 21,", SUPERVISOR)
        note = SUPERVISOR.split("static void record_exit_note(", 1)[1].split("\n}", 1)[0]
        ordered(note, "uint32_t flags = 0;", "errno = 0;",
                "query ? query(pid, MuxNoteExit, NOTE_EXIT_DETAIL, &flags, sizeof(flags)) : 0",
                "count != (int)sizeof(flags)", "!query ? ENOSYS", "count <= 0 && errno ? errno : EPROTO",
                '"mux.reason child=%d stage=note err=%d", pid, error', "return;",
                "stage=note flags=0x%08x memory=%d cserror=%d decryptfail=%d",
                "(unsigned)flags", "!!(flags & NOTE_EXIT_MEMORY)", "!!(flags & NOTE_EXIT_CSERROR)",
                "!!(flags & NOTE_EXIT_DECRYPTFAIL)")
        self.assertEqual(note.count("query("), 1)
        self.assertNotRegex(note, r"\b(?:kill|waitid|waitpid|sleep|usleep|write|send)\(")
        self.assertIn("record_reason(pid, query);\n            record_exit_note(pid, query);", SUPERVISOR)

    def test_exit_note_replay(self):
        # Render the C producer formats with XNU 8792.61.2 sys/event.h masks.
        success, = re.findall(r'launcher_event\("(mux\.reason child=%d stage=note flags=[^"]+)"', SUPERVISOR)
        failure, = re.findall(r'launcher_event\("(mux\.reason child=%d stage=note err=%d)"', SUPERVISOR)
        notes = [failure % (78, error) for error in (1, 2, 13, 38, 78, 100)]
        for flags in (0, 0x10000, 0x20000, 0x40000, 0x70000, 0x80020000, 0x20020000, 0x80000000):
            bits = tuple(int(bool(flags & mask)) for mask in (0x20000, 0x40000, 0x10000))
            note = success % (78, flags, *bits)
            self.assertIn(f"flags=0x{flags:08x}", note)
            self.assertTrue(note.endswith("memory=%d cserror=%d decryptfail=%d" % bits))
            notes.append(note)
        for note in notes:
            with self.subTest(note=note):
                evidence = child(note)
                self.assertLess(len(pack(evidence)), 256)
                events = ok + [child("mux.start child=78"), child("mux.control stage=poll flags=17 err=32"),
                               child("fail stage=mux.ready err=32"), child("mux.reason child=78 stage=basic err=2"),
                               evidence, child("mux.wait child=78 phase=before sig=9"),
                               child("mux.diag child=78 probe=ok entry=unobserved log=unknown err=0")]
                self.assertEqual(read_event(pack(*trial(events, wait(1, "failure")))), "mux.ready")
                self.assertEqual(classify(trial(ready + [cancel, stop, evidence], wait(), [cleanup])), "user.cancel")
                self.assertEqual(classify(trial(ready + [evidence], wait(0, "success"), [complete])), "success")

    def test_mux_premain_marker(self):
        ordered(MUX, "static MuxEntryResult mux_event(", "errno = saved;",
                "static int receipt_fd(", "argc != 2", "strtol(", "value <= STDERR_FILENO",
                "value > INT_MAX", "__attribute__((constructor))", "static void record_before_main(int argc,",
                "int saved = errno;", "receipt_fd(argc, argv)", "fd >= 0", "getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE",
                "noPipe &&", 'send(fd, "P", 1, MSG_DONTWAIT) == 1', 'mux_event("premain", 0);',
                "if (marked)", "result.outcome", "send(fd, &outcome, 1, MSG_DONTWAIT)", "errno = saved;",
                "static int send_entry(", "receipt_fd(argc, argv)", 'send(fd, "E", 1, MSG_DONTWAIT)',
                "int main(", "send_entry(argc, argv)",
                'mux_event("entry", 0);')
        body = MUX.split("static void record_before_main(", 1)[1].split("\n}", 1)[0]
        self.assertNotRegex(body, r"STDIN_FILENO|close\(|signal\(|return\b|sleep\(|setsockopt\(")
        self.assertEqual(body.count("send("), 2)
        fmt, = re.findall(r'"(MUX1 p=%d stage=%s err=%d)\\n"', MUX)
        marker = fmt % (78, "premain", 0)
        self.assertEqual(prior_result(pack(marker)), ("none", None))
        self.assertEqual(prior_result(pack(marker, "INSTALL_FAILED\tinstaller: Broken pipe")),
                         ("failure", "supervisor"))
        self.assertEqual(mux_receipt(b""), ("unobserved", "unknown"))

    def test_mux_premain_decoder(self):
        ordered(SUPERVISOR, "static void finish_receipt(", "2 + 1 + sizeof(MuxEntryResult) + 1",
                "MSG_DONTWAIT", "close(fd)", "data[0] == 'P'", "premain && used > 1",
                "case 'W'", "case 'D'", "case 'F'", "used > offset", "data[offset] == 'E'",
                "!premain && !entry && (error || used)", "used == offset + 1 + sizeof(result)",
                "data + offset + 1", "valid_entry_result(", "premain=%s prelog=%s", "initState, prelog",
                "used != offset + (entry ? 1 : 0)", "EPROTO", "premain=%s prelog=%s", "initState, prelog",
                "probe=failed entry=unknown log=unknown err=%d premain=unknown prelog=unknown")
        unknown = ("unknown", "unknown")
        missing = ("unobserved", "unknown")
        self.assertEqual(mux_stages(b""), missing + missing)
        self.assertEqual(mux_stages(b"", 35), unknown + unknown)
        for legacy in (b"E", b"EP", b"EPWE", b"E\0"):
            for error in (0, 35):
                self.assertEqual(mux_stages(legacy, error), missing + ("seen", "unknown"))
        for bad in (b"W", b"RPE", b"\0PE", b"DP", b"F"):
            self.assertEqual(mux_stages(bad), unknown + unknown)
        for bad in (b"PPE", b"P?E", b"P\0E", b"PR"):
            self.assertEqual(mux_stages(bad), ("seen", "unknown") + unknown)
        for tag in (b"", b"W", b"D", b"F"):
            pre = ("seen", tag.decode() or "unknown")
            prefix = b"P" + tag
            self.assertEqual(mux_stages(prefix), pre + missing)
            self.assertEqual(mux_stages(prefix, 35), pre + unknown)
            self.assertEqual(mux_stages(prefix + b"?E"), pre + unknown)
            for outcome, err, n, size in [("W", 0, 32, 32), ("F", 28, -1, 32), ("D", 9, 0, 0)]:
                main = b"E" + struct.pack("<4i", ord(outcome), err, n, size)
                self.assertEqual(mux_stages(main), missing + ("seen", outcome))
                self.assertEqual(mux_stages(prefix + main), pre + ("seen", outcome))
                for end in range(1, len(main)):
                    self.assertEqual(mux_stages(prefix + main[:end]), pre + ("seen", "unknown"))
                self.assertEqual(mux_stages(prefix + main, 35), pre + ("seen", "unknown"))
                self.assertEqual(mux_stages(prefix + main + b"x"), pre + ("seen", "unknown"))

    def test_mux_premain_trace(self):
        formats = re.findall(r'"(mux\.diag child=%d [^"]+)"', SUPERVISOR)
        self.assertEqual(len(formats), 3)
        self.assertTrue(all(" premain=" in fmt and " prelog=" in fmt for fmt in formats))
        full, partial, failed = formats
        records = [failed % (78, 24)]
        for state, tag in (("seen", "W"), ("seen", "D"), ("seen", "F"),
                           ("seen", "unknown"), ("unobserved", "unknown"), ("unknown", "unknown")):
            records.append(partial % (78, "unobserved", 0, state, tag))
            records.append(full % (78, "F", 28, -1, 32, state, tag))
        for record in records:
            evidence = child(record)
            self.assertLess(len(pack(evidence)), 256)
            events = ok + [child("mux.start child=78"), child("fail stage=mux.ready err=32"),
                           child("mux.wait child=78 phase=before sig=9"), evidence]
            self.assertEqual(classify(trial(events, wait(1, "failure"))), "mux.ready")
            self.assertEqual(classify(trial(ready + [cancel, stop, evidence], wait(), [cleanup])), "user.cancel")
            self.assertEqual(classify(trial(ready + [evidence], wait(0, "success"), [complete])), "success")

    def test_startup_before_reap(self):
        ordered(SUPERVISOR, 'muxPhase && !strcmp(muxPhase, "before")', "info.si_pid != pid",
                "else {", "int saved = errno;", "record_exit_note(pid, query);",
                "record_mux_exec(pid, query);", "record_mux_usage(pid, spawn, observed);", "errno = saved;",
                "waitpid(pid, &status, options)")
        for call in ("record_mux_exec(pid, query);", "record_mux_usage(pid, spawn, observed);"):
            self.assertEqual(SUPERVISOR.count(call), 1)
        ordered(SUPERVISOR, "MuxShortBSDInfo = 13", "MuxExecFlag = 0x4000",
                "sizeof(MuxShortBSD) == 64", "offsetof(MuxShortBSD, flags) == 32",
                "static void record_mux_exec(", "errno = 0;",
                "query(pid, MuxShortBSDInfo, 1, &info, sizeof(info))", "count != (int)sizeof(info)",
                "info.pid != (uint32_t)pid", "info.ppid != (uint32_t)getpid()",
                "stage=bsd err=%d", "return;", "stage=bsd flags=0x%08x exec=%d",
                "!!(info.flags & MuxExecFlag)")
        ordered(SUPERVISOR, "static void record_mux_usage(", 'dlsym(RTLD_DEFAULT, "proc_pid_rusage")',
                "struct rusage_info_v0 usage = {0};", "errno = 0;",
                "query(pid, RUSAGE_INFO_V0,", "stage=usage user=%llu system=%llu pageins=%llu",
                "usage.ri_user_time", "usage.ri_system_time", "usage.ri_pageins",
                "return;", "stage=usage err=%d")
        for func in ("record_mux_exec", "record_mux_usage"):
            body = SUPERVISOR.split("static void " + func + "(", 1)[1].split("\n}", 1)[0]
            self.assertNotRegex(body, r"\b(?:waitid|waitpid|kill|sleep|usleep|write|send)\(|ri_uuid|\.comm\b")
            self.assertEqual(body.count("query("), 1)

    def test_mux_timing(self):
        self.assertIn("#include <mach/mach_time.h>", SUPERVISOR)
        ordered(SUPERVISOR, "static int start_mux(", "MuxSpawnTimes *spawn",
                "spawn->before = mach_absolute_time();", "posix_spawn(child, path,",
                "spawn->after = mach_absolute_time();", "posix_spawn_file_actions_destroy(",
                "static void record_mux_usage(", "query(pid, RUSAGE_INFO_V0,", "stage=usage user=",
                "stage=timing before=%llu after=%llu start=%llu end=%llu observed=%llu",
                "spawn->before", "spawn->after", "usage.ri_proc_start_abstime",
                "usage.ri_proc_exit_abstime", "(unsigned long long)observed", "return;", "stage=usage err=",
                "static bool reap_child(", "info.si_pid != pid", "else {", "int saved = errno;",
                "uint64_t observed = mach_absolute_time();", "record_reason(pid, query);",
                "record_mux_usage(pid, spawn, observed);", "errno = saved;", "waitpid(pid,",
                "static int run_session(", "MuxSpawnTimes spawn = {0};",
                "start_mux(&mux, &control, &receipt, &probeError, &spawn)",
                'reap_child(mux, WNOHANG, "before", &spawn, early)', "usleep(50000)",
                'reap_child(mux, WNOHANG, "before", &spawn, early)')

    def test_startup_exit_provenance(self):
        # Never forward waitid's prediction, ECHILD, an installer failure or a cleanup signal.
        ordered(SUPERVISOR, "static bool reap_child(", "waitpid(pid, &status, options)",
                "if (!muxPhase)", "if (done != pid)", "return waitError == ECHILD;",
                "WIFEXITED(status)", "WIFSIGNALED(status)", "return false;",
                'if (early && !strcmp(muxPhase, "before"))',
                "*early = (MuxStartupExit){ .child = pid, .status = status };")
        ordered(SUPERVISOR, "static int run_session(", "error = wait_ready(control, dir, mux);",
                "MuxStartupExit *early = error == EPIPE ? startupExit : NULL;",
                "start_installer(", "terminate_child(installer, true)",
                'reap_child(mux, WNOHANG, "before", &spawn, early)',
                "!reaped && error == EPIPE && !stopping", "usleep(50000)",
                'reap_child(mux, WNOHANG, "before", &spawn, early)', "close(control)",
                "terminate_child(mux, false)", "int supervise_restore(",
                "*startupExit = (MuxStartupExit){0};", "run_session(dir, tool, args, startupExit)")
        self.assertEqual(SUPERVISOR.count("*early = (MuxStartupExit)"), 1)
        self.assertIn('group ? NULL : "term", NULL, NULL)', SUPERVISOR)
        self.assertIn('group ? NULL : "kill", NULL, NULL)', SUPERVISOR)
        ordered(LAUNCHER, "supervise_restore(tool, args, &startupExit)", '"supervise.end rc=%d err=%d"',
                "error == EPIPE && startupExit.child > 0", "WIFSIGNALED(startupExit.status)",
                "WTERMSIG(startupExit.status)", "WEXITSTATUS(startupExit.status)",
                "else if (error)", r"INSTALL_FAILED\tinstaller: %s\n", "return error ? 1 : 0;")

    def test_startup_exit_failure_lines(self):
        formats = re.findall(r'"(INSTALL_FAILED\\tinstaller: USBMux [^"]+)\\n"', LAUNCHER)
        self.assertEqual(len(formats), 2)
        for fmt, args, token in [
                (formats[0], (1344, 9, " (SIGKILL)", "Broken pipe"), "signal=9 (SIGKILL)"),
                (formats[0], (1344, 15, "", "Broken pipe"), "signal=15"),
                (formats[1], (1344, 0, "Broken pipe"), "exit=0"),
                (formats[1], (1344, 1, "Broken pipe"), "exit=1")]:
            line = fmt.replace(r"\t", "\t") % args
            self.assertIn("pid=1344 " + token, line)
            self.assertIn("before cleanup", line)
            self.assertTrue(line.endswith("Broken pipe"))
            self.assertEqual(len(line.splitlines()), 1)
            self.assertEqual(prior_result(pack("INSTALL_RESTORE_STOPPED Broken pipe", line)),
                             ("failure", "supervisor"))

    def test_mux_hangup(self):
        body = SUPERVISOR.split("static void record_hangup(", 1)[1].split("\n}", 1)[0]
        ordered(body, "int saved = errno;", "uint64_t begin = mach_absolute_time();",
                "recv(control, &byte, 1, MSG_PEEK | MSG_DONTWAIT)",
                "int error = count < 0 ? errno : 0;", "uint64_t end = mach_absolute_time();",
                '"unknown"', '"eof"', "byte == 'R'", '"R"', '"other"',
                '"mux.startup child=%d stage=hangup pending=%s err=%d peekbegin=%llu peekend=%llu"',
                "child, pending, error", "(unsigned long long)begin", "(unsigned long long)end",
                "errno = saved;")
        self.assertEqual(body.count("recv("), 1)
        self.assertNotRegex(body, r"\b(?:read|send|write|close|sleep|usleep|poll)\(|\b(?:for|while)\s*\(")
        ordered(SUPERVISOR, "static int check_control(", "pid_t startingChild", "return ECANCELED;",
                "if (startingChild && fds[1].revents == POLLIN)", "read(mux, &ready, 1)",
                "if (startingChild && (fds[1].revents & POLLHUP)", "POLLERR | POLLNVAL",
                "record_hangup(startingChild, mux);", 'return control_failure("poll", fds[1].revents, EPIPE);',
                "static int wait_ready(int control, int dir, pid_t child)", "check_control(control, 100, child)",
                'report_failure("mux.ready", error)', "probe_mux(control, deadline)",
                "check_control(-1, 0, 0)", "wait_ready(control, dir, mux)", "check_control(control, 100, 0)")
        self.assertEqual(SUPERVISOR.count("record_hangup("), 2)

    def test_opt_in_mux_suspend(self):
        ordered(SUPERVISOR, "static bool mux_suspend_requested(", '"VZ_STORAGE_ROOT", "USBMux-Suspend-Test"',
                "lstat(path, &st)", "!S_ISDIR(st.st_mode)", 'error ? "normal" : "suspended"',
                "error == ENOENT ? 0 : error", "return !error;",
                "static int start_mux(", "posix_spawnattr_t *attr = NULL;", "if (spawn->suspended)",
                "posix_spawnattr_init(&attributes)", "if (!error)", "attr = &attributes;",
                "posix_spawnattr_setflags(attr, POSIX_SPAWN_START_SUSPENDED)", "if (!error)",
                "posix_spawn(child, path, &actions, attr, args, environ)", "if (attr)",
                "posix_spawnattr_destroy(attr)", "posix_spawn_file_actions_destroy(&actions)")
        gate = SUPERVISOR.split("static int resume_test_mux(", 1)[1].split("\n}", 1)[0]
        ordered(gate, "check_control(-1, 50, 0)", "error == ECANCELED", "waitid(P_PID, (id_t)pid,",
                "WEXITED | WSTOPPED | WNOWAIT | WNOHANG", "errno == EINTR", "if (stopping)",
                "info.si_pid != pid", 'report_failure("mux.gate"', "info.si_pid == pid",
                "CLD_KILLED", "CLD_DUMPED", "CLD_EXITED", "state=exited resume=skipped", "return 0;",
                'CLD_STOPPED ? "stopped" : "unknown"', "kill(pid, SIGCONT)",
                'error ? "failed" : "sent"', 'error != ESRCH ? report_failure("mux.resume"')
        self.assertEqual(gate.count("kill("), 1)
        self.assertNotRegex(gate, r"\b(?:waitpid|reap_child|terminate_child|read|recv|send|write)\(")
        ordered(SUPERVISOR, "static int run_session(", "spawn.suspended = mux_suspend_requested();",
                "start_mux(&mux,", "if (spawn.suspended)", "error = resume_test_mux(mux);",
                "if (!error)", "error = wait_ready(control, dir, mux);", "start_installer(",
                'reap_child(mux, WNOHANG, "before", &spawn, early)', "if (!reaped)", "terminate_child(mux, false)")

    def test_mux_gate_replay(self):
        self.assertIn("mux.gate", CHILD_EVENTS)
        start = ok + [child("mux.gate mode=suspended err=0"), child("mux.start child=78")]
        for observation in ("state=exited resume=skipped", "state=stopped resume=sent err=0",
                            "state=unknown resume=sent err=0", "state=stopped resume=failed err=3"):
            events = start + [child("mux.gate child=78 " + observation),
                              child("fail stage=mux.ready err=32"), child("mux.wait child=78 phase=before sig=9")]
            self.assertEqual(read_event(pack(*trial(events, wait(1, "failure")))), "mux.ready")
        failed = start + [child("mux.gate child=78 state=stopped resume=failed err=1"),
                          child("fail stage=mux.resume err=1"), child("mux.wait child=78 phase=kill sig=9")]
        self.assertEqual(classify(trial(failed, wait(1, "failure"))), "mux.resume")
        self.assertEqual(classify(trial(start + [cancel, stop], wait(), [cleanup])), "user.cancel")
        for mode in ("normal", "suspended"):
            events = ok + [child("mux.gate mode=" + mode + " err=0"), child("mux.start child=78")]
            if mode == "suspended":
                events.append(child("mux.gate child=78 state=stopped resume=sent err=0"))
            self.assertEqual(classify(trial(events + ready[len(ok)+1:], wait(0, "success"), [complete])), "success")

    def test_mux_hangup_timing_replay(self):
        specs = re.findall(r'launcher_event\("(mux\.startup [^"]+)"', SUPERVISOR)
        hangup, = [s.replace("%llu", "%d") for s in specs if "stage=hangup " in s]
        timing, = [s.replace("%llu", "%d") for s in specs if "stage=timing " in s]
        high = 2**64 - 1
        for pending, err in (("R", 0), ("other", 0), ("eof", 0), ("unknown", 35), ("unknown", 4)):
            peek = child(hangup % (78, pending, err, 32, 34))
            longest = child(hangup % (2147483647, "unknown", 2147483647, high, high))
            self.assertLess(len(pack(longest.replace("=77 ", "=2147483647 "))), 256)
            for ticks in [(10, 30, 12, 25, 40), (10, 30, 12, 30, 40), (10, 30, 12, 35, 40),
                          (10, 30, 12, 31, 40), (10, 30, 12, 33, 40), (10, 30, 12, 34, 40),
                          (0,) * 5, (40, 30, 20, 10, 0), (high,) * 5]:
                sample = child(timing % (78, *ticks))
                self.assertLess(len(pack(sample.replace("=77 ", "=2147483647 ").replace("=78 ", "=2147483647 "))), 256)
                events = ok + [child("mux.start child=78"), peek,
                               child("mux.control stage=poll flags=17 err=32"),
                               child("fail stage=mux.ready err=32"), sample,
                               child("mux.wait child=78 phase=before sig=9")]
                self.assertEqual(read_event(pack(*trial(events, wait(1, "failure")))), "mux.ready")
                self.assertEqual(classify(trial(ready + [cancel, stop, sample], wait(), [cleanup])), "user.cancel")
                self.assertEqual(classify(trial(ready + [sample], wait(0, "success"), [complete])), "success")

    def test_startup_replay(self):
        self.assertIn("mux.startup", CHILD_EVENTS)
        specs = re.findall(r'launcher_event\("(mux\.startup [^"]+)"', SUPERVISOR)
        def render(prefix, *args):
            fmt, = [s for s in specs if "stage=" + prefix in s]
            return child(fmt.replace("%llu", "%d") % (78, *args))

        bsd = [render("bsd err", e) for e in (1, 3, 78, 100)]
        # XNU PROC_FLAG_INEXIT (4) alone must never be reported as PROC_FLAG_EXEC.
        mask = int(re.search(r'MuxExecFlag = (0x[0-9a-fA-F]+)', SUPERVISOR)[1], 16)
        for flags, expected in ((0, 0), (4, 0), (0x4000, 1), (0x4004, 1), (0x80000000, 0), (0xffffffff, 1)):
            record = render("bsd flags", flags, int(bool(flags & mask)))
            self.assertTrue(record.endswith(f"flags=0x{flags:08x} exec={expected}"))
            bsd.append(record)
        usage = [render("usage err", e) for e in (1, 3, 45, 78)]
        usage += [render("usage user", *v) for v in ((0, 0, 0), (0, 7, 2), (5, 20, 0), (2**64 - 1,) * 3)]
        for pair in product(bsd, usage):
            with self.subTest(pair=pair):
                self.assertTrue(all(len(pack(line)) < 256 for line in pair))
                events = ok + [child("mux.start child=78"), child("mux.control stage=poll flags=17 err=32"),
                               child("fail stage=mux.ready err=32"), child("mux.reason child=78 stage=basic err=2"),
                               child("mux.reason child=78 stage=note flags=0x00000000 memory=0 cserror=0 decryptfail=0"),
                               *pair, child("mux.wait child=78 phase=before sig=9"),
                               child("mux.diag child=78 probe=ok entry=unobserved log=unknown err=0")]
                self.assertEqual(read_event(pack(*trial(events, wait(1, "failure")))), "mux.ready")
                self.assertEqual(classify(trial(ready + [cancel, stop, *pair], wait(), [cleanup])), "user.cancel")
                self.assertEqual(classify(trial(ready + list(pair), wait(0, "success"), [complete])), "success")

    def test_reason_payload(self):
        def item(kind, data=b""):
            return struct.pack("<IIQ", kind, len(data), 0) + data
        begin, end = item(0x53A20900), item(0xF19158ED)
        pid = item(0x36, struct.pack("<i12x", 42))
        name = item(0x37, b"ignored".ljust(16, b"\0"))
        valid = begin + pid + name + end
        self.assertEqual(mux_sender(valid), 42)
        for n in range(len(valid)):
            self.assertIsNone(mux_sender(valid[:n]))
        for invalid in (pid + end, begin + name + end, valid + end, begin + pid + pid + end,
                        begin + item(0x36, bytes(32)) + end, begin + item(0x36, b"\xff"*16) + end,
                        begin + item(0x38, bytes(16)) + pid + end, begin + pid + bytes(5120) + end):
            self.assertIsNone(mux_sender(invalid))

    def test_diagnostics_do_not_decide_outcome(self):
        self.assertTrue({"mux.diag", "mux.reason"} <= CHILD_EVENTS)
        for record in ("mux.diag child=78 probe=failed entry=unknown log=unknown err=24",
                       "mux.diag child=78 probe=ok entry=unobserved log=unknown err=0",
                       "mux.diag child=78 probe=ok entry=seen log=F err=28 written=-1 expected=32",
                       "mux.reason child=78 stage=peek err=22", "mux.reason child=78 stage=basic err=1",
                       "mux.reason child=78 stage=basic ns=2 code=9 flags=0 size=64",
                       "mux.reason child=78 stage=detail sender=42"):
            evidence = child(record)
            events = ok + [child("mux.start child=78"), child("fail stage=mux.ready err=32"),
                           evidence, child("mux.wait child=78 phase=before sig=9")]
            self.assertEqual(classify(trial(events, wait(1, "failure"))), "mux.ready")
            self.assertEqual(classify(trial(ready + [cancel, stop, evidence], wait(), [cleanup])), "user.cancel")
            self.assertEqual(classify(trial(ready + [evidence], wait(0, "success"), [complete])), "success")

    def test_probe_request_writes(self):
        ordered(SUPERVISOR, "static int probe_mux(int control, uint64_t deadline)",
                "SO_NOSIGPIPE", "F_SETFL, O_NONBLOCK", "size_t sent = 0;", "int delay = 0;",
                "while (sent < sizeof(request))", "check_control(control, delay, 0)",
                "if (error)", "break;", "clock_gettime_nsec_np(CLOCK_MONOTONIC) >= deadline",
                "error = ETIMEDOUT;", "break;", "write(fd, request + sent, sizeof(request) - sent)",
                "if (n > 0)", "sent += (size_t)n;", "delay = 0;",
                "else if (n < 0 && (errno == EINTR || errno == EAGAIN))",
                "delay = errno == EAGAIN ? 10 : 0;", "error = n < 0 ? errno : EIO;", "break;",
                "if (error && error != ECANCELED)", "mux.probe stage=request", "sent, sizeof(request), error",
                "while (!error && used < need)", "read(fd, response + used, need - used)",
                "close(fd);", "if (error)", "return error;", "return check_control(control, 0, 0);")
        self.assertNotIn("write(fd, request, sizeof(request))", SUPERVISOR)
        fmt, = re.findall(r'launcher_event\("(mux\.probe [^"]+)"', SUPERVISOR)
        self.assertEqual(fmt, "mux.probe stage=request sent=%zu expected=%zu err=%d")
        for sent, error in [(0, 32), (8, 5), (100, 60)]:
            info = child(fmt.replace("%zu", "%d") % (sent, 150, error))
            fail = child("fail", f"stage=mux.probe err={error}")
            self.assertEqual(classify(trial(ok + [info, fail], wait(1, "failure"))), "mux.probe")
            self.assertEqual(classify(trial(ok + [cancel, stop, info], wait(), [cleanup])), "user.cancel")

    def test_control(self):
        ordered(SUPERVISOR, "return ECANCELED;", "fds[1].revents == POLLIN",
                "read(mux, &ready, 1)", "errno == EINTR || errno == EAGAIN", "return EAGAIN;",
                'control_failure("read"', 'control_failure("eof"', "ready == 'R'",
                'control_failure("byte"', "EPROTO", 'control_failure("poll"', "static int wait_ready(",
                "clock_gettime_nsec_np(CLOCK_MONOTONIC) < deadline", "check_control(control, 100, child)",
                "if (error == EAGAIN)", "continue;", 'report_failure("mux.ready", error)')
        ordered(MUX, 'write(STDIN_FILENO, "R", 1)', "errno == EINTR && !stopping", "sent != 1",
                'mux_event("ready.write"', 'mux_event("ready.sent"', "mux_discover()")
        self.assertEqual(MUX.count("write(STDIN_FILENO,"), 1)

    def test_mux_log(self):
        ordered(LAUNCHER, "O_APPEND | O_NOFOLLOW", "dup2(log, STDOUT_FILENO)", "supervise_restore(")
        ordered(MUX, "int saved = errno", "fcntl(STDOUT_FILENO, F_GETFL)", "O_APPEND",
                "S_ISREG(", "st_nlink == 1", r'"MUX1 p=%d stage=%s err=%d\n"',
                "write(STDOUT_FILENO,", "errno = saved")
        ordered(MUX, "int main(", 'mux_event("entry"', 'VZOpenLog("vz-usbmuxd.log"',
                'mux_event("log.open"', "dup2(fileno(log)", 'mux_event("log.redirect"',
                '"path"', 'VZChildPath(', '"pairing"', "pairing_open()", '"socket"', "socket(",
                '"bind"', "bind(", '"chmod"', '"listen"', 'mux_event("init"', "client_init()",
                "device_init()", "error = serve(")
        self.assertNotRegex(MUX, r'mux_event\([^;]*(?:getenv|strerror|sun_path|argv|[Bb][Uu][Ii][Dd])')
        self.assertIn('@"vz-usbmuxd.log"', DIAGNOSTICS)

    def test_wait_order(self):
        ordered(SUPERVISOR, "static bool reap_child(", "waitpid(pid, &status, options)",
                "done < 0 && errno == EINTR", "if (!done)", "return false;", "done != pid",
                '"mux.wait child=%d phase=%s err=%d"', "WIFEXITED(status)",
                '"mux.wait child=%d phase=%s exit=%d"', "WEXITSTATUS(status)", "WIFSIGNALED(status)",
                '"mux.wait child=%d phase=%s sig=%d"', "WTERMSIG(status)",
                "kill(target, SIGTERM)", 'group ? NULL : "term"', "kill(target, SIGKILL)",
                'group ? NULL : "kill"', "terminate_child(installer, true)",
                'reap_child(mux, WNOHANG, "before", &spawn, early)', "error == EPIPE",
                'reap_child(mux, WNOHANG, "before", &spawn, early)', "close(control)", "if (!reaped)",
                "terminate_child(mux, false)", "INSTALL_RESTORE_STOPPED")
        self.assertNotIn("waitpid(pid, NULL", SUPERVISOR)

    def test_failures_and_cleanup(self):
        # Use the supervisor's actual formats. Only the original failure or
        # ordered cancellation chain decides the outcome, never a cleanup signal.
        formats = re.findall(r'launcher_event\("(mux\.wait [^"]+)"', SUPERVISOR)
        self.assertEqual(len(formats), 3)
        control, = re.findall(r'launcher_event\("(mux\.control [^"]+)"', SUPERVISOR)
        for phase, field, value in [("before", "sig", 9), ("before", "exit", 1),
                                    ("before", "err", 10), ("term", "sig", 15),
                                    ("kill", "sig", 9), ("term", "exit", 0)]:
            with self.subTest(phase=phase, field=field):
                fmt, = [s for s in formats if s.endswith(f" {field}=%d")]
                outcome = child(fmt % (78, phase, value))
                events = ok + [child("mux.start", "child=78"),
                               child(control % ("eof", 1, 32)),
                               child("fail", "stage=mux.ready err=32"), outcome]
                self.assertEqual(classify(trial(events, wait(1, "failure"))), "mux.ready")
                self.assertEqual(classify(trial(ready + [cancel, stop, outcome], wait(), [cleanup])), "user.cancel")
                self.assertEqual(classify(trial(ready + [outcome], wait(0, "success"), [complete])), "success")
        fmt, = re.findall(r'"(MUX1 p=%d stage=%s err=%d)\\n"', MUX)
        markers = [fmt % (78, "entry", 0), fmt % (78, "log.open", 13)]
        self.assertEqual(prior_result(pack(*markers)), ("none", None))
        self.assertEqual(prior_result(pack(*markers, "INSTALL_RESTORE_STOPPED Broken pipe",
                                           "INSTALL_FAILED\tinstaller: Broken pipe")), ("failure", "supervisor"))


class TraceTests(unittest.TestCase):
    def test_outcomes(self):
        for expected, lines in cases():
            with self.subTest(expected=expected, last=lines[-1:] or None):
                self.assertEqual(classify(lines), expected)

    def test_edges(self):
        for name, expected, lines in edge_cases():
            with self.subTest(name=name):
                self.assertEqual(classify(lines), expected)

    def test_export(self):
        for i, (data, expected) in enumerate(wire_cases()):
            with self.subTest(case=i):
                self.assertEqual(read_event(data), expected)

    def test_prior(self):
        for data, expected in marker_cases():
            with self.subTest(data=data):
                self.assertEqual(prior_result(data), expected)

    def test_degraded_trace(self):
        for stage in ("control", "signal"):
            lines = trial(ok + [cancel, child("stop", f"stage={stage} err=ECANCELED")],
                          wait(1, "failure"), [cleanup])
            self.assertEqual(classify(lines), "stop." + stage)
        self.assertEqual(classify(trial([entry, child("trace.degraded")], wait(1))), "exit.1.unknown")
        self.assertEqual(classify(trial([entry], wait(0, "unreadable"))), "exit.0.unknown")

    def test_producer_formats(self):
        # Render the actual C format strings, including their optional suffix.
        def render(source, function, prefix, *args):
            formats = re.findall(function + r'\((?:attemptID, )?"([^"]+)"', source)
            spec, = [fmt for fmt in formats if fmt.startswith(prefix)]
            return spec % args

        def app(prefix, *args):
            return "LCH1 a=A ev=" + render(APP, "VZHostLauncherEvent", prefix, *args)

        def event(source, prefix, *args):
            return "LCH1 p=77 ev=" + render(source, "launcher_event", prefix, *args)

        start = [app("begin", "ok"), event(LAUNCHER, "entry"), app("spawn.ok", 77)]
        result = app("wait p=%d wait=%d exit=", 77, 77, 1, "failure", " stage=supervisor")
        self.assertEqual(classify([*start, event(SUPERVISOR, "fail", "mux.probe", 71), result]),
                         "mux.probe")
        self.assertEqual(classify([*start, event(SUPERVISOR, "installer.wait child=%d exit=", 79, 2),
                                   result]), "installer.exit.2")
        self.assertEqual(classify([*start, app("cancel.request", 77), event(SUPERVISOR, "stop", "stdin"),
                                   result, app("cancel.cleanup", 77)]), "user.cancel")
        self.assertEqual(classify([*start, app("wait p=%d wait=%d sig=", 77, 77, 9, "none", "")]),
                         "signal.9.entry")


if __name__ == "__main__":
    unittest.main()
