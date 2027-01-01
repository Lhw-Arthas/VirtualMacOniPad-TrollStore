#!/usr/bin/env python3
"""Offline restore audit. Parse the workflow, check both routes and test client patch fixtures."""
import json
from pathlib import Path
import re
import runpy

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "VirtualMac"
VZ = BASE / "vz"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def load_workflow(name):
    # The workflow uses the JSON subset of YAML 1.2. Reject duplicate keys too.
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate workflow key")
        return result

    path = ROOT / ".github/workflows" / name
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def check_workflow(restore):
    workflow = load_workflow("restore-deps.yml")
    require(workflow["permissions"] == {"contents": "read"} and
            set(workflow["on"]) == {"workflow_dispatch", "workflow_call"}, "unexpected workflow access")
    require(set(workflow["jobs"]) == {"restore-inputs"}, "unexpected restore job")
    job = workflow["jobs"]["restore-inputs"]
    require(job["runs-on"] == "macos-26" and set(job) == {"runs-on", "timeout-minutes", "steps"},
            "unexpected restore job settings")
    project, upstream, audit = job["steps"]
    require(project["with"] == {"persist-credentials": False}, "unexpected project checkout")
    require(set(audit) == {"name", "shell", "run"} and audit["shell"] == "bash",
            "unexpected restore check step")
    for step in [project, upstream]:
        require(set(step) == {"name", "uses", "with"} and
                re.fullmatch("actions/checkout@[a-f0-9]{40}", step["uses"]) and
                step["with"]["persist-credentials"] is False, "unlocked checkout")
    fetch = upstream["with"]
    require(fetch["repository"] == "Leviidev/Henge" and fetch["ref"] == restore["HENGE"] and
            fetch["path"] == "build/henge", "Henge checkout mismatch")
    folders = {"third_party/" + key.split("/")[0] for key in restore["LOCK"]}
    require(set(fetch["sparse-checkout"].splitlines()) == folders, "sparse-checkout mismatch")
    require(audit["run"].splitlines() == [
        "set -euo pipefail",
        "python3 VirtualMac/scripts/restore-deps.py --check --henge build/henge",
        "python3 VirtualMac/scripts/generate-xcode-project.py --check",
        "python3 VirtualMac/scripts/validate-standalone.py",
        "python3 VirtualMac/scripts/validate-localizations.py",
        "bash -n VirtualMac/scripts/analyze-device-support.sh",
        "bash -n VirtualMac/scripts/build-ipad-installation.sh",
    ], "unexpected restore checks or error handling")
    for script in re.findall(r"VirtualMac/scripts/[\w.-]+", audit["run"]):
        require((ROOT / script).is_file(), f"unknown workflow input {script}")


def check_route():
    patch = runpy.run_path(str(VZ / "patches/patch_mobiledevice_mux.py"))
    source = b"header\0" + b"\0middle\0".join(patch["LEGACY"]) + b"\0tail"
    patched = patch["redirect"](source)
    require(len(patched) == len(source) and patched.count(patch["LOCAL"]) == 2 and
            patched.index(b"middle") == source.index(b"middle") and patched.endswith(b"tail"),
            "client patch changed offsets")
    for fn, value in [(patch["redirect"], b"unknown"),
                      (patch["redirect"], patch["LEGACY"][1] + b"-unrecognized\0"),
                      (patch["check"], patched + source)]:
        try:
            fn(value)
        except ValueError:
            continue
        raise ValueError("unrecognized client route accepted")
    env = (VZ / "host/VZRuntimeEnvironment.h").read_text(encoding="utf-8")
    bridge = (VZ / "host/usb_restore_bridge.h").read_text(encoding="utf-8")
    mux = re.search(r'#define VZ_MUX_SOCKET "([^"]+)"', env)[1]
    usb = re.search(r'#define VZ_USB_SOCKET "([^"]+)"', bridge)[1]
    require(mux != usb and usb == "usb.sock" and patch["LOCAL"] == b"./" + mux.encode() + b"\0",
            "bridge and MobileDevice routes inconsistent")
    root = "/private/var/mobile/Containers/Data/Application/" + "0" * 36 + "/tmp/vMac/"
    require(all(len((root + leaf).encode()) < 104 for leaf in [mux, usb]), "Darwin sun_path overflow")


def check_restore(restore, sources, copied):
    check_workflow(restore)
    check_route()
    require(sources["install-usbmuxd"] == {Path(src).name for src in restore["SOURCES"]},
            "incomplete embedded daemon")
    for path in restore["LOCK"]:
        if Path(path).name.startswith("COPYING"):
            require("Licenses/" + path in copied, f"missing license {path}")

    def read(path):
        return (BASE / path).read_text(encoding="utf-8")

    supervisor = read("vz/install/restore_supervisor.c")
    session = supervisor.split("static int run_session(", 1)[1]
    require(session.index("start_mux(") < session.index("wait_ready(") < session.index("start_installer(")
            < session.index("terminate_child(installer") < session.index("terminate_child(mux"),
            "invalid launcher lifecycle")
    for pattern in ("LOCK_EX | LOCK_NB", "probe_mux(control, deadline)", "ReadBUID", "ETIMEDOUT", "ECANCELED", "SIGKILL", "waitpid(",
                    "VZUSBBridgePath(", "VZ_MUX_SOCKET", "VZ_USB_SOCKET", "SOCK_STREAM"):
        require(pattern in supervisor, f"missing supervisor guard {pattern}")
    daemon = read("vz/install/mux/main.c")
    require(daemon.index("pairing_open()") < daemon.index("bind(") < daemon.index("listen(")
            < daemon.index("error = serve(") and 'write(STDIN_FILENO, "R", 1)' in daemon,
            "premature service readiness")
    require("chdir(run)" in read("vz/host/installationhook.m") and
            '"./" VZ_MUX_SOCKET' in read("vz/install/install_macos.m"), "missing client routing")
    transport = read("vz/install/mux/transport.c")
    for token in ("VZ_USB_BRIDGE_GET_STATE", "VZ_USB_BRIDGE_BULK", "VZ_USB_BRIDGE_CONTROL",
                  "expected_generation", "state.mux_ready", "device_add(&guest)", "device_remove(&guest)",
                  "device_data_input(", "0x12ac", "0x81", "0x01"):
        require(token in transport, f"missing virtual mux transport {token}")
    vmm = read("vz/host/vmmhook.m")
    require("response.mux_ready" in vmm and "request.expected_generation" in vmm,
            "missing generation/handshake gate")
    pairing = read("vz/install/mux/pairing.c")
    client = read("vendor/restore/usbmuxd/src/client.c")
    for command, backend in [("ReadBUID", "get_system_buid"), ("ReadPairRecord", "get_device_record"),
                             ("SavePairRecord", "set_device_record"), ("DeletePairRecord", "remove_device_record")]:
        require(f'"{command}"' in client and all("config_" + backend + "(" in s for s in [client, pairing]),
                f"missing {command} backend")
    for token in ("VZ_PAIR_ROOT", "O_NOFOLLOW", "0600", "renameat(", "uuid_generate_random", "record_name("):
        require(token in pairing, f"missing private pairing guard {token}")
    require("Library/Application Support/VirtualMac/Pairing" in read("vz/host/VZRuntimePaths.m") and
            not re.search("Pairing|VZ_PAIR_ROOT|PairRecord|SystemBUID", read("vz/host/VZDiagnostics.m")),
            "pairing directory must be isolated from diagnostics")
    build = read("scripts/build-ipad-installation.sh")
    for token in ("$INSTALL_ROOT/install-usbmuxd", "restore_supervisor.c", "--clang-args",
                  "patch_mobiledevice_mux.py", "--exclude=usbmuxd"):
        require(token in build, f"missing build input {token}")
    for script in (BASE / "scripts").rglob("*.sh"):
        require(not re.search(r"Resources/usbmuxd|/var/run/usbmuxd|/tmp/vzusbmuxd|killall\s+usbmuxd",
                              script.read_text(encoding="utf-8")), f"system mux dependency in {script}")
    print("restore audit passed: workflow, daemon, client fixtures, USB bridge, pairing and supervision")
