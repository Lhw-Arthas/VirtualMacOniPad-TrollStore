#!/usr/bin/env python3
"""Route the bundled DeviceSupport client to Installation.xpc's private cwd."""
import argparse
from pathlib import Path

LEGACY = (b"/private/var/run/usbmuxd", b"/var/run/usbmuxd")
LOCAL = b"./mux.sock\0"


def check(data):
    if LOCAL not in data or any(path in data for path in LEGACY):
        raise ValueError("missing private USBMux route or residual system route")


def redirect(data):
    # Replace only complete C strings, preserving every subsequent file offset.
    # Refuse an unknown client layout before it can enter a restore payload.
    before = data
    for path in LEGACY:
        old = path + b"\0"
        data = data.replace(old, LOCAL.ljust(len(old), b"\0"))
    if data == before or len(data) != len(before):
        raise ValueError("unsupported MobileDevice USBMux client")
    check(data)
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("client", type=Path)
    args = parser.parse_args()
    data = args.client.read_bytes()
    if args.check:
        check(data)
    else:
        args.client.write_bytes(redirect(data))
