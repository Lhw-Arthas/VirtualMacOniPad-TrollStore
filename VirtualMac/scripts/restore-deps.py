#!/usr/bin/env python3
"""Check the embedded USBMux sources offline or against CI's pinned Henge checkout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HENGE = "86c81d05745541f23ee6d1bc8c253d2c689aa5ba"
VENDOR = "VirtualMac/vendor/restore"
MUX = "VirtualMac/vz/install/mux"
LOCK = json.loads((ROOT / VENDOR / "sources.json").read_text(encoding="utf-8"))
SOURCES = [f"{MUX}/{name}.c" for name in ("main", "pairing", "transport")]
SOURCES += [f"{VENDOR}/{path}" for path in LOCK if path.endswith(".c")]
HEADERS = [f"{MUX}/{name}.h" for name in ("config", "pairing", "transport")]
HEADERS += [f"{VENDOR}/{path}" for path in LOCK if path.endswith(".h")]
INCLUDES = [MUX] + [f"{VENDOR}/{path}" for path in (
    "usbmuxd/src", "libimobiledevice-glue/include", "libplist/include",
    "libplist/src", "libplist/libcnary/include")]
DEFINES = ["HAVE_CONFIG_H=1"]


def verify(henge=None):
    for key, value in LOCK.items():
        if not isinstance(value, dict):
            value = {"henge": value, "local": value}
        paths = [(ROOT / VENDOR / key, "local")]
        if henge:
            paths.append((henge / "third_party" / key, "henge"))
        for path, origin in paths:
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"missing or non-regular source: {path}")
            data = path.read_bytes().replace(b"\r\n", b"\n")
            if sha256(data).hexdigest() != value[origin]:
                raise ValueError(f"unexpected {origin} source: {path}")
    for path in SOURCES + HEADERS:
        if not (ROOT / path).is_file():
            raise ValueError(f"missing {path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--henge", type=Path, help="read-only Henge checkout for upstream comparison")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--clang-args", action="store_true", help="print inputs without running clang")
    args = parser.parse_args()
    verify(args.henge)
    if args.clang_args:
        for define in DEFINES:
            print("-D" + define)
        for path in INCLUDES:
            print("-I" + str(ROOT / path))
        for path in SOURCES:
            print(ROOT / path)
    else:
        print(f"restore inputs verified: {len(LOCK)} locked files, {len(SOURCES)} C sources"
              + (f", Henge {HENGE}" if args.henge else ""))
