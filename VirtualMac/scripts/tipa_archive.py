#!/usr/bin/env python3
"""Snapshot the whole app on both sides of signing and verify the TIPA by reading it back."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import unicodedata
import zipfile

from tipa_inputs import checked_plan
from tipa_sign import ENTITLEMENTS, ORDER, require

ROOT = "Payload/VirtualMac.app/"
NAME = "VirtualMac-16GB.tipa"
MAGIC = {value.to_bytes(4, endian) for value in (0xFEEDFACE, 0xFEEDFACF, 0xCAFEBABE, 0xCAFEBABF)
         for endian in ("big", "little")}


def unique_name(name, seen):
    parts = name.removesuffix("/").split("/")
    require(name.startswith(ROOT) and all(p not in ("", ".", "..") for p in parts)
            and not any(c in name for c in "\\:\0") and not any(ord(c) < 32 for c in name),
            f"unsafe member: {name!r}")
    key = unicodedata.normalize("NFC", name.rstrip("/")).casefold()
    require(key not in seen, f"duplicate or case collision: {name}")
    seen.add(key)
    for part in parts:
        require(not part.casefold().endswith((".log", ".xcresult", ".tipa", ".deb"))
                and part.casefold() not in ("__macosx", ".ds_store", "deriveddata"),
                f"unexpected build artifact: {name}")


def check_code(path, header, mode):
    if header[:4] not in MAGIC:
        require(path not in ORDER, f"missing Mach-O header: {path}")
        return False
    require(path in ORDER, f"unexpected Mach-O: {path}")
    process = path in ENTITLEMENTS
    require(len(header) >= 32 and header[:4] == b"\xcf\xfa\xed\xfe"
            and struct.unpack_from("<I", header, 4)[0] == 0x0100000C
            and struct.unpack_from("<I", header, 12)[0] == (2 if process else 6),
            f"wrong Mach-O format or type: {path}")
    require(not process or mode & stat.S_IXUSR, f"non-executable process: {path}")
    return True


def record(mode, data):
    entry = dict(mode=mode, size=len(data), sha256=hashlib.sha256(data).hexdigest())
    if stat.S_ISLNK(mode):
        entry["target"] = data.decode("utf-8")
    return entry


def snapshot(app, plan):
    # lstat every entry, including directory links. Never traverse a link.
    entries, seen, binaries, links = {}, set(), set(), {}
    require(app.parts[-2:] == ("Payload", "VirtualMac.app") and stat.S_ISDIR(app.lstat().st_mode),
            f"unexpected app root: {app}")

    def walk(path, relative):
        info = path.lstat()
        mode = info.st_mode
        name = ROOT + relative
        if relative and stat.S_ISDIR(mode):
            name += "/"
        unique_name(name, seen)
        if stat.S_ISDIR(mode):
            entries[name] = record(mode, b"")
            for child in sorted(path.iterdir()):
                walk(child, child.relative_to(app).as_posix())
            return
        require(info.st_nlink == 1, f"hard link: {relative}")
        if stat.S_ISLNK(mode):
            target = links[relative] = os.readlink(path)
            data = target.encode("utf-8")
        else:
            require(stat.S_ISREG(mode), f"unsupported type: {relative}")
            data = path.read_bytes()
            if check_code(relative, data[:32], mode):
                binaries.add(relative)
        entries[name] = record(mode, data)

    walk(app, "")
    expected = {p: item.symlink for p, item in plan.items() if item.rule == "deb-link"}
    require(len(expected) == 15 and links == expected,
            f"link mismatch: {sorted(links.items() ^ expected.items())}")
    missing = sorted(p for p in plan if ROOT + p not in entries)
    require(not missing, f"missing inputs in app: {missing}")
    require(len(ORDER) == len(binaries) == 27 and binaries == set(ORDER)
            and len(ENTITLEMENTS) == 6, f"Mach-O mismatch: {sorted(binaries ^ set(ORDER))}")
    return entries


def compare(before, after):
    require(before.keys() == after.keys(),
            f"files changed during signing: {sorted(before.keys() ^ after.keys())}")
    for name, old in before.items():
        new = after[name]
        if name[len(ROOT):] in ORDER:
            require(old["mode"] == new["mode"], f"signing changed mode: {name}")
        else:
            require(old == new, f"signing changed a resource or link: {name}")


def write_archive(app, destination, entries):
    # Explicit Unix file types preserve framework symlinks instead of archiving
    # their referents again. Do not let the ZIP writer enumerate the workspace.
    with zipfile.ZipFile(destination, "x") as archive:
        for name, expected in entries.items():
            path = app / name[len(ROOT):]
            mode = path.lstat().st_mode
            require(mode == expected["mode"], f"changed before archiving: {name}")
            member = zipfile.ZipInfo(name)
            member.create_system = 3
            member.external_attr = mode << 16
            if stat.S_ISDIR(mode):
                member.external_attr |= 0x10
                data = b""
            elif stat.S_ISLNK(mode):
                data = os.readlink(path).encode("utf-8")
            else:
                member.compress_type = zipfile.ZIP_DEFLATED
                data = path.read_bytes()
            archive.writestr(member, data)


def verify_archive(archive, entries):
    seen, remaining, links = set(), set(entries), 0
    bad = archive.testzip()
    require(bad is None, f"ZIP CRC failed: {bad}")
    for info in archive.infolist():
        name = info.filename
        unique_name(name, seen)
        require(info.orig_filename == name and name in remaining, f"unexpected ZIP member: {name}")
        remaining.remove(name)
        expected = entries[name]
        mode = info.external_attr >> 16
        require(info.create_system == 3 and mode == expected["mode"]
                and info.is_dir() == stat.S_ISDIR(mode) and info.file_size == expected["size"],
                f"ZIP metadata mismatch: {name}")
        data = archive.read(info)
        require(record(mode, data) == expected, f"ZIP content or symlink mismatch: {name}")
        links += int(stat.S_ISLNK(mode))
    require(not remaining, f"missing ZIP members: {sorted(remaining)}")
    require(links == 15, f"expected 15 archive links, got {links}")
    return dict(members=len(seen), links=links, mach_o=len(ORDER), crc="ok")


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("before", "after", "archive"))
    stage = parser.parse_args().stage
    app, logs = Path(os.environ["APP"]), Path(os.environ["LOGS"])
    entries = snapshot(app, checked_plan())
    if stage in ("before", "after"):
        save(logs / f"{stage}.json", entries)
        if stage == "after":
            compare(json.loads((logs / "before.json").read_text(encoding="utf-8")), entries)
        print(f"{stage}: {len(entries)} entries, 27 Mach-O files, 6 processes, 15 links")
        return

    signed = json.loads((logs / "after.json").read_text(encoding="utf-8"))
    require(entries == signed, "app changed after the signature audit")
    destination = Path(os.environ["TIPA"])
    require(destination.name == NAME, f"wrong archive name: {destination}")
    write_archive(app, destination, signed)
    with zipfile.ZipFile(destination, "r") as archive:
        result = verify_archive(archive, signed)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    save(logs / "archive.json", dict(result, file=NAME, sha256=digest))
    (logs / (NAME + ".sha256")).write_text(f"{digest}  {NAME}\n", encoding="utf-8")
    print(f"{NAME}: verified {result['members']} members, SHA-256 {digest}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        sys.exit(f"TIPA verification failed: {exc}")
