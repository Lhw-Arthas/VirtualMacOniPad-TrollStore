#!/usr/bin/env python3
"""Read-only reproduction of docs/phase4-release.tsv. Never stage or run a payload."""
import argparse
import csv
import gzip
import hashlib
import io
import lzma
import plistlib
import posixpath
import runpy
import struct
import subprocess
import tarfile
import uuid
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEB = "d8765adda6257fa7712aeae126c7992c952f151519375b0224520ecfea50a078"
DMG = "d02e14429a02a78d8bf9d84df8ae55f5a03f2a00dbf58767f451b68eda417ca1"
PKG = "1b694051f22fdb18c93cf0afc4a7a419153690bc2ff010367f0e4e9ebebfc46e"
FRAMEWORK = "MobileDevice.framework/Versions/A/"
CLIENT = "payload/Installation.xpc/Contents/Frameworks/" + FRAMEWORK
MOBILE_UUID = "CDB25168-FCDA-3FC1-9F16-17E696426070"


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify(data, expected, label):
    actual = hashlib.sha256(data).hexdigest()
    require(actual == expected, f"{label} SHA-256 mismatch ({actual})")


def macho(data, expected_uuid, platform, minimum, subtype=2):
    # Only the fixed, thin, 64-bit little-endian slices in these two releases.
    magic, cpu, sub, _, count = struct.unpack_from("<5I", data)
    require((magic, cpu, sub & 255) == (0xFEEDFACF, 0x100000C, subtype), expected_uuid)
    offset = 32
    commands = {}
    local = []
    for _ in range(count):
        cmd, size = struct.unpack_from("<II", data, offset)
        block = data[offset:offset + size]
        commands[cmd] = block
        if cmd in (0xC, 0x80000018, 0x8000001F, 0x80000023):
            start = struct.unpack_from("<I", block, 8)[0]
            name = block[start:].split(b"\0")[0].decode()
            if name.startswith("@loader_path/"):
                local.append(name[len("@loader_path/"):])
        offset += size
    require(str(uuid.UUID(bytes=commands[0x1B][8:24])).upper() == expected_uuid, "UUID")
    require(struct.unpack_from("<II", commands[0x32], 8) == (platform, minimum), "platform/minos")
    require(0x80000034 in commands, "missing LC_DYLD_CHAINED_FIXUPS")
    return local


def data_tar(deb):
    # ar member offsets are even. Validate the entire input before decoding it.
    verify(deb, DEB, "VirtualMac_1.2.4.deb")
    offset = 8
    while offset < len(deb):
        header = deb[offset:offset + 60]
        size = int(header[48:58])
        offset += 60
        if header[:16].strip().rstrip(b"/") == b"data.tar.xz":
            return tarfile.open(fileobj=io.BytesIO(lzma.decompress(deb[offset:offset + size])))
        offset += size + size % 2
    raise ValueError("data.tar.xz missing")


def resolve(path, links):
    # Resolve directory links (including Versions/Current) in the inventory only.
    parts = []
    pending = posixpath.normpath(path).split("/")
    seen = set()
    while pending:
        key = "/".join(parts + [pending[0]])
        if key in links:
            require(key not in seen, f"cyclic symlink {key}")
            seen.add(key)
            pending[:1] = links[key].split("/")
        else:
            parts.append(pending.pop(0))
    return "/".join(parts)


def check_deb(path):
    with (ROOT / "docs/phase4-release.tsv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    targets, links, loads = {}, {}, []
    with data_tar(path.read_bytes()) as archive:
        entries = {item.name.removeprefix("./"): item for item in archive}
        for row in rows:
            source, dest = row["deb_path"], row["app_path"]
            member = entries[source]
            require(member.size == int(row["bytes"]), source)
            if row["symlink"] != "-":
                require(member.issym() and member.linkname == row["symlink"], source)
                if dest != "-":
                    links[dest] = member.linkname
                continue
            require(member.isfile(), source)
            data = archive.extractfile(member).read()
            verify(data, row["sha256"], source)
            if dest != "-":
                require(dest not in targets, dest)
                targets[dest] = data
            if row["role"] == "alias":
                require(data == archive.extractfile(entries[source + ".ipados16"]).read(), source)
            if row["uuid"] != "-":
                subtype = 0 if source.endswith(("/install-macos", "/install-launcher")) else 2
                local = macho(data, row["uuid"], 2, 0x0E0500, subtype)
                if dest != "-":
                    loads.extend(posixpath.join(posixpath.dirname(dest), dep) for dep in local)

    require(len(rows) == 91 and len(targets) == 53 and len(links) == 15, "inventory size")
    for dep in loads:
        require(resolve(dep, links) in targets, dep)
    print(f"{len(rows)} release entries verified, {len(loads)} local load commands mapped")
    for service in ("VirtualMachine", "Installation"):
        base = f"payload/{service}.xpc/Contents/"
        info = plistlib.loads(targets[base + "Info.plist"])
        name = info["CFBundleExecutable"]
        require(name == f"com.apple.Virtualization.{service}" and base + "MacOS/" + name in targets, name)
        print(service, info["CFBundleVersion"], info["CFBundleSupportedPlatforms"])
    info = plistlib.loads(targets[CLIENT + "Resources/Info.plist"])
    require(info["CFBundleVersion"] == "1857", "wrong MobileDevice")
    client = targets[CLIENT + "MobileDevice"]
    patch = runpy.run_path(str(ROOT / "VirtualMac/vz/patches/patch_mobiledevice_mux.py"))
    require(client.count(b"/var/run/usbmuxd\0") == 1 and patch["LOCAL"] not in client, "client route")
    test = patch["redirect"](client)
    patch["check"](test)
    require(len(test) == len(client), "client length")
    print("MobileDevice 1857 requires rerouting. In-memory test passed.")
    with tarfile.open(fileobj=io.BytesIO(targets["GuestTools/VirtualMacGuestTools.tar.gz"])) as guest:
        require(not any("/Gamepad/" in item.name for item in guest), "GuestTools changed")
    print("GuestTools lacks Gamepad. Native Touch profile matches in this input:")
    profile = (ROOT / "VirtualMac/vz/host/VZNativeTouchIdentity.m").read_text(encoding="utf-8")
    for name in ("Virtualization", "ParavirtualizedGraphics", "VirtualMachine"):
        key = next(key for key in targets if key.endswith(("/" + name, ".Virtualization." + name)))
        print(name, hashlib.sha256(targets[key]).hexdigest() in profile)


def check_dmg(path, seven_zip):
    # 7-Zip streams only the specified HFS+ member. No mounts or package scripts.
    verify(path.read_bytes(), DMG, path)
    pkg = subprocess.check_output([seven_zip, "x", "-so", str(path.resolve()),
                                   "MobileDeviceOnDemand/MobileDeviceOnDemandPackage.pkg"])
    verify(pkg, PKG, "MobileDeviceOnDemandPackage.pkg")
    header, length = struct.unpack_from(">H2xQ", pkg, 4)
    start = header + length
    toc = ET.fromstring(zlib.decompress(pkg[header:start]))
    entry = toc.find(".//file[name='Payload']/data")
    offset = start + int(entry.findtext("offset"))
    cpio = gzip.decompress(pkg[offset:offset + int(entry.findtext("length"))])
    # Old ASCII cpio uses octal lengths and no alignment bytes.
    offset = 0
    while offset + 76 <= len(cpio):
        header = cpio[offset:offset + 76]
        require(header[:6] == b"070707", "unexpected cpio")
        length, size = int(header[59:65], 8), int(header[65:76], 8)
        offset += 76
        name = cpio[offset:offset + length - 1].decode()
        offset += length
        if name == "./System/Library/PrivateFrameworks/" + FRAMEWORK + "MobileDevice":
            break
        offset += size
    else:
        raise ValueError("MobileDevice missing")
    fat = cpio[offset:offset + size]
    verify(fat, "ddcfe9a3ca6be0a7f5d2c231eaad086aaecc4aec9ff49f18d6e731aa8d6da89c", name)
    count = struct.unpack_from(">I", fat, 4)[0]
    slices = [struct.unpack_from(">5I", fat, 8 + 20 * i) for i in range(count)]
    [(offset, size)] = [(off, n) for cpu, sub, off, n, _ in slices
                        if cpu == 0x100000C and sub & 255 == 2]
    thin = fat[offset:offset + size]
    verify(thin, "e0feab6331e87fde6c9283cfe18bc38fc66462839b585b12ef9b4434d143483b", "arm64e")
    macho(thin, MOBILE_UUID, 1, 0x0B0000)
    require(thin.count(b"/var/run/usbmuxd\0") == 1, "original client route")
    print("DeviceSupport DMG, PKG, original MobileDevice and macOS arm64e slice verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deb", type=Path, required=True)
    parser.add_argument("--dmg", type=Path, help="also check original DeviceSupport using 7-Zip")
    parser.add_argument("--seven-zip", default="7z")
    args = parser.parse_args()
    check_deb(args.deb)
    if args.dmg:
        check_dmg(args.dmg, args.seven_zip)
