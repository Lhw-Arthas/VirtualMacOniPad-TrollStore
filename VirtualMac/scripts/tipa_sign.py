#!/usr/bin/env python3
"""Sign individual iOS files in the assembled app and audit their ad-hoc signatures."""
import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import plistlib
import runpy
import stat
import struct
import subprocess
import sys
from xml.parsers.expat import ExpatError

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
PROJECT = runpy.run_path(str(SCRIPTS / "generate-xcode-project.py"))
PAYLOAD = runpy.run_path(str(SCRIPTS / "validate-payload.py"))
UniqueKeys = runpy.run_path(str(SCRIPTS / "validate-runtime.py"))["UniqueKeys"]
require = PAYLOAD["require"]
ENTITLEMENTS = {path: ROOT / profile for path, profile in PROJECT["PROCESS_ENTITLEMENTS"].items()}

INSTALL = PAYLOAD["INSTALL"]
FRAMEWORKS = "payload/Frameworks/"
ORDER = (
    INSTALL + "TrustEvaluationAgent.framework/TrustEvaluationAgent",
    INSTALL + "crypto.dylib",
    INSTALL + "ssl.dylib",
    *(INSTALL + name + ".dylib" for name in PROJECT["RESTORE_ADAPTERS"]),
    PAYLOAD["CLIENT"],
    INSTALL + "InstallationCompat.dylib",
    PAYLOAD["HV_BINARY"],
    FRAMEWORKS + "MetalSerializer.framework/Versions/A/MetalSerializer",
    FRAMEWORKS + "ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics",
    PAYLOAD["VT_BINARY"],
    PAYLOAD["NETRB_BINARY"],
    PAYLOAD["VMNET_BINARY"],
    PAYLOAD["VZ_BINARY"],
    FRAMEWORKS + "LaunchServicesCompat.dylib",
    FRAMEWORKS + "MetalCompat.dylib",
    *reversed(PAYLOAD["HOST_COPIES"]),
    PAYLOAD["VMM_BINARY"],
    "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation",
    "Install/install-usbmuxd",
    "Install/install-macos",
    "Install/install-launcher",
    "VirtualMac",
)
KEY_COUNTS = (0,) * 21 + (27, 12, 2, 8, 2, 15)


def release_libraries():
    evidence = PAYLOAD["evidence"]()
    libraries = {entry.app_path: evidence[entry.source]["sha256"]
                 for entry in PAYLOAD["expected_entries"](evidence, PROJECT)
                 if entry.rule == "deb-file" and evidence[entry.source]["uuid"] != "-"}
    require(len(libraries) == 10 and libraries.keys() <= set(ORDER[:21]),
            "unexpected release library inventory")
    return libraries


RELEASE_LIBRARIES = release_libraries()


def ldid_library(path, original, item, *, signature=None):
    """Rebuild the expected app copy from the pinned release, also during audit."""
    PAYLOAD["AUDIT"]["verify"](original, RELEASE_LIBRARIES[path], path)
    require(len(original) >= 32 and struct.unpack_from("<4I", original) ==
            (0xFEEDFACF, 0x100000C, 0x80000002, 6), "expected a thin arm64e release dylib")
    segment, symtab, fixups, codesig = 0x19, 0x2, 0x80000034, 0x1D
    sizes = {segment: 72, symtab: 24, fixups: 16, codesig: 16}
    offsets = {}
    pos = 32
    for cmd, block in PAYLOAD["load_commands"](path, original):
        if cmd in sizes and (cmd != segment or block[8:24].rstrip(b"\0") == b"__LINKEDIT"):
            require(cmd not in offsets and len(block) == sizes[cmd],
                    f"duplicate or invalid layout command {cmd:#x}")
            offsets[cmd] = pos
        pos += len(block)
    require(offsets.keys() == sizes.keys() and offsets[codesig] + 16 == pos,
            "expected __LINKEDIT, symbols, chained fixups and a final signature command")
    link, sym, fix, sig = (offsets[cmd] for cmd in (segment, symtab, fixups, codesig))
    vm_size, start, file_size = struct.unpack_from("<3Q", original, link + 32)
    symbols, count, strings, size = struct.unpack_from("<4I", original, sym + 8)
    chain, length = struct.unpack_from("<II", original, fix + 8)
    old_sig, old_size = struct.unpack_from("<II", original, sig + 8)
    require(pos <= start and start + file_size == len(original) and file_size <= vm_size,
            "invalid release __LINKEDIT segment")
    require(start <= symbols < symbols + 16 * count <= strings < strings + size <= chain,
            "invalid release symbol or string table")
    require(length > 0 and old_sig == ((chain + length + 15) & ~15)
            and old_size > 0 and old_sig + old_size == len(original)
            and old_sig - (strings + size) > 16, "unexpected chained fixups or signature range")
    require(original[strings + size - 1] == 0 and not any(original[strings + size:chain])
            and not any(original[chain + length:old_sig]), "unexpected data around chained fixups")

    # ldid 2.1.5 Allocate copies only through stroff + strsize, then aligns
    # to 16. Leave every original LINKEDIT byte before the signature in place.
    # A verbatim tail copy keeps n_strx, strsize and all fixup offsets valid.
    image = bytearray(original[:old_sig])
    image.extend(original[strings:strings + size])
    image.extend(bytes(-size % 16))
    new_sig = len(image)
    image.extend(original[old_sig:] if signature is None else signature)
    require(new_sig < len(image) < 1 << 32, "invalid release signature extent")
    struct.pack_into("<I", image, sym + 16, old_sig)
    struct.pack_into("<II", image, sig + 8, new_sig, len(image) - new_sig)
    # Match ldid's 16 KiB segment rounding for a thin arm64 image.
    struct.pack_into("<Q", image, link + 32, (len(image) - start + 16383) & ~16383)
    struct.pack_into("<Q", image, link + 48, len(image) - start)
    item["ldid_layout"] = dict(source_sha256=RELEASE_LIBRARIES[path],
                               original_stroff=strings, stroff=old_sig, strsize=size,
                               fixups_offset=chain, fixups_size=length,
                               fixups_sha256=sha256(original[chain:chain + length]).hexdigest(),
                               original_signature_offset=old_sig, signature_offset=new_sig)
    return bytes(image)


def parse_entitlements(data):
    try:
        result = plistlib.loads(data, dict_type=UniqueKeys)
    except (plistlib.InvalidFileException, ExpatError) as exc:
        raise ValueError("invalid entitlement plist") from exc
    require(isinstance(result, dict), "expected an entitlement dictionary")
    return result


def same_value(left, right):
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(same_value(left[k], right[k]) for k in left)
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(same_value(a, b) for a, b in zip(left, right))
    return left == right


def check_entitlements(expected, actual, item=None):
    require(isinstance(expected, dict) and isinstance(actual, dict), "expected dictionaries")
    diff = dict(missing=sorted(expected.keys() - actual.keys()),
                extra=sorted(actual.keys() - expected.keys()),
                changed=sorted(k for k in expected.keys() & actual.keys()
                               if not same_value(expected[k], actual[k])))
    if item is not None:
        item.update(actual_keys=sorted(actual), **diff)
    require(not any(diff.values()), f"entitlement value or type mismatch: {diff}")


def check_der(data, expected):
    """Compare the second entitlement slot using Homebrew ldid 2.1.5's encoding."""
    def field(tag, body):
        size = len(body)
        length = size.to_bytes(max(1, (size.bit_length() + 7) // 8), "big")
        if size >= 128:
            length = bytes([0x80 + len(length)]) + length
        return bytes([tag]) + length + body

    def encode(value):
        if type(value) is bool:
            return field(1, bytes([value]))
        if isinstance(value, str):
            return field(12, value.encode())
        if isinstance(value, list):
            return field(0x30, b"".join(map(encode, value)))
        if isinstance(value, dict):
            pairs = (field(0x30, encode(k) + encode(v)) for k, v in value.items())
            return field(0x31, b"".join(sorted(pairs)))
        raise ValueError("unsupported value type in entitlement profile")

    require(data == encode(expected), "DER entitlements differ from the expected profile")


# Only the slots emitted by ldid for this file-by-file ad-hoc signing recipe.
DIRECTORY, REQUIREMENTS, XML, DER, ALTERNATE = 0, 2, 5, 7, 0x1000
MAGIC = {DIRECTORY: 0xFADE0C02, REQUIREMENTS: 0xFADE0C01, XML: 0xFADE7171,
         DER: 0xFADE7172, ALTERNATE: 0xFADE0C02}


def signature_slots(blob):
    require(len(blob) >= 12, "truncated embedded signature")
    magic, length, count = struct.unpack_from(">III", blob)
    offset = 12 + 8 * count
    require(magic == 0xFADE0CC0 and offset <= length <= len(blob) and not any(blob[length:]),
            "invalid signature SuperBlob or padding")
    slots = {}
    for i in range(count):
        slot, start = struct.unpack_from(">II", blob, 12 + 8 * i)
        require(slot in MAGIC and slot not in slots and offset == start and start + 8 <= length,
                f"unexpected, duplicate or misplaced signature slot {slot}")
        kind, size = struct.unpack_from(">II", blob, start)
        offset = start + size
        require(kind == MAGIC[slot] and size > 8 and offset <= length,
                f"malformed signature slot {slot}")
        slots[slot] = blob[start:offset]
    require(offset == length and DIRECTORY in slots, "bad signature size or missing CodeDirectory")
    return slots


def check_directory(directory, code, slots):
    require(len(directory) >= 44, "truncated CodeDirectory")
    version, flags, hashes, ident, special, pages, limit, width, algorithm, platform, shift = (
        struct.unpack_from(">7I4B", directory, 8))
    digest = {1: sha1, 2: sha256}.get(algorithm)
    require(digest and width == digest().digest_size and shift in (12, 14),
            "bad CodeDirectory hash or page size")
    page = 1 << shift
    require(flags == 2 and not platform and ident == {0x20001: 44, 0x20400: 88}.get(version),
            "expected an ad-hoc CodeDirectory with a valid identifier offset")
    require(limit == len(code) and pages == (limit + page - 1) // page
            and hashes + pages * width == len(directory), "bad CodeDirectory page table")
    require(special == max(slot for slot in slots if slot < ALTERNATE)
            and ident < hashes - special * width, "bad CodeDirectory special slots")
    identifier = directory[ident:hashes - special * width]
    require(identifier.endswith(b"\0") and len(identifier) > 1 and b"\0" not in identifier[:-1],
            "invalid CodeDirectory identifier")
    for slot in (REQUIREMENTS, XML, DER):
        if slot in slots:
            start = hashes - slot * width
            require(directory[start:start + width] == digest(slots[slot]).digest(),
                    f"signature slot {slot} hash mismatch")
    for i in range(pages):
        start = hashes + i * width
        require(directory[start:start + width] == digest(code[i * page:(i + 1) * page]).digest(),
                f"code page {i} hash mismatch")
    return dict(identifier=identifier[:-1].decode(), pages=pages, algorithm=digest().name,
                cdhash=digest(directory).hexdigest()[:40])


def check_signature(data, expected, item=None):
    """Validate the thin image, embedded slots and every covered code page."""
    require(len(data) >= 32, "truncated Mach-O header")
    magic, cpu, subtype, kind, _, size = struct.unpack_from("<6I", data)
    require(magic == 0xFEEDFACF and cpu == 0x100000C and subtype & 0xFFFFFF in (0, 2)
            and kind == (2 if expected else 6), "wrong Mach-O type or architecture")
    commands = [block for cmd, block in PAYLOAD["load_commands"]("signature", data) if cmd == 0x1D]
    require(len(commands) == 1 and len(commands[0]) == 16, "expected one LC_CODE_SIGNATURE")
    start, length = struct.unpack_from("<II", commands[0], 8)
    require(start >= 32 + size and start + length == len(data), "bad LC_CODE_SIGNATURE range")
    slots = signature_slots(data[start:])
    actual = parse_entitlements(slots[XML][8:]) if XML in slots else {}
    check_entitlements(expected, actual, item)
    if expected:
        require(DER in slots, "missing DER entitlements")
        check_der(slots[DER][8:], expected)
    else:
        require(XML not in slots and DER not in slots, "library has entitlement slots")
    code = memoryview(data)[:start]
    directories = [check_directory(slots[s], code, slots) for s in (DIRECTORY, ALTERNATE) if s in slots]
    require([d["algorithm"] for d in directories] in (["sha256"], ["sha1", "sha256"]),
            "expected a SHA-256 CodeDirectory")
    return dict(offset=start, length=length, slots=sorted(slots), directories=directories)


def process(app, action, index, path, item):
    binary = app / path
    profile = ENTITLEMENTS.get(path)
    expected = parse_entitlements(profile.read_bytes()) if profile else {}
    item.update(profile=profile.relative_to(ROOT).as_posix() if profile else "-",
                expected_keys=sorted(expected))
    require(len(expected) == KEY_COUNTS[index - 1], "wrong process entitlement count")
    info = binary.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and binary.resolve(strict=True) == binary,
            "expected a single regular file through real directories")
    require(not profile or info.st_mode & 0o111, "process is not executable")
    identifier = "com.mac.virtual" if path == "VirtualMac" else binary.name
    item["identifier"] = identifier
    if action == "sign":
        if path in RELEASE_LIBRARIES:
            binary.write_bytes(ldid_library(path, binary.read_bytes(), item))
        subprocess.run(["ldid", "-Cadhoc", "-I" + identifier,
                        "-S" + str(profile) if profile else "-S", binary], check=True)
    else:
        data = binary.read_bytes()
        item["signature"] = check_signature(data, expected, item)
        require(all(cd["identifier"] == identifier for cd in item["signature"]["directories"]),
                "unexpected signing identifier")
        if path in RELEASE_LIBRARIES:
            original = (Path(os.environ["TREE"]) / path).read_bytes()
            signature = data[item["signature"]["offset"]:]
            require(data == ldid_library(path, original, item, signature=signature),
                    "signed library differs from the expected release layout or content")
        output = subprocess.run(["ldid", "-e", binary], check=True, stdout=subprocess.PIPE).stdout
        check_entitlements(expected, parse_entitlements(output) if output else {}, item)
        subprocess.run([sys.executable, SCRIPTS / "audit-entitlements.py", profile or "-", binary],
                       check=True)
    item["sha256"] = sha256(binary.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sign", "audit"))
    action = parser.parse_args().action
    app = Path(os.environ["APP"]).resolve(strict=True)
    report = Path(os.environ["LOGS"]) / ("sign.json" if action == "sign" else "entitlements.json")
    require(len(ORDER) == len(set(ORDER)) == 27 and set(ORDER[-6:]) == ENTITLEMENTS.keys(),
            "invalid iOS signing plan")
    result = dict(action=action, total=len(ORDER), completed=0, items=[])
    for index, path in enumerate(ORDER, 1):
        item = dict(index=index, path=path)
        result["items"].append(item)
        print(f"{action} {index}/{len(ORDER)} {path}", flush=True)
        try:
            process(app, action, index, path, item)
            if path == "VZHostCompat.dylib":
                require((app / path).read_bytes() == (app / "Install" / path).read_bytes(),
                        "signed VZHostCompat copies differ")
            result["completed"] += 1
        except Exception as exc:
            item["error"] = str(exc)
            result["error"] = f"{action} failed for {path}: {exc}"
            raise SystemExit(result["error"]) from exc
        finally:
            report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{action} complete: 21 libraries, 6 processes, {sum(KEY_COUNTS)} entitlement keys")


if __name__ == "__main__":
    main()
