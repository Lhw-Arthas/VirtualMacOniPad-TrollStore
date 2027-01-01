#!/usr/bin/env python3
"""Read unsigned Release-iphoneos products and their app destinations. Emit only JSON on stdout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import runpy
import stat
import struct
import sys
from types import SimpleNamespace
import uuid
import xml.etree.ElementTree as ET

SCRIPTS = Path(__file__).resolve().parent
P = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "validate-payload.py")))
CI = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "validate-compile-check.py")))
APP = "VirtualMac.app/"
EXECUTABLES = {"VirtualMac", "install-launcher", "install-usbmuxd", "install-macos"}
IOKIT = "/System/Library/Frameworks/IOKit.framework/IOKit"
IOKIT_VERSIONED = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
LOADS = {
    0xC: "LC_LOAD_DYLIB", 0x80000018: "LC_LOAD_WEAK_DYLIB", 0x8000001F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB", 0x80000023: "LC_LOAD_UPWARD_DYLIB",
}
LC_SYMTAB, LC_ID_DYLIB, LC_UUID, LC_BUILD_VERSION = 0x2, 0xD, 0x1B, 0x32
LC_CODE_SIGNATURE, LC_DYLD_CHAINED_FIXUPS = 0x1D, 0x80000034
LEGACY_MIN_VERSION = {0x24, 0x25, 0x2F, 0x30}  # LC_VERSION_MIN_{MACOSX,IPHONEOS,TVOS,WATCHOS}
MH_TWOLEVEL, N_STAB, N_TYPE, N_EXT, N_WEAK_REF = 0x80, 0xE0, 0x0E, 1, 0x40
ORDINALS = {None: "flat_namespace", 0: "self", 0xFE: "dynamic_lookup", 0xFF: "executable"}


def inventory():
    """Only the scheme products and xcode rows, never an arbitrary tree or the 73-input stage."""
    generator = runpy.run_path(str(SCRIPTS / "generate-xcode-project.py"))
    standalone = runpy.run_path(str(SCRIPTS / "validate-standalone.py"))
    pbx = standalone["checked_project"](generator)
    scheme = ET.parse(CI.PROJECT / "xcshareddata/xcschemes/VirtualMac.xcscheme")
    products = CI.scheme_products(pbx, scheme)
    release = P.evidence()
    plan = P.check_manifest(P.read_manifest(), P.expected_entries(release, generator))
    destinations = {path: row.source for path, row in plan.items() if row.rule == "xcode"}
    names = EXECUTABLES | {name.removesuffix(".dylib") for name in P.PRODUCT_REEXPORTS}
    P.require(len(destinations) == 14 and set(destinations.values()) == set(products) == names
              and {p for p, t in destinations.items() if t == "VZHostCompat"} == set(P.HOST_COPIES),
              "expected 13 products and 14 app destinations including both VZHostCompat copies")
    for target, path in products.items():
        filename = target if target in EXECUTABLES else target + ".dylib"
        P.require(path == (APP if target == "VirtualMac" else "") + filename, f"wrong product path: {path}")
    dynamic = {t for t, (_, _, _, flags) in generator["TARGETS"].items()
               if "-Wl,-undefined,dynamic_lookup" in flags}
    interfaces = P.IOKIT["inventory"]()
    iokit = {t: sorted("_" + r.symbol for r in interfaces if r.unit == unit)
             for t, unit in P.IOKIT["UNITS"].items()}
    return SimpleNamespace(products=products, destinations=destinations, dynamic=dynamic, iokit=iokit,
                           old_hashes={r["sha256"] for r in release.values()},
                           old_uuids={r["uuid"] for r in release.values()})


def read_product(root, relative):
    # The build also contains resources and unrelated intermediates. Never follow
    # a substitute link, including on case-insensitive runner volumes.
    path = root
    for part in PurePosixPath(relative).parts:
        P.require(stat.S_ISDIR(path.lstat().st_mode), f"not a real directory: {path.name}")
        P.require(part in {child.name for child in path.iterdir()}, f"missing or wrong case: {part}")
        path /= part
    info = path.lstat()
    P.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0,
              "expected a nonempty regular file with one link")
    return path.read_bytes()


def undefined_symbols(data, block, flags, dependencies, start):
    """Decode external undefined nlist_64 entries. Ordinals describe link intent, not device providers."""
    P.require(len(block) == 24, "invalid LC_SYMTAB size")
    offset, count, strings, size = struct.unpack_from("<4I", block, 8)
    end = strings + size
    P.require(start <= offset <= offset + 16 * count <= strings and end <= len(data),
              "invalid LC_SYMTAB ranges")
    symbols = []
    for position in range(offset, offset + 16 * count, 16):
        index, kind, _, desc, _ = struct.unpack_from("<IBBHQ", data, position)
        if kind & N_STAB or not kind & N_EXT or kind & N_TYPE not in (0, 0xC):  # N_UNDF, N_PBUD
            continue
        stop = data.find(b"\0", strings + index, end)
        P.require(index < size and stop > strings + index, "invalid undefined symbol name")
        name = data[strings + index:stop].decode("utf-8")
        ordinal = desc >> 8 if flags & MH_TWOLEVEL else None
        if ordinal in ORDINALS:
            library = ORDINALS[ordinal]
        else:
            P.require(ordinal <= len(dependencies), f"bad library ordinal for {name}")
            library = dependencies[ordinal - 1]["name"]
        symbols.append({"name": name, "library": library, "weak": bool(desc & N_WEAK_REF)})
    return symbols


def version(value):
    return f"{value >> 16}.{(value >> 8) & 255}" + (f".{value & 255}" if value & 255 else "")


def inspect_image(row, data, plan):
    target, path = row["target"], row["path"]
    library = target not in EXECUTABLES
    P.require(len(data) >= 32, "truncated Mach-O header")
    magic, cpu, sub, kind, _, size, flags, _ = struct.unpack_from("<8I", data)
    P.require(magic == 0xFEEDFACF, "expected a thin little-endian 64-bit Mach-O")
    subtype = sub & 0xFFFFFF  # arm64e ABI capabilities occupy the high byte
    arch = {0: "arm64", 2: "arm64e"}.get(subtype) if cpu == 0x100000C else None
    row.update(architecture=arch, cpu_type=cpu, cpu_subtype=sub, file_type=kind)
    commands = {}
    deps = []
    for cmd, block in P.load_commands(path, data):
        P.require(cmd not in LEGACY_MIN_VERSION, "unexpected legacy minimum version command")
        if cmd in (LC_UUID, LC_BUILD_VERSION, LC_ID_DYLIB, LC_SYMTAB, LC_DYLD_CHAINED_FIXUPS, LC_CODE_SIGNATURE):
            P.require(cmd not in commands, f"duplicate load command {cmd:#x}")
            commands[cmd] = block
        if cmd in LOADS:
            name = P.dylib_name(block, path, LOADS[cmd]).decode("utf-8")
            deps.append({"command": LOADS[cmd], "name": name})
        # Do not silently ignore a weak, re-export or upward command missing LC_REQ_DYLD.
        P.require(cmd not in (0x18, 0x1F, 0x23), "invalid dylib command without LC_REQ_DYLD")
    identity = commands.get(LC_UUID, b"")
    build = commands.get(LC_BUILD_VERSION, b"")
    P.require(len(identity) == 24, "missing or malformed LC_UUID")
    row["uuid"] = str(uuid.UUID(bytes=identity[8:])).upper()
    P.require(len(build) >= 24, "missing or malformed LC_BUILD_VERSION")
    platform, minimum, sdk, tools = struct.unpack_from("<4I", build, 8)
    P.require(len(build) == 24 + tools * 8, "invalid LC_BUILD_VERSION tool count")
    install = (P.dylib_name(commands[LC_ID_DYLIB], path, "LC_ID_DYLIB").decode("utf-8")
               if LC_ID_DYLIB in commands else None)
    reexports = [d["name"] for d in deps if d["command"] == "LC_REEXPORT_DYLIB"]
    iokit = [d for d in deps if any(part.lower().startswith("iokit") for part in d["name"].split("/"))]
    row.update(platform=platform, minimum_os=version(minimum), sdk=version(sdk), install_name=install,
               reexports=reexports, dependencies=deps, iokit_dependencies=iokit,
               chained_fixups=LC_DYLD_CHAINED_FIXUPS in commands, code_signature=LC_CODE_SIGNATURE in commands,
               dynamic_lookup_configured=target in plan.dynamic)
    symbols = (undefined_symbols(data, commands[LC_SYMTAB], flags, deps, 32 + size)
               if LC_SYMTAB in commands else None)
    row["undefined_symbols"] = symbols
    row["dynamic_lookup_symbols"] = (None if symbols is None else
                                     [s["name"] for s in symbols if s["library"] == "dynamic_lookup"])
    if target in plan.iokit:
        # A missing nlist entry can reflect optimization or runtime lookup.
        imports = {s["name"]: s["library"] for s in symbols or ()}
        row["iokit_symbol_libraries"] = {name: imports.get(name) for name in plan.iokit[target]}

    filename = target + ".dylib"
    expected_reexports = [n.decode() for n in P.PRODUCT_REEXPORTS[filename]] if library else []
    P.require((arch, kind) == (("arm64e", 6) if library else ("arm64", 2)), "wrong architecture or Mach-O type")
    P.require(identity[8:] != bytes(16) and row["uuid"] not in plan.old_uuids, "zero or old release UUID")
    P.require(row["sha256"] not in plan.old_hashes, "old release SHA-256")
    P.require((platform, minimum) == (2, 0x100200), "expected iOS platform 2, minimum 16.2")
    P.require(install == ("@rpath/" + filename if library else None), "wrong LC_ID_DYLIB")
    P.require(reexports == expected_reexports, f"expected re-exports {expected_reexports}")
    if target in plan.iokit:
        # Both names resolve to the same image on 20C65. Keep the literal name for copy comparison.
        P.require(len(iokit) == 1 and iokit[0]["command"] == "LC_LOAD_DYLIB"
                  and iokit[0]["name"] in (IOKIT, IOKIT_VERSIONED),
                  f"expected exactly one LC_LOAD_DYLIB for {IOKIT} or {IOKIT_VERSIONED}")
    else:
        P.require(not iokit, "expected IOKit dependencies []")
    if target in ("VirtualMac", "install-macos"):
        P.require(all(PurePosixPath(d["name"]).name.lower() != P.HOST_PRODUCT.lower() for d in deps),
                  "unexpected direct VZHostCompat dependency")


def audit(plan, read):
    products, destinations, errors = {}, {}, []
    host_paths = [APP + name for name in P.HOST_COPIES]
    hosts = {}

    def inspect(target, path):
        row = {"target": target, "path": path}
        try:
            data = read(path)
            row.update(size=len(data), sha256=sha256(data).hexdigest())
            if path in host_paths:
                hosts[path] = data
            inspect_image(row, data, plan)
        except (ValueError, OSError, struct.error) as exc:
            errors.append(f"{path}: {exc}")
        return row

    seen = {}
    for target, path in plan.products.items():
        row = products[target] = inspect(target, path)
        for key in ("uuid", "sha256"):
            if key in row:
                other = seen.setdefault((key, row[key]), target)
                if target != other:
                    errors.append(f"{target} and {other} share {key}")
    for name, target in plan.destinations.items():
        path = APP + name
        source = products[target]
        # The main executable is already in the app. Xcode's builtin-copy
        # may strip the other products, preserving UUID and dependencies.
        row = source.copy() if path == source["path"] else inspect(target, path)
        destinations[name] = row
        if "sha256" in source and "sha256" in row:
            row["same_bytes_as_product"] = row["sha256"] == source["sha256"]
        for key in ("uuid", "cpu_subtype", "dependencies", "sdk"):
            if key in source and key in row and source[key] != row[key]:
                errors.append(f"{path}: {key} differs from {source['path']}")
    identical = len(hosts) == 2 and hosts[host_paths[0]] == hosts[host_paths[1]]
    if not identical:
        errors.append("missing or inconsistent VZHostCompat app copies")
    return {"ok": not errors, "products": products, "destinations": destinations,
            "vz_host_copies_identical": identical, "errors": errors}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--products", required=True, type=Path, help="existing Release-iphoneos directory")
    args = parser.parse_args()
    try:
        report = audit(inventory(), lambda path: read_product(args.products, path))
    except (KeyError, ValueError, OSError, ET.ParseError) as exc:
        report = {"ok": False, "errors": [f"product inventory: {exc}"]}
    json.dump(report, sys.stdout, indent=2)
    print()
    if not report["ok"]:
        for error in report["errors"]:
            print(f"product audit failed: {error}", file=sys.stderr)
        return 2
    print("Product audit passed: 13 products, 14 app destinations.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
