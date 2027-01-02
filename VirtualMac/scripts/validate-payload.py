#!/usr/bin/env python3
"""Check the iPadOS 16.2 input plan and, optionally, a pre-signing input tree. Read only."""
import argparse
import ast
from collections import Counter
import csv
from hashlib import sha256
import io
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import runpy
import shlex
import stat
import struct
import tarfile
from typing import NamedTuple
import uuid
from xml.parsers.expat import ExpatError
import zlib

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "VirtualMac/scripts"
DOCS = ROOT / "docs"
AUDIT = runpy.run_path(str(SCRIPTS / "audit-release-inputs.py"))
GUEST_TOOLS = runpy.run_path(str(SCRIPTS / "validate-guest-tools.py"))
IOKIT = runpy.run_path(str(SCRIPTS / "validate-iokit.py"))
PATCH = runpy.run_path(str(ROOT / "VirtualMac/vz/patches/patch_mobiledevice_mux.py"))
# Pin the reviewed 1.2.4 evidence independently of the editable selection.
EVIDENCE_SHA256 = "603183f452ff98fe974980f88a85d001942ded4e2c0696bf46c39288ee29110f"
INSTALL = "payload/Installation.xpc/Contents/Frameworks/"
CLIENT = INSTALL + "MobileDevice.framework/Versions/A/MobileDevice"
VMM_INFO = "payload/VirtualMachine.xpc/Contents/Info.plist"
VMM_NAME = "com.apple.Virtualization.VirtualMachine"
VMM_BINARY = "payload/VirtualMachine.xpc/Contents/MacOS/" + VMM_NAME
VMM_RELEASE = (1939680, "2f8f813777559ee15f2903b3cb4f55118fbbd26ce5a5f07141181776ce179d4a",
               "BAC451C3-70AB-3259-B77E-91F5673D15E1")
VT_FILE = "VideoToolbox.framework/VideoToolbox"
VT_BINARY = "payload/Frameworks/" + VT_FILE
VT_UUID = "3CDCD75D-0D43-3B00-8F86-8F3DCED33F5D"
VT_INSTALL = "/System/Library/Frameworks/" + VT_FILE
VT_VMM_LOAD = "@loader_path/../../../Frameworks/" + VT_FILE
VT_SUPPORT = "VideoToolboxParavirtualizationSupport"
VT_SUPPORT_FILE = f"{VT_SUPPORT}.framework/{VT_SUPPORT}"
VT_SUPPORT_SYSTEM = "/System/Library/PrivateFrameworks/" + VT_SUPPORT_FILE
VT_SUPPORT_LEGACY = "@loader_path/../" + VT_SUPPORT_FILE
VT_SUPPORT_UUID = "E13E3D99-0D6A-3C9B-A1FB-2B76E247A7B6"  # Excluded deb copy, never a system UUID.
VMM_REEXPORTS = {"MetalCompat": "Metal", "LaunchServicesCompat": "CoreServices"}
METAL_VMM_LOAD = "@loader_path/../../../Frameworks/MetalCompat.dylib"
HV_FRAMEWORK = "payload/Frameworks/Hypervisor.framework/"
HV_ENTRY = HV_FRAMEWORK + "Hypervisor"
HV_BINARY = HV_FRAMEWORK + "Versions/A/Hypervisor"
HV_INSTALL = "/System/Library/Frameworks/Hypervisor.framework/Hypervisor"
HV_VMM_LOAD = "@loader_path/../../../Frameworks/Hypervisor.framework/Hypervisor"
VZ_BINARY = "payload/Frameworks/Virtualization.framework/Versions/A/Virtualization"
LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB = 0xC, 0xD, 0x80000018
DYLIB_LOADS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, 0x8000001F, 0x20, 0x80000023}  # normal, weak, reexport, lazy, upward
VMNET_BINARY = "payload/Frameworks/vmnet.framework/vmnet"
NETRB_BINARY = "payload/Frameworks/Netrb.framework/Netrb"
VMNET_PRELOAD = VMNET_BINARY.removeprefix("payload/").encode()
VMNET_IDS = {
    VMNET_BINARY: "/System/Library/Frameworks/vmnet.framework/vmnet",
    NETRB_BINARY: "/System/Library/PrivateFrameworks/Netrb.framework/Netrb",
}
# Pre-signing expectations. The release TSV records identities, not command kinds.
VMNET_LOADS = {
    VMM_BINARY: (LC_LOAD_DYLIB, "@loader_path/../../../Frameworks/vmnet.framework/vmnet", VMNET_BINARY),
    VZ_BINARY: (LC_LOAD_WEAK_DYLIB, "@loader_path/../../../vmnet.framework/vmnet", VMNET_BINARY),
    VMNET_BINARY: (LC_LOAD_DYLIB, "@loader_path/../Netrb.framework/Netrb", NETRB_BINARY),
}
HOST_PRODUCT = "VZHostCompat.dylib"
HOST_COPIES = (HOST_PRODUCT, "Install/" + HOST_PRODUCT)
HOST_SOURCES = ("vzxpchook.m", "VZPersonaSpawn.c")
HOST_FRAMEWORKS = {
    "VirtualMac": "AVFAudio CoreFoundation CoreImage Foundation GameController Metal QuartzCore Security "
                  "UIKit UniformTypeIdentifiers",
    "install-macos": "Foundation Metal UIKit",
}
LS_SOURCES = ("lsshim.m", "vmmhook.m", "VZNativeTouchBackend.m", "pvg_trace.m")
LS_FRAMEWORKS = "AVFAudio CoreFoundation Foundation IOKit Metal"
METAL_SOURCES = ("native_bc_texture_support.m", "metalshim.m")
METAL_HEADER = "native_bc_texture_support.h"
PVG_FRAMEWORK = "payload/Frameworks/ParavirtualizedGraphics.framework/"
PVG_BINARY = PVG_FRAMEWORK + "Versions/A/ParavirtualizedGraphics"
PVG_UUID = "732073AB-34E5-38C9-A919-53B628977BDB"
SERIALIZER_FRAMEWORK = "payload/Frameworks/MetalSerializer.framework/"
SERIALIZER_BINARY = SERIALIZER_FRAMEWORK + "Versions/A/MetalSerializer"
SERIALIZER_UUID = "9C249FB4-2C87-3099-807B-2A3B063C79FA"
SERIALIZER_INFO_SHA256 = "a0fdc113e5aeecc56fff3023cb48880b627e4ae1056c7bc5a9ac8324d3b13345"
# Expected flattened IDs and PVG's load name. The evidence table does not contain load commands.
GRAPHICS_IDS = {
    PVG_BINARY: "/System/Library/Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics",
    SERIALIZER_BINARY: "/System/Library/PrivateFrameworks/MetalSerializer.framework/MetalSerializer",
}
SERIALIZER_LOAD = "@loader_path/../../../MetalSerializer.framework/MetalSerializer"
PVG_LIBRARY = PVG_FRAMEWORK + "Versions/A/Resources/default.metallib"
PVG_LIBRARY_SHA256 = "85c7fa62f78d165b93b01dba3b6a1b23e496ac0a474e9fed6cf13ebe96481dd9"
PVG_SHADER = "vz/shaders/pvg_display.metal"
PVG_SHADER_SHA256 = "f6eb7bc103df328e96887e5fd7db50036b50c35eded967cb4ff7090e1dd6af58"
VMM_MINIMUM = "16.2"
VMM_IDENTITY = {"CFBundleExecutable": VMM_NAME, "CFBundleIdentifier": VMM_NAME,
                "CFBundleVersion": "104.7.1"}
VMM_PLATFORM_KEYS = {"CFBundleSupportedPlatforms", "MinimumOSVersion", "LSMinimumSystemVersion",
                     "DTPlatformName", "DTPlatformVersion", "DTSDKName"}
GUEST = GUEST_TOOLS["ARCHIVE"]
GUEST_ENTRY = ("guest-tools", "VirtualMac/" + GUEST_TOOLS["RECIPE"], GUEST)
ICON_DIR = "VirtualMac/assets/AppIcons"
ICON_MASTER = "VirtualMac/assets/VirtualMac.png"
APP_PLIST = "VirtualMac/vz/host/VirtualMac-Info.plist"
# Independent of the generator's file list. The 83.5 pt iPad icon is 167 px.
ICON_PIXELS = {
    "AppIcon1024x1024.png": 1024,
    "AppIcon60x60@2x.png": 120,
    "AppIcon60x60@3x.png": 180,
    "AppIcon76x76@2x.png": 152,
    "AppIcon83.5x83.5@2x.png": 167,
}
# Installation.xpc loads InstallationCompat. Only the other five adapters
# are relative dependencies of the iPadOS 16 MobileDevice client.
INSTALL_STUBS = {
    "InstallationCompat.dylib": "DiskArbitration",
    "CoreServicesCompat.dylib": None,
    "CoreUtilsCompat.dylib": "CoreUtils",
    "CrashReporterCompat.dylib": None,
    "DiskImagesCompat.dylib": "DiskImages",
    "SecurityCompat.dylib": "Security",
}
RESTORE_PRODUCTS = set(INSTALL_STUBS) - {"InstallationCompat.dylib"}
REEXPORTS = {
    "DiskArbitration": ("/System/Library/PrivateFrameworks/DiskArbitration.framework/DiskArbitration",
                        ["_DADiskCreateFromBSDName", "_DADiskMountWithArguments",
                         "_DASessionCreate", "_DASessionSetDispatchQueue"]),
    "CoreUtils": ("/System/Library/PrivateFrameworks/CoreUtils.framework/CoreUtils",
                  ["_CryptoHKDF", "_kCryptoHashDescriptor_SHA512"]),
    "DiskImages": ("/System/Library/PrivateFrameworks/DiskImages.framework/DiskImages",
                   ["_DICopyStrError", "_DIHLDiskImageAttach", "_DIInitialize"]),
    "Security": ("/System/Library/Frameworks/Security.framework/Security", ["_SecItemCopyMatching"]),
}
# The two VMM framework paths are pre-signing expectations. The SDK
# stubs, real linker output and 20C65 providers still need verification.
PRODUCT_REEXPORTS = {name: [REEXPORTS[stub][0].encode()] if stub else []
                     for name, stub in INSTALL_STUBS.items()}
PRODUCT_REEXPORTS[HOST_PRODUCT] = []
for target, framework in VMM_REEXPORTS.items():
    PRODUCT_REEXPORTS[target + ".dylib"] = [f"/System/Library/Frameworks/{framework}.framework/{framework}".encode()]
# Observable strings used by the current adapters. These cannot prove provenance.
PRODUCT_STRINGS = {
    "VirtualMac": (b"Install/install-launcher", b"VZHostCompat", b"vz_rebind_virtualization", b"vz_host_vm_started",
                   b"Frameworks/Hypervisor.framework/Hypervisor", VMNET_PRELOAD),
    "install-launcher": (b"Install/install-usbmuxd", b"Install/install-macos"),
    "install-usbmuxd": (b"VZ_RUN_ROOT", b"usb.sock", b"mux.sock"),
    "install-macos": (b"./mux.sock", b"Install/VZHostCompat.dylib", b"vz_rebind_virtualization", HV_ENTRY.encode()),
    HOST_PRODUCT: (b"VZ_RUN_ROOT",),
    "InstallationCompat.dylib": (b"VZ_RUN_ROOT", b"usb.sock", b"mux.sock"),
    "LaunchServicesCompat.dylib": (b"VZ_RUN_ROOT", b"usb.sock"),
    "MetalCompat.dylib": (b"VZ_METAL_BC_SUPPORT",),
}


class Entry(NamedTuple):
    rule: str
    source: str
    app_path: str
    symlink: str = "-"


VMM_ENTRY = Entry("deb-vmm-plist", "var/root/VirtualMac/" + VMM_INFO, VMM_INFO)
PVG_ENTRY = Entry("deb-file", "var/root/VirtualMac/" + PVG_LIBRARY, PVG_LIBRARY)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def evidence():
    data = (DOCS / "phase4-release.tsv").read_bytes().replace(b"\r\n", b"\n")
    AUDIT["verify"](data, EVIDENCE_SHA256, "phase4-release.tsv")
    rows = csv.DictReader(io.StringIO(data.decode("utf-8")), delimiter="\t")
    return {row["deb_path"]: row for row in rows}


def read_manifest():
    with (DOCS / "phase4-payload.tsv").open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(stream, delimiter="\t", strict=True)
        require(next(rows, []) == list(Entry._fields), "wrong payload header")
        result = []
        for row in rows:
            require(len(row) == 4, f"payload line {rows.line_num}: expected four fields")
            result.append(Entry(*row))
        return result


def expected_entries(release, generator):
    # No deb adapter is eligible, including the five classified as 'restore'.
    for source, row in release.items():
        role, dest, link = row["role"], row["app_path"], row["symlink"]
        if role in ("network", "legacy", "alias", "exclude"):
            reason = "deployment" if role == "exclude" else role
            if source.endswith("/Resources/usbmuxd"):
                reason = "usbmuxd"
            yield Entry("exclude-" + reason, source, "-")
        elif role == "rebuild" or dest.endswith("Compat.dylib"):
            yield Entry("exclude-rebuild", source, "-")
        elif link != "-":
            yield Entry("deb-link", source, dest, link)
        elif source.endswith(".ipados16"):
            require(source == "var/root/VirtualMac/" + dest + ".ipados16", source)
            yield Entry("deb-reroute16" if dest == CLIENT else "deb-xpc16", source, dest)
        elif dest == VMM_INFO:
            require(source == VMM_ENTRY.source and role == "vm", f"wrong VMM plist source: {source}")
            yield VMM_ENTRY
        else:
            require(role in ("vm", "graphics", "restore", "icon"), source)
            yield Entry("deb-icon" if role == "icon" else "deb-file", source, dest)

    yield Entry("xcode", "VirtualMac", "VirtualMac")
    for directory, targets in generator["COPY"].items():
        for name in targets:
            kind = generator["TARGETS"][name][0]
            filename = name + generator["PRODUCTS"][kind][1]
            yield Entry("xcode", name, str(PurePosixPath(directory, filename)))
    yield Entry(*GUEST_ENTRY)


def directories(paths):
    return {str(parent) for path in paths for parent in PurePosixPath(path).parents
            if str(parent) != "."}


def check_manifest(rows, expected):
    wanted, actual = set(expected), set(rows)
    require(len(actual) == len(rows), "duplicate payload row")
    require(not actual - wanted, f"unapproved payload row: {sorted(actual - wanted)[:1]}")
    require(not wanted - actual, f"missing payload row: {sorted(wanted - actual)[:1]}")
    plan = {}
    for item in rows:
        path = item.app_path
        if path == "-":
            continue
        require(not re.search(r"[:\\\x00]|(?:^|/)\.{0,2}(?:/|$)|\.ipados", path), path)
        require(path not in plan, f"duplicate target {path}")
        plan[path] = item
    folders = directories(plan)
    require(not folders.intersection(plan), "file used as directory")
    require(len({p.casefold() for p in folders.union(plan)}) == len(folders) + len(plan),
            "case collision in payload")
    return plan


def check_layout(plan, actual):
    """Compare all leaves, including literal symlinks. Never dereference on disk."""
    missing, extra = plan.keys() - actual.keys(), actual.keys() - plan.keys()
    require(not missing, f"missing input: {sorted(missing)[:1]}")
    require(not extra, f"unexpected input: {sorted(extra)[:1]}")
    links = {}
    for path, target in actual.items():
        if target is not None:
            require(all(part not in ("", ".", "..") for part in target.split("/"))
                    and not re.search(r"[:\\\x00]", target), f"unsafe symlink {path} -> {target}")
            links[path] = target
        expected = plan[path].symlink
        require(target == (None if expected == "-" else expected),
                f"wrong link or file type: {path} -> {target}")
    folders = directories(plan)
    for path in links:
        resolved = AUDIT["resolve"](path, links)
        require(resolved in folders or resolved in plan, f"dangling symlink: {path}")
    return links


def check_icon_data(name, data, row):
    size = ICON_PIXELS[name]
    # All five pinned files start with a 13-byte IHDR, 8-bit RGB, no interlace.
    header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    require(data.startswith(header), f"{name}: expected {size}x{size} RGB PNG")
    require(len(data) == int(row["bytes"]), f"wrong length: {name}")
    AUDIT["verify"](data, row["sha256"], name)


def check_icon_sources(plan, release):
    icons = {path: item for path, item in plan.items() if item.rule == "deb-icon"}
    expected = {name: Entry("deb-icon", "var/jb/Applications/VirtualMac.app/" + name, name)
                for name in ICON_PIXELS}
    require(icons == expected, "wrong icon manifest sources or destinations")
    directory = ROOT / ICON_DIR
    check_layout(icons, scan_tree(directory, icons))
    for name, item in icons.items():
        row = release[item.source]
        require(row["role"] == "icon" and row["app_path"] == name and row["symlink"] == "-",
                f"wrong release icon: {name}")
        data = (directory / name).read_bytes()
        check_icon_data(name, data, row)
        if name == "AppIcon1024x1024.png":
            master = ROOT / ICON_MASTER
            require(master.is_file() and not master.is_symlink() and data == master.read_bytes(),
                    f"{name} differs from {ICON_MASTER}")


def load_info(data):
    class UniqueKeys(dict):
        def __setitem__(self, key, value):
            require(isinstance(key, str), "invalid Info.plist key")
            require(key not in self, f"duplicate Info.plist key: {key}")
            super().__setitem__(key, value)

    try:
        info = plistlib.loads(data, dict_type=UniqueKeys)
    except (plistlib.InvalidFileException, ExpatError, TypeError, IndexError, OverflowError) as error:
        raise ValueError(f"invalid Info.plist: {error}") from error
    require(isinstance(info, dict), "expected Info.plist dictionary")
    return info


def check_icon_plist(data):
    info = load_info(data)
    # The two scales share a basename. The unscaled 1024 master is copy-only.
    primary = ["AppIcon60x60"]
    ipad = primary + ["AppIcon76x76", "AppIcon83.5x83.5"]
    expected = {key: {"CFBundlePrimaryIcon": {"CFBundleIconFiles": names}}
                for key, names in (("CFBundleIcons", primary), ("CFBundleIcons~ipad", ipad))}
    require({k: v for k, v in info.items() if k.startswith("CFBundleIcon")} == expected,
            "wrong CFBundleIcons or CFBundleIcons~ipad references")
    return info


def check_vmm_plist(data, row, original=None):
    """Check final metadata separately from the immutable deb member digest."""
    require(sha256(data).hexdigest() != row["sha256"], "VMM: original MacOSX plist is not a final input")
    info = load_info(data)
    for key, expected in {**VMM_IDENTITY, "CFBundleSupportedPlatforms": ["iPhoneOS"],
                          "MinimumOSVersion": VMM_MINIMUM}.items():
        require(info.get(key) == expected, f"VMM: expected {key} = {expected!r}")
    protected = VMM_IDENTITY.keys() | VMM_PLATFORM_KEYS
    for key in info:
        require(not key.startswith("LSMinimumSystemVersion"), f"VMM: forbidden macOS key {key}")
        # Device/platform-qualified keys can override the plain value on iPad.
        base = re.split(r"[-~]", key, maxsplit=1)[0]
        require(base == key or base not in protected, f"VMM: unexpected override {key}")
    # Build metadata is optional. Never infer the actual SDK from these tags.
    for key, allowed in (("DTPlatformName", ("iphoneos",)), ("DTPlatformVersion", (VMM_MINIMUM,)),
                         ("DTSDKName", ("iphoneos" + VMM_MINIMUM, "iphoneos" + VMM_MINIMUM + ".internal"))):
        require(key not in info or info[key] in allowed, f"VMM: inconsistent {key}")

    if original is not None:
        require(len(original) == int(row["bytes"]), "wrong length: original VMM Info.plist")
        AUDIT["verify"](original, row["sha256"], "original VMM Info.plist")
        upstream = load_info(original)
        require(upstream.get("CFBundleSupportedPlatforms") == ["MacOSX"]
                and upstream.get("LSMinimumSystemVersion") == "13.2", "wrong upstream VMM platform")

        def preserved(fields):
            # Compare typed values independent of XML/binary encoding and key order.
            return plistlib.dumps({k: v for k, v in fields.items() if k not in VMM_PLATFORM_KEYS},
                                  fmt=plistlib.FMT_BINARY)

        require(preserved(info) == preserved(upstream), "VMM: non-platform Info.plist fields changed")


def settings(objects, owner):
    ids = objects[owner["buildConfigurationList"]]["buildConfigurations"]
    require(sorted(objects[i]["name"] for i in ids) == ["Debug", "Release"],
            f"missing configuration for {owner.get('name', 'project')}")
    return {objects[i]["name"]: objects[i]["buildSettings"] for i in ids}


def check_project_settings(pbx, app_info):
    """Check inheritance independently of the generator, including conditional overrides."""
    require(not any(key.startswith("UIDeviceFamily") for key in app_info),
            "remove UIDeviceFamily from the source Info.plist")
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    targets = [objects[t] for t in project["targets"]]
    names = {product.removesuffix(".dylib") for product in set(PRODUCT_STRINGS) | RESTORE_PRODUCTS}
    require(len(targets) == 13 and {t["name"] for t in targets} == names, "expected 13 standalone targets")

    common = dict(TARGETED_DEVICE_FAMILY="2", ALWAYS_SEARCH_USER_PATHS="NO")
    # Pin the include order independently of restore-deps.py. The first matching header wins.
    mux = dict(USE_HEADERMAP="NO", HEADER_SEARCH_PATHS=[
        "$(SRCROOT)/VirtualMac/vz/install/mux",
        "$(SRCROOT)/VirtualMac/vendor/restore/usbmuxd/src",
        "$(SRCROOT)/VirtualMac/vendor/restore/libimobiledevice-glue/include",
        "$(SRCROOT)/VirtualMac/vendor/restore/libplist/include",
        "$(SRCROOT)/VirtualMac/vendor/restore/libplist/src",
        "$(SRCROOT)/VirtualMac/vendor/restore/libplist/libcnary/include",
    ])
    protected = {*common, *mux, "USER_HEADER_SEARCH_PATHS"}

    def check(owner, expected):
        name = owner.get("name", "project")
        for cid in objects[owner["buildConfigurationList"]]["buildConfigurations"]:
            require("baseConfigurationReference" not in objects[cid], f"unexpected {name} base configuration")
        for mode, cfg in settings(objects, owner).items():
            for key, value in expected.items():
                require(cfg.get(key) == value, f"{name} {mode}: expected {key}={value}")
            for key in cfg:
                if key.partition("[")[0] in protected or key.startswith(
                        ("INFOPLIST_KEY_UIDeviceFamily", "HEADERMAP_")):
                    require(key in expected, f"{name} {mode}: unexpected {key} override")

    check(project, common)
    for target in targets:
        check(target, mux if target["name"] == "install-usbmuxd" else {})


def phase_inputs(pbx):
    objects = pbx["objects"]
    for tid in objects[pbx["rootObject"]]["targets"]:
        target = objects[tid]
        for phase_id in target["buildPhases"]:
            phase = objects[phase_id]
            for build_id in phase["files"]:
                yield target["name"], phase, objects[build_id]


def stub_path(framework):
    return f"VirtualMac/vz/host/{framework}-iOS.tbd"


def stub_flag(framework):
    return "-Wl,-reexport_library,$(SRCROOT)/" + stub_path(framework)


def check_iokit_project(pbx):
    """Check the actual SDK links independently of generator/project equality."""
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    units = IOKIT["UNITS"]
    links = {
        "LaunchServicesCompat": (LS_FRAMEWORKS, "-Wl,-reexport_framework,CoreServices"),
        "InstallationCompat": ("CoreFoundation IOKit", stub_flag("DiskArbitration")),
    }
    sdk = dict(SDKROOT="iphoneos", SUPPORTED_PLATFORMS="iphoneos", IPHONEOS_DEPLOYMENT_TARGET="16.2")
    for mode, cfg in settings(objects, project).items():
        require(sdk.items() <= cfg.items() and not any(
            key.split("[")[0] in {*sdk, "HEADER_SEARCH_PATHS", "FRAMEWORK_SEARCH_PATHS", "OTHER_LDFLAGS"}
            and key not in sdk for key in cfg), f"IOKit project SDK or link override in {mode}")

    for name, (frameworks, reexport) in links.items():
        matches = [objects[t] for t in project["targets"] if objects[t]["name"] == name]
        require(len(matches) == 1 and matches[0]["isa"] == "PBXNativeTarget"
                and matches[0]["productType"] == "com.apple.product-type.library.dynamic",
                f"IOKit missing or invalid dylib target {name}")
        target = matches[0]
        for mode, cfg in settings(objects, target).items():
            require(cfg.get("ARCHS") == "arm64e" and cfg.get("PRODUCT_NAME") == name
                    and cfg.get("OTHER_LDFLAGS") == ["-Wl,-undefined,dynamic_lookup", reexport]
                    and not any(key.startswith((*sdk, "HEADER_SEARCH_PATHS", "FRAMEWORK_SEARCH_PATHS",
                                                "OTHER_LDFLAGS[", "ARCHS[")) for key in cfg),
                    f"IOKit wrong target settings for {name} {mode}")
        phases = [objects[p] for p in target["buildPhases"]]
        require([p["isa"] for p in phases] == ["PBXSourcesBuildPhase", "PBXFrameworksBuildPhase"]
                and all(p["runOnlyForDeploymentPostprocessing"] == 0 and p["buildActionMask"] == 2147483647
                        for p in phases), f"IOKit wrong build phases for {name}")
        linked = []
        for bid in phases[1]["files"]:
            build = objects[bid]
            ref = objects[build["fileRef"]]
            framework = ref.get("name", "")
            require(build == {"isa": "PBXBuildFile", "fileRef": build["fileRef"]}
                    and ref["isa"] == "PBXFileReference" and ref.get("sourceTree") == "SDKROOT"
                    and ref.get("lastKnownFileType") == "wrapper.framework"
                    and ref.get("path") == "System/Library/Frameworks/" + framework,
                    f"IOKit weak, filtered or invalid framework for {name}: {framework}")
            linked.append(framework)
        require(sorted(linked) == sorted(f + ".framework" for f in frameworks.split()),
                f"IOKit framework list mismatch for {name}")

    # A reference in a group or a different target does not satisfy a build phase.
    sources, owners = [], []
    for owner, phase, build in phase_inputs(pbx):
        ref = objects[build["fileRef"]]
        path = ref.get("path", "")
        filename = PurePosixPath(path).name
        if filename in units.values():
            require(units.get(owner) == filename and path == "VirtualMac/vz/host/" + filename
                    and phase["isa"] == "PBXSourcesBuildPhase" and ref["isa"] == "PBXFileReference"
                    and ref.get("sourceTree") == "SOURCE_ROOT" and ref.get("lastKnownFileType") == "sourcecode.c.objc"
                    and set(build) == {"isa", "fileRef"} and build["isa"] == "PBXBuildFile",
                    f"IOKit wrong source for {owner}: {path}")
            sources.append(filename)
        if filename.casefold() == "iokit.framework" or ref.get("name", "").casefold() == "iokit.framework":
            require(phase["isa"] == "PBXFrameworksBuildPhase", f"IOKit wrong phase for {owner}")
            owners.append(owner)
    require(sorted(sources) == sorted(units.values()) and sorted(owners) == sorted(units),
            "IOKit missing or duplicate source or framework use")


def check_icon_project(pbx):
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    apps = [objects[t] for t in project["targets"] if objects[t]["name"] == "VirtualMac"]
    require(len(apps) == 1 and apps[0]["productType"] == "com.apple.product-type.application",
            "expected one VirtualMac app")
    app = apps[0]
    for owner in (project, app):
        for mode, config in settings(objects, owner).items():
            if owner is app:
                require(config.get("INFOPLIST_FILE") == APP_PLIST, f"wrong app Info.plist in {mode}")
            require(not any(k.startswith(("ASSETCATALOG_COMPILER_APPICON_NAME", "INFOPLIST_KEY_CFBundleIcon",
                                          "INFOPLIST_FILE[")) for k in config),
                    f"unexpected app icon override in {mode}")

    # Follow every use, including other targets, resources and case-only aliases.
    seen = set()
    for owner, phase, build in phase_inputs(pbx):
        ref = objects[build["fileRef"]]
        path = ref.get("path", "")
        name = PurePosixPath(path).name
        if not (name.casefold().startswith("appicon") or ref.get("name", "").casefold().startswith("appicon")
                or path == ICON_MASTER or path.startswith(ICON_DIR + "/")):
            continue
        require(name in ICON_PIXELS and path == f"{ICON_DIR}/{name}" and ref["isa"] == "PBXFileReference"
                and ref.get("name", name) == name and ref.get("sourceTree") == "SOURCE_ROOT"
                and ref.get("lastKnownFileType") == "image.png", f"wrong icon source: {path}")
        require(name not in seen, f"duplicate app icon: {name}")
        require(owner == "VirtualMac" and phase["isa"] == "PBXCopyFilesBuildPhase"
                and phase.get("dstSubfolderSpec") == 1 and phase.get("dstPath") == ""
                and phase["runOnlyForDeploymentPostprocessing"] == 0 and phase["buildActionMask"] == 2147483647
                and build["isa"] == "PBXBuildFile" and set(build) == {"isa", "fileRef"},
                f"expected unconditional app root copy: {name}")
        seen.add(name)
    require(seen == set(ICON_PIXELS), f"missing app icon copies: {sorted(ICON_PIXELS.keys() - seen)}")


def check_stub(name, text):
    # Accept only the single-document, single-export-group form used in this
    # tree. A symbols list under another key must not count as exports.
    install, symbols = REEXPORTS[name]
    group = re.fullmatch(
        r"--- !tapi-tbd\n"
        r"tbd-version: +4\n"
        r"targets: +\[ *arm64-ios *\]\n"
        rf"install-name: +'{re.escape(install)}'\n"
        r"current-version: +1\n"
        r"compatibility-version: +1\n"
        r"exports:\n"
        r"  - targets: +\[ *arm64-ios *\]\n"
        r"    symbols: +\[([^]]+)\]\n"
        r"\.\.\.\n?", text)
    require(group and [s.strip() for s in group[1].split(",")] == symbols,
            f"wrong re-export stub for {name}: expected TAPI v4, arm64-ios, {install}, {symbols}")


def group_reference(objects, project, group, label, **fields):
    """Resolve one file reference, rejecting aliases and disconnected groups."""
    filename = PurePosixPath(fields["path"]).name
    refs = [key for key, obj in objects.items()
            if any(obj.get(field, "").rsplit("/", 1)[-1].casefold() == filename.casefold()
                   for field in ("path", "name"))]
    require(len(refs) == 1 and objects[refs[0]] == dict(isa="PBXFileReference", **fields),
            f"missing or invalid {label} reference for {filename}")
    ref = refs[0]
    parents = [key for key, obj in objects.items() for child in obj.get("children", []) if child == ref]
    main = objects[project["mainGroup"]]
    require(len(parents) == 1 and main["isa"] == "PBXGroup" and main["children"].count(parents[0]) == 1
            and objects[parents[0]]["isa"] == "PBXGroup"
            and objects[parents[0]].get("name") == group, f"wrong {label} group for {filename}")
    return ref


def check_stub_reference(objects, project, framework):
    stub = stub_path(framework)
    filename = PurePosixPath(stub).name
    ref = group_reference(objects, project, "Sources and Resources", "stub", path=stub,
                          sourceTree="SOURCE_ROOT", lastKnownFileType="sourcecode.text-based-dylib-definition")
    require(not any(obj.get("fileRef") == ref for obj in objects.values()),
            f"unexpected build phase input: {filename}")
    path = ROOT / stub
    require(path.is_file() and not path.is_symlink() and filename in {p.name for p in path.parent.iterdir()},
            f"missing or invalid stub file: {stub}")
    check_stub(framework, path.read_text(encoding="utf-8"))


def check_dylib_settings(objects, obj, target, flags):
    expected = dict(PRODUCT_NAME=target, ARCHS="arm64e", SKIP_INSTALL="YES",
                    EXECUTABLE_PREFIX="", DYLIB_INSTALL_NAME_BASE="@rpath",
                    LD_DYLIB_INSTALL_NAME="@rpath/$(EXECUTABLE_NAME)", OTHER_LDFLAGS=flags)
    for mode, config in settings(objects, obj).items():
        diff = [key for key in expected.keys() | config.keys() if config.get(key) != expected.get(key)]
        require(not diff, f"wrong dylib settings for {target} {mode}: {sorted(diff)}")


def check_restore_project(pbx, plan):
    """Follow PBX references from the app to the six installation libraries."""
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    targets = {objects[t]["name"]: t for t in project["targets"]}
    require(len(targets) == len(project["targets"]), "duplicate target name")
    app = objects[targets["VirtualMac"]]
    dependencies = [objects[d]["target"] for d in app["dependencies"]]
    host = "VirtualMac/vz/host"

    for config in settings(objects, project).values():
        require(config["SDKROOT"] == "iphoneos" and config["IPHONEOS_DEPLOYMENT_TARGET"] == "16.2"
                and config["CODE_SIGNING_ALLOWED"] == config["CODE_SIGNING_REQUIRED"] == "NO",
                "expected unsigned iOS 16.2 project")

    # Include all phases and owners. A second copy, a resource or a prebuilt
    # file with the same basename must not stand in for the target's product.
    uses = {filename.casefold(): [] for filename in INSTALL_STUBS}
    for owner, phase, build in phase_inputs(pbx):
        ref = build["fileRef"]
        filename = PurePosixPath(objects[ref].get("path", "")).name
        if filename.casefold() in uses:
            uses[filename.casefold()].append((owner, phase, ref))

    for owner, tid in targets.items():
        if owner == "InstallationCompat":
            continue
        for config in settings(objects, objects[tid]).values():
            require(not any("diskarbitration" in str(value).casefold() for key, value in config.items()
                            if key.startswith("OTHER_LDFLAGS")), f"unexpected DiskArbitration link on {owner}")

    for filename, framework in INSTALL_STUBS.items():
        target = filename.removesuffix(".dylib")
        installation = target == "InstallationCompat"
        require([entry for entry in plan.values() if entry.source == target] ==
                [Entry("xcode", target, INSTALL + filename)], f"wrong manifest entry for {target}")
        require(target in targets and dependencies.count(targets[target]) == 1,
                f"missing target or app dependency for {target}")
        obj = objects[targets[target]]
        product = objects[obj["productReference"]]
        require(obj["isa"] == "PBXNativeTarget" and obj["productName"] == target
                and obj["productType"] == "com.apple.product-type.library.dynamic"
                and product["isa"] == "PBXFileReference" and product["explicitFileType"] == "compiled.mach-o.dylib"
                and product["sourceTree"] == "BUILT_PRODUCTS_DIR" and product["path"] == filename,
                f"wrong dylib product for {target}")
        phases = [objects[p] for p in obj["buildPhases"]]
        sources = (["installationhook.m", "installation_usb_shim.m"] if installation
                   else [target.removesuffix("Compat").lower() + "_compat.c"])
        require([p["isa"] for p in phases] == ["PBXSourcesBuildPhase", "PBXFrameworksBuildPhase"]
                and len(phases[0]["files"]) == len(sources) and (installation or not phases[1]["files"])
                and phases[0]["runOnlyForDeploymentPostprocessing"] == 0,
                f"wrong build phases for {target}")
        for bid, unit in zip(phases[0]["files"], sources):
            build = objects[bid]
            source = objects[build["fileRef"]]
            path = f"{host}/{unit}"
            file_type = "sourcecode.c.objc" if installation else "sourcecode.c.c"
            require(build == {"isa": "PBXBuildFile", "fileRef": build["fileRef"]}
                    and source["isa"] == "PBXFileReference" and source["sourceTree"] == "SOURCE_ROOT"
                    and source["path"] == path and source["lastKnownFileType"] == file_type
                    and (ROOT / path).is_file() and not (ROOT / path).is_symlink(),
                    f"wrong source for {target}: expected {path}")
        flags = ["-Wl,-undefined,dynamic_lookup"] if installation else []
        if framework:
            check_stub_reference(objects, project, framework)
            flags.append(stub_flag(framework))
        check_dylib_settings(objects, obj, target, flags)
        copies = uses[filename.casefold()]
        require(len(copies) == 1, f"expected one copy of {filename}")
        owner, phase, ref = copies[0]
        require(owner == "VirtualMac" and ref == obj["productReference"]
                and phase["isa"] == "PBXCopyFilesBuildPhase" and phase["dstSubfolderSpec"] == 1
                and phase["dstPath"] + "/" == INSTALL and phase["runOnlyForDeploymentPostprocessing"] == 0,
                f"wrong copy of {filename}")


OBJC_LITERAL = r"""\"(?:\\.|[^"\\])*\"|'(?:\\.|[^'\\])*'"""


def host_sources(target, names, folder="host"):
    """Read the current source form without comments or simple #if 0 blocks."""
    host = ROOT / "VirtualMac/vz" / folder
    files = {p.name for p in host.iterdir()}
    for name in names:
        path = host / name
        require(name in files and path.is_file() and not path.is_symlink(), f"missing {target} source: {name}")
        source = path.read_text(encoding="utf-8").replace("\\\n", "")
        text = re.sub(OBJC_LITERAL + r"|//[^\n]*|/\*.*?\*/",
                      lambda m: " " if m[0].startswith("/") else m[0], source, flags=re.S)
        text = re.sub(r"^\s*#\s*if\s+0\b.*?^\s*#\s*(?:else|elif|endif)\b", "", text, flags=re.M | re.S)
        imports = re.findall(r'^\s*#\s*(?:import|include)\s*(<[^>\n]+>|"[^"\n]+")\s*$', text, re.M)
        yield name, text, imports


def check_pvg_shader():
    """Pin the reviewed 22D68 reconstruction, independently of the released binary."""
    path = ROOT / "VirtualMac" / PVG_SHADER
    require(path.is_file() and not path.is_symlink() and path.name in {p.name for p in path.parent.iterdir()},
            f"PVG: missing or misnamed {PVG_SHADER}")
    source = path.read_text(encoding="utf-8")
    entries = re.findall(r"^(kernel|vertex|fragment)\s+\w+\s+(\w+)\s*\((.*?)\)\s*\{", source, re.M | re.S)
    bindings = [(stage, name, re.findall(r"\[\[(.*?)\]\]", params)) for stage, name, params in entries]
    textures = ["texture(0)", "texture(1)", "texture(2)", "thread_position_in_grid"]
    require(bindings == [
        ("kernel", "BlitInRGB_2P_XR10_A8", textures + ["threads_per_grid"]),
        ("kernel", "BlitOutRGB_2P_XR10_A8", textures),
        ("vertex", "displayPresentVertex", ["buffer(0)", "buffer(1)", "vertex_id"]),
        ("fragment", "displayPresentFragment", ["stage_in", "texture(0)"]),
        ("fragment", "displayPresentFragmentWithGammaTableAndColorMatrix",
         ["stage_in", "texture(0)", "texture(1)", "buffer(0)"]),
    ], "PVG: pvg_display.metal entry points or resource bindings changed")
    # Include types, sampler state, channel math and matrix layout, even with unchanged bindings.
    AUDIT["verify"](source.encode("utf-8"), PVG_SHADER_SHA256, "PVG pvg_display.metal (LF)")


def shell_lines(text):
    """Join continued lines and preserve quotes. Never source a script or its .env."""
    return [s.strip() for s in re.sub(r"\\\n[ \t]*", "", text).splitlines()
            if s.strip() and not s.lstrip().startswith("#")]


def check_pvg_recipe(script, common):
    settings = re.compile(r"^(?:export )?(?:VZ_REPO_ROOT=|VZ_BUILD_ROOT=|VZ_IPADOS_MIN_VERSION\b)"
                          r'|^case "\$VZ_IPADOS_MIN_VERSION"|^14\.5\|')
    defaults = [line for line in shell_lines(common) if settings.search(line)]
    require(defaults == [
        'VZ_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"',
        'VZ_BUILD_ROOT="${VZ_BUILD_ROOT:-$VZ_REPO_ROOT/build}"',
        'VZ_IPADOS_MIN_VERSION="${VZ_IPADOS_MIN_VERSION:-16.2}"',
        'case "$VZ_IPADOS_MIN_VERSION" in', '14.5|15.0|16.2) ;;',
        "export VZ_IPADOS_MIN_VERSION",
    ], "PVG: common.sh roots or iPadOS 16.2 default mismatch")
    vm = shell_lines(script)
    source = f'"$VZ_REPO_ROOT/{PVG_SHADER}"'
    roots = ['SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"', 'source "$SCRIPT_DIR/lib/common.sh"',
             'OUT="$VZ_BUILD_ROOT/ipad-vm"', 'PAYLOAD="$OUT/payload"', 'FRAMEWORKS="$PAYLOAD/Frameworks"',
             'VMM_FRAMEWORKS="$FRAMEWORKS"', 'need_command xcrun', f'need_file {source}']
    block = ['PVG_RESOURCES="$VMM_FRAMEWORKS/ParavirtualizedGraphics.framework/Versions/A/Resources"',
             'cp "$PVG_RESOURCES/default.metallib" "$PVG_RESOURCES/default.macos.metallib"']
    # Only the first pair produces the unsuffixed iPadOS 16 resource.
    for suffix, standard, minimum in (("", "metal3.0", '"$VZ_IPADOS_MIN_VERSION"'),
                                      (".ipados15", "ios-metal2.4", "15.0"),
                                      (".ipados14", "ios-metal2.3", "14.5")):
        air = f'"$OUT/pvg_display{suffix}.air"'
        block.extend([
            f'xcrun --sdk iphoneos metal -std={standard} -mios-version-min={minimum} -ffast-math '
            f'-c {source} -o {air}',
            f'xcrun --sdk iphoneos metallib {air} -o "$PVG_RESOURCES/default{suffix}.metallib"',
        ])
    related = re.compile(r"^(?:export )?(?:SCRIPT_DIR|OUT|PAYLOAD|FRAMEWORKS|VMM_FRAMEWORKS"
                         r"|VZ_IPADOS_MIN_VERSION|VZ_REPO_ROOT|VZ_BUILD_ROOT)="
                         r"|^source |^need_command xcrun|PVG_RESOURCES|pvg_display|\.metallib\b"
                         r"|^xcrun .*?\smetal(?:lib)?\b")
    selected = [line for line in vm if related.search(line)]
    require(selected[:len(roots)] == roots, "PVG: VM recipe roots, xcrun or shader prerequisite mismatch")
    require(selected[len(roots):] == block, "PVG: backup or metal/metallib recipe mismatch (iPadOS 16, 15, 14)")
    start = vm.index(block[0])
    require(vm[start:start + len(block)] == block, "PVG: unexpected command in shader block")


def check_pvg_lookup(text):
    unit = "pvg_trace.m"

    def check(name, *parts):
        check_function({unit: text}, "LaunchServicesCompat PVG", unit, name, *parts)

    check("HostIPadOSMajorVersion", "majorVersion = 16;",
          'if (sysctlbyname("kern.osproductversion", version, &size, NULL, 0) == 0) '
          'majorVersion = strtol(version, NULL, 10);', "return majorVersion;")
    check("HostPredatesIPadOS16", "{ return HostIPadOSMajorVersion() < 16; }")
    check("HostMetalLibraryResourceName",
          '{ if (HostIPadOSMajorVersion() == 14) return @"default.ipados14"; '
          'if (HostPredatesIPadOS16()) return @"default.ipados15"; return @"default"; }')
    resource = 'NSString *resourceName = HostMetalLibraryResourceName();'
    lookup = 'URLForResource:resourceName withExtension:@"metallib"]'
    check("ProbeMetalLibrary", "NSBundle *bundle = [NSBundle bundleForClass:pvgDeviceClass];",
          resource, f"NSURL *url = [bundle {lookup};", "NSData *serializedMetallib = [NSData dataWithContentsOfURL:url];")
    check("TraceNewDefaultLibraryWithBundle", resource, f"NSURL *url = [[NSBundle mainBundle] {lookup};",
          f"if (url == nil) {{ url = [bundle {lookup}; }}")
    check("InstallPVGTrace", 'BOOL tracing = getenv("PVG_TRACE") != NULL;',
          "BOOL requiresIPadOS14Fallback = HostIPadOSMajorVersion() == 14;",
          "if (!tracing && !requiresIPadOS14Fallback) { return; }",
          'Class cls = NSClassFromString(@"_PGDevice");',
          "if (requiresIPadOS14Fallback && !tracing) { InstallRequiredIPadOS14MetalLibraryFallback(cls); return; }",
          "ProbeMetalLibrary(cls);")


def check_pvg_plan(pbx, plan, release, links):
    # Do not let an app-level default.metallib mask the framework's resource.
    def shader_path(path):
        return path.casefold().endswith((".metal", ".air", ".metallib"))

    require([p for p in plan if shader_path(p)] == [PVG_LIBRARY] and plan[PVG_LIBRARY] == PVG_ENTRY,
            "PVG: expected one deb-file at " + PVG_LIBRARY)
    row = release.get(PVG_ENTRY.source)
    require(row == dict(role="vm", deb_path=PVG_ENTRY.source, app_path=PVG_LIBRARY, bytes="19635",
                        sha256=PVG_LIBRARY_SHA256,
                        uuid="-", symlink="-"), "PVG: wrong default.metallib release evidence")
    require(links.get(PVG_FRAMEWORK + "Resources") == "Versions/Current/Resources"
            and links.get(PVG_FRAMEWORK + "Versions/Current") == "A"
            and AUDIT["resolve"](PVG_FRAMEWORK + "Resources/default.metallib", links) == PVG_LIBRARY,
            "PVG: invalid Resources or Versions/Current link")
    for obj in pbx["objects"].values():
        if obj["isa"] == "PBXShellScriptBuildPhase":
            require(not re.search(r"pvg_display|\.metallib\b", obj["shellScript"], re.I),
                    "PVG: unexpected shader script phase")
    for owner, phase, build in phase_inputs(pbx):
        ref = pbx["objects"][build["fileRef"]]
        for path in (ref.get("path", ""), ref.get("name", ""), phase.get("dstPath", "")):
            require(not shader_path(path) and "paravirtualizedgraphics.framework" not in path.casefold(),
                    f"PVG: unexpected shader build or copy in {owner}: {path}")


def check_release_members(label, role, plan, release, links, files, aliases):
    for path in (*files, *aliases):
        size, digest, identity = files.get(path, (0, "-", "-"))
        link = aliases.get(path, "-")
        source = "var/root/VirtualMac/" + path + (".ipados16" if path == VMM_BINARY else "")
        rule = "deb-link" if path in aliases else "deb-file"
        if path == VMM_BINARY:
            rule = "deb-xpc16"
        require(plan.get(path) == Entry(rule, source, path, link), f"{label}: wrong input for {path}")
        require(release.get(source) == dict(role=role, deb_path=source, app_path=path, bytes=str(size),
                                            sha256=digest, uuid=identity, symlink=link),
                f"{label}: wrong release evidence for {path}")
        require(links.get(path, "-") == link, f"{label}: wrong link for {path}")


def check_vm_release(label, plan, release, links, files, aliases):
    """Hypervisor and vmnet share two consumers, including the suffixed VMM source."""
    files = {
        **files,
        VZ_BINARY: (1866096, "fc6d5e4ffba3d77728aa32e440dc5524e8c87f2142c8ee813c51c9f207206539",
                    "DCFC0A79-7728-3089-94D7-1508E71F38E5"),
        VMM_BINARY: VMM_RELEASE,
    }
    check_release_members(label, "vm", plan, release, links, files, aliases)


def check_hypervisor_plan(pbx, plan, release, links):
    """Both hosts and the separate VMM must reach the same versioned file."""
    resources = HV_FRAMEWORK + "Versions/A/Resources/"
    files = {
        HV_BINARY: (182608, "c40d039280f8048b9e921d2ea7181e50e7e6dd693614cc494baa4d7f43d8efe4",
                    "1B1E116F-81FD-3FD6-B424-52D4FA96E9AB"),
        resources + "Info.plist": (1409, "940679a6ef3a412f7232ebf2cb7041b9a763cd874db71057256131a7ee51e831", "-"),
        resources + "version.plist": (457, "644669e45c0189d87b20548497c04ba568b2c547587c5d11977192ce157c0313", "-"),
    }
    aliases = {HV_ENTRY: "Versions/Current/Hypervisor", HV_FRAMEWORK + "Resources": "Versions/Current/Resources",
               HV_FRAMEWORK + "Versions/Current": "A"}
    require({p for p in plan if "hypervisor" in p.casefold()} == files.keys() | aliases.keys(),
            "Hypervisor: expected three files and three links in the shared framework")
    check_vm_release("Hypervisor", plan, release, links, files, aliases)
    resolve = AUDIT["resolve"]
    relative = PurePosixPath(VMM_BINARY).parent / HV_VMM_LOAD.removeprefix("@loader_path/")
    require(resolve(HV_ENTRY, links) == resolve(str(relative), links) == HV_BINARY
            and resolve("payload/Frameworks/Virtualization.framework/Virtualization", links) == VZ_BINARY,
            "Hypervisor: wrong host or VMM framework entry")
    for name in ("Info.plist", "version.plist"):
        require(resolve(HV_FRAMEWORK + "Resources/" + name, links) == resources + name,
                f"Hypervisor: wrong framework resource {name}")
    for obj in pbx["objects"].values():
        for key in ("path", "name", "dstPath", "shellScript"):
            require("hypervisor" not in obj.get(key, "").casefold(),
                    f"Hypervisor: unexpected project provider or link in {obj['isa']}")


def check_framework_destination(label, path, name, target, links):
    relative = PurePosixPath(path).parent / name.removeprefix("@loader_path/")
    require(name.startswith("@loader_path/") and AUDIT["resolve"](str(relative), links) == target,
            f"{label}: {name} from {path} does not reach {target}")


def check_vmnet_plan(pbx, plan, release, links):
    files = {
        VMNET_BINARY: (118864, "3c7582ab85f73bbe1aefd28dae32ad2523c4d842d0766cc3d86d27e97f8b78b6",
                       "CEF69A81-A3E7-3CB9-9675-DC775F878B7C"),
        NETRB_BINARY: (117904, "403b8a6e55e89588ecc42099566387d30af7f25945d2ed89461255e2a2d8f364",
                       "4BD24895-9A9C-3D56-978A-11A790AA5CB2"),
    }
    network = re.compile("vmnet|netrb", re.I)
    require({p for p in plan if network.search(p)} == files.keys(),
            "vmnet: expected only the two flat shared framework files")
    check_vm_release("vmnet", plan, release, links, files, {})
    for path, (_, name, target) in VMNET_LOADS.items():
        check_framework_destination("vmnet", path, name, target, links)
    check_external_frameworks(pbx, "vmnet", network)


def check_external_frameworks(pbx, label, names):
    for obj in pbx["objects"].values():
        for key in ("path", "name", "dstPath", "shellScript", "buildSettings"):
            require(not names.search(str(obj.get(key, ""))),
                    f"{label}: unexpected project provider or link in {obj['isa']} {key}")


def check_serializer_plan(pbx, plan, release, links):
    """A weak dependency still needs a complete, single versioned framework in this plan."""
    names = re.compile("ParavirtualizedGraphics|MetalSerializer", re.I)
    resolve = AUDIT["resolve"]

    def bundle(root, role, binary, identity, resources):
        name = PurePosixPath(binary).name
        aliases = {root + name: "Versions/Current/" + name, root + "Resources": "Versions/Current/Resources",
                   root + "Versions/Current": "A"}
        files = {binary: identity}
        for leaf, (size, digest) in resources.items():
            path = root + "Versions/A/Resources/" + leaf
            files[path] = (size, digest, "-")
            require(resolve(root + "Resources/" + leaf, links) == path, f"MetalSerializer: wrong resource {path}")
        check_release_members("MetalSerializer", role, plan, release, links, files, aliases)
        require(resolve(root + name, links) == binary, f"MetalSerializer: wrong framework entry for {name}")
        return files.keys() | aliases.keys()

    pvg = bundle(PVG_FRAMEWORK, "vm", PVG_BINARY,
                 (535216, "58e26194ec924f3d66ca9110c7c31b35799258cefbdcb31b2b66595759652588", PVG_UUID), {
        "Info.plist": (1461, "13cc07d018a42d0a55f756dead3a3bb934f1dc5160c093130bc2a5dfb4d747e4"),
        "version.plist": (479, "76dfc8860779c995ef064bfe2ac549fd174adce3ed3fa44e1cc08b65a36ee1d4"),
        "AppleParavirtEFI.rom": (22016, "4f2290862894e4ba7142532eabab595b8f317c738c682caea3645d8c052641ad"),
        "default.metallib": (19635, PVG_LIBRARY_SHA256),
    })
    serializer = bundle(SERIALIZER_FRAMEWORK, "graphics", SERIALIZER_BINARY,
                        (465824, "953ba4c2dbab13b2f041442772c67bd01cee722eed553d5798364d2d1678a59d", SERIALIZER_UUID), {
        "Info.plist": (1476, SERIALIZER_INFO_SHA256),
        "version.plist": (450, "736ee34256f93f2f2cb321341809f5fa4396dbbbee72df77b665e7386af09989"),
    })
    require({p for p in plan if names.search(p)} == pvg | serializer, "MetalSerializer: unexpected framework copy")
    # @loader_path is relative to the resolved PVG image, three levels below Frameworks.
    check_framework_destination("MetalSerializer", PVG_BINARY, SERIALIZER_LOAD, SERIALIZER_BINARY, links)
    check_external_frameworks(pbx, "MetalSerializer", names)


def check_videotoolbox_plan(pbx, plan, release, links):
    """The VMM needs the flat host library. Its private support dependency stays on the OS."""
    names = re.compile("VideoToolbox", re.I)
    require({p for p in plan if names.search(p)} == {VT_BINARY},
            "VideoToolbox: expected only the shared host library, no legacy support copy")
    check_release_members("VideoToolbox", "graphics", plan, release, links, {
        VT_BINARY: (4978016, "679ad19c6f1b682549e75a001a5f62fdee9abfa90d6bfc045fa4c38865a503e7", VT_UUID)
    }, {})
    check_release_members("VideoToolbox", "vm", plan, release, links, {VMM_BINARY: VMM_RELEASE}, {})
    # check_manifest requires an exclude-legacy row for this source. Exclusions have no plan path.
    source = "var/root/VirtualMac/payload/Frameworks/" + VT_SUPPORT_FILE
    require(release.get(source) == dict(role="legacy", deb_path=source, app_path="-", bytes="100384",
                                        sha256="31dc6c6328e25de508cb451f71822d1e23bddab79b99142925a8615f575f4f54",
                                        uuid=VT_SUPPORT_UUID, symlink="-")
            and not any(e.source == source for e in plan.values()),
            "VideoToolbox: wrong release evidence or selection for legacy support")
    check_framework_destination("VideoToolbox", VMM_BINARY, VT_VMM_LOAD, VT_BINARY, links)
    check_external_frameworks(pbx, "VideoToolbox", names)


def check_vmm_framework_rewrite(vm, stage, name, expected):
    """Check a framework's -change pair, including replacements by a compatibility dylib."""
    old = f"/System/Library/Frameworks/{name}.framework/Versions/A/{name}"
    label = PurePosixPath(expected).stem
    related = re.compile(rf"{re.escape(name)}\.framework|{re.escape(label)}\.dylib", re.I)
    changes = [s for s in vm if s.startswith("install_name_tool ") and related.search(s)]
    require(len(changes) == 1, f"{label}: expected one VMM rewrite command")
    # The shared command has only unquoted -change triples and one quoted target.
    args = changes[0].split()[1:-1]
    pairs = [(a, b) for a, b in zip(args[1::3], args[2::3]) if related.search(a) or related.search(b)]
    copy = 'cp "$VMM_BIN" "$VMM_IPADOS16"'
    require(changes[0].endswith(' "$VMM_BIN"') and len(args) % 3 == 0
            and all(flag == "-change" for flag in args[::3]) and pairs == [(old, expected)]
            and vm.count(copy) == 1 and vm.index(changes[0]) < vm.index(copy),
            f"{label}: wrong VMM rewrite or iPadOS 16 copy")
    for lines, binary, quote in ((vm, "$VMM_BIN", '"'), (stage, "$VMM", "'")):
        loops = [i for i, s in enumerate(lines) if s.startswith("for dependency in ") and related.search(s)]
        require(len(loops) == 1, f"{label}: expected one VMM dependency audit for {binary}")
        i = loops[0]
        items = lines[i].removesuffix("; do").split()[3:]
        require(lines[i].endswith("; do") and [s for s in items if related.search(s)] == [quote + expected + quote]
                and i + 3 < len(lines) and lines[i + 1] == f'otool -L "{binary}" | grep -Fq "$dependency" ||'
                and lines[i + 2].startswith("die ") and lines[i + 3] == "done"
                and (lines is stage or vm.index(copy) < i), f"{label}: wrong VMM dependency audit for {binary}")
    return changes[0]


def check_videotoolbox_extraction(script, patch14):
    """Read only. The conversion markers concern two other dependencies of VideoToolbox."""
    build = shell_lines(script)
    require([s for s in build if s.startswith(("DSC=", "IMAGE=", "EXPECTED_UUID=", "PV_IMAGE=",
                                               "PV_EXPECTED_UUID=", "OUT="))] == [
        'DSC="$VZ_BUILD_ROOT/inputs/macos/22D68__MacOS/dyld_shared_cache_arm64e"',
        'IMAGE="VideoToolbox.framework/Versions/A/VideoToolbox"', f'EXPECTED_UUID="{VT_UUID}"',
        f'PV_IMAGE="{VT_SUPPORT}.framework/Versions/A/{VT_SUPPORT}"', f'PV_EXPECTED_UUID="{VT_SUPPORT_UUID}"',
        'OUT="$VZ_BUILD_ROOT/ipad-videotoolbox"'], "VideoToolbox: wrong 22D68 images or UUIDs")
    require([s for s in build if "VZ_WEAKEN" in s or "uncache.py" in s] == [
        'VZ_IPSW="$IPSW" VZ_WEAKEN=AppleVA,ColorSync "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" '
        '"$DSC" "$IMAGE" "$RAW" "$PROTO" compact',
        'VZ_IPSW="$IPSW" "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" '
        '"$DSC" "$PV_IMAGE" "$PV_RAW" "$PV_PROTO" compact'],
        "VideoToolbox: unexpected conversion or weakening markers")
    # Pin the rest of these two single-purpose tools, including the export checks
    # and the patch's unique weak-command match before writing LC_LOAD_DYLIB.
    AUDIT["verify"](script.encode(), "ac459cb026176c316ecb918bcb39c9ce6c6ebdeaac348a9cd70a2add124b9ad5",
                    "VideoToolbox: recheck extraction, stamping and export checks (LF)")
    AUDIT["verify"](patch14.encode(), "90ecb8f9bd89a84664cc18ad1a69f2a6f86a0b0fe96184962923f352f665dc6d",
                    "VideoToolbox: recheck iPadOS 14 weak-to-strong patch (LF)")


def check_videotoolbox_recipe(script, audit):
    vm, stage = shell_lines(script), shell_lines(audit)
    rewrite = check_vmm_framework_rewrite(vm, stage, "VideoToolbox", VT_VMM_LOAD)
    require([s for s in vm if s.startswith(("SOURCE_VZ=", "SOURCE_VMM=", "VIDEOTOOLBOX_", "VMM_IPADOS16=",
                                           "VMM_IPADOS15=", "VMM_IPADOS14=", "IPADOS14_VMM_VIDEOTOOLBOX_PATCH="))] == [
        'SOURCE_VZ="$VZ_BUILD_ROOT/inputs/macos/22D68__MacOS/System/Library/Frameworks/Virtualization.framework/Versions/A"',
        f'SOURCE_VMM="$SOURCE_VZ/XPCServices/{VMM_NAME}.xpc"',
        'VIDEOTOOLBOX_FRAMEWORK="$VZ_BUILD_ROOT/ipad-videotoolbox/VideoToolbox.framework"',
        f'VIDEOTOOLBOX_PV_FRAMEWORK="$VZ_BUILD_ROOT/ipad-videotoolbox/{VT_SUPPORT}.framework"',
        'IPADOS14_VMM_VIDEOTOOLBOX_PATCH="$VZ_REPO_ROOT/vz/patches/patch_ipados14_vmm_videotoolbox_import.py"',
        *(f'VMM_IPADOS{n}="$VMM_BIN.ipados{n}"' for n in (16, 15, 14))],
        "VideoToolbox: wrong VMM source, framework or variant")
    python = '"$VZ_BUILD_ROOT/toolchain/venv/bin/python3" '
    patch = python + '"$MACHO_CSTRING_PATCH" '
    patch14 = python + '"$IPADOS14_VMM_VIDEOTOOLBOX_PATCH" "$VMM_IPADOS14"'
    thin = f'lipo -thin arm64e "$SOURCE_VMM/Contents/MacOS/{VMM_NAME}" -output "$VMM_BIN"'
    stamp14 = python + '"$VZ_REPO_ROOT/vz/stamp_ios.py" "$VMM_IPADOS15" "$VMM_IPADOS14" 14.5'
    copy16 = 'cp "$VMM_BIN" "$VMM_IPADOS16"'
    # Both frameworks go into the historical multi-version deb. Only the first is selected here.
    require([s for s in vm if s.startswith(("need_file ", "ditto ", "cp ")) and "videotoolbox" in s.lower()] == [
        'need_file "$IPADOS14_VMM_VIDEOTOOLBOX_PATCH"', 'need_file "$VIDEOTOOLBOX_FRAMEWORK/VideoToolbox"',
        f'need_file "$VIDEOTOOLBOX_PV_FRAMEWORK/{VT_SUPPORT}"',
        'ditto "$VIDEOTOOLBOX_FRAMEWORK" "$VMM_FRAMEWORKS/VideoToolbox.framework"',
        f'ditto "$VIDEOTOOLBOX_PV_FRAMEWORK" "$VMM_FRAMEWORKS/{VT_SUPPORT}.framework"'],
        "VideoToolbox: wrong shared framework copy")
    require([s for s in vm if "$VMM_IPADOS16" in s and not s.startswith(python + '"$ENTITLEMENT_AUDIT" ')]
            == [copy16, '"$VMM_IPADOS16"'] and vm.count(stamp14) == 1
            and [s for s in vm if "$IPADOS14_VMM_VIDEOTOOLBOX_PATCH" in s] ==
            ['need_file "$IPADOS14_VMM_VIDEOTOOLBOX_PATCH"', patch14]
            and vm.count(thin) == 1 and vm.index(thin) < vm.index(rewrite)
            and vm.index(copy16) < vm.index(stamp14) < vm.index(patch14)
            and sum("patch_ipados14_vmm_videotoolbox_import.py" in s for s in vm) == 1,
            "VideoToolbox: strong load patch must target only the iPadOS 14 VMM")
    private14 = patch + f'"$IPADOS14_COMPAT/$name" {VT_INSTALL} @rpath/VirtualMacVideoToolbox'
    require(vm.count(f'"VideoToolbox|$FRAMEWORKS/{VT_FILE}"') == 1
            and [s for s in vm if VT_SUPPORT_SYSTEM in s or VT_SUPPORT_LEGACY in s or VT_INSTALL in s
                 or "@rpath/VirtualMacVideoToolbox" in s] == [
                *(patch + f'"${folder}/VideoToolbox" {VT_SUPPORT_SYSTEM} {VT_SUPPORT_LEGACY}'
                  for folder in ("IPADOS15_COMPAT", "IPADOS15_AUTH_COMPAT")),
                private14]
            and ('if [[ "$name" == VideoToolbox ]]; then', private14, "fi") in zip(vm, vm[1:], vm[2:]),
            "VideoToolbox: wrong legacy support or private identity rewrite")
    check_videotoolbox_audit(stage)


def check_videotoolbox_audit(stage):
    """The old otool -l test distinguishes the VMM variants. Its -L test checks support paths only."""
    require([s for s in stage if s.startswith(("VMM=", "VMM_IPADOS", "VIDEO_TOOLBOX"))] == [
        f'VMM="$PAYLOAD/VirtualMachine.xpc/Contents/MacOS/{VMM_NAME}"',
        *(f'VMM_IPADOS{n}="$VMM.ipados{n}"' for n in (14, 15, 16)),
        f'VIDEO_TOOLBOX="$FRAMEWORKS/{VT_FILE}"',
        *(f'VIDEO_TOOLBOX{n}="$PAYLOAD/Compatibility/iPadOS{n}/VideoToolbox"' for n in (15, 14))]
        and sum(loop.startswith("for binary in ") and body.startswith('[[ -f "$binary" ]] || die ')
                and all(loop.count(f'"$FRAMEWORKS/{file}"') == 1 for file in (VT_FILE, VT_SUPPORT_FILE))
                for loop, body in zip(stage, stage[1:])) == 1, "VideoToolbox: wrong package audit inputs")
    expected = [
        f"system_vt_support='{VT_SUPPORT_SYSTEM}'", f"bundled_vt_support='{VT_SUPPORT_LEGACY}'",
        'otool -L "$VIDEO_TOOLBOX" | grep -Fq "$system_vt_support" ||', "die",
        'otool -L "$VIDEO_TOOLBOX" | grep -Fq "$bundled_vt_support" &&', "die",
        'for legacy_vt in "$VIDEO_TOOLBOX15" "$VIDEO_TOOLBOX14"; do',
        'otool -L "$legacy_vt" | grep -Fq "$bundled_vt_support" ||', "die", "done",
        f"""otool -D "$VIDEO_TOOLBOX15" | grep -Fq '{VT_INSTALL}' ||""", "die",
        """otool -D "$VIDEO_TOOLBOX14" | grep -Fq '@rpath/VirtualMacVideoToolbox' ||""", "die",
        f"video_toolbox_dependency='{VT_VMM_LOAD}'", 'load_command_for_dependency() {',
        """otool -l "$1" | awk -v dependency="$video_toolbox_dependency" '""",
        '/cmd LC_LOAD(_WEAK)?_DYLIB/ { command=$2 }',
        '$1 == "name" && $2 == dependency { print command; exit }', "'", "}",
        '[[ "$(load_command_for_dependency "$VMM_IPADOS14")" == "LC_LOAD_DYLIB" ]] ||', "die",
        'for newer_vmm in "$VMM_IPADOS15" "$VMM_IPADOS16"; do',
        '[[ "$(load_command_for_dependency "$newer_vmm")" == "LC_LOAD_WEAK_DYLIB" ]] ||', "die", "done"]
    lines = ["die" if s.startswith("die ") else s for s in stage]
    require(all(sum(s.startswith(key) for s in lines) == 1 for key in (
                "system_vt_support=", "bundled_vt_support=", "video_toolbox_dependency=", "load_command_for_dependency()"))
            and expected[0] in lines
            and lines[lines.index(expected[0]):][:len(expected)] == expected,
            "VideoToolbox: wrong package checks for system support or VMM load type")


def check_framework_weakening(build, uncache=None):
    # This invocation applies to every shared framework listed in images.
    # A change can affect both PVG and Virtualization.
    convert = ('VZ_IPSW="$IPSW" VZ_WEAKEN="MetalSerializer,vmnet" "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" '
               '"$DSC" "$image" "$raw" "$proto" compact')
    stamp = '"$PYTHON" "$VZ_REPO_ROOT/vz/stamp_ios.py" "$proto" "$ios" "$VZ_IPADOS_MIN_VERSION"'
    image_loop = 'for spec in "${images[@]}"; do'
    read_image = 'IFS=\'|\' read -r image name expected_uuid <<< "$spec"'
    require([s for s in build if "VZ_WEAKEN" in s] == [convert]
            and (image_loop, read_image) in zip(build, build[1:])
            and (convert, stamp) in zip(build, build[1:])
            and "done" in build and build.index(read_image) < build.index(convert) < build.index("done"),
            "vmnet: expected shared iOS conversion to weaken only MetalSerializer and vmnet, preserving Hypervisor")
    if uncache is not None:
        # The reviewed converter flattens IDs and names, then changes matching
        # ordinary loads to 0x80000018 outside VZ_MAC. Never import the converter.
        require(sha256(uncache.encode()).hexdigest() ==
                "0759ac77fb196506312a6b15d5b84ebc853ef0d2f791ee7ceee9f7ae76ca9071",
                "vmnet: recheck uncache.py path normalization and weak load conversion for MetalSerializer and vmnet")


def check_serializer_extraction(prepare, frameworks, uncache, stamp):
    """Cross-check the 22D68 resource roots, both UUIDs and the separate iOS conversions."""
    inputs, build = shell_lines(prepare), shell_lines(frameworks)
    check_framework_weakening(build, uncache)
    pvg = "ParavirtualizedGraphics"
    info = ".framework/Versions/A/Resources/Info.plist"
    require([s for s in inputs if s.startswith(("MAC_OUT=", "MAC_ROOT=", "PVG_INFO=", "METAL_SERIALIZER_INFO=",
                                               'assert_sha256 "$METAL_SERIALIZER_INFO"'))] == [
        'MAC_OUT="$VZ_BUILD_ROOT/inputs/macos"', 'MAC_ROOT="$MAC_OUT/22D68__MacOS"',
        f'PVG_INFO="$MAC_ROOT/System/Library/Frameworks/{pvg}{info}"',
        f'METAL_SERIALIZER_INFO="$MAC_ROOT/System/Library/PrivateFrameworks/MetalSerializer{info}"',
        'assert_sha256 "$METAL_SERIALIZER_INFO" ' + SERIALIZER_INFO_SHA256]
        and any(s.startswith('"$IPSW" extract --files --pattern ') and
                r'System/Library/PrivateFrameworks/(MetalSerializer|DiskImages2)\.framework/Versions/A/Resources/.*' in s
                and s.endswith('--output "$MAC_OUT" "$VZ_MACOS_IPSW"') for s in inputs),
        "MetalSerializer: wrong resource sources or Info.plist digest")
    root = "$VZ_BUILD_ROOT/inputs/macos/22D68__MacOS"
    spec = f'"{pvg}.framework/Versions/A/{pvg}|{pvg}|{PVG_UUID}"'
    require([s for s in build if s.startswith(("DSC=", "RAW_DIR=", "IOS_DIR=", "BUNDLE_DIR=",
                                              "FRAMEWORK_ROOT=", "PRIVATE_FRAMEWORK_ROOT="))] == [
        f'DSC="{root}/dyld_shared_cache_arm64e"', 'RAW_DIR="$VZ_BUILD_ROOT/frameworks/raw"',
        'IOS_DIR="$VZ_BUILD_ROOT/frameworks/ios"', 'BUNDLE_DIR="$VZ_BUILD_ROOT/frameworks/bundles"',
        f'FRAMEWORK_ROOT="{root}/System/Library/Frameworks"',
        f'PRIVATE_FRAMEWORK_ROOT="{root}/System/Library/PrivateFrameworks"']
        and build.count(spec) == 1 and "images=(" in build and ")" in build
        and build.index("images=(") < build.index(spec) < build.index(")") < build.index('for spec in "${images[@]}"; do')
        and [s for s in build if "VZ_MAC" in s] == [
            'VZ_MAC=1 VZ_IPSW="$IPSW" "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" "$DSC" "$image" "$raw" "$mac" compact']
        and all(build.count(s) == 1 for s in (
            'raw="$RAW_DIR/$name"', 'proto="$IOS_DIR/$name.proto"', 'ios="$IOS_DIR/$name"',
            '"$DYLDEX" -e "$image" -o "$raw" "$DSC"', '[[ "$uuid" == "$expected_uuid" ]] ||',
            'otool -l "$output" | grep -q \'LC_DYLD_CHAINED_FIXUPS\' ||',
            'source_resources="$FRAMEWORK_ROOT/$name.framework/Versions/A/Resources"',
            'cp "$VZ_BUILD_ROOT/frameworks/$platform/$name" "$version/$name"')),
        "MetalSerializer: wrong PVG extraction, UUID or iOS bundle")
    require([s for s in build if s.startswith("metal_serializer_") or
             (s.startswith("ln ") and "$metal_serializer_bundle" in s)] == [
        'metal_serializer_image="MetalSerializer.framework/Versions/A/MetalSerializer"',
        'metal_serializer_name="MetalSerializer"', f'metal_serializer_uuid="{SERIALIZER_UUID}"',
        'metal_serializer_raw="$RAW_DIR/$metal_serializer_name"',
        'metal_serializer_proto="$IOS_DIR/$metal_serializer_name.proto"',
        'metal_serializer_ios="$IOS_DIR/$metal_serializer_name"',
        'metal_serializer_resources="$PRIVATE_FRAMEWORK_ROOT/MetalSerializer.framework/Versions/A/Resources"',
        'metal_serializer_bundle="$BUNDLE_DIR/ios/MetalSerializer.framework"',
        'metal_serializer_version="$metal_serializer_bundle/Versions/A"',
        'ln -sfn A "$metal_serializer_bundle/Versions/Current"',
        'ln -sfn Versions/Current/MetalSerializer "$metal_serializer_bundle/MetalSerializer"',
        'ln -sfn Versions/Current/Resources "$metal_serializer_bundle/Resources"'],
        "MetalSerializer: wrong source, UUID, version or bundle links")
    require(all(build.count(s) == 1 for s in (
        '"$DYLDEX" -e "$metal_serializer_image" -o "$metal_serializer_raw" "$DSC"',
        'VZ_IPSW="$IPSW" "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" "$DSC" "$metal_serializer_image" '
        '"$metal_serializer_raw" "$metal_serializer_proto" compact',
        '"$PYTHON" "$VZ_REPO_ROOT/vz/stamp_ios.py" "$metal_serializer_proto" "$metal_serializer_ios" '
        '"$VZ_IPADOS_MIN_VERSION"', '[[ "$uuid" == "$metal_serializer_uuid" ]] ||',
        'otool -l "$metal_serializer_ios" | grep -q \'LC_DYLD_CHAINED_FIXUPS\' ||',
        'ditto "$metal_serializer_resources" "$metal_serializer_version/Resources"',
        'cp "$metal_serializer_ios" "$metal_serializer_version/MetalSerializer"')),
        "MetalSerializer: missing iOS conversion, identity check or resource copy")
    require(sha256(stamp.encode()).hexdigest() ==
            "e19f43b9bd848e758496628d0ee815888750992e2251cbbf7ebe98ac4c02c71e",
            "MetalSerializer: recheck stamp_ios.py after conversion")


def check_serializer_recipe(script, audit, patch):
    """Check the path rewrite on PVG, independently of the load type set during extraction."""
    vm, stage = shell_lines(script), shell_lines(audit)
    require(sha256(patch.encode()).hexdigest() ==
            "6b9bd4473bab400c9cf77fd4b796c0b60c3d6bf3a372c8bba372a86fef178b7f",
            "MetalSerializer: recheck patch_macho_cstring.py string-only replacement")
    require([s for s in vm if s.startswith(("OUT=", "PAYLOAD=", "FRAMEWORKS=", "VMM_FRAMEWORKS=", "IOS_FRAMEWORKS=",
                                           "MACHO_CSTRING_PATCH=", "IPADOS15_COMPAT=", "IPADOS15_AUTH_COMPAT=",
                                           "IPADOS14_COMPAT="))] == [
        'OUT="$VZ_BUILD_ROOT/ipad-vm"', 'PAYLOAD="$OUT/payload"', 'FRAMEWORKS="$PAYLOAD/Frameworks"',
        'VMM_FRAMEWORKS="$FRAMEWORKS"', 'IPADOS15_COMPAT="$PAYLOAD/Compatibility/iPadOS15"',
        'IPADOS15_AUTH_COMPAT="$PAYLOAD/Compatibility/iPadOS15Authenticated"',
        'IPADOS14_COMPAT="$PAYLOAD/Compatibility/iPadOS14"', 'IOS_FRAMEWORKS="$VZ_BUILD_ROOT/frameworks/bundles/ios"',
        'MACHO_CSTRING_PATCH="$VZ_REPO_ROOT/vz/patches/patch_macho_cstring.py"'],
        "MetalSerializer: wrong shared framework root or variant")
    pvg_copy = 'ditto "$IOS_FRAMEWORKS/$name.framework" "$FRAMEWORKS/$name.framework"'
    # VMM's separate install_name_tool invocation names PVG as a dependency.
    serializer = re.compile(r"METAL_SERIALIZER|PVG_BINARY|MetalSerializer", re.I)
    relevant = [s for s in vm if s.startswith(("METAL_SERIALIZER_", "PVG_BINARY=")) or s == pvg_copy
                or (s.startswith(("need_file ", "ditto ", "cp ")) and
                    (serializer.search(s) or "ParavirtualizedGraphics" in s))
                or ((s.startswith("install_name_tool ") or '"$MACHO_CSTRING_PATCH"' in s) and serializer.search(s))
                or "MetalSerializer.framework/MetalSerializer" in s]
    require(relevant == [
        'METAL_SERIALIZER_FRAMEWORK="$IOS_FRAMEWORKS/MetalSerializer.framework"',
        'need_file "$METAL_SERIALIZER_FRAMEWORK/Versions/A/MetalSerializer"', pvg_copy,
        'ditto "$METAL_SERIALIZER_FRAMEWORK" "$VMM_FRAMEWORKS/MetalSerializer.framework"',
        'METAL_SERIALIZER_FRAMEWORK="$VMM_FRAMEWORKS/MetalSerializer.framework"',
        'METAL_SERIALIZER_BINARY="$METAL_SERIALIZER_FRAMEWORK/Versions/A/MetalSerializer"',
        'PVG_BINARY="$VMM_FRAMEWORKS/ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics"',
        '"$VZ_BUILD_ROOT/toolchain/venv/bin/python3" "$MACHO_CSTRING_PATCH" "$PVG_BINARY" '
        + GRAPHICS_IDS[SERIALIZER_BINARY] + " " + SERIALIZER_LOAD],
        "MetalSerializer: wrong framework copy, PVG binary or relative rewrite")
    require(all(vm.count(s) == 1 for s in (
        '"ParavirtualizedGraphics|$FRAMEWORKS/ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics"',
        '"MetalSerializer|$FRAMEWORKS/MetalSerializer.framework/Versions/A/MetalSerializer"',
        'authenticated="$IPADOS15_AUTH_COMPAT/$name"', 'legacy="$IPADOS15_COMPAT/$name"',
        'cp "$binary" "$authenticated"', 'cp "$authenticated" "$legacy"')),
        "MetalSerializer: wrong legacy copy")
    checks = [body for loop, body in zip(stage, stage[1:]) if loop.startswith("for binary in ")
              and all(loop.count(f'"$FRAMEWORKS/{f}.framework/{f}"') == 1
                      for f in ("ParavirtualizedGraphics", "MetalSerializer"))]
    require([s for s in stage if s.startswith("FRAMEWORKS=")] == ['FRAMEWORKS="$PAYLOAD/Frameworks"']
            and len(checks) == 1 and checks[0].startswith('[[ -f "$binary" ]] || die '),
            "MetalSerializer: missing package framework checks")
    # The VMM has its own path to PVG. Only that path includes the Frameworks component.
    check_vmm_framework_rewrite(vm, stage, "ParavirtualizedGraphics",
                                "@loader_path/../../../Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics")


def check_hypervisor_recipe(script, frameworks, audit):
    """Check 22D68 extraction declarations, the shared VMM rewrite and the separate legacy copy."""
    build = shell_lines(frameworks)
    check_framework_weakening(build)
    spec = '"Hypervisor.framework/Versions/A/Hypervisor|Hypervisor|1B1E116F-81FD-3FD6-B424-52D4FA96E9AB"'
    require('DSC="$VZ_BUILD_ROOT/inputs/macos/22D68__MacOS/dyld_shared_cache_arm64e"' in build
            and build.count(spec) == 1 and "images=(\n" + spec in "\n".join(build)
            and 'version="$bundle/Versions/A"' in build
            and 'cp "$VZ_BUILD_ROOT/frameworks/$platform/$name" "$version/$name"' in build
            and 'ditto "$source_resources" "$version/Resources"' in build
            and [s for s in build if s.startswith("ln ") and "$bundle/" in s] == [
                'ln -sfn A "$bundle/Versions/Current"', 'ln -sfn "Versions/Current/$name" "$bundle/$name"',
                'ln -sfn Versions/Current/Resources "$bundle/Resources"'],
            "Hypervisor: wrong framework source, UUID or bundle links")
    vm = shell_lines(script)
    require([s for s in vm if s.startswith(("VMM=", "VMM_BIN=", "VMM_IPADOS16="))] == [
        'VMM="$PAYLOAD/VirtualMachine.xpc"', f'VMM_BIN="$VMM/Contents/MacOS/{VMM_NAME}"',
        'VMM_IPADOS16="$VMM_BIN.ipados16"'], "Hypervisor: wrong VMM output")
    require('IOS_FRAMEWORKS="$VZ_BUILD_ROOT/frameworks/bundles/ios"' in vm
            and 'for name in Hypervisor ParavirtualizedGraphics Virtualization; do\n'
            'ditto "$IOS_FRAMEWORKS/$name.framework" "$FRAMEWORKS/$name.framework"\ndone' in "\n".join(vm),
            "Hypervisor: missing shared framework copy")
    check_vmm_framework_rewrite(vm, shell_lines(audit), "Hypervisor", HV_VMM_LOAD)
    # Only the iPadOS 14 temporary copy rewrites Virtualization's absolute dependency.
    require([s for s in vm if HV_INSTALL in s or "@loader_path/../../../Hypervisor.framework/" in s] == [
        '"$VZ_BUILD_ROOT/toolchain/venv/bin/python3" "$MACHO_CSTRING_PATCH" "$OUT/Virtualization.ipados14.input" '
        + HV_INSTALL + " @loader_path/../../../Hypervisor.framework/Hypervisor"],
        "Hypervisor: wrong legacy Virtualization rewrite")


def check_vmnet_extraction(name, text):
    """The two flat libraries have separate 22D68 recipes, outside the framework weakening list."""
    lines = shell_lines(text)
    key, folder = name.upper(), name.lower()
    settings = [s for s in lines if s.startswith(("DSC=", "OUT=", "RAW=", "PROTO=", "BIN=", "IMAGE="))]
    raw = "vmnet.raw" if name == "vmnet" else "Netrb.macos.raw"
    require(settings == [
        'DSC="${VZ_MACOS_DSC:-$VZ_BUILD_ROOT/inputs/macos/22D68__MacOS/dyld_shared_cache_arm64e}"',
        f'OUT="${{VZ_{key}_OUTPUT:-$VZ_BUILD_ROOT/ipad-{folder}/{name}.framework}}"',
        f'RAW="$WORK/{raw}"', f'PROTO="$WORK/{name}.proto"',
        f'BIN="$OUT/{name}"', f'IMAGE="{name}.framework/Versions/A/{name}"'],
        f"vmnet: wrong {name} extraction source or destination")
    commands = [s for s in lines if "VZ_WEAKEN" in s or "VZ_MAC=" in s or
                s.startswith('"$PYTHON" "$DYLDEX"') or '/vz/uncache.py" ' in s or '/vz/stamp_ios.py" ' in s]
    require(commands == [
        '"$PYTHON" "$DYLDEX" -e "$IMAGE" -o "$RAW" "$DSC"',
        'VZ_IPSW="$IPSW" "$PYTHON" "$VZ_REPO_ROOT/vz/uncache.py" "$DSC" "$IMAGE" "$RAW" "$PROTO" compact',
        '"$PYTHON" "$VZ_REPO_ROOT/vz/stamp_ios.py" "$PROTO" "$BIN" "$VZ_IPADOS_MIN_VERSION"'],
        f"vmnet: wrong {name} image or conversion")


def check_vmnet_recipe(script, frameworks, audit, uncache):
    """Check loader-relative names and the evidence for weakening only the framework consumer."""
    build = shell_lines(frameworks)
    check_framework_weakening(build, uncache)
    spec = '"Virtualization.framework/Versions/A/Virtualization|Virtualization|DCFC0A79-7728-3089-94D7-1508E71F38E5"'
    require(build.count(spec) == 1 and "images=(" in build and ")" in build
            and build.index("images=(") < build.index(spec) < build.index(")")
            and 'for spec in "${images[@]}"; do' in build,
            "vmnet: wrong Virtualization extraction")
    vm, stage = shell_lines(script), shell_lines(audit)
    require([s for s in vm if s.startswith(("OUT=", "PAYLOAD=", "FRAMEWORKS=", "VMM_FRAMEWORKS=",
                                           "MACHO_CSTRING_PATCH=", "VMNET_FRAMEWORK=", "NETRB_FRAMEWORK=",
                                           "HOST_VZ_BINARY=", "VMM_IPADOS14=", "IPADOS14_VMM_VMNET_PATCH="))] == [
        'OUT="$VZ_BUILD_ROOT/ipad-vm"', 'PAYLOAD="$OUT/payload"', 'FRAMEWORKS="$PAYLOAD/Frameworks"',
        'VMM_FRAMEWORKS="$FRAMEWORKS"', 'MACHO_CSTRING_PATCH="$VZ_REPO_ROOT/vz/patches/patch_macho_cstring.py"',
        'VMNET_FRAMEWORK="$VZ_BUILD_ROOT/ipad-vmnet/vmnet.framework"',
        'NETRB_FRAMEWORK="$VZ_BUILD_ROOT/ipad-netrb/Netrb.framework"',
        'IPADOS14_VMM_VMNET_PATCH="$VZ_REPO_ROOT/vz/patches/patch_ipados14_vmm_vmnet_import.py"',
        'HOST_VZ_BINARY="$FRAMEWORKS/Virtualization.framework/Versions/A/Virtualization"',
        'VMM_IPADOS14="$VMM_BIN.ipados14"'],
        "vmnet: wrong shared framework root, variant or patch script")
    python = '"$VZ_BUILD_ROOT/toolchain/venv/bin/python3"'
    patch = python + ' "$MACHO_CSTRING_PATCH"'
    vz_load, vmm_load, netrb_load = (VMNET_LOADS[p][1] for p in (VZ_BINARY, VMM_BINARY, VMNET_BINARY))
    vmnet = '"$VMM_FRAMEWORKS/vmnet.framework/vmnet"'
    copies = [s for s in vm if '"$HOST_VZ_BINARY"' in s or
              (s.startswith(("ditto ", "cp ", patch)) and ("vmnet.framework" in s or "Netrb.framework" in s))]
    require(copies == [
        'ditto "$VMNET_FRAMEWORK" "$FRAMEWORKS/vmnet.framework"',
        f'{patch} "$HOST_VZ_BINARY" {VMNET_IDS[VMNET_BINARY]} {vz_load}',
        'ditto "$NETRB_FRAMEWORK" "$VMM_FRAMEWORKS/Netrb.framework"',
        f'{patch} {vmnet} {VMNET_IDS[NETRB_BINARY]} {netrb_load}'],
        "vmnet: wrong framework copies or Virtualization / Netrb rewrite")
    check_vmm_framework_rewrite(vm, stage, "vmnet", vmm_load)
    require([s for s in vm if '"$IPADOS14_VMM_VMNET_PATCH" "' in s] ==
            [python + ' "$IPADOS14_VMM_VMNET_PATCH" "$VMM_IPADOS14"'],
            "vmnet: wrong legacy import patch target")
    checks = [body for loop, body in zip(stage, stage[1:]) if loop.startswith("for binary in ")
              and all(loop.count(f'"$FRAMEWORKS/{f}.framework/{f}"') == 1 for f in ("vmnet", "Netrb"))]
    require(vm.count(f'otool -L {vmnet} | grep -Fq "{netrb_load}" ||') == 1
            and [s for s in stage if s.startswith("FRAMEWORKS=")] == ['FRAMEWORKS="$PAYLOAD/Frameworks"']
            and len(checks) == 1 and checks[0].startswith('[[ -f "$binary" ]] || die '),
            "vmnet: missing Netrb dependency audit or shared framework checks")


def check_hypervisor_dsc(text):
    """Inspect the two skips in main without importing the old audit or opening a cache."""
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        raise ValueError("Hypervisor: invalid DSC audit source") from error
    mains = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main"]
    require(len(mains) == 1, "Hypervisor: missing or duplicate DSC audit main")
    main = mains[0]
    relative = HV_BINARY.removeprefix("payload/")
    expected = ast.parse(f"""
hypervisor_name = {HV_INSTALL!r}
bundled_hypervisor = next((root / {relative!r} for root in args.roots if (root / {relative!r}).is_file()), None)
""")
    assignments = [stmt for stmt in main.body if isinstance(stmt, ast.Assign)
                   and ast.unparse(stmt.targets[0]) in ("hypervisor_name", "bundled_hypervisor")]
    require([ast.dump(s) for s in assignments] == [ast.dump(s) for s in expected.body],
            "Hypervisor: wrong DSC install name or bundled file lookup")
    loops = [s for s in main.body if isinstance(s, ast.For) and ast.unparse(s.iter) == "binaries"]
    require(len(loops) == 1 and assignments[-1].lineno < loops[0].lineno, "Hypervisor: wrong DSC audit order")
    guard = ast.dump(ast.parse("if dependency == hypervisor_name and bundled_hypervisor is not None: continue").body[0])
    for source, lookup, distance in (("dependencies", "cache.actual_install_name(dependency) is None", 1),
                                     ("imports(binary)", "cache.exports_symbol(dependency, symbol)", 2)):
        inner = [s for s in loops[0].body if isinstance(s, ast.For) and ast.unparse(s.iter) == source]
        require(len(inner) == 1, f"Hypervisor: wrong DSC {source} loop")
        body = inner[0].body
        guards = [i for i, s in enumerate(body) if isinstance(s, ast.If) and ast.dump(s) == guard]
        calls = [i for i, s in enumerate(body) if isinstance(s, ast.If) and ast.unparse(s.test) == lookup]
        require(len(guards) == len(calls) == 1 and calls[0] == guards[0] + distance
                and (source == "dependencies" or
                     (ast.unparse(body[guards[0] - 1]) == "dependency, weak_dependency = system_candidates[0]"
                      and ast.unparse(body[guards[0] + 1]) == "audited_imports += 1")),
                f"Hypervisor: wrong DSC exception before {lookup}")


def check_launch_services_sources():
    code = {}
    headers = {
        "lsshim.m": ["<CoreFoundation/CoreFoundation.h>"],
        "vmmhook.m": ['"VZRuntimeEnvironment.h"', '"usb_restore_bridge.h"'],
        "VZNativeTouchBackend.m": ["<CoreFoundation/CoreFoundation.h>", '"VZNativeTouchCore.h"', '"VZNativeTouchImages.h"'],
        "pvg_trace.m": ['"VZRuntimeEnvironment.h"', "<Foundation/Foundation.h>", "<Metal/Metal.h>"],
    }
    for name, text, imports in host_sources("LaunchServicesCompat", LS_SOURCES):
        require(all(imports.count(h) == 1 for h in headers[name]), f"LaunchServicesCompat imports: {name}")
        if name == "pvg_trace.m":
            check_pvg_lookup(text)
        code[name] = re.sub(OBJC_LITERAL, " ", text)

    # The local C spelling and success stub do not establish the private ABI.
    shim = re.sub(r"\s+", " ", code["lsshim.m"]).strip()
    require(re.fullmatch(r"#\s*(?:import|include) <CoreFoundation/CoreFoundation\.h> "
                         r"int _LSApplicationCheckIn\(void \*a, void \*b, void \*c, void \*d\) "
                         r"\{ \(void\)a; \(void\)b; \(void\)c; \(void\)d; return 0; \}", shim),
            "LaunchServicesCompat wrong _LSApplicationCheckIn definition")
    hook = code["vmmhook.m"]
    signature = r"void VZNativeTouchBackendInstall\(bool required\)"
    require(re.search("^extern " + signature + ";", hook, re.M)
            and re.search(r"\bvmm_xpc_main\([^{;]+\)\s*\{\s*VZNativeTouchBackendInstall\(true\);", hook)
            and re.search("^" + signature + r"\s*\{", code["VZNativeTouchBackend.m"], re.M),
            "LaunchServicesCompat touch backend mismatch")
    require(re.search(r"__attribute__\(\(constructor\)\)\s*static void InstallPVGTrace\(void\)\s*\{",
                      code["pvg_trace.m"]), "LaunchServicesCompat missing PVG trace constructor")


def check_launch_services_recipe(script):
    """Compare the unsuffixed historical VM recipe as text only. Never run it."""
    lines = script.replace("\\\n", "").splitlines()
    output = "$VMM_FRAMEWORKS/LaunchServicesCompat.dylib"
    commands = [shlex.split(line, comments=True) for line in lines if line.startswith("xcrun ")]
    links = [args for args in commands if args[-2:] == ["-o", output]]
    # Unlike the project, the old recipe also names CoreServices as an ordinary framework.
    expected = "xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=$VZ_IPADOS_MIN_VERSION -isysroot $SDK " \
               "-dynamiclib -fblocks -Wl,-undefined,dynamic_lookup -framework AVFAudio -framework CoreFoundation " \
               "-framework CoreServices -framework Foundation -framework IOKit -framework Metal " \
               "-Wl,-reexport_framework,CoreServices -install_name @rpath/LaunchServicesCompat.dylib"
    sources = ["$VZ_REPO_ROOT/vz/host/" + name for name in LS_SOURCES]
    require(links == [expected.split() + sources + ["-o", output]], "LaunchServicesCompat VM link recipe mismatch")
    changes = [shlex.split(line, comments=True) for line in lines if line.startswith("install_name_tool ")]
    original = "/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices"
    relative = "@loader_path/../../../Frameworks/LaunchServicesCompat.dylib"
    pairs = [args[i + 1:i + 3] for args in changes if args[-1] == "$VMM_BIN"
             for i, arg in enumerate(args) if arg == "-change" and
             (original in args[i + 1:i + 3] or relative in args[i + 1:i + 3])]
    require(pairs == [[original, relative]], "LaunchServicesCompat VMM path rewrite mismatch")


def check_metal_recipe(script, audit):
    """Both old -L loops inspect the unsuffixed VMM. The copy and cmp tie it to iPadOS 16."""
    vm, stage = shell_lines(script), shell_lines(audit)
    rewrite = check_vmm_framework_rewrite(vm, stage, "Metal", METAL_VMM_LOAD)
    require([s for s in vm if s.startswith(("PAYLOAD=", "FRAMEWORKS=", "VMM=", "VMM_BIN=",
                                            "VMM_FRAMEWORKS=", "VMM_IPADOS16="))] == [
        'PAYLOAD="$OUT/payload"', 'FRAMEWORKS="$PAYLOAD/Frameworks"', 'VMM="$PAYLOAD/VirtualMachine.xpc"',
        f'VMM_BIN="$VMM/Contents/MacOS/{VMM_NAME}"', 'VMM_FRAMEWORKS="$FRAMEWORKS"',
        'VMM_IPADOS16="$VMM_BIN.ipados16"'], "MetalCompat: wrong shared directory or VMM variant")
    links = [s for s in vm if s.startswith("xcrun ") and "MetalCompat.dylib" in s]
    sources = " ".join(f'"$VZ_REPO_ROOT/vz/host/{unit}"' for unit in METAL_SOURCES)
    link = ('xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min="$VZ_IPADOS_MIN_VERSION" -isysroot "$SDK" '
            '-dynamiclib -framework Foundation -Wl,-reexport_framework,Metal -install_name "@rpath/MetalCompat.dylib" '
            f'{sources} -o "$VMM_FRAMEWORKS/MetalCompat.dylib"')
    require(links == [link], "MetalCompat: wrong shared library output")
    stamped = 'mv -f "$VMM_BIN.ios" "$VMM_BIN"'
    preserve = 'VMM_IPADOS16="$VMM_BIN.ipados16"'
    copy = 'cp "$VMM_BIN" "$VMM_IPADOS16"'
    # Follow the outputs, including any second write to the saved or unsuffixed file.
    outputs = (' "$VMM_BIN"', ' "$VMM_IPADOS16"', ' "$VMM_BIN.ipados16"', ' "$VMM_IPADOS15"')
    steps = [s for s in vm if s == preserve or (s.startswith(("mv ", "cp ")) and s.endswith(outputs))
             or (s.startswith("install_name_tool ") and s.endswith(outputs[:3]))]
    require(steps == [stamped, rewrite, preserve, copy, 'cp "$VMM_BIN" "$VMM_IPADOS15"'],
            "MetalCompat: save the rewritten VMM as iPadOS 16 before branching for older versions")

    compare = 'cmp -s "$VMM" "$VMM_IPADOS16" ||'
    nested = """if otool -L "$VMM" | grep -Fq '@loader_path/../Frameworks/'; then"""
    require([s for s in stage if s.startswith(("RUNTIME=", "PAYLOAD=", "FRAMEWORKS=", "VMM=", "VMM_IPADOS16="))] == [
        'RUNTIME="$STAGE/var/root/VirtualMac"', 'PAYLOAD="$RUNTIME/payload"', 'FRAMEWORKS="$PAYLOAD/Frameworks"',
        f'VMM="$PAYLOAD/VirtualMachine.xpc/Contents/MacOS/{VMM_NAME}"', 'VMM_IPADOS16="$VMM.ipados16"'],
        "MetalCompat: wrong package audit paths")
    require(sum(loop.startswith("for binary in ") and loop.count('"$FRAMEWORKS/MetalCompat.dylib"') == 1
                and loop.endswith(' "$VMM"; do') and body.startswith('[[ -f "$binary" ]] || die ')
                for loop, body in zip(stage, stage[1:])) == 1,
            "MetalCompat: missing shared library or VMM file audit")
    require(sum(loop.startswith("for variant in ") and loop.count('"$VMM_IPADOS16"') == 1
                and body.startswith('[[ -f "$variant" ]] || die ') and test == '[[ ! -L "$variant" ]] ||'
                and fail.startswith("die ") for loop, body, test, fail in zip(stage, stage[1:], stage[2:], stage[3:])) == 1,
            "MetalCompat: missing independent iPadOS 16 file audit")
    require([s for s in stage if s.startswith('cmp -s "$VMM"')] == [compare] and stage.count(nested) == 1,
            "MetalCompat: missing iPadOS 16 comparison or nested framework rejection")
    cmp_at, guard = stage.index(compare), stage.index(nested)
    require(cmp_at < guard and guard + 3 < len(stage) and stage[cmp_at + 1].startswith("die ")
            and stage[guard + 1].startswith("die ") and stage[guard + 2] == "fi"
            and stage[guard + 3].startswith("for dependency in ") and METAL_VMM_LOAD in stage[guard + 3],
            "MetalCompat: package audit must reject unequal VMMs and nested dependencies before checking shared paths")


def check_metal_sources():
    """Check the local declarations and uses, without assuming SDK availability."""
    code = {}
    for name, text, imports in host_sources("MetalCompat", (*METAL_SOURCES, METAL_HEADER)):
        expected = [] if name == METAL_HEADER else [f'"{METAL_HEADER}"']
        if name != "native_bc_texture_support.m":
            expected += ["<Foundation/Foundation.h>", "<Metal/Metal.h>"]
        require(all(imports.count(header) == 1 for header in expected), f"MetalCompat imports: {name}")
        if name == "metalshim.m":
            require(re.search(r'\bgetenv\s*\(\s*"VZ_METAL_BC_SUPPORT"\s*\)', text),
                    "MetalCompat missing BC runtime marker")
        code[name] = re.sub(OBJC_LITERAL, " ", text)
    shim = code["metalshim.m"]
    for signature in ("NSArray *MTLCopyAllDevices(void)", "void MTLSetShaderCachePath(const char *path)"):
        require(len(re.findall("^" + re.escape(signature) + r"\s*\{", shim, re.M)) == 1,
                f"MetalCompat missing shim definition: {signature}")
    for function in ("MTLCopyAllDevices", "InstallMacMetalDeviceCompatibility"):
        require(re.search(rf"\b{function}\(void\)\s*\{{[^;]*\bMTLCreateSystemDefaultDevice\s*\(\s*\)\s*;", shim),
                f"MetalCompat missing default device call in {function}")
    for signature in ("BOOL VZInstallNativeBCTextureSupport(void)", "BOOL VZNativeBCTextureSupportInstalled(void)",
                      "BOOL VZIsBCPixelFormat(MTLPixelFormat format)",
                      "MTLPixelFormat VZBCValidationSurrogate(MTLPixelFormat format)"):
        symbol = signature.split("(")[0].split()[-1]
        pattern = "^" + re.escape(signature)
        require(len(re.findall(pattern + r"\s*;", code[METAL_HEADER], re.M)) == 1
                and len(re.findall(pattern + r"\s*\{", code["native_bc_texture_support.m"], re.M)) == 1
                and re.search(rf"\b{symbol}\s*\(", shim), f"MetalCompat BC interface mismatch: {symbol}")


def check_adapter_settings(objects, project, targets, name, flags, framework=None):
    target = objects[targets[name]]
    sdk = dict(SDKROOT="iphoneos", SUPPORTED_PLATFORMS="iphoneos", IPHONEOS_DEPLOYMENT_TARGET="16.2",
               ONLY_ACTIVE_ARCH="NO", CLANG_ENABLE_OBJC_ARC="NO", CODE_SIGNING_ALLOWED="NO", CODE_SIGNING_REQUIRED="NO")
    if name in ("LaunchServicesCompat", "VZHostCompat"):
        sdk["OTHER_CFLAGS"] = ["-fblocks"]
    protected = {*sdk, "ARCHS", "EXCLUDED_ARCHS", "OTHER_LDFLAGS", "FRAMEWORK_SEARCH_PATHS", "HEADER_SEARCH_PATHS",
                 "EXCLUDED_SOURCE_FILE_NAMES", "INCLUDED_SOURCE_FILE_NAMES", "DYLIB_INSTALL_NAME_BASE",
                 "LD_DYLIB_INSTALL_NAME", "EXECUTABLE_NAME", "EXECUTABLE_PREFIX", "EXECUTABLE_SUFFIX"}
    for owner in (project, target):
        for key in objects[owner["buildConfigurationList"]]["buildConfigurations"]:
            require("baseConfigurationReference" not in objects[key], f"unexpected {name} base configuration")
    for mode, cfg in settings(objects, project).items():
        require(sdk.items() <= cfg.items() and not any(k.split("[")[0] in protected and k not in sdk for k in cfg),
                f"{name} project SDK or settings override in {mode}")
    check_dylib_settings(objects, target, name, flags)
    if not framework:
        return
    for owner, other in targets.items():
        if owner != name:
            for cfg in settings(objects, objects[other]).values():
                require(not any(re.search(rf"\b{framework}\b", str(value), re.I) for key, value in cfg.items()
                                if key.startswith("OTHER_LDFLAGS")), f"unexpected {framework} link flags on {owner}")


def app_dylib(pbx, name):
    """Follow the app dependency and proxy to the unique built product."""
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    targets = {objects[t]["name"]: t for t in project["targets"]}
    require(len(targets) == len(project["targets"]) and name in targets, f"missing or duplicate {name} target")
    tid = targets[name]
    target = objects[tid]
    app = objects[targets["VirtualMac"]]
    dependencies = [objects[d] for d in app["dependencies"] if objects[d].get("target") == tid]
    require(len(dependencies) == 1 and dependencies[0]["isa"] == "PBXTargetDependency"
            and set(dependencies[0]) == {"isa", "target", "targetProxy"}
            and objects.get(dependencies[0].get("targetProxy")) == dict(
                isa="PBXContainerItemProxy", containerPortal=pbx["rootObject"], proxyType=1,
                remoteGlobalIDString=tid, remoteInfo=name), f"{name} app dependency")
    filename = name + ".dylib"
    product = group_reference(objects, project, "Products", name + " product", path=filename,
                              sourceTree="BUILT_PRODUCTS_DIR", explicitFileType="compiled.mach-o.dylib", includeInIndex=0)
    require(target["isa"] == "PBXNativeTarget" and target["productName"] == name
            and target["productType"] == "com.apple.product-type.library.dynamic"
            and target["productReference"] == product
            and [t for t in targets.values() if objects[t].get("productReference") == product] == [tid],
            f"wrong {name} dylib product")
    return objects, project, targets, product


def check_adapter_inputs(pbx, name, exclusive, expected, product, destinations):
    """Count uses across all targets, keeping the destination of each app copy."""
    objects = pbx["objects"]
    project = objects[pbx["rootObject"]]
    target = next(objects[t] for t in project["targets"] if objects[t]["name"] == name)
    phases = [objects[p] for p in target["buildPhases"]]
    require([p["isa"] for p in phases] == ["PBXSourcesBuildPhase", "PBXFrameworksBuildPhase"],
            f"wrong {name} build phases")
    uses, copies = [], []
    for owner, phase, build in phase_inputs(pbx):
        ref = build["fileRef"]
        if owner != name and ref not in exclusive:
            continue
        require(build == {"isa": "PBXBuildFile", "fileRef": ref} and phase["buildActionMask"] == 2147483647
                and phase["runOnlyForDeploymentPostprocessing"] == 0,
                f"weak or filtered {name} input: {owner} {objects[ref].get('path')}")
        if ref == product:
            require(owner == "VirtualMac" and phase["isa"] == "PBXCopyFilesBuildPhase"
                    and phase.get("dstSubfolderSpec") == 1 and phase.get("dstPath") in destinations,
                    f"wrong {name} copy destination")
            copies.append(phase["dstPath"])
        else:
            uses.append((owner, phase["isa"], ref))
    if sorted(uses) != sorted(expected):
        def describe(diff):
            return [(target, phase, objects[ref].get("path"), count) for (target, phase, ref), count in diff.items()]
        actual, wanted = Counter(uses), Counter(expected)
        raise ValueError(f"wrong {name} source ownership or framework links: "
                         f"missing {describe(wanted - actual)}, extra {describe(actual - wanted)}")
    require(sorted(copies) == sorted(destinations), f"wrong {name} app copies")


def sdk_reference(objects, project, name, base):
    file = base + ".framework"
    return group_reference(objects, project, "Frameworks", name + " SDK", name=file,
                           path="System/Library/Frameworks/" + file, sourceTree="SDKROOT",
                           lastKnownFileType="wrapper.framework")


def check_vmm_dylib_project(pbx, plan, name, units, links, *, headers=(), flags=(), consumers=()):
    """Trace a VMM re-export from its owning target through the single app copy."""
    objects, project, targets, product = app_dylib(pbx, name)
    filename = name + ".dylib"
    framework = VMM_REEXPORTS[name]
    destination = "payload/Frameworks/" + filename
    entries = [entry for path, entry in plan.items() if entry.source == name
               or PurePosixPath(path).name.casefold() == filename.casefold()
               or framework.casefold() + ".framework" in path.casefold().split("/")]
    require(entries == [Entry("xcode", name, destination)] and plan.get(destination) == entries[0],
            f"wrong {name} manifest entry")
    check_adapter_settings(objects, project, targets, name, [*flags, "-Wl,-reexport_framework," + framework], framework)

    sources = [group_reference(objects, project, "Sources and Resources", name + " source",
                               path="VirtualMac/vz/host/" + unit, sourceTree="SOURCE_ROOT",
                               lastKnownFileType="sourcecode.c.h" if unit in headers else "sourcecode.c.objc")
               for unit in (*units, *headers)]

    linked = [sdk_reference(objects, project, name, base) for base in links]
    exclusive = {*sources, product}
    expected = [(name, "PBXSourcesBuildPhase", ref) for ref in sources[:len(units)]]
    expected += [(name, "PBXFrameworksBuildPhase", ref) for ref in linked]
    if consumers:
        ref = sdk_reference(objects, project, name, framework)
        exclusive.add(ref)
        expected += [(owner, "PBXFrameworksBuildPhase", ref) for owner in consumers]
    else:
        # CoreServices is named only in the re-export flag, even on the other targets.
        forbidden = {framework.casefold() + suffix for suffix in (".framework", ".tbd", "-ios.tbd")}
        require(not any(part in forbidden for obj in objects.values() for field in ("path", "name")
                        for part in obj.get(field, "").casefold().split("/")), f"unexpected {framework} reference")

    check_adapter_inputs(pbx, name, exclusive, expected, product, ["payload/Frameworks"])


def check_metal_project(pbx, plan):
    check_vmm_dylib_project(pbx, plan, "MetalCompat", METAL_SOURCES, ["Foundation"], headers=[METAL_HEADER],
                            consumers=["VirtualMac", "install-macos", "LaunchServicesCompat"])


def check_launch_services_project(pbx, plan):
    check_vmm_dylib_project(pbx, plan, "LaunchServicesCompat", LS_SOURCES, LS_FRAMEWORKS.split(),
                            flags=["-Wl,-undefined,dynamic_lookup"])


def check_host_frameworks(objects, project, targets):
    """NSViewShim is linked into two executables. Only the app lists QuartzCore explicitly."""
    frameworks = {base: sdk_reference(objects, project, "NSViewShim", base)
                  for base in sorted(set(" ".join(HOST_FRAMEWORKS.values()).split()))}
    for owner, names in HOST_FRAMEWORKS.items():
        target = objects[targets[owner]]
        phases = [objects[p] for p in target["buildPhases"]]
        kinds = [p["isa"] for p in phases]
        require(target["isa"] == "PBXNativeTarget" and kinds.count("PBXSourcesBuildPhase") == 1
                and kinds.count("PBXFrameworksBuildPhase") == 1, f"NSViewShim: wrong phases in {owner}")
        phase = phases[kinds.index("PBXFrameworksBuildPhase")]
        links = [objects[b] for b in phase["files"]]
        require(phase["buildActionMask"] == 2147483647 and phase["runOnlyForDeploymentPostprocessing"] == 0
                and all(b == dict(isa="PBXBuildFile", fileRef=b["fileRef"]) for b in links)
                and sorted(b["fileRef"] for b in links) == sorted(frameworks[n] for n in names.split()),
                f"NSViewShim: wrong or filtered framework links in {owner}")


def check_host_project(pbx, plan):
    name = "VZHostCompat"
    objects, project, targets, product = app_dylib(pbx, name)
    entries = {path: entry for path, entry in plan.items() if entry.source == name
               or PurePosixPath(path).name.casefold() == HOST_PRODUCT.casefold()}
    require(entries == {path: Entry("xcode", name, path) for path in HOST_COPIES},
            "wrong VZHostCompat manifest entries")
    lookup = "-Wl,-undefined,dynamic_lookup"
    check_adapter_settings(objects, project, targets, name, [lookup])
    for owner, extra in (("VirtualMac", [lookup]), ("install-macos", [])):
        target = objects[targets[owner]]
        kind = "application" if owner == "VirtualMac" else "tool"
        filetype, filename = (("wrapper.application", "VirtualMac.app") if owner == "VirtualMac" else
                              ("compiled.mach-o.executable", "install-macos"))
        require(target["productType"] == "com.apple.product-type." + kind and target["productName"] == owner
                and objects[target["productReference"]] == dict(isa="PBXFileReference", sourceTree="BUILT_PRODUCTS_DIR",
                    explicitFileType=filetype, path=filename, includeInIndex=0), f"wrong VZHostCompat loader: {owner}")
        path = owner if owner == "VirtualMac" else "Install/install-macos"
        require(plan.get(path) == Entry("xcode", owner, path), f"wrong VZHostCompat loader: {owner}")
        for cid in objects[target["buildConfigurationList"]]["buildConfigurations"]:
            require("baseConfigurationReference" not in objects[cid], f"unexpected {owner} base configuration")
        for mode, cfg in settings(objects, target).items():
            allowed = {"PRODUCT_NAME", "ARCHS", "OTHER_LDFLAGS", "SKIP_INSTALL", "CODE_SIGN_ENTITLEMENTS"}
            if owner == "VirtualMac":
                allowed.update(("INFOPLIST_FILE", "PRODUCT_BUNDLE_IDENTIFIER"))
            require(cfg.keys() <= allowed and cfg.get("PRODUCT_NAME") == owner and cfg.get("ARCHS") == "arm64"
                    and cfg.get("OTHER_LDFLAGS") == ["-Wl,-export_dynamic", *extra],
                    f"wrong VZHostCompat loader settings: {owner} {mode}")

    # Persona belongs to the adapter and app. NSViewShim belongs to both hosts, never the adapter.
    ownership = {
        "host/NSViewShim.m": ("VirtualMac", "install-macos"),
        "host/NSViewShim.h": (),
        "host/vzxpchook.m": (name,),
        "host/VZPersonaSpawn.c": (name, "VirtualMac"),
        "host/VZPersonaSpawn.h": (),
        "host/VZRuntimeEnvironment.h": (),
        "host/VirtualMacApp.m": ("VirtualMac",),
        "host/VZRuntimePaths.m": ("VirtualMac",),
        "install/install_macos.m": ("install-macos",),
    }
    exclusive, expected = {product}, []
    for unit, owners in ownership.items():
        kind = {".m": "objc", ".c": "c", ".h": "h"}[PurePosixPath(unit).suffix]
        label = "NSViewShim" if unit.startswith("host/NSViewShim.") else name
        ref = group_reference(objects, project, "Sources and Resources", label + " source",
                              path="VirtualMac/vz/" + unit, sourceTree="SOURCE_ROOT",
                              lastKnownFileType="sourcecode.c." + kind)
        exclusive.add(ref)
        expected.extend((owner, "PBXSourcesBuildPhase", ref) for owner in owners)
    check_adapter_inputs(pbx, name, exclusive, expected, product, ["", "Install"])
    check_host_frameworks(objects, project, targets)


def check_nsview_recipe(suffix, lines, commands):
    # Select the actual executable by output. Two historical probes also compile this unit.
    if suffix == "app":
        owner, output, assignment = "VirtualMac", "$BIN", 'BIN="$APP/VirtualMac"'
        caller = "host/VirtualMacApp.m"
    else:
        owner, output, assignment = "install-macos", "$INSTALL_TOOL", 'INSTALL_TOOL="$INSTALL_ROOT/install-macos"'
        caller = "install/install_macos.m"
    links = [args for args in commands if args[-2:] == ["-o", output]]
    prefix = "xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=$VZ_IPADOS_MIN_VERSION " \
             "-isysroot $SDK -fblocks"
    flags = [arg for base in HOST_FRAMEWORKS[owner].split() for arg in ("-framework", base)]
    flags.append("-Wl,-export_dynamic")
    if owner == "VirtualMac":
        flags.append("-Wl,-undefined,dynamic_lookup")
    shim = "$VZ_REPO_ROOT/vz/host/NSViewShim.m"
    require(lines.count(assignment) == 1 and lines.count('need_file "' + shim + '"') == 1 and len(links) == 1,
            f"NSViewShim: missing {owner} recipe")
    args = links[0]
    start = prefix.split() + flags + [shim]
    require(args[:len(start)] == start and args.count(shim) == 1 and args[-3] == "$VZ_REPO_ROOT/vz/" + caller
            and all(arg.startswith("$VZ_REPO_ROOT/vz/host/") for arg in args[len(start):-3]),
            f"NSViewShim: wrong {owner} link recipe")


def check_host_recipes():
    """Compare historical link commands as text. Only the app recipe used @executable_path."""
    common = "xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=$VZ_IPADOS_MIN_VERSION " \
             "-isysroot $SDK -dynamiclib -fblocks -Wl,-undefined,dynamic_lookup -install_name"
    sources = ["$VZ_REPO_ROOT/vz/host/" + unit for unit in HOST_SOURCES]
    for suffix, prefix, output, assignment in (
        ("app", "@executable_path/", "$HOOK", 'HOOK="$APP/VZHostCompat.dylib"'),
        ("vm", "@rpath/", "$BIN/VZHostCompat.dylib", 'BIN="$PAYLOAD/bin"'),
        ("installation", "@rpath/", "$HOST_HOOK", 'HOST_HOOK="$INSTALL_ROOT/VZHostCompat.dylib"'),
    ):
        script = SCRIPTS / f"build-ipad-{suffix}.sh"
        lines = script.read_text(encoding="utf-8").replace("\\\n", "").splitlines()
        commands = [shlex.split(line, comments=True) for line in lines if line.lstrip().startswith("xcrun ")]
        if suffix in ("app", "installation"):
            check_nsview_recipe(suffix, lines, commands)
        links = [args for args in commands if sources[0] in args or args[-2:] == ["-o", output]]
        require(lines.count(assignment) == 1 and
                links == [common.split() + [prefix + HOST_PRODUCT, *sources, "-o", output]],
                f"VZHostCompat link recipe mismatch: {script.name}")


def objc_tokens(text):
    return " ".join(re.findall(OBJC_LITERAL + r"|\w+|\S", text))


def check_function(sources, label, unit, name, *fragments):
    # These top-level definitions start and close at column zero. Ignore indented calls in conditions.
    bodies = re.findall(rf"^\w[\w *]+\b{name}\([^;{{}}]*\)\s*\{{.*?^\}}", sources[unit], re.M | re.S)
    require(len(bodies) == 1, f"{label}: missing or duplicate {name} in {unit}")
    code = objc_tokens(bodies[0])
    rest = " " + code + " "
    for fragment in fragments:
        _, found, rest = rest.partition(" " + objc_tokens(fragment) + " ")
        rest = " " + rest
        require(found, f"{label}: {unit} {name} mismatch at {fragment[:65]}")
    return code


def check_nsview_definition(header, implementation):
    """Check the small shim in declaration order, including which class owns each method."""
    notifications = ("NSApplicationWillTerminateNotification", "NSWindowDidBecomeKeyNotification",
                     "NSWindowDidChangeOcclusionStateNotification", "NSWindowDidResignKeyNotification")
    setter = "void VZSetNSViewFrameRequestsSuppressed(BOOL suppressed)"

    def check(unit, text, *parts):
        rest = objc_tokens(text) + " "
        for part in parts:
            prefix = objc_tokens(part) + " "
            require(rest.startswith(prefix), f"NSViewShim: {unit} mismatch at {part[:60]}")
            rest = rest[len(prefix):]
        require(not rest, f"NSViewShim: extra definition in {unit}")

    check("NSViewShim.h", header, "#import <UIKit/UIKit.h>",
          "@interface NSView : UIView { CALayer *_appKitLayer; }",
          "@property(nonatomic) BOOL wantsLayer;",
          "@property(nonatomic, retain) CALayer *layer; @end",
          "@interface UIWindow (VZAppKitOcclusion) - (NSUInteger)occlusionState; @end",
          *(f"FOUNDATION_EXPORT NSString *const {name};" for name in notifications),
          setter + ";")
    check("NSViewShim.m", implementation, '#import "NSViewShim.h"',
          *(f'NSString *const {name} = @"{name}";' for name in notifications),
          "static BOOL gVZSuppressFrameRequests;",
          "uint32_t CGSMainConnectionID(void) { return 0; }",
          "int CGSActuateDeviceWithPattern(uint32_t connection, uint64_t device, uint32_t pattern, uint64_t options)"
          "{ (void)connection; (void)device; (void)pattern; (void)options; return 0; }",
          setter + " { gVZSuppressFrameRequests = suppressed; }",
          "@implementation NSView",
          "- (void)setWantsLayer:(BOOL)wantsLayer { (void)wantsLayer; }",
          "- (BOOL)wantsLayer { return YES; }",
          "- (void)setLayer:(CALayer *)layer { if (_appKitLayer == layer) return;"
          "[_appKitLayer removeFromSuperlayer]; [_appKitLayer release]; _appKitLayer = [layer retain];"
          "_appKitLayer.frame = self.bounds; [[super layer] addSublayer:_appKitLayer]; }",
          "- (CALayer *)layer { return _appKitLayer ?: [super layer]; }",
          "- (UIWindow *)window { UIWindow *window = [super window]; if (window) return window;"
          "for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {"
          "if (![scene isKindOfClass:[UIWindowScene class]]) continue;"
          "for (UIWindow *candidate in ((UIWindowScene *)scene).windows)"
          "if (candidate.isKeyWindow) return candidate; } return nil; }",
          "- (void)layoutSubviews { [super layoutSubviews]; _appKitLayer.frame = self.bounds;"
          "if ([self respondsToSelector:@selector(layout)]) [self performSelector:@selector(layout)]; }",
          "- (void)layout { }",
          "- (void)dealloc { [_appKitLayer release]; [super dealloc]; } @end",
          "@implementation UIWindow (VZAppKitOcclusion)",
          "- (NSUInteger)occlusionState { return self.hidden || gVZSuppressFrameRequests ? 0 : 2; } @end")


def check_nsview_sources():
    app, installer = "VirtualMacApp.m", "install_macos.m"
    sources = {}
    for folder, units in (("host", ("NSViewShim.h", "NSViewShim.m", app)), ("install", (installer,))):
        for unit, text, imports in host_sources("NSViewShim", units, folder):
            sources[unit] = text
            if unit in ("NSViewShim.h", "NSViewShim.m"):
                expected = "<UIKit/UIKit.h>" if unit.endswith(".h") else '"NSViewShim.h"'
                require(imports == [expected], f"NSViewShim: wrong direct header in {unit}")
                continue
            header = '"NSViewShim.h"' if unit == app else '"../host/NSViewShim.h"'
            required = [header, "<Foundation/Foundation.h>", "<objc/runtime.h>", "<objc/message.h>"]
            if unit == app:
                required += ["<UIKit/UIKit.h>", "<QuartzCore/CADisplayLink.h>"]
            require(all(imports.count(item) == 1 for item in required)
                    and [item for item in imports if "nsviewshim" in item.lower()] == [header]
                    and re.search(r'^\s*#\s*import\s*' + re.escape(header) + r'\s*$', text, re.M),
                    f"NSViewShim: missing or wrong imports in {unit}")
    check_nsview_definition(sources["NSViewShim.h"], sources["NSViewShim.m"])

    def function(unit, name, *fragments):
        return check_function(sources, "NSViewShim", unit, name, *fragments)

    # The trace lookup alone does not establish that the display uses this class.
    lookup = 'Class framebufferViewClass = objc_getClass("_VZFramebufferView");'
    enable = "VZSetNSViewFrameRequestsSuppressed(NO);"
    function(app, "loadExtractedFrameworks", "return installFramebufferTrace();")
    function(app, "installFramebufferTrace", lookup,
             'class_getInstanceMethod(framebufferViewClass, S("framebuffer:didUpdateFrame:"))')
    prepare = function(app, "prepareFramebuffer", lookup, "if (!framebufferViewClass) {", "return NO; } " + enable,
                       'id view = ((id(*)(id, SEL, CGRect))objc_msgSend)([framebufferViewClass alloc],'
                       ' S("initWithFrame:"), viewport); gFramebufferView = view;',
                       "gFramebuffer = framebuffer;",
                       'CALayer *displayLayer = ((CALayer *(*)(id, SEL))objc_msgSend)(view, S("layer"));'
                       "gDisplayLayer = displayLayer; displayLayer.frame = viewport;"
                       "[container.layer insertSublayer:displayLayer atIndex:0];",
                       'setObj(view, "setFramebuffer:", framebuffer);',
                       'if ([view respondsToSelector:S("layout")]) ((void(*)(id, SEL))objc_msgSend)(view, S("layout"));')
    require("addSubview :" not in prepare and "insertSubview :" not in prepare,
            "NSViewShim: unexpected view insertion in prepareFramebuffer")
    function(app, "prepareFramebufferOnMain", "context->result = prepareFramebuffer(context->container);")
    function(app, "prepareFramebufferThreadSafe", "if (pthread_main_np()) return prepareFramebuffer(container);",
             "dispatch_sync_f(dispatch_get_main_queue(), &context, prepareFramebufferOnMain);")
    function(app, "activateFramebuffer",
             "id view = gFramebufferView; id framebuffer = gFramebuffer; if (!view || !framebuffer) return;" + enable,
             'if ([view respondsToSelector:S("viewDidMoveToWindow")])'
             '((void(*)(id, SEL))objc_msgSend)(view, S("viewDidMoveToWindow"));',
             'if ([view respondsToSelector:S("layout")]) ((void(*)(id, SEL))objc_msgSend)(view, S("layout"));')
    function(app, "startVirtualMachineWorker", "if (!prepareFramebufferThreadSafe(container)) {",
             "finishVMThreadSafe(delegate, framebufferError); return; }",
             "void (^completion)(NSError *) = ^(NSError *startError) { if (startError) {",
             "finishVMThreadSafe(delegate, startError); return; }", "dispatch_get_main_queue(), ^{ activateFramebuffer();")

    # Diagnostic only. There is no asserted instance size in the installer.
    main = function(installer, "main", r'printf("FAKE_CLASS\tNSView\tsuperclass=%s\tinstance-size=%zu\n",'
             'class_getName(class_getSuperclass([NSView class])), class_getInstanceSize([NSView class]));',
             'NSArray<NSString *> *images = @[ [root stringByAppendingPathComponent:@"Install/VZHostCompat.dylib"],',
             "for (NSString *image in images) if (!LoadImage(image)) return 1;")
    require(main.count("LoadImage (") == 1, "NSViewShim: unexpected installer image load")
    for unit, calls, classes in ((app, 2, 0), (installer, 0, 2)):
        code = re.sub(OBJC_LITERAL, " ", sources[unit])
        require(len(re.findall(r"\bVZSetNSViewFrameRequestsSuppressed\b", code)) == calls
                and len(re.findall(r"\bNSView\b", code)) == classes
                and "VZAppKitOcclusion" not in code, f"NSViewShim: unexpected references in {unit}")


def check_host_sources():
    """Match the current loader functions, not comments, other call sites or log strings."""
    host = (*HOST_SOURCES, "VZPersonaSpawn.h", "VZRuntimeEnvironment.h", "VirtualMacApp.m", "VZRuntimePaths.m")
    install = ("install_macos.m", "install_launcher.c", "restore_supervisor.c")
    sources = {}
    for folder, names in (("host", host), ("install", install)):
        for unit, text, imports in host_sources("VZHostCompat", names, folder):
            sources[unit] = text
            if unit in (*HOST_SOURCES, "VirtualMacApp.m"):
                for header in ('"VZPersonaSpawn.h"', '"VZRuntimeEnvironment.h"'):
                    require(imports.count(header) == 1, f"VZHostCompat: missing {header} in {unit}")
            if unit in ("VirtualMacApp.m", "install_macos.m"):
                require(imports.count("<dlfcn.h>") == 1, f"VZHostCompat: missing dlfcn.h in {unit}")

    def function(unit, name, *fragments):
        return check_function(sources, "VZHostCompat", unit, name, *fragments)

    app, installer = "VirtualMacApp.m", "install_macos.m"
    hook = sources["vzxpchook.m"]
    for signature in (r"int\s+vz_rebind_virtualization\s*\(void\s*\*imageBase\)",
                      r"void\s+vz_host_vm_started\s*\(void\)"):
        require(len(re.findall("^" + signature + r"\s*\{", hook, re.M)) == 1,
                "VZHostCompat: missing or duplicate host entry point")
    require("VZSpawnBundledProcess(pid, service, &actions, argv);" in hook
            and "int VZSpawnBundledProcess(" in sources["VZPersonaSpawn.h"],
            "VZHostCompat: shared spawn interface")
    function("VZPersonaSpawn.c", "VZSpawnBundledProcess",
             "return VZSpawnBundledProcessWithReceipt(pid, process, actions, argv, -1);")
    function("VZPersonaSpawn.c", "VZSpawnBundledProcessWithReceipt",
             "case VZInstallLauncher: relative = VZ_LAUNCHER_RELATIVE; break;",
             'VZChildPath(path, sizeof(path), "VZ_RUNTIME_ROOT", relative)',
             "static const char *const keys[] = {", '"VZ_RUNTIME_ROOT",', "};",
             "posix_spawn(pid, path, actions, &attributes, argv, envp)")
    function("VZRuntimePaths.m", "VZBundleRuntimePath", "{ return NSBundle.mainBundle.bundlePath; }")
    function("VZRuntimePaths.m", "VZBundlePayloadPath",
             '{ return [VZBundleRuntimePath() stringByAppendingPathComponent:@"payload"]; }')
    function("VZRuntimePaths.m", "VZPrepareRuntime", '@"VZ_RUNTIME_ROOT": VZBundleRuntimePath(),',
             "for (NSString *key in paths) { NSString *value = paths[key];",
             "setenv(key.UTF8String, value.fileSystemRepresentation, 1)")
    function(app, "main", "if (!VZPrepareRuntime(&runtimeError))", "return 1; } return UIApplicationMain(")
    function(app, "startVirtualMachineWorker", "if (!loadExtractedFrameworks()) {",
             "finishVMThreadSafe(delegate, loadError); return; }", "makeConfiguration(", "gHostVMStarted();")

    frameworks = ("Hypervisor", "ParavirtualizedGraphics", "Virtualization")
    images = "".join(f'[[VZBundlePayloadPath() stringByAppendingPathComponent:@"Frameworks/{f}.framework/{f}"]'
                     ' fileSystemRepresentation],' for f in ("vmnet", *frameworks))
    loader = function(app, "loadExtractedFrameworks",
                      '{ NSString *hookPath = [NSBundle.mainBundle pathForResource:@"VZHostCompat" ofType:@"dylib"];'
                      ' void *hook = hookPath ? dlopen([hookPath fileSystemRepresentation], RTLD_NOW | RTLD_GLOBAL)'
                      ' : NULL; if (!hook) {', "return NO; }",
                      "const char *images[] = {" + images + "};"
                      "for (NSUInteger i = 0; i < sizeof(images) / sizeof(images[0]); i++) {"
                      "if (!dlopen(images[i], RTLD_NOW | RTLD_GLOBAL)) {", "return NO; } }",
                      'rebindVirtualization)(void *) = (int(*)(void *))dlsym(hook, "vz_rebind_virtualization");'
                      'gHostVMStarted = (void(*)(void))dlsym(hook, "vz_host_vm_started");'
                      'int rebindResult = rebindVirtualization ? rebindVirtualization(virtualizationInfo.dli_fbase) : -1;',
                      "if (rebindResult != 0 || !gHostVMStarted) return NO;")
    require(loader.count("dlopen (") == 2 and sources[app].count("VZHostCompat") == 1,
            "VZHostCompat: unexpected app load")
    # Before the rebind, the only branches are the two load failures. In
    # particular, a disabled guest network must not bypass the preload loop.
    preload = loader.partition("Method start =")[0]
    require(preload.count("if (") == 2 and preload.count("return ") == preload.count("return NO ;") == 2,
            "vmnet: conditional or early exit in app preload")

    # The launcher passes the app root through the environment, not an installer-relative working directory.
    function("VZRuntimePaths.m", "VZBundleResourcePath",
             "{ return [VZBundleRuntimePath() stringByAppendingPathComponent:name]; }")
    require("VZBundleResourcePath(@VZ_LAUNCHER_RELATIVE)" in sources[app] and
            "VZSpawnBundledProcessWithReceipt(&process, VZInstallLauncher, &actions, arguments, receiptFD)" in sources[app],
            "VZHostCompat: missing app launcher path")
    env = sources["VZRuntimeEnvironment.h"]
    for key, tool in (("LAUNCHER", "install-launcher"), ("INSTALL_TOOL", "install-macos")):
        require(re.findall(rf'^#define VZ_{key}_RELATIVE\s+"([^"]+)"$', env, re.M) == ["Install/" + tool],
                f"VZHostCompat: wrong {key} path")
    function("install_launcher.c", "main", 'VZChildPath(tool, sizeof(tool), "VZ_RUNTIME_ROOT", VZ_INSTALL_TOOL_RELATIVE)',
             "supervise_restore(tool, args, &startupExit)")
    function("restore_supervisor.c", "supervise_restore", "run_session(dir, tool, args, startupExit)")
    function("restore_supervisor.c", "run_session", "start_installer(&installer, tool, args)")
    function("restore_supervisor.c", "start_installer", "posix_spawn(child, tool, NULL, &attributes, args, environ)")
    function(installer, "LoadImage",
             "{ void *image = dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL); if (!image) {",
             "return NO; }", "return YES; }")
    paths = ["Install/VZHostCompat.dylib", *(f"payload/Frameworks/{f}.framework/{f}" for f in frameworks)]
    images = "".join(f'[root stringByAppendingPathComponent:@"{path}"],' for path in paths)
    # The long PVG literal is split across two source lines.
    sources[installer] = re.sub(r'(?<=ParavirtualizedGraphics\.framework/)"\s*"(?=ParavirtualizedGraphics")',
                                "", sources[installer])
    function(installer, "main", "NSDictionary *environment = NSProcessInfo.processInfo.environment;"
             'NSString *root = environment[@"VZ_RUNTIME_ROOT"];', "if (!root.isAbsolutePath ||", "return 2; }",
             "NSArray<NSString *> *images = @[" + images + "];"
             "for (NSString *image in images) if (!LoadImage(image)) return 1;",
             'int (*rebind)(void *) = (int (*)(void *))dlsym(RTLD_DEFAULT, "vz_rebind_virtualization");'
             'int rebindResult = rebind ? rebind(info.dli_fbase) : -1;', "if (rebindResult != 0) return 1;")
    require(sources[installer].count("VZHostCompat") == 1 and objc_tokens(sources[installer]).count("dlopen (") == 1,
            "VZHostCompat: unexpected installer load")
    # The exact arrays and their dlopen loops above establish order. Do not allow a
    # second path or an extra call to the installer's helper to preload either image.
    for unit in (app, installer):
        text = sources[unit]
        require(text.count("Hypervisor.framework/") == text.count("Virtualization.framework/") == 1
                and "DYLD_FRAMEWORK_PATH" not in text, f"Hypervisor: unexpected framework path in {unit}")
    require(objc_tokens(sources[installer]).count("LoadImage (") == 2,
            "Hypervisor: unexpected installer LoadImage call")
    # The app array above contains the only explicit network preload. Neither
    # the installer nor the shared hook should introduce a second dlopen path.
    for unit in (app, installer, *HOST_SOURCES):
        require(not re.search(r"MetalSerializer\.framework\b", sources[unit], re.I),
                f"MetalSerializer: unexpected direct preload in {unit}")
        require(not re.search(r"VideoToolbox(?:ParavirtualizationSupport)?\.framework\b|VirtualMacVideoToolbox",
                              sources[unit], re.I), f"VideoToolbox: unexpected direct preload in {unit}")
        paths = re.findall(r"(?:vmnet|Netrb)\.framework\b", sources[unit], re.I)
        require(paths == (["vmnet.framework"] if unit == app else []),
                f"vmnet: unexpected vmnet or Netrb preload in {unit}")


def check_guest_project(pbx, plan):
    """The archive has one external provider. Xcode builds only the host integration."""
    folder, filename = GUEST.casefold().split("/")
    rows = [entry for path, entry in plan.items()
            if entry.rule == "guest-tools" or entry.source == GUEST_ENTRY[1]
            or path.casefold().split("/")[0] == folder or PurePosixPath(path).name.casefold() == filename]
    require(rows == [Entry(*GUEST_ENTRY)] and plan.get(GUEST) == rows[0],
            "expected one external GuestTools input")
    objects = pbx["objects"]
    host = "VirtualMac/vz/host/VZGuestTools.m"
    hosts = []
    reserved = {folder, filename, "virtualmacguesttoolsapp.m", "openglpvgcompat.m",
                "gamepad_hid_probe.m", "gamepadhidprobe.entitlements", "virtualmacguest.png",
                "guesttoolssymbols.xcassets", "virtualmacguesttools-info.plist"}
    reserved.update(PurePosixPath(GUEST_TOOLS[key]).name.casefold() for key in
                    ("APP", "MAIN", "OPENGL", "AGENT", "RECEIVER", "COMMAND"))
    for phase in objects.values():
        if phase["isa"] == "PBXShellScriptBuildPhase":
            require("guesttools" not in phase["shellScript"].casefold()
                    and "build-guest-tools.sh" not in phase["shellScript"].casefold(),
                    "unexpected GuestTools script phase")
    for owner, phase, build in phase_inputs(pbx):
        ref = objects[build["fileRef"]]
        path = ref.get("path", "")
        if path == host:
            require(set(build) == {"isa", "fileRef"} and not phase["runOnlyForDeploymentPostprocessing"],
                    "conditional GuestTools host source")
            hosts.append((owner, phase["isa"], ref["sourceTree"]))
        for value in (path, ref.get("name", ""), phase.get("dstPath", "")):
            parts = value.replace("\\", "/").casefold().split("/")
            require(reserved.isdisjoint(parts),
                    f"unexpected GuestTools project input or destination: {value}")
    require(hosts == [("VirtualMac", "PBXSourcesBuildPhase", "SOURCE_ROOT")],
            "expected one app source VZGuestTools.m")


def check_xpc_plan(plan, paths, hook):
    # Bind each plist to its own unsuffixed process, even if the two runtime
    # macros are swapped (the set of processes alone cannot detect that).
    for service, macro, name in (("VirtualMachine", "VMM", VMM_NAME),
                                 ("Installation", "INSTALLATION", "com.apple.Virtualization.Installation")):
        base = f"payload/{service}.xpc/Contents/"
        info, executable = base + "Info.plist", base + "MacOS/" + name
        entry = VMM_ENTRY if macro == "VMM" else Entry("deb-file", "var/root/VirtualMac/" + info, info)
        require(plan.get(info) == entry, f"wrong {service} plist rule")
        require(paths[macro] == executable and plan[executable].rule == "deb-xpc16"
                and re.findall(rf'^#define {macro}_NAME "([^"]+)"$', hook, re.M) == [name],
                f"wrong {service} executable mapping")


def check_plan(generator, pbx=None):
    if pbx is None:
        standalone = runpy.run_path(str(SCRIPTS / "validate-standalone.py"))
        pbx = standalone["checked_project"](generator)
    release = evidence()
    plan = check_manifest(read_manifest(), expected_entries(release, generator))
    check_restore_project(pbx, plan)
    check_host_project(pbx, plan)
    check_host_sources()
    check_nsview_sources()
    check_host_recipes()
    check_metal_project(pbx, plan)
    check_metal_sources()
    check_launch_services_project(pbx, plan)
    check_launch_services_sources()
    vm_script = (SCRIPTS / "build-ipad-vm.sh").read_text(encoding="utf-8")
    check_launch_services_recipe(vm_script)
    frameworks = (SCRIPTS / "build-frameworks.sh").read_text(encoding="utf-8")
    audit = (SCRIPTS / "audit-ipad-package-stage.sh").read_text(encoding="utf-8")
    check_metal_recipe(vm_script, audit)
    vz = SCRIPTS.parent / "vz"
    uncache = (vz / "uncache.py").read_text(encoding="utf-8")
    check_hypervisor_recipe(vm_script, frameworks, audit)
    check_vmnet_recipe(vm_script, frameworks, audit, uncache)
    check_serializer_extraction((SCRIPTS / "prepare-inputs.sh").read_text(encoding="utf-8"), frameworks,
                                uncache, (vz / "stamp_ios.py").read_text(encoding="utf-8"))
    check_serializer_recipe(vm_script, audit, (vz / "patches/patch_macho_cstring.py").read_text(encoding="utf-8"))
    check_videotoolbox_extraction((SCRIPTS / "build-ipad-videotoolbox.sh").read_text(encoding="utf-8"),
                                 (vz / "patches/patch_ipados14_vmm_videotoolbox_import.py").read_text(encoding="utf-8"))
    check_videotoolbox_recipe(vm_script, audit)
    for name in ("vmnet", "Netrb"):
        check_vmnet_extraction(name, (SCRIPTS / f"build-ipad-{name.lower()}.sh").read_text(encoding="utf-8"))
    check_hypervisor_dsc((SCRIPTS / "audit-ipados-dsc.py").read_text(encoding="utf-8"))
    check_pvg_shader()
    check_pvg_recipe(vm_script, (SCRIPTS / "lib/common.sh").read_text(encoding="utf-8"))
    check_iokit_project(pbx)
    interfaces = IOKIT["inventory"]()
    IOKIT["check_sources"](interfaces)
    check_icon_sources(plan, release)
    check_icon_project(pbx)
    app_info = check_icon_plist((ROOT / APP_PLIST).read_bytes())
    check_project_settings(pbx, app_info)
    require(app_info.get("MinimumOSVersion") == VMM_MINIMUM, "app/VMM MinimumOSVersion mismatch")
    check_guest_project(pbx, plan)
    GUEST_TOOLS["check_sources"](pbx["objects"][pbx["rootObject"]]["knownRegions"])
    links = check_layout(plan, {p: None if e.symlink == "-" else e.symlink for p, e in plan.items()})
    check_pvg_plan(pbx, plan, release, links)
    check_serializer_plan(pbx, plan, release, links)
    check_hypervisor_plan(pbx, plan, release, links)
    check_vmnet_plan(pbx, plan, release, links)
    check_videotoolbox_plan(pbx, plan, release, links)
    check_framework_destination("MetalCompat", VMM_BINARY, METAL_VMM_LOAD, "payload/Frameworks/MetalCompat.dylib", links)
    host = ROOT / "VirtualMac/vz/host"
    env = (host / "VZRuntimeEnvironment.h").read_text(encoding="utf-8")
    paths = dict(re.findall(r'^#define VZ_(\w+)_RELATIVE "([^"]+)"', env, re.M))
    check_xpc_plan(plan, paths, (host / "vzxpchook.m").read_text(encoding="utf-8"))
    xpcs = {p for p, e in plan.items() if e.rule == "deb-xpc16"}
    tools = {p for p, e in plan.items() if e.rule == "xcode" and not p.endswith(".dylib")}
    require(xpcs == {paths["VMM"], paths["INSTALLATION"]} and
            tools == {"VirtualMac", paths["LAUNCHER"], paths["MUX_TOOL"], paths["INSTALL_TOOL"]}
            and xpcs | tools == set(generator["PROCESS_ENTITLEMENTS"]), "process mapping mismatch")
    require({PurePosixPath(p).name for p, e in plan.items() if e.rule == "xcode"}
            == set(PRODUCT_STRINGS) | RESTORE_PRODUCTS, "unexpected standalone target")
    booter = AUDIT["resolve"](paths["BOOTER"], links)
    require(booter in plan and booter.endswith("/Versions/A/Resources/AVPBooter.vmapple2.bin"),
            "wrong booter resource")
    bridge = (host / "usb_restore_bridge.h").read_text(encoding="utf-8")
    require(re.search(r"^#define VZ_USB_BRIDGE_VERSION 3U$", bridge, re.M)
            and '#define VZ_USB_SOCKET "usb.sock"' in bridge
            and '#define VZ_MUX_SOCKET "mux.sock"' in env and PATCH["LOCAL"] == b"./mux.sock\0",
            "requires bridge 3, usb.sock and private mux.sock")
    for target, unit in (("LaunchServicesCompat", "host/vmmhook.m"),
                         ("InstallationCompat", "host/installation_usb_shim.m"),
                         ("install-usbmuxd", "install/mux/transport.c")):
        source = "VirtualMac/vz/" + unit
        text = (ROOT / source).read_text(encoding="utf-8")
        sources = generator["TARGETS"][target][1].split()
        require(source in map(generator["source_path"], sources)
                and 'usb_restore_bridge.h"' in text and "VZ_USB_BRIDGE_VERSION" in text,
                f"{target} missing shared bridge source {source}")
    print(f"IOKit: {len(interfaces)} source references, {len({r.symbol for r in interfaces})} interfaces, "
          "2 project links checked. Actual iPhoneOS SDK and exports unverified.")
    print(f"GuestTools: sources, resources, {len(GUEST_TOOLS['files']())} required files, "
          f"one external input at {GUEST} (archive not produced here)")
    print("restore adapters: 5 arm64e targets, 3 arm64-ios stubs, 5 unique app copies")
    print("InstallationCompat: DiskArbitration arm64-ios stub, 4 exports and arm64e project settings checked. "
          "Actual linking and system exports unverified.")
    print("VZHostCompat: 2 sources, arm64e, dynamic_lookup, root and Install copies, both arm64 loader paths checked. "
          "Actual linking, product bytes and 20C65 loading require separate checks.")
    print("Hypervisor: release evidence, framework links, both host load orders, VMM recipe and DSC skips checked. "
          "Use --inputs for Mach-O commands. 20C65 binding and permissions unverified.")
    print("vmnet and Netrb: release evidence, app-only vmnet preload and 3 relative paths checked. "
          "Use --inputs for install names and load types. 20C65 binding and networking unverified.")
    print("PVG and MetalSerializer: release evidence, framework links, relative path and weakening recipe checked. "
          "Use --inputs for IDs and LC_LOAD_WEAK_DYLIB. 20C65 binding and graphics unverified.")
    print("VideoToolbox: release selection, VMM path and variant checks passed. Use --inputs for the ID and "
          "both weak loads. System support and acceleration on 20C65 unverified.")
    print("NSViewShim: VirtualMac and install-macos share one source. Class, category, calls and framework links "
          "checked. Actual SDK, class layout and 20C65 behavior unverified.")
    print("MetalCompat: 2 sources, arm64e, Foundation link, Metal re-export flag, VMM rewrite, iPadOS 16 copy "
          "and both path audits checked. Use --inputs for the VMM reference. Load type and 20C65 exports unverified.")
    print("LaunchServicesCompat: 4 sources, arm64e, 5 SDK links, CoreServices re-export flag and VMM recipe checked. "
          "Actual SDK, linking and 20C65 exports unverified.")
    print(f"PVG: 5 shader entries, Metal 3.0 recipe, resource selection and release evidence checked for {PVG_LIBRARY}. "
          "Actual macos-26 tools and 20C65 display unverified.")
    print(f"app icons: {len(ICON_PIXELS)} pinned PNGs, master, sizes, both plist entries and unique root copies verified")
    print(f"XPC plan: VMM requires iPhoneOS {VMM_MINIMUM}, bundle {VMM_IDENTITY['CFBundleVersion']}. "
          "Installation keeps the pinned 14.5 plist.")
    print(f"iPadOS 16.2 plan: {len(release)} deb decisions, {len(plan)} inputs including {len(links)} links.")
    return plan, release


def scan_tree(root, plan):
    """Accept only real parent directories. A link is always a leaf, even to a directory."""
    folders = directories(plan)
    actual = {}

    def visit(path, name):
        info = path.lstat()
        reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        if name and stat.S_ISLNK(info.st_mode):
            require(name not in folders, f"symlink replaces input directory: {name}")
            actual[name] = os.readlink(path)
        elif reparse:
            raise ValueError(f"unexpected reparse point: {path}")
        elif stat.S_ISDIR(info.st_mode):
            require(not name or name in folders, f"unexpected directory: {path}")
            for child in path.iterdir():
                visit(child, child.relative_to(root).as_posix())
        else:
            require(name and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    f"expected a single regular file: {path}")
            if os.name == "posix" and name in plan and not name.endswith(".dylib"):
                if plan[name].rule in ("xcode", "deb-xpc16"):
                    require(info.st_mode & 0o111, f"not executable: {name}")
            actual[name] = None

    visit(root, "")
    return actual


def original_client(data):
    # Undo exactly the sole equal-length edit in memory for comparison to the
    # reviewed release hash. A marker elsewhere cannot make a wrong client valid.
    PATCH["check"](data)
    old = b"/var/run/usbmuxd\0"
    marker = PATCH["LOCAL"].ljust(len(old), b"\0")
    require(data.count(PATCH["LOCAL"]) == 1 and marker in data, "unexpected USBMux route layout")
    return data.replace(marker, old, 1)


def load_commands(path, data):
    """Walk only the declared command region of a thin 64-bit little-endian image."""
    count, size = struct.unpack_from("<II", data, 16)
    offset, end = 32, 32 + size
    require(end <= len(data), f"truncated load commands: {path}")
    for _ in range(count):
        require(offset + 8 <= end, f"missing load command: {path}")
        cmd, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and not length % 8 and offset + length <= end,
                f"bad load command length: {path}")
        yield cmd, data[offset:offset + length]
        offset += length
    require(offset == end, f"wrong load command region size: {path}")


def dylib_name(block, path, label):
    require(len(block) >= 24, f"bad {label} command: {path}")
    start = struct.unpack_from("<I", block, 8)[0]
    name, terminator, _ = block[start:].partition(b"\0")
    require(start >= 24 and name and terminator, f"bad {label} name: {path}")
    return name


def framework_reference(name, base):
    parts = name.lower().split(b"/")
    return parts[-1] == base or base + b".framework" in parts


def check_framework_image(path, data, links):
    """Keep command types and absolute names discarded by the general release audit."""
    if path == VT_BINARY:
        label = "VideoToolbox: " + path
    elif path in GRAPHICS_IDS:
        label = "MetalSerializer: " + path
    elif path in VMNET_IDS:
        label = "vmnet: " + path
    elif path == VMM_BINARY:
        label = "Hypervisor / vmnet / VideoToolbox: " + path
    else:
        label = ("Hypervisor: " if path == HV_BINARY else "Hypervisor / vmnet: ") + path
    require(len(data) >= 32, f"truncated {label}")
    magic, cpu, sub, kind = struct.unpack_from("<4I", data)
    require((magic, cpu, sub & 0xffffff, kind) ==
            (0xFEEDFACF, 0x100000C, 2, 2 if path == VMM_BINARY else 6),
            f"wrong architecture or Mach-O type: {label}")
    ids, loads = [], []
    for cmd, block in load_commands(label, data):
        if cmd == LC_ID_DYLIB:
            ids.append(dylib_name(block, label, "install"))
        elif cmd in DYLIB_LOADS:
            loads.append((cmd, dylib_name(block, label, "dependency")))
        elif (path in GRAPHICS_IDS or path in (VMM_BINARY, VT_BINARY)) and cmd in (0x18, 0x1F, 0x23):
            # Weak, re-export and upward loads all require the LC_REQ_DYLD bit.
            raise ValueError(f"missing LC_REQ_DYLD in {label}")
    if path in (VZ_BINARY, VMM_BINARY):
        require(not any(map(vmnet_reference, ids)), f"vmnet: unexpected LC_ID_DYLIB in {path}")
    if path in (HV_BINARY, VZ_BINARY, VMM_BINARY):
        check_hypervisor_commands(path, ids, loads, links)
    if path in VMNET_LOADS or path == NETRB_BINARY:
        check_vmnet_commands(path, ids, loads, links)
    if path in GRAPHICS_IDS:
        check_serializer_commands(path, ids, loads, links)
    if path in (VMM_BINARY, VT_BINARY):
        check_videotoolbox_commands(path, ids, loads, links)


def videotoolbox_reference(name):
    # Also recognize the private iPadOS 14 ID and legacy compatibility filenames.
    return any(part.partition(b".")[0] in (b"videotoolbox", b"virtualmacvideotoolbox", b"videotoolboxparavirtualizationsupport")
               for part in name.lower().split(b"/"))


def check_videotoolbox_commands(path, ids, dependencies, links):
    vmm = path == VMM_BINARY
    require(ids == ([] if vmm else [VT_INSTALL.encode()]), f"VideoToolbox: wrong LC_ID_DYLIB in {path}")
    expected = VT_VMM_LOAD if vmm else VT_SUPPORT_SYSTEM
    loads = [(cmd, name) for cmd, name in dependencies if videotoolbox_reference(name)]
    require(loads == [(LC_LOAD_WEAK_DYLIB, expected.encode())],
            f"VideoToolbox: expected one LC_LOAD_WEAK_DYLIB {expected} in {path}")
    if vmm:
        check_framework_destination("VideoToolbox", path, loads[0][1].decode(), VT_BINARY, links)


def check_serializer_commands(path, ids, dependencies, links):
    require(ids == [GRAPHICS_IDS[path].encode()], f"MetalSerializer: wrong LC_ID_DYLIB in {path}")
    loads = [(cmd, name) for cmd, name in dependencies
             if any(framework_reference(name, base) for base in (b"metalserializer", b"paravirtualizedgraphics"))]
    if path == SERIALIZER_BINARY:
        require(not loads, "MetalSerializer: unexpected self-load or reverse PVG dependency")
        return
    require(loads == [(LC_LOAD_WEAK_DYLIB, SERIALIZER_LOAD.encode())],
            f"MetalSerializer: expected one LC_LOAD_WEAK_DYLIB {SERIALIZER_LOAD} in {path}")
    check_framework_destination("MetalSerializer", path, loads[0][1].decode(), SERIALIZER_BINARY, links)


def check_hypervisor_commands(path, ids, dependencies, links):
    loads = [(cmd, name) for cmd, name in dependencies if framework_reference(name, b"hypervisor")]
    if path == HV_BINARY:
        require(ids == [HV_INSTALL.encode()] and not loads, f"wrong Hypervisor LC_ID_DYLIB or self-load: {path}")
        return
    vmm = path == VMM_BINARY
    expected = HV_VMM_LOAD if vmm else HV_INSTALL
    require(len(ids) <= (0 if vmm else 1) and not any(framework_reference(n, b"hypervisor") for n in ids)
            and loads == [(LC_LOAD_DYLIB, expected.encode())],
            f"expected one Hypervisor LC_LOAD_DYLIB {expected} in {path}")
    if vmm:
        relative = loads[0][1].decode().removeprefix("@loader_path/")
        require(AUDIT["resolve"](str(PurePosixPath(path).parent / relative), links) == HV_BINARY,
                "Hypervisor: VMM load does not reach the selected binary")


def vmnet_reference(name):
    return any(framework_reference(name, base) for base in (b"vmnet", b"netrb"))


def check_vmnet_commands(path, ids, dependencies, links):
    if path in VMNET_IDS:
        require(ids == [VMNET_IDS[path].encode()], f"vmnet: wrong LC_ID_DYLIB in {path}")
    loads = [(cmd, name) for cmd, name in dependencies if vmnet_reference(name)]
    if path == NETRB_BINARY:
        require(not loads, "vmnet: unexpected Netrb self-load or reverse dependency")
        return
    cmd, name, target = VMNET_LOADS[path]
    kind = "LC_LOAD_WEAK_DYLIB" if cmd == LC_LOAD_WEAK_DYLIB else "LC_LOAD_DYLIB"
    require(loads == [(cmd, name.encode())], f"vmnet: expected one {kind} {name} in {path}")
    check_framework_destination("vmnet", path, loads[0][1].decode(), target, links)


def check_product(path, data, release):
    """Check observable identity constraints. Local build provenance still needs CI."""
    library = path.endswith(".dylib")
    filename = PurePosixPath(path).name
    require(not any(s in data for s in (b"/var/root/VirtualMac", b"/var/jb", b"/var/run/usbmuxd")),
            f"legacy runtime path: {path}")
    require(len(data) >= 32, f"truncated product: {path}")
    magic, cpu, sub, kind = struct.unpack_from("<4I", data)
    require((magic, cpu, sub & 0xffffff, kind) ==
            (0xFEEDFACF, 0x100000C, 2 if library else 0, 6 if library else 2),
            f"wrong architecture or Mach-O type: {path}")
    commands = {}
    reexports = []
    loader = filename in ("VirtualMac", "install-macos")
    for cmd, block in load_commands(path, data):
        if cmd in (0x1B, 0x32, 0xD):  # LC_UUID, LC_BUILD_VERSION, LC_ID_DYLIB
            require(cmd not in commands and len(block) >= 24, f"bad identity command: {path}")
            commands[cmd] = block
        if cmd == 0x8000001F and filename in PRODUCT_REEXPORTS:
            reexports.append(dylib_name(block, path, "re-export"))
        if (loader or filename == HOST_PRODUCT) and cmd in DYLIB_LOADS:
            dependency = dylib_name(block, path, "dependency")
            require(not any(framework_reference(dependency, base) for base in (b"hypervisor", b"virtualization")),
                    f"unexpected dependency before Hypervisor preload: {path}")
            require(not vmnet_reference(dependency), f"unexpected direct vmnet or Netrb dependency: {path}")
            require(not framework_reference(dependency, b"metalserializer"),
                    f"MetalSerializer: unexpected direct dependency in {path}")
            require(not videotoolbox_reference(dependency), f"VideoToolbox: unexpected direct dependency in {path}")
            if loader:
                require(dependency.rsplit(b"/", 1)[-1].lower() != HOST_PRODUCT.lower().encode(),
                        f"unexpected direct VZHostCompat dependency: {path}")
    require(0x1B in commands and 0x32 in commands, f"missing identity: {path}")
    identity = str(uuid.UUID(bytes=commands[0x1B][8:24])).upper()
    require(identity not in {r["uuid"] for r in release.values()}, f"old release UUID: {path}")
    require(struct.unpack_from("<II", commands[0x32], 8) == (2, 0x100200),
            f"expected iOS 16.2 product: {path}")
    if library:
        block = commands.get(0xD, b"")
        require(len(block) >= 24, f"missing install name: {path}")
        start = struct.unpack_from("<I", block, 8)[0]
        expected = b"@rpath/" + filename.encode() + b"\0"
        require(start >= 24 and block.startswith(expected, start), f"wrong install name: {path}")
    if filename in PRODUCT_REEXPORTS:
        require(reexports == PRODUCT_REEXPORTS[filename], f"wrong re-export list: {path}")
    for marker in PRODUCT_STRINGS.get(filename, ()):
        require(marker + b"\0" in data, f"missing runtime marker {marker!r}: {path}")
    if loader or filename == HOST_PRODUCT:
        require(b"metalserializer.framework/" not in data.lower(),
                f"MetalSerializer: unexpected direct preload in {path}")
        require(not re.search(rb"VideoToolbox(?:ParavirtualizationSupport)?\.framework/|VirtualMacVideoToolbox",
                              data, re.I), f"VideoToolbox: unexpected direct preload in {path}")
        # A system path also ends with the app marker. Only accept a whole
        # runtime string outside the header and declared load commands.
        end = 32 + struct.unpack_from("<I", data, 20)[0]
        for match in re.finditer(rb"(?:vmnet|netrb)\.framework\b", data, re.I):
            start = max(end, data.rfind(b"\0", end, match.start()) + 1)
            require(filename == "VirtualMac" and match.start() >= end and data.startswith(VMNET_PRELOAD + b"\0", start),
                    f"unexpected vmnet or Netrb path: {path}")


check_guest = GUEST_TOOLS["check_members"]


def check_guest_archive(data, release):
    old = release["var/jb/Applications/VirtualMac.app/" + GUEST]
    require(sha256(data).hexdigest() != old["sha256"], "old release GuestTools archive")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        check_guest(archive)


def check_inputs(plan, release, actual, read, *, vmm_source=None):
    links = check_layout(plan, actual)
    products = {}
    host_copies = {}
    old_hashes = {r["sha256"] for r in release.values()}
    for path, item in plan.items():
        if path in links:
            continue
        data = read(path)
        if path == VMM_INFO:
            require(item == VMM_ENTRY, "wrong VirtualMachine plist rule")
            check_vmm_plist(data, release[item.source], vmm_source)
            continue
        if item.rule.startswith("deb-"):
            row = release[item.source]
            if item.rule == "deb-icon":
                check_icon_data(path, data, row)
                continue
            if item.rule == "deb-reroute16":
                data = original_client(data)
            if path == PVG_LIBRARY:
                require(item == PVG_ENTRY and data.startswith(b"MTLB"), f"PVG: expected MTLB at {path}")
            require(len(data) == int(row["bytes"]), f"wrong length: {path}")
            AUDIT["verify"](data, row["sha256"], path)
            if row["uuid"] != "-":
                if path in (HV_BINARY, VZ_BINARY, VMM_BINARY, VMNET_BINARY, NETRB_BINARY, VT_BINARY, *GRAPHICS_IDS):
                    check_framework_image(path, data, links)
                deps = AUDIT["macho"](data, row["uuid"], 2, 0x0E0500)
                if path == VMM_BINARY:
                    for target in VMM_REEXPORTS:
                        filename = target + ".dylib"
                        matches = [d for d in deps if PurePosixPath(d).name.casefold() == filename.casefold()]
                        require(matches == ["../../../Frameworks/" + filename], f"wrong VMM {target} dependency")
                if path == CLIENT:
                    for filename in RESTORE_PRODUCTS:
                        require(deps.count("../../../" + filename) == 1,
                                f"wrong MobileDevice dependency: {filename}")
                for dep in deps:
                    dest = AUDIT["resolve"](str(PurePosixPath(path).parent / dep), links)
                    require(dest in plan and dest not in links, f"{path}: unresolved {dep}")
            continue
        if path == GUEST:
            require(item == Entry(*GUEST_ENTRY), "wrong GuestTools manifest entry")
            check_guest_archive(data, release)
            continue
        digest = sha256(data).hexdigest()
        require(digest not in old_hashes, f"old release product: {path}")
        check_product(path, data, release)
        if path in HOST_COPIES:
            host_copies[path] = data
        else:
            require(item.source not in products, f"unexpected duplicate product: {path}")
        products[item.source] = digest
    require(host_copies.keys() == set(HOST_COPIES) and host_copies[HOST_COPIES[0]] == host_copies[HOST_COPIES[1]],
            "missing or inconsistent copies: VZHostCompat.dylib")
    require(len(set(products.values())) == len(products), "distinct targets share a product")


def read_plist_file(path):
    require(path.is_file() and not path.is_symlink(), f"expected regular plist: {path}")
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--inputs", type=Path, help="strict tree containing only the listed input paths")
    source.add_argument("--guest-archive", type=Path, help="check a single existing GuestTools tar.gz")
    source.add_argument("--vmm-plist", type=Path, help="check a standalone VMM Info.plist")
    parser.add_argument("--vmm-source", type=Path, help="also verify the original deb plist and compare retained fields")
    args = parser.parse_args()
    if args.vmm_source is not None and args.vmm_plist is None and args.inputs is None:
        parser.error("--vmm-source requires --vmm-plist or --inputs")
    try:
        plan, release = check_plan(runpy.run_path(str(SCRIPTS / "generate-xcode-project.py")))
        original = read_plist_file(args.vmm_source) if args.vmm_source is not None else None
        if args.vmm_plist is not None:
            check_vmm_plist(read_plist_file(args.vmm_plist), release[VMM_ENTRY.source], original)
            print("Standalone VMM metadata checked. No input tree checked.")
        elif args.guest_archive is not None:
            path = args.guest_archive
            require(path.is_file() and not path.is_symlink(), f"expected regular archive: {path}")
            check_guest_archive(path.read_bytes(), release)
            print("GuestTools archive metadata checked. No external input tree checked.")
        elif args.inputs is None:
            print("Manifest, project, icons and GuestTools sources checked. No external plist, archive or tree checked.")
        else:
            actual = scan_tree(args.inputs, plan)
            check_inputs(plan, release, actual, lambda name: (args.inputs / name).read_bytes(), vmm_source=original)
            print("Pre-signing input checks passed, including Hypervisor, vmnet, Netrb, PVG, MetalSerializer "
                  "and VideoToolbox IDs, "
                  "strong and weak loads and identical VZHostCompat bytes. "
                  "No build, ABI or device verification.")
        if args.vmm_plist is not None or args.inputs is not None:
            print("Original VMM SHA-256 and retained fields checked." if original is not None else
                  "VMM source bytes not supplied. Only final metadata checked.")
    except (OSError, ValueError, KeyError, csv.Error, tarfile.TarError, zlib.error, EOFError, struct.error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
