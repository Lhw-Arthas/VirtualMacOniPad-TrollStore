#!/usr/bin/env python3
"""In-memory input tests. No archives, files, programs or symlinks are created."""
from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import plistlib
import re
import runpy
import stat
import struct
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

SCRIPTS = Path(__file__).resolve().parent
P = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "validate-payload.py")))
IO = SimpleNamespace(**P.IOKIT)
GENERATOR = runpy.run_path(str(SCRIPTS / "generate-xcode-project.py"))
PBX = runpy.run_path(str(SCRIPTS / "validate-standalone.py"))["checked_project"](GENERATOR)
ROWS = P.read_manifest()
RELEASE = P.evidence()
EXPECTED = list(P.expected_entries(RELEASE, GENERATOR))
PLAN = P.check_manifest(ROWS, EXPECTED)
LAYOUT = {p: None if e.symlink == "-" else e.symlink for p, e in PLAN.items()}
ICONS = {name: (P.ROOT / P.ICON_DIR / name).read_bytes() for name in P.ICON_PIXELS}
RAW = b"MobileDevice\0/var/run/usbmuxd\0tail"
HOOK = "payload/Frameworks/LaunchServicesCompat.dylib"
CORE_SERVICES = "/System/Library/Frameworks/CoreServices.framework/CoreServices"
HOOK_LOAD = "@loader_path/../../../Frameworks/LaunchServicesCompat.dylib"
METAL = "payload/Frameworks/MetalCompat.dylib"
METAL_INSTALL = "/System/Library/Frameworks/Metal.framework/Metal"
METAL_LOAD = "@loader_path/../../../Frameworks/MetalCompat.dylib"
PVG = "payload/Frameworks/ParavirtualizedGraphics.framework/"
PVG_BINARY = PVG + "Versions/A/ParavirtualizedGraphics"
SERIALIZER = "payload/Frameworks/MetalSerializer.framework/"
SERIALIZER_BINARY = SERIALIZER + "Versions/A/MetalSerializer"
PVG_ID = "/System/Library/Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics"
SERIALIZER_ID = "/System/Library/PrivateFrameworks/MetalSerializer.framework/MetalSerializer"
SERIALIZER_LOAD = "@loader_path/../../../MetalSerializer.framework/MetalSerializer"
GRAPHICS_COMMANDS = {
    PVG_BINARY: [(0xD, PVG_ID), (0x80000018, SERIALIZER_LOAD)],
    SERIALIZER_BINARY: [(0xD, SERIALIZER_ID)],
}
SHADER = PVG + "Versions/A/Resources/default.metallib"
VMM_BINARY = "payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine"
VT_FILE = "VideoToolbox.framework/VideoToolbox"
VT_BINARY = "payload/Frameworks/" + VT_FILE
VT_LOAD = "@loader_path/../../../Frameworks/" + VT_FILE
VT_ID = "/System/Library/Frameworks/" + VT_FILE
VT_SUPPORT = "VideoToolboxParavirtualizationSupport"
VT_SUPPORT_FILE = f"{VT_SUPPORT}.framework/{VT_SUPPORT}"
VT_SYSTEM = "/System/Library/PrivateFrameworks/" + VT_SUPPORT_FILE
VT_LEGACY = "@loader_path/../" + VT_SUPPORT_FILE
VT_PRIVATE = "@rpath/VirtualMacVideoToolbox"
VT_COMMANDS = {
    VMM_BINARY: [(0x80000018, VT_LOAD)],
    VT_BINARY: [(0xD, VT_ID), (0x80000018, VT_SYSTEM)],
}
HV_ROOT = "payload/Frameworks/Hypervisor.framework/"
HV_BINARY = HV_ROOT + "Versions/A/Hypervisor"
HV_INSTALL = "/System/Library/Frameworks/Hypervisor.framework/Hypervisor"
HV_LOAD = "@loader_path/../../../Frameworks/Hypervisor.framework/Hypervisor"
VZ_BINARY = "payload/Frameworks/Virtualization.framework/Versions/A/Virtualization"
HV_COMMANDS = {HV_BINARY: (0xD, HV_INSTALL), VZ_BINARY: (0xC, HV_INSTALL), VMM_BINARY: (0xC, HV_LOAD)}
VMNET = "payload/Frameworks/vmnet.framework/vmnet"
NETRB = "payload/Frameworks/Netrb.framework/Netrb"
VMNET_ID = "/System/Library/Frameworks/vmnet.framework/vmnet"
NETRB_ID = "/System/Library/PrivateFrameworks/Netrb.framework/Netrb"
VMM_VMNET = "@loader_path/../../../Frameworks/vmnet.framework/vmnet"
VZ_VMNET = "@loader_path/../../../vmnet.framework/vmnet"
VMNET_NETRB = "@loader_path/../Netrb.framework/Netrb"
VMNET_COMMANDS = {
    VMM_BINARY: [(0xC, VMM_VMNET)],
    VZ_BINARY: [(0x80000018, VZ_VMNET)],
    VMNET: [(0xD, VMNET_ID), (0xC, VMNET_NETRB)],
    NETRB: [(0xD, NETRB_ID)],
}
VMM_INFO = "payload/VirtualMachine.xpc/Contents/Info.plist"
INSTALL_INFO = "payload/Installation.xpc/Contents/Info.plist"
INSTALL_COMPAT = "payload/Installation.xpc/Contents/Frameworks/InstallationCompat.dylib"
DA_INSTALL = "/System/Library/PrivateFrameworks/DiskArbitration.framework/DiskArbitration"
DA_STUB = "VirtualMac/vz/host/DiskArbitration-iOS.tbd"
VMM = {"CFBundleExecutable": "com.apple.Virtualization.VirtualMachine",
       "CFBundleIdentifier": "com.apple.Virtualization.VirtualMachine",
       "CFBundleVersion": "104.7.1", "CFBundleSupportedPlatforms": ["iPhoneOS"],
       "MinimumOSVersion": "16.2", "XPCService": {"RunLoopType": "dispatch_main"},
       "NSMicrophoneUsageDescription": "Virtual Mac microphone input"}
MAC_VMM = {k: v for k, v in VMM.items() if k != "MinimumOSVersion"}
MAC_VMM.update(CFBundleSupportedPlatforms=["MacOSX"], LSMinimumSystemVersion="13.2",
               DTPlatformName="macosx", DTPlatformVersion="13.2", DTSDKName="macosx13.2.internal")
VMM_RAW = plistlib.dumps(MAC_VMM)
INSTALL_RAW = plistlib.dumps({"CFBundleExecutable": "com.apple.Virtualization.Installation",
                              "CFBundleIdentifier": "com.apple.Virtualization.Installation",
                              "CFBundleVersion": "104.7.1", "CFBundleSupportedPlatforms": ["iPhoneOS"],
                              "MinimumOSVersion": "14.5"})
ADAPTERS = {
    "CoreServicesCompat": (),
    "CoreUtilsCompat": ("/System/Library/PrivateFrameworks/CoreUtils.framework/CoreUtils",),
    "CrashReporterCompat": (),
    "DiskImagesCompat": ("/System/Library/PrivateFrameworks/DiskImages.framework/DiskImages",),
    "SecurityCompat": ("/System/Library/Frameworks/Security.framework/Security",),
}


def dylib_command(cmd, path):
    name = path.encode() + b"\0"
    name += b"\0" * (-len(name) % 8)
    return struct.pack("<6I", cmd, 24 + len(name), 24, 0, 0, 0) + name


def image(path, identity=None, minimum=0x100200, *, reexports=None, client_libs=ADAPTERS,
          vmm_libs=(METAL_LOAD, HOOK_LOAD), hv_commands=None, vmnet_commands=None, graphics_commands=None,
          video_commands=None):
    # Only inert header fields and strings, no instructions or executable files.
    library = path.endswith(".dylib")
    subtype = 2 if library or identity else 0
    uid = uuid.UUID(identity).bytes if identity else sha256(Path(path).name.encode()).digest()[:16]
    commands = [struct.pack("<II16s", 0x1B, 24, uid),
                struct.pack("<6I", 0x32, 24, 2, minimum, minimum, 0),
                struct.pack("<4I", 0x80000034, 16, 0, 0)]
    if library:
        commands.append(dylib_command(0xD, "@rpath/" + Path(path).name))
        if reexports is None:
            special = {INSTALL_COMPAT: (DA_INSTALL,), METAL: (METAL_INSTALL,), HOOK: (CORE_SERVICES,)}
            reexports = special.get(path, ADAPTERS.get(Path(path).stem, ()))
        commands.extend(dylib_command(0x8000001F, dep) for dep in reexports)
    if path == VMM_BINARY:
        commands.extend(dylib_command(0xC, dep) for dep in vmm_libs)
    if path == VZ_BINARY:
        commands.append(dylib_command(0xD, "/System/Library/Frameworks/Virtualization.framework/Virtualization"))
    if hv_commands is not None:
        commands.extend(hv_commands)
    elif path in HV_COMMANDS:
        commands.append(dylib_command(*HV_COMMANDS[path]))
    if vmnet_commands is None:
        vmnet_commands = [dylib_command(*pair) for pair in VMNET_COMMANDS.get(path, ())]
    commands.extend(vmnet_commands)
    if graphics_commands is None:
        graphics_commands = [dylib_command(*pair) for pair in GRAPHICS_COMMANDS.get(path, ())]
    commands.extend(graphics_commands)
    if video_commands is None:
        video_commands = [dylib_command(*pair) for pair in VT_COMMANDS.get(path, ())]
    commands.extend(video_commands)
    if path == P.CLIENT:
        commands.extend(dylib_command(0xC, "@loader_path/../../../" + name + ".dylib")
                        for name in client_libs)
    dylib = library or path in (HV_BINARY, VZ_BINARY, VMNET, NETRB, VT_BINARY) or path in GRAPHICS_COMMANDS
    header = struct.pack("<8I", 0xFEEDFACF, 0x100000C, subtype, 6 if dylib else 2,
                         len(commands), sum(map(len, commands)), 0, 0)
    strings = P.PRODUCT_STRINGS.get(Path(path).name, ()) if identity is None else ()
    return header + b"".join(commands) + b"".join(s + b"\0" for s in strings)


def guest_members():
    # Independent inventory, including the guest signature resource and each language.
    contents = "Library/VirtualMac/Virtual Mac Guest Tools.app/Contents/"
    programs = [contents + "MacOS/Virtual Mac Guest Tools", "Library/VirtualMac/OpenGLPVGCompat.dylib",
                "Library/VirtualMac/Gamepad/VirtualMacGamepadReceiver",
                "Library/VirtualMac/Gamepad/Start VirtualMac Gamepad.command"]
    files = [contents + "Info.plist", contents + "Resources/Assets.car",
             contents + "Resources/VirtualMac.icns", contents + "_CodeSignature/CodeResources",
             "Library/LaunchAgents/com.mac.virtual.guest-tools.plist"]
    files.extend(contents + f"Resources/{lang}.lproj/Localizable.strings"
                 for lang in PBX["objects"][PBX["rootObject"]]["knownRegions"])
    members = []
    for name in sorted(P.directories(files + programs)):
        directory = tarfile.TarInfo(name)
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        members.append(directory)
    for name in files + programs:
        member = tarfile.TarInfo(name)
        member.size, member.mode = 1, 0o755 if name in programs else 0o644
        members.append(member)
    return members


def samples(client_libs=ADAPTERS):
    # Only this test substitutes digests for the reviewed external files.
    release = {key: dict(row) for key, row in RELEASE.items()}
    files = {}
    for path, item in PLAN.items():
        if item.symlink != "-":
            continue
        if item.rule == "deb-icon":
            # The real icons are available offline. Keep their release hashes.
            files[path] = ICONS[path]
            continue
        if item.rule.startswith("deb-"):
            row = release[item.source]
            data = (path.encode() if row["uuid"] == "-" else
                    image(path, row["uuid"], 0x0E0500, client_libs=client_libs))
            if path == P.CLIENT:
                data += RAW
            elif path == SHADER:
                data = b"MTLB-fake-ipados16"
            elif path == VMM_INFO:
                data = VMM_RAW
            elif path == INSTALL_INFO:
                data = INSTALL_RAW
            row.update(bytes=str(len(data)), sha256=sha256(data).hexdigest())
            if path == VMM_INFO:
                data = plistlib.dumps(VMM, fmt=plistlib.FMT_BINARY)
            files[path] = P.PATCH["redirect"](data) if path == P.CLIENT else data
        else:
            files[path] = b"guest metadata" if path == P.GUEST else image(path)
    return release, files


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.pbx = deepcopy(PBX)
        self.objects = self.pbx["objects"]
        self.project = self.objects[self.pbx["rootObject"]]
        self.targets = {self.objects[t]["name"]: t for t in self.project["targets"]}
        self.app = self.objects[self.targets["VirtualMac"]]

    def reject(self, obj, field, value, reason):
        with self.subTest(field=field, reason=reason), patch.dict(obj, {field: value}), \
                self.assertRaisesRegex(ValueError, reason):
            self.check_project()

    def check_reexport(self, path, install):
        good = image(path)
        P.check_product(path, good, RELEASE)
        command = dylib_command(0x8000001F, install)
        self.assertEqual(good.count(command), 1)
        for exports in ((), ("/wrong",), (install, install), (install, "/extra")):
            with self.subTest(exports=exports), self.assertRaisesRegex(ValueError, "re-export list"):
                P.check_product(path, image(path, reexports=exports), RELEASE)
        for cmd in (0xC, 0x80000018):  # LC_LOAD_DYLIB and LC_LOAD_WEAK_DYLIB
            with self.subTest(cmd=cmd), self.assertRaisesRegex(ValueError, "re-export list"):
                P.check_product(path, good.replace(command, dylib_command(cmd, install)), RELEASE)
        for replacement in (command[:8] + struct.pack("<I", 8) + command[12:],
                            command[:24] + command[24:].replace(b"\0", b"x")):
            with self.assertRaisesRegex(ValueError, "bad re-export name"):
                P.check_product(path, good.replace(command, replacement), RELEASE)


class IOKitTests(ProjectTests):
    rows = IO.inventory()
    sources = {unit: (IO.HOST / unit).read_text(encoding="utf-8") for unit in IO.UNITS.values()}

    def check_project(self):
        P.check_iokit_project(self.pbx)

    def reject_source(self, unit, old, new, reason):
        source = self.sources[unit]
        self.assertIn(old, source)
        with self.subTest(unit=unit, change=old), self.assertRaisesRegex(ValueError, reason):
            IO.check_source(unit, source.replace(old, new, 1), [r for r in self.rows if r.unit == unit])

    def test_iokit_inventory(self):
        IO.check_sources(self.rows)
        self.assertEqual(len({r.symbol for r in self.rows}), 29)
        self.assertEqual(sum(r.direct_caller != "-" for r in self.rows), 28)
        self.assertEqual(sum(r.wrapper_signature != "-" for r in self.rows), 28)
        for i, row in enumerate(self.rows):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "inventory"):
                IO.check_sources(self.rows[:i] + self.rows[i + 1:])
        for replacement in (self.rows[1], self.rows[0]._replace(unit=IO.USB),
                            self.rows[0]._replace(declaration="local-extern"),
                            self.rows[0]._replace(direct_caller="traced_IOServiceOpen"),
                            self.rows[0]._replace(wrapper_signature="void(void)")):
            with self.subTest(row=replacement), self.assertRaisesRegex(ValueError, "IOKit"):
                IO.check_sources([replacement] + self.rows[1:])

    def test_iokit_includes_and_identifiers(self):
        for unit, text in self.sources.items():
            for header in re.findall(r"^#(?:include|import) .+$", text, re.M):
                self.reject_source(unit, header, "/* " + header + " */", "header mismatch")
            self.reject_source(unit, "<IOKit/IOKitLib.h>", '"IOKit/IOKitLib.h"', "header mismatch")
            self.reject_source(unit, "<IOKit/IOKitLib.h>", "<IOKit/IOKitlib.h>", "header mismatch")
            self.reject_source(unit, "#include <IOKit/IOKitLib.h>",
                               "#if 0\n#include <IOKit/IOKitLib.h>\n#endif", "disabled")
            # Names in strings and comments are not references, including the two port aliases.
            IO.check_source(unit, text + '\n// IOOther()\nchar *s = "IOOther()";\n',
                            [r for r in self.rows if r.unit == unit])
        for name in ("kIOReturnNoMemory", "IOAsyncCallback1", "IO_OBJECT_NULL"):
            changed = self.sources[IO.USB].replace(name, "0") + f'\n// {name}\n'
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "identifier"):
                IO.check_source(IO.USB, changed, [r for r in self.rows if r.unit == IO.USB])

    def test_iokit_wrappers_and_calls(self):
        for row in self.rows:
            unit, symbol = row.unit, row.symbol
            if row.wrapper_signature != "-":
                original = "&" + symbol + " };" if unit == IO.VMM else symbol + ");"
                other = "IOServiceClose" if symbol == "IOServiceOpen" else "IOServiceOpen"
                self.reject_source(unit, original, original.replace(symbol, other), "interpose|identifier")
            if row.direct_caller != "-":
                # Leave the wrapper name, interpose entry, any log strings and extern intact.
                text = self.sources[unit]
                start = text.index(" " + row.direct_caller + "(")
                call = re.compile(r"\b" + symbol + r"\(").search(text, start)
                self.assertIsNotNone(call)
                changed = text[:call.start()] + f"other(/* {symbol} */" + text[call.end():]
                with self.subTest(symbol=symbol), self.assertRaisesRegex(ValueError, "calls|identifier|notification port"):
                    IO.check_source(unit, changed, [r for r in self.rows if r.unit == unit])
        self.reject_source(IO.USB, "io_iterator_t *iterator)", "io_iterator_t iterator)", "signature")
        self.reject_source(IO.VMM, "task_port_t owning_task", "mach_port_t owning_task", "signature")
        self.reject_source(IO.USB, "__DATA,__interpose", "__DATA,__other", "USB declaration")
        self.reject_source(IO.USB, "shim_IORegistryEntryGetName(entry, name)", "0", "delegation")
        self.reject_source(IO.USB, "IONotificationPortCreate(MACH_PORT_NULL)",
                           "IONotificationPortCreate(1)", "notification port")
        self.reject_source(IO.USB, "static bool is_fake_usb_service(",
                           "static void extra(void) { IOObjectRelease(0); }\nstatic bool is_fake_usb_service(",
                           "calls outside wrappers")

    def test_iokit_local_declarations_and_lookups(self):
        for name in IO.LOCAL:
            decl = re.search(r"extern \w+ " + name + r"\([^;]+;", self.sources[IO.USB])[0]
            self.reject_source(IO.USB, decl, "// omitted", "extern")
            self.reject_source(IO.USB, decl, decl.replace("extern ", "extern wrong_", 1), "extern")
        for old in ("IUNKNOWN_C_GUTS", "IOCFPlugInInterfaceStruct {", "RTLD_NEXT",
                    '"IOCreatePlugInInterfaceForService"', "IOUSBLib.bundle/IOUSBLib", '"IOUSBLibFactory"'):
            self.reject_source(IO.USB, old, "wrong", "USB declaration|identifier")

    def test_iokit_source_ownership_and_links(self):
        self.check_project()
        for name, unit in IO.UNITS.items():
            tid = self.targets[name]
            self.reject(self.project, "targets", [i for i in self.project["targets"] if i != tid], "target")
            target = self.objects[tid]
            for pid, filename in zip(target["buildPhases"], (unit, "IOKit.framework"), strict=True):
                phase = self.objects[pid]
                files = phase["files"]
                bid = next(i for i in files if self.objects[self.objects[i]["fileRef"]]["path"].endswith("/" + filename))
                build = self.objects[bid]
                ref = self.objects[build["fileRef"]]
                self.reject(phase, "files", [i for i in files if i != bid], "IOKit")
                self.reject(phase, "files", files + [bid], "IOKit")
                self.reject(phase, "runOnlyForDeploymentPostprocessing", 1, "build phases")
                self.reject(ref, "path", "other/" + filename, "IOKit")
                self.reject(ref, "sourceTree", "<group>", "IOKit")
                self.reject(build, "platformFilter", "macos", "IOKit")
                if filename == unit:
                    other = next(u for u in IO.UNITS.values() if u != unit)
                    self.reject(ref, "path", "VirtualMac/vz/host/" + other, "wrong source")
                else:
                    self.reject(build, "settings", {"ATTRIBUTES": ["Weak"]}, "weak")
                    self.reject(ref, "name", "IOKit15Compat.framework", "IOKit")

    def test_iokit_sdk_and_link_flags(self):
        for cfg in P.settings(self.objects, self.project).values():
            for key, bad in (("SDKROOT", "macosx"), ("SUPPORTED_PLATFORMS", "iphonesimulator"),
                             ("IPHONEOS_DEPLOYMENT_TARGET", "14.5"), ("SDKROOT[sdk=*]", "macosx")):
                self.reject(cfg, key, bad, "project SDK")
        for name in IO.UNITS:
            for cfg in P.settings(self.objects, self.objects[self.targets[name]]).values():
                self.reject(cfg, "ARCHS", "arm64", "target settings")
                self.reject(cfg, "SDKROOT", "macosx", "target settings")
                self.reject(cfg, "FRAMEWORK_SEARCH_PATHS", ["local"], "target settings")
                flags = cfg["OTHER_LDFLAGS"]
                for bad in (flags[:1], flags[1:], flags + ["-weak_framework", "IOKit"],
                            [flags[0], "-Wl,-reexport_framework,IOKit"]):
                    self.reject(cfg, "OTHER_LDFLAGS", bad, "target settings")


class ProjectSettingsTests(ProjectTests):
    def setUp(self):
        super().setUp()
        self.info = P.load_info((P.ROOT / P.APP_PLIST).read_bytes())

    def check_project(self):
        P.check_project_settings(self.pbx, self.info)

    def test_app_device_family(self):
        self.check_project()
        self.reject(self.info, "UIDeviceFamily", [2], "UIDeviceFamily")
        self.reject(self.info, "UIDeviceFamily~ipad", [2], "UIDeviceFamily")

    def test_project_defaults(self):
        for mode, cfg in P.settings(self.objects, self.project).items():
            with self.subTest(mode=mode):
                for key, bad in (("TARGETED_DEVICE_FAMILY", "1,2"), ("ALWAYS_SEARCH_USER_PATHS", "YES")):
                    with patch.dict(cfg), self.assertRaisesRegex(ValueError, key):
                        del cfg[key]
                        self.check_project()
                    self.reject(cfg, key, bad, key)
                    self.reject(cfg, key + "[sdk=iphoneos*]", bad, key)
                self.reject(cfg, "INFOPLIST_KEY_UIDeviceFamily", "2", "UIDeviceFamily")
                self.reject(cfg, "USE_HEADERMAP", "NO", "USE_HEADERMAP")

    def test_target_inheritance(self):
        for name, tid in self.targets.items():
            for mode, cfg in P.settings(self.objects, self.objects[tid]).items():
                with self.subTest(target=name, mode=mode):
                    # Even identical values shadow the project defaults.
                    self.reject(cfg, "TARGETED_DEVICE_FAMILY", "2", "TARGETED_DEVICE_FAMILY")
                    self.reject(cfg, "ALWAYS_SEARCH_USER_PATHS", "NO", "ALWAYS_SEARCH_USER_PATHS")
                    self.reject(cfg, "ALWAYS_SEARCH_USER_PATHS[sdk=iphoneos*]", "YES", "ALWAYS_SEARCH_USER_PATHS")
                    self.reject(cfg, "INFOPLIST_KEY_UIDeviceFamily", "2", "UIDeviceFamily")
                    if name != "install-usbmuxd":
                        self.reject(cfg, "USE_HEADERMAP", "NO", "USE_HEADERMAP")

    def test_usbmuxd_headers(self):
        mux = self.objects[self.targets["install-usbmuxd"]]
        for mode, cfg in P.settings(self.objects, mux).items():
            with self.subTest(mode=mode):
                self.reject(cfg, "USE_HEADERMAP", "YES", "USE_HEADERMAP")
                paths = cfg["HEADER_SEARCH_PATHS"]
                for bad in (paths[1:], paths + paths[:1], paths[::-1], paths[:-1] + paths[:1]):
                    self.reject(cfg, "HEADER_SEARCH_PATHS", bad, "HEADER_SEARCH_PATHS")
                self.reject(cfg, "HEADER_SEARCH_PATHS[sdk=iphoneos*]", [], "HEADER_SEARCH_PATHS")


class IconTests(ProjectTests):
    def check_project(self):
        P.check_icon_project(self.pbx)

    def test_manifest_and_sources(self):
        P.check_icon_sources(PLAN, RELEASE)
        self.assertEqual(len(ICONS), 5)
        directory = P.ROOT / P.ICON_DIR
        for name in ICONS:
            item = PLAN[name]
            other = next(path for path in ICONS if path != name)
            rest = [r for r in ROWS if r != item]
            for replacement in ([], [item, item], [item._replace(source=PLAN[other].source)],
                                [item._replace(app_path="Icons/" + name)],
                                [item._replace(app_path=name.lower())]):
                with self.subTest(name=name, replacement=replacement), self.assertRaises(ValueError):
                    P.check_manifest(rest + replacement, EXPECTED)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "icon manifest"):
                P.check_icon_sources({p: r for p, r in PLAN.items() if p != name}, RELEASE)
            remaining = [directory / n for n in ICONS if n != name]
            with self.subTest(missing=name), patch.object(Path, "iterdir", return_value=remaining), \
                    self.assertRaisesRegex(ValueError, "missing input"):
                P.check_icon_sources(PLAN, RELEASE)

    def test_icon_bytes(self):
        for name, data in ICONS.items():
            row = RELEASE[PLAN[name].source]
            other = next(image for path, image in ICONS.items() if path != name)
            for bad, reason in ((other, "RGB PNG"), (b"x" + data[1:], "RGB PNG"),
                                (data[:20] + b"\0" * 4 + data[24:], "RGB PNG"),
                                (data[:-1], "length"), (data[:-1] + b"x", "SHA-256")):
                with self.subTest(name=name, reason=reason), self.assertRaisesRegex(ValueError, reason):
                    P.check_icon_data(name, bad, row)
        original = Path.read_bytes
        with patch.object(Path, "read_bytes",
                          lambda p: b"wrong" if p == P.ROOT / P.ICON_MASTER else original(p)), \
                self.assertRaisesRegex(ValueError, "differs"):
            P.check_icon_sources(PLAN, RELEASE)

    def test_plist(self):
        data = (P.ROOT / P.APP_PLIST).read_bytes()
        P.check_icon_plist(data)
        info = plistlib.loads(data)
        for key in ("CFBundleIcons", "CFBundleIcons~ipad"):
            primary = info[key]["CFBundlePrimaryIcon"]
            names = primary["CFBundleIconFiles"]
            for bad in (names[:-1], names + names[:1], ["AppIcon60x60@2x.png"], names + ["AppIcon1024x1024"]):
                with self.subTest(key=key, bad=bad), patch.dict(primary, CFBundleIconFiles=bad), \
                        self.assertRaisesRegex(ValueError, "CFBundleIcons"):
                    P.check_icon_plist(plistlib.dumps(info))
        with self.assertRaisesRegex(ValueError, "duplicate Info.plist key"):
            P.check_icon_plist(data.replace(b"<key>CFBundleIcons</key>",
                                           b"<key>CFBundleIcons</key><dict/><key>CFBundleIcons</key>"))

    def test_app_plist_settings(self):
        for config in P.settings(self.objects, self.app).values():
            self.reject(config, "INFOPLIST_FILE", "Other.plist", "wrong app Info.plist")
            self.reject(config, "ASSETCATALOG_COMPILER_APPICON_NAME", "Other", "icon override")

    def test_app_copies(self):
        self.check_project()
        phases = [self.objects[i] for i in self.app["buildPhases"]]
        resources = next(p for p in phases if p["isa"] == "PBXResourcesBuildPhase")
        install = next(p for p in phases if p.get("dstPath") == "Install")
        helper = self.objects[self.targets["install-launcher"]]
        for name in ICONS:
            path = f"{P.ICON_DIR}/{name}"
            copy_id, build = next((i, b) for i in self.app["buildPhases"] for b in self.objects[i]["files"]
                                  if self.objects[self.objects[b]["fileRef"]].get("path") == path)
            phase = self.objects[copy_id]
            ref = self.objects[self.objects[build]["fileRef"]]
            with self.subTest(name=name):
                self.reject(phase, "files", [b for b in phase["files"] if b != build], "missing app icon")
                self.reject(phase, "files", phase["files"] + [build], "duplicate app icon")
                for other in (resources, install):
                    self.reject(other, "files", other["files"] + [build], "root copy|duplicate app icon")
                self.reject(ref, "path", "other/" + name, "wrong icon source")
                self.reject(ref, "path", path.lower(), "wrong icon source")
                self.reject(ref, "sourceTree", "BUILT_PRODUCTS_DIR", "wrong icon source")
                self.reject(phase, "dstPath", "Icons", "root copy")
                self.reject(phase, "dstSubfolderSpec", 7, "root copy")
                self.reject(phase, "runOnlyForDeploymentPostprocessing", 1, "root copy")
                self.reject(self.objects[build], "platformFilter", "macos", "root copy")
                with patch.dict(self.app, buildPhases=[i for i in self.app["buildPhases"] if i != copy_id]):
                    self.reject(helper, "buildPhases", helper["buildPhases"] + [copy_id], "root copy")


class RestoreProjectTests(ProjectTests):
    def check_project(self):
        P.check_restore_project(self.pbx, PLAN)

    def test_restore_manifest(self):
        self.check_project()
        self.assertEqual(len([r for r in ROWS if r.rule == "xcode"]), 14)
        for name in ADAPTERS:
            path = P.INSTALL + name + ".dylib"
            item = PLAN[path]
            self.assertEqual(item, P.Entry("xcode", name, path))
            old = "var/root/VirtualMac/" + path
            self.assertIn(P.Entry("exclude-rebuild", old, "-"), ROWS)
            for wrong in (None, item._replace(source="InstallationCompat"),
                          item._replace(app_path="Install/" + name + ".dylib"),
                          item._replace(rule="deb-file", source=old)):
                rows = [r for r in ROWS if r != item] + ([wrong] if wrong else [])
                with self.subTest(name=name, wrong=wrong), self.assertRaisesRegex(ValueError, "missing|unapproved"):
                    P.check_manifest(rows, EXPECTED)
            # Even a matching generator/manifest omission must fail the independent check.
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "manifest entry"):
                P.check_restore_project(self.pbx, {p: r for p, r in PLAN.items() if p != path})

    def test_restore_targets(self):
        for name in ADAPTERS:
            tid = self.targets[name]
            target = self.objects[tid]
            self.reject(self.project, "targets", [t for t in self.project["targets"] if t != tid],
                        "missing target")
            self.reject(self.app, "dependencies",
                        [d for d in self.app["dependencies"] if self.objects[d]["target"] != tid],
                        "app dependency")
            self.reject(target, "productType", "com.apple.product-type.tool", "dylib product")
            sources = self.objects[target["buildPhases"][0]]
            other = self.objects[self.targets["InstallationCompat"]]
            other_files = self.objects[other["buildPhases"][0]]["files"]
            self.reject(sources, "files", [], "build phases")
            self.reject(sources, "files", other_files[:1], "wrong source")
            configs = self.objects[target["buildConfigurationList"]]["buildConfigurations"]
            for cfg in configs:
                settings = self.objects[cfg]["buildSettings"]
                with self.subTest(name=name, config=self.objects[cfg]["name"]):
                    self.reject(settings, "ARCHS", "arm64", "dylib settings")
                    self.reject(settings, "LD_DYLIB_INSTALL_NAME", "@rpath/other.dylib", "dylib settings")
                    self.reject(settings, "OTHER_LDFLAGS", ["-Wl,-reexport_library,wrong.tbd"], "dylib settings")
                    if ADAPTERS[name]:
                        self.reject(settings, "OTHER_LDFLAGS", [], "dylib settings")

    def test_restore_copies(self):
        for name in ADAPTERS:
            ref = self.objects[self.targets[name]]["productReference"]
            phases = [self.objects[key] for key in self.app["buildPhases"]]
            phase, build = next((p, b) for p in phases for b in p["files"]
                                if self.objects[b]["fileRef"] == ref)
            with self.subTest(name=name):
                self.reject(phase, "files", [b for b in phase["files"] if b != build], "one copy")
                self.reject(phase, "files", phase["files"] + [build], "one copy")
                elsewhere = next(p for p in phases if p.get("dstPath") == "Install")
                self.reject(elsewhere, "files", elsewhere["files"] + [build], "one copy")
                prebuilt = dict(self.objects[ref], sourceTree="SOURCE_ROOT")
                with patch.dict(self.objects, {"prebuilt": prebuilt}):
                    self.reject(self.objects[build], "fileRef", "prebuilt", "wrong copy")
                self.reject(phase, "dstPath", "payload/Frameworks", "wrong copy")
                self.reject(phase, "dstSubfolderSpec", 10, "wrong copy")
                self.reject(self.objects[ref], "sourceTree", "SOURCE_ROOT", "dylib product")

    def test_restore_stubs(self):
        for name, paths in ADAPTERS.items():
            if not paths:
                continue
            framework = name.removesuffix("Compat")
            stub = f"VirtualMac/vz/host/{framework}-iOS.tbd"
            ref = next(o for o in self.objects.values() if o.get("path") == stub)
            self.reject(ref, "path", "other.tbd", "stub reference")
            text = (P.ROOT / stub).read_text(encoding="utf-8")
            for wrong in (text.replace(paths[0], "/other"), text.replace("arm64-ios", "arm64e-ios"),
                          text.replace("symbols:", "missing:")):
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "re-export stub"):
                    P.check_stub(framework, wrong)


class DiskArbitrationTests(ProjectTests):
    def check_project(self):
        P.check_restore_project(self.pbx, PLAN)

    def setUp(self):
        super().setUp()
        self.text = (P.ROOT / DA_STUB).read_text(encoding="utf-8")
        self.ref = next(k for k, o in self.objects.items() if o.get("path") == DA_STUB)
        self.target = self.objects[self.targets["InstallationCompat"]]

    def reject_stub(self, text):
        self.assertNotEqual(text, self.text)
        with self.assertRaisesRegex(ValueError, "re-export stub for DiskArbitration"):
            P.check_stub("DiskArbitration", text)

    def test_stub_format_and_targets(self):
        P.check_stub("DiskArbitration", self.text)
        for line in self.text.splitlines(keepends=True):
            with self.subTest(missing=line):
                self.reject_stub(self.text.replace(line, "", 1))
                self.reject_stub(self.text.replace(line, line * 2, 1))
        for key, wrong in (("!tapi-tbd", "!tapi-tbd-v3"), ("tbd-version:     4", "tbd-version:     3"),
                           ("exports:", "undefineds:"), (DA_INSTALL, DA_INSTALL.replace("Private", "")),
                           (DA_INSTALL, "@rpath/InstallationCompat.dylib")):
            with self.subTest(wrong=wrong):
                self.reject_stub(self.text.replace(key, wrong))
        targets = list(re.finditer("arm64-ios", self.text))
        self.assertEqual(len(targets), 2)
        for which, match in enumerate(targets):
            for wrong in ("arm64e-ios", "arm64-ios-simulator", "arm64-ios, arm64e-ios"):
                with self.subTest(target=which, wrong=wrong):
                    self.reject_stub(self.text[:match.start()] + wrong + self.text[match.end():])

    def test_stub_symbols(self):
        for symbol in ("_DADiskCreateFromBSDName", "_DADiskMountWithArguments",
                       "_DASessionCreate", "_DASessionSetDispatchQueue"):
            self.assertEqual(self.text.count(symbol), 1)
            with self.subTest(symbol=symbol):
                self.reject_stub(re.sub(rf"{symbol},\s*|,\s*{symbol}", "", self.text))
                for replacement in (symbol[1:], symbol + ", " + symbol, symbol + ", _DADiskEject"):
                    self.reject_stub(self.text.replace(symbol, replacement))

    def test_stub_file_and_project_reference(self):
        self.check_project()
        for method, value in (("is_file", False), ("is_symlink", True)):
            with patch.object(Path, method, return_value=value), self.assertRaisesRegex(ValueError, "stub file"):
                P.check_stub_reference(self.objects, self.project, "DiskArbitration")
        ref = self.objects[self.ref]
        with patch.dict(self.objects), self.assertRaisesRegex(ValueError, "stub reference"):
            del self.objects[self.ref]
            self.check_project()
        for key, value in (("isa", "PBXGroup"), ("sourceTree", "SDKROOT"),
                           ("lastKnownFileType", "text"), ("path", DA_STUB.lower()),
                           ("path", DA_STUB.replace("DiskArbitration", "DiskImages"))):
            self.reject(ref, key, value, "stub reference")
        with patch.dict(self.objects, {"extra": ref.copy()}), self.assertRaisesRegex(ValueError, "stub reference"):
            self.check_project()
        group = next(o for o in self.objects.values() if self.ref in o.get("children", []))
        self.reject(group, "children", [k for k in group["children"] if k != self.ref], "stub group")
        self.reject(group, "children", group["children"] + [self.ref], "stub group")
        with patch.dict(self.objects, {"extra": {"isa": "PBXBuildFile", "fileRef": self.ref}}):
            for phase in self.target["buildPhases"][1:] + self.app["buildPhases"][-1:]:
                obj = self.objects[phase]
                self.reject(obj, "files", obj["files"] + ["extra"], "unexpected build phase input")

    def test_target_and_flags(self):
        self.assertEqual(PLAN[INSTALL_COMPAT], P.Entry("xcode", "InstallationCompat", INSTALL_COMPAT))
        sources = self.objects[self.target["buildPhases"][0]]
        self.reject(sources, "files", sources["files"][1:], "build phases")
        hook = self.objects[self.objects[sources["files"][0]]["fileRef"]]
        self.reject(hook, "path", "VirtualMac/vz/host/diskarbitration15_compat.c", "wrong source")
        lookup = "-Wl,-undefined,dynamic_lookup"
        flag = "-Wl,-reexport_library,$(SRCROOT)/" + DA_STUB
        for mode, config in P.settings(self.objects, self.target).items():
            with self.subTest(mode=mode):
                self.assertEqual(config["OTHER_LDFLAGS"], [lookup, flag])
                self.reject(config, "ARCHS", "arm64", "dylib settings")
                self.reject(config, "LD_DYLIB_INSTALL_NAME", DA_INSTALL, "dylib settings")
                self.reject(config, "OTHER_LDFLAGS[sdk=iphoneos*]", [], "dylib settings")
                for flags in ([lookup], [flag], [lookup, flag, flag], [lookup, "-Wl,-reexport_framework,DiskArbitration"],
                              [lookup, flag.replace("DiskArbitration", "DiskImages")],
                              [lookup, flag.replace("SRCROOT", "SDKROOT")]):
                    self.reject(config, "OTHER_LDFLAGS", flags, "dylib settings")
        for config in P.settings(self.objects, self.app).values():
            self.reject(config, "OTHER_LDFLAGS", [flag], "unexpected DiskArbitration link")

    def test_reexport_command(self):
        self.check_reexport(INSTALL_COMPAT, DA_INSTALL)


class VMMFrameworkChecks:
    def setUp(self):
        super().setUp()
        self.name = Path(self.product).stem
        self.tid = self.targets[self.name]
        self.target = self.objects[self.tid]
        self.sources, self.frameworks = [self.objects[p] for p in self.target["buildPhases"]]

    def test_target_and_sources(self):
        self.check_project()
        self.reject(self.project, "targets", [t for t in self.project["targets"] if t != self.tid], "target")
        self.reject(self.app, "dependencies", [d for d in self.app["dependencies"]
                                              if self.objects[d]["target"] != self.tid], "app dependency")
        dep = next(self.objects[d] for d in self.app["dependencies"] if self.objects[d]["target"] == self.tid)
        self.reject(self.objects[dep["targetProxy"]], "remoteGlobalIDString", self.targets["VirtualMac"], "app dependency")
        self.reject(self.target, "productType", "com.apple.product-type.tool", "dylib product")
        self.reject(self.target, "buildPhases", self.target["buildPhases"][:1], "build phases")
        files = self.sources["files"]
        other = self.objects[self.app["buildPhases"][0]]
        for bid in files:
            build = self.objects[bid]
            ref = self.objects[build["fileRef"]]
            self.reject(self.sources, "files", [b for b in files if b != bid], "ownership")
            self.reject(self.sources, "files", files + [bid], "ownership")
            self.reject(other, "files", other["files"] + [bid], "ownership")
            self.reject(build, "platformFilter", "macos", "filtered")
            self.reject(ref, "path", "other/" + Path(ref["path"]).name, "source reference")
            self.reject(ref, "sourceTree", "SDKROOT", "source reference")
        self.reject(self.sources, "buildActionMask", 0, "filtered")

    def test_project_and_link_settings(self):
        for owner in (self.project, self.target):
            for cid in self.objects[owner["buildConfigurationList"]]["buildConfigurations"]:
                self.reject(self.objects[cid], "baseConfigurationReference", "external", "base configuration")
        for cfg in P.settings(self.objects, self.project).values():
            for key, value in (("SDKROOT", "macosx"), ("SUPPORTED_PLATFORMS", "iphonesimulator"),
                               ("IPHONEOS_DEPLOYMENT_TARGET", "14.5"), ("CLANG_ENABLE_OBJC_ARC", "YES"),
                               ("EXCLUDED_ARCHS[sdk=iphoneos*]", "arm64e"), ("FRAMEWORK_SEARCH_PATHS", ["local"])):
                self.reject(cfg, key, value, "project SDK")
        flag = "-Wl,-reexport_framework," + self.framework
        for mode, cfg in P.settings(self.objects, self.target).items():
            with self.subTest(mode=mode):
                self.assertEqual(cfg["OTHER_LDFLAGS"], self.flags)
                for key, value in (("ARCHS", "arm64"), ("ARCHS[sdk=iphoneos*]", "arm64"),
                                   ("EXECUTABLE_PREFIX", "lib"), ("DYLIB_INSTALL_NAME_BASE", "@loader_path"),
                                   ("LD_DYLIB_INSTALL_NAME", self.install), ("OTHER_LDFLAGS[sdk=iphoneos*]", [])):
                    self.reject(cfg, key, value, "dylib settings")
                for bad in ([], self.flags * 2, [flag + "Serializer"], ["-framework", self.framework],
                            [f"-Wl,-reexport_library,{self.framework}.tbd"], *self.bad_flags):
                    self.reject(cfg, "OTHER_LDFLAGS", bad, "dylib settings")
        for cfg in P.settings(self.objects, self.app).values():
            self.reject(cfg, "OTHER_LDFLAGS", [flag], f"unexpected {self.framework} link")

    def test_framework_references(self):
        for name, framework in self.links:
            target = self.objects[self.targets[name]]
            phase = self.objects[target["buildPhases"][1]]
            files = phase["files"]
            bid = next(b for b in files if self.objects[self.objects[b]["fileRef"]]["name"] == framework)
            build = self.objects[bid]
            ref = self.objects[build["fileRef"]]
            with self.subTest(name=name):
                self.reject(phase, "files", [b for b in files if b != bid], "framework links")
                self.reject(phase, "files", files + [bid], "framework links")
                self.reject(phase, "runOnlyForDeploymentPostprocessing", 1, "filtered")
                self.reject(build, "settings", {"ATTRIBUTES": ["Weak"]}, "weak")
                self.reject(ref, "path", "System/Library/PrivateFrameworks/" + framework, "SDK reference")
                self.reject(ref, "sourceTree", "SOURCE_ROOT", "SDK reference")
                self.reject(ref, "lastKnownFileType", "text", "SDK reference")
                with patch.dict(self.objects, {"duplicate": ref.copy()}), self.assertRaisesRegex(ValueError, "SDK reference"):
                    self.check_project()
                if name != self.name:
                    self.reject(self.frameworks, "files", [bid], "framework links")
                    self.reject(self.frameworks, "files", self.frameworks["files"] + [bid], "framework links")

    def test_manifest_and_copy(self):
        self.assertEqual(PLAN[self.product], P.Entry("xcode", self.name, self.product))
        old = "var/root/VirtualMac/" + self.product
        self.assertIn(P.Entry("exclude-rebuild", old, "-"), ROWS)
        for wrong in (None, P.Entry("deb-file", old, self.product),
                      PLAN[self.product]._replace(app_path="Install/" + Path(self.product).name)):
            plan = PLAN.copy()
            del plan[self.product]
            if wrong:
                plan[wrong.app_path] = wrong
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "manifest entry"):
                self.check_project(plan)
        ref = self.target["productReference"]
        phase, build = next((p, b) for _, p, b in P.phase_inputs(self.pbx) if b["fileRef"] == ref)
        bid = next(b for b in phase["files"] if self.objects[b] == build)
        self.reject(phase, "dstSubfolderSpec", 10, "copy destination")
        self.reject(phase, "dstPath", "Install", "copy destination")
        self.reject(phase, "files", phase["files"] + [bid], "app copies")
        self.reject(phase, "files", [i for i in phase["files"] if i != bid], "app copies")
        self.reject(self.objects[ref], "sourceTree", "SOURCE_ROOT", "product reference")
        self.reject(build, "platformFilter", "macos", "filtered")

    def test_vmm_dependency(self):
        release, files = samples()
        row = release[PLAN[VMM_BINARY].source]
        # Leave the other valid VMM adapter in place. Update the synthetic
        # digest to force the dependency check to reject the incorrect edge.
        other = METAL_LOAD if self.product == HOOK else HOOK_LOAD
        load = self.load
        for deps in ((), (load, load), (self.install,), (load.replace("../../../", "../../"),), (load.replace("Frameworks/", "Frameworks/./"),),
                     (load.lower(),), (load.replace("@loader_path", "@rpath"),),
                     ("@loader_path/../../../CoreServicesCompat.dylib",), (load, load.lower())):
            data = image(VMM_BINARY, row["uuid"], 0x0E0500, vmm_libs=(other, *deps))
            row.update(bytes=str(len(data)), sha256=sha256(data).hexdigest())
            files[VMM_BINARY] = data
            with self.subTest(deps=deps), self.assertRaisesRegex(ValueError, "VMM " + self.name):
                P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)


class MetalTests(VMMFrameworkChecks, ProjectTests):
    product, load, install = METAL, METAL_LOAD, METAL_INSTALL
    framework = "Metal"
    flags = ["-Wl,-reexport_framework,Metal"]
    bad_flags = [["-Wl,-reexport_framework,CoreServices"], flags + ["-Wl,-undefined,dynamic_lookup"]]
    links = (("MetalCompat", "Foundation.framework"), ("VirtualMac", "Metal.framework"),
             ("install-macos", "Metal.framework"), ("LaunchServicesCompat", "Metal.framework"))

    def check_project(self, plan=PLAN):
        P.check_metal_project(self.pbx, plan)

    def reject_recipe(self, changes):
        names = ("build-ipad-vm.sh", "audit-ipad-package-stage.sh")
        scripts = [(SCRIPTS / name).read_text(encoding="utf-8") for name in names]
        P.check_metal_recipe(*scripts)
        for index, old, new in changes:
            with self.subTest(file=names[index], old=old, new=new):
                bad = scripts.copy()
                self.assertIn(old, bad[index])
                bad[index] = bad[index].replace(old, new, 1)
                with self.assertRaisesRegex(ValueError, "MetalCompat"):
                    P.check_metal_recipe(*bad)

    def test_shared_metal_output(self):
        self.reject_recipe((
            (0, 'VMM_FRAMEWORKS="$FRAMEWORKS"', 'VMM_FRAMEWORKS="$VMM/Contents/Frameworks"'),
            (0, 'VMM_BIN="$VMM/Contents/', 'VMM_BIN="$PAYLOAD/Contents/'),
            (0, '-o "$VMM_FRAMEWORKS/MetalCompat.dylib"', '-o "$VMM_FRAMEWORKS/LaunchServicesCompat.dylib"'),
            (0, "@rpath/MetalCompat.dylib", METAL_LOAD), (0, "metalshim.m", "lsshim.m"),
            (0, "-Wl,-reexport_framework,Metal", "-framework Metal"),
            (1, 'PAYLOAD="$RUNTIME/payload"', 'PAYLOAD="$STAGE/payload"'),
            (1, 'VMM="$PAYLOAD/VirtualMachine.xpc', 'VMM="$PAYLOAD/Installation.xpc'),
            (1, '"$FRAMEWORKS/MetalCompat.dylib"', '"$INSTALL_FRAMEWORKS/MetalCompat.dylib"'),
            (1, '"$VMM"; do', '"$VMM_IPADOS15"; do')))

    def test_vmm_metal_change_pair(self):
        old = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"
        pair = f"-change {old} {METAL_LOAD}"
        continued = " \\\n    ".join(pair.split()) + " \\\n    "
        end = 'DiskImages2.framework/DiskImages2 \\\n    "$VMM_BIN"'
        self.reject_recipe((
            (0, continued, ""), (0, continued, continued.replace("-change", "-id")),
            (0, old, METAL_INSTALL), (0, old, old.replace("Versions/A", "Versions/B")),
            (0, old, CORE_SERVICES), (0, METAL_LOAD, ""), (0, METAL_LOAD, HOOK_LOAD),
            (0, METAL_LOAD, "@rpath/MetalCompat.dylib"), (0, METAL_LOAD, METAL_LOAD.lower()),
            (0, METAL_LOAD, METAL_LOAD.replace("../../../", "../")),
            (0, METAL_LOAD, METAL_LOAD.replace("Frameworks/", "Frameworks/./")),
            (0, METAL_LOAD, f"{METAL_LOAD} {pair}"),
            (0, METAL_LOAD, f"{METAL_LOAD} -change {old} {HOOK_LOAD}"),
            (0, METAL_LOAD, f"{METAL_LOAD} -change {METAL_LOAD} {METAL_INSTALL}"),
            (0, METAL_LOAD, f"{HOOK_LOAD}\n# {pair}"), (0, end, end.replace("$VMM_BIN", "$VMM_IPADOS15"))))

    def test_vmm_preserved_before_legacy_changes(self):
        copy = 'cp "$VMM_BIN" "$VMM_IPADOS16"'
        legacy = 'cp "$VMM_BIN" "$VMM_IPADOS15"'
        compare = 'cmp -s "$VMM" "$VMM_IPADOS16" ||'
        self.reject_recipe((
            (0, 'VMM_IPADOS16="$VMM_BIN.ipados16"', 'VMM_IPADOS16="$VMM_BIN.ipados15"'),
            (0, copy, ""), (0, copy, copy + "\n" + copy), (0, copy, 'cp "$VMM_IPADOS15" "$VMM_IPADOS16"'),
            (0, copy, copy + '\ncp "$VMM_IPADOS15" "$VMM_IPADOS16"'),
            (0, copy + "\n" + legacy, legacy + "\n" + copy),
            (0, legacy, legacy + '\ncp "$VMM_IPADOS15" "$VMM_BIN.ipados16"'),
            (0, legacy, legacy + '\nmv "$VMM_IPADOS15" "$VMM_BIN"'),
            (0, 'mv -f "$VMM_BIN.ios" "$VMM_BIN"', 'mv -f "$VMM_BIN.ios" "$VMM_IPADOS15"'),
            (1, 'VMM_IPADOS16="$VMM.ipados16"', 'VMM_IPADOS16="$VMM"'),
            (1, '"$VMM_IPADOS16" \\', '"$VMM_IPADOS15" \\'),
            (1, '[[ ! -L "$variant" ]]', '[[ -L "$variant" ]]'),
            (1, compare, "# " + compare), (1, compare, compare.replace("16", "15")),
            (1, compare, compare.replace("||", "&&")), (1, 'die "normal VMM differs', 'echo "normal VMM differs')))
        vm, stage = ((SCRIPTS / name).read_text(encoding="utf-8")
                     for name in ("build-ipad-vm.sh", "audit-ipad-package-stage.sh"))
        early = vm.replace(copy, "").replace("install_name_tool ", copy + "\ninstall_name_tool ", 1)
        with self.assertRaisesRegex(ValueError, "MetalCompat"):
            P.check_metal_recipe(early, stage)

    def test_both_vmm_path_audits(self):
        for index, quote, binary in ((0, '"', "$VMM_BIN"), (1, "'", "$VMM")):
            path = quote + METAL_LOAD + quote
            pipeline = f'otool -L "{binary}" | grep -Fq "$dependency" ||'
            self.reject_recipe((
                (index, path, ""), (index, path, path + " " + path),
                (index, path, path.replace(METAL_LOAD, HOOK_LOAD)),
                (index, path, path.replace("../../../", "../../")),
                (index, path, path.replace("Frameworks/", "")),
                (index, pipeline, pipeline.replace(binary, "$VMM_IPADOS15")),
                (index, pipeline, pipeline.replace("-L", "-l")),
                (index, pipeline, pipeline.replace("$dependency", METAL_LOAD)),
                (index, pipeline, pipeline.replace("||", "&&")),
                (index, 'die "VMM is missing ', 'echo "VMM is missing ')))
        self.reject_recipe((
            (1, "if otool -L \"$VMM\" | grep -Fq '@loader_path/../Frameworks/'", "if false"),
            (1, 'die "VMM still references', 'echo "VMM still references')))

    def test_source_interfaces(self):
        P.check_metal_sources()
        read = Path.read_text
        header = "native_bc_texture_support.h"
        units = {"native_bc_texture_support.m": [f'"{header}"', "BOOL VZInstallNativeBCTextureSupport"],
                 header: ["<Metal/Metal.h>", "<Foundation/Foundation.h>", "MTLPixelFormat VZBCValidationSurrogate"],
                 "metalshim.m": [f'"{header}"', "<Metal/Metal.h>", "<Foundation/Foundation.h>",
                                 "NSArray *MTLCopyAllDevices(void) {", "void MTLSetShaderCachePath(const char *path) {",
                                 "MTLCreateSystemDefaultDevice()", "VZInstallNativeBCTextureSupport()",
                                 'getenv("VZ_METAL_BC_SUPPORT")']}
        for name, tokens in units.items():
            text = read(P.ROOT / "VirtualMac/vz/host" / name, encoding="utf-8")
            for token in tokens:
                self.assertIn(token, text)
                changed = text.replace(token, "/* " + token + " */", 1)
                with self.subTest(name=name, token=token), patch.object(
                        Path, "read_text", lambda path, **kw: changed if path.name == name else read(path, **kw)), \
                        self.assertRaisesRegex(ValueError, "MetalCompat"):
                    P.check_metal_sources()

    def test_product_and_reexport(self):
        self.check_reexport(METAL, METAL_INSTALL)
        good = image(METAL)
        mac_path = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"
        for data, reason in ((good[:8] + bytes(4) + good[12:], "architecture"),
                             (good.replace(b"@rpath/MetalCompat", b"@rpath/otherCompat"), "install name"),
                             (good.replace(b"VZ_METAL_BC_SUPPORT", b"OLD_METAL_SUPPORT"), "runtime marker"),
                             (image(METAL, reexports=(mac_path,)), "re-export list"),
                             (image(METAL, reexports=("@rpath/MetalCompat.dylib",)), "re-export list")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                P.check_product(METAL, data, RELEASE)
        release, files = samples()
        release["var/root/VirtualMac/" + METAL]["sha256"] = sha256(good).hexdigest()
        with self.assertRaisesRegex(ValueError, "old release product"):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

class LaunchServicesTests(VMMFrameworkChecks, ProjectTests):
    product, load, install = HOOK, HOOK_LOAD, CORE_SERVICES
    framework = "CoreServices"
    flags = ["-Wl,-undefined,dynamic_lookup", "-Wl,-reexport_framework,CoreServices"]
    bad_flags = [flags[:1], flags[1:], flags[::-1], flags + flags[1:], flags + ["-framework", "CoreServices"],
                 [flags[0], "-Wl,-reexport_framework,LaunchServices"], [flags[0], "-Wl,-reexport_framework,Metal"],
                 [flags[0], "-Wl,-reexport_library,CoreServices.tbd"]]
    links = [("LaunchServicesCompat", f + ".framework")
             for f in ("AVFAudio", "CoreFoundation", "Foundation", "IOKit", "Metal")]

    def check_project(self, plan=PLAN):
        P.check_launch_services_project(self.pbx, plan)

    def test_source_interfaces(self):
        P.check_launch_services_sources()
        read = Path.read_text
        tokens = {"lsshim.m": ["<CoreFoundation/CoreFoundation.h>", "int _LSApplicationCheckIn", "void *d", "return 0;"],
                  "vmmhook.m": ['"usb_restore_bridge.h"', "extern void VZNativeTouchBackendInstall",
                                "VZNativeTouchBackendInstall(true);"],
                  "VZNativeTouchBackend.m": ['"VZNativeTouchImages.h"', "void VZNativeTouchBackendInstall(bool required)"],
                  "pvg_trace.m": ['"VZRuntimeEnvironment.h"', "<Metal/Metal.h>", "static void InstallPVGTrace(void)"]}
        self.assertEqual({Path(self.objects[self.objects[b]["fileRef"]]["path"]).name for b in self.sources["files"]},
                         set(tokens))
        for name, fragments in tokens.items():
            source = read(P.ROOT / "VirtualMac/vz/host" / name, encoding="utf-8")
            for fragment in fragments:
                self.assertIn(fragment, source)
                bad = source.replace(fragment, "/* " + fragment + " */", 1)
                with self.subTest(name=name, fragment=fragment), patch.object(
                        Path, "read_text", lambda path, **kw: bad if path.name == name else read(path, **kw)), \
                        self.assertRaisesRegex(ValueError, "LaunchServicesCompat"):
                    P.check_launch_services_sources()
        shim = read(P.ROOT / "VirtualMac/vz/host/lsshim.m", encoding="utf-8")
        for bad in (shim * 2, "#if 0\n" + shim + "\n#endif", shim.replace("return 0;", "return 1;"),
                    shim.replace("int _LS", "static int _LS"), shim.replace("_LSApplicationCheckIn", "DebugAssert")):
            with patch.object(Path, "read_text", lambda path, **kw: bad if path.name == "lsshim.m" else read(path, **kw)), \
                    self.assertRaisesRegex(ValueError, "LaunchServicesCompat"):
                P.check_launch_services_sources()

    def test_core_services_is_flag_only(self):
        for cfg in P.settings(self.objects, self.project).values():
            self.reject(cfg, "OTHER_CFLAGS", [], "project SDK")
        for file in ("CoreServices.framework", "CoreServices.tbd", "CoreServices-iOS.tbd"):
            ref = dict(isa="PBXFileReference", path="System/Library/Frameworks/" + file, sourceTree="SDKROOT")
            with patch.dict(self.objects, {"extra": ref}), self.assertRaisesRegex(ValueError, "CoreServices reference"):
                self.check_project()
        other = self.objects[self.targets["CoreServicesCompat"]]
        self.reject(self.target, "productReference", other["productReference"], "dylib product")
        alternate = self.objects[other["buildPhases"][0]]["files"]
        self.reject(self.sources, "files", alternate + self.sources["files"][1:], "ownership")
        path = "payload/Frameworks/CoreServices.framework/CoreServices"
        with self.assertRaisesRegex(ValueError, "manifest entry"):
            self.check_project({**PLAN, path: P.Entry("xcode", "CoreServices", path)})

    def test_vm_script_comparison(self):
        script = (SCRIPTS / "build-ipad-vm.sh").read_text(encoding="utf-8")
        P.check_launch_services_recipe(script)
        for token in ("-framework CoreServices", self.flags[1], "@rpath/LaunchServicesCompat.dylib",
                      "lsshim.m", "CoreServices.framework/Versions/A/CoreServices", HOOK_LOAD):
            self.assertIn(token, script)
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "LaunchServicesCompat"):
                P.check_launch_services_recipe(script.replace(token, "wrong", 1))

    def test_product_and_reexport(self):
        self.check_reexport(HOOK, CORE_SERVICES)
        good = image(HOOK)
        for wrong in (CORE_SERVICES.replace(".framework/", ".framework/Versions/A/"),
                      CORE_SERVICES.replace("CoreServices", "LaunchServices"), METAL_INSTALL,
                      "@rpath/CoreServicesCompat.dylib", "@rpath/LaunchServicesCompat.dylib"):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "re-export list"):
                P.check_product(HOOK, image(HOOK, reexports=(wrong,)), RELEASE)
        for data, reason in ((good[:8] + bytes(4) + good[12:], "architecture"),
                             (good.replace(b"@rpath/LaunchServices", b"@rpath/CoreServicesXX"), "install name"),
                             (good.replace(b"usb.sock", b"mux.sock"), "runtime marker"),
                             (image(HOOK, RELEASE["var/root/VirtualMac/" + HOOK]["uuid"]), "old release UUID")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                P.check_product(HOOK, data, RELEASE)
        release, files = samples()
        release["var/root/VirtualMac/" + HOOK]["sha256"] = sha256(good).hexdigest()
        with self.assertRaisesRegex(ValueError, "old release product"):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)


class HostSourceTests(ProjectTests):
    def reject_text(self, filename, substitutions, check=None):
        read = Path.read_text
        folder = SCRIPTS if filename.endswith(".sh") else P.ROOT / "VirtualMac/vz" / (
            "install" if filename.startswith(("install_", "restore_")) else "host")
        file = folder / filename
        source = read(file, encoding="utf-8")
        for old, new in substitutions:
            self.assertTrue(old in source, f"{filename}: missing fixture {old[:80]}")
            bad = source.replace(old, new, 1)
            with self.subTest(file=filename, fragment=old[:80], replacement=new[:80]), patch.object(
                    Path, "read_text", lambda path, **kw: bad if path == file else read(path, **kw)), \
                    self.assertRaisesRegex(ValueError, self.label):
                (check or self.check_sources)()

    def check_project(self, plan=PLAN):
        P.check_host_project(self.pbx, plan)


class HypervisorTests(HostSourceTests):
    label = "VZHostCompat|Hypervisor"
    check_sources = staticmethod(P.check_host_sources)
    links = {p: link for p, link in LAYOUT.items() if link}

    def check_project(self, plan=PLAN, release=RELEASE, links=links):
        P.check_hypervisor_plan(self.pbx, plan, release, links)

    def test_release_selection(self):
        self.check_project()
        paths = [p for p in PLAN if p.startswith(HV_ROOT)]
        self.assertEqual(len(paths), 6)
        for path in paths + [VMM_BINARY, VZ_BINARY]:
            entry = PLAN[path]
            source = "var/root/VirtualMac/" + path + (".ipados16" if path == VMM_BINARY else "")
            self.assertEqual(entry.source, source)
            for field in RELEASE[source]:
                wrong = dict(RELEASE[source], **{field: "wrong"})
                with self.subTest(path=path, field=field), self.assertRaisesRegex(ValueError, "release evidence"):
                    self.check_project(release={**RELEASE, source: wrong})
            for bad in (entry._replace(source=source + ".ipados14"), entry._replace(rule="xcode"),
                        entry._replace(app_path=path.lower()), entry._replace(symlink="wrong")):
                with self.subTest(entry=bad), self.assertRaisesRegex(ValueError, "wrong input"):
                    self.check_project({**PLAN, path: bad})
            with self.assertRaisesRegex(ValueError, "Hypervisor:"):
                self.check_project({p: e for p, e in PLAN.items() if p != path})

    def test_shared_links_and_only_provider(self):
        for leaf, target in (("Hypervisor", "Versions/Current/Hypervisor"),
                             ("Resources", "Versions/Current/Resources"), ("Versions/Current", "A")):
            path = HV_ROOT + leaf
            self.assertEqual(self.links[path], target)
            for bad in (None, "B", "../Hypervisor", target.lower(), target.replace("Current", "A") + "/"):
                with self.subTest(path=path, target=bad), self.assertRaisesRegex(ValueError, "wrong link"):
                    self.check_project(links={**self.links, path: bad})
        with self.assertRaisesRegex(ValueError, "framework entry"):
            self.check_project(links={**self.links, "payload/Frameworks/Virtualization.framework/Virtualization": "X"})
        for extra in ("payload/Compatibility/iPadOS14/HypervisorBigSur",
                      "payload/VirtualMachine.xpc/Contents/Frameworks/Hypervisor.framework/Hypervisor"):
            with self.assertRaisesRegex(ValueError, "three files"):
                self.check_project({**PLAN, extra: P.Entry("xcode", "extra", extra)})
        _, _, build = next(P.phase_inputs(self.pbx))
        for name in ("Hypervisor.framework", HV_BINARY, "vz/host/hypervisor14_compat.c"):
            self.reject(self.objects[build["fileRef"]], "path", name, "Hypervisor: unexpected")
        phase = dict(isa="PBXShellScriptBuildPhase", shellScript="cp HypervisorBigSur Hypervisor")
        self.reject(self.objects, "extra", phase, "Hypervisor: unexpected")

    def test_host_paths_order_flags_and_failure(self):
        self.check_sources()
        for file, root in (("VirtualMacApp.m", "Frameworks/"), ("install_macos.m", "payload/Frameworks/")):
            path = root + "Hypervisor.framework/Hypervisor"
            self.reject_text(file, [(path, wrong) for wrong in (
                "", HV_INSTALL, HV_LOAD, path.lower(), path.replace(".framework/", ".framework/Versions/A/"),
                'wrong" /* @"' + path + '" */ @"', root + "Virtualization.framework/Virtualization")])
            # Keep all literals, swapping only the positions of Hypervisor and Virtualization.
            other = root + "Virtualization.framework/Virtualization"
            text = (P.ROOT / "VirtualMac/vz" / ("host" if file.startswith("Virtual") else "install")
                    / file).read_text(encoding="utf-8")
            block = text[text.index(path):text.index(other) + len(other)]
            self.reject_text(file, [(block, other + block[len(path):-len(other)] + path)])
        self.reject_text("VirtualMacApp.m", [
            ("Frameworks/vmnet.framework/vmnet", "Frameworks/Hypervisor.framework/Hypervisor"),
            ("dlopen(images[i], RTLD_NOW | RTLD_GLOBAL)", "dlopen(images[i], RTLD_LAZY | RTLD_LOCAL)"),
            ("if (!dlopen(images[i]", "if (dlopen(images[i]"), ("i < sizeof(images)", "i + 1 < sizeof(images)")])
        self.reject_text("install_macos.m", [
            ("RTLD_NOW | RTLD_GLOBAL", "RTLD_NOW | RTLD_LOCAL"),
            ("if (!LoadImage(image))", "if (LoadImage(image))"),
            ("NSArray<NSString *> *images =", "LoadImage(root); NSArray<NSString *> *images =")])

    def test_framework_and_vm_recipes(self):
        scripts = [(SCRIPTS / name).read_text(encoding="utf-8") for name in
                   ("build-ipad-vm.sh", "build-frameworks.sh", "audit-ipad-package-stage.sh")]
        P.check_hypervisor_recipe(*scripts)
        original = HV_INSTALL.replace("/Hypervisor.framework/", "/Hypervisor.framework/Versions/A/")
        for i, old, new in (
            (0, original, HV_INSTALL), (0, HV_LOAD, HV_LOAD.replace("../../../", "../")),
            (0, HV_LOAD, HV_INSTALL), (0, 'VMM_BIN="$VMM/Contents/', 'VMM_BIN="$VMM/'),
            (0, 'cp "$VMM_BIN" "$VMM_IPADOS16"', 'cp "$VMM_IPADOS15" "$VMM_IPADOS16"'),
            (0, 'ditto "$IOS_FRAMEWORKS/$name.framework"', 'ditto "$IPADOS14_COMPAT/$name.framework"'),
            (0, '"$MACHO_CSTRING_PATCH" "$OUT/Virtualization.ipados14.input"', '"$MACHO_CSTRING_PATCH" "$HOST_VZ_BINARY"'),
            (0, '"' + HV_LOAD + '"', '"/wrong"'), (1, "22D68__MacOS", "20D67__MacOS"),
            (0, 'IOS_FRAMEWORKS="$VZ_BUILD_ROOT/frameworks/bundles/ios"', 'IOS_FRAMEWORKS="$IPADOS15_COMPAT"'),
            (1, 'version="$bundle/Versions/A"', 'version="$bundle/Versions/B"'),
            (1, "1B1E116F", "1B1E1160"), (1, "MetalSerializer,vmnet", "MetalSerializer,vmnet,Hypervisor"),
            (1, "ln -sfn A ", "ln -sfn B "), (1, "Versions/Current/$name", "Versions/A/$name"),
            (1, "ln -sfn Versions/Current/Resources", "ln -sfn Resources"), (2, HV_LOAD, HV_INSTALL)):
            wrong = scripts.copy()
            self.assertIn(old, scripts[i])
            wrong[i] = scripts[i].replace(old, new, 1)
            reason = "vmnet: .*preserving Hypervisor" if old == "MetalSerializer,vmnet" else "Hypervisor:"
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, reason):
                P.check_hypervisor_recipe(*wrong)

    def test_dsc_requires_file_and_both_scoped_skips(self):
        text = (SCRIPTS / "audit-ipados-dsc.py").read_text(encoding="utf-8")
        P.check_hypervisor_dsc(text)
        guard = "if dependency == hypervisor_name and bundled_hypervisor is not None:"
        self.assertEqual(text.count(guard), 2)
        relative = "Frameworks/Hypervisor.framework/Versions/A/Hypervisor"
        for old, new in ((HV_INSTALL, HV_LOAD), (relative, "payload/" + relative),
                         (relative + '").is_file()', relative + '").exists()'),
                         ("for root in args.roots", "for root in args.roots[:1]"),
                         ("dependency, weak_dependency = system_candidates[0]", "dependency = hypervisor_name"),
                         ("cache.actual_install_name(dependency)", "None"),
                         ("cache.exports_symbol(dependency, symbol)", "True")):
            self.assertIn(old, text)
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "DSC"):
                P.check_hypervisor_dsc(text.replace(old, new, 1))
        for index in (text.index(guard), text.rindex(guard)):
            for new in ("if True:", "if dependency == hypervisor_name:", guard.replace(" and ", " or "),
                        guard.replace("is not None", "is None"), "if False:  # " + guard):
                with self.subTest(index=index, guard=new), self.assertRaisesRegex(ValueError, "DSC"):
                    P.check_hypervisor_dsc(text[:index] + text[index:].replace(guard, new, 1))

    def reject_image(self, path, commands, reason="Hypervisor", transform=None):
        release, files = samples()
        row = release[PLAN[path].source]
        data = image(path, row["uuid"], 0x0E0500, hv_commands=commands)
        if transform:
            data = transform(data)
        # Keep the synthetic release digest consistent so only the typed checks can reject it.
        files[path] = data
        row.update(bytes=str(len(data)), sha256=sha256(data).hexdigest())
        with self.assertRaisesRegex(ValueError, reason):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

    def test_install_name_and_strong_loads(self):
        for path, (cmd, name) in HV_COMMANDS.items():
            valid = dylib_command(cmd, name)
            reason = "Hypervisor LC_ID_DYLIB" if path == HV_BINARY else "Hypervisor LC_LOAD_DYLIB"
            with self.subTest(path=path):
                self.reject_image(path, [], reason, lambda data: data + valid)
                self.reject_image(path, [valid, valid], reason)
            for other in {0xD, 0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023} - {cmd}:
                wrong = dylib_command(other, name)
                with self.subTest(path=path, kind=other):
                    self.reject_image(path, [wrong], reason)
                    self.reject_image(path, [valid, wrong], reason)

    def test_distinct_paths_and_aliases(self):
        for path, (cmd, name) in HV_COMMANDS.items():
            valid = dylib_command(cmd, name)
            for other in (HV_INSTALL if name == HV_LOAD else HV_LOAD, name.lower(),
                          name.replace(".framework/", ".framework/Versions/A/"),
                          name.replace(".framework/", ".framework/./"), "@loader_path/../../../Hypervisor.framework/Hypervisor",
                          "@loader_path/../Frameworks/Hypervisor.framework/Hypervisor",
                          "@rpath/Hypervisor.framework/Hypervisor", name + "BigSur"):
                with self.subTest(path=path, other=other):
                    wrong = dylib_command(cmd, other)
                    self.reject_image(path, [wrong])
                    self.reject_image(path, [valid, wrong])
        with self.assertRaisesRegex(ValueError, "does not reach"):
            P.check_framework_image(VMM_BINARY, samples()[1][VMM_BINARY], {**self.links, HV_ROOT + "Versions/Current": "B"})

    def test_malformed_commands_and_image_type(self):
        for path, (cmd, name) in HV_COMMANDS.items():
            valid = dylib_command(cmd, name)
            for wrong in (valid[:8] + struct.pack("<I", 8) + valid[12:],
                          valid[:24] + valid[24:].replace(b"\0", b"x"),
                          struct.pack("<II", cmd, 8), valid[:4] + bytes(4) + valid[8:]):
                with self.subTest(path=path, size=len(wrong)):
                    self.reject_image(path, [wrong], "bad .*Hypervisor")
            self.reject_image(path, [valid], "Mach-O type", lambda data: data[:12] + bytes(4) + data[16:])
            self.reject_image(path, [valid], "load command", lambda data: data[:20] + bytes(4) + data[24:])

    def test_no_early_dependency(self):
        for path in ("VirtualMac", "Install/install-macos", "VZHostCompat.dylib", "Install/VZHostCompat.dylib"):
            for name in (HV_INSTALL, HV_LOAD, "/System/Library/Frameworks/Virtualization.framework/Virtualization"):
                for cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
                    data = image(path, hv_commands=[dylib_command(cmd, name)])
                    with self.subTest(path=path, name=name, cmd=cmd), self.assertRaisesRegex(ValueError, "preload"):
                        P.check_product(path, data, RELEASE)
            if not path.endswith(".dylib"):
                data = image(path).replace(b"Hypervisor.framework", b"wrong.framework")
                with self.assertRaisesRegex(ValueError, "runtime marker"):
                    P.check_product(path, data, RELEASE)


class VmnetTests(HostSourceTests):
    label = "VZHostCompat|vmnet|Hypervisor"
    check_sources = staticmethod(P.check_host_sources)
    links = {p: link for p, link in LAYOUT.items() if link}

    def check_project(self, plan=PLAN, release=RELEASE, links=links):
        P.check_vmnet_plan(self.pbx, plan, release, links)

    def test_release_and_flat_selection(self):
        self.check_project()
        for path in VMNET_COMMANDS:
            source = "var/root/VirtualMac/" + path + (".ipados16" if path == VMM_BINARY else "")
            for field in RELEASE[source]:
                wrong = {**RELEASE[source], field: "wrong"}
                with self.subTest(path=path, field=field), self.assertRaisesRegex(ValueError, "release evidence"):
                    self.check_project(release={**RELEASE, source: wrong})
            entry = PLAN[path]
            for wrong in (entry._replace(rule="xcode"), entry._replace(source=source + ".ipados14"),
                          entry._replace(source=source.removesuffix(".ipados16") if path == VMM_BINARY else source.upper()),
                          entry._replace(symlink="Versions/Current/" + Path(path).name)):
                with self.subTest(path=path, wrong=wrong), self.assertRaisesRegex(ValueError, "wrong input"):
                    self.check_project(plan={**PLAN, path: wrong})
            with self.assertRaisesRegex(ValueError, "vmnet:"):
                self.check_project(plan={p: e for p, e in PLAN.items() if p != path})
        for path in (VMNET, NETRB):
            with self.assertRaisesRegex(ValueError, "wrong link"):
                self.check_project(links={**self.links, path: "other"})
            for extra in ("payload/Compatibility/iPadOS14/" + Path(path).name,
                          path.replace("Frameworks/", "VirtualMachine.xpc/Contents/Frameworks/"),
                          path.replace(".framework/", ".framework/Versions/A/")):
                with self.assertRaisesRegex(ValueError, "flat shared"):
                    self.check_project(plan={**PLAN, extra: PLAN[path]})

    def test_no_second_project_provider(self):
        for name in ("vmnet", "Netrb"):
            for obj in (dict(isa="PBXFileReference", path=name + ".framework"),
                        dict(isa="PBXCopyFilesBuildPhase", dstPath="Frameworks/" + name + ".framework"),
                        dict(isa="PBXShellScriptBuildPhase", shellScript="cp " + name + " ."),
                        dict(isa="XCBuildConfiguration", buildSettings={"OTHER_LDFLAGS": ["-weak_framework", name]})):
                self.reject(self.objects, "extra", obj, "vmnet: unexpected")

    def test_only_app_preloads_vmnet(self):
        self.check_sources()
        marker = VMNET.removeprefix("payload/")
        self.reject_text("VirtualMacApp.m", [
            (marker, VMNET), (marker, NETRB), (marker, marker.upper()),
            ("NSUInteger i = 0; i < sizeof(images)", "NSUInteger i = 1; i < sizeof(images)"),
            ("const char *images[] = {", "if (!network) return YES; const char *images[] = {"),
            ("if (!dlopen(images[i]", "if (i && !dlopen(images[i]"),
            ("dlopen(images[i], RTLD_NOW | RTLD_GLOBAL)", "dlopen(images[i], RTLD_LAZY | RTLD_GLOBAL)"),
            ("const char *images[] = {", f'dlopen("{NETRB}", RTLD_NOW); const char *images[] = {{')])
        for name in (VMNET, NETRB):
            start = "NSArray<NSString *> *images = @["
            self.reject_text("install_macos.m", [(start, start + f'[root stringByAppendingPathComponent:@"{name}"],')])
            self.reject_text("vzxpchook.m", [("void *image = dlopen(", f'dlopen("{name}", 2); void *image = dlopen(')])

    def test_separate_extraction(self):
        for name in ("vmnet", "Netrb"):
            script = (SCRIPTS / f"build-ipad-{name.lower()}.sh").read_text(encoding="utf-8")
            P.check_vmnet_extraction(name, script)
            for old, new in (("22D68__MacOS", "20D67__MacOS"), ("/Versions/A/", "/Versions/B/"),
                             ('RAW="$WORK/', 'RAW="$WORK/ipados14/'), ('.proto"', '.raw"'),
                             (f'BIN="$OUT/{name}"', f'BIN="$OUT/Versions/A/{name}"'),
                             ("VZ_IPSW=", "VZ_WEAKEN=Netrb VZ_IPSW="), ("compact", "host"),
                             ('-e "$IMAGE"', '-e "$BIN"'), ('"$PROTO" "$BIN"', '"$RAW" "$BIN"')):
                self.assertIn(old, script)
                with self.subTest(name=name, old=old), self.assertRaisesRegex(ValueError, "vmnet:"):
                    P.check_vmnet_extraction(name, script.replace(old, new, 1))

    def test_shared_frameworks_and_rewrites(self):
        scripts = [(SCRIPTS / name).read_text(encoding="utf-8") for name in
                   ("build-ipad-vm.sh", "build-frameworks.sh", "audit-ipad-package-stage.sh", "../vz/uncache.py")]
        P.check_vmnet_recipe(*scripts)
        for index, old, new in (
            (0, 'VMM_FRAMEWORKS="$FRAMEWORKS"', 'VMM_FRAMEWORKS="$VMM/Contents/Frameworks"'),
            (0, 'HOST_VZ_BINARY="$FRAMEWORKS/', 'HOST_VZ_BINARY="$VMM/'),
            (0, 'VMM_IPADOS14="$VMM_BIN.ipados14"', 'VMM_IPADOS14="$VMM_BIN.ipados16"'),
            (0, 'ditto "$VMNET_FRAMEWORK"', 'ditto "$IPADOS14_VMNET_FRAMEWORK"'),
            (0, 'ditto "$NETRB_FRAMEWORK"', 'ditto "$IPADOS14_NETRB_FRAMEWORK"'),
            (0, VMNET_ID, VMNET_ID.lower()), (0, NETRB_ID, NETRB_ID.replace("Private", "")),
            (0, VZ_VMNET, VMM_VMNET), (0, VMM_VMNET, VZ_VMNET), (0, VMNET_NETRB, NETRB_ID),
            (0, 'cp "$VMM_BIN" "$VMM_IPADOS16"', 'cp "$VMM_IPADOS15" "$VMM_IPADOS16"'),
            (0, '"$IPADOS14_VMM_VMNET_PATCH" "$VMM_IPADOS14"', '"$IPADOS14_VMM_VMNET_PATCH" "$VMM_IPADOS16"'),
            (0, f'"{VMM_VMNET}"', '"wrong"'), (0, f'"{VMNET_NETRB}"', '"wrong"'),
            (1, "MetalSerializer,vmnet", "MetalSerializer,Netrb"), (1, "DCFC0A79", "DCFC0A78"),
            (1, '"$proto" "$ios"', '"$mac" "$ios"'),
            (2, VMM_VMNET, VZ_VMNET), (2, "Netrb.framework/Netrb", "vmnet.framework/vmnet"),
            (2, 'FRAMEWORKS="$PAYLOAD/Frameworks"', 'FRAMEWORKS="$PAYLOAD/Other"'),
            (2, '[[ -f "$binary" ]]', '[[ -d "$binary" ]]'),
            (3, "0xC, 0x80000018", "0xC, 0x8000001F"), (3, "rewrite_dylib_paths(buf)", "wrong(buf)")):
            bad = scripts.copy()
            self.assertIn(old, bad[index])
            bad[index] = bad[index].replace(old, new, 1)
            with self.subTest(index=index, old=old), self.assertRaisesRegex(ValueError, "vmnet:"):
                P.check_vmnet_recipe(*bad)

    def reject_image(self, path, commands, reason="vmnet:", transform=None):
        release, files = samples()
        row = release[PLAN[path].source]
        data = image(path, row["uuid"], 0x0E0500, vmnet_commands=commands)
        if transform:
            data = transform(data)
        files[path] = data
        # Refresh only the synthetic digest and length. Preserve unrelated load commands.
        row.update(bytes=str(len(data)), sha256=sha256(data).hexdigest())
        with self.assertRaisesRegex(ValueError, reason):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

    def test_exact_ids_and_load_kinds(self):
        for path, pairs in VMNET_COMMANDS.items():
            P.check_framework_image(path, samples()[1][path], self.links)
            for cmd, name in pairs:
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                good = dylib_command(cmd, name)
                with self.subTest(path=path, name=name):
                    self.reject_image(path, keep, transform=lambda data: data + good)
                    self.reject_image(path, keep + [good, good])
                for other in {0xD, 0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023} - {cmd}:
                    wrong = dylib_command(other, name)
                    with self.subTest(path=path, name=name, kind=other):
                        self.reject_image(path, keep + [wrong])
                        self.reject_image(path, keep + [good, wrong])

    def test_wrong_paths_and_reverse_loads(self):
        for path, pairs in VMNET_COMMANDS.items():
            for cmd, name in pairs:
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                for other in {VMNET_ID, NETRB_ID, VMM_VMNET, VZ_VMNET, VMNET_NETRB, name.swapcase(),
                              name.replace(".framework/", ".framework/Versions/A/"),
                              name.replace(".framework/", ".framework/./"), name.replace("@loader_path", "@rpath"),
                              "@loader_path/../Frameworks/vmnet.framework/vmnet", name + ".ipados14"} - {name}:
                    wrong = dylib_command(cmd, other)
                    with self.subTest(path=path, name=name, other=other):
                        self.reject_image(path, keep + [wrong])
                        self.reject_image(path, keep + [dylib_command(cmd, name), wrong])
        for path in (VMNET, NETRB):
            commands = [dylib_command(*pair) for pair in VMNET_COMMANDS[path]]
            for name in (NETRB_ID, VMNET_ID):
                self.reject_image(path, commands + [dylib_command(0xC, name)])
        for path in (VZ_BINARY, VMM_BINARY, VMNET):
            links = {**self.links, VMNET if path != VMNET else NETRB: "other"}
            with self.assertRaisesRegex(ValueError, "does not reach"):
                P.check_framework_image(path, samples()[1][path], links)

    def test_bad_command_bounds_and_file_type(self):
        for path, pairs in VMNET_COMMANDS.items():
            for cmd, name in pairs:
                good = dylib_command(cmd, name)
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                for bad in (good[:8] + struct.pack("<I", len(good)) + good[12:],
                            good[:24] + good[24:].replace(b"\0", b"x"), struct.pack("<II", cmd, 8),
                            good[:4] + bytes(4) + good[8:]):
                    with self.subTest(path=path, name=name, size=len(bad)):
                        self.reject_image(path, keep + [bad], "bad (dependency|install|load command)")
            commands = [dylib_command(*pair) for pair in pairs]
            self.reject_image(path, commands, "Mach-O type", lambda data: data[:12] + bytes(4) + data[16:])

    def test_host_markers_and_direct_links(self):
        marker = b"Frameworks/vmnet.framework/vmnet"
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            P.check_product("VirtualMac", image("VirtualMac").replace(marker, marker.lower()), RELEASE)
        app = image("VirtualMac")
        for wrong in (VMNET, VMNET_ID, VMM_VMNET, "../" + marker.decode(), "other" + marker.decode()):
            for bad in (app.replace(marker, wrong.encode()), app + wrong.encode() + b"\0"):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, "unexpected vmnet"):
                    P.check_product("VirtualMac", bad, RELEASE)
        # An LC_RPATH string cannot stand in for the app's preload literal.
        rpath = dylib_command(0x8000001C, marker.decode())
        bad = image("VirtualMac", vmnet_commands=[rpath]).removesuffix(marker + b"\0")
        with self.assertRaisesRegex(ValueError, "unexpected vmnet"):
            P.check_product("VirtualMac", bad, RELEASE)
        for path in ("VirtualMac", "Install/install-macos", "VZHostCompat.dylib", "Install/VZHostCompat.dylib"):
            for name in (VMNET_ID, NETRB_ID, VMM_VMNET, VZ_VMNET, VMNET_NETRB):
                for cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
                    data = image(path, vmnet_commands=[dylib_command(cmd, name)])
                    with self.subTest(path=path, name=name, cmd=cmd), self.assertRaisesRegex(ValueError, "direct vmnet"):
                        P.check_product(path, data, RELEASE)
            for extra in ([NETRB] if path == "VirtualMac" else [NETRB, VMNET]):
                with self.assertRaisesRegex(ValueError, "unexpected vmnet"):
                    P.check_product(path, image(path) + extra.encode() + b"\0", RELEASE)


class MetalSerializerTests(HostSourceTests):
    links = {p: link for p, link in LAYOUT.items() if link}
    label = "MetalSerializer|Hypervisor|VZHostCompat"
    check_sources = staticmethod(P.check_host_sources)

    def check_project(self, plan=PLAN, release=RELEASE, links=links):
        P.check_serializer_plan(self.pbx, plan, release, links)

    def test_pinned_members_and_rules(self):
        self.check_project()
        for root, count in ((SERIALIZER, 6), (PVG, 8)):
            members = [p for p in PLAN if p.startswith(root)]
            self.assertEqual(len(members), count)
            for path in members:
                source, entry = "var/root/VirtualMac/" + path, PLAN[path]
                with self.subTest(path=path):
                    with self.assertRaisesRegex(ValueError, "MetalSerializer"):
                        self.check_project(plan={p: e for p, e in PLAN.items() if p != path})
                    with self.assertRaisesRegex(ValueError, "release evidence"):
                        self.check_project(release={s: r for s, r in RELEASE.items() if s != source})
                    for field in RELEASE[source]:
                        bad = {**RELEASE[source], field: "wrong"}
                        with self.subTest(field=field), self.assertRaisesRegex(ValueError, "release evidence"):
                            self.check_project(release={**RELEASE, source: bad})
                    for wrong in (entry._replace(rule="xcode"), entry._replace(source=source + ".ipados15"),
                                  entry._replace(app_path=path.lower()), entry._replace(symlink="Versions/A")):
                        with self.assertRaisesRegex(ValueError, "wrong input"):
                            self.check_project(plan={**PLAN, path: wrong})

    def test_links_resolve_from_versioned_pvg(self):
        for root, name in ((SERIALIZER, "MetalSerializer"), (PVG, "ParavirtualizedGraphics")):
            for leaf in (name, "Resources", "Versions/Current"):
                path = root + leaf
                for target in (None, "B", "Versions/A/" + leaf, "../other", "/System/" + name, leaf):
                    with self.subTest(path=path, target=target), self.assertRaises(ValueError):
                        P.check_layout(PLAN, {**LAYOUT, path: target})
                with self.assertRaises(ValueError):
                    self.check_project(links={**self.links, path: "other"})
        data = samples()[1][PVG_BINARY]
        for path in (SERIALIZER + "MetalSerializer", SERIALIZER + "Versions/Current"):
            with self.assertRaisesRegex(ValueError, "does not reach"):
                P.check_framework_image(PVG_BINARY, data, {**self.links, path: "other"})
        with self.assertRaisesRegex(ValueError, "does not reach"):
            P.check_framework_destination("MetalSerializer", PVG + "ParavirtualizedGraphics",
                                          SERIALIZER_LOAD, SERIALIZER_BINARY, self.links)

    def test_single_external_provider(self):
        for name in ("ParavirtualizedGraphics", "MetalSerializer"):
            for extra in (f"payload/Compatibility/iPadOS15/{name}", f"payload/Frameworks/{name}.dylib",
                          f"payload/VirtualMachine.xpc/Contents/Frameworks/{name}.framework/{name}"):
                with self.assertRaisesRegex(ValueError, "unexpected framework copy"):
                    self.check_project(plan={**PLAN, extra: P.Entry("xcode", name, extra)})
            for obj in (dict(isa="PBXFileReference", path=name + ".framework"),
                        dict(isa="PBXCopyFilesBuildPhase", dstPath="Frameworks/" + name + ".framework"),
                        dict(isa="PBXShellScriptBuildPhase", shellScript="cp " + name + " ."),
                        dict(isa="XCBuildConfiguration", buildSettings={"OTHER_LDFLAGS": ["-weak_framework", name]})):
                self.reject(self.objects, "extra", obj, "MetalSerializer: unexpected")

    def reject_recipe_changes(self, check, filenames, cases):
        texts = [(SCRIPTS / name).read_text(encoding="utf-8") for name in filenames]
        check(*texts)
        for i, old, new in cases:
            bad = texts.copy()
            self.assertIn(old, bad[i])
            bad[i] = bad[i].replace(old, new, 1)
            with self.subTest(file=filenames[i], old=old, new=new), self.assertRaisesRegex(
                    ValueError, "MetalSerializer|ParavirtualizedGraphics|vmnet"):
                check(*bad)

    def test_extraction_and_weakening(self):
        self.reject_recipe_changes(P.check_serializer_extraction, (
            "prepare-inputs.sh", "build-frameworks.sh", "../vz/uncache.py", "../vz/stamp_ios.py"), (
            (0, "PrivateFrameworks/MetalSerializer", "Frameworks/MetalSerializer"), (0, "a0fdc113", "a0fdc114"),
            (0, "(MetalSerializer|DiskImages2)", "(DiskImages2)"),
            (1, "22D68__MacOS", "20D67__MacOS"), (1, "732073AB", "732073AC"), (1, "9C249FB4", "9C249FB5"),
            (1, 'for spec in "${images[@]}"', 'for spec in "Virtualization"'),
            (1, "read -r image name expected_uuid", "read -r name image expected_uuid"),
            (1, "MetalSerializer,vmnet", "vmnet"), (1, "MetalSerializer,vmnet", "Metal,vmnet"),
            (1, "VZ_WEAKEN=", "VZ_MAC=1 VZ_WEAKEN="), (1, '"$proto" "$ios"', '"$mac" "$ios"'),
            (1, 'metal_serializer_image="MetalSerializer.framework/Versions/A/', 'metal_serializer_image="'),
            (1, '"$metal_serializer_raw" "$DSC"', '"$metal_serializer_raw" "$MAC"'),
            (1, '"$metal_serializer_proto" compact', '"$metal_serializer_proto" wrong'),
            (1, "$PRIVATE_FRAMEWORK_ROOT/MetalSerializer", "$FRAMEWORK_ROOT/MetalSerializer"),
            (1, "$BUNDLE_DIR/ios/MetalSerializer", "$BUNDLE_DIR/macos/MetalSerializer"),
            (1, 'ditto "$metal_serializer_resources"', 'echo "$metal_serializer_resources"'),
            (1, 'cp "$metal_serializer_ios"', 'cp "$metal_serializer_raw"'),
            (1, 'A "$metal_serializer_bundle/Versions/Current"', 'B "$metal_serializer_bundle/Versions/Current"'),
            (1, "Versions/Current/MetalSerializer", "Versions/A/MetalSerializer"),
            (1, 'Versions/Current/Resources "$metal_serializer_bundle', 'Versions/A/Resources "$metal_serializer_bundle'),
            (2, 'if not os.environ.get("VZ_MAC")', 'if os.environ.get("VZ_MAC")'),
            (2, "0xC, 0x80000018", "0xC, 0x8000001F"), (2, "if cmd == LC_LOAD_DYLIB:", "if False:"),
            (2, "    rewrite_dylib_paths(buf)", "    pass"), (2, "if any(m in path", "if all(m in path"),
            (3, "def stamp(", "def wrong(")))

    def test_copy_and_relative_rewrite(self):
        self.reject_recipe_changes(P.check_serializer_recipe, (
            "build-ipad-vm.sh", "audit-ipad-package-stage.sh", "../vz/patches/patch_macho_cstring.py"), (
            (0, 'VMM_FRAMEWORKS="$FRAMEWORKS"', 'VMM_FRAMEWORKS="$VMM/Contents/Frameworks"'),
            (0, 'ditto "$METAL_SERIALIZER_FRAMEWORK"', 'ditto "$IPADOS15_COMPAT"'),
            (0, 'PVG_BINARY="$VMM_FRAMEWORKS/', 'PVG_BINARY="$VMM/'),
            (0, '"$MACHO_CSTRING_PATCH" "$PVG_BINARY"', '"$MACHO_CSTRING_PATCH" "$METAL_SERIALIZER_BINARY"'),
            (0, SERIALIZER_ID, SERIALIZER_ID.replace("Private", "")), (0, SERIALIZER_LOAD, METAL_LOAD),
            (0, SERIALIZER_LOAD, SERIALIZER_LOAD.replace("../../../", "../../../Frameworks/")),
            (0, 'cp "$binary" "$authenticated"', 'cp "$authenticated" "$binary"'),
            (0, 'legacy="$IPADOS15_COMPAT/$name"', 'legacy="$METAL_SERIALIZER_BINARY"'),
            (0, "Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics", "wrong"),
            (1, "MetalSerializer.framework/MetalSerializer", "MetalCompat.dylib"),
            (1, "ParavirtualizedGraphics.framework/ParavirtualizedGraphics", "other"),
            (2, "expected_count: int = 1", "expected_count: int = 2"), (2, "data.replace(old, padded)", "data")))

    def reject_image(self, path, commands, reason="MetalSerializer", transform=None):
        release, files = samples()
        row = release[PLAN[path].source]
        data = image(path, row["uuid"], 0x0E0500, graphics_commands=commands)
        files[path] = transform(data) if transform else data
        # Exercise the command parser even when length and digest match this synthetic sample.
        row.update(bytes=str(len(files[path])), sha256=sha256(files[path]).hexdigest())
        with self.assertRaisesRegex(ValueError, reason):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

    def test_exact_ids_and_one_weak_load(self):
        for path, pairs in GRAPHICS_COMMANDS.items():
            P.check_framework_image(path, samples()[1][path], self.links)
            for cmd, name in pairs:
                good = dylib_command(cmd, name)
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                with self.subTest(path=path, name=name):
                    self.reject_image(path, keep)
                    self.reject_image(path, keep, transform=lambda data: data + good)
                    self.reject_image(path, keep + [good, good])
                for other in {0xD, 0xC, 0x18, 0x1F, 0x23, 0x80000018, 0x8000001F, 0x20, 0x80000023} - {cmd}:
                    wrong = dylib_command(other, name)
                    with self.subTest(path=path, cmd=other, name=name):
                        self.reject_image(path, keep + [wrong])
                        self.reject_image(path, keep + [good, wrong])

    def test_wrong_paths_and_reverse_dependencies(self):
        for path, pairs in GRAPHICS_COMMANDS.items():
            for cmd, name in pairs:
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                for other in {SERIALIZER_ID, PVG_ID, SERIALIZER_LOAD, METAL_LOAD, METAL_INSTALL, name.swapcase(),
                              name.replace(".framework/", ".framework/Versions/A/"),
                              name.replace("../../../", "../../../Frameworks/"), name.replace("../../../", "../../"),
                              name.replace("@loader_path", "@rpath"), name.replace(".framework/", ".framework/./"),
                              name + ".ipados15", "@loader_path/../../../../Compatibility/iPadOS15/MetalSerializer"} - {name}:
                    with self.subTest(path=path, other=other):
                        self.reject_image(path, keep + [dylib_command(cmd, other)])
            commands = [dylib_command(*pair) for pair in pairs]
            for other in (SERIALIZER_ID, PVG_ID, SERIALIZER_LOAD.upper(), SERIALIZER_LOAD + ".ipados14"):
                self.reject_image(path, commands + [dylib_command(0xC, other)])
        # An unrelated system Metal dependency may coexist with the exact weak load.
        loads = [dylib_command(*pair) for pair in GRAPHICS_COMMANDS[PVG_BINARY]]
        data = image(PVG_BINARY, RELEASE[PLAN[PVG_BINARY].source]["uuid"], 0x0E0500,
                     graphics_commands=loads + [dylib_command(0xC, METAL_INSTALL)])
        P.check_framework_image(PVG_BINARY, data, self.links)

    def test_command_bounds_and_file_type(self):
        for path, pairs in GRAPHICS_COMMANDS.items():
            commands = [dylib_command(*pair) for pair in pairs]
            self.reject_image(path, commands, "Mach-O type", lambda data: data[:12] + bytes(4) + data[16:])
            for i, good in enumerate(commands):
                for bad in (good[:8] + struct.pack("<I", len(good)) + good[12:],
                            good[:24] + good[24:].replace(b"\0", b"x"),
                            good[:4] + struct.pack("<I", 8), good[:4] + bytes(4) + good[8:]):
                    with self.subTest(path=path, index=i):
                        self.reject_image(path, commands[:i] + [bad] + commands[i + 1:], "bad (dependency|install|load)")

    def test_no_direct_host_load(self):
        for filename, start in (("VirtualMacApp.m", "const char *images[] = {"),
                                ("install_macos.m", "NSArray<NSString *> *images = @["),
                                ("vzxpchook.m", "void *image = dlopen(")):
            self.reject_text(filename, [(start, f'dlopen("{SERIALIZER_ID}", 2); ' + start)])
        for path in ("VirtualMac", "Install/install-macos", "VZHostCompat.dylib", "Install/VZHostCompat.dylib"):
            with self.assertRaisesRegex(ValueError, "direct preload"):
                P.check_product(path, image(path) + SERIALIZER_ID.encode() + b"\0", RELEASE)
            for cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
                data = image(path, graphics_commands=[dylib_command(cmd, SERIALIZER_LOAD)])
                with self.subTest(path=path, cmd=cmd), self.assertRaisesRegex(ValueError, "direct dependency"):
                    P.check_product(path, data, RELEASE)


class VideoToolboxTests(HostSourceTests):
    links = {p: link for p, link in LAYOUT.items() if link}
    label = "VideoToolbox|Hypervisor|VZHostCompat"
    check_sources = staticmethod(P.check_host_sources)

    def check_project(self, plan=PLAN, release=RELEASE, links=links):
        P.check_videotoolbox_plan(self.pbx, plan, release, links)

    def test_release_selection_and_exclusions(self):
        self.check_project()
        for path, suffix, rule in ((VT_BINARY, "", "deb-file"), ("payload/Frameworks/" + VT_SUPPORT_FILE, "", "exclude-legacy"),
                                   (VMM_BINARY, "", "exclude-alias"), (VMM_BINARY, ".ipados16", "deb-xpc16")):
            source = "var/root/VirtualMac/" + path + suffix
            entry = P.Entry(rule, source, "-" if rule.startswith("exclude-") else path)
            with self.subTest(rule=rule):
                self.assertEqual(ROWS.count(entry), 1)
                others = [e for e in ROWS if e != entry]
                for replacement in ([], [entry, entry], [entry._replace(rule="deb-file", app_path=path, symlink="A")],
                                    [entry._replace(app_path=path if entry.app_path == "-" else "-")]):
                    with self.assertRaises(ValueError):
                        P.check_manifest(others + replacement, EXPECTED)
                if rule == "exclude-alias":
                    continue
                with self.assertRaisesRegex(ValueError, "release evidence"):
                    self.check_project(release={k: v for k, v in RELEASE.items() if k != source})
                for key in RELEASE[source]:
                    with self.subTest(key=key), self.assertRaisesRegex(ValueError, "release evidence"):
                        self.check_project(release={**RELEASE, source: {**RELEASE[source], key: "wrong"}})
        for path in VT_COMMANDS:
            with self.assertRaisesRegex(ValueError, "VideoToolbox"):
                self.check_project(plan={p: e for p, e in PLAN.items() if p != path})
            for source in ("var/root/VirtualMac/" + VMM_BINARY, PLAN[path].source + ".ipados15"):
                with self.assertRaisesRegex(ValueError, "wrong input"):
                    self.check_project(plan={**PLAN, path: PLAN[path]._replace(source=source)})
            with self.assertRaisesRegex(ValueError, "wrong link"):
                self.check_project(links={**self.links, path: "Versions/A/VideoToolbox"})

    def test_single_flat_file_and_no_project_provider(self):
        for extra in ("payload/Frameworks/" + VT_SUPPORT_FILE, "payload/Compatibility/iPadOS15/VideoToolbox",
                      VT_BINARY.replace(".framework/", ".framework/Versions/A/"),
                      "payload/VirtualMachine.xpc/Contents/Frameworks/" + VT_FILE):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "VideoToolbox"):
                self.check_project(plan={**PLAN, extra: P.Entry("deb-file", "var/root/VirtualMac/" + extra, extra)})
            with self.assertRaises(ValueError):
                P.check_inputs(PLAN, RELEASE, {**LAYOUT, extra: None}, self.fail)
        for name in ("VideoToolbox", VT_SUPPORT):
            for obj in (dict(isa="PBXFileReference", path=name + ".framework"),
                        dict(isa="PBXCopyFilesBuildPhase", dstPath="Frameworks/" + name + ".framework"),
                        dict(isa="PBXShellScriptBuildPhase", shellScript="cp " + name + " ."),
                        dict(isa="XCBuildConfiguration", buildSettings={"OTHER_LDFLAGS": ["-weak_framework", name]})):
                self.reject(self.objects, "extra", obj, "VideoToolbox: unexpected")

    def reject_recipe(self, check, filenames, changes):
        texts = [(SCRIPTS / name).read_text(encoding="utf-8") for name in filenames]
        check(*texts)
        for i, old, new in changes:
            bad = texts.copy()
            self.assertIn(old, bad[i])
            bad[i] = bad[i].replace(old, new, 1)
            with self.subTest(file=filenames[i], old=old, new=new), self.assertRaisesRegex(ValueError, "VideoToolbox"):
                check(*bad)

    def test_extraction_and_14_patch(self):
        self.reject_recipe(P.check_videotoolbox_extraction, (
            "build-ipad-videotoolbox.sh", "../vz/patches/patch_ipados14_vmm_videotoolbox_import.py"), (
            (0, "22D68__MacOS", "20C65"), (0, "3CDCD75D", "E13E3D99"), (0, "E13E3D99", "3CDCD75D"),
            (0, "VideoToolbox.framework/Versions/A", "VideoToolbox.framework"),
            (0, VT_SUPPORT + ".framework/Versions/A", VT_SUPPORT + ".framework"),
            (0, "AppleVA,ColorSync", VT_SUPPORT), (0, "VZ_WEAKEN=", "VZ_MAC=1 VZ_WEAKEN="),
            (0, '"$PROTO" "$BIN"', '"$PROTO" "$PV_BIN"'), (0, "_VTParavirtualizationHostSessionCreate", "wrong"),
            (1, VT_LOAD, VT_ID), (1, "command != LC_LOAD_WEAK_DYLIB", "command != LC_LOAD_DYLIB"),
            (1, "command_offset, LC_LOAD_DYLIB", "command_offset, LC_LOAD_WEAK_DYLIB")))

    def test_vm_rewrite_and_legacy_isolation(self):
        self.reject_recipe(P.check_videotoolbox_recipe, ("build-ipad-vm.sh", "audit-ipad-package-stage.sh"), (
            (0, "SOURCE_VMM=", "OLD_VMM="), (0, "lipo -thin arm64e", "lipo -thin arm64"),
            (0, 'ditto "$VIDEOTOOLBOX_FRAMEWORK"', 'ditto "$VIDEOTOOLBOX_PV_FRAMEWORK"'),
            (0, 'ditto "$VIDEOTOOLBOX_PV_FRAMEWORK"', 'ditto "$VIDEOTOOLBOX_FRAMEWORK"'),
            (0, "VideoToolbox.framework/Versions/A", "VideoToolbox.framework"),
            (0, VT_LOAD, VT_ID), (0, VT_LOAD, VT_LOAD.replace("../../../", "../")),
            (0, f'"{VT_LOAD}"', '"wrong"'), (0, 'cp "$VMM_BIN" "$VMM_IPADOS16"', 'cp "$VMM_IPADOS15" "$VMM_IPADOS16"'),
            (0, 'VMM_IPADOS16="$VMM_BIN.ipados16"', 'VMM_IPADOS16="$VMM_BIN"'),
            (0, '"$IPADOS14_VMM_VIDEOTOOLBOX_PATCH" "$VMM_IPADOS14"', '"$IPADOS14_VMM_VIDEOTOOLBOX_PATCH" "$VMM_IPADOS16"'),
            (0, '"$IPADOS15_COMPAT/VideoToolbox"', '"$VIDEOTOOLBOX_FRAMEWORK/VideoToolbox"'),
            (0, '"$IPADOS15_AUTH_COMPAT/VideoToolbox"', '"$VIDEOTOOLBOX_FRAMEWORK/VideoToolbox"'),
            (0, VT_SYSTEM, VT_ID), (0, VT_LEGACY, VT_SYSTEM), (0, VT_PRIVATE, VT_ID),
            (0, 'if [[ "$name" == VideoToolbox ]]', 'if [[ "$name" != VideoToolbox ]]')))

    def test_package_evidence_distinguishes_names_and_types(self):
        self.reject_recipe(P.check_videotoolbox_recipe, ("build-ipad-vm.sh", "audit-ipad-package-stage.sh"), (
            (1, "VMM_IPADOS16=\"$VMM.ipados16\"", 'VMM_IPADOS16="$VMM.ipados14"'),
            (1, 'VIDEO_TOOLBOX="$FRAMEWORKS/', 'VIDEO_TOOLBOX="$PAYLOAD/Compatibility/'),
            (1, f'"$FRAMEWORKS/{VT_SUPPORT_FILE}"', '"wrong"'),
            (1, VT_SYSTEM, VT_LEGACY), (1, VT_LEGACY, VT_SYSTEM), (1, '"$bundled_vt_support" &&', '"$bundled_vt_support" ||'),
            (1, VT_LOAD, VT_ID), (1, 'otool -l "$1"', 'otool -L "$1"'),
            (1, 'LC_LOAD(_WEAK)?_DYLIB', 'LC_LOAD_DYLIB'), (1, '$2 == dependency', '$2 != dependency'),
            (1, '"$VMM_IPADOS14")" == "LC_LOAD_DYLIB"', '"$VMM_IPADOS14")" == "LC_LOAD_WEAK_DYLIB"'),
            (1, 'for newer_vmm in "$VMM_IPADOS15" "$VMM_IPADOS16"', 'for newer_vmm in "$VMM_IPADOS15"'),
            (1, '== "LC_LOAD_WEAK_DYLIB"', '== "LC_LOAD_DYLIB"')))

    def reject_image(self, path, commands, reason="VideoToolbox", transform=None):
        release, files = samples()
        row = release[PLAN[path].source]
        data = image(path, row["uuid"], 0x0E0500, video_commands=commands)
        files[path] = transform(data) if transform else data
        # A matching synthetic digest ensures the command checks see the malformed image.
        row.update(bytes=str(len(files[path])), sha256=sha256(files[path]).hexdigest())
        with self.assertRaisesRegex(ValueError, reason):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

    def test_unique_id_and_two_weak_loads(self):
        for path, pairs in VT_COMMANDS.items():
            P.check_framework_image(path, samples()[1][path], self.links)
            for cmd, name in pairs:
                good = dylib_command(cmd, name)
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                with self.subTest(path=path, name=name):
                    self.reject_image(path, keep)
                    self.reject_image(path, keep, transform=lambda data: data + good)
                    self.reject_image(path, keep + [good, good])
                for other in {0xD, 0xC, 0x18, 0x1F, 0x23, 0x80000018, 0x8000001F, 0x20, 0x80000023} - {cmd}:
                    wrong = dylib_command(other, name)
                    reason = "Hypervisor|VideoToolbox" if path == VMM_BINARY and other == 0xD else "VideoToolbox"
                    with self.subTest(path=path, cmd=other, name=name):
                        self.reject_image(path, keep + [wrong], reason)
                        self.reject_image(path, keep + [good, wrong], reason)

    def test_relative_load_and_system_support_are_distinct(self):
        for path, pairs in VT_COMMANDS.items():
            for cmd, name in pairs:
                keep = [dylib_command(*pair) for pair in pairs if pair != (cmd, name)]
                for other in {VT_ID, VT_SYSTEM, VT_LOAD, VT_LEGACY, VT_PRIVATE, VT_LOAD.replace("Frameworks/", ""),
                              VT_SYSTEM.replace("Private", ""), "@loader_path/../../../Compatibility/iPadOS15/VideoToolbox",
                              name.replace("../../../", "../"), name.replace("@loader_path", "@executable_path"),
                              name.replace(".framework/", ".framework/Versions/A/"), name.replace(".framework/", ".framework/./"),
                              name + ".ipados14", name.swapcase(), METAL_LOAD} - {name}:
                    with self.subTest(path=path, name=name, other=other):
                        self.reject_image(path, keep + [dylib_command(cmd, other)])
            good = [dylib_command(*pair) for pair in pairs]
            for extra in (VT_PRIVATE, VT_LEGACY, VT_ID, VT_SYSTEM, VT_LOAD, VT_ID.lower(), VT_LOAD + ".ipados15"):
                self.reject_image(path, good + [dylib_command(0xC, extra)])
            # Other weak dependencies cannot satisfy or invalidate either required edge.
            other = dylib_command(0x80000018, "/System/Library/Frameworks/ColorSync.framework/ColorSync")
            data = image(path, RELEASE[PLAN[path].source]["uuid"], 0x0E0500, video_commands=good + [other])
            P.check_framework_image(path, data, self.links)
        with self.assertRaisesRegex(ValueError, "does not reach"):
            P.check_framework_image(VMM_BINARY, samples()[1][VMM_BINARY], {**self.links, VT_BINARY: "wrong"})

    def test_command_bounds_and_image_type(self):
        for path, pairs in VT_COMMANDS.items():
            commands = [dylib_command(*pair) for pair in pairs]
            self.reject_image(path, commands, "Mach-O type", lambda data: data[:12] + bytes(4) + data[16:])
            for i, good in enumerate(commands):
                for bad in (good[:8] + struct.pack("<I", len(good)) + good[12:],
                            good[:24] + good[24:].replace(b"\0", b"x"),
                            good[:4] + struct.pack("<I", 8), good[:4] + struct.pack("<I", len(good) + 8) + good[8:]):
                    with self.subTest(path=path, index=i):
                        self.reject_image(path, commands[:i] + [bad] + commands[i + 1:], "bad (dependency|install|load)")

    def test_no_host_preload(self):
        for filename, start in (("VirtualMacApp.m", "const char *images[] = {"),
                                ("install_macos.m", "NSArray<NSString *> *images = @["),
                                ("vzxpchook.m", "void *image = dlopen(")):
            self.reject_text(filename, [(start, f'dlopen("{name}", 2); ' + start) for name in (VT_LOAD, VT_LEGACY)])
        for path in ("VirtualMac", "Install/install-macos", "VZHostCompat.dylib", "Install/VZHostCompat.dylib"):
            P.check_product(path, image(path) + b"_VZMacVideoToolboxDeviceConfiguration\0", RELEASE)
            for name in (VT_LOAD, VT_LEGACY, VT_PRIVATE):
                with self.assertRaisesRegex(ValueError, "direct preload"):
                    P.check_product(path, image(path) + name.encode() + b"\0", RELEASE)
                for cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
                    data = image(path, video_commands=[dylib_command(cmd, name)])
                    with self.subTest(path=path, cmd=cmd), self.assertRaisesRegex(ValueError, "direct dependency"):
                        P.check_product(path, data, RELEASE)


class PVGTests(HostSourceTests):
    label = "PVG"
    vm = (SCRIPTS / "build-ipad-vm.sh").read_text(encoding="utf-8")
    common = (SCRIPTS / "lib/common.sh").read_text(encoding="utf-8")
    links = {p: link for p, link in LAYOUT.items() if link}

    def check_project(self, plan=PLAN, release=RELEASE, links=links):
        P.check_pvg_plan(self.pbx, plan, release, links)

    def test_shader_entries_and_resources(self):
        P.check_pvg_shader()
        with patch.object(Path, "is_file", return_value=False), self.assertRaisesRegex(ValueError, "missing.*metal"):
            P.check_pvg_shader()
        text = (P.ROOT / "VirtualMac/vz/shaders/pvg_display.metal").read_text(encoding="utf-8")
        names = ("BlitInRGB_2P_XR10_A8", "BlitOutRGB_2P_XR10_A8", "displayPresentVertex",
                 "displayPresentFragment(", "displayPresentFragmentWithGammaTableAndColorMatrix")
        for token in (*names, "metal_stdlib", "kernel void", "vertex PGDisplayVertexOutput", "fragment float4",
                      "access::read", "access::write", "access::sample", "texture(0)", "texture(1)", "texture(2)",
                      "buffer(0)", "buffer(1)", "vertex_id", "stage_in", "thread_position_in_grid", "threads_per_grid",
                      "alpha.r", "color.aaaa", "float4x3", "filter::linear", "color.g, 1", "colorMatrix * gammaColor"):
            self.assertIn(token, text)
            bad = text.replace(token, f"/*{token}*/changed", 1)
            with self.subTest(token=token), patch.object(Path, "read_text", return_value=bad), \
                    self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_shader()
        for bad in ("#if 0\n" + text + "#endif\n", text + text):
            with patch.object(Path, "read_text", return_value=bad), self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_shader()

    def test_recipe_paths_and_minimum(self):
        P.check_pvg_recipe(self.vm, self.common)
        for token in ("$VZ_REPO_ROOT/build", ":-16.2", "14.5|15.0|16.2", "export VZ_IPADOS_MIN_VERSION"):
            self.assertIn(token, self.common)
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "PVG: common"):
                P.check_pvg_recipe(self.vm, self.common.replace(token, "14.5"))
        for token in ('source "$SCRIPT_DIR/lib/common.sh"', 'OUT="$VZ_BUILD_ROOT/ipad-vm"', 'PAYLOAD="$OUT/payload"',
                      'FRAMEWORKS="$PAYLOAD/Frameworks"', 'VMM_FRAMEWORKS="$FRAMEWORKS"', "need_command xcrun",
                      'need_file "$VZ_REPO_ROOT/vz/shaders/pvg_display.metal"',
                      "ParavirtualizedGraphics.framework/Versions/A/Resources"):
            self.assertIn(token, self.vm)
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_recipe(self.vm.replace(token, "# " + token), self.common)

    def test_metal_commands(self):
        vm = re.sub(r"\\\n[ \t]*", "", self.vm)
        commands = [line for line in vm.splitlines()
                    if line.startswith(('cp "$PVG_RESOURCES', "xcrun --sdk iphoneos metal"))]
        self.assertEqual(len(commands), 7)
        for line in commands:
            for new in ("", "# " + line, line + "\n" + line, line + " -extra"):
                with self.subTest(line=line, new=new), self.assertRaisesRegex(ValueError, "PVG"):
                    P.check_pvg_recipe(vm.replace(line, new), self.common)
        for old, new in (("--sdk iphoneos metal ", "--sdk macosx metal "),
                         ("--sdk iphoneos metallib ", "--sdk iphonesimulator metallib "),
                         ("-std=metal3.0", "-std=ios-metal2.4"),
                         ('-mios-version-min="$VZ_IPADOS_MIN_VERSION"', "-mios-version-min=14.5"),
                         ("-ffast-math", "-fno-fast-math"), ('-c "$VZ_REPO_ROOT/vz/shaders/pvg_display.metal"', ""),
                         ('-o "$OUT/pvg_display.air"', '-o "$OUT/pvg_display.ipados14.air"'),
                         ('metallib "$OUT/pvg_display.air"', 'metallib "$OUT/pvg_display.ipados15.air"'),
                         ("-std=ios-metal2.4", "-std=metal3.0"), ("-mios-version-min=14.5", "-mios-version-min=15.0")):
            self.assertIn(old, vm)
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_recipe(vm.replace(old, new, 1), self.common)

    def test_backup_and_legacy_outputs(self):
        default = '"$PVG_RESOURCES/default.metallib"'
        for variant in ("macos", "ipados14", "ipados15", "ipados16"):
            other = f'"$PVG_RESOURCES/default.{variant}.metallib"'
            with self.subTest(variant=variant), self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_recipe(self.vm.replace("-o " + default, "-o " + other), self.common)
            with self.subTest(overwrite=variant), self.assertRaisesRegex(ValueError, "PVG"):
                P.check_pvg_recipe(self.vm + f"\ncp {other} {default}\n", self.common)
            if variant != "ipados16":
                self.assertIn(other, self.vm)
                with self.subTest(alias=variant), self.assertRaisesRegex(ValueError, "PVG"):
                    P.check_pvg_recipe(self.vm.replace(other, default), self.common)

    def test_host_selection_and_bundle(self):
        P.check_launch_services_sources()
        self.reject_text("pvg_trace.m", [
            ("majorVersion = 16;", "majorVersion = 15;"), ("kern.osproductversion", "kern.osversion"),
            ("< 16;", "<= 16;"), ("HostIPadOSMajorVersion() == 14", "HostIPadOSMajorVersion() == 16"),
            ('return @"default";', 'return @"default.macos";'), ('@"default.ipados15"', '@"default"'),
            ("HostMetalLibraryResourceName();", '@"default.ipados14";'),
            ("bundleForClass:pvgDeviceClass];\n    NSString *resourceName", "mainBundle];\n    NSString *resourceName"),
            ('withExtension:@"metallib"', 'withExtension:@"air"'),
            ("requiresIPadOS14Fallback && !tracing", "requiresIPadOS14Fallback || tracing"),
            ("ProbeMetalLibrary(cls);", "// ProbeMetalLibrary(cls);"),
        ], P.check_launch_services_sources)

    def test_release_evidence_and_links(self):
        self.check_project()
        source = "var/root/VirtualMac/" + SHADER
        self.assertEqual(PLAN[SHADER], P.Entry("deb-file", source, SHADER))
        for field in RELEASE[source]:
            row = dict(RELEASE[source], **{field: "wrong"})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "PVG: wrong"):
                self.check_project(release={**RELEASE, source: row})
        for name in ("Resources", "Versions/Current"):
            for wrong in (None, "Versions/A/Resources", "B"):
                with self.subTest(name=name, wrong=wrong), self.assertRaisesRegex(ValueError, "PVG: invalid"):
                    self.check_project(links={**self.links, PVG + name: wrong})
        for wrong in (dict(rule="xcode"), dict(source=source.replace("default.", "default.macos.")),
                      dict(app_path=PVG + "Resources/default.metallib"), dict(symlink="default.macos.metallib")):
            row = PLAN[SHADER]._replace(**wrong)
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "unapproved"):
                P.check_manifest([row if r.app_path == SHADER else r for r in ROWS], EXPECTED)

    def test_wrong_variants_and_extra_paths(self):
        missing = {p: v for p, v in LAYOUT.items() if p != SHADER}
        for path in ("default.metallib", PVG + "Resources/default.metallib", "pvg_display.air",
                     "payload/VirtualMachine.xpc/Contents/Resources/default.metallib",
                     *(SHADER.replace("default.", f"default.{v}.") for v in ("macos", "ipados14", "ipados15", "ipados16"))):
            with self.subTest(extra=path), self.assertRaisesRegex(ValueError, "unexpected"):
                P.check_layout(PLAN, {**LAYOUT, path: None})
            with self.subTest(replaced=path), self.assertRaisesRegex(ValueError, "missing"):
                P.check_layout(PLAN, {**missing, path: None})
        with self.assertRaisesRegex(ValueError, "wrong link"):
            P.check_layout(PLAN, {**LAYOUT, SHADER: "default.macos.metallib"})

    def test_reject_second_project_provider(self):
        _, _, build = next(P.phase_inputs(self.pbx))
        ref = self.objects[build["fileRef"]]
        for name in ("VirtualMac/vz/shaders/pvg_display.metal", "pvg_display.air", "default.metallib",
                     "default.ipados15.metallib", "ParavirtualizedGraphics.framework"):
            self.reject(ref, "path", name, "PVG: unexpected")
        phase = dict(isa="PBXShellScriptBuildPhase", shellScript="cp default.macos.metallib default.metallib")
        with patch.dict(self.objects, extra=phase), self.assertRaisesRegex(ValueError, "PVG: unexpected"):
            self.check_project()

    def test_binary_magic_length_and_digest(self):
        release, files = samples()
        good = files[SHADER]
        for data, error in ((b"fake" + good[4:], "MTLB"), (good[:-1], "length"),
                            (good[:-1] + b"5", "SHA-256"), (good[:-1] + b"4", "SHA-256")):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, error):
                P.check_inputs(PLAN, release, LAYOUT, {**files, SHADER: data}.__getitem__)
        source = PLAN[SHADER].source
        release[source] = RELEASE[source]
        files[SHADER] = good.ljust(int(RELEASE[source]["bytes"]), b"\0")
        with self.assertRaisesRegex(ValueError, "default.metallib SHA-256"):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)


class NSViewShimTests(HostSourceTests):
    label = "NSViewShim"
    check_sources = staticmethod(P.check_nsview_sources)

    def test_shared_unit_and_header(self):
        self.check_project()
        owners = []
        for owner, phase, build in P.phase_inputs(self.pbx):
            ref = self.objects[build["fileRef"]]
            if ref.get("path") != "VirtualMac/vz/host/NSViewShim.m":
                continue
            owners.append(owner)
            bid = next(b for b in phase["files"] if self.objects[b] is build)
            self.reject(phase, "files", [b for b in phase["files"] if b != bid], "ownership")
            self.reject(phase, "files", phase["files"] + [bid], "ownership")
            self.reject(build, "settings", {"COMPILER_FLAGS": "-fobjc-arc"}, "filtered")
            self.reject(build, "platformFilter", "macos", "filtered")
            self.reject(ref, "path", "other/NSViewShim.m", "source reference")
            for target in ("VZHostCompat", "install-launcher"):
                other = self.objects[self.objects[self.targets[target]]["buildPhases"][0]]
                self.reject(other, "files", other["files"] + [bid], "ownership")
            header = next(k for k, obj in self.objects.items() if obj.get("path") == "VirtualMac/vz/host/NSViewShim.h")
            self.reject(build, "fileRef", header, "ownership")
            self.reject(self.objects[header], "lastKnownFileType", "sourcecode.c.objc", "source reference")
            self.reject(self.objects[header], "sourceTree", "SDKROOT", "source reference")
            self.reject(self.objects, "alias", dict(self.objects[header], path="other/nsviewshim.h"), "source reference")
        self.assertCountEqual(owners, ["VirtualMac", "install-macos"])

    def test_host_frameworks_and_flags(self):
        self.check_project()
        for owner, size in (("VirtualMac", 10), ("install-macos", 3)):
            target = self.objects[self.targets[owner]]
            frameworks = self.objects[target["buildPhases"][1]]
            ids = frameworks["files"]
            self.assertEqual(len(ids), size)
            for bid in ids:
                build = self.objects[bid]
                ref = self.objects[build["fileRef"]]
                self.reject(frameworks, "files", [b for b in ids if b != bid], "framework links")
                self.reject(frameworks, "files", ids + [bid], "framework links")
                self.reject(build, "settings", {"ATTRIBUTES": ["Weak"]}, "framework links")
                self.reject(ref, "sourceTree", "SOURCE_ROOT", "SDK reference")
                self.reject(ref, "path", "System/Library/Frameworks/AppKit.framework", "SDK reference")
            self.reject(frameworks, "runOnlyForDeploymentPostprocessing", 1, "framework links")
            self.reject(target, "buildPhases", target["buildPhases"] + [target["buildPhases"][1]], "wrong phases")
            for cfg in P.settings(self.objects, target).values():
                for key, value in (("OTHER_LDFLAGS", cfg["OTHER_LDFLAGS"][1:]),
                                   ("OTHER_LDFLAGS", cfg["OTHER_LDFLAGS"] + ["-framework", "AppKit"]),
                                   ("CLANG_ENABLE_OBJC_ARC", "YES"), ("EXCLUDED_SOURCE_FILE_NAMES", "NSViewShim.m")):
                    self.reject(cfg, key, value, "loader settings")
        for cfg in P.settings(self.objects, self.project).values():
            self.reject(cfg, "CLANG_ENABLE_OBJC_ARC", "YES", "project SDK")

    def test_imports(self):
        self.check_sources()
        for unit, headers in (
            ("NSViewShim.h", ["<UIKit/UIKit.h>"]), ("NSViewShim.m", ['"NSViewShim.h"']),
            ("VirtualMacApp.m", ['"NSViewShim.h"', "<UIKit/UIKit.h>", "<QuartzCore/CADisplayLink.h>",
                                 "<Foundation/Foundation.h>", "<objc/message.h>", "<objc/runtime.h>"]),
            ("install_macos.m", ['"../host/NSViewShim.h"', "<Foundation/Foundation.h>", "<objc/message.h>",
                                "<objc/runtime.h>"]),
        ):
            for header in headers:
                include = unit == "VirtualMacApp.m" and header.startswith("<objc/")
                directive = ("#include " if include else "#import ") + header
                self.reject_text(unit, [(directive, "// " + directive), (directive, directive + "\n" + directive)])
        self.reject_text("install_macos.m", [('"../host/NSViewShim.h"', '"NSViewShim.h"')])

    def test_declarations_and_globals(self):
        self.reject_text("NSViewShim.h", [
            ("@interface NSView : UIView", "@interface NSView : NSObject"), ("CALayer *_appKitLayer;", ""),
            ("BOOL wantsLayer;", "int wantsLayer;"), ("nonatomic, retain", "nonatomic, assign"),
            ("UIWindow (VZAppKitOcclusion)", "UIView (VZAppKitOcclusion)"),
            ("- (NSUInteger)occlusionState;", "+ (BOOL)occlusionState;"), ("BOOL suppressed", "int suppressed")])
        for name in ("NSApplicationWillTerminateNotification", "NSWindowDidBecomeKeyNotification",
                     "NSWindowDidChangeOcclusionStateNotification", "NSWindowDidResignKeyNotification"):
            self.reject_text("NSViewShim.h", [(f"FOUNDATION_EXPORT NSString *const {name};", "")])
            self.reject_text("NSViewShim.m", [(f'@"{name}"', '@"wrong"'), ("*const " + name, "*other")])
        self.reject_text("NSViewShim.m", [
            ("uint32_t CGSMainConnectionID(void)", "int CGSMainConnectionID(int x)"),
            ("int CGSActuateDeviceWithPattern", "static int CGSActuateDeviceWithPattern"),
            ("uint64_t device", "uint32_t device"), ("return 0;", "return 1;"),
            ("(void)options;\n    return 0;", "(void)options;\n    return -1;")])

    def test_class_and_category_implementations(self):
        self.reject_text("NSViewShim.m", [
            ("@implementation NSView", "// @implementation NSView"), ("@end", "@end\n@implementation NSView\n@end"),
            ("setWantsLayer:(BOOL)", "setWantsLayer:(int)"), ("return YES;", "return NO;"),
            ("[layer retain]", "layer"), ("[_appKitLayer removeFromSuperlayer];", ""),
            ("[[super layer] addSublayer:_appKitLayer];", ""), ("_appKitLayer ?: [super layer]", "nil"),
            ("[super window]", "nil"), ("candidate.isKeyWindow", "candidate.hidden"),
            ("[super layoutSubviews];", ""), ("[self performSelector:@selector(layout)];", ""),
            ("- (void)layout\n", "- (BOOL)layout\n"), ("[super dealloc];", ""),
            ("void VZSetNSViewFrameRequestsSuppressed", "void other"), ("= suppressed;", "= NO;"),
            ("@implementation UIWindow (VZAppKitOcclusion)", "@implementation NSView (VZAppKitOcclusion)"),
            ("(NSUInteger)occlusionState", "(BOOL)occlusionState"), ("self.hidden ||", ""),
            ("gVZSuppressFrameRequests ? 0 : 2", "gVZSuppressFrameRequests ? 2 : 0")])

    def test_framebuffer_call_sites(self):
        call = "VZSetNSViewFrameRequestsSuppressed(NO);"
        for tail in ("gDisplayContainer = container;", 'if ([view respondsToSelector:S("viewDidMoveToWindow")])'):
            after = "\n    " + tail
            self.reject_text("VirtualMacApp.m", [(call + after, bad + after) for bad in (
                "", call * 2, call.replace("NO", "YES"), "// " + call, 'printf("' + call + '");',
                "#if 0\n" + call + "\n#endif")])
        self.reject_text("VirtualMacApp.m", [
            ("return installFramebufferTrace();", "return YES;"),
            ('objc_getClass("_VZFramebufferView")', 'objc_getClass("NSView")'),
            ('objc_getClass("_VZFramebufferView");\n    if', 'objc_getClass("UIView");\n    if'),
            ('[framebufferViewClass alloc]', '[UIView alloc]'), ('view, S("layer"));', 'view, S("window"));'),
            ("[container.layer insertSublayer:displayLayer atIndex:0];", "[container addSubview:view];"),
            ("gFramebufferView = view;", "gFramebufferView = view; [container addSubview:view];"),
            ('setObj(view, "setFramebuffer:", framebuffer);', ""),
            ("prepareFramebufferThreadSafe(container)", "YES"), ("activateFramebuffer();", ""),
            ('view, S("viewDidMoveToWindow"));', 'view, S("layout"));')])

    def test_installer_diagnostic_before_load(self):
        unit = "install_macos.m"
        text = (P.ROOT / "VirtualMac/vz/install" / unit).read_text(encoding="utf-8")
        start = text.index('printf("FAKE_CLASS')
        end = text.index('setenv("VMM_FACTORY', start)
        after = text.index("Method startMethod", end)
        self.reject_text(unit, [(text[start:end], ""), ("FAKE_CLASS", "other"),
                                ("class_getSuperclass([NSView class])", "[UIView class]"),
                                ("class_getInstanceSize([NSView class])", "class_getInstanceSize([UIView class])"),
                                (text[start:after], text[end:after] + text[start:end]),
                                ("Method startMethod", "VZSetNSViewFrameRequestsSuppressed(NO); Method startMethod")])

    def test_host_recipes_ignore_probe_as_substitute(self):
        P.check_host_recipes()
        for suffix, caller in (("app", "host/VirtualMacApp.m"), ("installation", "install/install_macos.m")):
            unit = f"build-ipad-{suffix}.sh"
            text = (SCRIPTS / unit).read_text(encoding="utf-8")
            start = text.rindex('"$VZ_REPO_ROOT/vz/' + caller + '"')
            link = text[text.rindex("xcrun --sdk", 0, start):text.index("\n", start)]
            self.assertEqual(text.count(link), 1)
            for arg in ("NSViewShim.m", "-framework UIKit", "-Wl,-export_dynamic", "-arch arm64"):
                self.assertIn(arg, link)
                self.reject_text(unit, [(link, link.replace(arg, "wrong"))], P.check_host_recipes)


class HostCompatTests(HostSourceTests):
    label = "VZHostCompat"
    check_sources = staticmethod(P.check_host_sources)
    copies = ("VZHostCompat.dylib", "Install/VZHostCompat.dylib")
    old = ("var/jb/Applications/VirtualMac.app/VZHostCompat.dylib", "var/root/VirtualMac/install/VZHostCompat.dylib")

    def setUp(self):
        super().setUp()
        self.tid = self.targets["VZHostCompat"]
        self.target = self.objects[self.tid]
        self.ref = self.target["productReference"]
        self.sources, self.frameworks = [self.objects[p] for p in self.target["buildPhases"]]
        self.installer = self.objects[self.targets["install-macos"]]

    def test_dependency_and_product(self):
        self.check_project()
        self.reject(self.project, "targets", [t for t in self.project["targets"] if t != self.tid], "target")
        deps = self.app["dependencies"]
        dep = next(d for d in deps if self.objects[d]["target"] == self.tid)
        self.reject(self.app, "dependencies", [d for d in deps if d != dep], "app dependency")
        self.reject(self.app, "dependencies", deps + [dep], "app dependency")
        self.reject(self.objects[self.objects[dep]["targetProxy"]], "remoteInfo", "MetalCompat", "app dependency")
        self.reject(self.target, "productType", "com.apple.product-type.tool", "dylib product")
        self.reject(self.target, "productReference", self.installer["productReference"], "dylib product")
        self.reject(self.installer, "productReference", self.ref, "dylib product")
        self.reject(self.app, "productReference", self.installer["productReference"], "loader")
        self.reject(self.objects[self.ref], "sourceTree", "SOURCE_ROOT", "product reference")
        alias = dict(self.objects[self.ref], path="prebuilt/vzhostcompat.dylib", sourceTree="SOURCE_ROOT")
        self.reject(self.objects, "alias", alias, "product reference")

    def test_shared_and_exclusive_sources(self):
        self.check_project()
        expected = {"vzxpchook.m": ["VZHostCompat"], "VZPersonaSpawn.c": ["VZHostCompat", "VirtualMac"],
                    "VirtualMacApp.m": ["VirtualMac"], "VZRuntimePaths.m": ["VirtualMac"],
                    "install_macos.m": ["install-macos"]}
        actual = {unit: [] for unit in expected}
        for owner, phase, build in P.phase_inputs(self.pbx):
            ref = self.objects[build["fileRef"]]
            unit = Path(ref.get("path", "")).name
            if unit not in expected:
                continue
            actual[unit].append(owner)
            bid = next(b for b in phase["files"] if self.objects[b] == build)
            self.reject(phase, "files", [b for b in phase["files"] if b != bid], "ownership")
            self.reject(phase, "files", phase["files"] + [bid], "ownership")
            other = self.objects[self.targets["install-launcher"]]
            wrong = self.objects[other["buildPhases"][0]]
            self.reject(wrong, "files", wrong["files"] + [bid], "ownership")
            self.reject(build, "platformFilter", "macos", "filtered")
            self.reject(ref, "path", "other/" + unit, "source reference")
        self.assertEqual({k: sorted(v) for k, v in actual.items()}, expected)
        self.reject(self.target, "buildPhases", self.target["buildPhases"][:1], "build phases")
        self.reject(self.frameworks, "files", self.objects[self.installer["buildPhases"][1]]["files"], "framework links")

    def test_build_settings(self):
        lookup = "-Wl,-undefined,dynamic_lookup"
        for cfg in P.settings(self.objects, self.project).values():
            for key, value in (("SDKROOT", "macosx"), ("IPHONEOS_DEPLOYMENT_TARGET", "14.5"),
                               ("EXCLUDED_ARCHS[sdk=iphoneos*]", "arm64e"), ("OTHER_CFLAGS", [])):
                self.reject(cfg, key, value, "project SDK")
        for cfg in P.settings(self.objects, self.target).values():
            self.assertEqual(cfg["OTHER_LDFLAGS"], [lookup])
            for key, value in (("ARCHS", "arm64"), ("EXECUTABLE_PREFIX", "lib"),
                               ("DYLIB_INSTALL_NAME_BASE", "@executable_path"),
                               ("LD_DYLIB_INSTALL_NAME", "@executable_path/VZHostCompat.dylib"),
                               ("OTHER_LDFLAGS[sdk=iphoneos*]", [])):
                self.reject(cfg, key, value, "dylib settings")
            for flags in ([], [lookup, lookup], [lookup, "-Wl,-reexport_framework,CoreServices"]):
                self.reject(cfg, "OTHER_LDFLAGS", flags, "dylib settings")
        for target in (self.app, self.installer):
            for cfg in P.settings(self.objects, target).values():
                self.reject(cfg, "ARCHS", "arm64e", "loader settings")
                self.reject(cfg, "OTHER_LDFLAGS", [lookup], "loader settings")
                self.reject(cfg, "OTHER_LDFLAGS", cfg["OTHER_LDFLAGS"] + ["-lVZHostCompat"], "loader settings")

    def test_manifest_and_two_app_copies(self):
        self.assertIn(P.Entry("exclude-rebuild", self.old[0], "-"), ROWS)
        self.assertIn(P.Entry("exclude-deployment", self.old[1], "-"), ROWS)
        for path, old in zip(self.copies, self.old):
            self.assertEqual(PLAN[path], P.Entry("xcode", "VZHostCompat", path))
            for bad in (None, P.Entry("deb-file", old, path), PLAN[path]._replace(source="MetalCompat"),
                        PLAN[path]._replace(app_path="install/VZHostCompat.dylib")):
                plan = PLAN.copy()
                del plan[path]
                if bad:
                    plan[bad.app_path] = bad
                with self.assertRaisesRegex(ValueError, "manifest entries"):
                    self.check_project(plan)
        extra = "payload/bin/VZHostCompat.dylib"
        with self.assertRaisesRegex(ValueError, "manifest entries"):
            self.check_project({**PLAN, extra: P.Entry("xcode", "VZHostCompat", extra)})
        copies = [(p, b) for _, p, b in P.phase_inputs(self.pbx) if b["fileRef"] == self.ref]
        self.assertCountEqual([p["dstPath"] for p, _ in copies], ["", "Install"])
        for phase, build in copies:
            bid = next(b for b in phase["files"] if self.objects[b] == build)
            self.reject(phase, "dstPath", "install", "copy destination")
            self.reject(phase, "dstSubfolderSpec", 10, "copy destination")
            self.reject(phase, "dstPath", "" if phase["dstPath"] else "Install", "app copies")
            self.reject(phase, "files", phase["files"] + [bid], "app copies")
            self.reject(phase, "files", [b for b in phase["files"] if b != bid], "app copies")
            self.reject(build, "settings", {"ATTRIBUTES": ["CodeSignOnCopy"]}, "filtered")
            self.reject(build, "fileRef", self.installer["productReference"], "app copies")
            self.reject(self.objects[self.installer["buildPhases"][1]], "files", [bid], "copy destination")

    def test_sources_and_runtime_root(self):
        P.check_host_sources()
        for file in ("vzxpchook.m", "VZPersonaSpawn.c"):
            self.reject_text(file, [('#include "VZPersonaSpawn.h"', '// #include "VZPersonaSpawn.h"'),
                                    ('"VZRuntimeEnvironment.h"', '"wrong.h"')])
        self.reject_text("vzxpchook.m", [("int vz_rebind_virtualization", "static int vz_rebind_virtualization"),
                                         ("void vz_host_vm_started", "void other")])
        self.reject_text("VZRuntimePaths.m", [("NSBundle.mainBundle.bundlePath", "NSTemporaryDirectory()"),
                                              ('@"VZ_RUNTIME_ROOT": VZBundleRuntimePath()', '@"VZ_RUNTIME_ROOT": nil')])
        self.reject_text("VZPersonaSpawn.c", [('"VZ_RUNTIME_ROOT", "VZ_STORAGE_ROOT"', '"VZ_STORAGE_ROOT"')])
        self.reject_text("VZRuntimeEnvironment.h", [("Install/install-macos", "install/install-macos")])
        self.reject_text("install_launcher.c", [('"VZ_RUNTIME_ROOT", VZ_INSTALL_TOOL_RELATIVE', '"VZ_RUN_ROOT", x')])
        self.reject_text("restore_supervisor.c", [("&attributes, args, environ", "&attributes, args, NULL")])

    def test_app_loader(self):
        self.reject_text("VirtualMacApp.m", [
            ('pathForResource:@"VZHostCompat"', 'pathForResource:@"Install/VZHostCompat"'),
            ('ofType:@"dylib"', 'ofType:@"bundle"'),
            ("dlopen([hookPath fileSystemRepresentation], RTLD_NOW | RTLD_GLOBAL)", "dlopen(NULL, RTLD_LAZY)"),
            ("if (!hook) {", "if (hook) {"), ("if (!loadExtractedFrameworks())", "if (NO)"),
            ("dlopen(images[i], RTLD_NOW | RTLD_GLOBAL)", "dlopen(images[i], RTLD_NOW | RTLD_LOCAL)"),
            ('dlsym(hook, "vz_rebind_virtualization")', 'dlsym(RTLD_DEFAULT, "vz_rebind_virtualization")'),
            ('"vz_host_vm_started"', '"other"'), ("rebindResult != 0 || !gHostVMStarted", "rebindResult != 0")])

    def test_installer_loader(self):
        self.reject_text("install_macos.m", [
            ('environment[@"VZ_RUNTIME_ROOT"]', 'environment[@"VZ_RUN_ROOT"]'),
            ("!root.isAbsolutePath", "NO"), ("Install/VZHostCompat.dylib", "VZHostCompat.dylib"),
            ("Install/VZHostCompat.dylib", "install/VZHostCompat.dylib"),
            ("Install/VZHostCompat.dylib", 'payload/other"], [root stringByAppendingPathComponent:@"Install/VZHostCompat.dylib'),
            ("dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL)", "dlopen(NULL, RTLD_NOW)"),
            ("if (!LoadImage(image))", "if (NO)"), ("if (!image) {", "if (image) {"),
            ('dlsym(RTLD_DEFAULT, "vz_rebind_virtualization")', 'dlsym(hook, "vz_rebind_virtualization")'),
            ("if (rebindResult != 0)", "if (NO)")])

    def test_legacy_link_recipes(self):
        P.check_host_recipes()
        for suffix in ("app", "vm", "installation"):
            prefix = "@executable_path" if suffix == "app" else "@rpath"
            self.reject_text(f"build-ipad-{suffix}.sh", [
                (prefix + "/VZHostCompat.dylib", "@loader_path/VZHostCompat.dylib"),
                ('-dynamiclib -fblocks -Wl,-undefined,dynamic_lookup \\\n    -install_name "' + prefix + '/VZHostCompat',
                 '-dynamiclib -install_name "' + prefix + '/VZHostCompat'),
                ('vzxpchook.m" \\\n    "$VZ_REPO_ROOT/vz/host/VZPersonaSpawn.c"', 'vzxpchook.m"')], P.check_host_recipes)

    def test_host_library_identity(self):
        for path in self.copies:
            data = image(path)
            P.check_product(path, data, RELEASE)
            for old in self.old:
                with self.assertRaisesRegex(ValueError, "old release UUID"):
                    P.check_product(path, image(path, RELEASE[old]["uuid"]), RELEASE)
            for bad, reason in (
                (data[:8] + bytes(4) + data[12:], "architecture"),
                (image(path, minimum=0x0E0500), "iOS 16.2"),
                (data.replace(b"@rpath/", b"@other/"), "install name"),
                (data.replace(b"VZ_RUN_ROOT", b"VZ_OLD_ROOT"), "runtime marker"),
                (image(path, reexports=(CORE_SERVICES,)), "re-export list"),
                (data + b"/var/root/VirtualMac", "legacy runtime")):
                with self.subTest(path=path, reason=reason), self.assertRaisesRegex(ValueError, reason):
                    P.check_product(path, bad, RELEASE)

    def test_loader_images(self):
        for path, marker in (("VirtualMac", b"VZHostCompat"), ("Install/install-macos", b"Install/VZHostCompat.dylib")):
            data = image(path)
            P.check_product(path, data, RELEASE)
            for token in (marker, b"vz_rebind_virtualization"):
                with self.assertRaisesRegex(ValueError, "runtime marker"):
                    P.check_product(path, data.replace(token, b"wrong"), RELEASE)
            for cmd in (0xC, 0x80000018, 0x8000001F, 0x20, 0x80000023):
                extra = dylib_command(cmd, "@rpath/VZHostCompat.dylib")
                count, size = struct.unpack_from("<II", data, 16)
                bad = data[:16] + struct.pack("<II", count + 1, size + len(extra)) + data[24:32] + extra + data[32:]
                with self.subTest(path=path, cmd=cmd), self.assertRaisesRegex(ValueError, "direct VZHostCompat"):
                    P.check_product(path, bad, RELEASE)

    def test_identical_pre_signing_files(self):
        release, files = samples()
        original = image(self.copies[0])
        with patch.object(tarfile, "open", return_value=nullcontext(guest_members())):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)
            for path in self.copies:
                # Same size, type, UUID, LC_ID_DYLIB and markers. One other byte differs.
                files[path] = original + b"A"
                other = next(p for p in self.copies if p != path)
                files[other] = original + b"B"
                with self.assertRaisesRegex(ValueError, "inconsistent copies"):
                    P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)
                for old in self.old:
                    with patch.dict(release[old], sha256=sha256(files[path]).hexdigest()), \
                            self.assertRaisesRegex(ValueError, "old release product"):
                        P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)


class GuestTests(ProjectTests):
    def check_project(self):
        P.check_guest_project(self.pbx, PLAN)

    def test_guest_manifest(self):
        path = "GuestTools/VirtualMacGuestTools.tar.gz"
        item = P.Entry("guest-tools", "VirtualMac/scripts/build-guest-tools.sh", path)
        old = P.Entry("exclude-rebuild", "var/jb/Applications/VirtualMac.app/" + path, "-")
        self.assertIn(old, ROWS)
        self.assertEqual(PLAN[path], item)
        rest = [row for row in ROWS if row != item]
        for replacement in ([], [item, item], [item._replace(source=old.source)],
                            [item._replace(rule="pending-guest")], [item._replace(app_path=path.lower())],
                            [item, item._replace(app_path="payload/" + path)]):
            with self.subTest(rows=replacement), self.assertRaises(ValueError):
                P.check_manifest(rest + replacement, EXPECTED)
        for extra in (path.lower(), "payload/" + path, path.split("/")[1]):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "unexpected input"):
                P.check_layout(PLAN, {**LAYOUT, extra: None})
            with self.assertRaisesRegex(ValueError, "one external GuestTools"):
                P.check_guest_project(self.pbx, {**PLAN, extra: item._replace(app_path=extra)})

    def test_guest_project(self):
        self.check_project()
        phases = [self.objects[i] for i in self.app["buildPhases"]]
        resources = next(p for p in phases if p["isa"] == "PBXResourcesBuildPhase")
        copy = next(p for p in phases if p.get("dstPath") == "Install")
        source = next(p for p in phases if p["isa"] == "PBXSourcesBuildPhase")
        host = next(b for b in source["files"] if
                    self.objects[self.objects[b]["fileRef"]]["path"].endswith("/VZGuestTools.m"))
        self.reject(source, "files", [b for b in source["files"] if b != host], "one app source")
        self.reject(source, "files", source["files"] + [host], "one app source")
        self.reject(copy, "dstPath", "guesttools", "unexpected GuestTools")
        self.reject(self.objects[host], "platformFilter", "macos", "conditional GuestTools")
        self.reject(self.objects, "extra", {"isa": "PBXShellScriptBuildPhase",
                                          "shellScript": "scripts/build-guest-tools.sh"}, "script phase")
        for phase in (resources, copy, source):
            ref = self.objects[self.objects[phase["files"][0]]["fileRef"]]
            for path in (P.GUEST, "other/virtualmacguesttools.tar.gz", "GuestTools",
                         "VirtualMac/vz/guest/VirtualMacGuestToolsApp.m", "other/VirtualMacGamepadReceiver"):
                self.reject(ref, "path", path, "unexpected GuestTools")

    def test_guest_sources_and_runtime(self):
        guest = P.GUEST_TOOLS
        regions = self.project["knownRegions"]
        guest["check_sources"](regions)
        # Only change the in-memory read result, never edit the tracked inputs.
        for path, original, wrong in (
            ("scripts/build-guest-tools.sh", "VirtualMacGuestToolsApp.m", "old.m"),
            ("scripts/build-guest-tools.sh", "chmod 755", "chmod 644"),
            ("scripts/build-guest-tools.sh", "tar -C", "# tar -C"),
            ("scripts/build-guest-tools.sh", "Localizable.strings", "InfoPlist.strings"),
            ("scripts/development/build-guest-gamepad-probe.sh", "gamepad_hid_probe.m", "gamepad_udp_sender.m"),
            ("scripts/development/build-opengl-guest-compat.sh", "OpenGLPVGCompat.m", "old.m"),
            ("scripts/build-ipad-app.sh", "$APP/GuestTools/", "$APP/"),
            ("vz/guest/VirtualMacGuestTools-Info.plist", "<string>VirtualMac</string>", "<string>Other</string>"),
            ("vz/guest/com.mac.virtual.guest-tools.plist", "Contents/MacOS/", "Contents/"),
            ("vz/development/probes/GamepadHIDProbe.entitlements", "<true/>", "<integer>1</integer>"),
            ("vz/guest/Start VirtualMac Gamepad.command", "VirtualMacGamepadReceiver", "Other"),
            ("vz/guest/VirtualMacGuestToolsApp.m", "/Gamepad/", "/GamePad/"),
            ("vz/host/VZGuestTools.m", '@"GuestTools"', '@"guesttools"'),
            ("vz/host/VZGuestTools.m", '@"VirtualMacGuestTools.tar.gz"', '@"old.tar.gz"'),
            ("vz/host/VZGuestTools.m", "Payload/Library/VirtualMac/Gamepad", "Payload/Library/Old"),
            ("vz/host/VZGuestTools.m", "chmod 755 /Library/VirtualMac/OpenGL", "chmod 644 /Library/VirtualMac/OpenGL"),
            ("vz/host/VZGamepadBridge.m", "25863", "12345"),
            ("assets/GuestToolsSymbols.xcassets/vm.laptopcomputer.symbolset/Contents.json",
             "vm.laptopcomputer.svg", "wrong.svg"),
            ("assets/icons/vm.laptopcomputer.badge.checkmark.svg", "svg", "other"),
            ("assets/VirtualMacGuest.png", "PNG", "XYZ"),
            ("resources/Localizations/en.lproj/Localizable.strings", "Open Gamepad Script Folder", "missing"),
        ):
            data = guest["read"](path)
            self.assertIn(original.encode(), data)
            changed = data.replace(original.encode(), wrong.encode())

            def altered(name):
                return changed if name == path else guest["read"](name)

            with self.subTest(path=path, original=original), \
                    patch.dict(guest["check_sources"].__globals__, read=altered), \
                    self.assertRaisesRegex(ValueError, "GuestTools"):
                guest["check_sources"](regions)

    def test_guest_old_release(self):
        release, files = samples()
        old = release["var/jb/Applications/VirtualMac.app/" + P.GUEST]
        self.assertEqual(old["sha256"], "263ec7d9d22f6cc8f1627b6811611dcb70d9eb55dafe6ec9ecbc2c77d2e9d1db")
        old["sha256"] = sha256(files[P.GUEST]).hexdigest()
        with patch.object(tarfile, "open") as opened, self.assertRaisesRegex(ValueError, "old release GuestTools"):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)
        opened.assert_not_called()
        # The same old layout with a different digest must also fail.
        legacy = [m for m in guest_members() if "/Gamepad" not in m.name]
        with patch.object(tarfile, "open", return_value=nullcontext(legacy)), \
                self.assertRaisesRegex(ValueError, "missing GuestTools.*Gamepad"):
            P.check_inputs(PLAN, release, LAYOUT, lambda p: b"repacked" if p == P.GUEST else files[p])

    def test_guest_missing_or_duplicate(self):
        members = guest_members()
        files = [m for m in members if m.isfile()]
        self.assertEqual(len(files), 46)
        P.check_guest(members)
        P.check_guest(files)
        for member in files:
            with self.subTest(missing=member.name), self.assertRaisesRegex(ValueError, "missing GuestTools"):
                P.check_guest([m for m in members if m is not member])
        for member in members:
            with self.subTest(duplicate=member.name), self.assertRaisesRegex(ValueError, "duplicate GuestTools"):
                P.check_guest(members + [member])

    def test_guest_modes_and_types(self):
        members = guest_members()
        for i, member in enumerate(members):
            for mode in ((0o644, 0o700, 0o754, 0o4755) if member.mode == 0o755 else (0o755, 0o666)):
                with self.subTest(path=member.name, mode=oct(mode)), self.assertRaisesRegex(ValueError, "mode"):
                    wrong = deepcopy(member)
                    wrong.mode = mode
                    P.check_guest(members[:i] + [wrong] + members[i + 1:])
        for field, value in (("type", tarfile.SYMTYPE), ("type", tarfile.LNKTYPE), ("type", tarfile.DIRTYPE),
                             ("size", 0), ("sparse", [(0, 1)])):
            members = guest_members()
            setattr(members[-1], field, value)
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "invalid GuestTools"):
                P.check_guest(members)

    def test_guest_unlisted(self):
        members = guest_members()
        for name in ("Library/VirtualMac/VirtualMacGamepadReceiver", "Library/VirtualMac/Gamepad/guest-gamepad-send",
                     "Library/VirtualMac/opengl-renderer.arm64", "Library/../tmp/extra", "/Library/extra",
                     members[-1].name.lower(), "./" + members[-1].name, members[-1].name.replace("/", "\\")):
            wrong = deepcopy(members[-1])
            wrong.name = name
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "invalid GuestTools"):
                P.check_guest(members + [wrong])


class PayloadTests(unittest.TestCase):
    def check_sample(self, changes=None, *, client_libs=ADAPTERS, vmm_source=None):
        release, files = samples(client_libs)
        files.update(changes or {})
        # Supply tar member metadata without building even a temporary archive.
        with patch.object(tarfile, "open", return_value=nullcontext(guest_members())):
            P.check_inputs(PLAN, release, LAYOUT, files.__getitem__, vmm_source=vmm_source)

    def test_complete(self):
        self.assertEqual((len(RELEASE), len(PLAN)), (91, 73))
        self.check_sample()
        with self.assertRaisesRegex(ValueError, "re-export list.*InstallationCompat"):
            self.check_sample({INSTALL_COMPAT: image(INSTALL_COMPAT, reexports=())})
        with self.assertRaisesRegex(ValueError, "re-export list.*MetalCompat"):
            self.check_sample({METAL: image(METAL, reexports=())})
        with self.assertRaisesRegex(ValueError, "re-export list.*LaunchServicesCompat"):
            self.check_sample({HOOK: image(HOOK, reexports=())})
        with self.assertRaisesRegex(ValueError, "re-export list.*CoreServicesCompat"):
            path = P.INSTALL + "CoreServicesCompat.dylib"
            self.check_sample({path: image(path, reexports=(CORE_SERVICES,))})

    def test_xpc_evidence_and_rules(self):
        for path, rule, size, digest in (
                (VMM_INFO, "deb-vmm-plist", "1787", "901e322e8b3be395f0becaa76ceea561945cb86a76c4c20e86d056846c7c27ee"),
                (INSTALL_INFO, "deb-file", "1697", "cfedb1c7a8a348fef940b441bd2458b05a948ff11fd5038e19073fb2f0731638")):
            source = "var/root/VirtualMac/" + path
            self.assertEqual(PLAN[path], P.Entry(rule, source, path))
            self.assertEqual((RELEASE[source]["bytes"], RELEASE[source]["sha256"]), (size, digest))
            for wrong in {"deb-review-plist", "deb-file", "deb-vmm-plist"} - {rule}:
                with self.subTest(path=path, rule=wrong), self.assertRaisesRegex(ValueError, "unapproved"):
                    P.check_manifest([r._replace(rule=wrong) if r.app_path == path else r for r in ROWS], EXPECTED)
        paths = {"VMM": "payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine",
                 "INSTALLATION": "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation"}
        hook = (P.ROOT / "VirtualMac/vz/host/vzxpchook.m").read_text(encoding="utf-8")
        P.check_xpc_plan(PLAN, paths, hook)
        with self.assertRaisesRegex(ValueError, "executable mapping"):
            P.check_xpc_plan(PLAN, {"VMM": paths["INSTALLATION"], "INSTALLATION": paths["VMM"]}, hook)
        with self.assertRaisesRegex(ValueError, "executable mapping"):
            P.check_xpc_plan(PLAN, paths, hook.replace(VMM["CFBundleExecutable"], "other"))

    def test_vmm_source_and_final(self):
        self.check_sample(vmm_source=VMM_RAW)  # Binary final, XML source.
        with_tags = dict(VMM, DTPlatformName="iphoneos", DTPlatformVersion="16.2", DTSDKName="iphoneos16.2")
        self.check_sample({VMM_INFO: plistlib.dumps(with_tags)}, vmm_source=VMM_RAW)
        # Even matching the original digest is a failure at the final location.
        with self.assertRaisesRegex(ValueError, "original MacOSX"):
            self.check_sample({VMM_INFO: VMM_RAW})
        with self.assertRaisesRegex(ValueError, "CFBundleSupportedPlatforms"):
            self.check_sample({VMM_INFO: plistlib.dumps(MAC_VMM, fmt=plistlib.FMT_BINARY)})
        for original, reason in ((VMM_RAW[:-1], "length"), (VMM_RAW.replace(b"13.2", b"13.3"), "SHA-256")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.check_sample(vmm_source=original)
        for key in ("NSMicrophoneUsageDescription", "XPCService"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "non-platform"):
                self.check_sample({VMM_INFO: plistlib.dumps({k: v for k, v in VMM.items() if k != key})},
                                  vmm_source=VMM_RAW)

    def test_vmm_required_fields(self):
        for key, wrong in {
            "CFBundleExecutable": ["com.apple.Virtualization.Installation", VMM["CFBundleExecutable"] + ".ipados16"],
            "CFBundleIdentifier": ["com.apple.Virtualization.Installation", "com.apple.virtualization.virtualmachine"],
            "CFBundleVersion": ["104.7.2", "1.2.4", 104],
            "CFBundleSupportedPlatforms": [["MacOSX"], ["iPhoneOS", "MacOSX"], ["iPhoneSimulator"], "iPhoneOS"],
            "MinimumOSVersion": ["14.5", "16.3", "16.2.0", 16.2],
        }.items():
            for value in [None, *wrong]:
                fields = dict(VMM)
                if value is None:
                    del fields[key]
                else:
                    fields[key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, key):
                    self.check_sample({VMM_INFO: plistlib.dumps(fields)})

    def test_vmm_stale_platform_fields(self):
        for key, value in (("LSMinimumSystemVersion", "13.2"), ("LSMinimumSystemVersionByArchitecture", {}),
                           ("DTPlatformName", "macosx"), ("DTPlatformVersion", "13.2"),
                           ("DTSDKName", "macosx13.2.internal"), ("MinimumOSVersion~ipad", "14.5"),
                           ("CFBundleIdentifier-iphoneos", "other")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                self.check_sample({VMM_INFO: plistlib.dumps({**VMM, key: value})})

    def test_vmm_invalid_plist(self):
        duplicate = plistlib.dumps(VMM).replace(b"<key>MinimumOSVersion</key>",
                                               b"<key>MinimumOSVersion</key><string>14.5</string>"
                                               b"<key>MinimumOSVersion</key>")
        for data, reason in ((duplicate, "duplicate"), (plistlib.dumps([VMM]), "dictionary"),
                             (b"bad", "invalid"), (plistlib.dumps(VMM)[:-10], "invalid")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.check_sample({VMM_INFO: data})

    def test_installation_plist_stays_pinned(self):
        for data in (INSTALL_RAW.replace(b"14.5", b"16.2"), plistlib.dumps(VMM)):
            with self.assertRaisesRegex(ValueError, "SHA-256|length"):
                self.check_sample({INSTALL_INFO: data})
        with self.assertRaisesRegex(ValueError, "CFBundleExecutable"):
            self.check_sample({VMM_INFO: INSTALL_RAW})

    def test_missing_each_input(self):
        for path in PLAN:
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "missing input"):
                partial = dict(LAYOUT)
                del partial[path]
                P.check_inputs(PLAN, RELEASE, partial, self.fail)

    def test_manifest(self):
        for rows, reason in ((ROWS[:-1], "missing"), (ROWS + [ROWS[0]], "duplicate"),
                             ([ROWS[0]._replace(app_path="../outside")] + ROWS[1:], "unapproved")):
            with self.assertRaisesRegex(ValueError, reason):
                P.check_manifest(rows, EXPECTED)
        for item in ROWS:
            if item.rule in ("deb-xpc16", "deb-reroute16"):
                for suffix in (".ipados14", ".ipados15", ".ipados15-auth", ""):
                    wrong = item._replace(source=item.source.removesuffix(".ipados16") + suffix)
                    with self.subTest(source=wrong.source), self.assertRaisesRegex(ValueError, "unapproved"):
                        P.check_manifest([wrong if r == item else r for r in ROWS], EXPECTED)
            if item.rule.startswith("exclude-"):
                wrong = item._replace(rule="deb-file", app_path=RELEASE[item.source]["app_path"])
                with self.subTest(source=item.source), self.assertRaisesRegex(ValueError, "unapproved"):
                    P.check_manifest([wrong if r == item else r for r in ROWS], EXPECTED)

    def test_unlisted(self):
        for path in ("install/install-macos", "Install/start-install.sh", "Library/LaunchDaemons/x",
                     "payload/Frameworks/LibCxx.dylib", HOOK + ".ipados16",
                     P.CLIENT + ".ipados15", P.AUDIT["CLIENT"] + "Resources/usbmuxd",
                     P.AUDIT["CLIENT"] + "Resources/MobileDeviceUpdater.app/Info.plist"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "unexpected input"):
                P.check_layout(PLAN, {**LAYOUT, path: None})

    def test_links(self):
        current = "payload/Frameworks/Virtualization.framework/Versions/Current"
        for target in ("/tmp/A", "../../../../../../A", "A/../A", r"C:\A", "Current", "B", None):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "link"):
                P.check_inputs(PLAN, RELEASE, {**LAYOUT, current: target}, self.fail)
        for path in (HOOK, P.CLIENT):
            with self.assertRaisesRegex(ValueError, "unsafe symlink"):
                P.check_inputs(PLAN, RELEASE, {**LAYOUT, path: "/tmp/file"}, self.fail)

    def test_no_directory_traversal(self):
        root = Path("sample")
        metadata = [SimpleNamespace(st_mode=stat.S_IFDIR), SimpleNamespace(st_mode=stat.S_IFLNK)]
        with patch.object(Path, "lstat", side_effect=metadata), \
                patch.object(Path, "iterdir", return_value=[root / "payload"]) as listing:
            with self.assertRaisesRegex(ValueError, "symlink replaces input directory"):
                P.scan_tree(root, PLAN)
            listing.assert_called_once()

    def test_legacy_libraries(self):
        for item in ROWS:
            if item.rule != "exclude-rebuild":
                continue
            row = RELEASE[item.source]
            if row["uuid"] != "-":
                path = row["app_path"]
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "old release UUID"):
                    self.check_sample({path: image(path, row["uuid"])})
        for data, reason in ((image(HOOK) + b"/var/jb", "legacy runtime"),
                             (image(HOOK, minimum=0x0E0500), "iOS 16.2"),
                             (image(HOOK).replace(b"VZ_RUN_ROOT", b"VZ_OLD_ROOT"), "runtime marker"),
                             (image("MetalCompat.dylib"), "install name")):
            with self.assertRaisesRegex(ValueError, reason):
                self.check_sample({HOOK: data})
        with self.assertRaisesRegex(ValueError, "inconsistent copies"):
            self.check_sample({"Install/VZHostCompat.dylib": image("VZHostCompat.dylib") + b"changed"})

    def test_restore_products(self):
        for name, paths in ADAPTERS.items():
            path = P.INSTALL + name + ".dylib"
            with self.subTest(name=name):
                wrong_arch = bytearray(image(path))
                struct.pack_into("<I", wrong_arch, 8, 0)
                with self.assertRaisesRegex(ValueError, "architecture"):
                    self.check_sample({path: bytes(wrong_arch)})
                other = next(target for target in ADAPTERS if target != name)
                with self.assertRaisesRegex(ValueError, "install name"):
                    self.check_sample({path: image(other + ".dylib")})
                for exports in ([("/wrong",), (), paths * 2] if paths else [("/wrong",)]):
                    with self.assertRaisesRegex(ValueError, "re-export list"):
                        self.check_sample({path: image(path, reexports=exports)})
                with self.assertRaisesRegex(ValueError, "MobileDevice dependency"):
                    self.check_sample(client_libs=[n for n in ADAPTERS if n != name])

    def test_restore_old_hashes(self):
        for name in ADAPTERS:
            path = P.INSTALL + name + ".dylib"
            release, files = samples()
            release["var/root/VirtualMac/" + path]["sha256"] = sha256(files[path]).hexdigest()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "old release product"):
                P.check_inputs(PLAN, release, LAYOUT, files.__getitem__)

    def test_routing(self):
        client = samples()[1][P.CLIENT]
        for invalid in (P.original_client(client), client.replace(b"./mux.sock", b"./usb.sock"),
                        client + b"/private/var/run/usbmuxd", client + b"./mux.sock\0",
                        client.replace(b"./mux.sock", b"../mux.sock"), client.replace(b"tail", b"fake")):
            with self.subTest(sample=invalid[-35:]), self.assertRaisesRegex(ValueError, "USBMux|length|SHA-256"):
                self.check_sample({P.CLIENT: invalid})
        mux = "Install/install-usbmuxd"
        with self.assertRaisesRegex(ValueError, "runtime marker"):
            self.check_sample({mux: image(mux).replace(b"mux.sock", b"usb.sock")})

    def test_wrong_external_file(self):
        for path, item in PLAN.items():
            if item.rule in ("deb-xpc16", "deb-icon") or path.endswith(".fd"):
                wrong = bytearray(samples()[1][path])
                wrong[-1] ^= 1
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "SHA-256"):
                    self.check_sample({path: bytes(wrong)})


if __name__ == "__main__":
    unittest.main()
