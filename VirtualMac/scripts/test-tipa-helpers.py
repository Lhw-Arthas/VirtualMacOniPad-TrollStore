#!/usr/bin/env python3
"""Exercise TIPA selection and audit rules using in-memory metadata only."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import plistlib
import runpy
import stat
import struct
import tarfile
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, MagicMock, patch

import tipa_inputs as inputs
import tipa_sign as signing


ROOT = Path(__file__).resolve().parents[2]
PLAN = inputs.checked_plan()
EVIDENCE = inputs.payload["evidence"]()
RELEASE = {path: row for path, row in PLAN.items()
           if row.rule not in ("xcode", "deb-icon", "guest-tools")}


def member(source):
    evidence = EVIDENCE[source]
    item = tarfile.TarInfo("./" + source)
    item.size = int(evidence["bytes"])
    if evidence["symlink"] != "-":
        item.type = tarfile.SYMTYPE
        item.linkname = evidence["symlink"]
    return item


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        # Include the excluded aliases, old libraries and old guest archive.
        self.members = {source: member(source) for source in EVIDENCE}

    def select(self):
        return inputs.release_members(PLAN, list(self.members.values()))

    def test_exact_sources(self):
        self.assertEqual(Counter(row.rule for row in PLAN.values()), {
            "deb-file": 34, "deb-link": 15, "deb-xpc16": 2, "deb-vmm-plist": 1,
            "deb-reroute16": 1, "xcode": 14, "deb-icon": 5, "guest-tools": 1,
        })
        selected = self.select()
        self.assertEqual(set(selected), set(RELEASE))
        for path, item in selected.items():
            row = PLAN[path]
            self.assertEqual(item.name.removeprefix("./"), row.source)
            if row.rule in ("deb-xpc16", "deb-reroute16"):
                self.assertEqual(row.source, "var/root/VirtualMac/" + path + ".ipados16")
        self.assertEqual(PLAN["payload/Installation.xpc/Contents/Info.plist"].rule, "deb-file")

    def test_each_required_member_missing(self):
        for path, row in RELEASE.items():
            with self.subTest(path=path):
                item = self.members.pop(row.source)
                with self.assertRaises(ValueError):
                    self.select()
                self.members[row.source] = item

    def test_release_xpc_executable_modes(self):
        # The 1.2.4 VMM lacks execute bits. MobileDevice also ends in .ipados16
        # but is a library, and resources inside an XPC are not processes.
        vmm = inputs.payload["VMM_BINARY"]
        installation = "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation"
        client = inputs.payload["CLIENT"]
        modes = {vmm: 0o644, installation: 0o755, client: 0o644,
                 "payload/Installation.xpc/Contents/Info.plist": 0o644,
                 inputs.payload["HV_BINARY"]: 0o755}
        selected = self.select()
        members = {path: selected[path] for path in modes}
        samples = {}
        evidence = {}
        for path, item in members.items():
            item.mode = modes[path]
            data = b"/var/run/usbmuxd\0" if path == client else path.encode()
            samples[item.name] = data
            evidence[PLAN[path].source] = {"sha256": sha256(data).hexdigest()}

        data_tar = MagicMock()
        archive = data_tar.return_value.__enter__.return_value
        archive.extractfile.side_effect = lambda item: BytesIO(samples[item.name])
        tree = Path("inputs")
        with patch.dict(inputs.os.environ, DEB="fixture.deb"), \
                patch.object(Path, "read_bytes", return_value=b""), \
                patch.dict(inputs.payload["AUDIT"], data_tar=data_tar), \
                patch.dict(inputs.payload, evidence=lambda: evidence), \
                patch.object(inputs, "release_members", return_value=members), \
                patch("builtins.print"), patch.object(inputs, "write_new") as write:
            for original in (0o755, 0o644):
                members[installation].mode = original
                write.reset_mock()
                inputs.release(PLAN, tree)
                self.assertEqual(write.call_count, len(members))
                for dest, data, mode in (call.args for call in write.call_args_list):
                    path = dest.relative_to(tree).as_posix()
                    with self.subTest(path=path, installation_mode=oct(original)):
                        if path in (vmm, installation):
                            self.assertEqual(data, samples[members[path].name])
                            self.assertEqual(mode, 0o755)
                        else:
                            self.assertEqual(mode, modes[path])

    def test_duplicate_with_and_without_dot_prefix(self):
        row = next(row for row in RELEASE.values() if row.rule == "deb-reroute16")
        duplicate = member(row.source)
        duplicate.name = row.source
        with self.assertRaises(ValueError):
            inputs.release_members(PLAN, [*self.members.values(), duplicate])

    def test_reject_substitutions(self):
        for path, row in RELEASE.items():
            item = self.members[row.source]
            if row.rule == "deb-link":
                changes = dict(type=tarfile.REGTYPE, linkname="../A")
            else:
                changes = dict(type=tarfile.LNKTYPE, size=item.size + 1)
            for field, value in changes.items():
                with self.subTest(path=path, field=field):
                    bad = member(row.source)
                    setattr(bad, field, value)
                    self.members[row.source] = bad
                    with self.assertRaises(ValueError):
                        self.select()
                    self.members[row.source] = item


class MetadataTests(unittest.TestCase):
    APP = {"CFBundleIdentifier": "com.mac.virtual", "CFBundleExecutable": "VirtualMac",
           "MinimumOSVersion": "16.2", "UIDeviceFamily": [2]}

    def test_vmm_platform_and_preserved_fields(self):
        original = {
            "CFBundleExecutable": "com.apple.Virtualization.VirtualMachine",
            "CFBundleIdentifier": "com.apple.Virtualization.VirtualMachine",
            "CFBundleVersion": "104.7.1", "CFBundleSupportedPlatforms": ["MacOSX"],
            "LSMinimumSystemVersion": "13.2", "DTPlatformName": "macosx",
            "DTPlatformVersion": "13.2", "DTSDKName": "macosx13.2.internal",
            "XPCService": {"RunLoopType": "dispatch_main", "Flags": [1, True]},
            "NSMicrophoneUsageDescription": "Virtual Mac microphone input",
        }
        for fmt in (plistlib.FMT_XML, plistlib.FMT_BINARY):
            with self.subTest(fmt=fmt):
                data = plistlib.dumps(original, fmt=fmt)
                row = {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                result = inputs.make_vmm(data)
                inputs.payload["check_vmm_plist"](result, row, data)
                final = plistlib.loads(result)
                self.assertEqual(final["MinimumOSVersion"], "16.2")
                self.assertEqual(final["CFBundleSupportedPlatforms"], ["iPhoneOS"])
                self.assertFalse(set(final) & {"LSMinimumSystemVersion", "DTPlatformName",
                                               "DTPlatformVersion", "DTSDKName"})

    def test_app_identity_and_integer_device_family(self):
        inputs.check_app_info(plistlib.dumps(self.APP, fmt=plistlib.FMT_BINARY))
        for key, values in {"CFBundleIdentifier": ["com.mac.other"],
                            "CFBundleExecutable": ["Other"],
                            "MinimumOSVersion": ["14.5", 16.2],
                            "UIDeviceFamily": [[1, 2], [2.0], ["2"], 2]}.items():
            missing = self.APP.copy()
            del missing[key]
            for fields in [missing, *(self.APP | {key: value} for value in values)]:
                with self.subTest(fields=fields), self.assertRaises(ValueError):
                    inputs.check_app_info(plistlib.dumps(fields))

    def test_product_cannot_supply_links_or_external_inputs(self):
        root = Path("Release-iphoneos/VirtualMac.app")
        directory = SimpleNamespace(st_mode=stat.S_IFDIR)
        file = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=1)
        hardlink = SimpleNamespace(st_mode=stat.S_IFREG, st_nlink=2)
        symlink = SimpleNamespace(st_mode=stat.S_IFLNK)
        with patch.object(Path, "iterdir", return_value=[root / "VirtualMac"]), \
                patch.object(Path, "lstat", side_effect=[directory, file]):
            self.assertEqual(inputs.inspect_product(root, PLAN), {"VirtualMac"})
        for path, item in [("VirtualMac", hardlink), ("Install", symlink),
                           ("GuestTools/VirtualMacGuestTools.tar.gz", file),
                           ("payload/VirtualMachine.xpc/Contents/INFO.PLIST", file)]:
            with self.subTest(path=path), patch.object(Path, "iterdir", return_value=[root / path]), \
                    patch.object(Path, "lstat", side_effect=[directory, item]), self.assertRaises(ValueError):
                inputs.inspect_product(root, PLAN)

    def test_partial_input_report_and_app_origins(self):
        for subset in (RELEASE, PLAN):
            actual = {path: None if row.symlink == "-" else row.symlink for path, row in subset.items()}
            with patch.dict(inputs.payload, scan_tree=lambda root, plan: actual), \
                    patch.object(inputs, "describe", return_value={}), patch.object(inputs, "report") as report:
                inputs.record_inputs(PLAN, Path("inputs"))
            filename, data = report.call_args.args
            self.assertEqual(filename, "inputs.json")
            self.assertEqual(data["found"], len(subset))
            self.assertEqual(data["missing"], sorted(PLAN.keys() - subset.keys()))
            self.assertEqual(data["entries"].keys(), PLAN.keys())
            for path, row in PLAN.items():
                if row.rule in ("deb-icon", "xcode"):
                    self.assertEqual(data["entries"][path]["origin"], "Release-iphoneos/VirtualMac.app/" + path)


class LdidLayoutTests(unittest.TestCase):
    # Measured 1.2.4 offsets and lengths. Only the layout is reproduced, with
    # inert bytes in place of symbols, fixups and the old signature.
    LAYOUTS = {
        1: (67288, 1116, 81920, 608, 82528),
        2: (1338728, 77071, 1425408, 1928, 1427344),
        3: (342624, 18944, 376832, 7624, 384464),
        11: (166792, 1954, 180224, 672, 180896),
        12: (446752, 3520, 458752, 3168, 461920),
        13: (502800, 9880, 524288, 6472, 530768),
        14: (4804968, 83747, 4898816, 40336, 4939152),
        15: (102520, 3081, 114688, 2016, 116704),
        16: (102416, 3450, 114688, 2976, 117664),
        17: (1799104, 27137, 1835008, 16336, 1851344),
    }
    LINK, SYM, FIX, SIG = 32, 104, 128, 144

    def fixture(self, index=1):
        strings, size, fix, count, sig = self.LAYOUTS[index]
        start = (strings - 16) & ~16383
        data = bytearray(sig + 32)
        struct.pack_into("<6I", data, 0, 0xFEEDFACF, 0x100000C, 0x80000002, 6, 4, 128)
        struct.pack_into("<II16s4Q", data, self.LINK, 25, 72, b"__LINKEDIT", 0,
                         (len(data) - start + 16383) & ~16383, start, len(data) - start)
        struct.pack_into("<6I", data, self.SYM, 2, 24, strings - 16, 1, strings, size)
        struct.pack_into("<4I", data, self.FIX, 0x80000034, 16, fix, count)
        struct.pack_into("<4I", data, self.SIG, 29, 16, sig, 32)
        data[strings:strings + size] = b"\0" + b"s" * (size - 2) + b"\0"
        data[fix:fix + count] = (bytes(range(256)) * (count // 256 + 1))[:count]
        data[sig:] = b"X" * 32
        return bytes(data)

    def app(self, path, data):
        app = MagicMock()
        binary = app.__truediv__.return_value
        binary.name = Path(path).name
        binary.resolve.return_value = binary
        binary.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_nlink=1)
        binary.read_bytes.return_value = data
        return app, binary

    def test_ldid_string_table_boundary(self):
        libraries = {path: EVIDENCE[row.source]["sha256"] for path, row in RELEASE.items()
                     if row.rule == "deb-file" and EVIDENCE[row.source]["uuid"] != "-"}
        self.assertEqual(signing.RELEASE_LIBRARIES, libraries)
        self.assertEqual({signing.ORDER[i - 1] for i in self.LAYOUTS}, libraries.keys())
        for index, (strings, size, fix, count, old) in self.LAYOUTS.items():
            path = signing.ORDER[index - 1]
            original = self.fixture(index)
            app, binary = self.app(path, original)
            item = {}
            with self.subTest(path=path), patch.object(signing.subprocess, "run") as run, \
                    patch.dict(signing.RELEASE_LIBRARIES, {path: sha256(original).hexdigest()}):
                self.assertGreater(old - strings - size, 16)
                signing.process(app, "sign", index, path, item)
                run.assert_called_once_with(["ldid", "-Cadhoc", "-I" + binary.name, "-S", binary],
                                            check=True)
                binary.write_bytes.assert_called_once()
                prepared, = binary.write_bytes.call_args.args
                start, length = struct.unpack_from("<II", prepared, self.SYM + 16)
                signature, extent = struct.unpack_from("<II", prepared, self.SIG + 8)
                self.assertEqual((start, length), (old, size))
                self.assertEqual(prepared[start:start + length], original[strings:strings + size])
                self.assertIn(signature - start - length, range(16))
                self.assertEqual(signature % 16, 0)
                self.assertFalse(any(prepared[start + length:signature]))
                self.assertEqual(prepared[signature:], original[old:])
                self.assertEqual(signature + extent, len(prepared))
                vm, base, file_size = struct.unpack_from("<3Q", prepared, self.LINK + 32)
                self.assertEqual(base + file_size, len(prepared))
                self.assertEqual(vm, (file_size + 16383) // 16384 * 16384)
                self.assertEqual(prepared[self.FIX:self.SIG], original[self.FIX:self.SIG])
                self.assertEqual(prepared[base:old], original[base:old])
                self.assertEqual(item["ldid_layout"]["fixups_sha256"],
                                 sha256(original[fix:fix + count]).hexdigest())

    def test_unaffected_release_and_xcode_inputs(self):
        for i, path in enumerate(signing.ORDER, 1):
            if i in self.LAYOUTS:
                continue
            with self.subTest(path=path), patch.object(signing.subprocess, "run") as run:
                app, binary = self.app(path, b"untouched")
                item = {}
                signing.process(app, "sign", i, path, item)
                binary.write_bytes.assert_not_called()
                self.assertNotIn("ldid_layout", item)
                profile = signing.ENTITLEMENTS.get(path)
                identifier = "com.mac.virtual" if path == "VirtualMac" else binary.name
                run.assert_called_once_with(["ldid", "-Cadhoc", "-I" + identifier,
                                             "-S" + str(profile) if profile else "-S", binary],
                                            check=True)

    def test_reject_unpinned_input_before_write(self):
        path = signing.ORDER[0]
        app, binary = self.app(path, self.fixture())
        with patch.object(signing.subprocess, "run") as run, self.assertRaisesRegex(ValueError, "SHA-256"):
            signing.process(app, "sign", 1, path, {})
        binary.write_bytes.assert_not_called()
        run.assert_not_called()

    def test_ldid_failure_stops_at_first_library_and_keeps_report(self):
        path = signing.ORDER[0]
        original = self.fixture()
        app, binary = self.app(path, original)

        def fail(command, *, check):
            self.assertTrue(check)
            binary.write_bytes.assert_called_once()
            raise signing.subprocess.CalledProcessError(1, command)

        with patch.dict(signing.RELEASE_LIBRARIES, {path: sha256(original).hexdigest()}), \
                patch.dict(signing.os.environ, APP="app", LOGS="logs"), \
                patch.object(signing.sys, "argv", ["tipa_sign.py", "sign"]), \
                patch.object(Path, "resolve", return_value=app), patch("builtins.print"), \
                patch.object(Path, "write_text") as write, \
                patch.object(signing.subprocess, "run", side_effect=fail) as run, \
                self.assertRaisesRegex(SystemExit, "sign failed for"):
            signing.main()
        run.assert_called_once()
        write.assert_called_once()
        report = json.loads(write.call_args.args[0])
        self.assertEqual((report["completed"], report["total"]), (0, 27))
        first, = report["items"]
        self.assertEqual(first["path"], path)
        self.assertIn("ldid_layout", first)
        self.assertIn("ldid", first["error"])

    def test_reject_malformed_linkedit(self):
        path = signing.ORDER[0]
        strings, size, fix, count, old = self.LAYOUTS[1]
        for offset, value in [(12, 2), (self.SYM, 0), (self.FIX, 0x1D), (self.FIX + 4, 8),
                              (self.LINK + 48, old), (self.SYM + 16, 32), (self.SYM + 20, 0),
                              (self.FIX + 8, strings + size - 1), (self.FIX + 12, count + 1),
                              (self.FIX + 12, 0), (self.SIG + 8, fix), (self.SIG + 12, 0),
                              (strings + size, 1)]:
            data = bytearray(self.fixture())
            struct.pack_into("<I", data, offset, value)
            with self.subTest(offset=offset, value=value), \
                    patch.dict(signing.RELEASE_LIBRARIES, {path: sha256(data).hexdigest()}), \
                    self.assertRaises(ValueError):
                signing.ldid_library(path, bytes(data), {})

    def test_layout_audit_uses_original_even_if_signature_checks_pass(self):
        path = signing.ORDER[0]
        original = self.fixture()
        strings, size, fix, count, old = self.LAYOUTS[1]
        # Model only the length change. No executable or new signature is generated.
        with patch.dict(signing.RELEASE_LIBRARIES, {path: sha256(original).hexdigest()}), \
                patch.dict(signing.os.environ, TREE="inputs"), \
                patch.object(Path, "read_bytes", return_value=original), \
                patch.object(signing.subprocess, "run") as run:
            data = signing.ldid_library(path, original, {}, signature=b"Y" * 16384)
            app, binary = self.app(path, data)
            with self.assertRaises(ValueError):
                signing.process(app, "audit", 1, path, {})
            run.assert_not_called()
            checked = dict(offset=len(data) - 16384, directories=[dict(identifier=binary.name)])
            with patch.object(signing, "check_signature", return_value=checked) as check:
                run.return_value.stdout = b""
                signing.process(app, "audit", 1, path, {})
                check.assert_called_once_with(data, {}, ANY)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args_list[0].args[0], ["ldid", "-e", binary])
                self.assertEqual(run.call_args_list[1].args[0],
                                 [signing.sys.executable, signing.SCRIPTS / "audit-entitlements.py",
                                  "-", binary])
                run.reset_mock()
                for offset in (self.FIX + 8, strings, strings + size, fix, fix + count - 1,
                               old, old + size, self.LINK + 32, self.SIG + 8):
                    bad = bytearray(data)
                    bad[offset] ^= 1
                    binary.read_bytes.return_value = bytes(bad)
                    with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "release layout"):
                        signing.process(app, "audit", 1, path, {})
                run.assert_not_called()


class PermissionTests(unittest.TestCase):
    def test_signing_inventory_and_process_profiles(self):
        expected = {path for path, row in PLAN.items()
                    if row.rule == "xcode" or EVIDENCE.get(row.source, {}).get("uuid", "-") != "-"}
        self.assertEqual(len(signing.ORDER), 27)
        self.assertEqual(set(signing.ORDER), expected)
        generator = runpy.run_path(str(ROOT / "VirtualMac/scripts/generate-xcode-project.py"))
        profiles = {path: ROOT / config for path, config in generator["PROCESS_ENTITLEMENTS"].items()}
        self.assertEqual(signing.ENTITLEMENTS, profiles)
        processes = list(signing.ORDER[-6:])
        self.assertEqual(processes, [
            "payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine",
            "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation",
            "Install/install-usbmuxd", "Install/install-macos", "Install/install-launcher", "VirtualMac",
        ])
        self.assertEqual(set(profiles), set(processes))
        actual = [signing.parse_entitlements(profiles[path].read_bytes()) for path in processes]
        self.assertEqual(list(map(len, actual)), [27, 12, 2, 8, 3, 15])

    def test_profile_mismatches(self):
        for path, config in signing.ENTITLEMENTS.items():
            expected = signing.parse_entitlements(config.read_bytes())
            signing.check_entitlements(expected, dict(reversed(list(expected.items()))))
            for key in expected:
                with self.subTest(path=path, missing=key), self.assertRaises(ValueError):
                    signing.check_entitlements(expected, {k: v for k, v in expected.items() if k != key})
            with self.subTest(path=path, extra=True), self.assertRaises(ValueError):
                signing.check_entitlements(expected, {**expected, "extra": True})
        template = plistlib.loads((ROOT / "app.entitlements").read_bytes())
        host = signing.parse_entitlements(signing.ENTITLEMENTS["VirtualMac"].read_bytes())
        with self.assertRaises(ValueError):
            signing.check_entitlements(host, template)
        with self.assertRaises(ValueError):
            signing.check_entitlements({}, template)

    def test_type_sensitive_nested_comparison(self):
        for left, right in [(True, 1), (False, 0), (1, 1.0), ("1", 1),
                            (["a", "b"], ["b", "a"]), (["a"], ["a", "a"])]:
            with self.subTest(left=left, right=right), self.assertRaises(ValueError):
                signing.check_entitlements({"outer": [{"value": left}]},
                                           {"outer": [{"value": right}]})

    def test_failed_audit_retains_key_differences(self):
        report = {}
        with self.assertRaises(ValueError):
            signing.check_entitlements({"a": True, "b": False}, {"b": 0, "c": True}, report)
        self.assertEqual(report["missing"], ["a"])
        self.assertEqual(report["changed"], ["b"])
        self.assertEqual(report["extra"], ["c"])
        self.assertEqual(report["actual_keys"], ["b", "c"])

    def test_duplicate_or_invalid_entitlements(self):
        for doc in ({"a": True, "b": False}, {"nested": [{"a": True, "b": False}]}):
            data = plistlib.dumps(doc).replace(b"<key>b</key>", b"<key>a</key>")
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                signing.parse_entitlements(data)
        for bad in (b"", b" ", plistlib.dumps([])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                signing.parse_entitlements(bad)

    def test_der_and_xml_must_agree(self):
        record = bytes.fromhex("30 06 0c 01 61 01 01 01")  # a = true
        fields = b"\x31\x08" + record
        signing.check_der(fields, {"a": True})
        for expected in ({}, {"a": False}, {"b": True}, {"a": 1}, {"a": True, "b": True}):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                signing.check_der(fields, expected)
        for malformed in (fields[:-1], fields + b"\0", b"\x31\x10" + record * 2):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                signing.check_der(malformed, {"a": True})


class SignatureTests(unittest.TestCase):
    # Fixed fixture: header and one command, no segments, code or entry point.
    # The final 32 bytes are a precomputed checksum of the first 48 bytes.
    FIELDS = bytes.fromhex(
        "cffaedfe 0c000001 02000000 06000000 01000000 10000000 00000000 00000000 "
        "1d000000 10000000 30000000 62000000 "
        "fade0cc0 00000062 00000001 00000000 00000014 "
        "fade0c02 0000004e 00020001 00000002 0000002e 0000002c 00000000 00000001 "
        "00000030 2002000c 00000000 6100 "
        "d1ef57526257430e93c5925fc2efe1100c630aa5fd79d84127023d2b0a934b02")

    def test_library_requires_signature_even_without_entitlements(self):
        signing.check_signature(self.FIELDS, {})
        for missing in (b"", self.FIELDS[:32], self.FIELDS[:48], self.FIELDS[:-1],
                        self.FIELDS[:32] + bytes(16) + self.FIELDS[48:]):
            with self.subTest(size=len(missing)), self.assertRaises(ValueError):
                signing.check_signature(missing, {})

    def test_signature_corruption(self):
        # Command offset/size, superblob magic/count/index, directory magic and page hash.
        for offset in (40, 44, 48, 56, 64, 68, 114):
            data = bytearray(self.FIELDS)
            data[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                signing.check_signature(bytes(data), {})

    def test_process_missing_embedded_profile(self):
        header = bytearray(self.FIELDS)
        struct.pack_into("<I", header, 12, 2)
        header[-32:] = bytes.fromhex("2ea2bcbdf884374533679146f7d3bf2cf630a690aeec8945cb71aed4838b7959")
        with self.assertRaises(ValueError):
            signing.check_signature(bytes(header), {"a": True})


if __name__ == "__main__":
    unittest.main()
