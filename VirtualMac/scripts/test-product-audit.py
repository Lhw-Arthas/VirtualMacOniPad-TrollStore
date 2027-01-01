#!/usr/bin/env python3
"""Synthetic unsigned products, in memory only. No executable code or build tools."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import csv
from hashlib import sha256
import io
from itertools import product
import json
from pathlib import Path
import runpy
import stat
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

SCRIPTS = Path(__file__).resolve().parent
A = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "audit-products.py")))
FIX = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "test-payload.py")))
PLAN = A.inventory()
APP = "VirtualMac.app/"
IOKIT = "/System/Library/Frameworks/IOKit.framework/IOKit"
VERSIONED = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
IO_PATHS = (IOKIT, VERSIONED)
IO_TARGETS = {"InstallationCompat": FIX.INSTALL_COMPAT, "LaunchServicesCompat": FIX.HOOK}
REEXPORTS = {"InstallationCompat": FIX.DA_INSTALL, "LaunchServicesCompat": FIX.CORE_SERVICES}
LOAD, REEXPORT = 0xC, 0x8000001F
LOAD_IOKIT = FIX.dylib_command(LOAD, IOKIT)
LOAD_NAMES = {
    LOAD: "LC_LOAD_DYLIB", 0x80000018: "LC_LOAD_WEAK_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB",
    0x80000023: "LC_LOAD_UPWARD_DYLIB", REEXPORT: "LC_REEXPORT_DYLIB",
}
FOUNDATION = "/System/Library/Frameworks/Foundation.framework/Foundation"
LIBSYSTEM = "/usr/lib/libSystem.B.dylib"
IO_ERROR = f"expected exactly one LC_LOAD_DYLIB for {IOKIT} or {VERSIONED}"


def change(data, offset, value):
    return data[:offset] + struct.pack("<I", value) + data[offset + 4:]


def commands(data, append=b"", remove=()):
    blocks = [b for cmd, b in A.P.load_commands("fixture", data) if cmd not in remove]
    if append:
        blocks.append(append)
    end = 32 + struct.unpack_from("<I", data, 20)[0]
    header = change(change(data[:32], 16, len(blocks)), 20, sum(map(len, blocks)))
    return header + b"".join(blocks) + data[end:]


def sample_files():
    files = {}
    for path, entry in FIX.PLAN.items():
        if entry.rule != "xcode":
            continue
        data = FIX.image(path)
        if path.endswith(".dylib"):
            data = change(data, 8, 0x80000002)  # arm64e ABI capability bits
        if entry.source in IO_TARGETS:
            data = commands(data, LOAD_IOKIT)
        files[APP + path] = data
        files[PLAN.products[entry.source]] = data
    return files


FILES = sample_files()


def run_cli(files):
    output, errors = io.StringIO(), io.StringIO()
    with patch.object(sys, "argv", ["audit-products.py", "--products", "Release-iphoneos"]), \
            patch.dict(A.main.__globals__, read_product=lambda root, path: files[path]), \
            redirect_stdout(output), redirect_stderr(errors):
        status = A.main()
    return status, json.loads(output.getvalue()), errors.getvalue()


def replace_loads(target, loads):
    data = commands(FILES[PLAN.products[target]], remove=(LOAD,))
    for cmd, name in loads:
        data = commands(data, FIX.dylib_command(cmd, name))
    return data


def iokit_image(target, path, *, swap=False):
    # Model the reported dependency order. Compute ordinals from the whole list,
    # including the re-export, without assuming a fixed IOKit ordinal.
    core = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
    if target == "InstallationCompat":
        loads = [core, path, FOUNDATION]
    else:
        loads = ["/System/Library/Frameworks/AVFAudio.framework/AVFAudio", core, FOUNDATION,
                 path, "/System/Library/Frameworks/Metal.framework/Metal"]
    loads.extend(["/usr/lib/libobjc.A.dylib", LIBSYSTEM])
    if swap:
        loads[-2:] = reversed(loads[-2:])
    data = replace_loads(target, [(LOAD, name) for name in loads])
    return data, [REEXPORTS[target], *loads]


def with_imports(data, libraries, records, *, twolevel=True):
    """Append an LC_SYMTAB with one external undefined nlist_64 per record, in order."""
    ordinals = {name: i for i, name in enumerate(libraries, 1)}
    ordinals.update({"self": 0, "dynamic_lookup": 0xFE, "executable": 0xFF})
    strings, table = bytearray(b"\0"), bytearray()
    for name, library, weak in records:
        desc = (ordinals[library] << 8) | (0x40 if weak else 0)
        table.extend(struct.pack("<IBBHQ", len(strings), 1, 0, desc, 0))
        strings.extend(name.encode() + b"\0")
    start = len(data) + 24
    block = struct.pack("<6I", 2, 24, start, len(records), start + len(table), len(strings))
    return commands(change(data, 24, 0x80 if twolevel else 0), block) + table + strings


def symbols(data):
    # One ordinary weak import via ordinal 2, one dynamic lookup, one defined
    # external and one local symbol. Include a real LC_BUILD_VERSION tool slot.
    data = commands(data, struct.pack("<8I", 0x32, 32, 2, 0x100200, 0x1A0500, 1, 3, 1), (0x32,))
    strings = b"\0_IOServiceMatching\0_missing\0_local\0"
    table = b"".join(struct.pack("<IBBHQ", strings.index(name), kind, 0, desc, 0)
                     for name, kind, desc in ((b"_IO", 1, 0x240), (b"_missing", 1, 0xFE00),
                                              (b"_local", 0xF, 0), (b"_local", 0, 0)))
    start = len(data) + 24
    symtab = struct.pack("<6I", 2, 24, start, 4, start + len(table), len(strings))
    return commands(change(data, 24, 0x80), symtab) + table + strings


class ProductAuditTests(unittest.TestCase):
    def reject(self, path, data, message):
        result = A.audit(PLAN, {**FILES, path: data}.__getitem__)
        self.assertFalse(result["ok"])
        self.assertIn(message, "\n".join(result["errors"]))

    def test_complete_report(self):
        reads = []
        result = A.audit(PLAN, lambda p: reads.append(p) or FILES[p])
        self.assertTrue(result["ok"], result["errors"])
        self.assertTrue(result["vz_host_copies_identical"])
        self.assertEqual(len(reads), 26)  # app executable has both roles
        self.assertCountEqual(reads, FILES.keys())
        self.assertEqual(len(result["products"]), 13)
        self.assertEqual(len(result["destinations"]), 14)
        self.assertEqual({t for t, r in result["products"].items() if r["dynamic_lookup_configured"]},
                         {"VirtualMac", "VZHostCompat", *IO_TARGETS})
        self.assertEqual(len(set().union(*(set(r.get("iokit_symbol_libraries", {}))
                                           for r in result["products"].values()))), 29)
        for row in [*result["products"].values(), *result["destinations"].values()]:
            path = row["path"]
            with self.subTest(path=path):
                self.assertEqual(row["sha256"], sha256(FILES[path]).hexdigest())
                self.assertEqual(row["uuid"], str(uuid.UUID(bytes=FILES[path][40:56])).upper())
                self.assertEqual((row["platform"], row["minimum_os"]), (2, "16.2"))
                lib = path.endswith(".dylib")
                self.assertEqual(row["architecture"], "arm64e" if lib else "arm64")
                self.assertEqual(row["install_name"], "@rpath/" + Path(path).name if lib else None)
                self.assertIsNone(row["undefined_symbols"])
                self.assertEqual(bool(row["iokit_dependencies"]), row["target"] in IO_TARGETS)
        self.assertEqual(sum(bool(r["reexports"]) for r in result["products"].values()), 6)

    def test_every_missing_empty_or_damaged_file(self):
        for path in FILES:
            with self.subTest(path=path):
                def read(p):
                    if p == path:
                        raise FileNotFoundError("missing")
                    return FILES[p]

                bad = A.audit(PLAN, read)
                self.assertFalse(bad["ok"])
                self.assertIn(path + ": missing", bad["errors"])
                self.assertEqual(len(bad["destinations"]), 14)
                self.reject(path, b"", "truncated")
                for off, value, error in ((4, 7, "architecture"), (8, 0x10002, "architecture"),
                                          (12, 1, "Mach-O type"), (64, 7, "platform"), (68, 0x100201, "minimum")):
                    self.reject(path, change(FILES[path], off, value), error)

    def test_malformed_and_duplicate_commands(self):
        p = "install-launcher"
        d = FILES[p]
        for bad, reason in ((change(d, 0, 0xCAFEBABE), "thin"), (change(d, 16, 5), "missing load"),
                            (change(d, 20, 0xFFFFFFFF), "truncated"), (change(d, 36, 7), "length"),
                            (change(d, 20, 63), "length"), (change(d, 76, 4), "tool count"),
                            (commands(d, remove=(0x1B,)) + d[32:56], "LC_UUID"),
                            (commands(d, remove=(0x32,)), "LC_BUILD_VERSION"),
                            (commands(d, d[32:56]), "duplicate"), (commands(d, d[56:80]), "duplicate"),
                            (d[:40] + bytes(16) + d[56:], "zero"),
                            (commands(d, FIX.dylib_command(0xD, "@rpath/fake")), "LC_ID_DYLIB"),
                            (commands(d, FIX.dylib_command(0x8000001F, IOKIT)), "re-exports")):
            with self.subTest(reason=reason):
                self.reject(p, bad, reason)

    def test_release_or_cross_target_substitution(self):
        p = "install-macos"
        d = FILES[p]
        old = next(s for s in PLAN.old_uuids if s != "-")
        self.reject(p, d[:40] + uuid.UUID(old).bytes + d[56:], "old release UUID")
        self.reject(p, FILES["install-launcher"], "share sha256")
        self.reject(p, FILES["install-launcher"] + b"x", "share uuid")
        self.reject(APP + "Install/install-macos", change(d, 40, 0), "uuid differs")
        self.reject(APP + "Install/install-macos", commands(d, FIX.dylib_command(0xC, "/other")),
                    "dependencies differ")

    def test_hash_and_conflicting_version_evidence(self):
        p = "install-launcher"
        d = FILES[p]
        with patch.object(PLAN, "old_hashes", {sha256(d).hexdigest()}):
            result = A.audit(PLAN, FILES.__getitem__)
            self.assertFalse(result["ok"])
            self.assertEqual(result["errors"], [p + ": old release SHA-256",
                                                APP + "Install/" + p + ": old release SHA-256"])
        for cmd in (0x24, 0x25, 0x2F, 0x30):
            legacy = struct.pack("<4I", cmd, 16, 0x0E0500, 0x0E0500)
            self.reject(p, commands(d, legacy), "legacy minimum version")
        copy = APP + FIX.HOOK
        self.reject(copy, change(FILES[copy], 8, 2), "cpu_subtype differs")

    def test_each_library_id_and_reexport(self):
        for p, d in FILES.items():
            if not p.endswith(".dylib"):
                continue
            with self.subTest(path=p):
                blocks = dict(A.P.load_commands(p, d))
                self.reject(p, commands(d, remove=(13,)), "LC_ID_DYLIB")
                self.reject(p, commands(d, blocks[13]), "duplicate")
                self.reject(p, d.replace(b"@rpath/", b"@other/"), "LC_ID_DYLIB")
                reexport = blocks.get(0x8000001F)
                if reexport:
                    self.reject(p, commands(d, remove=(0x8000001F,)), "re-exports")
                    self.reject(p, d.replace(reexport, reexport.replace(b"/System", b"/system")), "re-exports")
                    for cmd in (0xC, 0x80000018):
                        self.reject(p, d.replace(reexport, change(reexport, 0, cmd)), "re-exports")
                self.reject(p, commands(d, reexport or FIX.dylib_command(0x8000001F, IOKIT)), "re-exports")

    def test_copies_and_host_loading(self):
        p = APP + "Install/VZHostCompat.dylib"
        self.reject(p, FILES[p][:-1] + b"x", "inconsistent VZHostCompat")
        # Strip may change a product's bytes without changing UUID or load paths.
        files = {**FILES, "VZHostCompat.dylib": FILES[p] + b"unstripped"}
        ok = A.audit(PLAN, files.__getitem__)
        self.assertTrue(ok["ok"], ok["errors"])
        self.assertFalse(ok["destinations"]["VZHostCompat.dylib"]["same_bytes_as_product"])
        for t in ("VirtualMac", "install-macos"):
            host = PLAN.products[t]
            for cmd in (0xC, 0x80000018, 0x20, 0x80000023):
                self.reject(host, commands(FILES[host], FIX.dylib_command(cmd, "@rpath/VZHostCompat.dylib")),
                            "direct VZHostCompat")

    def test_undefined_dynamic_and_weak_symbols(self):
        p = "LaunchServicesCompat.dylib"
        d = symbols(FILES[p])
        files = {**FILES, p: d, APP + FIX.HOOK: d}
        result = A.audit(PLAN, files.__getitem__)
        self.assertTrue(result["ok"], result["errors"])
        row = result["products"]["LaunchServicesCompat"]
        self.assertEqual(row["sdk"], "26.5")
        self.assertEqual(row["iokit_symbol_libraries"]["_IOServiceMatching"], IOKIT)
        self.assertEqual(row["dynamic_lookup_symbols"], ["_missing"])
        self.assertEqual(row["undefined_symbols"], [
            {"name": "_IOServiceMatching", "library": IOKIT, "weak": True},
            {"name": "_missing", "library": "dynamic_lookup", "weak": False}])
        block = dict(A.P.load_commands(p, d))[2]
        start = struct.unpack_from("<I", block, 8)[0]
        self.reject(p, change(d, start, 0xFFFFFFFF), "symbol name")
        self.reject(p, d[:-1], "LC_SYMTAB ranges")
        self.reject(p, d.replace(block, change(block, 12, 0xFFFFFFFF)), "LC_SYMTAB ranges")
        self.reject(p, d[:start + 7] + b"\x03" + d[start + 8:], "ordinal")

    def test_reader_rejects_aliases(self):
        root = Path("Release-iphoneos")
        folder, file = root / "Install", root / "Install" / "tool"
        for parent_mode, file_mode, links, case in (
                (stat.S_IFLNK, stat.S_IFREG, 1, "tool"), (stat.S_IFDIR, stat.S_IFLNK, 1, "tool"),
                (stat.S_IFDIR, stat.S_IFREG, 2, "tool"), (stat.S_IFDIR, stat.S_IFREG, 1, "Tool"),
                (stat.S_IFDIR, stat.S_IFIFO, 1, "tool"), (stat.S_IFDIR, stat.S_IFREG, 1, "tool")):
            def info(p):
                return SimpleNamespace(st_mode={root: stat.S_IFDIR, folder: parent_mode, file: file_mode}[p],
                                       st_size=1, st_nlink=links)

            with patch.object(Path, "lstat", info), patch.object(Path, "read_bytes", return_value=b"x") as read, \
                    patch.object(Path, "iterdir", lambda p: [folder if p == root else folder / case]):
                if (parent_mode, file_mode, links, case) == (stat.S_IFDIR, stat.S_IFREG, 1, "tool"):
                    self.assertEqual(A.read_product(root, "Install/tool"), b"x")
                else:
                    with self.assertRaises(ValueError):
                        A.read_product(root, "Install/tool")
                    read.assert_not_called()

    def test_cli_json_and_exit_status(self):
        for good in (True, False):
            files = FILES if good else {**FILES, "install-launcher": b"bad"}
            status, report, _ = run_cli(files)
            self.assertEqual(status, 0 if good else 2)
            self.assertEqual(report["ok"], good)
            self.assertEqual(len(report["destinations"]), 14)


class IOKitAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Read the per-source lists independently of the audit's target mapping.
        units = {"InstallationCompat": "installation_usb_shim.m", "LaunchServicesCompat": "vmmhook.m"}
        with (SCRIPTS.parents[1] / "docs/phase4-iokit.tsv").open(encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        cls.interfaces = {t: ["_" + r["symbol"] for r in rows if r["unit"] == unit]
                          for t, unit in units.items()}

    def check_pair(self, target, data, reason=None, *, copy=None):
        source, dest = PLAN.products[target], IO_TARGETS[target]
        files = {**FILES, source: data, APP + dest: data if copy is None else copy}
        report = A.audit(PLAN, files.__getitem__)
        errors = [f"{p}: {reason}" for p in (source, APP + dest)] if reason else []
        self.assertEqual(report["errors"], errors)
        self.assertEqual(report["ok"], not errors)
        return report["products"][target], report["destinations"][dest]

    def check_loads(self, target, loads, reason=IO_ERROR):
        data = replace_loads(target, loads)
        expected = [{"command": LOAD_NAMES[cmd], "name": name} for cmd, name in loads]
        for row in self.check_pair(target, data, reason):
            self.assertEqual(row["iokit_dependencies"], expected)
            self.assertEqual(row["dependencies"], [
                {"command": "LC_REEXPORT_DYLIB", "name": REEXPORTS[target]}, *expected])

    def test_iokit_command_kind_path_and_count(self):
        for target in IO_TARGETS:
            with self.subTest(target=target, loads=0):
                self.check_loads(target, [])
            for count in (1, 2, 3):
                for paths in product(IO_PATHS, repeat=count):
                    with self.subTest(target=target, paths=paths):
                        reason = None if count == 1 else IO_ERROR
                        self.check_loads(target, [(LOAD, p) for p in paths], reason)
            for path, cmd in product(IO_PATHS, LOAD_NAMES):
                if cmd == LOAD:
                    continue
                reason = f"expected re-exports {[REEXPORTS[target]]}" if cmd == REEXPORT else IO_ERROR
                for prefix in ([], [(LOAD, IOKIT)], [(LOAD, VERSIONED)]):
                    loads = [*prefix, (cmd, path)]
                    with self.subTest(target=target, loads=loads):
                        self.check_loads(target, loads, reason)

    def test_iokit_lookalikes_alone_and_alongside_a_load(self):
        variants = (
            VERSIONED.replace("/A/", "/Current/"), VERSIONED.replace("/A/", "/B/"),
            VERSIONED.replace("/A/", "/a/"), VERSIONED.replace("/A/", "//A/"), VERSIONED + "/",
            IOKIT.lower(), IOKIT.replace("/IOKit.", "/IoKit."), IOKIT.replace("/IOKit.", "//IOKit."),
            IOKIT.replace("/IOKit.", "/./IOKit."), IOKIT.replace("/Frameworks/", "/PrivateFrameworks/"),
            IOKIT + ".old", "/other/iOkIt.framework/Other",
            "@rpath/IOKit.framework/IOKit", "@loader_path/IOKit", "@executable_path/IOKit",
            "@rpath/IOKit14Compat.dylib", "@rpath/IOKit15Compat.dylib",
        )
        for target, name, prefix in product(IO_TARGETS, variants, ([], [(LOAD, IOKIT)], [(LOAD, VERSIONED)])):
            with self.subTest(target=target, name=name, prefix=prefix):
                self.check_loads(target, [*prefix, (LOAD, name)])
        # A substring in the middle of a component is not an IOKit candidate.
        for target in IO_TARGETS:
            data = commands(FILES[PLAN.products[target]], FIX.dylib_command(LOAD, "/other/MyIOKit.dylib"))
            for row in self.check_pair(target, data):
                self.assertEqual(row["iokit_dependencies"], [{"command": "LC_LOAD_DYLIB", "name": IOKIT}])

    def test_iokit_outside_dependencies_and_wrong_reexport(self):
        for target, path in product(IO_TARGETS, IO_PATHS):
            data = FILES[PLAN.products[target]]
            with self.subTest(target=target, path=path):
                outside = commands(data, remove=(LOAD,)) + FIX.dylib_command(LOAD, path)
                wrong_id = commands(data, FIX.dylib_command(0xD, path), (0xD, LOAD))
                for row in self.check_pair(target, outside, IO_ERROR):
                    self.assertEqual(row["iokit_dependencies"], [])
                for row in self.check_pair(target, wrong_id, "wrong LC_ID_DYLIB"):
                    self.assertEqual(row["install_name"], path)
                    self.assertEqual(row["iokit_dependencies"], [])
                wrong = commands(data, FIX.dylib_command(REEXPORT, path), (REEXPORT,))
                for row in self.check_pair(target, wrong, f"expected re-exports {[REEXPORTS[target]]}"):
                    self.assertEqual(row["reexports"], [path])

    def test_malformed_iokit_commands(self):
        for target, path in product(IO_TARGETS, IO_PATHS):
            data = commands(FILES[PLAN.products[target]], remove=(LOAD,))
            for cmd in (0x18, 0x1F, 0x23):
                with self.subTest(target=target, path=path, cmd=cmd):
                    self.check_pair(target, commands(data, FIX.dylib_command(cmd, path)),
                                    "invalid dylib command without LC_REQ_DYLD")
            for cmd, label in LOAD_NAMES.items():
                block = FIX.dylib_command(cmd, path)
                for bad in (change(block, 8, 8), change(block, 8, 0xFFFF),
                            block[:24] + block[24:].replace(b"\0", b"x")):
                    with self.subTest(target=target, path=path, cmd=label, bad=bad):
                        source, copy = PLAN.products[target], APP + IO_TARGETS[target]
                        image = commands(data, bad)
                        files = {**FILES, source: image, copy: image}
                        report = A.audit(PLAN, files.__getitem__)
                        errors = [f"{p}: bad {label} name: {p}" for p in (source, copy)]
                        self.assertEqual(report["errors"], errors)
                        self.assertFalse(report["ok"])

    def test_other_targets_and_destinations_require_no_iokit(self):
        baseline = A.audit(PLAN, FILES.__getitem__)
        rows = [row for group in ("products", "destinations") for row in baseline[group].values()
                if row["target"] not in IO_TARGETS]
        self.assertTrue(baseline["ok"], baseline["errors"])
        self.assertEqual(len(rows), 11 + 12)
        for row in rows:
            self.assertEqual(row["iokit_dependencies"], [])
        for cmd, name in product(LOAD_NAMES, IO_PATHS):
            with self.subTest(cmd=cmd, name=name):
                files, errors = FILES.copy(), []
                for path, row in {r["path"]: r for r in rows}.items():  # VirtualMac has both roles
                    files[path] = commands(FILES[path], FIX.dylib_command(cmd, name))
                    reason = (f"expected re-exports {row['reexports']}" if cmd == REEXPORT
                              else "expected IOKit dependencies []")
                    errors.append(f"{path}: {reason}")
                report = A.audit(PLAN, files.__getitem__)
                self.assertFalse(report["ok"])
                self.assertEqual(report["errors"], errors)
                expected = [{"command": LOAD_NAMES[cmd], "name": name}]
                for group in ("products", "destinations"):
                    for row in report[group].values():
                        if row["target"] not in IO_TARGETS:
                            self.assertEqual(row["iokit_dependencies"], expected)

    def test_copy_compares_literal_paths_and_dependency_order(self):
        for target, dest in IO_TARGETS.items():
            source, copy = PLAN.products[target], APP + dest
            mismatch = f"{copy}: dependencies differs from {source}"
            for original, duplicate in product(IO_PATHS, repeat=2):
                with self.subTest(target=target, original=original, duplicate=duplicate):
                    data, libs = iokit_image(target, original)
                    # When paths agree, change only the order of two other ordinary loads.
                    other, other_libs = iokit_image(target, duplicate, swap=original == duplicate)
                    status, report, stderr = run_cli({**FILES, source: data, copy: other})
                    self.assertEqual(status, 2)
                    self.assertEqual(report["errors"], [mismatch])
                    self.assertEqual(stderr, f"product audit failed: {mismatch}\n")
                    self.assertFalse(report["ok"])
                    self.assertEqual([d["name"] for d in report["products"][target]["dependencies"]], libs)
                    copy_deps = report["destinations"][dest]["dependencies"]
                    self.assertEqual([d["name"] for d in copy_deps], other_libs)

    def check_imports(self, row, records):
        # The detail retains order, duplicates and weak flags. Only the last
        # library for each listed name is visible in the summary.
        summary = dict.fromkeys(self.interfaces[row["target"]])
        details = None if records is None else []
        dynamic = None if records is None else []
        for name, library, weak in records or ():
            details.append({"name": name, "library": library, "weak": weak})
            if name in summary:
                summary[name] = library
            if library == "dynamic_lookup":
                dynamic.append(name)
        self.assertEqual(row["undefined_symbols"], details)
        self.assertEqual(row["dynamic_lookup_symbols"], dynamic)
        self.assertEqual(row["iokit_symbol_libraries"], summary)

    def test_cli_iokit_path_matrix(self):
        install, launch = self.interfaces["InstallationCompat"], self.interfaces["LaunchServicesCompat"]
        self.assertEqual((len(install), len(launch), len(set(install + launch))), (25, 6, 29))
        self.assertEqual(set(install) & set(launch), {"_IOServiceOpen", "_IORegistryEntryGetName"})
        # Each library chooses its own name, preserved verbatim in its app copy.
        for installation, launch_services in product(IO_PATHS, repeat=2):
            with self.subTest(installation=installation, launch_services=launch_services):
                files = FILES.copy()
                paths = {"InstallationCompat": installation, "LaunchServicesCompat": launch_services}
                imports = {}
                for target, path in paths.items():
                    data, libs = iokit_image(target, path)
                    imports[target] = [(name, path, False) for name in self.interfaces[target]]
                    image = with_imports(data, libs, imports[target])
                    files[PLAN.products[target]] = files[APP + IO_TARGETS[target]] = image
                status, report, stderr = run_cli(files)
                self.assertEqual(status, 0, stderr)
                self.assertTrue(report["ok"])
                self.assertEqual(report["errors"], [])
                self.assertEqual(stderr, "Product audit passed: 13 products, 14 app destinations.\n")
                self.assertEqual((len(report["products"]), len(report["destinations"])), (13, 14))
                for target, dest in IO_TARGETS.items():
                    for row in (report["products"][target], report["destinations"][dest]):
                        self.assertEqual(row["iokit_dependencies"],
                                         [{"command": "LC_LOAD_DYLIB", "name": paths[target]}])
                        self.assertEqual(row["reexports"], [REEXPORTS[target]])
                        self.check_imports(row, imports[target])

    def test_import_ordinals_weak_refs_and_duplicates_are_report_only(self):
        for target, path in product(IO_TARGETS, IO_PATHS):
            data, libs = iokit_image(target, path)
            name = "_IOServiceOpen"
            other = next(n for t in IO_TARGETS if t != target for n in self.interfaces[t]
                         if n not in self.interfaces[target])
            rest = [(n, path, False) for n in self.interfaces[target] if n != name]
            normal, foreign = (name, path, False), (name, FOUNDATION, False)
            cases = [[(name, lib, False)] for lib in
                     (FOUNDATION, LIBSYSTEM, REEXPORTS[target], "self", "dynamic_lookup", "executable")]
            cases.extend([
                [(name, path, True)], [normal, normal], [normal, foreign], [foreign, normal],
                [normal, ("_IOExtra", path, False)], [normal, (other, path, False)],
            ])
            for changes in cases:
                with self.subTest(target=target, path=path, changes=changes):
                    records = rest + changes
                    for row in self.check_pair(target, with_imports(data, libs, records)):
                        self.check_imports(row, records)
            with self.subTest(target=target, path=path, twolevel=False):
                records = rest + [normal]
                flat = with_imports(data, libs, records, twolevel=False)
                for row in self.check_pair(target, flat):
                    self.check_imports(row, [(n, "flat_namespace", False) for n, _, _ in records])

    def test_absent_empty_and_partial_symbol_tables(self):
        for target, path in product(IO_TARGETS, IO_PATHS):
            data, libs = iokit_image(target, path)
            with self.subTest(target=target, path=path):
                for row in self.check_pair(target, data):
                    self.check_imports(row, None)
                for row in self.check_pair(target, with_imports(data, libs, [])):
                    self.check_imports(row, [])
            for missing in self.interfaces[target]:
                with self.subTest(target=target, path=path, missing=missing):
                    records = [(n, path, False) for n in self.interfaces[target] if n != missing]
                    for row in self.check_pair(target, with_imports(data, libs, records)):
                        self.check_imports(row, records)

    def test_copy_only_import_changes_are_report_only(self):
        for target, path in product(IO_TARGETS, IO_PATHS):
            data, libs = iokit_image(target, path)
            name = "_IORegistryEntryGetName"
            rest = [(n, path, False) for n in self.interfaces[target] if n != name]
            records = rest + [(name, path, False)]
            source = with_imports(data, libs, records)
            for replacement in ([], [(name, FOUNDATION, False)], [(name, path, True)],
                                [(name, "dynamic_lookup", False)]):
                with self.subTest(target=target, path=path, replacement=replacement):
                    copy = with_imports(data, libs, rest + replacement)
                    original, duplicate = self.check_pair(target, source, copy=copy)
                    self.assertFalse(duplicate["same_bytes_as_product"])
                    self.check_imports(original, records)
                    self.check_imports(duplicate, rest + replacement)

    def test_malformed_imports_fail_before_path_check(self):
        for target, path in product(IO_TARGETS, (*IO_PATHS, VERSIONED.replace("/A/", "/B/"))):
            data, libs = iokit_image(target, path)
            name = "_IOServiceOpen"
            image = with_imports(data, libs, [(name, path, False)])
            start = len(data) + 24
            bad_ordinal = image[:start + 7] + bytes([len(libs) + 1]) + image[start + 8:]
            for bad, reason in ((bad_ordinal, f"bad library ordinal for {name}"),
                                (change(image, start, 0xFFFFFFFF), "invalid undefined symbol name"),
                                (image[:-1] + b"x", "invalid undefined symbol name"),
                                (image[:-1], "invalid LC_SYMTAB ranges")):
                with self.subTest(target=target, path=path, reason=reason):
                    self.check_pair(target, bad, reason)


class WorkflowTests(unittest.TestCase):
    def test_static_guards(self):
        workflow = A.CI.RESTORE["load_workflow"]("compile-check.yml")
        A.CI.check_steps(workflow)
        for index, old, new in (
                (2, "test-product-audit.py", "test-payload.py"),
                (3, "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_ALLOWED=YES"),
                (4, "products_status=$?", "true"), (4, "set -euo pipefail", "set -u"),
                (4, "audit-products.py", "validate-compile-check.py"),
                (4, "product-audit.json", "products.log"), (4, "Release-iphoneos", "Release-iphonesimulator"),
                (4, 'exit "$products_status"', "exit 0"), (4, 'product-audit.json"', 'product-audit.json" || true')):
            with self.subTest(old=old):
                bad = deepcopy(workflow)
                step = bad["jobs"]["compile"]["steps"][index]
                self.assertIn(old, step["run"])
                step["run"] = step["run"].replace(old, new)
                with self.assertRaises(ValueError):
                    A.CI.check_steps(bad)
        for key, value in (("path", "DerivedData"), ("name", "app"), ("retention-days", 90), ("extra", True)):
            bad = deepcopy(workflow)
            bad["jobs"]["compile"]["steps"][-1]["with"][key] = value
            with self.assertRaises(ValueError):
                A.CI.check_steps(bad)
        for extra in (False, True):
            bad = deepcopy(workflow)
            steps = bad["jobs"]["compile"]["steps"]
            if extra:
                steps.append(deepcopy(steps[-1]))
            else:
                steps[-1]["if"] = "success()"
            with self.assertRaises(ValueError):
                A.CI.check_steps(bad)


if __name__ == "__main__":
    unittest.main()
