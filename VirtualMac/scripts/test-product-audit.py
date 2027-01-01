#!/usr/bin/env python3
"""Synthetic unsigned products, in memory only. No executable code or build tools."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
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
LOAD_IOKIT = FIX.dylib_command(0xC, IOKIT)
IO_TARGETS = {"LaunchServicesCompat", "InstallationCompat"}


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

    def test_iokit_command_kind_path_and_count(self):
        for target in PLAN.products:
            p = PLAN.products[target]
            d = FILES[p]
            with self.subTest(target=target):
                self.reject(p, commands(d, LOAD_IOKIT), "IOKit")
                if target not in IO_TARGETS:
                    continue
                self.reject(p, commands(d, remove=(0xC,)) + LOAD_IOKIT, "IOKit")
                for cmd in (0x80000018, 0x20, 0x80000023, 0x8000001F, 0x18):
                    self.reject(p, d.replace(LOAD_IOKIT, change(LOAD_IOKIT, 0, cmd)),
                                "LC_REQ_DYLD" if cmd == 0x18 else "re-exports" if cmd == 0x8000001F else "IOKit")
                for name in (IOKIT.lower(), IOKIT[:-5] + "Versions/A/IOKit", "@rpath/IOKit15Compat.dylib"):
                    self.reject(p, commands(d, FIX.dylib_command(0xC, name), (0xC,)), "IOKit")
                for bad in (change(LOAD_IOKIT, 8, 8), change(LOAD_IOKIT, 8, 0xFFFF),
                            LOAD_IOKIT[:24] + LOAD_IOKIT[24:].replace(b"\0", b"x")):
                    self.reject(p, d.replace(LOAD_IOKIT, bad), "bad LC_LOAD_DYLIB")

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
            output = io.StringIO()
            with patch.object(sys, "argv", ["audit-products.py", "--products", "Release-iphoneos"]), \
                    patch.dict(A.main.__globals__, read_product=lambda root, path: files[path]), \
                    redirect_stdout(output), redirect_stderr(io.StringIO()):
                status = A.main()
            report = json.loads(output.getvalue())
            self.assertEqual(status, 0 if good else 2)
            self.assertEqual(report["ok"], good)
            self.assertEqual(len(report["destinations"]), 14)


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
