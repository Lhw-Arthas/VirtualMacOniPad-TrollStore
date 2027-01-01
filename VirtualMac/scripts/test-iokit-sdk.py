#!/usr/bin/env python3
"""Offline IOKit stub and unsigned-workflow fixtures. No SDK or Apple tools needed."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
A = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "audit-iokit-sdk.py")))
CI = SimpleNamespace(**runpy.run_path(str(SCRIPTS / "validate-compile-check.py")))
NAMES = A.interfaces()
PLAIN = "/System/Library/Frameworks/IOKit.framework/IOKit"
VERSIONED = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
E, ARM, SIM = "arm64e-ios", "arm64-ios", "arm64-ios-simulator"
SHA = "1a" * 20
SDK = Path.cwd().parent / "Example Xcode" / "iPhoneOS26.5.sdk"
STUB = SDK / "System/Library/Frameworks/IOKit.framework/IOKit.tbd"
LOGS = SDK.parent / "diagnostics"


def v4(names=NAMES, install=VERSIONED):
    return f"""--- !tapi-tbd
tbd-version: 4
targets: [ {ARM}, {E}, {SIM} ]
install-name: '{install}'
current-version: 1.0
exports:
  - targets: [ {ARM}, {E} ]
    symbols: [ _IOUnrelated,
               {', '.join(names)} ]
...
"""


def v5():
    return {"tapi_tbd_version": 5, "main_library": {
        "target_info": [{"target": E, "min_deployment": "16.2"}, {"target": ARM}, {"target": SIM}],
        "install_names": [{"targets": [E], "name": VERSIONED}, {"targets": [ARM, SIM], "name": PLAIN}],
        "exported_symbols": [{"text": {"global": NAMES[1:]}},
                             {"targets": [ARM, SIM], "data": {"weak": NAMES[:1]}}],
        "reexported_symbols": [{"targets": [E], "text": {"global": NAMES[:1]}}]}}


def build():
    return "".join(f'    /Xcode/usr/bin/clang -target arm64e-apple-ios16.2 -dynamiclib -isysroot "{SDK}" '
                   f'-install_name @rpath/{t}.dylib -framework IOKit -o "/temp/Release-iphoneos/{t}.dylib"\n'
                   for t in ("LaunchServicesCompat", "InstallationCompat"))


def tools(data):
    return f"Commit {SHA}\niphoneos SDK\n26.5\n{SDK}\n\nmacosx SDK\n26.5\n/other\n{sha256(data).hexdigest()}  {STUB}\n"


class StubTests(unittest.TestCase):
    def report(self, text, *, before=None, commands=None, outside=False, missing=False):
        data = text.encode("utf-8")
        logs = {LOGS / "toolchain.log": before if before is not None else tools(data),
                LOGS / "xcodebuild.log": commands if commands is not None else build()}

        def read(path):
            self.assertEqual(path, STUB)
            if missing:
                raise FileNotFoundError("stub is missing")
            return data

        def resolve(path, strict):
            return SDK.parent / "foreign.tbd" if outside and path == STUB else path

        out, err = io.StringIO(), io.StringIO()
        with patch.object(Path, "read_text", lambda path, **kw: logs[path]), \
                patch.object(Path, "resolve", resolve), patch.object(Path, "is_file", return_value=True), \
                patch.object(Path, "read_bytes", read), redirect_stdout(out), redirect_stderr(err):
            status = A.main(["--sdk", str(SDK), "--commit", SHA, "--logs", str(LOGS)])
        report = json.loads(out.getvalue(), object_pairs_hook=A.unique)
        self.assertEqual(report["complete"], not report["errors"])
        self.assertEqual(status, 0 if report["complete"] else 2)
        self.assertEqual(bool(err.getvalue()), bool(status))
        return report

    def test_raw_digest_and_both_literal_install_names(self):
        self.assertEqual(len(NAMES), 29)
        self.assertIn("_IOAllowPowerChange", NAMES)
        self.assertIn("_IORegistryEntryGetNameInPlane", NAMES)
        for name in (VERSIONED, PLAIN):
            text = v4(install=name).replace("\n", "\r\n")
            report = self.report(text)
            self.assertTrue(report["complete"], report)
            self.assertEqual(report["sha256"], sha256(text.encode()).hexdigest())
            self.assertEqual(report["pre_build_sha256"], report["sha256"])
            self.assertEqual(report["size"], len(text.encode()))
            self.assertEqual(report["sdk_version"], "26.5")
            self.assertEqual(report["stub"], str(STUB))
            self.assertEqual(report["targets"], [ARM, E, SIM])
            self.assertEqual(set(report["devices"]), {ARM, E})
            self.assertEqual(set(report["links"]), {"LaunchServicesCompat", "InstallationCompat"})
            for device in report["devices"].values():
                self.assertEqual(device["install_name"], name)
                self.assertEqual(device["matches_unversioned"], name == PLAIN)
                self.assertEqual(device["matches_versions_a"], name == VERSIONED)
                self.assertEqual(device["export_count"], 29)
                self.assertEqual(list(device["symbols"]), NAMES)
                for records in device["symbols"].values():
                    self.assertEqual(records, [dict(kind="export", source="exports[0].symbols",
                                                    targets=[ARM, E], via=[name])])

    def test_reexports_and_weak_symbols_by_target(self):
        text = v4(NAMES[1:]).replace("...", f"""  - targets: [ {ARM} ]
    weak-symbols: [ "{NAMES[0]}" ]
reexports:
  - targets: [ {E} ]
    symbols: [ '{NAMES[0]}' ]
...""")
        for fixture in (text, json.dumps(v5())):
            report = self.report(fixture)
            self.assertTrue(report["complete"], report)
            arm, e = (report["devices"][t] for t in (ARM, E))
            self.assertIn("weak", arm["symbols"][NAMES[0]][0]["source"])
            self.assertEqual((e["export_count"], e["reexport_count"]), (28, 1))
            self.assertEqual(e["symbols"][NAMES[0]][0]["targets"], [E])
            if report["tbd_version"] == 5:
                self.assertEqual(e["min_deployment"], "16.2")
                self.assertEqual((arm["install_name"], e["install_name"]), (PLAIN, VERSIONED))

    def test_arm64e_must_be_explicit(self):
        for target in (E, ARM, SIM, "arm64-macos", "arm64-maccatalyst"):
            text = v4().replace(f"{ARM}, {E}, {SIM}", target).replace(f"{ARM}, {E}", target)
            report = self.report(text)
            self.assertEqual(report["complete"], target == E)
            self.assertEqual(report["targets"], [target])
            self.assertEqual(list(report["devices"]), [target] if target in (ARM, E) else [])

    def test_conflicting_declarations_preserve_both_sources(self):
        text = v4().replace("...", f"""reexports:
  - targets: [ {E} ]
    symbols: [ {NAMES[0]} ]
...""")
        report = self.report(text)
        self.assertFalse(report["complete"])
        self.assertEqual(report["devices"][ARM]["multiple"], [])
        self.assertEqual(report["devices"][E]["multiple"], NAMES[:1])
        self.assertEqual([r["kind"] for r in report["devices"][E]["symbols"][NAMES[0]]],
                         ["export", "reexport"])

    def test_each_missing_name_and_wrong_slice(self):
        for name in NAMES:
            with self.subTest(name=name):
                text = v4([s for s in NAMES if s != name]).replace("...", f"""  - targets: [ {ARM}, {SIM} ]
    symbols: [ {name} ]
  - targets: [ {E} ]
    symbols: [ {name}Extra, {name[1:]}, {name.lower()} ] # {name}
    objc-classes: [ {name} ]
undefineds:
  - targets: [ {E} ]
    symbols: [ {name} ]
...""")
                report = self.report(text)
                self.assertFalse(report["complete"])
                self.assertEqual(report["devices"][E]["unverified"], [name])
                self.assertEqual(report["devices"][ARM]["export_count"], 29)

    def test_library_name_alone_and_unrelated_documents_are_insufficient(self):
        lib = "/usr/lib/Example.dylib"
        root = v4(NAMES[1:]).replace("...", f"""reexported-libraries:
  - targets: [ {E} ]
    libraries: [ {lib} ]
...""")
        other = v4(NAMES[:1], "/usr/lib/Other.dylib")
        report = self.report(root + other)
        self.assertFalse(report["complete"])
        e = report["devices"][E]
        self.assertEqual(e["unverified"], NAMES[:1])
        self.assertEqual(e["reexported_libraries"], [dict(via=[VERSIONED], name=lib, inlined=False)])
        report = self.report(root + v4(NAMES[:1], lib))
        self.assertEqual(report["devices"][ARM]["unverified"], NAMES[:1])
        self.assertEqual(report["devices"][E]["symbols"][NAMES[0]][0]["via"], [VERSIONED, lib])
        self.assertEqual(report["devices"][E]["reexport_count"], 1)

    def test_multi_hop_v5_inlined_library_and_cycle(self):
        obj = v5()
        main = obj["main_library"]
        del main["reexported_symbols"]
        main["reexported_libraries"] = [{"targets": [E], "names": ["/lib/A"]}]
        obj["libraries"] = [
            {"target_info": [{"target": E}], "install_names": [{"name": "/lib/A"}],
             "reexported_libraries": [{"names": ["/lib/B"]}]},
            {"target_info": [{"target": E}], "install_names": [{"name": "/lib/B"}],
             "reexported_libraries": [{"names": ["/lib/A"]}], "exported_symbols": [{"text": {"global": NAMES[:1]}}]}]
        report = self.report(json.dumps(obj))
        self.assertTrue(report["complete"], report)
        self.assertEqual(report["devices"][E]["symbols"][NAMES[0]][0]["via"], [VERSIONED, "/lib/A", "/lib/B"])
        del obj["libraries"][1]["exported_symbols"]
        self.assertEqual(self.report(json.dumps(obj))["devices"][E]["unverified"], NAMES[:1])

    def test_bad_names_targets_groups_and_syntax(self):
        good = v4()
        bad = json.dumps(v5())
        for text in ("", good.replace("...", ""), good.replace("tbd-version: 4", "tbd-version: 3"),
                     good.replace("install-name:", "install-name: a\ninstall-name:"),
                     good.replace(VERSIONED, PLAIN.lower()), good.replace(VERSIONED, "/other"),
                     good.replace(E, "arm64e-ios-simulator"), good.replace(E, "arm64e-maccatalyst"),
                     good.replace(f"{ARM}, {E} ]", f"{ARM}, arm64-macos ]"),
                     good.replace("symbols: [", "symbols: [ ,"), good.replace("    symbols:", "symbols:"),
                     good.replace("    symbols:", "    symbols: []\n    symbols:"),
                     good.replace(NAMES[0], f"{NAMES[0]}, {NAMES[0]}"),
                     bad.replace('"main_library":', '"main_library": {}, "main_library":'),
                     bad.replace('"tapi_tbd_version": 5', '"tapi_tbd_version": 6'),
                     bad.replace('"targets":', '"target":', 1),
                     bad.replace('"text":', '"text": [] , "extra":', 1),
                     bad.replace('"global":', '"global": "not a list", "other":', 1),
                     bad.replace(f'"{E}"', f'"{ARM}"', 1), bad[:-2]):
            with self.subTest(text=text[:100]):
                self.assertFalse(self.report(text)["complete"])

    def test_mismatched_commit_digest_sdk_or_file(self):
        text = v4()
        log = tools(text.encode())
        for before in (log.replace(SHA, "2" * 40), log.replace("26.5\n", "26.6\n"),
                       log.replace("iphoneos SDK", "macosx SDK"), log.replace(str(SDK), "/Other"),
                       log.replace("IOKit.tbd", "Other.tbd"), log + log.splitlines()[-1] + "\n",
                       tools(text.replace("\n", "\r\n").encode())):
            with self.subTest(before=before):
                report = self.report(text, before=before)
                self.assertFalse(report["complete"])
                self.assertNotIn("devices", report)
        self.assertFalse(self.report(text, missing=True)["complete"])
        self.assertFalse(self.report(text, outside=True)["complete"])

    def test_require_two_matching_link_commands(self):
        log = build()
        for old, new in (("-framework IOKit", "-weak_framework IOKit"), ("-target", "-other"),
                         ("ios16.2", "ios16.2-simulator"), ("arm64e", "arm64"),
                         ("-isysroot", "-isysroot /Other -isysroot"), ("iPhoneOS26.5", "iPhoneOS26.4"),
                         ("Release-iphoneos", "Release-iphonesimulator"), ("clang ", "echo ")):
            with self.subTest(old=old):
                self.assertFalse(self.report(v4(), commands=log.replace(old, new, 1))["complete"])
        for commands in ("", log.splitlines()[0], log.splitlines()[1], log + log):
            self.assertFalse(self.report(v4(), commands=commands)["complete"])


class WorkflowTests(unittest.TestCase):
    def test_sdk_step_is_independent_and_diagnostics_only(self):
        workflow = CI.RESTORE["load_workflow"]("compile-check.yml")
        CI.check_steps(workflow)
        for index, key, value in ((2, "run", "true"), (3, "id", "other"), (4, "continue-on-error", True),
                                  (5, "if", "success()"), (5, "continue-on-error", False),
                                  (5, "run", "cp IOKit.tbd ."), (6, "if", "success()")):
            bad = deepcopy(workflow)
            bad["jobs"]["compile"]["steps"][index][key] = value
            with self.assertRaises(ValueError):
                CI.check_steps(bad)
        for token in ("--sdk", "--commit", "xcrun --sdk iphoneos", "--logs", "iokit-sdk.json",
                      "test-iokit-sdk.py", "audit-iokit-sdk.py"):
            with self.subTest(token=token):
                bad = deepcopy(workflow)
                step = bad["jobs"]["compile"]["steps"][2 if token.startswith("test-") else 5]
                step["run"] = step["run"].replace(token, "wrong")
                with self.assertRaises(ValueError):
                    CI.check_steps(bad)
        probes = (SCRIPTS / "ci-toolchain.sh").read_text(encoding="utf-8")
        CI.check_probes(probes)
        for part in ("shasum -a 256", "IOKit.framework/IOKit.tbd", "sdk_path=$(xcrun --sdk iphoneos"):
            with self.assertRaises(ValueError):
                CI.check_probes(probes.replace(part, "wrong"))


if __name__ == "__main__":
    unittest.main()
