#!/usr/bin/env python3
"""Static tests for the TIPA build and release workflow and diagnostic helpers."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "VirtualMac/scripts"
RESTORE = runpy.run_path(str(SCRIPTS / "validate-restore.py"))
SUMMARY = runpy.run_path(str(SCRIPTS / "tipa_summary.py"))


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = RESTORE["load_workflow"]("build-tipa.yml")
        cls.job = cls.workflow["jobs"]["build-tipa"]
        cls.steps = cls.job["steps"]
        cls.by_id = {step["id"]: step for step in cls.steps if "id" in step}

    def test_manual_macos_build(self):
        self.assertEqual(set(self.workflow), {"name", "on", "permissions", "jobs"})
        self.assertEqual(set(self.workflow["on"]), {"workflow_dispatch"})
        inputs = self.workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"tag"})
        self.assertEqual(inputs["tag"]["type"], "string")
        self.assertFalse(inputs["tag"]["required"])
        self.assertEqual(inputs["tag"]["default"], "nightly")
        self.assertNotIn("permissions", self.job)
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(set(self.workflow["jobs"]), {"build-tipa", "publish-release"})
        self.assertEqual(self.job["runs-on"], "macos-26")
        self.assertNotIn("needs", self.job)
        self.assertNotIn("uses", self.job)
        self.assertNotIn("strategy", self.job)
        self.assertEqual(len(self.by_id), len([step for step in self.steps if "id" in step]))

    def test_release_from_verified_artifact(self):
        release = self.workflow["jobs"]["publish-release"]
        self.assertEqual(release["needs"], "build-tipa")
        self.assertNotIn("if", release)  # default success gate
        self.assertEqual(release["permissions"], {"actions": "read", "contents": "write"})
        self.assertEqual(self.job["outputs"]["tipa_id"], "${{ steps.publish.outputs.artifact-id }}")
        step, = release["steps"]
        self.assertEqual(step["env"]["TIPA_ID"], "${{ needs.build-tipa.outputs.tipa_id }}")
        self.assertEqual(step["env"]["RELEASE_TAG"], "${{ inputs.tag || 'nightly' }}")
        script = step["run"]
        self.assertNotIn("${{", script)
        for text in ('git check-ref-format', 'actions/artifacts/$TIPA_ID/zip', 'file=VirtualMac-16GB.tipa',
                     'unzip -p artifact.zip "$file"', 'test -s "$file"', 'gh release create "$tag" "$file"',
                     '--target "$GITHUB_SHA"', 'gh release upload "$tag" "$file" --clobber',
                     'git/refs/tags/nightly', '--prerelease', 'GITHUB_STEP_SUMMARY'):
            self.assertIn(text, script)
        self.assertNotIn("tipa-diagnostics", script)

    def test_stage_order_and_required_scripts(self):
        order = [step["id"] for step in self.steps if "id" in step]
        required = ["init", "checkout", "henge", "dependencies", "tests", "toolchain",
                    "download", "release", "guest", "xcodebuild", "products", "sdk",
                    "inputs", "assemble", "ldid", "sign", "audit", "archive",
                    "summary", "diagnostics", "publish"]
        positions = {name: order.index(name) for name in required}
        self.assertEqual([name for name in order if name in required], required)
        self.assertLess(positions["release"], positions["guest"])
        self.assertLess(positions["guest"], positions["xcodebuild"])
        self.assertLess(positions["xcodebuild"], positions["inputs"])
        self.assertLess(positions["inputs"], positions["assemble"])
        self.assertLess(positions["assemble"], positions["sign"])
        self.assertLess(positions["sign"], positions["audit"])
        self.assertLess(positions["audit"], positions["archive"])
        for filename in ("tipa-stage.sh", "tipa_inputs.py", "tipa_sign.py", "tipa_archive.py",
                         "tipa_summary.py", "test-tipa-helpers.py"):
            self.assertTrue((SCRIPTS / filename).is_file(), filename)

    def test_unsigned_build_and_failure_diagnostics(self):
        build = self.by_id["xcodebuild"]["run"]
        self.assertIn("CODE_SIGNING_ALLOWED=NO build", build)
        self.assertNotIn("codesign", build)
        self.assertNotIn("ldid", build)
        self.assertEqual(self.by_id["summary"]["if"], "always()")
        self.assertEqual(self.by_id["diagnostics"]["if"], "always()")
        self.assertEqual(self.by_id["diagnostics"]["with"]["if-no-files-found"], "warn")
        publish = self.by_id["publish"]
        self.assertIn("success()", publish["if"])
        self.assertIn("steps.archive.outcome == 'success'", publish["if"])
        self.assertIn("steps.diagnostics.outcome == 'success'", publish["if"])
        for step in self.steps:
            self.assertNotIn("continue-on-error", step,
                             f"required stage may not mask failure: {step.get('id')}")

    def test_paths_and_pinned_actions(self):
        actions = [step for step in self.steps if "uses" in step]
        self.assertEqual(len(actions), 4)
        for step in actions:
            self.assertRegex(step["uses"], r"^actions/(checkout|upload-artifact)@[0-9a-f]{40}$")
        run_text = "\n".join(step.get("run", "") for step in self.steps)
        self.assertIn("$RUNNER_TEMP/tipa-diagnostics", run_text)
        self.assertIn("$work/output/VirtualMac-16GB.tipa", run_text)
        self.assertIn("VirtualMac-16GB.tipa", json.dumps(self.workflow))


class SummaryTests(unittest.TestCase):
    @staticmethod
    def audit_report(launcher_keys=3):
        items = []
        for i in range(21):
            items.append(dict(path=f"lib{i}.dylib", profile="-", expected_keys=[], actual_keys=[]))
        for path, count in (("vmm", 27), ("installation", 12), ("Install/install-usbmuxd", 2),
                            ("Install/install-macos", 8), ("Install/install-launcher", launcher_keys),
                            ("VirtualMac", 15)):
            keys = [f"key{n}" for n in range(count)]
            items.append(dict(path=path, profile=path + ".entitlements",
                              expected_keys=keys, actual_keys=keys.copy()))
        return dict(action="audit", total=len(items), completed=len(items), items=items)

    def audit_summary(self, report, outcome="success"):
        with TemporaryDirectory() as directory:
            logs = Path(directory)
            if report is not None:
                (logs / "entitlements.json").write_text(json.dumps(report), encoding="utf-8")
            return SUMMARY["summarize"](logs, {"audit": outcome}, "1-1")

    def test_summary_counts_each_audited_process(self):
        for launcher_keys, total in ((2, 66), (3, 67)):
            with self.subTest(launcher_keys=launcher_keys):
                result = self.audit_summary(self.audit_report(launcher_keys))
                self.assertIn(f"Checked {total} entitlement values across 6 processes.", result)
                self.assertIn(f"`install-launcher` {launcher_keys}, `install-usbmuxd` 2", result)

    def test_summary_does_not_claim_unverified_counts(self):
        report = self.audit_report()
        for bad in (None, {**report, "action": "sign"}, {**report, "completed": 26},
                    {**report, "items": report["items"][:-1]}, {**report, "items": None}):
            result = self.audit_summary(bad)
            self.assertIn("Entitlement counts unavailable", result)
            self.assertNotIn("Checked ", result)
        for change in (dict(actual_keys=None), dict(actual_keys=["wrong"]), dict(changed=["key0"]),
                       dict(path="VirtualMac"), dict(error="failed")):
            bad = self.audit_report()
            bad["items"][-2].update(change)
            self.assertNotIn("Checked ", self.audit_summary(bad))
        for state in ("failure", "cancelled", "skipped"):
            self.assertNotIn("Checked ", self.audit_summary(report, state))

    def test_failure_summary_is_bounded_and_stage_aware(self):
        with TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / "stages.tsv").write_text("compile\t1700000000\tstart\ncompile\t1700000002\tend\t2\tfailure\n")
            (logs / "compile.log").write_text("error: bad input\n" + "x" * 5000)
            result = SUMMARY["summarize"](logs, {"compile": "failure", "archive": "skipped"}, "1-1")
            self.assertIn("First unsuccessful stage", result)
            self.assertIn("error: bad input", result)
            self.assertLess(len(result), 5000)


if __name__ == "__main__":
    unittest.main()
