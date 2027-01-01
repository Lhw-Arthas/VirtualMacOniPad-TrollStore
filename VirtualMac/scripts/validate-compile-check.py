#!/usr/bin/env python3
"""Check the dispatch-only workflow and shared scheme without invoking Xcode."""
import argparse
from pathlib import Path
import re
import runpy
import sys
import xml.etree.ElementTree as ET

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
PROJECT = ROOT / "VirtualMac.xcodeproj"
RESTORE = runpy.run_path(str(SCRIPTS / "validate-restore.py"))
require = RESTORE["require"]
LOGS = "$RUNNER_TEMP/compile-check"
DERIVED = "$RUNNER_TEMP/DerivedData"


def check_steps(workflow):
    require(set(workflow) == {"name", "on", "permissions", "jobs"} and
            workflow["on"] == {"workflow_dispatch": {}} and
            workflow["permissions"] == {"contents": "read"}, "expected manual, read-only compile check")
    jobs = workflow["jobs"]
    require(set(jobs) == {"static-checks", "compile"} and
            jobs["static-checks"] == {"uses": "./.github/workflows/restore-deps.yml"},
            "must call the local restore checks")
    job = jobs["compile"]
    require(set(job) == {"needs", "runs-on", "steps", "timeout-minutes"} and
            job["needs"] == "static-checks" and job["runs-on"] == "macos-26",
            "compile must depend on successful static checks on macos-26")
    checkout, tools, tests, build, products, sdk, upload = job["steps"]
    require(set(checkout) == {"name", "uses", "with"} and
            re.fullmatch(r"actions/checkout@[a-f0-9]{40}", checkout["uses"]) and
            checkout["with"] == {"persist-credentials": False}, "expected pinned, clean checkout")

    # Only accept these shell commands. In particular no signing, packaging,
    # external payload inputs, extra build overrides or masked pipeline failures.
    def commands(step, *lines):
        keys = {"name", "shell", "run"}
        if step is build:
            keys.update(("id", "timeout-minutes"))
        if step is sdk:
            keys.update(("if", "continue-on-error"))
        require(set(step) == keys and step["shell"] == "bash" and
                step["run"] == "\n".join(("set -euo pipefail", *lines)),
                f"unexpected compile check step: {step.get('name')}")

    commands(tools, f'mkdir -p "{LOGS}"',
             f'bash VirtualMac/scripts/ci-toolchain.sh 2>&1 | tee "{LOGS}/toolchain.log"')
    python = "python3 -B -X utf8 VirtualMac/scripts/"
    commands(tests, python + "validate-payload.py", python + "test-payload.py -v",
             python + "test-product-audit.py -v", python + "test-iokit-sdk.py -v")
    require(build["id"] == "build" and 0 < build["timeout-minutes"] < job["timeout-minutes"],
            "expected named build with time to upload logs")
    commands(build, "xcodebuild -project VirtualMac.xcodeproj -scheme VirtualMac -configuration Release "
             "-sdk iphoneos -destination 'generic/platform=iOS' "
             f'-derivedDataPath "{DERIVED}" '
             f'-resultBundlePath "{LOGS}/VirtualMac.xcresult" CODE_SIGNING_ALLOWED=NO build '
             f'2>&1 | tee "{LOGS}/xcodebuild.log"')
    # Produce the JSON even if the size check fails. A failed audit exits
    # immediately under -e. Otherwise return the original pipeline status.
    source = f'--products "{DERIVED}/Build/Products/Release-iphoneos"'
    commands(products, "products_status=0",
             python + f'validate-compile-check.py {source} 2>&1 | tee "{LOGS}/products.log" || products_status=$?',
             python + f'audit-products.py {source} > "{LOGS}/product-audit.json"',
             'exit "$products_status"')
    # Only this observation is non-blocking. The preceding audit still fails the job.
    require(sdk["if"] == "always() && steps.build.outcome == 'success'" and
            sdk["continue-on-error"] is True, "collect SDK evidence even after failed product checks")
    commands(sdk, python + 'audit-iokit-sdk.py --sdk "$(xcrun --sdk iphoneos --show-sdk-path)" '
             f'--commit "$GITHUB_SHA" --logs "{LOGS}" > "{LOGS}/iokit-sdk.json"')
    require(set(upload) == {"name", "if", "uses", "with"} and upload["if"] == "always()" and
            re.fullmatch(r"actions/upload-artifact@[a-f0-9]{40}", upload["uses"]) and
            upload["with"]["include-hidden-files"] is True and
            upload["with"] == {
                "name": "unsigned-compile-${{ github.run_id }}-${{ github.run_attempt }}",
                "path": "${{ runner.temp }}/compile-check",
                "include-hidden-files": True,
                "if-no-files-found": "warn",
                "retention-days": 7,
            }, "expected unconditional diagnostics only")
    for path in ("validate-payload.py", "test-payload.py", "test-product-audit.py", "audit-products.py",
                 "test-iokit-sdk.py", "audit-iokit-sdk.py"):
        require((SCRIPTS / path).is_file(), f"missing CI script: {path}")


def check_probes(text):
    lines = {line.strip() for line in text.splitlines() if not line.lstrip().startswith("#")}
    for command in ("set -euo pipefail", "sw_vers", "xcode-select -p", "xcodebuild -version",
                    "xcodebuild -showsdks", "for sdk in iphoneos macosx; do",
                    'xcrun --sdk "$sdk" --show-sdk-version', 'xcrun --sdk "$sdk" --show-sdk-path',
                    "xcrun --sdk iphoneos clang --version", "xcrun --sdk iphoneos --find ld",
                    "for tool in metal metallib; do", 'if xcrun --sdk iphoneos --find "$tool"; then'):
        require(command in lines, f"missing toolchain probe: {command}")
    require(any(line.startswith("xcrun --sdk iphoneos ld -v ") for line in lines),
            "missing linker version")
    require(all(key in text for key in ("ImageOS", "ImageVersion", "IOKitLib.h", "IOKit.tbd")),
            "missing runner or IOKit diagnostics")
    require(text.count('sdk_path=$(xcrun --sdk iphoneos --show-sdk-path)') == 1 and
            '''stub="$sdk_path/System/Library/Frameworks/IOKit.framework/IOKit.tbd"
if [[ -f "$stub" ]]; then
    shasum -a 256 "$stub" || echo "IOKit.tbd SHA-256 unavailable"
fi''' in text, "missing pre-build iPhoneOS IOKit digest")


def scheme_products(pbx, scheme):
    objects = pbx["objects"]
    ids = objects[pbx["rootObject"]]["targets"]
    targets = {objects[i]["name"]: i for i in ids}
    require(len(ids) == len(targets) == 13, "expected 13 distinct targets")
    entry, = scheme.findall("./BuildAction/BuildActionEntries/BuildActionEntry")
    ref, = entry.findall("BuildableReference")
    app = targets["VirtualMac"]
    require(entry.get("buildForRunning") == "YES" and ref.get("BlueprintIdentifier") == app and
            ref.get("ReferencedContainer") == "container:VirtualMac.xcodeproj" and
            ref.get("BlueprintName") == "VirtualMac" and ref.get("BuildableName") == "VirtualMac.app",
            "shared scheme must build VirtualMac")
    dependencies = [objects[d]["target"] for d in objects[app]["dependencies"]]
    require(len(dependencies) == 12 and set(dependencies) == set(ids) - {app},
            "the app must depend directly on all 12 other targets")
    paths = {}
    for name, key in targets.items():
        target = objects[key]
        product = objects[target["productReference"]]
        require(target["isa"] == "PBXNativeTarget" and product["sourceTree"] == "BUILT_PRODUCTS_DIR",
                f"unexpected product for {name}")
        paths[name] = product["path"] + ("/VirtualMac" if key == app else "")
    require(len(set(paths.values())) == 13, "duplicate target product")
    return paths


def check_compile(pbx):
    check_steps(RESTORE["load_workflow"]("compile-check.yml"))
    check_probes((SCRIPTS / "ci-toolchain.sh").read_text(encoding="utf-8"))
    scheme = ET.parse(PROJECT / "xcshareddata/xcschemes/VirtualMac.xcscheme")
    paths = scheme_products(pbx, scheme)
    print("unsigned workflow: shared VirtualMac scheme covers 13 targets: " + ", ".join(paths))
    return paths


def check_products(directory, paths):
    # Fresh DerivedData, no external XPC, GuestTools or other payload required.
    missing = []
    for name, relative in paths.items():
        file = directory / relative
        size = file.stat().st_size if file.is_file() else 0
        print(f"{name}: {relative} ({size} bytes)")
        if not size:
            missing.append(name)
    require(not missing, f"missing or empty products in {directory}: {', '.join(missing)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--products", type=Path, help="also check an existing Release-iphoneos directory")
    args = parser.parse_args()
    standalone = runpy.run_path(str(SCRIPTS / "validate-standalone.py"))
    generator = runpy.run_path(str(SCRIPTS / "generate-xcode-project.py"))
    RESTORE["check_workflow"](generator["RESTORE"])
    paths = check_compile(standalone["checked_project"](generator))
    if args.products is not None:
        check_products(args.products, paths)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, ValueError, OSError, ET.ParseError) as exc:
        sys.exit(f"compile check failed: {exc}")
