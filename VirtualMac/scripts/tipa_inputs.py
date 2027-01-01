#!/usr/bin/env python3
"""Prepare the standalone inputs and overlay only external files on the unsigned Xcode app."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import runpy
import shutil
import stat
import tarfile

SCRIPTS = Path(__file__).resolve().parent
payload = runpy.run_path(str(SCRIPTS / "validate-payload.py"))
require = payload["require"]
APP_RULES = {"xcode", "deb-icon"}
DEB_RULES = {"deb-file", "deb-link", "deb-vmm-plist", "deb-reroute16", "deb-xpc16"}
APP_FIELDS = {"CFBundleIdentifier": "com.mac.virtual", "CFBundleExecutable": "VirtualMac",
              "MinimumOSVersion": "16.2", "UIDeviceFamily": [2]}


def checked_plan():
    generator = runpy.run_path(str(SCRIPTS / "generate-xcode-project.py"))
    expected = payload["expected_entries"](payload["evidence"](), generator)
    plan = payload["check_manifest"](payload["read_manifest"](), expected)
    counts = Counter(item.rule for item in plan.values())
    require(counts == {"xcode": 14, "deb-icon": 5, "guest-tools": 1, "deb-file": 34,
                       "deb-link": 15, "deb-vmm-plist": 1, "deb-reroute16": 1, "deb-xpc16": 2},
            f"unexpected input counts: {counts}")
    payload["check_layout"](plan, {p: None if e.symlink == "-" else e.symlink for p, e in plan.items()})
    return plan


def report(name, data):
    (Path(os.environ["LOGS"]) / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def release_members(plan, members):
    """Select exact reviewed tar members. Never use archive names as output paths."""
    evidence = payload["evidence"]()
    wanted = {item.source: item for item in plan.values() if item.rule in DEB_RULES}
    require(len(wanted) == 53, "expected 53 distinct release sources")
    selected = {}
    for member in members:
        source = member.name.removeprefix("./")
        if source not in wanted:
            continue
        item = wanted[source]
        name = item.app_path
        require(name not in selected, f"duplicate release member: {source}")
        require(member.size == int(evidence[source]["bytes"]), f"wrong release size: {source}")
        if item.rule == "deb-link":
            require(member.issym() and member.linkname == item.symlink, f"wrong release link: {source}")
        else:
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse(),
                    f"expected ordinary release file: {source}")
        selected[name] = member
    missing = sorted(e.app_path for e in wanted.values() if e.app_path not in selected)
    require(not missing, f"missing release members for: {missing}")
    return selected


def make_vmm(data):
    info = payload["load_info"](data)
    # Drop obsolete platform/build tags, without inventing an SDK or changing the XPC configuration.
    final = {key: value for key, value in info.items() if key not in payload["VMM_PLATFORM_KEYS"]}
    final.update(CFBundleSupportedPlatforms=["iPhoneOS"], MinimumOSVersion="16.2")
    return plistlib.dumps(final, fmt=plistlib.FMT_BINARY, sort_keys=False)


def write_new(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(mode & 0o777)


def release(plan, tree):
    evidence = payload["evidence"]()
    with payload["AUDIT"]["data_tar"](Path(os.environ["DEB"]).read_bytes()) as archive:
        for name, member in release_members(plan, archive).items():
            item = plan[name]
            row = evidence[item.source]
            dest = tree / name
            print(f"{item.source} -> {name}", flush=True)
            if item.rule == "deb-link":
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.symlink_to(item.symlink)
                continue
            data = archive.extractfile(member).read()
            payload["AUDIT"]["verify"](data, row["sha256"], name)
            if item.rule == "deb-vmm-plist":
                original = data
                write_new(Path(os.environ["SOURCE_PLIST"]), original, 0o644)
                data = make_vmm(original)
                keys = payload["VMM_PLATFORM_KEYS"] | payload["VMM_IDENTITY"].keys()
                report("vmm.json", {stage: {k: v for k, v in payload["load_info"](blob).items() if k in keys}
                                    for stage, blob in (("original", original), ("final", data))})
                payload["check_vmm_plist"](data, row, original)
            elif item.rule == "deb-reroute16":
                # Use the existing patch on the selected bytes only. Undo it in memory to verify provenance.
                data = payload["PATCH"]["redirect"](data)
                payload["AUDIT"]["verify"](payload["original_client"](data), row["sha256"], name)
                print(f"{name}: private mux.sock route, restored SHA-256 {row['sha256']}")
            # The pinned 1.2.4 VMM ships as 0644. Both XPC processes must be executable.
            mode = 0o755 if item.rule == "deb-xpc16" else member.mode
            write_new(dest, data, mode)


def guest(plan, tree):
    path = Path(os.environ["GUEST"])
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"invalid GuestTools archive: {path.name}")
    members = []
    try:
        with tarfile.open(path, "r:gz") as archive:
            for item in archive:
                members.append({"name": item.name, "bytes": item.size, "mode": f"{item.mode:04o}",
                                "type": item.type.decode("ascii", errors="replace")})
            payload["check_guest"](archive.getmembers())
    finally:
        report("guest-members.json", members)
    write_new(tree / payload["GUEST"], path.read_bytes(), info.st_mode)
    print(f"{payload['GUEST']}: checked 46 files including both Gamepad members")


def inspect_product(root, plan):
    """Check the entire Xcode app before copying. Only the deb may introduce links."""
    external = {name.casefold() for name, item in plan.items() if item.rule not in APP_RULES}
    files = set()

    def visit(path):
        name = path.relative_to(root).as_posix()
        require(name.casefold() not in external, f"refusing to overwrite Xcode path: {name}")
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            for child in path.iterdir():
                visit(child)
        else:
            require(path != root and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                    f"unexpected link or special file in Xcode app: {name}")
            files.add(name)

    visit(root)
    return files


def product_app():
    return Path(os.environ["PRODUCTS"]) / "VirtualMac.app"


def inputs(plan, tree):
    app = product_app()
    files = inspect_product(app, plan)
    expected = {name for name, item in plan.items() if item.rule in APP_RULES}
    for name in sorted(files & expected):
        source = app / name
        write_new(tree / name, source.read_bytes(), source.lstat().st_mode)
    require(expected <= files, f"missing Xcode app inputs: {sorted(expected - files)}")


def describe(path, link):
    info = path.lstat()
    if link is None:
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"expected regular file: {path}")
        data = path.read_bytes()
    else:
        require(stat.S_ISLNK(info.st_mode) and os.readlink(path) == link, f"wrong link: {path}")
        data = link.encode("utf-8")
    return {"bytes": len(data), "sha256": sha256(data).hexdigest(), "mode": f"{stat.S_IMODE(info.st_mode):04o}",
            "link": link}


def record_inputs(plan, tree):
    actual = payload["scan_tree"](tree, plan)
    entries = {}
    for name, item in plan.items():
        origin = item.source
        if item.rule in APP_RULES:
            origin = "Release-iphoneos/VirtualMac.app/" + name
        elif item.rule == "guest-tools":
            origin = "guest-tools/VirtualMacGuestTools.tar.gz"
        entries[name] = {"rule": item.rule, "source": item.source, "origin": origin}
        if name in actual:
            entries[name].update(describe(tree / name, actual[name]))
    report("inputs.json", {"found": len(actual), "missing": sorted(plan.keys() - actual.keys()),
                           "entries": entries})
    return actual


def check_app_info(data):
    info = payload["load_info"](data)
    for key, value in APP_FIELDS.items():
        require(info.get(key) == value, f"Info.plist: expected {key}={value!r}, got {info.get(key)!r}")
    require(type(info["UIDeviceFamily"][0]) is int, "Info.plist: expected integer UIDeviceFamily")
    return {key: info[key] for key in APP_FIELDS}


def assemble(plan, tree):
    actual = payload["scan_tree"](tree, plan)
    links = payload["check_layout"](plan, actual)
    source = product_app()
    files = inspect_product(source, plan)
    app = Path(os.environ["APP"])
    shutil.copytree(source, app, symlinks=True, copy_function=shutil.copy)
    for name, item in plan.items():
        dest = app / name
        if item.rule in APP_RULES:
            require(name in files, f"missing Xcode app input: {name}")
        elif name in links:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(links[name])
        else:
            path = tree / name
            write_new(dest, path.read_bytes(), path.lstat().st_mode)
        require(describe(dest, actual[name]) == describe(tree / name, actual[name]),
                f"assembled input differs from validated file: {name}")
    require("Info.plist" in files, "missing app Info.plist")
    info = check_app_info((app / "Info.plist").read_bytes())
    report("app-info.json", info)
    print(f"Preserved {len(files)} Xcode files and verified 19 existing + 54 external inputs: {info}")


def main():
    stages = {"release": release, "guest": guest, "inputs": inputs, "assemble": assemble}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=stages)
    stage = parser.parse_args().stage
    plan = checked_plan()
    tree = Path(os.environ["TREE"])
    if stage == "assemble":
        assemble(plan, tree)
        return
    if stage == "release":
        tree.mkdir(parents=True)
    else:
        # Reject substituted parents before writing additional files.
        payload["scan_tree"](tree, plan)
    try:
        stages[stage](plan, tree)
    finally:
        actual = record_inputs(plan, tree)
    expected = {p: e for p, e in plan.items() if stage == "inputs" or e.rule in DEB_RULES
                or (stage == "guest" and e.rule == "guest-tools")}
    payload["check_layout"](expected, actual)
    print(f"{stage}: verified {len(actual)}/73 input paths")


if __name__ == "__main__":
    main()
