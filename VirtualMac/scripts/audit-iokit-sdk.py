#!/usr/bin/env python3
"""Report target-scoped IOKit.tbd declarations for this unsigned build. No product inputs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import shlex
import sys

IO = runpy.run_path(str(Path(__file__).with_name("validate-iokit.py")))
require = IO["require"]
FRAMEWORK = "/System/Library/Frameworks/IOKit.framework/"
STUB = FRAMEWORK[1:] + "IOKit.tbd"
DEVICE = "arm64e-ios"
TRIPLE = "arm64e-apple-ios16.2"


def interfaces():
    rows = IO["inventory"]()
    names = sorted({"_" + row.symbol for row in rows})
    require(len(rows) == 31 and len(names) == 29, "unexpected interface inventory")
    return names


def check_links(log, sdk):
    """Match actual clang link commands, never a header probe, a warning or a response file."""
    links = {}
    for number, line in enumerate(log.splitlines(), 1):
        if " -dynamiclib " not in line or " -o " not in line:
            continue
        args = shlex.split(line)
        if not args or not args[0].endswith("/clang"):
            continue
        pairs = list(zip(args, args[1:]))
        for target in IO["UNITS"]:
            suffix = f"/Release-iphoneos/{target}.dylib"
            if not any(k == "-o" and v.endswith(suffix) for k, v in pairs):
                continue
            for flag, expected in (("-isysroot", sdk), ("-target", TRIPLE),
                                   ("-install_name", f"@rpath/{target}.dylib")):
                require([v for k, v in pairs if k == flag] == [expected], f"{target}: wrong {flag}")
            require(pairs.count(("-framework", "IOKit")) == 1 and args.count("-o") == 1
                    and target not in links, f"{target}: missing or ambiguous IOKit link")
            links[target] = {"line": number, "isysroot": sdk, "target": TRIPLE}
    require(links.keys() == IO["UNITS"].keys(), "expected both device links")
    return links


def provenance(report, sdk, commit, tools, build):
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and tools.splitlines()[:1] == ["Commit " + commit],
            "toolchain commit mismatch")
    matches = re.findall(r"^iphoneos SDK\n([0-9]+(?:\.[0-9]+)*)\n([^\n]+)$", tools, re.M)
    require(len(matches) == 1 and matches[0][1] == sdk, "toolchain SDK path mismatch")
    version = matches[0][0]
    require(Path(sdk).name in ("iPhoneOS.sdk", f"iPhoneOS{version}.sdk"), "wrong device SDK or version")
    report["sdk_version"] = version
    report["links"] = check_links(build, sdk)
    digests = re.findall(r"^([0-9a-f]{64})  " + re.escape(report["stub"]) + "$", tools, re.M)
    require(len(digests) == 1, "missing or ambiguous pre-build SHA-256 for this stub")
    report["pre_build_sha256"] = digests[0]


# Read the canonical TAPI v4 subset emitted as block mappings and flow lists.
# Unsupported syntax is an incomplete observation, never a search through raw text.
ATOM = re.compile(r"""'([^']*)'|"([^"\\]*)"|([a-zA-Z0-9_.$@/+?:-]+)""")
SEPARATOR = re.compile(r"\s*,\s*")


def v4_value(text):
    array = text.startswith("[")
    if array:
        require(text.endswith("]"), "unterminated flow list")
        text = text[1:-1].strip()
    values = []
    pos = 0
    while pos < len(text):
        match = ATOM.match(text, pos)
        require(match, "unsupported v4 scalar")
        values.append(match[match.lastindex])
        pos = match.end()
        if pos != len(text):
            delimiter = SEPARATOR.match(text, pos)
            require(array and delimiter, "invalid v4 separator")
            pos = delimiter.end()
    return values if array else values[0]


def v4_documents(text):
    docs = []
    doc = group = None
    lines = iter(re.sub(r"(?m)(?:^| +)#[^\n]*", "", text).splitlines())
    for line in lines:
        line = line.rstrip()
        if not line:
            continue
        if line == "--- !tapi-tbd":
            doc = {}
            docs.append(doc)
            group = None
            continue
        require(doc is not None, "expected v4 document header")
        if line == "...":
            doc = group = None
            continue
        field = re.fullmatch(r"(  - |    )?([a-z0-9-]+):(?: +(.+))?", line)
        require(field, "unsupported v4 field or indentation")
        prefix, key, value = field.groups()
        if prefix is None:
            group = None
            dest = doc
        else:
            require(group is not None, "unexpected v4 group field")
            if prefix == "  - ":
                group.append({})
            require(group, "expected v4 group item")
            dest = group[-1]
        require(key not in dest, f"duplicate v4 key {key}")
        if value is None:
            require(prefix is None and key in ("exports", "reexports", "undefineds", "reexported-libraries",
                                               "uuids", "allowable-clients", "parent-umbrella"),
                    f"unsupported v4 group {key}")
            dest[key] = group = []
        else:
            if value.startswith("["):
                while not value.endswith("]"):
                    more = next(lines, None)
                    require(more is not None and (not more.strip() or more.startswith(" ")), "broken flow list")
                    value += " " + more.strip()
            dest[key] = v4_value(value)
    require(docs and doc is None and all(d.get("tbd-version") == "4" for d in docs),
            "unsupported or truncated TAPI v4")
    return docs


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def strings(values):
    require(isinstance(values, list) and all(isinstance(v, str) and v for v in values),
            "expected a list of names")
    return values


def groups(obj, key):
    values = obj.get(key, [])
    require(isinstance(values, list) and all(isinstance(v, dict) for v in values), f"invalid {key}")
    return values


def library(doc, v5, names):
    """Index just the inventory's global C names by exact target within one document."""
    require(isinstance(doc, dict), "expected library object")
    info = groups(doc, "target_info") if v5 else [{"target": t} for t in strings(doc["targets"])]
    targets = strings([r["target"] for r in info])
    require(targets and len(set(targets)) == len(targets), "missing or duplicate target")
    slices = {r["target"]: dict(min_deployment=r.get("min_deployment"), symbols={}, libraries=[]) for r in info}

    def scope(group, fields):
        # In v5 omitting targets applies to every slice. Do not silently drop
        # an unrecognized selector and accidentally apply it to the device.
        require(group.keys() <= {"targets", *fields}, "unexpected target-group fields")
        selected = strings(group.get("targets", targets) if v5 else group["targets"])
        require(selected and len(set(selected)) == len(selected) and set(selected) <= slices.keys(),
                "invalid group targets")
        return selected

    installs = groups(doc, "install_names") if v5 else [{"name": doc["install-name"], "targets": targets}]
    for item in installs:
        name = item["name"]
        for t in scope(item, ("name",)):
            require(isinstance(name, str) and name and "install_name" not in slices[t],
                    "missing or ambiguous install name")
            slices[t]["install_name"] = name
    require(all("install_name" in s for s in slices.values()), "incomplete install names")
    for item in groups(doc, "reexported_libraries" if v5 else "reexported-libraries"):
        key = "names" if v5 else "libraries"
        for t in scope(item, (key,)):
            slices[t]["libraries"].extend(strings(item[key]))

    sections = ("exported_symbols", "reexported_symbols") if v5 else ("exports", "reexports")
    for section in sections:
        for index, item in enumerate(groups(doc, section)):
            if v5:
                selected = scope(item, ("text", "data"))
                fields = {}
                for segment in ("text", "data"):
                    entries = item.get(segment, {})
                    require(isinstance(entries, dict), f"invalid {segment} symbols")
                    for kind in ("global", "weak"):
                        fields[f"{segment}.{kind}"] = entries.get(kind, [])
            else:
                selected = scope(item, ("symbols", "weak-symbols", "thread-local-symbols",
                                        "objc-classes", "objc-eh-types", "objc-ivars"))
                fields = {key: item.get(key, []) for key in ("symbols", "weak-symbols")}
            for field, values in fields.items():
                for symbol in strings(values):
                    if symbol in names:
                        record = dict(kind="export" if section == sections[0] else "reexport",
                                      source=f"{section}[{index}].{field}", targets=selected)
                        for t in selected:
                            slices[t]["symbols"].setdefault(symbol, []).append(record)
    return slices


def device_records(target, root, inline, names):
    """Only traverse library reexports backed by a matching slice inside this very stub."""
    row = root[target]
    name = row["install_name"]
    result = dict(install_name=name, min_deployment=row["min_deployment"],
                  matches_unversioned=name == FRAMEWORK + "IOKit",
                  matches_versions_a=name == FRAMEWORK + "Versions/A/IOKit",
                  reexported_libraries=[], symbols={n: [] for n in names})
    pending = [(row, [name])]
    seen = set()
    while pending:
        current, chain = pending.pop()
        if chain[-1] in seen:
            continue
        seen.add(chain[-1])
        for lib in current["libraries"]:
            child = inline.get((lib, target))
            result["reexported_libraries"].append(dict(via=chain, name=lib, inlined=child is not None))
            if child:
                pending.append((child, chain + [lib]))
        for symbol, records in current["symbols"].items():
            for record in records:
                result["symbols"][symbol].append(dict(record, via=chain,
                    kind="reexport" if len(chain) > 1 else record["kind"]))
    symbols = result["symbols"]
    result["unverified"] = [n for n in names if not symbols[n]]
    result["multiple"] = [n for n in names if len(symbols[n]) > 1]
    for kind in ("export", "reexport"):
        result[kind + "_count"] = sum(len(v) == 1 and v[0]["kind"] == kind for v in symbols.values())
    return result


def inspect_stub(report, data):
    text = data.decode("utf-8")
    v5 = text.lstrip().startswith("{")
    if v5:
        obj = json.loads(text, object_pairs_hook=unique)
        require(obj["tapi_tbd_version"] == 5, "unsupported JSON TBD version")
        docs = [obj["main_library"], *groups(obj, "libraries")]
    else:
        docs = v4_documents(text)
    report["tbd_version"] = 5 if v5 else 4
    names = interfaces()
    root = library(docs[0], v5, names)
    report["targets"] = list(root)
    report["install_names"] = {t: s["install_name"] for t, s in root.items()}
    inline = {}
    for doc in docs[1:]:
        for target, row in library(doc, v5, names).items():
            key = row["install_name"], target
            require(key not in inline and report["install_names"].get(target) != key[0],
                    "ambiguous inlined library")
            inline[key] = row
    report["devices"] = devices = {}
    for target in root:
        if target not in ("arm64-ios", DEVICE):
            continue
        devices[target] = result = device_records(target, root, inline, names)
        if not (result["matches_unversioned"] or result["matches_versions_a"]):
            report["errors"].append(f"{target}: unexpected IOKit install name")
        for key in ("unverified", "multiple"):
            if result[key]:
                report["errors"].append(f"{target}: {len(result[key])} {key} symbol records")
    require(DEVICE in devices, f"no explicit {DEVICE} device slice")


def collect(sdk, commit, logs):
    path = sdk / STUB
    report = dict(commit=commit, sdk=str(sdk), stub=str(path), link_target=DEVICE, errors=[])
    try:
        tools = (logs / "toolchain.log").read_text(encoding="utf-8")
        build = (logs / "xcodebuild.log").read_text(encoding="utf-8")
        provenance(report, str(sdk), commit, tools, build)
        resolved = path.resolve(strict=True)
        require(sdk.is_absolute() and resolved.is_relative_to(sdk.resolve(strict=True)) and resolved.is_file(),
                "expected regular stub inside selected SDK")
        data = resolved.read_bytes()
        report.update(resolved_stub=str(resolved), size=len(data), sha256=sha256(data).hexdigest())
        require(report["pre_build_sha256"] == report["sha256"], "IOKit.tbd SHA-256 changed during build")
        inspect_stub(report, data)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        report["errors"].append(str(exc))
    report["complete"] = not report["errors"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", required=True, type=Path, help="current xcrun iPhoneOS SDK path")
    parser.add_argument("--commit", required=True, help="GITHUB_SHA for this build")
    parser.add_argument("--logs", required=True, type=Path, help="directory with toolchain.log and xcodebuild.log")
    args = parser.parse_args(argv)
    report = collect(args.sdk, args.commit, args.logs)
    print(json.dumps(report, indent=2))
    for error in report["errors"]:
        print(f"IOKit SDK evidence incomplete: {error}", file=sys.stderr)
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
