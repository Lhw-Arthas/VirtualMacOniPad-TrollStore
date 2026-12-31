#!/usr/bin/env python3
"""Offline checks for the standalone source tree. No Apple tools required."""
from pathlib import Path
import json
import plistlib
import re
import runpy
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "VirtualMac"
HOST = BASE / "vz/host"
PROJECT = ROOT / "VirtualMac.xcodeproj"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load_project(path):
    # Parse the generated OpenStep subset independently of the generator.
    text = path.read_text(encoding="utf-8").removeprefix("// !$*UTF8*$!")
    tokens = re.finditer(r'\s+|"(?:[^"\\]|\\.)*"|[A-Za-z0-9_]+|[{}()=;,]|.', text)
    tokens = iter(m[0] for m in tokens if not m[0].isspace())

    def parse(token):
        if token == "{":
            result = {}
            while (key := next(tokens)) != "}":
                require(next(tokens) == "=" and key not in result, f"bad or duplicate key {key}")
                result[key] = parse(next(tokens))
                require(next(tokens) == ";", f"missing semicolon after {key}")
            return result
        if token == "(":
            result = []
            element = next(tokens)
            while element != ")":
                result.append(parse(element))
                delimiter = next(tokens)
                if delimiter == ")":
                    break
                require(delimiter == ",", f"bad list delimiter {delimiter}")
                element = next(tokens)
            return result
        if token.startswith('"'):
            return json.loads(token)
        require(token.isdecimal(), f"unexpected token {token}")
        return int(token)

    result = parse(next(tokens))
    require(next(tokens, None) is None, "trailing data")
    return result


def exact_file(path):
    require(path.is_file(), f"missing {path}")
    relative = path.relative_to(ROOT)
    folder = ROOT
    for part in relative.parts:
        if part == "..":
            folder = folder.parent
            continue
        require(part in {child.name for child in folder.iterdir()}, f"case mismatch {path}")
        folder /= part
    return path


def check_source(path, seen, includes=()):
    path = path.resolve()
    if path in seen:
        return
    seen.add(path)
    source = exact_file(path).read_text(encoding="utf-8")
    for delimiter, name in re.findall(r'^\s*#\s*(?:import|include)\s*(["<])([^">]+)[">]', source, re.M):
        roots = ([path.parent] if delimiter == '"' else []) + list(includes)
        candidates = [folder / name for folder in roots if (folder / name).is_file()]
        if not candidates and delimiter == "<":
            local = ("config.h", "device.h", "preflight.h", "conf.h", "node.h",
                     "node_list.h", "hashtable.h", "ptrarray.h")
            require(not includes or (name not in local and not name.startswith(("plist/", "libimobiledevice-glue/"))),
                    f"unresolved bundled header <{name}> in {path}")
            continue  # System SDK
        require(candidates, f"unresolved header {name} in {path}")
        check_source(candidates[0], seen, includes)
    # Exclude literals and comments before checking C/Objective-C delimiters.
    code = re.sub(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""", "", source, flags=re.S)
    stack = []
    pairs = {"]": "[", "}": "{", ")": "("}
    for char in re.findall(r"[][{}()]", code):
        if char in "[{(":
            stack.append(char)
        else:
            require(stack and stack.pop() == pairs[char], f"unexpected {char} in {path}")
    require(not stack, f"unclosed delimiters in {path}")
    if path.name != "VZGuestTools.m":  # Shell commands in this file run inside macOS.
        forbidden = r"/var/(?:jb|root|mobile|run/usbmuxd)|/tmp/|/Applications/VirtualMac|dpkg-query|RootHide|Sileo|pspawn_payload|libellekit|libhooker|(?<!\w)set[ug]id\("
        require(not re.search(forbidden, source), f"non-bundled dependency in {path}")


def main():
    pbx = load_project(PROJECT / "project.pbxproj")
    generator = runpy.run_path(str(BASE / "scripts/generate-xcode-project.py"))
    restore = generator["RESTORE"]
    restore["verify"]()
    require(pbx == generator["build_project"](), "regenerate project.pbxproj")
    objects = pbx["objects"]
    reached = set()

    def visit(key):
        if key in reached:
            return
        require(re.fullmatch(r"[A-F0-9]{24}", key) and key in objects, f"invalid UUID {key}")
        reached.add(key)
        obj = objects[key]
        for field in ("fileRef", "productReference", "target", "targetProxy", "containerPortal",
                      "remoteGlobalIDString", "mainGroup", "productRefGroup", "buildConfigurationList"):
            if field in obj:
                visit(obj[field])
        for field in ("children", "files", "buildPhases", "targets", "dependencies", "buildConfigurations"):
            for member in obj.get(field, []):
                visit(member)
        if obj["isa"] == "PBXFileReference" and obj["sourceTree"] == "SOURCE_ROOT":
            exact_file(ROOT / obj["path"])

    visit(pbx["rootObject"])
    require(reached == set(objects), f"orphan objects {set(objects) - reached}")
    project = objects[pbx["rootObject"]]
    targets = {objects[t]["name"]: objects[t] for t in project["targets"]}
    scheme = ET.parse(PROJECT / "xcshareddata/xcschemes/VirtualMac.xcscheme")
    blueprint = scheme.find(".//BuildableReference").attrib["BlueprintIdentifier"]
    app = targets["VirtualMac"]
    require(objects[blueprint] == app, "invalid scheme target")
    require({objects[objects[d]["target"]]["name"] for d in app["dependencies"]} ==
            set(targets) - {"VirtualMac"}, "missing app dependencies")
    seen, copied, sources = set(), set(), {}
    for name, target in targets.items():
        sources[name] = set()
        includes = []
        if name == "install-usbmuxd":
            configs = objects[target["buildConfigurationList"]]["buildConfigurations"]
            for config in configs:
                settings = objects[config]["buildSettings"]
                includes = [ROOT / path.removeprefix("$(SRCROOT)/") for path in settings["HEADER_SEARCH_PATHS"]]
                require(all(path.is_dir() for path in includes), "bad USBMux header path")
                require("HAVE_CONFIG_H=1" in settings["GCC_PREPROCESSOR_DEFINITIONS"]
                        and settings["USE_HEADERMAP"] == "NO", "USBMux configure settings")
        for phase_id in target["buildPhases"]:
            phase = objects[phase_id]
            for build_id in phase["files"]:
                ref = objects[objects[build_id]["fileRef"]]
                if phase["isa"] == "PBXSourcesBuildPhase":
                    path = ROOT / ref["path"]
                    require(path.name not in sources[name], f"duplicate {path} in {name}")
                    sources[name].add(path.name)
                    check_source(path, seen, includes)
                if phase["isa"] == "PBXCopyFilesBuildPhase":
                    require(phase["dstSubfolderSpec"] == 1, "invalid copy destination")
                    dest = (Path(phase["dstPath"]) / Path(ref["path"]).name).as_posix()
                    require(dest not in copied, f"duplicate output {dest}")
                    copied.add(dest)
    for name, required in {
        "VirtualMac": {"VZRuntimePaths.m", "VZPersonaSpawn.c", "VirtualMacApp.m"},
        "VZHostCompat": {"VZPersonaSpawn.c", "vzxpchook.m"},
        "install-launcher": {"install_launcher.c", "restore_supervisor.c"},
        "install-usbmuxd": {"main.c", "transport.c", "pairing.c", "device.c", "client.c",
                             "utils.c", "log.c", "collection.c", "thread.c", "plist.c", "bplist.c", "xplist.c"},
        "install-macos": {"install_macos.m", "NSViewShim.m"},
        "InstallationCompat": {"installationhook.m", "installation_usb_shim.m"},
        "LaunchServicesCompat": {"vmmhook.m", "pvg_trace.m"},
        "MetalCompat": {"metalshim.m", "native_bc_texture_support.m"},
    }.items():
        require(required <= sources[name], f"{name} missing {required - sources[name]}")
    required = {"Install/install-usbmuxd", "Install/install-launcher", "Install/install-macos", "Install/VZHostCompat.dylib",
                "VZHostCompat.dylib", "payload/Frameworks/LaunchServicesCompat.dylib",
                "payload/Frameworks/MetalCompat.dylib",
                "payload/Installation.xpc/Contents/Frameworks/InstallationCompat.dylib"}
    require(required <= copied, f"missing copy rules {required - copied}")
    info = plistlib.loads((HOST / "VirtualMac-Info.plist").read_bytes())
    require(info["MinimumOSVersion"] == "16.2" and info["CFBundleExecutable"] == "VirtualMac",
            "invalid Info.plist")
    ET.parse(HOST / "VirtualMacLaunchScreen.storyboard")
    spawn = (HOST / "VZPersonaSpawn.c").read_text(encoding="utf-8")
    for setting in ("posix_spawnattr_set_persona_np", "posix_spawnattr_set_persona_uid_np",
                    "posix_spawnattr_set_persona_gid_np", "POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE",
                    "setUID(attributes, 0)", "setGID(attributes, 0)"):
        require(setting in spawn, f"missing {setting}")
    env = (HOST / "VZRuntimePaths.m").read_text(encoding="utf-8")
    for key in re.findall(r'@"(VZ_\w+)":', env):
        require(f'"{key}"' in spawn, f"child missing {key}")
    require("NSDocumentDirectory" in env and "NSBundle.mainBundle.bundlePath" in env,
            "invalid storage or runtime root")
    for name in ("build-ipad-app.sh", "build-ipad-vm.sh", "build-ipad-installation.sh"):
        script = (BASE / "scripts" / name).read_text(encoding="utf-8")
        require("start-install.sh" not in script, f"{name} still requires a shell launcher")
        for command in script.split("xcrun --sdk iphoneos clang ")[1:]:
            command = command.split(" -o ", 1)[0]
            if "vzxpchook.m" in command or "VirtualMacApp.m" in command:
                require("VZPersonaSpawn.c" in command, f"{name} missing VZPersonaSpawn.c")
            if "VZAppSettings.m" in command or "vzboot.m" in command:
                require("VZRuntimePaths.m" in command, f"{name} missing VZRuntimePaths.m")
    audit = runpy.run_path(str(BASE / "scripts/validate-restore.py"))
    audit["check_restore"](restore, sources, copied)
    runtime = runpy.run_path(str(BASE / "scripts/validate-runtime.py"))
    runtime["check_profiles"](generator, objects, project, targets, copied)
    runtime["check_memory"]()
    print(f"standalone static audit passed: {len(objects)} objects, {len(targets)} targets, "
          f"{len(seen)} source/header paths, {len(copied)} copy destinations")


if __name__ == "__main__":
    main()
