"""Read-only GuestTools contract for validate-payload.py. Never run the recipes."""
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import stat
import tarfile
from xml.parsers.expat import ExpatError

ROOT = Path(__file__).resolve().parents[1]
RECIPE = "scripts/build-guest-tools.sh"
ARCHIVE = "GuestTools/VirtualMacGuestTools.tar.gz"
LIBRARY = "Library/VirtualMac"
TITLE = "Virtual Mac Guest Tools"
APP = f"{LIBRARY}/{TITLE}.app"
CONTENTS = APP + "/Contents"
RESOURCES = CONTENTS + "/Resources"
MAIN = f"{CONTENTS}/MacOS/{TITLE}"
OPENGL = LIBRARY + "/OpenGLPVGCompat.dylib"
LABEL = "com.mac.virtual.guest-tools"
AGENT = f"Library/LaunchAgents/{LABEL}.plist"
GAMEPAD = LIBRARY + "/Gamepad"
RECEIVER = GAMEPAD + "/VirtualMacGamepadReceiver"
COMMAND = GAMEPAD + "/Start VirtualMac Gamepad.command"
EXECUTABLES = {MAIN, OPENGL, RECEIVER, COMMAND}
LOCALIZATIONS = "resources/Localizations"
CATALOG = "assets/GuestToolsSymbols.xcassets"
# Pin guest artwork independently of the five host app icons. SVG uses LF.
SYMBOLS = {
    "vm.laptopcomputer": "9d522663034de2e0d71e0dbcb8e794b2c01403b65d1f975ed05ad9d51d5b9cb1",
    "vm.laptopcomputer.badge.checkmark": "dae19e72f873d5b434babdafd4735a11ede79af92aca108b531f200eadcaf0af",
}
ICON_HASH = "b1a43e2f28e6e93fa62f0e77a05b1bddebbc93e89456b85ada5ccda05df43922"


def require(ok, message):
    if not ok:
        raise ValueError(f"GuestTools: {message}")


def read(path):
    file = ROOT
    for part in PurePosixPath(path).parts:
        require(part in {p.name for p in file.iterdir()}, f"missing or misnamed {path}")
        file /= part
        info = file.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not
                (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
                f"linked input {path}")
    require(file.is_file() and file.stat().st_size, f"empty or non-file input {path}")
    return file.read_bytes()


def text(path):
    return read(path).decode("utf-8").replace("\r\n", "\n")


def plist(path):
    class UniqueKeys(dict):
        def __setitem__(self, key, value):
            require(key not in self, f"duplicate key {key} in {path}")
            super().__setitem__(key, value)

    try:
        data = plistlib.loads(read(path), dict_type=UniqueKeys)
    except (plistlib.InvalidFileException, ExpatError) as error:
        raise ValueError(f"GuestTools: invalid plist {path}") from error
    require(isinstance(data, dict), f"expected dictionary in {path}")
    return data


def locales():
    names = sorted(p.stem for p in (ROOT / LOCALIZATIONS).glob("*.lproj"))
    require(len(names) == len(set(s.casefold() for s in names)) == 37, "expected 37 localizations")
    return names


def check_resources(app, regions):
    info = plist("vz/guest/VirtualMacGuestTools-Info.plist")
    for key, value in {"CFBundleIdentifier": LABEL, "CFBundleExecutable": TITLE,
                       "CFBundleIconFile": "VirtualMac", "CFBundlePackageType": "APPL",
                       "LSMinimumSystemVersion": "12.0"}.items():
        require(info.get(key) == value, f"wrong {key} in guest Info.plist")
    agent = plist("vz/guest/" + PurePosixPath(AGENT).name)
    require(agent.get("Label") == LABEL and agent.get("ProgramArguments") == ["/" + MAIN]
            and "Program" not in agent and agent.get("RunAtLoad") is True
            and agent.get("LimitLoadToSessionType") == "Aqua", "wrong LaunchAgent or executable")
    rights = plist("vz/development/probes/GamepadHIDProbe.entitlements")
    require(len(rights) == 1 and rights.get("com.apple.developer.hid.virtual.device") is True,
            "wrong macOS receiver entitlements")
    require(sha256(read("assets/VirtualMacGuest.png")).hexdigest() == ICON_HASH, "wrong guest PNG")
    require(json.loads(text(f"{CATALOG}/Contents.json"))["info"]["version"] == 1, "symbol catalog")
    for symbol, digest in SYMBOLS.items():
        catalog = json.loads(text(f"{CATALOG}/{symbol}.symbolset/Contents.json"))
        svg = text(f"assets/icons/{symbol}.svg")
        require(catalog["symbols"] == [{"filename": symbol + ".svg", "idiom": "universal"}]
                and sha256(svg.encode()).hexdigest() == digest and f'@"{symbol}"' in app,
                f"wrong symbol input or reference: {symbol}")
    require(locales() == sorted(regions), "guest and app languages differ")
    keys = set(re.findall(r'VML\(@"((?:[^"\\]|\\.)*)"\)', app))
    require("Open Gamepad Script Folder" in keys, "missing Gamepad menu")
    for locale in regions:
        strings = text(f"{LOCALIZATIONS}/{locale}.lproj/Localizable.strings")
        require(keys <= set(re.findall(r'^"((?:[^"\\]|\\.)*)"\s*=', strings, re.M)),
                f"missing guest strings in {locale}")


def commands(path):
    source = re.sub(r"\\\n[ \t]*", "", text(path))
    return [line.strip() for line in source.splitlines() if not line.lstrip().startswith("#")]


def check_recipes():
    # Only compare logical shell lines. Cleanup paths also mention obsolete tools.
    build = commands(RECIPE)
    for line in (
        'OUT="${VZ_GUEST_TOOLS_BUILD:-$VZ_BUILD_ROOT/guest-tools}"',
        'OPENGL_OUT="$VZ_BUILD_ROOT/guest-opengl"',
        'GAMEPAD_RECEIVER="$VZ_BUILD_ROOT/guest-gamepad-probe"',
        'APP="$OUT/Virtual Mac Guest Tools.app"', 'CONTENTS="$APP/Contents"',
        'MACOS="$CONTENTS/MacOS"', 'RESOURCES="$CONTENTS/Resources"',
        'SYMBOL_CATALOG="$OUT/VirtualMacGuestTools.xcassets"',
        '"$SCRIPT_DIR/development/build-opengl-guest-compat.sh"',
        '"$SCRIPT_DIR/development/build-guest-gamepad-probe.sh"',
        'cp "$VZ_REPO_ROOT/vz/guest/VirtualMacGuestTools-Info.plist" "$CONTENTS/Info.plist"',
        'for architecture in arm64 x86_64; do',
        'xcrun lipo -create "$OUT/VirtualMacGuestTools.arm64" "$OUT/VirtualMacGuestTools.x86_64" '
        '-output "$MACOS/Virtual Mac Guest Tools"',
        'cp -R "$VZ_REPO_ROOT/assets/GuestToolsSymbols.xcassets" "$SYMBOL_CATALOG"',
        'for symbol in vm.laptopcomputer vm.laptopcomputer.badge.checkmark; do',
        'symbolset="$SYMBOL_CATALOG/$symbol.symbolset"',
        'cp "$VZ_REPO_ROOT/assets/icons/$symbol.svg" "$symbolset/$symbol.svg"',
        'xcrun actool --compile "$RESOURCES" --platform macosx --minimum-deployment-target 12.0 '
        '"$SYMBOL_CATALOG" >/dev/null',
        'for localization in "$VZ_REPO_ROOT/resources/Localizations/"*.lproj; do',
        'destination="$RESOURCES/$(basename "$localization")"',
        'cp "$localization/Localizable.strings" "$destination/"',
        'iconutil -c icns "$ICONSET" -o "$RESOURCES/VirtualMac.icns"',
        'codesign --force --sign - "$APP"',
        'cp "$OPENGL_OUT/OpenGLPVGCompat.dylib" "$OUT/OpenGLPVGCompat.dylib"',
        'cp "$GAMEPAD_RECEIVER" "$OUT/VirtualMacGamepadReceiver"',
        'PAYLOAD="$OUT/payload"',
    ):
        require(build.count(line) == 1, f"missing or repeated recipe line: {line}")
    require(sum(line.startswith('xcrun --sdk macosx clang -arch "$architecture" ') and '-mmacosx-version-min=12.0' in line
                and line.endswith('"$VZ_REPO_ROOT/vz/guest/VirtualMacGuestToolsApp.m" '
                                  '-o "$OUT/VirtualMacGuestTools.$architecture"') for line in build) == 1
            and sum(line.startswith("sips ") and '"$VZ_REPO_ROOT/assets/VirtualMacGuest.png"' in line
                    for line in build) == 2, "app source or icon conversion")
    for path in (COMMAND, AGENT):
        name = PurePosixPath(path).name
        require(build.count(f'cp "$VZ_REPO_ROOT/vz/guest/{name}" "$OUT/{name}"') == 1,
                f"wrong input for {path}")
    copies = ['cp -R "$APP" "$PAYLOAD/Library/VirtualMac/"']
    for path in (OPENGL, RECEIVER, COMMAND, AGENT):
        dest = PurePosixPath(path)
        copies.append(f'cp "$OUT/{dest.name}" "$PAYLOAD/{dest.parent}/"')
    require([line for line in build if line.startswith("cp ") and "$PAYLOAD" in line] == copies,
            "wrong guest payload copies")
    require([line for line in build if line.startswith("chmod ")] ==
            [f'chmod 755 "$PAYLOAD/{RECEIVER}" "$PAYLOAD/{COMMAND}"'], "Gamepad chmod")
    require(build.count('xattr -cr "$PAYLOAD"') == 1 and [line for line in build if line.startswith("tar ")] ==
            ['tar -C "$PAYLOAD" -czf "$OUT/VirtualMacGuestTools.tar.gz" Library'], "archive output")
    legacy = commands("scripts/build-ipad-app.sh")
    require([line for line in legacy if line.startswith("cp ") and "GuestTools" in line] ==
            [f'cp "$VZ_BUILD_ROOT/guest-tools/VirtualMacGuestTools.tar.gz" "$APP/{ARCHIVE}"'],
            "app copy reference")

    gl = commands("scripts/development/build-opengl-guest-compat.sh")
    slices = " ".join(f'"$OUT/OpenGLPVGCompat.{arch}.dylib"' for arch in ("x86_64", "arm64", "arm64e"))
    require('SOURCE="$VZ_REPO_ROOT/vz/guest/OpenGLPVGCompat.m"' in gl
            and 'OUT="${VZ_OPENGL_GUEST_BUILD:-$VZ_BUILD_ROOT/guest-opengl}"' in gl
            and "for architecture in x86_64 arm64 arm64e; do" in gl
            and any(line.startswith('xcrun --sdk macosx clang -arch "$architecture" -dynamiclib ')
                    and "-mmacosx-version-min=12.0" in line
                    and '"$SOURCE" -o "$OUT/OpenGLPVGCompat.$architecture.dylib"' in line for line in gl)
            and f'xcrun lipo -create {slices} -output "$OUT/OpenGLPVGCompat.dylib"' in gl,
            "wrong OpenGL recipe")
    pad = commands("scripts/development/build-guest-gamepad-probe.sh")
    require('SOURCE="$REPO_ROOT/vz/development/probes/gamepad_hid_probe.m"' in pad
            and 'ENTITLEMENTS="$REPO_ROOT/vz/development/probes/GamepadHIDProbe.entitlements"' in pad
            and 'BINARY="$BUILD_ROOT/guest-gamepad-probe"' in pad
            and any(line.startswith("xcrun --sdk macosx clang -arch arm64 -mmacosx-version-min=13.0 ")
                    and '"$SOURCE"' in line and line.endswith('-o "$BINARY"') for line in pad)
            and any('--entitlements "$ENTITLEMENTS"' in line and '"$BINARY"' in line for line in pad),
            "wrong Gamepad receiver recipe")
    # These are additional inputs of the legacy helpers, never guest members.
    for lines, var, root, name in ((gl, "PROBE_SOURCE", "VZ_REPO_ROOT", "opengl-renderer.c"),
                                   (pad, "SENDER_SOURCE", "REPO_ROOT", "gamepad_udp_sender.m")):
        path = f"vz/development/probes/{name}"
        require(f'{var}="$' + root + f'/{path}"' in lines, f"wrong helper source {path}")
        read(path)


def check_runtime(app):
    host = text("vz/host/VZGuestTools.m")
    install = host.partition("static void VZGuestToolsInstallPayload(")[2].split("\n}", 1)[0]
    lookup = re.findall(r'NSString \*directory = \[NSBundle\.mainBundle\.resourcePath\s+'
                        r'stringByAppendingPathComponent:@"([^"]+)"\];\s+'
                        r'NSData \*archive = \[NSData dataWithContentsOfFile:\[directory\s+'
                        r'stringByAppendingPathComponent:@"([^"]+)"\]\];', install)
    require(lookup == [tuple(ARCHIVE.split("/"))] and
            host.count('@"VirtualMacGuestTools.tar.gz"') == 1, "wrong bundle resource lookup")
    # Join adjacent C literals to check the actual guest-side install paths.
    shell = re.sub(r'"\s*\n\s*"', "", install)
    for fragment in (
        'VZGuestToolsWriteFile(@"/tmp/VirtualMacGuestTools.tar.gz", archive,',
        '/usr/bin/tar --no-same-owner -xmzf /tmp/VirtualMacGuestTools.tar.gz -C /tmp/VirtualMacGuestToolsPayload;',
        f"/bin/cp -R '/tmp/VirtualMacGuestToolsPayload/{APP}' /{LIBRARY}/;",
        f"/bin/cp -f /tmp/VirtualMacGuestToolsPayload/{OPENGL} /{OPENGL};",
        f"/bin/cp -R /tmp/VirtualMacGuestToolsPayload/{GAMEPAD} /{GAMEPAD} ",
        f"/bin/chmod 755 /{OPENGL} '/{MAIN}';",
        f"/bin/chmod 755 /{RECEIVER} '/{COMMAND}' ",
        f"/bin/cp -f /tmp/VirtualMacGuestToolsPayload/{AGENT} /{AGENT}.new;",
        f"/bin/mv -f /{AGENT}.new /{AGENT};",
    ):
        require(shell.count(fragment) == 1, f"wrong runtime reference: {fragment}")
    require(f'VMLibrary = @"/{LIBRARY}";' in app and f'@"/{COMMAND}"' in app
            and app.count('stringByAppendingPathComponent:@"OpenGLPVGCompat.dylib"') == 3
            and "fileExistsAtPath:VMGamepadScriptPath" in app and "fileURLWithPath:VMGamepadScriptPath" in app
            and "int main(" in app, "guest app references")
    script = text("vz/guest/" + PurePosixPath(COMMAND).name)
    receiver = text("vz/development/probes/gamepad_hid_probe.m")
    require(script.startswith("#!/bin/bash\n") and 'receiver="$script_directory/VirtualMacGamepadReceiver"' in script
            and 'sudo "$receiver" --transport "$transport" --port "$port"' in script
            and "\nport=25863\n" in script and "kGamepadDefaultPort = 25863," in receiver
            and "IOHIDUserDeviceCreateWithProperties(" in receiver
            and "VZGamepadVsockPort = 25863," in text("vz/host/VZGamepadBridge.m"),
            "wrong Gamepad receiver or port")
    require("INTERPOSE(pvg_iogl_property," in text("vz/guest/OpenGLPVGCompat.m"), "OpenGL source")


def check_sources(regions):
    app = text("vz/guest/VirtualMacGuestToolsApp.m")
    check_resources(app, regions)
    check_recipes()
    check_runtime(app)


def files():
    return EXECUTABLES | {AGENT, CONTENTS + "/Info.plist", CONTENTS + "/_CodeSignature/CodeResources",
                          RESOURCES + "/Assets.car", RESOURCES + "/VirtualMac.icns"} | {
        f"{RESOURCES}/{locale}.lproj/Localizable.strings" for locale in locales()}


def check_members(members):
    """Inspect tar metadata only. Directory headers are optional, file entries are not."""
    required = files()
    folders = {str(p) for name in required for p in PurePosixPath(name).parents if str(p) != "."}
    seen = set()
    for member in members:
        name = member.name
        require(name not in seen, f"duplicate GuestTools member: {name}")
        seen.add(name)
        if name in folders:
            require(member.isdir() and member.size == 0, f"expected directory: {name}")
        else:
            require(name in required and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                    and not member.issparse() and member.size > 0, f"invalid GuestTools member: {name}")
        if name in EXECUTABLES or name in folders:
            require(member.mode == 0o755, f"not executable with mode 0755: {name}")
        else:
            require(member.mode == 0o644, f"expected mode 0644: {name}")
    require(required <= seen, f"missing GuestTools members: {sorted(required - seen)}")
