#!/usr/bin/env python3
"""Static checks for the standalone executable profiles and guest RAM policy."""
from pathlib import Path
import plistlib
import re

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "VirtualMac"


def read(path):
    return (BASE / path).read_text(encoding="utf-8")


def require(ok, message):
    if not ok:
        raise ValueError(message)


class UniqueKeys(dict):
    def __setitem__(self, key, value):
        require(key not in self, f"duplicate entitlement: {key}")
        super().__setitem__(key, value)


def profile(path):
    values = plistlib.loads((ROOT / path).read_bytes(), dict_type=UniqueKeys)
    require(isinstance(values, dict) and all(type(v) in (bool, list) for v in values.values()),
            f"expected boolean or array entitlements in {path}")
    return values


def check_profiles(generator, objects, project, targets, copied):
    paths = generator["PROCESS_ENTITLEMENTS"]
    env = dict(re.findall(r'^#define VZ_(\w+)_RELATIVE "([^"]+)"',
                          read("vz/host/VZRuntimeEnvironment.h"), re.M))
    tools = {env[key] for key in ("LAUNCHER", "INSTALL_TOOL", "MUX_TOOL")}
    require(set(paths) == tools | {"VirtualMac", env["VMM"], env["INSTALLATION"]}
            and tools <= copied, "process profiles disagree with runtime paths")

    def settings(owner):
        for config in objects[owner["buildConfigurationList"]]["buildConfigurations"]:
            yield objects[config]["buildSettings"]

    for config in settings(project):
        require(config["CODE_SIGNING_ALLOWED"] == config["CODE_SIGNING_REQUIRED"] == "NO"
                and "CODE_SIGN_ENTITLEMENTS" not in config, "unexpected project signing settings")
    for name, target in targets.items():
        product = target["productType"].split("product-type.")[-1]
        executable = {"application": name, "tool": "Install/" + name}.get(product)
        expected = paths[executable] if executable else None
        for config in settings(target):
            require(config.get("CODE_SIGN_ENTITLEMENTS") == expected and
                    config.get("CODE_SIGNING_ALLOWED", "NO") == "NO", f"bad profile for {name}")

    persona = "com.apple.private.persona-mgmt"
    platform = "platform-application"
    unsandboxed = "com.apple.private.security.no-sandbox"
    memory = {"com.apple.developer.kernel.increased-memory-limit": True,
              "com.apple.developer.kernel.extended-virtual-addressing": True}
    guest = {"com.apple.vm.hypervisor": True, "com.apple.vm.networking": True,
             "com.apple.vm.device-access": True}
    base = {platform: True, unsandboxed: True, persona: True,
            "com.apple.private.security.container-required": False, **memory, **guest}
    require(profile("app.entitlements") == base, "expected the nine typed app declarations")
    profiles = {exe: profile(path) for exe, path in paths.items()}
    helper = {unsandboxed: True, "com.apple.private.security.no-container": True}
    launcher = {**helper, platform: True}
    vz = {"com.apple.security.virtualization": True, "com.apple.private.virtualization": True}
    graphics = {"com.apple.private.IOSurface.wiredSendRights": True,
                "com.apple.security.exception.iokit-user-client-class": ["IOSurfaceRootUserClient"]}
    jetsam = "com.apple.private.memorystatus"
    require(profiles["VirtualMac"] == {**base, **vz, **graphics, jetsam: True,
                                      "com.apple.virtualization.avp.videotoolbox": True},
            "invalid standalone UIKit profile")
    require(profiles[env["INSTALL_TOOL"]] == {**helper, **vz, **graphics, platform: True, persona: True},
            "install-macos hosts VZHostCompat and starts both XPC services")
    require(profiles[env["LAUNCHER"]] == launcher,
            f"unexpected permissions for {env['LAUNCHER']}")
    require(profiles[env["MUX_TOOL"]] == helper,
            f"unexpected permissions for {env['MUX_TOOL']}")
    common = {**helper, **vz, platform: True, "get-task-allow": True,
              "com.apple.usb.hostcontrollerinterface": True}
    for role, required in {
        "VMM": {**common, **memory, **guest, jetsam: True, "com.apple.private.hypervisor": True,
                "com.apple.security.hypervisor": True, "com.apple.private.IOSurface.wiredSendRights": True},
        "INSTALLATION": {**common, "com.apple.diskimages.attach": True,
                         "com.apple.private.DeviceSupportUpdater.requestor": True},
    }.items():
        values = profiles[env[role]]
        require(persona not in values and all(values.get(k) is v for k, v in required.items()),
                f"invalid {role} XPC profile")
    require(not (memory.keys() | guest.keys()) & profiles[env["INSTALLATION"]].keys(),
            "Installation.xpc should not have VMM permissions")
    install = read("scripts/build-ipad-installation.sh")
    for binary, variable, role in (("USBMUXD", "HELPER_ENTS", "MUX_TOOL"),
                                   ("INSTALL_LAUNCHER", "LAUNCHER_ENTS", "LAUNCHER"),
                                   ("INSTALL_TOOL", "TOOL_ENTS", "INSTALL_TOOL")):
        path = paths[env[role]].removeprefix("VirtualMac/")
        pair = '"$%s" "$%s"' % (variable, binary)
        require(f'{variable}="$VZ_REPO_ROOT/{path}"' in install and
                "ldid -S" + pair in install and "    " + pair in install, f"stale profile for {binary}")
    print("process audit passed: 9 base keys, 4 executable targets, 2 XPC profiles, unsigned project")


def check_memory():
    policy = read("vz/host/VZMemoryPolicy.h")

    # Extract the operands from the source and reject a changed expression.
    def numbers(pattern):
        match = re.search(pattern, policy)
        require(match, f"unexpected RAM expression: {pattern}")
        return tuple(map(int, match.groups()))

    minimum, = numbers(r"#define VZ_MINIMUM_MEMORY_BYTES \((\d+)ULL << 30\)")
    restore, = numbers(r"#define VZ_RESTORE_MEMORY_BYTES \((\d+)ULL << 30\)")
    reserve, = numbers(r"availableGiB = hostGiB > (\d+) \? hostGiB - \1 : 0;")
    cap, = numbers(r"return MAX\(VZ_MINIMUM_MEMORY_BYTES, MIN\((\d+)ULL, availableGiB\) << 30\);")
    threshold, high, low = numbers(r"preferredGiB = hostGiB >= (\d+) \? (\d+) : (\d+);")
    require((minimum, restore) == (2, 4) and
            policy.count("hostGiB = NSProcessInfo.processInfo.physicalMemory >> 30;") == 2 and
            "return MIN(preferredGiB << 30, VZDeviceMemoryLimit());" in policy, "wrong units or defaults")
    gib = 1 << 30
    for physical, default, maximum in [
        (0, 2, 2), (3*gib-1, 2, 2), (3*gib, 2, 2), (4*gib, 2, 2), (5*gib, 3, 3),
        (6*gib, 4, 4), (8*gib-1, 4, 5),
        (8*gib, 4, 6), (12*gib-1, 4, 9), (12*gib, 8, 10), (16_000_000_000, 8, 12),
        (16*gib-1, 8, 12), (16*gib, 8, 12), (32*gib, 8, 12),
    ]:
        host = physical >> 30
        limit = max(minimum, min(cap, host - reserve))
        selected = min(high if host >= threshold else low, limit)
        require((selected, limit) == (default, maximum), f"incorrect RAM boundary for {physical} bytes")
        require((limit < host) == (physical >= 3*gib) and (restore < host) == (physical >= 5*gib),
                "bad admission boundary for small devices")

    library = read("vz/host/VZVMLibraryViewController.m")
    app = read("vz/host/VirtualMacApp.m")
    boot = read("vz/host/vzboot.m")
    launcher = read("vz/install/install_launcher.c")
    installer = read("vz/install/install_macos.m")
    for text, tokens in (
        (policy, ("return (bytes >> 30) < (NSProcessInfo.processInfo.physicalMemory >> 30);",
                  "isKindOfClass:NSNumber.class", "CFBooleanGetTypeID()", "!isfinite(bytes) || bytes <= 0",
                  "if (bytes >= limit) return limit;", "MAX(VZ_MINIMUM_MEMORY_BYTES, ((uint64_t)bytes >> 30) << 30)",
                  "options[VZMemorySizeKey] = @(VZMemorySizeForOptions(options))")),
        (library, ("VZMemorySizeKey: @(VZDefaultMemorySize())", "VZNormalizeMemorySize(self.options)",
                   "min:VZ_MINIMUM_MEMORY_BYTES max:VZDeviceMemoryLimit()", "VZNormalizeMemorySize(saved)",
                   "dataWithPropertyList:saved", "addEntriesFromDictionary:saved]; VZNormalizeMemorySize(options)")),
        (read("vz/host/VZNativeTouchIdentity.m"), ("VZNormalizeMemorySize(updated)",)),
        (read("vz/host/VZGuestTools.m"), ("VZNormalizeMemorySize(configuration)",)),
        (app, ('memorySize = [options[@"BootRecovery"] boolValue] ? VZ_RESTORE_MEMORY_BYTES : VZMemorySizeForOptions(options)',
               "restoreMemorySize = VZ_RESTORE_MEMORY_BYTES", "VZWriteVMOptions(self.installationOptions,")),
        (boot, ('@"VirtualMac.plist"', "memorySize = VZMemorySizeForOptions(options)")),
        (launcher, ("strtoull(argv[6], NULL, 10) != VZ_RESTORE_MEMORY_BYTES",)),
        (installer, ("const uint64_t memorySize = VZ_RESTORE_MEMORY_BYTES",)),
    ):
        for token in tokens:
            require(token in " ".join(text.split()), f"missing RAM guard: {token}")
    for text in (app, boot, installer):
        require(text.count('S("setMemorySize:")') == 1 and 'S("setMemorySize:"), memorySize)' in text
                and "if (!VZCanFitMemorySize(memorySize))" in text, "unchecked RAM setter")
    require("VZ_INSTALL_MEMORY_SIZE" not in launcher + installer + app and
            "VZ_IPAD_INSTALL_MEMORY_SIZE" not in read("scripts/development/run-ipad-macos-install.sh"),
            "restore RAM must not depend on the environment")
    print("memory audit passed: 14 host sizes, plist, UI, normal boot, recovery and restore")
