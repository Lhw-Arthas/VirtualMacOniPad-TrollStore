#!/usr/bin/env python3
"""Generate the standalone device targets without Xcode or third-party modules."""
import hashlib
import json
from pathlib import Path
import plistlib
import sys
import runpy
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "VirtualMac.xcodeproj"
HOST = "VirtualMac/vz/host"
INSTALL = "VirtualMac/vz/install"
APP = "VirtualMac"
PATCHES = "VirtualMac/vz/patches"
# Paths relative to VirtualMac.app. The last two executables come from the
# external payload, not from Xcode targets. Dylibs run in their caller.
PROCESS_ENTITLEMENTS = {
    APP: HOST + "/VirtualMac-Standalone.entitlements",
    "Install/install-launcher": INSTALL + "/restore-launcher.entitlements",
    "Install/install-usbmuxd": INSTALL + "/restore-helper.entitlements",
    "Install/install-macos": INSTALL + "/install-macos.entitlements",
    "payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine":
        PATCHES + "/vmm.ents.xml",
    "payload/Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation":
        PATCHES + "/installation.ents.xml",
}


def standalone_host_entitlements():
    # Keep the requested nine-key input separate from the legacy profile.
    # Carry over only the host's framework, graphics and jetsam declarations.
    base = plistlib.loads((ROOT / "app.entitlements").read_bytes())
    upstream = plistlib.loads((ROOT / HOST / "VirtualMac.entitlements").read_bytes())
    for key in ("com.apple.security.virtualization", "com.apple.private.virtualization",
                "com.apple.virtualization.avp.videotoolbox", "com.apple.private.memorystatus",
                "com.apple.private.IOSurface.wiredSendRights",
                "com.apple.security.exception.iokit-user-client-class"):
        base[key] = upstream[key]
    return plistlib.dumps(base, sort_keys=False).decode("utf-8")


RESTORE = runpy.run_path(str(ROOT / "VirtualMac/scripts/restore-deps.py"))
# MobileDevice loads these siblings of its framework in Installation.xpc.
# Only three of the adapters also forward symbols to an iOS framework.
RESTORE_ADAPTERS = {
    "CoreServicesCompat": ("coreservices_compat.c", None),
    "CoreUtilsCompat": ("coreutils_compat.c", "CoreUtils-iOS.tbd"),
    "CrashReporterCompat": ("crashreporter_compat.c", None),
    "DiskImagesCompat": ("diskimages_compat.c", "DiskImages-iOS.tbd"),
    "SecurityCompat": ("security_compat.c", "Security-iOS.tbd"),
}
TARGETS = {
    APP: ("application", """
        NSViewShim.m VZAppSettings.m VZRuntimePaths.m VZPersonaSpawn.c
        VZGamepadBridge.m VZGamepadSettingsViewController.m VZDiagnostics.m
        VZFailureDetailsViewController.m VZRestoreCatalog.m VZSupport.m
        VZGuestTools.m VZGuestRuntimePolicy.m VZNewVMViewController.m
        VZProgressViewController.m VZSettingsViewController.m VZTrackpadScrollBridge.m
        VZVMLibraryViewController.m VZIPSWDownload.m VZNativeTouchIdentity.m VZNativeTouchContacts.m
        VZNativeTouchInput.m VirtualMacApp.m
    """, "AVFAudio CoreFoundation CoreImage Foundation GameController Metal QuartzCore Security UIKit UniformTypeIdentifiers",
          ["-Wl,-export_dynamic", "-Wl,-undefined,dynamic_lookup"]),
    "install-launcher": ("tool", "install_launcher.c restore_supervisor.c", "", []),
    "install-usbmuxd": ("tool", " ".join(RESTORE["SOURCES"]), "", []),
    "install-macos": ("tool", "NSViewShim.m install_macos.m", "Foundation Metal UIKit",
                      ["-Wl,-export_dynamic"]),
    "VZHostCompat": ("library.dynamic", "vzxpchook.m VZPersonaSpawn.c", "",
                     ["-Wl,-undefined,dynamic_lookup"]),
    "InstallationCompat": ("library.dynamic", "installationhook.m installation_usb_shim.m",
                           "CoreFoundation IOKit", ["-Wl,-undefined,dynamic_lookup",
                           "-Wl,-reexport_library,$(SRCROOT)/VirtualMac/vz/host/DiskArbitration-iOS.tbd"]),
    "LaunchServicesCompat": ("library.dynamic", "lsshim.m vmmhook.m VZNativeTouchBackend.m pvg_trace.m",
                             "AVFAudio CoreFoundation Foundation IOKit Metal",
                             ["-Wl,-undefined,dynamic_lookup", "-Wl,-reexport_framework,CoreServices"]),
    "MetalCompat": ("library.dynamic", "native_bc_texture_support.m metalshim.m",
                    "Foundation", ["-Wl,-reexport_framework,Metal"]),
    **{name: ("library.dynamic", source, "",
              [f"-Wl,-reexport_library,$(SRCROOT)/{HOST}/{stub}"] if stub else [])
       for name, (source, stub) in RESTORE_ADAPTERS.items()},
}
COPY = {
    "": ["VZHostCompat"],
    "Install": ["install-launcher", "install-macos", "install-usbmuxd", "VZHostCompat"],
    "payload/Frameworks": ["LaunchServicesCompat", "MetalCompat"],
    "payload/Installation.xpc/Contents/Frameworks": ["InstallationCompat", *RESTORE_ADAPTERS],
}
# Pinned deb-icon inputs have their final names. Copy them verbatim, without
# using the legacy sips step or processing them as an asset catalog.
APP_ICONS = (
    "AppIcon1024x1024.png", "AppIcon60x60@2x.png", "AppIcon60x60@3x.png",
    "AppIcon76x76@2x.png", "AppIcon83.5x83.5@2x.png",
)
PRODUCTS = {"application": ("wrapper.application", ".app"),
            "library.dynamic": ("compiled.mach-o.dylib", ".dylib"),
            "tool": ("compiled.mach-o.executable", "")}


def uid(key):
    return hashlib.sha256(key.encode()).hexdigest()[:24].upper()


def source_path(name):
    if name.startswith("VirtualMac/"):
        return name
    folder = INSTALL if name in {"install_launcher.c", "restore_supervisor.c", "install_macos.m"} else HOST
    return f"{folder}/{name}"


def build_project():
    objects, refs, frameworks, products, targets = {}, {}, {}, {}, {}
    def add(kind, key, **fields):
        identifier = uid(kind + ":" + key)
        assert identifier not in objects, key
        objects[identifier] = {"isa": kind, **fields}
        return identifier

    def file(path, file_type=None):
        if path not in refs:
            types = {".c": "sourcecode.c.c", ".m": "sourcecode.c.objc", ".h": "sourcecode.c.h",
                     ".storyboard": "file.storyboard", ".plist": "text.plist.xml",
                     ".jpg": "image.jpeg", ".jpeg": "image.jpeg",
                     ".json": "text.json", ".png": "image.png", ".tbd": "sourcecode.text-based-dylib-definition"}
            refs[path] = add("PBXFileReference", path, path=path, sourceTree="SOURCE_ROOT",
                             lastKnownFileType=file_type or types[Path(path).suffix])
        return refs[path]

    def framework(name):
        if name not in frameworks:
            frameworks[name] = add("PBXFileReference", name, name=name + ".framework",
                path=f"System/Library/Frameworks/{name}.framework", sourceTree="SDKROOT",
                lastKnownFileType="wrapper.framework")
        return frameworks[name]

    def phase(kind, owner, members, **settings):
        files = [add("PBXBuildFile", owner + ":" + ref, fileRef=ref) for ref in members]
        return add("PBX" + kind + "BuildPhase", owner, files=files, buildActionMask=2147483647,
                   runOnlyForDeploymentPostprocessing=0, **settings)

    def configs(owner, settings):
        ids = [add("XCBuildConfiguration", owner + ":" + name, buildSettings=settings, name=name)
               for name in ("Debug", "Release")]
        return add("XCConfigurationList", owner, buildConfigurations=ids,
                   defaultConfigurationIsVisible=0, defaultConfigurationName="Release")

    common = configs("project", dict(SDKROOT="iphoneos", SUPPORTED_PLATFORMS="iphoneos",
        TARGETED_DEVICE_FAMILY="2", IPHONEOS_DEPLOYMENT_TARGET="16.2", ONLY_ACTIVE_ARCH="NO",
        CODE_SIGNING_ALLOWED="NO", CODE_SIGNING_REQUIRED="NO", ENABLE_BITCODE="NO",
        ALWAYS_SEARCH_USER_PATHS="NO",
        CLANG_ENABLE_OBJC_ARC="NO", GCC_C_LANGUAGE_STANDARD="gnu11", OTHER_CFLAGS=["-fblocks"],
        ENABLE_USER_SCRIPT_SANDBOXING="YES", SUPPORTS_MACCATALYST="NO"))
    for name, (kind, *_) in TARGETS.items():
        product_type, ext = PRODUCTS[kind]
        products[name] = add("PBXFileReference", "product:" + name, explicitFileType=product_type,
                             path=name + ext, sourceTree="BUILT_PRODUCTS_DIR", includeInIndex=0)
    for header in sorted((ROOT / HOST).glob("*.h"), key=lambda item: item.name):
        file(header.relative_to(ROOT).as_posix())
    file(INSTALL + "/restore_supervisor.h")
    for header in RESTORE["HEADERS"]:
        file(header)
    file(HOST + "/VirtualMac-Info.plist")
    file(HOST + "/DiskArbitration-iOS.tbd")
    for _, stub in RESTORE_ADAPTERS.values():
        if stub:
            file(f"{HOST}/{stub}")
    for path in ("app.entitlements", HOST + "/VirtualMac.entitlements", *PROCESS_ENTITLEMENTS.values()):
        file(path, "text.plist.entitlements")
    regions = sorted(f.stem for f in (ROOT / "VirtualMac/resources/Localizations").glob("*.lproj"))
    resources = [file(HOST + "/VirtualMacLaunchScreen.storyboard"),
                 file("VirtualMac/vendor/VirtualBuddy/ipsws_v2.json"),
                 file("VirtualMac/assets/VirtualMacTemplate.png")]
    for title in ("Localizable.strings", "InfoPlist.strings"):
        children = []
        for locale in regions:
            src = f"VirtualMac/resources/Localizations/{locale}.lproj/{title}"
            children.append(add("PBXFileReference", src, path=src, name=locale,
                                lastKnownFileType="text.plist.strings", sourceTree="SOURCE_ROOT"))
        refs[title] = add("PBXVariantGroup", title, name=title, children=children, sourceTree="<group>")
        resources.append(refs[title])
    # Generate helper targets first so the application can depend on their products.
    for name in sorted(TARGETS, key=lambda item: item == APP):
        kind, sources, libs, flags = TARGETS[name]
        dynamic = kind == "library.dynamic"
        settings = dict(PRODUCT_NAME=name, ARCHS="arm64e" if dynamic else "arm64",
                        SKIP_INSTALL="NO" if name == APP else "YES", OTHER_LDFLAGS=flags)
        if not dynamic:
            executable = APP if name == APP else "Install/" + name
            settings["CODE_SIGN_ENTITLEMENTS"] = PROCESS_ENTITLEMENTS[executable]
        if name == "install-usbmuxd":
            settings.update(USE_HEADERMAP="NO", GCC_PREPROCESSOR_DEFINITIONS=RESTORE["DEFINES"],
                            HEADER_SEARCH_PATHS=["$(SRCROOT)/" + path for path in RESTORE["INCLUDES"]])
        if dynamic:
            settings.update(EXECUTABLE_PREFIX="", DYLIB_INSTALL_NAME_BASE="@rpath",
                            LD_DYLIB_INSTALL_NAME="@rpath/$(EXECUTABLE_NAME)")
        phases = [phase("Sources", name + "/sources", [file(source_path(x)) for x in sources.split()]),
                  phase("Frameworks", name + "/libs", [framework(x) for x in libs.split()])]
        deps = []
        if name == APP:
            settings.update(INFOPLIST_FILE=HOST + "/VirtualMac-Info.plist",
                            PRODUCT_BUNDLE_IDENTIFIER="com.mac.virtual")
            phases.append(phase("Resources", "resources", resources))
            phases.append(phase("CopyFiles", "assets/AppIcons",
                [file("VirtualMac/assets/AppIcons/" + icon) for icon in APP_ICONS],
                name="Copy app icons", dstSubfolderSpec=1, dstPath=""))
            for folder in ("installers", "wallpapers", "developers"):
                directory = ROOT / "VirtualMac/assets" / folder
                members = [file(p.relative_to(ROOT).as_posix()) for p in sorted(directory.iterdir(), key=lambda item: item.name)
                           if p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg")]
                phases.append(phase("CopyFiles", "assets/" + folder, members,
                    name="Bundle " + folder, dstSubfolderSpec=1, dstPath=folder.title()))
            for path in RESTORE["LOCK"]:
                if Path(path).name.startswith("COPYING"):
                    dst = "Licenses/" + Path(path).parent.as_posix()
                    phases.append(phase("CopyFiles", "license/" + path,
                        [file(RESTORE["VENDOR"] + "/" + path, "text")],
                        name="Include " + path, dstPath=dst, dstSubfolderSpec=1))
            for dst, names in COPY.items():
                phases.append(phase("CopyFiles", "bundle/" + dst, [products[x] for x in names],
                    name="Embed " + (dst or "host adapter"), dstPath=dst, dstSubfolderSpec=1))
            for child, target in targets.items():
                proxy = add("PBXContainerItemProxy", child, containerPortal=uid("PBXProject:main"),
                            proxyType=1, remoteGlobalIDString=target, remoteInfo=child)
                deps.append(add("PBXTargetDependency", child, target=target, targetProxy=proxy))
        targets[name] = add("PBXNativeTarget", name, name=name, productName=name,
                            productType="com.apple.product-type." + kind,
                            productReference=products[name], buildConfigurationList=configs(name, settings),
                            buildPhases=phases, buildRules=[], dependencies=deps)
    def group(name, members):
        return add("PBXGroup", name, name=name, children=list(members), sourceTree="<group>")
    product_group = group("Products", products.values())
    main = group("VirtualMac", [group("Sources and Resources", refs.values()),
                                group("Frameworks", frameworks.values()), product_group])
    top = add("PBXProject", "main", buildConfigurationList=common, compatibilityVersion="Xcode 14.0",
              developmentRegion="en", knownRegions=regions, hasScannedForEncodings=0,
              mainGroup=main, productRefGroup=product_group, projectDirPath="", projectRoot="",
              targets=[targets[x] for x in TARGETS])
    return dict(archiveVersion=1, classes={}, objectVersion=56, objects=objects, rootObject=top)


def serialize(value, indent=""):
    if isinstance(value, dict):
        lines = [f"{indent}\t{k} = {serialize(v, indent + chr(9))};" for k, v in value.items()]
        return "{\n" + "\n".join(lines) + "\n" + indent + "}"
    if isinstance(value, list):
        return "(" + ", ".join(serialize(x) for x in value) + ")"
    return json.dumps(value, ensure_ascii=False)


def shared_scheme():
    scheme = ET.Element("Scheme", version="1.7")
    build = ET.SubElement(scheme, "BuildAction", parallelizeBuildables="YES",
                          buildImplicitDependencies="YES")
    entry = ET.SubElement(ET.SubElement(build, "BuildActionEntries"), "BuildActionEntry",
                          buildForTesting="YES", buildForRunning="YES", buildForProfiling="YES",
                          buildForArchiving="YES", buildForAnalyzing="YES")
    ET.SubElement(entry, "BuildableReference", BuildableIdentifier="primary",
                  BlueprintIdentifier=uid("PBXNativeTarget:" + APP), BuildableName=APP + ".app",
                  BlueprintName=APP, ReferencedContainer="container:VirtualMac.xcodeproj")
    ET.SubElement(scheme, "ArchiveAction", buildConfiguration="Release", revealArchiveInOrganizer="NO")
    ET.indent(scheme)
    return ET.tostring(scheme, encoding="unicode") + "\n"


def outputs():
    yield ROOT / PROCESS_ENTITLEMENTS[APP], standalone_host_entitlements()
    yield PROJECT / "project.pbxproj", "// !$*UTF8*$!\n" + serialize(build_project()) + "\n"
    yield PROJECT / "xcshareddata/xcschemes/VirtualMac.xcscheme", shared_scheme()


if __name__ == "__main__":
    for path, content in outputs():
        if "--check" in sys.argv:
            if not path.is_file() or path.read_text(encoding="utf-8") != content:
                sys.exit(f"Stale Xcode project file: {path}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
