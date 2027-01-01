"""Check the two host sources against the IOKit inventory. No SDK or compiler required."""
from collections import Counter
import csv
from pathlib import Path
import re
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
HOST = ROOT / "VirtualMac/vz/host"
VMM = "vmmhook.m"
USB = "installation_usb_shim.m"
UNITS = {"LaunchServicesCompat": VMM, "InstallationCompat": USB}
COMMON = """IOKit/IOKitLib.h CoreFoundation/CoreFoundation.h dispatch/dispatch.h dlfcn.h
            errno.h pthread.h stdarg.h stdio.h stdlib.h string.h sys/socket.h sys/un.h unistd.h"""
EXTRA = {
    VMM: """objc/message.h objc/runtime.h stdint.h fcntl.h limits.h mach-o/dyld.h mach-o/loader.h
            mach/mach_time.h ptrauth.h sys/mman.h sys/stat.h sys/sysctl.h sys/uio.h""",
    USB: "CoreFoundation/CFPlugInCOM.h stdbool.h",
}
TYPES = {"io_service_t", "io_name_t", "io_connect_t"}
USB_NAMES = set("""
    io_object_t io_iterator_t io_registry_entry_t IONotificationPortRef IOOptionBits IOReturn
    IOAsyncCallback1 IOServiceInterestCallback IOServiceMatchingCallback IOCFPlugInInterface
    IOCFPlugInInterfaceStruct IO_OBJECT_NULL kIOReturnNoResources kIOReturnNotFound
    kIOReturnBadArgument kIOReturnNotResponding kIOReturnNoDevice kIOReturnUnsupported
    kIOReturnNoMemory
""".split())
LOCAL = {"IOCreatePlugInInterfaceForService", "IORegisterForSystemPower", "IOAllowPowerChange"}


class Interface(NamedTuple):
    unit: str
    symbol: str
    declaration: str
    direct_caller: str
    wrapper_signature: str


def require(ok, message):
    if not ok:
        raise ValueError("IOKit: " + message)


def compare(actual, expected, label):
    actual, expected = Counter(actual), Counter(expected)
    if actual != expected:
        raise ValueError(f"IOKit: {label}: missing {dict(expected - actual)}, extra {dict(actual - expected)}")


def inventory():
    with (ROOT / "docs/phase4-iokit.tsv").open(encoding="utf-8", newline="") as stream:
        rows = csv.reader(stream, delimiter="\t", strict=True)
        require(next(rows, []) == list(Interface._fields), "wrong inventory header")
        result = []
        for row in rows:
            require(len(row) == len(Interface._fields), f"bad inventory row {rows.line_num}")
            result.append(Interface(*row))
        return result


# Match the simple named parameters used by these wrappers, keeping pointer depth and const.
# These signatures describe the repository, not declarations extracted from Apple headers.
def signature(result, params):
    types = []
    for param in params.split(","):
        match = re.fullmatch(r"\s*((?:const\s+)?\w+)([\s*]+)\w+\s*", param)
        require(match, f"unrecognized parameter {param}")
        types.append(" ".join(match[1].split()) + "*" * match[2].count("*"))
    return result + "(" + ",".join(types) + ")"


def check_usb(text, code):
    # Local COM layout and runtime lookups do not establish SDK declarations or exports.
    compact = re.sub(r'"(?:\\.|[^"\\])*"|\s+', lambda m: m[0] if m[0].startswith('"') else "", text)
    for fragment in (
        "typedef struct IOCFPlugInInterfaceStruct { IUNKNOWN_C_GUTS; UInt16 version; UInt16 revision;"
        "IOReturn (*Probe)(void *, CFDictionaryRef, io_service_t, SInt32 *);"
        "IOReturn (*Start)(void *, CFDictionaryRef, io_service_t);"
        "IOReturn (*Stop)(void *); } IOCFPlugInInterface;",
        'original = dlsym(RTLD_NEXT, "IOCreatePlugInInterfaceForService")',
        'library = dlopen("/System/Library/Extensions/IOUSBHostFamily.kext/PlugIns/"'
        '"IOUSBLib.bundle/IOUSBLib", RTLD_NOW | RTLD_GLOBAL)',
        'factory = dlsym(library, "IOUSBLibFactory")',
        '#define INTERPOSE(name, replacement, original) __attribute__((used)) static struct {'
        'const void *replacement; const void *original; } name __attribute__((section("__DATA,__interpose"))) = {'
        '(const void *)&replacement, (const void *)&original }',
    ):
        require(compact.count(fragment.replace(" ", "")) == 1, f"missing USB declaration or lookup: {fragment}")
    return re.findall(r"\bINTERPOSE\(\s*\w+\s*,\s*(shim_IO\w+)\s*,\s*(IO\w+)\s*\)\s*;", code)


def check_source(unit, source, rows):
    # Remove comments without treating comment delimiters inside strings as comments.
    literal = r"""\"(?:\\.|[^"\\])*\"|'(?:\\.|[^'\\])*'"""
    text = re.sub(literal + r"|//[^\n]*|/\*.*?\*/",
                  lambda m: " " if m[0].startswith("/") else m[0], source.replace("\\\n", ""), flags=re.S)
    for block in re.findall(r"^\s*#\s*if\s+0\b(.*?)^\s*#\s*(?:else|elif|endif)\b", text, re.M | re.S):
        require(not re.search(r"IOKit|(?:shim_|traced_|\b)IO\w+", block), f"{unit} disabled IOKit code")
    headers = re.findall(r'^\s*#\s*(?:include|import)\s*(<[^>\n]+>|"[^"\n]+")\s*$', text, re.M)
    expected = ['"VZRuntimeEnvironment.h"', '"usb_restore_bridge.h"']
    expected += [f"<{name}>" for name in (COMMON + " " + EXTRA[unit]).split()]
    compare(headers, expected, f"{unit} header mismatch")
    code = re.sub(literal, " ", text)
    code = re.sub(r"^\s*#\s*(?:include|import)\b.*$", "", code, flags=re.M)
    prefix = "traced_" if unit == VMM else "shim_"
    symbols = {r.symbol for r in rows}
    require(len(symbols) == len(rows), f"duplicate {unit} interface")
    for r in rows:
        require(r.declaration == ("local-extern" if r.symbol in LOCAL else "sdk-needed"),
                f"{unit} wrong declaration source for {r.symbol}")
    names = set(re.findall(r"\b(?:IO(?!Surface)\w+|io_\w+|kIO\w+)\b", code))
    expected_names = symbols | TYPES | (USB_NAMES if unit == USB else set())
    require(names == expected_names, f"{unit} identifier mismatch: {sorted(names ^ expected_names)}")

    wrappers = {r.symbol: r.wrapper_signature for r in rows if r.wrapper_signature != "-"}
    declarations = re.findall(r"\bextern\s+(\w+)\s+(IO(?!Surface)\w+)\s*\(([^()]*)\)\s*;", code)
    require(Counter(name for _, name, _ in declarations) == Counter(LOCAL if unit == USB else ()),
            f"{unit} wrong local extern declarations")
    for result, name, params in declarations:
        require(signature(result, params) == wrappers.get(name), f"local extern mismatch for {name}")
    if unit == VMM:
        pairs = re.findall(r'section\("__DATA,__interpose"\)\)\)\s*=\s*\{\s*'
                           r'\(const void \*\)&(traced_IO\w+),\s*\(const void \*\)&(IO\w+)\s*\};', text)
    else:
        pairs = check_usb(text, code)
    compare(pairs, ((prefix + name, name) for name in wrappers), f"{unit} wrong interpose pairs")
    definitions = re.findall(r"^static\s+(\w+)\s+" + prefix + r"(IO\w+)\s*\(([^()]*)\)\s*\{(.*?)^\}",
                             code, re.M | re.S)
    compare((name for _, name, _, _ in definitions), wrappers.keys(), f"{unit} wrapper definitions mismatch")
    calls = []
    for result, name, params, body in definitions:
        require(signature(result, params) == wrappers[name], f"{unit} wrong signature for {name}")
        calls.extend((callee, prefix + name) for callee in re.findall(r"\b(IO\w+)\s*\(", body))
        if name == "IORegistryEntryGetNameInPlane":
            require(re.search(r"\breturn\s+shim_IORegistryEntryGetName\(\s*entry,\s*name\s*\)", body),
                    "wrong IORegistryEntryGetNameInPlane delegation")
        if name == "IORegisterForSystemPower":
            require(re.search(r"\bIONotificationPortCreate\(\s*MACH_PORT_NULL\s*\)", body),
                    "wrong IORegisterForSystemPower notification port")
    expected_calls = [(r.symbol, r.direct_caller) for r in rows if r.direct_caller != "-"]
    compare(calls, expected_calls, f"{unit} direct calls mismatch")
    # Also catch calls outside these wrappers. The three local externs have the same spelling.
    mentions = [s for s in re.findall(r"\b(IO\w+)\s*\(", code) if s in symbols]
    compare(mentions, [s for s, _ in expected_calls] + [s for _, s, _ in declarations],
            f"{unit} calls outside wrappers")


def check_sources(rows):
    require(Counter(r.unit for r in rows) == Counter({VMM: 6, USB: 25}), "wrong inventory by source")
    for unit in UNITS.values():
        path = HOST / unit
        require(path.is_file() and not path.is_symlink(), f"missing source {unit}")
        check_source(unit, path.read_text(encoding="utf-8"), [r for r in rows if r.unit == unit])
