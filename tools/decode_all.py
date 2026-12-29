#!/usr/bin/env python3
"""decode_all.py - regenerate the classified decode artifacts for umber-finch (20.3155.1).

Extraction (from mem-after-run.bin, the VM linear memory after the offline run):
  A. T_STRING objects: [len:u32][self_ptr:u32][cache_id:u32][hash:u32][UTF-16LE chars]
     validated by word[1] == ptr.  Exact lengths, no printable-run clipping.
  B. Raw UTF-16 runs (units 0x20..0x7f inclusive) that are NOT T_STRING objects: these are
     the program's constant pool, built incrementally by concatenation (every prefix of
     each ask spec is a separate heap string) plus a layer of +8 additive-obfuscated
     sensitive strings (unit - 8 == plaintext).  Allowing 0x7f matters because
     'w','x','y','z','{','|','}' + 8 land on 0x7f..0x84 and were split by printable filters.

Inputs (local, under --root, default: this script's directory):
  decoded-strings-utf16.tsv, field-ids.txt, decoded-field-ids.txt, decoded-sha256.txt,
  map/mapping.json, map/field_to_asks.json, map/base.json, asks-observed.json,
  20.3155.1/asks.txt

Outputs (under <root>/decoded/):
  string-objects.json         every T_STRING object (ptr,len,cache,hash,text)
  strings-classified.tsv      offset, source(obj|run), category, text, shift8_decode, tokens
  strings-by-category.json    {category: [texts]}
  shift8-decoded.tsv          raw run -> -8 decode -> extracted tokens
  ask-legend.md               ask prefix -> meaning (Windows + macOS/Linux), counts, examples
  field-map.tsv               field -> baseline value + dependent asks
  decode-summary.json         counts
  DECODE_REPORT.md            consolidated report

Run: PYTHONDONTWRITEBYTECODE=1 python3 -I -B decode_all.py
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "decoded"
MEM = ROOT / "mem-after-run.bin"

# ---------------------------------------------------------------- categories
JS_BUILTINS = {
    "call",
    "prototype",
    "length",
    "size",
    "name",
    "Error",
    "TypeError",
    "join",
    "slice",
    "findIndex",
    "forEach",
    "some",
    "every",
    "find",
    "indexOf",
    "includes",
    "reduce",
    "push",
    "filter",
    "flatMap",
    "concat",
    "entries",
    "&reverse",
    "reverse",
    "sort",
    "splice",
    "Array",
    "isArray",
    "from",
    "Uint8Array",
    "subarray",
    "constructor",
    "delete",
    "keys",
    "values",
    "test",
    "exec",
    "String",
    "charCodeAt",
    "startsWith",
    "endsWith",
    "toLowerCase",
    "split",
    "replace",
    "fromCharCode",
    "Number",
    "MAX_SAFE_INTEGER",
    "isNaN",
    "isSafeInteger",
    "Math",
    "imul",
    "floor",
    "min",
    "round",
    "Object",
    "getOwnPropertyNames",
    "assign",
    "fromEntries",
    "Reflect",
    "apply",
    "queueMicrotask",
    "then",
    "catch",
    "resolve",
    "reject",
    "race",
    "allSettled",
    "Promise",
    "encode",
    "message",
    "null",
    "object",
    "string",
    "versions",
    "electron",
}
HOST_API = {
    "random",
    "agree",
    "pad",
    "wrap",
    "ds4-seal",
    "ds4-root",
    "salt",
    "shapes",
    "ask",
    "given",
    "system",
    "maybe",
    "bytes",
    "hours",
    "quick",
    "slow",
    "pid",
    "notice",
    "steps",
    "global",
    "index",
    "tools",
    "rows",
    "ports",
    "agents",
    "ours",
    "captcha",
    "telemetry",
    "payments",
}
REPORT_KEYS = {
    "rows",
    "tools",
    "ports",
    "agents",
    "ours",
    "captcha",
    "telemetry",
    "payments",
    "stripe.com",
    "testchal",
}
DETECTION = {
    "frida",
    "frida-agent",
    "frida-gadget",
    "fridagadget",
    "sandboxie",
    "proxychains",
    "proxifier",
    "faketime",
    "hook_library",
    "dyld_insert",
    "node_options",
    "test_signing",
    "flight_signing",
    "no_elam",
    "no_integrity",
    "safe_boot",
    "hypervisor",
    "winpe",
    "serial_console",
    "debug",
    "sandbox",
    "container",
    "no_sandbox",
    "vmware",
    "virtualbox",
    "qemu",
    "hyperv",
    "parallels",
    "docker",
    "podman",
    "flatpak",
    "local",
    "tunnel",
    "bridge",
    "wifi",
    "cellular",
    "ethernet",
    "one_seven_two",
    "one_nine_two",
    "cgnat",
    "link_local",
    "public",
    "alibaba",
    "tencent",
    "vm_nat",
    "tailscale",
    "fake_ip",
    "google",
    "cloudflare",
    "loopback",
    "private",
    "ccddee",
    "none",
    "azure",
    "localhost",
    "nist",
    "pool",
    "lmj}o",
    "minhook",
    "easyhook",
    "^detours",
    "libsubstrate",
    "ellekit",
    "libdobby",
    "^sbiedll",
    "^prxer",
    "sing_box",
    "clash",
}
WIN_ASK_PREFIX = {
    "f": "Win32 API call `dll|symbol|args[|outLen[|inLen]]` (bN = buffer slot, g = handle, xHEX = byte literal)",
    "g": "Win32 API call + cleanup `dll|symbol|args|freeFunc|outLen|inLen`",
    "h": "Win32 API call with process handle + out buffer (status/bool result)",
    "e": "Export probe / call returning string (`e|ntdll|wine_get_version`)",
    "t": "Device interface enumeration (`t|cfgmgr32|CM_Get_Device_Interface_ListW|GUID|...`)",
    "w": "WinRT namespace query (`w|Windows.System.Profile.SystemIdentification`)",
    "v": "HKLM registry value read `v|key|value`",
    "V": "Registry value with enumerated subkey prefix (`V|...\\Video\\|DriverVersion`)",
    "U": "HKCU (user hive) registry value read",
    "k": "Registry key existence check `k|key`",
    "l": "Registry value enumeration (fonts) / plist read on macOS",
    "K": "Hosts-file domain lookup `K|hostsPath|csv,of,domains`",
    "a": "Filesystem path probe; path arrives as the ask's 2nd argument",
    "E": "Environment variable list `E|VAR1,VAR2,...`",
    "O": "procfs read (`O|/proc/net/tcp`)",
    "p": "TPM / platform attestation structure (`p|PCP_PLATFORM_TYPE|PCP_EKPUB|PCP_SRKPUB`)",
    "A": "Process information query (`A|basic|ntdll|NtQueryInformationProcess|...`, class 60 = command line)",
    "c": "Constant / flag-level check by numeric ID",
    "d": "Numeric constant / version query (`d|2954240`) / disk property chain on macOS",
}
MAC_ASK_PREFIX = {
    "g": "macOS: generic C function call (`g|CFPreferencesCopyAppValue|key|kCFPreferencesAnyApplication`)",
    "h": "macOS: call with process handle + buffer (`h|proc_pidpath|g,b0,4096|4096`, `h|csops|g,N,b0,len|len`)",
    "f": "macOS: framework function call (`f|CoreGraphics/CGPreflightScreenCaptureAccess||0`, `f|VideoToolbox/VTIsHardwareDecodeSupported|codec|0`)",
    "e": "macOS: call function and read dictionary key (`e|CoreGraphics/CGSessionCopyCurrentDictionary|CGSSessionScreenIsLocked`)",
    "i": "macOS: IOKit registry property (`i|IOPlatformExpertDevice|IOPlatformUUID`, `i|AppleSmartBattery|CycleCount`, `i|IOHIDSystem|HIDIdleTime`)",
    "o": "macOS: IODeviceTree property (`o|IODeviceTree:/chosen|secure-boot|...`) - secure boot / production / SEP status",
    "s": "macOS: sysctlbyname read (`s|hw.memsize`, `s|kern.hv_vmm_present`, `s|sysctl.proc_translated`)",
    "r": "Unix: read file content (`r|/proc/cpuinfo`, `r|/etc/machine-id`, `r|/System/Library/CoreServices/SystemVersion.plist`)",
    "n": "macOS: call returning CFArray, index (`n|Security/SecTrustSettingsCopyCertificates|0`)",
    "q": "macOS: Objective-C message chain (`q|DeviceCheck/DCDevice|currentDevice|isSupported|`, `q|LocalAuthentication/LAContext|new|canEvaluatePolicy:error:|1`)",
    "y": "macOS: function call + key extraction (`y|SecAssessmentControl|g,b0,0|ui-status`)",
    "u": "macOS: NSURL volume resource key (`u|/System/Volumes/Data|NSURLVolumeIsEncryptedKey;`)",
    "l": "macOS: plist read (`l|/Library/Preferences/com.apple.loginwindow.plist|autoLoginUser`)",
    "d": "macOS: IOKit media property chain (`d|/System/Volumes/Data|Device Characteristics|Product Name`)",
    "x": "macOS: extended attribute read (`x|com.apple.quarantine`)",
    "z": "Unix: readlink (`z|/etc/localtime`)",
    "J": "macOS: IORegistry class-match property (`J|AGXAccelerator|vendor-id`)",
    "C": "Unix: directory listing (`C|/dev`, `C|/sys`)",
    "D": "macOS: directory listing (`D|/Library/LaunchDaemons`)",
    "R": "Unix: recursive directory walk (`R|/sys`, `R|/proc/driver/nvidia/gpus`)",
    "M": "macOS: dyld image enumeration (`M|_dyld_get_image_name`)",
    "K": "Unix: hosts-file lookup (`K|/etc/hosts|...`)",
    "a": "Unix: file existence probe (`a|/private/var/db/.AppleSetupDone`)",
}
SINGLE_LETTER = {"y", "i", "n", "m", "o", "r", "b", "j", "s", "M", "u", "P"}
# Internal (pre-hashing) names the VM uses for report inputs; the 8-hex field IDs are
# derived from these, so this vocabulary is the best available hint at field semantics.
INTERNAL_NAMES = {
    "board_id",
    "board-id",
    "boot_id",
    "brand",
    "fonts_id",
    "machine_id",
    "smbios_id",
    "sqm_id",
    "tpm_ek_id",
    "tpm_srk_id",
    "volume_id",
    "system_id",
    "user_id",
    "tenant_id",
    "profile_id",
    "kept_id",
    "serial_id",
    "host_name",
    "clockKind",
    "clockServer",
    "nosync",
    "msix",
    "msix_store",
    "squirrel",
    "workplace",
    "direct",
    "ica",
    "rdp",
    "ssh",
    "lan",
    "env",
    "lab",
    "mac",
    "aws",
    "gcp",
    "uefi",
    "av1",
    "hevc",
    "h264",
    "prores",
    "vga",
    "dvi",
    "eDP",
    "DSI",
    "OEM",
    "USB",
    "ata",
    "scsi",
    "nvme",
    "mmc",
    "raid",
    "iscsi",
    "sas",
    "sata",
    "ufs",
    "spaces",
    "file",
    "other",
    "internal",
    "virtual",
    "hyperv_guest",
    "citrix",
    "omnissa",
    "fslogix",
    "nt5ds",
    "tcp",
    "tcp6",
    "opens",
    "servers",
    "server_core",
    "chrome",
    "client",
    "device",
    "domain",
    "xen",
    "absent",
    "disabled",
    "enabled",
    "translated",
    "tainted",
    "routes",
    "neighbours",
    "resolvers",
    "zone",
    "zoneinfo/",
    "mlb-serial-number",
    "region-info",
    "chip-id",
    "unique-chip-id",
    "any_chip",
    "mix_guard",
    "production",
    "secure",
    "enclave_production",
    "enclave_secure",
    "system-firmware-version",
    "secure-boot",
    "secure_boot",
    "allow-ecid-mismatch",
    "mix-n-match-prevention-status",
    "effective-production-status-ap",
    "effective-production-status-sep",
    "effective-security-mode-ap",
    "effective-security-mode-sep",
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX8 = re.compile(r"^[0-9a-f]{8}$")
TOKEN = re.compile(r"[a-z0-9][a-z0-9_\-=./]{2,}")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ------------------------------------------------------------ extraction
def extract_strings(mem: bytes):
    n = len(mem)
    u32 = lambda o: struct.unpack_from("<I", mem, o)[0]
    objs = []  # T_STRING objects
    covered = []  # byte ranges covered by object chars
    for p in range(0, n - 16, 4):
        if u32(p + 4) != p:
            continue
        L = u32(p)
        if not (1 <= L <= 20000) or p + 16 + 2 * L > n:
            continue
        try:
            s = mem[p + 16 : p + 16 + 2 * L].decode("utf-16le")
        except UnicodeDecodeError:
            continue
        if any(ord(c) < 32 and c not in "\t\n\r" for c in s):
            continue
        objs.append(
            {"ptr": p, "len": L, "cache": u32(p + 8), "hash": u32(p + 12), "text": s}
        )
        covered.append((p + 16, p + 16 + 2 * L))
    covered.sort()
    # raw runs of UTF-16 units in [0x20,0x7f] (incl. DEL) not inside object char areas
    runs = []
    i = 0
    start = None
    ci = 0

    def in_obj(o):
        nonlocal ci
        while ci < len(covered) and covered[ci][1] <= o:
            ci += 1
        return ci < len(covered) and covered[ci][0] <= o < covered[ci][1]

    while i + 1 < n:
        u = mem[i] | (mem[i + 1] << 8)
        ok = (0x20 <= u <= 0x7F or u in (0x80, 0x81, 0x82)) and not in_obj(i)
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            if (i - start) // 2 >= 2:
                runs.append((start, mem[start:i].decode("utf-16le")))
            start = None
        i += 2
    if start is not None and (n - start) // 2 >= 2:
        runs.append((start, mem[start : n - (n - start) % 2].decode("utf-16le")))
    return objs, runs


def shift8(s: str) -> str:
    return "".join(chr(ord(c) - 8) for c in s)


CLEAN = re.compile(r"[A-Za-z0-9_\-=./:|]{4,}")


STRUCT = re.compile(r"[{}~\x7f\x80\x81\x82]")
KNOWN_WORDS = {
    "ld_preload",
    "ld_insert_libraries",
    "cron",
    "imac",
    "macbook",
    "mini",
    "air",
    "studio",
    "deno",
    "node",
    "bun",
    "cmd",
    "perl",
    "sda",
    "node_e",
    "chain",
    "boot",
    "time",
    "none",
    "admin",
    "root",
    "user",
    "bridge",
    "container",
    "internal",
    "proxy",
}
PLAIN_CATS = {
    "ask_spec",
    "registry_subkey",
    "unix_path",
    "windows_path",
    "js_builtin",
    "report_json_fragment",
    "field_id",
    "sha256_constant",
    "darwin_sysctl",
}


def decode_shift8(s: str, vocab: set[str]):
    """Return (token, confidence, decode) if `s` is a +8 encoded string, else None.

    Cipher: every UTF-16 code unit of the plaintext is stored +8 (no wrap), so plain
    s..z become {|}~\\x7f..\\x82 and plain x/y/z leave the printable range entirely.
    Evidence: (a) structural - the raw run contains one of those tell-tale units; or
    (b) the decoded token is a word that also occurs in the plain string table.
    The raw run may carry 1-2 junk units of heap metadata at either end, so the token is
    the longest clean run of the decode.
    """
    if len(s) < 3:
        return None
    d = shift8(s)
    runs = CLEAN.findall(d)
    if not runs:
        return None
    tok = max(runs, key=len)
    # strip up to 2 leading junk units of neighbouring heap metadata ('cTclaude' -> 'claude')
    m = re.match(r"[a-z0-9]{0,2}([A-Z])([a-z]{4,})", tok)
    if m:
        tok = tok[m.start(2) :]
    else:
        m = re.match(r"[a-z][/\\.-]([a-z]{4,})", tok)
        if m:
            tok = tok[m.start(1) :]
    if len(tok) < 4 or len(re.findall(r"[a-z]", tok)) < 3:
        return None
    probe = (
        s[:-1]
        if STRUCT.search(s)
        and s[-1] in "{}~\x7f\x80\x81\x82"
        and not STRUCT.search(s[:-1])
        else s
    )
    if STRUCT.search(probe):
        conf = "high"
    elif tok == tok.lower() and (tok in vocab or tok in KNOWN_WORDS):
        conf = "med"
    else:
        return None
    return tok, conf, d


# ---------------------------------------------------------- classification
def classify(s: str, field_ids: set[str]) -> str:
    if HEX64.match(s):
        return "sha256_constant"
    if s in field_ids:
        return "field_id"
    if HEX8.match(s):
        return "hex8_token"
    if s.startswith("app-report-id/"):
        return "report_cache_key"
    if s.startswith(("{", '"', "[", ',"e":')):
        return "report_json_fragment"
    if re.fullmatch(r"d\d+", s):
        return "outer_dnn_field"
    if s in INTERNAL_NAMES:
        return "internal_field_name"
    if (
        re.fullmatch(r"[0-9:=;<>\"@?&$!#%\-\[\]~ .]+", s)
        and len(s) >= 4
        and re.search(r"[0-9]{3,}", s)
        and not s.startswith("x")
    ):
        return "binary_u16_table"
    if "|" in s:
        p = s.split("|", 1)[0]
        if p in WIN_ASK_PREFIX or p in MAC_ASK_PREFIX:
            return "ask_spec"
        if p in {
            "kernel32",
            "ntdll",
            "user32",
            "advapi32",
            "iphlpapi",
            "powrprof",
            "wscapi",
            "slc",
            "slwga",
            "mdmregistration",
            "winmm",
            "tbs",
            "cfgmgr32",
            "wtsapi32",
            "netapi32",
            "icu",
            "time",
            "ApplicationServices",
            "CoreGraphics",
            "VideoToolbox",
            "Security",
            "DeviceCheck",
            "LocalAuthentication",
            "SecAssessmentControl",
            "proc_pidpath",
            "csops",
            "CFPreferencesCopyAppValue",
            "IOPlatformExpertDevice",
            "AppleSmartBattery",
            "IOHIDSystem",
            "IODeviceTree:/chosen",
            "AGXAccelerator",
            "IOPlatformExpertDevice:/",
            "CoreServices",
        }:
            return "ask_spec"
        if re.fullmatch(r"[a-zA-Z]", p) or p == "":
            return "ask_spec_fragment"
        if "\\" in s:
            return "registry_subkey"
        if p in {
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "hcaptcha.com",
            "sentry.io",
            "frida-agent",
            "minhook",
        }:
            return (
                "detection_signature"
                if p in {"frida-agent", "minhook"}
                else "hosts_watchlist"
            )
        return "ask_spec_fragment"
    if "\\" in s and re.search(r"(SOFTWARE|SYSTEM|HARDWARE|Control Panel)\\", s):
        return "registry_subkey"
    if s in SINGLE_LETTER:
        return "ask_single_letter"
    if s in HOST_API:
        return "host_api"
    if s in JS_BUILTINS:
        return "js_builtin"
    if s in DETECTION or s in {
        "frida",
        "^sbiedll",
        "proxychains",
        "proxifier",
        "faketime",
    }:
        return "detection_signature"
    if s in REPORT_KEYS:
        return "report_key"
    if s.startswith(("/", "SystemRoot/", "Etc/UTC")):
        return "unix_path" if not s.startswith("SystemRoot") else "windows_path"
    if s.startswith(("kern.", "hw.", "machdep.", "IOPlatform", "sysctl.")):
        return "darwin_sysctl"
    if s.startswith(
        (
            "com.",
            "Windows.",
            "CGSSession",
            "kCGSSession",
            "AppleLocale",
            "AppleLanguages",
            "Battery",
            "ExternalConnected",
            "CycleCount",
            "DesignCapacity",
            "AppleRawMaxCapacity",
            "Serial",
            "Device",
            "Product Name",
            "Protocol",
            "Physical Interconnect",
            "NoActivationRecord",
            "RecordFound",
            "ProfileInstalled",
            "LVDS",
            "HDMI",
            "hdmi",
            "hevc",
            "prores",
            "h264",
            "displayport",
            "Virtual",
            "virtual",
            "internal",
        )
    ):
        return "platform_identifier"
    if (
        re.fullmatch(r"[0-9]+", s)
        or re.fullmatch(r"[0-9]+[,x][0-9a-fx,]+", s)
        or s in {"b0", "b4", "b8", "g"}
    ):
        return "numeric_literal"
    if len(s) <= 2:
        return "short_token"
    if re.search(r"[A-Z][a-z]+[A-Z]", s) and "\\" not in s:
        return "status_value"
    return "label"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    mem = MEM.read_bytes()
    objs, runs = extract_strings(mem)
    field_ids = set((ROOT / "field-ids.txt").read_text().split())
    mapping = json.loads((ROOT / "map" / "mapping.json").read_text())["mapping"]
    f2a = json.loads((ROOT / "map" / "field_to_asks.json").read_text())
    base = json.loads(
        (ROOT / "map" / "base.json").read_text().replace("undefined", "null")
    )
    asks_obs = json.loads((ROOT / "asks-observed.json").read_text())
    asks_win = [
        l
        for l in (ROOT / "20.3155.1" / "asks.txt").read_text().splitlines()
        if l.strip()
    ]
    sha_set = set((ROOT / "decoded-sha256.txt").read_text().split())

    (OUT / "string-objects.json").write_text(json.dumps(objs, ensure_ascii=False))

    rows = []  # offset, source, category, text, shift8, tokens
    seen_obj = set()
    for o in objs:
        if o["text"] in seen_obj:
            continue
        seen_obj.add(o["text"])
        rows.append(
            (o["ptr"] + 16, "obj", classify(o["text"], field_ids), o["text"], "", "")
        )
    vocab = {w for o in objs for w in re.findall(r"[a-z0-9_\-=./]{4,}", o["text"])}
    enc = []
    seen_run = set()
    for off, s in runs:
        if s in seen_run or s in seen_obj:
            continue
        seen_run.add(s)
        pre = classify(s, field_ids)
        r = None if pre in PLAIN_CATS else decode_shift8(s, vocab)
        if r:
            tok, conf, d = r
            enc.append((off, s, d, tok, conf))
            rows.append((off, "run", "shift8_encoded", s, d, f"{tok} ({conf})"))
        else:
            rows.append((off, "run", pre, s, "", ""))
    rows.sort()

    with (OUT / "strings-classified.tsv").open("w") as f:
        f.write("offset\tsource\tcategory\ttext\tshift8_decode\ttokens\n")
        for off, src, cat, s, d, t in rows:
            f.write(f"{off:#x}\t{src}\t{cat}\t{s!r}\t{d!r}\t{t}\n")
    with (OUT / "shift8-decoded.tsv").open("w") as f:
        f.write("offset\traw\tminus8_decode\ttoken\tconfidence\n")
        for off, s, d, tok, conf in sorted(enc, key=lambda x: x[3]):
            f.write(f"{off:#x}\t{s!r}\t{d!r}\t{tok}\t{conf}\n")
    by_cat = defaultdict(list)
    for off, src, cat, s, d, t in rows:
        by_cat[cat].append(s if cat != "shift8_encoded" else f"{s} -> {t}")
    (OUT / "strings-by-category.json").write_text(
        json.dumps(
            {k: v for k, v in sorted(by_cat.items())}, indent=1, ensure_ascii=False
        )
    )

    # ask legend: Windows spec counts + macOS run counts + every distinct prefix seen in memory
    pref_win = Counter()
    ex_win = defaultdict(list)
    for line in asks_win:
        p = line.split("|", 1)[0] if "|" in line else "single"
        pref_win[p] += 1
        if len(ex_win[p]) < 2:
            ex_win[p].append(line)
    pref_mac = Counter()
    ex_mac = defaultdict(list)
    for a, _ in asks_obs:
        p = a.split("|", 1)[0] if "|" in a else "single"
        pref_mac[p] += 1
        if len(ex_mac[p]) < 2:
            ex_mac[p].append(a)
    # longest spec per prefix across everything composed in memory
    longest = {}
    WIN_DLLS = {"kernel32", "ntdll", "user32", "advapi32", "iphlpapi", "powrprof", "wscapi", "slc",
                "slwga", "mdmregistration", "winmm", "tbs", "cfgmgr32", "wtsapi32", "netapi32"}
    longest_mac = {}
    for s in [o["text"] for o in objs] + [r for _, r in runs]:
        if "|" not in s:
            continue
        s = s.split("\n", 1)[0]
        pp = s.split("|", 1)[0]
        key = s.rstrip("!:;)=+-E5H>^\"'*")
        if pp not in longest or len(key) > len(longest[pp]):
            longest[pp] = key
        seg = s.split("|")[1].lower() if "|" in s else ""
        if seg not in WIN_DLLS and (pp not in longest_mac or len(key) > len(longest_mac[pp])):
            longest_mac[pp] = key
    mac_specs = sorted(
        v for v in longest.values() if v.split("|", 1)[0] in MAC_ASK_PREFIX
    )
    lines = [
        "# umber-finch ask prefix legend (20.3155.1)",
        "",
        f"Windows ask specs (published run): {len(asks_win)} lines. Offline stub run (app.system=4) executed {len(asks_obs)} asks.",
        "Ask strings are composed incrementally in VM memory; the host receives `ask` and `arg` as the two ask arguments (joined with `\\n` by the harness), e.g. `a|` + `/tmp`, `M` + `89168`.",
        "",
        "## Windows",
        "",
        "| prefix | #specs | meaning | longest spec in memory |",
        "|---|---:|---|---|",
    ]
    for p in sorted(pref_win, key=lambda x: (-pref_win[x], x)):
        m = WIN_ASK_PREFIX.get(
            p,
            "Single-letter platform-dispatched check (arg carried separately, e.g. `M` with `89168`, `b` with `~`)",
        )
        if p == "single":
            m = (
                "Single-letter platform-dispatched checks: "
                + ", ".join(sorted(SINGLE_LETTER))
                + "; each takes an optional 2nd argument (pid/path)."
            )
        lines.append(f"| `{p}` | {pref_win[p]} | {m} | `{longest.get(p, '')[:110]}` |")
    lines += [
        "",
        "## macOS / Linux spec family (present in the same wasm; selected when `app.system` is darwin/linux)",
        "",
        "The offline stub run passed `app.system = 4` (Windows), so this family was **not exercised**; the specs below were decoded from memory only.",
        "",
        "| prefix | meaning | longest spec in memory |",
        "|---|---|---|",
    ]
    for p in sorted(MAC_ASK_PREFIX):
        lines.append(f"| `{p}` | {MAC_ASK_PREFIX[p]} | `{longest_mac.get(p, longest.get(p, ''))[:110]}` |")
    single = [a for a, _ in asks_obs if a in SINGLE_LETTER]
    lines += [
        "",
        f"Single-letter asks executed on macOS: {', '.join(f'`{a}`' for a in sorted(set(single)))} ({len(set(single))} distinct, {len(single)} calls).",
        "",
        "## Full macOS/Linux spec list (as found in memory)",
        "",
    ]
    for s in sorted(set(mac_specs)):
        lines.append(f"- `{s}`")
    (OUT / "ask-legend.md").write_text("\n".join(lines) + "\n")

    # field map
    with (OUT / "field-map.tsv").open("w") as f:
        f.write(
            "field_id\tin_baseline_v\tbaseline_value\task_indices\tdependent_asks\n"
        )
        for fid in sorted(field_ids):
            v = base.get("v", {}).get(fid, "<absent>")
            idx = f2a.get(fid, [])
            asks = [
                f"{mapping[i]['ask']}({mapping[i].get('ask_arg', '')})"
                for i in idx
                if i < len(mapping)
            ]
            f.write(
                "\t".join(
                    [
                        fid,
                        str(fid in base.get("v", {})),
                        json.dumps(v, ensure_ascii=False)[:120],
                        ",".join(map(str, idx)),
                        " ; ".join(asks),
                    ]
                )
                + "\n"
            )

    cat_counts = Counter(cat for _, _, cat, *_ in rows)
    summary = {
        "target": "20.3155.1 program.wasm 61,712 B sha256 1efe5bdf... (19.39161.4: 61,447 B d74a24a0...)",
        "memory_dump": {
            "file": MEM.name,
            "bytes": len(mem),
            "sha256": hashlib.sha256(mem).hexdigest(),
        },
        "tstring_objects": len(objs),
        "raw_runs": len(runs),
        "rows": len(rows),
        "unique_texts": len({r[3] for r in rows}),
        "shift8_encoded_runs": len(enc),
        "shift8_tokens": len({e[3] for e in enc}),
        "shift8_high_confidence": sum(1 for e in enc if e[4] == "high"),
        "categories": dict(sorted(cat_counts.items())),
        "field_ids": len(field_ids),
        "sha256_constants": len(sha_set),
        "asks_win_specs": len(asks_win),
        "asks_mac_executed": len(asks_obs),
        "fields_causally_mapped": len(f2a),
        "baseline_v": len(base.get("v", {})),
        "baseline_e": len(base.get("e", [])),
    }
    (OUT / "decode-summary.json").write_text(json.dumps(summary, indent=1))

    enc_lines = "\n".join(
        f"- `{s.encode('unicode_escape').decode()}` → **{tok}**"
        + ("" if conf == "high" else " _(vocabulary-confirmed)_")
        for _off, s, _d, tok, conf in sorted(enc, key=lambda e: e[3])
    )
    md = f"""# umber-finch decode report (Claude Desktop 20.3155.1)

Generated by `decode_all.py` from local artifacts in `{ROOT}`.

## What was decoded
| Layer | Result |
|---|---|
| Container | AES-256-GCM (`key.hex`), 20.3155.1 → descriptor + 61,712 B wasm; 19.39161.4 → 61,447 B wasm; identical descriptor (sha256 `382ddf09…`) |
| VM ABI | descriptor `c` (opcodes/type codes) and `n` (module/hostAct/hostGrew/hostRaise/memory/receive/enter/attempt/unpack); string objects `[len][self][cache][hash][UTF-16]` |
| String table | {len(objs)} T_STRING objects + {len(runs)} raw constant-pool runs → {len(rows)} rows, {len({r[3] for r in rows})} unique texts |
| Obfuscated layer | **+8 additive cipher on UTF-16 code units** over sensitive strings; {len(enc)} runs decoded (see `shift8-decoded.tsv`) |
| Field IDs | {len(field_ids)} 8-hex strings in the ID list (one, `07070707`, is a scan artifact; {len(field_ids) - 1} real); 136 used on Windows, 50 populated on macOS stubs |
| Watchlist | {len(sha_set)} SHA-256 constants (sorted in memory); preimages unknown |
| Ask table | {len(asks_win)} Windows specs (executed under `app.system=4`); a separate macOS/Linux spec family in the same wasm (not exercised; decoded from memory):  (`i|`, `o|`, `s|`, `r|`, `q|`, `f|`, `g|`, `h|`, `e|`, `n|`, `y|`, `u|`, `l|`, `d|`, `x|`, `z|`, `J|`, `C|`, `D|`, `R|`, `M|`) decoded from memory |
| Field↔ask map | {len(f2a)} fields causally tied to ≥1 ask by sentinel mutation (`field-map.tsv`) |
| Report | `{{"c":challenge,"v":{{id:value}},"e":[errorIds]}}`; output blob 8,291 B = `04 marker | epk65 | iv16 | AES-256-CTR 8192 | tag16` |
| Cache keys | `app-report-id/v1:<label>:<sha256(value)>` (e.g. `fonts_id` = sha256 of the fonts list; empty → `e3b0c442…`) |

## The +8 string layer (new in this pass)
Sensitive strings are stored with every code unit increased by 8 (so `w/x/y/z/{{/|/}}` land on `0x7f+`, which defeated printable-run extraction). Decoding examples:
{enc_lines}

This layer holds the comparison vocabulary: tool/process names (frida, minhook, detours, sbiedll, proxychains, proxifier, faketime), launch-argument flags (`--no-sandbox`, `--disable-gpu`, `--headless`, `--user-data-dir`, `--proxy-server`, `--use-mock-keychain`, `--password-store=basic`, `--enable-automation`, `--node-options`, `--ld-preload`), env/launch labels, user/host names, VM/network interface names, cloud metadata endpoints, NTP servers, Windows boot options, and SMBIOS parse labels.

## Ask composition
Each ask spec is assembled by successive concatenation in VM memory; every prefix is a separate heap string. The host receives `ask` and `arg` (joined with `\\n` by the harness), e.g. `a|` + `/tmp`, `M` + `89168`.

## Known gaps
- Trailing 16-byte tag and padKey KDF: algorithms unresolved (no match to sha*/sha3/blake2/hmac/HKDF over the known components; no standard crypto constants in the wasm).
- SHA-256 watchlist preimages unknown.
- 136-field ↔ 153-ask Windows mapping not reproducible locally (native binding absent on macOS): 146/153 asks, 50/136 fields exercised, 86 fields causally mapped.
- Field IDs are opaque 8-hex names; only internal labels seen in memory (`fonts_id`, `volume_id`, `system_id`, `workplace`, `msix`, `squirrel`, `tpm`) hint at semantics.
"""
    (OUT / "DECODE_REPORT.md").write_text(md)
    hashes = {
        p.name: sha256_file(p)
        for p in sorted(OUT.iterdir())
        if p.is_file() and p.name != "SHA256SUMS"
    }
    (OUT / "SHA256SUMS").write_text("".join(f"{h}  {n}\n" for n, h in hashes.items()))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    sys.exit(main())
