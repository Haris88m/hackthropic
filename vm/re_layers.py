#!/usr/bin/env python3
"""Hackthropic — layer-by-layer reverse engineering of the umber-finch VM.

Runs the open-source VM (vm/hackthropic_vm.mjs) on the bundled payload, then decodes
every layer of the system into structured JSON under vm/layers/:

  00-container.json     L0  AES-256-GCM candidate blocks inside umber-finch.bin
  01-plaintext.json     L1  u32be(H) || descriptor || program.wasm  (sizes + SHA-256)
  02-descriptor.json    L2  the ABI table: opcode/type/slot numbers and import/export names
  03-wasm.json          L3  WebAssembly sections, imports (= host bridge), exports, memory, data
  04-memory-strings.json L4 T_STRING objects, raw runs, string categories, +8-cipher tokens
  05-asks.json          L5  every native query spec, parsed into {prefix, operation, target, args}
  index.json            layer index with one-paragraph explanations

Usage:  python3 -B vm/re_layers.py [--keep-run DIR]
No network. Pure standard library (+ tools/decode_all.py for the string classifier).
"""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
import decode_all as da  # string classifier and +8 decoder

PAYLOAD = ROOT / "payload"
OUT = HERE / "layers"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def l0_container():
    data = (PAYLOAD / "20.3155.1" / "umber-finch.bin").read_bytes()
    plain_len = (PAYLOAD / "out-20" / "container.plain.bin").stat().st_size
    blocks, off = [], 0
    while off + 4 <= len(data):
        L = struct.unpack_from(">I", data, off)[0]
        if L < 28 or off + 4 + L > len(data):
            break
        blocks.append(
            {
                "index_1based": len(blocks) + 1,
                "header_offset": off,
                "length_prefix": L,
                "nonce_offset": off + 4,
                "nonce_hex": data[off + 4 : off + 16].hex(),
                "ciphertext_offset": off + 16,
                "ciphertext_bytes": L - 28,
                "tag_offset": off + L - 12,
                "tag_hex": data[off + L - 12 : off + 4 + L].hex(),
                "plaintext_bytes_if_opened": L - 28,
                "is_the_bundled_plaintext_block": (L - 28) == plain_len,
            }
        )
        off += 4 + L
    return {
        "layer": "L0 container",
        "file": "payload/20.3155.1/umber-finch.bin",
        "bytes": len(data),
        "sha256": sha(data),
        "format": "repeat { u32be(L) || nonce[12] || ciphertext[L-28] || tag[16] }  AES-256-GCM, key = grant[0:32], no AAD",
        "blocks": blocks,
        "blocks_end_exactly_at_eof": off == len(data),
        "note": "Exactly one block authenticates for a given grant key; the bundled plaintext came from that block. The key is not included.",
    }


def l1_plaintext():
    plain = (PAYLOAD / "out-20" / "container.plain.bin").read_bytes()
    H = struct.unpack_from(">I", plain, 0)[0]
    desc, wasm = plain[4 : 4 + H], plain[4 + H :]
    return {
        "layer": "L1 plaintext container",
        "file": "payload/out-20/container.plain.bin",
        "bytes": len(plain),
        "sha256": sha(plain),
        "descriptor_length_field": H,
        "descriptor_bytes": len(desc),
        "descriptor_sha256": sha(desc),
        "wasm_offset": 4 + H,
        "wasm_bytes": len(wasm),
        "wasm_sha256": sha(wasm),
        "wasm_magic_ok": wasm[:4] == b"\x00asm",
        "wasm_version": struct.unpack_from("<I", wasm, 4)[0],
        "layout": "u32be(H) || descriptor JSON (H bytes) || program.wasm (rest)",
    }


def l2_descriptor():
    desc = json.loads((PAYLOAD / "20.3155.1" / "descriptor.json").read_text())
    c, n = desc["c"], desc["n"]

    def group(prefix):
        return sorted(
            [{"name": k, "value": v} for k, v in c.items() if k.startswith(prefix)],
            key=lambda x: x["value"],
        )

    others = sorted(
        [
            {"name": k, "value": v}
            for k, v in c.items()
            if not k.startswith(("T_", "H_", "X_"))
        ],
        key=lambda x: x["value"],
    )
    observed = {
        "X_TRY",
        "X_GLOBAL",
        "X_GET",
        "X_WRAP",
        "X_BIND",
        "X_GET_B",
        "X_LIST",
        "X_METHOD_B",
        "X_SET",
        "X_METHOD",
        "X_BYTES",
        "X_COPY",
        "X_BACK",
        "X_STRING",
    }
    return {
        "layer": "L2 descriptor / ABI table",
        "file": "payload/20.3155.1/descriptor.json",
        "kind": desc.get("kind"),
        "type_tags_T": group("T_"),
        "handle_subtypes_H": group("H_"),
        "opcodes_X": group("X_"),
        "memory_slots": others,
        "names_n": n,
        "opcodes_seen_in_offline_run": sorted(observed),
        "opcodes_never_called_by_this_program": sorted(
            k for k in c if k.startswith("X_") and k not in observed
        ),
        "note": "n maps logical names to the wasm import/export names the host must provide: "
        "hostAct(actionId, rawA, rawB) is the single bridge the bytecode uses to reach the JS host.",
    }


def _vu(b, o):
    r, s = 0, 0
    while True:
        x = b[o]
        o += 1
        r |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return r, o


def _name(b, o):
    n, o = _vu(b, o)
    return b[o : o + n].decode("utf-8", "replace"), o + n


def l3_wasm():
    w = (PAYLOAD / "out-20" / "program.wasm").read_bytes()
    o = 8
    sections, imports, exports, memory, data_count, code_count = [], [], [], None, 0, 0
    while o < len(w):
        sid = w[o]
        o += 1
        size, o = _vu(w, o)
        body, o = w[o : o + size], o + size
        entry = {"id": sid, "offset": o - size, "bytes": size}
        p = 0
        if sid == 2:  # imports
            cnt, p = _vu(body, p)
            for _ in range(cnt):
                mod, p = _name(body, p)
                fld, p = _name(body, p)
                kind = body[p]
                p += 1
                if kind == 0:
                    _, p = _vu(body, p)
                elif kind == 1:
                    _, p = _vu(body, p)
                    fl = body[p]
                    p += 1
                    if fl:
                        _, p = _vu(body, p)
                elif kind == 2:
                    fl = body[p]
                    p += 1
                    if fl:
                        _, p = _vu(body, p)
                elif kind == 3:
                    _, p = _vu(body, p)
                    _, p = _vu(body, p)
                imports.append(
                    {
                        "module": mod,
                        "field": fld,
                        "kind": ["function", "table", "memory", "global"][kind],
                    }
                )
        elif sid == 7:
            cnt, p = _vu(body, p)
            for _ in range(cnt):
                nm, p = _name(body, p)
                kind = body[p]
                p += 1
                _, p = _vu(body, p)
                exports.append(
                    {
                        "name": nm,
                        "kind": ["function", "table", "memory", "global"][kind],
                    }
                )
        elif sid == 5:
            cnt, p = _vu(body, p)
            fl = body[p]
            p += 1
            mn, p = _vu(body, p)
            mx = _vu(body, p)[0] if fl else None
            memory = {
                "min_pages": mn,
                "max_pages": mx,
                "page_bytes": 65536,
                "min_bytes": mn * 65536,
            }
        elif sid == 11:
            data_count, p = _vu(body, p)
        elif sid == 10:
            code_count, p = _vu(body, p)
        entry["name"] = {
            0: "custom",
            1: "type",
            2: "import",
            3: "function",
            4: "table",
            5: "memory",
            6: "global",
            7: "export",
            8: "start",
            9: "element",
            10: "code",
            11: "data",
        }.get(sid, str(sid))
        sections.append(entry)
    return {
        "layer": "L3 wasm module (the bytecode interpreter)",
        "file": "payload/out-20/program.wasm",
        "bytes": len(w),
        "sha256": sha(w),
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "memory": memory,
        "function_bodies": code_count,
        "data_segments": data_count,
        "disassembly": "payload/20.3155.1/program.wat (full wasm2wat text of this module)",
        "note": "The module imports exactly three host functions (hostAct, hostGrew, hostRaise) and exports "
        "the unpack/enter/receive/attempt/memory surface described by descriptor.n. Its own code "
        "interprets the encrypted bytecode that unpack() materialises in linear memory.",
    }


def _as_text(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def _echo_child(stdout, stderr):
    sys.stdout.write(_as_text(stdout))
    sys.stderr.write(_as_text(stderr))


def run_vm(keep):
    out = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="hackthropic-run-"))
    try:
        p = subprocess.run(
            ["node", str(HERE / "hackthropic_vm.mjs"), "--out", str(out)],
            capture_output=True,
            text=True,
            check=True,
            timeout=180,
        )
    except subprocess.CalledProcessError as exc:
        _echo_child(exc.stdout, exc.stderr)
        raise SystemExit(f"nested VM run failed with exit {exc.returncode}") from None
    except subprocess.TimeoutExpired as exc:
        _echo_child(exc.stdout, exc.stderr)
        raise SystemExit("nested VM run timed out after 180 s") from None
    return out, json.loads(p.stdout.strip().splitlines()[-1])


def l4_memory(run_dir):
    mem = (run_dir / "mem-after-run.bin").read_bytes()
    objs, runs = da.extract_strings(mem)
    field_ids = set((ROOT / "data" / "field-ids.txt").read_text().split())
    vocab = {wd for o in objs for wd in re.findall(r"[a-z0-9_\-=./]{4,}", o["text"])} | set(da.KNOWN_WORDS)
    cats = Counter()
    for o in objs:
        cats[da.classify(o["text"], field_ids)] += 1
    enc = []
    for off, s in runs:
        if da.classify(s, field_ids) in da.PLAIN_CATS:
            continue
        r = da.decode_shift8(s, vocab)
        if r:
            enc.append({"offset": off, "raw": s, "decoded": r[0], "confidence": r[1]})
    sample = [
        {"ptr": o["ptr"], "len": o["len"], "text": o["text"]}
        for o in objs
        if 3 <= o["len"] <= 60
    ][:400]
    return {
        "layer": "L4 runtime memory & strings",
        "source": "mem-after-run.bin from a fresh offline run",
        "memory_bytes": len(mem),
        "tstring_objects": len(objs),
        "raw_utf16_runs": len(runs),
        "tstring_layout": "[len:u32][self_ptr:u32][cache_id:u32][hash:u32][UTF-16LE chars at +16]  (self_ptr == object address)",
        "object_categories": dict(sorted(cats.items())),
        "shift8_cipher": {
            "rule": "each UTF-16 code unit of the plaintext is stored +8 (no wrap); decode = -8",
            "decoded_runs": len(enc),
            "distinct_tokens": len({e["decoded"] for e in enc}),
            "tokens": sorted({e["decoded"] for e in enc}),
            "runs": enc,
        },
        "tstring_sample": sample,
        "full_tables": [
            "data/strings-classified.tsv",
            "data/string-objects.json",
            "data/shift8-decoded.tsv",
        ],
    }


def l5_asks(run_dir):
    win = [
        l.strip()
        for l in (PAYLOAD / "20.3155.1" / "asks.txt").read_text().splitlines()
        if l.strip()
    ]
    observed = json.loads((run_dir / "asks-observed.json").read_text())
    # the "n" ask returns the host process id, which differs every run; keep the dumps
    # deterministic by recording it as a placeholder
    observed = [
        [a, "<pid>" if re.fullmatch(r"\d{3,}", str(b)) else b] for a, b in observed
    ]
    mem = (run_dir / "mem-after-run.bin").read_bytes()
    objs, _ = da.extract_strings(mem)
    mac_specs = sorted(
        {
            o["text"].split("\n", 1)[0]
            for o in objs
            if "|" in o["text"]
            and o["text"].split("|", 1)[0] in da.MAC_ASK_PREFIX
            and o["text"].split("|")[1].lower()
            not in {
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
            }
        }
    )

    def parse(spec):
        parts = spec.split("|")
        pre = parts[0]
        meaning = da.WIN_ASK_PREFIX.get(pre) if pre in da.WIN_ASK_PREFIX else da.MAC_ASK_PREFIX.get(pre)
        if spec in win or (pre in da.WIN_ASK_PREFIX and pre not in da.MAC_ASK_PREFIX):
            family = "windows"
        elif spec in mac_specs:
            family = "macos/linux"
        else:
            family = "shared-prefix"
        return {
            "spec": spec,
            "prefix": pre,
            "family": family,
            "operation": meaning,
            "target": parts[1] if len(parts) > 1 else "",
            "args": parts[2:] if len(parts) > 2 else [],
        }

    return {
        "layer": "L5 native ask battery",
        "format": "ask(spec, arg) -> native addon; spec = prefix|operation|args...",
        "windows_spec_count": len(win),
        "executed_in_offline_run": len(observed),
        "windows_prefix_counts": dict(
            Counter(
                s.split("|", 1)[0] if "|" in s else "single" for s in win
            ).most_common()
        ),
        "windows_specs": [parse(s) for s in win],
        "macos_linux_specs_decoded_from_memory": [parse(s) for s in mac_specs],
        "macos_linux_note": "Selected only when app.system is macOS/Linux; the offline run used system=4 (Windows) so these were not executed.",
        "observed_not_in_published_list": [parse(s) for s in sorted({a for a, _ in observed} - set(win))],
        "published_not_observed_under_stubs": sorted(set(win) - {a for a, _ in observed}),
        "observed_in_run": [
            {"index": i, "ask": a, "arg": b} for i, (a, b) in enumerate(observed)
        ],
        "single_letter_asks": sorted(da.SINGLE_LETTER),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--out",
        type=Path,
        default=OUT,
        help="directory for generated JSON (default: vm/layers)",
    )
    ap.add_argument(
        "--keep-run",
        default=None,
        help="reuse a previous vm run directory (must contain mem-after-run.bin, asks-observed.json)",
    )
    args = ap.parse_args()
    if args.keep_run:
        build_layers(Path(args.keep_run), args.out)
    else:
        # The default run directory is removed on every exit path, including write errors.
        with tempfile.TemporaryDirectory(prefix="hackthropic-run-") as run_dir:
            build_layers(Path(run_dir), args.out)


def build_layers(run_dir, out):
    _, summary = run_vm(run_dir)
    out.mkdir(parents=True, exist_ok=True)
    layers = {
        "00-container.json": l0_container(),
        "01-plaintext.json": l1_plaintext(),
        "02-descriptor.json": l2_descriptor(),
        "03-wasm.json": l3_wasm(),
        "04-memory-strings.json": l4_memory(run_dir),
        "05-asks.json": l5_asks(run_dir),
    }
    for name, data in layers.items():
        (out / name).write_text(json.dumps(data, indent=1, ensure_ascii=False))
    index = {
        "project": "Hackthropic — the undercover VM working without approvals",
        "vm_run": {
            k: summary[k]
            for k in (
                "unpackAddr",
                "unpackIters",
                "hostCalls",
                "wraps",
                "outputBytes",
                "asks",
            )
        },
        "vm_run_report": summary.get("report"),
        "layers": [
            {
                "file": "00-container.json",
                "layer": "L0",
                "explains": "AES-256-GCM candidate blocks; key = grant[0:32]; one block opens",
            },
            {
                "file": "01-plaintext.json",
                "layer": "L1",
                "explains": "descriptor + program.wasm split with SHA-256 proofs",
            },
            {
                "file": "02-descriptor.json",
                "layer": "L2",
                "explains": "ABI table: opcode ids, type tags, slots, import/export names",
            },
            {
                "file": "03-wasm.json",
                "layer": "L3",
                "explains": "wasm sections, the 3 host imports, exports, memory limits, data segments",
            },
            {
                "file": "04-memory-strings.json",
                "layer": "L4",
                "explains": "T_STRING objects, categories and the +8 cipher decoded from a fresh run",
            },
            {
                "file": "05-asks.json",
                "layer": "L5",
                "explains": "every native query, parsed: prefix, operation, target, args (Windows + macOS/Linux)",
            },
            {
                "file": "../run/",
                "layer": "L6",
                "explains": "the run itself: return-run.bin (8,291 B), report.json, crypto.json, trace.jsonl",
            },
        ],
    }
    (out / "index.json").write_text(json.dumps(index, indent=1))
    print(json.dumps(index["vm_run"]), "->", out)


if __name__ == "__main__":
    main()
