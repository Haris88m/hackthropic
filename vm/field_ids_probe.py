#!/usr/bin/env python3
"""field_ids_probe.py — where do the 8-hex field IDs come from?

Offline, local, no network. Uses only `node vm/hackthropic_vm.mjs` (the clean host) and
the recorded data/ files. Nothing in the repo is modified; every run writes into a fresh
temp directory (or --work DIR, kept with --keep).

Modes
  checks   (default) three tiny VM runs (one id, empty list, unknown id) + memory facts:
             157/158 ids materialised as UTF-16 strings in memory even with an empty list;
             `host_name` appears only when `cc47b9ac` is requested;
             no binary/hex/UTF-16 form of any id in the unpacked wasm before the run.
  hash     try common hash formulas (md5/sha*/blake2/sha3/fnv/djb2/sdbm/java/murmur3/
           crc32/adler32) on the two known name->id pairs and inside the digest of every
           32-bit window of every digest; then try the same on the per-string header hash
           (+12) recorded for all 1485 T_STRING objects in data/string-objects.json.
  sweep    run the VM once per id (158 runs) and report which internal field names appear
           in memory only for that id, and which ids produce a non-empty `v`.
  patch    copy the host to the temp dir, inject a probe that rewrites UTF-16 text in wasm
           memory after a given host call (call 23 = init has finished; call 25 = after
           X_LIST has turned the requested ids into wasm strings), and show that the
           mapping follows the *materialised label text*, not a name at lookup time.
  all      checks + hash + sweep + patch

Usage
  python3 -B vm/field_ids_probe.py            # checks
  python3 -B vm/field_ids_probe.py hash
  python3 -B vm/field_ids_probe.py sweep
  python3 -B vm/field_ids_probe.py patch
  python3 -B vm/field_ids_probe.py all --work /tmp/fid-probe --keep
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
VM = HERE / "hackthropic_vm.mjs"
PAYLOAD = REPO / "payload"
FIELD_IDS = PAYLOAD / "field-ids.txt"

FAILS = []


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))
    if not ok:
        FAILS.append(name)
    return ok


def load_ids():
    return FIELD_IDS.read_text().split()


def categories():
    return json.loads((REPO / "data/strings-by-category.json").read_text())


def run_vm(vm_js, out_dir, ids_text, env_extra=None, timeout=120):
    """Run the host once with the given field-id list; return report/summary/memory."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fids = out_dir.parent / (out_dir.name + ".ids.txt")
    fids.write_text(ids_text)
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env_extra:
        env.update(env_extra)
    p = subprocess.run(
        ["node", str(vm_js), "--out", str(out_dir), "--field-ids", str(fids)],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=env,
    )
    res = {"rc": p.returncode, "stderr": p.stderr}
    for name in ("report.json", "summary.json"):
        f = out_dir / name
        if f.exists():
            txt = f.read_text(errors="replace")
            try:
                res[name.split(".")[0]] = json.loads(txt)
            except json.JSONDecodeError:
                # e.g. id 06376ba9: report.json holds literal `undefined` (not JSON)
                res[name.split(".")[0]] = None
                res["report_raw"] = txt
    mem = out_dir / "mem-after-run.bin"
    res["mem"] = mem.read_bytes() if mem.exists() else b""
    for name in ("mem-after-unpack.bin", "mem-after-enter0.bin"):
        f = out_dir / name
        if f.exists():
            res[name] = f.read_bytes()
    return res


# ─── hash candidates ──────────────────────────────────────────────────────────────
MASK32 = 0xFFFFFFFF


def rotl32(x, r):
    return ((x << r) | (x >> (32 - r))) & MASK32


def murmur3_32(data, seed=0):
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & MASK32
    n = len(data) & ~3
    for i in range(0, n, 4):
        k = struct.unpack_from("<I", data, i)[0]
        k = (k * c1) & MASK32
        k = rotl32(k, 15)
        k = (k * c2) & MASK32
        h ^= k
        h = rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & MASK32
    tail = data[n:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if len(tail) >= 1:
        k ^= tail[0]
        k = (k * c1) & MASK32
        k = rotl32(k, 15)
        k = (k * c2) & MASK32
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & MASK32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & MASK32
    h ^= h >> 16
    return h & MASK32


def fnv1a32(data):
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & MASK32
    return h


def fnv1_32(data):
    h = 0x811C9DC5
    for b in data:
        h = ((h * 0x01000193) & MASK32) ^ b
    return h


def djb2(data):
    h = 5381
    for b in data:
        h = ((h * 33) + b) & MASK32
    return h


def djb2x(data):
    h = 5381
    for b in data:
        h = ((h * 33) ^ b) & MASK32
    return h


def sdbm(data):
    h = 0
    for b in data:
        h = (b + (h << 6) + (h << 16) - h) & MASK32
    return h


def java_hash(data):
    h = 0
    for b in data:
        h = ((h * 31) + b) & MASK32
    return h


def adler32(data):
    return zlib.adler32(data) & MASK32


def crc32(data):
    return zlib.crc32(data) & MASK32


# name -> fn(bytes) -> 32-bit int
U32_ALGOS = {
    "fnv1a32": fnv1a32,
    "fnv1_32": fnv1_32,
    "djb2": djb2,
    "djb2x": djb2x,
    "sdbm": sdbm,
    "java": java_hash,
    "adler32": adler32,
    "crc32": crc32,
    "murmur3_32_s0": lambda d: murmur3_32(d, 0),
    "murmur3_32_s1": lambda d: murmur3_32(d, 1),
    "murmur3_32_s42": lambda d: murmur3_32(d, 42),
}
# hashlib-based: name -> digest size
DIGEST_ALGOS = {
    "md5": 16,
    "sha1": 20,
    "sha224": 28,
    "sha256": 32,
    "sha384": 48,
    "sha512": 64,
    "blake2b": 64,
    "blake2s": 32,
    "sha3_256": 32,
    "sha3_512": 64,
}
FLAVORS = {
    "utf8": lambda s: s.encode("utf-8"),
    "lower": lambda s: s.lower().encode("utf-8"),
    "upper": lambda s: s.upper().encode("utf-8"),
    "utf16le": lambda s: s.encode("utf-16le"),
    "utf16be": lambda s: s.encode("utf-16be"),
}


def all_u32_values(text):
    """Yield (label, u32) for every candidate over every byte flavor of `text`."""
    for fl, enc in FLAVORS.items():
        b = enc(text)
        for an, fn in U32_ALGOS.items():
            yield f"{an}/{fl}", fn(b)
        for hn in DIGEST_ALGOS:
            d = hashlib.new(hn, b).digest()
            for i in range(0, len(d), 4):
                yield f"{hn}[{i}:{i + 4}]/{fl}/le", struct.unpack_from("<I", d, i)[0]
                yield f"{hn}[{i}:{i + 4}]/{fl}/be", struct.unpack_from(">I", d, i)[0]


def probe_hash(work=None):
    print("== hash candidates on the two known name->id pairs ==")
    pairs = [("host_name", "cc47b9ac"), ("fonts_id", "300d5d89")]
    hits = []
    for name, fid in pairs:
        target_le = int(fid, 16)
        target_be = int.from_bytes(bytes.fromhex(fid), "big")
        targets = {target_le, target_be}
        for label, val in all_u32_values(name):
            if val in targets:
                hits.append((name, fid, label, hex(val)))
        print(f"  {name} -> {fid}: targets le={hex(target_le)} be={hex(target_be)}")
    print(f"  hits: {len(hits)} {hits}")
    print(
        "  crc32('host_name')=",
        hex(crc32(b"host_name")),
        " crc32('fonts_id')=",
        hex(crc32(b"fonts_id")),
    )
    print("  md5('host_name').hex()=", hashlib.md5(b"host_name").hexdigest())
    print("  sha256('host_name').hex()=", hashlib.sha256(b"host_name").hexdigest())
    check("no common hash of internal name yields the id (2 pairs)", len(hits) == 0)

    print(
        "== same candidates against the per-string header hash (+12) of all T_STRING objects =="
    )
    objs = json.loads((REPO / "data/string-objects.json").read_text())
    seen = {}
    for o in objs:
        seen.setdefault(o["s"], o["hash"])
    hh_hits = []
    tested = 0
    for s, hval in seen.items():
        if not s:
            continue
        tested += 1
        for label, val in all_u32_values(s):
            if val == (hval & MASK32):
                hh_hits.append((s, hval, label))
                break
    print(
        f"  distinct strings tested: {tested}, objects: {len(objs)}; header-hash hits: {len(hh_hits)}"
    )
    for ex in ("cc47b9ac", "4c296129", "65ae4620", "b0b3de8d", "host_name", "fonts_id"):
        o = next((x for x in objs if x["s"] == ex), None)
        if o:
            print(
                f"  header: {ex!r:12} ptr=0x{o['ptr']:x} len={o['len']} cache={o['cache']} hash=0x{o['hash']:08x}"
            )
    check(
        "no common hash explains the T_STRING header hash (+12)",
        len(hh_hits) == 0,
        f"{tested} strings, each: {len(U32_ALGOS)} x 32-bit + {len(DIGEST_ALGOS)} digests "
        f"({sum(v // 4 for v in DIGEST_ALGOS.values())} 4-byte windows x 2 endian) "
        f"x {len(FLAVORS)} flavors",
    )


# ─── checks ───────────────────────────────────────────────────────────────────────
def id_forms(fid):
    n = int(fid, 16)
    return {
        "ascii": fid.encode(),
        "utf16le": fid.encode("utf-16le"),
        "u32le": struct.pack("<I", n),
        "u32be": struct.pack(">I", n),
    }


def probe_checks(work, vm_js=VM):
    ids = load_ids()
    cats = categories()
    names = cats["internal_field_name"]
    print(f"repo payload: {PAYLOAD}")
    print(
        f"field ids: {len(ids)} (unique {len(set(ids))})  internal_field_name: {len(names)}"
    )

    one = run_vm(vm_js, work / "runs/one", "cc47b9ac\n")
    empty = run_vm(vm_js, work / "runs/empty", "")
    dead = run_vm(vm_js, work / "runs/dead", "deadbeef\n")

    print(
        "one-id  report:",
        json.dumps(one.get("report")),
        "summary:",
        json.dumps({k: one["summary"].get(k) for k in ("hostCalls", "asks", "report")})
        if "summary" in one
        else None,
    )
    print(
        "empty   report:",
        json.dumps(empty.get("report")),
        "summary:",
        json.dumps(
            {k: empty["summary"].get(k) for k in ("hostCalls", "asks", "report")}
        )
        if "summary" in empty
        else None,
    )
    print(
        "dead    report:",
        json.dumps(dead.get("report")),
        "summary:",
        json.dumps({k: dead["summary"].get(k) for k in ("hostCalls", "asks", "report")})
        if "summary" in dead
        else None,
    )

    check("all three runs exit 0", one["rc"] == empty["rc"] == dead["rc"] == 0)
    check(
        "cc47b9ac alone -> v {'cc47b9ac':'host_name'}",
        one.get("report") == {"c": "testchal", "v": {"cc47b9ac": "host_name"}, "e": []},
    )
    check(
        "empty list -> v {} with one fewer host call",
        empty.get("report") == {"c": "testchal", "v": {}, "e": []}
        and one["summary"]["hostCalls"] == empty["summary"]["hostCalls"] + 1,
        f"one={one['summary']['hostCalls']} empty={empty['summary']['hostCalls']}",
    )
    check(
        "unknown deadbeef is ignored",
        dead.get("report") == {"c": "testchal", "v": {}, "e": []},
    )

    mem = empty["mem"]
    present = [i for i in ids if i.encode("utf-16le") in mem]
    missing = [i for i in ids if i not in present]
    print(
        f"empty-run memory: {len(present)}/{len(ids)} ids present as UTF-16; missing={missing}"
    )
    check(
        "157/158 ids materialised even with an empty field list",
        len(present) == len(ids) - 1 and missing == ["07070707"],
    )

    names_in_empty = [n for n in names if n.encode("utf-16le") in mem]
    names_in_one = [n for n in names if n.encode("utf-16le") in one["mem"]]
    newly = sorted(set(names_in_one) - set(names_in_empty))
    print(
        f"internal names in empty run: {len(names_in_empty)}/{len(names)}; after one-id run: {len(names_in_one)}; new={newly}"
    )
    check(
        "host_name appears only when cc47b9ac is requested",
        "host_name" not in names_in_empty and newly == ["host_name"],
    )

    # string-object header of the generated id in the empty run
    b = mem
    off = b.find("cc47b9ac".encode("utf-16le"))
    if off >= 16:
        ln, selfp, cache, h = struct.unpack_from("<4I", b, off - 16)
        print(
            f"generated 'cc47b9ac' object: ptr=0x{off - 16:x} len={ln} self=0x{selfp:x} cache={cache} hash=0x{h:08x}"
        )
    check("generated id string object found in empty-run memory", off >= 16)

    # pre-run memory: no id in any obvious form
    pre_forms = 0
    for key in ("mem-after-unpack.bin", "mem-after-enter0.bin"):
        blob = empty.get(key, b"")
        for i in ids:
            if i == "07070707":
                continue
            for form, pat in id_forms(i).items():
                if pat in blob:
                    pre_forms += 1
                    print(f"  PRE-RUN HIT {key}: {i} {form}")
    check(
        "no id in ascii/utf16/u32le/u32be form in mem-after-unpack / mem-after-enter0",
        pre_forms == 0,
    )

    # the container plaintext / wasm too
    wasm = PAYLOAD / "out-20/program.wasm"
    plain = PAYLOAD / "out-20/container.plain.bin"
    raw_hits = 0
    for p in (wasm, plain):
        blob = p.read_bytes()
        for i in ids:
            if i == "07070707":
                continue
            for form, pat in id_forms(i).items():
                if pat in blob:
                    raw_hits += 1
                    print(f"  RAW HIT {p.name}: {i} {form}")
    check(
        "no id in ascii/utf16/u32le/u32be form in program.wasm / container.plain.bin",
        raw_hits == 0,
    )
    return {"one": one, "empty": empty, "dead": dead}


# ─── sweep ────────────────────────────────────────────────────────────────────────
def probe_sweep(work, vm_js=VM):
    ids = load_ids()
    names = categories()["internal_field_name"]
    print("running baseline (empty list) ...")
    empty = run_vm(vm_js, work / "runs/sweep-base", "")
    base_mem = empty["mem"]
    base_names = {n for n in names if n.encode("utf-16le") in base_mem}
    print(f"baseline internal names present: {len(base_names)}/{len(names)}")
    res = {}
    t0 = time.time()
    outdir = work / "runs/sweep-one"
    for k, i in enumerate(ids):
        r = run_vm(vm_js, outdir, i + "\n")
        mem = r["mem"]
        new_names = sorted(
            n for n in names if n not in base_names and n.encode("utf-16le") in mem
        )
        res[i] = {
            "report": r.get("report"),
            "report_raw": r.get("report_raw"),
            "hostCalls": (r.get("summary") or {}).get("hostCalls"),
            "new_names": new_names,
        }
        for f in outdir.iterdir():
            f.unlink()
        if (k + 1) % 25 == 0:
            print(f"  {k + 1}/{len(ids)} ...")
    dt = time.time() - t0
    path = work / "sweep-results.json"
    path.write_text(json.dumps(res, indent=1, sort_keys=True))
    withnames = [(k, v["new_names"]) for k, v in res.items() if v["new_names"]]

    def vtext(v):
        if v["report"] is not None:
            return json.dumps(v["report"], separators=(",", ":"), sort_keys=True)
        return (v["report_raw"] or "").strip()

    def has_v(v):
        if v["report"] is not None:
            return bool(v["report"].get("v"))
        return '"v":{}' not in (v["report_raw"] or "")

    nonempty = [(k, vtext(v)) for k, v in res.items() if has_v(v)]
    distinct = {vtext(v) for v in res.values()}
    print(f"sweep: {len(ids)} runs in {dt:.1f}s; results -> {path}")
    print(f"ids that materialise new internal names: {len(withnames)}")
    for k, n in withnames:
        print(f"  {k} -> {n}")
    print(
        f"ids with non-empty v: {len(nonempty)}; distinct report texts: {len(distinct)}"
    )
    for k, txt in nonempty[:60]:
        print(f"  {k} {txt}")
    check(
        "single-id sweep completes and finds associations",
        len(withnames) > 0,
        f"{len(withnames)} ids materialise internal names, {len(nonempty)} give non-empty v",
    )
    return res


# ─── patch demo ───────────────────────────────────────────────────────────────────
PATCH_HOOK = r"""
        {
          const buf = Buffer.from(y[n.memory].buffer);
          const specs = (process.env.PROBE_PATCHES || "").split(";").filter(Boolean);
          for (const sp of specs) {
            const [cStr, pf, pt] = sp.split(":");
            if (Number(cStr) === hostCalls && pf && pt && pf.length === pt.length) {
              const from = Buffer.from(pf, "utf16le"), to = Buffer.from(pt, "utf16le");
              let off = 0, cnt = 0;
              while ((off = buf.indexOf(from, off)) >= 0) { to.copy(buf, off); off += from.length; cnt++; }
              console.error("[probe] patched call", hostCalls, pf, "->", pt, "count", cnt);
            }
          }
        }
"""
ANCHOR = "        fn(a, b, t, rawN);\n        return 0;"


def make_patched_vm(work):
    src = VM.read_text()
    if ANCHOR not in src:
        raise SystemExit("cannot find hostAct patch anchor in vm/hackthropic_vm.mjs")
    dst_dir = work / "probe/vm"
    dst_dir.mkdir(parents=True, exist_ok=True)
    (dst_dir / "vm_probe.mjs").write_text(
        src.replace(
            ANCHOR, "        fn(a, b, t, rawN);\n" + PATCH_HOOK + "        return 0;"
        )
    )
    # the host resolves payload/ relative to its parent..; point it at the real payload
    link = work / "probe/payload"
    if link.is_symlink() or link.exists():
        link.unlink() if link.is_symlink() else shutil.rmtree(link)
    link.symlink_to(PAYLOAD)
    return dst_dir / "vm_probe.mjs"


def probe_patch(work):
    pvm = make_patched_vm(work)
    cases = [
        ("baseline: req cc47b9ac", "", "cc47b9ac\n", {"cc47b9ac": "host_name"}),
        (
            "patch generated id at call 23 (after init): cc47b9ac->deadbeef, req cc47b9ac",
            "23:cc47b9ac:deadbeef",
            "cc47b9ac\n",
            {},
        ),
        (
            "patch both copies at call 25 (after X_LIST): cc47b9ac->deadbeef, req cc47b9ac",
            "25:cc47b9ac:deadbeef",
            "cc47b9ac\n",
            {},
        ),
        (
            "patch generated at 23 only; request deadbeef",
            "23:cc47b9ac:deadbeef",
            "deadbeef\n",
            {},
        ),
        (
            "patch generated at 25 (after X_LIST); request deadbeef",
            "25:cc47b9ac:deadbeef",
            "deadbeef\n",
            {},
        ),
    ]
    for n, (label, specs, req, want) in enumerate(cases):
        env = {"PROBE_PATCHES": specs} if specs else {}
        r = run_vm(pvm, work / f"runs/patch{n}", req, env_extra=env)
        got = (r.get("report") or {}).get("v")
        patched = [ln for ln in r["stderr"].splitlines() if "patched" in ln]
        detail = "; ".join(patched[-2:]) if patched else "no patch"
        print(
            f"case {n}: {label}\n  req={req.strip()!r} -> v={json.dumps(got)}  ({detail})"
        )
        check(f"patch case {n}: v == {json.dumps(want)}", got == want)


MODES = {
    "checks": probe_checks,
    "hash": probe_hash,
    "sweep": probe_sweep,
    "patch": probe_patch,
}


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("mode", nargs="?", default="checks", choices=list(MODES) + ["all"])
    ap.add_argument(
        "--work", default="", help="working directory (default: fresh temp dir)"
    )
    ap.add_argument("--keep", action="store_true", help="keep the temp dir")
    args = ap.parse_args()
    if not PAYLOAD.is_dir() or not VM.exists():
        raise SystemExit(
            "run from the repo checkout (payload/ and vm/hackthropic_vm.mjs must exist)"
        )
    if args.work:
        work = Path(args.work)
        work.mkdir(parents=True, exist_ok=True)
        keep = True
    else:
        work = Path(tempfile.mkdtemp(prefix="fid-probe-"))
        keep = args.keep
    print(f"work dir: {work}")
    modes = list(MODES) if args.mode == "all" else [args.mode]
    for m in modes:
        print(f"\n=== {m} ===")
        MODES[m](work)
    print(f"\n{len(FAILS)} failed check(s)" + (f": {FAILS}" if FAILS else ""))
    if not keep and not args.work:
        shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
