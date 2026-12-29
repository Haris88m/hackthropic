#!/usr/bin/env python3
"""Measured benchmarks for the umber-finch decode report. No simulated numbers.

Usage: PYTHONDONTWRITEBYTECODE=1 python3 -B benchmark.py <out_json>
"""

import hashlib
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

U = Path(__file__).resolve().parent
TMPROOT = Path(tempfile.mkdtemp(prefix="ufbench-"))


def maxrss_run(cmd, env=None, cwd=None, timeout=180):
    t0 = time.perf_counter()
    p = subprocess.run(
        ["/usr/bin/time", "-l"] + cmd,
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    wall_ms = (time.perf_counter() - t0) * 1000
    rss = 0
    for line in p.stderr.splitlines():
        if "maximum resident set size" in line:
            try:
                rss = int(line.strip().split()[0])
            except ValueError:
                pass
    return wall_ms, rss, p.returncode, p.stdout, p.stderr


def stats(xs):
    return {
        "n": len(xs),
        "mean": round(statistics.mean(xs), 2),
        "stdev": round(statistics.stdev(xs), 2) if len(xs) > 1 else 0.0,
        "min": round(min(xs), 2),
        "max": round(max(xs), 2),
        "median": round(statistics.median(xs), 2),
    }


def make_harness_dir(name, isolate=False):
    d = TMPROOT / name
    d.mkdir(parents=True, exist_ok=True)
    if isolate:
        shutil.copy2(U / "harness.mjs", d / "harness.mjs")
        os.symlink(U / "20.3155.1", d / "20.3155.1")
        os.symlink(U / "out-20", d / "out-20")
        return d, d / "harness.mjs"
    return U, U / "harness.mjs"


def vm_benchmark():
    out = {}
    tail = "".join(
        l.strip() for l in (U / "field-ids.txt").read_text().splitlines() if l.strip()
    )
    grant = (U / "crypto" / "g1.b64").read_text().strip()

    def one(tag, args, extra_env, isolate):
        cwd, hpath = make_harness_dir(tag, isolate)
        env = dict(
            os.environ,
            PYTHONDONTWRITEBYTECODE="1",
            REPORT_PATH=str(cwd / "report.json"),
            CRYPTO_OUT=str(cwd / "crypto.json"),
            **extra_env,
        )
        cmd = ["node", str(hpath)] + args
        wall, rss, rc, so, se = maxrss_run(cmd, env=env, cwd=str(cwd))
        rec = {"wall_ms": wall, "rss_bytes": rss, "rc": rc}
        try:
            s = json.loads(so.strip().splitlines()[-1])
            rec["hostCalls"] = s.get("hostCalls")
            rec["hostActCounts"] = s.get("hostActCounts")
        except Exception as e:
            rec["parse_err"] = str(e)[:80]
        rp = cwd / "report.json"
        if rp.exists():
            try:
                r = json.loads(rp.read_text().replace("undefined", "null"))
                rec["report_v"] = len(r.get("v", {}))
                rec["report_e"] = len(r.get("e", []))
            except Exception:
                pass
        ret = cwd / "return-run.bin"
        if ret.exists():
            b = ret.read_bytes()
            rec["out_bytes"] = len(b)
            rec["header"] = b[:2].hex()
        return rec

    # A: full requested field list (TAIL = all field IDs), fixed grant, auto stubs
    runs = []
    for i in range(7):
        env = dict(
            TAIL=tail,
            ASK_MODE="auto",
            CHALLENGE="testchal",
            CRYPTO_OUT=str(TMPROOT / f"crypto_full_{i}.json"),
            REPORT_PATH=str(TMPROOT / f"report_full_{i}.json"),
        )
        wall, rss, rc, so, se = maxrss_run(
            ["node", str(U / "harness.mjs"), "run", grant],
            env=dict(os.environ, **env),
            cwd=str(U),
        )
        s = json.loads(so.strip().splitlines()[-1])
        b = (U / "return-run.bin").read_bytes()
        a = json.loads((U / "asks-observed.json").read_text())
        runs.append(
            {
                "wall_ms": round(wall, 2),
                "rss_bytes": rss,
                "hostCalls": s["hostCalls"],
                "asks": len(a),
                "out_bytes": len(b),
                "header": b[:2].hex(),
            }
        )
    out["vm_full_tail_fixed_grant"] = runs
    out["vm_full_tail_summary"] = {
        "wall_ms": stats([r["wall_ms"] for r in runs]),
        "peak_rss_bytes_max": max(r["rss_bytes"] for r in runs),
        "asks": runs[0]["asks"],
        "out_bytes": runs[0]["out_bytes"],
        "hostCalls": runs[0]["hostCalls"],
    }

    # B: default grant tail (98: from fixed grant) -> shows field selection driving asks
    runs_b = []
    for i in range(3):
        env = dict(
            ASK_MODE="auto",
            CHALLENGE="testchal",
            REPORT_PATH=str(TMPROOT / f"report_def_{i}.json"),
        )
        env.pop("TAIL", None)
        wall, rss, rc, so, se = maxrss_run(
            ["node", str(U / "harness.mjs"), "run", grant],
            env=dict({k: v for k, v in os.environ.items() if k != "TAIL"}, **env),
            cwd=str(U),
        )
        s = json.loads(so.strip().splitlines()[-1])
        a = json.loads((U / "asks-observed.json").read_text())
        r = json.loads(
            Path(env["REPORT_PATH"]).read_text().replace("undefined", "null")
        )
        runs_b.append(
            {
                "wall_ms": round(wall, 2),
                "asks": len(a),
                "hostCalls": s["hostCalls"],
                "report_v": len(r["v"]),
                "report_e": len(r["e"]),
            }
        )
    out["vm_default_tail_summary"] = {
        "wall_ms": stats([r["wall_ms"] for r in runs_b]),
        "runs": runs_b,
    }

    # C: isolated parallel per-ask mapping cost (measure K=8 mutated runs concurrently)
    import concurrent.futures

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = []
        for idx in range(8):
            env = dict(
                os.environ,
                TAIL=tail,
                ASK_MODE="auto",
                CHALLENGE="testchal",
                MUTATE=str(idx),
                REPORT_PATH=str(TMPROOT / f"mut_{idx}.json"),
            )
            futs.append(
                ex.submit(
                    subprocess.run,
                    ["node", str(U / "harness.mjs"), "run", grant],
                    env=env,
                    cwd=str(U),
                    capture_output=True,
                    timeout=120,
                )
            )
        for f in futs:
            f.result()
    par8 = time.perf_counter() - t0
    out["mapping_campaign"] = {
        "per_run_mean_ms": round(out["vm_full_tail_summary"]["wall_ms"]["mean"], 2),
        "asks_in_run": out["vm_full_tail_summary"]["asks"],
        "measured_parallel8_wall_s": round(par8, 3),
        "measured_throughput_runs_per_s_parallel8": round(8 / par8, 2),
        "estimated_sequential_146_s": round(
            out["vm_full_tail_summary"]["wall_ms"]["mean"] * 146 / 1000, 2
        ),
        "estimated_parallel8_146_s": round(146 / (8 / par8), 2),
        "note": "146-run estimates extrapolate from measured single-run and measured parallel-8 throughput",
    }
    # restore asks-observed.json / report state to baseline by running baseline once
    env = dict(os.environ, TAIL=tail, ASK_MODE="auto", CHALLENGE="testchal")
    subprocess.run(
        ["node", str(U / "harness.mjs"), "run", grant],
        env=env,
        cwd=str(U),
        capture_output=True,
        timeout=120,
    )
    return out


def decode_benchmark():
    walls, rss = [], []
    summary = None
    for _ in range(5):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        wall, r, rc, so, se = maxrss_run(
            [sys.executable, "-I", "-B", str(U / "decode_all.py")], env=env, cwd=str(U)
        )
        if rc != 0:
            raise RuntimeError(se[-500:])
        walls.append(round(wall, 2))
        rss.append(r)
        summary = json.loads(so)
    mb = summary["memory_dump"]["bytes"] / (1024 * 1024)
    mean_ms = statistics.mean(walls)
    return {
        "runs_ms": walls,
        "wall_ms": stats(walls),
        "peak_rss_bytes_max": max(rss),
        "tstring_objects": summary["tstring_objects"],
        "raw_runs": summary["raw_runs"],
        "rows": summary["rows"],
        "shift8_runs": summary["shift8_encoded_runs"],
        "throughput_strings_per_s": int(summary["rows"] / (mean_ms / 1000)),
        "throughput_memory_MBps": round(mb / (mean_ms / 1000), 2),
    }


def extraction_breakdown():
    sys.path.insert(0, str(U))
    import decode_all as da

    mem = (U / "mem-after-run.bin").read_bytes()
    t = []
    for _ in range(7):
        t0 = time.perf_counter()
        objs, runs = da.extract_strings(mem)
        t.append((time.perf_counter() - t0) * 1000)
    return {
        "extract_strings_ms": stats(t),
        "tstring_objects": len(objs),
        "raw_runs": len(runs),
        "scan_size_bytes": len(mem),
    }


def hash_and_crypto():
    N = 100000
    t0 = time.perf_counter()
    for i in range(N):
        hashlib.sha256(b"benchmark-input-" + str(i).encode()).digest()
    dt = time.perf_counter() - t0
    rate = N / dt
    node_src = r"""
const crypto = require('crypto');
function bench(fn, iters){ const t0=process.hrtime.bigint(); for(let i=0;i<iters;i++) fn(); const dt=Number(process.hrtime.bigint()-t0)/1e6; return {iters, ms:dt, per_sec: iters/(dt/1000)}; }
const key = crypto.randomBytes(32);
const ecdhA = crypto.createECDH('prime256v1'); ecdhA.generateKeys();
const pubA = ecdhA.getPublicKey();
const iv = crypto.randomBytes(16); const pt = Buffer.alloc(8192, 32);
const ecdh = bench(() => { const e = crypto.createECDH('prime256v1'); e.setPrivateKey(key); e.computeSecret(pubA); }, 2000);
const aes = bench(() => { crypto.createCipheriv('aes-256-ctr', key, iv).update(pt); }, 20000);
const sha = bench(() => { crypto.createHash('sha256').update(Buffer.concat([key, pubA, iv, pt])).digest(); }, 50000);
console.log(JSON.stringify({ecdh_p256: ecdh, aes256ctr_8192B: {...aes, MBps: +(aes.per_sec*8192/1048576).toFixed(2)}, sha256_8182B: sha}));
"""
    r = subprocess.run(
        ["node", "-e", node_src], capture_output=True, text=True, check=True
    )
    node_b = json.loads(r.stdout)
    return {
        "python_sha256_short_input": {
            "n": N,
            "wall_s": round(dt, 3),
            "per_sec": int(rate),
            "sec_per_1e6": round(1e6 / rate, 2),
            "sec_per_1e9": round(1e9 / rate / 3600, 2),
        },
        "node_crypto": node_b,
        "search_cost_note": "Extrapolations only: seconds for 1e6/1e9 candidate SHA-256 preimages at measured Python rate. Watchlist has 182 SHA-256 constants; preimages unknown (a preimage space of 2^128 is not brute-forceable at any measured rate).",
    }


def main():
    out = {
        "environment": {
            "date": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "platform": os.uname().sysname + " " + os.uname().release,
            "machine": os.uname().machine,
            "node": subprocess.run(
                ["node", "--version"], capture_output=True, text=True
            ).stdout.strip(),
            "python": sys.version.split()[0],
        },
        "vm_offline_run": vm_benchmark(),
        "decode_all": decode_benchmark(),
        "extraction_stage": extraction_breakdown(),
        "hash_and_crypto": hash_and_crypto(),
    }
    Path(sys.argv[1]).write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1)[:2500])


if __name__ == "__main__":
    main()
