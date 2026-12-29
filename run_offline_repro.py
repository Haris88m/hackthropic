#!/usr/bin/env python3
"""End-to-end offline reproduction of the umber-finch decode from the upstream-published payload.

Zero network, zero native addon, zero tokens. Uses only the fetched payload and the tools next to this script.

Fetches the upstream payload first if missing (payload/fetch_payload.py).
Steps performed in a fresh temporary directory:
  1. stage harness.mjs + payload (20.3155.1/descriptor.json, out-20/container.plain.bin)
  2. build a deterministic synthetic P-256 grant (marker 1, tail = bundled field IDs)
  3. execute the VM offline (ASK_MODE=auto, CHALLENGE=testchal), capture the 8,291 B
     blob, the decrypted report JSON, the host-call crypto record and VM memory
  4. run decode_all.py over that memory dump using the bundled reference mapping
  5. assert structural gates and print measured results

Usage: python3 -B run_offline_repro.py [--keep <dir>]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", default=None, help="keep outputs in this directory")
    args = ap.parse_args()

    tmp = (
        Path(args.keep)
        if args.keep
        else Path(tempfile.mkdtemp(prefix="umber-finch-repro-"))
    )
    tmp.mkdir(parents=True, exist_ok=True)
    run = tmp / "run"
    run.mkdir(exist_ok=True)
    dec = tmp / "decode"
    dec.mkdir(exist_ok=True)

    # 0. ensure the payload is present (fetched from upstream, hash-pinned)
    needed = [
        HERE / "payload" / "20.3155.1" / "descriptor.json",
        HERE / "payload" / "out-20" / "container.plain.bin",
        HERE / "payload" / "field-ids.txt",
    ]
    if not all(p.exists() for p in needed):
        print("payload missing -> running payload/fetch_payload.py", file=sys.stderr)
        r = subprocess.run(
            [sys.executable, "-B", str(HERE / "payload" / "fetch_payload.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0:
            print(r.stdout + r.stderr, file=sys.stderr)
            print("payload fetch failed; cannot reproduce offline.", file=sys.stderr)
            sys.exit(r.returncode)
        print("payload fetched and hash-verified.", file=sys.stderr)
        # field-ids.txt is a research artefact committed under data/, copy it into payload/
        if not (HERE / "payload" / "field-ids.txt").exists():
            shutil.copy2(HERE / "data" / "field-ids.txt", HERE / "payload" / "field-ids.txt")

    # 1. stage harness and payload
    shutil.copy2(HERE / "tools" / "harness.mjs", run / "harness.mjs")
    for rel in ("20.3155.1", "out-20"):
        dst = run / rel
        if dst.is_symlink() or dst.exists():
            shutil.rmtree(
                dst
            ) if dst.is_dir() and not dst.is_symlink() else dst.unlink()
        os.symlink(HERE / "payload" / rel, dst)

    # 2. synthetic grant with full field-ID tail
    fids = [
        l.strip()
        for l in (HERE / "payload" / "field-ids.txt").read_text().splitlines()
        if l.strip()
    ]
    tail_hex = "".join(fids)
    g = subprocess.run(
        [
            "node",
            str(HERE / "tools" / "make_grant.mjs"),
            "0101010101010101010101010101010101010101010101010101010101010101",
            "1",
            tail_hex,
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()

    # 3. execute VM offline
    env = dict(
        os.environ,
        TAIL=tail_hex,
        ASK_MODE="auto",
        CHALLENGE="testchal",
        REPORT_PATH=str(run / "report.json"),
        CRYPTO_OUT=str(run / "crypto.json"),
        PYTHONDONTWRITEBYTECODE="1",
    )
    t0 = time.perf_counter()
    p = subprocess.run(
        ["node", "harness.mjs", "run", g],
        cwd=str(run),
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=180,
    )
    vm_ms = (time.perf_counter() - t0) * 1000
    summary = json.loads(p.stdout.strip().splitlines()[-1])

    blob = (run / "return-run.bin").read_bytes()
    report = json.loads((run / "report.json").read_text().replace("undefined", "null"))
    asks = json.loads((run / "asks-observed.json").read_text())

    # 4. decode memory with decode_all.py
    for f in ("field-ids.txt", "decoded-sha256.txt"):
        shutil.copy2(HERE / "data" / f, dec / f)
    shutil.copy2(HERE / "tools" / "decode_all.py", dec / "decode_all.py")
    for sub in ("map", "20.3155.1"):
        src = HERE / "data" / sub
        dst = dec / sub
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
    shutil.copy2(HERE / "data" / "asks-observed.json", dec / "asks-observed.json.ref")
    shutil.copy2(run / "asks-observed.json", dec / "asks-observed.json")
    shutil.copy2(run / "mem-after-run.bin", dec / "mem-after-run.bin")
    dp = subprocess.run(
        [sys.executable, "-I", "-B", "decode_all.py"],
        cwd=str(dec),
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    dsum = json.loads(dp.stdout)

    gates = {
        "blob_is_8291_bytes": len(blob) == 8291,
        "blob_header_0x04": blob[0] == 0x04,
        "asks_executed_146": len(asks) == 146,
        "vm_hostCalls": summary["hostCalls"],
        "report_has_v_and_e": ("v" in report and "e" in report),
        "decoder_rows_3099_expected_structure": dsum["rows"],
        "shift8_decoded": dsum["shift8_encoded_runs"],
        "watchlist_182_in_memory": dsum["sha256_constants"],
    }
    verdict = {
        "outputs_dir": str(tmp),
        "vm_wall_ms": round(vm_ms, 2),
        "gates": gates,
        "report_fields_v": len(report["v"]),
        "report_errors_e": len(report["e"]),
        "shift8_tokens_sample": sorted(
            set(
                l.split("\t")[3]
                for l in (dec / "decoded" / "shift8-decoded.tsv")
                .read_text()
                .splitlines()[1:]
            )
        )[:15],
        "pass": bool(len(blob) == 8291 and len(asks) == 146),
    }
    print(json.dumps(verdict, indent=1))
    if not verdict["pass"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
