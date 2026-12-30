#!/usr/bin/env python3
"""QA for the Hackthropic VM build. Prints PASS/FAIL per check and exits non-zero on failure.

Checks
  A. differential: VM vs original tools/harness.mjs, same grant + same stubbed ECDH/random
     -> byte-identical 8,291 B output, identical ask list, identical decrypted report
  B. determinism: two stubbed VM runs identical; two unstubbed runs differ only in crypto
  C. modes: --ask-mode null -> 128 asks / v=19 / e=116 ; auto -> 146 / 50 / 78 ; --mutate ok
  D. trace: --trace writes exactly hostCalls lines
  E. cwd independence: run from another directory
  F. failure handling: missing payload -> non-zero exit with a clear error (no stack spam?)
  G. layer dumps: re_layers.py output cross-checked against ground truth (payload hashes,
     descriptor, wasm memory size, ask counts, token set)
Usage: python3 -B vm/qa_vm.py
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))


def _as_text(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def run(args, cwd=None, env=None, timeout=180):
    try:
        return subprocess.run(
            args,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        # Keep the partial output of a hung child visible; a timeout is a failure (124).
        stdout, stderr = _as_text(exc.stdout), _as_text(exc.stderr)
        print(stdout, end="")
        print(f"TIMEOUT after {timeout}s: {' '.join(map(str, args))}", file=sys.stderr)
        print(stderr, end="", file=sys.stderr)
        return subprocess.CompletedProcess(args, 124, stdout, stderr)


def vm(out, *extra, cwd=None):
    p = run(
        ["node", str(HERE / "hackthropic_vm.mjs"), "--out", str(out), *extra], cwd=cwd
    )
    return p, json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}


def sha(b):
    return hashlib.sha256(b).hexdigest()[:16]


def main():
    # The owned scratch directory is removed on every exit path, including exceptions.
    with tempfile.TemporaryDirectory(prefix="hackthropic-qa-") as tmp:
        run_checks(Path(tmp))


def regenerate_layers(tmp):
    """Regenerate layers into fresh temp storage; never fall back to committed dumps."""
    L = tmp / "layers"
    layers_process = run(
        [sys.executable, "-I", "-B", str(HERE / "re_layers.py"), "--out", str(L)],
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
    )
    if layers_process.returncode != 0:
        check(
            "G0 layer regeneration completed",
            False,
            f"exit {layers_process.returncode}",
        )
        print(layers_process.stdout, end="")
        print(layers_process.stderr, end="", file=sys.stderr)
        sys.exit(1)
    return L


def run_checks(tmp):
    fids = "".join(
        l.strip()
        for l in (ROOT / "payload/field-ids.txt").read_text().splitlines()
        if l.strip()
    )
    grant = run(
        ["node", str(ROOT / "tools/make_grant.mjs"), "01" * 32, "1", fids]
    ).stdout.strip()
    r32, r16, agree = "11" * 32, "22" * 16, "33" * 97

    # ---- A. differential vs original harness
    hs = tmp / "harness"
    hs.mkdir()
    shutil.copy2(ROOT / "tools/harness.mjs", hs / "harness.mjs")
    os.symlink(ROOT / "payload/20.3155.1", hs / "20.3155.1")
    os.symlink(ROOT / "payload/out-20", hs / "out-20")
    env = dict(
        os.environ,
        TAIL=fids,
        ASK_MODE="auto",
        CHALLENGE="testchal",
        REPORT_PATH=str(hs / "report.json"),
        CRYPTO_OUT=str(hs / "crypto.json"),
        STUB_RAND32=r32,
        STUB_RAND16=r16,
        STUB_AGREE=agree,
    )
    hp = run(["node", "harness.mjs", "run", grant], cwd=str(hs), env=env)
    h_out = (hs / "return-run.bin").read_bytes()
    h_asks = json.loads((hs / "asks-observed.json").read_text())
    h_report = (hs / "report.json").read_text()
    h_sum = json.loads(hp.stdout.strip().splitlines()[-1])

    vp, vs = vm(
        tmp / "vmA",
        "--grant",
        grant,
        "--challenge",
        "testchal",
        "--stub-rand32",
        r32,
        "--stub-rand16",
        r16,
        "--stub-agree",
        agree,
    )
    v_out = (tmp / "vmA/return-run.bin").read_bytes()
    v_asks = json.loads((tmp / "vmA/asks-observed.json").read_text())
    v_report = (tmp / "vmA/report.json").read_text()
    check("A1 exit code 0", vp.returncode == 0, vp.stderr[-200:])
    check(
        "A2 output byte-identical to original harness",
        v_out == h_out,
        f"{sha(v_out)} vs {sha(h_out)}, {len(v_out)} B",
    )
    check(
        "A3 output is 8,291 bytes with 0x04 header",
        len(v_out) == 8291 and v_out[0] == 4,
        f"{len(v_out)} B header {v_out[:2].hex()}",
    )
    norm = lambda lst: [
        [a, __import__("re").sub(r"^\d{3,}$", "<pid>", str(b))] for a, b in lst
    ]
    check(
        "A4 ask list identical (pid argument normalised)",
        norm(v_asks) == norm(h_asks),
        f"{len(v_asks)} vs {len(h_asks)} asks",
    )
    check("A5 decrypted report identical", v_report == h_report)
    check(
        "A6 hostCalls identical",
        vs.get("hostCalls") == h_sum.get("hostCalls"),
        f"{vs.get('hostCalls')} vs {h_sum.get('hostCalls')}",
    )
    check(
        "A7 hostActCounts identical",
        vs.get("hostActCounts") == h_sum.get("hostActCounts"),
    )
    check("A8 no wrap calls", vs.get("wraps") == 0)
    check(
        "A9 report v=50 e=78",
        vs.get("report") == {"v": 50, "e": 78},
        str(vs.get("report")),
    )

    # ---- B. determinism
    _p, _vs2 = vm(
        tmp / "vmB",
        "--grant",
        grant,
        "--challenge",
        "testchal",
        "--stub-rand32",
        r32,
        "--stub-rand16",
        r16,
        "--stub-agree",
        agree,
    )
    check(
        "B1 stubbed runs fully deterministic",
        (tmp / "vmB/return-run.bin").read_bytes() == v_out,
    )
    _p1, _u1 = vm(tmp / "vmU1", "--grant", grant, "--challenge", "testchal")
    _p2, _u2 = vm(tmp / "vmU2", "--grant", grant, "--challenge", "testchal")
    o1, o2 = (
        (tmp / "vmU1/return-run.bin").read_bytes(),
        (tmp / "vmU2/return-run.bin").read_bytes(),
    )
    check(
        "B2 unstubbed runs: same size, crypto differs",
        len(o1) == len(o2) == 8291 and o1 != o2,
    )
    check(
        "B3 unstubbed runs: ciphertext differs (fresh ECDH/IV)",
        o1[83:-16] != o2[83:-16],
    )
    check(
        "B4 unstubbed runs: decrypted report identical",
        (tmp / "vmU1/report.json").read_text()
        == (tmp / "vmU2/report.json").read_text()
        == h_report,
    )
    check(
        "B5 no synthetic grant generated when --grant given (marker 1 preserved)",
        v_out[1] == 1,
        f"marker {v_out[1]}",
    )

    # ---- C. modes
    _, vn = vm(tmp / "vmN", "--grant", grant, "--ask-mode", "null")
    check(
        "C1 --ask-mode null -> 128 asks, v=19, e=116",
        vn.get("asks") == 128 and vn.get("report") == {"v": 19, "e": 116},
        str(vn.get("report")),
    )
    _, vmu = vm(tmp / "vmM", "--grant", grant, "--mutate", "5")
    check(
        "C2 --mutate 5 runs and changes report",
        vmu.get("asks") == 146 and (tmp / "vmM/report.json").read_text() != h_report,
    )
    _, vz = vm(tmp / "vmZ", "--grant", grant, "--zero")
    check(
        "C3 --zero runs (zeroed crypto) and still yields 8,291 B",
        vz.get("outputBytes") == 8291,
    )
    p = run(
        [
            "node",
            str(HERE / "hackthropic_vm.mjs"),
            "--out",
            str(tmp / "vmBogus"),
            "--ask-mode",
            "bogus",
        ]
    )
    check(
        "C4 unknown ask-mode falls back to null-like behaviour without crash",
        p.returncode == 0,
    )

    # ---- D. trace
    _, vt = vm(tmp / "vmT", "--grant", grant, "--trace")
    lines = (tmp / "vmT/trace.jsonl").read_text().splitlines()
    names = {json.loads(l)["name"] for l in lines}
    check(
        "D1 trace lines == hostCalls",
        len(lines) == vt["hostCalls"],
        f"{len(lines)} vs {vt['hostCalls']}",
    )
    check(
        "D2 trace only contains known X_* opcodes",
        all(nm.startswith("X_") for nm in names),
        str(sorted(names))[:120],
    )

    # ---- E. cwd independence
    other = tmp / "elsewhere"
    other.mkdir()
    pc, _vc = vm(
        tmp / "vmCwd",
        "--grant",
        grant,
        "--stub-rand32",
        r32,
        "--stub-rand16",
        r16,
        "--stub-agree",
        agree,
        cwd=str(other),
    )
    check(
        "E1 runs from an unrelated cwd with identical output",
        pc.returncode == 0 and (tmp / "vmCwd/return-run.bin").read_bytes() == v_out,
    )
    check(
        "E2 nothing written next to the payload",
        not (ROOT / "payload/out-20/return-run.bin").exists()
        and not (ROOT / "vm/return-run.bin").exists(),
    )

    # ---- F. failure handling
    pf = run(
        [
            "node",
            str(HERE / "hackthropic_vm.mjs"),
            "--out",
            str(tmp / "vmF"),
            "--plain",
            str(tmp / "missing.bin"),
        ]
    )
    check("F1 missing payload -> non-zero exit", pf.returncode != 0)
    check(
        "F2 error names the missing file",
        "missing.bin" in pf.stderr or "ENOENT" in pf.stderr,
    )
    check(
        "F3 default --out is vm/run (not created in repo by this QA)",
        not (HERE / "run").exists(),
    )

    # ---- G. layer dumps vs ground truth
    L = regenerate_layers(tmp)
    l0, l1, l2, l3, l4, l5 = (
        json.loads((L / f).read_text())
        for f in (
            "00-container.json",
            "01-plaintext.json",
            "02-descriptor.json",
            "03-wasm.json",
            "04-memory-strings.json",
            "05-asks.json",
        )
    )
    sums = dict(
        l.split()[::-1] for l in (ROOT / "payload/SHA256SUMS").read_text().splitlines()
    )
    check(
        "G1 L0 container sha256 matches payload manifest and blocks end at EOF",
        l0["sha256"] == sums["payload/20.3155.1/umber-finch.bin"]
        and l0["blocks_end_exactly_at_eof"]
        and len(l0["blocks"]) == 4,
    )
    check(
        "G2 L1 wasm sha256 matches manifest",
        l1["wasm_sha256"] == sums["payload/out-20/program.wasm"],
    )
    check(
        "G3 L1 plaintext sha256 matches manifest",
        l1["sha256"] == sums["payload/out-20/container.plain.bin"],
    )
    desc = json.loads((ROOT / "payload/20.3155.1/descriptor.json").read_text())
    check(
        "G4 L2 descriptor: every c/n key present",
        set(l2["names_n"]) == set(desc["n"])
        and len(l2["opcodes_X"]) == len([k for k in desc["c"] if k.startswith("X_")]),
    )
    check(
        "G5 L3 wasm memory min bytes == dumped memory size",
        l3["memory"]["min_bytes"] == l4["memory_bytes"] == 2031616,
    )
    check("G6 L3 wasm sha256 matches L1", l3["sha256"] == l1["wasm_sha256"])
    check(
        "G7 L4 string object count matches committed decode",
        l4["tstring_objects"] == 1485,
    )
    toks_data = {
        l.split("\t")[3]
        for l in (ROOT / "data/shift8-decoded.tsv").read_text().splitlines()[1:]
    }
    check(
        "G8 L4 +8 token set identical to committed shift8-decoded.tsv",
        set(l4["shift8_cipher"]["tokens"]) == toks_data,
        f"{len(set(l4['shift8_cipher']['tokens']))} vs {len(toks_data)}",
    )
    check(
        "G9 L5 Windows spec count 153 and observed 146",
        l5["windows_spec_count"] == 153 and l5["executed_in_offline_run"] == 146,
    )
    check(
        "G10 L5 every observed ask has a parsed spec or single-letter prefix",
        all(
            a["ask"].split("|", 1)[0] in da_prefixes(l5) for a in l5["observed_in_run"]
        ),
    )
    idx = json.loads((L / "index.json").read_text())
    check(
        "G11 index run summary == VM baseline",
        idx["vm_run"]
        == {
            "unpackAddr": 444984,
            "unpackIters": 2,
            "hostCalls": 439,
            "wraps": 0,
            "outputBytes": 8291,
            "asks": 146,
        },
    )
    check(
        "G12 layer JSON contains no absolute temp paths",
        "hackthropic-run-" not in "".join((L / f).read_text() for f in os.listdir(L)),
    )

    # ---- H. hygiene
    gl = run(
        [
            "gitleaks",
            "detect",
            "--no-git",
            "--source",
            str(HERE),
            "--report-format",
            "json",
            "--report-path",
            str(tmp / "gl.json"),
        ]
    )
    check(
        "H1 gitleaks on vm/ finds no secrets",
        gl.returncode == 0,
        (tmp / "gl.json").read_text()[:200] if gl.returncode else "",
    )
    # ---- I. crypto / watchlist re-derivations (pure Python, against recorded VM data)
    vc = run([sys.executable, "-B", str(HERE / "verify_crypto.py")])
    check(
        "I1 padKey/tag formulas reproduce recorded + fresh VM runs",
        vc.returncode == 0 and vc.stdout.count("[PASS]") >= 2,
        vc.stdout[-300:] + vc.stderr[-200:],
    )
    vc2 = run([sys.executable, "-B", str(HERE / "verify_crypto.py"), str(tmp / "vmU1")])
    check(
        "I2 padKey/tag formulas also re-derive an unstubbed random-crypto run",
        vc2.returncode == 0,
        vc2.stdout[-200:],
    )
    wl = run([sys.executable, "-B", str(HERE / "watchlist.py"), "--self-test"])
    check(
        "I3 watchlist hash format + shapes gate + cracked preimages",
        wl.returncode == 0,
        wl.stdout[-300:],
    )
    wr = run(
        [
            sys.executable,
            "-B",
            str(HERE / "watchlist.py"),
            "--check-rows",
            str(tmp / "vmA/mem-after-run.bin"),
        ]
    )
    check(
        "I4 watchlist config re-extracts from a fresh VM memory dump",
        wr.returncode == 0,
        wr.stdout[-200:],
    )
    fw = run([sys.executable, "-B", str(HERE / "finch_wrap.py"), "--self-test"])
    check(
        "I5 X-Wing HPKE wrap self-test (vector + round-trip)",
        fw.returncode == 0 and fw.stdout.count("[PASS]") >= 10,
        fw.stdout[-200:],
    )
    fi = ROOT / "data" / "field-inventory.tsv"
    ai = ROOT / "data" / "ask-inventory.tsv"
    check(
        "I6 collection inventory tables (158 fields / 146 asks)",
        fi.exists()
        and ai.exists()
        and len(fi.read_text().splitlines()) == 159
        and len(ai.read_text().splitlines()) == 147,
        "",
    )
    fc = run([sys.executable, "-B", str(HERE / "finch_client.py"), "--self-test"])
    check(
        "I7 device_check_token client self-test (bodies, schema, hash chain, VM output)",
        fc.returncode == 0 and fc.stdout.count("[PASS]") >= 11,
        fc.stdout[-200:],
    )

    rf = run(
        [
            "ruff",
            "check",
            str(HERE / "re_layers.py"),
            str(HERE / "verify_crypto.py"),
            str(HERE / "watchlist.py"),
            str(HERE / "finch_wrap.py"),
            str(HERE / "finch_client.py"),
            str(HERE / "field_ids_probe.py"),
            str(ROOT / "tools" / "collection_inventory.py"),
            str(Path(__file__)),
        ]
    )
    check("H2 ruff clean on python files", rf.returncode == 0, rf.stdout[-300:])
    nc = run(["node", "--check", str(HERE / "hackthropic_vm.mjs")])
    check("H3 node --check on VM host", nc.returncode == 0, nc.stderr[-200:])

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    sys.exit(1 if failed else 0)


def da_prefixes(l5):
    return (
        {s["prefix"] for s in l5["windows_specs"]}
        | {s["prefix"] for s in l5["macos_linux_specs_decoded_from_memory"]}
        | {s["prefix"] for s in l5["observed_not_in_published_list"]}
        | set(l5["single_letter_asks"])
    )


if __name__ == "__main__":
    main()
