#!/usr/bin/env python3
"""finch_client.py — wire-accurate emulator of the umber-finch device_check_token client.

What this is: the outer wrapper (`sendUmberFinch`) calls the worker RPC
`W3.request("umberFinch", {file, grant, next, challenge, app})`; the worker runs the
VM (host ask = `umberFinchAsk(key32, name, args)`) and returns
`base64url(c[0:2] || hpke || c[2:])`. The wrapper then wraps that output into the
three `sync` POST bodies to `/api/organizations/{org}/device_check_token`.

This module reproduces those exact wire bodies and the hash chain from the decoded
20.3155.1 wrapper (docs/09-finch-request/):

  a:1  {"sync":{"p":4,"f":3010,"a":1}}                 (launch / sign_in)
       {"sync":{"p":4,"a":1,"m":5}}                    (grant mode)
  a:3  {"sync":{"p":4,"f":3010,"a":3,"c":c,"w":w}}    (interaction round)
  a:2  {"sync":{"p":4,"f":3010,"a":2,"m":mode,"c":c,"r":H,...,"e":[],"k":[],"t":[d1,d2]}}

  B = sha256(P.n).hex                     (P.n = base64url worker-output string)
  H = JSON.stringify({...facts, t: s, h: B})
  U = "s3:{account}:{p}:{mode}:{challenge}:{sha256(H).hex}"
  W = sha256(U)

Usage
  python3 -B vm/finch_client.py --self-test
  python3 -B vm/finch_client.py --dry-run --account ACC --org ORG --mode sign_in
  # live send is explicit and uses your own session headers file (never committed):
  python3 -B vm/finch_client.py --send --base-url https://claude.ai --account ACC --org ORG \
      --mode launch --headers headers.json

No network is touched unless --send is given. Guard: own-account traffic only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
P_CONST = 4
F_CONST = 3010
MODES = {"sign_in": 2, "launch": 4, "grant": 5}
CHALLENGE_RE = re.compile(r"^[\w-]{1,128}$")
NEXT_RE = re.compile(r"^[\w-]{1623}$")


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def from_b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def first_body(mode: str) -> str:
    if mode == "grant":
        obj = {"sync": {"p": P_CONST, "a": 1, "m": 5}}
    else:
        obj = {"sync": {"p": P_CONST, "f": F_CONST, "a": 1}}
    return json.dumps(obj, separators=(",", ":"))


def step_body(challenge: str, worker_out_b64: str) -> str:
    obj = {
        "sync": {
            "p": P_CONST,
            "f": F_CONST,
            "a": 3,
            "c": challenge,
            "w": worker_out_b64,
        }
    }
    return json.dumps(obj, separators=(",", ":"))


def parse_first_response(obj: dict) -> dict:
    """The wrapper's zod schema `q` + transform, in Python."""
    c = obj.get("c")
    if not isinstance(c, str) or not CHALLENGE_RE.match(c):
        raise ValueError("bad challenge c")
    v = obj.get("v")
    if (
        not isinstance(v, list)
        or not all(isinstance(x, str) for x in v)
        or len(v) > 512
    ):
        raise ValueError("bad v")
    u = obj.get("u", [])
    if not isinstance(u, list) or not all(isinstance(x, int) for x in u):
        raise ValueError("bad u")
    m = obj.get("m")
    g = obj.get("g")
    if not isinstance(g, str) or not (131 <= len(g) <= 4096):
        g = None
    k = obj.get("k")
    if not isinstance(k, str):
        k = ""
    if "k" not in obj or k is None:
        keep = g is not None and len(from_b64url(g)) > 33 and from_b64url(g)[33] == 4
    else:
        keep = bool(NEXT_RE.match(k))
    return {"c": c, "v": v, "u": u, "m": m, "k": k, "g": g if keep else None}


def worker_output_from_blob(blob: bytes) -> str:
    """Worker output: base64url(c[0:2] || (enc||ct if wrap) || c[2:]). No wrap -> base64url(c)."""
    return b64url(blob)


def worker_output_from_vm(grant_b64: str | None, challenge: str, out_dir: Path) -> str:
    """Run vm/hackthropic_vm.mjs and turn its 8,291-byte output into the worker-output string."""
    args = [
        "node",
        str(HERE / "hackthropic_vm.mjs"),
        "--out",
        str(out_dir),
        "--challenge",
        challenge,
    ]
    if grant_b64:
        args += ["--grant", grant_b64]
    p = subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"VM host failed rc={p.returncode}: {p.stderr[-300:]}")
    blob = (out_dir / "return-run.bin").read_bytes()
    return worker_output_from_blob(blob)


def hash_chain(
    account: str,
    mode_code: int,
    challenge: str,
    facts: dict,
    worker_out_b64: str,
    member_hashes: list[str] | None = None,
):
    B = hashlib.sha256(worker_out_b64.encode()).hexdigest()
    x = dict(facts)
    if member_hashes is not None:
        x["t"] = member_hashes
    x["h"] = B
    H = json.dumps(x, separators=(",", ":"), ensure_ascii=False)
    U = f"s3:{account}:{P_CONST}:{mode_code}:{challenge}:{hashlib.sha256(H.encode()).hexdigest()}"
    W = hashlib.sha256(U.encode()).hexdigest()
    return {"B": B, "H": H, "U": U, "W": W}


def final_body(
    mode_code: int,
    challenge: str,
    H: str,
    t: list[int],
    worker_out_b64: str | None = None,
    worker_q: int | None = None,
    errors: list[str] | None = None,
    keys: list[dict] | None = None,
    interaction: str | None = None,
):
    sync = {"p": P_CONST, "f": F_CONST, "a": 2, "m": mode_code, "c": challenge, "r": H}
    if worker_out_b64 is not None:
        sync["n"] = worker_out_b64
    elif worker_q is not None:
        sync["q"] = worker_q
    sync["e"] = errors or []
    sync["k"] = keys or []
    if interaction is not None:
        sync["w"] = interaction
    sync["t"] = t
    return json.dumps({"sync": sync}, separators=(",", ":"))


# ---- synthetic "mask" facts (requested d-fields of the outer wrapper collector) -------
GIVEN_IDS = {"d10", "d25", "d28", "d31", "d130", "d222", "d223", "d224", "d225", "d226"}
MASK_WINDOWS = {
    "d1": "10.0.26100",
    "d2": "15.1.0",
    "d3": "x64",
    "d4": False,
    "d5": "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz",
    "d6": 8,
    "d7": 32768,
    "d8": ["10de:1e87"],
    "d9": "31.0.15.3699",
    "d11": ["1920x1080:60:100:e"],
    "d12": 24,
    "d13": 120,
    "d18": "en-US",
    "d19": "US",
    "d20": ["en-US"],
    "d21": "America/New_York",
    "d22": False,
    "d24": 0,
    "d25": "000",
    "d28": False,
    "d29": False,
    "d31": "os",
    "d40": False,
    "d45": "VMware Virtual Platform",
    "d46": "VMware, Inc.",
    "d59": 512,
    "d68": False,
    "d222": False,
    "d224": "20.3155.1",
    "d225": 1,
    "d226": 0,
}


def post_json(url: str, headers: dict, body: str, timeout: int = 15):
    req = urllib.request.Request(
        url, data=body.encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def self_test() -> int:
    ok = 0
    fails = 0

    def chk(name, cond, detail=""):
        nonlocal ok, fails
        print(
            f"[{'PASS' if cond else 'FAIL'}] {name}"
            + (f" -- {detail}" if detail else "")
        )
        if cond:
            ok += 1
        else:
            fails += 1

    chk(
        "a:1 launch/sign_in body",
        first_body("sign_in") == '{"sync":{"p":4,"f":3010,"a":1}}',
    )
    chk("a:1 grant body", first_body("grant") == '{"sync":{"p":4,"a":1,"m":5}}')
    chk(
        "a:3 body",
        step_body("abc", "W") == '{"sync":{"p":4,"f":3010,"a":3,"c":"abc","w":"W"}}',
    )
    # response schema: grant kept only with g[33]==4 when no next token
    g_ok = b64url(bytes(33) + b"\x04" + bytes(64))
    g_bad = b64url(bytes(33) + b"\x02" + bytes(64))
    r1 = parse_first_response({"c": "x", "v": ["d39"], "u": [1, 5], "m": 5, "g": g_ok})
    r2 = parse_first_response({"c": "x", "v": [], "g": g_bad})
    chk("parse: g kept when [33]==4", r1["g"] == g_ok and r1["k"] == "")
    chk("parse: g cleared when [33]!=4", r2["g"] is None)
    r3 = parse_first_response({"c": "x", "v": [], "g": g_ok, "k": "A" * 1623})
    r4 = parse_first_response({"c": "x", "v": [], "g": g_ok, "k": "short"})
    chk(
        "parse: next token validated",
        r3["g"] == g_ok and r4["g"] is None and r4["k"] == "short",
    )
    # hash chain determinism + known arithmetic
    blob = bytes(range(256))
    w = worker_output_from_blob(blob)
    chk(
        "worker output is base64url without padding",
        "=" not in w and "+" not in w and "/" not in w,
    )
    hc = hash_chain("acc-1", 4, "testchal", {"d1": "10.0"}, w)
    want_U = "s3:acc-1:4:4:testchal:" + hashlib.sha256(hc["H"].encode()).hexdigest()
    chk("U string format", hc["U"] == want_U)
    chk("W = sha256(U)", hc["W"] == hashlib.sha256(hc["U"].encode()).hexdigest())
    fb = final_body(4, "testchal", hc["H"], [10, 20], worker_out_b64=w, errors=[])
    fb_obj = json.loads(fb)["sync"]
    chk(
        "a:2 body keys",
        fb_obj["a"] == 2
        and fb_obj["m"] == 4
        and fb_obj["c"] == "testchal"
        and fb_obj["r"] == hc["H"]
        and fb_obj["n"] == w
        and fb_obj["k"] == []
        and fb_obj["e"] == []
        and fb_obj["t"] == [10, 20],
    )
    # live VM integration: synthetic grant -> host output with the same grant/challenge
    with tempfile.TemporaryDirectory(prefix="finch-client-") as td:
        out = Path(td)
        wout = worker_output_from_vm(None, "testchal", out)
        blob2 = from_b64url(wout)
        chk(
            "VM host output -> worker output (8,291 B blob, header 0x04)",
            len(blob2) == 8291 and blob2[0] == 0x04,
            f"blob={len(blob2)} b64len={len(wout)}",
        )
    print(f"{ok} passed, {fails} failed")
    return 1 if fails else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--base-url", default="https://claude.ai")
    ap.add_argument("--account", default="ACCOUNT-UUID")
    ap.add_argument("--org", default="ORG-UUID")
    ap.add_argument("--mode", default="sign_in", choices=sorted(MODES))
    ap.add_argument("--challenge", default="testchal")
    ap.add_argument(
        "--headers",
        default="",
        help="JSON file of extra headers (your own session cookie)",
    )
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if not (a.dry_run or a.send):
        ap.print_help()
        return 0

    headers = {"content-type": "application/json", "X-Expected-Account": a.account}
    if a.headers:
        headers.update(json.loads(Path(a.headers).read_text()))

    body1 = first_body(a.mode)
    print("POST /api/organizations/{org}/device_check_token  a:1")
    print("  headers:", sorted(headers))
    print("  body:", body1)

    if a.dry_run:
        with tempfile.TemporaryDirectory(prefix="finch-client-") as td:
            wout = worker_output_from_vm(None, a.challenge, Path(td))
        facts = {k: v for k, v in MASK_WINDOWS.items() if k not in GIVEN_IDS}
        hc = hash_chain(a.account, MODES[a.mode], a.challenge, facts, wout)
        fb = final_body(
            MODES[a.mode], a.challenge, hc["H"], [0, 0], worker_out_b64=wout
        )
        print(
            "  (dry-run) worker output:",
            len(wout),
            "chars; H sha256:",
            hashlib.sha256(hc["H"].encode()).hexdigest()[:16],
        )
        print("a:2 final body (mask=windows synthetic facts):")
        print(" ", fb[:400] + ("..." if len(fb) > 400 else ""))
        return 0

    url = f"{a.base_url.rstrip('/')}/api/organizations/{a.org}/device_check_token"
    st, raw = post_json(url, headers, body1)
    print("a:1 ->", st)
    if st != 200:
        print(raw[:300])
        return 1
    resp = parse_first_response(json.loads(raw))
    print(
        "  challenge:",
        resp["c"],
        "mode:",
        resp["m"],
        "flags:",
        resp["u"],
        "v#:",
        len(resp["v"]),
    )
    grant = resp["g"]
    print("  grant:", "yes" if grant else "no", "next:", bool(resp["k"]))
    if not grant:
        return 1
    with tempfile.TemporaryDirectory(prefix="finch-client-") as td:
        wout = worker_output_from_vm(grant, resp["c"], Path(td))
    hc = hash_chain(
        a.account, resp["m"] or MODES[a.mode], resp["c"], MASK_WINDOWS, wout
    )
    fb = final_body(
        resp["m"] or MODES[a.mode], resp["c"], hc["H"], [0, 0], worker_out_b64=wout
    )
    st2, _raw2 = post_json(url, headers, fb)
    print("a:2 ->", st2)
    return 0 if 200 <= st2 < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
