#!/usr/bin/env python3
"""Re-derive the umber-finch seal (padKey, MAC key, 16-byte tag) in pure Python.

The VM asks its host for four things: `random(32)`, `agree(peer65)`, `random(16)` and
`pad(key32, iv16, len)`.  Everything in between is a chain of HMAC-SHA256 calls that the
bytecode runs through the wasm SHA-256 primitive:

    shared32 = agree[65:97]                      (ECDH P-256 shared secret)
    h2       = HMAC-SHA256(key=b"ds4-seal", msg=shared32)
    h4       = HMAC-SHA256(key=h2, msg=b"ds4-root" + marker + epk65 + peer65 + b"\\x01")
    padKey   = HMAC-SHA256(key=h4, msg=b"pad")   -> the AES-256-CTR key passed to `pad`
    kMac     = HMAC-SHA256(key=h4, msg=b"mac")
    tag16    = HMAC-SHA256(key=kMac, msg=iv16 + ciphertext)[:16]

where epk65 = agree[0:65] (the VM's ephemeral public key), peer65 is the server key from
the grant and marker is the second byte of the sealed output.

Usage:
    python3 -B vm/verify_crypto.py                # self-test on the published vector,
                                                  # then verify a fresh VM run
    python3 -B vm/verify_crypto.py RUN_DIR ...    # verify existing vm/run directories
Exit status is non-zero if any run does not reproduce.
"""

import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Recorded from a stubbed run of the real payload (all-zero ECDH answer, marker 2,
# iv = 22 * 16).  Every value below was observed in the VM's own `pad` call and output.
VECTOR = {
    "agree": "00" * 97,  # gitleaks:allow
    "peer": "046ff03b949241ce1dadd43519e6960e0a85b41a69a05c328103aa2bce1594ca"  # gitleaks:allow
    "163c4f753a55bf01dc53f6c0b0c7eee78b40c6ff7d25a96e2282b989cef71c144a",
    "marker": 2,
    "iv": "22" * 16,  # gitleaks:allow
    "h2": "b0eed50b3c5b395060dbd9d27e42b9b69c6e625db8a9fa8ee2ef770e2877d5f6",  # gitleaks:allow
    "h4": "0d5ef0cbd5f176f7d8c82616e9a950d06aa4c64025231e3508f0c35875b07c03",  # gitleaks:allow
    "padKey": "ba886010adec92d29bff0f1f1afa2df2b20a94095d9267779740ceee051cb34a",  # gitleaks:allow
    "kMac": "6d6ef4098ebef1f1fb0df59b200e2e18d9b43a556e6acce87cf20ea69c2bc01d",  # gitleaks:allow
}


def hm(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def derive(agree, peer, marker):
    """Return (h2, h4, padKey, kMac) as bytes for the inputs the VM was given."""
    shared32, epk65 = agree[65:97], agree[0:65]
    h2 = hm(b"ds4-seal", shared32)
    h4 = hm(h2, b"ds4-root" + bytes([marker]) + epk65 + peer + b"\x01")
    return h2, h4, hm(h4, b"pad"), hm(h4, b"mac")


def tag_for(kMac, iv, ciphertext):
    return hm(kMac, iv + ciphertext)[:16]


def seal(agree, peer, marker, iv, ciphertext):
    _, _, pad_key, k_mac = derive(agree, peer, marker)
    return pad_key, tag_for(k_mac, iv, ciphertext)


def self_test():
    h = lambda s: bytes.fromhex(VECTOR[s])
    h2, h4, pad_key, k_mac = derive(h("agree"), h("peer"), VECTOR["marker"])
    ok = (
        h2 == h("h2")
        and h4 == h("h4")
        and pad_key == h("padKey")
        and k_mac == h("kMac")
    )
    print(f"[{'PASS' if ok else 'FAIL'}] published vector: padKey/kMac reproduce")
    return ok


def verify_run(d):
    d = Path(d)
    try:
        c = json.loads((d / "crypto.json").read_text())
    except (OSError, ValueError):
        print(f"[FAIL] {d.name}: no crypto.json (was the payload fetched?)")
        return False
    if "padKey" not in c or "tag" not in c:
        print(f"[FAIL] {d.name}: run did not reach the sealing step")
        return False
    agree, peer = bytes.fromhex(c["agree"]), bytes.fromhex(c["peer"])
    marker = bytes.fromhex(c["header"])[1]
    iv, ct = bytes.fromhex(c["iv"]), bytes.fromhex(c["ct"])
    pad_key, tag = seal(agree, peer, marker, iv, ct)
    ok = pad_key.hex() == c["padKey"] and tag.hex() == c["tag"]
    print(
        f"[{'PASS' if ok else 'FAIL'}] {d.name}: padKey and tag re-derived "
        f"(marker={marker}, {len(ct)} B ciphertext)"
    )
    return ok


def fresh_run():
    out = Path(tempfile.mkdtemp(prefix="hackthropic-kdf-")) / "run"
    p = subprocess.run(
        [
            "node",
            str(HERE / "hackthropic_vm.mjs"),
            "--out",
            str(out),
            "--stub-agree",
            VECTOR["agree"],
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return out if p.returncode == 0 and (out / "crypto.json").exists() else None


def main():
    ok = self_test()
    dirs = sys.argv[1:]
    if not dirs:
        out = fresh_run()
        dirs = [str(out)] if out else []
        if out is None:
            print("[FAIL] could not produce a fresh VM run (is the payload fetched?)")
            return 1
    for d in dirs:
        ok = verify_run(d) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
