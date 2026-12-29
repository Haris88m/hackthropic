#!/usr/bin/env python3
"""Fetch the umber-finch research payloads and verify them against pinned SHA-256 hashes.

This repository does NOT redistribute Anthropic's binaries. The encrypted container and
its decrypted wasm are fetched from the public LiteLoaderCC research repository
(https://github.com/LiteLoaderCC/claude-risk-control-report, evidence/umber-finch/),
which published them as part of its independent analysis. Every file is verified against
the SHA-256 hashes we analysed, so what you run is exactly what this report describes.

Usage:  python3 payload/fetch_payload.py            # download + verify
        python3 payload/fetch_payload.py --check    # verify only, no download
"""

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = "https://raw.githubusercontent.com/LiteLoaderCC/claude-risk-control-report/main/evidence/umber-finch/20.3155.1/"
PINNED = {
    "20.3155.1/umber-finch.bin": "9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08",
    "20.3155.1/program.wasm": "1efe5bdff8112c22eb6af7cbac356b2c5585b07c06afbed8757a876b9c7ae896",
    "20.3155.1/program.wat": "ad27510d223c4e11f69b46cccd3ae5d85d5ae5010039443d6d01a48f99f8a7e7",
    "20.3155.1/descriptor.json": "e4fd4661e4a2241767f32e4212c0229d31b16d5fe7aaf0898693732d365a1892",
    "20.3155.1/asks.txt": "4cffee523da8b4466867c3846f99c610d6a420f196080ebc9a5fae2de7792661",
}
DERIVED = {
    "out-20/container.plain.bin": "b2629268f9f6020e747c985399cb8ec662d0473ce78454867650da09c4692f35",
    "out-20/program.wasm": "1efe5bdff8112c22eb6af7cbac356b2c5585b07c06afbed8757a876b9c7ae896",
}


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify local files only")
    a = ap.parse_args()
    ok = True
    for rel, want in PINNED.items():
        dst = HERE / rel
        if not dst.exists() or sha(dst) != want:
            if a.check:
                print(f"MISSING/CHANGED {rel}")
                ok = False
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            print("fetch", rel)
            data = urllib.request.urlopen(
                UPSTREAM + rel.split("/", 1)[1], timeout=60
            ).read()
            got = hashlib.sha256(data).hexdigest()
            if got != want:
                print(f"HASH MISMATCH for {rel}: {got}")
                ok = False
                continue
            dst.write_bytes(data)
        print(f"ok  {rel}  {want[:16]}…")
    # Decrypt the container locally with the research key published upstream (used
    # transiently; never stored in this repository). Produces the authentic plaintext
    # container (814-byte descriptor + wasm) that the VM host loads.
    binp = HERE / "20.3155.1/umber-finch.bin"
    if binp.exists():
        key = urllib.request.urlopen(UPSTREAM + "../key.hex", timeout=60).read()
        (HERE.parent / "tools" / "key.hex").write_bytes(key)
        try:
            import subprocess
            r = subprocess.run(["node", str(HERE.parent / "tools" / "decrypt.mjs"), "--input", str(binp),
                                "--out", str(HERE / "out-20")], capture_output=True, text=True)
            if r.returncode != 0:
                print("decrypt failed:", r.stderr[-200:]); ok = False
        finally:
            (HERE.parent / "tools" / "key.hex").unlink(missing_ok=True)
    for rel, want in DERIVED.items():
        p = HERE / rel
        good = p.exists() and sha(p) == want
        print(f"{'ok ' if good else 'BAD'} {rel}")
        ok = ok and good
    (HERE / "SHA256SUMS").write_text(
        "".join(f"{h}  payload/{r}\n" for r, h in {**PINNED, **DERIVED}.items())
    )
    print("payload verified." if ok else "payload NOT verified.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
