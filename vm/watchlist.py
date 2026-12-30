#!/usr/bin/env python3
"""The umber-finch "watchlist": how the VM uses the stored SHA-256 rows, and how to test
candidate preimages against them.

What the bytecode does (traced on the real payload, see README section 6.5):

  * A table `config = {tools, ports, agents}` is built at start-up. Each category holds
    `salt` (16 hex chars), `shapes` (triples [a, b, flag]) and `rows` (sorted SHA-256 hex).
  * A field that checks a category turns each thing it found into a candidate string and
    wraps it as a regular expression `^<candidate>$`.
  * The `shapes` gate decides whether a candidate is worth hashing: take the running sum
    of the character codes of the wrapped string, and if for any active shape the sum
    after `a` characters, modulo 64, equals `b`, the candidate passes.
  * A passing candidate is hashed as  SHA-256( salt + "^" + candidate + "$" ).
  * The stored row is that digest with the candidate's own bytes XOR-ed into digest
    bytes 8..8+len(candidate) (so the hex in memory is not the plain digest):

        row = hex( digest[:8] || (digest[8:8+len(c)] XOR c) || digest[8+len(c):] )

    Example: sha256("01002652dfa8fb6d^8080$") starts 8baffc26..., and the row for
    candidate "frida" (salt 6f29f3f738a28469) is digest XOR b"frida" at bytes 8..12.

The 183 rows (146 + 27 + 10) are in data/watchlist-config.json. Seven of them are now
cracked (data/watchlist-cracked.tsv); the rest are open.

Usage:
    python3 -B vm/watchlist.py --self-test          # gate + hash format on recorded values
    python3 -B vm/watchlist.py --check-rows MEM.bin # re-extract the table from a VM memory
                                                    # dump and compare with the JSON file
    python3 -B vm/watchlist.py ports 8080 1234      # hash candidates for one category
    ... | python3 -B vm/watchlist.py --stdin tools  # one candidate per line
"""

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG = HERE.parent / "data" / "watchlist-config.json"

# Recorded from an instrumented run (wasm SHA-256 input and digest read back from memory).
OBSERVED = {
    "input": "01002652dfa8fb6d^8080$",
    "digest": "8baffc2613ea20f613908ef83fa9d52c44dac885569f99630c7042aacec589d3",
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_config():
    return json.loads(CONFIG.read_text())


def wrap(candidate):
    return "^" + candidate + "$"


def gate_passes(wrapped, shapes):
    """The `shapes` gate as reconstructed from bytecode traces."""
    total, sums = 0, []
    for ch in wrapped:
        total += ord(ch)
        sums.append(total)
    return any(
        flag and a <= len(sums) and sums[a - 1] % 64 == b for a, b, flag in shapes
    )


def watchlist_hash(category, candidate, config=None):
    """Plain SHA-256 digest the VM computes for a candidate."""
    config = config or load_config()
    return hashlib.sha256(
        (config[category]["salt"] + wrap(candidate)).encode()
    ).hexdigest()


def stored_row(category, candidate, config=None):
    """The value that actually sits in `rows` for this candidate."""
    d = bytearray(bytes.fromhex(watchlist_hash(category, candidate, config)))
    for i, ch in enumerate(candidate.encode()):
        if 8 + i < len(d):
            d[8 + i] ^= ch
    return d.hex()


def is_watchlisted(category, candidate, config=None):
    config = config or load_config()
    return stored_row(category, candidate, config) in set(config[category]["rows"])


def lookup_label(category, candidate, config=None):
    """The VM lookup: find the row whose first 8 digest bytes match, then read the label
    (the mask the row carries in bytes 8.., XORed back with the digest, up to a NUL).

    For `tools` the label equals the candidate (so stored_row(candidate) matches the row);
    for `ports` the candidate is the decimal port and the label is the service/tool tag
    (`22` -> `ssh`, `7890` -> `clash`, ...). Returns the label, or None if no row matches.
    """
    config = config or load_config()
    d = bytes.fromhex(watchlist_hash(category, candidate, config))
    key = d[:8].hex()
    for row in config[category]["rows"]:
        if row[:16] == key:
            mask = bytes(a ^ b for a, b in zip(d[8:], bytes.fromhex(row)[8:]))
            return mask.split(b"\x00", 1)[0].decode("ascii", "replace")
    return None


# ---- extraction from a VM memory dump (the bytes are XOR-masked in place; same mask the
# interpreter itself applies when it materialises a string constant)
def _mask(addr):
    return (((addr ^ 0xE3EAD169) * 0xBEADC899) & 0xFFFFFFFF) >> 24


def _byte(mem, addr):
    return mem[addr] ^ _mask(addr)


def read_constants(mem, table=157008):
    """All raw string constants, in index order."""
    out, i = [], 0
    while True:
        start = struct.unpack_from("<I", mem, table + 4 * i)[0]
        end = struct.unpack_from("<I", mem, table + 4 * (i + 1))[0]
        if not start or end < start or end > len(mem):
            return out
        chars, p = [], start
        while p < end:
            c = _byte(mem, p)
            p += 1
            if c == 255:
                c = _byte(mem, p) | (_byte(mem, p + 1) << 8)
                p += 2
            chars.append(chr(c))
        out.append("".join(chars))
        i += 1


def extract_config(mem):
    """Rebuild {category: {salt, shapes, rows}} from a `mem-after-run.bin` of the default
    stubbed run. Object addresses are stable for that run (verified by --check-rows)."""

    def u32(a):
        return struct.unpack_from("<I", mem, a)[0]

    def string(a):
        return mem[a + 16 : a + 16 + 2 * u32(a)].decode("utf-16le")

    def props(a):  # map object: entry count at +8, (key, value) slots from +0x30
        out = {}
        if a + 0x30 >= len(mem):
            return out
        for k in range(min(u32(a + 8), 16)):
            if a + 0x40 + 16 * k > len(mem):
                break
            kl, kh, vl, vh = struct.unpack_from("<IIII", mem, a + 0x30 + 16 * k)
            if kh == 0xFFFE0000 and vh in (0xFFFE0000, 0xFFFB0000) and vl < len(mem):
                out[string(kl)] = vl
        return out

    def array(a):  # array object: element slots at +0x1c, length at +0x20
        return [u32(u32(a + 0x1C) + 8 * k) for k in range(u32(a + 0x20))]

    consts = read_constants(mem)
    out = {}
    # Constant-table positions in this payload: category name, its salt, then the hashes.
    for name, name_idx, salt_idx in (
        ("tools", 838, 688),
        ("ports", 867, 839),
        ("agents", 879, 868),
    ):
        assert consts[name_idx] == name, "unexpected constant table layout"
        salt = consts[salt_idx]
        found = None
        for p in range(0xAC000, 0xB8000, 8):
            q = props(p)
            if q.get("salt") and string(q["salt"]) == salt and "rows" in q:
                found = q
                break
        if not found:
            raise RuntimeError(f"config map for {name} not found")
        rows = [string(a) for a in array(found["rows"])]

        def num(slot):
            lo, hi = struct.unpack_from("<II", mem, slot)
            if hi == 0xFFFF0000:  # bool slot
                return 1.0 if lo else 0.0
            assert hi < 65529 << 16, "shape element is not a number"
            return struct.unpack("<d", struct.pack("<II", lo, hi))[0]

        shapes = []
        for triple in array(found["shapes"]):
            vals = [num(u32(triple + 0x1C) + 8 * j) for j in range(3)]
            shapes.append([int(vals[0]), int(vals[1]), vals[2] == 1.0])
        out[name] = {"salt": salt, "shapes": shapes, "rows": rows}
    return out


def self_test():
    cfg = load_config()
    ok = hashlib.sha256(OBSERVED["input"].encode()).hexdigest() == OBSERVED["digest"]
    print(
        f"[{'PASS' if ok else 'FAIL'}] recorded wasm hash input reproduces its digest"
    )
    p = cfg["ports"]["shapes"]
    cases = {
        "8080": True,
        "8001": True,
        "4444": True,
        "12345": True,
        "1234": False,
        "8000": False,
        "8081": False,
        "9999": False,
    }
    gate_ok = all(gate_passes(wrap(c), p) is exp for c, exp in cases.items())
    print(
        f"[{'PASS' if gate_ok else 'FAIL'}] shapes gate matches {len(cases)} traced ports"
    )
    total = sum(len(v["rows"]) for v in cfg.values())
    print(
        "rows: "
        + ", ".join(f"{k}={len(v['rows'])}" for k, v in cfg.items())
        + f" (total {total}); all 64-hex: "
        + str(all(HEX64.match(r) for v in cfg.values() for r in v["rows"]))
    )
    cracked = Path(__file__).resolve().parent.parent / "data/watchlist-cracked.tsv"
    lines = cracked.read_text().splitlines()[1:]
    crack_ok = bool(lines)
    for line in lines:
        cat, cand, row = line.split("\t")
        crack_ok &= stored_row(cat, cand, cfg) == row and row in set(cfg[cat]["rows"])
    print(
        f"[{'PASS' if crack_ok else 'FAIL'}] {len(lines)} cracked preimages reproduce their rows"
    )
    ports_file = (
        Path(__file__).resolve().parent.parent / "data/watchlist-ports-labels.tsv"
    )
    port_rows = ports_file.read_text().splitlines()[1:]
    ports_ok = bool(port_rows)
    for line in port_rows:
        port, label, row = line.split("\t")
        # row == digest(port)[:8] || (digest(port)[8:8+len(label)] XOR label) || rest
        db = bytearray(bytes.fromhex(watchlist_hash("ports", port, cfg)))
        lb = label.encode()
        for i, ch in enumerate(lb):
            db[8 + i] ^= ch
        ports_ok &= bytes(db).hex() == row and row in set(cfg["ports"]["rows"])
        ports_ok &= lookup_label("ports", port, cfg) == label
    print(
        f"[{'PASS' if ports_ok else 'FAIL'}] {len(port_rows)} ports rows decode to their labels"
    )
    return ok and gate_ok and crack_ok and ports_ok


def main():
    args = sys.argv[1:]
    if not args or args[0] == "--self-test":
        return 0 if self_test() else 1
    if args[0] == "--check-rows":
        mem = Path(args[1]).read_bytes()
        got = extract_config(mem)
        ok = got == load_config()
        print(
            f"[{'PASS' if ok else 'FAIL'}] watchlist table re-extracted from {Path(args[1]).name}"
        )
        return 0 if ok else 1
    cfg = load_config()
    if args[0] == "--stdin":
        cat, cands = args[1], (l.rstrip("\n") for l in sys.stdin if l.strip())
    else:
        cat, cands = args[0], args[1:]
    for cand in cands:
        row = stored_row(cat, cand, cfg)
        hit = row in set(cfg[cat]["rows"])
        print(f"{cand!r:40} {'MATCH ' + row if hit else 'no match'}  {row}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
