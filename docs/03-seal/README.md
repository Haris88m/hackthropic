# 03 — The seal: `padKey` and the 16-byte tag (solved)

## What the VM asks the host for

Just before writing its sealed output, the VM calls four host functions:

- `random(32)` — a fresh random draw,
- `agree(peer65)` — returns 97 bytes: its ephemeral P-256 public key (65 B) followed by the
  32-byte ECDH shared secret,
- `random(16)` — the IV,
- `pad(key32, iv16, len)` — the actual AES-256-CTR keystream (the host implements the cipher;
  the VM supplies the key).

The sealed blob is 8,291 bytes:

```
byte 0     0x04
byte 1     marker
2..66      ephemeral public key (65 B)
67..82     IV (16 B)
83..8274   AES-256-CTR ciphertext of the 8,192-byte report JSON
8275..8290 16-byte tag
```

## The formulas (exact)

Everything between `agree` and `pad`/tag is a short chain of HMAC-SHA256 calls, using four
domain labels that also sit in memory as plain strings (`ds4-seal`, `ds4-root`, `pad`, `mac`):

```
shared32 = agree[65:97]
epk65    = agree[0:65]

h2       = HMAC-SHA256(key = b"ds4-seal", msg = shared32)
h4       = HMAC-SHA256(key = h2, msg = b"ds4-root" + bytes([marker]) + epk65 + peer65 + b"\x01")

padKey   = HMAC-SHA256(key = h4, msg = b"pad")     # the AES-256-CTR key
Kmac     = HMAC-SHA256(key = h4, msg = b"mac")
tag      = HMAC-SHA256(key = Kmac, msg = iv16 + ciphertext8192)[:16]
```

All intermediate values (`h2`, `h4`, `padKey`, `Kmac`, the full 32-byte MAC) were observed in
VM memory during traced runs and match these formulas byte for byte.

## How to verify it yourself

```sh
python3 -B vm/verify_crypto.py                    # published test vector + a fresh VM run
python3 -B vm/verify_crypto.py path/to/run-dir    # re-derive from any run's crypto.json
```

A run directory stores `crypto.json` with `peer`, `agree`, `padKey`, `iv`, `ct`, `tag` and
`header`. `verify_crypto.py` recomputes `padKey` and `tag` from `peer`/`agree`/`header`/`iv`/
`ct` and compares. It passes on the published vector and on fresh stubbed and unstubbed runs
(this is QA group I).

## Why it felt "custom" at first

Earlier attempts only tried flat concatenations and one-shot HMAC/HKDF guesses. The real
construction is two-level: the marker, ephemeral key and peer key go *inside* the `h4` message
(`h4 = HMAC(h2, "ds4-root" || marker || epk || peer || 0x01)`), and `padKey`/`Kmac` are two
separate HMACs of `h4` with the labels `pad`/`mac`. The HMAC itself is textbook (inner pad
`0x36`/outer pad `0x5c`, key padded to 64 bytes) — we saw those constants being XOR-padded in
the trace.

## What this gives us

- Anyone can re-check a sealed blob's tag, and the KDF, from recorded inputs only.
- The tag is *not* a plain checksum of ciphertext — it is an HMAC keyed from the handshake, so
  it binds header + key material + ciphertext.
- The same verified derivation now serves as an anchor for any other umber-finch reader.
