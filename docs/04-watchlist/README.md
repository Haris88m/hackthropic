# 04 — The watchlist: 183 hashed names and how the VM checks them (format solved)

## The data

The bytecode builds a table of three categories at start-up:

| Category | Rows | Salt | Shapes | What it seems to watch |
|---|---:|---|---:|---|
| `tools` | 146 | `6f29f3f738a28469` | 128 | interception / remote-access / instrumentation tools |
| `ports` | 27 | `01002652dfa8fb6d` | 21 | candidates built from TCP-table entries |
| `agents` | 10 | `aaa342ea7e22b0f5` | 10 | macOS launch daemons (`D\|/Library/LaunchDaemons`) |

Total 183 rows — the sorted hex list in `data/decoded-sha256.txt` has 182 because the memory
string scan missed one (`1801d692…7cc9`). The full table, with salts and shapes, is committed
as `data/watchlist-config.json`.

## The pipeline (exactly)

For a candidate string `c` (e.g. a tool name, or a port number rendered in decimal):

1. **Wrap it:** `wrapped = "^" + c + "$"`.
2. **Shapes gate.** Each category carries triples `[a, b, flag]`. A candidate is worth hashing
   when, for at least one active shape, the running sum of the character codes of `wrapped`
   after `a` characters, modulo 64, equals `b`. This is a coarse fingerprint of the real names
   (all seven cracked tools pass it).
3. **Hash:** `digest = SHA-256(salt + "^" + c + "$")` (salt is the category's 16-hex string,
   used as ASCII).
4. **The stored row is not the plain digest.** The candidate's own bytes are XOR-ed into
   digest bytes 8..8+len(c):

   ```
   row = digest[:8] || (digest[8:8+len(c)] XOR c) || digest[8+len(c):]
   ```

   (as hex). Without this step every "hash and look up" attempt misses — the stored hex is
   deliberately not the plain digest. This was the key discovery.
5. **Lookup.** The VM decodes rows to 32-byte arrays into 256 buckets keyed by byte 0, computes
   the transformed digest and compares.

## Evidence

- With a fake TCP table entry for port 8080 the VM hashed exactly `01002652dfa8fb6d^8080$`
  (`8baffc26…89d3`), then used byte `0x8b` as the bucket index. Observed by tapping the wasm
  SHA-256 input (folder 02), and equal to `hashlib.sha256` byte for byte.
- The shapes gate reproduces all 8 traced port decisions.
- Seven names reproduce their stored rows exactly under the formula above
  (`data/watchlist-cracked.tsv`).

## Tools

```sh
python3 -B vm/watchlist.py --self-test          # format, gate, cracked rows, counts
python3 -B vm/watchlist.py tools frida clash    # test candidate names
python3 -B vm/watchlist.py --stdin tools < names.txt
python3 -B vm/watchlist.py --check-rows vm/run/mem-after-run.bin   # re-extract config from a fresh dump
```

## What this gives us

- The watchlist is no longer opaque: anyone can test a candidate (10 µs per name) and know if
  it is on the list.
- The shapes gate can pre-filter candidates for free.
- The remaining unknown is *only* the list of names — see folder 05.
