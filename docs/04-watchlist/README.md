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


## Ports decoded: the mask is the *label*, not the candidate (27/27 solved)

While trying to understand why no decimal integer 0–10,000,000 matched the 27 `ports` rows, one
observation cracked them: for every row there is an integer whose `SHA-256(salt + "^" + n + "$")`
shares the row's **first 8 digest bytes** (`row[:16]` in hex). The XOR mask in bytes 8.. of those
rows then spells a **label**, not the number:

```
row = digest(n)[:8] || (digest(n)[8:8+len(label)] XOR label) || digest(n)[8+len(label):]
           where digest(n) = SHA-256("01002652dfa8fb6d^" + decimal n + "$")
```

So the VM's lookup is: hash the candidate (`"22"`) → find the row with the same 8-byte digest
prefix → recover the label by XOR-ing bytes 8.. with the digest → the recovered label is what the
report shows (`22 → ssh`, `7890 → clash`, `9222 → devtools`, …). For `tools` the label equals the
candidate name, which is why the simpler `row = digest(candidate) XOR candidate` rule looked
universal. `vm/watchlist.py` implements this as `lookup_label()` and the self-test verifies all 27
pairs; the full table is `data/watchlist-ports-labels.tsv` (port, label, row).

All 27 label values: `ssh` (22) · `socks` (1080, 1086) · `squid` (3128) · `rdp` (3389) ·
`webdriver` (4444, 4723, 9515) · `adb` (5037) · `vnc` (5900, 5901, 6080) ·
`clash` (7890, 7891, 7897, 17890, 17891) · `api_relay` (8317, 19198, 47810) · `devtools` (9222) ·
`v2ray` (10808, 10809) · `other` (18960, 18965) · `adspower` (50325) · `bitbrowser` (54345).

(The earlier "ports rows resist every decimal" observation in folder 05 is explained by this:
the digest matched but the stored row was masked with the label, so the plain `stored_row()`
formula — which assumes mask == candidate — could never hit.)

## Evidence

- With a fake TCP table entry for port 8080 the VM hashed exactly `01002652dfa8fb6d^8080$`
  (`8baffc26…89d3`), then used byte `0x8b` as the bucket index. Observed by tapping the wasm
  SHA-256 input (folder 02), and equal to `hashlib.sha256` byte for byte.
- The shapes gate reproduces all 8 traced port decisions.
- Seven names reproduce their stored rows exactly under the formula above
  (`data/watchlist-cracked.tsv`).
- All 27 `ports` rows decode to their labels (digest prefix from the port number, XOR mask =
  label; `data/watchlist-ports-labels.tsv`).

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
