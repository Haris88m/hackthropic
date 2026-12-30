# The technique map — how the umber-finch decode was actually done

This folder is the "how it was done" companion to the main `README.md`. The README explains
*what the program is*; these folders explain *how we opened it up*, written so someone who is
new to the problem can follow the same road without guessing.

Each folder is self-contained: what the problem was, what we did, the exact details, the
recipe to repeat it, what it gave us, and what is still open.

| Folder | What it covers | Status |
|---|---|---|
| [`01-payload/`](01-payload/README.md) | Getting the real program out of Anthropic's container, safely and reproducibly | done |
| [`02-tracing/`](02-tracing/README.md) | Seeing inside the wasm "VM": tracing, patching a sentinel, decoding the bytecode | done |
| [`03-seal/`](03-seal/README.md) | The encryption key and the 16-byte integrity tag (solved — HMAC-SHA256 chain) | solved |
| [`04-watchlist/`](04-watchlist/README.md) | The 183 stored hashes: what they are, the shapes gate, the hash formula, the XOR twist | solved |
| [`05-cracking/`](05-cracking/README.md) | Historical recovery attempts (34 of 183 rows identified); further preimage searching is out of scope | historical |
| [`06-repro-qa/`](06-repro-qa/README.md) | How everything is verified, re-run and kept honest (QA, checksums, receipts) | done |
| [`07-field-ids/`](07-field-ids/README.md) | Where the 8-hex report field IDs come from (embedded init constants, no runtime hash) | solved (E0/E1) |
| [`08-single-letter/`](08-single-letter/README.md) | What the 12 single-letter native asks do, per platform (controlled return pinning) | partial |
| [`09-finch-request/`](09-finch-request/README.md) | The `device_check_token` request and the X-Wing HPKE seal | solved (E1/E2) |
| [`10-collection-inventory/`](10-collection-inventory/README.md) | Every field and every ask in one joined dump (`data/field-inventory.tsv`, `data/ask-inventory.tsv`) | done |
| [`11-host-call-and-client/`](11-host-call-and-client/README.md) | The host call surface (`sendUmberFinch`, `W3.request("umberFinch")`, `umberFinchAsk`, `umberFinchStep`) and the wire-accurate client emulator `vm/finch_client.py` | done (offline-only) |
| [`12-live-endpoint/`](12-live-endpoint/README.md) | What the live `device_check_token` endpoint answers with our own session (Cloudflare/TLS notes, 204/403/404, flag state) | done (E1) |
| [`13-forged-grant-poc/`](13-forged-grant-poc/README.md) | Archived local forged-grant + fake-payload receipt: MITM rewrote the response, the real worker ran our wasm | archived (demonstrated on a copy) |

## The one-paragraph version

Anthropic's Claude Desktop package for Windows ships a small encrypted blob (`umber-finch.bin`).
Decrypted, it contains a JSON descriptor and a wasm module that is really a tiny JavaScript-like
stack VM: it asks the operating system ~150 questions, compares some answers to a hidden
watchlist, builds a JSON report, encrypts it with a key derived from an ECDH handshake, and
tacks on a 16-byte tag. We rebuilt the host side of that VM from scratch (`vm/hackthropic_vm.mjs`),
so the real `program.wasm` now runs offline on any machine with no Claude app and no network.
Then we pulled the machine open further: patched the wasm to trace every bytecode step and every
SHA-256 input, decoded the instruction set, recovered the key-derivation and tag formulas, and
recovered how the watchlist hashes are computed and checked — and with that, seven of the hidden
names fell out.

## What the pieces are for ("what can this be used for")

- **Transparency** — anyone can see, and re-run offline, exactly what the device check asks.
- **Verification** — the seal formulas and the watchlist format can be re-derived in pure Python
  (`vm/verify_crypto.py`, `vm/watchlist.py`) and cross-checked against recorded runs.
- **Research** — a compact, fully readable example of a wasm-hosted, obfuscated stack VM, plus
  the exact instrumentation recipe we used to read it. The watchlist attempts are retained as
  historical results; further preimage searching is out of scope for this repository.

## Ground rules we kept

- No Anthropic binaries in the repo: they are fetched from the public research repo under
  pinned SHA-256 hashes (`payload/fetch_payload.py`).
- No secrets, no personal paths, no real grants. Synthetic grants only.
- Nothing is claimed beyond what was reproduced by a run; open items are stated as open.
