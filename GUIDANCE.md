# GUIDANCE — how to run everything in this repo

Task-specific instructions. Fetching uses the network, and reproduction may fetch
missing inputs automatically. Local analysis is not an offline guarantee for a fresh checkout.

Configured CI environment: Ubuntu, Python 3.12, Node 24 and Git. Minimum versions below
that configuration have not been established by CI.

- Verification additionally requires `pytest`, `ruff`, `cryptography` and the separate
  `gitleaks` executable. The workflow selects gitleaks 8.30.1; its Python dependencies
  are currently unpinned.
- `pytest` is required for the proxy unit tests, not just live integration tests.
- `mitmdump` is optional for live integration tests; `matplotlib` is optional for figures.
- Three proxy tests need macOS (`sandbox-exec` Seatbelt, and a Mach-O system binary). They
  skip on Linux with an explicit reason. The workflow has an Ubuntu job and a macOS job so
  those tests are exercised on macOS. Only a hosted run at the same commit is a receipt.

The hosted run at commit `5cecd46` reported **4 failed, 53 passed, 3 skipped** in the
proxy stage. Its successful job status was a false positive, not a passing suite.

---

## 1. Fetch and verify the payload (needed for the VM and the offline repro)

```sh
python3 -B payload/fetch_payload.py          # download + verify pinned hashes + decrypt locally
python3 -B payload/fetch_payload.py --check  # verify only, no download
```

What this does:

- downloads `umber-finch.bin`, `program.wasm`, `program.wat`, `descriptor.json`, `asks.txt`
  from `LiteLoaderCC/claude-risk-control-report/evidence/umber-finch/20.3155.1/`;
- checks each file against the **exact SHA-256** we analysed (hard-coded in the script);
  any mismatch aborts;
- decrypts the container locally with the upstream-published research key (fetched
  transiently, **never stored** in this repo);
- writes `payload/20.3155.1/`, `payload/out-20/container.plain.bin`, `payload/out-20/program.wasm`
  and `payload/SHA256SUMS`.

These files are **git-ignored** — this repo does not redistribute Anthropic's binaries.
`run_offline_repro.py` and `vm/re_layers.py` need this step to have run first
(`run_offline_repro.py` will run it for you if the payload is missing).

## 2. Offline reproduction (the headline proof)

```sh
python3 -B run_offline_repro.py
```

Builds a deterministic synthetic P-256 grant, runs `program.wasm` offline with stubbed OS
answers, decodes the VM memory, and prints JSON ending in `"pass": true` with the baseline
numbers (8,291-byte output, 146 asks, v=50 / e=78, 3,099 strings, 99 +8-runs, 182 watchlist
hashes). No network, no Claude app, no native addon, no tokens.

## 3. The open-source Hackthropic VM

```sh
node vm/hackthropic_vm.mjs                       # writes vm/run/*.bin, *.json
node vm/hackthropic_vm.mjs --trace               # + trace.jsonl (every host-bridge call)
node vm/hackthropic_vm.mjs --ask-mode null       # null stubs: 128 asks, v=19 / e=116
node vm/hackthropic_vm.mjs --grant "$(node tools/make_grant.mjs 0101…01 1 <tailHex>)"
```

`vm/hackthropic_vm.mjs` is the clean-room host half of the interpreter: all `X_*` opcode
handlers, `agree` / `pad` / `random` / `wrap`, and a pluggable `ask` stub. Under identical
stubs it reproduces `tools/harness.mjs` byte-for-byte (8,291 B).

## 4. Decode every layer (L0–L6)

```sh
python3 -B vm/re_layers.py        # runs the VM, then writes vm/layers/*.json
```

Committed layer dumps live in `vm/layers/`: `00-container.json` (L0), `01-plaintext.json`
(L1), `02-descriptor.json` (L2), `03-wasm.json` (L3), `04-memory-strings.json` (L4),
`05-asks.json` (L5), `index.json` (run summary). `vm/re_layers.py` regenerates them from
the current payload.

## 5. QA the VM build

```sh
python3 -B vm/qa_vm.py            # 47 checks, prints PASS/FAIL per check, exits non-zero on failure
```

Covers differential equivalence with `tools/harness.mjs`, determinism, every ask mode,
trace completeness, cwd independence, failure handling, layer cross-checks, the pure-Python
`padKey`/tag re-derivation (`vm/verify_crypto.py`), the watchlist format/gate/rows
(`vm/watchlist.py`), the X-Wing HPKE wrap self-test (`vm/finch_wrap.py`), the
`device_check_token` client self-test (`vm/finch_client.py`), the collection inventory
row counts, plus gitleaks and ruff. See `QA.md` for the recorded receipt.

## 5b. Extra self-checks / tools you can run on your own

```sh
python3 -B vm/verify_crypto.py                 # re-derive padKey/Kmac/tag from crypto.json
python3 -B vm/watchlist.py --self-test         # watchlist formula + recovered rows
python3 -B vm/finch_wrap.py --self-test        # ML-KEM-768 + X-Wing + HPKE Base (10/10)
python3 -B vm/finch_client.py --self-test      # device_check_token bodies + hash chain (11/11)
python3 -B vm/finch_client.py --dry-run --account ACC --org ORG --mode sign_in
python3 -B vm/field_ids_probe.py all           # field-ID provenance (17 PASS, ~11 s)
python3 -B tools/collection_inventory.py       # regenerate field/ask inventory TSVs
```

`finch_client.py` is offline-only; its current checkout has no network-send mode.
`tools/make_grant.mjs` remains the offline synthetic-grant generator used by QA and
reproduction. `docs/12-live-endpoint/` records the live-endpoint results, and
`docs/13-forged-grant-poc/` is an archived local PoC receipt, not an active recipe.

## 6. Proxy tests (the bundled capture toolkit)

```sh
./proxy/proxy_ctl.sh test         # inspect the actual failures and skips
```

Some live integration tests explicitly skip when `mitmdump` is unavailable; this
does not make every other test portable or successful. A historical local macOS run
reported 59 passed and 1 skipped, while the hosted Ubuntu receipt above recorded failures.
The package is `proxy/src/atlas_core/egress_observatory/`.

## 7. Live capture on your own machine (optional — not needed for the offline decode)

```sh
chmod +x proxy/proxy_ctl.sh
./proxy/proxy_ctl.sh setup         # generate a dedicated local CA
./proxy/proxy_ctl.sh trust-ca      # trust it in YOUR login keychain (macOS confirms)
./proxy/proxy_ctl.sh start         # record on 127.0.0.1:18084
./proxy/proxy_ctl.sh launch-claude # launch Claude Desktop through the proxy only
./proxy/proxy_ctl.sh status        # event counts, top hosts, device_check_token count
./proxy/proxy_ctl.sh teardown      # stop proxy, close proxy-launched Claude, remove CA
```

- Only Claude launched with `--proxy-server` uses the proxy; no system-wide settings change.
- `teardown` removes the `mitmproxy` CA from the login keychain and leaves captured logs in
  `~/.atlas_egress/umber-finch-github-capture/`.
- Do **not** publish a raw `events.jsonl` — it contains your own API requests.

## 8. Regenerate figures

```sh
python3 -B figs.py
```

Regenerates all 12 PNGs in `figures/` from the committed `data/` and `BENCHMARKS.json`:
the 9 report figures plus the Hackthropic banner (`00`), layer anatomy (`10`) and the
GitHub social preview card (`11`).

## 9. Verify repo integrity

```sh
shasum -a 256 -c SHA256SUMS
```

Covers every committed file in the repository.

## 10. Manual step-by-step

For the long form (staging the harness by hand, running `decode_all.py` on the memory
dump, using `tools/decrypt.mjs` with your own `key.hex`), see **§9 of `README.md`**.

---

## What is *not* here (and why)

- **No Anthropic binaries.** `umber-finch.bin` / `program.wasm` / `program.wat` are fetched
  from upstream under pinned hashes (step 1).
- **No research key or real grant.** `key.hex` is never stored; offline runs use synthetic
  P-256 grants.
- **No personal data.** No usernames, local paths, tokens, captures or keychain state.
- **Solved:** the `padKey` KDF and 16-byte tag (`vm/verify_crypto.py`), the watchlist
  hash format and shapes gate, 7 cracked tools names (`data/watchlist-cracked.tsv`) and all 27
port labels (`data/watchlist-ports-labels.tsv`).
- **Still open:** the remaining 149 watchlist rows (139 tools names + 10 agents), and the non-crypto open items
  listed in §8 of `README.md`.
