# 06 — Reproduction, QA, checksums: how "done" is kept honest

Everything in this repo is meant to be re-run, not believed.

## The checks that back the claims

| Command | What it proves |
|---|---|
| `python3 -B vm/qa_vm.py` | 47 checks: differential equivalence to the original harness, determinism, ask modes, trace completeness, cwd independence, failure handling, layer dumps vs payload hashes, **the padKey/tag formulas (vector + fresh runs)**, **the watchlist format / shapes gate / 7 cracked rows + 27 port labels**, **re-extraction of the watchlist table from a fresh memory dump**, **the X-Wing HPKE wrap self-test**, **collection inventory row counts**, **`device_check_token` client self-test**, gitleaks + ruff + node syntax |
| `python3 -B run_offline_repro.py` | one-command offline proof: fetch → verify pinned hashes → run the VM → decode memory → `"pass": true` |
| `python3 -B vm/verify_crypto.py` | pure-Python re-derivation of `padKey` and the 16-byte tag from a recorded run |
| `python3 -B vm/watchlist.py --self-test` | the watchlist hash format, gate rule, and cracked preimages reproduce |
| `./proxy/proxy_ctl.sh test` | the bundled capture proxy toolkit (59 passed, 1 pre-existing skip) |
| `PYTHONPATH=proxy/src python3 -B -m atlas_core.egress_observatory.cli doctor` | the local capture stack is healthy (exit 0) |
| `shasum -a 256 -c SHA256SUMS` | every committed file matches its recorded hash |

## Ground rules that keep it honest

- **Nothing is claimed beyond a reproduced run.** Yes/no states are in the README:
  seal solved; watchlist format solved; 7 tool names + all 27 port labels decoded; 149 rows open.
- **No fabricated numbers.** The QA output in `QA.md` is the literal output of the run.
- **No personal paths, tokens or real grants** in the committed files.
- **Anthropic binaries are fetched, never redistributed.**
- **The payload is never modified in place**; instrumentation lives only in temporary research
  scripts, the repo keeps the clean host and the pure-Python checkers.

## Re-run everything from a clean checkout

```sh
python3 -B payload/fetch_payload.py
python3 -B run_offline_repro.py
PYTHONDONTWRITEBYTECODE=1 python3 -B vm/qa_vm.py
./proxy/proxy_ctl.sh test
shasum -a 256 -c SHA256SUMS
```


Note: `vm/re_layers.py` (run by the QA layer checks) regenerates `vm/layers/*.json` from a fresh VM run; the memory offsets in `04-memory-strings.json` follow the Node build's heap layout, so on another platform/Node version the regenerated file can show small offset deltas. `verify_all.sh` therefore checks `SHA256SUMS` on the pristine checkout **before** any regeneration.
