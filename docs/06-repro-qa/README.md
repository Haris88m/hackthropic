# 06 — Reproduction, QA, checksums: how "done" is kept honest

Everything in this repo is meant to be re-run, not believed.

## The checks that back the claims

| Command | What it proves |
|---|---|
| `python3 -B vm/qa_vm.py` | 47 checks: differential equivalence to the original harness, determinism, ask modes, trace completeness, cwd independence, failure handling, layer dumps vs payload hashes, **the padKey/tag formulas (vector + fresh runs)**, **the watchlist format / shapes gate / 7 cracked rows + 27 port labels**, **re-extraction of the watchlist table from a fresh memory dump**, **the X-Wing HPKE wrap self-test**, **collection inventory row counts**, **`device_check_token` client self-test**, gitleaks + ruff + node syntax |
| `python3 -B run_offline_repro.py` | one-command offline proof: fetch → verify pinned hashes → run the VM → decode memory → `"pass": true` |
| `python3 -B vm/verify_crypto.py` | pure-Python re-derivation of `padKey` and the 16-byte tag from a recorded run |
| `python3 -B vm/watchlist.py --self-test` | the watchlist hash format, gate rule, and cracked preimages reproduce |
| `./proxy/proxy_ctl.sh test` | runs the toolkit tests; macOS: 59 passed, 1 skipped; Ubuntu at `5cecd46`: 4 failed, 53 passed, 3 skipped (hosted); Ubuntu local VM with the macOS-only gates: 54 passed, 6 skipped, 0 failed |
| `PYTHONPATH=proxy/src python3 -B -m atlas_core.egress_observatory.cli doctor` | reports local setup health; a successful result is not assumed or established here |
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
shasum -a 256 -c SHA256SUMS
python3 -B payload/fetch_payload.py
python3 -B run_offline_repro.py
PYTHONDONTWRITEBYTECODE=1 python3 -B vm/qa_vm.py
./proxy/proxy_ctl.sh test
```


QA regenerates layers in a fresh temporary directory and stops if that subprocess
fails; committed JSON is not a fallback for missing or failed generation.
`verify_all.sh` checks `SHA256SUMS` both before and after verification. This establishes
checkout integrity, not byte-identical generated memory layouts across platforms.
The layer checks remain semantic checks of the fresh output.
