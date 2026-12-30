# 06 — Reproduction, QA, checksums: how "done" is kept honest

Everything in this repo is meant to be re-run, not believed.

## The checks that back the claims

| Command | What it proves |
|---|---|
| `python3 -B vm/qa_vm.py` | 47 checks: differential equivalence to the original harness, determinism, ask modes, trace completeness, cwd independence, failure handling, layer dumps vs payload hashes, **the padKey/tag formulas (vector + fresh runs)**, **the watchlist format / shapes gate / 7 cracked rows + 27 port labels**, **re-extraction of the watchlist table from a fresh memory dump**, **the X-Wing HPKE wrap self-test**, **collection inventory row counts**, **`device_check_token` client self-test**, gitleaks + ruff + node syntax |
| `python3 -B run_offline_repro.py` | one-command offline proof: fetch → verify pinned hashes → run the VM → decode memory → `"pass": true` |
| `python3 -B vm/verify_crypto.py` | pure-Python re-derivation of `padKey` and the 16-byte tag from a recorded run |
| `python3 -B vm/watchlist.py --self-test` | the watchlist hash format, gate rule, and cracked preimages reproduce |
| `./proxy/proxy_ctl.sh test` | runs the proxy toolkit tests; platform-specific tests are skipped where unsupported. Merge assurance requires [CI](https://github.com/Haris88m/hackthropic/actions/runs/52738081181) to pass on Ubuntu and Intel macOS for the exact commit |
| `PYTHONDONTWRITEBYTECODE=1 python3 -I -B -m unittest discover -s tests -p 'test_verification_*.py' -v` | verification failure propagation, cleanup, and QA layer-regeneration regressions; `./verify_all.sh` runs these at stage 2 |
| `PYTHONPATH=proxy/src python3 -B -m atlas_core.egress_observatory.cli doctor` | reports local setup health; a successful result is not assumed or established here |
| `shasum -a 256 -c SHA256SUMS` | every committed file matches its recorded hash |
| `PYTHONDONTWRITEBYTECODE=1 python3 -I -B tests/test_figure_layout.py` | renders all 12 figures into a temp directory and checks text remains on-canvas; diagram labels must fit inside their boxes and must not overlap (requires `matplotlib`; `./verify_all.sh` runs this at stage 8) |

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
./verify_all.sh
```

To check a local checkout and the figures in one pass. `verify_all.sh` needs the
tools documented in `GUIDANCE.md`; figure checks also need `matplotlib`.


QA regenerates layers in a fresh temporary directory and stops if that subprocess
fails; committed JSON is not a fallback for missing or failed generation.
`verify_all.sh` checks `SHA256SUMS` both before and after verification. This establishes
checkout integrity, not byte-identical generated memory layouts across platforms.
The layer checks remain semantic checks of the fresh output.
