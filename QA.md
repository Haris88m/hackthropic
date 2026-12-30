# QA record

Every result below was produced on the machine that built this repo, after the payload
fetch/genericisation changes, from the exact commands shown. No result is narrative — each
one is a script you can re-run.

---

## 1. Hackthropic VM — 47/47 checks pass

Command: `PYTHONDONTWRITEBYTECODE=1 python3 -B vm/qa_vm.py`  → exit code `0`

```text
[PASS] A1 exit code 0
[PASS] A2 output byte-identical to original harness
[PASS] A3 output is 8,291 bytes with 0x04 header
[PASS] A4 ask list identical (pid argument normalised)
[PASS] A5 decrypted report identical
[PASS] A6 hostCalls identical
[PASS] A7 hostActCounts identical
[PASS] A8 no wrap calls
[PASS] A9 report v=50 e=78
[PASS] B1 stubbed runs fully deterministic
[PASS] B2 unstubbed runs: same size, crypto differs
[PASS] B3 unstubbed runs: ciphertext differs (fresh ECDH/IV)
[PASS] B4 unstubbed runs: decrypted report identical
[PASS] B5 no synthetic grant generated when --grant given (marker 1 preserved)
[PASS] C1 --ask-mode null -> 128 asks, v=19, e=116
[PASS] C2 --mutate 5 runs and changes report
[PASS] C3 --zero runs (zeroed crypto) and still yields 8,291 B
[PASS] C4 unknown ask-mode falls back to null-like behaviour without crash
[PASS] D1 trace lines == hostCalls
[PASS] D2 trace only contains known X_* opcodes
[PASS] E1 runs from an unrelated cwd with identical output
[PASS] E2 nothing written next to the payload
[PASS] F1 missing payload -> non-zero exit
[PASS] F2 error names the missing file
[PASS] F3 default --out is vm/run (not created in repo by this QA)
[PASS] G1 L0 container sha256 matches payload manifest and blocks end at EOF
[PASS] G2 L1 wasm sha256 matches manifest
[PASS] G3 L1 plaintext sha256 matches manifest
[PASS] G4 L2 descriptor: every c/n key present
[PASS] G5 L3 wasm memory min bytes == dumped memory size
[PASS] G6 L3 wasm sha256 matches L1
[PASS] G7 L4 string object count matches committed decode
[PASS] G8 L4 +8 token set identical to committed shift8-decoded.tsv
[PASS] G9 L5 Windows spec count 153 and observed 146
[PASS] G10 L5 every observed ask has a parsed spec or single-letter prefix
[PASS] G11 index run summary == VM baseline
[PASS] G12 layer JSON contains no absolute temp paths
[PASS] H1 gitleaks on vm/ finds no secrets
[PASS] I1 padKey/tag formulas reproduce recorded + fresh VM runs
[PASS] run: padKey and tag re-derived (marker=2, 8192 B ciphertext)
[PASS] I2 padKey/tag formulas also re-derive an unstubbed random-crypto run
[PASS] vmU1: padKey and tag re-derived (marker=1, 8192 B ciphertext)
[PASS] I3 watchlist hash format + shapes gate + cracked preimages
[PASS] shapes gate matches 8 traced ports
[PASS] 7 cracked preimages reproduce their rows
[PASS] 27 ports rows decode to their labels
[PASS] I4 watchlist config re-extracts from a fresh VM memory dump
[PASS] I5 X-Wing HPKE wrap self-test (vector + round-trip)
[PASS] I6 collection inventory tables (158 fields / 146 asks)
[PASS] I7 device_check_token client self-test (bodies, schema, hash chain, VM output)
[PASS] H2 ruff clean on python files
[PASS] H3 node --check on VM host
47/47 checks passed
```

What the groups cover:

| Group | What it proves |
|---|---|
| A1–A9 | **Differential**: `vm/hackthropic_vm.mjs` vs the original `tools/harness.mjs`, same grant, same stubbed ECDH/random → byte-identical 8,291 B output, identical 146-ask list, identical decrypted report, identical 439 host calls, 0 `wrap`, v=50 / e=78 |
| B1–B5 | Determinism under stubs; unstubbed runs differ only in crypto; explicit `--grant` preserved |
| C1–C4 | Every mode: `--ask-mode null` (128 asks, v=19/e=116), `--mutate`, `--zero`, unknown mode fallback |
| D1–D2 | `--trace` writes exactly 439 lines, all known `X_*` opcodes |
| E1–E2 | Runs from any cwd; nothing written next to the payload |
| F1–F3 | Missing payload fails loudly and names the file; default output path respected |
| G1–G12 | Layer dumps match the payload manifest, the committed decode (97 tokens), the 153 Windows / 146 observed ask counts, and contain no absolute temp paths |
| H1–H3 | gitleaks clean in `vm/`, ruff clean, `node --check` clean |
| I1–I6 | Pure-Python re-derivation: `padKey`/tag on the published vector and fresh runs (stubbed + random crypto); watchlist hash format, shapes gate, 7 cracked preimages, 27 port labels; watchlist table re-extracted from a fresh VM memory dump; X-Wing HPKE wrap self-test (vector + round-trip); collection inventory table row counts (158 fields / 146 asks); `device_check_token` client self-test (wire bodies, response schema, hash chain, VM output) |

## 2. Proxy toolkit — 59 passed, 1 skipped

Command: `./proxy/proxy_ctl.sh test`  → `59 passed, 1 skipped`

The single skip is a pre-existing environment-gated test; the live integration tests
resolve `mitmdump` and `sys.executable` portably and skip cleanly when `mitmdump` is absent.

## 3. Offline reproduction — `"pass": true`

Command: `python3 -B run_offline_repro.py`  → exit code `0`

From a payload-free state (all git-ignored payload files deleted first) the script runs
`payload/fetch_payload.py`, verifies the pinned hashes, decrypts locally, then reproduces:

- 8,291-byte output, header `04 <marker>`, `blob_is_8291_bytes: true`
- 146 asks executed, report `v=50` / `e=78`
- decoder rows 3,099 strings, 99 +8-encoded runs, 182 watchlist hashes present
- `"pass": true`

## 4. Payload fetch — pinned-hash verification

Command: `python3 -B payload/fetch_payload.py`

```text
ok  20.3155.1/umber-finch.bin  9f95cf5235891c15…  (255,597 B)
ok  20.3155.1/program.wasm     1efe5bdff8112c22…  (61,712 B)
ok  20.3155.1/program.wat      ad27510d223c4e11…  (582,554 B)
ok  20.3155.1/descriptor.json  e4fd4661e4a22417…  (1,200 B)
ok  20.3155.1/asks.txt         4cffee523da8b446…  (7,570 B)
ok  out-20/container.plain.bin b2629268f9f6020e…  (62,530 B)
ok  out-20/program.wasm        1efe5bdff8112c22…
payload verified.
```

`--check` on an empty `payload/` exits `1` with `MISSING/CHANGED` for every file; a single
modified byte fails the same hash check. `tools/key.hex` is absent after the run.

## 5. Repo integrity

Command: `shasum -a 256 -c SHA256SUMS`  → every committed file `OK` (see `SHA256SUMS`).

## 6. Exposure audit (pre-push)

Searched tracked files and git history for: local username, home paths, e-mail addresses,
tokens/keys, personal machine state, internal org names, third-party binaries.

| Item | Status |
|---|---|
| `payload/` Anthropic binaries | **Removed from repo**; fetched from upstream under pinned hashes, git-ignored |
| Git history containing payload binaries | **Replaced** with a fresh single-commit history |
| `/Users/<name>` in proxy test fixtures | Genericised (`/Users/testuser` fixtures or resolved via `shutil.which` / `sys.executable`) |
| Local shebang in `proxy/src/atlas-egress` | `#!/usr/bin/env python3` |
| Org name in `triage.py` deny-list + test | Genericised to `private-vault` |
| Mac-specific leftover process/keychain paragraph in README | Replaced with a generic teardown note |
| `key.hex`, grants, tokens, captures | Never committed (`.gitignore` covers `key.hex`, `*.log`) |
| `.ruff_cache` | Git-ignored and removed from the tree |
