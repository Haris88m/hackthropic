# Attempt 3 — local inventory, public corpora, and port variants (0 new hits)

Date: 2026-12-30

## Result

**New hits: 0.** The cracked total stays **7 / 183** (`frida`, `clash`, `surge`, `charles`,
`parsec`, `todesk`, `adb` — all in `tools`). No row in `ports` (27) or `agents` (10) was
cracked, and the remaining 139 `tools` rows are still open.

- New candidate strings checked in this attempt (each against all 3 categories):
  **37,747,419** across the sweeps below (per-sweep counts include overlap between sources;
  this is candidate-checks, not a claim of 37.7M globally unique names). Plus the public-union
  deduplication pass noted under Task 2c.
- Every observed hit was one of the seven already-known `tools` names, and every one passed
  `gate_passes` and exact `stored_row(category, candidate)` lookup. No suspicious hit that
  failed the shapes gate was observed.
- Because there were no new hits, **`data/watchlist-cracked-attempt3.tsv` was intentionally
  not created** (it is optional and reserved for new hits).
- Repo files outside this new document were not modified. Fetched corpora and scan scripts
  lived only under temp
  `/private/var/folders/90/980dr4y542d74_ww5f_lx3vc0000gn/T/opencode/watch3/` and were never
  added to the repo.

Sanity baseline before/after: `python3 -B vm/watchlist.py --self-test` → all checks PASS
(recorded wasm hash input, 8 traced port gates, 183 rows present, 7 cracked rows reproduce).

## Task 2a — repo-derived string tables

Sources: `data/strings-by-category.json`, `data/shift8-decoded.tsv`,
`data/strings-classified.tsv`.

- **7,096** unique candidates, tested against all 3 categories (`tools`, `ports`, `agents`)
  via the temp `crack_lib.py` helper (direct `stored_row` comparison + `gate_passes` on hits).
- Hits: only the already-known `frida` (`tools`). **0 new hits.**

## Task 2b — local filesystem / package inventory (read-only)

Command: `python3 -B run_local_scan.py` (temp script; reads local system dirs read-only,
writes only temp logs/report).

Enumerated inputs:

- Directories: `/usr/bin` 935, `/bin` 37, `/usr/sbin` 227, `/sbin` 72,
  `/usr/local/bin` 1, `/Applications` 38, `/opt/homebrew/bin` absent (0).
- launchd plists: 918 files across `/Library/LaunchDaemons` (1),
  `/Library/LaunchAgents` (1), `/System/Library/LaunchDaemons` (425),
  `/System/Library/LaunchAgents` (491) → 1,800 labels/program names.
- Package tokens: pip 186, npm 192, brew 197 → 197 unique tokens.
- Raw union: 3,387 strings; generated local variants: 131,462; launchd patterns: 20,256.

Per-sweep results (each candidate checked against all 3 categories):

| Sweep | Candidates tested | Hits |
|---|---:|---|
| `local:fs_names` | 37,125 | 0 |
| `local:launchd_labels` | 73,851 | 0 |
| `local:pip_npm_brew` | 5,178 | 0 |
| `local:all_combined_variants` | 131,462 | 0 |
| `local:launchd_patterns` | 20,256 | 0 |

**0 hits** (new or known) from the local inventory.

## Task 2c — public corpora (temp fetch only)

Command: `python3 -B run_public_scan.py` after fetching into temp `fetch/`.

Fetched files:

| Source file | Bytes | Contents |
|---|---:|---|
| SecLists `Discovery/Web-Content/common.txt` | 38,536 | common web/content names |
| SecLists `Discovery/Web-Content/raft-small-words.txt` | 348,619 | small raft wordlist |
| `top-pypi-packages-30-days.min.json` (hugovk) | 787,638 | top 15,000 PyPI projects |
| LOLRMM `website/public/api/rmm_tools.json` | 2,291,837 | 358 RMM tool records (363 unique names) |
| LOLRMM `lolrmm-tree.json` | 367 KB | repo tree metadata (used for context) |

Failed/empty fetches (recorded, not used): `directory-list-2.3-small.txt` (HTTP 404),
crates.io API query (HTTP 403, 0 bytes).

For each source, raw values were expanded into case/separator/extension variants
(`.exe`, `.dll`, `.sys`, `.app`, `.plist`, `.service`, plus stem forms) and checked against
all 3 categories. Additional LOLRMM passes generated launchd label/plist forms
(`com.<vendor>.<suffix>`, `<vendor>.<suffix>`, `.plist` forms) and brand spellings.

| Source pass | Raw inputs | Candidates tested | Hits (all already known) |
|---|---:|---:|---|
| `seclists_common` | 4,836 | 45,562 | — |
| `seclists_raft_small` | 43,007 | 392,561 | `adb`, `charles` |
| `top_pypi_packages` | 15,000 | 177,535 | `frida` |
| `lolrmm_names` | 363 | 2,692 | `parsec`, `todesk` |
| `lolrmm_labels_plists` | 41 | 335 | — |
| `lolrmm_paths_filenames` | 5,181 | 35,352 | `parsec`, `todesk` |
| `lolrmm_structured_values` | 4,163 | 38,358 | `parsec` |
| `lolrmm_domains` | 1,021 | 8,549 | — |
| `lolrmm_numbers` | 53 | 53 | — |
| `lolrmm_all_tokens` | 23,937 | 167,833 | `parsec`, `todesk` |
| `lolrmm_launchd_generated` | 1,738,298 | 17,639,752 | `parsec`, `todesk` |
| `curated_brand_spellings` | 1,610 | 8,515 | all 7 known (`adb`, `charles`, `clash`, `frida`, `parsec`, `surge`, `todesk`) |
| `public_union` (dedup pass) | 18,517,097 lines | 18,374,388 | all 7 known (`adb`, `charles`, `clash`, `frida`, `parsec`, `surge`, `todesk`) |

Per-source total: **18,517,097** candidate checks. **0 new hits**; every hit was an existing
`tools` row and passed the gate.

Public-union deduplication pass: **18,374,388** unique candidates re-tested (103.93 s) against
all 3 categories; hits were exactly the seven already-known `tools` names listed above, all
with `gate_passes=true`. This adds no new coverage (every per-source candidate was already
checked against all 3 categories); it only removes cross-source duplication.

## Task 2d — port-family variants and decimal range

Command: `python3 -B run_port_variants.py` (temp script; 0–65535 base values, all 3
categories, per-family candidate dedupe):

| Family | Candidates tested | Hits |
|---|---:|---|
| `pvar_leadzeros_1_12` | 535,398 | — |
| `pvar_edges` | 1,114,112 | — |
| `pvar_punctuation_wrappers` | 1,638,400 | — |
| `pvar_prefix_protocol_keys` | 1,966,080 | — |
| `pvar_host_url_forms` | 1,179,648 | — |
| `pvar_radix_forms` | 1,013,476 | `adb` (known `tools`, gate true) |
| `pvar_utf16_encodings` | 393,216 | — |
| `pvar_digit_mix` | 928,415 | — |
| `pvar_html_entities` | 186,608 | — |
| **Total** | **8,955,353** | **1 known hit only** |

The `pvar_radix_forms` hit is the existing known `adb` row (a base-36 representation of an
integer produced the already-cracked name; exact stored row
`41b8f72655b4f787b8ea93d192342e5139c2233c64a435dce1f849913690c923`, `gate_passes=true`).
No new port or agent hit.

Decimal integers command: `python3 -B run_ports_decimal_10m.py`

- Tested every integer **0 .. 10,000,000** as decimal strings against all 3 categories
  (`tools`, `ports`, `agents`): **10,000,001** candidates in 37.18 s.
- Hits: **[]** (0). This extends/confirms the earlier ports-only decimal sweeps.

## Ports / agents structural observation and bounded VM tap

- Config state: `tools` 146 rows (7 cracked), `ports` 27 rows (0 cracked),
  `agents` 10 rows (0 cracked). Ports has **21 active shapes** (all 21 enabled):
  one at `a=4,b=38` plus 10 at `a=6` and 10 at `a=7` (other `b` values `1,3,4,6,7,10,11,12,14,15,16,17,18,21,22,25,26,27,33`).
  Agents has 5 active of 10 shapes (`a=15,18,19,19,25`; 5 shapes have flag false).
- Because the gate checks cumulative character-code sums of `^candidate$` at position `a`,
  the `a=4` shape cannot be met by any 3-digit decimal port: the first four characters are
  `^` + three ASCII digits, whose sum is 238..265, i.e. mod 64 in {46..63, 0..9}, never 38;
  `a=6`/`a=7` need candidate lengths ≥4/≥5. The shape gate was used only as a confirmation
  check on hits, never as a candidate filter in the sweeps.
- Bounded local VM investigation (temp-only patched wasm + `vm_tap.mjs`, logging SHA-256
  inputs; no repo edits):
  - Default Windows/Linux/darwin stub runs verified; removing Linux `/proc/net/tcp`
    `:0000 0a` lines changed the ports report field to `[]`, but produced **0 watchlist-salt
    hash inputs** (salts `01002652dfa8fb6d^`, `6f29f3f738a28469^`, `aaa342ea7e22b0f5^` were
    never observed).
  - Pinned Windows ask 145 `f|iphlpapi|GetExtendedTcpTable|b8,b0,0,2,0,0|16392|16384` with a
    crafted 16,392-byte buffer: count dword `1` at offset 0 caused the `fdcac51e` field to go
    missing with error 79 (buffer parsed/consumed); count at offsets 4..28 left the field `[]`
    with 78 errors. Row layouts (states 0/1/2/5/10, local `127.0.0.1`, port bytes `901F`/`1F90`,
    row sizes 20/24, PID present) all gave missing field/error 79 and **0 watchlist-salt hash
    inputs**.
  - The exact ports/agents candidate-generation format was **not** recovered from the VM tap;
    this is documented as a bounded failure, not as a hit.

## Verdict / is further guessing worthwhile?

Generic wordlist and decimal brute-force guessing now has very low expected value: attempt 3
alone added ~37.7M candidate checks (plus prior attempts' ~411k tokens and decimal sweeps)
across local inventories, SecLists, top PyPI, LOLRMM, curated brand spellings, launchd
patterns, and broad port formatting/radix families, with **0 new hits**. The already-known
seven recurring in lists confirms the recipe is intact, not that coverage is improving.

Worthwhile next steps, if any, are narrow rather than more of the same:

1. Extract the **exact candidate-generation grammar** for `ports` and `agents` from the VM
   bytecode/host trace (especially the Windows `GetExtendedTcpTable` and macOS launchd paths),
   so candidates match what the VM actually emits.
2. Use targeted corpora not yet covered in attempt 3 — e.g. Windows service/driver names and
   vendor-specific daemon binaries — rather than generic dictionaries.
3. Otherwise stop broad preimage guessing; status remains **7 / 183**.
