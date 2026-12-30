# 10 — The collection inventory: every field and every ask in one place

This folder answers one question plainly: **what does `umber-finch` actually read from the
machine and put in its report?** Everything in the payloads is now written down here as two
joined tables, generated from the committed data and the findings in `docs/07`, `docs/08`.

| File | Rows | What it is |
|---|---:|---|
| [`data/field-inventory.tsv`](../../data/field-inventory.tsv) | 158 | Every 8-hex field ID the payload knows: baseline value (from the 146-ask stub run), the asks that causally feed it, the single-letter ask that feeds it, the internal name it materialises, and a `status` column |
| [`data/ask-inventory.tsv`](../../data/ask-inventory.tsv) | 146 | Every ask the VM issued in the baseline Windows-path run: index, prefix, spec, argument, which report fields changed when its answer was pushed (`--mutate`), which error fields it cleared |
| [`data/field-map.tsv`](../../data/field-map.tsv) | 158 | the original per-field causal map (one ask-index list per field) this table is built from |
| [`data/asks-observed.json`](../../data/asks-observed.json) | 146 | raw `[spec, arg]` list in call order |

Regenerate both with `python3 -B tools/collection_inventory.py` (offline, reads only committed
files; the annotation maps for internal names and letters restate `docs/07` and `docs/08`).

## How to read `field-inventory.tsv`

| column | meaning |
|---|---|
| `field_id` | the 8-hex ID that appears as a key in the report JSON `v` |
| `in_baseline_v` | `True` when the field is present in the 146-ask baseline run (`data/map/base.json`) |
| `baseline_value` | the value it held in that run (`<absent>` means not in `v`; the run used our auto stubs, not a real machine) |
| `ask_indices` | zero-based indices into `asks-observed.json` whose answer changes this field (causal, from `tools/map_asks.py`) |
| `source_asks` | human-readable `i:spec [arg]` for those indices |
| `letter` | the single-letter ask feeding it, from `docs/08-single-letter/` (only where controlled pinning showed it) |
| `internal_name` | the internal field-name string the payload materialises for this ID (`docs/07-field-ids/`), where one was observed |
| `status` | which sources are known: `ask` (causal), `letter` (single-letter), `internal_name` (names string), `unknown` (none of the above) |

`status` counts across the 158 fields:

| status | fields |
|---|---:|
| `ask` (causal ask mapping only) | 64 |
| `unknown` (no documented source yet) | 54 |
| `internal_name` only | 15 |
| `ask+letter` (both causal paths) | 10 |
| `ask+internal_name` | 10 |
| `letter` only | 3 |
| `ask+letter+internal_name` | 2 |

Baseline: **50 of 158 fields** have a value in the stub report, **108** are absent (they depend
on real OS answers the stubs did not supply, or are computed only under conditions the stub
never met).

## How to read `ask-inventory.tsv`

| column | meaning |
|---|---|
| `ask_index` | order of the ask in the baseline run (same index used by `field-map.tsv`) |
| `prefix` | first character of the spec (`f`, `v`, `k`, `g`, `p`, `c`, `a`, `E`, `A`, letters…) |
| `spec` | the exact string handed to the host `ask` (see `data/ask-legend.md` / README §6.3) |
| `arg` | the second argument the VM passed (path, PID, …), empty when none |
| `dependent_fields` / `n_dependent` | field IDs whose value/absence changed when only this ask's answer was mutated |
| `error_cleared` / `n_error_cleared` | field IDs that moved from the error list `e` into `v` when this ask's answer was supplied |

Counts in the baseline run: 146 asks; **78** causally change at least one report field; **36**
clear at least one error field. Prefix distribution: `f` 50, `v` 37, `k` 25, `g` 5, `p` 3,
`c` 2, `a` 2, one each of `E A h d s m w u e U l t i j b n r o y M P K`.

## Where the two payload versions stand (see `docs/01-payload/`)

| | 19.39161.4 | 20.3155.1 |
|---|---:|---:|
| container | 191,337 B, 3 candidate blocks, block **1** authenticates | 255,597 B, 4 candidate blocks, block **1** authenticates |
| wasm | 61,447 B, sha256 `d74a24a0…` | 61,712 B, sha256 `1efe5bdf…` |
| descriptor | 814 B, sha256 `382ddf09…` (identical bytes in both) | same |
| VM host run (stub, same synthetic grant) | 146 asks, 439 host calls, v=50, e=78, 8,291 B out | 146 asks, 439 host calls, v=50, e=78, 8,291 B out |

The two versions produce **byte-identical baseline report and ask list** (only the PID argument
differs between runs) — the 265-byte wasm difference changes no observable behaviour in the
stub run (host-call tally swaps `X_GET`/`X_GET_B` counts 11↔35). Both containers share the same
first (non-authenticating) candidate block byte-for-byte.

## The honest gaps

- **54 fields** have no causal ask and no observed internal name — the stub path cannot
  attribute them. They are listed with `status=unknown`.
- `source_asks` is the *causal* map from mutating one answer at a time (`tools/map_asks.py`)
  on the Windows-path stub; on real Windows more asks may feed the same field (the published
  153-spec list has 7 specs our stub run never reached, and 15 of its specs are skipped under
  stub answers — see README §6.3 and `vm/layers/05-asks.json`).
- `baseline_value` is what the *stub* produced, never a real machine's data.
