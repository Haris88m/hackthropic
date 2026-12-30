# 07 — Field-ID provenance: where the 8-hex IDs come from

**Question.** The report maps 8-hex IDs to values (`cc47b9ac` → `"host_name"`, `300d5d89` → `fonts_id`).
Where do those IDs come from? Three possibilities:

- **(a)** an embedded, opaque mapping/ID table in the bytecode;
- **(b)** a formula `id = f(internal_name)` (hash, encoding, etc.) computed at runtime;
- **(c)** something else.

**Answer (short).** **(a), observed directly — with an offline author-side derivation left open.**
The program materialises **157 of the 158 IDs as UTF-16 string objects in wasm memory during its own
initialisation, independent of the requested field list**: in a run with an empty list 157/158 are
already present by the time `X_LIST` (call 25) has run, and 154 are present at call 23.
Requested IDs are matched against those materialised label strings; no ID is computed from an internal
name at run time. **No `id = f(name)` formula was found**: 11 32-bit hashes plus 10 digest hashes read
at all 100 4-byte windows in both endiannesses (211 candidate 32-bit values per byte encoding, 5
encodings — 1,055 checks per string) were tested on the two known `name → id` pairs with **0 hits**,
and the same candidate set fails to explain the per-string header hash (`+12`) recorded for **all
1,485** T_STRING objects. Whether the 8-hex labels were produced
*offline* from the names by some other transform and then embedded cannot be observed from this
payload; we state it as an open item, not a claim.

---

## What "E0 / E1 / E2" mean here

| Tag | Meaning |
|---|---|
| **E0** | Directly observed on a clean run of the unmodified host (`node vm/hackthropic_vm.mjs`), reproducible byte-for-byte where applicable |
| **E1** | Interventional: an instrumented **copy** of the host (temp dir only) changes behaviour in a predicted way |
| **E2** | Inference / open: consistent with the evidence, not directly observable in the payload |

Everything below is E0 unless tagged E1/E2.

---

## Exact commands and outputs (all exit codes literal)

Working directory: repo root. `$T` = a scratch dir (`T=$(mktemp -d)`; the probe uses the system temp
dir by default).

```sh
printf 'cc47b9ac\n' > "$T/one.txt"; : > "$T/empty.txt"; printf 'deadbeef\n' > "$T/dead.txt"
node vm/hackthropic_vm.mjs --out "$T/one"   --field-ids "$T/one.txt";   echo $?   # 0
node vm/hackthropic_vm.mjs --out "$T/empty" --field-ids "$T/empty.txt"; echo $?   # 0
node vm/hackthropic_vm.mjs --out "$T/dead"  --field-ids "$T/dead.txt";  echo $?   # 0
node vm/hackthropic_vm.mjs --out "$T/full"  --field-ids payload/field-ids.txt --trace; echo $?  # 0
```

```text
$T/one/report.json    {"c":"testchal","v":{"cc47b9ac":"host_name"},"e":[]}
$T/empty/report.json  {"c":"testchal","v":{},"e":[]}
$T/dead/report.json   {"c":"testchal","v":{},"e":[]}
$T/full: summary.json  hostCalls=439, asks=146, report={"v":50,"e":78}, outputBytes=8291
         trace.jsonl   439 lines
```

`summary.json` for the tiny runs: one-id = `hostCalls: 52, asks: 0, report: {v:1,e:0}`;
empty = `hostCalls: 51, asks: 0, report: {v:0,e:0}`; unknown id = `hostCalls: 51, v:0`.

The whole investigation is scripted in the new helper (offline, no network, Python 3 stdlib + `node`
only); it writes only into a temp/`--work` directory:

```sh
python3 -B vm/field_ids_probe.py            # checks  (exit 0, 9 PASS)
python3 -B vm/field_ids_probe.py hash       # hash matrix (exit 0, 2 PASS, ~0.6 s)
python3 -B vm/field_ids_probe.py sweep      # 158 single-id runs (exit 0, ~10 s)
python3 -B vm/field_ids_probe.py patch      # memory-patch demo (exit 0, 5 PASS)
python3 -B vm/field_ids_probe.py all        # everything above (exit 0, 17 PASS, ~11 s)
```

---

## Evidence chain

### 1. The IDs exist in memory at init, with an empty field list (E0)

Run with an **empty** `--field-ids` list (`$T/empty`, `report` is `{"c":"testchal","v":{},"e":[]}`) and
count UTF-16LE occurrences in `mem-after-run.bin` (2,031,616 bytes):

```text
empty-run memory: 157/158 ids present as UTF-16; missing=['07070707']
```

- All 157 real IDs (`data/strings-by-category.json` → `field_id`, 158 incl. `07070707`) are present
  as UTF-16 strings in wasm memory **even when nothing was requested**.
- The 158th string `07070707` is absent from the empty run; it appears in memory only when requested
  (the 158-ID full run requests it and its UTF-16 text is found at `0xc6b20`), produces `v:{}` when
  requested alone, and never appears in the report (`07070707` not in the full report text). It is
  not a reportable field (purpose unknown, E2).

Snapshotting memory after each host call (instrumented copy, `PROBE_SNAP_CALLS`) gives the init
timeline for the empty run (counts are of the 158 IDs present as UTF-16):

| host call | ids in memory | new since previous snapshot |
|---|---|---|
| 17–19 | 0 | — |
| 20 | 5 | 5 |
| 21 (`X_GET_B`) | 153 | +148 |
| 22 | 154 | +`85f41fd3` |
| 23 | 154 | — |
| 24 | 156 | +`8fa6928a`, +`fa8592e5` |
| 25 (`X_LIST`) | 157 | +`fdcac51e` |
| 28–50 | 157 | — |

`X_LIST` (call 25 in the empty run) is the host call that turns the requested JS ID array into wasm
strings; in the one-ID trace (`--trace`), call 25 is `X_LIST` (`a: <arr 1>`) and call 26 is `X_TRY`
(`a: <arr 1>`). By the call-25 snapshot all 157 labels are already in memory. **Init-time creation of
the labels precedes any use of the request list.**

The generated string object for `cc47b9ac` (empty run) is a normal T_STRING at `ptr=0xbb1d0`
(data at `0xbb1e0`): header u32s `len=8, self=0xbb1d0, cache=0, hash=0x135f456f` — the same header
recorded for it in `data/string-objects.json` (`ptr=0xbb1d0, len=8, cache=0, hash=325010799`).

### 2. Names are not interchangeable with IDs (E0)

- `internal_field_name` (103 strings): **72** are present in the empty-run memory, **31** are not.
- Requesting `cc47b9ac` alone makes exactly `host_name` appear (73/103); `host_name` is absent in the
  empty run and absent with any other ID (checked over all 158 single-ID runs, see §3).
- At the call-25 snapshot of the empty run the code has 157/157 IDs in memory while only 72 of the
  103 internal names are present. IDs are not produced at run time by hashing those name strings.

The 31 names absent in the empty run are precisely the ones the single-ID sweep brings in (§3):
`servers, host_name, chrome, kept_id, machine_id, serial_id, volume_id, client, server_core, OEM,
tpm_ek_id, system_id, uefi, smbios_id, board_id, user_id, rdp, workplace, tpm_srk_id, absent, domain,
nosync, nt5ds, sqm_id, profile_id, tenant_id, msix, msix_store, squirrel, zoneinfo/, fonts_id`.

### 3. Single-ID sweep: 27 IDs ↔ 31 internal names, 50 non-empty values (E0)

`python3 -B vm/field_ids_probe.py sweep` runs the VM once per ID (158 runs, ~9–13 s; results also
written to `$T/sweep-results.json`). It compares memory against the empty-run baseline. 27 IDs
materialise one or more of the 31 otherwise-absent internal names; the union covers all 31:

| ID | new internal names | ID | new internal names |
|---|---|---|---|
| `cc47b9ac` | `host_name` | `589cae71` | `workplace` |
| `300d5d89` | `fonts_id` | `d4d39952` | `tpm_srk_id` |
| `e1187106` | `servers` | `1d7b5c00` | `absent` |
| `b0b3de8d` | `servers` | `b2b07fcd` | `domain`, `nosync`, `nt5ds` |
| `596cae42` | `chrome` | `054a4e62` | `sqm_id` |
| `5237b699` | `kept_id` | `fa65fe59` | `profile_id` |
| `703e0296` | `machine_id` | `31833f7b` | `tenant_id` |
| `e1367d21` | `serial_id` | `b77bc7b5` | `msix`, `msix_store`, `squirrel` |
| `ac03ec89` | `volume_id` | `54c9f9a2` | `zoneinfo/` |
| `0738869a` | `client`, `server_core` | `e37e64ab` | `OEM` |
| `9717e2b2` | `tpm_ek_id` | `28ffb772` | `system_id` |
| `e18e6625` | `uefi` | `f9fca09c` | `smbios_id` |
| `71c9a5ba` | `board_id` | `de6219b6` | `user_id` |
| `0e5e2770` | `rdp` | | |

Other sweep numbers: 50 IDs give a **non-empty `v`** (e.g. `1d7b5c00` →
`["running","passive","unwatched"]`, `300d5d89` → `8ecae0cc…c6e7c`, `17e684f0` → `true`); 129 distinct
report texts across the 158 runs. `5237b699` materialises `kept_id` but still reports `v:{}`.

Note: requesting `06376ba9` alone makes the VM write **invalid JSON** —
`{"c":"testchal","v":{"06376ba9":[undefined,undefined]},"e":[]}` (literal `undefined`). The baseline
158-ID report is likewise not strict JSON for this reason (`"596cae42":"undefined/undefined"` is a
string and is fine; it is the `undefined` array element that is not). The probe treats report parsing
tolerantly for this ID. We did not change the host.

### 4. No plain/binary form of any ID in the payload before execution (E0)

For every ID (excluding `07070707`) the probe searches as ASCII, UTF-16LE, u32 LE and u32 BE in:
`payload/out-20/program.wasm`, `payload/out-20/container.plain.bin`, and the run's
`mem-after-unpack.bin` / `mem-after-enter0.bin`. **0 hits.** (The unpack step decrypts the bytecode;
`mem-after-enter0.bin` is memory right after the program's zero-arg entry call, before any grant is
read — still 0.) So the IDs are not stored as plain text or plain 32-bit values anywhere the scan
covers; they are encoded/obfuscated in the bytecode and decoded at init (encoding details not
recovered, E2).

### 5. Patching the materialised label changes the mapping (E1)

`python3 -B vm/field_ids_probe.py patch` copies `vm/hackthropic_vm.mjs` into the temp dir, injects a
hook after `fn(a, b, t, rawN);` in the `hostAct` bridge that rewrites UTF-16 occurrences of a given
string in wasm memory at a chosen host call (`PROBE_PATCHES="call:from:to;…"`), and points the copy's
`payload/` symlink at the real `payload/`. The repo host is untouched. Literal results:

| case | patch | request | `v` |
|---|---|---|---|
| 0 | none | `cc47b9ac` | `{"cc47b9ac":"host_name"}` |
| 1 | call 23: `cc47b9ac`→`deadbeef` (count 1, the init-generated label) | `cc47b9ac` | `{}` |
| 2 | call 25 (after `X_LIST`): `cc47b9ac`→`deadbeef` (count 2: generated + requested copies) | `cc47b9ac` | `{}` |
| 3 | call 23: `cc47b9ac`→`deadbeef` | `deadbeef` | `{}` |
| 4 | call 25: `cc47b9ac`→`deadbeef` | `deadbeef` | `{}` |

Reading: the mapping is attached to the **pre-existing materialised label string**, not to a
computation from a name at lookup time. Even rewriting *both* copies (generated label and requested
copy) to the same 8-hex text `deadbeef` (case 2) gives `v:{}` — consistent with an init-built lookup
keyed by a string hash (content hash of the requested string recomputed at lookup) rather than a bare
byte compare of those two objects. The precise compare/hash path inside the wasm is not decoded (E2).

### 6. Hash and encoding candidates fail on both known pairs and on every T_STRING header (E0)

`python3 -B vm/field_ids_probe.py hash` (0.56 s) tests, for each of 5 byte flavors (`utf8`, `lower`,
`upper`, `utf16le`, `utf16be`):

- 32-bit hashes: `fnv1a32`, `fnv1_32`, `djb2`, `djb2x`, `sdbm`, `java` (31), `adler32`, `crc32`,
  `murmur3_32` with seeds 0, 1, 42;
- digest hashes (`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `blake2b`, `blake2s`,
  `sha3_256`, `sha3_512`), reading **every** 4-byte window in both LE and BE order.

Targets and results:

```text
host_name -> cc47b9ac: targets le=0xcc47b9ac be=0xcc47b9ac
fonts_id  -> 300d5d89: targets le=0x300d5d89 be=0x300d5d89
hits: 0 []
crc32('host_name')= 0x806ef964  crc32('fonts_id')= 0xd07e712c
md5('host_name').hex()= de2cd101441c0d4f2724bf52cc7047be
sha256('host_name').hex()= a3381633d4314e0317368e170ae0ca71fc05143494ab60656b911965187d285a
```

The same candidate set (per string: 11 32-bit hashes + 10 digest hashes × 10-16 4-byte windows ×
2 endian orders = 211 values, × 5 byte flavors) is then compared against the T_STRING header hash at
offset `+12` for all 1,485 string objects in `data/string-objects.json` (distinct strings: 1,485):
**0 hits**.

```text
header: 'cc47b9ac'   ptr=0xbb1d0 len=8 cache=0 hash=0x135f456f
header: '4c296129'   ptr=0xb9d88 len=8 cache=0 hash=0xa0f28fd1
header: '65ae4620'   ptr=0xb9de0 len=8 cache=0 hash=0x70fa3b67
header: 'b0b3de8d'   ptr=0xbb228 len=8 cache=0 hash=0x7b132b37
header: 'host_name'  ptr=0xd57c8 len=9 cache=0 hash=0x104dc49f
header: 'fonts_id'   ptr=0x11a1b0 len=8 cache=0 hash=0x211e1d03
```

The `+12` hash is deterministic across runs and identical for the generated and requested copies of
the same text (both `0x135f456f` for `cc47b9ac`), but it is **not** any of the common hashes above.

---

## Conclusion

1. **At run time the field IDs are embedded constants, not derived values.** All 157 real IDs are
   created in wasm memory as T_STRING objects during program initialisation (calls 20–25, empty-list
   run): 154 exist at call 23, before `X_LIST` at call 25 turns the requested IDs into wasm strings,
   and all 157 exist with an empty request list. The request is matched against those labels; the
   matched label's field computation then runs and may materialise the corresponding internal name
   (e.g. `host_name` only for `cc47b9ac`).
2. **No hash/encoding formula `id = f(internal_name)` was found** with a broad, scripted candidate
   set (11 32-bit hashes + 10 digest hashes read at all 100 4-byte windows in both endian orders,
   over 5 byte encodings) on the 2 known pairs, nor for the +12 T_STRING header hash across all 1,485
   strings.
3. **An offline author-side derivation is not excluded (E2).** The labels may have been generated
   offline by a hash/transform we did not try (e.g. keyed/salted, non-4-byte-aligned, 64-bit, or with
   a secret input), then embedded in the bytecode as opaque 8-hex strings. The payload cannot
   distinguish that from arbitrary author-chosen bytes; nothing in the VM computes an ID from a name.
4. **Encoding of the embedded constants is unknown (E2).** No ID appears as ASCII, UTF-16 or a 32-bit
   integer in `program.wasm`, `container.plain.bin`, `mem-after-unpack.bin` or `mem-after-enter0.bin`.

### Confidence

| Claim | Tag |
|---|---|
| 157/158 IDs present in wasm memory with an empty field list, by host call 25; `07070707` only when requested | **E0** |
| `host_name` appears only when `cc47b9ac` is requested; 27 IDs ↔ 31 internal names; 50 IDs give non-empty `v`; 129 distinct report texts | **E0** |
| 0 hits for the ID string/u32 forms in wasm, container plaintext, unpacked and post-enter memory | **E0** |
| Rewriting the materialised label (or requesting the rewritten label) breaks the mapping → match is against the materialised string | **E1** |
| No runtime formula from internal name to ID exists in this payload | **E0** (init-time creation precedes request processing; 31 names absent while 157 IDs present) |
| No common hash explains the ID values or the +12 header hash | **E0** (negative scan over the stated candidate set only) |
| Whether the IDs were derived offline by the author (e.g. an untried/salted transform) | **E2 open** |
| How the constants are encoded in the bytecode, how the lookup hash is computed, what `07070707` is for | **E2 open** |

---

## Open items

- **Author-side offline derivation.** Only an untried transform on the name could link an ID to an
  internal name; impossible to confirm from the payload alone. (A candidate path for future work:
  decode the bytecode constants that become the 157 labels — if they are stored as literal 8-hex
  text inside the decoded bytecode, that would show embedding; the current binary scans only cover
  the pre-run wasm/container memory, not the decoded instruction stream.)
- **String header hash at `+12`.** Deterministic, 32-bit, not in the tested family; algorithm unknown.
  It is the natural candidate for the key used in label lookup.
- **`07070707`.** In `field-ids.txt` and the `field_id` string category, never materialised unless
  requested, never reported; likely a sentinel/artifact (unverified).
- **Was any label shared between IDs?** In the sweep, `e1187106` and `b0b3de8d` both bring in
  `servers`; `0738869a` brings two names; `b2b07fcd` and `b77bc7b5` bring three each. Whether this is
  shared computation or shared labels is not resolved.

---

## Proposed wording for the top-level README (not edited here)

README §8 currently lists *"exact string-derivation formula for the 8-hex field IDs"* among the
unsolved items. Suggested replacement for that clause:

> the origin of the 8-hex field IDs: they are opaque constants materialised at init, not computed
> from field names at run time — no common hash matches them; whether they were derived offline is
> open (`docs/07-field-ids/`)

README §6.4 currently says *"Those IDs are opaque labels — we do **not** know the exact hash that
turns a field's name into `1d7b5c00`, and we don't claim to."* Suggested replacement:

> Those IDs are opaque labels. The program materialises all 157 real IDs into memory during
> initialisation — even when no fields are requested — and matches requested IDs against those
> embedded strings (patching a label breaks the match), so no hash is computed from a field name at
> run time. No common hash of the internal names yields the IDs, and the +12 header hash of the
> string objects does not match a common hash either; whether the labels were derived offline is
> open — see `docs/07-field-ids/`.

---

## Files and hygiene

- New in this slice: `docs/07-field-ids/README.md` (this file) and `vm/field_ids_probe.py`
  (self-contained probe; `chmod +x`, ruff-clean; `python3 -B`, no network, writes only to temp/`--work`).
- Nothing else in the repo was modified; `SHA256SUMS`, `README.md`, `QA.md`, `GUIDANCE.md` are left
  to the parent integration.
- Instrumented VM copies and memory dumps lived only in a temp directory
  (`/private/var/folders/.../T/opencode/fid-probe/` on the development machine); the repo host
  `vm/hackthropic_vm.mjs` and the payload were never edited. No grant, secrets or external traffic
  were involved.
