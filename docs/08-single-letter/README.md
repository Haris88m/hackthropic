# 08 — Single-letter native `ask` commands

Scope: the 12 one-letter `ask` names `b`, `i`, `j`, `m`, `n`, `o`, `r`, `s`, `u`, `y`, `M`, `P` as executed by the offline VM harness. All findings are black-box/VM-side; the native addon itself is not part of the repo. Anything not proved by a controlled return value is marked **unverified**.

## Reproduction

Run from the repository root. Temp outputs go under the approved temp directory; existing repository files (`README.md`, `QA.md`, `GUIDANCE.md`, `SHA256SUMS`) are not touched.

```bash
TMP=/private/var/folders/90/980dr4y542d74_ww5f_lx3vc0000gn/T/opencode/umber-repro
mkdir -p "$TMP"
node vm/hackthropic_vm.mjs --out "$TMP/s3" --system 3 --trace   # exit 0, darwin
node vm/hackthropic_vm.mjs --out "$TMP/s4" --system 4 --trace   # exit 0, win32
node vm/hackthropic_vm.mjs --out "$TMP/s5" --system 5 --trace   # exit 0, linux
node vm/hackthropic_vm.mjs --out "$TMP/s0" --system 0 --trace   # exit 0, unsupported (throws hostRaise)
```

Observed baseline summary (all node runs exit 0; `return-run.bin` = 8291 bytes on supported systems):

| system | platform | asks | report `v` | report `e` | hostCalls | notes |
|---:|---|---:|---:|---:|---:|---|
| 0,1,2,6,7,8 | unsupported | 0 | none | none | 20 | `entry threw: hostRaise`, no report |
| 3 | darwin | 61 | 10 | 49 | 243 | bare 12-letter calls: `j`,`b`,`m`,`P`; also non-12 bare `I`,`p` |
| 4 | win32 | 146 | 50 | 78 | 439 | all 12 bare calls executed |
| 5 | linux | 47 | 17 | 43 | 211 | bare 12-letter calls: `j`,`b`,`M`,`P`; also non-12 bare `I`,`d` |

`asks-observed.json` entries are `[name, arg]`; for these 12 the name is the bare letter. The VM's in-memory request strings are `letter\n<arg>` (`j\n`, `b\n~`, `n\n<pid>`, `M\n<pid>`, all others `letter\n`).

### Controlled-return methodology

A temporary copy of the VM (`umber-lab/vm_pin.mjs`, not committed) exposed `--pin <letter> --pin-type <value>` so one `ask` return could be replaced with `null`, string, number, boolean, array, Buffer, object, or hex Buffer. Each run was diffed against the same-system baseline (`v` additions/changes, deletions, `e` additions/removals). Typical invocation (exit 0 for every run):

```bash
LAB=/private/var/folders/90/980dr4y542d74_ww5f_lx3vc0000gn/T/opencode/umber-lab
node "$LAB/vm_pin.mjs" --out "$LAB/out" --system 4 --pin u --pin-type __buf_abc__
```

## Evidence table

| letter | platforms | observed args | return use | best reading | confidence |
|---|---|---|---|---|---|
| `b` | darwin, win32, linux | `~` | field `8e391068`; numeric transform of returned string/number; strings len>=8 or number clear error; `"12345678"`->578437696, `"00000001"`->72057594, `"a"*8`->0 | identifier/path-style probe (arg `~` hints home-dir expansion); exact native action unverified | low |
| `i` | win32 | `""` | fields `0f8c09dc`, `2a73b002`; first is integer ~`floor(len/12)` (len20->1, 32->2, 64->5, num42->3); second occasionally signed int (`"1234567890123456"`->-16067714), else absent | Windows length/count metric + optional numeric parse | low |
| `j` | darwin, win32, linux | `""` | field `a41716b4`; decimal digits packed little-endian per char up to 8 bytes (`"1234"`->67305985, `"12345678"`->578437695752307200, non-digit->0) | platform numeric/identifier token reduced to 64-bit | low |
| `m` | darwin, win32 | `""` | fields `275f79c4`, `47bb2f76` (darwin+win32) and `b1f9b890` (win32 only); lists of formatted `WxH`-like/collector strings using connector labels from memory | display/monitor enumeration (resolution/mode + connector type) | medium |
| `n` | win32 | `<pid>` | field `22972ea1`; baseline `"none"`; `[1,2,3]`/Buffer(`abc`)->`"other"`; `true` errors; other values stay `"none"` | categorical session/connection state enum (`none`/`other`) | low |
| `o` | win32 | `""` | field `2d647c9f` boolean; non-empty strings/numbers/string arrays -> `true`; `[]`, numeric arrays, Buffer, object -> `false`; `null`/`""`/booleans stay error | policy/capability predicate | medium |
| `r` | win32 | `""` | field `7b00de5c`; requires string len>=4; first 4 decimal digits packed little-endian (`"1234"`->67305985, `"12345678"`->67305985); non-digit->0; len<4 error | 4-digit numeric token parser into 32-bit | low |
| `s` | win32 (darwin field populated by prefixed `s|` specs) | `""` | field `ac03ec89`; 64-hex digest; input normalization matches `u` (Buffer/array/digit-string bytes); exact hash domain/formula unverified | storage volume identifier, likely `volume_id`, normalized bytes hashed | medium |
| `u` | win32 | `""` | field `de6219b6`; `sha256("app-report-id/v1:user_id:" + lowerhex(normalized bytes))`; Buffer(`abc`)->`1e417c1a…`; `[1,2,3]`->`379b124c…` | user identifier (`user_id`) normalized to bytes and hashed | high |
| `y` | win32 | `""` | field `0f62b19b`; 32-bit little-endian packing of up to 4 decimal digits (`"1234"`->67305985, `"10000000"`->1); non-digit/short/array/Buffer/object/number->0 | 4-digit numeric token parse into 32-bit | low |
| `M` | win32, linux | `<pid>` | field `d0c98dcf` list; any non-null return clears error and yields `[]` | per-PID loaded module/library list (macOS sibling `M|_dyld_get_image_name` in memory/README) | medium |
| `P` | darwin, win32, linux | `""` | field `fa8592e5` list; any non-null return clears error and yields `[]` | process/table list enumeration | low |

TSV copy: [`data/ask-letters.tsv`](../../data/ask-letters.tsv).

## Details that support the table

### Platform dispatch

- The VM selects platform paths from `app.system`: 3 = darwin, 4 = Windows, 5 = Linux; 0,1,2,6,7,8 are unsupported and throw `hostRaise` during entry (after 20 host calls).
- On Windows all 12 bare letters execute: `j` idx 7, `b` 8, `n` 16, `s` 23, `m` 25, `u` 40, `r` 130, `o` 131, `y` 132, `i` 137, `M` 140, `P` 143.
- On macOS only `j` (idx 9), `b` (10), `m` (30), `P` (59) execute as bare one-letter asks; other macOS data comes from prefixed specs (`i|...`, `o|...`, `s|...`, etc.). This reconciles `data/ask-legend.md` line 59: that line counts the 12 single-letter *families* present in the wasm, not 12 bare Windows-style calls on macOS.
- On Linux only `j` (8), `b` (9), `M` (42), `P` (44) execute bare.
- The `n` and `M` second argument is the decimal `process.pid` (e.g. `13148` in the run); `b` receives `~`; all other bare letters receive `""`.

### Exact/candidate return consumption

- `u` (solved): normalization turns each digit in a string into a byte value 0–9 (`"1"`→`01`, `"12"`→`0102`, `"1234"`→`01020304`, `"010203"`→`000100020003`), numeric array elements into bytes (`[1,2,3]`→`010203`), and Buffer bytes directly (`abc`→`616263`). Output = lowercase hex of those bytes. The field is `sha256("app-report-id/v1:user_id:" + hexbytes)`; checks: `616263`→`1e417c1a3eb5771ae16ce023f531df221bd72664bc95cee4e9286f8046736e90`, `010203`→`379b124c4cfd7e00213fe3bd04ce474307578f27b3a73bc2a3963e844ec4a76d`, `01`→`b762997b7d2d4b411ea0ca1674e2f9c730dd4062fd19e66a57759bdf9c315695`. Non-digit string/number inputs clear the error but emit no value. Memory confirms `u\n` sits next to `user_id`.
- `s` (partially solved): same input normalization and 64-hex output as `u` (`Buffer("abc")`→`5812b678…`; `"1"` and Buffer(`01`) collide as they do for `u`). Memory places `s\n` next to `volume_id` after the disk-related fields. However `sha256("app-report-id/v1:volume_id:" + normalized)` and related labels/templates did not match, so the exact digest domain/encoding remains **unverified**.
- `m` (shape solved, native schema open): Windows `m` fills three list fields (`275f79c4`, `b1f9b890`, `47bb2f76`); macOS fills two (`275f79c4`, `47bb2f76`). Returned strings look like `WxH:…` records; e.g. on Windows 64×`"a"` gives `b1f9b890=["vga"]` and `47bb2f76=["NaNxNaN:0:0:e","NaNxNaN:0:0:e"]`; `num42` gives `["vga"]`. The VM also holds the connector table `vga other other other dvi hdmi internal … displayport … virtual usb …`, supporting display/monitor enumeration. Exact expected return structure (array of objects/monitor entries) is **unverified**.
- `j`/`r`/`y` (parser behavior observed): each consumes a decimal-digit string by packing each digit as a byte in little-endian order. `r` and `y` are 32-bit (first four digits), `j` extends to eight bytes (`"12345678"`→578437695752307200 due to JS number rounding of `0x0807060504030200`). `r` requires length ≥4; `y` maps short strings/non-digits to 0; `j` errors on `null`/`""`. Native source of the digit string is **unverified**.
- `b` (consumer observed, formula open): requires strings of length ≥8 (or number), clears error and produces a 32-bit-ish numeric field `8e391068`. Repeated-digit tests scale linearly (`"1"*8`→72340173, `"2"*8`→144680346, `"9"*8`→651061556); with 8-char strings only the last four characters materially contribute (`00000001`→72057594, `00000100`→1100, `00001000`→4), while `"a"*8`/`"0"*8`→0. This is not the same transform as `j`/`r`/`y`; exact formula/native meaning **unverified** (arg `~` is the only hint of home/path usage).
- `o` (predicate shape observed): `"abc"`, 64×`"a"`, numeric 1/42, `["a","b"]`, `["a","b","c"]` → `true`; `[]`, `[1,2,3]`, Buffer(`abc`), `{x:1}` → `false`; `null`, `""`, `true`, `false` leave error. Native check unverified.
- `n` (enum behavior observed): baseline on Windows is `"none"`; return `[1,2,3]` or Buffer(`abc`) produces `"other"`; `true` errors; other tested values leave `"none"`.
- `i` (numeric shape observed): first field `0f8c09dc` follows `floor(len/12)` for strings/arrays and `floor(n/12)` for numbers in tested cases (0 for len<12; 1 at len20; 2 at len32; 3 at 42; 5 at len64); second field `2a73b002` appears only for a 16-digit string as `-16067714` in tests. Native meaning **unverified**.
- `M`/`P` (list collectors): any non-null pinned return clears the field's error and yields `[]`; `null` leaves it in `e`. `M` takes a pid and its macOS counterpart is the dyld image list, so per-PID module/image enumeration is the best reading; `P` is a no-arg list enumeration, best guess process/table list (**unverified**).

## Caveats

- `data/field-map.tsv` lists some single-letter fields as `<absent>` because the original sentinel-stub `auto` mode returns `null` for `b,j,m,n,u,y,M,P` and `""` for `i,s,r,o`; controlled pinning is what cleared those errors and exposed the consumers above.
- The native addon is not present, so all "best reading" labels for `b`, `i`, `j`, `r`, `y`, and `P` are inferred from VM consumption and arguments, not from native code. Confidence labels reflect that.
- Platform differences: macOS has a baseline value for `ac03ec89` (a 64-hex hash, `9dd629e1…`) even though bare `s` is not called; it is populated by prefixed sysctl specs. Linux baseline has `275f79c4=[]`, `b1f9b890=[]` and calls neither bare `m` nor `i/n/o/r/s/u/y`.
