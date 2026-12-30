# Watchlist cracking log

Every line is a real attempt with its real result. Written before/while the attempts ran, kept
even when it failed (especially then).

Legend: ✓ = match, ✗ = no match. "shape gate" was applied only as an extra check on hits, not
as a filter (we tested the full candidate).

## Before the recipe was known (all ✗)

- Raw SHA-256 of decoded strings, tokens, UTF-16 strings, +8 strings, dict words (`/usr/share/dict/words`, 235,976 words), hand-built tool list (~4,729 candidate names with case + extensions `.exe .dll .sys .app …`), salts in ascii and hex with separators — **0 matches** (the original repo's 14,024+ candidate run was part of this).
- All salts × all ports 0–65535 → 0 (salt/format/service wrappers tried later too).

## After the recipe (`sha256(salt + "^name$")` + byte-8 XOR) was found

- Port candidate format confirmed from VM trace: `01002652dfa8fb6d^8080$` → digest `8baffc26…89d3`.
- Seed hits found by probing common tool names: **✓ frida, clash, surge, charles, parsec, todesk, adb** (all `tools`, lowercase).
- All integers 0–65535 with `ports` salt (plain, hex, uppercase hex, 0x, zero-padded 4/5/8) → 0.
- All integers 0–65535 against all 3 salts → 0. Integers 0–2,000,000 with ports salt → 0.
- Byte-swapped variants / nibble-swap / reversed-digest transforms of all port digits → 0.
- Ports with wrappers: `{salt}^{n}$`, `{salt}^{n}`, `{salt}{n}$`, `^{n}${salt}`, `({n})`, `"{n}"`, separators `: | / - . , \0 \n \t space` → 0.
- Ports with protocol/locality forms: `n/tcp`, `tcp/n`, `:n`, `127.0.0.1:n`, `localhost:n`, `0.0.0.0:n`, `port:n`, `PORT n` → 0.
- `/etc/services` names and `port/proto` tokens (29,603 candidates) → 0.
- English dictionary (235,976 words × {as-is, lower, upper, capitalize} × 13 extensions × 3 salts) → 0.
- Homebrew formula names (8,814) + cask names (7,980, incl `.app` stripped, lower) → 3 hits (parsec, charles, surge — all already known).
- Chocolatey package ids (1,406 unique pulled) → +1 (adb).
- Curated "tools" list (371 proxy/remote/RE/adb/VM tool names × 21,050 case/extension variants) → 7 total (the seven above).
- AI-agent names (5,768 variants of claude/codex/cursor/copilot/… ) → 0.
- VM guest-agent names (1,398 variants of vmtoolsd/VBoxGuest/QEMU-GA/… ) → 0.
- User-agent-ish tokens (curl, python-requests, okhttp, axios, …) → 0.

## Shape gate observations

- All 7 cracked names pass the `tools` gate; traced port decisions (8080 ✓, 8001 ✓, 4444 ✓, 12345 ✓, 53764 ✓ ; 1234 ✗, 8000 ✗, 8081 ✗, 9999 ✗) match the reconstructed gate rule exactly.

## Still to try

- Launchd label patterns for `agents` (`com.<vendor>.<daemon>`, `<name>.plist`, …).
- Wider remote-access/proxy/jailbreak/instrumentation corpora (awesome-lists, package registries, vendor spellings with brand casing like `AnyDesk`, `TeamViewer`).
- Windows service names and driver names as `tools` candidates.
- Scan of locally installed package lists (npm/PyPI/Go/Cargo names) if available.

## Attempt 2 — big public corpora (all ✗ except the seven already known)

Fetched and parsed (to temp, not committed): awesome-tunneling, awesome-pentest,
awesome-malware-analysis, awesome-selfhosted, awesome-reversing, awesome-sysadmin,
awesome-macOS, awesome-python, awesome-nodejs, Wikipedia "Comparison of remote desktop software"
and "List of remote desktop software" — ~411k extracted name tokens (both original and
lowercased).

- All extracted names × all 3 categories → **0 new hits** (only adb/charles/clash/frida/parsec/
  surge reappeared from the known seven).
- launchd-style patterns for `agents` (`com.<name>`, `<name>.plist`, `com.<name>.plist`) over
  22,665 lowercased tokens → **0 hits**.
- Ports as decimal integers 0 – 10,000,000 → **0 hits**.

Status after attempt 2: still **7 / 183** (frida, clash, surge, charles, parsec, todesk, adb).

## Attempt 3 — repo-derived + local + public corpora (~37.7M checks, 0 new hits)

See [`ATTEMPT-3.md`](ATTEMPT-3.md) for the full record (candidate counts, commands, results).
Status after attempt 3: still **7 / 183** (frida, clash, surge, charles, parsec, todesk, adb).

## Attempt 4 — ports solved by structure, not guessing (27/27)

Rather than brute-forcing more integers, compared the 27 `ports` rows with digests of decimal
strings: for each row there is an n whose `sha256(ports_salt + "^n$")` matches the row's first 8
bytes. The remaining bytes XOR the digest to a printable **label** (`22→ssh`, `7890→clash`,
`9222→devtools`, …). All 27 rows = digest(port) with mask = label. No guessing involved.
- Result: **27 rows decoded** (`data/watchlist-ports-labels.tsv`); verified in
  `vm/watchlist.py --self-test` ("27 ports rows decode to their labels").
- Status after this: **34 / 183 decoded** (7 tool names + 27 port labels); 149 open
  (139 tools names + 10 agents).
