# 09 — The `device_check_token` request and the X-Wing HPKE seal

This folder documents the last step before the encrypted VM report leaves the client:
the HTTP exchange with `POST /api/organizations/{org}/device_check_token`, and the
HPKE sealing path that lets the VM attach a recipient-encrypted blob to its final
submission.

Two implementation artifacts accompany this note:

- `vm/finch_wrap.py` — pure-Python ML-KEM-768 + X-Wing + RFC 9180 HPKE Base
  `wrap()` / `unwrap()` with a deterministic `--self-test`.
- The exact 20.3155.1 wrapper/worker excerpts and the 19.39161.4 `BR-embedded.wasm`
  binary that the regression vectors were extracted from (fetched read-only into the
  approved temp directory, never committed).

No requests were sent to Anthropic while producing this note or `vm/finch_wrap.py`.

## Evidence labels

| Label | Meaning |
|---|---|
| **E1** | Directly read in the 20.3155.1 `wrapper.js` / `worker-extract.txt` excerpts, or directly reproduced against a shipped artifact (notably `BR-embedded.wasm`). |
| **E2** | Inferred, not directly observed for 20.3155.1: same-position helper equivalence to 19.39161.4, or secondary live-capture notes with no raw sample in the repo. |
| **Unverified** | No real 20.3155.1 response/session was available, or the program/worker choice is not visible statically. |

`BR-embedded.wasm` is the X-Wing wasm extracted from the **19.39161.4** worker
(41,057 B, SHA-256 `669123395e482493d3a0580afe20e984fe68b56943bfb0199470229b632c020c`).
The 20.3155.1 worker extract shows the equivalent `ece` wrapper and an embedded data-URL
`nD`, but the 20.3155.1 wasm bytes were not extracted or compared in the upstream
repository. Cross-version byte identity is therefore **not proven** (E2 for shape,
unverified for exact bytes).

## 1. Endpoint and request

### 1.1 Fetch call (20.3155.1, E1)

```
POST ${baseUrl}/api/organizations/${encodeURIComponent(orgUuid)}/device_check_token
```

| Property | Value |
|---|---|
| Method | `POST` |
| Base URL | `t.qRn()` — 19.39161.4 equivalent is `jOn` = current 1p window URL/origin (production `https://claude.ai`); body for 20.3155.1 helper is **E2** |
| Fetch | `r.net.fetch` (Electron network stack) |
| `redirect` | `"error"` |
| Timeout | `AbortSignal.timeout(15000)` (15 s) |
| Body | `JSON.stringify({ sync: { p: 4, f: 3010, ...fields } })` |
| Status required on first response | exactly HTTP `200`; final `a: 2` accepts any `.ok` (2xx, including `204` with no body) |

### 1.2 Headers

| Header | Value | Evidence |
|---|---|---|
| `content-type` | `application/json` | E1 (`wrapper.js`) |
| `X-Expected-Account` | account UUID when truthy (`...t.sG(e)`) | E1 that the call is made; E2 that the helper body is `{"X-Expected-Account": accountUuid}` (19.39161.4 `yH = uYs`) |
| `anthropic-device-id` | `t.URn(d)` when `d = await t.Npn()` is truthy | E1 that the conditional call is made; E2 for 19.39161.4 equivalents (`Npn` ↔ `$nn = ahn`, which reads the `anthropic-device-id` cookie from the `claude.ai` URL; `URn` ↔ `fWe`, which strips non-printable-ASCII, trims, and uses `"invalid"` if empty) |
| `Authorization` | none set explicitly | E1 (no header in wrapper); whether Electron's network session attaches cookies implicitly is outside the wrapper code |

No `cache` or `credentials` option is set on this fetch.

### 1.3 Local constants (20.3155.1, E1)

| Name | Value | Use |
|---|---|---|
| `R` (`sync.p`) | `4` | constant in every `sync` payload |
| `C` (`sync.f`) | `3010` | constant except `a: 1` grant, where it is overwritten with `undefined` and dropped by `JSON.stringify` |
| Mode codes (`z`) | `sign_in: 2`, `launch: 4`, `grant: 5` | first-response `m` check and final `sync.m` |
| `N` | `15000` | fetch timeout in ms |
| `j` | `16` | max membership hashes in `s` |
| `M` | `86400000` | 24 h launch throttle window |
| `P` | `10000` | wrapper timeout used around some helper operations |
| `F` | `"d39"` | hardware-key proof field id |
| `G` | `33` | byte index of P-256 uncompressed-point marker in `grant` |
| `K` | `/^[\w-]{1623}$/` | valid `next` token shape |
| `I` | `"umber-finch"` | store/throttle key name |
| `L` | `"umber-finch-p384"` | key name tried first for hardware proof, then `"umber-finch"` |

### 1.4 `sync` body variants

All four variants are wrapped as `{"sync":{...}}`. Property order below is the order
emitted by the wrapper before serialization.

| Action | When | Exact fields (aside from `p:4`, `f:3010`) | Canonical body |
|---|---|---|---|
| `a: 1`, normal | first POST for `launch` or `sign_in` | `{a:1}` | `{"sync":{"p":4,"f":3010,"a":1}}` |
| `a: 1`, grant | first POST for `grant` mode (`s` non-empty) | `{a:1,m:5,f:undefined}` → `f` dropped | `{"sync":{"p":4,"a":1,"m":5}}` |
| `a: 3` | interaction round, only when `u` includes `1` and `5`, response has `g`, and `v` includes `d39` | `{a:3,c:challenge,w:workerOutput}` | `{"sync":{"p":4,"f":3010,"a":3,"c":"<challenge>","w":"<worker output>"}}` |
| `a: 2`, final | final submission after data collection and worker | `{a:2,m:<mode>,c:challenge,r:H,...P,e:errors,k:[key]|[],w:interaction?,t:[d1,d2]}` | see below |

Field notes (20.3155.1, E1):

- `a`: action/step number (`1`, `2`, `3`).
- `m`: mode code `2 | 4 | 5`; in grant mode the first response must also have
  `m === 5` or the flow returns.
- `c`: the challenge string returned in the first response (`q.c`).
- `r`: `H = JSON.stringify({...x, h: B, b: undefined})`, where:
  - `x` is the collected `facts` object, with `t` added as the membership hash array;
  - `t` is `s` = up to 16 lowercase hex SHA-256 values of `"s3:" + membershipId`
    for grant mode (omitted by JSON serialization when `s` is `undefined` in
    non-grant mode);
  - `h` is `B = sha256(P.n).hex` — SHA-256 of the **base64url worker-output string**,
    not of its decoded bytes — when a worker output `P.n` exists; omitted if not;
  - `b: undefined` is always dropped by `JSON.stringify`.
- `...P`: either `{n: "<worker output base64url>"}` on worker success or `{q: <errorCode>}`
  on failure. `q` is one of `1` (locked / missing grant), `4` (memory),
  `2` (other handler error), `5` (worker timeout), or `0` (other/unknown).
- `e`: errors array returned by the field collector `S()` (may be `[]`).
- `k`: `[G.key]` when a hardware-key proof `G` was generated, otherwise `[]`.
- `w`: only present when the interaction flow produced a worker output `K`; otherwise
  omitted.
- `t`: `[I - b, Date.now() - I]`, where `b` is recorded before field collection `S()`,
  `I` is recorded after the worker call `$()`, and the second value is measured while
  assembling the final request object.

`P` values in the final request are **not** proven to be accepted by the live server
in all combinations (unverified).

### 1.5 Response schema and transform (20.3155.1, E1)

The response JSON is parsed with a Zod schema `q` (the first `a: 1` response must be
HTTP 200; malformed JSON/schema throws and is caught by the outer `.catch`, with no
retry).

| Field | Schema | Default / failure | Use |
|---|---|---|---|
| `c` | required string, `/^[\w-]{1,128}$/` | parse error | challenge, echoed in `c` |
| `v` | required array of strings, max 512 | parse error | requested field IDs; `v` is checked for `"d39"`, `"d129"`, etc. |
| `u` | array of numbers, optional | default `[]` | flags; only `1` and `5` are interpreted |
| `m` | number, optional | absent | mode code; grant mode requires `m === 5` |
| `g` | string, min 131 / max 4096, optional | invalid value becomes `undefined` via `.catch` | grant token (base64url) |
| `k` | string, optional | invalid value becomes `""` via `.catch` | `next` token (base64url); if absent (`undefined`), grant is kept only if decoded `g[33] === 0x04` |

Transform after parsing:

```
r = (k === undefined)
      ? Buffer.from(g ?? "", "base64url")[33] === 0x04
      : /^[\w-]{1623}$/.test(k)
out = { ...parsed, k, g: r ? g : undefined }
```

Meaning: with no `next` token, the grant is retained only when its 33rd byte is `0x04`
(the uncompressed P-256 point marker for the default grant path). If a `next` token is
present it must be valid 1623-character base64url; otherwise `g` is cleared. Note
that `k` itself remains the parsed string (`""` for an invalid present value).

Flags in `u`:

- `1`: enables the hardware-key proof branch when `v` also includes `"d39"`.
- `5`: enables the interaction branch (only with flag `1`, a non-empty `g`, and `c()`
  still true).

### 1.6 Grant and next-token byte layouts

`grant` and `next` are base64url strings.

**`grant = Buffer.from(e.grant, "base64url")`**:

| Range | Size | Meaning |
|---|---:|---|
| `[0:32]` | 32 B | AES-256-GCM key for the `umber-finch.bin` container (`Jde`/`Xse`) |
| `[32]` | 1 B | marker / selector byte (passed to the VM when there is no `next`; meaning unknown) |
| `[33:98]` | 65 B | default P-256 uncompressed recipient point (`0x04 || X || Y`), used by the VM `agree()` host helper, **not** by HPKE `wrap` |
| `[98:]` | variable | hex string split into 8-hex-character (4-byte) chunks and passed as the VM's first argument; a trailing partial group is dropped by `match(/.{8}/g)` |

If `next` is present:

**`next = Buffer.from(e.next, "base64url")`** (1217 B for the 1623-char regex):

| Range | Size | Meaning |
|---|---:|---|
| `[0]` | 1 B | marker byte (passed to the VM as `r[0]`; meaning unknown) |
| `[1:]` | 1216 B | X-Wing recipient public key: ML-KEM-768 `ek` (1184 B) followed by X25519 `pk` (32 B) |

With `next` absent, the VM's fourth argument `i` is the 65-byte P-256 point. The worker
still accepts the grant, but `wrap`/HPKE with that key fails the X-Wing 1216-byte
length check (19.39161.4 static inference, E2; no live sample).

### 1.7 Worker call and output layout

Worker request (20.3155.1 `wrapper.js`, E1):

```
t.W3.request("umberFinch", {
  file: await readFile(path.join(baseDir, "umber-finch.bin")),
  grant: g,
  next: k,
  challenge: c,
  app: { system: 4, pid: process.pid, given: { ...given, notice: D } }
})
```

The worker (`tce` in 20.3155.1, `uB` in 19.39161.4):

1. Decodes `grant` (`t`: 32-byte key + 98-byte header/argument area), decrypts the
   `umber-finch.bin` candidate blocks with `t[0:32]`, and parses descriptor + wasm.
2. Calls the VM program with arguments derived from `grant`/`next`:
   `(grantHexChunks, challenge, marker, recipientKey, env, app)` where `env` includes
   `wrap(plaintext, info)`, `agree(peer)`, `pad(key,iv,n)`, `random(n)`, and `app`
   includes `app.given`, `versions`, `notice`, and `ask(name, args)`.
3. `wrap(plaintext, info)` only records a closure `a = () => seal(recipientKey, plaintext, info)`;
   it does not encrypt immediately and returns `undefined`. If the VM calls `wrap`
   multiple times, **only the last call is kept**. Sealing runs after the VM returns.
4. The worker returns:

```
base64url( c[0:2] || (enc||ct if wrap was called) || c[2:] )
```

where `c` is the VM's output bytes, `enc` is 1120 B, and `ct` is
`len(plaintext) + 16` B (AES-256-GCM tag included). If `wrap` was never called, the
output is simply `c[0:2] || c[2:] = c`. The meaning and validation of `c[0:2]` are
unknown; the wrapper/worker do not interpret it. The worker does not verify or decrypt
the HPKE ciphertext — it has only the recipient public key, not the private key.

Timeout/error details (20.3155.1, E1): the VM `ask` deadline is
`Date.now() + 15000`; errors thrown by `ask` after the deadline propagate. Worker RPC
errors are mapped by `q` as listed in §1.4. The 19.39161.4 analysis also notes a 30 s
outer worker RPC timeout (`worker_timeout` → `q: 5`); E2 for 20.3155.1 exact timeout.

### 1.8 Flow summary and gates

The endpoint is only reached after the wrapper's repeated gate `c()` and account
checks pass:

- account UUID matches the current account; organization UUID is the current org;
- deployment type is `1p` (3p never sends);
- remote gate `4002574122` is on;
- compliance checks (not managed/customer-key restricted, etc.) pass and
  `telemetry.disableEssential` is false;
- `/api/account` memberships include the org, and every membership has
  `hipaa === "not_regulated"` and `customerKey` falsy;
- `launch` is throttled to one send per `sha256(accountUuid)` in a 24 h window
  (store `umber-finch`, written before the first POST); `sign_in` is not throttled;
  `grant` uses OAuth-success membership IDs and is not throttled by that store;
- grant mode requires at least one matching membership hash in `s`.

Flow: first `a: 1` → optional `a: 3` interaction rounds (only under flags `1` and `5`
with `d39`, using `umberFinchStep` and the helper flow; response `w` must base64-decode
to 258 bytes then 32 bytes in the two rounds) → final `a: 2`. The first response must
be HTTP 200 with a schema-valid body; the final response body is not parsed and any
`.ok` (2xx including 204) is treated as success. On final success with `P.n` present
and a d129 save callback (`k?.()`), the d129 key is stored in safeStorage under
`umber-finch-3`.

## 2. HPKE sealing path (X-Wing / RFC 9180 Base)

### 2.1 Cipher suite parameters (E1 from 19.39161.4 worker slices; E1 for 20.3155.1 wrapper call shape)

| Component | Value |
|---|---|
| HPKE mode | Base (`mode = 0x00`), no PSK, no sender key |
| KEM | X-Wing (ML-KEM-768 + X25519), id `25722` (`0x647a`) |
| KDF | HKDF-SHA256, id `1` (`0x0001`) |
| AEAD | AES-256-GCM, id `2` (`0x0002`), tag 16 B |
| `suite_id` | `"HPKE" || 0x647a || 0x0001 || 0x0002` = `48504b45647a00010002` |
| `info` | the second argument to VM `wrap(plaintext, info)`; empty if omitted |
| `aad` | empty |
| Nonce | `base_nonce` (sequence number starts at 0; only one seal per context) |
| Output | `enc` = 1120 B, `ct` = `AES-256-GCM` ciphertext with 16 B tag appended |

The default grant's 65-byte P-256 key is **not** this recipient key; X-Wing uses the
1216-byte key from `next[1:]`. There is no client-side decapsulation call in the
wrapper: `wrap` only seals to the server's public key.

### 2.2 X-Wing primitives

ML-KEM-768 is FIPS 203 final: `n=256`, `k=3`, `q=3329`, `eta1=eta2=2`, `du=10`,
`dv=4`; `G(d || 0x03)` for keygen; `ByteEncode`/`ByteDecode` LSB-first; matrix
`A[i][j] = SampleNTT(rho || j || i)`, transposed for K-PKE encryption; compression
rounds as in FIPS 203.

- **Keygen from 32-byte seed**:

  ```
  expanded = SHAKE256(seed, 96)
  d        = expanded[0:32]
  z        = expanded[32:64]
  sk_X     = expanded[64:96]

  ek, dk   = ML-KEM.KeyGen_internal(d, z)   # (rho,sigma) = G(d || 0x03)
  pk_X     = X25519_public(sk_X)
  pk       = ek || pk_X                     # 1184 + 32 = 1216 B
  ```

  The worker's 32-byte private key is the seed; `dk` is only used internally by
  decapsulation in `vm/finch_wrap.py`.

- **Encapsulation to 1216-byte `pk`**:

  ```
  eseed64  = random 64 bytes             # deterministic in tests: 00..3f
  m        = eseed64[0:32]
  esk_X    = eseed64[32:64]

  (ss_M, ct_M) = ML-KEM.Encaps_internal(ek, m)   # (K,r) = G(m || H(ek))
  ct_X         = X25519_public(esk_X)
  ss_X         = X25519(esk_X, pk_X)
  shared       = SHA3-256(ss_M || ss_X || ct_X || pk_X || 5c2e2f2f5e5c)
  enc          = ct_M || ct_X                      # 1088 + 32 = 1120 B
  ```

  The 6-byte combiner label is ASCII `\.//^\` (hex `5c2e2f2f5e5c`). The wasm vector
  proves the label is a **suffix** and the field order is
  `ss_M || ss_X || ct_X || pk_X || label` (E1 against `BR-embedded.wasm`).

- **Decapsulation from 32-byte seed** (used only by the library/self-test, not the
  wrapper):

  ```
  same SHAKE256(seed, 96) -> d, z, sk_X
  ML-KEM.KeyGen_internal(d, z) -> ek, dk
  ss_M = ML-KEM.Decaps_internal(dk, ct_M)   # rejection check uses z
  ss_X = X25519(sk_X, ct_X)
  shared = SHA3-256(ss_M || ss_X || ct_X || X25519_public(sk_X) || 5c2e2f2f5e5c)
  ```

  The worker's JS KEM wrapper also rejects an all-zero ML-KEM key part (first 1152 B)
  and an all-zero derived shared secret (E1 from extracted JS); `vm/finch_wrap.py`
  rejects wrong lengths, all-zero ML-KEM key part, and invalid ML-KEM coefficients.

### 2.3 HPKE Base key schedule (RFC 9180 §5.1)

```
LabeledExtract(salt, label, ikm) =
    HMAC-SHA256(key = salt,
                msg = "HPKE-v1" || suite_id || label || ikm)

LabeledExpand(prk, label, info, L) =
    HKDF-Expand(prk,
                info = I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info,
                L)

psk_id_hash     = LabeledExtract("", "psk_id_hash", "")
info_hash       = LabeledExtract("", "info_hash", info)
context         = 0x00 || psk_id_hash || info_hash        # mode_base = 0
secret          = LabeledExtract(shared_secret, "secret", "")
key             = LabeledExpand(secret, "key", context, 32)
base_nonce      = LabeledExpand(secret, "base_nonce", context, 12)
exporter_secret = LabeledExpand(secret, "exp", context, 32)

nonce = base_nonce XOR I2OSP(seq, 12), seq = 0 -> nonce = base_nonce
ct    = AES-256-GCM-Seal(key, nonce, aad = "", plaintext)  # tag appended
```

The `secret` extraction salt is the 32-byte X-Wing shared secret; labels are the ASCII
strings `psk_id_hash`, `info_hash`, `secret`, `key`, `base_nonce`, `exp` (all visible
in the worker's constant table). `vm/finch_wrap.py` returns `(enc, ct)` from `wrap`
and checks the GCM tag (and thus `info`) in `unwrap`.

### 2.4 Deterministic vector (E1 for KEM; regression cross-check for HPKE)

Extracted from `BR-embedded.wasm` (19.39161.4):

| Value | Result |
|---|---|
| `public_key()` with the wasm's zero 32-byte seed | 1216 B; SHA-256 `3bb0b003f553f49f38bab31546b7f4fdd323c74cbf4aaf97d9703ede4e83eff7` |
| `eseed` written at `io + 1216` | `000102...3f` (64 bytes) |
| `encapsulate()` output `enc` (1120 B) | SHA-256 `9af1af4978d964bd1fe7cead9ee6a72ecce1b06067c5911ac21db00dfbf0550c`; prefix `d3bd9e2384dde8d50ea7bfb3447a35cd...` |
| `ss` (32 B) | `8c4099544cc5c22005cdb04311c70e33b471b8f05e290f32f05fb1b089ee5294` |
| HPKE Base regression: `info = "umber-finch self-test info"`, `plaintext = {"selftest":true,"note":"offline"}` | `enc` same 1120 B; `ct` (50 B) = `c732d3f26dc079c0558b7245a373017cc6ee9bc60bba7cb7bea92bea122ca9f538eb639e3158e68db04e24c299ccd9927b68` (SHA-256 `9a9f4201596a48b2c4b86f790ca3c2de02f002ef2183cb02e61d99fff7cdf839`) |

The HPKE ciphertext was cross-checked against an independent Node `crypto`
HMAC/HKDF/AES-256-GCM implementation of the RFC 9180 schedule; it is a regression
vector, not a captured wire sample. The wasm `enc`/`ss` vector is embedded in
`vm/finch_wrap.py` and checked on every `--self-test`.

## 3. `vm/finch_wrap.py`

New, self-contained helper (no network, system Python 3.9.6 + `cryptography` 51.0.1
for X25519 and AES-GCM; ML-KEM-768 is pure Python):

| Function | Input → output |
|---|---|
| `xwing_keygen(seed=None)` | 32-byte seed (random if omitted) → `(pk_1216, seed_32)` |
| `xwing_encapsulate(pk, eseed=None)` | 1216-byte pk, 64-byte deterministic seed → `(enc_1120, shared_32)` |
| `xwing_decapsulate(seed, enc)` | 32-byte seed, 1120-byte enc → `shared_32` |
| `wrap(recipient_pk, plaintext, info=b"", eseed=None)` | → `(enc_1120, ct = plaintext || tag16)` |
| `unwrap(recipient_seed, enc, ct, info=b"")` | → plaintext; raises `ValueError` on wrong key/info/tamper |
| `next_token_public_key(next_token)` | 1623-char base64url token (or raw bytes) → 1216-byte X-Wing pk after stripping the 1-byte marker |
| `hpke_key_schedule(shared_secret, info=b"")` | → `(key_32, base_nonce_12, exporter_secret_32)` |

`wrap` rejects a recipient key whose length is not 1216 (so a 65-byte P-256 grant
point fails clearly), rejects invalid/all-zero ML-KEM key parts, and requires a
64-byte `eseed` if supplied. `unwrap` validates lengths and GCM authentication.

### Verification commands and exit codes

Run from the repository root:

```sh
python3 -B vm/finch_wrap.py --self-test
```

Expected: ten `[PASS]` lines and exit code **0**. The checks cover:

1. ML-KEM-768 NTT/inverse-NTT round-trip.
2. X-Wing keygen reproduces the wasm `public_key()` for the zero seed.
3. X-Wing encapsulate reproduces the wasm `enc` and `ss` vector.
4. X-Wing decapsulate opens the wasm vector to the same `ss`.
5. HPKE Base wrap output layout (1120 B `enc`, plaintext + 16 B tag).
6. HPKE Base unwrap round-trip with `info` binding.
7. Deterministic HPKE wrap with fixed `eseed` matches the regression `ct`.
8. Tampered ciphertext is rejected (`ValueError`).
9. Wrong `info` is rejected (`ValueError`).
10. `next_token_public_key` strips the 1-byte marker from a 1623-char token and returns 1216 B.

Exit codes: `0` all checks pass; `1` any check fails; `2` usage error / unknown
argument (argparse); `--help` exits `0`. Running with no arguments also runs the
self-test. Environment used for the recorded run: `/usr/bin/python3` 3.9.6 with
`cryptography` 51.0.1.

## 4. Evidence summary

| Claim | Level | Source / basis |
|---|---|---|
| Endpoint URL, method, timeout, redirect, body construction, response schema/transform, mode codes, grant/next slicing, worker call shape, `wrap` registration and output splicing in 20.3155.1 | E1 | `claude-risk-control-report/evidence/umber-finch/20.3155.1/wrapper.js`, `worker-extract.txt` |
| 19.39161.4 helper bodies (`yH` = `X-Expected-Account`, `fWe` sanitizer, `ahn` cookie, `jOn` base URL), worker `lB`/`uB` implementation details, gates | E1 for 19.39161.4 | LiteloaderCC `wrapper-analysis.md`, `vm-analysis.md`, `worker-*.wrap.txt` |
| 20.3155.1 helper bodies `sG`, `URn`, `Npn`, `qRn` and exact gate helper semantics | E2 | same-position equivalence to 19.39161.4; 20.3155.1 helper modules not in evidence |
| X-Wing wasm behavior/sizes/combiner order and `enc`/`ss` vector | E1 | `BR-embedded.wasm` (19.39161.4) reproduced locally; 41,057 B hash above |
| HPKE Base schedule implementation in `vm/finch_wrap.py` | E1 against RFC 9180 + independent Node cross-check | worker slices `worker-619500-623700.wrap.txt`, `worker-612400-614900.wrap.txt`, `worker-550300-553250.wrap.txt`; vector in §2.4 |
| 20.3155.1 embedded KEM wasm is byte-identical to 19.39161.4 `BR-embedded.wasm` | E2 / unverified | `nD` data URL only referenced in `worker-extract.txt`; bytes not extracted/compared |
| Live capture: 894-char `g`, final `a:2` HTTP 204, 4 candidate chunks in 20.3155.1 `.bin` | E2 | LiteloaderCC `docs/device-check-umber-finch-conclusions.md` secondary notes; no raw response in repo |
| Server acceptance of any constructed request/response or `P`/`r` hash format | unverified | no 1p account/session, no Anthropic requests permitted |

## 5. Still unknown / not verified

- No real 20.3155.1 account/session or captured raw response sample was available.
  The exact server-side semantics of `p: 4`, `f: 3010`, `m`, `u`, and success/error
  responses (including HTTP status codes beyond the first `200` and final `.ok`) are
  not verified.
- The bodies of 20.3155.1 helpers `sG`, `URn`, `Npn`, `qRn` are inferred from
  19.39161.4; extra headers, `credentials` behavior, or base-URL differences are
  unknown.
- The meaning and structure of the worker's two saved header bytes `c[0:2]` are
  unknown; it is not known whether the VM always includes them, nor whether the
  server checks them.
- Whether the VM program calls `wrap`, how many times, and what plaintext/`info`
  it chooses are not visible without running the decrypted program with a valid
  grant and native environment. `wrap` is conditional; an output without HPKE is
  valid per the wrapper code.
- The exact multi-step `a: 3` interaction protocol, `umberFinchStep` native call,
  and `ask` semantics remain unverified; only the wrapper's 258-byte/32-byte length
  checks and call order are known from code.
- Whether the 20.3155.1 embedded X-Wing wasm is byte-identical to the 19.39161.4
  `BR-embedded.wasm` is not verified (same exported abstraction shape is observed
  in the extract).
- Hardware-key proof (`d39`) generation details, key names/SPKI encoding, and
  error mapping beyond the wrapper's `Q()` function are out of scope here and
  remain partially inferred.
