# 11 — The host call, and a wire-accurate `device_check_token` client

This folder locates the exact call surface Claude Desktop uses to operate the umber-finch
VM, and ships `vm/finch_client.py`, which reproduces the wrapper's wire calls offline
(with an explicit, opt-in send path that uses *your own* session only).

## The host call surface (from the 20.3155.1 wrapper/worker extracts, E1)

| Call | Where | Shape |
|---|---|---|
| `sendUmberFinch(accountUuid, mode, orgs)` | wrapper export (`wrapper.js` tail) | entry point; mode is `sign_in` / `launch` / `grant` |
| `W3.request("umberFinch", {...})` | wrapper → worker RPC | `{file, grant, next, challenge, app}` → `{n: base64url} \| {q: code}` |
| `umberFinchAsk(key32, name, args)` | worker → native binding, once per VM ask | `key32 = grant[0:32]`, `name` = ask spec, `args` = ask arg; this is the host call behind every `ask()` the VM makes |
| `umberFinchStep(keyName, buffer, nonce)` | wrapper → native, interaction round only | `keyName` (`umber-finch-p384` then `umber-finch`), `buffer`, 32-byte `W`; three rounds: step id → 258-byte reply → 32-byte reply → step id → final |
| `POST /api/organizations/{org}/device_check_token` | wrapper → server, `sync` bodies `a:1` → (`a:3`) → `a:2` | see `docs/09-finch-request/` §1.4 |

The VM invocation itself is the worker's call to the unpacked program with
`(grantTailChunks, challenge, marker, recipientKey, {agree,pad,random,wrap}, {system,pid,given,versions,notice,ask})`
— where `ask` is the `umberFinchAsk` bridge above. Our `vm/hackthropic_vm.mjs` is the
same call shape executed locally.

## What `vm/finch_client.py` does

- Builds the exact canonical bodies: `a:1` (`{"sync":{"p":4,"f":3010,"a":1}}`, or grant
  mode `{"sync":{"p":4,"a":1,"m":5}}`), `a:3`, and the final `a:2` object
  (`a,m,c,r,n|q,e,k,w?,t`).
- Parses the first response with the wrapper's schema + transform: `c` regex, `v`/`u`
  lists, `g` retained only when `g[33] == 0x04` (no `k`) or a 1623-char `k` is valid.
- Computes the hash chain exactly: `B = sha256(workerOutB64)`, `H = JSON.stringify(facts + t + h)`,
  `U = "s3:{account}:4:{mode}:{challenge}:{sha256(H)}"`, `W = sha256(U)`.
- Runs the real VM host (`vm/hackthropic_vm.mjs`) with the grant/challenge and turns its
  8,291-byte blob into the worker-output string (`base64url(c)` when `wrap` was not called).
- `--dry-run` prints the `a:1` body and the `a:2` body built from the VM's own output,
  using a synthetic Windows mask profile for the outer `d*` facts (no network).
- `--send` is the only code path that opens a socket: `urllib` POST to
  `--base-url` with `--headers <file.json>` (your own session headers) — never run by
  the QA suite, never attempted here.

### Commands (all local, exit 0)

```sh
python3 -B vm/finch_client.py --self-test          # 11 passed, 0 failed
python3 -B vm/finch_client.py --dry-run --account ACC --org ORG --mode sign_in
```

## "Mask" — what is spoofable and what is not

`MASK_WINDOWS` in `vm/finch_client.py` is a synthetic profile for the outer wrapper facts
(`d1` OS version, `d3` arch, `d5` CPU, `d6` cores, `d7` RAM, `d8` GPU ids, `d11` displays,
`d18`/`d19`/`d20`/`d21` locale/timezone, `d45`/`d46` SMBIOS product/manufacturer, …).
The real wrapper computes them from the local machine (`wrapper.js` `y`/`b` tables) and
requests only the ids the server lists in `v`; the mask exists so a dry run and a
synthetic-device send have concrete, typed values.

Still **unwired / unverified** (honest list):

- hardware-key proof (`te` / `d39` → `G.key` in the `k` array) — needs macOS Secure
  Enclave / keychain through `umberFinchStep`; omitted (`k: []`).
- interaction round `a:3` (`ne()` three-step exchange) — only used when response flags
  include `1` and `5`, `g` present, and `v` includes `d39`; not implemented.
- `d129` safeStorage blob (`E()`), input event counters `d176`/`d177` (`A()`).
- Whether the live server accepts a masked facts object / `k: []` is unknown: no request
  has been sent (see `docs/09-finch-request/` §5).
- Our VM host uses the P-256 grant path (`grant[32:98]`); when the server returns a
  `next` token (1,217-byte X-Wing key), the VM would call `wrap()` and the worker output
  becomes `base64url(c[0:2] || enc || ct || c[2:])`. The primitives are in
  `vm/finch_wrap.py`; the host's `next`-token wiring is not done.

## Guardrails for a real send (own account only)

1. Export your own `claude.ai` session headers (cookie) to a file *outside* the repo,
   e.g. `headers.json` with `{"cookie": "..."}` — never commit it.
2. Use your own account UUID and organization UUID.
3. Run `--send` only after reading the dry-run output, one request at a time (a:1 then
   a:2), with the 15 s timeout the wrapper uses.
4. Do not fuzz, replay or point this at any host other than the one you are signed in to.
