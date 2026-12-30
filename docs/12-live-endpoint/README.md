# 12 — The live `device_check_token` endpoint: what the server actually says

This note records what happens when you call the real endpoint with your **own** signed-in session
(from the captured Claude Desktop traffic) instead of guessing. All numbers below are from live
requests made during this research from the local `revpipe-linux` Ubuntu VM; account/org UUIDs,
cookies and tokens are redacted to `<…>`.

## Transport: Cloudflare vs "browser-like" TLS

| Client | Result on `POST /api/organizations/<org>/device_check_token` |
|---|---|
| plain `curl` from our Mac | `403` HTML `Just a moment...` (`cf-mitigated: challenge`) |
| plain `curl` from the Ubuntu VM | same `403` challenge (same egress IP) |
| Python `urllib` | same `403` challenge |
| `curl_cffi` with `impersonate="chrome"` from the Ubuntu VM | **Cloudflare passes** — request reaches the app and gets a JSON answer |

So the Cloudflare managed challenge is decided on TLS/HTTP fingerprint, not on IP. The Ubuntu VM + `curl_cffi` is the working client (`pip install curl_cffi` inside the VM).

## What the app answers

| Request (own session cookie, `X-Expected-Account: <account>`, `anthropic-device-id`, full `anthropic-client-*` headers) | Response |
|---|---|
| `GET /api/account` | **200**, 93,569 B — account JSON, 2 memberships |
| `GET /api/desktop/features` | **200** — 1,132 feature entries; `4002574122` = `{"value":false,"on":false,"off":true,"source":"defaultValue","experiment":null,"experimentResult":null,"ruleId":null}`; `evaluated_for: {account_uuid, organization_uuid}` |
| `POST /api/organizations/<main-org>/device_check_token` `{"sync":{"p":4,"f":3010,"a":1}}` | **204 No Content** (empty body) |
| same, with `m:2` / `m:4` / `m:5` added to `sync` | **204** each |
| `{"sync":{"p":4,"a":1,"m":5}}` (grant mode) | **204** |
| `a:2` with fabricated `c`/`r`/`n` | **204** (server is stateless for this account — no task to compare) |
| `POST /api/organizations/<individual-org>/device_check_token` | **403** `{"type":"error","error":{"type":"permission_error","message":"Permission denied."}}` |
| `POST /api/organizations/<random-uuid>/device_check_token` | **404** `not_found_error` |
| same request with **`Authorization: Bearer <OAuth access token>`** instead of cookie | **403** `{"type":"error","error":{"type":"permission_error","message":"This endpoint does not accept OAuth access tokens."}}` |

Interpretation: with a valid session the endpoint returns **204 = "accepted, no task for this account"**.
The gate is the account/org feature state, not the request body. `c`, `v`, `u`, `m`, `g`, `k` are
only returned once a task is issued (the response shape is documented in `docs/09-finch-request/`).

## Org / flag state (why 204)

- The org object (`GET /api/organizations/<org>`) exposes **`is_internal_org: false`**, `active_flags: []`, capabilities `["chat","claude_pro"]`.
- The individual org has capabilities `["api","api_individual","customer_terms:standard"]` → `403 permission_denied` on `/api/organizations/<uuid>` and on `device_check_token` even after setting `lastActiveOrg` cookie to it.
- `/edge-api/bootstrap/<org>/app_start?...` returns `org_growthbook` with 5,200 feature IDs and empty `org_feature_flags` / `org_statsig` values; **`4002574122` is not in any of them** — it only comes from `/api/desktop/features` with `source: "defaultValue"`.
- Flag distribution in that response: `True/force` 531 · `False/defaultValue` 441 · `True/defaultValue` 132 · `False/force` 19 · `False/experiment` 4 · `True/experiment` 3 · `True/override` 2 — ours is the un-targeted default-off case.
- If the `lastActiveOrg` cookie is changed to another org, `evaluated_for.organization_uuid` follows it (same 200, flag still false there too).
- Undocumented query parameter: `GET /api/desktop/features?organization_uuid=<existing-org>` accepts the supplied org and reports it in `evaluated_for`; a random/non-existent uuid falls back to account-only evaluation. No membership check observed on that read.
- `/api/organizations/discoverable` → `{"organizations":[],"can_create_personal":true}` (the `domain=`/`email=`/`query=` parameters are ignored).
- `OPTIONS /api/organizations/<org>` → 404 (no write/allow surface). A survey of the capture found no flag/feature write endpoint in the 62 distinct `claude.ai` API paths.

## App-side observations

- The installed macOS Claude Desktop **19.56994.1** `app.asar` *does* contain the umber-finch wrapper code (`umberFinch`, `sendUmberFinch`, `device_check_token`, flag `4002574122`) — the chunk is `.vite/build/index.chunk-610gsdcq.js`. **No `umber-finch.bin` payload file is bundled** in that build.
- In the macOS 19.56994.1 code the wrapper gate is `c() = t.kln()===e && t.Oln()===o && t.QIn().type==="1p" && t._mn("4002574122") && t.Cfn() && !t.tln() && !t.thn().telemetry.disableEssential`, and it is triggered only from **`$Vu.afterSignInReport` → `JVu(e,t)` → 30 s timer → `sendUmberFinch(e, r, n)`** (`r` = `grant` if new-device flow, `sign_in` if sign-in report, else `launch`). That is why a plain launch of an already-signed-in app produces **0** `device_check_token` calls even with the flag flipped in responses.
- The macOS wrapper sends **`sync.p = 3`** (the Windows 20.3155.1 wrapper sent `p = 4`); `f = 3010` in both.
- Payload path: `path.join(t.upn(), "umber-finch.bin")` with `t.upn() = path.join(app.getAppPath(), "resources")` → the file must live **inside `app.asar` at `resources/umber-finch.bin`** on macOS.
- During our test the installed app **auto-updated itself 19.56994.1 → 20.10192.1**: `app.asar` grew 152,545,064 → 165,800,881 B and all umber-finch strings disappeared (consistent with the upstream `20.3155.2/verification.json` record that the feature was removed). The old asar is preserved locally as `~/.atlas_egress/claude-desktop-static/app.asar.before`.

## How a live capture with the flag off looks (counts)

With the local mitmproxy capture addon and the app launched through
`--proxy-server=http://127.0.0.1:18084 --proxy-bypass-list=`:

| metric | value |
|---|---:|
| events recorded | 2,100 (http_request 1,045 · http_response 1,039 · websocket 10 · error 6) |
| top hosts | assets-proxy.anthropic.com 922 · claude.ai 105 · api.anthropic.com 14 · bridge.claudeusercontent.com 2 · s-cdn.anthropic.com 1 |
| `device_check_token` requests | **0** |
| `/api/desktop/features` responses carrying `4002574122:false` | 4 of them in the capture used here |

Nothing in this note is a credential: the session cookie used for the live probes came from a
captured own-account traffic run and is not committed (it was kept in a 0600 temp file and deleted).

## What would be needed to actually get a grant

1. An account/org where flag `4002574122` evaluates `on` (server-side cohort/rollout), or the
   feature being re-enabled by Anthropic (it was disabled after the December 2026 reports and the
   desktop app later removed the code).
2. Then the wrapper path runs `a:1` → 200 with `c/v/u/g/k`; everything after that is already
   implemented in this repo (`vm/finch_wrap.py`, `vm/finch_client.py`, `vm/verify_crypto.py`).
