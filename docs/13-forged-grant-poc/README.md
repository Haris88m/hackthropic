> **Archived historical record.** This note preserves a completed local experiment as a
> receipt, not an active recipe or a supported live-testing workflow. The offline synthetic
> grant generator `tools/make_grant.mjs` remains in use by the VM QA and offline reproduction;
> it does not contact a server.

# 13 — Forged-grant + fake-payload proof of concept (local copy of the app)

This note records a **client-side** proof of concept: the umber-finch wrapper trusts whatever the
`device_check_token` response says, so an attacker who can rewrite that response (local MITM with a
trusted CA) and supply a payload file can make Claude Desktop's real `heavyWorkWorker` decrypt and
run **their** wasm. Everything here was executed on a **copy** of the installed app (`ClaudePoC.app`
in a temp dir) on the researcher's own machine; no Anthropic binaries or secrets are committed.

Scope: it is *not* a server exploit and not a root/kernel bug. It needs either a trusted proxy CA
in the login keychain or write access to the app bundle, plus the old build that still had the
umber-finch code (19.56994.1 / Windows 20.3155.1).

## Chain

1. Copy `/Applications/Claude.app` to a temp path; swap in the preserved 19.56994.1 `app.asar`
   (the auto-updated 20.10192.1 asar no longer contains `sendUmberFinch`/`device_check_token`).
2. Same-length source edits in the copy's asar (all offsets preserved):
   - `.vite/build/launcher.js` tail `\n//# sourceMappingURL=…` → `require("./index.chunk-610gsdcq")`
     so the umber-finch chunk loads at startup (normally it is lazy-loaded by the wrapper path);
   - in `index.chunk-610gsdcq.js`, append `setTimeout(_=>de("x","sign_in"),3e3)` (calls
     `sendUmberFinch` after 3 s) and, because this ad-hoc-signed copy loses keychain access and the
     account flag is off, relax the wrapper gate: `c()` → `()=>!0` and the early
     `if(...)return;` → `if(0)return;`;
   - add `resources/umber-finch.bin` **inside the asar** (the wrapper reads
     `path.join(app.getAppPath(), "resources", "umber-finch.bin")`): a container holding the real
     814-byte descriptor + 61,712-byte 20.3155.1 wasm, AES-256-GCM encrypted under a fresh key
     chosen for the forged grant (`u32be(L) || nonce12 || ct || tag16`).
3. Integrity — the copy must satisfy three layers:
   - per-file `integrity.hash`/`blocks` in the asar header (SHA-256 of the file content; blockSize
     4 MiB), updated for every edited/added file;
   - `Info.plist` → `ElectronAsarIntegrity["Resources/app.asar"].hash` = SHA-256 of the asar header
     JSON bytes (also the `ion-dist.asar` entry stays untouched);
   - the **Electron Framework digest slot**: sentinel `AGbevlPCksUGKNL8TSn7wGmJEuJsXb2A` + `used=1`
     + `version=1` + 32-byte digest = SHA-256 over the sorted `ElectronAsarIntegrity` dict as
     `key || algorithm || hash` strings (the slot lives near offset 203,390,600 of the arm64
     Electron Framework binary in this build);
   - then `codesign --force --deep --sign - ClaudePoC.app` (ad-hoc).
   - (The first attempts died with `EXC_BREAKPOINT`/SIGTRAP from Electron's asar integrity checks —
     `Info.plist` hash then digest slot — before they ran normally.)
4. MITM (`mitmdump`, local CA trusted, `--scripts addon.py`):
   - rewrite every `/api/desktop/features` response: `features["4002574122"].value=true`
     (`on=true, off=false, source="force"`) — 8 responses flipped during the run;
   - intercept `POST /api/organizations/<org>/device_check_token` with `a:1` and reply **200**
     `{"c":"testchal","v":["d1","d3"],"u":[],"g":"<forged grant>"}` where
     `decoded(g) = key32 || 0x02 || P-256 uncompressed point (65 B, starts 0x04) || 158×8-hex field IDs`
     → 730 bytes → 974 base64url chars (must start with `0x04` at index 33 for the wrapper's check);
   - log `a:2` and reply 204.
5. Launch the copy with `--proxy-server=http://127.0.0.1:18084 --proxy-bypass-list=`.

## Result (from the captured `a:2` body)

```
a:1 request : {"sync":{"p":3,"f":3010,"a":1}}
a:2 posted  : {"sync":{"p":3,"f":3010,"a":2,"m":2,"c":"testchal",
                "r":"{\"d1\":\"27.3.0\",\"d3\":\"arm64\",\"h\":\"91c3f9ed…\"}",
                "n":"<11,055 chars>","e":[],"k":[],"t":[87,0]}}
```

- `n` decodes to **8,291 bytes**, first bytes **`04 02`** — the VM's sealed output, produced by
  the app's real `heavyWorkWorker` decrypting **our** `umber-finch.bin` with **our** forged grant key
  and running **our** wasm (the real 20.3155.1 payload) with the real native `umberFinchAsk` bridge;
- `r.h` equals `sha256(n).hex` — the wrapper's own hash chain confirmed by the app;
- worker-output length 11,055 base64url chars.

This proves: the device-check trust flows entirely from the server response — whoever controls
`device_check_token` controls the code the client decrypts and executes inside the device-check
worker (with the OS-ask bridge attached).

## Notes and honest limits

- In this PoC the copy was ad-hoc signed, which broke keychain/safeStorage (`isEncryptionAvailable`
  false, OAuth "no sessionKey cookie found"), so the app looked signed-out. That is why the gate
  edits and the startup trigger were needed. On a flag-on, properly signed, signed-in install the
  MITM responses alone drive the flow (trigger: `afterSignInReport` → 30 s timer).
- The same 3 integrity layers are open to anyone with write access to the bundle (local admin/owner),
  by design — they detect tampering only if the attacker cannot also re-sign/patch the digest slot.
- We did not implement the `a:3` interaction round (`umberFinchStep`) or hardware-key `d39`;
  `u:[]`, `v:["d1","d3"]` were chosen to keep the path minimal.
- All PoC artifacts (`ClaudePoC.app`, the mitm addon, forged grant, `a:1/a:2` body log) live only
  in the session temp dir and are not part of this repository.

## Round-trip validation with a saved decryption key

Re-running the PoC with a saved P-256 private key (new forged grant / new container) and then
decrypting the `a:2` blob gave a further check of the chain and of the real macOS native binding:

- `n` → 8,291-byte blob (`04 02`), `tag` verified with the known HMAC-SHA256 chain
  (`h2/h4/padKey/Kmac`), AES-256-CTR plaintext = a valid report JSON.
- That report was produced by the real macOS `umberFinchAsk` bridge (not stubs): 2 filled fields
  and 65 error entries (the 20.3155.1 payload targets Windows ask specs, so only a couple of
  generic fields resolve on macOS). The raw decrypted report stays in the session temp dir
  (it contains machine values); it is not committed.
