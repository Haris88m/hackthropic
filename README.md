![Hackthropic](figures/00-hackthropic-banner.png)

# Hackthropic — How the device-check VM in Claude Desktop works

**Start here:** [setup and commands](GUIDANCE.md) · [research chapter index](docs/README.md) · [latest verification run](https://github.com/Haris88m/hackthropic/actions/runs/52738081181)

*Independent reverse engineering of `umber-finch`, the encrypted device-check bytecode VM inside Claude Desktop — with the open-source VM host, the live-capture proxy and every decoded layer.*

> **What the VM does, precisely.** When Anthropic's server enables feature gate `4002574122` for an account and sends the app a grant, the VM runs inside the Claude Desktop process and asks the operating system questions **without showing the user a consent dialog**. It uses only permissions the app already has. The grant is required to decrypt the payload at all. We found no server-side bypass: the live endpoint never issued a grant to our account. A modified local copy of the app did accept a forged grant (§6.8). That shows the client trusts its server response. It is a client-side finding, not a server compromise. On our Mac build the feature was switched off and nothing ran.
This repository contains **the write-up (this file)**, the **offline VM host and its QA**, the **live-capture proxy and setup scripts**, the **hash-pinned fetch script** for the published payload, the **offline-only client emulator** `vm/finch_client.py`, the **archived forged-grant receipt** (`docs/13`), and **every decoded table**. `tools/make_grant.mjs` generates synthetic grants for offline QA and reproduction; it does not contact a server. Data files are copied exactly as measured.

> **Verification status:** [run 52738081181](https://github.com/Haris88m/hackthropic/actions/runs/52738081181) passed **both Ubuntu and Intel macOS** at commit `019886a`, which was merged into `main` as `54d6f2e`. Run [`./verify_all.sh`](verify_all.sh) to check a local checkout; [CI](.github/workflows/verify.yml) runs the same verifier on every PR. For history, [run 52678225942](https://github.com/Haris88m/hackthropic/actions/runs/52678225942) at `5cecd46` showed **4 failed, 53 passed, 3 skipped** proxy tests under a successful job status. That false green was fixed. Older pass counts describe local runs, not clean-clone guarantees. See [GUIDANCE.md](GUIDANCE.md) for prerequisites and platform limits. License: MIT (`LICENSE`).

---

## The short version, in plain language

Claude Desktop can download a **sealed, encrypted package** called `umber-finch` from Anthropic's server. Only the server can decide to send it (and the key to open it). Inside the package is not a normal program — it is a tiny **WebAssembly virtual machine** that runs its own private list of instructions.

When it runs, that program asks your computer **about 150–153 questions** through a small helper function called `ask`. Those questions are about your hardware, your security settings, whether you are running inside a virtual machine, whether tools like Frida are attached, what is in your `hosts` file, what launch flags Claude was started with, and who you are logged in as. It packs the answers into a small JSON document, encrypts it, and produces a result that is **always exactly 8,291 bytes long**.

Here is what is **true**, without hype in either direction:

1. **This is real capability, not a hoax, and not a remote exploit.** In our analysis the payload does not break into your computer or use a bug. Our reading of the decoded question list is that it is a **risk / anti-abuse fingerprinting system**: software you already installed, running with the same permissions as your app, asking the operating system a lot of questions and sending the answers home. The privacy concern is real (the list of questions is much broader than normal analytics); the "hacking" framing is not what the code does.
2. **On our Mac's Claude Desktop (version 19.56994.1), it never ran at all.** We intercepted 3,642 live network events through our local proxy: the feature flag `4002574122` came back **false**, `device_check_token` was called **0 times**, and `umber-finch.bin` **isn't even bundled** in that macOS build. The analysis below comes from the **published Windows packages**, run **offline**.
3. **A different device check *is* active on our machine.** Claude also signs requests to `/v1/code/sessions/watch` with a device key. We independently verified its P-256 signature. Don't confuse that with `umber-finch` — they are two separate things.
4. **We decrypted and ran the real payload offline.** It produced the same fixed 8,291-byte encrypted output as the published Windows run. On our Mac we had to fake the OS's answers (we don't have Anthropic's native helper library), so we got **146 questions and 50 answered fields** versus the **153 questions and 136 fields** reported on real Windows.
5. **We decoded far more of it than had been public** — most importantly a hidden **+8 character cipher** over sensitive strings and a second, **macOS/Linux version of the question battery** that was sitting inside the same program unexecuted.
6. **The watchlist remains mostly unresolved.** The committed inventory identifies **34 of 183** rows: 7 tool names and 27 port labels. The remaining **149 rows** (139 tools and 10 agents) are unresolved. Later cracking attempts (`docs/05-cracking`) recovered no further entries.

---

## 1. What is actually happening — step by step

![Pipeline](figures/01-pipeline.png)

Think of `umber-finch` as a **sealed questionnaire kit** that only opens if the server gives you the key.

1. **A server switch decides whether your app even tries.** The client checks feature gate `4002574122`. On our Mac build it evaluates to `false` by default. Only certain accounts/builds (in the published research, Windows first-party logins) are offered the check.
2. **The server sends an envelope.** In response to `/v1/device_check_token` (called first-party auth `1p`), the server returns a JSON message with:
   - `g` — the **grant**: a long base64url string;
   - `k` — `next`: another key/public-key blob (for a newer X-Wing wrapping path that, in the version we ran, is never used);
   - `c` — the **challenge**: a short random string the report must echo back (so the answer can't be recorded and replayed later);
   - `v` — which fields to request, and `u` flags.
3. **The grant is the key to the box — literally.**
   - `grant[0:32]` (the first 32 bytes) is an **AES-256-GCM key**.
   - `grant[32]` is a single **marker byte** (the "version" byte of the output header).
   - `grant[33:98]` is a 65-byte **P-256 public key** (used for the encrypted exchange below).
   - `grant[98:]` is hex text that the program cuts into **8-character chunks**. Each chunk is one **8-hex-digit field ID** — the server's shopping list of which fields it wants.
4. **The package on disk (`umber-finch.bin`) is 4 candidate blocks.** Each block looks like `length || 12-byte nonce || ciphertext || 16-byte tag`, all AES-256-GCM encrypted with that `grant[0:32]` key. Only **one** block decrypts with your key. The other blocks are decoys or batches for other key holders. Inside the decrypted block is just:
   `length of descriptor` + `descriptor JSON` + `program.wasm` (61,712 bytes).
5. **What `program.wasm` actually is.** It is **not** the questionnaire itself — it is an **interpreter for custom bytecode** (a little virtual machine inside WebAssembly). The wrapper loads it by instantiating it with an import object, calling `unpack()` repeatedly until it returns non-zero, then calling `enter(I, 0)`, which hands back the real program **as a JavaScript function**.
6. **The program is called with 6 arguments:**
   1. the array of 8-hex field IDs from `grant[98:]`;
   2. the server's `challenge` string;
   3. the marker byte;
   4. the peer public key (65 bytes, uncompressed P-256 point);
   5. **host functions** (`agree`, `pad`, `random`, `wrap`);
   6. **app info and the `ask` bridge** (`system`, `pid`, `versions`, `given`, `notice`, `ask`).

   It **cannot touch files, Node, or the network directly**. Everything it wants to know, it must ask `app.ask(spec, arg)`. And every `ask` call is subject to a **15-second deadline** measured from when the run started (checked in JavaScript before calling into the native addon).
7. **How it encrypts the answers.** It builds a JSON envelope `{"c": challenge, "v": {field: value}, "e": [error fields]}` inside its own memory. Then it calls the host functions in this exact order (we observed this in our runs):

   `random(32)` → `agree(peer_pubkey)` → `random(16)` → `pad(derived_key, iv, 8192)` → three `X_COPY` memory copies

   - `agree` does a fresh **P-256 ECDH** key agreement and returns the new ephemeral public key + shared secret.
   - `pad` is handed a 32-byte key that **the VM derived inside itself** and simply returns 8,192 bytes of AES-256-CTR keystream. In other words, the cipher primitive is standard AES-CTR, but **choosing the key is done by the VM's own hidden math**.
   - `wrap` (the alternative HPKE encryption path) is called **0 times**.

![Architecture](figures/02-architecture.png)

---

## 2. What we used (and what we deliberately did not)

| Tool / source | What it is and why we used it |
|---|---|
| **Our live capture proxy** (`proxy/` in this repo) | Our Python package `atlas_core.egress_observatory` loaded as a mitmproxy addon. It records HTTP requests, responses and WebSocket frames with hash-chained logs. Local and hosted proxy results are recorded in the [reproduction chapter](docs/06-repro-qa/README.md). |
| **Claude Desktop 19.56994.1 on this Mac** | Launched with the command-line flag `--proxy-server=http://127.0.0.1:18084 --proxy-bypass-list=` so only this app (not the whole system) goes through our proxy. |
| **Published research from LiteLoaderCC** (`LiteLoaderCC/claude-risk-control-report` and `LiteLoaderCC/LiteloaderCC`) | They captured a real Windows `device_check_token` response (getting a real `grant`), published the `umber-finch.bin` payloads for `20.3155.1` and `19.39161.4`, and ran the payload on Windows with the real native binding (`153` asks, `136` fields). **All payload files we decoded came from there.** We never captured or owned a real Anthropic grant. |
| **Our Node offline re-host** (`tools/harness.mjs`) | Re-implements the wrapper's loading/host side in plain Node so we can run `program.wasm` with no Electron and no native addon. Every OS question is answered by a **stub** (returning `null`, numbers, strings, or small buffers depending on the question). |
| **Synthetic P-256 grants** (`tools/make_grant.mjs`) | We generate our own elliptic-curve keys and pack them into grant-shaped bytes. The VM does not check a digital signature on the grant — the outer wrapper only slices it up — so synthetic grants run the real VM deterministically. No real server key is involved. |
| **Python decode and mapping scripts** (`tools/decode_all.py`, `tools/map_asks.py`, `tools/decrypt.mjs`) | `decrypt.mjs` opens the container blocks; `decode_all.py` extracts and classifies strings from VM memory; `map_asks.py` changes one answer at a time to prove which fields depend on which question. |
| **Benchmark scripts** (`tools/benchmark.py`) | Measures wall time and memory of the VM run and decoder — all numbers in this report come from actual runs, never from guesses. |

We did **not** use: a real Anthropic account token, the Windows native addon (`claude-native-binding.node`), any system-wide network redirection, or any exploit. Nothing was pushed or deployed to any server.

---

## 3. Try it yourself — Part A: local analysis

Local analysis requires downloaded inputs in this repo's `payload/` folder. Fetching uses the network, and reproduction can automatically fetch missing inputs; do not treat a fresh checkout as an offline run. These commands do not require changing Keychain trust or launching Claude.

> **We do not redistribute Anthropic's binaries.** `umber-finch.bin`, `program.wasm`, `program.wat`, `descriptor.json` and the fetched `payload/20.3155.1/asks.txt` are **not committed here**. The separately collected `data/20.3155.1/asks.txt` observation is tracked. `payload/fetch_payload.py` downloads them from the public LiteLoaderCC research repo (`evidence/umber-finch/20.3155.1/`), checks every file against the **exact SHA-256 hashes we analysed** (pinned in the script), decrypts the container locally with the upstream-published research key (used transiently, never stored), and rebuilds `container.plain.bin`. If a single byte differs, the script refuses to continue.

```sh
# 1. fetch the published payload from upstream + verify pinned SHA-256 hashes
python3 -B payload/fetch_payload.py

# 2. run the real VM offline on the fetched payload and decode its memory
python3 -B run_offline_repro.py
```

You should see JSON ending in `"pass": true` with:
- `blob_is_8291_bytes: true` and `blob_header_0x04: true`;
- `asks_executed_146: true` (VM executed 146 native asks);
- `report_fields_v: 50`, `report_errors_e: 78` (50 fields filled in, 78 fields that hit errors because of stub answers);
- `decoder_rows: 3099` (strings found and classified), `shift8_decoded: 99` (+8-encoded strings decoded), `watchlist_182_in_memory: 182` (the string scan finds 182 of the 183 configured watchlist rows; the bytecode table itself holds 183 — see §6.5).

If you want to run each piece by hand and inspect the intermediate files yourself, follow the exact shell commands in **§9** below.

To regenerate all twelve PNG figures (the 9 report figures + Hackthropic banner, layer anatomy, GitHub social preview) from the committed `data/` and `BENCHMARKS.json` (needs `matplotlib`):

```sh
python3 -B figs.py
python3 -I -B tests/test_figure_layout.py   # text containment and overlap regression
```

---

## 3b. Hackthropic VM — run the open-source VM and reverse-engineer every layer

`vm/hackthropic_vm.mjs` is a clean-room, documented re-implementation of the **host side** of the VM (the JS half of the interpreter, the `agree`/`pad`/`random`/`wrap` host functions and the pluggable `ask` stub). It runs the genuine `program.wasm` offline and reproduces our baseline exactly: 439 host-bridge calls, 0 `wrap` calls, **146 asks**, **8,291-byte** output, report `v=50 / e=78` (and with `--ask-mode null`: 128 asks, `v=19 / e=116`).

```sh
node vm/hackthropic_vm.mjs                      # writes vm/run/: return-run.bin, report.json, crypto.json, asks-observed.json, mem-after-run.bin, summary.json
node vm/hackthropic_vm.mjs --trace              # also trace.jsonl: every host-bridge call with its opcode and arguments
node vm/hackthropic_vm.mjs --ask-mode null      # null answers -> different control flow (128 asks)
node vm/hackthropic_vm.mjs --grant "$(node tools/make_grant.mjs 0101…01 1 <tailHex>)"   # use your own synthetic grant
python3 -B vm/re_layers.py                      # run the VM, then decode EVERY layer into vm/layers/*.json
```

The QA suite's recorded log at commit `5cecd46` reports **47/47 checks passed**. This is a historical observation, not a guarantee for another checkout or platform, and not evidence that every subprocess failure was handled correctly. The separate proxy-stage failures are recorded above.

![Hackthropic layers](figures/10-hackthropic-layers.png)

What `vm/re_layers.py` saves (all generated from a fresh run; nothing hand-written):

| File in `vm/layers/` | Layer | What it contains |
|---|---|---|
| `00-container.json` | L0 Encrypted container | The 4 AES-256-GCM blocks of `umber-finch.bin`: offsets, lengths, nonces, tags; which block is the bundled plaintext (block 2) |
| `01-plaintext.json` | L1 Plaintext | `u32be(H) || descriptor || wasm` split with sizes and SHA-256 proofs (descriptor 814 B, wasm 61,712 B) |
| `02-descriptor.json` | L2 Descriptor / ABI | Every `T_*` type tag, `H_*` handle subtype, `X_*` opcode id and memory slot; import/export names; which opcodes this program never calls |
| `03-wasm.json` | L3 Wasm interpreter | Sections, the 3 host imports, 5 exports, memory 31–1024 pages (2,031,616 B at start), 140 function bodies, 2 data segments. Full text disassembly: `payload/20.3155.1/program.wat` |
| `04-memory-strings.json` | L4 Runtime memory | 1,485 `T_STRING` objects (with a sample table), category counts, raw runs and the +8-cipher decode (99–101 runs depending on heap layout of the run; **97 distinct tokens**, identical every time) |
| `05-asks.json` | L5 Native ask battery | All 153 Windows specs and 55 macOS/Linux specs parsed into `{prefix, operation, target, args}`, plus the exact 146 asks observed in the run |
| `index.json` | — | Layer index and the run summary |

## 4. Try it yourself — Part B: the proxy setup (live capture on your Mac)

We attached the actual proxy toolkit and setup scripts so you can reproduce our live capture on your **own** machine and your **own** app session. This is not required for the offline decode above.

**What to know before doing this:**
- A MITM proxy works by placing a **local root certificate** in your keychain so your browser/app will accept the proxy's re-signed HTTPS certificates. This is normal for debugging tools (mitmproxy, Charles, Proxyman) — but **you should remove the certificate when you are done**, because any site certificate signed by a trusted CA can be read while it's installed.
- Nothing here changes macOS system-wide proxy settings or firewall rules. Only an app explicitly started with `--proxy-server` uses it.
- Do this on your own test account/machine if you can. Do not share the resulting `events.jsonl` publicly without scrubbing it. It contains your own API requests, and captured bodies can include session tokens and cookies. Keep the capture folder private and delete it when you are done.

**Setup and run (from this repo's root):**

```sh
chmod +x proxy/proxy_ctl.sh

# 0. (optional) run the toolkit tests; inspect failures and skips for your platform
./proxy/proxy_ctl.sh test

# 1. generate a dedicated local CA for this capture
./proxy/proxy_ctl.sh setup

# 2. trust that CA in YOUR login keychain (macOS asks you to confirm; remove with clean-ca)
./proxy/proxy_ctl.sh trust-ca

# 3. start recording on 127.0.0.1:18084
./proxy/proxy_ctl.sh start

# 4. close Claude yourself, then launch it through the local proxy (script refuses to double-launch)
./proxy/proxy_ctl.sh launch-claude

# 5. use Claude normally for a minute, then inspect what was captured
./proxy/proxy_ctl.sh status
```

`status` prints the number of HTTP and WebSocket events, the top hosts contacted, and **how many requests contained `device_check_token`**. That's the exact check we used to conclude it never fired on this Mac.

**Clean up afterwards (important):**

```sh
./proxy/proxy_ctl.sh teardown
```
`teardown` stops mitmdump, closes only Claude processes that carry our `--proxy-server` flag (never your other apps), and removes the `mitmproxy` CA from your login keychain. Your captured logs stay in `~/.atlas_egress/umber-finch-github-capture/`.

### How the live capture is wired under the hood

If you prefer not to use the script, the exact commands it runs are:

```sh
# Proxy process (PYTHONPATH points at proxy/src so `atlas_core.egress_observatory` imports):
PYTHONPATH="$PWD/proxy/src" ATLAS_EGRESS_STATE="$HOME/.atlas_egress/my-capture" \
  mitmdump --mode regular --listen-host 127.0.0.1 --listen-port 18084 \
  --set confdir="$HOME/.atlas_egress/my-capture/mitmproxy" --set ssl_insecure=false \
  --scripts "$PWD/proxy/src/atlas_core/egress_observatory/addon.py"

# Client process:
/Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:18084 --proxy-bypass-list=
```

What `addon.py` does: for each `request`, `response`, `websocket` message and error, it writes a JSON line into `events.jsonl` (chain-linked with `prev_hash` / `event_hash` so a log can't be silently edited mid-chain) and saves bodies into `bodies/`. The package also has a richer CLI if you run `python3 -B -m atlas_core.egress_observatory.cli --help` with `PYTHONPATH=proxy/src` (commands `doctor`, `verify`, `triage`, `find-umber`, `proxy`, `run`, etc.).

**What we saw when we ran this:** 3,642 events in our analyzed window (4,873 in the folder by the end), gate `4002574122` = `{"value": false, "on": false, "off": true, "source": "defaultValue"}` and **0 `device_check_token` requests**.

---

## 5. What we discovered

![Field mapping](figures/06-field-mapping.png)

### 5.1 What kind of data does it collect? (from the decoded question battery)

The published `field-reference.md` described the outer wrapper's ~38 fields. What runs *inside* umber-finch is a much broader hardware/security survey. Grouped by plain-English meaning, here is what its question strings ask for (full strings in `data/ask-legend.md`):

- **Machine identity:** Windows `MachineGuid` and SQM `MachineId`, hardware profile GUID, product ID, install date; on macOS `IOPlatformUUID`, `IOPlatformSerialNumber`, `board-id`, MLB serial, battery serial and cycle count. Also TPM storage/endorsement public keys (`PCP_EKPUB`, `PCP_SRKPUB`) and TPM platform type.
- **Security & compliance posture:** Secure Boot state, BitLocker / FileVault encryption status, Windows Defender running/passive mode, real-time protection disabled flag, tamper protection and last signature update, Windows Integrity policy state, trusted platform security health (`WscGetSecurityProviderHealth`), code-signing flags (`csops`), default Certificate Trust settings (`SecTrustSettingsCopyCertificates` — sees non-standard root CAs), developer-mode unlock, Windows Insider ring.
- **Tampering, injection, hooking and debugging tools:** compares loaded modules and names against strings like `frida`, `frida-agent`, `frida-gadget`, `minhook`, `easyhook`, `^detours`, `libsubstrate`, `ellekit`, `libdobby`, `^sbiedll` (Sandboxie), `sandboxie`, `proxychains`, `^prxer`, `proxifier`, `faketime`, and `hook_library`. Also checks `CheckRemoteDebuggerPresent`, `NtQuerySystemInformation` debug classes, reads **its own process command line** (`NtQueryInformationProcess` info class `60`), and checks environment variables and `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` / `NODE_OPTIONS`.
- **Chromium / Electron launch flags** (via the +8 cipher strings): `no-sandbox`, `disable-gpu`, `user-data-dir`, `proxy-server`, `headless`, `enable-automation`, `use-mock-keychain`, `password-store=basic`, and `disableelam` / `testsigning` / `debug` / `no integrity` boot options on Windows. In plain terms: it looks for the switches a modified or scripted client uses.
- **Virtual machines, emulators and cloud guests:** service keys for VMware (`VMTools`, `vm3dmp`), VirtualBox (`VBoxGuest`), QEMU (`QEMU-GA`, `viostor`, `netkvm`), Parallels (`prl_tg`, `prl_fs`), Xen (`xenbus`, `xenevtchn`), AWS (`AWSNVMe`, `ena`), Google (`GCEAgent`), Azure (`WindowsAzureGuestAgent`), hypervisor CPU flags, firmware/ACPI/SMBIOS tables, plus cloud metadata names like `metadata.google` and `internal.cloudapp.net` and `169.254` / CGNAT IP ranges. Citrix / FSLogix (`frxsvc`, `BrokerAgent`, `ctxProfile`, `WSNM`, `svservice`, `omnissa`) point to checking remote/virtual desktop environments.
- **Network routing, proxies and hosts-file edits:** reads `hosts` (`SystemRoot/System32/drivers/etc/hosts` and `/etc/hosts`) looking for domains `claude.ai, claude.com, anthropic.com, hcaptcha.com, challenges.cloudflare.com, sentry.io, datadoghq, statsig, stripe.com`. Also network adapter tables, IP address table, DNS/network params, `/proc/net/tcp` and extended TCP table (local listening ports), routing tables, and **NTP server settings** (checks against `time.windows.com`, `pool.ntp.org`, `time.nist.gov`).
- **Permissions, sandbox & session context:** on macOS asks whether Accessibility (`AXIsProcessTrusted`) and screen recording (`CGPreflightScreenCaptureAccess`) are granted, whether DeviceCheck is supported, biometrics availability (`LAContext`), quarantine xattr, `.AppleSetupDone`, MDM/cloud-config enrolment files, screensharing/sshd plist settings; reads user/session environment (`LANG`, `LC_ALL`, `USER`, `USERNAME`, `XDG_*`) and compares usernames against `root`, `admin`, `administrator`, `ubuntu`, `ec2-user`, `vagrant`, `runner`. On Windows it checks WTS session types, RDP (`fDenyTSConnections`), sshd, domain/Azure AD join state, and languages/locales.

### 5.2 Why the answer is always 8,291 bytes

![Blob layout](figures/03-blob-layout.png)

The output is fixed-length by design, so the size of your report never leaks how much the program found:

| Offset | Length | What is there |
|---:|---:|---|
| 0–1 | 2 | Header `0x04` then the **marker byte** (`0x01` or `0x02` in our runs) |
| 2–66 | 65 | Uncompressed **ephemeral P-256 public key** from `agree` |
| 67–82 | 16 | IV (from `random(16)`) |
| 83–8,274 | 8,192 | **AES-256-CTR ciphertext** of the JSON report, padded on the right with spaces to exactly 8,192 bytes |
| 8,275–8,290 | 16 | Trailing 16-byte **tag** (MAC/checksum — algorithm unknown) |

Total: `2 + 65 + 16 + 8,192 + 16 = 8,291` bytes. The published Windows run with 136 real fields also produced **8,291 bytes**; our all-fake-data runs produced the exact same size.

---

## 6. All the decoded data, explained

The raw tables are in `data/` (see §10 for which file is which). Here is what each dataset means and what is in it.

### 6.1 Strings in VM memory (`data/strings-*.json`, `string-objects.json`, `strings-classified.tsv`)

Strings in this VM live in one of two places:
1. **`T_STRING` heap objects** — a small header `[length][self pointer][cache id][hash]` followed by UTF-16 characters. The "self pointer" is a field equal to the object's own memory address, which lets `decode_all.py` find all **1,485** of them **without guessing** (`self_ptr == address` never happens by accident).
2. **Raw string runs in a constant pool** — 6,266 additional runs. Many are **partial strings**: the program builds every question spec by concatenating pieces together, and the VM leaves every intermediate prefix sitting in memory. That's why the data contains things like `'f|kernel32|GetFirmwareType'`, then the same string with `'|'` appended, then with `'b0'`, and so on. It also leaves incremental prefixes of the JSON report being assembled (`'{"c":"testchal","v":{'`, …).

Deduplicating gives **3,099 distinct texts**. Grouped by category (plain meaning of each bucket):

| Category | How many | What it is, in human terms |
|---|---:|---|
| `ask_spec` | 823 | Question specs *and all their half-built prefixes* (mostly `f|…` Win32 and `v|…` registry strings) |
| `report_json_fragment` | 389 | Pieces of the JSON report while it is being built (`{"c":…`, field IDs in quotes, `"e":`) |
| `numeric_literal` | 317 | Numbers and argument descriptions (`b0`, `b8` = buffer slots, buffer sizes like `2056`) |
| `label` | 314 | Labels and category words (device classes, status words, leftovers) |
| `short_token` | 217 | Tiny 1–2 character tokens (`\|`, `b0`, `,`, digits) |
| `field_id` | 158 | 8-hex field names (157 real ones + `07070707` which is a pattern artifact, not a field) |
| `sha256_constant` | 185 | 64-hex strings: **all 182 watchlist hashes** plus 3 other digests the VM computed at runtime |
| `internal_field_name` | 103 | **Human-readable internal names** for things being measured (explained in §6.4) |
| `registry_subkey` | 63 | Windows registry folder paths or pieces of them |
| `binary_u16_table` | 69 | Not text at all — tables of small integers (48–61) that happen to look like punctuation when read as characters |
| `darwin_sysctl` | 23 | macOS kernel setting names (`kern.boottime`, `hw.memsize`, …) |
| `unix_path` | 30 | File paths (`/proc/cpuinfo`, `/etc/machine-id`, …) |
| `platform_identifier` | 25 | Named Apple/Windows properties (`AppleLocale`, `CGSSessionScreenIsLocked`, codecs `hevc`/`av1`…) |
| `outer_dnn_field` | 23 | The outer collector's field names (`d10`, `d25`, `d129`, `d130`, `d222`…) — e.g. `d25` is DevTools state and `d130` is a TLS root marker, both handed *into* the VM via `given` |
| `ask_single_letter` | 12 | One-letter special commands (see §6.3) |
| `js_builtin` | 74 | JavaScript property names the interpreter asks its host about (`slice`, `charCodeAt`, `Object`, …) |
| `host_api` | 27 | Host function and variable names (`random`, `agree`, `pad`, `ds4-seal`, `ds4-root`, `salt`, `shapes`, `given`, `pid`) |
| plus smaller buckets | — | `detection_signature` (58), `status_value` (42), `hex8_token` (19), `hosts_watchlist` (4), `report_cache_key` (4), `report_key` (2), `windows_path` (1), and `shift8_encoded` (99 runs) |

**Note on `ds4-seal` and `ds4-root`:** these appear near `random` and `agree` in memory because they are the HMAC domain labels of the sealing KDF — solved in §6.6. `salt` and `shapes` are per-category parameters of the watchlist (three categories: `tools`, `ports`, `agents`) — see §6.5.

### 6.2 The +8 hidden cipher (the biggest new decode)

**What it is:** a set of sensitive strings — tool names, launch switches, usernames, VPN names, server hostnames — stored with **8 added to each character's number** (in UTF-16 code units). So `'a'` (97) becomes `'i'` (105), and `'w'` (119) becomes **code 127** (DEL, an invisible non-printing control character). Letters `'x'`, `'y'`, `'z'` become codes 128, 129, 130, which are above normal ASCII entirely.

**Why nobody decoded it with normal tools:** normal `strings`-style scanners collect only characters 32–126. They hit code 127–130 and **cut the string in half**. That's why earlier dumps were full of meaningless-looking scraps like `'iluqv'`, `'k\\kti}lm'` and `'qzmo}izl'`. Once you allow codes 127–130 and subtract 8, whole words come back — confirmed byte-for-byte with the cipher equation (`claude_user_data_dir` + 8 = `kti}lmg}{mzgli|iglqz`, exactly what sits in memory).

![Cipher layer](figures/07-cipher-layer.png)

We decoded **99 runs** into **97 distinct tokens** (85 high-confidence by character-pattern evidence, 14 confirmed because the decoded word also exists in the plain string table). Two small caveats we kept honest: a couple of runs pick up 1–2 junk characters of neighbouring memory on either end (`cTclaude` → `claude`), and a few long words with `x`/`y`/`z` are still fragments because that part of the run was cut off.

What those decoded strings reveal, grouped by what they are used for comparing against:

| Theme | Decoded tokens (verbatim from `data/shift8-decoded.tsv`) and what they mean |
|---|---|
| **VPNs and virtual network interfaces** | `nordlynx` (NordVPN's tunnel), `ipsec`, `tailscale`, `bridge`, `utun` (macOS VPN interface prefix), `virbr` (Linux virtual bridge), `veth`, `vmnet`, `vboxnet` (VirtualBox network interfaces), plus `owireguard` (`wireguard` with one leading neighbour byte `o` attached — you can see the `w`→`0x7f` boundary) |
| **Terminal / shell / script interpreters** | `powershell` and `pwsh` (PowerShell 7), `conhost` (Windows console host), `python`, `java`, `deno`, `node`, `cron`, plus boundary-padded runs holding `bun` (`b6bun`), `ruby` (`rgruby`) and `ssh`/`sshd` (`zsshd`) |
| **Desktop / service / process markers** | `explorer`, `windowsterminal`, `gnome-shell`, `plasmashell`, `xfce4-panel`, `launchd`, `taskeng`, `t6taskhostw` (`taskhostw` with `t6` boundary characters), `container`, plus container init names carrying a leading letter (`dfdumb-init`, `dvdocker-init`) |
| **VM / sandbox / user account names** | `wdagutilityaccount` (Windows Defender Application Guard), `ec2-user`, `vagrant`, `runner`, `admin`, `administrator`, `root`, `user`, `ubuntu`, `unknown`, `desktop-`, `instance-`, `win-` |
| **Computer model names** | `macbook`, `imac`, `mini` (Mac mini), `desktop-` |
| **Cloud providers and metadata hosts** | `aliyun` (Alibaba Cloud), `amazon` and `:azure` / `Yaws.com` (fragment runs of `:azure` and `aws.com`), `tencentyun`, `googlecloud`, `.5.core.windows.net` and `.internal.cloudapp.net` (Azure domain suffixes), `localhost` |
| **Cloud instance name fragment** | `ec2amaz-` (Amazon EC2 instance hostnames begin with `ec2amaz-`) |
| **Time / NTP servers** | `time.windows.com`, `.nist.gov`, `time` |
| **Windows boot and code-integrity switches** | `testsigning`, `flightsigning`, `disableelam` (Early Launch Anti-Malware off), `disable_integrity` and `disableelam` (ELAM = Windows Early Launch Anti-Malware signature enforcement), `no-sandbox`, `boot`, `debug` (and `hypervisorlaunchtype=auto` — Hyper-V launch type set to automatic!) |
| **Chromium / Electron command-line flags** | `no-sandbox`, `disable-gpu`, `user-data-dir`, `proxy-server` and `_proxy`, `headless`, `enable-automation`, `use-mock-keychain`, `password-store=basic` — note the **dashes**, matching real `--flag` switches rather than the underscore config keys |
| **Injection / custom CA environment variables** | `ld_preload` (`LD_PRELOAD` injection), `dyld_insert_libraries` (`DYLD_INSERT_LIBRARIES` on macOS), `node_options` (`NODE_OPTIONS` can preload JS into Node), `node_extra_ca_certs` and `4ssl_cert_file` (the `4` is a neighbouring char; real name `SSL_CERT_FILE` — custom root certificates, i.e. detecting proxies/TLS interception!) |
| **Claude-specific label** | `claude_user_data_dir` (and `claude` itself) — label for checking a non-default Claude data directory |
| **Less tidy fragment outputs (kept for honesty)** | `.exe`, `.administrator`, `1z123456789abc` (hex alphabet run), `irmware:` (`Firmware:` label fragment from SMBIOS parsing) |

Every raw run and its exact decode (with confidence labels) is in `data/shift8-decoded.tsv`.

### 6.3 Native `ask` questions — the grammar and both platform families

When the program calls `ask(spec, arg)`, `spec` is a little **pipe-separated command string** interpreted by Anthropic's native addon (`claude-native-binding.node`). Since we don't have that binary on macOS, its exact parser is black-box — but from the spec text and our stub experiments we can read what each command intends.

**Windows question family.** LiteLoaderCC's published Windows run lists **153 specs**. Our stub run executed **146 asks** — **137** shared with that list, **8 extra** that are not in it (`U|…|Languages` for the user's language list, `GetLocaleInfoEx`, `GetUserDefaultLocaleName`, `ucal_getDefaultTimeZone`, `GetIpForwardTable`, `GetIpNetTable`, `GetLastInputInfo`, `InstallLanguage`), and **15 published specs never reached** under our stub answers (the `c|…` constant checks, the `CheckTokenMembership` group-membership checks, `IsWow64Process2`, and the display-driver `V|` query). Both differences are recorded in `vm/layers/05-asks.json`. Prefix table (counts are within the published 153):

| Prefix | Plain meaning | Real example from the payload |
|---|---|---|
| `f` (52) | Call a named Windows DLL function (`b0`, `b8` are buffers it passes, numbers are arguments) | `f\|kernel32\|GetSystemFirmwareTable\|1381190978,0,b0,65536\|65536\|` (reads firmware/ACPI data) |
| `v` (36) | Read a registry value under `HKLM` | `v\|SOFTWARE\Microsoft\Cryptography\|MachineGuid` (machine ID) |
| `k` (25) | Check whether a registry key exists | `k\|SYSTEM\CurrentControlSet\Services\VMTools` (VMware installed?) |
| single letters (12) | Special platform-dispatched checks without a pipe (see below) | `y`, `i`, `n`, `m`, `M` |
| `c` (7) | Numeric flag/constant query (large hex-like bit constants: `2147483650`, `1073741824`) | `c\|2147483650` |
| `g` (5) | Call an API that returns memory and then call a specific "free" function on it (clean memory handling) | `g\|netapi32\|NetGetJoinInformation\|0,b0,b8\|NetApiBufferFree\|0\|0` (domain joined?) |
| `p` (3) | TPM platform certificate / key queries | `p\|PCP_EKPUB` (TPM endorsement key) |
| `a` (2) | Check a filesystem path (path comes in the second argument) | `a\|` with arg `/tmp` or `~` |
| `U` (0 published; 1 in our run) | Read a registry value under the **current user's** hive (HKCU) | `U\|Control Panel\International\User Profile\|Languages` (user's language list) |
| `h` (2) | Call a Windows function passing a process handle and buffer | `h\|kernel32\|CheckRemoteDebuggerPresent\|g,b0\|4` |
| others (`A, E, K, V, d, e, l, t, w` — 1 each) | Process info (`NtQueryInformationProcess` command line), environment variables, `hosts` check, registry subkey walk (`Video` drivers), number constant, DLL export check (`wine_get_version`), Fonts registry values, device interface GUID enumeration, WinRT `SystemIdentification` | e.g. `E\|XDG_SESSION_ID,XDG_SESSION_TYPE,…` |

**Single-letter commands:** `b i j m n o r s u y M P` are platform-dispatched. Controlled return pinning (`docs/08-single-letter/`) maps each letter to the report fields it feeds: `u` → `de6219b6` = `sha256("app-report-id/v1:user_id:" + lowerhex(normalized bytes))` (high confidence); `s` → `ac03ec89` (likely `volume_id`, same hash shape, domain unverified); `m` → `275f79c4` + `47bb2f76` (+`b1f9b890` on Windows) look like display/monitor enumeration; `o` → `2d647c9f` boolean predicate; `j`/`r`/`y` parse decimal-digit strings into 32/64-bit packed fields; `M` → `d0c98dcf` per-PID module list (macOS sibling `M|_dyld_get_image_name`); `P` → `fa8592e5` list collector; `b`/`i`/`n` are lower-confidence (identifier/path probe, length metric, session-state enum). `app.system` 3/4/5 = darwin/Windows/Linux; Windows invokes all 12 bare, macOS only `j,b,m,P`, Linux only `j,b,M,P`. Native meanings for `b,i,j,n,r,y,P` remain partially unverified — see `docs/08-single-letter/`.

**macOS / Linux question family (decoded from the same `program.wasm`):** because our harness told the VM `app.system = 4` (Windows), the VM only used the Windows specs. But the Mac specs are right there in the memory dump, which tells us Anthropic's Mac builds have (or can load) a matching native implementation. Table of prefixes and decoded examples:

| Prefix | What it asks the Mac to do | Example decoded spec |
|---|---|---|
| `i` | Read a property from **IOKit** (hardware registry) | `i\|IOPlatformExpertDevice\|IOPlatformUUID`, `i\|AppleSmartBattery\|CycleCount` |
| `o` | Read **IODeviceTree** properties (boot/firmware state) | `o\|IODeviceTree:/chosen\|secure-boot`, `…\|effective-production-status-sep` (chip/SEP production & security mode) |
| `s` | Read a **sysctl** kernel setting | `s\|kern.hv_vmm_present` (running under a hypervisor?), `s\|sysctl.proc_translated` (Rosetta translation?) |
| `r` | Read a **file's contents** | `r\|/proc/cpuinfo` (Linux), `r\|/etc/machine-id`, `r\|/System/Library/CoreServices/SystemVersion.plist` (macOS version) |
| `q` | Send an **Objective-C message** to a class/object chain | `q\|DeviceCheck/DCDevice\|currentDevice\|isSupported\|` (Apple DeviceCheck!), `q\|LocalAuthentication/LAContext\|new\|canEvaluatePolicy:error:\|1` (biometrics check) |
| `n` | Call a function returning an array and pick an index (trust certs) | `n\|Security/SecTrustSettingsCopyCertificates\|0` |
| `f` | Call a **macOS framework function** | `f\|ApplicationServices/AXIsProcessTrusted\|\|0` (Accessibility granted?), `f\|CoreGraphics/CGPreflightScreenCaptureAccess\|\|0` (screen recording allowed?) |
| `g` | Call a **C function by name** | `g\|CFPreferencesCopyAppValue\|AppleLocale\|kCFPreferencesAnyApplication` (system language/region) |
| `h` | Call a C function with a buffer (`g` = size/handle arg) | `h\|proc_pidpath\|g,b0,4096\|4096` (own executable path), `h\|csops\|g,14,b0,64\|64` |
| `e` | Call a function and read a **key out of the returned dictionary** | `e\|CoreGraphics/CGSessionCopyCurrentDictionary\|CGSSessionScreenIsLocked` (is screen locked?) |
| `l` | Read a **plist** file's key (Mac settings files) | `l\|/Library/Preferences/com.apple.loginwindow.plist\|autoLoginUser` (auto-login enabled?) |
| `d` | Walk **disk/media properties** (IOKit storage) | `d\|/System/Volumes/Data\|Device Characteristics\|Serial Number` (disk serial number!) |
| `u` | Ask **NSURL** for a volume resource value | `u\|/System/Volumes/Data\|NSURLVolumeIsEncryptedKey` (FileVault on?) |
| `y` | Call a Security function and read a result field | `y\|SecAssessmentControl\|g,b0,0\|ui-status` (Gatekeeper assessment state) |
| `x` | Read a **file's extended attribute** | `x\|com.apple.quarantine` (file downloaded from internet?) |
| `z` | **readlink** (symbolic link target) | `z\|/etc/localtime` (timezone) |
| `J` | Match an **IORegistry class** and read property | `J\|AGXAccelerator\|vendor-id` (Apple GPU info), `J\|IOPCIDevice\|class-code,vendor-id,device-id` |
| `C`, `D`, `R` | **List directory** contents (or walk recursively) | `C\|/dev`, `C\|/sys`, `D\|/Library/LaunchDaemons` (what background daemons are installed), `R\|/proc/driver/nvidia/gpus` |
| `M` | **List loaded dyld images** (shared libraries in process) | `M\|_dyld_get_image_name` — used to look for injected/hooked libraries |
| `a` | Check a **file exists** | `a\|/private/var/db/.AppleSetupDone`, `a\|…/.cloudConfigProfileInstalled` (MDM enrolment profile) |
| `K` | Check **hosts file** entries | `K\|/etc/hosts\|claude.ai,claude.com,…` |

![Ask prefixes](figures/05-ask-prefixes.png)

### 6.4 Field IDs, internal names and the report format

The report that comes out looks like this JSON:

```json
{"c": "testchal", "v": {"<8-hex-id>": <value>, ...}, "e": ["<8-hex-id>", ...]}
```

- **`c`** is the server's challenge, echoed back verbatim.
- **`v`** maps **8-hex-digit IDs** to values. Those IDs are opaque labels: the program materialises all 157 real IDs into memory during initialisation — even when no fields are requested — and matches requested IDs against those embedded strings (patching a label breaks the match), so no hash is computed from a field name at run time. No common hash of the internal names yields the IDs (`docs/07-field-ids/`); whether the labels were derived offline is open. What we *do* know is what the labels are for, from two sources:
  1. **The human-readable internal names also kept in memory** (`data/strings-by-category.json` → `internal_field_name`, 103 strings). These include names for identity values: `board_id`, `boot_id`, `fonts_id`, `machine_id`, `smbios_id` (motherboard BIOS info), `sqm_id`, `tpm_ek_id`, `tpm_srk_id` (TPM keys), `volume_id`, `system_id`, `user_id`, `tenant_id` (Azure tenant), `profile_id`, `kept_id`, `serial_id`, `host_name`; and category/enum labels used as values: `clockKind` / `clockServer` (clock sync status), `nosync`, `msix`, `msix_store`, `squirrel` (Windows app install formats — Squirrel is Electron's updater), `workplace` (workplace join), `direct`, `ica` (Citrix ICA session), `rdp` (Remote Desktop), `ssh`, `lan`, `env`, `lab`, `mac`, `aws`, `gcp`, `uefi`, media/storage labels (`av1`, `hevc`, `h264`, `prores`, `nvme`, `sata`, `usb`, `iscsi`…), and network types (`lan`, `wifi`, `cellular`, `loopback`).
  2. **Proven causal connections to specific OS questions** (`map_asks.py` — we changed *one* question's answer and saw *which* report field changed). Concrete examples from `data/field-map.tsv`:
     - Field `1d7b5c00` comes from the three Defender registry questions (`IsServiceRunning`, `PassiveMode`, `DisableRealtimeMonitoring`). In our stub run its value is `["running","passive","unwatched"]` — on a real Windows box with Defender on, that's where `["running","passive","unwatched"]` or real states come from.
     - Field `17e684f0` comes from `v|SYSTEM\CurrentControlSet\Control\SecureBoot\State|UEFISecureBootEnabled` (Secure Boot on/off).
     - Field `08b4de53` comes from `f|winmm|waveOutGetNumDevs||0|` — how many audio output devices exist (stub gave `0`).
     - Field `0b9559ed` comes from reading the user's language list (`Languages` under Control Panel International).
- **`e`** is a list of field IDs that hit an error when being computed. On a healthy native Windows run, `e` was empty (`e: []`); with our fake answers, 78 IDs ended up in `e`.
- **Why some values are 64-hex hashes:** the VM also keeps a string template in memory:
  `app-report-id/v1:fonts_id:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
  That long hex value is **the well-known SHA-256 of an empty string**. What this proves: the program hashes collected lists (like the font list, `fonts_id`) using the label `app-report-id/v1:<name>:<sha256>` — likely as a cache/dedup key or as the value it reports. Field `300d5d89` in our baseline report indeed holds a 64-hex digest (`8ecae0cc…`).

![String categories](figures/04-string-categories.png)

### 6.5 The watchlist: 183 salted hashes — 34 rows identified, 149 unresolved

Memory holds a sorted list of SHA-256-looking hex strings (`data/decoded-sha256.txt`, 182 found by the string scan). They are not one list: the bytecode builds a table of three categories — `tools` (146 rows), `ports` (27 rows) and `agents` (10 rows) = **183 rows** (one of them, `1801d692…7cc9`, was missed by the memory string scan and only shows up when reading the constant table directly; `data/watchlist-config.json` has all 183 with their category, salt and shapes).

**Why hashes?** So the program does not carry the plain names it compares against. That reading was a guess until we found the comparison code; now we can show exactly what it does:

1. A field turns what it found into a candidate string and wraps it as a regex: `^<candidate>$`.
2. A per-category **`shapes` gate** decides whether the candidate is worth hashing: the triples `[a, b, true/false]` are a coarse fingerprint of the real watchlist names. A candidate passes when, for some active shape, the running sum of the character codes of the wrapped string after `a` characters, modulo 64, equals `b`.
3. A passing candidate is hashed as `sha256(salt + "^" + candidate + "$")`. The three salts are `6f29f3f738a28469` (tools), `01002652dfa8fb6d` (ports) and `aaa342ea7e22b0f5` (agents).
4. **The stored row is not the plain digest.** The candidate's own bytes are XOR-ed into digest bytes 8..8+len(candidate):
   `row = hex(digest[:8] || (digest[8:8+len(c)] XOR c) || digest[8+len(c):])`
   (That is why earlier "hash the name and compare" attempts matched nothing: the stored hex is deliberately not the plain digest.)
5. The runtime then looks the (transformed) digest up in a 256-bucket table built from `rows` (bucket = digest[0]).

**How this was verified** (evidence, not assumption):
- We ran the real payload with a hand-made TCP table entry for port 8080 and patched the wasm SHA-256 primitive to report its input: the VM hashed exactly `01002652dfa8fb6d^8080$`, giving `8baffc26…89d3`, then indexed the row buckets with `0x8b` — matching `hashlib.sha256` byte for byte.
- The shapes gate reproduces every traced port decision (8080/8001/4444/12345/53764 pass, 1234/8000/8081/9999 fail) and all seven cracked names pass the `tools` gate.
- **7 of 183 preimages are cracked** (`data/watchlist-cracked.tsv`): `frida`, `clash`, `surge`, `charles`, `parsec`, `todesk`, `adb` (all in `tools`). Each reproduces its stored row exactly through the formula above.
- **All 27 `ports` rows are decoded** (`data/watchlist-ports-labels.tsv`): the row's first 8 digest bytes come from the **decimal port** (`SHA-256(salt + "^22$")`) and the XOR mask in bytes 8.. is the **label** the VM reports, not the candidate — e.g. `22 → ssh`, `1080/1086 → socks`, `3389 → rdp`, `4444/4723/9515 → webdriver`, `5037 → adb`, `5900/5901/6080 → vnc`, `7890/7891/7897/17890/17891 → clash`, `8317/19198/47810 → api_relay`, `9222 → devtools`, `10808/10809 → v2ray`, `18960/18965 → other`, `50325 → adspower`, `54345 → bitbrowser`. `vm/watchlist.py` now has `lookup_label()` implementing the VM's lookup (digest prefix → row → recovered label) and verifies all 27 in `--self-test`.
- **Historical search results:** earlier attempts matched none of the then-unresolved rows; the port-label decoding above subsequently resolved all 27 port rows. Attempt 3 (`docs/05-cracking/ATTEMPT-3.md`) found **0 new hits**. The remaining **149 rows** (139 tools and 10 agents) stay unresolved; no further preimage searching is planned.

**Still open:** the remaining **149 rows** (139 `tools` preimages + 10 `agents` preimages). We do not know what these names are, and this README does not guess. The mechanism is solved; the preimage list is partial.

Verification: `python3 -B vm/watchlist.py --self-test` checks the row format, the gate and the recovered rows. `--check-rows MEM.bin` re-extracts the table from a fresh VM memory dump. Further preimage searching is out of scope for this repository.

### 6.6 Crypto: the seal is a four-step HMAC-SHA256 chain (solved)

**Proven facts (controlled runs that change exactly one input):**
- The report's 8,192 bytes are **AES-256-CTR** encrypted with a key the VM computes itself (`padKey`) and the `random(16)` IV.
- **`padKey` depends on** the marker byte, the server's peer public key, the VM's ephemeral public key and the ECDH shared secret — not on the challenge, the 32-byte random draw or `grant[0:32]`.

**The formulas (reproduced bit-for-bit on 38 recorded runs plus every fresh run):**

```
shared32 = agree[65:97]                     (ECDH P-256 shared secret)
epk65    = agree[0:65]                      (VM's ephemeral public key)
h2       = HMAC-SHA256(key=b"ds4-seal", msg=shared32)
h4       = HMAC-SHA256(key=h2, msg=b"ds4-root" + bytes([marker]) + epk65 + peer65 + b"\x01")
padKey   = HMAC-SHA256(key=h4, msg=b"pad")  -> the AES-256-CTR key handed to the host `pad`
Kmac     = HMAC-SHA256(key=h4, msg=b"mac")
tag      = HMAC-SHA256(key=Kmac, msg=iv16 + ciphertext8192)[:16]
```

The domain labels are the `ds4-seal` / `ds4-root` strings we had already seen in memory (§6.1). `vm/verify_crypto.py` re-derives `padKey` and `tag` in pure Python from a run's `crypto.json` (published test vector included), and the QA suite runs it on fresh stubbed and unstubbed runs.

**Why it looked "custom" at first:** earlier approaches only tested flat concatenations and one-shot HKDF/HMAC guesses; the real construction is two-level (the marker, ephemeral key and peer key are hashed *inside* `h4`, not combined as separate KDF inputs). Once we traced the bytecode's `HMAC` inner/outer pad loops (`0x36`/`0x5c`) and patched the wasm SHA-256 primitive to log its inputs, all intermediate values (`h2`, `h4`, `padKey`, `Kmac`) matched the formula exactly.

### 6.7 The last step (`device_check_token` + X-Wing HPKE), both payload versions, and the full collection dump

**The network step** (`docs/09-finch-request/`): the wrapper `POST`s to `/api/organizations/{org}/device_check_token` with `sync` bodies (`a:1` request, optional `a:3` interaction, `a:2` final submission; `p:4`, `f:3010`, mode codes `sign_in:2 / launch:4 / grant:5`), parses a `{c,v,u,m,g,k}` response, and the worker seals the VM's wrapped output with **HPKE Base using X-Wing (`0x647a`) · HKDF-SHA256 · AES-256-GCM**, returning `base64url(c[0:2] || enc || ct || c[2:])`. `vm/finch_wrap.py` implements ML-KEM-768 + X-Wing + HKDF/AES-GCM wrap/unwrap in pure Python; `python3 -B vm/finch_wrap.py --self-test` passes 10/10 (reproduces the shipped X-Wing wasm vector, deterministic HPKE vector, tamper/wrong-info rejects). No requests were sent to Anthropic; everything is from the extracted wrapper/worker code (E1) and inference (E2) — exact tables and open items are in `docs/09-finch-request/`. The host call surface (`sendUmberFinch`, `W3.request("umberFinch")`, `umberFinchAsk`, `umberFinchStep`) and the wire-accurate client emulator `vm/finch_client.py` (exact `a:1`/`a:3`/`a:2` bodies + hash chain; `--self-test` 11/11, `--dry-run`, offline-only) are in `docs/11-host-call-and-client/`.

**Both payload versions decode the same way** (`docs/01-payload/`): the older `19.39161.4` container (3 blocks, 191,337 B) authenticates on block 1 with the same published research key and runs through our host with the same baseline numbers as `20.3155.1` (4 blocks, 255,597 B): 146 asks, 439 host calls, v=50, e=78, 8,291 B, byte-identical `report.json`/`return-run.bin`, ask list differing only by the PID argument. Descriptor bytes are identical; wasm differs by 265 bytes (`d74a24a0…` vs `1efe5bdf…`). Both containers share a byte-identical first (non-authenticating) candidate block. Upstream's `20.3155.2` record says the payload was removed from the app (we did not re-run that check).

**The full collection dump** (`docs/10-collection-inventory/`): `data/field-inventory.tsv` (all 158 field IDs: baseline value, causal asks, letter, internal name, status) and `data/ask-inventory.tsv` (all 146 observed asks: spec, argument, which fields they change, which error fields they clear), regenerated offline by `python3 -B tools/collection_inventory.py`. 50 of 158 fields hold a value in the stub baseline; 64 have only a causal ask, 27 have an internal name, 15 a letter, and 54 are `unknown` (no causal ask or name observed).

### 6.8 Live endpoint status and the archived forged-grant PoC (`docs/12`, `docs/13`)

- **Live endpoint (`docs/12-live-endpoint/`):** with our own session cookie (from a captured own-account run; the cookie is not stored in this repository) we reached the real endpoint. Plain curl/urllib hits Cloudflare's `403 Just a moment...`; Chrome-impersonating TLS (`curl_cffi`, run in the local Ubuntu VM) passes. The endpoint **refuses OAuth bearer tokens** (`403 "This endpoint does not accept OAuth access tokens."`) and requires the web session cookie. On our account it then answers `{"sync":{"p":4,"f":3010,"a":1}}` with **204 No Content** — "no task for this account": flag `4002574122` is `false / defaultValue`, org `is_internal_org: false`, `active_flags: []`. Individual org → 403 `permission_denied`; unknown org → 404. `/api/desktop/features?organization_uuid=<existing-org>` accepts an org override; no write/flag endpoint exists in the captured 62 API paths. The macOS 19.56994.1 app carries the wrapper code but no bundled `umber-finch.bin`; during tests it auto-updated to **20.10192.1** which removed the umber-finch code (consistent with upstream's 20.3155.2 note).
- **Archived forged-grant PoC (`docs/13-forged-grant-poc/`):** on a **copy** of the app (old asar restored, 3-layer ASAR integrity updated, ad-hoc re-signed) with a local MITM that flips flag `4002574122` in responses and answers `a:1` with a **forged grant** (`key32 ‖ 0x02 ‖ our P-256 point ‖ field-ID hex`) + our own `umber-finch.bin` (descriptor + 20.3155.1 wasm encrypted with our key) placed at `app.getAppPath()/resources/umber-finch.bin`: the app's real `heavyWorkWorker` decrypted **our** payload, ran **our** wasm with the real native `umberFinchAsk` bridge, and posted `a:2` with `n` = 11,055 chars → **8,291 B, header `04 02`**, `h = sha256(n)` ✓. Scope: client-side trust of the `device_check_token` response; requires local MITM CA trust or bundle write; not a server exploit. Archived as a historical receipt, not an active recipe.

### 6.9 Why this matters — the rationale

Strip away the buzzwords and here is the whole argument in one paragraph:

Anthropic shipped an **encrypted, custom-VM program** inside a desktop app. Its payload asks the operating system about the machine: machine IDs, serial numbers, security settings, TPM keys, debugging and hooking tools it can see loaded, and the Claude process's own command line. The decoded code shows the sealed answers being posted back to the server; that is from code analysis, and the live upload path was not observed. **No consent dialog is shown.** The feature is gated by a server-side switch, and its behaviour is hidden behind an encryption layer that needs a server-supplied key to inspect.

We do not call this a backdoor. The forged-grant demonstration (§6.8) is a client-side trust result on a modified local copy, not a server exploit. Our opinion, labelled as opinion: software people trust should not collect this much about the machine without a visible consent step, and privacy that users cannot check is weak privacy. The response this repository aims for is to **open the box, decode every layer, publish the receipts, and let anyone reproduce the result**, with each claim tied to a measured run.

---

## 7. Benchmarks (measured on this Mac, not estimates)

![Benchmarks](figures/08-benchmarks.png)

Machine: Apple Silicon M5 Pro (`arm64`), Node `v24.22.1`, Python `3.9.6`. Full data in `BENCHMARKS.json`. Every number below is measured unless the word *(extrapolated)* is stated.

| Benchmark | Measured result | Notes |
|---|---|---|
| Offline VM run (`harness.mjs`, auto stubs) | **55.08 ± 1.13 ms** wall (n=7; min 53.74, max 57.08 ms) | Peak RAM **66 MB**; 146 asks; 439 host bridge calls; 8,291 B output |
| Effect of stub style on behaviour | `ASK_MODE=null`: **128 asks**, v=19, e=116 (~**50.65 ms** warm; **159.68 ms** cold first run). `ASK_MODE=auto`: **146 asks**, v=50, e=78 (~**51.06 ms**) | Returning plausible types instead of `null` changes control flow by 18 asks and 31 field outcomes at nearly zero runtime cost |
| `decode_all.py` end to end | **239.62 ± 3.13 ms** wall (5 cold runs), **22.6 MB** peak RAM | 12,933 strings/s classified; scans memory at 8.09 MB/s |
| Heap string-extraction stage alone | **175.26 ± 1.39 ms** (7 runs) | **73%** of total decoder time is scanning raw bytes; classification + writing is ~64 ms |
| Causal field mapping throughput | 8 parallel VM runs finished in **0.073 s** (**110 runs/s**) | *(Extrapolated)* 146-run mapping campaign: ~**1.3 s** at 8-way parallel (~**8.0 s** sequential) |
| Host P-256 ECDH (`computeSecret`, Node) | **17,581 ops/s** | ~57 µs per key agreement |
| Host SHA-256 (8.2 KB input, Node) | **323,533 ops/s** | ~3 µs per hash |
| Host AES-256-CTR (8 KB blocks, Node) | **639,946 ops/s** (**~5.0 GB/s**) | The symmetric cipher is practically free compared to ECDH or the VM itself |
| Python `hashlib.sha256` (32-byte input) | **~6.04 M hashes/s** (timeit, 5×200,000 digests best of 5) | *(Extrapolated)* 10⁶ guesses = **0.17 s** on one Python core — shows why only *unusual* preimages stay secret against SHA-256 |

Why one run of the VM takes ~55 ms while raw AES-CTR is 5 GB/s: almost all of the time is the **bytecode interpreter** executing its own loops and making 146 string-based question calls, not encryption.

---

## 8. Boundaries, honesty and cleanup state

- **Secrets in this repository.** No grant, account token, session cookie or prompt contents are committed, and `key.hex` (the container decryption key from the published research's grant) is intentionally **not** included. Offline reproduction uses our own synthetic grants. Some research steps used our own account session (§6.8). Temporary copies of session material were made during research outside this repository, and their removal has not been independently verified.
- **Live contact with the service was limited.** The live check sent read requests and `device_check_token` requests from our own account session, without modified data. Those requests returned `204` and no grant was issued. The forged-grant demonstration ran only on a **local copy** of the app behind a local MITM proxy, and the server never received it. The Windows native addon was not faked or disassembled by us; macOS runs used explicit stubs (plus the local copy, `docs/13`).
- **License:** MIT (`LICENSE`). Use it on your own machine / your own account; payload binaries are fetched upstream under pinned hashes, never redistributed.
- **Our evidence is the code and our own runs.** It comes from the published packages and analysis by LiteLoaderCC plus everything we executed ourselves. Where our results match theirs (8,291 B output, 153-ask shape on Windows), we cite their published Windows figures separately from our 146/50 macOS-stub figures.
- **Known unsolved items (summary):** 149 of the 183 watchlist rows still open — 34 decoded: 7 tools names + 27 port labels (§6.5; attempts in `docs/05-cracking/`); exact 136-field ↔ 153-ask correspondence on Windows (we causally mapped 86 fields on Mac stubs; the full 158-field / 146-ask dump is `docs/10-collection-inventory/`); native semantics of the single-letter asks `b,i,j,n,r,y,P` (`docs/08-single-letter/` — `u` etc. solved); the origin of the 8-hex field IDs (opaque init-time constants, no runtime hash — `docs/07-field-ids/`, offline derivation open); a **live server grant** (endpoint reached with our own session; returns 204 because flag `4002574122` is `false/defaultValue` for the account — `docs/12-live-endpoint/`); the hardware-key `d39`/`a:3` interaction and `d129` path (documented, not wired); server-side scoring (not in the binary). Demonstrated locally: forged-grant + fake-payload PoC on a copy of the app (`docs/13-forged-grant-poc/`). Solved earlier: `padKey` KDF, 16-byte tag, watchlist hash format and shapes gate, single-letter `u`, X-Wing HPKE wrap layout, 19.39161.4 payload decode.
- **Proxy cleanup:** the proxy setup in this repo cleans itself up with `proxy/proxy_ctl.sh teardown` (stops the proxy and any Claude process launched with our `--proxy-server` flag, and removes the `mitmproxy` CA from your login keychain). If you ran a capture yourself, see `GUIDANCE.md` for the short teardown checklist.

---

## 9. Manual step-by-step (if you want to run each piece yourself)

```sh
D=$(pwd)     # repo root
W=$(mktemp -d) && mkdir -p "$W/run" && cd "$W/run"

# The harness looks for 20.3155.1/ and out-20/ NEXT TO ITS OWN FILE,
# and writes memory dumps and asks-observed.json next to itself — so stage them together.
cp "$D/tools/harness.mjs" .
ln -s "$D/payload/20.3155.1" 20.3155.1
ln -s "$D/payload/out-20" out-20

FIDS=$(tr -d '\n' < "$D/payload/field-ids.txt")
G=$(node "$D/tools/make_grant.mjs" "$(printf '01%.0s' {1..32})" 1 "$FIDS")

TAIL="$FIDS" ASK_MODE=auto CHALLENGE=testchal \
  REPORT_PATH="$PWD/report.json" CRYPTO_OUT="$PWD/crypto.json" \
  node harness.mjs run "$G"

python3 - <<'EOF'
import json
b = open('return-run.bin', 'rb').read()
r = json.loads(open('report.json').read().replace('undefined', 'null'))
a = json.load(open('asks-observed.json'))
print('output bytes:', len(b), 'header:', b[:2].hex())
print('asks:', len(a), 'fields:', len(r['v']), 'errors:', len(r['e']))
EOF

# Now decode strings from that exact memory dump:
mkdir -p "$W/dec" && cd "$W/dec"
cp "$D/tools/decode_all.py" .
cp "$D/data/field-ids.txt" "$D/data/decoded-sha256.txt" .
cp -R "$D/data/map" map
mkdir -p 20.3155.1 && cp "$D/data/20.3155.1/asks.txt" 20.3155.1/
cp "$W/run/mem-after-run.bin" "$W/run/asks-observed.json" .
PYTHONDONTWRITEBYTECODE=1 python3 -I -B decode_all.py
ls decoded/   # strings-classified.tsv, shift8-decoded.tsv, ask-legend.md, field-map.tsv, DECODE_REPORT.md …
```

To decrypt the raw `umber-finch.bin` container yourself you need a `key.hex` file containing the 64 hex characters of a container key (`grant[0:32]` from a grant you are authorized to use). `tools/decrypt.mjs` reads `key.hex` from its own folder and `--input` / `--out` flags; it insists **exactly one** GCM block authenticate.

---

## 10. Folder map

```
README.md                      <- main report; start with the navigation links above
GUIDANCE.md                    <- setup and commands: offline decode, VM, layers, proxy capture, cleanup
QA.md                          <- historical QA receipts (run verify_all.sh for current local verification)
verify_all.sh                  <- local verifier: integrity, regressions, offline repro, QA and proxy checks
.github/workflows/verify.yml   <- Ubuntu and macOS hosted verification workflow
LICENSE                        <- MIT (use on your own machine/account; no Anthropic binaries redistributed)
docs/                          <- technique map: how it was done (01-payload … 13-forged-grant-poc; see docs/README.md)
run_offline_repro.py           <- one-command offline proof (runs VM + decode, checks results)
figs.py                        <- regenerates all 12 figures/*.png from local data and measurements
vm/
  hackthropic_vm.mjs            <- open-source Hackthropic VM host (runs program.wasm offline, pluggable ask stub)
  re_layers.py                  <- runs the VM and decodes every layer L0–L6 into vm/layers/*.json
  verify_crypto.py              <- pure-Python re-derivation of padKey / Kmac / 16-byte tag (test vector + any run)
  watchlist.py                  <- watchlist config extractor, shapes gate, salted-hash/row format, candidate tester
  finch_wrap.py                 <- pure-Python ML-KEM-768 + X-Wing + HPKE Base wrap/unwrap for the final request (--self-test)
  field_ids_probe.py            <- where the 8-hex field IDs come from (checks|hash|sweep|patch)
  finch_client.py               <- wire-accurate device_check_token client emulator (offline-only: --self-test, --dry-run)
  layers/                       <- committed layer dumps (container, plaintext, descriptor, wasm, memory, asks, index)
  run/                          <- created when you run the VM (git-ignored): 8,291 B output, report, crypto, memory
BENCHMARKS.json                <- raw measured benchmark numbers
SHA256SUMS                     <- hashes of all repo files (shasum -a 256 -c SHA256SUMS)
tests/                         <- verification regression tests and figure layout checks
figures/                       <- 12 rendered PNGs; sources are defined in figs.py
proxy/
  proxy_ctl.sh                 <- setup / trust-ca / start / launch-claude / status / stop / teardown
  src/atlas-egress             <- original CLI entrypoint
  src/atlas_core/egress_observatory/  <- capture addon, policy, capture store, CLI and tests
tools/                         <- harness.mjs, decrypt.mjs, make_grant.mjs, decode_all.py, map_asks.py, benchmark.py,
                                  collection_inventory.py (joined field/ask dump generator)
payload/                       <- fetch_payload.py (downloads the upstream payload, verifies pinned hashes, decrypts locally)
                                  git-ignored generated files: 20.3155.1/, out-20/, SHA256SUMS, field-ids.txt
data/                          <- all decoded tables (TSV/JSON), mapping results, baseline report JSON, watchlist
                                  (watchlist-config.json = all 183 rows + salts + shapes; watchlist-cracked.tsv = 7 cracked tools names; watchlist-ports-labels.tsv = all 27 ports → label;
                                   field-inventory.tsv = all 158 fields; ask-inventory.tsv = all 146 observed asks; ask-letters.tsv = 12 letters)
```
