# 01 — Getting the payload (the container, descriptor and wasm)

## The problem

Claude Desktop ships `resources/umber-finch.bin` on Windows. It is small (~190 KB) and looks
like random bytes. Without the key you cannot see what is inside — and the key is not in the
app, it comes from the server when the device-check feature is enabled.

## What the file is (structure)

`umber-finch.bin` is a list of self-contained encrypted blocks:

```
u32be(L) || nonce[12] || ciphertext[L-28] || tag[16]
```

- `L` counts nonce + ciphertext + tag (not the 4-byte length header).
- Each block is AES-256-GCM, no AAD, tag length 16.
- The key is the first 32 bytes of a server-issued *grant* (decoded from the grant token).
- The program tries the blocks in order; whichever GCM tag verifies is the container.

Once decrypted, the plaintext is:

```
u32be(H) || descriptor JSON (H bytes) || program.wasm (rest)
```

The JSON is `{c, n}` — `c` is a table of opcode / type / slot constants used by the wasm, `n` is
the names of the wasm imports and exports. That descriptor is the ABI between the wasm VM and
its host.

## How we got it (recipe)

1. The public research repo (LiteLoaderCC) publishes the payload files, and other researchers
   published a research key for one version's container block.
2. `payload/fetch_payload.py` downloads the upstream files and checks each against the
   **pinned SHA-256** we analysed (the hashes are inside the script). If one byte differs, the
   script refuses to continue.
3. It decrypts the container locally with the research key (transiently — `key.hex` is never
   committed), and writes `payload/out-20/container.plain.bin`.
4. The git-ignored generated files are `payload/20.3155.1/*` and `payload/out-20/*`, so the repo
   itself never redistributes Anthropic binaries.

### Commands

```sh
python3 -B payload/fetch_payload.py      # fetch + verify pinned hashes + decrypt locally
python3 -B run_offline_repro.py          # run the VM offline and confirm baseline numbers
```

## What this gave us

- The real `program.wasm` (61,712 bytes, SHA-256 `1efe5bdf…`) and its descriptor — the only
  trustworthy source of truth for everything that follows.
- A reproducible, hash-pinned pipeline: anyone can rebuild the exact same inputs.

## Notes / trust boundaries

- `key.hex` only decrypts the *container*; it is not a server credential and is not committed.
- The offline run uses **our own synthetic grant** (a fresh P-256 keypair + chosen marker byte),
  never a real Anthropic grant.
- Anthropic's binaries are not redistributed here; the fetch script pulls them from the public
  research repo under pinned hashes.
