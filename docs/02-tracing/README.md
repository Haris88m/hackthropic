# 02 — Seeing inside the wasm VM: tracing, patching, decoding the bytecode

`program.wasm` is not a normal program. It is a tiny virtual machine: a JavaScript-like stack
language compiled to a custom bytecode that lives in the wasm's linear memory, executed by one
big dispatcher function. The wasm exposes a host bridge: whenever the bytecode needs something
from the outside world (read a property, call a function, do a `try`) it calls a wasm import
with a small opcode + arguments, and our JS host (`vm/hackthropic_vm.mjs`) performs it.

That bridge is both the interface *and* the doorway for tracing.

## Level 1 — the host-bridge trace (no patching needed)

```sh
node vm/hackthropic_vm.mjs --trace --out /tmp/run
# -> /tmp/run/trace.jsonl: one JSON line per host call (name, operands, counts)
```

The VM host only ever reaches the outside world through `hostAct(opcode, a, b)`. The `--trace`
flag logs every one of those calls. It tells you which host actions happen and in what order
(e.g. `X_METHOD_B` for each of the 146 asks, `X_GET`, `X_SET`, …) but not the bytecode steps
between them.

## Level 2 — patching the wasm to trace every bytecode step

To see *inside* the VM we edited the text disassembly (`program.wat`) and recompiled it locally
(the python `wasmtime` package has `wat2wasm`). Two small, surgical patches:

1. **Step sentinel (opcode 999).** In the dispatcher function (func 68), immediately before its
   `br_table` dispatch, we inserted a call to the host:
   `hostAct(999, pc-1, (opcode<<24) | sp)`. The host logs, for each executed bytecode
   instruction: the program counter, the opcode, the stack pointer and the top four stack slots
   (decoded with the same slot encoding the host bridge already knows).
2. **SHA-256 input tap (opcode 998).** In the wasm SHA-256 core (func 14), right after the
   message is assembled in its scratch buffer, we inserted `hostAct(998, bufferPtr, length)`.
   The host reads those bytes and logs them. This is what showed, for example, the exact 22
   bytes that get hashed when a port candidate is checked.

Both sentinels only log; they do not change program behaviour. The patched wasm is built from
the repo's `program.wat` on the fly and kept out of the repo (it contains Anthropic code either
way — the repo fetches the payload instead).

### The bytecode address mask

Encoded opcodes are not plain bytes: the dispatcher decodes byte at address `pc` with

```
op = mem[pc] XOR ((((pc ^ 0xE3EAD169) * 0xBEADC899) & 0xFFFFFFFF) >>> 24)
```

so a static reading of memory needs that one-line function to see instruction boundaries. Some
opcodes also carry 1–2 operand bytes, each masked the same way and XOR-ed with that opcode's own
constant (for example the "load from pool" opcode 11 decodes its operand little-endian then
XORs 59691; the "push constant" opcode 12 decodes big-endian then XORs 44729). We worked those
formats out one opcode at a time by comparing the trace values with the raw bytes.

## What the trace gave us

With the step trace + address mask + operand decoding, the VM became readable:

- the field-by-field evaluation loop (each report field is a small function; the dispatcher
  stringifies results and records errors into `e`);
- the ECDH / `pad` / sealing call sequence and the HKDF-like derivation (→ folder 03);
- the watchlist check path: the `shapes` gate loop, the salted `^name$` hashing and the
  256-bucket lookup (→ folder 04).

### Instructions to repeat the basics

```sh
# 1. plain host view
node vm/hackthropic_vm.mjs --out /tmp/run --trace

# 2. if you want to rebuild a patched wasm yourself:
#    - read payload/20.3155.1/program.wat
#    - add `(local i32 ...)` to func 68, insert hostAct(999,...) before `br_table`
#    - add hostAct(998,...) after `memory.copy` in func 14
#    - wasmtime.wat2wasm(text) -> bytes; rebuild
#      u32be(len(desc)) || descriptor.json || wasm   (that is container.plain.bin)
```
