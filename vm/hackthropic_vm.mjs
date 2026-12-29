#!/usr/bin/env node
// Hackthropic VM — open-source offline host for the umber-finch Wasm bytecode interpreter.
//
// What this is: a clean-room re-implementation of the *host side* of Claude Desktop's
// umber-finch device-check VM, reconstructed from the published worker code
// (worker-extract.txt) and verified by running the real program.wasm offline.
//
// It executes the genuine payload (payload/out-20/container.plain.bin) with NO network,
// NO Electron and NO native addon. Every "ask" (native OS query) is answered by a
// pluggable stub so you can study the VM's behaviour safely on any OS.
//
// ─── The layers of the VM (see vm/re_layers.py for the full dumps) ─────────────────
//   L0  container      umber-finch.bin = AES-256-GCM candidate blocks (key = grant[0:32])
//   L1  plaintext      u32be(H) || descriptor JSON || program.wasm
//   L2  descriptor     {c: opcode/type/slot numbers, n: import/export names}  -> ABI table
//   L3  wasm module    custom bytecode interpreter; imports hostAct/hostGrew/hostRaise
//   L4  host bridge    the X_* opcode handlers below (JS side of the interpreter)
//   L5  host env       agree (ECDH), pad (AES-CTR keystream), random, wrap  +  app.ask
//   L6  output         fixed 8,291-byte sealed report: 04 marker | epk65 | iv16 | ct8192 | tag16
//
// ─── Usage ────────────────────────────────────────────────────────────────────────
//   node vm/hackthropic_vm.mjs                       # default offline run (146 asks, stubs)
//   node vm/hackthropic_vm.mjs --ask-mode null       # null answers -> 128 asks, v=19
//   node vm/hackthropic_vm.mjs --trace               # write trace.jsonl of host bridge calls
//   node vm/hackthropic_vm.mjs --grant <base64url>   # use a synthetic grant (tools/make_grant.mjs)
//   node vm/hackthropic_vm.mjs --out /tmp/run        # where artifacts are written
//
// Outputs (in --out, default vm/run/): return-run.bin (8,291 B sealed report),
// report.json (decrypted JSON envelope), crypto.json (all key/iv/tag material observed),
// asks-observed.json (every ask spec + argument), mem-after-run.bin (full VM memory),
// trace.jsonl (with --trace), summary.json.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

// ─── CLI ──────────────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2);
const opt = (name, def) => {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] != null && !argv[i + 1].startsWith("--") ? argv[i + 1] : def;
};
const flag = (name) => argv.includes(name);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const CFG = {
  plain: path.resolve(opt("--plain", path.join(ROOT, "payload/out-20/container.plain.bin"))),
  descriptor: path.resolve(opt("--descriptor", path.join(ROOT, "payload/20.3155.1/descriptor.json"))),
  out: path.resolve(opt("--out", path.join(HERE, "run"))),
  grant: opt("--grant", ""),
  challenge: opt("--challenge", "testchal"),
  askMode: opt("--ask-mode", "auto"),
  system: Number(opt("--system", 4)),
  fieldIds: opt("--field-ids", path.join(ROOT, "payload/field-ids.txt")),
  marker: Number(opt("--marker", 2)),
  mutate: argv.includes("--mutate") ? Number(opt("--mutate", -1)) : -1,
  trace: flag("--trace"),
  zero: flag("--zero"),
  stubRand32: opt("--stub-rand32", ""),
  stubRand16: opt("--stub-rand16", ""),
  stubAgree: opt("--stub-agree", ""),
};
fs.mkdirSync(CFG.out, { recursive: true });

// ─── L1/L2: load plaintext container and descriptor ───────────────────────────────
const plain = fs.readFileSync(CFG.plain);
const dlen = plain.readUInt32BE(0);
const wasm = plain.subarray(4 + dlen);
const desc = JSON.parse(fs.readFileSync(CFG.descriptor, "utf8"));
const c = desc.c, n = desc.n;

// ─── L4: host bridge state (the JS half of the interpreter) ───────────────────────
// Value slots are 8 bytes: [low u32][high u32 = tag << 16]. Strings/arrays/bytes live in
// wasm memory with a 16-byte header; host objects (functions, arrays, Uint8Array) live in
// the JS heap table `d` and are referenced by index.
const d = [undefined], f = [], p = [], m = new Map();
let h, g, _, v, y;
const views = () => { const e = y[n.memory].buffer; h = new Uint32Array(e); g = new Uint16Array(e); _ = new Uint8Array(e); v = new Float64Array(e); };
const hostRef = (e) => d.push(e) - 1;
const setSlot = (tag, low, at = c.OUT) => { h[at / 4] = low; h[at / 4 + 1] = tag << 16; };
const readString = (ptr) => {
  const len = h[ptr / 4];
  const cached = h[ptr / 4 + 2];
  if (!cached) h[ptr / 4 + 2] = hostRef(Buffer.from(_.subarray(ptr + 16, ptr + 16 + len * 2)).toString("utf16le"));
  return d[h[ptr / 4 + 2]];
};
const readSlot = (at) => {
  const low = h[at / 4], tag = h[at / 4 + 1] >>> 16;
  return tag < 65529 ? v[at / 8]
    : tag === c.T_STRING ? readString(low)
    : tag === c.T_HOST || tag === c.T_LONG ? d[low]
    : tag === c.T_BOOL ? !!low
    : tag === c.T_NULL ? null
    : undefined;
};
const makeString = (s) => {
  const t = y[n.receive](c.TEXT, s.length);
  for (let i = 0; i < s.length; i++) g[t / 2 + 8 + i] = s.charCodeAt(i);
  h[t / 4 + 2] = hostRef(s);
  return t;
};
const writeSlot = (at, val) => {
  if (typeof val == "bigint") val = Number(val);
  if (typeof val == "number") v[at / 8] = Number.isNaN(val) ? NaN : val;
  else if (typeof val == "boolean") setSlot(c.T_BOOL, +val, at);
  else if (val === null) setSlot(c.T_NULL, 0, at);
  else if (val === void 0) setSlot(c.T_UNDEFINED, 0, at);
  else if (typeof val == "string" && val.length > 2048) setSlot(c.T_LONG, hostRef(val), at);
  else {
    let k = m.get(val);
    if (!k) {
      if (typeof val == "string") { const s = makeString(val); k = d.length - 1; f[k] = s; p[k] = c.T_STRING << 16; }
      else {
        k = hostRef(val); f[k] = k;
        p[k] = c.T_HOST << 16 | (typeof val == "function" ? c.H_FUNCTION : Array.isArray(val) ? c.H_ARRAY : val instanceof Uint8Array ? c.H_BYTES : c.H_OBJECT);
      }
      m.set(val, k);
    }
    h[at / 4] = f[k]; h[at / 4 + 1] = p[k];
  }
};
const readArgs = (at, count) => Array.from({ length: count }, (_, i) => readSlot(at + i * 8));
const newArray = (arr) => { const t = y[n.receive](c.ARRAY, arr.length); arr.forEach((val, i) => writeSlot(h[t / 4 + 7] + i * 8, val)); setSlot(c.T_OBJECT, t); };
const enter = (entry, argc) => { const r = y[n.enter](entry, argc), o = readSlot(c.OUT); if (r) throw o; return o; };
const out1 = (fn) => (a, b, rawA, rawN) => writeSlot(c.OUT, fn(a, b, rawA, rawN));
const callMethod = out1((obj, key, rawA, rawN) => Reflect.apply(getOwn(obj, key), obj, readArgs(rawA, rawN)));
const GLOBALS = { String, Number, Math, Object: (e) => Object(e), Reflect: {}, Array, Promise, Uint8Array, queueMicrotask };
const FN_OK = new Set(["length", "message", "call"]);
const FN_BLOCKED = new Set(["constructor", "caller", "callee", "arguments"]);
const getOwn = (obj, key) => { const s = String(key); if (FN_OK.has(s)) return obj[s]; if (FN_BLOCKED.has(s)) throw TypeError(); return Object.hasOwn(obj, s) ? obj[s] : void 0; };
const coded = (e) => Object.assign(Error(e), { code: e });

// Every X_* opcode the interpreter can request through hostAct. These are the
// *complete* set of ways the bytecode can affect the outside world.
const OPCODES = {
  X_NULL: () => { throw TypeError(); },
  X_FULL: () => { throw coded("memory"); },
  X_GET: out1(getOwn), X_GET_B: out1(getOwn), X_METHOD: callMethod, X_METHOD_B: callMethod,
  X_SET: (obj, key) => { if (!(obj instanceof Error) || key !== "message") throw TypeError(); obj.message = String(readSlot(c.C)); },
  X_CALL: out1((fn, thisArg, rawA, rawN) => Reflect.apply(fn, thisArg, readArgs(rawA, rawN))),
  X_IN: out1((a, b) => a in b),
  X_GLOBAL: out1((name, t) => { if (!t && !Object.hasOwn(GLOBALS, name)) throw ReferenceError(); return getOwn(GLOBALS, name); }),
  X_KEYS: (obj) => newArray(Object.keys(obj)),
  X_STRING: out1((e) => String(e)),
  X_NUMBER: out1((e) => Number(e)),
  X_LOOSE: out1((a, b) => a == b),
  X_MOD: out1((a, b) => a % b),
  X_POW: out1((a, b) => a ** b),
  X_LIST: (e) => newArray([...e]),
  X_TEXT: (s) => { if (s.length > 65536) throw RangeError(); const t = h[c.A / 4]; setSlot(c.T_STRING, f[t] || (f[t] = makeString(s))); },
  X_BYTES: (e) => { const t = new Uint8Array(e), nn = y[n.receive](c.BYTES, t.length); _.set(t, h[nn / 4 + 7]); setSlot(c.T_OBJECT, nn); },
  X_BACK: (dst, _t, src) => _.set(dst, src),
  X_OBJECT: out1(() => ({})),
  X_ARRAY: out1(() => []),
  X_COPY: out1((_e, _t, rawA, rawN) => _.slice(rawA, rawA + rawN)),
  X_WRAP: out1((_e, _t, entry) => function (...args) { writeSlot(c.STAGE, this); args.slice(0, 8).forEach((a, i) => writeSlot(c.STAGE + 8 + i * 8, a)); return enter(entry, Math.min(args.length, 8)); }),
  X_TRY: (_e, _t, rawA, rawN) => y[n.attempt](rawA, rawN),
  X_BIND: () => { const e = h[c.A / 4]; p[e] = h[c.B / 4 + 1]; f[e] = h[c.B / 4]; },
};
const OP_BY_ID = new Map(Object.entries(OPCODES).map(([k, fn]) => [c[k], fn]));
const nullProto = (e) => Object.assign(Object.create(null), e);

const log = (...a) => console.error("[hackthropic]", ...a);
let hostCalls = 0;
const hostActCounts = {};

// ─── L3: instantiate the wasm interpreter with the bridge ─────────────────────────
const { instance } = await WebAssembly.instantiate(wasm, nullProto({
  [n.module]: nullProto({
    [n.hostAct]: (op, t, rawN) => {
      hostCalls++;
      const name = Object.keys(c).find((k) => c[k] === op) || "?" + op;
      hostActCounts[name] = (hostActCounts[name] || 0) + 1;
      try {
        const a = readSlot(c.A), b = readSlot(c.B);
        if (CFG.trace) {
          const brief = (z) => typeof z === "string" ? z.slice(0, 120) : z instanceof Uint8Array ? `<u8 ${z.length}>` : Array.isArray(z) ? `<arr ${z.length}>` : typeof z === "function" ? "<fn>" : typeof z === "object" && z ? "<obj>" : z;
          fs.appendFileSync(path.join(CFG.out, "trace.jsonl"), JSON.stringify({ i: hostCalls, name, a: brief(a), b: brief(b), t, n: rawN }) + "\n");
        }
        const fn = OP_BY_ID.get(op);
        if (!fn) throw Error("unknown opcode " + op + " " + name);
        fn(a, b, t, rawN);
        return 0;
      } catch (err) {
        writeSlot(c.OUT, err);
        return 1;
      }
    },
    [n.hostGrew]: () => views(),
    [n.hostRaise]: () => { throw Error("hostRaise"); },
  }),
}));
y = instance.exports;
views();

// ─── unpack loop: the wasm decrypts/initialises its own bytecode and data ─────────
let entryAddr = 0, iters = 0;
for (; !entryAddr && iters < 100; iters++) entryAddr = y[n.unpack]();
fs.writeFileSync(path.join(CFG.out, "mem-after-unpack.bin"), Buffer.from(y[n.memory].buffer));

const entry = enter(entryAddr, 0); // enter(I, 0) returns the program as a JS function
fs.writeFileSync(path.join(CFG.out, "mem-after-enter0.bin"), Buffer.from(y[n.memory].buffer));
if (typeof entry !== "function") { log("entry is not a function:", typeof entry); process.exit(1); }

// ─── L5: grant, host env and the pluggable ask stub ───────────────────────────────
const fieldIds = fs.existsSync(CFG.fieldIds) ? fs.readFileSync(CFG.fieldIds, "utf8").split(/\s+/).filter(Boolean) : [];
let grantB64 = CFG.grant;
if (!grantB64) {
  // Synthetic grant: random P-256 server key, marker byte, 65-byte pubkey at [33:98],
  // requested-field-ID tail at [98:] (hex text sliced into 8-char groups by the wrapper).
  const srv = crypto.createECDH("prime256v1"); srv.generateKeys();
  const tail = Buffer.from(fieldIds.join(""), "hex");
  const g = Buffer.alloc(98 + tail.length, 0);
  srv.getPublicKey().copy(g, 33);
  g[32] = CFG.marker;
  tail.copy(g, 98);
  grantB64 = g.toString("base64url");
}
const grant = Buffer.from(grantB64, "base64url");
const nextBuf = grant.subarray(32, 98); // marker + peer pubkey (65 B)
const topArgs = grant.toString("hex", 98).match(/.{8}/g) ?? [];

const asks = [];
const autoBufSize = (parts) => {
  if (parts.length < 5) return 64;
  const s = parts[parts.length - 2] === "" ? parts[parts.length - 1] : parts[parts.length - 2];
  return Math.max(0, Math.min(4096, Number(s) || 64));
};
const sentinel = (idx, pre) => {
  const tag = `SENT${String(idx).padStart(3, "0")}`;
  if (pre === "k" || pre === "c") return idx % 2 === 0;
  if (pre === "d") return 100000 + idx;
  if (["f", "g", "U", "l"].includes(pre)) {
    const sz = autoBufSize(String(asks[idx][0]).split("|"));
    if (!sz) return 100000 + idx;
    const buf = Buffer.alloc(sz);
    Buffer.from(tag.padEnd(sz, "X")).copy(buf, 0, 0, Math.min(sz, tag.length + 2));
    return buf;
  }
  return tag;
};
// Pluggable native-query stub. Modes: null | str | buf | num | auto (typed by prefix).
const ask = (name, args) => {
  const idx = asks.length;
  asks.push([name, args]);
  const parts = String(name).split("|");
  const pre = parts[0];
  if (idx === CFG.mutate) return sentinel(idx, pre);
  switch (CFG.askMode) {
    case "null": return null;
    case "str": return "";
    case "buf": return Buffer.alloc(16);
    case "num": return 0;
    case "auto":
      if (pre === "v") return "1";
      if (pre === "k") return false;
      if (["f", "g", "U", "l"].includes(pre)) return Buffer.alloc(autoBufSize(parts));
      if (pre === "c") return true;
      if (["a", "E", "i", "s", "r", "o"].includes(pre)) return "";
      return null;
    default: return null;
  }
};
const app = {
  system: CFG.system, pid: process.pid,
  given: { notice: "notice", a: "/tmp", b: null, c: false, g: false },
  versions: process.versions, notice: "notice", ask,
};

const ecdh = crypto.createECDH("prime256v1"); ecdh.generateKeys();
let wraps = 0, padKey = null, padIv = null;
const envTrace = [], cryptoRec = {};
const hex = (b) => Buffer.from(b).toString("hex");
let out;
try {
  out = entry(topArgs, CFG.challenge, nextBuf[0], nextBuf.subarray(1), {
    agree: (peer) => {
      const res = CFG.zero ? Buffer.alloc(97)
        : CFG.stubAgree ? Buffer.from(CFG.stubAgree, "hex")
        : Buffer.concat([ecdh.getPublicKey(), ecdh.computeSecret(peer)]);
      envTrace.push(["agree", peer.length, res.length]);
      Object.assign(cryptoRec, { peer: hex(peer), agree: hex(res), shared: hex(res.subarray(65)) });
      return res;
    },
    pad: (key, iv, len) => {
      padKey = Buffer.from(key); padIv = Buffer.from(iv);
      envTrace.push(["pad", key.length, iv.length, len]);
      Object.assign(cryptoRec, { padKey: hex(key), padIv: hex(iv), padLen: len });
      return CFG.zero ? Buffer.alloc(len) : crypto.createCipheriv("aes-256-ctr", key, iv).update(Buffer.alloc(len));
    },
    random: (len) => {
      const res = len === 32 && CFG.stubRand32 ? Buffer.from(CFG.stubRand32, "hex")
        : len === 16 && CFG.stubRand16 ? Buffer.from(CFG.stubRand16, "hex")
        : CFG.zero ? Buffer.alloc(len) : crypto.randomBytes(len);
      envTrace.push(["random", len]);
      cryptoRec["random" + len] = hex(res);
      return res;
    },
    wrap: (pub, payload) => { wraps++; log("wrap called (unused by this program):", pub?.length, payload?.length); },
  }, app);
} catch (e) { log("entry threw:", e && e.message); }

// ─── L6: outputs ──────────────────────────────────────────────────────────────────
const summary = { unpackAddr: entryAddr, unpackIters: iters, hostCalls, hostActCounts, wraps, envTrace };
if (out instanceof Uint8Array) {
  const ob = Buffer.from(out);
  fs.writeFileSync(path.join(CFG.out, "return-run.bin"), ob);
  Object.assign(cryptoRec, {
    header: ob.subarray(0, 2).toString("hex"), epk: ob.subarray(2, 67).toString("hex"),
    iv: ob.subarray(67, 83).toString("hex"), ct: ob.subarray(83, ob.length - 16).toString("hex"),
    tag: ob.subarray(ob.length - 16).toString("hex"), out: ob.toString("hex"), challenge: CFG.challenge,
  });
  summary.outputBytes = ob.length;
  if (ob.length > 83 && padKey) {
    const txt = crypto.createDecipheriv("aes-256-ctr", padKey, padIv).update(ob.subarray(83, ob.length - 16)).toString("utf8").replace(/ +$/, "");
    fs.writeFileSync(path.join(CFG.out, "report.json"), txt);
    try {
      const r = JSON.parse(txt.replace(/\bundefined\b/g, "null"));
      summary.report = { v: Object.keys(r.v || {}).length, e: (r.e || []).length };
    } catch { /* report not JSON in this mode */ }
  }
}
fs.writeFileSync(path.join(CFG.out, "crypto.json"), JSON.stringify(cryptoRec, null, 1));
fs.writeFileSync(path.join(CFG.out, "asks-observed.json"), JSON.stringify(asks, null, 1));
fs.writeFileSync(path.join(CFG.out, "mem-after-run.bin"), Buffer.from(y[n.memory].buffer));
summary.asks = asks.length;
fs.writeFileSync(path.join(CFG.out, "summary.json"), JSON.stringify(summary, null, 1));
console.log(JSON.stringify(summary));
