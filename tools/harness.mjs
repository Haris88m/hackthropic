#!/usr/bin/env node
// Offline re-host of the umber-finch wasm VM (host ABI reconstructed from
// evidence/umber-finch/20.3155.1/worker-extract.txt). No network.
import fs from 'node:fs';
import crypto from 'node:crypto';

const dir = new URL('./20.3155.1/', import.meta.url).pathname;
const desc = JSON.parse(fs.readFileSync(dir + 'descriptor.json', 'utf8'));
const c = desc.c, n = desc.n;
const plain = fs.readFileSync(new URL('./out-20/container.plain.bin', import.meta.url));
const dlen = plain.readUInt32BE(0);
const wasm = plain.subarray(4 + dlen);

const MODE = process.argv[2] || 'unpack';

// ---- host state (mirrors worker-extract.txt) ----
const d = [undefined], f = [], p = [], m = new Map();
let h, g, _, v, y;
const b = () => { const e = y[n.memory].buffer; h = new Uint32Array(e); g = new Uint16Array(e); _ = new Uint8Array(e); v = new Float64Array(e); };
const x = (e) => d.push(e) - 1;
const S = (e, t, n_ = c.OUT) => { h[n_ / 4] = t; h[n_ / 4 + 1] = e << 16; };
const C = (e) => {
  if (process.env.DBG_C) log('C', 'e=', e, 'len=', h[e / 4], 'idx=', h[e / 4 + 2], 'sub', e + 16, e + 16 + h[e / 4] * 2, 'arrlen', _.length);
  const r = d[h[e / 4 + 2] ||= x(Buffer.from(_.subarray(e + 16, e + 16 + h[e / 4] * 2)).toString('utf16le'))];
  if (process.env.DBG_C) log('C -> ', typeof r, String(r).length, JSON.stringify(String(r).slice(0, 20)));
  return r;
};
const w = (e) => {
  const t = h[e / 4], tag = h[e / 4 + 1] >>> 16;
  return tag < 65529 ? v[e / 8] : tag === c.T_STRING ? C(t) : tag === c.T_HOST || tag === c.T_LONG ? d[t]
    : tag === c.T_BOOL ? !!t : tag === c.T_NULL ? null : undefined;
};
const T = (e) => { const t = y[n.receive](c.TEXT, e.length); for (let i = 0; i < e.length; i++) g[t / 2 + 8 + i] = e.charCodeAt(i); h[t / 4 + 2] = x(e); return t; };
const E = (e, t) => {
  if (typeof t == 'bigint') t = Number(t);
  if (typeof t == 'number') v[e / 8] = Number.isNaN(t) ? NaN : t;
  else if (typeof t == 'boolean') S(c.T_BOOL, +t, e);
  else if (t === null) S(c.T_NULL, 0, e);
  else if (t === void 0) S(c.T_UNDEFINED, 0, e);
  else if (typeof t == 'string' && t.length > 2048) S(c.T_LONG, x(t), e);
  else {
    let k = m.get(t);
    if (!k) {
      if (typeof t == 'string') { const s = T(t); k = d.length - 1; f[k] = s; p[k] = c.T_STRING << 16; }
      else {
        k = x(t);
        f[k] = k;
        p[k] = c.T_HOST << 16 | (typeof t == 'function' ? c.H_FUNCTION : Array.isArray(t) ? c.H_ARRAY : t instanceof Uint8Array ? c.H_BYTES : c.H_OBJECT);
      }
      m.set(t, k);
    }
    h[e / 4] = f[k]; h[e / 4 + 1] = p[k];
  }
};
const D = (e, t) => Array.from({ length: t }, (_, i) => w(e + i * 8));
const O = (e) => { const t = y[n.receive](c.ARRAY, e.length); e.forEach((val, i) => E(h[t / 4 + 7] + i * 8, val)); S(c.T_OBJECT, t); };
const k = (e, t) => { const r = y[n.enter](e, t), o = w(c.OUT); if (r) throw o; return o; };
const A = (e) => (t, nn, r, i) => E(c.OUT, e(t, nn, r, i));
const j = A((e, t, nn, r) => Reflect.apply(mO(e, t), e, D(nn, r)));
const hO = { String, Number, Math, Object: (e) => Object(e), Reflect: {}, Array, Promise, Uint8Array, queueMicrotask };
const gO = new Set(['length', 'message', 'call']);
const _O = new Set(['constructor', 'caller', 'callee', 'arguments']);
const mO = (e, t) => { const s = String(t); if (gO.has(s)) return e[s]; if (_O.has(s)) throw TypeError(); return Object.hasOwn(e, s) ? e[s] : void 0; };
const vO = (e) => Object.assign(Error(e), { code: e });
const M = {
  X_NULL: () => { throw TypeError(); },
  X_FULL: () => { throw vO('memory'); },
  X_GET: A(mO), X_GET_B: A(mO), X_METHOD: j, X_METHOD_B: j,
  X_SET: (e, t) => { if (!(e instanceof Error) || t !== 'message') throw TypeError(); e.message = String(w(c.C)); },
  X_CALL: A((e, t, nn, r) => Reflect.apply(e, t, D(nn, r))),
  X_IN: A((e, t) => e in t),
  X_GLOBAL: A((e, t) => { if (!t && !Object.hasOwn(hO, e)) throw ReferenceError(); return mO(hO, e); }),
  X_KEYS: (e) => O(Object.keys(e)),
  X_STRING: A((e) => String(e)),
  X_NUMBER: A((e) => Number(e)),
  X_LOOSE: A((e, t) => e == t),
  X_MOD: A((e, t) => e % t),
  X_POW: A((e, t) => e ** t),
  X_LIST: (e) => O([...e]),
  X_TEXT: (e) => { if (e.length > 65536) throw RangeError(); const t = h[c.A / 4]; S(c.T_STRING, f[t] || (f[t] = T(e))); },
  X_BYTES: (e) => { const t = new Uint8Array(e), nn = y[n.receive](c.BYTES, t.length); _.set(t, h[nn / 4 + 7]); S(c.T_OBJECT, nn); },
  X_BACK: (e, t, nn) => _.set(e, nn),
  X_OBJECT: A(() => ({})),
  X_ARRAY: A(() => []),
  X_COPY: A((e, t, nn, r) => _.slice(nn, nn + r)),
  X_WRAP: A((e, t, nn) => function (...args) { E(c.STAGE, this); args.slice(0, 8).forEach((a, i) => E(c.STAGE + 8 + i * 8, a)); return k(nn, Math.min(args.length, 8)); }),
  X_TRY: (e, t, nn, r) => y[n.attempt](nn, r),
  X_BIND: () => { const e = h[c.A / 4]; p[e] = h[c.B / 4 + 1]; f[e] = h[c.B / 4]; },
};
const N = new Map(Object.entries(M).map(([k2, v2]) => [c[k2], v2]));
const P = (e) => Object.assign(Object.create(null), e);

const log = (...a) => console.error('[host]', ...a);
let hostCalls = 0;
const hostActCounts = {};

const { instance: F } = await WebAssembly.instantiate(wasm, P({
  [n.module]: P({
    [n.hostAct]: (op, t, nn) => {
      hostCalls++;
      const name = Object.keys(c).find((k2) => c[k2] === op) || ('?' + op);
      hostActCounts[name] = (hostActCounts[name] || 0) + 1;
      if (process.env.DBG && hostCalls <= Number(process.env.DBG)) {
        const ra = h[c.A / 4], ta = h[c.A / 4 + 1] >>> 16, rb = h[c.B / 4], tb = h[c.B / 4 + 1] >>> 16;
        log('CALL', hostCalls, name, 'op', op, 't', t, 'n', nn, '| A val', ra, 'tag', ta, '| B val', rb, 'tag', tb);
        if (ta === c.T_STRING) log('  A str slot words', h[ra / 4], h[ra / 4 + 1], h[ra / 4 + 2], 'bytes', Buffer.from(_.subarray(ra + 16, ra + 16 + Math.min(32, h[ra / 4] * 2))).toString('hex'));
      }
      try {
        const av = w(c.A), bv = w(c.B);
        if (process.env.TRACE) {
          const brief = (z) => typeof z === 'string' ? z.slice(0, 120) : (z instanceof Uint8Array ? `<u8 ${z.length}>` : Array.isArray(z) ? `<arr ${z.length}: ${JSON.stringify(z.slice(0, 4)).slice(0, 220)}>` : typeof z === 'function' ? '<fn>' : typeof z === 'object' && z ? `<obj ${Object.keys(z).slice(0, 24).join(',')}>` : z);
          fs.appendFileSync(new URL('./trace.jsonl', import.meta.url), JSON.stringify({ i: hostCalls, name, a: brief(av), b: brief(bv), t, n: nn, full: name === 'X_LIST' ? av : undefined }) + '\n');
        }
        if (process.env.DBG && hostCalls <= Number(process.env.DBG)) log('  wA=', typeof av, typeof av === 'string' ? 'len=' + av.length + ' ' + JSON.stringify(av.slice(0, 40)) : av, '| wB=', typeof bv, typeof bv === 'string' ? JSON.stringify(bv.slice(0, 40)) : bv);
        const fn = N.get(op); if (!fn) throw Error('unknown opcode ' + op + ' ' + name); fn(av, bv, t, nn); return 0;
      }
      catch (err) {
        E(c.OUT, err);
        let da, db; try { da = w(c.A); db = w(c.B); } catch { }
        log('hostAct', name, 'err', String(err), 'A=', typeof da === 'string' ? JSON.stringify(da) : String(da), 'B=', typeof db === 'string' ? JSON.stringify(db) : String(db), 't=', t, 'n=', nn);
        return 1;
      }
    },
    [n.hostGrew]: () => b(),
    [n.hostRaise]: () => { throw Error('hostRaise'); },
  }),
}));
y = F.exports;
b();
log('memory bytes', y[n.memory].buffer.byteLength);

function dumpStrings(tag) {
  const buf = Buffer.from(y[n.memory].buffer);
  const found = [];
  // ascii-ish runs
  let cur = '';
  for (let i = 0; i < buf.length; i++) {
    const ch = buf[i];
    if (ch >= 0x20 && ch < 0x7f) cur += String.fromCharCode(ch);
    else { if (cur.length >= 6) found.push([i - cur.length, cur]); cur = ''; }
  }
  fs.writeFileSync(new URL(`./strings-${tag}.txt`, import.meta.url), found.map(([o, s]) => `${o}\t${s}`).join('\n'));
  log('strings', tag, found.length);
}

let I = 0, iters = 0;
for (; !I && iters < 100; iters++) I = y[n.unpack]();
log('unpack returned', I, 'iters', iters, 'hostCalls', hostCalls);
dumpStrings('after-unpack');
fs.writeFileSync(new URL('./mem-after-unpack.bin', import.meta.url), Buffer.from(y[n.memory].buffer));

let entry;
try { entry = k(I, 0); } catch (e) { log('enter(I,0) threw', e && e.message, e); process.exit(1); }
log('entry type', typeof entry, 'hostCalls', hostCalls, Object.entries(hostActCounts).map(([a, b2]) => a + ':' + b2).join(' '));
dumpStrings('after-enter0');
fs.writeFileSync(new URL('./mem-after-enter0.bin', import.meta.url), Buffer.from(y[n.memory].buffer));

if (MODE === 'run' && typeof entry === 'function') {
  // mirrors tce() from worker-extract.txt: grant/challenge/next/app
  let grantB64 = process.argv[3];
  if (!grantB64) {
    const srv = crypto.createECDH('prime256v1'); srv.generateKeys();
    const tail = process.env.TAIL ? Buffer.from(process.env.TAIL, 'hex') : Buffer.alloc(202, 0);
    const g = Buffer.alloc(98 + tail.length, 0);
    srv.getPublicKey().copy(g, 33);
    g[32] = 2;
    tail.copy(g, 98);
    grantB64 = g.toString('base64url');
  }
  const t = Buffer.from(grantB64, 'base64url');
  const nkey = t.subarray(0, 32);
  const nextBuf = process.argv[4] ? Buffer.from(process.argv[4], 'base64url') : t.subarray(32, 98);
  const r = nextBuf; const i = r.subarray(1);
  const asks = [];
  const askMode = process.env.ASK_MODE || 'null';
  const MUTATE = process.env.MUTATE !== undefined ? Number(process.env.MUTATE) : -1;
  const autoBufSize = (parts) => {
    if (parts.length < 5) return 64;
    const s = parts[parts.length - 2] === '' ? parts[parts.length - 1] : parts[parts.length - 2];
    const z = Number(s) || 64;
    return Math.max(0, Math.min(4096, z));
  };
  const sentinel = (idx, pre) => {
    const tag = `SENT${String(idx).padStart(3, '0')}`;
    if (pre === 'k' || pre === 'c') return idx % 2 === 0;
    if (pre === 'd') return 100000 + idx;
    if (pre === 'f' || pre === 'g' || pre === 'U' || pre === 'l') {
      const sz = autoBufSize(String(asks[idx][0]).split('|'));
      if (!sz) return 100000 + idx;
      const buf = Buffer.alloc(sz);
      Buffer.from(tag.padEnd(sz, 'X')).copy(buf, 0, 0, Math.min(sz, tag.length + 2));
      return buf;
    }
    if (pre === 'E' || pre === 'v' || pre === 'a' || pre === 'K' || pre === 'V') return tag;
    return tag;
  };
  const ask = (name, args) => {
    const idx = asks.length;
    asks.push([name, args]);
    if (process.env.TRACE_ASK) log('ASK', idx, name, args);
    const parts = String(name).split('|');
    const pre = parts[0];
    if (idx === MUTATE) return sentinel(idx, pre);
    if (askMode === 'null') return null;
    if (askMode === 'str') return '';
    if (askMode === 'buf') return Buffer.alloc(16);
    if (askMode === 'num') return 0;
    if (askMode === 'auto') {
      if (pre === 'v') return '1';
      if (pre === 'k') return false;
      if (pre === 'f' || pre === 'g' || pre === 'U' || pre === 'l') {
        return Buffer.alloc(autoBufSize(parts));
      }
      if (pre === 'c') return true;
      if (pre === 'a' || pre === 'E' || pre === 'i' || pre === 's' || pre === 'r' || pre === 'o') return '';
      if (pre === 'e') return null;
      return null;
    }
    return null;
  };
  const givenOverride = process.env.GIVEN_JSON ? JSON.parse(process.env.GIVEN_JSON) : null;
  const app = {
    system: Number(process.env.SYSTEM || 4), pid: process.pid,
    given: givenOverride || { notice: 'notice', a: '/tmp', b: null, c: false, g: false },
    versions: process.versions, notice: 'notice', ask,
  };
  const topArgs = t.toString('hex', 98).match(/.{8}/g) ?? [];
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  let wraps = 0, padKey = null, padIv = null;
  const wrapCb = (e2, t2) => { wraps++; log('WRAP called pubkey', e2?.length, 'payload', t2?.length ?? (t2 instanceof Uint8Array ? t2.length : typeof t2)); };
  const ZERO = process.env.ZERO === '1';
  const envTrace = [];
  const cryptoRec = {};
  const rand32Stub = process.env.STUB_RAND32 ? Buffer.from(process.env.STUB_RAND32, 'hex') : null;
  const rand16Stub = process.env.STUB_RAND16 ? Buffer.from(process.env.STUB_RAND16, 'hex') : null;
  const agreeStub = process.env.STUB_AGREE ? Buffer.from(process.env.STUB_AGREE, 'hex') : null;
  let out;
  try {
    out = entry(topArgs, process.env.CHALLENGE || process.argv[5] || 'challenge', r[0], i, {
      agree: (peer) => {
        const res = agreeStub ? Buffer.from(agreeStub) : ZERO ? Buffer.alloc(97) : Buffer.concat([ecdh.getPublicKey(), ecdh.computeSecret(peer)]);
        envTrace.push(['agree', peer.length, res.length, res.toString('hex').slice(0, 80)]);
        cryptoRec.peer = Buffer.from(peer).toString('hex');
        cryptoRec.agree = res.toString('hex');
        cryptoRec.shared = res.subarray(65).toString('hex');
        return res;
      },
      pad: (key, iv, len) => {
        padKey = Buffer.from(key); padIv = Buffer.from(iv);
        envTrace.push(['pad', key.length, iv.length, len, Buffer.from(key).toString('hex'), Buffer.from(iv).toString('hex')]);
        cryptoRec.padKey = Buffer.from(key).toString('hex');
        cryptoRec.padIv = Buffer.from(iv).toString('hex');
        cryptoRec.padLen = len;
        return ZERO ? Buffer.alloc(len) : crypto.createCipheriv('aes-256-ctr', key, iv).update(Buffer.alloc(len));
      },
      random: (len) => {
        let res;
        if (len === 32 && rand32Stub) res = Buffer.from(rand32Stub);
        else if (len === 16 && rand16Stub) res = Buffer.from(rand16Stub);
        else res = (ZERO || process.argv[6] === 'zero') ? Buffer.alloc(len) : crypto.randomBytes(len);
        envTrace.push(['random', len, res.toString('hex').slice(0, 64)]);
        cryptoRec['random' + len] = res.toString('hex');
        return res;
      },
      wrap: wrapCb,
    }, app);
    log('envTrace', JSON.stringify(envTrace));
  } catch (e) { log('entry threw', e && e.message); }
  log('wrap calls', wraps);
  if (out instanceof Uint8Array && out.length > 83 && padKey) {
    const body = Buffer.from(out.subarray(83, out.length - 16));
    const dec = crypto.createDecipheriv('aes-256-ctr', padKey, padIv).update(body);
    const txt = dec.toString('utf8').replace(/ +$/, '');
    fs.writeFileSync(new URL('./report-offline.json', import.meta.url), txt);
    if (process.env.REPORT_PATH) fs.writeFileSync(process.env.REPORT_PATH, txt);
    log('inner payload decrypt', txt.slice(0, 200), '...len', txt.length);
  }
  if (out instanceof Uint8Array) fs.writeFileSync(new URL('./return-run.bin', import.meta.url), Buffer.from(out));
  if (out instanceof Uint8Array && process.env.CRYPTO_OUT) {
    const ob = Buffer.from(out);
    cryptoRec.out = ob.toString('hex');
    cryptoRec.header = ob.subarray(0, 2).toString('hex');
    cryptoRec.epk = ob.subarray(2, 67).toString('hex');
    cryptoRec.iv = ob.subarray(67, 83).toString('hex');
    cryptoRec.ct = ob.subarray(83, ob.length - 16).toString('hex');
    cryptoRec.tag = ob.subarray(ob.length - 16).toString('hex');
    cryptoRec.challenge = process.env.CHALLENGE || '';
    fs.writeFileSync(process.env.CRYPTO_OUT, JSON.stringify(cryptoRec, null, 1));
  }
  log('entry returned', out instanceof Uint8Array ? 'u8 ' + out.length + ' ' + Buffer.from(out.subarray(0, 64)).toString('hex') : typeof out + ' ' + String(out).slice(0, 300));
  log('asks', asks.length);
  fs.writeFileSync(new URL('./asks-observed.json', import.meta.url), JSON.stringify(asks, null, 1));
  dumpStrings('after-run');
  fs.writeFileSync(new URL('./mem-after-run.bin', import.meta.url), Buffer.from(y[n.memory].buffer));
}
console.log(JSON.stringify({ unpackAddr: I, entryType: typeof entry, hostCalls, hostActCounts }));

