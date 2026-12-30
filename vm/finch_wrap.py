#!/usr/bin/env python3
"""Re-implement the umber-finch device-check sealing path (X-Wing HPKE Base).

The 20.3155.1 worker wraps the last `wrap(plaintext, info)` call made by the
device-check program with:

    KEM   X-Wing (ML-KEM-768 + X25519), HPKE KEM id 25722 (0x647a)
    KDF   HKDF-SHA256,                  HPKE KDF id 1
    AEAD  AES-256-GCM,                  HPKE AEAD id 2
    mode  Base (no PSK, no sender key)

That is standard RFC 9180 HPKE with the X-Wing KEM from
draft-connolly-cfrg-xwing-kem.  The worker's `BR-embedded.wasm` implements the
KEM and matches the FIPS 203 ML-KEM-768 final algorithms plus the X-Wing
combiner

    shared = SHA3-256(ss_ML-KEM || ss_X25519 || ct_X25519 || pk_X25519
                      || 5c2e2f2f5e5c)

The 6-byte X-Wing label is `\\.//^\\` (hex 5c2e2f2f5e5c).

Public API:
    xwing_keygen(seed32=None)        -> (pk1216, sk_seed32)
    xwing_encapsulate(pk, eseed=None) -> (enc1120, shared32)
    xwing_decapsulate(seed, enc)      -> shared32
    wrap(recipient_pk, plaintext, info=b"", eseed=None) -> (enc, ct)
    unwrap(recipient_seed, enc, ct, info=b"")           -> plaintext

`wrap` takes the 1216-byte X-Wing recipient public key.  In the wire protocol
that key is `next[1:]`, where `next` is the base64url-decoded 1217-byte token
returned by `device_check_token` (`next[0]` is a marker byte).  The returned
(enc, ct) is the HPKE ciphertext; the worker later splices it into the worker
output string as `c[0:2] || enc || ct || c[2:]` (what `c[0:2]` means is still
unknown).

Usage:
    python3 -B vm/finch_wrap.py --self-test
Exit status is non-zero if any self-test check fails.
"""

import argparse
import base64
import hashlib
import hmac
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# ---------------------------------------------------------------------------
# Constants from the shipped worker and BR-embedded.wasm
# ---------------------------------------------------------------------------

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")  # b"\\.//^\\"
HPKE_KEM_ID = 25722  # 0x647a, X-Wing
HPKE_KDF_ID = 1  # HKDF-SHA256
HPKE_AEAD_ID = 2  # AES-256-GCM
HPKE_SUITE_ID = (
    b"HPKE"
    + HPKE_KEM_ID.to_bytes(2, "big")
    + HPKE_KDF_ID.to_bytes(2, "big")
    + HPKE_AEAD_ID.to_bytes(2, "big")
)
HPKE_MODE_BASE = 0

XWING_PK_SIZE = 1216
XWING_ENC_SIZE = 1120
XWING_SS_SIZE = 32
XWING_SEED_SIZE = 32
MLKEM_EK_SIZE = 1184
MLKEM_CT_SIZE = 1088
MLKEM_DK_SIZE = 2400

# ---------------------------------------------------------------------------
# ML-KEM-768 (FIPS 203 final)
# ---------------------------------------------------------------------------

_Q = 3329
_N = 256
_K = 3
_ETA1 = 2
_ETA2 = 2
_DU = 10
_DV = 4


def _bitrev7(x):
    r = 0
    for i in range(7):
        r = (r << 1) | ((x >> i) & 1)
    return r


_ZETAS = [pow(17, _bitrev7(i), _Q) for i in range(128)]
_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, _Q) for i in range(128)]


def _ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % _Q
                f[j + length] = (f[j] - t) % _Q
                f[j] = (f[j] + t) % _Q
        length //= 2
    return f


def _inv_ntt(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, _N, 2 * length):
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % _Q
                f[j + length] = (zeta * (f[j + length] - t)) % _Q
        length *= 2
    return [(x * 3303) % _Q for x in f]  # 3303 = 128^-1 mod 3329


def _mul_ntt(f, g):
    out = [0] * _N
    for i in range(128):
        gamma = _GAMMAS[i]
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        out[2 * i] = (a0 * b0 + a1 * b1 * gamma) % _Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % _Q
    return out


def _poly_add(a, b):
    return [(x + y) % _Q for x, y in zip(a, b)]


def _bytes_to_bits(b):
    bits = []
    for x in b:
        for i in range(8):
            bits.append((x >> i) & 1)
    return bits


def _cbd(data, eta):
    bits = _bytes_to_bits(data)
    out = []
    for i in range(_N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        out.append((x - y) % _Q)
    return out


def _prf(seed, nonce, eta):
    # FIPS 203 SamplePolyCBD_eta uses PRF(seed, nonce) = SHAKE256(seed || nonce)
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)


def _sample_ntt(rho, j, i):
    # SampleNTT(rho || j || i) from SHAKE128; parse 12-bit LSB-first values,
    # rejecting values >= q.
    suffix = rho + bytes([j, i])
    stream = hashlib.shake_128(suffix).digest(4096)
    coeffs = []
    pos = 0
    while len(coeffs) < _N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(suffix).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = (b1 // 16) + 16 * b2
        if d1 < _Q:
            coeffs.append(d1)
        if d2 < _Q and len(coeffs) < _N:
            coeffs.append(d2)
    return coeffs


def _gen_matrix(rho, transpose=False):
    # A_hat[i][j] = SampleNTT(rho || j || i).  For K-PKE.Encrypt we need A^T.
    mat = []
    for i in range(_K):
        row = []
        for j in range(_K):
            if transpose:
                row.append(_sample_ntt(rho, i, j))
            else:
                row.append(_sample_ntt(rho, j, i))
        mat.append(row)
    return mat


def _polyvec_ntt(v):
    return [_ntt(p) for p in v]


def _mat_vec_mul(mat, vec):
    out = []
    for i in range(_K):
        acc = [0] * _N
        for j in range(_K):
            prod = _mul_ntt(mat[i][j], vec[j])
            acc = [(a + b) % _Q for a, b in zip(acc, prod)]
        out.append(acc)
    return out


def _basemul_acc(a, b):
    acc = [0] * _N
    for x, y in zip(a, b):
        prod = _mul_ntt(x, y)
        acc = [(u + v) % _Q for u, v in zip(acc, prod)]
    return acc


def _byte_encode(f, d):
    vals = []
    for x in f:
        x %= 1 << d
        for i in range(d):
            vals.append((x >> i) & 1)
    out = bytearray(len(f) * d // 8)
    for i, bit in enumerate(vals):
        out[i // 8] |= bit << (i % 8)
    return bytes(out)


def _byte_decode(b, d):
    vals = []
    for i in range(_N):
        v = 0
        for j in range(d):
            bitpos = i * d + j
            v |= ((b[bitpos // 8] >> (bitpos % 8)) & 1) << j
        vals.append(v)
    return vals


def _compress(x, d):
    # round(2^d * x / q) mod 2^d, with round-half-up
    return (((x << d) + _Q // 2) // _Q) & ((1 << d) - 1)


def _decompress(y, d):
    # round(q * y / 2^d)
    return (_Q * y + (1 << (d - 1))) >> d


def _byte_encode_vec(vec, d):
    return b"".join(_byte_encode([_compress(x, d) for x in p], d) for p in vec)


def _keygen_internal(d_seed, z_seed):
    # FIPS 203 ML-KEM.KeyGen_internal: G(d || k), k = 3 as one byte.
    g = hashlib.sha3_512(d_seed + bytes([_K])).digest()
    rho, sigma = g[:32], g[32:]
    a = _gen_matrix(rho, transpose=False)
    s = [_cbd(_prf(sigma, i, _ETA1), _ETA1) for i in range(_K)]
    e = [_cbd(_prf(sigma, i + _K, _ETA1), _ETA1) for i in range(_K)]
    s_hat = _polyvec_ntt(s)
    e_hat = _polyvec_ntt(e)
    t_hat = _mat_vec_mul(a, s_hat)
    t_hat = [_poly_add(t_hat[i], e_hat[i]) for i in range(_K)]
    ek = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat)
    dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + z_seed
    return ek, dk


def _validate_ek(ek):
    if len(ek) != MLKEM_EK_SIZE:
        raise ValueError(f"ML-KEM-768 public key must be {MLKEM_EK_SIZE} bytes")
    # The worker's JS KEM wrapper rejects an all-zero ML-KEM public key part.
    if all(b == 0 for b in ek[:1152]):
        raise ValueError("X-Wing public key's ML-KEM part is all zeros")
    for i in range(_K):
        chunk = ek[i * 384 : (i + 1) * 384]
        if any(v >= _Q for v in _byte_decode(chunk, 12)):
            raise ValueError("ML-KEM-768 public key coefficient >= q")


def _encrypt_internal(ek, m, r):
    t_hat = [_byte_decode(ek[i * 384 : (i + 1) * 384], 12) for i in range(_K)]
    rho = ek[384 * _K : 384 * _K + 32]
    at = _gen_matrix(rho, transpose=True)
    y = [_cbd(_prf(r, i, _ETA1), _ETA1) for i in range(_K)]
    e1 = [_cbd(_prf(r, i + _K, _ETA2), _ETA2) for i in range(_K)]
    e2 = _cbd(_prf(r, 2 * _K, _ETA2), _ETA2)
    y_hat = _polyvec_ntt(y)
    u_hat = _mat_vec_mul(at, y_hat)
    u = [_poly_add(_inv_ntt(u_hat[i]), e1[i]) for i in range(_K)]
    v_hat = _basemul_acc(t_hat, y_hat)
    v = _poly_add(_inv_ntt(v_hat), e2)
    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    v = _poly_add(v, mu)
    return _byte_encode_vec(u, _DU) + _byte_encode([_compress(x, _DV) for x in v], _DV)


def _encaps_internal(ek, m):
    _validate_ek(ek)
    kr = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    ss, r = kr[:32], kr[32:]
    ct = _encrypt_internal(ek, m, r)
    return ss, ct


def _decrypt_internal(dk_pke, c):
    if len(c) != MLKEM_CT_SIZE:
        raise ValueError(f"ML-KEM-768 ciphertext must be {MLKEM_CT_SIZE} bytes")
    c1, c2 = c[:960], c[960:]
    u = []
    for i in range(_K):
        vals = _byte_decode(c1[i * 320 : (i + 1) * 320], _DU)
        u.append([_decompress(v, _DU) for v in vals])
    v = [_decompress(x, _DV) for x in _byte_decode(c2, _DV)]
    s_hat = [_byte_decode(dk_pke[i * 384 : (i + 1) * 384], 12) for i in range(_K)]
    u_hat = [_ntt(p) for p in u]
    acc = [0] * _N
    for i in range(_K):
        prod = _mul_ntt(s_hat[i], u_hat[i])
        acc = [(a + b) % _Q for a, b in zip(acc, prod)]
    w = [(vv - ii) % _Q for vv, ii in zip(v, _inv_ntt(acc))]
    return _byte_encode([_compress(x, 1) for x in w], 1)


def _decaps_internal(dk, c):
    if len(dk) != MLKEM_DK_SIZE:
        raise ValueError(f"ML-KEM-768 secret key must be {MLKEM_DK_SIZE} bytes")
    dk_pke = dk[:1152]
    ek = dk[1152:2336]
    h = dk[2336:2368]
    z = dk[2368:2400]
    m = _decrypt_internal(dk_pke, c)
    kr = hashlib.sha3_512(m + h).digest()
    ss, r = kr[:32], kr[32:]
    if c == _encrypt_internal(ek, m, r):
        return ss
    return hashlib.sha3_256(z + c).digest()


# ---------------------------------------------------------------------------
# X-Wing KEM (draft-connolly-cfrg-xwing-kem)
# ---------------------------------------------------------------------------


def _x25519_public(sk):
    return (
        X25519PrivateKey.from_private_bytes(sk)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


def _x25519_shared(sk, pk):
    if len(pk) != 32:
        raise ValueError("X25519 public key must be 32 bytes")
    if pk == b"\x00" * 32:
        raise ValueError("X25519 public key is all zeros")
    return X25519PrivateKey.from_private_bytes(sk).exchange(
        X25519PublicKey.from_public_bytes(pk)
    )


def _combine(ss_m, ss_x, ct_x, pk_x):
    # Order confirmed against BR-embedded.wasm: label is a suffix.
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def _expand_seed(seed):
    if len(seed) != XWING_SEED_SIZE:
        raise ValueError(f"X-Wing seed must be {XWING_SEED_SIZE} bytes")
    return hashlib.shake_256(seed).digest(96)


def xwing_keygen(seed=None):
    """Return (public_key_1216, seed_32) for X-Wing.

    The 32-byte seed is the X-Wing private key representation used by the
    worker's WebCrypto-style KEM bridge (`raw-seed`, privateKeySize 32).
    """
    if seed is None:
        seed = os.urandom(XWING_SEED_SIZE)
    seed = bytes(seed)
    expanded = _expand_seed(seed)
    d_seed, z_seed, sk_x = expanded[:32], expanded[32:64], expanded[64:96]
    ek, _ = _keygen_internal(d_seed, z_seed)
    pk_x = _x25519_public(sk_x)
    return ek + pk_x, seed


def xwing_encapsulate(recipient_pk, eseed=None):
    """Return (enc_1120, shared_secret_32) for X-Wing.

    `eseed` is the 64-byte deterministic seed the worker fills at io+1216:
    first 32 bytes -> ML-KEM `m`, last 32 bytes -> ephemeral X25519 scalar.
    If omitted, 64 fresh random bytes are used.
    """
    recipient_pk = bytes(recipient_pk)
    if len(recipient_pk) != XWING_PK_SIZE:
        raise ValueError(
            f"X-Wing public key must be {XWING_PK_SIZE} bytes "
            "(the default grant field is only a 65-byte P-256 point)"
        )
    if eseed is None:
        eseed = os.urandom(64)
    eseed = bytes(eseed)
    if len(eseed) != 64:
        raise ValueError("X-Wing encapsulation seed must be 64 bytes")
    pk_m, pk_x = recipient_pk[:MLKEM_EK_SIZE], recipient_pk[MLKEM_EK_SIZE:]
    ss_m, ct_m = _encaps_internal(pk_m, eseed[:32])
    ct_x = _x25519_public(eseed[32:64])
    ss_x = _x25519_shared(eseed[32:64], pk_x)
    return ct_m + ct_x, _combine(ss_m, ss_x, ct_x, pk_x)


def xwing_decapsulate(seed, enc):
    """Return the 32-byte X-Wing shared secret for `enc` and `seed`."""
    seed = bytes(seed)
    enc = bytes(enc)
    if len(enc) != XWING_ENC_SIZE:
        raise ValueError(f"X-Wing ciphertext must be {XWING_ENC_SIZE} bytes")
    expanded = _expand_seed(seed)
    d_seed, z_seed, sk_x = expanded[:32], expanded[32:64], expanded[64:96]
    _ek, dk = _keygen_internal(d_seed, z_seed)
    ct_m, ct_x = enc[:MLKEM_CT_SIZE], enc[MLKEM_CT_SIZE:]
    ss_m = _decaps_internal(dk, ct_m)
    ss_x = _x25519_shared(sk_x, ct_x)
    return _combine(ss_m, ss_x, ct_x, _x25519_public(sk_x))


def next_token_public_key(next_token):
    """Decode a 1623-char base64url `next` token and return its 1216-byte key.

    The token decodes to 1217 bytes: a 1-byte marker followed by the X-Wing
    public key.  The marker's meaning is not known.
    """
    if isinstance(next_token, str):
        s = next_token + "=" * (-len(next_token) % 4)
        raw = base64.urlsafe_b64decode(s)
    else:
        raw = bytes(next_token)
    if len(raw) != 1217:
        raise ValueError(f"next token must decode to 1217 bytes (got {len(raw)})")
    return raw[1:]


# ---------------------------------------------------------------------------
# HPKE Base mode (RFC 9180) with X-Wing / HKDF-SHA256 / AES-256-GCM
# ---------------------------------------------------------------------------


def _labeled_extract(salt, label, ikm):
    # RFC 9180 LabeledExtract = HKDF-Extract(salt, "HPKE-v1" || suite_id || label || ikm)
    return hmac.new(
        salt, b"HPKE-v1" + HPKE_SUITE_ID + label + ikm, hashlib.sha256
    ).digest()


def _labeled_expand(prk, label, info, length):
    # RFC 9180 LabeledExpand = HKDF-Expand(prk, I2OSP(L,2) || "HPKE-v1" || suite_id || label || info, L)
    labeled_info = length.to_bytes(2, "big") + b"HPKE-v1" + HPKE_SUITE_ID + label + info
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + labeled_info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def hpke_key_schedule(shared_secret, info=b""):
    """Return (key_32, base_nonce_12, exporter_secret_32) for HPKE Base.

    `info` is the per-wrap info value supplied by the program to `wrap`.
    """
    if info is None:
        info = b""
    info = bytes(info)
    psk_id_hash = _labeled_extract(b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(b"", b"info_hash", info)
    context = bytes([HPKE_MODE_BASE]) + psk_id_hash + info_hash
    secret = _labeled_extract(bytes(shared_secret), b"secret", b"")
    key = _labeled_expand(secret, b"key", context, 32)
    base_nonce = _labeled_expand(secret, b"base_nonce", context, 12)
    exporter_secret = _labeled_expand(secret, b"exp", context, 32)
    return key, base_nonce, exporter_secret


def wrap(recipient_pk, plaintext, info=b"", eseed=None):
    """HPKE Base seal `plaintext` to a 1216-byte X-Wing public key.

    Returns (enc_1120, ciphertext) where ciphertext is AES-256-GCM output
    (plaintext bytes followed by a 16-byte tag).  AAD is empty, matching the
    worker's `seal({recipientPublicKey, info}, plaintext)` call.
    """
    if info is None:
        info = b""
    plaintext = bytes(plaintext)
    info = bytes(info)
    enc, shared = xwing_encapsulate(recipient_pk, eseed)
    key, base_nonce, _ = hpke_key_schedule(shared, info)
    ct = AESGCM(key).encrypt(base_nonce, plaintext, b"")
    return enc, ct


def unwrap(recipient_seed, enc, ct, info=b""):
    """Open an HPKE Base ciphertext with the 32-byte X-Wing seed."""
    if info is None:
        info = b""
    info = bytes(info)
    shared = xwing_decapsulate(recipient_seed, enc)
    key, base_nonce, _ = hpke_key_schedule(shared, info)
    try:
        return AESGCM(key).decrypt(base_nonce, bytes(ct), b"")
    except InvalidTag as exc:
        raise ValueError(
            "HPKE decryption failed (wrong key/info or tampered ct)"
        ) from exc


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

# Recorded from the shipped BR-embedded.wasm (SHA-256 66912339...):
#   public_key() with the wasm's zero 32-byte seed -> pk (SHA-256 below),
#   then eseed = 00 01 02 ... 3f written at io+1216 -> encapsulate() gives
#   enc_1120 and ss_32.  Keeping enc/ss as full bytes lets this file check
#   ML-KEM parameter ordering, compression, X25519, and the combiner order.
# WASM_HPKE_CT_HEX is a regression value derived from that wasm shared secret
# using the RFC 9180 Base schedule below (info/plaintext of test 5) and
# independently cross-checked with Node crypto's HKDF/HMAC/AES-GCM.
WASM_PK_SHA256 = "3bb0b003f553f49f38bab31546b7f4fdd323c74cbf4aaf97d9703ede4e83eff7"
WASM_ESEED = bytes(range(64))
WASM_HPKE_CT_HEX = (
    "c732d3f26dc079c0558b7245a373017cc6ee9bc60bba7cb7bea92bea122ca9f5"
    "38eb639e3158e68db04e24c299ccd9927b68"
)
WASM_ENC_HEX = "d3bd9e2384dde8d50ea7bfb3447a35cd7c8ad62558687033e5ec72c91f849108b2a5d85547bd0ea458f9363efcd3f34874a5d1be0ab97a37cd06c434100b98903afeb6de3bc4803fb5f365050a04304b14b3c856b751439466f0ce45cad68558c2416924b89145d04ffc2baa85023826ee9611d959d144287cd03a428b180959a421c5a1c83d4533f373c534bb073e72a1d26b1015623bc2a2fa0df2d7356f144cfcec8a851854da1cfcfc38ed07c6d542a94882067ac27d47d8042fae810083033a33794eac639b7ae3afd9e76a57a120948c16bb063a0e62b18934a513efd43bb51632bdccd3e464205482551bd7b2524b60b0c54c5a0030f5358f44dd38466ce86a8228c6f92c5ae4d437c33f477a2993ffc2cc4dcfb7cb3afb1b49a46057d1fd30c9adf0d5b88013f41f0f0c8309e7f46b46456d49760d201ab3f49a9b928983abb5990337481f602c22de97e4d7e1c47ae3ab3284250c7ee5188b5d284a48adef2069b6bf8c122c70c5301d08a0705bb76d852d582096b1db5a003078ef13f04fe2f4344a359b8cfd193289985fc5a5d10195f72c83be3aae571cb07ef15603a96c1dec8d9510f50cba2654054af0dc3517ba17182d1a44b76bed179e1856560d70d9e72005df51ed2ece5771bd290a7f95f3432a1aa98f7f0c8995fcb6b319627f5361301a9418d6ef5e8fdccc824388347c107cd28a200ce133dfcfb77fa4635bc663302e2ac30db1139cc12a356dc621c80005ef2e4e357f52fbef1cdbd0c65e32d6a0d0e3ef6136ac52e789b4ebf04645d9f7a2edc3a560eb4b1cb13daa5f0a85a4d612d8d3d73268329125a9ccdde286c938107e4e694e0233842a45a32770607f7d216552d1c1c0c1643a05e268ab4e1fb2f89c8f2a30eec5e6b4bbec7213378ec01bc99f553f872e33c56591afd3c041a929e31ce132833a913ea9a6df7a72c489e2e13089199fc3e637c937f48008ea4076c78c5586c8d52706a1b984ee9754530326d0a18421c9aaa37689539937c782acced6a96bdd79fcc2efaa7dd60c2307dd83755d1d54f0d757084eb940b05177e95fb7b7b0d6ceaea673d4a64096f4d622199de8111830eb2695daff6e08b9eeee657d0b7f567cf0c5a29aa8f139209aef513b010daa730356d58281916b0f4cd5fe1f33ff2faaba1988e5c9b7b502ab1cda40a84d0a1a15abf8c5cb922de62bd4e3975b06397aa598ad01ddf228e29873734a71840536c6ecf771ea6d3928a2cfeb82571ae096a61758c8b91013f661af4a2b5bdaa7bc19dabcf27aabb0d4015667ca147c81d9ce5c9942b01b7fd334dd5ffb45d7fc043bf6971b23dcc5a1052a35777f6c8194a68140531161f9565c607d1416369fa23ac204a59cfbaebe270598387906ebe713451f541f61ac3a15e88fb9ab7b3f9002c1b18db02c89f7cd1ea748ac365b9cb0299720249511367d0ebf170f2befea3dac547df7c7fc4caf5970e28892b78d051a007dfd9c81d626f3dd0b324390b1f6f0cf3004f69e93e151595c1955b569cf8f358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
WASM_SS_HEX = "8c4099544cc5c22005cdb04311c70e33b471b8f05e290f32f05fb1b089ee5294"


def _self_test():
    results = []

    def check(name, ok, detail=""):
        results.append(bool(ok))
        print(
            f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else "")
        )

    # 1. NTT / inverse NTT round-trip (ML-KEM arithmetic sanity).
    vec = [(i * i + 7 * i + 3) % _Q for i in range(_N)]
    check("ML-KEM-768 NTT round-trip", _inv_ntt(_ntt(vec)) == vec)

    # 2. X-Wing keygen against the shipped wasm's public_key() (zero seed).
    pk, sk = xwing_keygen(bytes(32))
    pk_sha = hashlib.sha256(pk).hexdigest()
    check(
        "X-Wing keygen reproduces wasm public_key() for zero seed",
        len(pk) == XWING_PK_SIZE and pk_sha == WASM_PK_SHA256,
        f"pk sha256={pk_sha}",
    )

    # 3. X-Wing encapsulate against the wasm vector.
    enc, ss = xwing_encapsulate(pk, WASM_ESEED)
    check(
        "X-Wing encapsulate reproduces wasm vector (enc 1120 B, ss 32 B)",
        enc.hex() == WASM_ENC_HEX and ss.hex() == WASM_SS_HEX,
        f"ss={ss.hex()}",
    )

    # 4. X-Wing decapsulate with the same key opens the wasm ciphertext.
    check(
        "X-Wing decapsulate opens wasm vector to same shared secret",
        xwing_decapsulate(sk, enc) == ss,
    )

    # 5. HPKE Base wrap/unwrap and deterministic eseed.
    info = b"umber-finch self-test info"
    plaintext = b'{"selftest":true,"note":"offline"}'
    enc2, ct = wrap(pk, plaintext, info, eseed=WASM_ESEED)
    check(
        "HPKE Base wrap layout (enc 1120 B, ct = plaintext + 16 B GCM tag)",
        len(enc2) == XWING_ENC_SIZE and len(ct) == len(plaintext) + 16,
        f"enc={len(enc2)} B ct={len(ct)} B",
    )
    check(
        "HPKE Base unwrap round-trip (AES-256-GCM, info bound)",
        unwrap(sk, enc2, ct, info) == plaintext,
    )
    check(
        "HPKE Base deterministic wrap with fixed eseed",
        wrap(pk, plaintext, info, eseed=WASM_ESEED) == (enc2, ct)
        and ct.hex() == WASM_HPKE_CT_HEX,
        f"ct sha256={hashlib.sha256(ct).hexdigest()}",
    )

    # 6. Authentication failures: tampered ciphertext and wrong info.
    bad_ct = bytearray(ct)
    bad_ct[0] ^= 1
    rejected_ct = False
    try:
        unwrap(sk, enc2, bytes(bad_ct), info)
    except ValueError:
        rejected_ct = True
    check("HPKE Base rejects tampered ciphertext", rejected_ct)

    rejected_info = False
    try:
        unwrap(sk, enc2, ct, b"different info")
    except ValueError:
        rejected_info = True
    check("HPKE Base rejects wrong info", rejected_info)

    # 7. Wire helper: next token is marker + 1216-byte X-Wing key.
    token = base64.urlsafe_b64encode(b"\x2a" + pk).rstrip(b"=").decode()
    check(
        "next token helper strips 1-byte marker and returns 1216-byte key",
        len(token) == 1623 and next_token_public_key(token) == pk,
        f"token chars={len(token)}",
    )

    return 0 if all(results) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="umber-finch X-Wing HPKE Base wrap/unwrap helper"
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run deterministic vector and round-trip self-tests",
    )
    args = parser.parse_args(argv)
    if args.self_test or not argv:
        return _self_test()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
