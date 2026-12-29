#!/usr/bin/env node
// Build a deterministic synthetic grant for offline harness sensitivity tests.
// usage: node make_grant.mjs <privScalarHex(32 bytes)> <marker(dec)> <tailIdsHex> [grantKey32Hex]
import crypto from 'node:crypto';
import fs from 'node:fs';
const [,, privHex, markerS, tailHex, keyHex] = process.argv;
const ecdh = crypto.createECDH('prime256v1');
ecdh.setPrivateKey(Buffer.from(privHex, 'hex'));
const pub = ecdh.getPublicKey(); // 65 bytes
const marker = Number(markerS || 1);
const tail = Buffer.from(tailHex || '', 'hex');
const g = Buffer.alloc(98 + tail.length, 0);
if (keyHex) Buffer.from(keyHex, 'hex').copy(g, 0, 0, 32);
pub.copy(g, 33);
g[32] = marker;
tail.copy(g, 98);
process.stdout.write(g.toString('base64url'));
