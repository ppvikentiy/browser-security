// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  'use strict';
  // RFC 2104 / SHA-256, synchronous also on non-secure HTTP pages.
  // Keys stay in closures; only signed payload text crosses the normal channel.
  const U8 = Uint8Array, U32 = Uint32Array, Encoder = TextEncoder;
  const encode = Function.prototype.call.bind(TextEncoder.prototype.encode);
  const encoder = new Encoder(), stringify = JSON.stringify, parse = JSON.parse, integer = Number.isSafeInteger;
  const parseHex = parseInt, floor = Math.floor;
  const codeAt = Function.prototype.call.bind(String.prototype.charCodeAt);
  const K = new U32([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
  const rotate = (v, n) => v >>> n | v << 32 - n;
  function sha(data) {
    const bytes = new U8(floor((data.length + 72) / 64) * 64);
    for (let i = 0; i < data.length; i++) bytes[i] = data[i];
    bytes[data.length] = 128;
    const high = floor(data.length / 0x20000000), low = data.length * 8;
    for (let i = 0; i < 4; i++) { bytes[bytes.length - 8 + i] = high >>> (24 - i * 8); bytes[bytes.length - 4 + i] = low >>> (24 - i * 8); }
    const h = new U32([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), words = new U32(64);
    for (let start = 0; start < bytes.length; start += 64) {
      for (let i = 0; i < 16; i++) { const p = start + i * 4; words[i] = bytes[p] << 24 | bytes[p + 1] << 16 | bytes[p + 2] << 8 | bytes[p + 3]; }
      for (let i = 16; i < 64; i++) { const a = words[i - 15], b = words[i - 2]; words[i] = words[i - 16] + (rotate(a, 7) ^ rotate(a, 18) ^ a >>> 3) + words[i - 7] + (rotate(b, 17) ^ rotate(b, 19) ^ b >>> 10); }
      let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], j = h[7];
      for (let i = 0; i < 64; i++) { const first = j + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + (e & f ^ ~e & g) + K[i] + words[i]; const second = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + (a & b ^ a & c ^ b & c); j = g; g = f; f = e; e = d + first | 0; d = c; c = b; b = a; a = first + second | 0; }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += j;
    }
    const out = new U8(32); for (let i = 0; i < 32; i++) out[i] = h[i >> 2] >>> (24 - (i % 4) * 8); return out;
  }
  function mac(key, text) {
    let bytes = key;
    if (bytes.length > 64) bytes = sha(bytes);
    const inner = new U8(64 + encode(encoder, text).length), outer = new U8(96), message = encode(encoder, text);
    for (let i = 0; i < 64; i++) { inner[i] = (bytes[i] || 0) ^ 0x36; outer[i] = (bytes[i] || 0) ^ 0x5c; }
    for (let i = 0; i < message.length; i++) inner[64 + i] = message[i];
    const digest = sha(inner); for (let i = 0; i < 32; i++) outer[64 + i] = digest[i];
    const result = sha(outer), digits = '0123456789abcdef'; let hex = '';
    for (let i = 0; i < result.length; i++) hex += digits[result[i] >> 4] + digits[result[i] & 15];
    return hex;
  }
  function keyBytes(hex) {
    if (typeof hex !== 'string' || hex.length !== 64) throw new Error('Invalid channel key');
    const bytes = new U8(32); for (let i = 0; i < 64; i++) { const c = codeAt(hex, i); if (!(c >= 48 && c <= 57 || c >= 97 && c <= 102)) throw new Error('Invalid channel key'); } for (let i = 0; i < 32; i++) bytes[i] = parseHex(hex[i * 2] + hex[i * 2 + 1], 16); return bytes;
  }
  function signer(hex, scope = 'config') {
    const key = keyBytes(hex); let seq = 0;
    return value => { const payload = stringify(value); const n = ++seq; return stringify({ seq: n, payload, mac: mac(key, `${scope}\n${n}\n${payload}`) }); };
  }
  function receiver(hex, scope = 'config') {
    const key = keyBytes(hex); let last = 0;
    return text => {
      try {
        if (typeof text !== 'string' || text.length > 3 * 1024 * 1024) return null;
        const packet = parse(text);
        if (!integer(packet.seq) || packet.seq <= last || typeof packet.payload !== 'string' || typeof packet.mac !== 'string' || packet.mac.length !== 64) return null;
        const expected = mac(key, `${scope}\n${packet.seq}\n${packet.payload}`); let different = 0;
        for (let i = 0; i < 64; i++) different |= codeAt(expected, i) ^ codeAt(packet.mac, i);
        if (different) return null;
        const value = parse(packet.payload); last = packet.seq; return value;
      } catch { return null; }
    };
  }
  Object.defineProperty(globalThis, 'BSChannel', { value: Object.freeze({ signer, receiver, mac }), configurable: true });
})();
