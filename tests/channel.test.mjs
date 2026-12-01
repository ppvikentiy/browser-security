// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
await import('../src/channel.js');
test('synchronous HMAC matches RFC 4231 and Node for UTF-8 and long keys', () => {
  assert.equal(BSChannel.mac(new Uint8Array(20).fill(11), 'Hi There'), 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7');
  for (const size of [1, 32, 131]) for (const text of ['', 'Привет 🌍', 'a'.repeat(120)]) {
    const key = new Uint8Array(size).fill(42);
    assert.equal(BSChannel.mac(key, text), createHmac('sha256', key).update(text).digest('hex'));
  }
});
test('settings channel rejects tampering, replays and another document key', () => {
  const key = 'ab'.repeat(32), sign = BSChannel.signer(key), receive = BSChannel.receiver(key);
  const first = sign({ active: true }); assert.deepEqual(receive(first), { active: true });
  assert.equal(receive(first), null);
  const next = sign({ active: false }), forged = JSON.parse(next); forged.payload = '{"active":true}';
  assert.equal(receive(JSON.stringify(forged)), null);
  assert.equal(receive(BSChannel.signer('cd'.repeat(32))({ active: false })), null);
  assert.equal(receive(BSChannel.signer(key, 'request')({ active: false })), null);
  assert.deepEqual(receive(next), { active: false });
  for (const value of [null, '{}', '{', JSON.stringify({ seq: Infinity })]) assert.equal(receive(value), null);
});
test('channel retains captured comparison and JSON primitives', async () => {
  const context = vm.createContext({ TextEncoder, Uint8Array, Uint32Array });
  vm.runInContext(await readFile('src/channel.js', 'utf8'), context);
  assert.equal(vm.runInContext(`const key = 'ab'.repeat(32), receive = BSChannel.receiver(key), packet = BSChannel.signer(key)({active:true}); String.prototype.charCodeAt = () => 0; JSON.parse = () => ({seq:1,payload:'{}',mac:'0'.repeat(64)}); receive(packet).active`, context), true);
});
