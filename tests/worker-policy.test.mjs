// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { workerPolicy } from '../src/worker-policy.mjs';
const policy = (...values) => workerPolicy(values.map(value => ({ name: 'Content-Security-Policy', value })), 'https://example.test/');
test('worker bootstrap only uses blob when every enforced policy permits it', () => {
  assert.equal(policy().allowed, true);
  assert.equal(policy("worker-src blob: 'self'; script-src 'self'").allowed, true);
  for (const value of ["worker-src 'self'", "worker-src 'none'", "worker-src blob:; script-src 'none'", "worker-src blob:; connect-src 'none'", "worker-src blob:; require-trusted-types-for 'script'", "worker-src blob:; script-src 'strict-dynamic'"]) assert.equal(policy(value).allowed, false, value);
  assert.equal(policy("worker-src blob: 'self'", "worker-src 'self'").allowed, false);
  assert.equal(workerPolicy([{ name: 'Content-Security-Policy-Report-Only', value: "worker-src 'none'" }], 'https://example.test/').allowed, true);
});
