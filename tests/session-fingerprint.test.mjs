// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULTS, clone } from '../src/core.mjs';
import '../src/fingerprint-tools.js';

test('session fingerprint is stable across page seeds and call counts, isolated by host, and changes next session', () => {
  const fp = clone(DEFAULTS.fingerprint); fp.mode = 'session';
  const tools = BSFingerprint.create(), seed = tools.seed(fp, 'example.test', 1, 1, 123);
  assert.equal(seed, tools.seed(fp, 'example.test', 999, 400, 123));
  assert.notEqual(seed, tools.seed(fp, 'other.test', 1, 1, 123));
  assert.notEqual(seed, tools.seed(fp, 'example.test', 1, 1, 456));
  fp.mode = 'domain'; assert.equal(tools.seed(fp, 'example.test', 1, 1, 123), tools.seed(fp, 'example.test', 2, 2, 456));
});
