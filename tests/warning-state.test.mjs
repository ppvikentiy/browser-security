// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pageKey, warningPolicy, dismissWarning } from '../src/warning-state.mjs';

test('page warning dismissal survives a reload snapshot and is scoped to the tab and URL', () => {
  const store = structuredClone(dismissWarning({}, 3, 'https://example.test/path?a=1#section', 'mute', 1000));
  assert.equal(warningPolicy(store, 3, 'https://example.test/path?a=1#other', 2000).muted, true);
  for (const [tab, url] of [[4, 'https://example.test/path?a=1'], [3, 'https://example.test/path?a=2'], [3, 'https://example.test/other'], [3, 'http://example.test/path?a=1']]) assert.equal(warningPolicy(store, tab, url, 2000).muted, false);
  assert.equal(pageKey('file:///example'), '');
});
test('warning snooze lasts exactly three minutes and storage stays bounded', () => {
  let store = dismissWarning({}, 1, 'http://example.test/', 'snooze', 1000);
  assert.equal(warningPolicy(store, 1, 'http://example.test/', 180999).hideUntil, 181000);
  assert.equal(warningPolicy(store, 1, 'http://example.test/', 181000).hideUntil, 0);
  for (let i = 0; i < 100; i++) store = dismissWarning(store, 1, `http://example.test/${i}`, 'mute', 200000);
  assert.equal(store[1].length, 50);
  assert.equal(warningPolicy(store, 1, 'http://example.test/99').muted, true);
  for (const action of ['clear', '__proto__']) assert.throws(() => dismissWarning(store, 1, 'http://example.test/', action));
});
