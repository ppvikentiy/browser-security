// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { convert, parseFilter, LIST_ALLOW_ID } from '../tools/lists.mjs';

test('only exact host filters are converted; anything broader or unknown is skipped', () => {
  assert.equal(parseFilter('||ads.example.com^').host, 'ads.example.com');
  for (const line of ['/banner/*', '||example.com/path^', 'example.com##.ad', '||*.example.com^', '||example.com^$csp=script-src', '||example.com^$popup', '||example.com^$document', '@@||example.com^$elemhide', '! comment', '[Adblock Plus 2.0]', '||localhost^'])
    assert.equal(parseFilter(line), null, line);
  const f = parseFilter('||t.example.com^$third-party,script,~image,domain=a.com|~b.a.com');
  assert.deepEqual([f.party, f.types, f.initiators, f.excludedInitiators], ['thirdParty', ['script'], ['a.com'], ['b.a.com']]);
});

test('conversion groups hosts, never blocks top-level pages, and ranks exceptions above blocks', () => {
  const { rules, accepted, skipped } = convert(['||a.com^', '||b.com^', '||c.com^$third-party', '@@||ok.a.com^', '@@||site.com^$document', '||d.com^$important', '/regex/', ''].join('\n'));
  assert.equal(accepted, 6); assert.equal(skipped, 1);
  const block = rules.find(r => r.action.type === 'block' && r.priority === 1 && !r.condition.domainType);
  assert.deepEqual(block.condition.requestDomains, ['a.com', 'b.com']);
  assert.ok(!block.condition.resourceTypes.includes('main_frame'));
  assert.equal(rules.find(r => r.condition.domainType === 'thirdParty').condition.requestDomains[0], 'c.com');
  const allow = rules.find(r => r.action.type === 'allow'), site = rules.find(r => r.action.type === 'allowAllRequests');
  assert.ok(allow.priority > block.priority && allow.id >= LIST_ALLOW_ID && site.id >= LIST_ALLOW_ID);
  assert.deepEqual(site.condition.resourceTypes, ['main_frame', 'sub_frame']);
  assert.ok(rules.find(r => r.condition.requestDomains.includes('d.com')).priority > allow.priority);
  assert.equal(new Set(rules.map(r => r.id)).size, rules.length);
});

test('large lists are chunked into rules with unique ids', () => {
  const { rules } = convert(Array.from({ length: 4500 }, (_, i) => `||h${i}.example.com^`).join('\n'));
  assert.equal(rules.length, 3); assert.deepEqual(rules.map(r => r.id), [1, 2, 3]);
  assert.equal(rules.reduce((n, r) => n + r.condition.requestDomains.length, 0), 4500);
});
