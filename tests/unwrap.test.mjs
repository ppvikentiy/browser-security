// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import '../src/unwrap.js';
const { target, filters } = globalThis.BSUnwrap;
const matches = url => filters.some(filter => new RegExp(filter).test(url));

test('redirect pages of known services resolve to their destination and match a DNR filter', () => {
  const cases = [
    ['https://www.google.com/url?q=https://example.com/a%3Fb&sa=U', 'https://example.com/a?b'],
    ['https://www.google.co.uk/url?sa=t&url=https%3A%2F%2Fexample.org%2F', 'https://example.org/'],
    ['https://l.facebook.com/l.php?u=https%3A%2F%2Fexample.com%2F&h=AT1', 'https://example.com/'],
    ['https://lm.facebook.com/l.php?u=http%3A%2F%2Fexample.com%2F', 'http://example.com/'],
    ['https://l.messenger.com/l.php?u=https%3A%2F%2Fexample.com%2F', 'https://example.com/'],
    ['https://l.instagram.com/?u=https%3A%2F%2Fexample.com%2F&e=1', 'https://example.com/'],
    ['https://vk.com/away.php?to=https%3A%2F%2Fexample.com%2F&cc_key=', 'https://example.com/'],
    ['https://m.vk.com/away.php?to=https%3A%2F%2Fexample.com%2F', 'https://example.com/'],
    ['https://www.youtube.com/redirect?event=video&q=https%3A%2F%2Fexample.com%2F', 'https://example.com/'],
    ['https://steamcommunity.com/linkfilter/?url=https://example.com/', 'https://example.com/']
  ];
  for (const [url, expected] of cases) { assert.equal(target(url), expected, url); assert.ok(matches(url), url); }
});

test('nested redirects are followed; anything that is not an absolute web address is left alone', () => {
  assert.equal(target('https://www.google.com/url?q=https://l.facebook.com/l.php?u%3Dhttps%253A%252F%252Fdeep.example%252F'), 'https://deep.example/');
  for (const url of ['https://www.google.com/url?q=/search%3Fq%3Dx', 'https://www.google.com/url?q=javascript:alert(1)', 'https://www.google.com/search?q=https://x.com', 'https://vk.com/away.php?to=data:text/html,x', 'https://example.com/url?q=https://x.com', 'https://t.co/abc', 'not a url']) {
    assert.equal(target(url), null, url);
  }
  for (const url of ['https://www.google.com/url?q=/search', 'https://www.google.com/search?q=https://x.com', 'https://vk.com/away.php?to=data:x']) assert.ok(!matches(url), url);
});
