// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CLEAN_PARAMS, enabledRulesets, DEFAULTS, ADS_DOMAINS, TRACKER_DOMAINS, AD_SELECTORS, clone, merge, validate, patchSettings, loadSettings, normalizeDomains, matchesHost, localKind, buildRules, threatReasons } from '../src/core.mjs';

test('defaults enable only focus and copy; every group has its own switch', () => {
  assert.deepEqual(validate(DEFAULTS), DEFAULTS);
  assert.equal(DEFAULTS.focus.enabled, true); assert.equal(DEFAULTS.copy.enabled, true);
  for (const m of ['fingerprint', 'network', 'webrtc', 'ads', 'privacy', 'device', 'threat']) assert.equal(DEFAULTS[m].enabled, false);
  for (const key of ['screen', 'window', 'dpr', 'cpu', 'memory']) assert.equal(typeof DEFAULTS.fingerprint.groups[key], 'boolean');
});
test('curated filters target ad and analytics endpoints without blocking entire social platforms', () => {
  for (const list of [ADS_DOMAINS, TRACKER_DOMAINS, AD_SELECTORS]) assert.equal(new Set(list).size, list.length);
  for (const host of ['facebook.com', 'www.facebook.com', 'google.com', 'www.google.com', 'twitter.com', 'linkedin.com', 'example.google-analytics.com.evil.test']) assert.equal(matchesHost(host, [...ADS_DOMAINS, ...TRACKER_DOMAINS]), false, host);
  for (const host of ['region1.google-analytics.com', 'bat.bing.com', 'ads.linkedin.com', 'static.ads-twitter.com', 'amazon-adsystem.com', 'mc.yandex.ru']) assert.equal(matchesHost(host, [...ADS_DOMAINS, ...TRACKER_DOMAINS]), true, host);
  const old = clone(DEFAULTS); delete old.fingerprint.groups.workers; old.fingerprint.values.cpu = 7;
  const migrated = loadSettings(old); assert.equal(migrated.fingerprint.groups.workers, true); assert.equal(migrated.fingerprint.values.cpu, 7); assert.equal(migrated.fingerprint.enabled, false);
});
test('patches preserve unrelated and nested values, including empty event lists', () => {
  let s = patchSettings(DEFAULTS, 'focus.events', []);
  s = patchSettings(s, 'enabled', false);
  s = patchSettings(s, 'fingerprint.values.cpu', 4);
  assert.deepEqual(s.focus.events, []); assert.equal(s.enabled, false);
  assert.equal(s.fingerprint.values.memory, DEFAULTS.fingerprint.values.memory);
  assert.deepEqual(DEFAULTS.focus.events.length, 8);
});
test('unsafe keys, malformed types and unknown events cannot enter settings', () => {
  for (const patch of [JSON.parse('{"__proto__":{"polluted":true}}'), { enabled: 1 }, { focus: { events: ['beforeunload'] } }, { device: null }]) assert.throws(() => validate(merge(DEFAULTS, patch)));
  assert.equal({}.polluted, undefined);
});
test('profile numeric bounds, available screen area, locale and timezone are validated', () => {
  for (const [key, value] of [['width', 0], ['height', 20001], ['dpr', 9], ['cpu', 1.5], ['memory', 65], ['noise', -1], ['batteryLevel', 101], ['timezone', 'Not/AZone'], ['language', 'bad_locale'], ['userAgent', 'a\r\nb']]) assert.throws(() => patchSettings(DEFAULTS, `fingerprint.values.${key}`, value), undefined, key);
  assert.throws(() => patchSettings(DEFAULTS, 'fingerprint.values.availWidth', 2000));
  assert.equal(patchSettings(DEFAULTS, 'fingerprint.values.noise', 0).fingerprint.values.noise, 0);
});
test('domain lists normalize case, wildcard roots, Unicode and duplicates with label boundaries', () => {
  const domains = normalizeDomains([' EXAMPLE.com ', '*.example.com', 'пример.рф']);
  assert.deepEqual(domains, ['example.com', 'xn--e1afmkfd.xn--p1ai']);
  assert.equal(matchesHost('sub.example.com', domains), true);
  assert.equal(matchesHost('example.com', domains), true);
  assert.equal(matchesHost('notexample.com', domains), false);
  assert.throws(() => normalizeDomains(['a*b.com']));
});
test('local address classification respects range boundaries and canonical mapped IPv6', () => {
  for (const h of ['localhost', 'a.localhost', '127.0.0.2', '[::1]']) assert.equal(localKind(h), 'loopback', h);
  for (const h of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.3.4']) assert.equal(localKind(h), 'private', h);
  for (const h of ['[fd00::1]', '[fe80::1]', '[::ffff:7f00:1]']) assert.equal(localKind(h), 'ipv6', h);
  for (const h of ['172.15.0.1', '172.32.0.1', '8.8.8.8', '127.1.example.com', '[::ffff:808:808]']) assert.equal(localKind(h), null, h);
  for (const h of ['0.0.0.0', '[::]']) assert.equal(localKind(h), 'loopback', h);
  for (const h of ['100.64.0.1', '100.127.255.254']) assert.equal(localKind(h), 'private', h);
  for (const h of ['[::ffff:0:1]', '[::ffff:6440:1]']) assert.equal(localKind(h), 'ipv6', h);
  for (const h of ['100.63.0.1', '100.128.0.1']) assert.equal(localKind(h), null, h);
});
test('rule generation obeys global toggle and independent filtering switches', () => {
  const s = clone(DEFAULTS); s.ads.enabled = true; s.privacy.enabled = true; s.fingerprint.enabled = true; s.fingerprint.groups.languages = true;
  const built = buildRules(s);
  assert.ok(built.rules.some(r => r.action.type === 'block'));
  assert.ok(built.rules.some(r => r.action.type === 'modifyHeaders'));
  s.ads.network = false;
  assert.equal(buildRules(s).rules.filter(r => r.condition.requestDomains?.includes('doubleclick.net')).length, 0);
  assert.ok(buildRules(s).rules.some(r => r.condition.requestDomains?.includes('google-analytics.com')));
  s.enabled = false; assert.deepEqual(buildRules(s).rules, []);
});
test('tab pause and exceptions override blocking AND spoofed headers', () => {
  const s = clone(DEFAULTS); s.ads.enabled = true; s.excluded = ['example.com']; s.fingerprint.enabled = true; s.fingerprint.groups.navigator = true;
  const { rules } = buildRules(s, [42]);
  const paused = rules.find(r => r.condition.tabIds?.includes(42));
  assert.equal(paused.action.type, 'allow');
  assert.ok(rules.filter(r => ['block', 'modifyHeaders'].includes(r.action.type)).every(r => r.priority < paused.priority));
  assert.ok(rules.find(r => r.action.type === 'allowAllRequests'));
  for (const rule of rules.filter(r => r.action.type !== 'allow' && r.action.type !== 'allowAllRequests')) assert.deepEqual(rule.condition.excludedInitiatorDomains, ['example.com']);
});
test('embedded network probes are independent and local tabs are exempt', () => {
  const s = clone(DEFAULTS); s.network.enabled = true;
  let rules = buildRules(s, [], [11]).rules;
  assert.ok(rules.every(r => !r.condition.resourceTypes.includes('main_frame')));
  assert.ok(rules.every(r => r.condition.excludedTabIds.includes(11)));
  assert.ok(rules.some(r => r.condition.resourceTypes.includes('image')));
  s.network.embedded = false;
  rules = buildRules(s).rules;
  assert.ok(rules.every(r => !r.condition.resourceTypes.includes('image')));
});
test('threat heuristics are independent and whitelist takes precedence', () => {
  const s = { ...clone(DEFAULTS.threat), enabled: true };
  assert.deepEqual(threatReasons('http://public.test', s),[]);
  assert.deepEqual(threatReasons('http://localhost', s), []);
  assert.deepEqual(threatReasons('https://a.com.ru', s),[]);
  assert.deepEqual(threatReasons('https://a.b.c.d.e.test', s),[]);
  assert.deepEqual(threatReasons('https://normal.test', s, true),[]);
  for(const host of ['example.tk','example.ml','example.ga','example.cf','example.gq','myhost.duckdns.org','myhost.ddns.net']) assert.deepEqual(threatReasons(`http://${host}`,s),[]);
  assert.deepEqual(threatReasons('http://a.com.tk',s),[],'One suffix is not counted twice');
  assert.ok(threatReasons('http://a.b.c.d.com.tk',s).includes('stacked'));
  assert.ok(threatReasons('http://normal.test',s,{count:3,crossHost:2}).includes('redirects'));
  assert.deepEqual(threatReasons('https://phishing.test',s),['hosts']);
  s.whitelist = ['com.ru']; assert.deepEqual(threatReasons('http://a.com.ru', s, true), []);
});
test('corrupt persisted settings fail safely: only invalid values are reset, valid choices survive', () => {
  // An out-of-range value is replaced by its default; the user's activation is kept.
  const repaired = loadSettings({ fingerprint: { enabled: true, values: { cpu: 10000 } } });
  assert.equal(repaired.fingerprint.enabled, true); assert.equal(repaired.fingerprint.values.cpu, DEFAULTS.fingerprint.values.cpu);
  // Wrong types never activate a module.
  assert.equal(loadSettings({ ads: { enabled: 'yes' } }).ads.enabled, false);
  assert.deepEqual(loadSettings('garbage'), DEFAULTS); assert.deepEqual(loadSettings(null), DEFAULTS);
  assert.equal(loadSettings({ enabled: false }).enabled, false);
});
test('upgrade keeps settings when a stored key was removed or one value became invalid', () => {
  const old = clone(DEFAULTS);
  old.removedModule = { enabled: true }; old.ads.removedKey = 1; old.ads.enabled = true; old.ads.domains = ['example.com'];
  old.fingerprint.enabled = true; old.fingerprint.values.timezone = 'Invalid/Zone'; old.fingerprint.values.cpu = 3;
  old.fingerprint.values.language = 'ru-RU'; old.fingerprint.values.languages = ['ru-RU', 'ru'];
  old.threat.enabled = true; old.threat.threshold = 999;
  const s = loadSettings(old);
  assert.equal(s.ads.enabled, true); assert.deepEqual(s.ads.domains, ['example.com']); assert.equal(Object.hasOwn(s.ads, 'removedKey'), false);
  assert.equal(s.fingerprint.enabled, true); assert.equal(s.fingerprint.values.cpu, 3); assert.equal(s.fingerprint.values.timezone, DEFAULTS.fingerprint.values.timezone);
  assert.deepEqual(s.fingerprint.values.languages, ['ru-RU', 'ru']);
  assert.equal(s.threat.enabled, true); assert.equal(s.threat.threshold, DEFAULTS.threat.threshold);
});
test('old settings gain light appearance and the independent JS User-Agent switch without losing choices', () => {
  const old = clone(DEFAULTS); delete old.theme; delete old.fingerprint.groups.userAgent;
  old.enabled = false; old.fingerprint.values.cpu = 5;
  const updated = loadSettings(old);
  assert.equal(updated.theme, 'light'); assert.equal(updated.fingerprint.groups.userAgent, true);
  assert.equal(updated.enabled, false); assert.equal(updated.fingerprint.values.cpu, 5);
  assert.throws(() => patchSettings(updated, 'theme', 'invalid'));
});

test('telemetry filtering has an independent switch and new settings preserve old module activation', () => {
  const old = clone(DEFAULTS); delete old.ads.telemetry; delete old.fingerprint.groups.mediaQueries;
  old.fingerprint.enabled = true; old.fingerprint.values.cpu = 7;
  const updated = loadSettings(old);
  assert.equal(updated.ads.telemetry, false); assert.equal(updated.fingerprint.groups.mediaQueries, true);
  assert.equal(updated.fingerprint.enabled, true); assert.equal(updated.fingerprint.values.cpu, 7);
  updated.ads.enabled = true; updated.ads.network = false;
  assert.equal(buildRules(updated).rules.filter(rule => rule.action.type === 'block').length, 0);
  updated.ads.telemetry = true;
  const blocks = buildRules(updated).rules.filter(rule => rule.action.type === 'block');
  assert.equal(blocks.length, 1); assert.deepEqual(blocks[0].condition.resourceTypes, ['script','xmlhttprequest','ping']);
  for (const host of ['googletagmanager.com','connect.facebook.net','stats.wp.com','pixel.wp.com','plausible.io','snap.licdn.com']) assert.equal(matchesHost(host, blocks[0].condition.requestDomains), true);
  assert.equal(matchesHost('facebook.com', blocks[0].condition.requestDomains), false);
  assert.equal(patchSettings(updated, 'fingerprint.mode', 'session').fingerprint.mode, 'session');
});

test('window geometry protection migrates as opt-in without changing existing module choices', () => {
  const old = clone(DEFAULTS); delete old.focus.devtools;
  old.focus.enabled = false; old.focus.strict = true; old.fingerprint.enabled = true; old.fingerprint.values.cpu = 7;
  const updated = loadSettings(old);
  assert.equal(updated.focus.devtools,false); assert.equal(updated.focus.enabled,false); assert.equal(updated.focus.strict,true);
  assert.equal(updated.fingerprint.enabled,true); assert.equal(updated.fingerprint.values.cpu,7);
  assert.equal(patchSettings(updated,'focus.devtools',true).focus.devtools,true);
  assert.throws(() => patchSettings(updated,'focus.devtools','yes'));
});

test('clean links, HTTPS upgrade and GPC rules follow their switches, pause and exclusions', () => {
  const s = clone(DEFAULTS); s.excluded = ['skip.test'];
  let rules = buildRules(s).rules;
  assert.ok(!rules.some(r => ['redirect', 'upgradeScheme'].includes(r.action.type)));
  s.privacy.enabled = true; s.privacy.gpc = true; s.threat.httpsUpgrade = true;
  rules = buildRules(s, [], [], ['nohttps.test']).rules;
  const cleans = rules.filter(r => r.action.type === 'redirect'), clean = cleans[0], re = { test: url => cleans.some(r => new RegExp(r.condition.regexFilter).test(url)) };
  assert.deepEqual(clean.action.redirect.transform.queryTransform.removeParams, CLEAN_PARAMS);
  assert.equal(clean.condition.isUrlFilterCaseSensitive, true); assert.deepEqual(clean.condition.excludedRequestDomains, ['skip.test']);
  for (const url of ['https://a.test/?utm_source=x', 'https://a.test/p?q=1&fbclid=2', 'https://a.test/?gclid']) assert.ok(re.test(url), url);
  for (const url of ['https://a.test/x&utm_source=1', 'https://a.test/?q=1#utm_source=1', 'https://a.test/?utm_sourcex=1', 'https://a.test/?q=utm_source']) assert.ok(!re.test(url), url);
  const upgrade = rules.find(r => r.action.type === 'upgradeScheme');
  assert.deepEqual(upgrade.condition.resourceTypes, ['main_frame']); assert.deepEqual(upgrade.condition.excludedRequestDomains, ['skip.test', 'nohttps.test']);
  const exempt = rules.filter(r => r.action.type === 'allow' && r.priority > upgrade.priority);
  for (const url of ['http://192.168.0.1/', 'http://localhost:8080/', 'http://router/', 'http://[fd00::1]/', 'http://100.64.0.1/']) assert.ok(exempt.some(r => new RegExp(r.condition.regexFilter).test(url)), url);
  assert.ok(!exempt.some(r => new RegExp(r.condition.regexFilter).test('http://example.com/')));
  assert.ok(exempt.every(r => r.condition.resourceTypes.join() === 'main_frame'));
  assert.ok(rules.find(r => r.action.type === 'modifyHeaders').action.requestHeaders.some(h => h.header === 'sec-gpc' && h.value === '1'));
  const paused = buildRules(s, [7]).rules.find(r => r.condition.tabIds);
  assert.ok(paused.priority > Math.max(...rules.filter(r => !r.action.type.startsWith('allow')).map(r => r.priority)));
});
test('bundled filter lists follow their modules and the global switch', () => {
  const s = clone(DEFAULTS);
  assert.deepEqual(enabledRulesets(s), []);
  s.ads.enabled = true; s.privacy.enabled = true; assert.deepEqual(enabledRulesets(s), ['easylist', 'easyprivacy']);
  s.ads.network = false; s.privacy.lists = false; assert.deepEqual(enabledRulesets(s), []);
  s.ads.network = true; s.enabled = false; assert.deepEqual(enabledRulesets(s), []);
});
