// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULTS, clone, merge, validate, buildRules, loadSettings, BrowserIdentity, BROWSER_PRESETS } from '../src/core.mjs';

test('saved browser profiles retain fingerprint activation through startup validation', () => {
  for (const [id, { label, ...values }] of Object.entries(BROWSER_PRESETS)) {
    const enabled = validate(merge(DEFAULTS, { fingerprint: { enabled: true, browserPreset: id, values } }));
    const loaded = loadSettings(JSON.parse(JSON.stringify(enabled)));
    assert.equal(loaded.fingerprint.enabled, true, id); assert.deepEqual(loaded.fingerprint.values, enabled.fingerprint.values);
    const invalid = { fingerprint: { values: { cpu: -1 } } };
    assert.throws(() => validate(merge(enabled, invalid))); assert.equal(enabled.fingerprint.enabled, true);
  }
});

test('presets identify Chrome, Edge, Firefox and Safari without stale Chrome hints', () => {
  for (const [id, { label, ...values }] of Object.entries(BROWSER_PRESETS)) {
    assert.ok(label);
    const s = validate(merge(DEFAULTS, { fingerprint: { enabled: true, browserPreset: id, groups: { navigator: true }, values } }));
    const headers = buildRules(s).rules.find(r => r.action.type === 'modifyHeaders').action.requestHeaders;
    assert.equal(headers.find(h => h.header === 'user-agent').value, values.userAgent);
    if (values.clientHints) {
      const brands = BrowserIdentity.hints(values);
      assert.equal(brands[1].brand, values.browserBrand);
      assert.equal(brands[1].version, values.browserVersion.split('.')[0]);
      assert.ok(headers.find(h => h.header === 'sec-ch-ua').value.includes(values.browserBrand));
      if (values.browserFamily === 'edge') assert.ok(!headers.find(h => h.header === 'sec-ch-ua').value.includes('Google Chrome'));
    } else {
      assert.equal(BrowserIdentity.hints(values), null);
      assert.ok(headers.filter(h => h.header.startsWith('sec-ch-ua')).every(h => h.operation === 'remove'));
    }
  }
});
test('manual versions preserve browser tokens, patch versions and independent Chromium engine version', () => {
  const edge = BrowserIdentity.create({ family: 'edge', version: '146.0.2900.42', engineVersion: '145.0.23.4' });
  assert.match(edge.userAgent, /Chrome\/145\.0\.23\.4.*Edg\/146\.0\.2900\.42/);
  assert.equal(BrowserIdentity.hints(edge)[0].version, '145');
  assert.equal(BrowserIdentity.hints(edge)[1].version, '146');
  assert.match(BrowserIdentity.create({ family: 'firefox', version: '133.0.3' }).userAgent, /Firefox\/133\.0\.3$/);
  assert.match(BrowserIdentity.create({ family: 'safari', version: '18.1.2', os: 'mac' }).userAgent, /Version\/18\.1\.2 Safari/);
  assert.throws(() => BrowserIdentity.create({ family: 'safari', os: 'windows' }));
  for (const version of ['', 'a', '1.2.3.4.5', '1\r\nX: y', '-1']) assert.throws(() => BrowserIdentity.create({ version }));
});
test('custom browser names and raw UA strings can be retained without enabling Client Hints', () => {
  const values = BrowserIdentity.create({ family: 'custom', version: '7.3', userAgent: 'ExampleBrowser/7.3', brand: 'ExampleBrowser', clientHints: false });
  assert.equal(values.userAgent, 'ExampleBrowser/7.3'); assert.equal(values.browserVersion, '7.3.0.0');
  assert.equal(BrowserIdentity.identify(values.userAgent).clientHints, false);
  assert.equal(BrowserIdentity.identify(BROWSER_PRESETS['edge-windows'].userAgent).browserFamily, 'edge');
  const bad = clone(DEFAULTS); bad.fingerprint.values.browserBrand = 'a\r\nX: bad'; assert.throws(() => validate(bad));
});

test('an explicitly custom OS changes UA, navigator platform and Client Hints together', () => {
  for (const family of ['chrome', 'edge', 'firefox']) {
    const values = BrowserIdentity.create({ family, version: '140.0.2', os: 'custom', customOSName: 'Vetrimus OS' });
    assert.ok(values.userAgent.includes('(Vetrimus OS; x86_64'));
    assert.ok(!values.userAgent.includes('Windows'));
    assert.equal(values.platform, 'Vetrimus OS'); assert.equal(values.uaPlatform, 'Vetrimus OS');
    const settings = validate(merge(DEFAULTS, { fingerprint: { enabled: true, groups: { navigator: true }, browserPreset: 'custom', values } }));
    assert.equal(loadSettings(settings).fingerprint.values.customOSName, 'Vetrimus OS');
    const headers = buildRules(settings).rules.find(r => r.action.type === 'modifyHeaders').action.requestHeaders;
    assert.equal(headers.find(h => h.header === 'user-agent').value, values.userAgent);
    if (values.clientHints) assert.equal(headers.find(h => h.header === 'sec-ch-ua-platform').value, '"Vetrimus OS"');
  }
  for (const customOSName of ['', 'x\r\nHeader: value', 'x) Windows (', 'x; Windows']) assert.throws(() => BrowserIdentity.create({ os: 'custom', customOSName }));
});
test('old manual Firefox profiles migrate without losing module switches, UA or unrelated parameters', () => {
  const old = clone(DEFAULTS);
  for (const key of ['browserFamily', 'browserOS', 'browserBrand', 'engineVersion', 'clientHints', 'uaModel']) delete old.fingerprint.values[key];
  delete old.fingerprint.browserPreset;
  old.enabled = false; old.fingerprint.values.userAgent = BROWSER_PRESETS['firefox-windows'].userAgent; old.fingerprint.values.cpu = 5;
  const updated = loadSettings(old);
  assert.equal(updated.enabled, false); assert.equal(updated.fingerprint.enabled, false);
  assert.equal(updated.fingerprint.values.browserFamily, 'firefox'); assert.equal(updated.fingerprint.values.clientHints, false);
  assert.equal(updated.fingerprint.values.userAgent, old.fingerprint.values.userAgent); assert.equal(updated.fingerprint.values.cpu, 5);
});
