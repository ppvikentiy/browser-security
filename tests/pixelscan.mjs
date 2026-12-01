// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// Optional live diagnosis for the scanner reported by the user, outside CI.
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { BrowserIdentity } from '../src/core.mjs';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');
await mkdir('test-results/pixelscan-assets', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/pixelscan-profile-'));
const root = process.cwd();
const context = await chromium.launchPersistentContext(profile, { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${root}`, `--load-extension=${root}`] });
const errors = [], wire = [], endpoints = [], assets = new Map(), tasks = [];
try {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const options = await context.newPage(); await options.goto(`chrome-extension://${new URL(worker.url()).host}/ui/options.html`);
  const send = async message => { const result = await options.evaluate(m => chrome.runtime.sendMessage(m), message); assert.equal(result.ok, true, result.error); return result; };
  const page = await context.newPage(), cdp = await context.newCDPSession(page), urls = new Map();
  await cdp.send('Network.enable');
  cdp.on('Network.requestWillBeSent', e => urls.set(e.requestId, e.request.url));
  cdp.on('Network.requestWillBeSentExtraInfo', e => {
    const source = urls.get(e.requestId);
    if (source?.startsWith('https://pixelscan.net/')) wire.push({ path: new URL(source).pathname, ua: e.headers['User-Agent'] || e.headers['user-agent'], platform: e.headers['sec-ch-ua-platform'] });
  });
  page.on('pageerror', e => errors.push(e.stack));
  page.on('response', response => {
    const source = response.url();
    if (source.startsWith('https://pixelscan.net/')) {
      endpoints.push({ path: new URL(source).pathname, status: response.status(), type: response.request().resourceType() });
      if (response.request().resourceType() === 'script' && !assets.has(source)) {
        const filename = `${assets.size}-${path.basename(new URL(source).pathname)}`; assets.set(source, filename);
        tasks.push(response.body().then(bytes => writeFile(`test-results/pixelscan-assets/${filename}`, bytes)).catch(() => {}));
      }
    }
  });
  const snapshot = async name => {
    await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(3000);
    const values = await page.evaluate(async () => {
      const iframe = document.createElement('iframe'); document.body.append(iframe);
      const frame = { ua: iframe.contentWindow.navigator.userAgent, platform: iframe.contentWindow.navigator.platform };
      iframe.remove();
      return { ua: navigator.userAgent, platform: navigator.platform, vendor: navigator.vendor, hints: navigator.userAgentData ? await navigator.userAgentData.getHighEntropyValues(['platformVersion', 'architecture', 'fullVersionList']) : null, frame, text: document.body.innerText };
    });
    await page.screenshot({ path: `test-results/pixelscan-${name}.png`, fullPage: true });
    await writeFile(`test-results/pixelscan-${name}.json`, JSON.stringify(values, null, 2));
    const scan = values.text.slice(values.text.indexOf('Fingerprint Scan'), values.text.indexOf('Frequently Asked Questions'));
    console.log(name, JSON.stringify({ ...values, text: scan.slice(0, 1800) })); return values;
  };
  await page.goto('https://pixelscan.net/fingerprint-check', { waitUntil: 'domcontentloaded', timeout: 60000 });
  const baseline = await snapshot('baseline');
  const values = BrowserIdentity.create({ family: 'firefox', version: '135.0.3', os: 'linux' });
  await send({ type: 'merge', patch: { fingerprint: { enabled: true, browserPreset: 'custom', groups: { navigator: true, userAgent: true }, values } } });
  await page.waitForFunction(ua => navigator.userAgent === ua, values.userAgent);
  await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 60000 });
  const protectedState = await snapshot('protected');
  assert.equal(protectedState.ua, values.userAgent); assert.equal(protectedState.platform, values.platform);
  assert.deepEqual(protectedState.frame, { ua: values.userAgent, platform: values.platform });
  const customValues = BrowserIdentity.create({ os: 'custom', customOSName: 'Vetrimus OS' });
  await send({ type: 'merge', patch: { fingerprint: { browserPreset: 'custom', values: customValues } } });
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 60000 });
  const customOS = await snapshot('custom-os');
  assert.equal(customOS.platform, 'Vetrimus OS'); assert.equal(customOS.hints.platform, 'Vetrimus OS'); assert.equal(customOS.ua, customValues.userAgent);
  assert.deepEqual(customOS.frame, { ua: customValues.userAgent, platform: 'Vetrimus OS' });
  await send({ type: 'merge', patch: { fingerprint: { groups: { fonts: true }, values: { fonts: ['Arial'] } } } });
  await page.reload({ waitUntil: 'domcontentloaded', timeout: 60000 });
  const fontState = await snapshot('fonts');
  const fontSection = fontState.text.slice(fontState.text.indexOf('What Websites See About You'), fontState.text.indexOf('Frequently Asked Questions'));
  assert.ok(fontSection.includes('Arial'), fontSection);
  assert.ok(!/Arial Black|Calibri|Cambria|Book Antiqua|\+\d+ more/.test(fontSection), fontSection);
  await Promise.allSettled(tasks);
  await writeFile('test-results/pixelscan-report.json', JSON.stringify({ baseline, protectedState, customOS, fontState, wire, endpoints, assets: Object.fromEntries(assets), errors }, null, 2));
  console.log('PAGE ERRORS', JSON.stringify(errors));
} finally { await context.close(); }
