// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// Optional live integration check against the scanner named by the user.
// Kept separate from offline CI because the service and its API can change.
import assert from 'node:assert/strict';
import path from 'node:path';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');
await mkdir('test-results', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/youproxy-profile-'));
const root = process.cwd();
const context = await chromium.launchPersistentContext(profile, { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${root}`, `--load-extension=${root}`] });
const errors = [], network = [];
try {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const options = await context.newPage(); await options.goto(`chrome-extension://${new URL(worker.url()).host}/ui/options.html`);
  const send = async message => {
    const response = await options.evaluate(m => chrome.runtime.sendMessage(m), message);
    assert.ok(response.ok, response.error); return response;
  };
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page), requestURLs = new Map(), wire = [];
  await cdp.send('Network.enable');
  cdp.on('Network.requestWillBeSent', e => requestURLs.set(e.requestId, e.request.url));
  cdp.on('Network.requestWillBeSentExtraInfo', e => {
    if (requestURLs.get(e.requestId)?.includes('/api/tools/client/scanner/fingerprint')) wire.push({ userAgent: e.headers['User-Agent'] || e.headers['user-agent'] });
  });
  page.on('pageerror', e => errors.push(e.message));
  page.on('response', async response => {
    if (response.url().includes('/api/tools/client/scanner/fingerprint')) {
      const json = await response.json().catch(() => null);
      network.push({ status: response.status(), userAgent: json?.userAgent });
    }
    if (response.url().includes('fingerprint-scanner.') && response.url().endsWith('.chunk.js')) await writeFile('test-results/youproxy-scanner.js', await response.text());
  });
  const snapshot = async () => page.evaluate(() => {
    const labels = [...document.querySelectorAll('*')].filter(e => !e.children.length && ['User Agent:', 'User Agent (метод JS):'].includes(e.textContent.trim()));
    const fingerprint = [...document.querySelectorAll('.widget-copy')].find(e => e.querySelector('.widget-copy__title')?.textContent.includes('Fingerprint'))?.querySelector('.widget-copy__text')?.textContent.trim();
    return { ua: navigator.userAgent, cpu: navigator.hardwareConcurrency, width: screen.width, fingerprint, rows: labels.map(e => ({ label: e.textContent.trim(), row: e.parentElement.textContent.slice(0, 700) })) };
  });
  await page.goto('https://youproxy.io/ru/tools/fingerprint-scanner/', { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => document.body.textContent.includes('User Agent (метод JS):'));
  // Wait for the scanner's API request rather than using a fixed startup delay.
  await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
  const baseline = await snapshot(); console.log('BASELINE', JSON.stringify(baseline));
  await send({ type: 'merge', patch: { fingerprint: { enabled: true, groups: { navigator: true, userAgent: true }, values: { cpu: 3, width: 1441, availWidth: 1441 } } } });
  await page.waitForFunction(() => navigator.hardwareConcurrency === 3);
  await cdp.send('Network.setCacheDisabled', { cacheDisabled: true });
  await page.reload({ waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => document.body.textContent.includes('User Agent (метод JS):'));
  await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
  const protectedState = await snapshot(); console.log('PROTECTED', JSON.stringify(protectedState));
  assert.equal(protectedState.cpu, 3); assert.equal(protectedState.width, 1441);
  assert.notEqual(protectedState.ua, baseline.ua);
  assert.match(baseline.fingerprint, /^[a-f0-9]{32}$/i); assert.match(protectedState.fingerprint, /^[a-f0-9]{32}$/i);
  assert.notEqual(protectedState.fingerprint, baseline.fingerprint);
  const jsRow = protectedState.rows.find(r => r.label.includes('метод JS'));
  assert.ok(jsRow?.row.includes(protectedState.ua));
  console.log('REQUESTS', JSON.stringify({ network, wire }));
  // Reproduce unguarded storage access on the reported Evercookie page.
  await send({ type: 'merge', patch: { device: { enabled: true, storage: true, indexedDB: false, cache: false, media: false, geolocation: false } } });
  await page.goto('https://youproxy.io/ru/tools/check-evercookie/', { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => document.body.textContent.includes('Evercookie'));
  await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
  const storage = await page.evaluate(() => { localStorage.setItem('bs-probe', 'ignored'); return { local: localStorage.getItem('bs-probe'), session: sessionStorage.getItem('bs-probe') }; });
  assert.deepEqual(storage, { local: null, session: null });
  assert.ok(!errors.some(e => e.includes('SecurityError: Blocked by Browser Security Shield')), errors.join('\n'));
  await writeFile('test-results/youproxy-report.json', JSON.stringify({ baseline, protectedState, network, wire, storage, errors }, null, 2));
  console.log('YouProxy browser integration check completed');
} finally { await context.close(); }
