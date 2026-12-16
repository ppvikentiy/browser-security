// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// What the FIRST script of a page sees. Nothing here waits for the extension to be
// ready: every value is read synchronously while the document is being parsed.
import assert from 'node:assert/strict';
import { launchExtension } from './browser-helpers.mjs';
import http from 'node:http';
import path from 'node:path';
import { mkdir, mkdtemp } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');

const probe = `
const read = () => ({
  cpu: navigator.hardwareConcurrency, memory: navigator.deviceMemory, width: screen.width, ua: navigator.userAgent,
  visibility: document.visibilityState, gpc: navigator.globalPrivacyControl === true,
  storage: (() => { try { localStorage.setItem('early', '1'); return localStorage.getItem('early'); } catch (error) { return error.name; } })(),
  timing: performance.getEntriesByType('navigation')[0]?.serverTiming.map(item => item.name),
  json: JSON.stringify(performance.getEntriesByType('navigation')[0] || {}).includes('bs-early')
});`;
const workerSource = 'postMessage({cpu:navigator.hardwareConcurrency, ua:navigator.userAgent})';
const document_ = body => `<!doctype html><html><head><meta charset="utf-8"><script>${probe}
window.savedCPU = Object.getOwnPropertyDescriptor(Navigator.prototype, 'hardwareConcurrency').get;
window.first = read();
window.database = new Promise(done => { try { const request = indexedDB.open('early'); request.onsuccess = () => { request.result.close(); done('allowed'); }; request.onerror = () => done(request.error.name); } catch (error) { done(error.name); } });
window.inWorker = new Promise(done => { try { const worker = new Worker('/worker.js'); worker.onmessage = event => done(event.data); worker.onerror = () => done('error'); } catch (error) { done(error.name); } });
</script></head><body>${body}</body></html>`;
const hits = [];
const server = http.createServer((req, res) => {
  hits.push({ url: req.url, host: req.headers.host, ua: req.headers['user-agent'] });
  if (req.url === '/worker.js') { res.setHeader('Content-Type', 'text/javascript'); res.end(workerSource); return; }
  if (req.url === '/outer.js') { res.setHeader('Content-Type', 'text/javascript'); res.end("const inner = new Worker('/worker.js'); inner.onmessage = event => postMessage(event.data);"); return; }
  if (req.url === '/shared.js') { res.setHeader('Content-Type', 'text/javascript'); res.end('onconnect = event => { const port = event.ports[0]; port.postMessage({cpu:navigator.hardwareConcurrency}); };'); return; }
  if (req.url === '/sw.js') { res.setHeader('Content-Type', 'text/javascript'); res.end(`self.onfetch = event => { if (event.request.url.endsWith('/from-sw')) event.respondWith(new Response(${JSON.stringify(document_('sw'))}, {headers:{'Content-Type':'text/html'}})); }; self.onactivate = event => event.waitUntil(clients.claim());`); return; }
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (req.url === '/csp') res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'");
  if (req.url === '/cached') res.setHeader('Cache-Control', 'max-age=600');
  if (req.url === '/forged') res.setHeader('Server-Timing', `bs-early;desc="${Buffer.from('{"v":1,"settings":{}}').toString('base64')}", site;dur=1`);
  const port = server.address().port;
  res.end(document_(req.url === '/frames' ? `<iframe id="same" src="/inner"></iframe><iframe id="cross" src="http://other.test:${port}/inner"></iframe>` : 'page'));
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const url = (host = 'public.test', suffix = '/') => `http://${host}:${port}${suffix}`;
const root = process.argv.includes('--root') ? path.resolve(process.argv[process.argv.indexOf('--root') + 1]) : process.argv.includes('--package') ? path.resolve('dist/browser-security') : process.cwd();
// `--report` runs every scenario and lists the failures instead of stopping at the first.
const report = process.argv.includes('--report');
await mkdir('test-results', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/early-'));
let context, options, extensionId, passed = 0, failed = 0;
async function launch(extra = []) {
  context = await launchExtension(chromium, profile, { channel: 'chromium', headless: true, args: [...extra, `--disable-extensions-except=${root}`, `--load-extension=${root}`, '--no-proxy-server', '--host-resolver-rules=MAP *.test 127.0.0.1', `--unsafely-treat-insecure-origin-as-secure=${url().slice(0, -1)}`] });
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  extensionId = new URL(worker.url()).host;
}
async function openOptions() { options = await context.newPage(); await options.goto(`chrome-extension://${extensionId}/ui/options.html`); }
const send = async message => { const response = await options.evaluate(m => chrome.runtime.sendMessage(m), message); assert.equal(response.ok, true, response.error); return response; };
const merge = patch => send({ type: 'merge', patch });
const tabOf = page => options.evaluate(async address => (await chrome.tabs.query({})).find(tab => tab.url === address).id, page.url());
// Contexts the popup lists as running without protection for this tab.
const gapsOf = async page => { const tabId = await tabOf(page); for (let i = 0; i < 40; i++) { const gaps = (await send({ type: 'state', tabId })).tab.gaps; if (gaps.length) return gaps; await new Promise(done => setTimeout(done, 50)); } return []; };
async function visit(address, page) {
  const target = page || await context.newPage();
  await target.goto(address);
  const values = await target.evaluate(async () => ({ first: window.first, database: await window.database, worker: await window.inWorker, saved: window.savedCPU.call(navigator), now: navigator.hardwareConcurrency }));
  if (!page) await target.close();
  return values;
}
async function scenario(name, fn) {
  try { await fn(); passed++; console.log(`PASS ${name}`); }
  catch (error) { if (!report) throw error; failed++; console.log(`FAIL ${name}: ${error.message.split('\n').slice(0, 6).join(' | ')}`); }
}
const SPOOF = { cpu: 3, memory: 2, width: 1111 };
let native;
function spoofed(values, label = '') {
  // deviceMemory exists only on secure origins, natively as well.
  const expected = values.first.memory === undefined ? { ...SPOOF, memory: undefined } : SPOOF;
  assert.deepEqual({ cpu: values.first.cpu, memory: values.first.memory, width: values.first.width }, expected, `first script ${label}`);
  assert.equal(values.saved, SPOOF.cpu, `reference saved by the first script ${label}`);
  assert.equal(values.now, SPOOF.cpu, `later read ${label}`);
}
const untouched = (values, label = '') => assert.deepEqual({ cpu: values.first.cpu, width: values.first.width, storage: values.first.storage }, { cpu: native.first.cpu, width: native.first.width, storage: '1' }, `native values ${label}`);
try {
  await launch();
  await openOptions();
  await merge({ focus: { enabled: false } });
  native = await visit(url());
  await merge({ fingerprint: { enabled: true, values: { cpu: SPOOF.cpu, memory: SPOOF.memory, width: SPOOF.width, availWidth: SPOOF.width }, groups: { navigator: true } }, device: { enabled: true }, privacy: { enabled: true, gpc: true }, focus: { enabled: true } });
  assert.notEqual(native.first.cpu, SPOOF.cpu, 'the test machine must differ from the spoofed value');

  await scenario('first script of five fresh tabs reads spoofed and restricted values', async () => {
    for (let i = 0; i < 5; i++) {
      const values = await visit(url('public.test', `/load-${i}`));
      spoofed(values, `load ${i}`);
      assert.equal(values.first.storage, null, 'localStorage restricted'); assert.equal(values.database, 'NotAllowedError', 'IndexedDB restricted');
      assert.equal(values.first.gpc, true); assert.equal(values.first.visibility, 'visible');
    }
  });
  await scenario('scripts see the same User-Agent that the server received', async () => {
    hits.length = 0;
    const values = await visit(url('public.test', '/agent'));
    assert.equal(hits.find(hit => hit.url === '/agent').ua, values.first.ua);
  });
  await scenario('a Worker started by the first script is spoofed', async () => {
    const values = await visit(url('public.test', '/worker-page'));
    assert.equal(values.worker.cpu, SPOOF.cpu); assert.equal(values.worker.ua, values.first.ua);
  });
  await scenario('a Worker started inside a Worker is spoofed from its first read', async () => {
    const page = await context.newPage(); await page.goto(url('public.test', '/nested'));
    const values = await page.evaluate(() => new Promise(done => { const outer = new Worker('/outer.js'); outer.onmessage = event => done(event.data); }));
    assert.equal(values.cpu, SPOOF.cpu); await page.close();
  });
  await scenario('a SharedWorker joined by a tab that still runs on early settings stays protected', async () => {
    const first = await context.newPage(), second = await context.newPage();
    try {
      await first.goto(url('public.test', '/joint-a')); await first.waitForFunction(() => document.readyState === 'complete');
      const connect = page => page.evaluate(() => new Promise(done => { const worker = new SharedWorker('/shared.js', { name: 'joint' }); worker.port.onmessage = event => done(event.data); worker.port.start(); }));
      assert.equal((await connect(first)).cpu, SPOOF.cpu);
      // Connect before this document's full configuration can arrive.
      await second.goto(url('public.test', '/joint-b'), { waitUntil: 'commit' });
      assert.equal((await connect(second)).cpu, SPOOF.cpu);
      assert.ok(!(await send({ type: 'state', tabId: await tabOf(first) })).tab.gaps.includes('sharedWorker.conflict'));
    } finally { await first.close(); await second.close(); }
  });
  await scenario('a SharedWorker whose tabs need different values runs natively and the popup says so', async () => {
    // "Per page" mode: every tab has its own Canvas seed, one shared global cannot serve both.
    await merge({ fingerprint: { mode: 'page' } });
    const first = await context.newPage(), second = await context.newPage();
    try {
      await first.goto(url('public.test', '/shared-a')); await second.goto(url('public.test', '/shared-b'));
      const connect = page => page.evaluate(() => new Promise(done => { const worker = new SharedWorker('/shared.js'); worker.port.onmessage = event => done(event.data); worker.port.start(); }));
      assert.equal((await connect(first)).cpu, SPOOF.cpu, 'one tab: protected');
      await connect(second);
      assert.ok((await gapsOf(first)).includes('sharedWorker.conflict'));
    } finally { await merge({ fingerprint: { mode: 'domain' } }); await first.close(); await second.close(); }
  });
  await scenario('same-origin and cross-origin frames are spoofed from their first script', async () => {
    const page = await context.newPage(); await page.goto(url('public.test', '/frames'));
    for (const frame of page.frames().slice(1)) spoofed({ first: await frame.evaluate(() => window.first), saved: await frame.evaluate(() => window.savedCPU.call(navigator)), now: await frame.evaluate(() => navigator.hardwareConcurrency) }, frame.url());
    await page.close();
  });
  await scenario('reload and a cached document keep the values', async () => {
    const page = await context.newPage();
    spoofed(await visit(url('public.test', '/cached'), page)); await page.reload();
    spoofed(await visit(url('public.test', '/cached'), page), 'cached');
    await page.close();
  });
  await scenario('the transport entry is not visible to the page and a forged one is ignored', async () => {
    const values = await visit(url('public.test', '/forged'));
    spoofed(values, 'forged');
    assert.ok(!values.first.timing.includes('bs-early') && values.first.timing.includes('site'), String(values.first.timing)); assert.equal(values.first.json, false);
  });
  await scenario('a page with a CSP header is spoofed and keeps its policy', async () => {
    spoofed(await visit(url('public.test', '/csp')), 'csp');
  });
  await scenario('plain insecure origin', async () => spoofed(await visit(url('plain.test')), 'plain'));
  await scenario('a disabled group stays native from the first read', async () => {
    await merge({ fingerprint: { groups: { screen: false } } });
    const values = await visit(url());
    assert.equal(values.first.cpu, SPOOF.cpu); assert.equal(values.first.width, native.first.width);
    await merge({ fingerprint: { groups: { screen: true } } });
  });
  await scenario('changed values apply to the next document', async () => {
    await merge({ fingerprint: { values: { cpu: 5 } } });
    assert.equal((await visit(url())).first.cpu, 5);
    await merge({ fingerprint: { values: { cpu: SPOOF.cpu } } });
  });
  await scenario('module exceptions are native at once; a page opened from an excepted site is spoofed', async () => {
    await merge({ fingerprint: { exceptions: ['except.test'] }, device: { exceptions: ['except.test'] } });
    const page = await context.newPage();
    untouched(await visit(url('except.test'), page), 'exception');
    untouched(await visit(url('sub.except.test'), page), 'exception subdomain');
    hits.length = 0;
    await page.evaluate(next => { location.href = next; }, url('public.test', '/from-exception'));
    await page.waitForURL('**/from-exception');
    const values = await visit(url('public.test', '/from-exception-2'), page);
    spoofed(values, 'after exception');
    assert.equal(hits.find(hit => hit.url === '/from-exception').ua, values.first.ua, 'navigation header matches scripts');
    await page.close();
    await merge({ fingerprint: { exceptions: [] }, device: { exceptions: [] } });
  });
  await scenario('globally excluded sites stay native', async () => {
    await merge({ excluded: ['excluded.test'] });
    untouched(await visit(url('excluded.test')), 'excluded');
    await merge({ excluded: [] });
  });
  await scenario('a paused tab stays native', async () => {
    const page = await context.newPage(); await page.goto(url('public.test', '/pause'));
    const tabId = await options.evaluate(async address => (await chrome.tabs.query({})).find(tab => tab.url === address).id, page.url());
    await send({ type: 'pause', tabId, value: true });
    // A pause covers the current page (reloads included); another address ends it.
    hits.length = 0;
    await page.reload();
    const values = { first: await page.evaluate(() => window.first) };
    untouched(values, 'paused'); assert.equal(hits.find(hit => hit.url === '/pause').ua, values.first.ua, 'paused tab sends the native header');
    await page.goto(url('public.test', '/after-pause'));
    for (let i = 0; i < 50 && (await send({ type: 'state', tabId })).tab.paused; i++) await new Promise(done => setTimeout(done, 50));
    spoofed(await visit(url('public.test', '/after-pause-2'), page), 'the pause ended with the address change');
    spoofed(await visit(url('public.test', '/other-tab')), 'another tab while one is paused');
    await page.close();
  });
  await scenario('everything off leaves the page native', async () => {
    await send({ type: 'patch', path: 'enabled', value: false });
    untouched(await visit(url()), 'disabled');
    await send({ type: 'patch', path: 'enabled', value: true });
  });
  // Extension update: the installed copy is replaced while pages are open. Simulated by
  // chrome.runtime.reload(), which Chromium handles like an update of an unpacked extension.
  if (process.env.BS_BROWSER) console.log('SKIP extension update: an extension loaded through CDP is disabled by chrome.runtime.reload()');
  else await scenario('after an extension update, open pages reload with spoofed values and new tabs are spoofed at once', async () => {
    const manager = await context.newPage(); await manager.goto('chrome://extensions');
    await manager.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true })); await manager.close();
    const open = await context.newPage(); spoofed(await visit(url('public.test', '/before-update'), open), 'before update');
    const previous = context.serviceWorkers()[0];
    const restarted = context.waitForEvent('serviceworker', { predicate: worker => worker !== previous });
    await options.evaluate(() => { setTimeout(() => chrome.runtime.reload(), 0); });
    await restarted;
    // No waiting for the new background to finish starting: the persistent rules carry over.
    spoofed(await visit(url('public.test', '/right-after-update')), 'first tab after update');
    await open.reload(); spoofed({ first: await open.evaluate(() => window.first), saved: await open.evaluate(() => window.savedCPU.call(navigator)), now: await open.evaluate(() => navigator.hardwareConcurrency) }, 'reloaded after update');
    await open.close();
    await openOptions();
  });
  // An extension loaded through CDP (BS_BROWSER) is installed anew on every start.
  if (process.env.BS_BROWSER) console.log('SKIP browser restart: not representable with an extension loaded through CDP');
  else await scenario('after a browser restart, restored tabs and the first new page are spoofed, headers included', async () => {
    // Leave a tab open: it is restored at startup, before the extension has finished starting.
    const keep = await context.newPage(); await keep.goto(url('public.test', '/restore-me'));
    await context.close(); await launch(['--restore-last-session']);
    hits.length = 0;
    const values = await visit(url('public.test', '/restart'));
    spoofed(values, 'restart'); assert.equal(hits.find(hit => hit.url === '/restart').ua, values.first.ua);
    let restored;
    for (let i = 0; i < 100 && !restored; i++) { restored = context.pages().find(page => page.url().endsWith('/restore-me')); if (!restored) await new Promise(done => setTimeout(done, 100)); }
    assert.ok(restored, 'the tab was restored');
    await restored.waitForFunction(() => window.first);
    spoofed({ first: await restored.evaluate(() => window.first), saved: await restored.evaluate(() => window.savedCPU.call(navigator)), now: await restored.evaluate(() => navigator.hardwareConcurrency) }, 'restored tab');
    await openOptions();
  });
  // Known limit, asserted so that a change in behaviour is noticed: a document
  // produced by the site's own Service Worker has no network response to extend.
  await scenario('limit: a document served by the site\'s Service Worker is covered only after the page configuration arrives', async () => {
    const page = await context.newPage(); await page.goto(url('public.test', '/register'));
    await page.evaluate(async () => { await navigator.serviceWorker.register('/sw.js'); await navigator.serviceWorker.ready; if (!navigator.serviceWorker.controller) await new Promise(done => navigator.serviceWorker.addEventListener('controllerchange', done, { once: true })); });
    await page.goto(url('public.test', '/from-sw'));
    assert.equal(await page.evaluate(() => window.first.cpu), native.first.cpu);
    await page.waitForFunction(cpu => navigator.hardwareConcurrency === cpu, SPOOF.cpu);
    assert.ok((await gapsOf(page)).includes('serviceWorker.unsupported'), 'the popup names the Service Worker');
    await page.close();
  });
  console.log(`Early scenarios: ${passed} passed, ${failed} failed`);
  if (failed) process.exitCode = 1;
} finally {
  await context?.close(); server.close();
}
