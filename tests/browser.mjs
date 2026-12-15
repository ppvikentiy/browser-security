// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import assert from 'node:assert/strict';
import http from 'node:http';
import {diagnostics,waitApplied,waitWidget,clickWidget,waitAccessibleText,launchExtension} from './browser-helpers.mjs';
import { BrowserIdentity, BROWSER_PRESETS } from '../src/core.mjs';
import path from 'node:path';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');
const hits = [];
const workerFixture = `
let count = 0;
async function respond(message, target) {
  if (message === 'close') { close(); return; }
  const canvas = new OffscreenCanvas(4, 4), ctx = canvas.getContext('2d');
  ctx.fillStyle = '#808080'; ctx.fillRect(0, 0, 4, 4);
  const pixels = [...ctx.getImageData(0, 0, 4, 4).data];
  const blob = await canvas.convertToBlob();
  const bitmap = await createImageBitmap(blob), decoded = new OffscreenCanvas(4, 4), d = decoded.getContext('2d'); d.drawImage(bitmap, 0, 0);
  let database;
  if (message === 'idb') database = await new Promise(resolve => { const req = indexedDB.open('worker-db'); req.onerror = () => resolve(req.error.name); req.onsuccess = () => { req.result.close(); resolve('allowed'); }; });
  const cspBlocked = message === 'csp' ? await fetch('./resource').then(() => false, () => true) : undefined;
  const gl = new OffscreenCanvas(4, 4).getContext('webgl'); gl?.getExtension('WEBGL_debug_renderer_info');
  const gpu = gl ? [gl.getParameter(37445), gl.getParameter(37446)] : null;
  const permission = navigator.permissions ? (await navigator.permissions.query({name:'microphone'})).state : undefined;
  ctx.font = '40px "Courier New", serif'; const text = ctx.measureText('mmmmmmmmwwww').width;
  ctx.font = '40px serif'; const fallback = ctx.measureText('mmmmmmmmwwww').width;
  target.postMessage({count:++count, cpu:navigator.hardwareConcurrency, memory:navigator.deviceMemory, ua:navigator.userAgent, language:navigator.language, zone:Intl.DateTimeFormat().resolvedOptions().timeZone, offset:new Date('2026-07-01T12:00:00Z').getTimezoneOffset(), pixels, exported:[...d.getImageData(0,0,4,4).data], location:location.href, relative:new Request('./resource').url, imported:globalThis.fixtureToken, database, cspBlocked, gpu, permission, text, fallback });
}
if ('onconnect' in self) onconnect = event => { const port = event.ports[0]; port.onmessage = e => respond(e.data, port); port.start(); };
else onmessage = e => respond(e.data, self);
`;
const server = http.createServer((req, res) => {
  hits.push({ url: req.url, host: req.headers.host });
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Private-Network', 'true');
  if (req.url.startsWith('/workers/')) {
    res.setHeader('Content-Type', 'text/javascript');
    if (req.url === '/workers/csp.js') res.setHeader('Content-Security-Policy', "script-src 'self'; connect-src 'none'");
    if (req.url === '/workers/dep.js') res.end('globalThis.fixtureToken="relative-import-ok";');
    else if (req.url === '/workers/module.js') res.end(`import './dep.js';\n${workerFixture}`);
    else res.end(`importScripts('./dep.js');\n${workerFixture}`);
    return;
  }
  if (req.url.startsWith('/headers')) { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(req.headers)); return; }
  if (req.url === '/redirect') { res.writeHead(302, { Location: '/landing' }); res.end(); return; }
  if (req.url.startsWith('/image')) { res.setHeader('Content-Type', 'image/svg+xml'); res.end('<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect width="4" height="4" fill="blue"/></svg>'); return; }
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  if (req.url === '/csp') res.setHeader('Content-Security-Policy', "connect-src 'self' https://www.google-analytics.com");
  if (req.url === '/csp-worker-self') res.setHeader('Content-Security-Policy', "worker-src 'self'");
  if (req.url === '/csp-worker-blob') res.setHeader('Content-Security-Policy', "worker-src 'self' blob:; script-src 'self' 'unsafe-inline'");
  if (req.url === '/csp-fonts') res.setHeader('Content-Security-Policy', "script-src 'self' 'unsafe-inline'; style-src 'self'");
  res.end('<!doctype html><html><head><title>Browser Security fixture</title><script>window.initialCPU=navigator.hardwareConcurrency;window.initialWidth=screen.width;</script></head><body><h1>Privacy fixture</h1><div id="copyTarget" style="margin:40px;width:300px">First line<br>Second line</div><textarea id="paste"></textarea><button id="popup" onclick="window.open(\'about:blank\')">Open popup</button></body></html>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const url = (host = 'public.test', suffix = '/') => `http://${host}:${port}${suffix}`;
const extensionRoot = process.argv.includes('--package') ? path.resolve('dist/browser-security') : process.cwd();
await mkdir('test-results', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/profile-'));
let context, passed = 0;
const errors = [];
async function scenario(name, fn) { await fn(); passed++; console.log(`PASS ${name}`); }
try {
  context = await launchExtension(chromium, profile, {
    channel: 'chromium', headless: true, viewport: { width: 1440, height: 1000 },
    args: [`--disable-extensions-except=${extensionRoot}`, `--load-extension=${extensionRoot}`, '--no-proxy-server', '--host-resolver-rules=MAP *.test 127.0.0.1,MAP plausible.io 127.0.0.1,MAP fpjs.io 127.0.0.1,MAP *.fpjs.io 127.0.0.1,MAP cdn.jsdelivr.net 127.0.0.1,MAP vk.com 127.0.0.1,MAP mc.yandex.ru 127.0.0.1', `--unsafely-treat-insecure-origin-as-secure=${url('public.test').slice(0, -1)},${url('second.test').slice(0, -1)}`, '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream', '--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--disable-features=LocalNetworkAccessChecks,PrivateNetworkAccessSendPreflights']
  });
  context.on('page', page => page.on('pageerror', e => errors.push(e.message)));
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const extensionId = new URL(worker.url()).host;
  const options = await context.newPage();
  await options.goto(`chrome-extension://${extensionId}/ui/options.html`);
  const send = async message => {
    const response = await options.evaluate(m => chrome.runtime.sendMessage(m), message);
    assert.equal(response.ok, true, response.error); return response;
  };
  const read = () => send({ type: 'state' });
  const change = (path, value) => send({ type: 'patch', path, value });
  const merge = patch => send({ type: 'merge', patch });
  const page = await context.newPage();
  await page.goto(url());
  const applied = (p,expected,target = page) => waitApplied(options,target,p,expected);
  await applied('active', true);
  await change('statistics', true);
  await scenario('extension loads; optional modules do not transiently spoof initial page values', async () => {
    assert.equal((await read()).error, '');
    assert.equal(await page.evaluate(() => window.initialCPU === navigator.hardwareConcurrency), true);
    assert.equal(await page.evaluate(() => window.initialWidth === screen.width), true);
    await options.locator('#title').waitFor();
    await merge({ excluded: ['private-work.test'], copy: { opacity: 79 } }); await applied('settings.copy.opacity', 79);
    assert.equal(await page.evaluate(() => typeof window.testConfig),'undefined');
    assert.equal(await page.evaluate(() => typeof window.BSChannel),'undefined');
    await page.evaluate(() => { window.heldHints = navigator.userAgentData; });
  });
  await scenario('focus events, empty selection, strict lifecycle and disabling are reversible', async () => {
    // In-page focus moves stay functional while window-level signals are hidden.
    const inPage = await page.evaluate(() => {
      const a = document.createElement('input'), b = document.createElement('input'); document.body.append(a, b);
      const events = []; for (const type of ['focus', 'blur', 'focusin', 'focusout']) { a.addEventListener(type, () => events.push(`a.${type}`)); b.addEventListener(type, () => events.push(`b.${type}`)); }
      a.focus(); b.focus(); const active = document.activeElement === b, seen = [...events]; a.remove(); b.remove();
      let windowBlur = 0; window.addEventListener('blur', () => windowBlur++); window.dispatchEvent(new FocusEvent('blur'));
      return { active, events: seen, windowBlur, source: Function.prototype.toString.call(CanvasRenderingContext2D.prototype.getImageData), socket: WebSocket.prototype.constructor === WebSocket, socketSource: Function.prototype.toString.call(WebSocket) };
    });
    assert.equal(inPage.active, true);
    assert.deepEqual(inPage.events, ['a.focus', 'a.focusin', 'a.blur', 'a.focusout', 'b.focus', 'b.focusin']);
    assert.equal(inPage.windowBlur, 0);
    assert.equal(inPage.source, 'function getImageData() { [native code] }');
    assert.equal(inPage.socket, true); assert.equal(inPage.socketSource, 'function WebSocket() { [native code] }');
    await page.evaluate(() => { window.seen = 0; document.addEventListener('visibilitychange', () => seen++); document.dispatchEvent(new Event('visibilitychange')); });
    assert.equal(await page.evaluate(() => seen), 0);
    await change('focus.events', []); await applied('settings.focus.events', []);
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    assert.equal(await page.evaluate(() => seen), 1);
    assert.equal(await page.evaluate(() => document.hidden), false);
    await change('focus.strict', true); await applied('settings.focus.strict', true);
    assert.equal(await page.evaluate(() => { let seen = 0; window.addEventListener('pagehide', () => seen++); window.dispatchEvent(new Event('pagehide')); return seen; }), 0);
    await change('focus.enabled', false); await applied('settings.focus.enabled', false);
    assert.equal(await page.evaluate(() => { let seen = 0; window.onblur = () => seen++; window.dispatchEvent(new Event('blur')); window.addEventListener('beforeunload', () => seen++); window.dispatchEvent(new Event('beforeunload')); return seen; }), 2);
  });
  const native = await page.evaluate(() => ({ cpu: navigator.hardwareConcurrency, memory: navigator.deviceMemory, language: navigator.language, ua: navigator.userAgent, width: screen.width, dpr: devicePixelRatio }));
  await scenario('independent fingerprint groups, navigator, Client Hints, languages and HTTP headers agree', async () => {
    await merge({ fingerprint: { enabled: true, preset: 'custom', mode: 'domain', groups: { timezone: true, navigator: true, languages: true, fonts: true }, values: { width: 1441, height: 901, availWidth: 1441, availHeight: 850, cpu: 3, memory: 4, dpr: 1.5, vendor: 'Test Vendor', renderer: 'Test GPU', language: 'ru-RU', languages: ['ru-RU', 'ru'], fonts: ['Arial'] } } });
    await applied('settings.fingerprint.enabled', true);
    const values = await page.evaluate(async () => ({ width: screen.width, height: screen.height, dpr: devicePixelRatio, cpu: navigator.hardwareConcurrency, memory: navigator.deviceMemory, language: navigator.language, hints: await navigator.userAgentData.getHighEntropyValues(['architecture']), ua: navigator.userAgent, headers: await (await fetch('/headers')).json() }));
    assert.equal(values.width, 1441); assert.equal(values.height, 901); assert.equal(values.dpr, 1.5); assert.equal(values.cpu, 3); assert.equal(values.memory, 4);
    assert.equal(values.language, 'ru-RU'); assert.ok(values.headers['accept-language'].startsWith('ru-RU'));
    assert.equal(values.headers['user-agent'], values.ua); assert.equal(values.hints.architecture, 'x86');
    assert.ok(values.headers['sec-ch-ua-platform'].includes('Windows'));
    assert.equal(await page.evaluate(async () => (await heldHints.getHighEntropyValues(['platformVersion'])).platformVersion), '15.0.0');
    await change('fingerprint.groups.languages', false); await applied('settings.fingerprint.groups.languages', false);
    assert.equal(await page.evaluate(() => navigator.language), native.language);
    assert.equal(await page.evaluate(() => screen.width), 1441);
  });
  await scenario('JavaScript User-Agent has its own switch, independent of HTTP headers and other fingerprint groups', async () => {
    await change('fingerprint.groups.userAgent', false); await applied('settings.fingerprint.groups.userAgent', false);
    assert.equal(await page.evaluate(() => navigator.userAgent), native.ua);
    assert.notEqual(await page.evaluate(async () => (await (await fetch('/headers')).json())['user-agent']), native.ua);
    assert.equal(await page.evaluate(() => screen.width), 1441);
    await change('fingerprint.groups.userAgent', true); await applied('settings.fingerprint.groups.userAgent', true);
    assert.notEqual(await page.evaluate(() => navigator.userAgent), native.ua);
    assert.equal(await page.evaluate(() => navigator.appVersion === navigator.userAgent.replace(/^Mozilla\//, '')), true);
  });
  await scenario('browser family presets and manual versions agree in navigator, brands and HTTP headers', async () => {
    for (const id of ['edge-windows', 'firefox-windows', 'safari-mac', 'chrome-android']) {
      const { label, ...values } = BROWSER_PRESETS[id];
      await merge({ fingerprint: { browserPreset: id, values } }); await applied('settings.fingerprint.values.browserFamily', values.browserFamily);
      const observed = await page.evaluate(async () => ({ ua: navigator.userAgent, vendor: navigator.vendor, hints: navigator.userAgentData ? await navigator.userAgentData.getHighEntropyValues(['fullVersionList']) : null, headers: await (await fetch('/headers')).json() }));
      assert.equal(observed.ua, values.userAgent); assert.equal(observed.headers['user-agent'], values.userAgent);
      assert.equal(observed.vendor, values.navVendor);
      if (values.clientHints) {
        assert.equal(observed.hints.brands[1].brand, values.browserBrand);
        assert.ok(observed.headers['sec-ch-ua'].includes(values.browserBrand));
      } else {
        assert.equal(observed.hints, null);
        for (const header of Object.keys(observed.headers).filter(h => h.startsWith('sec-ch-ua'))) assert.fail(`Leaked Client Hint: ${header}`);
      }
    }
    const values = BrowserIdentity.create({ family: 'edge', version: '146.0.2900.42', engineVersion: '145.0.23.4' });
    await merge({ fingerprint: { browserPreset: 'custom', values } }); await applied('settings.fingerprint.values.browserVersion', values.browserVersion);
    assert.ok(await page.evaluate(() => navigator.userAgent.includes('Edg/146.0.2900.42')));
    const { label, ...restored } = BROWSER_PRESETS['chrome-windows'];
    await merge({ fingerprint: { browserPreset: 'chrome-windows', values: restored } }); await applied('settings.fingerprint.values.browserFamily', 'chrome');
  });
  await scenario('new same-origin frames and cached Client Hints follow identity changes synchronously', async () => {
    await page.evaluate(() => { window.identityFrame = document.createElement('iframe'); document.body.append(identityFrame); window.frameHints = identityFrame.contentWindow.navigator.userAgentData; });
    for (const values of [BrowserIdentity.create({ family: 'firefox', version: '135.0.3', os: 'linux' }), BrowserIdentity.create({ os: 'custom', customOSName: 'Vetrimus OS' })]) {
      await merge({ fingerprint: { browserPreset: 'custom', values } }); await applied('settings.fingerprint.values.userAgent', values.userAgent);
      const result = await page.evaluate(async () => {
        const frame = document.createElement('iframe'); document.body.append(frame);
        const child = frame.contentWindow, inner = child.document.createElement('iframe'); child.document.body.append(inner);
        const nativeGetter = Object.getOwnPropertyDescriptor(child.Navigator.prototype, 'platform').get;
        const data = { ua: child.navigator.userAgent, platform: child.navigator.platform, crossGetter: nativeGetter.call(navigator), nested: inner.contentDocument.defaultView.navigator.userAgent, hints: await heldHints.getHighEntropyValues(['platformVersion']), frameHints: await frameHints.getHighEntropyValues(['platformVersion']), heldPlatform: identityFrame.contentWindow.navigator.platform };
        frame.remove(); return data;
      });
      assert.equal(result.ua, values.userAgent); assert.equal(result.nested, values.userAgent);
      assert.equal(result.platform, values.platform); assert.equal(result.crossGetter, values.platform); assert.equal(result.heldPlatform, values.platform);
      for (const hints of [result.hints, result.frameHints]) { assert.equal(hints.platform, values.clientHints ? values.uaPlatform : ''); if (!values.clientHints) assert.deepEqual(hints.brands, []); }
    }
    await change('fingerprint.enabled', false); await applied('settings.fingerprint.enabled', false);
    assert.equal(await page.evaluate(() => identityFrame.contentWindow.navigator.userAgent), native.ua);
    assert.equal(await page.evaluate(async () => (await heldHints.getHighEntropyValues(['platformVersion'])).platform), 'Windows');
    await page.evaluate(() => identityFrame.remove());
    const { label, ...values } = BROWSER_PRESETS['chrome-windows'];
    await merge({ fingerprint: { enabled: true, browserPreset: 'chrome-windows', values } }); await applied('settings.fingerprint.enabled', true);
  });
  await scenario('Canvas reads resist fixed calibration masks and remain native at noise zero', async () => {
    await page.evaluate(() => { window.canvas = document.createElement('canvas'); canvas.width = 20; canvas.height = 20; window.ctx = canvas.getContext('2d'); ctx.fillStyle = '#808080'; ctx.fillRect(0, 0, 20, 20); });
    const pixels = () => page.evaluate(() => Array.from(ctx.getImageData(0, 0, 20, 20).data));
    assert.notDeepEqual(await pixels(), await pixels());
    const serialized = await page.evaluate(() => [canvas.toDataURL(), canvas.toDataURL()]); assert.notEqual(serialized[0], serialized[1]);
    await change('fingerprint.mode', 'random'); await applied('settings.fingerprint.mode', 'random');
    assert.notDeepEqual(await pixels(), await pixels());
    await change('fingerprint.values.noise', 0); await applied('settings.fingerprint.values.noise', 0);
    const baseline = await pixels(); assert.deepEqual(baseline.slice(0, 4), [128, 128, 128, 255]);
    await change('fingerprint.groups.canvas', false); await applied('settings.fingerprint.groups.canvas', false);
    assert.deepEqual(await pixels(), baseline);
  });
  await scenario('WebGL custom strings, time zone DST, fonts and supported media queries', async () => {
    assert.deepEqual(await page.evaluate(() => { const gl = document.createElement('canvas').getContext('webgl'); if (!gl) return null; gl.getExtension('WEBGL_debug_renderer_info'); return [gl.getParameter(37445), gl.getParameter(37446)]; }), ['Test Vendor', 'Test GPU']);
    assert.deepEqual(await page.evaluate(() => [new Date('2026-01-01T12:00:00Z').getTimezoneOffset(), new Date('2026-07-01T12:00:00Z').getTimezoneOffset(), Intl.DateTimeFormat().resolvedOptions().timeZone]), [-60, -120, 'Europe/Berlin']);
    assert.equal(await page.evaluate(() => document.fonts.check('12px "Unknown Test Font"') === document.fonts.check('12px sans-serif')), true);
    assert.equal(await page.evaluate(() => matchMedia('(min-width: 100px) and (min-resolution: 1dppx)').matches), true);
    assert.equal(typeof await page.evaluate(() => matchMedia('(prefers-color-scheme: dark)').matches), 'boolean');
  });
  await scenario('session seed survives reloads while Canvas reads vary within the configured noise bound', async () => {
    const before = (await read()).settings.fingerprint;
    await merge({ fingerprint:{ mode:'session', groups:{canvas:true}, values:{noise:6} } }); await applied('settings.fingerprint.mode', 'session');
    const pixels = target => target.evaluate(() => { const canvas = document.createElement('canvas'); canvas.width = canvas.height = 4; const ctx = canvas.getContext('2d'); ctx.fillStyle = '#808080'; ctx.fillRect(0,0,4,4); return [...ctx.getImageData(0,0,4,4).data]; });
    const first = await pixels(page); assert.notDeepEqual(await pixels(page), first);
    await page.reload(); await applied('settings.fingerprint.mode', 'session'); assert.notDeepEqual(await pixels(page), first);
    const other = await context.newPage();
    await other.goto(url('public.test','/session')); await applied('settings.fingerprint.mode', 'session', other);
    assert.notDeepEqual(await pixels(other), first);
    const workerPixels = await page.evaluate(() => new Promise((resolve,reject) => { const worker = new Worker('/workers/classic.js'); worker.onerror = reject; worker.onmessage = e => { worker.terminate(); resolve(e.data.pixels); }; worker.postMessage('session'); }));
    assert.notDeepEqual(workerPixels, first); assert.ok(workerPixels.every((value,index)=>index%4 === 3 ? value === 255 : Math.abs(value-128) <= 6));
    await other.goto(url('second.test')); await applied('settings.fingerprint.mode', 'session', other); assert.notDeepEqual(await pixels(other), first); await other.close();
    await merge({ fingerprint:before }); await applied('settings.fingerprint.mode', before.mode);
  });
  await scenario('matchMedia can be disabled independently while window values remain spoofed', async () => {
    const before = (await read()).settings.fingerprint.values.innerWidth;
    await merge({ fingerprint:{groups:{window:true,mediaQueries:true},values:{innerWidth:7345}} }); await applied('settings.fingerprint.values.innerWidth', 7345);
    assert.equal(await page.evaluate(() => matchMedia('(width:7345px)').matches), true);
    await change('fingerprint.groups.mediaQueries', false); await applied('settings.fingerprint.groups.mediaQueries', false);
    assert.equal(await page.evaluate(() => innerWidth), 7345);
    assert.equal(await page.evaluate(() => matchMedia('(width:7345px)').matches), false);
    await merge({ fingerprint:{groups:{mediaQueries:true},values:{innerWidth:before}} }); await applied('settings.fingerprint.values.innerWidth', before);
  });
  await scenario('font allowlist hides DOM and SVG probes, preserves fallback order and restores site styles', async () => {
    await merge({ fingerprint: { groups: { fonts: false } } }); await applied('settings.fingerprint.groups.fonts', false);
    const baseline = await page.evaluate(() => {
      window.fontProbe = document.createElement('span'); fontProbe.textContent = 'mmmmmmmmwwww';
      fontProbe.style.cssText = 'position:absolute;left:-9999px;display:inline-block;font:72px "Courier New",serif'; document.body.append(fontProbe);
      window.fontProbeStyle = fontProbe.style.cssText;
      window.fontRange = document.createRange(); fontRange.selectNodeContents(fontProbe);
      window.fontSVG = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); fontSVG.innerHTML = '<text style="font:72px &quot;Courier New&quot;,serif">mmmmmmmmwwww</text>'; document.body.append(fontSVG);
      window.svgText = fontSVG.firstElementChild;
      const read = () => ({ width: fontProbe.offsetWidth, rect: fontProbe.getBoundingClientRect().width, range: fontRange.getBoundingClientRect().width, svg: svgText.getComputedTextLength() });
      window.readFontProbe = read;
      const native = read(); fontProbe.style.fontFamily = 'serif'; svgText.style.fontFamily = 'serif'; const fallback = read();
      fontProbe.style.cssText = fontProbeStyle; svgText.style.fontFamily = '"Courier New",serif';
      return { native, fallback };
    });
    assert.notEqual(baseline.native.width, baseline.fallback.width);
    await merge({ fingerprint: { groups: { fonts: true }, values: { fonts: ['Arial'] } } }); await applied('settings.fingerprint.groups.fonts', true);
    assert.deepEqual(await page.evaluate(() => readFontProbe()), baseline.fallback);
    const canvas = await page.evaluate(() => {
      const out = [];
      for (const canvas of [document.createElement('canvas'), new OffscreenCanvas(20, 20)]) {
        const context = canvas.getContext('2d'); context.font = '40px "Courier New",serif'; const font = context.font;
        const width = context.measureText('mmmmmmmmwwww').width, restored = context.font;
        context.font = '40px serif'; out.push({ width, fallback: context.measureText('mmmmmmmmwwww').width, font, restored });
      }
      return out;
    });
    for (const result of canvas) { assert.equal(result.width, result.fallback); assert.equal(result.font, result.restored); }
    assert.equal(await page.evaluate(() => { try { document.fonts.check('not-a-font'); return ''; } catch (e) { return e.name; } }), 'SyntaxError');
    await change('fingerprint.values.fonts', ['Arial', 'Courier New']); await applied('settings.fingerprint.values.fonts', ['Arial', 'Courier New']);
    assert.deepEqual(await page.evaluate(() => readFontProbe()), baseline.native);
    await change('fingerprint.values.fonts', ['Arial']); await applied('settings.fingerprint.values.fonts', ['Arial']);
    await page.evaluate(() => { void fontProbe.offsetWidth; fontProbe.style.padding = '3px'; });
    await change('fingerprint.groups.fonts', false); await applied('settings.fingerprint.groups.fonts', false);
    assert.equal(await page.evaluate(() => fontProbe.style.fontFamily), '"Courier New", serif');
    assert.equal(await page.evaluate(() => fontProbe.style.padding), '3px');
    await page.evaluate(() => { fontProbe.style.padding = ''; });
    assert.deepEqual(await page.evaluate(() => readFontProbe()), baseline.native);
    await change('fingerprint.groups.fonts', true); await applied('settings.fingerprint.groups.fonts', true);
    const fresh = await page.evaluate(() => {
      const frame = document.createElement('iframe'); document.body.append(frame);
      const doc = frame.contentDocument, probe = doc.createElement('span'); probe.textContent = 'mmmmmmmmwwww'; probe.style.cssText = 'font:72px "Courier New",serif;display:inline-block'; doc.body.append(probe);
      const width = probe.offsetWidth; frame.remove(); return width;
    });
    assert.equal(fresh, baseline.fallback.width);
    const localFonts = await page.evaluate(async () => {
      const frame = document.createElement('iframe'); document.body.append(frame);
      const raw = window.frames[window.length - 1];
      Object.defineProperty(raw, 'queryLocalFonts', { configurable: true, value: async () => [{ family: 'Arial' }, { family: 'Courier New' }] });
      const data = await frame.contentWindow.queryLocalFonts(); frame.remove(); return data;
    });
    assert.deepEqual(localFonts, [{ family: 'Arial' }]);
    await page.evaluate(() => { fontProbe.remove(); fontSVG.remove(); });
  });
  await scenario('font fallback under a restrictive style policy preserves CSP and resets on disable', async () => {
    const client = await context.newPage(); await client.goto(url('public.test', '/csp-fonts'));
    await applied('settings.fingerprint.groups.fonts',true,client);
    await client.waitForFunction(() => document.fonts.check('12px "Courier New"') === document.fonts.check('12px sans-serif'));
    const initial = await client.evaluate(() => {
      window.violations = []; document.addEventListener('securitypolicyviolation', e => violations.push(e.effectiveDirective));
      window.probe = document.createElement('span'); probe.style.cssText = 'font:72px "Courier New",monospace;display:inline-block'; probe.textContent = 'mmmmmmmmwwww'; document.body.append(probe);
      const width = probe.offsetWidth; return { width, family: getComputedStyle(probe).fontFamily };
    });
    assert.equal(initial.family, 'monospace');
    await change('fingerprint.groups.fonts', false); await applied('settings.fingerprint.groups.fonts', false);
    await client.waitForFunction(() => getComputedStyle(probe).fontFamily.includes('Courier New'));
    assert.deepEqual(await client.evaluate(() => violations), []);
    await change('fingerprint.groups.fonts', true); await applied('settings.fingerprint.groups.fonts', true);
    await client.close();
  });
  await scenario('page mode remains stable until reload and disabled groups have native values immediately', async () => {
    await merge({ fingerprint: { preset: 'desktop', mode: 'page' } }); await applied('settings.fingerprint.mode', 'page');
    assert.equal(await page.evaluate(() => { const gl = document.createElement('canvas').getContext('webgl'); gl.getExtension('WEBGL_debug_renderer_info'); return gl.getParameter(37446) === gl.getParameter(37446); }), true);
    await change('fingerprint.enabled', false); await applied('settings.fingerprint.enabled', false);
    await page.reload(); await applied('settings.fingerprint.enabled', false);
    assert.equal(await page.evaluate(() => initialCPU), native.cpu);
    assert.equal(await page.evaluate(() => initialWidth), native.width);
  });
  await scenario('device restrictions preserve stored data and deny capture, cache, IDB and geolocation', async () => {
    await page.evaluate(async () => { localStorage.setItem('saved', 'keep'); sessionStorage.setItem('saved', 'session'); window.savedStorage = localStorage; const stream = await navigator.mediaDevices.getUserMedia({ audio: true }); stream.getTracks().forEach(t => t.stop()); });
    await change('device.enabled', true); await applied('settings.device.enabled', true);
    const result = await page.evaluate(async () => {
      const out = {};
      for (const [name, action] of [['storage', () => localStorage.getItem('saved')], ['held', () => savedStorage.getItem('saved')], ['idb', () => new Promise((resolve, reject) => { const request = indexedDB.open('blocked'); request.onerror = () => reject(request.error); request.onsuccess = resolve; })], ['cache', () => caches.open('blocked')], ['media', () => navigator.mediaDevices.getUserMedia({ audio: true })], ['display', () => navigator.mediaDevices.getDisplayMedia({ video: true })]]) {
        try { await action(); out[name] = 'allowed'; } catch (e) { out[name] = e.name; }
      }
      out.geo = await new Promise(resolve => navigator.geolocation.getCurrentPosition(() => resolve(0), e => resolve(e.code)));
      out.devices = (await navigator.mediaDevices.enumerateDevices()).map(d => d.kind);
      out.emptyStorage = { value: localStorage.getItem('saved'), held: savedStorage.getItem('saved'), named: localStorage.saved, length: localStorage.length, keys: Object.keys(localStorage) };
      localStorage.setItem('saved', 'changed'); localStorage.saved = 'changed'; localStorage.clear(); sessionStorage.clear();
      return out;
    });
    assert.equal(result.storage, 'allowed'); assert.equal(result.held, 'allowed');
    assert.deepEqual(result.emptyStorage, { value: null, held: null, named: undefined, length: 0, keys: [] });
    for (const key of ['idb', 'cache', 'media', 'display']) assert.equal(result[key], 'NotAllowedError');
    assert.equal(result.geo, 1); assert.ok(result.devices.every(kind => kind === 'audiooutput')); assert.ok(result.devices.length > 0);
    await change('device.enabled', false); await applied('settings.device.enabled', false);
    assert.deepEqual(await page.evaluate(() => [localStorage.getItem('saved'), sessionStorage.getItem('saved')]), ['keep', 'session']);
  });
  await scenario('Lockdown prevents assignment and releases it without poisoning saved wrappers', async () => {
    await merge({ device: { enabled: true, lockdown: true, media: false } }); await applied('settings.device.lockdown', true);
    assert.equal(await page.evaluate(() => { window.savedFetch = window.fetch; window.fakeFetch = () => Promise.resolve('assigned'); window.fetch = fakeFetch; return window.fetch === savedFetch; }), true);
    await change('device.lockdown', false); await applied('settings.device.lockdown', false);
    assert.equal(await page.evaluate(() => { window.fetch = fakeFetch; return window.fetch === fakeFetch; }), true);
    assert.equal(await page.evaluate(() => { window.fetch = savedFetch; return window.fetch === savedFetch; }), true);
    await change('device.enabled', false); await applied('settings.device.enabled', false);
    assert.ok(await page.evaluate(async () => (await fetch('/headers')).ok));
  });
  await scenario('a module exception turns off only that module on the site: IndexedDB and identity headers', async () => {
    const before = (await read()).settings;
    await merge({ device: { enabled: true, exceptions: ['second.test'] }, fingerprint: { enabled: true, groups: { navigator: true }, exceptions: ['second.test'] } }); await applied('settings.device.enabled', true);
    const probe = target => target.evaluate(async () => ({
      idb: await new Promise(resolve => { const request = indexedDB.open('exception-probe'); request.onerror = () => resolve(request.error.name); request.onsuccess = () => { request.result.close(); resolve('allowed'); }; }),
      cache: await caches.open('exception-probe').then(() => 'allowed', e => e.name),
      ua: navigator.userAgent, header: (await (await fetch('/headers')).json())['user-agent']
    }));
    await page.reload(); await applied('active', true);
    const protectedSite = await probe(page);
    assert.equal(protectedSite.idb, 'NotAllowedError'); assert.equal(protectedSite.cache, 'NotAllowedError');
    assert.notEqual(protectedSite.ua, native.ua); assert.notEqual(protectedSite.header, native.ua);
    const excepted = await context.newPage(); await excepted.goto(url('second.test', '/exception')); await waitApplied(options, excepted, 'active', true);
    const free = await probe(excepted);
    assert.deepEqual(free, { idb: 'allowed', cache: 'allowed', ua: native.ua, header: native.ua });
    // The popup marks the modules that are off for the active site only.
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${extensionId}/ui/popup.html`); await excepted.bringToFront(); await popup.reload(); await popup.locator('.switch').nth(11).waitFor();
    const marks = await popup.locator('.label-title').allInnerTexts();
    assert.equal(marks.filter(text => text.includes('выкл. на этом сайте')).length, 2, marks.join(' | '));
    await popup.close();
    // Removing the exception restores the module on the next page load.
    await merge({ device: { exceptions: [] }, fingerprint: { exceptions: [] } });
    await excepted.reload(); await waitApplied(options, excepted, 'settings.device.enabled', true);
    const restored = await probe(excepted);
    assert.equal(restored.idb, 'NotAllowedError'); assert.notEqual(restored.header, native.ua);
    await excepted.close();
    await merge({ device: before.device, fingerprint: before.fingerprint }); await applied('settings.device.enabled', before.device.enabled);
  });
  await scenario('public-site local probes are blocked across fetch, XHR, WebSocket, beacon and images', async () => {
    await change('network.enabled', true); await applied('settings.network.enabled', true);
    assert.equal(await page.evaluate(async url => { try { await fetch(url); return false; } catch { return true; } }, url('127.0.0.1', '/probe-fetch')), true);
    assert.equal(await page.evaluate(url => { try { const x = new XMLHttpRequest(); x.open('GET', url); x.send(); return false; } catch (e) { return e.name; } }, url('127.0.0.1', '/probe-xhr')), 'SecurityError');
    assert.equal(await page.evaluate(url => { try { new WebSocket(url.replace('http:', 'ws:')); return false; } catch (e) { return e.name; } }, url('127.0.0.1', '/probe-ws')), 'SecurityError');
    assert.equal(await page.evaluate(url => navigator.sendBeacon(url, 'test'), url('127.0.0.1', '/probe-beacon')), false);
    // Exercise Chromium's actual RE2 matcher, including public mapped addresses.
    const matched = requestURL => options.evaluate(async source => (await chrome.declarativeNetRequest.testMatchOutcome({ url: source, type: 'xmlhttprequest', initiator: 'http://public.test', tabId: 999999 })).matchedRules.length > 0, requestURL);
    for (const address of ['127.0.0.1', '10.0.0.1', '172.16.0.1', '172.31.0.1', '192.168.0.1', '169.254.0.1', '[::1]', '[fc00::1]', '[fdff::1]', '[fe80::1]', '[febf::1]', '[::ffff:127.0.0.1]', '[::ffff:172.16.0.1]']) assert.equal(await matched(`http://${address}/probe`), true, address);
    for (const address of ['172.15.0.1', '172.32.0.1', '[fec0::1]', '[::ffff:8.8.8.8]', '[::ffff:172.32.0.1]']) assert.equal(await matched(`http://${address}/probe`), false, address);
    const loadImage = source => page.evaluate(src => new Promise(resolve => { const img = new Image(); img.onload = () => resolve(true); img.onerror = () => resolve(false); img.src = src; }), source);
    assert.equal(await loadImage(url('127.0.0.1', '/image-blocked')), false);
    await change('network.embedded', false); await applied('settings.network.embedded', false);
    assert.equal(await loadImage(url('127.0.0.1', '/image-allowed')), true);
    await change('network.enabled', false); await applied('settings.network.enabled', false);
    assert.equal(await page.evaluate(async src => (await fetch(src)).ok, url('127.0.0.1', '/probe-allowed')), true);
  });
  const fetchOK = source => page.evaluate(async src => { try { return (await fetch(src)).ok; } catch { return false; } }, source);
  const imageOK = source => page.evaluate(src => new Promise(resolve => { const img = new Image(); img.onload = () => resolve(true); img.onerror = () => resolve(false); img.src = src; }), source);
  await scenario('ad network rules respect domain boundaries; dynamic cosmetic rules are reversible', async () => {
    await merge({ ads: { enabled: true, domains: ['ads.test'], selectors: ['.custom-ad'] } }); await applied('settings.ads.enabled', true);
    assert.equal(await fetchOK(url('ads.test', '/resource')), false);
    assert.equal(await fetchOK(url('sub.ads.test', '/resource')), false);
    assert.equal(await fetchOK(url('notads.test', '/resource')), true);
    await page.evaluate(() => { const ad = document.createElement('div'); ad.className = 'custom-ad'; ad.textContent = 'Dynamic ad'; document.body.append(ad); });
    await page.waitForFunction(() => getComputedStyle(document.querySelector('.custom-ad')).display === 'none');
    assert.equal(await page.evaluate(() => window.open('about:blank') === null), true);
    const popupPromise = page.waitForEvent('popup'); await page.locator('#popup').click(); const popup = await popupPromise; await popup.close();
    await change('ads.cosmetic', false); await applied('settings.ads.cosmetic', false);
    await page.waitForFunction(() => getComputedStyle(document.querySelector('.custom-ad')).display !== 'none');
    await change('ads.popups', false); await applied('settings.ads.popups', false);
    assert.equal(await fetchOK(url('ads.test', '/still-blocked')), false);
    await change('ads.enabled', false); await applied('settings.ads.enabled', false);
  });
  await scenario('privacy pack narrow/broad modes and browser-wide policies remain independent', async () => {
    await merge({ privacy: { enabled: true, domains: ['metrics.test'], referer: true, hyperlinkAuditing: true, prediction: true }, webrtc: { enabled: true, policy: 'disable_non_proxied_udp' } }); await applied('settings.privacy.enabled', true);
    assert.equal(await page.evaluate(() => typeof window.BSFingerprint),'undefined');
    assert.equal(await fetchOK(url('metrics.test', '/script')), false);
    assert.equal(await imageOK(url('metrics.test', '/image-narrow')), true);
    await change('privacy.broad', true); await applied('settings.privacy.broad', true);
    assert.equal(await imageOK(url('metrics.test', '/image-broad')), false);
    const privacy = (await read()).privacyState;
    assert.equal(privacy.webrtc.value, 'disable_non_proxied_udp'); assert.equal(privacy.prediction.value, false); assert.equal(privacy.hyperlinkAuditing.value, false);
    const headers = await page.evaluate(async () => (await (await fetch('/headers')).json())); assert.equal(headers.referer, undefined);
    await change('privacy.enabled', false); await applied('settings.privacy.enabled', false);
    assert.equal(await fetchOK(url('metrics.test', '/unblocked')), true);
  });
  await scenario('ad telemetry filtering works independently of privacy and respects tab pause', async () => {
    const before = (await read()).settings;
    await merge({ads:{enabled:true,network:false,telemetry:true},privacy:{enabled:false}}); await applied('settings.ads.telemetry', true);
    assert.equal(await fetchOK(url('public.test','/telemetry-control')), true);
    assert.equal(await fetchOK(url('plausible.io','/telemetry-test.js')), false);
    const tab = await options.evaluate(async href => (await chrome.tabs.query({})).find(t => t.url === href), page.url());
    await send({type:'pause',tabId:tab.id,value:true}); await applied('active', false);
    const rules = await options.evaluate(async () => [...await chrome.declarativeNetRequest.getSessionRules(), ...await chrome.declarativeNetRequest.getDynamicRules()].filter(rule => !rule.action.responseHeaders));
    assert.ok(rules.some(rule => rule.action.type === 'allow' && rule.condition.tabIds?.includes(tab.id)));
    assert.equal(await fetchOK(url('plausible.io','/telemetry-paused.js')), true);
    await send({type:'pause',tabId:tab.id,value:false}); await applied('active', true);
    await merge({ads:before.ads,privacy:before.privacy}); await applied('settings.ads.telemetry', before.ads.telemetry);
  });
  await scenario('clean links, Global Privacy Control and bundled lists follow their switches', async () => {
    const before = (await read()).settings;
    await merge({ ads: { enabled: true, network: true, lists: true }, privacy: { enabled: true, lists: true, cleanUrls: true, gpc: true } }); await applied('settings.privacy.gpc', true);
    assert.deepEqual((await options.evaluate(() => chrome.declarativeNetRequest.getEnabledRulesets())).sort(), ['easylist', 'easyprivacy']);
    await page.goto(url('public.test', '/clean?utm_source=mail&keep=1&fbclid=abc')); await applied('settings.privacy.gpc', true);
    assert.equal(new URL(page.url()).search, '?keep=1');
    assert.ok(hits.some(hit => hit.url === '/clean?keep=1')); assert.ok(!hits.some(hit => hit.url.includes('utm_source=mail')));
    const signal = await page.evaluate(async () => ({ js: navigator.globalPrivacyControl, header: (await (await fetch('/headers')).json())['sec-gpc'], source: Function.prototype.toString.call(Object.getOwnPropertyDescriptor(Navigator.prototype, 'globalPrivacyControl').get) }));
    assert.deepEqual(signal, { js: true, header: '1', source: 'function get globalPrivacyControl() { [native code] }' });
    await change('privacy.gpc', false); await applied('settings.privacy.gpc', false);
    assert.deepEqual(await page.evaluate(async () => ({ present: 'globalPrivacyControl' in navigator, header: (await (await fetch('/headers')).json())['sec-gpc'] })), { present: false, header: undefined });
    await merge({ ads: before.ads, privacy: before.privacy }); await applied('settings.privacy.enabled', before.privacy.enabled);
    assert.deepEqual(await options.evaluate(() => chrome.declarativeNetRequest.getEnabledRulesets()), []);
    await page.goto(url()); await applied('active', true);
  });
  await scenario('link unwrapping, identifier stripping, fingerprinting services, hardware values, ad features and clipboard protection follow their switches', async () => {
    const before = (await read()).settings;
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: url('public.test').slice(0, -1) });
    await merge({ privacy: { enabled: true, unwrapLinks: true, stripIds: true, fingerprinters: true }, fingerprint: { enabled: true, groups: { hardware: true } }, device: { enabled: true, clipboard: true, storage: false, indexedDB: false, cache: false, media: false, geolocation: false, lockdown: false } });
    await applied('settings.device.clipboard', true);
    // 1. A navigation to a redirect page goes straight to the destination; the redirect page is never requested.
    const destination = url('public.test', '/unwrapped-destination');
    await page.goto(`https://www.google.com/url?q=${encodeURIComponent(destination)}&sa=U`).catch(() => {});
    await page.waitForURL(destination, { timeout: 15000 });
    await page.goto(url('public.test', '/links')); await applied('settings.privacy.unwrapLinks', true);
    const clicked = url('public.test', '/clicked-destination');
    await page.evaluate(href => { const a = document.createElement('a'); a.id = 'redirect-link'; a.textContent = 'go'; a.href = `https://l.facebook.com/l.php?u=${encodeURIComponent(href)}&h=AT`; document.body.append(a); }, clicked);
    await page.click('#redirect-link'); await page.waitForURL(clicked, { timeout: 15000 });
    // 3. X-Client-Data is removed from requests (Chromium test builds never send it, so the rule itself is checked).
    assert.ok((await options.evaluate(async () => [...await chrome.declarativeNetRequest.getSessionRules(), ...await chrome.declarativeNetRequest.getDynamicRules()].filter(rule => !rule.action.responseHeaders))).some(rule => rule.action.requestHeaders?.some(h => h.header === 'x-client-data' && h.operation === 'remove')));
    // 4. Fingerprinting services and their CDN builds are blocked; other CDN files are not.
    assert.equal(await fetchOK(url('api.fpjs.io', '/agent.js')), false);
    assert.equal(await fetchOK(url('cdn.jsdelivr.net', '/npm/@fingerprintjs/fingerprintjs@4/dist/fp.min.js')), false);
    assert.equal(await fetchOK(url('cdn.jsdelivr.net', '/npm/jquery@3/dist/jquery.min.js')), true);
    // 5. Hardware group.
    const hardware = () => page.evaluate(async () => ({ extended: screen.isExtended, quota: (await navigator.storage.estimate()).quota, heap: performance.memory?.jsHeapSizeLimit, layout: navigator.keyboard ? await navigator.keyboard.getLayoutMap().then(() => 'allowed', error => error.name) : 'absent' }));
    const spoofed = await hardware();
    assert.equal(spoofed.quota, 153636308582); assert.notEqual(spoofed.extended, true); assert.ok(['SecurityError', 'absent'].includes(spoofed.layout), spoofed.layout);
    if (spoofed.heap !== undefined) assert.ok(spoofed.heap >= 4294705152, String(spoofed.heap));
    // 7. Browser advertising features.
    await change('privacy.adApis', true);
    const topics = (await read()).privacyState.topics;
    assert.ok(topics.level !== 'controlled_by_this_extension' || topics.value === false, JSON.stringify(topics));
    await change('privacy.adApis', false);
    // 9. Clipboard: no reading without a user action, no rewriting of copied page text.
    assert.equal(await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 5500)).then(() => navigator.userActivation.isActive ? 'still-active' : navigator.clipboard.readText().then(() => 'allowed', error => error.name))), 'NotAllowedError');
    const copies = async () => {
      await page.evaluate(() => { window.copies = 0; let p = document.getElementById('copy-text'); if (!p) { p = document.createElement('p'); p.id = 'copy-text'; p.textContent = 'Plain article text'; document.body.append(p); document.addEventListener('copy', event => { window.copies++; event.clipboardData.setData('text/plain', 'HIJACKED'); event.preventDefault(); }); } const range = document.createRange(); range.selectNodeContents(p); getSelection().removeAllRanges(); getSelection().addRange(range); });
      await page.keyboard.press('Control+C'); await page.waitForTimeout(150); return page.evaluate(() => window.copies);
    };
    assert.equal(await copies(), 0);
    // Every function switches off on its own.
    // EasyPrivacy also lists FingerprintJS hosts: switch the bundled lists off to check this switch alone.
    await merge({ privacy: { unwrapLinks: false, stripIds: false, fingerprinters: false, lists: false }, fingerprint: { groups: { hardware: false } }, device: { clipboard: false } });
    await applied('settings.device.clipboard', false);
    assert.equal(await copies(), 1, 'the key press produces a trusted copy event');
    assert.equal(await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 5500)).then(() => navigator.userActivation.isActive ? 'still-active' : navigator.clipboard.readText().then(() => 'allowed', error => error.name))), 'allowed');
    assert.notEqual((await hardware()).quota, 153636308582);
    assert.equal(await fetchOK(url('api.fpjs.io', '/agent.js')), true);
    assert.equal(await fetchOK(url('cdn.jsdelivr.net', '/npm/@fingerprintjs/fingerprintjs@4/dist/fp.min.js')), true);
    const plain = url('public.test', '/plain-destination');
    await page.goto(`https://www.google.com/url?q=${encodeURIComponent(plain)}`).catch(() => {});
    await page.waitForTimeout(500); assert.notEqual(page.url(), plain);
    // grantPermissions denies every other permission of the origin; later scenarios expect the defaults.
    await context.clearPermissions();
    await merge({ privacy: before.privacy, fingerprint: { enabled: before.fingerprint.enabled, groups: before.fingerprint.groups }, device: before.device });
    await page.goto(url()); await applied('active', true);
  });
  await scenario('HTTPS failure sends no plaintext retry; an explicit site exception permits HTTP', async () => {
    await change('threat.httpsUpgrade', true); await applied('settings.threat.httpsUpgrade', true);
    const target = url('nohttps.test', '/upgrade-no-fallback');
    const before = hits.filter(hit => hit.url === '/upgrade-no-fallback').length;
    await page.goto(target).catch(() => {});
    await new Promise(resolve => setTimeout(resolve, 1200));
    assert.equal(hits.filter(hit => hit.url === '/upgrade-no-fallback').length, before);
    const rules = await options.evaluate(async () => [...await chrome.declarativeNetRequest.getSessionRules(), ...await chrome.declarativeNetRequest.getDynamicRules()].filter(rule => !rule.action.responseHeaders));
    assert.ok(!rules.find(rule => rule.action.type === 'upgradeScheme').condition.excludedRequestDomains?.includes('nohttps.test'));
    await change('threat.exceptions', ['nohttps.test']);
    await page.goto(target);
    assert.equal(hits.filter(hit => hit.url === '/upgrade-no-fallback').length, before + 1);
    await change('threat.exceptions', []);
    await change('threat.httpsUpgrade', false);
    await page.goto(url()); await applied('active', true);
  });
  await scenario('tab pause exempts filtering and spoofed headers, leaves another tab and global policies active', async () => {
    const other = await context.newPage();
    await other.goto(url('second.test')); await applied('active', true, other);
    await merge({ ads: { enabled: true }, fingerprint: { enabled: true, groups: { navigator: true } } }); await applied('settings.fingerprint.enabled', true);
    const tab = await options.evaluate(async href => (await chrome.tabs.query({})).find(t => t.url === href), page.url());
    await send({ type: 'pause', tabId: tab.id, value: true }); await applied('active', false);
    assert.equal(await fetchOK(url('ads.test', '/paused')), true);
    assert.equal(await page.evaluate(async () => (await (await fetch('/headers')).json())['user-agent']), native.ua);
    assert.equal((await diagnostics(options,other)).config.active, true);
    assert.equal((await read()).privacyState.webrtc.value, 'disable_non_proxied_udp');
    await page.goto(url('public.test', '/changed')); await applied('active', true);
    assert.equal(await fetchOK(url('ads.test', '/resumed')), false);
    await send({ type: 'exclude', tabId: tab.id }); await applied('active', false);
    assert.equal(await fetchOK(url('ads.test', '/excluded')), true);
    assert.equal((await diagnostics(options,other)).config.active, true);
    await change('excluded', []); await applied('active', true); await other.close();
    await merge({ ads: { enabled: false }, fingerprint: { enabled: false } }); await applied('settings.fingerprint.enabled', false);
  });
  await scenario('warnings use one top bar with page and site dismissal, whitelist and redirect metadata', async () => {
    await merge({threat:{enabled:true,domains:['public.test','second.test']}}); await applied('settings.threat.enabled', true);
    const warning = await waitWidget(options,page,'warning');
    assert.equal(warning.title,'Обнаружена угроза'); assert.equal(warning.background,'rgb(196, 20, 29)');
    const box = warning.rect, width = await page.evaluate(() => document.documentElement.clientWidth);
    assert.equal(box.top, 0); assert.equal(box.left, 0); assert.ok(box.width >= width && box.height < 80, JSON.stringify(box));
    assert.deepEqual(warning.buttons.map(button => [button.action, button.text]), [['muteSite','Не показывать на этом сайте (сессия)'],['mute','Закрыть']]);
    assert.equal(await page.locator('[data-browser-security]').count(),0);
    await page.screenshot({ path: 'test-results/warning-red.png' });
    await clickWidget(options,page,'warning','mute');
    await waitWidget(options,page,'warning',false);
    await read(); await page.reload(); await applied('active', true);
    assert.equal(Number(!!(await diagnostics(options,page)).ui.warning), 0);
    await change('copy.opacity', 69); await applied('settings.copy.opacity', 69);
    assert.equal(Number(!!(await diagnostics(options,page)).ui.warning), 0);
    const another = await context.newPage(); await another.goto(page.url());
    await waitWidget(options,another,'warning'); await another.close();
    // A history change is noticed in a background tab only after a delay in some browsers.
    await page.bringToFront(); await page.evaluate(() => history.pushState({},'', '/warning-spa')); await waitWidget(options,page,'warning');
    await clickWidget(options,page,'warning','mute'); await read(); await page.reload(); await applied('active', true);
    assert.equal(Number(!!(await diagnostics(options,page)).ui.warning), 0);
    await page.goto(url('public.test','/warning-new')); await waitWidget(options,page,'warning');
    await page.setViewportSize({width:390,height:750}); assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const compact = await waitWidget(options,page,'warning'); assert.equal(compact.rect.top, 0); assert.ok(compact.buttons.every(button => button.rect.right <= 390));
    await page.screenshot({path:'test-results/warning-compact-mobile.png'}); await page.setViewportSize({width:1440,height:1000});
    // "On this site (session)" hides warnings for the host in every tab and page.
    const site = await context.newPage(); await site.goto(url('second.test','/one')); await waitWidget(options,site,'warning');
    await clickWidget(options,site,'warning','muteSite'); await waitWidget(options,site,'warning',false);
    await site.goto(url('second.test','/two')); await waitApplied(options,site,'active',true);
    assert.equal(Number(!!(await diagnostics(options,site)).ui.warning), 0); await site.close();
    await waitWidget(options,page,'warning');
    await change('threat.whitelist', ['public.test']); await page.reload(); await applied('active', true);
    assert.equal(Number(!!(await diagnostics(options,page)).ui.warning), 0);
    await merge({ threat: { http: false, whitelist: [],domains:[] } }); await applied('settings.threat.http', false);
    await page.goto(url('public.test', '/redirect'));
    await applied('active',true);await waitWidget(options,page,'warning',false);
    await change('threat.enabled', false); await applied('settings.threat.enabled', false);
    await waitWidget(options,page,'warning',false);
  });
  await scenario('enhanced protection: set trackers, site warning, own lists and With VPN mode', async () => {
    const before = (await read()).settings;
    // Yandex Browser blocks its own counter host by itself; the extension's part is then
    // checked by the blocking assertions only (run with BS_BROWSER).
    const browserBlocksCounter = !(await fetchOK(url('mc.yandex.ru', '/watch')));
    if (browserBlocksCounter && process.env.BS_BROWSER) console.log('  the browser itself blocks mc.yandex.ru');
    else assert.equal(browserBlocksCounter, false, 'module is off by default');
    await merge({ enhanced: { enabled: true } }); await applied('settings.privacy.enabled', before.privacy.enabled);
    await page.reload(); await applied('active', true);
    assert.equal(await fetchOK(url('mc.yandex.ru', '/watch')), false);
    assert.equal(await fetchOK(url('vk.com', '/rtrg?p=1')), false);
    assert.equal(await fetchOK(url('vk.com', '/api')), true, 'only the retargeting path is blocked');
    const vk = await context.newPage(); await vk.goto(url('vk.com', '/feed')); await waitApplied(options,vk,'active',true);
    const notice = await waitWidget(options,vk,'warning');
    assert.equal(notice.title, 'Не рекомендуем пользоваться этим сайтом.');
    assert.match(notice.text, /по закону обязан хранить данные пользователей и передавать их властям по запросу/);
    await vk.screenshot({ path: 'test-results/enhanced-warning.png' });
    await change('enhanced.allowDomains', ['vk.com']); await waitWidget(options,vk,'warning',false);
    await merge({ enhanced: { allowDomains: [], warnDomains: ['custom-warn.test'], warnText: 'Свой текст.' } });
    await vk.goto(url('custom-warn.test', '/')); await waitApplied(options,vk,'active',true);
    assert.match((await waitWidget(options,vk,'warning')).text, /Свой текст\./);
    await change('enhanced.warnings', false); await waitWidget(options,vk,'warning',false); await vk.close();
    await merge({ webrtc: { enabled: false }, privacy: { prediction: false }, enhanced: { vpn: true } });
    let privacy = (await read()).privacyState;
    assert.equal(privacy.webrtc.value, 'disable_non_proxied_udp'); assert.equal(privacy.prediction.value, false);
    await change('enhanced.vpn', false); privacy = (await read()).privacyState;
    assert.notEqual(privacy.webrtc.level, 'controlled_by_this_extension'); assert.notEqual(privacy.prediction.level, 'controlled_by_this_extension');
    await change('enhanced.enabled', false); await page.reload(); await applied('active', true);
    if (!browserBlocksCounter) assert.equal(await fetchOK(url('mc.yandex.ru', '/released')), true);
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#enhanced`); await options.locator('[data-path="enhanced.enabled"]').waitFor();
    await options.getByText('Набор 1', { exact: true }).waitFor();
    await options.screenshot({ path: 'test-results/enhanced-options.png', fullPage: true });
    await options.goto(`chrome-extension://${extensionId}/ui/options.html`); await options.locator('#title').waitFor();
    await merge({ enhanced: before.enhanced, webrtc: before.webrtc, privacy: before.privacy });
  });
  await scenario('copy assistant preserves visible line breaks, clears selection and survives a failed copy', async () => {
    // Stub only the isolated extension world's clipboard; the OS clipboard is untouched.
    const cdp = await context.newCDPSession(page), worlds = [];
    cdp.on('Runtime.executionContextCreated', ({ context }) => worlds.push(context));
    await cdp.send('Runtime.enable');
    const isolated = worlds.find(w => w.origin === `chrome-extension://${extensionId}` || w.name === 'Browser Security Shield');
    assert.ok(isolated, JSON.stringify(worlds));
    const evaluate = expression => cdp.send('Runtime.evaluate', { contextId: isolated.id, expression, returnByValue: true, awaitPromise: true });
    await evaluate("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.__copied=text;}}})");
    await page.keyboard.down('Control'); await page.locator('#copyTarget').hover();
    await waitWidget(options,page,'outline');
    await page.keyboard.down('Alt'); await page.keyboard.up('Alt'); await page.keyboard.up('Control');
    const copied = await evaluate('window.__copied'); assert.equal(copied.result.value, 'First line\nSecond line');
    await waitWidget(options,page,'outline',false);
    await evaluate("navigator.clipboard.writeText=async()=>{throw new Error('test')};document.execCommand=()=>false");
    await page.keyboard.down('Control'); await page.locator('#copyTarget').hover(); await page.keyboard.down('Alt'); await page.keyboard.up('Alt'); await page.keyboard.up('Control');
    await waitAccessibleText(page,'Не удалось скопировать. Повторите попытку.');
    await evaluate('navigator.clipboard.writeText=async text=>{window.__retried=text}');
    await page.keyboard.down('Control'); await page.locator('#copyTarget').hover(); await page.keyboard.down('Alt'); await page.keyboard.up('Alt'); await page.keyboard.up('Control');
    assert.equal((await evaluate('window.__retried')).result.value, 'First line\nSecond line'); await cdp.detach();
  });
  await scenario('UI languages, live synchronization, reset, global release and statistics clearing', async () => {
    const secondUI = await context.newPage(); await secondUI.goto(options.url());
    await change('language', 'en'); await applied('settings.language', 'en');
    await secondUI.getByRole('heading', { name: 'Overview', exact: true }).waitFor();
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#general`);
    await options.getByText('Reduce motion', { exact: true }).waitFor();
    await change('language', 'uk'); await applied('settings.language', 'uk');
    await options.getByText('Зменшити анімації', { exact: true }).waitFor();
    await change('reducedMotion', true); await options.locator('body.reduced-motion').waitFor();
    await change('enabled', false); await applied('active', false);
    await options.reload(); assert.equal(await options.locator('#global-enabled').isChecked(), false);
    const privacy = (await read()).privacyState;
    assert.notEqual(privacy.webrtc.level, 'controlled_by_this_extension');
    const recorded = Object.values((await read()).stats.sites).reduce((counts, site) => { for (const [key, n] of Object.entries(site.counts)) counts[key] = (counts[key] || 0) + n; return counts; }, {});
    const feedback=(await read()).networkCounters;
    for (const category of ['focus', 'fingerprint', 'network', 'device', 'ads',...(feedback ? ['headers']:[])]) assert.ok(recorded[category] > 0, `Missing stats: ${category}`);
    if(!feedback) {assert.equal(recorded.headers,undefined);await options.goto(`chrome-extension://${extensionId}/ui/options.html#stats`);await options.getByText('Мережеві лічильники недоступні в цій інсталяції. Правила блокування працюють незалежно.').waitFor();}
    await change('copy.opacity', 35); await send({ type: 'reset', module: 'ads' }); assert.equal((await read()).settings.copy.opacity, 35);
    await send({ type: 'clearStats' }); assert.equal(Object.keys((await read()).stats.sites).length, 0);
    await change('language', 'ru'); await change('enabled', true); await applied('active', true);
    await options.goto(`chrome-extension://${extensionId}/ui/options.html`);
    await options.getByRole('heading', { name: 'Обзор', exact: true }).waitFor();
    await change('reducedMotion', false); await options.waitForFunction(() => !document.documentElement.classList.contains('reduce-motion'));
    await options.screenshot({ path: 'test-results/options.png', fullPage: true });
    await options.setViewportSize({ width: 600, height: 900 });
    assert.ok(await options.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await options.screenshot({ path: 'test-results/options-narrow.png', fullPage: true });
    await secondUI.close();
  });
  await scenario('light theme defaults, dark theme sync, compact fingerprint switches, and profile activation through the UI', async () => {
    await options.setViewportSize({ width: 1440, height: 1000 });
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#fingerprint`);
    await options.locator('[data-browser="preset"]').waitFor();
    assert.equal(await options.locator('details, summary, [role="tablist"], [aria-expanded]').count(), 0);
    assert.equal(await options.locator('#panel input, #panel select, #panel textarea').evaluateAll(nodes => nodes.every(node => node.getClientRects().length > 0)), true);
    assert.equal(await options.locator('[data-browser="engine"]').isDisabled(), true);
    assert.equal(await options.locator('[data-browser="brand"]').isDisabled(), true);
    assert.equal(await options.evaluate(() => document.documentElement.dataset.theme), 'light');
    assert.equal(await options.evaluate(() => getComputedStyle(document.documentElement).colorScheme), 'light');
    const size = await options.locator('[data-path="fingerprint.values.mobile"]').boundingBox();
    assert.equal(size.width, 48); assert.equal(size.height, 27);
    assert.ok(await options.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await options.screenshot({ path: 'test-results/fingerprint-light.png', fullPage: true });
    await options.screenshot({ path: 'test-results/fingerprint-flat.png' });
    await options.locator('.settings-group').filter({ has: options.locator('[data-path="fingerprint.values.mobile"]') }).screenshot({ path: 'test-results/fingerprint-controls-light.png' });
    await change('theme', 'dark');
    await options.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
    assert.equal(await options.evaluate(() => getComputedStyle(document.documentElement).colorScheme), 'dark');
    assert.equal((await options.locator('[data-path="fingerprint.values.mobile"]').boundingBox()).width, 48);
    await options.screenshot({ path: 'test-results/fingerprint-dark.png', fullPage: true });
    await options.locator('.settings-group').filter({ has: options.locator('[data-path="fingerprint.values.mobile"]') }).screenshot({ path: 'test-results/fingerprint-controls-dark.png' });
    await change('theme', 'light');
    await options.waitForFunction(() => document.documentElement.dataset.theme === 'light');
    assert.equal(await options.locator('[data-action="reload"]').count(), 0);
    await options.getByRole('combobox', { name: 'Профиль браузера' }).selectOption('chrome-android');
    await options.locator('[data-apply="browser"]').click();
    await options.waitForFunction(() => document.querySelector('[data-path="fingerprint.enabled"]').checked);
    await options.waitForFunction(() => document.querySelector('#status').textContent === 'Изменения сохранены');
    await options.locator('[data-path="fingerprint.values.languages"]').scrollIntoViewIfNeeded();
    const saved = await options.locator('#status').boundingBox();
    assert.ok(saved.y >= 0 && saved.y + saved.height <= 1000);
    assert.equal(await options.locator('#status').evaluate(node => getComputedStyle(node).fontSize), '16px');
    assert.equal(await options.locator('[data-path="fingerprint.values.cpu"]').evaluate(node => getComputedStyle(node).fontSize), '16px');
    assert.equal(await options.locator('.settings-group').first().evaluate(node => getComputedStyle(node).borderBottomWidth), '2px');
    await options.screenshot({ path: 'test-results/saved-status.png' });
    await applied('settings.fingerprint.groups.navigator', true); await applied('settings.fingerprint.enabled', true);
    await page.waitForFunction(() => navigator.userAgent.includes('Android 14'));
    assert.equal((await read()).settings.fingerprint.groups.userAgent, true);
    await options.locator('[data-browser="family"]').selectOption('firefox');
    await options.locator('[data-browser="version"]').fill('135.0.3');
    assert.equal(await options.locator('#status').textContent(), 'Профиль браузера ещё не применён');
    await options.locator('[data-browser="os"]').selectOption('windows');
    await options.locator('[data-apply="browser"]').click();
    await applied('settings.fingerprint.values.browserFamily', 'firefox');
    await page.waitForFunction(() => navigator.userAgent.includes('Firefox/135.0.3'));
    assert.equal(await page.evaluate(() => navigator.userAgentData), undefined);
    await options.locator('[data-browser="family"]').selectOption('chrome');
    await options.locator('[data-browser="os"]').selectOption('custom');
    await options.locator('[data-browser="customOSName"]').fill('Vetrimus OS');
    await options.locator('[data-apply="browser"]').click();
    await applied('settings.fingerprint.values.browserOS', 'custom');
    const custom = await page.evaluate(async () => ({ ua: navigator.userAgent, platform: navigator.platform, hints: await navigator.userAgentData.getHighEntropyValues(['platformVersion']), headers: await (await fetch('/headers')).json() }));
    assert.ok(custom.ua.includes('(Vetrimus OS; x86_64'));
    assert.equal(custom.platform, 'Vetrimus OS'); assert.equal(custom.hints.platform, 'Vetrimus OS'); assert.equal(custom.headers['sec-ch-ua-platform'], '"Vetrimus OS"');
    await options.locator('[data-browser="family"]').selectOption('safari');
    await options.locator('[data-browser="version"]').fill('18.2');
    await options.locator('[data-apply="browser"]').click();
    await page.waitForFunction(() => navigator.userAgent.includes('Version/18.2'));
    assert.equal(await page.evaluate(() => navigator.vendor), 'Apple Computer, Inc.');
    await options.locator('[data-browser="family"]').selectOption('chrome');
    await options.locator('[data-browser="version"]').fill('invalid');
    await options.locator('[data-apply="browser"]').click();
    await options.locator('#status.error').waitFor();
    assert.equal((await read()).settings.fingerprint.values.browserFamily, 'safari');
    await options.locator('[data-browser="family"]').selectOption('custom');
    await options.locator('[data-browser="version"]').fill('7.3');
    await options.locator('[data-browser="os"]').selectOption('linux');
    await options.locator('[data-browser="brand"]').fill('ExampleBrowser');
    await options.locator('[data-browser="hints"]').uncheck();
    await options.locator('[data-browser="userAgent"]').fill('ExampleBrowser/7.3');
    await options.locator('[data-apply="browser"]').click();
    await page.waitForFunction(() => navigator.userAgent === 'ExampleBrowser/7.3');
    assert.equal(await page.evaluate(async () => (await (await fetch('/headers')).json())['user-agent']), 'ExampleBrowser/7.3');
    assert.equal((await read()).settings.fingerprint.values.browserBrand, 'ExampleBrowser');
    assert.equal(await page.evaluate(() => navigator.userAgentData), undefined);
    await options.locator('[data-path="fingerprint.values.cpu"]').waitFor();
    await options.locator('[data-path="fingerprint.values.noise"]').waitFor();
    await options.locator('[data-path="fingerprint.values.timezone"]').waitFor();
    await options.setViewportSize({ width: 560, height: 900 });
    assert.ok(await options.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await options.evaluate(() => scrollTo(0, 0));
    await options.screenshot({ path: 'test-results/fingerprint-narrow.png', fullPage: true });
    await options.setViewportSize({ width: 1440, height: 1000 });
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#privacy`);
    assert.equal(await options.locator('.privacy-state').count(), 0);
    assert.equal(await options.getByText('Доступно для управления', { exact: true }).count(), 0);
    await options.screenshot({ path: 'test-results/privacy.png', fullPage: true });
    await change('fingerprint.enabled', false); await applied('settings.fingerprint.enabled', false);
  });
  await scenario('site CSP is preserved and inactive network hooks expose native fetch and beacon', async () => {
    const protectedPage = await context.newPage();
    await protectedPage.goto(url('public.test', '/csp'));
    assert.equal(await protectedPage.evaluate(() => /\[native code\]/.test(fetch.toString()) && /\[native code\]/.test(navigator.sendBeacon.toString())), true);
    const violation = await protectedPage.evaluate(() => new Promise(resolve => {
      document.addEventListener('securitypolicyviolation', e => resolve({ directive: e.effectiveDirective, blocked: e.blockedURI }), { once: true });
      fetch('https://region1.google-analytics.com/g/collect').catch(() => {});
    }));
    assert.equal(violation.directive, 'connect-src'); assert.ok(violation.blocked.includes('region1.google-analytics.com'));
    await protectedPage.close();
  });
  await scenario('OffscreenCanvas uses independent read noise, preserves the source and is reversible', async () => {
    await merge({ fingerprint: { enabled: true, preset: 'custom', mode: 'domain', groups: { canvas: true, workers: true, cpu: true, memory: true, userAgent: true, languages: true, timezone: true }, values: { cpu: 5, memory: 4, noise: 2, timezone: 'Europe/Berlin', offset: '', language: 'ru-RU', languages: ['ru-RU', 'ru'] } } });
    await applied('settings.fingerprint.values.noise', 2);
    const value = await page.evaluate(async () => {
      window.offscreen = new OffscreenCanvas(4, 4); window.offctx = offscreen.getContext('2d'); offctx.fillStyle = '#808080'; offctx.fillRect(0, 0, 4, 4);
      const read = () => [...offctx.getImageData(0, 0, 4, 4).data];
      const a = read(), b = read(), bytes = async () => [...new Uint8Array(await (await offscreen.convertToBlob()).arrayBuffer())];
      const first = await bytes(), second = await bytes();
      let invalid; try { offctx.getImageData(0, 0, 0, 4); } catch (e) { invalid = e.name; }
      return { a, b, first, second, invalid };
    });
    assert.notDeepEqual(value.a, value.b); assert.ok(value.a.some((v, i) => i % 4 !== 3 && v !== 128)); assert.notDeepEqual(value.first, value.second); assert.equal(value.invalid, 'IndexSizeError');
    await change('fingerprint.values.noise', 0); await applied('settings.fingerprint.values.noise', 0);
    assert.deepEqual(await page.evaluate(() => [...offctx.getImageData(0, 0, 1, 1).data]), [128, 128, 128, 255]);
    assert.notDeepEqual(await page.evaluate(async () => [...new Uint8Array(await (await offscreen.convertToBlob()).arrayBuffer())]), value.first);
    await change('fingerprint.values.noise', 2); await applied('settings.fingerprint.values.noise', 2);
  });
  const askWorker = (target, name, command = 'read') => target.evaluate(({ name, command }) => new Promise((resolve, reject) => {
    const worker = window[name], channel = worker.port || worker;
    const timer = setTimeout(() => reject(new Error('Worker response timed out: ' + name)), 8000);
    channel.addEventListener('message', event => { clearTimeout(timer); resolve(event.data); }, { once: true });
    worker.addEventListener('error', event => { clearTimeout(timer); reject(new Error(event.message || 'Worker error')); }, { once: true });
    channel.start?.(); channel.postMessage(command);
  }), { name, command });
  await scenario('classic and module workers inherit identity, relative imports, canvas and live switches', async () => {
    assert.equal((await diagnostics(options,page)).config.workerPolicy.allowed, true);
    for (const type of ['classic', 'module']) {
      await page.evaluate(type => { window.testWorker = new Worker(`/workers/${type}.js`, { type }); }, type);
      const result = await askWorker(page, 'testWorker');
      assert.equal(result.cpu, 5); assert.equal(result.memory, 4); assert.equal(result.ua, await page.evaluate(() => navigator.userAgent));
      assert.equal(result.zone, 'Europe/Berlin'); assert.equal(result.offset, -120); assert.equal(result.language, 'ru-RU');
      assert.deepEqual(result.gpu, ['Test Vendor', 'Test GPU']);
      assert.equal(result.text, result.fallback);
      assert.equal(result.imported, 'relative-import-ok'); assert.equal(result.location, url('public.test', `/workers/${type}.js`)); assert.equal(result.relative, url('public.test', '/workers/resource'));
      assert.ok(result.pixels.every((value,index)=>index%4 === 3 ? value === 255 : Math.abs(value-128) <= 2));
      await change('fingerprint.groups.workers', false); await applied('settings.fingerprint.groups.workers', false);
      assert.equal((await askWorker(page, 'testWorker')).cpu, native.cpu);
      await change('fingerprint.groups.workers', true); await applied('settings.fingerprint.groups.workers', true);
      await page.waitForTimeout(100);
      assert.equal((await askWorker(page, 'testWorker')).cpu, 5);
      await merge({ device: { enabled: true, media: true } }); await applied('settings.device.enabled', true);
      const restricted = await askWorker(page, 'testWorker', 'idb');
      assert.equal(restricted.database, 'NotAllowedError'); assert.equal(restricted.permission, 'denied');
      await change('device.enabled', false); await applied('settings.device.enabled', false);
      await page.evaluate(() => testWorker.terminate());
    }
  });
  await scenario('SharedWorker preserves one shared instance across documents and module workers', async () => {
    for (const type of ['classic', 'module']) {
      await page.evaluate(type => { window.sharedA = new SharedWorker(`/workers/${type}.js`, { type, name: `shared-${type}` }); }, type);
      const first = await askWorker(page, 'sharedA'); assert.equal(first.cpu, 5); assert.equal(first.count, 1);
      const client = await context.newPage();
      await client.goto(url('public.test', '/second-client'));
      await client.waitForFunction(() => navigator.hardwareConcurrency === 5);
      await client.evaluate(type => { window.sharedB = new SharedWorker(`/workers/${type}.js`, { type, name: `shared-${type}` }); }, type);
      const second = await askWorker(client, 'sharedB'); assert.equal(second.cpu, 5); assert.equal(second.count, 2);
      assert.equal((await askWorker(page, 'sharedA')).count, 3);
      await client.evaluate(() => sharedB.port.close()); await client.close();
      await change('fingerprint.groups.workers', false); await applied('settings.fingerprint.groups.workers', false);
      assert.equal((await askWorker(page, 'sharedA')).cpu, native.cpu);
      await change('fingerprint.groups.workers', true); await applied('settings.fingerprint.groups.workers', true);
      await page.evaluate(() => sharedA.port.close());
    }
  });
  await scenario('worker CSP stays enforced with native fallback and explicit blob support', async () => {
    for (const [path, expected] of [['/csp-worker-self', native.cpu], ['/csp-worker-blob', 5]]) {
      const client = await context.newPage(); await client.goto(url('public.test', path)); await client.waitForFunction(() => navigator.hardwareConcurrency === 5);
      // Early settings cannot read the CSP itself: wait for the full configuration (see the early-read tests).
      await applied('settings.fingerprint.groups.workers', true, client);
      await client.evaluate(() => { window.violations = []; document.addEventListener('securitypolicyviolation', e => violations.push(e.effectiveDirective)); window.testWorker = new Worker('/workers/classic.js'); });
      assert.equal((await askWorker(client, 'testWorker')).cpu, expected);
      assert.deepEqual(await client.evaluate(() => violations), []);
      await client.evaluate(() => testWorker.terminate()); await client.close();
    }
  });
  await scenario('SharedWorker survives creator tab closing and pause remains reversible', async () => {
    const creator = await context.newPage(), client = await context.newPage();
    await creator.goto(url('public.test', '/shared-owner')); await client.goto(url('public.test', '/shared-peer'));
    await creator.waitForFunction(() => navigator.hardwareConcurrency === 5); await client.waitForFunction(() => navigator.hardwareConcurrency === 5);
    await creator.evaluate(() => { window.shared = new SharedWorker('/workers/classic.js?lifecycle', { name: 'lifecycle' }); });
    assert.equal((await askWorker(creator, 'shared')).count, 1);
    await client.evaluate(() => { window.shared = new SharedWorker('/workers/classic.js?lifecycle', { name: 'lifecycle' }); });
    assert.equal((await askWorker(client, 'shared')).count, 2);
    await creator.close();
    const third = await context.newPage(); await third.goto(url('public.test', '/shared-third')); await third.waitForFunction(() => navigator.hardwareConcurrency === 5);
    await third.evaluate(() => { window.shared = new SharedWorker('/workers/classic.js?lifecycle', { name: 'lifecycle' }); });
    assert.equal((await askWorker(third, 'shared')).count, 3);
    const tabId = await options.evaluate(async () => (await chrome.tabs.query({})).find(t => t.url.endsWith('/shared-peer')).id);
    await send({ type: 'pause', tabId, value: true }); await client.waitForTimeout(200);
    assert.equal((await askWorker(third, 'shared')).cpu, native.cpu);
    assert.equal(await page.evaluate(() => navigator.hardwareConcurrency), 5);
    await send({ type: 'pause', tabId, value: false }); await client.waitForTimeout(200);
    assert.equal((await askWorker(third, 'shared')).cpu, 5);
    await client.evaluate(() => shared.port.close()); await third.evaluate(() => shared.port.close());
    await client.close(); await third.close();
  });
  await scenario('held PermissionStatus follows restrictions and IndexedDB fails asynchronously once', async () => {
    await page.evaluate(async () => { window.permission = await navigator.permissions.query({ name: 'microphone' }); window.nativePermission = permission.state; window.permissionChanges = 0; permission.onchange = () => permissionChanges++; });
    await merge({ device: { enabled: true, media: true, geolocation: true } }); await applied('settings.device.media', true);
    assert.equal(await page.evaluate(() => permission.state), 'denied');
    assert.equal(await page.evaluate(() => permissionChanges), 1);
    const failed = await page.evaluate(async () => {
      const out = [];
      for (const method of ['open', 'deleteDatabase']) out.push(await new Promise(resolve => {
        const request = indexedDB[method]('no-change'); const initial = request.readyState; let events = 0;
        request.addEventListener('error', () => events++);
        request.onerror = () => setTimeout(() => resolve({ initial, final: request.readyState, error: request.error.name, events, valid: request instanceof IDBOpenDBRequest }), 10);
      })); return out;
    });
    for (const result of failed) assert.deepEqual(result, { initial: 'pending', final: 'done', error: 'NotAllowedError', events: 1, valid: true });
    await change('device.enabled', false); await applied('settings.device.enabled', false);
    assert.equal(await page.evaluate(() => permission.state), await page.evaluate(() => nativePermission));
    assert.equal(await page.evaluate(() => permissionChanges), 2);
  });
  await scenario('entry script CSP is retained through native dedicated and shared worker fallback', async () => {
    await page.evaluate(() => { window.testWorker = new Worker('/workers/csp.js'); });
    const dedicated = await askWorker(page, 'testWorker', 'csp');
    assert.equal(dedicated.cpu, native.cpu); assert.equal(dedicated.cspBlocked, true);
    await page.evaluate(() => testWorker.terminate());
    await page.evaluate(() => { window.sharedCSP = new SharedWorker('/workers/csp.js', { name: 'own-csp' }); });
    const shared = await askWorker(page, 'sharedCSP', 'csp');
    assert.equal(shared.cpu, native.cpu); assert.equal(shared.cspBlocked, true);
    await page.evaluate(() => sharedCSP.port.close());
  });
  await scenario('public messages cannot observe or change private configuration', async () => {
    const priorCPU = await page.evaluate(()=>navigator.hardwareConcurrency);
    await page.evaluate(() => {
      window.observedConfig = 0;
      window.addEventListener('__bs_config',()=>observedConfig++);
      for (const detail of ['{}','{',JSON.stringify({active:false,settings:{fingerprint:{values:{cpu:999}}}})]) window.dispatchEvent(new CustomEvent('__bs_config',{detail}));
      window.postMessage({type:'__bs_port',packet:'{}'},'*',[new MessageChannel().port1]);
    });
    await change('copy.opacity',52); await applied('settings.copy.opacity',52);
    assert.equal(await page.evaluate(()=>navigator.hardwareConcurrency),priorCPU);
    assert.equal(await page.evaluate(()=>typeof window.BSChannel),'undefined'); assert.equal(await page.evaluate(()=>observedConfig),3);
  });
  await scenario('operation statistics stay visible without disclosure controls during refresh', async () => {
    await page.waitForTimeout(700);
    const data = (await read()).stats.sites['public.test'];
    assert.ok(data.breakdown.fingerprint['offscreen.read'] > 0); assert.ok(data.breakdown.fingerprint['worker.hardwareConcurrency'] > 0);
    assert.ok(data.breakdown.device['indexedDB.open'] > 0);
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#stats`);
    await options.locator('.stats-detail:not([hidden])').waitFor();
    await page.evaluate(() => navigator.hardwareConcurrency); await page.waitForTimeout(750);
    assert.equal(await options.locator('[aria-expanded], details').count(), 0);
    assert.equal(await options.locator('.stats-detail[hidden]').count(), 0);
    await options.screenshot({ path: 'test-results/stats-details.png', fullPage: true });
    await change('fingerprint.enabled', false); await applied('settings.fingerprint.enabled', false);
  });
  await scenario('timezone, language and device profile selections stay applied after refresh and reopening', async () => {
    const before = (await read()).settings.fingerprint;
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#fingerprint`);
    for (const [id, value, key] of [['timezone-profile','Asia/Tokyo','timezone'],['languages-profile','de-DE','language']]) {
      await options.locator(`#${id}`).selectOption(value);
      await options.locator('.profile-row').filter({has:options.locator(`#${id}`)}).getByRole('button').click();
      await applied(`settings.fingerprint.values.${key}`, value);
      await options.waitForFunction(({id,value}) => document.getElementById(id)?.value === value,{id,value});
      await options.reload(); await options.locator(`#${id}`).waitFor();
      assert.equal(await options.locator(`#${id}`).inputValue(),value);
    }
    assert.equal(await page.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone),'Asia/Tokyo');
    await options.locator('[data-path="fingerprint.values.timezone"]').fill('Australia/Sydney'); await options.locator('[data-path="fingerprint.values.timezone"]').press('Tab');
    await applied('settings.fingerprint.values.timezone','Australia/Sydney');
    await options.waitForFunction(() => document.querySelector('#timezone-profile').value === 'Australia/Sydney');
    await options.reload(); await options.locator('#timezone-profile').waitFor(); assert.equal(await options.locator('#timezone-profile').inputValue(),'Australia/Sydney');
    await options.locator('#device-profile').selectOption('laptop'); await options.locator('.profile-row').filter({has:options.locator('#device-profile')}).getByRole('button').click();
    await applied('settings.fingerprint.preset','laptop'); await options.reload(); await options.locator('#device-profile').waitFor(); assert.equal(await options.locator('#device-profile').inputValue(),'laptop');
    await merge({fingerprint:before}); await applied('settings.fingerprint.values.timezone', before.values.timezone);
  });
  await scenario('all settings fields save through the UI and display their stored values after reopening', async () => {
    const before = (await read()).settings;
    const special = {timezone:'Asia/Tokyo',offset:'180',language:'fr-FR',languages:'fr-FR\nfr',fonts:'Arial\nVerdana'};
    let checked = 0;
    const valueAt = (settings,path) => path.split('.').reduce((v,key) => v[key],settings);
    for (const section of ['focus','fingerprint','network','webrtc','ads','privacy','egress','device','threat','enhanced','copy','excluded','general']) {
      await options.goto(`chrome-extension://${extensionId}/ui/options.html#${section}`); await options.locator('[data-path]').first().waitFor();
      const paths = await options.locator('[data-path]').evaluateAll(nodes => nodes.map(n => n.dataset.path));
      for (const path of paths) {
        const control = options.locator(`[data-path="${path}"]`);
        const meta = await control.evaluate(n => ({type:n.type,tag:n.tagName,value:n.value,checked:n.checked,step:Number(n.step)||1,max:n.max ? Number(n.max):Infinity,options:n.options ? [...n.options].map(o=>o.value):[]}));
        let next;
        if (meta.type === 'checkbox') { next = !meta.checked; await control.setChecked(next); }
        else if (meta.tag === 'SELECT') { next = meta.options.find(value => value !== meta.value); await control.selectOption(next); }
        else {
          const key = path.split('.').at(-1);
          next = meta.type === 'number' ? Number(meta.value) + meta.step <= meta.max ? Number(meta.value) + meta.step : Number(meta.value) - meta.step : meta.type === 'color' ? '#123456' : meta.tag === 'TEXTAREA' ? special[key] || (key === 'selectors' ? '.roundtrip-ad' : 'roundtrip.invalid') : special[key] || `${meta.value} Test`;
          await control.fill(String(next)); await control.press('Tab');
          if (meta.tag === 'TEXTAREA') next = next.split('\n');
        }
        await options.waitForFunction(async ({path,next}) => {
          const result = await chrome.runtime.sendMessage({type:'state'});
          const actual = path.split('.').reduce((v,key) => v[key],result.settings);
          return JSON.stringify(actual) === JSON.stringify(next);
        },{path,next}); checked++;
      }
      await options.reload(); await options.locator('[data-path]').first().waitFor();
      const saved = (await read()).settings;
      for (const path of paths) {
        const control = options.locator(`[data-path="${path}"]`), expected = valueAt(saved,path);
        if (typeof expected === 'boolean') assert.equal(await control.isChecked(),expected,path);
        else assert.equal(await control.inputValue(),Array.isArray(expected) ? expected.join('\n') : String(expected),path);
      }
    }
    assert.ok(checked >= 80, `Checked ${checked} settings fields`);
    await merge(before); await applied('settings.language', before.language);
    await writeFile('test-results/settings-roundtrip-report.json',JSON.stringify({checked,sections:13,passed:true},null,2));
  });
  await scenario('text and number fields have consistent dimensions and saved notices expire', async () => {
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#fingerprint`); await options.locator('[data-path="fingerprint.values.cpu"]').waitFor();
    const sizes = await options.locator('#panel input:not([type="checkbox"]):not([type="color"]),#panel select').evaluateAll(nodes => nodes.map(node => { const r = node.getBoundingClientRect(); return [r.width,r.height]; }));
    assert.ok(sizes.every(([width,height]) => width === 340 && height === 42),JSON.stringify(sizes));
    await options.locator('[data-path="fingerprint.values.cpu"]').fill('7'); await options.locator('[data-path="fingerprint.values.cpu"]').press('Tab');
    await options.waitForFunction(() => document.querySelector('#status').textContent === 'Изменения сохранены');
    await options.waitForFunction(() => document.querySelector('#status').textContent === '',null,{timeout:6500});
  });
  await scenario('editing fingerprint controls preserves the module switch across UI refresh and saved settings', async () => {
    await change('fingerprint.enabled', true); await applied('settings.fingerprint.enabled', true);
    await options.goto(`chrome-extension://${extensionId}/ui/options.html#fingerprint`);
    assert.equal(await options.locator('#nav a').first().getAttribute('href'), '#excluded');
    const assertEnabled = async () => {
      assert.equal(await options.locator('[data-path="fingerprint.enabled"]').isChecked(), true);
      assert.equal((await read()).settings.fingerprint.enabled, true);
      assert.equal(await page.evaluate(() => navigator.hardwareConcurrency), (await read()).settings.fingerprint.values.cpu);
    };
    await options.locator('[data-path="fingerprint.mode"]').selectOption('page'); await applied('settings.fingerprint.mode', 'page'); await assertEnabled();
    await options.locator('[data-path="fingerprint.values.cpu"]').fill('7'); await options.locator('[data-path="fingerprint.values.cpu"]').press('Tab');
    await applied('settings.fingerprint.values.cpu', 7); await assertEnabled();
    await options.locator('[data-path="fingerprint.values.noise"]').fill('3'); await options.locator('[data-path="fingerprint.values.noise"]').press('Tab');
    await applied('settings.fingerprint.values.noise', 3); await assertEnabled();
    await change('fingerprint.groups.fonts', false); await applied('settings.fingerprint.groups.fonts', false);
    await options.locator('[data-path="fingerprint.values.fonts"]').fill('Arial\nCourier New'); await options.locator('[data-path="fingerprint.values.fonts"]').press('Tab');
    await applied('settings.fingerprint.groups.fonts', true); await assertEnabled();
    await options.locator('[data-path="fingerprint.values.timezone"]').fill('Asia/Tokyo'); await options.locator('[data-path="fingerprint.values.timezone"]').press('Tab');
    await applied('settings.fingerprint.values.timezone', 'Asia/Tokyo'); await assertEnabled();
    await options.locator('[data-browser="preset"]').selectOption('edge-windows'); await options.locator('[data-apply="browser"]').click();
    await applied('settings.fingerprint.values.browserFamily', 'edge'); await assertEnabled();
    await options.reload(); await options.locator('[data-path="fingerprint.enabled"]').waitFor(); await assertEnabled();
    await change('fingerprint.enabled', false); await applied('settings.fingerprint.enabled', false);
  });
  await scenario('settings and UI survive a real browser restart', async () => {
    await change('fingerprint.enabled', true); await change('enabled', false); await change('copy.opacity', 47);
    await context.close();
    context = await launchExtension(chromium, profile, { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${extensionRoot}`, `--load-extension=${extensionRoot}`] });
    const nextWorker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    const ui = await context.newPage(); await ui.goto(`chrome-extension://${new URL(nextWorker.url()).host}/ui/options.html#copy`);
    await ui.locator('[data-path="copy.opacity"]').waitFor();
    assert.equal(await ui.locator('#global-enabled').isChecked(), false);
    assert.equal(await ui.locator('[data-path="copy.opacity"]').inputValue(), '47');
    await ui.goto(`chrome-extension://${new URL(nextWorker.url()).host}/ui/options.html#fingerprint`);
    await ui.locator('[data-path="fingerprint.enabled"]').waitFor();
    assert.equal(await ui.locator('[data-path="fingerprint.enabled"]').isChecked(), true);
    assert.equal(await ui.evaluate(async () => (await chrome.runtime.sendMessage({ type: 'state' })).settings.fingerprint.values.cpu), 7);
    const popup = await context.newPage(); await popup.goto(`chrome-extension://${new URL(nextWorker.url()).host}/ui/popup.html`);
    await popup.setViewportSize({ width: 360, height: 600 });
    await popup.locator('.settings-link').waitFor();
    assert.equal(await popup.locator('.switch').count(), 12);
    assert.equal(await popup.locator('.popup-root').count(), 1);
    for (const name of ['WebRTC', 'Приватность', 'Реклама и окна', 'Устройства и данные', 'Подозрительные сайты', 'Помощник копирования']) assert.equal(await popup.getByRole('checkbox', { name, exact: true }).count(), 1);
    const popupToggle = popup.locator('.field input').first();
    await popupToggle.setChecked(!await popupToggle.isChecked());
    await popup.waitForFunction(() => document.querySelector('#status').textContent === 'Изменения сохранены');
    // The save status lives in the fixed footer: compact and never shifting the module list.
    assert.equal(await popup.locator('#status').evaluate(node => node.parentElement.className), 'footer');
    const visual = () => {
      const toggle = getComputedStyle(document.querySelector('.switch')), button = getComputedStyle(document.querySelector('button'));
      return { font:getComputedStyle(document.body).fontFamily, size:getComputedStyle(document.body).fontSize, toggleWidth:toggle.width, toggleHeight:toggle.height, toggleColor:getComputedStyle(document.documentElement).getPropertyValue('--toggle-on').trim(), buttonRadius:button.borderRadius };
    };
    assert.deepEqual(await popup.evaluate(visual), await ui.evaluate(visual));
    const deviceToggle = popup.getByRole('checkbox', { name: 'Устройства и данные', exact: true });
    await deviceToggle.scrollIntoViewIfNeeded();
    const originalScroll = await popup.locator('.module-controls').evaluate(node => node.scrollTop);
    await popup.evaluate(() => { window.savedDeviceToggle = document.querySelector('input[aria-label="Устройства и данные"]'); });
    const oldDevice = await deviceToggle.isChecked(); await deviceToggle.setChecked(!oldDevice);
    await popup.waitForFunction(async expected => (await chrome.runtime.sendMessage({ type:'state' })).settings.device.enabled === expected && document.querySelector('#status').textContent === 'Изменения сохранены', !oldDevice);
    assert.equal(await popup.evaluate(async () => (await chrome.runtime.sendMessage({ type: 'state' })).settings.device.enabled), !oldDevice);
    assert.equal(await popup.evaluate(() => window.savedDeviceToggle === document.querySelector('input[aria-label="Устройства и данные"]')), true);
    assert.equal(await popup.locator('.module-controls').evaluate(node => node.scrollTop), originalScroll);
    await deviceToggle.setChecked(oldDevice);
    await popup.waitForFunction(async expected => (await chrome.runtime.sendMessage({ type:'state' })).settings.device.enabled === expected && document.querySelector('#status').textContent === 'Изменения сохранены', oldDevice);
    // Every module stays reachable in the single scroll area, and both site actions fit on one line.
    const last = popup.locator('.module-controls .row').last(); await last.scrollIntoViewIfNeeded();
    const listBox = await popup.locator('.module-controls').boundingBox(), lastBox = await last.boundingBox();
    assert.ok(lastBox.y >= listBox.y - 1 && lastBox.y + lastBox.height <= listBox.y + listBox.height + 1);
    assert.equal(await popup.locator('.popup-actions button').evaluateAll(buttons => buttons.every(button => button.scrollWidth <= button.clientWidth && button.title.length > 0)), true);
    assert.equal(await popup.locator('.popup-head #global-enabled').count(), 1);
    const savedBox = await popup.locator('#status').boundingBox(), actionsBox = await popup.locator('.popup-actions').boundingBox();
    assert.ok(savedBox.y + savedBox.height <= 600); assert.ok(actionsBox.y + actionsBox.height <= 600);
    await popup.screenshot({ path: 'test-results/popup.png', fullPage: true });
  });
  await scenario('native action popup opens, fits the browser viewport and saves a module switch', async () => {
    const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    const tab = await context.newPage(); await tab.goto(url('127.0.0.1'));
    const cdp = await context.newCDPSession(tab);
    await worker.evaluate(() => chrome.action.openPopup());
    const { targetInfos } = await cdp.send('Target.getTargets');
    const target = targetInfos.find(t => t.url.endsWith('/ui/popup.html') && !t.attached);
    assert.ok(target, 'Browser created a native action popup target');
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId:target.targetId, flatten:false });
    let commandId = 0;
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++commandId;
      const timer = setTimeout(() => { cdp.off('Target.receivedMessageFromTarget', receive); reject(new Error(`Popup CDP timeout: ${method}`)); }, 10000);
      const receive = event => {
        if (event.sessionId !== sessionId) return;
        const message = JSON.parse(event.message); if (message.id !== id) return;
        clearTimeout(timer); cdp.off('Target.receivedMessageFromTarget', receive);
        message.error ? reject(new Error(message.error.message)) : resolve(message.result);
      };
      cdp.on('Target.receivedMessageFromTarget', receive);
      cdp.send('Target.sendMessageToTarget', { sessionId, message:JSON.stringify({ id, method, params }) }).catch(reject);
    });
    try {
      const result = await send('Runtime.evaluate', { awaitPromise:true, returnByValue:true, expression:`(${async () => {
        for (let i = 0; i < 100 && document.querySelectorAll('.switch').length !== 11; i++) await new Promise(resolve => setTimeout(resolve, 20));
        const input = document.querySelector('input[aria-label="Устройства и данные"]'), before = input.checked;
        input.click();
        for (let i = 0; i < 100 && document.querySelector('#status').textContent !== 'Изменения сохранены'; i++) await new Promise(resolve => setTimeout(resolve, 20));
        const saved = (await chrome.runtime.sendMessage({type:'state'})).settings.device.enabled;
        const rect = document.querySelector('.popup-root').getBoundingClientRect(), status = document.querySelector('#status').getBoundingClientRect();
        const settings = document.querySelector('.settings-link').getBoundingClientRect();
        return { toggles:document.querySelectorAll('.switch').length, width:innerWidth, height:innerHeight, shellBottom:rect.bottom, shellHeight:rect.height, statusBottom:status.bottom, settingsBottom:settings.bottom, before, saved, message:document.querySelector('#status').textContent };
      }})()` });
      assert.equal(result.exceptionDetails, undefined);
      const value = result.result.value;
      assert.equal(value.toggles, 12); assert.equal(value.saved, !value.before); assert.equal(value.message, 'Изменения сохранены');
      assert.ok(value.shellHeight > 300 && value.shellBottom <= value.height && value.statusBottom <= value.height && value.settingsBottom <= value.height, JSON.stringify(value));
      const screenshot = await send('Page.captureScreenshot');
      await writeFile('test-results/popup-native.png', Buffer.from(screenshot.data, 'base64'));
      await writeFile('test-results/popup-native-report.json', JSON.stringify(value, null, 2));
    } finally { await cdp.send('Target.closeTarget', {targetId:target.targetId}); await cdp.detach(); await tab.close(); }
  });
  // Chrome disables an extension loaded through CDP on chrome.runtime.reload() instead of reloading it.
  if (process.env.BS_BROWSER) console.log('SKIP extension reload: an extension loaded through CDP is disabled by chrome.runtime.reload()');
  else await scenario('extension reload stops the old bridge without uncaught context errors and a page refresh reconnects', async () => {
    // Match a normal unpacked installation. CLI startup loading alone does not
    // enable Developer mode, so Chrome otherwise disables the extension on reload.
    const manager = await context.newPage(); await manager.goto('chrome://extensions');
    await manager.evaluate(() => chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true }));
    await manager.close();
    const service = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
    const ui = await context.newPage(); await ui.goto(`chrome-extension://${new URL(service.url()).host}/ui/options.html`);
    const forcedCPU = native.cpu === 5 ? 3 : 5;
    assert.equal(await ui.evaluate(async cpu => (await chrome.runtime.sendMessage({ type: 'merge', patch: { enabled: true, fingerprint: { enabled: true, groups: { cpu: true }, values: { cpu } } } })).ok, forcedCPU), true);
    const site = await context.newPage(); site.on('pageerror', e => errors.push(e.message));
    await site.goto(url('127.0.0.1')); await site.waitForFunction(cpu => navigator.hardwareConcurrency === cpu, forcedCPU);
    const restarted=context.waitForEvent('serviceworker',{predicate:worker=>worker !== service});
    await ui.evaluate(() => { setTimeout(() => chrome.runtime.reload(), 0); });
    await site.evaluate(() => navigator.hardwareConcurrency);
    await site.waitForFunction(cpu => navigator.hardwareConcurrency === cpu, native.cpu);
    await waitAccessibleText(site,'Расширение обновлено');
    await restarted;
    const reopened = await context.newPage(); await reopened.goto(`chrome-extension://${new URL(service.url()).host}/ui/options.html#fingerprint`);
    await reopened.locator('[data-path="fingerprint.enabled"]').waitFor();
    assert.equal(await reopened.locator('[data-path="fingerprint.enabled"]').isChecked(), true);
    await site.reload(); await site.waitForFunction(cpu => navigator.hardwareConcurrency === cpu, forcedCPU);
  });
  assert.deepEqual(errors, [], 'Uncaught errors in extension or pages');
  await writeFile('test-results/browser-report.json', JSON.stringify({ passed, requests: hits.length, errors, browser: context.browser().version() }, null, 2));
  console.log(`${passed} browser scenarios passed`);
} catch (error) {
  await writeFile('test-results/browser-failure.txt', `${error.stack}\n\nPage errors: ${JSON.stringify(errors)}`);
  throw error;
} finally {
  await context?.close(); await new Promise(resolve => server.close(resolve));
}
