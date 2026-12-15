// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// HTTPS upgrade against real TLS servers with broken certificates. The receiving
// server's log is the evidence: no plaintext request may reach it after an HTTPS failure.
// Certificates in tests/fixtures/tls are test-only, self-signed and never trusted.
import assert from 'node:assert/strict';
import { launchExtension } from './browser-helpers.mjs';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import path from 'node:path';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdir, mkdtemp, readFile } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');

const fixture = name => readFile(path.resolve('tests/fixtures/tls', name));
const certs = {};
for (const name of ['good', 'expired', 'wronghost', 'untrusted']) certs[name] = { key: await fixture(`${name}.key`), cert: await fixture(`${name}.crt`) };
// Only the "good" certificate is accepted, by its key hash (it stands for a valid certificate).
const spki = createHash('sha256').update(new X509Certificate(certs.good.cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
const contexts = Object.fromEntries(Object.entries(certs).map(([name, pair]) => [name, tls.createSecureContext(pair)]));
const hits = [], handshakes = [];
const app = http.createServer((req, res) => {
  hits.push({ secure: !!req.socket.encrypted, host: req.headers.host.split(':')[0], method: req.method, url: req.url });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(`<!doctype html><title>tls</title><form id="f" method="post" action="http://untrusted.test:${port}/submit"><input name="q" value="1"></form>`);
});
const secure = tls.createServer({ ...certs.good, SNICallback: (name, done) => { handshakes.push(name); done(null, contexts[name.split('.')[0]] || contexts.good); } });
secure.on('secureConnection', socket => app.emit('connection', socket));
secure.on('tlsClientError', () => {});
await new Promise(resolve => secure.listen(0, '127.0.0.1', resolve));
// One port answers both schemes, as upgradeScheme keeps the port. TLS is relayed to
// the internal TLS server, plain HTTP goes straight to the application.
const server = net.createServer(socket => socket.on('error', () => {}).once('data', chunk => {
  if (chunk[0] !== 0x16) { socket.pause(); socket.unshift(chunk); app.emit('connection', socket); socket.resume(); return; }
  const upstream = net.connect(secure.address().port, '127.0.0.1'); upstream.write(chunk);
  socket.pipe(upstream).pipe(socket); socket.once('error', () => upstream.destroy()); upstream.on('error', () => socket.destroy());
}));
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
const root = process.argv.includes('--package') ? path.resolve('dist/browser-security') : process.cwd();
await mkdir('test-results', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/tls-'));
let context, passed = 0;
async function scenario(name, fn) { await fn(); passed++; console.log(`PASS ${name}`); }
try {
  context = await launchExtension(chromium, profile, { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${root}`, `--load-extension=${root}`, '--no-proxy-server', '--host-resolver-rules=MAP *.test 127.0.0.1', `--ignore-certificate-errors-spki-list=${spki}`] });
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const options = await context.newPage(); await options.goto(`chrome-extension://${new URL(worker.url()).host}/ui/options.html`);
  const send = async message => { const response = await options.evaluate(m => chrome.runtime.sendMessage(m), message); assert.equal(response.ok, true, response.error); return response; };
  await send({ type: 'merge', patch: { threat: { httpsUpgrade: true } } });
  const page = await context.newPage();
  const plain = host => hits.filter(hit => hit.host === host && !hit.secure);
  await scenario('a valid certificate: the HTTP address opens over HTTPS, nothing is sent in plaintext', async () => {
    const error = await page.goto(`http://good.test:${port}/start`).then(() => null, e => e.message);
    assert.equal(plain('good.test').length, 0);
    // Some Chromium-based browsers ignore --ignore-certificate-errors-spki-list: then there
    // is no valid certificate to show, and only the absence of plaintext is checked.
    if (error) { assert.match(error, /ERR_CERT_AUTHORITY_INVALID/); console.log('  the browser does not accept the test key list; valid-certificate page not shown'); }
    else assert.equal(new URL(page.url()).protocol, 'https:');
  });
  for (const [name, host] of [['expired', 'expired.test'], ['issued for another name', 'wronghost.test'], ['untrusted', 'untrusted.test']]) {
    await scenario(`${name} certificate: the browser error stays and no plaintext request follows`, async () => {
      const before = handshakes.filter(item => item === host).length;
      const error = await page.goto(`http://${host}:${port}/secret?token=1`).then(() => null, e => e.message);
      assert.match(error || '', /ERR_CERT_|ERR_SSL/, `navigation must fail: ${error}`);
      console.log(`  ${host}: ${/net::(\w+)/.exec(error)?.[1]}`);
      await new Promise(resolve => setTimeout(resolve, 1500));
      assert.ok(handshakes.filter(item => item === host).length > before, 'HTTPS was attempted');
      assert.deepEqual(plain(host), [], 'no plaintext request');
    });
  }
  await scenario('a form posting to an HTTP address is upgraded; after the certificate error nothing is resubmitted', async () => {
    // The form page itself is plain HTTP through an explicit exception; its target is not excepted.
    await send({ type: 'merge', patch: { threat: { exceptions: ['form.test'] } } });
    await page.goto(`http://form.test:${port}/form`);
    await page.evaluate(() => document.querySelector('#f').submit());
    await new Promise(resolve => setTimeout(resolve, 2000));
    assert.deepEqual(plain('untrusted.test'), []); assert.ok(!hits.some(hit => hit.url === '/submit'));
    await send({ type: 'merge', patch: { threat: { exceptions: [] } } });
  });
  await scenario('HTTP is used only after the user adds an explicit exception', async () => {
    await send({ type: 'merge', patch: { threat: { exceptions: ['untrusted.test'] } } });
    await page.goto(`http://untrusted.test:${port}/after-exception`);
    assert.equal(plain('untrusted.test').length, 1);
    await send({ type: 'merge', patch: { threat: { exceptions: [] } } });
  });
  console.log(`${passed} TLS scenarios passed (${context.browserVersion || context.browser()?.version() || ''})`);
} finally { await context?.close(); server.close(); secure.close(); }
