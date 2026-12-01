// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// Renders the action popup at the sizes Chrome actually gives it and saves
// screenshots plus a layout report: node tools/popup-preview.mjs
import path from 'node:path';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');
await mkdir('test-results', { recursive: true });
const profile = await mkdtemp(path.resolve('test-results/preview-profile-'));
const root = process.cwd();
const context = await chromium.launchPersistentContext(profile, { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${root}`, `--load-extension=${root}`] });
const report = [];
try {
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const id = new URL(worker.url()).host;
  const page = await context.newPage();
  const errors = []; page.on('pageerror', error => errors.push(error.message)); page.on('console', m => m.type() === 'error' && errors.push(m.text()));
  for (const [name, width, height, theme, egress, language] of [['light-510', 390, 510, 'light', false, 'ru'], ['light-600', 390, 600, 'light', true, 'ru'], ['dark-510', 390, 510, 'dark', true, 'ru'], ['short-400', 390, 400, 'light', false, 'uk'], ['en-510', 390, 510, 'light', false, 'en']]) {
    await page.setViewportSize({ width, height });
    await page.goto(`chrome-extension://${id}/ui/popup.html`);
    await page.locator('.settings-link').waitFor();
    await page.evaluate(async ([theme, egress, language]) => chrome.runtime.sendMessage({ type: 'merge', patch: { theme, language, egress: { enabled: egress } } }), [theme, egress, language]);
    await page.reload(); await page.locator('.module-controls .row').first().waitFor();
    await page.locator('.field input').first().click(); await page.waitForTimeout(300);
    const layout = await page.evaluate(() => {
      const box = selector => { const node = document.querySelector(selector); if (!node) return null; const r = node.getBoundingClientRect(); return { top: Math.round(r.top), bottom: Math.round(r.bottom), left: Math.round(r.left), right: Math.round(r.right), height: Math.round(r.height) }; };
      const list = document.querySelector('.module-controls');
      const rows = [...list.querySelectorAll('.row')];
      const visibleRows = rows.filter(row => { const r = row.getBoundingClientRect(), l = list.getBoundingClientRect(); return r.top >= l.top - 1 && r.bottom <= l.bottom + 1; }).length;
      const overflowX = [...document.querySelectorAll('body *')].filter(node => node.scrollWidth > node.clientWidth + 1 && getComputedStyle(node).overflowX === 'visible' && node.clientWidth > 0).map(node => node.className || node.tagName).slice(0, 5);
      const clipped = [...document.querySelectorAll('button, .settings-link, #status, .host-line, h1, .master')].filter(node => { const r = node.getBoundingClientRect(); return r.height && (r.bottom > innerHeight || r.right > innerWidth || r.left < 0); }).map(node => node.className || node.id || node.tagName);
      return { viewport: [innerWidth, innerHeight], root: box('.popup-root'), head: box('.popup-head'), site: box('.site-info'), list: box('.module-controls'), footer: box('.footer'), status: box('#status'), rows: rows.length, visibleRows, overflowX, clipped, status: document.querySelector('#status').textContent, buttons: [...document.querySelectorAll('.popup-actions button')].map(b => ({ text: b.textContent, lines: Math.round(b.getBoundingClientRect().height / parseFloat(getComputedStyle(b).lineHeight)) })) };
    });
    report.push({ name, ...layout });
    await page.screenshot({ path: `test-results/popup-preview-${name}.png` });
  }
  report.push({ errors });
  await page.evaluate(() => chrome.runtime.sendMessage({ type: 'merge', patch: { theme: 'light', language: 'ru', egress: { enabled: false } } }));
} finally { await context.close(); await rm(profile, { recursive: true, force: true }); }
await writeFile('test-results/popup-preview.json', JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 1));
