// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import assert from 'node:assert/strict';
const tabIds = new WeakMap();
export async function diagnostics(ui,target) {
  let id = tabIds.get(target);
  if (!id) {
    const token = await target.evaluate(() => window.__browserTestToken ||= [...crypto.getRandomValues(new Uint32Array(4))].join('-'));
    id = await ui.evaluate(async ({url,token}) => {
      const matches = (await chrome.tabs.query({})).filter(tab => tab.url === url);
      if (matches.length === 1) return matches[0].id;
      for (const tab of matches) {
        const [{result}] = await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',func:()=>window.__browserTestToken});
        if (result === token) return tab.id;
      }
    },{url:target.url(),token});
    assert.ok(Number.isInteger(id),'Test tab is available'); tabIds.set(target,id);
  }
  return ui.evaluate(id => chrome.tabs.sendMessage(id,{type:'diagnostics'},{frameId:0}),id);
}
export async function waitApplied(ui,target,path,expected) {
  const until = Date.now()+30000;
  let actual;
  while (Date.now()<until) {
    const result = await diagnostics(ui,target);
    actual = path.split('.').reduce((value,key)=>value?.[key],result?.config);
    if (JSON.stringify(actual) === JSON.stringify(expected)) return result.config;
    await new Promise(resolve=>setTimeout(resolve,25));
  }
  assert.fail(`Config ${path}: expected ${JSON.stringify(expected)}, received ${JSON.stringify(actual)}`);
}
export async function waitWidget(ui,target,kind,present = true) {
  const until = Date.now()+10000;
  while (Date.now()<until) {
    const info = (await diagnostics(ui,target))?.ui?.[kind];
    if (!!info === present) return info;
    await new Promise(resolve=>setTimeout(resolve,30));
  }
  assert.fail(`Widget ${kind}: expected present=${present}`);
}
export async function clickWidget(ui,target,kind,action) {
  const widget = await waitWidget(ui,target,kind), button = widget.buttons.find(button=>button.action === action);
  assert.ok(button,`${kind} action ${action}`); await target.mouse.click(button.rect.x+button.rect.width/2,button.rect.y+button.rect.height/2);
}
export async function waitAccessibleText(target,text) {
  const cdp = await target.context().newCDPSession(target), until = Date.now()+10000;
  try {
    while (Date.now()<until) {
      const {nodes} = await cdp.send('Accessibility.getFullAXTree');
      if (nodes.some(node=>node.name?.value?.includes(text))) return;
      await new Promise(resolve=>setTimeout(resolve,30));
    }
    assert.fail(`Visible accessible text missing: ${text}`);
  } finally { await cdp.detach(); }
}
// Starts the test browser with the extension. Default: Playwright Chromium with
// --load-extension. With BS_BROWSER=<path to an installed Chrome-family browser>,
// which ignores --load-extension (Chrome 137+), the browser is started with remote
// debugging and the extension is loaded through CDP Extensions.loadUnpacked.
// Extensions loaded this way do not survive a browser restart.
export async function launchExtension(chromium, profile, options) {
  const executable = process.env.BS_BROWSER;
  if (!executable) return chromium.launchPersistentContext(profile, options);
  const { spawn } = await import('node:child_process');
  const root = options.args.find(arg => arg.startsWith('--load-extension='))?.slice(17);
  const args = options.args.filter(arg => !/^--(load-extension|disable-extensions-except)=/.test(arg));
  const size = options.viewport ? [`--window-size=${options.viewport.width},${options.viewport.height}`] : [];
  const child = spawn(executable, [`--user-data-dir=${profile}`, '--remote-debugging-port=0', '--enable-unsafe-extension-debugging', '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync', ...size, ...args, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
  const endpoint = await new Promise((resolve, reject) => {
    let log = '';
    child.stderr.on('data', data => { log += data; const match = /DevTools listening on (ws:\S+)/.exec(log); if (match) resolve(match[1]); });
    child.on('exit', code => reject(new Error(`Browser exited (${code}): ${log.slice(-500)}`)));
  });
  const browser = await chromium.connectOverCDP(endpoint);
  const session = await browser.newBrowserCDPSession();
  const context = browser.contexts()[0];
  if (root) {
    // Branded browsers run their own component extensions: keep only ours visible.
    const { id } = await session.send('Extensions.loadUnpacked', { path: root });
    const all = context.serviceWorkers.bind(context), ours = () => all().filter(worker => new URL(worker.url()).host === id);
    while (!ours().length) await context.waitForEvent('serviceworker');
    context.serviceWorkers = ours;
  }
  context.close = async () => { await browser.close().catch(() => {}); child.kill(); await new Promise(resolve => child.once('exit', resolve).once('error', resolve)); };
  context.browserVersion = browser.version();
  // A page of a CDP-connected browser draws frames only while it is the front tab.
  const front = page => { const shot = page.screenshot.bind(page); page.screenshot = async (...args) => { await page.bringToFront(); return shot(...args); }; };
  context.pages().forEach(front); context.on('page', front);
  return context;
}
