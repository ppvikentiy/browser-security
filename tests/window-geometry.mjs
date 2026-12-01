// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import assert from 'node:assert/strict';
import http from 'node:http';
import {waitApplied} from './browser-helpers.mjs';
import path from 'node:path';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
process.env.PLAYWRIGHT_BROWSERS_PATH ||= path.resolve('node_modules/.cache/browsers');
const { chromium } = await import('playwright');
const root = process.argv.includes('--package') ? path.resolve('dist/browser-security') : process.cwd();
const server = http.createServer((request, response) => {
  response.setHeader('Content-Type','text/html; charset=utf-8');
  response.end('<!doctype html><html><head><title>Window geometry fixture</title></head><body><h1>Проверка размеров окна</h1><p id="result">Локальный стенд</p></body></html>');
});
await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
await mkdir('test-results',{recursive:true});
const profile = await mkdtemp(path.resolve('test-results/geometry-profile-'));
let context;
const checks = [], errors = [];
try {
  context = await chromium.launchPersistentContext(profile,{channel:'chromium',headless:true,viewport:{width:1440,height:1000},args:[`--disable-extensions-except=${root}`,`--load-extension=${root}`,'--no-proxy-server','--host-resolver-rules=MAP geometry.test 127.0.0.1']});
  context.on('page',page => page.on('pageerror',error => errors.push(error.message)));
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker');
  const ui = await context.newPage(); await ui.goto(`chrome-extension://${new URL(worker.url()).host}/ui/options.html#focus`);
  const toggle = ui.locator('[data-path="focus.devtools"]'); await toggle.waitFor(); assert.equal(await toggle.isChecked(),false);
  const send = message => ui.evaluate(async message => { const result = await chrome.runtime.sendMessage(message); if (!result.ok) throw new Error(result.error); return result; },message);
  const target = await context.newPage();
  await target.goto(`http://geometry.test:${server.address().port}/`);
  const applied = (key,value) => waitApplied(ui,target,key,value);
  await applied('active',true);
  const measure = () => target.evaluate(() => ({outerWidth,outerHeight,innerWidth,innerHeight,clientWidth:document.documentElement.clientWidth,clientHeight:document.documentElement.clientHeight}));
  const detects = () => target.evaluate(() => outerWidth-innerWidth > 160 || outerHeight-innerHeight > 160);
  const cdp = await context.newCDPSession(target), initial = await measure();
  const side = {width:initial.outerWidth-420,height:initial.outerHeight-80,deviceScaleFactor:1,mobile:false};
  await cdp.send('Emulation.setDeviceMetricsOverride',side);
  const nativeSide = await measure(); assert.equal(await detects(),true); checks.push('native side-panel geometry detected');
  await toggle.check(); await applied('settings.focus.devtools',true);
  const guarded = await measure(); assert.equal(await detects(),false);
  for (const key of ['innerWidth','innerHeight','clientWidth','clientHeight']) assert.equal(guarded[key],nativeSide[key],key);
  checks.push('UI activation preserves layout and limits the geometry gap');
  await target.evaluate(() => { window.probeFrame = document.createElement('iframe'); document.body.append(probeFrame); });
  assert.deepEqual(await target.evaluate(() => [probeFrame.contentWindow.outerWidth,probeFrame.contentWindow.outerHeight]),[guarded.outerWidth,guarded.outerHeight]);
  await target.evaluate(() => probeFrame.remove()); checks.push('new same-origin frame agrees with top-level outer dimensions');
  await toggle.uncheck(); await applied('settings.focus.devtools',false);
  const restored = await measure(); assert.deepEqual(restored,nativeSide); assert.equal(await detects(),true); checks.push('UI deactivation restores native dimensions');
  await toggle.check(); await applied('settings.focus.devtools',true);
  await cdp.send('Emulation.setDeviceMetricsOverride',{...side,width:initial.outerWidth-16,height:initial.outerHeight-320});
  assert.equal(await detects(),false); checks.push('bottom-panel geometry is limited');
  await send({type:'merge',patch:{fingerprint:{enabled:true,groups:{window:true},values:{innerWidth:800,innerHeight:600,outerWidth:1600,outerHeight:1200}}}});
  await applied('settings.fingerprint.values.outerWidth',1600);
  assert.deepEqual(await target.evaluate(() => [innerWidth,innerHeight,outerWidth,outerHeight]),[800,600,896,696]);
  assert.equal((await send({type:'state'})).settings.fingerprint.values.outerWidth,1600);
  await send({type:'patch',path:'fingerprint.enabled',value:false}); await applied('settings.fingerprint.enabled',false); checks.push('fingerprint settings remain intact');
  const tab = await ui.evaluate(async href => (await chrome.tabs.query({})).find(tab => tab.url === href),target.url());
  for (const [message,key,value] of [
    [{type:'pause',tabId:tab.id,value:true},'active',false],
    [{type:'pause',tabId:tab.id,value:false},'active',true],
    [{type:'patch',path:'excluded',value:['geometry.test']},'active',false],
    [{type:'patch',path:'excluded',value:[]},'active',true],
    [{type:'patch',path:'focus.enabled',value:false},'settings.focus.enabled',false],
    [{type:'patch',path:'focus.enabled',value:true},'settings.focus.enabled',true],
    [{type:'patch',path:'enabled',value:false},'active',false],
    [{type:'patch',path:'enabled',value:true},'active',true]
  ]) { await send(message); await applied(key,value); assert.equal(await detects(),value === false); }
  checks.push('pause, exclusion, module switch and master switch release the geometry guard');
  await ui.reload(); await toggle.waitFor(); assert.equal(await toggle.isChecked(),true);
  await target.reload(); await applied('settings.focus.devtools',true); assert.equal(await detects(),false); checks.push('saved option survives settings and page reloads');
  await target.evaluate(() => { document.querySelector('#result').textContent = `Внешние размеры: ${outerWidth} × ${outerHeight}; область страницы: ${innerWidth} × ${innerHeight}`; });
  await target.screenshot({path:'test-results/window-geometry.png'});
  await ui.screenshot({path:'test-results/focus-settings.png'});
  assert.deepEqual(errors,[]);
  await writeFile('test-results/window-geometry-report.json',JSON.stringify({passed:checks.length,checks,errors,browser:context.browser().version()},null,2));
  console.log(`${checks.length} window geometry checks passed`);
} catch (error) {
  await writeFile('test-results/window-geometry-failure.txt',`${error.stack}\n${JSON.stringify(errors)}`); throw error;
} finally { await context?.close(); await new Promise(resolve => server.close(resolve)); }
