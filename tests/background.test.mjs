// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
const event = () => ({ listeners: [], addListener(fn) { this.listeners.push(fn); } });
const local = {}, session = {}, tabs = [{ id: 1, url: 'https://public.test/' }, { id: 2, url: 'https://other.test/' }];
let rules = [],ruleUpdates=0;const enabledSets=new Set(),navigations=[];
const storage = data => ({ async get(keys) { return Object.fromEntries(keys.map(k => [k, structuredClone(data[k])])); }, async set(values) { Object.assign(data, structuredClone(values)); }, async setAccessLevel() {} });
const policy = defaultValue => ({ value: defaultValue, level: 'controllable_by_this_extension', async get() { return { value: this.value, levelOfControl: this.level }; }, async set({ value }) { this.value = value; this.level = 'controlled_by_this_extension'; }, async clear() { if (this.level === 'controlled_by_this_extension') { this.value = defaultValue; this.level = 'controllable_by_this_extension'; } } });
globalThis.chrome = {
  storage: { local: storage(local), session: storage(session) },
  runtime: { id: 'test', getURL: path => `chrome-extension://test/${path}`, onMessage: event(), onInstalled: event() },
  tabs: { async query() { return tabs; }, async get(id) { const tab = tabs.find(t => t.id === id); if (!tab) throw new Error('closed'); return tab; }, async sendMessage() {}, async update(id, { url }) { navigations.push([id, url]); }, onUpdated: event(), onRemoved: event(), onActivated: event() },
  action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
  privacy: { network: { webRTCIPHandlingPolicy: policy('default'), networkPredictionEnabled: policy(true) }, websites: { referrersEnabled: policy(true), hyperlinkAuditingEnabled: policy(true) } },
  declarativeNetRequest: { async getSessionRules() { return rules; }, async updateSessionRules({ addRules }) { rules = addRules;ruleUpdates++; }, async getEnabledRulesets() { return [...enabledSets]; }, async updateEnabledRulesets({ enableRulesetIds = [], disableRulesetIds = [] }) { for (const id of enableRulesetIds) enabledSets.add(id); for (const id of disableRulesetIds) enabledSets.delete(id); }, onRuleMatchedDebug: event() },
  webRequest:{onBeforeRedirect:event(),onHeadersReceived:event()},
  webNavigation: { onCommitted: event(), onErrorOccurred: event() }
};
await import('../src/background.mjs');
const ui = { id: 'test', url: 'chrome-extension://test/ui/options.html' };
const page = { id: 'test', url: tabs[0].url, tab: tabs[0], frameId: 0 };
// Simulates a committed top-level navigation, the only source of hosts a tab may report.
const visit = (tabId, host) => chrome.webNavigation.onCommitted.listeners[0]({ tabId, frameId: 0, url: `https://${host}/`, documentId: `doc-${host}` });
const send = (message, sender = ui) => new Promise(resolve => chrome.runtime.onMessage.listeners[0](message, sender, resolve));
test('service worker serializes concurrent changes without losing settings', async () => {
  const responses = await Promise.all([send({ type: 'patch', path: 'enabled', value: false }), send({ type: 'patch', path: 'ads.enabled', value: true }), send({ type: 'patch', path: 'copy.opacity', value: 55 })]);
  assert.ok(responses.every(r => r.ok));
  const state = await send({ type: 'state' });
  assert.equal(state.settings.enabled, false); assert.equal(state.settings.ads.enabled, true); assert.equal(state.settings.copy.opacity, 55);
  assert.equal(rules.length, 0);
});
test('page messages cannot mutate extension settings or read the full local statistics', async () => {
  assert.equal((await send({ type: 'patch', path: 'enabled', value: true }, page)).ok, false);
  assert.equal((await send({ type: 'state' }, page)).ok, false);
  const config = await send({ type: 'page' }, page);
  assert.equal(config.active, false); assert.equal(config.stats, undefined);
});
test('global disabling releases browser-wide privacy policies', async () => {
  await send({ type: 'patch', path: 'enabled', value: true });
  await send({ type: 'patch', path: 'webrtc.enabled', value: true });
  await send({ type: 'patch', path: 'privacy.prediction', value: true });
  assert.equal(chrome.privacy.network.webRTCIPHandlingPolicy.value, 'default_public_interface_only');
  assert.equal(chrome.privacy.network.networkPredictionEnabled.value, false);
  await send({ type: 'patch', path: 'enabled', value: false });
  assert.equal(chrome.privacy.network.webRTCIPHandlingPolicy.value, 'default');
  assert.equal(chrome.privacy.network.networkPredictionEnabled.value, true);
});
test('pause affects exactly one tab, leaves global policies alone, and URL changes remove it', async () => {
  await send({ type: 'patch', path: 'enabled', value: true });
  assert.equal((await send({ type: 'pause', tabId: 1, value: true })).ok, true);
  assert.equal((await send({ type: 'page' }, page)).active, false);
  assert.equal((await send({ type: 'page' }, { ...page, tab: tabs[1] })).active, true);
  assert.equal(chrome.privacy.network.webRTCIPHandlingPolicy.value, 'default_public_interface_only');
  tabs[0].url = 'https://new.test/';
  chrome.tabs.onUpdated.listeners[0](1, { url: tabs[0].url });
  const next = await send({ type: 'state', tabId: 1 });
  assert.equal(next.tab.paused, false);
});
test('resetting a module preserves other changes and the global switch', async () => {
  await send({ type: 'patch', path: 'enabled', value: false });
  await send({ type: 'reset', module: 'ads' });
  const { settings } = await send({ type: 'state' });
  assert.equal(settings.enabled, false); assert.equal(settings.ads.enabled, false); assert.equal(settings.copy.opacity, 55);
});
test('invalid settings are rejected without corrupting stored values', async () => {
  const before = structuredClone(local.settings);
  assert.equal((await send({ type: 'patch', path: 'fingerprint.values.cpu', value: -100 })).ok, false);
  assert.deepEqual(local.settings, before);
});
test('already buffered statistics are retained after disabling and attributed to their original site', async () => {
  await send({ type: 'patch', path: 'enabled', value: false });
  visit(1, 'original.test');
  await send({ type: 'stats', host: 'original.test', counts: { device: 4, focus: 2, invalid: 500 } }, page);
  const { stats } = await send({ type: 'state' });
  assert.deepEqual(stats.sites['original.test'].counts, { device: 4, focus: 2 });
  await send({ type: 'clearStats' });
  assert.deepEqual((await send({ type: 'state' })).stats.sites, {});
});
test('operation breakdown rejects inflated counts and unsafe keys while accepting old batches', async () => {
  const breakdown = JSON.parse('{"device":{"indexedDB.open":2,"__proto__":1,"constructor":1,"tooMany":500,"invalid op":1,"cache.open":2}}');
  visit(1, 'detail.test'); visit(1, 'bound.test');
  await send({ type: 'stats', host: 'detail.test', counts: { device: 4 }, breakdown }, page);
  await send({ type: 'stats', host: 'detail.test', counts: { device: 3 } }, page);
  const site = (await send({ type: 'state' })).stats.sites['detail.test'];
  assert.equal(site.counts.device, 7);
  assert.deepEqual(site.breakdown.device, { 'indexedDB.open': 2, 'cache.open': 2 });
  const many = Object.fromEntries(Array.from({ length: 120 }, (_, i) => [`api.${i}`, 1]));
  await send({ type: 'stats', host: 'bound.test', counts: { device: 120 }, breakdown: { device: many } }, page);
  assert.equal(Object.keys((await send({ type: 'state' })).stats.sites['bound.test'].breakdown.device).length, 20);
});
test('shared worker registration stays same-origin and reuses one URL across tabs', async () => {
  const first = { id: 'test', url: 'https://shared.test/one', tab: { id: 3 }, frameId: 0 };
  const message = { type: 'sharedWorker', original: 'https://shared.test/worker.js', candidate: 'blob:https://shared.test/candidate-a', workerType: 'module' };
  assert.equal((await send(message, first)).url, message.candidate);
  assert.equal((await send({ ...message, candidate: 'blob:https://shared.test/candidate-b' }, { ...first, tab: { id: 4 } })).url, message.candidate);
  assert.equal((await send({ ...message, original: 'https://other.test/worker.js' }, first)).ok, false);
  assert.equal((await send({ ...message, candidate: 'blob:https://other.test/forged' }, first)).ok, false);
  assert.equal((await send({ ...message, replace: message.candidate, candidate: 'blob:https://shared.test/new' }, first)).url, 'blob:https://shared.test/new');
});

test('warning actions persist in trusted session storage without disabling protection or accepting subframes', async () => {
  const current = {...page, url:page.tab.url};
  const before = structuredClone((await send({type:'state'})).settings);
  assert.equal((await send({type:'warningAction', action:'mute'}, {...page, frameId:1})).ok, false);
  assert.equal((await send({type:'warningAction', action:'mute'}, {...page, url:'https://other.test/'})).ok, false);
  assert.equal((await send({type:'warningAction', action:'clear'}, page)).ok, false);
  const result = await send({type:'warningAction', action:'mute'}, current); assert.equal(result.ok, true, result.error);
  const spa = {...current, tab:{...current.tab,url:new URL('/spa',current.url).href}};
  assert.equal((await send({type:'warningAction',action:'mute',url:spa.tab.url},spa)).ok,true);
  assert.equal((await send({type:'warningAction',action:'mute',url:'https://public.test/forged'},spa)).ok,false);
  assert.equal((await send({type:'page'}, current)).warning.muted, true);
  assert.equal((await send({type:'page'}, {...page, tab:{id:2,url:page.url}})).warning.muted, false);
  assert.equal(session.warningDismissals[1][0].url, current.url);
  assert.match(session.fingerprintSessionKey,/^[a-f0-9]{64}$/);
  const first = await send({type:'page'},current), second = await send({type:'page'},{...current,url:'https://other.test/',tab:{id:2,url:'https://other.test/'}});
  assert.notEqual(first.sessionSeed,second.sessionSeed);
  assert.equal(JSON.stringify(first).includes(session.fingerprintSessionKey),false);
  assert.deepEqual((await send({type:'state'})).settings, before);
});

test('ordinary navigation and unrelated settings do not rebuild identical DNR rules',async()=>{
  await send({type:'patch',path:'enabled',value:true});
  const before=ruleUpdates;
  await send({type:'patch',path:'copy.opacity',value:42});
  chrome.tabs.onUpdated.listeners[0](1,{url:'https://new.test/another'});
  await send({type:'state'});assert.equal(ruleUpdates,before);
});
test('Referer is a site rule and releases the previous global override',async()=>{
  await chrome.privacy.websites.referrersEnabled.set({value:false});
  await send({type:'patch',path:'privacy.referer',value:true});
  const result=await send({type:'state'});assert.equal(result.privacyState.referer.scope,'site');assert.equal(chrome.privacy.websites.referrersEnabled.value,true);
  assert.ok(rules.some(rule=>rule.action.requestHeaders?.some(header=>header.header === 'referer' && header.operation === 'remove')));
});
test('worker policy storage uses document identity or HMAC and never retains navigation paths or queries',async()=>{
  const callback=chrome.webRequest.onHeadersReceived.listeners[0];
  callback({tabId:1,frameId:0,documentId:'audit-document',statusCode:200,url:'https://new.test/private?token=SECRET',responseHeaders:[]});
  for(let i=0;i<100 && !session.workerPolicies?.['1:0'];i++)await new Promise(resolve=>setTimeout(resolve,2));
  assert.equal(session.workerPolicies['1:0'].documentId,'audit-document');assert.doesNotMatch(JSON.stringify(session.workerPolicies),/private|SECRET/);
  callback({tabId:1,frameId:1,statusCode:200,url:'https://frame.test/private?token=SECRET',responseHeaders:[]});
  for(let i=0;i<100 && !session.workerPolicies?.['1:1'];i++)await new Promise(resolve=>setTimeout(resolve,2));
  assert.match(session.workerPolicies['1:1'].digest,/^[a-f0-9]{64}$/);assert.doesNotMatch(JSON.stringify(session.workerPolicies),/private|SECRET|frame.test/);
});
test('a document cannot attribute statistics to a host its tab never showed',async()=>{
  await send({type:'clearStats'});
  await send({type:'stats',host:'victim.test',counts:{ads:5}},page);
  const sites=(await send({type:'state'})).stats.sites;
  assert.equal(sites['victim.test'],undefined); assert.equal(sites[new URL(page.tab.url).hostname].counts.ads,5);
});
test('statistics stay within 300 hosts and twenty operations per category',async()=>{
  await send({type:'clearStats'});
  for(let i=0;i<310;i++){visit(1,`host${i}.test`);assert.equal((await send({type:'stats',host:`host${i}.test`,counts:{device:1}},page)).ok,true);}
  const result=await send({type:'state'});assert.equal(Object.keys(result.stats.sites).length,300);assert.ok(JSON.stringify(result.stats).length<2000000);
});

test('bundled lists are switched with their modules', async () => {
  await send({ type: 'patch', path: 'enabled', value: true });
  await send({ type: 'merge', patch: { ads: { enabled: true }, privacy: { enabled: true } } });
  assert.deepEqual([...enabledSets].sort(), ['easylist', 'easyprivacy']);
  await send({ type: 'patch', path: 'privacy.lists', value: false });
  assert.deepEqual([...enabledSets], ['easylist']);
  await send({ type: 'patch', path: 'enabled', value: false });
  assert.deepEqual([...enabledSets], []);
  await send({ type: 'patch', path: 'enabled', value: true });
});
test('a failed automatic HTTPS upgrade falls back to HTTP once per host', async () => {
  await send({ type: 'patch', path: 'threat.httpsUpgrade', value: true });
  const upgrade = () => chrome.webRequest.onBeforeRedirect.listeners[0]({ tabId: 2, type: 'main_frame', requestId: 'r1', url: 'http://legacy.test/page', redirectUrl: 'https://legacy.test/page' });
  const fail = error => chrome.webNavigation.onErrorOccurred.listeners[0]({ tabId: 2, frameId: 0, url: 'https://legacy.test/page', error });
  tabs[1].url = 'https://legacy.test/page';
  upgrade(); fail('net::ERR_ABORTED');
  upgrade(); fail('net::ERR_NAME_NOT_RESOLVED');
  await send({ type: 'state' }); assert.equal(navigations.length, 0);
  assert.ok(!rules.find(r => r.action.type === 'upgradeScheme').condition.excludedRequestDomains?.includes('legacy.test'));
  upgrade(); fail('net::ERR_CONNECTION_REFUSED');
  await send({ type: 'state' });
  assert.deepEqual(navigations, [[2, 'http://legacy.test/page']]);
  assert.ok(rules.find(r => r.action.type === 'upgradeScheme').condition.excludedRequestDomains.includes('legacy.test'));
  // A site that itself redirects to broken HTTPS must not loop.
  upgrade(); fail('net::ERR_CERT_DATE_INVALID');
  await send({ type: 'state' }); assert.equal(navigations.length, 1);
});
test('an HTTPS fallback never overrides a navigation the user started meanwhile', async () => {
  tabs[1].url = 'https://elsewhere.test/';
  chrome.webRequest.onBeforeRedirect.listeners[0]({ tabId: 2, type: 'main_frame', requestId: 'r2', url: 'http://old.test/', redirectUrl: 'https://old.test/' });
  chrome.webNavigation.onErrorOccurred.listeners[0]({ tabId: 2, frameId: 0, url: 'https://old.test/', error: 'net::ERR_SSL_PROTOCOL_ERROR' });
  const before = navigations.length; await send({ type: 'state' });
  assert.equal(navigations.length, before);
  assert.ok(rules.find(r => r.action.type === 'upgradeScheme').condition.excludedRequestDomains.includes('old.test'));
});
