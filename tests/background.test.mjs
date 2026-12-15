// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { test } from 'node:test';
import assert from 'node:assert/strict';
const event = () => ({ listeners: [], addListener(fn) { this.listeners.push(fn); } });
const local = {}, session = { httpOnly: ['legacy.test'] }, tabs = [{ id: 1, url: 'https://public.test/' }, { id: 2, url: 'https://other.test/' }];
let rules = [],ruleUpdates=0;const enabledSets=new Set(),navigations=[];
const storage = data => ({ async get(keys) { return Object.fromEntries(keys.map(k => [k, structuredClone(data[k])])); }, async set(values) { Object.assign(data, structuredClone(values)); }, async remove(key) { delete data[key]; }, async setAccessLevel() {} });
const policy = defaultValue => ({ value: defaultValue, level: 'controllable_by_this_extension', async get() { return { value: this.value, levelOfControl: this.level }; }, async set({ value }) { this.value = value; this.level = 'controlled_by_this_extension'; }, async clear() { if (this.level === 'controlled_by_this_extension') { this.value = defaultValue; this.level = 'controllable_by_this_extension'; } } });
// `rules`: what filters requests (early-settings response headers are listed apart).
let sessionRules = [], dynamicRules = [];
const join = () => { rules = [...sessionRules, ...dynamicRules].filter(rule => !rule.action.responseHeaders); };
globalThis.chrome = {
  storage: { local: storage(local), session: storage(session) },
  runtime: { id: 'test', getURL: path => `chrome-extension://test/${path}`, onMessage: event(), onInstalled: event() },
  tabs: { async query() { return tabs; }, async get(id) { const tab = tabs.find(t => t.id === id); if (!tab) throw new Error('closed'); return tab; }, async sendMessage() {}, async update(id, { url }) { navigations.push([id, url]); }, onUpdated: event(), onRemoved: event(), onActivated: event() },
  action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
  privacy: { network: { webRTCIPHandlingPolicy: policy('default'), networkPredictionEnabled: policy(true) }, websites: { referrersEnabled: policy(true), hyperlinkAuditingEnabled: policy(true), topicsEnabled: policy(true), fledgeEnabled: policy(true), adMeasurementEnabled: policy(true) } },
  declarativeNetRequest: { async getSessionRules() { return sessionRules; }, async updateSessionRules({ addRules }) { sessionRules = addRules; join();ruleUpdates++; }, async getDynamicRules() { return dynamicRules; }, async updateDynamicRules({ addRules }) { dynamicRules = addRules; join(); }, async getEnabledRulesets() { return [...enabledSets]; }, async updateEnabledRulesets({ enableRulesetIds = [], disableRulesetIds = [] }) { for (const id of enableRulesetIds) enabledSets.add(id); for (const id of disableRulesetIds) enabledSets.delete(id); }, onRuleMatchedDebug: event() },
  webRequest:{onBeforeRedirect:event(),onHeadersReceived:event(),onResponseStarted:event()},
  webNavigation: { onCommitted: event(), onErrorOccurred: event(), onBeforeNavigate: event() }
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
  await send({ type: 'patch', path: 'statistics', value: true });
  await send({ type: 'patch', path: 'enabled', value: false });
  visit(1, 'original.test');
  await send({ type: 'stats', host: 'original.test', counts: { device: 4, focus: 2, invalid: 500 } }, page);
  const { stats } = await send({ type: 'state' });
  assert.deepEqual(stats.sites['original.test'].counts, { device: 4, focus: 2 });
  await send({ type: 'clearStats' });
  assert.deepEqual((await send({ type: 'state' })).stats.sites, {});
});
test('operation breakdown rejects inflated counts and unsafe keys while accepting old batches', async () => {
  await send({ type: 'patch', path: 'statistics', value: true });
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
  await send({ type: 'patch', path: 'statistics', value: true });
  await send({type:'clearStats'});
  await send({type:'stats',host:'victim.test',counts:{ads:5}},page);
  const sites=(await send({type:'state'})).stats.sites;
  assert.equal(sites['victim.test'],undefined); assert.equal(sites[new URL(page.tab.url).hostname].counts.ads,5);
});
test('statistics stay within 300 hosts and twenty operations per category',async()=>{
  await send({ type: 'patch', path: 'statistics', value: true });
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
test('HTTPS failures never reopen HTTP or create host exceptions', async () => {
  await send({ type: 'patch', path: 'threat.httpsUpgrade', value: true });
  const before = navigations.length;
  for (const error of ['ERR_CERT_DATE_INVALID', 'ERR_CERT_COMMON_NAME_INVALID', 'ERR_CERT_AUTHORITY_INVALID', 'ERR_SSL_PROTOCOL_ERROR', 'ERR_CONNECTION_REFUSED', 'ERR_CONNECTION_RESET', 'ERR_NAME_NOT_RESOLVED', 'ERR_ABORTED']) {
    tabs[1].url = 'https://legacy.test/page';
    chrome.webRequest.onBeforeRedirect.listeners[0]({ tabId: 2, type: 'main_frame', requestId: error, url: 'http://legacy.test/page', redirectUrl: tabs[1].url });
    for (const listener of chrome.webNavigation.onErrorOccurred.listeners) listener({ tabId: 2, frameId: 0, url: tabs[1].url, error: `net::${error}` });
    await send({ type: 'state' });
    assert.equal(navigations.length, before, error);
    assert.ok(!rules.find(r => r.action.type === 'upgradeScheme').condition.excludedRequestDomains?.includes('legacy.test'), error);
  }
  assert.equal(session.httpOnly, undefined);
});

test('browser advertising features are switched off together and released again', async () => {
  const w = chrome.privacy.websites;
  await send({ type: 'patch', path: 'privacy.adApis', value: true });
  assert.deepEqual([w.topicsEnabled.value, w.fledgeEnabled.value, w.adMeasurementEnabled.value], [false, false, false]);
  const { privacyState } = await send({ type: 'state' });
  assert.equal(privacyState.topics.level, 'controlled_by_this_extension');
  await send({ type: 'patch', path: 'privacy.adApis', value: false });
  assert.deepEqual([w.topicsEnabled.value, w.fledgeEnabled.value, w.adMeasurementEnabled.value], [true, true, true]);
});
test('a navigation to a redirect page is sent to its destination, unless paused or switched off', async () => {
  const before = navigations.length;
  const go = (tabId, url) => chrome.webNavigation.onBeforeNavigate.listeners.forEach(listener => listener({ tabId, frameId: 0, url }));
  await send({ type: 'merge', patch: { enabled: true, privacy: { enabled: true, unwrapLinks: true } } });
  go(1, 'https://www.google.com/url?q=https%3A%2F%2Fdest.test%2Fa');
  await send({ type: 'state' });
  assert.deepEqual(navigations.at(-1), [1, 'https://dest.test/a']);
  go(1, 'https://www.google.com/search?q=https://dest.test/');
  await send({ type: 'state' }); assert.equal(navigations.length, before + 1, 'not a redirect page');
  await send({ type: 'patch', path: 'privacy.unwrapLinks', value: false });
  go(1, 'https://vk.com/away.php?to=https%3A%2F%2Fdest.test%2Fb');
  await send({ type: 'state' }); assert.equal(navigations.length, before + 1, 'switched off');
  await send({ type: 'patch', path: 'privacy.unwrapLinks', value: true });
  await send({ type: 'pause', tabId: 1, value: true });
  go(1, 'https://vk.com/away.php?to=https%3A%2F%2Fdest.test%2Fc');
  await send({ type: 'state' }); assert.equal(navigations.length, before + 1, 'paused tab');
  await send({ type: 'pause', tabId: 1, value: false });
});

test('statistics are off by default, record nothing and are deleted when switched off', async () => {
  await send({ type: 'patch', path: 'statistics', value: false });
  visit(1, 'quiet.test');
  await send({ type: 'stats', host: 'quiet.test', counts: { ads: 3 } }, { ...page, tab: { ...tabs[0], url: 'https://quiet.test/' } });
  assert.equal((await send({ type: 'state' })).stats.sites['quiet.test'], undefined);
  await send({ type: 'patch', path: 'statistics', value: true });
  await send({ type: 'stats', host: 'quiet.test', counts: { ads: 3 } }, { ...page, tab: { ...tabs[0], url: 'https://quiet.test/' } });
  assert.equal((await send({ type: 'state' })).stats.sites['quiet.test'].counts.ads, 3);
  await send({ type: 'patch', path: 'statistics', value: false });
  assert.deepEqual((await send({ type: 'state' })).stats.sites, {});
});
test('a warning hidden for a site stays hidden for that host in every tab until the session ends', async () => {
  await send({ type: 'merge', patch: { enabled: true, enhanced: { enabled: true, warnings: true, warnDomains: ['watched.test'] } } });
  const tab = { id: 4, url: 'https://watched.test/a' }; tabs.push(tab);
  const sender = { id: 'test', url: tab.url, tab, frameId: 0 };
  assert.deepEqual((await send({ type: 'page' }, sender)).notice, { text: '' });
  assert.equal((await send({ type: 'warningAction', action: 'muteSite', url: tab.url }, sender)).warning.muted, true);
  const other = { id: 'test', url: 'https://watched.test/b', tab: { id: 5, url: 'https://watched.test/b' }, frameId: 0 };
  assert.equal((await send({ type: 'page' }, other)).warning.muted, true);
  assert.equal((await send({ type: 'page' }, { ...sender, frameId: 1 })).notice, null, 'frames never show the banner');
  await send({ type: 'merge', patch: { enhanced: { allowDomains: ['watched.test'] } } });
  assert.equal((await send({ type: 'page' }, sender)).notice, null, 'allowed sites are never warned about');
  await send({ type: 'merge', patch: { enhanced: { enabled: false, warnDomains: [], allowDomains: [] } } });
  tabs.pop();
});
test('the With VPN mode forces strict WebRTC and disables prediction, and releases them', async () => {
  const n = chrome.privacy.network;
  await send({ type: 'merge', patch: { enabled: true, webrtc: { enabled: false }, privacy: { prediction: false }, enhanced: { enabled: true, vpn: true } } });
  assert.equal(n.webRTCIPHandlingPolicy.value, 'disable_non_proxied_udp'); assert.equal(n.networkPredictionEnabled.value, false);
  await send({ type: 'patch', path: 'enhanced.vpn', value: false });
  assert.equal(n.webRTCIPHandlingPolicy.value, 'default'); assert.equal(n.networkPredictionEnabled.value, true);
  await send({ type: 'patch', path: 'enhanced.enabled', value: false });
});
test('pages of an excepted site receive their module switched off; other sites and modules are unaffected', async () => {
  await send({ type: 'merge', patch: { enabled: true, device: { enabled: true, exceptions: ['vk.ru'] }, egress: { enabled: true, exceptions: ['vk.ru'] } } });
  const tab = { id: 7, url: 'https://vk.ru/feed' }; tabs.push(tab);
  const page = await send({ type: 'page' }, { id: 'test', url: tab.url, tab, frameId: 0 });
  assert.equal(page.settings.device.enabled, false); assert.equal(page.settings.egress.enabled, false); assert.equal(page.active, true);
  const frame = await send({ type: 'page' }, { id: 'test', url: 'https://widget.test/x', tab, frameId: 3 });
  assert.equal(frame.settings.device.enabled, false, 'frames follow the top-level site');
  const other = { id: 8, url: 'https://other.test/' }; tabs.push(other);
  assert.equal((await send({ type: 'page' }, { id: 'test', url: other.url, tab: other, frameId: 0 })).settings.device.enabled, true);
  assert.deepEqual((await send({ type: 'state', tabId: 7 })).tab.modulesOff, ['egress', 'device']);
  assert.equal((await send({ type: 'state' })).settings.device.enabled, true, 'stored settings keep the module on');
  await send({ type: 'egress', entries: [{ kind: 'fetch', host: 'collector.test', fields: ['password'] }] }, { id: 'test', url: tab.url, tab, frameId: 0, documentId: 'doc-7' });
  assert.deepEqual((await send({ type: 'state', tabId: 7 })).tab.egress, [], 'no egress records on an excepted site');
  await send({ type: 'patch', path: 'egress.exceptions', value: [] });
  await send({ type: 'egress', entries: [{ kind: 'fetch', host: 'collector.test', fields: ['password'] }] }, { id: 'test', url: tab.url, tab, frameId: 0, documentId: 'doc-7' });
  assert.equal((await send({ type: 'state', tabId: 7 })).tab.egress.length, 1, 'recorded again once the exception is removed');
  await send({ type: 'merge', patch: { device: { enabled: false, exceptions: [] }, egress: { enabled: false, exceptions: [] } } });
  tabs.splice(tabs.indexOf(tab), 1); tabs.splice(tabs.indexOf(other), 1);
});
test('a host name that answers a public page from a local address is blocked for later requests', async () => {
  const tab = { id: 31, url: 'https://news.test/', active: true, windowId: 1 }; tabs.push(tab);
  const started = chrome.webRequest.onResponseStarted.listeners[0];
  const local = { tabId: 31, type: 'xmlhttprequest', url: 'http://router.rebind.test:8080/api', initiator: 'https://news.test', ip: '192.168.1.1' };
  await send({ type: 'merge', patch: { network: { enabled: true } } });
  started({ tabId: 31, type: 'main_frame', url: tab.url, ip: '10.0.0.5' }); started(local);
  await send({ type: 'state' });
  assert.ok(!rules.some(r => r.condition.requestDomains?.includes('router.rebind.test')), 'a page that is itself local may use local names');
  started({ tabId: 31, type: 'main_frame', url: tab.url, ip: '203.0.113.7' });
  started({ ...local, ip: '203.0.113.9', url: 'https://cdn.test/a.js' }); started(local);
  await send({ type: 'state' });
  const rule = rules.find(r => r.condition.requestDomains?.includes('router.rebind.test'));
  assert.equal(rule?.action.type, 'block'); assert.ok(!rule.condition.requestDomains.includes('cdn.test'));
  assert.ok(rule.condition.excludedInitiatorDomains.includes('router.rebind.test'), 'pages on that name still work');
  assert.ok((await send({ type: 'state', tabId: 31 })).tab.gaps.includes('localName.reached'), 'the popup says the first request got through');
  await send({ type: 'merge', patch: { network: { names: false } } });
  assert.ok(!rules.some(r => r.condition.requestDomains?.includes('router.rebind.test')), 'own switch');
  await send({ type: 'merge', patch: { network: { enabled: false, names: true } } });
  tabs.splice(tabs.indexOf(tab), 1);
});
