// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { DEFAULTS, CATEGORIES, AD_SELECTORS, RULESETS, enabledRulesets, enhancedWarning, vpnMode, clone, loadSettings, patchSettings, validate, merge, matchesHost, localKind, buildRules, buildEarlyRules, reachedLocalName, threatReasons, siteSettings, siteModulesOff } from './core.mjs';
import { workerPolicy } from './worker-policy.mjs';
import { pageKey, warningPolicy, dismissWarning } from './warning-state.mjs';
import {recordEgress,egressView,sensitiveDestination,pruneEgress} from './egress-store.mjs';

let settings = clone(DEFAULTS), paused = {}, redirects = {}, tabStats = {}, stats = { sites: {} }, privacyState = {}, categories = {};
let lastError = '';
let workerPolicies = {}, sharedWorkers = {}, cspCondition = true, coverageGaps = {}, localNames = [];
// Address the top document of each tab was received from (webRequest), in memory only.
const topAddresses = new Map();
const GAP_CONTEXTS = ['worker', 'sharedWorker', 'serviceWorker', 'localName'], GAP_REASONS = ['csp', 'early', 'conflict', 'unsupported', 'reached'];
let warningDismissals = {}, fingerprintSessionKey;
// Hosts whose warnings the User hid for this browser session ("on this site").
let mutedSites = new Set();
const sessionSeeds = new Map();
const cosmeticSheets = new Map();
let egressReports = {};
const currentDocuments = new Map(), frameDocuments = new Map(), recentHosts = new Map();
let queue = Promise.resolve();
let rulesSignature = '';
let localTabIds = new Set();
let ruleLabels = {}, rulesetSignature = '';
// Static list rules use ids below this bound; exceptions (allow) use ids above.
const LIST_ALLOW_ID = 900000;
const RULESET_CATEGORY = { easylist: 'ads', easyprivacy: 'ads' };
// MV3 suspends the worker after ~30 s idle. Per-document state that must
// outlive a restart (inserted CSS to remove later, committed document ids)
// is mirrored into session storage.
let documentStateTimer = null;
function saveDocumentState() {
  if (documentStateTimer) return;
  documentStateTimer = setTimeout(() => {
    documentStateTimer = null;
    while (frameDocuments.size > 4000) frameDocuments.delete(frameDocuments.keys().next().value);
    chrome.storage.session.set({ documentState: { cosmetic: [...cosmeticSheets], current: [...currentDocuments], frames: [...frameDocuments] } }).catch(() => {});
  }, 250);
}
function restoreDocumentState(saved, tabs) {
  if (!saved || typeof saved !== 'object') return;
  const open = new Set(tabs.map(tab => String(tab.id)));
  const restore = (map, entries, valid, key = k => k) => {
    if (!Array.isArray(entries)) return;
    for (const entry of entries.slice(-4000)) {
      if (!Array.isArray(entry) || entry.length !== 2 || !open.has(String(entry[0]).split(':')[0]) || !valid(entry[1])) continue;
      const k = key(entry[0]); if (!map.has(k)) map.set(k, entry[1]);
    }
  };
  restore(cosmeticSheets, saved.cosmetic, v => v && typeof v === 'object' && typeof v.css === 'string' && v.css.length <= 1000000 && (v.documentId === undefined || typeof v.documentId === 'string'));
  restore(currentDocuments, saved.current, v => typeof v === 'string', Number);
  restore(frameDocuments, saved.frames, v => typeof v === 'string');
}
const serial = fn => { const result = queue.then(fn); queue = result.catch(() => {}); return result; };
const hostOf = url => { try { return new URL(url).hostname; } catch { return ''; } };
const usable = tab => /^https?:\/\//.test(tab?.url || '');
const privacyOptions = () => [
  // "With VPN" mode (Enhanced protection) forces the strictest WebRTC policy and disables prediction.
  ['webrtc', chrome.privacy?.network?.webRTCIPHandlingPolicy, settings.webrtc.enabled || vpnMode(settings), vpnMode(settings) ? 'disable_non_proxied_udp' : settings.webrtc.policy],
  ['hyperlinkAuditing', chrome.privacy?.websites?.hyperlinkAuditingEnabled, settings.privacy.hyperlinkAuditing, false],
  ['prediction', chrome.privacy?.network?.networkPredictionEnabled, settings.privacy.prediction || vpnMode(settings), false],
  // Advertising features of the browser itself (Privacy Sandbox), where present.
  ['topics', chrome.privacy?.websites?.topicsEnabled, settings.privacy.adApis, false],
  ['fledge', chrome.privacy?.websites?.fledgeEnabled, settings.privacy.adApis, false],
  ['adMeasurement', chrome.privacy?.websites?.adMeasurementEnabled, settings.privacy.adApis, false]
];
async function applyPrivacy() {
  for (const [key, api, enabled, value] of privacyOptions()) {
    if (!api) { privacyState[key] = { level: 'unavailable', error: 'API unavailable' }; continue; }
    let before;
    try {
      before = await api.get({});
      const controlled = before.levelOfControl === 'controllable_by_this_extension' || before.levelOfControl === 'controlled_by_this_extension';
      if (settings.enabled && enabled && controlled) { if(before.levelOfControl !== 'controlled_by_this_extension' || before.value !== value) await api.set({ value, scope: 'regular' }); }
      else if (before.levelOfControl === 'controlled_by_this_extension') await api.clear({ scope: 'regular' });
      const after = await api.get({});
      privacyState[key] = { level: after.levelOfControl, value: after.value, requested: settings.enabled && enabled };
    } catch (error) { privacyState[key] = { level: before?.levelOfControl || 'unavailable', value: before?.value, requested: settings.enabled && enabled, error: error.message }; }
  }
  const legacy = chrome.privacy?.websites?.referrersEnabled;
  if (legacy) {try {if((await legacy.get({})).levelOfControl === 'controlled_by_this_extension') await legacy.clear({scope:'regular'});} catch { /* Older global override is best-effort released. */ }}
  privacyState.referer={level:'controllable_by_this_extension',scope:'site',requested:settings.enabled && settings.privacy.referer,value:!(settings.enabled && settings.privacy.referer)};
}
async function applyRules() {
  const tabs = await chrome.tabs.query({});
  const localTabs = tabs.filter(t => localKind(hostOf(t.url))).map(t => t.id).sort((a,b)=>a-b);
  localTabIds = new Set(localTabs);
  await applyRulesets();
  const pausedTabs = Object.keys(paused).map(Number);
  const built = buildRules(settings, pausedTabs, localTabs, localNames);
  const early = condition => buildEarlyRules(settings, built.rules.length + 1, condition);
  const signature = JSON.stringify([built.rules, early(cspCondition)]); if(signature === rulesSignature) return;
  // Header rules are dynamic: they survive a browser restart, so the very first page
  // already gets spoofed headers and early settings. Paused tabs are lifted by a
  // session allowAllRequests rule. Everything else is per session.
  const isHeader = rule => rule.action.type === 'modifyHeaders';
  const api = chrome.declarativeNetRequest;
  const [previous, dynamic] = await Promise.all([api.getSessionRules(), api.getDynamicRules()]);
  const apply = async condition => {
    await api.updateSessionRules({ removeRuleIds: previous.map(r => r.id), addRules: built.rules.filter(rule => !isHeader(rule)) });
    await api.updateDynamicRules({ removeRuleIds: dynamic.map(r => r.id), addRules: [...built.rules.filter(isHeader), ...early(condition)] });
  };
  try { await apply(cspCondition); }
  catch (error) {
    if (!cspCondition) throw error;
    // Chrome before 128 has no response-header conditions: workers started by the
    // first script then stay native until the full configuration arrives.
    await apply(false);
    cspCondition = false;
  }
  categories = built.categories;
  ruleLabels = Object.fromEntries(built.rules.map(rule => [rule.id, built.labels?.[rule.id] || { modifyHeaders: 'request.headers', redirect: 'request.cleaned', upgradeScheme: 'request.upgraded' }[rule.action.type] || 'request.blocked']));
  rulesSignature=signature;
}
// Static filter lists (manifest rule_resources) are switched on and off here;
// pause and site exclusions still win through priority-1000 session allow rules.
async function applyRulesets() {
  const api = chrome.declarativeNetRequest;
  if (!api.updateEnabledRulesets || !api.getEnabledRulesets) return;
  const wanted = enabledRulesets(settings), signature = wanted.join();
  if (signature === rulesetSignature) return;
  const current = await api.getEnabledRulesets();
  const enableRulesetIds = wanted.filter(id => !current.includes(id));
  const disableRulesetIds = Object.keys(RULESETS).filter(id => current.includes(id) && !wanted.includes(id));
  if (enableRulesetIds.length || disableRulesetIds.length) await api.updateEnabledRulesets({ enableRulesetIds, disableRulesetIds });
  rulesetSignature = signature;
}
async function badge(tabId) {
  const total = Object.values(tabStats[tabId]?.counts || {}).reduce((a, b) => a + b, 0);
  try {
    await chrome.action.setBadgeBackgroundColor({ tabId, color: paused[tabId] ? '#68768c' : '#426fe8' });
    await chrome.action.setBadgeText({ tabId, text: paused[tabId] ? 'Ⅱ' : total ? String(Math.min(total, 9999)) : '' });
  } catch { /* The tab may have closed while the update was queued. */ }
}
async function broadcast(resetStats = false) {
  const tabs = await chrome.tabs.query({});
  await Promise.allSettled(tabs.filter(usable).map(t => chrome.tabs.sendMessage(t.id, { type: 'refresh', resetStats })));
  await Promise.allSettled(tabs.map(t => badge(t.id)));
}
const randomHex = () => [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2,'0')).join('');
const importSessionKey = hex => crypto.subtle.importKey('raw', Uint8Array.from(hex.match(/../g), b => parseInt(b,16)), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
const ready = (async () => {
  // Restricting storage is defence in depth; failure must not stop protection.
  await chrome.storage.local.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});
  // Discard legacy automatic HTTP exceptions; connection errors never grant
  // permission to downgrade a future navigation.
  await chrome.storage.session.remove('httpOnly');
  const [saved, session, tabs] = await Promise.all([chrome.storage.local.get(['settings', 'stats']), chrome.storage.session.get(['paused', 'redirects', 'tabStats', 'workerPolicies', 'sharedWorkers', 'warningDismissals', 'fingerprintSessionKey','egressReports','documentState','mutedSites','coverageGaps','localNames']), chrome.tabs.query({})]);
  restoreDocumentState(session.documentState, tabs);
  settings = loadSettings(saved.settings);
  if (session.coverageGaps && typeof session.coverageGaps === 'object') coverageGaps = session.coverageGaps;
  if (Array.isArray(session.localNames)) localNames = session.localNames.filter(name => typeof name === 'string' && name.length <= 253).slice(-200);
  if (Array.isArray(session.mutedSites)) mutedSites = new Set(session.mutedSites.filter(host => typeof host === 'string' && host.length <= 253).slice(-500));
  stats = saved.stats?.sites && typeof saved.stats.sites === 'object' ? saved.stats : { sites: {} };
  boundStats();
  // Statistics are kept only while the User has switched them on; data from
  // earlier versions or from before switching off is deleted.
  if (!settings.statistics && Object.keys(stats.sites).length) { stats = { sites: {} }; await chrome.storage.local.set({ stats }); }
  paused = session.paused || {}; redirects = session.redirects || {}; tabStats = session.tabStats || {};
  egressReports = session.egressReports && typeof session.egressReports === 'object' ? session.egressReports : {};
  for (const id of Object.keys(egressReports)) if (!tabs.some(tab=>tab.id === Number(id))) delete egressReports[id];
  pruneEgress(egressReports);
  workerPolicies = { ...(session.workerPolicies || {}), ...workerPolicies }; sharedWorkers = session.sharedWorkers || {};
  const key = typeof session.fingerprintSessionKey === 'string' && /^[a-f0-9]{64}$/.test(session.fingerprintSessionKey) ? session.fingerprintSessionKey : randomHex();
  fingerprintSessionKey = await importSessionKey(key);
  for(const [id,entry] of Object.entries(workerPolicies)) {
    if(!entry || typeof entry !== 'object') {delete workerPolicies[id];continue;}
    if(entry.url) workerPolicies[id]={digest:await policyDigest(entry.url),policy:entry.policy};
  }
  warningDismissals = Object.fromEntries(tabs.filter(tab => Array.isArray(session.warningDismissals?.[tab.id])).map(tab => [tab.id, session.warningDismissals[tab.id].slice(-50)]));
  for (const id of Object.keys(paused)) if (!tabs.some(t => t.id === Number(id) && pageKey(t.url) === pageKey(paused[id]))) delete paused[id];
  await chrome.storage.session.set({ paused, warningDismissals, fingerprintSessionKey:key,workerPolicies,egressReports });
  await applyRules(); await applyPrivacy();
})().catch(async error => {
  // Degraded start: storage or a browser API failed. Keep working with the
  // settings loaded so far (defaults at worst) instead of failing every page.
  lastError = error.message;
  try { if (!fingerprintSessionKey) fingerprintSessionKey = await importSessionKey(randomHex()); } catch { /* WebCrypto is required by MV3. */ }
  await applyRules().catch(() => {}); await applyPrivacy().catch(() => {});
});

async function saveSettings(next, changeFingerprintActivation = false) {
  // Parameter edits and activation are separate commands. A profile merge or
  // normalization must never turn this module off as a side effect.
  if (!changeFingerprintActivation) next.fingerprint.enabled = settings.fingerprint.enabled;
  const previous = settings;
  settings = next;
  try {
    await applyRules(); await applyPrivacy();
    await chrome.storage.local.set({ settings });
    if (previous.statistics && !settings.statistics) { clearTimeout(statsTimer); statsTimer = null; dirtyBadges.clear(); stats = { sites: {} }; tabStats = {}; await Promise.all([chrome.storage.local.set({ stats }), chrome.storage.session.set({ tabStats })]); }
    lastError = '';
  } catch (error) {
    settings = previous;
    await applyRules().catch(() => {}); await applyPrivacy();
    lastError = error.message;
    throw error;
  }
  await broadcast();
  return settings;
}
async function pageState(sender) {
  const tab = sender.tab;
  const topURL = tab?.url || sender.url || '', host = hostOf(topURL);
  const active = !!tab && settings.enabled && !paused[tab.id] && !matchesHost(host, settings.excluded);
  // Expose only a domain-specific result, never the shared session key. Pages on
  // unrelated hosts must not receive a common session identifier.
  if (!sessionSeeds.has(host)) {
    const digest = await crypto.subtle.sign('HMAC', fingerprintSessionKey, new TextEncoder().encode(host));
    if (sessionSeeds.size >= 1000) sessionSeeds.delete(sessionSeeds.keys().next().value);
    sessionSeeds.set(host, new DataView(digest).getUint32(0));
  }
  const sessionSeed = sessionSeeds.get(host);
  // Modules excepted for this top-level site are off in all of its frames.
  const site = siteSettings(settings, host);
  const policy = workerPolicies[`${tab?.id}:${sender.frameId}`];
  const policyMatches = policy && (policy.documentId && sender.documentId ? policy.documentId === sender.documentId : policy.digest === await policyDigest(sender.url || ''));
  const egressAlert = site.egress.enabled && site.egress.warnings ? egressView(egressReports,tab?.id).find(record=>record.sourceHost === host && sensitiveDestination(record,host,site.egress.trusted)) : null;
  return {
    settings: site, active, host, workerPolicy: policyMatches ? policy.policy : { known: false, allowed: false }, reasons: active && sender.frameId === 0 ? threatReasons(topURL, site.threat, redirects[tab.id]) : [],
    selectors: active && site.ads.enabled && site.ads.cosmetic ? [...AD_SELECTORS, ...site.ads.selectors] : [],
    top: sender.frameId === 0, sessionSeed, warning: mutedSites.has(host) ? { muted: true, hideUntil: 0 } : warningPolicy(warningDismissals, tab?.id, topURL), egressAlert,
    notice: active && sender.frameId === 0 && enhancedWarning(host, site) ? { text: settings.enhanced.warnText } : null
  };
}
async function policyDigest(url) {
  const digest = await crypto.subtle.sign('HMAC',fingerprintSessionKey,new TextEncoder().encode(`document:${url.split('#')[0]}`));
  return [...new Uint8Array(digest)].map(byte=>byte.toString(16).padStart(2,'0')).join('');
}
async function record(tabId, host, counts, detail = {}) {
  if (!settings.statistics || !host || !Number.isInteger(tabId) || tabId < 0) return;
  if (!Object.hasOwn(stats.sites, host)) Object.defineProperty(stats.sites, host, { value: { counts: {}, updated: 0 }, writable: true, enumerable: true, configurable: true });
  const site = stats.sites[host];
  if (!tabStats[tabId]) tabStats[tabId] = { host, counts: {} };
  for (const category of CATEGORIES) {
    const n = counts[category];
    if (!Number.isInteger(n) || n < 1 || n > 10000) continue;
    site.counts[category] = Math.min(Number.MAX_SAFE_INTEGER,(site.counts[category] || 0) + n);
    tabStats[tabId].counts[category] = Math.min(Number.MAX_SAFE_INTEGER,(tabStats[tabId].counts[category] || 0) + n);
    const operations = detail[category];
    if (!operations || typeof operations !== 'object' || Array.isArray(operations)) continue;
    const stored = (site.breakdown ||= {})[category] ||= {};
    let remaining = n;
    for (const [key, count] of Object.entries(operations).slice(0, 100)) {
      if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(key) || ['__proto__', 'constructor', 'prototype'].includes(key) || !Number.isInteger(count) || count < 1 || count > remaining) continue;
      if (Object.keys(stored).length >= 20 && !Object.hasOwn(stored, key)) continue;
      stored[key] = Math.min(Number.MAX_SAFE_INTEGER,(Object.hasOwn(stored, key) ? stored[key] : 0) + count); remaining -= count;
    }
  }
  site.updated = Date.now();
  const hosts = Object.keys(stats.sites);
  if (hosts.length > 300) for (const old of hosts.sort((a, b) => stats.sites[a].updated - stats.sites[b].updated).slice(0, hosts.length - 300)) delete stats.sites[old];
  // Counting is in memory; storage and badge writes are coalesced. A page with
  // a hundred blocked requests no longer causes a hundred full-stats writes.
  dirtyBadges.add(tabId);
  scheduleStats();
}
const dirtyBadges = new Set();
let statsTimer = null, statsWrite = Promise.resolve();
function scheduleStats(delay = 1000) {
  if (statsTimer) return;
  statsTimer = setTimeout(() => { statsTimer = null; statsWrite = persistStats(); }, delay);
}
async function persistStats() {
  clearTimeout(statsTimer); statsTimer = null;
  if (JSON.stringify(stats).length > 2000000) for (const old of Object.keys(stats.sites).sort((a,b)=>stats.sites[a].updated-stats.sites[b].updated).slice(0,75)) delete stats.sites[old];
  const tabsToBadge = [...dirtyBadges]; dirtyBadges.clear();
  await Promise.allSettled([chrome.storage.local.set({ stats }), chrome.storage.session.set({ tabStats }), ...tabsToBadge.map(badge)]);
}
function boundStats() {
  const sites={};
  for(const [host,site] of Object.entries(stats.sites).filter(([host,site])=>host.length<=253 && site && typeof site === 'object' && site.updated>Date.now()-30*86400000).sort((a,b)=>b[1].updated-a[1].updated).slice(0,300)) {
    const counts={},breakdown={};
    for(const category of CATEGORIES) {
      const count=site.counts?.[category];if(!Number.isFinite(count) || count<0)continue;counts[category]=Math.min(Number.MAX_SAFE_INTEGER,count);
      const detail=site.breakdown?.[category];if(!detail || typeof detail !== 'object')continue;
      breakdown[category]=Object.fromEntries(Object.entries(detail).filter(([key,value])=>/^[a-zA-Z0-9_.-]{1,64}$/.test(key) && !['__proto__','constructor','prototype'].includes(key) && Number.isFinite(value) && value>0).sort((a,b)=>b[1]-a[1]).slice(0,20));
    }
    Object.defineProperty(sites,host,{value:{counts,breakdown,updated:site.updated},enumerable:true,configurable:true,writable:true});
  }
  stats={sites};
}
function requireUI(sender) {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL('ui/'))) throw new Error('Extension UI required');
}
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  serial(async () => {
    await ready;
    if (sender.id !== chrome.runtime.id) throw new Error('Invalid sender');
    if (message.type === 'page') return pageState(sender);
    if (message.type === 'coverage') {
      // Contexts that run without protection on the current page of the tab (popup note).
      if (!sender.tab || !GAP_CONTEXTS.includes(message.context) || !GAP_REASONS.includes(message.reason)) throw new Error('Invalid coverage report');
      const tab = await chrome.tabs.get(sender.tab.id).catch(() => null);
      if (!usable(tab)) return {};
      const entry = coverageGaps[tab.id] ||= [];
      const key = `${message.context}.${message.reason}`;
      if (!entry.includes(key) && entry.length < 10) { entry.push(key); await chrome.storage.session.set({ coverageGaps }); }
      return {};
    }
    if (message.type === 'egress') {
      if (!sender.tab || !Array.isArray(message.entries)) throw new Error('Document required');
      const tab = await chrome.tabs.get(sender.tab.id).catch(()=>null);
      if (!usable(tab) || !settings.enabled || !settings.egress.enabled || paused[tab.id] || matchesHost(hostOf(tab.url),[...settings.excluded,...settings.egress.exceptions])) return {};
      if (hostOf(tab.url) !== hostOf(sender.tab.url)) return {};
      const expected = frameDocuments.get(`${tab.id}:${sender.frameId}`);
      if (expected && sender.documentId && expected !== sender.documentId) return {};
      let alert = false;
      for (const entry of message.entries.slice(0,50)) {
        const record = recordEgress(egressReports,tab.id,currentDocuments.get(tab.id) || egressReports[tab.id]?.documentId || (sender.frameId === 0 ? sender.documentId : 'current'),hostOf(tab.url),entry);
        if (record && sensitiveDestination(record,hostOf(tab.url),settings.egress.trusted)) alert=true;
      }
      await chrome.storage.session.set({egressReports});
      if (alert && settings.egress.warnings) await chrome.tabs.sendMessage(tab.id,{type:'refresh'}).catch(()=>{});
      return {};
    }
    if (message.type === 'cosmetics') {
      if (!sender.tab || !Number.isInteger(sender.frameId)) throw new Error('Document required');
      const active = settings.enabled && !paused[sender.tab.id] && !matchesHost(hostOf(sender.tab.url),[...settings.excluded,...settings.ads.exceptions]) && settings.ads.enabled && settings.ads.cosmetic;
      const allowed = new Set(active ? [...AD_SELECTORS,...settings.ads.selectors] : []);
      const selectors = Array.isArray(message.selectors) ? message.selectors.filter(selector=>allowed.has(selector) && !/[{}]/.test(selector)) : [];
      const css = selectors.map(selector=>`${selector} { display: none !important; }`).join('\n');
      const key = `${sender.tab.id}:${sender.frameId}`, previous = cosmeticSheets.get(key);
      const target = sender.documentId ? {tabId:sender.tab.id,documentIds:[sender.documentId]} : {tabId:sender.tab.id,frameIds:[sender.frameId]};
      if (previous?.css === css && previous.documentId === sender.documentId) return {};
      if (previous?.css && previous.documentId === sender.documentId) await chrome.scripting.removeCSS({target,css:previous.css,origin:'USER'}).catch(()=>{});
      if (css) await chrome.scripting.insertCSS({target,css,origin:'USER'});
      cosmeticSheets.set(key,{css,documentId:sender.documentId}); saveDocumentState(); return {};
    }
    if (message.type === 'warningAction') {
      const requested = pageKey(message.url || sender.url), topURL = pageKey(sender.tab?.url);
      // MessageSender.url can retain the original document URL after pushState.
      // Check the frame origin and the isolated bridge's current URL separately.
      if (!sender.tab || sender.frameId !== 0 || !requested || requested !== topURL || !pageKey(sender.url) || new URL(sender.url).origin !== new URL(topURL).origin) throw new Error('Top-level document required');
      if (message.action === 'muteSite') {
        // Hide warnings for this host in every tab until the browser closes.
        const site = hostOf(sender.tab.url); mutedSites.delete(site); mutedSites.add(site);
        while (mutedSites.size > 500) mutedSites.delete(mutedSites.values().next().value);
        await chrome.storage.session.set({ mutedSites: [...mutedSites] });
        await broadcast();
        return { warning: { muted: true, hideUntil: 0 } };
      }
      const next = dismissWarning(warningDismissals, sender.tab.id, sender.tab.url, message.action);
      await chrome.storage.session.set({ warningDismissals:next }); warningDismissals = next;
      await chrome.tabs.sendMessage(sender.tab.id, { type:'refresh' }).catch(() => {});
      return { warning: mutedSites.has(hostOf(sender.tab.url)) ? { muted: true, hideUntil: 0 } : warningPolicy(warningDismissals, sender.tab.id, sender.tab.url) };
    }
    if (message.type === 'sharedWorker') {
      if (!sender.tab || typeof sender.url !== 'string') throw new Error('Document required');
      const original = new URL(message.original), candidate = new URL(message.candidate), origin = new URL(sender.url).origin;
      if (original.origin !== origin || !['http:', 'https:'].includes(original.protocol) || candidate.protocol !== 'blob:' || candidate.origin !== origin || !['classic', 'module'].includes(message.workerType)) throw new Error('Invalid worker origin');
      const key = await policyDigest(`${original.href}|${message.workerType}`);
      if (message.replace && sharedWorkers[key]?.url === message.replace) delete sharedWorkers[key];
      if (!sharedWorkers[key]) sharedWorkers[key] = { url: candidate.href, updated: Date.now() };
      const entries = Object.keys(sharedWorkers); if (entries.length > 512) for (const old of entries.sort((a, b) => sharedWorkers[a].updated - sharedWorkers[b].updated).slice(0, entries.length - 512)) delete sharedWorkers[old];
      await chrome.storage.session.set({ sharedWorkers });
      return { url: sharedWorkers[key].url };
    }
    if (message.type === 'stats') {
      // The isolated bridge only buffers events while protection is active.
      // A batch may arrive after a pause/disable/navigation; do not lose those
      // earlier events or attribute them to the newly navigated host.
      // Accept the reported host only if this tab really showed it recently;
      // a document cannot attribute statistics to an arbitrary site.
      const current = hostOf(sender.tab?.url), recent = recentHosts.get(sender.tab?.id) || [];
      const host = typeof message.host === 'string' && (message.host === current || recent.includes(message.host)) ? message.host : current;
      if (sender.tab) await record(sender.tab.id, host, message.counts || {}, message.breakdown || {});
      return {};
    }
    requireUI(sender);
    switch (message.type) {
      case 'state': {
        let tab = null;
        if (Number.isInteger(message.tabId)) tab = await chrome.tabs.get(message.tabId).catch(() => null);
        return { settings, stats, privacyState,networkCounters:chrome.runtime.getManifest?.().permissions.includes('declarativeNetRequestFeedback') === true,egress:egressView(egressReports), error: lastError, tab: tab ? { id: tab.id, url: usable(tab) ? tab.url : '', host: hostOf(tab.url), paused: !!paused[tab.id], excluded: matchesHost(hostOf(tab.url), settings.excluded), modulesOff: siteModulesOff(settings, hostOf(tab.url)), gaps: coverageGaps[tab.id] || [], counts: tabStats[tab.id]?.counts || {},egress:egressView(egressReports,tab.id) } : null };
      }
      case 'patch': return { settings: await saveSettings(patchSettings(settings, message.path, message.value), message.path === 'fingerprint.enabled' || message.path === 'fingerprint' && !!message.value && Object.hasOwn(message.value, 'enabled')) };
      case 'merge': return { settings: await saveSettings(validate(merge(settings, message.patch)), Object.hasOwn(message.patch?.fingerprint || {}, 'enabled')) };
      case 'reset': {
        if (!Object.hasOwn(DEFAULTS, message.module) || typeof DEFAULTS[message.module] !== 'object' || Array.isArray(DEFAULTS[message.module])) throw new Error('Invalid module');
        return { settings: await saveSettings(patchSettings(settings, message.module, clone(DEFAULTS[message.module])), message.module === 'fingerprint') };
      }
      case 'pause': {
        const tab = await chrome.tabs.get(message.tabId);
        if (!usable(tab)) throw new Error('This page cannot be paused');
        const old = paused[tab.id];
        if (message.value) paused[tab.id] = tab.url; else delete paused[tab.id];
        try { await applyRules(); await chrome.storage.session.set({ paused }); }
        catch (error) { if (old) paused[tab.id] = old; else delete paused[tab.id]; await applyRules(); throw error; }
        await broadcast(); return { paused: !!paused[tab.id] };
      }
      case 'exclude': {
        const tab = await chrome.tabs.get(message.tabId), host = hostOf(tab.url);
        if (!usable(tab) || !host || host.includes(':')) throw new Error('A domain is required');
        return { settings: await saveSettings(patchSettings(settings, 'excluded', [...new Set([...settings.excluded, host])])) };
      }
      case 'clearStats':
        stats = { sites: {} }; tabStats = {};
        await Promise.all([chrome.storage.local.set({ stats }), chrome.storage.session.set({ tabStats })]);
        await broadcast(true); return {};
      case 'clearEgress':
        if (Number.isInteger(message.tabId)) delete egressReports[message.tabId]; else egressReports={};
        await chrome.storage.session.set({egressReports}); await broadcast(); return {};
      case 'blockEgress': {
        const host = typeof message.host === 'string' ? message.host : '';
        return {settings:await saveSettings(patchSettings(settings,'egress.blocked',[...new Set([...settings.egress.blocked,host])]))};
      }
      default: throw new Error('Unknown message');
    }
  }).then(result => respond({ ok: true, ...result }), error => respond({ ok: false, error: error.message }));
  return true;
});
chrome.tabs.onUpdated.addListener((tabId, change) => {
  if (!change.url) return;
  serial(async () => {
    await ready;
    let changed=false;
    // A fragment-only change is the same document; any other address change
    // ends the pause as the specification requires.
    if (paused[tabId] && pageKey(paused[tabId]) !== pageKey(change.url)) { delete paused[tabId]; await chrome.storage.session.set({ paused });changed=true; }
    if(changed || localTabIds.has(tabId) !== !!localKind(hostOf(change.url))) await applyRules();
    await chrome.tabs.sendMessage(tabId,{type:'refresh'}).catch(()=>{});await badge(tabId);
  }).catch(error => { lastError = error.message; });
});
chrome.tabs.onRemoved.addListener(tabId => {
  serial(async () => {
    await ready; delete paused[tabId]; delete redirects[tabId]; delete tabStats[tabId]; delete coverageGaps[tabId]; topAddresses.delete(tabId); delete warningDismissals[tabId]; delete egressReports[tabId]; currentDocuments.delete(tabId);
    for (const key of Object.keys(workerPolicies)) if (key.startsWith(`${tabId}:`)) delete workerPolicies[key];
    for (const key of frameDocuments.keys()) if (key.startsWith(`${tabId}:`)) frameDocuments.delete(key);
    for (const key of cosmeticSheets.keys()) if (key.startsWith(`${tabId}:`)) cosmeticSheets.delete(key);
    recentHosts.delete(tabId); dirtyBadges.delete(tabId); unwrappedNavigations.delete(tabId); saveDocumentState();
    await chrome.storage.session.set({ paused, redirects, tabStats, workerPolicies, warningDismissals,egressReports }); await applyRules();
  }).catch(error => { lastError = error.message; });
});
const redirectChains = new Map();
chrome.webRequest?.onBeforeRedirect?.addListener(details=>{
  if(details.tabId<0 || details.type !== 'main_frame') return;
  const old=redirectChains.get(details.tabId), now=Date.now();
  const chain=old && old.id === details.requestId && now-old.updated<30000 ? old : {id:details.requestId,count:0,crossHost:0};
  chain.count=Math.min(50,chain.count+1);chain.crossHost+=Number(hostOf(details.url) !== hostOf(details.redirectUrl));chain.updated=now;
  redirectChains.set(details.tabId,chain);
  if(redirectChains.size>300) redirectChains.delete(redirectChains.keys().next().value);
},{urls:['http://*/*','https://*/*'],types:['main_frame']});
chrome.webNavigation.onCommitted.addListener(details => {
  if (details.documentId) { const key = `${details.tabId}:${details.frameId}`; frameDocuments.delete(key); frameDocuments.set(key,details.documentId); saveDocumentState(); }
  if (details.frameId !== 0) return;
  const host = hostOf(details.url);
  if (host) { const list = (recentHosts.get(details.tabId) || []).filter(item => item !== host); list.push(host); recentHosts.set(details.tabId, list.slice(-4)); }
  serial(async () => {
    await ready;
    const chain=redirectChains.get(details.tabId);redirectChains.delete(details.tabId);
    redirects[details.tabId] = chain && Date.now()-chain.updated<30000 ? {count:chain.count,crossHost:chain.crossHost} : {count:0,crossHost:0};
    delete tabStats[details.tabId]; delete coverageGaps[details.tabId];
    currentDocuments.set(details.tabId,details.documentId || 'current'); saveDocumentState();
    await chrome.storage.session.set({ redirects, tabStats,egressReports,coverageGaps });
    await badge(details.tabId);
    await chrome.tabs.sendMessage(details.tabId, { type: 'refresh' }).catch(() => {});
  }).catch(error => { lastError = error.message; });
});
// Link unwrapping fallback (privacy.unwrapLinks). A DNR rule blocks the
// top-level request to a known redirect page before it is sent; here the tab
// is sent to the destination carried in the address instead. Links clicked in
// pages are usually rewritten earlier by the isolated content script.
const unwrapFilters = globalThis.BSUnwrap.filters.map(filter => new RegExp(filter));
const unwrappedNavigations = new Map();
function unwrapNavigation(details) {
  if (details.frameId !== 0 || details.tabId < 0 || !unwrapFilters.some(filter => filter.test(details.url || ''))) return;
  const destination = globalThis.BSUnwrap.target(details.url);
  if (!destination) return;
  serial(async () => {
    await ready;
    // Same conditions as the DNR rule: a paused tab or an excluded redirect host is not blocked.
    if (!settings.enabled || !settings.privacy.enabled || !settings.privacy.unwrapLinks || paused[details.tabId] || matchesHost(hostOf(details.url), [...settings.excluded, ...settings.privacy.exceptions])) return;
    const previous = unwrappedNavigations.get(details.tabId);
    if (previous?.url === details.url && Date.now() - previous.time < 5000) return;
    unwrappedNavigations.set(details.tabId, { url: details.url, time: Date.now() });
    if (unwrappedNavigations.size > 300) unwrappedNavigations.delete(unwrappedNavigations.keys().next().value);
    record(details.tabId, hostOf(details.url), { ads: 1 }, { ads: { 'link.unwrapped': 1 } });
    await chrome.tabs.update(details.tabId, { url: destination });
  }).catch(error => { lastError = error.message; });
}
chrome.webNavigation.onBeforeNavigate?.addListener(unwrapNavigation);
chrome.webNavigation.onErrorOccurred?.addListener(details => {
  if (/ERR_BLOCKED_BY_CLIENT/.test(details.error || '')) unwrapNavigation(details);
});
// HTTPS failures stay on the browser error page. Never retry over HTTP or
// infer a host exception from a connection/certificate failure.
chrome.tabs.onActivated.addListener(({ tabId }) => serial(async () => { await ready; await badge(tabId); }).catch(() => {}));
if(chrome.runtime.getManifest?.().permissions.includes('declarativeNetRequestFeedback') ?? true) chrome.declarativeNetRequest.onRuleMatchedDebug?.addListener(info => {
  // Outside the serial queue: counting is synchronous and in memory, so a burst
  // of matched requests does not delay page configuration messages.
  ready.then(async () => {
    // Rule ids are only unique within one ruleset.
    // Dynamic header rules share the id sequence of the session rules.
    const session = !info.rule.rulesetId || info.rule.rulesetId === '_session' || info.rule.rulesetId === '_dynamic';
    const category = session ? categories[info.rule.ruleId] : info.rule.ruleId < LIST_ALLOW_ID ? RULESET_CATEGORY[info.rule.rulesetId] : null;
    if (!category || category === 'allow' || info.request.tabId < 0) return;
    const label = session ? ruleLabels[info.rule.ruleId] || 'request.blocked' : `list.${info.rule.rulesetId}`;
    const tab = await chrome.tabs.get(info.request.tabId).catch(() => null);
    if (tab && !paused[tab.id] && settings.enabled) await record(tab.id, hostOf(tab.url), { [category]: 1 }, { [category]: { [label]: 1 } });
  }).catch(() => {});
});
chrome.runtime.onInstalled.addListener(() => serial(async () => { await ready; await chrome.storage.local.set({ settings }); }).catch(() => {}));
// Local network by name (network.names). DNR sees only the name in the address, and the
// browser resolves it after the rules ran. The answer's address shows that a public page
// reached a local service through a name; that name is then blocked for later requests.
chrome.webRequest?.onResponseStarted?.addListener(details => {
  if (details.type === 'main_frame') { if (details.ip) topAddresses.set(details.tabId, details.ip); else topAddresses.delete(details.tabId); return; }
  const host = reachedLocalName(details, { settings, topAddress: topAddresses.get(details.tabId), paused: !!paused[details.tabId] });
  if (!host) return;
  serial(async () => {
    await ready;
    const entry = coverageGaps[details.tabId] ||= [];
    if (!entry.includes('localName.reached') && entry.length < 10) entry.push('localName.reached');
    if (!localNames.includes(host)) { localNames = [...localNames, host].slice(-200); await applyRules(); }
    await chrome.storage.session.set({ localNames, coverageGaps });
  }).catch(() => {});
}, { urls: ['http://*/*', 'https://*/*', 'ws://*/*', 'wss://*/*'] });
chrome.webRequest?.onHeadersReceived.addListener(details => {
  if (details.tabId < 0 || details.statusCode < 200 || details.statusCode >= 300) return;
  const key = `${details.tabId}:${details.frameId}`;
  const policy = workerPolicy(details.responseHeaders, details.url);
  // Serialized with page messages: a document's 'page' request is queued after
  // the policy for its own response, so it never sees a stale policy.
  serial(async()=>{
    await ready;
    workerPolicies[key] = details.documentId ? {documentId:details.documentId,policy} : {digest:await policyDigest(details.url),policy};
    const keys = Object.keys(workerPolicies); if (keys.length > 1024) for (const old of keys.slice(0, keys.length - 1024)) delete workerPolicies[old];
    await chrome.storage.session.set({workerPolicies});
    await chrome.tabs.sendMessage(details.tabId,{type:'refresh'},{frameId:details.frameId}).catch(()=>{});
  }).catch(()=>{});
}, { urls: ['http://*/*', 'https://*/*'], types: ['main_frame', 'sub_frame'] }, ['responseHeaders']);
