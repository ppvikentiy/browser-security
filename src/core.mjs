// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import './browser-identity.js';
import './egress.js';
import './net-kind.js';
export const Egress = globalThis.BSEgress;
export const BrowserIdentity = globalThis.BSBrowser;
export const EVENTS = ['visibilitychange', 'webkitvisibilitychange', 'mozvisibilitychange', 'msvisibilitychange', 'blur', 'focus', 'focusin', 'focusout'];
export const STRICT_EVENTS = ['freeze', 'resume', 'pagehide', 'pageshow'];
export const ADS_DOMAINS = ['doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'adnxs.com', 'adsrvr.org', 'criteo.com', 'adservice.google.com', 'googletagservices.com', 'static.ads-twitter.com', 'ads.linkedin.com', 'amazon-adsystem.com', 'taboola.com', 'outbrain.com', 'criteo.net', 'openx.net', 'adform.net', 'pubmatic.com', '3lift.com', 'casalemedia.com', 'teads.tv'];
export const TRACKER_DOMAINS = ['google-analytics.com', 'analytics.google.com', 'hotjar.com', 'clarity.ms', 'segment.io', 'mixpanel.com', 'mc.yandex.ru', 'hotjar.io', 'fullstory.com', 'mouseflow.com', 'luckyorange.com', 'crazyegg.com', 'chartbeat.net', 'scorecardresearch.com', 'quantserve.com', 'demdex.net', 'everesttech.net', 'imrworldwide.com', 'bluekai.com', 'krxd.net', 'exelator.com', 'mathtag.com', 'rlcdn.com', 'adsymptotic.com', 'contextweb.com', 'rubiconproject.com', 'zemanta.com', 'analytics.twitter.com', 'bat.bing.com', 'appmetrica.yandex.ru', 'metrika.yandex.ru', 'cdn.amplitude.com', 'api.amplitude.com', 'api.segment.io', 'cdn.segment.com', 'googletagmanager.com', 'connect.facebook.net', 'snap.licdn.com', 'stats.wp.com', 'pixel.wp.com', 'plausible.io'];
export const AD_SELECTORS = ['ins.adsbygoogle', '[data-ad-slot]', '[data-ad-client]', '[id^="google_ads_iframe"]', '.ad-banner', '.advertisement', '[data-ad-unit-path]', '[data-google-container-id]', '[id^="div-gpt-ad"]', 'iframe[src*="doubleclick.net"]', 'iframe[src*="googlesyndication.com"]', 'iframe[src*="amazon-adsystem.com"]', 'iframe[src*="taboola.com"]', 'iframe[src*="outbrain.com"]', 'iframe[src*="criteo.com"]', 'iframe[src*="openx.net"]', 'iframe[src*="adnxs.com"]', 'iframe[src*="adform.net"]', 'iframe[src*="pubmatic.com"]', 'iframe[src*="3lift.com"]', 'iframe[src*="casalemedia.com"]', 'iframe[src*="teads.tv"]', '[aria-label="advertisement"]'];
// Coarse address heuristics, not a malware verdict. These suffixes also host
// legitimate sites; the explicit whitelist always wins.
export const THREAT_HOSTS = ['malware.test', 'phishing.test'];
export const WEAK_SUFFIXES = ['tk', 'ml', 'ga', 'cf', 'gq', 'ddns.net', 'duckdns.org'];
export const STACKED_TAILS = ['ru', 'su', 'kz', 'cn', 'xyz', 'zip', 'click', 'loan', 'top', 'cfd', 'ink', 'sbs', 'quest', 'beauty', 'autos', 'tk'];
export const CATEGORIES = ['focus', 'fingerprint', 'network', 'device', 'ads', 'headers'];

export const PRESETS = {
  desktop: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, innerWidth: 1440, innerHeight: 900, outerWidth: 1440, outerHeight: 980, dpr: 1, cpu: 16, memory: 16, vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660, D3D11)' },
  laptop: { width: 1366, height: 768, availWidth: 1366, availHeight: 728, innerWidth: 1280, innerHeight: 650, outerWidth: 1280, outerHeight: 730, dpr: 1, cpu: 8, memory: 8, vendor: 'Google Inc. (Intel)', renderer: 'ANGLE (Intel, Intel Iris Xe Graphics, D3D11)' },
  mobile: { width: 390, height: 844, availWidth: 390, availHeight: 844, innerWidth: 390, innerHeight: 760, outerWidth: 390, outerHeight: 844, dpr: 3, cpu: 6, memory: 4, vendor: 'Apple Inc.', renderer: 'Apple GPU' }
};
export const BROWSER_PRESETS = BrowserIdentity.presets;
export const DEFAULTS = {
  enabled: true, language: 'ru', theme: 'light', reducedMotion: false, excluded: [],
  focus: { enabled: true, events: EVENTS, strict: false, devtools: false },
  fingerprint: {
    enabled: false, preset: 'desktop', browserPreset: 'chrome-windows', mode: 'domain',
    groups: { screen: true, window: true, dpr: true, mediaQueries: true, cpu: true, memory: true, battery: true, webgl: true, canvas: true, workers: true, timezone: false, userAgent: true, navigator: false, languages: false, fonts: false, connection:false, audio:false, voices:false },
    values: { ...PRESETS.desktop, colorDepth:24, maxTouchPoints:0, effectiveType:'4g', rtt:50, downlink:10, saveData:false, batteryLevel: 92, charging: false, chargingTime: 0, dischargingTime: 7200, noise: 4, timezone: 'Europe/Berlin', offset: '', ...BrowserIdentity.create(), language: 'en-US', languages: ['en-US', 'en'], fonts: ['Arial', 'Helvetica', 'Times New Roman', 'Courier New', 'Segoe UI'] }
  },
  network: { enabled: false, loopback: true, private: true, ipv6: true, embedded: true },
  webrtc: { enabled: false, policy: 'default_public_interface_only' },
  ads: { enabled: false, network: true, lists: true, telemetry: false, cosmetic: true, popups: true, domains: [], selectors: [] },
  privacy: { enabled: false, broad: false, lists: true, cleanUrls: true, gpc: false, domains: [], referer: false, hyperlinkAuditing: false, prediction: false },
  egress: { enabled:false, warnings:true, trusted:[], blocked:[] },
  device: { enabled: false, storage: true, indexedDB: true, cache: true, media: true, geolocation: true, lockdown: false },
  threat: { enabled: false, httpsUpgrade: false, http: true, hosts: true, stacked: true, structure: true, redirects: true, threshold: 6, domains: [], whitelist: [] },
  copy: { enabled: true, highlight: true, color: '#62a8ff', opacity: 80 }
};
export const clone = value => structuredClone(value);
const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
export function merge(base, patch) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('Invalid object');
  const out = clone(base);
  for (const [key, value] of Object.entries(patch)) {
    if (!own(base, key)) throw new Error(`Unknown setting: ${key}`);
    out[key] = base[key] && typeof base[key] === 'object' && !Array.isArray(base[key]) ? merge(base[key], value) : value;
  }
  return out;
}
export function normalizeDomains(value) {
  if (!Array.isArray(value)) throw new Error('Expected a domain list');
  return [...new Set(value.map(raw => {
    let host = String(raw).trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!host || host.includes('*') || /[\s/:?#@]/.test(host)) throw new Error(`Invalid domain: ${raw}`);
    try { host = new URL(`https://${host}`).hostname; } catch { throw new Error(`Invalid domain: ${raw}`); }
    return host;
  }))];
}
export function matchesHost(host, domains) {
  host = host.toLowerCase().replace(/\.$/, '');
  return domains.some(domain => host === domain || host.endsWith(`.${domain}`));
}
export function validate(settings) {
  // Check every leaf, including booleans. Storage is never trusted implicitly.
  function types(value, schema, path = '') {
    for (const key of Object.keys(schema)) {
      const v = value[key], d = schema[key], p = `${path}${key}`;
      if (Array.isArray(d)) { if (!Array.isArray(v) || v.length > 1000 || v.some(x => typeof x !== 'string' || x.length > 2048)) throw new Error(p); }
      else if (d && typeof d === 'object') { if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error(p); types(v, d, `${p}.`); }
      else if (typeof v !== typeof d || (typeof v === 'number' && !Number.isFinite(v)) || (typeof v === 'string' && v.length > 4096)) throw new Error(p);
    }
  }
  const s = clone(settings);
  types(s, DEFAULTS);
  function range(value, min, max, label, integer = false) { if (!Number.isFinite(value) || value < min || value > max || (integer && !Number.isInteger(value))) throw new Error(label); }
  if (!['ru', 'en', 'uk'].includes(s.language)) throw new Error('language');
  if (!['light', 'dark'].includes(s.theme)) throw new Error('theme');
  if (!['domain', 'session', 'page', 'random'].includes(s.fingerprint.mode)) throw new Error('fingerprint.mode');
  if (!['desktop', 'laptop', 'mobile', 'custom'].includes(s.fingerprint.preset)) throw new Error('fingerprint.preset');
  if (s.fingerprint.browserPreset !== 'custom' && !Object.hasOwn(BROWSER_PRESETS, s.fingerprint.browserPreset)) throw new Error('fingerprint.browserPreset');
  if (!['default_public_interface_only', 'disable_non_proxied_udp'].includes(s.webrtc.policy)) throw new Error('webrtc.policy');
  s.focus.events = [...new Set(s.focus.events)];
  if (s.focus.events.some(e => !EVENTS.includes(e))) throw new Error('focus.events');
  const v = s.fingerprint.values;
  for (const key of ['width', 'height', 'availWidth', 'availHeight', 'innerWidth', 'innerHeight', 'outerWidth', 'outerHeight']) range(v[key], 1, 20000, key, true);
  if (v.availWidth > v.width || v.availHeight > v.height) throw new Error('available screen area');
  range(v.dpr, .25, 8, 'dpr'); range(v.cpu, 1, 128, 'cpu', true); range(v.memory, .25, 64, 'memory');
  range(v.colorDepth,8,48,'colorDepth',true);range(v.maxTouchPoints,0,20,'maxTouchPoints',true);
  range(v.rtt,0,3000,'rtt',true);range(v.downlink,0,10000,'downlink');
  if(!['slow-2g','2g','3g','4g'].includes(v.effectiveType)) throw new Error('effectiveType');
  range(v.batteryLevel, 0, 100, 'batteryLevel'); range(v.noise, 0, 50, 'noise', true);
  range(v.chargingTime, 0, 31536000, 'chargingTime'); range(v.dischargingTime, 0, 31536000, 'dischargingTime');
  if (v.offset !== '') { if (!/^-?\d+$/.test(v.offset)) throw new Error('offset'); range(Number(v.offset), -840, 840, 'offset', true); }
  try { new Intl.DateTimeFormat('en', { timeZone: v.timezone }); } catch { throw new Error('timezone'); }
  try { Intl.getCanonicalLocales([v.language, ...v.languages]); } catch { throw new Error('languages'); }
  if (!v.languages.length || !v.language || v.languages[0] !== v.language) throw new Error('primary language must be first');
  v.browserVersion = BrowserIdentity.version(v.browserVersion);
  v.engineVersion = BrowserIdentity.version(v.engineVersion);
  if (!BrowserIdentity.families.includes(v.browserFamily) || !Object.hasOwn(BrowserIdentity.systems, v.browserOS)) throw new Error('browser profile');
  if (v.browserOS === 'custom') v.customOSName = BrowserIdentity.osName(v.customOSName);
  if (!v.userAgent.trim() || v.clientHints && !v.browserBrand.trim()) throw new Error('userAgent');
  if ((v.browserFamily === 'firefox' || v.browserFamily === 'safari') && v.clientHints) throw new Error('Client Hints');
  if (/[\r\n\0]/.test([v.userAgent, v.navVendor, v.uaPlatform, v.platform, v.browserBrand, v.architecture, v.bitness, v.platformVersion, v.uaModel].join(''))) throw new Error('header characters');
  for (const list of [s.excluded, s.ads.domains, s.privacy.domains, s.threat.domains, s.threat.whitelist,s.egress.trusted,s.egress.blocked]) list.splice(0, list.length, ...normalizeDomains(list));
  range(s.copy.opacity, 0, 100, 'opacity'); range(s.threat.threshold, 2, 30, 'threshold', true);
  if (!/^#[0-9a-f]{6}$/i.test(s.copy.color)) throw new Error('color');
  return s;
}
export function patchSettings(current, path, value) {
  const keys = path.split('.');
  let patch = value;
  for (const key of keys.reverse()) patch = { [key]: patch };
  return validate(merge(current, patch));
}
const plain = value => !!value && typeof value === 'object' && !Array.isArray(value);
// Lenient structural copy for stored data: keys that no longer exist are
// dropped instead of rejecting the whole object (strict merge stays for UI).
function pick(base, raw) {
  const out = {};
  for (const key of Object.keys(base)) {
    if (plain(base[key])) out[key] = pick(base[key], plain(raw?.[key]) ? raw[key] : {});
    else out[key] = plain(raw) && own(raw, key) ? raw[key] : clone(base[key]);
  }
  return out;
}
function valid(candidate) { try { validate(candidate); return true; } catch { return false; } }
// Keep every valid part of a stored object. A node is checked in isolation
// (its siblings at defaults), then its own leaves together so coupled values
// such as language/languages or width/availWidth survive as a pair.
function repair(raw, base, test) {
  if (test(raw)) return raw;
  const out = { ...raw };
  for (const key of Object.keys(base)) if (plain(base[key])) out[key] = repair(raw[key], base[key], value => test({ ...base, [key]: value }));
  if (test(out)) return out;
  const leaves = Object.keys(base).filter(key => !plain(base[key]));
  for (const key of leaves) { const next = { ...out, [key]: clone(base[key]) }; if (test(next)) return next; }
  for (const key of leaves) { out[key] = clone(base[key]); if (test(out)) return out; }
  return clone(base);
}
export function loadSettings(raw) {
  try {
    raw = clone(plain(raw) ? raw : {});
    const previous = raw.fingerprint?.values;
    if (plain(previous) && typeof previous.userAgent === 'string' && !Object.hasOwn(previous, 'browserFamily')) {
      const identity = BrowserIdentity.identify(previous.userAgent);
      for (const key of ['browserFamily', 'browserOS', 'engineVersion', 'browserBrand', 'clientHints', 'uaModel']) previous[key] = identity[key];
      raw.fingerprint.browserPreset = 'custom';
    }
    const candidate = pick(DEFAULTS, raw);
    // A named browser preset means "this browser, current version": refresh its
    // identity so stored profiles do not age into an outdated, rare version.
    // Any manual edit switches the preset to 'custom' and is never touched.
    const named = BROWSER_PRESETS[candidate.fingerprint.browserPreset];
    if (named && Object.hasOwn(BROWSER_PRESETS, candidate.fingerprint.browserPreset) && plain(candidate.fingerprint.values)) {
      for (const [key, value] of Object.entries(named)) if (key !== 'label' && Object.hasOwn(DEFAULTS.fingerprint.values, key)) candidate.fingerprint.values[key] = value;
    }
    if (valid(candidate)) return validate(candidate);
    const result = clone(DEFAULTS);
    // Modules have no cross-module constraints: repair each one separately.
    for (const key of Object.keys(DEFAULTS)) {
      if (plain(DEFAULTS[key])) result[key] = repair(candidate[key], DEFAULTS[key], value => valid({ ...DEFAULTS, [key]: value }));
      else if (valid({ ...DEFAULTS, [key]: candidate[key] })) result[key] = candidate[key];
    }
    return validate(result);
  } catch { return clone(DEFAULTS); }
}
export const localKind = globalThis.BSNet.localKind;
const NET = globalThis.BSNet.patterns;
export const RESOURCE_TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'webtransport', 'other'];
// Click and campaign identifiers that carry no page content. Only exact names:
// the match regex is built from the same list, so a redirect always changes the
// URL and can never loop.
export const CLEAN_PARAMS = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'utm_id', 'utm_name', 'utm_source_platform', 'utm_creative_format', 'utm_marketing_tactic', 'fbclid', 'gclid', 'gclsrc', 'dclid', 'gbraid', 'wbraid', 'msclkid', 'yclid', 'ysclid', 'twclid', 'ttclid', 'li_fat_id', 'mc_cid', 'mc_eid', 'igshid', '_hsenc', '_hsmi', 'mkt_tok', 'oly_anon_id', 'oly_enc_id', 'vero_id', 'rb_clickid', '_openstat'];
// Static rulesets declared in manifest.json and the setting that enables each.
const CLEAN_GROUP = 6;
export const RULESETS = { easylist: s => s.ads.enabled && s.ads.network && s.ads.lists, easyprivacy: s => s.privacy.enabled && s.privacy.lists };
export function enabledRulesets(s) { return s.enabled ? Object.keys(RULESETS).filter(id => RULESETS[id](s)) : []; }
export function buildRules(s, paused = [], localTabs = [], httpOnly = []) {
  if (!s.enabled) return { rules: [], categories: {} };
  let id = 1;
  const rules = [], categories = {};
  const add = (category, action, condition, priority = 10) => { categories[id] = category; rules.push({ id: id++, priority, action, condition }); };
  const base = { excludedInitiatorDomains: s.excluded, resourceTypes: RESOURCE_TYPES };
  if (!s.excluded.length) delete base.excludedInitiatorDomains;
  // Higher-priority allow also suppresses this extension's modifyHeaders rules.
  if (paused.length) add('allow', { type: 'allow' }, { tabIds: paused }, 1000);
  if (s.excluded.length) add('allow', { type: 'allowAllRequests' }, { requestDomains: s.excluded, resourceTypes: ['main_frame', 'sub_frame'] }, 1000);
  if (s.ads.enabled && s.ads.network) add('ads', { type: 'block' }, { ...base, requestDomains: [...new Set([...ADS_DOMAINS, ...s.ads.domains])], resourceTypes: RESOURCE_TYPES.filter(t => t !== 'main_frame') });
  if (s.egress.enabled && s.egress.blocked.length) add('network',{type:'block'},{...base,requestDomains:s.egress.blocked,resourceTypes:RESOURCE_TYPES.filter(type=>type !== 'main_frame')});
  if (s.ads.enabled && s.ads.telemetry) add('ads', { type:'block' }, { ...base, requestDomains:TRACKER_DOMAINS, resourceTypes:['script', 'xmlhttprequest', 'ping'] });
  if (s.privacy.enabled) add('ads', { type: 'block' }, { ...base, requestDomains: [...new Set([...TRACKER_DOMAINS, ...s.privacy.domains])], resourceTypes: s.privacy.broad ? RESOURCE_TYPES.filter(t => t !== 'main_frame') : ['script', 'xmlhttprequest', 'ping'] });
  if (s.network.enabled) {
    const types = s.network.embedded ? RESOURCE_TYPES.filter(t => t !== 'main_frame') : ['xmlhttprequest', 'websocket', 'webtransport', 'ping'];
    const localBase = { ...base, resourceTypes: types, ...(localTabs.length ? { excludedTabIds: localTabs } : {}) };
    if (s.network.loopback) for (const host of NET.loopback) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
    if (s.network.private) for (const host of NET.private) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
    if (s.network.ipv6) for (const host of NET.ipv6) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
  }
  const headers = [];
  const fp = s.fingerprint, v = fp.values;
  const quoted = x => `"${x.replace(/["\\]/g, '')}"`;
  if (fp.enabled && fp.groups.navigator) {
    headers.push({ header: 'user-agent', operation: 'set', value: v.userAgent });
    const brands = BrowserIdentity.hints(v), fullBrands = BrowserIdentity.hints(v, true);
    const hintHeaders = { 'sec-ch-ua': brands?.map(b => `${quoted(b.brand)};v=${quoted(b.version)}`).join(', '), 'sec-ch-ua-mobile': v.mobile ? '?1' : '?0', 'sec-ch-ua-platform': quoted(v.uaPlatform), 'sec-ch-ua-arch': quoted(v.architecture), 'sec-ch-ua-bitness': quoted(v.bitness), 'sec-ch-ua-platform-version': quoted(v.platformVersion), 'sec-ch-ua-full-version': quoted(v.browserVersion), 'sec-ch-ua-full-version-list': fullBrands?.map(b => `${quoted(b.brand)};v=${quoted(b.version)}`).join(', '), 'sec-ch-ua-wow64': '?0', 'sec-ch-ua-model': quoted(v.uaModel), 'sec-ch-ua-form-factors': quoted(v.mobile ? 'Mobile' : 'Desktop') };
    for (const [header, value] of Object.entries(hintHeaders)) headers.push(v.clientHints ? { header, operation: 'set', value } : { header, operation: 'remove' });
  }
  if (fp.enabled && fp.groups.languages) headers.push({ header: 'accept-language', operation: 'set', value: v.languages.map((l, i) => i ? `${l};q=${Math.max(.1, 1 - i * .1).toFixed(1)}` : l).join(',') });
  if (s.privacy.referer) headers.push({ header: 'referer', operation: 'remove' });
  if (s.privacy.enabled && s.privacy.gpc) headers.push({ header: 'sec-gpc', operation: 'set', value: '1' });
  const excludedRequests = s.excluded.length ? { excludedRequestDomains: s.excluded } : {};
  // Case-sensitive and query-only, exactly like removeParams: a match that the
  // transform would not change would otherwise redirect to the same URL.
  // Split into small groups (Chrome rejects regexes over 2 KB compiled); every
  // rule removes the whole list, so any single match always changes the URL.
  if (s.privacy.enabled && s.privacy.cleanUrls) for (let i = 0; i < CLEAN_PARAMS.length; i += CLEAN_GROUP) add('ads', { type: 'redirect', redirect: { transform: { queryTransform: { removeParams: CLEAN_PARAMS } } } }, { regexFilter: `^[^?#]*[?]([^#]*&)?(${CLEAN_PARAMS.slice(i, i + CLEAN_GROUP).join('|')})(=|&|#|$)`, isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame', 'sub_frame'], ...excludedRequests }, 30);
  // Independent of the warning switch: upgrading is protection, not a warning.
  if (s.threat.httpsUpgrade) {
    // Top-level navigations only (Chrome already upgrades mixed content).
    // Local and single-label hosts have no public certificate: exempt them.
    const skip = [...new Set([...s.excluded, ...httpOnly])];
    add('network', { type: 'upgradeScheme' }, { regexFilter: '^http://', resourceTypes: ['main_frame'], ...(skip.length ? { excludedRequestDomains: skip } : {}) }, 30);
    for (const host of [...NET.loopback, ...NET.private, ...NET.ipv6, '[a-z0-9-]+']) add('allow', { type: 'allow' }, { regexFilter: `^http://([^/@]*@)?${host}(:[0-9]+)?/`, resourceTypes: ['main_frame'] }, 40);
  }
  if (headers.length) add('headers', { type: 'modifyHeaders', requestHeaders: headers }, { ...base, ...(s.excluded.length ? { excludedRequestDomains: s.excluded } : {}) }, 20);
  return { rules, categories };
}
export function threatReasons(url, s, redirected = false) {
  const u = new URL(url), host = u.hostname;
  if (!s.enabled || matchesHost(host, s.whitelist)) return [];
  const out = [];
  if (s.http && u.protocol === 'http:' && !localKind(host)) out.push('http');
  const listed = s.hosts && matchesHost(host, [...THREAT_HOSTS, ...s.domains]);
  if (listed) out.push('hosts');
  else if (s.hosts && matchesHost(host,WEAK_SUFFIXES)) out.push('suffix');
  if (s.stacked && new RegExp(`\\.(com|net|org|edu|gov)\\.(${STACKED_TAILS.join('|')})$`, 'i').test(host)) out.push('stacked');
  const labels = host.split('.');
  if (s.structure && !localKind(host) && (labels.length >= s.threshold || labels.some(l => l.length >= 38 || l.length >= 12 && (l.match(/\d/g) || []).length >= 4 && (l.match(/\d/g) || []).length / l.length >= .35))) out.push('structure');
  // A normal HTTP→HTTPS or canonical-address redirect is not a threat signal.
  if (s.redirects && redirected?.count >= 3 && redirected.crossHost >= 2) out.push('redirects');
  // Suffixes, long hostnames and HTTP are weak evidence. Require three
  // independent signals, or a suspicious redirect chain plus another signal.
  const score = out.reduce((sum,reason)=>sum+(reason === 'redirects' ? 2 : 1),0) - Number(out.includes('suffix') && out.includes('stacked'));
  return listed || score >= 3 ? out : [];
}
