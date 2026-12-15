// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import './browser-identity.js';
import './egress.js';
import './net-kind.js';
import './unwrap.js';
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
// Rule sets of the "Enhanced protection" module. Names are neutral on purpose:
// the settings must not reveal a country if the device is inspected.
// trackers: hosts blocked for every resource type except top-level pages;
// trackerPaths: substring rules on the given hosts; warn: sites that show the
// warning banner when opened (top-level pages only, never blocked).
export const RULE_SETS = {
  set1: {
    trackers: ['mc.yandex.ru', 'mc.yandex.com', 'an.yandex.ru', 'adfox.ru', 'top-fwz1.mail.ru', 'ad.mail.ru', 'counter.rambler.ru', 'counter.yadro.ru', 'rutarget.ru', 'adriver.ru', 'betweendigital.com', 'tns-counter.ru',
      // Found leaking in live runs on 40 regional sites (cookie sync, counters, session recording, ad exchanges).
      'mc.webvisor.org', 'mc.webvisor.com', 'yabs.yandex.ru', 'bs.yandex.ru', 'sync.rambler.ru', 'kraken.rambler.ru', 'ssp.rambler.ru',
      'xray.mail.ru', 'r3.mail.ru', 'stat.radar.imgsmail.ru', 'stats.vk-portal.net', 'apptracer.ru', 'buzzoola.com', 'digitaltarget.ru',
      'otm-r.com', 'ssp-rtb.sape.ru', 'cdn-rtb.sape.ru', 'acint.net', 'a.mts.ru', 'bumlam.com', 'upravel.com', 'programmatica.com',
      'adhigh.net', 'hybrid.ai', 'skcrtxr.com', 'adx.com.ru', 'targetads.io', 'smi2.ru', '24smi.net', 'gnezdo.ru', 'log.rutube.ru', 'stats.mos.ru',
      'cnt.rambler.ru', 'rs.mail.ru', 'smi2.net', 'stat.media', 'mytopf.com', 'dmp.sbermarketing.ru', 'utraff.com'],
    trackerPaths: [{ domains: ['vk.com', 'vk.ru'], urlFilter: '/rtrg' }],
    warn: ['vk.com', 'vk.ru', 'ok.ru', 'mail.ru', 'yandex.ru', 'ya.ru', 'dzen.ru', 'max.ru']
  }
};

export const PRESETS = {
  desktop: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, innerWidth: 1440, innerHeight: 900, outerWidth: 1440, outerHeight: 980, dpr: 1, cpu: 16, memory: 16, vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660, D3D11)' },
  laptop: { width: 1366, height: 768, availWidth: 1366, availHeight: 728, innerWidth: 1280, innerHeight: 650, outerWidth: 1280, outerHeight: 730, dpr: 1, cpu: 8, memory: 8, vendor: 'Google Inc. (Intel)', renderer: 'ANGLE (Intel, Intel Iris Xe Graphics, D3D11)' },
  mobile: { width: 390, height: 844, availWidth: 390, availHeight: 844, innerWidth: 390, innerHeight: 760, outerWidth: 390, outerHeight: 844, dpr: 3, cpu: 6, memory: 4, vendor: 'Apple Inc.', renderer: 'Apple GPU' }
};
export const BROWSER_PRESETS = BrowserIdentity.presets;
export const DEFAULTS = {
  enabled: true, language: 'ru', theme: 'light', reducedMotion: false, statistics: false, excluded: [],
  focus: { enabled: true, events: EVENTS, strict: false, devtools: false },
  fingerprint: {
    enabled: false, preset: 'desktop', browserPreset: 'chrome-windows', mode: 'domain',
    groups: { screen: true, window: true, dpr: true, mediaQueries: true, cpu: true, memory: true, battery: true, webgl: true, hardware: true, canvas: true, workers: true, timezone: false, userAgent: true, navigator: false, languages: false, fonts: false, connection:false, audio:false, voices:false },
    values: { ...PRESETS.desktop, colorDepth:24, maxTouchPoints:0, effectiveType:'4g', rtt:50, downlink:10, saveData:false, batteryLevel: 92, charging: false, chargingTime: 0, dischargingTime: 7200, noise: 4, timezone: 'Europe/Berlin', offset: '', ...BrowserIdentity.create(), language: 'en-US', languages: ['en-US', 'en'], fonts: ['Arial', 'Helvetica', 'Times New Roman', 'Courier New', 'Segoe UI'] }
  },
  network: { enabled: false, loopback: true, private: true, ipv6: true, embedded: true, names: true },
  webrtc: { enabled: false, policy: 'default_public_interface_only' },
  ads: { enabled: false, network: true, lists: true, telemetry: false, cosmetic: true, popups: true, domains: [], selectors: [] },
  privacy: { enabled: false, broad: false, lists: true, cleanUrls: true, unwrapLinks: true, stripIds: true, fingerprinters: true, gpc: false, adApis: false, domains: [], referer: false, hyperlinkAuditing: false, prediction: false },
  egress: { enabled:false, warnings:true, trusted:[], blocked:[] },
  device: { enabled: false, storage: true, indexedDB: true, cache: true, media: true, geolocation: true, clipboard: true, lockdown: false },
  threat: { enabled: false, httpsUpgrade: false, http: true, hosts: true, stacked: true, structure: true, redirects: true, threshold: 6, domains: [], whitelist: [] },
  copy: { enabled: true, highlight: true, color: '#62a8ff', opacity: 80 },
  enhanced: { enabled: false, sets: ['set1'], trackers: true, warnings: true, vpn: false, warnDomains: [], allowDomains: [], warnText: '' }
};
// Modules that can be switched off for individual sites (`<module>.exceptions`).
// WebRTC is a browser-wide policy and cannot be limited to a site.
export const SITE_MODULES = ['focus', 'fingerprint', 'network', 'ads', 'privacy', 'egress', 'device', 'threat', 'enhanced', 'copy'];
for (const module of SITE_MODULES) DEFAULTS[module].exceptions = [];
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
  for (const list of [s.excluded, ...SITE_MODULES.map(module => s[module].exceptions), s.ads.domains, s.privacy.domains, s.threat.domains, s.threat.whitelist,s.egress.trusted,s.egress.blocked,s.enhanced.warnDomains,s.enhanced.allowDomains]) list.splice(0, list.length, ...normalizeDomains(list));
  range(s.copy.opacity, 0, 100, 'opacity'); range(s.threat.threshold, 2, 30, 'threshold', true);
  s.enhanced.sets = [...new Set(s.enhanced.sets)];
  if (s.enhanced.sets.some(id => !Object.hasOwn(RULE_SETS, id))) throw new Error('enhanced.sets');
  if (s.enhanced.warnText.length > 300 || /[\u0000-\u001f\u007f]/.test(s.enhanced.warnText)) throw new Error('enhanced.warnText');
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
// Services whose product is browser fingerprinting. Dedicated anti-fraud
// vendors are not added here, but note: the bundled EasyPrivacy list blocks
// most of them as third parties, and some sites use FingerprintJS itself for
// fraud prevention. Both can make logins or payments fail on such sites.
export const FINGERPRINTER_DOMAINS = ['fpjs.io', 'fpcdn.io', 'fpnpmcdn.net', 'openfpcdn.io', 'fpjs.pro'];
// The same libraries loaded from public CDNs: plain substring filters on the
// CDN hosts (one rule per path; a single regex would exceed Chrome's 2 KB limit).
export const FINGERPRINTER_CDNS = ['cdn.jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com'];
export const FINGERPRINTER_PATHS = ['/@fingerprintjs/', '/fingerprintjs@', '/fingerprintjs/', '/fingerprintjs2@', '/fingerprintjs2/', '/clientjs@', '/clientjs/', '/@thumbmarkjs/', '/thumbmarkjs@', '/thumbmarkjs/'];
export const RULESETS = { easylist: s => s.ads.enabled && s.ads.network && s.ads.lists, easyprivacy: s => s.privacy.enabled && s.privacy.lists };
// Rule sets in effect (module on, set selected).
export function activeSets(s) { return s.enabled && s.enhanced.enabled ? s.enhanced.sets.filter(id => Object.hasOwn(RULE_SETS, id)).map(id => RULE_SETS[id]) : []; }
// Whether the warning banner of the Enhanced protection module applies to a top-level host.
export function enhancedWarning(host, s) {
  if (!s.enabled || !s.enhanced.enabled || !s.enhanced.warnings || !host || matchesHost(host, s.enhanced.allowDomains)) return false;
  return matchesHost(host, [...activeSets(s).flatMap(set => set.warn), ...s.enhanced.warnDomains]);
}
// "With VPN" mode: browser-wide WebRTC and prediction policies forced to their strict values.
export function vpnMode(s) { return s.enabled && s.enhanced.enabled && s.enhanced.vpn; }
// Settings as seen by pages of one top-level site: modules excepted for the site are off there.
export function siteModulesOff(s, host) { return host ? SITE_MODULES.filter(module => matchesHost(host, s[module].exceptions)) : []; }
export function siteSettings(s, host) {
  const off = siteModulesOff(s, host);
  if (!off.length) return s;
  const out = clone(s);
  for (const module of off) out[module].enabled = false;
  return out;
}
const LIST_OWNER = { easylist: 'ads', easyprivacy: 'privacy' };
// Above every `allow` that only overrides a block or an upgrade (list lift 4, local
// HTTP 40), below pause and site exclusions (1000), which must suppress headers too.
export const HEADER_PRIORITY = 50;
// Name of the Server-Timing entry that carries settings to the page's first script.
export const EARLY_NAME = 'bs-early';
// The part of the settings a page needs. No seeds, domain lists or session data.
function earlySettings(s) {
  const { focus, fingerprint, network, device, ads, privacy, egress } = s;
  if (!(focus.enabled || fingerprint.enabled || network.enabled || device.enabled || ads.enabled && ads.popups || privacy.enabled && privacy.gpc || egress.enabled)) return null;
  const without = ({ exceptions, ...rest }) => rest;
  return { focus: without(focus), fingerprint: without(fingerprint), network: without(network), device: without(device), ads: { enabled: ads.enabled, popups: ads.popups }, privacy: { enabled: privacy.enabled, gpc: privacy.gpc }, egress: { enabled: egress.enabled } };
}
const base64 = text => { let binary = ''; for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte); return btoa(binary); };
// Rules that attach the settings to every document response, so a MAIN-world script
// has them synchronously at document_start. `cspCondition` needs Chrome 128+: it
// tells the page that no CSP header forbids the worker wrapper.
export function buildEarlyRules(s, firstId = 1, cspCondition = true) {
  if (!s.enabled) return [];
  const rules = [];
  const exceptionDomains = [...new Set(['focus', 'fingerprint', 'network', 'device', 'ads', 'privacy', 'egress'].flatMap(module => s[module].exceptions))];
  const groups = new Map();
  const baseKey = JSON.stringify(earlySettings(s));
  for (const domain of exceptionDomains) {
    const key = JSON.stringify(earlySettings(siteSettings(s, domain)));
    if (key === baseKey) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(domain);
  }
  const special = [...groups.values()].flat();
  const list = (name, values) => values.length ? { [name]: [...new Set(values)] } : {};
  const add = (key, condition) => {
    if (key === 'null') return;
    const settings = JSON.parse(key);
    const variants = cspCondition ? [[true, { excludedResponseHeaders: [{ header: 'content-security-policy' }] }], [false, { responseHeaders: [{ header: 'content-security-policy' }] }]] : [[false, {}]];
    for (const [worker, extra] of variants) {
      const value = `${EARLY_NAME};desc="${base64(JSON.stringify({ v: 1, worker, settings }))}"`;
      rules.push({ id: firstId + rules.length, priority: HEADER_PRIORITY, action: { type: 'modifyHeaders', responseHeaders: [{ header: 'server-timing', operation: 'append', value }] }, condition: { ...condition, ...extra } });
    }
  };
  // Top-level documents follow their own address; frames follow the page that opened them.
  if (!groups.size) add(baseKey, { resourceTypes: ['main_frame', 'sub_frame'], ...list('excludedRequestDomains', s.excluded) });
  else {
    add(baseKey, { resourceTypes: ['main_frame'], ...list('excludedRequestDomains', [...s.excluded, ...special]) });
    add(baseKey, { resourceTypes: ['sub_frame'], ...list('excludedRequestDomains', s.excluded), ...list('excludedInitiatorDomains', [...s.excluded, ...special]) });
  }
  for (const [key, domains] of groups) {
    // A more specific subdomain with other settings has its own rule.
    const nested = special.filter(other => !domains.includes(other) && domains.some(domain => other.endsWith(`.${domain}`)));
    add(key, { resourceTypes: ['main_frame'], requestDomains: domains, ...list('excludedRequestDomains', [...s.excluded, ...nested]) });
    add(key, { resourceTypes: ['sub_frame'], initiatorDomains: domains, ...list('excludedRequestDomains', s.excluded), ...list('excludedInitiatorDomains', [...s.excluded, ...nested]) });
  }
  return rules;
}
export function enabledRulesets(s) { return s.enabled ? Object.keys(RULESETS).filter(id => RULESETS[id](s)) : []; }
// `localNames`: host names seen answering from a local address to a public page (background.mjs).
export function buildRules(s, paused = [], localTabs = [], localNames = []) {
  if (!s.enabled) return { rules: [], categories: {}, labels: {} };
  let id = 1;
  const rules = [], categories = {};
  const labels = {};
  const add = (category, action, condition, priority = 10, label) => { categories[id] = category; if (label) labels[id] = label; rules.push({ id: id++, priority, action, condition }); };
  // Sites where a module is off: the global exclusions plus that module's own exceptions.
  const skip = module => [...new Set([...s.excluded, ...(module ? s[module].exceptions : [])])];
  const baseOf = module => { const domains = skip(module); return domains.length ? { excludedInitiatorDomains: domains, resourceTypes: RESOURCE_TYPES } : { resourceTypes: RESOURCE_TYPES }; };
  const requestsOf = module => { const domains = skip(module); return domains.length ? { excludedRequestDomains: domains } : {}; };
  // Higher-priority allow also suppresses this extension's modifyHeaders rules.
  if (paused.length) add('allow', { type: 'allow' }, { tabIds: paused }, 1000);
  // A plain allow does not stop response-header rules (early settings); allowAllRequests
  // on the document does, like a global exclusion, so the persistent header rules stay as they are.
  if (paused.length) add('allow', { type: 'allowAllRequests' }, { tabIds: paused, resourceTypes: ['main_frame', 'sub_frame'] }, 1000);
  if (s.excluded.length) add('allow', { type: 'allowAllRequests' }, { requestDomains: s.excluded, resourceTypes: ['main_frame', 'sub_frame'] }, 1000);
  // Bundled lists cannot be limited per initiator. A site is freed from them only when it is
  // excepted in every module whose list is on, so an exception in one module never lifts the
  // other module's list. Priority 4 beats the list rules (1-3) and loses to every session rule.
  const lists = enabledRulesets(s);
  const listFree = lists.length ? s[LIST_OWNER[lists[0]]].exceptions.filter(domain => lists.every(id => s[LIST_OWNER[id]].exceptions.includes(domain))) : [];
  if (listFree.length) add('allow', { type: 'allow' }, { initiatorDomains: listFree, resourceTypes: RESOURCE_TYPES.filter(t => t !== 'main_frame') }, 4);
  if (s.ads.enabled && s.ads.network) add('ads', { type: 'block' }, { ...baseOf('ads'), requestDomains: [...new Set([...ADS_DOMAINS, ...s.ads.domains])], resourceTypes: RESOURCE_TYPES.filter(t => t !== 'main_frame') });
  if (s.egress.enabled && s.egress.blocked.length) add('network',{type:'block'},{...baseOf('egress'),requestDomains:s.egress.blocked,resourceTypes:RESOURCE_TYPES.filter(type=>type !== 'main_frame')});
  if (s.ads.enabled && s.ads.telemetry) add('ads', { type:'block' }, { ...baseOf('ads'), requestDomains:TRACKER_DOMAINS, resourceTypes:['script', 'xmlhttprequest', 'ping'] });
  if (s.privacy.enabled) add('ads', { type: 'block' }, { ...baseOf('privacy'), requestDomains: [...new Set([...TRACKER_DOMAINS, ...s.privacy.domains])], resourceTypes: s.privacy.broad ? RESOURCE_TYPES.filter(t => t !== 'main_frame') : ['script', 'xmlhttprequest', 'ping'] });
  if (s.network.enabled) {
    const types = s.network.embedded ? RESOURCE_TYPES.filter(t => t !== 'main_frame') : ['xmlhttprequest', 'websocket', 'webtransport', 'ping'];
    const localBase = { ...baseOf('network'), resourceTypes: types, ...(localTabs.length ? { excludedTabIds: localTabs } : {}) };
    if (s.network.loopback) for (const host of NET.loopback) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
    if (s.network.private) for (const host of NET.private) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
    if (s.network.ipv6) for (const host of NET.ipv6) add('network', { type: 'block' }, { ...localBase, regexFilter: `^((https?|wss?)://)([^/@]*@)?${host}(:[0-9]+)?/` });
    // The name itself is not local, so only its answer showed it: the first request
    // has already been sent. Pages on that name may still use it.
    if (s.network.names && localNames.length) add('network', { type: 'block' }, { ...localBase, requestDomains: localNames, excludedInitiatorDomains: [...new Set([...(localBase.excludedInitiatorDomains || []), ...localNames])] }, 10, 'request.localName');
  }
  const headers = [], privacyHeaders = [];
  const fp = s.fingerprint, v = fp.values;
  const quoted = x => `"${x.replace(/["\\]/g, '')}"`;
  if (fp.enabled && fp.groups.navigator) {
    headers.push({ header: 'user-agent', operation: 'set', value: v.userAgent });
    const brands = BrowserIdentity.hints(v), fullBrands = BrowserIdentity.hints(v, true);
    const hintHeaders = { 'sec-ch-ua': brands?.map(b => `${quoted(b.brand)};v=${quoted(b.version)}`).join(', '), 'sec-ch-ua-mobile': v.mobile ? '?1' : '?0', 'sec-ch-ua-platform': quoted(v.uaPlatform), 'sec-ch-ua-arch': quoted(v.architecture), 'sec-ch-ua-bitness': quoted(v.bitness), 'sec-ch-ua-platform-version': quoted(v.platformVersion), 'sec-ch-ua-full-version': quoted(v.browserVersion), 'sec-ch-ua-full-version-list': fullBrands?.map(b => `${quoted(b.brand)};v=${quoted(b.version)}`).join(', '), 'sec-ch-ua-wow64': '?0', 'sec-ch-ua-model': quoted(v.uaModel), 'sec-ch-ua-form-factors': quoted(v.mobile ? 'Mobile' : 'Desktop') };
    for (const [header, value] of Object.entries(hintHeaders)) headers.push(v.clientHints ? { header, operation: 'set', value } : { header, operation: 'remove' });
  }
  if (fp.enabled && fp.groups.languages) headers.push({ header: 'accept-language', operation: 'set', value: v.languages.map((l, i) => i ? `${l};q=${Math.max(.1, 1 - i * .1).toFixed(1)}` : l).join(',') });
  if (s.privacy.referer) privacyHeaders.push({ header: 'referer', operation: 'remove' });
  if (s.privacy.enabled && s.privacy.gpc) privacyHeaders.push({ header: 'sec-gpc', operation: 'set', value: '1' });
  // Chrome attaches X-Client-Data (a per-installation variations identifier) to requests to Google services.
  if (s.privacy.enabled && s.privacy.stripIds) privacyHeaders.push({ header: 'x-client-data', operation: 'remove' });
  const excludedRequests = requestsOf('privacy');
  // Case-sensitive and query-only, exactly like removeParams: a match that the
  // transform would not change would otherwise redirect to the same URL.
  // Split into small groups (Chrome rejects regexes over 2 KB compiled); every
  // rule removes the whole list, so any single match always changes the URL.
  if (s.privacy.enabled && s.privacy.cleanUrls) for (let i = 0; i < CLEAN_PARAMS.length; i += CLEAN_GROUP) add('ads', { type: 'redirect', redirect: { transform: { queryTransform: { removeParams: CLEAN_PARAMS } } } }, { regexFilter: `^[^?#]*[?]([^#]*&)?(${CLEAN_PARAMS.slice(i, i + CLEAN_GROUP).join('|')})(=|&|#|$)`, isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame', 'sub_frame'], ...excludedRequests }, 30);
  // Independent of the warning switch: upgrading is protection, not a warning.
  if (s.threat.httpsUpgrade) {
    // Top-level navigations only (Chrome already upgrades mixed content).
    // Local and single-label hosts have no public certificate: exempt them.
    const exempt = [...new Set(skip('threat'))];
    add('network', { type: 'upgradeScheme' }, { regexFilter: '^http://', resourceTypes: ['main_frame'], ...(exempt.length ? { excludedRequestDomains: exempt } : {}) }, 30);
    for (const host of [...NET.loopback, ...NET.private, ...NET.ipv6, '[a-z0-9-]+']) add('allow', { type: 'allow' }, { regexFilter: `^http://([^/@]*@)?${host}(:[0-9]+)?/`, resourceTypes: ['main_frame'] }, 40);
  }
  // Identity headers follow the fingerprint module, the others the privacy module. One rule
  // while both have the same exceptions, so the headers stay together.
  const sameSites = JSON.stringify(skip('fingerprint')) === JSON.stringify(skip('privacy'));
  // A top-level navigation follows the destination only: the page opened from an
  // excepted site must get the same headers as the values its scripts will read.
  const addHeaders = (module, requestHeaders) => {
    const action = { type: 'modifyHeaders', requestHeaders };
    if (!skip(module).length) { add('headers', action, { resourceTypes: RESOURCE_TYPES }, HEADER_PRIORITY); return; }
    add('headers', action, { ...requestsOf(module), resourceTypes: ['main_frame'] }, HEADER_PRIORITY);
    add('headers', action, { ...baseOf(module), ...requestsOf(module), resourceTypes: RESOURCE_TYPES.filter(type => type !== 'main_frame') }, HEADER_PRIORITY);
  };
  if (sameSites && headers.length + privacyHeaders.length) addHeaders('fingerprint', [...headers, ...privacyHeaders]);
  if (!sameSites && headers.length) addHeaders('fingerprint', headers);
  if (!sameSites && privacyHeaders.length) addHeaders('privacy', privacyHeaders);
  if (s.privacy.enabled && s.privacy.fingerprinters) {
    add('fingerprint', { type: 'block' }, { ...baseOf('privacy'), requestDomains: FINGERPRINTER_DOMAINS, resourceTypes: RESOURCE_TYPES.filter(t => t !== 'main_frame') }, 10, 'request.fingerprinter');
    for (const urlFilter of FINGERPRINTER_PATHS) add('fingerprint', { type: 'block' }, { ...baseOf('privacy'), requestDomains: FINGERPRINTER_CDNS, urlFilter, isUrlFilterCaseSensitive: true, resourceTypes: RESOURCE_TYPES.filter(t => t !== 'main_frame') }, 10, 'request.fingerprinter');
  }
  if (s.privacy.enabled && s.privacy.unwrapLinks) {
    // The request to the redirect page is never sent; the service worker opens
    // the destination instead (background.mjs, webNavigation.onBeforeNavigate).
    for (const regexFilter of globalThis.BSUnwrap.filters) add('ads', { type: 'block' }, { regexFilter, isUrlFilterCaseSensitive: true, resourceTypes: ['main_frame'], ...excludedRequests }, 30, 'request.unwrapped');
  }
  if (s.enhanced.enabled && s.enhanced.trackers) for (const set of activeSets(s)) {
    const types = RESOURCE_TYPES.filter(t => t !== 'main_frame');
    if (set.trackers.length) add('ads', { type: 'block' }, { ...baseOf('enhanced'), requestDomains: set.trackers, resourceTypes: types }, 10, 'request.ruleset');
    for (const path of set.trackerPaths) add('ads', { type: 'block' }, { ...baseOf('enhanced'), requestDomains: path.domains, urlFilter: path.urlFilter, isUrlFilterCaseSensitive: true, resourceTypes: types }, 10, 'request.ruleset');
  }
  return { rules, categories, labels };
}
export function reachedLocalName(details, state) {
  const { settings: s, topAddress, paused: isPaused } = state;
  if (!s.enabled || !s.network.enabled || !s.network.names || isPaused || details.tabId < 0 || !details.ip || !topAddress) return null;
  if (details.type === 'main_frame' || !s.network.embedded && !['xmlhttprequest', 'websocket', 'webtransport', 'ping'].includes(details.type)) return null;
  const kind = localKind(details.ip);
  if (!kind || !s.network[kind] || localKind(topAddress)) return null;
  let host, top;
  try { host = new URL(details.url).hostname; top = new URL(details.initiator || '').hostname; } catch { return null; }
  if (!host || localKind(host) || !top || localKind(top) || host === top || matchesHost(top, [...s.excluded, ...s.network.exceptions])) return null;
  return host;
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
