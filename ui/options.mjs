// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { EVENTS, PRESETS, BROWSER_PRESETS, BrowserIdentity, CATEGORIES, RULE_SETS, SITE_MODULES } from '../src/core.mjs';
import { api, el, get, modules, sum, expireSavedStatus } from './common.mjs';
let state, section = location.hash.slice(1) || 'overview', pending = 0, saveFailed = false, browserDraftDirty = false;
const browserKeys = Object.keys(BrowserIdentity.create());
const navKeys = ['excluded', 'overview', ...modules, 'stats', 'general', 'about'];
// Project links shown in the "About" section.
const PROJECT = { repository: 'https://github.com/ppvikentiy/browser-security', licenseName: 'GNU General Public License v3', licenseURL: 'https://www.gnu.org/licenses/gpl-3.0.html' };
const t = key => BSLang(state?.settings.language || 'ru', key);
const panel = document.querySelector('#panel'), status = document.querySelector('#status');
const note = key => el('p', { className: 'note', text: t(key) });
const group = (title, ...children) => el('section', { className: 'settings-group' }, [...(title ? [el('h2', { text: t(title) })] : []), ...children]);
function showError(error) { status.textContent = `${t('error')}: ${error.message}`; status.className = 'error'; }
async function mutate(message, rerender = false) {
  if (!pending) saveFailed = false;
  pending++;
  if (!saveFailed) { status.textContent = t('saving'); status.className = 'saving'; }
  try {
    const result = await api(message); if (result.settings) state.settings = result.settings;
    if (rerender) await refresh();
    return true;
  } catch (error) { saveFailed = true; showError(error); return false; }
  finally {
    pending--;
    if (!pending && !saveFailed) { status.textContent = t(browserDraftDirty ? 'savedWithDraft' : 'saved'); status.className = browserDraftDirty ? 'pending' : ''; if (!browserDraftDirty) expireSavedStatus(status); }
  }
}
function field(path, type = 'boolean', options = {}) {
  const labelKey = options.label || (path.startsWith('fingerprint.values.') ? path.split('.').at(-1) : path);
  const label = el('label', { className: `field${type === 'list' ? ' block' : ''}` });
  const caption = el('span', { text: t(labelKey) }); label.append(caption);
  const value = get(state.settings, path); let input;
  if (type === 'select') {
    input = el('select');
    for (const [value, key] of options.items) input.append(el('option', { value, text: t(key) }));
    input.value = value;
  } else if (type === 'list') input = el('textarea', { value: value.join('\n'), spellcheck: false, rows: 4 });
  else input = el('input', { type: type === 'boolean' ? 'checkbox' : type, ...(type === 'boolean' ? { checked: value, className: 'switch' } : { value }), ...options.bounds });
  input.dataset.path = path; input.setAttribute('aria-label', t(labelKey));
  // The advertising-API switch controls three browser policies: show the first one that is not controllable.
  const troubled = key => { const s = state.privacyState[key]; return s && (s.error || ['controlled_by_other_extensions', 'not_controllable', 'unavailable'].includes(s.level)); };
  const privacyKey = ['webrtc.enabled', 'enhanced.vpn'].includes(path) ? 'webrtc' : ['privacy.referer', 'privacy.hyperlinkAuditing', 'privacy.prediction'].includes(path) ? path.split('.')[1] : path === 'privacy.adApis' ? ['topics', 'fledge', 'adMeasurement'].find(troubled) || 'topics' : null;
  const privacy = privacyKey && state.privacyState[privacyKey];
  if (privacy && (privacy.error || ['controlled_by_other_extensions', 'not_controllable', 'unavailable'].includes(privacy.level))) caption.append(el('small', { className: 'control-warning', text: t(privacy.error || privacy.level === 'unavailable' ? 'settingUnavailable' : privacy.level) }));
  input.addEventListener('change', async () => {
    const next = type === 'boolean' ? input.checked : type === 'number' ? Number(input.value) : type === 'list' ? input.value.split('\n').map(v => v.trim()).filter(Boolean) : input.value;
    if (!input.checkValidity()) { input.reportValidity(); return; }
    let message = { type: 'patch', path, value: next };
    if (path.startsWith('fingerprint.values.')) message = { type: 'merge', patch: { fingerprint: { preset: 'custom', values: { [path.split('.').at(-1)]: next } } } };
    if (path === 'fingerprint.values.fonts') message.patch.fingerprint.groups = { fonts: true };
    if (path === 'fingerprint.values.language') message = { type: 'merge', patch: { fingerprint: { values: { language: next, languages: [next, ...state.settings.fingerprint.values.languages.filter(l => l !== next)] } } } };
    if (path === 'fingerprint.values.languages' && next.length) message = { type: 'merge', patch: { fingerprint: { values: { language: next[0], languages: next } } } };
    const ok = await mutate(message, ['language', 'theme', 'reducedMotion', 'enabled', 'fingerprint.enabled', 'statistics', 'enhanced.enabled', 'enhanced.trackers', 'enhanced.warnings'].includes(path) || !!privacyKey);
    if (!ok) {
      // Another settings window may have changed the switch since rendering.
      // Revert to the current confirmed state, never the captured initial one.
      const confirmed = get(state.settings, path);
      if (type === 'boolean') input.checked = confirmed;
      else input.value = type === 'list' ? confirmed.join('\n') : confirmed;
    }
  });
  label.append(input);
  if (type === 'list') label.append(el('small', { text: t(options.domain ? 'domainHint' : 'listHint') }));
  return label;
}
const toggles = (module, keys) => group(null, ...keys.map(key => field(`${module}.${key}`)));
const domains = path => field(path, 'list', { domain: true });
function render() {
  if (!navKeys.includes(section)) section = 'overview';
  document.documentElement.lang = state.settings.language;
  document.documentElement.dataset.theme = state.settings.theme;
  document.body.classList.toggle('reduced-motion', state.settings.reducedMotion);
  document.querySelector('#title').textContent = t(section);
  document.querySelector('#global-label').textContent = t('enabled');
  document.querySelector('#global-enabled').checked = state.settings.enabled;
  document.querySelector('#local-note').textContent = t('localOnly');
  const nav = document.querySelector('#nav'); nav.replaceChildren(); nav.setAttribute('aria-label', t('settings'));
  for (const key of navKeys) nav.append(el('a', { href: `#${key}`, text: t(key), className: section === key ? 'active' : '', ...(section === key ? { 'aria-current': 'page' } : {}) }));
  const reset = document.querySelector('#reset'); reset.hidden = !modules.includes(section); reset.textContent = t('reset');
  panel.replaceChildren();
  if (state.error) panel.append(el('p', { className: 'error', text: `${t('error')}: ${state.error}` }));
  switch (section) {
    case 'overview': {
      const list = group(null);
      for (const m of modules) list.append(el('div', { className: 'module-row' }, [el('a', { href: `#${m}`, text: t(m) }), el('span', { className: 'module-state', text: t(state.settings[m].enabled ? 'on' : 'off') }), el('input', { className: 'switch', type: 'checkbox', checked: state.settings[m].enabled, 'aria-label': t(m), onchange: event => mutate({ type: 'patch', path: `${m}.enabled`, value: event.target.checked }, true) })]));
      panel.append(list);
      const sites = Object.values(state.stats.sites), total = sites.reduce((n, s) => n + sum(s.counts), 0);
      panel.append(el('p', { className: 'note', text: `${t('actions')}: ${total.toLocaleString()} · ${t('sites')}: ${sites.length}` }));
      break;
    }
    case 'focus': {
      const events = el('div', { className: 'event-grid' });
      for (const event of EVENTS) events.append(el('label', { className: 'event' }, [el('input', { type: 'checkbox', checked: state.settings.focus.events.includes(event), 'data-event': event, onchange: () => mutate({ type: 'patch', path: 'focus.events', value: [...events.querySelectorAll('input:checked')].map(n => n.dataset.event) }) }), document.createTextNode(event)]));
      panel.append(toggles('focus', ['enabled', 'strict', 'devtools']), note('devtoolsNote'), group('events', events), note('focusNote')); break;
    }
    case 'fingerprint': renderFingerprint(); break;
    case 'network': panel.append(toggles('network', ['enabled', 'loopback', 'private', 'ipv6', 'embedded', 'names']), note('networkNote')); break;
    case 'webrtc': panel.append(group(null, field('webrtc.enabled'), field('webrtc.policy', 'select', { items: ['default_public_interface_only', 'disable_non_proxied_udp'].map(v => [v, v]) }), note('globalNote'))); break;
    case 'ads': panel.append(toggles('ads', ['enabled', 'network', 'lists', 'telemetry', 'cosmetic', 'popups']), note('telemetryNote'), note('listsNote'), group('customRules', domains('ads.domains'), field('ads.selectors', 'list'))); break;
    case 'privacy': panel.append(toggles('privacy', ['enabled', 'broad', 'lists', 'cleanUrls', 'unwrapLinks', 'stripIds', 'fingerprinters', 'gpc']), note('privacyExtraNote'), note('gpcNote'), group(null, domains('privacy.domains')), group('browserPrivacy', note('globalNote'), field('privacy.referer'), field('privacy.hyperlinkAuditing'), field('privacy.prediction'), field('privacy.adApis'), note('adApisNote'))); break;
    case 'egress': panel.append(toggles('egress',['enabled','warnings']),note('egressNote'),group(null,domains('egress.trusted'),domains('egress.blocked')),el('button',{text:t('clearEgress'),onclick:()=>mutate({type:'clearEgress'},true)}),renderEgress()); break;
    case 'device': panel.append(toggles('device', ['enabled', 'storage', 'indexedDB', 'cache', 'media', 'geolocation', 'clipboard', 'lockdown']), note('deviceNote'), note('clipboardNote')); break;
    case 'threat': panel.append(toggles('threat', ['httpsUpgrade']), note('httpsUpgradeNote'), toggles('threat', ['enabled', 'http', 'hosts', 'stacked', 'structure', 'redirects']), group(null, field('threat.threshold', 'number', { bounds: { min: 2, max: 30, step: 1 } }), domains('threat.domains'), domains('threat.whitelist')), note('threatNote')); break;
    case 'enhanced': renderEnhanced(); break;
    case 'copy': panel.append(toggles('copy', ['enabled', 'highlight']), group(null, field('copy.color', 'color'), field('copy.opacity', 'number', { bounds: { min: 0, max: 100 } })), note('copyNote')); break;
    case 'excluded': panel.append(group(null, domains('excluded')), note('globalNote'), note('excludedModulesNote')); break;
    case 'general': panel.append(group(null, field('language', 'select', { items: [['ru', 'Русский'], ['en', 'English'], ['uk', 'Українська']] }), field('theme', 'select', { items: [['light', 'light'], ['dark', 'dark']] }), field('reducedMotion'))); break;
    case 'stats': renderStats(); break;
    case 'about': panel.append(renderAbout()); break;
  }
  // Every module that can act per site gets its own list of sites where only it is off.
  if (SITE_MODULES.includes(section)) panel.append(group('siteExceptions', field(`${section}.exceptions`, 'list', { domain: true, label: 'moduleExceptions' }), note(['ads', 'privacy'].includes(section) ? 'moduleExceptionsListsNote' : 'moduleExceptionsNote')));
}
function fpStatus() {
  const node = document.querySelector('#fingerprint-state'); if (!node) return;
  const key = !state.settings.enabled ? 'globalDisabled' : !state.settings.fingerprint.enabled ? 'fpDisabled' : '';
  node.textContent = key ? t(key) : ''; node.hidden = !key;
}
const applyProfile = (patch, groups) => mutate({ type: 'merge', patch: { fingerprint: { ...patch, enabled: true, groups: Object.fromEntries(groups.map(group => [group, true])) } } }, true);
function profileRow(label, select, apply) {
  return el('div', { className: 'profile-row' }, [el('label', { htmlFor: select.id, text: t(label) }), select, el('button', { type: 'button', text: t('apply'), onclick: apply })]);
}
function syncProfile(select, value) {
  if (![...select.options].some(option => option.value === value)) select.append(el('option', { value, text:value }));
  select.value = value;
}
function renderFingerprint() {
  panel.append(group(null, field('fingerprint.enabled'), el('p', { id: 'fingerprint-state', className: 'note' }), field('fingerprint.mode', 'select', { items: ['domain', 'session', 'page', 'random'].map(v => [v, v]) })));
  fpStatus();
  panel.append(browserEditor(), group('browserProtection', field('fingerprint.groups.userAgent', 'boolean', { label: 'userAgentJS' }), field('fingerprint.groups.navigator', 'boolean', { label: 'navigator' }), field('fingerprint.groups.workers', 'boolean', { label: 'workers' })), group('navigator', ...['platform', 'navVendor', 'uaPlatform', 'mobile', 'architecture', 'bitness', 'platformVersion', 'uaModel'].map(key => fpValue(key))));
  const select = el('select', { id: 'device-profile', 'aria-label': t('deviceProfile') });
  for (const key of ['desktop', 'laptop', 'mobile', 'custom']) select.append(el('option', { value: key, text: t(key), selected: state.settings.fingerprint.preset === key }));
  panel.append(group('hardwareTab', profileRow('deviceProfile', select, () => applyProfile({ preset: select.value, ...(PRESETS[select.value] ? { values: PRESETS[select.value] } : {}) }, ['screen', 'window', 'dpr', 'cpu', 'memory', 'webgl'])), field('fingerprint.groups.mediaQueries', 'boolean', { label:'mediaQueries' })));
  const groups = { screen: ['width', 'height', 'availWidth', 'availHeight','colorDepth'], window: ['innerWidth', 'innerHeight', 'outerWidth', 'outerHeight'], dpr: ['dpr'], cpu: ['cpu'], memory: ['memory'], battery: ['batteryLevel', 'charging', 'chargingTime', 'dischargingTime'], webgl: ['vendor', 'renderer'], canvas: ['noise'], fonts: ['fonts'], timezone: ['timezone', 'offset'], languages: ['language', 'languages'], connection:['effectiveType','rtt','downlink','saveData'], hardware:[], audio:[],voices:[] };
  for (const [key, values] of Object.entries(groups)) {
    const fields = [];
    if (key === 'languages' || key === 'timezone') {
      const select = el('select', { id: `${key}-profile`, 'aria-label': t(key === 'languages' ? 'languageProfile' : 'timezoneProfile') });
      const choices = key === 'languages' ? ['ru-RU', 'uk-UA', 'en-US', 'de-DE'] : ['Europe/Berlin', 'Europe/Moscow', 'Europe/Kyiv', 'America/New_York', 'Asia/Tokyo', 'UTC'];
      for (const choice of choices) select.append(el('option', { value: choice, text: choice }));
      select.dataset.profile = key === 'languages' ? 'language' : 'timezone';
      syncProfile(select, state.settings.fingerprint.values[select.dataset.profile]);
      fields.push(profileRow(key === 'languages' ? 'languageProfile' : 'timezoneProfile', select, () => applyProfile({ values: key === 'languages' ? { language: select.value, languages: [select.value, select.value.split('-')[0]] } : { timezone: select.value, offset: '' } }, [key])));
    }
    panel.append(group(null, field(`fingerprint.groups.${key}`, 'boolean', { label: key }), ...fields, ...values.map(fpValue)));
  }
  panel.append(group(null,fpValue('maxTouchPoints'),note('coverageNote')));
}
function fpValue(key) {
  if(key === 'effectiveType') return field('fingerprint.values.effectiveType','select',{items:['slow-2g','2g','3g','4g'].map(value=>[value,value])});
  const value = state.settings.fingerprint.values[key];
  const bounds = ['width', 'height', 'availWidth', 'availHeight', 'innerWidth', 'innerHeight', 'outerWidth', 'outerHeight'].includes(key) ? { min: 1, max: 20000, step: 1 } : key === 'dpr' ? { min: .25, max: 8, step: .25 } : key === 'cpu' ? { min: 1, max: 128, step: 1 } : key === 'memory' ? { min: .25, max: 64, step: .25 } : key === 'noise' ? { min: 0, max: 50, step: 1 } : key === 'batteryLevel' ? { min: 0, max: 100, step: 1 } : { min: 0, step: 1 };
  return field(`fingerprint.values.${key}`, Array.isArray(value) ? 'list' : typeof value === 'number' ? 'number' : typeof value === 'boolean' ? 'boolean' : 'text', { label: key === 'language' ? 'primaryLanguage' : key === 'languages' ? 'preferredLanguages' : key === 'fonts' ? 'allowedFonts' : key, bounds: typeof value === 'number' ? bounds : undefined });
}
function browserEditor() {
  browserDraftDirty = false;
  const v = state.settings.fingerprint.values, form = el('form', { className: 'browser-editor' });
  const control = (key, label, options) => {
    let input;
    if (Array.isArray(options)) { input = el('select'); for (const [value, text] of options) input.append(el('option', { value, text: t(text) })); }
    else input = el('input', { type: 'text', ...options });
    input.id = `browser-${key}`; input.dataset.browser = key;
    form.append(el('label', { className: 'field', htmlFor: input.id }, [el('span', { text: t(label) }), input]));
    return input;
  };
  const preset = control('preset', 'browserProfile', [...Object.entries(BROWSER_PRESETS).map(([id, p]) => [id, p.label]), ['custom', 'custom']]);
  const family = control('family', 'browserFamily', BrowserIdentity.families.map(key => [key, key === 'custom' ? 'custom' : { chrome: 'Chrome', edge: 'Microsoft Edge', firefox: 'Firefox', safari: 'Safari' }[key]]));
  const version = control('version', 'browserVersion', { required: true, maxLength: 32 });
  const os = control('os', 'browserOS', [['windows', 'Windows'], ['mac', 'macOS'], ['android', 'Android'], ['linux', 'Linux'], ['custom', 'customOS']]);
  const customOS = control('customOSName', 'customOSName', { maxLength: 100, pattern: '[A-Za-z0-9][A-Za-z0-9 ._+\\-]{0,99}', placeholder: 'Example OS' });
  const engine = control('engine', 'engineVersion', { maxLength: 32 });
  const brand = control('brand', 'browserBrand', { maxLength: 100 });
  const hints = el('input', { type: 'checkbox', className: 'switch', 'data-browser': 'hints', 'aria-label': 'Client Hints' });
  const hintsRow = el('label', { className: 'field' }, [el('span', { text: 'Client Hints' }), hints]); form.append(hintsRow);
  const raw = el('textarea', { id: 'browser-ua', 'data-browser': 'userAgent', 'aria-label': 'User-Agent', rows: 3, spellcheck: false, maxLength: 4096 });
  form.append(el('label', { className: 'field block', htmlFor: raw.id }, [el('span', { text: 'User-Agent' }), raw]));
  let rawChanged = false, engineChanged = false;
  function visibility() {
    engine.disabled = !['edge', 'custom'].includes(family.value);
    brand.disabled = family.value !== 'custom'; hints.disabled = family.value !== 'custom';
    os.disabled = family.value === 'safari'; if (os.disabled) os.value = 'mac';
    customOS.disabled = os.value !== 'custom'; customOS.required = !customOS.disabled;
  }
  function populate(values) {
    family.value = values.browserFamily; version.value = values.browserVersion; os.value = values.browserOS; customOS.value = values.customOSName || '';
    engine.value = values.engineVersion; brand.value = values.browserBrand; hints.checked = values.clientHints; raw.value = values.userAgent;
    rawChanged = false; engineChanged = false; visibility();
  }
  function draft() { return BrowserIdentity.create({ family: family.value, version: version.value, os: os.value, customOSName: customOS.value, engineVersion: engine.value, userAgent: raw.value, brand: brand.value, clientHints: hints.checked }); }
  populate(v); preset.value = state.settings.fingerprint.browserPreset;
  form.addEventListener('input', () => { browserDraftDirty = true; status.textContent = t('browserDraft'); status.className = 'pending'; });
  preset.addEventListener('change', () => { browserDraftDirty = true; if (preset.value !== 'custom') populate(BROWSER_PRESETS[preset.value]); });
  for (const input of [family, version, os, customOS, engine, brand, hints]) input.addEventListener('change', () => {
    preset.value = 'custom'; rawChanged = false;
    browserDraftDirty = true;
    if (input === engine) engineChanged = true;
    if ((input === version || input === family) && !engineChanged) engine.value = `${version.value.split('.')[0]}.0.0.0`;
    visibility();
    try { if (family.value !== 'custom') { const values = draft(); raw.value = values.userAgent; engine.value = values.engineVersion; brand.value = values.browserBrand; hints.checked = values.clientHints; } } catch { /* Keep unfinished values until Apply. */ }
  });
  raw.addEventListener('input', () => { rawChanged = true; preset.value = 'custom'; });
  form.append(note('browserIdentityNote'), el('div', { className: 'form-actions' }, [el('button', { type: 'submit', 'data-apply': 'browser', text: t('applyBrowser'), className: 'primary' })]));
  form.addEventListener('submit', async event => {
    event.preventDefault();
    try {
      let values = rawChanged ? { ...BrowserIdentity.identify(raw.value), userAgent: raw.value } : draft();
      if (rawChanged && os.value === 'custom' && values.browserFamily !== 'custom') values = { ...BrowserIdentity.create({ family: values.browserFamily, version: values.browserVersion, engineVersion: values.engineVersion, os: 'custom', customOSName: customOS.value }), userAgent: raw.value };
      if (rawChanged && values.browserFamily === 'custom') values = BrowserIdentity.create({ family: 'custom', version: version.value, os: os.value, customOSName: customOS.value, engineVersion: engine.value, userAgent: raw.value, brand: brand.value || 'Custom Browser', clientHints: family.value === 'custom' && hints.checked });
      await applyProfile({ browserPreset: preset.value, values }, ['userAgent', 'navigator']);
    } catch (error) { showError(error); }
  });
  return group('browserIdentity', form);
}
// "Enhanced protection": rule sets with neutral names (the settings must not
// reveal a country), set trackers, warning banner, "With VPN" mode.
function renderEnhanced() {
  const e = state.settings.enhanced, sets = el('div', { className: 'rule-sets' });
  const chips = items => el('div', { className: 'rule-set-chips' }, items.map(text => el('code', { className: 'chip', text })));
  const row = (label, hint, items, off) => el('div', { className: `rule-set-row${off ? ' off' : ''}` }, [el('div', { className: 'rule-set-label' }, [el('strong', { text: `${t(label)} · ${items.length}` }), el('small', { text: t(hint) })]), chips(items)]);
  for (const [id, set] of Object.entries(RULE_SETS)) {
    const blocked = [...set.trackers, ...set.trackerPaths.map(path => `${path.domains[0]}${path.urlFilter}`)];
    sets.append(el('article', { className: 'rule-set' }, [
      el('label', { className: 'rule-set-head' }, [el('input', { type: 'checkbox', checked: e.sets.includes(id), 'data-set': id, 'aria-label': t(id), onchange: () => mutate({ type: 'patch', path: 'enhanced.sets', value: [...sets.querySelectorAll('input[data-set]:checked')].map(n => n.dataset.set) }) }), el('span', { text: t(id) })]),
      row('setBlocked', 'setBlockedHint', blocked, !e.trackers),
      row('setWarned', 'setWarnedHint', set.warn, !e.warnings)]));
  }
  panel.append(toggles('enhanced', ['enabled']), note('enhancedNote'),
    group('enhancedSets', sets),
    group(null, field('enhanced.trackers'), field('enhanced.warnings'), field('enhanced.vpn'), note('vpnNote')),
    group('enhancedCustom', domains('enhanced.warnDomains'), domains('enhanced.allowDomains'), field('enhanced.warnText', 'text', { bounds: { maxLength: 300, placeholder: t('noticeText') } }), note('warnTextNote')),
    group('statisticsGroup', field('statistics'), note('statisticsNote')));
}
function renderStats() {
  if(!state.networkCounters) panel.append(note('networkCountersUnavailable'));
  const records = Object.entries(state.stats.sites).sort((a, b) => b[1].updated - a[1].updated);
  const table = el('table');
  table.append(el('thead', {}, [el('tr', {}, ['host', ...CATEGORIES, 'total'].map(key => el('th', { text: t(key), scope: 'col' })))]));
  const body = el('tbody');
  for (const [host, data] of records) {
    const operations = CATEGORIES.flatMap(category => Object.entries(data.breakdown?.[category] || {}).map(([operation, count]) => ({ category, operation, count })));
    body.append(el('tr', {}, [el('td', { text: host }), ...CATEGORIES.map(c => el('td', { text: data.counts[c] || 0 })), el('td', { text: sum(data.counts) })]));
    if (operations.length) {
      const detailRow = el('tr', { className: 'stats-detail' });
      const detail = el('table', { className: 'operation-table', 'aria-label': `${t('operations')} · ${host}` }, [el('thead', {}, [el('tr', {}, ['category', 'operation', 'actions'].map(key => el('th', { text: t(key), scope: 'col' })))]), el('tbody', {}, operations.sort((a, b) => b.count - a.count || a.operation.localeCompare(b.operation)).map(({ category, operation, count }) => el('tr', {}, [el('td', { text: t(category) }), el('td', {}, [el('code', { text: operation })]), el('td', { text: count.toLocaleString() })])))]);
      detailRow.append(el('td', { colSpan: CATEGORIES.length + 2 }, [detail])); body.append(detailRow);
    }
  }
  table.append(body);
  panel.append(group(null, field('statistics'), note('statisticsNote')));
  if (!state.settings.statistics) panel.append(el('p', { className: 'empty', text: t('statisticsOff') }));
  panel.append(el('button', { text: t('clear'), onclick: () => mutate({ type: 'clearStats' }, true) }), records.length ? el('div', { className: 'table-wrap' }, [table]) : el('p', { className: 'empty', text: t('noStats') }), note('statsNote'));
}
// Outgoing-data report: grouped by source page, one readable card per
// destination with badges for sensitive categories, compact metadata and the
// field names as chips. The most important records (password/card sent to
// another site) come first.
// IP addresses have no registrable domain: each address is its own site.
const siteOf = host => { if (host.includes(':') || /^\d+(\.\d+){3}$/.test(host)) return host; const labels = host.split('.'); return labels.length > 2 && labels.at(-1).length === 2 && labels.at(-2).length <= 3 ? labels.slice(-3).join('.') : labels.slice(-2).join('.'); };
const sameSite = (a, b) => a === b || siteOf(a) === siteOf(b);
const sensitive = record => record.categories.some(category => category === 'password' || category === 'card');
function bytes(size) {
  if (size === null) return null;
  const units = [[t('unitB'), 1], [t('unitKB'), 1024], [t('unitMB'), 1048576]], [unit, scale] = [...units].reverse().find(([, value]) => size >= value) || units[0];
  return `${new Intl.NumberFormat(state.settings.language, { maximumFractionDigits: scale === 1 ? 0 : 1 }).format(size / scale)} ${unit}`;
}
function ago(time) {
  const seconds = Math.round((time - Date.now()) / 1000), format = new Intl.RelativeTimeFormat(state.settings.language, { numeric: 'auto' });
  return Math.abs(seconds) < 60 ? format.format(seconds, 'second') : Math.abs(seconds) < 3600 ? format.format(Math.round(seconds / 60), 'minute') : format.format(Math.round(seconds / 3600), 'hour');
}
function egressCard(record) {
  const third = !sameSite(record.host, record.sourceHost), blocked = state.settings.egress.blocked.includes(record.host);
  const badges = [el('span', { className: `badge ${third ? 'badge-third' : 'badge-same'}`, text: t(third ? 'thirdParty' : 'sameSite') }),
    ...record.categories.filter(category => category !== 'other').map(category => el('span', { className: `badge ${category === 'password' || category === 'card' ? 'badge-danger' : 'badge-info'}`, text: t(`egress.${category}`) }))];
  const meta = [record.kind, record.method, bytes(record.size), record.count > 1 ? `×${record.count}` : null, record.initiator ? `${t('initiator')}: ${record.initiator}` : null, record.updated ? ago(record.updated) : null].filter(Boolean).join(' · ');
  const shown = record.fields.slice(0, 12);
  const fields = record.fields.length ? el('div', { className: 'egress-fields', title: record.fields.join(', ') }, [...shown.map(name => el('code', { className: 'chip', text: name })), ...(record.fields.length > shown.length ? [el('span', { className: 'chip chip-more', text: `+${record.fields.length - shown.length}` })] : [])])
    : el('p', { className: 'egress-nofields', text: t('egressNoFields') });
  const action = el('button', { className: 'egress-block', text: t(blocked ? 'hostBlocked' : 'blockHost'), title: `${t('blockHost')}: ${record.host}`, disabled: !state.settings.egress.enabled || blocked, onclick: () => mutate({ type: 'blockEgress', host: record.host }, true) });
  return el('article', { className: `egress-item${sensitive(record) && third ? ' egress-alert' : ''}` }, [
    el('div', { className: 'egress-body' }, [el('div', { className: 'egress-dest' }, [el('span', { className: 'egress-host', text: record.host }), ...badges]), el('p', { className: 'egress-meta', text: meta }), fields]),
    action
  ]);
}
function renderEgress() {
  const wrapper = el('div', { id: 'egress-report', className: 'egress-report' }), records = state.egress || [];
  if (!records.length) { wrapper.append(el('p', { className: 'note', text: t('egressEmpty') })); return wrapper; }
  const list = records.slice(0, 100), groups = new Map();
  const rank = record => (sensitive(record) && !sameSite(record.host, record.sourceHost) ? 0 : sensitive(record) ? 1 : !sameSite(record.host, record.sourceHost) ? 2 : 3);
  for (const record of [...list].sort((a, b) => rank(a) - rank(b) || b.updated - a.updated)) {
    if (!groups.has(record.sourceHost)) groups.set(record.sourceHost, []);
    groups.get(record.sourceHost).push(record);
  }
  const hosts = new Set(list.map(record => record.host)).size, attempts = list.reduce((sum, record) => sum + (record.count || 1), 0), alerts = list.filter(record => sensitive(record) && !sameSite(record.host, record.sourceHost)).length;
  wrapper.append(el('div', { className: 'egress-summary' }, [
    el('span', { text: `${t('egressRecipientsCount')}: ${hosts}` }), el('span', { text: `${t('egressAttemptsCount')}: ${attempts}` }),
    el('span', { className: alerts ? 'summary-alert' : '', text: `${t('egressSensitiveCount')}: ${alerts}` })]));
  for (const [source, items] of groups) wrapper.append(el('section', { className: 'egress-group' }, [el('h3', { className: 'egress-source' }, [el('span', { className: 'egress-source-label', text: `${t('sourceSite')}: ` }), el('strong', { text: source }), el('span', { className: 'egress-source-count', text: ` · ${items.length}` })]), ...items.map(egressCard)]));
  return wrapper;
}
// About: product identity, repository, license and bundled legal documents.
// Bundled documents open in ui/document.html, which shows them as plain text.
function renderAbout() {
  const external = (href, text) => el('a', { className: 'about-link', href, text, target: '_blank', rel: 'noopener noreferrer' });
  const bundled = (file, text) => el('a', { className: 'about-link', href: `document.html?file=${encodeURIComponent(file)}`, text, target: '_blank' });
  const row = (label, ...value) => el('div', { className: 'about-row' }, [el('dt', { text: t(label) }), el('dd', {}, value)]);
  return el('section', { className: 'about', id: 'about' }, [
    el('div', { className: 'about-head' }, [el('img', { src: '../assets/icon-48.png', alt: '', width: 48, height: 48 }), el('div', {}, [el('h2', { text: 'Browser Security Shield' }), el('p', { className: 'note', text: t('aboutTagline') })])]),
    el('dl', { className: 'about-list' }, [
      row('aboutVersion', document.createTextNode(chrome.runtime.getManifest().version)),
      row('aboutRepository', external(PROJECT.repository, PROJECT.repository.replace(/^https:\/\//, ''))),
      row('aboutLicense', external(PROJECT.licenseURL, PROJECT.licenseName), document.createTextNode(' · '), bundled('LICENSE', t('aboutLicenseFile'))),
      row('aboutDocuments', bundled('SECURITY.md', t('aboutSecurity')), document.createTextNode(' · '), bundled('THIRD-PARTY-NOTICES.md', t('aboutNotices')), document.createTextNode(' · '), bundled(state.settings.language === 'en' ? 'README.md' : 'README-RU.md', t('aboutDocs')))
    ]),
    el('p', { className: 'note about-disclaimer', text: t('aboutDisclaimer') })
  ]);
}
async function refresh() { state = await api({ type: 'state' }); render(); }
document.querySelector('#global-enabled').addEventListener('change', event => mutate({ type: 'patch', path: 'enabled', value: event.target.checked }, true));
document.querySelector('#reset').addEventListener('click', () => mutate({ type: 'reset', module: section }, true));
window.addEventListener('hashchange', () => { section = location.hash.slice(1); if (browserDraftDirty) { browserDraftDirty = false; status.textContent = ''; status.className = ''; } if (state) { if(section === 'egress') void refresh().catch(showError);else render(); } });
chrome.storage.onChanged.addListener((changes, area) => {
  if (state && area === 'session' && changes.egressReports) { api({type:'state'}).then(result=>{state.egress=result.egress;if(section === 'egress')panel.querySelector('#egress-report')?.replaceWith(renderEgress());}).catch(showError);return; }
  if (!state || area !== 'local') return;
  if (changes.stats) { state.stats = changes.stats.newValue; if (['stats', 'overview'].includes(section) && !pending) render(); }
  if (changes.settings) {
    state.settings = changes.settings.newValue;
    document.querySelector('#global-enabled').checked = state.settings.enabled;
    document.querySelector('#global-label').textContent = t('enabled');
    document.body.classList.toggle('reduced-motion', state.settings.reducedMotion);
    document.documentElement.dataset.theme = state.settings.theme;
    fpStatus();
    const previous = changes.settings.oldValue?.fingerprint;
    const identityChanged = previous?.browserPreset !== state.settings.fingerprint.browserPreset || browserKeys.some(key => previous?.values?.[key] !== state.settings.fingerprint.values[key]);
    if (!pending && (changes.settings.oldValue?.language !== state.settings.language || section === 'fingerprint' && identityChanged && !browserDraftDirty)) render();
    else for (const input of panel.querySelectorAll('[data-path]')) {
      if (input === document.activeElement) continue;
      const value = get(state.settings, input.dataset.path);
      if (input.type === 'checkbox') input.checked = value; else input.value = Array.isArray(value) ? value.join('\n') : value;
    }
    for (const input of panel.querySelectorAll('[data-event]')) input.checked = state.settings.focus.events.includes(input.dataset.event);
    for (const select of panel.querySelectorAll('[data-profile]')) {
      const key = select.dataset.profile;
      if (previous?.values?.[key] !== state.settings.fingerprint.values[key]) syncProfile(select, state.settings.fingerprint.values[key]);
    }
    const deviceProfile = panel.querySelector('#device-profile');
    if (deviceProfile && previous?.preset !== state.settings.fingerprint.preset) deviceProfile.value = state.settings.fingerprint.preset;
  }
});
await refresh().catch(showError);
