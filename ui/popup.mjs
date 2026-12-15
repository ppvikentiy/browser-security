// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { api, el, modules, sum, expireSavedStatus } from './common.mjs';
let state, tabId, refreshId = 0, pending = 0, saveFailed = false, view;
const t = key => BSLang(state?.settings.language || 'ru', key);
const panel = document.querySelector('#popup-panel'), status = document.querySelector('#status'), globalToggle = document.querySelector('#global-enabled');
function error(e) { status.textContent = `${t('error')}: ${e.message}`; status.className = 'error'; }
async function update(message) {
  if (!pending) saveFailed = false;
  pending++; status.textContent = t('saving'); status.className = 'saving';
  try { await api(message); await refresh(); }
  catch (e) { saveFailed = true; error(e); await refresh().catch(() => {}); }
  finally { if (!--pending && !saveFailed) { status.textContent = t('saved'); status.className = ''; expireSavedStatus(status); } }
}
function createView() {
  const inputs = new Map(), labels = new Map();
  const rows = modules.map(module => {
    const label = el('span', { className: 'label label-title' }); labels.set(module, label);
    const input = el('input', { className: 'switch', type: 'checkbox', onchange: event => update({ type: 'patch', path: `${module}.enabled`, value: event.target.checked }) });
    inputs.set(module, input); return el('label', { className: 'field row' }, [label, input]);
  });
  const hostLabel = document.createTextNode(''), host = el('strong');
  const pause = el('button', { onclick: () => update({ type: 'pause', tabId, value: !state.tab?.paused }) });
  const exclude = el('button', { onclick: () => update({ type: 'exclude', tabId }) });
  const hint = el('p', { className: 'hint' }), gaps = el('p', { className: 'hint coverage-gaps' }), settings = el('a', { className: 'settings-link', href: 'options.html', target: '_blank' });
  const about = el('a', { className: 'about-link', href: 'options.html#about', target: '_blank' });
  const credit = document.createTextNode('');
  const egress=el('section',{className:'egress-preview',hidden:true});
  // Site card first (context for every switch), then the only scroll area,
  // then a fixed footer that also hosts the save status without moving layout.
  panel.replaceChildren(
    el('section', { className: 'site-info' }, [el('p', { className: 'host-line' }, [hostLabel, host]), hint, gaps, el('div', { className: 'popup-actions' }, [pause, exclude])]),
    el('div', { className: 'module-controls' }, [...rows, egress]),
    el('div', { className: 'footer' }, [el('span', { className: 'footer-links' }, [settings, about]), status, el('div', { className: 'footer-powered' }, [credit, el('a', { href: 'https://github.com/ppvikentiy/security-browser-ex', target: '_blank', rel: 'noopener noreferrer', text: 'Browser Security Shield · ppvikentiy' })])]));
  // A fade at the bottom edge shows that the module list continues below.
  const list = panel.querySelector('.module-controls');
  const updateFade = () => list.classList.toggle('more-below', list.scrollTop + list.clientHeight < list.scrollHeight - 2);
  list.addEventListener('scroll', updateFade, { passive: true }); addEventListener('resize', updateFade);
  return { inputs, labels, hostLabel, host, pause, exclude, hint, gaps, settings, about, credit, egress, updateFade };
}
async function refresh() {
  const id = ++refreshId, next = await api({ type: 'state', tabId });
  if (id !== refreshId) return;
  state = next;
  document.documentElement.lang = state.settings.language;
  document.documentElement.dataset.theme = state.settings.theme;
  document.body.classList.toggle('reduced-motion', state.settings.reducedMotion);
  document.documentElement.classList.toggle('reduce-motion', state.settings.reducedMotion);
  document.querySelector('#popup-title').textContent = t('quickActions');
  document.querySelector('#popup-master-label').textContent = t('extension');
  document.querySelector('#popup-master-sub').textContent = t('allModules');
  globalToggle.disabled = false; globalToggle.checked = state.settings.enabled; globalToggle.setAttribute('aria-label', t('enabled'));
  view ||= createView();
  const tab = state.tab, available = !!tab?.url;
  for (const module of modules) {
    // A module switched off for this site only is marked; its switch still shows the global state.
    view.labels.get(module).textContent = tab?.modulesOff?.includes(module) ? `${t(module)} · ${t('offHere')}` : t(module);
    const input = view.inputs.get(module); input.checked = state.settings[module].enabled; input.setAttribute('aria-label', t(module));
  }
  const chip = !state.settings.enabled ? 'off' : tab?.paused ? 'paused' : tab?.excluded ? 'inExceptions' : available ? 'protected' : 'unavailable';
  view.hostLabel.textContent = `${t('currentSite')}: `; view.host.textContent = available ? tab.host : '—';
  // Short labels keep both actions on one line; the full wording stays in title/aria-label.
  view.pause.textContent = t(tab?.paused ? 'popupResume' : 'popupPause'); view.pause.title = t(tab?.paused ? 'resume' : 'pause'); view.pause.setAttribute('aria-label', view.pause.title); view.pause.disabled = !available;
  view.exclude.textContent = t(tab?.excluded ? 'popupExcluded' : 'popupExclude'); view.exclude.title = t(tab?.excluded ? 'inExceptions' : 'addException'); view.exclude.setAttribute('aria-label', view.exclude.title); view.exclude.disabled = !available || tab?.excluded;
  view.updateFade();
  // One short line; the counter caveat of store builds goes to the tooltip.
  view.hint.textContent = state.settings.statistics ? `${t(chip)} · ${t('actions')}: ${sum(tab?.counts)}${state.networkCounters ? '' : ' ⓘ'}` : `${t(chip)} · ${t('statisticsOffShort')}`;
  view.hint.title = !state.settings.statistics ? t('statisticsNote') : state.networkCounters ? '' : t('networkCountersUnavailable');
  // Contexts of this page that run natively: protection must not look present there.
  const gapList = state.settings.enabled && !tab?.paused ? tab?.gaps || [] : [];
  view.gaps.hidden = !gapList.length;
  view.gaps.textContent = gapList.length ? `${t('coverageGaps')}: ${gapList.map(key => { const [context, reason] = key.split('.'); return `${t(`gap.${context}`)} (${t(`gapReason.${reason}`)})`; }).join(', ')}` : '';
  view.settings.textContent = t('allSettings'); view.about.textContent = t('about'); view.credit.textContent = `${t('designCredit')} `;
  const records=tab?.egress || [];view.egress.hidden=!state.settings.egress.enabled && !records.length;
  view.egress.replaceChildren(el('strong',{text:t('egressPreview')}),...records.slice(0,3).map(record=>el('p',{text:`${record.sourceHost} → ${record.host} · ${record.categories.map(category=>t(`egress.${category}`)).join(', ') || '—'} · ${record.size === null ? t('unknown') : `${record.size} ${t('unitB')}`}`})),...(!records.length ? [el('p',{text:t('egressEmpty')})]:[]),el('a',{href:'options.html#egress',target:'_blank',text:t('fullReport')}));
}
globalToggle.addEventListener('change', event => update({ type: 'patch', path: 'enabled', value: event.target.checked }));
chrome.storage.onChanged.addListener((changes, area) => { if (area === 'local' && (changes.settings || changes.stats) || area === 'session' && (changes.egressReports || changes.coverageGaps)) refresh().catch(error); });
async function start() {
  // An unavailable active tab must not prevent the module switches from opening.
  try { const tabs = await chrome.tabs.query({ active: true, currentWindow: true }); tabId = tabs[0]?.id; } catch { /* Settings still work without site actions. */ }
  await refresh();
}
await start().catch(error);
