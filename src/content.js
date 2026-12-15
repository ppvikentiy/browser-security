// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  'use strict';
  const add = EventTarget.prototype.addEventListener;
  const dispatch = EventTarget.prototype.dispatchEvent;
  const on = (obj, type, callback, options) => add.call(obj, type, callback, options);
  const channelBytes = crypto.getRandomValues(new Uint8Array(32));
  const channelKey = Array.from(channelBytes, b => b.toString(16).padStart(2, '0')).join('');
  const signConfig = BSChannel.signer(channelKey);
  const receiveMain = BSChannel.receiver(channelKey, 'request');
  const privateChannel = new MessageChannel(), privatePort = privateChannel.port1;
  const portPost = MessagePort.prototype.postMessage;
  let published = null, lastApplied = null;
  on(privatePort,'message', event => {
    const message = receiveMain(event.data); if (!message) return;
    if (message.kind === 'workerRequest' && Number.isSafeInteger(message.id)) {
      send({...message,type:'sharedWorker'}).then(result => portPost.call(privatePort,signConfig({kind:'workerReply',id:message.id,url:result?.url,error:result?.error || (!result ? 'Extension unavailable' : undefined)})));
    } else if (message.kind === 'blur') clearSelection();
    else if (message.kind === 'applied' && message.version === published?.version) lastApplied = {...published,settings:structuredClone(config.settings)};
    else if (message.kind === 'stats' && Array.isArray(message.entries)) for (const entry of message.entries.slice(0,200)) acceptStat(entry);
    else if (message.kind === 'egress' && Array.isArray(message.entries)) void send({type:'egress',entries:message.entries.slice(0,50)});
    else if (message.kind === 'coverage') void send({type:'coverage',context:message.context,reason:message.reason});
  });
  privatePort.start();
  // Only the one-use key handshake is synchronous. The port transfer is
  // authenticated and consumed by MAIN's first native capture listener.
  dispatch.call(window,new CustomEvent('__bs_bootstrap',{detail:channelKey}));
  window.postMessage({type:'__bs_port',packet:BSChannel.signer(channelKey,'port')({kind:'port'})},'*',[privateChannel.port2]);
  let config, generation = 0, counts = {}, breakdown = {}, flushTimer, disposed = false;
  let cosmeticText = '';
  const uiNodes = new Map(), uiRoots = new WeakMap(), buttonActions = new WeakMap();
  let selected = null, modifier = false, copying = false, outline, toast, warning, warningTimer, warningActionPending = false;
  const t = key => globalThis.BSLang(config?.settings.language || 'ru', key);
  const active = module => config?.active && config.settings[module].enabled;
  async function send(message) {
    if (disposed) return null;
    try {
      if (!chrome.runtime?.id) { disconnect(); return null; }
      return await chrome.runtime.sendMessage(message);
    } catch (error) {
      // sendMessage may throw synchronously after an extension update, before
      // it returns a Promise. A trailing .catch() cannot catch that exception.
      if (/extension context invalidated/i.test(error.message)) disconnect();
      return null;
    }
  }
  function disconnect() {
    if (disposed) return;
    disposed = true; generation++; clearTimeout(flushTimer); flushTimer = null;
    counts = {}; breakdown = {};
    if (config) { config = { ...config, active: false, selectors: [], reasons: [] }; publishConfig(); applyCosmetics(); }
    clearSelection(); warning?.remove(); warning = null; clearTimeout(warningTimer);
    showToast('extensionUpdated', 10000);
  }
  function publishConfig() {
    const source = config.settings;
    // Same shape as the early settings (core.mjs earlySettings): no exception lists, so that
    // early and full configurations of the same site compare equal (SharedWorker clients).
    const without = ({exceptions, ...rest}) => rest;
    const settings = structuredClone({focus:without(source.focus),fingerprint:without(source.fingerprint),network:without(source.network),device:without(source.device),ads:{enabled:source.ads.enabled,popups:source.ads.popups},privacy:{enabled:source.privacy.enabled,gpc:source.privacy.gpc},egress:{enabled:source.egress.enabled}});
    published = {active:config.active,host:config.host,settings,sessionSeed:config.sessionSeed,workerPolicy:config.workerPolicy,version:generation};
    portPost.call(privatePort,signConfig(published));
  }
  async function refresh() {
    const request = ++generation;
    try {
      const result = await send({ type: 'page' });
      if (!result?.ok || request !== generation || disposed) return;
      flush();
      config = result;
      publishConfig();
      applyCosmetics(); renderWarning();
      if (!active('copy')) clearSelection(); else drawOutline();
    } catch { /* A transient failed refresh does not invalidate this document. */ }
  }
  chrome.runtime.onMessage.addListener((message,sender,respond) => {
    if (message.type === 'diagnostics') {
      if (sender.id === chrome.runtime.id && sender.url?.startsWith(chrome.runtime.getURL('ui/'))) respond({ok:true,config:lastApplied,disposed,ui:uiSnapshot()});
      return;
    }
    if (message.type !== 'refresh') return;
    if (message.resetStats) { counts = {}; breakdown = {}; clearTimeout(flushTimer); flushTimer = null; }
    refresh();
  });
  function acceptStat({category,operation = 'other',count = 1} = {}) {
    if (disposed || !['focus', 'fingerprint', 'network', 'device', 'ads'].includes(category) || !Number.isInteger(count) || count < 1 || count > 10000) return;
    counts[category] = Math.min(10000, (counts[category] || 0) + count);
    const key = typeof operation === 'string' && /^[a-zA-Z0-9_.-]{1,64}$/.test(operation) && !['__proto__', 'constructor', 'prototype'].includes(operation) ? operation : 'other';
    const entries = breakdown[category] ||= {};
    if (Object.keys(entries).length < 100 || Object.hasOwn(entries, key)) entries[key] = Math.min(10000, (entries[key] || 0) + count);
    if (!flushTimer) flushTimer = setTimeout(flush, 500);
  }
  function flush() {
    clearTimeout(flushTimer); flushTimer = null;
    if (!Object.keys(counts).length || disposed) return;
    const batch = counts, detail = breakdown; counts = {}; breakdown = {};
    void send({ type: 'stats', counts: batch, breakdown: detail, host: config?.host });
  }
  on(window, 'pagehide', flush, true);
  function applyCosmetics() {
    const selectors = (config?.selectors || []).filter(selector => { try { document.createDocumentFragment().querySelector(selector); return true; } catch { return false; } });
    const text = selectors.map(selector => `${selector} { display: none !important; }`).join('\n');
    if (text === cosmeticText) return;
    cosmeticText = text;
    void send({type:'cosmetics',selectors});
  }
  function uiSnapshot() {
    const result = {};
    for (const [kind,node] of uiNodes) {
      if (!node.isConnected) continue;
      const root = uiRoots.get(node), section = root.querySelector('section'), rect = node.getBoundingClientRect();
      result[kind] = {id:node.id,text:root.textContent,title:root.querySelector('strong')?.textContent,rect:rect.toJSON(),background:section ? getComputedStyle(section).backgroundColor : null,buttons:[...root.querySelectorAll('button')].map(button=>({action:buttonActions.get(button),text:button.textContent,rect:button.getBoundingClientRect().toJSON()}))};
    }
    return result;
  }
  function hostElement(zIndex, kind) {
    const host = document.createElement('div');
    host.id = `x${[...crypto.getRandomValues(new Uint32Array(4))].map(value=>value.toString(36)).join('')}`;
    uiNodes.set(kind,host); uiRoots.set(host,host.attachShadow({mode:'closed'}));
    host.style.cssText = `all:initial;position:fixed;z-index:${zIndex};pointer-events:none;`;
    (document.documentElement || document).append(host);
    return host;
  }
  function clearSelection() { selected = null; modifier = false; outline?.remove(); outline = null; }
  function drawOutline() {
    outline?.remove(); outline = null;
    if (!selected?.isConnected || !active('copy') || !config.settings.copy.highlight) return;
    const rect = selected.getBoundingClientRect();
    outline = hostElement(2147483646, 'outline');
    const color = config.settings.copy.color;
    outline.style.cssText += `left:${rect.left}px;top:${rect.top}px;width:${rect.width}px;height:${rect.height}px;box-sizing:border-box;border:2px solid ${color};border-radius:3px;opacity:${config.settings.copy.opacity / 100};`;
  }
  on(window, 'pointermove', event => {
    if (!active('copy')) return;
    modifier = event.ctrlKey || event.metaKey;
    if (!modifier) { clearSelection(); return; }
    const target = event.composedPath()[0];
    if (target instanceof Element && target !== outline && target !== toast && target !== warning) { selected = target; drawOutline(); }
  }, true);
  on(window, 'keydown', event => {
    if (!active('copy')) return;
    modifier = event.ctrlKey || event.metaKey;
    if (modifier && event.altKey && selected && !event.repeat) { event.preventDefault(); copySelection(); }
  }, true);
  on(window, 'keyup', event => { if (!event.ctrlKey && !event.metaKey) clearSelection(); }, true);
  on(window, 'blur', clearSelection, true);
  on(window, 'scroll', drawOutline, true); on(window, 'resize', drawOutline);
  // Link unwrapping (privacy.unwrapLinks): a link to a known redirect page is
  // pointed at its real destination when it is activated, so the redirect
  // service never receives the click. Covers left, middle and context-menu use.
  function unwrapLink(event) {
    if (!active('privacy') || !config.settings.privacy.unwrapLinks || !event.isTrusted) return;
    const anchor = event.composedPath().find(node => node instanceof HTMLAnchorElement || node instanceof HTMLAreaElement);
    if (!anchor?.href) return;
    const destination = globalThis.BSUnwrap?.target(anchor.href);
    if (!destination) return;
    anchor.href = destination; anchor.removeAttribute('ping');
    acceptStat({ category: 'ads', operation: 'link.unwrapped' });
  }
  for (const type of ['click', 'auxclick', 'contextmenu']) on(window, type, unwrapLink, true);
  function showToast(key, duration = 2500) {
    toast?.remove(); toast = hostElement(2147483647, 'toast');
    toast.style.cssText += 'bottom:24px;left:50%;transform:translateX(-50%);max-width:min(90vw,700px);padding:12px 18px;background:#202020;color:white;font:16px/1.5 system-ui;border:1px solid #777;border-radius:4px;';
    uiRoots.get(toast).textContent = t(key); const current = toast; setTimeout(() => current.remove(), duration);
  }
  async function copySelection() {
    if (copying || !selected) return;
    copying = true;
    const target = selected;
    const text = target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement ? target.value : target.innerText ?? target.textContent ?? '';
    try {
      try { await navigator.clipboard.writeText(text); }
      catch {
        const input = document.createElement('textarea'); input.value = text;
        input.style.cssText = 'position:fixed;left:-10000px;top:0;'; document.documentElement.append(input);
        try { input.select(); if (!document.execCommand('copy')) throw new Error('copy'); } finally { input.remove(); }
      }
      if (!disposed) { showToast('copied'); clearSelection(); }
    } catch { if (!disposed) showToast('copyFailed'); }
    finally { copying = false; }
  }
  async function hideWarning(action) {
    if (!config || warningActionPending) return;
    warningActionPending = true; generation++;
    const previous = config.warning;
    const url = location.href;
    config.warning = { muted:action === 'mute' || action === 'muteSite', hideUntil:action === 'snooze' ? Date.now() + 180000 : 0 }; renderWarning();
    try {
      const result = await send({ type:'warningAction', action, url });
      if (location.href.split('#')[0] !== url.split('#')[0]) { void refresh(); return; }
      if (!result?.ok) { if (!disposed) { config.warning = previous; renderWarning(); showToast('warningSaveFailed'); } return; }
      config.warning = result.warning; renderWarning();
    } finally { warningActionPending = false; }
  }
  function renderWarning() {
    warning?.remove(); warning = null; clearTimeout(warningTimer);
    // One banner style for every warning: a bar across the top of the page.
    // Priority: Enhanced protection notice, then threat, then outgoing data.
    const outgoing = active('egress') && config?.settings.egress.warnings && config.egressAlert;
    const threat = active('threat') && config?.reasons?.length;
    const notice = config?.notice;
    if (!config?.top || !(notice || threat || outgoing) || config.warning?.muted) return;
    const hideUntil = config.warning?.hideUntil || 0;
    if (Date.now() < hideUntil) { warningTimer = setTimeout(renderWarning, hideUntil - Date.now()); return; }
    if (!document.documentElement) { on(document, 'DOMContentLoaded', renderWarning, { once: true }); return; }
    warning = hostElement(2147483647, 'warning');
    warning.style.cssText += 'top:0;left:0;right:0;width:100%;pointer-events:auto;';
    const shadow = uiRoots.get(warning);
    const bar = document.createElement('section'); bar.setAttribute('role', 'alert');
    bar.style.cssText = 'box-sizing:border-box;display:flex;align-items:center;justify-content:space-between;gap:8px 16px;flex-wrap:wrap;width:100%;padding:8px 16px;font:14px/1.4 system-ui,sans-serif;color:#fff;background:#c4141d;border-bottom:1px solid #8f0d14;box-shadow:0 2px 8px #0003;text-align:left;';
    const text = document.createElement('p'); text.style.cssText = 'margin:0;flex:1 1 320px;min-width:0;overflow-wrap:anywhere;';
    const title = document.createElement('strong'); title.style.cssText = 'font-weight:700;margin-right:6px;';
    const body = document.createElement('span');
    if (notice) { title.textContent = t('noticeTitle'); body.textContent = notice.text || t('noticeText'); }
    else if (threat) { title.textContent = t('warning'); body.textContent = `${t('warningText')} ${config.reasons.map(r => t(`threat.${r}`)).join('; ')}.`; }
    else { title.textContent = t('warning'); body.textContent = `${t('egressWarning')} ${config.egressAlert.host} (${config.egressAlert.categories.map(category=>t(`egress.${category}`)).join(', ')}).`; }
    text.append(title, body);
    const buttons = document.createElement('div'); buttons.style.cssText = 'display:flex;gap:8px;flex-wrap:wrap;flex:0 0 auto;';
    for (const [key, action, primary] of [['muteSite', 'muteSite', false], ['close', 'mute', true]]) {
      const button = document.createElement('button'); button.type = 'button'; button.textContent = t(key); button.title = t(`${key}Hint`);
      buttonActions.set(button,action);
      button.style.cssText = `border:1px solid #fff;border-radius:6px;padding:4px 12px;min-height:30px;font:600 13px/1.3 system-ui,sans-serif;cursor:pointer;${primary ? 'background:#fff;color:#a40010;' : 'background:transparent;color:#fff;'}`;
      on(button, 'click', event => { event.preventDefault(); event.stopPropagation(); void hideWarning(action); }); buttons.append(button);
    }
    bar.append(text, buttons); shadow.append(bar);
  }
  on(document, 'DOMContentLoaded', () => { applyCosmetics(); renderWarning(); }, { once: true });
  refresh();
})();
