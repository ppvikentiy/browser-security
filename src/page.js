// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  'use strict';
  // MAIN has no extension privileges. Configuration and reports remain in
  // closures connected by an authenticated private MessagePort.
  const nativeAdd = EventTarget.prototype.addEventListener;
  const define = Object.defineProperty;
  const nativeMediaMatches = Object.getOwnPropertyDescriptor(window.MediaQueryList?.prototype || {}, 'matches')?.get;
  const fingerprintTools = globalThis.BSFingerprint;
  const channel = globalThis.BSChannel;
  const egressTools = globalThis.BSEgress;
  const localKind = globalThis.BSNet.localKind;
  const portPost = MessagePort.prototype.postMessage;
  const messageData = Object.getOwnPropertyDescriptor(MessageEvent.prototype, 'data').get;
  const messagePorts = Object.getOwnPropertyDescriptor(MessageEvent.prototype, 'ports').get;
  const messageSource = Object.getOwnPropertyDescriptor(MessageEvent.prototype, 'source').get;
  const nativeRemove = EventTarget.prototype.removeEventListener, schedule = setTimeout, cancel = clearTimeout;
  const detailOf = Function.prototype.call.bind(Object.getOwnPropertyDescriptor(CustomEvent.prototype, 'detail').get);
  const stopEvent = Function.prototype.call.bind(Event.prototype.stopImmediatePropagation);
  let receiveConfig = null, receivePort = null, signForBridge = null, bridgePort = null, statsTimer = null;
  let pendingStats = new Map();
  let egressQueue = [], egressTimer = null;
  let config = null, sequence = 0, seededEarly = false;
  const bridgeQueue = [];
  const pageSeed = crypto.getRandomValues(new Uint32Array(1))[0];
  // Settings attached to this document's response (core.mjs, buildEarlyRules). They
  // apply from the first page script; the authenticated configuration replaces them.
  function readEarly() {
    try {
      const entry = performance.getEntriesByType('navigation')[0];
      // The extension appends last, so a same-named entry from the server is ignored.
      const found = [...entry?.serverTiming || []].reverse().find(item => item.name === 'bs-early');
      if (!found) return null;
      const data = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(found.description), char => char.charCodeAt(0))));
      if (data?.v !== 1 || !data.settings?.fingerprint?.values || !data.settings.device) return null;
      let host = location.hostname;
      const ancestors = location.ancestorOrigins;
      if (ancestors?.length) try { host = new URL(ancestors[ancestors.length - 1]).hostname; } catch { /* Opaque top origin. */ }
      return { active: true, early: true, host, settings: data.settings, workerPolicy: { known: data.worker === true, allowed: data.worker === true } };
    } catch { return null; }
  }
  const early = readEarly();
  const active = module => !!(config?.active && config.settings[module]?.enabled);
  const fp = group => active('fingerprint') && config.settings.fingerprint.groups[group];
  const val = key => config.settings.fingerprint.values[key];
  const denied = () => new DOMException('Blocked by Browser Security Shield', 'NotAllowedError');
  const sendBridge = value => {
    if (bridgePort && signForBridge) portPost.call(bridgePort, signForBridge(value));
    // Protection can act before the channel opens (early settings): keep its reports.
    else if (bridgeQueue.length < 100) bridgeQueue.push(value);
  };
  function flushEgress() {
    cancel(egressTimer); egressTimer=null;
    if (!egressQueue.length) return;
    sendBridge({kind:'egress',entries:egressQueue}); egressQueue=[];
  }
  function noteEgress(record) {
    if (!active('egress') || !record) return;
    if (egressQueue.length<50) egressQueue.push(record);
    if (!egressTimer) egressTimer=schedule(flushEgress,100);
  }
  function describeEgress(input,body,kind,method) {
    if (!active('egress')) return;
    try {
      const request=input instanceof Request;
      const raw=typeof input === 'string' ? input : request ? Object.getOwnPropertyDescriptor(Request.prototype,'url').get.call(input) : input instanceof URL ? Object.getOwnPropertyDescriptor(URL.prototype,'href').get.call(input) : null;
      if(raw === null)return;
      const record=egressTools.describe(raw,body,document.baseURI,document.currentScript?.src || null,kind,typeof method === 'string' ? method : 'GET');
      if(record && request && body === undefined && !['GET','HEAD'].includes(record.method))record.size=null;
      // Plain image loads are not egress; only addresses that carry named data are.
      if(record && kind === 'image' && !record.fieldCount) return;
      noteEgress(record);
    } catch { /* Reporting never changes a request. */ }
  }
  function flushStats() {
    cancel(statsTimer); statsTimer = null;
    if (!pendingStats.size) return;
    sendBridge({kind:'stats',entries:[...pendingStats.values()]}); pendingStats = new Map();
  }
  const report = (category, operation = 'other', count = 1) => {
    if (!config?.active) return;
    const key = `${category}:${operation}`, previous = pendingStats.get(key);
    if (previous) previous.count = Math.min(10000,previous.count+count);
    else if (pendingStats.size < 200) pendingStats.set(key,{category,operation,count});
    if (!statsTimer) statsTimer = schedule(flushStats,200);
  };
  const on = (target, type, callback, options) => nativeAdd.call(target, type, callback, options);
  const lockdown = () => active('device') && config.settings.device.lockdown;
  const syncGPC = fingerprintTools.globalPrivacyControl(window, () => active('privacy') && config.settings.privacy.gpc);
  // Contexts this document starts without protection; listed once each in the popup.
  const gaps = new Set();
  const gap = (context, reason) => {
    const key = `${context}.${reason}`;
    if (!config?.active || gaps.has(key) || gaps.size >= 10) return;
    gaps.add(key); sendBridge({kind:'coverage',context,reason});
  };
  const workers = BSWorkerLauncher(() => config && ({ ...config, pageSeed }), request => {
    sendBridge({kind:'workerRequest',...request});
  }, report, gap);
  // A site's Service Worker runs outside any page; no content script reaches it.
  method(window.ServiceWorkerContainer?.prototype, 'register', function (original, args) {
    if (workers.wanted()) gap('serviceWorker', 'unsupported');
    return Reflect.apply(original, this, args);
  });
  function method(object, key, handler, enabled = () => true) {
    if (!object) return;
    const descriptor = Object.getOwnPropertyDescriptor(object, key);
    if (!descriptor || typeof descriptor.value !== 'function' || !descriptor.configurable) return;
    const original = descriptor.value;
    const label = typeof key === 'symbol' ? key.description : key;
    let assignedValue, assigned = false;
    const wrapped = fingerprintTools.mask(function (...args) { return handler.call(this, original, args); },original);
    try { define(object, key, { configurable: true, enumerable: descriptor.enumerable, get: fingerprintTools.mask(() => assigned && !lockdown() ? assignedValue : enabled() ? wrapped : original,undefined,`get ${label}`), set: fingerprintTools.mask(next => { if (!lockdown()) { assignedValue = next; assigned = next !== wrapped && next !== original; } },undefined,`set ${label}`) }); } catch { /* Unsupported, nonconfigurable platform API. */ }
  }
  function getter(object, key, enabled, replacement, category = 'fingerprint') {
    if (!object) return;
    let target = object, descriptor;
    while (target && !(descriptor = Object.getOwnPropertyDescriptor(target, key))) target = Object.getPrototypeOf(target);
    if (!descriptor || !descriptor.configurable) return;
    const originalGet = descriptor.get;
    try {
      define(object, key, { configurable: true, enumerable: descriptor.enumerable, get:fingerprintTools.mask(function () {
        if (enabled.call(this)) { const name = typeof category === 'function' ? category() : category; if(originalGet && name !== 'device') originalGet.call(this);report(name, `${name}.${key}`); return replacement.call(this); }
        return originalGet ? originalGet.call(this) : descriptor.value;
      },originalGet || undefined,`get ${key}`), ...(descriptor.set ? { set: descriptor.set } : {}) });
    } catch { /* Not exposed in this browser. */ }
  }
  function seed() {
    if (config.sessionSeed === undefined) seededEarly = true;
    return fingerprintTools.seed(config.settings.fingerprint, config.host, pageSeed, ++sequence, config.sessionSeed);
  }

  const focusEvents = ['visibilitychange', 'webkitvisibilitychange', 'mozvisibilitychange', 'msvisibilitychange', 'blur', 'focus', 'focusin', 'focusout'];
  const lifecycle = ['freeze', 'resume', 'pagehide', 'pageshow'];
  // Cleanup precedes the strict lifecycle interceptor.
  on(window, 'pagehide', event => { if (event.isTrusted) {flushEgress();flushStats();if (!event.persisted) workers.close();} }, true);
  // Element focus events reveal a window switch only while the window itself
  // gains or loses system focus. In-page focus moves (forms, menus, React
  // focusin/focusout delegation) are ordinary interaction and pass through.
  const nativeHasFocus = Document.prototype.hasFocus;
  let windowRefocus = false, refocusTimer = null;
  const pageLevel = target => target === window || target === document || target === null;
  function windowTransition(event) {
    if (!event.isTrusted) return false;
    if (event.type === 'focus' || event.type === 'focusin') return windowRefocus;
    // A blur caused by leaving the tab or window happens after the document
    // lost system focus; an in-page blur happens while it still has it.
    try { return !nativeHasFocus.call(document); } catch { return false; }
  }
  for (const type of [...focusEvents, ...lifecycle]) on(window, type, event => {
    if (type === 'blur' && event.target === window) sendBridge({kind:'blur'});
    if (type === 'focus' && event.target === window && event.isTrusted) {
      // Element focus restoration follows in the same task as the window event.
      windowRefocus = true; cancel(refocusTimer); refocusTimer = schedule(() => { windowRefocus = false; }, 0);
    }
    if (!active('focus') || !(config.settings.focus.events.includes(type) || config.settings.focus.strict && lifecycle.includes(type))) return;
    if (!pageLevel(event.target) && !windowTransition(event)) return;
    report('focus', `event.${type}`); event.stopImmediatePropagation();
  }, true);
  for (const key of ['hidden', 'webkitHidden', 'mozHidden', 'msHidden']) getter(Document.prototype, key, () => active('focus'), () => false, 'focus');
  for (const key of ['visibilityState', 'webkitVisibilityState', 'mozVisibilityState', 'msVisibilityState']) getter(Document.prototype, key, () => active('focus'), () => 'visible', 'focus');
  method(Document.prototype, 'hasFocus', function (original, args) { if (active('focus')) { report('focus', 'document.hasFocus'); return true; } return Reflect.apply(original, this, args); });
  // Window focus/blur calls are suppressed; element focus()/blur() is page-internal
  // navigation and must keep working (inputs, dialogs, keyboard accessibility).
  for (const key of ['focus', 'blur']) method(window, key, function (original, args) {
    if (active('focus')) { report('focus', `call.${key}`); return; } return Reflect.apply(original, this, args);
  });

  // The early settings travel as a Server-Timing entry; the page must not see it.
  function hideEarlyEntry(realm) {
    const visible = list => Array.isArray(list) ? Object.freeze(list.filter(item => item.name !== 'bs-early')) : list;
    const target = realm.PerformanceResourceTiming?.prototype, descriptor = target && Object.getOwnPropertyDescriptor(target, 'serverTiming');
    if (descriptor?.get && descriptor.configurable) define(target, 'serverTiming', { ...descriptor, get: fingerprintTools.mask(function () { return visible(descriptor.get.call(this)); }, descriptor.get) });
    for (const ctor of [realm.PerformanceResourceTiming, realm.PerformanceNavigationTiming]) method(ctor?.prototype, 'toJSON', function (original, args) {
      const json = Reflect.apply(original, this, args);
      if (json.serverTiming) json.serverTiming = visible(json.serverTiming);
      return json;
    });
  }
  const identityRealms = new WeakSet();
  const fontPolicies = new Set();
  function protectIdentity(realm) {
    try {
      const proto = realm && Object.getPrototypeOf(realm.navigator);
      if (!proto || identityRealms.has(proto)) return;
      identityRealms.add(proto);
      fingerprintTools.protectToString(realm);
      hideEarlyEntry(realm);
      fingerprintTools.navigatorIdentity(realm, fp, () => config.settings.fingerprint.values, report, method, getter);
      fingerprintTools.coverage(realm,fp,()=>config.settings.fingerprint.values,method,getter,report,()=>fingerprintTools.gpu(config.settings.fingerprint,seed()));
      const updateFonts = fingerprintTools.fontPolicy(realm, () => fp('fonts'), () => config.settings.fingerprint.values, report, method);
      fontPolicies.add(new WeakRef(updateFonts));
      for (const key of ['width', 'height', 'availWidth', 'availHeight']) getter(realm.Screen?.prototype, key, () => fp('screen'), () => val(key));
      for (const key of ['innerWidth', 'innerHeight']) getter(realm, key, () => fp('window'), () => val(key));
      for (const [outerKey, innerKey] of [['outerWidth', 'innerWidth'], ['outerHeight', 'innerHeight']]) {
        const original = Object.getOwnPropertyDescriptor(realm, outerKey);
        if (!original) continue;
        const guarded = () => active('focus') && config.settings.focus.devtools;
        getter(realm, outerKey, () => fp('window') || guarded(), function () {
          const outer = fp('window') ? val(outerKey) : original.get ? Reflect.apply(original.get, this, []) : original.value;
          if (!guarded()) return outer;
          let viewport = realm;
          try { if (realm.top && typeof realm.top[innerKey] === 'number') viewport = realm.top; } catch { /* Cross-origin frame. */ }
          const inner = viewport[innerKey];
          if (!Number.isFinite(inner) || !Number.isFinite(outer)) return outer;
          return inner + Math.min(96, Math.max(0, outer - inner));
        }, () => guarded() ? 'focus' : 'fingerprint');
      }
      getter(realm, 'devicePixelRatio', () => fp('dpr'), () => val('dpr'));
      // Same-origin about:blank frames can be read synchronously, before their
      // own document_start bridge has received any configuration.
      for (const key of ['contentWindow', 'contentDocument']) {
        const target = realm.HTMLIFrameElement?.prototype, descriptor = target && Object.getOwnPropertyDescriptor(target, key);
        if (!descriptor?.get || !descriptor.configurable) continue;
        define(target, key, { ...descriptor, get:fingerprintTools.mask(function () {
          const value = descriptor.get.call(this);
          protectIdentity(key === 'contentWindow' ? value : value?.defaultView); return value;
        },descriptor.get) });
      }
    } catch { /* Cross-origin and opaque frames retain their own content scripts. */ }
  }
  protectIdentity(window);
  method(Navigator.prototype, 'getBattery', function (original, args) {
    if(fp('battery')) report('fingerprint','battery.read');
    return Reflect.apply(original,this,args);
  });
  for (const ctor of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) method(ctor?.prototype, 'getParameter', function (original, args) {
    if (fp('webgl') && [37445, 37446].includes(args[0])) {
      report('fingerprint', 'webgl.read');
      const profile = fingerprintTools.gpu(config.settings.fingerprint, seed());
      return profile[args[0] === 37445 ? 0 : 1];
    }
    return Reflect.apply(original, this, args);
  });
  function noise(data) {
    if (!fp('canvas') || val('noise') === 0) return data;
    fingerprintTools.noise(data, val('noise'), seed());
    report('fingerprint', 'canvas.read'); return data;
  }
  const ctxProto = window.CanvasRenderingContext2D?.prototype;
  const originalPixels = ctxProto?.getImageData;
  const originalPut = ctxProto?.putImageData;
  method(ctxProto, 'getImageData', function (original, args) { const image = Reflect.apply(original, this, args); noise(image.data); return image; });
  function noisyCanvas(canvas) {
    if (!fp('canvas') || val('noise') === 0 || !canvas.width || !canvas.height) return canvas;
    const copy = document.createElement('canvas'); copy.width = canvas.width; copy.height = canvas.height;
    const context = copy.getContext('2d'); context.drawImage(canvas, 0, 0);
    const pixels = originalPixels.call(context, 0, 0, copy.width, copy.height); noise(pixels.data); originalPut.call(context, pixels, 0, 0);
    return copy;
  }
  for (const key of ['toDataURL', 'toBlob']) method(HTMLCanvasElement.prototype, key, function (original, args) { return Reflect.apply(original, noisyCanvas(this), args); });
  fingerprintTools.offscreen(window, () => fp('canvas'), () => config.settings.fingerprint, seed, report, method);

  function mediaMatch(query) {
    if(query.includes(',') || /\bnot\b/i.test(query)) return null;
    const clauses = query.toLowerCase().trim().split(/\s+and\s+/);
    let result = true;
    for (const clause of clauses) {
      if (['all', 'screen'].includes(clause.trim())) continue;
      const feature=/^\(\s*(orientation|(?:any-)?pointer|(?:any-)?hover)\s*:\s*([a-z-]+)\s*\)$/.exec(clause.trim());
      if(feature) {
        let actual;
        if(feature[1] === 'orientation' && fp('window')) actual=val('innerWidth')>val('innerHeight') ? 'landscape':'portrait';
        else if(feature[1].includes('pointer') && (fp('navigator') || fp('userAgent'))) actual=val('mobile') ? 'coarse':'fine';
        else if(feature[1].includes('hover') && (fp('navigator') || fp('userAgent'))) actual=val('mobile') ? 'none':'hover';
        if(actual !== undefined) {result &&= actual === feature[2];continue;}
      }
      const match = /^\(\s*(min-|max-)?(width|height|resolution)\s*:\s*([\d.]+)(px|dppx|dpi|dpcm)\s*\)$/.exec(clause.trim());
      if (!match || match[2] === 'resolution' && !fp('dpr') || match[2] !== 'resolution' && !fp('window')) {result &&= nativeMediaMatches.call(window.matchMedia(clause));continue;}
      let requested = Number(match[3]);
      if (match[2] === 'resolution' && match[4] === 'dpi') requested /= 96;
      else if (match[2] === 'resolution' && match[4] === 'dpcm') requested = requested * 2.54 / 96;
      else if (match[2] !== 'resolution' && match[4] !== 'px' || match[2] === 'resolution' && match[4] === 'px') return null;
      const actual = match[2] === 'width' ? val('innerWidth') : match[2] === 'height' ? val('innerHeight') : val('dpr');
      result &&= match[1] === 'min-' ? actual >= requested : match[1] === 'max-' ? actual <= requested : actual === requested;
    }
    return result;
  }
  getter(window.MediaQueryList?.prototype, 'matches', () => fp('mediaQueries'), function () {
    const evaluated = mediaMatch(this.media);
    // Native fallback uses a captured descriptor, not window.matchMedia again.
    return evaluated === null ? nativeMediaMatches.call(this) : evaluated;
  });
  fingerprintTools.timezone(window,()=>fp('timezone'),()=>fp('languages'),()=>config.settings.fingerprint.values,method,report);
  const restricted = key => active('device') && config.settings.device[key];
  for (const key of ['localStorage', 'sessionStorage']) {
    const nativeGet = Object.getOwnPropertyDescriptor(window, key)?.get;
    let facade;
    getter(window, key, () => restricted('storage'), () => {
      if (!facade) {
        // Never delete existing values. Common storage operations return an
        // empty, read-only view instead of crashing an unguarded site script.
        const storage = nativeGet.call(window);
        facade = new Proxy(storage, {
          get(target, property) {
            if (restricted('storage')) {
              if (property === 'length') return 0;
              if (property === 'getItem' || property === 'key') return () => { report('device', `storage.${property}`); return null; };
              if (['setItem', 'removeItem', 'clear'].includes(property)) return () => { report('device', `storage.${property}`); };
              if (typeof property === 'string' && !Object.hasOwn(Storage.prototype, property)) return undefined;
            }
            const value = Reflect.get(target, property, target);
            return typeof value === 'function' && property !== 'constructor' ? value.bind(target) : value;
          },
          set(target, property, value) { if (restricted('storage')) { report('device', 'storage.write'); return true; } return Reflect.set(target, property, value, target); },
          deleteProperty(target, property) { if (restricted('storage')) { report('device', 'storage.delete'); return true; } return Reflect.deleteProperty(target, property); },
          ownKeys(target) { return restricted('storage') ? [] : Reflect.ownKeys(target); },
          getOwnPropertyDescriptor(target, property) { return restricted('storage') ? undefined : Reflect.getOwnPropertyDescriptor(target, property); }
        });
      }
      return facade;
    }, 'device');
  }
  getter(Storage.prototype, 'length', () => restricted('storage'), () => 0, 'device');
  for (const key of ['getItem', 'setItem', 'removeItem', 'clear', 'key']) method(Storage.prototype, key, function (original, args) {
    if (restricted('storage')) { report('device', `storage.${key}`); return key === 'getItem' || key === 'key' ? null : undefined; }
    return Reflect.apply(original, this, args);
  });
  const devices = fingerprintTools.devices(window,restricted,report,method,getter);
  for (const key of ['open', 'deleteDatabase']) method(window.IDBFactory?.prototype, key, function (original, args) {
    if (restricted('indexedDB')) { report('device', `indexedDB.${key}`); return devices.failedRequest(); }
    return Reflect.apply(original, this, args);
  });
  for (const [ctor, keys] of [[window.CacheStorage, ['open', 'has', 'match', 'keys', 'delete']], [window.Cache, ['match', 'matchAll', 'add', 'addAll', 'put', 'delete', 'keys']]]) for (const key of keys) method(ctor?.prototype, key, function (original, args) { if (restricted('cache')) { report('device', `cache.${key}`); return Promise.reject(denied()); } return Reflect.apply(original, this, args); });
  for (const key of ['getUserMedia', 'getDisplayMedia']) method(window.MediaDevices?.prototype, key, function (original, args) { if (restricted('media')) { report('device', `media.${key}`); return Promise.reject(denied()); } return Reflect.apply(original, this, args); });
  method(window.MediaDevices?.prototype, 'enumerateDevices', function (original, args) { return Promise.resolve(Reflect.apply(original, this, args)).then(devices => { if (!restricted('media')) return devices; report('device', 'media.enumerateDevices'); return devices.filter(d => d.kind === 'audiooutput'); }); });
  for (const key of ['getCurrentPosition', 'watchPosition']) method(window.Geolocation?.prototype, key, function (original, args) {
    if (!restricted('geolocation')) return Reflect.apply(original, this, args);
    report('device', `geolocation.${key}`); setTimeout(() => { if (typeof args[1] === 'function') args[1]({ code: 1, message: 'Blocked by Browser Security Shield', PERMISSION_DENIED: 1, POSITION_UNAVAILABLE: 2, TIMEOUT: 3 }); }, 0);
    return key === 'watchPosition' ? 0 : undefined;
  });
  // Clipboard protection (device.clipboard). Reading or writing the clipboard
  // through the asynchronous API requires a current user action, and a page
  // cannot rewrite text copied from non-editable content (copy hijacking).
  // Inputs, text areas and rich editors keep their own copy handling.
  const userActivationOf = Object.getOwnPropertyDescriptor(Navigator.prototype, 'userActivation')?.get;
  const activationActive = window.UserActivation && Object.getOwnPropertyDescriptor(UserActivation.prototype, 'isActive')?.get;
  const userActive = () => { try { return !!(userActivationOf && activationActive && activationActive.call(userActivationOf.call(navigator))); } catch { return false; } };
  for (const key of ['read', 'readText', 'write', 'writeText']) method(window.Clipboard?.prototype, key, function (original, args) {
    if (!restricted('clipboard') || userActive()) return Reflect.apply(original, this, args);
    report('device', `clipboard.${key}`);
    return Promise.reject(new DOMException('Document is not focused or no user activation.', 'NotAllowedError'));
  });
  const editable = node => node instanceof Element && (node.isContentEditable || !!node.closest('input, textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]'));
  for (const type of ['copy', 'cut']) on(window, type, event => {
    if (!restricted('clipboard') || !event.isTrusted) return;
    const origin = event.composedPath()[0], element = origin instanceof Element ? origin : origin?.parentElement;
    if (editable(element)) return;
    // The browser still performs its default copy of the selected text.
    report('device', `clipboard.${type}Hijack`); event.stopImmediatePropagation();
  }, true);

  function blockedURL(raw) {
    if (!active('network') || localKind(config.host)) return false;
    try { const url = new URL(raw instanceof Request ? raw.url : String(raw), document.baseURI); const kind = localKind(url.hostname); return ['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol) && kind && config.settings.network[kind]; } catch { return false; }
  }
  method(window, 'fetch', function (original, args) { if(active('egress')) describeEgress(args[0],egressTools.data(args[1],'body'),'fetch',egressTools.data(args[1],'method') || (args[0] instanceof Request ? args[0].method : 'GET')); if (blockedURL(args[0])) { report('network', 'fetch.blocked'); return Promise.reject(new TypeError('Blocked by Browser Security Shield')); } return Reflect.apply(original, this, args); }, () => active('network') || active('egress'));
  const xhrURLs = new WeakMap();
  method(XMLHttpRequest.prototype, 'open', function (original, args) { xhrURLs.set(this,{url:args[1],method:args[0]}); return Reflect.apply(original, this, args); });
  method(XMLHttpRequest.prototype, 'send', function (original, args) { const request=xhrURLs.get(this); if(request) describeEgress(request.url,args[0],'xhr',request.method); if (blockedURL(request?.url)) { report('network', 'xhr.blocked'); throw new DOMException('Blocked by Browser Security Shield', 'SecurityError'); } return Reflect.apply(original, this, args); });
  method(Navigator.prototype, 'sendBeacon', function (original, args) { describeEgress(args[0],args[1],'beacon','POST'); if (blockedURL(args[0])) { report('network', 'beacon.blocked'); return false; } return Reflect.apply(original, this, args); }, () => active('network') || active('egress'));
  method(window.HTMLFormElement?.prototype,'submit',function (original,args) { if(active('egress')) {try {noteEgress(egressTools.form(this,document.baseURI,document.currentScript?.src || null));flushEgress();} catch { /* Metadata only. */ }} return Reflect.apply(original,this,args); },()=>active('egress'));
  const queueTask=queueMicrotask;
  on(window,'submit',event=>{
    if (!active('egress')) return;
    let record; try {record=egressTools.form(event.target,document.baseURI,document.currentScript?.src || null);} catch {return;}
    queueTask(()=>{if(!event.defaultPrevented){noteEgress(record);flushEgress();}});
  },true);
  fingerprintTools.wrapConstructor(window, 'WebSocket', (target, args, newTarget) => {
    if (active('egress')) describeEgress(args[0], undefined, 'websocket', 'GET');
    if (blockedURL(args[0])) { report('network', 'websocket.blocked'); throw new DOMException('Blocked by Browser Security Shield', 'SecurityError'); }
    return Reflect.construct(target, args, newTarget);
  });
  // Payloads over an open socket are reported like request bodies.
  const socketURL = Object.getOwnPropertyDescriptor(window.WebSocket?.prototype || {}, 'url')?.get;
  method(window.WebSocket?.prototype, 'send', function (original, args) {
    try { if (socketURL) describeEgress(socketURL.call(this), args[0], 'websocket', 'SEND'); } catch { /* Metadata only. */ }
    return Reflect.apply(original, this, args);
  }, () => active('egress'));
  fingerprintTools.wrapConstructor(window, 'EventSource', (target, args, newTarget) => {
    if (active('egress')) describeEgress(args[0], undefined, 'eventsource', 'GET');
    if (blockedURL(args[0])) { report('network', 'eventsource.blocked'); throw new DOMException('Blocked by Browser Security Shield', 'SecurityError'); }
    return Reflect.construct(target, args, newTarget);
  });
  // Tracking pixels carry data in the query string of an image address.
  for (const [ctor, key] of [[window.HTMLImageElement, 'src']]) {
    const descriptor = ctor && Object.getOwnPropertyDescriptor(ctor.prototype, key);
    if (!descriptor?.set || !descriptor.configurable) continue;
    define(ctor.prototype, key, { ...descriptor, set: fingerprintTools.mask(function (value) {
      if (active('egress')) describeEgress(String(value), undefined, 'image', 'GET');
      return descriptor.set.call(this, value);
    }, descriptor.set) });
  }
  let gestureAt = -Infinity;
  for (const type of ['pointerdown', 'keydown', 'click']) on(window, type, event => { if (event.isTrusted) gestureAt = performance.now(); }, true);
  const popupBlocked = () => active('ads') && config.settings.ads.popups && performance.now() - gestureAt > 900;
  method(window, 'open', function (original, args) { if (popupBlocked()) { report('ads', 'popup.blocked'); return null; } return Reflect.apply(original, this, args); });
  on(window, 'click', event => { const a = event.target?.closest?.('a[target="_blank"]'); if (a && !event.isTrusted && popupBlocked()) { event.preventDefault(); event.stopImmediatePropagation(); report('ads', 'popup.link'); } }, true);

  on(window, '__bs_bootstrap', event => {
    stopEvent(event);
    if (receiveConfig) return;
    try { const key = detailOf(event); receiveConfig = channel.receiver(key); receivePort = channel.receiver(key,'port'); signForBridge = channel.signer(key, 'request'); } catch { /* No protection before an authenticated configuration. */ }
  }, {capture:true,once:true});
  function adopt(next) {
    config = next;
    for (const ref of fontPolicies) { const update = ref.deref(); if (update) update(); else fontPolicies.delete(ref); }
    devices.update();
    syncGPC();
    workers.update();
    // This document itself may come from the Service Worker, without early settings.
    try { if (workers.wanted() && navigator.serviceWorker?.controller) gap('serviceWorker', 'unsupported'); } catch { /* Not available here. */ }
  }
  function applyPacket(event) {
    try {
      const candidate = receiveConfig?.(messageData.call(event));
      if (candidate?.kind === 'workerReply') { workers.reply(candidate); return; }
      if (!candidate || typeof candidate.active !== 'boolean' || !candidate.settings?.fingerprint?.values) return;
      flushStats();
      flushEgress();
      // Values already shown to the page must not change under it.
      if (seededEarly && candidate.settings.fingerprint.mode === 'session') delete candidate.sessionSeed;
      adopt(candidate);
      sendBridge({kind:'applied',version:candidate.version});
    } catch { /* Ignore malformed page messages. */ }
  }
  function acceptPort(event) {
    try {
      if (!event.isTrusted || messageSource.call(event) !== window || bridgePort) return;
      const data = messageData.call(event);
      if (data?.type !== '__bs_port' || !receivePort?.(data.packet)) return;
      const ports = messagePorts.call(event); if (ports.length !== 1) return;
      stopEvent(event); bridgePort = ports[0]; on(bridgePort,'message',applyPacket); bridgePort.start();
      nativeRemove.call(window,'message',acceptPort,true);
      for (const value of bridgeQueue.splice(0)) sendBridge(value);
    } catch { /* Invalid handshakes have no privileges. */ }
  }
  on(window,'message',acceptPort,true);
  if (early) try { adopt(early); } catch { config = null; }
  for (const name of ['BSChannel','BSBrowser','BSFingerprint','BSWorkerRuntime','BSWorkerLauncher','BSEgress','BSNet']) try { delete globalThis[name]; } catch { /* Helpers are never used as settings storage. */ }
})();
