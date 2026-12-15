// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  // No outer dependencies: embedded as source in an allowed worker bootstrap.
  function installWorkerRuntime(tools, readConfig, report, originalURL) {
    const g = globalThis;
    tools.protectToString(g);
    const nativeAdd = EventTarget.prototype.addEventListener;
    const config = () => readConfig();
    const active = module => !!(config()?.active && config().settings[module]?.enabled);
    const fp = key => active('fingerprint') && config().settings.fingerprint.groups.workers && config().settings.fingerprint.groups[key];
    const values = () => config().settings.fingerprint.values;
    const restricted = key => active('device') && config().settings.device[key];
    let index = 0;
    const seed = () => tools.seed(config().settings.fingerprint, config().host, config().pageSeed, ++index, config().sessionSeed);
    function method(object, key, handler) {
      const descriptor = object && Object.getOwnPropertyDescriptor(object, key);
      if (!descriptor || typeof descriptor.value !== 'function' || !descriptor.configurable) return;
      const original = descriptor.value;
      Object.defineProperty(object, key, { ...descriptor, value: tools.mask(function (...args) { return handler.call(this, original, args); },original) });
    }
    function getter(object, key, enabled, replacement, category = 'fingerprint') {
      if (!object) return;
      let owner = object, descriptor;
      while (owner && !(descriptor = Object.getOwnPropertyDescriptor(owner, key))) owner = Object.getPrototypeOf(owner);
      if (!descriptor?.configurable) return;
      Object.defineProperty(object, key, { ...descriptor, get:tools.mask(function () { if (enabled.call(this)) { if(descriptor.get && category !== 'device')descriptor.get.call(this);report(category, `worker.${key}`); return replacement.call(this); } return descriptor.get ? descriptor.get.call(this) : descriptor.value; },descriptor.get || undefined,`get ${key}`) });
    }
    tools.navigatorIdentity(g, fp, values, (category, operation) => report(category, `worker.${operation}`), method, getter);
    tools.coverage(g,fp,values,method,getter,report,()=>tools.gpu(config().settings.fingerprint,seed()));
    const updateFonts = tools.fontPolicy(g, () => fp('fonts'), values, (category, operation) => report(category, `worker.${operation}`), method);
    for (const ctor of [g.WebGLRenderingContext, g.WebGL2RenderingContext]) method(ctor?.prototype, 'getParameter', function (native, args) {
      if (fp('webgl') && [37445, 37446].includes(args[0])) { report('fingerprint', 'worker.webgl'); return tools.gpu(config().settings.fingerprint, seed())[args[0] === 37445 ? 0 : 1]; }
      return Reflect.apply(native, this, args);
    });
    tools.offscreen(g, () => fp('canvas'), () => config().settings.fingerprint, seed, (category, operation) => report(category, `worker.${operation}`), method);
    tools.timezone(g,()=>fp('timezone'),()=>fp('languages'),values,method,report);
    const devices = tools.devices(g,restricted,report,method,getter);
    for (const key of ['open', 'deleteDatabase']) method(g.IDBFactory?.prototype, key, function (native, args) { if (restricted('indexedDB')) { report('device', `worker.indexedDB.${key}`); return devices.failedRequest(); } return Reflect.apply(native, this, args); });
    for (const [ctor, keys] of [[g.CacheStorage, ['open', 'has', 'match', 'keys', 'delete']], [g.Cache, ['match', 'matchAll', 'add', 'addAll', 'put', 'delete', 'keys']]]) for (const key of keys) method(ctor?.prototype, key, function (native, args) { if (restricted('cache')) { report('device', `worker.cache.${key}`); return Promise.reject(new DOMException('Blocked by Browser Security Shield', 'NotAllowedError')); } return Reflect.apply(native, this, args); });
    // Restore entry-script URL semantics changed by the bootstrap blob.
    const resolve = input => { try { return new URL(String(input), originalURL).href; } catch { return input; } };
    for (const key of ['importScripts']) if (typeof g[key] === 'function') { const native = g[key]; g[key] = tools.mask(function(...args) {return Reflect.apply(native, g, args.map(resolve));},native); }
    const nativeFetch = g.fetch;
    g.fetch = tools.mask(function(input, init) {return nativeFetch.call(g, typeof input === 'string' || input instanceof URL ? resolve(input) : input, init);},nativeFetch);
    tools.wrapConstructor(g, 'Request', (target, args, next) => { if (typeof args[0] === 'string' || args[0] instanceof URL) args[0] = resolve(args[0]); return Reflect.construct(target, args, next); });
    method(g.XMLHttpRequest?.prototype, 'open', function (native, args) { args[1] = resolve(args[1]); return Reflect.apply(native, this, args); });
    const location = new URL(originalURL), locationProto = g.WorkerLocation?.prototype;
    if (locationProto) for (const key of ['href', 'origin', 'protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash']) {
      const descriptor = Object.getOwnPropertyDescriptor(locationProto, key); if (descriptor?.configurable) Object.defineProperty(locationProto, key, { ...descriptor, get:tools.mask(() => location[key],descriptor.get) });
    }
    method(locationProto, 'toString', () => originalURL);
    // Nested workers keep valid relative URL semantics; the bootstrap wraps this
    // constructor again to protect same-origin children (worker-launcher.js).
    tools.wrapConstructor(g, 'Worker', (target, args, next) => { args[0] = resolve(args[0]); return Reflect.construct(target, args, next); });
    const syncGPC = tools.globalPrivacyControl(g, () => active('privacy') && config().settings.privacy?.gpc);
    syncGPC();
    return () => { updateFonts(); devices.update(); syncGPC(); };
  }
  Object.defineProperty(globalThis, 'BSWorkerRuntime', { value: installWorkerRuntime, configurable: true });
})();
