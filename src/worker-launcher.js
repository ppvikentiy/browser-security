// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  function workerBootstrap(createTools, installRuntime, original, workerType, shared) {
    const g = globalThis, add = EventTarget.prototype.addEventListener, dispatch = EventTarget.prototype.dispatchEvent;
    const fetchEntry = g.fetch.bind(g), NestedWorker = g.Worker, post = g.postMessage?.bind(g);
    // Sources for protected child workers, read before any wrapper replaces toString.
    const sourceOf = Function.prototype.call.bind(Function.prototype.toString);
    const sources = [sourceOf(workerBootstrap), sourceOf(createTools), sourceOf(installRuntime)];
    const controls = new Map(), pendingStats = {}, children = new Set();
    let current = null, loaded = false, loading = null, statsTimer = null, nativeOnly = false, nested = null, conflict = false;
    // Contexts left native are announced to the page, which shows them in the popup.
    const announce = (context, reason) => { for (const port of controls.keys()) port.postMessage({ kind: 'gap', context, reason }); };
    function effective() {
      const clients = [...controls.values()];
      if (!clients.length) return null;
      const first = clients[0];
      // A shared global cannot present different identities to its clients.
      // Mixed active/paused profiles use native API results until they agree.
      const disagree = shared && clients.some(c => !c.active || c.host !== first.host || first.settings.fingerprint.mode === 'page' && c.pageSeed !== first.pageSeed || JSON.stringify(c.settings.fingerprint) !== JSON.stringify(first.settings.fingerprint) || JSON.stringify(c.settings.device) !== JSON.stringify(first.settings.device));
      if (disagree && !conflict && clients.some(c => c.active)) announce('sharedWorker', 'conflict');
      conflict = disagree;
      if (disagree) return { ...first, active: false };
      return first;
    }
    function flush() {
      statsTimer = null;
      const recipient = [...controls.entries()].find(([, cfg]) => cfg.active)?.[0];
      if (recipient) recipient.postMessage({ kind: 'stats', entries: pendingStats });
      for (const key of Object.keys(pendingStats)) delete pendingStats[key];
    }
    const count = (key, amount = 1) => { pendingStats[key] = Math.min(10000, (pendingStats[key] || 0) + amount); if (!statsTimer) statsTimer = setTimeout(flush, 300); };
    const tools = createTools();
    const updateRuntime = installRuntime(tools, () => current, (category, operation) => count(`${category}:${operation}`), original);
    const refresh = () => { current = effective(); updateRuntime(); for (const child of children) child.postMessage({ kind: 'config', config: current }); };
    // Child workers get the same bootstrap and follow this worker's configuration.
    const makeURL = URL.createObjectURL?.bind(URL), NativeBlob = g.Blob, Channel = g.MessageChannel, postChild = NestedWorker?.prototype.postMessage;
    const childWanted = () => current?.active && (current.settings.fingerprint.enabled && current.settings.fingerprint.groups.workers || current.settings.device.enabled && (current.settings.device.indexedDB || current.settings.device.cache || current.settings.device.media || current.settings.device.geolocation) || current.settings.privacy?.enabled && current.settings.privacy.gpc);
    if (NestedWorker && makeURL && Channel) tools.wrapConstructor(g, 'Worker', (target, args, next) => {
      if (!childWanted()) return Reflect.construct(target, args, next);
      const options = args[1], type = options?.type || 'classic';
      let url;
      try { url = new URL(String(args[0]), original); } catch { return Reflect.construct(target, args, next); }
      if (url.origin !== new URL(original).origin || !['http:', 'https:', 'blob:'].includes(url.protocol) || options?.credentials && options.credentials !== 'same-origin' || !['classic', 'module'].includes(type)) {
        announce('worker', 'unsupported'); return Reflect.construct(target, args, next);
      }
      let worker;
      const code = `(${sources[0]})(${sources[1]},${sources[2]},${JSON.stringify(url.href)},${JSON.stringify(type)},false);`;
      try { worker = Reflect.construct(target, [makeURL(new NativeBlob([code], { type: 'text/javascript' })), options], next); }
      catch { announce('worker', 'unsupported'); return Reflect.construct(target, args, next); }
      const pair = new Channel(); children.add(pair.port1);
      add.call(pair.port1, 'message', event => {
        if (event.data?.kind === 'stats') for (const [key, amount] of Object.entries(event.data.entries || {})) count(key, amount);
        else if (event.data?.kind === 'gap') announce(event.data.context, event.data.reason);
      });
      pair.port1.start(); postChild.call(worker, { kind: 'bs.worker.start', config: current }, [pair.port2]);
      return worker;
    });
    function attach(port, cfg) {
      controls.set(port, cfg); refresh();
      add.call(port, 'message', event => {
        if (event.data?.kind === 'config') controls.set(port, event.data.config);
        else if (event.data?.kind === 'detach') { controls.delete(port); port.close(); }
        refresh();
      });
      port.start();
    }
    function load() {
      if (!loading) loading = (async () => {
        // Importing an entry as a dependency would discard its response CSP.
        // Inspect its response first. Entries with their own policy (or an
        // unreadable response) run natively, keeping that policy in force.
        if (/^https?:/.test(original)) {
          try {
            const response = await fetchEntry(original, { credentials: 'same-origin', redirect: 'error' });
            nativeOnly = !response.ok || response.headers.has('content-security-policy');
            response.body?.cancel().catch(() => {});
          } catch { nativeOnly = true; }
          if (nativeOnly) announce(shared ? 'sharedWorker' : 'worker', 'csp');
        }
        if (nativeOnly && !shared) {
          nested = new NestedWorker(original, { type: workerType, name: g.name });
          add.call(nested, 'message', event => post(event.data, [...event.ports]));
          add.call(nested, 'error', event => { event.preventDefault(); setTimeout(() => { throw new Error(event.message || 'Worker failed'); }, 0); });
        } else if (!nativeOnly) {
          if (workerType === 'module') await import(original); else importScripts(original);
        }
        loaded = true;
      })();
      return loading;
    }
    const makeMessage = event => new MessageEvent('message', { data: event.data, ports: event.ports, origin: event.origin, lastEventId: event.lastEventId });
    if (!shared) {
      const queue = []; let started = false;
      add.call(g, 'message', event => {
        if (!started && event.data?.kind === 'bs.worker.start' && event.ports.length === 1) {
          event.stopImmediatePropagation(); started = true; attach(event.ports[0], event.data.config);
          load().then(() => { for (const message of queue.splice(0)) dispatch.call(g, message); }).catch(error => { setTimeout(() => { throw error; }, 0); });
        } else if (!loaded) { event.stopImmediatePropagation(); queue.push(makeMessage(event)); }
        else if (nested) { event.stopImmediatePropagation(); nested.postMessage(event.data, [...event.ports]); }
      }, true);
    } else {
      let releasing = false;
      add.call(g, 'connect', event => {
        if (releasing) return;
        event.stopImmediatePropagation();
        const port = event.ports[0], queue = []; let started = false, connected = false;
        add.call(port, 'message', message => {
          if (!started && message.data?.kind === 'bs.worker.start' && message.ports.length === 1) {
            message.stopImmediatePropagation(); started = true; const control = message.ports[0]; attach(control, message.data.config);
            load().then(() => {
              if (nativeOnly) { control.postMessage({ kind: 'nativeRequired' }); return; }
              releasing = true; dispatch.call(g, new MessageEvent('connect', { ports: [port] })); releasing = false; connected = true;
              control.postMessage({ kind: 'ready' });
              for (const buffered of queue.splice(0)) dispatch.call(port, buffered);
            }).catch(error => control.postMessage({ kind: 'failed', message: error.message }));
          } else if (!connected) { message.stopImmediatePropagation(); queue.push(makeMessage(message)); }
        }, true);
        port.start();
      }, true);
    }
  }
  function installLauncher(readConfig, requestShared, report, gap = () => {}) {
    const NativeWorker = window.Worker, NativeSharedWorker = window.SharedWorker, NativeChannel = MessageChannel;
    const tools = BSFingerprint;
    const sourceOf = Function.prototype.call.bind(Function.prototype.toString);
    const createTools = sourceOf(BSFingerprint.create), runtime = sourceOf(BSWorkerRuntime), bootstrap = sourceOf(workerBootstrap);
    const nativePost = window.Worker?.prototype.postMessage, portPost = MessagePort.prototype.postMessage;
    const nativeAdd = EventTarget.prototype.addEventListener, nativeDispatch = EventTarget.prototype.dispatchEvent;
    const nativeBlob = Blob, makeURL = URL.createObjectURL.bind(URL), revokeURL = URL.revokeObjectURL.bind(URL);
    const bindings = new Set(), requests = new Map(), candidateURLs = new Map(); let requestId = 0;
    function wanted() {
      const c = readConfig();
      return c?.active && (c.settings.fingerprint.enabled && c.settings.fingerprint.groups.workers || c.settings.device.enabled && (c.settings.device.indexedDB || c.settings.device.cache || c.settings.device.media || c.settings.device.geolocation) || c.settings.privacy?.enabled && c.settings.privacy.gpc);
      // GPC must read the same in workers as on the page and in the Sec-GPC header.
    }
    function eligible(input, options, shared) {
      if (!wanted()) return null;
      const context = shared ? 'sharedWorker' : 'worker';
      if (!readConfig().workerPolicy?.known || !readConfig().workerPolicy?.allowed || document.querySelector('meta[http-equiv="Content-Security-Policy" i]')) { report(readConfig().settings.fingerprint.enabled && readConfig().settings.fingerprint.groups.workers ? 'fingerprint' : 'device', 'worker.skippedPolicy'); gap(context, readConfig().early && readConfig().workerPolicy?.known === false ? 'early' : 'csp'); return null; }
      const unsupported = () => { gap(context, 'unsupported'); return null; };
      if (typeof input !== 'string' && !(input instanceof URL)) return unsupported();
      if (options?.credentials && options.credentials !== 'same-origin' || options?.type && !['classic', 'module'].includes(options.type)) return unsupported();
      try { const url = new URL(input, document.baseURI); if (url.origin !== location.origin || !(shared ? ['http:', 'https:'] : ['http:', 'https:', 'blob:']).includes(url.protocol)) return unsupported(); return url.href; } catch { return unsupported(); }
    }
    function candidate(original, type, shared) {
      const key = `${original}|${type}|${shared}`;
      if (shared && candidateURLs.has(key)) return candidateURLs.get(key);
      const code = `(${bootstrap})(${createTools},${runtime},${JSON.stringify(original)},${JSON.stringify(type)},${shared});`;
      const url = makeURL(new nativeBlob([code], { type: 'text/javascript' }));
      if (shared) candidateURLs.set(key, url); return url;
    }
    function control(worker, port, send) {
      const pair = new NativeChannel(), binding = { port: pair.port1, close: () => pair.port1.close() }; bindings.add(binding);
      nativeAdd.call(pair.port1, 'message', event => {
        if (event.data?.kind === 'stats') for (const [key, count] of Object.entries(event.data.entries || {})) { const split = key.indexOf(':'); report(key.slice(0, split), key.slice(split + 1), count); }
        else if (event.data?.kind === 'gap' && typeof event.data.context === 'string' && typeof event.data.reason === 'string') gap(event.data.context, event.data.reason);
      });
      pair.port1.start(); send({ kind: 'bs.worker.start', config: readConfig() }, [pair.port2]);
      return binding;
    }
    if (NativeWorker) tools.wrapConstructor(window, 'Worker', (target, args, next) => {
      const original = eligible(args[0], args[1], false); if (!original) return Reflect.construct(target, args, next);
      const blob = candidate(original, args[1]?.type || 'classic', false);
      let worker;
      try { worker = Reflect.construct(target, [blob, args[1]], next); }
      catch { revokeURL(blob); return Reflect.construct(target, args, next); }
      const binding = control(worker, null, (message, ports) => nativePost.call(worker, message, ports));
      const terminate = worker.terminate.bind(worker);
      Object.defineProperty(worker, 'terminate', { configurable: true, value() { bindings.delete(binding); binding.close(); revokeURL(blob); terminate(); } });
      return worker;
    });
    if (NativeSharedWorker) tools.wrapConstructor(window, 'SharedWorker', (target, args, next) => {
      const options = typeof args[1] === 'string' ? { name: args[1] } : args[1];
      const original = eligible(args[0], options, true); if (!original) return Reflect.construct(target, args, next);
      const type = options?.type || 'classic', blob = candidate(original, type, true), facade = new EventTarget(), app = new NativeChannel();
      Object.setPrototypeOf(facade, NativeSharedWorker.prototype);
      Object.defineProperty(facade, 'port', { value: app.port1, enumerable: true });
      let onerror = null, worker, binding, ready = false, closed = false, outgoing = [];
      Object.defineProperty(facade, 'onerror', { get: () => onerror, set: value => { if (onerror) facade.removeEventListener('error', onerror); onerror = typeof value === 'function' ? value : null; if (onerror) facade.addEventListener('error', onerror); } });
      const sendApp = event => { if (closed) return; if (!ready) outgoing.push(event); else portPost.call(worker.port, event.data, [...event.ports]); };
      nativeAdd.call(app.port2, 'message', sendApp); app.port2.start();
      const close = app.port1.close.bind(app.port1);
      Object.defineProperty(app.port1, 'close', { configurable: true, value() { closed = true; if (binding) { binding.port.postMessage({ kind: 'detach' }); bindings.delete(binding); binding.close(); } worker?.port.close(); app.port2.close(); close(); } });
      function resolve(url, retried = false) {
        if (closed) return;
        let instance;
        try { instance = Reflect.construct(target, [url, options], next); } catch (error) { failure(error); return; }
        worker = instance;
        binding = control(worker, worker.port, (message, ports) => portPost.call(worker.port, message, ports));
        const thisBinding = binding;
        nativeAdd.call(worker.port, 'message', event => portPost.call(app.port2, event.data, [...event.ports])); worker.port.start();
        nativeAdd.call(binding.port, 'message', event => {
          if (event.data?.kind === 'ready') { ready = true; for (const queued of outgoing.splice(0)) sendApp(queued); }
          else if (event.data?.kind === 'nativeRequired') {
            binding.port.postMessage({ kind: 'detach' }); bindings.delete(binding); binding.close(); worker.port.close();
            try {
              worker = Reflect.construct(target, [original, options], next);
              nativeAdd.call(worker.port, 'message', event => portPost.call(app.port2, event.data, [...event.ports])); worker.port.start();
              nativeAdd.call(worker, 'error', failure); binding = null; ready = true;
              for (const queued of outgoing.splice(0)) sendApp(queued);
            } catch (error) { failure(error); }
          }
          else if (event.data?.kind === 'failed') failure(new Error(event.data.message));
        });
        nativeAdd.call(worker, 'error', event => {
          if (!ready && !retried && url !== blob) {
            bindings.delete(thisBinding); thisBinding.close(); worker.port.close();
            ask(url, selected => resolve(selected, true));
          } else failure(event);
        });
      }
      function failure(error) { ready = false; outgoing = []; report('fingerprint', 'worker.startFailed'); nativeDispatch.call(facade, new ErrorEvent('error', { message: error.message || 'SharedWorker failed', cancelable: true })); }
      function ask(replace, complete) {
        const id = ++requestId;
        const timer = setTimeout(() => { requests.delete(id); failure(new Error('SharedWorker registration timed out')); }, 15000);
        requests.set(id, { complete, timer, failure }); requestShared({ id, original, candidate: blob, workerType: type, replace });
      }
      ask(null, resolve); return facade;
    });
    return {
      wanted,
      update() { for (const binding of bindings) { try { binding.port.postMessage({ kind: 'config', config: readConfig() }); } catch { bindings.delete(binding); } } },
      reply(value) { const request = requests.get(value.id); if (!request) return; clearTimeout(request.timer); requests.delete(value.id); if (value.url) request.complete(value.url); else request.failure(new Error(value.error || 'SharedWorker registration failed')); },
      close() { for (const binding of bindings) { try { binding.port.postMessage({ kind: 'detach' }); binding.close(); } catch {} } bindings.clear(); }
    };
  }
  Object.defineProperty(globalThis, 'BSWorkerLauncher', { value: installLauncher, configurable: true });
})();
