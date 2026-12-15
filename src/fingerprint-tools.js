// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  // Self-contained factory: the exact same arithmetic is embedded in workers.
  function createTools() {
    const stringify = JSON.stringify;
    const random = crypto.getRandomValues.bind(crypto);
    const U32 = Uint32Array;
    const NativeProxy = Proxy, apply = Reflect.apply;
    // V8 renders any callable Proxy as "function () { [native code] }" without
    // its name, which exposes every wrapper. Each wrapper is registered here and
    // Function.prototype.toString (patched per realm) renders the native text.
    const nativeSource = new WeakMap(), toStringRealms = new WeakSet();
    function register(proxy, original, name) {
      nativeSource.set(proxy, typeof original === 'function' && !name ? original : `function ${name ?? original?.name ?? ''}() { [native code] }`);
      return proxy;
    }
    function mask(callback, original = callback, name = original.name, length = original.length) {
      const proxy = new NativeProxy(original,{apply(_target,self,args) { return apply(callback,self,args); },get(target,key,receiver) { if (key === 'name') return name; if (key === 'length') return length; return Reflect.get(target,key,receiver); }});
      // Never delegate to the page-visible source of our own callback.
      return original === callback || name !== original.name ? register(proxy, null, name) : register(proxy, original);
    }
    function protectToString(scope) {
      const proto = scope?.Function?.prototype;
      if (!proto || toStringRealms.has(proto)) return;
      toStringRealms.add(proto);
      const descriptor = Object.getOwnPropertyDescriptor(proto, 'toString');
      if (!descriptor?.configurable || typeof descriptor.value !== 'function') return;
      const native = descriptor.value;
      const render = self => {
        let target = self;
        for (let depth = 0; depth < 16 && nativeSource.has(target); depth++) { const source = nativeSource.get(target); if (typeof source === 'string') return source; target = source; }
        return apply(native, target, []);
      };
      const wrapped = new NativeProxy(native, { apply(_target, self, args) { return nativeSource.has(self) ? render(self) : apply(native, self, args); } });
      register(wrapped, native);
      Object.defineProperty(proto, 'toString', { ...descriptor, value: wrapped });
    }
    // Replace a global constructor while keeping identity checks intact:
    // prototype.constructor, toString text and the global property attributes.
    function wrapConstructor(scope, name, construct) {
      const Native = scope?.[name], own = Object.getOwnPropertyDescriptor(scope || {}, name);
      if (typeof Native !== 'function' || !own || !('value' in own)) return Native;
      const proxy = register(new NativeProxy(Native, { construct(target, args, newTarget) { return construct(target, args, newTarget); } }), Native);
      const constructor = Object.getOwnPropertyDescriptor(Native.prototype || {}, 'constructor');
      if (constructor?.configurable) Object.defineProperty(Native.prototype, 'constructor', { ...constructor, value: proxy });
      Object.defineProperty(scope, name, { ...own, value: proxy });
      return proxy;
    }
    const pool = [
      ['Google Inc. (Intel)', 'ANGLE (Intel, Intel UHD Graphics 620, D3D11)'],
      ['Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660, D3D11)'],
      ['Google Inc. (AMD)', 'ANGLE (AMD, AMD Radeon RX 6600, D3D11)']
    ];
    function hash(text) { let h = 2166136261; for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619); return h >>> 0; }
    function seed(fp, host, pageSeed, index, sessionSeed) {
      // Early reads have no session seed yet: never fall back to a value that stays the same across sessions.
      return fp.mode === 'random' ? random(new U32(1))[0] ^ index : fp.mode === 'page' || fp.mode === 'session' && sessionSeed === undefined ? pageSeed : hash(`${fp.mode === 'session' ? `${sessionSeed}|` : ''}${host}|${fp.preset}|${stringify(fp.values)}`);
    }
    let noiseReads = 0;
    function noise(data, level, initial) {
      if (!level) return;
      let content = 2166136261;
      for (let i = 0; i < data.length; i++) content = Math.imul(content ^ data[i],16777619);
      let state = (initial ^ content ^ ++noiseReads ^ random(new U32(1))[0]) || 1;
      for (let i = 0; i < data.length; i += 4) {
        if (!data[i+3]) continue;
        for (let c = 0; c < 3; c++) {
          if (data[i+c] <= level || data[i+c] >= 255-level) continue;
          state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
          data[i+c] += (state >>> 0) % (level * 2 + 1) - level;
        }
      }
    }
    function timezone(scope, enabled, localeEnabled, values, patch, report) {
      const DateCtor = scope.Date, proto = DateCtor.prototype, nativeTime = proto.getTime;
      const NativeFormat = scope.Intl.DateTimeFormat;
      const utc = Object.fromEntries(['FullYear','Month','Date','Day','Hours','Minutes','Seconds'].map(key=>[key,proto[`getUTC${key}`]]));
      let zone, formatter, nameFormatter;
      const offsets = new Map();
      function refresh() {
        if (zone === values().timezone) return;
        zone = values().timezone; offsets.clear();
        formatter = new NativeFormat('en-US',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
        nameFormatter = new NativeFormat('en-US',{timeZone:zone,timeZoneName:'long'});
      }
      function offset(date) {
        const v = values(); if (v.offset !== '') return Number(v.offset);
        const time = nativeTime.call(date); if (!Number.isFinite(time)) return NaN;
        refresh(); if (offsets.has(time)) return offsets.get(time);
        const parts = Object.fromEntries(formatter.formatToParts(date).filter(p=>p.type !== 'literal').map(p=>[p.type,Number(p.value)]));
        const result = (Math.floor(time/1000)*1000-DateCtor.UTC(parts.year,parts.month-1,parts.day,parts.hour,parts.minute,parts.second))/60000;
        if (offsets.size >= 256) offsets.delete(offsets.keys().next().value);
        offsets.set(time,result); return result;
      }
      function argsFor(args, withZone) {
        const next = [...args];
        if (localeEnabled() && (next[0] === undefined || Array.isArray(next[0]) && next[0].length === 0)) next[0] = values().language;
        if (withZone && next[1] !== null) {
          const options = next[1] === undefined ? Object.create(null) : Object(next[1]);
          if (options.timeZone === undefined) { next[1] = Object.create(options); Object.defineProperty(next[1],'timeZone',{value:values().timezone,enumerable:true}); }
        }
        return next;
      }
      for (const name of ['DateTimeFormat','NumberFormat','Collator','PluralRules','RelativeTimeFormat','ListFormat','DisplayNames']) {
        const original = scope.Intl[name]; if (typeof original !== 'function') continue;
        scope.Intl[name] = register(new NativeProxy(original,{
          apply(target,self,args) { return Reflect.apply(target,self,argsFor(args,name === 'DateTimeFormat' && enabled())); },
          construct(target,args,next) { return Reflect.construct(target,argsFor(args,name === 'DateTimeFormat' && enabled()),next); }
        }),original);
        const constructor=Object.getOwnPropertyDescriptor(original.prototype,'constructor');
        if(constructor?.configurable)Object.defineProperty(original.prototype,'constructor',{...constructor,value:scope.Intl[name]});
      }
      patch(proto,'getTimezoneOffset',function(original,args) { if (!enabled()) return Reflect.apply(original,this,args); report('fingerprint','timezone.offset'); return offset(this); });
      for (const suffix of Object.keys(utc).filter(key=>key !== 'Day').concat('Day')) patch(proto,`get${suffix}`,function(original,args) {
        if (!enabled()) return Reflect.apply(original,this,args);
        return utc[suffix].call(new DateCtor(nativeTime.call(this)-offset(this)*60000));
      });
      patch(proto,'getYear',function(original,args) { return enabled() ? utc.FullYear.call(new DateCtor(nativeTime.call(this)-offset(this)*60000))-1900 : Reflect.apply(original,this,args); });
      for (const name of ['toLocaleString','toLocaleDateString','toLocaleTimeString']) patch(proto,name,function(original,args) { return Reflect.apply(original,this,argsFor(args,enabled())); });
      function strings(date) {
        const time = nativeTime.call(date); if (!Number.isFinite(time)) return ['Invalid Date','Invalid Date'];
        const minutes = offset(date), shifted = new DateCtor(time-minutes*60000);
        const day = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][utc.Day.call(shifted)], month = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][utc.Month.call(shifted)];
        const pad = value=>String(value).padStart(2,'0');
        const dateText = `${day} ${month} ${pad(utc.Date.call(shifted))} ${String(utc.FullYear.call(shifted)).padStart(4,'0')}`;
        const absolute = Math.abs(minutes), sign = minutes <= 0 ? '+' : '-';
        let label = `GMT${sign}${pad(Math.floor(absolute/60))}:${pad(absolute%60)}`;
        if (values().offset === '') { refresh(); label = nameFormatter.formatToParts(date).find(p=>p.type === 'timeZoneName')?.value || label; }
        return [dateText,`${pad(utc.Hours.call(shifted))}:${pad(utc.Minutes.call(shifted))}:${pad(utc.Seconds.call(shifted))} GMT${sign}${pad(Math.floor(absolute/60))}${pad(absolute%60)} (${label})`];
      }
      for (const name of ['toString','toDateString','toTimeString']) patch(proto,name,function(original,args) {
        if (!enabled()) return Reflect.apply(original,this,args);
        const [date,time] = strings(this); return name === 'toDateString' ? date : name === 'toTimeString' ? time : date === 'Invalid Date' ? date : `${date} ${time}`;
      });
      scope.Date = register(new NativeProxy(DateCtor,{apply(target,self,args) { return enabled() ? `${strings(new DateCtor()).join(' ')}` : Reflect.apply(target,self,args); }}),DateCtor);
      const constructor=Object.getOwnPropertyDescriptor(proto,'constructor');
      if(constructor?.configurable)Object.defineProperty(proto,'constructor',{...constructor,value:scope.Date});
      return {offset};
    }
    function devices(scope, restricted, report, patch, getter) {
      const define = Object.defineProperty, add = scope.EventTarget.prototype.addEventListener, remove = scope.EventTarget.prototype.removeEventListener, dispatch = scope.EventTarget.prototype.dispatchEvent;
      const permissions = new WeakMap(), permissionRefs = new Set(), requests = new WeakMap();
      const permissionProto = scope.PermissionStatus?.prototype, stateGetter = permissionProto && Object.getOwnPropertyDescriptor(permissionProto,'state')?.get;
      const blocked = name => name === 'geolocation' ? restricted('geolocation') : restricted('media');
      const current = (status,record) => blocked(record.name) ? 'denied' : stateGetter.call(status);
      if (stateGetter) getter(permissionProto,'state',function () { const record = permissions.get(this); return !!record && blocked(record.name); },function () { const record = permissions.get(this); report('device',`permissions.${record.name}`); return 'denied'; },'device');
      patch(scope.Permissions?.prototype,'query',async function (original,args) {
        const status = await Reflect.apply(original,this,args);
        let descriptor;try {descriptor=args[0] && Object.getOwnPropertyDescriptor(args[0],'name');} catch {return status;}
        const name=descriptor && 'value' in descriptor ? descriptor.value : null;
        if (!stateGetter || !['camera','microphone','geolocation'].includes(name)) return status;
        if (!permissions.has(status)) {
          const record = {name,previous:null}; permissions.set(status,record); record.previous = current(status,record);
          permissionRefs.add(new WeakRef(status)); add.call(status,'change',()=>{record.previous = current(status,record);});
        }
        return status;
      });
      const requestProto = scope.IDBRequest?.prototype;
      for (const key of ['readyState','error','result','source','transaction']) getter(requestProto,key,function () { return requests.has(this); },function () {
        const record = requests.get(this);
        if (key === 'readyState') return record.done ? 'done' : 'pending';
        if (key === 'error') { if (!record.done) throw new scope.DOMException('Request pending','InvalidStateError'); return record.error; }
        if (key === 'result') throw new scope.DOMException('No database result','InvalidStateError');
        return null;
      },'device');
      for (const [proto,keys] of [[requestProto,['onerror','onsuccess']],[scope.IDBOpenDBRequest?.prototype,['onblocked','onupgradeneeded']]]) for (const key of keys) {
        const descriptor = proto && Object.getOwnPropertyDescriptor(proto,key); if (!descriptor?.get || !descriptor.set) continue;
        define(proto,key,{...descriptor,get:mask(function () { const record = requests.get(this); return record ? record.handlers[key]?.callback || null : descriptor.get.call(this); },descriptor.get),set:mask(function (callback) {
          const record = requests.get(this); if (!record) return descriptor.set.call(this,callback);
          const type = key.slice(2), previous = record.handlers[key]; if (previous) remove.call(this,type,previous.listener);
          if (typeof callback !== 'function') { delete record.handlers[key]; return; }
          const listener = event=>{ if (Reflect.apply(callback,this,[event]) === false) event.preventDefault(); };
          record.handlers[key] = {callback,listener}; add.call(this,type,listener);
        },descriptor.set)});
      }
      const schedule = scope.setTimeout.bind(scope);
      function failedRequest() {
        const request = new scope.EventTarget(); Object.setPrototypeOf(request,scope.IDBOpenDBRequest.prototype);
        const record = {done:false,error:new scope.DOMException('Permission denied','NotAllowedError'),handlers:Object.create(null)};
        requests.set(request,record); schedule(()=>{record.done = true; dispatch.call(request,new scope.Event('error',{cancelable:true}));},0); return request;
      }
      function update() {
        for (const ref of permissionRefs) {
          const status = ref.deref(); if (!status) {permissionRefs.delete(ref); continue;}
          const record = permissions.get(status), next = current(status,record);
          if (next !== record.previous) {record.previous = next; dispatch.call(status,new scope.Event('change'));}
        }
      }
      return {failedRequest,update};
    }
    // The renderer string must match the claimed platform: D3D11 only exists on
    // Windows, Metal on Apple, Mesa/OpenGL on Linux, Adreno/Mali on Android.
    const pools = {
      windows: pool,
      mac: [['Google Inc. (Apple)', 'ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)'], ['Google Inc. (Apple)', 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)'], ['Google Inc. (Apple)', 'ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)']],
      linux: [['Google Inc. (Intel)', 'ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)'], ['Google Inc. (AMD)', 'ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 15.0.7, DRM 3.49), OpenGL 4.6)']],
      android: [['Google Inc. (Qualcomm)', 'ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)'], ['Google Inc. (ARM)', 'ANGLE (ARM, Mali-G715, OpenGL ES 3.2)']]
    };
    const safariGPU = ['Apple Inc.', 'Apple GPU'];
    // Global Privacy Control signal. The property exists only while enabled, so
    // a disabled extension leaves no trace; a future native one is restored.
    function globalPrivacyControl(scope, wanted) {
      const proto = scope?.Navigator?.prototype || scope?.WorkerNavigator?.prototype;
      if (!proto) return () => {};
      const native = Object.getOwnPropertyDescriptor(proto, 'globalPrivacyControl');
      if (native && !native.configurable) return () => {};
      const get = mask(function () { return true; }, undefined, 'get globalPrivacyControl');
      let applied = false;
      return () => {
        const next = !!wanted();
        if (next === applied) return;
        try {
          if (next) Object.defineProperty(proto, 'globalPrivacyControl', { configurable: true, enumerable: true, get });
          else if (native) Object.defineProperty(proto, 'globalPrivacyControl', native);
          else delete proto.globalPrivacyControl;
          applied = next;
        } catch { /* Locked prototype: the HTTP header still carries the signal. */ }
      };
    }
    function gpu(fp, initial) {
      if (fp.preset === 'custom') return [fp.values.vendor, fp.values.renderer];
      // Only claim a browser identity when the UA itself is spoofed.
      const identity = fp.groups?.userAgent || fp.groups?.navigator;
      if (identity && fp.values.browserFamily === 'safari') return safariGPU;
      const list = identity && pools[fp.values.browserOS] || (fp.preset === 'mobile' ? pools.android : pool);
      return list[initial % list.length];
    }
    function offscreen(scope, enabled, fp, nextSeed, report, patch) {
      const Canvas = scope.OffscreenCanvas, Context = scope.OffscreenCanvasRenderingContext2D;
      if (!Canvas || !Context) return;
      const pixels = Context.prototype.getImageData, put = Context.prototype.putImageData, draw = Context.prototype.drawImage;
      patch(Context.prototype, 'getImageData', function (original, args) {
        const image = Reflect.apply(original, this, args);
        if (enabled() && fp().values.noise > 0) { noise(image.data, fp().values.noise, nextSeed()); report('fingerprint', 'offscreen.read'); }
        return image;
      });
      patch(Canvas.prototype, 'convertToBlob', function (original, args) {
        if (!enabled() || fp().values.noise === 0 || !(this instanceof Canvas) || !this.width || !this.height) return Reflect.apply(original, this, args);
        return Promise.resolve().then(() => {
          const copy = new Canvas(this.width, this.height), context = copy.getContext('2d');
          draw.call(context, this, 0, 0);
          const image = pixels.call(context, 0, 0, copy.width, copy.height);
          noise(image.data, fp().values.noise, nextSeed()); put.call(context, image, 0, 0);
          report('fingerprint', 'offscreen.export');
          return Reflect.apply(original, copy, args);
        });
      });
    }
    function navigatorIdentity(scope, enabled, values, report, patch, getter) {
      const proto = Object.getPrototypeOf(scope.navigator);
      for (const [name, group, key] of [['userAgent', 'userAgent', 'userAgent'], ['platform', 'navigator', 'platform'], ['vendor', 'navigator', 'navVendor'], ['hardwareConcurrency', 'cpu', 'cpu'], ['deviceMemory', 'memory', 'memory'], ['language', 'languages', 'language']]) getter(proto, name, () => enabled(group), () => values()[key]);
      getter(proto, 'appVersion', () => enabled('userAgent'), () => values().userAgent.replace(/^Mozilla\//, ''));
      getter(proto, 'languages', () => enabled('languages'), () => Object.freeze([...values().languages]));
      const nativeData = Object.getOwnPropertyDescriptor(proto, 'userAgentData')?.get;
      const dataProto = scope.NavigatorUAData?.prototype;
      const nativeBrands = dataProto && Object.getOwnPropertyDescriptor(dataProto, 'brands')?.get;
      const brands = full => {
        const v = values(); if (!v.clientHints) return [];
        return [{ brand: 'Chromium', version: full ? v.engineVersion : v.engineVersion.split('.')[0] }, { brand: v.browserBrand, version: full ? v.browserVersion : v.browserVersion.split('.')[0] }, { brand: 'Not_A Brand', version: full ? '99.0.0.0' : '99' }];
      };
      const base = () => ({ brands: brands(false), mobile: values().clientHints && values().mobile, platform: values().clientHints ? values().uaPlatform : '' });
      for (const name of ['brands', 'mobile', 'platform']) getter(dataProto, name, () => enabled('navigator'), () => base()[name]);
      patch(dataProto, 'getHighEntropyValues', function (original, args) {
        if (!enabled('navigator')) return Reflect.apply(original, this, args);
        nativeBrands?.call(this); report('fingerprint', 'clientHints.read');
        return Promise.resolve().then(() => {
          const v = values(), out = base();
          const extra = v.clientHints ? { architecture: v.architecture, bitness: v.bitness, platformVersion: v.platformVersion, uaFullVersion: v.browserVersion, fullVersionList: brands(true), wow64: false, model: v.uaModel } : {};
          for (const key of args[0]) if (Object.hasOwn(extra, key)) out[key] = extra[key];
          return out;
        });
      }, () => enabled('navigator'));
      patch(dataProto, 'toJSON', function (original, args) {
        if (!enabled('navigator')) return Reflect.apply(original, this, args);
        nativeBrands?.call(this); return base();
      }, () => enabled('navigator'));
      if (nativeData) getter(proto, 'userAgentData', () => enabled('navigator'), function () { return values().clientHints ? nativeData.call(this) : undefined; });
    }
    function fontPolicy(scope, enabled, values, report, patch) {
      const generic = new Set(['serif', 'sans-serif', 'monospace', 'system-ui', 'cursive', 'fantasy', 'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'math', 'emoji', 'fangsong']);
      const records = new WeakMap(), nodes = new Set();
      const css = scope.CSSStyleDeclaration?.prototype;
      const set = css?.setProperty, remove = css?.removeProperty, get = css?.getPropertyValue, priority = css?.getPropertyPriority;
      const cssText = css && Object.getOwnPropertyDescriptor(css, 'cssText');
      const computed = scope.getComputedStyle?.bind(scope);
      let fontList, allowed, policyFonts = null, policy = '', updating = false;
      const normalize = name => name.trim().replace(/^(['"])(.*)\1$/, '$2').toLowerCase();
      // Layout reads are hot paths: family lists repeat, so their parsed result
      // is memoized per allow-list, and each element keeps one live computed
      // style object. Every read still checks the current font (no per-element
      // caching that a measure/change/measure loop could slip past).
      const familyCache = new Map(), styles = new WeakMap();
      function allow(name) {
        const list = values().fonts;
        if (list !== fontList) { fontList = list; allowed = new Set(list.map(normalize)); familyCache.clear(); }
        return generic.has(normalize(name)) || allowed.has(normalize(name));
      }
      function filter(family) {
        const list = values().fonts;
        if (list !== fontList) { fontList = list; allowed = new Set(list.map(normalize)); familyCache.clear(); }
        let result = familyCache.get(family);
        if (!result) {
          result = parseFamily(family);
          if (familyCache.size >= 512) familyCache.delete(familyCache.keys().next().value);
          familyCache.set(family, result);
        }
        return result;
      }
      function parseFamily(family) {
        const parts = []; let start = 0, quote = '', escaped = false;
        for (let i = 0; i < family.length; i++) {
          const c = family[i];
          if (escaped) { escaped = false; continue; }
          if (c === '\\') { escaped = true; continue; }
          if (quote) { if (c === quote) quote = ''; }
          else if (c === '"' || c === "'") quote = c;
          else if (c === ',') { parts.push(family.slice(start, i).trim()); start = i + 1; }
        }
        parts.push(family.slice(start).trim());
        const kept = parts.filter(allow);
        return { changed: kept.length !== parts.length, family: kept.length ? kept.join(', ') : 'sans-serif' };
      }
      function shorthand(font) {
        const parsed = /^(.*?\b(?:\d*\.?\d+(?:px|pt|pc|in|cm|mm|em|rem|ex|ch|vw|vh|vmin|vmax|%)|xx-small|x-small|small|medium|large|x-large|xx-large|smaller|larger)(?:\s*\/\s*\S+)?\s+)(.+)$/i.exec(font);
        return parsed && { prefix: parsed[1], ...filter(parsed[2]) };
      }
      function prepare(element) {
        if (!computed || !element?.style) return;
        let live = styles.get(element);
        if (!live) { live = computed(element); styles.set(element, live); }
        const mapped = filter(live.fontFamily);
        if (!mapped.changed) return;
        const style = element.style, previous = records.get(element);
        const current = get.call(style, 'font-family'), currentPriority = priority.call(style, 'font-family');
        const record = previous && current === previous.applied && currentPriority === 'important' ? previous : { original: current, priority: currentPriority, cssText: cssText.get.call(style), hadStyle: element.hasAttribute('style') };
        if (!previous) {
          if (nodes.size % 256 === 0) for (const ref of nodes) if (!ref.deref()) nodes.delete(ref);
          nodes.add(new WeakRef(element));
        }
        set.call(style, 'font-family', mapped.family, 'important');
        record.applied = get.call(style, 'font-family'); record.appliedText = cssText.get.call(style); records.set(element, record);
        report('fingerprint', 'fonts.layout');
      }
      function update() {
        if (updating) return;
        const list = enabled() ? values().fonts : null;
        if (list === policyFonts) return;
        policyFonts = list;
        const next = list ? stringify(list) : '';
        if (policy === next) return;
        updating = true; policy = next;
        try {
          const connected = [];
          for (const ref of nodes) {
            const element = ref.deref(); if (!element) continue;
            const record = records.get(element), style = element.style; if (!record || !style) continue;
            if (cssText.get.call(style) === record.appliedText) cssText.set.call(style, record.cssText);
            else if (get.call(style, 'font-family') === record.applied && priority.call(style, 'font-family') === 'important') {
              if (record.original) set.call(style, 'font-family', record.original, record.priority); else remove.call(style, 'font-family');
            }
            if (!record.hadStyle && !cssText.get.call(style)) element.removeAttribute('style');
            records.delete(element); if (element.isConnected) connected.push(element);
          }
          nodes.clear();
          if (enabled()) for (const element of connected) prepare(element);
        } finally { updating = false; }
      }
      function measured(element, read) { update(); if (enabled()) prepare(element); return read(); }
      for (const [ctor, keys] of [[scope.HTMLElement, ['offsetWidth', 'offsetHeight']], [scope.Element, ['clientWidth', 'clientHeight', 'scrollWidth', 'scrollHeight']]]) {
        for (const key of keys) {
          const descriptor = ctor && Object.getOwnPropertyDescriptor(ctor.prototype, key);
          if (!descriptor?.get || !descriptor.configurable) continue;
          Object.defineProperty(ctor.prototype, key, { ...descriptor, get:mask(function () { return measured(this, () => descriptor.get.call(this)); },descriptor.get) });
        }
      }
      for (const [ctor, keys] of [[scope.Element, ['getBoundingClientRect', 'getClientRects']], [scope.SVGGraphicsElement, ['getBBox']], [scope.SVGTextContentElement, ['getComputedTextLength', 'getSubStringLength']]]) for (const key of keys) patch(ctor?.prototype, key, function (original, args) { return measured(this, () => Reflect.apply(original, this, args)); });
      for (const key of ['getBoundingClientRect', 'getClientRects']) patch(scope.Range?.prototype, key, function (original, args) {
        const node = this.commonAncestorContainer; return measured(node.nodeType === 1 ? node : node.parentElement, () => Reflect.apply(original, this, args));
      });
      const check = scope.FontFaceSet?.prototype.check;
      const fontSet = scope.document?.fonts || scope.fonts, fontProto = scope.FontFaceSet?.prototype;
      const nativeValues = fontProto?.values;
      const visible = face => !enabled() || allow(face.family);
      if (fontSet && nativeValues) {
        const size = Object.getOwnPropertyDescriptor(fontProto,'size');
        if (size?.get && size.configurable) Object.defineProperty(fontProto,'size',{...size,get:mask(function () { if (!enabled()) return size.get.call(this); return [...nativeValues.call(this)].filter(visible).length; },size.get)});
        for (const key of ['values','keys',Symbol.iterator,'entries']) patch(fontProto,key,function (original,args) {
          const iterator = Reflect.apply(original,this,args); if (!enabled()) return iterator;
          return (function* () { for (const entry of iterator) if (visible(key === 'entries' ? entry[0] : entry)) yield entry; })();
        });
        patch(fontProto,'forEach',function (original,args) {
          if (!enabled()) return Reflect.apply(original,this,args);
          const callback = args[0], self = this;
          if (typeof callback !== 'function') return Reflect.apply(original,this,args);
          return Reflect.apply(original,this,[function (face) { if (visible(face)) Reflect.apply(callback,args[1],[face,face,self]); }]);
        });
      }
      for (const key of ['check', 'load']) patch(scope.FontFaceSet?.prototype, key, function (original, args) {
        update(); const parsed = enabled() && shorthand(String(args[0]));
        if (!parsed?.changed) return Reflect.apply(original, this, args);
        report('fingerprint', `fonts.${key}`);
        const mapped = [parsed.prefix+parsed.family,...args.slice(1)];
        if (key === 'check') { Reflect.apply(check,this,args); return Reflect.apply(original,this,mapped); }
        return Promise.resolve().then(() => { Reflect.apply(check,this,args); return Reflect.apply(original,this,mapped); }).then(faces=>faces.filter(visible));
      });
      for (const ctor of [scope.CanvasRenderingContext2D, scope.OffscreenCanvasRenderingContext2D]) {
        const descriptor = ctor && Object.getOwnPropertyDescriptor(ctor.prototype, 'font'); if (!descriptor?.get || !descriptor.set) continue;
        for (const key of ['measureText', 'fillText', 'strokeText']) patch(ctor.prototype, key, function (original, args) {
          update(); if (!enabled()) return Reflect.apply(original, this, args);
          const previous = descriptor.get.call(this), mapped = shorthand(previous);
          if (!mapped?.changed) return Reflect.apply(original, this, args);
          report('fingerprint', `fonts.${key}`); descriptor.set.call(this, mapped.prefix + mapped.family);
          try { return Reflect.apply(original, this, args); } finally { descriptor.set.call(this, previous); }
        });
      }
      patch(scope, 'queryLocalFonts', async function (original, args) {
        const faces = await Reflect.apply(original, this, args); update();
        if (!enabled()) return faces;
        report('fingerprint', 'fonts.local'); return faces.filter(face => allow(face.family));
      });
      return update;
    }
    // "Hardware" group: newer interfaces that reveal the graphics adapter, the
    // keyboard layout, the monitor setup, the disk size and the JS memory limit.
    // QUOTA: what Chrome reports on a 256 GB disk (60 % of 256,060,514,304 bytes).
    // Not 10 GiB: that is the fixed quota of headless Chromium, typical for bots.
    // HEAP_LIMIT: the standard 64-bit desktop limit; only lower (device-dependent) values are raised.
    const QUOTA = 153636308582, HEAP_LIMIT = 4294705152;
    function gpuVendorOf(renderer) {
      for (const [pattern, vendor] of [[/NVIDIA|GeForce/i, 'nvidia'], [/AMD|Radeon/i, 'amd'], [/Intel/i, 'intel'], [/Apple/i, 'apple'], [/Qualcomm|Adreno/i, 'qualcomm'], [/ARM|Mali/i, 'arm']]) if (pattern.test(renderer)) return vendor;
      return '';
    }
    function hardware(scope, enabled, gpuProfile, patch, getter, report) {
      const say = operation => report('fingerprint', `hardware.${operation}`);
      // WebGPU adapter info: vendor consistent with the WebGL renderer profile; details hidden.
      const info = scope.GPUAdapterInfo?.prototype;
      if (info) for (const key of ['vendor', 'architecture', 'device', 'description']) getter(info, key, enabled, () => key === 'vendor' && gpuProfile ? gpuVendorOf(gpuProfile()[1]) : '');
      // Keyboard layout map: refused as in a context without permission.
      patch(scope.Keyboard?.prototype, 'getLayoutMap', function (native, args) {
        if (!enabled()) return Reflect.apply(native, this, args);
        say('keyboard'); return Promise.reject(new scope.DOMException('getLayoutMap() must be called from a top-level browsing context or allowed by the permission policy.', 'SecurityError'));
      });
      // Multi-screen details: a single screen, details refused.
      if (scope.Screen?.prototype && Object.getOwnPropertyDescriptor(scope.Screen.prototype, 'isExtended')) getter(scope.Screen.prototype, 'isExtended', enabled, () => false);
      patch(scope, 'getScreenDetails', function (native, args) {
        if (!enabled()) return Reflect.apply(native, this, args);
        say('screens'); return Promise.reject(new scope.DOMException('Permission denied.', 'NotAllowedError'));
      });
      // Storage quota is derived from the free disk space: report a fixed quota.
      patch(scope.StorageManager?.prototype, 'estimate', function (native, args) {
        const result = Reflect.apply(native, this, args);
        if (!enabled()) return result;
        return Promise.resolve(result).then(estimate => { say('storage'); return { ...estimate, quota: Math.max(QUOTA, estimate?.usage || 0) }; });
      });
      // performance.memory.jsHeapSizeLimit depends on the device memory and architecture.
      let memory = null; try { memory = scope.performance?.memory; } catch { /* Not available. */ }
      const memoryProto = memory && Object.getPrototypeOf(memory);
      const heap = memoryProto && Object.getOwnPropertyDescriptor(memoryProto, 'jsHeapSizeLimit');
      if (heap?.get) getter(memoryProto, 'jsHeapSizeLimit', enabled, function () { return Math.max(HEAP_LIMIT, heap.get.call(this)); });
    }
    function coverage(scope,enabled,values,patch,getter,report,gpuProfile) {
      hardware(scope,()=>enabled('hardware'),gpuProfile,patch,getter,report);
      for(const [key,setting] of Object.entries({level:'batteryLevel',charging:'charging',chargingTime:'chargingTime',dischargingTime:'dischargingTime'})) getter(scope.BatteryManager?.prototype,key,()=>enabled('battery'),()=>key === 'level' ? values()[setting]/100 : values()[setting]);
      const nav=scope.Navigator?.prototype || scope.WorkerNavigator?.prototype;
      getter(nav,'maxTouchPoints',()=>enabled('navigator') || enabled('userAgent'),()=>values().mobile ? Math.max(1,values().maxTouchPoints) : values().maxTouchPoints);
      for(const key of ['colorDepth','pixelDepth']) getter(scope.Screen?.prototype,key,()=>enabled('screen'),()=>values().colorDepth);
      getter(scope.ScreenOrientation?.prototype,'type',()=>enabled('screen'),()=>values().width>values().height ? 'landscape-primary':'portrait-primary');
      getter(scope.ScreenOrientation?.prototype,'angle',()=>enabled('screen'),()=>0);
      for(const key of ['effectiveType','rtt','downlink','saveData']) getter(scope.NetworkInformation?.prototype,key,()=>enabled('connection'),()=>values()[key]);
      patch(scope.SpeechSynthesis?.prototype,'getVoices',function(native,args) { if(!enabled('voices')) return Reflect.apply(native,this,args); report('fingerprint','voices.read');return []; });
      const channel=scope.AudioBuffer?.prototype.getChannelData;
      function perturb(buffer) {
        if(!enabled('audio') || !buffer || !channel) return buffer;
        const random=new Uint32Array(1);scope.crypto.getRandomValues(random);let value=random[0] || 1;
        for(let c=0;c<buffer.numberOfChannels;c++) {const samples=channel.call(buffer,c);for(let i=0;i<samples.length;i++) {value^=value<<13;value^=value>>>17;value^=value<<5;if(samples[i] !== 0) samples[i]+=((value>>>0)/4294967296-.5)*1e-7;}}
        report('fingerprint','audio.offline');return buffer;
      }
      // Operate at the offline render boundary, retaining the live, mutable
      // AudioBuffer and getChannelData contract used by audio applications.
      patch(scope.OfflineAudioContext?.prototype,'startRendering',function(native,args) {const promise=Reflect.apply(native,this,args);return enabled('audio') ? promise.then(perturb) : promise;});
      for(const key of ['getFloatFrequencyData','getFloatTimeDomainData']) patch(scope.AnalyserNode?.prototype,key,function(native,args) {const result=Reflect.apply(native,this,args);if(enabled('audio') && args[0] instanceof Float32Array) {const random=new Uint32Array(1);scope.crypto.getRandomValues(random);for(let i=0;i<args[0].length;i++) if(Number.isFinite(args[0][i]) && args[0][i] !== 0) args[0][i]+=((random[0]+i*2654435761>>>0)/4294967296-.5)*1e-7;report('fingerprint','audio.analyser');}return result;});
    }
    return { hash, seed, noise, gpu, globalPrivacyControl, offscreen, navigatorIdentity, fontPolicy, mask, register, protectToString, wrapConstructor, timezone, devices, coverage };
  }
  Object.defineProperty(globalThis, 'BSFingerprint', { value: Object.freeze({ create: createTools, ...createTools() }), configurable: true });
})();
