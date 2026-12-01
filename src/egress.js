// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  function createEgress() {
    const categories = ['email','phone','card','password','other'];
    const rules = {email:/(?:e[-_]?mail|emailaddress)/i,phone:/(?:phone|mobile|telephone|(?:^|[_-])tel(?:$|[_-]))/i,card:/(?:card|credit|cc[-_]?num|(?:^|[_-])pan(?:$|[_-]))/i,password:/(?:password|passwd|passphrase|pwd)/i};
    const blobSize = typeof Blob !== 'undefined' && Object.getOwnPropertyDescriptor(Blob.prototype,'size').get;
    const bufferSize = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype,'byteLength').get;
    const viewSize = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Uint8Array.prototype),'byteLength').get;
    const formKeys=typeof FormData !== 'undefined' && FormData.prototype.keys, searchKeys=URLSearchParams.prototype.keys;
    // Inspect only ordinary data slots. Never invoke a site's RequestInit getters
    // a second time, nor consume Request/ReadableStream bodies for a report.
    function data(object,key) { try { const slot=object && Object.getOwnPropertyDescriptor(object,key); return slot && 'value' in slot ? slot.value : undefined; } catch { return undefined; } }
    function hostname(value) { if(typeof value !== 'string' || value.length>253 || /[\s/:?#@\\]/.test(value)) return null; const host=hostOf(`https://${value}`); return host === value.toLowerCase() ? host : null; }
    function fieldName(value) { return typeof value === 'string' && /^[A-Za-z_][A-Za-z0-9_.[\]-]{0,63}$/.test(value) ? value : null; }
    function classify(name) { return Object.keys(rules).filter(category=>rules[category].test(name)); }
    function hostOf(raw,base) { try { const url = new URL(raw,base); return ['http:','https:','ws:','wss:'].includes(url.protocol) ? url.hostname.toLowerCase() : null; } catch { return null; } }
    // Calls add(name) for every field name in the text, in order of appearance,
    // and stops when add returns false. JSON: keys of objects at every nesting
    // level. Otherwise: the part before '=' of each '&'-separated pair.
    function namesFromString(text,add) {
      if (text.length > 65536) return;
      const trimmed = text.trimStart();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        for (let i=0;i<text.length;i++) {
          if (text[i] !== '"') continue;
          const start = i; let escaped = false;
          for (++i;i<text.length;i++) { if (escaped) escaped = false; else if (text[i] === '\\') escaped = true; else if (text[i] === '"') break; }
          let end = i+1; while (/\s/.test(text[end] || '') && end<text.length) end++;
          if (text[end] === ':' && i-start <= 130) { let name = null; try { name = fieldName(JSON.parse(text.slice(start,i+1))); } catch { /* Invalid key. */ } if (!add(name)) return; }
        }
      } else {
        for (let start=0;start<text.length;) {
          let end = text.indexOf('&',start); if (end<0) end=text.length;
          const equal = text.indexOf('=',start);
          if (equal>=start && equal<end && equal-start<=192) { let name = null; try { name = fieldName(decodeURIComponent(text.slice(start,equal).replace(/\+/g,' '))); } catch { /* Invalid key. */ } if (!add(name)) return; }
          start=end+1;
        }
      }
    }
    function bytes(text) { if (text.length>65536) return null; let size=0; for (const char of text) { const point=char.codePointAt(0); size += point<=127 ? 1 : point<=2047 ? 2 : point<=65535 ? 3 : 4; } return size; }
    function describe(raw,body,base,initiator = null,kind = 'fetch',method = 'GET') {
      const host = hostOf(raw,base); if (!host) return null;
      let size=null, truncated=false;
      // At most 32 distinct names per transmission; one more marks the record incomplete.
      const found=new Set();
      const add=name=>{ if (!name || found.has(name)) return true; if (found.size>=32) { truncated=true; return false; } found.add(name); return true; };
      try {
        if (typeof body === 'string') { namesFromString(body,add);size=bytes(body);if(body.length>65536)truncated=true; }
        else if (body && (typeof FormData !== 'undefined' && body instanceof FormData || typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams)) {
          const keys=typeof FormData !== 'undefined' && body instanceof FormData ? formKeys.call(body) : searchKeys.call(body);
          for (const key of keys) if (!add(fieldName(key))) break;
        } else if (typeof Blob !== 'undefined' && body instanceof Blob) size=blobSize.call(body);
        else if (body instanceof ArrayBuffer) size=bufferSize.call(body);
        else if (ArrayBuffer.isView(body)) size=body instanceof DataView ? Object.getOwnPropertyDescriptor(DataView.prototype,'byteLength').get.call(body) : viewSize.call(body);
        else if (body == null) size=0;
        // Query names only where the address itself carries the data (GET/HEAD,
        // EventSource, images, WebSocket opening), not for each WebSocket message.
        if (/^GET$|^HEAD$/i.test(method)) for (const key of new URL(raw,base).searchParams.keys()) if (!add(fieldName(key))) break;
      } catch { truncated=true; }
      const fields=[...found];
      const types=[...new Set(fields.flatMap(classify))];
      return {host,fields,categories:types.length ? types : fields.length ? ['other'] : [],fieldCount:fields.length,size:Number.isFinite(size) && size>=0 && size<=100000000 ? size : null,kind,method:String(method).toUpperCase().slice(0,12),initiator:initiator ? hostOf(initiator,base) : null,truncated};
    }
    function form(form,base,initiator) {
      const record=describe(form.action || base,null,base,initiator,'form',form.method || 'GET'); if (!record) return null;
      const fields=[], types=[]; let count=0;
      for (const input of form.elements || []) {
        if (++count>256) {record.truncated=true;break;}
        if (input.disabled) continue;
        const name=fieldName(input.name); if (!name || fields.includes(name)) continue;
        if(fields.length<32) fields.push(name); else record.truncated=true;
        types.push(...classify(name)); if (input.type === 'password') types.push('password'); if (input.type === 'email') types.push('email'); if(input.type === 'tel') types.push('phone');
      }
      return {...record,fields,categories:[...new Set(types.length ? types : fields.length ? ['other']:[])],fieldCount:fields.length,size:null};
    }
    function normalize(record) {
      if (!record || !hostname(record.host) || !['fetch','xhr','beacon','form','worker','websocket','eventsource','image'].includes(record.kind)) return null;
      const fields=Array.isArray(record.fields) ? [...new Set(record.fields.slice(0,32).map(fieldName).filter(Boolean))] : [];
      const types=Array.isArray(record.categories) ? [...new Set(record.categories.slice(0,5).filter(type=>categories.includes(type)))]:[];
      return {host:hostname(record.host),fields,categories:types,fieldCount:fields.length,size:Number.isFinite(record.size) && record.size>=0 && record.size<=100000000 ? record.size : null,kind:record.kind,method:/^[A-Z]{1,12}$/.test(record.method) ? record.method : 'GET',initiator:hostname(record.initiator),truncated:record.truncated === true};
    }
    return {categories,fieldName,classify,describe,form,normalize,data};
  }
  Object.defineProperty(globalThis,'BSEgress',{value:Object.freeze({create:createEgress,...createEgress()}),configurable:true});
})();
