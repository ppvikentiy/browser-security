// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import './egress.js';
const TTL = 30*60*1000, MAX_BYTES = 512000;
export function pruneEgress(store,now = Date.now()) {
  for (const [id,saved] of Object.entries(store)) {
    let report=saved;
    if(!report || typeof report !== 'object') {delete store[id];continue;}
    if(!/^\d+$/.test(id) || !BSEgress.normalize({host:report.sourceHost,kind:'fetch'}) || typeof report.documentId !== 'string') {delete store[id];continue;}
    const items=Array.isArray(report.items) ? report.items.slice(-100).flatMap(item=>{
      if(!item || !Number.isFinite(item.updated) || item.updated<=now-TTL || item.updated>now+60000) return [];
      const normalized=BSEgress.normalize(item);if(!normalized)return [];
      const sourceHost=item.sourceHost || report.sourceHost;
      if(!BSEgress.normalize({host:sourceHost,kind:'fetch'}))return [];
      return [{...normalized,sourceHost,key:JSON.stringify([normalized.host,normalized.fields,normalized.categories,normalized.kind,normalized.method,normalized.initiator,sourceHost]),count:Number.isInteger(item.count) ? Math.max(1,Math.min(1000000,item.count)):1,updated:item.updated}];
    }) : [];
    report=store[id]={documentId:report.documentId.slice(0,256),sourceHost:report.sourceHost,updated:Number.isFinite(report.updated) ? Math.min(now,report.updated) : now,items};
    if (!report.items.length) delete store[id];
  }
  let encoded = JSON.stringify(store);
  while (encoded.length>MAX_BYTES) {
    const oldest = Object.keys(store).sort((a,b)=>store[a].updated-store[b].updated)[0];
    if (!oldest) break;
    store[oldest].items.shift(); if (!store[oldest].items.length) delete store[oldest];
    encoded = JSON.stringify(store);
  }
  return store;
}
export function recordEgress(store,tabId,documentId,sourceHost,entry,now = Date.now()) {
  const record = BSEgress.normalize(entry);
  if (!record || !Number.isInteger(tabId) || tabId<0) return null;
  pruneEgress(store,now);
  let report = store[tabId];
  if (!report) report = store[tabId] = {documentId,sourceHost,items:[],updated:now};
  report.documentId=documentId;report.sourceHost=sourceHost;
  const key = JSON.stringify([record.host,record.fields,record.categories,record.kind,record.method,record.initiator,sourceHost]);
  const previous = report.items.find(item=>item.key === key);
    if (previous) {previous.count = Math.min(1000000,previous.count+1); previous.updated=now; if(previous.size !== null && record.size !== null) previous.size=Math.min(100000000,previous.size+record.size); else previous.size=null;}
  else report.items.push({...record,sourceHost,key,count:1,updated:now});
  report.updated=now; pruneEgress(store,now); return record;
}
export function egressView(store,tabId,now = Date.now()) {
  pruneEgress(store,now);
  const entries = tabId === undefined ? Object.entries(store) : [[String(tabId),store[tabId]]];
  return entries.flatMap(([id,report])=>report ? report.items.map(({key,...item})=>({...item,tabId:Number(id),sourceHost:item.sourceHost || report.sourceHost})) : []).sort((a,b)=>b.updated-a.updated);
}
export function sensitiveDestination(record,sourceHost,trusted = []) {
  return record.categories.some(type=>type === 'password' || type === 'card') && record.host !== sourceHost && !record.host.endsWith(`.${sourceHost}`) && !trusted.some(host=>record.host === host || record.host.endsWith(`.${host}`));
}
