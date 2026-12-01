// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import {test} from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
import '../src/fingerprint-tools.js';
import '../src/egress.js';
import {recordEgress,egressView,pruneEgress,sensitiveDestination} from '../src/egress-store.mjs';
const tools=BSFingerprint.create(), egress=BSEgress;
test('canvas calibration cannot recover the next per-channel mask and extreme pixels stay intact',()=>{
  const original=new Uint8ClampedArray(Array.from({length:256},()=>[128,128,128,255]).flat());
  const first=original.slice(), second=original.slice();tools.noise(first,4,123);tools.noise(second,4,123);
  assert.notDeepEqual(first,second);
  assert.ok(first.some((value,index)=>index%4 === 0 && value !== first[index+1]));
  for(let i=0;i<original.length;i++) assert.ok(Math.abs(first[i]-original[i])<=4);
  const extremes=new Uint8ClampedArray([0,255,1,255,128,128,128,0]);const copy=extremes.slice();tools.noise(copy,4,123);assert.deepEqual(copy,extremes);
  const zero=original.slice();tools.noise(zero,0,123);assert.deepEqual(zero,original);
});
test('masked native functions keep name, length, receiver and non-constructability',()=>{
  const wrapped=tools.mask(function(...args){return Reflect.apply(Array.prototype.push,this,args);},Array.prototype.push);
  assert.equal(wrapped.name,'push');assert.equal(wrapped.length,1);assert.match(Function.prototype.toString.call(wrapped),/\[native code\]/);
  assert.equal(Object.hasOwn(wrapped,'toString'),false);assert.throws(()=>new wrapped(),TypeError);
  const list=[];assert.equal(wrapped.call(list,3),1);assert.deepEqual(list,[3]);
});
test('timezone strings, getters, DST and explicit UTC formatting agree without rebuilding formatters',async()=>{
  const scope=vm.createContext({crypto,report(){}});
  vm.runInContext(await readFile('src/fingerprint-tools.js','utf8'),scope);
  const result=vm.runInContext(`(()=>{let constructions=0;const Native=Intl.DateTimeFormat;Intl.DateTimeFormat=new Proxy(Native,{construct(t,a,n){constructions++;return Reflect.construct(t,a,n);}});
    const tools=BSFingerprint.create(),values={timezone:'America/New_York',offset:'',language:'de-DE'};
    const patch=(o,k,fn)=>{if(typeof o[k] === 'function'){const original=o[k];o[k]=tools.mask(function(...a){return fn.call(this,original,a);},original);}};
    tools.timezone(globalThis,()=>true,()=>true,()=>values,patch,report);
    const winter=new Date('2026-01-01T12:00:00Z'),summer=new Date('2026-07-01T12:00:00Z');
    for(let i=0;i<100;i++)winter.getHours();
    return {winter:winter.getHours(),summer:summer.getHours(),offset:winter.getTimezoneOffset(),text:winter.toString(),time:winter.toTimeString(),date:winter.toDateString(),iso:winter.toISOString(),utc:winter.getUTCHours(),zone:new Intl.DateTimeFormat(undefined,{timeZone:'UTC'}).resolvedOptions().timeZone,locale:new Intl.NumberFormat().resolvedOptions().locale,linked:winter.constructor === Date && Intl.DateTimeFormat.prototype.constructor === Intl.DateTimeFormat,constructorZone:new Intl.DateTimeFormat.prototype.constructor().resolvedOptions().timeZone,constructions};})()`,scope);
  assert.equal(result.winter,7);assert.equal(result.summer,8);assert.equal(result.offset,300);assert.match(result.text,/07:00:00 GMT-0500/);assert.match(result.time,/07:00:00/);assert.equal(result.date,'Thu Jan 01 2026');assert.equal(result.iso,'2026-01-01T12:00:00.000Z');assert.equal(result.utc,12);assert.equal(result.zone,'UTC');assert.equal(result.locale,'de-DE');assert.equal(result.linked,true);assert.equal(result.constructorZone,'America/New_York');assert.ok(result.constructions<=4);
});
test('egress reports names and categories without body values, URL paths or query values',()=>{
  for(const body of ['email=private%40secret.test&password=TOP_SECRET',JSON.stringify({email:'private@secret.test',nested:{password:'TOP_SECRET'}}),new URLSearchParams({email:'private@secret.test',password:'TOP_SECRET'})]) {
    const result=egress.describe('https://api.test/private?token=URL_SECRET',body,'https://site.test/secret',null,'fetch','POST');
    assert.ok(result.fields.includes('email'));assert.ok(result.categories.includes('password'));
    assert.doesNotMatch(JSON.stringify(result),/TOP_SECRET|URL_SECRET|private@|\/private|\/secret/);assert.equal(result.initiator,null);
  }
  const query=egress.describe('https://api.test/search?email=SECRET',null,'https://site.test');assert.deepEqual(query.fields,['email']);
});
test('metadata inspection does not invoke body or init getters and does not consume streams',()=>{
  let reads=0;const body={get size(){reads++;throw Error();},get byteLength(){reads++;throw Error();}};
  assert.equal(egress.describe('https://api.test',body,'https://site.test').size,null);assert.equal(reads,0);
  assert.equal(egress.data({get body(){reads++;return 'secret';}},'body'),undefined);assert.equal(reads,0);
  const stream=new ReadableStream();egress.describe('https://api.test',stream,'https://site.test');assert.equal(stream.locked,false);
  assert.equal(egress.normalize({host:'api.test/private?token=secret',kind:'fetch'}),null);
  assert.equal(egress.fieldName('password=SECRET'),null);assert.equal(egress.fieldName('user[email]'),'user[email]');
});
test('session egress aggregation is bounded, expires, removes unknown data and respects trusted destinations',()=>{
  const store={},now=10000000,record=egress.describe('https://other.test','password=SECRET','https://site.test',null,'form','POST');
  assert.ok(sensitiveDestination(record,'site.test'));assert.equal(sensitiveDestination(record,'site.test',['other.test']),false);assert.equal(sensitiveDestination({...record,host:'api.site.test'},'site.test'),false);
  recordEgress(store,1,'doc','site.test',record,now);recordEgress(store,1,'doc','site.test',record,now+1);assert.equal(egressView(store,1,now+2)[0].count,2);
  store[1].items[0].body='SECRET';pruneEgress(store,now+3);assert.doesNotMatch(JSON.stringify(store),/SECRET/);
  recordEgress(store,1,'next-document','next.test',{...record,host:'next-api.test'},now+3);
  const history=egressView(store,1,now+3);assert.ok(history.some(item=>item.sourceHost === 'site.test'));assert.ok(history.some(item=>item.sourceHost === 'next.test'));
  for(let i=0;i<120;i++)recordEgress(store,1,'doc','site.test',{...record,host:`h${i}.test`},now+4);assert.equal(store[1].items.length,100);
  pruneEgress(store,now+30*60*1000+5);assert.deepEqual(store,{});
});
test('egress keeps at most 32 distinct names per transmission and marks every overflow as incomplete',()=>{
  const pairs=Array.from({length:40},(_,i)=>`f${i}=1`).join('&');
  const nested=JSON.stringify(Object.fromEntries(Array.from({length:40},(_,i)=>[`k${i}`,{inner:i}])));
  const form=new URLSearchParams(Object.fromEntries(Array.from({length:40},(_,i)=>[`p${i}`,'1'])));
  for(const [raw,body,method] of [['https://a.test/',pairs,'POST'],['https://a.test/',nested,'POST'],['https://a.test/',form,'POST'],[`https://a.test/?${pairs}`,undefined,'GET']]) {
    const result=egress.describe(raw,body,'https://site.test',null,'fetch',method);
    assert.equal(result.fields.length,32);assert.equal(result.truncated,true);
  }
  assert.deepEqual(egress.describe('https://a.test/',nested,'https://site.test',null,'fetch','POST').fields.slice(0,3),['k0','inner','k1'],'JSON keys of every level, duplicates once');
  const small=egress.describe('https://a.test/','a=1&b=2','https://site.test',null,'fetch','POST');assert.equal(small.truncated,false);
  const long=egress.describe('https://a.test/','x='.padEnd(70000,'y'),'https://site.test',null,'fetch','POST');assert.deepEqual([long.fields,long.size,long.truncated],[[],null,true]);
  assert.equal(egress.describe('https://a.test/','é','https://site.test',null,'fetch','POST').size,2,'size is UTF-8 bytes');
});
test('WebSocket messages carry their own names only; query names are taken at connection opening',()=>{
  assert.deepEqual(egress.describe('wss://a.test/s?token=1','m=1','https://site.test',null,'websocket','SEND').fields,['m']);
  assert.deepEqual(egress.describe('wss://a.test/s?token=1',undefined,'https://site.test',null,'websocket','GET').fields,['token']);
  assert.deepEqual(egress.describe('https://a.test/x?secret=1','a=1','https://site.test',null,'fetch','POST').fields,['a'],'POST: body names only');
});
