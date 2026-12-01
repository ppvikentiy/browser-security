// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import assert from 'node:assert/strict';
import {readFile,readdir,writeFile} from 'node:fs/promises';
import path from 'node:path';
const manifest=JSON.parse(await readFile('manifest.json','utf8'));
const filename=`dist/browser-security-${manifest.version}.zip`,zip=await readFile(filename);
const expectedManifest=structuredClone(manifest);
expectedManifest.permissions=expectedManifest.permissions.filter(permission=>permission !== 'declarativeNetRequestFeedback');
const expectedBytes=Buffer.from(JSON.stringify(expectedManifest,null,2)+'\n');
async function collect(directory) {
  const entries=[];
  for(const entry of await readdir(directory,{withFileTypes:true})) {
    const file=path.join(directory,entry.name);
    entries.push(...(entry.isDirectory() ? await collect(file) : [file.replaceAll('\\','/')]));
  }
  return entries;
}
const expected=['manifest.json','README.md','README-RU.md','SECURITY.md','THIRD-PARTY-NOTICES.md','LICENSE',...await collect('src'),...await collect('ui'),...await collect('assets'),...await collect('rulesets')].sort();
const built=(await collect('dist/browser-security')).map(file=>file.slice('dist/browser-security/'.length)).sort();
assert.deepEqual(built,expected,'Unpacked output contains precisely the expected files');
const entries=new Map();let offset=0;
function crc32(data) {
  let value=0xffffffff;
  for(const byte of data) {value^=byte;for(let i=0;i<8;i++)value=value>>>1^(value&1 ? 0xedb88320:0);}
  return (value^0xffffffff)>>>0;
}
while(zip.readUInt32LE(offset) === 0x04034b50) {
  assert.equal(zip.readUInt16LE(offset+8),0,'Release ZIP uses stored entries');
  const size=zip.readUInt32LE(offset+18),nameLength=zip.readUInt16LE(offset+26),extra=zip.readUInt16LE(offset+28);
  const name=zip.subarray(offset+30,offset+30+nameLength).toString('utf8');
  const start=offset+30+nameLength+extra,data=zip.subarray(start,start+size);
  assert.equal(crc32(data),zip.readUInt32LE(offset+14),`CRC: ${name}`);
  assert.equal(entries.has(name),false,'No duplicate entries');entries.set(name,data);offset=start+size;
}
assert.equal(zip.readUInt32LE(offset),0x02014b50,'ZIP central directory follows data');
assert.deepEqual([...entries.keys()].sort(),expected);
for(const name of expected) {
  const source=name === 'manifest.json' ? expectedBytes : await readFile(name);
  assert.deepEqual(entries.get(name),source,`ZIP/source: ${name}`);
  assert.deepEqual(await readFile(path.join('dist/browser-security',name)),source,`Unpacked/source: ${name}`);
}
const report={version:manifest.version,files:expected.length,crc:true,sourceMatches:true,productionManifest:expectedManifest.permissions,zipBytes:zip.length};
await writeFile('test-results/package-report.json',JSON.stringify(report,null,2));
console.log(`Verified ${expected.length} files, ZIP CRC and exact source bytes; release manifest excludes debug feedback`);
