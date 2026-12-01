// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
const root = process.cwd();
const { version } = JSON.parse(await readFile('manifest.json', 'utf8'));
const out = path.join(root, 'dist', 'browser-security');
// Start from an empty directory: files deleted from the sources, or written by
// Chrome while the unpacked build was loaded (_metadata), must not survive.
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
async function collect(dir) {
  const files = [];
  for (const item of await readdir(dir, { withFileTypes: true })) {
    const file = path.join(dir, item.name);
    if (item.isDirectory()) files.push(...await collect(file)); else files.push(file);
  }
  return files;
}
const files = ['manifest.json', 'README.md', 'README-RU.md', 'SECURITY.md', 'THIRD-PARTY-NOTICES.md', 'LICENSE', ...await collect('src'), ...await collect('ui'), ...await collect('assets'), ...await collect('rulesets')];
const entries = [];
for (const file of files.sort()) {
  await mkdir(path.dirname(path.join(out, file)), { recursive: true });
  let data=await readFile(file);
  if(file === 'manifest.json') { const release=JSON.parse(data);release.permissions=release.permissions.filter(permission=>permission !== 'declarativeNetRequestFeedback');data=Buffer.from(JSON.stringify(release,null,2)+'\n'); }
  await writeFile(path.join(out,file),data);
  entries.push({ name: file.replaceAll('\\', '/'), data });
}
function crc32(data) { let crc = 0xffffffff; for (const byte of data) { crc ^= byte; for (let i = 0; i < 8; i++) crc = crc >>> 1 ^ (crc & 1 ? 0xedb88320 : 0); } return (crc ^ 0xffffffff) >>> 0; }
const chunks = [], central = []; let offset = 0;
for (const { name, data } of entries) {
  const filename = Buffer.from(name), crc = crc32(data), header = Buffer.alloc(30);
  header.writeUInt32LE(0x04034b50, 0); header.writeUInt16LE(20, 4); header.writeUInt16LE(0x800, 6); header.writeUInt16LE(0x21, 12);
  header.writeUInt32LE(crc, 14); header.writeUInt32LE(data.length, 18); header.writeUInt32LE(data.length, 22); header.writeUInt16LE(filename.length, 26);
  chunks.push(header, filename, data);
  const index = Buffer.alloc(46); index.writeUInt32LE(0x02014b50, 0); index.writeUInt16LE(20, 4); index.writeUInt16LE(20, 6); index.writeUInt16LE(0x800, 8); index.writeUInt16LE(0x21, 14);
  index.writeUInt32LE(crc, 16); index.writeUInt32LE(data.length, 20); index.writeUInt32LE(data.length, 24); index.writeUInt16LE(filename.length, 28); index.writeUInt32LE(offset, 42);
  central.push(index, filename); offset += header.length + filename.length + data.length;
}
const directory = Buffer.concat(central), end = Buffer.alloc(22);
end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
await writeFile(`dist/browser-security-${version}.zip`, Buffer.concat([...chunks, directory, end]));
console.log(`Built ${entries.length} files: dist/browser-security and dist/browser-security-${version}.zip`);
