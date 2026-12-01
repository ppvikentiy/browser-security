// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { mkdir, writeFile } from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
// Usage: node tools/icons.mjs           extension icons (assets/icon-<size>.png)
//        node tools/icons.mjs --store   store logos (store/logo-<size>.png)
const store = process.argv.includes('--store');
const directory = store ? 'store' : 'assets', prefix = store ? 'logo' : 'icon';
await mkdir(directory, { recursive: true });
const crc32 = data => { let crc = 0xffffffff; for (const byte of data) { crc ^= byte; for (let i = 0; i < 8; i++) crc = crc >>> 1 ^ (crc & 1 ? 0xedb88320 : 0); } return (crc ^ 0xffffffff) >>> 0; };
function chunk(type, data) {
  const tag = Buffer.from(type), size = Buffer.alloc(4), crc = Buffer.alloc(4);
  size.writeUInt32BE(data.length); crc.writeUInt32BE(crc32(Buffer.concat([tag, data])));
  return Buffer.concat([size, tag, data, crc]);
}
const shield = [[.15, .12], [.5, .03], [.85, .12], [.83, .58], [.7, .79], [.5, .95], [.3, .79], [.17, .58]];
function inside(x, y) {
  let result = false;
  for (let i = 0, j = shield.length - 1; i < shield.length; j = i++) {
    const [a, b] = shield[i], [c, d] = shield[j];
    if ((b > y) !== (d > y) && x < (c - a) * (y - b) / (d - b) + a) result = !result;
  }
  return result;
}
function distance(x, y, a, b, c, d) { const t = Math.max(0, Math.min(1, ((x - a) * (c - a) + (y - b) * (d - b)) / ((c - a) ** 2 + (d - b) ** 2))); return Math.hypot(x - a - t * (c - a), y - b - t * (d - b)); }
for (const size of store ? [64, 300] : [16, 32, 48, 128]) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const rgba = [0, 0, 0, 0];
    for (let sy = 0; sy < 4; sy++) for (let sx = 0; sx < 4; sx++) {
      const a = (x + (sx + .5) / 4) / size, b = (y + (sy + .5) / 4) / size;
      if (!inside(a, b)) continue;
      const tick = Math.min(distance(a, b, .32, .48, .46, .62), distance(a, b, .46, .62, .7, .32)) < .047;
      const color = tick ? [235, 249, 255] : [Math.round(101 - b * 47), Math.round(153 - b * 60), Math.round(244 - b * 42)];
      for (let c = 0; c < 3; c++) rgba[c] += color[c]; rgba[3]++;
    }
    const offset = y * (size * 4 + 1) + 1 + x * 4;
    if (rgba[3]) for (let c = 0; c < 3; c++) raw[offset + c] = Math.round(rgba[c] / rgba[3]);
    raw[offset + 3] = Math.round(rgba[3] / 16 * 255);
  }
  const header = Buffer.alloc(13); header.writeUInt32BE(size, 0); header.writeUInt32BE(size, 4); header[8] = 8; header[9] = 6;
  const png = Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', header), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
  await writeFile(`${directory}/${prefix}-${size}.png`, png);
}
console.log(`Generated ${store ? 'store logos' : 'extension icons'} in ${directory}/`);
