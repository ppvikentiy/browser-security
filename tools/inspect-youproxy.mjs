// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { mkdir, writeFile } from 'node:fs/promises';
await mkdir('test-results', { recursive: true });
const url = 'https://youproxy.io/ru/tools/fingerprint-scanner/';
const response = await fetch(url);
const html = await response.text();
await writeFile('test-results/youproxy.html', html);
const sources = [...html.matchAll(/<script[^>]+src=["']([^"']+)/g)].map(m => new URL(m[1], url).href);
console.log(JSON.stringify({ status: response.status, sources }, null, 2));
for (let i = 0; i < sources.length; i++) {
  if (!sources[i].startsWith('https://youproxy.io/')) continue;
  const body = await (await fetch(sources[i])).text();
  await writeFile(`test-results/youproxy-${i}.js`, body);
  const terms = ['userAgent', 'hardwareConcurrency', 'FingerprintJS', 'getFingerprint', 'canvas'];
  const contexts = terms.flatMap(term => {
    const out = [];
    let offset = 0;
    for (let n = 0; n < 4; n++) {
      const at = body.indexOf(term, offset); if (at < 0) break;
      out.push(body.slice(Math.max(0, at - 140), at + 230)); offset = at + term.length;
    }
    return out;
  });
  console.log(JSON.stringify({ source: sources[i], size: body.length, contexts }));
}
