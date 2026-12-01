// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
import { readdir, readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
const manifest = JSON.parse(await readFile('manifest.json', 'utf8'));
assert.equal(manifest.manifest_version, 3);
const files = [manifest.background.service_worker, manifest.action.default_popup, manifest.options_page, ...manifest.content_scripts.flatMap(c => c.js), ...Object.values(manifest.icons), ...(manifest.declarative_net_request?.rule_resources || []).map(r => r.path)];
for (const resource of manifest.declarative_net_request?.rule_resources || []) {
  const rules = JSON.parse(await readFile(resource.path, 'utf8'));
  assert.ok(Array.isArray(rules) && rules.length && rules.length <= 30000, `${resource.id}: invalid ruleset`);
  assert.equal(new Set(rules.map(rule => rule.id)).size, rules.length, `${resource.id}: duplicate rule ids`);
}
for (const file of files) await readFile(file);
assert.equal(await readFile('src/channel.js', 'utf8'), await readFile('src/channel-main.js', 'utf8'), 'MAIN and isolated channel implementations must match');
for (const dir of ['src', 'ui', 'tools', 'tests']) for (const file of await readdir(dir)) {
  if (!/\.(js|mjs)$/.test(file)) continue;
  const result = spawnSync(process.execPath, ['--check', `${dir}/${file}`], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
}
console.log('Manifest paths and JavaScript syntax OK');
