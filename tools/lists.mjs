// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// Converts Adblock-style filter lists (EasyList, EasyPrivacy) into static
// declarativeNetRequest rulesets. Only filter shapes that map 1:1 onto DNR are
// used: "||host^" with type, party, $domain= and $important options, their
// "@@" exceptions and "@@...$document" site exceptions. Everything else
// (paths, wildcards, regexes, cosmetic and scriptlet rules) is skipped, so a
// converted rule never blocks more than the original filter did.
//
// Usage: node tools/lists.mjs   (reads vendor/lists/<id>.txt when present)
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { ADS_DOMAINS, TRACKER_DOMAINS, RESOURCE_TYPES } from '../src/core.mjs';

// Keep in sync with LIST_ALLOW_ID in src/background.mjs (statistics skip allows).
export const LIST_ALLOW_ID = 900000;
const CHUNK = 2000;
const SUBRESOURCES = RESOURCE_TYPES.filter(type => type !== 'main_frame');
const TYPE_NAMES = { script: 'script', image: 'image', stylesheet: 'stylesheet', css: 'stylesheet', xmlhttprequest: 'xmlhttprequest', xhr: 'xmlhttprequest', subdocument: 'sub_frame', frame: 'sub_frame', ping: 'ping', beacon: 'ping', media: 'media', font: 'font', object: 'object', websocket: 'websocket', other: 'other' };
const COSMETIC_ONLY = new Set(['elemhide', 'ehide', 'generichide', 'ghide', 'specifichide', 'shide']);
const hostPattern = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

function parseDomains(value) {
  const include = [], exclude = [];
  for (const raw of value.split('|')) {
    const negated = raw.startsWith('~'), host = (negated ? raw.slice(1) : raw).toLowerCase();
    if (!hostPattern.test(host)) return null;
    (negated ? exclude : include).push(host);
  }
  return { include, exclude };
}

// Returns null for any filter that cannot be represented exactly.
export function parseFilter(line) {
  line = line.trim();
  if (!line || line.startsWith('!') || line.startsWith('[') || /#[@?$%]?#|#\+js/.test(line)) return null;
  const exception = line.startsWith('@@');
  const match = /^\|\|([a-z0-9.-]+)\^(?:\$(.*))?$/i.exec(exception ? line.slice(2) : line);
  if (!match) return null;
  const host = match[1].toLowerCase();
  if (!hostPattern.test(host)) return null;
  const filter = { exception, host, types: null, excludedTypes: [], party: null, initiators: [], excludedInitiators: [], important: false, document: false };
  for (const option of match[2] ? match[2].split(',') : []) {
    const [name, value] = option.includes('=') ? [option.slice(0, option.indexOf('=')), option.slice(option.indexOf('=') + 1)] : [option, null];
    const negated = name.startsWith('~'), key = (negated ? name.slice(1) : name).toLowerCase();
    if (key === 'third-party' || key === '3p') filter.party = negated ? 'firstParty' : 'thirdParty';
    else if (key === 'first-party' || key === '1p') filter.party = negated ? 'thirdParty' : 'firstParty';
    else if (key === 'important' && !negated) filter.important = true;
    else if ((key === 'domain' || key === 'from') && value && !negated) {
      const domains = parseDomains(value); if (!domains) return null;
      filter.initiators = domains.include; filter.excludedInitiators = domains.exclude;
    } else if ((key === 'document' || key === 'doc') && !negated) filter.document = true;
    else if (key === 'all' && !negated) filter.types = [...SUBRESOURCES];
    else if (exception && COSMETIC_ONLY.has(key)) return null;
    else if (Object.hasOwn(TYPE_NAMES, key)) {
      if (negated) filter.excludedTypes.push(TYPE_NAMES[key]); else (filter.types ||= []).push(TYPE_NAMES[key]);
    } else return null;
  }
  if (filter.document && !exception) return null;
  return filter;
}

function conditionOf(filter) {
  let types = filter.document ? ['main_frame', 'sub_frame'] : filter.types || SUBRESOURCES.filter(type => !filter.excludedTypes.includes(type));
  types = [...new Set(types)].filter(type => filter.document || type !== 'main_frame').sort();
  if (!types.length) return null;
  const condition = { resourceTypes: types };
  if (filter.party) condition.domainType = filter.party;
  if (filter.initiators.length) condition.initiatorDomains = [...filter.initiators].sort();
  if (filter.excludedInitiators.length) condition.excludedInitiatorDomains = [...filter.excludedInitiators].sort();
  return condition;
}

export function convert(text) {
  const groups = new Map();
  let accepted = 0, skipped = 0;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('[')) continue;
    const filter = parseFilter(trimmed);
    const condition = filter && conditionOf(filter);
    if (!condition) { skipped++; continue; }
    accepted++;
    // Exceptions outrank blocks (as in Adblock); $important blocks outrank both.
    const action = filter.exception ? (filter.document ? 'allowAllRequests' : 'allow') : 'block';
    const priority = filter.exception ? 2 : filter.important ? 3 : 1;
    const key = JSON.stringify([action, priority, condition]);
    if (!groups.has(key)) groups.set(key, { action, priority, condition, hosts: new Set() });
    groups.get(key).hosts.add(filter.host);
  }
  const rules = [];
  let blockId = 1, allowId = LIST_ALLOW_ID;
  for (const group of [...groups.values()].sort((a, b) => a.action.localeCompare(b.action) || a.priority - b.priority)) {
    const hosts = [...group.hosts].sort();
    for (let i = 0; i < hosts.length; i += CHUNK) {
      const id = group.action === 'block' ? blockId++ : allowId++;
      rules.push({ id, priority: group.priority, action: { type: group.action }, condition: { ...group.condition, requestDomains: hosts.slice(i, i + CHUNK) } });
    }
  }
  if (blockId >= LIST_ALLOW_ID) throw new Error('Too many block rules for the allow id range');
  return { rules, accepted, skipped };
}

// Without downloaded lists the rulesets are built from the extension's own
// domain lists, so the feature always ships with valid, working rules.
const FALLBACK = {
  easylist: ADS_DOMAINS.map(host => `||${host}^`).join('\n'),
  easyprivacy: TRACKER_DOMAINS.map(host => `||${host}^$script,xmlhttprequest,ping`).join('\n')
};

async function main() {
  await mkdir('rulesets', { recursive: true });
  const meta = {};
  for (const id of ['easylist', 'easyprivacy']) {
    let text = null, source = 'built-in domain list';
    try { text = await readFile(`vendor/lists/${id}.txt`, 'utf8'); source = `vendor/lists/${id}.txt`; } catch { text = FALLBACK[id]; }
    const version = /^! Version: (.+)$/m.exec(text)?.[1] || null;
    const { rules, accepted, skipped } = convert(text);
    await writeFile(`rulesets/${id}.json`, `${JSON.stringify(rules)}\n`);
    meta[id] = { source, version, rules: rules.length, filters: accepted, skipped };
    console.log(`${id}: ${accepted} filters -> ${rules.length} rules (${skipped} skipped) from ${source}`);
  }
  await writeFile('rulesets/lists-meta.json', `${JSON.stringify(meta, null, 2)}\n`);
}
if (import.meta.url === pathToFileURL(process.argv[1] || '').href) await main();
