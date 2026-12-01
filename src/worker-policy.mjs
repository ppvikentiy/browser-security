// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
export function workerPolicy(headers, url) {
  const policies = [];
  for (const header of headers || []) {
    if (header.name.toLowerCase() !== 'content-security-policy') continue;
    for (const value of (header.value || '').split(',')) {
      const directives = {};
      for (const part of value.split(';')) { const [rawName, ...sources] = part.trim().split(/\s+/); const name = rawName.toLowerCase(); if (name && !Object.hasOwn(directives, name)) directives[name] = sources; }
      const worker = directives['worker-src'] ?? directives['child-src'] ?? directives['script-src'] ?? directives['default-src'];
      const script = directives['script-src'] ?? directives['default-src'];
      const connect = directives['connect-src'] ?? directives['default-src'];
      const self = sources => !sources || sources.includes("'self'") || sources.includes('*') || sources.includes(new URL(url).origin);
      policies.push({ blob: !worker || worker.includes('blob:'), imports: self(script), preflight: self(connect), trustedTypes: directives['require-trusted-types-for']?.includes("'script'") || false, dynamic: script?.includes("'strict-dynamic'") || false });
    }
  }
  return { known: true, allowed: policies.every(p => p.blob && p.imports && p.preflight && !p.trustedTypes && !p.dynamic) };
}
