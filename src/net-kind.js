// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  // Shared by the service worker (core.mjs) and the MAIN-world page script so
  // network classification cannot drift between DNR rules and API guards.
  const mappedTail = tail => {
    if (tail.includes('.')) return tail;
    const [a, b] = tail.split(':').map(x => parseInt(x, 16));
    return Number.isInteger(a) && Number.isInteger(b) && a >= 0 && a <= 0xffff && b >= 0 && b <= 0xffff ? `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}` : null;
  };
  function localKind(host) {
    host = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (host === 'localhost' || host.endsWith('.localhost') || host === '::1' || host === '::') return 'loopback';
    const parts = host.split('.').map(Number);
    if (parts.length === 4 && host.split('.').every(part => /^\d{1,3}$/.test(part)) && parts.every(n => n >= 0 && n <= 255)) {
      // 0.0.0.0/8 reaches local services on Linux and macOS ("0.0.0.0 day").
      if (parts[0] === 127 || parts[0] === 0) return 'loopback';
      if (parts[0] === 10 || parts[0] === 192 && parts[1] === 168 || parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31 || parts[0] === 169 && parts[1] === 254) return 'private';
      // RFC 6598 shared space: carrier NAT and overlay VPNs such as Tailscale.
      if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return 'private';
    }
    if (/^(f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i.test(host)) return 'ipv6';
    if (host.startsWith('::ffff:')) {
      const v4 = mappedTail(host.slice(7));
      return v4 && localKind(v4) ? 'ipv6' : null;
    }
    return null;
  }
  // DNR regexFilter fragments over canonical (serialized) URL hosts. Each
  // fragment becomes its own rule: Chrome rejects a compiled regex over 2 KB.
  const patterns = {
    loopback: [String.raw`(localhost|[a-z0-9.-]+\.localhost)`, String.raw`(127|0)\.[0-9.]+`, String.raw`\[::1?\]`],
    private: [String.raw`(10|192\.168|169\.254)\.[0-9.]+`, String.raw`172\.(1[6-9]|2[0-9]|3[01])\.[0-9.]+`, String.raw`100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9.]+`],
    ipv6: [String.raw`\[(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:.]*\]`, String.raw`\[::ffff:([0-9a-f]{1,2}|7f[0-9a-f]{2}|a[0-9a-f]{2}|ac1[0-9a-f]|c0a8|a9fe|64[4-7][0-9a-f]):[0-9a-f:.]+\]`]
  };
  Object.defineProperty(globalThis, 'BSNet', { value: Object.freeze({ localKind, patterns }), configurable: true });
})();
