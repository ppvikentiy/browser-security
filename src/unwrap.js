// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  // Redirect pages of large services that exist only to record the click and
  // forward to an address carried in a query parameter. Shared by the
  // service worker (DNR rules, navigation fallback) and the isolated content
  // script (rewriting links at click time). Short links such as t.co/abc are
  // not listed: their destination is not contained in the address.
  const REDIRECTORS = [
    { name: 'google', host: /^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/, path: /^\/url$/, params: ['q', 'url'], filter: String.raw`(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?/url` },
    { name: 'facebook', host: /^(l|lm)\.facebook\.com$/, path: /^\/l\.php$/, params: ['u'], filter: String.raw`(l|lm)\.facebook\.com/l\.php` },
    { name: 'messenger', host: /^l\.messenger\.com$/, path: /^\/l\.php$/, params: ['u'], filter: String.raw`l\.messenger\.com/l\.php` },
    { name: 'instagram', host: /^l\.instagram\.com$/, path: /^\/$/, params: ['u'], filter: String.raw`l\.instagram\.com/` },
    { name: 'vk', host: /^(m\.|away\.)?vk\.com$/, path: /^\/away\.php$/, params: ['to'], filter: String.raw`(m\.|away\.)?vk\.com/away\.php` },
    { name: 'youtube', host: /^(www\.|m\.)?youtube\.com$/, path: /^\/redirect$/, params: ['q'], filter: String.raw`(www\.|m\.)?youtube\.com/redirect` },
    { name: 'steam', host: /^steamcommunity\.com$/, path: /^\/linkfilter\/?$/, params: ['url', 'u'], filter: String.raw`steamcommunity\.com/linkfilter/?` }
  ];
  const web = url => url.protocol === 'http:' || url.protocol === 'https:';
  // Destination of a redirect address, or null. Nested redirects are followed
  // up to three levels; only http(s) destinations are accepted.
  function target(raw) {
    let current = raw;
    for (let depth = 0; depth < 3; depth++) {
      let url;
      try { url = new URL(current); } catch { return depth ? current : null; }
      if (!web(url)) return depth ? current : null;
      const redirector = REDIRECTORS.find(r => r.host.test(url.hostname) && r.path.test(url.pathname));
      if (!redirector) return depth ? url.href : null;
      let next = null;
      for (const name of redirector.params) {
        const value = url.searchParams.get(name);
        if (!value) continue;
        try { const candidate = new URL(value); if (web(candidate)) { next = candidate.href; break; } } catch { /* Not an absolute address. */ }
      }
      if (!next) return depth ? url.href : null;
      current = next;
    }
    return current;
  }
  // DNR regexFilter for top-level navigations to a redirect page that carries
  // an absolute http(s) destination in one of its parameters. Case-sensitive
  // (hosts are always lower case in a request URL): Chrome rejects regexes
  // whose compiled form exceeds 2 KB, which case folding would cause.
  const filters = REDIRECTORS.map(r => String.raw`^https?://${r.filter}\?([^#]*&)?(${r.params.join('|')})=https?(%3[Aa]|:)`);
  Object.defineProperty(globalThis, 'BSUnwrap', { value: Object.freeze({ target, filters, hosts: REDIRECTORS.map(r => r.name) }), configurable: true });
})();
