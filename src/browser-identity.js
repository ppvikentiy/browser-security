// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
(() => {
  'use strict';
  const families = ['chrome', 'edge', 'firefox', 'safari', 'custom'];
  const systems = {
    windows: { token: 'Windows NT 10.0; Win64; x64', platform: 'Win32', uaPlatform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', mobile: false },
    mac: { token: 'Macintosh; Intel Mac OS X 10_15_7', platform: 'MacIntel', uaPlatform: 'macOS', platformVersion: '14.0.0', architecture: 'arm', mobile: false },
    android: { token: 'Linux; Android 14; Pixel 8', platform: 'Linux armv8l', uaPlatform: 'Android', platformVersion: '14.0.0', architecture: 'arm', mobile: true },
    linux: { token: 'X11; Linux x86_64', platform: 'Linux x86_64', uaPlatform: 'Linux', platformVersion: '6.0.0', architecture: 'x86', mobile: false },
    custom: { token: '', platform: '', uaPlatform: '', platformVersion: '0.0.0', architecture: 'x86', mobile: false }
  };
  // Spoofed versions follow the real engine's major version: a fixed old
  // version contradicts the engine's feature set and makes the profile rare.
  const engineMajor = (() => {
    try { const match = /(?:Chrome|Chromium)\/(\d{3,4})\./.exec(globalThis.navigator?.userAgent || ''); const major = match ? Number(match[1]) : 0; return major >= 131 && major < 1000 ? major : 131; } catch { return 131; }
  })();
  const current = {
    chrome: `${engineMajor}.0.0.0`,
    firefox: `${engineMajor + 2}.0`,
    // Safari moved to year-based majors (26 in Sept. 2025, Chromium 140).
    safari: engineMajor < 140 ? '18.1' : `${26 + Math.floor((engineMajor - 140) / 13)}.0`
  };
  function version(value) {
    const text = String(value).trim();
    if (!/^\d{1,4}(?:\.\d{1,6}){0,3}$/.test(text)) throw new Error('browserVersion');
    return text.split('.').concat(['0', '0', '0']).slice(0, 4).map(Number).join('.');
  }
  const shortVersion = text => { const parts = version(text).split('.'); while (parts.length > 2 && parts.at(-1) === '0') parts.pop(); return parts.join('.'); };
  function osName(value) {
    const text = String(value).trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,99}$/.test(text)) throw new Error('customOSName');
    return text;
  }
  function create({ family = 'chrome', version: requested = current.chrome, os = 'windows', customOSName = '', engineVersion, userAgent, brand = '', clientHints = true } = {}) {
    if (!families.includes(family) || !Object.hasOwn(systems, os)) throw new Error('browser profile');
    if (family === 'safari' && os !== 'mac') throw new Error('Safari requires macOS');
    const browserVersion = version(requested), engine = family === 'chrome' ? browserVersion : version(engineVersion || `${browserVersion.split('.')[0]}.0.0.0`);
    const name = os === 'custom' ? osName(customOSName) : '';
    const system = os === 'custom' ? { ...systems.custom, token: `${name}; x86_64`, platform: name, uaPlatform: name } : systems[os];
    const common = `Mozilla/5.0 (${system.token}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${engine}${system.mobile ? ' Mobile' : ''} Safari/537.36`;
    const agents = {
      chrome: common,
      edge: `${common} ${system.mobile ? 'EdgA' : 'Edg'}/${browserVersion}`,
      firefox: `Mozilla/5.0 (${os === 'android' ? 'Android 14; Mobile' : system.token}; rv:${shortVersion(browserVersion)}) Gecko/${os === 'android' ? shortVersion(browserVersion) : '20100101'} Firefox/${shortVersion(browserVersion)}`,
      safari: `Mozilla/5.0 (${system.token}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/${shortVersion(browserVersion)} Safari/605.1.15`,
      custom: userAgent || ''
    };
    if (family === 'custom' && !agents.custom.trim()) throw new Error('userAgent');
    return {
      browserFamily: family, browserOS: os, customOSName: name, browserVersion, engineVersion: engine,
      browserBrand: { chrome: 'Google Chrome', edge: 'Microsoft Edge', firefox: 'Firefox', safari: 'Safari', custom: brand }[family],
      clientHints: family === 'custom' ? !!clientHints : family === 'chrome' || family === 'edge',
      userAgent: agents[family], platform: system.platform, navVendor: family === 'safari' ? 'Apple Computer, Inc.' : family === 'firefox' ? '' : 'Google Inc.',
      uaPlatform: system.uaPlatform, mobile: system.mobile, architecture: system.architecture, bitness: '64', platformVersion: system.platformVersion, uaModel: system.mobile ? 'Pixel 8' : ''
    };
  }
  const presets = {
    'chrome-windows': { label: `Chrome ${engineMajor} · Windows`, ...create() },
    'edge-windows': { label: `Edge ${engineMajor} · Windows`, ...create({ family: 'edge', version: current.chrome, engineVersion: current.chrome }) },
    'firefox-windows': { label: `Firefox ${current.firefox.split('.')[0]} · Windows`, ...create({ family: 'firefox', version: current.firefox }) },
    'safari-mac': { label: `Safari ${current.safari.replace(/\.0$/, '')} · macOS`, ...create({ family: 'safari', version: current.safari, os: 'mac' }) },
    'chrome-mac': { label: `Chrome ${engineMajor} · macOS`, ...create({ os: 'mac' }) },
    'chrome-android': { label: `Chrome ${engineMajor} · Android`, ...create({ os: 'android' }) }
  };
  function identify(userAgent) {
    const os = /Android/i.test(userAgent) ? 'android' : /Macintosh/i.test(userAgent) ? 'mac' : /Linux/i.test(userAgent) ? 'linux' : 'windows';
    const definitions = [['edge', /EdgA?\/([\d.]+)/], ['firefox', /Firefox\/([\d.]+)/], ['chrome', /Chrome\/([\d.]+)/], ['safari', /Version\/([\d.]+).*Safari\//]];
    for (const [family, pattern] of definitions) {
      const match = pattern.exec(userAgent);
      if (match) return create({ family, version: match[1], os: family === 'safari' ? 'mac' : os, engineVersion: /Chrome\/([\d.]+)/.exec(userAgent)?.[1] });
    }
    return create({ family: 'custom', version: '1', os, userAgent, clientHints: false });
  }
  function hints(v, full = false) {
    if (!v.clientHints) return null;
    const part = value => full ? value : value.split('.')[0];
    return [{ brand: 'Chromium', version: part(v.engineVersion) }, { brand: v.browserBrand, version: part(v.browserVersion) }, { brand: 'Not_A Brand', version: full ? '99.0.0.0' : '99' }];
  }
  globalThis.BSBrowser = { families, systems, presets, version, osName, create, identify, hints };
})();
