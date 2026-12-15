# Browser Security Shield

Chrome/Edge extension (Manifest V3, Chromium ≥ 120) for privacy protection: suppression of focus signals, fingerprint spoofing, restrictions on local-network and device access, ad and tracker filtering, link cleaning, HTTPS upgrade, Global Privacy Control, an outgoing-data report and warnings about suspicious addresses.

- Version: 3.0.1
- Creator: Vikentii Pachovskii
- Repository: https://github.com/ppvikentiy/browser-security
- License: GNU GPL v3 ([LICENSE](LICENSE)); third-party components — [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- Data handling and threat model: [SECURITY.md](SECURITY.md)
- Русская версия: [README-RU.md](README-RU.md)

## Contents

1. [Installation and build](#1-installation-and-build)
2. [Package contents and permissions](#2-package-contents-and-permissions)
3. [Architecture](#3-architecture)
4. [Modules](#4-modules)
5. [Settings model](#5-settings-model)
6. [Storage](#6-storage)
7. [Network rules (declarativeNetRequest)](#7-network-rules-declarativenetrequest)
8. [Runtime message protocol](#8-runtime-message-protocol)
9. [Private channel isolated ↔ MAIN](#9-private-channel-isolated--main)
10. [Module APIs](#10-module-apis)
11. [Workers](#11-workers)
12. [Outgoing-data report](#12-outgoing-data-report)
13. [Tools and tests](#13-tools-and-tests)
14. [Limitations](#14-limitations)
15. [Version history](#15-version-history)

---

## 1. Installation and build

### Loading the unpacked extension

1. Open `chrome://extensions` or `edge://extensions` → enable Developer mode.
2. "Load unpacked" → the repository root or `dist/browser-security`.
3. Reload open tabs (content scripts are injected into new documents only).

The extension does not run on browser pages (`chrome://`, extension stores) or on schemes other than `http:`/`https:`.

### Development environment

```powershell
npm ci
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path (Get-Location) 'node_modules\.cache\browsers'
npx playwright install chromium
npm run ci
```

| Script | Command | Purpose |
|---|---|---|
| `check` | `node tools/check.mjs` | Manifest paths, JS syntax, `channel.js`/`channel-main.js` identity, static ruleset validity |
| `test` | `node --test tests/*.test.mjs` | Unit tests (Node, no browser) |
| `build` | `node tools/build.mjs` | `dist/browser-security/` and `dist/browser-security-<version>.zip` |
| `verify:package` | `node tools/verify-package.mjs` | Package contents, CRC and byte-for-byte match with sources |
| `test:browser` | `node tests/browser.mjs [--package]` | Browser scenarios with the real extension |
| `test:geometry` | `node tests/window-geometry.mjs [--package]` | Window geometry and media queries |
| `test:audit` | `node tests/audit-browser.mjs [--package]` | Technical-audit scenarios |
| `ci` | all of the above, browser suites on the built package | Full verification |

The build downloads no code. The package contains runtime files, documentation and licenses only; `node_modules`, tests and browser profiles are excluded. The release `manifest.json` drops the `declarativeNetRequestFeedback` permission.

---

## 2. Package contents and permissions

### Entry points (`manifest.json`)

| Component | File(s) | Context |
|---|---|---|
| Service worker | `src/background.mjs` (ES module) | Extension background |
| MAIN-world content scripts | `channel-main.js`, `browser-identity.js`, `fingerprint-tools.js`, `worker-runtime.js`, `worker-launcher.js`, `egress.js`, `net-kind.js`, `page.js` | `document_start`, `all_frames`, `match_origin_as_fallback`, page world |
| Isolated-world content scripts | `channel.js`, `i18n.js`, `unwrap.js`, `content.js` | `document_start`, `all_frames`, `match_origin_as_fallback` |
| Action popup | `ui/popup.html` → `ui/popup.mjs` | Extension page |
| Options (including the About section) | `ui/options.html` → `ui/options.mjs` | Extension page |
| Document viewer | `ui/document.html?file=<name>` → `ui/document.mjs` | Extension page; shows bundled `LICENSE`, `SECURITY.md`, `THIRD-PARTY-NOTICES.md`, `README*.md` as plain text (closed list) |
| Static rules | `rulesets/easylist.json`, `rulesets/easyprivacy.json` | `declarative_net_request.rule_resources`, disabled by default |

The order of MAIN-world files matters: `page.js` uses the globals created by the preceding files (`BSChannel`, `BSBrowser`, `BSFingerprint`, `BSWorkerRuntime`, `BSWorkerLauncher`, `BSEgress`, `BSNet`) and deletes them from `globalThis` after initialization.

### Permissions

| Permission | Use |
|---|---|
| `storage` | `chrome.storage.local` (settings, statistics), `chrome.storage.session` (session state) |
| `tabs` | Tab URL for site, pause and exclusion decisions; `tabs.sendMessage`, `tabs.update` (link unwrapping) |
| `scripting` | `scripting.insertCSS`/`removeCSS` for cosmetic filtering |
| `declarativeNetRequest` | Dynamic session rules and static rulesets |
| `declarativeNetRequestFeedback` | Development build only: `onRuleMatchedDebug` for network counters |
| `privacy` | `webRTCIPHandlingPolicy`, `hyperlinkAuditingEnabled`, `networkPredictionEnabled` |
| `webNavigation` | `onCommitted` (document ids, per-tab host history), `onErrorOccurred` (link unwrapping) |
| `webRequest` | `onBeforeRedirect` (redirect chains), `onHeadersReceived` (CSP for worker start-up) |
| `clipboardWrite` | Copy helper |
| `host_permissions: http://*/*, https://*/*` | Content-script injection, DNR redirects |

---

## 3. Architecture

```
                    chrome.storage.local / session
                                ▲
                                │
┌───────────────┐  runtime    ┌─┴────────────────────┐   declarativeNetRequest
│ ui/popup.mjs  │────────────▶│  src/background.mjs  │──────────────────────────▶ network
│ ui/options.mjs│◀────────────│  (service worker)    │   chrome.privacy
└───────────────┘  responses  └─┬──────────▲─────────┘
                                │ refresh  │ page / stats / egress / cosmetics /
                                ▼          │ warningAction / sharedWorker
                  ┌─────────────────────────────────┐
                  │ isolated world: src/content.js   │  in-page UI (closed ShadowRoot)
                  └──────────────┬──────────────────┘
                                 │ private MessagePort, HMAC-SHA-256
                  ┌──────────────▼──────────────────┐
                  │ MAIN world: src/page.js + tools  │  page API interception
                  └──────────────┬──────────────────┘
                                 │ MessagePort bs.worker.start
                  ┌──────────────▼──────────────────┐
                  │ worker blob bootstrap             │  worker-runtime.js
                  └─────────────────────────────────┘
```

Principles:

- **Single owner of state** — the service worker. UI and content scripts never write storage directly. `chrome.storage.local` is restricted to `TRUSTED_CONTEXTS`.
- **Serial queue.** All messages and most background events run through `serial(fn)`, so settings, DNR rules and storage updates never interleave. Only the `onRuleMatchedDebug` counter runs outside the queue (synchronous in-memory update).
- **Unprivileged MAIN world.** Page-world scripts have no extension API access. Configuration arrives from the isolated script over a private `MessagePort` with HMAC signatures and replay protection.
- **Lazy activation.** Until configuration arrives, MAIN-world interceptors call the native functions unchanged.
- **Network blocking runs in the browser engine** (DNR); in-page JS interception duplicates it for early failure and accounting.

---

## 4. Modules

| Module | Key | Default | Mechanism |
|---|---|---|---|
| Focus & visibility | `focus` | on | MAIN: event suppression, `document.hidden`, `visibilityState`, `hasFocus()`, `window.focus/blur` |
| Fingerprint | `fingerprint` | off | MAIN + workers: API spoofing; DNR: `User-Agent`, `Sec-CH-UA-*`, `Accept-Language` headers |
| Local network | `network` | off | DNR: blocks public pages from reaching loopback/private/IPv6 ULA/link-local; MAIN: early rejection of `fetch`/XHR/beacon/WebSocket/EventSource |
| WebRTC | `webrtc` | off | `chrome.privacy.network.webRTCIPHandlingPolicy` |
| Ads & popups | `ads` | off | DNR: built-in list and EasyList; cosmetic CSS; automatic-popup blocking |
| Privacy | `privacy` | off | DNR: trackers and EasyPrivacy, link cleaning, blocking of link-redirect pages, fingerprinting services, `Sec-GPC`, `Referer` and `X-Client-Data` removal; `chrome.privacy` (hyperlink auditing, prediction) |
| Outgoing data | `egress` | off | MAIN: submission metadata; DNR: blocking chosen hosts |
| Devices & data | `device` | off | MAIN + workers: storage, IndexedDB, Cache API, camera/microphone/screen, geolocation |
| Suspicious sites | `threat` | off | Address heuristics → warning; HTTPS upgrade (`threat.httpsUpgrade`, independent of `threat.enabled`) |
| Enhanced protection | `enhanced` | off | Rule sets with neutral names: DNR blocking of set counters and ad networks; warning bar on set sites; "With VPN" mode (`chrome.privacy`) |
| Copy helper | `copy` | on | isolated: Ctrl/⌘ + hover + Alt copies the element's visible text |

Per-site module exceptions: every module except WebRTC (a browser-wide policy) has `<module>.exceptions`, a list of sites (with subdomains) where only that module is off; the rest of the protection keeps working. Unlike `excluded`, which turns everything off for a site:

- Page features: `page` returns settings in which the excepted modules have `enabled: false` for the tab's top-level host; every frame of the tab follows it. Stored settings are unchanged.
- DNR: each module's rules carry `excludedInitiatorDomains` (and, for header and redirect rules, `excludedRequestDomains`) = `excluded ∪ <module>.exceptions`. Identity headers (`User-Agent`, `Sec-CH-UA-*`, `Accept-Language`) follow `fingerprint`; `Referer`, `Sec-GPC`, `X-Client-Data` follow `privacy`; while both lists match they stay in one rule.
- Bundled lists (EasyList → `ads`, EasyPrivacy → `privacy`) cannot be limited per initiator: a session `allow` (priority 4, above list rules 1–3, below every session rule) with `initiatorDomains` lifts them for a site only when the site is excepted in every module whose list is on.
- The popup marks modules that are off for the active site ("off on this site").

### 4.1. Focus & visibility

- `visibilitychange` (and prefixed variants), `blur`, `focus`, `focusin`, `focusout` listed in `focus.events` are intercepted by a capture-phase listener on `window` and stopped with `stopImmediatePropagation()`:
  - always when the target is `window`, `document` or absent (including synthetic events);
  - for elements only when the event is trusted and caused by a window focus change: `blur`/`focusout` while native `document.hasFocus()` is already `false`; `focus`/`focusin` in the same task as a trusted window `focus`.
- Strict mode (`focus.strict`) adds `freeze`, `resume`, `pagehide`, `pageshow`.
- Getters `Document.prototype.hidden|webkitHidden|mozHidden|msHidden` → `false`, `visibilityState` (and prefixed) → `'visible'`, `Document.prototype.hasFocus()` → `true`.
- `window.focus()`/`window.blur()` are suppressed. `HTMLElement.prototype.focus/blur` are not modified.
- `focus.devtools`: `outerWidth/outerHeight` are limited to `inner + min(96, outer − inner)` against DevTools detection by window size.

### 4.2. Fingerprint

Groups (`fingerprint.groups.*`) are independent:

| Group | Intercepted APIs |
|---|---|
| `screen` | `Screen.prototype.width/height/availWidth/availHeight/colorDepth/pixelDepth`, `ScreenOrientation.prototype.type/angle` |
| `window` | `innerWidth/innerHeight/outerWidth/outerHeight` |
| `dpr` | `devicePixelRatio` |
| `mediaQueries` | `MediaQueryList.prototype.matches` for `width/height` (px, min/max), `resolution` (dppx/dpi/dpcm), `orientation`, `pointer/any-pointer`, `hover/any-hover`, `and` conjunctions |
| `cpu`, `memory` | `navigator.hardwareConcurrency`, `navigator.deviceMemory` |
| `battery` | `BatteryManager.prototype.level/charging/chargingTime/dischargingTime` |
| `webgl` | `WebGLRenderingContext/WebGL2RenderingContext.prototype.getParameter(37445/37446)` (UNMASKED_VENDOR/RENDERER) |
| `canvas` | `CanvasRenderingContext2D.prototype.getImageData`, `HTMLCanvasElement.prototype.toDataURL/toBlob`, `OffscreenCanvasRenderingContext2D.prototype.getImageData`, `OffscreenCanvas.prototype.convertToBlob` |
| `workers` | Spoofing inside Dedicated/Shared Workers (section 11) |
| `timezone` | `Intl.DateTimeFormat` (timeZone), `Date.prototype.getTimezoneOffset`, local `get*`/`getYear` getters, `toString/toDateString/toTimeString`, `toLocale*String`, calling `Date()` as a function |
| `userAgent` | `navigator.userAgent`, `navigator.appVersion` |
| `navigator` | `navigator.platform/vendor/maxTouchPoints`, `NavigatorUAData` (`brands`, `mobile`, `platform`, `getHighEntropyValues`, `toJSON`), `User-Agent` and `Sec-CH-UA-*` headers |
| `languages` | `navigator.language/languages`, default locale of `Intl.*`, `Accept-Language` header |
| `fonts` | `FontFaceSet.check/load/size/values/keys/entries/forEach/[Symbol.iterator]`, `queryLocalFonts`, `measureText/fillText/strokeText`, DOM measurements (`offset*`, `client*`, `scroll*`, `getBoundingClientRect`, `getClientRects`, `Range`, SVG) |
| `connection` | `NetworkInformation.prototype.effectiveType/rtt/downlink/saveData` |
| `audio` | `OfflineAudioContext.prototype.startRendering`, `AnalyserNode.prototype.getFloatFrequencyData/getFloatTimeDomainData` (noise ±5·10⁻⁸) |
| `voices` | `SpeechSynthesis.prototype.getVoices()` → `[]` |
| `hardware` | WebGPU `GPUAdapterInfo` (vendor consistent with the WebGL profile, other fields empty), `Keyboard.getLayoutMap()` (refused), `screen.isExtended` (`false`) and `getScreenDetails()` (refused), `StorageManager.estimate().quota` (fixed 153,636,308,582 bytes, as Chrome on a 256 GB disk), `performance.memory.jsHeapSizeLimit` (raised to the 64-bit desktop value 4,294,705,152 when lower) |

The mode (`fingerprint.mode`) defines the seed used for GPU and parameter selection:

| Mode | Seed |
|---|---|
| `domain` | `FNV-1a(host | preset | JSON(values))` |
| `session` | `FNV-1a(sessionSeed | host | preset | JSON(values))`; `sessionSeed` = first 32 bits of `HMAC-SHA-256(sessionKey, host)`; the key lives until browser restart |
| `page` | random 32-bit value per document |
| `random` | new random value on every read |

Canvas noise (`values.noise`, 0–50): every read uses an independent xorshift32 sequence seeded with `seed ^ FNV(contents) ^ read counter ^ crypto random`; RGB channels with values in `(noise, 255 − noise)` are shifted by `[−noise, +noise]`; transparent pixels and extreme values are preserved.

GPU (`webgl`): with `preset: 'custom'` — `values.vendor/renderer`; otherwise a pool by `values.browserOS` (Windows: ANGLE D3D11; macOS: ANGLE Metal Apple M1–M3; Linux: ANGLE OpenGL/Mesa; Android: Adreno/Mali), Safari — `Apple Inc.`/`Apple GPU`; without UA spoofing — the Windows pool (Android for the `mobile` preset).

Every wrapper is created by `mask()` (a Proxy over the original keeping `name`/`length`) and registered for `Function.prototype.toString`, which returns native text (`function getImageData() { [native code] }`) in every protected realm (window, same-origin iframe, worker).

### 4.3. Local network

Host classification — `BSNet.localKind(host)` (`src/net-kind.js`):

| Result | Addresses |
|---|---|
| `'loopback'` | `localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::` |
| `'private'` | `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10` (CGNAT) |
| `'ipv6'` | `fc00::/7`, `fe80::/10`, IPv4-mapped (`::ffff:a.b.c.d`, `::ffff:xxxx:yyyy`) local IPv4 |
| `null` | anything else |

DNR rules block requests from public pages (tabs showing a local address are excluded via `excludedTabIds`). `network.names`: when a host name answers a public page (whose document came from a non-local IP) from a local IP, the name joins a session list (≤ 200) and is blocked for later requests; pages on that name itself are not affected. `network.embedded = false` restricts blocking to `xmlhttprequest`, `websocket`, `webtransport`, `ping`. Navigating to a local address from the address bar is not blocked.

### 4.4. Ads & popups

- Network (`ads.network`): built-in `ADS_DOMAINS` + `ads.domains`; static ruleset `easylist` (`ads.lists`).
- Telemetry (`ads.telemetry`): `TRACKER_DOMAINS` for `script`, `xmlhttprequest`, `ping` (independent of the Privacy module).
- Cosmetic (`ads.cosmetic`): `AD_SELECTORS` + `ads.selectors` → `scripting.insertCSS` (`origin: 'USER'`) into the sender document.
- Popups (`ads.popups`): `window.open` returns `null` if more than 900 ms passed since the last trusted `pointerdown`/`keydown`/`click`; an untrusted `click` on `a[target=_blank]` is cancelled.

### 4.5. Privacy

- Trackers: `TRACKER_DOMAINS` + `privacy.domains`; narrow mode — `script`, `xmlhttprequest`, `ping`; broad (`privacy.broad`) — every type except `main_frame`.
- Lists: static ruleset `easyprivacy` (`privacy.lists`).
- Link cleaning (`privacy.cleanUrls`): removes the 33 `CLEAN_PARAMS` from `main_frame` and `sub_frame` URLs.
- GPC (`privacy.gpc`): `Sec-GPC: 1` header; `Navigator.prototype.globalPrivacyControl` (or `WorkerNavigator`) → `true`; the property exists only while enabled.
- Link-redirect pages (`privacy.unwrapLinks`): links of the form `google.com/url?q=…`, `l.facebook.com/l.php?u=…`, `l.messenger.com/l.php?u=…`, `l.instagram.com/?u=…`, `vk.com/away.php?to=…`, `youtube.com/redirect?q=…`, `steamcommunity.com/linkfilter/?url=…` open the destination directly. The isolated content script rewrites such a link when it is clicked (left, middle, context menu); as a fallback a case-sensitive DNR rule blocks the top-level request to the redirect page and the service worker opens the destination (`webNavigation.onBeforeNavigate`, `tabs.update`). Nested redirects are followed up to three levels; only `http`/`https` destinations are accepted. Short links (`t.co/…`) cannot be unwrapped.
- Hidden identifier (`privacy.stripIds`): the `X-Client-Data` request header, which Google Chrome attaches to requests to Google services, is removed. ETag tracking is not addressed: Chrome's HTTP cache adds `If-None-Match` below the level at which extensions can change headers.
- Fingerprinting services (`privacy.fingerprinters`): requests to `FINGERPRINTER_DOMAINS` (FingerprintJS hosts) and to FingerprintJS, ClientJS and ThumbmarkJS builds on jsDelivr, unpkg and cdnjs (`FINGERPRINTER_PATHS`, substring rules) are blocked. Dedicated anti-fraud vendors are not added to this list. However, the bundled EasyPrivacy list (`privacy.lists`) blocks most of them as third parties (ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon), and some banks and shops use FingerprintJS itself for fraud prevention; on such sites, logging in or paying may fail. Pausing the tab, excluding the site or switching the list off restores them.
- Referer (`privacy.referer`): header removed by a DNR rule.
- Browser-wide policies: `privacy.hyperlinkAuditing` → `websites.hyperlinkAuditingEnabled = false`, `privacy.prediction` → `network.networkPredictionEnabled = false`.
- Browser advertising features (`privacy.adApis`, browser-wide): `websites.topicsEnabled`, `websites.fledgeEnabled` and `websites.adMeasurementEnabled` are set to `false` where the browser provides them; otherwise the settings page shows the control as unavailable.

### 4.6. Devices & data

| Key | Behavior |
|---|---|
| `storage` | `localStorage`/`sessionStorage` return a Proxy facade: reads → `null`/empty, writes ignored; `Storage.prototype` methods behave the same. Data is not deleted |
| `indexedDB` | `IDBFactory.open/deleteDatabase` → request failing with `NotAllowedError` (shaped as `IDBOpenDBRequest`) |
| `cache` | `CacheStorage`/`Cache` methods → `Promise.reject(NotAllowedError)` |
| `media` | `getUserMedia`/`getDisplayMedia` → `NotAllowedError`; `enumerateDevices` keeps `audiooutput` only; `Permissions.query` for camera/microphone → `'denied'` |
| `geolocation` | `getCurrentPosition`/`watchPosition` invoke the error callback with `PERMISSION_DENIED`; `Permissions.query` → `'denied'` |
| `clipboard` | `Clipboard.read/readText/write/writeText` are rejected with `NotAllowedError` unless the page has a current user activation (`navigator.userActivation.isActive`); trusted `copy`/`cut` events of non-editable content are stopped at `window` in the capture phase, so page handlers cannot replace the copied text (the browser still copies the selection). Inputs, text areas and `contenteditable` elements are not affected |
| `lockdown` | Assignments to intercepted methods are ignored (the wrapper is returned) |

### 4.7. Suspicious sites

`threatReasons(url, threat, redirected)` returns signals: `http`, `hosts`, `suffix`, `stacked`, `structure`, `redirects`. A warning is shown if the host is listed (`THREAT_HOSTS` + `threat.domains`) or the weighted score is ≥ 3 (`redirects` = 2, others = 1; `suffix` + `stacked` together count one less). `threat.whitelist` suppresses all signals. `redirects` = at least 3 HTTP redirects of the main document with at least 2 host changes.

HTTPS upgrade (`threat.httpsUpgrade`): see section 7.3.

### 4.8. Enhanced protection

Rule sets (`RULE_SETS` in `src/core.mjs`) have neutral names (`set1`, shown as "Set 1") so that the settings do not reveal a country if the device is inspected. Presets for other regions can be added as further sets.

- `enhanced.trackers`: blocks the set's counters and ad networks for every resource type except top-level pages (priority 10, statistics category `ads`, label `request.ruleset`). Set 1: `mc.yandex.ru`, `mc.yandex.com`, `an.yandex.ru`, `adfox.ru`, `top-fwz1.mail.ru`, `ad.mail.ru`, `counter.rambler.ru`, `counter.yadro.ru`, `rutarget.ru`, `adriver.ru`, `betweendigital.com`, `tns-counter.ru`, `mc.webvisor.org`, `mc.webvisor.com`, `yabs.yandex.ru`, `bs.yandex.ru`, `sync.rambler.ru`, `kraken.rambler.ru`, `ssp.rambler.ru`, `xray.mail.ru`, `r3.mail.ru`, `stat.radar.imgsmail.ru`, `stats.vk-portal.net`, `apptracer.ru`, `buzzoola.com`, `digitaltarget.ru`, `otm-r.com`, `ssp-rtb.sape.ru`, `cdn-rtb.sape.ru`, `acint.net`, `a.mts.ru`, `bumlam.com`, `upravel.com`, `programmatica.com`, `adhigh.net`, `hybrid.ai`, `skcrtxr.com`, `adx.com.ru`, `targetads.io`, `smi2.ru`, `24smi.net`, `gnezdo.ru`, `log.rutube.ru`, `stats.mos.ru`, `cnt.rambler.ru`, `rs.mail.ru`, `smi2.net`, `stat.media`, `mytopf.com`, `dmp.sbermarketing.ru`, `utraff.com`; on `vk.com`/`vk.ru` only URLs containing `/rtrg` (retargeting pixel, case-sensitive).
- `enhanced.warnings`: opening a set site (and subdomains) or a host from `enhanced.warnDomains` shows the warning bar at the top of the page: "We do not recommend using this site. This service is required by law to store user data and hand it to the authorities on request." (or `enhanced.warnText`). Sites are never blocked. Set 1: `vk.com`, `vk.ru`, `ok.ru`, `mail.ru`, `yandex.ru`, `ya.ru`, `dzen.ru`, `max.ru`. `enhanced.allowDomains` suppresses the warning. Frames never show it.
- `enhanced.vpn` ("With VPN"): forces the browser-wide WebRTC policy `disable_non_proxied_udp` and turns off network prediction, independently of the `webrtc` module and `privacy.prediction`; releasing the mode releases them unless those settings keep them. It does not replace a VPN, does not change the IP address and does not configure DNS.
- Redirect pages of Yandex (`clck.yandex.ru`) and OK are not in the set: their link format could not be verified.
- `r.mradx.net` is not in the set: besides ad creatives it serves VK and Mail.ru static files (fonts), so blocking it breaks those sites.

Warning bar (all warnings: Enhanced protection, suspicious sites, outgoing data): a red bar across the top of the page in a closed shadow root; "Don't show on this site (session)" (`muteSite`) hides warnings for the host in every tab until the browser closes (`mutedSites`); "Close" (`mute`) hides it for the page in this tab for the session. Priority: Enhanced protection notice, then threat, then outgoing data.

### 4.9. Copy helper

Hold Ctrl (or ⌘), hover an element, press Alt — the element's `value` (inputs) or `innerText` is copied. Selection outline: `copy.highlight`, `copy.color`, `copy.opacity`.

---

## 5. Settings model

### 5.1. Schema

Defaults — `DEFAULTS` in `src/core.mjs`. Leaf types are checked against the default value types; arrays are string arrays (≤ 1000 items, ≤ 2048 characters), strings ≤ 4096 characters, numbers finite.

| Path | Type | Default | Constraints |
|---|---|---|---|
| `enabled` | boolean | `true` | Master switch |
| `language` | string | `'ru'` | `ru`, `en`, `uk` |
| `theme` | string | `'light'` | `light`, `dark` |
| `reducedMotion` | boolean | `false` | |
| `statistics` | boolean | `false` | Collect protection statistics; switching off deletes `stats` and `tabStats` |
| `excluded` | string[] | `[]` | Domains, normalized by `normalizeDomains` |
| `<module>.exceptions` | string[] | `[]` | Every module except `webrtc`; domains, normalized; the module is off on these sites only |
| `focus.enabled` | boolean | `true` | |
| `focus.events` | string[] | all 8 events | Subset of `EVENTS`, no duplicates |
| `focus.strict` | boolean | `false` | |
| `focus.devtools` | boolean | `false` | |
| `fingerprint.enabled` | boolean | `false` | Changed only by an explicit command (see 5.3) |
| `fingerprint.preset` | string | `'desktop'` | `desktop`, `laptop`, `mobile`, `custom` |
| `fingerprint.browserPreset` | string | `'chrome-windows'` | Key of `BROWSER_PRESETS` or `custom` |
| `fingerprint.mode` | string | `'domain'` | `domain`, `session`, `page`, `random` |
| `fingerprint.groups.*` | boolean | see 4.2 | `screen, window, dpr, mediaQueries, cpu, memory, battery, webgl, hardware, canvas, workers, userAgent` — `true`; `timezone, navigator, languages, fonts, connection, audio, voices` — `false` |
| `fingerprint.values.width/height/availWidth/availHeight/innerWidth/innerHeight/outerWidth/outerHeight` | integer | 1920/1080/1920/1040/1440/900/1440/980 | 1…20000; `availWidth ≤ width`, `availHeight ≤ height` |
| `fingerprint.values.dpr` | number | 1 | 0.25…8 |
| `fingerprint.values.cpu` | integer | 16 | 1…128 |
| `fingerprint.values.memory` | number | 16 | 0.25…64 |
| `fingerprint.values.vendor/renderer` | string | NVIDIA GTX 1660 | Used with `preset: 'custom'` |
| `fingerprint.values.colorDepth` | integer | 24 | 8…48 |
| `fingerprint.values.maxTouchPoints` | integer | 0 | 0…20 |
| `fingerprint.values.effectiveType` | string | `'4g'` | `slow-2g`, `2g`, `3g`, `4g` |
| `fingerprint.values.rtt` | integer | 50 | 0…3000 |
| `fingerprint.values.downlink` | number | 10 | 0…10000 |
| `fingerprint.values.saveData` | boolean | `false` | |
| `fingerprint.values.batteryLevel` | number | 92 | 0…100 |
| `fingerprint.values.charging` | boolean | `false` | |
| `fingerprint.values.chargingTime/dischargingTime` | number | 0 / 7200 | 0…31536000 |
| `fingerprint.values.noise` | integer | 4 | 0…50 |
| `fingerprint.values.timezone` | string | `'Europe/Berlin'` | IANA zone accepted by `Intl.DateTimeFormat` |
| `fingerprint.values.offset` | string | `''` | `''` or integer −840…840 (minutes, fixed offset) |
| `fingerprint.values.browserFamily` | string | `'chrome'` | `chrome, edge, firefox, safari, custom` |
| `fingerprint.values.browserOS` | string | `'windows'` | `windows, mac, android, linux, custom` |
| `fingerprint.values.customOSName` | string | `''` | With `browserOS: 'custom'`: `^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,99}$` |
| `fingerprint.values.browserVersion/engineVersion` | string | real engine version, `N.0.0.0` | 1–4 numeric parts, normalized to 4 |
| `fingerprint.values.browserBrand` | string | `'Google Chrome'` | Non-empty when `clientHints` |
| `fingerprint.values.clientHints` | boolean | `true` | Must be `false` for Firefox and Safari |
| `fingerprint.values.userAgent` | string | Chrome/Windows string | Non-empty, no `\r\n\0` |
| `fingerprint.values.platform/navVendor/uaPlatform/architecture/bitness/platformVersion/uaModel` | string | preset values | No `\r\n\0` |
| `fingerprint.values.mobile` | boolean | `false` | |
| `fingerprint.values.language` | string | `'en-US'` | BCP 47; equals `languages[0]` |
| `fingerprint.values.languages` | string[] | `['en-US','en']` | Non-empty, BCP 47 |
| `fingerprint.values.fonts` | string[] | Arial, Helvetica, Times New Roman, Courier New, Segoe UI | Allowed families |
| `network.enabled` | boolean | `false` | |
| `network.loopback/private/ipv6/embedded/names` | boolean | `true` | |
| `webrtc.enabled` | boolean | `false` | |
| `webrtc.policy` | string | `'default_public_interface_only'` | or `'disable_non_proxied_udp'` |
| `ads.enabled` | boolean | `false` | |
| `ads.network`, `ads.lists`, `ads.cosmetic`, `ads.popups` | boolean | `true` | |
| `ads.telemetry` | boolean | `false` | |
| `ads.domains` | string[] | `[]` | Domains |
| `ads.selectors` | string[] | `[]` | CSS selectors; only valid ones without `{`/`}` are used |
| `privacy.enabled` | boolean | `false` | |
| `privacy.broad` | boolean | `false` | |
| `privacy.lists`, `privacy.cleanUrls` | boolean | `true` | |
| `privacy.unwrapLinks`, `privacy.stripIds`, `privacy.fingerprinters` | boolean | `true` | |
| `privacy.gpc` | boolean | `false` | |
| `privacy.domains` | string[] | `[]` | Domains |
| `privacy.referer`, `privacy.hyperlinkAuditing`, `privacy.prediction`, `privacy.adApis` | boolean | `false` | `adApis`: browser-wide |
| `egress.enabled` | boolean | `false` | |
| `egress.warnings` | boolean | `true` | |
| `egress.trusted`, `egress.blocked` | string[] | `[]` | Domains |
| `device.enabled` | boolean | `false` | |
| `device.storage/indexedDB/cache/media/geolocation/clipboard` | boolean | `true` | |
| `device.lockdown` | boolean | `false` | |
| `threat.enabled` | boolean | `false` | Warnings |
| `threat.httpsUpgrade` | boolean | `false` | Independent of `threat.enabled` |
| `threat.http/hosts/stacked/structure/redirects` | boolean | `true` | |
| `threat.threshold` | integer | 6 | 2…30 (label count for the `structure` signal) |
| `threat.domains`, `threat.whitelist` | string[] | `[]` | Domains |
| `copy.enabled`, `copy.highlight` | boolean | `true` | |
| `copy.color` | string | `'#62a8ff'` | `#RRGGBB` |
| `copy.opacity` | number | 80 | 0…100 |
| `enhanced.enabled`, `enhanced.vpn` | boolean | `false` | |
| `enhanced.trackers`, `enhanced.warnings` | boolean | `true` | |
| `enhanced.sets` | string[] | `['set1']` | Keys of `RULE_SETS`, no duplicates |
| `enhanced.warnDomains`, `enhanced.allowDomains` | string[] | `[]` | Domains, normalized |
| `enhanced.warnText` | string | `''` | ≤ 300 characters, no control characters; empty = standard text |

Domain normalization (`normalizeDomains`): trim, lower-case, strip a leading `*.` and a trailing dot, IDN → punycode via `URL`, de-duplicate. Error: empty value, `*` elsewhere, whitespace, `/ : ? # @`. A domain matches the host itself and all subdomains (`matchesHost`).

### 5.2. Loading algorithm (`loadSettings`)

1. Not an object → `DEFAULTS`.
2. Legacy profile migration: with `fingerprint.values.userAgent` but no `browserFamily`, identity fields are derived by `BrowserIdentity.identify(userAgent)` and `browserPreset` becomes `custom`.
3. `pick(DEFAULTS, raw)`: structural copy of known keys only; unknown keys are dropped.
4. If `browserPreset` is a named preset, browser identity fields are replaced with the preset values (current engine version).
5. `validate(candidate)` succeeds → result.
6. Otherwise every module is repaired separately (`repair`): a node is tested in isolation (other nodes at defaults); nested objects are repaired recursively; then the node's leaves are tested together (coupled values such as `language`/`languages` survive as a pair); then resetting a single leaf; then resetting leaves cumulatively; finally the node defaults.
7. Exception at any step → `DEFAULTS`.

Property: a value of the wrong type cannot enable a module; valid user values are preserved.

### 5.3. Changing settings

- `merge(base, patch)` — strict recursive replacement; unknown key → `Error('Unknown setting: <key>')`; non-object → `Error('Invalid object')`.
- `patchSettings(current, path, value)` — `validate(merge(current, {a:{b:value}}))` for path `a.b`.
- `saveSettings(next, changeFingerprintActivation)` in the background: unless the command explicitly changes fingerprint activation, `fingerprint.enabled` is taken from the current settings. Applies DNR rules and `chrome.privacy` policies, then writes `storage.local.settings`. On failure — settings and rules are rolled back, `lastError` is set, the error is thrown. On success — `refresh` to all tabs.

---

## 6. Storage

### `chrome.storage.local` (access level `TRUSTED_CONTEXTS`)

| Key | Format | Limits |
|---|---|---|
| `settings` | Object per section 5 | |
| `stats` | `{ sites: { [host]: { counts: {[category]: n}, breakdown: {[category]: {[operation]: n}}, updated: ms } } }` | ≤ 300 hosts (evicted by `updated`), ≤ 20 operations per category, serialized size ≤ ~2 MB (evicts 75), entries older than 30 days dropped on load |

### `chrome.storage.session` (until browser restart)

| Key | Format |
|---|---|
| `paused` | `{ [tabId]: url }` |
| `redirects` | `{ [tabId]: { count, crossHost } }` — last main-document redirect chain |
| `tabStats` | `{ [tabId]: { host, counts } }` — badge counters |
| `workerPolicies` | `{ "tabId:frameId": { documentId, policy } \| { digest, policy } }`, ≤ 1024; `digest` = HMAC(`document:` + URL without fragment) |
| `sharedWorkers` | `{ [HMAC(original|type)]: { url: blobURL, updated } }`, ≤ 512 |
| `warningDismissals` | `{ [tabId]: [{ url, muted, hideUntil }] }`, ≤ 50 per tab |
| `mutedSites` | `string[]` — hosts whose warnings are hidden for the session, ≤ 500 |
| `fingerprintSessionKey` | 64 hex characters (session HMAC key) |
| `egressReports` | `{ [tabId]: { documentId, sourceHost, updated, items: [...] } }`, ≤ 100 records per tab, ≤ 512,000 JSON characters, TTL 30 min |
| `documentState` | `{ cosmetic: [[ "tabId:frameId", { css, documentId } ]], current: [[tabId, documentId]], frames: [[ "tabId:frameId", documentId ]] }`, ≤ 4000 |

Statistics are collected only while `statistics` is on (off by default); when it is off, `stats` left from earlier versions is deleted on start. Statistics (`stats`, `tabStats`) and badge writes are deferred by 1 s and coalesced; `documentState` by 250 ms.

---

## 7. Network rules (declarativeNetRequest)

### 7.1. Dynamic session rules (`buildRules`)

`buildRules(settings, pausedTabIds, localTabIds)` → `{ rules, categories }`. With `settings.enabled = false` the set is empty. Ids are assigned sequentially from 1 in table order; `categories[id]` is the statistics category. Rules replace the previous set entirely (`updateSessionRules`) when the serialization changes.

| Condition | Action | Priority | Rule condition |
|---|---|---|---|
| Paused tabs exist | `allow` | 1000 | `tabIds` |
| `excluded` not empty | `allowAllRequests` | 1000 | `requestDomains: excluded`, `main_frame`, `sub_frame` |
| `ads.enabled && ads.network` | `block` | 10 | `ADS_DOMAINS ∪ ads.domains`, all types except `main_frame` |
| `egress.enabled && egress.blocked` | `block` | 10 | `egress.blocked`, all types except `main_frame` |
| `ads.enabled && ads.telemetry` | `block` | 10 | `TRACKER_DOMAINS`, `script`, `xmlhttprequest`, `ping` |
| `privacy.enabled` | `block` | 10 | `TRACKER_DOMAINS ∪ privacy.domains`, narrow/broad type set |
| `enhanced.enabled && enhanced.trackers` | `block` | 10 | Per active set: `trackers`, plus one rule per `trackerPaths` entry (`urlFilter`, case-sensitive); all types except `main_frame` |
| `network.enabled` + `loopback`/`private`/`ipv6` | `block` | 10 | One rule per `BSNet.patterns.*` fragment, `regexFilter: ^((https?\|wss?)://)([^/@]*@)?<host>(:[0-9]+)?/`, `excludedTabIds: localTabIds` |
| `privacy.enabled && privacy.cleanUrls` | `redirect` (`queryTransform.removeParams: CLEAN_PARAMS`) | 30 | Groups of 6 parameters: `^[^?#]*[?]([^#]*&)?(p1\|…\|p6)(=\|&\|#\|$)`, `isUrlFilterCaseSensitive: true`, `main_frame`, `sub_frame`, `excludedRequestDomains: excluded` |
| `threat.httpsUpgrade` | `upgradeScheme` | 30 | `^http://`, `main_frame`, `excludedRequestDomains: excluded ∪ threat.exceptions` |
| `threat.httpsUpgrade` | `allow` | 40 | `^http://` + local `BSNet.patterns` fragments and dotless names, `main_frame` |
| `privacy.enabled && privacy.fingerprinters` | `block` | 10 | `FINGERPRINTER_DOMAINS`; and one rule per `FINGERPRINTER_PATHS` entry: `requestDomains: FINGERPRINTER_CDNS`, `urlFilter: <path>`, case-sensitive; all types except `main_frame` |
| `privacy.enabled && privacy.unwrapLinks` | `block` | 30 | One case-sensitive rule per `BSUnwrap.filters` entry, `main_frame`, `excludedRequestDomains: excluded` |
| Header changes exist | `modifyHeaders` (dynamic rule) | 50 | All types, `excludedRequestDomains: excluded` |

`block`/`modifyHeaders` rules also carry `excludedInitiatorDomains: excluded ∪ <owning module>.exceptions` (when not empty); header and redirect rules also `excludedRequestDomains` of the same list. With module exceptions the header rule is split into identity (`fingerprint`) and privacy headers.

| Condition | Action | Priority | Condition |
|---|---|---|---|
| A site is in the exceptions of every module whose bundled list is on | `allow` | 4 | `initiatorDomains`, all types except `main_frame` |

### 7.3. Headers and early settings (dynamic rules)

`modifyHeaders` rules are dynamic, so they survive a browser restart. While any tab is paused they move to session rules with `excludedTabIds` (dynamic rules cannot name tabs, and an `allow` rule does not stop a response-header rule). Priority 50 is above the allow rules 4 and 40 and below pause and exclusions at 1000. With exceptions, a top-level navigation is matched by its destination only.

`buildEarlyRules(settings)` appends a `Server-Timing: bs-early` entry to `main_frame`/`sub_frame` responses with the settings the page needs (no domain lists, no session seed). `page.js` reads it synchronously at `document_start` and applies it before the first page script; the authenticated configuration then replaces it. Excepted sites get their own variants. A response-header condition (Chrome 128+) tells whether a CSP header is present: only without one do early settings allow the Worker wrapper.

Modified headers:

| Condition | Header | Operation |
|---|---|---|
| `fingerprint.enabled && groups.navigator` | `user-agent` | `set: values.userAgent` |
| same, `clientHints = true` | `sec-ch-ua`, `-mobile`, `-platform`, `-arch`, `-bitness`, `-platform-version`, `-full-version`, `-full-version-list`, `-wow64`, `-model`, `-form-factors` | `set` |
| same, `clientHints = false` | same headers | `remove` |
| `fingerprint.enabled && groups.languages` | `accept-language` | `set: lang1,lang2;q=0.9,…` (q not below 0.1) |
| `privacy.referer` | `referer` | `remove` |
| `privacy.enabled && privacy.gpc` | `sec-gpc` | `set: 1` |
| `privacy.enabled && privacy.stripIds` | `x-client-data` | `remove` |

Regular expressions are split into fragments so each stays under Chrome's 2 KB compiled-regex limit.

### 7.2. Static rulesets

| Id | File | Enabled when | Statistics category |
|---|---|---|---|
| `easylist` | `rulesets/easylist.json` | `enabled && ads.enabled && ads.network && ads.lists` | `ads` |
| `easyprivacy` | `rulesets/easyprivacy.json` | `enabled && privacy.enabled && privacy.lists` | `ads` |

`enabledRulesets(settings)` returns the id list; the background synchronizes it through `declarativeNetRequest.getEnabledRulesets`/`updateEnabledRulesets`. Inside rulesets: blocks have priority 1 (`$important` — 3), exceptions (`allow`, `allowAllRequests`) priority 2, exception ids ≥ 900000. Session pause and exclusion rules (priority 1000) override static rulesets. Generation — section 13.2.

### 7.3. HTTPS

HTTPS errors remain on the browser error page. The Extension never automatically retries over HTTP or creates an exception after a failure. To use HTTP, explicitly disable HTTPS upgrade or add the host to the threat module exceptions, then navigate again. Browser security restrictions still apply.

Local addresses and dotless names are exempt.

---

## 8. Runtime message protocol

All requests use `chrome.runtime.sendMessage({ type, ... })`. Response: `{ ok: true, ...result }` or `{ ok: false, error: string }`. The sender must satisfy `sender.id === chrome.runtime.id`. Requests run in the `serial` queue after initialization (`ready`).

### 8.1. From content scripts

| `type` | Request fields | Checks | Result / side effects |
|---|---|---|---|
| `page` | — | | `{ settings, active, host, workerPolicy, reasons, selectors, top, sessionSeed, warning, egressAlert }`. `active` = `enabled && !paused && !excluded(tab host)`. `settings` has `enabled: false` for modules whose `exceptions` match the tab host. `reasons` — for `frameId = 0` only. `workerPolicy` — `{known, allowed}` for the sender document (by `documentId` or URL HMAC), else `{known:false, allowed:false}` |
| `stats` | `counts: {[category]: int}`, `breakdown: {[category]: {[op]: int}}`, `host` | `host` is accepted only if it equals the tab host or one of the 4 last hosts recorded by `onCommitted`; otherwise the tab host is used. Categories from `CATEGORIES`, 1…10000; operation keys `^[a-zA-Z0-9_.-]{1,64}$`, excluding `__proto__/constructor/prototype` | `{}`; in-memory update, persisted later |
| `egress` | `entries: Record[]` (≤ 50 used) | Requires `sender.tab`, enabled `enabled` and `egress`, tab neither paused nor excluded, sender host equals tab host, frame `documentId` matches | `{}`; stored in `egressReports`; sensitive submission to another host with `egress.warnings` → `refresh` to the tab |
| `cosmetics` | `selectors: string[]` | Only selectors from `AD_SELECTORS ∪ ads.selectors`, without `{` `}`; module active for the tab | `{}`; `scripting.insertCSS` (`origin: 'USER'`) into `documentIds: [sender.documentId]` or `frameIds`; the document's previous stylesheet is removed with `removeCSS` |
| `warningAction` | `action: 'mute' \| 'snooze'`, `url` | `frameId = 0` only; `pageKey(url) === pageKey(tab.url)`; sender origin matches | `{ warning: { muted, hideUntil } }`; `snooze` = 180,000 ms |
| `sharedWorker` | `original`, `candidate`, `workerType: 'classic' \| 'module'`, `replace?` | `original` — `http(s):` of the sender origin; `candidate` — `blob:` of the same origin | `{ url }` — shared blob URL for `(original, workerType)`; `replace` replaces a stale URL |

### 8.2. Extension pages only (`sender.url` starts with `chrome-extension://<id>/ui/`)

| `type` | Request fields | Result |
|---|---|---|
| `state` | `tabId?: int` | `{ settings, stats, privacyState, networkCounters, egress, error, tab }`; `tab` = `{ id, url, host, paused, excluded, modulesOff, counts, egress } \| null`; `networkCounters` — presence of `declarativeNetRequestFeedback` |
| `patch` | `path: string`, `value` | `{ settings }`. Fingerprint activation changes only for `path === 'fingerprint.enabled'` or `path === 'fingerprint'` with a value containing `enabled` |
| `merge` | `patch: object` | `{ settings }`. Fingerprint activation changes only if `patch.fingerprint.enabled` is present |
| `reset` | `module: string` (object key of `DEFAULTS`) | `{ settings }`; resetting `fingerprint` also resets activation |
| `pause` | `tabId: int`, `value: boolean` | `{ paused }`; `http(s)` tabs only; the pause ends on any address change except a fragment change |
| `exclude` | `tabId: int` | `{ settings }`; the tab host is added to `excluded` (IPv6 not accepted) |
| `clearStats` | — | `{}`; clears `stats` and `tabStats`, `refresh` with `resetStats: true` |
| `clearEgress` | `tabId?: int` | `{}` |
| `blockEgress` | `host: string` | `{ settings }`; the host is added to `egress.blocked` |

### 8.3. Messages to tabs (`chrome.tabs.sendMessage`)

| `type` | Sender | Handling in `content.js` |
|---|---|---|
| `refresh` (`resetStats?: boolean`) | Background | Re-requests `page`, publishes configuration to MAIN, cosmetics, warning |
| `diagnostics` | Extension UI pages only | `{ ok, config: last configuration confirmed by MAIN, disposed, ui: UI element snapshot }` (used by tests) |

### 8.4. Background event handlers

| Event | Handling |
|---|---|
| `runtime.onInstalled` | Writes the current (normalized) settings |
| `tabs.onUpdated` (`url`) | Ends the pause on an address change (except fragment); rebuilds rules when the tab's "local" state changes; `refresh`; badge |
| `tabs.onRemoved` | Drops all per-tab state, rebuilds rules |
| `tabs.onActivated` | Badge |
| `webNavigation.onCommitted` | Frame `documentId`; for `frameId = 0`: per-tab host history (4), redirect chain, `tabStats` reset, `refresh` |
| `webNavigation.onErrorOccurred` | For `ERR_BLOCKED_BY_CLIENT` on a redirect page, the same handling as `onBeforeNavigate` |
| `webNavigation.onBeforeNavigate` (`frameId = 0`) | Link-redirect pages (`privacy.unwrapLinks`): if the address matches a `BSUnwrap.filters` entry, the tab is not paused, the redirect host is not excluded and the switch is on, `tabs.update(tabId, { url: BSUnwrap.target(url) })` (once per tab and address within 5 s) |
| `webRequest.onBeforeRedirect` (`main_frame`) | Redirect chain (`count`, `crossHost`, 30 s window) |
| `webRequest.onHeadersReceived` (`main_frame`, `sub_frame`, 2xx) | `workerPolicy(headers, url)` → `workerPolicies`; `refresh` to the frame |
| `declarativeNetRequest.onRuleMatchedDebug` (with `declarativeNetRequestFeedback` only) | Statistics: session rules by `categories[ruleId]` and action type (`request.blocked`, `request.headers`, `request.cleaned`, `request.upgraded`); static rules — `list.<rulesetId>`, exceptions (id ≥ 900000) are not counted |

### 8.5. Initialization (`ready`)

1. `storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })` (errors ignored).
2. Read `local` and `session`, list tabs; restore `documentState`.
3. `loadSettings`, bound statistics, drop state of closed tabs.
4. Import the session HMAC key (from `session` or a new random one).
5. Convert legacy `workerPolicies`, apply DNR rules and `chrome.privacy`.
6. On error: `lastError`, create the HMAC key if missing, apply rules for the settings loaded so far (defaults at worst).

---

## 9. Private channel isolated ↔ MAIN

Implementation: `src/channel.js` ≡ `src/channel-main.js` (byte-identical, enforced by `tools/check.mjs`), global `BSChannel = { signer, receiver, mac }`.

### 9.1. Cryptography

- `mac(keyBytes, text)` — HMAC-SHA-256 (RFC 2104) over an internal synchronous SHA-256 (works on HTTP pages without `crypto.subtle`); 64 hex characters.
- `signer(hexKey, scope = 'config')` → `value => string`: packet `JSON.stringify({ seq, payload, mac })`, `payload = JSON.stringify(value)`, `seq` — increasing counter, `mac = HMAC(key, scope + "\n" + seq + "\n" + payload)`.
- `receiver(hexKey, scope = 'config')` → `text => value | null`: rejects non-strings, length > 3 MiB, `seq ≤ last accepted`, wrong MAC length, MAC mismatch (constant-time comparison); on success `JSON.parse(payload)`.
- The key is 32 random bytes (`crypto.getRandomValues`) generated by the isolated script per document.

### 9.2. Handshake

1. isolated: `window.dispatchEvent(new CustomEvent('__bs_bootstrap', { detail: hexKey }))` — synchronous.
2. MAIN (`page.js`): a capture listener with `{ once: true }` calls `stopImmediatePropagation()` and creates `receiver(key, 'config')`, `receiver(key, 'port')`, `signer(key, 'request')`.
3. isolated: `window.postMessage({ type: '__bs_port', packet: signer(key, 'port')({ kind: 'port' }) }, '*', [port2])`.
4. MAIN: accepts only `isTrusted`, `source === window`, a valid `port`-scope packet and exactly one port; stops the event and removes the listener.

### 9.3. Messages

| Direction | Scope | Message |
|---|---|---|
| isolated → MAIN | `config` | `{ active, host, settings, sessionSeed, workerPolicy, version }`; `settings` is a subset: `focus`, `fingerprint`, `network`, `device`, `ads: {enabled, popups}`, `privacy: {enabled, gpc}`, `egress: {enabled}` |
| isolated → MAIN | `config` | `{ kind: 'workerReply', id, url?, error? }` |
| MAIN → isolated | `request` | `{ kind: 'applied', version }` — configuration applied |
| MAIN → isolated | `request` | `{ kind: 'stats', entries: [{ category, operation, count }] }` (≤ 200, every 200 ms) |
| MAIN → isolated | `request` | `{ kind: 'egress', entries: Record[] }` (≤ 50, every 100 ms) |
| MAIN → isolated | `request` | `{ kind: 'workerRequest', id, original, candidate, workerType, replace? }` |
| MAIN → isolated | `request` | `{ kind: 'blur' }` — window lost focus (clears the copy-helper selection) |

The isolated script buffers statistics for 500 ms and forwards them to the background as a `stats` message.

---

## 10. Module APIs

Notation: `→` return value; `!` throws.

### 10.1. `src/core.mjs`

| Export | Description |
|---|---|
| `EVENTS`, `STRICT_EVENTS` | Focus-module event lists |
| `ADS_DOMAINS`, `TRACKER_DOMAINS`, `AD_SELECTORS` | Built-in lists |
| `THREAT_HOSTS`, `WEAK_SUFFIXES`, `STACKED_TAILS` | Threat-heuristic data |
| `CATEGORIES` | `['focus','fingerprint','network','device','ads','headers']` |
| `PRESETS` | Device profiles `desktop`, `laptop`, `mobile` |
| `BROWSER_PRESETS` | Browser profiles (`BSBrowser.presets`) |
| `DEFAULTS` | Default settings |
| `RESOURCE_TYPES` | DNR resource types |
| `CLEAN_PARAMS` | 33 tracking parameters |
| `RULESETS` | `{ [rulesetId]: settings => boolean }` |
| `Egress`, `BrowserIdentity` | References to `BSEgress`, `BSBrowser` |
| `clone(value)` → copy | `structuredClone` |
| `merge(base, patch)` → object | Strict merge; `!` unknown key, non-object |
| `normalizeDomains(list)` → `string[]` | See 5.1; `!` `Invalid domain` |
| `matchesHost(host, domains)` → boolean | Host or subdomain match |
| `validate(settings)` → settings | Type and range checks, normalization of domain lists and versions; `!` field path |
| `patchSettings(current, path, value)` → settings | `validate(merge(...))` |
| `loadSettings(raw)` → settings | See 5.2; never throws |
| `localKind(host)` → `'loopback' \| 'private' \| 'ipv6' \| null` | `BSNet.localKind` |
| `enabledRulesets(settings)` → `string[]` | Static rulesets to enable |
| `buildRules(settings, paused?, localTabs?)` → `{ rules, categories }` | See 7.1 |
| `threatReasons(url, threatSettings, redirected?)` → `string[]` | See 4.7; `!` invalid URL |

### 10.2. `src/net-kind.js` → `globalThis.BSNet`

| Member | Description |
|---|---|
| `localKind(host)` | See 4.3. Accepts a canonical host name (IPv6 with or without brackets) |
| `patterns.loopback/private/ipv6` | Arrays of host regex fragments for DNR |

### 10.3. `src/browser-identity.js` → `globalThis.BSBrowser`

| Member | Description |
|---|---|
| `families` | `['chrome','edge','firefox','safari','custom']` |
| `systems` | `{ windows, mac, android, linux, custom }`: `token`, `platform`, `uaPlatform`, `platformVersion`, `architecture`, `mobile` |
| `presets` | `chrome-windows`, `edge-windows`, `firefox-windows`, `safari-mac`, `chrome-mac`, `chrome-android`: `{ label, ...create(...) }`; versions follow the real engine: Chrome/Edge = `N.0.0.0`, Firefox = `N+2.0`, Safari = `26 + ⌊(N − 140)/13⌋.0` (`18.1` when N < 140), where N is the Chromium major version from `navigator.userAgent` (≥ 131) |
| `version(value)` → string | Normalizes a version to 4 parts; `!` `browserVersion` |
| `osName(value)` → string | Validates an OS name; `!` `customOSName` |
| `create({ family, version, os, customOSName, engineVersion, userAgent, brand, clientHints })` → profile | Fields: `browserFamily, browserOS, customOSName, browserVersion, engineVersion, browserBrand, clientHints, userAgent, platform, navVendor, uaPlatform, mobile, architecture, bitness, platformVersion, uaModel`; `!` Safari outside macOS, empty UA for `custom` |
| `identify(userAgent)` → profile | Detects family, version and OS from a UA string |
| `hints(values, full?)` → `[{brand, version}] \| null` | Client Hints brand list (`Chromium`, brand, `Not_A Brand`); `null` when `clientHints = false` |

### 10.4. `src/fingerprint-tools.js` → `globalThis.BSFingerprint`

`BSFingerprint = { create, ...create() }`; `create()` is a self-contained factory (its source is embedded into workers).

| Member | Signature | Description |
|---|---|---|
| `mask` | `(callback, original = callback, name = original.name, length = original.length)` → Proxy | Wrapper with the original `name`/`length`; registered for native `toString` |
| `register` | `(proxy, original, name?)` → proxy | Registers any Proxy: text comes from `original` or is synthesized from `name` |
| `protectToString` | `(scope)` | One-time replacement of `scope.Function.prototype.toString` |
| `wrapConstructor` | `(scope, name, construct(target, args, newTarget))` → Proxy | Replaces a global constructor preserving property attributes, `prototype.constructor` and `toString` |
| `hash` | `(text)` → uint32 | FNV-1a |
| `seed` | `(fp, host, pageSeed, index, sessionSeed)` → uint32 | See 4.2 |
| `noise` | `(data: Uint8ClampedArray, level, seed)` | In-place Canvas noise |
| `gpu` | `(fp, seed)` → `[vendor, renderer]` | See 4.2 |
| `globalPrivacyControl` | `(scope, wanted: () => boolean)` → `sync()` | Adds/removes `globalPrivacyControl`; restores a native property if one exists |
| `offscreen` | `(scope, enabled, fp, nextSeed, report, patch)` | OffscreenCanvas |
| `navigatorIdentity` | `(scope, enabled, values, report, patch, getter)` | `navigator.*` and `NavigatorUAData` |
| `fontPolicy` | `(scope, enabled, values, report, patch)` → `update()` | Font restriction; `update()` removes/reapplies inline overrides when the list changes |
| `timezone` | `(scope, enabled, localeEnabled, values, patch, report)` → `{ offset(date) }` | Time zone and locale |
| `devices` | `(scope, restricted, report, patch, getter)` → `{ failedRequest(), update() }` | Permissions, IDB requests |
| `coverage` | `(scope, enabled, values, patch, getter, report)` | Battery, touch, colorDepth, orientation, connection, voices, audio |

`patch`/`getter` are `method(object, key, handler, enabled?)` and `getter(object, key, enabled, replacement, category?)` from the calling realm (`page.js` or `worker-runtime.js`):

- `method` replaces a method property with an accessor; `handler(original, args)` runs with the original call's `this`; an assignment is kept and returned on read (except in `device.lockdown` mode).
- `getter` replaces an accessor (looked up along the prototype chain, installed on the given object); when `enabled()` it calls the original getter (preserving `Illegal invocation` errors), records statistics and returns `replacement()`.

### 10.5. `src/page.js` (MAIN world)

Self-invoking module with no exports. Internal functions:

| Function | Description |
|---|---|
| `sendBridge(value)` | Signed message to the isolated script |
| `report(category, operation, count = 1)` | Statistics aggregation, sent every 200 ms |
| `describeEgress(input, body, kind, method)` / `noteEgress(record)` / `flushEgress()` | Outgoing-data report |
| `method(...)`, `getter(...)` | See 10.4 |
| `protectIdentity(realm)` | Applies spoofing to the window and to same-origin iframes on `contentWindow`/`contentDocument` access |
| `mediaMatch(query)` → boolean \| null | Evaluates a media query against the profile; `null` — native handling |
| `blockedURL(raw)` → boolean | Denies access to a local address (`network` module; the page itself not local) |
| `applyPacket(event)` | Receives configuration and `workerReply` |
| `acceptPort(event)` | Port handshake (9.2) |

Network and submission hooks: `fetch`, `XMLHttpRequest.prototype.open/send`, `Navigator.prototype.sendBeacon`, `HTMLFormElement.prototype.submit`, the `submit` event, `WebSocket` and `EventSource` constructors, `WebSocket.prototype.send`, the `HTMLImageElement.prototype.src` setter, `window.open`.

### 10.6. `src/content.js` (isolated world)

| Function | Description |
|---|---|
| `send(message)` → Promise | `runtime.sendMessage`; on "Extension context invalidated" → `disconnect()` |
| `refresh()` | Requests `page`, publishes configuration, cosmetics, warning |
| `publishConfig()` | Signed configuration to MAIN |
| `acceptStat(entry)` / `flush()` | Statistics buffer (500 ms, and on `pagehide`) |
| `applyCosmetics()` | Validates selectors (`querySelector` on a fragment) and sends `cosmetics` |
| `renderWarning()` / `hideWarning(action)` | Warning banner in a closed ShadowRoot (`z-index` 2147483647), "hide for 3 min" and "hide for this address" buttons |
| `drawOutline()`, `copySelection()`, `showToast(key)` | Copy helper (`navigator.clipboard.writeText`, fallback `execCommand('copy')`) |
| `disconnect()` | Stops after the extension is updated/removed, shows `extensionUpdated` |
| `uiSnapshot()` | UI element snapshot for `diagnostics` |

### 10.7. `src/egress.js` → `globalThis.BSEgress`

| Member | Description |
|---|---|
| `categories` | `['email','phone','card','password','other']` |
| `fieldName(value)` → string \| null | Valid field name: `^[A-Za-z_][A-Za-z0-9_.[\]-]{0,63}$` |
| `classify(name)` → `string[]` | Categories by field name (`email`, `phone`, `card`, `password` patterns) |
| `describe(raw, body, base, initiator?, kind?, method?)` → Record \| null | Request metadata: host (`http`/`https`/`ws`/`wss`), body field names (JSON or `a=b&…` string ≤ 64 KiB, `FormData`, `URLSearchParams`), size (string, `Blob`, `ArrayBuffer`, view), query parameter names for `GET`/`HEAD`/`SEND` |
| `form(form, base, initiator)` → Record \| null | Form metadata (≤ 256 elements, `password`/`email`/`tel` input types) |
| `normalize(record)` → Record \| null | Validates and cleans a record coming from the page |
| `data(object, key)` | Reads a data property only, never invoking getters |

### 10.8. `src/egress-store.mjs`

| Export | Description |
|---|---|
| `pruneEgress(store, now?)` → store | Normalization, 30 min TTL, ≤ 100 records per tab, ≤ 512,000 characters |
| `recordEgress(store, tabId, documentId, sourceHost, entry, now?)` → Record \| null | Adds or aggregates (`count`, `size`) by `(host, fields, categories, kind, method, initiator, sourceHost)` |
| `egressView(store, tabId?, now?)` → Record[] | Records of one or all tabs, newest first |
| `sensitiveDestination(record, sourceHost, trusted?)` → boolean | `password`/`card` category and the destination is neither the source host, its subdomains nor a trusted host |

### 10.9. `src/warning-state.mjs`

| Export | Description |
|---|---|
| `pageKey(raw)` → string | `http(s)` URL without fragment, or `''` |
| `warningPolicy(store, tabId, url, now?)` → `{ muted, hideUntil }` | Warning dismissal state |
| `dismissWarning(store, tabId, url, action, now?)` → new store | `mute` — for this address until the tab session ends; `snooze` — 180 s; ≤ 50 entries; `!` invalid arguments |

### 10.10. `src/worker-policy.mjs`

`workerPolicy(headers, url)` → `{ known: true, allowed }`. `allowed = true` if every `Content-Security-Policy` of the response allows `blob:` in `worker-src` (fallback `child-src` → `script-src` → `default-src`), allows importing the original script (`'self'`, `*` or the origin in `script-src`/`default-src`), allows same-origin `connect-src`, does not require Trusted Types and does not use `'strict-dynamic'`.

### 10.11. `src/i18n.js`

`globalThis.BSLang(language, key)` → `ru`/`en`/`uk` string; falls back to Russian, then to the key itself.

### 10.12. `ui/common.mjs`

| Export | Description |
|---|---|
| `api(message)` → Promise | `runtime.sendMessage`; `!` on `ok: false` |
| `el(tag, attributes?, children?)` → Element | Element factory: `text` → `textContent`, `on*` → listener, known properties → property, otherwise attribute |
| `get(object, path)` | Value at path `a.b.c` |
| `modules` | Module order in the UI |
| `sum(counts)` → number | Sum of counters |
| `expireSavedStatus(node)` | Clears the "saved" status after 4 s |

---

### 10.13. `src/unwrap.js` → `globalThis.BSUnwrap`

| Member | Description |
|---|---|
| `target(url)` → string \| null | Destination of a known redirect page (follows up to three nested redirects); `null` if the address is not a redirect page or carries no absolute `http(s)` destination |
| `filters` | Case-sensitive DNR regex filters, one per redirect service, matching only addresses that carry an absolute `http(s)` destination |
| `hosts` | Names of the supported services |

## 11. Workers

### 11.1. Start-up (`src/worker-launcher.js`, `BSWorkerLauncher(readConfig, requestShared, report)`)

Returns `{ update(), reply(value), close() }`. The `Worker` and `SharedWorker` constructors are replaced via `wrapConstructor`.

Spoofing conditions (`eligible`):

1. At least one feature is needed: `fingerprint.groups.workers`, `device` restrictions (indexedDB, cache, media, geolocation) or `privacy.gpc`.
2. `workerPolicy.known && workerPolicy.allowed`, and the page has no `<meta http-equiv="Content-Security-Policy">`.
3. URL as a string or `URL`, same origin; `http(s)` (also `blob:` for Worker); `credentials` absent or `same-origin`; `type` — `classic`/`module`.

Otherwise the worker is created natively. When spoofed, a blob URL with `(bootstrap)(createTools, installWorkerRuntime, original, type, shared)` is created; for SharedWorker the URL is agreed across tabs through the background `sharedWorker` message.

### 11.2. Control-port protocol

| Direction | Message |
|---|---|
| page → worker | `{ kind: 'bs.worker.start', config }` + control port (first message) |
| page → worker | `{ kind: 'config', config }` — update |
| page → worker | `{ kind: 'detach' }` — client disconnect |
| worker → page | `{ kind: 'stats', entries: { "category:operation": n } }` (every 300 ms) |
| SharedWorker → page | `{ kind: 'ready' }`, `{ kind: 'nativeRequired' }`, `{ kind: 'failed', message }` |

Application messages sent before the original script loads are buffered and delivered afterwards.

### 11.3. Loading the original script

The bootstrap performs `fetch(original, { credentials: 'same-origin', redirect: 'error' })` and inspects the response. If it is not `ok`, carries its own `Content-Security-Policy`, or the request fails, the original code runs natively (Dedicated: nested `Worker` with message forwarding; Shared: `nativeRequired`, the page creates a regular SharedWorker). Otherwise — `importScripts(original)` or `import(original)`.

### 11.4. Worker realm (`src/worker-runtime.js`, `installWorkerRuntime(tools, readConfig, report, originalURL)`)

Applies in `WorkerGlobalScope`: `protectToString`, `navigatorIdentity`, `coverage`, `fontPolicy`, WebGL, OffscreenCanvas, `timezone`, `devices`, IndexedDB/Cache, GPC. Restores original-script URL semantics: `importScripts`, `fetch`, `Request`, `XMLHttpRequest.open`, nested `Worker` resolve relative URLs against `originalURL`; `WorkerLocation` returns `originalURL` fields. Returns `update()`.

For a SharedWorker with several clients, spoofing applies only if every client is active, on the same host and with identical `fingerprint`/`device` settings (and the same `pageSeed` in `page` mode); otherwise native values are returned.

---

## 12. Outgoing-data report

### 12.1. Sources

`fetch`, `XMLHttpRequest.send`, `navigator.sendBeacon`, `HTMLFormElement.submit` and the `submit` event (unless cancelled), the `WebSocket` constructor and `WebSocket.prototype.send`, the `EventSource` constructor, the `HTMLImageElement.src` setter (only addresses with named parameters).

### 12.2. Record format

| Field | Type | Description |
|---|---|---|
| `host` | string | Destination host |
| `fields` | string[] | Field names (≤ 32) |
| `categories` | string[] | `email`, `phone`, `card`, `password`, `other` |
| `fieldCount` | number | |
| `size` | number \| null | Bytes (≤ 10⁸) or unknown |
| `kind` | string | `fetch`, `xhr`, `beacon`, `form`, `worker`, `websocket`, `eventsource`, `image` |
| `method` | string | `GET`, `POST`, `SEND`, … |
| `initiator` | string \| null | Host of a synchronously running `document.currentScript` |
| `truncated` | boolean | Data truncated |
| `sourceHost`, `count`, `updated`, `tabId` | | Added by the store |

Field values, URL paths, parameter values, file and stream contents are never stored. `Request` and `ReadableStream` bodies are not read; `RequestInit` getters are not invoked again.

### 12.3. Warning

With `egress.warnings`, a submission containing `password`/`card` to a host other than the source host, its subdomains and `egress.trusted` shows a banner on the page. The "Block host" button in the report adds the host to `egress.blocked` (future requests, all types except `main_frame`).

---

## 13. Tools and tests

### 13.1. `tools/`

| File | Purpose |
|---|---|
| `build.mjs` | Recreates `dist/browser-security/`, copies `manifest.json` (without `declarativeNetRequestFeedback`), documentation, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `src/`, `ui/`, `assets/`, `rulesets/`; writes a ZIP (stored, CRC-32) |
| `verify-package.mjs` | Checks contents, CRC, byte-for-byte match with sources and the release manifest |
| `check.mjs` | See section 1 |
| `lists.mjs` | Filter-list converter (13.2) |
| `popup-preview.mjs` | Popup screenshots at several sizes, themes and languages, layout report in `test-results/` |
| `icons.mjs` | PNG icon generation |

### 13.2. List converter (`tools/lists.mjs`)

```powershell
node tools/lists.mjs
```

Input: `vendor/lists/easylist.txt`, `vendor/lists/easyprivacy.txt` (when missing — built-in `ADS_DOMAINS`/`TRACKER_DOMAINS`). Output: `rulesets/<id>.json`, `rulesets/lists-meta.json` (`source`, `version`, `rules`, `filters`, `skipped`).

Exports:

| Member | Description |
|---|---|
| `parseFilter(line)` → Filter \| null | Accepts only `\|\|host^` and `@@\|\|host^` with options `third-party`/`3p`, `first-party`/`1p`, resource types (`script`, `image`, `stylesheet`/`css`, `xmlhttprequest`/`xhr`, `subdocument`/`frame`, `ping`/`beacon`, `media`, `font`, `object`, `websocket`, `other`, `~` negations), `all`, `domain=`/`from=` (with `~`), `important`, `document` (exceptions only). Host with a dot, no wildcards. Any other option or form → `null` |
| `convert(text)` → `{ rules, accepted, skipped }` | Groups hosts by `(action, priority, condition)`, 2000 domains per rule; `main_frame` excluded for blocks |
| `LIST_ALLOW_ID` | 900000 |

### 13.3. Tests

| File | Coverage |
|---|---|
| `tests/core.test.mjs` | Settings, migration, DNR rules, local addresses, threat heuristics, new features |
| `tests/background.test.mjs` | Background with mocked `chrome.*`: queue, sender rights, pause, statistics, policies, rulesets, HTTPS failure safety |
| `tests/browser-identity.test.mjs` | Browser profiles and migration |
| `tests/channel.test.mjs` | HMAC (RFC 4231), tamper and replay protection |
| `tests/audit.test.mjs` | Canvas noise, `mask`, time zone, outgoing-data report |
| `tests/lists.test.mjs` | List converter |
| `tests/session-fingerprint.test.mjs`, `warning-state.test.mjs`, `worker-policy.test.mjs` | Corresponding modules |
| `tests/browser.mjs`, `tests/audit-browser.mjs`, `tests/window-geometry.mjs` | Chromium (Playwright) with the extension loaded, local HTTP server, `.test` domains, temporary profile |
| `tests/pixelscan.mjs`, `tests/youproxy.mjs` | Manual checks against external sites, not part of CI |

---

## 14. Limitations

- Early settings (section 7.3) do not reach documents served by a site's own Service Worker, or documents without a network response (`about:blank`, `srcdoc`, `blob:`, `data:`) unless protected through the parent page: the earliest calls there run natively. Reload pages that were already open when protection was switched on or changed.
- In a third-party frame nested inside another frame on an excepted site, early settings may apply until the configuration arrives and turns them off.
- In "session" mode, a page that reads Canvas/WebGL before the configuration arrives gets a per-page value instead of a per-session one.
- On pages with a CSP header (and in Chrome before 128) a Worker created before the full configuration arrives is not spoofed; the popup lists it as "created before settings arrived on a page with CSP".
- Early settings travel in a `Server-Timing` header; the entry is hidden from the Performance API, but a purpose-built script may still obtain it.
- MAIN-world spoofing is observable: changed property descriptors, timing, mismatch with CSS layout (`clientWidth`, `@media` in stylesheets and `ResizeObserver` report the real window). The extension does not guarantee passing anti-bot checks and does not hide automation.
- Canvas noise differs between reads; this is detectable by reading twice; averaging many reads weakens the noise.
- Font restriction changes the font family of measured elements, including the site's web fonts if they are not in the allowed list.
- Workers: a site's Service Worker, workers created before protection was enabled, workers under an incompatible CSP, cross-origin workers and a SharedWorker whose tabs need different values (for example "per page" mode) are not spoofed. Except for the first case, the popup lists them as "Not protected on this page". Nested same-origin Workers are protected.
- Storage restrictions do not delete data or close already open IndexedDB connections. References to native functions captured earlier bypass interception.
- Local network: the extension learns that a host name points to a local address only from the answer (`webRequest.onResponseStarted`, `ip`). The first request gets through; the name is then blocked until the session ends (`network.names`). Before that, the browser itself stops such requests (Local Network Access, Chrome 142+) unless the site was allowed to access the local network. Verified with the receiving server's log in Chromium 159.
- Filter lists: only host filters are converted; EasyList cosmetic and path rules are not used.
- HTTPS errors remain on the browser error page. The Extension never automatically retries over HTTP or creates an exception after a failure. To use HTTP, explicitly disable HTTPS upgrade or add the host to the threat module exceptions, then navigate again. Browser security restrictions still apply.
- Network counters are available in the development build only (`declarativeNetRequestFeedback`).
- The outgoing-data report records attempts, not delivery; classification is by field names.
- Logins and payments: EasyPrivacy blocks most anti-fraud services (ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon) and the fingerprinting switch blocks FingerprintJS, which some banks and shops use for fraud prevention. Logging in or paying on such sites may fail until the tab is paused or the site is excluded.
- Threat heuristics analyse the address only, without reputation databases, certificates or content.

---

## 15. Version history

Detailed per-version notes are maintained in Russian in [README-RU.md, section 15](README-RU.md#15-история-версий). Summary of changes after 2.0.0:

- 3.0.1: nested same-origin Workers are protected; the popup lists contexts left unprotected; `network.names` blocks names that turned out local; real TLS tests; `BS_BROWSER` runs the browser tests in an installed Chrome or Yandex Browser.
- 3.0.1: spoofing and restrictions apply to the first page script (section 7.3); request header rules are dynamic and work right after a browser restart; fixed the real User-Agent being sent when leaving an excepted site and on local HTTP pages with HTTPS upgrade on.
- 3.0.1: HTTPS failures no longer retry over plaintext HTTP or create automatic host exceptions. Explicit module exceptions remain available.

- 3.0.0: Set 1 extended from live runs on the home pages of 40 large regional sites (no sign-in): the set alone blocked 88% of requests to known trackers, together with Privacy and Ads & popups 99.9%; no fonts, styles or page content were blocked, only some sites' own ad code fails. Per-site module exceptions: every module except WebRTC has its own list of sites where only it is off (for example, allow IndexedDB on one site without losing the rest of the protection); the popup marks such modules. the "Enhanced protection" module (off by default): rule sets with neutral names; blocking of regional counters and ad networks; a warning bar on sites whose services must store user data and hand it to the authorities; own warning and never-warn lists and text; "With VPN" mode (strict WebRTC, no prediction). All warnings now use one bar at the top of the page with "Don't show on this site (session)" and "Close". Protection statistics are off by default; switching them off deletes them (statistics collected by earlier versions are deleted on update; collection can be switched on in the settings). Security policy 1.10.

- 2.1.0: new switchable protections: opening links of redirect pages (Google, Facebook, Messenger, Instagram, VK, YouTube, Steam) directly at their destination; removal of the X-Client-Data header; blocking of fingerprinting services (FingerprintJS hosts and CDN builds of FingerprintJS, ClientJS, ThumbmarkJS); the "Hardware" fingerprint group (WebGPU adapter, keyboard layout, multi-screen details, storage quota, JS memory limit); switching off the browser's advertising features (Topics, Protected Audience, ad measurement); clipboard protection. Security policy 1.8.

- 2.0.1: the outgoing-data report applies the limit of 32 names per transmission to every source and always marks overflowing records as incomplete; WebSocket connection query names are recorded only when the connection opens; security policy 1.6.

- Focus protection suppresses element focus events only on window switches; in-page focus and `element.focus()` work.
- Wrappers render native `toString` text; wrapped constructors keep `prototype.constructor`.
- Settings migration resets only invalid values.
- UA version follows the real engine; the WebGL profile matches the claimed OS.
- Local-network blocking covers `0.0.0.0/8`, `[::]`, `100.64/10`; shared `src/net-kind.js`.
- Outgoing-data report covers WebSocket, EventSource and tracking pixels.
- Service worker: batched statistics, serialized worker policies, state surviving suspension, degraded start, validated statistics host.
- New: link cleaning, HTTPS upgrade with fallback, bundled EasyList/EasyPrivacy, Global Privacy Control.
- UI: compact action popup, card-based outgoing-data report.
- License changed to GNU GPL v3.

---

## License

Browser Security Shield is licensed under the GNU General Public License version 3 ([LICENSE](LICENSE)). Third-party components and their licenses are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
