# Browser Security Shield

Расширение Chrome/Edge (Manifest V3, Chromium ≥ 120) для защиты приватности: подавление сигналов фокуса, подмена цифрового отпечатка, ограничение доступа к локальной сети и устройствам, фильтрация рекламы и трекеров, очистка ссылок, HTTPS-апгрейд, Global Privacy Control, отчёт об исходящих данных, предупреждения о подозрительных адресах.

- Версия: 3.0.1
- Создатель: Vikentii Pachovskii
- Репозиторий: https://github.com/ppvikentiy/browser-security
- Лицензия: GNU GPL v3 ([LICENSE](LICENSE)); сторонние компоненты — [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- Политика данных и модель угроз: [SECURITY.md](SECURITY.md)
- English: [README.md](README.md)

## Содержание

1. [Установка и сборка](#1-установка-и-сборка)
2. [Состав пакета и разрешения](#2-состав-пакета-и-разрешения)
3. [Архитектура](#3-архитектура)
4. [Модули](#4-модули)
5. [Модель настроек](#5-модель-настроек)
6. [Хранилище](#6-хранилище)
7. [Сетевые правила (declarativeNetRequest)](#7-сетевые-правила-declarativenetrequest)
8. [Протокол сообщений runtime](#8-протокол-сообщений-runtime)
9. [Приватный канал isolated ↔ MAIN](#9-приватный-канал-isolated--main)
10. [API модулей](#10-api-модулей)
11. [Воркеры](#11-воркеры)
12. [Отчёт об исходящих данных](#12-отчёт-об-исходящих-данных)
13. [Инструменты и тесты](#13-инструменты-и-тесты)
14. [Ограничения](#14-ограничения)
15. [История версий](#15-история-версий)

---

## 1. Установка и сборка

### Установка распакованного расширения

1. `chrome://extensions` или `edge://extensions` → включить режим разработчика.
2. «Загрузить распакованное расширение» → корень репозитория или `dist/browser-security`.
3. Перезагрузить открытые вкладки (контент-скрипты внедряются только в новые документы).

Расширение не работает на служебных страницах браузера (`chrome://`, магазины расширений) и на схемах, отличных от `http:`/`https:`.

### Окружение разработки

```powershell
npm ci
$env:PLAYWRIGHT_BROWSERS_PATH = Join-Path (Get-Location) 'node_modules\.cache\browsers'
npx playwright install chromium
npm run ci
```

| Скрипт | Команда | Назначение |
|---|---|---|
| `check` | `node tools/check.mjs` | Пути манифеста, синтаксис JS, идентичность `channel.js`/`channel-main.js`, валидность статических наборов правил |
| `test` | `node --test tests/*.test.mjs` | Юнит-тесты (Node, без браузера) |
| `build` | `node tools/build.mjs` | `dist/browser-security/` и `dist/browser-security-<version>.zip` |
| `verify:package` | `node tools/verify-package.mjs` | Состав, CRC и побайтовое совпадение пакета с исходниками |
| `test:browser` | `node tests/browser.mjs [--package]` | Браузерные сценарии с настоящим расширением |
| `test:geometry` | `node tests/window-geometry.mjs [--package]` | Геометрия окна и медиазапросы |
| `test:audit` | `node tests/audit-browser.mjs [--package]` | Сценарии технического аудита |
| `ci` | всё перечисленное, браузерные — на собранном пакете | Полная проверка |

Сборка не загружает код из сети. Пакет содержит только файлы времени выполнения, документацию и лицензии; `node_modules`, тесты и профили браузера в него не входят. В релизном `manifest.json` удаляется разрешение `declarativeNetRequestFeedback`.

---

## 2. Состав пакета и разрешения

### Точки входа (`manifest.json`)

| Компонент | Файл(ы) | Контекст |
|---|---|---|
| Service worker | `src/background.mjs` (ES-модуль) | Фон расширения |
| Контент-скрипты MAIN world | `channel-main.js`, `browser-identity.js`, `fingerprint-tools.js`, `worker-runtime.js`, `worker-launcher.js`, `egress.js`, `net-kind.js`, `page.js` | `document_start`, `all_frames`, `match_origin_as_fallback`, мир страницы |
| Контент-скрипты isolated world | `channel.js`, `i18n.js`, `unwrap.js`, `content.js` | `document_start`, `all_frames`, `match_origin_as_fallback` |
| Всплывающее окно | `ui/popup.html` → `ui/popup.mjs` | Страница расширения |
| Настройки (включая раздел «О нас») | `ui/options.html` → `ui/options.mjs` | Страница расширения |
| Просмотр документов | `ui/document.html?file=<имя>` → `ui/document.mjs` | Страница расширения; показывает входящие в пакет `LICENSE`, `SECURITY.md`, `THIRD-PARTY-NOTICES.md`, `README*.md` как текст (закрытый список) |
| Статические правила | `rulesets/easylist.json`, `rulesets/easyprivacy.json` | `declarative_net_request.rule_resources`, по умолчанию выключены |

Порядок файлов MAIN world значим: `page.js` использует глобальные объекты, созданные предыдущими файлами (`BSChannel`, `BSBrowser`, `BSFingerprint`, `BSWorkerRuntime`, `BSWorkerLauncher`, `BSEgress`, `BSNet`), и удаляет их из `globalThis` после инициализации.

### Разрешения

| Разрешение | Использование |
|---|---|
| `storage` | `chrome.storage.local` (настройки, статистика), `chrome.storage.session` (состояние сеанса) |
| `tabs` | URL вкладки для определения сайта, паузы, исключений; `tabs.sendMessage`, `tabs.update` (раскрытие ссылок) |
| `scripting` | `scripting.insertCSS`/`removeCSS` для косметической фильтрации |
| `declarativeNetRequest` | Динамические сессионные правила и статические наборы |
| `declarativeNetRequestFeedback` | Только dev-сборка: `onRuleMatchedDebug` для счётчиков сетевых срабатываний |
| `privacy` | `webRTCIPHandlingPolicy`, `hyperlinkAuditingEnabled`, `networkPredictionEnabled` |
| `webNavigation` | `onCommitted` (идентификаторы документов, история хостов вкладки), `onErrorOccurred` (раскрытие ссылок) |
| `webRequest` | `onBeforeRedirect` (цепочки редиректов), `onHeadersReceived` (CSP для запуска воркеров) |
| `clipboardWrite` | Помощник копирования |
| `host_permissions: http://*/*, https://*/*` | Внедрение контент-скриптов, перенаправления DNR |

---

## 3. Архитектура

```
                    chrome.storage.local / session
                                ▲
                                │
┌───────────────┐  runtime    ┌─┴────────────────────┐   declarativeNetRequest
│ ui/popup.mjs  │────────────▶│  src/background.mjs  │──────────────────────────▶ сеть
│ ui/options.mjs│◀────────────│  (service worker)    │   chrome.privacy
└───────────────┘  ответы     └─┬──────────▲─────────┘
                                │ refresh  │ page / stats / egress / cosmetics /
                                ▼          │ warningAction / sharedWorker
                  ┌─────────────────────────────────┐
                  │ isolated world: src/content.js   │  UI на странице (closed ShadowRoot)
                  └──────────────┬──────────────────┘
                                 │ приватный MessagePort, HMAC-SHA-256
                  ┌──────────────▼──────────────────┐
                  │ MAIN world: src/page.js + tools  │  перехват API страницы
                  └──────────────┬──────────────────┘
                                 │ MessagePort bs.worker.start
                  ┌──────────────▼──────────────────┐
                  │ blob-bootstrap воркера            │  worker-runtime.js
                  └─────────────────────────────────┘
```

Принципы:

- **Единственный владелец состояния** — service worker. UI и контент-скрипты не пишут в хранилище напрямую. `chrome.storage.local` ограничен `TRUSTED_CONTEXTS`.
- **Последовательная очередь.** Все сообщения и большинство событий фона выполняются через `serial(fn)`: изменения настроек, правил DNR и хранилища не пересекаются. Вне очереди работает только счётчик `onRuleMatchedDebug` (синхронная запись в память).
- **MAIN world без привилегий.** Скрипты в мире страницы не имеют доступа к API расширения. Конфигурация приходит от isolated-скрипта по приватному `MessagePort` с HMAC-подписью и защитой от повтора.
- **Ленивая активация.** До получения конфигурации перехватчики MAIN world вызывают нативные функции без изменений.
- **Сетевые блокировки — в движке браузера** (DNR), JS-перехваты на странице их дублируют для ранней ошибки и учёта.

---

## 4. Модули

| Модуль | Ключ | По умолчанию | Механизм |
|---|---|---|---|
| Фокус и видимость | `focus` | вкл. | MAIN: подавление событий, подмена `document.hidden`, `visibilityState`, `hasFocus()`, `window.focus/blur` |
| Цифровой отпечаток | `fingerprint` | выкл. | MAIN + воркеры: подмена API; DNR: заголовки `User-Agent`, `Sec-CH-UA-*`, `Accept-Language` |
| Локальная сеть | `network` | выкл. | DNR: блокировка запросов публичных страниц к loopback/private/IPv6-ULA/link-local; MAIN: ранний отказ `fetch`/XHR/beacon/WebSocket/EventSource |
| WebRTC | `webrtc` | выкл. | `chrome.privacy.network.webRTCIPHandlingPolicy` |
| Реклама и окна | `ads` | выкл. | DNR: встроенный список и EasyList; косметический CSS; блокировка автоматических окон |
| Приватность | `privacy` | выкл. | DNR: трекеры и EasyPrivacy, очистка ссылок, блокировка страниц-редиректоров, сервисов определения отпечатка, `Sec-GPC`, удаление `Referer` и `X-Client-Data`; `chrome.privacy` (hyperlink auditing, prediction) |
| Исходящие данные | `egress` | выкл. | MAIN: метаданные отправок; DNR: блокировка выбранных хостов |
| Устройства и данные | `device` | выкл. | MAIN + воркеры: storage, IndexedDB, Cache API, камера/микрофон/экран, геолокация |
| Подозрительные сайты | `threat` | выкл. | Эвристика адреса → предупреждение; HTTPS-апгрейд (`threat.httpsUpgrade`, независим от `threat.enabled`) |
| Повышенная защита | `enhanced` | выкл. | Наборы правил с нейтральными названиями: DNR-блокировка счётчиков и рекламных сетей набора; плашка предупреждения на сайтах набора; режим «С VPN» (`chrome.privacy`) |
| Помощник копирования | `copy` | вкл. | isolated: Ctrl/⌘ + наведение + Alt копирует видимый текст элемента |

Исключения модулей по сайтам: у каждого модуля, кроме WebRTC (политика на весь браузер), есть `<module>.exceptions` — список сайтов (с поддоменами), где выключен только этот модуль; остальная защита работает. В отличие от `excluded`, который выключает на сайте всё:

- Функции на странице: `page` отдаёт настройки, в которых у исключённых модулей `enabled: false` для хоста верхнего уровня вкладки; все фреймы вкладки следуют ему. Сохранённые настройки не меняются.
- DNR: правила каждого модуля получают `excludedInitiatorDomains` (а правила заголовков и перенаправлений — ещё `excludedRequestDomains`) = `excluded ∪ <module>.exceptions`. Заголовки личности (`User-Agent`, `Sec-CH-UA-*`, `Accept-Language`) следуют `fingerprint`; `Referer`, `Sec-GPC`, `X-Client-Data` — `privacy`; пока списки совпадают, они в одном правиле.
- Встроенные списки (EasyList → `ads`, EasyPrivacy → `privacy`) нельзя ограничить по инициатору: сессионное правило `allow` (приоритет 4 — выше правил списков 1–3, ниже любых сессионных) с `initiatorDomains` снимает их для сайта, только если сайт в исключениях всех модулей, чьи списки включены.
- Окно расширения помечает модули, выключенные для активного сайта («выкл. на этом сайте»).

### 4.1. Фокус и видимость

- События `visibilitychange` (и префиксные варианты), `blur`, `focus`, `focusin`, `focusout` из `focus.events` перехватываются слушателем `window` в фазе захвата и останавливаются `stopImmediatePropagation()`:
  - всегда, если цель — `window`, `document` или отсутствует (включая синтетические события);
  - для элементов — только если событие доверенное и вызвано сменой фокуса окна: `blur`/`focusout`, когда нативный `document.hasFocus()` уже `false`; `focus`/`focusin` в той же задаче, что и доверенный `focus` окна.
- Строгий режим (`focus.strict`) добавляет `freeze`, `resume`, `pagehide`, `pageshow`.
- Геттеры `Document.prototype.hidden|webkitHidden|mozHidden|msHidden` → `false`, `visibilityState` (и префиксные) → `'visible'`, `Document.prototype.hasFocus()` → `true`.
- `window.focus()`/`window.blur()` подавляются. `HTMLElement.prototype.focus/blur` не изменяются.
- `focus.devtools`: `outerWidth/outerHeight` ограничиваются `inner + min(96, outer − inner)` против определения DevTools по размеру окна.

### 4.2. Цифровой отпечаток

Группы (`fingerprint.groups.*`) включаются независимо:

| Группа | Перехватываемые API |
|---|---|
| `screen` | `Screen.prototype.width/height/availWidth/availHeight/colorDepth/pixelDepth`, `ScreenOrientation.prototype.type/angle` |
| `window` | `innerWidth/innerHeight/outerWidth/outerHeight` |
| `dpr` | `devicePixelRatio` |
| `mediaQueries` | `MediaQueryList.prototype.matches` для `width/height` (px, min/max), `resolution` (dppx/dpi/dpcm), `orientation`, `pointer/any-pointer`, `hover/any-hover`, конъюнкций `and` |
| `cpu`, `memory` | `navigator.hardwareConcurrency`, `navigator.deviceMemory` |
| `battery` | `BatteryManager.prototype.level/charging/chargingTime/dischargingTime` |
| `webgl` | `WebGLRenderingContext/WebGL2RenderingContext.prototype.getParameter(37445/37446)` (UNMASKED_VENDOR/RENDERER) |
| `canvas` | `CanvasRenderingContext2D.prototype.getImageData`, `HTMLCanvasElement.prototype.toDataURL/toBlob`, `OffscreenCanvasRenderingContext2D.prototype.getImageData`, `OffscreenCanvas.prototype.convertToBlob` |
| `workers` | Подмена внутри Dedicated/Shared Worker (раздел 11) |
| `timezone` | `Intl.DateTimeFormat` (timeZone), `Date.prototype.getTimezoneOffset`, локальные геттеры `get*`/`getYear`, `toString/toDateString/toTimeString`, `toLocale*String`, вызов `Date()` как функции |
| `userAgent` | `navigator.userAgent`, `navigator.appVersion` |
| `navigator` | `navigator.platform/vendor/maxTouchPoints`, `NavigatorUAData` (`brands`, `mobile`, `platform`, `getHighEntropyValues`, `toJSON`), заголовки `User-Agent` и `Sec-CH-UA-*` |
| `languages` | `navigator.language/languages`, локаль по умолчанию для `Intl.*`, заголовок `Accept-Language` |
| `fonts` | `FontFaceSet.check/load/size/values/keys/entries/forEach/[Symbol.iterator]`, `queryLocalFonts`, `measureText/fillText/strokeText`, измерения DOM (`offset*`, `client*`, `scroll*`, `getBoundingClientRect`, `getClientRects`, `Range`, SVG) |
| `connection` | `NetworkInformation.prototype.effectiveType/rtt/downlink/saveData` |
| `audio` | `OfflineAudioContext.prototype.startRendering`, `AnalyserNode.prototype.getFloatFrequencyData/getFloatTimeDomainData` (шум ±5·10⁻⁸) |
| `voices` | `SpeechSynthesis.prototype.getVoices()` → `[]` |
| `hardware` | WebGPU `GPUAdapterInfo` (производитель согласован с профилем WebGL, остальные поля пустые), `Keyboard.getLayoutMap()` (отказ), `screen.isExtended` (`false`) и `getScreenDetails()` (отказ), `StorageManager.estimate().quota` (фиксированно 153 636 308 582 байта, как у Chrome на диске 256 ГБ), `performance.memory.jsHeapSizeLimit` (повышается до значения 64-битного ПК 4 294 705 152, если меньше) |

Режим (`fingerprint.mode`) определяет seed для выбора GPU и параметров:

| Режим | Seed |
|---|---|
| `domain` | `FNV-1a(host | preset | JSON(values))` |
| `session` | `FNV-1a(sessionSeed | host | preset | JSON(values))`, `sessionSeed` = первые 32 бита `HMAC-SHA-256(sessionKey, host)`; ключ живёт до перезапуска браузера |
| `page` | случайное 32-битное число на документ |
| `random` | новое случайное значение на каждое чтение |

Шум Canvas (`values.noise`, 0–50): для каждого чтения независимая последовательность xorshift32, инициализированная `seed ^ FNV(содержимое) ^ счётчик чтений ^ crypto random`; RGB-каналы со значением в `(noise, 255 − noise)` смещаются на `[−noise, +noise]`; прозрачные пиксели и крайние значения не меняются.

GPU (`webgl`): при `preset: 'custom'` — `values.vendor/renderer`; иначе — пул по `values.browserOS` (Windows: ANGLE D3D11; macOS: ANGLE Metal Apple M1–M3; Linux: ANGLE OpenGL/Mesa; Android: Adreno/Mali), для Safari — `Apple Inc.`/`Apple GPU`; без подмены UA — пул Windows (или Android для пресета `mobile`).

Все обёртки создаются `mask()` (Proxy над оригиналом с сохранёнными `name`/`length`) и регистрируются для `Function.prototype.toString`, который возвращает нативный текст (`function getImageData() { [native code] }`) в каждой защищённой среде (окно, same-origin iframe, воркер).

### 4.3. Локальная сеть

Классификация хоста — `BSNet.localKind(host)` (`src/net-kind.js`):

| Результат | Адреса |
|---|---|
| `'loopback'` | `localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::` |
| `'private'` | `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10` (CGNAT) |
| `'ipv6'` | `fc00::/7`, `fe80::/10`, IPv4-mapped (`::ffff:a.b.c.d`, `::ffff:xxxx:yyyy`) локальных IPv4 |
| `null` | прочее |

Правила DNR блокируют запросы с публичных страниц (вкладки с локальным адресом исключены через `excludedTabIds`). `network.names`: если публичной странице (её документ получен с нелокального IP) ответило имя хоста с локального IP, имя добавляется в сессионный список (≤ 200) и блокируется для последующих запросов; страницы на самом этом имени не затрагиваются. `network.embedded = false` ограничивает блокировку типами `xmlhttprequest`, `websocket`, `webtransport`, `ping`. Переход на локальный адрес в адресной строке не блокируется.

### 4.4. Реклама и окна

- Сеть (`ads.network`): встроенный `ADS_DOMAINS` + `ads.domains`; статический набор `easylist` (`ads.lists`).
- Телеметрия (`ads.telemetry`): `TRACKER_DOMAINS` для `script`, `xmlhttprequest`, `ping` (независимо от модуля «Приватность»).
- Косметика (`ads.cosmetic`): `AD_SELECTORS` + `ads.selectors` → `scripting.insertCSS` (`origin: 'USER'`) в документ отправителя.
- Окна (`ads.popups`): `window.open` возвращает `null`, если с последнего доверенного `pointerdown`/`keydown`/`click` прошло более 900 мс; недоверенный `click` по `a[target=_blank]` отменяется.

### 4.5. Приватность

- Трекеры: `TRACKER_DOMAINS` + `privacy.domains`; узкий режим — `script`, `xmlhttprequest`, `ping`; широкий (`privacy.broad`) — все типы, кроме `main_frame`.
- Списки: статический набор `easyprivacy` (`privacy.lists`).
- Очистка ссылок (`privacy.cleanUrls`): удаление 33 параметров `CLEAN_PARAMS` из адресов `main_frame` и `sub_frame`.
- GPC (`privacy.gpc`): заголовок `Sec-GPC: 1`; `Navigator.prototype.globalPrivacyControl` (или `WorkerNavigator`) → `true`; свойство существует только при включённой функции.
- Страницы-редиректоры (`privacy.unwrapLinks`): ссылки вида `google.com/url?q=…`, `l.facebook.com/l.php?u=…`, `l.messenger.com/l.php?u=…`, `l.instagram.com/?u=…`, `vk.com/away.php?to=…`, `youtube.com/redirect?q=…`, `steamcommunity.com/linkfilter/?url=…` открывают адрес назначения напрямую. Isolated-скрипт подменяет такую ссылку при клике (левая, средняя кнопка, контекстное меню); страховка — чувствительное к регистру правило DNR блокирует основной запрос к редиректору, а service worker открывает адрес назначения (`webNavigation.onBeforeNavigate`, `tabs.update`). Вложенные редиректы раскрываются до трёх уровней; принимаются только адреса `http`/`https`. Короткие ссылки (`t.co/…`) раскрыть нельзя.
- Скрытый идентификатор (`privacy.stripIds`): удаляется заголовок `X-Client-Data`, который Google Chrome добавляет к запросам на сервисы Google. ETag-трекинг не устраняется: HTTP-кэш Chrome добавляет `If-None-Match` ниже уровня, на котором расширения могут менять заголовки.
- Сервисы определения отпечатка (`privacy.fingerprinters`): блокируются запросы к `FINGERPRINTER_DOMAINS` (хосты FingerprintJS) и к сборкам FingerprintJS, ClientJS и ThumbmarkJS на jsDelivr, unpkg и cdnjs (`FINGERPRINTER_PATHS`, правила по подстроке). Отдельные антифрод-сервисы в этот список не добавлены. Но включённый в пакет список EasyPrivacy (`privacy.lists`) блокирует большинство из них как сторонние (ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon), а некоторые банки и магазины используют для защиты от мошенничества сам FingerprintJS; на таких сайтах вход или оплата могут не пройти. Восстанавливают работу пауза вкладки, исключение сайта или отключение списка.
- Referer (`privacy.referer`): удаление заголовка правилом DNR.
- Глобальные политики браузера: `privacy.hyperlinkAuditing` → `websites.hyperlinkAuditingEnabled = false`, `privacy.prediction` → `network.networkPredictionEnabled = false`.
- Рекламные функции браузера (`privacy.adApis`, на весь браузер): `websites.topicsEnabled`, `websites.fledgeEnabled` и `websites.adMeasurementEnabled` устанавливаются в `false`, если браузер их поддерживает; иначе страница настроек показывает управление как недоступное.

### 4.6. Устройства и данные

| Ключ | Поведение |
|---|---|
| `storage` | `localStorage`/`sessionStorage` возвращают Proxy-фасад: чтения → `null`/пусто, записи игнорируются; методы `Storage.prototype` — то же. Данные не удаляются |
| `indexedDB` | `IDBFactory.open/deleteDatabase` → запрос с ошибкой `NotAllowedError` (форма `IDBOpenDBRequest`) |
| `cache` | `CacheStorage`/`Cache` методы → `Promise.reject(NotAllowedError)` |
| `media` | `getUserMedia`/`getDisplayMedia` → `NotAllowedError`; `enumerateDevices` оставляет только `audiooutput`; `Permissions.query` для camera/microphone → `'denied'` |
| `geolocation` | `getCurrentPosition`/`watchPosition` вызывают error-callback с `PERMISSION_DENIED`; `Permissions.query` → `'denied'` |
| `clipboard` | `Clipboard.read/readText/write/writeText` отклоняются с `NotAllowedError`, если у страницы нет текущего действия пользователя (`navigator.userActivation.isActive`); доверенные события `copy`/`cut` нередактируемого содержимого останавливаются на `window` в фазе захвата, поэтому обработчики страницы не могут подменить копируемый текст (браузер по-прежнему копирует выделение). Поля ввода, текстовые области и `contenteditable` не затрагиваются |
| `lockdown` | Присваивания перехваченным методам игнорируются (возвращается обёртка) |

### 4.7. Подозрительные сайты

`threatReasons(url, threat, redirected)` возвращает массив признаков: `http`, `hosts`, `suffix`, `stacked`, `structure`, `redirects`. Предупреждение показывается, если хост в списке (`THREAT_HOSTS` + `threat.domains`) либо сумма весов ≥ 3 (`redirects` = 2, остальные = 1; `suffix` + `stacked` вместе дают на 1 меньше). `threat.whitelist` подавляет все признаки. `redirects` = не менее 3 HTTP-редиректов основного документа с не менее чем 2 сменами хоста.

HTTPS-апгрейд (`threat.httpsUpgrade`): см. раздел 7.3.

### 4.8. Повышенная защита

Наборы правил (`RULE_SETS` в `src/core.mjs`) имеют нейтральные названия (`set1`, в интерфейсе «Набор 1»), чтобы настройки не выдавали страну при осмотре устройства. Пресеты для других регионов добавляются как новые наборы.

- `enhanced.trackers`: блокирует счётчики и рекламные сети набора для всех типов ресурсов, кроме страниц верхнего уровня (приоритет 10, категория статистики `ads`, метка `request.ruleset`). Набор 1: `mc.yandex.ru`, `mc.yandex.com`, `an.yandex.ru`, `adfox.ru`, `top-fwz1.mail.ru`, `ad.mail.ru`, `counter.rambler.ru`, `counter.yadro.ru`, `rutarget.ru`, `adriver.ru`, `betweendigital.com`, `tns-counter.ru`, `mc.webvisor.org`, `mc.webvisor.com`, `yabs.yandex.ru`, `bs.yandex.ru`, `sync.rambler.ru`, `kraken.rambler.ru`, `ssp.rambler.ru`, `xray.mail.ru`, `r3.mail.ru`, `stat.radar.imgsmail.ru`, `stats.vk-portal.net`, `apptracer.ru`, `buzzoola.com`, `digitaltarget.ru`, `otm-r.com`, `ssp-rtb.sape.ru`, `cdn-rtb.sape.ru`, `acint.net`, `a.mts.ru`, `bumlam.com`, `upravel.com`, `programmatica.com`, `adhigh.net`, `hybrid.ai`, `skcrtxr.com`, `adx.com.ru`, `targetads.io`, `smi2.ru`, `24smi.net`, `gnezdo.ru`, `log.rutube.ru`, `stats.mos.ru`, `cnt.rambler.ru`, `rs.mail.ru`, `smi2.net`, `stat.media`, `mytopf.com`, `dmp.sbermarketing.ru`, `utraff.com`; на `vk.com`/`vk.ru` — только адреса с `/rtrg` (пиксель ретаргетинга, с учётом регистра).
- `enhanced.warnings`: при открытии сайта набора (и поддоменов) или хоста из `enhanced.warnDomains` вверху страницы появляется плашка: «Не рекомендуем пользоваться этим сайтом. Этот сервис по закону обязан хранить данные пользователей и передавать их властям по запросу.» (или `enhanced.warnText`). Сайты не блокируются. Набор 1: `vk.com`, `vk.ru`, `ok.ru`, `mail.ru`, `yandex.ru`, `ya.ru`, `dzen.ru`, `max.ru`. `enhanced.allowDomains` отключает предупреждение. Во фреймах плашка не показывается.
- `enhanced.vpn` («С VPN»): на весь браузер включает политику WebRTC `disable_non_proxied_udp` и выключает предзагрузку, независимо от модуля `webrtc` и `privacy.prediction`; при выключении режима политики освобождаются, если их не держат эти настройки. VPN не заменяет, IP-адрес не меняет, DNS не настраивает.
- Редиректоры Яндекса (`clck.yandex.ru`) и OK в набор не включены: формат их ссылок не удалось проверить.
- `r.mradx.net` в набор не включён: кроме рекламных материалов с него загружается статика VK и Mail.ru (шрифты), и блокировка ломает эти сайты.

Плашка предупреждения (все предупреждения: повышенная защита, подозрительные сайты, исходящие данные): красная полоса вверху страницы в закрытом shadow root; «Не показывать на этом сайте (сессия)» (`muteSite`) скрывает предупреждения для хоста во всех вкладках до закрытия браузера (`mutedSites`); «Закрыть» (`mute`) — для этой страницы в этой вкладке на сеанс. Приоритет: предупреждение повышенной защиты, затем угроза, затем исходящие данные.

### 4.9. Помощник копирования

Удерживать Ctrl (или ⌘), навести указатель на элемент, нажать Alt — в буфер копируется `value` (поля ввода) или `innerText` элемента. Рамка выделения: `copy.highlight`, `copy.color`, `copy.opacity`.

---

## 5. Модель настроек

### 5.1. Схема

Значения по умолчанию — `DEFAULTS` в `src/core.mjs`. Типы листьев проверяются по типам значений по умолчанию; массивы — массивы строк (≤ 1000 элементов, ≤ 2048 символов), строки ≤ 4096 символов, числа конечные.

| Путь | Тип | По умолчанию | Ограничения |
|---|---|---|---|
| `enabled` | boolean | `true` | Общий выключатель |
| `language` | string | `'ru'` | `ru`, `en`, `uk` |
| `theme` | string | `'light'` | `light`, `dark` |
| `reducedMotion` | boolean | `false` | |
| `statistics` | boolean | `false` | Сбор статистики срабатываний; при выключении `stats` и `tabStats` удаляются |
| `excluded` | string[] | `[]` | Домены, нормализация `normalizeDomains` |
| `<module>.exceptions` | string[] | `[]` | У всех модулей, кроме `webrtc`; домены, нормализация; модуль выключен только на этих сайтах |
| `focus.enabled` | boolean | `true` | |
| `focus.events` | string[] | все 8 событий | Подмножество `EVENTS`, без повторов |
| `focus.strict` | boolean | `false` | |
| `focus.devtools` | boolean | `false` | |
| `fingerprint.enabled` | boolean | `false` | Меняется только явной командой (см. 5.3) |
| `fingerprint.preset` | string | `'desktop'` | `desktop`, `laptop`, `mobile`, `custom` |
| `fingerprint.browserPreset` | string | `'chrome-windows'` | Ключ `BROWSER_PRESETS` или `custom` |
| `fingerprint.mode` | string | `'domain'` | `domain`, `session`, `page`, `random` |
| `fingerprint.groups.*` | boolean | см. 4.2 | `screen, window, dpr, mediaQueries, cpu, memory, battery, webgl, hardware, canvas, workers, userAgent` — `true`; `timezone, navigator, languages, fonts, connection, audio, voices` — `false` |
| `fingerprint.values.width/height/availWidth/availHeight/innerWidth/innerHeight/outerWidth/outerHeight` | integer | 1920/1080/1920/1040/1440/900/1440/980 | 1…20000; `availWidth ≤ width`, `availHeight ≤ height` |
| `fingerprint.values.dpr` | number | 1 | 0.25…8 |
| `fingerprint.values.cpu` | integer | 16 | 1…128 |
| `fingerprint.values.memory` | number | 16 | 0.25…64 |
| `fingerprint.values.vendor/renderer` | string | NVIDIA GTX 1660 | Используются при `preset: 'custom'` |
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
| `fingerprint.values.timezone` | string | `'Europe/Berlin'` | Имя зоны IANA, принимаемое `Intl.DateTimeFormat` |
| `fingerprint.values.offset` | string | `''` | `''` или целое −840…840 (минуты, фиксированное смещение) |
| `fingerprint.values.browserFamily` | string | `'chrome'` | `chrome, edge, firefox, safari, custom` |
| `fingerprint.values.browserOS` | string | `'windows'` | `windows, mac, android, linux, custom` |
| `fingerprint.values.customOSName` | string | `''` | При `browserOS: 'custom'`: `^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,99}$` |
| `fingerprint.values.browserVersion/engineVersion` | string | версия реального движка, `N.0.0.0` | 1–4 числовые части, нормализуются до 4 |
| `fingerprint.values.browserBrand` | string | `'Google Chrome'` | Непустое при `clientHints` |
| `fingerprint.values.clientHints` | boolean | `true` | `false` обязательно для Firefox и Safari |
| `fingerprint.values.userAgent` | string | строка Chrome/Windows | Непустая, без `\r\n\0` |
| `fingerprint.values.platform/navVendor/uaPlatform/architecture/bitness/platformVersion/uaModel` | string | значения пресета | Без `\r\n\0` |
| `fingerprint.values.mobile` | boolean | `false` | |
| `fingerprint.values.language` | string | `'en-US'` | BCP 47; равен `languages[0]` |
| `fingerprint.values.languages` | string[] | `['en-US','en']` | Непустой, BCP 47 |
| `fingerprint.values.fonts` | string[] | Arial, Helvetica, Times New Roman, Courier New, Segoe UI | Разрешённые семейства |
| `network.enabled` | boolean | `false` | |
| `network.loopback/private/ipv6/embedded/names` | boolean | `true` | |
| `webrtc.enabled` | boolean | `false` | |
| `webrtc.policy` | string | `'default_public_interface_only'` | или `'disable_non_proxied_udp'` |
| `ads.enabled` | boolean | `false` | |
| `ads.network`, `ads.lists`, `ads.cosmetic`, `ads.popups` | boolean | `true` | |
| `ads.telemetry` | boolean | `false` | |
| `ads.domains` | string[] | `[]` | Домены |
| `ads.selectors` | string[] | `[]` | CSS-селекторы; принимаются только валидные, без `{`/`}` |
| `privacy.enabled` | boolean | `false` | |
| `privacy.broad` | boolean | `false` | |
| `privacy.lists`, `privacy.cleanUrls` | boolean | `true` | |
| `privacy.unwrapLinks`, `privacy.stripIds`, `privacy.fingerprinters` | boolean | `true` | |
| `privacy.gpc` | boolean | `false` | |
| `privacy.domains` | string[] | `[]` | Домены |
| `privacy.referer`, `privacy.hyperlinkAuditing`, `privacy.prediction`, `privacy.adApis` | boolean | `false` | `adApis`: на весь браузер |
| `egress.enabled` | boolean | `false` | |
| `egress.warnings` | boolean | `true` | |
| `egress.trusted`, `egress.blocked` | string[] | `[]` | Домены |
| `device.enabled` | boolean | `false` | |
| `device.storage/indexedDB/cache/media/geolocation/clipboard` | boolean | `true` | |
| `device.lockdown` | boolean | `false` | |
| `threat.enabled` | boolean | `false` | Предупреждения |
| `threat.httpsUpgrade` | boolean | `false` | Независим от `threat.enabled` |
| `threat.http/hosts/stacked/structure/redirects` | boolean | `true` | |
| `threat.threshold` | integer | 6 | 2…30 (число меток домена для признака `structure`) |
| `threat.domains`, `threat.whitelist` | string[] | `[]` | Домены |
| `copy.enabled`, `copy.highlight` | boolean | `true` | |
| `copy.color` | string | `'#62a8ff'` | `#RRGGBB` |
| `copy.opacity` | number | 80 | 0…100 |
| `enhanced.enabled`, `enhanced.vpn` | boolean | `false` | |
| `enhanced.trackers`, `enhanced.warnings` | boolean | `true` | |
| `enhanced.sets` | string[] | `['set1']` | Ключи `RULE_SETS`, без повторов |
| `enhanced.warnDomains`, `enhanced.allowDomains` | string[] | `[]` | Домены, нормализация |
| `enhanced.warnText` | string | `''` | ≤ 300 символов, без управляющих символов; пусто — стандартный текст |

Нормализация доменов (`normalizeDomains`): обрезка пробелов, нижний регистр, удаление префикса `*.` и конечной точки, IDN → punycode через `URL`, удаление дубликатов. Ошибка: значение пустое, содержит `*` в другом месте, пробел, `/ : ? # @`. Домен совпадает с самим хостом и всеми поддоменами (`matchesHost`).

### 5.2. Алгоритм загрузки (`loadSettings`)

1. Не объект → `DEFAULTS`.
2. Миграция старых профилей: при `fingerprint.values.userAgent` без `browserFamily` поля идентичности вычисляются `BrowserIdentity.identify(userAgent)`, `browserPreset` = `custom`.
3. `pick(DEFAULTS, raw)`: структурная копия только известных ключей; неизвестные ключи отбрасываются.
4. Если `browserPreset` — именованный пресет, поля идентичности браузера заменяются значениями пресета (текущая версия движка).
5. `validate(candidate)` успешна → результат.
6. Иначе каждый модуль восстанавливается отдельно (`repair`): узел проверяется изолированно (остальные узлы — значения по умолчанию); вложенные объекты восстанавливаются рекурсивно; затем листья узла проверяются вместе (связанные значения, например `language`/`languages`, сохраняются парой); затем пробуется сброс одного листа; затем последовательный сброс листьев; в крайнем случае — значения по умолчанию узла.
7. Исключение на любом шаге → `DEFAULTS`.

Свойство: значение неверного типа не может включить модуль; допустимые значения пользователя сохраняются.

### 5.3. Изменение настроек

- `merge(base, patch)` — строгая рекурсивная замена; неизвестный ключ → `Error('Unknown setting: <key>')`; не объект → `Error('Invalid object')`.
- `patchSettings(current, path, value)` — `validate(merge(current, {a:{b:value}}))` для пути `a.b`.
- `saveSettings(next, changeFingerprintActivation)` в фоне: если команда не меняет активацию отпечатка явно, `fingerprint.enabled` берётся из текущих настроек. Применяет правила DNR и политики `chrome.privacy`, затем пишет `storage.local.settings`. При ошибке — откат настроек и правил, `lastError`, исключение. После успеха — `refresh` всем вкладкам.

---

## 6. Хранилище

### `chrome.storage.local` (уровень доступа `TRUSTED_CONTEXTS`)

| Ключ | Формат | Ограничения |
|---|---|---|
| `settings` | Объект по схеме раздела 5 | |
| `stats` | `{ sites: { [host]: { counts: {[category]: n}, breakdown: {[category]: {[operation]: n}}, updated: ms } } }` | ≤ 300 хостов (вытеснение по `updated`), ≤ 20 операций на категорию, сериализация ≤ ~2 МБ (вытеснение по 75), записи старше 30 дней удаляются при загрузке |

### `chrome.storage.session` (до перезапуска браузера)

| Ключ | Формат |
|---|---|
| `paused` | `{ [tabId]: url }` |
| `redirects` | `{ [tabId]: { count, crossHost } }` — последняя цепочка редиректов основного документа |
| `tabStats` | `{ [tabId]: { host, counts } }` — счётчики для значка |
| `workerPolicies` | `{ "tabId:frameId": { documentId, policy } \| { digest, policy } }`, ≤ 1024; `digest` = HMAC(`document:` + URL без фрагмента) |
| `sharedWorkers` | `{ [HMAC(original|type)]: { url: blobURL, updated } }`, ≤ 512 |
| `warningDismissals` | `{ [tabId]: [{ url, muted, hideUntil }] }`, ≤ 50 на вкладку |
| `mutedSites` | `string[]` — хосты, для которых предупреждения скрыты на сеанс, ≤ 500 |
| `fingerprintSessionKey` | 64 hex-символа (ключ HMAC сеанса) |
| `egressReports` | `{ [tabId]: { documentId, sourceHost, updated, items: [...] } }`, ≤ 100 записей на вкладку, ≤ 512 000 символов JSON, TTL 30 мин |
| `documentState` | `{ cosmetic: [[ "tabId:frameId", { css, documentId } ]], current: [[tabId, documentId]], frames: [[ "tabId:frameId", documentId ]] }`, ≤ 4000 |

Статистика собирается, только пока включён `statistics` (по умолчанию выключен); если он выключен, `stats` от прежних версий удаляется при запуске. Запись статистики (`stats`, `tabStats`) и значка откладывается на 1 с и объединяется; `documentState` — на 250 мс.

---

## 7. Сетевые правила (declarativeNetRequest)

### 7.1. Динамические сессионные правила (`buildRules`)

`buildRules(settings, pausedTabIds, localTabIds)` → `{ rules, categories }`. При `settings.enabled = false` — пустой набор. Идентификаторы назначаются последовательно с 1 в порядке таблицы; `categories[id]` — категория для статистики. Правила заменяют предыдущий набор целиком (`updateSessionRules`), если сериализация изменилась.

| Условие | Действие | Приоритет | Условие правила |
|---|---|---|---|
| Есть приостановленные вкладки | `allow` | 1000 | `tabIds` |
| `excluded` не пуст | `allowAllRequests` | 1000 | `requestDomains: excluded`, `main_frame`, `sub_frame` |
| `ads.enabled && ads.network` | `block` | 10 | `ADS_DOMAINS ∪ ads.domains`, все типы кроме `main_frame` |
| `egress.enabled && egress.blocked` | `block` | 10 | `egress.blocked`, все типы кроме `main_frame` |
| `ads.enabled && ads.telemetry` | `block` | 10 | `TRACKER_DOMAINS`, `script`, `xmlhttprequest`, `ping` |
| `privacy.enabled` | `block` | 10 | `TRACKER_DOMAINS ∪ privacy.domains`, узкий/широкий набор типов |
| `enhanced.enabled && enhanced.trackers` | `block` | 10 | Для каждого активного набора: `trackers` и по правилу на запись `trackerPaths` (`urlFilter`, с учётом регистра); все типы, кроме `main_frame` |
| `network.enabled` + `loopback`/`private`/`ipv6` | `block` | 10 | По одному правилу на фрагмент `BSNet.patterns.*`, `regexFilter: ^((https?\|wss?)://)([^/@]*@)?<host>(:[0-9]+)?/`, `excludedTabIds: localTabIds` |
| `privacy.enabled && privacy.cleanUrls` | `redirect` (`queryTransform.removeParams: CLEAN_PARAMS`) | 30 | Группы по 6 параметров: `^[^?#]*[?]([^#]*&)?(p1\|…\|p6)(=\|&\|#\|$)`, `isUrlFilterCaseSensitive: true`, `main_frame`, `sub_frame`, `excludedRequestDomains: excluded` |
| `threat.httpsUpgrade` | `upgradeScheme` | 30 | `^http://`, `main_frame`, `excludedRequestDomains: excluded ∪ threat.exceptions` |
| `threat.httpsUpgrade` | `allow` | 40 | `^http://` + локальные фрагменты `BSNet.patterns` и имена без точки, `main_frame` |
| `privacy.enabled && privacy.fingerprinters` | `block` | 10 | `FINGERPRINTER_DOMAINS`; и по одному правилу на каждый элемент `FINGERPRINTER_PATHS`: `requestDomains: FINGERPRINTER_CDNS`, `urlFilter: <путь>`, с учётом регистра; все типы, кроме `main_frame` |
| `privacy.enabled && privacy.unwrapLinks` | `block` | 30 | По одному правилу с учётом регистра на каждый элемент `BSUnwrap.filters`, `main_frame`, `excludedRequestDomains: excluded` |
| Есть изменения заголовков | `modifyHeaders` (динамическое правило) | 50 | Все типы, `excludedRequestDomains: excluded` |

Общие условия правил `block`/`modifyHeaders`: `excludedInitiatorDomains: excluded ∪ <module>.exceptions` модуля-владельца (если список не пуст); правила заголовков и перенаправлений — ещё `excludedRequestDomains` того же списка. При исключениях модулей правило заголовков делится на заголовки личности (`fingerprint`) и приватности.

| Условие | Действие | Приоритет | Условие правила |
|---|---|---|---|
| Сайт в исключениях всех модулей, чьи встроенные списки включены | `allow` | 4 | `initiatorDomains`, все типы, кроме `main_frame` |

### 7.3. Заголовки и ранние настройки (динамические правила)

Правила `modifyHeaders` — динамические: они сохраняются между перезапусками браузера. Пока есть приостановленная вкладка, они переносятся в сессионные с `excludedTabIds` (динамические правила не умеют исключать вкладки, а `allow` не отменяет правило заголовков ответа). Приоритет 50 выше разрешающих правил 4 и 40 и ниже паузы и исключений 1000. При исключениях переход на страницу верхнего уровня проверяется только по адресу назначения.

`buildEarlyRules(settings)` добавляет к ответам `main_frame`/`sub_frame` запись `Server-Timing: bs-early` с настройками, нужными странице (без списков доменов и сеансового зерна). `page.js` читает её синхронно на `document_start` и применяет до первого скрипта страницы; аутентифицированная конфигурация затем заменяет эти настройки. Для сайтов-исключений строятся отдельные варианты. Наличие заголовка CSP различается условием по заголовкам ответа (Chrome 128+): только без CSP ранние настройки разрешают обёртку Worker.

Изменяемые заголовки:

| Условие | Заголовок | Операция |
|---|---|---|
| `fingerprint.enabled && groups.navigator` | `user-agent` | `set: values.userAgent` |
| то же, `clientHints = true` | `sec-ch-ua`, `-mobile`, `-platform`, `-arch`, `-bitness`, `-platform-version`, `-full-version`, `-full-version-list`, `-wow64`, `-model`, `-form-factors` | `set` |
| то же, `clientHints = false` | те же | `remove` |
| `fingerprint.enabled && groups.languages` | `accept-language` | `set: lang1,lang2;q=0.9,…` (q не ниже 0.1) |
| `privacy.referer` | `referer` | `remove` |
| `privacy.enabled && privacy.gpc` | `sec-gpc` | `set: 1` |
| `privacy.enabled && privacy.stripIds` | `x-client-data` | `remove` |

Регулярные выражения разбиты на фрагменты, чтобы каждое укладывалось в лимит Chrome 2 КБ после компиляции.

### 7.2. Статические наборы

| ID | Файл | Включается при | Категория статистики |
|---|---|---|---|
| `easylist` | `rulesets/easylist.json` | `enabled && ads.enabled && ads.network && ads.lists` | `ads` |
| `easyprivacy` | `rulesets/easyprivacy.json` | `enabled && privacy.enabled && privacy.lists` | `ads` |

Функция `enabledRulesets(settings)` возвращает список ID; фон синхронизирует его через `declarativeNetRequest.getEnabledRulesets`/`updateEnabledRulesets`. Внутри наборов: блокировки — приоритет 1 (`$important` — 3), исключения (`allow`, `allowAllRequests`) — приоритет 2, ID исключений ≥ 900000. Сессионные правила паузы и исключений (приоритет 1000) перекрывают статические наборы. Генерация — раздел 13.2.

### 7.3. HTTPS

При ошибке HTTPS сохраняется страница ошибки браузера. Расширение не повторяет запрос по HTTP и не создаёт исключения автоматически. Для HTTP явно отключите повышение до HTTPS или добавьте хост в исключения модуля угроз, затем повторите переход. Ограничения безопасности браузера сохраняются.

Локальные адреса и имена без точки исключены.

---

## 8. Протокол сообщений runtime

Все запросы — `chrome.runtime.sendMessage({ type, ... })`. Ответ: `{ ok: true, ...result }` или `{ ok: false, error: string }`. Отправитель обязан иметь `sender.id === chrome.runtime.id`. Запросы выполняются в очереди `serial` после завершения инициализации (`ready`).

### 8.1. От контент-скриптов

| `type` | Поля запроса | Проверки | Результат / побочные эффекты |
|---|---|---|---|
| `page` | — | | `{ settings, active, host, workerPolicy, reasons, selectors, top, sessionSeed, warning, egressAlert }`. `active` = `enabled && !paused && !excluded(host вкладки)`. В `settings` у модулей, чьи `exceptions` совпадают с хостом вкладки, `enabled: false`. `reasons` — только для `frameId = 0`. `workerPolicy` — `{known, allowed}` для документа отправителя (по `documentId` или HMAC URL), иначе `{known:false, allowed:false}` |
| `stats` | `counts: {[category]: int}`, `breakdown: {[category]: {[op]: int}}`, `host` | `host` принимается, только если равен хосту вкладки или одному из 4 последних хостов, зафиксированных `onCommitted`; иначе — хост вкладки. Категории из `CATEGORIES`, 1…10000; ключи операций `^[a-zA-Z0-9_.-]{1,64}$`, кроме `__proto__/constructor/prototype` | `{}`; запись в память, сохранение отложено |
| `egress` | `entries: Record[]` (≤ 50 учитываются) | Нужны `sender.tab`, включённые `enabled` и `egress`, вкладка не на паузе и не в исключениях, совпадение хоста отправителя и вкладки, совпадение `documentId` кадра | `{}`; запись в `egressReports`; при чувствительной отправке на сторонний хост и `egress.warnings` — `refresh` вкладке |
| `cosmetics` | `selectors: string[]` | Только селекторы из `AD_SELECTORS ∪ ads.selectors`, без `{` `}`; модуль активен для вкладки | `{}`; `scripting.insertCSS` (`origin: 'USER'`) в `documentIds: [sender.documentId]` или `frameIds`; предыдущая таблица этого документа снимается `removeCSS` |
| `warningAction` | `action: 'mute' \| 'snooze'`, `url` | Только `frameId = 0`; `pageKey(url) === pageKey(tab.url)`; совпадение origin отправителя | `{ warning: { muted, hideUntil } }`; `snooze` = 180 000 мс |
| `sharedWorker` | `original`, `candidate`, `workerType: 'classic' \| 'module'`, `replace?` | `original` — `http(s):` того же origin, что и отправитель; `candidate` — `blob:` того же origin | `{ url }` — общий blob-URL для пары `(original, workerType)`; `replace` заменяет устаревший URL |

### 8.2. Только от страниц расширения (`sender.url` начинается с `chrome-extension://<id>/ui/`)

| `type` | Поля запроса | Результат |
|---|---|---|
| `state` | `tabId?: int` | `{ settings, stats, privacyState, networkCounters, egress, error, tab }`; `tab` = `{ id, url, host, paused, excluded, modulesOff, counts, egress } \| null`; `networkCounters` — наличие `declarativeNetRequestFeedback` |
| `patch` | `path: string`, `value` | `{ settings }`. Активация отпечатка меняется только при `path === 'fingerprint.enabled'` или `path === 'fingerprint'` со значением, содержащим `enabled` |
| `merge` | `patch: object` | `{ settings }`. Активация отпечатка — только если `patch.fingerprint.enabled` задан |
| `reset` | `module: string` (ключ-объект `DEFAULTS`) | `{ settings }`; модуль `fingerprint` сбрасывает и активацию |
| `pause` | `tabId: int`, `value: boolean` | `{ paused }`; только `http(s)` вкладки; пауза снимается при смене адреса, кроме смены фрагмента |
| `exclude` | `tabId: int` | `{ settings }`; хост вкладки добавляется в `excluded` (IPv6 не принимается) |
| `clearStats` | — | `{}`; очистка `stats` и `tabStats`, `refresh` с `resetStats: true` |
| `clearEgress` | `tabId?: int` | `{}` |
| `blockEgress` | `host: string` | `{ settings }`; хост добавляется в `egress.blocked` |

### 8.3. Сообщения вкладкам (`chrome.tabs.sendMessage`)

| `type` | Отправитель | Обработка в `content.js` |
|---|---|---|
| `refresh` (`resetStats?: boolean`) | Фон | Повторный запрос `page`, публикация конфигурации в MAIN, косметика, предупреждение |
| `diagnostics` | Только страницы UI расширения | `{ ok, config: последняя подтверждённая MAIN конфигурация, disposed, ui: снимок элементов UI }` (используется тестами) |

### 8.4. Обработчики событий фона

| Событие | Обработка |
|---|---|
| `runtime.onInstalled` | Запись текущих (нормализованных) настроек |
| `tabs.onUpdated` (`url`) | Снятие паузы при смене адреса (кроме фрагмента); пересборка правил при смене «локальности» вкладки; `refresh`; значок |
| `tabs.onRemoved` | Удаление всего состояния вкладки, пересборка правил |
| `tabs.onActivated` | Значок |
| `webNavigation.onCommitted` | `documentId` кадра; для `frameId = 0`: история хостов вкладки (4), цепочка редиректов, сброс `tabStats`, `refresh` |
| `webNavigation.onErrorOccurred` | При `ERR_BLOCKED_BY_CLIENT` на странице-редиректоре — та же обработка, что в `onBeforeNavigate` |
| `webNavigation.onBeforeNavigate` (`frameId = 0`) | Страницы-редиректоры (`privacy.unwrapLinks`): если адрес совпадает с элементом `BSUnwrap.filters`, вкладка не на паузе, хост редиректора не в исключениях и параметр включён — `tabs.update(tabId, { url: BSUnwrap.target(url) })` (не чаще раза в 5 с на вкладку и адрес) |
| `webRequest.onBeforeRedirect` (`main_frame`) | Цепочка редиректов (`count`, `crossHost`, окно 30 с) |
| `webRequest.onHeadersReceived` (`main_frame`, `sub_frame`, 2xx) | `workerPolicy(headers, url)` → `workerPolicies`; `refresh` кадру |
| `declarativeNetRequest.onRuleMatchedDebug` (только с `declarativeNetRequestFeedback`) | Статистика: сессионные правила — по `categories[ruleId]` и типу действия (`request.blocked`, `request.headers`, `request.cleaned`, `request.upgraded`); статические — `list.<rulesetId>`, исключения (ID ≥ 900000) не считаются |

### 8.5. Инициализация (`ready`)

1. `storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })` (ошибка игнорируется).
2. Чтение `local` и `session`, список вкладок; восстановление `documentState`.
3. `loadSettings`, ограничение статистики, очистка состояния закрытых вкладок.
4. Импорт ключа HMAC сеанса (из `session` или новый случайный).
5. Пересчёт `workerPolicies` старого формата, применение правил DNR и `chrome.privacy`.
6. При ошибке: `lastError`, создание ключа HMAC при отсутствии, применение правил по уже загруженным настройкам (в худшем случае — по умолчанию).

---

## 9. Приватный канал isolated ↔ MAIN

Реализация: `src/channel.js` ≡ `src/channel-main.js` (байтово идентичны, проверяется `tools/check.mjs`), глобальный объект `BSChannel = { signer, receiver, mac }`.

### 9.1. Криптография

- `mac(keyBytes, text)` — HMAC-SHA-256 (RFC 2104) на собственной синхронной реализации SHA-256 (работает на HTTP-страницах без `crypto.subtle`), результат — 64 hex-символа.
- `signer(hexKey, scope = 'config')` → `value => string`: пакет `JSON.stringify({ seq, payload, mac })`, `payload = JSON.stringify(value)`, `seq` — возрастающий счётчик, `mac = HMAC(key, scope + "\n" + seq + "\n" + payload)`.
- `receiver(hexKey, scope = 'config')` → `text => value | null`: отклоняет нестроку, длину > 3 МиБ, `seq ≤ последнего принятого`, неверную длину MAC, несовпадение MAC (сравнение за постоянное время); при успехе — `JSON.parse(payload)`.
- Ключ — 32 случайных байта (`crypto.getRandomValues`), создаётся isolated-скриптом для каждого документа.

### 9.2. Рукопожатие

1. isolated: `window.dispatchEvent(new CustomEvent('__bs_bootstrap', { detail: hexKey }))` — синхронно.
2. MAIN (`page.js`): слушатель захвата `{ once: true }` вызывает `stopImmediatePropagation()` и создаёт `receiver(key, 'config')`, `receiver(key, 'port')`, `signer(key, 'request')`.
3. isolated: `window.postMessage({ type: '__bs_port', packet: signer(key, 'port')({ kind: 'port' }) }, '*', [port2])`.
4. MAIN: принимает только `isTrusted`, `source === window`, валидный пакет scope `port` и ровно один порт; останавливает событие и снимает слушатель.

### 9.3. Сообщения

| Направление | Scope | Сообщение |
|---|---|---|
| isolated → MAIN | `config` | `{ active, host, settings, sessionSeed, workerPolicy, version }`; `settings` — подмножество: `focus`, `fingerprint`, `network`, `device`, `ads: {enabled, popups}`, `privacy: {enabled, gpc}`, `egress: {enabled}` |
| isolated → MAIN | `config` | `{ kind: 'workerReply', id, url?, error? }` |
| MAIN → isolated | `request` | `{ kind: 'applied', version }` — конфигурация применена |
| MAIN → isolated | `request` | `{ kind: 'stats', entries: [{ category, operation, count }] }` (≤ 200, раз в 200 мс) |
| MAIN → isolated | `request` | `{ kind: 'egress', entries: Record[] }` (≤ 50, раз в 100 мс) |
| MAIN → isolated | `request` | `{ kind: 'workerRequest', id, original, candidate, workerType, replace? }` |
| MAIN → isolated | `request` | `{ kind: 'blur' }` — окно потеряло фокус (сброс выделения помощника копирования) |

isolated-скрипт буферизует статистику 500 мс и отправляет фону сообщением `stats`.

---

## 10. API модулей

Обозначения: `→` — возвращаемое значение; `!` — исключение.

### 10.1. `src/core.mjs`

| Экспорт | Описание |
|---|---|
| `EVENTS`, `STRICT_EVENTS` | Списки событий модуля «Фокус» |
| `ADS_DOMAINS`, `TRACKER_DOMAINS`, `AD_SELECTORS` | Встроенные списки |
| `THREAT_HOSTS`, `WEAK_SUFFIXES`, `STACKED_TAILS` | Данные эвристики угроз |
| `CATEGORIES` | `['focus','fingerprint','network','device','ads','headers']` |
| `PRESETS` | Профили устройства `desktop`, `laptop`, `mobile` |
| `BROWSER_PRESETS` | Профили браузера (`BSBrowser.presets`) |
| `DEFAULTS` | Настройки по умолчанию |
| `RESOURCE_TYPES` | Типы ресурсов DNR |
| `CLEAN_PARAMS` | 33 параметра отслеживания |
| `RULESETS` | `{ [rulesetId]: settings => boolean }` |
| `Egress`, `BrowserIdentity` | Ссылки на `BSEgress`, `BSBrowser` |
| `clone(value)` → копия | `structuredClone` |
| `merge(base, patch)` → объект | Строгое слияние; `!` неизвестный ключ, не объект |
| `normalizeDomains(list)` → `string[]` | См. 5.1; `!` `Invalid domain` |
| `matchesHost(host, domains)` → boolean | Совпадение хоста или поддомена |
| `validate(settings)` → настройки | Проверка типов и диапазонов, нормализация списков доменов и версий; `!` путь поля |
| `patchSettings(current, path, value)` → настройки | `validate(merge(...))` |
| `loadSettings(raw)` → настройки | См. 5.2; не выбрасывает |
| `localKind(host)` → `'loopback' \| 'private' \| 'ipv6' \| null` | `BSNet.localKind` |
| `enabledRulesets(settings)` → `string[]` | Статические наборы для включения |
| `buildRules(settings, paused?, localTabs?)` → `{ rules, categories }` | См. 7.1 |
| `threatReasons(url, threatSettings, redirected?)` → `string[]` | См. 4.7; `!` некорректный URL |

### 10.2. `src/net-kind.js` → `globalThis.BSNet`

| Член | Описание |
|---|---|
| `localKind(host)` | См. 4.3. Принимает каноническое имя хоста (со скобками IPv6 или без) |
| `patterns.loopback/private/ipv6` | Массивы фрагментов регулярных выражений хоста для DNR |

### 10.3. `src/browser-identity.js` → `globalThis.BSBrowser`

| Член | Описание |
|---|---|
| `families` | `['chrome','edge','firefox','safari','custom']` |
| `systems` | `{ windows, mac, android, linux, custom }`: `token`, `platform`, `uaPlatform`, `platformVersion`, `architecture`, `mobile` |
| `presets` | `chrome-windows`, `edge-windows`, `firefox-windows`, `safari-mac`, `chrome-mac`, `chrome-android`: `{ label, ...create(...) }`; версии вычисляются от реального движка: Chrome/Edge = `N.0.0.0`, Firefox = `N+2.0`, Safari = `26 + ⌊(N − 140)/13⌋.0` (при N < 140 — `18.1`), где N — мажорная версия Chromium из `navigator.userAgent` (≥ 131) |
| `version(value)` → string | Нормализация версии до 4 частей; `!` `browserVersion` |
| `osName(value)` → string | Проверка имени ОС; `!` `customOSName` |
| `create({ family, version, os, customOSName, engineVersion, userAgent, brand, clientHints })` → профиль | Поля: `browserFamily, browserOS, customOSName, browserVersion, engineVersion, browserBrand, clientHints, userAgent, platform, navVendor, uaPlatform, mobile, architecture, bitness, platformVersion, uaModel`; `!` Safari не на macOS, пустой UA для `custom` |
| `identify(userAgent)` → профиль | Определение семейства, версии и ОС по строке UA |
| `hints(values, full?)` → `[{brand, version}] \| null` | Список брендов Client Hints (`Chromium`, бренд, `Not_A Brand`); `null` при `clientHints = false` |

### 10.4. `src/fingerprint-tools.js` → `globalThis.BSFingerprint`

`BSFingerprint = { create, ...create() }`; `create()` — самодостаточная фабрика (исходный текст встраивается в воркеры).

| Член | Сигнатура | Описание |
|---|---|---|
| `mask` | `(callback, original = callback, name = original.name, length = original.length)` → Proxy | Обёртка с исходными `name`/`length`; регистрируется для нативного `toString` |
| `register` | `(proxy, original, name?)` → proxy | Регистрация произвольного Proxy: текст берётся от `original` или синтезируется из `name` |
| `protectToString` | `(scope)` | Однократная замена `scope.Function.prototype.toString` |
| `wrapConstructor` | `(scope, name, construct(target, args, newTarget))` → Proxy | Замена глобального конструктора с сохранением атрибутов свойства, `prototype.constructor` и `toString` |
| `hash` | `(text)` → uint32 | FNV-1a |
| `seed` | `(fp, host, pageSeed, index, sessionSeed)` → uint32 | См. 4.2 |
| `noise` | `(data: Uint8ClampedArray, level, seed)` | Шум Canvas на месте |
| `gpu` | `(fp, seed)` → `[vendor, renderer]` | См. 4.2 |
| `globalPrivacyControl` | `(scope, wanted: () => boolean)` → `sync()` | Добавляет/удаляет `globalPrivacyControl`; при наличии нативного свойства восстанавливает его |
| `offscreen` | `(scope, enabled, fp, nextSeed, report, patch)` | OffscreenCanvas |
| `navigatorIdentity` | `(scope, enabled, values, report, patch, getter)` | `navigator.*` и `NavigatorUAData` |
| `fontPolicy` | `(scope, enabled, values, report, patch)` → `update()` | Ограничение шрифтов; `update()` снимает/повторно применяет inline-подмены при смене списка |
| `timezone` | `(scope, enabled, localeEnabled, values, patch, report)` → `{ offset(date) }` | Часовой пояс и локаль |
| `devices` | `(scope, restricted, report, patch, getter)` → `{ failedRequest(), update() }` | Permissions, IDB-запросы |
| `coverage` | `(scope, enabled, values, patch, getter, report)` | Battery, touch, colorDepth, orientation, connection, voices, audio |

Параметры `patch`/`getter` — функции `method(object, key, handler, enabled?)` и `getter(object, key, enabled, replacement, category?)` из вызывающей среды (`page.js` или `worker-runtime.js`):

- `method` заменяет метод-свойство аксессором; `handler(original, args)` вызывается с `this` исходного вызова; присваивание сохраняется и возвращается при чтении (кроме режима `device.lockdown`).
- `getter` заменяет аксессор (ищется по цепочке прототипов, устанавливается на переданный объект); при `enabled()` вызывает исходный геттер (для сохранения исключений `Illegal invocation`), регистрирует статистику и возвращает `replacement()`.

### 10.5. `src/page.js` (MAIN world)

Самовызывающийся модуль без экспорта. Внутренние функции:

| Функция | Описание |
|---|---|
| `sendBridge(value)` | Подписанное сообщение isolated-скрипту |
| `report(category, operation, count = 1)` | Агрегация статистики, отправка раз в 200 мс |
| `describeEgress(input, body, kind, method)` / `noteEgress(record)` / `flushEgress()` | Отчёт об исходящих данных |
| `method(...)`, `getter(...)` | См. 10.4 |
| `protectIdentity(realm)` | Применение подмен к окну и к same-origin iframe при обращении к `contentWindow`/`contentDocument` |
| `mediaMatch(query)` → boolean \| null | Вычисление медиазапроса по профилю; `null` — нативная обработка |
| `blockedURL(raw)` → boolean | Запрет обращения к локальному адресу (модуль `network`; страница сама не локальная) |
| `applyPacket(event)` | Приём конфигурации и `workerReply` |
| `acceptPort(event)` | Рукопожатие порта (9.2) |

Перехваты сети и отправок: `fetch`, `XMLHttpRequest.prototype.open/send`, `Navigator.prototype.sendBeacon`, `HTMLFormElement.prototype.submit`, событие `submit`, конструкторы `WebSocket` и `EventSource`, `WebSocket.prototype.send`, сеттер `HTMLImageElement.prototype.src`, `window.open`.

### 10.6. `src/content.js` (isolated world)

| Функция | Описание |
|---|---|
| `send(message)` → Promise | `runtime.sendMessage`; при «Extension context invalidated» → `disconnect()` |
| `refresh()` | Запрос `page`, публикация конфигурации, косметика, предупреждение |
| `publishConfig()` | Подписанная конфигурация в MAIN |
| `acceptStat(entry)` / `flush()` | Буфер статистики (500 мс, при `pagehide`) |
| `applyCosmetics()` | Проверка селекторов (`querySelector` на фрагменте) и запрос `cosmetics` |
| `renderWarning()` / `hideWarning(action)` | Баннер предупреждения в закрытом ShadowRoot (`z-index` 2147483647), кнопки «скрыть на 3 мин» и «скрыть для адреса» |
| `drawOutline()`, `copySelection()`, `showToast(key)` | Помощник копирования (`navigator.clipboard.writeText`, запасной путь — `execCommand('copy')`) |
| `disconnect()` | Остановка после обновления/удаления расширения, уведомление `extensionUpdated` |
| `uiSnapshot()` | Снимок элементов UI для `diagnostics` |

### 10.7. `src/egress.js` → `globalThis.BSEgress`

| Член | Описание |
|---|---|
| `categories` | `['email','phone','card','password','other']` |
| `fieldName(value)` → string \| null | Допустимое имя поля: `^[A-Za-z_][A-Za-z0-9_.[\]-]{0,63}$` |
| `classify(name)` → `string[]` | Категории по имени поля (регулярные выражения `email`, `phone`, `card`, `password`) |
| `describe(raw, body, base, initiator?, kind?, method?)` → Record \| null | Метаданные запроса: хост (`http`/`https`/`ws`/`wss`), имена полей тела (строка JSON или `a=b&…` ≤ 64 КиБ, `FormData`, `URLSearchParams`), размер (строка, `Blob`, `ArrayBuffer`, view), имена параметров запроса для `GET`/`HEAD`/`SEND` |
| `form(form, base, initiator)` → Record \| null | Метаданные формы (≤ 256 элементов, типы `password`/`email`/`tel`) |
| `normalize(record)` → Record \| null | Проверка и очистка записи, пришедшей из страницы |
| `data(object, key)` | Чтение только data-свойства без вызова геттеров |

### 10.8. `src/egress-store.mjs`

| Экспорт | Описание |
|---|---|
| `pruneEgress(store, now?)` → store | Нормализация, TTL 30 мин, ≤ 100 записей на вкладку, ≤ 512 000 символов |
| `recordEgress(store, tabId, documentId, sourceHost, entry, now?)` → Record \| null | Добавление или агрегация (`count`, `size`) по ключу `(host, fields, categories, kind, method, initiator, sourceHost)` |
| `egressView(store, tabId?, now?)` → Record[] | Записи (одной или всех вкладок), новые первыми |
| `sensitiveDestination(record, sourceHost, trusted?)` → boolean | Категория `password`/`card` и получатель не совпадает с исходным хостом, его поддоменами и доверенными хостами |

### 10.9. `src/warning-state.mjs`

| Экспорт | Описание |
|---|---|
| `pageKey(raw)` → string | `http(s)` URL без фрагмента или `''` |
| `warningPolicy(store, tabId, url, now?)` → `{ muted, hideUntil }` | Состояние скрытия предупреждения |
| `dismissWarning(store, tabId, url, action, now?)` → новый store | `mute` — до конца сеанса вкладки для адреса; `snooze` — 180 с; ≤ 50 записей; `!` неверные аргументы |

### 10.10. `src/worker-policy.mjs`

`workerPolicy(headers, url)` → `{ known: true, allowed }`. `allowed = true`, если каждая политика `Content-Security-Policy` ответа: разрешает `blob:` в `worker-src` (fallback `child-src` → `script-src` → `default-src`), разрешает импорт исходного скрипта (`'self'`, `*` или origin в `script-src`/`default-src`), разрешает same-origin `connect-src`, не требует Trusted Types и не использует `'strict-dynamic'`.

### 10.11. `src/i18n.js`

`globalThis.BSLang(language, key)` → строка на `ru`/`en`/`uk`; при отсутствии перевода — русская строка, затем сам ключ.

### 10.12. `ui/common.mjs`

| Экспорт | Описание |
|---|---|
| `api(message)` → Promise | `runtime.sendMessage`; `!` при `ok: false` |
| `el(tag, attributes?, children?)` → Element | Создание элемента: `text` → `textContent`, `on*` → слушатель, известные свойства → свойство, прочее → атрибут |
| `get(object, path)` | Значение по пути `a.b.c` |
| `modules` | Порядок модулей в UI |
| `sum(counts)` → number | Сумма счётчиков |
| `expireSavedStatus(node)` | Очистка статуса «сохранено» через 4 с |

---

### 10.13. `src/unwrap.js` → `globalThis.BSUnwrap`

| Член | Описание |
|---|---|
| `target(url)` → string \| null | Адрес назначения известной страницы-редиректора (до трёх вложенных уровней); `null`, если адрес не является редиректором или не содержит абсолютного адреса `http(s)` |
| `filters` | Чувствительные к регистру regex-фильтры DNR, по одному на сервис; совпадают только с адресами, содержащими абсолютный адрес `http(s)` |
| `hosts` | Названия поддерживаемых сервисов |

## 11. Воркеры

### 11.1. Запуск (`src/worker-launcher.js`, `BSWorkerLauncher(readConfig, requestShared, report)`)

Возвращает `{ update(), reply(value), close() }`. Конструкторы `Worker` и `SharedWorker` заменяются через `wrapConstructor`.

Условия подмены (`eligible`):

1. Нужна хотя бы одна функция: `fingerprint.groups.workers`, ограничения `device` (indexedDB, cache, media, geolocation) или `privacy.gpc`.
2. `workerPolicy.known && workerPolicy.allowed`, на странице нет `<meta http-equiv="Content-Security-Policy">`.
3. URL строкой или `URL`, того же origin; `http(s)` (для Worker также `blob:`); `credentials` — не задан или `same-origin`; `type` — `classic`/`module`.

Иначе воркер создаётся нативно. При подмене создаётся blob-URL с кодом `(bootstrap)(createTools, installWorkerRuntime, original, type, shared)`; для SharedWorker URL согласуется между вкладками через сообщение `sharedWorker` фону.

### 11.2. Протокол управляющего порта

| Направление | Сообщение |
|---|---|
| страница → воркер | `{ kind: 'bs.worker.start', config }` + управляющий порт (первое сообщение) |
| страница → воркер | `{ kind: 'config', config }` — обновление |
| страница → воркер | `{ kind: 'detach' }` — отключение клиента |
| воркер → страница | `{ kind: 'stats', entries: { "category:operation": n } }` (раз в 300 мс) |
| SharedWorker → страница | `{ kind: 'ready' }`, `{ kind: 'nativeRequired' }`, `{ kind: 'failed', message }` |

Сообщения приложения до загрузки исходного скрипта буферизуются и доставляются после загрузки.

### 11.3. Загрузка исходного скрипта

Bootstrap выполняет `fetch(original, { credentials: 'same-origin', redirect: 'error' })` и проверяет ответ. Если ответ не `ok`, содержит собственный `Content-Security-Policy` или запрос не удался — исходный код запускается нативно (Dedicated: вложенный `Worker` с пересылкой сообщений; Shared: ответ `nativeRequired`, страница создаёт обычный SharedWorker). Иначе — `importScripts(original)` или `import(original)`.

### 11.4. Среда воркера (`src/worker-runtime.js`, `installWorkerRuntime(tools, readConfig, report, originalURL)`)

Применяет в `WorkerGlobalScope`: `protectToString`, `navigatorIdentity`, `coverage`, `fontPolicy`, WebGL, OffscreenCanvas, `timezone`, `devices`, IndexedDB/Cache, GPC. Восстанавливает семантику URL исходного скрипта: `importScripts`, `fetch`, `Request`, `XMLHttpRequest.open`, вложенный `Worker` разрешают относительные адреса от `originalURL`; `WorkerLocation` возвращает поля `originalURL`. Возвращает `update()`.

Для SharedWorker с несколькими клиентами подмена действует, только если все клиенты активны, на одном хосте и с одинаковыми настройками `fingerprint`/`device` (и одним `pageSeed` в режиме `page`); иначе — нативные значения.

---

## 12. Отчёт об исходящих данных

### 12.1. Источники

`fetch`, `XMLHttpRequest.send`, `navigator.sendBeacon`, `HTMLFormElement.submit` и событие `submit` (если не отменено), конструктор `WebSocket` и `WebSocket.prototype.send`, конструктор `EventSource`, сеттер `HTMLImageElement.src` (только адреса с именованными параметрами).

### 12.2. Формат записи

| Поле | Тип | Описание |
|---|---|---|
| `host` | string | Хост получателя |
| `fields` | string[] | Имена полей (≤ 32) |
| `categories` | string[] | `email`, `phone`, `card`, `password`, `other` |
| `fieldCount` | number | |
| `size` | number \| null | Байты (≤ 10⁸) или неизвестно |
| `kind` | string | `fetch`, `xhr`, `beacon`, `form`, `worker`, `websocket`, `eventsource`, `image` |
| `method` | string | `GET`, `POST`, `SEND`, … |
| `initiator` | string \| null | Хост синхронно выполняющегося `document.currentScript` |
| `truncated` | boolean | Данные усечены |
| `sourceHost`, `count`, `updated`, `tabId` | | Добавляются хранилищем |

Значения полей, пути URL, значения параметров, содержимое файлов и потоков не сохраняются. Тела `Request` и `ReadableStream` не читаются; геттеры `RequestInit` повторно не вызываются.

### 12.3. Предупреждение

Если `egress.warnings` и отправка содержит `password`/`card` на хост, отличный от исходного, его поддоменов и `egress.trusted`, на странице показывается баннер. Кнопка «Блокировать хост» в отчёте добавляет хост в `egress.blocked` (будущие запросы, все типы, кроме `main_frame`).

---

## 13. Инструменты и тесты

### 13.1. `tools/`

| Файл | Назначение |
|---|---|
| `build.mjs` | Пересоздаёт `dist/browser-security/`, копирует `manifest.json` (без `declarativeNetRequestFeedback`), документацию, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `src/`, `ui/`, `assets/`, `rulesets/`; пишет ZIP (stored, CRC-32) |
| `verify-package.mjs` | Проверка состава, CRC, побайтового совпадения с исходниками и релизного манифеста |
| `check.mjs` | См. раздел 1 |
| `lists.mjs` | Конвертер списков фильтров (13.2) |
| `popup-preview.mjs` | Снимки всплывающего окна в нескольких размерах, темах и языках, отчёт о раскладке в `test-results/` |
| `icons.mjs` | Генерация PNG-иконок |

### 13.2. Конвертер списков (`tools/lists.mjs`)

```powershell
node tools/lists.mjs
```

Вход: `vendor/lists/easylist.txt`, `vendor/lists/easyprivacy.txt` (при отсутствии — встроенные `ADS_DOMAINS`/`TRACKER_DOMAINS`). Выход: `rulesets/<id>.json`, `rulesets/lists-meta.json` (`source`, `version`, `rules`, `filters`, `skipped`).

Экспорт:

| Член | Описание |
|---|---|
| `parseFilter(line)` → Filter \| null | Принимается только `\|\|host^` и `@@\|\|host^` с опциями `third-party`/`3p`, `first-party`/`1p`, типы ресурсов (`script`, `image`, `stylesheet`/`css`, `xmlhttprequest`/`xhr`, `subdocument`/`frame`, `ping`/`beacon`, `media`, `font`, `object`, `websocket`, `other`, отрицания `~`), `all`, `domain=`/`from=` (с `~`), `important`, `document` (только исключения). Хост с точкой, без подстановочных символов. Любая другая опция или форма → `null` |
| `convert(text)` → `{ rules, accepted, skipped }` | Группировка хостов по `(действие, приоритет, условие)`, по 2000 доменов на правило; `main_frame` исключён для блокировок |
| `LIST_ALLOW_ID` | 900000 |

### 13.3. Тесты

| Файл | Содержание |
|---|---|
| `tests/core.test.mjs` | Настройки, миграция, правила DNR, локальные адреса, эвристика угроз, новые функции |
| `tests/background.test.mjs` | Фон с имитацией `chrome.*`: очередь, права отправителей, пауза, статистика, политики, наборы правил, безопасность ошибок HTTPS |
| `tests/browser-identity.test.mjs` | Профили браузера и миграция |
| `tests/channel.test.mjs` | HMAC (RFC 4231), защита от подмены и повтора |
| `tests/audit.test.mjs` | Шум Canvas, `mask`, часовой пояс, отчёт об исходящих данных |
| `tests/lists.test.mjs` | Конвертер списков |
| `tests/session-fingerprint.test.mjs`, `warning-state.test.mjs`, `worker-policy.test.mjs` | Соответствующие модули |
| `tests/browser.mjs`, `tests/audit-browser.mjs`, `tests/window-geometry.mjs` | Chromium (Playwright) с загруженным расширением, локальный HTTP-сервер, домены `.test`, временный профиль |
| `tests/pixelscan.mjs`, `tests/youproxy.mjs` | Ручные проверки на внешних сайтах, не входят в CI |

---

## 14. Ограничения

- Ранние настройки (раздел 7.3) не доходят до документов, выданных собственным Service Worker сайта, и документов без сетевого ответа (`about:blank`, `srcdoc`, `blob:`, `data:`), если те не защищены через родительскую страницу: там самые ранние вызовы проходят нативно. Уже открытые страницы после включения или изменения защиты нужно перезагрузить.
- В фрейме третьей стороны, вложенном в другой фрейм на сайте-исключении, ранние настройки могут примениться до того, как придёт конфигурация и отключит их.
- В режиме «на сеанс» страница, прочитавшая Canvas/WebGL раньше конфигурации, получает значение на одну страницу, а не на сеанс.
- На страницах с заголовком CSP (и в Chrome до 128) Worker, созданный до прихода полной конфигурации, не подменяется; попап показывает его с причиной «создан до получения настроек на странице с CSP».
- Ранние настройки передаются в заголовке `Server-Timing`; запись скрыта от Performance API, но специально написанный скрипт может её получить.
- Подмена в MAIN world наблюдаема: изменение дескрипторов свойств, тайминги, рассогласование с CSS-раскладкой (`clientWidth`, `@media` в таблицах стилей, `ResizeObserver` показывают реальное окно). Защита не гарантирует прохождение антибот-проверок и не скрывает автоматизацию.
- Шум Canvas различается между чтениями; это обнаружимо повторным чтением; усреднение многих чтений ослабляет шум.
- Ограничение шрифтов меняет семейство шрифта измеряемых элементов, включая веб-шрифты сайта, если они не в списке разрешённых.
- Воркеры: Service Worker сайта, воркеры, созданные до включения защиты, воркеры при несовместимой CSP, воркеры другого источника и SharedWorker, вкладкам которого нужны разные значения (например, режим «на страницу»), не подменяются. Кроме первого случая, попап показывает их строкой «Без защиты на этой странице». Вложенные Worker того же источника защищены.
- Ограничения хранилищ не удаляют данные и не закрывают уже открытые соединения IndexedDB. Заранее сохранённые ссылки на нативные функции обходят перехват.
- Локальная сеть: имя хоста, указывающее на локальный адрес, расширение видит только по ответу (`webRequest.onResponseStarted`, поле `ip`). Первый запрос доходит; дальше имя блокируется до конца сеанса (`network.names`). До первого ответа такие запросы останавливает сам браузер (Local Network Access, Chrome 142+), если сайту не разрешён доступ к локальной сети. Проверено журналом сервера в Chromium 159.
- Списки фильтров: переносятся только фильтры по хосту; косметические и путевые правила EasyList не используются.
- При ошибке HTTPS сохраняется страница ошибки браузера. Расширение не повторяет запрос по HTTP и не создаёт исключения автоматически. Для HTTP явно отключите повышение до HTTPS или добавьте хост в исключения модуля угроз, затем повторите переход. Ограничения безопасности браузера сохраняются.
- Счётчики сетевых срабатываний доступны только в dev-сборке (`declarativeNetRequestFeedback`).
- Отчёт об исходящих данных фиксирует попытки, а не доставку; классификация — по именам полей.
- Вход и оплата: EasyPrivacy блокирует большинство антифрод-сервисов (ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon), а переключатель сервисов определения отпечатка блокирует FingerprintJS, который некоторые банки и магазины используют для защиты от мошенничества. Вход или оплата на таких сайтах могут не пройти, пока вкладка не поставлена на паузу или сайт не добавлен в исключения.
- Эвристика угроз анализирует только адрес, без репутационных баз, сертификатов и содержимого.

---

## 15. История версий

### Обновление 3.0.1

Вложенные Worker того же источника получают ту же защиту и обновления настроек. Попап показывает строку «Без защиты на этой странице» для Service Worker сайта, SharedWorker с конфликтом настроек, CSP и неподдерживаемых воркеров. Новый параметр `network.names` блокирует имена, оказавшиеся локальными. Пауза вкладки снимается правилом `allowAllRequests`, правила заголовков всегда динамические. Новые тесты: `tests/tls-browser.mjs` (настоящие TLS-серверы: просроченный, чужой и недоверенный сертификаты, журнал сервера), проверки вложенных воркеров и конфликта SharedWorker. `BS_BROWSER=<путь>` запускает браузерные тесты в установленном Chrome или Яндекс Браузере (расширение загружается через CDP).

Подмена и ограничения действуют уже для первого скрипта страницы (раздел 7.3), а не после асинхронной доставки настроек. Заголовки запросов — динамические правила, действуют сразу после перезапуска браузера. Исправлено: переход со страницы сайта-исключения на другой сайт отправлял настоящий User-Agent; при включённом повышении до HTTPS локальные HTTP-страницы не получали подменных заголовков. Добавлен тест `tests/early-browser.mjs` (16 сценариев) в `npm run ci`.

При ошибках HTTPS больше нет автоматического перехода на HTTP и автоматических исключений для хостов. Явные исключения модуля сохранены.

### Обновление 3.0.0

- **Исключения по модулям**: у каждого модуля, кроме WebRTC, свой список сайтов, где выключен только он. Например, можно разрешить IndexedDB на одном сайте и сохранить на нём всю остальную защиту. Окно расширения помечает такие модули «выкл. на этом сайте». Встроенные списки снимаются для сайта, только если он в исключениях и модуля «Реклама и окна», и модуля «Приватность».
- **Повышенная защита** (новый модуль, по умолчанию выключен): наборы правил с нейтральными названиями («Набор 1»), чтобы настройки не выдавали страну; задел для пресетов других регионов.
  - Блокировка счётчиков и рекламных сетей набора: Яндекс.Метрика и Вебвизор, рекламные счётчики Яндекса, ADFOX, Top@Mail.ru и аналитика Mail.ru/VK, Rambler (Top100, синхронизация cookies, SSP), LiveInternet, Mediascope, AdRiver, Between, RuTarget, Buzzoola, DigitalTarget, Sape RTB, МТС AdTech, тизерные сети SMI2, 24СМИ и «Гнездо», пиксель ретаргетинга VK и др. Список собран по прогонам на главных страницах 40 крупных сайтов (без входа в аккаунт): один набор блокировал 88% запросов к известным трекерам, вместе с модулями «Приватность» и «Реклама и окна» — 99,9%. Шрифты, стили и содержимое страниц не блокировались; на части сайтов падает только их рекламный код.
  - Плашка вверху страницы на сайтах, сервисы которых по закону обязаны хранить данные пользователей и передавать их властям по запросу (VK, OK, Mail.ru, Яндекс, Дзен, MAX). Сайты не блокируются.
  - Свои сайты для предупреждения, список «никогда не предупреждать», свой текст.
  - Режим «С VPN»: строгая политика WebRTC и выключенная предзагрузка на весь браузер.
- **Единая плашка предупреждений**: все предупреждения — красная полоса вверху страницы с кнопками «Не показывать на этом сайте (сессия)» и «Закрыть».
- **Статистика по умолчанию не собирается**; при выключении удаляется. Статистика, собранная прежними версиями, при обновлении удаляется; сбор можно включить в настройках.
- Политика безопасности и обработки данных — версия 1.10.

### Обновление 2.1.0

Новые защиты, каждая включается и выключается отдельно:

- **Ссылки-редиректоры** (Приватность): ссылки вида `google.com/url?q=…`, `l.facebook.com/l.php?u=…`, Messenger, Instagram, `vk.com/away.php?to=…`, `youtube.com/redirect?q=…`, Steam открываются сразу по настоящему адресу; сервис не получает запроса. Короткие ссылки (`t.co`) не раскрываются — адреса назначения в них нет.
- **X-Client-Data** (Приватность): заголовок, по которому Google Chrome отличает копию браузера, удаляется из запросов. Защита от ETag-трекинга не добавлена: через правила расширений её сделать нельзя.
- **Сервисы определения отпечатка** (Приватность): блокируются хосты FingerprintJS и сборки FingerprintJS, ClientJS, ThumbmarkJS на jsDelivr, unpkg и cdnjs. Внимание: EasyPrivacy блокирует большинство антифрод-сервисов (ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon), а FingerprintJS используют и некоторые банки и магазины — вход или оплата на таких сайтах могут не пройти; помогает пауза вкладки или исключение сайта.
- **Группа «Оборудование»** (Отпечаток): WebGPU, раскладка клавиатуры, несколько мониторов, квота хранилища (как у Chrome на диске 256 ГБ, а не 10 ГиБ headless-Chromium), лимит памяти JS — на странице и в воркерах.
- **Рекламные функции браузера** (Приватность, на весь браузер): Topics, Protected Audience, измерение рекламы.
- **Защита буфера обмена** (Устройства и данные): чтение и запись только по действию пользователя; страница не может подменить копируемый текст (поля ввода и редакторы не затрагиваются).
- Политика безопасности и обработки данных — версия 1.8.

### Обновление 2.0.1

- Отчёт об исходящих данных: лимит 32 имён на передачу действует для всех источников (тело, записи, элементы формы, строка запроса), и при его превышении запись всегда помечается как неполная.
- WebSocket: имена параметров адреса соединения фиксируются только при открытии соединения и больше не добавляются к каждому отправленному сообщению.
- Политика безопасности и обработки данных — версия 1.6.

### Лицензия и документация (после 2.0.0)

- Лицензия расширения изменена на GNU GPL v3. Сторонние компоненты сохраняют свои лицензии ([THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)); в исходных файлах добавлены заголовки SPDX.
- Документация: [README.md](README.md) (английский), [README-RU.md](README-RU.md) (русский), [SECURITY.md](SECURITY.md) (политика данных и модель угроз).
- Всплывающее окно переработано: компактная шапка, карточка сайта, одна область прокрутки модулей, статус сохранения в нижней строке.
- Отчёт об исходящих данных — карточки по страницам вместо таблицы.

### Новые функции защиты (после 2.0.0)

Все функции работают в движке браузера (declarativeNetRequest). Пауза вкладки и исключения сайтов действуют и на них.

- **Очистка ссылок** (`Приватность → Убирать метки отслеживания`, включено вместе с модулем). Из адресов страниц и фреймов удаляются `utm_*`, `fbclid`, `gclid`, `yclid`, `msclkid` и другие идентификаторы кликов (полный список — `CLEAN_PARAMS` в `src/core.mjs`). Правило срабатывает только на адресах, где такой параметр действительно есть, поэтому перенаправление не может зациклиться.
- **HTTPS-апгрейд** (`Угрозы → Автоматически открывать сайты по HTTPS`, по умолчанию выключено). Адреса `http://` открываются по HTTPS. При ошибке HTTPS сохраняется страница ошибки браузера. Расширение не повторяет запрос по HTTP и не создаёт исключения автоматически. Для HTTP явно отключите повышение до HTTPS или добавьте хост в исключения модуля угроз, затем повторите переход. Ограничения безопасности браузера сохраняются. Локальные адреса и имена без точки не затрагиваются.
- **Списки EasyList/EasyPrivacy** (`Реклама → Списки EasyList`, `Приватность → Списки EasyPrivacy`). Это статические наборы правил `rulesets/*.json`. Основные страницы никогда не блокируются, исключения из списков (`@@`) соблюдаются.
- **Global Privacy Control** (`Приватность`, по умолчанию выключено). Добавляет заголовок `Sec-GPC: 1` и `navigator.globalPrivacyControl === true` на странице и в воркерах. Когда функция выключена, свойства в `navigator` нет.

#### Обновление списков

```
node tools/lists.mjs
```

Скрипт читает `vendor/lists/easylist.txt` и `vendor/lists/easyprivacy.txt` (их берут с https://easylist.to/) и пересобирает `rulesets/`. Если файлов нет, наборы собираются из встроенных доменов расширения. Конвертируются только фильтры, которые точно переводятся в DNR (`||host^` с типами, сторонностью, `$domain=`, `$important`, исключениями и `$document`). Всё остальное пропускается, поэтому правило никогда не блокирует больше исходного фильтра. Источник и версия записываются в `rulesets/lists-meta.json`, лицензия — в `rulesets/LICENSE-lists.txt`.

### Исправления архитектуры (после 2.0.0)

Ни одна подмена или защита не отключена и не ослаблена.

- Фокус: вкладка по-прежнему всегда «активна» (`hidden`, `visibilityState`, `hasFocus()`, события окна и документа, `window.focus/blur`). События фокуса элементов гасятся только при уходе или возврате окна, поэтому формы, меню, React и `input.focus()` работают.
- Скрытие подмены: `Function.prototype.toString` возвращает нативный текст с именем для всех обёрток. Раньше V8 показывал у Proxy `function () { [native code] }`. Конструкторы WebSocket, EventSource, Worker, SharedWorker и Request сохраняют `prototype.constructor`.
- Настройки: при обновлении сбрасываются только недопустимые значения, а не все настройки. Удалённые ключи отбрасываются. Профили с именованным пресетом браузера получают текущую версию.
- Версии UA берутся из реального движка, а не из зашитой Chrome 131. Профиль WebGL соответствует заявленной ОС: D3D11, Metal, OpenGL/Mesa или Adreno/Mali.
- Сеть: блокируются `0.0.0.0/8`, `[::]`, CGNAT `100.64/10` и их IPv4-mapped формы. Классификация адресов вынесена в общий `src/net-kind.js` для DNR и страницы.
- Исходящие данные: дополнительно учитываются WebSocket (подключение и `send`), EventSource и картинки-пиксели с параметрами в адресе.
- Service worker: статистика пишется пачками, а не на каждый заблокированный запрос. Политики воркеров встают в общую очередь. Косметический CSS и идентификаторы документов переживают засыпание worker. Сбой инициализации больше не ломает все страницы. Хост статистики проверяется по истории вкладки. Пауза не снимается при смене только `#фрагмента`.
- Политика шрифтов: кэшируются разбор `font-family` и вычисленный стиль элемента. Каждое измерение по-прежнему проверяется.

### Обновление 2.0.0 — технический аудит

Реализованы изменения по результатам внутреннего технического аудита с проверкой контрактов API.

- Приватный MessagePort вместо публичной конфигурации и статистики, минимальный runtime-конфиг, закрытые ShadowRoot и косметика через расширенческий CSS вне CSSOM страницы.
- Независимый шум Canvas на каждом чтении: маска не переносится с калибровочного изображения на другое. RGB-каналы независимы, прозрачность и крайние значения сохраняются. Режим домен/сеанс/страница задаёт базовый профиль и GPU; сами чтения с шумом теперь различаются. Это меняет прежнее поведение 1.5.0. Усреднение многих чтений всё ещё может уменьшить шум; абсолютная защита не обещается.
- Нативные формы функций, PermissionStatus и BatteryManager; состояния блокированного IDB-запроса без собственных полей. Согласованные строки Date, DST, локали Intl, кэш форматтеров и FontFaceSet.
- Более осторожные эвристики, квоты статистики и отчётов, HMAC вместо URL в worker policy, отсутствие повторной перестройки неизменившихся DNR. Referer учитывает исключения и паузу; остальные глобальные политики явно подписаны.
- Раздел «Исходящие данные» в настройках и попапе: метаданные попыток отправки без значений, предупреждение о пароле/карте на сторонний хост, доверенные получатели и блокировка будущих запросов. Новый модуль, аудиошум, connection и скрытие голосов по умолчанию выключены.

Начальное асинхронное окно доставки настроек, ранний srcdoc и полную невидимость исключить нельзя. До конфигурации сохраняются нативные значения; исключённый сайт не получает временно включённую подмену. После обновления расширения старая вкладка сообщает о необходимости обновить страницу. Эти ограничения перечислены и в матрице аудита.

### Обновление 1.6.0

В разделе «Фокус и видимость» появилась отдельная опция «Ограничить определение DevTools по размерам окна». Она изначально выключена и работает вместе с включённым модулем «Фокус и видимость». После включения обновите нужную страницу.

Опция согласует сообщаемые внешние размеры окна с областью страницы: разница `outerWidth - innerWidth` и `outerHeight - innerHeight` ограничивается диапазоном 0–96 CSS px. Это ограничивает типичные геометрические проверки боковой и нижней панели DevTools. Сама область страницы и её CSS-макет сохраняются. Same-origin iframe получают согласованные внешние размеры верхнего окна. При одновременной подмене размеров окна сохраняются значения профиля в настройках, а для внешних размеров применяется указанное ограничение.

Пауза вкладки, исключение домена и выключение модуля или расширения возвращают исходное поведение. Чтения защищённых внешних размеров учитываются в статистике фокуса. Опция предназначена для общей работы с сайтами и не содержит правил для конкретных доменов. Проверки через `debugger`, особенности консоли, задержки и другие признаки DevTools остаются возможными; невидимость подмены не гарантируется.

`npm.cmd run test:geometry -- --package` проверяет опцию на локальном стенде, в том числе отключение, iframe, сохранение настроек и совместимость с подменой отпечатка. Эта проверка включена в `npm.cmd run ci`.

### Обновление 1.5.0

Баннер интернет-угроз стал компактнее: заголовок 22 px, короткие подробности и две кнопки без нижней служебной строки. «Не показывать на этой странице» теперь сохраняется в `chrome.storage.session` для конкретного адреса и вкладки до закрытия вкладки или конца сеанса браузера. Обновление страницы и настроек не возвращает предупреждение. Другой адрес или другая вкладка не наследуют скрытие. Якорь `#…` не считается новой страницей. «Скрыть на 3 минуты» также переживает обновление и автоматически истекает. Настройки защиты и остальные модули не выключаются; данные сайта для хранения скрытия не используются.

Дополнительно адаптированы функции из [security-browser-ex, коммит 46c0f64](https://github.com/ppvikentiy/security-browser-ex/tree/46c0f64c3b469f9ced0dc7c881affbbf8054c4cf):

- Режим отпечатка «На сеанс браузера»: шум Canvas и выбор GPU постоянны для домена во всех его вкладках и поддерживаемых workers, включая обновления страницы. Исходное случайное значение хранится в `chrome.storage.session`, переживает остановку фонового worker и меняется в следующем сеансе браузера. Другие домены используют другое значение.
- Отдельный переключатель подмены CSS-запросов `matchMedia`, независимый от подмены размеров окна и плотности пикселей. Существующие настройки сохраняют прежнее поведение.
- Отдельная блокировка телеметрии в модуле рекламы, независимая от модуля «Приватность». Для совместимости она изначально выключена. Аналитические адреса дополнены Google Tag Manager, Facebook Connect, LinkedIn Insight, WordPress Stats и Plausible; основные домены социальных сетей не блокируются целиком.

Однострочные текстовые и числовые поля имеют одинаковый размер 340×42 px; многострочные поля — ширину 340 px и начальную высоту 112 px. На узких экранах поля занимают доступную ширину. Подтверждение сохранения в настройках и попапе исчезает через 4 секунды; ошибки и неприменённый профиль остаются видимыми. Исправлен возврат списков часового пояса и языка к первому пункту после применения; ручное значение также отображается в соответствующем списке.

### Обновление 1.4.0

Основная страница настроек сохраняет нашу структуру: крупный текст, горизонтальные разделители, открытые поля, исключения первыми в меню и заметное подтверждение сохранения. Настройки и попап используют общий `ui/theme.css`: одинаковые цвета, шрифты, кнопки, поля и переключатели в светлой и тёмной темах. Сохранён широкий ярко-красный баннер «Обнаружена угроза» с подробностями и кнопками по центру.

Оформление попапа перенесено из [security-browser-ex, коммит 46c0f64](https://github.com/ppvikentiy/security-browser-ex/tree/46c0f64c3b469f9ced0dc7c881affbbf8054c4cf): светлый градиент, полупрозрачная панель, зелёные переключатели и скруглённые кнопки. В нём доступны все девять наших модулей и общий выключатель, пауза вкладки и добавление сайта в исключения. Прокручивается только список модулей; действия и статус сохранения остаются видимыми. Для открытия задан независимый размер, после чего оболочка вписывается в фактическую высоту окна браузера. Обновления состояния сохраняют прокрутку и фокус переключателей. Недоступность текущей вкладки не мешает загрузке настроек. Узкие страницы настроек показывают подписи над текстовыми полями.

`ui/popup-ui.css` скопирован по MIT-лицензии с сохранением авторства Vikentiy Pachovskiy; исходная лицензия находится в `ui/REFERENCE-LICENSE.txt`. Код подмены отпечатка и ограничения шрифтов сохранён.

### Обновление 1.3.0

Исправлено ограничение шрифтов для проверок, использующих размеры HTML-элементов. Разрешённые семейства сохраняются, остальные заменяются следующими допустимыми семействами из CSS-списка либо `sans-serif`. Измерения DOM/Range и SVG используют этот резервный шрифт; такой же порядок применяется к `measureText`, `fillText` и `strokeText` в Canvas/OffscreenCanvas, включая поддерживаемые workers и same-origin фреймы. `FontFaceSet.check/load` ограничивает запросы запрещённых семейств, а `queryLocalFonts` фильтрует результат после обычной проверки разрешения браузером.

Для измеряемых элементов временно на время действия политики меняется только семейство шрифта. При отключении, паузе или изменении списка прежнее семейство восстанавливается; последующие изменения других CSS-свойств самим сайтом сохраняются. Ссылки на измеренные элементы слабые. Правка поля «Разрешённые шрифты» включает соответствующую группу, сохраняя положение общего переключателя отпечатка. Шрифты, которых нет в браузере, таким способом не устанавливаются. Это ограничение доступного набора, без полной эмуляции любой системы или всех способов измерения текста.

В живой проверке Pixelscan со списком `Arial` сканер показал только Arial, хеш списка изменился с `cf7c9a2fcb50d72e6ca6667d429af0a4` на `6fbda3a3567da6d01bc9da915e91d702` в тестовом профиле. Эти хеши — наблюдение одного окружения, не фиксированный результат для любого компьютера. [FontFaceSet.check сам по себе не является проверкой установки шрифта](https://developer.mozilla.org/en-US/docs/Web/API/FontFaceSet/check), поэтому проверки дополнены реальными измерениями DOM, SVG и Canvas.

«Исключения» перенесены в начало меню настроек. Предупреждение по эвристикам адреса/перехода стало ярко-красным и широким, с крупным заголовком «Обнаружена угроза», подробностями ниже и кнопками по центру. Критерии срабатывания описаны в разделе ограничений; предупреждение не выполняет антивирусный анализ содержимого сайта.

### Обновление 1.2.0

Исправлено чтение исходных идентификаторов через только что созданный same-origin iframe: при доступе через `contentWindow`/`contentDocument` User-Agent, платформа, экран, CPU, память и языки получают ту же конфигурацию. Вложенные same-origin фреймы также поддерживаются. Это дополняет обычную асинхронную доставку конфигурации в каждый фрейм, но не эмулирует весь движок и все API нового контекста.

Подмена Client Hints теперь действует и на объекты `navigator.userAgentData`, сохранённые сайтом до включения модуля. Подменяются свойства, `getHighEntropyValues` и `toJSON`, а после выключения возвращается нативное поведение. У Firefox/Safari Client Hints скрыты; ранее сохранённый объект при включённой подмене возвращает пустые метаданные, не раскрывая исходную Windows.

В списке «Операционная система» добавлена «Другая ОС». Поле имени принимает латинские буквы, цифры, пробел, точку, подчёркивание, плюс и дефис, до 100 символов. Применение профиля для Chrome, Edge или Firefox согласованно задаёт имя в User-Agent и `navigator.platform`, а при включённых Client Hints — также в JS и HTTP-платформе. Отдельные низкоуровневые поля по-прежнему меняют только соответствующий API: ввод текста в поле Client Hints сам по себе не переписывает User-Agent. Ручной User-Agent используется как задан пользователем.

Firefox в User-Agent не превращает Blink в Gecko. Сканер, проверяющий набор API и особенности движка, может продолжать показывать Chromium. Неизвестное имя ОС может не распознаваться классификатором сайта. В отдельной живой проверке Pixelscan профиль Chrome с именем `Vetrimus OS` отображён как `Chrome 131.0.0.0 on Vetrimus OS`; профиль Firefox/Linux отобразил Linux, но реальный движок остался Chromium. Готовность остальных проверок внешнего сервиса не гарантируется.

Исправлено необработанное `Extension context invalidated` после обновления/отключения расширения: синхронные ошибки `sendMessage` перехватываются, старый bridge прекращает запросы, убирает CSS/элементы защиты страницы и отправляет неактивную конфигурацию оставшимся API-перехватам. Показывается одно уведомление о необходимости обычного обновления страницы. Новую версию в уже открытый документ автоматически не внедряем; после обновления расширения обновите страницу сканера. Ошибки собственной CSP Pixelscan для аналитики Google не подавляются и политика сайта не ослабляется.

### Обновление 1.1.1

Настройки отпечатка показаны одним последовательным списком: без внутренних вкладок, сворачиваемых секций и скрытых полей User-Agent/Client Hints. Неприменимые поля остаются видны, но недоступны для редактирования. В статистике операции сразу показаны под итогами сайта, без кнопок раскрытия. Удалены состояние и обработчики этих разворотов; новые библиотеки не добавлены.

Основной текст и поля увеличены до 16 px, заголовки — до 28 px, пояснения и таблицы — до 14 px. Группы настроек разделены заметными горизонтальными линиями с отступами. Увеличен текст во всплывающем окне и навигации; на узком экране шрифт не уменьшается.

Сообщение «Изменения сохранены» стало крупнее и контрастнее. В настройках оно закреплено сверху и остаётся видимым при прокрутке; во всплывающем окне также используется заметный фон. Ошибки выделяются красным, ещё не применённый профиль браузера — отдельным состоянием. Профиль браузера сохраняется кнопкой «Применить профиль», остальные поля — автоматически. Сообщение об успешном сохранении появляется после завершения всех текущих сохранений.

### Обновление 1.1.0

Добавлены OffscreenCanvas (чтение пикселей и экспорт PNG/Blob), классические и модульные Worker/SharedWorker, совместимый асинхронный отказ IndexedDB и согласование `permissions.query` с ограничениями камеры, микрофона и геолокации. Удерживаемый объект PermissionStatus возвращает актуальное состояние и отправляет `change` при переключении ограничения. Ограничение IndexedDB выдаёт `IDBOpenDBRequest` со стадиями pending/done и одним событием error, без удаления данных.

Изменение параметров отпечатка сохраняет его переключатель. Изменить активацию можно явной командой переключателя, применением профиля (включение) или сбросом этого модуля (выключение). Ошибка сохранения восстанавливает последнее подтверждённое значение, включая изменения из другого окна настроек. Проверены редактирование через интерфейс, повторное открытие настроек и сохранение включённого модуля после перезапуска браузера.

Переключатель подмены workers расположен во вкладке «Браузер». Поддерживаются User-Agent/Client Hints, CPU, память, языки, часовой пояс, WebGL и OffscreenCanvas в поддерживаемых worker API. Изменения доставляются существующим workers через отдельные MessagePort. Ограничения IndexedDB и Cache API внутри защищённых workers относятся к модулю «Устройства и данные».

Статистика по домену раскрывается нажатием на его имя: внутри перечислены категории, операции API и их счётчики. Раскрытие сохраняется при поступлении новых событий. Детализация ограничена 100 операциями на категорию; старые записи без детализации остаются доступны. Встроенные списки расширены до 20 рекламных и 35 аналитических доменов, 23 CSS-правил. Основные домены Facebook, Google, Twitter и LinkedIn целиком не блокируются.

Передача конфигурации между isolated world и MAIN world использует HMAC-SHA256, отдельные назначения подписи для двух направлений и возрастающий номер сообщения. Ключ создаётся отдельно для каждого документа и передаётся однократным синхронным событием document_start, которое ранний capture-обработчик скрывает от последующих слушателей страницы. Подделанные сообщения и повторы игнорируются. Это защита канала настроек, а не полная изоляция от кода, исполняемого в том же MAIN world.

Для выбора совместимого способа запуска workers добавлено разрешение `webRequest`: расширение читает заголовки CSP документов и сохраняет только итог разрешённости запуска. Тела ответов документов не собираются, CSP не изменяется. Возможности выбраны после сравнения с [security-browser-ex, коммит 46c0f64](https://github.com/ppvikentiy/security-browser-ex/tree/46c0f64c3b469f9ced0dc7c881affbbf8054c4cf); реализация встроена в текущие независимые модули.

### Обновление 1.0.2

Интерфейс переработан в обычные настройки со списком модулей и компактными строками параметров. В разделе отпечатка четыре вкладки: браузер, устройство, графика, языки и время. Служебные статусы глобальных политик показываются рядом с переключателем только при ошибке, управлении другим расширением или запрете администратора. Кнопки перезагрузки сайта и выбор «последней вкладки» удалены.

Вкладка «Браузер» позволяет выбрать готовый профиль Chrome, Microsoft Edge, Firefox или Safari, либо вручную задать семейство, версию и систему. Версия Chromium для Edge задаётся отдельно. Пресеты — фиксированные примеры с явно указанными версиями, а не автоматически обновляемый список последних выпусков. Доступны Windows, macOS, Android и Linux; профиль Safari использует macOS.

«Применить профиль» согласованно меняет JS User-Agent/appVersion, HTTP User-Agent, платформу, vendor и Client Hints, включая бренд и полные версии. У Edge бренд Microsoft Edge; у Firefox/Safari Chrome Client Hints скрываются в JS и удаляются из запросов. В раскрывающемся поле User-Agent можно сохранить собственную строку; известное семейство определяется из неё. Для произвольного браузера доступны собственный бренд и выбор Client Hints. Применение включает модуль и обе группы подмены браузера, сохраняя общий выключатель и остальные настройки.

Это подмена идентификаторов, а не смена движка браузера: Blink не превращается в Gecko/WebKit, набор API, поведение движка и все способы определения реального браузера не эмулируются.

Когда модуль сетевой защиты выключен, fetch/sendBeacon возвращают нативные функции браузера. CSP сайтов не изменяется: например, запрет Pixelscan на запрос к `region1.google-analytics.com` продолжает действовать. Сайт может выводить такой отказ аналитики в консоли независимо от работы подмены.

### Обновление 1.0.1

Светлая тема используется по умолчанию; тёмная доступна в общих настройках. Исправлена ширина переключателей внутри формы отпечатка.

В разделе отпечатка есть отдельная группа **User Agent (метод JS)**: она управляет `navigator.userAgent` и `navigator.appVersion`. Группа «Браузер и система» управляет HTTP User-Agent, платформой и Client Hints. Применение профиля браузера включает модуль и обе группы; остальные профили включают соответствующие группы. Общий выключатель расширения сохраняет приоритет. Ручная правка параметров переводит профиль в ручной режим.

Для проверки на сканере включите модуль и примените нужный профиль. Уже рассчитанные результаты сканера могут оставаться прежними до обычного ручного обновления его страницы.

Блокировка localStorage/sessionStorage возвращает совместимый пустой интерфейс: `getItem`/`key` возвращают `null`, `length` равен нулю, записи, удаления и `clear` игнорируются. Это предотвращает `Uncaught SecurityError: Blocked by Browser Security Shield` при обычных обращениях сайта к хранилищу. Исходные данные сохраняются и возвращаются после отключения ограничения.


---

## Лицензия

Browser Security Shield распространяется на условиях GNU General Public License версии 3 ([LICENSE](LICENSE)). Сторонние компоненты и их лицензии перечислены в [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
