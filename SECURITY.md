# Browser Security Shield — Security and Data Processing Policy

| | |
|---|---|
| Document version | 1.13 |
| Effective date | 15 December 2026 |
| Applies to | Browser Security Shield, version 3.0.1 and every later version until this Policy is replaced |
| Languages | English (Part A) and Russian (Part B). Clause A.18 / Б.18 determines which version prevails |

Русская версия — [Часть Б](#часть-б-русская-версия).

---

# Part A. English version

## A.1. Definitions

In this Policy the following terms have the following meanings. Defined terms are capitalised wherever they are used.

1.1. **"Extension"** means the browser extension "Browser Security Shield" in the version installed on the Device, including its source code, its bundled data files and its user interface.

1.2. **"Developer"** means Vikentii Pachovskii, the creator and copyright holder of the Extension, and, collectively with him, every other person who holds copyright in a contribution to the Extension as identified in the source files as "Browser Security contributors". The Developer acts as a natural person and not as a legal entity unless a later version of this Policy states otherwise.

1.3. **"User"** means the natural person who installs, configures or uses the Extension on a Device.

1.4. **"Device"** means the computer or other equipment, together with the operating system and the Browser, on which the Extension is installed.

1.5. **"Browser"** means the Chromium-based web browser (Google Chrome, Microsoft Edge or another compatible browser) in which the Extension runs.

1.6. **"Website"** means any web page, frame, script or server that the User accesses or that is accessed on the User's behalf while browsing with the Browser, other than pages of the Extension itself.

1.7. **"Third Party"** means any person or entity other than the User and the Developer, including operators of Websites.

1.8. **"Data"** means any information processed by the Extension, irrespective of whether it identifies a person.

1.9. **"Personal Data"** means Data relating to an identified or identifiable natural person. For the purposes of this Policy, addresses (URLs) and host names of Websites visited by the User are treated as Personal Data.

1.10. **"Processing"** means any operation performed on Data, including reading, recording, storing, modifying, transmitting and deleting.

1.11. **"Local Storage"** means the storage area `chrome.storage.local` that the Browser allocates to the Extension on the Device.

1.12. **"Session Storage"** means the storage area `chrome.storage.session` that the Browser allocates to the Extension on the Device and keeps in memory only.

1.13. **"Volatile Memory"** means the working memory of the Extension's background component (service worker) and content scripts, which is released when the respective component stops.

1.14. **"Protective Function"** means a function of the Extension described in clause A.9.

1.15. **"Module"** means a group of Protective Functions that the User switches on or off as a unit in the Extension's settings.

1.16. **"Repository"** means the source-code repository of the Extension at https://github.com/ppvikentiy/browser-security, or any location that the Developer designates as its successor in that Repository.

## A.2. Status and scope of this Policy

2.1. This Policy describes (a) which Data the Extension processes, for which purposes, where and for how long; (b) which Data the Extension transmits and to whom; (c) which risks the Protective Functions address and which risks they do not address; (d) the responsibility of the User for the lawful use of the Extension; (e) the procedure for reporting security vulnerabilities.

2.2. This Policy applies exclusively to the Processing performed by the Extension. It does not apply to Processing performed by the Browser, by the operating system, by other extensions, by Websites or by the distribution platform from which the Extension is installed (for example, the Chrome Web Store). Each of these is governed by its own terms.

2.3. This Policy is an informational statement of how the Extension operates. It does not create a contract between the Developer and the User, does not grant the User any licence and does not extend or limit the rights granted by the GNU General Public License version 3 (the "GPL"), under which the Extension is distributed. In the event of a conflict between this Policy and the GPL regarding the use, copying, modification or distribution of the Extension, the GPL prevails.

2.4. The descriptions in this Policy correspond to the source code of the Extension version stated in the header. If the User installs a modified version of the Extension that was not published by the Developer, this Policy does not apply to that modified version.

## A.3. Data processed by the Extension

3.1. The Extension processes only the Data listed in clauses 3.2 to 3.4. The Extension does not process any other Data.

3.2. **Data stored in Local Storage.**

| No. | Data | Purpose | Retention | Deletion |
|---|---|---|---|---|
| 3.2.1 | Settings: the state of every Module and option, the values of the spoofing profile, the lists of domains and CSS selectors entered by the User | To apply the configuration chosen by the User | Until the User changes the settings or removes the Extension | Resetting a Module in the settings; removing the Extension |
| 3.2.2 | Statistics, only while the User has switched the collection of statistics on (it is off by default): for each Website host on which a Protective Function acted, the number of actions per category, the names of the intercepted interfaces (for example, `canvas.read`) and the time of the last update. The Statistics therefore contain the host names of Websites visited by the User and constitute a partial record of the User's browsing | To display to the User how often the Protective Functions acted | At most 300 hosts are kept; when the limit is exceeded, the least recently updated hosts are deleted; entries not updated for 30 days are deleted when the Extension's background component next starts | The "Clear statistics" button; switching the collection of statistics off, which deletes the Statistics and the counters under 3.3.4; removing the Extension. Statistics stored by earlier versions of the Extension are deleted when the background component starts while the collection is off |

3.3. **Data stored in Session Storage.** Session Storage is cleared by the Browser when the Browser is closed and when the Extension is updated, reloaded, disabled or removed.

| No. | Data | Purpose | Retention |
|---|---|---|---|
| 3.3.1 | The identifier and the full address (URL) of each tab paused by the User | To suspend the Protective Functions in that tab | Until the address of the tab changes (a change of the fragment after `#` only is not a change of address), until the tab is closed or until Session Storage is cleared |
| 3.3.2 | The tab identifier, the page address without the fragment, and the dismissal state of a warning | To keep a warning hidden after the User dismissed it | Until the tab is closed or Session Storage is cleared; at most 50 entries per tab |
| 3.3.3 | The number of redirects and host changes during the last navigation of each tab | To evaluate the redirect signal of the suspicious-address warning | Until the next navigation of the tab, until the tab is closed or Session Storage is cleared |
| 3.3.4 | Per-tab counters of protection actions, only while the collection of statistics is on | To display the number on the Extension icon | Until the next navigation of the tab, until the tab is closed or Session Storage is cleared |
| 3.3.5 | Outgoing-data report (only while the "Outgoing data" Module is on): the host of the page, the host of the recipient, the distinct names (not values) of the transmitted fields determined under clause 3.4(f), at most 32 distinct names per record, the categories determined under clause 3.4(f)(6), the kind of transmission (`fetch`, `xhr`, `beacon`, `form`, `websocket`, `eventsource`, `image`), the method (for HTTP requests, the HTTP method; for messages sent over a WebSocket connection, `SEND`), the size determined under clause 3.4(f)(7) or an indication that the size is unknown, the script origin determined under clause 3.4(f)(8), an indication that the record is incomplete in the cases listed in clause 3.4(f)(5), the number of attempts and the time. Transmissions of one tab are combined into one record only if they have the same host of the page, host of the recipient, exactly the same set of names, the same categories, kind, method and script origin; in that case the number of attempts of the record is increased and its size is the sum of their sizes (unknown if any of these sizes is unknown). Transmissions that differ in any of these items form separate records. A record therefore never contains more than 32 distinct names | To display to the User which field names a page attempted to send and to which hosts | 30 minutes from the last attempt (deleted no later than the next read or write of the report after that period); at most 100 entries per tab; deleted when the tab is closed or Session Storage is cleared |
| 3.3.7 | Browser document identifiers, or a keyed hash (HMAC-SHA-256) of the document address, together with a yes/no compatibility flag derived from the document's Content Security Policy | To decide whether worker scripts of the document may be protected | Until Session Storage is cleared; at most 1,024 entries |
| 3.3.8 | Keyed hashes of worker script addresses and the temporary `blob:` addresses created for them | To share one protected worker between tabs of the same Website | Until Session Storage is cleared; at most 512 entries |
| 3.3.9 | A randomly generated 256-bit key | To derive per-Website values for the "for this session" fingerprint mode. In that mode the replaced values that a Website receives remain the same throughout the Browser session and differ between Websites | Until Session Storage is cleared |
| 3.3.10 | The text of CSS rules inserted to hide advertising elements, with tab, frame and document identifiers | To remove those rules when the configuration changes | Until the tab is closed or Session Storage is cleared; at most 4,000 entries |
| 3.3.11 | Host names of Websites for which the User chose "Don't show on this site (session)" in a warning | To keep warnings hidden for those Websites in every tab | Until Session Storage is cleared; at most 500 hosts |
| 3.3.12 | Host names that answered a public page from a local network address (only while the "Network" Module and its option "Block names that turned out local" are on) | To block later requests to those names under clause 9.2.3 | Until Session Storage is cleared; at most 200 names |
| 3.3.13 | Per tab: which kinds of workers on the current page run without protection and why (for example "SharedWorker, tabs with different settings"); no addresses | To show this in the popup | Until the tab navigates or closes; at most 10 entries per tab |

The User deletes the report under 3.3.5 at any time with the "Clear session report" button.

3.4. **Data processed in Volatile Memory only.** The Extension reads the following Data while it operates and does not write it to Local Storage or Session Storage, except as stated in clauses 3.2 and 3.3:

(a) the addresses of tabs and frames, to determine the Website to which the settings, pauses and exclusions apply;

(b) the response headers of documents and frames, of which only the `Content-Security-Policy` header is evaluated: its directives `worker-src`, `child-src`, `script-src`, `default-src`, `connect-src` and `require-trusted-types-for` are parsed to derive the yes/no flag stored under 3.3.7; the header value itself is not stored;

(c) top-level redirect events for the address heuristics and navigation errors for link unwrapping; no original HTTP address is retained for HTTPS fallback;

(d) the host names of the last four top-level documents of each tab, to verify the origin of statistics reported by a page;

(e) the configuration and the statistics exchanged between the Extension's components;

(f) when the "Outgoing data" Module is on, the following Data, read inside the page solely to produce the metadata listed in 3.3.5:

  (1) for HTTP requests sent with `fetch`, `XMLHttpRequest` and `navigator.sendBeacon`, the request body: a text string of at most 65,536 characters is parsed under item (4); for a `FormData` or `URLSearchParams` object, the names of its entries are read; for a `Blob`, `ArrayBuffer`, typed array or `DataView`, only the size is determined; bodies supplied as `Request` objects or data streams are not read;

  (2) for WebSocket connections: when a connection is opened, the host and the names of the query-string parameters of the connection address; for each message sent with `WebSocket.send`, a text message of at most 65,536 characters is parsed under item (4) and for a binary message only the size is determined; the names of the query-string parameters of the connection address are not added to the records of individual messages; messages received by the page are not read;

  (3) for submitted forms, the names and input types of the first 256 elements of the form, but not their values; for HTTP requests with the method `GET` or `HEAD`, for `EventSource` connections and for image addresses set by the page, the names of the parameters in the query string of the address; for HTTP requests with any other method, the query string is ignored entirely: it is not read and no parameter names are taken from it;

  (4) parsing of text: if the text, ignoring leading white space, begins with `{` or `[`, the names are the keys of JSON objects at every nesting level, in their order of appearance; otherwise the text is split at `&` and the names are the parts before `=`; a name is recorded only if it consists of at most 64 Latin letters, digits and the characters `_ . [ ] -` and begins with a letter or `_`; a repeated name is recorded once; values are not used and are discarded immediately;

  (5) limit and incompleteness: a transmission is one HTTP request, one form submission, one opening of an `EventSource` or WebSocket connection, one image address or one WebSocket message; for each transmission, at most 32 distinct names are recorded from all of its sources taken together (body, entries, form elements and query string), in the order in which they are read; the record is marked as incomplete if a transmission contains more than 32 distinct names, if a text exceeds 65,536 characters (in that case neither names nor size are determined for that text) or if a form has more than 256 elements;

  (6) the categories (`email`, `phone`, `card`, `password`) are determined by matching the recorded names against fixed patterns; for forms, also from the input types `password`, `email` and `tel` of elements whose names are recorded; for all other transmissions, from the names only; a record with names that match no pattern receives the category `other`; a record without names receives no category; field values are not used;

  (7) the size is: for text of at most 65,536 characters, the number of bytes of its UTF-8 encoding; for binary data, the value of `Blob.size` or the `byteLength` of the `ArrayBuffer`, typed array or `DataView`; for a transmission without a body, zero; the limit of 65,536 applies to the number of characters, not bytes. The size is recorded as unknown, and no number is stored, for a text longer than 65,536 characters, for a form submission, for a request supplied as a `Request` object with a method other than `GET` or `HEAD` whose body is not given separately, and for a size greater than 100,000,000 bytes;

  (8) the script origin is the host of the address of the external script that was executing synchronously when the transmission started (the Browser's `document.currentScript`); in all other cases, including inline scripts and code running later in event handlers or timers, the script origin is recorded as unknown.

Field and parameter values contained in such bodies, messages, forms and addresses are not copied, stored or transmitted;

(g) when the User uses the copy helper, the visible text of the element selected by the User, which is written to the clipboard and is not retained;

(h) the original values returned by the interfaces that a Protective Function replaces; these values are read only to preserve the standard error behaviour of the interfaces and are discarded immediately;

(i) the major version number of the Browser, which is used to compute the default browser-profile values; these values are stored as part of the settings under 3.2.1;

(j) the addresses of worker scripts that a Website starts, to decide under clause 5.2(b) whether the worker can be protected, and, from the response to the request under clause 5.2(b)(1), only the HTTP status code and whether a `Content-Security-Policy` header is present; unlike item (b), the content of that header is not parsed; for shared workers, the address is passed to the background component, which stores only a keyed hash of it under 3.3.8;

(k) when the function under clause 9.2.13 is switched on, the address of a link to a redirect page when the User activates it or when a tab starts navigating to it, and the destination address contained in it, to open the destination under clause 5.2(d); the link in the page is changed to point to the destination; these addresses are not stored.

(l) while the "Network" Module and its option "Block names that turned out local" are on, the IP address from which the Browser received each response, together with the address of the request and of the page; only a host name that answered a public page from a local address is stored (clause 3.3.12);

Volatile Memory is released when the respective component stops. The Browser stops the background component after a period of inactivity.

## A.4. Data not processed

4.1. The Extension does not read, record, store or transmit the following Data, except as expressly stated in clauses 3.4(f) and 3.4(g):

(a) the values entered into form fields, including passwords, payment card numbers, e-mail addresses and telephone numbers; where a request body is read under clause 3.4(f)(1), the values contained in it are discarded immediately after the field names have been extracted;

(b) the contents of Web pages, response bodies, files and data streams; request bodies are processed only as stated in clause 3.4(f) and are not stored or transmitted;

(c) cookies, authentication tokens and browser credentials; the Extension has no access to the values of cookies; where the Browser attaches cookies to a request that the Extension initiates under clause 5.2(b), the Browser does so in the same way as for requests of the page, and the Extension neither sees nor receives those cookies;

(d) the browsing history of the Browser; the Statistics under clause 3.2.2 nevertheless contain the host names of Websites on which a Protective Function acted during the last 30 days and thus constitute a partial record of visited Websites;

(e) the contents of the clipboard (the Extension writes to the clipboard only when the User invokes the copy helper and never reads from it);

(f) the User's geographic location, camera images, microphone audio and screen contents;

(g) any hardware or software identifier of the Device; clause A.3.4(i) is not an identifier within the meaning of this subclause.

4.2. The Extension does not create any persistent identifier of the User or of the Device. The random key under clause 3.3.9 and the keyed hashes under clauses 3.3.7 and 3.3.8 exist only until Session Storage is cleared, are not transmitted by the Extension and are not linked to the User. The Extension does not use `chrome.storage.sync`; the Extension's Data is not synchronised between Devices by the Extension.

## A.5. Transmission of Data

5.1. **No transmission to the Developer; transmission to Websites only as stated in clause 5.2.** The Extension does not transmit any Data to the Developer or to any server operated by or on behalf of the Developer. The Extension does not transmit any Data to any Third Party, except the network activity towards Websites described in clause 5.2. The Extension contains no telemetry, analytics, advertising, error-reporting or remote-configuration functions. The Extension executes only code contained in its installation package and does not download any code for its own execution; code of Websites is executed only as stated in clause 5.2(b). The filter lists used by the Extension are included in the installation package and are changed only by installing a new version of the Extension.

5.2. **Network activity on Websites.** In the course of the User's browsing, and only towards the Websites that the User accesses, the Extension performs the following network activity:

(a) **Modified requests.** Depending on the Modules switched on, the Extension adds, removes or changes the request headers `User-Agent`, `Sec-CH-UA-*`, `Accept-Language`, `Referer`, `Sec-GPC` and `X-Client-Data`, removes the parameters listed in its source code (for example, `utm_source`, `fbclid`, `gclid`) from page addresses before the request is sent, blocks requests, and changes the protocol of top-level navigations from HTTP to HTTPS. The spoofed values configured by the User are thereby transmitted to Websites.

(b) **Worker scripts.** When a Website creates a worker that the Extension protects, the Extension (1) sends from the page one additional `GET` request for the worker script to the origin of the page in order to check the HTTP status code and whether the response contains a `Content-Security-Policy` header (clause 3.4(j)); the content of that header is not parsed; the Browser attaches the cookies of that origin to this request in the same way as to any request of the page; the response body is discarded without being read; and (2) runs the Extension's protective code in the worker created by the Website and then loads and executes the Website's own worker script in that worker, as requested by the Website. No Data other than the request itself is sent, and the content of the worker script is not stored.

(c) **HTTPS errors.** HTTPS errors remain on the browser error page. The Extension never automatically retries over HTTP or creates an exception after a failure. To use HTTP, explicitly disable HTTPS upgrade or add the host to the threat module exceptions, then navigate again. Browser security restrictions still apply.

(d) **Redirect pages.** If the function under clause 9.2.13 is switched on, the request to a redirect page listed in that clause is not sent: the link is changed before the click is processed, or the top-level request is blocked, and the Extension instead instructs the Browser to open the destination address contained in the redirect address (`tabs.update`). The redirect service therefore receives no request; the destination Website receives an ordinary request from the Browser.

(e) **Settings attached to documents.** So that the Protective Functions apply to the first script of a page, the Extension has the Browser add an entry to the `Server-Timing` header of the responses with documents and frames. This happens inside the Browser: nothing is sent to the server. The entry contains the switches and values of the "Focus", "Fingerprint", "Network", "Devices and data" Modules and the related switches of "Ads", "Privacy" and "Outgoing data" that apply to that page, including the spoofed values configured by the User; it contains no domain lists and no session seed. The Extension hides the entry from the page's performance interface, but a script specifically designed for this may still obtain it. The Browser keeps the corresponding header rules on the Device between Browser restarts.

5.3. **Browser and platform.** The Browser and the distribution platform may themselves transmit information about installed extensions (for example, to check for updates). This transmission is performed by the Browser and the platform, not by the Extension, and is outside the scope of this Policy (clause 2.2).

## A.6. Changes to Browser-wide settings

6.1. When the User switches on the corresponding option, the Extension changes the following Browser-wide settings through the `chrome.privacy` interface: (a) the WebRTC IP handling policy; (b) hyperlink auditing (`<a ping>`); (c) network prediction; (d) the advertising features of the Browser (Topics, Protected Audience and ad measurement), where the Browser provides them. While the "With VPN" mode of the Enhanced protection Module is on, the Extension sets the WebRTC IP handling policy to its strictest value (`disable_non_proxied_udp`) and switches network prediction off, irrespective of the options under (a) and (c).

6.2. These settings apply to all tabs, irrespective of pauses and exclusions. The Extension releases its control of each setting when the User switches the corresponding option or the master switch off.

6.3. Other extensions and administrative policies of the Browser may take precedence over the Extension. The Extension displays the current state of control in its settings.

## A.7. Access control of stored Data

7.1. Local Storage is restricted to trusted contexts of the Extension (`TRUSTED_CONTEXTS`). Websites and content scripts cannot read it.

7.2. Only the background component of the Extension writes to Local Storage and Session Storage. Commands that change settings, statistics or stored state are accepted only from the pages of the Extension's own user interface.

7.3. Data exchanged between the Extension's components inside a Web page is transmitted over a private message channel authenticated with HMAC-SHA-256, using a random key generated for each document, and is protected against replay. The configuration is not published through public DOM events or global variables.

## A.8. Rights and controls of the User

8.1. The User may at any time: (a) switch any Module or the entire Extension off; (b) pause the Extension for a tab; (c) exclude a Website; (d) clear the statistics or switch their collection off; (e) clear the outgoing-data report; (f) hide warnings for a Website for the Browser session or permanently; (g) remove the Extension.

8.2. Removing the Extension causes the Browser to delete Local Storage and Session Storage of the Extension. Closing the Browser deletes Session Storage.

8.3. The Extension does not transmit any Data to the Developer (clause 5.1). Consequently, the Developer does not hold Data that the Extension processes and is unable to provide, correct or delete such Data on request. Data stored by the Extension (clauses 3.2 and 3.3) is located on the Device and is under the User's control. Data transmitted to Websites under clause 5.2 is received by the Websites and is subject to their terms and to the law applicable to them; the Extension and the Developer have no control over it after transmission. Information that a person sends to the Developer voluntarily, in particular a vulnerability report under clause A.15, is not Data processed by the Extension; it is received through the Repository and is subject to the terms of the service that hosts the Repository.

## A.9. Protective Functions

9.1. Each Protective Function operates only while (a) the Extension is switched on, (b) the corresponding Module and option are switched on, (c) the tab is not paused, (d) the Website is not excluded and (e) the Website is not in the list of sites where the User has switched that Module off. The bundled filter lists of the "Ads & popups" and "Privacy" Modules are lifted for a Website only when it is in that list of every Module whose bundled list is on. Clause A.6.2 applies to Browser-wide settings.

9.2. The Protective Functions are:

| No. | Risk addressed | Protective Function | Module |
|---|---|---|---|
| 9.2.1 | A Website determining that the User has switched to another tab or window | Hides the visibility and focus state of the window and document and suppresses the corresponding events of the window, the document and, when caused by a window switch, of page elements | Focus and visibility |
| 9.2.2 | Passive identification of the Browser by its technical characteristics | Replaces the values returned by the interfaces for screen and window size, device pixel ratio, CPU cores, memory, battery, WebGL graphics vendor, Canvas and OffscreenCanvas pixel data, time zone and date formatting, navigator properties (user agent, platform, vendor, languages, touch points), User-Agent Client Hints, fonts, network connection, offline audio, audio analysis, speech voices and, in the "Hardware" group, WebGPU adapter information, keyboard layout, multi-screen information, storage quota and JavaScript memory limit, including in worker scripts to which clause A.10.1(h) does not apply. In the "for this session" mode the values remain the same for a Website throughout the Browser session (clause 3.3.9) | Fingerprint |
| 9.2.3 | A public Website sending requests to devices and services in the User's local network | Blocks requests from public Websites whose destination address, as written in the request URL, is the name `localhost` (including names ending in `.localhost`) or a loopback, private, link-local, CGNAT or unique-local IP address. The check applies to the address written in the URL, not to the IP address to which a host name resolves (clause A.10.1(e)). A host name that answered a public page from such an address is blocked for later requests until the end of the session; the first request has already reached the device | Local network |
| 9.2.4 | Disclosure of local IP addresses through WebRTC | Applies the Browser's WebRTC IP handling policy | WebRTC |
| 9.2.5 | Advertising, advertising windows and requests to known tracking services | Blocks requests to hosts on the built-in lists and on the bundled EasyList and EasyPrivacy lists, hides advertising elements, restricts windows opened without a recent user action | Ads and popups; Privacy |
| 9.2.6 | Tracking identifiers in page addresses | Removes the parameters listed in the source code from page and frame addresses | Privacy |
| 9.2.7 | Transmission of the referring address, link-auditing pings and speculative connections | Removes the `Referer` header; switches off hyperlink auditing and network prediction | Privacy |
| 9.2.8 | Sale or sharing of Personal Data by Websites in jurisdictions that recognise the Global Privacy Control signal | Sends `Sec-GPC: 1` and exposes `navigator.globalPrivacyControl = true`. The legal effect of the signal is determined by the law applicable to the Website, not by the Extension | Privacy |
| 9.2.9 | Unencrypted connections to Websites that support HTTPS | Opens top-level `http://` addresses over HTTPS, without automatic HTTP fallback (A.5.2(c)) | Suspicious sites |
| 9.2.10 | Access by Websites to storage, camera, microphone, screen capture and location | Returns a denial to the corresponding interfaces | Devices and data |
| 9.2.11 | Transmission, to a host other than the page's host, of fields that appear to contain passwords or payment card data | Records the attempt in the outgoing-data report when the name of a transmitted field, or for forms its input type, indicates a password or a payment card (for example, an input of type `password` or a field named `card_number`), displays a warning and, on the User's instruction, blocks future requests to that host. The determination is based on field names and input types only (clause 3.4(f)(6)); field values are not used for it, and the Extension cannot confirm which data was actually sent | Outgoing data |
| 9.2.12 | Visiting addresses with characteristics commonly used for phishing | Displays a warning based on the characteristics of the address | Suspicious sites |
| 9.2.13 | Services recording which link the User followed through their redirect pages | Opens links to the redirect pages of Google (`/url`), Facebook and Messenger (`l.php`), Instagram (`l.instagram.com`), VK (`away.php`), YouTube (`/redirect`) and Steam (`linkfilter`) directly at their destination (clause 5.2(d)). Short links whose destination is not contained in the address are not affected | Privacy |
| 9.2.14 | Identification of the Browser by Google services through the `X-Client-Data` header | Removes the `X-Client-Data` header from requests | Privacy |
| 9.2.15 | Scripts of services that specialise in browser fingerprinting | Blocks requests to the hosts of such services and to their libraries on public code distribution networks (CDN) | Privacy |
| 9.2.16 | Reading of the clipboard by a Website without the User's action, and replacement of text that the User copies from a page | Rejects clipboard reading and writing through the asynchronous clipboard interface unless the User has just clicked or pressed a key on the page; prevents page handlers from changing text copied from non-editable content (input fields and editors are not affected) | Devices and data |
| 9.2.17 | Counters and advertising networks of the rule sets selected by the User | Blocks requests to the hosts of the selected rule set, except top-level pages opened by the User. Set 1: `mc.yandex.ru`, `mc.yandex.com`, `an.yandex.ru`, `adfox.ru`, `top-fwz1.mail.ru`, `ad.mail.ru`, `counter.rambler.ru`, `counter.yadro.ru`, `rutarget.ru`, `adriver.ru`, `betweendigital.com`, `tns-counter.ru`, `mc.webvisor.org`, `mc.webvisor.com`, `yabs.yandex.ru`, `bs.yandex.ru`, `sync.rambler.ru`, `kraken.rambler.ru`, `ssp.rambler.ru`, `xray.mail.ru`, `r3.mail.ru`, `stat.radar.imgsmail.ru`, `stats.vk-portal.net`, `apptracer.ru`, `buzzoola.com`, `digitaltarget.ru`, `otm-r.com`, `ssp-rtb.sape.ru`, `cdn-rtb.sape.ru`, `acint.net`, `a.mts.ru`, `bumlam.com`, `upravel.com`, `programmatica.com`, `adhigh.net`, `hybrid.ai`, `skcrtxr.com`, `adx.com.ru`, `targetads.io`, `smi2.ru`, `24smi.net`, `gnezdo.ru`, `log.rutube.ru`, `stats.mos.ru`, `cnt.rambler.ru`, `rs.mail.ru`, `smi2.net`, `stat.media`, `mytopf.com`, `dmp.sbermarketing.ru`, `utraff.com`; on `vk.com` and `vk.ru`, only addresses containing `/rtrg` | Enhanced protection |
| 9.2.18 | Use of services that are required by the law applicable to them to store user data and provide it to public authorities on request | Displays a warning at the top of the page when the User opens a Website of the selected rule set or a Website entered by the User. The Website is not blocked. Set 1: `vk.com`, `vk.ru`, `ok.ru`, `mail.ru`, `yandex.ru`, `ya.ru`, `dzen.ru`, `max.ru`. The warning states the Developer's assessment of the legal obligations generally applicable to such services; it is not a statement about the processing of any specific Data by the Website | Enhanced protection |
| 9.2.19 | Connections and requests of the Browser that bypass a VPN or proxy used by the User | The "With VPN" mode under clause A.6.1. The Extension does not provide a VPN, does not change the User's IP address and does not configure DNS | Enhanced protection |

## A.10. Exclusions

10.1. The Extension does not address, and the Developer makes no statement that the Extension prevents, the following:

(a) identification of the User or the Device by IP address, DNS queries, TLS or HTTP/2 characteristics, or any other network-level characteristic;

(b) identification by a script that is specifically designed to detect the Protective Functions, including by examining property descriptors, timing, layout geometry or repeated reads; the Protective Functions do not guarantee anonymity and do not conceal automated use of the Browser;

(c) the observation of original values by scripts in documents to which the settings under clause 5.2(e) are not attached, until the Extension's configuration reaches the page: documents served by a Website's own service worker, documents without a network response (`about:blank`, `srcdoc`, `blob:`, `data:`) unless protected through their parent page, and pages that were already open when the Protective Functions were switched on or changed (reload them);

(d) malicious software, exploits, phishing content and fraudulent Websites; the Extension does not use reputation databases and does not analyse files, certificates or page content; warnings under 9.2.12 are based on the address only and may be absent for harmful addresses and present for harmless ones;

(e) the first request to a host name other than an IP address or `localhost` that resolves to a local network address (including DNS rebinding); the Extension does not perform or observe name resolution before a request is sent and learns the address only from the answer. Before that, such requests are stopped only by the Browser's own local network protection (in Chrome 142 and later, unless the User allowed the Website to access the local network);

(f) Data that the User submits to a Website, including to the Website's own host; the outgoing-data report records attempts identified by field names only and does not confirm delivery;

(g) cookies, local storage of Websites created before the "Devices and data" Module was switched on, server-side tracking and exchanges of Data between Websites;

(h) service workers of Websites, workers created before the Protective Functions were switched on, workers of documents whose security policy does not permit protection, workers from another origin, and a shared worker whose tabs require different values; except for workers created before the Protective Functions were switched on, these cases are listed in the popup as "Not protected on this page";

(i) filter-list rules other than host-based rules;

(j) other browser extensions, the Browser, the operating system and the Device, including when any of them is compromised;

(k) links whose destination is not contained in the address (for example, short links), the storage of identifiers in the HTTP cache by Websites (ETag tracking), which browser extensions cannot prevent.

10.2. A Protective Function that is switched off, paused or excluded under clause 9.1 provides no protection.

10.3. The filter lists under clause 9.2.5 (in particular EasyPrivacy) and the function under clause 9.2.15 also block services that Websites, including banks, payment providers and shops, use for fraud prevention and account security, in particular ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon and FingerprintJS. On such Websites, logging in, payment or other functions may fail while these functions are switched on. The User can restore them by pausing the tab, excluding the Website or switching the corresponding option off (clause A.8.1). Clause A.13.4 applies.

## A.11. Security measures

11.1. The Developer has implemented the following measures in the Extension:

(a) separation of privileges: only the background component holds the Extension's permissions and writes stored Data; scripts executing in the context of Web pages have no access to the Extension's interfaces;

(b) verification of the sender of every internal message and validation and size limitation of every field;

(c) the authenticated message channel described in clause 7.3;

(d) acceptance of statistics only for hosts actually shown in the reporting tab;

(e) rendering of in-page warnings in closed Shadow DOM;

(f) the Extension's code does not use `eval`, `new Function` or other construction of code from text, and does not inject HTML (`innerHTML`); the Extension's pages run under the default Content Security Policy of Manifest V3; code of Websites is executed in a context prepared by the Extension only in the case described in clause 5.2(b)(2);

(g) size and retention limits for all stored Data (clauses 3.2 and 3.3);

(h) a reproducible build process and a byte-for-byte verification of the installation package against the source code.

11.2. Clause 11.1 describes measures, not results. Clause A.13 applies.

## A.12. Permissions

12.1. The Extension requests the following permissions and uses each of them only for the purpose stated:

(a) `storage` — storing the Data listed in clauses 3.2 and 3.3;

(b) `tabs` — reading the addresses of tabs (clause 3.4(a)), sending internal messages to tabs, opening the destination of a redirect page under clause 5.2(d);

(c) `scripting` — inserting and removing the CSS rules that hide advertising elements (clause 3.3.10);

(d) `declarativeNetRequest` — blocking, redirecting and modifying requests under clauses 5.2(a) and A.9;

(e) `privacy` — changing the Browser-wide settings under clause A.6;

(f) `webNavigation` — receiving navigation and navigation-error events (clauses 3.4(c), 3.4(d) and 3.4(k));

(g) `webRequest` — receiving redirect events and the response headers of documents and frames (clauses 3.4(b) and 3.4(c)); the Extension does not block or modify requests through this permission; the request under clause 5.2(b)(1) is made from the page itself, and its response is checked under clause 3.4(j) without using this permission;

(h) `clipboardWrite` — writing text to the clipboard when the User invokes the copy helper;

(i) access to all `http` and `https` websites — running the Protective Functions on every Website.

12.2. The installation package published for general use does not request the `declarativeNetRequestFeedback` permission. The development version requests it only to count matched network rules locally for the statistics under clause 3.2.2.

## A.13. Disclaimer of warranty and limitation of liability

13.1. The Extension is distributed under the GPL. In accordance with sections 15 and 16 of the GPL: THERE IS NO WARRANTY FOR THE EXTENSION, TO THE EXTENT PERMITTED BY APPLICABLE LAW. THE EXTENSION IS PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE EXTENSION IS WITH THE USER. IN NO EVENT UNLESS REQUIRED BY APPLICABLE LAW OR AGREED TO IN WRITING WILL THE DEVELOPER BE LIABLE TO THE USER FOR DAMAGES, INCLUDING ANY GENERAL, SPECIAL, INCIDENTAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF THE USE OR INABILITY TO USE THE EXTENSION.

13.2. No statement in this Policy, including the descriptions of Protective Functions and security measures, constitutes a warranty, a guarantee of a result or an undertaking that the Extension will prevent any particular risk.

13.3. Nothing in this Policy excludes or limits any liability that cannot be excluded or limited under applicable law. Where applicable law does not permit a limitation of liability in full, the liability of the Developer is limited to the minimum extent permitted by that law.

13.4. Without limiting clause 13.1, the Developer is not liable for any loss, damage, cost or claim of any kind arising from or relating to:

(a) the unavailability, malfunction, incomplete loading or incorrect display of any Website, including as a result of blocked requests, removed address parameters, modified request headers, replaced interface values, restricted storage or upgraded protocols;

(b) the loss, corruption or non-saving of any data, including data that a Website could not store because of a Protective Function, and the deletion of Data in accordance with clause A.3;

(c) the suspension, restriction, termination, verification or blocking of any account of the User, the refusal of any service, the rejection of any payment or transaction, or any other measure taken by an operator of a Website, a payment provider, a bank or an anti-fraud, anti-bot or identity-verification system in response to the use of the Extension;

(d) the accuracy, completeness, currency or lawfulness of the built-in lists, the bundled filter lists and the warning criteria, including warnings that are shown for harmless addresses and warnings that are not shown for harmful addresses;

(e) the acts and omissions of Third Parties, including operators of Websites, authors of filter lists, the vendor of the Browser and the operator of the distribution platform;

(f) the failure of any Protective Function to operate as described, including in the circumstances listed in clause A.10;

(g) decisions made or not made by the User on the basis of information displayed by the Extension, including warnings, statistics and the outgoing-data report;

(h) unencrypted HTTP use after the User explicitly disables HTTPS upgrade or adds an exception (A.5.2(c));

(i) changes to the Browser, the operating system, the Device or Websites that affect the operation of the Extension;

(j) any use of the Extension contrary to clause A.14;

(k) the installation or use of a version of the Extension that was modified by a person other than the Developer or obtained from a source other than the Repository or a distribution platform designated in the Repository.

13.5. The Extension is provided free of charge. The Developer has no obligation to provide support, maintenance, updates, corrections or compatibility with any version of the Browser, and no obligation to keep the Extension available for installation.

13.6. The Extension is not designed, tested or intended for use in any situation in which its failure, incorrect operation or unavailability could lead to death, personal injury, damage to health, or significant property, financial or environmental damage, nor as the sole means of protecting confidential information, financial assets or safety-critical systems. The User shall not rely on the Extension for such purposes.

13.7. Nothing in this Policy constitutes legal, technical or security advice to the User. Statements about the legal effect of any signal or setting (including the Global Privacy Control signal) describe the purpose of the function only; their legal effect is determined exclusively by the law applicable to the respective Website.

## A.14. Lawful use and responsibility of the User

14.1. The User is solely responsible for ensuring that the installation of the Extension, its configuration and every action performed with it comply with (a) the laws and regulations applicable to the User, (b) the laws and regulations applicable to the Websites accessed, and (c) the terms of use of the Websites, the Browser, the distribution platform and any other service used together with the Extension.

14.2. The Developer does not design, intend, endorse, encourage or authorise the use of the Extension for any unlawful purpose, including:

(a) fraud or any other deception that is unlawful under the law applicable to the User or to the Website concerned, identity theft or impersonation of another person; the replacement of technical characteristics of the Browser by the Protective Functions is the intended function of the Extension, and whether it is permitted in a particular case is governed by clause 14.4;

(b) unauthorised access to any account, computer system, network or data;

(c) circumvention of identity verification, age verification, anti-money-laundering checks, sanctions screening, geographic restrictions or anti-fraud measures where such circumvention is prohibited by applicable law;

(d) creation or operation of accounts, transactions or traffic in breach of applicable law, including for the purpose of manipulating payments, promotions, ratings, votes or advertising metrics;

(e) distribution of malicious software, unsolicited communications or content that is unlawful under applicable law;

(f) infringement of the intellectual property, privacy or other rights of any person;

(g) any other act or omission that is prohibited by the law applicable to the User or to the Website concerned.

14.3. The Developer does not monitor, control, log or verify how, by whom or for what purpose the Extension is used, and has no technical means to do so (clause A.5.1). Any use of the Extension contrary to clause 14.2 is made solely at the User's own risk and under the User's sole responsibility. The Developer is not liable for any consequence of such use, including claims of Third Parties, fines, penalties, sanctions, the costs of legal proceedings and damage to any person.

14.4. The values that the Extension transmits to Websites under clause A.5.2(a), including replaced browser, device, language and time-zone characteristics and the Global Privacy Control signal, are selected and switched on by the User. The User is solely responsible for the transmission of these values and for its consequences under the terms of use of the Websites and under applicable law.

14.5. Clause A.14 does not restrict the rights granted by the GPL to run, study, copy, modify and distribute the Extension, does not constitute a further restriction within the meaning of section 10 of the GPL and does not form a condition of the licence. It states exclusively the position of the Developer with respect to responsibility for the use of the Extension.


## A.15. Reporting security vulnerabilities

15.1. A security vulnerability shall be reported privately through the security advisory function ("Report a vulnerability") of the Repository. Vulnerabilities shall not be reported through public issue trackers, forums or social media before a fix has been published.

15.2. A report shall contain: (a) the version of the Extension; (b) the name and version of the Browser; (c) the steps required to reproduce the vulnerability; (d) a description of its effect.

15.3. A report shall not contain Personal Data of the reporter or of any other person beyond what is strictly necessary to reproduce the vulnerability.

15.4. The Developer reviews reports on a voluntary basis. This clause does not create an obligation of the Developer to respond within a particular period, to fix a vulnerability or to pay any remuneration.

## A.16. Changes to this Policy

16.1. The Developer may change this Policy. Each change is published in the Repository together with a new document version number and a new effective date.

16.2. A changed Policy applies to the versions of the Extension stated in its header. A version of the Extension installed before the effective date of a change continues to operate as described in the Policy that applied to that version.

## A.17. Contact

17.1. Communications concerning this Policy shall be submitted through the Repository: security vulnerabilities in accordance with clause A.15, all other matters through the repository's issue tracker.

## A.18. Languages

18.1. This Policy is executed in English (Part A) and Russian (Part B). Both versions have the same content.

18.2. In the event of any discrepancy between the English and the Russian version, the English version prevails.

18.3. Subclauses designated by Latin letters in Part A correspond, in the same order, to subclauses designated by Cyrillic letters in Part B: (a) — (а), (b) — (б), (c) — (в), (d) — (г), (e) — (д), (f) — (е), (g) — (ж), (h) — (з), (i) — (и), (j) — (к), (k) — (л), (l) — (м). Clause and section numbers are identical in both Parts; the prefix "A." in Part A corresponds to the prefix "Б." in Part B.

---

# Часть Б. Русская версия

# Browser Security Shield — Политика безопасности и обработки данных

| | |
|---|---|
| Версия документа | 1.13 |
| Дата вступления в силу | 15 декабря 2026 г. |
| Применяется к | Browser Security Shield версии 3.0.1 и каждой последующей версии до замены настоящей Политики |
| Языки | Английский (Часть A) и русский (Часть Б). Преимущественная версия определяется пунктом A.18 / Б.18 |

## Б.1. Термины и определения

В настоящей Политике используются следующие термины. Определённые термины пишутся с заглавной буквы во всех местах их употребления.

1.1. **«Расширение»** — расширение браузера «Browser Security Shield» в версии, установленной на Устройстве, включая его исходный код, входящие в него файлы данных и пользовательский интерфейс.

1.2. **«Разработчик»** — Vikentii Pachovskii (Викентий Пачовский), создатель и правообладатель Расширения, а также совместно с ним каждое иное лицо, обладающее авторским правом на вклад в Расширение, указанное в исходных файлах как «Browser Security contributors». Разработчик действует как физическое лицо, а не как юридическое лицо, если последующая редакция настоящей Политики не устанавливает иное.

1.3. **«Пользователь»** — физическое лицо, которое устанавливает, настраивает или использует Расширение на Устройстве.

1.4. **«Устройство»** — компьютер или иное оборудование вместе с операционной системой и Браузером, на котором установлено Расширение.

1.5. **«Браузер»** — веб-браузер на основе Chromium (Google Chrome, Microsoft Edge или иной совместимый браузер), в котором работает Расширение.

1.6. **«Сайт»** — любая веб-страница, фрейм, скрипт или сервер, к которым обращается Пользователь или к которым выполняется обращение от имени Пользователя при работе в Браузере, за исключением страниц самого Расширения.

1.7. **«Третье лицо»** — любое лицо, кроме Пользователя и Разработчика, включая владельцев и операторов Сайтов.

1.8. **«Данные»** — любая информация, обрабатываемая Расширением, независимо от того, позволяет ли она определить лицо.

1.9. **«Персональные данные»** — Данные, относящиеся к прямо или косвенно определённому или определяемому физическому лицу. Для целей настоящей Политики адреса (URL) и имена хостов Сайтов, посещённых Пользователем, считаются Персональными данными.

1.10. **«Обработка»** — любое действие с Данными, включая чтение, запись, хранение, изменение, передачу и удаление.

1.11. **«Локальное хранилище»** — область хранения `chrome.storage.local`, выделяемая Браузером Расширению на Устройстве.

1.12. **«Сеансовое хранилище»** — область хранения `chrome.storage.session`, выделяемая Браузером Расширению на Устройстве и хранимая только в оперативной памяти.

1.13. **«Оперативная память»** — рабочая память фонового компонента (service worker) и контент-скриптов Расширения, освобождаемая при остановке соответствующего компонента.

1.14. **«Защитная функция»** — функция Расширения, описанная в пункте Б.9.

1.15. **«Модуль»** — группа Защитных функций, которую Пользователь включает или выключает как единое целое в настройках Расширения.

1.16. **«Репозиторий»** — репозиторий исходного кода Расширения по адресу https://github.com/ppvikentiy/browser-security либо иное место, указанное Разработчиком в этом Репозитории как его преемник.

## Б.2. Статус и область действия Политики

2.1. Настоящая Политика описывает: (а) какие Данные обрабатывает Расширение, с какой целью, где и в течение какого срока; (б) какие Данные Расширение передаёт и кому; (в) какие риски устраняют Защитные функции и какие риски они не устраняют; (г) ответственность Пользователя за законное использование Расширения; (д) порядок сообщения об уязвимостях.

2.2. Настоящая Политика распространяется исключительно на Обработку, выполняемую Расширением. Она не распространяется на Обработку, выполняемую Браузером, операционной системой, другими расширениями, Сайтами и платформой распространения, с которой установлено Расширение (например, Chrome Web Store). Обработка каждым из них регулируется их собственными условиями.

2.3. Настоящая Политика является информационным описанием работы Расширения. Она не является договором между Разработчиком и Пользователем, не предоставляет Пользователю лицензию и не расширяет и не ограничивает права, предоставленные Стандартной общественной лицензией GNU версии 3 (далее — «GPL»), на условиях которой распространяется Расширение. При противоречии между настоящей Политикой и GPL в части использования, копирования, изменения или распространения Расширения применяется GPL.

2.4. Описания в настоящей Политике соответствуют исходному коду версии Расширения, указанной в заголовке. Если Пользователь устанавливает изменённую версию Расширения, не опубликованную Разработчиком, настоящая Политика к такой версии не применяется.

## Б.3. Данные, обрабатываемые Расширением

3.1. Расширение обрабатывает только Данные, перечисленные в пунктах 3.2–3.4. Иные Данные Расширение не обрабатывает.

3.2. **Данные в Локальном хранилище.**

| № | Данные | Цель | Срок хранения | Удаление |
|---|---|---|---|---|
| 3.2.1 | Настройки: состояние каждого Модуля и параметра, значения профиля подмены, списки доменов и CSS-селекторов, введённые Пользователем | Применение конфигурации, выбранной Пользователем | До изменения настроек Пользователем или удаления Расширения | Сброс Модуля в настройках; удаление Расширения |
| 3.2.2 | Статистика, только пока Пользователь включил её сбор (по умолчанию выключен): для каждого хоста Сайта, на котором сработала Защитная функция, — число срабатываний по категориям, имена перехваченных интерфейсов (например, `canvas.read`) и время последнего обновления. Поэтому Статистика содержит имена хостов Сайтов, посещённых Пользователем, и является частичной записью истории посещений Пользователя | Отображение Пользователю частоты срабатывания Защитных функций | Хранится не более 300 хостов; при превышении удаляются хосты, обновлявшиеся раньше остальных; записи, не обновлявшиеся 30 дней, удаляются при следующем запуске фонового компонента Расширения | Кнопка «Очистить статистику»; выключение сбора статистики, при котором удаляются Статистика и счётчики по 3.3.4; удаление Расширения. Статистика, сохранённая прежними версиями Расширения, удаляется при запуске фонового компонента, если сбор выключен |

3.3. **Данные в Сеансовом хранилище.** Браузер очищает Сеансовое хранилище при закрытии Браузера, а также при обновлении, перезагрузке, отключении или удалении Расширения.

| № | Данные | Цель | Срок хранения |
|---|---|---|---|
| 3.3.1 | Идентификатор и полный адрес (URL) каждой вкладки, приостановленной Пользователем | Приостановка Защитных функций в этой вкладке | До изменения адреса вкладки (изменение только части после `#` изменением адреса не является), закрытия вкладки или очистки Сеансового хранилища |
| 3.3.2 | Идентификатор вкладки, адрес страницы без части после `#` и состояние скрытия предупреждения | Сохранение скрытия предупреждения, выбранного Пользователем | До закрытия вкладки или очистки Сеансового хранилища; не более 50 записей на вкладку |
| 3.3.3 | Число перенаправлений и смен хоста при последнем переходе каждой вкладки | Оценка признака перенаправлений для предупреждения о подозрительном адресе | До следующего перехода во вкладке, её закрытия или очистки Сеансового хранилища |
| 3.3.4 | Счётчики срабатываний защиты по вкладкам, только пока включён сбор статистики | Отображение числа на значке Расширения | До следующего перехода во вкладке, её закрытия или очистки Сеансового хранилища |
| 3.3.5 | Отчёт об исходящих данных (только при включённом Модуле «Исходящие данные»): хост страницы, хост получателя, различные имена (не значения) передаваемых полей, определённые по подпункту 3.4(е), не более 32 различных имён на запись, категории, определённые по подпункту 3.4(е)(6), вид передачи (`fetch`, `xhr`, `beacon`, `form`, `websocket`, `eventsource`, `image`), метод (для HTTP-запросов — HTTP-метод; для сообщений по соединению WebSocket — `SEND`), размер, определённый по подпункту 3.4(е)(7), или признак того, что размер неизвестен, источник скрипта, определённый по подпункту 3.4(е)(8), признак неполноты записи в случаях, перечисленных в подпункте 3.4(е)(5), число попыток и время. Передачи одной вкладки объединяются в одну запись, только если у них совпадают хост страницы, хост получателя, точно один и тот же набор имён, категории, вид, метод и источник скрипта; в этом случае число попыток записи увеличивается, а её размер равен сумме их размеров (неизвестен, если неизвестен хотя бы один из этих размеров). Передачи, различающиеся хотя бы одним из этих признаков, образуют отдельные записи. Поэтому запись никогда не содержит более 32 различных имён | Отображение Пользователю, какие имена полей и на какие хосты пыталась отправить страница | 30 минут с последней попытки (удаляется не позднее следующего чтения или записи отчёта после истечения срока); не более 100 записей на вкладку; удаляется при закрытии вкладки или очистке Сеансового хранилища |
| 3.3.7 | Идентификаторы документов Браузера или ключевой хеш (HMAC-SHA-256) адреса документа вместе с признаком «да/нет» совместимости, вычисленным по Content Security Policy документа | Решение о возможности защиты воркеров документа | До очистки Сеансового хранилища; не более 1024 записей |
| 3.3.8 | Ключевые хеши адресов скриптов воркеров и созданные для них временные адреса `blob:` | Использование одного защищённого воркера несколькими вкладками одного Сайта | До очистки Сеансового хранилища; не более 512 записей |
| 3.3.9 | Случайно сформированный 256-битный ключ | Вычисление значений для каждого Сайта в режиме отпечатка «на сеанс». В этом режиме подменённые значения, которые получает Сайт, остаются одинаковыми в течение сеанса Браузера и различаются между Сайтами | До очистки Сеансового хранилища |
| 3.3.10 | Текст CSS-правил, вставленных для скрытия рекламных элементов, с идентификаторами вкладки, фрейма и документа | Удаление этих правил при изменении конфигурации | До закрытия вкладки или очистки Сеансового хранилища; не более 4000 записей |
| 3.3.11 | Имена хостов Сайтов, для которых Пользователь выбрал в предупреждении «Не показывать на этом сайте (сессия)» | Скрытие предупреждений для этих Сайтов во всех вкладках | До очистки Сеансового хранилища; не более 500 хостов |
| 3.3.12 | Имена хостов, ответившие публичной странице с адреса локальной сети (только при включённых Модуле «Сеть» и его параметре «Блокировать имена, оказавшиеся локальными») | Блокировка последующих запросов к этим именам по подпункту 9.2.3 | До очистки Сеансового хранилища; не более 200 имён |
| 3.3.13 | По вкладке: какие виды воркеров текущей страницы работают без защиты и почему (например, «SharedWorker, вкладки с разными настройками»); без адресов | Показ во всплывающем окне | До перехода вкладки на другую страницу или её закрытия; не более 10 записей на вкладку |

Пользователь в любой момент удаляет отчёт, указанный в 3.3.5, кнопкой «Очистить отчёт сеанса».

3.4. **Данные, обрабатываемые только в Оперативной памяти.** Расширение в процессе работы читает следующие Данные и не записывает их в Локальное или Сеансовое хранилище, кроме случаев, указанных в пунктах 3.2 и 3.3:

(а) адреса вкладок и фреймов — для определения Сайта, к которому применяются настройки, приостановка и исключения;

(б) заголовки ответов документов и фреймов, из которых оценивается только заголовок `Content-Security-Policy`: его директивы `worker-src`, `child-src`, `script-src`, `default-src`, `connect-src` и `require-trusted-types-for` разбираются для вычисления признака «да/нет», хранимого по 3.3.7; само значение заголовка не сохраняется;

(в) события перенаправлений документов верхнего уровня для эвристики адресов и ошибки перехода для раскрытия ссылок; исходный HTTP-адрес для возврата после ошибки HTTPS не сохраняется;

(г) имена хостов последних четырёх документов верхнего уровня каждой вкладки — для проверки происхождения статистики, сообщаемой страницей;

(д) конфигурация и статистика, которыми обмениваются компоненты Расширения;

(е) при включённом Модуле «Исходящие данные» — следующие Данные, читаемые внутри страницы исключительно для формирования метаданных, перечисленных в 3.3.5:

  (1) для HTTP-запросов, отправляемых через `fetch`, `XMLHttpRequest` и `navigator.sendBeacon`, — тело запроса: текстовая строка длиной не более 65 536 символов разбирается по подпункту (4); для объекта `FormData` или `URLSearchParams` читаются имена его записей; для `Blob`, `ArrayBuffer`, типизированного массива или `DataView` определяется только размер; тела, переданные как объекты `Request` или потоки данных, не читаются;

  (2) для соединений WebSocket: при открытии соединения — хост и имена параметров строки запроса адреса соединения; для каждого сообщения, отправляемого через `WebSocket.send`, текстовое сообщение длиной не более 65 536 символов разбирается по подпункту (4), для двоичного сообщения определяется только размер; имена параметров строки запроса адреса соединения в записи отдельных сообщений не добавляются; сообщения, получаемые страницей, не читаются;

  (3) для отправляемых форм — имена и типы первых 256 элементов формы, но не их значения; для HTTP-запросов с методом `GET` или `HEAD`, соединений `EventSource` и адресов изображений, устанавливаемых страницей, — имена параметров строки запроса адреса; для HTTP-запросов с иными методами строка запроса полностью игнорируется: она не читается, и имена параметров из неё не берутся;

  (4) разбор текста: если текст без учёта начальных пробельных символов начинается с `{` или `[`, именами считаются ключи объектов JSON на всех уровнях вложенности в порядке их появления; в остальных случаях текст делится по символу `&`, и именами считаются части до символа `=`; имя фиксируется, только если оно состоит не более чем из 64 латинских букв, цифр и символов `_ . [ ] -` и начинается с буквы или `_`; повторяющееся имя фиксируется один раз; значения не используются и сразу отбрасываются;

  (5) ограничение и неполнота: передачей считается один HTTP-запрос, одна отправка формы, одно открытие соединения `EventSource` или WebSocket, один адрес изображения или одно сообщение WebSocket; для каждой передачи фиксируется не более 32 различных имён из всех её источников вместе (тело, записи, элементы формы и строка запроса) в порядке их чтения; запись помечается как неполная, если передача содержит более 32 различных имён, если текст длиннее 65 536 символов (в этом случае ни имена, ни размер для этого текста не определяются) или если в форме больше 256 элементов;

  (6) категории (`email`, `phone`, `card`, `password`) определяются сопоставлением зафиксированных имён с фиксированными шаблонами; для форм — также по типам `password`, `email` и `tel` элементов, имена которых зафиксированы; для всех остальных передач — только по именам; запись с именами, не совпавшими ни с одним шаблоном, получает категорию `other`; запись без имён категорий не получает; значения полей не используются;

  (7) размер: для текста длиной не более 65 536 символов — число байтов в кодировке UTF-8; для двоичных данных — значение `Blob.size` или `byteLength` объекта `ArrayBuffer`, типизированного массива или `DataView`; для передачи без тела — ноль; ограничение 65 536 относится к числу символов, а не байтов. Размер записывается как неизвестный, и число не сохраняется, для текста длиннее 65 536 символов, для отправки формы, для запроса, переданного объектом `Request` с методом, отличным от `GET` и `HEAD`, тело которого не указано отдельно, а также для размера более 100 000 000 байтов;

  (8) источник скрипта — хост адреса внешнего скрипта, который синхронно выполнялся в момент начала передачи (`document.currentScript` Браузера); во всех остальных случаях, включая встроенные скрипты и код, выполняемый позднее в обработчиках событий или таймерах, источник скрипта записывается как неизвестный.

Значения полей и параметров, содержащиеся в таких телах, сообщениях, формах и адресах, не копируются, не сохраняются и не передаются;

(ж) при использовании Пользователем помощника копирования — видимый текст выбранного Пользователем элемента, который записывается в буфер обмена и не сохраняется;

(з) исходные значения, возвращаемые интерфейсами, которые подменяет Защитная функция; эти значения читаются только для сохранения стандартного поведения интерфейсов при ошибках и сразу отбрасываются;

(и) номер основной версии Браузера, используемый для вычисления значений профиля браузера по умолчанию; эти значения хранятся в составе настроек по 3.2.1;

(к) адреса скриптов воркеров, запускаемых Сайтом, — для решения по подпункту 5.2(б) о возможности защиты воркера; из ответа на запрос по подпункту 5.2(б)(1) — только код состояния HTTP и наличие заголовка `Content-Security-Policy`; в отличие от подпункта (б), содержимое этого заголовка не разбирается; для общих воркеров адрес передаётся фоновому компоненту, который сохраняет только его ключевой хеш по 3.3.8;

(л) при включённой функции по подпункту 9.2.13 — адрес ссылки на страницу-редиректор в момент её активации Пользователем или начала перехода вкладки к ней, а также содержащийся в нём адрес назначения — для открытия адреса назначения по подпункту 5.2(г); ссылка на странице изменяется так, чтобы вести на адрес назначения; эти адреса не сохраняются.

(м) при включённых Модуле «Сеть» и его параметре «Блокировать имена, оказавшиеся локальными» — IP-адрес, с которого Браузер получил каждый ответ, вместе с адресом запроса и страницы; сохраняется только имя хоста, ответившее публичной странице с локального адреса (подпункт 3.3.12);

Оперативная память освобождается при остановке соответствующего компонента. Браузер останавливает фоновый компонент после периода бездействия.

## Б.4. Данные, которые не обрабатываются

4.1. Расширение не читает, не записывает, не хранит и не передаёт следующие Данные, за исключением случаев, прямо указанных в подпунктах 3.4(е) и 3.4(ж):

(а) значения, введённые в поля форм, включая пароли, номера платёжных карт, адреса электронной почты и номера телефонов; если тело запроса читается в соответствии с подпунктом 3.4(е)(1), содержащиеся в нём значения отбрасываются сразу после извлечения имён полей;

(б) содержимое веб-страниц, тела ответов, файлы и потоки данных; тела запросов обрабатываются только в соответствии с подпунктом 3.4(е) и не сохраняются и не передаются;

(в) cookies, токены аутентификации и учётные данные Браузера; Расширение не имеет доступа к значениям cookies; если Браузер прикрепляет cookies к запросу, который Расширение инициирует по подпункту 5.2(б), Браузер делает это так же, как для запросов страницы, и Расширение эти cookies не видит и не получает;

(г) историю посещений Браузера; при этом Статистика по подпункту 3.2.2 содержит имена хостов Сайтов, на которых срабатывала Защитная функция в течение последних 30 дней, и поэтому является частичной записью посещённых Сайтов;

(д) содержимое буфера обмена (Расширение записывает в буфер обмена только по команде Пользователя через помощник копирования и никогда не читает его);

(е) географическое местоположение Пользователя, изображение камеры, звук микрофона и содержимое экрана;

(ж) любые аппаратные или программные идентификаторы Устройства; номер версии Браузера по подпункту Б.3.4(и) идентификатором в смысле настоящего подпункта не является.

4.2. Расширение не создаёт постоянных идентификаторов Пользователя или Устройства. Случайный ключ по подпункту 3.3.9 и ключевые хеши по подпунктам 3.3.7 и 3.3.8 существуют только до очистки Сеансового хранилища, Расширением не передаются и с Пользователем не связаны. Расширение не использует `chrome.storage.sync`; Расширение не синхронизирует Данные между Устройствами.

## Б.5. Передача Данных

5.1. **Отсутствие передачи Разработчику; передача Сайтам только в соответствии с пунктом 5.2.** Расширение не передаёт никакие Данные Разработчику и на серверы, эксплуатируемые Разработчиком или от его имени. Расширение не передаёт никакие Данные Третьим лицам, за исключением сетевых действий в отношении Сайтов, описанных в пункте 5.2. Расширение не содержит функций телеметрии, аналитики, рекламы, отчётов об ошибках или удалённой конфигурации. Расширение исполняет только код, содержащийся в его установочном пакете, и не загружает код для собственного исполнения; код Сайтов исполняется только в случае, указанном в подпункте 5.2(б). Списки фильтров, используемые Расширением, входят в установочный пакет и изменяются только установкой новой версии Расширения.

5.2. **Сетевые действия в отношении Сайтов.** В ходе работы Пользователя в Браузере и только в отношении Сайтов, к которым обращается Пользователь, Расширение выполняет следующие сетевые действия:

(а) **Изменение запросов.** В зависимости от включённых Модулей Расширение добавляет, удаляет или изменяет заголовки запросов `User-Agent`, `Sec-CH-UA-*`, `Accept-Language`, `Referer`, `Sec-GPC` и `X-Client-Data`; удаляет из адресов страниц параметры, перечисленные в его исходном коде (например, `utm_source`, `fbclid`, `gclid`), до отправки запроса; блокирует запросы; меняет протокол переходов верхнего уровня с HTTP на HTTPS. Подменные значения, заданные Пользователем, при этом передаются Сайтам.

(б) **Скрипты воркеров.** Когда Сайт создаёт воркер, защищаемый Расширением, Расширение: (1) отправляет со страницы один дополнительный запрос `GET` скрипта воркера к источнику (origin) страницы, чтобы проверить код состояния HTTP и наличие в ответе заголовка `Content-Security-Policy` (подпункт 3.4(к)); содержимое этого заголовка не разбирается; Браузер прикрепляет к этому запросу cookies этого источника так же, как к любому запросу страницы; тело ответа отбрасывается без чтения; (2) выполняет защитный код Расширения в воркере, созданном Сайтом, после чего загружает и исполняет в этом воркере собственный скрипт воркера Сайта так, как запросил Сайт. Иные Данные, кроме самого запроса, не передаются; содержимое скрипта воркера не сохраняется.

(в) **Ошибки HTTPS.** При ошибке HTTPS сохраняется страница ошибки браузера. Расширение не повторяет запрос по HTTP и не создаёт исключения автоматически. Для HTTP явно отключите повышение до HTTPS или добавьте хост в исключения модуля угроз, затем повторите переход. Ограничения безопасности браузера сохраняются.

(г) **Страницы-редиректоры.** Если включена функция по подпункту 9.2.13, запрос к странице-редиректору, указанной в этом подпункте, не отправляется: ссылка изменяется до обработки клика либо основной запрос блокируется, и вместо этого Расширение даёт Браузеру команду открыть адрес назначения, содержащийся в адресе редиректора (`tabs.update`). Поэтому сервис-редиректор не получает запроса; Сайт назначения получает обычный запрос Браузера.

(д) **Настройки, прикрепляемые к документам.** Чтобы Защитные функции действовали уже для первого скрипта страницы, Расширение поручает Браузеру добавлять запись в заголовок `Server-Timing` ответов с документами и фреймами. Это происходит внутри Браузера: на сервер ничего не отправляется. Запись содержит переключатели и значения Модулей «Фокус», «Отпечаток», «Сеть», «Устройства и данные» и связанные переключатели Модулей «Реклама», «Приватность», «Исходящие данные», действующие для этой страницы, включая заданные Пользователем подменные значения; списков доменов и сеансового зерна в ней нет. Расширение скрывает эту запись от интерфейса производительности страницы, но скрипт, специально для этого написанный, всё же может её получить. Соответствующие правила заголовков Браузер хранит на Устройстве между перезапусками.

5.3. **Браузер и платформа.** Браузер и платформа распространения могут сами передавать сведения об установленных расширениях (например, для проверки обновлений). Такая передача выполняется Браузером и платформой, а не Расширением, и находится вне области действия настоящей Политики (пункт 2.2).

## Б.6. Изменение общих настроек Браузера

6.1. При включении Пользователем соответствующего параметра Расширение изменяет через интерфейс `chrome.privacy` следующие общие настройки Браузера: (а) политику обработки IP-адресов WebRTC; (б) аудит гиперссылок (`<a ping>`); (в) сетевое прогнозирование; (г) рекламные функции Браузера (Topics, Protected Audience и измерение рекламы), если Браузер их поддерживает. Пока включён режим «С VPN» Модуля «Повышенная защита», Расширение устанавливает самую строгую политику обработки IP-адресов WebRTC (`disable_non_proxied_udp`) и выключает сетевое прогнозирование независимо от параметров по пунктам (а) и (в).

6.2. Эти настройки действуют во всех вкладках независимо от приостановки и исключений. Расширение прекращает управление каждой настройкой при выключении Пользователем соответствующего параметра или общего выключателя.

6.3. Другие расширения и административные политики Браузера могут иметь приоритет перед Расширением. Текущее состояние управления отображается в настройках Расширения.

## Б.7. Контроль доступа к хранимым Данным

7.1. Доступ к Локальному хранилищу ограничен доверенными контекстами Расширения (`TRUSTED_CONTEXTS`). Сайты и контент-скрипты прочитать его не могут.

7.2. Запись в Локальное и Сеансовое хранилище выполняет только фоновый компонент Расширения. Команды изменения настроек, статистики и хранимого состояния принимаются только от страниц собственного интерфейса Расширения.

7.3. Данные, которыми обмениваются компоненты Расширения внутри веб-страницы, передаются по закрытому каналу сообщений, аутентифицированному HMAC-SHA-256 со случайным ключом, создаваемым для каждого документа, и защищённому от повторной отправки. Конфигурация не публикуется через общедоступные события DOM или глобальные переменные.

## Б.8. Права и средства управления Пользователя

8.1. Пользователь вправе в любой момент: (а) выключить любой Модуль или Расширение целиком; (б) приостановить Расширение для вкладки; (в) исключить Сайт; (г) очистить статистику или выключить её сбор; (д) очистить отчёт об исходящих данных; (е) скрыть предупреждения для Сайта на сеанс Браузера или постоянно; (ж) удалить Расширение.

8.2. При удалении Расширения Браузер удаляет Локальное и Сеансовое хранилища Расширения. При закрытии Браузера удаляется Сеансовое хранилище.

8.3. Расширение не передаёт Данные Разработчику (пункт 5.1). Поэтому Разработчик не располагает Данными, которые обрабатывает Расширение, и не может предоставить, исправить или удалить такие Данные по запросу. Данные, хранимые Расширением (пункты 3.2 и 3.3), находятся на Устройстве и под контролем Пользователя. Данные, переданные Сайтам по пункту 5.2, получают Сайты, и к ним применяются условия Сайтов и применимое к ним право; после передачи Расширение и Разработчик их не контролируют. Сведения, которые лицо добровольно направляет Разработчику, в частности сообщение об уязвимости по пункту Б.15, не являются Данными, обрабатываемыми Расширением; они поступают через Репозиторий и регулируются условиями сервиса, на котором размещён Репозиторий.

## Б.9. Защитные функции

9.1. Каждая Защитная функция действует только при одновременном выполнении условий: (а) Расширение включено; (б) включены соответствующие Модуль и параметр; (в) вкладка не приостановлена; (г) Сайт не исключён; (д) Сайт не входит в список сайтов, на которых Пользователь выключил этот Модуль. Встроенные списки фильтров Модулей «Реклама и окна» и «Приватность» снимаются для Сайта, только если он входит в такой список каждого Модуля, встроенный список которого включён. Для общих настроек Браузера применяется пункт Б.6.2.

9.2. Защитные функции:

| № | Устраняемый риск | Защитная функция | Модуль |
|---|---|---|---|
| 9.2.1 | Определение Сайтом перехода Пользователя в другую вкладку или окно | Скрывает состояние видимости и фокуса окна и документа и подавляет соответствующие события окна, документа и — если они вызваны сменой окна — элементов страницы | Фокус и видимость |
| 9.2.2 | Пассивная идентификация Браузера по его техническим характеристикам | Подменяет значения, возвращаемые интерфейсами размеров экрана и окна, плотности пикселей, числа ядер процессора, объёма памяти, батареи, производителя графики WebGL, пиксельных данных Canvas и OffscreenCanvas, часового пояса и форматирования дат, свойств navigator (user agent, платформа, производитель, языки, точки касания), User-Agent Client Hints, шрифтов, сетевого соединения, офлайн-аудио, анализа аудио, голосов синтеза речи, а в группе «Оборудование» — сведений о графическом адаптере WebGPU, раскладки клавиатуры, сведений о нескольких мониторах, квоты хранилища и лимита памяти JavaScript, в том числе в скриптах воркеров, к которым не применяется подпункт Б.10.1(з). В режиме «на сеанс» значения для Сайта остаются одинаковыми в течение сеанса Браузера (подпункт 3.3.9) | Цифровой отпечаток |
| 9.2.3 | Отправка публичным Сайтом запросов к устройствам и сервисам локальной сети Пользователя | Блокирует запросы публичных Сайтов, адрес назначения которых в том виде, в каком он записан в URL запроса, является именем `localhost` (включая имена, оканчивающиеся на `.localhost`) или IP-адресом loopback, частной сети, link-local, CGNAT или unique-local. Проверяется адрес, записанный в URL, а не IP-адрес, в который разрешается имя хоста (подпункт Б.10.1(д)). Имя хоста, ответившее публичной странице с такого адреса, блокируется для последующих запросов до конца сеанса; первый запрос к этому моменту уже дошёл до устройства | Локальная сеть |
| 9.2.4 | Раскрытие локальных IP-адресов через WebRTC | Применяет политику Браузера по обработке IP-адресов в WebRTC | WebRTC |
| 9.2.5 | Реклама, рекламные окна и запросы к известным сервисам отслеживания | Блокирует запросы к хостам из встроенных списков и включённых в пакет списков EasyList и EasyPrivacy, скрывает рекламные элементы, ограничивает окна, открытые без недавнего действия пользователя | Реклама и окна; Приватность |
| 9.2.6 | Идентификаторы отслеживания в адресах страниц | Удаляет параметры, перечисленные в исходном коде, из адресов страниц и фреймов | Приватность |
| 9.2.7 | Передача адреса перехода, ping-аудит ссылок и предварительные соединения | Удаляет заголовок `Referer`; отключает аудит гиперссылок и сетевое прогнозирование | Приватность |
| 9.2.8 | Продажа или передача Персональных данных Сайтами в юрисдикциях, признающих сигнал Global Privacy Control | Отправляет `Sec-GPC: 1` и устанавливает `navigator.globalPrivacyControl = true`. Юридическое значение сигнала определяется правом, применимым к Сайту, а не Расширением | Приватность |
| 9.2.9 | Незашифрованные соединения с Сайтами, поддерживающими HTTPS | Открывает адреса `http://` верхнего уровня по HTTPS без автоматического возврата на HTTP (Б.5.2(в)) | Подозрительные сайты |
| 9.2.10 | Доступ Сайтов к хранилищам, камере, микрофону, захвату экрана и местоположению | Возвращает отказ соответствующим интерфейсам | Устройства и данные |
| 9.2.11 | Передача на хост, отличный от хоста страницы, полей, которые предположительно содержат пароли или данные платёжных карт | Фиксирует попытку в отчёте об исходящих данных, если имя передаваемого поля, а для форм — его тип, указывает на пароль или платёжную карту (например, поле типа `password` или поле с именем `card_number`), показывает предупреждение и по указанию Пользователя блокирует будущие запросы к этому хосту. Определение основано только на именах и типах полей (подпункт 3.4(е)(6)); значения полей для него не используются, и Расширение не может подтвердить, какие данные были фактически отправлены | Исходящие данные |
| 9.2.12 | Переход по адресам с признаками, характерными для фишинга | Показывает предупреждение на основании признаков адреса | Подозрительные сайты |
| 9.2.13 | Фиксация сервисами того, по какой ссылке перешёл Пользователь, через их страницы-редиректоры | Открывает ссылки на страницы-редиректоры Google (`/url`), Facebook и Messenger (`l.php`), Instagram (`l.instagram.com`), VK (`away.php`), YouTube (`/redirect`) и Steam (`linkfilter`) сразу по адресу назначения (подпункт 5.2(г)). Короткие ссылки, адрес назначения которых не содержится в адресе, не затрагиваются | Приватность |
| 9.2.14 | Идентификация Браузера сервисами Google по заголовку `X-Client-Data` | Удаляет заголовок `X-Client-Data` из запросов | Приватность |
| 9.2.15 | Скрипты сервисов, специализирующихся на определении цифрового отпечатка Браузера | Блокирует запросы к хостам таких сервисов и к их библиотекам в публичных сетях распространения кода (CDN) | Приватность |
| 9.2.16 | Чтение буфера обмена Сайтом без действия Пользователя и подмена текста, который Пользователь копирует со страницы | Отклоняет чтение и запись буфера обмена через асинхронный интерфейс буфера, если Пользователь только что не кликнул и не нажал клавишу на странице; не позволяет обработчикам страницы изменять текст, копируемый из нередактируемого содержимого (поля ввода и редакторы не затрагиваются) | Устройства и данные |
| 9.2.17 | Счётчики и рекламные сети наборов правил, выбранных Пользователем | Блокирует запросы к хостам выбранного набора, кроме страниц верхнего уровня, открытых Пользователем. Набор 1: `mc.yandex.ru`, `mc.yandex.com`, `an.yandex.ru`, `adfox.ru`, `top-fwz1.mail.ru`, `ad.mail.ru`, `counter.rambler.ru`, `counter.yadro.ru`, `rutarget.ru`, `adriver.ru`, `betweendigital.com`, `tns-counter.ru`, `mc.webvisor.org`, `mc.webvisor.com`, `yabs.yandex.ru`, `bs.yandex.ru`, `sync.rambler.ru`, `kraken.rambler.ru`, `ssp.rambler.ru`, `xray.mail.ru`, `r3.mail.ru`, `stat.radar.imgsmail.ru`, `stats.vk-portal.net`, `apptracer.ru`, `buzzoola.com`, `digitaltarget.ru`, `otm-r.com`, `ssp-rtb.sape.ru`, `cdn-rtb.sape.ru`, `acint.net`, `a.mts.ru`, `bumlam.com`, `upravel.com`, `programmatica.com`, `adhigh.net`, `hybrid.ai`, `skcrtxr.com`, `adx.com.ru`, `targetads.io`, `smi2.ru`, `24smi.net`, `gnezdo.ru`, `log.rutube.ru`, `stats.mos.ru`, `cnt.rambler.ru`, `rs.mail.ru`, `smi2.net`, `stat.media`, `mytopf.com`, `dmp.sbermarketing.ru`, `utraff.com`; на `vk.com` и `vk.ru` — только адреса, содержащие `/rtrg` | Повышенная защита |
| 9.2.18 | Использование сервисов, которые по применимому к ним закону обязаны хранить данные пользователей и предоставлять их государственным органам по запросу | Показывает предупреждение вверху страницы, когда Пользователь открывает Сайт выбранного набора правил или Сайт, указанный Пользователем. Сайт не блокируется. Набор 1: `vk.com`, `vk.ru`, `ok.ru`, `mail.ru`, `yandex.ru`, `ya.ru`, `dzen.ru`, `max.ru`. Предупреждение выражает оценку Разработчиком обязанностей, которые закон, как правило, возлагает на такие сервисы; оно не является утверждением об обработке Сайтом каких-либо конкретных Данных | Повышенная защита |
| 9.2.19 | Соединения и запросы Браузера в обход VPN или прокси, используемых Пользователем | Режим «С VPN» по пункту Б.6.1. Расширение не предоставляет VPN, не меняет IP-адрес Пользователя и не настраивает DNS | Повышенная защита |

## Б.10. Исключения

10.1. Расширение не устраняет следующие риски, и Разработчик не заявляет, что Расширение их предотвращает:

(а) идентификацию Пользователя или Устройства по IP-адресу, DNS-запросам, характеристикам TLS или HTTP/2 и иным характеристикам сетевого уровня;

(б) идентификацию скриптом, специально предназначенным для обнаружения Защитных функций, в том числе путём анализа дескрипторов свойств, временных характеристик, геометрии раскладки или повторных чтений; Защитные функции не гарантируют анонимность и не скрывают автоматизированное использование Браузера;

(в) наблюдение исходных значений скриптами документов, к которым настройки по подпункту 5.2(д) не прикрепляются, до получения страницей конфигурации Расширения: документов, выданных собственным service worker Сайта, документов без сетевого ответа (`about:blank`, `srcdoc`, `blob:`, `data:`), если они не защищены через родительскую страницу, и страниц, уже открытых в момент включения или изменения Защитных функций (перезагрузите их);

(г) вредоносное программное обеспечение, эксплойты, фишинговое содержимое и мошеннические Сайты; Расширение не использует репутационные базы и не анализирует файлы, сертификаты и содержимое страниц; предупреждения по 9.2.12 основаны только на адресе и могут отсутствовать для вредоносных адресов и появляться для безопасных;

(д) первый запрос к имени хоста, не являющемуся IP-адресом или `localhost`, которое разрешается в адрес локальной сети (включая DNS rebinding); Расширение не выполняет и не наблюдает разрешение имён до отправки запроса и узнаёт адрес только из ответа. До этого такие запросы останавливает только собственная защита локальной сети Браузера (в Chrome 142 и новее, если Пользователь не разрешил Сайту доступ к локальной сети);

(е) Данные, которые Пользователь сам отправляет Сайту, в том числе на собственный хост Сайта; отчёт об исходящих данных фиксирует попытки, определённые только по именам полей, и не подтверждает доставку;

(ж) cookies, данные хранилищ Сайтов, созданные до включения Модуля «Устройства и данные», серверное отслеживание и обмен Данными между Сайтами;

(з) service worker Сайтов, воркеры, созданные до включения Защитных функций, воркеры документов, политика безопасности которых не допускает защиту, воркеры другого источника и общий воркер, вкладкам которого нужны разные значения; кроме воркеров, созданных до включения Защитных функций, эти случаи показываются во всплывающем окне как «Без защиты на этой странице»;

(и) правила списков фильтров, кроме правил по хосту;

(к) другие расширения браузера, Браузер, операционную систему и Устройство, в том числе в случае их компрометации;

(л) ссылки, адрес назначения которых не содержится в адресе (например, короткие ссылки), хранение Сайтами идентификаторов в HTTP-кэше (ETag-трекинг), которое расширения браузера предотвратить не могут.

10.2. Защитная функция, выключенная, приостановленная или исключённая в соответствии с пунктом 9.1, не обеспечивает защиту.

10.3. Списки фильтров по подпункту 9.2.5 (в частности, EasyPrivacy) и функция по подпункту 9.2.15 блокируют также сервисы, которые Сайты, в том числе банки, платёжные системы и магазины, используют для защиты от мошенничества и безопасности учётных записей, в частности ThreatMetrix, iovation, Sift, Forter, Kount, Signifyd, Seon и FingerprintJS. На таких Сайтах вход, оплата или иные функции могут не работать, пока эти функции включены. Пользователь может восстановить их, поставив вкладку на паузу, исключив Сайт или выключив соответствующий параметр (пункт Б.8.1). Применяется пункт Б.13.4.

## Б.11. Меры безопасности

11.1. Разработчик реализовал в Расширении следующие меры:

(а) разделение привилегий: только фоновый компонент обладает разрешениями Расширения и записывает хранимые Данные; скрипты, выполняемые в контексте веб-страниц, не имеют доступа к интерфейсам Расширения;

(б) проверка отправителя каждого внутреннего сообщения, проверка и ограничение размера каждого поля;

(в) аутентифицированный канал сообщений, описанный в пункте 7.3;

(г) приём статистики только для хостов, действительно показанных во вкладке-отправителе;

(д) отображение предупреждений на странице в закрытом Shadow DOM;

(е) код Расширения не использует `eval`, `new Function` и иные способы построения кода из текста и не вставляет HTML (`innerHTML`); страницы Расширения работают под стандартной Content Security Policy Manifest V3; код Сайтов исполняется в контексте, подготовленном Расширением, только в случае, описанном в подпункте 5.2(б)(2);

(ж) ограничения размера и срока хранения для всех хранимых Данных (пункты 3.2 и 3.3);

(з) воспроизводимая сборка и побайтовая проверка установочного пакета на соответствие исходному коду.

11.2. Пункт 11.1 описывает меры, а не результаты. Применяется пункт Б.13.

## Б.12. Разрешения

12.1. Расширение запрашивает следующие разрешения и использует каждое из них только для указанной цели:

(а) `storage` — хранение Данных, перечисленных в пунктах 3.2 и 3.3;

(б) `tabs` — чтение адресов вкладок (подпункт 3.4(а)), отправка внутренних сообщений вкладкам, открытие адреса назначения страницы-редиректора в соответствии с подпунктом 5.2(г);

(в) `scripting` — вставка и удаление CSS-правил, скрывающих рекламные элементы (подпункт 3.3.10);

(г) `declarativeNetRequest` — блокировка, перенаправление и изменение запросов в соответствии с подпунктом 5.2(а) и разделом Б.9;

(д) `privacy` — изменение общих настроек Браузера в соответствии с разделом Б.6;

(е) `webNavigation` — получение событий перехода и ошибок перехода (подпункты 3.4(в), 3.4(г) и 3.4(л));

(ж) `webRequest` — получение событий перенаправления и заголовков ответов документов и фреймов (подпункты 3.4(б) и 3.4(в)); через это разрешение Расширение не блокирует и не изменяет запросы; запрос по подпункту 5.2(б)(1) выполняется самой страницей, и его ответ проверяется по подпункту 3.4(к) без использования этого разрешения;

(з) `clipboardWrite` — запись текста в буфер обмена по команде Пользователя через помощник копирования;

(и) доступ ко всем сайтам `http` и `https` — работа Защитных функций на каждом Сайте.

12.2. Установочный пакет, опубликованный для общего использования, не запрашивает разрешение `declarativeNetRequestFeedback`. Версия для разработки запрашивает его только для локального подсчёта сработавших сетевых правил в Статистике по подпункту 3.2.2.

## Б.13. Отказ от гарантий и ограничение ответственности

13.1. Расширение распространяется на условиях GPL. В соответствии с разделами 15 и 16 GPL: НА РАСШИРЕНИЕ НЕ ПРЕДОСТАВЛЯЕТСЯ НИКАКИХ ГАРАНТИЙ В ПРЕДЕЛАХ, ДОПУСКАЕМЫХ ПРИМЕНИМЫМ ПРАВОМ. РАСШИРЕНИЕ ПРЕДОСТАВЛЯЕТСЯ «КАК ЕСТЬ» БЕЗ КАКИХ-ЛИБО ГАРАНТИЙ, ЯВНЫХ ИЛИ ПОДРАЗУМЕВАЕМЫХ, ВКЛЮЧАЯ, НО НЕ ОГРАНИЧИВАЯСЬ, ПОДРАЗУМЕВАЕМЫЕ ГАРАНТИИ ТОВАРНОЙ ПРИГОДНОСТИ И ПРИГОДНОСТИ ДЛЯ ОПРЕДЕЛЁННОЙ ЦЕЛИ. ВЕСЬ РИСК, СВЯЗАННЫЙ С КАЧЕСТВОМ И РАБОТОЙ РАСШИРЕНИЯ, НЕСЁТ ПОЛЬЗОВАТЕЛЬ. НИ ПРИ КАКИХ ОБСТОЯТЕЛЬСТВАХ, ЕСЛИ ИНОЕ НЕ ТРЕБУЕТСЯ ПРИМЕНИМЫМ ПРАВОМ ИЛИ НЕ СОГЛАСОВАНО В ПИСЬМЕННОЙ ФОРМЕ, РАЗРАБОТЧИК НЕ НЕСЁТ ОТВЕТСТВЕННОСТИ ПЕРЕД ПОЛЬЗОВАТЕЛЕМ ЗА УБЫТКИ, ВКЛЮЧАЯ ЛЮБЫЕ ОБЩИЕ, СПЕЦИАЛЬНЫЕ, СЛУЧАЙНЫЕ ИЛИ КОСВЕННЫЕ УБЫТКИ, ВОЗНИКШИЕ В СВЯЗИ С ИСПОЛЬЗОВАНИЕМ ИЛИ НЕВОЗМОЖНОСТЬЮ ИСПОЛЬЗОВАНИЯ РАСШИРЕНИЯ.

13.2. Ни одно положение настоящей Политики, включая описания Защитных функций и мер безопасности, не является гарантией, гарантией результата или обязательством, что Расширение предотвратит какой-либо конкретный риск.

13.3. Ничто в настоящей Политике не исключает и не ограничивает ответственность, которая не может быть исключена или ограничена в соответствии с применимым правом. Если применимое право не допускает ограничения ответственности в полном объёме, ответственность Разработчика ограничивается минимальным объёмом, допускаемым этим правом.

13.4. Без ограничения пункта 13.1 Разработчик не несёт ответственности за какие-либо убытки, ущерб, расходы или требования любого рода, возникшие вследствие или в связи с:

(а) недоступностью, неработоспособностью, неполной загрузкой или некорректным отображением любого Сайта, в том числе в результате блокировки запросов, удаления параметров адреса, изменения заголовков запросов, подмены значений интерфейсов, ограничения хранилищ или повышения протокола;

(б) утратой, повреждением или несохранением любых данных, включая данные, которые Сайт не смог сохранить из-за Защитной функции, а также удалением Данных в соответствии с пунктом Б.3;

(в) приостановлением, ограничением, прекращением, проверкой или блокировкой любой учётной записи Пользователя, отказом в предоставлении любой услуги, отклонением любого платежа или операции либо иной мерой, принятой оператором Сайта, платёжным сервисом, банком или системой противодействия мошенничеству, ботам или системой проверки личности в ответ на использование Расширения;

(г) точностью, полнотой, актуальностью или законностью встроенных списков, включённых в пакет списков фильтров и критериев предупреждений, в том числе предупреждениями, показанными для безопасных адресов, и отсутствием предупреждений для вредоносных адресов;

(д) действиями и бездействием Третьих лиц, включая операторов Сайтов, авторов списков фильтров, производителя Браузера и оператора платформы распространения;

(е) неработоспособностью любой Защитной функции в соответствии с описанием, в том числе в обстоятельствах, перечисленных в пункте Б.10;

(ж) решениями, принятыми или не принятыми Пользователем на основании информации, отображаемой Расширением, включая предупреждения, статистику и отчёт об исходящих данных;

(з) использованием HTTP после явного отключения повышения до HTTPS или добавления исключения Пользователем (Б.5.2(в));

(и) изменениями Браузера, операционной системы, Устройства или Сайтов, влияющими на работу Расширения;

(к) любым использованием Расширения в нарушение пункта Б.14;

(л) установкой или использованием версии Расширения, изменённой лицом, не являющимся Разработчиком, или полученной не из Репозитория и не с платформы распространения, указанной в Репозитории.

13.5. Расширение предоставляется безвозмездно. Разработчик не обязан оказывать поддержку, сопровождение, выпускать обновления и исправления, обеспечивать совместимость с какой-либо версией Браузера и сохранять доступность Расширения для установки.

13.6. Расширение не разработано, не испытано и не предназначено для использования в любой ситуации, в которой его отказ, некорректная работа или недоступность могут повлечь смерть, телесные повреждения, вред здоровью либо значительный имущественный, финансовый или экологический ущерб, а также в качестве единственного средства защиты конфиденциальной информации, финансовых активов или систем, критичных для безопасности. Пользователь не должен полагаться на Расширение в таких целях.

13.7. Ничто в настоящей Политике не является юридической, технической или консультацией по безопасности для Пользователя. Положения о юридическом значении какого-либо сигнала или настройки (включая сигнал Global Privacy Control) описывают только назначение функции; их юридическое значение определяется исключительно правом, применимым к соответствующему Сайту.

## Б.14. Законное использование и ответственность Пользователя

14.1. Пользователь самостоятельно и единолично отвечает за то, чтобы установка Расширения, его настройка и каждое действие, совершаемое с его помощью, соответствовали: (а) законодательству, применимому к Пользователю; (б) законодательству, применимому к посещаемым Сайтам; (в) условиям использования Сайтов, Браузера, платформы распространения и любых иных сервисов, используемых вместе с Расширением.

14.2. Разработчик не предназначает, не одобряет, не поощряет и не разрешает использование Расширения в каких-либо незаконных целях, включая:

(а) мошенничество или иное введение в заблуждение, незаконное по праву, применимому к Пользователю или к соответствующему Сайту, хищение личных данных или выдачу себя за другое лицо; подмена технических характеристик Браузера Защитными функциями является назначением Расширения, а допустимость такой подмены в конкретном случае определяется пунктом 14.4;

(б) неправомерный доступ к любой учётной записи, компьютерной системе, сети или данным;

(в) обход проверки личности, проверки возраста, процедур противодействия легализации преступных доходов, санкционных проверок, географических ограничений или мер противодействия мошенничеству, если такой обход запрещён применимым правом;

(г) создание или использование учётных записей, операций или трафика в нарушение применимого права, в том числе с целью манипулирования платежами, акциями, рейтингами, голосованиями или показателями рекламы;

(д) распространение вредоносного программного обеспечения, нежелательных сообщений или материалов, незаконных по применимому праву;

(е) нарушение интеллектуальных прав, права на неприкосновенность частной жизни или иных прав любого лица;

(ж) любое иное действие или бездействие, запрещённое правом, применимым к Пользователю или к соответствующему Сайту.

14.3. Разработчик не отслеживает, не контролирует, не регистрирует и не проверяет, как, кем и с какой целью используется Расширение, и не имеет для этого технической возможности (пункт Б.5.1). Любое использование Расширения в противоречие пункту 14.2 осуществляется исключительно на риск и под единоличную ответственность Пользователя. Разработчик не несёт ответственности за любые последствия такого использования, включая требования Третьих лиц, штрафы, пени, санкции, судебные расходы и вред, причинённый любому лицу.

14.4. Значения, которые Расширение передаёт Сайтам по подпункту Б.5.2(а), включая подменённые характеристики браузера, устройства, языка и часового пояса, а также сигнал Global Privacy Control, выбираются и включаются Пользователем. Пользователь единолично отвечает за передачу этих значений и её последствия в соответствии с условиями использования Сайтов и применимым правом.

14.5. Пункт Б.14 не ограничивает права, предоставленные GPL, на запуск, изучение, копирование, изменение и распространение Расширения, не является дополнительным ограничением в смысле раздела 10 GPL и не является условием лицензии. Он выражает исключительно позицию Разработчика в отношении ответственности за использование Расширения.


## Б.15. Сообщение об уязвимостях

15.1. Об уязвимости сообщается в закрытом порядке через функцию security advisories («Report a vulnerability») Репозитория. До публикации исправления об уязвимостях не сообщается через публичные трекеры задач, форумы и социальные сети.

15.2. Сообщение должно содержать: (а) версию Расширения; (б) наименование и версию Браузера; (в) шаги, необходимые для воспроизведения уязвимости; (г) описание её последствий.

15.3. Сообщение не должно содержать Персональные данные отправителя или иных лиц сверх строго необходимых для воспроизведения уязвимости.

15.4. Разработчик рассматривает сообщения добровольно. Настоящий пункт не создаёт обязанности Разработчика ответить в определённый срок, устранить уязвимость или выплатить вознаграждение.

## Б.16. Изменение Политики

16.1. Разработчик вправе изменять настоящую Политику. Каждое изменение публикуется в Репозитории с новым номером версии документа и новой датой вступления в силу.

16.2. Изменённая Политика применяется к версиям Расширения, указанным в её заголовке. Версия Расширения, установленная до даты вступления изменения в силу, продолжает работать так, как описано в Политике, применявшейся к этой версии.

## Б.17. Порядок обращений

17.1. Обращения, касающиеся настоящей Политики, направляются через Репозиторий: об уязвимостях — в порядке пункта Б.15, по остальным вопросам — через трекер задач репозитория.

## Б.18. Языки

18.1. Настоящая Политика составлена на английском (Часть A) и русском (Часть Б) языках. Обе версии имеют одинаковое содержание.

18.2. При расхождении между английской и русской версиями преимущественную силу имеет английская версия.

18.3. Подпункты, обозначенные латинскими буквами в Части A, соответствуют в том же порядке подпунктам, обозначенным кириллическими буквами в Части Б: (a) — (а), (b) — (б), (c) — (в), (d) — (г), (e) — (д), (f) — (е), (g) — (ж), (h) — (з), (i) — (и), (j) — (к), (k) — (л), (l) — (м). Номера пунктов и разделов в обеих Частях совпадают; префиксу «A.» в Части A соответствует префикс «Б.» в Части Б.
