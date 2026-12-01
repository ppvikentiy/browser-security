# Third-Party Notices

Browser Security Shield is licensed under the GNU General Public License version 3 ([LICENSE](LICENSE)).
Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors.

The package includes the following third-party components. Their original licenses remain in force for those components.

## Popup design (`ui/popup-ui.css`)

- Source: security-browser-ex, commit 46c0f64 — https://github.com/ppvikentiy/security-browser-ex/tree/46c0f64c3b469f9ced0dc7c881affbbf8054c4cf
- Copyright (c) 2026 Vikentiy Pachovskiy
- License: MIT — full text in [ui/REFERENCE-LICENSE.txt](ui/REFERENCE-LICENSE.txt)

The MIT license is compatible with the GNU GPL v3; the file is distributed as part of the GPL-licensed extension with its MIT notice preserved.

## Filter lists (`rulesets/easylist.json`, `rulesets/easyprivacy.json`)

- Source: EasyList and EasyPrivacy — https://easylist.to/ (The EasyList authors)
- License: GNU GPL v3 or Creative Commons Attribution-ShareAlike 3.0, at your option
- Converted by `tools/lists.mjs` from `vendor/lists/*.txt`; version and source recorded in `rulesets/lists-meta.json`; notice in [rulesets/LICENSE-lists.txt](rulesets/LICENSE-lists.txt)

## Development dependencies (not distributed)

- Playwright — Apache License 2.0 — used only by the test suites; not included in the extension package.
