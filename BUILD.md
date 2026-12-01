# Build instructions — Browser Security Shield 2.0.1

Source code: https://github.com/ppvikentiy/browser-security
License: GNU GPL v3

1. No minification, bundling or transpilation is used. Every JavaScript, HTML and CSS file in the package is identical to the file in the repository. The build only copies files and creates a ZIP archive.

2. Requirements: Node.js 18 or later. No npm dependencies and no network access are needed for the build (the only npm dependency, Playwright, is used by the tests only).

3. Steps:

   ```
   git clone https://github.com/ppvikentiy/browser-security.git
   cd browser-security
   node tools/build.mjs
   ```

4. Output:

   ```
   dist/browser-security/            unpacked extension
   dist/browser-security-2.0.1.zip   the uploaded package
   ```

5. The build copies `manifest.json`, `LICENSE`, `README*.md`, `SECURITY.md`, `THIRD-PARTY-NOTICES.md` and the folders `src/`, `ui/`, `assets/`, `rulesets/`. The only change it makes is in `manifest.json`: the development-only permission `declarativeNetRequestFeedback` is removed.

6. Optional verification (compares the package byte-for-byte with the sources and checks the ZIP):

   ```
   node tools/verify-package.mjs
   ```

7. `rulesets/easylist.json` and `rulesets/easyprivacy.json` are static declarativeNetRequest rules generated from the EasyList and EasyPrivacy lists (`vendor/lists/*.txt`, https://easylist.to/) by:

   ```
   node tools/lists.mjs
   ```

   The generated files are committed to the repository; regenerating them is not required for the build.
