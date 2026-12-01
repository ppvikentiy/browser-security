// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
// Read-only viewer for the legal and reference documents bundled with the
// extension. Chrome downloads files without a known text type (LICENSE), so
// they are fetched from the package and shown as plain text. Only the files
// listed below can be opened; the text is inserted with textContent.
const DOCUMENTS = { LICENSE: 'aboutLicense', 'SECURITY.md': 'aboutSecurity', 'THIRD-PARTY-NOTICES.md': 'aboutNotices', 'README.md': 'aboutDocs', 'README-RU.md': 'aboutDocs', 'ui/REFERENCE-LICENSE.txt': 'aboutNotices', 'rulesets/LICENSE-lists.txt': 'aboutNotices' };
const { settings } = await chrome.storage.local.get('settings').catch(() => ({})) ?? {};
const language = ['ru', 'en', 'uk'].includes(settings?.language) ? settings.language : 'ru';
document.documentElement.lang = language;
document.documentElement.dataset.theme = settings?.theme === 'dark' ? 'dark' : 'light';
const t = key => BSLang(language, key);
const file = new URLSearchParams(location.search).get('file');
const title = document.querySelector('#document-title'), text = document.querySelector('#document-text');
document.querySelector('#back').textContent = `← ${t('about')}`;
if (!Object.hasOwn(DOCUMENTS, file)) {
  title.textContent = t('documentUnavailable');
} else {
  title.textContent = `${t(DOCUMENTS[file])} — ${file}`;
  document.title = `${file} · Browser Security Shield`;
  try {
    const response = await fetch(chrome.runtime.getURL(file));
    if (!response.ok) throw new Error(String(response.status));
    text.textContent = await response.text();
  } catch (error) { text.textContent = `${t('error')}: ${error.message}`; }
}
