// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
export function pageKey(raw) {
  try { const url = new URL(raw); if (!['http:', 'https:'].includes(url.protocol)) return ''; url.hash = ''; return url.href; } catch { return ''; }
}
export function warningPolicy(store, tabId, url, now = Date.now()) {
  const entries = Array.isArray(store[tabId]) ? store[tabId] : [];
  const entry = entries.find(entry => entry?.url === pageKey(url));
  return { muted: entry?.muted === true, hideUntil: Number.isFinite(entry?.hideUntil) && entry.hideUntil > now ? entry.hideUntil : 0 };
}
export function dismissWarning(store, tabId, url, action, now = Date.now()) {
  const key = pageKey(url);
  if (!Number.isInteger(tabId) || tabId < 0 || !key || !['mute', 'snooze'].includes(action)) throw new Error('Invalid warning action');
  const previous = Array.isArray(store[tabId]) ? store[tabId] : [];
  const entries = previous.filter(entry => entry?.url !== key && (entry?.muted === true || entry?.hideUntil > now)).slice(-49);
  return { ...store, [tabId]: [...entries, { url:key, muted:action === 'mute', hideUntil:action === 'snooze' ? now + 180000 : 0 }] };
}
