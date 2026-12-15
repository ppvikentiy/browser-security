// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Vikentii Pachovskii and Browser Security contributors
export async function api(message) {
  const result = await chrome.runtime.sendMessage(message);
  if (!result?.ok) throw new Error(result?.error || 'Extension unavailable');
  return result;
}
export const el = (tag, attributes = {}, children = []) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) {
    if (key === 'text') node.textContent = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children); return node;
};
export const get = (object, path) => path.split('.').reduce((v, k) => v[k], object);
export const modules = ['focus', 'fingerprint', 'network', 'webrtc', 'ads', 'privacy', 'egress', 'device', 'threat', 'enhanced', 'copy'];
export const sum = counts => Object.values(counts || {}).reduce((a, b) => a + b, 0);
const statusTimers = new WeakMap();
export function expireSavedStatus(node) {
  clearTimeout(statusTimers.get(node));
  const text = node.textContent;
  statusTimers.set(node, setTimeout(() => { if (!node.className && node.textContent === text) node.textContent = ''; statusTimers.delete(node); }, 4000));
}
