/* PhishGuard service worker: talks to the backend, caches results, guards navigation, manages per-site content scripts. */
importScripts('core.js');
const C = self.PGCore, cache = new C.TTLCache(10 * 60 * 1000, 800), PERMS = { origins: [] };

async function getSettings() { const s = await chrome.storage.local.get(null); return { ...C.DEFAULTS, ...s }; }
async function api(path, body) {
  const s = await getSettings();
  if (!s.enabled) return { ok: false, error: 'PhishGuard is turned off' };
  try {
    const r = await fetch(s.backend.replace(/\/+$/, '') + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-PhishGuard-Token': s.token || '' }, body: JSON.stringify(body) });
    if (!r.ok) { let d = ''; try { d = (await r.json()).detail; } catch (_) {} return { ok: false, error: r.status === 401 ? 'wrong or missing token' : (typeof d === 'string' && d) || 'server error ' + r.status }; }
    return { ok: true, data: await r.json() };
  } catch (_) { return { ok: false, error: 'cannot reach the PhishGuard server at ' + s.backend }; }
}
async function scan(urls, texts, pageUrl) {
  const out = { links: [], texts: [] }, need = [];
  for (const u of urls || []) { const c = cache.get('l:' + u); if (c) out.links.push(c); else need.push(u); }
  if (need.length || (texts && texts.length)) {
    const r = await api('/api/ext/scan', { page_url: pageUrl || '', urls: need, texts: texts || [] });
    if (!r.ok) return r;
    r.data.links.forEach((l) => { cache.set('l:' + l.url, l); out.links.push(l); }); out.texts = r.data.texts;
  }
  return { ok: true, data: out };
}
async function analyze(kind, value, context) {
  const k = 'a:' + kind + ':' + C.hash(value); const c = cache.get(k); if (c) return { ok: true, data: c };
  const r = await api('/api/ext/analyze', { kind, value, context: context || 'message' }); if (r.ok) cache.set(k, r.data); return r;
}

/* ---------- messages from content scripts / pages ---------- */
chrome.runtime.onMessage.addListener((m, sender, reply) => {
  (async () => {
    switch (m.type) {
      case 'getSettings': return reply({ ok: true, data: await getSettings() });
      case 'scan': return reply(await scan(m.urls, m.texts, m.pageUrl));
      case 'analyze': return reply(await analyze(m.kind, m.value, m.context));
      case 'badge': if (sender.tab) { chrome.action.setBadgeBackgroundColor({ color: '#b3261e', tabId: sender.tab.id }); chrome.action.setBadgeText({ text: m.count ? String(m.count) : '', tabId: sender.tab.id }); } return reply({ ok: true });
      case 'trust': { const s = await getSettings(); if (!s.trusted.includes(m.domain)) s.trusted.push(m.domain); await chrome.storage.local.set({ trusted: s.trusted }); return reply({ ok: true }); }
      case 'bypass': { const b = (await chrome.storage.session.get('bypass')).bypass || {}; b[m.url] = Date.now() + 10 * 60 * 1000; await chrome.storage.session.set({ bypass: b }); return reply({ ok: true }); }
      case 'enableSite': await registerSite(m.origin); return reply({ ok: true });
      case 'disableSite': await unregisterSite(m.origin); return reply({ ok: true });
      case 'health': { const r = await api('/api/ext/scan', { urls: [], texts: [] }); return reply(r.ok ? { ok: true, data: { engine: r.data.engine } } : r); }
      default: return reply({ ok: false, error: 'unknown message' });
    }
  })();
  return true;   // async reply
});

/* ---------- navigation guard: check an address before the page is shown ---------- */
chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !C.isHttp(d.url)) return;
  const s = await getSettings(); if (!s.enabled || !s.navGuard) return;
  const x = C.parse(d.url); if (C.isPrivateHost(x.hostname) || C.isTrusted(d.url, s.trusted) || x.hostname === C.backendHost(s.backend)) return;
  const bypass = (await chrome.storage.session.get('bypass')).bypass || {}; if (bypass[d.url] && bypass[d.url] > Date.now()) return;
  x.hash = ''; const r = await scan([x.href], [], ''); if (!r.ok || !r.data.links.length) return;
  const item = r.data.links[0], act = C.actionFor(item);
  if (act === 'modal') chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL('pages/warning.html') + '?u=' + encodeURIComponent(d.url) + '&v=' + encodeURIComponent(item.verdict) + '&r=' + item.risk });
  else if (act === 'toast') { chrome.action.setBadgeBackgroundColor({ color: '#c98a00', tabId: d.tabId }); chrome.action.setBadgeText({ text: '?', tabId: d.tabId }); }
});

/* ---------- per-site content scripts (only for origins the user enabled) ---------- */
const idFor = (origin) => 'pg-' + C.hash(origin);
async function registerSite(origin) {
  const s = await getSettings(); const pattern = origin.replace(/\/+$/, '') + '/*';
  try { await chrome.scripting.unregisterContentScripts({ ids: [idFor(origin)] }); } catch (_) {}
  await chrome.scripting.registerContentScripts([{ id: idFor(origin), matches: [pattern], js: ['src/core.js', 'src/render.js', 'src/content.js'], css: ['src/content.css'], runAt: 'document_idle', persistAcrossSessions: true }]);
  if (!s.sites.includes(origin)) { s.sites.push(origin); await chrome.storage.local.set({ sites: s.sites }); }
}
async function unregisterSite(origin) {
  try { await chrome.scripting.unregisterContentScripts({ ids: [idFor(origin)] }); } catch (_) {}
  const s = await getSettings(); await chrome.storage.local.set({ sites: s.sites.filter((o) => o !== origin) });
  try { await chrome.permissions.remove({ origins: [origin.replace(/\/+$/, '') + '/*'] }); } catch (_) {}
}
chrome.runtime.onInstalled.addListener(async () => { const s = await getSettings(); await chrome.storage.local.set({ ...C.DEFAULTS, ...s }); });
