/* PhishGuard extension - pure helpers (no chrome.* calls) so they can be unit-tested in Node. */
(function (root) {
  const SECOND = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'sch', 'mil', 'or', 'ne', 'go', 'nic']);
  const DEFAULTS = { enabled: true, backend: 'http://127.0.0.1:8000', token: '', navGuard: true, scanLinks: true, scanText: true, trusted: [], sites: [] };

  function parse(u) { try { return new URL(u); } catch (_) { return null; } }
  function isHttp(u) { const x = parse(u); return !!x && (x.protocol === 'http:' || x.protocol === 'https:'); }
  function registrable(host) {
    host = (host || '').toLowerCase().replace(/\.$/, ''); const p = host.split('.');
    if (/^[\d.]+$/.test(host) || p.length < 3) return host;
    return p.slice(SECOND.has(p[p.length - 2]) && p[p.length - 1].length === 2 ? -3 : -2).join('.');
  }
  function isPrivateHost(host) {
    host = (host || '').toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
    const m = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/); if (!m) return host.includes(':');
    const a = +m[1], b = +m[2];
    return a === 10 || a === 127 || a === 0 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
  }
  function isTrusted(url, trusted) { const x = parse(url); return !!x && (trusted || []).includes(registrable(x.hostname)); }
  function backendHost(backend) { const x = parse(backend); return x ? x.hostname : ''; }
  function isLocalBackend(backend) { const h = backendHost(backend); return h === '127.0.0.1' || h === 'localhost' || h === '[::1]'; }

  /* Which links on a page are worth sending: http(s), a different site from the page, not trusted, not private, no fragment, deduped, capped. */
  function linksToCheck(hrefs, pageUrl, trusted, cap) {
    const page = parse(pageUrl), pageReg = page ? registrable(page.hostname) : '', seen = new Set(), out = [];
    for (const h of hrefs) {
      const x = parse(h); if (!x || !(x.protocol === 'http:' || x.protocol === 'https:')) continue;
      if (isPrivateHost(x.hostname) || isTrusted(h, trusted)) continue;
      if (registrable(x.hostname) === pageReg) continue;
      x.hash = ''; const k = x.href; if (seen.has(k) || k.length > 2048) continue; seen.add(k); out.push(k);
      if (out.length >= (cap || 25)) break;
    }
    return out;
  }
  /* What the user sees: a hard pop-up only for PHISHING, or SUSPICIOUS carrying a strong rule flag / several tactics; other SUSPICIOUS gets a quiet toast. */
  function actionFor(item) {
    if (!item) return 'none';
    if (item.verdict === 'PHISHING') return 'modal';
    if (item.verdict === 'SUSPICIOUS') return (item.flags && item.flags.length) || (item.tactics && item.tactics.length >= 2) ? 'modal' : 'toast';
    return 'none';
  }
  function hash(s) { let h = 5381; for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0; return String(h >>> 0); }
  class TTLCache {
    constructor(ms, max) { this.ms = ms; this.max = max || 500; this.m = new Map(); }
    get(k) { const e = this.m.get(k); if (!e) return undefined; if (Date.now() - e.t > this.ms) { this.m.delete(k); return undefined; } return e.v; }
    set(k, v) { if (this.m.size >= this.max) this.m.delete(this.m.keys().next().value); this.m.set(k, { v, t: Date.now() }); }
  }
  const api = { DEFAULTS, parse, isHttp, registrable, isPrivateHost, isTrusted, backendHost, isLocalBackend, linksToCheck, actionFor, hash, TTLCache };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.PGCore = api;
})(typeof self !== 'undefined' ? self : this);
