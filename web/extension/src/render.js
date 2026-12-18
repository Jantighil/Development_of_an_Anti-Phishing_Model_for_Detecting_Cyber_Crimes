/* PhishGuard - shared renderer. Every string goes through textContent: nothing from a web page or the server is ever parsed as HTML. */
(function (root) {
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = String(text); return e; };
  const pct = (x) => Math.round(x * 1000) / 10;

  const CSS = `
  :host{all:initial}*{box-sizing:border-box}
  .pg{font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:#14213d}
  .veil{position:fixed;inset:0;background:rgba(10,14,30,.62);z-index:2147483646;display:flex;align-items:center;justify-content:center;padding:16px}
  .card{background:#fff;color:#14213d;border-radius:14px;max-width:640px;width:100%;max-height:92vh;display:flex;flex-direction:column;box-shadow:0 20px 60px rgba(0,0,0,.45);overflow:hidden}
  .head{padding:16px 20px;color:#fff;display:flex;gap:12px;align-items:center}.head.bad{background:#b3261e}.head.warn{background:#8a5a00}
  .head h2{margin:0;font-size:1.15rem}.head .sub{opacity:.9;font-size:.85rem}.ico{font-size:1.8rem}
  .body{padding:16px 20px;overflow:auto}.foot{padding:12px 20px;border-top:1px solid #dfe3ee;display:flex;gap:8px;flex-wrap:wrap;background:#f6f7fb}
  .meter{height:10px;border-radius:5px;background:#dfe3ee;overflow:hidden;margin:8px 0 2px}.meter>div{height:100%;background:linear-gradient(90deg,#1b6e3c,#c98a00,#b3261e)}
  .scale{display:flex;justify-content:space-between;font-size:.72rem;color:#5b6478}
  button{font:inherit;padding:9px 14px;border-radius:8px;border:1px solid #2447d6;background:#fff;color:#2447d6;cursor:pointer;font-weight:600}
  button.primary{background:#2447d6;color:#fff}button.danger{border-color:#b3261e;color:#b3261e}button.ghost{border-color:#9aa3b8;color:#5b6478;font-weight:500}button:focus-visible{outline:3px solid #2447d6;outline-offset:2px}
  h3{margin:16px 0 6px;font-size:.95rem}p{margin:.4rem 0}.sub{color:#5b6478;font-size:.85rem}.lbl{font-weight:700}
  code{background:#f6f7fb;border:1px solid #dfe3ee;border-radius:5px;padding:1px 6px;margin:0 4px 2px 0;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85rem;word-break:break-all;display:inline-block}
  .finding{border:1px solid #dfe3ee;border-left-width:5px;border-radius:8px;padding:10px 12px;margin:8px 0}.finding p{margin:.3rem 0}
  .sev-high{border-left-color:#b3261e}.sev-medium{border-left-color:#c98a00}.sev-low{border-left-color:#9aa3b8}
  .sev{font-size:.68rem;font-weight:800;padding:2px 7px;border-radius:5px;margin-right:8px;background:#dfe3ee}.sev-high .sev{background:#fdeceb;color:#b3261e}.sev-medium .sev{background:#fff4de;color:#8a5a00}
  ul{margin:.3rem 0;padding-left:1.2rem}li{margin:.25rem 0}table{border-collapse:collapse;width:100%}th{text-align:left;vertical-align:top;padding:4px 10px 4px 0;white-space:nowrap}td{padding:4px 0;vertical-align:top;word-break:break-word}
  tr.owner{background:#e6f5ec}.excerpt{background:#f6f7fb;border:1px solid #dfe3ee;border-radius:8px;padding:8px 10px;font-size:.85rem;word-break:break-word;max-height:90px;overflow:auto}
  .toast{position:fixed;right:16px;top:16px;z-index:2147483646;width:min(380px,calc(100vw - 32px));background:#fff;border-left:6px solid #c98a00;border-radius:10px;box-shadow:0 10px 30px rgba(0,0,0,.35);padding:12px 14px}
  .toast .t{font-weight:700}.toast .row{display:flex;gap:8px;margin-top:8px}.note{background:#fff4de;color:#8a5a00;border-radius:8px;padding:8px 10px;margin:8px 0}`;

  function ul(items, mark) { const u = el('ul'); items.forEach((t) => u.append(el('li', null, (mark ? mark + ' ' : '') + t))); return u; }
  function h3(t) { return el('h3', null, t); }

  function meter(risk) {
    const w = el('div'), m = el('div', 'meter'), b = el('div'); b.style.width = Math.max(pct(risk), 1) + '%'; m.append(b);
    const s = el('div', 'scale'); s.append(el('span', null, '0% safe'), el('span', null, pct(risk) + '% risk'), el('span', null, '100% phishing')); w.append(m, s); return w;
  }
  function finding(f) {
    const c = el('div', 'finding sev-' + f.severity), h = el('div'); h.append(el('span', 'sev', f.severity.toUpperCase()), el('strong', null, f.title)); c.append(h);
    const ev = el('p'); ev.append(el('span', 'lbl', 'What we saw: ')); f.evidence.forEach((e) => ev.append(el('code', null, e))); c.append(ev);
    [['What it is', f.what], ['Why attackers use it', f.why], ['How to spot it yourself', f.spot]].forEach(([l, t]) => { const p = el('p'); p.append(el('span', 'lbl', l + ': '), document.createTextNode(t)); c.append(p); });
    return c;
  }
  /* full educational report (same structure the server builds for the website) */
  function renderReport(r) {
    const box = el('div');
    box.append(h3('Why this was flagged'), ...r.verdict_explained.map((t) => el('p', null, t)));
    if (r.anatomy) {
      box.append(h3('Anatomy of the address')); const t = el('table');
      r.anatomy.parts.forEach((p) => { const tr = el('tr', p.owner ? 'owner' : ''), td = el('td'); td.append(el('code', null, p.text)); tr.append(el('th', null, p.part), td, el('td', 'sub', p.note)); t.append(tr); });
      box.append(t);
    }
    box.append(h3(r.findings.length ? 'Warning signs found (' + r.findings.length + ')' : 'Warning signs found'));
    if (r.findings.length) r.findings.forEach((f) => box.append(finding(f))); else box.append(el('p', 'sub', 'None of the specific warning signs we look for were found.'));
    if (r.clean_checks.length) box.append(h3('Checks that came out clean'), ul(r.clean_checks, '\u2713'));
    box.append(h3('What we cannot verify'), ul(r.cannot_verify, '?'), h3('What to do now'), ul(r.actions, '\u2022'), h3('Double-check it yourself'), ul(r.verify_yourself, '\u2022'));
    return box;
  }
  function injectCss() { const st = document.createElement('style'); st.textContent = CSS.replace(':host{all:initial}', ''); document.head.append(st); }
  root.PG = { el, pct, CSS, meter, renderReport, ul, injectCss };
})(typeof self !== 'undefined' ? self : this);
