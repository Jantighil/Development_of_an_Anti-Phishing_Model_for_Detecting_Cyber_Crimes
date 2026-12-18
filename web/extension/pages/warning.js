(() => {
  const P = window.PG, C = window.PGCore, q = new URLSearchParams(location.search), url = q.get('u') || '', verdict = q.get('v') || '', risk = parseFloat(q.get('r') || '0');
  P.injectCss(); document.getElementById('url').textContent = url;
  if (verdict !== 'PHISHING') document.getElementById('title').textContent = 'Suspicious website - proceed with caution';
  document.getElementById('meter').append(P.meter(isNaN(risk) ? 0 : risk));
  const send = (m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => { void chrome.runtime.lastError; r(x); }));
  document.getElementById('back').addEventListener('click', () => { if (history.length > 1) history.back(); else location.href = 'about:blank'; });
  let armed = false; const go = document.getElementById('go');
  go.addEventListener('click', async () => { if (!armed) { armed = true; go.textContent = 'Click again to open it (you may lose passwords or money)'; return; } await send({ type: 'bypass', url }); location.href = url; });
  document.getElementById('trust').addEventListener('click', async () => { const x = C.parse(url); if (x) { await send({ type: 'trust', domain: C.registrable(x.hostname) }); location.href = url; } });
  send({ type: 'analyze', kind: 'url', value: url }).then((r) => {
    const d = document.getElementById('detail'); d.replaceChildren();
    if (!r || !r.ok) { d.append(P.el('p', 'note', 'The detailed explanation is unavailable (' + ((r && r.error) || 'no response') + '). The block still stands.')); return; }
    d.append(P.renderReport(r.data.report));
  });
})();
