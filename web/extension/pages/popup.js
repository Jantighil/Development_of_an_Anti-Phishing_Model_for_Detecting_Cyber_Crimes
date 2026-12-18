(async () => {
  const C = window.PGCore, $ = (i) => document.getElementById(i);
  const send = (m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => { void chrome.runtime.lastError; r(x); }));
  const s = { ...C.DEFAULTS, ...(await chrome.storage.local.get(null)) };
  ['enabled', 'navGuard', 'scanLinks', 'scanText'].forEach((k) => { $(k).checked = !!s[k]; $(k).addEventListener('change', () => chrome.storage.local.set({ [k]: $(k).checked })); });
  $('opts').addEventListener('click', (e) => { e.preventDefault(); chrome.runtime.openOptionsPage(); });
  send({ type: 'health' }).then((r) => { const st = $('status'); st.textContent = ''; const b = document.createElement('span');
    if (r && r.ok) { b.className = 'ok'; b.textContent = 'Connected to your PhishGuard server'; } else { b.className = 'bad'; b.textContent = 'Server not reachable: ' + ((r && r.error) || 'no answer') + '. Start it with: python -m uvicorn app.main:app'; } st.append(b); });
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true }); const x = tab && tab.url ? C.parse(tab.url) : null;
  if (x && (x.protocol === 'http:' || x.protocol === 'https:')) {
    const origin = x.origin, on = s.sites.includes(origin), btn = $('toggleSite'); btn.hidden = false;
    $('site').textContent = x.hostname + (on ? ' - scanning links and messages here' : ' - not scanned yet (links you open are still checked)');
    btn.textContent = on ? 'Stop scanning this site' : 'Scan links and messages on this site';
    btn.addEventListener('click', async () => {
      if (on) { await send({ type: 'disableSite', origin }); } else { const ok = await chrome.permissions.request({ origins: [origin + '/*'] }); if (!ok) return; await send({ type: 'enableSite', origin }); }
      window.close();
    });
  } else $('site').textContent = 'Open a website to enable scanning for it.';
})();
