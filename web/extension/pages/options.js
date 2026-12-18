(async () => {
  const C = window.PGCore, $ = (i) => document.getElementById(i);
  const send = (m) => new Promise((r) => chrome.runtime.sendMessage(m, (x) => { void chrome.runtime.lastError; r(x); }));
  const QUICK = [['Gmail', 'https://mail.google.com'], ['Outlook', 'https://outlook.live.com'], ['Outlook 365', 'https://outlook.office.com'], ['WhatsApp Web', 'https://web.whatsapp.com'], ['Telegram Web', 'https://web.telegram.org'], ['Messenger', 'https://www.messenger.com'], ['LinkedIn', 'https://www.linkedin.com'], ['Slack', 'https://app.slack.com'], ['Discord', 'https://discord.com']];
  async function render() {
    const s = { ...C.DEFAULTS, ...(await chrome.storage.local.get(null)) }; $('backend').value = s.backend; $('token').value = s.token;
    $('remote').textContent = C.isLocalBackend(s.backend) ? 'This is your own computer: message text stays on your device.' : 'WARNING: this is not your own computer. Message text and links from enabled sites are sent to it.';
    const mk = (id, list, onRemove) => { const box = $(id); box.replaceChildren(); if (!list.length) { const p = document.createElement('span'); p.className = 'sub'; p.textContent = 'None yet.'; box.append(p); } list.forEach((v) => { const t = document.createElement('span'); t.className = 'tag'; t.append(document.createTextNode(v)); const b = document.createElement('button'); b.textContent = 'x'; b.setAttribute('aria-label', 'Remove ' + v); b.addEventListener('click', () => onRemove(v)); t.append(b); box.append(t); }); };
    mk('sites', s.sites, async (o) => { await send({ type: 'disableSite', origin: o }); render(); });
    mk('trusted', s.trusted, async (d) => { await chrome.storage.local.set({ trusted: s.trusted.filter((x) => x !== d) }); render(); });
    $('quick').replaceChildren(); QUICK.filter(([, o]) => !s.sites.includes(o)).forEach(([n, o]) => { const b = document.createElement('button'); b.className = 'chip'; b.textContent = '+ ' + n; b.addEventListener('click', async () => { const ok = await chrome.permissions.request({ origins: [o + '/*'] }); if (ok) { await send({ type: 'enableSite', origin: o }); render(); } }); $('quick').append(b); });
  }
  $('save').addEventListener('click', async () => {
    const backend = $('backend').value.trim().replace(/\/+$/, ''), u = C.parse(backend), msg = $('msg');
    if (!u || !/^https?:$/.test(u.protocol)) { msg.textContent = 'Enter a full address such as http://127.0.0.1:8000'; return; }
    if (!C.isLocalBackend(backend)) { const ok = await chrome.permissions.request({ origins: [u.origin + '/*'] }); if (!ok) { msg.textContent = 'Permission to contact that server was not granted.'; return; } }
    await chrome.storage.local.set({ backend, token: $('token').value }); msg.textContent = 'Testing...';
    const r = await send({ type: 'health' }); msg.textContent = r && r.ok ? 'Connected \u2713' : 'Not reachable: ' + ((r && r.error) || 'no answer'); render();
  });
  render();
})();
