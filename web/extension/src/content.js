/* PhishGuard content script. Runs only on sites the user enabled. Reads visible links and message text, asks the (local) backend,
   and shows an immediate warning. Text is never stored; results are kept in memory for this page only. */
(function () {
  if (window.__phishguardLoaded) return; window.__phishguardLoaded = true;
  const C = window.PGCore, P = window.PG, el = P.el;
  const CHAT_HOSTS = ['web.whatsapp.com', 'web.telegram.org', 'messenger.com', 'discord.com', 'app.slack.com', 'teams.microsoft.com'];
  const context = CHAT_HOSTS.some((h) => location.hostname === h || location.hostname.endsWith('.' + h)) ? 'chat' : 'message';
  let settings = null, timer = null, root = null, shadow = null, showing = false;
  const roots = new Set(), doneBlocks = new WeakSet(), seenText = new Set(), scannedLinks = new Set(), alerted = new Set(), flaggedLinks = new Map(), queue = [];
  let textBudget = 40, flagCount = 0;

  function send(msg) {
    return new Promise((resolve) => {
      try { chrome.runtime.sendMessage(msg, (r) => { void chrome.runtime.lastError; resolve(r); }); } catch (_) { resolve(undefined); }
    });
  }

  /* ---------- collecting candidates ---------- */
  const SKIP = 'script,style,noscript,textarea,input,select,[contenteditable="true"],[contenteditable=""],#phishguard-root,code,pre';
  function collectTexts(rootNode) {
    const out = [], walker = document.createTreeWalker(rootNode, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = walker.nextNode()) && out.length < 8 && textBudget > 0) {
      const t = n.nodeValue; if (!t || t.trim().length < 20) continue;
      const pe = n.parentElement; if (!pe || pe.closest(SKIP)) continue;
      const block = pe.closest('p,li,td,blockquote,article,div') || pe; if (doneBlocks.has(block)) continue;
      let hidden = false; try { hidden = getComputedStyle(block).display === 'none'; } catch (_) {}
      if (hidden) continue;
      const text = ((block.innerText !== undefined ? block.innerText : block.textContent) || '').replace(/\s+/g, ' ').trim();
      doneBlocks.add(block); if (text.length < 40 || text.length > 4000) continue;
      const h = C.hash(text); if (seenText.has(h)) continue; seenText.add(h); textBudget--; out.push({ text, block });
    }
    return out;
  }
  function collectLinks(rootNode) {
    const hrefs = [...(rootNode.querySelectorAll ? rootNode.querySelectorAll('a[href]') : [])].map((a) => a.href);
    if (rootNode.matches && rootNode.matches('a[href]')) hrefs.push(rootNode.href);
    return C.linksToCheck(hrefs, location.href, settings.trusted, 25).filter((u) => !scannedLinks.has(u));
  }

  /* ---------- scanning ---------- */
  async function scanNow() {
    if (!settings || !settings.enabled) return;
    const batch = [...roots]; roots.clear(); if (!batch.length) return;
    let urls = [], texts = [];
    for (const r of batch) {
      if (settings.scanLinks) urls.push(...collectLinks(r));
      if (settings.scanText && texts.length < 8) texts.push(...collectTexts(r).slice(0, 8 - texts.length));
    }
    urls = [...new Set(urls)].slice(0, 30); urls.forEach((u) => scannedLinks.add(u));
    if (!urls.length && !texts.length) return;
    const res = await send({ type: 'scan', pageUrl: location.href, urls, texts: texts.map((t) => t.text) });
    if (!res || !res.ok) return;
    for (const l of res.data.links) handleLink(l);
    for (const t of res.data.texts) { const c = texts[t.index]; if (c) handleText(t, c); }
    send({ type: 'badge', count: flagCount });
  }
  function schedule(node) { roots.add(node || document.body); clearTimeout(timer); timer = setTimeout(scanNow, 700); }

  function handleLink(item) {
    const act = C.actionFor(item); if (act === 'none') return;
    flaggedLinks.set(item.url, item); flagCount++;
    document.querySelectorAll('a[href]').forEach((a) => { const x = C.parse(a.href); if (x) { x.hash = ''; if (x.href === item.url) a.setAttribute('data-phishguard', act === 'modal' ? 'block' : 'warn'); } });
    if (!alerted.has(item.url)) { alerted.add(item.url); enqueue({ kind: 'url', act, item, value: item.url }); }
  }
  function handleText(item, cand) {
    const act = C.actionFor(item); if (act === 'none') return;
    flagCount++; cand.block.setAttribute('data-phishguard-text', act === 'modal' ? 'block' : 'warn');
    enqueue({ kind: 'text', act, item, value: cand.text });
  }

  /* ---------- alert UI (Shadow DOM so the page cannot restyle or read it) ---------- */
  function ensureRoot() {
    if (root && root.isConnected) return;
    root = document.createElement('div'); root.id = 'phishguard-root'; shadow = root.attachShadow({ mode: 'open' });
    try { const s = new CSSStyleSheet(); s.replaceSync(P.CSS); shadow.adoptedStyleSheets = [s]; } catch (_) { const st = document.createElement('style'); st.textContent = P.CSS; shadow.append(st); }
    document.documentElement.append(root);
  }
  function enqueue(a) { queue.push(a); pump(); }
  function pump() {
    if (showing || !queue.length) return; ensureRoot();
    queue.sort((x, y) => (y.act === 'modal') - (x.act === 'modal') || y.item.risk - x.item.risk);
    const a = queue.shift(); showing = true; (a.act === 'modal' ? showModal(a) : showToast(a));
  }
  function closeUi(node) { node.remove(); showing = false; setTimeout(pump, 150); }

  function showToast(a) {
    const t = el('div', 'pg toast'); t.setAttribute('role', 'alert');
    t.append(el('div', 't', a.kind === 'url' ? 'Possibly suspicious link' : 'Possibly suspicious message'));
    t.append(el('div', 'sub', a.kind === 'url' ? a.value.slice(0, 90) : a.value.slice(0, 90) + '...'));
    t.append(el('div', 'sub', 'Risk ' + P.pct(a.item.risk) + '% - the evidence is mixed.'));
    const row = el('div', 'row'), d = el('button', 'primary', 'See why'), x = el('button', 'ghost', 'Dismiss');
    d.addEventListener('click', () => { closeUi(t); a.act = 'modal'; showing = true; showModal(a); }); x.addEventListener('click', () => closeUi(t));
    row.append(d, x); t.append(row); shadow.append(t); d.focus();
  }

  function showModal(a) {
    const veil = el('div', 'pg veil'), card = el('div', 'card'); veil.append(card); veil.setAttribute('role', 'alertdialog'); veil.setAttribute('aria-modal', 'true');
    const bad = a.item.verdict === 'PHISHING', head = el('div', 'head ' + (bad ? 'bad' : 'warn')), tx = el('div');
    head.append(el('div', 'ico', '\u26A0'));
    tx.append(el('h2', null, (bad ? 'Likely phishing ' : 'Suspicious ') + (a.kind === 'url' ? 'link' : (context === 'chat' ? 'chat message' : 'message'))), el('div', 'sub', a.item.verdict + ' - PhishGuard analysis'));
    head.append(tx); const body = el('div', 'body'); body.append(P.meter(a.item.risk));
    if (a.kind === 'url') { const p = el('p'); p.append(el('code', null, a.value)); body.append(p); if (a.item.headline) body.append(el('p', null, a.item.headline)); }
    else { body.append(el('p', 'sub', 'Message text we analysed:'), el('div', 'excerpt', a.value.slice(0, 260) + (a.value.length > 260 ? '...' : ''))); }
    const detail = el('div'); detail.append(el('p', 'sub', 'Loading the detailed explanation...')); body.append(detail);
    const foot = el('div', 'foot'), safe = el('button', 'primary', 'Go back to safety'); foot.append(safe);
    const close = () => { document.removeEventListener('keydown', onKey, true); closeUi(veil); };
    const onKey = (e) => { if (e.key === 'Escape') close(); }; document.addEventListener('keydown', onKey, true);
    safe.addEventListener('click', close);
    if (a.kind === 'url') {
      const go = el('button', 'danger', 'Proceed anyway'); let armed = false;
      go.addEventListener('click', () => { if (!armed) { armed = true; go.textContent = 'Click again to open (not recommended)'; return; } window.open(a.value, '_blank', 'noopener,noreferrer'); close(); });
      foot.append(go);
    }
    const trust = el('button', 'ghost', 'Trust this site');
    trust.addEventListener('click', async () => { const x = C.parse(a.kind === 'url' ? a.value : location.href); if (x) await send({ type: 'trust', domain: C.registrable(x.hostname) }); if (settings) settings.trusted.push(C.registrable(x.hostname)); close(); });
    const dis = el('button', 'ghost', 'Dismiss'); dis.addEventListener('click', close); foot.append(trust, dis);
    card.append(head, body, foot); shadow.append(veil); safe.focus();
    send({ type: 'analyze', kind: a.kind === 'url' ? 'url' : 'text', value: a.value, context }).then((r) => {
      detail.replaceChildren();
      if (!r || !r.ok) { detail.append(el('div', 'note', 'The detailed explanation is unavailable (' + ((r && r.error) || 'no response') + '). The warning above still stands.')); return; }
      detail.append(P.renderReport(r.data.report));
    });
  }

  /* ---------- click interception ---------- */
  function onClick(e) {
    const a = e.target && e.target.closest ? e.target.closest('a[href]') : null; if (!a || a.getAttribute('data-phishguard') !== 'block') return;
    const x = C.parse(a.href); if (!x) return; x.hash = ''; const item = flaggedLinks.get(x.href); if (!item) return;
    e.preventDefault(); e.stopPropagation(); e.stopImmediatePropagation(); ensureRoot();
    if (showing) return; showing = true; showModal({ kind: 'url', act: 'modal', item, value: item.url });
  }

  /* ---------- start ---------- */
  async function start() {
    const r = await send({ type: 'getSettings' }); if (!r || !r.ok) return; settings = r.data;
    if (!settings.enabled || C.isTrusted(location.href, settings.trusted)) return;
    document.addEventListener('click', onClick, true); document.addEventListener('auxclick', onClick, true);
    new MutationObserver((muts) => { for (const m of muts) m.addedNodes.forEach((n) => { if (n.nodeType === 1 && n.id !== 'phishguard-root') schedule(n); }); }).observe(document.documentElement, { childList: true, subtree: true });
    schedule(document.body);
  }
  start();
})();
