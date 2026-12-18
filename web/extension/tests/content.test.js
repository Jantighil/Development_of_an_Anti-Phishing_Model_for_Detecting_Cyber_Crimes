// Run: cd extension/tests && npm i jsdom && node content.test.js     (simulated browser + mocked chrome.* and backend)
const { JSDOM } = require('jsdom'); const fs = require('fs'); const path = require('path'); const assert = require('assert');
const src = (f) => fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8');
const PHISH = 'http://paypa1-secure-login.verify-account.xyz/signin.php?id=88213';
const report = { verdict_explained: ['We classified this link as phishing because it shows look-alike spelling of a brand.'], anatomy: { parts: [{ part: 'Registered domain (the real owner)', text: 'verify-account.xyz', note: 'owner', owner: true }] },
  findings: [{ id: 'lookalike', severity: 'high', title: 'Look-alike spelling of a brand', evidence: ['paypa1'], what: 'w', why: 'why attackers', spot: 'spot it' }], clean_checks: ['No hidden @'], cannot_verify: ['Who owns it'], actions: ['Do not open the link.'], verify_yourself: ['Read right to left'], text: 't' };
(async () => {
  const html = `<!doctype html><body><div id="m1"><p id="msg">URGENT: your account is suspended! Send your password and OTP immediately to verify. <img src=x onerror="window.pwned=1"> &lt;b&gt;bold&lt;/b&gt;</p>
    <a id="bad" href="${PHISH}">Verify now</a> <a id="good" href="https://github.com/anthropics">repo</a> <a id="same" href="https://mail.example.com/settings">settings</a>
    <a id="trusted" href="https://trusted.org/x">t</a></div><p id="short">hi there</p></body>`;
  const dom = new JSDOM(html, { url: 'https://mail.example.com/inbox', runScripts: 'outside-only', pretendToBeVisual: true }); const w = dom.window;
  const calls = []; let opened = null, trustedDomain = null;
  w.open = (u) => { opened = u; };
  w.chrome = { runtime: { lastError: null, sendMessage(m, cb) {
    calls.push(m.type); let r;
    if (m.type === 'getSettings') r = { ok: true, data: { enabled: true, scanLinks: true, scanText: true, trusted: ['trusted.org'] } };
    else if (m.type === 'scan') r = { ok: true, data: { links: m.urls.map((u) => ({ url: u, verdict: u.includes('paypa1') ? 'PHISHING' : 'LIKELY LEGITIMATE', risk: u.includes('paypa1') ? 0.99 : 0.05, flags: u.includes('paypa1') ? ['look-alike spelling'] : [], headline: 'Look-alike spelling of "paypal"' })),
        texts: m.texts.map((t, i) => ({ index: i, verdict: /password/i.test(t) ? 'SUSPICIOUS' : 'LIKELY LEGITIMATE', risk: 0.9, tactics: /password/i.test(t) ? ['credentials', 'urgency'] : [] })) } };
    else if (m.type === 'analyze') r = { ok: true, data: { report } };
    else if (m.type === 'trust') { trustedDomain = m.domain; r = { ok: true }; } else r = { ok: true };
    setTimeout(() => cb(r), 5);
  } } };
  ['core.js', 'render.js', 'content.js'].forEach((f) => w.eval(src(f)));
  const wait = (ms) => new Promise((r) => setTimeout(r, ms)); await wait(1800);
  const d = w.document, shadow = () => d.getElementById('phishguard-root') && d.getElementById('phishguard-root').shadowRoot, txt = () => (shadow() ? shadow().textContent.replace(/\s+/g, ' ') : '');

  const scanMsg = calls.filter((c) => c === 'scan').length; assert(scanMsg >= 1, 'scan requested');
  assert.equal(d.getElementById('bad').getAttribute('data-phishguard'), 'block', 'phishing link marked');
  assert(!d.getElementById('good').hasAttribute('data-phishguard'), 'legit link not marked'); assert(!d.getElementById('same').hasAttribute('data-phishguard'), 'same-site link not sent');
  assert(!d.getElementById('trusted').hasAttribute('data-phishguard'), 'trusted link not sent');
  assert(shadow(), 'shadow root exists'); assert(shadow().querySelector('.veil'), 'modal shown'); assert(txt().includes('Likely phishing link'), 'modal title: ' + txt().slice(0, 120));
  assert(txt().includes('verify-account.xyz'), 'url in modal'); assert(txt().includes('Warning signs found (1)') && txt().includes('Why attackers use it') && txt().includes('How to spot it yourself'), 'detailed explanation rendered');
  assert(txt().includes('Registered domain (the real owner)'), 'anatomy rendered');
  console.log('1. link flagged, modal + detailed explanation shown');

  [...shadow().querySelectorAll('button')].find((b) => b.textContent === 'Go back to safety').click(); await wait(500);
  assert(shadow().querySelector('.veil') && txt().includes('suspicious message') || txt().includes('Suspicious message') || txt().includes('chat message') || txt().includes('message'), 'next alert (message) shown after closing');
  assert(d.getElementById('msg').getAttribute('data-phishguard-text') === 'block', 'message block marked');
  const excerpt = shadow().querySelector('.excerpt'); assert(excerpt && !shadow().querySelector('.excerpt img'), 'hostile HTML in message shown as text only'); assert(!w.pwned, 'no script executed');
  assert(excerpt.textContent.includes('<b>bold</b>') && !excerpt.querySelector('b'), 'markup-looking text shown literally, never parsed as HTML');
  console.log('2. message flagged; hostile markup rendered as plain text');
  [...shadow().querySelectorAll('button')].find((b) => b.textContent === 'Dismiss').click(); await wait(400); assert(!shadow().querySelector('.veil'), 'dismissed');

  const ev = new w.MouseEvent('click', { bubbles: true, cancelable: true }); d.getElementById('bad').dispatchEvent(ev); await wait(300);
  assert(ev.defaultPrevented, 'click on dangerous link prevented'); assert(shadow().querySelector('.veil'), 'modal on click');
  const go = [...shadow().querySelectorAll('button')].find((b) => b.textContent === 'Proceed anyway'); go.click(); assert.equal(opened, null, 'first click does not open'); go.click();
  assert.equal(opened, PHISH, 'second click opens in new tab'); await wait(300);
  const ev2 = new w.MouseEvent('click', { bubbles: true, cancelable: true }); d.getElementById('good').dispatchEvent(ev2); assert(!ev2.defaultPrevented, 'safe link not blocked');
  console.log('3. dangerous click blocked; proceed needs two deliberate clicks; safe link untouched');

  // new chat message arrives later (MutationObserver)
  const p = d.createElement('p'); p.textContent = 'Your bank account is suspended, send your password now to verify and avoid closure of your account today.'; d.body.append(p); await wait(1800);
  assert(p.getAttribute('data-phishguard-text') === 'block', 'late-arriving message scanned'); console.log('4. late-arriving message detected via MutationObserver');
  console.log('\nAll extension content tests passed');
  process.exit(0);
})().catch((e) => { console.error('TEST FAILED:', e.message); process.exit(1); });
