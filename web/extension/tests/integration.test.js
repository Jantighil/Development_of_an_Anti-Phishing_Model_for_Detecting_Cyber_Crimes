// Integration: REAL background.js + REAL content scripts against a REAL running PhishGuard server (http://127.0.0.1:8000).
// Browser APIs (chrome.*) are mocked. Run: NODE_PATH=<dir with jsdom> node integration.test.js
const vm = require('vm'), fs = require('fs'), path = require('path'), assert = require('assert'); const { JSDOM } = require('jsdom');
const SRC = path.join(__dirname, '..', 'src'), read = (f) => fs.readFileSync(path.join(SRC, f), 'utf8');
const PHISH = 'http://paypa1-secure-login.verify-account.xyz/signin.php?id=88213', BACKEND = process.env.BACKEND || 'http://127.0.0.1:8000';

function makeChrome(store, log) {
  const handlers = {}; const mem = (o) => ({ get: async (k) => (k === null ? { ...o } : typeof k === 'string' ? { [k]: o[k] } : {}), set: async (v) => Object.assign(o, v) });
  const session = {};
  return { handlers, chrome: {
    storage: { local: mem(store), session: mem(session) }, runtime: { lastError: null, getURL: (p) => 'chrome-extension://abc/' + p, onMessage: { addListener: (f) => (handlers.msg = f) }, onInstalled: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: (f) => (handlers.nav = f) } }, tabs: { update: (id, o) => log.push(['tabs.update', id, o.url]) },
    action: { setBadgeText: (o) => log.push(['badge', o.text]), setBadgeBackgroundColor: () => {} }, scripting: { registerContentScripts: async (x) => log.push(['register', x[0].matches[0]]), unregisterContentScripts: async () => {} }, permissions: { remove: async () => true } } };
}
function loadBackground(store, log) {
  const { chrome, handlers } = makeChrome(store, log); const ctx = { chrome, fetch, console, setTimeout, URL, JSON, Promise, Date, Map, Set }; ctx.self = ctx; ctx.importScripts = (f) => vm.runInContext(read(f), ctx);
  vm.createContext(ctx); vm.runInContext(read('background.js'), ctx); return { ctx, handlers };
}
const call = (h, m, sender) => new Promise((res) => h.msg(m, sender || {}, res));
(async () => {
  const log = [], store = { backend: BACKEND, trusted: [], sites: [] }; const { handlers } = loadBackground(store, log);
  const h = await call(handlers, { type: 'health' }); assert(h.ok && h.data.engine.length === 2, 'backend reachable, engine versions returned: ' + JSON.stringify(h)); console.log('1. background -> real server health OK', h.data.engine.join(', '));
  const s = await call(handlers, { type: 'scan', urls: [PHISH, 'https://github.com/anthropics', PHISH], texts: ['URGENT: Your account is suspended! Send your password and OTP immediately to verify your identity or it will be closed today.'], pageUrl: 'https://mail.example.com' });
  assert(s.ok); const by = Object.fromEntries(s.data.links.map((l) => [l.url, l]));
  assert(['PHISHING', 'SUSPICIOUS'].includes(by[PHISH].verdict) && by[PHISH].flags.length, 'phishing link flagged with rule flags'); assert.notEqual(by['https://github.com/anthropics'].verdict, 'PHISHING');
  assert(s.data.texts.length === 1 && ['PHISHING', 'SUSPICIOUS'].includes(s.data.texts[0].verdict) && s.data.texts[0].tactics.includes('credentials'), 'message flagged: ' + JSON.stringify(s.data.texts)); console.log('2. scan: link + message verdicts correct (', by[PHISH].verdict, '/', s.data.texts[0].verdict, ')');
  const a = await call(handlers, { type: 'analyze', kind: 'url', value: PHISH }); assert(a.ok && a.data.report.findings.length && a.data.report.anatomy.owner === 'verify-account.xyz'); console.log('3. analyze: detailed report returned, owner =', a.data.report.anatomy.owner);
  // navigation guard
  await handlers.nav({ frameId: 0, tabId: 7, url: PHISH }); const redirect = log.find((e) => e[0] === 'tabs.update'); assert(redirect && redirect[2].startsWith('chrome-extension://abc/pages/warning.html?u=' + encodeURIComponent(PHISH)), 'redirected to warning page: ' + JSON.stringify(redirect));
  log.length = 0; await handlers.nav({ frameId: 0, tabId: 8, url: 'https://github.com/anthropics' }); await handlers.nav({ frameId: 1, tabId: 8, url: PHISH }); await handlers.nav({ frameId: 0, tabId: 8, url: 'http://192.168.1.1/admin' }); await handlers.nav({ frameId: 0, tabId: 8, url: 'chrome://settings' });
  assert(!log.some((e) => e[0] === 'tabs.update'), 'no redirect for safe, subframe, private-IP and non-http navigations'); console.log('4. navigation guard: blocks phishing top-level navigation only');
  await call(handlers, { type: 'trust', domain: 'verify-account.xyz' }); log.length = 0; await handlers.nav({ frameId: 0, tabId: 9, url: PHISH }); assert(!log.some((e) => e[0] === 'tabs.update'), 'trusted domain not blocked');
  store.trusted = []; await call(handlers, { type: 'bypass', url: PHISH }); await handlers.nav({ frameId: 0, tabId: 9, url: PHISH }); assert(!log.some((e) => e[0] === 'tabs.update'), 'bypass honoured'); console.log('5. trust + proceed-anyway bypass honoured');
  await call(handlers, { type: 'enableSite', origin: 'https://mail.example.com' }); assert(log.some((e) => e[0] === 'register' && e[1] === 'https://mail.example.com/*') && store.sites.includes('https://mail.example.com'), 'site registered'); console.log('6. enableSite registers a content script for exactly that origin');
  store.backend = 'http://127.0.0.1:9'; const bad = await call(handlers, { type: 'scan', urls: ['https://new-url.example.org/x'], texts: [] }); assert(!bad.ok && /cannot reach/.test(bad.error), 'offline backend handled: ' + JSON.stringify(bad)); store.backend = BACKEND; console.log('7. server offline -> clear error, no crash');
  store.enabled = false; assert(!(await call(handlers, { type: 'scan', urls: ['https://another.example.org/y'], texts: [] })).ok, 'disabled -> no calls'); store.enabled = true;

  // content script through the REAL background + REAL server
  const dom = new JSDOM(`<body><div><p id="m">URGENT: Your account has been suspended! Send your password and OTP immediately to verify your identity or it will be closed today.</p><a id="bad" href="${PHISH}">Verify now</a><a id="ok" href="https://github.com/anthropics">code</a></div></body>`, { url: 'https://mail.example.com/inbox', runScripts: 'outside-only', pretendToBeVisual: true }); const w = dom.window;
  const { handlers: h2 } = loadBackground({ backend: BACKEND, trusted: [], sites: [] }, []);
  w.chrome = { runtime: { lastError: null, sendMessage: (m, cb) => h2.msg(m, { tab: { id: 1 } }, cb) } }; ['core.js', 'render.js', 'content.js'].forEach((f) => w.eval(read(f)));
  const wait = (ms) => new Promise((r) => setTimeout(r, ms)); await wait(3500); const d = w.document, sh = d.getElementById('phishguard-root') && d.getElementById('phishguard-root').shadowRoot;
  assert(sh && sh.querySelector('.veil'), 'warning pop-up shown'); const text = sh.textContent.replace(/\s+/g, ' ');
  assert(/phishing|suspicious/i.test(text) && text.includes('Warning signs found') && text.includes('Why attackers use it') && text.includes('How to spot it yourself'), 'detailed explanation inside pop-up: ' + text.slice(0, 200));
  assert(d.getElementById('bad').getAttribute('data-phishguard') === 'block' && !d.getElementById('ok').hasAttribute('data-phishguard')); console.log('8. content script + background + server: pop-up with detailed explanation; link outlined; safe link untouched');
  console.log('\nExcerpt of what the user sees:\n  ' + text.slice(0, 420) + ' ...'); console.log('\nAll integration tests passed'); process.exit(0);
})().catch((e) => { console.error('INTEGRATION FAILED:', e.stack || e.message); process.exit(1); });
