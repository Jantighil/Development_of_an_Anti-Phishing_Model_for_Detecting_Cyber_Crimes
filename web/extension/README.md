# PhishGuard browser extension (Chrome / Edge, Manifest V3)

Warns you **immediately** when a link or message looks like phishing, and explains **in detail** why: what was found, why attackers use it, how to spot it yourself, and what to do now. Analysis runs on your own PhishGuard server (default: your computer).

## Install (developer mode)
1. Start the server from the repository root: `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
2. Chrome/Edge: open `chrome://extensions` (Edge: `edge://extensions`), switch on **Developer mode**, click **Load unpacked**, choose this `extension` folder.
3. Click the PhishGuard icon: it should say *Connected to your PhishGuard server*.
4. Open a site you want scanned (Gmail, Outlook, WhatsApp Web ...) and click **Scan links and messages on this site**; approve the permission prompt. Or add sites from **Settings**.

## What it does
| Feature | How |
|---|---|
| **Navigation guard** | Every address you open is checked first. A dangerous one is replaced by a full-page warning with the detailed explanation and a deliberate two-click "proceed anyway". |
| **Link scanning** | On enabled sites, outbound links are scored. Dangerous links are outlined red; clicking one is blocked and a pop-up explains why. |
| **Message scanning** | On enabled sites, visible message/e-mail text (including messages that arrive while you watch) is analysed. Suspicious messages are outlined and a pop-up appears. |
| **Detailed explanation** | Anatomy of the address (who really owns it), warning signs ranked high/medium/low with evidence, checks that passed, what cannot be verified, what to do now. |
| **Control** | Trust a site, dismiss, or stop scanning a site at any time. |

Pop-up rules: a hard pop-up for *PHISHING* or for *SUSPICIOUS* with a strong rule hit (look-alike brand, raw IP, hidden `@`, brand inside another domain) or several message tactics; other *SUSPICIOUS* items get a quiet toast.

## What a browser extension can and cannot do
- It **can** read the links and text displayed in tabs you enable, and the addresses you navigate to.
- It **cannot** see other apps (desktop WhatsApp, SMS, phone calls), encrypted network traffic, or other people's devices. "Listening across networks" is not possible from a browser extension and PhishGuard does not attempt it.
- Message detection is **weaker than link detection**: the text model was trained on e-mails, not short chat messages. Chat alerts therefore need recognisable tactics (credential requests, urgency, payment pressure, etc.) as well as a high score.
- Navigation checks run in parallel with page loading, so a dangerous page may flash briefly before the warning replaces it.

## Troubleshooting
| Symptom | Fix |
|---|---|
| "Server not reachable" | Start the server; check the address in Settings; keep it on `127.0.0.1` |
| "wrong or missing token" | The server has `EXT_TOKEN` set; enter the same value in Settings |
| No warnings on a site | Enable it from the popup; reload the tab; some sites render messages in iframes/canvases that cannot be read |
| Too many alerts on a genuine site | Click **Trust this site** in the pop-up (or add it in Settings) and tell us the address so the model can be improved |

## Tests
`cd extension/tests && npm install jsdom && node content.test.js` (simulated browser, mocked backend) and `node core.test.js`.
Not yet tested in a real browser: load it, try the sample inputs in the main README, and report anything that misbehaves.
