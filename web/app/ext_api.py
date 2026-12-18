"""Endpoints used by the browser extension (paper-architecture engine). Message text is analysed in memory only: never logged or stored."""
import hmac, os, re
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field
from phishguard.educate import build_email_report, build_url_report
from phishguard.explain import FLOOR_KINDS, SEVERITY, url_anatomy, url_indicators

router = APIRouter(prefix='/api/ext')
LINK_MODEL = os.getenv('EXT_LINK_MODEL', 'paper')   # 'paper' = RF+GB stacking exactly as in the paper; 'phishguard' = stronger char-n-gram + LightGBM link model
ALT_GETTER = None
EXT_TOKEN = os.getenv('EXT_TOKEN', '')          # optional shared secret; set the same value in the extension options

def auth(token):
    if EXT_TOKEN and not hmac.compare_digest(token or '', EXT_TOKEN): raise HTTPException(401, 'Missing or wrong extension token.')

class ScanRequest(BaseModel):
    page_url: str = ''
    urls: list[str] = Field(default_factory=list, max_length=30)
    texts: list[str] = Field(default_factory=list, max_length=8)

class AnalyzeRequest(BaseModel):
    kind: str
    value: str
    context: str = 'message'

def valid_http(u: str) -> bool:
    return bool(re.match(r'^https?://[^\s/?#]+', u)) and len(u) <= 2048 and not re.search(r'[\s\x00-\x1f]', u)

def link_verdict(eng, u):
    thr = eng.url_threshold
    if LINK_MODEL == 'phishguard' and ALT_GETTER:
        g = ALT_GETTER(); r0 = g.score_url(u); r = dict(p=r0['p'], reasons=r0['explain']); thr = max(g.url['threshold'], 0.85)
    else: r = eng.score_url(u)
    p = r['p']; ind = url_indicators(u); floor = [i for i in ind if i['kind'] in FLOOR_KINDS]
    v = 'PHISHING' if p >= thr else 'SUSPICIOUS' if p >= 0.5 else 'LIKELY LEGITIMATE'; override = None
    if v == 'LIKELY LEGITIMATE' and floor:
        v = 'SUSPICIOUS'; override = f"The model's own score is low ({round(p * 100, 1)}%), but the link contains a strong warning sign (\"{u[floor[0]['start']:floor[0]['end']]}\": {floor[0]['label'].lower()}), so we raised the verdict to SUSPICIOUS."
    return r, v, override, ind

def text_verdict(eng, t):
    r = eng.score_text(t); p = r['p']; tac = r['tactics']; strong = {'credentials', 'payment'} & set(tac)
    if p >= 0.85 and (len(tac) >= 2 or strong): v = 'PHISHING'
    elif p >= 0.5 and (tac or p >= 0.85): v = 'SUSPICIOUS'     # high model score with no recognisable tactic is shown as SUSPICIOUS, not a hard alarm
    else: v = 'LIKELY LEGITIMATE'
    return r, v

def attach(router_, get_engine):
    @router_.post('/scan')
    def scan(req: ScanRequest, x_phishguard_token: str = Header(default='')):
        auth(x_phishguard_token); eng = get_engine(); out = dict(links=[], texts=[], engine=eng.versions)
        seen = set()
        for u in req.urls:
            if u in seen or not valid_http(u): continue
            seen.add(u)
            try: r, v, ov, ind = link_verdict(eng, u)
            except Exception: continue
            flags = list(dict.fromkeys(i['label'] for i in ind if i['kind'] in FLOOR_KINDS))[:3]
            top = next((x['reason'] for x in r['reasons'] if x['direction'] == 'risk'), '')
            out['links'].append(dict(url=u, verdict=v, risk=round(r['p'], 4), flags=flags, headline=ov or ('Warning sign: ' + '; '.join(flags) if flags else top)))
        for i, t in enumerate(req.texts):
            t = t.strip()[:4000]
            if len(t) < 40: continue
            try: r, v = text_verdict(eng, t)
            except Exception: continue
            out['texts'].append(dict(index=i, verdict=v, risk=round(r['p'], 4), tactics=list(r['tactics'])))
        return out

    @router_.post('/analyze')
    def analyze(req: AnalyzeRequest, x_phishguard_token: str = Header(default='')):
        auth(x_phishguard_token); eng = get_engine()
        if req.kind == 'url':
            u = req.value.strip()
            if not valid_http(u): raise HTTPException(422, 'Only http(s) links can be analysed.')
            r, v, ov, ind = link_verdict(eng, u); an = url_anatomy(u)
            rep = build_url_report(u, v, r['p'], ind, r['reasons'], {}, ov, an)
            return dict(kind='url', input=u, verdict=v, risk=round(r['p'], 4), summary=ov or '', report=rep, model_reasons=r['reasons'], engine=eng.versions)
        if req.kind == 'text':
            t = req.value.strip()[:4000]
            if len(t) < 20: raise HTTPException(422, 'Text too short to analyse.')
            r, v = text_verdict(eng, t); links = []
            for m in list(re.finditer(r'https?://[^\s"\'<>)\]]+', t))[:5]:
                lu = m.group(0).rstrip('.,;')
                try: lr, lv, _, li = link_verdict(eng, lu); links.append(dict(url=lu, risk=round(lr['p'], 4), indicators=[dict(kind=i['kind'], label=i['label'], severity=SEVERITY[i['kind']]) for i in li]))
                except Exception: pass
            label = 'chat message' if req.context == 'chat' else 'message'
            rep = build_email_report(t, v, r['p'], r['reasons'], links, label=label)
            return dict(kind='text', verdict=v, risk=round(r['p'], 4), report=rep, model_reasons=r['reasons'], terms=r['terms'], links=links, engine=eng.versions)
        raise HTTPException(422, "kind must be 'url' or 'text'.")
