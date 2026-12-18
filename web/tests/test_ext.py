import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from fastapi.testclient import TestClient
from app import main, ext_api

HAVE = os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'models', 'paper_url_model.joblib'))
pytestmark = pytest.mark.skipif(not HAVE, reason='paper models not installed')

@pytest.fixture(scope='module')
def client():
    with TestClient(main.app) as c: yield c

@pytest.fixture(autouse=True)
def reset(): main._hits.clear()

PHISH = 'http://paypa1-secure-login.verify-account.xyz/signin.php?id=88213'
MSG = 'URGENT: Your account has been suspended! Send your password and OTP immediately to verify your identity or it will be closed today.'
OK_MSG = 'Hi Tom, attached is the Q3 gas schedule we discussed. Please let me know if the numbers look right before Friday. Thanks, Mary'

def test_health_reports_extension_engine(client): assert client.get('/api/health').json()['extension_engine'] is True

def test_scan_links(client):
    d = client.post('/api/ext/scan', json={'urls': [PHISH, 'https://github.com/anthropics', 'ftp://x.com/a', 'not a url', PHISH]}).json()
    by = {l['url']: l for l in d['links']}; assert len(d['links']) == 2                       # invalid skipped, duplicate removed
    assert by[PHISH]['verdict'] in ('PHISHING', 'SUSPICIOUS') and by[PHISH]['flags'] and by[PHISH]['headline'].startswith('Warning sign: ')
    assert by['https://github.com/anthropics']['verdict'] != 'PHISHING' and d['engine']

def test_scan_texts_gating(client):
    d = client.post('/api/ext/scan', json={'texts': [MSG, OK_MSG, 'too short']}).json(); by = {t['index']: t for t in d['texts']}
    assert set(by) == {0, 1}                                                                 # short text ignored
    assert by[0]['verdict'] in ('PHISHING', 'SUSPICIOUS') and 'credentials' in by[0]['tactics']
    assert by[1]['verdict'] == 'LIKELY LEGITIMATE'

def test_a_high_score_without_any_recognised_tactic_is_never_a_hard_alarm(client):
    class E:   # stub engine: very high model score but no tactics
        versions = ['x']
        def score_text(self, t): return dict(p=0.97, reasons=[], terms=[], tactics={})
    v = ext_api.text_verdict(E(), 'x' * 50)[1]; assert v == 'SUSPICIOUS'

def test_analyze_url_report_is_grounded(client):
    d = client.post('/api/ext/analyze', json={'kind': 'url', 'value': PHISH}).json(); r = d['report']
    assert d['verdict'] in ('PHISHING', 'SUSPICIOUS') and r['anatomy']['owner'] == 'verify-account.xyz' and r['findings'] and r['actions']
    for f in r['findings']:
        for e in f['evidence']: assert e.strip('".').lower() in PHISH.lower()
    assert d['model_reasons'] and all({'direction', 'effect', 'impact', 'reason'} <= set(x) for x in d['model_reasons'])

def test_analyze_text_chat_context(client):
    d = client.post('/api/ext/analyze', json={'kind': 'text', 'value': MSG + ' http://185.23.44.9/login', 'context': 'chat'}).json()
    assert 'chat message' in d['report']['headline'] and {'credentials', 'urgency'} <= {f['id'] for f in d['report']['findings']} and d['links']
    for e in [e for f in d['report']['findings'] if f['id'] in ('credentials', 'urgency') for e in f['evidence']]: assert e.lower() in (MSG + ' http://185.23.44.9/login').lower()

def test_validation(client):
    assert client.post('/api/ext/analyze', json={'kind': 'bogus', 'value': 'x'}).status_code == 422
    assert client.post('/api/ext/analyze', json={'kind': 'url', 'value': 'ftp://a.com'}).status_code == 422
    assert client.post('/api/ext/analyze', json={'kind': 'text', 'value': 'hi'}).status_code == 422
    assert client.post('/api/ext/scan', json={'urls': ['https://a.com/%d' % i for i in range(31)]}).status_code == 422
    assert client.post('/api/ext/scan', json={'texts': ['x' * 50] * 9}).status_code == 422

def test_token_enforced_when_configured(client, monkeypatch):
    monkeypatch.setattr(ext_api, 'EXT_TOKEN', 's3cret')
    assert client.post('/api/ext/scan', json={'urls': []}).status_code == 401
    assert client.post('/api/ext/scan', json={'urls': []}, headers={'X-PhishGuard-Token': 'wrong'}).status_code == 401
    assert client.post('/api/ext/scan', json={'urls': []}, headers={'X-PhishGuard-Token': 's3cret'}).status_code == 200

def test_503_when_models_missing(client):
    saved = main.app.state.eng; main.app.state.eng = None
    try: assert client.post('/api/ext/scan', json={'urls': []}).status_code == 503
    finally: main.app.state.eng = saved

def test_extension_has_its_own_higher_rate_limit(client, monkeypatch):
    monkeypatch.setattr(main, 'RATE_LIMIT', 1); codes = [client.post('/api/ext/scan', json={'urls': []}).status_code for _ in range(5)]; assert codes == [200] * 5

def test_stronger_link_model_can_be_selected(client, monkeypatch):
    monkeypatch.setattr(ext_api, 'LINK_MODEL', 'phishguard')
    d = client.post('/api/ext/scan', json={'urls': [PHISH, 'https://github.com/anthropics']}).json(); by = {l['url']: l for l in d['links']}
    assert by[PHISH]['verdict'] in ('PHISHING', 'SUSPICIOUS') and by['https://github.com/anthropics']['verdict'] == 'LIKELY LEGITIMATE'
    a = client.post('/api/ext/analyze', json={'kind': 'url', 'value': PHISH}).json(); assert a['report']['findings'] and a['model_reasons']
