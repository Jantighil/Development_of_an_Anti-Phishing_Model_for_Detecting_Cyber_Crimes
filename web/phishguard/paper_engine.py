"""Inference engine for the paper-architecture models (Random Forest + Gradient Boosting stacking).
Local explanations are sampled SHAPLEY values (model-agnostic): features are switched from a typical-legitimate baseline to this input's
values in random orders and each feature is credited with the change in phishing probability it causes. Credits sum to the score difference,
so they stay meaningful when several features carry the same signal. Deterministic (fixed seed), reported in percentage points."""
import os, re, sys, joblib, numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from phishguard.prep import normalize_url
from phishguard.features import featurize
from phishguard.predict import FACTS
from phishguard.email_features import email_features, clean_text
from phishguard.textproc import preprocess, sentiment, SENT_COLS, stem
from phishguard.explain import email_tactics, merge_spans

def _impact(d): a = abs(d); return 'strong' if a >= 0.15 else 'moderate' if a >= 0.05 else 'slight'
def _reason(direction, d, fact): return dict(direction=direction, effect='raises risk' if direction == 'risk' else 'lowers risk', impact=_impact(d), weight=round(d * 100, 1), reason=fact)

def shapley(model, cols, xv, bv, players, M=24, seed=7):
    """Sampled Shapley values of `players` (column indices) moving from baseline vector bv to input vector xv. Returns (phi, p_input, p_base)."""
    rng = np.random.RandomState(seed); P = len(players); rows = np.empty((M * (P + 1), len(cols)), dtype=np.float32)
    for m in range(M):
        perm = rng.permutation(players); blk = rows[m * (P + 1):(m + 1) * (P + 1)]; blk[:] = bv
        for i, j in enumerate(perm): blk[i + 1:, j] = xv[j]
    pr = model.predict_proba(pd.DataFrame(rows, columns=cols))[:, 1]; phi = np.zeros(len(cols))
    rng = np.random.RandomState(seed)
    for m in range(M):
        perm = rng.permutation(players); seg = pr[m * (P + 1):(m + 1) * (P + 1)]
        for i, j in enumerate(perm): phi[j] += seg[i + 1] - seg[i]
    return phi / M, float(pr[(P)]), float(pr[0])

EMAIL_FACTS = {
 'n_urls': lambda v: f'The message contains {int(v)} link(s)', 'n_ip_urls': lambda v: f'{int(v)} link(s) point to a raw IP address', 'n_at_urls': lambda v: f"{int(v)} link(s) contain an '@'",
 'html': lambda v: 'The body is HTML-formatted' if v else 'The body is plain text', 'upper_ratio': lambda v: f'{v:.0%} of the characters are capital letters',
 'digit_ratio': lambda v: f'{v:.0%} of the characters are digits', 'excl': lambda v: f'{int(v)} exclamation mark(s)', 'dollar': lambda v: f'{int(v)} dollar sign(s)',
 'urg_hits': lambda v: f'{int(v)} urgency / account-security phrase(s) found', 'has_form': lambda v: 'Contains an embedded form' if v else 'No embedded form',
 'has_attach_word': lambda v: 'Mentions an attachment' if v else 'No mention of an attachment', 'subject_upper': lambda v: f'{v:.0%} of the first line is capital letters',
 'sent_compound': lambda v: f'Overall sentiment score is {v:+.2f} (-1 very negative, +1 very positive)', 'sent_neg': lambda v: f'{v:.0%} of the wording is negative in tone',
 'sent_pos': lambda v: f'{v:.0%} of the wording is positive in tone', 'sent_neu': lambda v: f'{v:.0%} of the wording is neutral in tone'}
STYLE_ONLY = {'len', 'n_words', 'subject_len'}   # length features mostly encode how the training corpora were written; they influence the model but are not shown as reasons

class PaperEngine:
    def __init__(self, model_dir):
        self.u = joblib.load(f'{model_dir}/paper_url_model.joblib'); self.e = joblib.load(f'{model_dir}/paper_email_model.joblib')
        self.url_threshold = max(self.u['threshold'], 0.85); self.versions = [self.u['version'], self.e['version']]

    # ---------------- links ----------------
    def score_url(self, url, k=6):
        n = normalize_url(url); cols = self.u['columns']; row = featurize([n])[cols]; xv = row.iloc[0].values.astype('float32')
        host = n.split('/', 1)[0].split('?', 1)[0].rsplit('@', 1)[-1].split(':', 1)[0]
        bv = np.array([self.u['legit_median'][c] for c in cols], dtype='float32')
        phi, _, _ = shapley(self.u['model'], cols, xv, bv, list(range(len(cols))))
        p = float(self.u['model'].predict_proba(row)[:, 1][0]); out = []
        for i in np.argsort(-np.abs(phi)):
            if len(out) >= k or abs(phi[i]) < 0.01: break
            c = cols[i]; fn = FACTS.get(c); v = float(xv[i])
            out.append(_reason('risk' if phi[i] > 0 else 'safe', float(phi[i]), fn(v, dict(tld=host.rsplit('.', 1)[-1])) if fn else f'{c.replace("_", " ")} = {v:g}'))
        return dict(p=p, normalized=n, reasons=out)

    # ---------------- messages / e-mails ----------------
    def _matrix(self, text):
        raw = clean_text(text); proc = preprocess(raw); T = self.e['tfidf'].transform([proc]); S = self.e['selector'].transform(T).toarray()
        cues = pd.DataFrame([email_features(text)]).astype('float32')
        x = np.hstack([S, np.array([sentiment(raw)]), cues.values]).astype('float32'); return pd.DataFrame(x, columns=self.e['columns']), raw

    def score_text(self, text, k=6):
        X, raw = self._matrix(text); cols = self.e['columns']; p = float(self.e['model'].predict_proba(X)[:, 1][0]); xv = X.iloc[0].values.astype('float32')
        nz = sorted([i for i, c in enumerate(cols) if xv[i] != 0], key=lambda i: -abs(xv[i]))[:50]
        bv = xv.copy()
        for i in nz: bv[i] = 0.0 if cols[i].startswith('tfidf:') else self.e['legit_median'][cols[i]]
        phi, _, _ = shapley(self.e['model'], cols, xv, bv, nz, M=20)
        words = {}
        for m in re.finditer(r'[A-Za-z0-9]+', raw): words.setdefault(stem(m.group(0).lower()), set()).add(m.group(0).lower())
        out, terms = [], []
        for i in sorted(nz, key=lambda i: -abs(phi[i])):
            c, d = cols[i], float(phi[i])
            if abs(d) < 0.005: break
            direction = 'risk' if d > 0 else 'safe'
            if c.startswith('tfidf:'):
                gram = c[6:]; orig = [w for sg in gram.split() for w in sorted(words.get(sg, []))]
                if len(out) < k: out.append(_reason(direction, d, f'The wording "{" ".join(orig) or gram}" appears (weighted by how distinctive it is)'))
                if ' ' not in gram:
                    for w in words.get(gram, []): terms.append(dict(term=w, weight=round(d * 100, 1), direction=direction))
            elif len(out) < k and c not in STYLE_ONLY:
                fn = EMAIL_FACTS.get(c); v = float(xv[i]); out.append(_reason(direction, d, fn(v) if fn else f'{c.replace("_", " ")} = {v:g}'))
        return dict(p=p, reasons=out[:k], terms=terms[:20], tactics=email_tactics(text))
