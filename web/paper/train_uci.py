"""Replication of the paper on its primary dataset: UCI 'Phishing Websites' (11,055 x 30). Phishing = positive class."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, HERE); sys.path.insert(0, ROOT)   # run from the repository root
import json, joblib, sys, numpy as np, pandas as pd

from common import *
from sklearn.model_selection import train_test_split
d = pd.read_csv('paper/data/uci_phishing.csv'); y_all = (d.Result == -1).astype(int); X_all = d.drop(columns='Result')
PAPER = dict(accuracy=.965, precision=.952, recall=.978, f1=.965)
def run(X, y, name):
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)       # paper 3.4: 80/20 stratified
    keep, tcorr, dropped = correlation_filter(Xtr, ytr, .9); log(name, 'after correlation filter:', len(keep), 'dropped', dropped)
    k, cols, kcv = choose_k_by_cv(Xtr[keep], ytr, [8, 12, 16, 20, len(keep)], cv=5); log(name, 'RFE chose k =', k, cols)
    st = build_stack(small=False, cv=5, gb='sk').fit(Xtr[cols], ytr)
    p = st.predict_proba(Xte[cols])[:, 1]; m = metrics(yte, p)
    cvf1 = cross_val_score(build_stack(small=False, cv=5, gb='sk'), Xtr[cols], ytr, cv=StratifiedKFold(5, shuffle=True, random_state=42), scoring='f1')
    base = {}
    for nm, mdl in [('Random Forest alone', RandomForestClassifier(200, random_state=42, n_jobs=1)), ('Gradient Boosting alone', GradientBoostingClassifier(n_estimators=150, random_state=42))]:
        base[nm] = metrics(yte, mdl.fit(Xtr[cols], ytr).predict_proba(Xte[cols])[:, 1])
    log(name, {a: round(b, 4) for a, b in m.items() if a in PAPER or a == 'auc'}, 'cv f1', round(cvf1.mean(), 4))
    return dict(n_total=len(X), n_train=len(Xtr), n_test=len(Xte), correlation_dropped=dropped, top_target_correlation=tcorr.head(8).round(3).to_dict(),
                rfe_k=k, rfe_cv_f1_by_k=kcv, selected_features=cols, test=m, cv5_f1_mean=float(cvf1.mean()), cv5_f1_std=float(cvf1.std()), baselines=base), st, cols
out = {'paper_reported': PAPER}
A, stA, colsA = run(X_all, y_all, 'A: paper protocol (duplicates kept)'); out['A_paper_protocol_with_duplicates'] = A
u = pd.concat([X_all, y_all.rename('y')], axis=1); n0 = len(u); u = u.drop_duplicates(); conf = u.drop(columns='y').duplicated(keep=False).sum()
u = u[~u.drop(columns='y').duplicated(keep=False)]; log('B: unique rows', len(u), 'of', n0, '(dropped', int(conf), 'conflicting)')
B, stB, colsB = run(u.drop(columns='y'), u.y, 'B: de-duplicated'); out['B_deduplicated'] = B; out['duplicate_rows_in_dataset'] = int(n0 - len(X_all.drop_duplicates()))
joblib.dump(dict(model=stA, columns=colsA, version='paper-uci-replication-1.0', label='1=phishing'), 'paper/results/uci_paper_replication.joblib', compress=3)
json.dump(out, open('paper/results/uci_replication_metrics.json', 'w'), indent=1, default=float); log('saved')
