"""Paper-architecture URL model on the 500k corpus: 45 lexical features -> correlation filter -> RFE(RF) -> stack(RF + GB, LR meta)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, HERE); sys.path.insert(0, ROOT)   # run from the repository root
import sys, json, joblib, os, numpy as np, pandas as pd

from common import *
from phishguard.features import featurize
df = pd.read_parquet('urls_clean.parquet').reset_index(drop=True)
if os.path.exists('url_feats.parquet'): X = pd.read_parquet('url_feats.parquet')
else: X = featurize(df.norm); X.to_parquet('url_feats.parquet')
y = df.binary_label.values; tr, va, te = [np.where(df.split == s)[0] for s in ('train', 'val', 'test')]; log('features', X.shape)
keep, tcorr, dropped = correlation_filter(X.iloc[tr], y[tr], .95); log('correlation filter kept', len(keep), 'dropped', dropped)
sub = np.random.RandomState(42).choice(tr, 40000, replace=False)
k, cols, kcv = choose_k_by_cv(X.iloc[sub][keep], y[sub], [15, 25, len(keep)], cv=3); log('RFE chose k =', k, cols)
st = build_stack(small=True, cv=5).fit(X.iloc[tr][cols], y[tr]); log('stack fitted')
p = st.predict_proba(X[cols])[:, 1]; res = {'STACK RF + GB (paper)': metrics(y[te], p[te])}
for nm, mdl in [('Random Forest alone', RandomForestClassifier(80, max_leaf_nodes=2000, min_samples_leaf=2, random_state=42, n_jobs=1)), ('Gradient Boosting alone', HistGradientBoostingClassifier(max_iter=200, random_state=42))]:
    res[nm] = metrics(y[te], mdl.fit(X.iloc[tr][cols], y[tr]).predict_proba(X.iloc[te][cols])[:, 1]); log(nm, round(res[nm]['accuracy'], 4))
thr = 0.5
for t in np.linspace(0.3, 0.99, 140):                                   # decision threshold: highest recall with FPR <= 1% on validation
    if metrics(y[va], p[va], t)['fpr'] <= 0.01: thr = float(t); break
res['STACK @ FPR<=1% threshold'] = metrics(y[te], p[te], thr)
per = {}
for s in df.source_id.unique():
    ix = te[df.source_id.values[te] == s]
    per[s] = metrics(y[ix], p[ix], .5) if len(set(y[ix])) > 1 else dict(n=len(ix), only_class=int(y[ix][0]), accuracy=float(((p[ix] >= .5) == y[ix]).mean()))
med = X.iloc[tr][y[tr] == 0][cols].median().to_dict()                   # typical-legitimate reference values for local explanations
rf_imp = pd.Series(st.named_estimators_['rf'].feature_importances_, index=cols).sort_values(ascending=False)
joblib.dump(dict(model=st, columns=cols, legit_median=med, threshold=thr, version='paper-url-1.0'), 'models/paper_url_model.joblib', compress=3)
json.dump(dict(test=res, per_source_test=per, rfe_k=k, rfe_cv_f1_by_k=kcv, selected_features=cols, correlation_dropped=dropped, rf_importance=rf_imp.head(15).round(4).to_dict(), threshold=thr,
               n_train=len(tr), n_val=len(va), n_test=len(te)), open('paper/results/paper_url_metrics.json', 'w'), indent=1, default=float)
print(pd.DataFrame(res).T[['accuracy', 'precision', 'recall', 'f1', 'fpr', 'auc']].round(4).to_string()); log('saved')
