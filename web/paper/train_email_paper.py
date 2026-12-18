"""Paper-architecture e-mail/message model: preprocessing -> TF-IDF (uni+bi-grams) -> chi2 selection + VADER sentiment + cues -> stack(RF + GB)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE); sys.path.insert(0, HERE); sys.path.insert(0, ROOT)   # run from the repository root
import sys, json, joblib, numpy as np, pandas as pd

from common import *
from phishguard.textproc import preprocess, sentiment, SENT_COLS
from phishguard.email_features import email_features, clean_text
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
df = pd.read_parquet('emails_clean.parquet').reset_index(drop=True); y = df.binary_label.values
tr, va, te = [np.where(df.split == s)[0] for s in ('train', 'val', 'test')]
raw = df.text.map(clean_text); log('cleaning done')
proc = raw.map(preprocess); log('preprocess (stemming etc.) done')
sent = pd.DataFrame([sentiment(t) for t in raw], columns=SENT_COLS); log('sentiment done')
cues = pd.DataFrame([email_features(t) for t in df.text]).astype('float32')
tfv = TfidfVectorizer(ngram_range=(1, 2), min_df=5, max_features=60000, sublinear_tf=True, dtype=np.float32).fit(proc.iloc[tr])
T = tfv.transform(proc); sel = SelectKBest(chi2, k=1500).fit(T[tr], y[tr]); names = [f'tfidf:{n}' for n in tfv.get_feature_names_out()[sel.get_support()]]
Xd = np.hstack([sel.transform(T).toarray(), sent.values, cues.values]).astype('float32'); cols = names + SENT_COLS + list(cues.columns)
X = pd.DataFrame(Xd, columns=cols); log('matrix', X.shape)
st = build_stack(small=True, cv=3).fit(X.iloc[np.r_[tr, va]], y[np.r_[tr, va]]); log('stack fitted')
p = st.predict_proba(X)[:, 1]; res = {'STACK RF + GB (paper)': metrics(y[te], p[te])}
rfm = RandomForestClassifier(80, max_leaf_nodes=2000, min_samples_leaf=2, random_state=42, n_jobs=1).fit(X.iloc[tr], y[tr]); res['Random Forest alone'] = metrics(y[te], rfm.predict_proba(X.iloc[te])[:, 1])
res['Gradient Boosting alone'] = metrics(y[te], HistGradientBoostingClassifier(max_iter=200, random_state=42).fit(X.iloc[tr], y[tr]).predict_proba(X.iloc[te])[:, 1])
med = X.iloc[tr][y[tr] == 0].median().to_dict()
joblib.dump(dict(model=st, tfidf=tfv, selector=sel, columns=cols, tfidf_names=names, legit_median=med, version='paper-email-1.0'), 'models/paper_email_model.joblib', compress=3)
json.dump(dict(test=res, n_train=len(tr), n_test=len(te), n_features=len(cols)), open('paper/results/paper_email_metrics.json', 'w'), indent=1, default=float)
print(pd.DataFrame(res).T[['accuracy', 'precision', 'recall', 'f1', 'fpr', 'auc']].round(4).to_string()); log('saved')
