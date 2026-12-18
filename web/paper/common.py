"""Shared pieces of the paper's methodology (Tighil et al., KJCS 2025): correlation analysis -> RFE(Random Forest) ->
stacking ensemble of Random Forest + Gradient Boosting, evaluated with accuracy / precision / recall / F1 / ROC-AUC and k-fold CV."""
import time, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier, GradientBoostingClassifier, StackingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.feature_selection import RFE
from sklearn.model_selection import StratifiedKFold, cross_val_score
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix

T0 = time.time()
def log(*a): print(f'[{time.time()-T0:6.0f}s]', *a, flush=True)

def metrics(y, p, thr=0.5):
    yh = (np.asarray(p) >= thr).astype(int); tn, fp, fn, tp = confusion_matrix(y, yh).ravel()
    return dict(accuracy=accuracy_score(y, yh), precision=precision_score(y, yh), recall=recall_score(y, yh), f1=f1_score(y, yh),
                auc=roc_auc_score(y, p), fpr=fp / (fp + tn), fnr=fn / (fn + tp), tn=int(tn), fp=int(fp), fn=int(fn), tp=int(tp), thr=float(thr), n=int(len(y)))

def correlation_filter(X: pd.DataFrame, y, thr=0.95):
    """Step 1 (paper 3.9.1): rank by |corr with target|; of any pair with |corr| > thr keep the one more correlated with the target."""
    t = X.apply(lambda c: abs(np.corrcoef(c, y)[0, 1]) if c.std() > 0 else 0.0).fillna(0.0)
    C = X.corr().abs().fillna(0.0); drop = set()
    for i, a in enumerate(X.columns):
        for b in X.columns[i + 1:]:
            if a in drop or b in drop: continue
            if C.loc[a, b] > thr: drop.add(a if t[a] < t[b] else b)
    return [c for c in X.columns if c not in drop], t.sort_values(ascending=False), sorted(drop)

def rfe_select(X, y, k, n_trees=60, step=2, seed=42):
    """Step 2 (paper 3.9.2): Recursive Feature Elimination with a Random Forest estimator."""
    rf = RandomForestClassifier(n_trees, max_leaf_nodes=2000, random_state=seed, n_jobs=1)
    r = RFE(rf, n_features_to_select=k, step=step).fit(X, y); return list(X.columns[r.support_])

def choose_k_by_cv(X, y, ks, cv=3, seed=42):
    """'optimal number of features ... determined by cross-validation' (paper 3.9.2)."""
    res = {}
    for k in ks:
        cols = rfe_select(X, y, k) if k < X.shape[1] else list(X.columns)
        s = cross_val_score(RandomForestClassifier(60, max_leaf_nodes=2000, random_state=seed, n_jobs=1), X[cols], y,
                            cv=StratifiedKFold(cv, shuffle=True, random_state=seed), scoring='f1')
        res[k] = (float(s.mean()), cols); log(f'  k={k}: CV F1={s.mean():.4f}')
    best = max(res, key=lambda k: res[k][0]); return best, res[best][1], {k: v[0] for k, v in res.items()}

def build_stack(small=True, cv=5, seed=42, gb='hist'):
    """Stacking ensemble of Random Forest and Gradient Boosting with a logistic-regression meta-learner (paper 3.5)."""
    rf = RandomForestClassifier(80 if small else 200, max_leaf_nodes=2000 if small else None, min_samples_leaf=2, random_state=seed, n_jobs=1)
    g = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, random_state=seed) if gb == 'hist' else GradientBoostingClassifier(n_estimators=150, random_state=seed)
    return StackingClassifier([('rf', rf), ('gb', g)], final_estimator=LogisticRegression(max_iter=1000), cv=StratifiedKFold(cv, shuffle=True, random_state=seed), n_jobs=1, passthrough=False)
