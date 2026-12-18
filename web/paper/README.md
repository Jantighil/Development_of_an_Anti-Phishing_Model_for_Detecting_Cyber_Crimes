# Paper replication: *Development of an Anti-Phishing Model for Detecting Cyber Crimes* (KJCS 2025)

This folder rebuilds the model described in the paper and reports what it really achieves.

## What the paper specifies, and what was built
| Paper section | Implementation |
|---|---|
| 3.1 Primary dataset: Phishing Websites (11,055 x 30, Kaggle/UCI) | `data/uci_phishing.csv` (verified: 11,055 rows, 6,157 legitimate / 4,898 phishing). Public dataset (UCI #327, CC BY 4.0, Mohammad, Thabtah & McCluskey). |
| 3.2 Supplementary e-mail dataset | The e-mail portion of the 500k corpus supplied by the author (57,820 de-duplicated messages). |
| 3.3.2 text preprocessing | lowercase, punctuation removal, stop-word removal, Porter stemming, tokenisation (`phishguard/textproc.py`) |
| 3.3.3 features | TF-IDF with unigrams + bigrams, VADER sentiment, hand-made cues |
| 3.4 split | UCI: 80/20 stratified. Links: 75/10/15 **grouped by host** (stricter). E-mails: 75/10/15 random |
| 3.5 model | **Stacking ensemble of Random Forest + Gradient Boosting**, logistic-regression meta-learner |
| 3.7 metrics / CV | accuracy, precision, recall, F1, ROC-AUC (+ FPR/FNR); 5-fold cross-validation |
| 3.9 feature selection | correlation analysis (drop collinear / uninformative) then **RFE with a Random Forest**, number of features chosen by cross-validation |

Run from the repository root: `python paper/train_uci.py`, `python paper/train_url_paper.py`, `python paper/train_email_paper.py` (the last two need `urls_clean.parquet` / `emails_clean.parquet` from `python phishguard/prep.py`; see the main README). Results are written to `paper/results/`, models to `models/`.

## Results
### 1. Replication on the paper's own dataset (UCI, phishing = positive class)
| | Accuracy | Precision | Recall | F1 | AUC |
|---|---|---|---|---|---|
| **Paper (reported)** | 0.965 | 0.952 | 0.978 | 0.965 | - |
| **This replication, paper protocol** (random 80/20, duplicates kept) | 0.969 | 0.966 | 0.963 | 0.965 | 0.996 |
| RF alone / GB alone (same protocol) | 0.975 / 0.956 | 0.977 / 0.958 | 0.965 / 0.943 | 0.971 / 0.950 | |
| **De-duplicated** (5,721 unique rows; 80/20) | 0.959 | 0.971 | 0.949 | 0.960 | 0.993 |

5-fold CV F1: 0.958 +/- 0.003 (paper protocol), 0.960 +/- 0.002 (de-duplicated). The paper's accuracy and F1 are reproduced; precision/recall differ by about 1.5 points in opposite directions.

**Things the paper does not say, and that matter**
- About **47% of the rows are duplicates** (the features only take the values -1/0/1). A random split therefore leaks identical rows into the test set and inflates scores. The de-duplicated row is the honest one (still ~96%).
- **Random Forest alone slightly beat the stacked ensemble** on this dataset (0.975 vs 0.969 accuracy). Stacking did not help here.
- The dataset is from the early 2010s. Its features include Alexa traffic rank, Google index, PageRank and "statistical report", services that no longer exist or need paid lookups, so **a model using all 30 features cannot run on a live URL by itself**. That is why the deployable models below use features computable from the text of the address.

### 2. Deployable link model on the 500k corpus (45 lexical features -> correlation filter -> RFE -> RF+GB stack)
Test = 64,635 URLs from hosts never seen in training.
| Model | Accuracy | Precision | Recall | F1 | FPR | AUC |
|---|---|---|---|---|---|---|
| **Stack RF + GB (paper design)** | 0.910 | 0.915 | 0.865 | 0.889 | 0.058 | 0.960 |
| Random Forest alone | 0.905 | 0.920 | 0.849 | 0.883 | 0.054 | 0.954 |
| Gradient Boosting alone | 0.911 | 0.928 | 0.854 | 0.889 | 0.048 | 0.962 |
| Stack at the "FPR <= 1% on validation" threshold (0.925) | 0.891 | 0.977 | 0.758 | 0.854 | 0.013 | 0.960 |
| *Earlier PhishGuard link model (char n-grams + LightGBM)* | *0.947* | *0.960* | *0.912* | *0.935* | *0.028* | *0.985* |

Per source (stack): PhiUSIIL 88.1%, Mendeley-full 90.8%, LegitPhish 98.4%. RFE kept all 42 features left after the correlation filter (cross-validated F1: 15 features 0.849, 25 features 0.874, 42 features 0.875).

**The paper's design is clearly weaker than the earlier character-n-gram model for links** (F1 0.889 vs 0.935) because it has no character-level text features. Averaging the two models gives F1 0.929 (worse than the earlier model alone). The extension therefore defaults to the paper model, and you can select the stronger one with `EXT_LINK_MODEL=phishguard`.

### 3. E-mail / message model (TF-IDF 1-2-grams + VADER + cues -> chi2 selection -> RF+GB stack)
Test = 8,637 messages.
| Model | Accuracy | Precision | Recall | F1 | FPR | AUC |
|---|---|---|---|---|---|---|
| **Stack RF + GB (paper design)** | 0.964 | 0.963 | 0.956 | 0.959 | 0.029 | 0.995 |
| Random Forest alone | 0.954 | 0.961 | 0.932 | 0.947 | 0.030 | 0.992 |
| Gradient Boosting alone | 0.962 | 0.958 | 0.954 | 0.956 | 0.033 | 0.994 |

Here stacking does beat both members. Caveats: the legitimate class is largely Enron-style business mail and the phishing class comes from other corpora, so the score overstates performance on modern inboxes; the model sees message **text only** (not e-mail headers, although the paper mentions them); and it was **not trained on short chat messages**, so chat verdicts additionally require recognised tactics before a hard alert.

## Claims in the paper that are not implemented
"Adaptive algorithms, dynamic learning mechanisms and real-time threat intelligence integration" (abstract) are not part of this code: models are trained offline and there is no live threat-intelligence feed. Domain age and HTTPS presence cannot be used in the deployable models (no WHOIS lookup; in the 500k corpus the scheme leaks the label, so it is removed on purpose).

## Deviations
`HistGradientBoostingClassifier` replaces `GradientBoostingClassifier` on the large datasets (speed); the UCI replication uses `GradientBoostingClassifier`. Random Forests on the large sets are size-limited (`max_leaf_nodes=2000`, 80 trees) so the model files stay small (8-10 MB).
