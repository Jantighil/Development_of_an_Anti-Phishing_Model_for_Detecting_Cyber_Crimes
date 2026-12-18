"""Paper 3.3.2(b): lowercase, punctuation removal, stop-word removal, stemming, tokenisation; then TF-IDF + n-grams + sentiment."""
import re, functools
from nltk.stem import PorterStemmer
from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS
from vaderSentiment.vaderSentiment import SentimentIntensityAnalyzer
_st = PorterStemmer(); _vader = SentimentIntensityAnalyzer(); _tok = re.compile(r'[a-z0-9]+')
@functools.lru_cache(maxsize=300000)
def stem(w): return _st.stem(w)
def preprocess(text: str, cap=3000) -> str:
    toks = _tok.findall(text[:cap].lower())                      # lowercasing + punctuation removal + tokenisation
    return ' '.join(stem(t) for t in toks if t not in ENGLISH_STOP_WORDS and len(t) > 1)   # stop-word removal + stemming
def sentiment(text: str, cap=2000):
    s = _vader.polarity_scores(text[:cap]); return [s['neg'], s['neu'], s['pos'], s['compound']]
SENT_COLS = ['sent_neg', 'sent_neu', 'sent_pos', 'sent_compound']
