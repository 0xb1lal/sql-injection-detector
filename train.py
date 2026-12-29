"""Train and compare four algorithms, then save the best one.  Run: python train.py"""
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
from sklearn.svm import LinearSVC

from preprocess import normalize

ROOT = Path(__file__).parent
SEED = 42
TIE = 0.005  # models whose CV F1 differs by less than this are treated as tied

# Handwritten everyday inputs and basic attacks that are not in the dataset (0: benign, 1: SQLi).
# Some are Turkish on purpose, to check non-English text.
HARD_CASES = [
    ("O'Reilly", 0), ("rock 'n' roll", 0), ("I'd like to select a product", 0),
    ("select your size and drop us a line", 0), ("Ankara'da hava nasıl?", 0),
    ("Türkiye'nin başkenti", 0), ("bilgisayar mühendisliği ders notları", 0),
    ("What's the best union for workers?", 0), ("C++ or Java?", 0), ("price = 100", 0),
    ("5 > 3 and 2 < 4", 0), ("john.doe@example.com", 0), ("P@ssw0rd!2024", 0),
    ("https://example.com/?id=5&sort=asc", 0), ("merhaba dünya", 0),
    ("where can I update my address?", 0), ("SELECT name FROM products WHERE id = 5", 0),
    ("Kadıköy Mah. 12. Sok. No:5 (kat 3)", 0), ("+90 555 123 45 67", 0), ("%50 indirim", 0),
    ("' OR '1'='1", 1), ("admin'--", 1), ("1 OR 1=1", 1), ("1; DROP TABLE users", 1),
    ("' UNION SELECT username, password FROM users--", 1), ("1' AND SLEEP(5)#", 1),
    ("%27%20OR%201%3D1--", 1), ("1'/**/or/**/1=1#", 1), ("'; EXEC xp_cmdshell('dir')--", 1),
    ("id=1 union all select null,null", 1), ("1' ORDER BY 10--", 1), ("\" or \"\"=\"", 1),
    ("1 AND (SELECT COUNT(*) FROM information_schema.tables)>0", 1),
    ("'; WAITFOR DELAY '0:0:5'--", 1), ("1') or ('a'='a", 1),
]


def load_data():
    """Return the cleaned, template-deduplicated data and a summary of the cleaning."""
    df = pd.read_json(ROOT / "data/SQLiV3_clean.json", dtype=False, convert_dates=False)
    df["y"] = (df.type == "sqli").astype(int)
    df["norm"] = df.pattern.map(normalize)
    info = {"raw": len(df)}
    df = df[df.norm != ""]
    # A template that appears in both classes has an unreliable label
    df = df[df.groupby("norm").y.transform("nunique") == 1]
    # "Attacks" without any SQL marker, such as 'a' or 'asc', are label noise
    signal = df.norm.str.contains(r"['\"=;#()|<>]|--|\b(?:select|union|or|and|exec|drop|insert|where|like)\b")
    noisy = (df.y == 1) & ~signal
    info["noisy_labels"] = int(noisy.sum())
    df = df[~noisy]
    info["clean"] = len(df)
    # Keep the same pattern with different numbers out of both train and test
    df = df.drop_duplicates("norm").reset_index(drop=True)
    info["unique_templates"] = len(df)
    return df, info


def load_adversarial():
    """Evasion samples generated with WAF-A-MoLE (all SQLi); never used for training."""
    v3 = pd.read_json(ROOT / "data/SQLiV3_clean.json", dtype=False, convert_dates=False)
    v5 = pd.read_json(ROOT / "data/SQLiV5.json", dtype=False, convert_dates=False)
    adv = v5[~v5.pattern.isin(v3.pattern)].drop_duplicates("pattern")
    return train_test_split(adv.pattern.map(normalize), test_size=0.5, random_state=SEED)


def build_models():
    def tfidf():
        return TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3,
                               max_features=20000, sublinear_tf=True, lowercase=False)
    return {
        "Logistic Regression": make_pipeline(
            tfidf(), LogisticRegression(alpha=0.1, max_iter=1000, class_weight="balanced")),
        "Linear SVM": make_pipeline(
            tfidf(), CalibratedClassifierCV(LinearSVC(class_weight="balanced", random_state=SEED), cv=3)),
        "Naive Bayes": make_pipeline(tfidf(), MultinomialNB(alpha=0.1)),
        "Random Forest": make_pipeline(
            tfidf(), RandomForestClassifier(n_estimators=100, min_samples_leaf=2, n_jobs=4,
                                            class_weight="balanced", random_state=SEED)),
    }


def evaluate(model, train, test, adv_val, adv_test):
    folds = StratifiedKFold(5, shuffle=True, random_state=SEED)
    cv = cross_val_score(model, train.norm, train.y, cv=folds, scoring="f1")
    start = time.perf_counter()
    model.fit(train.norm, train.y)
    fit_time = time.perf_counter() - start
    prob = model.predict_proba(test.norm)[:, 1]
    pred = (prob >= 0.5).astype(int)
    hard = model.predict([normalize(t) for t, _ in HARD_CASES])
    start = time.perf_counter()
    for text in test.norm[:50]:
        model.predict_proba([text])
    latency = (time.perf_counter() - start) / 50 * 1000
    return {
        "cv_f1": cv.mean(), "cv_std": cv.std(),
        "accuracy": accuracy_score(test.y, pred), "precision": precision_score(test.y, pred),
        "recall": recall_score(test.y, pred), "f1": f1_score(test.y, pred),
        "roc_auc": roc_auc_score(test.y, prob),
        "adv_val_recall": model.predict(adv_val).mean(),
        "adv_recall": model.predict(adv_test).mean(),
        "hard_correct": int(sum(p == y for p, (_, y) in zip(hard, HARD_CASES))),
        "hard_wrong": [t for p, (t, y) in zip(hard, HARD_CASES) if p != y],
        "confusion": confusion_matrix(test.y, pred).tolist(),
        "fit_seconds": fit_time, "latency_ms": latency,
    }


def select_best(results):
    """Rank by CV F1; among tied models, pick the one that catches the most evasion samples."""
    top = max(r["cv_f1"] for r in results.values())
    tied = [n for n, r in results.items() if top - r["cv_f1"] <= TIE]
    return max(tied, key=lambda n: results[n]["adv_val_recall"]), tied


def main():
    df, info = load_data()
    train, test = train_test_split(df, test_size=0.2, stratify=df.y, random_state=SEED)
    adv_val, adv_test = load_adversarial()
    print(info, "train", len(train), "test", len(test), "evasion", len(adv_val), len(adv_test))
    models, results = build_models(), {}
    for name, model in models.items():
        r = results[name] = evaluate(model, train, test, adv_val, adv_test)
        print(f"{name:20} CV {r['cv_f1']:.4f}±{r['cv_std']:.4f}  F1 {r['f1']:.4f}  P {r['precision']:.4f}  "
              f"R {r['recall']:.4f}  evasion {r['adv_recall']:.4f}  hard {r['hard_correct']}/{len(HARD_CASES)}  "
              f"{r['latency_ms']:.1f} ms", flush=True)
    best, tied = select_best(results)
    others = ", ".join(n for n in tied if n != best)
    reason = f"F1 in 5-fold cross-validation: {results[best]['cv_f1']:.4f}. "
    if others:
        reason += (f"The gap to {others} is within the {TIE} threshold, so they are treated as tied. "
                   f"The tie was broken by recall on WAF evasion samples, where this model scored highest "
                   f"({results[best]['adv_val_recall'] * 100:.1f}% on the validation half).")
    else:
        reason += "It was selected because it scored clearly higher than the other models."
    print("BEST:", best, "|", reason)
    (ROOT / "models").mkdir(exist_ok=True)
    joblib.dump(models[best], ROOT / "models/best_model.joblib", compress=3)
    (ROOT / "models/metrics.json").write_text(json.dumps(
        {"best": best, "reason": reason, "data": {**info, "train": len(train), "test": len(test),
         "evasion_test": len(adv_test), "hard": len(HARD_CASES)}, "models": results},
        ensure_ascii=False, indent=2, default=float), encoding="utf-8")


if __name__ == "__main__":
    main()
