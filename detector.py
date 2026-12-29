"""Model plus rule layer: verdict, confidence, danger level and suspicious elements."""
import re
from pathlib import Path

import joblib
import numpy as np

from preprocess import decode, normalize

MODEL = joblib.load(Path(__file__).parent / "models/best_model.joblib")
MAX_TOKENS = 60

G = r"(?:\s|/\*.*?\*/|\()+"  # whitespace, comment or parenthesis between keywords
# (name, pattern, severity 1-4). Severity 4 counts as an attack even if the model misses it.
RULES = [(name, re.compile(rx, re.I | re.S), sev) for name, rx, sev in [
    ("Destructive stacked query", r";\s*(?:(?:drop|alter|truncate)\s+(?:table|database|schema|view|user)\b|delete\s+from\b|insert\s+into\b"
     r"|update\s+\w+\s+set\b|shutdown\s*(?:;|--|$))", 4),
    ("Command execution", r"\bxp_cmdshell\b|;\s*exec(?:ute)?\b", 4),
    ("File access", r"\bload_file\s*\(|\binto\s+(?:out|dump)file\b", 4),
    ("UNION-based extraction", rf"\bunion\b{G}(?:all\b{G})?select\b", 3),
    ("Time-based attack", r"\b(?:sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b", 3),
    ("Error-based attack", r"\b(?:extractvalue|updatexml|utl_inaddr|ctxsys)\b", 3),
    ("Schema discovery", r"\binformation_schema\b|\bsys(?:objects|users|columns)\b|\ball_(?:users|tables)\b", 3),
    ("Always-true condition", r"\b(?:or|and)\b(?:\s|/\*.*?\*/|\()*(['\"]?)(\w+)\1\s*(?:=|like)\s*(['\"]?)\2\b", 2),
    ("Quote breakout", r"['\"]\s*\)*\s*(?:or|and|union|where|order|having)\b", 2),
    ("Comment truncation", r"(?:--|#)\s*$|/\*.*?\*/", 1),
]]


def probability(texts):
    return MODEL.predict_proba([normalize(t) for t in texts])[:, 1]


def match_rules(text):
    return [{"name": n, "text": m.group(0).strip(), "start": m.start(), "end": m.end(), "severity": s}
            for n, rx, s in RULES for m in [rx.search(text)] if m]


def influential_tokens(text, base):
    """Remove each token in turn and measure how much the probability drops (occlusion)."""
    spans = [m.span() for m in re.finditer(r"\w+|[^\w\s]+", text)][:MAX_TOKENS]
    if len(spans) < 2:
        return []
    probs = probability([text[:a] + " " + text[b:] for a, b in spans])
    drops = {}
    for (a, b), p in zip(spans, probs):
        drops[text[a:b]] = max(drops.get(text[a:b], 0), float(base - p))
    top = sorted(drops.items(), key=lambda kv: -kv[1])[:5]
    return [{"token": t, "effect": round(d, 4)} for t, d in top if d >= 0.01]


def danger_level(is_sqli, prob, severity):
    if not is_sqli:
        return "Low" if prob >= 0.2 else "None"
    if severity >= 4:
        return "Critical"
    if severity == 3 or prob >= 0.95:
        return "High"
    return "Medium"


def assess(text):
    """Lightweight check: one prediction plus the rules. Used by the live check endpoint."""
    plain = decode(text)
    prob = float(probability([text])[0])
    rules = match_rules(plain)
    severity = max((r["severity"] for r in rules), default=0)
    by_rule = prob < 0.5 and severity >= 4
    is_sqli = prob >= 0.5 or by_rule
    return {
        "is_sqli": is_sqli, "probability": round(prob, 4),
        # Confidence refers to the verdict; a rule-based verdict has no model confidence
        "confidence": None if by_rule else round(prob if is_sqli else 1 - prob, 4),
        "decided_by": "rule" if by_rule else "model",
        "danger": danger_level(is_sqli, prob, severity),
    }, plain, rules


def analyze(text):
    result, plain, rules = assess(text)
    tokens = influential_tokens(plain, result["probability"]) if result["probability"] >= 0.2 else []
    return {**result, "decoded": plain, "rules": rules, "tokens": tokens}
