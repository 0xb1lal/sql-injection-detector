"""Backend service.  Run: python app.py  ->  http://127.0.0.1:5000"""
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request

import detector

ROOT = Path(__file__).parent
DB = os.environ.get("SQLI_DB", str(ROOT / "history.db"))
MAX_LEN = 5000
app = Flask(__name__, static_folder="static", static_url_path="/static")


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, query TEXT NOT NULL,
        is_sqli INTEGER NOT NULL, confidence REAL, danger TEXT NOT NULL)""")
    return con


def read_query():
    body = request.get_json(silent=True)
    query = body.get("query") if isinstance(body, dict) else None
    if not isinstance(query, str) or not query.strip():
        return None, (jsonify(error="'query' must be a non-empty string."), 400)
    if len(query) > MAX_LEN:
        return None, (jsonify(error=f"The query can be at most {MAX_LEN} characters."), 413)
    return query, None


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.post("/api/analyze")
def analyze():
    query, error = read_query()
    if error:
        return error
    result = detector.analyze(query)
    with closing(db()) as con, con:
        con.execute("INSERT INTO history (created, query, is_sqli, confidence, danger) VALUES (?,?,?,?,?)",
                    (datetime.now().isoformat(" ", "seconds"), query, result["is_sqli"],
                     result["confidence"], result["danger"]))
    return jsonify(query=query, **result)


@app.post("/api/quick-check")
def quick_check():
    """Called while typing: returns no explanation and is not saved to history."""
    query, error = read_query()
    return error or jsonify(detector.assess(query)[0])


@app.get("/api/history")
def history():
    sql, args = "SELECT * FROM history WHERE instr(lower(query), lower(?)) > 0", [request.args.get("q", "")]
    result = request.args.get("result")
    if result in ("sqli", "safe"):
        sql += " AND is_sqli = ?"
        args.append(int(result == "sqli"))
    with closing(db()) as con:
        rows = con.execute(sql + " ORDER BY id DESC", args).fetchall()
        total = con.execute("SELECT COUNT(*) FROM history").fetchone()[0]
    return jsonify(total=total, items=[{**dict(r), "is_sqli": bool(r["is_sqli"])} for r in rows])


@app.delete("/api/history")
def clear_history():
    with closing(db()) as con, con:
        deleted = con.execute("DELETE FROM history").rowcount
    return jsonify(deleted=deleted)


@app.get("/api/models")
def models():
    return jsonify(json.loads((ROOT / "models/metrics.json").read_text(encoding="utf-8")))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
