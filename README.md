# SQL Injection Detector

A machine learning system that detects SQL injection (SQLi) in user input, with a Flask API and a web interface. It warns while the user types; a full analysis returns the verdict, confidence, danger level and suspicious parts of the query.

![Analysis result](docs/figures/screen_results.png)

## Features

- Compares four algorithms: Logistic Regression, Linear SVM, Naive Bayes and Random Forest
- Resists common obfuscation such as mixed case, inline comments and URL encoding
- Backs the model with a rule layer that catches critical patterns such as `; DROP TABLE`
- Explains each verdict with matched patterns and the most influential tokens
- Stores a searchable, filterable analysis history in SQLite

## Getting started

Tested with Python 3.13.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. If port 5000 is taken (common on macOS), run `PORT=5050 python app.py`.

The trained model is included. To retrain it, run `python train.py`. To run the tests, use `python -m unittest`.

## How it works

1. **Preprocessing:** decodes URL encoding, lowercases text, and normalizes comments, numbers and spacing.
2. **Features:** TF-IDF over character n-grams (1-4).
3. **Model:** a calibrated Linear SVM returns the probability of SQLi.
4. **Rules:** ten regular expressions label known attack patterns. A critical match overrides the model.

## Results

| Model | CV F1 | Test F1 | Evasion recall |
|---|---|---|---|
| **Linear SVM** (selected) | 99.79% | 99.95% | 93.0% |
| Logistic Regression | 99.73% | 99.84% | 92.4% |
| Random Forest | 99.60% | 99.68% | 90.3% |
| Naive Bayes | 99.46% | 99.65% | 86.5% |

*Evasion recall* is measured on 4,814 obfuscated attacks that were not used in training. The models are nearly tied on F1, so this metric decided the selection. These figures cover the model only, without the rule layer.

## API

| Endpoint | Description |
|---|---|
| `POST /api/analyze` | Full analysis, saved to history. Body: `{"query": "..."}` |
| `POST /api/quick-check` | Lightweight check while typing, not saved |
| `GET /api/history?q=&result=sqli\|safe` | List, search and filter past analyses |
| `DELETE /api/history` | Clear the history |
| `GET /api/models` | Metrics for all compared models |

## Project structure

```
├── app.py             Flask service
├── detector.py        Verdict logic, rules and explanations
├── preprocess.py      Text normalization
├── train.py           Training, comparison and model selection
├── test_app.py        API tests
├── static/            Web interface (HTML, CSS, JavaScript)
├── notebooks/         Data analysis and model development
├── models/            Trained model and metrics
├── data/              Dataset and its license
└── docs/figures/      Charts and screenshots
```

## Limitations

- Simple comparisons such as `5 > 3 and 2 < 4` can trigger false alarms.
- Evasion samples are derived from known attacks, so the score does not cover entirely new attack types.
- This is an educational project. Parameterized queries remain the primary defense against SQL injection.

## Data

[SQLiV5](https://github.com/nidnogg/sqliv5-dataset), MIT license (see `data/LICENSE-sqliv5-dataset.txt`).
