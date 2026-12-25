

| Method | Route | Description |
| :--- | :--- | :--- |
| `GET` | `/` or `/overview` | Overview dashboard (KPIs, anomaly timeline, frequency chart, top alerts) |
| `GET` | `/traffic` | Traffic Analysis table, query-param filters, flow inspector, and single-flow form |
| `POST` | `/predict` | Validates and scores a single network flow HTML form using the pure-NumPy LSTM |
| `GET` | `/evaluation` | Model Evaluation page (real ROC curve, confusion matrix, loss/accuracy curves) |
| `GET` | `/history` | Alerts & Prediction History table (`?status=all\|open\|acknowledged`) |
| `POST` | `/history/<id>/toggle` | Marks an alert acknowledged or open, then redirects back to `/history` |
| `POST` | `/history/clear` | Clears JSON history records and redirects back to `/history` |
| `GET` | `/dataset` | Dataset Lab page with multipart CSV upload form and feature schema |
| `POST` | `/upload` | Accepts CICIDS2017 `.csv` upload, preprocesses & runs NumPy LSTM batch scoring |
| `POST` | `/threshold` | Updates session anomaly threshold (`0.15`–`0.85`) and redirects back |
| `POST` | `/dataset/reset` | Clears the active uploaded batch view |
| `GET` | `/notebook` | Renders `notebooks/VYRO_CICIDS2017_LSTM_IDS.ipynb` |
| `GET` | `/status` | Plain HTML system status page (JSON history store + trained model status) |
| `GET` | `/download/sample-csv` | Downloads a CICIDS2017-schema CSV template |
| `GET` | `/download/filtered-csv` | Exports filtered traffic predictions as CSV |
| `GET` | `/download/notebook` | Downloads `VYRO_CICIDS2017_LSTM_IDS.ipynb` |

---

## Project Structure

```
VYRO/
├── backend/
│   ├── app.py                          # Flask app factory (routing, CSRF session setup)
│   ├── config.py                       # Environment-driven configuration
│   ├── requirements.txt                # Minimal Python deps (flask, numpy, pandas, sklearn, joblib)
│   ├── routes/
│   │   └── web.py                      # All page, form, and download routes (no REST API)
│   ├── views/
│   │   └── html_views.py               # Pure Python HTML5 page builders (html.escape, no Jinja2)
│   ├── models/model_loader.py          # Honest NumPy LSTM (.npz) artifact loader
│   ├── preprocessing/cicids_preprocessor.py
│   ├── services/
│   │   ├── prediction_service.py       # Real NumPy LSTM inference & explanations
│   │   └── history_service.py          # Thread-safe atomic JSON history store (no SQLite)
│   └── tests/test_routes.py            # Flask route & CSRF unit tests
├── public/
│   ├── css/styles.css                  # Pure CSS design system (dark default + light toggle)
│   └── js/
│       ├── charts.js                   # Zero-dependency SVG chart renderer
│       └── flaskCharts.js              # Hydrates charts from embedded HTML JSON (no fetch)
├── ml/
│   ├── lstm_numpy.py                   # Pure-NumPy 2-layer stacked LSTM (BPTT + Adam)
│   ├── training/train_lstm.py          # End-to-end CICIDS2017 LSTM training script
│   ├── evaluation/evaluate_model.py
│   └── saved_models/
├── dataset/README.md
├── notebooks/VYRO_CICIDS2017_LSTM_IDS.ipynb
└── .env.example
```

---

## Exact Local Run Commands (Windows CMD / VS Code Terminal)

```cmd
deactivate
cd /d C:\path\to\your\VYRO
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r backend\requirements.txt
python backend\app.py
```

Open **`http://127.0.0.1:5000`** in your browser.

### Train the Pure-NumPy LSTM Model
Place CICIDS2017 CSV files inside `dataset\`, then run:

```cmd
python ml\training\train_lstm.py --epochs 20 --batch-size 256 --window-size 5
```

### Run Route Tests
```cmd
python -m unittest discover -s backend\tests -v
```

---

## Troubleshooting

- **`ERROR: Could not open requirements file: backend\requirements.txt`:** Make sure your terminal is inside the VYRO project root folder (`cd /d C:\path\to\your\VYRO`).
- **`Permission denied` when running `python -m venv .venv`:** Run `deactivate` first, then run inside the project folder.
- **"No trained LSTM model artifacts found":** Place CICIDS2017 CSV files in `dataset\` and run `python ml\training\train_lstm.py`, then restart `python backend\app.py`.
