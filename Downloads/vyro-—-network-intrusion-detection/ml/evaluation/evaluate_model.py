"""Standalone evaluation script for the saved pure-NumPy VYRO LSTM model artifact."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.preprocessing.cicids_preprocessor import (
    build_sequences,
    parse_and_clean_csv,
)
from ml.lstm_numpy import VyroNumpyLSTM


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate trained VYRO NumPy LSTM model on a labeled CICIDS2017 CSV")
    parser.add_argument("--csv", type=Path, required=True, help="Path to labeled CICIDS2017 CSV file")
    parser.add_argument("--model-dir", type=Path, default=PROJECT_ROOT / "ml" / "saved_models")
    parser.add_argument("--max-rows", type=int, default=20000)
    args = parser.parse_args()

    meta_path = args.model_dir / "model_metadata.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"Missing {meta_path}. Run ml/training/train_lstm.py first.")

    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    scaler = joblib.load(args.model_dir / "minmax_scaler.pkl")
    label_encoder = joblib.load(args.model_dir / "label_encoder.pkl")
    lstm_model = VyroNumpyLSTM.load(args.model_dir / "vyro_lstm_model.npz")

    cleaned = parse_and_clean_csv(
        args.csv.read_bytes(),
        required_features=metadata["feature_columns"],
        max_rows=args.max_rows,
    )
    if cleaned.labels is None:
        raise ValueError("Evaluation CSV must include a 'Label' column.")

    known_classes = set(label_encoder.classes_.tolist())
    keep_idx = [i for i, lbl in enumerate(cleaned.labels) if lbl in known_classes]
    if not keep_idx:
        raise ValueError("No rows matched the trained label classes.")

    X_log = cleaned.matrix_log[keep_idx]
    y_true = label_encoder.transform([cleaned.labels[i] for i in keep_idx])
    X_scaled = np.clip(scaler.transform(X_log), 0.0, 1.0)
    sequences = build_sequences(X_scaled, window_size=int(metadata["window_size"]))

    benign_idx = list(label_encoder.classes_).index("BENIGN")
    y_prob = lstm_model.predict(sequences)
    scores = np.clip(1.0 - y_prob[:, benign_idx], 0.0, 1.0)
    threshold = float(metadata["optimal_threshold"])

    y_bin = (y_true != benign_idx).astype(int)
    y_pred_bin = (scores >= threshold).astype(int)
    fpr, tpr, _ = roc_curve(y_bin, scores)
    y_pred = np.argmax(y_prob, axis=1)

    print("=== Binary Anomaly Detection (1 - P(BENIGN)) ===")
    print(f"Samples:   {len(y_true):,}")
    print(f"Threshold: {threshold:.4f}")
    print(f"Accuracy:  {accuracy_score(y_bin, y_pred_bin):.4f}")
    print(f"Precision: {precision_score(y_bin, y_pred_bin, zero_division=0):.4f}")
    print(f"Recall:    {recall_score(y_bin, y_pred_bin, zero_division=0):.4f}")
    print(f"F1-Score:  {f1_score(y_bin, y_pred_bin, zero_division=0):.4f}")
    print(f"ROC-AUC:   {auc(fpr, tpr):.4f}")
    print("\n=== Multi-Class Classification Report ===")
    print(classification_report(y_true, y_pred, target_names=label_encoder.classes_, digits=4, zero_division=0))
    print("=== Confusion Matrix ===")
    print(confusion_matrix(y_true, y_pred))


if __name__ == "__main__":
    main()
