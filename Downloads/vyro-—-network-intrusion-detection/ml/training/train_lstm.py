"""End-to-end pure-NumPy LSTM training script for VYRO on CICIDS2017.

Trains a single stacked LSTM model (no TensorFlow, no Keras) sharing identical
preprocessing with Flask inference:
  - Input(window_size, n_features) -> LSTM(64) -> Dropout -> LSTM(32) -> Dropout
    -> Dense(n_classes) -> Softmax

Anomaly score is derived directly from the LSTM output as 1.0 - P(BENIGN).
Per-feature baseline mean/std on the training split's BENIGN rows are saved for
deviation explainability. All artifacts and REAL untouched test-set evaluation
metrics are written to ml/saved_models/.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, MinMaxScaler
from sklearn.utils.class_weight import compute_class_weight

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.preprocessing.cicids_preprocessor import (
    DEFAULT_FEATURE_COLUMNS,
    build_sequences,
    normalize_column_name,
    normalize_label,
    resolve_column_mapping,
)
from ml.lstm_numpy import VyroNumpyLSTM


def load_cicids_dataset(
    dataset_dir: Path, max_rows_per_file: int | None = None
) -> tuple[pd.DataFrame, pd.Series, list[str]]:
    csv_files = sorted(dataset_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"No CICIDS2017 CSV files found in {dataset_dir}. "
            "Download the CICIDS2017 MachineLearningCVE CSVs and place them there."
        )

    frames: list[pd.DataFrame] = []
    for csv_path in csv_files:
        df_part = pd.read_csv(csv_path, low_memory=False)
        df_part.columns = [normalize_column_name(c) for c in df_part.columns]
        if max_rows_per_file is not None and len(df_part) > max_rows_per_file:
            df_part = df_part.sample(n=max_rows_per_file, random_state=42)
        frames.append(df_part)
        print(f"[load] {csv_path.name}: {len(df_part):,} rows")

    df = pd.concat(frames, ignore_index=True)

    # Identify label column
    label_col = next((c for c in df.columns if c.lower() in ("label", "attack", "class")), None)
    if label_col is None:
        raise ValueError("Dataset CSVs must contain a 'Label' column.")

    # Resolve canonical feature ordering shared with Flask inference
    col_map = resolve_column_mapping(list(df.columns), DEFAULT_FEATURE_COLUMNS)
    missing = [c for c in DEFAULT_FEATURE_COLUMNS if c not in col_map]
    if missing:
        raise ValueError(f"Missing required CICIDS2017 feature columns: {missing}")

    feat_df = pd.DataFrame(index=df.index)
    for canonical in DEFAULT_FEATURE_COLUMNS:
        series = pd.to_numeric(df[col_map[canonical]], errors="coerce")
        series = series.replace([np.inf, -np.inf], np.nan)
        feat_df[canonical] = series

    labels = df[label_col].apply(normalize_label)

    # Drop invalid rows and remove exact feature duplicates
    valid_mask = ~feat_df.isna().any(axis=1)
    feat_df = feat_df.loc[valid_mask].copy()
    labels = labels.loc[valid_mask].copy()

    dup_mask = feat_df.duplicated(keep="first")
    print(f"[clean] Removed {(~valid_mask).sum():,} NaN/Inf rows and {dup_mask.sum():,} duplicates")
    feat_df = feat_df.loc[~dup_mask].copy()
    labels = labels.loc[~dup_mask].copy()

    # Drop rare classes with fewer than 10 samples to allow stratified splits
    counts = labels.value_counts()
    keep_classes = counts[counts >= 10].index
    keep_mask = labels.isin(keep_classes)
    feat_df = feat_df.loc[keep_mask].copy()
    labels = labels.loc[keep_mask].copy()

    return feat_df, labels, list(DEFAULT_FEATURE_COLUMNS)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train VYRO pure-NumPy stacked LSTM Classifier on CICIDS2017")
    parser.add_argument("--dataset-dir", type=Path, default=PROJECT_ROOT / "dataset")
    parser.add_argument("--output-dir", type=Path, default=PROJECT_ROOT / "ml" / "saved_models")
    parser.add_argument("--epochs", type=int, default=20)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--window-size", type=int, default=5)
    parser.add_argument("--hidden-1", type=int, default=64)
    parser.add_argument("--hidden-2", type=int, default=32)
    parser.add_argument("--learning-rate", type=float, default=3e-3)
    parser.add_argument("--max-rows-per-file", type=int, default=None)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    np.random.seed(args.seed)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    feat_df, labels_series, feature_columns = load_cicids_dataset(
        args.dataset_dir, max_rows_per_file=args.max_rows_per_file
    )

    label_encoder = LabelEncoder()
    y_all = label_encoder.fit_transform(labels_series.values)
    class_names = [str(c) for c in label_encoder.classes_.tolist()]
    if "BENIGN" not in class_names:
        raise ValueError("Dataset must contain 'BENIGN' rows for anomaly baseline scoring.")
    benign_idx = class_names.index("BENIGN")

    # Apply log1p stabilization identically to inference
    X_log = np.log1p(np.clip(feat_df.to_numpy(dtype=np.float32), 0.0, None))

    # Stratified split BEFORE fitting MinMaxScaler to prevent data leakage
    X_train_val, X_test, y_train_val, y_test = train_test_split(
        X_log, y_all, test_size=0.20, random_state=args.seed, stratify=y_all
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train_val, y_train_val, test_size=0.15, random_state=args.seed, stratify=y_train_val
    )

    scaler = MinMaxScaler(feature_range=(0, 1))
    X_train_s = scaler.fit_transform(X_train)
    X_val_s = np.clip(scaler.transform(X_val), 0.0, 1.0)
    X_test_s = np.clip(scaler.transform(X_test), 0.0, 1.0)

    # Save training-split BENIGN baseline mean/std for per-feature deviation explainability
    benign_train = X_train_s[y_train == benign_idx]
    benign_mean = np.mean(benign_train, axis=0)
    benign_std = np.maximum(np.std(benign_train, axis=0), 1e-4)

    # Sequence framing (N, T, F)
    X_seq_train = build_sequences(X_train_s, window_size=args.window_size)
    X_seq_val = build_sequences(X_val_s, window_size=args.window_size)
    X_seq_test = build_sequences(X_test_s, window_size=args.window_size)

    n_features = X_train_s.shape[1]
    n_classes = len(class_names)

    # Train single pure-NumPy stacked LSTM classifier with damped balanced class weights
    classes_present = np.unique(y_train)
    weights = compute_class_weight("balanced", classes=classes_present, y=y_train)
    class_weights = {int(c): float(np.sqrt(w)) for c, w in zip(classes_present, weights)}

    print(f"[train] Pure-NumPy LSTM train shape: {X_seq_train.shape} ({n_classes} classes)")
    lstm_model = VyroNumpyLSTM(
        window_size=args.window_size,
        n_features=n_features,
        n_classes=n_classes,
        hidden_1=args.hidden_1,
        hidden_2=args.hidden_2,
        seed=args.seed,
    )
    history = lstm_model.fit(
        X_seq_train,
        y_train,
        X_seq_val,
        y_val,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        class_weight=class_weights,
        seed=args.seed,
    )

    # Calibrate optimal anomaly threshold strictly on VALIDATION set using 1.0 - P(BENIGN)
    val_prob = lstm_model.predict(X_seq_val, batch_size=args.batch_size * 2)
    val_scores = np.clip(1.0 - val_prob[:, benign_idx], 0.0, 1.0)
    y_val_bin = (y_val != benign_idx).astype(int)
    val_prec, val_rec, val_th = precision_recall_curve(y_val_bin, val_scores)
    val_f1 = 2 * (val_prec * val_rec) / (val_prec + val_rec + 1e-9)
    optimal_threshold = float(val_th[int(np.argmax(val_f1[:-1]))]) if len(val_th) > 0 else 0.45
    optimal_threshold = float(np.clip(optimal_threshold, 0.05, 0.95))

    # Evaluate on untouched TEST set using the single LSTM model
    y_prob = lstm_model.predict(X_seq_test, batch_size=args.batch_size * 2)
    test_scores = np.clip(1.0 - y_prob[:, benign_idx], 0.0, 1.0)
    y_test_bin = (y_test != benign_idx).astype(int)
    y_pred_bin = (test_scores >= optimal_threshold).astype(int)
    y_pred = np.argmax(y_prob, axis=1)

    fpr, tpr, roc_th = roc_curve(y_test_bin, test_scores)
    roc_auc_val = float(auc(fpr, tpr))
    roc_indices = np.linspace(0, len(fpr) - 1, min(40, len(fpr)), dtype=int)
    roc_points = [
        {
            "fpr": round(float(fpr[i]), 4),
            "tpr": round(float(tpr[i]), 4),
            "threshold": round(float(roc_th[i]) if np.isfinite(roc_th[i]) else 1.0, 4),
        }
        for i in roc_indices
    ]

    report_dict = classification_report(
        y_test, y_pred, target_names=class_names, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_test, y_pred).tolist()
    bin_cm = confusion_matrix(y_test_bin, y_pred_bin, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in bin_cm.ravel()]

    training_history = {
        "epochs": list(range(1, len(history["loss"]) + 1)),
        "loss": [round(float(v), 5) for v in history["loss"]],
        "valLoss": [round(float(v), 5) for v in history["val_loss"]],
        "accuracy": [round(float(v), 5) for v in history["accuracy"]],
        "valAccuracy": [round(float(v), 5) for v in history["val_accuracy"]],
    }

    per_class = [
        {
            "label": cls,
            "support": int(report_dict[cls]["support"]),
            "precision": round(float(report_dict[cls]["precision"]), 4),
            "recall": round(float(report_dict[cls]["recall"]), 4),
            "f1": round(float(report_dict[cls]["f1-score"]), 4),
        }
        for cls in class_names
        if cls in report_dict
    ]

    # Compute compact Pearson feature correlation matrix (up to 12 highest-variance features)
    corr_max = min(12, X_seq_test.shape[2])
    flat_test = X_seq_test[:, -1, :]
    col_vars = np.var(flat_test, axis=0)
    top_idx = np.argsort(col_vars)[::-1][:corr_max]
    corr_labels = [feature_columns[int(i)] for i in top_idx]
    corr_short = [lbl.strip()[:11] for lbl in corr_labels]
    sub_mat = flat_test[:, top_idx]
    corr_raw = np.corrcoef(sub_mat, rowvar=False)
    corr_raw = np.nan_to_num(corr_raw, nan=0.0, posinf=1.0, neginf=-1.0)
    np.fill_diagonal(corr_raw, 1.0)
    corr_matrix = [[round(float(np.clip(v, -1.0, 1.0)), 3) for v in row] for row in corr_raw]
    corr_pairs = []
    for i in range(len(corr_labels)):
        for j in range(i + 1, len(corr_labels)):
            r_val = corr_matrix[i][j]
            corr_pairs.append(
                {
                    "featureA": corr_labels[i],
                    "featureB": corr_labels[j],
                    "shortA": corr_short[i],
                    "shortB": corr_short[j],
                    "r": r_val,
                    "absR": round(abs(r_val), 3),
                }
            )
    corr_pairs.sort(key=lambda item: item["absR"], reverse=True)
    feature_correlation = {
        "labels": corr_labels,
        "shortLabels": corr_short,
        "matrix": corr_matrix,
        "topPairs": corr_pairs[:10],
        "sampleCount": int(flat_test.shape[0]),
    }

    evaluation_metrics = {
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "test_samples": int(len(y_test)),
        "threshold": round(optimal_threshold, 4),
        "binary": {
            "accuracy": round(float(accuracy_score(y_test_bin, y_pred_bin)), 4),
            "precision": round(float(precision_score(y_test_bin, y_pred_bin, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test_bin, y_pred_bin, zero_division=0)), 4),
            "f1Score": round(float(f1_score(y_test_bin, y_pred_bin, zero_division=0)), 4),
            "falsePositiveRate": round(float(fp / max(1, fp + tn)), 4),
            "rocAuc": round(roc_auc_val, 4),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "multiclass": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "macroF1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
            "weightedF1": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        },
        "rocCurve": roc_points,
        "confusionClasses": class_names,
        "confusionMatrix": cm,
        "featureCorrelation": feature_correlation,
        "perClassMetrics": per_class,
        "trainingHistory": training_history,
    }

    metadata = {
        "model": "VYRO LSTM Classifier (NumPy)",
        "dataset": "CICIDS2017",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "window_size": args.window_size,
        "hidden_1": args.hidden_1,
        "hidden_2": args.hidden_2,
        "feature_columns": feature_columns,
        "classes": class_names,
        "optimal_threshold": round(optimal_threshold, 4),
        "benign_mean": [round(float(v), 6) for v in benign_mean],
        "benign_std": [round(float(v), 6) for v in benign_std],
        "train_samples": int(len(y_train)),
        "val_samples": int(len(y_val)),
        "test_samples": int(len(y_test)),
    }

    lstm_model.save(args.output_dir / "vyro_lstm_model.npz")
    joblib.dump(scaler, args.output_dir / "minmax_scaler.pkl")
    joblib.dump(label_encoder, args.output_dir / "label_encoder.pkl")

    with (args.output_dir / "model_metadata.json").open("w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)
    with (args.output_dir / "evaluation_metrics.json").open("w", encoding="utf-8") as fh:
        json.dump(evaluation_metrics, fh, indent=2)

    print(f"[done] Saved NumPy LSTM artifacts & real test metrics to {args.output_dir}")
    print(f"       Binary ROC-AUC: {roc_auc_val:.4f} | Threshold: {optimal_threshold:.4f}")
    print(
        f"       Multi-class Accuracy: {evaluation_metrics['multiclass']['accuracy']:.4f} "
        f"| Weighted F1: {evaluation_metrics['multiclass']['weightedF1']:.4f}"
    )


if __name__ == "__main__":
    main()
