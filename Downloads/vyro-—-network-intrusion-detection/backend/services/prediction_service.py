"""Inference service executing real pure-NumPy LSTM predictions & threat scoring."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import numpy as np

from backend.models.model_loader import ModelBundle
from backend.preprocessing.cicids_preprocessor import (
    CleanedBatch,
    build_sequences,
)


class ModelNotReadyError(RuntimeError):
    """Raised when inference is requested before trained model artifacts exist."""


def _severity_from_score(score: float, threshold: float) -> str:
    if score < threshold * 0.72:
        return "Benign"
    if score < threshold:
        return "Low"
    if score < threshold + 0.22:
        return "Elevated"
    return "Critical"


def _build_explanation(
    predicted_class: str,
    anomaly_score: float,
    threshold: float,
    top_features: list[dict[str, Any]],
) -> str:
    top_names = ", ".join(f["feature"] for f in top_features[:3]) if top_features else "flow telemetry"
    if predicted_class == "BENIGN" and anomaly_score < threshold:
        return (
            f"LSTM anomaly score ({anomaly_score:.3f}) remained below threshold "
            f"({threshold:.2f}); traffic aligned with benign baseline profiles."
        )
    return (
        f"LSTM classified flow as {predicted_class} with anomaly score {anomaly_score:.3f} "
        f"(1 - P(BENIGN), threshold {threshold:.2f}). Primary deviation features: {top_names}."
    )


def _score_scaled_matrix(
    bundle: ModelBundle,
    X_raw: np.ndarray,
    X_scaled: np.ndarray,
    metadata: list[dict[str, Any]],
    labels: list[str] | None,
    threshold: float,
) -> list[dict[str, Any]]:
    sequences = build_sequences(X_scaled, window_size=bundle.window_size)

    # Single pure-NumPy LSTM inference
    class_probs = bundle.model.predict(sequences)

    feature_names = bundle.feature_columns
    class_names = bundle.class_names

    # Anomaly score directly from LSTM softmax output: 1.0 - P(BENIGN)
    benign_idx = class_names.index("BENIGN") if "BENIGN" in class_names else None
    if benign_idx is not None and benign_idx < class_probs.shape[1]:
        anomaly_scores = np.clip(1.0 - class_probs[:, benign_idx], 0.0, 1.0)
    else:
        anomaly_scores = np.clip(1.0 - np.max(class_probs, axis=1), 0.0, 1.0)

    # Per-feature deviation against training-split BENIGN baseline for explainability
    last_step_in = sequences[:, -1, :]
    mean_list = bundle.benign_mean
    std_list = bundle.benign_std
    if mean_list is not None and std_list is not None:
        baseline = np.asarray(mean_list, dtype=np.float32)
        spread = np.asarray(std_list, dtype=np.float32)
        last_step_err = np.square(last_step_in - baseline)
        rank_metric = np.square((last_step_in - baseline) / spread)
    else:
        baseline = np.zeros(last_step_in.shape[1], dtype=np.float32)
        last_step_err = np.square(last_step_in)
        rank_metric = last_step_err

    now_ts = datetime.now(timezone.utc).strftime("%H:%M:%S")

    results: list[dict[str, Any]] = []
    for idx in range(len(X_scaled)):
        probs_row = class_probs[idx]
        order = np.argsort(probs_row)[::-1]
        pred_idx = int(order[0])
        predicted_class = class_names[pred_idx] if pred_idx < len(class_names) else str(pred_idx)
        confidence = float(probs_row[pred_idx])
        score = float(anomaly_scores[idx])
        is_anomaly = score >= threshold or predicted_class != "BENIGN"
        severity = _severity_from_score(score, threshold)

        feat_order = np.argsort(rank_metric[idx])[::-1][:8]
        feature_contributions = [
            {
                "feature": feature_names[fi],
                "rawValue": round(float(X_raw[idx, fi]), 4),
                "normalizedValue": round(float(last_step_in[idx, fi]), 4),
                "baselineValue": round(float(baseline[fi]), 4),
                "error": round(float(last_step_err[idx, fi]), 6),
            }
            for fi in feat_order
        ]

        top_probs = [
            {
                "label": class_names[int(ci)],
                "probability": round(float(probs_row[int(ci)]), 4),
            }
            for ci in order[:5]
        ]

        meta = metadata[idx]
        explanation = _build_explanation(
            predicted_class, score, threshold, feature_contributions
        )

        results.append(
            {
                "id": meta.get("id", f"FLW-{idx + 1:04d}"),
                "index": idx + 1,
                "timestamp": meta.get("timestamp") or now_ts,
                "srcIp": meta.get("srcIp", "0.0.0.0"),
                "dstIp": meta.get("dstIp", "0.0.0.0"),
                "destinationPort": int(meta.get("destinationPort", 0)),
                "protocol": meta.get("protocol", "TCP"),
                "groundTruth": labels[idx] if labels is not None else None,
                "predictedClass": predicted_class,
                "anomalyScore": round(score, 4),
                "confidence": round(confidence, 4),
                "classProbabilities": top_probs,
                "isAnomalyPredicted": bool(is_anomaly),
                "severity": severity,
                "explanation": explanation,
                "featureContributions": feature_contributions,
                "source": "flask-lstm",
            }
        )

    return results


def predict_single_flow(
    bundle: ModelBundle,
    log_vec: np.ndarray,
    meta: dict[str, Any],
    threshold: float | None = None,
) -> dict[str, Any]:
    if not bundle.loaded:
        raise ModelNotReadyError(bundle.error or "Trained LSTM model is not loaded.")
    active_threshold = threshold if threshold is not None else bundle.optimal_threshold
    scaled = np.clip(bundle.scaler.transform(log_vec), 0.0, 1.0)
    raw_approx = np.expm1(log_vec)
    scored = _score_scaled_matrix(
        bundle=bundle,
        X_raw=raw_approx,
        X_scaled=scaled,
        metadata=[meta],
        labels=None,
        threshold=active_threshold,
    )
    return scored[0]


def predict_batch(
    bundle: ModelBundle,
    cleaned: CleanedBatch,
    threshold: float | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if not bundle.loaded:
        raise ModelNotReadyError(bundle.error or "Trained LSTM model is not loaded.")
    active_threshold = threshold if threshold is not None else bundle.optimal_threshold
    scaled = np.clip(bundle.scaler.transform(cleaned.matrix_log), 0.0, 1.0)
    results = _score_scaled_matrix(
        bundle=bundle,
        X_raw=cleaned.matrix_raw,
        X_scaled=scaled,
        metadata=cleaned.metadata,
        labels=cleaned.labels,
        threshold=active_threshold,
    )

    flagged_count = sum(1 for r in results if r["isAnomalyPredicted"])
    class_counts: dict[str, int] = {}
    for r in results:
        cls = r["predictedClass"]
        class_counts[cls] = class_counts.get(cls, 0) + 1

    batch_summary = {
        **cleaned.summary,
        "threshold": active_threshold,
        "flaggedAnomalies": flagged_count,
        "benignFlows": len(results) - flagged_count,
        "classCounts": class_counts,
        "modelName": bundle.metadata.get("model", "VYRO LSTM Classifier"),
    }
    return results, batch_summary
