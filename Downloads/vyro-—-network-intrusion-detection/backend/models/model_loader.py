"""Lazy, honest pure-NumPy LSTM artifact loader for VYRO.

Never fabricates predictions or claims a model is loaded when trained artifacts
are missing from ml/saved_models/.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class ModelBundle:
    model_dir: Path
    loaded: bool = False
    error: str | None = None
    model: Any = None
    scaler: Any = None
    label_encoder: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)
    evaluation_metrics: dict[str, Any] | None = None
    missing_artifacts: list[str] = field(default_factory=list)

    @property
    def feature_columns(self) -> list[str]:
        cols = self.metadata.get("feature_columns")
        if isinstance(cols, list) and len(cols) > 0:
            return [str(c) for c in cols]
        return []

    @property
    def window_size(self) -> int:
        return int(self.metadata.get("window_size", 5))

    @property
    def optimal_threshold(self) -> float:
        return float(self.metadata.get("optimal_threshold", 0.45))

    @property
    def benign_mean(self) -> list[float] | None:
        vals = self.metadata.get("benign_mean")
        if isinstance(vals, list) and len(vals) == len(self.feature_columns) and len(vals) > 0:
            return [float(v) for v in vals]
        return None

    @property
    def benign_std(self) -> list[float] | None:
        vals = self.metadata.get("benign_std")
        if isinstance(vals, list) and len(vals) == len(self.feature_columns) and len(vals) > 0:
            return [max(float(v), 1e-4) for v in vals]
        return None

    @property
    def class_names(self) -> list[str]:
        names = self.metadata.get("classes")
        if isinstance(names, list) and len(names) > 0:
            return [str(n) for n in names]
        if self.label_encoder is not None:
            return [str(c) for c in self.label_encoder.classes_.tolist()]
        return []

    def status_dict(self) -> dict[str, Any]:
        return {
            "model_loaded": self.loaded,
            "model_dir": str(self.model_dir),
            "missing_artifacts": self.missing_artifacts,
            "error": self.error,
            "model_name": self.metadata.get("model", None),
            "window_size": self.window_size if self.loaded else None,
            "feature_count": len(self.feature_columns) if self.loaded else None,
            "classes": self.class_names if self.loaded else [],
            "optimal_threshold": self.optimal_threshold if self.loaded else None,
            "trained_at": self.metadata.get("trained_at", None),
            "metrics_available": self.evaluation_metrics is not None,
        }


REQUIRED_FILES = {
    "model": "vyro_lstm_model.npz",
    "scaler": "minmax_scaler.pkl",
    "label_encoder": "label_encoder.pkl",
    "metadata": "model_metadata.json",
}


def load_model_bundle(model_dir: Path) -> ModelBundle:
    """Attempt to load the trained pure-NumPy LSTM model, scaler, encoder, and metadata."""
    resolved_dir = model_dir.resolve()
    bundle = ModelBundle(model_dir=resolved_dir)

    if not resolved_dir.exists():
        bundle.missing_artifacts = list(REQUIRED_FILES.values())
        bundle.error = (
            f"Model directory does not exist: {resolved_dir}. "
            "Run 'python ml/training/train_lstm.py' after placing CICIDS2017 CSVs in dataset/."
        )
        return bundle

    # Load evaluation_metrics.json independently if present
    metrics_path = resolved_dir / "evaluation_metrics.json"
    if metrics_path.is_file():
        try:
            with metrics_path.open("r", encoding="utf-8") as fh:
                bundle.evaluation_metrics = json.load(fh)
        except Exception as exc:
            logger.warning("Failed to parse evaluation_metrics.json: %s", exc)

    missing = [
        filename
        for filename in REQUIRED_FILES.values()
        if not (resolved_dir / filename).is_file()
    ]
    if missing:
        bundle.missing_artifacts = missing
        bundle.error = (
            "Trained LSTM artifacts not found yet. Missing: "
            + ", ".join(missing)
            + ". Run 'python ml/training/train_lstm.py' to train and save real artifacts."
        )
        return bundle

    try:
        import joblib  # type: ignore
        from ml.lstm_numpy import VyroNumpyLSTM
    except ImportError as exc:
        bundle.error = (
            f"Missing ML runtime dependency ({exc}). "
            "Install requirements with: pip install -r backend/requirements.txt"
        )
        return bundle

    try:
        with (resolved_dir / REQUIRED_FILES["metadata"]).open("r", encoding="utf-8") as fh:
            bundle.metadata = json.load(fh)
        bundle.scaler = joblib.load(resolved_dir / REQUIRED_FILES["scaler"])
        bundle.label_encoder = joblib.load(resolved_dir / REQUIRED_FILES["label_encoder"])
        bundle.model = VyroNumpyLSTM.load(resolved_dir / REQUIRED_FILES["model"])
        bundle.loaded = True
        bundle.error = None
        logger.info("Loaded VYRO trained NumPy LSTM model from %s", resolved_dir)
    except Exception as exc:
        bundle.loaded = False
        bundle.error = f"Failed to load saved model artifacts: {exc}"
        logger.exception("Error loading model bundle from %s", resolved_dir)

    return bundle
