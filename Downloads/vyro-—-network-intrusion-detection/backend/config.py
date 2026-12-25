"""Environment-driven configuration for the VYRO Flask web application."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent


class Config:
    """Application settings loaded from environment variables with safe defaults."""

    HOST: str = os.environ.get("FLASK_HOST", "127.0.0.1")
    PORT: int = int(os.environ.get("FLASK_PORT", "5000"))
    DEBUG: bool = os.environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    # Generated at runtime when FLASK_SECRET_KEY is not provided
    SECRET_KEY: str = os.environ.get("FLASK_SECRET_KEY", "")

    MODEL_DIR: Path = Path(
        os.environ.get("VYRO_MODEL_DIR", str(PROJECT_ROOT / "ml" / "saved_models"))
    ).resolve()
    DATASET_DIR: Path = Path(
        os.environ.get("VYRO_DATASET_DIR", str(PROJECT_ROOT / "dataset"))
    ).resolve()
    HISTORY_FILE_PATH: Path = Path(
        os.environ.get("VYRO_HISTORY_FILE", str(BASE_DIR / "data" / "history.json"))
    ).resolve()

    MAX_UPLOAD_MB: int = int(os.environ.get("MAX_UPLOAD_MB", "50"))
    MAX_CONTENT_LENGTH: int = MAX_UPLOAD_MB * 1024 * 1024
    MAX_BATCH_ROWS: int = int(os.environ.get("MAX_BATCH_ROWS", "5000"))
    DEFAULT_WINDOW_SIZE: int = int(os.environ.get("LSTM_WINDOW_SIZE", "5"))
    DEFAULT_ANOMALY_THRESHOLD: float = float(
        os.environ.get("ANOMALY_THRESHOLD", "0.45")
    )
    LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO").upper()
