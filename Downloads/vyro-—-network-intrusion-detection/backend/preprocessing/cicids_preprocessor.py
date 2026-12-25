"""Shared CICIDS2017 preprocessing utilities for both training and Flask inference.

Guarantees identical header normalization, Inf/NaN handling, deduplication,
log1p compression, MinMax scaling, and sliding-window framing (N, T, F).
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

DEFAULT_FEATURE_COLUMNS: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Total",
    "SYN Flag Count",
    "ACK Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "FIN Flag Count",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Active Mean",
    "Idle Mean",
]

# Lowercased alias lookup so CICFlowMeter short/long header variants match cleanly
COLUMN_ALIASES: dict[str, list[str]] = {
    "Destination Port": ["destination port", "dst port"],
    "Flow Duration": ["flow duration"],
    "Total Fwd Packets": ["total fwd packets", "tot fwd pkts"],
    "Total Backward Packets": ["total backward packets", "tot bwd pkts"],
    "Total Length of Fwd Packets": ["total length of fwd packets", "totlen fwd pkts"],
    "Total Length of Bwd Packets": ["total length of bwd packets", "totlen bwd pkts"],
    "Fwd Packet Length Max": ["fwd packet length max", "fwd pkt len max"],
    "Fwd Packet Length Mean": ["fwd packet length mean", "fwd pkt len mean"],
    "Bwd Packet Length Max": ["bwd packet length max", "bwd pkt len max"],
    "Flow Bytes/s": ["flow bytes/s", "flow byts/s"],
    "Flow Packets/s": ["flow packets/s", "flow pkts/s"],
    "Flow IAT Mean": ["flow iat mean"],
    "Flow IAT Std": ["flow iat std"],
    "Fwd IAT Total": ["fwd iat total", "fwd iat tot"],
    "SYN Flag Count": ["syn flag count", "syn flag cnt"],
    "ACK Flag Count": ["ack flag count", "ack flag cnt"],
    "RST Flag Count": ["rst flag count", "rst flag cnt"],
    "PSH Flag Count": ["psh flag count", "psh flag cnt"],
    "FIN Flag Count": ["fin flag count", "fin flag cnt"],
    "Init_Win_bytes_forward": ["init_win_bytes_forward", "init fwd win byts"],
    "Init_Win_bytes_backward": ["init_win_bytes_backward", "init bwd win byts"],
    "Active Mean": ["active mean"],
    "Idle Mean": ["idle mean"],
}

META_COLUMNS = ["Flow ID", "Source IP", "Destination IP", "Protocol", "Timestamp"]


class PreprocessingError(ValueError):
    """Raised when uploaded CSV data or JSON payloads fail validation."""


@dataclass
class CleanedBatch:
    matrix_raw: np.ndarray
    matrix_log: np.ndarray
    feature_columns: list[str]
    labels: list[str] | None
    metadata: list[dict[str, Any]]
    summary: dict[str, Any]


def normalize_column_name(col: str) -> str:
    """Strip UTF-8 BOM, surrounding whitespace, and normalize internal spacing."""
    return " ".join(str(col).lstrip("\ufeff").strip().split())


def normalize_label(raw: Any) -> str:
    """Normalize CICIDS2017 label encoding quirks (e.g. en-dash in Web Attack labels)."""
    text = str(raw).strip().replace("\u2013", "-").replace("\u2014", "-")
    return " ".join(text.split()) if text else "BENIGN"


def resolve_column_mapping(
    df_columns: list[str], required_features: list[str]
) -> dict[str, str]:
    """Map expected canonical feature names to matching columns present in df."""
    lower_to_actual = {normalize_column_name(c).lower(): c for c in df_columns}
    mapping: dict[str, str] = {}
    for canonical in required_features:
        c_low = canonical.lower()
        if c_low in lower_to_actual:
            mapping[canonical] = lower_to_actual[c_low]
            continue
        aliases = COLUMN_ALIASES.get(canonical, [])
        for alias in aliases:
            if alias in lower_to_actual:
                mapping[canonical] = lower_to_actual[alias]
                break
    return mapping


def parse_and_clean_csv(
    csv_bytes: bytes,
    required_features: list[str],
    max_rows: int = 5000,
) -> CleanedBatch:
    """Parse raw CSV bytes into a validated, sanitized numeric feature matrix."""
    try:
        text = csv_bytes.decode("utf-8-sig", errors="replace")
    except Exception as exc:
        raise PreprocessingError(f"Could not decode CSV file as UTF-8: {exc}") from exc

    if not text.strip():
        raise PreprocessingError("Uploaded CSV file is empty.")

    try:
        df = pd.read_csv(io.StringIO(text), low_memory=False)
    except Exception as exc:
        raise PreprocessingError(f"Invalid CSV structure: {exc}") from exc

    if df.empty:
        raise PreprocessingError("CSV file contains headers but no data rows.")

    original_cols = list(df.columns)
    trimmed_header_spaces = sum(
        1 for c in original_cols if str(c) != normalize_column_name(str(c))
    )
    df.columns = [normalize_column_name(str(c)) for c in original_cols]
    total_rows_read = int(len(df))

    truncated = False
    if total_rows_read > max_rows:
        df = df.iloc[:max_rows].copy()
        truncated = True

    col_mapping = resolve_column_mapping(list(df.columns), required_features)
    missing_features = [f for f in required_features if f not in col_mapping]

    if len(col_mapping) == 0:
        raise PreprocessingError(
            "Incompatible dataset: none of the required CICIDS2017 feature columns were found."
        )
    if missing_features:
        preview_missing = ", ".join(missing_features[:8])
        suffix = f" (+{len(missing_features) - 8} more)" if len(missing_features) > 8 else ""
        raise PreprocessingError(
            f"Incompatible dataset: missing {len(missing_features)} required feature column(s): {preview_missing}{suffix}."
        )

    # Extract ordered feature DataFrame strictly preserving training column order
    feat_df = pd.DataFrame(index=df.index)
    sanitized_inf = 0
    for canonical in required_features:
        src_col = col_mapping[canonical]
        series = pd.to_numeric(df[src_col], errors="coerce")
        inf_mask = np.isinf(series.to_numpy(dtype=np.float64, na_value=0.0))
        sanitized_inf += int(inf_mask.sum())
        series = series.replace([np.inf, -np.inf], np.nan)
        feat_df[canonical] = series

    # Capture optional labels and metadata aligned to rows
    label_col = next(
        (c for c in df.columns if c.lower() in ("label", "attack", "class")), None
    )
    labels_series = (
        df[label_col].apply(normalize_label) if label_col is not None else None
    )

    # Drop rows with NaN / invalid numeric feature entries
    valid_mask = ~feat_df.isna().any(axis=1)
    dropped_na_rows = int((~valid_mask).sum())
    feat_df = feat_df.loc[valid_mask].copy()
    df_valid = df.loc[valid_mask].copy()
    if labels_series is not None:
        labels_series = labels_series.loc[valid_mask]

    if feat_df.empty:
        raise PreprocessingError(
            "All rows contained missing or invalid numeric values after sanitization."
        )

    # Deduplicate identical feature vectors
    dup_mask = feat_df.duplicated(keep="first")
    duplicates_removed = int(dup_mask.sum())
    feat_df = feat_df.loc[~dup_mask].copy()
    df_valid = df_valid.loc[~dup_mask].copy()
    if labels_series is not None:
        labels_series = labels_series.loc[~dup_mask]

    # Clamp negative CICFlowMeter anomalies to 0 and apply log1p stabilization
    matrix_raw = feat_df.to_numpy(dtype=np.float32)
    matrix_raw_pos = np.clip(matrix_raw, 0.0, None)
    matrix_log = np.log1p(matrix_raw_pos)

    metadata: list[dict[str, Any]] = []
    lower_cols = {c.lower(): c for c in df_valid.columns}
    for row_idx in range(len(df_valid)):
        row = df_valid.iloc[row_idx]
        proto_raw = str(row[lower_cols["protocol"]]).strip() if "protocol" in lower_cols else "6"
        protocol = (
            "UDP"
            if proto_raw in ("17", "UDP", "udp")
            else "ICMP"
            if proto_raw in ("1", "ICMP", "icmp")
            else "TCP"
        )
        metadata.append(
            {
                "id": f"FLW-{row_idx + 1:04d}",
                "timestamp": str(row[lower_cols["timestamp"]]).strip()
                if "timestamp" in lower_cols
                else "",
                "srcIp": str(row[lower_cols["source ip"]]).strip()
                if "source ip" in lower_cols
                else "0.0.0.0",
                "dstIp": str(row[lower_cols["destination ip"]]).strip()
                if "destination ip" in lower_cols
                else "0.0.0.0",
                "protocol": protocol,
                "destinationPort": int(max(0, feat_df.iloc[row_idx]["Destination Port"]))
                if "Destination Port" in feat_df.columns
                else 0,
            }
        )

    constant_cols = int((feat_df.std(numeric_only=True) == 0).sum())

    summary: dict[str, Any] = {
        "totalRowsRead": total_rows_read,
        "validRowsKept": int(len(feat_df)),
        "droppedNaRows": dropped_na_rows,
        "duplicatesRemoved": duplicates_removed,
        "sanitizedInfValues": sanitized_inf,
        "trimmedHeaderSpaces": trimmed_header_spaces,
        "constantColumnsDetected": constant_cols,
        "featureCount": len(required_features),
        "truncated": truncated,
        "hasLabels": labels_series is not None,
    }

    return CleanedBatch(
        matrix_raw=matrix_raw_pos,
        matrix_log=matrix_log,
        feature_columns=required_features,
        labels=labels_series.tolist() if labels_series is not None else None,
        metadata=metadata,
        summary=summary,
    )


def validate_single_flow_payload(
    payload: dict[str, Any], required_features: list[str]
) -> tuple[np.ndarray, dict[str, Any]]:
    """Validate and extract a single JSON flow record into a log1p feature vector."""
    if not isinstance(payload, dict):
        raise PreprocessingError("Request body must be a JSON object.")

    features_obj = payload.get("features", payload)
    if not isinstance(features_obj, dict):
        raise PreprocessingError("'features' field must be a JSON object.")

    lower_map = {normalize_column_name(str(k)).lower(): v for k, v in features_obj.items()}
    values: list[float] = []
    missing: list[str] = []

    for canonical in required_features:
        val = None
        if canonical.lower() in lower_map:
            val = lower_map[canonical.lower()]
        else:
            for alias in COLUMN_ALIASES.get(canonical, []):
                if alias in lower_map:
                    val = lower_map[alias]
                    break
        if val is None:
            missing.append(canonical)
            continue
        try:
            num = float(val)
        except (TypeError, ValueError) as exc:
            raise PreprocessingError(
                f"Feature '{canonical}' must be a valid finite number."
            ) from exc
        if not np.isfinite(num):
            raise PreprocessingError(
                f"Feature '{canonical}' cannot be NaN or Infinity."
            )
        if num < 0:
            num = 0.0
        values.append(num)

    if missing:
        raise PreprocessingError(
            f"Missing required feature(s): {', '.join(missing[:10])}"
        )

    raw_vec = np.asarray([values], dtype=np.float32)
    log_vec = np.log1p(raw_vec)

    meta = {
        "srcIp": str(payload.get("srcIp", "192.168.10.10"))[:64],
        "dstIp": str(payload.get("dstIp", "172.16.0.10"))[:64],
        "protocol": str(payload.get("protocol", "TCP")).upper()
        if str(payload.get("protocol", "TCP")).upper() in ("TCP", "UDP", "ICMP")
        else "TCP",
        "destinationPort": int(raw_vec[0][0]) if required_features and required_features[0] == "Destination Port" else int(payload.get("destinationPort", 0) or 0),
    }
    return log_vec, meta


def build_sequences(
    X_scaled: np.ndarray, window_size: int = 5
) -> np.ndarray:
    """Frame scaled flow matrix (N, F) into overlapping temporal windows (N, T, F).

    Edge-pads the initial (window_size - 1) rows with the first flow so every
    input row receives a corresponding sequence prediction.
    """
    if X_scaled.ndim != 2 or len(X_scaled) == 0:
        raise PreprocessingError("Input matrix must be a non-empty 2D array.")
    if window_size < 1:
        raise PreprocessingError("window_size must be at least 1.")

    n_rows, _ = X_scaled.shape
    padded = np.vstack([np.repeat(X_scaled[:1], window_size - 1, axis=0), X_scaled])
    windows = np.stack(
        [padded[i : i + window_size] for i in range(n_rows)],
        axis=0,
    ).astype(np.float32)
    return windows
