"""JSON-file-backed prediction & alert history service (no SQLite)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HistoryService:
    """Thread-safe local JSON file store for VYRO predictions and suspicious flow alerts."""

    def __init__(self, store_path: Path) -> None:
        self.store_path = store_path.resolve()
        self._lock = threading.Lock()
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        with self._lock:
            if not self.store_path.exists():
                self._write_state_unlocked({"next_id": 1, "records": []})

    def _read_state_unlocked(self) -> dict[str, Any]:
        if not self.store_path.exists():
            return {"next_id": 1, "records": []}
        try:
            raw = self.store_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if isinstance(data, dict) and isinstance(data.get("records"), list):
                return {
                    "next_id": int(data.get("next_id", len(data["records"]) + 1)),
                    "records": data["records"],
                }
        except (OSError, json.JSONDecodeError, ValueError):
            pass
        return {"next_id": 1, "records": []}

    def _write_state_unlocked(self, state: dict[str, Any]) -> None:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.store_path.parent),
            prefix=".history_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.store_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def health_check(self) -> bool:
        with self._lock:
            try:
                _ = self._read_state_unlocked()
                return self.store_path.parent.exists()
            except OSError:
                return False

    def record_batch(self, records: list[dict[str, Any]], source: str) -> int:
        if not records:
            return 0
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            state = self._read_state_unlocked()
            next_id = int(state["next_id"])
            stored = list(state["records"])

            for r in records:
                stored.append(
                    {
                        "id": next_id,
                        "createdAt": now_iso,
                        "flowId": str(r.get("id", "FLW")),
                        "srcIp": str(r.get("srcIp", "0.0.0.0")),
                        "dstIp": str(r.get("dstIp", "0.0.0.0")),
                        "destinationPort": int(r.get("destinationPort", 0)),
                        "protocol": str(r.get("protocol", "TCP")),
                        "groundTruth": r.get("groundTruth"),
                        "predictedClass": str(r.get("predictedClass", "BENIGN")),
                        "anomalyScore": round(float(r.get("anomalyScore", 0.0)), 4),
                        "confidence": round(float(r.get("confidence", 0.0)), 4),
                        "severity": str(r.get("severity", "Benign")),
                        "isAnomaly": bool(r.get("isAnomalyPredicted")),
                        "alertAcknowledged": False,
                        "acknowledgedAt": None,
                        "source": source,
                        "explanation": str(r.get("explanation", "")),
                        "topFeatures": list(r.get("featureContributions", []))[:5],
                    }
                )
                next_id += 1

            # Keep latest 5,000 records to prevent unbounded JSON growth
            if len(stored) > 5000:
                stored = stored[-5000:]

            state["next_id"] = next_id
            state["records"] = stored
            self._write_state_unlocked(state)
        return len(records)

    def list_history(
        self,
        limit: int = 100,
        offset: int = 0,
        anomalies_only: bool = False,
        alert_status: str = "all",
    ) -> dict[str, Any]:
        safe_limit = max(1, min(limit, 500))
        safe_offset = max(0, offset)

        with self._lock:
            state = self._read_state_unlocked()
            all_records = list(state["records"])

        open_alerts = sum(
            1
            for r in all_records
            if bool(r.get("isAnomaly")) and not bool(r.get("alertAcknowledged"))
        )

        filtered = []
        for r in reversed(all_records):
            is_anom = bool(r.get("isAnomaly"))
            is_ack = bool(r.get("alertAcknowledged"))
            if anomalies_only and not is_anom:
                continue
            if alert_status == "open" and not (is_anom and not is_ack):
                continue
            if alert_status == "acknowledged" and not (is_anom and is_ack):
                continue
            filtered.append(r)

        total = len(filtered)
        page_items = filtered[safe_offset : safe_offset + safe_limit]

        return {
            "items": page_items,
            "total": total,
            "openAlerts": open_alerts,
            "limit": safe_limit,
            "offset": safe_offset,
        }

    def acknowledge_alert(self, record_id: int, acknowledged: bool = True) -> dict[str, Any] | None:
        ack_ts = datetime.now(timezone.utc).isoformat() if acknowledged else None
        with self._lock:
            state = self._read_state_unlocked()
            target = None
            for r in state["records"]:
                if int(r.get("id", -1)) == record_id:
                    r["alertAcknowledged"] = bool(acknowledged)
                    r["acknowledgedAt"] = ack_ts
                    target = r
                    break
            if target is None:
                return None
            self._write_state_unlocked(state)

        return {
            "id": int(target["id"]),
            "alertAcknowledged": bool(target["alertAcknowledged"]),
            "acknowledgedAt": target["acknowledgedAt"],
        }

    def clear_history(self) -> int:
        with self._lock:
            state = self._read_state_unlocked()
            removed = len(state["records"])
            self._write_state_unlocked({"next_id": 1, "records": []})
            return removed
