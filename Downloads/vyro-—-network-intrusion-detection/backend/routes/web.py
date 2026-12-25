"""Server-side Flask page & form routing blueprint for VYRO NIDS.

Uses standard Flask HTML routing (pure Python HTML5 + HTML <form> POST + redirect)
with zero Jinja2 templates, zero SQLite, zero TensorFlow/Keras, and zero JSON REST /api/* endpoints.
"""

from __future__ import annotations

import csv
import hmac
import io
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    request,
    send_file,
    session,
    url_for,
)

from backend.preprocessing.cicids_preprocessor import (
    DEFAULT_FEATURE_COLUMNS,
    PreprocessingError,
    parse_and_clean_csv,
    validate_single_flow_payload,
)
from backend.services.prediction_service import (
    ModelNotReadyError,
    predict_batch,
    predict_single_flow,
)
from backend.services.pdf_report_service import (
    generate_executive_pdf_bytes,
    generate_metrics_csv,
    generate_metrics_json,
)
from backend.services.word_report_service import generate_executive_docx_bytes
from backend.views.html_views import (
    render_dataset_html,
    render_evaluation_html,
    render_history_html,
    render_overview_html,
    render_reports_html,
    render_status_html,
    render_traffic_html,
)

logger = logging.getLogger(__name__)
web_bp = Blueprint("web", __name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
MITIGATION_GUIDE: dict[str, dict[str, Any]] = {
    "BENIGN": {
        "summary": "Traffic pattern aligns with baseline enterprise HTTP, HTTPS, and DNS flow distributions.",
        "actions": ["No containment required.", "Continue passive rolling-window monitoring."],
    },
    "DDoS": {
        "summary": "High-volume packet rate burst with asymmetric forward-to-backward ratios and small payloads.",
        "actions": [
            "Enable SYN cookies and upstream rate limiting on ingress interfaces.",
            "Null-route or BGP-blackhole high-confidence flooding prefixes.",
            "Verify connection timeout thresholds at edge proxies.",
        ],
    },
    "DoS Hulk": {
        "summary": "Sustained HTTP flood generating varied request headers to exhaust web server workers.",
        "actions": [
            "Apply per-IP HTTP request rate limiting at the load balancer.",
            "Inspect web server worker pool saturation and keep-alive limits.",
        ],
    },
    "DoS GoldenEye": {
        "summary": "Low-rate HTTP keep-alive exhaustion targeting socket retention.",
        "actions": [
            "Lower KeepAliveTimeout and MaxKeepAliveRequests on edge proxies.",
            "Drop idle persistent connections exceeding timeout thresholds.",
        ],
    },
    "DoS slowloris": {
        "summary": "Long-duration, low-byte partial HTTP header trickle holding threads open.",
        "actions": [
            "Enforce strict header read timeouts on the reverse proxy.",
            "Limit concurrent connections per source IP.",
        ],
    },
    "PortScan": {
        "summary": "Sequential SYN/RST probing across broad destination ports with short inter-arrival times.",
        "actions": [
            "Quarantine or block the scanning source IP at the perimeter.",
            "Audit exposed ports and close unnecessary listeners.",
        ],
    },
    "FTP-Patator": {
        "summary": "Automated credential brute-force sequence targeting TCP port 21.",
        "actions": [
            "Enable fail2ban or exponential backoff on FTP login failures.",
            "Migrate transfers to key-authenticated SFTP.",
        ],
    },
    "SSH-Patator": {
        "summary": "Repeated dictionary login attempts against TCP port 22.",
        "actions": [
            "Disable password authentication and enforce Ed25519 SSH keys.",
            "Restrict SSH ingress behind VPN or bastion hosts.",
        ],
    },
    "Bot": {
        "summary": "Periodic low-jitter C2 beaconing pattern on non-standard ports.",
        "actions": [
            "Isolate the source host for forensic process triage.",
            "Block egress traffic to the destination C2 IP and audit DNS logs.",
        ],
    },
    "Web Attack - Brute Force": {
        "summary": "Repeated HTTP POST login bursts with elevated PSH flags.",
        "actions": [
            "Enforce account lockout, MFA, and rate limits on auth endpoints.",
            "Review application auth logs for compromised accounts.",
        ],
    },
    "Web Attack - XSS": {
        "summary": "Abnormal HTTP request/response payload ratios indicative of script injection.",
        "actions": [
            "Enforce strict Content-Security-Policy headers.",
            "Context-encode all user-supplied output in templates.",
        ],
    },
    "Web Attack - Sql Injection": {
        "summary": "Oversized HTTP query payloads paired with elevated server responses.",
        "actions": [
            "Verify parameterized SQL queries across all backend endpoints.",
            "Audit database logs for anomalous schema enumeration.",
        ],
    },
    "Infiltration": {
        "summary": "Extended-duration lateral or exfiltration session exceeding normal byte baselines.",
        "actions": [
            "Capture full packet telemetry and sever the active session.",
            "Rotate privileged credentials and inspect persistence mechanisms.",
        ],
    },
    "Heartbleed": {
        "summary": "Severe asymmetric TLS memory leak response exceeding record boundaries.",
        "actions": [
            "Patch OpenSSL immediately and revoke TLS private keys.",
            "Re-issue certificates and rotate session secrets.",
        ],
    },
}

SAFE_NEXT_PATHS = {
    "/",
    "/overview",
    "/traffic",
    "/evaluation",
    "/history",
    "/reports",
    "/dataset",
    "/notebook",
    "/status",
}


def _verify_csrf() -> None:
    expected = session.get("csrf_token", "")
    provided = request.form.get("csrf_token", "")
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        abort(400, description="Invalid or missing form security token. Please refresh and try again.")


def _safe_next_url(raw_next: str | None, default: str = "/overview") -> str:
    if not raw_next:
        return default
    parsed = urlparse(raw_next)
    if parsed.scheme or parsed.netloc:
        return default
    if parsed.path in SAFE_NEXT_PATHS:
        return parsed.path + (f"?{parsed.query}" if parsed.query else "")
    return default


def _get_threshold() -> float:
    bundle = current_app.config["MODEL_BUNDLE"]
    fallback = (
        float(bundle.optimal_threshold)
        if bundle.loaded and bundle.optimal_threshold
        else float(current_app.config["DEFAULT_ANOMALY_THRESHOLD"])
    )
    raw = session.get("threshold", fallback)
    try:
        val = float(raw)
        return round(max(0.15, min(0.85, val)), 2)
    except (TypeError, ValueError):
        return round(max(0.15, min(0.85, fallback)), 2)


def _severity_from_score(score: float, threshold: float) -> str:
    if score < threshold * 0.72:
        return "Benign"
    if score < threshold:
        return "Low"
    if score < threshold + 0.22:
        return "Elevated"
    return "Critical"


def _get_active_flows(threshold: float) -> list[dict[str, Any]]:
    """Return active flows from latest batch upload or JSON history store."""
    last_batch = current_app.config.get("LAST_BATCH_RESULTS")
    if isinstance(last_batch, list) and last_batch:
        rows = []
        for f in last_batch:
            score = float(f.get("anomalyScore", 0.0))
            rows.append(
                {
                    **f,
                    "isAnomalyPredicted": score >= threshold or f.get("predictedClass", "BENIGN") != "BENIGN",
                    "severity": _severity_from_score(score, threshold),
                }
            )
        return rows

    history_service = current_app.config["HISTORY_SERVICE"]
    stored = history_service.list_history(limit=250, offset=0, alert_status="all")["items"]
    rows = []
    for idx, item in enumerate(reversed(stored)):
        score = float(item.get("anomalyScore", 0.0))
        rows.append(
            {
                "id": item.get("flowId", f"DB-{item['id']}"),
                "index": idx + 1,
                "timestamp": str(item.get("createdAt", ""))[11:19] or str(item.get("createdAt", "")),
                "srcIp": item.get("srcIp", "0.0.0.0"),
                "dstIp": item.get("dstIp", "0.0.0.0"),
                "destinationPort": int(item.get("destinationPort", 0)),
                "protocol": item.get("protocol", "TCP"),
                "groundTruth": item.get("groundTruth") or "—",
                "predictedClass": item.get("predictedClass", "BENIGN"),
                "anomalyScore": score,
                "confidence": float(item.get("confidence", 0.0)),
                "isAnomalyPredicted": bool(item.get("isAnomaly")) or score >= threshold,
                "severity": _severity_from_score(score, threshold),
                "explanation": item.get("explanation", ""),
                "featureContributions": item.get("topFeatures", []),
                "classProbabilities": [],
            }
        )
    return rows


def _build_frequency_buckets(flows: list[dict[str, Any]], threshold: float) -> list[dict[str, Any]]:
    if not flows:
        return []
    target_buckets = min(20, max(6, (len(flows) + 5) // 6))
    bucket_size = max(1, (len(flows) + target_buckets - 1) // target_buckets)
    buckets = []
    for i in range(0, len(flows), bucket_size):
        chunk = flows[i : i + bucket_size]
        anomalies = sum(1 for f in chunk if float(f.get("anomalyScore", 0.0)) >= threshold)
        first_ts = chunk[0].get("timestamp") or f"#{i + 1}"
        last_ts = chunk[-1].get("timestamp") or f"#{i + len(chunk)}"
        buckets.append(
            {
                "label": first_ts,
                "range": first_ts if first_ts == last_ts else f"{first_ts} – {last_ts}",
                "anomalies": anomalies,
                "total": len(chunk),
            }
        )
    return buckets


def _build_class_counts(flows: list[dict[str, Any]], key: str = "predictedClass") -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for f in flows:
        label = str(f.get(key) or "BENIGN")
        counts[label] = counts.get(label, 0) + 1
    total = max(1, len(flows))
    return sorted(
        [
            {"label": label, "count": count, "percentage": round((count / total) * 100.0, 1)}
            for label, count in counts.items()
        ],
        key=lambda x: x["count"],
        reverse=True,
    )


def _filter_traffic_flows(
    flows: list[dict[str, Any]],
    q: str,
    sev: str,
    cls_filter: str,
    flagged_only: bool,
    sort_key: str,
    sort_dir: str,
) -> list[dict[str, Any]]:
    q_low = q.strip().lower()
    filtered = []
    for f in flows:
        if sev != "All" and f.get("severity") != sev:
            continue
        if cls_filter != "All" and f.get("predictedClass") != cls_filter:
            continue
        if flagged_only and not f.get("isAnomalyPredicted"):
            continue
        if q_low:
            hay = " ".join(
                str(x)
                for x in [
                    f.get("id", ""),
                    f.get("srcIp", ""),
                    f.get("dstIp", ""),
                    f.get("destinationPort", ""),
                    f.get("predictedClass", ""),
                    f.get("groundTruth", ""),
                    f.get("protocol", ""),
                ]
            ).lower()
            if q_low not in hay:
                continue
        filtered.append(f)

    reverse = sort_dir != "asc"
    if sort_key == "index":
        filtered.sort(key=lambda r: int(r.get("index", 0)), reverse=reverse)
    elif sort_key == "destinationPort":
        filtered.sort(key=lambda r: int(r.get("destinationPort", 0)), reverse=reverse)
    elif sort_key == "confidence":
        filtered.sort(key=lambda r: float(r.get("confidence", 0.0)), reverse=reverse)
    else:
        filtered.sort(key=lambda r: float(r.get("anomalyScore", 0.0)), reverse=reverse)
    return filtered



@web_bp.get("/")
@web_bp.get("/overview")
def overview_page():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    flagged_count = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    flagged_pct = round((flagged_count / len(flows)) * 100.0, 1) if flows else 0.0
    mean_score = (
        round(sum(float(f.get("anomalyScore", 0.0)) for f in flows) / len(flows), 3)
        if flows
        else 0.0
    )
    top_alerts = sorted(flows, key=lambda f: float(f.get("anomalyScore", 0.0)), reverse=True)[:7]
    freq_buckets = _build_frequency_buckets(flows, threshold)
    class_counts = _build_class_counts(flows)[:10]

    bundle = current_app.config["MODEL_BUNDLE"]
    metrics = bundle.evaluation_metrics
    f1_val = (
        metrics.get("binary", {}).get("f1Score")
        if isinstance(metrics, dict)
        else None
    )
    auc_val = (
        metrics.get("binary", {}).get("rocAuc")
        if isinstance(metrics, dict)
        else None
    )
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}

    chart_payload = {
        "page": "overview",
        "threshold": threshold,
        "timeline": [
            {
                "id": f["id"],
                "timestamp": f["timestamp"],
                "anomalyScore": float(f["anomalyScore"]),
                "predictedClass": f["predictedClass"],
                "destinationPort": int(f.get("destinationPort", 0)),
            }
            for f in flows
        ],
        "frequency": freq_buckets,
        "classes": class_counts,
    }

    page_html = render_overview_html(
        threshold=threshold,
        flows=flows,
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        flagged_count=flagged_count,
        flagged_pct=flagged_pct,
        mean_score=mean_score,
        f1_val=f1_val,
        auc_val=auc_val,
        freq_window_count=len(freq_buckets),
        top_alerts=top_alerts,
        chart_payload=chart_payload,
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.get("/traffic")
def traffic_page():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)

    q = request.args.get("q", "")
    sev = request.args.get("sev", "All")
    cls_filter = request.args.get("cls", "All")
    flagged_only = request.args.get("flagged", "0") == "1"
    sort_key = request.args.get("sort", "anomalyScore")
    sort_dir = request.args.get("dir", "desc")
    selected_id = request.args.get("selected", "")

    all_classes = sorted({str(f.get("predictedClass", "BENIGN")) for f in flows})
    filtered = _filter_traffic_flows(flows, q, sev, cls_filter, flagged_only, sort_key, sort_dir)

    selected = None
    if selected_id:
        selected = next((f for f in flows if str(f.get("id")) == selected_id), None)
    if selected is None and filtered:
        selected = filtered[0]

    guide = (
        MITIGATION_GUIDE.get(selected.get("predictedClass", "BENIGN"), MITIGATION_GUIDE["BENIGN"])
        if selected
        else None
    )

    bundle = current_app.config["MODEL_BUNDLE"]
    required_features = bundle.feature_columns or DEFAULT_FEATURE_COLUMNS

    chart_payload = {
        "page": "traffic",
        "contributions": (selected.get("featureContributions", [])[:6] if selected else []),
    }

    page_html = render_traffic_html(
        threshold=threshold,
        flows=filtered[:250],
        total_filtered=len(filtered),
        all_classes=all_classes,
        q=q,
        sev=sev,
        cls_filter=cls_filter,
        flagged_only=flagged_only,
        sort_key=sort_key,
        sort_dir=sort_dir,
        selected=selected,
        guide=guide,
        required_features=required_features,
        chart_payload=chart_payload,
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.post("/predict")
def predict_single_route():
    _verify_csrf()
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]

    if not bundle.loaded:
        flash(
            bundle.error
            or "Trained LSTM model artifacts are missing. Run ml/training/train_lstm.py before scoring.",
            "warning",
        )
        return redirect(url_for("web.traffic_page"))

    threshold = _get_threshold()
    required_features = bundle.feature_columns or DEFAULT_FEATURE_COLUMNS
    features: dict[str, Any] = {}
    for col in required_features:
        raw_val = request.form.get(f"feat_{col}", "0").strip()
        features[col] = raw_val or "0"

    payload = {
        "srcIp": request.form.get("srcIp", "192.168.10.5").strip() or "192.168.10.5",
        "dstIp": request.form.get("dstIp", "192.168.10.50").strip() or "192.168.10.50",
        "protocol": request.form.get("protocol", "TCP").strip() or "TCP",
        "features": features,
    }

    try:
        log_vec, meta = validate_single_flow_payload(payload, required_features)
        prediction = predict_single_flow(bundle, log_vec, meta, threshold=threshold)
        history_service.record_batch([prediction], source="manual-form")
        flash(
            f"Scored flow {prediction['id']}: {prediction['predictedClass']} "
            f"(score {prediction['anomalyScore']:.3f}, {prediction['severity']}).",
            "success",
        )
        return redirect(url_for("web.traffic_page", selected=prediction["id"]))
    except (PreprocessingError, ModelNotReadyError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("web.traffic_page"))
    except Exception as exc:
        logger.exception("Manual single-flow prediction error: %s", exc)
        flash("Could not score the flow. Check your numeric inputs and try again.", "error")
        return redirect(url_for("web.traffic_page"))


@web_bp.get("/evaluation")
def evaluation_page():
    threshold = _get_threshold()
    bundle = current_app.config["MODEL_BUNDLE"]
    metrics = bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None
    metadata = bundle.metadata if isinstance(bundle.metadata, dict) else {}

    chart_payload = {
        "page": "evaluation",
        "metricsAvailable": metrics is not None,
        "metrics": metrics,
    }

    page_html = render_evaluation_html(
        threshold=threshold,
        metrics=metrics,
        metadata=metadata,
        chart_payload=chart_payload,
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.get("/history")
def history_page():
    history_service = current_app.config["HISTORY_SERVICE"]
    status = request.args.get("status", "all").lower()
    if status not in ("all", "open", "acknowledged"):
        status = "all"

    data = history_service.list_history(limit=200, offset=0, alert_status=status)
    page_html = render_history_html(
        status_filter=status,
        items=data["items"],
        total=data["total"],
        open_alerts=data["openAlerts"],
        chart_payload={"page": "history"},
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.post("/history/<int:record_id>/toggle")
def toggle_history_alert(record_id: int):
    _verify_csrf()
    history_service = current_app.config["HISTORY_SERVICE"]
    acknowledged = request.form.get("acknowledged", "1") == "1"
    status_back = request.form.get("status_back", "all")
    if status_back not in ("all", "open", "acknowledged"):
        status_back = "all"

    updated = history_service.acknowledge_alert(record_id, acknowledged=acknowledged)
    if updated is None:
        flash(f"Alert record #{record_id} was not found.", "error")
    else:
        flash(
            f"Alert #{record_id} marked as {'acknowledged' if acknowledged else 'open'}.",
            "success",
        )
    return redirect(url_for("web.history_page", status=status_back))


@web_bp.post("/history/clear")
def clear_history_route():
    _verify_csrf()
    history_service = current_app.config["HISTORY_SERVICE"]
    deleted = history_service.clear_history()
    current_app.config["LAST_BATCH_RESULTS"] = None
    current_app.config["LAST_BATCH_SUMMARY"] = None
    flash(f"Cleared {deleted} stored prediction record(s) from history.", "success")
    return redirect(url_for("web.history_page"))


@web_bp.get("/dataset")
def dataset_page():
    threshold = _get_threshold()
    bundle = current_app.config["MODEL_BUNDLE"]
    required_features = bundle.feature_columns or DEFAULT_FEATURE_COLUMNS
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY")
    active_flows = _get_active_flows(threshold)
    class_balance = _build_class_counts(active_flows, key="predictedClass")

    chart_payload = {
        "page": "dataset",
        "classBalance": class_balance[:12],
    }

    page_html = render_dataset_html(
        threshold=threshold,
        required_features=required_features,
        summary=last_summary,
        class_balance=class_balance,
        chart_payload=chart_payload,
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.post("/upload")
def upload_csv_route():
    _verify_csrf()
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]

    if "file" not in request.files:
        flash("Please choose a CSV file before uploading.", "error")
        return redirect(url_for("web.dataset_page"))

    uploaded = request.files["file"]
    filename = Path((uploaded.filename or "").strip()).name
    if not filename:
        flash("Uploaded file has an empty filename.", "error")
        return redirect(url_for("web.dataset_page"))
    if not filename.lower().endswith(".csv"):
        flash("Only .csv files formatted with CICIDS2017 headers are accepted.", "error")
        return redirect(url_for("web.dataset_page"))

    if not bundle.loaded:
        flash(
            bundle.error
            or "Trained LSTM model files are missing in ml/saved_models/. Train with `python ml/training/train_lstm.py` first.",
            "warning",
        )
        return redirect(url_for("web.dataset_page"))

    try:
        threshold = _get_threshold()
        csv_bytes = uploaded.read()
        required_features = bundle.feature_columns or DEFAULT_FEATURE_COLUMNS
        max_rows = int(current_app.config["MAX_BATCH_ROWS"])
        cleaned = parse_and_clean_csv(csv_bytes, required_features, max_rows=max_rows)
        results, summary = predict_batch(bundle, cleaned, threshold=threshold)
        history_service.record_batch(results[:500], source=f"csv:{filename}")
        current_app.config["LAST_BATCH_RESULTS"] = results
        current_app.config["LAST_BATCH_SUMMARY"] = {
            **summary,
            "datasetName": filename,
        }
        flash(
            f"Analyzed {len(results):,} flow rows from {filename} — "
            f"{summary.get('flaggedAnomalies', 0):,} flagged at threshold {threshold:.2f}.",
            "success",
        )
        return redirect(url_for("web.overview_page"))
    except (PreprocessingError, ModelNotReadyError) as exc:
        flash(str(exc), "error")
        return redirect(url_for("web.dataset_page"))
    except Exception as exc:
        logger.exception("CSV batch upload error: %s", exc)
        flash("Internal error while processing the CSV file.", "error")
        return redirect(url_for("web.dataset_page"))


@web_bp.post("/dataset/reset")
def reset_dataset_route():
    _verify_csrf()
    current_app.config["LAST_BATCH_RESULTS"] = None
    current_app.config["LAST_BATCH_SUMMARY"] = None
    flash("Cleared active batch view. Showing stored JSON history.", "success")
    return redirect(url_for("web.dataset_page"))


@web_bp.post("/threshold")
def update_threshold_route():
    _verify_csrf()
    raw = request.form.get("threshold", "0.45")
    try:
        val = float(raw)
        if val < 0.15 or val > 0.85:
            raise ValueError("out of range")
        session["threshold"] = round(val, 2)
        flash(f"Updated anomaly detection threshold to {val:.2f}.", "success")
    except (TypeError, ValueError):
        flash("Threshold must be a number between 0.15 and 0.85.", "error")
    return redirect(_safe_next_url(request.form.get("next"), "/overview"))



@web_bp.get("/status")
def status_page():
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    store_ok = False
    try:
        store_ok = history_service.health_check()
    except Exception as exc:
        logger.exception("JSON history store health check failed: %s", exc)
    page_html = render_status_html(
        page_title="System Status",
        threshold=_get_threshold(),
        store_ok=store_ok,
        bundle=bundle.status_dict(),
        chart_payload={"page": "status"},
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")



@web_bp.get("/download/sample-csv")
def download_sample_csv():
    bundle = current_app.config["MODEL_BUNDLE"]
    cols = bundle.feature_columns or DEFAULT_FEATURE_COLUMNS
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Source IP", "Destination IP", "Protocol", *cols, "Label"])
    benign_row = [80, 125000, 5, 5, 420, 1800, 180, 84, 920, 17760, 80, 14000, 19000, 120000, 0, 1, 0, 1, 1, 8192, 245, 0, 0]
    ddos_row = [80, 12400, 6, 1, 48, 12, 16, 8, 12, 240000, 22000, 1100, 950, 9200, 2, 1, 0, 0, 0, 256, 0, 0, 0]
    writer.writerow(["192.168.10.5", "172.16.0.10", "TCP", *benign_row[: len(cols)], "BENIGN"])
    writer.writerow(["172.16.0.1", "192.168.10.50", "TCP", *ddos_row[: len(cols)], "DDoS"])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=vyro_cicids2017_sample.csv"},
    )


@web_bp.get("/download/filtered-csv")
def download_filtered_csv():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    q = request.args.get("q", "")
    sev = request.args.get("sev", "All")
    cls_filter = request.args.get("cls", "All")
    flagged_only = request.args.get("flagged", "0") == "1"
    sort_key = request.args.get("sort", "anomalyScore")
    sort_dir = request.args.get("dir", "desc")
    filtered = _filter_traffic_flows(flows, q, sev, cls_filter, flagged_only, sort_key, sort_dir)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "Timestamp", "Source IP", "Destination IP", "Destination Port",
        "Protocol", "Ground Truth", "Predicted Class", "Severity", "Anomaly Score", "Confidence", "Flagged",
    ])
    for f in filtered:
        writer.writerow([
            f.get("id", ""),
            f.get("timestamp", ""),
            f.get("srcIp", ""),
            f.get("dstIp", ""),
            f.get("destinationPort", 0),
            f.get("protocol", "TCP"),
            f.get("groundTruth", ""),
            f.get("predictedClass", ""),
            f.get("severity", ""),
            f"{float(f.get('anomalyScore', 0.0)):.4f}",
            f"{float(f.get('confidence', 0.0)):.4f}",
            1 if f.get("isAnomalyPredicted") else 0,
        ])
    return Response(
        buf.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=vyro_filtered_flows.csv"},
    )


@web_bp.get("/reports")
def reports_page():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}
    h_info = history_service.list_history(limit=1, alert_status="open")
    open_alerts = int(h_info.get("openAlerts", 0))
    ack_alerts = int(history_service.list_history(limit=1, alert_status="acknowledged").get("total", 0))
    class_counts = _build_class_counts(flows)
    metrics = bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None
    page_html = render_reports_html(
        threshold=threshold,
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        flows=flows,
        class_counts=class_counts,
        metrics=metrics,
        open_alerts=open_alerts,
        ack_alerts=ack_alerts,
        chart_payload={"page": "reports"},
    )
    return Response(page_html, mimetype="text/html; charset=utf-8")


@web_bp.get("/download/executive-report.docx")
def download_executive_docx():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}
    open_alerts = int(history_service.list_history(limit=1, alert_status="open").get("openAlerts", 0))
    ack_alerts = int(history_service.list_history(limit=1, alert_status="acknowledged").get("total", 0))
    title = (request.args.get("title") or "Executive SOC Incident Summary Report").strip()[:80]
    org = (request.args.get("org") or "Enterprise Security Operations Center").strip()[:80]
    analyst = (request.args.get("analyst") or "Tier-2 SOC Analyst").strip()[:60]
    docx_bytes = generate_executive_docx_bytes(
        title=title,
        organization=org,
        analyst=analyst,
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        threshold=threshold,
        flows=flows,
        class_counts=_build_class_counts(flows),
        metrics=bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None,
        open_alerts=open_alerts,
        ack_alerts=ack_alerts,
    )
    return Response(
        docx_bytes,
        mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        headers={"Content-Disposition": "attachment; filename=vyro_soc_executive_report.docx"},
    )
def download_executive_pdf():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}
    open_alerts = int(history_service.list_history(limit=1, alert_status="open").get("openAlerts", 0))
    ack_alerts = int(history_service.list_history(limit=1, alert_status="acknowledged").get("total", 0))
    title = (request.args.get("title") or "Executive SOC Incident Summary Report").strip()[:80]
    org = (request.args.get("org") or "Enterprise Security Operations Center").strip()[:80]
    analyst = (request.args.get("analyst") or "Tier-2 SOC Analyst").strip()[:60]
    pdf_bytes = generate_executive_pdf_bytes(
        title=title,
        organization=org,
        analyst=analyst,
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        threshold=threshold,
        flows=flows,
        class_counts=_build_class_counts(flows),
        metrics=bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None,
        open_alerts=open_alerts,
        ack_alerts=ack_alerts,
    )
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=vyro_soc_executive_report.pdf"},
    )


@web_bp.get("/download/metrics-csv")
def download_metrics_csv():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}
    open_alerts = int(history_service.list_history(limit=1, alert_status="open").get("openAlerts", 0))
    csv_text = generate_metrics_csv(
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        threshold=threshold,
        flows=flows,
        metrics=bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None,
        open_alerts=open_alerts,
    )
    return Response(
        csv_text,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=vyro_soc_metrics.csv"},
    )


@web_bp.get("/download/metrics-json")
def download_metrics_json():
    threshold = _get_threshold()
    flows = _get_active_flows(threshold)
    bundle = current_app.config["MODEL_BUNDLE"]
    history_service = current_app.config["HISTORY_SERVICE"]
    last_summary = current_app.config.get("LAST_BATCH_SUMMARY") or {}
    open_alerts = int(history_service.list_history(limit=1, alert_status="open").get("openAlerts", 0))
    ack_alerts = int(history_service.list_history(limit=1, alert_status="acknowledged").get("total", 0))
    json_text = generate_metrics_json(
        dataset_name=last_summary.get("datasetName", "JSON History Store"),
        threshold=threshold,
        flows=flows,
        class_counts=_build_class_counts(flows),
        metrics=bundle.evaluation_metrics if isinstance(bundle.evaluation_metrics, dict) else None,
        open_alerts=open_alerts,
        ack_alerts=ack_alerts,
    )
    return Response(
        json_text,
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=vyro_soc_metrics.json"},
    )
