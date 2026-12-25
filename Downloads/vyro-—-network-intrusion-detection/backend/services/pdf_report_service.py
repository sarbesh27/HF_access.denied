"""Pure Python stdlib Executive SOC PDF 1.4 report & metrics export service.

Zero external dependencies (no reportlab, no weasyprint, no fpdf, no REST APIs).
Produces a valid multi-page PDF 1.4 document with exact byte-offset xref table.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any


def _pdf_escape(text: Any) -> str:
    s = "" if text is None else str(text)
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in s)
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _truncate(text: Any, max_len: int) -> str:
    s = " ".join(str("" if text is None else text).split())
    return s if len(s) <= max_len else s[: max_len - 2] + ".."


def _wrap_text(text: str, max_chars: int) -> list[str]:
    words = text.split()
    lines: list[str] = []
    cur = ""
    for w in words:
        candidate = f"{cur} {w}".strip()
        if len(candidate) <= max_chars:
            cur = candidate
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


class _PdfDoc:
    width = 595.28
    height = 841.89
    margin = 40.0

    def __init__(self) -> None:
        self.pages: list[list[str]] = []
        self.current: list[str] = []
        self.y = self.height - self.margin

    def add_page(self) -> None:
        self.current = []
        self.pages.append(self.current)
        self.y = self.height - self.margin

    def ensure_space(self, needed: float, on_new_page=None) -> None:
        if self.y - needed < 56.0:
            self.add_page()
            if on_new_page is not None:
                on_new_page()

    def rect_fill(self, x: float, y: float, w: float, h: float, rgb: tuple[float, float, float]) -> None:
        self.current.append(f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg")
        self.current.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")

    def rect_stroke(self, x: float, y: float, w: float, h: float, rgb: tuple[float, float, float], lw: float = 0.7) -> None:
        self.current.append(f"{lw:.2f} w")
        self.current.append(f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG")
        self.current.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re S")

    def line(self, x1: float, y1: float, x2: float, y2: float, rgb: tuple[float, float, float], lw: float = 0.6) -> None:
        self.current.append(f"{lw:.2f} w")
        self.current.append(f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} RG")
        self.current.append(f"{x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def text(
        self,
        s: Any,
        x: float,
        y: float,
        size: float = 10.0,
        font: str = "F1",
        rgb: tuple[float, float, float] = (0.08, 0.12, 0.19),
    ) -> None:
        self.current.extend(
            [
                "BT",
                f"/{font} {size:.1f} Tf",
                f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} rg",
                f"1 0 0 1 {x:.2f} {y:.2f} Tm",
                f"({_pdf_escape(s)}) Tj",
                "ET",
            ]
        )

    def text_right(
        self,
        s: Any,
        right_x: float,
        y: float,
        size: float = 10.0,
        font: str = "F1",
        rgb: tuple[float, float, float] = (0.08, 0.12, 0.19),
    ) -> None:
        val = str("" if s is None else s)
        cw = size * (0.6 if font == "F3" else 0.52)
        self.text(val, right_x - len(val) * cw, y, size, font, rgb)

    def build_bytes(self, title: str) -> bytes:
        buf = bytearray()
        offsets: dict[int, int] = {}

        def write(data: bytes) -> None:
            buf.extend(data)

        def start_obj(obj_id: int) -> None:
            offsets[obj_id] = len(buf)
            write(f"{obj_id} 0 obj\n".encode("ascii"))

        def end_obj() -> None:
            write(b"\nendobj\n")

        next_id = 7
        page_pairs = []
        page_ids = []
        for cmds in self.pages:
            pid = next_id
            cid = next_id + 1
            next_id += 2
            page_ids.append(pid)
            page_pairs.append((pid, cid, "\n".join(cmds).encode("latin-1", errors="replace")))

        write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        start_obj(1)
        write(b"<< /Type /Catalog /Pages 2 0 R >>")
        end_obj()

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        start_obj(2)
        write(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii"))
        end_obj()

        start_obj(3)
        write(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        end_obj()
        start_obj(4)
        write(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        end_obj()
        start_obj(5)
        write(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        end_obj()
        start_obj(6)
        write(
            f"<< /Title ({_pdf_escape(title)}) /Author (VYRO SOC) /Producer (VYRO Pure-Python PDF 1.4 Engine) >>".encode("ascii")
        )
        end_obj()

        for pid, cid, stream_bytes in page_pairs:
            start_obj(cid)
            write(f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii"))
            write(stream_bytes)
            write(b"\nendstream")
            end_obj()

            start_obj(pid)
            write(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.width:.2f} {self.height:.2f}] "
                    f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {cid} 0 R >>"
                ).encode("ascii")
            )
            end_obj()

        xref_pos = len(buf)
        write(f"xref\n0 {next_id}\n".encode("ascii"))
        write(b"0000000000 65535 f \n")
        for obj_id in range(1, next_id):
            write(f"{offsets.get(obj_id, 0):010d} 00000 n \n".encode("ascii"))
        write(
            f"trailer\n<< /Size {next_id} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
        )
        return bytes(buf)


def generate_executive_pdf_bytes(
    *,
    title: str = "Executive SOC Incident Summary Report",
    organization: str = "Enterprise Security Operations Center",
    analyst: str = "Tier-2 SOC Analyst",
    dataset_name: str = "JSON History Store",
    threshold: float = 0.45,
    flows: list[dict[str, Any]],
    class_counts: list[dict[str, Any]],
    metrics: dict[str, Any] | None = None,
    open_alerts: int = 0,
    ack_alerts: int = 0,
) -> bytes:
    doc = _PdfDoc()
    M = doc.margin
    cw = doc.width - 2 * M
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    total = len(flows)
    flagged = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    critical = sum(1 for f in flows if f.get("severity") == "Critical")
    mean_score = (sum(float(f.get("anomalyScore", 0.0)) for f in flows) / total) if total else 0.0
    flagged_ratio = (flagged / total) if total else 0.0

    C_DARK = (0.04, 0.07, 0.13)
    C_PANEL = (0.95, 0.96, 0.98)
    C_BORDER = (0.82, 0.86, 0.91)
    C_TEXT = (0.08, 0.12, 0.19)
    C_MUTED = (0.39, 0.45, 0.55)
    C_ACCENT = (0.09, 0.39, 0.89)
    C_GREEN = (0.02, 0.59, 0.41)
    C_RED = (0.86, 0.15, 0.15)

    if critical >= 8 or flagged_ratio >= 0.45:
        posture_lbl, posture_col = "HIGH RISK", C_RED
        posture_msg = "Elevated intrusion volume detected. Prioritize perimeter containment and triage."
    elif critical >= 2 or flagged_ratio >= 0.2:
        posture_lbl, posture_col = "GUARDED", (0.85, 0.47, 0.02)
        posture_msg = "Anomalous traffic spikes observed above threshold. Review offending source IPs."
    else:
        posture_lbl, posture_col = "NOMINAL", C_GREEN
        posture_msg = "Traffic telemetry remains within expected enterprise baseline tolerances."

    def sub_header() -> None:
        doc.rect_fill(0, doc.height - 42, doc.width, 42, C_DARK)
        doc.text("VYRO SOC", M, doc.height - 26, 10, "F2", (1, 1, 1))
        doc.text(_truncate(title, 60), M + 68, doc.height - 26, 9, "F1", (0.7, 0.78, 0.9))
        doc.text_right(now_str, doc.width - M, doc.height - 26, 8, "F3", (0.6, 0.68, 0.8))
        doc.y = doc.height - 62

    def section(name: str) -> None:
        doc.ensure_space(48, sub_header)
        doc.y -= 10
        doc.text(name, M, doc.y, 11.5, "F2", C_TEXT)
        doc.line(M, doc.y - 5, doc.width - M, doc.y - 5, C_ACCENT, 1.0)
        doc.y -= 18

    doc.add_page()
    doc.rect_fill(0, doc.height - 134, doc.width, 134, C_DARK)
    doc.rect_fill(0, doc.height - 138, doc.width, 4, C_ACCENT)
    doc.text("VYRO SECURITY OPERATIONS CENTER", M, doc.height - 34, 9, "F2", (0.45, 0.72, 1.0))
    doc.text(_truncate(title, 54), M, doc.height - 62, 18.5, "F2", (1, 1, 1))
    doc.text(f"{_truncate(organization, 48)}  |  Analyst: {_truncate(analyst, 30)}", M, doc.height - 88, 9.5, "F1", (0.8, 0.85, 0.92))
    doc.text(f"Generated: {now_str}  |  Source: {_truncate(dataset_name, 34)}", M, doc.height - 108, 8.5, "F3", (0.64, 0.72, 0.84))
    doc.text(f"Engine: Pure-NumPy Stacked LSTM  |  Threshold: {threshold:.2f}  |  Zero REST APIs", M, doc.height - 123, 7.5, "F1", (0.58, 0.66, 0.78))

    doc.y = doc.height - 158
    doc.rect_fill(M, doc.y - 44, cw, 44, C_PANEL)
    doc.rect_stroke(M, doc.y - 44, cw, 44, C_BORDER)
    doc.text("OVERALL THREAT POSTURE", M + 12, doc.y - 16, 7.5, "F2", C_MUTED)
    doc.text(posture_lbl, M + 12, doc.y - 33, 13, "F2", posture_col)
    doc.text(posture_msg, M + 145, doc.y - 25, 8.8, "F1", C_TEXT)
    doc.y -= 62

    b = (metrics or {}).get("binary") or {}
    kpi_items = [
        ("TOTAL FLOWS", f"{total:,}", "Active Flask session/store", C_TEXT),
        ("FLAGGED INTRUSIONS", f"{flagged:,} ({flagged_ratio * 100:.1f}%)", f"Score >= {threshold:.2f}", C_RED),
        ("CRITICAL SEVERITY", f"{critical:,}", f"{open_alerts} open / {ack_alerts} ack", C_RED),
        ("MEAN ANOMALY SCORE", f"{mean_score:.3f}", "1.0 - P(BENIGN)", C_ACCENT),
        ("MODEL ACCURACY", f"{b['accuracy'] * 100:.1f}%" if "accuracy" in b else "N/A", "Held-out test split" if b else "Not trained yet", C_GREEN if b else C_MUTED),
        ("MODEL F1-SCORE", f"{b['f1Score'] * 100:.1f}%" if "f1Score" in b else "N/A", f"AUC {b['rocAuc']:.3f}" if "rocAuc" in b else "Run train_lstm.py", C_GREEN if b else C_MUTED),
        ("PRECISION", f"{b['precision'] * 100:.1f}%" if "precision" in b else "N/A", f"FP {b.get('fp', 0)} / TN {b.get('tn', 0)}" if b else "—", C_TEXT),
        ("RECALL (TPR)", f"{b['recall'] * 100:.1f}%" if "recall" in b else "N/A", f"TP {b.get('tp', 0)} / FN {b.get('fn', 0)}" if b else "—", C_TEXT),
    ]
    gap = 10.0
    kw = (cw - gap * 3) / 4
    kh = 54.0
    for r in range(2):
        for c in range(4):
            lbl, val, sub, col = kpi_items[r * 4 + c]
            x = M + c * (kw + gap)
            y = doc.y - kh
            doc.rect_fill(x, y, kw, kh, (1, 1, 1))
            doc.rect_stroke(x, y, kw, kh, C_BORDER)
            doc.text(lbl, x + 9, y + 39, 6.5, "F2", C_MUTED)
            doc.text(val, x + 9, y + 22, 11.2, "F2", col)
            doc.text(_truncate(sub, 24), x + 9, y + 9, 7.0, "F1", C_MUTED)
        doc.y -= kh + 10

    section("1. Executive Summary")
    summary_text = (
        f"VYRO analyzed {total:,} network flow records using the pure-NumPy stacked LSTM architecture at threshold {threshold:.2f}. "
        f"{flagged:,} flows ({flagged_ratio * 100:.1f}%) were flagged as anomalous, with {critical:,} critical-severity events and "
        f"{open_alerts:,} open unacknowledged alerts. "
        + (
            "Held-out CICIDS2017 evaluation metrics from ml/saved_models/evaluation_metrics.json are included below."
            if metrics
            else "No trained model evaluation_metrics.json was found in ml/saved_models/; run ml/training/train_lstm.py to populate test metrics."
        )
    )
    for ln in _wrap_text(summary_text, 96):
        doc.text(ln, M, doc.y, 9.0, "F1", C_TEXT)
        doc.y -= 13

    if class_counts:
        section("2. Traffic Classification Distribution")
        max_c = max(1, max(int(i.get("count", 0)) for i in class_counts))
        bar_w = cw - 185
        for item in class_counts[:9]:
            doc.ensure_space(18, sub_header)
            cnt = int(item.get("count", 0))
            pct = (cnt / total * 100.0) if total else 0.0
            bw = max(3.0, (cnt / max_c) * bar_w)
            lbl = str(item.get("label", "BENIGN"))
            doc.text(_truncate(lbl, 22), M, doc.y, 8.2, "F1", C_TEXT)
            doc.rect_fill(M + 125, doc.y - 2, bar_w, 9, C_PANEL)
            doc.rect_fill(M + 125, doc.y - 2, bw, 9, C_GREEN if lbl == "BENIGN" else C_ACCENT)
            doc.text_right(f"{cnt} ({pct:.1f}%)", doc.width - M, doc.y, 7.8, "F3", C_MUTED)
            doc.y -= 15.5

    if metrics and metrics.get("perClassMetrics"):
        section("3. Held-Out Model Evaluation & Confusion Matrix")
        doc.text(
            f"Binary Matrix  |  TN: {b.get('tn', 0)}   FP: {b.get('fp', 0)}   FN: {b.get('fn', 0)}   TP: {b.get('tp', 0)}",
            M,
            doc.y,
            8.2,
            "F3",
            C_TEXT,
        )
        doc.y -= 16
        doc.rect_fill(M, doc.y - 4, cw, 16, C_PANEL)
        doc.text("Class Label", M + 6, doc.y + 1, 7.8, "F2", C_TEXT)
        doc.text_right("Support", M + 235, doc.y + 1, 7.8, "F2", C_TEXT)
        doc.text_right("Precision", M + 315, doc.y + 1, 7.8, "F2", C_TEXT)
        doc.text_right("Recall", M + 395, doc.y + 1, 7.8, "F2", C_TEXT)
        doc.text_right("F1-Score", M + 470, doc.y + 1, 7.8, "F2", C_TEXT)
        doc.y -= 18
        for c in metrics.get("perClassMetrics", [])[:12]:
            doc.ensure_space(15, sub_header)
            doc.text(_truncate(c.get("label", ""), 28), M + 6, doc.y, 7.8, "F1", C_TEXT)
            doc.text_right(str(int(c.get("support", 0))), M + 235, doc.y, 7.8, "F3", C_MUTED)
            doc.text_right(f"{float(c.get('precision', 0.0)) * 100:.1f}%", M + 315, doc.y, 7.8, "F3", C_TEXT)
            doc.text_right(f"{float(c.get('recall', 0.0)) * 100:.1f}%", M + 395, doc.y, 7.8, "F3", C_TEXT)
            doc.text_right(f"{float(c.get('f1', 0.0)) * 100:.1f}%", M + 470, doc.y, 7.8, "F3", C_GREEN)
            doc.line(M, doc.y - 4, doc.width - M, doc.y - 4, C_BORDER, 0.35)
            doc.y -= 13.5

        corr_pairs = (metrics.get("featureCorrelation") or {}).get("topPairs") or []
        if corr_pairs:
            section("4. Top Correlated Flow Features (Pearson r)")
            for p in corr_pairs[:8]:
                doc.ensure_space(14, sub_header)
                rv = float(p.get("r", 0.0))
                doc.text(_truncate(p.get("featureA", ""), 28), M + 6, doc.y, 7.6, "F1", C_TEXT)
                doc.text(_truncate(p.get("featureB", ""), 28), M + 195, doc.y, 7.6, "F1", C_TEXT)
                doc.text_right(f"{rv:.3f}", doc.width - M - 6, doc.y, 7.6, "F3", C_RED if rv >= 0 else C_ACCENT)
                doc.y -= 13

    top_incidents = sorted(flows, key=lambda f: float(f.get("anomalyScore", 0.0)), reverse=True)[:12]
    if top_incidents:
        section("5. Highest-Risk Incidents")
        doc.rect_fill(M, doc.y - 4, cw, 16, C_PANEL)
        doc.text("Flow / Time", M + 6, doc.y + 1, 7.5, "F2", C_TEXT)
        doc.text("Source -> Destination:Port", M + 96, doc.y + 1, 7.5, "F2", C_TEXT)
        doc.text("Predicted Class", M + 292, doc.y + 1, 7.5, "F2", C_TEXT)
        doc.text("Severity", M + 402, doc.y + 1, 7.5, "F2", C_TEXT)
        doc.text_right("Score", doc.width - M - 6, doc.y + 1, 7.5, "F2", C_TEXT)
        doc.y -= 18
        for f in top_incidents:
            doc.ensure_space(15, sub_header)
            sev = str(f.get("severity", "Benign"))
            scol = C_RED if sev == "Critical" else (0.78, 0.42, 0.02) if sev == "Elevated" else C_TEXT
            doc.text(f"{_truncate(f.get('id'), 10)} {_truncate(f.get('timestamp'), 8)}", M + 6, doc.y, 7.1, "F3", C_MUTED)
            doc.text(_truncate(f"{f.get('srcIp')} -> {f.get('dstIp')}:{int(f.get('destinationPort', 0))}", 32), M + 96, doc.y, 7.2, "F3", C_TEXT)
            doc.text(_truncate(f.get("predictedClass"), 19), M + 292, doc.y, 7.5, "F1", C_TEXT)
            doc.text(sev, M + 402, doc.y, 7.5, "F2", scol)
            doc.text_right(f"{float(f.get('anomalyScore', 0.0)):.3f}", doc.width - M - 6, doc.y, 7.5, "F3", scol)
            doc.line(M, doc.y - 4, doc.width - M, doc.y - 4, C_BORDER, 0.35)
            doc.y -= 13.5

    total_pages = len(doc.pages)
    for idx, page in enumerate(doc.pages, start=1):
        doc.current = page
        doc.line(M, 38, doc.width - M, 38, C_BORDER, 0.5)
        doc.text("VYRO Enterprise NIDS  |  Automated Executive SOC Report  |  Pure-NumPy Stacked LSTM", M, 26, 7.2, "F1", C_MUTED)
        doc.text_right(f"Page {idx} of {total_pages}", doc.width - M, 26, 7.2, "F3", C_MUTED)

    return doc.build_bytes(title)


def generate_metrics_csv(
    *,
    dataset_name: str,
    threshold: float,
    flows: list[dict[str, Any]],
    metrics: dict[str, Any] | None = None,
    open_alerts: int = 0,
) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Section", "Metric", "Value", "Notes"])
    total = len(flows)
    flagged = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    critical = sum(1 for f in flows if f.get("severity") == "Critical")
    mean_score = (sum(float(f.get("anomalyScore", 0.0)) for f in flows) / total) if total else 0.0
    writer.writerow(["Executive", "Dataset", dataset_name, datetime.now(timezone.utc).isoformat()])
    writer.writerow(["Executive", "Total Flows", total, f"threshold={threshold:.2f}"])
    writer.writerow(["Executive", "Flagged Intrusions", flagged, f"open_alerts={open_alerts}"])
    writer.writerow(["Executive", "Critical Alerts", critical, ""])
    writer.writerow(["Executive", "Mean Anomaly Score", f"{mean_score:.4f}", "1 - P(BENIGN)"])
    if metrics and metrics.get("binary"):
        b = metrics["binary"]
        for key, lbl in [
            ("accuracy", "Accuracy"),
            ("precision", "Precision"),
            ("recall", "Recall"),
            ("f1Score", "F1-Score"),
            ("rocAuc", "ROC-AUC"),
            ("falsePositiveRate", "False Positive Rate"),
        ]:
            writer.writerow(["Binary Eval", lbl, f"{float(b.get(key, 0.0)):.4f}", "held-out test"])
        writer.writerow(["Binary Matrix", "TN/FP/FN/TP", f"{b.get('tn', 0)}/{b.get('fp', 0)}/{b.get('fn', 0)}/{b.get('tp', 0)}", ""])
        for c in metrics.get("perClassMetrics", []):
            writer.writerow(
                [
                    "Per-Class",
                    c.get("label", ""),
                    f"F1={float(c.get('f1', 0.0)):.4f}",
                    f"support={c.get('support', 0)} precision={float(c.get('precision', 0.0)):.4f} recall={float(c.get('recall', 0.0)):.4f}",
                ]
            )
    return buf.getvalue()


def generate_metrics_json(
    *,
    dataset_name: str,
    threshold: float,
    flows: list[dict[str, Any]],
    class_counts: list[dict[str, Any]],
    metrics: dict[str, Any] | None = None,
    open_alerts: int = 0,
    ack_alerts: int = 0,
) -> str:
    total = len(flows)
    flagged = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    critical = sum(1 for f in flows if f.get("severity") == "Critical")
    mean_score = (sum(float(f.get("anomalyScore", 0.0)) for f in flows) / total) if total else 0.0
    payload = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "datasetName": dataset_name,
        "threshold": round(threshold, 2),
        "summary": {
            "totalFlows": total,
            "flaggedCount": flagged,
            "criticalCount": critical,
            "openAlerts": open_alerts,
            "acknowledgedAlerts": ack_alerts,
            "meanAnomalyScore": round(mean_score, 4),
        },
        "classDistribution": class_counts,
        "evaluation": metrics,
        "topIncidents": sorted(flows, key=lambda f: float(f.get("anomalyScore", 0.0)), reverse=True)[:15],
    }
    return json.dumps(payload, indent=2)
