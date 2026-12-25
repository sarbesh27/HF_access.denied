"""Pure Python stdlib Microsoft Word (.docx) Executive SOC Report generator.

Zero external dependencies (no python-docx, no REST APIs).
Produces a valid OpenXML WordprocessingML .docx package using stdlib zipfile and XML.
"""

from __future__ import annotations

import io
import zipfile
from datetime import datetime, timezone
from typing import Any


def _xml_escape(text: Any) -> str:
    s = "" if text is None else str(text)
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def generate_executive_docx_bytes(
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
    total = len(flows)
    flagged = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    critical = sum(1 for f in flows if f.get("severity") == "Critical")
    mean_score = (sum(float(f.get("anomalyScore", 0.0)) for f in flows) / total) if total else 0.0
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    b = (metrics or {}).get("binary") or {}

    content_types_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>"""

    rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""

    doc_rels_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"""

    styles_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal">
    <w:name w:val="Normal"/>
    <w:rPr>
      <w:rFonts w:ascii="Plus Jakarta Sans" w:hAnsi="Plus Jakarta Sans" w:cs="Plus Jakarta Sans"/>
      <w:sz w:val="22"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading1">
    <w:name w:val="Heading 1"/>
    <w:basedOn w:val="Normal"/>
    <w:next w:val="Normal"/>
    <w:rPr>
      <w:rFonts w:ascii="Outfit" w:hAnsi="Outfit" w:cs="Outfit"/>
      <w:b/>
      <w:sz w:val="32"/>
      <w:color w:val="1D4ED8"/>
    </w:rPr>
  </w:style>
  <w:style w:type="paragraph" w:styleId="Heading2">
    <w:name w:val="Heading 2"/>
    <w:basedOn w:val="Normal"/>
    <w:next w:val="Normal"/>
    <w:rPr>
      <w:rFonts w:ascii="Outfit" w:hAnsi="Outfit" w:cs="Outfit"/>
      <w:b/>
      <w:sz w:val="26"/>
      <w:color w:val="0F172A"/>
    </w:rPr>
  </w:style>
</w:styles>"""

    # Build body paragraphs in WordprocessingML
    p_blocks = []

    def add_p(text: str, bold: bool = False, size_val: int = 22, color: str = "0F172A", align: str = "left", heading: str = ""):
        b_tag = "<w:b/>" if bold else ""
        sh_tag = f'<w:pPr><w:jc w:val="{align}"/></w:pPr>' if align != "left" else ""
        if heading == "H1":
            p_blocks.append(f'<w:p><w:pPr><w:pStyle w:val="Heading1"/><w:spacing w:before="240" w:after="120"/></w:pPr><w:r><w:t>{_xml_escape(text)}</w:t></w:r></w:p>')
        elif heading == "H2":
            p_blocks.append(f'<w:p><w:pPr><w:pStyle w:val="Heading2"/><w:spacing w:before="180" w:after="80"/></w:pPr><w:r><w:t>{_xml_escape(text)}</w:t></w:r></w:p>')
        else:
            p_blocks.append(f'<w:p>{sh_tag}<w:r><w:rPr>{b_tag}<w:sz w:val="{size_val}"/><w:color w:val="{color}"/></w:rPr><w:t>{_xml_escape(text)}</w:t></w:r></w:p>')

    add_p(title, bold=True, size_val=36, color="1D4ED8", heading="H1")
    add_p(f"Organization: {organization}  |  Analyst: {analyst}", bold=False, size_val=20, color="475569")
    add_p(f"Generated: {now_str}  |  Dataset: {dataset_name}  |  Threshold: {threshold:.2f}", bold=False, size_val=18, color="64748b")
    add_p("")

    add_p("Executive Summary & Telemetry KPIs", heading="H2")
    summary_msg = (
        f"VYRO analyzed {total:,} network flow records using the pure-NumPy stacked LSTM architecture at threshold {threshold:.2f}. "
        f"A total of {flagged:,} flows were flagged as anomalous, with {critical:,} critical-severity events and {open_alerts} open alerts."
    )
    add_p(summary_msg)
    add_p(f"• Total Analyzed Flows: {total:,}")
    add_p(f"• Flagged Intrusions: {flagged:,} ({((flagged/total)*100.0 if total else 0.0):.1f}%)")
    add_p(f"• Critical Severity Events: {critical:,}")
    add_p(f"• Open Unacknowledged Alerts: {open_alerts}")
    add_p(f"• Acknowledged Alerts: {ack_alerts}")
    add_p(f"• Mean Anomaly Score (1 - P(BENIGN)): {mean_score:.4f}")
    if b:
        add_p(f"• Model Test Accuracy: {float(b.get('accuracy', 0.0)) * 100:.2f}%")
        add_p(f"• Model Test F1-Score: {float(b.get('f1Score', 0.0)) * 100:.2f}%")
        add_p(f"• ROC-AUC: {float(b.get('rocAuc', 0.0)):.4f}")
    add_p("")

    if class_counts:
        add_p("Traffic Classification Distribution", heading="H2")
        for c in class_counts[:10]:
            add_p(f"• {c.get('label')}: {c.get('count')} flows ({c.get('percentage', 0.0)}%)")
        add_p("")

    if metrics and metrics.get("perClassMetrics"):
        add_p("Per-Class Precision, Recall & F1-Score", heading="H2")
        for cm_item in metrics.get("perClassMetrics", []):
            add_p(f"• {cm_item.get('label')}: Support={cm_item.get('support')} | Precision={float(cm_item.get('precision', 0))*100:.1f}% | Recall={float(cm_item.get('recall', 0))*100:.1f}% | F1={float(cm_item.get('f1', 0))*100:.1f}%")
        add_p("")

    top_incidents = sorted(flows, key=lambda f: float(f.get("anomalyScore", 0.0)), reverse=True)[:10]
    if top_incidents:
        add_p("Highest-Risk Security Incidents", heading="H2")
        for idx, f in enumerate(top_incidents, start=1):
            add_p(f"{idx}. Flow {f.get('id')} ({f.get('timestamp')}) — {f.get('srcIp')} → {f.get('dstIp')}:{int(f.get('destinationPort', 0))} | Class: {f.get('predictedClass')} | Severity: {f.get('severity')} | Score: {float(f.get('anomalyScore', 0.0)):.3f}")

    document_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    {"".join(p_blocks)}
    <w:sectPr>
      <w:pgSz w:w="12240" w:h="15840"/>
      <w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="708" w:footer="708" w:gutter="0"/>
    </w:sectPr>
  </w:body>
</w:document>"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", rels_xml)
        zf.writestr("word/_rels/document.xml.rels", doc_rels_xml)
        zf.writestr("word/styles.xml", styles_xml)
        zf.writestr("word/document.xml", document_xml)
    return buf.getvalue()
