"""Pure Python HTML5 page builders for VYRO (no Jinja2 templates).

All dynamic values are strictly escaped with html.escape(..., quote=True) and
embedded JSON chart payloads escape <, >, and & to prevent script injection.
"""

from __future__ import annotations

import html
import json
from typing import Any

from flask import current_app, get_flashed_messages, session, url_for


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _safe_json(payload: Any) -> str:
    raw = json.dumps(payload, separators=(",", ":"))
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _severity_class(severity: str) -> str:
    if severity == "Critical":
        return "text-danger"
    if severity == "Elevated":
        return "text-warning"
    if severity == "Low":
        return "text-accent"
    return "text-success"


def _render_layout(
    *,
    active_tab: str,
    page_title: str,
    body_html: str,
    chart_payload: dict[str, Any],
) -> str:
    bundle = current_app.config["MODEL_BUNDLE"]
    model_loaded = bool(bundle.loaded)
    csrf_token = str(session.get("csrf_token", ""))
    open_alerts = 0
    try:
        open_alerts = int(
            current_app.config["HISTORY_SERVICE"].list_history(limit=1, alert_status="open")["openAlerts"]
        )
    except Exception:
        open_alerts = 0

    def _nav_cls(tab: str) -> str:
        return "nav-item active" if active_tab == tab else "nav-item"

    alert_badge = f'<span class="nav-count">{open_alerts}</span>' if open_alerts > 0 else ""
    engine_cls = "text-success" if model_loaded else "text-warning"
    engine_label = "NumPy LSTM Active" if model_loaded else "No Trained Model"

    flashes = get_flashed_messages(with_categories=True)
    flash_html = ""
    if flashes:
        items = []
        for category, message in flashes:
            cls = (
                "alert-error"
                if category == "error"
                else "alert-warning"
                if category == "warning"
                else "status-banner text-success"
            )
            items.append(f'<div class="alert-box {cls}" style="margin-top:0">{_e(message)}</div>')
        flash_html = (
            '<div style="display:flex;flex-direction:column;gap:8px;margin-bottom:16px">'
            + "".join(items)
            + "</div>"
        )

    del csrf_token  # Referenced by page forms explicitly

    return f"""<!doctype html>
<html lang="en" class="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>VYRO — {_e(page_title)}</title>
    <meta name="description" content="CICIDS2017 LSTM network intrusion detection dashboard powered by Python Flask routing, HTML, CSS, and JavaScript." />
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Outfit:wght@500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet" />
    <link rel="stylesheet" href="/css/styles.css" />
  </head>
  <body>
    <div class="app-shell">
      <div id="drawer-backdrop" class="drawer-backdrop hidden" aria-hidden="true"></div>

      <aside id="sidebar" class="sidebar" aria-label="Primary navigation">
        <div class="sidebar-brand">
          <a href="{_e(url_for('web.overview_page'))}" class="brand-lockup" style="text-decoration:none">
            <svg class="brand-mark" width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path d="M12 2 4 5.6v6.1c0 5.1 3.4 9.7 8 10.9 4.6-1.2 8-5.8 8-10.9V5.6L12 2Z" stroke="#38bdf8" stroke-width="1.8" stroke-linejoin="round"/>
              <path d="M8.5 12.2 11 14.8l4.8-5.3" stroke="#34d399" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <div>
              <div class="brand-wordmark">VYRO</div>
              <div class="brand-sub">Security Operations</div>
            </div>
          </a>
          <button id="close-menu-btn" type="button" class="icon-btn mobile-only" aria-label="Close navigation">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12"/></svg>
          </button>
        </div>

        <nav class="sidebar-nav">
          <div class="nav-section-label">Operations</div>
          <a href="{_e(url_for('web.overview_page'))}" class="{_nav_cls('overview')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
            <span>Overview</span>
          </a>
          <a href="{_e(url_for('web.traffic_page'))}" class="{_nav_cls('traffic')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4m0 4h.01"/></svg>
            <span>Traffic Analysis</span>
          </a>
          <a href="{_e(url_for('web.history_page'))}" class="{_nav_cls('history')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>
            <span>Alerts &amp; History</span>
            {alert_badge}
          </a>

          <div class="nav-section-label">Intelligence</div>
          <a href="{_e(url_for('web.evaluation_page'))}" class="{_nav_cls('evaluation')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M18 17V9M13 17V5M8 17v-3"/></svg>
            <span>Model Evaluation</span>
          </a>
          <a href="{_e(url_for('web.reports_page'))}" class="{_nav_cls('reports')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
            <span>Executive Reports</span>
          </a>

          <div class="nav-section-label">Pipeline</div>
          <a href="{_e(url_for('web.dataset_page'))}" class="{_nav_cls('dataset')}" style="text-decoration:none">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>
            <span>Dataset Lab</span>
          </a>
        </nav>

        <div class="sidebar-footer">
          <div class="sidebar-footer-title {engine_cls}">{engine_label}</div>
          <div class="sidebar-footer-sub">
            <a href="{_e(url_for('web.status_page'))}" class="link-btn">System Status</a>
          </div>
        </div>
      </aside>

      <div class="main-column">
        <header class="topbar">
          <div class="topbar-left">
            <button id="open-menu-btn" type="button" class="icon-btn mobile-only" aria-label="Open navigation">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h16"/></svg>
            </button>
            <div class="breadcrumb">
              <span class="crumb-root">VYRO SOC</span>
              <span class="crumb-sep" aria-hidden="true">/</span>
              <h1 class="crumb-current">{_e(page_title)}</h1>
            </div>
          </div>

          <div class="topbar-right">
            <button id="theme-toggle-btn" type="button" class="icon-btn" aria-label="Toggle color theme" title="Toggle light/dark theme">
              <svg id="theme-icon-sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>
              <svg id="theme-icon-moon" class="hidden" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
            </button>

            <a href="{_e(url_for('web.download_executive_pdf'))}" class="btn btn-secondary" style="text-decoration:none">
              <span>Export PDF</span>
            </a>
            <a href="{_e(url_for('web.download_executive_docx'))}" class="btn btn-secondary" style="text-decoration:none">
              <span>Export Word</span>
            </a>

            <a href="{_e(url_for('web.dataset_page'))}" class="btn btn-primary" style="text-decoration:none">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
              <span>Upload CSV</span>
            </a>
          </div>
        </header>

        <main class="main-content">
          {flash_html}
          {body_html}
        </main>
      </div>
    </div>

    <div id="chart-tooltip" class="chart-tooltip hidden" role="tooltip"></div>
    <script id="vyro-data" type="application/json">{_safe_json(chart_payload)}</script>
    <script type="module" src="/js/flaskCharts.js"></script>
  </body>
</html>"""


def render_overview_html(
    *,
    threshold: float,
    flows: list[dict[str, Any]],
    dataset_name: str,
    flagged_count: int,
    flagged_pct: float,
    mean_score: float,
    f1_val: float | None,
    auc_val: float | None,
    freq_window_count: int,
    top_alerts: list[dict[str, Any]],
    chart_payload: dict[str, Any],
) -> str:
    bundle = current_app.config["MODEL_BUNDLE"]
    model_loaded = bool(bundle.loaded)
    model_name = (bundle.metadata or {}).get("model", "VYRO LSTM Classifier (NumPy)")
    window_size = bundle.window_size or current_app.config["DEFAULT_WINDOW_SIZE"]
    csrf = _e(session.get("csrf_token", ""))

    if model_loaded:
        banner = (
            f'<div class="status-banner text-success">'
            f'Flask Routing Active · Trained NumPy LSTM Loaded ({_e(model_name)}) · Zero REST APIs used'
            f"</div>"
        )
    else:
        banner = (
            '<div class="status-banner text-warning">'
            'Flask Routing Active · No trained LSTM model artifacts found in '
            '<code>ml/saved_models/</code>. Place CICIDS2017 CSVs in <code>dataset/</code> '
            'and run <code>python ml/training/train_lstm.py</code>.'
            "</div>"
        )

    if f1_val is not None:
        f1_html = (
            f'<span class="kpi-value text-success tabular-nums">{f1_val * 100:.1f}%</span>'
            f'<span class="kpi-unit tabular-nums">AUC {float(auc_val or 0):.3f}</span>'
        )
        f1_meta = "Held-out LSTM test metrics"
    else:
        f1_html = '<span class="kpi-value text-muted">—</span>'
        f1_meta = "Run training for test metrics"

    if top_alerts:
        rows = []
        for f in top_alerts:
            href = _e(url_for("web.traffic_page", selected=f.get("id", "")))
            sev = str(f.get("severity", "Benign"))
            rows.append(
                f'<tr class="clickable" data-href="{href}">'
                f'<td class="mono">{_e(f.get("id"))}<div class="text-muted text-xs">{_e(f.get("timestamp"))}</div></td>'
                f'<td class="mono text-xs">{_e(f.get("srcIp"))} &rarr; {_e(f.get("dstIp"))}:{int(f.get("destinationPort", 0))}</td>'
                f'<td>{_e(f.get("predictedClass"))}</td>'
                f'<td><span class="font-semibold text-xs {_severity_class(sev)}">{_e(sev)}</span></td>'
                f'<td class="text-right mono tabular-nums">{float(f.get("anomalyScore", 0.0)):.3f}</td>'
                f"</tr>"
            )
        alerts_html = (
            '<table class="data-table"><thead><tr>'
            '<th>Flow</th><th>Source &rarr; Dest</th><th>Predicted</th><th>Severity</th><th class="text-right">Score</th>'
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    else:
        alerts_html = (
            '<div class="empty-state">No flow predictions recorded yet. Upload a CICIDS2017 CSV in '
            f'<a href="{_e(url_for("web.dataset_page"))}" class="link-btn">Dataset Lab</a> or score a single flow in '
            f'<a href="{_e(url_for("web.traffic_page"))}" class="link-btn">Traffic Analysis</a>.</div>'
        )

    body = f"""<div class="tab-panel active">
  {banner}
  <div class="kpi-strip">
    <div class="kpi-cell">
      <div class="kpi-label">Analyzed Flows</div>
      <div class="kpi-value-row"><span class="kpi-value tabular-nums">{len(flows)}</span></div>
      <div class="kpi-meta truncate">{_e(dataset_name)}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Flagged Intrusions</div>
      <div class="kpi-value-row">
        <span class="kpi-value text-danger tabular-nums">{flagged_count}</span>
        <span class="kpi-unit tabular-nums">{flagged_pct:.1f}%</span>
      </div>
      <div class="kpi-meta tabular-nums">Threshold &ge; {threshold:.2f}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Mean Anomaly Score</div>
      <div class="kpi-value-row">
        <span class="kpi-value mono tabular-nums">{mean_score:.3f}</span>
        <span class="kpi-unit">1 - P(BENIGN)</span>
      </div>
      <div class="kpi-meta tabular-nums">Window size T = {window_size}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Test-Set F1-Score</div>
      <div class="kpi-value-row">{f1_html}</div>
      <div class="kpi-meta">{f1_meta}</div>
    </div>
  </div>

  <div class="card">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">LSTM Anomaly Score Timeline</h2>
        <p class="card-sub">Sequential sliding-window LSTM anomaly scores (1 - P(BENIGN)) against the active threshold.</p>
      </div>
      <form method="POST" action="{_e(url_for('web.update_threshold_route'))}" class="timeline-controls">
        <input type="hidden" name="csrf_token" value="{csrf}" />
        <input type="hidden" name="next" value="/overview" />
        <label class="slider-control">
          <span>Threshold</span>
          <input id="flask-threshold-range" type="range" name="threshold" min="0.15" max="0.85" step="0.01" value="{threshold:.2f}" />
          <span id="flask-threshold-val" class="mono tabular-nums slider-val">{threshold:.2f}</span>
        </label>
        <button type="submit" class="btn btn-secondary">Apply</button>
      </form>
    </div>
    <div id="chart-anomaly-timeline" class="chart-box chart-tall"></div>
  </div>

  <div class="card">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">Anomaly Detection Frequency Over Flow Timestamps</h2>
        <p class="card-sub">Count of flows breaching threshold {threshold:.2f} compared with total analyzed flow volume per time window.</p>
      </div>
      <span class="mono text-xs text-muted tabular-nums">{freq_window_count} time windows</span>
    </div>
    <div id="chart-anomaly-frequency" class="chart-box chart-medium"></div>
  </div>

  <div class="grid-12">
    <div class="card col-span-5">
      <div class="card-header"><div><h2 class="card-title">Classification Distribution</h2><p class="card-sub">Predicted traffic labels across active flows.</p></div></div>
      <div id="chart-class-breakdown" class="chart-box chart-medium"></div>
    </div>
    <div class="card col-span-7">
      <div class="card-header"><div><h2 class="card-title">Highest-Scoring Intrusion Alerts</h2><p class="card-sub">Click any row to open the Traffic Analysis inspector.</p></div></div>
      <div class="table-wrap">{alerts_html}</div>
    </div>
  </div>
</div>"""
    return _render_layout(
        active_tab="overview",
        page_title="Overview",
        body_html=body,
        chart_payload=chart_payload,
    )


def render_traffic_html(
    *,
    threshold: float,
    flows: list[dict[str, Any]],
    total_filtered: int,
    all_classes: list[str],
    q: str,
    sev: str,
    cls_filter: str,
    flagged_only: bool,
    sort_key: str,
    sort_dir: str,
    selected: dict[str, Any] | None,
    guide: dict[str, Any] | None,
    required_features: list[str],
    chart_payload: dict[str, Any],
) -> str:
    csrf = _e(session.get("csrf_token", ""))
    sev_opts = "".join(
        f'<option value="{opt}"{" selected" if sev == opt else ""}>{opt}</option>'
        for opt in ("All", "Critical", "Elevated", "Low", "Benign")
    )
    cls_opts = '<option value="All">All Classes</option>' + "".join(
        f'<option value="{_e(c)}"{" selected" if cls_filter == c else ""}>{_e(c)}</option>'
        for c in all_classes
    )
    export_url = _e(
        url_for(
            "web.download_filtered_csv",
            q=q,
            sev=sev,
            cls=cls_filter,
            flagged="1" if flagged_only else "0",
            sort=sort_key,
            dir=sort_dir,
        )
    )

    if flows:
        rows = []
        for f in flows:
            f_sev = str(f.get("severity", "Benign"))
            sel_cls = " selected" if selected and f.get("id") == selected.get("id") else ""
            row_url = _e(
                url_for(
                    "web.traffic_page",
                    q=q,
                    sev=sev,
                    cls=cls_filter,
                    flagged="1" if flagged_only else "0",
                    selected=f.get("id", ""),
                )
            )
            rows.append(
                f'<tr class="clickable{sel_cls}" data-href="{row_url}">'
                f'<td class="mono">{_e(f.get("id"))}</td>'
                f'<td class="mono text-xs">{_e(f.get("srcIp"))} &rarr; {_e(f.get("dstIp"))}</td>'
                f'<td class="mono tabular-nums">{int(f.get("destinationPort", 0))}</td>'
                f'<td>{_e(f.get("predictedClass"))}</td>'
                f'<td><span class="font-semibold text-xs {_severity_class(f_sev)}">{_e(f_sev)}</span></td>'
                f'<td class="text-right mono tabular-nums">{float(f.get("anomalyScore", 0.0)):.3f}</td>'
                f'<td class="text-right mono tabular-nums">{float(f.get("confidence", 0.0)) * 100:.0f}%</td>'
                f"</tr>"
            )
        table_body = "".join(rows)
    else:
        table_body = '<tr><td colspan="7" class="empty-state">No network flows match the current filters.</td></tr>'

    if selected:
        s_sev = str(selected.get("severity", "Benign"))
        contrib_html = (
            '<div><h4 class="mini-title">Top Feature Baseline Deviations</h4>'
            '<div id="inspector-contrib-chart" class="chart-box chart-small"></div></div>'
            if selected.get("featureContributions")
            else ""
        )
        guide_html = ""
        if guide:
            actions = "".join(f"<li>{_e(a)}</li>" for a in guide.get("actions", []))
            guide_html = (
                f'<div><h4 class="mini-title">Recommended Response Playbook</h4>'
                f'<p class="card-sub" style="margin-bottom:4px">{_e(guide.get("summary", ""))}</p>'
                f'<ul class="mitigation-list">{actions}</ul></div>'
            )
        inspector_html = f"""
        <div class="inspector-header">
          <div>
            <h3 class="card-title mono">{_e(selected.get('id'))}</h3>
            <div class="inspector-meta mono">
              <span>{_e(selected.get('timestamp'))}</span><span>&middot;</span>
              <span>{_e(selected.get('protocol'))}</span><span>&middot;</span>
              <span>Port {int(selected.get('destinationPort', 0))}</span>
            </div>
          </div>
          <div class="text-right">
            <div class="mono font-semibold" style="font-size:18px">{float(selected.get('anomalyScore', 0.0)):.4f}</div>
            <span class="font-semibold text-xs {_severity_class(s_sev)}">{_e(s_sev)}</span>
          </div>
        </div>
        <div class="explanation-box">{_e(selected.get('explanation'))}</div>
        <div class="inspector-meta">
          <span>Predicted: <strong style="color:var(--text-primary)">{_e(selected.get('predictedClass'))}</strong></span><span>&middot;</span>
          <span>Ground Truth: <strong style="color:var(--text-primary)">{_e(selected.get('groundTruth'))}</strong></span><span>&middot;</span>
          <span>Confidence: <strong class="mono">{float(selected.get('confidence', 0.0)) * 100:.1f}%</strong></span>
        </div>
        {contrib_html}
        {guide_html}"""
    else:
        inspector_html = '<div class="empty-state">Select a flow record to inspect details.</div>'

    feat_inputs = "".join(
        f'<label style="display:flex;flex-direction:column;gap:3px;font-size:11px;color:var(--text-muted)">'
        f'<span>{_e(col)}</span>'
        f'<input type="number" step="any" min="0" name="feat_{_e(col)}" value="0" class="input-text" style="width:100%" />'
        f"</label>"
        for col in required_features
    )

    checked_attr = " checked" if flagged_only else ""
    body = f"""<div class="tab-panel active">
  <div class="card toolbar-card">
    <form method="GET" action="{_e(url_for('web.traffic_page'))}" class="toolbar-filters">
      <input type="search" name="q" value="{_e(q)}" class="input-text" placeholder="Search IP, port, class, ID..." />
      <select name="sev" class="input-select" aria-label="Filter by severity">{sev_opts}</select>
      <select name="cls" class="input-select" aria-label="Filter by predicted class">{cls_opts}</select>
      <label class="checkbox-label">
        <input type="checkbox" name="flagged" value="1"{checked_attr} />
        <span>Flagged only (&ge; {threshold:.2f})</span>
      </label>
      <button type="submit" class="btn btn-primary">Filter</button>
    </form>
    <a href="{export_url}" class="btn btn-secondary" style="text-decoration:none">Export CSV ({total_filtered})</a>
  </div>

  <div class="grid-12 align-start">
    <div class="card col-span-7 flush-card">
      <div class="table-scroll">
        <table class="data-table">
          <thead><tr><th>ID</th><th>Flow Tuple</th><th>Port</th><th>Predicted</th><th>Severity</th><th class="text-right">Score</th><th class="text-right">Conf.</th></tr></thead>
          <tbody>{table_body}</tbody>
        </table>
      </div>
    </div>
    <aside class="card col-span-5 inspector-card">{inspector_html}</aside>
  </div>

  <div class="card">
    <div class="card-header"><div>
      <h2 class="card-title">Analyze Single Network Flow (Form Route)</h2>
      <p class="card-sub">Submit a flow directly to <code>POST /predict</code> using the trained pure-NumPy LSTM model.</p>
    </div></div>
    <form method="POST" action="{_e(url_for('web.predict_single_route'))}" style="margin-top:14px;display:flex;flex-direction:column;gap:14px">
      <input type="hidden" name="csrf_token" value="{csrf}" />
      <div class="grid-12">
        <div class="col-span-5" style="display:flex;gap:10px;flex-wrap:wrap">
          <input type="text" name="srcIp" value="192.168.10.5" class="input-text" placeholder="Source IP" aria-label="Source IP" />
          <input type="text" name="dstIp" value="192.168.10.50" class="input-text" placeholder="Destination IP" aria-label="Destination IP" />
          <select name="protocol" class="input-select" aria-label="Protocol">
            <option value="TCP">TCP</option><option value="UDP">UDP</option><option value="ICMP">ICMP</option>
          </select>
        </div>
        <div class="col-span-7" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:8px">{feat_inputs}</div>
      </div>
      <div><button type="submit" class="btn btn-primary">Run LSTM Prediction</button></div>
    </form>
  </div>
</div>"""
    return _render_layout(
        active_tab="traffic",
        page_title="Traffic Analysis",
        body_html=body,
        chart_payload=chart_payload,
    )


def render_evaluation_html(
    *,
    threshold: float,
    metrics: dict[str, Any] | None,
    metadata: dict[str, Any],
    chart_payload: dict[str, Any],
) -> str:
    csrf = _e(session.get("csrf_token", ""))
    if metrics:
        model_label = _e(metadata.get("model", "VYRO LSTM Classifier (NumPy)"))
        banner = (
            f'<div class="status-banner text-success">'
            f"Showing real test-set evaluation metrics generated by <code>ml/training/train_lstm.py</code> ({model_label})."
            f"</div>"
        )
    else:
        banner = (
            '<div class="status-banner text-warning">'
            'No trained <code>evaluation_metrics.json</code> found yet in <code>ml/saved_models/</code>. '
            'Run <code>python ml/training/train_lstm.py</code> to generate real held-out CICIDS2017 evaluation metrics.'
            "</div>"
        )

    metrics_strip = ""
    if metrics and metrics.get("binary"):
        b = metrics["binary"]
        metrics_strip = f"""
      <div class="metrics-6">
        <div><div class="metric-item-label">Accuracy</div><div class="metric-item-val">{b['accuracy'] * 100:.2f}%</div></div>
        <div><div class="metric-item-label">Precision</div><div class="metric-item-val">{b['precision'] * 100:.2f}%</div></div>
        <div><div class="metric-item-label">Recall</div><div class="metric-item-val">{b['recall'] * 100:.2f}%</div></div>
        <div><div class="metric-item-label">F1-Score</div><div class="metric-item-val">{b['f1Score'] * 100:.2f}%</div></div>
        <div><div class="metric-item-label">ROC-AUC</div><div class="metric-item-val">{b['rocAuc']:.4f}</div></div>
        <div><div class="metric-item-label">False Pos. Rate</div><div class="metric-item-val">{b['falsePositiveRate'] * 100:.2f}%</div></div>
      </div>"""

    if metrics:
        b = metrics["binary"]
        hist_html = ""
        if (metrics.get("trainingHistory") or {}).get("loss"):
            hist_html = """
      <div class="grid-12">
        <div class="card col-span-6">
          <div class="card-header"><div><h2 class="card-title">Training vs. Validation Loss</h2><p class="card-sub">LSTM multi-class classifier cross-entropy loss per epoch.</p></div></div>
          <div id="chart-train-loss" class="chart-box chart-medium"></div>
        </div>
        <div class="card col-span-6">
          <div class="card-header"><div><h2 class="card-title">Training vs. Validation Accuracy</h2><p class="card-sub">LSTM multi-class accuracy progression per epoch.</p></div></div>
          <div id="chart-train-acc" class="chart-box chart-medium"></div>
        </div>
      </div>"""
        per_class_rows = "".join(
            f'<tr><td>{_e(c["label"])}</td>'
            f'<td class="text-right mono tabular-nums">{int(c["support"])}</td>'
            f'<td class="text-right mono tabular-nums">{float(c["precision"]) * 100:.1f}%</td>'
            f'<td class="text-right mono tabular-nums">{float(c["recall"]) * 100:.1f}%</td>'
            f'<td class="text-right mono tabular-nums">{float(c["f1"]) * 100:.1f}%</td></tr>'
            for c in metrics.get("perClassMetrics", [])
        )
        details_html = f"""{hist_html}
    <div class="grid-12">
      <div class="card col-span-7">
        <div class="card-header"><div><h2 class="card-title">Binary Anomaly ROC Curve</h2><p class="card-sub">True Positive Rate vs. False Positive Rate (AUC = {float(b['rocAuc']):.3f}).</p></div></div>
        <div id="chart-roc" class="chart-box chart-medium"></div>
      </div>
      <div class="card col-span-5">
        <div class="card-header"><div><h2 class="card-title">Binary Detection Matrix</h2><p class="card-sub">Benign vs. Intrusion counts at calibrated threshold {float(metrics.get('threshold', threshold)):.2f}.</p></div></div>
        <div class="matrix-2x2">
          <div class="matrix-tile tn"><div class="matrix-tile-label text-success">True Negative</div><div class="matrix-tile-val">{int(b['tn'])}</div><div class="matrix-tile-sub">Benign cleared</div></div>
          <div class="matrix-tile fp"><div class="matrix-tile-label text-warning">False Positive</div><div class="matrix-tile-val">{int(b['fp'])}</div><div class="matrix-tile-sub">Benign flagged</div></div>
          <div class="matrix-tile fn"><div class="matrix-tile-label text-danger">False Negative</div><div class="matrix-tile-val">{int(b['fn'])}</div><div class="matrix-tile-sub">Missed attack</div></div>
          <div class="matrix-tile tp"><div class="matrix-tile-label text-accent">True Positive</div><div class="matrix-tile-val">{int(b['tp'])}</div><div class="matrix-tile-sub">Attack detected</div></div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div><h2 class="card-title">Per-Class Precision, Recall &amp; F1-Score (%)</h2><p class="card-sub">Multi-class LSTM classification performance grouped by CICIDS2017 attack category.</p></div></div>
      <div id="chart-per-class" class="chart-box chart-medium"></div>
      <div class="report-divider">
        <h3 class="mini-title">Classification Report</h3>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>Class Label</th><th class="text-right">Support</th><th class="text-right">Precision</th><th class="text-right">Recall</th><th class="text-right">F1-Score</th></tr></thead>
            <tbody>{per_class_rows}</tbody>
          </table>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-header card-header-wrap">
        <div>
          <h2 class="card-title">Multi-Class Confusion Matrix</h2>
          <p class="card-sub">Includes every actual and predicted class with exact row Support, column Predicted Totals, and diagonal accuracy verification.</p>
        </div>
        <div class="segmented-group" id="cm-mode-group" role="group" aria-label="Confusion matrix display mode">
          <button type="button" class="seg-btn active" data-cmmode="counts">Counts</button>
          <button type="button" class="seg-btn" data-cmmode="percent">Row %</button>
        </div>
      </div>
      <div id="confusion-matrix-wrap" class="table-wrap"></div>
    </div>
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Feature Correlation Matrix (Pearson r)</h2>
          <p class="card-sub">Computed on held-out test split features saved inside <code>evaluation_metrics.json</code>.</p>
        </div>
      </div>
      <div id="correlation-matrix-wrap" class="table-wrap"></div>
    </div>"""
    else:
        details_html = (
            '<div class="card"><div class="empty-state">'
            'Train the pure-NumPy LSTM model with <code>python ml/training/train_lstm.py</code> '
            'to view held-out ROC, loss/accuracy curves, confusion matrix, and classification report.'
            "</div></div>"
        )

    body = f"""<div class="tab-panel active">
  {banner}
  <div class="card">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">Operating Threshold Calibration</h2>
        <p class="card-sub">Update the LSTM anomaly score threshold (1 - P(BENIGN)) via Flask form routing.</p>
      </div>
      <form method="POST" action="{_e(url_for('web.update_threshold_route'))}" class="slider-control">
        <input type="hidden" name="csrf_token" value="{csrf}" />
        <input type="hidden" name="next" value="/evaluation" />
        <input id="flask-threshold-range" type="range" name="threshold" min="0.15" max="0.85" step="0.01" value="{threshold:.2f}" class="slider-wide" />
        <span id="flask-threshold-val" class="mono text-sm font-semibold tabular-nums slider-val">{threshold:.2f}</span>
        <button type="submit" class="btn btn-secondary">Apply</button>
      </form>
    </div>
    {metrics_strip}
  </div>
  {details_html}
</div>"""
    return _render_layout(
        active_tab="evaluation",
        page_title="Model Evaluation",
        body_html=body,
        chart_payload=chart_payload,
    )


def render_history_html(
    *,
    status_filter: str,
    items: list[dict[str, Any]],
    total: int,
    open_alerts: int,
    chart_payload: dict[str, Any],
) -> str:
    csrf = _e(session.get("csrf_token", ""))

    def _seg_cls(key: str) -> str:
        return "seg-btn active" if status_filter == key else "seg-btn"

    if items:
        rows = []
        for item in items:
            sev = str(item.get("severity", "Benign"))
            is_ack = bool(item.get("alertAcknowledged"))
            is_anom = bool(item.get("isAnomaly"))
            if is_ack:
                status_html = '<span class="text-success">Acknowledged</span>'
            elif is_anom:
                status_html = '<span class="text-danger">Open Alert</span>'
            else:
                status_html = '<span class="text-muted">Logged</span>'

            if is_anom:
                toggle_url = _e(url_for("web.toggle_history_alert", record_id=int(item["id"])))
                next_ack = "0" if is_ack else "1"
                btn_lbl = "Reopen" if is_ack else "Acknowledge"
                action_html = (
                    f'<form method="POST" action="{toggle_url}" style="display:inline">'
                    f'<input type="hidden" name="csrf_token" value="{csrf}" />'
                    f'<input type="hidden" name="acknowledged" value="{next_ack}" />'
                    f'<input type="hidden" name="status_back" value="{_e(status_filter)}" />'
                    f'<button type="submit" class="btn btn-secondary">{btn_lbl}</button>'
                    f"</form>"
                )
            else:
                action_html = '<span class="text-muted text-xs">—</span>'

            ts = str(item.get("createdAt", ""))[:19].replace("T", " ")
            rows.append(
                f"<tr>"
                f'<td class="mono text-xs">{_e(ts)}</td>'
                f'<td class="mono text-xs">{_e(item.get("flowId"))}<div class="text-muted">{_e(item.get("srcIp"))}:{int(item.get("destinationPort", 0))}</div></td>'
                f'<td>{_e(item.get("predictedClass"))}</td>'
                f'<td><span class="font-semibold text-xs {_severity_class(sev)}">{_e(sev)}</span></td>'
                f'<td class="text-right mono tabular-nums">{float(item.get("anomalyScore", 0.0)):.3f}</td>'
                f"<td>{status_html}</td>"
                f'<td class="text-right">{action_html}</td>'
                f"</tr>"
            )
        table_html = (
            '<table class="data-table"><thead><tr>'
            '<th>Time</th><th>Flow</th><th>Predicted</th><th>Severity</th><th class="text-right">Score</th><th>Status</th><th class="text-right">Action</th>'
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )
    else:
        table_html = '<div class="empty-state">No records match this filter.</div>'

    body = f"""<div class="tab-panel active">
  <div class="card">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">Prediction History &amp; Alert Management</h2>
        <p class="card-sub">Stored in local JSON history file ({total} matching records, {open_alerts} open alerts).</p>
      </div>
      <div class="toolbar-actions">
        <div class="segmented-group">
          <a href="{_e(url_for('web.history_page', status='all'))}" class="{_seg_cls('all')}" style="text-decoration:none">All</a>
          <a href="{_e(url_for('web.history_page', status='open'))}" class="{_seg_cls('open')}" style="text-decoration:none">Open Alerts ({open_alerts})</a>
          <a href="{_e(url_for('web.history_page', status='acknowledged'))}" class="{_seg_cls('acknowledged')}" style="text-decoration:none">Acknowledged</a>
        </div>
        <a href="{_e(url_for('web.history_page', status=status_filter))}" class="btn btn-secondary" style="text-decoration:none">Refresh</a>
        <form method="POST" action="{_e(url_for('web.clear_history_route'))}" style="display:inline">
          <input type="hidden" name="csrf_token" value="{csrf}" />
          <button type="submit" class="btn btn-danger-outline">Clear</button>
        </form>
      </div>
    </div>
    <div class="table-wrap">{table_html}</div>
  </div>
</div>"""
    return _render_layout(
        active_tab="history",
        page_title="Alerts & History",
        body_html=body,
        chart_payload=chart_payload,
    )


def render_dataset_html(
    *,
    threshold: float,
    required_features: list[str],
    summary: dict[str, Any] | None,
    class_balance: list[dict[str, Any]],
    chart_payload: dict[str, Any],
) -> str:
    csrf = _e(session.get("csrf_token", ""))
    clear_btn = (
        f'<form method="POST" action="{_e(url_for("web.reset_dataset_route"))}" style="display:inline">'
        f'<input type="hidden" name="csrf_token" value="{csrf}" />'
        f'<button type="submit" class="btn btn-secondary">Clear Active Batch</button>'
        f"</form>"
        if summary
        else ""
    )
    kpi_html = ""
    if summary:
        kpi_html = f"""
  <div class="kpi-strip">
    <div class="kpi-cell"><div class="kpi-label">Rows Read</div><div class="kpi-value-row"><span class="kpi-value tabular-nums">{int(summary.get('totalRowsRead', 0))}</span></div><div class="kpi-meta truncate">{_e(summary.get('datasetName', ''))}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Valid Unique Rows</div><div class="kpi-value-row"><span class="kpi-value text-success tabular-nums">{int(summary.get('validRowsKept', 0))}</span></div><div class="kpi-meta tabular-nums">{int(summary.get('duplicatesRemoved', 0))} duplicates removed</div></div>
    <div class="kpi-cell"><div class="kpi-label">Sanitized Values</div><div class="kpi-value-row"><span class="kpi-value tabular-nums">{int(summary.get('sanitizedInfValues', 0))}</span></div><div class="kpi-meta tabular-nums">{int(summary.get('droppedNaRows', 0))} invalid rows dropped</div></div>
    <div class="kpi-cell"><div class="kpi-label">Flagged Anomalies</div><div class="kpi-value-row"><span class="kpi-value text-danger tabular-nums">{int(summary.get('flaggedAnomalies', 0))}</span></div><div class="kpi-meta">Threshold {float(summary.get('threshold', threshold)):.2f}</div></div>
  </div>"""

    schema_rows = "".join(
        f'<div class="schema-row"><span>{_e(feat)}</span><span class="mono text-muted">f_{idx:02d}</span></div>'
        for idx, feat in enumerate(required_features, start=1)
    )

    body = f"""<div class="tab-panel active">
  <div class="card">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">CICIDS2017 Dataset Ingestion</h2>
        <p class="card-sub">Upload any CICIDS2017 CSV capture directly via HTML form submission (<code>POST /upload</code>).</p>
      </div>
      <div class="toolbar-actions">
        <a href="{_e(url_for('web.download_sample_csv'))}" class="btn btn-secondary" style="text-decoration:none">Sample CSV</a>
        {clear_btn}
      </div>
    </div>
    <form method="POST" action="{_e(url_for('web.upload_csv_route'))}" enctype="multipart/form-data" style="margin-top:16px">
      <input type="hidden" name="csrf_token" value="{csrf}" />
      <label class="dropzone" style="display:block;margin-top:0">
        <input type="file" name="file" accept=".csv,text/csv" required style="margin-bottom:10px" />
        <p class="dropzone-title">Choose a CICIDS2017 CSV file and submit</p>
        <p class="dropzone-sub">Strips UTF-8 BOM, trims header spaces, sanitizes Infinity/NaN, deduplicates rows, and validates required feature order.</p>
      </label>
      <div style="margin-top:12px">
        <button type="submit" class="btn btn-primary">Upload &amp; Analyze with LSTM</button>
      </div>
    </form>
  </div>
  {kpi_html}
  <div class="grid-12">
    <div class="card col-span-6">
      <div class="card-header"><div><h2 class="card-title">Predicted Class Balance</h2><p class="card-sub">{len(class_balance)} traffic classes in active flows.</p></div></div>
      <div id="chart-dataset-balance" class="chart-box chart-medium"></div>
    </div>
    <div class="card col-span-6">
      <div class="card-header"><div><h2 class="card-title">Active CICIDS2017 Feature Schema</h2><p class="card-sub">{len(required_features)} numeric features shared identically between training and inference.</p></div></div>
      <div class="schema-grid">{schema_rows}</div>
    </div>
  </div>
</div>"""
    return _render_layout(
        active_tab="dataset",
        page_title="Dataset Lab",
        body_html=body,
        chart_payload=chart_payload,
    )



def render_status_html(
    *,
    page_title: str,
    threshold: float,
    store_ok: bool,
    bundle: dict[str, Any],
    chart_payload: dict[str, Any],
) -> str:
    store_cls = "text-success" if store_ok else "text-danger"
    store_lbl = "Ready" if store_ok else "Unavailable"
    m_loaded = bool(bundle.get("model_loaded"))
    m_cls = "text-success" if m_loaded else "text-warning"
    m_lbl = "Loaded" if m_loaded else "Not Trained / Missing"
    missing = bundle.get("missing_artifacts") or []
    missing_txt = ", ".join(missing) if missing else "None"

    body = f"""<div class="tab-panel active">
  <div class="card">
    <div class="card-header"><div>
      <h2 class="card-title">VYRO System Status</h2>
      <p class="card-sub">Served via Flask page routing (<code>GET /status</code>) with pure HTML, JSON history store, and NumPy LSTM.</p>
    </div></div>
    <div class="table-wrap">
      <table class="data-table">
        <tbody>
          <tr><td>JSON History Store</td><td class="{store_cls} font-semibold">{store_lbl}</td></tr>
          <tr><td>Trained NumPy LSTM Model</td><td class="{m_cls} font-semibold">{m_lbl}</td></tr>
          <tr><td>Model Name</td><td class="mono">{_e(bundle.get('model_name') or '—')}</td></tr>
          <tr><td>Active Threshold</td><td class="mono">{threshold:.2f}</td></tr>
          <tr><td>Missing Artifacts</td><td class="mono text-xs">{_e(missing_txt)}</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</div>"""
    return _render_layout(
        active_tab="overview",
        page_title=page_title,
        body_html=body,
        chart_payload=chart_payload,
    )


def render_reports_html(
    *,
    threshold: float,
    dataset_name: str,
    flows: list[dict[str, Any]],
    class_counts: list[dict[str, Any]],
    metrics: dict[str, Any] | None,
    open_alerts: int,
    ack_alerts: int,
    chart_payload: dict[str, Any],
) -> str:
    total = len(flows)
    flagged = sum(1 for f in flows if f.get("isAnomalyPredicted"))
    critical = sum(1 for f in flows if f.get("severity") == "Critical")
    b = (metrics or {}).get("binary") or {}
    f1_str = f"{float(b['f1Score']) * 100:.1f}%" if "f1Score" in b else "N/A"
    auc_str = f"{float(b['rocAuc']):.3f}" if "rocAuc" in b else "N/A"

    max_c = max(1, max((int(c.get("count", 0)) for c in class_counts), default=1))
    dist_rows = "".join(
        f'<div class="dist-bar-row">'
        f'<span class="truncate">{_e(c.get("label"))}</span>'
        f'<span class="dist-bar-track"><span class="dist-bar-fill" style="width:{max(2.0, int(c.get("count", 0)) / max_c * 100.0):.1f}%;background:{"#10b981" if c.get("label") == "BENIGN" else "#38bdf8"}"></span></span>'
        f'<span class="mono text-right tabular-nums text-muted">{int(c.get("count", 0))} ({float(c.get("percentage", 0.0)):.1f}%)</span>'
        f'</div>'
        for c in class_counts[:10]
    ) or '<div class="empty-state">No flow records stored yet. Upload a CSV in Dataset Lab first.</div>'

    top_rows = "".join(
        f'<tr>'
        f'<td class="mono text-xs">{_e(f.get("id"))} · {_e(f.get("timestamp"))}</td>'
        f'<td class="mono text-xs">{_e(f.get("srcIp"))} &rarr; {_e(f.get("dstIp"))}:{int(f.get("destinationPort", 0))}</td>'
        f'<td>{_e(f.get("predictedClass"))}</td>'
        f'<td><span class="font-semibold text-xs {_severity_class(str(f.get("severity", "Benign")))}">{_e(f.get("severity"))}</span></td>'
        f'<td class="text-right mono tabular-nums">{float(f.get("anomalyScore", 0.0)):.3f}</td>'
        f'</tr>'
        for f in sorted(flows, key=lambda x: float(x.get("anomalyScore", 0.0)), reverse=True)[:10]
    ) or '<tr><td colspan="5" class="text-muted" style="text-align:center;padding:24px">No incident records available yet.</td></tr>'

    body = f"""<div class="tab-panel active">
  <div class="card no-print">
    <div class="card-header card-header-wrap">
      <div>
        <h2 class="card-title">Automated Executive SOC PDF Report</h2>
        <p class="card-sub">Generated server-side in pure Python stdlib (zero external libraries or REST APIs).</p>
      </div>
      <div class="toolbar-actions">
        <a href="{_e(url_for('web.download_executive_pdf'))}" class="btn btn-primary" style="text-decoration:none">Download PDF Report</a>
        <a href="{_e(url_for('web.download_executive_docx'))}" class="btn btn-success" style="text-decoration:none">Download Word (.docx)</a>
        <a href="{_e(url_for('web.download_metrics_csv'))}" class="btn btn-secondary" style="text-decoration:none">Metrics CSV</a>
        <a href="{_e(url_for('web.download_metrics_json'))}" class="btn btn-secondary" style="text-decoration:none">Metrics JSON</a>
      </div>
    </div>
    <form method="GET" action="{_e(url_for('web.download_executive_pdf'))}" class="report-config-grid">
      <label class="field-group">
        <span class="field-label">Report Title</span>
        <input name="title" type="text" class="input-text" style="width:100%" value="Executive SOC Incident Summary Report" />
      </label>
      <label class="field-group">
        <span class="field-label">Organization</span>
        <input name="org" type="text" class="input-text" style="width:100%" value="Enterprise Security Operations Center" />
      </label>
      <label class="field-group">
        <span class="field-label">Prepared By</span>
        <input name="analyst" type="text" class="input-text" style="width:100%" value="Tier-2 SOC Analyst" />
      </label>
      <div style="grid-column:1 / -1">
        <button type="submit" class="btn btn-primary">Generate Custom PDF</button>
      </div>
    </form>
  </div>

  <article class="card report-sheet">
    <div class="report-sheet-banner">
      <div class="report-sheet-eyebrow">VYRO Security Operations Center · Flask Server Report</div>
      <div class="report-sheet-title">Executive SOC Incident Summary Report</div>
      <div class="report-sheet-meta">Source: {_e(dataset_name)} · Threshold: {threshold:.2f} · Open: {open_alerts} · Acknowledged: {ack_alerts}</div>
    </div>
    <div class="report-kpi-grid">
      <div class="report-kpi-box"><div class="kpi-label">Analyzed Flows</div><div class="kpi-value mono tabular-nums" style="font-size:20px;margin-top:4px">{total}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Flagged Intrusions</div><div class="kpi-value text-danger mono tabular-nums" style="font-size:20px;margin-top:4px">{flagged}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Critical Alerts</div><div class="kpi-value text-danger mono tabular-nums" style="font-size:20px;margin-top:4px">{critical}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Test F1 / AUC</div><div class="kpi-value text-success mono tabular-nums" style="font-size:20px;margin-top:4px">{f1_str} / {auc_str}</div></div>
    </div>
    <div class="report-section">
      <h3>Traffic Classification Distribution</h3>
      {dist_rows}
    </div>
    <div class="report-section">
      <h3>Highest-Risk Incidents</h3>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Flow</th><th>Source &rarr; Dest</th><th>Predicted</th><th>Severity</th><th class="text-right">Score</th></tr></thead>
          <tbody>{top_rows}</tbody>
        </table>
      </div>
    </div>
  </article>
</div>"""
    return _render_layout(
        active_tab="reports",
        page_title="Executive Reports",
        body_html=body,
        chart_payload=chart_payload,
    )
