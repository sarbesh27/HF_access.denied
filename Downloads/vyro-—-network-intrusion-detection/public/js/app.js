// VYRO — Pure JavaScript Dashboard Controller (Preview Mode)
// Uses pure client-side URL routing (/overview, /traffic, /evaluation, /history, /dataset, /notebook).
// Zero REST API calls or fetch() requests. Locally, Python Flask renders all routes server-side.

import {
  FEATURE_KEYS,
  WINDOW_SIZE,
  runLstmPipeline,
  applyThreshold,
  evaluateFlows,
  computeCorrelationMatrix,
  buildPreprocessingSummary,
  parseCicidsCsv,
  generateCicidsBenchmarkFlows,
  generateRealtimeFlow,
  MITIGATION_GUIDE,
} from './previewEngine.js';

import {
  escapeHtml,
  hideTooltip,
  renderAreaChart,
  renderMultiLineChart,
  renderHorizontalBarChart,
  renderGroupedBarChart,
  renderConfusionMatrix,
  renderCorrelationMatrix,
  renderRealWorldGeoMap,
  disposeFlatMap,
  renderMiniSparkline,
  renderPostureGauge,
  renderBandwidthChart,
  renderReportDonut,
} from './charts.js';

import {
  SOC_HUB,
  createSocTelemetryState,
  simulateSocTick,
  getDefconStatus,
  getVectorPercentages,
  formatRelAge,
} from './socTelemetry.js';

import {
  determinePosture,
  generateSocPdfBytes,
  generateWordDocBlob,
  buildMetricsCsv,
  buildMetricsJson,
} from './socReport.js';

const TAB_TITLES = {
  overview: 'Overview',
  geo: 'Geo-Telemetry',
  traffic: 'SIEM Logs',
  ngfw: 'NGFW Control',
  evaluation: 'Model Evaluation',
  history: 'Alert Queue',
  reports: 'Executive Reports',
  dataset: 'Dataset Lab',
};

const SEVERITY_COLORS = {
  Critical: '#ef4444',
  Elevated: '#f59e0b',
  Low: '#38bdf8',
  Benign: '#10b981',
};

const initialRaw = generateCicidsBenchmarkFlows();
const initialScored = runLstmPipeline(initialRaw, 0.45);

const state = {
  activeTab: 'overview',
  dark: true,
  threshold: 0.45,
  rawFlows: initialRaw,
  scoredFlows: initialScored,
  summary: buildPreprocessingSummary(initialScored),
  visibleCount: initialScored.length,
  selectedFlowId: initialScored.find((f) => f.isAnomalyPredicted)?.id || initialScored[0]?.id || null,
  realMetrics: null,
  // Replay state
  isReplaying: false,
  replayTimer: null,
  // Live feed state (continuous real-time attack simulation ON by default)
  liveActive: true,
  liveScenario: 'mixed',
  liveRateMs: 1100,
  liveSeq: 0,
  liveTimer: null,
  clockTimer: null,
  liveEventTimes: [],
  streamFilter: 'all',
  siemFilter: 'ALL',
  siemSearch: '',
  geoAutoRotate: true,
  geoCenterTarget: null,
  soc: createSocTelemetryState(),
  // Alert system
  audioEnabled: false,
  alertDropdownOpen: false,
  // Traffic filters
  searchQuery: '',
  severityFilter: 'All',
  classFilter: 'All',
  flaggedOnly: false,
  sortKey: 'anomalyScore',
  sortDir: 'desc',
  // Confusion matrix display mode
  cmMode: 'counts',
  // History state
  historyItems: [],
  historyFilter: 'all',
  historyError: null,
  localSessionHistory: [],
  // Report configuration
  reportConfig: {
    title: 'Executive SOC Incident Summary Report',
    organization: 'Enterprise Security Operations Center',
    analyst: 'Tier-2 SOC Lead',
    sections: {
      distribution: true,
      confusion: true,
      correlation: true,
      incidents: true,
      mitigations: true,
    },
  },
  // Dataset messages
  datasetError: null,
  datasetWarning: null,
};

function $(id) {
  return document.getElementById(id);
}

function getVisibleFlows() {
  const sliced = state.scoredFlows.slice(0, Math.min(state.visibleCount, state.scoredFlows.length));
  return sliced;
}

function formatNumber(n, digits = 0) {
  const v = Number(n);
  if (!Number.isFinite(v)) return '0';
  return digits > 0 ? v.toFixed(digits) : Math.round(v).toLocaleString();
}

function csvCell(val) {
  const s = String(val == null ? '' : val);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function severityBadgeHtml(sev) {
  const color = SEVERITY_COLORS[sev] || '#64748b';
  return `<span style="color:${escapeHtml(color)};font-weight:600;font-size:12px">${escapeHtml(sev)}</span>`;
}

function buildEngineStatusText() {
  return {
    cls: 'text-muted',
    text: 'Preview Mode (URL Routing Active · Zero APIs) — Run `python backend\\app.py` locally to use Flask routing, pure HTML forms, trained NumPy LSTM scoring, and JSON history.',
  };
}

function syncThresholdsUI() {
  const valStr = state.threshold.toFixed(2);
  const ov = $('overview-threshold');
  const ovv = $('overview-threshold-val');
  const ev = $('eval-threshold');
  const evv = $('eval-threshold-val');
  if (ov) ov.value = valStr;
  if (ovv) ovv.textContent = valStr;
  if (ev) ev.value = valStr;
  if (evv) evv.textContent = valStr;
  const fl = $('traffic-flagged-label');
  if (fl) fl.textContent = `Flagged only (>= ${valStr})`;
}

function updateThreshold(newThreshold) {
  const clamped = Math.max(0.15, Math.min(0.85, Number(newThreshold) || 0.45));
  state.threshold = Number(clamped.toFixed(2));
  state.scoredFlows = applyThreshold(state.scoredFlows, state.threshold);
  syncThresholdsUI();
  renderActiveTab();
  updateSidebarFooter();
}

function updateSidebarFooter() {
  const label = $('sidebar-engine-label');
  const meta = $('sidebar-flow-meta');
  if (label) {
    label.textContent = state.liveActive ? 'Live Monitoring Active' : 'Preview Mode (Routing)';
    label.className = state.liveActive ? 'sidebar-footer-title text-success' : 'sidebar-footer-title';
  }
  if (meta) {
    meta.textContent = `${state.scoredFlows.length.toLocaleString()} flows · T = ${WINDOW_SIZE}`;
  }
  $('sidebar-live-dot')?.classList.toggle('hidden', !state.liveActive);

  const openAlerts = state.scoredFlows.filter((f) => f.isAnomalyPredicted && !isLocalAcknowledged(f.id)).length;
  const badge = $('sidebar-alert-count');
  const topBadge = $('topbar-alert-count');
  if (badge) {
    badge.textContent = String(openAlerts);
    badge.classList.toggle('hidden', openAlerts <= 0);
  }
  if (topBadge) {
    topBadge.textContent = openAlerts > 99 ? '99+' : String(openAlerts);
    topBadge.classList.toggle('hidden', openAlerts <= 0);
  }
  if (state.alertDropdownOpen) renderAlertDropdown();
}

function isLocalAcknowledged(id) {
  const entry = state.localSessionHistory.find((r) => r.flowId === id);
  return Boolean(entry && entry.alertAcknowledged);
}

function setFlowAcknowledged(flowId, next) {
  const existing = state.localSessionHistory.find((r) => r.flowId === flowId);
  if (existing) existing.alertAcknowledged = Boolean(next);
  else state.localSessionHistory.push({ flowId, alertAcknowledged: Boolean(next) });
  updateSidebarFooter();
}

function acknowledgeAllOpenAlerts() {
  state.scoredFlows.forEach((f) => {
    if (f.isAnomalyPredicted) {
      const existing = state.localSessionHistory.find((r) => r.flowId === f.id);
      if (existing) existing.alertAcknowledged = true;
      else state.localSessionHistory.push({ flowId: f.id, alertAcknowledged: true });
    }
  });
  updateSidebarFooter();
  if (state.activeTab === 'history') renderHistory();
  if (state.activeTab === 'overview') renderOverview();
  if (state.activeTab === 'live') renderLiveMonitor();
}

let _audioCtx = null;
function playCriticalPing() {
  if (!state.audioEnabled) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    if (!_audioCtx) _audioCtx = new AudioCtx();
    const now = _audioCtx.currentTime;
    const osc = _audioCtx.createOscillator();
    const gain = _audioCtx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(784, now);
    osc.frequency.exponentialRampToValueAtTime(523, now + 0.14);
    gain.gain.setValueAtTime(0.06, now);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.22);
    osc.connect(gain);
    gain.connect(_audioCtx.destination);
    osc.start(now);
    osc.stop(now + 0.23);
  } catch {
    // Audio playback may be blocked until user gesture
  }
}

function pushAlertToast(flow) {
  const container = $('toast-container');
  if (!container || !flow || (flow.severity !== 'Critical' && flow.severity !== 'Elevated')) return;
  if (container.children.length >= 4) {
    container.firstElementChild?.remove();
  }
  const el = document.createElement('div');
  el.className = `soc-toast sev-${flow.severity}`;
  const color = SEVERITY_COLORS[flow.severity] || '#ef4444';
  el.innerHTML = `<div class="soc-toast-head">
      <strong style="color:${color}">${escapeHtml(flow.severity)} Alert · ${escapeHtml(flow.predictedClass)}</strong>
      <button type="button" class="link-btn" data-toast-close="1" style="text-decoration:none">&times;</button>
    </div>
    <div class="soc-toast-body">${escapeHtml(flow.srcIp)} &rarr; ${escapeHtml(flow.dstIp)}:${escapeHtml(flow.features?.destinationPort ?? 0)} · score ${flow.anomalyScore.toFixed(3)}</div>
    <div class="soc-toast-actions">
      <button type="button" class="link-btn" data-toast-inspect="1">Inspect Flow</button>
      <button type="button" class="link-btn" data-toast-ack="1">Acknowledge</button>
    </div>`;
  container.appendChild(el);
  if (flow.severity === 'Critical') playCriticalPing();

  const remove = () => el.remove();
  el.querySelector('[data-toast-close]')?.addEventListener('click', remove);
  el.querySelector('[data-toast-inspect]')?.addEventListener('click', () => {
    state.selectedFlowId = flow.id;
    switchTab('traffic');
    remove();
  });
  el.querySelector('[data-toast-ack]')?.addEventListener('click', () => {
    setFlowAcknowledged(flow.id, true);
    if (state.activeTab === 'history') renderHistory();
    remove();
  });
  window.setTimeout(remove, 6000);
}

function renderAlertDropdown() {
  const list = $('alert-dropdown-list');
  if (!list) return;
  const open = state.scoredFlows
    .filter((f) => f.isAnomalyPredicted && !isLocalAcknowledged(f.id))
    .sort((a, b) => b.anomalyScore - a.anomalyScore)
    .slice(0, 8);
  if (open.length === 0) {
    list.innerHTML = '<div class="empty-state" style="padding:24px 14px">No open unacknowledged alerts.</div>';
    return;
  }
  list.innerHTML = open
    .map(
      (f) => `<div class="alert-drop-item">
        <div class="alert-drop-top">
          <span class="font-semibold">${escapeHtml(f.predictedClass)}</span>
          ${severityBadgeHtml(f.severity)}
        </div>
        <div class="alert-drop-meta">${escapeHtml(f.srcIp)}:${escapeHtml(f.features?.destinationPort ?? 0)} · ${f.anomalyScore.toFixed(3)} · ${escapeHtml(f.timestamp)}</div>
        <div class="alert-drop-actions">
          <button type="button" class="link-btn" data-drop-inspect="${escapeHtml(f.id)}">Inspect</button>
          <button type="button" class="link-btn" data-drop-ack="${escapeHtml(f.id)}">Acknowledge</button>
        </div>
      </div>`
    )
    .join('');

  list.querySelectorAll('[data-drop-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedFlowId = btn.getAttribute('data-drop-inspect');
      state.alertDropdownOpen = false;
      $('alert-dropdown')?.classList.add('hidden');
      $('alert-bell-btn')?.setAttribute('aria-expanded', 'false');
      switchTab('traffic');
    });
  });
  list.querySelectorAll('[data-drop-ack]').forEach((btn) => {
    btn.addEventListener('click', () => {
      setFlowAcknowledged(btn.getAttribute('data-drop-ack'), true);
      if (state.activeTab === 'history') renderHistory();
    });
  });
}

function getTopSourceHosts(flows, limit = 6) {
  const map = new Map();
  for (const f of flows) {
    if (!f.isAnomalyPredicted) continue;
    const ip = f.srcIp || 'unknown';
    let entry = map.get(ip);
    if (!entry) {
      entry = { srcIp: ip, count: 0, critical: 0, peakScore: 0, topClass: f.predictedClass, classes: new Map() };
      map.set(ip, entry);
    }
    entry.count += 1;
    if (f.severity === 'Critical') entry.critical += 1;
    if (f.anomalyScore > entry.peakScore) entry.peakScore = f.anomalyScore;
    entry.classes.set(f.predictedClass, (entry.classes.get(f.predictedClass) || 0) + 1);
  }
  const ranked = Array.from(map.values()).map((entry) => {
    let bestClass = entry.topClass;
    let bestCount = -1;
    entry.classes.forEach((cnt, lbl) => {
      if (cnt > bestCount) { bestCount = cnt; bestClass = lbl; }
    });
    return { srcIp: entry.srcIp, count: entry.count, critical: entry.critical, peakScore: entry.peakScore, topClass: bestClass };
  });
  ranked.sort((a, b) => b.critical - a.critical || b.count - a.count || b.peakScore - a.peakScore);
  return ranked.slice(0, limit);
}

function renderTopSourcesTable(container, flows, limit = 6) {
  if (!container) return;
  const hosts = getTopSourceHosts(flows, limit);
  if (hosts.length === 0) {
    container.innerHTML = '<div class="empty-state">No offending source IPs detected at current threshold.</div>';
    return;
  }
  container.innerHTML = `<table class="data-table">
    <thead>
      <tr>
        <th>Source IP</th>
        <th>Primary Vector</th>
        <th class="text-right">Flagged</th>
        <th class="text-right">Critical</th>
        <th class="text-right">Peak Score</th>
      </tr>
    </thead>
    <tbody>
      ${hosts
        .map(
          (h) => `<tr class="clickable" data-filter-ip="${escapeHtml(h.srcIp)}">
            <td class="mono">${escapeHtml(h.srcIp)}</td>
            <td>${escapeHtml(h.topClass)}</td>
            <td class="text-right mono tabular-nums">${h.count}</td>
            <td class="text-right mono tabular-nums ${h.critical > 0 ? 'text-danger' : 'text-muted'}">${h.critical}</td>
            <td class="text-right mono tabular-nums">${h.peakScore.toFixed(3)}</td>
          </tr>`
        )
        .join('')}
    </tbody>
  </table>`;
  container.querySelectorAll('tr[data-filter-ip]').forEach((tr) => {
    tr.addEventListener('click', () => {
      const ip = tr.getAttribute('data-filter-ip') || '';
      state.searchQuery = ip;
      const input = $('traffic-search');
      if (input) input.value = ip;
      switchTab('traffic');
    });
  });
}

function useHashRouting() {
  return (
    window.location.protocol === 'file:' ||
    window.location.pathname.toLowerCase().endsWith('.html')
  );
}

function getInitialTab() {
  const hashClean = String(window.location.hash || '').replace(/^#\/?/, '').trim().toLowerCase();
  if (hashClean && TAB_TITLES[hashClean]) return hashClean;
  return tabFromPathname(window.location.pathname);
}

function tabFromPathname(pathname) {
  const clean = String(pathname || '/').replace(/^\/+|\/+$/g, '').toLowerCase();
  if (!clean || clean === 'index.html') return 'overview';
  return TAB_TITLES[clean] ? clean : 'overview';
}

function switchTab(tabId, updateUrl = true) {
  if (!TAB_TITLES[tabId]) return;
  hideTooltip();
  state.activeTab = tabId;
  if (updateUrl) {
    if (useHashRouting()) {
      const targetHash = `#${tabId}`;
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash;
      }
    } else if (window.history && window.history.pushState) {
      const targetPath = `/${tabId}`;
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ tab: tabId }, '', targetPath);
      }
    }
  }
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-tab') === tabId);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabId}`);
  });
  const titleEl = $('page-title');
  if (titleEl) titleEl.textContent = TAB_TITLES[tabId];
  if (tabId !== 'overview') disposeFlatMap($('chart-geo-map'));
  if (tabId !== 'geo') disposeFlatMap($('chart-geo-map-expanded'));
  closeMobileDrawer();
  renderActiveTab();
}

function openMobileDrawer() {
  $('sidebar')?.classList.add('open');
  $('drawer-backdrop')?.classList.remove('hidden');
}

function closeMobileDrawer() {
  $('sidebar')?.classList.remove('open');
  $('drawer-backdrop')?.classList.add('hidden');
}

function toggleTheme() {
  state.dark = !state.dark;
  document.documentElement.classList.toggle('dark', state.dark);
  $('theme-icon-sun')?.classList.toggle('hidden', !state.dark);
  $('theme-icon-moon')?.classList.toggle('hidden', state.dark);
  renderActiveTab();
}

// Compute anomaly detection frequency buckets chronologically across flow timestamps
function buildFrequencyBuckets(flows) {
  if (!flows || flows.length === 0) return [];
  const targetBuckets = Math.min(20, Math.max(6, Math.ceil(flows.length / 6)));
  const bucketSize = Math.max(1, Math.ceil(flows.length / targetBuckets));
  const buckets = [];
  for (let i = 0; i < flows.length; i += bucketSize) {
    const slice = flows.slice(i, i + bucketSize);
    const anomalies = slice.filter((f) => f.anomalyScore >= state.threshold).length;
    const firstTs = slice[0].timestamp || `#${i + 1}`;
    const lastTs = slice[slice.length - 1].timestamp || `#${i + slice.length}`;
    buckets.push({
      label: firstTs,
      range: firstTs === lastTs ? firstTs : `${firstTs} – ${lastTs}`,
      anomalies,
      total: slice.length,
    });
  }
  return buckets;
}

function updateTopbarTelemetry() {
  const soc = state.soc;
  const defcon = getDefconStatus(soc);
  const badge = $('defcon-badge');
  if (badge) {
    badge.textContent = defcon.level;
    badge.className = `defcon-pill ${defcon.cls}`;
  }
  const liveBtn = $('cmd-live-toggle-btn');
  const liveLbl = $('cmd-live-toggle-label');
  if (liveBtn && liveLbl) {
    liveBtn.classList.toggle('active', state.liveActive);
    liveLbl.textContent = state.liveActive ? 'LIVE STREAM' : 'PAUSED';
  }
  const clockEl = $('soc-clock');
  if (clockEl) {
    clockEl.textContent = `${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`;
  }
}

function formatActionTagClass(action) {
  const a = String(action || '').toUpperCase();
  if (a === 'DROPPED' || a === 'BLOCKED' || a === 'DENY' || a === 'DROP' || a === 'ISOLATED') return 'tag-danger';
  if (a === 'RATE-LIMITED' || a === 'QUARANTINED' || a === 'THROTTLE') return 'tag-warning';
  if (a === 'ALLOWED' || a === 'ALLOW') return 'tag-success';
  return 'tag-info';
}

function formatSevTagClass(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL') return 'tag-danger';
  if (s === 'HIGH') return 'tag-warning';
  if (s === 'MEDIUM') return 'tag-info';
  return 'tag-success';
}

function renderSiemStreamTable() {
  const soc = state.soc;
  const wrap = $('overview-siem-stream');
  if (!wrap) return;
  const q = state.siemSearch.trim().toLowerCase();
  const rows = soc.siemLogs.filter((row) => {
    if (state.siemFilter === 'CRITICAL' && row.severity !== 'CRITICAL') return false;
    if (state.siemFilter === 'NGFW DROP' && row.category !== 'NGFW DROP') return false;
    if (state.siemFilter === 'IDS ALERT' && row.category !== 'IDS ALERT') return false;
    if (state.siemFilter === 'AUTH' && row.category !== 'AUTH') return false;
    if (q) {
      const hay = `${row.timestamp} ${row.severity} ${row.srcIp} ${row.geo} ${row.dst} ${row.proto} ${row.description} ${row.engine} ${row.action}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (rows.length === 0) {
    wrap.innerHTML = '<div class="empty-state">No SIEM events match the current filter.</div>';
    return;
  }

  wrap.innerHTML = `<table class="siem-table">
    <thead>
      <tr>
        <th>TIMESTAMP (UTC)</th>
        <th>SEVERITY</th>
        <th>SOURCE IP (GEO)</th>
        <th>DESTINATION / PORT</th>
        <th>PROTO</th>
        <th>EVENT SIGNATURE / DESCRIPTION</th>
        <th>ENGINE</th>
        <th>ACTION</th>
      </tr>
    </thead>
    <tbody>
      ${rows
        .slice(0, 20)
        .map(
          (r) => `<tr>
            <td class="mono text-muted tabular-nums">${escapeHtml(r.timestamp)}</td>
            <td><span class="tag-chip ${formatSevTagClass(r.severity)}">${escapeHtml(r.severity)}</span></td>
            <td class="mono" style="color:${r.severity === 'CRITICAL' ? '#f87171' : r.severity === 'HIGH' ? '#fbbf24' : 'var(--text-primary)'}">${escapeHtml(r.srcIp)} <span class="text-muted">(${escapeHtml(r.geo)})</span></td>
            <td class="mono text-muted">${escapeHtml(r.dst)}</td>
            <td class="mono text-secondary">${escapeHtml(r.proto)}</td>
            <td class="siem-desc-cell" title="${escapeHtml(r.description)}">${escapeHtml(r.description)}</td>
            <td class="mono text-muted">${escapeHtml(r.engine)}</td>
            <td><span class="tag-chip ${formatActionTagClass(r.action)}">${escapeHtml(r.action)}</span></td>
          </tr>`
        )
        .join('')}
    </tbody>
  </table>`;
}

function renderOverview() {
  const soc = state.soc;
  updateTopbarTelemetry();

  // Row 1: 6 Sparkline KPI Cards
  const kpiBlocked = $('kpi6-blocked');
  if (kpiBlocked) kpiBlocked.textContent = soc.threatsBlocked24h.toLocaleString();
  const kpiBlockedSub = $('kpi6-blocked-sub');
  if (kpiBlockedSub) kpiBlockedSub.textContent = `▲ +${soc.blockedDeltaPct.toFixed(1)}% vs 24h avg`;

  const kpiAlerts = $('kpi6-alerts');
  if (kpiAlerts) kpiAlerts.textContent = String(soc.activeCriticalAlerts);
  const kpiAlertsSub = $('kpi6-alerts-sub');
  const unackedTotal = soc.alerts.filter((a) => !a.acked).length;
  if (kpiAlertsSub) kpiAlertsSub.textContent = `${unackedTotal} Unacked · ${soc.triagingCount} Triaging`;

  const kpiThr = $('kpi6-throughput');
  if (kpiThr) kpiThr.textContent = soc.ngfwThroughputGbps.toFixed(1);
  const kpiThrSub = $('kpi6-throughput-sub');
  if (kpiThrSub) kpiThrSub.textContent = `${soc.capacityPct}% Cap · ${soc.ppsMpps.toFixed(2)}M pps`;

  const kpiDrop = $('kpi6-droprate');
  if (kpiDrop) kpiDrop.textContent = `${soc.dpiDropRatePct.toFixed(1)}%`;
  const kpiDropSub = $('kpi6-droprate-sub');
  if (kpiDropSub) kpiDropSub.textContent = `${soc.droppedPktsPerMinK.toFixed(1)}K pkts dropped/m`;

  const kpiEps = $('kpi6-eps');
  if (kpiEps) kpiEps.textContent = `${soc.siemEps.toFixed(1)}K`;
  const kpiEpsSub = $('kpi6-eps-sub');
  if (kpiEpsSub) kpiEpsSub.textContent = `Pipeline Health ${soc.pipelineHealth.toFixed(2)}%`;

  const kpiPos = $('kpi6-posture');
  if (kpiPos) kpiPos.textContent = soc.securityPosture.toFixed(1);
  const grade = soc.securityPosture >= 90 ? 'GRADE A' : soc.securityPosture >= 82 ? 'GRADE B' : 'GRADE C';
  const mttrM = Math.floor(soc.mttrSec / 60);
  const mttrS = soc.mttrSec % 60;
  const kpiPosSub = $('kpi6-posture-sub');
  if (kpiPosSub) kpiPosSub.textContent = `${grade} · MTTR ${mttrM}m ${mttrS}s`;

  renderMiniSparkline($('spark-blocked'), soc.sparkBlocked, '#ef4444', 'blk');
  renderMiniSparkline($('spark-alerts'), soc.sparkAlerts, '#f59e0b', 'alrt');
  renderMiniSparkline($('spark-throughput'), soc.sparkThroughput, '#38bdf8', 'thr');
  renderMiniSparkline($('spark-droprate'), soc.sparkDropRate, '#a78bfa', 'drp');
  renderMiniSparkline($('spark-eps'), soc.sparkEps, '#2dd4bf', 'eps');
  renderPostureGauge($('gauge-posture'), soc.securityPosture);

  // Row 2 Left: Real-World Miller Geo-Telemetry Map
  const geoBlockRule = soc.ngfwRules.find((r) => r.isGeoBlock);
  const geoTag = $('geofence-status-tag');
  if (geoTag) {
    const active = Boolean(geoBlockRule && geoBlockRule.enabled);
    geoTag.textContent = active ? 'GEO-FENCE: ACTIVE' : 'GEO-FENCE: BYPASS';
    geoTag.className = `tag-chip ${active ? 'tag-success' : 'tag-danger'}`;
  }
  syncGeoControlButtons();
  renderGeoMapView($('chart-geo-map'), soc, {
    idPrefix: 'ov',
    expanded: false,
    onOriginClick: (code) => {
      soc.selectedGeoCode = soc.selectedGeoCode === code ? null : code;
      state.siemSearch = soc.selectedGeoCode ? code : '';
      const si = $('siem-search-input');
      if (si) si.value = state.siemSearch;
      renderOverview();
    },
  });

  // Top vectors strip below map
  const vecStrip = $('geo-vectors-strip');
  if (vecStrip) {
    const vectors = getVectorPercentages(soc);
    const activeOriginsCount = soc.origins.filter((o) => o.count > 0).length;
    vecStrip.innerHTML = `<div class="geo-vec-items">
      <span class="mono text-muted" style="font-size:9.5px;letter-spacing:.05em">TOP VECTORS (24H):</span>
      ${vectors
        .map(
          (v) => `<span class="geo-vec-item"><span class="leg-dot" style="background:${v.color}"></span><strong>${escapeHtml(v.key)}</strong> <span class="mono tabular-nums" style="color:${v.color}">${v.pct}%</span></span>`
        )
        .join('')}
    </div>
    <span class="mono text-accent tabular-nums" style="font-size:10px;font-weight:600">${activeOriginsCount} ACTIVE ORIGINS</span>`;
  }

  // Row 2 Right: Alert System & Incident Response Feed
  const irCountEl = $('ir-active-count');
  if (irCountEl) irCountEl.textContent = `${unackedTotal} ACTIVE`;
  const autoMitBtn = $('auto-mitigate-toggle');
  if (autoMitBtn) {
    autoMitBtn.textContent = soc.autoMitigate ? 'AUTO-MITIGATE: ON' : 'AUTO-MITIGATE: OFF';
    autoMitBtn.className = `tag-chip clickable-chip ${soc.autoMitigate ? 'tag-success' : 'tag-danger'}`;
  }
  const irWrap = $('ir-alerts-feed');
  if (irWrap) {
    const nowMs = Date.now();
    irWrap.innerHTML = soc.alerts
      .slice(0, 7)
      .map(
        (a) => `<article class="ir-card sev-${escapeHtml(a.severity)} ${a.acked ? 'acked' : ''}">
          <div class="ir-card-top">
            <span class="ir-card-title" title="${escapeHtml(a.title)}">${escapeHtml(a.title)}</span>
            <span class="tag-chip ${formatSevTagClass(a.severity)}">${escapeHtml(a.severity)}</span>
          </div>
          <div class="ir-card-meta">
            <span>${escapeHtml(a.srcIp)} (${escapeHtml(a.geo)}) → ${escapeHtml(a.target)}</span>
            <span style="color:#a78bfa">${escapeHtml(a.mitre)}</span>
          </div>
          <div class="ir-card-foot">
            <span class="mono text-muted" style="font-size:9.8px">${escapeHtml(a.id)} · ${formatRelAge(a.createdAt, nowMs)} · ${escapeHtml(a.detail)}</span>
            <div class="ir-btns">
              <span class="tag-chip ${formatActionTagClass(a.status)}">${escapeHtml(a.status)}</span>
              <button type="button" class="ir-action-btn" data-ir-mitigate="${escapeHtml(a.id)}">${escapeHtml(a.actionLabel)}</button>
              <button type="button" class="ir-action-btn" data-ir-ack="${escapeHtml(a.id)}">${a.acked ? 'Done' : 'Ack'}</button>
            </div>
          </div>
        </article>`
      )
      .join('');

    irWrap.querySelectorAll('button[data-ir-ack]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-ir-ack');
        const al = soc.alerts.find((x) => x.id === id);
        if (al) {
          al.acked = !al.acked;
          soc.activeCriticalAlerts = soc.alerts.filter((x) => !x.acked && x.severity === 'CRITICAL').length;
          renderOverview();
        }
      });
    });

    irWrap.querySelectorAll('button[data-ir-mitigate]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const id = btn.getAttribute('data-ir-mitigate');
        const al = soc.alerts.find((x) => x.id === id);
        if (!al) return;
        const cidr = `${al.srcIp.split('.').slice(0, 3).join('.')}.0/24`;
        if (!soc.blockedIps.some((b) => b.cidr === cidr)) {
          soc.blockedIps.unshift({
            cidr,
            geo: al.geo,
            reason: al.vector,
            rule: 'NGFW-AUTO',
            blockedAt: new Date().toISOString().replace('T', ' ').slice(0, 19),
          });
        }
        al.status = 'DROPPED';
        al.acked = true;
        soc.threatsBlocked24h += 1;
        soc.activeCriticalAlerts = soc.alerts.filter((x) => !x.acked && x.severity === 'CRITICAL').length;
        renderOverview();
      });
    });
  }

  // Row 3 Col 1: Bandwidth Telemetry
  renderBandwidthChart($('chart-bandwidth-telemetry'), soc.bandwidth);
  const lastBw = soc.bandwidth[soc.bandwidth.length - 1] || { inbound: 0, outbound: 0, dropped: 0 };
  const bwLegend = $('bw-legend-stats');
  if (bwLegend) {
    bwLegend.innerHTML = `<span style="color:#38bdf8">● Inbound Clean: <strong>${lastBw.inbound.toFixed(1)} Gbps</strong></span>
      <span style="color:#22c55e">● Outbound: <strong>${lastBw.outbound.toFixed(1)} Gbps</strong></span>
      <span style="color:#ef4444">● Dropped/DDoS: <strong>${lastBw.dropped.toFixed(1)} Gbps</strong></span>`;
  }
  const protoWrap = $('bw-proto-bar');
  if (protoWrap) {
    protoWrap.innerHTML = `<div class="bw-proto-bar">${soc.protoShares
      .map((p) => `<div style="width:${p.pct}%;background:${p.color}" title="${escapeHtml(p.label)}: ${p.pct}%"></div>`)
      .join('')}</div>
      <div class="bw-proto-legend">${soc.protoShares
        .map((p) => `<span><strong style="color:${p.color}">${escapeHtml(p.label)}</strong> ${p.pct}%</span>`)
        .join('')}</div>`;
  }

  // Row 3 Col 2: NGFW Policy Rules
  const blockedNationsCount = soc.origins.filter((o) => o.geoBlocked).length;
  const gbEl = $('ngfw-geoblock-count');
  if (gbEl) gbEl.textContent = geoBlockRule && geoBlockRule.enabled ? `${blockedNationsCount} NATIONS` : '0 (OFF)';
  const rulesWrap = $('overview-ngfw-rules');
  if (rulesWrap) {
    rulesWrap.innerHTML = soc.ngfwRules
      .slice(0, 5)
      .map(
        (r) => `<div class="ngfw-rule-row">
          <span class="ngfw-rule-id">${escapeHtml(r.id)}</span>
          <span class="ngfw-rule-name" title="${escapeHtml(r.name)}">${escapeHtml(r.name)}</span>
          <span class="ngfw-rule-hits tabular-nums">${r.hitsPerMin.toLocaleString()}</span>
          <span class="tag-chip ${formatActionTagClass(r.action)}" style="text-align:center">${escapeHtml(r.action)}</span>
          <label class="toggle-switch" title="Toggle ${escapeHtml(r.id)}">
            <input type="checkbox" data-rule-toggle="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} />
            <span class="toggle-slider"></span>
          </label>
        </div>`
      )
      .join('');
    rulesWrap.querySelectorAll('input[data-rule-toggle]').forEach((inp) => {
      inp.addEventListener('change', () => {
        const rid = inp.getAttribute('data-rule-toggle');
        const rule = soc.ngfwRules.find((x) => x.id === rid);
        if (rule) {
          rule.enabled = Boolean(inp.checked);
          renderOverview();
        }
      });
    });
  }
  const resStrip = $('ngfw-resource-strip');
  if (resStrip) {
    resStrip.innerHTML = `<span>SESSIONS: <strong style="color:var(--text-primary)">${soc.sessionsK.toFixed(1)}K / 1M</strong></span>
      <div class="res-meter"><div class="res-meter-fill" style="width:${Math.min(100, (soc.sessionsK / 1000) * 100).toFixed(0)}%"></div></div>
      <span>CPU: <strong class="text-success">${soc.cpuPct}%</strong></span>
      <span>MEM: <strong class="text-warning">${soc.memPct}%</strong></span>`;
  }

  // Row 3 Col 3: Overall Security Report Card
  renderReportDonut($('chart-report-donut'), soc.autoBlockedPct, soc.quarantinedPct, soc.escalatedPct);
  const rLegend = $('report-donut-legend');
  if (rLegend) {
    rLegend.innerHTML = `<div class="report-leg-line"><span><span class="leg-dot" style="background:#10b981;margin-right:6px"></span>Auto-Blocked</span><strong class="mono">${soc.autoBlockedPct.toFixed(1)}%</strong></div>
      <div class="report-leg-line"><span><span class="leg-dot" style="background:#f59e0b;margin-right:6px"></span>Quarantined</span><strong class="mono">${soc.quarantinedPct.toFixed(1)}%</strong></div>
      <div class="report-leg-line"><span><span class="leg-dot" style="background:#ef4444;margin-right:6px"></span>Escalated L3</span><strong class="mono">${soc.escalatedPct.toFixed(1)}%</strong></div>`;
  }
  const slaGrid = $('report-sla-grid');
  if (slaGrid) {
    slaGrid.innerHTML = `<div class="report-sla-box"><div class="report-sla-lbl">MTTD / MTTR</div><div class="report-sla-val">${soc.mttdSec}s / ${mttrM}m ${mttrS}s</div></div>
      <div class="report-sla-box"><div class="report-sla-lbl">SLA COMPLIANCE</div><div class="report-sla-val text-success">${soc.slaCompliance.toFixed(2)}%</div></div>
      <div class="report-sla-box"><div class="report-sla-lbl">ASSETS PROTECTED</div><div class="report-sla-val">${soc.assetsProtected.toLocaleString()}</div></div>
      <div class="report-sla-box"><div class="report-sla-lbl">IOC FEEDS SYNCED</div><div class="report-sla-val text-accent">${soc.iocFeedsSyncedM.toFixed(2)}M</div></div>`;
  }
  const topOrigWrap = $('report-top-origins');
  if (topOrigWrap) {
    const sorted = [...soc.origins].sort((a, b) => b.count - a.count).slice(0, 4);
    const maxC = Math.max(1, sorted[0]?.count || 1);
    topOrigWrap.innerHTML = sorted
      .map((o) => {
        const pct = Math.max(6, Math.round((o.count / maxC) * 100));
        const col = o.color || (o.tier === 'critical' ? '#ef4444' : o.tier === 'guarded' ? '#f59e0b' : '#38bdf8');
        return `<div class="origin-bar-row">
          <span class="text-muted"><span class="leg-dot" style="background:${col};display:inline-block;margin-right:4px;vertical-align:middle"></span>${escapeHtml(o.code)}</span>
          <div class="origin-bar-track"><div class="origin-bar-fill" style="width:${pct}%;background:${col}"></div></div>
          <span class="text-right" style="color:var(--text-primary)">${o.count.toLocaleString()}</span>
        </div>`;
      })
      .join('');
  }

  // Row 4: Full-Width SIEM Telemetry Stream
  const epsTag = $('siem-eps-tag');
  if (epsTag) epsTag.textContent = `${Math.round(soc.siemEps * 1000).toLocaleString()} EPS`;
  renderSiemStreamTable();
}

function syncGeoControlButtons() {
  const rotBtn = $('geo-autorotate-btn');
  if (rotBtn) {
    rotBtn.textContent = state.geoAutoRotate ? 'ROTATE: ON' : 'ROTATE: OFF';
    rotBtn.classList.toggle('active', state.geoAutoRotate);
  }
  const pRot = $('geo-page-autorotate-btn');
  if (pRot) {
    pRot.textContent = state.geoAutoRotate ? 'Auto-Rotate: ON' : 'Auto-Rotate: OFF';
  }
}

function renderGeoMapView(container, soc, opts = {}) {
  if (!container) return;
  const centerTarget = state.geoCenterTarget;
  state.geoCenterTarget = null;
  renderRealWorldGeoMap(container, soc, {
    ...opts,
    autoRotate: state.geoAutoRotate,
    centerTarget,
  });
}

function renderGeoPage() {
  const soc = state.soc;
  updateTopbarTelemetry();
  syncGeoControlButtons();
  renderGeoMapView($('chart-geo-map-expanded'), soc, {
    idPrefix: 'exp',
    expanded: true,
    onOriginClick: (code) => {
      soc.selectedGeoCode = soc.selectedGeoCode === code ? null : code;
      renderGeoPage();
    },
  });

  const wrap = $('geo-origins-table');
  if (!wrap) return;
  const list = soc.selectedGeoCode
    ? soc.origins.filter((o) => o.code === soc.selectedGeoCode)
    : [...soc.origins].sort((a, b) => b.count - a.count);

  wrap.innerHTML = `<table class="data-table">
    <thead>
      <tr>
        <th>Nation / Hub</th>
        <th>Coordinates</th>
        <th>Last Source IP</th>
        <th>Primary Vector</th>
        <th class="text-right">Events</th>
        <th class="text-right">Blocked</th>
        <th>Risk Tier</th>
        <th>Geo-Block (FW-101)</th>
      </tr>
    </thead>
    <tbody>
      ${list
        .map(
          (o) => `<tr>
            <td><span class="leg-dot" style="background:${escapeHtml(o.color || '#38bdf8')};display:inline-block;margin-right:7px;vertical-align:middle"></span><strong>${escapeHtml(o.name)}</strong> <span class="mono text-muted">(${escapeHtml(o.code)} · ${escapeHtml(o.city)})</span></td>
            <td class="mono text-muted">${o.lat.toFixed(2)}°, ${o.lon.toFixed(2)}°</td>
            <td class="mono">${escapeHtml(o.lastIp)}</td>
            <td>${escapeHtml(o.lastVector)}</td>
            <td class="text-right mono tabular-nums">${o.count.toLocaleString()}</td>
            <td class="text-right mono tabular-nums text-success">${o.blockedCount.toLocaleString()}</td>
            <td><span class="tag-chip ${o.tier === 'critical' ? 'tag-danger' : o.tier === 'guarded' ? 'tag-warning' : 'tag-info'}">${o.tier.toUpperCase()}</span></td>
            <td>
              <label class="toggle-switch">
                <input type="checkbox" data-geoblock-code="${escapeHtml(o.code)}" ${o.geoBlocked ? 'checked' : ''} />
                <span class="toggle-slider"></span>
              </label>
            </td>
          </tr>`
        )
        .join('')}
    </tbody>
  </table>`;
  wrap.querySelectorAll('input[data-geoblock-code]').forEach((inp) => {
    inp.addEventListener('change', () => {
      const code = inp.getAttribute('data-geoblock-code');
      const o = soc.origins.find((x) => x.code === code);
      if (o) {
        o.geoBlocked = Boolean(inp.checked);
        renderGeoPage();
      }
    });
  });
}

function renderNgfwPage() {
  const soc = state.soc;
  updateTopbarTelemetry();
  const rWrap = $('ngfw-page-rules-table');
  if (rWrap) {
    rWrap.innerHTML = `<table class="data-table">
      <thead>
        <tr>
          <th>Rule ID</th>
          <th>Policy / Match Criteria</th>
          <th class="text-right">Hits / Min</th>
          <th>Action</th>
          <th>State</th>
        </tr>
      </thead>
      <tbody>
        ${soc.ngfwRules
          .map(
            (r) => `<tr>
              <td class="mono text-accent font-semibold">${escapeHtml(r.id)}</td>
              <td>${escapeHtml(r.name)}</td>
              <td class="text-right mono tabular-nums">${r.hitsPerMin.toLocaleString()}</td>
              <td><span class="tag-chip ${formatActionTagClass(r.action)}">${escapeHtml(r.action)}</span></td>
              <td>
                <label class="toggle-switch">
                  <input type="checkbox" data-ngfw-toggle="${escapeHtml(r.id)}" ${r.enabled ? 'checked' : ''} />
                  <span class="toggle-slider"></span>
                </label>
              </td>
            </tr>`
          )
          .join('')}
      </tbody>
    </table>`;
    rWrap.querySelectorAll('input[data-ngfw-toggle]').forEach((inp) => {
      inp.addEventListener('change', () => {
        const rid = inp.getAttribute('data-ngfw-toggle');
        const rule = soc.ngfwRules.find((x) => x.id === rid);
        if (rule) {
          rule.enabled = Boolean(inp.checked);
          renderNgfwPage();
        }
      });
    });
  }

  const bWrap = $('ngfw-blocked-ips-wrap');
  if (bWrap) {
    if (soc.blockedIps.length === 0) {
      bWrap.innerHTML = '<div class="empty-state">No manual CIDR blocks yet. Click "Block /24" or "Ban ASN" on any alert in Overview to enforce inline mitigation.</div>';
    } else {
      bWrap.innerHTML = `<table class="data-table">
        <thead><tr><th>Subnet / CIDR</th><th>Origin</th><th>Vector Reason</th><th>Rule</th><th>Enforced (UTC)</th></tr></thead>
        <tbody>${soc.blockedIps
          .map(
            (b) => `<tr><td class="mono text-danger">${escapeHtml(b.cidr)}</td><td class="mono">${escapeHtml(b.geo)}</td><td>${escapeHtml(b.reason)}</td><td class="mono text-muted">${escapeHtml(b.rule)}</td><td class="mono text-muted">${escapeHtml(b.blockedAt)}</td></tr>`
          )
          .join('')}</tbody>
      </table>`;
    }
  }
}

function getFilteredTrafficFlows() {
  const q = state.searchQuery.trim().toLowerCase();
  const list = state.scoredFlows.filter((f) => {
    if (state.severityFilter !== 'All' && f.severity !== state.severityFilter) return false;
    if (state.classFilter !== 'All' && f.predictedClass !== state.classFilter) return false;
    if (state.flaggedOnly && !f.isAnomalyPredicted) return false;
    if (q) {
      const hay = `${f.id} ${f.srcIp} ${f.dstIp} ${f.features.destinationPort} ${f.predictedClass} ${f.groundTruth} ${f.protocol}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const dir = state.sortDir === 'asc' ? 1 : -1;
  list.sort((a, b) => {
    switch (state.sortKey) {
      case 'index':
        return (a.index - b.index) * dir;
      case 'destinationPort':
        return (a.features.destinationPort - b.features.destinationPort) * dir;
      case 'confidence':
        return (a.confidence - b.confidence) * dir;
      default:
        return (a.anomalyScore - b.anomalyScore) * dir;
    }
  });
  return list;
}

function populateClassFilterOptions() {
  const select = $('traffic-class-filter');
  if (!select) return;
  const classes = Array.from(new Set(state.scoredFlows.map((f) => f.predictedClass))).sort();
  const prev = state.classFilter;
  select.innerHTML =
    `<option value="All">All Classes</option>` +
    classes.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join('');
  if (classes.includes(prev)) select.value = prev;
  else {
    state.classFilter = 'All';
    select.value = 'All';
  }
}

function renderTraffic() {
  populateClassFilterOptions();
  const filtered = getFilteredTrafficFlows();
  const exportBtn = $('traffic-export-btn');
  if (exportBtn) exportBtn.textContent = `Export CSV (${filtered.length})`;

  const tbody = $('traffic-table-body');
  if (tbody) {
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No network flows match the current filters.</td></tr>`;
    } else {
      tbody.innerHTML = filtered
        .slice(0, 250)
        .map(
          (f) => `<tr class="clickable ${f.id === state.selectedFlowId ? 'selected' : ''}" data-flow-id="${escapeHtml(f.id)}">
            <td class="mono">${escapeHtml(f.id)}</td>
            <td class="mono text-xs">${escapeHtml(f.srcIp)} &rarr; ${escapeHtml(f.dstIp)}</td>
            <td class="mono tabular-nums">${escapeHtml(f.features.destinationPort)}</td>
            <td>${escapeHtml(f.predictedClass)}</td>
            <td>${severityBadgeHtml(f.severity)}</td>
            <td class="text-right mono tabular-nums">${f.anomalyScore.toFixed(3)}</td>
            <td class="text-right mono tabular-nums">${(f.confidence * 100).toFixed(0)}%</td>
          </tr>`
        )
        .join('');
      tbody.querySelectorAll('tr[data-flow-id]').forEach((tr) => {
        tr.addEventListener('click', () => {
          state.selectedFlowId = tr.getAttribute('data-flow-id');
          tbody.querySelectorAll('tr').forEach((r) => r.classList.remove('selected'));
          tr.classList.add('selected');
          renderFlowInspector();
        });
      });
    }
  }

  renderFlowInspector();
}

function renderFlowInspector() {
  const box = $('flow-inspector');
  if (!box) return;
  const flow =
    state.scoredFlows.find((f) => f.id === state.selectedFlowId) ||
    getFilteredTrafficFlows()[0] ||
    state.scoredFlows[0];

  if (!flow) {
    box.innerHTML = `<div class="empty-state">Select a flow record to inspect details.</div>`;
    return;
  }

  const guide = MITIGATION_GUIDE[flow.predictedClass] || MITIGATION_GUIDE.BENIGN;
  const explanation =
    flow.explanation ||
    (flow.isAnomalyPredicted
      ? `Flagged as ${flow.predictedClass} (score ${flow.anomalyScore.toFixed(3)} >= ${state.threshold.toFixed(2)}).`
      : `Aligned with normal traffic baseline (score ${flow.anomalyScore.toFixed(3)} < ${state.threshold.toFixed(2)}).`);

  const probsHtml = (flow.classProbabilities || [])
    .map((p) => {
      const pct = Math.max(0, Math.min(100, p.probability * 100));
      const color = p.label === 'BENIGN' ? '#10b981' : '#3b82f6';
      return `<div class="prob-row">
        <span class="prob-label" title="${escapeHtml(p.label)}">${escapeHtml(p.label)}</span>
        <div class="prob-track"><div class="prob-fill" style="width:${pct.toFixed(1)}%;background:${color}"></div></div>
        <span class="mono text-xs tabular-nums" style="width:42px;text-align:right">${pct.toFixed(1)}%</span>
      </div>`;
    })
    .join('');

  const topContribs = (flow.featureContributions || []).slice(0, 6);
  const gates = flow.lstmGates || [];

  box.innerHTML = `
    <div class="inspector-header">
      <div>
        <h3 class="card-title mono">${escapeHtml(flow.id)}</h3>
        <div class="inspector-meta mono">
          <span>${escapeHtml(flow.timestamp)}</span>
          <span>&middot;</span>
          <span>${escapeHtml(flow.protocol)}</span>
          <span>&middot;</span>
          <span>Port ${escapeHtml(flow.features.destinationPort)}</span>
        </div>
      </div>
      <div class="text-right">
        <div class="mono font-semibold" style="font-size:18px">${flow.anomalyScore.toFixed(4)}</div>
        ${severityBadgeHtml(flow.severity)}
      </div>
    </div>

    <div class="explanation-box">${escapeHtml(explanation)}</div>

    <div class="inspector-meta">
      <span>Predicted: <strong style="color:var(--text-primary)">${escapeHtml(flow.predictedClass)}</strong></span>
      <span>&middot;</span>
      <span>Ground Truth: <strong style="color:var(--text-primary)">${escapeHtml(flow.groundTruth)}</strong></span>
      <span>&middot;</span>
      <span>Confidence: <strong class="mono">${(flow.confidence * 100).toFixed(1)}%</strong></span>
    </div>

    <div>
      <h4 class="mini-title">Softmax Class Probabilities</h4>
      <div class="prob-list">${probsHtml || '<div class="text-muted text-xs">Not returned by backend.</div>'}</div>
    </div>

    ${
      gates.length > 0
        ? `<div>
             <h4 class="mini-title">LSTM Gate Trajectory (T = ${gates.length})</h4>
             <div id="inspector-gates-chart" class="chart-box chart-small"></div>
           </div>`
        : ''
    }

    ${
      topContribs.length > 0
        ? `<div>
             <h4 class="mini-title">Top Feature Baseline Deviations</h4>
             <div id="inspector-contrib-chart" class="chart-box chart-small"></div>
           </div>`
        : ''
    }

    <div>
      <h4 class="mini-title">Recommended Response Playbook</h4>
      <p class="card-sub" style="margin-bottom:4px">${escapeHtml(guide.summary)}</p>
      <ul class="mitigation-list">
        ${guide.actions.map((a) => `<li>${escapeHtml(a)}</li>`).join('')}
      </ul>
    </div>
  `;

  if (gates.length > 0) {
    renderMultiLineChart($('inspector-gates-chart'), gates, {
      xKey: 'step',
      xPrefix: 'Step t=',
      yDomain: [-1, 1],
      ariaLabel: 'LSTM gate activations',
      series: [
        { key: 'forget', name: 'Forget', color: '#f59e0b', format: (v) => Number(v).toFixed(3) },
        { key: 'input', name: 'Input', color: '#3b82f6', format: (v) => Number(v).toFixed(3) },
        { key: 'output', name: 'Output', color: '#10b981', format: (v) => Number(v).toFixed(3) },
        { key: 'hiddenState', name: 'Hidden h_t', color: '#ef4444', format: (v) => Number(v).toFixed(3) },
      ],
    });
  }

  if (topContribs.length > 0) {
    renderHorizontalBarChart($('inspector-contrib-chart'), topContribs, {
      labelKey: 'feature',
      valueKey: 'error',
      labelWidth: 132,
      valueLabel: 'Dev.',
      colorFn: () => '#ef4444',
      valueFormat: (v) => Number(v).toFixed(3),
    });
  }
}

function renderEvaluation() {
  const realAvailable = Boolean(state.realMetrics && state.realMetrics.available && state.realMetrics.metrics);
  const rm = realAvailable ? state.realMetrics.metrics : null;
  const rmMeta = realAvailable ? (state.realMetrics.metadata || {}) : {};
  const banner = $('eval-source-banner');
  if (banner) {
    if (realAvailable) {
      banner.className = 'status-banner text-success';
      banner.textContent = `Showing real test-set evaluation metrics generated by ml/training/train_lstm.py (${rmMeta.model || 'VYRO LSTM Classifier (NumPy)'}).`;
    } else {
      banner.className = 'status-banner text-warning';
      banner.textContent =
        'No trained evaluation_metrics.json found yet. Metrics below are dynamically calculated from the active dataset/preview scores for interactive threshold exploration — run `python ml/training/train_lstm.py` for real held-out CICIDS2017 LSTM test metrics.';
    }
  }

  const evalSummary = evaluateFlows(state.scoredFlows, state.threshold);
  const metricsStrip = $('eval-metrics-strip');
  if (metricsStrip) {
    const items = realAvailable && rm.binary
      ? [
          ['Accuracy', `${(rm.binary.accuracy * 100).toFixed(2)}%`],
          ['Precision', `${(rm.binary.precision * 100).toFixed(2)}%`],
          ['Recall', `${(rm.binary.recall * 100).toFixed(2)}%`],
          ['F1-Score', `${(rm.binary.f1Score * 100).toFixed(2)}%`],
          ['ROC-AUC', Number(rm.binary.rocAuc || 0).toFixed(4)],
          ['False Pos. Rate', `${(rm.binary.falsePositiveRate * 100).toFixed(2)}%`],
        ]
      : [
          ['Accuracy', `${(evalSummary.accuracy * 100).toFixed(1)}%`],
          ['Precision', `${(evalSummary.precision * 100).toFixed(1)}%`],
          ['Recall', `${(evalSummary.recall * 100).toFixed(1)}%`],
          ['F1-Score', `${(evalSummary.f1Score * 100).toFixed(1)}%`],
          ['ROC-AUC', evalSummary.rocAuc.toFixed(3)],
          ['False Pos. Rate', `${(evalSummary.falsePositiveRate * 100).toFixed(1)}%`],
        ];
    metricsStrip.innerHTML = items
      .map(
        ([label, val]) =>
          `<div><div class="metric-item-label">${escapeHtml(label)}</div><div class="metric-item-val">${escapeHtml(val)}</div></div>`
      )
      .join('');
  }

  // Real training history charts (only when realMetrics available)
  const trainSection = $('eval-training-section');
  if (trainSection) {
    const hist = realAvailable && rm.trainingHistory;
    if (hist && Array.isArray(hist.loss) && hist.loss.length > 0) {
      trainSection.innerHTML = `<div class="grid-12">
        <div class="card col-span-6">
          <div class="card-header"><div><h2 class="card-title">Training vs. Validation Loss</h2><p class="card-sub">LSTM multi-class classifier cross-entropy loss per epoch.</p></div></div>
          <div id="chart-train-loss" class="chart-box chart-medium"></div>
        </div>
        <div class="card col-span-6">
          <div class="card-header"><div><h2 class="card-title">Training vs. Validation Accuracy</h2><p class="card-sub">LSTM multi-class accuracy progression per epoch.</p></div></div>
          <div id="chart-train-acc" class="chart-box chart-medium"></div>
        </div>
      </div>`;
      const lossRows = hist.loss.map((v, i) => ({
        epoch: `E${(hist.epochs && hist.epochs[i]) || i + 1}`,
        train: Number(v),
        val: Number((hist.valLoss || [])[i] || 0),
      }));
      const accRows = (hist.accuracy || []).map((v, i) => ({
        epoch: `E${(hist.epochs && hist.epochs[i]) || i + 1}`,
        train: Number(v),
        val: Number((hist.valAccuracy || [])[i] || 0),
      }));
      renderMultiLineChart($('chart-train-loss'), lossRows, {
        xKey: 'epoch',
        yDecimals: 3,
        series: [
          { key: 'train', name: 'Train Loss', color: '#3b82f6', format: (v) => Number(v).toFixed(4) },
          { key: 'val', name: 'Val Loss', color: '#ef4444', format: (v) => Number(v).toFixed(4) },
        ],
      });
      renderMultiLineChart($('chart-train-acc'), accRows, {
        xKey: 'epoch',
        yDomain: [0, 1],
        series: [
          { key: 'train', name: 'Train Accuracy', color: '#10b981', format: (v) => `${(Number(v) * 100).toFixed(2)}%` },
          { key: 'val', name: 'Val Accuracy', color: '#f59e0b', format: (v) => `${(Number(v) * 100).toFixed(2)}%` },
        ],
      });
    } else {
      trainSection.innerHTML = '';
    }
  }

  // ROC Curve
  const rocPoints =
    realAvailable && Array.isArray(rm.rocCurve) && rm.rocCurve.length > 0
      ? rm.rocCurve
      : evalSummary.rocCurve;
  const aucVal =
    realAvailable && rm.binary
      ? Number(rm.binary.rocAuc || 0)
      : evalSummary.rocAuc;
  $('roc-sub').textContent = `True Positive Rate vs. False Positive Rate (AUC = ${aucVal.toFixed(3)}).`;
  renderMultiLineChart($('chart-roc'), rocPoints, {
    xKey: 'fpr',
    numericX: true,
    xDomain: [0, 1],
    yDomain: [0, 1],
    diagonal: true,
    xPrefix: 'FPR ',
    showLegend: false,
    ariaLabel: 'ROC Curve',
    series: [{ key: 'tpr', name: 'TPR', color: '#3b82f6', format: (v) => Number(v).toFixed(3) }],
  });

  // Binary 2x2 Matrix
  const bin = realAvailable && rm.binary ? rm.binary : evalSummary;
  $('bin-matrix-sub').textContent = `Benign vs. Intrusion counts at threshold ${realAvailable ? Number(rm.threshold || state.threshold).toFixed(2) : state.threshold.toFixed(2)}.`;
  $('binary-matrix-grid').innerHTML = `
    <div class="matrix-tile tn"><div class="matrix-tile-label text-success">True Negative</div><div class="matrix-tile-val">${formatNumber(bin.tn)}</div><div class="matrix-tile-sub">Benign cleared</div></div>
    <div class="matrix-tile fp"><div class="matrix-tile-label text-warning">False Positive</div><div class="matrix-tile-val">${formatNumber(bin.fp)}</div><div class="matrix-tile-sub">Benign flagged</div></div>
    <div class="matrix-tile fn"><div class="matrix-tile-label text-danger">False Negative</div><div class="matrix-tile-val">${formatNumber(bin.fn)}</div><div class="matrix-tile-sub">Missed attack</div></div>
    <div class="matrix-tile tp"><div class="matrix-tile-label text-accent">True Positive</div><div class="matrix-tile-val">${formatNumber(bin.tp)}</div><div class="matrix-tile-sub">Attack detected</div></div>
  `;

  // Per-class metrics
  const perClass =
    realAvailable && Array.isArray(rm.perClassMetrics)
      ? rm.perClassMetrics
      : evalSummary.perClassMetrics;
  const barData = perClass.map((c) => ({
    label: c.label,
    precision: Number((c.precision * 100).toFixed(1)),
    recall: Number((c.recall * 100).toFixed(1)),
    f1: Number((c.f1 * 100).toFixed(1)),
  }));
  renderGroupedBarChart($('chart-per-class'), barData, {
    labelKey: 'label',
    yMax: 100,
    series: [
      { key: 'precision', name: 'Precision %', color: '#3b82f6' },
      { key: 'recall', name: 'Recall %', color: '#10b981' },
      { key: 'f1', name: 'F1-Score %', color: '#f59e0b' },
    ],
  });

  // Classification Report table
  $('classification-report-wrap').innerHTML = `<table class="data-table">
    <thead>
      <tr>
        <th>Class Label</th>
        <th class="text-right">Support</th>
        <th class="text-right">Precision</th>
        <th class="text-right">Recall</th>
        <th class="text-right">F1-Score</th>
      </tr>
    </thead>
    <tbody>
      ${perClass
        .map(
          (c) => `<tr>
            <td>${escapeHtml(c.label)}</td>
            <td class="text-right mono tabular-nums">${formatNumber(c.support)}</td>
            <td class="text-right mono tabular-nums">${(c.precision * 100).toFixed(1)}%</td>
            <td class="text-right mono tabular-nums">${(c.recall * 100).toFixed(1)}%</td>
            <td class="text-right mono tabular-nums">${(c.f1 * 100).toFixed(1)}%</td>
          </tr>`
        )
        .join('')}
    </tbody>
  </table>`;

  // Multi-Class Confusion Matrix Heatmap (shared exact renderer with row/col totals & Row % toggle)
  const cmClasses =
    realAvailable && Array.isArray(rm.confusionClasses)
      ? rm.confusionClasses
      : evalSummary.confusionClasses;
  const cm =
    realAvailable && Array.isArray(rm.confusionMatrix)
      ? rm.confusionMatrix
      : evalSummary.confusionMatrix;

  document.querySelectorAll('#cm-mode-group .seg-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-cmmode') === state.cmMode);
  });
  renderConfusionMatrix($('confusion-matrix-wrap'), cmClasses, cm, { mode: state.cmMode });

  // Feature Correlation Matrix (Pearson r) + Top Correlated Pairs
  const corrData =
    realAvailable && rm.featureCorrelation && Array.isArray(rm.featureCorrelation.matrix)
      ? rm.featureCorrelation
      : computeCorrelationMatrix(state.scoredFlows);
  const corrSub = $('corr-sub');
  if (corrSub) {
    corrSub.textContent = `Pairwise Pearson r across ${corrData.labels.length} network flow features (${corrData.sampleCount.toLocaleString()} flows).`;
  }
  renderCorrelationMatrix($('correlation-matrix-wrap'), corrData);

  const pairsWrap = $('correlation-pairs-wrap');
  if (pairsWrap) {
    const pairs = corrData.topPairs || [];
    if (pairs.length === 0) {
      pairsWrap.innerHTML = '<div class="empty-state">No correlated feature pairs computed.</div>';
    } else {
      pairsWrap.innerHTML = `<table class="data-table">
        <thead>
          <tr>
            <th>Feature Pair</th>
            <th class="text-right">r</th>
          </tr>
        </thead>
        <tbody>
          ${pairs
            .map((p) => {
              const r = Number(p.r || 0);
              const cls = r >= 0 ? 'text-danger' : 'text-accent';
              return `<tr>
                <td>
                  <div class="text-xs font-semibold">${escapeHtml(p.shortA || p.featureA)}</div>
                  <div class="text-xs text-muted">${escapeHtml(p.shortB || p.featureB)}</div>
                </td>
                <td class="text-right mono tabular-nums font-semibold ${cls}">${r >= 0 ? '+' : ''}${r.toFixed(3)}</td>
              </tr>`;
            })
            .join('')}
        </tbody>
      </table>`;
    }
  }
}

function getEffectiveHistoryRecords() {
  return state.scoredFlows
    .filter((f) => f.isAnomalyPredicted)
    .slice(0, 100)
    .map((f, idx) => ({
      id: idx + 1,
      flowId: f.id,
      createdAt: f.timestamp,
      srcIp: f.srcIp,
      dstIp: f.dstIp,
      destinationPort: f.features.destinationPort,
      predictedClass: f.predictedClass,
      anomalyScore: f.anomalyScore,
      confidence: f.confidence,
      severity: f.severity,
      isAnomaly: true,
      alertAcknowledged: isLocalAcknowledged(f.id),
      explanation: f.explanation || '',
    }));
}

function renderHistory() {
  const allItems = getEffectiveHistoryRecords();
  const openCount = allItems.filter((i) => i.isAnomaly && !i.alertAcknowledged).length;
  const criticalCount = allItems.filter((i) => i.severity === 'Critical').length;
  const ackCount = allItems.filter((i) => i.alertAcknowledged).length;

  const hKpi = $('history-kpi-strip');
  if (hKpi) {
    hKpi.innerHTML = `
      <div class="kpi-cell"><div class="kpi-label">Total Logged Alerts</div><div class="kpi-value-row"><span class="kpi-value mono tabular-nums">${allItems.length}</span></div><div class="kpi-meta">Threshold >= ${state.threshold.toFixed(2)}</div></div>
      <div class="kpi-cell"><div class="kpi-label">Open Unacknowledged</div><div class="kpi-value-row"><span class="kpi-value text-danger mono tabular-nums">${openCount}</span></div><div class="kpi-meta">Awaiting SOC triage</div></div>
      <div class="kpi-cell"><div class="kpi-label">Critical Severity</div><div class="kpi-value-row"><span class="kpi-value text-danger mono tabular-nums">${criticalCount}</span></div><div class="kpi-meta">High-confidence threats</div></div>
      <div class="kpi-cell"><div class="kpi-label">Acknowledged</div><div class="kpi-value-row"><span class="kpi-value text-success mono tabular-nums">${ackCount}</span></div><div class="kpi-meta">Reviewed by analyst</div></div>
    `;
  }

  const sub = $('history-sub');
  if (sub) {
    sub.textContent = `Preview mode (session alert queue) — ${openCount} open alerts, ${criticalCount} critical. Run Flask locally for persistent JSON file history.`;
  }

  document.querySelectorAll('#history-filter-group .seg-btn').forEach((btn) => {
    const f = btn.getAttribute('data-hfilter');
    btn.classList.toggle('active', f === state.historyFilter);
    if (f === 'open') btn.textContent = `Open Alerts (${openCount})`;
    if (f === 'critical') btn.textContent = `Critical (${criticalCount})`;
  });

  const errBox = $('history-error');
  if (errBox) {
    if (state.historyError) {
      errBox.textContent = state.historyError;
      errBox.classList.remove('hidden');
    } else {
      errBox.classList.add('hidden');
    }
  }

  const filtered = allItems.filter((item) => {
    if (state.historyFilter === 'open') return item.isAnomaly && !item.alertAcknowledged;
    if (state.historyFilter === 'critical') return item.severity === 'Critical';
    if (state.historyFilter === 'acknowledged') return item.alertAcknowledged;
    return true;
  });

  const wrap = $('history-table-wrap');
  if (!wrap) return;
  if (filtered.length === 0) {
    wrap.innerHTML = `<div class="empty-state">No records match this filter.</div>`;
    return;
  }

  wrap.innerHTML = `<table class="data-table">
    <thead>
      <tr>
        <th>Time</th>
        <th>Flow</th>
        <th>Predicted</th>
        <th>Severity</th>
        <th class="text-right">Score</th>
        <th>Status</th>
        <th class="text-right">Action</th>
      </tr>
    </thead>
    <tbody>
      ${filtered
        .map(
          (item) => `<tr>
            <td class="mono text-xs">${escapeHtml(item.createdAt || '')}</td>
            <td class="mono text-xs">${escapeHtml(item.flowId || '')}<div class="text-muted">${escapeHtml(item.srcIp || '')}:${escapeHtml(item.destinationPort != null ? item.destinationPort : '')}</div></td>
            <td>${escapeHtml(item.predictedClass || '')}</td>
            <td>${severityBadgeHtml(item.severity || 'Benign')}</td>
            <td class="text-right mono tabular-nums">${Number(item.anomalyScore || 0).toFixed(3)}</td>
            <td>${item.alertAcknowledged ? '<span class="text-success">Acknowledged</span>' : item.isAnomaly ? '<span class="text-danger">Open Alert</span>' : '<span class="text-muted">Logged</span>'}</td>
            <td class="text-right">
              ${
                item.isAnomaly
                  ? `<button type="button" class="btn btn-secondary" data-ack-id="${escapeHtml(item.id)}" data-ack-flow="${escapeHtml(item.flowId)}" data-ack-next="${item.alertAcknowledged ? 'false' : 'true'}">${item.alertAcknowledged ? 'Reopen' : 'Acknowledge'}</button>`
                  : '<span class="text-muted text-xs">—</span>'
              }
            </td>
          </tr>`
        )
        .join('')}
    </tbody>
  </table>`;

  wrap.querySelectorAll('button[data-ack-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const flowId = btn.getAttribute('data-ack-flow');
      const next = btn.getAttribute('data-ack-next') === 'true';
      state.historyError = null;
      const existing = state.localSessionHistory.find((r) => r.flowId === flowId);
      if (existing) existing.alertAcknowledged = next;
      else state.localSessionHistory.push({ flowId, alertAcknowledged: next });
      updateSidebarFooter();
      renderHistory();
    });
  });
}

function renderDataset() {
  $('dataset-reset-btn')?.classList.toggle('hidden', !state.summary.isUploaded);

  const errEl = $('dataset-error');
  if (errEl) {
    if (state.datasetError) {
      errEl.textContent = state.datasetError;
      errEl.classList.remove('hidden');
    } else errEl.classList.add('hidden');
  }
  const warnEl = $('dataset-warning');
  if (warnEl) {
    if (state.datasetWarning) {
      warnEl.textContent = state.datasetWarning;
      warnEl.classList.remove('hidden');
    } else warnEl.classList.add('hidden');
  }

  const s = state.summary;
  $('dataset-kpi-strip').innerHTML = `
    <div class="kpi-cell"><div class="kpi-label">Rows Read</div><div class="kpi-value-row"><span class="kpi-value tabular-nums">${s.totalRowsRead.toLocaleString()}</span></div><div class="kpi-meta truncate">${escapeHtml(s.datasetName)}</div></div>
    <div class="kpi-cell"><div class="kpi-label">Valid Unique Rows</div><div class="kpi-value-row"><span class="kpi-value text-success tabular-nums">${s.validRowsKept.toLocaleString()}</span></div><div class="kpi-meta tabular-nums">${s.duplicatesRemoved || 0} duplicates removed</div></div>
    <div class="kpi-cell"><div class="kpi-label">Sanitized Values</div><div class="kpi-value-row"><span class="kpi-value tabular-nums">${(s.sanitizedInfValues || 0).toLocaleString()}</span></div><div class="kpi-meta tabular-nums">${s.droppedNaRows || 0} invalid rows dropped</div></div>
    <div class="kpi-cell"><div class="kpi-label">Scaling &amp; Window</div><div class="kpi-value-row"><span class="kpi-value tabular-nums">${s.featureCount} feats</span></div><div class="kpi-meta">${escapeHtml(s.scalingMethod)} · T = ${s.sequenceWindowSize}</div></div>
  `;

  $('dataset-balance-sub').textContent = `${s.classDistribution.length} traffic classes detected in ${s.datasetName}.`;
  renderHorizontalBarChart($('chart-dataset-balance'), s.classDistribution.slice(0, 12), {
    labelKey: 'label',
    valueKey: 'count',
    valueLabel: 'Rows',
    colorFn: (d) => (d.label === 'BENIGN' ? '#10b981' : '#3b82f6'),
    valueFormat: (v, d) => `${v} (${d.percentage}%)`,
  });

  $('feature-schema-grid').innerHTML = FEATURE_KEYS.map(
    (fk, idx) =>
      `<div class="schema-row"><span>${escapeHtml(fk.label)}</span><span class="mono text-muted">f_${String(idx + 1).padStart(2, '0')}</span></div>`
  ).join('');
}

function renderLiveMonitor() {
  const monBtn = $('monitor-toggle-btn');
  const monLabel = $('monitor-toggle-label');
  if (monBtn && monLabel) {
    monBtn.className = state.liveActive ? 'btn btn-danger' : 'btn btn-success';
    monLabel.textContent = state.liveActive ? 'Pause Stream' : 'Start Stream';
  }
  $('monitor-status-tag')?.classList.toggle('hidden', !state.liveActive);
  const scenSel = $('monitor-scenario-select');
  if (scenSel) scenSel.value = state.liveScenario;
  const rateSel = $('monitor-rate-select');
  if (rateSel) rateSel.value = String(state.liveRateMs);

  const now = Date.now();
  state.liveEventTimes = state.liveEventTimes.filter((t) => now - t <= 60000);
  const epsMin = state.liveEventTimes.length;
  const rolling = state.scoredFlows.slice(-40);
  const flaggedCount = rolling.filter((f) => f.isAnomalyPredicted).length;
  const threatPct = rolling.length > 0 ? (flaggedCount / rolling.length) * 100 : 0;
  const meanRoll = rolling.length > 0 ? rolling.reduce((acc, f) => acc + f.anomalyScore, 0) / rolling.length : 0;
  const openAlerts = state.scoredFlows.filter((f) => f.isAnomalyPredicted && !isLocalAcknowledged(f.id)).length;
  const critUnack = state.scoredFlows.filter((f) => f.severity === 'Critical' && !isLocalAcknowledged(f.id)).length;

  $('mon-eps').textContent = state.liveActive ? epsMin.toFixed(1) : '0.0';
  $('mon-streamed-sub').textContent = `${state.liveSeq.toLocaleString()} live events ingested`;
  $('mon-critical').textContent = critUnack.toLocaleString();
  $('mon-open-sub').textContent = `${openAlerts.toLocaleString()} total open alerts`;
  $('mon-threat-pct').textContent = `${threatPct.toFixed(1)}%`;
  $('mon-mean-score').textContent = meanRoll.toFixed(3);
  $('mon-window-sub').textContent = `Last ${rolling.length} flows`;

  renderAreaChart($('chart-live-timeline'), rolling, {
    yKey: 'anomalyScore',
    xKey: 'timestamp',
    threshold: state.threshold,
    tooltipTitleFn: (d) => `${d.id} · ${d.timestamp}`,
    tooltipRowsFn: (d) => [
      { label: 'Score', value: d.anomalyScore.toFixed(4), color: d.anomalyScore >= state.threshold ? '#ef4444' : '#38bdf8' },
      { label: 'Class', value: d.predictedClass, color: 'var(--text-secondary)' },
      { label: 'Source', value: d.srcIp, color: 'var(--text-muted)' },
    ],
    onPointClick: (d) => {
      state.selectedFlowId = d.id;
      switchTab('traffic');
    },
  });

  const protoMap = new Map();
  rolling.forEach((f) => {
    const p = f.protocol || 'TCP';
    protoMap.set(p, (protoMap.get(p) || 0) + 1);
  });
  const protoData = Array.from(protoMap.entries())
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count);
  renderHorizontalBarChart($('chart-live-protocol'), protoData, {
    labelKey: 'label',
    valueKey: 'count',
    valueLabel: 'Flows',
    colorFn: (d) => (d.label === 'TCP' ? '#38bdf8' : d.label === 'UDP' ? '#a78bfa' : '#f59e0b'),
    valueFormat: (v) => String(v),
  });

  document.querySelectorAll('#stream-filter-group .seg-btn').forEach((b) => {
    b.classList.toggle('active', b.getAttribute('data-sfilter') === state.streamFilter);
  });

  const consoleEl = $('live-stream-console');
  if (consoleEl) {
    const streamRows = [...state.scoredFlows]
      .reverse()
      .filter((f) => {
        if (state.streamFilter === 'flagged') return f.isAnomalyPredicted;
        if (state.streamFilter === 'critical') return f.severity === 'Critical';
        return true;
      })
      .slice(0, 60);

    if (streamRows.length === 0) {
      consoleEl.innerHTML = '<div class="empty-state">No events match this stream filter.</div>';
    } else {
      consoleEl.innerHTML = streamRows
        .map((f) => {
          const pct = Math.min(100, Math.round(f.anomalyScore * 100));
          const col = SEVERITY_COLORS[f.severity] || '#64748b';
          return `<button type="button" class="stream-row sev-${escapeHtml(f.severity)}" data-stream-flow="${escapeHtml(f.id)}">
            <span class="text-muted">${escapeHtml(f.timestamp)}</span>
            <span class="truncate">${escapeHtml(f.srcIp)} &rarr; ${escapeHtml(f.dstIp)}:${escapeHtml(f.features?.destinationPort ?? 0)}</span>
            <span class="stream-proto text-muted">${escapeHtml(f.protocol || 'TCP')}</span>
            <span class="truncate" style="color:${f.isAnomalyPredicted ? '#f8fafc' : '#94a3b8'}">${escapeHtml(f.predictedClass)}</span>
            <span class="stream-sev font-semibold" style="color:${col}">${escapeHtml(f.severity)}</span>
            <span class="score-bar-inline tabular-nums">
              <span class="score-mini-track"><span class="score-mini-fill" style="width:${pct}%;background:${col}"></span></span>
              <span>${f.anomalyScore.toFixed(2)}</span>
            </span>
          </button>`;
        })
        .join('');
      consoleEl.querySelectorAll('[data-stream-flow]').forEach((row) => {
        row.addEventListener('click', () => {
          state.selectedFlowId = row.getAttribute('data-stream-flow');
          switchTab('traffic');
        });
      });
    }
  }

  renderTopSourcesTable($('live-top-sources'), state.scoredFlows, 8);
}

function buildReportData() {
  const flows = state.scoredFlows;
  const evalSummary = evaluateFlows(flows, state.threshold);
  const correlation = computeCorrelationMatrix(flows);
  const classMap = new Map();
  flows.forEach((f) => classMap.set(f.predictedClass, (classMap.get(f.predictedClass) || 0) + 1));
  const classCounts = Array.from(classMap.entries())
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count);

  const flaggedCount = flows.filter((f) => f.isAnomalyPredicted).length;
  const criticalCount = flows.filter((f) => f.severity === 'Critical').length;
  const openAlerts = flows.filter((f) => f.isAnomalyPredicted && !isLocalAcknowledged(f.id)).length;
  const ackAlerts = flows.filter((f) => f.isAnomalyPredicted && isLocalAcknowledged(f.id)).length;
  const meanScore = flows.length > 0 ? flows.reduce((acc, f) => acc + f.anomalyScore, 0) / flows.length : 0;
  const topIncidents = [...flows].sort((a, b) => b.anomalyScore - a.anomalyScore).slice(0, 12);

  const mitigations = classCounts
    .filter((c) => c.label !== 'BENIGN')
    .slice(0, 5)
    .map((c) => ({
      label: c.label,
      count: c.count,
      actions: (MITIGATION_GUIDE[c.label] || MITIGATION_GUIDE.BENIGN).actions || [],
    }));

  return {
    title: state.reportConfig.title.trim() || 'Executive SOC Incident Summary Report',
    organization: state.reportConfig.organization.trim() || 'Enterprise Security Operations Center',
    analyst: state.reportConfig.analyst.trim() || 'Tier-2 SOC Lead',
    sections: { ...state.reportConfig.sections },
    generatedAt: `${new Date().toISOString().replace('T', ' ').slice(0, 19)} UTC`,
    datasetName: state.summary.datasetName,
    sourceNote: 'Pure-NumPy Stacked LSTM · Browser Preview Simulation (Zero REST APIs)',
    threshold: state.threshold,
    totalFlows: flows.length,
    flaggedCount,
    criticalCount,
    openAlerts,
    ackAlerts,
    meanScore,
    flows,
    evalSummary,
    correlation,
    classCounts,
    topIncidents,
    mitigations,
  };
}

function renderReports() {
  const sheet = $('executive-preview-sheet');
  if (!sheet) return;
  const data = buildReportData();
  const posture = determinePosture(
    data.totalFlows > 0 ? data.flaggedCount / data.totalFlows : 0,
    data.criticalCount
  );
  const postureColor =
    posture.level === 'HIGH RISK' ? 'var(--danger)' : posture.level === 'GUARDED' ? 'var(--warning)' : 'var(--success)';
  const maxClass = Math.max(1, ...data.classCounts.map((c) => c.count));

  const distHtml = data.sections.distribution
    ? `<div class="report-section">
        <h3>Traffic Classification Distribution</h3>
        ${data.classCounts
          .slice(0, 9)
          .map((c) => {
            const pct = data.totalFlows > 0 ? (c.count / data.totalFlows) * 100 : 0;
            const w = Math.max(2, (c.count / maxClass) * 100);
            const col = c.label === 'BENIGN' ? '#10b981' : '#38bdf8';
            return `<div class="dist-bar-row">
              <span class="truncate">${escapeHtml(c.label)}</span>
              <span class="dist-bar-track"><span class="dist-bar-fill" style="width:${w.toFixed(1)}%;background:${col}"></span></span>
              <span class="mono text-right tabular-nums text-muted">${c.count} (${pct.toFixed(1)}%)</span>
            </div>`;
          })
          .join('')}
      </div>`
    : '';

  const cmHtml = data.sections.confusion
    ? `<div class="report-section">
        <h3>Model Evaluation &amp; Matrix Verification</h3>
        <p class="text-xs text-muted mono tabular-nums" style="margin:0 0 10px">Binary: TN=${data.evalSummary.tn} · FP=${data.evalSummary.fp} · FN=${data.evalSummary.fn} · TP=${data.evalSummary.tp} · Multi-class sum=${data.evalSummary.matrixTotal}/${data.totalFlows} (${data.evalSummary.correctMulti} correct, ${data.evalSummary.misclassifiedCount} misclassified)</p>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Class Label</th><th class="text-right">Support</th><th class="text-right">Precision</th><th class="text-right">Recall</th><th class="text-right">F1-Score</th></tr></thead>
          <tbody>
            ${(data.evalSummary.perClassMetrics || [])
              .map(
                (c) => `<tr>
                  <td>${escapeHtml(c.label)}</td>
                  <td class="text-right mono tabular-nums">${c.support}</td>
                  <td class="text-right mono tabular-nums">${(c.precision * 100).toFixed(1)}%</td>
                  <td class="text-right mono tabular-nums">${(c.recall * 100).toFixed(1)}%</td>
                  <td class="text-right mono tabular-nums text-success">${(c.f1 * 100).toFixed(1)}%</td>
                </tr>`
              )
              .join('')}
          </tbody>
        </table></div>
      </div>`
    : '';

  const corrHtml = data.sections.correlation
    ? `<div class="report-section">
        <h3>Top Correlated Flow Features (Pearson r)</h3>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Feature A</th><th>Feature B</th><th>Direction</th><th class="text-right">Pearson r</th></tr></thead>
          <tbody>
            ${(data.correlation.topPairs || [])
              .slice(0, 8)
              .map(
                (p) => `<tr>
                  <td>${escapeHtml(p.featureA)}</td>
                  <td>${escapeHtml(p.featureB)}</td>
                  <td class="${p.r >= 0 ? 'text-danger' : 'text-accent'}">${p.r >= 0 ? 'Positive' : 'Inverse'}</td>
                  <td class="text-right mono tabular-nums font-semibold ${p.r >= 0 ? 'text-danger' : 'text-accent'}">${p.r >= 0 ? '+' : ''}${p.r.toFixed(3)}</td>
                </tr>`
              )
              .join('')}
          </tbody>
        </table></div>
      </div>`
    : '';

  const incHtml = data.sections.incidents
    ? `<div class="report-section">
        <h3>Highest-Risk Incidents</h3>
        <div class="table-wrap"><table class="data-table">
          <thead><tr><th>Flow</th><th>Source &rarr; Dest</th><th>Predicted</th><th>Severity</th><th class="text-right">Score</th></tr></thead>
          <tbody>
            ${data.topIncidents
              .slice(0, 10)
              .map(
                (f) => `<tr>
                  <td class="mono text-xs">${escapeHtml(f.id)} · ${escapeHtml(f.timestamp)}</td>
                  <td class="mono text-xs">${escapeHtml(f.srcIp)} &rarr; ${escapeHtml(f.dstIp)}:${escapeHtml(f.features?.destinationPort ?? 0)}</td>
                  <td>${escapeHtml(f.predictedClass)}</td>
                  <td>${severityBadgeHtml(f.severity)}</td>
                  <td class="text-right mono tabular-nums">${f.anomalyScore.toFixed(3)}</td>
                </tr>`
              )
              .join('')}
          </tbody>
        </table></div>
      </div>`
    : '';

  const mitHtml = data.sections.mitigations && data.mitigations.length > 0
    ? `<div class="report-section">
        <h3>Recommended Containment Playbooks</h3>
        ${data.mitigations
          .map(
            (m) => `<div style="margin-bottom:10px">
              <div class="text-sm font-semibold">${escapeHtml(m.label)} <span class="text-muted text-xs mono">(${m.count} flows)</span></div>
              <ul class="mitigation-list">${m.actions.map((a) => `<li>${escapeHtml(a)}</li>`).join('')}</ul>
            </div>`
          )
          .join('')}
      </div>`
    : '';

  sheet.innerHTML = `<div class="report-sheet-banner">
      <div class="report-sheet-eyebrow">VYRO Security Operations Center · Executive Preview</div>
      <div class="report-sheet-title">${escapeHtml(data.title)}</div>
      <div class="report-sheet-meta">${escapeHtml(data.organization)} · Analyst: ${escapeHtml(data.analyst)} · ${escapeHtml(data.generatedAt)}</div>
      <div class="report-sheet-meta">Dataset: ${escapeHtml(data.datasetName)} · Threshold: ${data.threshold.toFixed(2)} · Posture: <strong style="color:${postureColor}">${escapeHtml(posture.level)}</strong></div>
    </div>
    <div class="report-kpi-grid">
      <div class="report-kpi-box"><div class="kpi-label">Analyzed Flows</div><div class="kpi-value mono tabular-nums" style="font-size:20px;margin-top:4px">${data.totalFlows.toLocaleString()}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Flagged Intrusions</div><div class="kpi-value text-danger mono tabular-nums" style="font-size:20px;margin-top:4px">${data.flaggedCount.toLocaleString()}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Open / Critical Alerts</div><div class="kpi-value text-danger mono tabular-nums" style="font-size:20px;margin-top:4px">${data.openAlerts} / ${data.criticalCount}</div></div>
      <div class="report-kpi-box"><div class="kpi-label">Detection F1 / AUC</div><div class="kpi-value text-success mono tabular-nums" style="font-size:20px;margin-top:4px">${(data.evalSummary.f1Score * 100).toFixed(1)}% / ${data.evalSummary.rocAuc.toFixed(3)}</div></div>
    </div>
    <p class="text-sm" style="color:var(--text-secondary);margin:0">${escapeHtml(posture.summary)}</p>
    ${distHtml}${cmHtml}${corrHtml}${incHtml}${mitHtml}`;
}

function downloadExecutivePdf() {
  const data = buildReportData();
  const pdfBytes = generateSocPdfBytes(data);
  const blob = new Blob([pdfBytes], { type: 'application/pdf' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `vyro_soc_executive_report_${new Date().toISOString().slice(0, 10)}.pdf`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  const msg = $('report-status-msg');
  if (msg) {
    msg.textContent = `Downloaded PDF report (${(pdfBytes.length / 1024).toFixed(1)} KB) generated at ${data.generatedAt}.`;
    msg.classList.remove('hidden');
  }
}

function downloadExecutiveWord() {
  const data = buildReportData();
  const blob = generateWordDocBlob(data);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `vyro_soc_executive_report_${new Date().toISOString().slice(0, 10)}.doc`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  const msg = $('report-status-msg');
  if (msg) {
    msg.textContent = `Downloaded Word report (.doc / .docx compatible) generated at ${data.generatedAt}.`;
    msg.classList.remove('hidden');
  }
}

function renderActiveTab() {
  switch (state.activeTab) {
    case 'overview':
      renderOverview();
      break;
    case 'geo':
      renderGeoPage();
      break;
    case 'ngfw':
      renderNgfwPage();
      break;
    case 'traffic':
      renderTraffic();
      break;
    case 'evaluation':
      renderEvaluation();
      break;
    case 'history':
      renderHistory();
      break;
    case 'reports':
      renderReports();
      break;
    case 'dataset':
      renderDataset();
      break;
  }
}

function stopLiveFeed() {
  state.liveActive = false;
  if (state.liveTimer) {
    window.clearInterval(state.liveTimer);
    state.liveTimer = null;
  }
  updateTopbarTelemetry();
  updateSidebarFooter();
}

function ingestLiveFlow(scenarioOverride = null, notifyToast = false) {
  state.liveSeq += 1;
  state.liveEventTimes.push(Date.now());
  const scen = scenarioOverride || state.liveScenario;
  // Advance real-time SOC telemetry, geo-origin attack arcs, NGFW hits, alerts & SIEM stream
  simulateSocTick(state.soc, scen, false);

  const newFlow = generateRealtimeFlow(state.liveSeq, scen);
  state.rawFlows = [...state.rawFlows.slice(-179), newFlow];
  state.scoredFlows = runLstmPipeline(state.rawFlows, state.threshold);
  state.visibleCount = state.scoredFlows.length;
  state.summary = buildPreprocessingSummary(state.scoredFlows, {
    datasetName: `Live Network Stream (${scen})`,
    totalRowsRead: state.liveSeq + 120,
    engineSource: 'browser-preview',
  });
  const latest = state.scoredFlows[state.scoredFlows.length - 1];
  if (notifyToast && latest && latest.severity === 'Critical' && Math.random() < 0.25) {
    pushAlertToast(latest);
  }
  return latest;
}

function injectAttackBurst(count = 8) {
  const burstScenario = state.liveScenario === 'benign' || state.liveScenario === 'mixed' ? 'ddos' : state.liveScenario;
  let lastCritical = null;
  for (let i = 0; i < count; i++) {
    simulateSocTick(state.soc, burstScenario, true);
    const scored = ingestLiveFlow(burstScenario, false);
    if (scored && scored.isAnomalyPredicted) lastCritical = scored;
  }
  if (lastCritical) pushAlertToast(lastCritical);
  updateSidebarFooter();
  renderActiveTab();
}

function startLiveFeed(skipInitialRender = false) {
  stopReplay();
  stopLiveFeed();
  state.liveActive = true;
  state.liveTimer = window.setInterval(() => {
    ingestLiveFlow(null, true);
    updateTopbarTelemetry();
    updateSidebarFooter();
    if (state.activeTab === 'overview') renderOverview();
    else if (state.activeTab === 'geo') renderGeoPage();
    else if (state.activeTab === 'ngfw') renderNgfwPage();
    else if (state.activeTab === 'history') renderHistory();
  }, state.liveRateMs);
  updateTopbarTelemetry();
  updateSidebarFooter();
  if (!skipInitialRender) renderActiveTab();
}

function stopReplay() {
  state.isReplaying = false;
  if (state.replayTimer) {
    window.clearInterval(state.replayTimer);
    state.replayTimer = null;
  }
}

function toggleReplay() {
  if (state.isReplaying) {
    stopReplay();
    renderOverview();
    return;
  }
  stopLiveFeed();
  if (state.visibleCount >= state.scoredFlows.length) {
    state.visibleCount = Math.min(10, state.scoredFlows.length);
  }
  state.isReplaying = true;
  state.replayTimer = window.setInterval(() => {
    if (state.visibleCount >= state.scoredFlows.length) {
      stopReplay();
    } else {
      state.visibleCount = Math.min(state.scoredFlows.length, state.visibleCount + 2);
    }
    if (state.activeTab === 'overview') renderOverview();
  }, 180);
  renderOverview();
}

function resetBenchmark() {
  stopLiveFeed();
  stopReplay();
  state.liveSeq = 0;
  state.datasetError = null;
  state.datasetWarning = null;
  state.rawFlows = generateCicidsBenchmarkFlows();
  state.scoredFlows = runLstmPipeline(state.rawFlows, state.threshold);
  state.visibleCount = state.scoredFlows.length;
  state.selectedFlowId = state.scoredFlows.find((f) => f.isAnomalyPredicted)?.id || state.scoredFlows[0]?.id || null;
  state.summary = buildPreprocessingSummary(state.scoredFlows);
  updateSidebarFooter();
  renderActiveTab();
}

async function handleCsvUpload(file) {
  if (!file) return;
  if (!file.name.toLowerCase().endsWith('.csv')) {
    state.datasetError = 'Please select a valid .csv file formatted with CICIDS2017 headers.';
    switchTab('dataset');
    return;
  }

  stopLiveFeed();
  stopReplay();
  state.datasetError = null;
  state.datasetWarning = null;

  try {
    const text = await file.text();
    const parsed = parseCicidsCsv(text, file.name, state.threshold);
    state.rawFlows = parsed.rawFlows;
    state.scoredFlows = parsed.flows;
    state.visibleCount = parsed.flows.length;
    state.summary = parsed.summary;
    state.datasetWarning = parsed.warning;
    state.selectedFlowId = parsed.flows.find((f) => f.isAnomalyPredicted)?.id || parsed.flows[0]?.id || null;
    updateSidebarFooter();
    switchTab('overview');
  } catch (err) {
    state.datasetError = err.message || 'Could not process the selected CSV file.';
    switchTab('dataset');
  }
}

function downloadBlob(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function exportFilteredCsv() {
  const rows = getFilteredTrafficFlows();
  const header = ['ID', 'Timestamp', 'Source IP', 'Destination IP', 'Destination Port', 'Protocol', 'Ground Truth', 'Predicted Class', 'Severity', 'Anomaly Score', 'Confidence', 'Flagged'];
  const lines = [header.map(csvCell).join(',')];
  for (const f of rows) {
    lines.push(
      [
        f.id,
        f.timestamp,
        f.srcIp,
        f.dstIp,
        f.features.destinationPort,
        f.protocol,
        f.groundTruth,
        f.predictedClass,
        f.severity,
        f.anomalyScore.toFixed(4),
        f.confidence.toFixed(4),
        f.isAnomalyPredicted ? 1 : 0,
      ]
        .map(csvCell)
        .join(',')
    );
  }
  downloadBlob(lines.join('\r\n'), 'vyro_filtered_flows.csv', 'text/csv;charset=utf-8');
}

function downloadSampleCicidsCsv() {
  const sample = generateCicidsBenchmarkFlows().slice(0, 40);
  const header = ['Source IP', 'Destination IP', 'Protocol', 'Timestamp', ...FEATURE_KEYS.map((k) => k.label), 'Label'];
  const lines = [header.map(csvCell).join(',')];
  for (const f of sample) {
    lines.push(
      [f.srcIp, f.dstIp, f.protocol, f.timestamp, ...FEATURE_KEYS.map((k) => f.features[k.key]), f.groundTruth]
        .map(csvCell)
        .join(',')
    );
  }
  downloadBlob(lines.join('\r\n'), 'vyro_cicids2017_sample.csv', 'text/csv;charset=utf-8');
}

function bindEvents() {
  // URL routing navigation
  document.querySelectorAll('.nav-item[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
  });
  window.addEventListener('popstate', () => {
    switchTab(getInitialTab(), false);
  });
  window.addEventListener('hashchange', () => {
    if (useHashRouting()) switchTab(getInitialTab(), false);
  });
  $('open-menu-btn')?.addEventListener('click', openMobileDrawer);
  $('close-menu-btn')?.addEventListener('click', closeMobileDrawer);
  $('drawer-backdrop')?.addEventListener('click', closeMobileDrawer);

  // Theme toggle
  $('theme-toggle-btn')?.addEventListener('click', toggleTheme);

  // Audio alert ping toggle
  $('audio-toggle-btn')?.addEventListener('click', () => {
    state.audioEnabled = !state.audioEnabled;
    $('audio-icon-off')?.classList.toggle('hidden', state.audioEnabled);
    $('audio-icon-on')?.classList.toggle('hidden', !state.audioEnabled);
    if (state.audioEnabled) playCriticalPing();
  });

  // Topbar Alert Bell dropdown
  $('alert-bell-btn')?.addEventListener('click', (e) => {
    e.stopPropagation();
    state.alertDropdownOpen = !state.alertDropdownOpen;
    $('alert-dropdown')?.classList.toggle('hidden', !state.alertDropdownOpen);
    $('alert-bell-btn')?.setAttribute('aria-expanded', state.alertDropdownOpen ? 'true' : 'false');
    if (state.alertDropdownOpen) renderAlertDropdown();
  });
  $('bell-ack-all-btn')?.addEventListener('click', acknowledgeAllOpenAlerts);
  $('bell-view-all-btn')?.addEventListener('click', () => {
    state.alertDropdownOpen = false;
    $('alert-dropdown')?.classList.add('hidden');
    $('alert-bell-btn')?.setAttribute('aria-expanded', 'false');
    switchTab('history');
  });
  document.addEventListener('click', (e) => {
    if (!state.alertDropdownOpen) return;
    const wrap = document.querySelector('.alert-bell-wrap');
    if (wrap && !wrap.contains(e.target)) {
      state.alertDropdownOpen = false;
      $('alert-dropdown')?.classList.add('hidden');
      $('alert-bell-btn')?.setAttribute('aria-expanded', 'false');
    }
  });

  // Topbar quick Export PDF and Word
  $('topbar-pdf-btn')?.addEventListener('click', downloadExecutivePdf);
  $('topbar-docx-btn')?.addEventListener('click', downloadExecutiveWord);

  // Overview posture shortcuts
  $('posture-open-report-btn')?.addEventListener('click', () => switchTab('reports'));
  $('overview-goto-alerts-btn')?.addEventListener('click', () => switchTab('history'));
  $('overview-burst-btn')?.addEventListener('click', () => injectAttackBurst(8));

  // Header upload
  $('header-upload-btn')?.addEventListener('click', () => $('header-csv-input')?.click());
  $('header-csv-input')?.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) handleCsvUpload(file);
    e.target.value = '';
  });

  // Live feed controls (Overview + Live Monitor synced)
  const toggleStream = () => {
    if (state.liveActive) {
      stopLiveFeed();
      renderActiveTab();
    } else {
      startLiveFeed();
    }
  };
  $('live-toggle-btn')?.addEventListener('click', toggleStream);
  $('monitor-toggle-btn')?.addEventListener('click', toggleStream);
  $('monitor-burst-btn')?.addEventListener('click', () => injectAttackBurst(8));
  $('monitor-reset-btn')?.addEventListener('click', resetBenchmark);

  const syncScenario = (val) => {
    state.liveScenario = val;
    const a = $('live-scenario-select');
    const b = $('monitor-scenario-select');
    if (a) a.value = val;
    if (b) b.value = val;
  };
  $('live-scenario-select')?.addEventListener('change', (e) => syncScenario(e.target.value));
  $('monitor-scenario-select')?.addEventListener('change', (e) => syncScenario(e.target.value));

  const syncRate = (val) => {
    state.liveRateMs = Number(val) || 900;
    const a = $('live-rate-select');
    const b = $('monitor-rate-select');
    if (a) a.value = String(state.liveRateMs);
    if (b) b.value = String(state.liveRateMs);
    if (state.liveActive) startLiveFeed();
  };
  $('live-rate-select')?.addEventListener('change', (e) => syncRate(e.target.value));
  $('monitor-rate-select')?.addEventListener('change', (e) => syncRate(e.target.value));
  $('live-reset-btn')?.addEventListener('click', resetBenchmark);

  // Live stream console filter
  document.querySelectorAll('#stream-filter-group .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.streamFilter = btn.getAttribute('data-sfilter') || 'all';
      renderLiveMonitor();
    });
  });

  // Threshold sliders
  $('overview-threshold')?.addEventListener('input', (e) => updateThreshold(e.target.value));
  $('eval-threshold')?.addEventListener('input', (e) => updateThreshold(e.target.value));

  // Confusion matrix Counts | Row % mode toggle
  document.querySelectorAll('#cm-mode-group .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.cmMode = btn.getAttribute('data-cmmode') || 'counts';
      renderEvaluation();
    });
  });

  // Replay controls
  $('replay-play-btn')?.addEventListener('click', toggleReplay);
  $('replay-step-btn')?.addEventListener('click', () => {
    stopLiveFeed();
    stopReplay();
    state.visibleCount = Math.min(state.scoredFlows.length, state.visibleCount + 1);
    renderOverview();
  });
  $('replay-reset-btn')?.addEventListener('click', () => {
    stopLiveFeed();
    stopReplay();
    state.visibleCount = Math.min(10, state.scoredFlows.length);
    renderOverview();
  });

  // Traffic Analysis filters
  $('traffic-search')?.addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderTraffic();
  });
  document.querySelectorAll('#severity-filter-group .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.severityFilter = btn.getAttribute('data-sev');
      document.querySelectorAll('#severity-filter-group .seg-btn').forEach((b) =>
        b.classList.toggle('active', b === btn)
      );
      renderTraffic();
    });
  });
  $('traffic-class-filter')?.addEventListener('change', (e) => {
    state.classFilter = e.target.value;
    renderTraffic();
  });
  $('traffic-flagged-only')?.addEventListener('change', (e) => {
    state.flaggedOnly = Boolean(e.target.checked);
    renderTraffic();
  });
  $('traffic-export-btn')?.addEventListener('click', exportFilteredCsv);

  document.querySelectorAll('.sort-btn[data-sort]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-sort');
      if (state.sortKey === key) state.sortDir = state.sortDir === 'desc' ? 'asc' : 'desc';
      else {
        state.sortKey = key;
        state.sortDir = 'desc';
      }
      renderTraffic();
    });
  });

  // History controls
  document.querySelectorAll('#history-filter-group .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.historyFilter = btn.getAttribute('data-hfilter');
      renderHistory();
    });
  });
  $('history-ack-all-btn')?.addEventListener('click', acknowledgeAllOpenAlerts);
  $('history-refresh-btn')?.addEventListener('click', () => {
    updateSidebarFooter();
    renderHistory();
  });
  $('history-clear-btn')?.addEventListener('click', () => {
    state.historyError = null;
    state.localSessionHistory = [];
    updateSidebarFooter();
    renderHistory();
  });

  // Executive Reports controls
  const bindReportInput = (id, key) => {
    $(id)?.addEventListener('input', (e) => {
      state.reportConfig[key] = e.target.value;
      if (state.activeTab === 'reports') renderReports();
    });
  };
  bindReportInput('report-title-input', 'title');
  bindReportInput('report-org-input', 'organization');
  bindReportInput('report-analyst-input', 'analyst');

  const bindReportToggle = (id, secKey) => {
    $(id)?.addEventListener('change', (e) => {
      state.reportConfig.sections[secKey] = Boolean(e.target.checked);
      if (state.activeTab === 'reports') renderReports();
    });
  };
  bindReportToggle('rep-sec-dist', 'distribution');
  bindReportToggle('rep-sec-cm', 'confusion');
  bindReportToggle('rep-sec-corr', 'correlation');
  bindReportToggle('rep-sec-inc', 'incidents');
  bindReportToggle('rep-sec-mit', 'mitigations');

  $('report-download-pdf-btn')?.addEventListener('click', downloadExecutivePdf);
  $('report-download-docx-btn')?.addEventListener('click', downloadExecutiveWord);
  $('report-download-csv-btn')?.addEventListener('click', () => {
    const csv = buildMetricsCsv(buildReportData());
    downloadBlob(csv, `vyro_soc_metrics_${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv;charset=utf-8');
  });
  $('report-download-json-btn')?.addEventListener('click', () => {
    const json = buildMetricsJson(buildReportData());
    downloadBlob(json, `vyro_soc_metrics_${new Date().toISOString().slice(0, 10)}.json`, 'application/json;charset=utf-8');
  });
  $('report-print-btn')?.addEventListener('click', () => {
    if (state.activeTab !== 'reports') switchTab('reports');
    window.setTimeout(() => window.print(), 100);
  });

  // Dataset Lab controls
  $('download-sample-csv-btn')?.addEventListener('click', downloadSampleCicidsCsv);
  $('dataset-reset-btn')?.addEventListener('click', resetBenchmark);

  const dropzone = $('csv-dropzone');
  const dsInput = $('dataset-csv-input');
  dropzone?.addEventListener('click', () => dsInput?.click());
  dropzone?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      dsInput?.click();
    }
  });
  dropzone?.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('dragging');
  });
  dropzone?.addEventListener('dragleave', () => dropzone.classList.remove('dragging'));
  dropzone?.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('dragging');
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) handleCsvUpload(file);
  });
  dsInput?.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) handleCsvUpload(file);
    e.target.value = '';
  });

  // Command center live stream toggle + geo burst + auto-mitigate + SIEM filter/search
  $('cmd-live-toggle-btn')?.addEventListener('click', toggleStream);
  const toggleGeoAutoRotate = () => {
    state.geoAutoRotate = !state.geoAutoRotate;
    syncGeoControlButtons();
    if (state.activeTab === 'overview') renderOverview();
    else if (state.activeTab === 'geo') renderGeoPage();
  };
  const centerOnNepal = () => {
    state.geoCenterTarget = { lon: SOC_HUB.lon, lat: SOC_HUB.lat };
    if (state.activeTab === 'overview') renderOverview();
    else if (state.activeTab === 'geo') renderGeoPage();
  };
  $('geo-autorotate-btn')?.addEventListener('click', toggleGeoAutoRotate);
  $('geo-page-autorotate-btn')?.addEventListener('click', toggleGeoAutoRotate);
  $('geo-center-np-btn')?.addEventListener('click', centerOnNepal);
  $('geo-page-center-np-btn')?.addEventListener('click', centerOnNepal);

  $('geo-burst-btn')?.addEventListener('click', () => injectAttackBurst(6));
  $('geo-page-burst-btn')?.addEventListener('click', () => injectAttackBurst(8));
  $('geo-clear-filter-btn')?.addEventListener('click', () => {
    state.soc.selectedGeoCode = null;
    renderGeoPage();
  });
  $('auto-mitigate-toggle')?.addEventListener('click', () => {
    state.soc.autoMitigate = !state.soc.autoMitigate;
    renderOverview();
  });
  $('overview-open-eval-btn')?.addEventListener('click', () => switchTab('evaluation'));

  document.querySelectorAll('#siem-filter-group .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.siemFilter = btn.getAttribute('data-siemfilter') || 'ALL';
      document.querySelectorAll('#siem-filter-group .seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderSiemStreamTable();
    });
  });
  $('siem-search-input')?.addEventListener('input', (e) => {
    state.siemSearch = e.target.value;
    renderSiemStreamTable();
  });

  // Add NGFW rule form
  $('ngfw-add-rule-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const nameEl = $('ngfw-rule-name');
    const actEl = $('ngfw-rule-action');
    const name = nameEl ? nameEl.value.trim() : '';
    const action = actEl ? actEl.value : 'DENY';
    if (!name) return;
    const nextNum = 130 + state.soc.ngfwRules.length * 4;
    state.soc.ngfwRules.push({
      id: `FW-${nextNum}`,
      name,
      hitsPerMin: 1,
      action,
      enabled: true,
    });
    if (nameEl) nameEl.value = '';
    renderNgfwPage();
  });

  // Responsive chart redraw on resize
  let resizeTimer = null;
  window.addEventListener('resize', () => {
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => {
      renderActiveTab();
    }, 120);
  });
}

// Boot with URL route + live UTC clock + continuous real-time attack simulation
syncThresholdsUI();
bindEvents();
updateSidebarFooter();
switchTab(getInitialTab(), false);
updateTopbarTelemetry();
state.clockTimer = window.setInterval(updateTopbarTelemetry, 1000);
startLiveFeed(true);
