// Pure JavaScript SVG chart hydrator for Flask server-rendered pages.
// Reads embedded JSON from <script id="vyro-data"> — zero fetch() or REST API calls.

import {
  renderAreaChart,
  renderMultiLineChart,
  renderHorizontalBarChart,
  renderGroupedBarChart,
  renderConfusionMatrix,
  renderCorrelationMatrix,
} from './charts.js';

function $(id) {
  return document.getElementById(id);
}

function readPayload() {
  const el = $('vyro-data');
  if (!el || !el.textContent) return {};
  try {
    return JSON.parse(el.textContent);
  } catch {
    return {};
  }
}

function initTheme() {
  const stored = window.localStorage.getItem('vyro_theme');
  if (stored === 'light') {
    document.documentElement.classList.remove('dark');
  }
  const syncIcons = () => {
    const dark = document.documentElement.classList.contains('dark');
    $('theme-icon-sun')?.classList.toggle('hidden', !dark);
    $('theme-icon-moon')?.classList.toggle('hidden', dark);
  };
  syncIcons();

  $('theme-toggle-btn')?.addEventListener('click', () => {
    const dark = document.documentElement.classList.toggle('dark');
    window.localStorage.setItem('vyro_theme', dark ? 'dark' : 'light');
    syncIcons();
    renderPageCharts(payload);
  });
}

function initDrawer() {
  const sidebar = $('sidebar');
  const backdrop = $('drawer-backdrop');
  $('open-menu-btn')?.addEventListener('click', () => {
    sidebar?.classList.add('open');
    backdrop?.classList.remove('hidden');
  });
  const close = () => {
    sidebar?.classList.remove('open');
    backdrop?.classList.add('hidden');
  };
  $('close-menu-btn')?.addEventListener('click', close);
  backdrop?.addEventListener('click', close);
}

function initRowLinks() {
  document.querySelectorAll('tr[data-href]').forEach((row) => {
    row.addEventListener('click', () => {
      const href = row.getAttribute('data-href');
      if (href && href.startsWith('/')) {
        window.location.assign(href);
      }
    });
  });
}

function initThresholdSlider() {
  const slider = $('flask-threshold-range');
  const out = $('flask-threshold-val');
  if (!slider || !out) return;
  slider.addEventListener('input', () => {
    out.textContent = Number(slider.value).toFixed(2);
  });
}

let flaskCmMode = 'counts';

function renderPageCharts(data) {
  if (!data || !data.page) return;

  if (data.page === 'overview') {
    renderAreaChart($('chart-anomaly-timeline'), data.timeline || [], {
      yKey: 'anomalyScore',
      xKey: 'timestamp',
      threshold: Number(data.threshold || 0.45),
      emptyMessage: 'No flow predictions stored yet. Upload a CSV in Dataset Lab.',
      tooltipTitleFn: (d) => `${d.id} · ${d.timestamp}`,
      tooltipRowsFn: (d) => [
        { label: 'Anomaly Score', value: Number(d.anomalyScore).toFixed(4), color: d.anomalyScore >= data.threshold ? '#ef4444' : '#3b82f6' },
        { label: 'Predicted', value: d.predictedClass, color: 'var(--text-secondary)' },
        { label: 'Dest Port', value: String(d.destinationPort), color: 'var(--text-muted)' },
      ],
      onPointClick: (d) => {
        window.location.assign(`/traffic?selected=${encodeURIComponent(d.id)}`);
      },
    });

    renderMultiLineChart($('chart-anomaly-frequency'), data.frequency || [], {
      xKey: 'label',
      integerY: true,
      ariaLabel: 'Anomaly detection frequency over flow timestamps',
      tooltipTitleFn: (d) => `Window: ${d.range}`,
      series: [
        { key: 'anomalies', name: 'Anomalies Detected', color: '#ef4444', showDots: true, format: (v) => String(v) },
        { key: 'total', name: 'Total Flows in Window', color: '#3b82f6', dashed: true, format: (v) => String(v) },
      ],
    });

    renderHorizontalBarChart($('chart-class-breakdown'), data.classes || [], {
      labelKey: 'label',
      valueKey: 'count',
      valueLabel: 'Flows',
      colorFn: (d) => (d.label === 'BENIGN' ? '#10b981' : '#3b82f6'),
      valueFormat: (v) => String(v),
    });
  }

  if (data.page === 'traffic') {
    const contribs = data.contributions || [];
    if (contribs.length > 0) {
      renderHorizontalBarChart($('inspector-contrib-chart'), contribs, {
        labelKey: 'feature',
        valueKey: 'error',
        labelWidth: 132,
        valueLabel: 'Dev.',
        colorFn: () => '#ef4444',
        valueFormat: (v) => Number(v).toFixed(4),
      });
    }
  }

  if (data.page === 'evaluation' && data.metricsAvailable && data.metrics) {
    const rm = data.metrics;
    const hist = rm.trainingHistory;
    if (hist && Array.isArray(hist.loss) && hist.loss.length > 0) {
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
    }

    renderMultiLineChart($('chart-roc'), rm.rocCurve || [], {
      xKey: 'fpr',
      numericX: true,
      xDomain: [0, 1],
      yDomain: [0, 1],
      diagonal: true,
      xPrefix: 'FPR ',
      showLegend: false,
      series: [{ key: 'tpr', name: 'TPR', color: '#3b82f6', format: (v) => Number(v).toFixed(3) }],
    });

    const barData = (rm.perClassMetrics || []).map((c) => ({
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

    renderConfusionMatrix($('confusion-matrix-wrap'), rm.confusionClasses || [], rm.confusionMatrix || [], {
      mode: flaskCmMode,
    });
    if (rm.featureCorrelation && Array.isArray(rm.featureCorrelation.matrix)) {
      renderCorrelationMatrix($('correlation-matrix-wrap'), rm.featureCorrelation);
    }
  }

  if (data.page === 'dataset') {
    renderHorizontalBarChart($('chart-dataset-balance'), data.classBalance || [], {
      labelKey: 'label',
      valueKey: 'count',
      valueLabel: 'Rows',
      colorFn: (d) => (d.label === 'BENIGN' ? '#10b981' : '#3b82f6'),
      valueFormat: (v, d) => `${v} (${d.percentage}%)`,
    });
  }
}

const payload = readPayload();
initTheme();
initDrawer();
initRowLinks();
initThresholdSlider();
document.querySelectorAll('#cm-mode-group .seg-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    flaskCmMode = btn.getAttribute('data-cmmode') || 'counts';
    document.querySelectorAll('#cm-mode-group .seg-btn').forEach((b) =>
      b.classList.toggle('active', b === btn)
    );
    renderPageCharts(payload);
  });
});
renderPageCharts(payload);

let resizeTimer = null;
window.addEventListener('resize', () => {
  window.clearTimeout(resizeTimer);
  resizeTimer = window.setTimeout(() => renderPageCharts(payload), 120);
});
