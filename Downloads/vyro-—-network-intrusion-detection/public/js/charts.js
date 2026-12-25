// Pure JavaScript SVG chart renderer (zero external dependencies)
import {
  WORLD_COUNTRIES,
  WORLD_MAP_WIDTH,
  WORLD_MAP_HEIGHT,
  projectMiller,
} from './worldMapData.js';
import { SOC_HUB } from './socTelemetry.js';

export function escapeHtml(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getTooltipEl() {
  return document.getElementById('chart-tooltip');
}

function showTooltip(event, title, rows) {
  const el = getTooltipEl();
  if (!el) return;
  const rowsHtml = rows
    .map(
      (r) =>
        `<div class="tooltip-row"><span style="color:${escapeHtml(r.color || 'var(--text-muted)')}">${escapeHtml(r.label)}</span><span>${escapeHtml(r.value)}</span></div>`
    )
    .join('');
  el.innerHTML = `<div class="tooltip-title">${escapeHtml(title)}</div>${rowsHtml}`;
  el.classList.remove('hidden');

  const pad = 14;
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const rect = el.getBoundingClientRect();
  let left = event.clientX + pad;
  let top = event.clientY + pad;
  if (left + rect.width + 8 > vw) left = event.clientX - rect.width - pad;
  if (top + rect.height + 8 > vh) top = event.clientY - rect.height - pad;
  el.style.left = `${Math.max(8, left)}px`;
  el.style.top = `${Math.max(8, top)}px`;
}

export function hideTooltip() {
  const el = getTooltipEl();
  if (el) el.classList.add('hidden');
}

function getThemeColors() {
  const dark = document.documentElement.classList.contains('dark');
  return {
    grid: dark ? '#1a2538' : '#e2e8f0',
    axisText: dark ? '#8ea0b8' : '#64748b',
    areaStroke: '#38bdf8',
    areaFill: dark ? 'rgba(56, 189, 248, 0.22)' : 'rgba(37, 99, 235, 0.14)',
    threshold: '#ef4444',
    diag: dark ? '#475569' : '#94a3b8',
  };
}

function measureBox(container, fallbackH = 240) {
  const rect = container.getBoundingClientRect();
  const width = Math.max(300, Math.floor(rect.width || container.clientWidth || 640));
  const height = Math.max(120, Math.floor(rect.height || container.clientHeight || fallbackH));
  return { width, height };
}

function niceTicks(maxVal, count = 4, integerOnly = false) {
  const safeMax = Math.max(integerOnly ? 1 : 0.001, maxVal);
  if (integerOnly) {
    const step = Math.max(1, Math.ceil(safeMax / count));
    const top = step * count;
    const ticks = [];
    for (let i = 0; i <= count; i++) ticks.push(i * step);
    return { top, ticks };
  }
  const rawStep = safeMax / count;
  const pow = Math.pow(10, Math.floor(Math.log10(rawStep)));
  const frac = rawStep / pow;
  let niceFrac = 1;
  if (frac > 1 && frac <= 2) niceFrac = 2;
  else if (frac > 2 && frac <= 5) niceFrac = 5;
  else if (frac > 5) niceFrac = 10;
  const step = niceFrac * pow;
  const top = Math.ceil(safeMax / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + step * 0.001; v += step) {
    ticks.push(Number(v.toFixed(4)));
  }
  return { top, ticks };
}

function buildLegend(series) {
  if (!series || series.length === 0) return '';
  return `<div class="chart-legend">${series
    .map(
      (s) =>
        `<span class="legend-item"><span class="legend-swatch" style="background:${escapeHtml(s.color)}"></span><span>${escapeHtml(s.name)}</span></span>`
    )
    .join('')}</div>`;
}

/**
 * Area timeline chart with horizontal threshold line and click/hover points.
 */
export function renderAreaChart(container, data, opts = {}) {
  if (!container) return;
  if (!data || data.length === 0) {
    container.innerHTML = `<div class="empty-state">${escapeHtml(opts.emptyMessage || 'No flow records to plot.')}</div>`;
    return;
  }

  const colors = getThemeColors();
  const { width, height } = measureBox(container, 260);
  const pad = { top: 14, right: 18, bottom: 30, left: 44 };
  const pw = width - pad.left - pad.right;
  const ph = height - pad.top - pad.bottom;

  const yKey = opts.yKey || 'anomalyScore';
  const threshold = typeof opts.threshold === 'number' ? opts.threshold : null;
  const maxY = 1;

  const xPos = (idx) => (data.length === 1 ? pad.left + pw / 2 : pad.left + (idx / (data.length - 1)) * pw);
  const yPos = (val) => pad.top + ph - (Math.max(0, Math.min(maxY, Number(val) || 0)) / maxY) * ph;

  const gridLines = [0, 0.25, 0.5, 0.75, 1]
    .map((t) => {
      const y = yPos(t);
      return `<line x1="${pad.left}" y1="${y}" x2="${pad.left + pw}" y2="${y}" stroke="${colors.grid}" stroke-dasharray="3 3" />
        <text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${t.toFixed(2)}</text>`;
    })
    .join('');

  const points = data.map((d, i) => `${xPos(i).toFixed(1)},${yPos(d[yKey]).toFixed(1)}`);
  const linePath = `M ${points.join(' L ')}`;
  const areaPath = `${linePath} L ${xPos(data.length - 1).toFixed(1)},${(pad.top + ph).toFixed(1)} L ${xPos(0).toFixed(1)},${(pad.top + ph).toFixed(1)} Z`;

  const thLine =
    threshold !== null
      ? `<line x1="${pad.left}" y1="${yPos(threshold).toFixed(1)}" x2="${pad.left + pw}" y2="${yPos(threshold).toFixed(1)}" stroke="${colors.threshold}" stroke-width="1.5" stroke-dasharray="5 4" />
         <text x="${pad.left + pw - 2}" y="${Math.max(pad.top + 11, yPos(threshold) - 5).toFixed(1)}" text-anchor="end" fill="${colors.threshold}" font-size="10.5" font-family="var(--font-mono)">th ${threshold.toFixed(2)}</text>`
      : '';

  const labelStep = Math.max(1, Math.ceil(data.length / 7));
  const xLabels = data
    .map((d, i) => {
      if (i % labelStep !== 0 && i !== data.length - 1) return '';
      const rawLabel = opts.xKey ? d[opts.xKey] : d.timestamp || i + 1;
      return `<text x="${xPos(i).toFixed(1)}" y="${pad.top + ph + 18}" text-anchor="middle" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${escapeHtml(rawLabel)}</text>`;
    })
    .join('');

  const dots = data
    .map((d, i) => {
      const val = Number(d[yKey]) || 0;
      const isAlert = threshold !== null && val >= threshold;
      const r = isAlert ? (data.length > 80 ? 2.8 : 3.4) : 0;
      if (r === 0) return '';
      return `<circle cx="${xPos(i).toFixed(1)}" cy="${yPos(val).toFixed(1)}" r="${r}" fill="#ef4444" opacity="0.88" />`;
    })
    .join('');

  const svgHtml = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Anomaly timeline chart">
    ${gridLines}
    <path d="${areaPath}" fill="${colors.areaFill}" />
    <path d="${linePath}" fill="none" stroke="${colors.areaStroke}" stroke-width="1.8" stroke-linejoin="round" />
    ${thLine}
    ${dots}
    ${xLabels}
    <line class="hover-guide" x1="0" y1="${pad.top}" x2="0" y2="${pad.top + ph}" stroke="${colors.axisText}" stroke-width="1" stroke-dasharray="2 2" opacity="0" />
    <circle class="hover-dot" cx="0" cy="0" r="4.5" fill="#3b82f6" stroke="#ffffff" stroke-width="1.5" opacity="0" />
    <rect class="hover-zone" x="${pad.left}" y="${pad.top}" width="${pw}" height="${ph}" fill="transparent" style="cursor:crosshair" />
  </svg>`;

  container.innerHTML = svgHtml;

  const svg = container.querySelector('svg');
  const zone = svg.querySelector('.hover-zone');
  const guide = svg.querySelector('.hover-guide');
  const dot = svg.querySelector('.hover-dot');

  let activeIdx = -1;
  zone.addEventListener('mousemove', (e) => {
    const rect = svg.getBoundingClientRect();
    const mx = ((e.clientX - rect.left) / rect.width) * width;
    const ratio = pw > 0 ? Math.max(0, Math.min(1, (mx - pad.left) / pw)) : 0;
    const idx = Math.round(ratio * (data.length - 1));
    activeIdx = idx;
    const item = data[idx];
    const cx = xPos(idx);
    const cy = yPos(item[yKey]);
    guide.setAttribute('x1', String(cx));
    guide.setAttribute('x2', String(cx));
    guide.setAttribute('opacity', '0.55');
    dot.setAttribute('cx', String(cx));
    dot.setAttribute('cy', String(cy));
    dot.setAttribute('fill', threshold !== null && item[yKey] >= threshold ? '#ef4444' : '#3b82f6');
    dot.setAttribute('opacity', '1');

    const title = opts.tooltipTitleFn ? opts.tooltipTitleFn(item) : String(item.timestamp || idx + 1);
    const rows = opts.tooltipRowsFn
      ? opts.tooltipRowsFn(item)
      : [{ label: 'Score', value: Number(item[yKey]).toFixed(4), color: '#3b82f6' }];
    showTooltip(e, title, rows);
  });

  zone.addEventListener('mouseleave', () => {
    guide.setAttribute('opacity', '0');
    dot.setAttribute('opacity', '0');
    hideTooltip();
  });

  if (opts.onPointClick) {
    zone.addEventListener('click', () => {
      if (activeIdx >= 0 && data[activeIdx]) opts.onPointClick(data[activeIdx]);
    });
  }
}

/**
 * Multi-series line chart (used for Anomaly Frequency, Loss/Accuracy curves, ROC curve, LSTM gates).
 */
export function renderMultiLineChart(container, data, opts = {}) {
  if (!container) return;
  if (!data || data.length === 0) {
    container.innerHTML = `<div class="empty-state">${escapeHtml(opts.emptyMessage || 'No data available.')}</div>`;
    return;
  }

  const colors = getThemeColors();
  const series = opts.series || [];
  const hasLegend = series.length > 1 && opts.showLegend !== false;
  const { width, height: rawH } = measureBox(container, 240);
  const height = Math.max(110, rawH - (hasLegend ? 24 : 0));
  const pad = { top: 14, right: 18, bottom: 28, left: 46 };
  const pw = width - pad.left - pad.right;
  const ph = height - pad.top - pad.bottom;

  const isNumericX = Boolean(opts.numericX);
  let xMin = 0;
  let xMax = Math.max(1, data.length - 1);
  if (isNumericX) {
    const xs = data.map((d) => Number(d[opts.xKey]) || 0);
    xMin = opts.xDomain ? opts.xDomain[0] : Math.min(...xs);
    xMax = opts.xDomain ? opts.xDomain[1] : Math.max(...xs, xMin + 0.01);
  }

  let yMin = 0;
  let yMax = 1;
  let yTicks = [];
  if (opts.yDomain) {
    yMin = opts.yDomain[0];
    yMax = opts.yDomain[1];
    const step = (yMax - yMin) / 4;
    for (let i = 0; i <= 4; i++) yTicks.push(Number((yMin + i * step).toFixed(2)));
  } else {
    let maxVal = 0;
    for (const d of data) {
      for (const s of series) {
        const v = Number(d[s.key]);
        if (Number.isFinite(v) && v > maxVal) maxVal = v;
      }
    }
    const nice = niceTicks(maxVal, 4, Boolean(opts.integerY));
    yMax = nice.top;
    yTicks = nice.ticks;
  }

  const xPos = (d, idx) => {
    if (isNumericX) {
      const val = Number(d[opts.xKey]) || 0;
      return pad.left + ((val - xMin) / Math.max(1e-9, xMax - xMin)) * pw;
    }
    return data.length === 1 ? pad.left + pw / 2 : pad.left + (idx / (data.length - 1)) * pw;
  };
  const yPos = (val) => {
    const n = Number(val);
    if (!Number.isFinite(n)) return pad.top + ph;
    return pad.top + ph - ((n - yMin) / Math.max(1e-9, yMax - yMin)) * ph;
  };

  const gridLines = yTicks
    .map((t) => {
      const y = yPos(t);
      const label = opts.integerY ? String(Math.round(t)) : Number(t).toFixed(opts.yDecimals != null ? opts.yDecimals : 2);
      return `<line x1="${pad.left}" y1="${y}" x2="${pad.left + pw}" y2="${y}" stroke="${colors.grid}" stroke-dasharray="3 3" />
        <text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${label}</text>`;
    })
    .join('');

  let xLabels = '';
  if (isNumericX) {
    for (let i = 0; i <= 4; i++) {
      const v = xMin + ((xMax - xMin) * i) / 4;
      const x = pad.left + (pw * i) / 4;
      xLabels += `<text x="${x.toFixed(1)}" y="${pad.top + ph + 18}" text-anchor="middle" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${v.toFixed(2)}</text>`;
    }
  } else {
    const step = Math.max(1, Math.ceil(data.length / 7));
    xLabels = data
      .map((d, i) => {
        if (i % step !== 0 && i !== data.length - 1) return '';
        return `<text x="${xPos(d, i).toFixed(1)}" y="${pad.top + ph + 18}" text-anchor="middle" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${escapeHtml(d[opts.xKey])}</text>`;
      })
      .join('');
  }

  const diagLine = opts.diagonal
    ? `<line x1="${pad.left}" y1="${pad.top + ph}" x2="${pad.left + pw}" y2="${pad.top}" stroke="${colors.diag}" stroke-width="1" stroke-dasharray="4 4" />`
    : '';

  const paths = series
    .map((s) => {
      const pts = data.map((d, i) => `${xPos(d, i).toFixed(1)},${yPos(d[s.key]).toFixed(1)}`);
      const dash = s.dashed ? 'stroke-dasharray="5 3"' : '';
      const dots =
        s.showDots && data.length <= 24
          ? data
              .map(
                (d, i) =>
                  `<circle cx="${xPos(d, i).toFixed(1)}" cy="${yPos(d[s.key]).toFixed(1)}" r="3" fill="${escapeHtml(s.color)}" />`
              )
              .join('')
          : '';
      return `<path d="M ${pts.join(' L ')}" fill="none" stroke="${escapeHtml(s.color)}" stroke-width="2" stroke-linejoin="round" ${dash} />${dots}`;
    })
    .join('');

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(opts.ariaLabel || 'Line chart')}">
    ${gridLines}
    ${diagLine}
    ${paths}
    ${xLabels}
    <line class="hover-guide" x1="0" y1="${pad.top}" x2="0" y2="${pad.top + ph}" stroke="${colors.axisText}" stroke-width="1" stroke-dasharray="2 2" opacity="0" />
    <rect class="hover-zone" x="${pad.left}" y="${pad.top}" width="${pw}" height="${ph}" fill="transparent" style="cursor:crosshair" />
  </svg>${hasLegend ? buildLegend(series) : ''}`;

  const svg = container.querySelector('svg');
  const zone = svg.querySelector('.hover-zone');
  const guide = svg.querySelector('.hover-guide');

  zone.addEventListener('mousemove', (e) => {
    const rect = svg.getBoundingClientRect();
    const mx = ((e.clientX - rect.left) / rect.width) * width;
    let idx = 0;
    if (isNumericX) {
      let bestDist = Infinity;
      data.forEach((d, i) => {
        const dist = Math.abs(xPos(d, i) - mx);
        if (dist < bestDist) {
          bestDist = dist;
          idx = i;
        }
      });
    } else {
      const ratio = pw > 0 ? Math.max(0, Math.min(1, (mx - pad.left) / pw)) : 0;
      idx = Math.round(ratio * (data.length - 1));
    }
    const item = data[idx];
    const cx = xPos(item, idx);
    guide.setAttribute('x1', String(cx));
    guide.setAttribute('x2', String(cx));
    guide.setAttribute('opacity', '0.55');

    const title = opts.tooltipTitleFn ? opts.tooltipTitleFn(item) : `${opts.xPrefix || ''}${item[opts.xKey]}`;
    const rows = series.map((s) => ({
      label: s.name,
      value: s.format ? s.format(item[s.key]) : String(item[s.key]),
      color: s.color,
    }));
    showTooltip(e, title, rows);
  });

  zone.addEventListener('mouseleave', () => {
    guide.setAttribute('opacity', '0');
    hideTooltip();
  });
}

/**
 * Horizontal bar chart (Classification Distribution, Dataset Balance, Feature Baseline Deviations).
 */
export function renderHorizontalBarChart(container, data, opts = {}) {
  if (!container) return;
  if (!data || data.length === 0) {
    container.innerHTML = `<div class="empty-state">${escapeHtml(opts.emptyMessage || 'No categories to display.')}</div>`;
    return;
  }

  const colors = getThemeColors();
  const { width, height } = measureBox(container, 240);
  const labelW = opts.labelWidth || 138;
  const pad = { top: 8, right: 44, bottom: 20, left: labelW };
  const pw = Math.max(60, width - pad.left - pad.right);
  const ph = Math.max(60, height - pad.top - pad.bottom);

  const labelKey = opts.labelKey || 'label';
  const valueKey = opts.valueKey || 'value';
  const maxVal = Math.max(0.0001, ...data.map((d) => Number(d[valueKey]) || 0));
  const rowH = ph / data.length;
  const barH = Math.min(20, Math.max(8, rowH * 0.62));

  const bars = data
    .map((d, i) => {
      const val = Number(d[valueKey]) || 0;
      const bw = (val / maxVal) * pw;
      const cy = pad.top + i * rowH + rowH / 2;
      const y = cy - barH / 2;
      const fill = opts.colorFn ? opts.colorFn(d, i) : '#3b82f6';
      const rawLabel = String(d[labelKey] || '');
      const shortLabel = rawLabel.length > 20 ? `${rawLabel.slice(0, 19)}…` : rawLabel;
      const displayVal = opts.valueFormat ? opts.valueFormat(val, d) : String(val);
      return `<g class="hbar-row" data-idx="${i}">
        <text x="${pad.left - 8}" y="${(cy + 4).toFixed(1)}" text-anchor="end" fill="${colors.axisText}" font-size="11" font-family="var(--font-sans)">${escapeHtml(shortLabel)}</text>
        <rect x="${pad.left}" y="${y.toFixed(1)}" width="${Math.max(2, bw).toFixed(1)}" height="${barH.toFixed(1)}" rx="3" fill="${escapeHtml(fill)}" />
        <text x="${(pad.left + Math.max(2, bw) + 6).toFixed(1)}" y="${(cy + 4).toFixed(1)}" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${escapeHtml(displayVal)}</text>
        <rect x="0" y="${(pad.top + i * rowH).toFixed(1)}" width="${width}" height="${rowH.toFixed(1)}" fill="transparent" />
      </g>`;
    })
    .join('');

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Horizontal bar chart">${bars}</svg>`;

  container.querySelectorAll('.hbar-row').forEach((g) => {
    const idx = Number(g.getAttribute('data-idx'));
    const d = data[idx];
    g.addEventListener('mousemove', (e) => {
      const val = Number(d[valueKey]) || 0;
      const displayVal = opts.valueFormat ? opts.valueFormat(val, d) : String(val);
      showTooltip(e, String(d[labelKey]), [
        { label: opts.valueLabel || 'Value', value: displayVal, color: opts.colorFn ? opts.colorFn(d, idx) : '#3b82f6' },
      ]);
    });
    g.addEventListener('mouseleave', hideTooltip);
  });
}

/**
 * Grouped vertical bar chart (Per-Class Precision / Recall / F1).
 */
export function renderGroupedBarChart(container, data, opts = {}) {
  if (!container) return;
  if (!data || data.length === 0) {
    container.innerHTML = `<div class="empty-state">${escapeHtml(opts.emptyMessage || 'No classes available.')}</div>`;
    return;
  }

  const colors = getThemeColors();
  const series = opts.series || [];
  const { width, height: rawH } = measureBox(container, 240);
  const height = Math.max(120, rawH - 24);
  const pad = { top: 14, right: 16, bottom: 44, left: 42 };
  const pw = width - pad.left - pad.right;
  const ph = height - pad.top - pad.bottom;
  const yMax = opts.yMax || 100;

  const gridLines = [0, 25, 50, 75, 100]
    .map((t) => {
      const y = pad.top + ph - (t / yMax) * ph;
      return `<line x1="${pad.left}" y1="${y}" x2="${pad.left + pw}" y2="${y}" stroke="${colors.grid}" stroke-dasharray="3 3" />
        <text x="${pad.left - 8}" y="${y + 4}" text-anchor="end" fill="${colors.axisText}" font-size="10.5" font-family="var(--font-mono)">${t}</text>`;
    })
    .join('');

  const groupW = pw / data.length;
  const barW = Math.max(4, Math.min(18, (groupW * 0.72) / Math.max(1, series.length)));
  const totalBarsW = barW * series.length;

  const groups = data
    .map((d, i) => {
      const gx = pad.left + i * groupW;
      const startX = gx + (groupW - totalBarsW) / 2;
      const rects = series
        .map((s, si) => {
          const val = Math.max(0, Math.min(yMax, Number(d[s.key]) || 0));
          const bh = (val / yMax) * ph;
          const x = startX + si * barW;
          const y = pad.top + ph - bh;
          return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${(barW - 1).toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${escapeHtml(s.color)}" />`;
        })
        .join('');
      const label = String(d[opts.labelKey] || '');
      const shortLabel = label.length > 12 ? `${label.slice(0, 11)}…` : label;
      return `<g class="gbar-group" data-idx="${i}">
        ${rects}
        <text x="${(gx + groupW / 2).toFixed(1)}" y="${pad.top + ph + 16}" text-anchor="middle" fill="${colors.axisText}" font-size="10" transform="rotate(-18 ${(gx + groupW / 2).toFixed(1)} ${pad.top + ph + 16})">${escapeHtml(shortLabel)}</text>
        <rect x="${gx.toFixed(1)}" y="${pad.top}" width="${groupW.toFixed(1)}" height="${ph}" fill="transparent" />
      </g>`;
    })
    .join('');

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Grouped bar chart">
    ${gridLines}
    ${groups}
  </svg>${buildLegend(series)}`;

  container.querySelectorAll('.gbar-group').forEach((g) => {
    const idx = Number(g.getAttribute('data-idx'));
    const d = data[idx];
    g.addEventListener('mousemove', (e) => {
      const rows = series.map((s) => ({
        label: s.name,
        value: `${Number(d[s.key] || 0).toFixed(1)}%`,
        color: s.color,
      }));
      showTooltip(e, String(d[opts.labelKey]), rows);
    });
    g.addEventListener('mouseleave', hideTooltip);
  });
}

function corrColor(r, dark) {
  const clamped = Math.max(-1, Math.min(1, Number(r) || 0));
  const abs = Math.abs(clamped);
  if (abs < 0.04) return 'transparent';
  const alpha = Math.min(0.84, 0.10 + abs * 0.72);
  if (clamped > 0) {
    return dark ? `rgba(239, 68, 68, ${alpha.toFixed(2)})` : `rgba(220, 38, 38, ${(alpha * 0.92).toFixed(2)})`;
  }
  return dark ? `rgba(56, 189, 248, ${alpha.toFixed(2)})` : `rgba(37, 99, 235, ${(alpha * 0.92).toFixed(2)})`;
}

function corrStrengthLabel(r) {
  const abs = Math.abs(Number(r) || 0);
  if (abs >= 0.8) return 'Very strong';
  if (abs >= 0.6) return 'Strong';
  if (abs >= 0.4) return 'Moderate';
  if (abs >= 0.2) return 'Weak';
  return 'Negligible';
}

/**
 * Multi-class confusion matrix renderer with exact row/column totals,
 * Counts vs. Row % normalization mode, diagonal highlight, and hover tooltips.
 */
export function renderConfusionMatrix(container, classes, matrix, opts = {}) {
  if (!container) return;
  if (!Array.isArray(classes) || !Array.isArray(matrix) || classes.length === 0) {
    container.innerHTML = '<div class="empty-state">No confusion matrix data available.</div>';
    return;
  }
  const mode = opts.mode === 'percent' ? 'percent' : 'counts';
  const dark = document.documentElement.classList.contains('dark');
  const n = classes.length;
  const rowTotals = matrix.map((row) => row.reduce((a, b) => a + (Number(b) || 0), 0));
  const colTotals = classes.map((_, cIdx) =>
    matrix.reduce((acc, row) => acc + (Number(row[cIdx]) || 0), 0)
  );
  const grandTotal = rowTotals.reduce((a, b) => a + b, 0);
  const diagTotal = matrix.reduce((acc, row, i) => acc + (Number(row[i]) || 0), 0);
  const misclassified = Math.max(0, grandTotal - diagTotal);
  const accPct = grandTotal > 0 ? (diagTotal / grandTotal) * 100 : 0;

  let maxVal = 1;
  matrix.forEach((row, rIdx) => {
    const rSum = rowTotals[rIdx] || 1;
    row.forEach((v) => {
      const scaled = mode === 'percent' ? ((Number(v) || 0) / rSum) * 100 : Number(v) || 0;
      if (scaled > maxVal) maxVal = scaled;
    });
  });

  const headCells = classes
    .map((c) => {
      const short = c.length > 10 ? `${c.slice(0, 9)}…` : c;
      return `<th class="cm-col-head" title="${escapeHtml(c)}">${escapeHtml(short)}</th>`;
    })
    .join('');

  const bodyRows = matrix
    .map((row, rIdx) => {
      const rSum = rowTotals[rIdx];
      const cells = row
        .map((rawVal, cIdx) => {
          const val = Number(rawVal) || 0;
          const pctRow = rSum > 0 ? (val / rSum) * 100 : 0;
          const metric = mode === 'percent' ? pctRow : val;
          const isDiag = rIdx === cIdx;
          const alpha = val > 0 ? Math.min(0.84, 0.14 + 0.68 * (metric / maxVal)) : 0;
          let bg = 'transparent';
          if (val > 0) {
            bg = isDiag
              ? dark
                ? `rgba(16, 185, 129, ${alpha.toFixed(2)})`
                : `rgba(5, 150, 105, ${(alpha * 0.9).toFixed(2)})`
              : dark
                ? `rgba(239, 68, 68, ${alpha.toFixed(2)})`
                : `rgba(220, 38, 38, ${(alpha * 0.85).toFixed(2)})`;
          }
          const txtColor = val > 0 && alpha > 0.48 ? '#ffffff' : 'var(--text-primary)';
          const display =
            val === 0
              ? '·'
              : mode === 'percent'
                ? `${pctRow >= 10 || pctRow === 0 ? pctRow.toFixed(0) : pctRow.toFixed(1)}%`
                : String(val);
          return `<td class="cm-cell ${isDiag ? 'cm-diag' : ''}" data-r="${rIdx}" data-c="${cIdx}" style="background:${bg};color:${txtColor}">${escapeHtml(display)}</td>`;
        })
        .join('');
      const recallRow = rSum > 0 ? ((Number(row[rIdx]) || 0) / rSum) * 100 : 0;
      return `<tr>
        <td class="cm-row-label" title="${escapeHtml(classes[rIdx])}">${escapeHtml(classes[rIdx])}</td>
        ${cells}
        <td class="cm-total-cell tabular-nums" title="Row support: ${rSum} | Class recall: ${recallRow.toFixed(1)}%">${rSum}</td>
      </tr>`;
    })
    .join('');

  const footerCols = colTotals
    .map((tot, cIdx) => {
      const prec = tot > 0 ? ((Number(matrix[cIdx]?.[cIdx]) || 0) / tot) * 100 : 0;
      return `<td class="cm-total-cell tabular-nums" title="Predicted total: ${tot} | Class precision: ${prec.toFixed(1)}%">${tot}</td>`;
    })
    .join('');

  container.innerHTML = `<table class="cm-table">
    <thead>
      <tr>
        <th class="cm-row-label">Actual \\ Predicted</th>
        ${headCells}
        <th class="cm-total-head">Support</th>
      </tr>
    </thead>
    <tbody>
      ${bodyRows}
      <tr class="cm-total-row">
        <td class="cm-row-label">Predicted Total</td>
        ${footerCols}
        <td class="cm-grand-total tabular-nums">${grandTotal}</td>
      </tr>
    </tbody>
  </table>
  <div class="matrix-verify-line">
    <span>Matrix Sum: <strong class="mono tabular-nums">${grandTotal}</strong> samples</span>
    <span>Diagonal Correct: <strong class="mono tabular-nums text-success">${diagTotal} (${accPct.toFixed(1)}%)</strong></span>
    <span>Misclassified: <strong class="mono tabular-nums text-danger">${misclassified}</strong></span>
    <span>Classes: <strong class="mono tabular-nums">${n}</strong></span>
  </div>`;

  container.querySelectorAll('.cm-cell').forEach((cell) => {
    const rIdx = Number(cell.getAttribute('data-r'));
    const cIdx = Number(cell.getAttribute('data-c'));
    const val = Number(matrix[rIdx]?.[cIdx]) || 0;
    const rSum = rowTotals[rIdx] || 0;
    const cSum = colTotals[cIdx] || 0;
    const rowPct = rSum > 0 ? ((val / rSum) * 100).toFixed(1) : '0.0';
    const colPct = cSum > 0 ? ((val / cSum) * 100).toFixed(1) : '0.0';
    const isDiag = rIdx === cIdx;
    cell.addEventListener('mousemove', (e) => {
      showTooltip(e, isDiag ? 'Correct Prediction' : 'Misclassification', [
        { label: 'Actual Class', value: classes[rIdx], color: 'var(--text-secondary)' },
        { label: 'Predicted Class', value: classes[cIdx], color: isDiag ? '#10b981' : '#ef4444' },
        { label: 'Count', value: `${val} flows`, color: 'var(--text-primary)' },
        { label: 'Row % (Recall share)', value: `${rowPct}%`, color: 'var(--text-muted)' },
        { label: 'Col % (Prec. share)', value: `${colPct}%`, color: 'var(--text-muted)' },
      ]);
    });
    cell.addEventListener('mouseleave', hideTooltip);
  });
}

/**
 * Diverging Pearson r feature correlation matrix heatmap renderer.
 */
export function renderCorrelationMatrix(container, corrData) {
  if (!container) return;
  const labels = corrData?.labels || [];
  const shortLabels = corrData?.shortLabels || labels;
  const matrix = corrData?.matrix || [];
  if (labels.length === 0 || matrix.length === 0) {
    container.innerHTML = '<div class="empty-state">Insufficient flow samples to compute feature correlation.</div>';
    return;
  }
  const dark = document.documentElement.classList.contains('dark');
  const headCells = labels
    .map(
      (full, i) =>
        `<th class="corr-col-head" title="${escapeHtml(full)}">${escapeHtml(shortLabels[i] || full)}</th>`
    )
    .join('');

  const bodyRows = matrix
    .map((row, rIdx) => {
      const cells = row
        .map((val, cIdx) => {
          const r = Number(val) || 0;
          const isDiag = rIdx === cIdx;
          const bg = isDiag
            ? dark
              ? 'rgba(148, 163, 184, 0.22)'
              : 'rgba(100, 116, 139, 0.16)'
            : corrColor(r, dark);
          const txt = !isDiag && Math.abs(r) >= 0.56 ? '#ffffff' : 'var(--text-primary)';
          const formatted = isDiag ? '1.00' : r.toFixed(2);
          return `<td class="corr-cell" data-r="${rIdx}" data-c="${cIdx}" style="background:${bg};color:${txt}">${formatted}</td>`;
        })
        .join('');
      return `<tr>
        <td class="cm-row-label" title="${escapeHtml(labels[rIdx])}">${escapeHtml(shortLabels[rIdx] || labels[rIdx])}</td>
        ${cells}
      </tr>`;
    })
    .join('');

  container.innerHTML = `<table class="cm-table corr-table">
    <thead>
      <tr>
        <th class="cm-row-label">Feature</th>
        ${headCells}
      </tr>
    </thead>
    <tbody>${bodyRows}</tbody>
  </table>
  <div class="corr-legend">
    <span class="mono text-xs text-muted">-1.0 Inverse</span>
    <span class="corr-scale-bar" aria-hidden="true"></span>
    <span class="mono text-xs text-muted">+1.0 Positive</span>
  </div>`;

  container.querySelectorAll('.corr-cell').forEach((cell) => {
    const rIdx = Number(cell.getAttribute('data-r'));
    const cIdx = Number(cell.getAttribute('data-c'));
    const rVal = Number(matrix[rIdx]?.[cIdx]) || 0;
    cell.addEventListener('mousemove', (e) => {
      showTooltip(e, 'Pearson Correlation (r)', [
        { label: 'Feature A', value: labels[rIdx], color: 'var(--text-secondary)' },
        { label: 'Feature B', value: labels[cIdx], color: 'var(--text-secondary)' },
        { label: 'Coefficient r', value: rVal.toFixed(3), color: rVal >= 0 ? '#ef4444' : '#38bdf8' },
        { label: 'Strength', value: corrStrengthLabel(rVal), color: 'var(--text-muted)' },
      ]);
    });
    cell.addEventListener('mouseleave', hideTooltip);
  });
}

/**
 * Real geographic world map (Natural Earth 110m countries in Miller cylindrical projection)
 * with choropleth threat shading, geo-fenced dashed rings, continuous animated attack arcs,
 * traveling glowing pulse packets, collision-safe callouts, hover tooltips, and click filtering.
 *
 * Keeps the static map SVG and in-flight arc animations mounted across live ticks so
 * traveling attack pulses glide smoothly all the way to the SOC hub without resetting.
 */
const SVG_NS = 'http://www.w3.org/2000/svg';

function createSvgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function hexToRgba(hex, alpha) {
  const clean = String(hex || '#38bdf8').replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16) || 56;
  const g = parseInt(clean.slice(2, 4), 16) || 189;
  const b = parseInt(clean.slice(4, 6), 16) || 248;
  return `rgba(${r}, ${g}, ${b}, ${alpha.toFixed(2)})`;
}

function computeCountryPaint(orig, dark, maxOriginCount, selectedGeoCode, countryCode) {
  const landDefault = dark ? '#0d1a2e' : '#cbd5e1';
  const borderColor = dark ? '#1f3554' : '#94a3b8';

  // Highlight Nepal distinctly as VYRO SOC operating hub HQ
  if (countryCode === SOC_HUB.code) {
    return {
      fill: dark ? hexToRgba(SOC_HUB.color, 0.55) : hexToRgba(SOC_HUB.color, 0.65),
      stroke: dark ? '#6ee7b7' : '#047857',
      strokeWidth: '1.5',
    };
  }

  if (!orig) {
    return { fill: landDefault, stroke: borderColor, strokeWidth: '0.6' };
  }

  const intensity = Math.min(1, Math.sqrt(orig.count / maxOriginCount));
  const baseHex = orig.color || '#38bdf8';
  const fill = dark
    ? hexToRgba(baseHex, 0.24 + intensity * 0.34)
    : hexToRgba(baseHex, 0.30 + intensity * 0.34);
  const isSel = selectedGeoCode === orig.code;
  const stroke = isSel ? '#f8fafc' : baseHex;
  return { fill, stroke, strokeWidth: isSel ? '1.8' : '1.05' };
}

function buildArcGroup(arc, orig, hubPt, pfx) {
  const spRaw = projectMiller(orig.lon, orig.lat);
  // Pick shortest wrapped horizontal path across the flat Miller world map
  let dx = hubPt.x - spRaw.x;
  let startX = spRaw.x;
  let endX = hubPt.x;
  if (dx > WORLD_MAP_WIDTH / 2) {
    startX += WORLD_MAP_WIDTH;
    dx = endX - startX;
  } else if (dx < -WORLD_MAP_WIDTH / 2) {
    endX += WORLD_MAP_WIDTH;
    dx = endX - startX;
  }
  const dy = hubPt.y - spRaw.y;
  const dist = Math.hypot(dx, dy);
  if (dist < 12) return null;

  const lift = Math.min(110, Math.max(24, dist * 0.24));
  const cx = (startX + endX) / 2;
  const cy = Math.max(12, Math.min(spRaw.y, hubPt.y) - lift * 0.72 + (dy > 80 ? 20 : 0));
  const pathD = `M ${startX.toFixed(1)} ${spRaw.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${endX.toFixed(1)} ${hubPt.y.toFixed(1)}`;
  // Each nation's attack arc and traveling pulse uses that nation's unique color
  const color = orig.color || (arc.sev === 'CRITICAL' ? '#ef4444' : arc.sev === 'HIGH' ? '#f59e0b' : '#38bdf8');
  const hash = String(arc.id || arc.code).split('').reduce((a, ch) => a + ch.charCodeAt(0), 0);
  const dur = (2.1 + (hash % 5) * 0.35).toFixed(2);
  const delay = ((hash % 4) * 0.18).toFixed(2);

  const g = createSvgEl('g', {
    class: 'geo-arc-group',
    'data-arc-id': String(arc.id || `${arc.code}-${arc.sev}`),
  });
  g.appendChild(
    createSvgEl('path', {
      d: pathD,
      fill: 'none',
      stroke: color,
      'stroke-width': arc.sev === 'CRITICAL' ? '1.75' : '1.3',
      'stroke-opacity': arc.sev === 'CRITICAL' ? '0.82' : '0.58',
      'stroke-dasharray': '5 4',
    })
  );
  g.appendChild(
    createSvgEl('path', {
      d: pathD,
      fill: 'none',
      stroke: color,
      'stroke-width': arc.sev === 'CRITICAL' ? '3.1' : '2.0',
      'stroke-opacity': '0.14',
    })
  );
  const pulse = createSvgEl('circle', {
    r: arc.sev === 'CRITICAL' ? '3.6' : '2.7',
    fill: color,
    filter: `url(#geoGlow-${pfx})`,
  });
  pulse.appendChild(
    createSvgEl('animateMotion', {
      dur: `${dur}s`,
      begin: `${delay}s`,
      repeatCount: 'indefinite',
      path: pathD,
    })
  );
  pulse.appendChild(
    createSvgEl('animate', {
      attributeName: 'opacity',
      values: '0;1;1;0.2',
      dur: `${dur}s`,
      begin: `${delay}s`,
      repeatCount: 'indefinite',
    })
  );
  g.appendChild(pulse);
  return g;
}

function wrapPx(px) {
  let w = ((px % WORLD_MAP_WIDTH) + WORLD_MAP_WIDTH) % WORLD_MAP_WIDTH;
  if (w > WORLD_MAP_WIDTH / 2) w -= WORLD_MAP_WIDTH;
  return w;
}

export function disposeFlatMap(container) {
  if (!container || !container._flatMapCtrl) return;
  const ctrl = container._flatMapCtrl;
  if (ctrl.rafId) window.cancelAnimationFrame(ctrl.rafId);
  if (ctrl.cleanup) ctrl.cleanup();
  container._flatMapCtrl = null;
}

export function renderRealWorldGeoMap(container, soc, opts = {}) {
  if (!container || !soc) return;
  const dark = document.documentElement.classList.contains('dark');
  const pfx = opts.idPrefix || 'ov';
  const expanded = Boolean(opts.expanded);
  const mapKey = `${pfx}:${dark ? 'd' : 'l'}:${expanded ? '1' : '0'}`;

  const geoBlockEnabled = soc.ngfwRules.some((r) => r.isGeoBlock && r.enabled);
  const originByCode = new Map(soc.origins.map((o) => [o.code, o]));
  const maxOriginCount = Math.max(1, ...soc.origins.map((o) => o.count));
  const hubPt = projectMiller(SOC_HUB.lon, SOC_HUB.lat);

  // Store latest lookup state on container so delegated hover/click handlers stay fresh
  container._geoLiveState = {
    originByCode,
    geoBlockEnabled,
    onOriginClick: opts.onOriginClick,
    autoRotate: Boolean(opts.autoRotate),
  };

  let svg = container.querySelector('svg[data-map-key]');
  if (!svg || svg.getAttribute('data-map-key') !== mapKey) {
    disposeFlatMap(container);

    const oceanTop = dark ? '#040a14' : '#eaf1f8';
    const oceanBot = dark ? '#071324' : '#dbe7f3';
    const gridColor = dark ? 'rgba(56, 189, 248, 0.08)' : 'rgba(15, 23, 42, 0.08)';
    const labelColor = dark ? '#6480a6' : '#475569';
    const hubColor = SOC_HUB.color || '#10b981';

    const countriesSvg = WORLD_COUNTRIES.map((c) => {
      const orig = c.code ? originByCode.get(c.code) : null;
      const paint = computeCountryPaint(orig, dark, maxOriginCount, soc.selectedGeoCode, c.code);
      const isHub = c.code === SOC_HUB.code;
      const extraCls = isHub
        ? 'geo-country geo-country-hub'
        : orig
          ? 'geo-country geo-country-active'
          : 'geo-country';
      const dataAttr = orig || isHub ? ` data-geo-code="${escapeHtml(c.code)}"` : '';
      return `<path class="${extraCls}"${dataAttr} d="${c.d}" fill="${paint.fill}" stroke="${paint.stroke}" stroke-width="${paint.strokeWidth}" />`;
    }).join('');

    const lats = [60, 40, 20, 0, -20, -40];
    const lons = [-150, -120, -90, -60, -30, 0, 30, 60, 90, 120, 150];
    const latLinesSvg = lats
      .map((lat) => {
        const p = projectMiller(0, lat);
        const lbl = lat === 0 ? '0°' : lat > 0 ? `${lat}°N` : `${Math.abs(lat)}°S`;
        return `<line x1="0" y1="${p.y.toFixed(1)}" x2="${WORLD_MAP_WIDTH}" y2="${p.y.toFixed(1)}" stroke="${gridColor}" stroke-width="${lat === 0 ? 1 : 0.6}" stroke-dasharray="${lat === 0 ? '4 4' : '2 5'}" />
          <text x="10" y="${(p.y - 4).toFixed(1)}" fill="${labelColor}" font-size="9" font-family="var(--font-mono)" opacity="0.75">${lbl}</text>`;
      })
      .join('');
    const lonLinesSvg = lons
      .map((lon) => {
        const p = projectMiller(lon, 0);
        return `<line x1="${p.x.toFixed(1)}" y1="0" x2="${p.x.toFixed(1)}" y2="${WORLD_MAP_HEIGHT}" stroke="${gridColor}" stroke-width="0.6" stroke-dasharray="2 5" />`;
      })
      .join('');

    const displayedOrigins = expanded ? soc.origins : soc.origins.slice(0, 9);
    const nodesSvg = displayedOrigins
      .map((orig) => {
        const p = projectMiller(orig.lon, orig.lat);
        const col = orig.color || '#38bdf8';
        const [ox, oy] = orig.labelOffset || [0, -18];
        const lx = p.x + ox;
        const ly = Math.max(16, Math.min(WORLD_MAP_HEIGHT - 12, p.y + oy));
        const isSelected = soc.selectedGeoCode === orig.code;
        const isBlocked = geoBlockEnabled && orig.geoBlocked;
        const labelText = `${orig.code} (${orig.count.toLocaleString()})`;
        const pillW = Math.max(60, labelText.length * 6.2 + 12);

        return `<g class="geo-node" data-geo-code="${escapeHtml(orig.code)}" style="cursor:pointer">
          <circle class="geo-block-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="14" fill="none" stroke="${col}" stroke-width="1" stroke-dasharray="3 2" opacity="${isBlocked ? '0.8' : '0'}" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="9" fill="${col}" fill-opacity="0.26">
            <animate attributeName="r" values="5;18;5" dur="${orig.tier === 'critical' ? '2.2s' : '3.2s'}" repeatCount="indefinite" />
            <animate attributeName="fill-opacity" values="0.55;0;0.55" dur="${orig.tier === 'critical' ? '2.2s' : '3.2s'}" repeatCount="indefinite" />
          </circle>
          <circle class="geo-node-dot" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${isSelected ? 5.6 : 4.4}" fill="${col}" stroke="#060c18" stroke-width="1.4" />
          <g transform="translate(${lx.toFixed(1)}, ${ly.toFixed(1)})">
            <rect class="geo-node-pill" x="${(-pillW / 2).toFixed(1)}" y="-9" width="${pillW.toFixed(1)}" height="16" rx="3" fill="${dark ? 'rgba(6, 13, 25, 0.90)' : 'rgba(255,255,255,0.94)'}" stroke="${isSelected ? '#f8fafc' : col}" stroke-width="${isSelected ? '1.4' : '0.95'}" />
            <text class="geo-node-text" x="0" y="2.2" text-anchor="middle" fill="${dark ? '#f1f5f9' : '#0f172a'}" font-size="9.2" font-weight="600" font-family="var(--font-mono)">${escapeHtml(labelText)}</text>
          </g>
        </g>`;
      })
      .join('');

    container.innerHTML = `<svg data-map-key="${mapKey}" class="geo-flat-rotatable" viewBox="0 0 ${WORLD_MAP_WIDTH} ${WORLD_MAP_HEIGHT}" preserveAspectRatio="xMidYMid meet" width="100%" height="100%" style="display:block;border-radius:6px" aria-label="Rotatable real-world global threat source origin map centered on VYRO SOC Nepal">
      <defs>
        <linearGradient id="oceanGrad-${pfx}" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="${oceanTop}" />
          <stop offset="100%" stop-color="${oceanBot}" />
        </linearGradient>
        <filter id="geoGlow-${pfx}" x="-80%" y="-80%" width="260%" height="260%">
          <feGaussianBlur stdDeviation="2.4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <radialGradient id="hubHalo-${pfx}" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stop-color="${hubColor}" stop-opacity="0.52" />
          <stop offset="100%" stop-color="${hubColor}" stop-opacity="0" />
        </radialGradient>
        <clipPath id="geoViewport-${pfx}">
          <rect x="0" y="0" width="${WORLD_MAP_WIDTH}" height="${WORLD_MAP_HEIGHT}" />
        </clipPath>
      </defs>

      <rect width="${WORLD_MAP_WIDTH}" height="${WORLD_MAP_HEIGHT}" fill="url(#oceanGrad-${pfx})" />
      <g>${latLinesSvg}</g>

      <g clip-path="url(#geoViewport-${pfx})">
        <g class="geo-world-strip">
          <g id="geo-tile-${pfx}">
            <g>${lonLinesSvg}</g>
            <g class="geo-countries-layer">${countriesSvg}</g>
            <g class="geo-arcs-layer"></g>
            <g class="geo-hub-marker" data-geo-code="${SOC_HUB.code}" transform="translate(${hubPt.x.toFixed(1)}, ${hubPt.y.toFixed(1)})" style="cursor:pointer">
              <circle r="24" fill="url(#hubHalo-${pfx})" />
              <circle r="11" fill="none" stroke="${hubColor}" stroke-width="1.35" opacity="0.72">
                <animate attributeName="r" values="6;22;6" dur="2.5s" repeatCount="indefinite" />
                <animate attributeName="opacity" values="0.85;0;0.85" dur="2.5s" repeatCount="indefinite" />
              </circle>
              <line x1="0" y1="0" x2="36" y2="20" stroke="${hubColor}" stroke-width="0.9" stroke-dasharray="2 2" opacity="0.8" />
              <circle r="5.5" fill="${hubColor}" stroke="#f8fafc" stroke-width="1.8" />
              <g transform="translate(88, 22)">
                <rect x="-56" y="-8.5" width="112" height="17" rx="3" fill="${dark ? 'rgba(6, 18, 24, 0.94)' : 'rgba(255,255,255,0.96)'}" stroke="${hubColor}" stroke-width="1.15" />
                <text x="0" y="3.1" text-anchor="middle" fill="${dark ? '#6ee7b7' : '#047857'}" font-size="9.0" font-weight="700" font-family="var(--font-sans)">${escapeHtml(SOC_HUB.name)}</text>
              </g>
            </g>
            <g class="geo-nodes-layer">${nodesSvg}</g>
          </g>
          <use href="#geo-tile-${pfx}" x="-${WORLD_MAP_WIDTH}" />
          <use href="#geo-tile-${pfx}" x="${WORLD_MAP_WIDTH}" />
        </g>
      </g>

      <g transform="translate(12, ${WORLD_MAP_HEIGHT - 12})" style="pointer-events:none">
        <rect x="0" y="-15" width="388" height="17" rx="3" fill="${dark ? 'rgba(4, 9, 18, 0.84)' : 'rgba(255,255,255,0.90)'}" stroke="${dark ? '#1a2d48' : '#cbd5e1'}" stroke-width="0.7" />
        <text class="geo-coord-text" x="8" y="-3.5" fill="${labelColor}" font-size="8.6" font-family="var(--font-mono)">MILLER · HUB: 27.72°N 85.32°E · KTM-01 (NP) · DRAG TO ROTATE</text>
      </g>
      <g transform="translate(${WORLD_MAP_WIDTH - 168}, ${WORLD_MAP_HEIGHT - 12})" style="pointer-events:none">
        <rect x="0" y="-15" width="156" height="17" rx="3" fill="${dark ? 'rgba(4, 9, 18, 0.84)' : 'rgba(255,255,255,0.90)'}" stroke="${dark ? '#1a2d48' : '#cbd5e1'}" stroke-width="0.7" />
        <text class="geo-sync-text" x="8" y="-3.5" fill="#34d399" font-size="8.6" font-family="var(--font-mono)">TRIANGULATION SYNC: ${soc.triangulationSyncMs}ms</text>
      </g>
    </svg>`;

    svg = container.querySelector('svg[data-map-key]');
    const strip = svg.querySelector('.geo-world-strip');
    const coordText = svg.querySelector('.geo-coord-text');

    const ctrl = {
      shiftPx: 0,
      velPx: 0,
      targetPx: 0,
      easing: false,
      dragging: false,
      dragMoved: false,
      hoveringMap: false,
      lastClientX: 0,
      rafId: 0,
      lastTime: performance.now(),
      cleanup: null,
    };
    container._flatMapCtrl = ctrl;

    const applyShift = () => {
      ctrl.shiftPx = wrapPx(ctrl.shiftPx);
      if (strip) strip.setAttribute('transform', `translate(${ctrl.shiftPx.toFixed(1)}, 0)`);
      if (coordText) {
        const shiftDeg = Math.round((-ctrl.shiftPx / WORLD_MAP_WIDTH) * 360);
        const labelLon = ((shiftDeg + 180) % 360 + 360) % 360 - 180;
        const dir = labelLon === 0 ? '0°' : labelLon > 0 ? `${labelLon}°E` : `${Math.abs(labelLon)}°W`;
        coordText.textContent = `MILLER · HUB: 27.72°N 85.32°E · KTM-01 (NP) · CTR ${dir}`;
      }
    };

    const tick = (now) => {
      if (!svg.isConnected) {
        disposeFlatMap(container);
        return;
      }
      const dt = Math.min(0.05, (now - ctrl.lastTime) / 1000);
      ctrl.lastTime = now;
      const liveAuto = Boolean(container._geoLiveState?.autoRotate);

      if (ctrl.easing) {
        let diff = wrapPx(ctrl.targetPx - ctrl.shiftPx);
        ctrl.shiftPx += diff * Math.min(1, dt * 6);
        if (Math.abs(diff) < 0.6) {
          ctrl.shiftPx = ctrl.targetPx;
          ctrl.easing = false;
        }
        applyShift();
      } else if (!ctrl.dragging) {
        if (Math.abs(ctrl.velPx) > 0.15) {
          ctrl.shiftPx += ctrl.velPx * dt * 50;
          ctrl.velPx *= Math.pow(0.91, dt * 60);
          applyShift();
        } else if (liveAuto && !ctrl.hoveringMap) {
          ctrl.shiftPx -= dt * 18; // Smooth gentle eastward flat-map rotation
          applyShift();
        }
      }
      ctrl.rafId = window.requestAnimationFrame(tick);
    };
    ctrl.rafId = window.requestAnimationFrame(tick);

    // Hit-test world coords across all wrapped horizontal copies so tooltips & click work at any rotation
    const findHitOrigin = (clientX, clientY) => {
      let sx;
      let sy;
      const ctm = svg.getScreenCTM?.();
      if (ctm && ctm.a !== 0 && ctm.d !== 0) {
        const pt = svg.createSVGPoint();
        pt.x = clientX;
        pt.y = clientY;
        const local = pt.matrixTransform(ctm.inverse());
        sx = local.x;
        sy = local.y;
      } else {
        const rect = svg.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return null;
        sx = ((clientX - rect.left) / rect.width) * WORLD_MAP_WIDTH;
        sy = ((clientY - rect.top) / rect.height) * WORLD_MAP_HEIGHT;
      }
      const wx = ((sx - ctrl.shiftPx) % WORLD_MAP_WIDTH + WORLD_MAP_WIDTH) % WORLD_MAP_WIDTH;

      const distHub = Math.min(
        Math.hypot(wx - hubPt.x, sy - hubPt.y),
        Math.hypot(wx - (hubPt.x - WORLD_MAP_WIDTH), sy - hubPt.y),
        Math.hypot(wx - (hubPt.x + WORLD_MAP_WIDTH), sy - hubPt.y)
      );
      if (distHub < 16) return { isHub: true };

      const live = container._geoLiveState;
      if (!live) return null;
      let best = null;
      let bestD = 18;
      live.originByCode.forEach((orig) => {
        const p = projectMiller(orig.lon, orig.lat);
        const d = Math.min(
          Math.hypot(wx - p.x, sy - p.y),
          Math.hypot(wx - (p.x - WORLD_MAP_WIDTH), sy - p.y),
          Math.hypot(wx - (p.x + WORLD_MAP_WIDTH), sy - p.y)
        );
        if (d < bestD) {
          bestD = d;
          best = orig;
        }
      });
      return best ? { isHub: false, orig: best } : null;
    };

    const onDown = (e) => {
      ctrl.dragging = true;
      ctrl.dragMoved = false;
      ctrl.easing = false;
      ctrl.velPx = 0;
      ctrl.lastClientX = e.clientX;
      svg.classList.add('is-dragging');
      svg.setPointerCapture?.(e.pointerId);
    };

    const onWindowMove = (e) => {
      if (!ctrl.dragging) return;
      const rect = svg.getBoundingClientRect();
      const scaleX = rect.width > 0 ? WORLD_MAP_WIDTH / rect.width : 1;
      const dx = (e.clientX - ctrl.lastClientX) * scaleX;
      ctrl.lastClientX = e.clientX;
      if (Math.abs(dx) > 1.0) ctrl.dragMoved = true;
      ctrl.shiftPx += dx;
      ctrl.velPx = dx * 0.65;
      applyShift();
      hideTooltip();
    };

    const onHover = (e) => {
      if (ctrl.dragging) return;
      ctrl.hoveringMap = true;
      const hit = findHitOrigin(e.clientX, e.clientY);
      if (!hit) {
        hideTooltip();
        return;
      }
      if (hit.isHub) {
        showTooltip(e, `${SOC_HUB.name} — Operating Hub`, [
          { label: 'Location', value: SOC_HUB.location, color: SOC_HUB.color },
          { label: 'Hub Code', value: SOC_HUB.shortName, color: 'var(--text-primary)' },
          { label: 'Coordinates', value: `${SOC_HUB.lat.toFixed(2)}°N, ${SOC_HUB.lon.toFixed(2)}°E`, color: 'var(--text-muted)' },
          { label: 'Status', value: 'DEFENSE ACTIVE', color: '#34d399' },
        ]);
        return;
      }
      const orig = hit.orig;
      const live = container._geoLiveState;
      const blocked = live.geoBlockEnabled && orig.geoBlocked;
      showTooltip(e, `${orig.city}, ${orig.name} (${orig.code})`, [
        { label: 'Map Color ID', value: orig.color.toUpperCase(), color: orig.color },
        { label: 'Last Source IP', value: orig.lastIp, color: 'var(--text-primary)' },
        { label: 'Primary Vector', value: orig.lastVector, color: orig.color },
        { label: 'Events (24h)', value: orig.count.toLocaleString(), color: orig.color },
        { label: 'Auto-Blocked', value: orig.blockedCount.toLocaleString(), color: '#34d399' },
        { label: 'Geo-Fence', value: blocked ? 'BLOCKED (FW-101)' : 'MONITORING', color: blocked ? '#f87171' : '#38bdf8' },
        { label: 'Coordinates', value: `${orig.lat.toFixed(2)}°, ${orig.lon.toFixed(2)}°`, color: 'var(--text-muted)' },
      ]);
    };

    const onUp = (e) => {
      if (!ctrl.dragging) return;
      const wasClick = !ctrl.dragMoved;
      ctrl.dragging = false;
      svg.classList.remove('is-dragging');
      if (svg.hasPointerCapture?.(e.pointerId)) {
        try { svg.releasePointerCapture(e.pointerId); } catch (_) { /* noop */ }
      }
      if (wasClick) {
        const hit = findHitOrigin(e.clientX, e.clientY);
        const live = container._geoLiveState;
        if (hit && !hit.isHub && live && typeof live.onOriginClick === 'function') {
          live.onOriginClick(hit.orig.code);
        }
      }
    };

    const onLeave = () => {
      ctrl.hoveringMap = false;
      if (!ctrl.dragging) hideTooltip();
    };

    svg.addEventListener('pointerdown', onDown);
    svg.addEventListener('pointermove', onHover);
    svg.addEventListener('pointerleave', onLeave);
    window.addEventListener('pointermove', onWindowMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);

    ctrl.cleanup = () => {
      svg.removeEventListener('pointerdown', onDown);
      svg.removeEventListener('pointermove', onHover);
      svg.removeEventListener('pointerleave', onLeave);
      window.removeEventListener('pointermove', onWindowMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      if (ctrl.hoveringMap) hideTooltip();
    };
  } else {
    // Incremental live update: patch country choropleth colors without touching DOM geometry
    svg.querySelectorAll('.geo-country-active').forEach((pathEl) => {
      const code = pathEl.getAttribute('data-geo-code');
      const orig = originByCode.get(code);
      if (!orig) return;
      const paint = computeCountryPaint(orig, dark, maxOriginCount, soc.selectedGeoCode, code);
      pathEl.setAttribute('fill', paint.fill);
      pathEl.setAttribute('stroke', paint.stroke);
      pathEl.setAttribute('stroke-width', paint.strokeWidth);
    });

    // Patch origin node counters, pill widths, and Geo-Block rings
    svg.querySelectorAll('.geo-node').forEach((nodeEl) => {
      const code = nodeEl.getAttribute('data-geo-code');
      const orig = originByCode.get(code);
      if (!orig) return;
      const col = orig.color || '#38bdf8';
      const isSelected = soc.selectedGeoCode === orig.code;
      const isBlocked = geoBlockEnabled && orig.geoBlocked;
      const labelText = `${orig.code} (${orig.count.toLocaleString()})`;
      const pillW = Math.max(60, labelText.length * 6.2 + 12);

      const blockRing = nodeEl.querySelector('.geo-block-ring');
      if (blockRing) blockRing.setAttribute('opacity', isBlocked ? '0.8' : '0');
      const dot = nodeEl.querySelector('.geo-node-dot');
      if (dot) dot.setAttribute('r', isSelected ? '5.6' : '4.4');
      const pill = nodeEl.querySelector('.geo-node-pill');
      if (pill) {
        pill.setAttribute('x', (-pillW / 2).toFixed(1));
        pill.setAttribute('width', pillW.toFixed(1));
        pill.setAttribute('stroke', isSelected ? '#f8fafc' : col);
        pill.setAttribute('stroke-width', isSelected ? '1.4' : '0.95');
      }
      const txt = nodeEl.querySelector('.geo-node-text');
      if (txt) txt.textContent = labelText;
    });

    const syncText = svg.querySelector('.geo-sync-text');
    if (syncText) syncText.textContent = `TRIANGULATION SYNC: ${soc.triangulationSyncMs}ms`;
  }

  // Handle Center Nepal or Center Longitude command smoothly
  if (opts.centerTarget && container._flatMapCtrl) {
    const ctrl = container._flatMapCtrl;
    const targetPt = projectMiller(opts.centerTarget.lon, opts.centerTarget.lat);
    ctrl.targetPx = wrapPx(WORLD_MAP_WIDTH / 2 - targetPt.x);
    ctrl.easing = true;
    ctrl.velPx = 0;
  }

  // Diff active attack arcs by stable ID so traveling pulses never jump mid-flight
  const arcsLayer = svg.querySelector('.geo-arcs-layer');
  if (arcsLayer) {
    const activeArcs = (soc.activeArcs || []).slice(0, 9);
    const keepIds = new Set(activeArcs.map((a) => String(a.id || `${a.code}-${a.sev}`)));
    arcsLayer.querySelectorAll('.geo-arc-group').forEach((g) => {
      if (!keepIds.has(g.getAttribute('data-arc-id'))) {
        g.remove();
      }
    });
    const existingIds = new Set(
      Array.from(arcsLayer.querySelectorAll('.geo-arc-group')).map((g) => g.getAttribute('data-arc-id'))
    );
    activeArcs.forEach((arc) => {
      const aid = String(arc.id || `${arc.code}-${arc.sev}`);
      if (existingIds.has(aid)) return;
      const orig = originByCode.get(arc.code);
      if (!orig) return;
      const g = buildArcGroup(arc, orig, hubPt, pfx);
      if (g) arcsLayer.appendChild(g);
    });
  }
}

// Keep alias so any legacy reference stays safe
export const renderGeoThreatMap = renderRealWorldGeoMap;

/**
 * Compact KPI sparkline chart with soft gradient fill.
 */
export function renderMiniSparkline(container, values, color = '#38bdf8', idKey = 'sp') {
  if (!container || !values || values.length < 2) return;
  const w = 104;
  const h = 32;
  const pad = 2;
  const minV = Math.min(...values);
  const maxV = Math.max(...values);
  const range = Math.max(0.001, maxV - minV);
  const pts = values.map((v, i) => {
    const x = pad + (i / (values.length - 1)) * (w - pad * 2);
    const y = h - pad - ((v - minV) / range) * (h - pad * 2 - 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const line = `M ${pts.join(' L ')}`;
  const area = `${line} L ${w - pad},${h} L ${pad},${h} Z`;
  container.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" style="display:block;overflow:visible">
    <defs>
      <linearGradient id="spg-${idKey}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity="0.34" />
        <stop offset="100%" stop-color="${color}" stop-opacity="0.0" />
      </linearGradient>
    </defs>
    <path d="${area}" fill="url(#spg-${idKey})" />
    <path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
  </svg>`;
}

/**
 * Circular radial posture ring (e.g. 94% Security Posture).
 */
export function renderPostureGauge(container, score) {
  if (!container) return;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const r = 21;
  const circ = 2 * Math.PI * r;
  const offset = circ * (1 - clamped / 100);
  const stroke = clamped >= 90 ? '#10b981' : clamped >= 78 ? '#f59e0b' : '#ef4444';
  const dark = document.documentElement.classList.contains('dark');
  container.innerHTML = `<svg viewBox="0 0 54 54" width="52" height="52" style="display:block">
    <circle cx="27" cy="27" r="${r}" fill="none" stroke="${dark ? '#17253d' : '#e2e8f0'}" stroke-width="4.5" />
    <circle cx="27" cy="27" r="${r}" fill="none" stroke="${stroke}" stroke-width="4.5" stroke-linecap="round"
      stroke-dasharray="${circ.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"
      transform="rotate(-90 27 27)" />
    <text x="27" y="30.5" text-anchor="middle" fill="${dark ? '#f1f5f9' : '#0f172a'}" font-size="11.5" font-weight="700" font-family="var(--font-mono)">${Math.round(clamped)}%</text>
  </svg>`;
}

/**
 * Multi-series live Bandwidth & DDoS Mitigation area/line chart with PEAK callout badge.
 */
export function renderBandwidthChart(container, series) {
  if (!container || !series || series.length < 2) return;
  const dark = document.documentElement.classList.contains('dark');
  const { width, height } = measureBox(container, 170);
  const pad = { top: 20, right: 12, bottom: 22, left: 36 };
  const pw = Math.max(120, width - pad.left - pad.right);
  const ph = Math.max(70, height - pad.top - pad.bottom);

  const maxPeak = Math.max(48, ...series.map((s) => Math.max(s.inbound, s.outbound, s.dropped)));
  const topY = Math.ceil(maxPeak / 15) * 15;
  const xPos = (i) => pad.left + (i / (series.length - 1)) * pw;
  const yPos = (v) => pad.top + ph - (Math.max(0, v) / topY) * ph;

  let peakIdx = 0;
  let peakVal = -1;
  series.forEach((s, i) => {
    if (s.inbound > peakVal) {
      peakVal = s.inbound;
      peakIdx = i;
    }
  });

  const makeLine = (key) => 'M ' + series.map((s, i) => `${xPos(i).toFixed(1)},${yPos(s[key]).toFixed(1)}`).join(' L ');
  const makeArea = (key) => `${makeLine(key)} L ${xPos(series.length - 1).toFixed(1)},${(pad.top + ph).toFixed(1)} L ${xPos(0).toFixed(1)},${(pad.top + ph).toFixed(1)} Z`;

  const gridLines = [0, 0.33, 0.66, 1]
    .map((f) => {
      const val = Math.round(topY * f);
      const y = yPos(val);
      return `<line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${pad.left + pw}" y2="${y.toFixed(1)}" stroke="${dark ? '#16253c' : '#e2e8f0'}" stroke-dasharray="3 3" />
        <text x="${pad.left - 6}" y="${(y + 3).toFixed(1)}" text-anchor="end" fill="${dark ? '#64748b' : '#475569'}" font-size="9" font-family="var(--font-mono)">${val}G</text>`;
    })
    .join('');

  const step = Math.max(1, Math.floor(series.length / 4));
  const xLabels = series
    .map((s, i) => {
      if (i % step !== 0 && i !== series.length - 1) return '';
      return `<text x="${xPos(i).toFixed(1)}" y="${(pad.top + ph + 14).toFixed(1)}" text-anchor="middle" fill="${dark ? '#64748b' : '#475569'}" font-size="9" font-family="var(--font-mono)">${escapeHtml(s.label)}</text>`;
    })
    .join('');

  const px = xPos(peakIdx);
  const py = yPos(peakVal);
  const bx = Math.min(width - 88, Math.max(pad.left, px - 42));

  container.innerHTML = `<svg viewBox="0 0 ${width} ${height}" width="100%" height="100%" style="display:block">
    <defs>
      <linearGradient id="bwInFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.34" />
        <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02" />
      </linearGradient>
      <linearGradient id="bwDropFill" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ef4444" stop-opacity="0.35" />
        <stop offset="100%" stop-color="#ef4444" stop-opacity="0.02" />
      </linearGradient>
    </defs>
    ${gridLines}
    <path d="${makeArea('inbound')}" fill="url(#bwInFill)" />
    <path d="${makeArea('dropped')}" fill="url(#bwDropFill)" />
    <path d="${makeLine('inbound')}" fill="none" stroke="#38bdf8" stroke-width="1.9" />
    <path d="${makeLine('outbound')}" fill="none" stroke="#22c55e" stroke-width="1.4" stroke-dasharray="3 2" />
    <path d="${makeLine('dropped')}" fill="none" stroke="#ef4444" stroke-width="1.5" />
    <circle cx="${px.toFixed(1)}" cy="${py.toFixed(1)}" r="3.4" fill="#38bdf8" stroke="#060d18" stroke-width="1.4" />
    <rect x="${bx.toFixed(1)}" y="${Math.max(2, py - 21).toFixed(1)}" width="84" height="15" rx="3" fill="${dark ? '#0f2038' : '#e0f2fe'}" stroke="#38bdf8" stroke-width="0.8" />
    <text x="${(bx + 42).toFixed(1)}" y="${Math.max(12.5, py - 10.5).toFixed(1)}" text-anchor="middle" fill="${dark ? '#bae6fd' : '#0369a1'}" font-size="8.6" font-weight="600" font-family="var(--font-mono)">PEAK: ${peakVal.toFixed(1)} Gbps</text>
    ${xLabels}
  </svg>`;
}

/**
 * Donut chart for Overall Security Report breakdown (Auto-Blocked / Quarantined / Escalated).
 */
export function renderReportDonut(container, autoBlockedPct, quarantinedPct, escalatedPct) {
  if (!container) return;
  const dark = document.documentElement.classList.contains('dark');
  const r = 30;
  const circ = 2 * Math.PI * r;
  const aLen = (Math.max(0, autoBlockedPct) / 100) * circ;
  const qLen = (Math.max(0, quarantinedPct) / 100) * circ;
  const eLen = (Math.max(0, escalatedPct) / 100) * circ;

  container.innerHTML = `<svg viewBox="0 0 80 80" width="78" height="78" style="display:block;flex-shrink:0">
    <circle cx="40" cy="40" r="${r}" fill="none" stroke="${dark ? '#17253d' : '#e2e8f0'}" stroke-width="7" />
    <circle cx="40" cy="40" r="${r}" fill="none" stroke="#10b981" stroke-width="7"
      stroke-dasharray="${aLen.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="0" transform="rotate(-90 40 40)" />
    <circle cx="40" cy="40" r="${r}" fill="none" stroke="#f59e0b" stroke-width="7"
      stroke-dasharray="${qLen.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-aLen).toFixed(2)}" transform="rotate(-90 40 40)" />
    <circle cx="40" cy="40" r="${r}" fill="none" stroke="#ef4444" stroke-width="7"
      stroke-dasharray="${eLen.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-(aLen + qLen)).toFixed(2)}" transform="rotate(-90 40 40)" />
    <text x="40" y="44" text-anchor="middle" fill="${dark ? '#f8fafc' : '#0f172a'}" font-size="14" font-weight="700" font-family="var(--font-mono)">${Math.round(autoBlockedPct)}%</text>
  </svg>`;
}
