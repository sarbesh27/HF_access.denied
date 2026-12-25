// VYRO — Pure JavaScript Automated Executive SOC PDF Report Generator
// Zero external dependencies (no jsPDF, no CDN, no html2canvas, no fetch/API calls).
// Emits a standards-compliant PDF 1.4 binary document with exact byte-offset xref table.

function pdfEscape(str) {
  return String(str == null ? '' : str)
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function truncate(str, maxLen) {
  const s = String(str == null ? '' : str).replace(/\s+/g, ' ').trim();
  return s.length > maxLen ? `${s.slice(0, maxLen - 2)}..` : s;
}

function csvCell(val) {
  const s = String(val == null ? '' : val);
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

class PdfDocBuilder {
  constructor() {
    this.width = 595.28; // A4 pt
    this.height = 841.89;
    this.margin = 40;
    this.pages = [];
    this.current = null;
    this.y = 0;
  }

  addPage() {
    const cmds = [];
    this.pages.push(cmds);
    this.current = cmds;
    this.y = this.height - this.margin;
    return cmds;
  }

  ensureSpace(neededPt, onNewPage) {
    if (this.y - neededPt < 56) {
      this.addPage();
      if (typeof onNewPage === 'function') onNewPage();
    }
  }

  rectFill(x, y, w, h, rgb) {
    const [r, g, b] = rgb;
    this.current.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg`);
    this.current.push(`${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re f`);
  }

  rectStroke(x, y, w, h, rgb, lineWidth = 0.75) {
    const [r, g, b] = rgb;
    this.current.push(`${lineWidth.toFixed(2)} w`);
    this.current.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} RG`);
    this.current.push(`${x.toFixed(2)} ${y.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re S`);
  }

  line(x1, y1, x2, y2, rgb, lineWidth = 0.6) {
    const [r, g, b] = rgb;
    this.current.push(`${lineWidth.toFixed(2)} w`);
    this.current.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} RG`);
    this.current.push(`${x1.toFixed(2)} ${y1.toFixed(2)} m ${x2.toFixed(2)} ${y2.toFixed(2)} l S`);
  }

  text(str, x, y, size = 10, fontKey = 'F1', rgb = [0.1, 0.14, 0.2]) {
    const [r, g, b] = rgb;
    this.current.push('BT');
    this.current.push(`/${fontKey} ${size.toFixed(1)} Tf`);
    this.current.push(`${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg`);
    this.current.push(`1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm`);
    this.current.push(`(${pdfEscape(str)}) Tj`);
    this.current.push('ET');
  }

  textRight(str, rightX, y, size = 10, fontKey = 'F1', rgb = [0.1, 0.14, 0.2]) {
    const s = String(str == null ? '' : str);
    const charW = fontKey === 'F3' ? size * 0.6 : size * 0.52;
    const estW = s.length * charW;
    this.text(s, rightX - estW, y, size, fontKey, rgb);
  }

  wrapText(str, maxChars) {
    const words = String(str || '').split(/\s+/).filter(Boolean);
    const lines = [];
    let line = '';
    for (const w of words) {
      if ((line + ' ' + w).trim().length <= maxChars) {
        line = (line + ' ' + w).trim();
      } else {
        if (line) lines.push(line);
        line = w;
      }
    }
    if (line) lines.push(line);
    return lines;
  }

  buildBytes(metaTitle = 'VYRO Executive SOC Report') {
    const encoder = new TextEncoder();
    const parts = [];
    let offset = 0;

    const pushStr = (s) => {
      const bytes = encoder.encode(s);
      parts.push(bytes);
      offset += bytes.length;
    };

    const objOffsets = [0];
    const startObj = (id) => {
      objOffsets[id] = offset;
      pushStr(`${id} 0 obj\n`);
    };
    const endObj = () => pushStr('\nendobj\n');

    // Reserve object IDs:
    // 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier, 6: Info
    // Then pairs per page: pageObjId, contentObjId
    const pageObjIds = [];
    let nextId = 7;
    const pagePairs = this.pages.map((cmds) => {
      const pageId = nextId++;
      const contentId = nextId++;
      pageObjIds.push(pageId);
      return { pageId, contentId, stream: cmds.join('\n') };
    });

    pushStr('%PDF-1.4\n%\xE2\xE3\xCF\xD3\n');

    startObj(1);
    pushStr('<< /Type /Catalog /Pages 2 0 R >>');
    endObj();

    startObj(2);
    pushStr(`<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageObjIds.length} >>`);
    endObj();

    startObj(3);
    pushStr('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
    endObj();

    startObj(4);
    pushStr('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
    endObj();

    startObj(5);
    pushStr('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');
    endObj();

    startObj(6);
    pushStr(
      `<< /Title (${pdfEscape(metaTitle)}) /Author (VYRO Security Operations Center) /Producer (VYRO Pure-JS PDF 1.4 Engine) >>`
    );
    endObj();

    for (const pair of pagePairs) {
      const streamBytes = encoder.encode(pair.stream);
      startObj(pair.contentId);
      pushStr(`<< /Length ${streamBytes.length} >>\nstream\n`);
      parts.push(streamBytes);
      offset += streamBytes.length;
      pushStr('\nendstream');
      endObj();

      startObj(pair.pageId);
      pushStr(
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${this.width.toFixed(2)} ${this.height.toFixed(2)}] ` +
          `/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${pair.contentId} 0 R >>`
      );
      endObj();
    }

    const xrefOffset = offset;
    const totalObjs = nextId;
    pushStr(`xref\n0 ${totalObjs}\n`);
    pushStr('0000000000 65535 f \n');
    for (let id = 1; id < totalObjs; id++) {
      const pos = String(objOffsets[id] || 0).padStart(10, '0');
      pushStr(`${pos} 00000 n \n`);
    }
    pushStr(`trailer\n<< /Size ${totalObjs} /Root 1 0 R /Info 6 0 R >>\n`);
    pushStr(`startxref\n${xrefOffset}\n%%EOF\n`);

    const totalLen = parts.reduce((acc, chunk) => acc + chunk.length, 0);
    const out = new Uint8Array(totalLen);
    let cursor = 0;
    for (const chunk of parts) {
      out.set(chunk, cursor);
      cursor += chunk.length;
    }
    return out;
  }
}

export function determinePosture(flaggedRatio, criticalCount) {
  if (criticalCount >= 8 || flaggedRatio >= 0.45) {
    return {
      level: 'HIGH RISK',
      color: [0.86, 0.15, 0.15],
      summary: 'Active elevated intrusion volume detected. Immediate perimeter containment and SOC triage recommended.',
    };
  }
  if (criticalCount >= 2 || flaggedRatio >= 0.2) {
    return {
      level: 'GUARDED',
      color: [0.85, 0.47, 0.02],
      summary: 'Anomalous traffic spikes observed above baseline threshold. Monitor offending source IPs closely.',
    };
  }
  return {
    level: 'NOMINAL',
    color: [0.02, 0.59, 0.41],
    summary: 'Network flow telemetry remains largely within expected enterprise baseline tolerances.',
  };
}

export function generateSocPdfBytes(reportData) {
  const doc = new PdfDocBuilder();
  const M = doc.margin;
  const contentW = doc.width - M * 2;

  const title = reportData.title || 'Executive SOC Incident Summary Report';
  const org = reportData.organization || 'Enterprise Security Operations Center';
  const analyst = reportData.analyst || 'Tier-2 SOC Lead';
  const generatedAt = reportData.generatedAt || new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const sourceNote = reportData.sourceNote || 'Browser Preview Simulation (Zero REST APIs)';
  const sections = reportData.sections || {
    distribution: true,
    confusion: true,
    correlation: true,
    incidents: true,
    mitigations: true,
  };

  const flows = reportData.flows || [];
  const evalSummary = reportData.evalSummary || {};
  const corrData = reportData.correlation || { topPairs: [] };
  const classCounts = reportData.classCounts || [];
  const topIncidents = reportData.topIncidents || [];
  const openAlerts = Number(reportData.openAlerts || 0);
  const ackAlerts = Number(reportData.ackAlerts || 0);
  const criticalCount = Number(reportData.criticalCount || 0);
  const flaggedCount = Number(reportData.flaggedCount || 0);
  const totalCount = flows.length || Number(reportData.totalFlows || 0);
  const flaggedRatio = totalCount > 0 ? flaggedCount / totalCount : 0;
  const meanScore = Number(reportData.meanScore || 0);
  const threshold = Number(reportData.threshold || 0.45);
  const posture = determinePosture(flaggedRatio, criticalCount);

  const C_DARK = [0.04, 0.07, 0.13];
  const C_PANEL = [0.95, 0.96, 0.98];
  const C_BORDER = [0.82, 0.86, 0.91];
  const C_TEXT = [0.08, 0.12, 0.19];
  const C_MUTED = [0.39, 0.45, 0.55];
  const C_ACCENT = [0.09, 0.39, 0.89];
  const C_GREEN = [0.02, 0.59, 0.41];
  const C_RED = [0.86, 0.15, 0.15];

  const drawSubHeader = (subtitle) => {
    doc.rectFill(0, doc.height - 42, doc.width, 42, C_DARK);
    doc.text('VYRO SOC', M, doc.height - 26, 10, 'F2', [1, 1, 1]);
    doc.text(truncate(subtitle, 65), M + 68, doc.height - 26, 9, 'F1', [0.7, 0.78, 0.9]);
    doc.textRight(generatedAt, doc.width - M, doc.height - 26, 8, 'F3', [0.6, 0.68, 0.8]);
    doc.y = doc.height - 62;
  };

  const drawSectionTitle = (label) => {
    doc.ensureSpace(50, () => drawSubHeader(title));
    doc.y -= 10;
    doc.text(label, M, doc.y, 11.5, 'F2', C_TEXT);
    doc.line(M, doc.y - 5, doc.width - M, doc.y - 5, C_ACCENT, 1.0);
    doc.y -= 18;
  };

  // --- PAGE 1: EXECUTIVE COVER & SUMMARY ---
  doc.addPage();
  doc.rectFill(0, doc.height - 134, doc.width, 134, C_DARK);
  doc.rectFill(0, doc.height - 138, doc.width, 4, C_ACCENT);

  doc.text('VYRO SECURITY OPERATIONS CENTER', M, doc.height - 34, 9, 'F2', [0.45, 0.72, 1.0]);
  doc.text(truncate(title, 54), M, doc.height - 62, 18.5, 'F2', [1, 1, 1]);
  doc.text(`${truncate(org, 48)}  |  Analyst: ${truncate(analyst, 30)}`, M, doc.height - 88, 9.5, 'F1', [0.8, 0.85, 0.92]);
  doc.text(`Generated: ${generatedAt}  |  Dataset: ${truncate(reportData.datasetName || 'CICIDS2017', 34)}`, M, doc.height - 108, 8.5, 'F3', [0.64, 0.72, 0.84]);
  doc.text(`Engine: Single Stacked NumPy LSTM  |  Threshold: ${threshold.toFixed(2)}  |  ${truncate(sourceNote, 48)}`, M, doc.height - 123, 7.5, 'F1', [0.58, 0.66, 0.78]);

  doc.y = doc.height - 158;

  // Threat Posture Strip
  doc.rectFill(M, doc.y - 44, contentW, 44, C_PANEL);
  doc.rectStroke(M, doc.y - 44, contentW, 44, C_BORDER, 0.75);
  doc.text('OVERALL THREAT POSTURE', M + 12, doc.y - 16, 7.5, 'F2', C_MUTED);
  doc.text(posture.level, M + 12, doc.y - 33, 13, 'F2', posture.color);
  const postureLines = doc.wrapText(posture.summary, 66);
  doc.text(postureLines[0] || '', M + 150, doc.y - 19, 9, 'F1', C_TEXT);
  if (postureLines[1]) doc.text(postureLines[1], M + 150, doc.y - 32, 9, 'F1', C_MUTED);
  doc.y -= 62;

  // KPI Grid (4 cards x 2 rows)
  const kpis = [
    ['TOTAL ANALYZED FLOWS', totalCount.toLocaleString(), 'Active telemetry window', C_TEXT],
    ['FLAGGED INTRUSIONS', `${flaggedCount.toLocaleString()} (${(flaggedRatio * 100).toFixed(1)}%)`, `Score >= ${threshold.toFixed(2)}`, C_RED],
    ['CRITICAL SEVERITY', criticalCount.toLocaleString(), `${openAlerts} open / ${ackAlerts} ack alerts`, C_RED],
    ['MEAN ANOMALY SCORE', meanScore.toFixed(3), '1.0 - P(BENIGN)', C_ACCENT],
    ['BINARY ACCURACY', `${((evalSummary.accuracy || 0) * 100).toFixed(1)}%`, `Matrix verified: ${evalSummary.matrixTotal || totalCount}`, C_GREEN],
    ['DETECTION F1-SCORE', `${((evalSummary.f1Score || 0) * 100).toFixed(1)}%`, `ROC-AUC ${(evalSummary.rocAuc || 0).toFixed(3)}`, C_GREEN],
    ['PRECISION', `${((evalSummary.precision || 0) * 100).toFixed(1)}%`, `FP: ${evalSummary.fp || 0} / TN: ${evalSummary.tn || 0}`, C_TEXT],
    ['RECALL (TPR)', `${((evalSummary.recall || 0) * 100).toFixed(1)}%`, `TP: ${evalSummary.tp || 0} / FN: ${evalSummary.fn || 0}`, C_TEXT],
  ];

  const cardGap = 10;
  const cardW = (contentW - cardGap * 3) / 4;
  const cardH = 54;
  for (let row = 0; row < 2; row++) {
    for (let col = 0; col < 4; col++) {
      const [lbl, val, sub, color] = kpis[row * 4 + col];
      const x = M + col * (cardW + cardGap);
      const y = doc.y - cardH;
      doc.rectFill(x, y, cardW, cardH, [1, 1, 1]);
      doc.rectStroke(x, y, cardW, cardH, C_BORDER, 0.7);
      doc.text(lbl, x + 9, y + 39, 6.5, 'F2', C_MUTED);
      doc.text(val, x + 9, y + 22, 11.5, 'F2', color);
      doc.text(truncate(sub, 24), x + 9, y + 9, 7, 'F1', C_MUTED);
    }
    doc.y -= cardH + 10;
  }

  // Executive Narrative
  drawSectionTitle('1. Executive Summary & Alert Disposition');
  const narrative =
    `During this reporting window, VYRO analyzed ${totalCount.toLocaleString()} network flows using a pure-NumPy stacked LSTM classifier ` +
    `operating at anomaly threshold ${threshold.toFixed(2)}. A total of ${flaggedCount.toLocaleString()} flows (${(flaggedRatio * 100).toFixed(1)}%) ` +
    `exceeded the anomaly threshold, generating ${openAlerts.toLocaleString()} unacknowledged open alerts and ${criticalCount.toLocaleString()} ` +
    `critical-severity incidents. Multi-class confusion matrix verification confirms ${evalSummary.correctMulti || 0} of ` +
    `${evalSummary.matrixTotal || totalCount} flows correctly classified (${((evalSummary.multiclassAccuracy || 0) * 100).toFixed(1)}% exact class accuracy, ` +
    `${evalSummary.misclassifiedCount || 0} misclassifications).`;
  for (const ln of doc.wrapText(narrative, 98)) {
    doc.text(ln, M, doc.y, 9, 'F1', C_TEXT);
    doc.y -= 13;
  }
  doc.y -= 6;

  // Attack Class Distribution Bar Chart (Vector)
  if (sections.distribution && classCounts.length > 0) {
    drawSectionTitle('2. Traffic Classification Distribution');
    const maxCount = Math.max(1, ...classCounts.map((c) => c.count));
    const shown = classCounts.slice(0, 9);
    const barMaxW = contentW - 185;
    for (const item of shown) {
      doc.ensureSpace(20, () => drawSubHeader(title));
      const pct = totalCount > 0 ? (item.count / totalCount) * 100 : 0;
      const bw = Math.max(3, (item.count / maxCount) * barMaxW);
      doc.text(truncate(item.label, 22), M, doc.y, 8.2, 'F1', C_TEXT);
      doc.rectFill(M + 125, doc.y - 2, barMaxW, 9, C_PANEL);
      doc.rectFill(M + 125, doc.y - 2, bw, 9, item.label === 'BENIGN' ? C_GREEN : C_ACCENT);
      doc.textRight(`${item.count} (${pct.toFixed(1)}%)`, doc.width - M, doc.y, 7.8, 'F3', C_MUTED);
      doc.y -= 16;
    }
    doc.y -= 4;
  }

  // Confusion Matrix Summary & Per-Class Report
  if (sections.confusion && Array.isArray(evalSummary.confusionClasses) && evalSummary.confusionClasses.length > 0) {
    drawSectionTitle('3. Confusion Matrix Verification & Per-Class Metrics');
    const classes = evalSummary.confusionClasses;
    const cm = evalSummary.confusionMatrix || [];
    const total = evalSummary.matrixTotal || 0;
    doc.text(
      `Binary Matrix  |  TN: ${evalSummary.tn || 0}   FP: ${evalSummary.fp || 0}   FN: ${evalSummary.fn || 0}   TP: ${evalSummary.tp || 0}   |   Multi-Class Sum: ${total} / ${totalCount}`,
      M,
      doc.y,
      8.2,
      'F3',
      C_TEXT
    );
    doc.y -= 16;

    // Header row for per-class table
    const colX = [M, M + 180, M + 255, M + 335, M + 415, doc.width - M];
    doc.rectFill(M, doc.y - 4, contentW, 16, C_PANEL);
    doc.text('Class Label', colX[0] + 6, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.textRight('Support', colX[1] + 55, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.textRight('Precision', colX[2] + 55, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.textRight('Recall', colX[3] + 55, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.textRight('F1-Score', colX[4] + 55, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.y -= 18;

    const perClass = evalSummary.perClassMetrics || [];
    for (const c of perClass.slice(0, 12)) {
      doc.ensureSpace(16, () => drawSubHeader(title));
      doc.text(truncate(c.label, 28), colX[0] + 6, doc.y, 7.8, 'F1', C_TEXT);
      doc.textRight(String(c.support || 0), colX[1] + 55, doc.y, 7.8, 'F3', C_MUTED);
      doc.textRight(`${((c.precision || 0) * 100).toFixed(1)}%`, colX[2] + 55, doc.y, 7.8, 'F3', C_TEXT);
      doc.textRight(`${((c.recall || 0) * 100).toFixed(1)}%`, colX[3] + 55, doc.y, 7.8, 'F3', C_TEXT);
      doc.textRight(`${((c.f1 || 0) * 100).toFixed(1)}%`, colX[4] + 55, doc.y, 7.8, 'F3', C_GREEN);
      doc.line(M, doc.y - 4, doc.width - M, doc.y - 4, C_BORDER, 0.35);
      doc.y -= 14;
    }

    // Compact numeric confusion matrix preview
    if (classes.length <= 10 && cm.length === classes.length) {
      doc.ensureSpace(classes.length * 13 + 30, () => drawSubHeader(title));
      doc.y -= 6;
      doc.text('Multi-Class Confusion Matrix (rows = actual, cols = predicted):', M, doc.y, 8, 'F2', C_MUTED);
      doc.y -= 14;
      const cellW = Math.min(34, (contentW - 108) / classes.length);
      doc.text('Actual\\Pred', M, doc.y, 6.8, 'F2', C_MUTED);
      classes.forEach((lbl, i) => {
        doc.textRight(truncate(lbl, 6), M + 108 + (i + 1) * cellW, doc.y, 6.5, 'F3', C_MUTED);
      });
      doc.y -= 12;
      cm.forEach((row, rIdx) => {
        doc.text(truncate(classes[rIdx], 16), M, doc.y, 6.8, 'F1', C_TEXT);
        row.forEach((v, cIdx) => {
          doc.textRight(
            v === 0 ? '.' : String(v),
            M + 108 + (cIdx + 1) * cellW,
            doc.y,
            6.8,
            'F3',
            rIdx === cIdx && v > 0 ? C_GREEN : v > 0 ? C_RED : C_MUTED
          );
        });
        doc.y -= 11;
      });
    }
  }

  // Feature Correlation Pairs
  if (sections.correlation && Array.isArray(corrData.topPairs) && corrData.topPairs.length > 0) {
    drawSectionTitle('4. Top Correlated Flow Features (Pearson r)');
    doc.rectFill(M, doc.y - 4, contentW, 16, C_PANEL);
    doc.text('Feature A', M + 6, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.text('Feature B', M + 195, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.text('Direction', M + 380, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.textRight('Pearson r', doc.width - M - 6, doc.y + 1, 7.8, 'F2', C_TEXT);
    doc.y -= 18;
    for (const pair of corrData.topPairs.slice(0, 8)) {
      doc.ensureSpace(15, () => drawSubHeader(title));
      const rVal = Number(pair.r || 0);
      doc.text(truncate(pair.featureA, 30), M + 6, doc.y, 7.8, 'F1', C_TEXT);
      doc.text(truncate(pair.featureB, 30), M + 195, doc.y, 7.8, 'F1', C_TEXT);
      doc.text(rVal >= 0 ? 'Positive' : 'Inverse', M + 380, doc.y, 7.8, 'F1', rVal >= 0 ? C_RED : C_ACCENT);
      doc.textRight(rVal.toFixed(3), doc.width - M - 6, doc.y, 7.8, 'F3', rVal >= 0 ? C_RED : C_ACCENT);
      doc.line(M, doc.y - 4, doc.width - M, doc.y - 4, C_BORDER, 0.35);
      doc.y -= 13.5;
    }
  }

  // Top Critical Incidents Table
  if (sections.incidents && topIncidents.length > 0) {
    drawSectionTitle('5. Highest-Risk Security Incidents');
    doc.rectFill(M, doc.y - 4, contentW, 16, C_PANEL);
    doc.text('Flow / Time', M + 6, doc.y + 1, 7.5, 'F2', C_TEXT);
    doc.text('Source -> Destination:Port', M + 96, doc.y + 1, 7.5, 'F2', C_TEXT);
    doc.text('Predicted Class', M + 292, doc.y + 1, 7.5, 'F2', C_TEXT);
    doc.text('Severity', M + 402, doc.y + 1, 7.5, 'F2', C_TEXT);
    doc.textRight('Score', doc.width - M - 6, doc.y + 1, 7.5, 'F2', C_TEXT);
    doc.y -= 18;
    for (const f of topIncidents.slice(0, 12)) {
      doc.ensureSpace(15, () => drawSubHeader(title));
      const sev = String(f.severity || 'Benign');
      const sColor = sev === 'Critical' ? C_RED : sev === 'Elevated' ? [0.78, 0.42, 0.02] : C_TEXT;
      doc.text(`${truncate(f.id, 10)} ${truncate(f.timestamp, 8)}`, M + 6, doc.y, 7.1, 'F3', C_MUTED);
      doc.text(truncate(`${f.srcIp} -> ${f.dstIp}:${f.features?.destinationPort ?? f.destinationPort ?? 0}`, 32), M + 96, doc.y, 7.2, 'F3', C_TEXT);
      doc.text(truncate(f.predictedClass, 19), M + 292, doc.y, 7.5, 'F1', C_TEXT);
      doc.text(sev, M + 402, doc.y, 7.5, 'F2', sColor);
      doc.textRight(Number(f.anomalyScore || 0).toFixed(3), doc.width - M - 6, doc.y, 7.5, 'F3', sColor);
      doc.line(M, doc.y - 4, doc.width - M, doc.y - 4, C_BORDER, 0.35);
      doc.y -= 13.5;
    }
  }

  // Mitigation Playbooks
  if (sections.mitigations && Array.isArray(reportData.mitigations) && reportData.mitigations.length > 0) {
    drawSectionTitle('6. Recommended SOC Containment Playbooks');
    for (const item of reportData.mitigations.slice(0, 5)) {
      doc.ensureSpace(44, () => drawSubHeader(title));
      doc.text(`${item.label} (${item.count} flows)`, M, doc.y, 8.8, 'F2', C_TEXT);
      doc.y -= 12;
      for (const act of (item.actions || []).slice(0, 3)) {
        for (const ln of doc.wrapText(`- ${act}`, 94)) {
          doc.text(ln, M + 8, doc.y, 7.8, 'F1', C_MUTED);
          doc.y -= 10.5;
        }
      }
      doc.y -= 5;
    }
  }

  // Footer across all pages
  const totalPages = doc.pages.length;
  for (let i = 0; i < totalPages; i++) {
    doc.current = doc.pages[i];
    doc.line(M, 38, doc.width - M, 38, C_BORDER, 0.5);
    doc.text('VYRO Enterprise NIDS  |  Confidential SOC Report  |  Pure NumPy Stacked LSTM', M, 26, 7.2, 'F1', C_MUTED);
    doc.textRight(`Page ${i + 1} of ${totalPages}`, doc.width - M, 26, 7.2, 'F3', C_MUTED);
  }

  return doc.buildBytes(title);
}

export function buildMetricsCsv(reportData) {
  const evalSummary = reportData.evalSummary || {};
  const corr = reportData.correlation || { topPairs: [] };
  const lines = [];
  lines.push(['Section', 'Metric', 'Value', 'Notes'].map(csvCell).join(','));
  lines.push(['Executive', 'Report Title', reportData.title || '', reportData.generatedAt || ''].map(csvCell).join(','));
  lines.push(['Executive', 'Organization', reportData.organization || '', reportData.analyst || ''].map(csvCell).join(','));
  lines.push(['Executive', 'Dataset', reportData.datasetName || '', reportData.sourceNote || ''].map(csvCell).join(','));
  lines.push(['Executive', 'Total Flows', reportData.totalFlows || 0, ''].map(csvCell).join(','));
  lines.push(['Executive', 'Flagged Intrusions', reportData.flaggedCount || 0, `threshold=${reportData.threshold}`].map(csvCell).join(','));
  lines.push(['Executive', 'Critical Alerts', reportData.criticalCount || 0, `open=${reportData.openAlerts || 0}`].map(csvCell).join(','));
  lines.push(['Executive', 'Mean Anomaly Score', Number(reportData.meanScore || 0).toFixed(4), '1 - P(BENIGN)'].map(csvCell).join(','));
  lines.push(['Binary Eval', 'Accuracy', Number(evalSummary.accuracy || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Eval', 'Precision', Number(evalSummary.precision || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Eval', 'Recall', Number(evalSummary.recall || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Eval', 'F1-Score', Number(evalSummary.f1Score || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Eval', 'ROC-AUC', Number(evalSummary.rocAuc || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Eval', 'False Positive Rate', Number(evalSummary.falsePositiveRate || 0).toFixed(4), ''].map(csvCell).join(','));
  lines.push(['Binary Matrix', 'TN / FP / FN / TP', `${evalSummary.tn || 0} / ${evalSummary.fp || 0} / ${evalSummary.fn || 0} / ${evalSummary.tp || 0}`, ''].map(csvCell).join(','));
  lines.push(['Multi-Class Matrix', 'Matrix Sum', evalSummary.matrixTotal || 0, `correct=${evalSummary.correctMulti || 0}`].map(csvCell).join(','));
  for (const c of evalSummary.perClassMetrics || []) {
    lines.push(['Per-Class', c.label, `F1=${Number(c.f1 || 0).toFixed(4)}`, `support=${c.support} precision=${Number(c.precision || 0).toFixed(4)} recall=${Number(c.recall || 0).toFixed(4)}`].map(csvCell).join(','));
  }
  for (const p of corr.topPairs || []) {
    lines.push(['Correlation', `${p.featureA} vs ${p.featureB}`, Number(p.r || 0).toFixed(4), 'Pearson r'].map(csvCell).join(','));
  }
  return lines.join('\r\n');
}

export function buildMetricsJson(reportData) {
  const evalSummary = reportData.evalSummary || {};
  return JSON.stringify(
    {
      report: {
        title: reportData.title,
        organization: reportData.organization,
        analyst: reportData.analyst,
        generatedAt: reportData.generatedAt,
        datasetName: reportData.datasetName,
        sourceNote: reportData.sourceNote,
        threshold: reportData.threshold,
      },
      summary: {
        totalFlows: reportData.totalFlows,
        flaggedCount: reportData.flaggedCount,
        criticalCount: reportData.criticalCount,
        openAlerts: reportData.openAlerts,
        acknowledgedAlerts: reportData.ackAlerts,
        meanAnomalyScore: Number((reportData.meanScore || 0).toFixed(4)),
      },
      classDistribution: reportData.classCounts || [],
      evaluation: {
        accuracy: evalSummary.accuracy,
        precision: evalSummary.precision,
        recall: evalSummary.recall,
        f1Score: evalSummary.f1Score,
        rocAuc: evalSummary.rocAuc,
        falsePositiveRate: evalSummary.falsePositiveRate,
        binaryMatrix: {
          tn: evalSummary.tn,
          fp: evalSummary.fp,
          fn: evalSummary.fn,
          tp: evalSummary.tp,
        },
        multiclassMatrix: {
          classes: evalSummary.confusionClasses || [],
          matrix: evalSummary.confusionMatrix || [],
          matrixTotal: evalSummary.matrixTotal,
          correctCount: evalSummary.correctMulti,
          misclassifiedCount: evalSummary.misclassifiedCount,
          accuracy: evalSummary.multiclassAccuracy,
        },
        perClassMetrics: evalSummary.perClassMetrics || [],
      },
      featureCorrelation: {
        labels: reportData.correlation?.labels || [],
        matrix: reportData.correlation?.matrix || [],
        topPairs: reportData.correlation?.topPairs || [],
      },
      topIncidents: (reportData.topIncidents || []).map((f) => ({
        id: f.id,
        timestamp: f.timestamp,
        srcIp: f.srcIp,
        dstIp: f.dstIp,
        destinationPort: f.features?.destinationPort ?? f.destinationPort ?? 0,
        protocol: f.protocol,
        predictedClass: f.predictedClass,
        severity: f.severity,
        anomalyScore: Number((f.anomalyScore || 0).toFixed(4)),
      })),
    },
    null,
    2
  );
}

export function generateWordDocBlob(reportData) {
  const title = reportData.title || 'Executive SOC Incident Summary Report';
  const org = reportData.organization || 'Enterprise Security Operations Center';
  const analyst = reportData.analyst || 'Tier-2 SOC Lead';
  const generatedAt = reportData.generatedAt || new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const evalSummary = reportData.evalSummary || {};
  const corr = reportData.correlation || { topPairs: [] };
  const classCounts = reportData.classCounts || [];
  const topIncidents = reportData.topIncidents || [];
  const totalFlows = reportData.totalFlows || 0;
  const flaggedCount = reportData.flaggedCount || 0;
  const criticalCount = reportData.criticalCount || 0;
  const flaggedRatio = totalFlows > 0 ? flaggedCount / totalFlows : 0;
  const meanScore = reportData.meanScore || 0;
  const threshold = reportData.threshold || 0.45;
  const posture = determinePosture(flaggedRatio, criticalCount);

  const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>${title}</title>
<style>
  body { font-family: 'Calibri', 'Segoe UI', Arial, sans-serif; color: #111827; line-height: 1.5; margin: 40px; }
  h1 { font-size: 24px; color: #0f172a; border-bottom: 2px solid #2563eb; padding-bottom: 8px; margin-bottom: 4px; }
  h2 { font-size: 16px; color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 24px; }
  .meta { font-size: 11px; color: #475569; margin-bottom: 20px; }
  .badge { display: inline-block; padding: 4px 10px; font-weight: bold; font-size: 12px; border-radius: 4px; color: #fff; background: ${posture.color[0] > 0.5 ? '#dc2626' : '#059669'}; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; margin-bottom: 20px; font-size: 11px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; color: #0f172a; font-weight: bold; }
  .kpi-box { background: #f8fafc; border: 1px solid #cbd5e1; padding: 10px; margin-bottom: 10px; }
</style>
</head>
<body>
  <div style="font-size: 10px; color: #2563eb; font-weight: bold; text-transform: uppercase; letter-spacing: 1px;">VYRO Security Operations Center</div>
  <h1>${title}</h1>
  <div class="meta">Organization: ${org} | Analyst: ${analyst} | Generated: ${generatedAt} | Dataset: ${reportData.datasetName || 'CICIDS2017'}</div>

  <div class="kpi-box">
    <strong>Threat Posture: <span class="badge">${posture.level}</span></strong><br/>
    <span style="color: #475569; font-size: 12px;">${posture.summary}</span>
  </div>

  <h2>1. Executive Summary & Key Metrics</h2>
  <ul>
    <li><strong>Total Analyzed Flows:</strong> ${totalFlows.toLocaleString()}</li>
    <li><strong>Flagged Intrusions:</strong> ${flaggedCount.toLocaleString()} (${(flaggedRatio * 100).toFixed(1)}%) [Threshold >= ${threshold.toFixed(2)}]</li>
    <li><strong>Critical Severity Incidents:</strong> ${criticalCount.toLocaleString()} (${reportData.openAlerts || 0} open alerts)</li>
    <li><strong>Mean Anomaly Score:</strong> ${meanScore.toFixed(3)} (1.0 - P(BENIGN))</li>
    <li><strong>Binary Accuracy:</strong> ${((evalSummary.accuracy || 0) * 100).toFixed(1)}% (F1: ${((evalSummary.f1Score || 0) * 100).toFixed(1)}%, ROC-AUC: ${(evalSummary.rocAuc || 0).toFixed(3)})</li>
  </ul>

  <h2>2. Traffic Class Distribution</h2>
  <table>
    <tr><th>Attack Class / Label</th><th>Flow Count</th><th>Percentage</th></tr>
    ${classCounts.map(c => `<tr><td>${c.label}</td><td>${c.count.toLocaleString()}</td><td>${totalFlows > 0 ? ((c.count / totalFlows) * 100).toFixed(1) : 0}%</td></tr>`).join('')}
  </table>

  <h2>3. Confusion Matrix Verification & Per-Class Metrics</h2>
  <p>Binary Confusion Matrix — TN: ${evalSummary.tn || 0} | FP: ${evalSummary.fp || 0} | FN: ${evalSummary.fn || 0} | TP: ${evalSummary.tp || 0}</p>
  <table>
    <tr><th>Class Label</th><th>Support</th><th>Precision</th><th>Recall</th><th>F1-Score</th></tr>
    ${(evalSummary.perClassMetrics || []).map(c => `<tr><td>${c.label}</td><td>${c.support || 0}</td><td>${((c.precision || 0) * 100).toFixed(1)}%</td><td>${((c.recall || 0) * 100).toFixed(1)}%</td><td>${((c.f1 || 0) * 100).toFixed(1)}%</td></tr>`).join('')}
  </table>

  <h2>4. Top Correlated Flow Features (Pearson r)</h2>
  <table>
    <tr><th>Feature A</th><th>Feature B</th><th>Correlation (Pearson r)</th></tr>
    ${corr.topPairs.map(p => `<tr><td>${p.featureA}</td><td>${p.featureB}</td><td>${Number(p.r || 0).toFixed(3)}</td></tr>`).join('')}
  </table>

  <h2>5. Highest-Risk Security Incidents</h2>
  <table>
    <tr><th>Time</th><th>Source -> Destination</th><th>Predicted Class</th><th>Severity</th><th>Score</th></tr>
    ${topIncidents.slice(0, 15).map(f => `<tr><td>${f.timestamp}</td><td>${f.srcIp} -> ${f.dstIp}:${f.features?.destinationPort ?? f.destinationPort ?? 0}</td><td>${f.predictedClass}</td><td>${f.severity}</td><td>${Number(f.anomalyScore || 0).toFixed(3)}</td></tr>`).join('')}
  </table>

  <div style="margin-top: 40px; font-size: 10px; color: #64748b; border-top: 1px solid #cbd5e1; padding-top: 10px;">
    VYRO Enterprise NIDS — Confidential Executive Report — Generated via Pure NumPy Stacked LSTM Engine.
  </div>
</body>
</html>`;

  return new Blob([html], { type: 'application/msword' });
}

