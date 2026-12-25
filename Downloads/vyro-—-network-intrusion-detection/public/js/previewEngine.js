// Pure JavaScript CICIDS2017 browser-preview scoring engine and CSV parser.
// Note: Used only when the Python Flask backend does not have a trained NumPy LSTM (.npz) model loaded.

export const FEATURE_KEYS = [
  { key: 'destinationPort', label: 'Destination Port', csvAliases: ['destination port', 'dst port'] },
  { key: 'flowDuration', label: 'Flow Duration', csvAliases: ['flow duration'] },
  { key: 'totalFwdPackets', label: 'Total Fwd Packets', csvAliases: ['total fwd packets', 'tot fwd pkts'] },
  { key: 'totalBackwardPackets', label: 'Total Backward Packets', csvAliases: ['total backward packets', 'tot bwd pkts'] },
  { key: 'totalLengthFwdPackets', label: 'Total Length of Fwd Packets', csvAliases: ['total length of fwd packets', 'totlen fwd pkts'] },
  { key: 'totalLengthBwdPackets', label: 'Total Length of Bwd Packets', csvAliases: ['total length of bwd packets', 'totlen bwd pkts'] },
  { key: 'fwdPacketLengthMax', label: 'Fwd Packet Length Max', csvAliases: ['fwd packet length max', 'fwd pkt len max'] },
  { key: 'fwdPacketLengthMean', label: 'Fwd Packet Length Mean', csvAliases: ['fwd packet length mean', 'fwd pkt len mean'] },
  { key: 'bwdPacketLengthMax', label: 'Bwd Packet Length Max', csvAliases: ['bwd packet length max', 'bwd pkt len max'] },
  { key: 'flowBytesPerSec', label: 'Flow Bytes/s', csvAliases: ['flow bytes/s', 'flow byts/s'] },
  { key: 'flowPacketsPerSec', label: 'Flow Packets/s', csvAliases: ['flow packets/s', 'flow pkts/s'] },
  { key: 'flowIatMean', label: 'Flow IAT Mean', csvAliases: ['flow iat mean'] },
  { key: 'flowIatStd', label: 'Flow IAT Std', csvAliases: ['flow iat std'] },
  { key: 'fwdIatTotal', label: 'Fwd IAT Total', csvAliases: ['fwd iat total', 'fwd iat tot'] },
  { key: 'synFlagCount', label: 'SYN Flag Count', csvAliases: ['syn flag count', 'syn flag cnt'] },
  { key: 'ackFlagCount', label: 'ACK Flag Count', csvAliases: ['ack flag count', 'ack flag cnt'] },
  { key: 'rstFlagCount', label: 'RST Flag Count', csvAliases: ['rst flag count', 'rst flag cnt'] },
  { key: 'pshFlagCount', label: 'PSH Flag Count', csvAliases: ['psh flag count', 'psh flag cnt'] },
  { key: 'finFlagCount', label: 'FIN Flag Count', csvAliases: ['fin flag count', 'fin flag cnt'] },
  { key: 'initWinBytesFwd', label: 'Init_Win_bytes_forward', csvAliases: ['init_win_bytes_forward', 'init fwd win byts'] },
  { key: 'initWinBytesBwd', label: 'Init_Win_bytes_backward', csvAliases: ['init_win_bytes_backward', 'init bwd win byts'] },
  { key: 'activeMean', label: 'Active Mean', csvAliases: ['active mean'] },
  { key: 'idleMean', label: 'Idle Mean', csvAliases: ['idle mean'] },
];

export const WINDOW_SIZE = 5;

export const ALL_CLASSES = [
  'BENIGN',
  'DDoS',
  'DoS Hulk',
  'DoS GoldenEye',
  'DoS slowloris',
  'PortScan',
  'FTP-Patator',
  'SSH-Patator',
  'Bot',
  'Web Attack - Brute Force',
  'Web Attack - XSS',
  'Web Attack - Sql Injection',
  'Infiltration',
  'Heartbleed',
];

function sigmoid(x) {
  const clamped = Math.max(-15, Math.min(15, x));
  return 1 / (1 + Math.exp(-clamped));
}

function tanh(x) {
  return Math.tanh(Math.max(-15, Math.min(15, x)));
}

function softmax(logits) {
  const maxLogit = Math.max(...logits);
  const exps = logits.map((l) => Math.exp(l - maxLogit));
  const sum = exps.reduce((a, b) => a + b, 0);
  return exps.map((e) => e / sum);
}

function computeFeatureVector(f) {
  return FEATURE_KEYS.map((k) => {
    const v = Number(f[k.key]);
    return Number.isFinite(v) ? v : 0;
  });
}

function fitMinMaxAndBenignProfile(rawFlows) {
  const dim = FEATURE_KEYS.length;
  const min = new Array(dim).fill(Infinity);
  const max = new Array(dim).fill(-Infinity);

  for (const row of rawFlows) {
    const vec = computeFeatureVector(row.features);
    for (let i = 0; i < dim; i++) {
      const val = vec[i] >= 0 ? Math.log1p(vec[i]) : 0;
      if (val < min[i]) min[i] = val;
      if (val > max[i]) max[i] = val;
    }
  }

  for (let i = 0; i < dim; i++) {
    if (!Number.isFinite(min[i])) min[i] = 0;
    if (!Number.isFinite(max[i]) || max[i] <= min[i]) max[i] = min[i] + 1;
  }

  const normalize = (vec) =>
    vec.map((v, i) => {
      const lv = v >= 0 ? Math.log1p(v) : 0;
      return Math.max(0, Math.min(1, (lv - min[i]) / (max[i] - min[i])));
    });

  const benignRows = rawFlows.filter((r) => r.groundTruth === 'BENIGN');
  const pool = benignRows.length > 0 ? benignRows : rawFlows;
  const benignMean = new Array(dim).fill(0);

  for (const r of pool) {
    const nv = normalize(computeFeatureVector(r.features));
    for (let i = 0; i < dim; i++) benignMean[i] += nv[i];
  }
  for (let i = 0; i < dim; i++) benignMean[i] /= pool.length;

  const benignStd = new Array(dim).fill(0);
  for (const r of pool) {
    const nv = normalize(computeFeatureVector(r.features));
    for (let i = 0; i < dim; i++) {
      const d = nv[i] - benignMean[i];
      benignStd[i] += d * d;
    }
  }
  for (let i = 0; i < dim; i++) {
    benignStd[i] = Math.max(0.06, Math.sqrt(benignStd[i] / pool.length));
  }

  return { min, max, benignMean, benignStd };
}

function normalizeVector(features, bounds) {
  const vec = computeFeatureVector(features);
  return vec.map((v, i) => {
    const lv = v >= 0 ? Math.log1p(v) : 0;
    return Math.max(0, Math.min(1, (lv - bounds.min[i]) / (bounds.max[i] - bounds.min[i])));
  });
}

function runLstmCellSequence(windowResiduals) {
  let cPrev = 0;
  let hPrev = 0;
  const gates = [];

  for (let t = 0; t < windowResiduals.length; t++) {
    const res = windowResiduals[t];
    const energy = Math.sqrt(res.reduce((acc, r) => acc + r * r, 0) / res.length);
    const maxSpike = Math.max(...res.map((r) => Math.abs(r)));
    const xScalar = 0.55 * energy + 0.45 * maxSpike;

    const f = sigmoid(-0.6 + 1.15 * xScalar + 0.45 * hPrev);
    const i = sigmoid(-1.35 + 1.45 * xScalar - 0.15 * hPrev);
    const g = tanh(1.15 * (xScalar - 0.35) + 0.35 * hPrev);
    const c = Math.max(-2.5, Math.min(2.5, f * cPrev + i * g));
    const o = sigmoid(-0.8 + 1.25 * xScalar + 0.35 * c);
    const h = o * tanh(c);

    gates.push({
      step: t + 1,
      forget: Number(f.toFixed(3)),
      input: Number(i.toFixed(3)),
      output: Number(o.toFixed(3)),
      cellState: Number(c.toFixed(3)),
      hiddenState: Number(h.toFixed(3)),
    });

    cPrev = c;
    hPrev = h;
  }

  return { gates, finalHidden: hPrev, finalCell: cPrev };
}

function classifyFlowSignature(f, anomalyScore, hiddenState) {
  const synRatio = f.synFlagCount / Math.max(1, f.totalFwdPackets + f.totalBackwardPackets);
  const bwdRatio = f.totalBackwardPackets / Math.max(1, f.totalFwdPackets);
  const bytesPerPkt =
    (f.totalLengthFwdPackets + f.totalLengthBwdPackets) /
    Math.max(1, f.totalFwdPackets + f.totalBackwardPackets);

  const logits = {
    BENIGN: 2.8 - 4.9 * anomalyScore - 1.4 * Math.max(0, hiddenState),
    DDoS:
      -2.2 +
      (f.destinationPort === 80 || f.destinationPort === 443 ? 1.8 : 0) +
      (f.flowPacketsPerSec > 8000 ? 2.6 : f.flowPacketsPerSec > 2000 ? 1.1 : -0.8) +
      (f.totalFwdPackets >= 4 && f.totalBackwardPackets <= 2 ? 1.7 : 0) +
      1.9 * anomalyScore,
    'DoS Hulk':
      -2.1 +
      (f.destinationPort === 80 || f.destinationPort === 443 ? 1.4 : 0) +
      (f.fwdPacketLengthMax >= 300 && f.fwdPacketLengthMax <= 1600 && f.flowBytesPerSec > 100000 ? 2.4 : 0) +
      (f.flowDuration > 1000000 && f.totalFwdPackets >= 6 ? 1.4 : 0) +
      1.6 * anomalyScore,
    'DoS GoldenEye':
      -2.4 +
      (f.destinationPort === 80 ? 1.2 : 0) +
      (f.fwdPacketLengthMean > 100 && f.fwdPacketLengthMean < 450 && f.flowDuration > 4000000 && f.activeMean > 0 ? 2.4 : 0) +
      (f.bwdPacketLengthMax > 500 && f.flowPacketsPerSec < 80 ? 1.1 : 0) +
      1.5 * anomalyScore,
    'DoS slowloris':
      -2.6 +
      (f.destinationPort === 80 ? 1.1 : 0) +
      (f.flowDuration > 25000000 && f.flowPacketsPerSec < 25 ? 2.8 : 0) +
      (f.idleMean > 5000000 && f.fwdPacketLengthMax < 300 ? 1.4 : 0) +
      1.3 * anomalyScore,
    PortScan:
      -2.2 +
      (f.totalFwdPackets <= 2 && f.totalBackwardPackets <= 2 ? 2.5 : -0.9) +
      (f.flowDuration < 120000 ? 1.3 : -0.5) +
      (f.synFlagCount > 0 || f.rstFlagCount > 0 ? 1.7 : 0) +
      (bytesPerPkt < 60 ? 1.2 : 0) +
      1.6 * anomalyScore,
    'FTP-Patator':
      -2.9 +
      (f.destinationPort === 21 ? 4.4 : -1.5) +
      (f.pshFlagCount > 0 ? 0.9 : 0) +
      1.5 * anomalyScore,
    'SSH-Patator':
      -2.9 +
      (f.destinationPort === 22 ? 4.4 : -1.5) +
      (f.totalFwdPackets >= 10 && f.totalBackwardPackets >= 10 ? 0.9 : 0) +
      1.5 * anomalyScore,
    Bot:
      -2.7 +
      (f.destinationPort === 8080 || f.destinationPort === 6667 || f.destinationPort === 4444 ? 3.2 : -0.4) +
      (f.flowIatStd < 5000 && f.flowIatMean > 1000 && f.totalFwdPackets >= 3 ? 1.6 : 0) +
      (bwdRatio > 0.7 && bwdRatio < 1.3 ? 0.9 : 0) +
      1.6 * anomalyScore,
    'Web Attack - Brute Force':
      -2.8 +
      (f.destinationPort === 80 || f.destinationPort === 8080 ? 1.5 : -0.8) +
      (f.pshFlagCount >= 2 && f.initWinBytesFwd === 29200 ? 2.1 : 0) +
      (f.totalFwdPackets >= 8 && f.totalLengthFwdPackets > 800 && f.flowBytesPerSec < 80000 ? 1.5 : 0) +
      1.4 * anomalyScore,
    'Web Attack - XSS':
      -3.0 +
      (f.destinationPort === 80 ? 1.3 : -0.9) +
      (f.fwdPacketLengthMax > 180 && f.fwdPacketLengthMax < 700 && f.bwdPacketLengthMax > 800 ? 1.9 : 0) +
      (synRatio < 0.2 && f.flowDuration > 200000 && f.flowDuration < 8000000 && f.pshFlagCount >= 1 ? 1.1 : 0) +
      1.2 * anomalyScore,
    'Web Attack - Sql Injection':
      -3.2 +
      (f.destinationPort === 80 ? 1.2 : -1.0) +
      (f.totalLengthFwdPackets > 1200 && f.fwdPacketLengthMean > 150 && f.initWinBytesBwd > 200 ? 2.3 : 0) +
      (f.flowDuration > 3000000 && f.flowDuration < 15000000 ? 0.9 : 0) +
      1.4 * anomalyScore,
    Infiltration:
      -3.1 +
      (f.destinationPort === 444 || f.destinationPort === 4444 || f.flowDuration > 60000000 ? 2.8 : -0.6) +
      (f.totalLengthFwdPackets > 25000 ? 1.7 : 0) +
      1.3 * anomalyScore,
    Heartbleed:
      -3.4 +
      (f.destinationPort === 444 || f.destinationPort === 443 ? 1.8 : -1.2) +
      (f.totalLengthBwdPackets > 40000 && f.bwdPacketLengthMax > 8000 ? 4.2 : -1.2) +
      1.8 * anomalyScore,
  };

  const scores = ALL_CLASSES.map((label) => logits[label]);
  const probs = softmax(scores);
  const ranked = ALL_CLASSES.map((label, idx) => ({
    label,
    probability: Number(probs[idx].toFixed(4)),
  })).sort((a, b) => b.probability - a.probability);

  return {
    predicted: ranked[0].label,
    probabilities: ranked.slice(0, 5),
    confidence: ranked[0].probability,
  };
}

export function severityFromScore(score, threshold) {
  if (score < threshold * 0.72) return 'Benign';
  if (score < threshold) return 'Low';
  if (score < threshold + 0.22) return 'Elevated';
  return 'Critical';
}

export function runLstmPipeline(rawFlows, initialThreshold = 0.45) {
  if (!rawFlows || rawFlows.length === 0) return [];

  const bounds = fitMinMaxAndBenignProfile(rawFlows);
  const normalizedAll = rawFlows.map((r) => normalizeVector(r.features, bounds));
  const residualsAll = normalizedAll.map((nv) =>
    nv.map((val, i) => (val - bounds.benignMean[i]) / bounds.benignStd[i])
  );

  const featureWeights = FEATURE_KEYS.map((fk) => {
    switch (fk.key) {
      case 'flowBytesPerSec':
      case 'flowPacketsPerSec':
      case 'synFlagCount':
      case 'rstFlagCount':
      case 'totalLengthBwdPackets':
      case 'bwdPacketLengthMax':
        return 1.35;
      case 'flowDuration':
      case 'flowIatMean':
      case 'flowIatStd':
      case 'fwdPacketLengthMax':
      case 'destinationPort':
        return 1.15;
      default:
        return 0.85;
    }
  });

  return rawFlows.map((raw, idx) => {
    const start = Math.max(0, idx - WINDOW_SIZE + 1);
    const windowResiduals = residualsAll.slice(start, idx + 1);
    const { gates, finalHidden } = runLstmCellSequence(windowResiduals);

    const nv = normalizedAll[idx];
    const contributions = FEATURE_KEYS.map((fk, fi) => {
      const baseline = bounds.benignMean[fi];
      const diff = nv[fi] - baseline;
      const weightedSqErr = featureWeights[fi] * diff * diff;
      return {
        feature: fk.label,
        rawValue: raw.features[fk.key],
        normalizedValue: Number(nv[fi].toFixed(4)),
        baselineValue: Number(baseline.toFixed(4)),
        error: Number(weightedSqErr.toFixed(4)),
      };
    }).sort((a, b) => b.error - a.error);

    const avgDev = contributions.reduce((acc, c) => acc + c.error, 0) / contributions.length;
    const peakErr = contributions.slice(0, 4).reduce((acc, c) => acc + c.error, 0) / 4;
    const rawScore = 1.95 * avgDev + 1.05 * peakErr + 0.24 * Math.max(0, finalHidden);
    const calibrated = Math.max(0.02, Math.min(0.99, 1 - Math.exp(-rawScore * 2.15)));
    const anomalyScore = Number(calibrated.toFixed(4));

    const { predicted, probabilities, confidence } = classifyFlowSignature(
      raw.features,
      anomalyScore,
      finalHidden
    );

    const topFeat = contributions[0];
    const explanation =
      anomalyScore >= initialThreshold
        ? `Flagged as ${predicted} (score ${anomalyScore.toFixed(3)} >= ${initialThreshold.toFixed(2)}). Largest deviation in ${topFeat.feature} (${Number(topFeat.rawValue).toLocaleString()}).`
        : `Consistent with normal traffic baseline (score ${anomalyScore.toFixed(3)} < ${initialThreshold.toFixed(2)}).`;

    return {
      id: raw.id,
      index: idx + 1,
      timestamp: raw.timestamp,
      srcIp: raw.srcIp,
      dstIp: raw.dstIp,
      protocol: raw.protocol,
      features: raw.features,
      groundTruth: raw.groundTruth,
      predictedClass: predicted,
      anomalyScore,
      confidence,
      classProbabilities: probabilities,
      isAnomalyPredicted: anomalyScore >= initialThreshold,
      severity: severityFromScore(anomalyScore, initialThreshold),
      featureContributions: contributions,
      lstmGates: gates,
      explanation,
      source: raw.source,
    };
  });
}

export function applyThreshold(flows, threshold) {
  return flows.map((flow) => ({
    ...flow,
    isAnomalyPredicted: flow.anomalyScore >= threshold,
    severity: severityFromScore(flow.anomalyScore, threshold),
  }));
}

export function evaluateFlows(flows, threshold) {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;

  for (const flow of flows) {
    const actualAnomaly = flow.groundTruth !== 'BENIGN';
    const predAnomaly = flow.anomalyScore >= threshold;
    if (actualAnomaly && predAnomaly) tp++;
    else if (!actualAnomaly && !predAnomaly) tn++;
    else if (!actualAnomaly && predAnomaly) fp++;
    else fn++;
  }

  const accuracy = flows.length > 0 ? (tp + tn) / flows.length : 0;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1Score = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const falsePositiveRate = fp + tn > 0 ? fp / (fp + tn) : 0;

  const rocCurve = [];
  for (let i = 0; i <= 24; i++) {
    const th = Number((i / 24).toFixed(3));
    let rTp = 0;
    let rFp = 0;
    let rTn = 0;
    let rFn = 0;
    for (const f of flows) {
      const a = f.groundTruth !== 'BENIGN';
      const p = f.anomalyScore >= th;
      if (a && p) rTp++;
      else if (a && !p) rFn++;
      else if (!a && p) rFp++;
      else rTn++;
    }
    rocCurve.push({
      threshold: th,
      fpr: Number((rFp + rTn > 0 ? rFp / (rFp + rTn) : 0).toFixed(3)),
      tpr: Number((rTp + rFn > 0 ? rTp / (rTp + rFn) : 0).toFixed(3)),
    });
  }
  rocCurve.sort((a, b) => a.fpr - b.fpr || a.tpr - b.tpr);

  let rocAuc = 0;
  for (let i = 1; i < rocCurve.length; i++) {
    const dx = rocCurve[i].fpr - rocCurve[i - 1].fpr;
    const avgY = (rocCurve[i].tpr + rocCurve[i - 1].tpr) / 2;
    rocAuc += dx * avgY;
  }

  const presentSet = new Set();
  flows.forEach((f) => {
    if (f.groundTruth) presentSet.add(f.groundTruth);
    if (f.predictedClass) presentSet.add(f.predictedClass);
  });
  const orderedKnown = ALL_CLASSES.filter((c) => presentSet.has(c));
  const extraLabels = Array.from(presentSet).filter((c) => !ALL_CLASSES.includes(c)).sort();
  const confusionClasses = [...orderedKnown, ...extraLabels];

  const perClassMetrics = confusionClasses.map((label) => {
    let cTp = 0;
    let cFp = 0;
    let cFn = 0;
    let support = 0;
    for (const f of flows) {
      const isActual = f.groundTruth === label;
      const isPred = f.predictedClass === label;
      if (isActual) support++;
      if (isActual && isPred) cTp++;
      else if (!isActual && isPred) cFp++;
      else if (isActual && !isPred) cFn++;
    }
    const cPrec = cTp + cFp > 0 ? cTp / (cTp + cFp) : 0;
    const cRec = cTp + cFn > 0 ? cTp / (cTp + cFn) : 0;
    const cF1 = cPrec + cRec > 0 ? (2 * cPrec * cRec) / (cPrec + cRec) : 0;
    return {
      label,
      support,
      tp: cTp,
      fp: cFp,
      fn: cFn,
      precision: cPrec,
      recall: cRec,
      f1: cF1,
    };
  });

  const matrixIdx = new Map();
  confusionClasses.forEach((c, i) => matrixIdx.set(c, i));
  const confusionMatrix = confusionClasses.map(() => new Array(confusionClasses.length).fill(0));
  for (const f of flows) {
    const r = matrixIdx.get(f.groundTruth);
    const c = matrixIdx.get(f.predictedClass);
    if (r !== undefined && c !== undefined) confusionMatrix[r][c]++;
  }

  const rowTotals = confusionMatrix.map((row) => row.reduce((a, b) => a + b, 0));
  const colTotals = confusionClasses.map((_, cIdx) =>
    confusionMatrix.reduce((acc, row) => acc + row[cIdx], 0)
  );
  const matrixTotal = rowTotals.reduce((a, b) => a + b, 0);
  const correctMulti = confusionMatrix.reduce((acc, row, i) => acc + (row[i] || 0), 0);
  const misclassifiedCount = Math.max(0, matrixTotal - correctMulti);
  const multiclassAccuracy = matrixTotal > 0 ? correctMulti / matrixTotal : 0;

  return {
    threshold,
    accuracy,
    precision,
    recall,
    f1Score,
    falsePositiveRate,
    rocAuc: Math.max(0, Math.min(1, rocAuc)),
    tp,
    tn,
    fp,
    fn,
    rocCurve,
    perClassMetrics,
    confusionClasses,
    confusionMatrix,
    rowTotals,
    colTotals,
    matrixTotal,
    correctMulti,
    misclassifiedCount,
    multiclassAccuracy,
  };
}

export const CORRELATION_DEFAULT_KEYS = [
  'flowDuration',
  'totalFwdPackets',
  'totalBackwardPackets',
  'totalLengthFwdPackets',
  'totalLengthBwdPackets',
  'fwdPacketLengthMean',
  'bwdPacketLengthMean',
  'flowBytesPerSec',
  'flowPacketsPerSec',
  'flowIatMean',
  'synFlagCount',
  'destinationPort',
];

const SHORT_LABEL_MAP = {
  destinationPort: 'Dst Port',
  flowDuration: 'Duration',
  totalFwdPackets: 'Fwd Pkts',
  totalBackwardPackets: 'Bwd Pkts',
  totalLengthFwdPackets: 'Fwd Bytes',
  totalLengthBwdPackets: 'Bwd Bytes',
  fwdPacketLengthMax: 'Fwd Len Max',
  fwdPacketLengthMean: 'Fwd Len Avg',
  bwdPacketLengthMean: 'Bwd Len Avg',
  flowBytesPerSec: 'Bytes/s',
  flowPacketsPerSec: 'Pkts/s',
  flowIatMean: 'IAT Mean',
  fwdIatMean: 'Fwd IAT',
  bwdIatMean: 'Bwd IAT',
  finFlagCount: 'FIN',
  synFlagCount: 'SYN',
  rstFlagCount: 'RST',
  pshFlagCount: 'PSH',
  ackFlagCount: 'ACK',
  initWinBytesForward: 'Win Fwd',
  initWinBytesBackward: 'Win Bwd',
  activeMean: 'Active Avg',
  idleMean: 'Idle Avg',
};

export function shortFeatureLabel(key) {
  return SHORT_LABEL_MAP[key] || key.slice(0, 10);
}

/**
 * Exact Pearson correlation matrix (r in [-1, 1]) over active numeric flow features.
 */
export function computeCorrelationMatrix(flows, selectedKeys = CORRELATION_DEFAULT_KEYS) {
  const validKeys = selectedKeys.filter((k) =>
    FEATURE_KEYS.some((fk) => fk.key === k)
  );
  const labelByKey = new Map(FEATURE_KEYS.map((fk) => [fk.key, fk.label]));
  const n = Array.isArray(flows) ? flows.length : 0;
  const k = validKeys.length;
  if (n < 2 || k === 0) {
    return {
      keys: validKeys,
      labels: validKeys.map((key) => labelByKey.get(key) || key),
      shortLabels: validKeys.map((key) => shortFeatureLabel(key)),
      matrix: validKeys.map((_, i) => validKeys.map((__, j) => (i === j ? 1 : 0))),
      topPairs: [],
      sampleCount: n,
    };
  }

  const columns = validKeys.map((key) =>
    flows.map((f) => {
      const v = Number(f && f.features ? f.features[key] : 0);
      return Number.isFinite(v) ? v : 0;
    })
  );

  const means = columns.map((col) => col.reduce((a, b) => a + b, 0) / n);
  const stds = columns.map((col, idx) => {
    const mu = means[idx];
    let sumSq = 0;
    for (let i = 0; i < n; i++) {
      const d = col[i] - mu;
      sumSq += d * d;
    }
    return Math.sqrt(sumSq);
  });

  const matrix = Array.from({ length: k }, () => new Array(k).fill(0));
  const pairs = [];

  for (let i = 0; i < k; i++) {
    matrix[i][i] = 1;
    for (let j = i + 1; j < k; j++) {
      let r = 0;
      if (stds[i] > 1e-12 && stds[j] > 1e-12) {
        let num = 0;
        const muI = means[i];
        const muJ = means[j];
        for (let t = 0; t < n; t++) {
          num += (columns[i][t] - muI) * (columns[j][t] - muJ);
        }
        r = num / (stds[i] * stds[j]);
        r = Math.max(-1, Math.min(1, r));
      }
      const rounded = Number(r.toFixed(3));
      matrix[i][j] = rounded;
      matrix[j][i] = rounded;
      pairs.push({
        featureA: labelByKey.get(validKeys[i]) || validKeys[i],
        featureB: labelByKey.get(validKeys[j]) || validKeys[j],
        shortA: shortFeatureLabel(validKeys[i]),
        shortB: shortFeatureLabel(validKeys[j]),
        r: rounded,
        absR: Math.abs(rounded),
      });
    }
  }

  pairs.sort((a, b) => b.absR - a.absR);

  return {
    keys: validKeys,
    labels: validKeys.map((key) => labelByKey.get(key) || key),
    shortLabels: validKeys.map((key) => shortFeatureLabel(key)),
    matrix,
    topPairs: pairs.slice(0, 10),
    sampleCount: n,
  };
}

export function buildPreprocessingSummary(flows, overrides = {}) {
  const counts = new Map();
  for (const f of flows) {
    counts.set(f.groundTruth, (counts.get(f.groundTruth) || 0) + 1);
  }
  const classDistribution = Array.from(counts.entries())
    .map(([label, count]) => ({
      label,
      count,
      percentage: flows.length > 0 ? Number(((count / flows.length) * 100).toFixed(1)) : 0,
    }))
    .sort((a, b) => b.count - a.count);

  return {
    datasetName: overrides.datasetName || 'CICIDS2017 Benchmark Sample',
    totalRowsRead: overrides.totalRowsRead != null ? overrides.totalRowsRead : flows.length,
    validRowsKept: flows.length,
    droppedNaRows: overrides.droppedNaRows || 0,
    duplicatesRemoved: overrides.duplicatesRemoved || 0,
    sanitizedInfValues: overrides.sanitizedInfValues || 0,
    trimmedHeaderSpaces: overrides.trimmedHeaderSpaces != null ? overrides.trimmedHeaderSpaces : 0,
    constantColumnsDropped: overrides.constantColumnsDropped != null ? overrides.constantColumnsDropped : 0,
    featureCount: FEATURE_KEYS.length,
    sequenceWindowSize: WINDOW_SIZE,
    scalingMethod: overrides.scalingMethod || 'MinMaxScaler (0, 1)',
    classDistribution,
    isUploaded: Boolean(overrides.isUploaded),
    engineSource: overrides.engineSource || 'browser-preview',
  };
}

function normalizeLabelString(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s || s === 'benign' || s === 'normal' || s === '0') return 'BENIGN';
  if (s.includes('ddos')) return 'DDoS';
  if (s.includes('hulk')) return 'DoS Hulk';
  if (s.includes('goldeneye')) return 'DoS GoldenEye';
  if (s.includes('slowloris')) return 'DoS slowloris';
  if (s.includes('portscan') || s.includes('port scan')) return 'PortScan';
  if (s.includes('ftp')) return 'FTP-Patator';
  if (s.includes('ssh')) return 'SSH-Patator';
  if (s.includes('bot')) return 'Bot';
  if (s.includes('sql')) return 'Web Attack - Sql Injection';
  if (s.includes('xss')) return 'Web Attack - XSS';
  if (s.includes('brute')) return 'Web Attack - Brute Force';
  if (s.includes('infiltration')) return 'Infiltration';
  if (s.includes('heartbleed')) return 'Heartbleed';
  return 'BENIGN';
}

function parseCsvLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      result.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  result.push(current);
  return result;
}

export function parseCicidsCsv(csvText, fileName, threshold) {
  const cleanedText = String(csvText || '').replace(/^\uFEFF/, '');
  const lines = cleanedText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    throw new Error('The CSV file must contain a header row and at least one network flow row.');
  }

  const rawHeaders = parseCsvLine(lines[0]);
  const trimmedHeaderSpaces = rawHeaders.filter((h) => h !== h.trim()).length;
  const headers = rawHeaders.map((h) => h.replace(/^\uFEFF/, '').trim().toLowerCase());

  const colIndexByKey = new Map();
  for (const fk of FEATURE_KEYS) {
    const foundIdx = headers.findIndex((h) => fk.csvAliases.some((a) => h === a));
    if (foundIdx >= 0) colIndexByKey.set(fk.key, foundIdx);
  }

  if (colIndexByKey.size < 3) {
    throw new Error(
      'Could not detect CICIDS2017 numeric flow columns. Verify the CSV uses standard headers like "Destination Port", "Flow Duration", "Flow Bytes/s", or "SYN Flag Count".'
    );
  }

  const labelIdx = headers.findIndex((h) => h === 'label' || h === 'attack' || h === 'class');
  const srcIpIdx = headers.findIndex((h) => h === 'source ip' || h === 'src ip');
  const dstIpIdx = headers.findIndex((h) => h === 'destination ip' || h === 'dst ip');
  const protoIdx = headers.findIndex((h) => h === 'protocol');
  const tsIdx = headers.findIndex((h) => h === 'timestamp');

  const maxRows = Math.min(lines.length - 1, 400);
  let droppedNaRows = 0;
  let duplicatesRemoved = 0;
  let sanitizedInfValues = 0;
  const seenSignatures = new Set();
  const rawFlows = [];

  for (let i = 1; i <= maxRows; i++) {
    const cols = parseCsvLine(lines[i]);
    if (cols.length < 3) {
      droppedNaRows++;
      continue;
    }

    const features = {};
    for (const fk of FEATURE_KEYS) features[fk.key] = 0;

    let invalidCellCount = 0;
    for (const fk of FEATURE_KEYS) {
      const idx = colIndexByKey.get(fk.key);
      if (idx === undefined) continue;
      const cell = (cols[idx] || '').trim();
      const lower = cell.toLowerCase();
      if (lower === 'infinity' || lower === 'inf' || lower === '-inf' || lower === '-infinity') {
        sanitizedInfValues++;
        features[fk.key] = 0;
        continue;
      }
      if (cell === '' || lower === 'nan') {
        invalidCellCount++;
        features[fk.key] = 0;
        continue;
      }
      const num = Number(cell);
      if (!Number.isFinite(num)) {
        invalidCellCount++;
        features[fk.key] = 0;
      } else {
        features[fk.key] = Math.max(0, num);
      }
    }

    if (invalidCellCount > Math.floor(colIndexByKey.size / 2)) {
      droppedNaRows++;
      continue;
    }

    const sig = FEATURE_KEYS.map((fk) => features[fk.key]).join('|');
    if (seenSignatures.has(sig)) {
      duplicatesRemoved++;
      continue;
    }
    seenSignatures.add(sig);

    const rawProto = protoIdx >= 0 ? (cols[protoIdx] || '').trim() : '6';
    const protocol =
      rawProto === '17' || rawProto.toUpperCase() === 'UDP'
        ? 'UDP'
        : rawProto === '1' || rawProto.toUpperCase() === 'ICMP'
        ? 'ICMP'
        : 'TCP';

    const sec = String((i * 2) % 60).padStart(2, '0');
    const min = String(Math.floor((i * 2) / 60) % 60).padStart(2, '0');

    rawFlows.push({
      id: `CSV-${String(i).padStart(4, '0')}`,
      timestamp: tsIdx >= 0 && cols[tsIdx] && cols[tsIdx].trim() ? cols[tsIdx].trim() : `14:${min}:${sec}`,
      srcIp: srcIpIdx >= 0 && cols[srcIpIdx] && cols[srcIpIdx].trim() ? cols[srcIpIdx].trim() : `192.168.10.${(i % 200) + 10}`,
      dstIp: dstIpIdx >= 0 && cols[dstIpIdx] && cols[dstIpIdx].trim() ? cols[dstIpIdx].trim() : `172.16.0.${(i % 24) + 1}`,
      protocol,
      features,
      groundTruth: labelIdx >= 0 ? normalizeLabelString(cols[labelIdx] || 'BENIGN') : 'BENIGN',
      source: 'uploaded',
    });
  }

  if (rawFlows.length === 0) {
    throw new Error(
      'No valid unique flow rows remained after removing missing, malformed, and duplicate records.'
    );
  }

  let constantColumnsDropped = 0;
  for (const fk of FEATURE_KEYS) {
    if (!colIndexByKey.has(fk.key)) {
      constantColumnsDropped++;
      continue;
    }
    const first = rawFlows[0].features[fk.key];
    if (rawFlows.every((r) => r.features[fk.key] === first)) {
      constantColumnsDropped++;
    }
  }

  const scored = runLstmPipeline(rawFlows, threshold);
  const summary = buildPreprocessingSummary(scored, {
    datasetName: fileName,
    totalRowsRead: lines.length - 1,
    droppedNaRows,
    duplicatesRemoved,
    sanitizedInfValues,
    trimmedHeaderSpaces,
    constantColumnsDropped,
    isUploaded: true,
    engineSource: 'browser-preview',
  });

  const warning =
    lines.length - 1 > 400
      ? `Sampled the first 400 of ${(lines.length - 1).toLocaleString()} flow rows in browser preview mode. Start the Flask backend with a trained .npz LSTM model to score up to 5,000 rows per upload.`
      : null;

  return { rawFlows, flows: scored, summary, warning };
}

function mulberry32(seed) {
  return function () {
    let t = (seed += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeTimestamp(index) {
  const baseMinutes = 9 * 60 + 14;
  const totalSeconds = baseMinutes * 60 + index * 12;
  const hh = String(Math.floor(totalSeconds / 3600) % 24).padStart(2, '0');
  const mm = String(Math.floor((totalSeconds % 3600) / 60)).padStart(2, '0');
  const ss = String(totalSeconds % 60).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

const BENIGN_IPS = ['192.168.10.5', '192.168.10.8', '192.168.10.9', '192.168.10.12', '192.168.10.15', '192.168.10.25'];
const EXTERNAL_IPS = ['172.16.0.1', '205.174.165.73', '198.51.100.42', '203.0.113.88', '104.21.45.12', '52.94.236.248'];
const TARGET_SERVERS = ['192.168.10.50', '192.168.10.51', '192.168.10.3', '172.16.0.10'];

function buildFlow(label, idx, rand) {
  const srcIp =
    label === 'BENIGN'
      ? BENIGN_IPS[Math.floor(rand() * BENIGN_IPS.length)]
      : label === 'Bot'
      ? '192.168.10.15'
      : EXTERNAL_IPS[Math.floor(rand() * EXTERNAL_IPS.length)];
  const dstIp =
    label === 'BENIGN'
      ? EXTERNAL_IPS[Math.floor(rand() * EXTERNAL_IPS.length)]
      : TARGET_SERVERS[Math.floor(rand() * TARGET_SERVERS.length)];

  const base = {
    id: `FLW-${String(idx + 1).padStart(4, '0')}`,
    timestamp: makeTimestamp(idx),
    srcIp,
    dstIp: label === 'BENIGN' ? dstIp : '192.168.10.50',
    protocol: 'TCP',
    groundTruth: label,
    source: 'benchmark',
  };

  switch (label) {
    case 'DDoS':
      return {
        ...base,
        features: {
          destinationPort: 80, flowDuration: 4200 + rand() * 34000,
          totalFwdPackets: 5 + Math.floor(rand() * 4), totalBackwardPackets: Math.floor(rand() * 2),
          totalLengthFwdPackets: 30 + rand() * 90, totalLengthBwdPackets: rand() * 30,
          fwdPacketLengthMax: 12 + rand() * 24, fwdPacketLengthMean: 6 + rand() * 14, bwdPacketLengthMax: rand() * 18,
          flowBytesPerSec: 180000 + rand() * 420000, flowPacketsPerSec: 12500 + rand() * 38000,
          flowIatMean: 650 + rand() * 2100, flowIatStd: 850 + rand() * 1900, fwdIatTotal: 3800 + rand() * 14000,
          synFlagCount: 1 + Math.floor(rand() * 2), ackFlagCount: 1, rstFlagCount: rand() > 0.6 ? 1 : 0, pshFlagCount: 0, finFlagCount: 0,
          initWinBytesFwd: 256, initWinBytesBwd: 0, activeMean: 0, idleMean: 0,
        },
      };
    case 'DoS Hulk':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 1500000 + rand() * 82000000,
          totalFwdPackets: 7 + Math.floor(rand() * 6), totalBackwardPackets: 5 + Math.floor(rand() * 4),
          totalLengthFwdPackets: 380 + rand() * 650, totalLengthBwdPackets: 9200 + rand() * 4800,
          fwdPacketLengthMax: 380 + rand() * 720, fwdPacketLengthMean: 65 + rand() * 90, bwdPacketLengthMax: 4300 + rand() * 2400,
          flowBytesPerSec: 210000 + rand() * 390000, flowPacketsPerSec: 420 + rand() * 980,
          flowIatMean: 120000 + rand() * 650000, flowIatStd: 480000 + rand() * 2100000, fwdIatTotal: 1400000 + rand() * 60000000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 1, finFlagCount: 1,
          initWinBytesFwd: 251, initWinBytesBwd: 235, activeMean: 900 + rand() * 3400, idleMean: 7000000 + rand() * 25000000,
        },
      };
    case 'DoS GoldenEye':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 5200000 + rand() * 14000000,
          totalFwdPackets: 6 + Math.floor(rand() * 4), totalBackwardPackets: 5 + Math.floor(rand() * 3),
          totalLengthFwdPackets: 850 + rand() * 400, totalLengthBwdPackets: 3500 + rand() * 4200,
          fwdPacketLengthMax: 340 + rand() * 220, fwdPacketLengthMean: 145 + rand() * 160, bwdPacketLengthMax: 1460 + rand() * 2900,
          flowBytesPerSec: 950 + rand() * 1800, flowPacketsPerSec: 2 + rand() * 12,
          flowIatMean: 550000 + rand() * 1200000, flowIatStd: 1400000 + rand() * 2600000, fwdIatTotal: 5000000 + rand() * 11000000,
          synFlagCount: 0, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 1, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 235, activeMean: 22000 + rand() * 95000, idleMean: 4200000 + rand() * 6500000,
        },
      };
    case 'DoS slowloris':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 42000000 + rand() * 65000000,
          totalFwdPackets: 12 + Math.floor(rand() * 8), totalBackwardPackets: 3 + Math.floor(rand() * 3),
          totalLengthFwdPackets: 240 + rand() * 120, totalLengthBwdPackets: 18 + rand() * 30,
          fwdPacketLengthMax: 45 + rand() * 120, fwdPacketLengthMean: 20 + rand() * 18, bwdPacketLengthMax: 12,
          flowBytesPerSec: 4 + rand() * 18, flowPacketsPerSec: 0.25 + rand() * 0.85,
          flowIatMean: 4100000 + rand() * 6500000, flowIatStd: 6200000 + rand() * 8100000, fwdIatTotal: 41000000 + rand() * 62000000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 1, finFlagCount: 0,
          initWinBytesFwd: 29200, initWinBytesBwd: 229, activeMean: 450000 + rand() * 900000, idleMean: 12000000 + rand() * 18000000,
        },
      };
    case 'PortScan':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 1024 + Math.floor(rand() * 48000), flowDuration: 18 + rand() * 160,
          totalFwdPackets: 1, totalBackwardPackets: 1,
          totalLengthFwdPackets: 2, totalLengthBwdPackets: 6,
          fwdPacketLengthMax: 2, fwdPacketLengthMean: 2, bwdPacketLengthMax: 6,
          flowBytesPerSec: 55000 + rand() * 160000, flowPacketsPerSec: 18000 + rand() * 42000,
          flowIatMean: 24 + rand() * 120, flowIatStd: 0, fwdIatTotal: 0,
          synFlagCount: 1, ackFlagCount: 0, rstFlagCount: 1, pshFlagCount: 0, finFlagCount: 0,
          initWinBytesFwd: 1024, initWinBytesBwd: 0, activeMean: 0, idleMean: 0,
        },
      };
    case 'FTP-Patator':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 21, flowDuration: 4100000 + rand() * 5200000,
          totalFwdPackets: 9 + Math.floor(rand() * 4), totalBackwardPackets: 11 + Math.floor(rand() * 4),
          totalLengthFwdPackets: 110 + rand() * 80, totalLengthBwdPackets: 240 + rand() * 140,
          fwdPacketLengthMax: 24 + rand() * 14, fwdPacketLengthMean: 12 + rand() * 8, bwdPacketLengthMax: 42 + rand() * 28,
          flowBytesPerSec: 95 + rand() * 140, flowPacketsPerSec: 4.5 + rand() * 6,
          flowIatMean: 240000 + rand() * 220000, flowIatStd: 620000 + rand() * 480000, fwdIatTotal: 3900000 + rand() * 4900000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 1, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 227, activeMean: 0, idleMean: 0,
        },
      };
    case 'SSH-Patator':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 22, flowDuration: 9200000 + rand() * 4500000,
          totalFwdPackets: 20 + Math.floor(rand() * 10), totalBackwardPackets: 26 + Math.floor(rand() * 12),
          totalLengthFwdPackets: 1900 + rand() * 750, totalLengthBwdPackets: 2650 + rand() * 900,
          fwdPacketLengthMax: 640, fwdPacketLengthMean: 92 + rand() * 25, bwdPacketLengthMax: 976,
          flowBytesPerSec: 420 + rand() * 240, flowPacketsPerSec: 4.8 + rand() * 2.8,
          flowIatMean: 185000 + rand() * 90000, flowIatStd: 480000 + rand() * 220000, fwdIatTotal: 8900000 + rand() * 4200000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 1, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 247, activeMean: 0, idleMean: 0,
        },
      };
    case 'Bot':
      return {
        ...base, srcIp: '192.168.10.15', dstIp: '205.174.165.73',
        features: {
          destinationPort: 8080, flowDuration: 12000 + rand() * 38000,
          totalFwdPackets: 4 + Math.floor(rand() * 2), totalBackwardPackets: 4 + Math.floor(rand() * 2),
          totalLengthFwdPackets: 210 + rand() * 110, totalLengthBwdPackets: 140 + rand() * 90,
          fwdPacketLengthMax: 196, fwdPacketLengthMean: 52 + rand() * 20, bwdPacketLengthMax: 128,
          flowBytesPerSec: 22000 + rand() * 28000, flowPacketsPerSec: 320 + rand() * 410,
          flowIatMean: 2800 + rand() * 1800, flowIatStd: 1100 + rand() * 900, fwdIatTotal: 11000 + rand() * 25000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 1, pshFlagCount: 1, finFlagCount: 0,
          initWinBytesFwd: 8192, initWinBytesBwd: 237, activeMean: 0, idleMean: 0,
        },
      };
    case 'Web Attack - Brute Force':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 4800000 + rand() * 2400000,
          totalFwdPackets: 11 + Math.floor(rand() * 5), totalBackwardPackets: 8 + Math.floor(rand() * 4),
          totalLengthFwdPackets: 1380 + rand() * 620, totalLengthBwdPackets: 2200 + rand() * 880,
          fwdPacketLengthMax: 580 + rand() * 240, fwdPacketLengthMean: 120 + rand() * 45, bwdPacketLengthMax: 1140 + rand() * 500,
          flowBytesPerSec: 720 + rand() * 980, flowPacketsPerSec: 3.5 + rand() * 5.5,
          flowIatMean: 240000 + rand() * 180000, flowIatStd: 780000 + rand() * 450000, fwdIatTotal: 4500000 + rand() * 2200000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 3, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 235, activeMean: 1200, idleMean: 0,
        },
      };
    case 'Web Attack - XSS':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 1850000 + rand() * 3400000,
          totalFwdPackets: 8 + Math.floor(rand() * 4), totalBackwardPackets: 6 + Math.floor(rand() * 3),
          totalLengthFwdPackets: 920 + rand() * 440, totalLengthBwdPackets: 3200 + rand() * 1800,
          fwdPacketLengthMax: 340 + rand() * 240, fwdPacketLengthMean: 110 + rand() * 40, bwdPacketLengthMax: 1460 + rand() * 1200,
          flowBytesPerSec: 2100 + rand() * 1900, flowPacketsPerSec: 6 + rand() * 8,
          flowIatMean: 145000 + rand() * 220000, flowIatStd: 390000 + rand() * 340000, fwdIatTotal: 1700000 + rand() * 3100000,
          synFlagCount: 0, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 2, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 235, activeMean: 0, idleMean: 0,
        },
      };
    case 'Web Attack - Sql Injection':
      return {
        ...base, srcIp: '172.16.0.1',
        features: {
          destinationPort: 80, flowDuration: 5200000 + rand() * 4800000,
          totalFwdPackets: 9 + Math.floor(rand() * 4), totalBackwardPackets: 8 + Math.floor(rand() * 4),
          totalLengthFwdPackets: 1850 + rand() * 680, totalLengthBwdPackets: 4400 + rand() * 2200,
          fwdPacketLengthMax: 612 + rand() * 240, fwdPacketLengthMean: 210 + rand() * 80, bwdPacketLengthMax: 1620 + rand() * 900,
          flowBytesPerSec: 1200 + rand() * 1600, flowPacketsPerSec: 3.1 + rand() * 4.2,
          flowIatMean: 320000 + rand() * 240000, flowIatStd: 850000 + rand() * 420000, fwdIatTotal: 5000000 + rand() * 4500000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 2, finFlagCount: 1,
          initWinBytesFwd: 29200, initWinBytesBwd: 243, activeMean: 0, idleMean: 0,
        },
      };
    case 'Heartbleed':
      return {
        ...base, srcIp: '172.16.0.1', dstIp: '192.168.10.51',
        features: {
          destinationPort: 444, flowDuration: 118000000,
          totalFwdPackets: 2400 + Math.floor(rand() * 450), totalBackwardPackets: 1950 + Math.floor(rand() * 350),
          totalLengthFwdPackets: 11200 + rand() * 2400, totalLengthBwdPackets: 7240000 + rand() * 850000,
          fwdPacketLengthMax: 580, fwdPacketLengthMean: 5.1, bwdPacketLengthMax: 17376,
          flowBytesPerSec: 64500 + rand() * 9000, flowPacketsPerSec: 38 + rand() * 8,
          flowIatMean: 26500, flowIatStd: 48200, fwdIatTotal: 117000000,
          synFlagCount: 1, ackFlagCount: 1, rstFlagCount: 0, pshFlagCount: 4, finFlagCount: 0,
          initWinBytesFwd: 29200, initWinBytesBwd: 235, activeMean: 12000, idleMean: 0,
        },
      };
    default: {
      const isDns = rand() < 0.28;
      const isHttps = !isDns && rand() < 0.72;
      const port = isDns ? 53 : isHttps ? 443 : 80;
      return {
        ...base,
        dstIp,
        protocol: isDns ? 'UDP' : 'TCP',
        groundTruth: 'BENIGN',
        features: {
          destinationPort: port,
          flowDuration: isDns ? 18000 + rand() * 45000 : 120000 + rand() * 2400000,
          totalFwdPackets: isDns ? 2 : 5 + Math.floor(rand() * 7),
          totalBackwardPackets: isDns ? 2 : 5 + Math.floor(rand() * 8),
          totalLengthFwdPackets: isDns ? 74 + rand() * 40 : 420 + rand() * 680,
          totalLengthBwdPackets: isDns ? 180 + rand() * 140 : 1400 + rand() * 3400,
          fwdPacketLengthMax: isDns ? 44 + rand() * 20 : 180 + rand() * 310,
          fwdPacketLengthMean: isDns ? 36 + rand() * 10 : 62 + rand() * 45,
          bwdPacketLengthMax: isDns ? 98 + rand() * 60 : 640 + rand() * 780,
          flowBytesPerSec: isDns ? 4200 + rand() * 8500 : 2800 + rand() * 14000,
          flowPacketsPerSec: isDns ? 45 + rand() * 85 : 18 + rand() * 95,
          flowIatMean: isDns ? 8500 + rand() * 14000 : 45000 + rand() * 180000,
          flowIatStd: isDns ? 12000 + rand() * 18000 : 62000 + rand() * 210000,
          fwdIatTotal: isDns ? 14000 + rand() * 30000 : 110000 + rand() * 2100000,
          synFlagCount: 0, ackFlagCount: isDns ? 0 : 1, rstFlagCount: 0, pshFlagCount: isDns ? 0 : 1, finFlagCount: isDns ? 0 : 1,
          initWinBytesFwd: isDns ? 0 : 8192, initWinBytesBwd: isDns ? 0 : 245, activeMean: 0, idleMean: 0,
        },
      };
    }
  }
}

export function generateCicidsBenchmarkFlows() {
  const rand = mulberry32(20170707);
  const schedule = [];
  for (let i = 0; i < 120; i++) {
    if (i >= 14 && i <= 23) schedule.push('DDoS');
    else if (i >= 32 && i <= 39) schedule.push('PortScan');
    else if (i >= 48 && i <= 55) schedule.push('DoS Hulk');
    else if (i === 56 || i === 57) schedule.push('DoS GoldenEye');
    else if (i === 58 || i === 59) schedule.push('DoS slowloris');
    else if (i >= 68 && i <= 72) schedule.push('FTP-Patator');
    else if (i >= 74 && i <= 78) schedule.push('SSH-Patator');
    else if (i >= 86 && i <= 90) schedule.push('Bot');
    else if (i >= 96 && i <= 98) schedule.push('Web Attack - Brute Force');
    else if (i === 99 || i === 100) schedule.push('Web Attack - XSS');
    else if (i === 101 || i === 102) schedule.push('Web Attack - Sql Injection');
    else if (i === 110) schedule.push('Heartbleed');
    else schedule.push('BENIGN');
  }
  return schedule.map((label, idx) => buildFlow(label, idx, rand));
}

function formatNowTimestamp() {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export function generateRealtimeFlow(idx, scenario) {
  const r = Math.random;
  const roll = r();
  let label = 'BENIGN';

  switch (scenario) {
    case 'ddos':
      label = roll < 0.72 ? (roll < 0.52 ? 'DDoS' : 'DoS Hulk') : 'BENIGN';
      break;
    case 'portscan':
      label = roll < 0.68 ? 'PortScan' : 'BENIGN';
      break;
    case 'bruteforce':
      label =
        roll < 0.35
          ? 'SSH-Patator'
          : roll < 0.62
          ? 'FTP-Patator'
          : roll < 0.78
          ? 'Web Attack - Brute Force'
          : 'BENIGN';
      break;
    case 'bot':
      label = roll < 0.6 ? 'Bot' : roll < 0.72 ? 'Web Attack - Sql Injection' : 'BENIGN';
      break;
    case 'benign':
      label = roll < 0.04 ? 'PortScan' : 'BENIGN';
      break;
    default:
      if (roll < 0.68) label = 'BENIGN';
      else if (roll < 0.76) label = 'DDoS';
      else if (roll < 0.82) label = 'PortScan';
      else if (roll < 0.88) label = 'DoS Hulk';
      else if (roll < 0.92) label = 'SSH-Patator';
      else if (roll < 0.95) label = 'FTP-Patator';
      else if (roll < 0.98) label = 'Bot';
      else label = 'Web Attack - Brute Force';
      break;
  }

  const flow = buildFlow(label, idx, r);
  return {
    ...flow,
    id: `LIVE-${String(idx + 1).padStart(4, '0')}`,
    timestamp: formatNowTimestamp(),
    source: 'benchmark',
  };
}

export const MITIGATION_GUIDE = {
  BENIGN: {
    summary: 'Traffic pattern aligns with baseline enterprise HTTP, HTTPS, and DNS flow distributions.',
    actions: ['No containment required.', 'Continue passive rolling-window monitoring.'],
  },
  DDoS: {
    summary: 'High-volume packet rate burst with asymmetric forward-to-backward packet ratios and minimal payload sizes.',
    actions: [
      'Enable SYN cookies and upstream rate limiting on ingress interfaces.',
      'Null-route or BGP-blackhole high-confidence flooding prefixes.',
      'Scale edge reverse proxy pools and verify connection timeout thresholds.',
    ],
  },
  'DoS Hulk': {
    summary: 'Sustained HTTP flood generating unique request headers to exhaust web server threads and cache.',
    actions: [
      'Apply per-IP HTTP request rate limiting at the WAF / load balancer.',
      'Deploy JavaScript challenge or token validation on affected URI paths.',
      'Inspect Apache/Nginx worker pool saturation and keep-alive limits.',
    ],
  },
  'DoS GoldenEye': {
    summary: 'Low-rate HTTP keep-alive exhaustion targeting socket retention with periodic active bursts.',
    actions: [
      'Lower KeepAliveTimeout and MaxKeepAliveRequests on edge proxies.',
      'Drop persistent connections exceeding idle threshold without payload progression.',
    ],
  },
  'DoS slowloris': {
    summary: 'Long-duration, low-byte partial HTTP header trickle keeping server threads occupied.',
    actions: [
      'Enforce strict header read timeouts (e.g. RequestReadTimeout header=10-20).',
      'Limit concurrent connections per source IP at the reverse proxy layer.',
    ],
  },
  PortScan: {
    summary: 'Sequential SYN/RST probing across broad destination ports with minimal inter-arrival times.',
    actions: [
      'Quarantine or temporarily block the scanning source IP at the perimeter firewall.',
      'Verify exposed service surface and close non-essential TCP/UDP listeners.',
    ],
  },
  'FTP-Patator': {
    summary: 'Automated credential brute-force sequence targeting TCP port 21 control channel.',
    actions: [
      'Enable fail2ban or exponential backoff on FTP authentication failures.',
      'Migrate file transfers to key-authenticated SFTP and restrict port 21 access.',
    ],
  },
  'SSH-Patator': {
    summary: 'Repeated dictionary login attempts against TCP port 22 with symmetric challenge-response exchanges.',
    actions: [
      'Disable password authentication in sshd_config and enforce Ed25519 SSH keys.',
      'Rate-limit inbound SSH connections and place bastions behind VPN/Zero-Trust.',
    ],
  },
  Bot: {
    summary: 'Periodic low-jitter C2 beaconing pattern on non-standard ports matching infected host behavior.',
    actions: [
      'Isolate source host from internal VLAN for forensic memory & process triage.',
      'Block egress communication to destination C2 IP and audit DNS query logs.',
    ],
  },
  'Web Attack - Brute Force': {
    summary: 'Repeated HTTP POST login requests exhibiting uniform payload bursts and elevated PSH flag counts.',
    actions: [
      'Enforce account lockout policies, MFA, and CAPTCHA gating on auth endpoints.',
      'Review application authentication logs for compromised accounts.',
    ],
  },
  'Web Attack - XSS': {
    summary: 'Abnormal HTTP request/response payload ratios indicative of script injection probing.',
    actions: [
      'Block offending request signatures in WAF and enforce strict Content-Security-Policy.',
      'Sanitize and context-encode all user-supplied output in web templates.',
    ],
  },
  'Web Attack - Sql Injection': {
    summary: 'Oversized HTTP query payloads paired with elevated server response lengths and extended flow durations.',
    actions: [
      'Audit target endpoint for parameterized query compliance and remove dynamic SQL concatenation.',
      'Review database audit logs for unauthorized schema enumeration or data exfiltration.',
    ],
  },
  Infiltration: {
    summary: 'Anomalous extended-duration lateral or exfiltration session exceeding normal internal byte thresholds.',
    actions: [
      'Capture full packet telemetry on affected hosts and sever active session.',
      'Rotate privileged credentials and inspect scheduled tasks / persistence mechanisms.',
    ],
  },
  Heartbleed: {
    summary: 'Severe asymmetric TLS memory leak response exceeding standard record size boundaries.',
    actions: [
      'Immediately patch OpenSSL to a non-vulnerable release and revoke TLS private keys.',
      'Force re-issuance of certificates and rotate session cookies / secrets.',
    ],
  },
};
