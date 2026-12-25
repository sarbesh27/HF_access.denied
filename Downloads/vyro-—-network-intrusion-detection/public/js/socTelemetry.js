// VYRO — Real-Time SOC Telemetry & Continuous Attack Simulation Engine
// Pure JavaScript, zero REST APIs, zero external network calls or fetch().

export const SOC_HUB = {
  name: 'VYRO SOC · Nepal',
  shortName: 'KTM-01',
  code: 'NP',
  location: 'Kathmandu, Nepal',
  lon: 85.32,
  lat: 27.72,
  color: '#10b981',
};

export const GEO_ORIGINS = [
  {
    code: 'RU',
    name: 'Russia',
    city: 'Moscow',
    lon: 37.62,
    lat: 55.75,
    baseCount: 4820,
    tier: 'critical',
    color: '#ef4444',
    primaryVector: 'DDoS SYN Flood',
    ipPrefix: '185.220.101.',
    asn: 'AS205100',
    labelOffset: [8, -20],
  },
  {
    code: 'CN',
    name: 'China',
    city: 'Beijing',
    lon: 116.4,
    lat: 39.9,
    baseCount: 3950,
    tier: 'critical',
    color: '#ff7849',
    primaryVector: 'SQLi / RCE Exploit',
    ipPrefix: '221.194.47.',
    asn: 'AS4134',
    labelOffset: [0, -20],
  },
  {
    code: 'US',
    name: 'United States',
    city: 'Dallas',
    lon: -96.8,
    lat: 32.78,
    baseCount: 2140,
    tier: 'guarded',
    color: '#3b82f6',
    primaryVector: 'SSH Brute Force',
    ipPrefix: '198.51.100.',
    asn: 'AS14061',
    labelOffset: [0, -20],
  },
  {
    code: 'DE',
    name: 'Germany',
    city: 'Frankfurt',
    lon: 8.68,
    lat: 50.11,
    baseCount: 1830,
    tier: 'guarded',
    color: '#facc15',
    primaryVector: 'SSH Brute Force',
    ipPrefix: '91.198.174.',
    asn: 'AS24940',
    labelOffset: [10, 22],
  },
  {
    code: 'BR',
    name: 'Brazil',
    city: 'São Paulo',
    lon: -46.63,
    lat: -23.55,
    baseCount: 1120,
    tier: 'monitored',
    color: '#84cc16',
    primaryVector: 'Port Scan',
    ipPrefix: '177.67.82.',
    asn: 'AS28573',
    labelOffset: [0, 20],
  },
  {
    code: 'GB',
    name: 'United Kingdom',
    city: 'London',
    lon: -0.12,
    lat: 51.5,
    baseCount: 950,
    tier: 'monitored',
    color: '#818cf8',
    primaryVector: 'SQLi / RCE Exploit',
    ipPrefix: '51.140.92.',
    asn: 'AS8075',
    labelOffset: [-34, -22],
  },
  {
    code: 'IR',
    name: 'Iran',
    city: 'Tehran',
    lon: 51.39,
    lat: 35.69,
    baseCount: 610,
    tier: 'critical',
    color: '#ec4899',
    primaryVector: 'C2 Beacon',
    ipPrefix: '5.188.206.',
    asn: 'AS44244',
    labelOffset: [-34, 16],
  },
  {
    code: 'IN',
    name: 'India',
    city: 'Mumbai',
    lon: 72.88,
    lat: 19.08,
    baseCount: 390,
    tier: 'monitored',
    color: '#06b6d4',
    primaryVector: 'Port Scan',
    ipPrefix: '103.21.124.',
    asn: 'AS55836',
    labelOffset: [-38, 22],
  },
  {
    code: 'SG',
    name: 'Singapore',
    city: 'Singapore',
    lon: 103.82,
    lat: 1.35,
    baseCount: 270,
    tier: 'monitored',
    color: '#2dd4bf',
    primaryVector: 'C2 Beacon',
    ipPrefix: '128.199.104.',
    asn: 'AS14061',
    labelOffset: [16, 20],
  },
  {
    code: 'KP',
    name: 'North Korea',
    city: 'Pyongyang',
    lon: 125.75,
    lat: 39.03,
    baseCount: 195,
    tier: 'critical',
    color: '#e879f9',
    primaryVector: 'C2 Beacon',
    ipPrefix: '175.45.176.',
    asn: 'AS131279',
    labelOffset: [46, -2],
  },
  {
    code: 'BY',
    name: 'Belarus',
    city: 'Minsk',
    lon: 27.56,
    lat: 53.9,
    baseCount: 140,
    tier: 'guarded',
    color: '#fb7185',
    primaryVector: 'DDoS SYN Flood',
    ipPrefix: '178.124.160.',
    asn: 'AS6697',
    labelOffset: [-48, -2],
  },
  {
    code: 'NL',
    name: 'Netherlands',
    city: 'Amsterdam',
    lon: 4.9,
    lat: 52.37,
    baseCount: 320,
    tier: 'monitored',
    color: '#c084fc',
    primaryVector: 'SQLi / RCE Exploit',
    ipPrefix: '193.148.18.',
    asn: 'AS49981',
    labelOffset: [-46, 18],
  },
];

export const VECTOR_META = [
  { key: 'DDoS SYN Flood', color: '#ef4444', mitre: 'T1498', basePct: 34, proto: 'TCP', engine: 'NGFW-EDGE-01', ruleId: 'NGFW-104' },
  { key: 'SQLi / RCE Exploit', color: '#f59e0b', mitre: 'T1190', basePct: 26, proto: 'HTTPS', engine: 'DPI / WAF', ruleId: 'WAF-208' },
  { key: 'SSH Brute Force', color: '#38bdf8', mitre: 'T1110', basePct: 22, proto: 'SSH', engine: 'IDS / IPS', ruleId: 'IPS-3011' },
  { key: 'C2 Beacon', color: '#a855f7', mitre: 'T1071', basePct: 11, proto: 'TLS', engine: 'EDR-CROWD', ruleId: 'EDR-774' },
  { key: 'Port Scan', color: '#10b981', mitre: 'T1595', basePct: 7, proto: 'TCP', engine: 'NGFW-EDGE-02', ruleId: 'IDS-1092' },
];

const INTERNAL_TARGETS = [
  { ip: '10.24.0.12', port: '443', host: 'Edge GW-01' },
  { ip: '10.24.2.19', port: '443', host: 'api.vyro.internal' },
  { ip: '10.10.5.3', port: '22', host: 'bastion-03' },
  { ip: '10.14.88.105', port: '8443', host: 'WKSTN-FIN-09' },
  { ip: '10.24.0.0/24', port: '*', host: 'DMZ Subnet /24' },
  { ip: '10.10.1.40', port: '443', host: 'auth-gw-02' },
];

function randInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randFloat(min, max) {
  return min + Math.random() * (max - min);
}

function pick(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

function utcTimeStr(date = new Date()) {
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

function shortClockStr(date = new Date()) {
  return date.toISOString().slice(11, 16);
}

function formatRelAge(tsMs, nowMs = Date.now()) {
  const sec = Math.max(1, Math.floor((nowMs - tsMs) / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  return `${Math.floor(min / 60)}h ago`;
}

export { formatRelAge };

export function createSocTelemetryState() {
  const now = Date.now();
  const origins = GEO_ORIGINS.map((o) => ({
    ...o,
    count: o.baseCount,
    blockedCount: Math.floor(o.baseCount * (o.tier === 'critical' ? 0.96 : o.tier === 'guarded' ? 0.89 : 0.78)),
    lastSeenMs: now - randInt(2, 40) * 1000,
    lastIp: `${o.ipPrefix}${randInt(12, 240)}`,
    lastVector: o.primaryVector,
    geoBlocked: ['RU', 'KP', 'IR', 'BY'].includes(o.code),
  }));

  // Seed initial bandwidth series (18 samples)
  const bandwidth = [];
  for (let i = 17; i >= 0; i--) {
    const t = new Date(now - i * 45000);
    const wave = Math.sin((17 - i) * 0.45);
    const inbound = Number((33 + wave * 6.5 + randFloat(0, 6.2)).toFixed(1));
    const outbound = Number((16 + wave * 2.5 + randFloat(0, 4.1)).toFixed(1));
    const dropped = Number((5.2 + Math.max(0, wave) * 6.8 + randFloat(0, 3.8)).toFixed(1));
    bandwidth.push({
      label: shortClockStr(t),
      inbound,
      outbound,
      dropped,
    });
  }

  // Seed sparklines (20 points each)
  const sparkBlocked = [18, 22, 19, 25, 29, 24, 31, 34, 28, 36, 33, 41, 39, 44, 42, 46, 48, 45, 52, 54];
  const sparkAlerts = [4, 5, 4, 6, 8, 7, 5, 6, 9, 8, 7, 6, 8, 7, 9, 6, 7, 8, 7, 7];
  const sparkThroughput = [32, 34, 31, 36, 38, 35, 40, 39, 42, 44, 41, 39, 43, 45, 41, 44, 42, 43, 42, 42.8];
  const sparkDropRate = [8.2, 9.5, 11.2, 10.4, 13.8, 12.1, 14.2, 11.8, 10.9, 13.2, 12.5, 14.8, 13.1, 11.9, 12.6, 13.4, 12.2, 12.9, 12.3, 12.6];
  const sparkEps = [31, 33, 32, 34, 36, 35, 34, 37, 36, 38, 37, 39, 38, 37, 39, 38.2, 38.6, 38.1, 38.8, 38.4];

  const ngfwRules = [
    {
      id: 'FW-101',
      name: 'Geo-Block High-Risk (RU, KP, IR, BY)',
      hitsPerMin: 48910,
      action: 'DENY',
      enabled: true,
      isGeoBlock: true,
    },
    {
      id: 'FW-104',
      name: 'SYN Flood Rate-Limit (>5,000 pps/IP)',
      hitsPerMin: 112400,
      action: 'THROTTLE',
      enabled: true,
    },
    {
      id: 'FW-112',
      name: 'DPI SQLi / RCE / XSS Signature Filter',
      hitsPerMin: 19380,
      action: 'DROP',
      enabled: true,
    },
    {
      id: 'FW-118',
      name: 'Tor Exit Nodes & Known C2 IOC Feed',
      hitsPerMin: 6245,
      action: 'DENY',
      enabled: true,
    },
    {
      id: 'FW-125',
      name: 'Corp WireGuard VPN & Admin Bastion',
      hitsPerMin: 84120,
      action: 'ALLOW',
      enabled: true,
    },
  ];

  // Seed initial rich alert cards matching screenshot aesthetic
  const alerts = [
    {
      id: 'ALT-9841',
      title: 'Volumetric SYN Flood Detected (Edge GW-01)',
      severity: 'CRITICAL',
      mitre: 'T1498',
      srcIp: '185.220.101.44',
      geo: 'RU',
      target: '10.24.0.12:443',
      createdAt: now - 12 * 1000,
      detail: 'Rate: 142K pps',
      status: 'RATE-LIMITED',
      actionLabel: 'Block /24',
      acked: false,
      mitigated: true,
      vector: 'DDoS SYN Flood',
    },
    {
      id: 'ALT-9840',
      title: 'SQL Injection Payload Blocked via WAF/DPI',
      severity: 'CRITICAL',
      mitre: 'T1190',
      srcIp: '221.194.47.209',
      geo: 'CN',
      target: 'api.vyro.internal',
      createdAt: now - 48 * 1000,
      detail: 'CVE-2026-1842',
      status: 'DROPPED',
      actionLabel: 'Ban ASN',
      acked: false,
      mitigated: true,
      vector: 'SQLi / RCE Exploit',
    },
    {
      id: 'ALT-9839',
      title: 'Distributed SSH Brute-Force Credential Spray',
      severity: 'HIGH',
      mitre: 'T1110',
      srcIp: '91.198.174.192',
      geo: 'DE',
      target: 'bastion-03:22',
      createdAt: now - 120 * 1000,
      detail: '1,830 Attempts',
      status: 'QUARANTINED',
      actionLabel: 'Isolate',
      acked: false,
      mitigated: true,
      vector: 'SSH Brute Force',
    },
    {
      id: 'ALT-9838',
      title: 'Outbound C2 Beacon Signature Match (Cobalt)',
      severity: 'CRITICAL',
      mitre: 'T1071',
      srcIp: '10.14.88.105',
      geo: 'IR',
      target: '5.188.206.14:8443',
      createdAt: now - 240 * 1000,
      detail: 'Host: WKSTN-FIN-09',
      status: 'ISOLATED',
      actionLabel: 'Forensics',
      acked: false,
      mitigated: true,
      vector: 'C2 Beacon',
    },
    {
      id: 'ALT-9837',
      title: 'Suspicious TLS Fingerprinting & Port Sweep',
      severity: 'MEDIUM',
      mitre: 'T1595',
      srcIp: '177.67.82.114',
      geo: 'BR',
      target: 'DMZ Subnet /24',
      createdAt: now - 360 * 1000,
      detail: '1,129 Probes',
      status: 'MONITORED',
      actionLabel: 'Log Rule',
      acked: false,
      mitigated: false,
      vector: 'Port Scan',
    },
  ];

  // Seed initial SIEM event log rows
  const siemLogs = [
    {
      id: 'EV-9006',
      timestamp: utcTimeStr(new Date(now - 2000)),
      severity: 'CRITICAL',
      category: 'NGFW DROP',
      srcIp: '185.220.101.44',
      geo: 'RU',
      dst: '10.24.0.12 : 443',
      proto: 'TCP',
      description: 'NGFW-104: Volumetric SYN flood threshold exceeded (142,000 pps from botnet cluster)',
      engine: 'NGFW-EDGE-01',
      action: 'DROPPED',
    },
    {
      id: 'EV-9005',
      timestamp: utcTimeStr(new Date(now - 4000)),
      severity: 'CRITICAL',
      category: 'NGFW DROP',
      srcIp: '221.194.47.209',
      geo: 'CN',
      dst: '10.24.2.19 : 443',
      proto: 'HTTPS',
      description: 'WAF-208: UNION SELECT SQL injection payload neutralized on /auth/token',
      engine: 'DPI / WAF',
      action: 'BLOCKED',
    },
    {
      id: 'EV-9004',
      timestamp: utcTimeStr(new Date(now - 6000)),
      severity: 'HIGH',
      category: 'AUTH',
      srcIp: '91.198.174.192',
      geo: 'DE',
      dst: '10.10.5.3 : 22',
      proto: 'SSH',
      description: 'IPS-3011: Repeated failed root authentication attempts (49/min) — auto-jail triggered',
      engine: 'IDS / IPS',
      action: 'QUARANTINED',
    },
    {
      id: 'EV-9003',
      timestamp: utcTimeStr(new Date(now - 8000)),
      severity: 'CRITICAL',
      category: 'IDS ALERT',
      srcIp: '10.14.88.105',
      geo: 'IR',
      dst: '5.188.206.14 : 8443',
      proto: 'TLS',
      description: 'EDR-774: Suspicious outbound C2 beacon matched ThreatFeed #IOC-44912 (IR origin)',
      engine: 'EDR-CROWD',
      action: 'ISOLATED',
    },
    {
      id: 'EV-9002',
      timestamp: utcTimeStr(new Date(now - 11000)),
      severity: 'MEDIUM',
      category: 'IDS ALERT',
      srcIp: '177.67.82.114',
      geo: 'BR',
      dst: '10.24.0.0/24 : *',
      proto: 'TCP',
      description: 'IDS-1092: Horizontal stealth SYN port sweep detected across DMZ web tier',
      engine: 'NGFW-EDGE-02',
      action: 'RATE-LIMITED',
    },
    {
      id: 'EV-9001',
      timestamp: utcTimeStr(new Date(now - 14000)),
      severity: 'INFO',
      category: 'AUTH',
      srcIp: '192.168.40.18',
      geo: 'VPN',
      dst: '10.10.1.40 : 443',
      proto: 'TLS',
      description: 'FW-125: Zero-Trust WireGuard admin tunnel verified with hardware MFA (FIDO2)',
      engine: 'IAM / NGFW',
      action: 'ALLOWED',
    },
  ];

  return {
    streamActive: true,
    autoMitigate: true,
    alertSeq: 9842,
    eventSeq: 9007,
    threatsBlocked24h: 14892,
    blockedDeltaPct: 18.4,
    activeCriticalAlerts: 7,
    triagingCount: 4,
    ngfwThroughputGbps: 42.8,
    capacityPct: 68,
    ppsMpps: 1.24,
    dpiDropRatePct: 12.6,
    droppedPktsPerMinK: 186.4,
    siemEps: 38.4,
    pipelineHealth: 99.98,
    securityPosture: 94.2,
    mttrSec: 252, // 4m 12s
    mttdSec: 18,
    slaCompliance: 99.94,
    assetsProtected: 4280,
    iocFeedsSyncedM: 1.84,
    autoBlockedPct: 91.4,
    quarantinedPct: 6.2,
    escalatedPct: 2.4,
    sessionsK: 412.8,
    cpuPct: 44,
    memPct: 58,
    triangulationSyncMs: 14,
    protoShares: [
      { label: 'TLS/HTTPS', pct: 58, color: '#38bdf8' },
      { label: 'DNS', pct: 16, color: '#34d399' },
      { label: 'SSH', pct: 11, color: '#f59e0b' },
      { label: 'ICMP', pct: 8, color: '#ef4444' },
      { label: 'Other', pct: 7, color: '#64748b' },
    ],
    vectorCounts: {
      'DDoS SYN Flood': 5063,
      'SQLi / RCE Exploit': 3872,
      'SSH Brute Force': 3276,
      'C2 Beacon': 1638,
      'Port Scan': 1043,
    },
    origins,
    activeArcs: [
      { id: 'arc-1', code: 'RU', vector: 'DDoS SYN Flood', sev: 'CRITICAL', createdAt: now - 300 },
      { id: 'arc-2', code: 'CN', vector: 'SQLi / RCE Exploit', sev: 'CRITICAL', createdAt: now - 600 },
      { id: 'arc-3', code: 'DE', vector: 'SSH Brute Force', sev: 'HIGH', createdAt: now - 900 },
      { id: 'arc-4', code: 'IR', vector: 'C2 Beacon', sev: 'CRITICAL', createdAt: now - 1100 },
      { id: 'arc-5', code: 'BR', vector: 'Port Scan', sev: 'MEDIUM', createdAt: now - 1300 },
      { id: 'arc-6', code: 'GB', vector: 'SQLi / RCE Exploit', sev: 'MEDIUM', createdAt: now - 1500 },
    ],
    sparkBlocked,
    sparkAlerts,
    sparkThroughput,
    sparkDropRate,
    sparkEps,
    bandwidth,
    ngfwRules,
    alerts,
    siemLogs,
    blockedIps: [],
    selectedGeoCode: null,
  };
}

/**
 * Generates one real-time simulated attack event and updates every live metric,
 * country origin count, animated geo arc, NGFW rule counter, bandwidth point,
 * alert card, and SIEM stream row continuously.
 */
export function simulateSocTick(soc, scenario = 'mixed', burst = false) {
  const now = Date.now();
  const dateObj = new Date(now);

  // Pick origin weighted toward higher-threat nations or selected scenario
  let origin;
  if (scenario === 'ddos') {
    origin = pick(soc.origins.filter((o) => ['RU', 'CN', 'BY', 'US'].includes(o.code))) || pick(soc.origins);
  } else if (scenario === 'portscan') {
    origin = pick(soc.origins.filter((o) => ['BR', 'IN', 'NL', 'GB'].includes(o.code))) || pick(soc.origins);
  } else if (scenario === 'bruteforce') {
    origin = pick(soc.origins.filter((o) => ['DE', 'US', 'CN', 'RU'].includes(o.code))) || pick(soc.origins);
  } else if (scenario === 'bot') {
    origin = pick(soc.origins.filter((o) => ['IR', 'KP', 'SG', 'RU'].includes(o.code))) || pick(soc.origins);
  } else {
    // Weighted pick matching realistic enterprise telemetry
    const weights = soc.origins.map((o) => Math.max(8, Math.sqrt(o.count)));
    const totalW = weights.reduce((a, b) => a + b, 0);
    let r = Math.random() * totalW;
    origin = soc.origins[0];
    for (let i = 0; i < soc.origins.length; i++) {
      r -= weights[i];
      if (r <= 0) {
        origin = soc.origins[i];
        break;
      }
    }
  }

  // Pick vector based on scenario
  let vectorObj;
  if (scenario === 'ddos') vectorObj = VECTOR_META[0];
  else if (scenario === 'portscan') vectorObj = VECTOR_META[4];
  else if (scenario === 'bruteforce') vectorObj = VECTOR_META[2];
  else if (scenario === 'bot') vectorObj = VECTOR_META[3];
  else if (scenario === 'benign' && Math.random() < 0.7) vectorObj = null;
  else {
    vectorObj = VECTOR_META.find((v) => v.key === origin.primaryVector) || pick(VECTOR_META);
    if (Math.random() < 0.35) vectorObj = pick(VECTOR_META);
  }

  const isBenign = !vectorObj;
  const target = pick(INTERNAL_TARGETS);
  const srcIp = isBenign ? `192.168.${randInt(10, 80)}.${randInt(5, 220)}` : `${origin.ipPrefix}${randInt(4, 250)}`;
  const geoBlockedActive =
    origin.geoBlocked && soc.ngfwRules.some((r) => r.isGeoBlock && r.enabled);

  // Increment counters
  const hitBatch = burst ? randInt(12, 34) : randInt(2, 11);
  if (!isBenign) {
    origin.count += hitBatch;
    origin.lastSeenMs = now;
    origin.lastIp = srcIp;
    origin.lastVector = vectorObj.key;
    soc.vectorCounts[vectorObj.key] = (soc.vectorCounts[vectorObj.key] || 0) + hitBatch;

    const ruleMatched = soc.ngfwRules.find((r) => {
      if (geoBlockedActive && r.isGeoBlock) return true;
      if (vectorObj.key === 'DDoS SYN Flood' && r.id === 'FW-104') return true;
      if (vectorObj.key === 'SQLi / RCE Exploit' && r.id === 'FW-112') return true;
      if (vectorObj.key === 'C2 Beacon' && r.id === 'FW-118') return true;
      return false;
    });

    const isMitigated = soc.autoMitigate || geoBlockedActive || Boolean(ruleMatched && ruleMatched.enabled);
    if (isMitigated) {
      origin.blockedCount += hitBatch;
      soc.threatsBlocked24h += hitBatch;
    }

    // Increment NGFW rule counters live
    soc.ngfwRules.forEach((r) => {
      if (!r.enabled) return;
      if (r.isGeoBlock && origin.geoBlocked) r.hitsPerMin += randInt(18, 65);
      else if (r.id === 'FW-104' && vectorObj.key === 'DDoS SYN Flood') r.hitsPerMin += randInt(35, 110);
      else if (r.id === 'FW-112' && vectorObj.key === 'SQLi / RCE Exploit') r.hitsPerMin += randInt(10, 42);
      else if (r.id === 'FW-118' && vectorObj.key === 'C2 Beacon') r.hitsPerMin += randInt(6, 28);
      else if (r.id === 'FW-125') r.hitsPerMin += randInt(4, 18);
    });

    // Determine severity & action
    let severity = 'MEDIUM';
    if (vectorObj.key === 'DDoS SYN Flood' || vectorObj.key === 'SQLi / RCE Exploit' || vectorObj.key === 'C2 Beacon') {
      severity = Math.random() < 0.72 || burst ? 'CRITICAL' : 'HIGH';
    } else if (vectorObj.key === 'SSH Brute Force') {
      severity = Math.random() < 0.35 ? 'CRITICAL' : 'HIGH';
    } else {
      severity = Math.random() < 0.25 ? 'HIGH' : 'MEDIUM';
    }

    let action = 'MONITORED';
    let category = 'IDS ALERT';
    if (geoBlockedActive) {
      action = 'DROPPED';
      category = 'NGFW DROP';
    } else if (isMitigated) {
      if (vectorObj.key === 'DDoS SYN Flood') {
        action = 'RATE-LIMITED';
        category = 'NGFW DROP';
      } else if (vectorObj.key === 'SQLi / RCE Exploit') {
        action = 'BLOCKED';
        category = 'NGFW DROP';
      } else if (vectorObj.key === 'SSH Brute Force') {
        action = 'QUARANTINED';
        category = 'AUTH';
      } else if (vectorObj.key === 'C2 Beacon') {
        action = 'ISOLATED';
        category = 'IDS ALERT';
      } else {
        action = 'RATE-LIMITED';
        category = 'IDS ALERT';
      }
    }

    // Add animated arc on the real world map
    const arcId = `arc-${now}-${Math.random().toString(36).slice(2, 6)}`;
    soc.activeArcs.unshift({
      id: arcId,
      code: origin.code,
      vector: vectorObj.key,
      sev: severity,
      srcIp,
      createdAt: now,
    });
    if (soc.activeArcs.length > 10) soc.activeArcs.length = 10;

    // Build signature description
    const descriptions = {
      'DDoS SYN Flood': `${vectorObj.ruleId}: Volumetric SYN flood (${randInt(38, 195)}K pps) from ${origin.asn} targeting ${target.host}`,
      'SQLi / RCE Exploit': `${vectorObj.ruleId}: SQLi/RCE payload neutralized (CVE-2026-${randInt(1100, 2999)}) on ${target.host}`,
      'SSH Brute Force': `${vectorObj.ruleId}: Repeated SSH auth spray (${randInt(28, 95)}/min) against ${target.host}`,
      'C2 Beacon': `${vectorObj.ruleId}: Outbound C2 beacon matched ThreatFeed #IOC-${randInt(41000, 49999)} (${origin.code})`,
      'Port Scan': `${vectorObj.ruleId}: Stealth horizontal SYN sweep across ${target.host} (${randInt(180, 1400)} probes)`,
    };

    // Push SIEM log row
    soc.siemLogs.unshift({
      id: `EV-${soc.eventSeq++}`,
      timestamp: utcTimeStr(dateObj),
      severity,
      category,
      srcIp,
      geo: origin.code,
      dst: `${target.ip} : ${target.port}`,
      proto: vectorObj.proto,
      description: descriptions[vectorObj.key],
      engine: vectorObj.engine,
      action,
    });
    if (soc.siemLogs.length > 55) soc.siemLogs.length = 55;

    // Emit Incident Response Alert card on Critical / High events
    if (severity === 'CRITICAL' || severity === 'HIGH') {
      const titles = {
        'DDoS SYN Flood': `Volumetric SYN Flood Detected (${target.host})`,
        'SQLi / RCE Exploit': `SQL Injection Payload Blocked via WAF/DPI`,
        'SSH Brute Force': `Distributed SSH Brute-Force Credential Spray`,
        'C2 Beacon': `Outbound C2 Beacon Signature Match (${origin.code})`,
        'Port Scan': `Suspicious TLS Fingerprinting & Port Sweep`,
      };
      const details = {
        'DDoS SYN Flood': `Rate: ${randInt(45, 190)}K pps`,
        'SQLi / RCE Exploit': `CVE-2026-${randInt(1100, 2999)}`,
        'SSH Brute Force': `${randInt(420, 2600).toLocaleString()} Attempts`,
        'C2 Beacon': `ASN: ${origin.asn}`,
        'Port Scan': `${randInt(310, 1650).toLocaleString()} Probes`,
      };
      const btnLabels = {
        'DDoS SYN Flood': 'Block /24',
        'SQLi / RCE Exploit': 'Ban ASN',
        'SSH Brute Force': 'Isolate',
        'C2 Beacon': 'Forensics',
        'Port Scan': 'Log Rule',
      };
      soc.alerts.unshift({
        id: `ALT-${soc.alertSeq++}`,
        title: titles[vectorObj.key],
        severity,
        mitre: vectorObj.mitre,
        srcIp,
        geo: origin.code,
        target: `${target.ip}:${target.port}`,
        createdAt: now,
        detail: details[vectorObj.key],
        status: action,
        actionLabel: btnLabels[vectorObj.key],
        acked: false,
        mitigated: isMitigated,
        vector: vectorObj.key,
      });
      if (soc.alerts.length > 24) soc.alerts.length = 24;
    }
  } else {
    soc.siemLogs.unshift({
      id: `EV-${soc.eventSeq++}`,
      timestamp: utcTimeStr(dateObj),
      severity: 'INFO',
      category: 'AUTH',
      srcIp,
      geo: 'VPN',
      dst: `10.10.1.40 : 443`,
      proto: 'TLS',
      description: 'FW-125: Zero-Trust WireGuard admin tunnel verified with hardware MFA (FIDO2)',
      engine: 'IAM / NGFW',
      action: 'ALLOWED',
    });
    if (soc.siemLogs.length > 55) soc.siemLogs.length = 55;
  }

  // Jitter realistic live telemetry KPIs
  const spike = !isBenign && (vectorObj.key === 'DDoS SYN Flood' || burst) ? randFloat(2.5, 9.5) : randFloat(-1.8, 2.2);
  soc.ngfwThroughputGbps = Number(Math.max(24.0, Math.min(68.0, soc.ngfwThroughputGbps + spike * 0.55)).toFixed(1));
  soc.capacityPct = Math.round(Math.min(96, Math.max(38, (soc.ngfwThroughputGbps / 62.5) * 100)));
  soc.ppsMpps = Number((soc.ngfwThroughputGbps * 0.029).toFixed(2));
  soc.dpiDropRatePct = Number(
    Math.max(5.5, Math.min(28.0, soc.dpiDropRatePct + (isBenign ? -0.4 : randFloat(-0.3, 0.9)))).toFixed(1)
  );
  soc.droppedPktsPerMinK = Number((soc.ppsMpps * soc.dpiDropRatePct * 12.1).toFixed(1));
  soc.siemEps = Number(Math.max(28.0, Math.min(54.0, soc.siemEps + randFloat(-1.2, 1.5))).toFixed(1));
  soc.blockedDeltaPct = Number(Math.max(4.0, Math.min(34.0, soc.blockedDeltaPct + randFloat(-0.2, 0.35))).toFixed(1));
  soc.triangulationSyncMs = randInt(9, 21);
  soc.sessionsK = Number(Math.max(320, Math.min(780, soc.sessionsK + randFloat(-6, 9))).toFixed(1));
  soc.cpuPct = Math.round(Math.max(28, Math.min(82, soc.cpuPct + randFloat(-3, 4))));
  soc.memPct = Math.round(Math.max(46, Math.min(86, soc.memPct + randFloat(-1.5, 2))));

  const unackedCritical = soc.alerts.filter((a) => !a.acked && a.severity === 'CRITICAL').length;
  soc.activeCriticalAlerts = Math.max(0, unackedCritical);
  soc.triagingCount = soc.alerts.filter((a) => !a.acked && a.severity === 'HIGH').length;
  const penalty = Math.min(22, soc.activeCriticalAlerts * 0.45 + (soc.autoMitigate ? 0 : 8));
  soc.securityPosture = Number(Math.max(68, Math.min(98.5, 97.6 - penalty + randFloat(-0.15, 0.15))).toFixed(1));

  // Push sparklines
  const pushCap = (arr, v, cap = 20) => {
    arr.push(v);
    if (arr.length > cap) arr.shift();
  };
  pushCap(soc.sparkBlocked, soc.threatsBlocked24h % 100 + hitBatch);
  pushCap(soc.sparkAlerts, Math.max(1, soc.activeCriticalAlerts));
  pushCap(soc.sparkThroughput, soc.ngfwThroughputGbps);
  pushCap(soc.sparkDropRate, soc.dpiDropRatePct);
  pushCap(soc.sparkEps, soc.siemEps);

  // Push bandwidth chart point
  const inbound = Number(Math.max(18, soc.ngfwThroughputGbps - randFloat(0.2, 3.8)).toFixed(1));
  const outbound = Number(Math.max(10, inbound * randFloat(0.42, 0.56)).toFixed(1));
  const dropped = Number(
    Math.max(2.1, (soc.ngfwThroughputGbps * soc.dpiDropRatePct) / 100 + (burst ? randFloat(5, 11) : randFloat(1, 5))).toFixed(1)
  );
  pushCap(
    soc.bandwidth,
    { label: shortClockStr(dateObj), inbound, outbound, dropped },
    18
  );

  // Slightly update report percentages
  if (soc.autoMitigate) {
    soc.autoBlockedPct = Number(Math.min(94.2, Math.max(88.5, soc.autoBlockedPct + randFloat(-0.1, 0.12))).toFixed(1));
  } else {
    soc.autoBlockedPct = Number(Math.max(62.0, soc.autoBlockedPct - randFloat(0.3, 0.8)).toFixed(1));
  }
  soc.quarantinedPct = Number(Math.min(24.0, Math.max(3.8, (100 - soc.autoBlockedPct) * 0.72)).toFixed(1));
  soc.escalatedPct = Number(Math.max(1.2, 100 - soc.autoBlockedPct - soc.quarantinedPct).toFixed(1));

  return { origin, vectorObj, srcIp, isBenign, burst };
}

export function getDefconStatus(soc) {
  if (soc.activeCriticalAlerts >= 10 || soc.securityPosture < 82) {
    return { level: 'DEFCON 2 · CRITICAL', cls: 'defcon-critical' };
  }
  if (soc.activeCriticalAlerts >= 4 || soc.securityPosture < 92) {
    return { level: 'DEFCON 3 · ELEVATED', cls: 'defcon-elevated' };
  }
  if (soc.activeCriticalAlerts >= 1) {
    return { level: 'DEFCON 4 · GUARDED', cls: 'defcon-guarded' };
  }
  return { level: 'DEFCON 5 · NOMINAL', cls: 'defcon-nominal' };
}

export function getVectorPercentages(soc) {
  const total = Math.max(1, Object.values(soc.vectorCounts).reduce((a, b) => a + b, 0));
  return VECTOR_META.map((v) => ({
    ...v,
    count: soc.vectorCounts[v.key] || 0,
    pct: Math.round(((soc.vectorCounts[v.key] || 0) / total) * 100),
  }));
}
