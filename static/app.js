let autoRotate = true;
let simulateAttack = false;
let demoMode = false;
let homeNode = { lat: 20.0, lon: 0.0, city: 'Demo Node', country: 'Synthetic' };

const ALERT_THRESHOLD = 60;
let visibleDemo = false;
let visibleConns = []; // last rendered rows, for SOC export/handoff
const layers = { threats: true, legit: true, countries: false };
const history = [];           // timeline snapshots {t, data}
const MAX_HISTORY = 80;
let replayIndex = -1;         // -1 = live
let replayTimer = null;
let lastData = null;
const prevScores = new Map(); // smart-alert crossing detection

// Client mirror of risk.py so the static demo explains scores too.
function scoreConnection(c) {
  if (Number.isFinite(c.score) && Array.isArray(c.risk_factors)) {
    const valid = c.risk_factors.filter(f => typeof f?.label === 'string' &&
      Number.isInteger(f.points) && f.points >= 0 && f.points <= 100);
    return { ...c, score: Math.trunc(safeScore(c.score)), risk_factors: valid };
  }
  const SUSPICIOUS = [22, 23, 3389, 4444, 5555, 6667, 8080, 9001];
  const STANDARD = [53, 80, 123, 443, 993, 995, 587, 465];
  const factors = [{ label: 'Baseline', points: 5, detail: 'Any outbound connection starts at 5.' }];
  if (String(c.reason || '').includes('CTI Blocklist'))
    factors.push({ label: 'IP on the threat intelligence blocklist', points: 55, detail: 'Known C2/botnet blocklist.' });
  if (SUSPICIOUS.includes(c.port))
    factors.push({ label: 'High-risk port', points: 50, detail: `Port ${c.port}: remote access / C2.` });
  else if (STANDARD.includes(c.port))
    factors.push({ label: 'Standard port', points: 0, detail: `Port ${c.port} is a normal service port.` });
  else if (c.port)
    factors.push({ label: 'Non-standard port', points: 25, detail: `Port ${c.port} is not a common service port.` });
  if (c.status === 'SYN_SENT')
    factors.push({ label: 'Repeated connection attempts', points: 15, detail: 'Stuck in SYN_SENT.' });
  if (/unknown|bulletproof|botnet/i.test(c.org || ''))
    factors.push({ label: 'Untrusted provider', points: 10, detail: 'Poor-reputation hosting.' });
  const score = Math.max(0, Math.min(100, factors.reduce((a, f) => a + f.points, 0)));
  return { ...c, score, risk_factors: factors,
           risk: score >= ALERT_THRESHOLD ? 'HIGH' : (score >= 25 ? 'MEDIUM' : 'LOW') };
}

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function safeRisk(risk) {
  return (risk === 'HIGH' || risk === 'MEDIUM' || risk === 'LOW') ? risk : 'LOW';
}

function safeScore(score) {
  return Math.max(0, Math.min(100, Number(score) || 0));
}

function displayReason(reason) {
  return String(reason ?? '').replace('CTI Blocklist Match (C2/Botnet)', 'IP on the threat intelligence blocklist (C2/botnet)');
}

function buildArcLabel(d) {
  const accent = d.risk === 'HIGH' ? '#ff3b5c' : '#00f0ff';
  const box = document.createElement('div');
  box.style.cssText = `background:rgba(8,13,24,0.92);border:1px solid ${accent};padding:8px 10px;border-radius:6px;font-family:Consolas,monospace;font-size:12px;color:#f8fafc;`;
  const title = document.createElement('strong');
  title.style.color = accent;
  title.textContent = String(d.process ?? '');
  box.appendChild(title);
  box.appendChild(document.createElement('br'));
  box.appendChild(document.createTextNode(`IP: ${d.ip ?? ''}:${d.port ?? ''}`));
  box.appendChild(document.createElement('br'));
  box.appendChild(document.createTextNode(`Location: ${d.city ?? ''}, ${d.country ?? ''}`));
  box.appendChild(document.createElement('br'));
  box.appendChild(document.createTextNode(`Intel: ${displayReason(d.reason)}`));
  box.appendChild(document.createElement('br'));
  box.appendChild(document.createTextNode('Risk score: '));
  const scoreEl = document.createElement('strong');
  scoreEl.textContent = `${d.score ?? '?'}/100`;
  box.appendChild(scoreEl);
  box.appendChild(document.createTextNode(` — ${d.why || ''}`));
  return box;
}

function buildPointLabel(d) {
  const wrap = document.createElement('span');
  const bold = document.createElement('b');
  if (d.isHome) {
    bold.textContent = `${demoMode ? 'DEMO NODE' : 'HOST NODE'}: ${homeNode.city}, ${homeNode.country}`;
    wrap.appendChild(bold);
  } else if (d.isCountry) {
    bold.textContent = String(d.country ?? '');
    wrap.appendChild(bold);
    wrap.appendChild(document.createTextNode(`: ${d.count} connection(s), ${d.high} high-risk`));
  } else {
    bold.textContent = `${d.city ?? ''}, ${d.country ?? ''}`;
    wrap.appendChild(bold);
    wrap.appendChild(document.createTextNode(` (${d.ip ?? ''})`));
  }
  return wrap;
}

function setTimelineStatus(dotClass, dotText, message) {
  const label = document.getElementById('timelineLabel');
  const dot = document.createElement('span');
  dot.className = dotClass;
  dot.textContent = dotText;
  label.replaceChildren(dot, document.createTextNode(message));
}

// Client-side synthetic fallback: used on static hosting (no /api), so the
// public demo works with zero backend. Mirrors demo_data.py; all IPs are
// RFC 5737 documentation addresses and containment is disabled.
const DEMO_CONNECTIONS = [
  { pid: 0, ip: "203.0.113.42", port: 4444, process: "demo-tor-probe", country: "Germany", city: "Frankfurt", org: "Demo Tor Relay (synthetic)", lat: 50.1109, lon: 8.6821, risk: "HIGH", reason: "Simulated CTI Blocklist Match (C2/Botnet)" },
  { pid: 0, ip: "198.51.100.172", port: 3389, process: "demo-rdp-bruteforce", country: "Russia", city: "Moscow", org: "Demo Unknown Host (synthetic)", lat: 55.7558, lon: 37.6173, risk: "HIGH", reason: "High-Risk Port (3389)" },
  { pid: 0, ip: "192.0.2.99", port: 22, process: "demo-ssh-scanner", country: "Netherlands", city: "Amsterdam", org: "Demo Bulletproof Hosting (synthetic)", lat: 52.3676, lon: 4.9041, risk: "HIGH", reason: "High-Risk Port (22)" },
  { pid: 0, ip: "203.0.113.88", port: 6667, process: "demo-botnet-c2", country: "China", city: "Shenzhen", org: "Demo Backbone AS (synthetic)", lat: 22.5431, lon: 114.0579, risk: "HIGH", reason: "Simulated CTI Blocklist Match (C2/Botnet)" },
  { pid: 0, ip: "192.0.2.14", port: 443, process: "demo-browser", country: "United States", city: "Ashburn", org: "Demo Cloud Provider (synthetic)", lat: 39.0438, lon: -77.4874, risk: "LOW", reason: "Verified Baseline" },
  { pid: 0, ip: "198.51.100.53", port: 53, process: "demo-dns-client", country: "Ireland", city: "Dublin", org: "Demo Anycast DNS (synthetic)", lat: 53.3498, lon: -6.2603, risk: "LOW", reason: "Verified Baseline" },
  { pid: 0, ip: "203.0.113.7", port: 443, process: "demo-updater", country: "United Kingdom", city: "London", org: "Demo CDN (synthetic)", lat: 51.5074, lon: -0.1278, risk: "LOW", reason: "Verified Baseline" },
  { pid: 0, ip: "192.0.2.201", port: 8443, process: "demo-unknown-agent", country: "Singapore", city: "Singapore", org: "Demo VPS Provider (synthetic)", lat: 1.3521, lon: 103.8198, risk: "MEDIUM", reason: "Non-Standard Port" },
  { pid: 0, ip: "198.51.100.99", port: 993, process: "demo-mail-client", country: "France", city: "Paris", org: "Demo Mail Provider (synthetic)", lat: 48.8566, lon: 2.3522, risk: "MEDIUM", reason: "Non-Standard Port" },
  { pid: 0, ip: "192.0.2.55", port: 123, process: "demo-time-sync", country: "Japan", city: "Tokyo", org: "Demo NTP Pool (synthetic)", lat: 35.6762, lon: 139.6503, risk: "LOW", reason: "Verified Baseline" }
];

function demoTelemetry() {
  // Rotate a slice every ~10s so the static demo feels live.
  const bucket = Math.floor(Date.now() / 10000);
  const rotated = DEMO_CONNECTIONS.map((c, i) => DEMO_CONNECTIONS[(i + bucket) % DEMO_CONNECTIONS.length]);
  return {
    demo: true,
    home: { lat: 20.0, lon: 0.0, city: 'Demo Node', country: 'Synthetic' },
    cti_loaded: 0,
    connections: rotated.slice(0, 9).map(scoreConnection)
  };
}

const SIMULATED_THREATS = [
  { pid: 0, ip: "203.0.113.42", port: 4444, process: "TOR-Exit-Probe", country: "Germany", city: "Frankfurt", org: "Tor Exit Relay", lat: 50.1109, lon: 8.6821, risk: "HIGH", reason: "Simulated Tor Probe" },
  { pid: 0, ip: "198.51.100.172", port: 3389, process: "RDP-BruteForce", country: "Russia", city: "Moscow", org: "Unknown Host", lat: 55.7558, lon: 37.6173, risk: "HIGH", reason: "Simulated RDP Attack" },
  { pid: 0, ip: "192.0.2.99", port: 22, process: "SSH-Scanner", country: "Netherlands", city: "Amsterdam", org: "Bulletproof Hosting", lat: 52.3676, lon: 4.9041, risk: "HIGH", reason: "Simulated SSH Scan" },
  { pid: 0, ip: "203.0.113.88", port: 6667, process: "Botnet-C2", country: "China", city: "Shenzhen", org: "AS4134 Backbone", lat: 22.5431, lon: 114.0579, risk: "HIGH", reason: "Simulated C2 Beacon" },
  { pid: 0, ip: "198.51.100.21", port: 8080, process: "DDoS-Flood-Node", country: "Brazil", city: "Sao Paulo", org: "Botnet Node", lat: -23.5505, lon: -46.6333, risk: "HIGH", reason: "Simulated DDoS Surge" }
];

// Guarded: if the CDN script is blocked/offline the rest of the page
// (telemetry, table, alerts) must still work instead of dying here.
let world = null;
function sizeGlobe() {
  if (world) world.width(window.innerWidth).height(window.innerHeight);
}
function setAutoRotate(on) {
  autoRotate = on;
  if (world) world.controls().autoRotate = on;
  document.getElementById('btnRotate').innerText = `Auto-Rotate: ${on ? 'ON' : 'OFF'}`;
}
function focusRadar() {
  if (world) world.pointOfView({ lat: homeNode.lat, lng: homeNode.lon, altitude: 1.95 }, 900);
}

function toggleRotation() { setAutoRotate(!autoRotate); }

function toggleAttackSim() {
  simulateAttack = !simulateAttack;
  const btn = document.getElementById('btnSim');
  btn.classList.toggle('active', simulateAttack);
  btn.innerText = simulateAttack ? 'STOP Attack Simulation' : 'Simulate DDoS / Threat Surge';

  if (simulateAttack) {
    setAutoRotate(false);
    focusRadar();
  }
  fetchTelemetry().catch((err) => console.error('Telemetry refresh failed:', err));
}

async function killProcess(pid, procName) {
  if (demoMode) { alert('Containment is disabled in the synthetic demo.'); return; }
  if (!confirm(`Terminate process "${procName}" (PID ${pid})?`)) return;
  let token = (sessionStorage.getItem('radarAdminToken') || '').trim();
  if (!token) {
    token = (prompt('Enter the admin token (RADAR_ADMIN_TOKEN):') || '').trim();
    if (!token) return;
  }
  try {
    const res = await fetch(`/api/kill/${pid}`, {
      method: 'POST',
      headers: { 'X-Admin-Token': token }
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      sessionStorage.setItem('radarAdminToken', token);
      alert(`Process ${data.process} (PID ${data.pid}) terminated.`);
      fetchTelemetry().catch((err) => console.error('Telemetry refresh failed:', err));
    } else {
      if (res.status === 401 || res.status === 503) {
        sessionStorage.removeItem('radarAdminToken');
      }
      alert(`Action blocked: ${data.detail || `HTTP ${res.status}`}`);
    }
  } catch (err) {
    alert('Failed to reach containment API.');
  }
}

function buildConnectionRow(c, idx) {
  const risk = safeRisk(c.risk);
  const score = safeScore(c.score);
  const factors = Array.isArray(c.risk_factors) ? c.risk_factors : [];
  const topFactors = factors.filter(f => f.points > 0)
    .sort((a, b) => b.points - a.points).slice(0, 2)
    .map(f => `${f.label} +${f.points}`).join(' · ') || 'no risk factors';

  const tr = document.createElement('tr');

  const tdProc = document.createElement('td');
  const procStrong = document.createElement('strong');
  procStrong.textContent = String(c.process ?? '');
  const pidSpan = document.createElement('span');
  pidSpan.style.color = '#64748b';
  pidSpan.textContent = `(${demoMode ? 'SIM' : (c.pid || 'SIM')})`;
  tdProc.append(procStrong, document.createTextNode(' '), pidSpan);

  const tdIp = document.createElement('td');
  tdIp.textContent = String(c.ip ?? '');

  const tdPort = document.createElement('td');
  tdPort.textContent = String(c.port ?? '');

  const tdLoc = document.createElement('td');
  tdLoc.textContent = `${c.city ?? ''}, ${c.country ?? ''}`;

  const tdOrg = document.createElement('td');
  tdOrg.textContent = String(c.org ?? '');

  const tdReason = document.createElement('td');
  tdReason.textContent = displayReason(c.reason);

  const tdRisk = document.createElement('td');
  const badge = document.createElement('span');
  badge.className = `badge badge-${risk}`;
  badge.textContent = risk;
  tdRisk.appendChild(badge);

  const tdScore = document.createElement('td');
  tdScore.title = factors.map(f => `${f.label} +${f.points}: ${f.detail}`).join('\n');
  const scoreBar = document.createElement('span');
  scoreBar.className = 'score-bar';
  const scoreFill = document.createElement('span');
  scoreFill.className = 'score-fill';
  scoreFill.style.display = 'block';
  scoreFill.style.width = `${score}%`;
  scoreFill.style.background = risk === 'HIGH' ? '#ff3b5c' : (risk === 'MEDIUM' ? '#fbbf24' : '#34d399');
  scoreBar.appendChild(scoreFill);
  const scoreStrong = document.createElement('strong');
  scoreStrong.textContent = String(score);
  const factorsLine = document.createElement('div');
  factorsLine.className = 'factors-line';
  factorsLine.textContent = topFactors;
  tdScore.append(scoreBar, scoreStrong, document.createTextNode('/100'), factorsLine);

  const tdAction = document.createElement('td');
  const pidNum = Number(c.pid);
  if (!demoMode && Number.isFinite(pidNum) && pidNum > 4) {
    const killBtn = document.createElement('button');
    killBtn.type = 'button';
    killBtn.className = 'kill-btn';
    killBtn.dataset.pid = String(pidNum);
    killBtn.dataset.proc = String(c.process ?? '');
    killBtn.textContent = 'Kill PID';
    tdAction.appendChild(killBtn);
  } else {
    const statusSpan = document.createElement('span');
    statusSpan.style.cssText = 'color:#64748b;font-size:10px;';
    statusSpan.textContent = demoMode ? 'Demo — disabled' : 'Protected';
    tdAction.appendChild(statusSpan);
  }
  if (score >= ALERT_THRESHOLD) {
    tdAction.appendChild(document.createTextNode(' '));
    const socBtn = document.createElement('button');
    socBtn.type = 'button';
    socBtn.className = 'kill-btn soc-btn';
    socBtn.dataset.soc = String(idx);
    socBtn.title = 'Export this event to AI SOC Triage';
    socBtn.textContent = '→ SOC';
    tdAction.appendChild(socBtn);
  }

  tr.append(tdProc, tdIp, tdPort, tdLoc, tdOrg, tdReason, tdRisk, tdScore, tdAction);
  return tr;
}

function renderTelemetry(data, fromReplay = false) {
    demoMode = !!data.demo;
    document.body.classList.toggle('demo-mode', demoMode);
    homeNode = data.home || homeNode;
    document.getElementById('demoBanner').style.display = demoMode ? 'block' : 'none';
    document.getElementById('hudSubtitle').innerText = demoMode
      ? 'Synthetic Simulated Traffic — no real host, network, or location'
      : 'Real-Time Host Socket Telemetry, GeoIP & Live CTI Threat Feed';
    document.getElementById('feedTitle').innerText = demoMode
      ? 'Simulated Socket Telemetry (synthetic) — Containment Disabled'
      : 'Live Outbound & Inbound Socket Telemetry + Active Containment';
    const home = homeNode;
    let conns = (data.connections || []).map(scoreConnection);

    if (simulateAttack) {
      conns = [...SIMULATED_THREATS.map(scoreConnection), ...conns];
    }

    if (!fromReplay) {
      lastData = data;
      history.push({ t: Date.now(), data: { ...data, connections: conns } });
      if (history.length > MAX_HISTORY) history.shift();
      checkSmartAlerts(conns);
      updateTimelineUI();
    }
    const visible = conns.filter(c =>
      (c.risk === 'HIGH' || c.risk === 'MEDIUM') ? layers.threats : layers.legit);

    // Stats follow the map layers: with a layer off, its links are not
    // "active" on screen and must not be counted.
    const countries = new Set(visible.map(c => c.country));
    const highRiskCount = visible.filter(c => c.risk === 'HIGH').length;
    document.getElementById('statTotal').innerText = visible.length;
    document.getElementById('statCountries').innerText = countries.size;
    document.getElementById('statCti').innerText = demoMode ? 'SIM' : (data.cti_loaded || 0).toLocaleString();
    document.getElementById('statHigh').innerText = highRiskCount;

    const geoVisible = visible.filter(c =>
      Number.isFinite(Number(c.lat)) && Number.isFinite(Number(c.lon)) &&
      Math.abs(Number(c.lat)) <= 90 && Math.abs(Number(c.lon)) <= 180);
    const arcs = geoVisible.map(c => ({
      startLat: c.risk === 'HIGH' ? c.lat : home.lat,
      startLng: c.risk === 'HIGH' ? c.lon : home.lon,
      endLat: c.risk === 'HIGH' ? home.lat : c.lat,
      endLng: c.risk === 'HIGH' ? home.lon : c.lon,
      risk: c.risk,
      process: c.process,
      ip: c.ip,
      port: c.port,
      city: c.city,
      country: c.country,
      reason: c.reason,
      score: c.score,
      why: (Array.isArray(c.risk_factors) ? c.risk_factors : [])
        .filter(f => f.points > 0)
        .sort((a, b) => b.points - a.points).slice(0, 2)
        .map(f => `${f.label} +${f.points}`).join(', ')
    }));

    const points = [
      { lat: home.lat, lng: home.lon, isHome: true, risk: 'LOW' },
      ...geoVisible.map(c => ({
        lat: c.lat,
        lng: c.lon,
        isHome: false,
        risk: c.risk,
        city: c.city,
        country: c.country,
        ip: c.ip
      }))
    ];
    if (layers.countries) points.push(...countryPoints(visible));
    updateCountryList(visible);

    if (world) world.arcsData(arcs).pointsData(points).ringsData(points);

    const tbody = document.getElementById('connTable');
    tbody.replaceChildren(...visible.map((c, idx) => buildConnectionRow(c, idx)));
    // Keep consent tied to the last successfully rendered rows, even if a refresh fails.
    visibleConns = visible;
    visibleDemo = data.demo === true;
}

// ----- Radar -> SOC handoff -------------------------------------------
// Export a suspicious connection in the exact JSON format AI SOC Triage
// ingests (mirrors soc_export.py). No PID, no home location, no tokens.
const SOC_DEMO_URL = 'https://ai-soc-triage-agent.vercel.app';
function socEvent(c) {
  const reason = String(c.reason || 'High risk score');
  const type = /cti|c2|botnet/i.test(reason) ? 'RADAR_C2_CONNECTION'
    : [22, 23, 3389].includes(Number(c.port)) ? 'RADAR_REMOTE_ACCESS_CONNECTION'
    : String(c.status || '').toUpperCase() === 'SYN_SENT' ? 'RADAR_SCANNING_CONNECTION'
    : 'RADAR_HIGH_RISK_CONNECTION';
  const score = Number.isFinite(c.score) ? Math.trunc(safeScore(c.score)) : 0;
  const factors = (Array.isArray(c.risk_factors) ? c.risk_factors : [])
    .filter(f => Number.isInteger(f?.points) && f.points > 0 && f.points <= 100)
    .map(f => `${f.label} +${f.points}`).join(', ');
  return {
    event_id: `RADAR-${c.ip}-${c.port}`.replace(/[^A-Za-z0-9_.:-]+/g, '-'),
    timestamp: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    source_ip: String(c.ip || '0.0.0.0'),
    destination_host: visibleDemo ? 'demo-node' : 'radar-host',
    user: 'radar-sensor',
    event_type: type,
    raw_message: (`3D Cyber Radar flagged ${c.process} -> ${c.ip}:${c.port} ` +
      `(${c.status || 'ESTABLISHED'}). Reason: ${reason}. ` +
      `Radar risk score ${score}/100.` +
      (factors ? ` Factors: ${factors}.` : '')).slice(0, 500),
    failed_attempts: 0,
    abuse: score,
    risk_score: score,
    source: '3d-cyber-radar'
  };
}
function encodeSocEvent(event) {
  const bytes = new TextEncoder().encode(JSON.stringify(event));
  let bin = '';
  bytes.forEach(b => { bin += String.fromCharCode(b); });
  const b64 = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_');
  let end = b64.length;
  while (end > 0 && b64[end - 1] === '=') end -= 1;
  return b64.slice(0, end);
}
function topThreat() {
  return [...visibleConns].sort((a, b) => b.score - a.score)[0];
}
function sendToSoc(conn) {
  const target = conn || topThreat();
  if (!target) { alert('No connections yet — wait for telemetry.'); return; }
  if (!visibleDemo && !confirm(
    'Live mode: this opens the public SOC demo with this connection\'s ' +
    'details in the URL. Continue only if that is OK.')) return;
  const url = SOC_DEMO_URL + '/?radar_event=' + encodeSocEvent(socEvent(target));
  window.open(url, '_blank', 'noopener,noreferrer');
}
function exportSocJson() {
  const events = visibleConns.filter(c => Number.isFinite(c.score) && c.score >= ALERT_THRESHOLD)
    .sort((a, b) => b.score - a.score).map(socEvent);
  if (!events.length) { alert('No connection is at/above the alert threshold yet.'); return; }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob(
    [JSON.stringify(events, null, 2)], { type: 'application/json' }));
  a.download = 'radar_soc_events.json';
  a.click();
  URL.revokeObjectURL(a.href);
}

// ----- Map layers: source-country aggregation -----
function countryPoints(conns) {
  const byCountry = new Map();
  for (const c of conns) {
    const agg = byCountry.get(c.country) || { country: c.country, count: 0, high: 0, lat: 0, lon: 0 };
    agg.count += 1; agg.lat += c.lat; agg.lon += c.lon;
    if (c.risk === 'HIGH') agg.high += 1;
    byCountry.set(c.country, agg);
  }
  return [...byCountry.values()].map(a => ({
    lat: a.lat / a.count, lng: a.lon / a.count, isCountry: true,
    country: a.country, count: a.count, high: a.high,
    risk: a.high ? 'HIGH' : 'LOW'
  }));
}

function updateCountryList(conns) {
  const el = document.getElementById('countryList');
  el.style.display = layers.countries ? 'block' : 'none';
  if (!layers.countries) return;
  const counts = Object.create(null);
  conns.forEach(c => {
    const name = String(c.country ?? 'Unknown');
    counts[name] = (counts[name] || 0) + 1;
  });
  const frag = document.createDocumentFragment();
  Object.entries(counts).sort((a, b) => b[1] - a[1]).forEach(([name, n], idx) => {
    if (idx > 0) frag.appendChild(document.createElement('br'));
    frag.appendChild(document.createTextNode(`${name}: `));
    const strong = document.createElement('strong');
    strong.textContent = String(n);
    frag.appendChild(strong);
  });
  el.replaceChildren(frag);
}

function toggleLayer(name, on) {
  layers[name] = on;
  if (lastData) renderTelemetry(lastData, replayIndex >= 0);
}

// ----- Smart alerts: plain explanation when a score crosses the threshold -----
function checkSmartAlerts(conns) {
  for (const c of conns) {
    const key = `${c.process}|${c.ip}|${c.port}`;
    const was = prevScores.get(key);
    prevScores.set(key, c.score);
    if (c.score >= ALERT_THRESHOLD && (was === undefined || was < ALERT_THRESHOLD)) {
      const why = (Array.isArray(c.risk_factors) ? c.risk_factors : [])
        .filter(f => f.points > 0)
        .sort((a, b) => b.points - a.points).slice(0, 2)
        .map(f => f.label).join(' · ');
      showAlert(
        `SMART ALERT · ${c.score}/100`,
        `${c.process} → ${c.ip}:${c.port} · ${why || 'Risk threshold reached'}`
      );
    }
  }
}

function showAlert(heading, detail) {
  const box = document.getElementById('alerts');
  const toast = document.createElement('div');
  toast.className = 'alert-toast';
  toast.setAttribute('role', 'alert');
  const body = document.createElement('div');
  const titleEl = document.createElement('strong');
  titleEl.textContent = heading;
  body.append(titleEl, document.createElement('br'), document.createTextNode(detail));
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'alert-close';
  close.setAttribute('aria-label', 'Dismiss alert');
  close.textContent = '\u00d7';
  close.addEventListener('click', () => toast.remove());
  toast.append(body, close);
  // Keep only the latest alert. Older timers remove only their own toast.
  box.replaceChildren(toast);
  setTimeout(() => toast.remove(), window.innerWidth <= 720 ? 6000 : 8000);
}
// ----- Timeline & event replay on the globe -----
function fmtTime(t) { return new Date(t).toLocaleTimeString([], { hour12: false }); }

function updateTimelineUI() {
  const slider = document.getElementById('timelineSlider');
  slider.max = Math.max(0, history.length - 1);
  if (replayIndex < 0) {
    slider.value = slider.max;
    setTimelineStatus('live-dot', '● LIVE', ` ${history.length} event snapshot(s) recorded`);
  }
}

function scrubTimeline(value) {
  stopReplay();
  replayIndex = Number(value);
  const snap = history[replayIndex];
  if (!snap) return;
  setTimelineStatus(
    'replay-dot',
    '◉ REPLAY',
    ` ${fmtTime(snap.t)} — ${snap.data.connections.length} connections (snapshot ${replayIndex + 1}/${history.length})`
  );
  renderTelemetry(snap.data, true);
}

function toggleReplay() {
  if (replayTimer) { stopReplay(); return; }
  if (!history.length) return;
  replayIndex = 0;
  document.getElementById('btnReplay').textContent = '\u275A\u275A Pause';
  const step = () => {
    if (replayIndex >= history.length) { goLive(); return; }
    document.getElementById('timelineSlider').value = replayIndex;
    const snap = history[replayIndex];
    setTimelineStatus(
      'replay-dot',
      '◉ REPLAY',
      ` ${fmtTime(snap.t)} — ${snap.data.connections.length} connections (snapshot ${replayIndex + 1}/${history.length})`
    );
    renderTelemetry(snap.data, true);
    replayIndex += 1;
  };
  step();
  replayTimer = setInterval(step, 1100);
}

function stopReplay() {
  if (replayTimer) clearInterval(replayTimer);
  replayTimer = null;
  document.getElementById('btnReplay').textContent = '\u25B6 Replay';
}

function goLive() {
  stopReplay();
  replayIndex = -1;
  if (lastData) renderTelemetry(lastData);
  updateTimelineUI();
}

// ----- Ops wall: full-screen dark wall display -----
function toggleOpsWall() {
  const on = document.body.classList.toggle('ops-wall');
  document.getElementById('btnOps').innerText = on ? 'Exit Ops Wall' : 'Ops Wall';
  if (on) {
    setAutoRotate(true);
    if (document.documentElement.requestFullscreen)
      document.documentElement.requestFullscreen().catch(() => {});
  } else if (document.fullscreenElement) {
    document.exitFullscreen().catch(() => {});
  }
}
async function fetchTelemetry() {
  try {
    const res = await fetch('/api/telemetry');
    if (!res.ok) throw new Error('telemetry unavailable');
    const data = await res.json();
    if (!data || !Array.isArray(data.connections)) throw new Error('bad telemetry');
    if (replayIndex >= 0) { recordOnly(data); } else { renderTelemetry(data); }
  } catch (err) {
    // Static hosting / no backend: synthetic demo, never a blank radar.
    if (replayIndex >= 0) { recordOnly(demoTelemetry()); }
    else { renderTelemetry(demoTelemetry()); }
  }
}

function recordOnly(data) {
  lastData = data;
  const conns = (data.connections || []).map(scoreConnection);
  history.push({ t: Date.now(), data: { ...data, connections: conns } });
  if (history.length > MAX_HISTORY) history.shift();
  checkSmartAlerts(conns);
  document.getElementById('timelineSlider').max = Math.max(0, history.length - 1);
}

function startDashboard() {
  try {
    if (typeof Globe !== 'function') throw new Error('globe.gl not loaded');
    world = Globe()(document.getElementById('globeViz'))
    .globeImageUrl('https://unpkg.com/three-globe@2.45.7/example/img/earth-night.jpg')
    .bumpImageUrl('https://unpkg.com/three-globe@2.45.7/example/img/earth-topology.png')
    .backgroundImageUrl('https://unpkg.com/three-globe@2.45.7/example/img/night-sky.png')
    .showGraticules(true)
    .showAtmosphere(true)
    .atmosphereColor('#38bdf8')
    .atmosphereAltitude(0.18)
    .arcColor(d => d.risk === 'HIGH' ? ['#ff3b5c', '#ff9900'] : (d.risk === 'MEDIUM' ? ['#fbbf24', '#f59e0b'] : ['#00f0ff', '#38bdf8']))
    .arcDashLength(0.45)
    .arcDashGap(0.2)
    .arcDashAnimateTime(d => d.risk === 'HIGH' ? 900 : 1800)
    .arcStroke(d => d.risk === 'HIGH' ? 0.95 : 0.45)
    .arcLabel(buildArcLabel)
    .pointColor(d => d.isHome ? '#00ff88' : (d.isCountry ? '#fbbf24' : (d.risk === 'HIGH' ? '#ff3b5c' : (d.risk === 'MEDIUM' ? '#fbbf24' : '#00f0ff'))))
    .pointAltitude(d => d.isHome ? 0.08 : (d.isCountry ? 0.06 : 0.03))
    .pointRadius(d => d.isHome ? 0.7 : (d.isCountry ? Math.min(1.4, 0.45 + d.count * 0.22) : 0.38))
    .pointLabel(buildPointLabel)
    .ringColor(d => d.isCountry ? '#fbbf24' : (d.risk === 'HIGH' ? '#ff3b5c' : '#00f0ff'))
    .ringMaxRadius(d => d.risk === 'HIGH' ? 5.5 : 2.5)
    .ringPropagationSpeed(2.5)
    .ringRepeatPeriod(900);
    // Solid tint + graticules: the sphere stays visible even while/if the
    // earth texture is slow or fails, instead of an empty black globe.
    try { world.globeMaterial().color.set('#7fb2dd'); } catch (e) { /* older lib */ }
    sizeGlobe();
  } catch (err) {
    world = null;
    document.getElementById('globeFallback').style.display = 'flex';
  }

  window.addEventListener('resize', sizeGlobe);
  window.addEventListener('orientationchange', () => setTimeout(sizeGlobe, 250));

  if (world) {
    world.controls().autoRotate = true;
    world.controls().autoRotateSpeed = 0.55;
  }

  setTimeout(focusRadar, 400);

  document.getElementById('connTable').addEventListener('click', (e) => {
    const socBtn = e.target.closest('.soc-btn');
    if (socBtn) { sendToSoc(visibleConns[Number(socBtn.dataset.soc)]); return; }
    const btn = e.target.closest('.kill-btn');
    if (btn) {
      killProcess(Number(btn.dataset.pid), btn.dataset.proc).catch((err) => console.error('Kill request failed:', err));
    }
  });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const box = document.getElementById('alerts');
    if (box.lastChild) box.lastChild.remove();
  });

  document.addEventListener('fullscreenchange', () => {
    if (!document.fullscreenElement && document.body.classList.contains('ops-wall')) {
      document.body.classList.remove('ops-wall');
      document.getElementById('btnOps').innerText = 'Ops Wall';
    }
  });
  setInterval(() => {
    document.getElementById('opsClock').innerText =
      new Date().toLocaleTimeString([], { hour12: false });
  }, 1000);

  fetchTelemetry().catch((err) => console.error('Telemetry refresh failed:', err));
  setInterval(fetchTelemetry, 3500);

  // --- handlers wired from data-on* attributes (no inline JS, no eval) ---
  (function () {
    var table = {
      "focusRadar()": function () { focusRadar() },
      "toggleRotation()": function () { toggleRotation() },
      "toggleAttackSim()": function () { toggleAttackSim() },
      "toggleOpsWall()": function () { toggleOpsWall() },
      "sendToSoc()": function () { sendToSoc() },
      "exportSocJson()": function () { exportSocJson() },
      "toggleLayer('threats', this.checked)": function () { toggleLayer('threats', this.checked) },
      "toggleLayer('legit', this.checked)": function () { toggleLayer('legit', this.checked) },
      "toggleLayer('countries', this.checked)": function () { toggleLayer('countries', this.checked) },
      "toggleReplay()": function () { toggleReplay() },
      "scrubTimeline(this.value)": function () { scrubTimeline(this.value) },
      "goLive()": function () { goLive() },
    };
    ["click", "change", "input"].forEach(function (type) {
      document.querySelectorAll("[data-on" + type + "]").forEach(function (el) {
        var fn = table[el.getAttribute("data-on" + type)];
        if (fn) { el.addEventListener(type, fn); }
      });
    });
  })();
}

if (typeof document !== 'undefined') startDashboard();
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { renderTelemetry, sendToSoc, socEvent, scoreConnection, showAlert };
}
