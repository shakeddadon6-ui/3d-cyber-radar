# 🌐 3D Cyber-Attack & Live Network Radar

[![Live Demo](https://img.shields.io/badge/▶_Live_Demo-3d--cyber--radar.vercel.app-00f0ff?style=for-the-badge)](https://3d-cyber-radar.vercel.app)
[![Deploy demo to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/shakeddadon6-ui/3d-cyber-radar)

![Animated synthetic radar demo](screenshots/demo.svg)

> 🧪 **Live synthetic demo — no sign-up:**
> **<https://3d-cyber-radar.vercel.app>** shows simulated global traffic on
> the 3D globe. All IPs are RFC 5737 documentation addresses, the host node is
> a neutral "Demo Node", and process containment is disabled — no real
> network, machine, or location is exposed. Run it locally the same way with
> `RADAR_DEMO_MODE=1` (see [Demo Mode](#-demo-mode-synthetic-public-showcase)).

Real-time host network socket telemetry, live Cyber Threat Intelligence (CTI) correlation, and interactive 3D GeoIP visualization engine built with **FastAPI**, **psutil**, and **Three.js / Globe.gl**.

## 🧩 One platform: Radar → SOC Triage (v1.1.1)

This is the **detection & visualization** half of a two-part security
platform. [**AI SOC Triage**](https://github.com/shakeddadon6-ui/ai-soc-triage-agent)
([live demo](https://ai-soc-triage-agent.vercel.app)) is the **triage &
containment** half. Any suspicious connection here can be handed to it in
the exact JSON format it ingests:

- **🛡️ Send top threat to SOC Triage** (or the per-row **→ SOC** button on
  high-risk rows) opens the SOC live demo with the event attached — it is
  validated there and triaged first, labelled *Imported from 3D Cyber Radar*.
- **⬇ Export SOC JSON** downloads `radar_soc_events.json`, which the SOC
  dashboard log upload accepts as-is. Programmatically: `GET /api/export/soc`
  or `soc_export.py` (`export_soc_events`, `soc_handoff_url`).
- The export contains **no PID, no home coordinates, and no tokens** — only
  connection evidence plus the explainable risk score. In live (non-demo)
  mode the UI asks for confirmation before putting real connection details
  in a URL. Base64url is reversible. The destination server and browser
  history can retain the address, process name and other evidence. Use
  **Export SOC JSON** to keep the transfer local and review it before sharing.
- **STIX 2.1 export** for threat-intelligence tooling (MISP / OpenCTI /
  TAXII): `GET /api/export/stix` or `stix_export.py` emits an
  indicator + observed-data + relationship bundle per suspicious
  connection, with deterministic IDs (re-exports deduplicate downstream)
  and the same no-PID/no-home/no-token guarantee.

```mermaid
flowchart LR
    subgraph Radar["🌐 3D Cyber Radar — detection (this repo)"]
        T["Socket telemetry / synthetic demo"] --> R["Explainable risk score 0-100"]
        R --> G["3D globe + smart alerts"]
        R --> X["SOC event export (JSON)"]
    end
    subgraph SOC["🛡️ AI SOC Triage — triage & containment"]
        N["Normalize + validate"] --> E["Threat-intel enrichment"]
        E --> C["Correlation"] --> A["AI / demo triage<br/>MITRE ATT&CK"]
        A --> B["SOAR blocklist + Sigma/YARA"]
    end
    X -->|"radar_event handoff / JSON upload"| N
```

| | 3D Cyber Radar (this repo) | AI SOC Triage |
|---|---|---|
| Role | Detect & visualize | Triage, correlate, contain |
| Live demo | <https://3d-cyber-radar.vercel.app> | <https://ai-soc-triage-agent.vercel.app> |
| One-command run | `docker compose up --build` → :8000 | `docker compose up --build` → :8501 |
| Version | 1.1.1 ([CHANGELOG](CHANGELOG.md)) | 1.1.0 |

### 🐳 Run with Docker (one command, safe demo by default)

```bash
docker compose up --build        # then open http://localhost:8000
```

No token and no `.env` needed: the image runs the synthetic demo
(`RADAR_DEMO_MODE=1`, RFC 5737 documentation IPs, neutral demo node,
containment disabled) as a non-root user with a read-only filesystem and
all Linux capabilities dropped. Live host telemetry stays a local, opt-in
run (see Configuration) — secrets are never baked into the image.

### Exported event format (what the SOC ingests)

```json
[{
  "event_id": "RADAR-203.0.113.42-4444",
  "timestamp": "2026-12-20T09:00:00Z",
  "source_ip": "203.0.113.42",
  "destination_host": "demo-node",
  "user": "radar-sensor",
  "event_type": "RADAR_C2_CONNECTION",
  "raw_message": "3D Cyber Radar flagged demo-tor-probe -> 203.0.113.42:4444 (ESTABLISHED). Radar risk score 100/100.",
  "failed_attempts": 0,
  "abuse": 100,
  "risk_score": 100,
  "source": "3d-cyber-radar"
}]
```

## 🏗️ System Architecture & Capabilities

```mermaid
flowchart TD
    PS["psutil socket telemetry<br/>(live mode only)"] --> SCORE["risk.py: explainable score<br/>named additive factors"]
    DEMO["demo_data.py: synthetic traffic<br/>(demo mode, default in Docker/Vercel)"] --> SCORE
    CTI["CTI feeds: abuse.ch + CINS<br/>(live mode only)"] --> SCORE
    SCORE --> API["FastAPI: /api/telemetry · /api/export/soc"]
    API --> UI["Three.js globe HUD<br/>alerts · timeline · layers · ops wall"]
    API --> SOCX["SOC export → AI SOC Triage"]
    UI --> KILL["POST /api/kill/{pid}<br/>admin-token gated, fail-closed"]
```
- **Real-Time Socket Telemetry (`psutil`):** Inspects active OS network sockets (`AF_INET`), mapping outbound and inbound connections to their owning processes (`PID`), remote IP addresses, ports, and ASN/ISP providers.
- **Live Cyber Threat Intelligence (CTI):** Automatically ingests and caches active C2/Botnet IP blocklists from **abuse.ch Feodo Tracker** and **CINS Army**, evaluating every active connection in $O(1)$ time alongside port-anomaly heuristics.
- **Active Host Containment (`POST /api/kill/{pid}`):** Built-in process containment control allowing analysts to terminate suspicious user-space processes directly from the dashboard (with kernel/system process protection). This endpoint requires an admin token (see Configuration) and is disabled when no token is configured.
- **3D Interactive Globe HUD:** WebGL-rendered globe displaying live animated arcs from the host node to remote endpoints worldwide, complete with hover telemetry cards and a Red-Team DDoS/Threat Surge simulation mode.
- **Timeline & Event Replay:** Every telemetry snapshot is recorded; scrub the timeline slider or press Replay to re-watch events unfold on the globe, then jump back to Live (recording continues during replay).
- **Map Layers & Legend:** Toggle Threats (HIGH/MEDIUM), Legitimate (LOW), and an aggregated Source-Countries layer with per-country counts and a color legend.
- **Explainable Risk Score (`risk.py`):** Each process/connection gets a 0–100 score built from named, additive factors (CTI match, high-risk port, SYN_SENT pattern, untrusted provider, …) shown in the table and arc tooltips — no black box.
- **Smart Alerts:** When a connection's score crosses the alert threshold (60/100), a plain-language alert explains what crossed and why; it fires once per crossing, not on every poll.
- **SOC Handoff:** Export suspicious connections to [AI SOC Triage](https://ai-soc-triage-agent.vercel.app) for triage/containment (see One platform above).
- **Ops Wall Mode:** One click turns the radar into a full-screen dark wall display — big stats, live clock, prominent alerts, auto-rotation.

## 📸 Live Views

### Real-Time Host Telemetry & CTI Correlation
![Live Telemetry](screenshots/live_telemetry.png)

### Simulated Threat Surge Mode
![Attack Simulation](screenshots/attack_simulation.png)

## 🚀 Quick Start
```bash
git clone https://github.com/shakeddadon6-ui/3d-cyber-radar.git
cd 3d-cyber-radar
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn server:app --reload
```

## 🧪 Demo Mode (synthetic public showcase)

`RADAR_DEMO_MODE=1` turns the radar into a safe public demo:

- **Simulated traffic only** (`demo_data.py`) — invented connections whose
  IPs come from the RFC 5737 documentation ranges, rotating every ~10 seconds
  so the globe feels live. No host sockets are read (`psutil` is never
  called), and no CTI/GeoIP feeds are fetched.
- **Neutral demo node** — the globe centers on a fictional "Demo Node";
  `RADAR_HOME_*` settings are ignored in demo mode, so no home location can
  leak through a hosted deployment.
- **Containment disabled** — `POST /api/kill/{pid}` returns `403` in demo
  mode even if an admin token is configured, and the UI hides kill buttons
  behind a "Demo — disabled" label with a synthetic-demo banner.
- **Static-hosting fallback** — if `/api/telemetry` is unreachable, the page
  renders the same synthetic dataset client-side instead of a blank radar.
- **Hosted safety default** — on Vercel the server defaults to demo mode
  (a serverless host's real sockets must never be exposed); set
  `RADAR_DEMO_MODE=0` only if you deliberately want live telemetry there.

| Option | How |
|---|---|
| 🌐 Live demo | <https://3d-cyber-radar.vercel.app> (deployed from this repo on Vercel, demo mode on) |
| Render (free) | One-click via `render.yaml` (button at the top); sets `RADAR_DEMO_MODE=1`, no secrets |
| Local demo | `RADAR_DEMO_MODE=1 python -m uvicorn server:app` |
| Docker | `docker compose up --build` → <http://localhost:8000> (demo mode, hardened) |
| Local live radar | `python -m uvicorn server:app` (your own machine's sockets + CTI) |

## ⚙️ Configuration

Copy `.env.example` to `.env` (never commit `.env`) or set the variables in your shell:

| Variable | Purpose |
|---|---|
| `RADAR_ADMIN_TOKEN` | **Required to enable `POST /api/kill/{pid}`.** Generate a long random value, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Requests must send it as an `X-Admin-Token` header (or `Authorization: Bearer <token>`); missing/invalid tokens get `401`, and if the variable is unset or blank the endpoint is disabled (`503`) rather than left open. The rest of the dashboard works without it. |
| `RADAR_HOME_LAT` / `RADAR_HOME_LON` | Host ("home") node coordinates on the globe. Default: neutral `0, 0`. |
| `RADAR_HOME_CITY` / `RADAR_HOME_COUNTRY` | Host node label. Default: `Home` / `Unknown`. |
| `RADAR_DEMO_MODE` | `1` = synthetic public demo (simulated traffic, neutral node, kill disabled, no outbound fetches). Defaults on when hosted on Vercel. |

Example kill request:

```bash
curl -X POST http://localhost:8000/api/kill/1234 -H "X-Admin-Token: $RADAR_ADMIN_TOKEN"
```

> Note: the dashboard's kill button prompts for this token on first use,
> keeps it in `sessionStorage` for the tab session, and sends it as the
> `X-Admin-Token` header.

## 🧪 Tests

```bash
python -m unittest discover -s tests -v
```

Covers admin-token auth, neutral home defaults, and demo mode (synthetic
documentation-range IPs, kill disabled, offline guarantees, no hardcoded
home location in the frontend).
