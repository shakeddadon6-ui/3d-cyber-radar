# 🌐 3D Cyber-Attack & Live Network Radar

Real-time host network socket telemetry, live Cyber Threat Intelligence (CTI) correlation, and interactive 3D GeoIP visualization engine built with **FastAPI**, **psutil**, and **Three.js / Globe.gl**.

## 🏗️ System Architecture & Capabilities
- **Real-Time Socket Telemetry (`psutil`):** Inspects active OS network sockets (`AF_INET`), mapping outbound and inbound connections to their owning processes (`PID`), remote IP addresses, ports, and ASN/ISP providers.
- **Live Cyber Threat Intelligence (CTI):** Automatically ingests and caches active C2/Botnet IP blocklists from **abuse.ch Feodo Tracker** and **CINS Army**, evaluating every active connection in $O(1)$ time alongside port-anomaly heuristics.
- **Active Host Containment (`POST /api/kill/{pid}`):** Built-in process containment control allowing analysts to terminate suspicious user-space processes directly from the dashboard (with kernel/system process protection). This endpoint requires an admin token (see Configuration) and is disabled when no token is configured.
- **3D Interactive Globe HUD:** WebGL-rendered globe displaying live animated arcs from the host node to remote endpoints worldwide, complete with hover telemetry cards and a Red-Team DDoS/Threat Surge simulation mode.

## 📸 Live Views

### Real-Time Host Telemetry & CTI Correlation
![Live Telemetry](screenshots/live_telemetry.png)

### Simulated Threat Surge Mode
![Attack Simulation](screenshots/attack_simulation.png)

## 🚀 Quick Start
```bash
git clone [https://github.com/shakeddadon6-ui/3d-cyber-radar.git](https://github.com/shakeddadon6-ui/3d-cyber-radar.git)
cd 3d-cyber-radar
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn server:app --reload
```

## ⚙️ Configuration

Copy `.env.example` to `.env` (never commit `.env`) or set the variables in your shell:

| Variable | Purpose |
|---|---|
| `RADAR_ADMIN_TOKEN` | **Required to enable `POST /api/kill/{pid}`.** Generate a long random value, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Requests must send it as an `X-Admin-Token` header (or `Authorization: Bearer <token>`); missing/invalid tokens get `401`, and if the variable is unset the endpoint is disabled (`503`) rather than left open. The rest of the dashboard works without it. |
| `RADAR_HOME_LAT` / `RADAR_HOME_LON` | Host ("home") node coordinates on the globe. Default: neutral `0, 0`. |
| `RADAR_HOME_CITY` / `RADAR_HOME_COUNTRY` | Host node label. Default: `Home` / `Unknown`. |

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
