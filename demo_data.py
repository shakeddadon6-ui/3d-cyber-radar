"""Synthetic demo telemetry — safe to publish and host publicly.

Every connection is invented. Remote addresses come from the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which
are reserved and never routed on the public internet; process names, cities,
and providers are scenario labels, not observations of any real machine.
Demo mode reads no host sockets, fetches no CTI/GeoIP feeds, exposes no home
location, and disables process termination.
"""

import random
import time

from risk import ALERT_THRESHOLD, enrich, evaluate_alerts

DEMO_HOME = {"lat": 20.0, "lon": 0.0, "city": "Demo Node", "country": "Synthetic"}

_DEMO_CONNECTIONS = [
    {"pid": 0, "ip": "203.0.113.42", "port": 4444, "process": "demo-tor-probe", "status": "ESTABLISHED",
     "country": "Germany", "city": "Frankfurt", "org": "Demo Tor Relay (synthetic)",
     "lat": 50.1109, "lon": 8.6821, "risk": "HIGH", "reason": "Simulated CTI Blocklist Match (C2/Botnet)"},
    {"pid": 0, "ip": "198.51.100.172", "port": 3389, "process": "demo-rdp-bruteforce", "status": "SYN_SENT",
     "country": "Russia", "city": "Moscow", "org": "Demo Unknown Host (synthetic)",
     "lat": 55.7558, "lon": 37.6173, "risk": "HIGH", "reason": "High-Risk Port (3389)"},
    {"pid": 0, "ip": "192.0.2.99", "port": 22, "process": "demo-ssh-scanner", "status": "SYN_SENT",
     "country": "Netherlands", "city": "Amsterdam", "org": "Demo Bulletproof Hosting (synthetic)",
     "lat": 52.3676, "lon": 4.9041, "risk": "HIGH", "reason": "High-Risk Port (22)"},
    {"pid": 0, "ip": "203.0.113.88", "port": 6667, "process": "demo-botnet-c2", "status": "ESTABLISHED",
     "country": "China", "city": "Shenzhen", "org": "Demo Backbone AS (synthetic)",
     "lat": 22.5431, "lon": 114.0579, "risk": "HIGH", "reason": "Simulated CTI Blocklist Match (C2/Botnet)"},
    {"pid": 0, "ip": "198.51.100.21", "port": 8080, "process": "demo-ddos-node", "status": "ESTABLISHED",
     "country": "Brazil", "city": "Sao Paulo", "org": "Demo Botnet Node (synthetic)",
     "lat": -23.5505, "lon": -46.6333, "risk": "HIGH", "reason": "High-Risk Port (8080)"},
    {"pid": 0, "ip": "192.0.2.14", "port": 443, "process": "demo-browser", "status": "ESTABLISHED",
     "country": "United States", "city": "Ashburn", "org": "Demo Cloud Provider (synthetic)",
     "lat": 39.0438, "lon": -77.4874, "risk": "LOW", "reason": "Verified Baseline"},
    {"pid": 0, "ip": "198.51.100.53", "port": 53, "process": "demo-dns-client", "status": "ESTABLISHED",
     "country": "Ireland", "city": "Dublin", "org": "Demo Anycast DNS (synthetic)",
     "lat": 53.3498, "lon": -6.2603, "risk": "LOW", "reason": "Verified Baseline"},
    {"pid": 0, "ip": "203.0.113.7", "port": 443, "process": "demo-updater", "status": "ESTABLISHED",
     "country": "United Kingdom", "city": "London", "org": "Demo CDN (synthetic)",
     "lat": 51.5074, "lon": -0.1278, "risk": "LOW", "reason": "Verified Baseline"},
    {"pid": 0, "ip": "192.0.2.201", "port": 8443, "process": "demo-unknown-agent", "status": "ESTABLISHED",
     "country": "Singapore", "city": "Singapore", "org": "Demo VPS Provider (synthetic)",
     "lat": 1.3521, "lon": 103.8198, "risk": "MEDIUM", "reason": "Non-Standard Port"},
    {"pid": 0, "ip": "198.51.100.99", "port": 993, "process": "demo-mail-client", "status": "ESTABLISHED",
     "country": "France", "city": "Paris", "org": "Demo Mail Provider (synthetic)",
     "lat": 48.8566, "lon": 2.3522, "risk": "MEDIUM", "reason": "Non-Standard Port"},
    {"pid": 0, "ip": "203.0.113.150", "port": 443, "process": "demo-video-call", "status": "ESTABLISHED",
     "country": "Canada", "city": "Toronto", "org": "Demo RTC Provider (synthetic)",
     "lat": 43.6532, "lon": -79.3832, "risk": "LOW", "reason": "Verified Baseline"},
    {"pid": 0, "ip": "192.0.2.55", "port": 123, "process": "demo-time-sync", "status": "ESTABLISHED",
     "country": "Japan", "city": "Tokyo", "org": "Demo NTP Pool (synthetic)",
     "lat": 35.6762, "lon": 139.6503, "risk": "LOW", "reason": "Verified Baseline"},
]


def get_demo_telemetry(now: float | None = None) -> dict:
    """Return a rotating slice of the synthetic connections.

    The slice changes every ~10 seconds (seeded by the time bucket) so the
    hosted demo feels live while staying deterministic and stateless.
    """
    ts = int(now if now is not None else time.time())
    rng = random.Random(ts // 10)
    conns = list(_DEMO_CONNECTIONS)
    rng.shuffle(conns)
    # Always surface at least two HIGH-risk arcs for the visual story.
    high = [c for c in conns if c["risk"] == "HIGH"][:3]
    rest = [c for c in conns if c not in high][:7]
    selected = high + rest
    rng.shuffle(selected)
    connections = [enrich(c) for c in selected]
    # Stateless demo: report threshold crossings vs. an empty baseline;
    # the frontend de-duplicates so each alert shows once per session.
    alerts, _ = evaluate_alerts({}, connections)
    return {
        "timestamp": ts,
        "demo": True,
        "home": dict(DEMO_HOME),
        "cti_loaded": 0,
        "total_active": len(connections),
        "alert_threshold": ALERT_THRESHOLD,
        "alerts": alerts,
        "connections": connections,
    }
