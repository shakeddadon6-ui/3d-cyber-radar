import ipaddress
import logging
import math
import os
import random
import secrets
import threading
import time
from typing import Dict, List, Optional, Set
import psutil
import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv is optional at runtime
    pass

from demo_data import get_demo_telemetry
from risk import ALERT_THRESHOLD, enrich, evaluate_alerts
from soc_export import export_soc_events
from stix_export import export_stix_bundle

logger = logging.getLogger(__name__)


def is_demo_mode() -> bool:
    """Synthetic public demo: no host sockets, no CTI/GeoIP fetches, no home
    location, process termination disabled. Enable with RADAR_DEMO_MODE=1."""
    flag = os.environ.get("RADAR_DEMO_MODE", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    # Hosted serverless (Vercel) must never expose the host's real sockets:
    # default to the synthetic demo there unless explicitly opted out above.
    return bool(os.environ.get("VERCEL"))


app = FastAPI(title="3D Live Cyber-Attack & Network Radar")
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    return response


def _env_float(name: str, default: float) -> Optional[float]:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if math.isfinite(value) else None


def get_home_coords() -> dict:
    """Host node location, configured via environment (see .env.example).

    Defaults are intentionally neutral (0, 0) so no personal location is
    baked into the source code.
    """
    lat = _env_float("RADAR_HOME_LAT", 0.0)
    lon = _env_float("RADAR_HOME_LON", 0.0)
    if lat is None or lon is None or not (-90.0 <= lat <= 90.0) or not (-180.0 <= lon <= 180.0):
        lat, lon = 0.0, 0.0
    return {
        "lat": lat,
        "lon": lon,
        "city": os.environ.get("RADAR_HOME_CITY") or "Home",
        "country": os.environ.get("RADAR_HOME_COUNTRY") or "Unknown",
    }


HOME_COORDS = get_home_coords()


def require_admin_token(
    x_admin_token: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> None:
    """Fail-closed auth for destructive endpoints.

    Requires RADAR_ADMIN_TOKEN in the environment and a matching
    `X-Admin-Token` header (or `Authorization: Bearer <token>`).
    If no token is configured, the endpoint is disabled (503) rather
    than left open.
    """
    if is_demo_mode():
        raise HTTPException(
            status_code=403,
            detail="Process termination is disabled in demo mode.",
        )
    configured = os.environ.get("RADAR_ADMIN_TOKEN") or ""
    if not configured.strip():
        raise HTTPException(
            status_code=503,
            detail="Process termination is disabled: RADAR_ADMIN_TOKEN is not configured.",
        )
    supplied = x_admin_token if isinstance(x_admin_token, str) else ""
    if not isinstance(authorization, str):
        authorization = None
    if not supplied and authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    if not supplied or not secrets.compare_digest(
        supplied.encode("utf-8"), configured.encode("utf-8")
    ):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid admin token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


_STATE_LOCK = threading.Lock()
_CTI_REFRESH_RUNNING = False
GEO_CACHE: Dict[str, dict] = {}
GEO_TTL_SECONDS = 24 * 60 * 60        # a successful lookup is reused for a day
GEO_FALLBACK_TTL_SECONDS = 10 * 60    # a failed lookup is retried after ten minutes
_PREV_SCORES: Dict[str, int] = {}  # for smart threshold-crossing alerts
THREAT_INTEL_IPS: Set[str] = set()
LAST_CTI_REFRESH: float = 0.0

SUSPICIOUS_PORTS = {22, 23, 3389, 4444, 5555, 6667, 8080, 9001}
CTI_FEEDS = [
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "https://cinsscore.com/list/ci-badguys.txt",
]


def refresh_threat_intel() -> None:
    """Fetches real-world malicious C2/Botnet IP feeds into an O(1) lookup set."""
    global THREAT_INTEL_IPS, LAST_CTI_REFRESH, _CTI_REFRESH_RUNNING
    if is_demo_mode():
        with _STATE_LOCK:
            _CTI_REFRESH_RUNNING = False
        return  # demo mode is fully offline / synthetic

    try:
        loaded_ips: Set[str] = set()
        for url in CTI_FEEDS:
            try:
                resp = requests.get(url, timeout=4.0)
                if resp.status_code == 200:
                    for line in resp.text.splitlines():
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        ip_candidate = line.split()[0]
                        try:
                            ipaddress.ip_address(ip_candidate)
                            loaded_ips.add(ip_candidate)
                        except ValueError:
                            continue
                else:
                    logger.warning("CTI feed %s returned HTTP %s", url, resp.status_code)
            except Exception as exc:
                logger.warning("Failed to fetch CTI feed %s: %s", url, exc)
                continue

        if loaded_ips:
            with _STATE_LOCK:
                THREAT_INTEL_IPS = loaded_ips
                LAST_CTI_REFRESH = time.time()
    finally:
        with _STATE_LOCK:
            _CTI_REFRESH_RUNNING = False


def _start_cti_refresh() -> None:
    global _CTI_REFRESH_RUNNING
    with _STATE_LOCK:
        if _CTI_REFRESH_RUNNING:
            return
        _CTI_REFRESH_RUNNING = True
    threading.Thread(target=refresh_threat_intel, daemon=True).start()


# Load CTI feeds in background on startup so server boots immediately.
# Skipped in demo mode (synthetic data only, no outbound fetches).
if not is_demo_mode():
    _start_cti_refresh()


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(
            ip_obj.is_global
            and not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_link_local
                or ip_obj.is_unspecified
            )
        )
    except ValueError:
        return False


def _geo_cache_get(ip_str: str) -> Optional[dict]:
    """Return a cached answer only while it is still fresh, and drop it otherwise."""
    now = time.monotonic()
    with _STATE_LOCK:
        entry = GEO_CACHE.get(ip_str)
        if not entry:
            return None
        if entry.get("expires", 0.0) > now:
            return entry["info"]
        GEO_CACHE.pop(ip_str, None)
        return None


def _geo_cache_put(ip_str: str, info: dict, ttl_seconds: int) -> None:
    with _STATE_LOCK:
        if len(GEO_CACHE) < 5000:
            GEO_CACHE[ip_str] = {"info": info, "expires": time.monotonic() + ttl_seconds}


def resolve_geoip(ip_str: str) -> dict:
    cached = _geo_cache_get(ip_str)
    if cached is not None:
        return cached

    try:
        resp = requests.get(
            f"https://ipwho.is/{ip_str}?fields=success,country,city,latitude,longitude,connection",
            timeout=2.5,
        )
        data = resp.json()
        if data.get("success") is True:
            conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
            info = {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "lat": float(data.get("latitude", 0.0)),
                "lon": float(data.get("longitude", 0.0)),
                "org": conn.get("org") or conn.get("isp") or "Unknown Provider",
                "source": "ipwho.is",
            }
            _geo_cache_put(ip_str, info, GEO_TTL_SECONDS)
            return info
    except Exception as exc:
        # Never let a lookup failure block the run: log it once and fall through to the fallback.
        logger.warning("GeoIP lookup failed for %s: %s", ip_str, exc)

    fallback = {
        "country": "Global Backbone",
        "city": "Anycast Node",
        "lat": round(random.uniform(-35.0, 55.0), 4),
        "lon": round(random.uniform(-110.0, 130.0), 4),
        "org": "External Autonomous System",
        "source": "fallback",
    }
    _geo_cache_put(ip_str, fallback, GEO_FALLBACK_TTL_SECONDS)
    return fallback


def get_process_name(pid: int) -> str:
    if not pid:
        return "System"
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return "Protected Process"


@app.get("/")
def serve_dashboard():
    return FileResponse("static/index.html")


@app.get("/api/telemetry")
def get_live_telemetry():
    if is_demo_mode():
        return get_demo_telemetry()

    with _STATE_LOCK:
        last_refresh = LAST_CTI_REFRESH
        cti_snapshot = THREAT_INTEL_IPS

    # Refresh CTI feeds every 30 minutes
    if time.time() - last_refresh > 1800 and last_refresh > 0:
        _start_cti_refresh()

    connections_list: List[dict] = []
    seen_pairs = set()

    try:
        net_conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        logger.warning("Failed to inspect network connections: %s", exc)
        net_conns = []

    for conn in net_conns:
        if not conn.raddr:
            continue

        remote_ip = conn.raddr.ip
        remote_port = conn.raddr.port

        if not is_public_ip(remote_ip):
            continue

        pair_key = (remote_ip, remote_port, conn.pid)
        if pair_key in seen_pairs:
            continue
        seen_pairs.add(pair_key)

        geo = resolve_geoip(remote_ip)
        proc_name = get_process_name(conn.pid)

        cti_match = remote_ip in cti_snapshot
        if cti_match:
            reason = "CTI Blocklist Match (C2/Botnet)"
        elif remote_port in SUSPICIOUS_PORTS:
            reason = f"High-Risk Port ({remote_port})"
        elif remote_port not in (80, 443, 53, 123):
            reason = "Non-Standard Port"
        else:
            reason = "Verified Baseline"

        # Explainable score: named factors that sum to the score (risk.py).
        connections_list.append(enrich(
            {
                "pid": conn.pid or 0,
                "ip": remote_ip,
                "port": remote_port,
                "process": proc_name,
                "status": conn.status,
                "country": geo["country"],
                "city": geo["city"],
                "org": geo["org"],
                "lat": geo["lat"],
                "lon": geo["lon"],
                "reason": reason,
            },
            cti_match=cti_match,
        ))

        if len(connections_list) >= 35:
            break

    global _PREV_SCORES
    with _STATE_LOCK:
        alerts, _PREV_SCORES = evaluate_alerts(_PREV_SCORES, connections_list)
    return {
        "timestamp": int(time.time()),
        "demo": False,
        "home": get_home_coords(),
        "cti_loaded": len(cti_snapshot),
        "total_active": len(connections_list),
        "alert_threshold": ALERT_THRESHOLD,
        "alerts": alerts,
        "connections": connections_list,
    }


@app.get("/api/export/soc")
def export_soc():
    """Suspicious connections as AI SOC Triage events (JSON ingest format).

    Same data the dashboard already shows, mapped by soc_export.py: no PIDs,
    no home coordinates, no tokens. In demo mode this is synthetic traffic.
    """
    telemetry = get_live_telemetry()
    return {
        "source": "3d-cyber-radar",
        "demo": bool(telemetry.get("demo")),
        "events": export_soc_events(telemetry.get("connections", [])),
    }


@app.get("/api/export/stix")
def export_stix():
    """Suspicious connections as a STIX 2.1 bundle (MISP/OpenCTI/TAXII-ready).

    Same evidence as /api/export/soc, in the threat-intelligence interchange
    format: indicator + observed-data + relationship per connection, with
    deterministic IDs and no PIDs, home coordinates, or tokens.
    """
    telemetry = get_live_telemetry()
    return export_stix_bundle(telemetry.get("connections", []))


@app.post("/api/kill/{pid}", dependencies=[Depends(require_admin_token)])
def terminate_process(pid: int):
    """Terminates a user-space process by PID for active host containment."""
    if is_demo_mode():
        raise HTTPException(status_code=403, detail="Process termination is disabled in demo mode.")
    if pid <= 4 or pid == os.getpid():
        raise HTTPException(status_code=403, detail="Cannot terminate core OS kernel/system processes.")

    try:
        proc = psutil.Process(pid)
        name = proc.name()
        proc.terminate()
        return {"status": "terminated", "pid": pid, "process": name}
    except psutil.NoSuchProcess:
        raise HTTPException(status_code=404, detail="Process already exited.") from None
    except psutil.AccessDenied:
        raise HTTPException(status_code=403, detail="Access denied (elevated privileges required).") from None
