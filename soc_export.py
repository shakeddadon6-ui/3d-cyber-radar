"""Export suspicious radar connections in the AI SOC Triage ingest format.

The SOC platform (https://github.com/shakeddadon6-ui/ai-soc-triage-agent)
ingests JSON events with ``RawSecurityLog`` fields: ``event_id``,
``timestamp``, ``source_ip``, ``destination_host``, ``user``, ``event_type``,
``raw_message``, ``failed_attempts``. This module maps one scored radar
connection onto that shape (plus ``abuse``/``risk_score`` extras carrying the
explainable risk score into triage; the SOC upload parser ignores extras).

Privacy/security: the export deliberately contains no PID, no home
coordinates, and no tokens — only connection evidence. Strings are
length-capped and stripped of control characters. Pure and offline.
"""

import base64
import ipaddress
import json
import math
import re
from datetime import datetime, timezone

from risk import ALERT_THRESHOLD, enrich

SOC_DEMO_URL = "https://ai-soc-triage-agent.vercel.app"
_SAFE = re.compile(r"[^A-Za-z0-9_.:-]+")


def _clean(value, limit=120, default=""):
    if not isinstance(value, str):
        return default
    text = value
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _port(value):
    if isinstance(value, str):
        value = value.strip()
        if not re.fullmatch(r"[0-9]{1,5}", value):
            return 0
        value = int(value)
    return value if type(value) is int and 0 < value <= 65535 else 0


def _address(value):
    address = value.strip() if isinstance(value, str) else ""
    fallback = str(ipaddress.IPv4Address(0))
    if len(address) > 45 or "%" in address:
        return fallback
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return fallback


def _scored(conn):
    if not isinstance(conn, dict):
        raise ValueError("expected a connection object")
    row = dict(conn, port=_port(conn.get("port")))
    for key in ("status", "reason", "org"):
        if not isinstance(row.get(key), str):
            row[key] = ""
    score = row.get("score")
    if type(score) is int or (isinstance(score, float) and math.isfinite(score)):
        row["score"] = max(0, min(100, int(score)))
        return row
    return enrich(row)


def _event_type(conn: dict) -> str:
    reason = str(conn.get("reason") or "").lower()
    port = conn["port"]
    status = str(conn.get("status") or "").upper()
    if "cti" in reason or "c2" in reason or "botnet" in reason:
        return "RADAR_C2_CONNECTION"
    if port in (22, 23, 3389):
        return "RADAR_REMOTE_ACCESS_CONNECTION"
    if status == "SYN_SENT":
        return "RADAR_SCANNING_CONNECTION"
    return "RADAR_HIGH_RISK_CONNECTION"


def connection_to_soc_event(conn: dict, timestamp: str | None = None) -> dict:
    """Map one (scored or unscored) connection dict to a SOC event dict."""
    return _to_event(_scored(conn), timestamp)


def _to_event(scored, timestamp):
    score = scored["score"]
    ip = _address(scored.get("ip"))
    port = scored["port"]
    process = _clean(scored.get("process"), 60, "unknown-process")
    status = _clean(scored.get("status"), 20, "ESTABLISHED")
    reason = _clean(scored.get("reason"), 120, "High risk score")
    entries = scored.get("risk_factors")
    factors = ", ".join(
        f"{_clean(f.get('label'), 40)} +{f['points']}"
        for f in (entries if isinstance(entries, list) else [])
        if isinstance(f, dict) and type(f.get("points")) is int and 0 < f["points"] <= 100
    )
    message = (
        f"3D Cyber Radar flagged {process} -> {ip}:{port} ({status}). "
        f"Reason: {reason}. Radar risk score {score}/100."
    )
    if factors:
        message += f" Factors: {factors}."
    return {
        "event_id": _SAFE.sub("-", f"RADAR-{ip}-{port}"),
        "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_ip": ip,
        # Neutral labels only: never leak the real hostname/home location.
        "destination_host": "demo-node" if not scored.get("pid") else "radar-host",
        "user": "radar-sensor",
        "event_type": _event_type(scored),
        "raw_message": message[:500],
        "failed_attempts": 0,
        "abuse": score,
        "risk_score": score,
        "source": "3d-cyber-radar",
    }


def export_soc_events(connections, min_score: int = ALERT_THRESHOLD,
                      timestamp: str | None = None) -> list[dict]:
    """SOC events for every connection at/above ``min_score``, worst first."""
    events = []
    for conn in connections or []:
        if not isinstance(conn, dict):
            continue
        scored = _scored(conn)
        if scored["score"] >= min_score:
            events.append(_to_event(scored, timestamp))
    return sorted(events, key=lambda e: e["risk_score"], reverse=True)


def encode_soc_event(event: dict) -> str:
    """Base64url-encode one event for the SOC demo ``?radar_event=`` handoff."""
    raw = json.dumps(event, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def soc_handoff_url(event: dict) -> str:
    return f"{SOC_DEMO_URL}/?radar_event={encode_soc_event(event)}"
