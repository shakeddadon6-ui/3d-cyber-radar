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
import json
import re
from datetime import datetime, timezone

from risk import ALERT_THRESHOLD, enrich

SOC_DEMO_URL = "https://ai-soc-triage-agent.vercel.app"
_SAFE = re.compile(r"[^A-Za-z0-9_.:-]+")


def _clean(value, limit=120, default=""):
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _event_type(conn: dict) -> str:
    reason = str(conn.get("reason") or "").lower()
    port = int(conn.get("port") or 0)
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
    scored = conn if isinstance(conn.get("score"), (int, float)) else enrich(conn)
    score = max(0, min(100, int(scored.get("score") or 0)))
    ip = _clean(scored.get("ip"), 45, "0.0.0.0")
    port = int(scored.get("port") or 0)
    process = _clean(scored.get("process"), 60, "unknown-process")
    status = _clean(scored.get("status"), 20, "ESTABLISHED")
    reason = _clean(scored.get("reason"), 120, "High risk score")
    factors = ", ".join(
        f"{_clean(f.get('label'), 40)} +{int(f.get('points') or 0)}"
        for f in scored.get("risk_factors", [])
        if isinstance(f, dict) and int(f.get("points") or 0) > 0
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
        scored = conn if isinstance(conn.get("score"), (int, float)) else enrich(conn)
        if int(scored.get("score") or 0) >= min_score:
            events.append(connection_to_soc_event(scored, timestamp=timestamp))
    return sorted(events, key=lambda e: e["risk_score"], reverse=True)


def encode_soc_event(event: dict) -> str:
    """Base64url-encode one event for the SOC demo ``?radar_event=`` handoff."""
    raw = json.dumps(event, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def soc_handoff_url(event: dict) -> str:
    return f"{SOC_DEMO_URL}/?radar_event={encode_soc_event(event)}"
