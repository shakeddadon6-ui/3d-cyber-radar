"""Explainable risk scoring and smart threshold alerts.

Pure, deterministic, offline logic shared by the live telemetry path and the
synthetic demo. Every score is the sum of named factors so the UI (and a
human) can see exactly *why* a process/connection scored what it did —
no black box, no external data, no secrets.
"""

SUSPICIOUS_PORTS = {22, 23, 3389, 4444, 5555, 6667, 8080, 9001}
STANDARD_PORTS = {53, 80, 123, 443, 993, 995, 587, 465}
ALERT_THRESHOLD = 60  # score at/above which a smart alert fires


def _factor(label: str, points: int, detail: str) -> dict:
    return {"label": label, "points": points, "detail": detail}


def score_connection(conn: dict, cti_match: bool = False) -> dict:
    """Return {score, level, factors} for one connection dict.

    Factors are additive and clamped to 0..100. `cti_match` is passed in by
    the caller (live blocklist lookup, or the demo's simulated match flag in
    the reason text) so this module never touches the network.
    """
    try:
        port = int(conn.get("port") or 0)
    except (TypeError, ValueError):
        port = 0  # malformed port (e.g. "abc") scores as unknown, never crashes
    status = str(conn.get("status") or "").upper()
    reason = str(conn.get("reason") or "")
    if "CTI Blocklist" in reason:
        cti_match = True

    factors = [_factor("Baseline", 5, "Any outbound connection starts at 5.")]
    if cti_match:
        factors.append(_factor(
            "CTI blocklist match", 55,
            "Remote address is on a known C2/botnet blocklist."))
    if port in SUSPICIOUS_PORTS:
        factors.append(_factor(
            "High-risk port", 50,
            f"Port {port} is commonly used for remote access / C2."))
    elif port in STANDARD_PORTS:
        factors.append(_factor(
            "Standard port", 0,
            f"Port {port} is a normal service port (web/DNS/mail/time)."))
    elif port:
        factors.append(_factor(
            "Non-standard port", 25,
            f"Port {port} is not a common service port."))
    if status == "SYN_SENT":
        factors.append(_factor(
            "Repeated connection attempts", 15,
            "Connection is stuck in SYN_SENT (scanning/brute-force pattern)."))
    org = str(conn.get("org") or "").lower()
    if any(k in org for k in ("unknown", "bulletproof", "botnet")):
        factors.append(_factor(
            "Untrusted provider", 10,
            "Hosting provider has a poor reputation / unknown owner."))

    score = max(0, min(100, sum(f["points"] for f in factors)))
    level = "HIGH" if score >= ALERT_THRESHOLD else ("MEDIUM" if score >= 25 else "LOW")
    return {"score": score, "level": level, "factors": factors}


def enrich(conn: dict, cti_match: bool = False) -> dict:
    """Copy of `conn` with score/risk/risk_factors attached."""
    result = score_connection(conn, cti_match=cti_match)
    out = dict(conn)
    out["score"] = result["score"]
    out["risk"] = result["level"]
    out["risk_factors"] = result["factors"]
    return out


def connection_key(conn: dict) -> str:
    return f"{conn.get('process','')}|{conn.get('ip','')}|{conn.get('port','')}"


def explain_alert(conn: dict, threshold: int = ALERT_THRESHOLD) -> str:
    """One plain-language sentence: what crossed, and the top reasons."""
    top = sorted(conn.get("risk_factors", []),
                 key=lambda f: f["points"], reverse=True)
    reasons = [f["label"].lower() for f in top if f["points"] > 0][:2]
    why = " and ".join(reasons) if reasons else "its risk factors"
    return (
        f"{conn.get('process', 'A process')} talking to "
        f"{conn.get('city', 'an unknown place')}, {conn.get('country', '')} "
        f"scored {conn.get('score', 0)}/100 (alert threshold {threshold}) "
        f"because of {why}. Worth a look before trusting it."
    )


def evaluate_alerts(previous_scores: dict, connections: list,
                    threshold: int = ALERT_THRESHOLD) -> tuple:
    """Smart alerts: fire only when a connection *crosses* the threshold.

    `previous_scores` maps connection_key -> last score. A connection that
    was already above the threshold does not re-alert; one that drops below
    and crosses again does. Returns (alerts, new_previous_scores).
    """
    alerts = []
    current = {}
    for conn in connections:
        key = connection_key(conn)
        score = int(conn.get("score") or 0)
        current[key] = score
        was = previous_scores.get(key)
        if score >= threshold and (was is None or was < threshold):
            alerts.append({
                "key": key,
                "process": conn.get("process"),
                "ip": conn.get("ip"),
                "port": conn.get("port"),
                "city": conn.get("city"),
                "country": conn.get("country"),
                "score": score,
                "threshold": threshold,
                "explanation": explain_alert(conn, threshold),
            })
    return alerts, current
