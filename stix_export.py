"""Export suspicious radar connections as a STIX 2.1 bundle.

STIX is the threat-intelligence interchange format SOC tooling actually
speaks (MISP, OpenCTI, Sentinel TAXII feeds). This module maps each scored
radar connection onto:

- an ``indicator`` (STIX pattern for the remote IPv4 + port),
- ``ipv4-addr`` / ``network-traffic`` SCOs as top-level bundle objects,
  referenced from an ``observed-data`` via ``object_refs`` (STIX 2.1
  removed the 2.0 ``objects`` dictionary inside observed-data),
- a ``relationship`` (``based-on``) linking the indicator to the
  observed-data.

IDs are deterministic (uuid5 over the evidence), so re-exporting the same
connection yields the same bundle — diffable and deduplicable downstream.
The bundle ID hashes the IDs of the objects it contains, so two different
exports never collide just because they hold the same number of objects.
Privacy/security: no PID, no home coordinates, no tokens; strings capped
and stripped of control characters. Pure and offline.
"""

import ipaddress
import re
import uuid
from datetime import datetime, timezone

from risk import ALERT_THRESHOLD, enrich

_NAMESPACE = uuid.UUID("6f1c2a44-9b3d-4e21-8a77-3d5c1e0b42f1")
_SAFE = re.compile(r"[^A-Za-z0-9_.:-]+")


def _clean(value, limit=120, default=""):
    text = str(value if value is not None else default)
    text = "".join(ch for ch in text if ch.isprintable()).strip()
    return text[:limit] or default


def _id(kind: str, seed: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, seed)}"


def _safe_int(value, default=0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _valid_ip(value) -> str | None:
    try:
        return str(ipaddress.IPv4Address(_clean(value, 45)))
    except ValueError:
        return None


def connection_to_stix_objects(conn: dict, timestamp: str | None = None) -> list[dict]:
    """STIX objects for one scored connection; [] if the IP is not valid IPv4."""
    if not isinstance(conn, dict):
        return []
    
    score_val = conn.get("score")
    if isinstance(score_val, bool):
        scored = dict(conn, score=0)
    elif isinstance(score_val, (int, float)):
        scored = conn
    else:
        scored = enrich(conn)

    ip = _valid_ip(scored.get("ip"))
    if ip is None:
        return []
    port = max(0, min(65535, _safe_int(scored.get("port"))))
    score = max(0, min(100, _safe_int(scored.get("score"))))
    process = _clean(scored.get("process"), 60, "unknown-process")
    reason = _clean(scored.get("reason"), 120, "High risk score")
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seed = f"{ip}:{port}:{process}"

    indicator_id = _id("indicator", seed)
    observed_id = _id("observed-data", seed)
    ipv4_id = _id("ipv4-addr", seed)
    traffic_id = _id("network-traffic", seed)
    return [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": ts,
            "modified": ts,
            "name": f"3D Cyber Radar: {process} -> {ip}:{port}",
            "description": f"{reason}. Explainable radar risk score {score}/100.",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix",
            "valid_from": ts,
            "confidence": score,
            "labels": ["3d-cyber-radar", _SAFE.sub("-", reason.lower())[:48]],
        },
        {
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": ipv4_id,
            "value": ip,
        },
        {
            "type": "network-traffic",
            "spec_version": "2.1",
            "id": traffic_id,
            "dst_ref": ipv4_id,
            "dst_port": port,
            "protocols": ["tcp"],
        },
        {
            "type": "observed-data",
            "spec_version": "2.1",
            "id": observed_id,
            "created": ts,
            "modified": ts,
            "first_observed": ts,
            "last_observed": ts,
            "number_observed": 1,
            "object_refs": [ipv4_id, traffic_id],
        },
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": _id("relationship", seed),
            "created": ts,
            "modified": ts,
            "relationship_type": "based-on",
            "source_ref": indicator_id,
            "target_ref": observed_id,
        },
    ]


def export_stix_bundle(connections, min_score: int = ALERT_THRESHOLD,
                       timestamp: str | None = None) -> dict:
    """A STIX 2.1 bundle of every connection at/above ``min_score``."""
    objects_map: dict[str, dict] = {}
    for conn in connections or []:
        if not isinstance(conn, dict):
            continue
        
        score_val = conn.get("score")
        if isinstance(score_val, bool):
            scored = dict(conn, score=0)
        elif isinstance(score_val, (int, float)):
            scored = conn
        else:
            scored = enrich(conn)

        if _safe_int(scored.get("score")) >= min_score:
            for obj in connection_to_stix_objects(scored, timestamp=timestamp):
                objects_map[obj["id"]] = obj
    
    objects = list(objects_map.values())
    bundle_seed = ",".join(sorted(objects_map.keys())) or "radar-empty"
    return {"type": "bundle", "id": _id("bundle", bundle_seed),
            "objects": objects}
