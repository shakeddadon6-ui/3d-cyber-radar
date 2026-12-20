"""Export suspicious radar connections as a STIX 2.1 bundle.

STIX is the threat-intelligence interchange format SOC tooling actually
speaks (MISP, OpenCTI, Sentinel TAXII feeds). This module maps each scored
radar connection onto:

- an ``indicator`` (STIX pattern for the remote IPv4 + port),
- an ``observed-data`` wrapping ``ipv4-addr`` / ``network-traffic`` SCOs,
- a ``relationship`` (``based-on``) linking the two.

IDs are deterministic (uuid5 over the evidence), so re-exporting the same
connection yields the same bundle — diffable and deduplicable downstream.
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


def _valid_ip(value) -> str | None:
    try:
        return str(ipaddress.IPv4Address(_clean(value, 45)))
    except ValueError:
        return None


def connection_to_stix_objects(conn: dict, timestamp: str | None = None) -> list[dict]:
    """STIX objects for one scored connection; [] if the IP is not valid IPv4."""
    scored = conn if isinstance(conn.get("score"), (int, float)) else enrich(conn)
    ip = _valid_ip(scored.get("ip"))
    if ip is None:
        return []
    port = max(0, min(65535, int(scored.get("port") or 0)))
    score = max(0, min(100, int(scored.get("score") or 0)))
    process = _clean(scored.get("process"), 60, "unknown-process")
    reason = _clean(scored.get("reason"), 120, "High risk score")
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seed = f"{ip}:{port}:{process}"

    indicator_id = _id("indicator", seed)
    observed_id = _id("observed-data", seed)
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
            "type": "observed-data",
            "spec_version": "2.1",
            "id": observed_id,
            "created": ts,
            "modified": ts,
            "first_observed": ts,
            "last_observed": ts,
            "number_observed": 1,
            "objects": {
                "0": {"type": "ipv4-addr", "value": ip},
                "1": {
                    "type": "network-traffic",
                    "dst_ref": "0",
                    "dst_port": port,
                    "protocols": ["tcp"],
                    "extensions": {"socket-ext": {"is_listening": False}},
                },
            },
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
    objects: list[dict] = []
    for conn in connections or []:
        scored = conn if isinstance(conn.get("score"), (int, float)) else enrich(conn)
        if int(scored.get("score") or 0) >= min_score:
            objects.extend(connection_to_stix_objects(scored, timestamp=timestamp))
    return {"type": "bundle", "id": _id("bundle", f"radar-{len(objects)}"),
            "objects": objects}
