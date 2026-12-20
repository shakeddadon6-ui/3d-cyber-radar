"""STIX 2.1 export: radar evidence in the format SOC tooling ingests."""

from stix_export import connection_to_stix_objects, export_stix_bundle

CONN = {
    "ip": "203.0.113.42", "port": 4444, "process": "demo-tor-probe",
    "status": "ESTABLISHED", "reason": "CTI Blocklist Match (C2/Botnet)",
    "score": 100, "pid": 4242,
}
TS = "2026-12-20T14:30:00Z"


def test_bundle_shape_and_objects():
    bundle = export_stix_bundle([CONN], timestamp=TS)
    assert bundle["type"] == "bundle"
    types = [o["type"] for o in bundle["objects"]]
    assert types == ["indicator", "observed-data", "relationship"]
    indicator = bundle["objects"][0]
    assert indicator["spec_version"] == "2.1"
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.42']"
    assert indicator["confidence"] == 100
    rel = bundle["objects"][2]
    assert rel["source_ref"] == indicator["id"]
    assert rel["target_ref"] == bundle["objects"][1]["id"]


def test_ids_are_deterministic():
    a = export_stix_bundle([CONN], timestamp=TS)
    b = export_stix_bundle([CONN], timestamp=TS)
    assert [o["id"] for o in a["objects"]] == [o["id"] for o in b["objects"]]


def test_no_pid_or_home_leak():
    blob = str(export_stix_bundle([CONN], timestamp=TS))
    assert "4242" not in blob
    assert "pid" not in blob.lower()


def test_below_threshold_and_invalid_ip_skipped():
    low = dict(CONN, score=10)
    assert export_stix_bundle([low], timestamp=TS)["objects"] == []
    assert connection_to_stix_objects(dict(CONN, ip="not-an-ip")) == []
    assert connection_to_stix_objects(dict(CONN, ip="::1")) == []
