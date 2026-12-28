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
    assert types == ["indicator", "ipv4-addr", "network-traffic",
                     "observed-data", "relationship"]
    indicator = bundle["objects"][0]
    assert indicator["spec_version"] == "2.1"
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.42']"
    assert indicator["confidence"] == 100
    rel = bundle["objects"][-1]
    assert rel["source_ref"] == indicator["id"]
    observed = next(o for o in bundle["objects"] if o["type"] == "observed-data")
    assert rel["target_ref"] == observed["id"]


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


def test_observed_data_uses_stix21_object_refs_not_objects_dict():
    # STIX 2.1 removed the observed-data "objects" dictionary (2.0 style);
    # SCOs are top-level bundle objects referenced via object_refs.
    bundle = export_stix_bundle([CONN], timestamp=TS)
    by_type = {o["type"]: o for o in bundle["objects"]}
    observed = by_type["observed-data"]
    assert "objects" not in observed
    assert set(observed["object_refs"]) == {by_type["ipv4-addr"]["id"],
                                             by_type["network-traffic"]["id"]}
    assert by_type["ipv4-addr"]["spec_version"] == "2.1"
    assert by_type["ipv4-addr"]["value"] == "203.0.113.42"
    assert by_type["network-traffic"]["spec_version"] == "2.1"
    assert by_type["network-traffic"]["dst_ref"] == by_type["ipv4-addr"]["id"]
    assert by_type["network-traffic"]["dst_port"] == 4444


def test_bundle_id_depends_on_content_not_only_object_count():
    other = dict(CONN, ip="198.51.100.7", process="other-proc")
    a = export_stix_bundle([CONN], timestamp=TS)
    b = export_stix_bundle([other], timestamp=TS)
    assert len(a["objects"]) == len(b["objects"])
    assert a["id"] != b["id"]
    # ...but re-exporting the same evidence stays deterministic.
    assert export_stix_bundle([CONN], timestamp=TS)["id"] == a["id"]


def test_malformed_port_and_score_do_not_crash_export():
    objects = connection_to_stix_objects(dict(CONN, port="not-a-port", score="high"))
    assert objects  # coerced, not a 500
    assert export_stix_bundle([dict(CONN, port=None, score=None)], timestamp=TS)
