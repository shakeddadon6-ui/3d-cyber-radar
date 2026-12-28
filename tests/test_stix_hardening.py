"""v59 stage-2 goose QA: FAIL-before-fix regression tests for Radar.

Source of defects: approvals/recheck-2026-12-28-radar-reviewer.md
(production snapshot stix_export.py sha256 26fcc3e4...).
These tests encode the DESIRED post-fix behaviour; on the current
production code they must FAIL (that is the point of this stage).
Production code is not modified here.

Run:  python3 -m unittest discover -s tests -v   (from work-radar/)
"""
import math
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stix_export import connection_to_stix_objects, export_stix_bundle

CONN = {
    "ip": "203.0.113.42", "port": 4444, "process": "demo-tor-probe",
    "status": "ESTABLISHED", "reason": "CTI Blocklist Match (C2/Botnet)",
    "score": 100, "pid": 4242,
}
TS = "2026-12-20T14:30:00Z"


class TestInfDoesNotCrash(unittest.TestCase):
    """Recheck: score/port=inf raise OverflowError in _safe_int."""

    def test_inf_score_does_not_crash(self):
        for bad in (math.inf, -math.inf, math.nan):
            with self.subTest(score=bad):
                objects = connection_to_stix_objects(dict(CONN, score=bad))
                self.assertTrue(objects)
                confidence = objects[0]["confidence"]
                self.assertGreaterEqual(confidence, 0)
                self.assertLessEqual(confidence, 100)

    def test_inf_port_does_not_crash(self):
        for bad in (math.inf, -math.inf, math.nan):
            with self.subTest(port=bad):
                objects = connection_to_stix_objects(dict(CONN, port=bad))
                self.assertTrue(objects)
                traffic = next(o for o in objects
                               if o["type"] == "network-traffic")
                self.assertGreaterEqual(traffic["dst_port"], 0)
                self.assertLessEqual(traffic["dst_port"], 65535)

    def test_inf_in_bundle_does_not_crash(self):
        bundle = export_stix_bundle(
            [dict(CONN, score=math.inf), dict(CONN, port=math.inf)],
            timestamp=TS)
        self.assertEqual(bundle["type"], "bundle")


class TestNonDictConnection(unittest.TestCase):
    """Recheck: non-dict connection raises AttributeError."""

    def test_non_dict_single_returns_empty(self):
        for bad in ("not-a-dict", None, 42, ["ip"], 3.5):
            with self.subTest(conn=repr(bad)):
                self.assertEqual(connection_to_stix_objects(bad), [])

    def test_non_dict_in_bundle_skipped_valid_kept(self):
        bundle = export_stix_bundle(
            ["junk", None, 42, CONN], timestamp=TS)
        self.assertEqual(len(bundle["objects"]), 5)


class TestDuplicateConnectionIds(unittest.TestCase):
    """Recheck ground truth: duplicate connection = 10 objects / 5 ids."""

    def test_duplicate_connection_ids_unique(self):
        bundle = export_stix_bundle([CONN, dict(CONN)], timestamp=TS)
        ids = [o["id"] for o in bundle["objects"]]
        self.assertEqual(len(ids), len(set(ids)),
                         f"duplicate STIX ids in bundle: {ids}")


class TestBoolNotCoercedToOne(unittest.TestCase):
    """Recheck ground truth: bool score/port coerced to 1."""

    def test_bool_score_and_port_not_one(self):
        objects = connection_to_stix_objects(
            dict(CONN, score=True, port=True))
        self.assertTrue(objects)
        self.assertEqual(objects[0]["confidence"], 0)
        traffic = next(o for o in objects if o["type"] == "network-traffic")
        self.assertEqual(traffic["dst_port"], 0)


class TestSanityExistingBehaviour(unittest.TestCase):
    """Guard: normal path still works (so FAILs above are real defects,
    not a broken harness)."""

    def test_normal_conn_exports_five_objects(self):
        bundle = export_stix_bundle([CONN], timestamp=TS)
        self.assertEqual(len(bundle["objects"]), 5)
        self.assertEqual(bundle["objects"][0]["confidence"], 100)


if __name__ == "__main__":
    unittest.main()
