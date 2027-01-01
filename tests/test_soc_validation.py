"""Offline tests for telemetry exported to SOC."""

import unittest
from ipaddress import IPv4Address

from soc_export import connection_to_soc_event, export_soc_events


class ExportValidationTests(unittest.TestCase):
    def test_address_is_never_repaired_or_truncated(self):
        for ip in ("192.0.\u200b2.1", "fe80::1%eth0",
                   "ffff:ffff:ffff:ffff:ffff:ffff:192.168.100.100x"):
            with self.subTest(ip=ip):
                event = connection_to_soc_event({"ip": ip, "score": 80})
                self.assertEqual(event["source_ip"], str(IPv4Address(0)))
        self.assertEqual(connection_to_soc_event({"ip": "2001:db8::a"})["source_ip"],
                         "2001:db8::a")

    def test_bad_score_cannot_abort_batch(self):
        good = {"score": 85, "ip": "192.0.2.1", "port": 443}
        for score in (float("inf"), float("nan"), False, None):
            with self.subTest(score=score):
                events = export_soc_events([None, dict(good, score=score), good])
                self.assertEqual([e["abuse"] for e in events], [85])

    def test_invalid_fields_do_not_discard_high_score(self):
        for factors in (None, [None, {"points": float("nan")}], 3):
            with self.subTest(factors=factors):
                event = connection_to_soc_event({
                    "score": 123, "port": float("inf"), "ip": "192.0.2.1",
                    "risk_factors": factors, "process": {"pid": 4242},
                })
                self.assertEqual(event["abuse"], 100)
                self.assertEqual(event["event_id"], "RADAR-192.0.2.1-0")
                self.assertNotIn("4242", event["raw_message"])

    def test_port_whitespace_cannot_abort_batch(self):
        alert = {"ip": "192.0.2.2", "port": 22, "score": 85}
        for port in ("\x1c443", "443\x1f"):
            with self.subTest(port=port):
                low = {"ip": "192.0.2.1", "port": port, "score": 10}
                events = export_soc_events([low, alert])
                self.assertEqual([e["event_id"] for e in events], ["RADAR-192.0.2.2-22"])
                self.assertEqual(connection_to_soc_event(low)["event_id"], "RADAR-192.0.2.1-443")
