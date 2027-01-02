"""Stage-3 tests: explainable risk score + smart threshold alerts.

Run: python -m unittest discover -s tests -v
"""

import unittest

from demo_data import get_demo_telemetry
from risk import (
    ALERT_THRESHOLD,
    enrich,
    evaluate_alerts,
    explain_alert,
    score_connection,
)

BASE = {"process": "app", "ip": "192.0.2.1", "port": 443,
        "status": "ESTABLISHED", "city": "Example", "country": "Exampleland",
        "org": "Example Provider", "reason": "Verified Baseline"}


class RiskScoreTests(unittest.TestCase):
    def test_standard_connection_scores_low_with_explanation(self):
        result = score_connection(BASE)
        self.assertEqual(result["level"], "LOW")
        self.assertLess(result["score"], 25)
        labels = [f["label"] for f in result["factors"]]
        self.assertIn("Standard port", labels)

    def test_factors_sum_to_score_and_are_clamped(self):
        conn = {**BASE, "port": 4444, "reason": "CTI Blocklist Match (C2/Botnet)"}
        result = score_connection(conn)
        self.assertEqual(result["score"], 100)  # clamped, raw sum > 100
        self.assertEqual(result["level"], "HIGH")
        for factor in result["factors"]:
            self.assertTrue(factor["label"] and factor["detail"])

    def test_suspicious_port_and_syn_sent_raise_score(self):
        calm = score_connection(BASE)["score"]
        hostile = score_connection(
            {**BASE, "port": 22, "status": "SYN_SENT",
             "org": "Unknown Host"})["score"]
        self.assertGreater(hostile, calm + 50)

    def test_demo_connections_carry_score_and_factors(self):
        data = get_demo_telemetry(now=1_700_000_000)
        self.assertEqual(data["alert_threshold"], ALERT_THRESHOLD)
        for conn in data["connections"]:
            self.assertIn("score", conn)
            self.assertTrue(conn["risk_factors"])
            self.assertEqual(
                conn["score"],
                min(100, sum(f["points"] for f in conn["risk_factors"])))
        self.assertTrue(any(c["risk"] == "HIGH" for c in data["connections"]))


class SmartAlertTests(unittest.TestCase):
    def _conn(self, score):
        conn = enrich({**BASE, "port": 4444,
                       "reason": "CTI Blocklist Match (C2/Botnet)"})
        conn["score"] = score
        return conn

    def test_alert_fires_on_crossing_not_on_every_poll(self):
        alerts, prev = evaluate_alerts({}, [self._conn(90)])
        self.assertEqual(len(alerts), 1)
        alerts, prev = evaluate_alerts(prev, [self._conn(95)])
        self.assertEqual(alerts, [])  # already above: no repeat spam
        alerts, prev = evaluate_alerts(prev, [self._conn(10)])
        self.assertEqual(alerts, [])  # dropped below: re-arms
        alerts, _ = evaluate_alerts(prev, [self._conn(80)])
        self.assertEqual(len(alerts), 1)  # crosses again: alerts again

    def test_no_alert_below_threshold(self):
        alerts, _ = evaluate_alerts({}, [self._conn(ALERT_THRESHOLD - 1)])
        self.assertEqual(alerts, [])

    def test_explanation_is_plain_language(self):
        text = explain_alert(self._conn(90))
        self.assertIn("90/100", text)
        self.assertIn("app", text)
        self.assertIn("IP on the threat intelligence blocklist", text)

    def test_malformed_port_scores_as_unknown_not_crash(self):
        for bad_port in ("abc", None, "", object()):
            result = score_connection({"port": bad_port, "status": "ESTABLISHED"})
            self.assertEqual(result["score"], 5)  # baseline only

    def test_demo_alerts_only_for_high_scores(self):
        data = get_demo_telemetry(now=1_700_000_000)
        for alert in data["alerts"]:
            self.assertGreaterEqual(alert["score"], ALERT_THRESHOLD)
            self.assertTrue(alert["explanation"])


if __name__ == "__main__":
    unittest.main()
