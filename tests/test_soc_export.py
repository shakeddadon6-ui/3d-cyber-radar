"""Radar -> SOC export: format, filtering, privacy, frontend, packaging."""

import base64
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from demo_data import get_demo_telemetry
from soc_export import (connection_to_soc_event, encode_soc_event,
                        export_soc_events, soc_handoff_url)

ROOT = Path(__file__).resolve().parent.parent
SOC_FIELDS = {"event_id", "timestamp", "source_ip", "destination_host",
              "user", "event_type", "raw_message", "failed_attempts"}


class SocExportTests(unittest.TestCase):
    def setUp(self):
        self.conns = get_demo_telemetry(now=1_700_000_000)["connections"]

    def test_export_matches_soc_ingest_format(self):
        events = export_soc_events(self.conns, timestamp="2026-12-20T09:00:00Z")
        self.assertTrue(events)
        for event in events:
            self.assertTrue(SOC_FIELDS.issubset(event.keys()))
            self.assertGreaterEqual(event["risk_score"], 60)
            self.assertEqual(event["abuse"], event["risk_score"])
            self.assertEqual(event["source"], "3d-cyber-radar")
        scores = [e["risk_score"] for e in events]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_export_never_leaks_pid_or_location(self):
        conn = dict(self.conns[0], pid=4242, lat=11.11, lon=22.22)
        event = connection_to_soc_event(conn)
        blob = json.dumps(event)
        self.assertNotIn("4242", blob)
        self.assertNotIn("11.11", blob)
        self.assertEqual(event["destination_host"], "radar-host")

    def test_event_types(self):
        c2 = connection_to_soc_event(
            {"ip": "203.0.113.42", "port": 4444, "process": "demo-tor-probe",
             "status": "ESTABLISHED", "reason": "Simulated CTI Blocklist Match (C2/Botnet)"})
        self.assertEqual(c2["event_type"], "RADAR_C2_CONNECTION")
        self.assertEqual(c2["event_id"], "RADAR-203.0.113.42-4444")

    def test_handoff_url_roundtrips(self):
        event = export_soc_events(self.conns)[0]
        url = soc_handoff_url(event)
        self.assertTrue(url.startswith(
            "https://ai-soc-triage-agent.vercel.app/?radar_event="))
        encoded = url.split("radar_event=")[1]
        decoded = json.loads(base64.urlsafe_b64decode(
            encoded + "=" * (-len(encoded) % 4)))
        self.assertEqual(decoded, event)
        self.assertEqual(encode_soc_event(event), encoded)

    def test_export_endpoint_serves_demo_events(self):
        import server
        with mock.patch.dict(os.environ, {"RADAR_DEMO_MODE": "1"}):
            payload = server.export_soc()
        self.assertEqual(payload["source"], "3d-cyber-radar")
        self.assertTrue(payload["events"])
        self.assertTrue(all(e["risk_score"] >= 60 for e in payload["events"]))


class PlatformPackagingTests(unittest.TestCase):
    def test_version_changelog_readme_agree(self):
        version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(version, "1.1.1")
        self.assertIn(f"[{version}]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for marker in ("```mermaid", "docker compose up --build",
                       "ai-soc-triage-agent.vercel.app", "radar_event"):
            self.assertIn(marker, readme)

    def test_docker_is_safe_demo_by_default(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("RADAR_DEMO_MODE=1", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertNotIn("COPY .env", dockerfile)
        self.assertIn("cap_drop", compose)
        self.assertIn("read_only: true", compose)

    def test_frontend_handoff_buttons(self):
        html = "\n".join(
            (ROOT / "static" / name).read_text(encoding="utf-8")
            for name in ("index.html", "app.css", "app.js")
        )
        for marker in ("Send top threat to SOC Triage", "Export SOC JSON",
                       "sendToSoc", "exportSocJson", "radar_event",
                       "https://ai-soc-triage-agent.vercel.app"):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
