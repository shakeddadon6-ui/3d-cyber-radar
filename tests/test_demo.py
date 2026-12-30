"""Demo-mode tests: synthetic traffic, neutral node, kill disabled, offline.

Run: python -m unittest discover -s tests -v
"""

import ipaddress
import os
import unittest
from pathlib import Path
from unittest import mock

import server
from demo_data import DEMO_HOME, get_demo_telemetry
from fastapi import HTTPException

DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
]
DEMO_ENV = {"RADAR_DEMO_MODE": "1"}


class DemoTelemetryTests(unittest.TestCase):
    def test_demo_ips_are_documentation_ranges_and_pid_zero(self):
        data = get_demo_telemetry(now=1_700_000_000)
        self.assertTrue(data["demo"])
        self.assertGreaterEqual(len(data["connections"]), 8)
        for conn in data["connections"]:
            ip = ipaddress.ip_address(conn["ip"])
            self.assertTrue(any(ip in net for net in DOC_NETS), conn["ip"])
            self.assertEqual(conn["pid"], 0)  # nothing killable
            self.assertIn("synthetic", conn["org"].lower())

    def test_demo_home_is_neutral(self):
        self.assertEqual(DEMO_HOME["city"], "Demo Node")
        self.assertEqual(get_demo_telemetry(now=0)["home"], DEMO_HOME)

    def test_telemetry_endpoint_serves_demo_without_host_sockets(self):
        env = {**DEMO_ENV, "RADAR_HOME_LAT": "11.11", "RADAR_HOME_LON": "22.22",
               "RADAR_HOME_CITY": "Should Not Leak"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            server.psutil, "net_connections"
        ) as sockets, mock.patch.object(server.requests, "get") as net:
            data = server.get_live_telemetry()
        sockets.assert_not_called()
        net.assert_not_called()
        self.assertTrue(data["demo"])
        self.assertEqual(data["home"]["city"], "Demo Node")  # env home ignored


class DemoAutoHostedTests(unittest.TestCase):
    def test_vercel_defaults_to_demo(self):
        with mock.patch.dict(os.environ, {"VERCEL": "1"}, clear=True):
            self.assertTrue(server.is_demo_mode())

    def test_explicit_opt_out_wins_on_vercel(self):
        env = {"VERCEL": "1", "RADAR_DEMO_MODE": "0"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertFalse(server.is_demo_mode())


class DemoKillDisabledTests(unittest.TestCase):
    def test_kill_auth_rejected_in_demo_even_with_token(self):
        env = {**DEMO_ENV, "RADAR_ADMIN_TOKEN": "test-only-token"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="test-only-token")
        self.assertEqual(ctx.exception.status_code, 403)

    def test_terminate_handler_refuses_in_demo(self):
        with mock.patch.dict(os.environ, DEMO_ENV, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.terminate_process(12345)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_cti_refresh_is_offline_in_demo(self):
        with mock.patch.dict(os.environ, DEMO_ENV, clear=True), mock.patch.object(
            server.requests, "get"
        ) as net:
            server.refresh_threat_intel()
        net.assert_not_called()


class DemoFrontendTests(unittest.TestCase):
    def test_frontend_has_no_hardcoded_home_location(self):
        html = "\n".join(
            Path(p).read_text(encoding="utf-8")
            for p in ("static/index.html", "static/app.css", "static/app.js")
        )
        self.assertNotIn("Rishon", html)
        self.assertIn("demoTelemetry", html)          # static-hosting fallback
        self.assertIn("Demo — disabled", html)        # kill hidden in demo
        self.assertIn("SYNTHETIC DEMO", html)


if __name__ == "__main__":
    unittest.main()
