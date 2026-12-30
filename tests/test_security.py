"""Basic security/config tests. Run: python -m unittest discover -s tests -v"""

import os
import re
import unittest
from pathlib import Path
from unittest import mock

# Importing server starts a background CTI thread; it fails soft offline.
import server
from fastapi import HTTPException


class AdminTokenTests(unittest.TestCase):
    def test_kill_auth_disabled_when_token_not_configured(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="anything")
        self.assertEqual(ctx.exception.status_code, 503)

    def test_kill_auth_disabled_when_token_whitespace_only(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "   \t  "}, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="   \t  ")
        self.assertEqual(ctx.exception.status_code, 503)

    def test_missing_token_rejected(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token()
        self.assertEqual(ctx.exception.status_code, 401)

    def test_missing_token_sets_www_authenticate_header(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token()
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.headers, {"WWW-Authenticate": "Bearer"})

    def test_wrong_token_rejected(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="wrong")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_non_ascii_token_rejected_with_401(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}, clear=True):
            for kwargs in (
                {"x_admin_token": "\u05e1\u05d5\u05d3"},
                {"authorization": "Bearer \u05e1\u05d5\u05d3"},
            ):
                with self.assertRaises(HTTPException) as ctx:
                    server.require_admin_token(**kwargs)
                self.assertEqual(ctx.exception.status_code, 401)
                self.assertEqual(ctx.exception.headers, {"WWW-Authenticate": "Bearer"})

        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "\u05e1\u05d5\u05d3"}, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="wrong")
            self.assertEqual(ctx.exception.status_code, 401)
            server.require_admin_token(x_admin_token="\u05e1\u05d5\u05d3")

    def test_correct_token_accepted_via_header_and_bearer(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            server.require_admin_token(x_admin_token="s3cret-test")
            server.require_admin_token(authorization="Bearer s3cret-test")

    def test_demo_mode_blocks_auth_and_kill(self):
        env = {"RADAR_DEMO_MODE": "1", "RADAR_ADMIN_TOKEN": "s3cret-test"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="s3cret-test")
            self.assertEqual(ctx.exception.status_code, 403)
            with self.assertRaises(HTTPException) as ctx:
                server.terminate_process(99999)
            self.assertEqual(ctx.exception.status_code, 403)

    def test_system_pid_still_protected_after_auth(self):
        # Auth is a route dependency; the handler itself must still refuse pid<=4.
        with self.assertRaises(HTTPException) as ctx:
            server.terminate_process(1)
        self.assertEqual(ctx.exception.status_code, 403)

    def test_self_pid_protected_after_auth(self):
        with mock.patch.dict(os.environ, {"RADAR_DEMO_MODE": "0"}, clear=True):
            with self.assertRaises(HTTPException) as ctx:
                server.terminate_process(os.getpid())
        self.assertEqual(ctx.exception.status_code, 403)


class HomeCoordsTests(unittest.TestCase):
    def test_neutral_defaults(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            home = server.get_home_coords()
        self.assertEqual((home["lat"], home["lon"]), (0.0, 0.0))

    def test_env_override(self):
        env = {
            "RADAR_HOME_LAT": "10.5",
            "RADAR_HOME_LON": "-20.25",
            "RADAR_HOME_CITY": "Example City",
            "RADAR_HOME_COUNTRY": "Exampleland",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            home = server.get_home_coords()
        self.assertEqual(home, {"lat": 10.5, "lon": -20.25,
                                "city": "Example City", "country": "Exampleland"})

    def test_invalid_float_falls_back(self):
        with mock.patch.dict(os.environ, {"RADAR_HOME_LAT": "not-a-number"}, clear=True):
            self.assertEqual(server.get_home_coords()["lat"], 0.0)

    def test_whitespace_env_uses_default(self):
        env = {"RADAR_HOME_LAT": "   ", "RADAR_HOME_LON": "\t"}
        with mock.patch.dict(os.environ, env, clear=True):
            home = server.get_home_coords()
        self.assertEqual((home["lat"], home["lon"]), (0.0, 0.0))

    def test_non_finite_and_out_of_range_reset_both_coords(self):
        bad_envs = [
            {"RADAR_HOME_LAT": "nan", "RADAR_HOME_LON": "34.8"},
            {"RADAR_HOME_LAT": "inf", "RADAR_HOME_LON": "34.8"},
            {"RADAR_HOME_LAT": "-inf", "RADAR_HOME_LON": "34.8"},
            {"RADAR_HOME_LAT": "91.0", "RADAR_HOME_LON": "34.8"},
            {"RADAR_HOME_LAT": "-91.0", "RADAR_HOME_LON": "34.8"},
            {"RADAR_HOME_LAT": "32.0", "RADAR_HOME_LON": "181.0"},
            {"RADAR_HOME_LAT": "32.0", "RADAR_HOME_LON": "-181.0"},
        ]
        for env in bad_envs:
            with self.subTest(env=env):
                with mock.patch.dict(os.environ, env, clear=True):
                    home = server.get_home_coords()
                self.assertEqual((home["lat"], home["lon"]), (0.0, 0.0))


class TestHelpers(unittest.TestCase):
    def test_is_public_ip(self):
        self.assertTrue(server.is_public_ip("8.8.8.8"))
        self.assertFalse(server.is_public_ip("192.168.1.1"))
        self.assertFalse(server.is_public_ip("127.0.0.1"))
        self.assertFalse(server.is_public_ip("not-an-ip"))

    def test_is_public_ip_edge_cases(self):
        for ip in ("8.8.8.8", "1.1.1.1", "::ffff:8.8.8.8", "2001:4860:4860::8888"):
            with self.subTest(public=ip):
                self.assertTrue(server.is_public_ip(ip))
        for ip in (
            "100.64.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
        ):
            with self.subTest(non_public=ip):
                self.assertFalse(server.is_public_ip(ip))

    def test_home_coords_neutral_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            coords = server.get_home_coords()
        self.assertEqual(coords["lat"], 0.0)
        self.assertEqual(coords["lon"], 0.0)


class FrontendSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        static_dir = Path(__file__).resolve().parent.parent / "static"
        cls.html = "\n".join(
            (static_dir / name).read_text(encoding="utf-8")
            for name in ("index.html", "app.css", "app.js")
        )

    def test_kill_clears_token_on_401_and_503(self):
        self.assertIn("res.status === 401 || res.status === 503", self.html)
        self.assertIn("sessionStorage.removeItem('radarAdminToken')", self.html)

    def test_no_unsafe_html_sinks(self):
        for sink in ("innerHTML", "outerHTML", "document.write("):
            self.assertNotIn(sink, self.html)

    def test_globe_script_has_sri(self):
        match = re.search(
            r'<script[^>]*globe\.gl@2\.46\.2/dist/globe\.gl\.min\.js[^>]*>',
            self.html,
        )
        self.assertIsNotNone(match)
        tag = match.group(0)
        self.assertIn('integrity="sha384-', tag)
        self.assertIn('crossorigin="anonymous"', tag)


if __name__ == "__main__":
    unittest.main()
