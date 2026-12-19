"""Basic security/config tests. Run: python -m unittest discover -s tests -v"""

import os
import unittest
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

    def test_missing_token_rejected(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token()
        self.assertEqual(ctx.exception.status_code, 401)

    def test_wrong_token_rejected(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            with self.assertRaises(HTTPException) as ctx:
                server.require_admin_token(x_admin_token="wrong")
        self.assertEqual(ctx.exception.status_code, 401)

    def test_correct_token_accepted_via_header_and_bearer(self):
        with mock.patch.dict(os.environ, {"RADAR_ADMIN_TOKEN": "s3cret-test"}):
            server.require_admin_token(x_admin_token="s3cret-test")
            server.require_admin_token(authorization="Bearer s3cret-test")

    def test_system_pid_still_protected_after_auth(self):
        # Auth is a route dependency; the handler itself must still refuse pid<=4.
        with self.assertRaises(HTTPException) as ctx:
            server.terminate_process(1)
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


if __name__ == "__main__":
    unittest.main()


class TestHelpers(unittest.TestCase):
    def test_is_public_ip(self):
        self.assertTrue(server.is_public_ip("8.8.8.8"))
        self.assertFalse(server.is_public_ip("192.168.1.1"))
        self.assertFalse(server.is_public_ip("127.0.0.1"))
        self.assertFalse(server.is_public_ip("not-an-ip"))

    def test_home_coords_neutral_default(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            coords = server.get_home_coords()
        self.assertEqual(coords["lat"], 0.0)
        self.assertEqual(coords["lon"], 0.0)
