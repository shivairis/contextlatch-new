import base64
import hashlib
import hmac
import importlib
import os
import struct
import tempfile
import time
import unittest
from unittest.mock import patch


def _totp(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (number % 1_000_000)


class FlaskHostDemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory(prefix="contextlatch-flask-test-")
        seed = "JBSWY3DPEHPK3PXP"
        environment = {
            "CONTEXTLATCH_FLASK_INSTANCE": cls.temp_dir.name,
            "CONTEXTLATCH_FLASK_DATABASE": os.path.join(cls.temp_dir.name, "host.sqlite3"),
            "CONTEXTLATCH_FLASK_USERNAME": "test-user",
            "CONTEXTLATCH_FLASK_PASSWORD": "test-password-only",
            "CONTEXTLATCH_FLASK_TOTP_SECRET": seed,
        }
        with patch.dict(os.environ, environment):
            cls.host = importlib.import_module("examples.flask_host_demo")
        cls.seed = seed

    @classmethod
    def tearDownClass(cls):
        cls.temp_dir.cleanup()

    def test_host_authentication_and_adapter_block_changed_browser(self):
        client = self.host.app.test_client()
        origin = {"Origin": "http://127.0.0.1:8011"}
        counter = int(time.time() // 30)
        response = client.post(
            "/login",
            base_url="http://127.0.0.1:8011",
            headers=origin,
            json={"username": "test-user", "password": "test-password-only",
                  "code": _totp(self.seed, counter)},
        )
        self.assertEqual(response.status_code, 200)

        allowed = client.post("/account/transfer", base_url="http://127.0.0.1:8011", headers=origin)
        self.assertEqual(allowed.status_code, 200)
        self.assertTrue(allowed.json["route_reached"])

        challenged = client.post(
            "/account/transfer", base_url="http://127.0.0.1:8011",
            headers={**origin, "User-Agent": "Firefox/130.0"},
        )
        self.assertEqual(challenged.status_code, 428)
        self.assertEqual(challenged.json["code"], "STEP_UP_REQUIRED")

    def test_host_rejects_cross_origin_state_changes(self):
        client = self.host.app.test_client()
        response = client.post(
            "/login", base_url="http://127.0.0.1:8011",
            headers={"Origin": "http://attacker.example"},
            json={"username": "test-user", "password": "wrong", "code": "000000"},
        )
        self.assertEqual(response.status_code, 403)

    def test_demo_database_records_applied_schema_migrations(self):
        with self.host._connect() as db:
            versions = [row["version"] for row in db.execute(
                "SELECT version FROM host_schema_migrations ORDER BY version"
            )]
        self.assertEqual(versions, [1, 2])


if __name__ == "__main__":
    unittest.main()
