import base64
import hashlib
import hmac
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARTNER_SECRET = "integration-partner-signing-secret-with-more-than-32-bytes"
SHOP_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0) AppleWebKit/537.36 "
    "Chrome/122.0.0.0 Safari/537.36"
)
CHANGED_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0; rv:122.0) "
    "Gecko/20100101 Firefox/122.0"
)


def _port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _totp(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (number % 1_000_000)


class PartnerShopEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="contextlatch-partner-test-")
        cls.console_port = _port()
        cls.shop_port = _port()
        cls.console_url = "http://127.0.0.1:{}".format(cls.console_port)
        cls.shop_url = "http://127.0.0.1:{}".format(cls.shop_port)
        cls.database = Path(cls.directory.name) / "console.sqlite3"
        environment = os.environ.copy()
        environment.update({
            "CONTEXTLATCH_ENV": "local",
            "CONTEXTLATCH_INSTANCE": cls.directory.name,
            "CONTEXTLATCH_DATABASE": str(cls.database),
            "CONTEXTLATCH_SECRET_KEY": "partner-e2e-console-secret-key-never-use-outside-tests",
            "CONTEXTLATCH_PARTNER_SECRET": PARTNER_SECRET,
            "CONTEXTLATCH_CONTROL_URL": cls.console_url,
            "CONTEXTLATCH_SHOP_DATABASE": str(Path(cls.directory.name) / "shop.sqlite3"),
            "CONTEXTLATCH_SHOP_COOKIE_KEY": "partner-e2e-shop-cookie-secret-never-use-outside-tests",
            "CONTEXTLATCH_SHOP_USERNAME": "test-customer",
            "CONTEXTLATCH_SHOP_PASSWORD": "test-customer-password",
        })
        cls.environment = environment
        cls.console = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "backend.main:app",
                "--host", "127.0.0.1", "--port", str(cls.console_port),
                "--no-proxy-headers",
            ],
            cwd=str(PROJECT_ROOT),
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.shop = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "examples.shop_demo:app",
                "--host", "127.0.0.1", "--port", str(cls.shop_port),
                "--no-proxy-headers",
            ],
            cwd=str(PROJECT_ROOT),
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if cls.console.poll() is not None or cls.shop.poll() is not None:
                raise RuntimeError("A partner demo test service exited during startup.")
            try:
                with urllib.request.urlopen(cls.console_url + "/api/health", timeout=1):
                    with urllib.request.urlopen(cls.shop_url + "/api/config", timeout=1):
                        break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError("Partner demo test services did not become ready.")
        cls.shop_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )

    @classmethod
    def tearDownClass(cls):
        for process in (cls.shop, cls.console):
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        cls.directory.cleanup()

    def _shop_request(self, path, method="GET", payload=None, user_agent=SHOP_USER_AGENT, headers=None):
        encoded = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.shop_url + path,
            data=encoded,
            headers={
                "Content-Type": "application/json",
                "User-Agent": user_agent,
                **(headers or {}),
            },
            method=method,
        )
        try:
            with self.shop_opener.open(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_separate_shop_enforces_and_reports_allow_step_up_and_retry(self):
        status, config = self._shop_request("/api/config")
        self.assertEqual(status, 200)
        status, _ = self._shop_request(
            "/api/checkout",
            method="POST",
            payload={"csrf_token": "x" * 40},
        )
        self.assertEqual(status, 401)
        status, login = self._shop_request(
            "/api/login",
            method="POST",
            payload={
                "username": config["username"],
                "password": config["password"],
                "code": _totp(config["totp_secret"]),
            },
        )
        self.assertEqual(status, 200)

        status, allowed = self._shop_request(
            "/api/checkout",
            method="POST",
            payload={"csrf_token": login["csrf_token"]},
        )
        self.assertEqual(status, 200)
        self.assertIn("No order or payment", allowed["message"])

        status, challenged = self._shop_request(
            "/api/checkout",
            method="POST",
            payload={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_USER_AGENT,
        )
        self.assertEqual(status, 428)
        self.assertEqual(
            challenged["detail"]["code"],
            "STEP_UP_REQUIRED",
        )

        next_code = _totp(config["totp_secret"], time.time() + 30)
        status, verified = self._shop_request(
            "/api/step-up",
            method="POST",
            payload={"code": next_code},
            user_agent=CHANGED_USER_AGENT,
            headers={"X-CSRF-Token": login["csrf_token"]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(verified["verified"])
        status, retry = self._shop_request(
            "/api/checkout",
            method="POST",
            payload={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_USER_AGENT,
        )
        self.assertEqual(status, 200)
        self.assertIn("allowed", retry["message"])

        with sqlite3.connect(str(self.database)) as database:
            records = database.execute(
                """SELECT app_id,route,decision,changed_signals
                   FROM cl_partner_events WHERE app_id='demo-shop'
                   ORDER BY received_at,event_id"""
            ).fetchall()
        self.assertEqual([row[2] for row in records], ["ALLOW", "STEP_UP", "ALLOW"])
        self.assertTrue(all(row[0] == "demo-shop" for row in records))
        self.assertTrue(all(row[1] == "shop.checkout" for row in records))
        self.assertEqual(json.loads(records[1][3]), ["browser"])

        column_names = {
            row[1]
            for row in sqlite3.connect(str(self.database)).execute(
                "PRAGMA table_info(cl_partner_events)"
            )
        }
        self.assertNotIn("customer", column_names)
        self.assertNotIn("session", column_names)
        self.assertNotIn("ip", column_names)
        self.assertNotIn("user_agent", column_names)

    def test_console_rejects_unsigned_partner_telemetry(self):
        body = json.dumps({
            "event_id": "unsigned-event-id-1234",
            "app_id": "demo-shop",
            "route": "shop.checkout",
            "decision": "ALLOW",
            "score": 0.0,
            "changed_signals": [],
        }).encode("utf-8")
        request = urllib.request.Request(
            self.console_url + "/api/partner/events",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as raised:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(raised.exception.code, 401)

    def test_console_authenticates_fresh_signed_events_and_deduplicates_retries(self):
        event = {
            "event_id": "signed-event-id-123456",
            "app_id": "test-signed",
            "route": "shop.checkout",
            "decision": "ALLOW",
            "score": 0.0,
            "changed_signals": [],
        }
        body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
        timestamp = str(int(time.time()))
        signature = hmac.new(
            PARTNER_SECRET.encode("utf-8"),
            timestamp.encode("ascii") + b"." + body,
            hashlib.sha256,
        ).hexdigest()

        def send(timestamp_value, signature_value):
            request = urllib.request.Request(
                self.console_url + "/api/partner/events",
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "X-ContextLatch-Timestamp": timestamp_value,
                    "X-ContextLatch-Signature": signature_value,
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=5) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read())

        self.assertEqual(send(timestamp, signature), (200, {"accepted": True, "duplicate": False}))
        self.assertEqual(send(timestamp, signature), (200, {"accepted": True, "duplicate": True}))
        stale_timestamp = str(int(time.time()) - 120)
        stale_signature = hmac.new(
            PARTNER_SECRET.encode("utf-8"),
            stale_timestamp.encode("ascii") + b"." + body,
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(send(stale_timestamp, stale_signature)[0], 401)


if __name__ == "__main__":
    unittest.main()
