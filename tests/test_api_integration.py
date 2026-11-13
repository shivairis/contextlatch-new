import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import socket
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
USERNAME = "integration-admin"
PASSWORD = "integration-test-password"
TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


def totp_code(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(number % 1_000_000)


class FastApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="contextlatch-http-test-")
        cls.database = Path(cls.directory.name) / "app.sqlite3"
        # Model a database created before organization-control acknowledgments
        # were introduced. Startup must add the new fields before portfolio
        # requests are served; CREATE TABLE IF NOT EXISTS alone is insufficient.
        with sqlite3.connect(str(cls.database)) as database:
            database.execute(
                """CREATE TABLE cl_org_apps (
                    app_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    unit_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    base_url TEXT NOT NULL,
                    secret_hash TEXT NOT NULL,
                    control_mode TEXT NOT NULL DEFAULT 'monitor',
                    control_version INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    last_seen REAL,
                    last_decision TEXT
                )"""
            )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        cls.origin = "http://127.0.0.1:{}".format(cls.port)
        environment = os.environ.copy()
        environment.update({
            "CONTEXTLATCH_ENV": "local",
            "CONTEXTLATCH_INSTANCE": cls.directory.name,
            "CONTEXTLATCH_DATABASE": str(cls.database),
            "CONTEXTLATCH_SECRET_KEY": "integration-test-secret-key-never-use-outside-tests",
            "CONTEXTLATCH_USERNAME": USERNAME,
            "CONTEXTLATCH_PASSWORD": PASSWORD,
            "CONTEXTLATCH_TOTP_SECRET": TOTP_SECRET,
            "RENDER_EXTERNAL_HOSTNAME": "contextlatch.onrender.com",
        })
        cls.server = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "backend.main:app",
                "--host", "127.0.0.1", "--port", str(cls.port),
                "--proxy-headers", "--forwarded-allow-ips=127.0.0.1",
            ],
            cwd=str(PROJECT_ROOT),
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if cls.server.poll() is not None:
                raise RuntimeError("FastAPI integration-test server exited during startup.")
            try:
                with cls.opener.open(cls.origin + "/api/health", timeout=1) as response:
                    if response.status == 200:
                        break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError("FastAPI integration-test server did not become ready.")

    @classmethod
    def tearDownClass(cls):
        cls.server.terminate()
        try:
            cls.server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.server.kill()
            cls.server.wait(timeout=5)
        cls.directory.cleanup()

    def request(self, path, method="GET", payload=None, headers=None):
        encoded = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.origin + path,
            data=encoded,
            headers={
                "Content-Type": "application/json",
                "User-Agent": getattr(self, "user_agent", "ContextLatch integration test client"),
                **(headers or {}),
            },
            method=method,
        )
        try:
            with self.opener.open(request, timeout=5) as response:
                body = response.read()
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as error:
            body = error.read()
            content_type = error.headers.get("Content-Type", "")
            return error.code, content_type, body
        return 200, content_type, body

    def test_local_ip_alias_redirects_to_the_passkey_origin(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(NoRedirect())
        request = urllib.request.Request(
            self.origin + "/?from=ip-alias",
            headers={"Host": "127.0.0.1:8000"},
        )
        with self.assertRaises(urllib.error.HTTPError) as raised:
            opener.open(request, timeout=5)
        self.assertEqual(raised.exception.code, 307)
        self.assertEqual(
            raised.exception.headers.get("Location"),
            "http://localhost:8000/?from=ip-alias",
        )

    def test_render_https_hostname_is_used_as_the_passkey_origin(self):
        request = urllib.request.Request(
            self.origin + "/api/auth/passkey/options",
            data=json.dumps({"tenant_id": "demo", "username": USERNAME}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Host": "contextlatch.onrender.com",
                "X-Forwarded-Proto": "https",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as raised:
            self.opener.open(request, timeout=5)
        self.assertEqual(raised.exception.code, 409)
        body = json.loads(raised.exception.read())
        self.assertIn("No passkey is enrolled", body["detail"])

    def test_authentication_console_persistence_and_logout_over_http(self):
        status, _, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        status, _, body = self.request("/api/integration/probe")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["detail"], "Sign-in required.")
        health_request = urllib.request.Request(self.origin + "/api/health")
        with self.opener.open(health_request, timeout=5) as response:
            self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

        status, _, body = self.request(
            "/api/auth/password",
            method="POST",
            payload={"username": USERNAME, "password": PASSWORD},
        )
        self.assertEqual(status, 200)
        csrf = json.loads(body)["csrf_token"]

        now = time.time()
        valid_codes = {
            totp_code(TOTP_SECRET, now + offset) for offset in (-30, 0, 30)
        }
        invalid_code = next(
            "{:06d}".format(value)
            for value in range(1_000_000)
            if "{:06d}".format(value) not in valid_codes
        )
        status, _, _ = self.request(
            "/api/auth/verify",
            method="POST",
            payload={"code": invalid_code},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 401)

        status, _, body = self.request(
            "/api/auth/verify",
            method="POST",
            payload={"code": totp_code(TOTP_SECRET)},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200)
        csrf = json.loads(body)["csrf_token"]

        status, _, body = self.request("/api/integration/probe")
        self.assertEqual(status, 200)
        initial_probe = json.loads(body)
        self.assertTrue(initial_probe["protected_route_reached"])
        self.assertEqual(initial_probe["middleware_decision"], "ALLOW")

        changed_user_agent = (
            "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) "
            "Gecko/20100101 Firefox/120.0"
        )
        status, _, body = self.request(
            "/api/integration/probe",
            headers={"User-Agent": changed_user_agent},
        )
        self.assertEqual(status, 428)
        self.assertEqual(json.loads(body)["detail"]["code"], "STEP_UP_REQUIRED")

        # TOTP counters are single-use across login and step-up. Wait for a
        # fresh time step instead of weakening replay protection in the app.
        consumed_counter = int(time.time() // 30)
        while int(time.time() // 30) <= consumed_counter:
            time.sleep(0.1)

        status, _, body = self.request(
            "/api/session/verify",
            method="POST",
            payload={"code": totp_code(TOTP_SECRET)},
            headers={"X-CSRF-Token": csrf, "User-Agent": changed_user_agent},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["verified"])
        self.user_agent = changed_user_agent

        status, _, body = self.request("/api/dashboard")
        self.assertEqual(status, 200)
        dashboard = json.loads(body)
        self.assertEqual(dashboard["result"]["decision"], "ALLOW")
        self.assertIn(dashboard["result"]["ml"]["status"], {"learning", "ready"})
        trained_score = dashboard["result"]["dataset_model"]
        self.assertEqual(trained_score["status"], "scored")
        self.assertIsInstance(trained_score["score"], float)
        self.assertTrue(trained_score["advisory_only"])
        self.assertEqual(dashboard["session_status"], "active")
        self.assertFalse(dashboard["result"]["signals"][1]["changed"])

        attack_lab_config = json.loads(self.request("/api/demo/attack-scenarios")[2])
        self.assertTrue(attack_lab_config["csrf_token"])
        weak_attack_status, _, weak_attack_body = self.request(
            "/api/demo/attack-scenarios",
            method="POST",
            payload={
                "scenario": "weak_signal_revoke",
                "changed_signals": ["ip", "browser", "transport"],
                "ip_evidence": "unvalidated",
                "sensitivity": "high",
                "method": "POST",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(weak_attack_status, 200, weak_attack_body)
        weak_attack = json.loads(weak_attack_body)
        self.assertEqual(weak_attack["decision"], "STEP_UP")
        self.assertEqual(weak_attack["enforcement"], "STEP_UP")
        self.assertTrue(weak_attack["actual_session_unchanged"])
        self.assertEqual(weak_attack["dataset_model"]["status"], "scored")
        self.assertEqual(weak_attack["live_model"]["status"], "learning")
        self.assertTrue(weak_attack["dataset_model"]["new_context"]["browser"])
        self.assertTrue(weak_attack["dataset_model"]["new_context"]["ip"])
        weak_deltas = {item["name"]: item for item in weak_attack["signal_deltas"]}
        self.assertEqual(weak_deltas["browser"]["before"], "Firefox")
        self.assertEqual(weak_deltas["browser"]["after"], "Chrome")
        self.assertTrue(weak_deltas["browser"]["changed"])
        self.assertTrue(
            all(
                item["value"] == "redacted"
                for item in weak_attack["evidence"]
                if item["name"] == "ip"
            )
        )

        strong_attack_status, _, strong_attack_body = self.request(
            "/api/demo/attack-scenarios",
            method="POST",
            payload={
                "scenario": "revoke_threshold",
                "changed_signals": ["ip", "browser", "transport"],
                "ip_evidence": "validated",
                "sensitivity": "high",
                "method": "POST",
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(strong_attack_status, 200, strong_attack_body)
        strong_attack = json.loads(strong_attack_body)
        self.assertEqual(strong_attack["decision"], "REVOKE")
        self.assertEqual(strong_attack["http_status"], 401)
        self.assertFalse(strong_attack["route_ran"])
        self.assertTrue(strong_attack["actual_session_unchanged"])

        # A simulated revoke is scoped to the isolated lab fixture; the actual
        # signed-in console session remains usable and receives no step-up flag.
        status, _, body = self.request("/api/session/check")
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["session_status"], "active")
        status, _, body = self.request("/api/demo/attack-scenarios")
        self.assertEqual(status, 200)
        run_history = json.loads(body)["runs"]
        self.assertEqual(run_history[0]["run_id"], strong_attack["run_id"])
        self.assertEqual(len(run_history), 2)

        status, _, body = self.request("/api/integration/probe")
        self.assertEqual(status, 200)
        probe = json.loads(body)
        self.assertTrue(probe["protected_route_reached"])
        self.assertEqual(probe["middleware_decision"], "ALLOW")
        with sqlite3.connect(str(self.database)) as db:
            session_hash = db.execute(
                "SELECT sid_hash FROM cl_sessions ORDER BY created_at DESC LIMIT 1"
            ).fetchone()[0]
            decisions = db.execute(
                "SELECT decision,COUNT(*) FROM cl_events "
                "WHERE sid_hash=? AND event_type='Middleware request evaluated' "
                "GROUP BY decision",
                (session_hash,),
            ).fetchall()
        self.assertGreaterEqual(dict(decisions).get("ALLOW", 0), 2)
        self.assertGreaterEqual(dict(decisions).get("STEP_UP", 0), 1)
        with sqlite3.connect(str(self.database)) as db:
            observation_table_count = db.execute(
                "SELECT COUNT(*) FROM sqlite_master "
                "WHERE type='table' AND name='cl_ml_observations'"
            ).fetchone()[0]
            observation_count = db.execute(
                "SELECT COUNT(*) FROM cl_ml_observations"
            ).fetchone()[0]
        self.assertEqual(observation_table_count, 1)
        self.assertGreaterEqual(observation_count, 1)
        with sqlite3.connect(str(self.database)) as db:
            verified_observations = db.execute(
                "SELECT COUNT(*) FROM cl_ml_observations "
                "WHERE source IN ('authenticator_verified_login', "
                "'authenticator_verified_step_up')"
            ).fetchone()[0]
        self.assertGreaterEqual(verified_observations, 2)

        for endpoint in (
            "/api/evidence",
            "/api/sessions",
            "/api/events",
            "/api/analytics",
            "/api/model/status",
            "/api/research/report",
            "/api/integrations",
            "/api/partner/events",
            "/api/policy",
            "/api/operations/readiness",
        ):
            with self.subTest(endpoint=endpoint):
                response = self.request(endpoint)
                self.assertEqual(response[0], 200)
                if endpoint in {
                    "/api/evidence",
                    "/api/sessions",
                    "/api/events",
                    "/api/analytics",
                }:
                    self.assertEqual(json.loads(response[2])["storage_engine"], "SQLITE")

        # Organization portfolio vertical slice: create a business unit and
        # protected website, poll a site control using its one-time key, ack it,
        # and verify that a signed-in org operator sees the resulting state.
        status, _, body = self.request(
            "/api/org/units", method="POST",
            payload={"name": "Integration Test Subsidiary", "parent_unit_id": None},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200, body)
        unit_id = json.loads(body)["unit_id"]
        status, _, body = self.request(
            "/api/org/apps", method="POST",
            payload={"unit_id": unit_id, "name": "Test Customer Portal", "base_url": "https://portal.example.test"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200, body)
        registered = json.loads(body)
        app_id, app_key = registered["app_id"], registered["app_key"]
        agent_headers = {"X-ContextLatch-App": app_id, "X-ContextLatch-App-Key": app_key}
        status, _, body = self.request("/api/org/agent/control", headers=agent_headers)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["control_mode"], "monitor")
        status, _, body = self.request(
            f"/api/org/apps/{app_id}/control", method="POST",
            payload={"mode": "restrict_sensitive", "reason": "Integration control lifecycle check"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200, body)
        control_version = json.loads(body)["control_version"]
        status, _, body = self.request("/api/org/agent/control", headers=agent_headers)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["control_mode"], "restrict_sensitive")
        status, _, body = self.request(
            "/api/org/agent/ack", method="POST",
            payload={"control_version": control_version, "status": "applied", "message": ""},
            headers=agent_headers,
        )
        self.assertEqual(status, 200, body)
        status, _, body = self.request(
            "/api/org/agent/events", method="POST",
            payload={"event_id": "organization-test-event-00001", "route": "account/profile", "decision": "RESTRICT", "changed_signals": ["browser"]},
            headers=agent_headers,
        )
        self.assertEqual(status, 200, body)
        portfolio = json.loads(self.request("/api/org/portfolio")[2])
        with sqlite3.connect(str(self.database)) as db:
            org_app_columns = {
                row[1] for row in db.execute("PRAGMA table_info(cl_org_apps)")
            }
        self.assertTrue({
            "last_acknowledged_version",
            "last_acknowledged_at",
            "last_control_error",
        }.issubset(org_app_columns))
        # The built-in local Session Lab unit is seeded ahead of user-created units.
        self.assertIn(unit_id, {item["unit_id"] for item in portfolio["units"]})
        app = next(item for item in portfolio["apps"] if item["app_id"] == app_id)
        self.assertEqual(app["connection"], "connected")
        self.assertTrue(app["control_acknowledged"])
        self.assertEqual(portfolio["events"][0]["decision"], "RESTRICT")

        readiness = json.loads(self.request("/api/operations/readiness")[2])
        self.assertEqual(readiness["environment"], "local_evaluation")
        self.assertEqual(readiness["production_status"], "blocked")
        self.assertTrue(readiness["audit_observation"]["verified"])

        research = json.loads(self.request("/api/research/report")[2])
        matrix = research["controlled_matrix"]
        self.assertEqual(matrix["scenario_count"], 14)
        self.assertEqual(matrix["policies"]["evidence_aware"]["matches_hand_authored_expectations"], 14)
        self.assertFalse(matrix["security_effectiveness_claim"])

        model_status = json.loads(self.request("/api/model/status")[2])
        self.assertTrue(model_status["live_ml_enabled"])
        self.assertIn(model_status["status"], {"learning", "ready"})
        self.assertGreaterEqual(model_status["observations"], 1)
        self.assertEqual(
            sum(source["count"] for source in model_status["source_counts"].values()),
            model_status["observations"],
        )
        self.assertIn("rebuilt", model_status["model_persistence"])
        self.assertIn("one high/critical middleware write", model_status["decision_boundary"])
        self.assertEqual(model_status["dataset_trained_model"]["status"], "loaded")
        self.assertEqual(model_status["current_request_dataset_model"]["status"], "scored")

        integrations = json.loads(self.request("/api/integrations")[2])
        self.assertEqual(integrations["package"], "contextlatch-session-middleware")
        self.assertFalse(integrations["published"])
        self.assertIn("contextlatch.ContextLatchMiddleware", integrations["public_imports"])
        self.assertEqual(
            integrations["wheel_artifact"],
            "dist/contextlatch_session_middleware-0.4.0-py3-none-any.whl",
        )
        self.assertIsInstance(integrations["wheel_available"], bool)
        self.assertEqual(integrations["partner_demo_url"], "/session-lab/")
        self.assertEqual(integrations["attack_lab_url"], "/attack-lab/")
        self.assertIn("HMAC", integrations["partner_telemetry"])

        lab_page = urllib.request.Request(self.origin + "/session-lab/")
        with self.opener.open(lab_page, timeout=5) as response:
            body = response.read()
            csp = response.headers.get("Content-Security-Policy", "")
            self.assertEqual(response.status, 200)
            self.assertIn("text/html", response.headers.get("Content-Type", ""))
        self.assertIn(b"Protected app session", body)
        nonce_match = re.search(r"script-src 'self' 'nonce-([^']+)'", csp)
        self.assertIsNotNone(nonce_match)
        self.assertIn(('<script nonce="{}">'.format(nonce_match.group(1))).encode(), body)
        self.assertNotIn("'unsafe-inline'", csp.split("script-src", 1)[1].split(";", 1)[0])
        status, _, body = self.request("/session-lab/api/config")
        self.assertEqual(status, 200)
        self.assertIn(b"demo", body.lower())
        lab_page = urllib.request.Request(self.origin + "/attack-lab/")
        with self.opener.open(lab_page, timeout=5) as response:
            body = response.read()
            content_type = response.headers.get("Content-Type", "")
            attack_lab_csp = response.headers.get("Content-Security-Policy", "")
            self.assertEqual(response.status, 200)
        self.assertIn("text/html", content_type)
        self.assertIn(b"Attack-path simulator", body)
        attack_lab_nonce = re.search(r"script-src 'self' 'nonce-([^']+)'", attack_lab_csp)
        self.assertIsNotNone(attack_lab_nonce)
        self.assertIn(("<script nonce=\"{}\">".format(attack_lab_nonce.group(1))).encode(), body)
        self.assertIn(b'data-scenario="normal"', body)
        self.assertNotIn(b"onclick=", body)
        status, _, body = self.request("/attack-lab/api/scenarios/normal", method="POST", payload={})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["controlled_test_data"])
        status, _, body = self.request("/api/dashboard")
        self.assertEqual(status, 200, body.decode("utf-8", errors="replace"))

        with sqlite3.connect(str(self.database)) as db:
            db.execute(
                "UPDATE cl_sessions SET verified_at=? WHERE sid_hash=?",
                (time.time() - 301, session_hash),
            )
        status, _, body = self.request("/api/backup")
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)["detail"]["code"], "RECENT_MFA_REQUIRED")

        with sqlite3.connect(str(self.database)) as db:
            db.execute(
                "UPDATE cl_sessions SET verified_at=? WHERE sid_hash=?",
                (time.time(), session_hash),
            )
        status, content_type, body = self.request("/api/backup")
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/vnd.sqlite3")
        backup_path = Path(self.directory.name) / "downloaded-backup.sqlite3"
        backup_path.write_bytes(body)
        with sqlite3.connect(str(backup_path)) as db:
            self.assertEqual(db.execute("PRAGMA quick_check").fetchone()[0], "ok")
            self.assertGreater(
                db.execute("SELECT COUNT(*) FROM cl_sessions").fetchone()[0], 0
            )
            self.assertGreater(
                db.execute(
                    "SELECT COUNT(*) FROM cl_events WHERE event_type='database_backup_requested'"
                ).fetchone()[0],
                0,
            )

        status, _, body = self.request("/api/sessions")
        self.assertEqual(status, 200)
        session = json.loads(body)["sessions"][0]
        self.assertTrue(session["current"])
        self.assertLess(abs(time.time() - session["last_seen"]), 5)
        with sqlite3.connect(str(self.database)) as db:
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM cl_failures WHERE key='totp:' || ?", (USERNAME,)).fetchone()[0],
                0,
            )

            db.execute(
                "UPDATE cl_sessions SET last_seen=? WHERE sid_hash=?",
                (time.time() - 90, session["session_ref"]),
            )
            db.commit()

        self.assertEqual(self.request("/api/session/check")[0], 200)
        with sqlite3.connect(str(self.database)) as db:
            polled_last_seen = db.execute(
                "SELECT last_seen FROM cl_sessions WHERE sid_hash=?",
                (session["session_ref"],),
            ).fetchone()[0]
        self.assertLess(abs(polled_last_seen - (time.time() - 90)), 2)

        self.assertEqual(self.request("/api/sessions")[0], 200)
        with sqlite3.connect(str(self.database)) as db:
            persisted_last_seen = db.execute(
                "SELECT last_seen FROM cl_sessions WHERE sid_hash=?",
                (session["session_ref"],),
            ).fetchone()[0]
        self.assertLess(abs(time.time() - persisted_last_seen), 5)

        status, _, _ = self.request(
            "/api/session/end",
            method="POST",
            payload={},
        )
        self.assertEqual(status, 403)

        status, _, body = self.request(
            "/api/session/end",
            method="POST",
            payload={},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["ended"])
        self.assertEqual(self.request("/api/dashboard")[0], 401)

    def test_password_failures_are_rate_limited_per_account_and_peer(self):
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )
        payload = {"username": "rate-limit-integration-user", "password": "wrong"}
        for _ in range(5):
            data = json.dumps(payload).encode("utf-8")
            request = urllib.request.Request(
                self.origin + "/api/auth/password",
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as response:
                opener.open(request, timeout=5)
            self.assertEqual(response.exception.code, 401)

        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.origin + "/api/auth/password",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as response:
            opener.open(request, timeout=5)
        self.assertEqual(response.exception.code, 429)

    def test_password_error_includes_organization_id_without_revealing_valid_fields(self):
        status, _, body = self.request(
            "/api/auth/password",
            method="POST",
            payload={
                "username": USERNAME,
                "password": PASSWORD,
                "tenant_id": "organization-that-does-not-exist",
            },
        )
        self.assertEqual(status, 401)
        self.assertEqual(
            json.loads(body)["detail"],
            "Organization ID, username, or password is incorrect.",
        )


if __name__ == "__main__":
    unittest.main()
