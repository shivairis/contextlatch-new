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
PARTNER_SECRET = "session-lab-integration-signing-key-with-more-than-32-bytes"
CONSOLE_TOTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
BASE_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.0) AppleWebKit/537.36 "
    "Chrome/122.0.0.0 Safari/537.36"
)
CHANGED_AGENT = (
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


class SessionLabIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="contextlatch-session-lab-")
        cls.console_port = _port()
        cls.lab_port = cls.console_port
        cls.console_url = "http://127.0.0.1:{}".format(cls.console_port)
        # Exercise the same-origin mount used by the product launcher.
        cls.lab_url = "http://localhost:{}/session-lab".format(cls.lab_port)
        cls.console_database = Path(cls.directory.name) / "console.sqlite3"
        cls.environment = os.environ.copy()
        cls.environment.update({
            "CONTEXTLATCH_ENV": "local",
            "CONTEXTLATCH_INSTANCE": cls.directory.name,
            "CONTEXTLATCH_DATABASE": str(cls.console_database),
            "CONTEXTLATCH_SECRET_KEY": "session-lab-console-cookie-key-never-use-outside-tests",
            "CONTEXTLATCH_USERNAME": "integration-admin",
            "CONTEXTLATCH_PASSWORD": "integration-console-password",
            "CONTEXTLATCH_TOTP_SECRET": CONSOLE_TOTP_SECRET,
            "CONTEXTLATCH_PARTNER_SECRET": PARTNER_SECRET,
            "CONTEXTLATCH_CONTROL_URL": cls.console_url,
            "CONTEXTLATCH_LAB_DATABASE": str(Path(cls.directory.name) / "lab.sqlite3"),
            "CONTEXTLATCH_LAB_COOKIE_KEY": "session-lab-host-cookie-key-never-use-outside-tests",
            "CONTEXTLATCH_LAB_USERNAME": "integration-analyst",
            "CONTEXTLATCH_LAB_PASSWORD": "integration-password",
        })
        cls.environment.pop("CONTEXTLATCH_DATABASE_URL", None)
        cls.environment.pop("CONTEXTLATCH_AGENT_DATABASE_URL", None)
        cls.console = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
             "--port", str(cls.console_port), "--no-proxy-headers"],
            cwd=str(PROJECT_ROOT), env=cls.environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if cls.console.poll() is not None:
                raise RuntimeError("A ContextLatch test service exited during startup.")
            try:
                with urllib.request.urlopen(cls.console_url + "/api/health", timeout=1):
                    with urllib.request.urlopen(cls.lab_url + "/api/health", timeout=1):
                        break
            except (OSError, urllib.error.URLError):
                time.sleep(0.1)
        else:
            raise RuntimeError("The single-origin ContextLatch service did not become ready.")
        cls.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )

    @classmethod
    def tearDownClass(cls):
        for process in (cls.console,):
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        cls.directory.cleanup()

    def setUp(self):
        # Each integration flow gets an independent browser cookie jar and a
        # fresh one-time-code counter, while retaining the service databases.
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )
        with sqlite3.connect(Path(self.directory.name) / "lab.sqlite3") as database:
            database.execute("UPDATE lab_authenticator SET last_counter=-1")
        with sqlite3.connect(self.console_database) as database:
            database.execute(
                "DELETE FROM cl_totp_counters WHERE account=?",
                ("integration-admin:login",),
            )
            database.execute(
                "UPDATE cl_users SET totp_counter=0, failed_attempts=0, locked_until=NULL "
                "WHERE username=?",
                ("integration-admin",),
            )
            database.execute(
                "DELETE FROM cl_failures WHERE key=?",
                ("totp:integration-admin",),
            )

    def _request(self, url, path, *, method="GET", body=None, user_agent=BASE_AGENT, headers=None, base_url=None):
        encoded = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            (base_url or url) + path,
            data=encoded,
            headers={"User-Agent": user_agent, "Content-Type": "application/json", **(headers or {})},
            method=method,
        )
        try:
            with self.opener.open(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def test_console_policy_controls_host_and_host_decisions_return_to_console(self):
        status, lab_status = self._request(self.lab_url, "/api/lab/status")
        self.assertEqual(status, 200)
        self.assertTrue(lab_status["policy_connected"])
        self.assertEqual(lab_status["policy"]["tenant_id"], "demo")
        self.assertEqual(lab_status["event_delivery"], "ready")
        self.assertEqual(lab_status["delivered_events"], 0)

        # The read-only policy route is not available without a valid HMAC.
        status, _ = self._request(self.console_url, "/api/partner/policy")
        self.assertEqual(status, 401)

        status, config = self._request(self.lab_url, "/api/config")
        self.assertEqual(status, 200)
        status, login = self._request(
            self.lab_url,
            "/api/login",
            method="POST",
            body={
                "username": config["username"],
                "password": config["password"],
                "code": _totp(config["totp_secret"]),
            },
        )
        self.assertEqual(status, 200)
        csrf = login["csrf_token"]

        status, first = self._request(self.lab_url, "/api/lab/check")
        self.assertEqual(status, 200)
        self.assertEqual(first.get("decision", {}).get("decision"), "ALLOW", repr(first))

        status, action = self._request(
            self.lab_url,
            "/api/lab/action",
            method="POST",
            body={"csrf_token": csrf},
        )
        self.assertEqual(status, 200)
        self.assertTrue(action["completed"])
        self.assertEqual(action["decision"]["decision"], "ALLOW")

        # Save the changed policy through the same authenticated API the
        # console's Risk policy page uses. The host must then receive those
        # persisted settings and score the changed browser signal with them.
        console_csrf = self._sign_in_to_console()
        status, saved_policy = self._request(self.console_url, "/api/policy")
        self.assertEqual(status, 200)
        weights = dict(saved_policy["weights"])
        weights["ip"] += weights["browser"]
        weights["browser"] = 0.0
        status, updated_policy = self._request(
            self.console_url,
            "/api/policy",
            method="PUT",
            body={
                "allow_below": saved_policy["allow_below"],
                "step_up_below": saved_policy["step_up_below"],
                "weights": weights,
                "route_rules": saved_policy["route_rules"],
            },
            headers={"X-CSRF-Token": console_csrf},
        )
        self.assertEqual(status, 200)
        self.assertEqual(updated_policy["weights"]["browser"], 0.0)
        time.sleep(1.1)  # Let the host's one-second policy cache expire.
        status, changed = self._request(
            self.lab_url, "/api/lab/check", user_agent=CHANGED_AGENT
        )
        self.assertEqual(status, 200)
        self.assertEqual(changed["decision"]["decision"], "ALLOW")
        self.assertEqual(changed["decision"]["score"], 0.0)
        browser_signal = next(
            signal for signal in changed["decision"]["signals"] if signal["key"] == "browser"
        )
        self.assertTrue(browser_signal["changed"])
        self.assertEqual(browser_signal["weight"], 0.0)

        # The host writes its own action and decision history, then reports
        # only signed, minimized summaries into the console database.
        with sqlite3.connect(Path(self.directory.name) / "lab.sqlite3") as database:
            local_action_count = database.execute("SELECT COUNT(*) FROM lab_actions").fetchone()[0]
            pending_count = database.execute(
                "SELECT COUNT(*) FROM lab_decisions WHERE delivered_at IS NULL"
            ).fetchone()[0]
        self.assertEqual(local_action_count, 1)
        self.assertEqual(pending_count, 0)
        status, event_status = self._request(self.lab_url, "/api/lab/status", user_agent=CHANGED_AGENT)
        self.assertEqual(status, 200)
        self.assertEqual(event_status["event_delivery"], "connected")
        self.assertGreaterEqual(event_status["delivered_events"], 3)
        with sqlite3.connect(self.console_database) as database:
            events = database.execute(
                "SELECT app_id,route,decision,changed_signals FROM cl_partner_events WHERE app_id='context-lab'"
            ).fetchall()
        self.assertGreaterEqual(len(events), 3)
        self.assertTrue(all(row[0] == "context-lab" for row in events))
        self.assertTrue(any("browser" in json.loads(row[3]) for row in events))

    def test_separate_education_portal_connects_to_registered_console_app(self):
        console_csrf = self._sign_in_to_console()
        status, unit = self._request(
            self.console_url,
            "/api/org/units",
            method="POST",
            body={"name": "Education Portal Integration", "parent_unit_id": None},
            headers={"X-CSRF-Token": console_csrf},
        )
        self.assertEqual(status, 200, unit)

        portal_port = _port()
        portal_url = "http://127.0.0.1:{}".format(portal_port)
        status, registration = self._request(
            self.console_url,
            "/api/org/apps",
            method="POST",
            body={
                "unit_id": unit["unit_id"],
                "name": "Northstar Education Portal Test",
                "base_url": portal_url,
            },
            headers={"X-CSRF-Token": console_csrf},
        )
        self.assertEqual(status, 200, registration)

        portal_directory = Path(self.directory.name) / "education-portal"
        portal_directory.mkdir(exist_ok=True)
        environment = self.environment.copy()
        environment.update({
            "CONTEXTLATCH_INSTANCE": str(portal_directory),
            "CONTEXTLATCH_EDU_DATABASE": str(portal_directory / "education.sqlite3"),
            "CONTEXTLATCH_EDU_COOKIE_KEY": "separate-education-cookie-key-for-integration-only",
            "CONTEXTLATCH_EDU_TOTP_SECRET": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            "CONTEXTLATCH_EDU_USERNAME": "portal-integration-student",
            "CONTEXTLATCH_EDU_PASSWORD": "portal-integration-password",
            "CONTEXTLATCH_CONTROL_URL": self.console_url,
            "CONTEXTLATCH_APP_ID": registration["app_id"],
            "CONTEXTLATCH_APP_KEY": registration["app_key"],
            "CONTEXTLATCH_EDU_HTTPS": "0",
        })
        environment.pop("RENDER", None)
        portal_process = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn",
                "examples.education_portal:app",
                "--host", "127.0.0.1", "--port", str(portal_port),
                "--no-proxy-headers",
            ],
            cwd=str(PROJECT_ROOT),
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if portal_process.poll() is not None:
                    self.fail("Education portal exited before becoming ready.")
                try:
                    with urllib.request.urlopen(portal_url + "/api/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.1)
            else:
                self.fail("Education portal did not become ready.")

            status, portal_status = self._request(portal_url, "/api/portal/status")
            self.assertEqual(status, 200, portal_status)
            self.assertTrue(portal_status["connected"])
            self.assertEqual(portal_status["app_id"], registration["app_id"])
            self.assertEqual(portal_status["control_mode"], "monitor")

            totp_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
            status, login = self._request(
                portal_url,
                "/api/auth/login",
                method="POST",
                body={
                    "username": "portal-integration-student",
                    "password": "portal-integration-password",
                    "code": _totp(totp_secret),
                },
            )
            self.assertEqual(status, 200, login)
            portal_csrf = login["csrf_token"]

            status, dashboard = self._request(portal_url, "/api/portal/dashboard")
            self.assertEqual(status, 200, dashboard)
            self.assertTrue(dashboard["contextlatch_protected"])

            with sqlite3.connect(self.console_database) as database:
                reported = database.execute(
                    "SELECT COUNT(*) FROM cl_org_app_events WHERE app_id=?",
                    (registration["app_id"],),
                ).fetchone()[0]
            self.assertGreaterEqual(reported, 1)

            control = self._request(
                self.console_url,
                "/api/org/apps/{}/control".format(registration["app_id"]),
                method="POST",
                body={"mode": "restrict_sensitive", "reason": "Verify separate portal enforcement"},
                headers={"X-CSRF-Token": console_csrf},
            )
            self.assertEqual(control[0], 200, control[1])
            time.sleep(1.1)

            # The next protected request polls and acknowledges the console's
            # new version; sensitive writes are then denied by host middleware.
            status, papers = self._request(portal_url, "/api/portal/papers")
            self.assertEqual(status, 200, papers)
            first_paper = self._request(
                portal_url,
                "/api/portal/papers/" + papers["papers"][0]["paper_id"],
            )
            self.assertEqual(first_paper[0], 200, first_paper[1])
            answers = {question["id"]: 0 for question in first_paper[1]["questions"]}
            status, restricted = self._request(
                portal_url,
                "/api/portal/attempts",
                method="POST",
                body={
                    "paper_id": first_paper[1]["paper_id"],
                    "answers": answers,
                    "csrf_token": portal_csrf,
                },
                headers={"X-CSRF-Token": portal_csrf},
            )
            self.assertEqual(status, 403, restricted)
            self.assertEqual(
                restricted["detail"]["code"],
                "ORGANIZATION_ACTION_RESTRICTED",
            )
            with sqlite3.connect(self.console_database) as database:
                ack = database.execute(
                    "SELECT control_mode,last_acknowledged_version,control_version "
                    "FROM cl_org_apps WHERE app_id=?",
                    (registration["app_id"],),
                ).fetchone()
            self.assertEqual(ack[0], "restrict_sensitive")
            self.assertEqual(ack[1], ack[2])
        finally:
            portal_process.terminate()
            try:
                portal_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                portal_process.kill()
                portal_process.wait(timeout=5)

    def _sign_in(self, base_url=None):
        status, config = self._request(self.lab_url, "/api/config")
        self.assertEqual(status, 200)
        status, login = self._request(
            base_url or self.lab_url,
            "/api/login",
            method="POST",
            body={
                "username": config["username"],
                "password": config["password"],
                "code": _totp(config["totp_secret"]),
            },
        )
        self.assertEqual(status, 200)
        return config, login

    def test_passkey_setup_and_step_up_options_require_valid_host_context(self):
        base_url = "http://localhost:{}/session-lab".format(self.lab_port)
        config, login = self._sign_in(base_url)
        status, options = self._request(
            self.lab_url, "/api/passkey/register/options", method="POST", body={},
            headers={"X-CSRF-Token": login["csrf_token"]}, base_url=base_url,
        )
        self.assertEqual(status, 200)
        self.assertEqual(options["rp"]["id"], "localhost")
        self.assertEqual(options["authenticatorSelection"]["authenticatorAttachment"], "platform")
        self.assertEqual(options["authenticatorSelection"]["userVerification"], "required")
        status, result = self._request(
            self.lab_url, "/api/passkey/step-up/options", method="POST", body={},
            headers={"X-CSRF-Token": login["csrf_token"]}, base_url=base_url,
        )
        self.assertEqual(status, 409)
        self.assertIn("no pending", result["detail"].lower())
        with sqlite3.connect(Path(self.directory.name) / "lab.sqlite3") as database:
            database.execute("UPDATE lab_sessions SET step_up_pending=1 WHERE revoked=0")
            database.execute(
                "INSERT INTO lab_passkeys(credential_id,username,public_key,sign_count,transports,created_at) VALUES(?,?,?,?,?,?)",
                ("AQID", config["username"], b"test-public-key-placeholder", 0, "[]", time.time()),
            )
        status, options = self._request(
            self.lab_url, "/api/passkey/step-up/options", method="POST", body={},
            headers={"X-CSRF-Token": login["csrf_token"]}, base_url=base_url,
        )
        self.assertEqual(status, 200)
        self.assertEqual(options["userVerification"], "required")
        self.assertEqual(options["allowCredentials"][0]["id"], "AQID")
        status, result = self._request(
            self.lab_url, "/api/passkey/register/options", method="POST", body={},
            headers={"X-CSRF-Token": login["csrf_token"], "Host": "127.0.0.1:{}".format(self.lab_port)},
            base_url=base_url,
        )
        self.assertEqual(status, 400)
        self.assertIn("localhost", result["detail"])

    def _sign_in_to_console(self):
        status, password = self._request(
            self.console_url,
            "/api/auth/password",
            method="POST",
            body={"username": "integration-admin", "password": "integration-console-password"},
        )
        self.assertEqual(status, 200)
        status, verified = self._request(
            self.console_url,
            "/api/auth/verify",
            method="POST",
            body={"code": _totp(CONSOLE_TOTP_SECRET)},
            headers={"X-CSRF-Token": password["csrf_token"]},
        )
        self.assertEqual(status, 200)
        return verified["csrf_token"]

    def test_step_up_refreshes_baseline_then_retries_the_host_action(self):
        config, login = self._sign_in()
        status, challenge = self._request(
            self.lab_url,
            "/api/lab/action",
            method="POST",
            body={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_AGENT,
        )
        self.assertEqual(status, 428)
        self.assertEqual(challenge["detail"]["code"], "STEP_UP_REQUIRED")

        future_counter = int(time.time() // 30) + 1
        status, verified = self._request(
            self.lab_url,
            "/api/step-up",
            method="POST",
            body={"code": _totp(config["totp_secret"], future_counter * 30 + 1)},
            user_agent=CHANGED_AGENT,
            headers={"X-CSRF-Token": login["csrf_token"]},
        )
        self.assertEqual(status, 200)
        self.assertTrue(verified["verified"])

        status, retry = self._request(
            self.lab_url,
            "/api/lab/action",
            method="POST",
            body={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_AGENT,
        )
        self.assertEqual(status, 200)
        self.assertTrue(retry["completed"])
        self.assertEqual(retry["decision"]["decision"], "ALLOW")
        status, current = self._request(self.lab_url, "/api/lab/status", user_agent=CHANGED_AGENT)
        self.assertEqual(status, 200)
        self.assertFalse(current["step_up_pending"])
        browser = next(signal for signal in current["signals"] if signal["key"] == "browser")
        self.assertEqual(browser["baseline"], browser["current"])

    def test_three_failed_step_up_codes_revoke_the_host_session(self):
        config, login = self._sign_in()
        status, challenge = self._request(
            self.lab_url,
            "/api/lab/action",
            method="POST",
            body={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_AGENT,
        )
        self.assertEqual(status, 428)
        valid_codes = {
            _totp(config["totp_secret"], timestamp)
            for timestamp in (time.time() - 30, time.time(), time.time() + 30)
        }
        invalid_code = next("%06d" % value for value in range(1_000_000) if "%06d" % value not in valid_codes)
        for remaining in (2, 1):
            status, result = self._request(
                self.lab_url, "/api/step-up", method="POST",
                body={"code": invalid_code}, headers={"X-CSRF-Token": login["csrf_token"]},
                user_agent=CHANGED_AGENT,
            )
            self.assertEqual(status, 401)
            self.assertEqual(result["detail"]["remaining_attempts"], remaining)
        status, result = self._request(
            self.lab_url, "/api/step-up", method="POST",
            body={"code": invalid_code}, headers={"X-CSRF-Token": login["csrf_token"]},
            user_agent=CHANGED_AGENT,
        )
        self.assertEqual(status, 401)
        self.assertEqual(result["detail"]["code"], "SESSION_REVOKED")
        status, current = self._request(self.lab_url, "/api/lab/status")
        self.assertEqual(status, 200)
        self.assertFalse(current["authenticated"])
        with sqlite3.connect(self.console_database) as database:
            incident = database.execute(
                "SELECT account,evidence_event_ids FROM cl_incidents WHERE account=? ORDER BY created_at DESC LIMIT 1",
                ("Protected app: ContextLatch Session Lab",),
            ).fetchone()
            self.assertIsNotNone(incident)
            self.assertIn("partner-event:", incident[1])

    def test_three_dismissed_pending_challenges_revoke_the_host_session(self):
        _, login = self._sign_in()
        status, challenge = self._request(
            self.lab_url,
            "/api/lab/action",
            method="POST",
            body={"csrf_token": login["csrf_token"]},
            user_agent=CHANGED_AGENT,
        )
        self.assertEqual(status, 428)
        for remaining in (2, 1):
            status, result = self._request(
                self.lab_url, "/api/step-up/dismiss", method="POST",
                headers={"X-CSRF-Token": login["csrf_token"]},
            )
            self.assertEqual(status, 200)
            self.assertEqual(result["remaining_dismissals"], remaining)
        status, result = self._request(
            self.lab_url, "/api/step-up/dismiss", method="POST",
            headers={"X-CSRF-Token": login["csrf_token"]},
        )
        self.assertEqual(status, 401)
        self.assertEqual(result["detail"]["code"], "SESSION_REVOKED")
        status, current = self._request(self.lab_url, "/api/lab/status")
        self.assertEqual(status, 200)
        self.assertFalse(current["authenticated"])


if __name__ == "__main__":
    unittest.main()
