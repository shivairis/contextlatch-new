import os
import re
import tempfile
import time
import unittest


_test_directory = tempfile.TemporaryDirectory(prefix="sessionlock-test-")
_test_environment = {
    "SESSIONLOCK_ENV": "local",
    "SESSIONLOCK_SECRET_KEY": "sessionlock-test-key-only-never-use-outside-tests",
    "SESSIONLOCK_UI_USERNAME": "test-admin",
    "SESSIONLOCK_UI_PASSWORD": "test-password-only",
    "SESSIONLOCK_UI_TOTP_SECRET": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
    "SESSIONLOCK_DATABASE_PATH": os.path.join(_test_directory.name, "sessionlock.sqlite3"),
    "SESSIONLOCK_GEOIP_DATABASE_PATH": "",
    "SESSIONLOCK_TRUSTED_PROXY_HOPS": "1",
}
_previous_environment = {key: os.environ.get(key) for key in _test_environment}
os.environ.update(_test_environment)

import legacy_flask_app as demo_app  # noqa: E402

for _key, _old_value in _previous_environment.items():
    if _old_value is None:
        os.environ.pop(_key, None)
    else:
        os.environ[_key] = _old_value


class DemoApplicationFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        demo_app.app.config.update(TESTING=True)

    def setUp(self):
        self.client = demo_app.app.test_client()
        isolated_database = os.path.join(
            _test_directory.name, self.id().rsplit(".", 1)[-1] + ".sqlite3"
        )
        demo_app.session_lock.store = demo_app.SQLiteSessionStore(isolated_database)
        demo_app.session_lock.anomaly_detector.store = demo_app.session_lock.store

    @staticmethod
    def csrf_token(response):
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        if not match:
            raise AssertionError("CSRF token not found in form response")
        return match.group(1).decode("ascii")

    def sign_in(self):
        page = self.client.get("/")
        password_response = self.client.post(
            "/",
            data={
                "csrf_token": self.csrf_token(page),
                "username": "test-admin",
                "password": "test-password-only",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Verify your sign-in", password_response.data)
        login_code = demo_app.totp_code(demo_app.TOTP_SECRET)
        response = self.client.post(
            "/login/verify",
            data={
                "csrf_token": self.csrf_token(password_response),
                "code": login_code,
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Session overview", response.data)
        self.assertIn(b"Request evaluated by Flask", response.data)
        self.assertIn(b"0.00", response.data)
        return response

    @staticmethod
    def next_totp_code():
        current_counter = int(time.time() // 30)
        key = demo_app.base64.b32decode(
            demo_app.TOTP_SECRET + "=" * (-len(demo_app.TOTP_SECRET) % 8),
            casefold=True,
        )
        return demo_app.totp_code_for_counter(key, current_counter + 1)

    def test_password_alone_does_not_open_an_authenticated_session(self):
        page = self.client.get("/")
        response = self.client.post(
            "/",
            data={
                "csrf_token": self.csrf_token(page),
                "username": "test-admin",
                "password": "test-password-only",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Verify your sign-in", response.data)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("authenticated", browser_session)
            self.assertTrue(browser_session.get("login_mfa_pending"))
            self.assertNotIn("sessionlock_id", browser_session)

    def test_dashboard_shows_network_intelligence_and_transport_status(self):
        response = self.sign_in()
        self.assertIn(b"Network enrichment", response.data)
        self.assertIn(b"APP TRANSPORT", response.data)
        self.assertIn(b"Test client", response.data)
        self.assertIn(b"EVENT EXPORT", response.data)
        self.assertIsNotNone(response.headers.get("Content-Security-Policy"))

    def test_event_export_requires_totp_then_returns_csv(self):
        self.sign_in()
        challenge = self.client.get("/events.csv")
        self.assertEqual(challenge.status_code, 200)
        self.assertIn(b"Verify before exporting", challenge.data)
        self.assertIn(b"recent authenticator check", challenge.data)

        accepted_code = self.next_totp_code()
        response = self.client.post(
            "/verify",
            data={
                "csrf_token": self.csrf_token(challenge),
                "code": accepted_code,
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/csv", response.content_type)
        self.assertIn(b"Baseline captured", response.data)

        dashboard = self.client.get("/dashboard")
        reauthentication = self.client.post(
            "/reauthenticate",
            data={"csrf_token": self.csrf_token(dashboard)},
        )
        replay = self.client.post(
            "/verify",
            data={
                "csrf_token": self.csrf_token(reauthentication),
                "code": accepted_code,
            },
        )
        self.assertEqual(replay.status_code, 401)
        self.assertIn(b"already used", replay.data)

    def test_explicitly_trusted_forwarded_ip_reaches_context_checker(self):
        self.sign_in()
        response = self.client.get(
            "/dashboard",
            headers={"X-Forwarded-For": "8.8.8.8"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Network address changed", response.data)

    def test_changed_browser_header_requires_totp_and_refreshes_baseline(self):
        self.sign_in()
        challenge = self.client.get(
            "/dashboard",
            headers={"User-Agent": "SessionLock controlled browser-change check"},
        )
        self.assertIn(b"Browser User-Agent changed", challenge.data)
        self.assertIn(b"0.40", challenge.data)

        response = self.client.post(
            "/verify",
            data={
                "csrf_token": self.csrf_token(challenge),
                "code": self.next_totp_code(),
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Request evaluated by Flask", response.data)
        self.assertIn(b"Request evaluated by Flask", response.data)

    def test_multiple_weighted_changes_revoke_the_session(self):
        self.sign_in()
        response = self.client.get(
            "/dashboard",
            headers={
                "X-Forwarded-For": "8.8.8.8",
                "User-Agent": "SessionLock controlled browser-change check",
            },
        )
        self.assertEqual(response.status_code, 403)
        self.assertIn(b"Session revoked", response.data)
        self.assertIn(b"1.00", response.data)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("authenticated", browser_session)

    def test_expired_idle_session_returns_to_sign_in(self):
        self.sign_in()
        with self.client.session_transaction() as browser_session:
            browser_session["last_activity_at"] = 1
            browser_session["session_created_at"] = demo_app.time.time()
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("expired=idle", response.location)
        sign_in = self.client.get(response.location)
        self.assertEqual(sign_in.status_code, 200)
        self.assertIn(b"inactivity limit", sign_in.data)


if __name__ == "__main__":
    unittest.main()
