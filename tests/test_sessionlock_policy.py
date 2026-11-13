import json
import os
import sqlite3
import tempfile
import time
import unittest
from types import SimpleNamespace

from flask import Flask, request, session

from sessionlock import InMemorySessionStore, SQLiteSessionStore, SessionLock
from sessionlock.anomaly import MODEL_VERSION, SessionAnomalyDetector
from sessionlock.geolocation import MaxMindASNResolver


class SessionLockPolicyTests(unittest.TestCase):
    def test_asn_resolver_returns_provider_identifier_and_skips_loopback(self):
        class Reader:
            def asn(self, address):
                return SimpleNamespace(autonomous_system_number=15169)

        resolver = object.__new__(MaxMindASNResolver)
        resolver._reader = Reader()
        resolver._address_not_found = LookupError
        self.assertEqual(resolver("8.8.8.8"), "AS15169")
        self.assertEqual(resolver("127.0.0.1"), "Unavailable")

    def test_default_weights_thresholds_and_missing_baseline_revoke(self):
        lock = SessionLock(context_provider=lambda flask_request: {
            "ip": "127.0.0.1",
            "user_agent": "SessionLock test browser",
        })
        self.assertEqual(lock.weights, {"ip": 0.6, "user_agent": 0.4})
        self.assertEqual(lock.get_decision(0.0), "ALLOW")
        self.assertEqual(lock.get_decision(0.4), "STEP_UP")
        self.assertEqual(lock.get_decision(0.6), "STEP_UP")
        self.assertEqual(lock.get_decision(1.0), "REVOKE")

        result = lock.check_request(SimpleNamespace(), {})
        self.assertEqual(result["decision"], "REVOKE")
        self.assertEqual(result["risk"], "HIGH")
        self.assertEqual(result["score"], 1.0)

    def test_sqlite_store_persists_baseline_event_and_totp_replay_state(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-store-test-") as directory:
            database_path = os.path.join(directory, "sessionlock.sqlite3")
            store = SQLiteSessionStore(database_path)
            store.save_baseline("opaque-session", {"context": {"ip": "127.0.0.1"}})
            store.add_event("opaque-session", {"title": "Baseline captured"})
            store.add_ml_observation(
                "hmac-account-key", [0.1, 0.0, 1.0], "accepted_request"
            )
            self.assertTrue(store.consume_totp_counter("demo-account", 1234))

            reopened_store = SQLiteSessionStore(database_path)
            self.assertEqual(
                reopened_store.get_baseline("opaque-session"),
                {"context": {"ip": "127.0.0.1"}},
            )
            self.assertEqual(
                reopened_store.get_events("opaque-session"),
                [{"title": "Baseline captured"}],
            )
            self.assertEqual(
                reopened_store.get_ml_observations("hmac-account-key"),
                [(1, [0.1, 0.0, 1.0])],
            )
            self.assertFalse(reopened_store.consume_totp_counter("demo-account", 1234))

    def test_isolation_forest_waits_for_profile_then_flags_far_outlier(self):
        store = InMemorySessionStore()
        detector = SessionAnomalyDetector(store, minimum_samples=30)
        account_key = "opaque-account-key"
        for index in range(20):
            detector.record(
                account_key,
                [index / 1000.0, (index % 4) / 1000.0],
                "accepted_request",
            )
        learning = detector.assess(account_key, [0.02, 0.01])
        self.assertEqual(learning["status"], "learning")
        self.assertEqual(learning["sample_count"], 20)

        for index in range(20, 40):
            detector.record(
                account_key,
                [index / 1000.0, (index % 4) / 1000.0],
                "accepted_request",
            )

        familiar = detector.assess(account_key, [0.02, 0.01])
        unusual = detector.assess(account_key, [5.0, 5.0])
        self.assertEqual(familiar["status"], "ready")
        self.assertEqual(unusual["model"], "Isolation Forest")
        self.assertTrue(unusual["anomalous"])
        self.assertLess(unusual["percentile"], 5)
        self.assertEqual(
            len(store.get_ml_observations(account_key, version=MODEL_VERSION)), 40
        )

    def test_ml_can_escalate_allow_but_cannot_override_revoke(self):
        context = {"ip": "127.0.0.1", "user_agent": "SessionLock test browser"}
        store = InMemorySessionStore()
        lock = SessionLock(store=store, context_provider=lambda flask_request: dict(context))
        browser_session = {"username": "alice"}
        observed_request = SimpleNamespace(method="GET", endpoint="account")
        lock.create_baseline(observed_request, browser_session)
        lock.anomaly_detector.assess = lambda account, vector: {
            "status": "ready", "model": "Isolation Forest", "sample_count": 30,
            "minimum_samples": 30, "score": -0.8, "percentile": 2.0,
            "anomalous": True, "threshold_percentile": 5,
        }

        unusual = lock.check_request(observed_request, browser_session)
        self.assertEqual(unusual["decision"], "STEP_UP")
        self.assertEqual(unusual["score"], 0.0)
        self.assertEqual(unusual["risk"], "MEDIUM")
        self.assertIn("anomaly model", unusual["reason"])

        context.update(ip="198.51.100.20", user_agent="Changed browser")
        revoked = lock.check_request(observed_request, browser_session)
        self.assertEqual(revoked["decision"], "REVOKE")

    def test_verified_variation_profile_persists_and_uses_30_day_count(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-profile-test-") as directory:
            store = SQLiteSessionStore(os.path.join(directory, "sessionlock.sqlite3"))
            now = time.time()
            store.record_verified_variations("account-hash", ["user_agent"], now=now - 2)
            store.record_verified_variations("account-hash", ["user_agent"], now=now - 1)
            self.assertEqual(
                store.get_familiar_signals("account-hash", now=now), set()
            )
            store.record_verified_variations("account-hash", ["user_agent"], now=now)
            reopened = SQLiteSessionStore(os.path.join(directory, "sessionlock.sqlite3"))
            self.assertEqual(
                reopened.get_familiar_signals("account-hash", now=now), {"user_agent"}
            )
            self.assertEqual(
                reopened.get_familiar_signals(
                    "account-hash", now=now + reopened.EVENT_RETENTION_SECONDS + 1
                ),
                set(),
            )

    def test_per_account_verified_variability_changes_score_but_never_skips_step_up(self):
        current = {"ip": "192.0.2.10", "user_agent": "Browser A"}
        store = InMemorySessionStore()
        lock = SessionLock(
            store=store,
            context_provider=lambda flask_request: dict(current),
        )
        browser_session = {"username": "alice"}
        observed_request = SimpleNamespace()
        lock.create_baseline(observed_request, browser_session)

        # Three context changes are learned only through the successful-verifier
        # callback. Each callback refreshes the baseline after recording them.
        for user_agent in ("Browser B", "Browser A", "Browser B"):
            current["user_agent"] = user_agent
            lock.accept_context_after_step_up(observed_request, browser_session)

        current["user_agent"] = "Browser A"
        result = lock.check_request(observed_request, browser_session)
        self.assertEqual(result["observed_score"], 0.4)
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["decision"], "STEP_UP")
        self.assertEqual(result["familiar_signals"], ["user_agent"])
        self.assertIn("fresh authenticator verification is still required", result["reason"])

        # A familiar browser variation cannot hide a new network change.
        current.update(ip="198.51.100.11", user_agent="Browser A")
        mixed = lock.check_request(observed_request, browser_session)
        self.assertEqual(mixed["observed_score"], 1.0)
        self.assertAlmostEqual(mixed["score"], 0.6)
        self.assertEqual(mixed["decision"], "STEP_UP")

    def test_sqlite_store_migrates_old_schema_and_expires_old_records(self):
        with tempfile.TemporaryDirectory(prefix="sessionlock-migration-test-") as directory:
            database_path = os.path.join(directory, "sessionlock.sqlite3")
            connection = sqlite3.connect(database_path)
            connection.execute(
                "CREATE TABLE sessionlock_baselines ("
                "session_key TEXT PRIMARY KEY, payload TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE sessionlock_events ("
                "event_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "session_key TEXT NOT NULL, payload TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO sessionlock_baselines VALUES (?, ?)",
                ("legacy-session", json.dumps({"context": {"ip": "127.0.0.1"}})),
            )
            connection.execute(
                "INSERT INTO sessionlock_events(session_key, payload) VALUES (?, ?)",
                ("legacy-session", json.dumps({"title": "Legacy event"})),
            )
            connection.commit()
            connection.close()

            store = SQLiteSessionStore(database_path)
            self.assertEqual(
                store.get_baseline("legacy-session"),
                {"context": {"ip": "127.0.0.1"}},
            )
            self.assertEqual(
                store.get_events("legacy-session"),
                [{"title": "Legacy event"}],
            )
            with store._connect() as migrated:
                stale_time = time.time() - store.EVENT_RETENTION_SECONDS - 1
                migrated.execute(
                    "UPDATE sessionlock_baselines SET updated_at = ? "
                    "WHERE session_key = ?",
                    (stale_time, "legacy-session"),
                )
                migrated.execute(
                    "UPDATE sessionlock_events SET created_at = ? "
                    "WHERE session_key = ?",
                    (stale_time, "legacy-session"),
                )

            store.add_event("new-session", {"title": "New event"})
            self.assertIsNone(store.get_baseline("legacy-session"))
            self.assertEqual(store.get_events("legacy-session"), [])

    def test_country_change_can_require_step_up_without_extra_score(self):
        current = {
            "ip": "192.0.2.15",
            "user_agent": "Demo Browser",
            "country": "IN",
        }
        lock = SessionLock(
            weights={"ip": 0.10, "user_agent": 0.90},
            context_provider=lambda flask_request: dict(current),
            step_up_on_change=("country",),
            signal_labels={"country": "IP country code"},
        )
        browser_session = {}
        observed_request = SimpleNamespace()

        lock.create_baseline(observed_request, browser_session)
        current["country"] = "US"
        country_only_result = lock.check_request(observed_request, browser_session)
        self.assertEqual(country_only_result["decision"], "STEP_UP")
        self.assertEqual(country_only_result["score"], 0.0)

        current.update(ip="198.51.100.27", country="US")
        result = lock.check_request(observed_request, browser_session)

        self.assertEqual(result["decision"], "STEP_UP")
        self.assertAlmostEqual(result["score"], 0.10)
        country = next(item for item in result["signal_details"] if item["key"] == "country")
        self.assertTrue(country["changed"])
        self.assertTrue(country["requires_step_up"])
        self.assertEqual(country["weight"], 0.0)
        self.assertIn("Changed IP country code", result["reason"])

    def test_recent_verification_is_required_before_sensitive_view(self):
        app = Flask(__name__)
        app.secret_key = "test-only-key"
        lock = SessionLock(
            app,
            store=InMemorySessionStore(),
            context_provider=lambda flask_request: {"ip": "local", "user_agent": "test"},
        )

        @app.route("/baseline")
        def baseline():
            lock.create_baseline(request, session)
            return "baseline"

        @app.route("/sensitive")
        @lock.protect(
            require_recent_step_up_seconds=300,
            on_step_up=lambda result: "step-up-required",
        )
        def sensitive():
            return "sensitive-data"

        client = app.test_client()
        self.assertEqual(client.get("/baseline").data, b"baseline")
        self.assertEqual(client.get("/sensitive").data, b"step-up-required")

        with client.session_transaction() as browser_session:
            browser_session["sessionlock_step_up_verified_at"] = time.time()
        response = client.get("/sensitive")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"sensitive-data")


if __name__ == "__main__":
    unittest.main()
