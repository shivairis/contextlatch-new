import tempfile
import unittest
from pathlib import Path

from contextlatch_core import (
    MODEL_VERSION,
    SQLiteObservationStore,
    SessionAnomalyDetector,
    request_features,
)
from sessionlock import InMemorySessionStore


class ContextLatchModelTests(unittest.TestCase):
    def test_feature_schema_uses_more_route_buckets(self):
        request = type("Request", (), {"method": "GET", "endpoint": "/api/dashboard"})()
        context = {
            "ip": "127.0.0.1",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0",
            "tls_channel": "http",
        }

        vector = request_features(request, context, context, now=1_759_641_600)

        self.assertEqual(len(vector), 95)
        self.assertTrue(all(isinstance(value, float) for value in vector))
        self.assertEqual(MODEL_VERSION, "contextlatch-request-v3")

    def test_route_features_use_all_64_buckets(self):
        context = {
            "ip": "127.0.0.1",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0",
            "tls_channel": "http",
        }
        baseline = dict(context)
        observed_buckets = set()
        for index in range(512):
            request = type(
                "Request",
                (),
                {"method": "GET", "endpoint": f"/api/test/{index}"},
            )()
            vector = request_features(request, context, baseline, now=1_759_641_600)
            observed_buckets.update(
                bucket
                for bucket, value in enumerate(vector[10:10 + 64])
                if value == 1.0
            )

        self.assertEqual(observed_buckets, set(range(64)))

    def test_ensemble_waits_for_real_profile_and_exposes_both_ranks(self):
        store = InMemorySessionStore()
        detector = SessionAnomalyDetector(store, minimum_samples=30)
        account = "test-account-profile"
        for index in range(40):
            detector.record(
                account,
                [index / 1000.0, (index % 4) / 1000.0],
                "accepted_request",
            )

        familiar = detector.assess(account, [0.02, 0.0])
        unusual = detector.assess(account, [5.0, 5.0])

        self.assertEqual(familiar["status"], "ready")
        self.assertEqual(
            familiar["model"], "Isolation Forest + Local Outlier Factor"
        )
        self.assertEqual(
            set(familiar["detector_percentiles"]),
            {"isolation_forest", "local_outlier_factor"},
        )
        self.assertEqual(familiar["version"], MODEL_VERSION)
        self.assertTrue(unusual["anomalous"])
        self.assertLess(unusual["percentile"], 5)

    def test_new_profile_schema_does_not_reuse_prior_version_observations(self):
        store = InMemorySessionStore()
        account = "versioned-account-profile"
        store.add_ml_observation(
            account,
            [0.1, 0.2],
            "accepted_request",
            version="contextlatch-request-v2",
        )

        status = SessionAnomalyDetector(store).profile_status(account)

        self.assertEqual(status["status"], "learning")
        self.assertEqual(status["observations"], 0)

    def test_profile_summary_reports_real_source_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteObservationStore(Path(directory) / "profile.sqlite3")
            detector = SessionAnomalyDetector(store, minimum_samples=3)
            detector.record("summary-account", [0.1, 0.2], "accepted_policy_allow")
            detector.record("summary-account", [0.2, 0.3], "authenticator_verified_step_up")
            detector.record("summary-account", [0.3, 0.4], "accepted_policy_allow")

            summary = store.profile_summary("summary-account")

        self.assertEqual(summary["observations"], 3)
        self.assertEqual(summary["source_counts"]["accepted_policy_allow"]["count"], 2)
        self.assertEqual(
            summary["source_counts"]["authenticator_verified_step_up"]["count"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
