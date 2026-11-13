import unittest
from pathlib import Path

from backend.iam_ueba_live import FEATURE_NAMES, IAMUEBALiveScorer, live_features
from research.iam_ueba_benchmark import FEATURE_NAMES as TRAINING_FEATURE_NAMES


class IAMUEBALiveModelTests(unittest.TestCase):
    def test_live_feature_contract_matches_training_contract(self):
        self.assertEqual(FEATURE_NAMES, tuple(TRAINING_FEATURE_NAMES))
        history = [{
            "browser": "Chrome", "operating_system": "macOS", "country": "IN",
            "ip_scope": "public", "city": "Bengaluru", "ip": "203.0.113.10",
            "user_agent": "Desktop Chrome",
        }]
        current = {
            "browser": "Firefox", "operating_system": "macOS", "country": "IN",
            "ip_scope": "public", "ip": "203.0.113.20", "user_agent": "Desktop Firefox",
        }
        vector, explanation = live_features(current, history, now=1_760_000_000)
        self.assertEqual(len(vector), len(FEATURE_NAMES))
        self.assertEqual(vector[7:12], [1.0, 0.0, 0.0, 0.0, 1.0])
        self.assertEqual(explanation["prior_sessions_used"], 1)
        self.assertTrue(explanation["new_context"]["browser"])
        self.assertIsNone(explanation["new_context"]["city"])

    def test_shipped_trained_artifact_scores_a_live_observation(self):
        artifact = Path(__file__).resolve().parents[1] / "models" / "iam_ueba_session_mismatch_model.joblib"
        self.assertTrue(artifact.is_file(), "the pre-trained model must ship with the project")
        scorer = IAMUEBALiveScorer(artifact)
        current = {
            "browser": "Chrome", "operating_system": "macOS", "country": "unknown",
            "city": "unknown", "ip": "127.0.0.1", "ip_scope": "loopback",
            "user_agent": "ContextLatch live integration test",
        }
        result = scorer.score(current, [], now=1_760_000_000)
        self.assertEqual(result["status"], "scored")
        self.assertGreaterEqual(result["score"], 0.0)
        self.assertLessEqual(result["score"], 1.0)
        self.assertTrue(result["advisory_only"])
        self.assertIn("proxy label", result["interpretation"])


if __name__ == "__main__":
    unittest.main()
