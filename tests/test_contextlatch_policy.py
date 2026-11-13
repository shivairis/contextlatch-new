import unittest

from contextlatch_core import evaluate_drift


class ContextLatchPolicyTests(unittest.TestCase):
    def setUp(self):
        self.weights = {
            "ip": 0.45,
            "browser": 0.35,
            "operating_system": 0.10,
            "transport": 0.10,
        }
        self.baseline = {
            "ip": "127.0.0.1",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTP",
        }

    def test_stable_context_allows_with_no_drift(self):
        result = evaluate_drift(self.baseline, dict(self.baseline), self.weights)

        self.assertEqual(result["decision"], "ALLOW")
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["changes"], [])

    def test_browser_change_requests_step_up(self):
        current = dict(self.baseline, browser="Firefox")

        result = evaluate_drift(self.baseline, current, self.weights)

        self.assertEqual(result["decision"], "STEP_UP")
        self.assertEqual(result["score"], 0.35)
        self.assertEqual(result["changes"], ["browser"])

    def test_network_and_browser_change_revokes(self):
        current = dict(self.baseline, ip="203.0.113.5", browser="Firefox")

        result = evaluate_drift(self.baseline, current, self.weights)

        self.assertEqual(result["decision"], "REVOKE")
        self.assertEqual(result["score"], 0.80)

    def test_custom_threshold_boundaries_are_explicit(self):
        current = dict(self.baseline, transport="HTTPS")

        self.assertEqual(
            evaluate_drift(
                self.baseline,
                current,
                self.weights,
                allow_below=0.10,
                step_up_below=0.50,
            )["decision"],
            "STEP_UP",
        )
        self.assertEqual(
            evaluate_drift(
                self.baseline,
                current,
                self.weights,
                allow_below=0.05,
                step_up_below=0.10,
            )["decision"],
            "REVOKE",
        )


if __name__ == "__main__":
    unittest.main()
