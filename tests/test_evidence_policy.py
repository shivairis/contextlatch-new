import time
import unittest

from contextlatch_core.evidence import evidence_item, evaluate_evidence_drift


class EvidencePolicyTests(unittest.TestCase):
    def setUp(self):
        self.weights = {"ip": 0.4, "browser": 0.3, "operating_system": 0.1, "transport": 0.2}
        self.baseline = {"ip": "198.51.100.1", "browser": "Chrome",
                         "operating_system": "macOS", "transport": "HTTPS"}

    def test_client_asserted_browser_change_cannot_revoke_alone(self):
        current = dict(self.baseline, browser="Firefox")
        evidence = [
            evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True,
                          validation="Test fixture: direct server peer observation."),
            evidence_item("browser", "Firefox", "client_asserted"),
            evidence_item("operating_system", "macOS", "client_asserted"),
            evidence_item("transport", "HTTPS", "server_observed"),
        ]
        result = evaluate_evidence_drift(
            self.baseline, current, self.weights, evidence, sensitivity="high",
        )
        self.assertEqual(result["decision"], "STEP_UP")
        self.assertIn("CLIENT_ASSERTED_SIGNAL_CHANGED", result["reason_codes"])
        self.assertNotEqual(result["decision"], "REVOKE")

    def test_missing_evidence_restricts_critical_action(self):
        current = dict(self.baseline)
        evidence = [
            evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True,
                          validation="Test fixture: direct server peer observation."),
            evidence_item("browser", None, "unavailable", freshness="unavailable"),
            evidence_item("operating_system", "macOS", "client_asserted"),
            evidence_item("transport", "HTTPS", "server_observed"),
        ]
        result = evaluate_evidence_drift(
            self.baseline, current, self.weights, evidence, sensitivity="critical",
        )
        self.assertEqual(result["decision"], "RESTRICT")
        self.assertIn("EVIDENCE_MISSING_OR_STALE", result["reason_codes"])

    def test_stale_evidence_is_not_treated_as_a_match(self):
        current = dict(self.baseline)
        evidence = [
            evidence_item("ip", "198.51.100.0/24", "server_observed", validated=True,
                          observed_at=time.time() - 600),
            evidence_item("browser", "Chrome", "client_asserted"),
            evidence_item("operating_system", "macOS", "client_asserted"),
            evidence_item("transport", "HTTPS", "server_observed"),
        ]
        result = evaluate_evidence_drift(
            self.baseline, current, self.weights, evidence, sensitivity="critical",
        )
        self.assertEqual(result["decision"], "RESTRICT")
        self.assertEqual(result["signals"][0]["evidence"]["freshness"], "stale")

    def test_two_independent_validated_changes_can_revoke(self):
        current = dict(self.baseline, ip="203.0.113.10", transport="HTTP")
        evidence = [
            evidence_item("ip", "203.0.113.0/24", "server_observed", validated=True,
                          validation="Test fixture: direct server peer observation."),
            evidence_item("browser", "Chrome", "client_asserted"),
            evidence_item("operating_system", "macOS", "client_asserted"),
            evidence_item("transport", "HTTP", "server_observed", validated=True,
                          validation="Test fixture: server-observed request scheme."),
        ]
        weights = {"ip": 0.7, "browser": 0.1, "operating_system": 0.1, "transport": 0.1}
        result = evaluate_evidence_drift(self.baseline, current, weights, evidence)
        self.assertEqual(result["decision"], "REVOKE")
        self.assertEqual(set(result["strong_changed_signals"]), {"ip", "transport"})


if __name__ == "__main__":
    unittest.main()
