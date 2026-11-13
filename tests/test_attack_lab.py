import unittest

from attack_lab.app import run_configured_scenario, run_scenario
from contextlatch_core.evidence import evidence_from_context


class AttackLabTests(unittest.IsolatedAsyncioTestCase):
    async def test_configured_synthetic_requests_use_shared_middleware(self):
        baseline = {
            "ip": "198.51.100.25",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTPS",
            "client_sensor": {"controlled_demo": "stable"},
        }
        weights = {
            "ip": 0.40,
            "browser": 0.30,
            "operating_system": 0.10,
            "transport": 0.10,
            "client_sensor": 0.10,
        }
        defaults = {
            "baseline": baseline,
            "baseline_evidence": evidence_from_context(baseline),
            "weights": weights,
            "allow_below": 0.30,
            "step_up_below": 0.70,
            "missing_signals": [],
            "stale_signals": [],
            "ip_evidence": "unvalidated",
            "country_lookup": "not_used",
            "sensitivity": "high",
            "method": "POST",
        }

        weak = await run_configured_scenario(
            **defaults,
            changed_signals=["ip", "browser", "transport"],
        )
        self.assertEqual(weak["decision"], "STEP_UP")
        self.assertEqual(weak["http_status"], 428)
        self.assertFalse(weak["route_ran"])
        self.assertFalse(weak["fixture_session_revoked"])
        weak_deltas = {item["name"]: item for item in weak["signal_deltas"]}
        self.assertTrue(weak_deltas["ip"]["changed"])
        self.assertEqual(weak_deltas["ip"]["before"], "baseline network (masked)")
        self.assertEqual(
            weak_deltas["ip"]["after"], "synthetic TEST-NET range (masked)"
        )
        self.assertTrue(weak_deltas["browser"]["changed"])
        self.assertEqual(weak_deltas["browser"]["before"], "Chrome")
        self.assertEqual(weak_deltas["browser"]["after"], "Firefox")
        self.assertTrue(weak_deltas["transport"]["changed"])
        self.assertEqual(weak_deltas["transport"]["before"], "HTTPS")
        self.assertEqual(weak_deltas["transport"]["after"], "HTTP")

        validated = await run_configured_scenario(
            **{**defaults, "ip_evidence": "validated"},
            changed_signals=["ip", "browser", "transport"],
        )
        self.assertEqual(validated["decision"], "REVOKE")
        self.assertEqual(validated["http_status"], 401)
        self.assertFalse(validated["route_ran"])
        self.assertTrue(validated["fixture_session_revoked"])
        self.assertEqual(set(validated["changed_signals"]), {"ip", "browser", "transport"})
        self.assertIn("Firefox", validated["simulated_context"]["user_agent"])
        self.assertEqual(validated["simulated_context"]["tls_channel"], "HTTP")

    async def test_custom_signal_quality_and_forwarded_header_scenarios(self):
        baseline = {
            "ip": "198.51.100.25",
            "browser": "Chrome",
            "operating_system": "macOS",
            "transport": "HTTPS",
            "client_sensor": {"controlled_demo": "stable"},
        }
        weights = {
            "ip": 0.40,
            "browser": 0.30,
            "operating_system": 0.10,
            "transport": 0.10,
            "client_sensor": 0.10,
        }
        common = {
            "baseline": baseline,
            "baseline_evidence": evidence_from_context(baseline),
            "weights": weights,
            "allow_below": 0.30,
            "step_up_below": 0.70,
            "changed_signals": [],
            "missing_signals": ["browser"],
            "stale_signals": [],
            "ip_evidence": "unvalidated",
            "country_lookup": "not_used",
            "sensitivity": "critical",
            "method": "DELETE",
        }
        missing = await run_configured_scenario(**common)
        self.assertEqual(missing["decision"], "RESTRICT")
        self.assertEqual(missing["http_status"], 403)
        self.assertFalse(missing["route_ran"])

        spoof = await run_configured_scenario(
            **{**common, "missing_signals": [], "sensitivity": "normal", "method": "GET"},
            forwarded_attempt=True,
        )
        self.assertEqual(spoof["decision"], "ALLOW")
        self.assertTrue(spoof["route_ran"])
        self.assertEqual(spoof["forwarded_header_handling"], "ignored by default")

    async def test_local_controlled_scenarios_enforce_real_middleware(self):
        expected = {
            "normal": ("ALLOW", 200, True),
            "user_agent": ("STEP_UP", 428, False),
            "missing": ("RESTRICT", 403, False),
            "stale": ("RESTRICT", 403, False),
            "lookup_unavailable": ("RESTRICT", 403, False),
            "lookup_stale": ("RESTRICT", 403, False),
            "forwarded_spoof": ("ALLOW", 200, True),
            "trusted_proxy": ("STEP_UP", 428, False),
            "revoke": ("REVOKE", 401, False),
        }
        for name, expected_result in expected.items():
            with self.subTest(scenario=name):
                result = await run_scenario(name)
                self.assertTrue(result["controlled_test_data"])
                self.assertEqual(
                    (result["decision"], result["http_status"], result["route_ran"]),
                    expected_result,
                )
        spoof = await run_scenario("forwarded_spoof")
        self.assertEqual(spoof["forwarded_header"], "ignored by default")
        unavailable = await run_scenario("lookup_unavailable")
        self.assertTrue(any(item["source"] == "unavailable" for item in unavailable["evidence"]))
        stale_lookup = await run_scenario("lookup_stale")
        self.assertTrue(any(item["source"] == "externally_inferred" and item["freshness"] == "stale" for item in stale_lookup["evidence"]))

    async def test_stepup_success_refreshes_baseline_and_retries(self):
        result = await run_scenario("stepup_success")
        self.assertEqual(result["first_http_status"], 428)
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["decision"], "ALLOW")
        self.assertTrue(result["route_ran"])

    async def test_stepup_failure_keeps_protected_route_blocked(self):
        result = await run_scenario("stepup_failure")
        self.assertEqual(result["first_http_status"], 428)
        self.assertEqual(result["http_status"], 428)
        self.assertEqual(result["decision"], "STEP_UP")
        self.assertFalse(result["route_ran"])


if __name__ == "__main__":
    unittest.main()
