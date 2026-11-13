import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


_instance = tempfile.TemporaryDirectory(prefix="contextlatch-api-test-")
_environment = {
    "CONTEXTLATCH_ENV": "local",
    "CONTEXTLATCH_INSTANCE": _instance.name,
    "CONTEXTLATCH_DATABASE": str(Path(_instance.name) / "contextlatch.sqlite3"),
    "CONTEXTLATCH_SECRET_KEY": "contextlatch-test-key-only-never-use-outside-tests",
    "CONTEXTLATCH_USERNAME": "test-user",
    "CONTEXTLATCH_PASSWORD": "test-password-only",
    "CONTEXTLATCH_TOTP_SECRET": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
}
_previous_environment = {key: os.environ.get(key) for key in _environment}
os.environ.update(_environment)

from backend import main as contextlatch  # noqa: E402

for _key, _old_value in _previous_environment.items():
    if _old_value is None:
        os.environ.pop(_key, None)
    else:
        os.environ[_key] = _old_value


class ContextLatchBackendTests(unittest.TestCase):
    def test_research_report_describes_missing_official_inputs_without_metrics(self):
        report = contextlatch.research_report(row={})

        self.assertEqual(report["status"], "not_run")
        self.assertEqual(
            [item["filename"] for item in report["required_inputs"]],
            ["auth.txt.gz", "redteam.txt.gz"],
        )
        self.assertFalse(report["models"])
        self.assertIn("data/lanl/auth.txt.gz", report["command_example"])
        self.assertIn("data/lanl/redteam.txt.gz", report["command_example"])
        self.assertIn("7.2 GB", report["required_inputs"][0]["description"])
        self.assertIn("email address", report["dataset_access_note"])
        self.assertEqual(report["dataset_license"], "CC0 1.0, as stated by the official LANL dataset page")
        self.assertEqual(report["controlled_policy"]["case_count"], 7)
        self.assertFalse(report["controlled_policy"]["security_effectiveness_claim"])
        self.assertEqual(report["controlled_policy"]["dataset"], "None; scenarios are defined in this source file.")
        self.assertTrue(report["controlled_policy"]["all_properties_satisfied"])
        self.assertEqual(report["controlled_policy"]["properties_satisfied"], 7)
        self.assertEqual(report["iam_ueba_benchmark"]["status"], "not_run")
        self.assertNotIn("candidate_results", report["iam_ueba_benchmark"])

    def test_research_report_includes_saved_iam_ueba_training_result(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "iam_ueba_benchmark.json"
            report_path.write_text(json.dumps({
                "status": "complete",
                "dataset": "IAM-UEBA Dataset",
                "candidate_results": {"trained model": {"holdout": {"average_precision_proxy_label": 0.04}}},
            }), encoding="utf-8")
            with patch.object(contextlatch, "IAM_UEBA_REPORT", report_path):
                report = contextlatch.research_report(row={})

        self.assertEqual(report["iam_ueba_benchmark"]["status"], "complete")
        self.assertEqual(
            report["iam_ueba_benchmark"]["candidate_results"]["trained model"]["holdout"]["average_precision_proxy_label"],
            0.04,
        )

    def test_live_model_status_exposes_experimental_profile_and_policy_boundary(self):
        request = type("Request", (), {"state": type("State", (), {})()})()
        status = contextlatch.model_status(request, {"account": "test-user"})

        self.assertEqual(status["status"], "learning")
        self.assertTrue(status["live_ml_enabled"])
        self.assertEqual(status["minimum_observations"], 50)
        self.assertEqual(
            status["active_model"], "Isolation Forest + Local Outlier Factor"
        )
        self.assertEqual(status["signal_weights"]["browser"], 0.30)
        self.assertTrue(any(
            "Histogram Gradient Boosting" in name
            for name in status["research_candidates"]
        ))
        self.assertIsNone(status["live_accuracy"])
        self.assertIn("unknown", status["live_accuracy_note"].lower())
        self.assertIn("advisory-only", status["decision_boundary"].lower())

    def test_live_anomaly_is_advisory_and_cannot_change_authorization(self):
        request = contextlatch.Request({
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/dashboard",
            "raw_path": b"/api/dashboard",
            "query_string": b"",
            "headers": [(b"user-agent", b"Mozilla/5.0 Chrome/120.0")],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
            "session": {},
        })
        request.scope["route"] = type("Route", (), {"name": "dashboard"})()
        baseline = contextlatch._context(request)
        row = {
            "account": "test-user",
            "baseline": json.dumps(baseline),
            "sid_hash": "a" * 64,
            "created_at": 1.0,
        }
        anomaly = {
            "status": "ready",
            "model": "Isolation Forest + Local Outlier Factor",
            "sample_count": 50,
            "minimum_samples": 50,
            "percentile": 1.0,
            "detector_percentiles": {
                "isolation_forest": 1.0,
                "local_outlier_factor": 2.0,
            },
            "anomalous": True,
            "source": "test-only injected detector output",
        }

        with patch.object(contextlatch._anomaly, "assess", return_value=anomaly):
            result = contextlatch._decision(request, row)
            dashboard = contextlatch._dashboard_payload(request, row)

        self.assertEqual(result["policy_decision"], "ALLOW")
        self.assertEqual(result["decision"], "ALLOW")
        self.assertTrue(result["ml"]["anomalous"])
        self.assertTrue(result["ml"]["advisory_only"])
        self.assertEqual(dashboard["session_status"], "active")
        self.assertTrue(dashboard["events"])
        self.assertTrue(all(event["decision"] == "ALLOW" for event in dashboard["events"]))

    def test_validated_address_and_high_drift_revoke_and_ml_cannot_weaken_it(self):
        request = contextlatch.Request({
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/api/dashboard",
            "raw_path": b"/api/dashboard",
            "query_string": b"",
            "headers": [(b"user-agent", b"Mozilla/5.0 Chrome/120.0")],
            "client": ("127.0.0.1", 12345),
            "server": ("127.0.0.1", 8000),
            "session": {},
        })
        baseline = contextlatch._context(request)
        baseline["ip"] = "203.0.113.4"
        baseline["user_agent"] = "Mozilla/5.0 Firefox/120.0"
        baseline["browser"] = "Firefox"
        row = {
            "account": "test-user",
            "baseline": json.dumps(baseline),
            "sid_hash": "b" * 64,
            "created_at": 1.0,
        }
        anomaly = {
            "status": "ready",
            "model": "Isolation Forest + Local Outlier Factor",
            "sample_count": 50,
            "minimum_samples": 50,
            "percentile": 1.0,
            "detector_percentiles": None,
            "anomalous": True,
        }

        with patch.object(contextlatch._anomaly, "assess", return_value=anomaly):
            result = contextlatch._decision(request, row)

        self.assertEqual(result["policy_decision"], "REVOKE")
        self.assertEqual(result["policy_decision"], "REVOKE")
        self.assertEqual(result["evidence_policy_decision"], "REVOKE")
        self.assertEqual(result["decision"], "REVOKE")

    def test_database_indexes_support_account_and_event_queries(self):
        with contextlatch._connect() as db:
            indexes = {
                row["name"]
                for row in db.execute("SELECT name FROM sqlite_master WHERE type='index'")
            }

        self.assertTrue(
            {
                "cl_events_created_idx",
                "cl_sessions_account_created_idx",
                "cl_failures_started_idx",
            }.issubset(indexes)
        )

    def test_audit_chain_detects_changed_event_and_recovers_when_restored(self):
        sid_hash = "audit-chain-test-session"
        contextlatch._event(sid_hash, "Integrity test event", "ALLOW", 0.0, {"case": "original"})
        with contextlatch._connect() as db:
            event = db.execute(
                "SELECT * FROM cl_events WHERE sid_hash=? ORDER BY event_id DESC LIMIT 1",
                (sid_hash,),
            ).fetchone()
        event_id, original_detail = event["event_id"], event["detail"]
        original_event = dict(event)

        verified = contextlatch._audit_chain_status()
        self.assertTrue(verified["verified"])
        self.assertGreaterEqual(verified["checked_events"], 1)

        with contextlatch._connect() as db:
            db.execute("UPDATE cl_events SET detail=? WHERE event_id=?", ('{"case":"modified"}', event_id))
        tampered = contextlatch._audit_chain_status()
        self.assertFalse(tampered["verified"])
        self.assertEqual(tampered["first_invalid_event_id"], event_id)

        with contextlatch._connect() as db:
            db.execute("UPDATE cl_events SET detail=? WHERE event_id=?", (original_detail, event_id))
        self.assertTrue(contextlatch._audit_chain_status()["verified"])

        with contextlatch._connect() as db:
            db.execute("DELETE FROM cl_events WHERE event_id=?", (event_id,))
        deleted_tail = contextlatch._audit_chain_status()
        self.assertFalse(deleted_tail["verified"])
        self.assertIsNone(deleted_tail["first_invalid_event_id"])

        with contextlatch._connect() as db:
            db.execute(
                """INSERT INTO cl_events(event_id,sid_hash,created_at,event_type,decision,score,detail,previous_hash,event_hash)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                tuple(original_event[name] for name in (
                    "event_id", "sid_hash", "created_at", "event_type", "decision", "score", "detail", "previous_hash", "event_hash"
                )),
            )
        self.assertTrue(contextlatch._audit_chain_status()["verified"])

    def test_operations_readiness_reports_live_local_gaps_without_secret_values(self):
        with patch.object(contextlatch, "_require_evaluated_session", return_value={"account": "test-user"}) as auth:
            report = contextlatch.operations_readiness(object())
        auth.assert_called_once()

        self.assertEqual(report["environment"], "local_evaluation")
        self.assertEqual(report["production_status"], "blocked")
        self.assertTrue(report["audit_observation"]["verified"])
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["Database health"]["status"], "ready")
        self.assertEqual(checks["HTTPS"]["status"], "blocked")
        self.assertEqual(checks["Account and tenant model"]["status"], "blocked")
        serialized = json.dumps(report)
        self.assertNotIn(contextlatch.PASSWORD, serialized)
        self.assertNotIn(contextlatch.TOTP_SECRET, serialized)

    def test_expired_rate_limit_records_are_pruned_on_new_failure(self):
        with contextlatch._connect() as db:
            db.execute(
                "INSERT INTO cl_failures(key,count,started_at) VALUES(?,?,?)",
                ("expired-test-key", 1, 1),
            )

        contextlatch._record_failure("new-test-key")

        with contextlatch._connect() as db:
            expired = db.execute(
                "SELECT 1 FROM cl_failures WHERE key=?", ("expired-test-key",)
            ).fetchone()
        self.assertIsNone(expired)


if __name__ == "__main__":
    unittest.main()
