import csv
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from research.iam_ueba_benchmark import _load_sessions, _make_features, _metrics


class IAMUEBABenchmarkTests(unittest.TestCase):
    def test_proxy_label_is_tied_to_session_and_features_are_past_only(self):
        fields = [
            "event_id", "timestamp", "event_source", "actor", "session", "action",
            "action_target", "action_data", "os_family", "os_variant", "os_version",
            "browser_family", "browser_version", "is_mobile", "geo_ip", "geo_country", "geo_city",
        ]
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "events.csv"
            with source.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields)
                writer.writeheader()
                base = {
                    "event_source": "login_portal", "actor": "<user:1>", "action_target": "",
                    "action_data": "", "os_family": "MacOS", "os_variant": "", "os_version": "",
                    "browser_family": "Chrome", "browser_version": "120", "is_mobile": "false",
                    "geo_ip": "<ip:1>", "geo_country": "<country:1>", "geo_city": "<city:1>",
                }
                writer.writerow({**base, "event_id": 1, "timestamp": "2024-01-01T10:00:00", "session": "<session:1>", "action": "log_in"})
                writer.writerow({**base, "event_id": 2, "timestamp": "2024-01-01T10:01:00", "session": "<session:1>", "action": "flag_session_mismatch"})
                writer.writerow({**base, "event_id": 3, "timestamp": "2024-01-01T10:05:00", "session": "<session:2>", "action": "log_in", "geo_country": "<country:2>"})
            sessions, mismatch_sessions, rows_seen = _load_sessions(source)

        X, y, timestamps = _make_features(sessions, mismatch_sessions)
        self.assertEqual(rows_seen, 3)
        self.assertEqual(X.shape, (2, 17))
        self.assertEqual(y.tolist(), [1, 0])
        self.assertEqual(float(X[1, 9]), 1.0)  # country is novel relative to this user's earlier session
        self.assertEqual(timestamps[0], datetime.fromisoformat("2024-01-01T10:00:00"))

    def test_sessions_at_same_timestamp_do_not_leak_into_each_others_history(self):
        timestamp = datetime.fromisoformat("2024-01-01T10:00:00")
        context = {"browser": "Chrome", "os": "MacOS", "country": "IN", "city": "city-a", "ip": "ip-a"}
        sessions = [
            ("s1", {"timestamp": timestamp, "actor": "u1", "context": context, "is_mobile": 0.0}),
            ("s2", {"timestamp": timestamp, "actor": "u1", "context": context, "is_mobile": 0.0}),
        ]
        X, _, _ = _make_features(sessions, set())
        self.assertEqual(float(X[0, 6]), 0.0)
        self.assertEqual(float(X[1, 6]), 0.0)

    def test_metric_report_labels_unmarked_rows_carefully(self):
        result = _metrics([1, 0], [0.9, 0.1], 0.5)
        self.assertEqual(result["proxy_mismatch_recall_at_calibrated_threshold"], 1.0)
        self.assertEqual(result["unmarked_session_flag_rate"], 0.0)
        self.assertIn("unmarked_sessions_not_confirmed_benign", result)


if __name__ == "__main__":
    unittest.main()
