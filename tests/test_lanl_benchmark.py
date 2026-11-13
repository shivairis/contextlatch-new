import contextlib
import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path

from research.lanl_benchmark import (
    _ensemble_anomaly_scores,
    _uniform_sample,
    _weighted_metrics,
    run,
)


class LanlBenchmarkMetricTests(unittest.TestCase):
    def test_rank_ensemble_escalates_when_either_detector_finds_an_outlier(self):
        calibration = [0.1, 0.2, 0.3, 0.4]
        combined = _ensemble_anomaly_scores(
            forest_scores=[0.15, 0.15, 0.35],
            density_scores=[0.15, 0.35, 0.15],
            calibration_forest=calibration,
            calibration_density=calibration,
        )

        self.assertEqual(combined.tolist(), [25.0, 75.0, 75.0])

    def test_rank_ensemble_rejects_empty_calibration_reference(self):
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            _ensemble_anomaly_scores([0.2], [0.2], [], [0.1])

    def test_lof_sample_is_bounded_uniform_and_reproducible(self):
        rows = [[float(index)] for index in range(100)]

        first = _uniform_sample(rows, maximum=12, seed=77)
        second = _uniform_sample(rows, maximum=12, seed=77)

        self.assertEqual(first.shape, (12, 1))
        self.assertEqual(first.tolist(), second.tolist())

    def test_unmarked_flag_rate_uses_sample_weights(self):
        result = _weighted_metrics(
            labels=[0, 0, 1, 1],
            scores=[0.2, 0.8, 0.9, 0.1],
            weights=[2.0, 2.0, 1.0, 1.0],
            threshold=0.5,
        )

        self.assertEqual(result["observed_unmarked_flag_rate_at_threshold"], 0.5)
        self.assertEqual(
            result[
                "recall_for_listed_redteam_events_at_pre_holdout_99th_percentile_calibration_threshold"
            ],
            0.5,
        )

    def test_metrics_are_unavailable_without_both_label_classes(self):
        result = _weighted_metrics(
            labels=[0, 0],
            scores=[0.2, 0.8],
            weights=[1.0, 1.0],
            threshold=0.5,
        )

        self.assertIn("unavailable", result["status"])

    def test_report_output_cannot_replace_an_input_file(self):
        with tempfile.TemporaryDirectory(prefix="contextlatch-report-path-test-") as directory:
            auth_path = Path(directory) / "auth.txt.gz"
            redteam_path = Path(directory) / "redteam.txt.gz"
            auth_path.touch()
            redteam_path.touch()

            with self.assertRaisesRegex(ValueError, "must not overwrite"):
                run(
                    auth_path,
                    redteam_path,
                    cutoff=100,
                    max_unmarked=10,
                    max_test_unmarked=10,
                    calibration_cutoff=50,
                    report_out=auth_path,
                )

    def test_pipeline_writes_aggregate_four_model_report_from_isolated_fixture(self):
        with tempfile.TemporaryDirectory(prefix="contextlatch-benchmark-test-") as directory:
            root = Path(directory)
            auth_path = root / "auth.txt.gz"
            redteam_path = root / "redteam.txt.gz"
            report_path = root / "report.json"
            events = []
            markers = []

            for timestamp in range(1, 41, 2):
                source = "src{}".format(timestamp % 7)
                destination = "dst{}".format(timestamp % 5)
                events.append((timestamp, "account-a", source, destination))
                if timestamp == 39:
                    markers.append((timestamp, "account-a", source, destination))
            for timestamp in range(51, 91, 2):
                events.append((timestamp, "account-a", "cal{}".format(timestamp % 6), "dst{}".format(timestamp % 4)))
            for timestamp in range(101, 141, 2):
                source = "test{}".format(timestamp % 8)
                destination = "dst{}".format(timestamp % 5)
                events.append((timestamp, "account-a", source, destination))
                if timestamp in (121, 131):
                    markers.append((timestamp, "account-a", source, destination))

            with gzip.open(auth_path, "wt", encoding="utf-8") as auth_file:
                for timestamp, user, source, destination in events:
                    auth_file.write(
                        "{},{},target,{},{},Negotiate,Interactive,LogOn,Success\n".format(
                            timestamp, user, source, destination
                        )
                    )
            with gzip.open(redteam_path, "wt", encoding="utf-8") as redteam_file:
                for timestamp, user, source, destination in markers:
                    redteam_file.write(
                        "{},{},{},{}\n".format(timestamp, user, source, destination)
                    )

            with contextlib.redirect_stdout(io.StringIO()):
                report = run(
                    auth_path,
                    redteam_path,
                    cutoff=100,
                    max_unmarked=100,
                    max_test_unmarked=100,
                    calibration_cutoff=50,
                    report_out=report_path,
                    max_lof_training=10,
                )

            self.assertEqual(len(report["models"]), 4)
            self.assertIn(
                "Isolation Forest + Local Outlier Factor (calibrated rank ensemble)",
                report["models"],
            )
            self.assertEqual(report["lof_training_sample_count"], 10)
            self.assertEqual(report["lof_test_unmarked_sample"], 10)
            self.assertEqual(
                report["lof_test_unmarked_sample_weight"],
                report["test_unmarked_seen"] / 10,
            )
            self.assertTrue(report_path.is_file())
            self.assertNotIn("account-a", json.dumps(json.loads(report_path.read_text())))

    def test_lof_sample_cap_must_support_neighbor_scoring(self):
        with tempfile.TemporaryDirectory(prefix="contextlatch-lof-cap-test-") as directory:
            auth_path = Path(directory) / "auth.txt.gz"
            redteam_path = Path(directory) / "redteam.txt.gz"
            auth_path.touch()
            redteam_path.touch()

            with self.assertRaisesRegex(ValueError, "at least two"):
                run(
                    auth_path,
                    redteam_path,
                    cutoff=100,
                    max_unmarked=10,
                    max_test_unmarked=10,
                    calibration_cutoff=50,
                    max_lof_training=1,
                )


if __name__ == "__main__":
    unittest.main()
