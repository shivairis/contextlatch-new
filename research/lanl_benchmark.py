"""Chronological model comparison on LANL's released authentication events.

This is an offline research benchmark, not a source of fabricated live-session
traffic. It consumes the original auth.txt.gz and redteam.txt.gz files, keeps
raw identifiers only in process memory while deriving account-history features,
and prints aggregate metrics without exporting identities or event rows.
"""

import argparse
import gzip
import hashlib
import json
import math
import os
import platform
import random
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor


SOURCE_BITS = 8192
SOURCE_BYTES = SOURCE_BITS // 8
AUTH_BUCKETS = 8
LOGON_BUCKETS = 8
ORIENTATION_BUCKETS = 4
RANDOM_SEED = 20261002


def _open_text(path):
    path = Path(path)
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


def _bit_position(value):
    digest = hashlib.blake2b(value.encode("utf-8", "replace"), digest_size=8).digest()
    return int.from_bytes(digest, "big") % SOURCE_BITS


def _bucket(value, count, namespace):
    digest = hashlib.blake2b((namespace + ":" + value).encode("utf-8", "replace"), digest_size=4).digest()
    return int.from_bytes(digest, "big") % count


class AccountHistory:
    """Bounded, hashed per-account source/destination history for streaming."""

    def __init__(self):
        self.last_time = {}
        self.event_count = {}
        self.source_bits = {}
        self.destination_bits = {}

    @staticmethod
    def _novel(bitmaps, account, value):
        bitmap = bitmaps.get(account)
        if bitmap is None:
            bitmap = bytearray(SOURCE_BYTES)
            bitmaps[account] = bitmap
        position = _bit_position(value)
        index, bit = divmod(position, 8)
        mask = 1 << bit
        seen = bool(bitmap[index] & mask)
        bitmap[index] |= mask
        return 0.0 if seen else 1.0

    def vector(self, timestamp, account, source, destination, auth_type, logon_type, orientation, result):
        previous = self.last_time.get(account)
        gap = min(math.log1p(max(0, timestamp - previous)), 16.0) / 16.0 if previous is not None else 1.0
        count = min(math.log1p(self.event_count.get(account, 0)), 16.0) / 16.0
        new_source = self._novel(self.source_bits, account, source)
        new_destination = self._novel(self.destination_bits, account, destination)
        self.last_time[account] = timestamp
        self.event_count[account] = self.event_count.get(account, 0) + 1

        values = [gap, count, new_source, new_destination, float(result.lower() == "success"), float(result.lower() != "success")]
        values.extend(float(index == _bucket(auth_type, AUTH_BUCKETS, "auth")) for index in range(AUTH_BUCKETS))
        values.extend(float(index == _bucket(logon_type, LOGON_BUCKETS, "logon")) for index in range(LOGON_BUCKETS))
        values.extend(float(index == _bucket(orientation, ORIENTATION_BUCKETS, "orientation")) for index in range(ORIENTATION_BUCKETS))
        return values


class Reservoir:
    def __init__(self, capacity, seed):
        self.capacity = capacity
        self.random = random.Random(seed)
        self.seen = 0
        self.rows = []

    def add(self, item):
        self.seen += 1
        if len(self.rows) < self.capacity:
            self.rows.append(item)
            return
        position = self.random.randrange(self.seen)
        if position < self.capacity:
            self.rows[position] = item


def load_redteam(path):
    events = set()
    with _open_text(path) as handle:
        for line in handle:
            columns = line.rstrip("\r\n").split(",")
            if len(columns) >= 4:
                events.add((columns[0], columns[1], columns[2], columns[3]))
    return events


def _weighted_metrics(labels, scores, weights, threshold):
    if len(set(labels)) < 2:
        return {"status": "unavailable: holdout must contain unmarked and red-team-marker events"}
    ap = average_precision_score(labels, scores, sample_weight=weights)
    auc = roc_auc_score(labels, scores, sample_weight=weights)
    true_positive = sum(weight for label, score, weight in zip(labels, scores, weights) if label == 1 and score >= threshold)
    unmarked_flagged = sum(weight for label, score, weight in zip(labels, scores, weights) if label == 0 and score >= threshold)
    positive_weight = sum(weight for label, weight in zip(labels, weights) if label == 1)
    unmarked_weight = sum(weight for label, weight in zip(labels, weights) if label == 0)
    return {
        "average_precision": round(float(ap), 6),
        "roc_auc": round(float(auc), 6),
        "recall_for_listed_redteam_events_at_pre_holdout_99th_percentile_calibration_threshold": round(float(true_positive / positive_weight), 6) if positive_weight else None,
        "observed_unmarked_flag_rate_at_threshold": round(float(unmarked_flagged / unmarked_weight), 6) if unmarked_weight else None,
        "calibrated_threshold": round(float(threshold), 8),
    }


def _empirical_percentiles(scores, reference_scores):
    reference = np.sort(np.asarray(reference_scores, dtype=np.float64))
    values = np.asarray(scores, dtype=np.float64)
    if reference.size == 0:
        raise ValueError("calibration scores must not be empty")
    return 100.0 * np.searchsorted(reference, values, side="right") / reference.size


def _ensemble_anomaly_scores(forest_scores, density_scores, calibration_forest, calibration_density):
    forest_ranks = _empirical_percentiles(forest_scores, calibration_forest)
    density_ranks = _empirical_percentiles(density_scores, calibration_density)
    return np.maximum(forest_ranks, density_ranks)


def _uniform_sample(rows, maximum, seed):
    values = np.asarray(rows, dtype=np.float32)
    if len(values) <= maximum:
        return values
    selected = np.sort(
        np.random.RandomState(seed).choice(len(values), size=maximum, replace=False)
    )
    return values[selected]


def run(auth_path, redteam_path, cutoff, max_unmarked, max_test_unmarked, calibration_cutoff=None, report_out=None, max_lof_training=20000):
    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()
    auth_path = Path(auth_path).expanduser()
    redteam_path = Path(redteam_path).expanduser()
    output = Path(report_out).expanduser() if report_out else None
    for label, path in (("auth", auth_path), ("redteam", redteam_path)):
        if not path.is_file():
            raise FileNotFoundError("{} input file does not exist: {}".format(label, path))
    if output and output.resolve() in {auth_path.resolve(), redteam_path.resolve()}:
        raise ValueError("report output must not overwrite either input dataset file")
    if cutoff <= 0:
        raise ValueError("holdout cutoff must be positive")
    if max_unmarked < 1 or max_test_unmarked < 1:
        raise ValueError("unmarked training and calibration/holdout sample caps must be positive")
    if max_lof_training < 2:
        raise ValueError("LOF training sample cap must be at least two")
    calibration_cutoff = cutoff - 5 * 24 * 60 * 60 if calibration_cutoff is None else calibration_cutoff
    if not 0 < calibration_cutoff < cutoff:
        raise ValueError("calibration cutoff must be after the dataset start and earlier than the holdout cutoff")
    attack_events = load_redteam(redteam_path)
    train_unmarked = Reservoir(max_unmarked, RANDOM_SEED)
    train_attack = []
    calibration_unmarked = Reservoir(max_test_unmarked, RANDOM_SEED + 2)
    test_unmarked = Reservoir(max_test_unmarked, RANDOM_SEED + 1)
    test_attack = []
    history = AccountHistory()
    previous_timestamp = -1
    training_events = calibration_events = calibration_attack_events = test_events = malformed = 0

    with _open_text(auth_path) as handle:
        for line_number, line in enumerate(handle, 1):
            columns = line.rstrip("\r\n").split(",")
            if len(columns) != 9:
                malformed += 1
                continue
            raw_time, user, _destination_user, source, destination, auth_type, logon_type, orientation, result = columns
            try:
                timestamp = int(raw_time)
            except ValueError:
                malformed += 1
                continue
            if timestamp < previous_timestamp:
                raise ValueError("auth.txt.gz must be ordered by nondecreasing event time for a leakage-safe temporal replay.")
            previous_timestamp = timestamp
            label = int((raw_time, user, source, destination) in attack_events)
            vector = history.vector(timestamp, user, source, destination, auth_type, logon_type, orientation, result)
            if timestamp < calibration_cutoff:
                training_events += 1
                if label:
                    train_attack.append(vector)
                else:
                    train_unmarked.add(vector)
            elif timestamp < cutoff:
                calibration_events += 1
                if label:
                    calibration_attack_events += 1
                else:
                    calibration_unmarked.add(vector)
            else:
                test_events += 1
                if label:
                    test_attack.append(vector)
                else:
                    test_unmarked.add(vector)
            if line_number % 5_000_000 == 0:
                print("Processed {:,} authentication events".format(line_number), flush=True)

    if not train_unmarked.rows or not calibration_unmarked.rows or not test_unmarked.rows or not test_attack:
        raise ValueError("The selected chronological split needs unmarked training and calibration rows, plus unmarked and red-team-marker holdout events. Choose predeclared cutoffs that satisfy this, then keep them fixed for comparison.")

    x_train_unmarked = np.asarray(train_unmarked.rows, dtype=np.float32)
    x_train = np.vstack([x_train_unmarked, np.asarray(train_attack, dtype=np.float32)]) if train_attack else x_train_unmarked
    y_train = np.concatenate([np.zeros(len(x_train_unmarked), dtype=np.int8), np.ones(len(train_attack), dtype=np.int8)])
    x_calibration_unmarked = np.asarray(calibration_unmarked.rows, dtype=np.float32)
    x_test_unmarked = np.asarray(test_unmarked.rows, dtype=np.float32)
    x_test_attack = np.asarray(test_attack, dtype=np.float32)
    x_test = np.vstack([x_test_unmarked, x_test_attack])
    y_test = np.concatenate([np.zeros(len(x_test_unmarked), dtype=np.int8), np.ones(len(x_test_attack), dtype=np.int8)])
    unmarked_test_weight = test_unmarked.seen / len(x_test_unmarked)
    sample_weights = np.concatenate([np.full(len(x_test_unmarked), unmarked_test_weight), np.ones(len(x_test_attack))])

    models = {}
    forest = IsolationForest(n_estimators=200, max_samples=min(256, len(x_train_unmarked)), contamination="auto", random_state=42, n_jobs=-1)
    forest.fit(x_train_unmarked)
    calibration_forest_scores = -forest.score_samples(x_calibration_unmarked)
    test_forest_scores = -forest.score_samples(x_test)
    models["Isolation Forest (unlabeled training)"] = (
        test_forest_scores,
        y_test,
        sample_weights,
        float(np.quantile(calibration_forest_scores, 0.99)),
    )

    lof_training_count = min(len(x_train_unmarked), max_lof_training)
    if lof_training_count < 2:
        raise ValueError("LOF requires at least two unmarked training observations")
    x_lof_train = _uniform_sample(x_train_unmarked, max_lof_training, RANDOM_SEED)
    x_lof_calibration_unmarked = _uniform_sample(
        calibration_unmarked.rows, max_lof_training, RANDOM_SEED + 1
    )
    x_lof_test_unmarked = _uniform_sample(
        test_unmarked.rows, max_lof_training, RANDOM_SEED + 2
    )
    x_lof_test = np.vstack([x_lof_test_unmarked, x_test_attack])
    y_lof_test = np.concatenate(
        [
            np.zeros(len(x_lof_test_unmarked), dtype=np.int8),
            np.ones(len(x_test_attack), dtype=np.int8),
        ]
    )
    lof_unmarked_weight = test_unmarked.seen / len(x_lof_test_unmarked)
    lof_sample_weights = np.concatenate(
        [np.full(len(x_lof_test_unmarked), lof_unmarked_weight), np.ones(len(x_test_attack))]
    )
    density_detector = LocalOutlierFactor(
        n_neighbors=min(20, len(x_lof_train) - 1),
        novelty=True,
        n_jobs=-1,
    )
    density_detector.fit(x_lof_train)
    calibration_density_scores = -density_detector.score_samples(x_lof_calibration_unmarked)
    test_density_scores = -density_detector.score_samples(x_lof_test)
    models["Local Outlier Factor (unlabeled training)"] = (
        test_density_scores,
        y_lof_test,
        lof_sample_weights,
        float(np.quantile(calibration_density_scores, 0.99)),
    )

    calibration_forest_ensemble_scores = -forest.score_samples(x_lof_calibration_unmarked)
    calibration_ensemble_scores = _ensemble_anomaly_scores(
        calibration_forest_ensemble_scores,
        calibration_density_scores,
        calibration_forest_ensemble_scores,
        calibration_density_scores,
    )
    test_forest_ensemble_scores = -forest.score_samples(x_lof_test)
    test_ensemble_scores = _ensemble_anomaly_scores(
        test_forest_ensemble_scores,
        test_density_scores,
        calibration_forest_ensemble_scores,
        calibration_density_scores,
    )
    models["Isolation Forest + Local Outlier Factor (calibrated rank ensemble)"] = (
        test_ensemble_scores,
        y_lof_test,
        lof_sample_weights,
        float(np.quantile(calibration_ensemble_scores, 0.99)),
    )

    if len(set(y_train)) == 2:
        supervised = HistGradientBoostingClassifier(max_iter=150, learning_rate=0.06, max_leaf_nodes=15, l2_regularization=1.0, class_weight="balanced", random_state=42)
        supervised.fit(x_train, y_train)
        calibration_supervised_scores = supervised.predict_proba(x_calibration_unmarked)[:, 1]
        models["Histogram Gradient Boosting (red-team labels)"] = (
            supervised.predict_proba(x_test)[:, 1],
            y_test,
            sample_weights,
            float(np.quantile(calibration_supervised_scores, 0.99)),
        )

    report = {
        "dataset": "LANL Comprehensive, Multi-Source Cyber-Security Events (auth.txt.gz + redteam.txt.gz)",
        "data_source": "https://csr.lanl.gov/data/cyber1/",
        "dataset_doi": "10.17021/1179829",
        "dataset_license": "CC0 1.0 (as stated on the official LANL dataset page)",
        "dataset_citation": "A. D. Kent, Comprehensive, Multi-Source Cybersecurity Events, Los Alamos National Laboratory, 2015, doi:10.17021/1179829.",
        "cutoff_seconds": cutoff,
        "calibration_cutoff_seconds": calibration_cutoff,
        "training_event_count": training_events,
        "training_redteam_count": len(train_attack),
        "calibration_event_count": calibration_events,
        "calibration_redteam_marker_count_excluded_from_threshold": calibration_attack_events,
        "calibration_unmarked_seen": calibration_unmarked.seen,
        "calibration_unmarked_sample": len(x_calibration_unmarked),
        "test_event_count": test_events,
        "test_redteam_count": len(test_attack),
        "test_unmarked_seen": test_unmarked.seen,
        "test_unmarked_uniform_sample": len(x_test_unmarked),
        "test_unmarked_sample_weight": round(unmarked_test_weight, 6),
        "lof_calibration_unmarked_sample": len(x_lof_calibration_unmarked),
        "lof_test_unmarked_sample": len(x_lof_test_unmarked),
        "lof_test_unmarked_sample_weight": round(lof_unmarked_weight, 6),
        "label_definition": "redteam.txt-listed authentication event = positive; all other auth events are unmarked, not confirmed benign",
        "malformed_rows": malformed,
        "feature_count": int(x_test.shape[1]),
        "features": ["log time since prior account event", "log prior account event count", "hashed novel source flag", "hashed novel destination flag", "authentication result", "hashed authentication type", "hashed logon type", "hashed orientation"],
        "metrics_are_weighted_for_uniform_unmarked_reservoir": True,
        "threshold_method": "Each model's anomaly threshold is the 99th percentile of its scores on a separate pre-holdout, unmarked calibration period. The rank ensemble uses the more anomalous calibrated empirical percentile from Isolation Forest or LOF; the final holdout is not used to select thresholds.",
        "lof_training_sample_count": int(lof_training_count),
        "models": {
            name: _weighted_metrics(labels, scores, weights, threshold)
            for name, (scores, labels, weights, threshold) in models.items()
        },
        "warning": "LANL events are enterprise Windows authentication events, not browser/FastAPI session telemetry. These benchmark scores do not estimate ContextLatch live web-session accuracy. Red-team labels are controlled exercise ground truth, not observations of all real attackers; unmarked rows are not confirmed benign.",
        "run_metadata": {
            "started_at_utc": started_at.isoformat(),
            "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            "runtime_seconds": round(time.perf_counter() - started, 3),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "numpy_version": np.__version__,
            "scikit_learn_version": sklearn.__version__,
            "inputs": [
                {"role": "auth", "filename": auth_path.name, "size_bytes": auth_path.stat().st_size},
                {"role": "redteam", "filename": redteam_path.name, "size_bytes": redteam_path.stat().st_size},
            ],
            "parameters": {
                "holdout_cutoff_seconds": cutoff,
                "calibration_cutoff_seconds": calibration_cutoff,
                "maximum_unmarked_training_sample": max_unmarked,
                "maximum_unmarked_calibration_and_holdout_sample": max_test_unmarked,
                "maximum_lof_training_sample": max_lof_training,
                "maximum_lof_calibration_and_holdout_sample": max_lof_training,
                "random_seed": RANDOM_SEED,
            },
        },
    }
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        report["report_path"] = str(output.resolve())
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix=output.name + ".",
                suffix=".tmp",
                dir=str(output.parent),
                delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                json.dump(report, temporary, indent=2, sort_keys=True)
                temporary.write("\n")
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(str(temporary_path), str(output))
        finally:
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()
    print(json.dumps(report, indent=2, sort_keys=True))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth", required=True, help="Path to LANL auth.txt.gz downloaded from the official release")
    parser.add_argument("--redteam", required=True, help="Path to LANL redteam.txt.gz from the same release")
    parser.add_argument("--cutoff", type=int, default=40 * 24 * 60 * 60, help="Predeclared event-time cutoff in dataset seconds (default: day 40; earlier events train, later events hold out)")
    parser.add_argument("--calibration-cutoff", type=int, default=None, help="Predeclared start of calibration window (default: five days before --cutoff); this window is excluded from model fitting")
    parser.add_argument("--max-unmarked", type=int, default=150000, help="Maximum uniform-reservoir unmarked training rows (default: 150000)")
    parser.add_argument("--max-test-unmarked", type=int, default=200000, help="Maximum uniform-reservoir unmarked holdout rows (default: 200000)")
    parser.add_argument("--max-lof-training", type=int, default=20000, help="Maximum deterministic uniform sample fitted by Local Outlier Factor (default: 20000)")
    parser.add_argument("--report-out", default=str(Path(__file__).resolve().parents[1] / "instance" / "research" / "lanl_benchmark.json"), help="Path for the aggregate JSON report (default: instance/research/lanl_benchmark.json)")
    args = parser.parse_args()
    run(args.auth, args.redteam, args.cutoff, args.max_unmarked, args.max_test_unmarked, args.calibration_cutoff, args.report_out, args.max_lof_training)


if __name__ == "__main__":
    main()
