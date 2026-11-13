#!/usr/bin/env python3
"""Train and evaluate session-mismatch models on the public IAM-UEBA dataset.

The dataset has no confirmed attack labels.  ``flag_session_mismatch`` is used
only as a documented proxy outcome, never as ground truth for attacks.  The
evaluation is chronological, with thresholds selected on a separate
calibration period and a final untouched holdout.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.utils.class_weight import compute_sample_weight


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA = ROOT / "data" / "iam_ueba" / "events.csv"
DEFAULT_REPORT = ROOT / "instance" / "research" / "iam_ueba_benchmark.json"
DEFAULT_ARTIFACT = ROOT / "models" / "iam_ueba_session_mismatch_model.joblib"
FEATURE_NAMES = [
    "hour_sin", "hour_cos", "weekday_sin", "weekday_cos", "is_mobile",
    "prior_login_count_log", "has_prior_login", "new_browser_for_user",
    "new_os_for_user", "new_country_for_user", "new_city_for_user",
    "new_ip_for_user", "browser_frequency", "os_frequency",
    "country_frequency", "city_frequency", "ip_frequency",
]
DATASET_URL = "https://zenodo.org/records/22871318/files/events.csv?download=1"
DATASET_DOI = "10.5281/zenodo.22871318"


def _context(row):
    return {
        "browser": row.get("browser_family") or "unknown",
        "os": row.get("os_family") or "unknown",
        "country": row.get("geo_country") or "unknown",
        "city": row.get("geo_city") or "unknown",
        "ip": row.get("geo_ip") or "unknown",
    }


def _load_sessions(csv_path):
    """Read only login context and session-mismatch proxy labels."""
    logins = {}
    mismatch_sessions = set()
    rows_seen = 0
    with Path(csv_path).open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        required = {"timestamp", "actor", "session", "action", "browser_family", "os_family", "is_mobile", "geo_country", "geo_city", "geo_ip"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"Dataset is missing required columns: {', '.join(sorted(missing))}")
        for row in reader:
            rows_seen += 1
            session_id = row.get("session", "").strip()
            action = row.get("action", "")
            if action == "log_in" and session_id and row.get("actor"):
                try:
                    timestamp = datetime.fromisoformat(row["timestamp"])
                except (TypeError, ValueError):
                    continue
                # Keep the first login row for each session, as the session
                # context must be fixed before later mismatch events occur.
                if session_id not in logins:
                    logins[session_id] = {
                        "timestamp": timestamp,
                        "actor": row["actor"],
                        "context": _context(row),
                        "is_mobile": float(str(row.get("is_mobile", "")).lower() == "true"),
                    }
            elif action == "flag_session_mismatch" and session_id:
                mismatch_sessions.add(session_id)
    sessions = [
        (session_id, item)
        for session_id, item in logins.items()
    ]
    sessions.sort(key=lambda pair: (pair[1]["timestamp"], pair[0]))
    return sessions, mismatch_sessions, rows_seen


def _make_features(sessions, mismatch_sessions):
    """Create strictly past-only per-actor context novelty features."""
    counts = defaultdict(lambda: defaultdict(Counter))
    total_prior = Counter()
    rows, labels, timestamps = [], [], []
    # Sessions with identical timestamps are encoded as a batch, so one such
    # session cannot become a "past" observation for another tied session.
    offset = 0
    while offset < len(sessions):
        timestamp = sessions[offset][1]["timestamp"]
        end = offset + 1
        while end < len(sessions) and sessions[end][1]["timestamp"] == timestamp:
            end += 1
        batch = sessions[offset:end]
        for session_id, item in batch:
            actor = item["actor"]
            context = item["context"]
            prior = total_prior[actor]
            minute = timestamp.hour * 60 + timestamp.minute
            hour = minute / 60.0
            weekday = timestamp.weekday()
            row = [
                math.sin(2 * math.pi * hour / 24.0),
                math.cos(2 * math.pi * hour / 24.0),
                math.sin(2 * math.pi * weekday / 7.0),
                math.cos(2 * math.pi * weekday / 7.0),
                item["is_mobile"],
                math.log1p(prior),
                float(prior > 0),
            ]
            for name in ("browser", "os", "country", "city", "ip"):
                value = context[name]
                count = counts[actor][name][value]
                row.append(float(prior > 0 and count == 0))
            for name in ("browser", "os", "country", "city", "ip"):
                value = context[name]
                row.append(float(counts[actor][name][value] / prior) if prior else 0.0)
            rows.append(row)
            labels.append(int(session_id in mismatch_sessions))
            timestamps.append(timestamp)
        for _, item in batch:
            actor = item["actor"]
            for name, value in item["context"].items():
                counts[actor][name][value] += 1
            total_prior[actor] += 1
        offset = end
    return np.asarray(rows, dtype=np.float32), np.asarray(labels, dtype=np.int8), timestamps


def _safe_auc(metric, y_true, scores):
    if len(np.unique(y_true)) < 2:
        return None
    return float(metric(y_true, scores))


def _threshold_at_unmarked_rate(y_cal, scores, rate=0.05):
    unmarked = np.asarray(scores)[np.asarray(y_cal) == 0]
    if not len(unmarked):
        raise ValueError("Calibration period has no unmarked sessions for threshold selection")
    return float(np.quantile(unmarked, 1.0 - rate, method="higher"))


def _metrics(y_true, scores, threshold):
    y_true = np.asarray(y_true, dtype=np.int8)
    scores = np.asarray(scores, dtype=float)
    flagged = scores >= threshold
    positive = y_true == 1
    unmarked = y_true == 0
    return {
        "average_precision_proxy_label": _safe_auc(average_precision_score, y_true, scores),
        "roc_auc_proxy_label": _safe_auc(roc_auc_score, y_true, scores),
        "proxy_mismatch_recall_at_calibrated_threshold": float(flagged[positive].mean()) if positive.any() else None,
        "unmarked_session_flag_rate": float(flagged[unmarked].mean()) if unmarked.any() else None,
        "threshold": float(threshold),
        "sessions": int(len(y_true)),
        "proxy_mismatch_sessions": int(positive.sum()),
        "unmarked_sessions_not_confirmed_benign": int(unmarked.sum()),
    }


def run(data_path=DEFAULT_DATA, report_path=DEFAULT_REPORT, fit_model=True, artifact_path=None):
    started = time.perf_counter()
    data_path = Path(data_path)
    if not data_path.is_file():
        raise FileNotFoundError(
            f"Dataset not found at {data_path}. Download the official IAM-UEBA events.csv "
            "from https://zenodo.org/records/22871318 and place it at data/iam_ueba/events.csv."
        )
    sessions, mismatch_sessions, event_count = _load_sessions(data_path)
    if len(sessions) < 30:
        raise ValueError("The dataset needs at least 30 login sessions to form temporal splits")
    X, y, timestamps = _make_features(sessions, mismatch_sessions)
    n = len(y)
    train_end = int(n * 0.60)
    calibration_end = int(n * 0.80)
    train_slice = slice(0, train_end)
    cal_slice = slice(train_end, calibration_end)
    test_slice = slice(calibration_end, n)
    if len(np.unique(y[train_slice])) < 2:
        raise ValueError("Training period has only one proxy-label class; supervised candidate cannot be trained")
    if not y[cal_slice].size or not y[test_slice].size:
        raise ValueError("Temporal train/calibration/holdout split is empty")

    models = {}
    supervised = HistGradientBoostingClassifier(
        learning_rate=0.08,
        max_iter=160,
        max_leaf_nodes=15,
        l2_regularization=1.0,
        random_state=42,
    )
    weights = compute_sample_weight("balanced", y[train_slice])
    supervised.fit(X[train_slice], y[train_slice], sample_weight=weights)
    supervised_cal = supervised.predict_proba(X[cal_slice])[:, 1]
    supervised_test = supervised.predict_proba(X[test_slice])[:, 1]
    models["HistGradientBoosting (supervised proxy-label) "] = {
        "calibration_scores": supervised_cal,
        "holdout_scores": supervised_test,
    }

    forest = IsolationForest(
        n_estimators=200,
        max_samples=min(256, train_end),
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )
    forest.fit(X[train_slice])
    forest_cal = -forest.score_samples(X[cal_slice])
    forest_test = -forest.score_samples(X[test_slice])
    models["Isolation Forest (unsupervised)"] = {
        "calibration_scores": forest_cal,
        "holdout_scores": forest_test,
    }

    # LOF is evaluated on a deterministic training sample to bound memory and
    # nearest-neighbour cost on a student laptop.
    rng = np.random.default_rng(42)
    lof_train_idx = np.sort(rng.choice(train_end, size=min(15000, train_end), replace=False))
    lof = LocalOutlierFactor(n_neighbors=min(20, len(lof_train_idx) - 1), novelty=True, n_jobs=-1)
    lof.fit(X[lof_train_idx])
    lof_cal = -lof.score_samples(X[cal_slice])
    lof_test = -lof.score_samples(X[test_slice])
    models["Local Outlier Factor (unsupervised; 15k train cap)"] = {
        "calibration_scores": lof_cal,
        "holdout_scores": lof_test,
    }

    results = {}
    for name, values in models.items():
        threshold = _threshold_at_unmarked_rate(y[cal_slice], values["calibration_scores"])
        results[name.strip()] = {
            "calibration": _metrics(y[cal_slice], values["calibration_scores"], threshold),
            "holdout": _metrics(y[test_slice], values["holdout_scores"], threshold),
        }

    # Selection is by calibration average precision only; the holdout stays
    # independent and is not used to choose the reported candidate.
    selected = max(
        results,
        key=lambda name: results[name]["calibration"]["average_precision_proxy_label"]
        if results[name]["calibration"]["average_precision_proxy_label"] is not None
        else -1.0,
    )
    selected_threshold = results[selected]["calibration"]["threshold"]
    end_at = timestamps[-1]
    start_at = timestamps[0]
    report = {
        "status": "complete",
        "benchmark": "IAM-UEBA chronological session-mismatch proxy-label model comparison",
        "dataset": "IAM-UEBA Dataset",
        "dataset_doi": DATASET_DOI,
        "dataset_license": "CC BY 4.0; cite the dataset and state modifications",
        "dataset_source": "https://zenodo.org/records/22871318",
        "dataset_download_url": DATASET_URL,
        "dataset_sha256": _file_sha256(data_path),
        "dataset_event_rows": event_count,
        "login_sessions": n,
        "mismatch_labeled_sessions": int(y.sum()),
        "label_definition": "Session is positive only if the dataset records flag_session_mismatch for that session. This is a system-generated proxy label, not an independently confirmed attack label. Other sessions are unmarked, not confirmed benign.",
        "feature_definition": "Login-time cyclic time/mobile features plus per-user context novelty/frequency features computed strictly from earlier login sessions only; actor/session/token identifiers are never model features.",
        "split": {
            "method": "Chronological by session login time; first 60% fit, next 20% threshold calibration/model selection, last 20% one-time holdout.",
            "train_sessions": train_end,
            "train_proxy_mismatch": int(y[train_slice].sum()),
            "calibration_sessions": calibration_end - train_end,
            "calibration_proxy_mismatch": int(y[cal_slice].sum()),
            "holdout_sessions": n - calibration_end,
            "holdout_proxy_mismatch": int(y[test_slice].sum()),
            "start_utc": start_at.replace(tzinfo=timezone.utc).isoformat(),
            "end_utc": end_at.replace(tzinfo=timezone.utc).isoformat(),
        },
        "threshold_policy": "Threshold chosen per model as the 95th percentile of calibration scores on unmarked sessions; it targets a 5% calibration-period unmarked flag rate, not a guaranteed false-positive rate.",
        "selected_by_calibration_only": selected,
        "candidate_results": results,
        "promotion_decision": "The trained model is loaded for advisory scoring of live requests using the same 17-column feature contract. It never changes authorization: mismatch labels are proxy outcomes, unmarked sessions are not confirmed benign, and IAM-UEBA cloud-IAM to live web-app transfer is not validated.",
        "reproducibility": {
            "random_seed": 42,
            "python": sys.version.split()[0],
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "platform": platform.platform(),
            "runtime_seconds": round(time.perf_counter() - started, 3),
            "features": FEATURE_NAMES,
            "lof_training_cap": int(len(lof_train_idx)),
        },
    }
    if fit_model:
        report_path = Path(report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Store only model parameters and metadata in the ignored instance
        # folder; the source dataset and row-level data are never copied.
        import joblib

        artifact_path = Path(artifact_path) if artifact_path else report_path.with_name("iam_ueba_session_mismatch_model.joblib")
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "estimator": supervised if selected.startswith("HistGradientBoosting") else (forest if selected.startswith("Isolation Forest") else lof),
                "feature_names": FEATURE_NAMES,
                "selected_model": selected,
                "threshold": selected_threshold,
                "dataset_doi": DATASET_DOI,
                "scikit_learn": sklearn.__version__,
                "label_definition": report["label_definition"],
                "model_scope": "advisory live scoring with matching feature schema; cross-domain performance is unvalidated; never used for authorization",
            },
            artifact_path,
        )
        try:
            report["model_artifact"] = str(artifact_path.relative_to(ROOT))
        except ValueError:
            report["model_artifact"] = str(artifact_path)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _file_sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--output", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args()
    report = run(args.data, args.output, artifact_path=DEFAULT_ARTIFACT)
    print(json.dumps({
        "status": report["status"],
        "dataset_event_rows": report["dataset_event_rows"],
        "login_sessions": report["login_sessions"],
        "mismatch_labeled_sessions": report["mismatch_labeled_sessions"],
        "selected_by_calibration_only": report["selected_by_calibration_only"],
        "candidate_results": report["candidate_results"],
        "model_artifact": report.get("model_artifact"),
        "promotion_decision": report["promotion_decision"],
    }, indent=2))


if __name__ == "__main__":
    main()
