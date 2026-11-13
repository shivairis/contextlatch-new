"""Scoring adapter for the offline IAM-UEBA trained artifact.

This module returns a dataset-mismatch score, never an attack probability.
The application may use the source-calibrated reference flag only as a narrow
trigger for a temporary hold on a sensitive write; it does not decide general
authorization, restriction, or session revocation.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


FEATURE_NAMES = (
    "hour_sin", "hour_cos", "weekday_sin", "weekday_cos", "is_mobile",
    "prior_login_count_log", "has_prior_login", "new_browser_for_user",
    "new_os_for_user", "new_country_for_user", "new_city_for_user",
    "new_ip_for_user", "browser_frequency", "os_frequency",
    "country_frequency", "city_frequency", "ip_frequency",
)


def _canonical_context(context: Mapping[str, Any]) -> dict[str, str]:
    ip_scope = str(context.get("ip_scope") or "unknown").lower()
    country = str(context.get("country") or "unknown")
    # The request observer resolves a proxy/peer address, not necessarily the
    # user's physical location. Only retain a country for a public peer.
    if ip_scope != "public":
        country = "unknown"
    return {
        "browser": str(context.get("browser") or "unknown").strip().lower(),
        "os": str(context.get("operating_system") or context.get("os") or "unknown").strip().lower(),
        "country": country.strip().lower(),
        "city": str(context.get("city") or "unknown").strip().lower(),
        "ip": str(context.get("ip") or "unknown").strip().lower(),
    }


def _mobile(context: Mapping[str, Any]) -> float:
    os_name = str(context.get("operating_system") or context.get("os") or "").lower()
    agent = str(context.get("user_agent") or "").lower()
    return float(os_name in {"ios", "android"} or bool(re.search(r"\bmobile\b|iphone|ipad|android", agent)))


def live_features(
    current_context: Mapping[str, Any],
    prior_contexts: Iterable[Mapping[str, Any]],
    now: float | None = None,
) -> tuple[list[float], dict[str, Any]]:
    """Build the same 17 feature columns using only prior session baselines."""
    timestamp = datetime.now(timezone.utc) if now is None else datetime.fromtimestamp(now, timezone.utc)
    current = _canonical_context(current_context)
    history = [_canonical_context(item) for item in prior_contexts]
    prior_count = len(history)
    hour = timestamp.hour + timestamp.minute / 60.0
    weekday = timestamp.weekday()
    vector = [
        math.sin(2 * math.pi * hour / 24.0),
        math.cos(2 * math.pi * hour / 24.0),
        math.sin(2 * math.pi * weekday / 7.0),
        math.cos(2 * math.pi * weekday / 7.0),
        _mobile(current_context),
        math.log1p(prior_count),
        float(prior_count > 0),
    ]
    novelty: dict[str, bool | None] = {}
    frequencies: dict[str, float | None] = {}
    for field in ("browser", "os", "country", "city", "ip"):
        value = current[field]
        if field in {"country", "city"} and value == "unknown":
            novelty[field] = None
            frequencies[field] = None
            vector.append(0.0)
        else:
            matches = sum(item[field] == value for item in history)
            novelty[field] = bool(prior_count > 0 and matches == 0)
            frequencies[field] = (matches / prior_count) if prior_count else 0.0
            vector.append(float(prior_count > 0 and matches == 0))
    for field in ("browser", "os", "country", "city", "ip"):
        value = current[field]
        matches = sum(item[field] == value for item in history)
        vector.append((matches / prior_count) if prior_count and value != "unknown" else 0.0)
    if len(vector) != len(FEATURE_NAMES):
        raise RuntimeError("IAM-UEBA live feature schema does not match the trained artifact.")
    return vector, {
        "prior_sessions_used": prior_count,
        "new_context": novelty,
        "historical_frequency": frequencies,
        "input_provenance": {
            "time": "server clock (UTC)",
            "browser_and_os": "request User-Agent header; client-asserted",
            "network_address": "server-observed peer address",
            "country": "coarse IP estimate for public peers only; otherwise unknown",
            "city": "not supplied by the live request observer; treated as unknown",
            "history": "other authenticated sessions for this account and tenant; current session excluded",
        },
    }


class IAMUEBALiveScorer:
    """Load the shipped trained model and score live requests without enforcement."""

    def __init__(self, artifact_path: str | Path):
        self.artifact_path = Path(artifact_path)
        self._artifact: dict[str, Any] | None = None
        self._load_error: str | None = None

    def _load(self):
        if self._artifact is not None or self._load_error is not None:
            return
        try:
            import joblib
            import sklearn

            artifact = joblib.load(self.artifact_path)
            if tuple(artifact.get("feature_names", ())) != FEATURE_NAMES:
                raise ValueError("Trained artifact feature schema does not match the live adapter.")
            trained_version = artifact.get("scikit_learn")
            if trained_version and trained_version != sklearn.__version__:
                raise ValueError(
                    "Trained artifact requires scikit-learn {}; installed version is {}.".format(
                        trained_version, sklearn.__version__
                    )
                )
            if not hasattr(artifact.get("estimator"), "predict_proba"):
                raise ValueError("Trained artifact does not contain a probability-scoring estimator.")
            self._artifact = artifact
        except Exception as error:  # keep the deterministic request policy available
            self._load_error = str(error)

    def status(self) -> dict[str, Any]:
        self._load()
        if self._artifact is None:
            return {
                "status": "unavailable",
                "model": "IAM-UEBA HistGradientBoosting",
                "artifact_path": str(self.artifact_path),
                "reason": self._load_error or "Trained artifact is unavailable.",
            }
        artifact = self._artifact
        return {
            "status": "loaded",
            "model": artifact.get("selected_model", "HistGradientBoosting"),
            "artifact_path": str(self.artifact_path),
            "dataset_doi": artifact.get("dataset_doi"),
            "scikit_learn": artifact.get("scikit_learn"),
            "reference_threshold": float(artifact["threshold"]),
            "scope": "Scores the IAM-UEBA session-mismatch proxy label; not an attack probability.",
        }

    def score(
        self,
        current_context: Mapping[str, Any],
        prior_contexts: Iterable[Mapping[str, Any]],
        now: float | None = None,
    ) -> dict[str, Any]:
        self._load()
        if self._artifact is None:
            return {**self.status(), "score": None, "reference_threshold_exceeded": None}
        vector, explanation = live_features(current_context, prior_contexts, now)
        estimator = self._artifact["estimator"]
        score = float(estimator.predict_proba([vector])[0][1])
        threshold = float(self._artifact["threshold"])
        if not math.isfinite(score):
            return {
                "status": "unavailable", "model": self._artifact.get("selected_model"),
                "score": None, "reference_threshold_exceeded": None,
                "reason": "The trained estimator returned a non-finite score.",
            }
        return {
            "status": "scored",
            "model": self._artifact.get("selected_model", "HistGradientBoosting"),
            "score": round(score, 6),
            "reference_threshold": threshold,
            "reference_threshold_exceeded": score >= threshold,
            "threshold_meaning": "95th percentile of calibration-period unmarked IAM-UEBA sessions; not a live enforcement threshold or validated false-positive rate.",
            "interpretation": "Model score for the dataset's session-mismatch proxy label, not a probability of attack.",
            "advisory_only": True,
            "dataset_doi": self._artifact.get("dataset_doi"),
            "feature_names": list(FEATURE_NAMES),
            **explanation,
        }
