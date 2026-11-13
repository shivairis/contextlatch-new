"""Statistical anomaly detection model for experimental session risk scoring.

Implements an inspectable, reproducible centroid/dispersion anomaly scorer.
Designed to run in SHADOW / ADVISORY mode alongside the deterministic policy.
Does not invent synthetic accuracy claims or alter enforcement without suitable
real data.
"""

import json
import math
import os
from .features import FEATURE_NAMES


class SessionAnomalyDetector:
    """Unsupervised anomaly detector operating on session feature vectors.

    Operates in shadow mode: calculates an advisory anomaly score [0.0, 1.0]
    and feature contribution breakdown without replacing the primary heuristic
    policy. Requires at least `min_training_samples` real observations before
    activation.
    """

    STATUS_UNINITIALIZED = "uninitialized"
    STATUS_INSUFFICIENT_DATA = "insufficient_data"
    STATUS_EXPERIMENTAL_READY = "experimental_ready"

    def __init__(self, min_training_samples=15, feature_names=None):
        self.min_training_samples = int(min_training_samples)
        self.feature_names = list(feature_names or FEATURE_NAMES)
        self.means = None
        self.stds = None
        self.sample_count = 0
        self.trained_at = None
        self.status = self.STATUS_UNINITIALIZED

    def fit(self, feature_vectors, trained_at=None):
        """Train baseline distribution on a list of feature vectors.

        Each vector must have the same length as self.feature_names.
        """
        if not feature_vectors or len(feature_vectors) < self.min_training_samples:
            self.status = self.STATUS_INSUFFICIENT_DATA
            self.sample_count = len(feature_vectors) if feature_vectors else 0
            return False

        n = len(feature_vectors)
        k = len(self.feature_names)

        # Compute means
        means = [0.0] * k
        for vec in feature_vectors:
            for j in range(k):
                means[j] += float(vec[j])
        means = [m / n for m in means]

        # Compute standard deviations with regularization
        variances = [0.0] * k
        for vec in feature_vectors:
            for j in range(k):
                diff = float(vec[j]) - means[j]
                variances[j] += diff * diff
        # Sample variance with floor
        stds = [math.sqrt(max(1e-4, v / max(1, n - 1))) for v in variances]

        self.means = means
        self.stds = stds
        self.sample_count = n
        self.trained_at = trained_at
        self.status = self.STATUS_EXPERIMENTAL_READY
        return True

    def score(self, feature_vector):
        """Compute an anomaly score in [0.0, 1.0].

        Returns 0.0 if the detector is not yet trained with sufficient samples.
        """
        if self.status != self.STATUS_EXPERIMENTAL_READY or not self.means:
            return 0.0

        k = len(self.feature_names)
        sq_dist = 0.0
        for j in range(k):
            val = float(feature_vector[j])
            diff = (val - self.means[j]) / self.stds[j]
            sq_dist += diff * diff

        # Normalize via sigmoid scaling on RMS distance
        rms_dist = math.sqrt(sq_dist / k)
        # Sigmoid centered at 2.0 standard deviations with scaling 1.5
        anomaly_score = 1.0 / (1.0 + math.exp(-1.5 * (rms_dist - 2.0)))
        return round(max(0.0, min(1.0, anomaly_score)), 4)

    def explain(self, feature_vector):
        """Provide feature-level deviation contributions to the anomaly score."""
        if self.status != self.STATUS_EXPERIMENTAL_READY or not self.means:
            return {
                "status": self.status,
                "reason": "Model requires at least %d real observations (current: %d)."
                % (self.min_training_samples, self.sample_count),
                "contributions": {},
            }

        k = len(self.feature_names)
        contributions = {}
        for j in range(k):
            val = float(feature_vector[j])
            z_score = abs(val - self.means[j]) / self.stds[j]
            contributions[self.feature_names[j]] = {
                "observed": round(val, 4),
                "baseline_mean": round(self.means[j], 4),
                "z_score": round(z_score, 2),
            }

        return {
            "status": self.status,
            "sample_count": self.sample_count,
            "overall_score": self.score(feature_vector),
            "contributions": contributions,
        }

    def save(self, file_path):
        """Save trained detector parameters to a transparent JSON file."""
        data = {
            "status": self.status,
            "min_training_samples": self.min_training_samples,
            "sample_count": self.sample_count,
            "trained_at": self.trained_at,
            "feature_names": self.feature_names,
            "means": self.means,
            "stds": self.stds,
        }
        parent = os.path.dirname(os.path.abspath(file_path))
        os.makedirs(parent, exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    @classmethod
    def load(cls, file_path):
        """Load trained detector parameters from a JSON file."""
        if not os.path.isfile(file_path):
            return cls()
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        detector = cls(
            min_training_samples=data.get("min_training_samples", 15),
            feature_names=data.get("feature_names"),
        )
        detector.status = data.get("status", cls.STATUS_UNINITIALIZED)
        detector.sample_count = data.get("sample_count", 0)
        detector.trained_at = data.get("trained_at")
        detector.means = data.get("means")
        detector.stds = data.get("stds")
        return detector
