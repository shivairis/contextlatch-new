"""Feature extraction and representation for session context research and ML.

Extracts normalized numerical feature vectors from request context signals,
temporal dynamics, and policy metrics without storing raw PII.
"""

import math
import time

FEATURE_NAMES = [
    "ip_changed",
    "ua_changed",
    "country_changed",
    "asn_changed",
    "tls_changed",
    "time_delta_norm",
    "hour_sin",
    "hour_cos",
    "heuristic_score",
]


class FeatureExtractor:
    """Extracts reproducible numeric feature vectors from session observations."""

    def __init__(self, max_delta_seconds=3600.0):
        self.max_delta_seconds = float(max_delta_seconds)

    def extract_vector(
        self,
        baseline_context,
        current_context,
        heuristic_score=0.0,
        last_activity_at=None,
        now=None,
    ):
        """Extract a float feature list corresponding to FEATURE_NAMES."""
        now = time.time() if now is None else float(now)
        base = baseline_context or {}
        curr = current_context or {}

        ip_changed = 1.0 if base.get("ip") != curr.get("ip") else 0.0
        ua_changed = 1.0 if base.get("user_agent") != curr.get("user_agent") else 0.0
        country_changed = 1.0 if base.get("country") != curr.get("country") else 0.0
        asn_changed = 1.0 if base.get("asn") != curr.get("asn") else 0.0
        tls_changed = 1.0 if base.get("tls_channel") != curr.get("tls_channel") else 0.0

        if last_activity_at is not None and last_activity_at > 0:
            delta = max(0.0, now - float(last_activity_at))
            time_delta_norm = min(1.0, delta / self.max_delta_seconds)
        else:
            time_delta_norm = 0.0

        # Cyclical hour encoding
        local_struct = time.localtime(now)
        hour = local_struct.tm_hour + (local_struct.tm_min / 60.0)
        hour_angle = 2.0 * math.pi * (hour / 24.0)
        hour_sin = (math.sin(hour_angle) + 1.0) / 2.0  # normalize to [0, 1]
        hour_cos = (math.cos(hour_angle) + 1.0) / 2.0  # normalize to [0, 1]

        score = max(0.0, min(1.0, float(heuristic_score)))

        return [
            ip_changed,
            ua_changed,
            country_changed,
            asn_changed,
            tls_changed,
            time_delta_norm,
            hour_sin,
            hour_cos,
            score,
        ]

    def extract_dict(self, *args, **kwargs):
        """Extract features as a dictionary mapped by FEATURE_NAMES."""
        vector = self.extract_vector(*args, **kwargs)
        return dict(zip(FEATURE_NAMES, vector))
