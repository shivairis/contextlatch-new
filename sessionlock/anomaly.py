"""Per-account, privacy-minimized request anomaly scoring.

The model is deliberately an additional signal.  It may ask for fresh
verification, but it cannot override SessionLock's deterministic drift policy.
Training observations come from authenticated, accepted, local application
requests; raw IP addresses, user-agent strings, paths, and account names are
never written to the model-observation table.
"""

import hashlib
import ipaddress
import math
from datetime import datetime, timezone


MIN_TRAINING_SAMPLES = 30
MAX_TRAINING_SAMPLES = 500
MODEL_NAME = "Isolation Forest"
MODEL_VERSION = "sessionlock-context-v1"


def _ip_scope(value):
    try:
        address = ipaddress.ip_address(str(value))
    except (ValueError, TypeError):
        return "unknown"
    if address.is_loopback:
        return "loopback"
    if address.is_private or address.is_link_local:
        return "private"
    return "public"


def _browser_family(value):
    agent = str(value or "").lower()
    if "edg/" in agent:
        return "edge"
    if "firefox/" in agent:
        return "firefox"
    if "chrome/" in agent or "chromium/" in agent:
        return "chrome"
    if "safari/" in agent:
        return "safari"
    return "other"


def _os_family(value):
    agent = str(value or "").lower()
    if "iphone" in agent or "ipad" in agent or "ios" in agent:
        return "ios"
    if "android" in agent:
        return "android"
    if "windows" in agent:
        return "windows"
    if "macintosh" in agent or "mac os" in agent:
        return "macos"
    if "linux" in agent:
        return "linux"
    return "other"


def request_features(flask_request, context, baseline, now=None):
    """Return a fixed-length numeric vector without retaining raw identifiers."""
    now = datetime.now(timezone.utc) if now is None else datetime.fromtimestamp(now, timezone.utc)
    # Quarter-hour buckets avoid manufacturing a novel feature vector for
    # every page refresh while preserving meaningful usage-time variation.
    hour = round((now.hour * 60 + now.minute) / 15.0) % 96 * 0.25
    weekday = now.weekday()
    features = [
        math.sin(2 * math.pi * hour / 24.0),
        math.cos(2 * math.pi * hour / 24.0),
        math.sin(2 * math.pi * weekday / 7.0),
        math.cos(2 * math.pi * weekday / 7.0),
    ]

    method = str(getattr(flask_request, "method", "OTHER")).upper()
    for category in ("GET", "POST", "PUT", "PATCH", "DELETE", "OTHER"):
        features.append(float(method == category if category != "OTHER" else method not in {
            "GET", "POST", "PUT", "PATCH", "DELETE"
        }))

    # Flask endpoint names are less revealing than raw URLs (which may contain
    # record identifiers). A fixed hash bucket keeps the vector app-specific
    # while avoiding storage of endpoint strings.
    endpoint = str(getattr(flask_request, "endpoint", None) or "unknown")
    route_bucket = int.from_bytes(hashlib.blake2b(endpoint.encode("utf-8"), digest_size=2).digest(), "big") % 16
    features.extend(1.0 if index == route_bucket else 0.0 for index in range(16))

    for category in ("loopback", "private", "public", "unknown"):
        features.append(float(_ip_scope(context.get("ip")) == category))

    browser = _browser_family(context.get("user_agent"))
    for category in ("chrome", "safari", "firefox", "edge", "other"):
        features.append(float(browser == category))
    operating_system = _os_family(context.get("user_agent"))
    for category in ("macos", "windows", "linux", "ios", "android", "other"):
        features.append(float(operating_system == category))

    channel = str(context.get("tls_channel", "")).lower()
    features.append(float(channel.startswith("https") or channel.startswith("tls")))
    # Context comparison flags let the model learn verified transitions while
    # the fixed policy still demands MFA for any configured trigger.
    for signal in ("ip", "user_agent", "country", "asn", "tls_channel"):
        before = baseline.get(signal)
        after = context.get(signal)
        features.append(float(before is not None and after is not None and before == after))

    return [float(value) for value in features]


class SessionAnomalyDetector:
    """Fit a bounded Isolation Forest to each account's observed request profile."""

    def __init__(self, store, minimum_samples=MIN_TRAINING_SAMPLES):
        self.store = store
        self.minimum_samples = minimum_samples
        self._models = {}

    def record(self, account_key, vector, source):
        if not account_key or not hasattr(self.store, "add_ml_observation"):
            return
        self.store.add_ml_observation(account_key, vector, source, version=MODEL_VERSION)

    def assess(self, account_key, vector):
        if not account_key or not hasattr(self.store, "get_ml_observations"):
            return self._not_ready("unavailable", 0)
        observations = self.store.get_ml_observations(
            account_key, MAX_TRAINING_SAMPLES, version=MODEL_VERSION
        )
        count = len(observations)
        if count < self.minimum_samples:
            return self._not_ready("learning", count)

        latest_id = observations[-1][0]
        cached = self._models.get(account_key)
        # Amortize fitting cost: refresh after each ten new observations.
        if cached is None or latest_id - cached[0] >= 10:
            try:
                from sklearn.ensemble import IsolationForest
                import numpy
            except ImportError:
                return self._not_ready("dependency_missing", count)

            training = numpy.asarray([row[1] for row in observations], dtype=float)
            model = IsolationForest(
                n_estimators=150,
                max_samples=min(256, count),
                contamination=0.05,
                random_state=42,
                n_jobs=1,
            )
            model.fit(training)
            training_scores = model.score_samples(training)
            threshold = float(numpy.quantile(training_scores, 0.05))
            cached = (latest_id, model, training_scores, threshold)
            self._models[account_key] = cached

        _, model, training_scores, threshold = cached
        score = float(model.score_samples([vector])[0])
        # This is a rank against this account's own training scores, not a
        # calibrated probability or population-wide risk percentage.
        rank = 100.0 * sum(float(value) <= score for value in training_scores) / len(training_scores)
        anomalous = score < threshold
        return {
            "status": "ready",
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "sample_count": count,
            "minimum_samples": self.minimum_samples,
            "score": round(score, 5),
            "percentile": round(rank, 1),
            "anomalous": anomalous,
            "threshold_percentile": 5,
            "source": "This account's locally observed accepted requests",
        }

    def _not_ready(self, status, count):
        return {
            "status": status,
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "sample_count": count,
            "minimum_samples": self.minimum_samples,
            "score": None,
            "percentile": None,
            "anomalous": False,
            "threshold_percentile": 5,
            "source": "This account's locally observed accepted requests",
        }
