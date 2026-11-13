"""Framework-neutral request anomaly profile and bounded SQLite store."""

import hashlib
import ipaddress
import json
import math
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from contextlib import closing
from .evidence import (
    EVIDENCE_VERSION as EVIDENCE_VERSION,
    evidence_from_context as evidence_from_context,
    evidence_item as evidence_item,
    evaluate_evidence_drift as evaluate_evidence_drift,
)


MODEL_NAME = "Isolation Forest + Local Outlier Factor"
MODEL_VERSION = "contextlatch-request-v3"
MIN_TRAINING_SAMPLES = 200
MAX_TRAINING_SAMPLES = 500
RETENTION_SECONDS = 30 * 24 * 60 * 60
ROUTE_BUCKETS = 64


def evaluate_drift(baseline, current, weights, allow_below=0.30, step_up_below=0.70):
    """Apply an auditable weighted context policy to host-supplied signals."""
    compared = []
    changes = []
    score = 0.0
    for key, weight in weights.items():
        before, after = baseline.get(key), current.get(key)
        changed = before != after
        contribution = float(weight) if changed else 0.0
        score += contribution
        compared.append({
            "key": key,
            "label": key.replace("_", " ").title(),
            "baseline": before,
            "current": after,
            "weight": float(weight),
            "changed": changed,
            "contribution": contribution,
        })
        if changed:
            changes.append(key)
    if score < allow_below:
        decision, risk = "ALLOW", "LOW"
    elif score < step_up_below:
        decision, risk = "STEP_UP", "MEDIUM"
    else:
        decision, risk = "REVOKE", "HIGH"
    return {
        "decision": decision,
        "risk": risk,
        "score": round(score, 3),
        "changes": changes,
        "signals": compared,
    }


class SQLiteObservationStore:
    """Local bounded store for privacy-minimized model feature vectors."""

    def __init__(self, database_path):
        self.database_path = str(Path(database_path))
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            # WAL mode persists in SQLite. Set it once when the store starts,
            # not on every model read or write.
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS cl_ml_observations (
                observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_key TEXT NOT NULL, feature_digest TEXT NOT NULL,
                features TEXT NOT NULL, source TEXT NOT NULL,
                model_version TEXT NOT NULL, created_at REAL NOT NULL,
                UNIQUE(account_key,feature_digest,model_version))""")
            db.execute("CREATE INDEX IF NOT EXISTS cl_ml_account_idx ON cl_ml_observations(account_key,observation_id)")
            db.execute("CREATE INDEX IF NOT EXISTS cl_ml_created_idx ON cl_ml_observations(created_at)")

    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=10)
        return db

    def add_ml_observation(self, account_key, features, source, version=MODEL_VERSION):
        if not account_key:
            return None
        payload = json.dumps(features, separators=(",", ":"), allow_nan=False)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        now = time.time()
        with self._connect() as db:
            db.execute("DELETE FROM cl_ml_observations WHERE created_at < ?", (now - RETENTION_SECONDS,))
            db.execute("INSERT INTO cl_ml_observations(account_key,feature_digest,features,source,model_version,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(account_key,feature_digest,model_version) DO UPDATE SET source=excluded.source,created_at=excluded.created_at", (account_key,digest,payload,source,version,now))
            db.execute("DELETE FROM cl_ml_observations WHERE account_key=? AND observation_id NOT IN (SELECT observation_id FROM cl_ml_observations WHERE account_key=? AND model_version=? ORDER BY observation_id DESC LIMIT ?)", (account_key,account_key,version,MAX_TRAINING_SAMPLES))
            db.execute("DELETE FROM cl_ml_observations WHERE observation_id IN (SELECT observation_id FROM cl_ml_observations ORDER BY observation_id ASC LIMIT MAX(0,(SELECT COUNT(*) FROM cl_ml_observations)-50000))")
            row = db.execute("SELECT observation_id FROM cl_ml_observations WHERE account_key=? AND feature_digest=? AND model_version=?", (account_key,digest,version)).fetchone()
            return row[0] if row else None

    def get_ml_observations(self, account_key, limit=MAX_TRAINING_SAMPLES, version=MODEL_VERSION):
        with self._connect() as db:
            db.execute("DELETE FROM cl_ml_observations WHERE created_at < ?", (time.time() - RETENTION_SECONDS,))
            rows = db.execute("SELECT observation_id,features FROM cl_ml_observations WHERE account_key=? AND model_version=? ORDER BY created_at DESC,observation_id DESC LIMIT ?", (account_key,version,min(max(int(limit),1),MAX_TRAINING_SAMPLES))).fetchall()
        return [(row[0],json.loads(row[1])) for row in reversed(rows)]

    def profile_summary(self, account_key, version=MODEL_VERSION):
        with self._connect() as db:
            db.execute(
                "DELETE FROM cl_ml_observations WHERE created_at < ?",
                (time.time() - RETENTION_SECONDS,),
            )
            rows = db.execute(
                """SELECT source,COUNT(*) AS count,MIN(created_at) AS first_seen,
                          MAX(created_at) AS last_seen
                   FROM cl_ml_observations
                   WHERE account_key=? AND model_version=?
                   GROUP BY source ORDER BY source""",
                (account_key, version),
            ).fetchall()
        sources = {
            row[0]: {
                "count": int(row[1]),
                "first_seen": float(row[2]),
                "last_seen": float(row[3]),
            }
            for row in rows
        }
        return {
            "observations": sum(item["count"] for item in sources.values()),
            "source_counts": sources,
        }


class PostgresObservationStore:
    """Shared PostgreSQL store for privacy-minimized model feature vectors."""

    def __init__(self, database_url):
        try:
            import psycopg
        except ImportError as error:
            raise RuntimeError("PostgreSQL observations require the production extra: pip install '.[production]'") from error
        self._psycopg = psycopg
        self.database_url = database_url
        with closing(self._connect()) as db:
            with db:
                db.execute("""CREATE TABLE IF NOT EXISTS cl_ml_observations (
                    observation_id BIGSERIAL PRIMARY KEY,
                    account_key TEXT NOT NULL, feature_digest TEXT NOT NULL,
                    features TEXT NOT NULL, source TEXT NOT NULL,
                    model_version TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
                    UNIQUE(account_key,feature_digest,model_version))""")
                db.execute("CREATE INDEX IF NOT EXISTS cl_ml_account_idx ON cl_ml_observations(account_key,observation_id)")
                db.execute("CREATE INDEX IF NOT EXISTS cl_ml_created_idx ON cl_ml_observations(created_at)")

    def _connect(self):
        return self._psycopg.connect(self.database_url, connect_timeout=8)

    def add_ml_observation(self, account_key, features, source, version=MODEL_VERSION):
        if not account_key:
            return None
        payload = json.dumps(features, separators=(",", ":"), allow_nan=False)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        now = time.time()
        with closing(self._connect()) as db:
            with db:
                db.execute("DELETE FROM cl_ml_observations WHERE created_at < %s", (now - RETENTION_SECONDS,))
                cursor = db.execute(
                    """INSERT INTO cl_ml_observations(account_key,feature_digest,features,source,model_version,created_at)
                       VALUES(%s,%s,%s,%s,%s,%s)
                       ON CONFLICT(account_key,feature_digest,model_version)
                       DO UPDATE SET source=EXCLUDED.source,created_at=EXCLUDED.created_at
                       RETURNING observation_id""",
                    (account_key, digest, payload, source, version, now),
                )
                observation_id = cursor.fetchone()[0]
                db.execute(
                    """DELETE FROM cl_ml_observations WHERE account_key=%s AND observation_id NOT IN
                       (SELECT observation_id FROM cl_ml_observations WHERE account_key=%s AND model_version=%s
                        ORDER BY observation_id DESC LIMIT %s)""",
                    (account_key, account_key, version, MAX_TRAINING_SAMPLES),
                )
                db.execute(
                    """DELETE FROM cl_ml_observations WHERE observation_id IN
                       (SELECT observation_id FROM cl_ml_observations ORDER BY observation_id ASC
                        OFFSET GREATEST((SELECT COUNT(*) FROM cl_ml_observations)-50000,0))"""
                )
                return observation_id

    def get_ml_observations(self, account_key, limit=MAX_TRAINING_SAMPLES, version=MODEL_VERSION):
        with closing(self._connect()) as db:
            with db:
                db.execute("DELETE FROM cl_ml_observations WHERE created_at < %s", (time.time() - RETENTION_SECONDS,))
                rows = db.execute(
                    """SELECT observation_id,features FROM cl_ml_observations
                       WHERE account_key=%s AND model_version=%s
                       ORDER BY created_at DESC,observation_id DESC LIMIT %s""",
                    (account_key, version, min(max(int(limit), 1), MAX_TRAINING_SAMPLES)),
                ).fetchall()
        return [(row[0], json.loads(row[1])) for row in reversed(rows)]

    def profile_summary(self, account_key, version=MODEL_VERSION):
        with closing(self._connect()) as db:
            with db:
                db.execute("DELETE FROM cl_ml_observations WHERE created_at < %s", (time.time() - RETENTION_SECONDS,))
                rows = db.execute(
                    """SELECT source,COUNT(*) AS count,MIN(created_at) AS first_seen,MAX(created_at) AS last_seen
                       FROM cl_ml_observations WHERE account_key=%s AND model_version=%s
                       GROUP BY source ORDER BY source""",
                    (account_key, version),
                ).fetchall()
        sources = {row[0]: {"count": int(row[1]), "first_seen": float(row[2]), "last_seen": float(row[3])} for row in rows}
        return {"observations": sum(item["count"] for item in sources.values()), "source_counts": sources}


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


def request_features(request, context, baseline, now=None):
    now = datetime.now(timezone.utc) if now is None else datetime.fromtimestamp(now, timezone.utc)
    quarter = round((now.hour * 60 + now.minute) / 15.0) % 96 * 0.25
    weekday = now.weekday()
    values = [math.sin(2*math.pi*quarter/24), math.cos(2*math.pi*quarter/24), math.sin(2*math.pi*weekday/7), math.cos(2*math.pi*weekday/7)]
    method = str(getattr(request,"method","OTHER")).upper()
    methods = ("GET","POST","PUT","PATCH","DELETE","OTHER")
    values.extend(float(method == key if key != "OTHER" else method not in methods[:-1]) for key in methods)
    endpoint = str(getattr(request,"endpoint",None) or "unknown")
    route_bucket = int.from_bytes(hashlib.blake2b(endpoint.encode("utf-8"),digest_size=2).digest(),"big") % ROUTE_BUCKETS
    values.extend(float(index == route_bucket) for index in range(ROUTE_BUCKETS))
    scope = _ip_scope(context.get("ip"))
    values.extend(float(scope == key) for key in ("loopback","private","public","unknown"))
    browser = _browser_family(context.get("user_agent"))
    values.extend(float(browser == key) for key in ("chrome","safari","firefox","edge","other"))
    os_name = _os_family(context.get("user_agent"))
    values.extend(float(os_name == key) for key in ("macos","windows","linux","ios","android","other"))
    channel = str(context.get("tls_channel","")).lower()
    values.append(float(channel.startswith("https") or channel.startswith("tls")))
    for key in ("ip","user_agent","country","asn","tls_channel"):
        before, after = baseline.get(key), context.get(key)
        values.append(float(before is not None and after is not None and before == after))
    return [float(value) for value in values]


class SessionAnomalyDetector:
    """Calibrated unsupervised ensemble; may escalate an allow to verification only."""

    def __init__(self, store, minimum_samples=MIN_TRAINING_SAMPLES):
        self.store = store
        self.minimum_samples = minimum_samples
        self._models = {}

    def record(self, account_key, vector, source):
        self.store.add_ml_observation(account_key, vector, source, version=MODEL_VERSION)

    def profile_status(self, account_key):
        observations = self.store.get_ml_observations(account_key, MAX_TRAINING_SAMPLES, MODEL_VERSION)
        cached = self._models.get(account_key)
        ready = len(observations) >= self.minimum_samples
        return {
            "status": "ready" if ready else "learning",
            "observations": len(observations),
            "maximum_observations": MAX_TRAINING_SAMPLES,
            "minimum_observations": self.minimum_samples,
            "training_count": cached["training_count"] if cached else None,
            "calibration_count": cached["calibration_count"] if cached else None,
        }

    def assess(self, account_key, vector):
        observations = self.store.get_ml_observations(account_key, MAX_TRAINING_SAMPLES, MODEL_VERSION)
        count = len(observations)
        if count < self.minimum_samples:
            return self._not_ready("learning", count)
        latest_id = max(observation_id for observation_id, _ in observations)
        cached = self._models.get(account_key)
        if cached is None or latest_id - cached["latest_id"] >= 10:
            from sklearn.ensemble import IsolationForest
            from sklearn.neighbors import LocalOutlierFactor
            import numpy

            # Keep time order: learn from earlier observations and calibrate the
            # combined lower-tail threshold on later rows held out from fitting.
            calibration_count = max(20, int(round(count * 0.20)))
            training_rows = observations[:-calibration_count]
            calibration_rows = observations[-calibration_count:]
            training = numpy.asarray([row[1] for row in training_rows], dtype=float)
            calibration = numpy.asarray([row[1] for row in calibration_rows], dtype=float)
            forest = IsolationForest(
                n_estimators=200,
                max_samples=min(256, len(training)),
                contamination="auto",
                random_state=42,
                n_jobs=1,
            )
            forest.fit(training)
            forest_scores = forest.score_samples(calibration)

            neighbors = min(20, len(training) - 1)
            local_density = LocalOutlierFactor(n_neighbors=neighbors, novelty=True)
            local_density.fit(training)
            density_scores = local_density.score_samples(calibration)

            # Each detector contributes an empirical lower-tail rank. Taking
            # the more unusual rank retains sensitivity to either global
            # isolation or a locally sparse neighborhood; the final cutoff is
            # calibrated on the same held-out temporal window.
            forest_ranks = _calibration_ranks(forest_scores)
            density_ranks = _calibration_ranks(density_scores)
            ensemble_scores = numpy.minimum(forest_ranks, density_ranks)
            threshold = float(numpy.quantile(ensemble_scores, 0.05))
            cached = {
                "latest_id": latest_id,
                "forest": forest,
                "local_density": local_density,
                "forest_scores": forest_scores,
                "density_scores": density_scores,
                "ensemble_scores": ensemble_scores,
                "threshold": threshold,
                "training_count": len(training_rows),
                "calibration_count": len(calibration_rows),
            }
            self._models[account_key] = cached
        forest_score = float(cached["forest"].score_samples([vector])[0])
        density_score = float(cached["local_density"].score_samples([vector])[0])
        forest_rank = _empirical_percentile(forest_score, cached["forest_scores"])
        density_rank = _empirical_percentile(density_score, cached["density_scores"])
        ensemble_rank = min(forest_rank, density_rank)
        return {
            "status": "ready",
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "sample_count": count,
            "minimum_samples": self.minimum_samples,
            "training_count": cached["training_count"],
            "calibration_count": cached["calibration_count"],
            "score": round(ensemble_rank, 1),
            "percentile": round(ensemble_rank, 1),
            "detector_percentiles": {
                "isolation_forest": round(forest_rank, 1),
                "local_outlier_factor": round(density_rank, 1),
            },
            "anomalous": ensemble_rank < cached["threshold"],
            "threshold_percentile": 5,
            "calibration": "Most recent 20% of distinct observations, held out from fitting both detectors; fifth percentile of the minimum detector rank",
            "source": "Locally observed accepted or authenticator-verified requests",
        }

    def _not_ready(self,status,count):
        return {"status":status,"model":MODEL_NAME,"version":MODEL_VERSION,"sample_count":count,"minimum_samples":self.minimum_samples,"training_count":None,"calibration_count":None,"score":None,"percentile":None,"detector_percentiles":None,"anomalous":False,"threshold_percentile":5,"calibration":"Not available until enough distinct observations exist","source":"Locally observed accepted or authenticator-verified requests"}


def _empirical_percentile(score, reference_scores):
    return 100.0 * sum(float(reference) <= score for reference in reference_scores) / len(reference_scores)


def _calibration_ranks(scores):
    import numpy

    values = numpy.asarray(scores, dtype=float)
    return numpy.asarray([_empirical_percentile(float(score), values) for score in values])
