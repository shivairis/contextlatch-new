"""Storage implementations for SessionLock / ContextLatch session state.

Provides InMemorySessionStore for testing/single-process examples and
SQLiteSessionStore for local file-backed persistence with WAL mode,
bounded retention, and research telemetry recording.
"""

import json
import os
import sqlite3
import time
from contextlib import contextmanager


class InMemorySessionStore:
    """Single-process in-memory store for local testing."""

    def __init__(self):
        self.baselines = {}
        self.events = {}
        self.counters = {}
        self.used_totp_counters = {}
        self.verified_variations = {}
        self.telemetry = []
        self.audit_records = []
        self.active_sessions = {}

    def save_baseline(self, key, baseline):
        self.baselines[key] = baseline

    def get_baseline(self, key):
        return self.baselines.get(key)

    def delete_baseline(self, key):
        self.baselines.pop(key, None)

    def clear_events(self, key):
        self.events[key] = []

    def add_event(self, key, event):
        self.events.setdefault(key, []).append(event)
        self.events[key] = self.events[key][-100:]

    def get_events(self, key):
        return list(self.events.get(key, []))

    def get_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        entry = self.counters.get((key, name))
        if not entry or now - entry["started_at"] >= window_seconds:
            self.counters.pop((key, name), None)
            return 0
        return entry["count"]

    def increment_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        count = self.get_counter(key, name, window_seconds, now)
        entry = self.counters.get((key, name))
        started_at = entry["started_at"] if entry else now
        self.counters[(key, name)] = {"count": count + 1, "started_at": started_at}
        return count + 1

    def clear_counter(self, key, name):
        self.counters.pop((key, name), None)

    def consume_totp_counter(self, account_key, counter):
        previous = self.used_totp_counters.get(account_key, -1)
        if counter <= previous:
            return False
        self.used_totp_counters[account_key] = counter
        return True

    def record_verified_variations(self, account_key, signal_names, now=None):
        now = time.time() if now is None else now
        for signal_name in set(signal_names):
            timestamps = self.verified_variations.setdefault(
                (account_key, signal_name), []
            )
            timestamps.append(now)
            del timestamps[:-100]

    def get_familiar_signals(
        self, account_key, min_occurrences=3, window_seconds=30 * 24 * 60 * 60, now=None
    ):
        now = time.time() if now is None else now
        familiar = set()
        for (stored_account, signal_name), timestamps in list(self.verified_variations.items()):
            recent = [stamp for stamp in timestamps if now - stamp <= window_seconds]
            if recent:
                self.verified_variations[(stored_account, signal_name)] = recent
            else:
                self.verified_variations.pop((stored_account, signal_name), None)
            if stored_account == account_key and len(recent) >= min_occurrences:
                familiar.add(signal_name)
        return familiar

    def record_telemetry(self, record):
        self.telemetry.append(dict(record))
        if len(self.telemetry) > 1000:
            self.telemetry = self.telemetry[-1000:]

    def get_telemetry(self, limit=100, account_key=None):
        records = [
            r for r in reversed(self.telemetry)
            if account_key is None or r.get("account_key") == account_key
        ]
        return records[:limit]

    def get_telemetry_summary(self):
        total = len(self.telemetry)
        allows = sum(1 for r in self.telemetry if r.get("decision") == "ALLOW")
        step_ups = sum(1 for r in self.telemetry if r.get("decision") == "STEP_UP")
        revokes = sum(1 for r in self.telemetry if r.get("decision") == "REVOKE")
        return {
            "total_observations": total,
            "allow_count": allows,
            "step_up_count": step_ups,
            "revoke_count": revokes,
            "earliest_timestamp": self.telemetry[0].get("timestamp") if total else None,
            "latest_timestamp": self.telemetry[-1].get("timestamp") if total else None,
        }

    def export_telemetry_records(self, limit=5000):
        return list(self.telemetry[-limit:])

    def record_audit(self, session_key, audit_data):
        record = dict(audit_data)
        record["session_key"] = session_key
        record["timestamp"] = record.get("timestamp", time.time())
        self.audit_records.append(record)
        if len(self.audit_records) > 50000:
            self.audit_records = self.audit_records[-50000:]

    def get_audit_records(self, limit=100, session_key=None, decision=None):
        results = []
        for r in reversed(self.audit_records):
            if session_key and r.get("session_key") != session_key:
                continue
            if decision and r.get("decision") != decision:
                continue
            results.append(dict(r))
            if len(results) >= limit:
                break
        return results

    def upsert_active_session(self, session_key, account_key, decision, status, now=None):
        now = time.time() if now is None else now
        entry = self.active_sessions.get(session_key)
        if entry:
            entry["last_seen_at"] = now
            entry["status"] = status
            entry["last_decision"] = decision
            entry["action_count"] = entry.get("action_count", 1) + 1
        else:
            self.active_sessions[session_key] = {
                "session_key": session_key,
                "account_key": account_key,
                "created_at": now,
                "last_seen_at": now,
                "status": status,
                "last_decision": decision,
                "action_count": 1,
            }

    def get_active_sessions(self, limit=50):
        ordered = sorted(
            self.active_sessions.values(),
            key=lambda s: s.get("last_seen_at", 0),
            reverse=True,
        )
        return ordered[:limit]

    def expire_sessions(self, max_idle_seconds, now=None):
        now = time.time() if now is None else now
        for key, entry in list(self.active_sessions.items()):
            if now - entry.get("last_seen_at", 0) > max_idle_seconds:
                entry["status"] = "EXPIRED"


class SQLiteSessionStore:
    """SQLite-backed store with WAL mode, bounded retention, and research telemetry.

    Optimized for local single-machine deployments and capstone evaluations.
    Enables SQLite WAL (Write-Ahead Logging) and busy_timeout for concurrent
    safe access across Flask threads.
    Events and telemetry are retained for 30 days, capped at 50,000 records.
    """

    EVENT_RETENTION_SECONDS = 30 * 24 * 60 * 60
    MAX_TOTAL_EVENTS = 50000
    MAX_TOTAL_VARIATION_OBSERVATIONS = 50000
    MAX_TOTAL_TELEMETRY = 50000

    def __init__(self, database_path):
        self.database_path = os.fspath(database_path)
        if self.database_path == ":memory:":
            raise ValueError("SQLiteSessionStore requires a file-backed database path.")
        parent = os.path.dirname(os.path.abspath(self.database_path))
        parent_exists = os.path.isdir(parent)
        os.makedirs(parent, exist_ok=True)
        if not parent_exists:
            os.chmod(parent, 0o700)
        with self._connect() as connection:
            # Core session state tables
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_baselines ("
                "session_key TEXT PRIMARY KEY, payload TEXT NOT NULL, "
                "updated_at REAL NOT NULL DEFAULT 0)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_events ("
                "event_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "session_key TEXT NOT NULL, payload TEXT NOT NULL, "
                "created_at REAL NOT NULL DEFAULT 0)"
            )
            # Add timestamps to databases created by earlier prototype versions
            baseline_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(sessionlock_baselines)"
                ).fetchall()
            }
            if "updated_at" not in baseline_columns:
                connection.execute(
                    "ALTER TABLE sessionlock_baselines ADD COLUMN "
                    "updated_at REAL NOT NULL DEFAULT 0"
                )
            event_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(sessionlock_events)"
                ).fetchall()
            }
            if "created_at" not in event_columns:
                connection.execute(
                    "ALTER TABLE sessionlock_events ADD COLUMN "
                    "created_at REAL NOT NULL DEFAULT 0"
                )
            migration_time = time.time()
            connection.execute(
                "UPDATE sessionlock_baselines SET updated_at = ? WHERE updated_at = 0",
                (migration_time,),
            )
            connection.execute(
                "UPDATE sessionlock_events SET created_at = ? WHERE created_at = 0",
                (migration_time,),
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_events_session_idx "
                "ON sessionlock_events(session_key, event_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_events_created_idx "
                "ON sessionlock_events(created_at, event_id)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_counters ("
                "counter_key TEXT NOT NULL, counter_name TEXT NOT NULL, "
                "count INTEGER NOT NULL, started_at REAL NOT NULL, "
                "PRIMARY KEY(counter_key, counter_name))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_totp_counters ("
                "account_key TEXT PRIMARY KEY, last_counter INTEGER NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_verified_variations ("
                "account_key TEXT NOT NULL, signal_name TEXT NOT NULL, "
                "verified_at REAL NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_variations_account_idx "
                "ON sessionlock_verified_variations(account_key, signal_name, verified_at)"
            )

            # Telemetry table for research and ML anomaly detection pipeline
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_telemetry ("
                "telemetry_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "session_key TEXT NOT NULL, "
                "account_key TEXT NOT NULL, "
                "timestamp REAL NOT NULL, "
                "ip_hash TEXT NOT NULL, "
                "ua_hash TEXT NOT NULL, "
                "country TEXT, "
                "asn TEXT, "
                "tls_channel TEXT, "
                "ip_changed INTEGER NOT NULL, "
                "ua_changed INTEGER NOT NULL, "
                "country_changed INTEGER NOT NULL, "
                "asn_changed INTEGER NOT NULL, "
                "tls_changed INTEGER NOT NULL, "
                "heuristic_score REAL NOT NULL, "
                "observed_score REAL NOT NULL, "
                "decision TEXT NOT NULL, "
                "risk TEXT NOT NULL, "
                "is_step_up INTEGER NOT NULL, "
                "is_verified_variation INTEGER NOT NULL, "
                "ml_anomaly_score REAL, "
                "extra_json TEXT)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_telemetry_time_idx "
                "ON sessionlock_telemetry(timestamp, telemetry_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_telemetry_session_idx "
                "ON sessionlock_telemetry(session_key, telemetry_id)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_audit ("
                "audit_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "session_key TEXT NOT NULL, "
                "timestamp REAL NOT NULL, "
                "action_sensitivity TEXT NOT NULL, "
                "decision TEXT NOT NULL, "
                "risk_tier TEXT NOT NULL, "
                "policy_version TEXT NOT NULL, "
                "reason_codes TEXT NOT NULL, "
                "evidence_summary TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_audit_time_idx "
                "ON sessionlock_audit(timestamp, audit_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_audit_session_idx "
                "ON sessionlock_audit(session_key, audit_id)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS sessionlock_active_sessions ("
                "session_key TEXT PRIMARY KEY, "
                "account_key TEXT NOT NULL, "
                "created_at REAL NOT NULL, "
                "last_seen_at REAL NOT NULL, "
                "status TEXT NOT NULL, "
                "last_decision TEXT NOT NULL, "
                "action_count INTEGER NOT NULL DEFAULT 1)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessionlock_active_last_seen_idx "
                "ON sessionlock_active_sessions(last_seen_at)"
            )
        try:
            os.chmod(self.database_path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.database_path, timeout=10)
        # Enable WAL mode and busy timeout for high reliability
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA synchronous = NORMAL")
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def save_baseline(self, key, baseline):
        payload = json.dumps(baseline, separators=(",", ":"))
        now = time.time()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_baselines(session_key, payload, updated_at) "
                "VALUES (?, ?, ?) ON CONFLICT(session_key) DO UPDATE SET "
                "payload=excluded.payload, updated_at=excluded.updated_at",
                (key, payload, now),
            )

    def get_baseline(self, key):
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM sessionlock_baselines WHERE session_key = ?",
                (key,),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def delete_baseline(self, key):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_baselines WHERE session_key = ?", (key,)
            )

    def clear_events(self, key):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_events WHERE session_key = ?", (key,)
            )

    def add_event(self, key, event):
        payload = json.dumps(event, separators=(",", ":"))
        now = time.time()
        retention_cutoff = now - self.EVENT_RETENTION_SECONDS
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_events(session_key, payload, created_at) "
                "VALUES (?, ?, ?)",
                (key, payload, now),
            )
            connection.execute(
                "DELETE FROM sessionlock_events WHERE session_key = ? AND event_id NOT IN "
                "(SELECT event_id FROM sessionlock_events WHERE session_key = ? "
                "ORDER BY event_id DESC LIMIT 100)",
                (key, key),
            )
            connection.execute(
                "DELETE FROM sessionlock_baselines WHERE updated_at < ?",
                (retention_cutoff,),
            )
            connection.execute(
                "DELETE FROM sessionlock_events WHERE created_at < ?",
                (retention_cutoff,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_events"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_EVENTS:
                connection.execute(
                    "DELETE FROM sessionlock_events WHERE event_id IN "
                    "(SELECT event_id FROM sessionlock_events "
                    "ORDER BY event_id ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_EVENTS,),
                )

    def get_events(self, key):
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM sessionlock_events WHERE session_key = ? "
                "ORDER BY event_id DESC LIMIT 100",
                (key,),
            ).fetchall()
        return [json.loads(row["payload"]) for row in reversed(rows)]

    def get_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT count, started_at FROM sessionlock_counters "
                "WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            ).fetchone()
            if not row or now - row["started_at"] >= window_seconds:
                connection.execute(
                    "DELETE FROM sessionlock_counters WHERE counter_key = ? AND counter_name = ?",
                    (key, name),
                )
                return 0
            return row["count"]

    def increment_counter(self, key, name, window_seconds, now=None):
        now = time.time() if now is None else now
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT count, started_at FROM sessionlock_counters "
                "WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            ).fetchone()
            if not row or now - row["started_at"] >= window_seconds:
                count, started_at = 0, now
            else:
                count, started_at = row["count"], row["started_at"]
            count += 1
            connection.execute(
                "INSERT INTO sessionlock_counters(counter_key, counter_name, count, started_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(counter_key, counter_name) DO UPDATE SET "
                "count=excluded.count, started_at=excluded.started_at",
                (key, name, count, started_at),
            )
            return count

    def clear_counter(self, key, name):
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_counters WHERE counter_key = ? AND counter_name = ?",
                (key, name),
            )

    def consume_totp_counter(self, account_key, counter):
        """Atomically accept each account's TOTP time-step at most once."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT last_counter FROM sessionlock_totp_counters WHERE account_key = ?",
                (account_key,),
            ).fetchone()
            if row and counter <= row["last_counter"]:
                return False
            connection.execute(
                "INSERT INTO sessionlock_totp_counters(account_key, last_counter) VALUES (?, ?) "
                "ON CONFLICT(account_key) DO UPDATE SET last_counter=excluded.last_counter",
                (account_key, counter),
            )
            return True

    def record_verified_variations(self, account_key, signal_names, now=None):
        now = time.time() if now is None else now
        rows = [(account_key, signal_name, now) for signal_name in set(signal_names)]
        if not rows:
            return
        with self._connect() as connection:
            connection.executemany(
                "INSERT INTO sessionlock_verified_variations "
                "(account_key, signal_name, verified_at) VALUES (?, ?, ?)",
                rows,
            )
            connection.execute(
                "DELETE FROM sessionlock_verified_variations WHERE verified_at < ?",
                (now - self.EVENT_RETENTION_SECONDS,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_verified_variations"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_VARIATION_OBSERVATIONS:
                connection.execute(
                    "DELETE FROM sessionlock_verified_variations WHERE rowid IN "
                    "(SELECT rowid FROM sessionlock_verified_variations "
                    "ORDER BY verified_at ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_VARIATION_OBSERVATIONS,),
                )

    def get_familiar_signals(
        self, account_key, min_occurrences=3, window_seconds=30 * 24 * 60 * 60, now=None
    ):
        now = time.time() if now is None else now
        cutoff = now - window_seconds
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM sessionlock_verified_variations WHERE verified_at < ?",
                (cutoff,),
            )
            rows = connection.execute(
                "SELECT signal_name FROM sessionlock_verified_variations "
                "WHERE account_key = ? AND verified_at >= ? "
                "GROUP BY signal_name HAVING COUNT(*) >= ?",
                (account_key, cutoff, min_occurrences),
            ).fetchall()
        return {row["signal_name"] for row in rows}

    # -------------------------------------------------------------------------
    # Telemetry methods for research and ML pipeline
    # -------------------------------------------------------------------------

    def record_telemetry(self, record):
        """Record privacy-preserving request telemetry for ML/research."""
        now = record.get("timestamp") or time.time()
        extra_json = json.dumps(record.get("extra", {}))
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_telemetry ("
                "session_key, account_key, timestamp, ip_hash, ua_hash, "
                "country, asn, tls_channel, ip_changed, ua_changed, "
                "country_changed, asn_changed, tls_changed, heuristic_score, "
                "observed_score, decision, risk, is_step_up, "
                "is_verified_variation, ml_anomaly_score, extra_json"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.get("session_key", ""),
                    record.get("account_key", ""),
                    now,
                    record.get("ip_hash", ""),
                    record.get("ua_hash", ""),
                    record.get("country", ""),
                    record.get("asn", ""),
                    record.get("tls_channel", ""),
                    1 if record.get("ip_changed") else 0,
                    1 if record.get("ua_changed") else 0,
                    1 if record.get("country_changed") else 0,
                    1 if record.get("asn_changed") else 0,
                    1 if record.get("tls_changed") else 0,
                    float(record.get("heuristic_score", 0.0)),
                    float(record.get("observed_score", 0.0)),
                    record.get("decision", "ALLOW"),
                    record.get("risk", "LOW"),
                    1 if record.get("is_step_up") else 0,
                    1 if record.get("is_verified_variation") else 0,
                    record.get("ml_anomaly_score"),
                    extra_json,
                ),
            )
            # Prune old telemetry beyond retention window and total cap
            retention_cutoff = now - self.EVENT_RETENTION_SECONDS
            connection.execute(
                "DELETE FROM sessionlock_telemetry WHERE timestamp < ?",
                (retention_cutoff,),
            )
            count = connection.execute(
                "SELECT COUNT(*) FROM sessionlock_telemetry"
            ).fetchone()[0]
            if count > self.MAX_TOTAL_TELEMETRY:
                connection.execute(
                    "DELETE FROM sessionlock_telemetry WHERE telemetry_id IN ("
                    "SELECT telemetry_id FROM sessionlock_telemetry ORDER BY telemetry_id ASC LIMIT ?)",
                    (count - self.MAX_TOTAL_TELEMETRY,),
                )

    def get_telemetry(self, limit=100, account_key=None):
        """Fetch recent telemetry records."""
        with self._connect() as connection:
            if account_key:
                rows = connection.execute(
                    "SELECT * FROM sessionlock_telemetry WHERE account_key = ? "
                    "ORDER BY telemetry_id DESC LIMIT ?",
                    (account_key, limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM sessionlock_telemetry ORDER BY telemetry_id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(row) for row in rows]

    def get_telemetry_summary(self):
        """Compute aggregate telemetry stats for the dashboard and ML pipeline."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allows, "
                "SUM(CASE WHEN decision = 'STEP_UP' THEN 1 ELSE 0 END) AS step_ups, "
                "SUM(CASE WHEN decision = 'REVOKE' THEN 1 ELSE 0 END) AS revokes, "
                "MIN(timestamp) AS min_time, MAX(timestamp) AS max_time "
                "FROM sessionlock_telemetry"
            ).fetchone()
            if not row or row["total"] == 0:
                return {
                    "total_observations": 0,
                    "allow_count": 0,
                    "step_up_count": 0,
                    "revoke_count": 0,
                    "earliest_timestamp": None,
                    "latest_timestamp": None,
                }
            return {
                "total_observations": row["total"] or 0,
                "allow_count": row["allows"] or 0,
                "step_up_count": row["step_ups"] or 0,
                "revoke_count": row["revokes"] or 0,
                "earliest_timestamp": row["min_time"],
                "latest_timestamp": row["max_time"],
            }

    def export_telemetry_records(self, limit=5000):
        """Export raw telemetry rows for ML dataset generation."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM sessionlock_telemetry ORDER BY telemetry_id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_audit(self, session_key, audit_data):
        """Persist structured audit record with minimized evidence."""
        now = float(audit_data.get("timestamp", time.time()))
        reason_codes_json = json.dumps(audit_data.get("reason_codes", []))
        evidence_json = json.dumps(audit_data.get("evidence_summary", {}))
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_audit("
                "session_key, timestamp, action_sensitivity, decision, "
                "risk_tier, policy_version, reason_codes, evidence_summary) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    session_key,
                    now,
                    audit_data.get("action_sensitivity", "medium"),
                    audit_data.get("decision", "ALLOW"),
                    audit_data.get("risk_tier", "LOW"),
                    audit_data.get("policy_version", "2.0.0"),
                    reason_codes_json,
                    evidence_json,
                ),
            )

    def get_audit_records(self, limit=100, session_key=None, decision=None):
        """Query audit records ordered by most recent."""
        query = "SELECT * FROM sessionlock_audit "
        clauses = []
        params = []
        if session_key:
            clauses.append("session_key = ?")
            params.append(session_key)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if clauses:
            query += "WHERE " + " AND ".join(clauses) + " "
        query += "ORDER BY audit_id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()

        results = []
        for row in rows:
            record = dict(row)
            try:
                record["reason_codes"] = json.loads(record["reason_codes"])
            except Exception:
                pass
            try:
                record["evidence_summary"] = json.loads(record["evidence_summary"])
            except Exception:
                pass
            results.append(record)
        return results

    def upsert_active_session(self, session_key, account_key, decision, status, now=None):
        """Track active session state and last decision."""
        now = time.time() if now is None else now
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessionlock_active_sessions("
                "session_key, account_key, created_at, last_seen_at, status, last_decision, action_count) "
                "VALUES (?, ?, ?, ?, ?, ?, 1) "
                "ON CONFLICT(session_key) DO UPDATE SET "
                "last_seen_at = excluded.last_seen_at, "
                "status = excluded.status, "
                "last_decision = excluded.last_decision, "
                "action_count = sessionlock_active_sessions.action_count + 1",
                (session_key, account_key, now, now, status, decision),
            )

    def get_active_sessions(self, limit=50):
        """List active sessions ordered by last seen activity."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM sessionlock_active_sessions ORDER BY last_seen_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def expire_sessions(self, max_idle_seconds, now=None):
        """Mark sessions exceeding idle threshold as EXPIRED."""
        now = time.time() if now is None else now
        cutoff = now - max_idle_seconds
        with self._connect() as connection:
            connection.execute(
                "UPDATE sessionlock_active_sessions SET status = 'EXPIRED' "
                "WHERE last_seen_at < ? AND status NOT IN ('REVOKED', 'EXPIRED')",
                (cutoff,),
            )
