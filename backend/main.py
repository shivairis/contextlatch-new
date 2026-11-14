"""FastAPI reference application for ContextLatch.

The service captures request context after password + TOTP authentication,
checks protected requests against the server-side baseline, and exposes
per-account IF+LOF and pre-trained IAM-UEBA scores. The IAM-UEBA reference
threshold can trigger a one-action MFA hold on a sensitive middleware write;
the deterministic policy remains responsible for general session decisions.
SQLite stores session state, audit events, and privacy-minimized model vectors.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import shutil
import smtplib
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from urllib.parse import urlparse

import sqlalchemy as sa
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from starlette.background import BackgroundTask
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

try:
    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
    from webauthn.helpers.structs import (
        AuthenticatorAttachment,
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )
except ModuleNotFoundError:
    def _raise_webauthn_missing(*_args, **_kwargs):
        raise RuntimeError(
            "WebAuthn support requires the 'webauthn' package. "
            "Install it with 'pip install webauthn' or 'pip install .[app]'."
        )

    generate_authentication_options = _raise_webauthn_missing
    generate_registration_options = _raise_webauthn_missing
    verify_authentication_response = _raise_webauthn_missing
    verify_registration_response = _raise_webauthn_missing
    base64url_to_bytes = _raise_webauthn_missing
    bytes_to_base64url = _raise_webauthn_missing
    options_to_json = _raise_webauthn_missing

    class AuthenticatorAttachment(str):
        platform = "platform"
        cross_platform = "cross-platform"
        none = "none"

    class AuthenticatorSelectionCriteria:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class PublicKeyCredentialDescriptor:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class ResidentKeyRequirement(str):
        required = "required"
        preferred = "preferred"
        discouraged = "discouraged"

    class UserVerificationRequirement(str):
        required = "required"
        preferred = "preferred"
        discouraged = "discouraged"

from attack_lab.app import run_configured_scenario
from backend.storage import connect_postgres, connect_sqlite, database_engine, database_error_types
from backend.iam_ueba_live import IAMUEBALiveScorer
from backend.identity import (
    LOCKOUT_SECONDS,
    MAX_FAILED_ATTEMPTS,
    AuthenticationError,
    AuthorizationError,
    IdentityError,
    IdentityService,
    RateLimitError,
    generate_totp_secret,
    hash_password,
    totp_code,
    verify_password,
    verify_totp,
)
from backend.models import (
    PERMISSION_MATRIX,
    AuditEvent,
    Base,
    Membership,
    Organization,
    RateLimit,
    Role,
    User,
    role_can,
)
from backend.storage import (
    connect_postgres,
    connect_sqlite,
    database_engine,
    database_error_types,
)
from contextlatch import ContextLatchMiddleware, SessionContextGate
from contextlatch_agent import (
    ActionAuditStore,
    AgentLimits,
    AgentMode,
    AgentRuntime,
    DeterministicMockProvider,
    OpenAICompatibleProvider,
)
from contextlatch_agent.postgres import AgentPostgresBoundary
from contextlatch_agent.redteam import run_scenarios
from contextlatch_agent.tuning import (
    RollbackMonitor,
    replay_policy,
    validate_temporary_policy,
)
from contextlatch_core import (
    MODEL_NAME,
    MODEL_VERSION,
    PostgresObservationStore,
    SessionAnomalyDetector,
    SQLiteObservationStore,
    evaluate_drift,
    request_features,
)
from backend.api_v2 import router as api_v2_router
from contextlatch_core.evidence import EVIDENCE_VERSION, evidence_from_context
from contextlatch_core.integration import observe_request
from contextlatch_core.partner_telemetry import (
    partner_control_signature,
    partner_secret,
)
from research.evaluate_evidence_policy import run as evaluate_controlled_policy

ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", ROOT / "instance"))
DB_PATH = Path(os.environ.get("CONTEXTLATCH_DATABASE", INSTANCE / "contextlatch.sqlite3"))
DATABASE_URL = os.environ.get("CONTEXTLATCH_DATABASE_URL", "").strip()
AGENT_DATABASE_URL = os.environ.get("CONTEXTLATCH_AGENT_DATABASE_URL", "").strip()
DATABASE_ENGINE = database_engine(DATABASE_URL)
DATABASE_ERRORS = database_error_types(DATABASE_URL) + (RuntimeError,)
STATIC_DIR = ROOT / "web" / "dist"
RESEARCH_REPORT = INSTANCE / "research" / "lanl_benchmark.json"
IAM_UEBA_REPORT = INSTANCE / "research" / "iam_ueba_benchmark.json"
CONTROLLED_MATRIX_REPORT = ROOT / "research" / "reports" / "evidence_policy_matrix.json"
USERNAME = os.environ.get("CONTEXTLATCH_USERNAME", "admin")
PASSWORD = os.environ.get("CONTEXTLATCH_PASSWORD", "admin123")
IS_PRODUCTION = os.environ.get("CONTEXTLATCH_ENV", "local").lower() == "production"
TLS_CERTFILE = os.environ.get("CONTEXTLATCH_TLS_CERTFILE", "").strip()
TLS_KEYFILE = os.environ.get("CONTEXTLATCH_TLS_KEYFILE", "").strip()
TLS_TERMINATED = os.environ.get("CONTEXTLATCH_TLS_TERMINATED", "0").lower() in {"1", "true", "yes"}
if bool(TLS_CERTFILE) != bool(TLS_KEYFILE):
    raise RuntimeError("Configure both CONTEXTLATCH_TLS_CERTFILE and CONTEXTLATCH_TLS_KEYFILE, or neither.")
if TLS_TERMINATED and TLS_CERTFILE:
    raise RuntimeError("Choose direct Uvicorn TLS files or CONTEXTLATCH_TLS_TERMINATED=1 behind a reverse proxy, not both.")
if TLS_CERTFILE and (not Path(TLS_CERTFILE).is_file() or not Path(TLS_KEYFILE).is_file()):
    raise RuntimeError("Configured TLS certificate and private key must both exist and be readable files.")
if IS_PRODUCTION and TLS_CERTFILE and Path(TLS_KEYFILE).stat().st_mode & 0o077:
    raise RuntimeError("The production TLS private key must not be readable by group or other users.")
TLS_ENABLED = bool(TLS_CERTFILE and TLS_KEYFILE) or TLS_TERMINATED
ALLOWED_HOSTS = tuple(
    item.strip().lower()
    for item in os.environ.get("CONTEXTLATCH_ALLOWED_HOSTS", "").split(",")
    if item.strip()
)
# The shipped local app is served over plain HTTP on loopback, so its browser
# cookie must not carry Secure. Production mode enforces HTTPS-only cookies
# below; ignoring an inherited local override prevents a valid MFA handoff
# from being silently dropped by the browser.
COOKIE_SECURE = TLS_ENABLED
IDLE_TIMEOUT = int(os.environ.get("CONTEXTLATCH_IDLE_TIMEOUT_SECONDS", "900"))
ABSOLUTE_TIMEOUT = int(os.environ.get("CONTEXTLATCH_ABSOLUTE_TIMEOUT_SECONDS", "28800"))
DEFAULT_POLICY = {
    "allow_below": 0.30,
    "step_up_below": 0.70,
    "weights": {"ip": 0.40, "browser": 0.30, "operating_system": 0.10, "transport": 0.10, "client_sensor": 0.10},
    "route_rules": [],
}
LIVE_MODEL_MINIMUM_SAMPLES = 50
logger = logging.getLogger("contextlatch")

if IS_PRODUCTION:
    required_settings = (
        "CONTEXTLATCH_SECRET_KEY", "CONTEXTLATCH_USERNAME", "CONTEXTLATCH_PASSWORD",
        "CONTEXTLATCH_TOTP_SECRET", "CONTEXTLATCH_ALLOWED_HOSTS",
    )
    missing_settings = [name for name in required_settings if not os.environ.get(name)]
    if missing_settings:
        raise RuntimeError("Production mode requires explicit settings: " + ", ".join(missing_settings))
    if USERNAME == "admin" or PASSWORD == "admin123":
        raise RuntimeError("Production mode refuses the local demo credentials.")
    if len(PASSWORD) < 12:
        raise RuntimeError("Production mode requires a password of at least 12 characters.")
    if not COOKIE_SECURE:
        raise RuntimeError("Production mode requires direct TLS files or CONTEXTLATCH_TLS_TERMINATED=1 behind a trusted HTTPS proxy.")
    if not DATABASE_URL and not os.environ.get("CONTEXTLATCH_DATABASE"):
        raise RuntimeError("Production mode requires CONTEXTLATCH_DATABASE_URL for shared PostgreSQL or CONTEXTLATCH_DATABASE for persistent SQLite.")
    if DATABASE_URL and not DATABASE_URL.startswith(("postgresql://", "postgres://")):
        raise RuntimeError("CONTEXTLATCH_DATABASE_URL must use the postgresql:// scheme.")
    if not DATABASE_URL and not Path(os.environ["CONTEXTLATCH_DATABASE"]).is_absolute():
        raise RuntimeError("CONTEXTLATCH_DATABASE must be an absolute persistent path in production mode.")
    if not ALLOWED_HOSTS or any("*" in host for host in ALLOWED_HOSTS):
        raise RuntimeError("Production mode requires an explicit, non-wildcard CONTEXTLATCH_ALLOWED_HOSTS list.")
    # SQLite and the local secret files are private application state. Create
    # any new files with owner-only permissions, including SQLite WAL files.
    os.umask(0o077)
    if not DATABASE_URL and DB_PATH.exists() and DB_PATH.stat().st_mode & 0o077:
        os.chmod(DB_PATH, 0o600)


def _secret_key():
    configured = os.environ.get("CONTEXTLATCH_SECRET_KEY")
    if configured:
        if len(configured) < 32:
            raise RuntimeError("CONTEXTLATCH_SECRET_KEY must contain at least 32 characters.")
        return configured
    INSTANCE.mkdir(parents=True, exist_ok=True)
    path = INSTANCE / "contextlatch.secret"
    if not path.exists():
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, secrets.token_urlsafe(48).encode("ascii"))
        finally:
            os.close(descriptor)
    # A newly created key already has owner-only permissions. Avoid a no-op
    # chmod: restricted macOS execution environments can deny metadata writes
    # even when the existing file is already secure.
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    return path.read_text(encoding="ascii").strip()


SECRET_KEY = _secret_key()
PASSWORD_SALT = hmac.new(SECRET_KEY.encode("utf-8"), b"contextlatch-password-salt-v1", hashlib.sha256).digest()[:16]
PASSWORD_HASH_ITERATIONS = 600_000


def _password_digest(value):
    # PBKDF2-HMAC is available in the system Python builds commonly shipped
    # with macOS, including builds where OpenSSL omitted hashlib.scrypt.
    return hashlib.pbkdf2_hmac(
        "sha256", value.encode("utf-8"), PASSWORD_SALT, PASSWORD_HASH_ITERATIONS
    )


DEMO_PASSWORD_HASH = _password_digest(PASSWORD)


def _totp_secret():
    configured = os.environ.get("CONTEXTLATCH_TOTP_SECRET")
    path = INSTANCE / "totp.secret"
    if configured:
        secret = configured.strip().replace(" ", "").upper()
    else:
        INSTANCE.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            secret = path.read_text(encoding="ascii").strip()
        else:
            secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
            try:
                os.write(descriptor, secret.encode("ascii"))
            finally:
                os.close(descriptor)
    try:
        decoded = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
        if len(decoded) < 20:
            raise ValueError("Authenticator seed must contain at least 160 bits.")
    except Exception as error:
        raise RuntimeError("CONTEXTLATCH_TOTP_SECRET must be valid Base32 (160 bits minimum).") from error
    return secret


TOTP_SECRET = _totp_secret()


def _totp_counter(secret, code, now=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((time.time() if now is None else now) // 30)
    matched = []
    for candidate in (counter - 1, counter, counter + 1):
        if candidate < 0:
            continue
        digest = hmac.new(key, struct.pack(">Q", candidate), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        expected = "%06d" % (number % 1_000_000)
        if hmac.compare_digest(expected, code):
            matched.append(candidate)
    return max(matched) if matched else None


def _connect():
    if DATABASE_URL:
        return connect_postgres(DATABASE_URL)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    return connect_sqlite(DB_PATH)


_EVENT_CHAIN_GENESIS = "0" * 64


def _event_digest(event, previous_hash):
    """Hash the canonical, persisted fields of one audit event."""
    payload = {
        "event_id": int(event["event_id"]),
        "sid_hash": str(event["sid_hash"]),
        "created_at": float(event["created_at"]),
        "event_type": str(event["event_type"]),
        "decision": event["decision"],
        "score": None if event["score"] is None else float(event["score"]),
        "detail": str(event["detail"]),
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _audit_chain_status():
    """Verify the retained SQLite chain; this is tamper evidence, not a signature."""
    with _connect() as db:
        state = db.execute("SELECT anchor_hash,anchor_event_id,head_hash,head_event_id FROM cl_event_chain_state WHERE state_id=1").fetchone()
        previous = state["anchor_hash"] if state else _EVENT_CHAIN_GENESIS
        anchor_event_id = state["anchor_event_id"] if state else None
        stored_head_hash = state["head_hash"] if state and state["head_hash"] else _EVENT_CHAIN_GENESIS
        stored_head_event_id = state["head_event_id"] if state else None
        records = db.execute("SELECT * FROM cl_events ORDER BY event_id").fetchall()
    checked = 0
    first_id = records[0]["event_id"] if records else None
    last_id = records[-1]["event_id"] if records else anchor_event_id
    for event in records:
        if event["previous_hash"] != previous:
            return {"status": "tampering_detected", "verified": False, "checked_events": checked,
                    "first_invalid_event_id": int(event["event_id"]), "first_event_id": first_id,
                    "last_event_id": last_id, "checked_at": time.time()}
        expected = _event_digest(event, previous)
        if not event["event_hash"] or not hmac.compare_digest(event["event_hash"], expected):
            return {"status": "tampering_detected", "verified": False, "checked_events": checked,
                    "first_invalid_event_id": int(event["event_id"]), "first_event_id": first_id,
                    "last_event_id": last_id, "checked_at": time.time()}
        previous = expected
        checked += 1
    tail_id = records[-1]["event_id"] if records else anchor_event_id
    if previous != stored_head_hash or tail_id != stored_head_event_id:
        return {"status": "tampering_detected", "verified": False, "checked_events": checked,
                "first_invalid_event_id": None, "failure_reason": "stored chain head does not match retained event history",
                "first_event_id": first_id, "last_event_id": last_id, "checked_at": time.time()}
    return {"status": "verified", "verified": True, "checked_events": checked,
            "first_event_id": first_id, "last_event_id": last_id,
            "anchor_event_id": anchor_event_id, "checked_at": time.time(),
            "protection_scope": "Detects edits, removals, or reordering within retained SQLite events; does not prevent a database writer from rebuilding the chain."}


def _init_db():
    with _connect() as db:
        # Journal mode is persistent for this database. Set it once at startup,
        # not on every request where concurrent dashboard tabs can contend.
        db.execute("PRAGMA journal_mode=WAL")
        if DATABASE_ENGINE == "postgresql":
            # Keep first-start schema setup and chained-event migrations from
            # racing when multiple service replicas start together.
            db.execute("SELECT pg_advisory_xact_lock(78123450987654321)")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS cl_schema_migrations (
                version INTEGER PRIMARY KEY, applied_at REAL NOT NULL, description TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cl_sessions (
                sid_hash TEXT PRIMARY KEY, account TEXT NOT NULL,
                baseline TEXT NOT NULL, created_at REAL NOT NULL,
                last_seen REAL NOT NULL, verified_at REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                baseline_evidence TEXT NOT NULL DEFAULT '[]',
                agent_reauth_action_id TEXT
            );
            CREATE TABLE IF NOT EXISTS cl_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                sid_hash TEXT NOT NULL, created_at REAL NOT NULL,
                event_type TEXT NOT NULL, decision TEXT,
                score REAL, detail TEXT NOT NULL,
                previous_hash TEXT, event_hash TEXT
            );
            CREATE TABLE IF NOT EXISTS cl_incidents (
                incident_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                account TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                triage_source TEXT NOT NULL,
                source_event_id INTEGER NOT NULL UNIQUE,
                evidence_event_ids TEXT NOT NULL,
                signal_names TEXT NOT NULL,
                ml_evidence TEXT NOT NULL DEFAULT '{}',
                model_score REAL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                acknowledged_by TEXT,
                acknowledged_at REAL
            );
            CREATE INDEX IF NOT EXISTS cl_incidents_tenant_created_idx
                ON cl_incidents(tenant_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS cl_incident_notifications (
                notification_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL UNIQUE,
                tenant_id TEXT NOT NULL,
                recipient TEXT,
                status TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                sent_at REAL
            );
            CREATE INDEX IF NOT EXISTS cl_incident_notifications_pending_idx
                ON cl_incident_notifications(status, updated_at);
            CREATE INDEX IF NOT EXISTS cl_events_session_idx
                ON cl_events(sid_hash, event_id);
            CREATE INDEX IF NOT EXISTS cl_events_created_idx
                ON cl_events(created_at);
            CREATE INDEX IF NOT EXISTS cl_sessions_account_created_idx
                ON cl_sessions(account, created_at DESC);
            CREATE TABLE IF NOT EXISTS cl_totp_counters (
                account TEXT PRIMARY KEY, counter INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cl_passkeys (
                credential_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                account TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                organization_id INTEGER NOT NULL,
                public_key BLOB NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                transports TEXT NOT NULL DEFAULT '[]',
                created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS cl_passkeys_account_idx
                ON cl_passkeys(tenant_id, account);
            CREATE TABLE IF NOT EXISTS cl_failures (
                key TEXT PRIMARY KEY, count INTEGER NOT NULL, started_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS cl_failures_started_idx
                ON cl_failures(started_at);
            CREATE TABLE IF NOT EXISTS cl_policy (
                policy_id INTEGER PRIMARY KEY CHECK(policy_id=1),
                allow_below REAL NOT NULL, step_up_below REAL NOT NULL,
                weights TEXT NOT NULL, updated_at REAL NOT NULL,
                route_rules TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS cl_tenant_policies (
                tenant_id TEXT PRIMARY KEY,
                allow_below REAL NOT NULL,
                step_up_below REAL NOT NULL,
                weights TEXT NOT NULL,
                updated_at REAL NOT NULL,
                route_rules TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS cl_partner_events (
                event_id TEXT PRIMARY KEY,
                app_id TEXT NOT NULL,
                received_at REAL NOT NULL,
                route TEXT NOT NULL,
                decision TEXT NOT NULL,
                score REAL NOT NULL,
                changed_signals TEXT NOT NULL,
                ml_score REAL,
                ml_model TEXT,
                ml_status TEXT
            );
            CREATE INDEX IF NOT EXISTS cl_partner_events_received_idx
                ON cl_partner_events(received_at DESC);
            CREATE TABLE IF NOT EXISTS cl_org_units (
                unit_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                name TEXT NOT NULL,
                parent_unit_id TEXT,
                created_at REAL NOT NULL,
                UNIQUE(tenant_id, name)
            );
            CREATE INDEX IF NOT EXISTS cl_org_units_tenant_idx
                ON cl_org_units(tenant_id, created_at);
            CREATE TABLE IF NOT EXISTS cl_org_apps (
                app_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                unit_id TEXT NOT NULL,
                name TEXT NOT NULL,
                base_url TEXT NOT NULL,
                secret_hash TEXT NOT NULL,
                control_mode TEXT NOT NULL DEFAULT 'monitor',
                control_version INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                last_seen REAL,
                last_decision TEXT,
                last_acknowledged_version INTEGER NOT NULL DEFAULT 0,
                last_acknowledged_at REAL,
                last_control_error TEXT
            );
            CREATE INDEX IF NOT EXISTS cl_org_apps_tenant_idx
                ON cl_org_apps(tenant_id, unit_id, created_at DESC);
            CREATE TABLE IF NOT EXISTS cl_org_app_events (
                event_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                app_id TEXT NOT NULL,
                received_at REAL NOT NULL,
                route TEXT NOT NULL,
                decision TEXT NOT NULL,
                changed_signals TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS cl_org_app_events_app_idx
                ON cl_org_app_events(tenant_id, app_id, received_at DESC);
            CREATE TABLE IF NOT EXISTS cl_action_holds (
                hold_id TEXT PRIMARY KEY,
                sid_hash TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                model_score REAL NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                approved_at REAL,
                consumed_at REAL
            );
            CREATE TABLE IF NOT EXISTS cl_attack_lab_runs (
                run_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                account TEXT NOT NULL,
                created_at REAL NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS cl_attack_lab_runs_account_idx
                ON cl_attack_lab_runs(tenant_id, account, created_at DESC);
            CREATE INDEX IF NOT EXISTS cl_action_holds_session_idx
                ON cl_action_holds(sid_hash, tenant_id, expires_at);
            CREATE TABLE IF NOT EXISTS cl_demo_protected_actions (
                action_id TEXT PRIMARY KEY,
                sid_hash TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                account TEXT NOT NULL,
                action_type TEXT NOT NULL,
                executed_at REAL NOT NULL,
                hold_id TEXT UNIQUE
            );
            CREATE TABLE IF NOT EXISTS cl_agent_policy_overrides (
                action_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                allow_below REAL NOT NULL,
                step_up_below REAL NOT NULL,
                weights TEXT NOT NULL,
                previous_policy TEXT NOT NULL,
                applied_at REAL NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cl_agent_approval_tickets (
                action_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                account TEXT NOT NULL,
                approved_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                consumed_at REAL
            );
        """)
        # Older hosted databases may already have the organization-app table
        # but predate control acknowledgements. CREATE TABLE IF NOT EXISTS
        # does not add columns, and the portfolio endpoint selects them.
        org_app_columns = {
            item["name"] for item in db.execute("PRAGMA table_info(cl_org_apps)")
        }
        for column, definition in (
            ("last_acknowledged_version", "INTEGER NOT NULL DEFAULT 0"),
            ("last_acknowledged_at", "REAL"),
            ("last_control_error", "TEXT"),
        ):
            if column not in org_app_columns:
                db.execute(
                    f"ALTER TABLE cl_org_apps ADD COLUMN {column} {definition}"
                )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) "
            "VALUES(12,?,?)",
            (time.time(), "Add organization application control acknowledgement state"),
        )
        session_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_sessions)")}
        if "baseline_evidence" not in session_columns:
            db.execute("ALTER TABLE cl_sessions ADD COLUMN baseline_evidence TEXT NOT NULL DEFAULT '[]'")
        if "step_up_pending" not in session_columns:
            db.execute("ALTER TABLE cl_sessions ADD COLUMN step_up_pending INTEGER NOT NULL DEFAULT 0")
        if "step_up_close_count" not in session_columns:
            db.execute("ALTER TABLE cl_sessions ADD COLUMN step_up_close_count INTEGER NOT NULL DEFAULT 0")
        if "step_up_failure_count" not in session_columns:
            db.execute("ALTER TABLE cl_sessions ADD COLUMN step_up_failure_count INTEGER NOT NULL DEFAULT 0")
        if "agent_reauth_action_id" not in session_columns:
            db.execute("ALTER TABLE cl_sessions ADD COLUMN agent_reauth_action_id TEXT")
        policy_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_policy)")}
        if "route_rules" not in policy_columns:
            db.execute("ALTER TABLE cl_policy ADD COLUMN route_rules TEXT NOT NULL DEFAULT '[]'")
        event_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_events)")}
        if "previous_hash" not in event_columns:
            db.execute("ALTER TABLE cl_events ADD COLUMN previous_hash TEXT")
        if "event_hash" not in event_columns:
            db.execute("ALTER TABLE cl_events ADD COLUMN event_hash TEXT")
        db.execute("""CREATE TABLE IF NOT EXISTS cl_event_chain_state (
            state_id INTEGER PRIMARY KEY CHECK(state_id=1),
            anchor_hash TEXT NOT NULL, anchor_event_id INTEGER,
            head_hash TEXT, head_event_id INTEGER,
            updated_at REAL NOT NULL
        )""")
        chain_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_event_chain_state)")}
        if "head_hash" not in chain_columns:
            db.execute("ALTER TABLE cl_event_chain_state ADD COLUMN head_hash TEXT")
        if "head_event_id" not in chain_columns:
            db.execute("ALTER TABLE cl_event_chain_state ADD COLUMN head_event_id INTEGER")
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(1,?,?)",
            (time.time(), "Initial ContextLatch SQLite schema"),
        )
        incident_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_incidents)")}
        if "ml_evidence" not in incident_columns:
            db.execute("ALTER TABLE cl_incidents ADD COLUMN ml_evidence TEXT NOT NULL DEFAULT '{}'")
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(2,?,?)",
            (time.time(), "Add persisted session baseline evidence provenance"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(3,?,?)",
            (time.time(), "Add configurable route sensitivity policy"),
        )
        # Upgrade existing audit rows once, preserving event order. The anchor
        # marks history intentionally removed by the existing bounded retention.
        db.execute(
            "INSERT OR IGNORE INTO cl_event_chain_state(state_id,anchor_hash,anchor_event_id,head_hash,head_event_id,updated_at) VALUES(1,?,?,NULL,NULL,?)",
            (_EVENT_CHAIN_GENESIS, None, time.time()),
        )
        migration = db.execute("SELECT 1 FROM cl_schema_migrations WHERE version=4").fetchone()
        if not migration:
            previous = _EVENT_CHAIN_GENESIS
            rows = db.execute("SELECT * FROM cl_events ORDER BY event_id").fetchall()
            for event in rows:
                digest = _event_digest(event, previous)
                db.execute("UPDATE cl_events SET previous_hash=?,event_hash=? WHERE event_id=?", (previous, digest, event["event_id"]))
                previous = digest
            tail_id = rows[-1]["event_id"] if rows else None
            db.execute("UPDATE cl_event_chain_state SET head_hash=?,head_event_id=?,updated_at=? WHERE state_id=1",
                       (previous, tail_id, time.time()))
            db.execute(
                "INSERT INTO cl_schema_migrations(version,applied_at,description) VALUES(4,?,?)",
                (time.time(), "Add SHA-256 chained integrity fields to retained audit events"),
            )
        head_migration = db.execute("SELECT 1 FROM cl_schema_migrations WHERE version=5").fetchone()
        if not head_migration:
            tail = db.execute("SELECT event_id,event_hash FROM cl_events ORDER BY event_id DESC LIMIT 1").fetchone()
            anchor = db.execute("SELECT anchor_hash,anchor_event_id FROM cl_event_chain_state WHERE state_id=1").fetchone()
            db.execute(
                "UPDATE cl_event_chain_state SET head_hash=?,head_event_id=?,updated_at=? WHERE state_id=1",
                (tail["event_hash"] if tail else anchor["anchor_hash"],
                 tail["event_id"] if tail else anchor["anchor_event_id"], time.time()),
            )
            db.execute(
                "INSERT INTO cl_schema_migrations(version,applied_at,description) VALUES(5,?,?)",
                (time.time(), "Persist audit chain head to detect retained-tail deletion"),
            )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(6,?,?)",
            (time.time(), "Persist step-up state and failed/dismissed challenge counters per session"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(7,?,?)",
            (time.time(), "Add expiring one-time sensitive action holds and protected demo operations"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(8,?,?)",
            (time.time(), "Add expiring guarded-agent policy overrides"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(9,?,?)",
            (time.time(), "Track agent-owned step-up TTL marker without overriding user-authenticated refreshes"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(10,?,?)",
            (time.time(), "Add short-lived human approval tickets for privileged agent database actions"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(11,?,?)",
            (time.time(), "Add correlated security incidents and durable owner-email notification outbox"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_schema_migrations(version,applied_at,description) VALUES(12,?,?)",
            (time.time(), "Store isolated controlled attack-lab scenario results"),
        )
        db.execute(
            "INSERT OR IGNORE INTO cl_policy(policy_id,allow_below,step_up_below,weights,updated_at) VALUES(1,?,?,?,?)",
            (DEFAULT_POLICY["allow_below"], DEFAULT_POLICY["step_up_below"], json.dumps(DEFAULT_POLICY["weights"], separators=(",", ":")), time.time()),
        )


_init_db()

# --- Multi-tenant identity layer (SQLAlchemy 2.x) ---
# The identity layer uses SQLAlchemy with Alembic migrations for organizations,
# users, memberships, roles, audit events, and rate limits. The existing
# session/event/policy tables remain in the legacy raw-SQL store but now carry
# a tenant_id column for tenant isolation.
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from alembic.config import Config
from alembic import command

_identity_database_url = DATABASE_URL if DATABASE_URL else f"sqlite:///{DB_PATH}"
_identity_engine = create_engine(_identity_database_url, pool_pre_ping=True)
_identity_session_factory = sessionmaker(bind=_identity_engine)

# Run Alembic migrations on startup
alembic_cfg = Config("backend/alembic.ini")
alembic_cfg.set_main_option("sqlalchemy.url", _identity_database_url)
command.upgrade(alembic_cfg, "head")

identity_service = IdentityService(_identity_session_factory)

# Ensure the legacy tables have tenant_id columns (idempotent migration).
with _connect() as db:
    legacy_tables = {
        "cl_sessions": "tenant_id",
        "cl_events": "tenant_id",
        "cl_policy": "tenant_id",
        "cl_partner_events": "tenant_id",
        "cl_totp_counters": "tenant_id",
        "cl_failures": "tenant_id",
        "cl_event_chain_state": "tenant_id",
    }
    for table, column in legacy_tables.items():
        columns = {item["name"] for item in db.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in columns:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
            db.execute(f"CREATE INDEX IF NOT EXISTS {table}_{column}_idx ON {table}({column})")

# Create a default demo organization for backward compatibility with the
# single-account local demo. This is NOT a production identity design.
if not IS_PRODUCTION:
    with _identity_engine.begin() as connection:
        connection.execute(sa.text("""CREATE TABLE IF NOT EXISTS cl_demo_compat_migrations (
            migration_id TEXT PRIMARY KEY, applied_at FLOAT NOT NULL
        )"""))
with _identity_session_factory() as db:
    demo_org = db.execute(
        sa.select(Organization).where(Organization.tenant_id == "demo")
    ).scalar_one_or_none()
    if not demo_org:
        demo_org = Organization(tenant_id="demo", name="ContextLatch Demo")
        db.add(demo_org)
        db.flush()
        # Create the demo user with the configured credentials
        password_hash, salt = hash_password(PASSWORD)
        demo_user = User(
            organization_id=demo_org.id,
            username=USERNAME,
            email="demo@contextlatch.local",
            password_hash=password_hash,
            password_salt=salt,
            totp_secret=TOTP_SECRET,
            totp_enabled=True,
            totp_counter=0,
        )
        db.add(demo_user)
        db.flush()
        Membership(
            organization_id=demo_org.id,
            user_id=demo_user.id,
            role=Role.OWNER.value,
            granted_by_user_id=demo_user.id,
        )
        db.commit()
    # Older local databases can already have the demo organization and account
    # but lack its owner membership. Repair that once, without overriding any
    # role an operator may assign later. Production installations are untouched.
    if not IS_PRODUCTION:
        migration_id = "restore_local_demo_owner_membership_v1"
        applied = db.execute(sa.text(
            "SELECT migration_id FROM cl_demo_compat_migrations WHERE migration_id=:migration_id"
        ), {"migration_id": migration_id}).first()
        if not applied:
            demo_org = db.execute(
                sa.select(Organization).where(Organization.tenant_id == "demo")
            ).scalar_one_or_none()
            demo_user = db.execute(
                sa.select(User).where(User.organization_id == demo_org.id, User.username == USERNAME)
            ).scalar_one_or_none() if demo_org else None
            existing_membership = db.execute(
                sa.select(Membership).where(
                    Membership.organization_id == demo_org.id,
                    Membership.user_id == demo_user.id,
                )
            ).scalar_one_or_none() if demo_org and demo_user else None
            if demo_org and demo_user and not existing_membership:
                db.add(Membership(organization_id=demo_org.id, user_id=demo_user.id,
                                  role=Role.OWNER.value, granted_by_user_id=demo_user.id))
            db.execute(sa.text(
                "INSERT INTO cl_demo_compat_migrations(migration_id,applied_at) VALUES(:migration_id,:applied_at)"
            ), {"migration_id": migration_id, "applied_at": time.time()})
            db.commit()

# Show the shipped isolated Session Lab as a real connected host in local
# review environments. Its server-to-server bridge is HMAC signed separately
# from customer app keys; this reserved row is not a customer integration.
if not IS_PRODUCTION:
    with _connect() as db:
        demo_unit_id = "unit_contextlatch_demo_apps"
        db.execute(
            "INSERT OR IGNORE INTO cl_org_units(unit_id,tenant_id,name,parent_unit_id,created_at) VALUES(?,?,?,?,?)",
            (demo_unit_id, "demo", "ContextLatch demonstration apps", None, time.time()),
        )
        reserved_key = hmac.new(
            SECRET_KEY.encode("utf-8"), b"org-app:reserved-session-lab-not-an-agent-key", hashlib.sha256
        ).hexdigest()
        db.execute(
            "INSERT OR IGNORE INTO cl_org_apps(app_id,tenant_id,unit_id,name,base_url,secret_hash,control_mode,control_version,created_at) VALUES(?,?,?,?,?,?, 'monitor',1,?)",
            ("context-lab", "demo", demo_unit_id, "ContextLatch Session Lab", "http://localhost:8000/session-lab/", reserved_key, time.time()),
        )
        db.execute("UPDATE cl_org_apps SET base_url='http://localhost:8000/session-lab/' WHERE app_id='context-lab' AND tenant_id='demo'")

_ml_store = PostgresObservationStore(DATABASE_URL) if DATABASE_URL else SQLiteObservationStore(DB_PATH)
_anomaly = SessionAnomalyDetector(
    _ml_store,
    minimum_samples=LIVE_MODEL_MINIMUM_SAMPLES,
)

# Idempotent local schema upgrade for databases created before per-site ML
# summaries were added.
with _connect() as db:
    partner_columns = {item["name"] for item in db.execute("PRAGMA table_info(cl_partner_events)").fetchall()}
    for column, sql_type in (("ml_score", "REAL"), ("ml_model", "TEXT"), ("ml_status", "TEXT")):
        if column not in partner_columns:
            db.execute(f"ALTER TABLE cl_partner_events ADD COLUMN {column} {sql_type}")
_iam_ueba = IAMUEBALiveScorer(ROOT / "models" / "iam_ueba_session_mismatch_model.joblib")
class TenantPolicyGate:
    """Resolve policy for the tenant attached to each server-side session."""

    def evaluate_evidence(self, host_session, current_context, evidence, sensitivity="normal"):
        tenant_id = host_session.get("_contextlatch_tenant_id", "demo")
        policy = _policy_config(tenant_id)
        gate = SessionContextGate(
            weights=policy["weights"],
            allow_below=policy["allow_below"],
            step_up_below=policy["step_up_below"],
            enable_client_sensor=True,
        )
        result = gate.evaluate_evidence(host_session, current_context, evidence, sensitivity)
        if host_session.get("_contextlatch_step_up_pending") and result["decision"] != "REVOKE":
            result = dict(result)
            result["decision"] = "STEP_UP"
            result["risk"] = "MEDIUM"
            result["reason_codes"] = list(result.get("reason_codes", [])) + ["STEP_UP_PENDING"]
        return result


_middleware_gate = TenantPolicyGate()
app = FastAPI(title="ContextLatch", version="2.0.0")
app.include_router(api_v2_router)
if IS_PRODUCTION:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(ALLOWED_HOSTS))


def _middleware_should_protect(request):
    return request.url.path.startswith("/api/integration/")


def _middleware_action_sensitivity(request):
    path = request.url.path.rstrip("/") or "/"
    method = request.method.upper()
    # These built-in actions have a non-lowerable sensitivity floor. A user
    # route rule can make a route stricter, but cannot weaken core controls.
    critical_fragments = ("/delete", "/transfer", "/credential", "/admin", "/backup", "/revoke")
    floor = "critical" if any(part in path.lower() for part in critical_fragments) else (
        "high" if method in {"POST", "PUT", "PATCH", "DELETE"} else "low"
    )
    rank = {"low": 0, "normal": 1, "high": 2, "critical": 3}
    # Unclassified reads use normal sensitivity; explicit rules can lower
    # read-only routes, while mutation/critical floors remain non-lowerable.
    selected = "critical" if floor == "critical" else "high" if floor == "high" else "normal"
    try:
        rules = _policy_config(request.session.get("tenant_id", "demo")).get("route_rules", [])
    except DATABASE_ERRORS + (ValueError, TypeError):
        logger.exception("Could not load route sensitivity policy; applying built-in sensitivity floor")
        return floor
    matching = [
        rule for rule in rules
        if rule.get("method") in {"*", method}
        and (rule.get("path_prefix") == "/" or path == rule.get("path_prefix") or path.startswith(rule.get("path_prefix", "/").rstrip("/") + "/"))
    ]
    if matching:
        matching.sort(key=lambda rule: (len(rule["path_prefix"]), rule["method"] != "*"), reverse=True)
        configured = matching[0]["sensitivity"]
        if rank.get(configured, 1) >= rank[floor]:
            selected = configured
    return selected


def _middleware_session_resolver(request):
    if not request.session.get("account") or not request.session.get("sid"):
        return None
    row = _require_session(request)
    record = {
        "id": row["sid_hash"],
        "account": row["account"],
        "_contextlatch_tenant_id": request.session.get("tenant_id", "demo"),
        "_contextlatch_step_up_pending": bool(row["step_up_pending"]) if "step_up_pending" in row.keys() else False,
        "_contextlatch": {
            "baseline": json.loads(row["baseline"]),
            "captured_at": row["created_at"],
            "evidence": json.loads(row["baseline_evidence"]) if "baseline_evidence" in row.keys() else [],
        },
    }
    return record


def _middleware_revoke_session(record, request):
    now = time.time()
    with _connect() as db:
        db.execute(
            "UPDATE cl_sessions SET revoked=1,last_seen=? WHERE sid_hash=? AND revoked=0",
            (now, record["id"]),
        )
    _event(record["id"], "Middleware revoked host session", "REVOKE", 1.0,
           {"source": request.url.path}, record.get("_contextlatch_tenant_id", "demo"))
    request.session.clear()


def _middleware_record_decision(request, record, decision):
    if decision["decision"] == "STEP_UP":
        with _connect() as db:
            db.execute(
                "UPDATE cl_sessions SET step_up_pending=1 WHERE sid_hash=? AND tenant_id=? AND revoked=0",
                (record["id"], record.get("_contextlatch_tenant_id", "demo")),
            )
    _event(
        record["id"],
        "Middleware request evaluated",
        decision["decision"],
        decision["score"],
        {
            "changes": decision["changes"], "path": request.url.path,
            "policy_version": decision.get("policy_version"),
            "reason_codes": decision.get("reason_codes", []),
            "sensitivity": decision.get("sensitivity", "normal"),
            "evidence": decision.get("evidence", []),
        },
        record.get("_contextlatch_tenant_id", "demo"),
    )


def _middleware_model_action_guard(request, record, decision):
    """Quarantine a sensitive write when the trained model crosses its source threshold.

    This is a narrow fresh-MFA gate for a single method/path. The deterministic
    policy still runs first and remains authoritative for step-up/restrict/revoke.
    The model threshold is a research reference, not a claimed web-attack probability.
    """
    method = request.method.upper()
    sensitivity = decision.get("sensitivity", "normal")
    if method not in {"POST", "PUT", "PATCH", "DELETE"} or sensitivity not in {"high", "critical"}:
        return None

    sid_hash = str(record.get("id", ""))
    tenant_id = str(record.get("_contextlatch_tenant_id", "demo"))
    now = time.time()
    if request.url.path == "/api/integration/protected-action":
        expected_csrf = request.session.get("csrf", "")
        provided_csrf = request.headers.get("x-csrf-token", "")
        if not expected_csrf or not hmac.compare_digest(expected_csrf, provided_csrf):
            return JSONResponse({"detail": "Request verification expired. Reload and try again."}, status_code=403,
                                headers={"Cache-Control": "no-store"})
    requested_hold = request.headers.get("x-contextlatch-hold-id", "")
    approved_release = False
    with _connect() as db:
        if DATABASE_ENGINE != "postgresql":
            db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM cl_action_holds WHERE expires_at<=? OR (consumed_at IS NOT NULL AND consumed_at<?)",
                   (now, now - 86400))
        if requested_hold:
            approved = db.execute(
                """UPDATE cl_action_holds SET consumed_at=?
                   WHERE hold_id=? AND sid_hash=? AND tenant_id=? AND method=? AND path=?
                     AND approved_at IS NOT NULL AND approved_at<=? AND expires_at>? AND consumed_at IS NULL""",
                (now, requested_hold, sid_hash, tenant_id, method, request.url.path, now, now),
            )
            if approved.rowcount == 1:
                approved_release = True

        if not approved_release:
            pending = db.execute(
                """SELECT hold_id,model_score,expires_at FROM cl_action_holds
                   WHERE sid_hash=? AND tenant_id=? AND method=? AND path=?
                     AND approved_at IS NULL AND consumed_at IS NULL AND expires_at>? ORDER BY created_at DESC LIMIT 1""",
                (sid_hash, tenant_id, method, request.url.path, now),
            ).fetchone()
            if pending is not None:
                hold_id, model_score, expires_at = pending["hold_id"], pending["model_score"], pending["expires_at"]
            else:
                session_row = db.execute(
                    "SELECT * FROM cl_sessions WHERE sid_hash=? AND tenant_id=? AND revoked=0",
                    (sid_hash, tenant_id),
                ).fetchone()
                if session_row is None:
                    return None
                dataset_model = _score_dataset_model(_context(request), session_row)
                if dataset_model.get("status") != "scored" or dataset_model.get("reference_threshold_exceeded") is not True:
                    return None
                hold_id = secrets.token_urlsafe(24)
                model_score = float(dataset_model["score"])
                expires_at = now + 600
                db.execute(
                    """INSERT INTO cl_action_holds
                       (hold_id,sid_hash,tenant_id,method,path,model_score,created_at,expires_at)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (hold_id, sid_hash, tenant_id, method, request.url.path, model_score, now, expires_at),
                )

    if approved_release:
        _event(sid_hash, "Model-held sensitive action released once after MFA", "ALLOW", 0.0,
               {"method": method, "path": request.url.path, "hold_id": requested_hold,
                "model_score": decision.get("dataset_model_score")}, tenant_id)
        return None

    _event(sid_hash, "Sensitive write placed on model-triggered action hold", "HOLD", model_score,
           {"method": method, "path": request.url.path, "sensitivity": sensitivity,
            "hold_id": hold_id, "expires_at": expires_at,
            "trigger": "IAM-UEBA reference threshold exceeded",
            "limitation": "The trained label is a session-mismatch proxy; web-session effectiveness is unvalidated."}, tenant_id)
    return JSONResponse(
        {"detail": {
            "code": "SENSITIVE_ACTION_HELD",
            "message": "This sensitive action is paused. Verify with your authenticator, then retry the same action.",
            "hold_id": hold_id,
            "expires_at": expires_at,
            "action": {"method": method, "path": request.url.path},
            "trigger": "trained-model reference threshold exceeded",
        }},
        status_code=423,
        headers={"Cache-Control": "no-store"},
    )


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=_middleware_session_resolver,
    revoke_session=_middleware_revoke_session,
    gate=_middleware_gate,
    on_decision=_middleware_record_decision,
    should_protect=_middleware_should_protect,
    action_sensitivity=_middleware_action_sensitivity,
    action_guard=_middleware_model_action_guard,
)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="__Host-contextlatch_session" if COOKIE_SECURE else "contextlatch_session",
    max_age=ABSOLUTE_TIMEOUT,
    same_site="lax",
    https_only=COOKIE_SECURE,
)

# Security headers middleware - added last so it runs first on request (outermost)
@app.middleware("http")
async def security_headers(request: Request, call_next):
    # The mounted Session Lab serves one inline controller script. Give that
    # response a per-request nonce instead of weakening the application-wide
    # policy with unsafe-inline.
    csp_nonce = secrets.token_urlsafe(18)
    request.state.csp_nonce = csp_nonce
    # Keep the local product on one browser origin. WebAuthn credentials are
    # scoped to a single RP ID, so local loopback aliases cannot share the same
    # passkey. Route a loopback IP address to the canonical local hostname.
    if (not IS_PRODUCTION and request.url.hostname in {"127.0.0.1", "::1"}
            and "/api/" not in request.url.path):
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        response = RedirectResponse(
            url=str(request.url.replace(netloc=f"localhost:{port}")),
            status_code=307,
        )
    else:
        response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        f"default-src 'self'; script-src 'self' 'nonce-{csp_nonce}'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if IS_PRODUCTION:
        # The production deployment contract requires HTTPS at the public
        # origin. Browsers then retain the HTTPS-only rule for this host.
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)
    tenant_id: str = Field(default="demo", min_length=1, max_length=64)


class PasskeyLoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(default="demo", min_length=1, max_length=64)


class PasskeyCredentialBody(BaseModel):
    credential: dict


class CodeBody(BaseModel):
    code: str = Field(min_length=6, max_length=6)
    hold_id: Optional[str] = Field(default=None, min_length=20, max_length=128)


class AgentSwitchBody(BaseModel):
    enabled: bool


class RouteSensitivityRule(BaseModel):
    method: str = Field(pattern=r"^(\*|GET|POST|PUT|PATCH|DELETE)$")
    path_prefix: str = Field(min_length=1, max_length=160, pattern=r"^/[A-Za-z0-9_./{}-]*$")
    sensitivity: str = Field(pattern=r"^(low|normal|high|critical)$")

class PolicyBody(BaseModel):
    allow_below: float = Field(ge=0, le=1)
    step_up_below: float = Field(gt=0, le=1)
    weights: dict[str, float]
    route_rules: list[RouteSensitivityRule] = Field(default_factory=list, max_length=50)


class PartnerEventBody(BaseModel):
    event_id: str = Field(min_length=16, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    app_id: str = Field(min_length=1, max_length=40, pattern=r"^[a-z0-9-]+$")
    route: str = Field(min_length=1, max_length=40, pattern=r"^[a-z0-9._-]+$")
    decision: str = Field(pattern=r"^(ALLOW|STEP_UP|RESTRICT|REVOKE)$")
    score: float = Field(ge=0, le=1)
    changed_signals: list[str] = Field(max_length=4)
    ml_score: Optional[float] = Field(default=None, ge=0, le=1)
    ml_model: Optional[str] = Field(default=None, max_length=80)
    ml_status: Optional[str] = Field(default=None, pattern=r"^(scored|unavailable|not_configured)$")


class ControlledAttackScenarioBody(BaseModel):
    scenario: str = Field(default="custom", min_length=1, max_length=40, pattern=r"^[a-z0-9_]+$")
    changed_signals: list[str] = Field(default_factory=list, max_length=5)
    missing_signals: list[str] = Field(default_factory=list, max_length=5)
    stale_signals: list[str] = Field(default_factory=list, max_length=5)
    ip_evidence: str = Field(default="unvalidated", pattern=r"^(validated|unvalidated)$")
    country_lookup: str = Field(default="not_used", pattern=r"^(not_used|fresh|unavailable|stale)$")
    sensitivity: str = Field(default="critical", pattern=r"^(low|normal|high|critical)$")
    method: str = Field(default="POST", pattern=r"^(GET|POST|PUT|DELETE)$")


def _sid_hash(sid):
    return hmac.new(SECRET_KEY.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _model_account_key(account):
    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        ("profile:" + account).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _model_vector(request, context, baseline):
    model_request = SimpleNamespace(method=request.method, endpoint=request.url.path)
    return request_features(model_request, context, baseline)


def _record_model_observation(request, account, context, baseline, source):
    try:
        vector = _model_vector(request, context, baseline)
        return _anomaly.record(_model_account_key(account), vector, source)
    except Exception:
        logger.exception("Could not store a verified live model observation")
        return None


def _prior_authenticated_contexts(row):
    """Return other server-recorded session baselines for this tenant account."""
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    with _connect() as db:
        records = db.execute(
            "SELECT baseline FROM cl_sessions WHERE account=? AND tenant_id=? AND sid_hash<>? "
            "ORDER BY created_at DESC LIMIT 1000",
            (row["account"], tenant_id, row["sid_hash"]),
        ).fetchall()
    contexts = []
    for record in records:
        try:
            contexts.append(json.loads(record["baseline"]))
        except (TypeError, json.JSONDecodeError):
            continue
    contexts.reverse()
    return contexts


def _score_dataset_model(current_context, row, prior_contexts=None):
    """Score the actual request with the shipped IAM-UEBA-trained artifact."""
    try:
        history = (
            _prior_authenticated_contexts(row)
            if prior_contexts is None
            else prior_contexts
        )
        return _iam_ueba.score(current_context, history)
    except Exception:
        logger.exception("IAM-UEBA trained model scoring failed; policy remains active")
        return {
            "status": "unavailable",
            "model": "IAM-UEBA HistGradientBoosting",
            "score": None,
            "reference_threshold_exceeded": None,
            "advisory_only": True,
            "reason": "The trained model could not score this request. Deterministic authorization remains active.",
        }


def _csrf(request: Request, x_csrf_token: str = Header(default="")):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, x_csrf_token):
        raise HTTPException(status_code=403, detail="Request verification expired. Reload and try again.")


@app.post("/api/partner/events")
async def ingest_partner_event(request: Request):
    """Accept signed, minimized decisions from separately hosted demo apps."""
    timestamp = request.headers.get("x-contextlatch-timestamp", "")
    signature = request.headers.get("x-contextlatch-signature", "")
    try:
        signed_at = int(timestamp)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Missing or invalid telemetry signature.")
    if abs(time.time() - signed_at) > 60:
        raise HTTPException(status_code=401, detail="Telemetry signature has expired.")
    body_parts = []
    body_size = 0
    async for part in request.stream():
        body_size += len(part)
        if body_size > 8192:
            raise HTTPException(status_code=413, detail="Telemetry event exceeds the size limit.")
        body_parts.append(part)
    body = b"".join(body_parts)
    expected = hmac.new(
        partner_secret(),
        timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid telemetry signature.")
    try:
        event = PartnerEventBody.model_validate_json(body)
    except ValidationError as error:
        raise HTTPException(status_code=422, detail="Telemetry event has an invalid shape.") from error
    allowed_signals = {"ip", "browser", "operating_system", "transport"}
    if any(signal not in allowed_signals for signal in event.changed_signals):
        raise HTTPException(status_code=422, detail="Telemetry contains an unsupported signal.")
    now = time.time()
    with _connect() as db:
        cursor = db.execute(
            """INSERT OR IGNORE INTO cl_partner_events
               (event_id,app_id,received_at,route,decision,score,changed_signals,ml_score,ml_model,ml_status)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                event.event_id,
                event.app_id,
                now,
                event.route,
                event.decision,
                event.score,
                json.dumps(event.changed_signals, separators=(",", ":")),
                event.ml_score,
                event.ml_model,
                event.ml_status,
            ),
        )
        if event.app_id == "context-lab":
            registered = db.execute(
                "SELECT app_id FROM cl_org_apps WHERE app_id='context-lab' AND tenant_id='demo'"
            ).fetchone()
            if registered:
                db.execute(
                    "INSERT OR IGNORE INTO cl_org_app_events(event_id,tenant_id,app_id,received_at,route,decision,changed_signals) VALUES(?,?,?,?,?,?,?)",
                    (event.event_id, "demo", "context-lab", now, event.route, event.decision, json.dumps(event.changed_signals, separators=(",", ":"))),
                )
                db.execute(
                    "UPDATE cl_org_apps SET last_seen=?,last_decision=? WHERE app_id='context-lab' AND tenant_id='demo'",
                    (now, event.decision),
                )
        db.execute(
            "DELETE FROM cl_partner_events WHERE received_at<?",
            (now - 30 * 86400,),
        )
        db.execute(
            """DELETE FROM cl_partner_events
               WHERE event_id IN (
                   SELECT event_id FROM cl_partner_events
                   ORDER BY received_at DESC LIMIT -1 OFFSET 10000
               )"""
        )
    if cursor.rowcount != 0 and event.app_id == "context-lab" and event.decision in {"REVOKE", "RESTRICT", "HOLD"}:
        # The protected host owns its session store, so its minimized event has
        # no console sid_hash. Still route the real enforcement outcome into
        # the tenant's incident and owner-notification pipeline.
        incident_ref = int.from_bytes(hashlib.sha256(event.event_id.encode("utf-8")).digest()[:7], "big") * -1
        partner_detail = {
            "changes": event.changed_signals,
            "ml_status": event.ml_status,
            "dataset_model_status": event.ml_status,
            "dataset_model_score": event.ml_score,
            "source": "signed protected-host telemetry",
            "partner_event_id": event.event_id,
            "app_id": event.app_id,
            "route": event.route,
        }
        try:
            _create_incident(
                incident_ref, None, "Protected host middleware decision", event.decision,
                event.score, partner_detail, "demo",
                account_override="Protected app: ContextLatch Session Lab",
                evidence_ref="partner-event:" + event.event_id,
            )
        except Exception:
            logger.exception("Could not create an owner incident from protected-host event %s.", event.event_id)
    return {"accepted": True, "duplicate": cursor.rowcount == 0}


@app.get("/api/partner/policy")
def read_partner_policy(request: Request):
    """Serve the demo tenant's effective policy to its separately hosted lab.

    This is a server-to-server endpoint. It does not accept browser cookies and
    never returns account or session data. The HMAC binds the read-only request
    to this route and to the ContextLatch session-lab app identity.
    """
    timestamp = request.headers.get("x-contextlatch-timestamp", "")
    signature = request.headers.get("x-contextlatch-signature", "")
    app_id = request.headers.get("x-contextlatch-app", "")
    try:
        signed_at = int(timestamp)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Missing or invalid policy request signature.")
    if abs(time.time() - signed_at) > 60:
        raise HTTPException(status_code=401, detail="Policy request signature has expired.")
    if app_id != "context-lab":
        raise HTTPException(status_code=403, detail="This partner app is not registered for policy sync.")
    expected = partner_control_signature(timestamp, "GET", "/api/partner/policy", app_id)
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid policy request signature.")
    policy = _policy_config("demo")
    with _connect() as db:
        app = db.execute(
            "SELECT control_mode,control_version FROM cl_org_apps WHERE app_id='context-lab' AND tenant_id='demo'"
        ).fetchone()
        if app:
            db.execute("UPDATE cl_org_apps SET last_seen=? WHERE app_id='context-lab' AND tenant_id='demo'", (time.time(),))
    return {
        "app_id": app_id,
        "tenant_id": "demo",
        "policy": policy,
        "organization_control": {"control_mode": app["control_mode"], "control_version": int(app["control_version"])} if app else {"control_mode": "monitor", "control_version": 1},
        "policy_version": EVIDENCE_VERSION,
        "issued_at": time.time(),
        "source": "Effective ContextLatch demo-organization policy, including any active temporary override.",
    }


@app.post("/api/partner/control-ack")
async def acknowledge_partner_control(request: Request):
    """Accept an HMAC-authenticated acknowledgement from the built-in host demo."""
    timestamp = request.headers.get("x-contextlatch-timestamp", "")
    signature = request.headers.get("x-contextlatch-signature", "")
    try:
        signed_at = int(timestamp)
    except (TypeError, ValueError):
        raise HTTPException(status_code=401, detail="Missing or invalid acknowledgement signature.")
    if abs(time.time() - signed_at) > 60:
        raise HTTPException(status_code=401, detail="Acknowledgement signature has expired.")
    body = await request.body()
    expected = hmac.new(partner_secret(), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise HTTPException(status_code=401, detail="Invalid acknowledgement signature.")
    try:
        payload = json.loads(body.decode("utf-8"))
        version = int(payload["control_version"])
        status = payload["status"]
        message = str(payload.get("message", ""))[:240]
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise HTTPException(status_code=422, detail="Acknowledgement payload is invalid.")
    if status not in {"applied", "failed"}:
        raise HTTPException(status_code=422, detail="Acknowledgement status is invalid.")
    with _connect() as db:
        current = db.execute("SELECT control_version,last_acknowledged_version FROM cl_org_apps WHERE app_id='context-lab' AND tenant_id='demo'").fetchone()
        if not current or version > int(current["control_version"]):
            raise HTTPException(status_code=409, detail="Unknown organization control version.")
        db.execute(
            "UPDATE cl_org_apps SET last_acknowledged_version=?,last_acknowledged_at=?,last_control_error=? WHERE app_id='context-lab' AND tenant_id='demo'",
            (version if status == "applied" else int(current["last_acknowledged_version"]), time.time(), None if status == "applied" else (message or "Host could not apply control.")),
        )
    return {"accepted": True, "status": status, "control_version": version}


def _context(request: Request):
    # Shared with the framework integration adapter; forwarded headers are
    # ignored until a deployment configures a trusted proxy chain.
    context = observe_request(request)
    return {
        **context,
        "method": request.method,
        "endpoint": request.url.path,
    }


def _context_evidence(context):
    configured = set(DEFAULT_POLICY["weights"])
    return [item for item in evidence_from_context(context) if item["name"] in configured]


def _policy_config(tenant_id="demo"):
    with _connect() as db:
        row = db.execute(
            "SELECT allow_below,step_up_below,weights,updated_at,route_rules FROM cl_tenant_policies WHERE tenant_id=?",
            (tenant_id,),
        ).fetchone()
        if not row:
            # Preserve policy values saved by older single-row releases for
            # the demo tenant. Other organizations start from documented defaults.
            legacy = db.execute(
                "SELECT allow_below,step_up_below,weights,updated_at,route_rules FROM cl_policy WHERE policy_id=1"
            ).fetchone() if tenant_id == "demo" else None
            source = legacy or DEFAULT_POLICY
            allow_below = float(source["allow_below"])
            step_up_below = float(source["step_up_below"])
            weights = source["weights"] if isinstance(source["weights"], dict) else json.loads(source["weights"])
            route_rules = source.get("route_rules", []) if isinstance(source, dict) else json.loads(source["route_rules"] or "[]")
            updated_at = float(source.get("updated_at", time.time())) if isinstance(source, dict) else float(source["updated_at"])
            db.execute(
                "INSERT INTO cl_tenant_policies(tenant_id,allow_below,step_up_below,weights,updated_at,route_rules) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id) DO NOTHING",
                (tenant_id, allow_below, step_up_below, json.dumps(weights, separators=(",", ":")), updated_at,
                 json.dumps(route_rules, separators=(",", ":"))),
            )
            row = db.execute(
                "SELECT allow_below,step_up_below,weights,updated_at,route_rules FROM cl_tenant_policies WHERE tenant_id=?",
                (tenant_id,),
            ).fetchone()
    config = {
        "allow_below": float(row["allow_below"]),
        "step_up_below": float(row["step_up_below"]),
        "weights": json.loads(row["weights"]),
        "route_rules": json.loads(row["route_rules"]),
        "updated_at": float(row["updated_at"]),
}
    with _connect() as db:
        override = db.execute(
            "SELECT allow_below,step_up_below,weights,applied_at,expires_at FROM cl_agent_policy_overrides WHERE tenant_id=? AND expires_at>? ORDER BY applied_at DESC LIMIT 1",
            (tenant_id, time.time()),
        ).fetchone()
    if override:
        config.update({
            "allow_below": float(override["allow_below"]),
            "step_up_below": float(override["step_up_below"]),
            "weights": json.loads(override["weights"]),
            "updated_at": float(override["applied_at"]),
            "agent_override_expires_at": float(override["expires_at"]),
        })
    return config


def _notification_smtp_configured():
    return all(os.environ.get(name, "").strip() for name in (
        "CONTEXTLATCH_ALERT_SMTP_HOST", "CONTEXTLATCH_ALERT_SMTP_USER",
        "CONTEXTLATCH_ALERT_SMTP_PASSWORD", "CONTEXTLATCH_ALERT_FROM",
    ))


def _organization_alert_recipient(tenant_id):
    """Return the active organization owner's real address, never a demo placeholder."""
    organization = identity_service.get_organization(tenant_id)
    if not organization:
        return None
    for membership in identity_service.list_memberships(organization.id):
        user = membership.user
        address = str(getattr(user, "email", "") or "").strip()
        if membership.role != Role.OWNER.value or not user or not user.is_active:
            continue
        normalized = address.lower()
        if ("@" not in normalized or normalized.endswith((".local", "@example.com", "@example.org", "@example.net"))):
            continue
        return address
    return None


def _incident_advice(decision, detail):
    trigger = str(detail.get("trigger") or "")
    has_live_ml = detail.get("ml_status") in {"ready", "learning"} and detail.get("ml_anomalous") is True
    has_dataset_ml = detail.get("dataset_model_status") == "scored"
    if decision == "HOLD" or "IAM-UEBA" in trigger:
        return (
            "Review the linked session evidence and confirm the sensitive action remains held. "
            "If the activity is expected, require a fresh authenticator check; otherwise revoke the affected session."
        ), "IAM-UEBA trained reference + event correlation"
    if decision == "REVOKE":
        return (
            "Review the correlated context changes and audit trail. Confirm the account owner recognizes the activity, "
            "then revoke other active sessions if compromise is suspected."
        ), "Policy decision + advisory ML + event correlation" if (has_live_ml or has_dataset_ml) else "ContextLatch policy decision + event correlation"
    if has_live_ml:
        return (
            "The live anomaly detector flagged this request as unusual, but its output is advisory. Keep the "
            "policy restriction in place and have an analyst review the correlated evidence before restoring access."
        ), "Policy restriction + live anomaly model + event correlation"
    return (
        "Review the changed context and related requests. Keep the session restricted until the account owner "
        "completes verification or an analyst confirms the activity."
    ), "Policy restriction + event correlation"


def _create_incident(event_id, sid_hash, event_type, decision, score, detail, tenant_id,
                     account_override=None, evidence_ref=None):
    """Persist an explainable, tenant-scoped incident derived from an actual enforcement event."""
    if decision not in {"REVOKE", "RESTRICT", "HOLD"}:
        return
    tenant_id = str(tenant_id or "demo")
    now = time.time()
    with _connect() as db:
        session = db.execute(
            "SELECT account FROM cl_sessions WHERE sid_hash=? AND tenant_id=?",
            (sid_hash, tenant_id),
        ).fetchone() if sid_hash else None
        if sid_hash and not session:
            return
        account = str(account_override or (session["account"] if session else "Unknown account"))
        correlated = db.execute(
            "SELECT event_id,event_type,decision,score,detail FROM cl_events "
            "WHERE sid_hash=? AND tenant_id=? AND created_at>=? ORDER BY event_id DESC LIMIT 20",
            (sid_hash, tenant_id, now - 900),
        ).fetchall() if sid_hash else []
        evidence_ids = sorted({int(item["event_id"]) for item in correlated} | {int(event_id)}) if sid_hash else [evidence_ref or int(event_id)]
        signal_names = set()
        for item in correlated:
            try:
                item_detail = json.loads(item["detail"] or "{}")
            except (TypeError, ValueError):
                item_detail = {}
            for signal in item_detail.get("changes", []) if isinstance(item_detail, dict) else []:
                if isinstance(signal, str) and len(signal) <= 64:
                    signal_names.add(signal)
            for signal in item_detail.get("reason_codes", []) if isinstance(item_detail, dict) else []:
                if isinstance(signal, str) and len(signal) <= 64:
                    signal_names.add(signal)
        if isinstance(detail, dict):
            for signal in detail.get("changes", []):
                if isinstance(signal, str) and len(signal) <= 64:
                    signal_names.add(signal)
        severity = "critical" if decision == "REVOKE" else "high"
        title = {
            "REVOKE": "Session revoked after a security decision",
            "RESTRICT": "Session activity restricted by policy",
            "HOLD": "Sensitive action held for additional verification",
        }[decision]
        summary = (
            f"ContextLatch recorded {event_type} with decision {decision}. "
            f"{len(evidence_ids)} related audit events from this session are attached for review."
        )
        recommendation, triage_source = _incident_advice(decision, detail or {})
        ml_evidence = {
            "live_model_status": detail.get("ml_status"),
            "live_model_flagged_anomalous": detail.get("ml_anomalous"),
            "live_model_percentile": detail.get("ml_percentile"),
            "dataset_model_status": detail.get("dataset_model_status"),
            "dataset_model_score": detail.get("dataset_model_score"),
            "dataset_reference_threshold_exceeded": detail.get("dataset_reference_threshold_exceeded"),
            "interpretation": "Model outputs are advisory/reference signals, not probabilities of attack.",
        }
        has_ml_observation = any(value is not None for key, value in ml_evidence.items() if key != "interpretation")
        if has_ml_observation:
            triage_source = "Policy + advisory ML + event correlation" if decision != "HOLD" else triage_source
            if ml_evidence["live_model_flagged_anomalous"] is True:
                summary += " The live session anomaly model also flagged this request; that signal is advisory and is not an attack probability."
            elif ml_evidence["dataset_reference_threshold_exceeded"] is True:
                summary += " The trained IAM-UEBA reference threshold was exceeded; this is a dataset-mismatch signal, not an attack probability."
        existing = db.execute(
            "SELECT incident_id,evidence_event_ids,signal_names,ml_evidence,severity FROM cl_incidents "
            "WHERE tenant_id=? AND account=? AND status='open' AND created_at>=? "
            "ORDER BY created_at DESC LIMIT 1",
            (tenant_id, account, now - 900),
        ).fetchone()
        if existing:
            all_evidence = sorted(set(json.loads(existing["evidence_event_ids"])) | set(evidence_ids))
            all_signals = sorted(set(json.loads(existing["signal_names"])) | signal_names)
            db.execute(
                "UPDATE cl_incidents SET severity=?,title=?,summary=?,recommendation=?,triage_source=?,"
                "evidence_event_ids=?,signal_names=?,ml_evidence=?,model_score=COALESCE(?,model_score),updated_at=? WHERE incident_id=?",
                ("critical" if severity == "critical" else existing["severity"], title, summary,
                 recommendation, triage_source, json.dumps(all_evidence), json.dumps(all_signals), json.dumps(ml_evidence),
                 score if decision == "HOLD" else None, now, existing["incident_id"]),
            )
            return
        incident_id = uuid.uuid4().hex
        recipient = _organization_alert_recipient(tenant_id)
        notification_status = "queued" if recipient and _notification_smtp_configured() else (
            "awaiting_configuration" if recipient else "no_recipient")
        db.execute(
            "INSERT INTO cl_incidents(incident_id,tenant_id,account,severity,status,title,summary,recommendation,"
            "triage_source,source_event_id,evidence_event_ids,signal_names,ml_evidence,model_score,created_at,updated_at) "
            "VALUES(?,?,?,?,'open',?,?,?,?,?,?,?,?,?,?,?)",
            (incident_id, tenant_id, account, severity, title, summary, recommendation, triage_source,
             int(event_id), json.dumps(evidence_ids), json.dumps(sorted(signal_names)), json.dumps(ml_evidence),
             score if decision == "HOLD" else None, now, now),
        )
        db.execute(
            "INSERT INTO cl_incident_notifications(notification_id,incident_id,tenant_id,recipient,status,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, incident_id, tenant_id, recipient, notification_status, now, now),
        )


def _send_incident_notification(notification_id):
    if not _notification_smtp_configured():
        return
    with _connect() as db:
        if DATABASE_ENGINE != "postgresql":
            db.execute("BEGIN IMMEDIATE")
        notice = db.execute(
            "SELECT n.*,i.account,i.severity,i.title,i.summary,i.recommendation,i.evidence_event_ids,i.created_at "
            "FROM cl_incident_notifications n JOIN cl_incidents i ON i.incident_id=n.incident_id "
            "WHERE n.notification_id=? AND n.status IN ('queued','failed')",
            (notification_id,),
        ).fetchone()
        if not notice or not notice["recipient"]:
            return
        claimed = db.execute(
            "UPDATE cl_incident_notifications SET status='sending',updated_at=? "
            "WHERE notification_id=? AND status IN ('queued','failed')",
            (time.time(), notification_id),
        )
        if claimed.rowcount != 1:
            return
    host = os.environ["CONTEXTLATCH_ALERT_SMTP_HOST"].strip()
    port = int(os.environ.get("CONTEXTLATCH_ALERT_SMTP_PORT", "587"))
    username = os.environ["CONTEXTLATCH_ALERT_SMTP_USER"].strip()
    password = os.environ["CONTEXTLATCH_ALERT_SMTP_PASSWORD"]
    sender = os.environ["CONTEXTLATCH_ALERT_FROM"].strip()
    message = EmailMessage()
    message["Subject"] = f"[{notice['severity'].upper()}] ContextLatch security incident"
    message["From"] = sender
    message["To"] = notice["recipient"]
    message.set_content(
        "ContextLatch recorded a security incident.\n\n"
        f"Severity: {notice['severity']}\n"
        f"Account: {notice['account']}\n"
        f"Incident: {notice['title']}\n"
        f"Observed: {datetime.fromtimestamp(float(notice['created_at']), timezone.utc).isoformat()}\n"
        f"Evidence event IDs: {notice['evidence_event_ids']}\n\n"
        f"Summary: {notice['summary']}\n\n"
        f"Suggested review: {notice['recommendation']}\n\n"
        "This message contains no session cookie, raw IP address, authenticator code, or browser fingerprint. "
        "Review the incident in the authenticated ContextLatch console."
    )
    try:
        timeout = float(os.environ.get("CONTEXTLATCH_ALERT_SMTP_TIMEOUT", "10"))
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context()) as client:
                client.login(username, password)
                client.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as client:
                client.ehlo()
                client.starttls(context=ssl.create_default_context())
                client.ehlo()
                client.login(username, password)
                client.send_message(message)
    except (smtplib.SMTPException, OSError, ssl.SSLError, ValueError) as error:
        with _connect() as db:
            db.execute(
                "UPDATE cl_incident_notifications SET status='failed',attempts=attempts+1,last_error=?,updated_at=? WHERE notification_id=?",
                (type(error).__name__, time.time(), notification_id),
            )
        logger.warning("Incident notification delivery failed (%s).", type(error).__name__)
        return
    with _connect() as db:
        db.execute(
            "UPDATE cl_incident_notifications SET status='sent',attempts=attempts+1,last_error=NULL,updated_at=?,sent_at=? WHERE notification_id=?",
            (time.time(), time.time(), notification_id),
        )


async def _incident_notification_loop():
    while True:
        try:
            if _notification_smtp_configured():
                now = time.time()
                with _connect() as db:
                    db.execute(
                        "UPDATE cl_incident_notifications SET status='queued',updated_at=? "
                        "WHERE status='sending' AND updated_at<?",
                        (now, now - 120),
                    )
                    db.execute(
                        "UPDATE cl_incident_notifications SET status='queued',updated_at=? "
                        "WHERE status='awaiting_configuration' AND recipient IS NOT NULL",
                        (now,),
                    )
                    candidates = db.execute(
                        "SELECT notification_id,status,attempts,updated_at FROM cl_incident_notifications "
                        "WHERE status IN ('queued','failed') AND attempts<5 ORDER BY created_at LIMIT 20"
                    ).fetchall()
                for item in candidates:
                    retry_after = min(300, 15 * (2 ** int(item["attempts"])))
                    if now - float(item["updated_at"]) < retry_after and int(item["attempts"]) > 0:
                        continue
                    await asyncio.to_thread(_send_incident_notification, item["notification_id"])
        except Exception:
            logger.exception("Incident notification worker failed.")
        await asyncio.sleep(5)


def _event(sid_hash, event_type, decision=None, score=None, detail=None, tenant_id=None):
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if DATABASE_ENGINE == "postgresql":
            # Serialize event-chain head updates across application replicas.
            db.execute("LOCK TABLE cl_events IN EXCLUSIVE MODE")
        state = db.execute("SELECT anchor_hash FROM cl_event_chain_state WHERE state_id=1").fetchone()
        latest = db.execute("SELECT event_hash FROM cl_events ORDER BY event_id DESC LIMIT 1").fetchone()
        previous = latest["event_hash"] if latest else (state["anchor_hash"] if state else _EVENT_CHAIN_GENESIS)
        cursor = db.execute(
            "INSERT INTO cl_events(sid_hash,created_at,event_type,decision,score,detail,previous_hash,event_hash,tenant_id) VALUES(?,?,?,?,?,?,?,?,?)",
            (sid_hash, time.time(), event_type, decision, score,
             json.dumps(detail or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False), previous, None, tenant_id),
        )
        event = db.execute("SELECT * FROM cl_events WHERE event_id=?", (cursor.lastrowid,)).fetchone()
        digest = _event_digest(event, previous)
        db.execute("UPDATE cl_events SET event_hash=? WHERE event_id=?", (digest, cursor.lastrowid))
        db.execute("UPDATE cl_event_chain_state SET head_hash=?,head_event_id=?,updated_at=? WHERE state_id=1",
                   (digest, cursor.lastrowid, time.time()))
        expired = db.execute("SELECT event_id,event_hash FROM cl_events ORDER BY event_id LIMIT -1 OFFSET 50000").fetchall()
        if expired:
            final_expired = expired[-1]
            db.execute(
                "UPDATE cl_event_chain_state SET anchor_hash=?,anchor_event_id=?,updated_at=? WHERE state_id=1",
                (final_expired["event_hash"], final_expired["event_id"], time.time()),
            )
            db.executemany("DELETE FROM cl_events WHERE event_id=?", [(item["event_id"],) for item in expired])
    if decision in {"REVOKE", "RESTRICT", "HOLD"} and cursor.lastrowid is not None:
        try:
            _create_incident(cursor.lastrowid, sid_hash, event_type, decision, score, detail or {}, tenant_id)
        except Exception:
            # Incident triage and SMTP must never delay or undo an enforcement decision.
            logger.exception("Could not persist incident derived from event %s.", cursor.lastrowid)


def _agent_account_ref(tenant_id, account):
    raw = "agent-account:" + str(tenant_id) + "\0" + str(account)
    return hmac.new(SECRET_KEY.encode(), raw.encode(), hashlib.sha256).hexdigest()[:32]


def _agent_resolve(ref):
    with _connect() as db:
        rows = db.execute("SELECT DISTINCT account,tenant_id FROM cl_sessions").fetchall()
    for row in rows:
        if hmac.compare_digest(_agent_account_ref(row["tenant_id"], row["account"]), str(ref)):
            if str(row["account"]).lower() in {"admin", "root", "owner"}:
                raise PermissionError("Protected account is excluded from automated actions.")
            return str(row["tenant_id"]), str(row["account"])
    raise ValueError("Unknown account reference.")


def _agent_issue_ticket(action_id, tenant, user):
    with _connect() as db:
        db.execute("INSERT INTO cl_agent_approval_tickets(action_id,tenant_id,account,approved_at,expires_at) VALUES(?,?,?,?,?) ON CONFLICT(action_id) DO NOTHING",
                   (action_id, tenant, user, time.time(), time.time() + 120))


def _agent_revoke(account, parameters, ttl_seconds, action_id, mode="dry_run"):
    tenant, user = _agent_resolve(account)
    if _agent_boundary:
        _agent_issue_ticket(action_id, tenant, user)
        result = _agent_boundary.revoke_other_sessions(action_id, tenant, user)
        return {**result, "irreversible": True}
    with _connect() as db:
        rows = db.execute("SELECT sid_hash FROM cl_sessions WHERE tenant_id=? AND account=? AND revoked=0", (tenant, user)).fetchall()
        if len(rows) > 3:
            raise PermissionError("Revocation blast radius exceeds the three-session action limit; require operator review.")
        db.execute("UPDATE cl_sessions SET revoked=1 WHERE tenant_id=? AND account=? AND revoked=0", (tenant, user))
    for row in rows:
        _event(row["sid_hash"], "Guarded agent revoked account sessions", "REVOKE", 1.0,
               {"agent_action_id": action_id}, tenant)
    return {"revoked_count": len(rows), "irreversible": True}


def _agent_reauth(account, parameters, ttl_seconds, action_id, mode="dry_run"):
    tenant, user = _agent_resolve(account)
    if _agent_boundary:
        if mode == AgentMode.SUPERVISED.value:
            _agent_issue_ticket(action_id, tenant, user)
        result = _agent_boundary.require_reauth(tenant, user, action_id, mode)
        return result
    with _connect() as db:
        rows = db.execute("SELECT sid_hash,step_up_pending FROM cl_sessions WHERE tenant_id=? AND account=? AND revoked=0", (tenant, user)).fetchall()
        if len(rows) > 3:
            raise PermissionError("Reauthentication blast radius exceeds the three-session action limit.")
        db.execute("UPDATE cl_sessions SET step_up_pending=1,agent_reauth_action_id=? WHERE tenant_id=? AND account=? AND revoked=0", (action_id, tenant, user))
    for row in rows:
        _event(row["sid_hash"], "Guarded agent required reauthentication", "STEP_UP", None,
               {"agent_action_id": action_id, "ttl_seconds": ttl_seconds}, tenant)
    return {"prior_step_up": [{"sid_hash": row["sid_hash"], "value": int(row["step_up_pending"])} for row in rows]}


def _agent_temporary_policy(account, parameters, ttl_seconds, action_id, mode="dry_run"):
    tenant, user = _agent_resolve(account)
    current = _policy_config(tenant)
    candidate = {"allow_below": parameters.get("allow_below"),
                 "step_up_below": parameters.get("step_up_below"),
                 "weights": parameters.get("weights", current["weights"])}
    allowed, why = validate_temporary_policy(dict(candidate, ttl_seconds=ttl_seconds), current)
    if not allowed:
        raise ValueError(why)
    with _connect() as db:
        rows = db.execute("SELECT e.detail FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id WHERE s.tenant_id=? AND s.account=? AND e.event_type='Request evaluated' ORDER BY e.event_id DESC LIMIT 500", (tenant, user)).fetchall()
    samples = [sample for row in rows for sample in [json.loads(row["detail"] or "{}").get("replay_sample")] if isinstance(sample, dict)]
    report = replay_policy(samples, candidate, current)
    if not report["auto_apply_eligible"]:
        raise ValueError("Policy replay is incomplete or regressive. The proposal was not applied.")
    now = time.time()
    if _agent_boundary:
        _agent_issue_ticket(action_id, tenant, user)
        _agent_boundary.apply_temporary_policy(action_id, tenant, candidate["allow_below"],
            candidate["step_up_below"], candidate["weights"], current, now + ttl_seconds, user)
    else:
        with _connect() as db:
            db.execute("INSERT INTO cl_agent_policy_overrides(action_id,tenant_id,allow_below,step_up_below,weights,previous_policy,applied_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                       (action_id, tenant, candidate["allow_below"], candidate["step_up_below"], json.dumps(candidate["weights"], separators=(",", ":")), json.dumps(current, separators=(",", ":")), now, now + ttl_seconds))
    return {"expires_at": now + ttl_seconds}


def _agent_notify(account, parameters, ttl_seconds, action_id):
    _agent_resolve(account)
    if parameters.get("channel") != "audit":
        raise ValueError("Only the local audit notification channel is configured.")
    return {"channel": "agent_append_only_audit", "summary": str(parameters.get("summary", ""))[:500]}


def _agent_expire_temporary_policies(now):
    """Expire policy TTLs and roll back material regressions from observed decisions."""
    rolled_back = []
    with _connect() as db:
        overrides = db.execute(
            "SELECT action_id,tenant_id,applied_at,previous_policy FROM cl_agent_policy_overrides WHERE expires_at>?",
            (now,),
        ).fetchall()
        for item in overrides:
            applied_at = float(item["applied_at"])
            before_rows = db.execute(
                "SELECT e.decision FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id "
                "WHERE s.tenant_id=? AND e.event_type='Request evaluated' AND e.created_at>=? AND e.created_at<? "
                "ORDER BY e.event_id DESC LIMIT 500",
                (item["tenant_id"], applied_at - 3600, applied_at),
            ).fetchall()
            after_rows = db.execute(
                "SELECT e.decision FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id "
                "WHERE s.tenant_id=? AND e.event_type='Request evaluated' AND e.created_at>=? AND e.created_at<=? "
                "ORDER BY e.event_id DESC LIMIT 500",
                (item["tenant_id"], applied_at, now),
            ).fetchall()
            if len(before_rows) < 20 or len(after_rows) < 20:
                continue

            def rates(rows):
                decisions = [str(row["decision"] or "").upper() for row in rows]
                total = len(decisions)
                return {"step_up_rate": sum(value == "STEP_UP" for value in decisions) / total,
                        "restrict_rate": sum(value in {"RESTRICT", "REVOKE"} for value in decisions) / total}

            if RollbackMonitor(json.loads(item["previous_policy"])).should_rollback(rates(before_rows), rates(after_rows)):
                db.execute("UPDATE cl_agent_policy_overrides SET expires_at=? WHERE action_id=? AND expires_at>?",
                           (now, item["action_id"], now))
                rolled_back.append({"action_id": item["action_id"], "reason": "observed_decision_rate_regression"})
    return rolled_back


def _agent_undo(action_id, action, undo_data):
    if action.get("type") == "require_reauth":
        tenant, user = _agent_resolve(action["account"])
        if _agent_boundary:
            _agent_boundary.undo_reauth(tenant, user, action_id, undo_data.get("prior_step_up", []))
            return
        with _connect() as db:
            for item in undo_data.get("prior_step_up", []):
                db.execute("UPDATE cl_sessions SET step_up_pending=?,agent_reauth_action_id=NULL WHERE sid_hash=? AND agent_reauth_action_id=? AND revoked=0", (int(item["value"]), item["sid_hash"], action_id))
        return
    if action.get("type") == "apply_temporary_policy":
        if _agent_boundary:
            _agent_boundary.expire_policy(action_id, time.time())
            return
        with _connect() as db:
            db.execute("UPDATE cl_agent_policy_overrides SET expires_at=? WHERE action_id=?", (time.time(), action_id))
        return
    raise ValueError("This action has no safe automatic undo.")


_agent_boundary = None


def _create_agent_runtime():
    global _agent_boundary
    mode_name = os.environ.get("CONTEXTLATCH_AGENT_MODE", "dry_run").lower()
    mode = AgentMode(mode_name) if mode_name in {item.value for item in AgentMode} else AgentMode.DRY_RUN
    if AGENT_DATABASE_URL:
        if DATABASE_ENGINE != "postgresql":
            raise RuntimeError("CONTEXTLATCH_AGENT_DATABASE_URL requires the application database to be PostgreSQL.")
        candidate = AgentPostgresBoundary(AGENT_DATABASE_URL)
        try:
            candidate.verify()
            _agent_boundary = candidate
        except Exception:
            logger.exception("Separate PostgreSQL agent role verification failed; agent actions are disabled.")
    if mode != AgentMode.DRY_RUN and _agent_boundary is None:
        logger.warning("Guarded agent requested an action mode without its separate PostgreSQL role; forcing dry_run.")
        mode = AgentMode.DRY_RUN
    provider = DeterministicMockProvider()
    if os.environ.get("CONTEXTLATCH_AGENT_PROVIDER", "mock").lower() == "openai-compatible":
        try:
            provider = OpenAICompatibleProvider()
        except ValueError:
            logger.warning("Agent provider settings are incomplete; using deterministic mock provider.")
    store = ActionAuditStore(INSTANCE / "contextlatch-agent.sqlite3",
                             audit_sink=_agent_boundary.append_audit if _agent_boundary else None)
    handlers = {"revoke_other_sessions": _agent_revoke, "require_reauth": _agent_reauth,
                "apply_temporary_policy": _agent_temporary_policy, "notify": _agent_notify,
                "undo_action": _agent_undo,
                "expire_temporary_policies": _agent_expire_temporary_policies}
    return AgentRuntime(store, provider, handlers, mode=mode), store


_agent_runtime, _agent_store = _create_agent_runtime()


def _agent_poll_once(tenant_filter=None):
    cutoff = time.time() - 300
    if _agent_boundary:
        rows = _agent_boundary.recent_events(cutoff, tenant_filter)
    else:
        with _connect() as db:
            if tenant_filter:
                rows = db.execute("SELECT s.account,s.tenant_id,e.event_id,e.created_at,e.event_type,e.decision,e.detail FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id WHERE e.created_at>=? AND e.decision IN ('STEP_UP','RESTRICT','REVOKE') AND s.tenant_id=? ORDER BY e.event_id", (cutoff, tenant_filter)).fetchall()
            else:
                rows = db.execute("SELECT s.account,s.tenant_id,e.event_id,e.created_at,e.event_type,e.decision,e.detail FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash AND s.tenant_id=e.tenant_id WHERE e.created_at>=? AND e.decision IN ('STEP_UP','RESTRICT','REVOKE') ORDER BY e.event_id", (cutoff,)).fetchall()
    protected = {x.strip().lower() for x in os.environ.get("CONTEXTLATCH_AGENT_PROTECTED_ACCOUNTS", "admin,root,owner").split(",") if x.strip()}
    grouped = {}
    for row in rows:
        user = str(row["account"])
        if user.lower() in protected:
            continue
        target = _agent_account_ref(row["tenant_id"], user)
        detail = row["detail"] or "{}"
        if isinstance(detail, str):
            try:
                detail = json.loads(detail)
            except (TypeError, ValueError):
                detail = {}
        grouped.setdefault(target, []).append({"event_id": int(row["event_id"]), "created_at": float(row["created_at"]),
            "event_type": row["event_type"], "decision": row["decision"],
            "age_seconds": max(0, int(time.time() - float(row["created_at"]))), "detail": detail})
    output = []
    for target, events in grouped.items():
        output.extend(_agent_runtime.inspect_burst(events, target=target))
    _agent_runtime.expire()
    return output


async def _agent_monitor_loop():
    while True:
        try:
            if os.environ.get("CONTEXTLATCH_AGENT_MONITOR", "0").lower() in {"1", "true", "yes"}:
                _agent_poll_once()
            else:
                _agent_runtime.expire()
        except Exception:
            logger.exception("Out-of-band incident monitor failed")
        await asyncio.sleep(15)


_agent_monitor_task = None
_incident_notification_task = None


@app.on_event("startup")
async def start_agent_monitor():
    global _agent_monitor_task, _incident_notification_task
    _incident_notification_task = asyncio.create_task(_incident_notification_loop())
    monitor_enabled = os.environ.get("CONTEXTLATCH_AGENT_MONITOR", "0").lower() in {"1", "true", "yes"}
    if monitor_enabled or _agent_runtime.mode != AgentMode.DRY_RUN:
        _agent_monitor_task = asyncio.create_task(_agent_monitor_loop())


@app.on_event("shutdown")
async def stop_agent_monitor():
    global _agent_monitor_task, _incident_notification_task
    for task in (_agent_monitor_task, _incident_notification_task):
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    _agent_monitor_task = None
    _incident_notification_task = None


def _require_session(request: Request):
    if not request.session.get("account") or not request.session.get("sid"):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    if time.time() - request.session.get("last_seen", 0) > IDLE_TIMEOUT:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session expired after inactivity.")
    if time.time() - request.session.get("created_at", 0) > ABSOLUTE_TIMEOUT:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session reached its maximum lifetime.")
    sid_hash = _sid_hash(request.session["sid"])
    tenant_id = request.session.get("tenant_id", "demo")
    with _connect() as db:
        row = db.execute("SELECT * FROM cl_sessions WHERE sid_hash=? AND tenant_id=?", (sid_hash, tenant_id)).fetchone()
    if not row or row["revoked"]:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session is no longer active.")
    user = identity_service.get_user_by_id(request.session.get("org_id", 0), request.session.get("user_id", 0))
    if not user or not user.is_active or (user.session_revoked_at and float(user.session_revoked_at) >= float(row["created_at"])):
        with _connect() as db:
            db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=? AND tenant_id=?", (sid_hash, tenant_id))
        request.session.clear()
        raise HTTPException(status_code=401, detail="Session was revoked by an organization administrator.")
    # Browser polling continuously re-evaluates context, but does not count as
    # human activity or keep an unattended session alive indefinitely.
    if request.url.path != "/api/session/check":
        now = time.time()
        request.session["last_seen"] = now
        with _connect() as db:
            updated = db.execute(
                "UPDATE cl_sessions SET last_seen=? WHERE sid_hash=? AND tenant_id=? AND revoked=0",
                (now, sid_hash, tenant_id),
            )
        if updated.rowcount != 1:
            request.session.clear()
            raise HTTPException(status_code=401, detail="Session is no longer active.")
    return row


def _decision(request, row):
    baseline = json.loads(row["baseline"])
    current = _context(request)
    current_evidence = _context_evidence(current)
    baseline_evidence = json.loads(row["baseline_evidence"]) if "baseline_evidence" in row.keys() else []
    configured_policy = _policy_config(row["tenant_id"] if "tenant_id" in row.keys() else "demo")
    value_policy = evaluate_drift(
        baseline, current, configured_policy["weights"],
        configured_policy["allow_below"], configured_policy["step_up_below"],
    )
    state = {"_contextlatch_tenant_id": row["tenant_id"] if "tenant_id" in row.keys() else "demo",
             "_contextlatch": {"baseline": baseline, "evidence": baseline_evidence,
                               "captured_at": row["created_at"]}}
    evidence_policy = _middleware_gate.evaluate_evidence(
        state, current, current_evidence, _middleware_action_sensitivity(request),
    )
    policy_decision = value_policy["decision"]
    decision, risk, score = evidence_policy["decision"], evidence_policy["risk"], evidence_policy["score"]
    changes, compared = evidence_policy["changes"], evidence_policy["signals"]
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    step_up_pending = bool(row["step_up_pending"]) if "step_up_pending" in row.keys() else False
    if decision == "STEP_UP" and not step_up_pending:
        with _connect() as db:
            db.execute(
                "UPDATE cl_sessions SET step_up_pending=1 WHERE sid_hash=? AND tenant_id=? AND revoked=0",
                (row["sid_hash"], tenant_id),
            )
        step_up_pending = True
    elif step_up_pending and decision != "REVOKE":
        # A challenge is a server-side session state. Reverting the browser or
        # network context cannot silently clear it; only successful TOTP does.
        decision = "STEP_UP"
        risk = "MEDIUM"
        evidence_policy = dict(evidence_policy)
        evidence_policy["decision"] = "STEP_UP"
        evidence_policy["reason_codes"] = list(evidence_policy.get("reason_codes", [])) + ["step_up_pending"]
    profile_key = _model_account_key(row["account"])
    try:
        vector = _model_vector(request, current, baseline)
        ml = _anomaly.assess(profile_key, vector)
    except Exception:
        logger.exception("Live anomaly model assessment failed; deterministic policy remains active")
        ml = {
            "status": "unavailable",
            "model": MODEL_NAME,
            "version": MODEL_VERSION,
            "sample_count": 0,
            "minimum_samples": LIVE_MODEL_MINIMUM_SAMPLES,
            "training_count": None,
            "calibration_count": None,
            "percentile": None,
            "detector_percentiles": None,
            "anomalous": False,
            "source": "Live model assessment failed; see the server log. Deterministic policy remains active.",
        }
    # The detector currently has no labeled browser-session evaluation. Keep
    # its output advisory-only; only the evidence-aware deterministic policy
    # can affect authorization until a suitable holdout supports enforcement.
    ml["advisory_only"] = True
    dataset_ml = _score_dataset_model(current, row)
    if decision == "ALLOW" and ml.get("status") in {"learning", "ready"}:
        try:
            _anomaly.record(
                profile_key,
                vector,
                "accepted_policy_allow",
            )
            ml["sample_count"] = _anomaly.profile_status(profile_key)["observations"]
            ml["observation_status"] = "recorded_or_already_present"
        except Exception:
            logger.exception("Could not store an accepted live model observation")
            ml["observation_status"] = "unavailable; see the server log"
    ml["policy_decision"] = policy_decision
    result = {
        "decision": decision, "policy_decision": policy_decision,
        "evidence_policy_decision": evidence_policy["decision"],
        "evidence_policy_version": EVIDENCE_VERSION,
        "reason_codes": evidence_policy["reason_codes"],
        "sensitivity": evidence_policy["sensitivity"],
        "evidence": evidence_policy["evidence"],
        "risk": risk, "score": score,
        "changes": changes, "signals": compared, "current": current,
        "baseline_captured_at": row["created_at"], "step_up_pending": step_up_pending,
        "ml": ml, "dataset_model": dataset_ml,
    }
    def replay_context(context):
        safe = {key: context.get(key) for key in DEFAULT_POLICY["weights"]}
        if safe.get("ip"):
            safe["ip"] = hmac.new(SECRET_KEY.encode(), (tenant_id + "\0" + str(safe["ip"])).encode(), hashlib.sha256).hexdigest()
        return safe
    _event(
        row["sid_hash"],
        "Request evaluated",
        decision,
        score,
        {
            "changes": changes,
            "policy_decision": policy_decision,
            "ml_status": ml.get("status"),
            "ml_anomalous": bool(ml.get("anomalous")),
            "ml_percentile": ml.get("percentile"),
            "dataset_model_status": dataset_ml.get("status"),
            "dataset_model_score": dataset_ml.get("score"),
            "dataset_reference_threshold_exceeded": dataset_ml.get("reference_threshold_exceeded"),
            "evidence_policy_decision": evidence_policy["decision"],
            "policy_version": EVIDENCE_VERSION,
            "reason_codes": evidence_policy["reason_codes"],
            "sensitivity": evidence_policy["sensitivity"],
            "evidence": evidence_policy["evidence"],
            "step_up_pending": step_up_pending,
            "replay_sample": {
                "baseline": replay_context(baseline), "current": replay_context(current),
                "evidence": evidence_policy["evidence"], "baseline_evidence": baseline_evidence,
                "sensitivity": evidence_policy["sensitivity"], "expected_decision": decision,
            },
        },
        tenant_id,
    )
    if decision == "REVOKE":
        with _connect() as db:
            db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=? AND tenant_id=?", (row["sid_hash"], row["tenant_id"] if "tenant_id" in row.keys() else "demo"))
        request.session.clear()
    return result


def _verify_totp(account, code, purpose="login"):
    counter = _totp_counter(TOTP_SECRET, code)
    if counter is None:
        return False
    key = account + ":" + purpose
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if DATABASE_ENGINE == "postgresql":
            db.execute("LOCK TABLE cl_totp_counters IN EXCLUSIVE MODE")
        previous = db.execute("SELECT counter FROM cl_totp_counters WHERE account=?", (key,)).fetchone()
        if previous and counter <= previous["counter"]:
            return False
        db.execute("INSERT INTO cl_totp_counters(account,counter) VALUES(?,?) ON CONFLICT(account) DO UPDATE SET counter=excluded.counter", (key, counter))
    return True

def _record_failure(key):
    now = time.time()
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if DATABASE_ENGINE == "postgresql":
            db.execute("LOCK TABLE cl_failures IN EXCLUSIVE MODE")
        db.execute("DELETE FROM cl_failures WHERE started_at<=?", (now - 300,))
        row = db.execute("SELECT count,started_at FROM cl_failures WHERE key=?", (key,)).fetchone()
        if not row or now - row["started_at"] >= 300:
            db.execute("INSERT INTO cl_failures(key,count,started_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET count=excluded.count,started_at=excluded.started_at", (key, 1, now))
            return 1
        count = row["count"] + 1
        db.execute("UPDATE cl_failures SET count=? WHERE key=?", (count, key))
        return count


def _clear_failure(key):
    with _connect() as db:
        db.execute("DELETE FROM cl_failures WHERE key=?", (key,))


def _check_limited(key):
    with _connect() as db:
        row = db.execute("SELECT count,started_at FROM cl_failures WHERE key=?", (key,)).fetchone()
    if row and row["count"] >= 5 and time.time() - row["started_at"] < 300:
        raise HTTPException(status_code=429, detail="Too many authenticator attempts. Try again in five minutes.")


@app.get("/api/health")
def health():
    try:
        with _connect() as db:
            db.execute("SELECT 1").fetchone()
            db.execute("SELECT version FROM cl_schema_migrations ORDER BY version DESC LIMIT 1").fetchone()
    except DATABASE_ERRORS:
        logger.exception("Health check could not access the application database")
        raise HTTPException(status_code=503, detail="Application storage is unavailable.")
    return {"status": "ok", "checks": {"api": "ok", "database": "ok"}}


@app.get("/api/ready")
def ready():
    """Readiness probe for a reverse proxy or process supervisor.

    It exposes only component status, never file paths, secrets, or account data.
    """
    try:
        with _connect() as db:
            db.execute("SELECT 1").fetchone()
            db.execute("SELECT version FROM cl_schema_migrations ORDER BY version DESC LIMIT 1").fetchone()
    except DATABASE_ERRORS:
        logger.exception("Readiness check failed for application storage")
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "checks": {"database": "unavailable"}},
            headers={"Cache-Control": "no-store"},
        )
    return {"status": "ready", "checks": {"database": "ready"}}


@app.get("/api/operations/readiness")
def operations_readiness(request: Request):
    """Report observed local controls and explicit enterprise deployment gaps."""
    _require_evaluated_session(request)
    checks = []
    try:
        with _connect() as db:
            if DATABASE_ENGINE == "postgresql":
                db.execute("SELECT 1").fetchone()
                quick_check = "ok"
            else:
                quick_check = db.execute("PRAGMA quick_check").fetchone()[0]
            schema_version = db.execute("SELECT MAX(version) FROM cl_schema_migrations").fetchone()[0]
        database_ok = quick_check == "ok" and bool(schema_version)
    except DATABASE_ERRORS:
        logger.exception("Operations readiness could not inspect application storage")
        quick_check, schema_version, database_ok = "unavailable", None, False

    def add(area, name, status, observed, requirement):
        checks.append({"area": area, "name": name, "status": status,
                       "observed": observed, "requirement": requirement})

    demo_credentials = USERNAME == "admin" or PASSWORD == "admin123"
    explicit_identity_config = all(os.environ.get(key) for key in (
        "CONTEXTLATCH_USERNAME", "CONTEXTLATCH_PASSWORD", "CONTEXTLATCH_TOTP_SECRET",
    ))
    audit = _audit_chain_status()
    wheel_path = ROOT / "dist" / "contextlatch_session_middleware-0.4.0-py3-none-any.whl"

    add("Runtime", "Application mode", "attention" if not IS_PRODUCTION else "ready",
        "Local evaluation mode" if not IS_PRODUCTION else "Production mode enabled",
        "Use a deployment-specific production configuration for a real hosted service.")
    add("Transport", "HTTPS", "ready" if TLS_ENABLED else "blocked",
        "TLS configured" if TLS_ENABLED else "HTTP only; TLS is not configured",
        "Terminate HTTPS at a trusted reverse proxy or configure direct TLS before deployment.")
    add("Transport", "Allowed host names", "ready" if ALLOWED_HOSTS and all("*" not in host for host in ALLOWED_HOSTS) else "blocked",
        "Explicit host allowlist configured" if ALLOWED_HOSTS and all("*" not in host for host in ALLOWED_HOSTS) else "No production host allowlist configured",
        "Configure exact host names; never use a wildcard in a public deployment.")
    add("Identity", "Operator credentials", "blocked" if demo_credentials or not explicit_identity_config else "ready",
        "Demo defaults or local-only account configuration" if demo_credentials or not explicit_identity_config else "Explicit account configuration detected",
        "Replace demo defaults and move to managed identity, account enrollment, recovery, and role-based access.")
    add("Identity", "Account and tenant model", "blocked",
        "One configured operator account; no organization or role isolation",
        "Implement tenant isolation, user lifecycle, and least-privilege roles before serving multiple companies.")
    add("Storage", "Database health", "ready" if database_ok else "blocked",
        (("PostgreSQL schema reachable" if DATABASE_ENGINE == "postgresql" else "SQLite quick_check passed") if database_ok else "Database integrity or schema check failed"),
        "Keep a verified persistent database and add recovery procedures; run a restore drill before production use.")
    add("Storage", "Incident-agent database role", "ready" if _agent_boundary else "blocked",
        "Dedicated PostgreSQL login passed the no-direct-table-access check" if _agent_boundary else
        ("SQLite cannot provide database roles; incident agent is dry-run only" if DATABASE_ENGINE != "postgresql" else
         "Separate least-privilege agent role is not configured or did not pass verification"),
        "Provision CONTEXTLATCH_AGENT_DATABASE_URL with scripts/postgres_agent_role.sql before enabling incident-agent execution.")
    add("Storage", "Horizontal deployment", "attention" if database_ok and DATABASE_ENGINE == "postgresql" else "blocked",
        ("Shared PostgreSQL configured; session and revocation state use the shared database" if DATABASE_ENGINE == "postgresql" else "SQLite single-node storage") if database_ok else "Storage unavailable",
        "Validate connection pooling, migrations, failover, and concurrency under the target deployment." if DATABASE_ENGINE == "postgresql" else "Use shared transactional storage and distributed session/revocation state before running multiple replicas.")
    add("Audit", "Local event-chain verification", "ready" if audit["verified"] else "blocked",
        f"{audit['checked_events']} retained events checked" if audit["verified"] else "A mismatch was found in retained audit history",
        "This detects edits against the local stored chain head; add an external signing/anchoring service for independent evidence.")
    add("Audit", "Independent audit anchoring", "blocked",
        "No external signature or immutable audit sink is configured",
        "Integrate a separately permissioned append-only log or signing service and test its recovery path.")
    add("Model", "Web-session model validation", "attention",
        "IAM-UEBA proxy threshold can pause one sensitive write; web-session effectiveness is unvalidated",
        "Keep this experimental trigger limited to one-action MFA holds until a pre-registered, labeled web-session evaluation supports broader enforcement.")
    add("Operations", "Monitoring and alert delivery", "blocked",
        "No external telemetry or alert destination is configured",
        "Add monitored service metrics, structured security alerts, ownership, and incident response procedures.")
    add("Operations", "Backup recovery drill", "blocked",
        "Backup export exists; no restore-drill result is recorded",
        "Run and document a restore drill with protected keys and a defined recovery point objective.")
    add("Integration", "Framework adapter artifact", "ready" if wheel_path.is_file() else "attention",
        "Local wheel available; package is not published" if wheel_path.is_file() else "Source integration available; release wheel is missing",
        "Add release signing, compatibility CI, supported version policy, and a trusted distribution channel.")
    add("Assurance", "Independent security assessment", "blocked",
        "No independent review is recorded",
        "Complete a threat-model review, dependency review, and external security assessment before production use.")

    local_review_ready = database_ok and audit["verified"]
    blocked = sum(item["status"] == "blocked" for item in checks)
    attention = sum(item["status"] == "attention" for item in checks)
    return {
        "checked_at": time.time(),
        "product": "ContextLatch",
        "environment": "production" if IS_PRODUCTION else "local_evaluation",
        "review_status": "local_review_ready" if local_review_ready else "needs_attention",
        "production_status": "blocked" if blocked else "review_required",
        "summary": {"checks": len(checks), "ready": sum(item["status"] == "ready" for item in checks),
                    "attention": attention, "blocked": blocked},
        "storage_observation": {"engine": DATABASE_ENGINE.upper(), "schema_version": schema_version,
                                "integrity_check": quick_check},
        "audit_observation": {key: audit.get(key) for key in (
            "status", "verified", "checked_events", "first_event_id", "last_event_id", "checked_at"
        )},
        "checks": checks,
        "assessment_boundary": "This readiness report checks this running instance and known project capabilities. It is not a security certification, penetration test, or production approval.",
    }


@app.get("/api/demo-info")
def demo_info(request: Request):
    host = request.client.host if request.client else ""
    if IS_PRODUCTION or host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
        return {"username": USERNAME, "totp_seed_available": False}
    return {"username": USERNAME, "totp_seed": TOTP_SECRET, "totp_seed_available": True}


class SensorRegistration(BaseModel):
    fingerprint: str
    hmac: str
    data: dict


@app.post("/api/sensor/register")
def register_sensor(body: SensorRegistration, request: Request, response: Response):
    """Register client sensor and return session key for HMAC signing."""
    # In production, validate the HMAC against a server-side secret
    # For demo, we generate a session key and return it
    session_key = secrets.token_urlsafe(32)
    request.session["sensor_key"] = session_key
    response.headers["Cache-Control"] = "no-store"
    return {"session_key": session_key, "registered": True}


@app.post("/api/auth/password")
def password_login(body: Credentials, request: Request, response: Response):
    tenant_id = body.tenant_id.strip()
    key = "login:" + tenant_id + ":" + body.username.lower() + ":" + (request.client.host if request.client else "unknown")
    with _connect() as db:
        attempt = db.execute("SELECT count,started_at FROM cl_failures WHERE key=?", (key,)).fetchone()
    if attempt and attempt["count"] >= 5 and time.time() - attempt["started_at"] < 300:
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again in five minutes.")
    try:
        user = identity_service.authenticate(tenant_id, body.username, body.password)
        if not user:
            raise AuthenticationError("Invalid credentials")
    except AuthenticationError:
        _record_failure(key)
        raise HTTPException(
            status_code=401,
            detail="Organization ID, username, or password is incorrect.",
        )
    except RateLimitError:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Try again later.")
    _clear_failure(key)
    request.session.clear()
    request.session.update({"pending_account": user.username, "pending_tenant_id": tenant_id, "pending_user_id": user.id, "pending_org_id": user.organization_id, "csrf": secrets.token_urlsafe(32), "pending_created_at": time.time()})
    response.headers["Cache-Control"] = "no-store"
    if user.totp_enabled and user.totp_secret:
        return {"requires_totp": True, "csrf_token": request.session["csrf"]}
    secret = identity_service.enable_totp(user.organization_id, user.id)
    request.session["pending_totp_enrollment"] = True
    label = f"ContextLatch:{user.username}"
    issuer = "ContextLatch"
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    return {"requires_totp": True, "requires_totp_enrollment": True,
            "totp_secret": secret, "otpauth_uri": uri, "csrf_token": request.session["csrf"]}


def _complete_authenticated_login(request, response, account, tenant_id, user_id, org_id, method):
    """Create the same host session after either TOTP or passkey verification."""
    request.session.clear()
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    context = _context(request)
    evidence = _context_evidence(context)
    sid_hash = _sid_hash(sid)
    now = time.time()
    with _connect() as db:
        db.execute(
            "INSERT INTO cl_sessions(sid_hash,account,baseline,created_at,last_seen,verified_at,baseline_evidence,tenant_id) VALUES(?,?,?,?,?,?,?,?)",
            (sid_hash, account, json.dumps(context, separators=(",", ":")), now, now, now,
             json.dumps(evidence, separators=(",", ":")), tenant_id),
        )
    request.session.update({
        "sid": sid, "account": account, "tenant_id": tenant_id,
        "user_id": user_id, "org_id": org_id, "csrf": csrf,
        "created_at": now, "last_seen": now,
    })
    _record_model_observation(request, account, context, context, method)
    _event(
        sid_hash, "Baseline captured", decision="ALLOW", score=0.0,
        detail={"signals": list(context.keys()), "policy_version": EVIDENCE_VERSION,
                "evidence": evidence, "authentication_method": method},
        tenant_id=tenant_id,
    )
    response.headers["Cache-Control"] = "no-store"
    return {"authenticated": True, "csrf_token": csrf}


@app.post("/api/auth/verify")
def verify_login(body: CodeBody, request: Request, response: Response, x_csrf_token: str = Header(default="")):
    account = request.session.get("pending_account")
    expected = request.session.get("csrf", "")
    if not account or time.time() - request.session.get("pending_created_at", 0) > 300:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Password check expired. Start sign-in again.")
    if not expected or not hmac.compare_digest(expected, x_csrf_token):
        raise HTTPException(status_code=403, detail="Request verification expired. Start sign-in again.")
    _check_limited("totp:" + account)
    user_id = request.session.get("pending_user_id")
    org_id = request.session.get("pending_org_id")
    if not user_id or not org_id:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Password check expired. Start sign-in again.")
    try:
        enrolling = bool(request.session.get("pending_totp_enrollment"))
        verified = (identity_service.confirm_totp_enrollment(org_id, user_id, body.code)
                    if enrolling else identity_service.verify_totp(org_id, user_id, body.code, purpose="login"))
        if not verified:
            raise AuthenticationError("Invalid TOTP code")
    except AuthenticationError:
        attempts = _record_failure("totp:" + account)
        raise HTTPException(status_code=401, detail={
            "code": "STEP_UP_INVALID",
            "message": f"Authenticator code is incorrect, expired, or already used. Failed sign-in attempts: {attempts}.",
        })
    _clear_failure("totp:" + account)
    tenant_id = request.session.get("pending_tenant_id", "demo")
    return _complete_authenticated_login(
        request, response, account, tenant_id, user_id, org_id,
        "authenticator_verified_login",
    )


def _webauthn_origin(request):
    host_header = request.headers.get("host", request.url.netloc or "")
    if host_header.startswith("["):
        hostname = host_header[1:host_header.index("]")].lower()
    elif host_header.count(":") > 1:
        hostname = host_header.rsplit(":", 1)[0].strip("[]").lower()
    else:
        hostname = host_header.rsplit(":", 1)[0].lower()
    hostname = (request.url.hostname or hostname or "").lower()
    if not hostname:
        raise HTTPException(
            status_code=400,
            detail="Use http://localhost:<port> for local passkey sign-in. The passkey is bound to this site name.",
        )
    loopback = hostname in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
    if not IS_PRODUCTION:
        if loopback:
            rp_id = "localhost"
            return rp_id, "{}://{}".format(request.url.scheme, request.url.netloc)
        render_hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
        if hostname not in ALLOWED_HOSTS and hostname != render_hostname:
            raise HTTPException(
                status_code=400,
                detail="Passkey sign-in is not enabled for this host. Configure an allowed HTTPS deployment hostname.",
            )
        if request.url.scheme != "https":
            raise HTTPException(status_code=400, detail="Passkeys require HTTPS in a deployed environment.")
        rp_id = hostname
    else:
        if request.url.scheme != "https":
            raise HTTPException(status_code=400, detail="Passkeys require HTTPS in a deployed environment.")
        rp_id = hostname
    return rp_id, "{}://{}".format(request.url.scheme, request.url.netloc)


@app.post("/api/auth/passkey/options")
def passkey_login_options(body: PasskeyLoginBody, request: Request, response: Response):
    """Create a short-lived challenge for a username's enrolled platform passkey."""
    key = "passkey-login:{}:{}:{}".format(
        body.tenant_id, body.username.lower(), request.client.host if request.client else "unknown"
    )
    _check_limited(key)
    rp_id, _ = _webauthn_origin(request)
    with _connect() as db:
        rows = db.execute(
            "SELECT credential_id FROM cl_passkeys WHERE tenant_id=? AND account=? ORDER BY created_at",
            (body.tenant_id, body.username),
        ).fetchall()
    if not rows:
        raise HTTPException(status_code=409, detail="No passkey is enrolled for this account yet. Sign in with password and authenticator, then add a passkey from Overview.")
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["credential_id"]))
            for row in rows
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    request.session.clear()
    request.session.update({
        "passkey_login_account": body.username,
        "passkey_login_tenant": body.tenant_id,
        "passkey_login_challenge": bytes_to_base64url(options.challenge),
        "passkey_login_expires": int(time.time()) + 120,
    })
    response.headers["Cache-Control"] = "no-store"
    return json.loads(options_to_json(options))


@app.post("/api/auth/passkey/verify")
def passkey_login_verify(body: PasskeyCredentialBody, request: Request, response: Response):
    """Validate a device-signed assertion and create the normal ContextLatch session."""
    account = request.session.get("passkey_login_account")
    tenant_id = request.session.get("passkey_login_tenant")
    challenge = request.session.pop("passkey_login_challenge", None)
    expires = request.session.pop("passkey_login_expires", 0)
    if not account or not tenant_id or not challenge or int(expires) < time.time():
        request.session.clear()
        raise HTTPException(status_code=400, detail="Passkey sign-in expired. Start again from the sign-in page.")
    key = "passkey-login:{}:{}:{}".format(
        tenant_id, account.lower(), request.client.host if request.client else "unknown"
    )
    _check_limited(key)
    rp_id, origin = _webauthn_origin(request)
    credential_id = body.credential.get("id", "")
    with _connect() as db:
        saved = db.execute(
            "SELECT * FROM cl_passkeys WHERE credential_id=? AND tenant_id=? AND account=?",
            (credential_id, tenant_id, account),
        ).fetchone()
    if not saved:
        _record_failure(key)
        raise HTTPException(status_code=401, detail="That passkey did not verify this account. Try again or use password and authenticator.")
    try:
        verified = verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=bytes(saved["public_key"]),
            credential_current_sign_count=int(saved["sign_count"]),
            require_user_verification=True,
        )
    except Exception as error:
        logger.info("ContextLatch passkey login rejected: %s", type(error).__name__)
        _record_failure(key)
        raise HTTPException(status_code=401, detail="Passkey verification did not succeed. Try again or use password and authenticator.")
    user = identity_service.get_user_by_id(int(saved["organization_id"]), int(saved["user_id"]))
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="This account is inactive. Contact the organization owner.")
    with _connect() as db:
        db.execute(
            "UPDATE cl_passkeys SET sign_count=? WHERE credential_id=?",
            (verified.new_sign_count, credential_id),
        )
    _clear_failure(key)
    return _complete_authenticated_login(
        request, response, account, tenant_id, int(saved["user_id"]),
        int(saved["organization_id"]), "passkey_verified_login",
    )


@app.post("/api/auth/passkey/register/options")
def passkey_registration_options(request: Request, response: Response, x_csrf_token: str = Header(default="")):
    row = _require_evaluated_session(request)
    _csrf(request, x_csrf_token)
    if time.time() - float(row["verified_at"]) > 300:
        raise HTTPException(status_code=403, detail="Verify your identity with the authenticator before adding a passkey.")
    rp_id, _ = _webauthn_origin(request)
    account = request.session["account"]
    tenant_id = request.session.get("tenant_id", "demo")
    with _connect() as db:
        existing = db.execute(
            "SELECT credential_id FROM cl_passkeys WHERE tenant_id=? AND account=?",
            (tenant_id, account),
        ).fetchall()
    user_id = int(request.session["user_id"])
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="ContextLatch",
        user_id=hashlib.sha256((tenant_id + ":" + str(user_id)).encode("utf-8")).digest()[:24],
        user_name=account,
        user_display_name=account,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(item["credential_id"]))
            for item in existing
        ],
    )
    request.session["passkey_registration_challenge"] = bytes_to_base64url(options.challenge)
    request.session["passkey_registration_expires"] = int(time.time()) + 120
    response.headers["Cache-Control"] = "no-store"
    return json.loads(options_to_json(options))


@app.post("/api/auth/passkey/register/verify")
def passkey_registration_verify(body: PasskeyCredentialBody, request: Request, response: Response, x_csrf_token: str = Header(default="")):
    row = _require_evaluated_session(request)
    _csrf(request, x_csrf_token)
    challenge = request.session.pop("passkey_registration_challenge", None)
    expires = request.session.pop("passkey_registration_expires", 0)
    if not challenge or int(expires) < time.time():
        raise HTTPException(status_code=400, detail="Passkey setup expired. Start again from Overview.")
    rp_id, origin = _webauthn_origin(request)
    try:
        verified = verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    except Exception as error:
        logger.info("ContextLatch passkey enrollment rejected: %s", type(error).__name__)
        raise HTTPException(status_code=400, detail="This device could not complete passkey setup. Try again or keep using your authenticator.")
    credential_id = bytes_to_base64url(verified.credential_id)
    transports = body.credential.get("response", {}).get("transports", [])
    with _connect() as db:
        db.execute(
            "INSERT INTO cl_passkeys(credential_id,tenant_id,account,user_id,organization_id,public_key,sign_count,transports,created_at) VALUES(?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(credential_id) DO UPDATE SET tenant_id=excluded.tenant_id,account=excluded.account,user_id=excluded.user_id,organization_id=excluded.organization_id,public_key=excluded.public_key,sign_count=excluded.sign_count,transports=excluded.transports,created_at=excluded.created_at",
            (credential_id, request.session.get("tenant_id", "demo"), row["account"],
             int(request.session["user_id"]), int(request.session["org_id"]),
             verified.credential_public_key, verified.sign_count, json.dumps(transports), time.time()),
        )
    response.headers["Cache-Control"] = "no-store"
    return {"registered": True, "method": "passkey", "message": "Passkey added to this ContextLatch account."}


# --- Multi-tenant identity management endpoints ---

class OrgCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    owner_username: str = Field(..., min_length=3, max_length=64)
    owner_email: str = Field(..., min_length=3, max_length=254)
    owner_password: str = Field(..., min_length=8, max_length=128)


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="member")


class RoleAssign(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)


class OrgUnitCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    parent_unit_id: Optional[str] = Field(default=None, max_length=40)


class ProtectedAppCreate(BaseModel):
    unit_id: str = Field(..., min_length=8, max_length=40)
    name: str = Field(..., min_length=2, max_length=120)
    base_url: str = Field(..., min_length=8, max_length=500)


class ProtectedAppControl(BaseModel):
    mode: str = Field(..., pattern=r"^(monitor|step_up|restrict_sensitive|revoke_sessions)$")
    reason: str = Field(..., min_length=5, max_length=300)


class ProtectedAppConnection(BaseModel):
    action: str = Field(..., pattern=r"^(connect|disconnect)$")
    reason: str = Field(..., min_length=5, max_length=300)


class ProtectedAppEvent(BaseModel):
    event_id: str = Field(..., min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    route: str = Field(..., min_length=1, max_length=80, pattern=r"^[A-Za-z0-9_./-]+$")
    decision: str = Field(..., pattern=r"^(ALLOW|STEP_UP|RESTRICT|REVOKE)$")
    changed_signals: list[str] = Field(default_factory=list, max_length=8)


class ProtectedAppAck(BaseModel):
    control_version: int = Field(..., ge=1)
    status: str = Field(..., pattern=r"^(applied|failed)$")
    message: str = Field(default="", max_length=240)


class PasswordChange(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)


def _require_role(request: Request, required_role: str):
    """Derive tenant and role from the authenticated server-side session."""
    _require_session(request)
    tenant_id = request.session.get("tenant_id")
    account = request.session.get("account")
    if not tenant_id or not account:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    user_id = request.session.get("user_id")
    org_id = request.session.get("org_id")
    if not user_id or not org_id:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    try:
        role = identity_service.get_user_role(org_id, user_id)
    except AuthorizationError:
        raise HTTPException(status_code=403, detail="Insufficient permissions.")
    if not role or not role_can(role, required_role):
        raise HTTPException(status_code=403, detail="Insufficient permissions.")
    return tenant_id, org_id, user_id, role


@app.post("/api/orgs")
def create_organization(body: OrgCreate, request: Request, response: Response):
    """Create a new organization with an owner account."""
    remote = request.client.host if request.client else "unknown"
    _check_limited("organization-create:" + remote)
    _record_failure("organization-create:" + remote)
    try:
        org, user, _membership = identity_service.create_organization(
            body.name, body.owner_username, body.owner_email, body.owner_password
        )
    except sa.exc.IntegrityError:
        raise HTTPException(status_code=409, detail="That username or email is already registered in this organization.")
    except IdentityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    secret = identity_service.enable_totp(org.id, user.id)
    csrf = secrets.token_urlsafe(32)
    request.session.clear()
    request.session.update({
        "pending_account": user.username,
        "pending_tenant_id": org.tenant_id,
        "pending_user_id": user.id,
        "pending_org_id": org.id,
        "pending_totp_enrollment": True,
        "pending_created_at": time.time(),
        "csrf": csrf,
    })
    response.headers["Cache-Control"] = "no-store"
    label = f"ContextLatch:{user.username}"
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=ContextLatch&algorithm=SHA1&digits=6&period=30"
    return {"tenant_id": org.tenant_id, "organization_id": org.id, "user_id": user.id,
            "requires_totp_enrollment": True, "totp_secret": secret,
            "otpauth_uri": uri, "csrf_token": csrf}


@app.get("/api/orgs")
def list_organizations(request: Request):
    """List organizations the authenticated user belongs to."""
    _require_session(request)
    user_id = request.session.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    orgs = identity_service.list_user_organizations(user_id)
    return {"organizations": [{"tenant_id": o.tenant_id, "name": o.name, "id": o.id,
                                "role": identity_service.get_user_role(o.id, user_id)} for o in orgs],
            "csrf_token": request.session.get("csrf", "")}


@app.get("/api/orgs/{tenant_id}/users")
def list_users(tenant_id: str, request: Request):
    """List users in an organization (requires administrator or above)."""
    _, org_id, _, _ = _require_role(request, "user:view")
    if tenant_id != request.session.get("tenant_id"):
        raise HTTPException(status_code=403, detail="Cannot access another organization's data.")
    memberships = identity_service.list_memberships(org_id)
    return {"users": [{"id": m.user.id, "username": m.user.username, "email": m.user.email,
                       "role": m.role, "mfa_enabled": m.user.totp_enabled,
                       "active": m.user.is_active} for m in memberships if m.user]}


@app.post("/api/orgs/{tenant_id}/users")
def add_user(tenant_id: str, body: UserCreate, request: Request, x_csrf_token: str = Header(default="")):
    """Add a user to an organization (requires administrator or above)."""
    _, org_id, actor_user_id, actor_role = _require_role(request, "user:create")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    if tenant_id != request.session.get("tenant_id"):
        raise HTTPException(status_code=403, detail="Cannot modify another organization's data.")
    if body.role not in {role.value for role in Role}:
        raise HTTPException(status_code=422, detail="Unknown organization role.")
    if actor_role == Role.ADMINISTRATOR.value and body.role in {Role.OWNER.value, Role.ADMINISTRATOR.value}:
        raise HTTPException(status_code=403, detail="Only an owner can grant elevated organization roles.")
    try:
        user = identity_service.create_user(org_id, body.username, body.email, body.password,
                                            body.role, actor_user_id=actor_user_id)
    except sa.exc.IntegrityError:
        raise HTTPException(status_code=409, detail="That username or email already exists in this organization.")
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except IdentityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"user_id": user.id, "username": user.username}


@app.post("/api/orgs/{tenant_id}/users/{user_id}/role")
def assign_role(tenant_id: str, user_id: int, body: RoleAssign, request: Request, x_csrf_token: str = Header(default="")):
    """Change a user's role (requires owner or administrator)."""
    _, _, actor_user_id, actor_role = _require_role(request, "user:role")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    if tenant_id != request.session.get("tenant_id"):
        raise HTTPException(status_code=403, detail="Cannot modify another organization's data.")
    try:
        if actor_role == Role.ADMINISTRATOR.value and body.role in {Role.OWNER.value, Role.ADMINISTRATOR.value}:
            raise HTTPException(status_code=403, detail="Only an owner can grant elevated organization roles.")
        identity_service.assign_role(user_id, tenant_id, body.role, actor_user_id)
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except IdentityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "role updated"}


@app.post("/api/orgs/{tenant_id}/users/{user_id}/revoke")
def revoke_user_sessions(tenant_id: str, user_id: int, request: Request, x_csrf_token: str = Header(default="")):
    """Revoke all sessions for a user (requires owner or administrator)."""
    _, _, actor_user_id, _ = _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    if tenant_id != request.session.get("tenant_id"):
        raise HTTPException(status_code=403, detail="Cannot modify another organization's data.")
    try:
        identity_service.revoke_user_sessions(user_id, tenant_id, actor_user_id)
        target = identity_service.get_user_by_id(request.session.get("org_id"), user_id)
        if target:
            with _connect() as db:
                db.execute("UPDATE cl_sessions SET revoked=1 WHERE account=? AND tenant_id=?",
                           (target.username, tenant_id))
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except IdentityError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return {"status": "sessions revoked"}


@app.post("/api/auth/password/change")
def change_password(body: PasswordChange, request: Request, row=Depends(_require_session), x_csrf_token: str = Header(default="")):
    """Change the authenticated user's password (requires current password)."""
    user_id = request.session.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    try:
        identity_service.change_password(user_id, body.current_password, body.new_password)
    except AuthenticationError:
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    except IdentityError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"status": "password changed"}


@app.get("/api/orgs/{tenant_id}")
def get_organization(tenant_id: str, request: Request):
    """Get organization details (requires membership)."""
    _require_session(request)
    user_id = request.session.get("user_id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    org = identity_service.get_organization(tenant_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    # Verify the user is a member of this organization
    if not identity_service.verify_tenant_isolation(org.id, user_id):
        raise HTTPException(status_code=403, detail="Not a member of this organization.")
    return {"tenant_id": org.tenant_id, "name": org.name, "id": org.id}


def _app_key_digest(value: str) -> str:
    return hmac.new(SECRET_KEY.encode("utf-8"), ("org-app:" + value).encode("utf-8"), hashlib.sha256).hexdigest()


def _registered_app_for_agent(request: Request):
    app_id = request.headers.get("x-contextlatch-app", "")
    supplied = request.headers.get("x-contextlatch-app-key", "")
    if not app_id or len(supplied) < 32:
        raise HTTPException(status_code=401, detail="Registered application credentials are required.")
    with _connect() as db:
        row = db.execute("SELECT * FROM cl_org_apps WHERE app_id=?", (app_id,)).fetchone()
    if not row or not hmac.compare_digest(row["secret_hash"], _app_key_digest(supplied)):
        raise HTTPException(status_code=401, detail="Registered application credentials are invalid.")
    return row


@app.get("/api/org/portfolio")
def organization_portfolio(request: Request):
    """Return the signed-in organization's business-unit and protected-app inventory."""
    tenant_id, org_id, user_id, role = _require_role(request, "integrations:view")
    organization = identity_service.get_organization_by_id(org_id)
    with _connect() as db:
        units = db.execute(
            "SELECT unit_id,name,parent_unit_id,created_at FROM cl_org_units WHERE tenant_id=? ORDER BY lower(name)",
            (tenant_id,),
        ).fetchall()
        apps = db.execute(
            "SELECT app_id,unit_id,name,base_url,control_mode,control_version,created_at,last_seen,last_decision,last_acknowledged_version,last_acknowledged_at,last_control_error FROM cl_org_apps WHERE tenant_id=? ORDER BY lower(name)",
            (tenant_id,),
        ).fetchall()
        events = db.execute(
            "SELECT e.event_id,e.app_id,e.received_at,e.route,e.decision,e.changed_signals,p.score AS drift_score,p.ml_score,p.ml_model,p.ml_status FROM cl_org_app_events e LEFT JOIN cl_partner_events p ON p.event_id=e.event_id WHERE e.tenant_id=? ORDER BY e.received_at DESC LIMIT 100",
            (tenant_id,),
        ).fetchall()
        latest_partners = {}
        for item in apps:
            if item["app_id"] == "context-lab":
                latest_partners[item["app_id"]] = db.execute(
                    "SELECT score,ml_score,ml_model,ml_status FROM cl_partner_events WHERE app_id=? ORDER BY received_at DESC LIMIT 1",
                    (item["app_id"],),
                ).fetchone()
    now = time.time()
    app_rows = []
    for item in apps:
        last_seen = float(item["last_seen"]) if item["last_seen"] is not None else None
        latest_partner = latest_partners.get(item["app_id"])
        app_rows.append({
            "app_id": item["app_id"], "unit_id": item["unit_id"], "name": item["name"],
            "base_url": item["base_url"], "control_mode": item["control_mode"],
            "control_version": int(item["control_version"]), "created_at": float(item["created_at"]),
            "last_seen": last_seen,
            "connection": "connected" if last_seen and now - last_seen <= 300 else "stale" if last_seen else "not_connected",
            "last_decision": item["last_decision"],
            "drift_score": round(float(latest_partner["score"]), 4) if latest_partner else None,
            "ml_score": round(float(latest_partner["ml_score"]), 4) if latest_partner and latest_partner["ml_score"] is not None else None,
            "ml_model": latest_partner["ml_model"] if latest_partner else None,
            "ml_status": latest_partner["ml_status"] if latest_partner else None,
            "control_acknowledged": int(item["last_acknowledged_version"]) >= int(item["control_version"]),
            "last_acknowledged_at": float(item["last_acknowledged_at"]) if item["last_acknowledged_at"] is not None else None,
            "last_control_error": item["last_control_error"],
        })
    return {
        "organization": {"id": organization.id, "tenant_id": tenant_id, "name": organization.name, "role": role},
        "organizations": [{"id": organization.id, "tenant_id": tenant_id, "name": organization.name, "role": role}],
        "units": [{"unit_id": item["unit_id"], "name": item["name"], "parent_unit_id": item["parent_unit_id"], "created_at": float(item["created_at"])} for item in units],
        "apps": app_rows,
        "events": [{"event_id": item["event_id"], "app_id": item["app_id"], "received_at": float(item["received_at"]), "route": item["route"], "decision": item["decision"], "drift_score": float(item["drift_score"]) if item["drift_score"] is not None else None, "ml_score": float(item["ml_score"]) if item["ml_score"] is not None else None, "ml_model": item["ml_model"], "ml_status": item["ml_status"], "changed_signals": json.loads(item["changed_signals"])} for item in events],
        "csrf_token": request.session.get("csrf", ""),
        "actions_require_recent_mfa": True,
        "scope_note": "Only applications that install the host adapter and report signed decisions appear connected. Controls remain pending until the application acknowledges them.",
    }


@app.post("/api/org/units")
def create_org_unit(body: OrgUnitCreate, request: Request, x_csrf_token: str = Header(default="")):
    tenant_id, _org_id, _user_id, _role = _require_role(request, "org:update")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=422, detail="Business unit name cannot be blank.")
    unit_id = "unit_" + secrets.token_urlsafe(12).replace("-", "a").replace("_", "b")
    now = time.time()
    with _connect() as db:
        if body.parent_unit_id:
            parent = db.execute("SELECT unit_id FROM cl_org_units WHERE unit_id=? AND tenant_id=?", (body.parent_unit_id, tenant_id)).fetchone()
            if not parent:
                raise HTTPException(status_code=404, detail="Parent business unit was not found in this organization.")
        try:
            db.execute("INSERT INTO cl_org_units(unit_id,tenant_id,name,parent_unit_id,created_at) VALUES(?,?,?,?,?)", (unit_id, tenant_id, name, body.parent_unit_id, now))
        except DATABASE_ERRORS as error:
            if "unique" in str(error).lower() or "duplicate" in str(error).lower():
                raise HTTPException(status_code=409, detail="A business unit with that name already exists.") from error
            raise
    _event(_sid_hash(request.session["sid"]), "Organization business unit created", "ALLOW", detail={"unit_id": unit_id, "name": name}, tenant_id=tenant_id)
    return {"unit_id": unit_id, "name": name, "created_at": now}


@app.post("/api/org/apps")
def register_protected_app(body: ProtectedAppCreate, request: Request, x_csrf_token: str = Header(default="")):
    tenant_id, _org_id, _user_id, _role = _require_role(request, "integrations:manage")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    parsed = urlparse(body.base_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise HTTPException(status_code=422, detail="Enter a full website origin such as https://app.example.com, without credentials, query, or fragment.")
    if parsed.scheme != "https" and (IS_PRODUCTION or parsed.hostname not in {"localhost", "127.0.0.1"}):
        raise HTTPException(status_code=422, detail="Registered public websites must use HTTPS.")
    with _connect() as db:
        unit = db.execute("SELECT unit_id FROM cl_org_units WHERE unit_id=? AND tenant_id=?", (body.unit_id, tenant_id)).fetchone()
        if not unit:
            raise HTTPException(status_code=404, detail="Business unit was not found in this organization.")
        existing = db.execute("SELECT app_id FROM cl_org_apps WHERE tenant_id=? AND lower(base_url)=lower(?)", (tenant_id, body.base_url.strip().rstrip("/"))).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="That website is already registered in this organization.")
    app_id = "app_" + secrets.token_urlsafe(12).replace("-", "a").replace("_", "b")
    app_key = "clk_" + secrets.token_urlsafe(36)
    now = time.time()
    with _connect() as db:
        db.execute("INSERT INTO cl_org_apps(app_id,tenant_id,unit_id,name,base_url,secret_hash,control_mode,control_version,created_at) VALUES(?,?,?,?,?,?, 'monitor',1,?)", (app_id, tenant_id, body.unit_id, body.name.strip(), body.base_url.strip().rstrip("/"), _app_key_digest(app_key), now))
    _event(_sid_hash(request.session["sid"]), "Protected application registered", "ALLOW", detail={"app_id": app_id, "unit_id": body.unit_id}, tenant_id=tenant_id)
    return {"app_id": app_id, "app_key": app_key, "name": body.name.strip(), "control_mode": "monitor", "created_at": now,
            "warning": "Copy this application key now. It is shown once; store it as a secret in the website's server environment."}


@app.post("/api/org/apps/{app_id}/control")
def update_protected_app_control(app_id: str, body: ProtectedAppControl, request: Request, x_csrf_token: str = Header(default="")):
    tenant_id, _org_id, _user_id, _role = _require_role(request, "integrations:manage")
    _csrf(request, x_csrf_token)
    row = _require_session(request)
    _require_recent_verification(row)
    now = time.time()
    with _connect() as db:
        current = db.execute("SELECT control_version,control_mode FROM cl_org_apps WHERE app_id=? AND tenant_id=?", (app_id, tenant_id)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Protected application not found in this organization.")
        version = int(current["control_version"]) + 1
        db.execute("UPDATE cl_org_apps SET control_mode=?,control_version=?,last_control_error=NULL WHERE app_id=? AND tenant_id=?", (body.mode, version, app_id, tenant_id))
    _event(_sid_hash(request.session["sid"]), "Protected application control requested", "STEP_UP" if body.mode == "step_up" else "RESTRICT" if body.mode == "restrict_sensitive" else "REVOKE" if body.mode == "revoke_sessions" else "ALLOW", detail={"app_id": app_id, "mode": body.mode, "version": version, "reason": body.reason.strip(), "status": "pending_host_acknowledgement"}, tenant_id=tenant_id)
    return {"app_id": app_id, "control_mode": body.mode, "control_version": version, "status": "pending_host_acknowledgement", "message": "The requested control is saved. It takes effect only after the protected website retrieves and acknowledges this version."}


@app.post("/api/org/apps/{app_id}/connection")
def update_protected_app_connection(app_id: str, body: ProtectedAppConnection, request: Request, x_csrf_token: str = Header(default="")):
    tenant_id, _org_id, _user_id, _role = _require_role(request, "integrations:manage")
    _csrf(request, x_csrf_token)
    _require_recent_verification(_require_session(request))
    with _connect() as db:
        current = db.execute(
            "SELECT control_version FROM cl_org_apps WHERE app_id=? AND tenant_id=?",
            (app_id, tenant_id),
        ).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Protected application not found in this organization.")
        if app_id == "context-lab":
            raise HTTPException(status_code=409, detail="The built-in Session Lab uses a separate signed integration and cannot be disconnected here.")
        version = int(current["control_version"]) + 1
        replacement_key = "clk_" + secrets.token_urlsafe(36)
        db.execute(
            """UPDATE cl_org_apps
               SET secret_hash=?,control_mode='monitor',control_version=?,last_seen=NULL,
                   last_decision=NULL,last_acknowledged_version=0,last_acknowledged_at=NULL,
                   last_control_error=NULL
               WHERE app_id=? AND tenant_id=?""",
            (_app_key_digest(replacement_key), version, app_id, tenant_id),
        )
    _event(
        _sid_hash(request.session["sid"]),
        "Protected application connection changed",
        "ALLOW" if body.action == "connect" else "REVOKE",
        detail={
            "app_id": app_id,
            "action": body.action,
            "reason": body.reason.strip(),
            "status": "awaiting_host_reconnect" if body.action == "connect" else "credentials_revoked",
        },
        tenant_id=tenant_id,
    )
    if body.action == "connect":
        return {
            "app_id": app_id,
            "connected": False,
            "app_key": replacement_key,
            "message": "A new one-time app key was created. Configure it only in the host application's server environment and restart that service.",
        }
    return {
        "app_id": app_id,
        "connected": False,
        "message": "The previous app key was revoked. Protected requests on the host will fail closed until it is reconnected with a new key.",
    }


@app.get("/api/org/agent/control")
def protected_app_control(request: Request):
    """Host-agent poll endpoint. A host must enforce and acknowledge the returned control."""
    app_row = _registered_app_for_agent(request)
    now = time.time()
    with _connect() as db:
        db.execute("UPDATE cl_org_apps SET last_seen=? WHERE app_id=?", (now, app_row["app_id"]))
    return {"app_id": app_row["app_id"], "control_mode": app_row["control_mode"], "control_version": int(app_row["control_version"]),
            "issued_at": now, "enforcement_required": True,
            "semantics": {"monitor": "evaluate and report without an organization-wide override", "step_up": "require the host app's configured MFA challenge for protected requests", "restrict_sensitive": "deny sensitive write routes until the host policy is cleared", "revoke_sessions": "invalidate all active host sessions before acknowledging"}}


@app.post("/api/org/agent/ack")
def protected_app_control_ack(body: ProtectedAppAck, request: Request):
    app_row = _registered_app_for_agent(request)
    current_version = int(app_row["control_version"])
    if body.control_version > current_version:
        raise HTTPException(status_code=409, detail="Acknowledgement refers to a control version that has not been issued.")
    now = time.time()
    with _connect() as db:
        db.execute("UPDATE cl_org_apps SET last_acknowledged_version=?,last_acknowledged_at=?,last_control_error=? WHERE app_id=?", (body.control_version if body.status == "applied" else int(app_row["last_acknowledged_version"]), now, None if body.status == "applied" else (body.message.strip() or "Host rejected the requested control."), app_row["app_id"]))
    return {"accepted": True, "status": body.status, "control_version": body.control_version, "acknowledged_at": now}


@app.post("/api/org/agent/events")
def ingest_organization_app_event(body: ProtectedAppEvent, request: Request):
    app_row = _registered_app_for_agent(request)
    allowed = {"ip", "browser", "operating_system", "transport", "client_sensor", "country", "asn"}
    if any(signal not in allowed for signal in body.changed_signals):
        raise HTTPException(status_code=422, detail="Event includes an unsupported signal name.")
    now = time.time()
    with _connect() as db:
        cursor = db.execute("INSERT OR IGNORE INTO cl_org_app_events(event_id,tenant_id,app_id,received_at,route,decision,changed_signals) VALUES(?,?,?,?,?,?,?)", (body.event_id, app_row["tenant_id"], app_row["app_id"], now, body.route, body.decision, json.dumps(body.changed_signals, separators=(",", ":"))))
        db.execute("UPDATE cl_org_apps SET last_seen=?,last_decision=? WHERE app_id=?", (now, body.decision, app_row["app_id"]))
        db.execute("DELETE FROM cl_org_app_events WHERE tenant_id=? AND received_at<?", (app_row["tenant_id"], now - 90 * 86400))
    return {"accepted": True, "duplicate": cursor.rowcount == 0, "received_at": now}


ATTACK_LAB_SCENARIO_TITLES = {
    "custom": "Custom controlled context scenario",
    "normal": "No context change",
    "browser_change": "Browser-family change",
    "http_transport": "HTTP transport change",
    "network_change": "Untrusted synthetic IP change",
    "validated_proxy": "Validated synthetic proxy-IP change",
    "missing_evidence": "Missing required signal",
    "stale_evidence": "Stale required signal",
    "lookup_unavailable": "Required lookup unavailable",
    "lookup_stale": "Required lookup stale",
    "weak_signal_revoke": "Weak-only signals at revoke threshold",
    "revoke_threshold": "Validated changes above revoke threshold",
    "forwarded_spoof": "Untrusted forwarded-IP attempt (ignored)",
}


def _attack_lab_runs(tenant_id, account, limit=10):
    with _connect() as db:
        rows = db.execute(
            """SELECT payload FROM cl_attack_lab_runs
               WHERE tenant_id=? AND account=? ORDER BY created_at DESC LIMIT ?""",
            (tenant_id, account, limit),
        ).fetchall()
    return [json.loads(item["payload"]) for item in rows]


def _attack_lab_evidence_view(evidence):
    return [
        {
            "name": item.get("name"),
            "value": "redacted" if item.get("name") == "ip" else item.get("value"),
            "source": item.get("source"),
            "freshness": item.get("freshness"),
            "validated": bool(item.get("validated")),
            "changed": bool(item.get("changed")),
            "limitation": item.get("limitation", ""),
            "validation": item.get("validation", ""),
        }
        for item in evidence
    ]


@app.get("/api/demo/attack-scenarios")
def controlled_attack_scenarios(request: Request, row=Depends(_require_session)):
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    return {
        "csrf_token": request.session.get("csrf", ""),
        "runs": _attack_lab_runs(tenant_id, row["account"]),
    }


@app.post("/api/demo/attack-scenarios")
async def run_main_console_attack_scenario(
    body: ControlledAttackScenarioBody,
    request: Request,
    row=Depends(_require_session),
    x_csrf_token: str = Header(default=""),
):
    _csrf(request, x_csrf_token)
    if body.scenario not in ATTACK_LAB_SCENARIO_TITLES:
        raise HTTPException(status_code=422, detail="Choose a supported controlled scenario.")
    allowed_signals = {"ip", "browser", "operating_system", "transport", "client_sensor"}
    if any(
        not set(values) <= allowed_signals
        for values in (body.changed_signals, body.missing_signals, body.stale_signals)
    ):
        raise HTTPException(status_code=422, detail="The scenario contains an unsupported signal.")
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    policy = _policy_config(tenant_id)
    baseline = json.loads(row["baseline"])
    baseline_evidence = json.loads(row["baseline_evidence"] or "[]")
    try:
        simulated = await run_configured_scenario(
            baseline=baseline,
            baseline_evidence=baseline_evidence,
            weights=policy["weights"],
            allow_below=policy["allow_below"],
            step_up_below=policy["step_up_below"],
            changed_signals=body.changed_signals,
            missing_signals=body.missing_signals,
            stale_signals=body.stale_signals,
            ip_evidence=body.ip_evidence,
            country_lookup=body.country_lookup,
            sensitivity=body.sensitivity,
            method=body.method,
            forwarded_attempt=body.scenario == "forwarded_spoof",
        )
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error))

    current_context = simulated.pop("simulated_context")
    route_for_model = simulated["path"]
    profile_key = _model_account_key(row["account"])
    try:
        vector = request_features(
            SimpleNamespace(method=body.method, endpoint=route_for_model),
            current_context,
            baseline,
        )
        live_model = _anomaly.assess(profile_key, vector)
    except Exception:
        logger.exception("Controlled scenario live-model scoring failed.")
        live_model = {
            "status": "unavailable",
            "model": MODEL_NAME,
            "percentile": None,
            "detector_percentiles": None,
            "anomalous": False,
            "advisory_only": True,
            "reason": "The controlled input could not be scored; no profile samples were changed.",
        }
    dataset_model = _score_dataset_model(
        current_context,
        row,
        prior_contexts=[*_prior_authenticated_contexts(row), baseline],
    )
    if isinstance(dataset_model.get("input_provenance"), dict):
        dataset_model["input_provenance"] = {
            **dataset_model["input_provenance"],
            "history": (
                "Other authenticated sessions plus this session's saved baseline "
                "were used as reference; the synthetic request was not stored."
            ),
        }
    policy_decision = simulated["decision"]
    method_is_write = body.method in {"POST", "PUT", "DELETE"}
    model_hold = (
        policy_decision == "ALLOW"
        and method_is_write
        and body.sensitivity in {"high", "critical"}
        and dataset_model.get("status") == "scored"
        and dataset_model.get("reference_threshold_exceeded") is True
    )
    enforcement = "MODEL_HOLD" if model_hold else policy_decision
    result = {
        "run_id": uuid.uuid4().hex,
        "created_at": time.time(),
        "scenario": body.scenario,
        "title": ATTACK_LAB_SCENARIO_TITLES[body.scenario],
        "controlled_test_data": True,
        "mode": "isolated synthetic request through the main console's shared middleware and model scorers",
        "changed_signals": simulated["changed_signals"],
        "signal_deltas": simulated["signal_deltas"],
        "missing_signals": body.missing_signals,
        "stale_signals": body.stale_signals,
        "scenario_inputs": {
            "changed_signals": body.changed_signals,
            "missing_signals": body.missing_signals,
            "stale_signals": body.stale_signals,
            "ip_evidence": body.ip_evidence,
            "country_lookup": body.country_lookup,
        },
        "sensitivity": simulated["sensitivity"],
        "method": simulated["method"],
        "path": simulated["path"],
        "forwarded_header_handling": simulated["forwarded_header_handling"],
        "decision": policy_decision,
        "enforcement": enforcement,
        "http_status": 423 if model_hold else simulated["http_status"],
        "route_ran": bool(simulated["route_ran"] and not model_hold),
        "policy_score": simulated["score"],
        "reason_codes": simulated["reason_codes"],
        "evidence": _attack_lab_evidence_view(simulated["evidence"]),
        "live_model": live_model,
        "dataset_model": dataset_model,
        "model_hold": model_hold,
        "model_hold_reason": (
            "The trained model reference threshold crossed on this sensitive-write simulation. "
            "A real request would require fresh TOTP before a one-time retry."
            if model_hold else
            "The model did not trigger a sensitive-write hold for this scenario."
        ),
        "actual_session_unchanged": True,
        "warning": (
            "Controlled simulation only. This did not change, step up, or revoke your signed-in "
            "console session, and it does not prove a real attack or model detection."
        ),
    }
    with _connect() as db:
        db.execute(
            "INSERT INTO cl_attack_lab_runs(run_id,tenant_id,account,created_at,payload) VALUES(?,?,?,?,?)",
            (result["run_id"], tenant_id, row["account"], result["created_at"],
             json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)),
        )
        db.execute(
            """DELETE FROM cl_attack_lab_runs
               WHERE tenant_id=? AND account=? AND run_id NOT IN (
                   SELECT run_id FROM cl_attack_lab_runs
                   WHERE tenant_id=? AND account=?
                   ORDER BY created_at DESC LIMIT 50
               )""",
            (tenant_id, row["account"], tenant_id, row["account"]),
        )
    return result


@app.get("/api/dashboard")
def dashboard(request: Request, row=Depends(_require_session)):
    return _dashboard_payload(request, row)


@app.get("/api/session/check")
def check_session(request: Request, row=Depends(_require_session)):
    return _dashboard_payload(request, row)


@app.get("/api/integration/probe")
def integration_middleware_probe(request: Request):
    if not request.session.get("account") or not request.session.get("sid"):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    decision = getattr(request.state, "contextlatch_decision", None)
    if decision is None:
        raise HTTPException(
            status_code=500,
            detail="The ContextLatch middleware did not evaluate this protected integration route.",
        )
    return {
        "protected_route_reached": True,
        "middleware_decision": decision["decision"],
        "score": decision["score"],
        "changes": decision["changes"],
        "message": "The existing ContextLatch host route continued after its mounted middleware returned ALLOW.",
    }


@app.post("/api/integration/protected-action")
def integration_protected_action(request: Request, x_csrf_token: str = Header(default="")):
    """Persist a harmless demo operation behind the mounted middleware gate."""
    if not request.session.get("account") or not request.session.get("sid"):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    _csrf(request, x_csrf_token)
    decision = getattr(request.state, "contextlatch_decision", None)
    if decision is None:
        raise HTTPException(status_code=500, detail="The middleware did not evaluate this protected route.")
    sid_hash = _sid_hash(request.session["sid"])
    tenant_id = request.session.get("tenant_id", "demo")
    action_id = secrets.token_urlsafe(12)
    hold_id = request.headers.get("x-contextlatch-hold-id")
    executed_at = time.time()
    with _connect() as db:
        db.execute(
            """INSERT INTO cl_demo_protected_actions
               (action_id,sid_hash,tenant_id,account,action_type,executed_at,hold_id)
               VALUES(?,?,?,?,?,?,?)""",
            (action_id, sid_hash, tenant_id, request.session["account"],
             "demo_protected_configuration_change", executed_at, hold_id),
        )
    _event(sid_hash, "Protected demo operation executed", "ALLOW", decision.get("score", 0.0),
           {"action_id": action_id, "action_type": "demo_protected_configuration_change",
            "middleware": "ContextLatch", "hold_id": hold_id}, tenant_id)
    return {"executed": True, "action_id": action_id, "executed_at": executed_at,
            "message": "The protected demo operation was written to the local audit database.",
            "hold_released": bool(hold_id)}


def _dashboard_payload(request: Request, row):
    result = _decision(request, row)
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    latest_attack_lab_run = (_attack_lab_runs(tenant_id, row["account"], limit=1) or [None])[0]
    if result["decision"] == "REVOKE":
        return JSONResponse(status_code=401, content={"detail": "High context drift. The server revoked this session.", "result": result})
    if result["decision"] == "RESTRICT":
        return JSONResponse(status_code=403, content={"detail": "Current request evidence does not satisfy this action's policy.", "result": result})
    configured_policy = _policy_config(row["tenant_id"] if "tenant_id" in row.keys() else "demo")
    if result["decision"] == "STEP_UP":
        return {
            "account": row["account"],
            "storage_engine": DATABASE_ENGINE.upper(),
            "csrf_token": request.session.get("csrf"),
            "session_status": "step_up_required",
            "step_up_close_count": int(row["step_up_close_count"] or 0) if "step_up_close_count" in row.keys() else 0,
            "result": result,
            "latest_attack_lab_run": latest_attack_lab_run,
            "policy": {
                "allow_below": configured_policy["allow_below"],
                "step_up_below": configured_policy["step_up_below"],
                "weights": configured_policy["weights"],
            },
            "events": [],
        }
    with _connect() as db:
        events = db.execute("SELECT event_id,created_at,event_type,decision,score,detail FROM cl_events WHERE sid_hash=? ORDER BY event_id DESC LIMIT 80", (row["sid_hash"],)).fetchall()
    return {
        "account": row["account"], "csrf_token": request.session.get("csrf"),
        "storage_engine": DATABASE_ENGINE.upper(),
        "session_status": "active", "step_up_close_count": 0, "result": result,
        "latest_attack_lab_run": latest_attack_lab_run,
        "policy": {"allow_below": configured_policy["allow_below"], "step_up_below": configured_policy["step_up_below"], "weights": configured_policy["weights"]},
        "events": [dict(item) | {"detail": json.loads(item["detail"])} for item in events],
    }


def _require_evaluated_session(request: Request):
    """Enforce deterministic drift and the live anomaly step-up boundary."""
    row = _require_session(request)
    result = _decision(request, row)
    request.state.contextlatch_result = result
    if result["decision"] == "REVOKE":
        raise HTTPException(status_code=401, detail={
            "code": "SESSION_REVOKED",
            "message": "High context drift. The server revoked this session.",
        })
    if result["decision"] == "RESTRICT":
        raise HTTPException(status_code=403, detail={
            "code": "ACTION_RESTRICTED",
            "message": "Required evidence is unavailable or stale for this sensitive action.",
        })
    if result["decision"] == "STEP_UP":
        raise HTTPException(status_code=428, detail={
            "code": "STEP_UP_REQUIRED",
            "message": "Context changed. Verify with your authenticator before continuing.",
        })
    return row


@app.get("/api/partner/events")
def list_partner_events(
    row=Depends(_require_evaluated_session),
    limit: int = Query(default=100, ge=1, le=500),
    app_id: Optional[str] = Query(default=None, min_length=1, max_length=40, pattern=r"^[a-z0-9-]+$"),
):
    with _connect() as db:
        if app_id:
            records = db.execute(
                """SELECT event_id,app_id,received_at,route,decision,score,changed_signals
                   FROM cl_partner_events WHERE app_id=? ORDER BY received_at DESC LIMIT ?""",
                (app_id, limit),
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM cl_partner_events WHERE app_id=?", (app_id,)).fetchone()[0]
        else:
            records = db.execute(
                """SELECT event_id,app_id,received_at,route,decision,score,changed_signals
                   FROM cl_partner_events ORDER BY received_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
            total = db.execute("SELECT COUNT(*) FROM cl_partner_events").fetchone()[0]
    return {
        "events": [
            dict(item) | {"changed_signals": json.loads(item["changed_signals"])}
            for item in records
        ],
        "total": total,
        "source": "Signed decision summaries from separately hosted local demo applications; no session identifiers, IP addresses, User-Agent strings, or customer data are collected.",
    }


@app.get("/api/evidence")
def current_evidence(request: Request, row=Depends(_require_session)):
    result = _decision(request, row)
    return {
        "decision": result["decision"],
        "policy_decision": result["policy_decision"],
        "policy_version": result["evidence_policy_version"],
        "sensitivity": result["sensitivity"],
        "reason_codes": result["reason_codes"],
        "evidence": result["evidence"],
        "signals": result["signals"],
        "source_note": "Live request evidence and the saved login baseline from this service. IP values are reduced to network prefixes; raw User-Agent and sensor payloads are not included in evidence records.",
        "storage_engine": DATABASE_ENGINE.upper(),
    }


def _require_recent_verification(row):
    if time.time() - float(row["verified_at"]) > 300:
        raise HTTPException(status_code=403, detail={
            "code": "RECENT_MFA_REQUIRED",
            "message": "Verify with your authenticator before changing security settings.",
        })


@app.get("/api/sessions")
def list_sessions(request: Request, row=Depends(_require_evaluated_session)):
    current_hash = _sid_hash(request.session["sid"])
    now = time.time()
    with _connect() as db:
        records = db.execute(
            """SELECT s.sid_hash,s.baseline,s.baseline_evidence,s.created_at,s.last_seen,s.verified_at,s.revoked,
                      (SELECT COUNT(*) FROM cl_events e WHERE e.sid_hash=s.sid_hash) AS event_count,
                      (SELECT e.decision FROM cl_events e WHERE e.sid_hash=s.sid_hash AND e.event_type='Request evaluated' ORDER BY e.event_id DESC LIMIT 1) AS last_decision
               FROM cl_sessions s WHERE s.account=? ORDER BY s.created_at DESC LIMIT 200""",
            (row["account"],),
        ).fetchall()
    sessions = []
    for item in records:
        baseline = json.loads(item["baseline"])
        expired = now - float(item["last_seen"]) > IDLE_TIMEOUT or now - float(item["created_at"]) > ABSOLUTE_TIMEOUT
        status = "revoked" if item["revoked"] else "expired" if expired else "active"
        sessions.append({
            "session_ref": item["sid_hash"], "created_at": item["created_at"],
            "last_seen": item["last_seen"], "verified_at": item["verified_at"],
            "status": status, "current": item["sid_hash"] == current_hash,
            "last_decision": item["last_decision"], "event_count": item["event_count"],
            "context": {key: baseline.get(key) for key in ("ip", "browser", "operating_system", "transport")},
            "evidence": json.loads(item["baseline_evidence"] or "[]"),
        })
    return {
        "sessions": sessions,
        "active_count": sum(s["status"] == "active" for s in sessions),
        "total_count": len(sessions),
        "storage_engine": DATABASE_ENGINE.upper(),
    }


@app.post("/api/sessions/{session_ref}/revoke")
def revoke_session(session_ref: str, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    if len(session_ref) != 64 or any(character not in "0123456789abcdef" for character in session_ref):
        raise HTTPException(status_code=404, detail="Session not found.")
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    with _connect() as db:
        target = db.execute("SELECT sid_hash FROM cl_sessions WHERE sid_hash=? AND account=? AND tenant_id=?", (session_ref, row["account"], tenant_id)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Session not found.")
        db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=? AND tenant_id=?", (session_ref, tenant_id))
    _event(session_ref, "Session revoked from security console", "REVOKE", 1.0, {"actor": row["account"]}, tenant_id)
    is_current = session_ref == row["sid_hash"]
    if is_current:
        request.session.clear()
    return {"revoked": True, "current_session": is_current}


@app.get("/api/events")
def list_events(
    row=Depends(_require_evaluated_session),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    decision: str = Query(default=""),
    event_type: str = Query(default=""),
):
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    conditions = ["s.account=? AND s.tenant_id=?"]
    values = [row["account"], tenant_id]
    if decision:
        if decision not in {"ALLOW", "STEP_UP", "RESTRICT", "REVOKE"}:
            raise HTTPException(status_code=422, detail="decision must be ALLOW, STEP_UP, RESTRICT, or REVOKE.")
        conditions.append("e.decision=?")
        values.append(decision)
    if event_type:
        conditions.append("e.event_type=?")
        values.append(event_type[:100])
    where = " AND ".join(conditions)
    with _connect() as db:
        total = db.execute(f"SELECT COUNT(*) FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash WHERE {where}", values).fetchone()[0]
        records = db.execute(
            f"""SELECT e.event_id,e.created_at,e.event_type,e.decision,e.score,e.detail
                FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash
                WHERE {where} ORDER BY e.event_id DESC LIMIT ? OFFSET ?""",
            values + [limit, offset],
        ).fetchall()
    return {
        "events": [dict(item) | {"detail": json.loads(item["detail"])} for item in records],
        "total": total,
        "limit": limit,
        "offset": offset,
        "integrity": _audit_chain_status(),
        "storage_engine": DATABASE_ENGINE.upper(),
    }


@app.get("/api/analytics")
def analytics(row=Depends(_require_evaluated_session), days: int = Query(default=30, ge=1, le=90)):
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    cutoff = time.time() - days * 86400
    with _connect() as db:
        summary = db.execute(
            """SELECT COUNT(*) AS events,
                      SUM(CASE WHEN e.decision='ALLOW' THEN 1 ELSE 0 END) AS allows,
                      SUM(CASE WHEN e.decision='STEP_UP' THEN 1 ELSE 0 END) AS step_ups,
                      SUM(CASE WHEN e.decision='RESTRICT' THEN 1 ELSE 0 END) AS restrictions,
                      SUM(CASE WHEN e.decision='REVOKE' THEN 1 ELSE 0 END) AS revokes,
                      AVG(CASE WHEN e.event_type='Request evaluated' THEN e.score END) AS average_drift
               FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash
               WHERE s.account=? AND s.tenant_id=? AND e.created_at>=?""",
            (row["account"], tenant_id, cutoff),
        ).fetchone()
        daily = db.execute(
            """SELECT strftime('%Y-%m-%d',e.created_at,'unixepoch') AS day,COUNT(*) AS events,
                      SUM(CASE WHEN e.decision='ALLOW' THEN 1 ELSE 0 END) AS allows,
                      SUM(CASE WHEN e.decision='STEP_UP' THEN 1 ELSE 0 END) AS step_ups,
                      SUM(CASE WHEN e.decision='RESTRICT' THEN 1 ELSE 0 END) AS restrictions,
                      SUM(CASE WHEN e.decision='REVOKE' THEN 1 ELSE 0 END) AS revokes
               FROM cl_events e JOIN cl_sessions s ON s.sid_hash=e.sid_hash
               WHERE s.account=? AND s.tenant_id=? AND e.created_at>=? GROUP BY day ORDER BY day""",
            (row["account"], tenant_id, cutoff),
        ).fetchall()
        sessions = db.execute(
            "SELECT COUNT(*) AS total,SUM(CASE WHEN revoked=0 AND last_seen>=? AND created_at>=? THEN 1 ELSE 0 END) AS active FROM cl_sessions WHERE account=? AND tenant_id=?",
            (time.time() - IDLE_TIMEOUT, time.time() - ABSOLUTE_TIMEOUT, row["account"], tenant_id),
        ).fetchone()
    return {
        "period_days": days,
        "storage_engine": DATABASE_ENGINE.upper(),
        "summary": {
            "events": int(summary["events"] or 0), "allows": int(summary["allows"] or 0),
            "step_ups": int(summary["step_ups"] or 0), "revokes": int(summary["revokes"] or 0),
            "restrictions": int(summary["restrictions"] or 0),
            "average_drift": round(float(summary["average_drift"]), 4) if summary["average_drift"] is not None else None,
            "sessions": int(sessions["total"] or 0), "active_sessions": int(sessions["active"] or 0),
        },
        "daily": [dict(item) for item in daily],
        "source": f"{DATABASE_ENGINE.upper()} audit events recorded by this service; no sample metrics are added",
    }


@app.get("/api/model/status")
def model_status(request: Request, row=Depends(_require_evaluated_session)):
    policy = _policy_config(row["tenant_id"] if "tenant_id" in row.keys() else "demo")
    profile_key = _model_account_key(row["account"])
    try:
        profile = _anomaly.profile_status(profile_key)
    except Exception:
        logger.exception("Could not read the live anomaly model profile")
        profile = {
            "status": "unavailable",
            "observations": 0,
            "maximum_observations": 500,
            "minimum_observations": LIVE_MODEL_MINIMUM_SAMPLES,
            "training_count": None,
            "calibration_count": None,
        }
    current_result = getattr(request.state, "contextlatch_result", {})
    profile_data = _ml_store.profile_summary(profile_key)
    return {
        **profile,
        **profile_data,
        "active_model": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "live_ml_enabled": True,
        "reason": "Experimental per-account behavior model fitted only on actual accepted requests and authenticator-verified baselines. It is advisory-only because labeled browser-session evaluation is not available; it does not affect authorization.",
        "training_source": "Distinct locally observed requests accepted by deterministic policy, plus successful password-and-TOTP login and step-up baselines.",
        "model_persistence": "Feature observations are durably stored in SQLite. Scikit-learn estimators are fitted/cached in this app process and rebuilt from stored observations after restart; no serialized model artifact is loaded.",
        "feature_names": [
            "Cyclic time and weekday",
            "HTTP method",
            "64 hashed route buckets",
            "IP scope",
            "Browser family",
            "Operating-system family",
            "HTTPS state",
            "Baseline-match flags",
        ],
        "detectors": [
            "Isolation Forest (global isolation)",
            "Local Outlier Factor (local density)",
        ],
        "calibration_method": "Temporal holdout: earlier observations fit both detectors; the latest 20% calibrate the lower empirical-rank threshold.",
        "decision_boundary": "IF+LOF remains advisory-only. The IAM-UEBA reference threshold may hold one high/critical middleware write for fresh TOTP and one retry; it cannot grant ordinary access, restrict routes, or revoke sessions. The evidence-aware policy controls session-level outcomes. Browser-session effectiveness is unvalidated.",
        "current_request": current_result.get("ml"),
        "dataset_trained_model": _iam_ueba.status(),
        "current_request_dataset_model": current_result.get("dataset_model"),
        "controlled_attack_lab_runs": _attack_lab_runs(
            row["tenant_id"] if "tenant_id" in row.keys() else "demo",
            row["account"],
            limit=10,
        ),
        "signal_weights": policy["weights"],
        "allow_below": policy["allow_below"],
        "step_up_below": policy["step_up_below"],
        "research_candidates": [
            "IAM-UEBA-trained HistGradientBoosting (live advisory score; no authorization impact)",
            "Isolation Forest (unlabeled LANL enterprise-authentication baseline)",
            "Local Outlier Factor (unlabeled LANL enterprise-authentication baseline)",
            "Calibrated Isolation Forest + Local Outlier Factor rank ensemble",
            "Histogram Gradient Boosting (uses earlier red-team labels where available)",
        ],
        "research_dataset": "IAM-UEBA cloud IAM events (session-mismatch proxy labels) and LANL enterprise authentication are separate offline experiments",
        "research_evaluation": "The IAM-UEBA benchmark is available on the Research evaluation page. Its mismatch labels are not confirmed attacks and it does not validate live browser-session authorization.",
        "live_accuracy": None,
        "live_accuracy_note": "Experimental only: IAM-UEBA mismatch-proxy results are shown separately and do not establish live browser-session attack accuracy. Live detection quality and false-challenge rate remain unknown.",
    }


@app.get("/api/research/report")
def research_report(row=Depends(_require_evaluated_session)):
    controlled_policy = evaluate_controlled_policy()
    try:
        iam_ueba_benchmark = json.loads(IAM_UEBA_REPORT.read_text(encoding="utf-8"))
    except FileNotFoundError:
        iam_ueba_benchmark = {
            "status": "not_run",
            "dataset": "IAM-UEBA Dataset",
            "dataset_doi": "10.5281/zenodo.22871318",
            "dataset_license": "CC BY 4.0",
            "dataset_source": "https://zenodo.org/records/22871318",
            "required_input": "data/iam_ueba/events.csv",
            "command_example": "./venv/bin/python scripts/download_iam_ueba.py && ./venv/bin/python research/iam_ueba_benchmark.py",
            "message": "Download the official file, verify its checksum, then run the reproducible benchmark. No metrics are prefilled.",
        }
    except (OSError, json.JSONDecodeError):
        logger.exception("Could not read saved IAM-UEBA benchmark report")
        raise HTTPException(status_code=500, detail="Saved IAM-UEBA benchmark report could not be read.")
    try:
        controlled_matrix = json.loads(CONTROLLED_MATRIX_REPORT.read_text(encoding="utf-8"))
    except FileNotFoundError:
        controlled_matrix = None
    except (OSError, json.JSONDecodeError):
        logger.exception("Could not read the saved controlled policy matrix")
        raise HTTPException(status_code=500, detail="Saved controlled policy matrix could not be read.")
    if not RESEARCH_REPORT.is_file():
        return {
            "status": "not_run", "dataset": "LANL auth.txt.gz + redteam.txt.gz",
            "report_path": str(RESEARCH_REPORT), "models": {},
            "required_inputs": [
                {"filename": "auth.txt.gz", "description": "LANL authentication event stream (about 7.2 GB compressed)"},
                {"filename": "redteam.txt.gz", "description": "Matching LANL red-team event markers (about 4.8 KB)"},
            ],
            "official_source": "https://csr.lanl.gov/data/cyber1/",
            "dataset_doi": "10.17021/1179829",
            "dataset_license": "CC0 1.0, as stated by the official LANL dataset page",
            "dataset_scope": "The benchmark evaluates de-identified enterprise Windows authentication events and listed red-team markers. It is not a browser-session dataset and cannot establish ContextLatch web-session accuracy.",
            "dataset_access_note": "The official page currently asks for an email address and intended-use description before showing download links. Request access yourself; after receiving the files, place the original compressed files in the Git-ignored data/lanl/ folder. Only auth.txt.gz and its matching redteam.txt.gz are required.",
            "command_example": "./venv/bin/python research/lanl_benchmark.py --auth data/lanl/auth.txt.gz --redteam data/lanl/redteam.txt.gz",
            "message": "No benchmark report exists because the official source files are not attached. Request the data from LANL, keep the original files unchanged, then run the reproducible command below. No metrics are prefilled.",
            "controlled_policy": controlled_policy,
            "controlled_matrix": controlled_matrix,
            "iam_ueba_benchmark": iam_ueba_benchmark,
        }
    try:
        report = json.loads(RESEARCH_REPORT.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.exception("Could not read saved benchmark report")
        raise HTTPException(status_code=500, detail="Saved benchmark report could not be read.")
    return {"status": "complete", **report, "controlled_policy": controlled_policy, "controlled_matrix": controlled_matrix, "iam_ueba_benchmark": iam_ueba_benchmark}


@app.get("/api/integrations")
def integration_catalog(row=Depends(_require_evaluated_session)):
    wheel_artifact = "dist/contextlatch_session_middleware-0.4.0-py3-none-any.whl"
    return {
        "package": "contextlatch-session-middleware",
        "version": "0.4.0",
        "published": False,
        "installation": 'python -m pip install -e "/absolute/path/to/contextlatch-source"',
        "wheel_artifact": wheel_artifact,
        "wheel_available": (ROOT / wheel_artifact).is_file(),
        "wheel_installation": 'python -m pip install "/absolute/path/to/contextlatch-source/dist/contextlatch_session_middleware-0.4.0-py3-none-any.whl"',
        "public_imports": ["contextlatch.ContextLatchMiddleware", "contextlatch.FlaskContextLatch", "contextlatch.SessionContextGate"],
        "frameworks": ["FastAPI / Starlette (ASGI)", "Flask (WSGI)"],
        "capture_point": "Capture request context and provenance only after the host app's own password and MFA succeed, then persist the updated server-side session record.",
        "enforcement_point": "The shared evidence-aware engine decides STEP_UP 428, RESTRICT 403, or REVOKE 401 before route logic. The optional action_guard hook may add a route-scoped hold after ALLOW; it cannot override the session-level decision.",
        "trusted_signals": ["server peer address", "User-Agent family", "operating-system family", "HTTP/HTTPS scheme"],
        "proxy_note": "Forwarded headers are ignored by default. Configure and validate trusted proxies in the host app before using forwarded client addresses.",
        "evidence_policy": "Evidence-Aware Session Defense policy v2. Provenance categories, freshness, limitations, validation explanations, provenance downgrades, and host-provided route sensitivity qualify the fixed drift score; no numerical confidence is fabricated.",
        "server_session_note": "Resolver must validate the host credential and return a mutable server-side session record. Persist baseline updates; do not expose the baseline in a client-readable session cookie.",
        "partner_demo_url": "/session-lab/",
        "partner_demo_name": "ContextLatch Session Lab",
        "partner_policy_control": "The protected demo host is mounted at /session-lab/ in the same ContextLatch service and browser origin. It reads the effective organization policy through a timestamped HMAC request signature and enforces it before protected route code runs.",
        "attack_lab_url": "/attack-lab/",
        "flask_host_demo_url": None,
        "partner_telemetry": "The mounted local Session Lab sends timestamped HMAC-signed decision summaries. The console stores decision, route label, score, and changed-signal names; it does not receive host session credentials, IP values, raw User-Agent strings, or workspace contents.",
    }


def _agent_tenant_refs(tenant_id):
    with _connect() as db:
        rows = db.execute("SELECT DISTINCT account FROM cl_sessions WHERE tenant_id=?", (tenant_id,)).fetchall()
    return {_agent_account_ref(tenant_id, row["account"]) for row in rows}


@app.get("/api/agent")
def agent_console(request: Request, row=Depends(_require_evaluated_session)):
    _require_role(request, "session:revoke")
    tenant_id = request.session.get("tenant_id", "demo")
    refs = _agent_tenant_refs(tenant_id)
    actions = []
    for item in (_agent_store.queued("pending") + _agent_store.queued("dry_run") +
                 _agent_store.queued("executed")):
        plan = json.loads(item["plan"])
        if plan.get("account") in refs:
            actions.append({"action_id": item["action_id"], "status": item["status"],
                            "mode": item["mode"], "created_at": item["created_at"],
                            "expires_at": item["expires_at"], "plan": plan})
    all_queue = []
    for status in ("pending", "dry_run", "executed", "undone", "rejected", "expired", "failed"):
        all_queue.extend(_agent_store.queued(status))
    tenant_action_ids = {item["action_id"] for item in all_queue
                         if json.loads(item["plan"]).get("account") in refs}
    audit = [item for item in _agent_store.audit_rows(200) if item.get("action_id") in tenant_action_ids]
    with _connect() as db:
        incident_rows = db.execute(
            "SELECT i.*,n.status AS notification_status,n.attempts AS notification_attempts,"
            "n.last_error AS notification_error,n.recipient AS notification_recipient,n.sent_at "
            "FROM cl_incidents i LEFT JOIN cl_incident_notifications n ON n.incident_id=i.incident_id "
            "WHERE i.tenant_id=? ORDER BY i.created_at DESC LIMIT 100",
            (tenant_id,),
        ).fetchall()
    incidents = []
    for item in incident_rows:
        recipient = str(item["notification_recipient"] or "")
        recipient_hint = ""
        if "@" in recipient:
            local, domain = recipient.rsplit("@", 1)
            recipient_hint = (local[:1] + "***@" + domain) if local else "***@" + domain
        incidents.append({
            "incident_id": item["incident_id"], "account": item["account"],
            "severity": item["severity"], "status": item["status"],
            "title": item["title"], "summary": item["summary"],
            "recommendation": item["recommendation"], "triage_source": item["triage_source"],
            "source_event_id": item["source_event_id"],
            "evidence_event_ids": json.loads(item["evidence_event_ids"] or "[]"),
            "signal_names": json.loads(item["signal_names"] or "[]"),
            "ml_evidence": json.loads(item["ml_evidence"] or "{}"),
            "model_score": item["model_score"], "created_at": item["created_at"],
            "updated_at": item["updated_at"], "acknowledged_by": item["acknowledged_by"],
            "acknowledged_at": item["acknowledged_at"],
            "notification": {"status": item["notification_status"] or "missing",
                             "attempts": item["notification_attempts"] or 0,
                             "error_type": item["notification_error"],
                             "recipient_hint": recipient_hint, "sent_at": item["sent_at"]},
        })
    owner_email = _organization_alert_recipient(tenant_id)
    owner_hint = ""
    if owner_email and "@" in owner_email:
        owner_local, owner_domain = owner_email.rsplit("@", 1)
        owner_hint = (owner_local[:1] + "***@" + owner_domain) if owner_local else "***@" + owner_domain
    return {
        "mode": _agent_runtime.mode.value,
        "provider": _agent_runtime.provider.name,
        "enabled": _agent_store.enabled(),
        "monitor_enabled": os.environ.get("CONTEXTLATCH_AGENT_MONITOR", "0").lower() in {"1", "true", "yes"},
        "poll_interval_seconds": 15,
        "burst_count": _agent_runtime.limits.burst_count,
        "burst_window_seconds": _agent_runtime.limits.burst_window_seconds,
        "database_role_configured": _agent_boundary is not None,
        "pending_actions": actions,
        "audit": audit,
        "incidents": incidents,
        "incident_notifications": {
            "smtp_configured": _notification_smtp_configured(),
            "delivery": "SMTP over TLS" if _notification_smtp_configured() else "Waiting for SMTP configuration",
            "recipient": owner_hint or "No real owner email configured",
            "email_content": "Incident summary and audit event references only; no cookies, raw IPs, or authenticator codes",
        },
        "storage_boundary": ("The agent connects with a separate PostgreSQL login that can execute only fixed SECURITY DEFINER routines; it has no direct table privileges. Queue and append-only agent audit use a separate local SQLite file. The model has no database connection." if _agent_boundary else "SQLite local mode is dry_run only. SQLite cannot enforce database roles. Configure a separate PostgreSQL login and install scripts/postgres_agent_role.sql before enabling supervised or autonomous actions."),
    }


@app.post("/api/incidents/{incident_id}/acknowledge")
def acknowledge_incident(incident_id: str, request: Request,
                         row=Depends(_require_evaluated_session),
                         x_csrf_token: str = Header(default="")):
    tenant_id, _org_id, _user_id, _role = _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    now = time.time()
    with _connect() as db:
        result = db.execute(
            "UPDATE cl_incidents SET status='acknowledged',acknowledged_by=?,acknowledged_at=?,updated_at=? "
            "WHERE incident_id=? AND tenant_id=? AND status='open'",
            (request.session.get("account", "operator"), now, now, incident_id, tenant_id),
        )
    if result.rowcount != 1:
        raise HTTPException(status_code=404, detail="Open incident not found for this organization.")
    _event(row["sid_hash"], "Security incident acknowledged", None, None,
           {"incident_id": incident_id}, tenant_id)
    return {"status": "acknowledged", "incident_id": incident_id}


@app.post("/api/agent/run")
def agent_run(request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    if _agent_runtime.mode != AgentMode.DRY_RUN:
        _require_recent_verification(row)
    return {"outcomes": _agent_poll_once(request.session.get("tenant_id", "demo"))}


@app.post("/api/agent/actions/{action_id}/approve")
def agent_approve(action_id: str, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    item = next((value for value in _agent_store.queued("pending") if value["action_id"] == action_id), None)
    refs = _agent_tenant_refs(request.session.get("tenant_id", "demo"))
    if not item or json.loads(item["plan"]).get("account") not in refs:
        raise HTTPException(status_code=404, detail="Action not found.")
    try:
        return _agent_runtime.approve(action_id, authenticated=True, csrf_valid=True, recent_totp=True)
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/agent/actions/{action_id}/reject")
def agent_reject(action_id: str, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    item = next((value for value in _agent_store.queued("pending") if value["action_id"] == action_id), None)
    refs = _agent_tenant_refs(request.session.get("tenant_id", "demo"))
    if not item or json.loads(item["plan"]).get("account") not in refs:
        raise HTTPException(status_code=404, detail="Action not found.")
    try:
        return _agent_runtime.reject(action_id, authenticated=True, csrf_valid=True, recent_totp=True)
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/agent/actions/{action_id}/undo")
def agent_undo(action_id: str, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    item = next((value for value in _agent_store.queued("executed") if value["action_id"] == action_id), None)
    refs = _agent_tenant_refs(request.session.get("tenant_id", "demo"))
    if not item or json.loads(item["plan"]).get("account") not in refs:
        raise HTTPException(status_code=404, detail="Action not found.")
    try:
        return _agent_runtime.undo_action(action_id, authenticated=True, csrf_valid=True, recent_totp=True)
    except (ValueError, PermissionError, RuntimeError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/agent/kill-switch")
def agent_kill_switch(body: AgentSwitchBody, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _require_role(request, "session:revoke")
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    _agent_store.switch(body.enabled)
    return {"enabled": _agent_store.enabled()}


@app.get("/api/policy")
def get_policy(row=Depends(_require_evaluated_session)):
    return _policy_config(row["tenant_id"] if "tenant_id" in row.keys() else "demo")


@app.put("/api/policy")
def update_policy(body: PolicyBody, request: Request, row=Depends(_require_evaluated_session), x_csrf_token: str = Header(default="")):
    _csrf(request, x_csrf_token)
    _require_recent_verification(row)
    if body.allow_below >= body.step_up_below:
        raise HTTPException(status_code=422, detail="allow_below must be lower than step_up_below.")
    allowed_weights = set(DEFAULT_POLICY["weights"])
    if set(body.weights) != allowed_weights or any(not math.isfinite(value) or value < 0 for value in body.weights.values()):
        raise HTTPException(status_code=422, detail="Weights must be non-negative finite values for every configured context signal.")
    if abs(sum(body.weights.values()) - 1.0) > 1e-6:
        raise HTTPException(status_code=422, detail="Weights must sum to exactly 1.0 (100%).")
    now = time.time()
    serialized = json.dumps(body.weights, separators=(",", ":"), sort_keys=True)
    rules = [item.model_dump() if hasattr(item, "model_dump") else item.dict() for item in body.route_rules]
    normalized_rules = []
    for item in rules:
        path = item["path_prefix"]
        if ".." in path.split("/") or "//" in path or "?" in path or "#" in path:
            raise HTTPException(status_code=422, detail="Route path prefixes must be normalized paths without query strings or traversal segments.")
        item["path_prefix"] = path.rstrip("/") or "/"
        normalized_rules.append(item)
    seen_rules = set()
    for item in normalized_rules:
        key = (item["method"], item["path_prefix"])
        if key in seen_rules:
            raise HTTPException(status_code=422, detail="Each method and path-prefix pair can appear only once.")
        seen_rules.add(key)
    serialized_rules = json.dumps(normalized_rules, separators=(",", ":"), sort_keys=True)
    tenant_id = request.session.get("tenant_id", "demo")
    _policy_config(tenant_id)  # Create the tenant's default row before updating it.
    with _connect() as db:
        updated = db.execute(
            "UPDATE cl_tenant_policies SET allow_below=?,step_up_below=?,weights=?,route_rules=?,updated_at=? WHERE tenant_id=?",
            (body.allow_below, body.step_up_below, serialized, serialized_rules, now, tenant_id),
        )
        if updated.rowcount != 1:
            raise HTTPException(status_code=500, detail="Could not persist this organization's policy.")
    _event(row["sid_hash"], "Risk policy updated", "ALLOW", detail={"allow_below": body.allow_below, "step_up_below": body.step_up_below, "weights": body.weights, "route_rules": normalized_rules}, tenant_id=tenant_id)
    return {"allow_below": body.allow_below, "step_up_below": body.step_up_below, "weights": body.weights, "route_rules": normalized_rules, "updated_at": now}


@app.post("/api/session/step-up/dismiss")
def dismiss_step_up(request: Request, row=Depends(_require_session), x_csrf_token: str = Header(default="")):
    """Count an explicit dismissal; three dismissals revoke this session."""
    _csrf(request, x_csrf_token)
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        if DATABASE_ENGINE == "postgresql":
            db.execute("SELECT sid_hash FROM cl_sessions WHERE sid_hash=? AND tenant_id=? FOR UPDATE", (row["sid_hash"], tenant_id))
        db.execute(
            "UPDATE cl_sessions SET step_up_close_count=step_up_close_count+1 WHERE sid_hash=? AND tenant_id=? AND revoked=0 AND step_up_pending=1",
            (row["sid_hash"], tenant_id),
        )
        state = db.execute(
            "SELECT step_up_pending,step_up_close_count FROM cl_sessions WHERE sid_hash=? AND tenant_id=?",
            (row["sid_hash"], tenant_id),
        ).fetchone()
        attempts = int(state["step_up_close_count"] or 0) if state else 0
        revoked = bool(state and state["step_up_pending"] and attempts >= 3)
        if revoked:
            db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=? AND tenant_id=?", (row["sid_hash"], tenant_id))
    if state and state["step_up_pending"]:
        if revoked:
            request.session.clear()
            _event(row["sid_hash"], "Session revoked after repeated step-up dismissals", "REVOKE", 1.0,
                   {"dismissals": attempts, "limit": 3}, tenant_id)
        else:
            _event(row["sid_hash"], "Required step-up dismissed", "STEP_UP", detail={"dismissals": attempts, "remaining": 3 - attempts}, tenant_id=tenant_id)
    response = {"dismissed": True, "step_up_pending": bool(state and state["step_up_pending"]),
                "close_attempts": attempts, "revoked": revoked}
    if revoked:
        request.session.clear()
    return response


@app.post("/api/session/verify")
def verify_step_up(body: CodeBody, request: Request, response: Response, row=Depends(_require_session), x_csrf_token: str = Header(default="")):
    _csrf(request, x_csrf_token)
    account = row["account"]
    _check_limited("stepup:" + account)
    org_id = request.session.get("org_id")
    user_id = request.session.get("user_id")
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    if body.hold_id:
        with _connect() as db:
            pending_hold = db.execute(
                """SELECT 1 FROM cl_action_holds WHERE hold_id=? AND sid_hash=? AND tenant_id=?
                   AND approved_at IS NULL AND consumed_at IS NULL AND expires_at>?""",
                (body.hold_id, row["sid_hash"], tenant_id, time.time()),
            ).fetchone()
        if pending_hold is None:
            raise HTTPException(status_code=409, detail={
                "code": "SENSITIVE_ACTION_HOLD_EXPIRED",
                "message": "That paused action expired or was already used. Retry the action to request a new verification.",
            })
    if not org_id or not user_id or not identity_service.verify_totp(org_id, user_id, body.code, purpose="stepup"):
        failure_count = _record_failure("stepup:" + account)
        with _connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if DATABASE_ENGINE == "postgresql":
                db.execute("SELECT sid_hash FROM cl_sessions WHERE sid_hash=? AND tenant_id=? FOR UPDATE", (row["sid_hash"], tenant_id))
            db.execute(
                "UPDATE cl_sessions SET step_up_failure_count=step_up_failure_count+1 WHERE sid_hash=? AND tenant_id=? AND revoked=0",
                (row["sid_hash"], tenant_id),
            )
            state = db.execute(
                "SELECT step_up_failure_count FROM cl_sessions WHERE sid_hash=? AND tenant_id=?",
                (row["sid_hash"], tenant_id),
            ).fetchone()
            attempts = int(state["step_up_failure_count"] or 0) if state else failure_count
            revoked = attempts >= 3
            if revoked:
                db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=? AND tenant_id=?", (row["sid_hash"], tenant_id))
        if revoked:
            request.session.clear()
            _event(row["sid_hash"], "Session revoked after repeated failed authenticator checks", "REVOKE", 1.0,
                   {"failed_codes": attempts, "limit": 3}, tenant_id)
            raise HTTPException(status_code=401, detail={"code": "SESSION_REVOKED", "message": "This session was revoked after three failed authenticator checks. Sign in again."})
        _event(row["sid_hash"], "Authenticator check failed", "STEP_UP", detail={"code_stored": False, "failed_codes": attempts, "remaining": 3 - attempts}, tenant_id=tenant_id)
        raise HTTPException(status_code=401, detail="Authenticator code is incorrect, expired, or already used.")
    _clear_failure("stepup:" + account)
    context = _context(request)
    evidence = _context_evidence(context)
    now = time.time()
    tenant_id = row["tenant_id"] if "tenant_id" in row.keys() else "demo"
    with _connect() as db:
        db.execute("BEGIN IMMEDIATE")
        updated = db.execute(
            "UPDATE cl_sessions SET baseline=?,baseline_evidence=?,last_seen=?,verified_at=?,step_up_pending=0,step_up_close_count=0,step_up_failure_count=0,agent_reauth_action_id=NULL WHERE sid_hash=? AND tenant_id=? AND revoked=0",
            (json.dumps(context, separators=(",", ":")), json.dumps(evidence, separators=(",", ":")), now, now, row["sid_hash"], tenant_id),
        )
        if updated.rowcount == 1 and body.hold_id:
            approved = db.execute(
                """UPDATE cl_action_holds SET approved_at=?
                   WHERE hold_id=? AND sid_hash=? AND tenant_id=? AND approved_at IS NULL
                     AND consumed_at IS NULL AND expires_at>?""",
                (now, body.hold_id, row["sid_hash"], tenant_id, now),
            )
            if approved.rowcount != 1:
                raise HTTPException(status_code=409, detail={
                    "code": "SENSITIVE_ACTION_HOLD_EXPIRED",
                    "message": "The paused action expired during verification. Retry it to request a new check.",
                })
    if updated.rowcount != 1:
        request.session.clear()
        raise HTTPException(status_code=401, detail={"code": "SESSION_REVOKED", "message": "This session is no longer active. Sign in again."})
    _record_model_observation(
        request,
        account,
        context,
        context,
        "authenticator_verified_step_up",
    )
    request.session["verified_at"] = now
    _event(row["sid_hash"], "Step-up verified; baseline refreshed", "ALLOW", 0.0, {"signals": list(context.keys()), "policy_version": EVIDENCE_VERSION, "evidence": evidence}, tenant_id)
    response.headers["Cache-Control"] = "no-store"
    return {"verified": True, "action_approved": bool(body.hold_id),
            "message": "Authenticator check passed. The current request context is now the session baseline."}


@app.post("/api/session/end")
def end_session(request: Request, row=Depends(_require_session), x_csrf_token: str = Header(default="")):
    _csrf(request, x_csrf_token)
    with _connect() as db:
        db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=?", (row["sid_hash"],))
    _event(row["sid_hash"], "Session ended by user", "REVOKE", 1.0)
    request.session.clear()
    return {"ended": True}


@app.post("/api/auth/logout")
def logout(request: Request, x_csrf_token: str = Header(default="")):
    _csrf(request, x_csrf_token)
    if request.session.get("sid"):
        with _connect() as db:
            db.execute("UPDATE cl_sessions SET revoked=1 WHERE sid_hash=?", (_sid_hash(request.session["sid"]),))
    request.session.clear()
    return {"signed_out": True}


@app.get("/api/events.csv")
def export_events(request: Request, row=Depends(_require_session)):
    if time.time() - row["verified_at"] > 300:
        raise HTTPException(status_code=403, detail="Verify with your authenticator before exporting recent events.")
    with _connect() as db:
        events = db.execute("SELECT created_at,event_type,decision,score,detail FROM cl_events WHERE sid_hash=? ORDER BY event_id ASC", (row["sid_hash"],)).fetchall()
    lines = ["timestamp,event,decision,score,details"]
    for event in events:
        values = [datetime.fromtimestamp(event["created_at"], timezone.utc).isoformat(), event["event_type"], event["decision"] or "", "" if event["score"] is None else str(event["score"]), event["detail"]]
        lines.append(",".join('"' + value.replace('"', '""') + '"' for value in values))
    return Response("\n".join(lines) + "\n", media_type="text/csv", headers={"Content-Disposition": "attachment; filename=contextlatch-events.csv", "Cache-Control": "no-store"})


@app.get("/api/backup")
def export_database_backup(row=Depends(_require_session)):
    _require_recent_verification(row)
    is_postgres = DATABASE_ENGINE == "postgresql"
    descriptor, backup_path = tempfile.mkstemp(prefix="contextlatch-backup-", suffix=".dump" if is_postgres else ".sqlite3")
    os.close(descriptor)
    try:
        _event(
            row["sid_hash"],
            "database_backup_requested",
            detail={"format": "postgresql-custom" if is_postgres else "sqlite", "scope": "application database"},
        )
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        if is_postgres:
            pg_dump = shutil.which("pg_dump")
            pg_restore = shutil.which("pg_restore")
            if not pg_dump or not pg_restore:
                raise RuntimeError("PostgreSQL backup requires pg_dump and pg_restore to be installed on the application host.")
            from psycopg.conninfo import conninfo_to_dict
            connection_info = conninfo_to_dict(DATABASE_URL)
            pg_environment = os.environ.copy()
            for key, variable in (("host", "PGHOST"), ("port", "PGPORT"), ("dbname", "PGDATABASE"),
                                  ("user", "PGUSER"), ("password", "PGPASSWORD"), ("sslmode", "PGSSLMODE"),
                                  ("sslrootcert", "PGSSLROOTCERT"), ("sslcert", "PGSSLCERT"), ("sslkey", "PGSSLKEY")):
                if connection_info.get(key):
                    pg_environment[variable] = str(connection_info[key])
            dump = subprocess.run(
                [pg_dump, "--no-password", "--format=custom", "--no-owner", "--no-acl", "--file", backup_path],
                env=pg_environment, capture_output=True, text=True, timeout=120,
            )
            if dump.returncode != 0:
                raise RuntimeError("PostgreSQL backup command failed.")
            listing = subprocess.run(
                [pg_restore, "--list", backup_path], capture_output=True, text=True, timeout=30,
            )
            if listing.returncode != 0 or not listing.stdout.strip():
                raise RuntimeError("PostgreSQL backup archive validation failed.")
            filename = f"contextlatch-backup-{timestamp}.dump"
            media_type = "application/octet-stream"
        else:
            with _connect() as source, sqlite3.connect(backup_path) as destination:
                source.backup(destination)
                integrity = destination.execute("PRAGMA quick_check").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise sqlite3.DatabaseError("SQLite backup integrity check failed.")
            filename = f"contextlatch-backup-{timestamp}.sqlite3"
            media_type = "application/vnd.sqlite3"
        return FileResponse(
            backup_path,
            media_type=media_type,
            filename=filename,
            headers={"Cache-Control": "no-store"},
            background=BackgroundTask(os.unlink, backup_path),
        )
    except (OSError, RuntimeError, subprocess.SubprocessError) + DATABASE_ERRORS:
        try:
            os.unlink(backup_path)
        except FileNotFoundError:
            pass
        logger.exception("Could not create an integrity-checked database backup")
        detail = "PostgreSQL backup tools are unavailable or the archive could not be verified." if is_postgres else "Could not create a consistent database backup. See the local server log."
        raise HTTPException(status_code=503, detail=detail)


# Keep product views inside one service and register mounts before the
# single-page-app fallback so child routes receive their own requests.
from attack_lab.app import app as _attack_lab_app
from examples.session_lab import app as _session_lab_app


class _IsolatedChildSession:
    """Keep a mounted host app's Starlette session separate from the console.

    Both apps use ``scope['session']`` internally. The child's session
    middleware must not replace the parent session before the parent signs its
    own response cookie.
    """

    def __init__(self, child):
        self.child = child

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or "session" not in scope:
            await self.child(scope, receive, send)
            return
        parent_session = scope["session"]

        async def restore_parent_session(message):
            if message.get("type") == "http.response.start":
                scope["session"] = parent_session
            await send(message)

        try:
            await self.child(scope, receive, restore_parent_session)
        finally:
            scope["session"] = parent_session


app.mount("/session-lab", _IsolatedChildSession(_session_lab_app), name="session-lab")
app.mount("/attack-lab", _attack_lab_app, name="attack-lab")

if STATIC_DIR.exists() and (STATIC_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")

if STATIC_DIR.exists() and (STATIC_DIR / "index.html").exists():
    @app.get("/{path:path}")
    def frontend(path: str):
        candidate = STATIC_DIR / path
        if path and candidate.is_file() and STATIC_DIR in candidate.resolve().parents:
            return FileResponse(candidate)
        return FileResponse(STATIC_DIR / "index.html")
