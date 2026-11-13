"""Independent ContextLatch host application for an end-to-end session lab.

The lab owns its login, TOTP verification, server-side session storage, and
protected workspace action. ContextLatch policy is read from the main console
over a narrow HMAC-authenticated control endpoint. Decisions are enforced by
the middleware here and minimized signed summaries are sent back to the
console's Partner app events page.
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
import sqlite3
import ssl
import struct
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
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
    UserVerificationRequirement,
)

from contextlatch import ContextLatchMiddleware, SessionContextGate
from contextlatch_core.integration import observe_request_evidence
from contextlatch_core.partner_telemetry import partner_control_signature, partner_secret
from backend.iam_ueba_live import IAMUEBALiveScorer


logger = logging.getLogger("contextlatch.session-lab")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", PROJECT_ROOT / "instance"))
DATABASE = Path(os.environ.get("CONTEXTLATCH_LAB_DATABASE", INSTANCE / "session-lab.sqlite3"))
CONTROL_URL = os.environ.get("CONTEXTLATCH_CONTROL_URL", "http://127.0.0.1:8000").rstrip("/")
CONTROL_POLICY_PATH = "/api/partner/policy"
CONTROL_APP_ID = "context-lab"
DEMO_USERNAME = os.environ.get("CONTEXTLATCH_LAB_USERNAME", "demo-analyst")
DEMO_PASSWORD = os.environ.get("CONTEXTLATCH_LAB_PASSWORD", "context-lab-only")
COOKIE_KEY = os.environ.get("CONTEXTLATCH_LAB_COOKIE_KEY")
COOKIE_KEY_PATH = INSTANCE / "session-lab-cookie.secret"
TOTP_SECRET_PATH = INSTANCE / "session-lab-totp.secret"
if COOKIE_KEY and len(COOKIE_KEY) < 32:
    raise RuntimeError("CONTEXTLATCH_LAB_COOKIE_KEY must contain at least 32 characters.")


def _private_secret(path, generator):
    INSTANCE.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        value = path.read_text(encoding="ascii").strip()
    else:
        value = generator()
        try:
            os.write(descriptor, value.encode("ascii"))
        finally:
            os.close(descriptor)
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    return value


if not COOKIE_KEY:
    COOKIE_KEY = _private_secret(COOKIE_KEY_PATH, lambda: secrets.token_urlsafe(48))
if len(COOKIE_KEY) < 32:
    raise RuntimeError("The stored session-lab cookie signing key is invalid.")
TOTP_SECRET = _private_secret(
    TOTP_SECRET_PATH,
    lambda: base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("="),
)
DATABASE.parent.mkdir(parents=True, exist_ok=True)


def _connect():
    database = sqlite3.connect(str(DATABASE), timeout=10)
    database.row_factory = sqlite3.Row
    for path in (DATABASE, Path(str(DATABASE) + "-wal"), Path(str(DATABASE) + "-shm")):
        try:
            if path.exists():
                os.chmod(path, 0o600)
        except OSError:
            logger.warning("Could not restrict permissions on local Session Lab storage file %s", path)
    return database


with _connect() as database:
    database.execute("PRAGMA journal_mode=WAL")
    database.execute(
        """CREATE TABLE IF NOT EXISTS lab_sessions (
            sid_hash TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            created_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            step_up_pending INTEGER NOT NULL DEFAULT 0,
            step_up_failures INTEGER NOT NULL DEFAULT 0,
            step_up_dismissals INTEGER NOT NULL DEFAULT 0
        )"""
    )
    database.execute(
        """CREATE TABLE IF NOT EXISTS lab_authenticator (
            username TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        )"""
    )
    database.execute(
        "INSERT OR IGNORE INTO lab_authenticator(username,last_counter) VALUES(?,?)",
        (DEMO_USERNAME, -1),
    )
    session_columns = {row[1] for row in database.execute("PRAGMA table_info(lab_sessions)")}
    if "step_up_pending" not in session_columns:
        database.execute("ALTER TABLE lab_sessions ADD COLUMN step_up_pending INTEGER NOT NULL DEFAULT 0")
    if "step_up_failures" not in session_columns:
        database.execute("ALTER TABLE lab_sessions ADD COLUMN step_up_failures INTEGER NOT NULL DEFAULT 0")
    if "step_up_dismissals" not in session_columns:
        database.execute("ALTER TABLE lab_sessions ADD COLUMN step_up_dismissals INTEGER NOT NULL DEFAULT 0")
    database.execute(
        """CREATE TABLE IF NOT EXISTS lab_decisions (
            event_id TEXT PRIMARY KEY,
            route TEXT NOT NULL,
            decision TEXT NOT NULL,
            score REAL NOT NULL,
            changed_signals TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            policy_updated_at REAL,
            created_at REAL NOT NULL,
            delivered_at REAL,
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT,
            ml_score REAL,
            ml_model TEXT,
            ml_status TEXT
        )"""
    )
    decision_columns = {row[1] for row in database.execute("PRAGMA table_info(lab_decisions)")}
    for column, sql_type in (("ml_score", "REAL"), ("ml_model", "TEXT"), ("ml_status", "TEXT")):
        if column not in decision_columns:
            database.execute("ALTER TABLE lab_decisions ADD COLUMN {} {}".format(column, sql_type))
    database.execute("CREATE INDEX IF NOT EXISTS lab_decisions_created_idx ON lab_decisions(created_at DESC)")
    database.execute(
        """CREATE TABLE IF NOT EXISTS lab_actions (
            action_id TEXT PRIMARY KEY,
            sid_hash TEXT NOT NULL,
            action TEXT NOT NULL,
            decision_event_id TEXT NOT NULL,
            created_at REAL NOT NULL
        )"""
    )
    database.execute(
        """CREATE TABLE IF NOT EXISTS lab_passkeys (
            credential_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            public_key BLOB NOT NULL,
            sign_count INTEGER NOT NULL DEFAULT 0,
            transports TEXT NOT NULL DEFAULT '[]',
            created_at REAL NOT NULL
        )"""
    )


def _sid_hash(sid):
    return hmac.new(COOKIE_KEY.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _totp_counter(code):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    key = base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
    current = int(time.time() // 30)
    for counter in (current - 1, current, current + 1):
        if counter < 0:
            continue
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        if hmac.compare_digest("%06d" % (number % 1_000_000), code):
            return counter
    return None


def _valid_totp(code):
    counter = _totp_counter(code)
    if counter is None:
        return False
    with _connect() as database:
        row = database.execute(
            "SELECT last_counter FROM lab_authenticator WHERE username=?", (DEMO_USERNAME,)
        ).fetchone()
        if not row or counter <= row["last_counter"]:
            return False
        database.execute(
            "UPDATE lab_authenticator SET last_counter=? WHERE username=?",
            (counter, DEMO_USERNAME),
        )
    return True


class PolicyBridgeError(RuntimeError):
    pass


class ConsolePolicyBridge:
    """Fetch, authenticate, validate, and briefly cache the console policy."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cached = None
        self._cached_at = 0.0
        self.cache_seconds = 1.0

    @staticmethod
    def _validate(payload):
        if not isinstance(payload, dict) or payload.get("app_id") != CONTROL_APP_ID:
            raise PolicyBridgeError("The ContextLatch console returned an unexpected app identity.")
        policy = payload.get("policy")
        if not isinstance(policy, dict):
            raise PolicyBridgeError("The ContextLatch console response did not include a policy.")
        weights = policy.get("weights")
        expected = set(SessionContextGate.EXTENDED_WEIGHTS)
        if not isinstance(weights, dict) or set(weights) != expected:
            raise PolicyBridgeError("The console policy has an unsupported signal set.")
        try:
            normalized = {key: float(value) for key, value in weights.items()}
            allow_below = float(policy["allow_below"])
            step_up_below = float(policy["step_up_below"])
            updated_at = float(policy["updated_at"])
        except (KeyError, TypeError, ValueError) as error:
            raise PolicyBridgeError("The console policy contains invalid numeric values.") from error
        if any(not math.isfinite(value) or value < 0 for value in normalized.values()):
            raise PolicyBridgeError("The console policy contains invalid signal weights.")
        if abs(sum(normalized.values()) - 1.0) > 1e-6:
            raise PolicyBridgeError("The console policy signal weights do not total 100%.")
        if not (math.isfinite(allow_below) and math.isfinite(step_up_below)
                and 0 <= allow_below < step_up_below <= 1):
            raise PolicyBridgeError("The console policy thresholds are invalid.")
        if not math.isfinite(updated_at):
            raise PolicyBridgeError("The console policy timestamp is invalid.")
        rules = policy.get("route_rules", [])
        if not isinstance(rules, list) or any(
            not isinstance(rule, dict)
            or rule.get("method") not in {"*", "GET", "POST", "PUT", "PATCH", "DELETE"}
            or not isinstance(rule.get("path_prefix"), str)
            or not rule["path_prefix"].startswith("/")
            or rule.get("sensitivity") not in {"low", "normal", "high", "critical"}
            for rule in rules
        ):
            raise PolicyBridgeError("The console policy route rules are invalid.")
        return {
            "allow_below": allow_below,
            "step_up_below": step_up_below,
            "weights": normalized,
            "route_rules": rules,
            "updated_at": updated_at,
            "policy_version": str(payload.get("policy_version", "unknown")),
            "tenant_id": str(payload.get("tenant_id", "demo")),
            "organization_control": payload.get("organization_control") if isinstance(payload.get("organization_control"), dict) else {"control_mode": "monitor", "control_version": 1},
        }

    def get(self, force=False):
        with self._lock:
            now = time.monotonic()
            if not force and self._cached and now - self._cached_at < self.cache_seconds:
                return dict(self._cached)
            timestamp = str(int(time.time()))
            signature = partner_control_signature(
                timestamp, "GET", CONTROL_POLICY_PATH, CONTROL_APP_ID
            )
            request = urllib.request.Request(
                CONTROL_URL + CONTROL_POLICY_PATH,
                headers={
                    "X-ContextLatch-Timestamp": timestamp,
                    "X-ContextLatch-Signature": signature,
                    "X-ContextLatch-App": CONTROL_APP_ID,
                    "Accept": "application/json",
                },
                method="GET",
            )
            tls_context = None
            certfile = os.environ.get("CONTEXTLATCH_TLS_CERTFILE")
            if CONTROL_URL.startswith("https://") and certfile:
                tls_context = ssl.create_default_context(cafile=certfile)
            try:
                with urllib.request.urlopen(request, timeout=2, context=tls_context) as response:
                    raw = response.read(16_384)
                    payload = json.loads(raw.decode("utf-8"))
            except (OSError, urllib.error.URLError, TimeoutError, ValueError) as error:
                self._cached = None
                self._cached_at = 0.0
                raise PolicyBridgeError("The main ContextLatch console is not reachable for policy sync.") from error
            policy = self._validate(payload)
            self._cached = policy
            self._cached_at = time.monotonic()
            return dict(policy)

    def acknowledge_control(self, version, status="applied", message=""):
        payload = json.dumps({"control_version": int(version), "status": status, "message": str(message)[:240]}, separators=(",", ":"), sort_keys=True).encode("utf-8")
        timestamp = str(int(time.time()))
        signature = hmac.new(partner_secret(), timestamp.encode("ascii") + b"." + payload, hashlib.sha256).hexdigest()
        request = urllib.request.Request(
            CONTROL_URL + "/api/partner/control-ack", data=payload, method="POST",
            headers={"Content-Type": "application/json", "X-ContextLatch-Timestamp": timestamp, "X-ContextLatch-Signature": signature},
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            return json.loads(response.read(4096).decode("utf-8"))


policy_bridge = ConsolePolicyBridge()
dataset_scorer = IAMUEBALiveScorer(PROJECT_ROOT / "models" / "iam_ueba_session_mismatch_model.joblib")
capture_gate = SessionContextGate(enable_client_sensor=True)
app = FastAPI(title="ContextLatch Session Lab", version="1.0.0")


class LabGate:
    """Use the current signed console policy for the middleware decision."""

    @staticmethod
    def evaluate_evidence(host_session, current_context, evidence, sensitivity="normal"):
        policy = host_session.get("_contextlatch_console_policy")
        if not policy:
            return {
                "decision": "RESTRICT",
                "risk": "HIGH",
                "score": 0.0,
                "changes": [],
                "signals": [],
                "sensitivity": sensitivity,
                "reason_codes": ["CENTRAL_POLICY_UNAVAILABLE"],
                "policy_version": "unavailable",
            }
        evaluator = SessionContextGate(
            weights=policy["weights"],
            allow_below=policy["allow_below"],
            step_up_below=policy["step_up_below"],
            enable_client_sensor=True,
        )
        decision = evaluator.evaluate_evidence(
            host_session, current_context, evidence, sensitivity=sensitivity
        )
        baseline = host_session.get("_contextlatch", {}).get("baseline", {})
        decision["dataset_model"] = dataset_scorer.score(current_context, [baseline] if baseline else [])
        decision["console_policy_updated_at"] = policy["updated_at"]
        decision["console_policy_version"] = policy["policy_version"]
        return decision


def _route_name(path):
    return "session.check" if path == "/api/lab/check" else "workspace.open"


def _app_path(request):
    """Return the child application's path when served under an ASGI mount."""
    path = request.url.path
    mount_prefix = "/session-lab"
    if path == mount_prefix:
        return "/"
    if path.startswith(mount_prefix + "/"):
        return path[len(mount_prefix):]
    return path


def _telemetry_payload(row):
    return {
        "event_id": row["event_id"],
        "app_id": CONTROL_APP_ID,
        "route": row["route"],
        "decision": row["decision"],
        "score": float(row["score"]),
        "changed_signals": json.loads(row["changed_signals"]),
        "ml_score": float(row["ml_score"]) if row["ml_score"] is not None else None,
        "ml_model": row["ml_model"],
        "ml_status": row["ml_status"],
        "ml_score": float(row["ml_score"]) if row["ml_score"] is not None else None,
        "ml_model": row["ml_model"],
        "ml_status": row["ml_status"],
    }


def _post_telemetry(payload):
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = hmac.new(
        partner_secret(), timestamp.encode("ascii") + b"." + body, hashlib.sha256
    ).hexdigest()
    request = urllib.request.Request(
        CONTROL_URL + "/api/partner/events",
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-ContextLatch-Timestamp": timestamp,
            "X-ContextLatch-Signature": signature,
        },
        method="POST",
    )
    tls_context = None
    certfile = os.environ.get("CONTEXTLATCH_TLS_CERTFILE")
    if CONTROL_URL.startswith("https://") and certfile:
        tls_context = ssl.create_default_context(cafile=certfile)
    try:
        with urllib.request.urlopen(request, timeout=2, context=tls_context) as response:
            response_data = json.loads(response.read(4096).decode("utf-8"))
        if not response_data.get("accepted"):
            return False, "The console did not accept the signed event."
        return True, None
    except (OSError, urllib.error.URLError, TimeoutError, ValueError) as error:
        return False, str(error)[:240]


def _flush_outbox(limit=10):
    with _connect() as database:
        pending = database.execute(
            "SELECT * FROM lab_decisions WHERE delivered_at IS NULL ORDER BY created_at LIMIT ?",
            (limit,),
        ).fetchall()
    delivered = 0
    for row in pending:
        success, error = _post_telemetry(_telemetry_payload(row))
        with _connect() as database:
            if success:
                database.execute(
                    "UPDATE lab_decisions SET delivered_at=?,attempts=attempts+1,last_error=NULL WHERE event_id=?",
                    (time.time(), row["event_id"]),
                )
                delivered += 1
            else:
                database.execute(
                    "UPDATE lab_decisions SET attempts=attempts+1,last_error=? WHERE event_id=?",
                    (error, row["event_id"]),
                )
    return delivered


async def _report_decision(request, host_session, decision):
    allowed_signals = {"ip", "browser", "operating_system", "transport"}
    changed = [name for name in decision.get("changes", []) if name in allowed_signals]
    event_id = uuid.uuid4().hex
    request.state.contextlatch_event_id = event_id
    policy = host_session.get("_contextlatch_console_policy") or {}
    with _connect() as database:
        database.execute(
            """INSERT INTO lab_decisions
               (event_id,route,decision,score,changed_signals,sensitivity,policy_updated_at,created_at,ml_score,ml_model,ml_status)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (
                event_id,
                _route_name(_app_path(request)),
                decision.get("decision", "RESTRICT"),
                float(decision.get("score", 0.0)),
                json.dumps(changed, separators=(",", ":")),
                decision.get("sensitivity", "normal"),
                policy.get("updated_at"),
                time.time(),
                (decision.get("dataset_model") or {}).get("score"),
                (decision.get("dataset_model") or {}).get("model"),
                (decision.get("dataset_model") or {}).get("status"),
            ),
        )
        if decision.get("decision") == "STEP_UP":
            database.execute(
                "UPDATE lab_sessions SET step_up_pending=1 WHERE sid_hash=? AND revoked=0",
                (host_session["id"],),
            )
    await asyncio.to_thread(_flush_outbox, 1)


async def _resolve_host_session(request):
    sid = request.session.get("sid")
    if not sid:
        return None
    sid_hash = _sid_hash(sid)
    with _connect() as database:
        row = database.execute(
            "SELECT * FROM lab_sessions WHERE sid_hash=?", (sid_hash,)
        ).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        return None
    record = {
        "id": sid_hash,
        **json.loads(row["state"]),
        "_lab_step_up_pending": bool(row["step_up_pending"]),
    }
    try:
        policy = await asyncio.to_thread(policy_bridge.get)
    except PolicyBridgeError:
        policy = None
    record["_contextlatch_console_policy"] = policy
    request.state.contextlatch_console_policy = policy
    request.state.contextlatch_host_sid = sid_hash
    return record


def _organization_control(request):
    policy = getattr(request.state, "contextlatch_console_policy", None) or {}
    control = policy.get("organization_control") or {"control_mode": "monitor", "control_version": 1}
    version = int(control.get("control_version", 1))
    if control.get("control_mode") == "step_up" and request.session.get("org_step_up_version") == version:
        return {"control_mode": "monitor", "control_version": version}
    if control.get("control_mode") == "step_up":
        sid_hash = getattr(request.state, "contextlatch_host_sid", None)
        if sid_hash:
            with _connect() as database:
                database.execute("UPDATE lab_sessions SET step_up_pending=1 WHERE sid_hash=? AND revoked=0", (sid_hash,))
    return control


async def _ack_organization_control(request, host_session, control, status, message):
    await asyncio.to_thread(policy_bridge.acknowledge_control, control["control_version"], status, message)


async def _revoke_all_host_sessions(request, host_session, control):
    with _connect() as database:
        database.execute("UPDATE lab_sessions SET revoked=1")
    request.session.clear()


async def _revoke_host_session(record, request):
    with _connect() as database:
        database.execute("UPDATE lab_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()


def _protect_lab_request(request):
    return _app_path(request) in {"/api/lab/check", "/api/lab/action"}


def _sensitivity_rank(value):
    return {"low": 0, "normal": 1, "high": 2, "critical": 3}.get(value, 1)


def _action_sensitivity(request):
    policy = getattr(request.state, "contextlatch_console_policy", None)
    path = _app_path(request)
    baseline = "high" if path == "/api/lab/action" else "normal"
    if not policy:
        return baseline
    matching = [
        rule for rule in policy["route_rules"]
        if rule["method"] in {"*", request.method}
        and path.startswith(rule["path_prefix"])
    ]
    if not matching:
        return baseline
    selected = max(matching, key=lambda item: (len(item["path_prefix"]), _sensitivity_rank(item["sensitivity"])))
    configured = selected["sensitivity"]
    # The workspace action is inherently high sensitivity; console rules can
    # raise it to critical but cannot silently lower this host-side minimum.
    if path == "/api/lab/action" and _sensitivity_rank(configured) < _sensitivity_rank("high"):
        return baseline
    return configured


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=_resolve_host_session,
    revoke_session=_revoke_host_session,
    gate=LabGate(),
    on_decision=_report_decision,
    should_protect=_protect_lab_request,
    action_sensitivity=_action_sensitivity,
    organization_control=_organization_control,
    organization_ack=_ack_organization_control,
    revoke_all_sessions=_revoke_all_host_sessions,
    excluded_paths=(
        "/api/config", "/api/status", "/api/login", "/api/step-up",
        "/api/step-up/dismiss", "/api/logout", "/api/lab/status",
    ),
)
app.add_middleware(
    SessionMiddleware,
    secret_key=COOKIE_KEY,
    session_cookie="contextlatch_session_lab",
    max_age=3600,
    same_site="lax",
    https_only=CONTROL_URL.startswith("https://"),
)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class StepUpBody(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class LabActionBody(BaseModel):
    csrf_token: str = Field(min_length=32, max_length=128)


class PasskeyRegistrationBody(BaseModel):
    credential: dict


class PasskeyStepUpBody(BaseModel):
    credential: dict


def _check_csrf(request, token):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Request verification expired. Reload the lab and try again.")


def _webauthn_context(request):
    host = request.url.hostname
    if host != "localhost":
        raise HTTPException(
            status_code=400,
            detail="Passkeys require the protected app to be opened at the ContextLatch localhost address.",
        )
    return host, "{}://{}".format(request.url.scheme, request.url.netloc)


def _passkeys_for_demo_user():
    with _connect() as database:
        return database.execute(
            "SELECT * FROM lab_passkeys WHERE username=? ORDER BY created_at",
            (DEMO_USERNAME,),
        ).fetchall()


def _finish_host_step_up(record, request):
    capture_gate.capture_request_with_evidence(record, request)
    try:
        control = policy_bridge.get(force=True).get("organization_control", {})
        if control.get("control_mode") == "step_up":
            request.session["org_step_up_version"] = int(control.get("control_version", 0))
    except PolicyBridgeError:
        pass
    session_id = record.pop("id")
    record.pop("_lab_step_up_pending", None)
    with _connect() as database:
        database.execute(
            "UPDATE lab_sessions SET state=?,step_up_pending=0,step_up_failures=0,step_up_dismissals=0 WHERE sid_hash=? AND revoked=0",
            (json.dumps(record, separators=(",", ":")), session_id),
        )


def _require_host_session(request):
    sid = request.session.get("sid")
    if not sid:
        raise HTTPException(status_code=401, detail="Sign in to the session lab first.")
    sid_hash = _sid_hash(sid)
    with _connect() as database:
        row = database.execute("SELECT * FROM lab_sessions WHERE sid_hash=?", (sid_hash,)).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        raise HTTPException(status_code=401, detail="This host session is no longer active. Sign in again.")
    return {
        "id": sid_hash,
        **json.loads(row["state"]),
        "_lab_step_up_pending": bool(row["step_up_pending"]),
    }


@app.get("/", response_class=HTMLResponse)
def session_lab_home(request: Request):
    page = Path(__file__).with_name("session_lab.html").read_text(encoding="utf-8")
    nonce = getattr(request.state, "csp_nonce", None)
    if nonce:
        page = page.replace("<script>", '<script nonce="{}">'.format(nonce), 1)
    return HTMLResponse(page)


@app.get("/api/config")
def demo_config(request: Request):
    peer = request.client.host if request.client else ""
    try:
        import ipaddress
        if not ipaddress.ip_address(peer).is_loopback:
            raise HTTPException(status_code=404, detail="Not found.")
    except ValueError:
        raise HTTPException(status_code=404, detail="Not found.")
    return {
        "username": DEMO_USERNAME,
        "password": DEMO_PASSWORD,
        "totp_secret": TOTP_SECRET,
        "warning": "Local research demo account. The workspace action writes only to this lab's local SQLite audit table.",
    }


@app.get("/api/lab/status")
async def lab_status(request: Request):
    policy = None
    policy_error = None
    try:
        policy = await asyncio.to_thread(policy_bridge.get)
    except PolicyBridgeError as error:
        policy_error = str(error)
    await asyncio.to_thread(_flush_outbox, 10)
    authenticated = False
    baseline = {}
    captured_at = None
    sid_hash = None
    if request.session.get("sid"):
        record = _require_host_session(request)
        authenticated = True
        sid_hash = record["id"]
        state = record.get("_contextlatch", {})
        baseline = state.get("baseline", {}) if isinstance(state, dict) else {}
        captured_at = state.get("captured_at") if isinstance(state, dict) else None
    observed = observe_request_evidence(request)
    current = observed["context"]
    signal_meta = {item["name"]: item for item in observed["evidence"]}
    signal_names = (
        ("ip", "Network address", "Server observed from the direct connection peer"),
        ("browser", "Browser family", "Read from the browser supplied User-Agent header"),
        ("operating_system", "Operating system", "Estimated from the browser supplied User-Agent header"),
        ("transport", "Connection security", "Read from the request scheme seen by this app"),
    )
    signals = []
    for key, label, source in signal_names:
        before = baseline.get(key) if authenticated else None
        after = current.get(key)
        evidence = signal_meta.get(key, {})
        signals.append({
            "key": key,
            "label": label,
            "baseline": before,
            "current": after,
            "changed": bool(authenticated and before != after),
            "source": source,
            "trust": evidence.get("source", "unavailable"),
            "limitation": evidence.get("limitation", "No evidence metadata was supplied."),
        })
    with _connect() as database:
        decisions = database.execute(
            "SELECT * FROM lab_decisions ORDER BY created_at DESC LIMIT 12"
        ).fetchall()
        pending = database.execute(
            "SELECT COUNT(*) FROM lab_decisions WHERE delivered_at IS NULL"
        ).fetchone()[0]
        delivered = database.execute(
            "SELECT COUNT(*) FROM lab_decisions WHERE delivered_at IS NOT NULL"
        ).fetchone()[0]
        action_count = database.execute(
            "SELECT COUNT(*) FROM lab_actions WHERE created_at>=?", (time.time() - 86400,)
        ).fetchone()[0]
        last_action = database.execute(
            "SELECT action_id,action,created_at FROM lab_actions ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    return {
        "service": "online",
        "host_app": "context-lab",
        "authenticated": authenticated,
        "step_up_pending": bool(record.get("_lab_step_up_pending")) if authenticated else False,
        "passkey_enrolled": bool(_passkeys_for_demo_user()),
        "username": DEMO_USERNAME if authenticated else None,
        "csrf_token": request.session.get("csrf", "") if authenticated else "",
        "baseline_captured_at": captured_at,
        "signals": signals,
        "policy_connected": policy is not None,
        "policy_error": policy_error,
        "policy": policy,
        "event_delivery": "pending" if pending else ("connected" if delivered else "ready"),
        "pending_events": pending,
        "delivered_events": delivered,
        "recent_decisions": [
            {
                "event_id": row["event_id"],
                "route": row["route"],
                "decision": row["decision"],
                "score": row["score"],
                "changed_signals": json.loads(row["changed_signals"]),
                "sensitivity": row["sensitivity"],
                "created_at": row["created_at"],
                "delivered": row["delivered_at"] is not None,
            }
            for row in decisions
        ],
        "actions_last_24h": action_count,
        "last_action": dict(last_action) if last_action else None,
        "context_boundary": {
            "ip": "Actual socket peer seen by this host; browser developer tools cannot change it.",
            "browser": "User-Agent derived and client asserted; it can be changed by browser tooling.",
            "transport": "Actual HTTP or HTTPS scheme observed by this app; change requires a real HTTPS listener.",
        },
    }


@app.post("/api/login")
def lab_login(body: LoginBody, request: Request):
    if not (
        hmac.compare_digest(body.username, DEMO_USERNAME)
        and hmac.compare_digest(body.password, DEMO_PASSWORD)
    ):
        raise HTTPException(status_code=401, detail="Demo account credentials are invalid.")
    if not _valid_totp(body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    record = {}
    capture_gate.capture_request_with_evidence(record, request)
    with _connect() as database:
        database.execute(
            "INSERT INTO lab_sessions(sid_hash,state,created_at) VALUES(?,?,?)",
            (_sid_hash(sid), json.dumps(record, separators=(",", ":")), time.time()),
        )
    request.session.clear()
    request.session.update({"sid": sid, "csrf": csrf})
    return {"authenticated": True, "csrf_token": csrf, "baseline_captured_at": record["_contextlatch"]["captured_at"]}


@app.post("/api/passkey/register/options")
def passkey_registration_options(request: Request):
    _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    rp_id, _ = _webauthn_context(request)
    credentials = _passkeys_for_demo_user()
    options = generate_registration_options(
        rp_id=rp_id,
        rp_name="ContextLatch Session Lab",
        user_id=hashlib.sha256(("context-lab:" + DEMO_USERNAME).encode("utf-8")).digest()[:24],
        user_name=DEMO_USERNAME,
        user_display_name="Session Lab analyst",
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["credential_id"]))
            for row in credentials
        ],
    )
    request.session["webauthn_registration_challenge"] = bytes_to_base64url(options.challenge)
    request.session["webauthn_registration_expires"] = int(time.time()) + 120
    return json.loads(options_to_json(options))


@app.post("/api/passkey/register/verify")
def passkey_registration_verify(body: PasskeyRegistrationBody, request: Request):
    _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    challenge = request.session.pop("webauthn_registration_challenge", None)
    expires = request.session.pop("webauthn_registration_expires", 0)
    if not challenge or int(expires) < time.time():
        raise HTTPException(status_code=400, detail="Passkey setup expired. Start setup again.")
    rp_id, origin = _webauthn_context(request)
    try:
        verification = verify_registration_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
            require_user_verification=True,
        )
    except Exception as error:
        logger.info("Session Lab passkey registration rejected: %s", type(error).__name__)
        raise HTTPException(status_code=400, detail="This device could not verify passkey setup. Try again or use TOTP.")
    credential_id = bytes_to_base64url(verification.credential_id)
    transports = body.credential.get("response", {}).get("transports", [])
    with _connect() as database:
        database.execute(
            "INSERT OR REPLACE INTO lab_passkeys(credential_id,username,public_key,sign_count,transports,created_at) VALUES(?,?,?,?,?,?)",
            (credential_id, DEMO_USERNAME, verification.credential_public_key,
             verification.sign_count, json.dumps(transports), time.time()),
        )
    return {"registered": True, "passkeys": len(_passkeys_for_demo_user())}


@app.post("/api/passkey/step-up/options")
def passkey_step_up_options(request: Request):
    record = _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not record.get("_lab_step_up_pending"):
        raise HTTPException(status_code=409, detail="There is no pending session challenge.")
    rp_id, _ = _webauthn_context(request)
    credentials = _passkeys_for_demo_user()
    if not credentials:
        raise HTTPException(status_code=409, detail="Set up a passkey on this device first; TOTP is still available.")
    options = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["credential_id"]))
            for row in credentials
        ],
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    request.session["webauthn_stepup_challenge"] = bytes_to_base64url(options.challenge)
    request.session["webauthn_stepup_expires"] = int(time.time()) + 120
    return json.loads(options_to_json(options))


@app.post("/api/passkey/step-up/verify")
def passkey_step_up_verify(body: PasskeyStepUpBody, request: Request):
    record = _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not record.get("_lab_step_up_pending"):
        raise HTTPException(status_code=409, detail="There is no pending session challenge.")
    challenge = request.session.pop("webauthn_stepup_challenge", None)
    expires = request.session.pop("webauthn_stepup_expires", 0)
    if not challenge or int(expires) < time.time():
        raise HTTPException(status_code=400, detail="Passkey request expired. Start verification again.")
    rp_id, origin = _webauthn_context(request)
    credential_id = body.credential.get("id", "")
    with _connect() as database:
        saved = database.execute(
            "SELECT * FROM lab_passkeys WHERE credential_id=? AND username=?",
            (credential_id, DEMO_USERNAME),
        ).fetchone()
    if not saved:
        raise HTTPException(status_code=401, detail={
            "code": "PASSKEY_NOT_ENROLLED",
            "message": "This passkey is not enrolled for the local host account. TOTP remains available.",
        })
    try:
        verification = verify_authentication_response(
            credential=body.credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=rp_id,
            expected_origin=origin,
            credential_public_key=bytes(saved["public_key"]),
            credential_current_sign_count=int(saved["sign_count"]),
            require_user_verification=True,
        )
    except Exception as error:
        logger.info("Session Lab passkey step-up rejected: %s", type(error).__name__)
        raise HTTPException(status_code=401, detail={
            "code": "PASSKEY_VERIFICATION_FAILED",
            "message": "Passkey verification did not succeed. The protected request remains blocked; retry or use TOTP.",
        })
    with _connect() as database:
        database.execute(
            "UPDATE lab_passkeys SET sign_count=? WHERE credential_id=?",
            (verification.new_sign_count, credential_id),
        )
    _finish_host_step_up(record, request)
    return {
        "verified": True,
        "method": "passkey",
        "csrf_token": request.session["csrf"],
        "baseline_captured_at": record["_contextlatch"]["captured_at"],
    }


@app.post("/api/step-up")
async def lab_step_up(body: StepUpBody, request: Request):
    record = _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not record.get("_lab_step_up_pending"):
        raise HTTPException(status_code=409, detail="There is no pending session challenge to verify.")
    if not _valid_totp(body.code):
        with _connect() as database:
            database.execute(
                "UPDATE lab_sessions SET step_up_failures=step_up_failures+1 WHERE sid_hash=? AND revoked=0",
                (record["id"],),
            )
            row = database.execute(
                "SELECT step_up_failures FROM lab_sessions WHERE sid_hash=?", (record["id"],)
            ).fetchone()
            failures = int(row["step_up_failures"]) if row else 3
            if failures >= 3:
                database.execute("UPDATE lab_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
        if failures >= 3:
            await _report_decision(request, record, {
                "decision": "REVOKE", "risk": "HIGH", "score": 1.0,
                "changes": [], "sensitivity": "normal",
                "reason_codes": ["FAILED_STEP_UP_LIMIT"],
                "dataset_model": {"status": "unavailable"},
            })
            request.session.clear()
            raise HTTPException(status_code=401, detail={
                "code": "SESSION_REVOKED",
                "message": "Three incorrect authenticator attempts revoked this host session. Sign in again.",
            })
        raise HTTPException(status_code=401, detail={
            "code": "INVALID_TOTP",
            "message": "Authenticator code is invalid or already used.",
            "remaining_attempts": 3 - failures,
        })
    capture_gate.capture_request_with_evidence(record, request)
    session_id = record.pop("id")
    record.pop("_lab_step_up_pending", None)
    with _connect() as database:
        database.execute(
            "UPDATE lab_sessions SET state=?,step_up_pending=0,step_up_failures=0,step_up_dismissals=0 WHERE sid_hash=? AND revoked=0",
            (json.dumps(record, separators=(",", ":")), session_id),
        )
    return {
        "verified": True,
        "csrf_token": request.session["csrf"],
        "baseline_captured_at": record["_contextlatch"]["captured_at"],
    }


@app.post("/api/step-up/dismiss")
async def dismiss_step_up(request: Request):
    record = _require_host_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not record.get("_lab_step_up_pending"):
        raise HTTPException(status_code=409, detail="There is no pending session challenge to dismiss.")
    with _connect() as database:
        database.execute(
            "UPDATE lab_sessions SET step_up_dismissals=step_up_dismissals+1 WHERE sid_hash=? AND revoked=0",
            (record["id"],),
        )
        row = database.execute(
            "SELECT step_up_dismissals FROM lab_sessions WHERE sid_hash=?", (record["id"],)
        ).fetchone()
        dismissals = int(row["step_up_dismissals"]) if row else 3
        if dismissals >= 3:
            database.execute("UPDATE lab_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    if dismissals >= 3:
        await _report_decision(request, record, {
            "decision": "REVOKE", "risk": "HIGH", "score": 1.0,
            "changes": [], "sensitivity": "normal",
            "reason_codes": ["CHALLENGE_DISMISSAL_LIMIT"],
            "dataset_model": {"status": "unavailable"},
        })
        request.session.clear()
        raise HTTPException(status_code=401, detail={
            "code": "SESSION_REVOKED",
            "message": "Three dismissed verification requests revoked this host session. Sign in again.",
        })
    return {"dismissals": dismissals, "remaining_dismissals": 3 - dismissals}


@app.get("/api/lab/check")
def protected_session_check(request: Request):
    record = _require_host_session(request)
    decision = getattr(request.state, "contextlatch_decision", {})
    return {
        "reached_host_route": True,
        "message": "The protected request passed through ContextLatch middleware and reached this route.",
        "decision": decision,
    }


@app.post("/api/lab/action")
def protected_workspace_action(body: LabActionBody, request: Request):
    record = _require_host_session(request)
    _check_csrf(request, body.csrf_token)
    decision = getattr(request.state, "contextlatch_decision", {})
    event_id = uuid.uuid4().hex
    action_id = uuid.uuid4().hex[:12].upper()
    performed_at = time.time()
    with _connect() as database:
        database.execute(
            "INSERT INTO lab_actions(action_id,sid_hash,action,decision_event_id,created_at) VALUES(?,?,?,?,?)",
            (action_id, record["id"], "Open restricted workspace record", getattr(request.state, "contextlatch_event_id", ""), performed_at),
        )
    return {
        "completed": True,
        "action_id": action_id,
        "action": "Open restricted workspace record",
        "performed_at": performed_at,
        "message": "The protected host route ran and wrote this action to the lab's local audit database.",
        "decision": decision,
    }


@app.post("/api/logout")
def lab_logout(request: Request):
    record = _require_host_session(request)
    with _connect() as database:
        database.execute("UPDATE lab_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()
    return {"authenticated": False}


@app.get("/api/health")
def health():
    return {"status": "online", "service": "context-lab"}


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, error: HTTPException):
    detail = error.detail
    return JSONResponse(status_code=error.status_code, content={"detail": detail}, headers=error.headers)
