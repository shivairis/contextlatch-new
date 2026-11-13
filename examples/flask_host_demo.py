"""Separate Flask host application using the reusable ContextLatch adapter.

Run only on loopback. The host keeps its own SQLite server-side sessions,
password/TOTP flow, step-up handler, and session invalidation.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import time
from pathlib import Path

from flask import Flask, jsonify, make_response, request
from werkzeug.security import check_password_hash, generate_password_hash

from contextlatch import FlaskContextLatch, SessionContextGate


ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_FLASK_INSTANCE", ROOT / "instance"))
DB_PATH = Path(os.environ.get("CONTEXTLATCH_FLASK_DATABASE", INSTANCE / "flask_host_demo.sqlite3"))
USERNAME = os.environ.get("CONTEXTLATCH_FLASK_USERNAME", "demo-user")
PASSWORD = os.environ.get("CONTEXTLATCH_FLASK_PASSWORD", "demo-password-only")
IS_PRODUCTION = os.environ.get("CONTEXTLATCH_FLASK_ENV", "local").lower() == "production"
if IS_PRODUCTION:
    raise RuntimeError("This example host is local-only and refuses production mode.")
COOKIE_SECURE = IS_PRODUCTION
IDLE_TIMEOUT_SECONDS = 900
ABSOLUTE_TIMEOUT_SECONDS = 28800
app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=16 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
)
gate = SessionContextGate()


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB_PATH), timeout=10)
    db.row_factory = sqlite3.Row
    return db


def _totp_secret():
    configured = os.environ.get("CONTEXTLATCH_FLASK_TOTP_SECRET")
    if configured:
        secret = configured.strip().replace(" ", "").upper()
    else:
        INSTANCE.mkdir(parents=True, exist_ok=True)
        path = INSTANCE / "flask_host_demo.totp"
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            secret = path.read_text(encoding="ascii").strip()
        else:
            secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
            try:
                os.write(fd, secret.encode("ascii"))
            finally:
                os.close(fd)
    base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    return secret


TOTP_SECRET = _totp_secret()
PASSWORD_HASH = generate_password_hash(PASSWORD, method="pbkdf2:sha256")


def _code_counter(secret, code, now=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    current = int((time.time() if now is None else now) // 30)
    for counter in (current - 1, current, current + 1):
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        if hmac.compare_digest("%06d" % (number % 1_000_000), code):
            return counter
    return None


with _connect() as db:
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS host_schema_migrations (
            version INTEGER PRIMARY KEY, applied_at REAL NOT NULL,
            description TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_sessions (
            sid_hash TEXT PRIMARY KEY, account TEXT NOT NULL,
            baseline TEXT NOT NULL, evidence TEXT NOT NULL,
            created_at REAL NOT NULL, last_seen REAL NOT NULL DEFAULT 0,
            verified_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS host_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            sid_hash TEXT NOT NULL, created_at REAL NOT NULL,
            decision TEXT NOT NULL, score REAL NOT NULL, detail TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_totp_counters (
            account TEXT PRIMARY KEY, counter INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS host_login_failures (
            remote_key TEXT PRIMARY KEY, count INTEGER NOT NULL, started_at REAL NOT NULL
        );
    """)
    columns = {row["name"] for row in db.execute("PRAGMA table_info(host_sessions)")}
    if "last_seen" not in columns:
        db.execute("ALTER TABLE host_sessions ADD COLUMN last_seen REAL NOT NULL DEFAULT 0")
    db.execute(
        "INSERT OR IGNORE INTO host_schema_migrations(version,applied_at,description) VALUES(1,?,?)",
        (time.time(), "Initial Flask host demo schema"),
    )
    db.execute(
        "INSERT OR IGNORE INTO host_schema_migrations(version,applied_at,description) VALUES(2,?,?)",
        (time.time(), "Add idle-session activity timestamp"),
    )


def _sid_hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _take_totp_counter(account, counter):
    """Consume a TOTP time-step once across login and step-up."""
    if counter is None:
        return False
    with _connect() as db:
        row = db.execute("SELECT counter FROM host_totp_counters WHERE account=?", (account,)).fetchone()
        if row is not None and counter <= row["counter"]:
            return False
        db.execute(
            "INSERT INTO host_totp_counters(account,counter) VALUES(?,?) "
            "ON CONFLICT(account) DO UPDATE SET counter=excluded.counter",
            (account, counter),
        )
        return True


def _login_rate_limited(remote_key, *, record_failure=False):
    now = time.time()
    with _connect() as db:
        row = db.execute("SELECT count,started_at FROM host_login_failures WHERE remote_key=?", (remote_key,)).fetchone()
        if row is None or now - row["started_at"] >= 300:
            if record_failure:
                db.execute(
                    "INSERT INTO host_login_failures(remote_key,count,started_at) VALUES(?,1,?) "
                    "ON CONFLICT(remote_key) DO UPDATE SET count=1,started_at=excluded.started_at",
                    (remote_key, now),
                )
            return False
        if row["count"] >= 5:
            return True
        if record_failure:
            db.execute("UPDATE host_login_failures SET count=count+1 WHERE remote_key=?", (remote_key,))
        return False


@app.before_request
def enforce_local_origin_and_authentication_basics():
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        origin = request.headers.get("Origin")
        expected = f"http://{request.host}"
        if origin != expected:
            return jsonify({"detail": "A same-origin request is required."}), 403


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
    return response


def resolve_host_session(req):
    token = req.cookies.get("flask_host_session")
    if not token:
        return None
    with _connect() as db:
        row = db.execute("SELECT * FROM host_sessions WHERE sid_hash=?", (_sid_hash(token),)).fetchone()
        now = time.time()
        if row is None or row["revoked"]:
            return None
        if (now - row["last_seen"] > IDLE_TIMEOUT_SECONDS or
                now - row["created_at"] > ABSOLUTE_TIMEOUT_SECONDS):
            db.execute("UPDATE host_sessions SET revoked=1 WHERE sid_hash=?", (row["sid_hash"],))
            return None
        db.execute("UPDATE host_sessions SET last_seen=? WHERE sid_hash=?", (now, row["sid_hash"]))
    if row is None or row["revoked"]:
        return None
    return {
        "id": row["sid_hash"], "account": row["account"],
        "_contextlatch": {
            "baseline": json.loads(row["baseline"]),
            "evidence": json.loads(row["evidence"]),
            "captured_at": row["verified_at"],
        },
    }


def revoke_host_session(record, req):
    with _connect() as db:
        db.execute("UPDATE host_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))


def on_decision(req, record, decision):
    detail = {
        "policy_version": decision.get("policy_version"),
        "reason_codes": decision.get("reason_codes", []),
        "sensitivity": decision.get("sensitivity"),
        "changed_signals": decision.get("changes", []),
    }
    with _connect() as db:
        db.execute(
            "INSERT INTO host_events(sid_hash,created_at,decision,score,detail) VALUES(?,?,?,?,?)",
            (record["id"], time.time(), decision["decision"], decision["score"],
             json.dumps(detail, separators=(",", ":"))),
        )


latch = FlaskContextLatch(
    app,
    session_resolver=resolve_host_session,
    revoke_session=revoke_host_session,
    gate=gate,
    on_decision=on_decision,
    excluded_endpoints=("index", "config", "login", "step_up", "logout", "health"),
    action_sensitivity=lambda req: "critical" if req.path == "/account/transfer" else "normal",
)


def _save_baseline(server_record):
    state = server_record["_contextlatch"]
    with _connect() as db:
        db.execute(
            "UPDATE host_sessions SET baseline=?,evidence=?,verified_at=? WHERE sid_hash=? AND revoked=0",
            (json.dumps(state["baseline"], separators=(",", ":")),
             json.dumps(state.get("evidence", []), separators=(",", ":")),
             time.time(), server_record["id"]),
        )


@app.get("/")
def index():
    return """<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>Flask host · ContextLatch</title><style>body{font:16px system-ui;background:#f2f5f6;color:#193247;max-width:820px;margin:40px auto;padding:0 18px}section{background:white;padding:20px;border:1px solid #dce5e8;border-radius:12px;margin:14px 0}input,button{padding:10px;margin:4px;border:1px solid #cad6dc;border-radius:7px}button{background:#127d70;color:white;font-weight:700;cursor:pointer}.muted{color:#687a83}</style><h1>Separate Flask host</h1><p class='muted'>A small external host example. Its FlaskContextLatch adapter protects routes before the view runs. The host owns SQLite sessions, password + TOTP, step-up and revocation.</p><section><h2>1. Sign in</h2><p id='setup' class='muted'></p><input id='user' autocomplete='username'><input id='pass' type='password' autocomplete='current-password'><input id='code' inputmode='numeric' maxlength='6' placeholder='Authenticator code'><button onclick='login()'>Sign in</button><p id='auth'></p></section><section><h2>2. Protected actions</h2><button onclick='call("/account/profile")'>Read profile</button><button onclick='call("/account/transfer",{method:"POST"})'>Protected transfer preview</button><p class='muted'>DevTools can change the User-Agent to exercise a step-up. The transfer preview has critical action sensitivity. No money or orders are processed.</p><input id='stepcode' inputmode='numeric' maxlength='6' placeholder='Code after HTTP 428'><button onclick='stepup()'>Complete host step-up</button><p id='result'></p></section><script>
async function init(){const c=await fetch('/config').then(r=>r.json());document.querySelector('#user').value=c.username;document.querySelector('#pass').value=c.password;document.querySelector('#setup').textContent=c.notice+' Username: '+c.username+' · Password: '+c.password+' · TOTP seed: '+c.totp_seed}async function login(){const r=await fetch('/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({username:document.querySelector('#user').value,password:document.querySelector('#pass').value,code:document.querySelector('#code').value})});document.querySelector('#auth').textContent=JSON.stringify(await r.json())}async function call(path,opts={}){const r=await fetch(path,opts);document.querySelector('#result').textContent='HTTP '+r.status+' · '+JSON.stringify(await r.json())}async function stepup(){const r=await fetch('/step-up',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({code:document.querySelector('#stepcode').value})});document.querySelector('#result').textContent='HTTP '+r.status+' · '+JSON.stringify(await r.json())}init();</script></html>"""


@app.get("/health")
def health():
    return {"status": "ok", "host": "flask-demo"}


@app.get("/config")
def config():
    if request.remote_addr not in {"127.0.0.1", "::1"}:
        return jsonify({"username": "hidden", "password": "hidden", "totp_seed": "hidden"})
    return {"username": USERNAME, "password": PASSWORD, "totp_seed": TOTP_SECRET,
            "notice": "Local-only demo credentials. Do not reuse or deploy."}


@app.post("/login")
def login():
    remote_key = hashlib.sha256((request.remote_addr or "unknown").encode("utf-8")).hexdigest()
    if _login_rate_limited(remote_key):
        return jsonify({"detail": "Too many failed sign-in attempts. Wait five minutes and try again."}), 429
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"detail": "Invalid sign-in request."}), 400
    if body.get("username") != USERNAME or not check_password_hash(PASSWORD_HASH, str(body.get("password", ""))):
        _login_rate_limited(remote_key, record_failure=True)
        return jsonify({"detail": "Credentials were not accepted."}), 401
    counter = _code_counter(TOTP_SECRET, body.get("code"))
    if not _take_totp_counter(USERNAME, counter):
        _login_rate_limited(remote_key, record_failure=True)
        return jsonify({"detail": "Authenticator code is incorrect or expired."}), 401
    token = secrets.token_urlsafe(32)
    server_record = {"id": _sid_hash(token), "account": USERNAME}
    latch.capture_after_auth(server_record, request)
    state = server_record["_contextlatch"]
    now = time.time()
    with _connect() as db:
        db.execute(
            "INSERT INTO host_sessions(sid_hash,account,baseline,evidence,created_at,last_seen,verified_at) VALUES(?,?,?,?,?,?,?)",
            (server_record["id"], USERNAME,
             json.dumps(state["baseline"], separators=(",", ":")),
             json.dumps(state.get("evidence", []), separators=(",", ":")), now, now, now),
        )
        db.execute("DELETE FROM host_login_failures WHERE remote_key=?", (remote_key,))
    response = make_response(jsonify({"authenticated": True, "message": "Host password + authenticator accepted; host session stored in SQLite."}))
    response.set_cookie("flask_host_session", token, httponly=True, secure=COOKIE_SECURE,
                        samesite="Lax", max_age=28800, path="/")
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/step-up")
def step_up():
    record = resolve_host_session(request)
    if record is None:
        return jsonify({"detail": "Sign in to this host first."}), 401
    remote_key = hashlib.sha256((request.remote_addr or "unknown").encode("utf-8")).hexdigest()
    if _login_rate_limited(remote_key):
        return jsonify({"detail": "Too many failed verification attempts. Wait five minutes and try again."}), 429
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"detail": "Invalid verification request."}), 400
    counter = _code_counter(TOTP_SECRET, body.get("code"))
    if not _take_totp_counter(USERNAME, counter):
        _login_rate_limited(remote_key, record_failure=True)
        return jsonify({"detail": "Authenticator code is incorrect or expired; baseline was not refreshed."}), 401
    with _connect() as db:
        db.execute("DELETE FROM host_login_failures WHERE remote_key=?", (remote_key,))
    latch.refresh_after_step_up(record, request)
    _save_baseline(record)
    response = make_response(jsonify({"verified": True, "message": "Host verified the authenticator and saved a new baseline. Retry the blocked action."}))
    response.headers["Cache-Control"] = "no-store"
    return response


@app.post("/logout")
def logout():
    record = resolve_host_session(request)
    if record:
        revoke_host_session(record, request)
    response = make_response(jsonify({"signed_out": True}))
    response.delete_cookie("flask_host_session", path="/")
    return response


@app.get("/account/profile")
def profile():
    record = resolve_host_session(request)
    if record is None:
        return jsonify({"detail": "Sign in to this host first."}), 401
    with _connect() as db:
        row = db.execute("SELECT created_at,verified_at FROM host_sessions WHERE sid_hash=?", (record["id"],)).fetchone()
    return {"account": USERNAME, "created_at": row["created_at"], "last_verified_at": row["verified_at"], "route_reached": True}


@app.post("/account/transfer")
def transfer_preview():
    if resolve_host_session(request) is None:
        return jsonify({"detail": "Sign in to this host first."}), 401
    return {"route_reached": True, "message": "Critical-action preview only; this demo does not move funds."}


@app.get("/events")
def events():
    record = resolve_host_session(request)
    if record is None:
        return jsonify({"detail": "Sign in to this host first."}), 401
    with _connect() as db:
        rows = db.execute("SELECT created_at,decision,score,detail FROM host_events WHERE sid_hash=? ORDER BY event_id DESC LIMIT 50", (record["id"],)).fetchall()
    return {"events": [dict(row) | {"detail": json.loads(row["detail"])} for row in rows]}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8011, debug=False)
