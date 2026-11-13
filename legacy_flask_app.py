import base64
import atexit
import csv
import hashlib
import hmac
import io
import ipaddress
import os
import secrets
import struct
import time

from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from sessionlock import ContextLatch, SQLiteSessionStore, load_or_create_local_secret_key
from sessionlock.geolocation import (
    IPWhoNetworkResolver,
    MaxMindASNResolver,
    MaxMindCountryResolver,
)


def environment_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    raise ValueError(name + " must be set to true or false.")


def positive_seconds(name, default):
    value = os.environ.get(name)
    try:
        seconds = int(value) if value is not None else default
    except ValueError as error:
        raise ValueError(name + " must be a positive integer number of seconds.") from error
    if seconds <= 0:
        raise ValueError(name + " must be a positive integer number of seconds.")
    return seconds


DEPLOYMENT_MODE = os.environ.get("SESSIONLOCK_ENV", "local").strip().lower()
if DEPLOYMENT_MODE not in ("local", "production"):
    raise ValueError("SESSIONLOCK_ENV must be 'local' or 'production'.")
IS_PRODUCTION = DEPLOYMENT_MODE == "production"

if IS_PRODUCTION:
    required_settings = (
        "SESSIONLOCK_SECRET_KEY",
        "SESSIONLOCK_UI_USERNAME",
        "SESSIONLOCK_UI_PASSWORD",
        "SESSIONLOCK_UI_TOTP_SECRET",
        "SESSIONLOCK_DATABASE_PATH",
    )
    missing_settings = [name for name in required_settings if not os.environ.get(name)]
    if missing_settings:
        raise RuntimeError(
            "Production mode requires explicit settings: " + ", ".join(missing_settings)
        )
    if len(os.environ["SESSIONLOCK_SECRET_KEY"]) < 64:
        raise ValueError("SESSIONLOCK_SECRET_KEY must contain at least 64 characters in production.")
    if len(os.environ["SESSIONLOCK_UI_PASSWORD"]) < 12:
        raise ValueError("SESSIONLOCK_UI_PASSWORD must contain at least 12 characters in production.")
    if not os.path.isabs(os.environ["SESSIONLOCK_DATABASE_PATH"]):
        raise ValueError("SESSIONLOCK_DATABASE_PATH must be an absolute persistent path in production.")

app = Flask(__name__)
app.secret_key = load_or_create_local_secret_key(
    os.path.join(app.instance_path, "flask.secret"), "SESSIONLOCK_SECRET_KEY"
)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=environment_flag("SESSIONLOCK_COOKIE_SECURE", IS_PRODUCTION),
)
try:
    TRUSTED_PROXY_HOPS = int(os.environ.get("SESSIONLOCK_TRUSTED_PROXY_HOPS", "0"))
except ValueError as error:
    raise ValueError("SESSIONLOCK_TRUSTED_PROXY_HOPS must be a non-negative integer.") from error
if TRUSTED_PROXY_HOPS < 0:
    raise ValueError("SESSIONLOCK_TRUSTED_PROXY_HOPS must be a non-negative integer.")
try:
    TRUSTED_PROTO_PROXY_HOPS = int(
        os.environ.get("SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS", "0")
    )
except ValueError as error:
    raise ValueError(
        "SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS must be a non-negative integer."
    ) from error
if TRUSTED_PROTO_PROXY_HOPS < 0:
    raise ValueError(
        "SESSIONLOCK_TRUSTED_PROTO_PROXY_HOPS must be a non-negative integer."
    )
if TRUSTED_PROXY_HOPS or TRUSTED_PROTO_PROXY_HOPS:
    # Trust only the explicitly configured number of forwarding hops. The app
    # must not be directly reachable around that trusted proxy. IP and scheme
    # are configured independently because infrastructure may set only one.
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=TRUSTED_PROXY_HOPS,
        x_proto=TRUSTED_PROTO_PROXY_HOPS,
    )
if IS_PRODUCTION and not app.config["SESSION_COOKIE_SECURE"]:
    raise RuntimeError("Production mode requires HTTPS-only session cookies.")

GEOIP_DATABASE_PATH = os.environ.get("SESSIONLOCK_GEOIP_DATABASE_PATH", "").strip()
COUNTRY_RESOLVER = (
    MaxMindCountryResolver(GEOIP_DATABASE_PATH) if GEOIP_DATABASE_PATH else None
)
if COUNTRY_RESOLVER is not None:
    atexit.register(COUNTRY_RESOLVER.close)
ASN_DATABASE_PATH = os.environ.get("SESSIONLOCK_ASN_DATABASE_PATH", "").strip()
ASN_RESOLVER = MaxMindASNResolver(ASN_DATABASE_PATH) if ASN_DATABASE_PATH else None
if ASN_RESOLVER is not None:
    atexit.register(ASN_RESOLVER.close)
IP_INTELLIGENCE_ENABLED = environment_flag("SESSIONLOCK_IP_INTELLIGENCE_ENABLED", True)
SESSIONLOCK_DATABASE_PATH = os.environ.get(
    "SESSIONLOCK_DATABASE_PATH",
    os.path.join(app.instance_path, "sessionlock.sqlite3"),
)
NETWORK_RESOLVER = (
    IPWhoNetworkResolver(SESSIONLOCK_DATABASE_PATH) if IP_INTELLIGENCE_ENABLED else None
)
TLS_CONTEXT_ENABLED = environment_flag("SESSIONLOCK_TLS_CONTEXT_ENABLED", False)


def collect_request_context(flask_request):
    context = {
        "ip": flask_request.remote_addr or "Unavailable",
        "user_agent": flask_request.headers.get("User-Agent", "Unknown"),
    }
    try:
        is_public_client = ipaddress.ip_address(flask_request.remote_addr).is_global
    except (TypeError, ValueError):
        is_public_client = False
    network_details = {
        "country": "Unavailable",
        "asn": "Unavailable",
        "country_name": "Unavailable",
        "network_ip": "Unavailable",
        "organization": "Unavailable",
        "source": "Network intelligence is disabled.",
        "country_source": "Unavailable · no source",
        "asn_source": "Unavailable · no source",
        "host_egress": False,
        "external_lookup_enabled": NETWORK_RESOLVER is not None,
        "status": "disabled",
    }
    if NETWORK_RESOLVER is not None:
        if app.testing:
            # Tests stay deterministic and never send test-client addresses to
            # an external IP intelligence provider.
            network_details["source"] = "Test client · external lookup suppressed"
            network_details["country_source"] = network_details["source"]
            network_details["asn_source"] = network_details["source"]
            network_details["status"] = "suppressed"
        else:
            network_details = NETWORK_RESOLVER.resolve(flask_request.remote_addr)

    network_details["host_egress"] = (
        not is_public_client
        and network_details.get("status") in ("live", "cached", "stale cache")
    )
    network_details["external_lookup_enabled"] = NETWORK_RESOLVER is not None
    local_lookup_used = False
    if COUNTRY_RESOLVER is not None and is_public_client:
        local_country = COUNTRY_RESOLVER(flask_request.remote_addr)
        if local_country not in ("Unavailable", "Unknown"):
            network_details["country"] = local_country
            network_details["country_source"] = "Local MaxMind database · observed client IP"
            local_lookup_used = True
    if ASN_RESOLVER is not None and is_public_client:
        local_asn = ASN_RESOLVER(flask_request.remote_addr)
        if local_asn not in ("Unavailable", "Unknown"):
            network_details["asn"] = local_asn
            network_details["asn_source"] = "Local MaxMind database · observed client IP"
            local_lookup_used = True
    if local_lookup_used:
        network_details["source"] = "Local MaxMind database · observed client IP"
        if network_details.get("status") in ("disabled", "unavailable"):
            network_details["status"] = "local"
    g.network_intelligence = network_details
    if NETWORK_RESOLVER is not None or COUNTRY_RESOLVER is not None:
        context["country"] = network_details["country"]
    if NETWORK_RESOLVER is not None or ASN_RESOLVER is not None:
        context["asn"] = network_details["asn"]
    tls_channel = "HTTP"
    if flask_request.is_secure:
        tls_socket = flask_request.environ.get("werkzeug.socket")
        tls_version = None
        cipher_name = None
        if tls_socket is not None:
            try:
                tls_version = tls_socket.version()
                cipher = tls_socket.cipher()
                cipher_name = cipher[0] if cipher else None
            except (AttributeError, OSError):
                pass
        if tls_version and cipher_name:
            tls_channel = "HTTPS | %s | %s" % (tls_version, cipher_name)
        elif flask_request.environ.get("sessionlock.tls_fingerprint"):
            # This key is trusted only when inserted by server middleware;
            # never read a browser-controlled request header for TLS data.
            fingerprint = str(flask_request.environ["sessionlock.tls_fingerprint"])
            tls_channel = "HTTPS | trusted profile " + fingerprint[:128]
        else:
            tls_channel = "HTTPS | TLS terminated upstream"
    context["tls_channel"] = tls_channel
    if TLS_CONTEXT_ENABLED:
        # This value must be inserted by trusted WSGI/server middleware after
        # TLS termination. The app deliberately does not trust a client header.
        context["tls_fingerprint"] = flask_request.environ.get(
            "sessionlock.tls_fingerprint", "Unavailable"
        )
    return context


SIGNAL_LABELS = {
    "ip": "Network address",
    "user_agent": "Browser User-Agent",
}
if NETWORK_RESOLVER is not None or COUNTRY_RESOLVER is not None:
    SIGNAL_LABELS["country"] = "IP geolocation country"
if NETWORK_RESOLVER is not None or ASN_RESOLVER is not None:
    SIGNAL_LABELS["asn"] = "Network ASN"
SIGNAL_LABELS["tls_channel"] = "TLS channel"
if TLS_CONTEXT_ENABLED:
    SIGNAL_LABELS["tls_fingerprint"] = "TLS client fingerprint"

POLICY_CONTEXT_SIGNALS = tuple(
    signal
    for enabled, signal in (
        (NETWORK_RESOLVER is not None or COUNTRY_RESOLVER is not None, "country"),
        (NETWORK_RESOLVER is not None or ASN_RESOLVER is not None, "asn"),
        (True, "tls_channel"),
        (TLS_CONTEXT_ENABLED, "tls_fingerprint"),
    )
    if enabled
)

session_lock = ContextLatch(
    app,
    store=SQLiteSessionStore(SESSIONLOCK_DATABASE_PATH),
    context_provider=collect_request_context,
    signal_labels=SIGNAL_LABELS,
    # A country change is a policy trigger, not a second score contribution
    # for the same underlying IP change.
    step_up_on_change=POLICY_CONTEXT_SIGNALS,
)
IDLE_TIMEOUT_SECONDS = positive_seconds("SESSIONLOCK_IDLE_TIMEOUT_SECONDS", 15 * 60)
ABSOLUTE_TIMEOUT_SECONDS = positive_seconds(
    "SESSIONLOCK_ABSOLUTE_TIMEOUT_SECONDS", 8 * 60 * 60
)
LOGIN_FAILURE_WINDOW_SECONDS = 5 * 60
LOGIN_FAILURE_LIMIT = 5
LOGIN_COUNTER_KEY = "account:dashboard-demo"
LOGIN_TOTP_FAILURE_COUNTER_KEY = "account:dashboard-demo"
STEP_UP_FAILURE_WINDOW_SECONDS = 5 * 60
STEP_UP_FAILURE_LIMIT = 5
STEP_UP_COUNTER_KEY = "account:dashboard-demo"
DEMO_USERNAME = os.environ.get("SESSIONLOCK_UI_USERNAME", "admin")
DEMO_PASSWORD = os.environ.get("SESSIONLOCK_UI_PASSWORD", "admin123")
if not DEMO_USERNAME or not DEMO_PASSWORD:
    raise ValueError("Dashboard demo username and password must not be empty.")
DEMO_PASSWORD_HASH = generate_password_hash(DEMO_PASSWORD, method="pbkdf2:sha256")


def load_totp_secret():
    """Load or create the local demo account's private TOTP seed."""
    configured = os.environ.get("SESSIONLOCK_UI_TOTP_SECRET")
    path = os.path.join(app.instance_path, "totp.secret")
    if configured:
        secret = configured.strip().replace(" ", "").upper()
    else:
        os.makedirs(app.instance_path, exist_ok=True)
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            os.chmod(path, 0o600)
            with open(path, "r", encoding="ascii") as secret_file:
                secret = secret_file.read().strip()
        else:
            secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
            try:
                os.write(descriptor, secret.encode("ascii"))
            finally:
                os.close(descriptor)
    try:
        decoded = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
        if len(decoded) < 20:
            raise ValueError("TOTP seed must contain at least 160 bits.")
    except Exception as error:
        raise ValueError("SESSIONLOCK_UI_TOTP_SECRET must be valid Base32 with at least 160 bits.") from error
    return secret


TOTP_SECRET = load_totp_secret()


def totp_code(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    counter = int((timestamp if timestamp is not None else time.time()) // 30)
    return totp_code_for_counter(key, counter)


def totp_code_for_counter(key, counter):
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (binary % 1000000)


def matching_totp_counter(secret, supplied_code, timestamp=None):
    if (
        not supplied_code
        or len(supplied_code) != 6
        or not supplied_code.isascii()
        or not supplied_code.isdigit()
    ):
        return None
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    current_counter = int((timestamp if timestamp is not None else time.time()) // 30)
    matches = []
    for counter in (current_counter - 1, current_counter, current_counter + 1):
        if counter >= 0 and hmac.compare_digest(
            totp_code_for_counter(key, counter), supplied_code
        ):
            matches.append(counter)
    return max(matches) if matches else None


def csrf_token():
    token = session.get("csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_post_forms():
    if request.method == "POST":
        expected = session.get("csrf_token", "")
        supplied = request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(400, description="This form expired or could not be verified. Reload the page and try again.")


@app.before_request
def require_demo_login():
    # Authentication belongs to the host application. SessionLock evaluates
    # requests only after the host application grants an authenticated session.
    if (
        session.get("authenticated")
        and request.endpoint not in ("login", "static")
    ):
        last_activity = session.get("last_activity_at")
        now = time.time()
        created_at = session.get("session_created_at")
        if not isinstance(created_at, (int, float)):
            created_at = last_activity if isinstance(last_activity, (int, float)) else now
            session["session_created_at"] = created_at
        idle_expired = (
            isinstance(last_activity, (int, float))
            and now - last_activity >= IDLE_TIMEOUT_SECONDS
        )
        absolute_expired = now - created_at >= ABSOLUTE_TIMEOUT_SECONDS
        if idle_expired or absolute_expired:
            reason = (
                "The host application ended the session after its configured maximum lifetime."
                if absolute_expired
                else "The host application ended the session after its configured inactivity limit."
            )
            session_lock.record_event(
                session,
                "Session expired",
                reason,
                "revoke",
            )
            session_lock.clear_baseline(session)
            session.clear()
            return redirect(
                url_for("login", expired="maximum" if absolute_expired else "idle")
            )
        session["last_activity_at"] = now
    protected_endpoints = (
        "dashboard",
        "export_events",
        "verify_step_up",
        "request_reauthentication",
        "logout",
    )
    if request.endpoint in protected_endpoints and not session.get("authenticated"):
        return redirect(url_for("login"))
    if (
        request.endpoint in ("dashboard", "export_events", "request_reauthentication")
        and session.get("step_up_pending")
    ):
        return render_step_up(session.get("step_up_result", {}))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'; object-src 'none'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self' data:; connect-src 'self'",
    )
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    if request.endpoint != "static":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.errorhandler(400)
def bad_request(error):
    return render_template(
        "error.html",
        message=getattr(error, "description", "Reload the page and try again."),
    ), 400


def render_step_up(result, error=None, status=200):
    session["step_up_pending"] = True
    session["step_up_result"] = result
    return render_template(
        "stepup.html",
        result=result,
        error=error,
        events=session_lock.get_events(session),
    ), status


def render_revoked(result):
    session.clear()
    return render_template("revoked.html", result=result), 403


@app.route("/", methods=["GET", "POST"])
def login():
    if session.get("authenticated"):
        return redirect(url_for("dashboard"))

    error = None
    if request.method == "POST":
        attempts = session_lock.store.get_counter(
            LOGIN_COUNTER_KEY, "failed_login", LOGIN_FAILURE_WINDOW_SECONDS
        )
        if attempts >= LOGIN_FAILURE_LIMIT:
            error = "Sign-in is temporarily locked after five failed attempts. Wait five minutes and try again."
            return render_template(
                "login.html",
                error=error,
                expired=False,
                show_demo_credentials=(
                    "SESSIONLOCK_UI_USERNAME" not in os.environ
                    and "SESSIONLOCK_UI_PASSWORD" not in os.environ
                ),
                show_totp_setup=not IS_PRODUCTION,
                demo_username=DEMO_USERNAME,
                totp_secret=TOTP_SECRET,
            ), 429
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        username_matches = hmac.compare_digest(
            username.encode("utf-8"), DEMO_USERNAME.encode("utf-8")
        )
        password_matches = check_password_hash(DEMO_PASSWORD_HASH, password)
        if username_matches and password_matches:
            session_lock.store.clear_counter(LOGIN_COUNTER_KEY, "failed_login")
            session.clear()
            session.update(login_mfa_pending=True, login_username=DEMO_USERNAME)
            return redirect(url_for("verify_login"))
        attempts = session_lock.store.increment_counter(
            LOGIN_COUNTER_KEY, "failed_login", LOGIN_FAILURE_WINDOW_SECONDS
        )
        error = (
            "Sign-in is temporarily locked after five failed attempts. Wait five minutes and try again."
            if attempts >= LOGIN_FAILURE_LIMIT
            else "Those credentials were not accepted."
        )

    return render_template(
        "login.html",
        error=error,
        expired=request.args.get("expired", ""),
        totp_secret=TOTP_SECRET,
        show_demo_credentials=(
            "SESSIONLOCK_UI_USERNAME" not in os.environ
            and "SESSIONLOCK_UI_PASSWORD" not in os.environ
        ),
        show_totp_setup=not IS_PRODUCTION,
        demo_username=DEMO_USERNAME,
    )


@app.route("/dashboard")
@session_lock.protect(on_step_up=render_step_up, on_revoke=render_revoked)
def dashboard():
    result = g.sessionlock
    events = session_lock.get_events(session)
    transport_signal = next(
        (item for item in result["signal_details"] if item["key"] == "tls_channel"),
        None,
    )
    transport = transport_signal["current"] if transport_signal else "Unavailable"
    return render_template(
        "dashboard.html",
        result=result,
        events=events,
        network_intelligence=getattr(g, "network_intelligence", {}),
        transport=transport,
    )


@app.route("/login/verify", methods=["GET", "POST"])
def verify_login():
    """Require a valid authenticator code before creating an authenticated session."""
    if session.get("authenticated"):
        return redirect(url_for("dashboard"))
    if not session.get("login_mfa_pending"):
        return redirect(url_for("login"))

    error = None
    attempts = session_lock.store.get_counter(
        LOGIN_TOTP_FAILURE_COUNTER_KEY, "failed_login_totp", LOGIN_FAILURE_WINDOW_SECONDS
    )
    if request.method == "POST":
        if attempts >= LOGIN_FAILURE_LIMIT:
            error = "Sign-in verification is temporarily locked after five incorrect codes. Wait five minutes and try again."
            return render_template("login_verify.html", error=error), 429

        matched_counter = matching_totp_counter(
            TOTP_SECRET, request.form.get("code", "").strip()
        )
        code_is_new = (
            matched_counter is not None
            and session_lock.store.consume_totp_counter(DEMO_USERNAME, matched_counter)
        )
        if code_is_new:
            session_lock.store.clear_counter(
                LOGIN_TOTP_FAILURE_COUNTER_KEY, "failed_login_totp"
            )
            session.clear()
            session.update(
                authenticated=True,
                username=DEMO_USERNAME,
                session_created_at=time.time(),
                last_activity_at=time.time(),
            )
            # Capture the trusted baseline only after password AND authenticator
            # verification have both succeeded.
            session_lock.create_baseline(request, session)
            return redirect(url_for("dashboard"))

        attempts = session_lock.store.increment_counter(
            LOGIN_TOTP_FAILURE_COUNTER_KEY,
            "failed_login_totp",
            LOGIN_FAILURE_WINDOW_SECONDS,
        )
        error = (
            "Sign-in verification is temporarily locked after five incorrect codes. Wait five minutes and try again."
            if attempts >= LOGIN_FAILURE_LIMIT
            else "That code was incorrect, expired, or already used. Enter the latest code from your authenticator app."
        )
        return render_template("login_verify.html", error=error), (
            429 if attempts >= LOGIN_FAILURE_LIMIT else 401
        )

    return render_template("login_verify.html", error=error)


@app.route("/reauthenticate", methods=["POST"])
@session_lock.protect(on_step_up=render_step_up, on_revoke=render_revoked)
def request_reauthentication():
    """Offer a real, user-initiated authenticator challenge from the dashboard."""
    result = dict(g.sessionlock)
    result["manual"] = True
    session_lock.record_event(
        session,
        "Authenticator verification requested",
        "The user requested an identity check from the protected dashboard.",
        "step",
    )
    session["sessionlock_step_up_return_to"] = url_for("dashboard")
    return render_step_up(result)


@app.route("/events.csv")
@session_lock.protect(
    on_step_up=render_step_up,
    on_revoke=render_revoked,
    require_recent_step_up_seconds=5 * 60,
)
def export_events():
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(("timestamp", "event", "details", "decision_tone"))
    for event in session_lock.get_events(session):
        writer.writerow((
            event.get("timestamp", ""),
            event.get("title", ""),
            event.get("detail", ""),
            event.get("tone", ""),
        ))
    return Response(
        stream.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=sessionlock-events.csv",
            "Cache-Control": "no-store",
        },
    )


@app.route("/verify", methods=["POST"])
def verify_step_up():
    if not session.get("step_up_pending") or not session.get("step_up_result"):
        return redirect(url_for("dashboard"))

    attempts = session_lock.store.get_counter(
        STEP_UP_COUNTER_KEY, "failed_totp", STEP_UP_FAILURE_WINDOW_SECONDS
    )
    if attempts >= STEP_UP_FAILURE_LIMIT:
        return render_step_up(
            session["step_up_result"],
            "Verification is temporarily locked after five incorrect codes. Wait five minutes and try again.",
            429,
        )

    matched_counter = matching_totp_counter(
        TOTP_SECRET, request.form.get("code", "").strip()
    )
    code_is_new = (
        matched_counter is not None
        and session_lock.store.consume_totp_counter(DEMO_USERNAME, matched_counter)
    )
    if code_is_new:
        session_lock.store.clear_counter(STEP_UP_COUNTER_KEY, "failed_totp")
        session.pop("step_up_pending", None)
        session.pop("step_up_result", None)
        session_lock.accept_context_after_step_up(request, session)
        return_to = session.pop("sessionlock_step_up_return_to", None)
        if not isinstance(return_to, str) or not return_to.startswith("/") or return_to.startswith("//"):
            return_to = url_for("dashboard")
        return redirect(return_to)

    attempts = session_lock.store.increment_counter(
        STEP_UP_COUNTER_KEY, "failed_totp", STEP_UP_FAILURE_WINDOW_SECONDS
    )
    session_lock.record_event(
        session,
        "TOTP verification failed",
        "Attempt %d of 5; submitted code was not stored." % attempts,
        "revoke" if attempts >= STEP_UP_FAILURE_LIMIT else "step",
    )
    if attempts == STEP_UP_FAILURE_LIMIT:
        session_lock.record_event(
            session,
            "Step-up temporarily locked",
            "Five incorrect codes within five minutes. No submitted code was stored.",
            "revoke",
        )
    return render_step_up(
        session["step_up_result"],
        (
            "Verification is temporarily locked after five incorrect codes. Wait five minutes and try again."
            if attempts >= STEP_UP_FAILURE_LIMIT
            else "That code was incorrect, expired, or already used. Enter the latest code from your authenticator app."
        ),
        429 if attempts >= STEP_UP_FAILURE_LIMIT else 401,
    )


@app.route("/logout", methods=["POST"])
def logout():
    session_lock.record_event(
        session,
        "Session ended",
        "The user signed out of the dashboard demo.",
        "neutral",
    )
    session_lock.clear_baseline(session)
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    if IS_PRODUCTION:
        raise SystemExit(
            "Production mode cannot use Flask's development server. "
            "Run the legacy Flask example with a WSGI server, for example: gunicorn legacy_flask_app:app"
        )
    app.run(host="127.0.0.1", port=5000, debug=False)
