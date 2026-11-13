# ContextLatch application middleware

For the complete separate-host demonstration, start the local console and
ContextLatch Session Lab as described in the project's [README](../README.md).
The Session Lab uses this middleware as its local enforcer, reads the demo
policy over a signed control connection, and sends minimized signed decision
summaries back to the console. This console bridge belongs to the paired local
demonstration; the reusable middleware itself does not phone home or require
this capstone console at runtime.

ContextLatch is a Python component installed into an existing web application.
It runs in that app's request pipeline; it is not a second web app, identity
provider, hosted dashboard, or authentication replacement. The host retains its
login, MFA, cookies, server-side session store, protected routes, and session
revocation behavior.

This is server-side request-context risk middleware. It is not Google's
Device Bound Session Credentials (DBSC) protocol and does not bind credentials
to a browser or device key.

## Install into a host project

The source package can be installed from a checkout of this project:

```bash
python -m pip install -e "/absolute/path/to/contextlatch-source"
```

The distributable is named `contextlatch-session-middleware` (source version
`0.4.0`), and its public imports are `contextlatch.ContextLatchMiddleware`,
`contextlatch.FlaskContextLatch`, and `contextlatch.SessionContextGate`. It is not published to PyPI yet. Editable
installation is intended for local integration and development; a release
artifact must be built and published before consumers can use a plain
`pip install contextlatch-session-middleware`.

To produce a wheel for another host project before a public release:

```bash
cd /absolute/path/to/contextlatch-source
python -m pip wheel --no-deps --wheel-dir dist .
python -m pip install /absolute/path/to/contextlatch-source/dist/contextlatch_session_middleware-0.4.0-py3-none-any.whl
```

For a repeatable local release check that builds the wheel, installs it into a
clean temporary target, verifies the package metadata and public imports, and
writes the verified artifact to `dist/`, run this from the ContextLatch source
checkout:

```bash
./venv/bin/python scripts/verify_release.py
```

The check removes its temporary install/build files on exit. It does not
publish the package or require credentials for a package index.

The runtime dependency is Starlette. FastAPI and Flask are optional independent
extras; a Flask-only host does not need FastAPI:

```bash
python -m pip install -e "/absolute/path/to/contextlatch-source[app]"
python -m pip install -e "/absolute/path/to/contextlatch-source[flask]"
python -m pip install -e "/absolute/path/to/contextlatch-source[fastapi]"
```

Install only the extra matching the host's framework; `[flask]` and `[fastapi]`
are independent. To remove the package from that host environment:

```bash
python -m pip uninstall contextlatch-session-middleware
```

Then remove the adapter registration, route decorators, and host callbacks from
the application. This does not delete the host's sessions or database rows;
those remain owned by the host and must follow its retention policy.

## FastAPI / Starlette integration

The resolver must validate the host's existing session credential and return
the corresponding mutable **server-side** record. The record must not be a
client-controlled cookie payload. Adapt the `host_sessions` calls below to the
host's real database, Redis store, or session service:

```python
from fastapi import FastAPI, Request
from contextlatch import ContextLatchMiddleware, SessionContextGate

app = FastAPI()
gate = SessionContextGate()


async def resolve_host_session(request: Request):
    credential = request.cookies.get("app_session")
    if not credential:
        return None
    # Validate/resolve the credential and return mutable server-side state.
    return await host_sessions.get_authenticated(credential)


async def revoke_host_session(record: dict, request: Request):
    # Invalidate the actual host credential, not just the in-memory record.
    await host_sessions.revoke(record["id"])


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=resolve_host_session,
    revoke_session=revoke_host_session,
    gate=gate,
    excluded_paths=("/login", "/mfa/verify", "/health"),
)
```

In the host's successful password-plus-MFA handler, capture the baseline into
the server-side record and save it:

```python
async def after_login_mfa_success(server_record: dict, request: Request):
    gate.capture_request_after_auth(server_record, request)
    await host_sessions.save(server_record)
```

The middleware checks resolved sessions before protected route code:

- `ALLOW`: the request continues to the protected route.
- `STEP_UP`: returns HTTP **428** (`STEP_UP_REQUIRED`) without running the
  route. The host should begin its own MFA step-up flow. Only after successful
  verification, refresh and persist the baseline, then retry the request:

  ```python
  async def after_step_up_mfa_success(server_record: dict, request: Request):
      gate.refresh_request_after_step_up(server_record, request)
      await host_sessions.save(server_record)
      # The host retries the blocked protected request after this succeeds.
  ```

- `REVOKE`: calls `revoke_host_session` and returns HTTP **401**
  (`SESSION_REVOKED`) without running the route.

- `RESTRICT`: returns HTTP **403** without running the route when required
  evidence is missing or stale for a critical action. `on_decision` can persist
  minimized evidence, policy version, reason codes, and sensitivity. If a
  resolver, observer, policy, or audit callback fails, the protected request
  fails with a server error rather than silently becoming `ALLOW`.

Unauthenticated requests for which the resolver returns `None` continue to the
host app's normal authentication behavior. Exclude login, MFA, health, static,
and other public routes that should not be checked. The resolver is responsible
for validating the host session token and retrieving authoritative server
state. If it depends on identity placed on the request by another middleware,
configure and test the ASGI stack so that state exists before ContextLatch
resolves the session.

The host session record must be mutable. For database-backed stores, persist
the record after baseline capture or refresh; mutating a temporary Python
dictionary alone does not update the database. Keep the record and baseline on
the server, protect session writes against stale concurrent updates, and ensure
revocation invalidates the credential used by later requests.

The middleware accepts synchronous or asynchronous session-resolver,
revocation, request-observer, decision-observer, and protection callbacks.
The resolver must return a mutable mapping or `None`; the observer must return
a mapping of server-observed signal values. Callback failures are surfaced;
they are not converted to successful access. Error responses use
`Cache-Control: no-store` and do not include raw baseline/current signal values.

Both adapters accept an optional route-specific action guard. The ASGI
`action_guard(request, record, decision)` may return a Starlette `Response` to
stop the host route, or `None` to continue; Flask accepts the equivalent
synchronous callback and a Flask response. The hook runs only after the
deterministic policy returns `ALLOW`, so it can add a narrower control such as
a temporary sensitive-operation hold without overriding `STEP_UP`,
`RESTRICT`, or `REVOKE`. Bind any release to the authenticated server-side
session, exact method and path, a short expiry, and one use. Do not persist or
replay sensitive request bodies in the guard. The console's IAM-UEBA action
hold is experimental and is not automatically enabled in separately
integrated host applications.

## Flask integration

Flask uses the first-class WSGI `before_request` adapter, not the ASGI
middleware. The adapter resolves the host-owned server session and makes the
same evidence-aware decision before a selected route:

```python
from flask import Flask, jsonify, request
from contextlatch import FlaskContextLatch, SessionContextGate

app = Flask(__name__)
gate = SessionContextGate()

def resolve_host_session(request):
    token = request.cookies.get("app_session")
    return host_sessions.get_authenticated(token) if token else None

def revoke_host_session(record, request):
    host_sessions.revoke(record["id"])

latch = FlaskContextLatch(
    app,
    session_resolver=resolve_host_session,
    revoke_session=revoke_host_session,
    gate=gate,
    excluded_endpoints=("login", "verify_mfa", "step_up", "health"),
    action_sensitivity=lambda request: (
        "critical" if request.path.startswith(("/payments", "/admin")) else "normal"
    ),
)

@app.post("/payments/transfer")
@latch.protect("critical")
def transfer():
    return jsonify({"accepted": True})

def after_login_mfa_success(server_record):
    latch.capture_after_auth(server_record, request)
    host_sessions.save(server_record)

def after_step_up_mfa_success(server_record):
    latch.refresh_after_step_up(server_record, request)
    host_sessions.save(server_record)
    # The host retries the blocked request only after MFA succeeds.
```

`FlaskContextLatch.protect("low" | "normal" | "high" | "critical")` marks
route sensitivity. The host may instead supply `action_sensitivity(request)`.
By default, `ALLOW` continues; `STEP_UP` returns 428 for the host's MFA flow;
`RESTRICT` returns 403; and `REVOKE` calls the host invalidator and returns
401. Supply `step_up_response` when the host wants the adapter to return its
own MFA response directly. The host must save a new baseline only after its
own MFA succeeds.

The standalone local host at `examples/flask_host_demo.py` exercises this
adapter with an isolated SQLite-backed test account. Start it with
`Start Flask Host Demo.command`; it listens at `http://127.0.0.1:8011` only.
It is an additional controlled local example, not the primary paired demo or
a production host template.

## Paired-demo policy and event connection

The middleware is an in-process enforcement component and does not contact
ContextLatch's console by default. The current Session Lab example adds two
explicit integration channels: it reads the effective `demo` tenant policy
from `GET /api/partner/policy` using a timestamped HMAC request signature, and
its `on_decision` callback sends a timestamped HMAC-signed summary to
`POST /api/partner/events`. The authenticated console displays accepted
summaries under **Host app events**. The event contains only a random event ID,
host/action labels, decision, drift score, and changed-signal names. The
receiver enforces a 60-second signature window, deduplicates event IDs,
limits event size, and bounds retained rows.

For the local paired demo, the Session Lab and console use the same generated
owner-only key under `instance/`. A separately deployed host can set
`CONTEXTLATCH_PARTNER_SECRET` to the same high-entropy value and
`CONTEXTLATCH_CONTROL_URL` to the console endpoint; keep that secret outside
source control. See [examples/session_lab.py](../examples/session_lab.py) for
the working policy bridge, outbox, and sender, and [backend/main.py](../backend/main.py)
for the receiver.

The local paired control route is scoped to one registered app ID and the
`demo` tenant. It fails closed when the main console cannot supply a valid
policy. Event delivery is buffered in the Session Lab's local outbox and
retried after temporary failures. This remains a one-host capstone bridge, not
a production multi-tenant control service: it has one shared signing secret,
no per-host key rotation or provisioning UI. For production, use per-host
credentials and rotation, explicit data retention/consent controls, and an
independently operated control/event service. Never send passwords, bearer
cookies, raw session IDs, payment/order details, IP addresses, or raw
User-Agent values just to populate a monitoring dashboard.

## Signals and deployment boundaries

By default, request observation uses the peer address seen by the app,
User-Agent browser/OS families, and HTTP/HTTPS scheme. Evidence records label
the source, freshness, validation method, and limitation. Forwarded headers are
ignored. Configure and validate trusted proxy handling in the host framework
before using proxy-derived addresses. These signals are imperfect risk inputs,
not identity proof, device attestation, physical location, or evidence of an
attack. See [EVIDENCE_AWARE_POLICY.md](EVIDENCE_AWARE_POLICY.md) for the policy
rules and [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md) for declared versions and
verification scope. Default weights and thresholds are not empirically
established security values.

The package does not create operator accounts, persist host sessions, verify
MFA, publish audit events, or revoke host credentials without the callbacks
provided by the host. It is a source-installable capstone component, not a
publicly released or independently security-reviewed production product.

## Demonstrate the integration

Use the existing ContextLatch web app, which is served at
**http://127.0.0.1:8000**. Sign in, open **Integrations** in its sidebar, and
review/copy the FastAPI integration sample. Select **Test mounted middleware**
to call the protected probe in this same app: unchanged context should reach
the route with `ALLOW`, while a controlled browser-family change should be
blocked with `STEP_UP` until the existing host verifies TOTP and retries. The
decision is written to the app's existing SQLite audit timeline. This page
demonstrates the installed component in the existing product; it does not
launch a second console.

To run the main app from this checkout:

```bash
cd /absolute/path/to/contextlatch-source
python -m pip install -e ".[app]"
cd web && npm ci && npm run build
cd ..
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Stop the server with Control+C. Keep the local app bound to loopback; the
capstone is not a hardened public deployment.
