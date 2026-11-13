# ContextLatch

**Working title:** ContextLatch — Risk-Adaptive Session Integrity for Web Applications

ContextLatch is a local application-layer security research prototype. After the host application completes authentication and MFA, its shared policy compares each protected request with the saved context baseline and qualifies the result using signal provenance, freshness, and route sensitivity. It emits explainable `ALLOW`, `STEP_UP`, `RESTRICT`, or `REVOKE` decisions; the host remains responsible for authentication, persistence, MFA, and credential invalidation.

The active security console is one FastAPI service and a React + TypeScript workspace. Its Overview, Sessions, Organization access, Event timeline, Analytics, Live ML model, Research evaluation, Integrations, Demo app decisions, and Risk policy pages read from backend and persisted records. It does not display preloaded activity or invented attack metrics. The protected demo app is mounted inside the same service at `/session-lab/`; it keeps its own TOTP flow, session cookie, SQLite session store, protected routes, and action log to demonstrate a real host integration.

## Architecture

The product has one operator console and one connected protected-app demo,
served from the same local address. (1) The reusable middleware package has
Starlette/FastAPI and Flask adapters; (2) the console manages policy and reviews
events; (3) the protected demo app at `/session-lab/` demonstrates those rules
on host-owned sessions and routes. The console supplies policy through a
signed, read-only endpoint and receives signed, minimized decision summaries.
The demo app keeps its own authentication and session database to preserve the
real host-integration boundary. Controlled scenarios are available inside the
same service at `/attack-lab/`; the Flask adapter remains an optional developer
example in source. The live IF+LOF signal runs only in the main app's
authorization path; it is not part of the reusable middleware package.

For a visual component map and end-to-end `ALLOW` / `STEP_UP` / `RESTRICT` / `REVOKE`
sequence, see [docs/ARCHITECTURE_AND_FLOW.md](./docs/ARCHITECTURE_AND_FLOW.md).

Python is retained because the policy and ML work are Python-based. FastAPI provides the HTTP API; React and TypeScript provide the interactive dashboard. SQLite keeps this single-machine capstone easy to run and inspect. This stack is a practical fit for the project, not a claim that one language or framework is universally “best.”

The reusable session middleware and decision API are shipped from **contextlatch/** and **contextlatch_core/**. The main demonstration runs on FastAPI; **python3 app.py** is also a FastAPI entry point. External host applications connect their own authentication, context sources, protected routes, and step-up/revoke handlers.

The identity service now supports organization creation, owner enrollment,
membership roles, member provisioning, role changes, and account-wide session
revocation. Organization operations are permission-checked against the signed
in session; sensitive changes require a recent authenticator check. This is an
initial organization-aware prototype, not a completed hosted multi-tenant
service: every operator API and stored record still needs a full isolation
review before multiple real organizations share one deployment. For
production-mode startup requirements, HTTPS/reverse-proxy configuration,
health probes, and remaining deployment blockers, see
[docs/PRODUCTION_HARDENING.md](./docs/PRODUCTION_HARDENING.md). The optional
shared PostgreSQL backend is configured with `CONTEXTLATCH_DATABASE_URL`; it
needs a live database deployment and compatibility validation before hosted
use.

### Push and deploy the main console to Render

The checked-in [render.yaml](./render.yaml) builds both the Python service and
the React frontend. To publish changes from your local project folder:

```bash
git status
git add backend/main.py examples/education_portal.py examples/education_portal.html tests/test_api_integration.py tests/test_education_portal.py render.yaml README.md
git commit -m "Connect education portal to organization controls"
git push origin HEAD
```

In Render, create or update the service from the repository's Blueprint and
wait for the build to finish. The Blueprint intentionally asks for these
private values instead of storing them in Git:

- `CONTEXTLATCH_DATABASE_URL`: a managed PostgreSQL connection URL. This is
  important because passkeys, organizations, and sessions must survive service
  restarts and deploys; Render's default filesystem is ephemeral.
- `CONTEXTLATCH_USERNAME` and `CONTEXTLATCH_PASSWORD`: a new operator account
  name and unique password (at least 12 characters).
- `CONTEXTLATCH_TOTP_SECRET`: a private Base32 authenticator seed with at
  least 160 bits.
- `CONTEXTLATCH_ALLOWED_HOSTS`: `contextlatch.onrender.com`, plus any custom
  domain you attach.

The Blueprint generates `CONTEXTLATCH_SECRET_KEY` and sets
`CONTEXTLATCH_TLS_TERMINATED=1` for Render's HTTPS proxy. Do not copy local
demo credentials or secrets into production. After deploy, confirm
`https://contextlatch.onrender.com/api/health` reports both API and database
checks as `ok`, then sign in and open Organization. Existing PostgreSQL
installations are upgraded additively at startup.

The same Blueprint also defines a separate
`contextlatch-education-portal` service with its own persistent disk and HTTPS
URL. It needs a paid Render plan to keep that disk mounted. Its initial
`CONTEXTLATCH_APP_ID` and `CONTEXTLATCH_APP_KEY` are intentionally left for
you to supply after registering the portal from the main console:

1. Deploy both services and open
   `https://contextlatch-education-portal.onrender.com/api/health`.
2. Sign in to `https://contextlatch.onrender.com`, open **Organization**, add a
   business unit if needed, and register **Meridian Campus Portal** with
   base URL `https://contextlatch-education-portal.onrender.com`.
3. Copy the one-time app ID and key into the education service's private
   `CONTEXTLATCH_APP_ID` and `CONTEXTLATCH_APP_KEY` settings, then redeploy that
   service. Never put the key in frontend code or Git.
4. Open the portal, confirm its connection badge reports **ContextLatch
   connected**, and verify the app is reporting in the main Organization
   portfolio. Organization controls (monitor, step-up, restrict sensitive
   writes, revoke sessions) are enforced by its request middleware.

The education service also requires a private student username, password,
Base32 TOTP seed, and cookie key. Configure an authenticator app with that
TOTP seed. Student courses, attempts, MFA replay counters, and sessions belong
to the portal's own database; the main console receives only minimized
middleware decision summaries and control acknowledgements.

To redeploy later, push to the branch connected to Render and wait for its
automatic deploy (or use Render's **Manual Deploy → Deploy latest commit**).
Do not delete or replace the managed database when a deploy fails; doing so
deletes organization and passkey records.

## What the running app observes

After a correct password and a valid, unused six-digit TOTP, the server captures:

- the peer IP address seen by the ASGI server;
- browser family and operating-system family parsed from the actual User-Agent header;
- HTTP or HTTPS as observed by the application server.

The app ignores forwarded-IP headers by default. On this Mac, the peer address is normally loopback, so a local run cannot represent a real visitor changing countries. Context values are risk signals, not identity proof, physical location, or evidence that an attacker is present. Country, ASN, GPS, TLS fingerprints, and device identity are not live policy inputs. A separately configured local IP database can provide coarse country/ASN estimates, but those estimates are not physical-location evidence and are not enabled as authorization signals by default.

The dashboard sends a protected context-check request every 10 seconds while open. These are actual browser-to-backend requests. They re-evaluate context but do not extend the inactivity timer, so background polling cannot keep an unattended session alive. The transparent weighted score remains a policy input. Provenance/freshness and route sensitivity qualify the decision: weak client-only changes cannot revoke on their own; a revoke also requires a changed server-observed or trusted-proxy-derived signal marked validated with a non-empty validation explanation. This is an accidental-mislabel guard, not cryptographic proof; the host adapter must create truthful evidence from server-side checks. Critical actions can be restricted when required evidence is missing or stale. A loopback IP is normally stable and cannot demonstrate a genuine cross-network change.

By default, the backend stores sessions and audit events in **instance/contextlatch.sqlite3**. Set `CONTEXTLATCH_DATABASE_URL` to use PostgreSQL for shared session, revocation, audit, policy, rate-limit, and ML-observation state. The PostgreSQL integration uses transaction locks for audit-chain updates, authenticator replay counters, and rate-limit writes; its dialect bridge is intentionally limited to this application's SQL. It has been covered by SQL-translation checks but still needs integration tests against a live PostgreSQL deployment, load testing, and failover testing before hosted use. Each audit event links to its predecessor with a SHA-256 digest, and the stored chain head lets the Event timeline detect edits, gaps, reordering, and deletion of the retained tail. This is tamper evidence, not an immutable ledger: a database administrator can rewrite events and chain metadata. Independent signing or external anchoring is required for that stronger guarantee. The backend also hashes session identifiers before persistence, expires sessions after inactivity and at a maximum lifetime, rejects reused TOTP time-steps, rate-limits sign-in and code failures, uses CSRF tokens on state-changing API requests, and protects CSV event export with a recent authenticator check. Database export requires recent authenticator verification; PostgreSQL exports need `pg_dump` and `pg_restore` installed. Backups contain sensitive account and session data and must be stored privately. Existing databases may also contain unused historical model observations from earlier versions. The generated local signing key and TOTP secret are stored under **instance/** with restrictive file permissions. Do not expose the local evaluation configuration on a public network.

## Application-layer integration

ContextLatch can be mounted inside an existing Starlette/FastAPI host. The host keeps its own login and MFA, then supplies validated server-side session and revocation callbacks:

    from contextlatch import ContextLatchMiddleware, SessionContextGate

    gate = SessionContextGate()
    app.add_middleware(
        ContextLatchMiddleware,
        session_resolver=resolve_host_session,
        revoke_session=revoke_host_session,
        gate=gate,
        excluded_paths=("/login", "/mfa/verify", "/health"),
    )

After successful host authentication and MFA, call `gate.capture_request_after_auth(record, request)` and save the updated server-side record. A `STEP_UP` response blocks the protected route with HTTP 428; after the host verifies its own MFA, refresh and persist the baseline, then retry. `REVOKE` invokes the host's callback and blocks the request with HTTP 401. The middleware never stores session data or verifies identity on the host's behalf.

The source distribution **contextlatch-session-middleware 0.4.0** exposes `ContextLatchMiddleware`, `FlaskContextLatch`, and `SessionContextGate`, including an optional route-scoped `action_guard` callback. It can be installed from the local checkout or a locally built wheel; it has not been published to PyPI. This is server-side context-risk middleware, not Google's DBSC browser/device-bound credential protocol. See **docs/MIDDLEWARE_GUIDE.md** for framework quickstarts, host callbacks, persistence requirements, and limitations.

The Integrations page also runs the distributable middleware on a protected route in this same authenticated app. Its probe demonstrates baseline `ALLOW`, context-change `STEP_UP`, host MFA refresh, and persisted audit decisions. The controlled scenario lab is mounted at `/attack-lab/`; the Flask adapter remains an optional developer example in source. For the security assumptions, residual risks, and capstone defense script, see **docs/THREAT_MODEL.md** and **docs/CAPSTONE_DEFENSE.md**.

## Live machine-learning design

The live app uses the evidence-aware deterministic policy for session-level authorization and two ML components: an experimental per-account Isolation Forest + Local Outlier Factor profile, and a shipped HistGradientBoosting artifact trained on IAM-UEBA. IF+LOF is advisory-only. The HistGradientBoosting model scores each real request using the benchmark's 17-feature contract and other server-recorded session baselines for the account. Its output is a score for the dataset's session-mismatch proxy label, not an attack probability, and cross-domain browser-session performance is unvalidated. As a narrow experimental intervention, a reference-threshold crossing can hold a high/critical write before its route runs; the hold is bound to that session, method, and path for ten minutes, and fresh TOTP permits one retry. This does not grant ordinary requests or revoke sessions, and it does not establish detection effectiveness. Live browser-session quality and false-challenge rates remain unknown.

The feature observations are persisted in local SQLite, but the fitted scikit-learn estimators are cached only in the running app process and rebuilt from those observations after restart. The Live ML Model page shows actual observation-source counts and the current request's detector ranks; a percentile is relative to the account's calibration observations, not an attack probability. For a repeatable demonstration, follow the **Live demonstration** section in [PRESENTATION_GUIDE.md](./PRESENTATION_GUIDE.md). A DevTools User-Agent change exercises deterministic browser-context step-up; it is not a stolen-cookie replay, and a same-context stolen-cookie replay is not detected by this prototype.

The Live ML model page shows both live signals, the shipped artifact score, session-history inputs, the per-account profile sample count, warm-up state, detector ranks, and calibration details. Historical IF+LOF observations are reused only when they match the current versioned feature schema; old-schema rows are ignored. The separate Research evaluation page compares IAM-UEBA candidates on its recorded mismatch proxy and, if official LANL inputs are obtained, compares models on enterprise-authentication data. Neither benchmark establishes browser-session security; unmarked records are not known benign. Keep benchmark metrics separate from live web-session claims.

## LANL benchmark

LANL’s official release describes 58 consecutive days of de-identified enterprise security events. The authentication file is about 7.2 GB compressed and the matching red-team marker file is about 4.8 KB. Download access is provided through the [official LANL dataset page](https://csr.lanl.gov/data/cyber1/), which asks for an email and a description of intended use. This repository contains only the streaming benchmark code; it does not contain or redistribute those files.

The LANL page currently requires you to submit an email address and intended-use description before it reveals the download links. Request access yourself; this project does not submit personal information or bypass the gate. Download only the two files required for this benchmark and place the original compressed files at `data/lanl/auth.txt.gz` and `data/lanl/redteam.txt.gz`. The `data/` directory is Git-ignored so the large dataset is not accidentally committed.

    cd ~/sessionlock-demo
    ./venv/bin/python research/lanl_benchmark.py --auth data/lanl/auth.txt.gz --redteam data/lanl/redteam.txt.gz

The default split uses days 1–35 for fitting, days 35–40 for threshold calibration, and day 40 onward for the chronological holdout. Calibration examples are not used for model fitting, and the holdout is not used to select the threshold. The script saves aggregate JSON to **instance/research/lanl_benchmark.json**, which the Research evaluation page reads. It compares Isolation Forest, LOF, their calibrated rank ensemble, and supervised Histogram Gradient Boosting where earlier red-team labels exist. LOF is capped to a seeded 20,000-row uniform sample for training, calibration, and unmarked holdout scoring; the other methods use the configured larger reservoirs. Metrics include weighted average precision and ROC AUC, observed holdout unmarked-event flag rate, and recall for listed red-team events at a pre-holdout 99th-percentile calibration threshold. These are results on this dataset only. Because unmarked events are not guaranteed benign and the dataset is a controlled red-team exercise, do not describe this as web-session accuracy or detection of every real attack. Keep the split and sample caps fixed before comparing models.

The benchmark report page shows **not run** until this command has completed against the official files. It identifies the two required files and displays the reproducible command; it never fills missing results with sample numbers. Completed reports record the runtime, Python/platform and library versions, input filenames and byte sizes, fixed split points, sampling caps, and seed alongside the aggregate metrics.

## IAM-UEBA model study

The Research evaluation page also reports a trained offline comparison using
the [IAM-UEBA Dataset](https://zenodo.org/records/22871318), DOI
`10.5281/zenodo.22871318`, licensed CC BY 4.0. It contains anonymized real
cloud-IAM events, including login/session lifecycle, browser, device, time,
and coarse geolocation context. The dataset contains no confirmed attack
labels. This study therefore predicts the source system's recorded
`flag_session_mismatch` event as a **proxy outcome**; sessions without that
event are unmarked, not confirmed benign. Do not present these metrics as
attack accuracy or proven security effectiveness.

To download and verify the official source file, then reproduce the training
and comparison:

```bash
./venv/bin/python scripts/download_iam_ueba.py
./venv/bin/python research/iam_ueba_benchmark.py
```

The 228 MB source file is stored under the Git-ignored `data/iam_ueba/`
directory and is not bundled into the project ZIP. The pre-trained estimator
is bundled as `models/iam_ueba_session_mismatch_model.joblib`, so live scoring
works without downloading the dataset. The script uses a
chronological 60/20/20 fit/calibration/holdout split, derives user context
novelty features from earlier sessions only, compares Histogram Gradient
Boosting with Isolation Forest and Local Outlier Factor, and saves aggregate
metrics under ignored `instance/research/` and refreshes the shipped estimator
under `models/`.
Model selection uses calibration data; the final holdout is not used to choose
the candidate. The FastAPI app loads that artifact and scores each live request
using the same 17-feature contract, transformed from the current request and
the account's other server-stored session baselines. The score is **not an
attack probability**: the source is cloud-IAM data, its label is a mismatch
proxy, and cross-domain browser-session performance is unvalidated. The
application uses a reference-threshold crossing only for a narrow action: a
high/critical middleware write can be paused before its route runs, recorded
as a session- and route-bound ten-minute hold, and released for one retry after
fresh TOTP. Closing the prompt leaves the action paused; the model cannot allow
ordinary requests, restrict routes, or revoke sessions. The evidence-aware
deterministic policy remains responsible for those session-level decisions,
and the per-account IF+LOF profile remains advisory. This action is an
experimental policy choice, not validated web-session detection performance.
The Integrations page's protected demo operation writes to the local audit
database only after the middleware allows the request.

## Workspace pages and APIs

- **Sessions** queries current account session records, hashed session references, status, and event counts. Session revocation requires recent TOTP and is written to the audit trail.
- **Event timeline** filters and searches actual persisted events, and checks the retained SHA-256 event chain against its stored head. CSV export is protected by recent TOTP. The chain detects record tampering but is not externally anchored or immutable against a database administrator.
- **Deployment readiness** runs live checks against the current instance and reports release blockers such as TLS, identity/tenant isolation, shared storage, external audit anchoring, monitoring, recovery drills, and independent review. It does not turn missing controls into a score or imply production approval.
- **Analytics** groups saved event records by date and decision; empty periods stay empty.
- **Live ML model** shows the per-account IF+LOF profile and the shipped IAM-UEBA-trained HistGradientBoosting score for the current request. IF+LOF remains advisory; a reference-threshold crossing from the IAM-UEBA model can hold one sensitive middleware write for fresh TOTP and a one-time retry. The feature provenance and cross-domain evaluation caveat are shown.
- **Evidence & provenance** shows live request signal sources, freshness, validation, and limitations.
- **Research evaluation** reads the saved offline LANL benchmark JSON, if present, and separately shows the 14-case controlled policy comparison; neither is presented as live browser-session efficacy.
- **Integrations** shows the Python adapter contract. The host application retains its identity provider, server-side session store, MFA, and session-revocation behavior.
- **Risk policy** edits SQLite-backed drift thresholds, signal weights, and method/path sensitivity rules; the update requires recent TOTP and is audited. Built-in write and critical-action floors cannot be lowered by a custom rule.

Authenticated page APIs re-evaluate request context. The evidence-aware deterministic policy can allow, require step-up, restrict, or revoke. The live ML profile is advisory and does not affect authorization.

## Run on the MacBook

Recommended local setup: Python 3.9 or newer, Node.js 20.19 or newer, and npm. The project has a one-click launcher:

1. Stop any older server using Control-C in its Terminal window.
2. Double-click **Start ContextLatch.command** in the project folder. If macOS blocks it, right-click the file and choose Open.
3. Keep the Terminal window open and visit **http://localhost:8000**.

To exercise HTTPS locally, double-click **Start ContextLatch HTTPS.command**
and visit **https://localhost:8000**. The launcher creates a localhost-only
self-signed certificate under ignored `instance/local-tls/`; accept the browser
warning for this local prototype only. Keep the private key on this machine.

The launcher creates or reuses the local virtual environment, installs the
Python package if needed, installs the locked web dependencies, builds the
React interface, and starts one ContextLatch service on port 8000. The console,
protected app demo, and controlled scenario lab are available from the same
origin. **Start SessionLock.command** remains a compatibility shortcut. The
Flask adapter remains a source example, not a second local product service.

For optional local HTTPS, provide readable PEM files in the launcher's
environment as `CONTEXTLATCH_TLS_CERTFILE` and `CONTEXTLATCH_TLS_KEYFILE`.
The complete ContextLatch app then uses HTTPS. A self-signed development certificate
causes a browser trust warning; see [docs/PRODUCTION_HARDENING.md](./docs/PRODUCTION_HARDENING.md)
for TLS deployment guidance. Production cookies are Secure-only and production
startup requires either direct TLS files or `CONTEXTLATCH_TLS_TERMINATED=1`
behind a trusted HTTPS reverse proxy.

Use **Run controlled scenarios** in Overview to open `/attack-lab/`. Sign in to
the main console first, then choose a preset or configure synthetic signal
changes, evidence quality, route sensitivity, and HTTP method. Each run is
submitted to the main API, evaluated by its active deterministic policy and
model scorers, and shown as before/after signal deltas, policy enforcement,
model feature changes, and bounded run history. The model comparison uses the
saved session baseline as a reference but does not train on the simulation.
A separate isolated middleware fixture enforces the simulated request; even a
simulated `REVOKE` does not step up or revoke the real console session.
Synthetic runs are stored separately from operational audit events and are
not added to model training observations. The displayed TEST-NET IP and
placeholder lookup are fixtures only; this demonstrates control flow, not
real attack detection or measured model effectiveness. Use **Open protected app** to see middleware
enforce policy inside an application. Both demos use the same service and
browser origin. The host demo has its own test account/session because that is
the application boundary the middleware protects. The main product uses one
Terminal window and stops with Control+C; it binds to `127.0.0.1` and should
not be exposed to a network.

Run the automated Python checks from the project directory with:

    ./venv/bin/python -m unittest discover -s tests -v

Build and type-check the frontend with:

    cd web
    npm run build

For manual startup:

    cd ~/sessionlock-demo
    python3 -m venv venv
    ./venv/bin/python -m pip install --editable ".[app]"
    cd web
    npm install
    npm run build
    cd ..
    CONTEXTLATCH_CONTROL_URL=http://localhost:8000 \
    ./venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000

To measure the active FastAPI app locally (not the retained Flask-era script):

    ./venv/bin/python scripts/evaluate_contextlatch.py --requests 100

To compare fixed-weight and evidence-aware decisions on hand-authored,
controlled scenarios (not a real dataset or effectiveness metric):

    ./venv/bin/python research/evaluate_evidence_policy.py

For the broader controlled policy matrix, with per-case decisions and
hand-authored expected outcomes (still not ground truth or effectiveness):

    ./venv/bin/python research/evaluate_policy_matrix.py \
      --output research/reports/evidence_policy_matrix.json

The current controlled run contains 14 predefined cases. Evidence-aware policy
matched all 14 hand-authored expected outcomes; fixed-weight policy matched 9.
The labels are design expectations rather than independent ground truth. The
Research evaluation page shows the saved per-case comparison and its limits.

Before handing a middleware build to another application, build the current
wheel and verify its public imports from a clean temporary install target:

    ./venv/bin/python scripts/verify_release.py

This writes the verified wheel to `dist/` and uses a temporary install target
for its import check. It does not publish the package or contact PyPI.

The command starts an isolated loopback server with a temporary SQLite database, signs in with a temporary generated local account, and measures alternating health and authenticated context-check requests. It removes the temporary state afterward. This is a reproducible local software-latency sample, not a production load test or security-effectiveness result; the two endpoints do different work, so their latency difference is descriptive rather than causal. Add `--report-out /path/to/report.json` to preserve the raw timings and environment metadata.

The local demonstration account is **admin / admin123** in organization ID
`demo`. It is intentionally local-only. New organizations can be created from
the sign-in page; the owner must enroll an authenticator before a session is
created. On first sign-in, a newly provisioned member follows the same TOTP
enrollment flow. Do not reuse these demo credentials outside the local project.

### Protected application demo

The protected app demo is mounted at `/session-lab/` inside the main ContextLatch
service, so it uses the same browser origin and launcher. It still has its own
signed cookie, TOTP enrollment, server-side SQLite session store, protected
routes, and action audit log. It reads the active `demo` tenant policy from the
console at `/api/partner/policy` using a timestamped HMAC request signature.
Its `ContextLatchMiddleware` enforces that policy before a protected route runs.
The host queues and sends a signed, minimized summary to `/api/partner/events`.
Protected requests fail closed if policy is unavailable; the outbox retries
event delivery after a temporary issue.

1. Start ContextLatch with **Start ContextLatch.command** and open
   **http://localhost:8000**. After the first password-and-authenticator sign-in,
   select **Add device passkey** on Overview. On later sign-ins, enter the
   organization ID and username and choose **Use device passkey**. The browser
   can request Touch ID, Face ID on a supported device, or its screen-lock
   credential.
2. Select **Open protected app** on Overview or Integrations.
3. In the protected app demo, use its local demo username, password, and authenticator seed
   shown under **Local demo access**. The baseline is captured after password
   and TOTP succeed.
   This separate demo sign-in represents the host application's identity; its
   credentials and passkey enrollments are separate from the console account.
4. Select **Check protected request** or **Open restricted record**. The
   second button writes a real local audit row only if the middleware allows
   the route. If a check requires step-up, approve **Use device passkey** or
   enter a valid TOTP code. Success refreshes the host baseline and retries
   the pending request. A cancelled or invalid passkey attempt leaves the
   protected request blocked and TOTP available. Three invalid TOTP attempts
   or three dismissed challenges revoke the host session.
5. To observe a browser-context change, use Chrome DevTools → More tools →
   Network conditions to override the User-Agent, then reload the lab and run
   the protected request again. The display compares server-observed current
   request values with the baseline captured at login. Developer tools cannot
   change the peer IP or switch HTTP to HTTPS; those require an actual network
   path or a real HTTPS listener.
6. Use **Manage policy** in the demo or return to the ContextLatch overview.
   The host reads the saved policy on its next protected request. Open
   **Demo app decisions** in the console to see its signed decision summary.

Console passkey setup and verification use the browser WebAuthn API with
required user verification and the `localhost` relying party. The device
performs biometric or screen-lock verification; the server stores credential
public-key data, not face images, fingerprints, or biometric templates. A
deployed host must use HTTPS, a stable production origin, and a reviewed
credential lifecycle (including recovery and account/device removal).

### Meridian Campus Portal

The Meridian Campus Portal is a separate FastAPI host app at
`examples/education_portal.py`, with its own responsive interface, SQLite
records, password and TOTP authentication, role-specific workspaces, campus
service requests, staff invitations, announcements, academic schedules,
question papers, and saved practice attempts. It is not served inside the
ContextLatch console. To run both apps locally, use two terminals. In
Terminal 1, start the console on port 8000:

```bash
cd ~/sessionlock-demo
./venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open [http://localhost:8000](http://localhost:8000), sign in, and go to
**Organization**. Register the portal at `http://localhost:8001` and copy the
one-time app ID and key. In Terminal 2, start the portal:

```bash
cd ~/sessionlock-demo
CONTEXTLATCH_CONTROL_URL=http://localhost:8000 \
CONTEXTLATCH_APP_ID=<registered-app-id> \
CONTEXTLATCH_APP_KEY=<registered-app-key> \
./venv/bin/python -m uvicorn examples.education_portal:app --host 127.0.0.1 --port 8001
```

Open [http://localhost:8001](http://localhost:8001) for the portal (use port
8011 if 8001 is occupied). A new student can register and activate their
account using an authenticator app. Faculty, professional staff, and
Chancellor accounts cannot be self-selected: an Administrator or Chancellor
issues a single-use invitation that expires after 72 hours; the invitee sets
their own password and enrolls their own authenticator. Each role receives
different navigation and server-enforced permissions. Administrators manage
invites and account access; service staff process student requests; faculty
publish course notices; the Chancellor sees aggregate campus summaries.

To enable the administrator workspace, configure the three private Render
environment values `CONTEXTLATCH_EDU_ADMIN_USERNAME`,
`CONTEXTLATCH_EDU_ADMIN_PASSWORD` (at least 12 characters), and
`CONTEXTLATCH_EDU_ADMIN_TOTP_SECRET` (Base32; enroll it in an authenticator).
The administrator is provisioned at service startup; the public signup flow
cannot create privileged accounts. Keep the app key on the portal server only.
For a separate Render service, use
the same Python dependencies and start command
`uvicorn examples.education_portal:app --host 0.0.0.0 --port $PORT`; set
`CONTEXTLATCH_CONTROL_URL`, `CONTEXTLATCH_APP_ID`, and
`CONTEXTLATCH_APP_KEY` in that service's private environment. Also set
`CONTEXTLATCH_EDU_USERNAME`, `CONTEXTLATCH_EDU_PASSWORD`,
`CONTEXTLATCH_EDU_TOTP_SECRET`, and `CONTEXTLATCH_EDU_COOKIE_KEY` to unique
secrets. Mount a persistent Render disk and set `CONTEXTLATCH_EDU_DATABASE`
to a file path under its mount: without persistent storage, student
authenticator replay state and practice results are lost on restart or deploy.
The portal service must use HTTPS in deployment. Courses, marks, schedules,
resources, and notices are original illustrative data and are not connected
to a real university student information system.

The portal's ContextLatch badge refreshes periodically. Use **ContextLatch
setup** in the top bar to open the main Organization console. The connection
status and control version are read from the registered app API; they do not
depend on shared browser cookies or a frontend-exposed app key.

The hosted portal URL is
`https://contextlatch-education-portal.onrender.com`. If its health endpoint
returns 404, the portal service has not been created/deployed in Render yet.
Create or update the Render Blueprint from this repository, deploy the
`contextlatch-education-portal` service, and wait for `/api/health` to return
`{"status":"ok"}` before registering its public URL in the hosted Organization
console. Render requires a paid service plan for the portal's persistent disk.
If local port 8001 is already occupied by the main console, run the education
portal on port 8011 instead, register `http://localhost:8011`, and open that
address in your browser.

The event payload stores only an event ID, host/action labels, decision, drift
score, and changed-signal names. It does not transmit the host session ID,
session cookie, IP value, raw User-Agent, or workspace content. The demo policy
endpoint is explicitly scoped to tenant `demo`; production integrations need
per-organization partner credentials, HTTPS, deployment-specific tenant
binding, and independent security review. Both local services bind to
loopback.

## Live demonstration

- Sign in with the local account and authenticator. The baseline is captured only after both succeed.
- Show the observed request values, score, policy decision, and session-scoped event timeline.
- Download a database backup after verifying identity. Explain that it is a consistent SQLite snapshot, that it requires recent authenticator verification, and that the file contains sensitive local data.
- Show the Sessions and Analytics pages after real requests; their activity timestamps are read from persisted SQLite state. Use the research evaluation page to distinguish software checks and local latency from model-effectiveness evidence.
- In the same desktop browser profile, use browser developer tools to override the User-Agent and reload. This sends a real request with a controlled changed header and exercises the configured STEP-UP branch; it is not proof of an attack or a real browser/device change.
- Verify with a fresh code. The backend refreshes the baseline and records the decision.
- Show revoke only with a real request-context change that crosses the threshold. On localhost, changing only browser family generally shows step-up; reaching revoke requires an additional observed signal change. Do not claim that a manual mock header or the offline dataset is live attacker telemetry.
- Explain that the live IF+LOF and pre-trained IAM-UEBA model outputs are advisory-only; the IAM-UEBA labels are session-mismatch proxies and the dataset does not establish browser-session performance. LANL remains a separate enterprise-authentication benchmark.

The offline LANL benchmark is a separate research activity, not needed to run the live app. See **CAPSTONE_PLAN.md**, **PRESENTATION_GUIDE.md**, and **EVALUATION.md** for project scope, review narration, and evidence status.

**Evaluation boundary:** **scripts/evaluate.py** is a retained Flask/SessionLock-era in-process measurement helper. It does not measure this FastAPI ContextLatch service and its output must not be reported as a result for the current capstone.

For policy rules and evidence categories see **docs/EVIDENCE_AWARE_POLICY.md**.
For labeled-data requirements and the model promotion gate see
**research/DATA_AND_VALIDATION_PLAN.md**.
SQLite tables and migrations are described in **docs/DATA_SCHEMA.md**.
Framework versions and verification scope are in **docs/SUPPORT_MATRIX.md**.
The literature comparison and bounded research contribution are in
**docs/research/LITERATURE_COMPARISON.md**.

## Guarded incident-response agent

The separate incident-response workspace contains a dry-run-by-default,
out-of-band coordinator. It reads minimized real local event records, validates
provider proposals with deterministic rules, and keeps request authorization
inside the existing middleware. Local SQLite deliberately cannot authorize
agent execution; a dedicated PostgreSQL role and approval-ticket functions are
required for supervised or autonomous operation. See
**docs/INCIDENT_RESPONSE_AGENT.md** for role provisioning, modes, configuration,
and limitations, and **docs/UI_CONTRACT.md** for the interface contract.

The ContextLatch console also creates tenant-scoped incidents from persisted
`REVOKE`, `RESTRICT`, and model-triggered sensitive-action `HOLD` events. It
correlates up to 15 minutes of same-session audit evidence, shows the actual
advisory model fields separately from the policy decision, and provides a
human-readable response playbook. Incident acknowledgment is recorded in the
hash-chained event log. Organization-owner email alerts use a persisted
notification outbox and SMTP with STARTTLS (or implicit TLS on port 465); the
console reports waiting, sent, or failed delivery rather than claiming an
email was sent. Configure `CONTEXTLATCH_ALERT_SMTP_HOST`,
`CONTEXTLATCH_ALERT_SMTP_PORT`, `CONTEXTLATCH_ALERT_SMTP_USER`,
`CONTEXTLATCH_ALERT_SMTP_PASSWORD`, and `CONTEXTLATCH_ALERT_FROM` in the
backend environment. The owner must have a real email address; `.local` and
example-domain addresses are intentionally excluded. Emails contain a
minimized summary and audit event references, not session cookies, raw IPs,
authenticator codes, or raw browser identifiers. Model output remains
advisory and is not presented as attack probability.

Organization owners can also enable desktop alerts from the Incident response
page. The browser asks for notification permission and checks for new persisted
incidents every 12 seconds while ContextLatch remains open. This local alert
channel does not require SMTP, but it is not a background Web Push service and
stops when the browser closes. For email, copy `.env.example` to `.env`, enter
the SMTP provider's TLS settings and app password, then restart with
`Start ContextLatch.command`. The owner email comes from the active organization
owner account; update the demo placeholder to a real address first.

## Boundaries

This is a research prototype, not a production identity or session-management service. The local build has one configured account and one TOTP seed. Same-context stolen-cookie replay is not detected. IP and User-Agent can change legitimately or be spoofed. The deterministic policy is configurable and not empirically optimized. Production would need account-specific enrollment and recovery, HTTPS termination with trusted proxy configuration, durable shared storage, privacy and retention governance, monitoring, and independent security review.
