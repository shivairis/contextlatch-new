# Capstone defense and reproducible demonstration

## Project statement

**ContextLatch** is an application-layer session-integrity prototype. After a
host application authenticates a user with password and MFA, it compares
selected observed request context with a server-side baseline. A transparent
policy allows the request, blocks it for the host's MFA step-up, restricts a
sensitive action when required evidence is missing or stale, or invokes the
host's revocation callback. The host keeps ownership of identity, MFA, session
storage, and protected business routes.

This is an engineering and evaluation contribution, not a claim of a novel
anomaly-detection algorithm or a validated commercial security product.

## Architecture and ownership

For presentation-ready architecture and request-sequence diagrams, see
[ARCHITECTURE_AND_FLOW.md](./ARCHITECTURE_AND_FLOW.md).

```text
Browser
  ├─ React + TypeScript workspace (the existing ContextLatch product)
  └─ signed session cookie + actual request headers
       ↓
FastAPI host application
  ├─ password and TOTP authentication
  ├─ mounted ContextLatch middleware on the integration probe route
  ├─ shared deterministic context policy and persisted policy settings
  ├─ host resolver / step-up refresh / session revocation callbacks
  ├─ experimental per-account IF + LOF profile (advisory-only; no enforcement)
  └─ SQLite: sessions, policy, audit events, bounded numeric observations
```

The middleware package is not a second console. The Integrations page in the
existing application documents how another Python host can mount it. A
protected probe in that same application runs the actual distributable
middleware against the host's existing session and audit persistence.

The main ContextLatch sign-in supports WebAuthn passkeys after an initial
password-and-authenticator sign-in. The device performs user verification
(Touch ID, Face ID on a supported device, or its screen-lock credential); the
server stores credential metadata, not biometric material. This uses the
platform passkey mechanism, not custom face recognition or fingerprint matching.

## Reproducible local setup

Requirements: Python 3.9+, Node.js 20.19+, and npm.

```bash
cd ~/sessionlock-demo
./Start\ ContextLatch.command
```

Keep the terminal open. The launcher starts the complete product at
<http://localhost:8000>. The protected app and controlled scenario lab are
mounted at `/session-lab/` and `/attack-lab/`. Use `localhost` for WebAuthn
passkeys; `127.0.0.1` is a different relying-party origin. Alternatively,
install and build manually:

```bash
cd ~/sessionlock-demo
python3 -m venv venv
./venv/bin/python -m pip install --editable ".[app]"
cd web
npm ci
npm run build
cd ..
./venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Run checks in another terminal from the project root:

```bash
./venv/bin/python -m unittest discover -s tests -v
cd web && npm run build
```

The local account is `admin` / `admin123`. On first sign-in, the app displays
the local TOTP setup secret. Enroll it in an authenticator app and complete the
code challenge. Do not reuse the local credentials or secret.

## Five-minute demonstration

1. **Authenticate.** Sign in and finish TOTP. Explain that the host captures
   the request baseline only after successful MFA.
2. **Show the existing product.** On Overview, point to the actual observed
   request, score, policy decision, and persisted event. Visit Sessions,
   Events, and Analytics to show host-owned SQLite state.
3. **Exercise mounted middleware.** Open **Integrations** and click **Test
   mounted middleware**. With unchanged request context it should report
   `ALLOW` and confirm the protected host route ran. This is not a second
   application or simulated console.
4. **Exercise step-up.** Use developer tools or a controlled browser setup to
   change the User-Agent browser family for the request, then run the
   integration probe. The middleware should return HTTP 428 before the
   protected route. Complete a fresh TOTP challenge; the existing app's
   pending-action flow retries the request against the refreshed baseline.
   User-Agent is client-controlled, so this is a policy-input demonstration,
   not evidence of a different physical device or an attack.
5. **Explain revoke carefully.** The unit and ASGI tests exercise the revoke
   callback. A localhost browser-family change alone normally requests
   step-up; the local network peer is stable. Do not claim to have produced a
   natural live network-change case if you have not.
6. **Show the Integrations guidance.** Explain that a real host supplies a
   validated server-side session resolver, persists the baseline only after
   MFA, routes step-up through its own MFA flow, and revokes its own credential.
   The local wheel is not a PyPI release.
7. **Show the ML boundary.** The live IF+LOF profile scores actual observations
   after its 50-sample warm-up, but its score is advisory-only and does not
   change authorization. It is experimental and unlabeled; accuracy and false-challenge rates are
   unknown. LANL enterprise-authentication results cannot validate
   browser-session security.
8. **Show the connected host.** Open `/session-lab/` within the main product and sign in
   with its local demo account and TOTP. Run **Open restricted record** with an
   unchanged context to show `ALLOW` and the host-owned audit row. Change the
   browser-family User-Agent in DevTools, then retry: the host middleware
   returns HTTP 428 before its route runs. Verify with a fresh TOTP code; the
   host refreshes its own baseline and retries once. In the console, open
   **Host app events** to see the signed decision summaries returned by the
   connected host. This changes a client-asserted signal; it is not proof of
   an attack or a physical-device change.
9. **Show the connected attack lab.** Sign in to the main console and open
   `/attack-lab/`. Run a preset or vary synthetic signals, evidence quality,
   sensitivity, and method. The response shows the active main-console policy
   decision, middleware enforcement, and both model outputs; the same run is
   also visible on Overview and the model page. The middleware evaluates an
   isolated fixture session, so even a displayed simulated `REVOKE` leaves
   the real console session active. Runs are not operational audit events or
   model training data. The TEST-NET address and evidence labels are controlled
   fixtures, not a real proxy check, live attack, or measured detection result.
10. **Show the research comparison.** Open **Research evaluation** in the
    console. The 14 fixed-weight versus evidence-aware cases are hand-authored
    policy tests, not independent ground truth or a security-effectiveness
    result. LANL stays `not_run` until the official files are obtained and the
    benchmark has actually completed.

## Research and evaluation protocol

Separate these evidence types during the defense:

1. **Software tests:** demonstrate implemented branches and contracts; they are
   not attack-detection accuracy measurements.
2. **Live local requests:** actual browser/server observations, usually over
   loopback. A changed request header is controlled policy input, not a real
   incident or device identity.
3. **Local API timings:** descriptive measurements on the recorded machine
   and run only. Health and authenticated session-check routes do different
   work; their difference is not a causal middleware overhead estimate.
4. **LANL offline benchmark:** pending until the official source files are
   present and the reproducible chronological benchmark is run. It compares
   Isolation Forest, novelty-mode LOF, a calibrated IF+LOF rank ensemble, and
   supervised Histogram Gradient Boosting where earlier red-team labels
   exist. LANL's enterprise authentication event results cannot establish
   browser-session model quality. Unmarked LANL rows are not confirmed benign.
5. **Live-model efficacy:** the model runs on actual local observations, but
   suitable labeled web-session data is still needed to measure precision,
   recall, and false-challenge rate. Current live model behavior is not an
   effectiveness result.

Do not invent datasets, imply a model was trained when no real benchmark run
exists, or claim that Isolation Forest + LOF is “best” without a relevant
held-out comparison.

## Likely questions

**What does the middleware add if the host already has authentication?**  
It centralizes request-context comparison and ALLOW / STEP_UP / RESTRICT /
REVOKE decisions within the host's request pipeline. It does not replace authentication
or determine the user's identity.

**Why does the host have to provide callbacks?**  
Only the host knows how its session credential is validated, where authoritative
session state lives, how MFA is verified, and how revocation invalidates future
requests. Clearing a middleware-local object would not revoke the host session.

**Is this Google's DBSC?**  
No. ContextLatch is server-side risk/context middleware. It does not bind a
credential to a browser-held device key or implement the DBSC protocol.

**Why use IP and User-Agent?**  
They are readily observable context signals for a reproducible prototype.
They are weak, can change for benign reasons, and can be spoofed. The system
uses them for risk policy, not identity proof.

**Is the ML trained and accurate?**  
The live IF+LOF profile fits from actual, unlabeled accepted local observations
after a 50-sample warm-up. Its score is advisory-only and cannot change an
authorization decision. There is no suitable labeled browser-session
evaluation; detection quality and false-challenge rate are unknown.

**Why include LANL if it is not web-session data?**  
It permits a separately scoped reproducible experiment on enterprise
authentication logs if the official data is obtained. It does not validate
the live browser-session policy and is never presented as that evidence.

**What prevents a model false positive from locking a user out?**  
The model has no live enforcement path. The deterministic policy alone makes
allow, step-up, or revoke decisions until relevant evaluation supports a change.

**What is missing for production?**  
Multi-user identity and authenticator lifecycle, recovery, trusted TLS/proxy
deployment, shared durable storage, privacy/retention governance, operational
monitoring, package release/provenance, load testing, and independent security
review.

## Defense claim

“This capstone implements and tests a host-integrated request-context policy
with MFA step-up and host-owned revocation. Its reusable middleware is
demonstrated inside the existing application. The product also runs an
experimental IF+LOF profile on actual local requests with a one-way step-up
boundary; its security effectiveness remains unknown until suitable labeled
web-session data is evaluated.”
