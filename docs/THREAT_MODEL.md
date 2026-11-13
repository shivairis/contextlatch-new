# ContextLatch threat model

## Scope and security objective

ContextLatch is a local capstone prototype for checking request context in an
authenticated web application's server-side request pipeline. Its objective is
to demonstrate a bounded response to selected context drift: continue a request,
require the host's step-up authentication, restrict a sensitive action when
required evidence is missing or stale, or ask the host to revoke its session.
It is not an identity provider, an authentication replacement, device
attestation, or a guarantee that account takeover will be detected.

This model covers the FastAPI console, its SQLite state, reusable
Starlette/FastAPI and Flask adapters, the separate local attack lab, and host
callbacks. The local launchers bind to loopback and use SQLite.
Production deployment assumptions are not silently inferred from this demo.

## Assets

| Asset | Why it matters | Current treatment |
| --- | --- | --- |
| Account password verifier and TOTP seed | Enables authentication | One local demo account; secret material is stored under `instance/` with restrictive file permissions. Demo credentials are not suitable for deployment. |
| Signed browser cookie and server-side session row | Carries the authenticated session | Signed cookie; session identifier is hashed in SQLite; idle and absolute expiry, explicit revocation, TOTP replay checks. |
| Post-authentication context baseline | Used for drift comparisons | Kept with the server-side session record; raw observed context is not returned in middleware error responses. |
| Policy thresholds and weights | Contribute to ALLOW / STEP_UP / RESTRICT / REVOKE | SQLite-backed and changed through an authenticated, recent-MFA-protected API. Evidence and route sensitivity qualify the score; values are not empirically optimized. |
| Audit events and model observations | Support review and experimental anomaly scoring | Stored in local SQLite; observations are bounded coarse numeric features, HMAC-account-keyed, unlabeled, and not ground truth. |
| Middleware package and callback contract | Runs inside a consuming host process | Built as a wheel for local verification; not published to PyPI or independently reviewed. The host remains authoritative for identity and revocation. |

## Trust boundaries and data flow

1. **Browser to application.** The browser controls its headers and may possess
   a signed session cookie. User-Agent is explicitly treated as a weak,
   client-controlled signal. The application must use HTTPS outside local
   loopback.
2. **Application middleware to host session service.** The host resolver must
   validate the incoming credential and return authoritative mutable
   server-side state. The middleware does not accept a client-supplied baseline
   as authority.
3. **Application to persistence.** SQLite stores sessions, policy, events, and
   feature observations. Local filesystem permissions and backups are part of
   the trust boundary; a local attacker with database or signing-key access is
   outside the protection provided by request-context checks.
4. **Reverse proxy to application.** Forwarded headers are ignored by default.
   If a deployment derives peer identity from proxy headers, it must configure
   a trusted-proxy boundary before those values are used.
5. **Model to deterministic policy.** The experimental model is an advisory
   escalation signal only. It may request step-up when deterministic policy
   would allow; it cannot grant access, weaken a step-up, or override revoke.
6. **Build and package consumers.** A host installs the package and supplies
   its own authentication, session persistence, MFA, and revocation callbacks.
   Wheel construction is checked locally; publishing, provenance, dependency
   review, and independent security review are not complete.

## Adversaries and relevant failure cases

- A remote party reusing a stolen cookie from a changed browser/network
  context. Detection depends on observed signal changes; same-context replay
  may pass.
- A credential-stuffing or password-guessing client. Rate limits and MFA raise
  the cost but do not establish resistance to distributed attacks.
- A legitimate user whose browser, network, or transport changes. This can
  cause unnecessary step-up or revocation.
- A client that spoofs User-Agent or another client-controlled input. A
  matching value is not device proof.
- A local user or process able to read or alter the SQLite database, signing
  key, application code, or backups. Local file access can defeat assumptions
  of this single-machine prototype.
- A malicious or misconfigured proxy that supplies an untrusted peer address.
- A client may submit spoofed or unstable context headers. These can affect the
  deterministic weighted policy and, after the live profile warm-up, can be
  learned as accepted behavior or trigger false step-up. The model never
  revokes or grants access; profile poisoning and false challenges remain risks.
- A host integration that resolves sessions incorrectly, does not persist a
  refreshed baseline, or reports revocation without invalidating its actual
  credential. The package cannot repair a host's callback contract.

## Controls and validation evidence

| Risk / failure | Control in this prototype | Evidence |
| --- | --- | --- |
| Request proceeds with no authenticated host session | Host-authenticated integration resolver and route-level auth guard | `tests/test_api_integration.py`: unauthenticated middleware probe returns 401 |
| Context drift reaches protected route without policy evaluation | ASGI middleware mounted in the existing FastAPI app on `/api/integration/` routes | HTTP integration test observes the middleware decision in the route response |
| Moderate drift is silently accepted | Deterministic policy returns HTTP 428 before protected route execution; host TOTP flow refreshes baseline before retry | Middleware ASGI tests and product HTTP integration test cover STEP_UP and post-MFA retry |
| Accidental trust label or provenance downgrade | A bare `validated: true` on server/proxy evidence is insufficient without an explanation; baseline-to-request provenance downgrade triggers step-up or critical-action restriction | `evidence-policy-v2`; controlled matrix case is implemented but must be rerun after the policy change |
| A revoke decision only clears middleware-local state | Host callback revokes the persisted host session and clears its signed session | Starlette and Flask adapter tests cover host invalidation callbacks; app callback writes existing SQLite session/audit state |
| TOTP replay | Accepted time-step is persisted and cannot be reused | Authentication integration and unit tests |
| Cross-site state-changing request | CSRF token required for state-changing authenticated APIs | API integration tests |
| Brute-force attempts | Per-account and peer failure rate limiting | API integration test exercises rate limiting |
| Stale or unaudited middleware decisions | Decision callback appends a decision and score to existing SQLite audit log | Product integration tests check persisted ALLOW, STEP_UP, RESTRICT, and REVOKE events |
| Misleading ML outcome | Profile is experimental and advisory-only; it cannot change authorization | Backend tests and UI boundary; suitable labeled session evaluation remains pending |

The validation evidence is software behavior under tests, not adversarial
penetration testing, formal verification, or a production security assessment.
Run the full suite using the command in the root README before presenting a
specific test count.

## Assumptions and residual risks

- The application process, operating system, secret files, and database are
  not already compromised.
- An integrator uses a trusted server-side session resolver, persists
  post-MFA baseline changes, and invalidates the actual host credential on
  revocation.
- The host provides TLS and configures trusted proxy handling appropriately.
- The one-account local demo and its displayed setup credential are not reused
  in a deployed environment.
- Context values are imperfect and may drift for benign reasons. Thresholds
  have not been tuned against representative labeled traffic.
- Same-context stolen-cookie replay, credential theft before MFA completion,
  compromised host code, malicious dependencies, and abuse of a compromised
  account are not solved by this design.
- SQLite is a single-node demonstration store, not a shared high-availability
  session service. There is no account lifecycle, recovery workflow, tenant
  isolation, or production privacy/retention governance.
- No suitable labeled browser-session dataset is present. The live unsupervised
  profile is therefore experimental: its detection quality and false-challenge
  rate are unknown, and unlabeled accepted behavior is not ground truth. The
  deterministic policy's effectiveness is also not established; its thresholds
  are configurable prototype values. LANL enterprise-authentication data is a
  separate domain-specific benchmark and cannot validate this web-session model.

## Claim boundaries

Supported: the local software captures request context after authentication,
evaluates the configured drift policy and warmed-up novelty profile, asks for
TOTP step-up or revokes a
persisted session under tested branches, and exposes an application-level
middleware contract.

Not supported: guaranteed account-takeover detection, device binding, attack
attribution, production readiness, superior model accuracy, universal
compatibility, or measured real-world security effectiveness.
