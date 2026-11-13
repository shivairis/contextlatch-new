# ContextLatch presentation guide

## One-sentence explanation

ContextLatch is an application-layer middleware prototype that evaluates
authenticated requests using both context drift and the quality/freshness of
the evidence behind each signal, then lets the host application allow,
challenge, restrict, or revoke the request.

## Explain the one product

1. **Middleware package:** installed by an application developer; runs inside
   the host app's request pipeline. It currently has Starlette/FastAPI and
   Flask adapters.
2. **Operator console:** the existing dashboard shows this product instance's
   persisted sessions, evidence, decisions, events, and model/evaluation
   status. It is not in the middleware's enforcement path.
3. **Protected app and scenario lab:** both open inside the same ContextLatch
   service and browser origin. The protected app demonstrates middleware
   enforcement; the controlled lab runs repeatable test requests through the
   same policy engine.

The host app continues to own its sign-in, MFA, session storage, step-up, and
credential invalidation. Its demo account is intentionally separate from the
console account because it represents another application integrating the
middleware. The protected app reads saved policy and sends signed decision
summaries back to the console.

## Suggested review demo

1. **Show the console.** Sign in with the README's local demo account and
   authenticator. Open Overview, then Evidence & Provenance. Explain which
   values were observed, asserted by the client, inferred, stale, or
   unavailable. A local loopback address is not the user's physical location.
2. **Show the middleware contract.** Open Integrations and explain that the
   host resolver returns its authoritative server-side session record. The
   host captures the baseline after its own MFA and persists it. ContextLatch
   never treats a client-controlled cookie payload as host session state.
3. **Run controlled cases.** From Overview, open **Run controlled scenarios**
   (or visit `/attack-lab/`). Exercise unchanged, changed User-Agent, missing
   evidence, stale evidence, forwarded-header spoof, step-up, and revoke cases.
   Point out that inputs are controlled test data and pass through the real
   middleware, not external websites.
4. **Explain the host boundary.** The protected app at `/session-lab/` has a
   separate demo identity and session because middleware protects a host-owned
   application. The console and host share the saved policy and event view; the
   host retains its own session and audit state.
5. **Explain decisions accurately.** `ALLOW` continues to the route; `STEP_UP`
   returns 428 and requires the host's MFA; `RESTRICT` returns 403 for a
   critical action with insufficient evidence; `REVOKE` invokes host session
   invalidation and returns 401. The route does not run for the three blocked
   outcomes.
6. **Explain ML and data.** The console displays an experimental per-account
   IF+LOF profile and a pre-trained IAM-UEBA HistGradientBoosting model. The
   HGB model uses current request context and other server-recorded account
   sessions. If its reference threshold is crossed on a high/critical write,
   middleware holds that exact operation for up to ten minutes; fresh TOTP
   permits one same-route retry. It does not decide ordinary access or revoke
   sessions. IAM-UEBA labels are source-recorded session-mismatch proxies, not
   confirmed attacks; transfer to live web-session decisions is not validated.
   IF+LOF learns from unlabeled local observations and remains advisory. LANL
   is a separate enterprise-authentication benchmark. The large source
   datasets are not bundled; the small pre-trained IAM-UEBA artifact is.
7. **Close with research limits.** Prior work already covers risk-based and
   context-aware authentication, as documented in
   `docs/research/LITERATURE_COMPARISON.md`. The project tests a narrower
   question about carrying source/freshness evidence into route middleware;
   controlled scenarios do not prove a globally novel idea or deployment
   effectiveness.

## Start the product

Run **Start ContextLatch.command** and open `http://localhost:8000`. This is
one server and one browser origin. Overview opens the protected app at
`/session-lab/`; controlled scenarios open at `/attack-lab/`.

For console passkeys, sign in once with password and authenticator, then choose
**Add device passkey** on Overview. Next time, enter the organization and
username and choose **Use device passkey**. The device may prompt for Touch ID,
Face ID on supported devices, or its screen-lock credential. The server
receives a signed WebAuthn proof and stores its public key; biometric samples
remain on the device. The protected demo has a separate account, as a real
integrating application retains control of its user login.

## Questions likely in review

**What is the specific contribution?**  
Not a claim that adaptive authentication or context drift is new. The
implementation contribution is a reusable Python policy/adapter contract that
records explicit provenance, freshness, limitations, route sensitivity,
versioned reason codes, and four enforced outcomes. Whether this reduces unsafe
grants or unnecessary challenges requires a labeled comparative study.

**Why no reliable ML result?**  
The live web-session observations have no ground-truth labels. LANL describes
enterprise authentication activity rather than browser/session context. Using
it as web-session training truth would be a domain mismatch. The live model is
therefore advisory and experimental; the deterministic policy is the
enforcement baseline.

**Is it production-ready?**  
No. It is a local capstone prototype. A real deployment needs an independent
security review, host-specific MFA/session lifecycle integration, trusted
proxy configuration, durable shared storage, retention/privacy governance,
monitoring, and representative evaluation.
