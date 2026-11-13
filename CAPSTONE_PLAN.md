# ContextLatch capstone plan

## Project title

**ContextLatch: Evidence-Aware Session Defense for Web Applications**

## Problem and research question

An authenticated session is often treated as trustworthy until logout or
timeout. A later request may arrive with changed context, but not all signals
have equal evidentiary value: User-Agent is client-controlled, a direct peer
address is observed by the server, a proxy-derived address depends on proxy
validation, and an IP-to-country lookup is only an estimate.

**Research question:** Does accounting for signal provenance and freshness
reduce unsafe grants and unnecessary verification compared with fixed-weight
context-drift scoring?

This project does not claim that adaptive authentication, context monitoring,
route sensitivity, or ML anomaly detection is globally new. The scoped
engineering contribution is a shared, reusable Python middleware policy and
two framework adapters that carry provenance/freshness and route sensitivity
through a four-outcome enforcement contract. The research comparison is a
hypothesis to test, not an established result.

## Product components

1. **Reusable middleware package.** Framework-neutral policy core with
   first-class Starlette/FastAPI ASGI and Flask WSGI adapters. It runs inside
   applications that choose to integrate it.
2. **Existing operator console.** The FastAPI + React/TypeScript application
   shows its persisted sessions, evidence, decisions, audit trail, model
   status, and evaluations. The console is not needed by the middleware to
   protect a host route.
3. **Separate controlled attack lab.** A local-only harness exercises the
   real middleware against isolated in-process example routes. Every case is
   controlled test data; it does not target external services or real users.

The independent ContextLatch Session Lab and Flask host are
host-application integration examples. The Session Lab owns its own demo
authentication/session state, reads the effective demo policy from the main
console over a signed control endpoint, enforces decisions in its middleware,
and reports minimized signed decision summaries back to the console.

## Decision design

The shared deterministic score remains visible and explainable. Evidence
qualifies it; no uncalibrated probability is fabricated.

| Decision | Adapter behavior |
| --- | --- |
| `ALLOW` | Continue into protected route code |
| `STEP_UP` | Block route with HTTP 428; host performs MFA, persists a refreshed baseline, then retries |
| `RESTRICT` | Block with HTTP 403 when required evidence is insufficient for a critical action |
| `REVOKE` | Host invalidation callback runs, then HTTP 401; route does not run |

A spoofable client signal cannot revoke a session alone. Revoke requires the
configured score threshold and a changed, validated server-observed or
trusted-proxy-derived signal. Weak signals can still request step-up,
especially for sensitive routes. Evidence categories, freshness, limitations,
and versioning are described in **docs/EVIDENCE_AWARE_POLICY.md**.

## Implementation stack and storage

- **Policy/runtime:** Python 3.9+, shared `contextlatch_core`, FastAPI/Starlette
  middleware and an optional Flask extension.
- **Console API:** FastAPI, password + TOTP sign-in, local SQLite session and
  audit persistence, evidence-aware deterministic policy, an experimental
  advisory IF+LOF score, and live advisory scoring from the shipped
  IAM-UEBA-trained HistGradientBoosting artifact.
- **Dashboard:** React, TypeScript, Vite; pages use authenticated backend
  endpoints and actual saved records.
- **Local persistence:** SQLite for the console, Session Lab, and Flask demo, each
  separate. Schema and additive migrations are documented in
  **docs/DATA_SCHEMA.md**.
- **ML:** the app shows two advisory-only signals: a per-account IF+LOF model
  trained from accepted local observations, and a shipped HistGradientBoosting
  artifact trained on IAM-UEBA's session-mismatch proxy labels. The trained
  artifact scores live requests with a matching feature schema but does not
  affect authorization. IAM-UEBA-to-web-session transfer is unvalidated; neither
  model has an established live detection or false-challenge rate.
- **External dataset:** LANL auth/red-team inputs are optional and not bundled.
  The benchmark evaluates a different enterprise-authentication task. Until
  the data is obtained and the command is run, results are “not run.”

## Reproducible evaluation

The project provides three different kinds of evidence, which must not be
confused:

1. Adapter/software tests verify that decisions block or continue a local
   route as intended.
2. The attack lab and `research/evaluate_policy_matrix.py` exercise
   hand-authored, controlled scenarios against fixed-weight and
   evidence-aware policies. Their expected outcomes are normative labels;
   their case counts are not ground truth, real-world accuracy, attack rates,
   or model performance.
3. A live browser-session effectiveness study would require consented,
   representative, labeled, time-separated data. No such dataset is currently
   present. False-positive/false-negative rates are therefore not established.

The optional LANL benchmark must remain separate from browser-session claims.
Unmarked LANL rows are not confirmed benign. See **EVALUATION.md** and
**docs/research/LITERATURE_COMPARISON.md** for scope and prior art.

## Claim boundary

Defensible: the local implementation records evidence metadata, applies a
shared route-aware policy, and enforces four outcomes before route execution
through tested Flask and ASGI adapters.

Not established: production readiness, universal framework compatibility,
real-world attack detection, superiority over existing systems, a globally
novel algorithm, or live ML accuracy. See **docs/THREAT_MODEL.md** for
assumptions and remaining risks.
