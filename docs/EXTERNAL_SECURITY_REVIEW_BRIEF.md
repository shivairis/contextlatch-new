# ContextLatch external security review brief

This brief is for an independent reviewer. It is not itself a review, audit,
certification, or evidence that the listed controls are effective.

## Review objective

Assess whether the ContextLatch middleware and console safely evaluate session
context, require step-up authentication when policy demands it, and revoke or
restrict access without weakening the host application's authentication and
authorization.

## Current implementation boundary

- The console is a single configured account with password plus TOTP.
- Console persistence supports local SQLite and a configurable shared
  PostgreSQL backend. The PostgreSQL path has not yet been exercised against
  a live PostgreSQL service and must be included in integration review.
- FastAPI/Starlette and Flask adapters integrate with a host application's
  existing authentication and session invalidation callbacks.
- Context evidence is limited and partly client-asserted. IP and User-Agent
  are not identity proof; proxy-derived values require a trusted proxy setup.
- The live Isolation Forest and Local Outlier Factor profile is advisory-only.
  No labeled web-session dataset or live-model effectiveness claim is attached.
- The local SHA-256 event chain is stored with the events it checks. It can
  detect accidental or partial modification, but cannot resist a database
  administrator who can rewrite both rows and chain state.

## Requested independent review scope

1. **Authentication and session lifecycle:** password handling, TOTP replay
   prevention, rate limits, CSRF, cookie flags, expiry, fixation, logout,
   step-up, and revocation behavior.
2. **Middleware integration:** resolver and invalidator contracts, ordering
   relative to host authorization, error behavior, async behavior, and whether
   protected handlers can run after STEP_UP, RESTRICT, or REVOKE.
3. **Tenant and role isolation:** currently not implemented. Review must not
   assume organization boundaries or RBAC exist. Treat this as a release
   blocker for multi-customer deployment.
4. **Persistence and concurrency:** SQLite transaction use, PostgreSQL SQL
  compatibility, event-chain retention and locking, backup/restore,
  connection lifecycle, process concurrency, and suitability for multi-replica
  operation. PostgreSQL support is implemented but not yet independently
  validated against a live service.
5. **Trust and evidence:** forwarded headers, client-sensor claims, IP
   intelligence, evidence freshness, sensitivity rules, and fail-closed
   behavior for sensitive routes.
6. **Privacy and operations:** stored session context, event details, model
   vectors, retention, secret handling, logging, monitoring, recovery, and
   deployment configuration.
7. **Dependencies and supply chain:** dependency vulnerabilities, supported
   versions, package contents, build provenance, and release signing.

## Evidence available in this repository

- `docs/THREAT_MODEL.md`
- `docs/PRODUCTION_HARDENING.md`
- `docs/DATA_SCHEMA.md`
- `docs/MIDDLEWARE_GUIDE.md`
- `tests/`
- `scripts/verify_release.py`
- `EVALUATION.md`

The current local verification run on 2026-10-28 completed **83 unit and
integration tests** and the React/TypeScript production build. PostgreSQL SQL
translation is covered by focused tests, but no live PostgreSQL service was
available for integration testing. These results are a project-maintainer
verification snapshot, not independent assurance and not evidence of
real-world attack detection effectiveness.

## Reviewer deliverables requested

- Scope, methodology, date, reviewer identity/qualification, and exact source
  revision reviewed.
- Findings ranked by severity, with affected files/flows, reproduction steps,
  impact, and remediation guidance.
- Explicitly tested and untested areas, including deployment assumptions.
- Confirmation that the reviewer did not rely on fabricated traffic, sample
  metrics, or claims not supported by repository evidence.
- A retest record for each remediated finding.

## Release boundary

Do not describe the project as independently reviewed, production-ready,
multi-tenant, or effective against real attackers until the reviewer has
completed the assessment, tenant isolation has been implemented, and shared
PostgreSQL has been validated. The independent reviewer must be someone other
than the project author or the coding agent preparing this brief.
