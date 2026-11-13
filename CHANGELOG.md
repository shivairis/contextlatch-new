# Changelog

## Unreleased — Guarded incident response and premium workspace

- Add an out-of-band incident-response agent with fixed action schemas,
  deterministic safety guards, redacted evidence, MFA-gated operator approval,
  a kill switch, rate limits, audit, and bounded reversible reauthentication.
- Keep SQLite local evaluation in dry-run mode. Add a separately credentialed
  PostgreSQL role with no direct application-table or sequence privileges and
  narrowly allowlisted `SECURITY DEFINER` routines for supervised execution.
- Add an incident-response workspace, persisted theme preference, system theme
  default, self-hosted fonts, accessible icon controls, and keyboard navigation.
- Document the agent role setup, UI contract, verification commands, and
  unverified deployment limitations.
- This entry does not claim a live PostgreSQL role test or production readiness.

## 0.3.0 — Evidence qualification and reproducible policy matrix

- Require a non-empty host validation explanation before a changed
  server-observed or trusted-proxy-derived signal can count toward revocation.
- Treat missing validation details as insufficient evidence and record the
  affected signal in the decision.
- Detect provenance downgrades from a qualified server-side baseline; request
  step-up or restrict critical actions.
- Version the changed decision behavior as `evidence-policy-v2`.
- Add a controlled policy matrix and a separate labeled-data/evaluation plan.
- Add a repeatable local wheel build, temporary install, and public-import
  verification command for host-application handoff.
- Refresh the integration and defense guides to show the current 14-case
  policy comparison accurately.
- Ignore and remove local cookie-jar files from the project bundle.
- Verification must be rerun before reporting current test or build counts.

## 0.2.0 — Evidence-aware policy and Flask adapter

- Added shared evidence items with provenance, observation time, freshness,
  validation details, and limitations.
- Added route-sensitivity-aware `ALLOW`, `STEP_UP`, `RESTRICT`, and `REVOKE`
  outcomes to the shared policy path.
- Added a first-class optional Flask `before_request` adapter alongside the
  existing Starlette/FastAPI middleware.
- Added additive SQLite migration metadata and persisted baseline evidence,
  policy versions, reason codes, sensitivity, and decision evidence.
- Added a separate loopback attack lab and separate Flask host example.
- Added evidence and provenance view to the console and clarified ML and
  research evaluation boundaries.

This is an unreleased source-tree version. No package has been published to
PyPI. Compatibility and test evidence are listed in `docs/SUPPORT_MATRIX.md`.
