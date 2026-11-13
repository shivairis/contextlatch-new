# Verification report

Run date: 2026-11-03

## Checks completed

- `./venv/bin/python -m unittest discover -s tests -v` — **105 tests passed**.
  Coverage includes HTTP sign-in and partner demos, middleware decisions,
  evidence-policy behavior, ML safeguards, agent approval/kill-switch/redaction,
  temporary-policy TTL rollback, and mocked checks that reject a PostgreSQL
  login with direct table privileges or elevated role settings.
- `./venv/bin/python -m py_compile backend/main.py contextlatch_agent/*.py` —
  passed.
- `cd web && npm run build` — TypeScript check and Vite production build passed.
- `./venv/bin/python scripts/verify_release.py` — the middleware wheel built,
  installed into a temporary directory, and its public imports verified.

## Not verified in this environment

- The `scripts/postgres_agent_role.sql` provisioning script has **not** been
  applied to a live PostgreSQL server. `psql` is not installed and Docker is
  present without a running daemon. The strict role verifier is unit-tested
  with mocked catalog responses, not a real database catalog.
- The current local application uses SQLite; its agent is forced to `dry_run`.
  Supervised or autonomous execution must remain disabled until the PostgreSQL
  role is provisioned and the running application reports that verification
  succeeded.
- No browser automation, screen-reader audit, Lighthouse run, live remote model
  provider call, external dataset download, or independent security assessment
  was performed in this verification pass.

## Interpretation

These checks establish that the current source test suite, frontend build, and
middleware wheel release check pass in this workspace. They do not establish a
successful PostgreSQL deployment, production readiness, model effectiveness,
or independent security assurance.
