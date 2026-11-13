# ContextLatch guarded incident response agent

## Purpose and boundary

This is an out-of-band response coordinator. The existing middleware continues
to evaluate every protected request and enforce its session decision. The agent
reads recent incident decisions separately, proposes a bounded operation, and
passes any execution to fixed application callbacks. It never receives a raw
database connection, shell, arbitrary function name, or host credential.

The default provider is a deterministic local provider. An optional
OpenAI-compatible provider receives a minimized, redacted evidence summary.
Provider output is untrusted: a strict schema, evidence-ID check, protected
account check, rate limit, session blast-radius limit, policy bounds, and
human-approval gate run before a callback. ML is not used to authorize the
agent's actions.

## Operating modes

- `dry_run` is the default. Proposals are recorded; no host operation runs.
- `supervised` requires a signed-in operator, CSRF validation, a recent TOTP
  check, a pending proposal, and deterministic guard approval.
- `autonomous` is accepted only with the separate PostgreSQL role verified.
  Its only allowed execution is temporary reauthentication for a bounded
  account scope; tenant-wide policy changes and session revocation still need
  human approval. Protect accounts listed in
  `CONTEXTLATCH_AGENT_PROTECTED_ACCOUNTS` (default: `admin,root,owner`).

The UI kill switch blocks new execution. Pending approvals expire. Reversible
reauthentication has a TTL undo and can be manually undone after a fresh TOTP.
Session revocation is explicitly irreversible by the agent. Policy changes are
bounded tightening proposals, replayed against retained server-side examples,
and automatically expire to the prior host policy. Once at least 20 decisions
exist in both the preceding one-hour comparison window and the post-change
window, the monitor also rolls a temporary policy back if observed step-up
frequency rises by more than 20 percentage points or restrict/revoke frequency
rises by more than 10 percentage points. With fewer than 20 observations in
either window, the automatic TTL remains the rollback safeguard.

## Database role isolation

SQLite cannot enforce database roles. Local SQLite mode therefore remains
`dry_run`, regardless of a requested execution mode. Do not describe local
SQLite as role-isolated.

For PostgreSQL, first apply the ContextLatch application migrations so the
`cl_sessions`, `cl_events`, `cl_tenant_policies`, and agent override tables
exist. Then, as the database schema owner/migrator, run:

```sh
psql "$CONTEXTLATCH_DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/postgres_agent_role.sql
```

The script prompts for the password for a dedicated `contextlatch_agent`
login and requires at least 24 characters. Rerunning the script resets that
role's password, so update the secret-manager DSN at the same time. Configure
the same secret in
`CONTEXTLATCH_AGENT_DATABASE_URL`, using that login and the private database
endpoint. The app verifies the exact role name, no elevated role flags, no role
membership, no create permission on `public`, no direct privileges on
application tables or sequences, and execute access to the audit routine. It
then probes the minimized event reader. If any check fails, the application
forces the agent into `dry_run`.

The PostgreSQL login can execute only fixed `SECURITY DEFINER` functions. It
cannot directly select or mutate application tables. Human-supervised actions
consume a short-lived approval ticket created only after the authenticated
operator approval path. These functions also enforce protected-account,
session-count, policy-threshold, and TTL constraints. The agent queue and local
append-only journal remain in a separate owner-only SQLite file; the PostgreSQL
append-only audit mirror is written through its fixed routine.

Never place either DSN or the prompted database password in source control.
Use separate credentials for the app and the agent; restrict network access to
the database; rotate credentials through the deployment secret manager.

## Configuration

```text
CONTEXTLATCH_AGENT_MONITOR=1
CONTEXTLATCH_AGENT_MODE=dry_run
CONTEXTLATCH_AGENT_PROVIDER=mock
CONTEXTLATCH_AGENT_DATABASE_URL=<separate PostgreSQL login DSN>
CONTEXTLATCH_AGENT_PROTECTED_ACCOUNTS=admin,root,owner
```

Optional provider configuration is read only from environment variables:

```text
CONTEXTLATCH_AGENT_PROVIDER=openai-compatible
CONTEXTLATCH_AGENT_BASE_URL=<trusted OpenAI-compatible endpoint>
CONTEXTLATCH_AGENT_MODEL=<model name>
CONTEXTLATCH_AGENT_API_KEY=<secret from a secret manager>
```

Remote-provider traffic can contain route names, browser family, decision,
reason codes, and coarsened network information. Full IP addresses, session
identifiers, cookies, tokens, passwords, and TOTP secrets are excluded or
redacted. Review provider retention and privacy terms before enabling a remote
provider. The deterministic provider is the reproducible local option.

## Verification and limitations

The automated tests exercise the deterministic guards, prompt-injection
handling, secret redaction, rate limits, MFA approval, TTL undo, policy replay,
and controlled scenarios. PostgreSQL role setup is not considered verified
until the SQL script and verifier run against a live PostgreSQL instance. A
local SQLite run proves only dry-run behavior.

This is a capstone prototype, not an autonomous SOC product. It has no external
alert delivery, distributed queue, multi-node agent lease, independent audit
anchor, or production incident-response integration. The audit hash chain and
local agent journal do not replace an external immutable logging service.
The model and hand-authored replay examples do not establish real-world attack
detection or reduced user friction. Obtain an independent security review
before deployment beyond a controlled demonstration.
