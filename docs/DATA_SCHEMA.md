# SQLite schema and migration notes

The console and main FastAPI demo use `instance/contextlatch.sqlite3` by
default. `CONTEXTLATCH_DATABASE` and `CONTEXTLATCH_INSTANCE` can point to an
isolated local database. The separate ContextLatch Session Lab host uses
`instance/session-lab.sqlite3` by default, and the Flask example uses a
distinct `instance/flask_host_demo.sqlite3`. These host stores are not shared
runtime dependencies; the console receives only signed, minimized event
summaries from the Session Lab.

The Flask example records its own additive migration history in
`host_schema_migrations`; versions 1 and 2 cover initial tables and the idle
session activity timestamp. Its session, event, TOTP-counter, and login-failure
tables are prefixed `host_` and belong only to the example host.

## Session Lab host tables

The connected FastAPI host owns `instance/session-lab.sqlite3` and does not
share its session store with the console:

| Table | Stored information | Boundary |
| --- | --- | --- |
| `lab_sessions` | HMAC-hashed session reference, server-side baseline state, creation time, revocation state, pending challenge and failure/dismissal counts | The raw host cookie credential is not stored in this table; revoked records stop resolving immediately |
| `lab_authenticator` | Demo account's last accepted TOTP time-step | Rejects a reused authenticator code; the TOTP secret itself is stored separately in the ignored local `instance/` directory |
| `lab_decisions` | Route label, middleware decision, score, changed signal names, sensitivity, policy timestamp, and delivery retry state | Serves as the host-local event record and retry outbox; no IP value or raw User-Agent is included in the console summary |
| `lab_actions` | Local action ID, HMAC-hashed session reference, action label, decision event ID, and timestamp | Records a workspace action only after middleware allows the protected route |

## Main console tables

| Table | Stored information | Privacy/security boundary |
| --- | --- | --- |
| `cl_schema_migrations` | Applied schema version, timestamp, description | Schema bookkeeping only |
| `cl_sessions` | Account, hashed session reference, baseline context, minimized baseline evidence, creation/activity/verification times, revoked state | Raw context values are host-owned session state; never expose session token or hash as a bearer credential |
| `cl_events` | Event type, decision, score, timestamp, JSON detail, prior-event hash, current-event SHA-256 hash | Hash covers canonical persisted fields and prior hash. Detects changes, interior gaps/reordering, and tail deletion while retained; no password, TOTP, bearer cookie, or raw session credential |
| `cl_event_chain_state` | Chain anchor before retained history, last event hash and ID, update time | Tail metadata detects deletion of the newest retained event; stored in the same SQLite file, so a database writer can rebuild it and this is not immutable/non-repudiable evidence |
| `cl_totp_counters` | Latest consumed authenticator time-step per account | Prevents TOTP replay |
| `cl_failures` | Failed-authentication key, count, window start | Authentication limiting; key is derived, not a session credential |
| `cl_policy` | Current thresholds, signal weights, and normalized method/path-prefix sensitivity rules | One local policy row, authenticated changes are audited; route rules apply to this console, while an integrated host supplies its own sensitivity callback |
| `cl_partner_events` | Signed event ID, app/action labels, decision, score, changed signal names | The Session Lab sends minimized summaries without customer/session identifiers, IP, or raw User-Agent |
| `cl_ml_observations` | HMAC-scoped account key, feature digest/vector, source, model version, timestamp | Bounded, deduplicated, coarse unlabeled vectors; 30-day retention and max per-account sample count |

## Migration behavior

Startup creates missing tables and indexes, then inspects `cl_sessions` with
`PRAGMA table_info`. If `baseline_evidence` is absent, it adds the column with
an empty JSON-array default. Migration records are inserted idempotently:

| Version | Description |
| --- | --- |
| 1 | Initial ContextLatch SQLite schema |
| 2 | Persist session baseline evidence provenance |
| 3 | Persist configurable route sensitivity rules |
| 4 | Add ordered SHA-256 links to retained audit events; existing events are chained during migration |
| 5 | Persist the chain head so removal of the latest retained row is detectable |

This is an additive local SQLite migration. It does not change existing session
identifiers or fabricate provenance for historical rows; old rows receive an
empty evidence array and therefore need a new post-authentication capture to
have a complete evidence baseline. Back up the SQLite file before manual
schema work. The project does not currently implement PostgreSQL or a
multi-node database backend.

Audit events are appended under a SQLite `BEGIN IMMEDIATE` transaction so
concurrent writers receive one deterministic order. At the 50,000-row retention
limit, deleted history advances the retained-chain anchor. The verification
shown by the Event timeline covers only the retained chain and its local stored
head; it is useful for detecting accidental or unsophisticated database edits,
not for proving history against someone with write access to the whole file.

## Retention and operations

Model observations expire after 30 days and are bounded by the model store.
Authentication failure rows are pruned/updated by the auth flow. Audit and
session retention is not yet a configurable production lifecycle; operators
must define retention and deletion before deployment. SQLite WAL files are
part of the live database state; use the app's SQLite-aware backup endpoint or
stop the process before making a filesystem copy. Local backups contain
sensitive account/session state and must be protected accordingly.
