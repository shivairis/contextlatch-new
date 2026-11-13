# ContextLatch evaluation record

**Verification freshness:** the full Python suite and frontend production
build were rerun on 2026-11-04 after mounting the protected app and controlled
scenario lab under the single product origin and adding console passkey entry.
Earlier checks in the table retain their recorded
dates. Scenario labels remain hand-authored policy expectations, not
independent ground truth.

## Evidence status

The project has been migrated from the earlier Flask-only presentation app to a FastAPI service with a React/TypeScript interface and a new framework-neutral risk-policy module. Prior measurements belong to the older SessionLock/Flask build and must not be reported as results for this ContextLatch version.

No live security-effectiveness results are claimed for this application. Session-level authorization uses the evidence-aware deterministic policy. The per-account IF+LOF anomaly profile is trained on actual but unlabeled locally observed behavior and remains advisory-only. A pre-trained IAM-UEBA HistGradientBoosting artifact is loaded on live requests using a matching 17-column feature contract and account session history. It scores a source-recorded session-mismatch proxy, not confirmed attack ground truth. As an experimental, tightly scoped intervention, a reference-threshold crossing can hold a high/critical write for up to ten minutes and require fresh TOTP for one exact-route retry; it cannot authorize ordinary requests or revoke sessions. This cloud-IAM to web-session transfer is unvalidated, so live detection quality and false-challenge rate remain unknown. LANL source data is not attached, so the LANL benchmark remains unrun. Application integration is documented in the ContextLatch Integrations page and packaged as a focused `contextlatch-session-middleware` wheel; the package has not been published to PyPI.

The active API latency helper ran once on 2026-10-05 using 100 paired measurements after warm-up. On Python 3.9.6, macOS 27.0 arm64, FastAPI 0.128.8, Starlette 0.49.3, and scikit-learn 1.6.1, `/api/health` measured **1.914 ms median / 3.464 ms p95** and authenticated `/api/session/check` measured **10.621 ms median / 12.716 ms p95**; the median difference was **8.707 ms**. One observed request on each route exceeded 60 ms, so these single-run percentiles remain machine-load sensitive. The routes do different work, so the difference is descriptive, not a causal policy overhead. This is not a load test, production capacity result, or security-effectiveness measurement.

## Current verification (2026-11-04)

| Check | Result | Boundary |
| --- | --- | --- |
| Prior full suite (2026-10-28) | **78 tests passed** before the deployment-readiness page was added | Includes application flows, evidence policy, ASGI and Flask adapters, attack lab, partner integration, and LANL pipeline fixtures. The fixtures do not constitute a LANL dataset run. |
| Current Python automated suite (2026-11-04) | **110 tests passed** with `./venv/bin/python -m unittest discover -s tests -q` | Includes signed policy synchronization, host action persistence, signed decision delivery, TOTP step-up refresh/retry, three-failure/dismissal revocation, passkey option policy checks, plus mounted `/session-lab/` and `/attack-lab/` page/API and console-session-isolation checks. The suite does not emulate physical authenticator hardware or prove a live biometric ceremony. |
| Frontend production build (2026-11-04) | **Passed** with `cd web && npm run build` | TypeScript compilation and Vite production bundle completed; the ContextLatch login now supports WebAuthn passkey sign-in and enrollment controls. |
| Python automated suite | **79 tests passed** with `python3 -m unittest discover -s tests -v` on 2026-10-28 | Includes audit-chain edit/tail-deletion detection and a live-readiness report check that verifies status reporting does not expose credential values. Also exercises local HTTP integration suites. No LANL dataset run is implied. |
| Frontend production build | **Passed** with `cd web && npm run build` on 2026-10-28 | TypeScript compilation and Vite production bundle completed with the audit-integrity timeline view. |
| Audit-chain behavior | **Passed** in the focused backend test | Event writes are serialized, chained, migrated, and checked against a stored local head; the chain detects database row tampering/deletion, but a database administrator can rewrite the database and recompute the chain. |
| Deployment readiness report | **Passed** in backend unit checks | Reports live runtime/storage/audit observations and explicit enterprise gaps; no readiness score is fabricated, and credentials are not included in the response. |
| IAM-UEBA benchmark and model training | **Completed and rerun** on the official 2,184,272-event dataset; 74,481 login sessions, 2,083 session-mismatch proxy-labeled sessions | Chronological 60/20/20 split; HGB selected by calibration average precision. On the untouched holdout, HGB AP **0.0460**, ROC-AUC **0.6583**, proxy recall **6.50%**, unmarked flag rate **4.62%**. These are proxy-label metrics, not confirmed attack-detection or benign false-positive rates. |
| IAM-UEBA live model integration | **Scores actual requests; narrowly holds qualifying sensitive writes** | Live features use the same 17-column contract and other server-stored account/tenant session baselines. A source-calibrated reference-threshold crossing can hold one high/critical write for up to ten minutes and require fresh TOTP for one exact-route retry. It cannot grant ordinary requests or revoke sessions. Cloud-IAM to web-app transfer and false-challenge rate are unvalidated. |
| IAM-UEBA source integrity | **Passed** | Downloaded official `events.csv`; MD5 matched the publisher's `c06ba9fedb7442c2d7bf755c0f0b501a`. Dataset remains excluded from shared bundles; the small trained model is shipped under `models/`. |
| Python bytecode compilation | **Passed** with a temporary bytecode cache | `compileall` completed for backend, adapters, research code, tests, examples, and attack lab. |
| Controlled policy matrix | **Evidence-aware: 14/14; fixed-weight: 9/14** | Results are matches to hand-authored expected policy outcomes. Five of fourteen cases produce different decisions; these counts are not accuracy or security-effectiveness metrics. Full per-case output is saved at `research/reports/evidence_policy_matrix.json`. |
| Middleware source wheel 0.3.0 | **Rebuilt, installed into a clean temporary target, and import-checked on 2026-10-27** `dist/contextlatch_session_middleware-0.3.0-py3-none-any.whl` | SHA-256 `7423708a7d3ebf6f11223548e3e42ad5b70aaf75b9006f8c174b0bdded335714`; public ASGI and Flask imports resolved with evidence-policy-v2. Local artifact only; not published to PyPI. |
| Official LANL benchmark | **Not run** | Dataset files are not attached; no LANL performance metrics exist. |
| Production security review | **Not performed** | This remains a local capstone prototype. |

## Evaluation tracks

### 1. Local live-request behavior

Use the actual browser and local service. Record the observed baseline and each current request value shown in the dashboard. Recommended cases:

| Case | Real observed change | Expected configured result |
| --- | --- | --- |
| Stable request | Same local browser and network context, including the 10-second check | ALLOW |
| Browser-family signal | Use a controlled User-Agent override to submit a changed observed header | STEP-UP at 0.35; this is a policy-input check, not an attack observation |
| Network address | Serve a request from a genuinely different peer address | STEP-UP at 0.45 |
| Combined | New observed IP and browser family | REVOKE at 0.80 |
| HTTPS channel | Run through a correctly configured HTTPS listener | A channel change contributes 0.10; score may remain ALLOW |
| Authenticator | Enter a fresh valid code | Verify and refresh baseline |
| TOTP replay | Re-submit an already accepted time-step | Reject |
| Session end | Use End session, then request dashboard | Reject session |
| Export evidence | Export before and after a recent TOTP check | Require step-up before export |

The values are configured policy results, not measured attack-detection performance. A developer-tools User-Agent override is a controlled policy input, not proof of a different physical browser or an attack. On loopback, a real IP change is not available through the normal single-browser demo. Do not use invented location values or call a changed header an attack.

### 2. Offline LANL model comparison

Obtain the dataset from the [official LANL release](https://csr.lanl.gov/data/cyber1/). Keep the original compressed files unchanged. Run **research/lanl_benchmark.py** with the matching authentication and red-team files. The default chronological split fits on days 1–35, calibrates alert thresholds on unmarked observations from days 35–40, and evaluates on day 40 onward. The holdout is never used to select thresholds. Aggregate report JSON is saved under **instance/research/** for the Research evaluation page.

The script streams the authentication file, uses the listed red-team rows as the positive class, and samples unmarked events for comparison. An unmarked row is not verified benign. It compares Isolation Forest, novelty-mode LOF, a rank ensemble of those two unsupervised detectors, and supervised Histogram Gradient Boosting (when training labels allow). LOF uses a seeded uniform sample capped at 20,000 rows for fitting and scoring; its unmarked evaluation metrics are weighted by the sampling fraction. Report weighted average precision, ROC AUC, recall for listed red-team events at the pre-holdout 99th-percentile calibration threshold, the actual observed holdout unmarked flag rate, all split cutoffs, sample caps, package versions, and runtime. Keep the cutoffs fixed before model comparison.

The official LANL page identifies CC0 1.0 terms and the dataset DOI (10.17021/1179829); its download form asks for an email address and intended use before revealing the files. The authentication archive is approximately 7.2 GB compressed and the matching red-team file about 4.8 KB. The project does not include these data. After obtaining the files through the official page, place them unchanged under the Git-ignored `data/lanl/` directory and run:

```bash
./venv/bin/python research/lanl_benchmark.py \
  --auth data/lanl/auth.txt.gz \
  --redteam data/lanl/redteam.txt.gz
```

The report stores dataset citation/license metadata and input sizes. Only aggregate results are written; raw rows and identifiers are not exported.

This answers a limited question about the released enterprise-authentication event stream. It does not measure ContextLatch’s live browser-session accuracy, general attack detection, or false-positive rate on confirmed benign web sessions.

### 3. Live web-session model evaluation

The application runs a real-observation IF+LOF profile after its 50-sample
warm-up, but the score is advisory-only and cannot affect authorization. This
proves that the scoring path executes; it does not establish detection
effectiveness. The profile's unlabeled accepted requests are not
ground truth. Before claiming security performance, obtain consented, labeled,
time-separated browser-session data with documented provenance, representative
benign sessions, and clear threat labels. Pre-register splits and thresholds,
compare against deterministic-only policy, and report precision/recall plus
false-challenge rate on an untouched holdout. LANL measurements cannot
substitute for this evaluation. Never seed generated rows or label controlled
feature perturbations as real attacks.

## Historical verification record (2026-10-06; superseded by the current checks above)

| Measurement | Recorded result | Environment / evidence |
| --- | --- | --- |
| Frontend build | Passed: `cd web && npm run build` on 2026-10-06 | TypeScript compile + Vite production bundle |
| Automated software checks | Passed: 61 tests on 2026-10-06 | Mounted Starlette host lifecycle, live API auth/session flow and verified-sample persistence, external shop-to-console ALLOW/STEP_UP/MFA-refresh/retry flow, HMAC freshness/replay/deduplication checks, anomaly escalation/revoke-boundary regressions, middleware callbacks/auditing, backup integrity, CSRF/TOTP replay/rate limits, benchmark metric weighting, deterministic LOF sampling/rank combination, ensemble warm-up/scoring, and all 64 route buckets/version isolation. One isolated temporary fixture verifies benchmark report structure only; it is not a LANL run or evaluation result. |
| API authentication and session flow | Passed in local HTTP integration test | Isolated test server; password + TOTP, authenticated API reads, actual mounted middleware decisions, step-up, session refresh, logout |
| Local database backup | Passed in live HTTP integration test | Denied when recent authenticator verification is older than five minutes; after re-verification creates a SQLite snapshot containing session/audit records and passing `PRAGMA quick_check` |
| Host-application middleware | Passed: 16 middleware and mounted-ASGI tests on 2026-10-05 | Public `contextlatch` imports; host post-MFA baseline capture; ALLOW continues, STEP_UP blocks before route execution, post-MFA baseline refresh permits retry, REVOKE invokes host invalidation callback; missing auth is passed to host authentication, missing baseline revokes |
| Package artifact | Passed: `dist/contextlatch_session_middleware-0.1.0-py3-none-any.whl` rebuilt and isolated-installed on 2026-10-05 | SHA-256 `ee9a84c4748440d592341142057070a08eb6f282f712c8b027b11ce8e36fdaa1`; contains public middleware/core imports; runtime dependency is Starlette; FastAPI, Flask, and app/model dependencies are extras. Not yet published to PyPI. |
| Existing-app integration page | Passed authenticated browser smoke check on 2026-10-05 | The existing Integrations page renders the mounted-middleware test button; clicking it returns `ALLOW` from the live protected route and shows the result. Step-up and persisted audit behavior are additionally verified in the isolated HTTP integration test. |
| Drift policy branches | Passed in unit/integration checks | Stable ALLOW, browser-change STEP-UP, network + browser REVOKE policy input, threshold boundaries |
| TOTP replay and rate limiting | Passed in local software tests | Replay rejected; five bad passwords receive 401 and the following attempt is rate-limited |
| LANL metric calculation | Passed: weighted flag-rate, unavailable-label, and report-path safety checks on 2026-10-05 | Unit inputs only; not an evaluated LANL dataset run |
| LANL Isolation Forest / LOF / rank-ensemble comparison | Pipeline implemented; pending official dataset access/run | Includes IF, LOF, calibrated IF+LOF rank ensemble, and weighted metrics for LOF's seeded 20,000-row sample; official download form requires requester email and intended use; no results generated without inputs |
| LANL supervised comparison | Pipeline implemented; pending official dataset access/run | Histogram Gradient Boosting uses earlier red-team markers where available; no results generated without inputs |
| Live authorization engine | Evidence-aware deterministic context policy; experimental IF+LOF is advisory-only | Configured policy thresholds are transparent but not empirically optimized. IAM-UEBA HGB has a separate, narrow write-hold action described below. |
| Live ML impact | IAM-UEBA HGB may hold a qualifying sensitive write; IF+LOF remains advisory-only | Hold trigger uses a session-mismatch proxy model and is not validated on browser-session outcomes; no live accuracy or false-challenge claim |
| Separate host integration | ContextLatch Session Lab is a local FastAPI host with its own TOTP flow, server-side session store, protected workspace route, policy bridge, and audit log | `tests.test_session_lab_integration` verifies signed policy sync, a console policy weight update changing the host's measured decision, host action persistence, and signed decision delivery. Earlier `tests.test_partner_demo` records the retained shop example; it is not the active launcher host. |
| Partner event transport | Console accepts timestamped HMAC-signed, replay-window-limited summaries with idempotent event IDs | Payload is restricted to host/action labels, decision, drift score, and changed-signal names; no customer/session identifiers, IP, raw User-Agent, order, or payment data |
| Live service availability | Console, protected app, and scenario lab run under one loopback service | Open `http://localhost:8000`; `/session-lab/` and `/attack-lab/` are mounted product views. These remain local prototype services, not production deployments. |
| Live demo attribution | User-Agent family change with DevTools produces controlled context drift | Expected step-up comes from deterministic policy (default browser weight 0.35), not proof of ML detection or an actual stolen-cookie replay |
| Profile persistence | Privacy-minimized feature vectors and observation source counts are stored in SQLite; estimators are cached in-process | Estimators are rebuilt from persisted vectors after restart; no pretrained model or serialized estimator artifact is loaded |
| Live policy false-challenge rate | Not established | Requires consented labeled sessions with benign and threat outcomes |
| Active FastAPI request latency | Measured once: health 1.914 ms median / 3.464 ms p95; authenticated check 10.621 ms median / 12.716 ms p95 | 100 local paired loopback samples, temporary database, Python 3.9.6 / macOS 27.0 arm64; noisy single run, descriptive only, not production performance |
| Live learned-model effectiveness | Not established; the live profile is unlabeled and experimental | No suitable labeled web-session data attached; no accuracy or improvement claim |
| Production security review | Not performed | Local capstone prototype |

## Reporting rules

- Preserve raw command output and package versions for reproducibility.
- Report exactly which run produced each value; do not carry forward numbers from the earlier Flask prototype.
- Separate browser observations, controlled policy inputs, LANL benchmark labels, and generated software checks.
- Do not describe LANL-unmarked events as all benign or red-team markers as all real-world attacks.
- Do not claim a model is “best” until a relevant controlled comparison supports that statement.
