# Evidence-aware policy

Policy version: `evidence-policy-v2`.

## Evidence record

An evidence item contains a signal name, minimized value, provenance category,
observation timestamp, freshness state, validation flag/method, limitation,
and whether the signal changed. These are descriptive trust categories; the
engine does not manufacture probability or confidence scores.

### Validation contract

For a changed signal to count as strong enough to contribute toward `REVOKE`,
the source must be `server_observed` or `trusted_proxy_derived`, `validated`
must be exactly `true`, and `validation` must contain a non-empty explanation
of what the host checked. A bare `validated: true` flag is downgraded and cannot
support revocation. This guards against accidental trust labels; the text is
not cryptographic proof and the middleware cannot independently verify the
host's network or TLS configuration. The host callback is a trusted computing
boundary and must derive these values from actual server-side checks, never
from a browser-supplied evidence object.

For direct peer IP, the host must use the address observed by its server. For a
proxy-derived client address, the host must validate the immediate proxy peer
and the configured proxy chain before setting `trusted_proxy_derived`. For
transport, a scheme value forwarded by a reverse proxy is not trustworthy
unless the host validates that proxy boundary. If the host cannot explain the
validation, it must mark the value unvalidated and rely on step-up or
restriction rather than revocation.

If a signal that was qualified as server-observed or trusted-proxy-derived at
baseline later arrives with weaker provenance, the policy records that
downgrade. It requests step-up for normal/high sensitivity and restricts a
critical action. A provenance label change alone does not establish an attack;
it means the host can no longer rely on the prior level of evidence.

| Category | Example | Interpretation |
| --- | --- | --- |
| `server_observed` | Direct socket peer; server request scheme | Observed by the app server, subject to reverse-proxy termination and network topology |
| `trusted_proxy_derived` | Client address derived by the host after validating an allowlisted proxy chain | Trust depends on the host's proxy configuration and validation callback |
| `client_asserted` | User-Agent/browser family and client sensor | Supplied by the client; easy to alter or omit and not proof of identity |
| `externally_inferred` | Country or ASN from an IP lookup | Estimate about the network address, not a user's physical location or identity |
| `unavailable` | Provider returned no observation | Missing evidence; never treated as a positive match |

Direct IP evidence is shown as an IPv4 `/24` or IPv6 `/48` prefix in the
evidence view. Raw User-Agent and client sensor values are not put in evidence
metadata. The host's baseline context remains host-owned; integrations should
apply their own retention and minimization requirements to that data.

Freshness is `fresh`, `stale`, `unknown`, or `unavailable`. A currently fresh
observation ages to stale after five minutes. A lookup with unknown age stays
unknown. An optional signal unavailable both at capture and request time does
not repeatedly trigger a challenge, but remains visibly unavailable. If an
enabled weighted signal is missing or stale, the policy does not count it as a
trusted match.

## Decision rules

The fixed-weight score is retained as an interpretable baseline. Evidence
qualifies the score; it does not replace it with an ML probability.

| Situation | Normal/high action | Critical action |
| --- | --- | --- |
| Context and required evidence match policy | `ALLOW` | `ALLOW` |
| Drift crosses the configured step-up threshold | `STEP_UP` | `STEP_UP` |
| Required enabled signal is missing, stale, or unknown | `STEP_UP` | `RESTRICT` (HTTP 403) |
| Previously qualified server evidence arrives with weaker provenance | `STEP_UP` | `RESTRICT` (HTTP 403) |
| Weak client-asserted signal changes by itself | May trigger `STEP_UP` by score; never sufficient by itself for `REVOKE` | At least `STEP_UP`; weak evidence alone cannot revoke |
| Drift reaches revoke threshold and a validated server-observed or trusted-proxy-derived signal also changed | `REVOKE` (host invalidates its session; HTTP 401) | `REVOKE` |

`RESTRICT` means the host does not run the sensitive route until the missing
evidence requirement is met. `STEP_UP` requires the host's MFA handler. After
successful MFA, the host may refresh the baseline and retry. The middleware
does not itself verify identity or mutate host storage.

The default action sensitivity is `normal`; a host must classify sensitive
routes. The main app marks state-changing protected paths `high` and
administrative/transfer/delete paths `critical`. Do not copy those example
classifications without reviewing the host's own actions.

## Proxy and network lookup boundaries

The built-in observer ignores `Forwarded` and `X-Forwarded-*` headers. If an
application is behind a reverse proxy, configure the framework's trusted-proxy
support with the exact proxy boundary, then supply the resulting peer value as
`trusted_proxy_derived` with the validation method. Never mark a client header
trusted merely because it is present.

Country and ASN are not configured by default in the live local app. If a host
adds a GeoIP/ASN provider, record provider, database/version, observation time,
and outage/staleness. A country estimate is not physical-location evidence.

A host can include supplemental evidence items that are not drift-score
features, such as a country/ASN lookup, and mark them
`required_for_sensitive_action: true`. The shared policy then treats that
provider as an additional evidence requirement: unavailable, unknown, or stale
results cause `STEP_UP` for ordinary/high-sensitivity actions and `RESTRICT`
for critical actions. This does not make the lookup an identity signal or
enable country-based authorization by default. The local attack lab exercises
lookup outage and stale-cache states using explicitly controlled metadata.

## Failure behavior and telemetry

Resolver, observer, policy, and audit callback failures surface as server
errors, which stop the protected request; they are not converted into an
`ALLOW`. The host should define fail-closed/error handling and monitor these
failures. Events should contain minimized evidence, reason codes, policy
version, sensitivity, and final decision, not credentials, cookies, bearer
tokens, raw session identifiers, or full client headers.

The core middleware has no dashboard dependency. The dashboard is a separate
operator console. An optional host-to-console event bridge is not used for
enforcement and must have explicit consent, retention, key rotation, and
delivery policies before company deployment.
