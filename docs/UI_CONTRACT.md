# ContextLatch interface contract

## Design system

- Shared theme tokens live in `web/src/premium-tokens.css`; palette, semantic
  colors, spacing, type scale, shadows, and focus rings are centralized there.
- The interface follows the operating-system color preference until the user
  selects a theme. That choice is stored as `contextlatch-theme` in local
  storage.
- IBM Plex Sans and IBM Plex Mono are self-hosted under `web/public/fonts/`;
  the license notice is shipped beside them.
- Interactive icons use Lucide React with accessible names on controls.
- Reduced-motion preferences disable nonessential animation. Layouts reflow
  for narrow viewports; navigation remains keyboard reachable.
- `Ctrl/Cmd + K` opens the page navigation palette; `Escape` closes it.

## Screens

| Screen | Purpose | Data source |
| --- | --- | --- |
| Sign in / authenticator | Password then authenticator verification | Auth endpoints and enrolled local account |
| Overview | Current live session request and decision | `/api/dashboard`, polled `/api/health` |
| Sessions | Current tenant's server sessions and revocation controls | Session APIs |
| Organization access | Membership, role and MFA state | Organization APIs |
| Evidence & provenance | Compared signal and provenance explanations | Current decision payload |
| Event timeline | Stored request and administrative events | Event APIs |
| Analytics | Aggregates of observed local events | Analytics API; empty state until data exists |
| Live ML model | Experimental model state and current request score | Model status API; no fabricated benchmark metrics |
| Research evaluation | Controlled policy and dataset evaluation provenance | Research report APIs; unavailable until data is actually run |
| Integrations | Adapter installation and host lifecycle guidance | Integration metadata API |
| Host app events | Signed, minimized decisions from the connected Session Lab host | Partner-event APIs filtered to `context-lab` |
| Incident response | Agent mode, monitor state, proposal queue, audit, approval, undo, kill switch | `/api/agent` and `/api/agent/*` |
| Risk policy | Saved tenant thresholds, weights and route sensitivity | Policy APIs |
| Deployment readiness | Current instance configuration and explicit release gaps | `/api/operations/readiness` |

## State and security behavior

- State-changing requests use same-origin credentials, CSRF protection, and
  recent authenticator verification where required.
- Agent approve, reject, manual undo, and kill-switch actions require the
  operator role and a recent authenticator check.
- The agent screen must show `dry_run` and SQLite role limitations plainly;
  it must not present a simulated action as executed.
- Empty analytics, missing datasets, unconfigured integrations, and unavailable
  model states are shown as unavailable/empty states, never filled with
  invented metrics.
- Errors preserve the user's current context and use concise, actionable text.

## Verification boundary

The source and production bundle can be checked with the documented build and
test commands. This contract does not claim screen-reader certification,
cross-browser visual QA, Lighthouse scores, or a live PostgreSQL role test
unless those are separately recorded in `docs/VERIFICATION_REPORT.md`.
