# Organization portfolio and protected website control

The Organization security page groups registered websites by business unit
inside the authenticated organization. It is an inventory and control plane;
registering a URL does not inspect or protect that site by itself.

## Register and connect a website

An organization owner or administrator creates a business unit, then registers
the website's canonical HTTPS origin under that unit. Registration returns a
unique `app_id` and an `app_key` once. Store the key as a server-side secret in
the host application. Never place it in frontend JavaScript, a public source
repository, or a URL.

The host agent authenticates with these headers:

```text
X-ContextLatch-App: <app_id>
X-ContextLatch-App-Key: <app_key>
```

It polls `GET /api/org/agent/control` and enforces the returned `control_mode`
inside its own request pipeline. Supported modes are:

| Mode | Host responsibility |
| --- | --- |
| `monitor` | Continue normal ContextLatch evaluation and report decisions. |
| `step_up` | Require the host application's MFA challenge on protected requests. |
| `restrict_sensitive` | Block protected sensitive writes until the mode is cleared. |
| `revoke_sessions` | Invalidate all active sessions in that host application. |

The installable middleware exposes an optional organization-control hook. For
example, create an `OrganizationControlClient` in the host service, provide
`client.get_control` as the policy source, provide an acknowledgement callback,
and pass the host's actual all-session invalidation function as
`revoke_all_sessions`:

```python
import asyncio
from contextlatch import ContextLatchMiddleware, OrganizationControlClient

control = OrganizationControlClient(
    "https://console.example.com", app_id="APP_ID", app_key="APP_KEY"
)

async def read_org_control(request):
    return await asyncio.to_thread(control.get_control)

async def acknowledge_org_control(request, session, versioned_control, status, message):
    await asyncio.to_thread(
        control.acknowledge,
        versioned_control["control_version"], status, message,
    )

async def revoke_all_host_sessions(request, session, versioned_control):
    # Must invalidate every active credential in the host's own session store.
    await host_session_store.revoke_all()

app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=resolve_host_session,
    revoke_session=revoke_one_host_session,
    organization_control=read_org_control,
    organization_ack=acknowledge_org_control,
    revoke_all_sessions=revoke_all_host_sessions,
)
```

After applying a control version, the host posts to `POST /api/org/agent/ack`
with that version and `status: "applied"`; if it cannot apply the command, it
posts `status: "failed"` and a short explanation. The console keeps an
unacknowledged request visibly pending. The host must only acknowledge after
its own enforcement callback has completed successfully.

## Decision events

The host posts minimized decision events to `POST /api/org/agent/events` using
the same app key. Events contain a unique event ID, route label, decision, and
changed signal names. Do not send cookies, session IDs, raw IP addresses,
User-Agent values, or customer content. Event IDs are idempotent and retained
for up to 90 days in the configured application database.

## Current implementation boundary

The backend stores the hierarchy, per-site credentials, control versions,
host acknowledgements, and minimized decision feed. It does not remotely scan
arbitrary websites. A registered site remains `not_connected` until its host
agent polls or reports. A requested action remains `pending` until the host
acknowledges it. External sites must install and configure the organization
control hook and supply the session-store revocation callback; the built-in
Session Lab is not automatically converted into every registered site.

Organization data is scoped by the authenticated tenant on console APIs and
by an unguessable per-site key on host-agent APIs. Management changes require
CSRF protection, owner/administrator authorization, and recent authenticator
verification.

## Built-in local demonstration

The local `demo` tenant is seeded with a `ContextLatch demonstration apps`
unit and a reserved `context-lab` site. The `Start ContextLatch.command`
launcher starts one console service on port 8000, with the protected Session
Lab mounted at `/session-lab/` on the same origin. The lab polls the console for its organization control mode, enforces
step-up, sensitive-write restriction, or host-session revocation in its own
request flow, and sends a signed acknowledgement after applying a command.
Its real local middleware decisions are sent to the portfolio as minimized
events. The portfolio also shows the lab's deterministic drift score and the
trained session-mismatch model's advisory score separately; the model score
does not determine enforcement. This built-in connection demonstrates the
integration contract locally and does not connect arbitrary external websites.
