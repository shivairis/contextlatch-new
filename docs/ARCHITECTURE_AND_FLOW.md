# ContextLatch architecture and request flow

## One product with connected views

```mermaid
flowchart LR
    subgraph Console["ContextLatch service · one local origin"]
      UI["React + TypeScript dashboard"] <--> API["FastAPI backend"]
      API <--> DB[("SQLite sessions, evidence, events, policy, ML observations")]
      API --> SessionLab["Mounted protected-app demo · /session-lab/"]
      API --> AttackLab["Mounted controlled scenario lab · /attack-lab/"]
    end

    subgraph Host["Protected demo host · same service/origin"]
      Login["Host-owned password + TOTP"] --> HostSession[("Host SQLite session and audit store")]
      Request["Protected request"] --> Middleware["ContextLatch ASGI middleware"]
      Middleware --> HostRoute["Protected host route"]
    end

    Middleware --> Core["Shared evidence-aware policy core"]
    Core --> Outcomes["ALLOW · STEP_UP · RESTRICT · REVOKE"]
    Outcomes --> Middleware
    HostRoute --> HostSession
    API -- "Signed read-only policy sync" --> Middleware
    Middleware -. "Signed minimized decision summaries" .-> API

    subgraph OtherHosts["Integration examples in source"]
      FastAPI["FastAPI / Starlette adapter"]
      Flask["Flask WSGI adapter"]
      AttackLab["Controlled attack lab"]
      AttackLab --> FastAPI
    end
```

The mounted Session Lab is the end-to-end demonstration host. It owns
password/TOTP sign-in, its cookie, server-side session state, protected
workspace route, and action audit row. Before a protected request proceeds,
the host middleware fetches the current demo-tenant policy from the console
through a timestamped HMAC-authenticated read endpoint, then enforces the
policy locally. The host sends signed, minimized decision summaries back to
the console's Host app events page. It does not send session credentials, IP
values, raw User-Agent strings, or workspace content. If policy cannot be
verified, protected host routes fail closed.

The dashboard is not required by the reusable middleware at runtime: another
host can supply its own policy and persistence callbacks. The scenario lab at
`/attack-lab/` submits synthetic controls to an authenticated console API. The
API reads that tenant's active policy, sends the input through the shared
middleware in an isolated fixture session, and scores the same context with
the console's live IF+LOF and IAM-UEBA scorers. Run results are stored in a
separate bounded table, not operational middleware events or model-training
observations, and are exposed on Overview and the model page. Even a simulated
`REVOKE` or model hold cannot modify the real console session. Inputs such as
the TEST-NET IP, proxy validation, and placeholder lookup are controlled
fixtures, not live network/proxy checks or evidence of real attacks. The lab
is not a live attack feed. The Flask adapter remains an integration example
in source. The live IF+LOF detector belongs only to the console app's
authorization flow; it is not part of the reusable adapter package.

## One protected request

```mermaid
sequenceDiagram
    actor User
    participant Host as Host application
    participant Resolver as Host session resolver
    participant Adapter as ContextLatch adapter
    participant Core as Shared policy
    participant Route as Protected route
    participant MFA as Host MFA
    participant Store as Host session store

    User->>Host: Authenticate and complete MFA
    Host->>Store: Create server-side authenticated session
    Host->>Adapter: Capture context + evidence baseline
    Adapter-->>Host: Updated host-owned record
    Host->>Store: Persist baseline

    User->>Host: Request protected action
    Host->>Resolver: Validate session credential
    Resolver->>Store: Load authoritative session record
    Store-->>Resolver: Session and baseline
    Resolver-->>Adapter: Mutable server-side record
    Adapter->>Core: Current signals + provenance + sensitivity

    alt ALLOW
      Core-->>Adapter: ALLOW
      Adapter->>Route: Continue request
      Route-->>User: Normal response
    else STEP_UP
      Core-->>Adapter: STEP_UP
      Adapter-->>User: HTTP 428; route did not run
      User->>MFA: Complete host verification
      MFA->>Adapter: Refresh baseline only after success
      Adapter-->>MFA: Updated server-side record
      MFA->>Store: Persist refreshed baseline
      User->>Host: Retry protected request
    else RESTRICT
      Core-->>Adapter: RESTRICT
      Adapter-->>User: HTTP 403; route did not run
    else REVOKE
      Core-->>Adapter: REVOKE
      Adapter->>Host: Invoke host invalidation callback
      Host->>Store: Revoke session credential
      Adapter-->>User: HTTP 401; route did not run
    end
```

## Evidence and decision boundary

The engine compares the configured context values, then qualifies the
deterministic score using evidence provenance, freshness, validation and action
sensitivity. It uses explicit trust categories, not made-up confidence
percentages. A weak client assertion cannot cause `REVOKE` by itself. A
critical action may be `RESTRICT`ed when required evidence is unavailable or
stale. See [EVIDENCE_AWARE_POLICY.md](EVIDENCE_AWARE_POLICY.md).

The built-in observer ignores forwarded IP headers. If a host is behind a
proxy, the host validates the proxy chain and supplies the result as
`trusted_proxy_derived`. The middleware does not infer a person's location or
identity from an IP address.

## Research and ML separation

The research question compares evidence-aware decisions with fixed-weight
context-drift decisions on reproducible controlled cases. The separate
`research/evaluate_evidence_policy.py` tool writes both decisions for every
case; these examples are not a real-world attack dataset or effectiveness
metric. Live IF+LOF is an experimental, unlabeled console signal that is
advisory-only and cannot alter authorization. LANL is optional and applies only to
its enterprise-authentication event task. Literature overlap and bounded
claims are in [research/LITERATURE_COMPARISON.md](research/LITERATURE_COMPARISON.md).
