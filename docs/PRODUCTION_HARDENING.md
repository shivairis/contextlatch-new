# Production hardening status

ContextLatch is still a research prototype. The changes below make accidental
unsafe deployment harder and make service health visible; they do not turn the
current single-account console into a production identity platform.

## Runtime controls now enforced

- Production startup requires explicit signing key, account, password, TOTP
  seed, absolute database path, and allowed host names. Demo credentials and a
  wildcard host list are rejected.
- Cookies use the `Secure` attribute whenever direct TLS or an explicitly
  trusted HTTPS-terminating proxy is configured. Production mode refuses to
  start without one of those HTTPS arrangements and emits HSTS.
- The local launcher can pass a certificate and private key to Uvicorn for
  HTTPS on both the console and separate shop host. Local self-signed
  certificates are for development only and trigger a browser trust warning.
- Starlette validates the request Host against
  `CONTEXTLATCH_ALLOWED_HOSTS` in production.
- New production files are created with owner-only permissions. An existing
  SQLite database with broader permissions is tightened on startup.
- `/api/health` and `/api/ready` report API/database status without revealing
  filesystem paths, credentials, or account data. The console status pill
  polls the backend and shows unavailable when the health request fails.
- The authenticated **Deployment readiness** console page inspects the current
  instance and reports observed settings alongside unsupported enterprise
  capabilities. It is a review aid, not production certification; green local
  checks do not clear release gates for capabilities the product does not implement.

## Required production environment

Set these through the deployment platform's secret/configuration manager. Do
not put actual secrets in a checked-in `.env` file or source control.

```text
CONTEXTLATCH_ENV=production
CONTEXTLATCH_SECRET_KEY=<at least 32 random characters>
CONTEXTLATCH_USERNAME=<operator account name>
CONTEXTLATCH_PASSWORD=<unique password of at least 12 characters>
CONTEXTLATCH_TOTP_SECRET=<Base32 secret of at least 160 bits>
# Configure exactly one database backend:
CONTEXTLATCH_DATABASE_URL=postgresql://<user>:<password>@<private-db-host>:5432/contextlatch?sslmode=require
# For single-machine use instead:
CONTEXTLATCH_DATABASE=/var/lib/contextlatch/contextlatch.sqlite3
CONTEXTLATCH_ALLOWED_HOSTS=security.example.com
# Choose exactly one TLS arrangement:
export CONTEXTLATCH_TLS_CERTFILE=/etc/contextlatch/tls/fullchain.pem
export CONTEXTLATCH_TLS_KEYFILE=/etc/contextlatch/tls/private-key.pem
# Or, when TLS ends at the trusted reverse proxy, set instead:
CONTEXTLATCH_TLS_TERMINATED=1
```

The shared PostgreSQL backend is configurable with `CONTEXTLATCH_DATABASE_URL`;
install its driver using `pip install '.[production]'`. SQLite remains for a
single-machine evaluation. Use persistent storage for either backend and store
credentials, signing key, and TOTP material in a deployment secret manager.
The authenticated PostgreSQL export uses `pg_dump` and validates its archive
with `pg_restore --list`; install these client tools on the app host. Schedule
managed backups and perform a restore drill separately.

## Reverse proxy requirements

The recommended deployment terminates TLS at a maintained reverse proxy,
redirects HTTP to HTTPS there, and makes the proxy the only network path to the
application process. Set `CONTEXTLATCH_TLS_TERMINATED=1` only for this design.
Direct Uvicorn TLS is also supported by setting both TLS file variables; protect
the private key and renew certificates through the deployment's certificate
manager. If the application needs original client IP and HTTPS scheme, configure
Uvicorn proxy handling with an explicit trusted proxy address, for example:

```sh
uvicorn backend.main:app --host 127.0.0.1 --port 8000 \
  --proxy-headers --forwarded-allow-ips=127.0.0.1
```

Replace `127.0.0.1` with the actual proxy address or private proxy subnet. Do
not trust forwarded headers from arbitrary clients. Keep `/api/health` and
`/api/ready` reachable only through the internal health-check path if the
service should not expose them publicly.

If Uvicorn itself terminates TLS, pass the configured files to the server:

```sh
CONTEXTLATCH_TLS_CERTFILE=/etc/contextlatch/tls/fullchain.pem
CONTEXTLATCH_TLS_KEYFILE=/etc/contextlatch/tls/private-key.pem
uvicorn backend.main:app --host 0.0.0.0 --port 8000 \
  --ssl-certfile "$CONTEXTLATCH_TLS_CERTFILE" \
  --ssl-keyfile "$CONTEXTLATCH_TLS_KEYFILE"
```

Choose this direct-TLS arrangement or termination at the trusted proxy. The
application sets Secure-only cookies from this configuration; it cannot start
TLS without the ASGI server's certificate options.

For local HTTPS, use a localhost certificate with `localhost` and `127.0.0.1`
subject alternative names, then launch the single service with
`CONTEXTLATCH_TLS_CERTFILE=/path/to/cert.pem` and
`CONTEXTLATCH_TLS_KEYFILE=/path/to/key.pem` in its environment. Open
`https://localhost:8000`; the console, protected demo, and scenario lab share
that origin. Browsers warn that a
self-signed certificate is untrusted; never use it on a public deployment.
Without both variables, the launcher continues to use loopback HTTP locally.

## Remaining blockers to a real production launch

- Authentication supports one configured account and one TOTP seed; there is
  no user enrollment, recovery flow, role model, or organization isolation.
- PostgreSQL shared persistence is implemented as an optional backend, but
  has not been exercised against a live PostgreSQL service in this workspace.
  SQLite remains single-node only. PostgreSQL configuration alone does not
  make the app multi-customer ready: tenant isolation and RBAC are missing.
- There is no managed key rotation, secret rotation workflow, or account
  recovery process.
- The application still needs deployment-specific proxy configuration,
  monitoring/alerting, retention/privacy policy, backup restoration drills,
  load testing, and an independent security review.
- The anomaly model is advisory-only and has no labeled web-session validation.
- HTTPS configuration does not supply a trusted client IP, TLS fingerprint, or
  device identity by itself. Reverse-proxy trust and evidence validation remain
  deployment responsibilities.

Use `/api/ready` as an orchestration readiness probe. A successful response
means the API can access its current database schema; it is not a security
certification or a substitute for deployment review.
