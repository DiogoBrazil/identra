# Identra

> Minimalist, security-first, self-hosted Identity Provider (SSO, OAuth 2.0, OpenID Connect) in a single Go binary backed by PostgreSQL 19.

Identra handles centralized authentication, Single Sign-On, dynamic realm user directories, and token issuance using open standards—leaving application authorization and business logic where they belong: inside your applications.

## Core Capabilities (v1.0)

- **Single Binary + Embedded Frontends**: Compiles Go backend, SSR authentication pages (`html/template`), and the Svelte 5 Admin SPA into a single static binary (`CGO_ENABLED=0`) running on `gcr.io/distroless/static-debian12:nonroot`.
- **Multi-Tenant Realms with Fail-Closed RLS**: Each realm isolates OIDC issuers (`/realms/{slug}`), signing keys, user schemas, users, clients, and audit logs, enforced in PostgreSQL 19 via `ENABLE` + `FORCE ROW LEVEL SECURITY` (`identra_app` runs with `NOBYPASSRLS`).
- **OAuth 2.0 & OpenID Connect Provider (`zitadel/oidc/v3`)**:
  - Authorization Code Flow with mandatory PKCE (`S256`) and browser login-binding cookie (`identra_login_binding`) against authorization-code injection / login CSRF
  - Short-lived `ES256` JWT access tokens (or opaque tokens per client) + ID tokens + UserInfo + JWKS + Discovery (`/.well-known/openid-configuration`)
  - Claims configurable per realm (standard OIDC claims) and per client (custom claims and token destinations); sensitive attributes are never released
  - Refresh Token Rotation with atomic `SELECT ... FOR UPDATE` and reuse family revocation
  - Token Introspection (RFC 7662) and Revocation (RFC 7009)
  - No client secrets and no Bearer tokens ([ADR-0010](docs/adr/0010-perfil-de-seguranca-de-clients.md)):
    - confidential clients use `private_key_jwt`;
    - every access token is DPoP-bound (RFC 9449, with a server nonce on `/token`);
    - management calls carry RFC 9421 HTTP Message Signatures;
    - replay protection is persistent and shared by all instances.
  - Service accounts: `client_credentials` grant for confidential clients with admin-granted permissions, used to call the per-realm management API (`/realms/{slug}/api/v1`, documented in [api/management-openapi.yaml](api/management-openapi.yaml)). See the [application integration guide](docs/INTEGRACAO-OIDC.md) and "Integrating an external API" in [docs/OPERATIONS.md](docs/OPERATIONS.md).
  - Per-session RP-Initiated Logout that revokes the session's tokens across clients, explicit "end all sessions", and SSRF-safe Back-Channel Logout
- **Adaptive Identity & MFA**:
  - One attribute at most of each identity type per realm (e-mail, phone, CPF, numeric or alphanumeric CNPJ), always unique within it, and a single login identifier
  - Dynamic per-realm user profiles validated with compiled JSON Schema Draft 2020-12 (`additionalProperties: false`), NFKC normalization, RE2 patterns, and atomic uniqueness enforcement
  - Argon2id password hashing + constant-time dummy verification
  - TOTP MFA (`last_timestep` anti-replay protection), single-use SHA-256 recovery codes, and step-up re-authentication on `/account` (current password for first TOTP enrollment; current password plus an active TOTP or recovery code when changing login identifiers, recovery e-mail, or TOTP)
  - Mandatory e-mail verification before sign-in in realms that sign in with the e-mail (self-registration sets the password through the verification link; administrators can create users already verified)
  - Self-service password reset by e-mail—sent only to verified recovery addresses (instance SMTP, see [docs/OPERATIONS.md](docs/OPERATIONS.md)) via an encrypted transactional outbox with TLS delivery and exponential backoff
  - Optional per-realm account self-deletion (`self_deletion_enabled`, opt-in) requiring password + MFA, revoking sessions/tokens, and dispatching Back-Channel Logout
  - Hybrid Token Bucket / GCRA rate limiting (`golang.org/x/time/rate` in 64-shard memory + PostgreSQL `rate_limit_buckets` shared across instances for critical auth/MFA/SMTP flows, fail-closed `503` on store outage)
- **Isolated Control Plane**:
  - Separate `administrators` domain completely isolated from realm `users`
  - Versioned REST Admin API (`/api/v1/admin/*`, documented in [api/openapi.yaml](api/openapi.yaml))
  - Svelte 5 + TypeScript + Tailwind CSS v4 Admin SPA served at `/admin/` with strict CSP and CSRF token enforcement
- **Observability & Key Management**:
  - Structured JSON/text logs via `log/slog` with secret redaction and correlation IDs
  - Optional isolated internal Prometheus `/metrics` endpoint (`METRICS_ADDR`) with low-cardinality HTTP route labels and rate-limit metrics (`identra_ratelimit_*`)
  - Realm signing key rotation (`periodic` & `emergency`) and offline Master Key rotation CLI (`rotate-master-key`)

## Developer Portal

Integration documentation for application developers (PT-BR) is served by the binary at `/docs/` on both hosts:
- quickstart and concepts;
- frontend (SPA), resource-server and service-account guides;
- configuration, security and troubleshooting;
- OIDC endpoint reference and the management API reference generated from `api/management-openapi.yaml`.

Sources live in [web/docs](web/docs) (Astro Starlight; `make docs-dev`, `make docs-build`), and the executable examples it quotes live in [examples](examples) (`make examples-test`, `make examples-live`). See [ADR-0013](docs/adr/0013-portal-de-documentacao.md).

## Quickstart (Development)

1. Copy environment defaults:
   ```bash
   cp .env.example .env
   ```
2. Start PostgreSQL 19 (exposed on `127.0.0.1:5435` with isolated `identra_migrator` and `identra_app` roles):
   ```bash
   docker compose up -d postgres
   ```
3. Build the embedded Admin SPA and developer portal (only needed at build time, never at runtime; without the portal build `/docs/` answers `503`):
   ```bash
   cd web/admin && npm ci && npm run build && cd ../..
   make docs-build
   ```
4. Apply migrations and run the server. On startup, `serve` creates the initial global administrator from `ADMIN_EMAIL` / `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_FILE`, 15+ characters; `ENV=production` refuses the published development password) when none exists yet:
   ```bash
   set -a && source .env && set +a
   go run ./cmd/identra migrate
   go run ./cmd/identra serve
   ```
5. Open `http://localhost:18080/admin/` to access the Admin Console.

### Running the full stack with Docker Compose

`make up` (or `docker compose up -d --build`) builds and starts PostgreSQL, migrations, Mailpit and Identra. Identra is published on `http://localhost:${IDENTRA_PORT}` (default `28080`, set in `.env`); the container's `PUBLIC_BASE_URL`, and with it every OIDC issuer, login URL and e-mail link, follows that port automatically. Set `PUBLIC_BASE_URL_DOCKER` only when Identra is reached through a different URL, such as a reverse proxy. After changing either value, recreate the container with `docker compose up -d identra`.

With `docker compose up`, a Mailpit container catches outgoing e-mail (e-mail verification and password reset): `.env.example` points Identra at it, and messages are visible at `http://localhost:8027`. Enable password reset per realm in the Admin Console.

## Production Deployment

Use [compose.prod.yml](compose.prod.yml) and [Dockerfile](Dockerfile) with Docker Secrets for database DSNs (`identra_migrator` for `migrate`, `identra_app` for `serve`) and the 32-byte `MASTER_KEY` (`MASTER_KEY_FILE=/run/secrets/identra_master_key`).

Identra runs behind a reverse proxy that follows the contract in [docs/OPERATIONS.md §10](docs/OPERATIONS.md#10-reverse-proxy-backend-tls-capacity-and-clocks) and [ADR-0011](docs/adr/0011-proxy-reverso-e-tls-do-backend.md). In `ENV=production`, startup fails fast if production invariants are not met:

- `TRUSTED_PROXIES` is required by the binary (unless `ALLOW_UNPROXIED_PRODUCTION=true` is explicitly set for direct deployments).
- `RATE_LIMIT_ENABLED=true` is required (`false` is refused).
- The published development `MASTER_KEY` and `ADMIN_PASSWORD` from `.env.example` / `compose.yml` are refused.
- Optional native TLS for the proxy → Identra hop: `TLS_CERT_FILE` and `TLS_KEY_FILE`.
- The connection pool is sized with `pool_max_conns` in `DATABASE_URL`.

[deploy/caddy/](deploy/caddy) is a tested example: Caddy with its local CA in front of two instances on verified HTTPS. Use `make topology-up`, `make topology-test`, `make topology-browser` and `make topology-down`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the Hexagonal Architecture reference, [docs/OPERATIONS.md](docs/OPERATIONS.md) for the complete operational runbook, and [SECURITY.md](SECURITY.md) for hardening guidelines.

## CLI Subcommands

- `identra serve` — Run the HTTP/OIDC/Admin server (and optional internal metrics listener if `METRICS_ADDR` is set); creates the first global administrator from `ADMIN_EMAIL` / `ADMIN_PASSWORD[_FILE]` when none exists
- `identra migrate` — Execute embedded Goose PostgreSQL migrations using `MIGRATOR_DATABASE_URL` (or `DATABASE_URL`)
- `identra bootstrap-admin --email <email> [--password-file <path>]` — Create the first global administrator once when none exists
- `identra rotate-master-key --old-key-file <path> --new-key-file <path> [--timeout <duration>]` — Atomically re-encrypt signing keys, active and pending TOTP secrets (users and administrators), and encrypted outbox recipients/payloads under a new 32-byte Master Key, rebuild sensitive HMAC unique/login indexes (`user_unique_attributes`), and clear `rate_limit_buckets`
- `identra healthcheck` — Probe `/healthz` for container readiness/liveness checks (over HTTPS, trusting only the configured certificate, when `TLS_CERT_FILE` is set)

## Testing & Verification

```bash
cd web/admin && npm run check && npm run build
cd ../..
make docs-check docs-build examples-test
go vet ./...
go test -count=1 -race ./...
```

Run the PostgreSQL 19 integration suite with Docker available, even while the development stack is running.

```bash
make test-integration
```

Each run starts its own PostgreSQL container on a random loopback port. The suite applies migrations with the migrator role and tests with the application role. Offline key rotation runs in a separate database in the same container. The runner removes the container and its anonymous volume on exit, including test failure.

`make test`, `make test-e2e` and `make test-integration` run the same suites through `scripts/go-test.sh`: it prints each package result, the output of failed packages only, and a colored count of passed, failed and skipped tests and subtests at the end. It exits with the `go test` status.

`TestPostgreSQL19ConcurrencyAbovePoolCapacity` runs 16 concurrent requests on a 2-connection pool, covering every client-authenticated and signed path. `IDENTRA_CAPACITY=1` enables `TestPostgreSQL19Capacity`, a sustained-load measurement (see [docs/OPERATIONS.md §10](docs/OPERATIONS.md#connection-pool-and-request-deadline)). Against the local Caddy + two-instance topology (`make topology-up`), you can also run `make topology-test` and the Grafana k6 rate-limiting load script [tests/load/ratelimit.js](tests/load/ratelimit.js).

For an externally provisioned test database, set both `TEST_APP_DSN` and `TEST_MIGRATOR_DSN` when invoking Make. This bypasses Docker setup and cleanup. Use a disposable database with no administrators or running workers. The suite consumes queued mail and creates test realms. In this mode the rotation test requires a second isolated database as described in [Operations §5](docs/OPERATIONS.md#5-master-key-rotation-rotate-master-key).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
