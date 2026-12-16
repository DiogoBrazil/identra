# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security
- Client security profile (ADR-0010), replacing client secrets, `client_secret_basic` and Bearer:
  - `private_key_jwt` client authentication;
  - DPoP-bound tokens with a server nonce on `/token`;
  - RFC 9421 HTTP Message Signatures on the management API;
  - persistent anti-replay;
  - idempotent creations;
  - custody of client keys with explicit delegation.
- Fixes from the independent audit (`docs/audits/relatorio-correcoes-auditoria.md`):
  - **Pool deadlock (high).** A request authenticating with a client assertion or HTTP signature held one pooled connection (key lookup under `FOR SHARE`) while waiting for a second one (replay consumption). Concurrency at or above the pool size stalled every such request. Lookup, verification and replay consumption now share one transaction and one connection (`ClientKeyLookup.AcceptWithActiveKey`). Idempotent management creations also read the realm through their own transaction.
  - **Request deadline.** Every request has a 20 s deadline (`router.RequestDeadline`).
  - **Duplicate creation (medium).** `POST /api/v1/users` with an existing unique attribute answered `503` instead of `409`. When PostgreSQL aborts the idempotent transaction with a client error, Identra now returns that error unrecorded.
  - **Proxy routing.** Admin/public host routing honours `X-Forwarded-Host` only from `TRUSTED_PROXIES`, as signature verification already did. Previously a proxy that rewrites `Host` (Caddy ≥ 2.11 with HTTPS upstreams) broke the split.
  - **Non-canonical paths.** Paths such as `//`, `/./` or `/../` are refused with `400` instead of being redirected.
- Production startup fail-fast checks (`ENV=production`):
  - `TRUSTED_PROXIES` is required by the binary itself (unless `ALLOW_UNPROXIED_PRODUCTION=true` is explicitly set for direct deployments) as well as in `compose.prod.yml`.
  - `RATE_LIMIT_ENABLED=false` is refused.
  - The published development `MASTER_KEY` and `ADMIN_PASSWORD` (`AdminIdentra@123`) from `.env.example` / `compose.yml` are refused.
- Hybrid Token Bucket / GCRA rate limiting (`migrations/00021_rate_limit_buckets.sql`):
  - 64-shard in-memory `golang.org/x/time/rate` limiter with penalty-aware admission control (never evicting actively penalized buckets) for high-throughput routes, plus shared PostgreSQL `LOGGED` `rate_limit_buckets` (fail-closed `503 temporarily_unavailable` on DB outage) for critical auth, MFA, registration, password reset, verification, and admin auth flows.
  - Keyed HKDF/HMAC-SHA256 bucket digests derived from `MASTER_KEY` and IPv6 `/64` prefix normalization (`internal/shared/ipkey`) so PII and client IPs are never stored in plaintext.
  - Per-endpoint policies with dynamic `Retry-After` headers, individualized by `(ip_prefix, identifier)`, canonical `user_id`, `client_id`, `sub`, `session`, or `admin_id`, with read/write separation on the management and admin APIs and failure-token refunds on valid sign-in.
  - `RATE_LIMIT_*` environment configuration and per-policy overrides (`RATE_LIMIT_POLICY_<KEY>_RATE/_BURST`), structured `rate_limit_exceeded` / `rate_limit_store_unavailable` logs, and low-cardinality Prometheus metrics (`identra_ratelimit_*` plus HTTP `429` status class).
- OIDC browser login-binding cookie (`identra_login_binding`, `Path=/realms/{slug}`, `HttpOnly`, `SameSite=Lax`, 10 min; SHA-256 stored on `auth_requests` via `migrations/00020_login_binding.sql`) defeating authorization-code injection and login CSRF.
- Step-up re-authentication on `/account` and verified-only password recovery:
  - First-time TOTP enrollment requires the current password; changing a login identifier or recovery e-mail requires the current password plus an active TOTP or recovery code when MFA is enabled.
  - Password reset links are sent strictly to verified recovery e-mail addresses.
- HTTP transport & proxy hardening:
  - `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin` on all responses, plus `Cache-Control: no-store` on JSON and RFC 9457 problem responses.
  - `/logout/confirm` reflects `post_logout_redirect_uri` into CSP `form-action` only when registered for the client.
  - Trusted `client_ip` (resolved via `TRUSTED_PROXIES`) recorded in HTTP access logs and audit event metadata.
  - Hardened `deploy/caddy/Caddyfile`: external `404` on `/healthz`, `/readyz`, and `/metrics` (`@internal_probes`), `max_header_size 16KiB`, explicit server `timeouts`, and `trusted_proxies_strict` guidance.
- Realm logos (ADR-0012):
  - The format is detected from the content (PNG, JPEG or WebP; never SVG).
  - Dimensions are checked before decoding.
  - Every image is re-encoded as PNG, which drops metadata and embedded payloads.
  - The public logo is served with `nosniff`, a `sandbox` CSP and `Cross-Origin-Resource-Policy: same-origin`.
  - Logos are kept in `realm_logos` under row-level security.

### Added
- Optional per-realm account self-deletion (`self_deletion_enabled`, opt-in) on `/account` requiring current password + active MFA, atomically revoking sessions/tokens and dispatching Back-Channel Logout.
- Offline Master Key rotation (`identra rotate-master-key --timeout`) atomically re-encrypting signing keys, active and pending TOTP secrets (users and administrators), encrypted outbox recipients/payloads, rebuilding sensitive HMAC unique/login indexes (`user_unique_attributes`), and clearing `rate_limit_buckets`.
- Transactional outbox job leases (`migrations/00018_outbox_claims.sql`) and authorization-code lookup index (`migrations/00019_authorization_code_lookup.sql`).
- Ephemeral PostgreSQL 19 integration runner `scripts/test-integration.sh` (`make test-integration`), automatically provisioning both the main test database and the isolated `identra_rotation` database in Docker mode.
- Grafana k6 load & rate-limiting validation script (`tests/load/ratelimit.js`) and `rate_limiting_through_caddy_and_two_instances` topology test covering cross-instance PostgreSQL limits, NAT/CGNAT isolation, realm isolation, client isolation, and Token Bucket refill.
- Developer portal "Copiar para LLM": each integration flow (SPA, resource server, service account) is built into one Markdown file at `/docs/llm/<flow>.md`, with the example code, Mermaid diagrams, the shared reference and, for service accounts, the management OpenAPI spec. A button on the flow pages copies it; `/docs/llms.txt` lists the files.
- Public developer portal at `/docs/` (ADR-0013), in PT-BR, embedded in the binary and served on both hosts with its own CSP (script hashes, no `unsafe-inline` scripts):
  - quickstart with screenshots of a local Identra;
  - frontend, resource-server and service-account guides;
  - configuration, security and troubleshooting;
  - OIDC endpoint reference;
  - management API reference generated from `api/management-openapi.yaml`;
  - Mermaid diagrams pre-rendered for light and dark themes.
- Executable integration examples in `examples/`, outside the main module and the image:
  - `spa-typescript` (Authorization Code + PKCE + DPoP, no runtime libraries);
  - `go-resource-server` (JWT + DPoP validation);
  - `go-service-account` (`private_key_jwt`, RFC 9421, idempotency).

  They are covered by `make examples-test` offline and by `make examples-live` against a local stack.
- `docs/audits/pendencias-documentacao.md`: behaviours found while documenting, recorded for evaluation without changes.
- Sign-in page branding (ADR-0012):
  - Custom realm logo: `GET|PUT|DELETE /api/v1/admin/realms/{id}/logo`, audited as `realm.logo.updated` and `realm.logo.removed`. It falls back to the default Identra mark.
  - Optional realm `subtitle` (plain text, at most 60 characters) in the Admin and management APIs.
  - Admin Console: a "Personalização da página de login" section with logo upload, replace and remove, and a live preview.
  - Migration `00017` adds `realms.subtitle`, `realms.logo_sha256` and `realm_logos`, and moves existing theme logos into the new table.
- Optional native TLS for the proxy → Identra hop (`TLS_CERT_FILE`, `TLS_KEY_FILE`; TLS ≥ 1.2; validated at start-up). With TLS on, the container healthcheck uses HTTPS and trusts only the configured certificate (ADR-0011).
- `deploy/caddy/`: tested production-like topology with Caddy 2.11.4 (local CA), two Identra instances on verified HTTPS, shared PostgreSQL and private networks. Make targets `topology-up`, `topology-test`, `topology-browser`, `topology-app` and `topology-down`.
- Permanent tests:
  - `TestPostgreSQL19ConcurrencyAbovePoolCapacity`;
  - duplicate creation and idempotency cases in the management API test;
  - router deadline and host split;
  - TLS configuration and healthcheck;
  - `tests/topology` (through the proxy);
  - opt-in `TestPostgreSQL19Capacity`.
- Service accounts and the realm management API (ADR-0009):
  - Confidential clients can get `settings.service_account` with permissions `identra:users:read|write`, `identra:clients:read|write` and `identra:realm:read|write`, configured in the Admin Console. Such a client needs no redirect URI.
  - `client_credentials` grant on `/realms/{slug}/token` (originally `client_secret_basic`; now `private_key_jwt` with DPoP, see ADR-0010). It issues a JWT `typ at+jwt` addressed only to `{issuer}/api/v1`, and is advertised in discovery.
  - `/realms/{slug}/api/v1/{users,clients,realm}` (`api/management-openapi.yaml`):
    - permissions are checked live on every call;
    - sensitive attributes are masked;
    - a service account cannot create, change or take over service accounts, nor change itself;
    - writes are audited as `actor_type` `client`.
- Mandatory e-mail verification before sign-in for realms with an e-mail attribute (migration `00009` marks existing users verified):
  - Self-registration no longer asks for a password; the verification link lets the user choose it.
  - Admin user creation accepts `email_verified` and an optional password; unverified users receive a link automatically. New `POST /api/v1/admin/realms/{id}/users/{user_id}/send-verification`.
  - Sign-in with an unverified e-mail offers to resend the link. Changing the address clears the verification.
  - The `email_verified` claim is released with `email`.
- `IDENTRA_PORT` sets the host port published by Docker Compose and the default `PUBLIC_BASE_URL` inside the container.
- Configurable token claims (ADR-0008):
  - Realm mapping of OIDC standard claims to schema attributes.
  - Per-client delivery of standard claims to the ID and access tokens.
  - Custom claim mappings with token destinations (`access_token`, `id_token`, `userinfo`).
- Per-client token options: opaque access tokens (`access_token_format: "opaque"`) and turning refresh tokens off (`refresh_token_enabled: false`).
- Self-service password reset by e-mail, with forgot-password and reset-password pages. The OIDC authorization context is preserved.
- SMTP configuration through `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS`, `SMTP_USERNAME`, `SMTP_PASSWORD[_FILE]`, `SMTP_FROM` and `SMTP_ALLOW_PRIVATE_HOST`, plus an outbox worker with job leases.
- "End all sessions" on the account page and in the Admin API: `GET|POST /api/v1/admin/realms/{id}/users/{user_id}/sessions[/revoke]`.
- `GET /api/v1/admin/server-info`.
- Admin Console:
  - Visual attribute editor, replacing JSON editing (a read-only JSON view remains).
  - Client editing: TTLs, refresh, token format, claims and URLs.
  - Integration panel with endpoints and an example PKCE authorization URL.
  - Realm settings for sessions, standard claims and recovery.
  - User sessions view.
- `show_on_registration` attribute flag. Required attributes are always shown on registration.

- Administrator TOTP: enroll, change device and disable from the console (*Segurança da conta*) and `GET /api/v1/admin/auth/mfa`, `GET …/mfa/qr`, `POST …/mfa/{enroll,confirm,disable}` (migration `00012`).
- Logout confirmation page `/realms/{slug}/logout/confirm` for end-session requests without `id_token_hint`.
- Retention janitor removing expired grants, sessions, action tokens, admin sessions and finished e-mail jobs every 15 minutes (migration `00013`).

### Changed
- **Breaking:** `theme.logo_mime` and `theme.logo_base64` were removed from the realm API and are now refused; use the logo endpoints. The realm JSON exposes `logo: {sha256} | null` instead.
- Sign-in pages no longer show the realm slug under its name; they show the optional subtitle, or nothing. The slug itself is unchanged.
- The `realm.updated` audit event lists the changed fields in `changed`.
- The Admin API refuses a request body with content after the JSON object, like the management API.
- Business rules moved from the HTTP handlers into the use cases, with the same responses: password minimum length on user creation, claim sources checked against the published schema, grace period limits for client secrets and signing keys, re-verification when an e-mail changes, and the current-factor proof to change or disable TOTP. The `detail` of an invalid rotation now starts with `invalid client configuration:` or `invalid key rotation request:`.
- Changing the e-mail on the account page sends a verification link whenever the new address is unverified, as the Admin API does, not only when the previous one was verified.
- An empty MFA code no longer spends an attempt of the MFA rate limit.
- Unexpected errors on the account page TOTP forms show "form unavailable" instead of an invalid-code message.
- One definition of a service account (active, confidential, account enabled) serves both the `client_credentials` grant and the management API.
- Performance: the realm lookup of every OIDC request no longer loads the theme and its logo; `/userinfo` loads the client in the same query; discovery reads only the signing algorithms; the code and refresh exchanges read the client, the claim subject and the signing key once per request; pages no longer decode the logo to render.
- `make test`, `make test-e2e` and `make test-integration` end with a colored count of passed, failed and skipped tests (`scripts/go-test.sh`).
- UUIDs come from the standard library `uuid` package (Go 1.27) instead of `github.com/google/uuid`. Generated identifiers stay version 7, like the database defaults (`uuidv7()`). Test slugs that use a UUID prefix as a random suffix use version 4, since a version 7 prefix is a timestamp.
- Scopes starting with `identra:` are reserved and refused in `allowed_scopes` and `default_scopes`.
- Use cases that write clients, update the realm or delete users take the audit actor type (`administrator` or `client`).
- JWT access tokens follow RFC 9068: header `typ: at+jwt` and a `scope` claim. ID tokens are issued with `aud = [client_id]` only.
- Introspection answers only the issuing client or a confidential client listed in the token's audiences; others get `active: false`.
- CORS on protocol endpoints admits only origins listed in `allowed_origins` of the realm's active clients, without credentials. Discovery and JWKS stay open.
- `GET /logout` without `id_token_hint` redirects to the confirmation page instead of ending the session.
- Changing the TOTP device on the account page requires the current password and a current code of the active factor (or a recovery code); the active factor keeps working until the new one is confirmed (migration `00011`). Disabling it asks for the same.
- Changing the administrator TOTP device requires a current code of the active factor: `POST /api/v1/admin/auth/mfa/enroll` takes an optional `code`, required while a factor is active.
- `POST /api/v1/admin/auth/login` requires `Content-Type: application/json` and answers `415` otherwise.
- The Docker image sets `ENV=production` by default.
- Back-Channel Logout tokens carry `exp` (2 minutes) and `typ: logout+jwt`.
- Self-registration requires an e-mail attribute and SMTP delivery.
- RP-Initiated Logout ends only the SSO session identified by the `id_token_hint` `sid` or the browser cookie. It revokes that session's tokens across all clients and clears the cookie.
- ID tokens include `sid`.
- Refresh token use extends the session idle timeout, up to its absolute lifetime. Refresh tokens never outlive their session.
- Password reset is atomic and revokes sessions, refresh tokens and access tokens.
- Registration keeps the pending OIDC authorization request and returns the user to the application.
- Publishing a user schema is refused when it would rename an attribute, remove its last login identifier, or remove, make sensitive or retype an attribute referenced by claims or recovery settings.

### Fixed
- `/userinfo` always returned `email_verified: false`: the claim now reflects whether the user verified the realm e-mail attribute, as the ID token already did.
- Standard OpenID scopes (`profile`, `email`, `phone`, `address`, `offline_access`) outside a client's allowed scopes were kept at `/authorize`, shown on the consent screen and granted. They are now dropped silently, like unknown scopes; `openid` is always kept and `offline_access` also needs refresh tokens enabled.
- The account page crashed when the display name started with a non-ASCII letter alone, such as `É`.
- Security: a database error while checking claim sources answered `400` with the internal error message; it now answers `500` without details.
- Signing in from a browser now returns to the client: the login, MFA, consent, registration and recovery pages of an authorization add the origin of its validated `redirect_uri` to CSP `form-action`. Browsers apply `form-action` to the redirect chain after the form POST, and with `'self'` alone they blocked the final hop to the client.
- Security: TOTP and recovery codes enforce a shared PostgreSQL GCRA limit (`auth.mfa.verify` / `admin.mfa.verify`: burst 5, +1/60 s per account plus a complementary IP cap); exceeding it rejects attempts with `429` and ends the MFA challenge when exhausted.
- Security: administrator sign-in is rate limited with separate volume (`admin.login.volume`), shared failure (`admin.login.fail`, refunded on valid password), and MFA (`admin.mfa.verify`) policies (`429 rate_limited` + dynamic `Retry-After`) and refuses replayed TOTP codes.
- Security: the account rate limit normalizes the identifier like the lookup does (including canonical `user_id`), so case, Unicode, and multi-identifier variants share one budget.
- Security: the client IP is taken from the right of `X-Forwarded-For`, skipping trusted proxies, so a client cannot forge it.
- Security: password reset links are only sent to verified recovery e-mail addresses and are refused if the recovery address changes before use.
- Security: forgot-password answers before the account lookup, so response time does not reveal which accounts exist.
- Security: SSRF protection also blocks CGNAT, reserved, benchmarking and NAT64 ranges.
- Security: a first-enrollment MFA challenge could replace an already active TOTP factor; it is now refused once a factor is active.
- Security: activating TOTP left earlier sessions valid. Administrator sessions that never proved the factor are refused, and activating or changing a factor revokes the user's or administrator's other sessions with their tokens.
- Security: the sign-in MFA challenge survived a password change or reset; it is now bound to the password credential.
- Security: an active TOTP factor could be replaced or disabled with the password alone, for users and administrators.
- Security: a realm administrator could disable or re-enable its realm through `PATCH /api/v1/admin/realms/{id}`; changing `status` now requires a global administrator.
- Security: a password reset link stayed valid after the recovery address changed or the password was changed.
- Security: refresh grants kept scopes removed from the client's `allowed_scopes`.
- Security: login CSRF on administrator sign-in, and logout confirmation accepted a POST without an anti-forgery token when the browser sent no `Sec-Fetch-Site`.
- Security: `/token` and `/introspect` had no rate limit; re-proving the current password (password change, MFA management, administrator enrollment) had no attempt limit; CPF and phone formatting variants had separate sign-in budgets.
- Security: the in-memory rate limiter is bounded by `RATE_LIMIT_MEMORY_MAX_BUCKETS` across 64 shards with penalty-aware admission control that evicts idle/expired buckets without dropping actively penalized ones under a key flood.
- Security: zoned IPv6 addresses bypassed the SSRF prefix blocklist.
- The notification worker could not claim or complete realm-scoped jobs under row-level security, so realm e-mails (password reset) stayed pending (migration `00010`).

## [1.0.0] - 2026-12-06

### Added
- **Foundation & Multi-Tenant Architecture**:
  - Modular Go 1.27 monolith (`cmd/identra`, `internal/*`) with PostgreSQL 19 (`pgx/v5`, `uuidv7()`, Goose embedded migrations, and separated `identra_migrator` / `identra_app` non-`BYPASSRLS` roles).
  - Fail-closed Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) across all realm-scoped tables.
  - AES-256-GCM envelope encryption with HKDF domain subkeys, Argon2id password hashing, and append-only redacted audit logging (`audit_events`).
- **Dynamic User Schemas & Identities**:
  - Versioned per-realm user schemas compiled to JSON Schema Draft 2020-12 (`additionalProperties: false`), NFKC normalization, RE2 regex guards, CPF/Email/Phone validators, HMAC-SHA256 sensitive indexing, and atomic uniqueness tracking (`user_unique_attributes`).
- **Authentication, MFA & Recovery**:
  - Server-rendered auth UI (`web/auth`) with multi-dimensional rate limiting, TOTP enrollment/verification with `last_timestep` anti-replay, 10 single-use SHA-256 recovery codes, and encrypted transactional outbox (`notification_outbox`) with anti-SSRF SMTP delivery.
- **OAuth 2.0 / OpenID Connect Provider (`zitadel/oidc/v3`)**:
  - Multi-realm issuers (`/realms/{slug}`), Authorization Code + mandatory PKCE (`S256`), short-lived `ES256` JWT access tokens, consent UI, client secret rotation with grace period, Refresh Token Rotation with reuse family revocation, Token Introspection (RFC 7662), Revocation (RFC 7009), RP-Initiated Logout, and anti-SSRF Back-Channel Logout.
- **Admin Control Plane & Embedded Admin SPA**:
  - Isolated administrator domain (`administrators`, `admin_sessions`), CSRF protection, realm key rotation APIs, audit event querying endpoints, OpenAPI `3.1.0` spec (`api/openapi.yaml`), `rotate-master-key` CLI, and embedded Svelte 5 + TypeScript + Tailwind CSS v4 Admin SPA served at `/admin/`.
- **Observability, E2E Security & Operations**:
  - Isolated optional internal Prometheus metrics listener (`METRICS_ADDR`), E2E router security stack tests (`tests/e2e`), PostgreSQL 19 RLS CI job, `SECURITY.md`, and `docs/OPERATIONS.md`.
