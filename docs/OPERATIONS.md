# Identra Operations Runbook

## 1. PostgreSQL 19 Roles & Permissions

Identra uses two non-superuser PostgreSQL roles. Development uses [init-roles.sql](../deploy/postgres/init-roles.sql). A fresh production database uses [init-production-roles.sql](../deploy/postgres/init-production-roles.sql) with credentials supplied by Docker secrets.

- `identra_migrator`: Owns schema objects and runs `identra migrate`. Do **not** grant this role to the serving runtime container.
- `identra_app`: Runtime role with `NOBYPASSRLS`. Has `SELECT, INSERT, UPDATE, DELETE` on operational tables and strictly `SELECT, INSERT` (append-only) on `audit_events`.

For a fresh Compose installation, generate independent random credentials and prepare these files in `./secrets/` before starting the stack:

| File | Content |
|---|---|
| `pg_superuser_password.txt` | Bootstrap password for the PostgreSQL administrator. |
| `identra_migrator_password.txt` | Password for `identra_migrator`, 43–128 URL-safe characters. |
| `identra_app_password.txt` | Distinct password for `identra_app`, 43–128 URL-safe characters. |
| `identra_migrator_dsn.txt` | `postgres://identra_migrator:<password>@postgres:5432/identra`, using the migrator password. |
| `identra_app_dsn.txt` | `postgres://identra_app:<password>@postgres:5432/identra`, using the app password. |
| `identra_master_key.txt` | An independently generated Master Key (startup in `ENV=production` refuses the published development key from `.env.example` / `compose.yml`). |

`openssl rand -hex 32` produces a URL-safe password in the accepted range. Protect each file on the host and ensure it is readable by the user of the specific container that mounts it. Set `PUBLIC_BASE_URL` to the external HTTPS issuer base. If you set `POSTGRES_DB`, use the same database name in both DSNs. The sample Compose uses an internal database network. For a database reached over an untrusted network, configure TLS verification in the DSNs and configure a trusted CA in the services.

Set `ADMIN_BASE_URL` to an HTTPS origin on a different hostname from `PUBLIC_BASE_URL`. Terminate TLS for each hostname at the ingress and forward the original `Host`, including an explicitly configured port. Route administrative API and SPA traffic to the administrative hostname. Realm issuers continue to use the public hostname. Restrict direct access to the HTTP listener to the ingress and health probes.

For an existing volume, stop Identra and the migration service before rotating the two database role passwords using an authenticated PostgreSQL administrator session. Update the corresponding password and DSN files together. PostgreSQL init scripts run only on a fresh data directory. Restart migrations first, then start the serving process after migrations succeed. Verify that the application can read its operational tables while access to the Goose history remains denied.

## 2. Database Migrations

Always run migrations before rolling out a new binary version:

```bash
MIGRATOR_DATABASE_URL_FILE=/run/secrets/identra_migrator_dsn identra migrate
```

In production, [compose.prod.yml](../compose.prod.yml) executes a one-shot `migrate` service (`restart: "no"`) that must complete cleanly before `identra serve` starts.

The security migrations change runtime grants, introduce persistent refresh families and enforce at most one active signing key per realm. Before upgrading an existing database, inventory realms with more than one active signing key and resolve their intended signing and verification states before applying the uniqueness migration. The new token endpoint refuses refresh tokens issued before persistent families were introduced. Plan a reauthentication window for existing clients. JWTs validated locally continue to follow the consumer's expiry, skew and cached-key policy.

## 3. Initial Global Administrator Bootstrap

### Automatic (at startup)

When `ADMIN_EMAIL` and `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_FILE`, which takes precedence) are set, `identra serve` creates the initial global administrator on startup if none exists yet. Once any global administrator exists the variables are ignored, so they can stay configured. Startup fails if only one of them is set, the password file cannot be read, the e-mail is invalid, the password has fewer than 15 characters, or `ENV=production` is configured with the published development password (`AdminIdentra@123`). In production, prefer a Docker Secret (see the commented `identra_admin_password` secret in `compose.prod.yml`) and remove the variables after the first start.

### Manual (CLI)

Alternatively, once migrations have succeeded on a fresh database, create the initial global administrator from a password file or `IDENTRA_BOOTSTRAP_PASSWORD`:

```bash
identra bootstrap-admin --email security-admin@example.com --password-file /run/secrets/bootstrap_pw
```

The command refuses to run once any global administrator already exists.

### Administrator MFA

Each administrator enables TOTP in the console under *Segurança da conta* (current password, then a code from the new authenticator); the same screen changes the device or disables TOTP (password and a current code of the active factor). Confirming a new factor keeps the current console session and signs out every other session of that administrator; a session opened before TOTP was enabled no longer works. Sign-in then asks for the code, and a code is accepted once. `POST /api/v1/admin/auth/login` accepts only `Content-Type: application/json` (other content types answer `415`), so scripts must send that header. Administrator authentication and API routes use dedicated Token Bucket / GCRA policies: `admin.login.volume` (in-memory per `ip_prefix`: 1/s, burst 30), `admin.login.fail` (shared PostgreSQL: `(ip_prefix, email)` burst 5 +1/60 s and `email` burst 15 +1/60 s, refunded on a valid password), `admin.mfa.verify` (separate shared PostgreSQL policy: `admin` burst 5 +1/60 s and `ip_prefix` burst 20 +6/min), plus in-memory `admin.api.read` (20/s, burst 120 per admin), `admin.api.write` (5/s, burst 30 per admin), and `admin.unauth` (20/min, burst 20 per `ip_prefix`). Exceeded limits answer `429 rate_limited` with a dynamic `Retry-After` header; if the shared PostgreSQL rate-limit store is unavailable, global policies fail closed with `503 temporarily_unavailable`.

## 4. Realm Signing Key Rotation

Each realm signs ID tokens, access tokens, and back-channel logout tokens using its own `ES256` keys stored envelope-encrypted in `signing_keys`:

- **Periodic Rotation**:
  `POST /api/v1/admin/realms/{id}/keys/rotate` with `{"mode": "periodic", "grace_period_seconds": 3600}`
  - Promotes a newly generated active key and transitions the previous active key to `verify_only` for existing token verification during the grace window.
- **Emergency Rotation**:
  `POST /api/v1/admin/realms/{id}/keys/rotate` with `{"mode": "emergency"}`
  - Immediately revokes all prior `active` and `verify_only` keys and switches signing to a fresh active key.

## 5. Master Key Rotation (`rotate-master-key`)

When rotating the instance `MASTER_KEY` (32+ bytes encoded in base64 or hex):

1. Generate a new 32-byte key:
   ```bash
   openssl rand -base64 32 > /run/secrets/new_master_key
   ```
2. Stop all Identra instances, background workers and other database writers. Keep the old key available in secure storage. Take a consistent PostgreSQL snapshot and run the following command with the application role. The default timeout is 30 minutes. Use `--timeout 1h` for a longer maintenance window.
   ```bash
   DATABASE_URL_FILE=/run/secrets/identra_app_dsn \
   identra rotate-master-key \
     --old-key-file /run/secrets/current_master_key \
     --new-key-file /run/secrets/new_master_key
   ```
3. Wait for success. An advisory lock serializes rotations. One transaction covers all realms, active and pending TOTP secrets for users and administrators, signing keys, encrypted outbox recipients and payloads, rebuilt sensitive unique and login indexes, and clearing `rate_limit_buckets` (whose HMAC-SHA256 keys are derived from `MASTER_KEY` without storing plaintext identifiers). The lock does not stop other writers.
4. After commit, switch `MASTER_KEY_FILE` on every replica before restarting `identra serve`. Expect in-flight MFA challenges, opaque token references, and short-lived `rate_limit_buckets` counters derived from the previous key to reset. Public signing keys and existing user profile versions are unchanged.
5. Verify readiness, compare JWKS, test a sensitive identifier login and MFA, and check queued mail delivery before reopening traffic. If the transaction rolled back, keep the old key and correct the cause before retrying. If the commit outcome is uncertain, keep services stopped and restore the snapshot with its matching key before retrying. Never switch just the key after a committed rotation.

For regression tests, `make test-integration` (`scripts/test-integration.sh`) automatically creates and exports the isolated `identra_rotation` database in Docker mode. Manual setup with `IDENTRA_ROTATION_DATABASE_URL` and `IDENTRA_ROTATION_MIGRATOR_DATABASE_URL` is only needed when overriding the suite with external `TEST_APP_DSN` and `TEST_MIGRATOR_DSN` databases. The integration test changes every realm in that database.

## 6. Outbound E-mail (Verification and Password Reset)

E-mail verification links and self-service password reset are delivered by e-mail through one SMTP relay configured for the whole instance. With `SMTP_HOST` unset, delivery is disabled and every realm's reset pages answer `404`.

| Variable | Default | Notes |
|---|---|---|
| `SMTP_HOST` | — | Enables delivery. Hosts resolving to private/loopback addresses are refused unless `SMTP_ALLOW_PRIVATE_HOST=true` (not allowed in production). |
| `SMTP_PORT` | `587` | |
| `SMTP_TLS` | `starttls` | `starttls` (required, not opportunistic), `tls` (implicit, usually port 465) or `none` (development only; refused in production). |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | — | `SMTP_PASSWORD_FILE` reads the password from a mounted secret. |
| `SMTP_FROM` | — | Required when `SMTP_HOST` is set, e.g. `Identra <no-reply@example.com>`. |

Messages are queued in the encrypted `notification_outbox` and delivered by an in-process worker every 5 seconds. Stop old workers before applying migration `00018` or reverting it. Each cycle handles up to 25 jobs. Workers claim one job at a time with a two-minute lease and a unique token, then send outside the transaction with a 30-second timeout. Only the current lease holder can record success or schedule a retry. Monitor worker errors and overdue jobs. SMTP provides no atomic acknowledgment with PostgreSQL, so a crash after acceptance and before persistence can cause a repeat delivery. Administrators then enable recovery per realm in the Admin Console (realm settings → *Recuperação de senha*), choosing the e-mail attribute. Reset links point at `PUBLIC_BASE_URL`, are single use and expire after 15 minutes.

### E-mail verification

Realms that sign users in with their e-mail attribute (realm settings → *E-mail e recuperação de senha*) require users to verify it before signing in, completing MFA, holding an active SSO session, or exchanging/refreshing OIDC tokens. A user with valid credentials but an unverified e-mail sees *Confirme seu e-mail* with a button to request a new link, and the sign-in page also links to `/realms/{slug}/resend-verification` (neutral anti-enumeration response with asynchronous delivery and global PostgreSQL rate limiting) so self-registered passwordless users whose initial link expired can request a fresh link safely. Realms without an e-mail attribute do not require verification.

Realms that sign in with another attribute, such as CPF, do not block an unverified e-mail ([ADR-0016](adr/0016-atributos-de-identidade-e-login-unico.md)). The account page marks it *Não verificado* and can send a new link. Password recovery still needs a verified address, and clients receive `email_verified: false`.

- **Self-registration** needs the e-mail attribute and SMTP. The form no longer asks for a password: Identra e-mails a link where the user chooses and confirms the password, which also verifies the e-mail. No session is opened before that.
- **Created by an administrator**: the *E-mail verificado* switch creates the user already verified. Otherwise Identra e-mails a link (choose a password, or only confirm when the administrator set one) and the user list offers *Reenviar e-mail de confirmação*. Without SMTP the user is created but, in realms that sign in with the e-mail, can sign in only after an administrator marks the e-mail verified.
- **Self-service e-mail change on `/account`** ([ADR-0015](adr/0015-autogerenciamento-conta-e-alteracao-email.md)): when the recovery e-mail attribute is `editable_by_user: true` (the default for new schemas and migrated on existing published schemas by migration `00022`) and SMTP is configured, users request an e-mail change through the dedicated **E-mail da conta** section (requiring current password plus active TOTP/recovery code when MFA is enabled). The current verified e-mail stays active until the user confirms the single-use `/verify-email-change` link sent to the new address (via `POST` with CSRF; `GET` is read-only). A security alert with a single-use `/cancel-email-change` veto link is sent simultaneously to the previous address. Confirming from the same reauthenticated session preserves only that session and revokes all other sessions/tokens + Back-Channel Logout; confirming from another browser revokes all sessions and requires fresh sign-in. Direct mutation of the recovery e-mail via `POST /account/profile` is refused; administrators and service accounts retain full ability to update attributes directly (automatically superseding stale pending requests).
- **Confirmation by the current address**: the realm setting `email_change_current_confirmation` (Admin Console, realm settings) is `without_mfa` by default. Accounts without MFA must then also confirm through the `/approve-email-change` link sent to the current address, in either order. A TOTP factor activated or replaced less than 7 days ago does not count. With `never`, the new address is enough and the current one only gets the alert. A user without MFA who lost the current address needs an administrator to change it.
- **What ends a pending change**: a password change or reset, ending every session and disabling the account cancel it. It is also refused once the realm makes the attribute non-editable or selects another e-mail attribute. The previous address is told when a change completes, and the verified address is told when a TOTP factor is activated or replaced.
- **Deploying migrations `00022` and `00023`**: replace every instance before sending traffic to the new version. An older instance completes a change with the new address alone. Rolling back `00023` cancels the requests still waiting for the current address. Rolling back `00022` does not restore `editable_by_user` on the e-mail attribute.
- **Sessions after a change**: when the realm signs in with another attribute, completing the change keeps every session and token. An address that was never verified neither confirms nor receives notices. Resending renews the 24 hours of the request.
- **Deploying migration `00024`** ([ADR-0016](adr/0016-atributos-de-identidade-e-login-unico.md)): it records in `realms.login_without_email` whether the published schema signs in without the e-mail. Replace every instance before sending traffic; an older one still blocks unverified e-mails everywhere and does not update the column on publication. Schemas with two attributes of type `email`, `phone`, `cpf` or `cnpj`, or with several login identifiers, keep working but must be fixed at the next publication. Repeated phone numbers, now always unique, also block it.
- **Custom claims**: `claim_mappings` never release attributes users can edit, except the realm's verified e-mail attribute. Each blocked mapping logs one `WARN` per client and attribute; make the attribute non-editable to release it.
- **Rate limit overrides for e-mail change and public verification resend**: `RATE_LIMIT_POLICY_AUTH_VERIFY_RESEND_PUBLIC_{IP,ID}_{RATE,BURST}`, `RATE_LIMIT_POLICY_AUTH_EMAIL_CHANGE_REQUEST_{USER,IP}_{RATE,BURST}`, and `RATE_LIMIT_POLICY_AUTH_EMAIL_CHANGE_RESEND_{USER,IP}_{RATE,BURST}` (backed by `rate_limit_buckets` in PostgreSQL).
- Links are single use, expire after 24 hours, carry explicit purpose separation (`identifier_verification`, `email_change`, `email_change_approve`, `email_change_cancel`, `password_reset`), and retire earlier links of the same purpose. Opening a link never consumes it (mail scanners prefetch URLs): confirmation and cancellation always take a form submission.
- Users that existed before migration `00009` are marked verified. The `email_verified` claim is released with `email` and reflects the confirmed address immediately in `/userinfo` and newly minted tokens; `sub` never changes.

## 7. Sessions, Logout and Token Revocation

- `GET|POST /realms/{slug}/logout` ends only the SSO session named by the `id_token_hint` `sid` and/or the browser cookie. Without `id_token_hint`, a `GET` redirects to `/realms/{slug}/logout/confirm` and the session ends only when that page's same-origin form, with its anti-forgery token, is posted; RPs should always send `id_token_hint`. It revokes that session's refresh and access tokens across all clients and sends Back-Channel Logout tokens.
- Ending every session of a user: the user's account page (*Encerrar todas as sessões*), `POST /api/v1/admin/realms/{id}/users/{user_id}/sessions/revoke`, or, for a service account with `identra:users:write`, `POST /realms/{slug}/api/v1/users/{user_id}/sessions/revoke` ([ADR-0017](adr/0017-operacoes-de-conta-na-api-de-gerenciamento.md)). Password change and reset do the same, and so does activating or changing a TOTP factor (on the account page the session that confirmed the code stays). On `/account`, first-time TOTP enrollment requires the current password, while changing or disabling an active TOTP factor requires the current password and a current code (or a recovery code). When a realm enables opt-in self-deletion (`self_deletion_enabled`), users can permanently delete their own account on `/account` after proving their current password and active MFA; deletion revokes sessions and tokens and dispatches Back-Channel Logout.
- Rate limiting uses a hybrid Token Bucket (`golang.org/x/time/rate` in 64-shard memory for high-throughput routes + PostgreSQL `LOGGED` GCRA table `rate_limit_buckets` for shared critical authentication, MFA, registration, password reset and verification limits, fail-closed `503` on store outage) with HMAC-SHA256 keyed bucket digests (derived from `MASTER_KEY`), IPv6 `/64` prefix aggregation, dynamic `Retry-After` headers on all `429` responses, and `RATE_LIMIT_*` environment overrides ([ADR-0014](adr/0014-rate-limiting-hibrido.md)):

  | Variable | Default | Notes |
  |---|---|---|
  | `RATE_LIMIT_ENABLED` | `true` | Must stay `true` in `ENV=production` (startup refuses `false`). |
  | `RATE_LIMIT_SHARED_STORE` | `postgres` | `postgres` (shared across instances via `rate_limit_buckets`) or `memory` (single-instance / dev). |
  | `RATE_LIMIT_MEMORY_MAX_BUCKETS` | `65536` | Upper bound across 64 shards; integer `>= 64`. Penalty-aware admission never evicts actively penalized buckets. |
  | `RATE_LIMIT_PG_TIMEOUT` | `250ms` | Per-check PostgreSQL timeout for global policies. |
  | `RATE_LIMIT_POLICY_<KEY>_RATE` / `_BURST` | Catalog defaults | Optional per-policy/dimension overrides (e.g. `RATE_LIMIT_POLICY_OIDC_TOKEN_CLIENT_RATE=20/s`, `_BURST=100`). |

  When `RATE_LIMIT_SHARED_STORE=postgres` cannot reach PostgreSQL or exceeds `RATE_LIMIT_PG_TIMEOUT`, global policies fail closed with `503 temporarily_unavailable` (logging `rate_limit_store_unavailable` and incrementing `identra_ratelimit_store_errors_total`) rather than silently bypassing brute-force and SMTP abuse protections; inspect database health and pool saturation before adjusting `RATE_LIMIT_PG_TIMEOUT`.
- The realm management API (`/realms/{slug}/api/v1`) enforces separate read (`GET`) and write (`POST`/`PATCH`/`DELETE`) policies with generous per-IP pre-auth caps and individualized per-`client_id` post-auth budgets (`429 rate_limited`, dynamic `Retry-After`).
- `/authorize`, `/token`, `/introspect`, `/revoke` and `/userinfo` each have independent Token Bucket policies combining pre-auth `(realm, ip_prefix)` caps with post-auth `(realm, client_id)` or `(realm, sub)` isolation (`429 temporarily_unavailable`, dynamic `Retry-After`). Keep `TRUSTED_PROXIES` accurate (required in `ENV=production` unless `ALLOW_UNPROXIED_PRODUCTION=true`), or every client behind the proxy shares one IP budget.
- A refresh grant drops scopes removed from the client's `allowed_scopes`; the narrowed scopes apply from the next refresh.
- JWT access tokens validated locally by resource servers remain valid until they expire (60–900 s, per client). Use introspection or `access_token_format: "opaque"` for immediate revocation.

### Integrating an external API

A resource server (an API that receives the user's access token) needs no secret to validate tokens. To call Identra itself, it needs registered key pairs, not a secret. See the [application integration guide](INTEGRACAO-OIDC.md), [ADR-0010](adr/0010-perfil-de-seguranca-de-clients.md), [ADR-0009](adr/0009-contas-de-servico-e-api-de-gerenciamento.md) and [api/management-openapi.yaml](../api/management-openapi.yaml).

1. **Validate user tokens locally.**
   - Read `jwks_uri` from the realm discovery document and cache the keys. Refetch them, rate-limited, on an unknown `kid`.
   - Accept only `alg ES256` and `typ at+jwt`.
   - Require `Authorization: DPoP <access_token>` plus a fresh DPoP proof; check `ath`, `cnf.jkt`, method, public target, time and replay.
   - Check:
     - `iss` exactly equal to the realm issuer;
     - `aud` containing the API's identifier;
     - `exp`/`nbf`, with a small skew;
     - `scope` and, optionally, `client_id`.
   - The client the users log in with must list the API's identifier in its *audiences*.
2. **Call Identra as the API itself.**
   - Register the API as a confidential client with a **service account** and only the permissions it needs (for example `identra:users:read`). It needs no redirect URI.
   - Register distinct P-256 public keys for `client_auth` and `http_signature`. Store the corresponding private keys outside the browser and outside the source tree. DPoP uses a third, ephemeral key.
   - Obtain a token with `grant_type=client_credentials` and `private_key_jwt`; cache it only until shortly before `expires_in`.
   - Call `{issuer}/api/v1/...` with `Authorization: DPoP`, a fresh proof and an RFC 9421 HTTP Message Signature. Signatures are required for reads and writes.
3. **Suggested `.env` for the API:**
   ```dotenv
   IDENTRA_ISSUER=https://id.example.com/realms/acme   # endpoints come from discovery
   IDENTRA_AUDIENCE=orders-api                         # expected in "aud" of user tokens
   IDENTRA_ALLOWED_CLIENT_IDS=orders-web               # optional: clients whose tokens are accepted
   IDENTRA_CLIENT_ID=orders-api                        # this API's service account
   IDENTRA_CLIENT_AUTH_KEY_FILE=/run/secrets/orders_auth.pem
   IDENTRA_CLIENT_AUTH_KID=orders-auth-2026
   IDENTRA_CLIENT_HTTP_SIGNATURE_KEY_FILE=/run/secrets/orders_http.pem
   IDENTRA_CLIENT_HTTP_SIGNATURE_KID=orders-http-2026
   ```
   - Add the matching public JWKs to the service-account client with their corresponding purposes.
   - Keep the `client_auth`, `http_signature` and DPoP keys distinct. Never put a private key in a browser bundle.
   - Realm administrators need explicit credential-management delegation; only global administrators can grant or revoke it. Service accounts cannot manage client credentials.

Disabling the client, turning its service account off or withdrawing a permission takes effect on the next call, even for tokens already issued. Writes appear in the audit log with `actor_type` `client`.

### Rotating an M2M client key

1. Generate a new P-256 key in the secret manager with a new `kid`; keep `client_auth`,
   `http_signature` and DPoP keys distinct.
2. Register its public JWK for the matching purpose. Deploy the private key and new `kid` to
   every API instance, then verify token issuance for `client_auth` or a signed management read
   for `http_signature`.
3. After all instances use the replacement, revoke the old public key. For a suspected
   compromise, revoke it immediately. A revoked `client_auth` key cannot issue new tokens, but
   already-issued access tokens remain usable until expiry unless the service account is disabled
   or its permission is withdrawn; both controls take effect on the next management call.
4. Review the audit events for registration and revocation. A global administrator can perform
   these operations in any realm; a realm administrator needs explicit credential delegation.
   Only a global administrator can grant or revoke that delegation. It is never assigned
   automatically, and service accounts cannot manage client credentials.

### Cross-origin calls (CORS)

Browser apps calling `/token`, `/userinfo`, `/revoke` or `/introspect` directly must list their origin (`https://app.example`, no path) in the client's *allowed origins*. Changes take effect within 30 seconds. Discovery and JWKS answer every origin. Credentials (cookies) are never allowed cross-origin.

### Data retention

A janitor runs at startup and every 15 minutes, deleting in batches of 1000 rows per transaction:

| Data | Removed after |
|---|---|
| Authorization requests and codes | 1 h past expiry |
| Access token records | 1 h past expiry or revocation |
| Refresh tokens | 7 days past expiry or revocation (rotated tokens are kept until they expire, for reuse detection) |
| Refresh token families | once no refresh or access token references them |
| SSO sessions (with their client sessions) | 7 days past expiry, idle expiry or revocation |
| Action tokens (reset, verification) | 1 day past expiry or use |
| Admin sessions | 1 day past expiry or revocation |
| Delivered or failed e-mail jobs | 7 days |
| Replay nonces (`replay_nonces`) | 5 min past expiry |
| DPoP nonces (`dpop_nonces`) | 5 min past expiry |
| Idempotent operations (`idempotent_operations`) | 24 h (1 day) past expiry |
| Rate-limit buckets (`rate_limit_buckets`) | 5 min past `expires_at` |

Migration `00013` creates the supporting indexes with plain `CREATE INDEX`, which locks those tables while it builds; on a large existing database, create them `CONCURRENTLY` beforehand with the same names.

## 8. Observability & Health Checks

- **Liveness**: `GET /healthz` returns `200 {"status":"ok"}`.
- **Readiness**: `GET /readyz` executes `pool.Ping()` with a 2s timeout and returns `503` if PostgreSQL is unreachable.
- **Structured Logs & Audit Context**: HTTP access logs (`http_request`) and audit event metadata record the trusted `client_ip` (derived via `TRUSTED_PROXIES`) alongside `request_id`. Rate-limit denials emit structured `rate_limit_exceeded` warnings (with `policy`, `dimension`, `store`, `realm_id`, `client_ip`, `retry_after_s`), and fail-closed store errors emit `rate_limit_store_unavailable` errors.
- **Prometheus Metrics**: Disabled unless `METRICS_ADDR` is configured (e.g., `METRICS_ADDR=127.0.0.1:9090`). Serves `/metrics` on that separate listener with bounded, PII-free labels (never exposing tenant slugs or user IDs):
  - HTTP metrics (`identra_http_requests_total`, `identra_http_request_duration_seconds_sum`, `identra_http_request_duration_seconds_count`) labeled by `method`, bounded `route` class, and `status` class (`2xx`, `429`, `4xx`, `5xx`).
  - Rate-limiting metrics:
    - `identra_ratelimit_decisions_total{policy,outcome,dimension,store}` (counter)
    - `identra_ratelimit_duration_seconds_sum{policy,store}` and `identra_ratelimit_duration_seconds_count{policy,store}` (counters)
    - `identra_ratelimit_active_buckets{store}` (gauge)
    - `identra_ratelimit_evictions_total{reason}` (counter: `expired`, `soft_pressure`, `hard_cap`)
    - `identra_ratelimit_store_errors_total{store,action}` (counter)

## 9. Backup & Recovery

- Back up the PostgreSQL volume (`pgdata`) with `pg_dump` or physical WAL snapshots (`pg_basebackup`).
- Store `MASTER_KEY` in an external KMS/vault separately from database backups; database dumps alone cannot decrypt `signing_keys`, TOTP secrets, or encrypted `notification_outbox` payloads without the matching `MASTER_KEY`.

## 10. Reverse Proxy, Backend TLS, Capacity and Clocks

Identra is designed to run behind a reverse proxy, with one or more instances sharing PostgreSQL. DPoP proofs and HTTP Message Signatures bind requests to the **public** target, so the proxy is part of the security contract (ADR-0011). Identra depends on no specific proxy. `deploy/caddy/` is the configuration tested end to end.

### Proxy contract

The proxy must:

1. **Terminate client TLS** for `PUBLIC_BASE_URL` and `ADMIN_BASE_URL`, both `https`, on distinct hosts.
2. **Preserve the request as sent**:
   - method;
   - path, byte for byte (escapes, no normalization, no prefix stripping or rewriting);
   - raw query, with repeated and empty parameters kept;
   - body bytes, with no request decompression or re-encoding;
   - `Authorization`, `DPoP`, `Signature`, `Signature-Input`, `Content-Type`, `Content-Digest` and `Idempotency-Key`.

   The proxy may rewrite `Host` for the upstream only if it sends the public authority in `X-Forwarded-Host`.
3. **Own the forwarding headers.**
   - Set `X-Forwarded-Host` and `X-Forwarded-Proto` itself, as single values, discarding whatever the client sent. Identra refuses multiple or comma-chained values for these two, and any forwarding header from an untrusted peer.
   - `X-Forwarded-For` may be a chain: Identra reads it from the right, skipping `TRUSTED_PROXIES`.
4. **Never retry after the round trip.** A copy of a request that reached a backend is refused as a replay, and the first attempt may already have taken effect. Retry only connection failures (dial errors), within a short budget.
5. **Protect the hop to the backends:**
   - verified TLS to Identra's native listener (below) or an equivalent private, authenticated network;
   - backends never reachable except through the proxy.
6. **Health-check** `GET /healthz` (liveness) or `GET /readyz` (database).

Set `TRUSTED_PROXIES` to exactly the proxy addresses (CIDRs). It is required by the binary itself in `ENV=production` (unless `ALLOW_UNPROXIED_PRODUCTION=true` is explicitly set for direct deployments) as well as in `compose.prod.yml`. Identra honours `X-Forwarded-*` only from those peers, for the verified public target, for the admin/public host split, for `client_ip` access/audit logging, and for rate limiting by client IP.

Identra answers `400` to ambiguous targets instead of normalizing them:

- separators encoded as `%2F` or `%5C`;
- encoded dots (`%2e`);
- backslashes;
- empty, `.` or `..` segments, such as `//` or `/./`.

### Native TLS on the backend listener

```dotenv
TLS_CERT_FILE=/run/secrets/identra_tls_cert   # PEM, leaf first (chain optional)
TLS_KEY_FILE=/run/secrets/identra_tls_key     # PEM private key
```

- **Pairing.** Set both or neither.
- **Start-up checks.** The certificate must be readable, match the key and be unexpired. Identra refuses to start otherwise.
- **Protocol.** TLS 1.2 is the minimum. HTTP/2 is negotiated by ALPN.
- **Certificate names.** The certificate must name the host the proxy dials, for example `identra-1`. The proxy verifies it against the CA that issued it: never disable verification.
- **Healthcheck.** With TLS on, `identra healthcheck` (the container healthcheck) uses HTTPS. It trusts only the configured certificate and connects by its first DNS name.
- **Rotation.** Replace the files and restart the instances one at a time.
- **Without TLS.** In production, Identra logs a warning. Use this only where the private network itself is authenticated.

### Tested example: Caddy (`deploy/caddy/`)

`make topology-up` starts:

- `caddy:2.11.4`, pinned by digest, with its local CA for `sso.identra.test` and `admin.identra.test`;
- two Identra instances with HTTPS backends (`gen-backend-certs.sh`) on an internal network;
- PostgreSQL 19 on another internal network.

Only Caddy publishes a port. The relevant Caddyfile settings:

| Setting | Why |
|---|---|
| `max_header_size 16KiB` and `timeouts` (`read_header 5s`, `read_body 30s`, `write 30s`, `idle 60s`) | Caps header size and slowloris/idle connections at the edge before requests reach Identra. |
| `tls_trust_pool file /etc/caddy/certs/backend-ca.pem` | Verifies the backend certificate against the backend CA. SNI and the verified name default to the upstream host. |
| Automatic `Host` rewrite (Caddy ≥ 2.11 with HTTPS upstreams) and the `X-Forwarded-*` Caddy sets itself | Identra reads the public authority from `X-Forwarded-Host`. Caddy ignores client-supplied forwarding headers unless `trusted_proxies` is set; leave it unset at the edge. If another LB or CDN sits in front of Caddy in production, set **both** `trusted_proxies` (exact CIDRs) and `trusted_proxies_strict` (right-to-left parsing). |
| ``lb_retry_match expression `false` `` | No retry after the round trip, even for `GET`. |
| `lb_try_duration 10s`, `dial_timeout 2s`, `fail_duration 30s` | Connection failures move to another instance quickly. |
| `health_uri /healthz` | Active upstream health checks (direct to backends; `/healthz`, `/readyz`, and `/metrics` return `404` externally via `@internal_probes`). |

`make topology-test` runs `tests/topology` through Caddy with only the exported Caddy root trusted. It covers:

- TLS refused without that root, and external `/healthz`, `/readyz`, `/metrics` returning `404`;
- host split;
- `client_credentials` with the DPoP nonce;
- signed reads and idempotent writes;
- replay across both instances refused;
- forged forwarding headers ignored;
- ambiguous paths refused;
- concurrency;
- `rate_limiting_through_caddy_and_two_instances` (cross-instance PostgreSQL brute-force enforcement, NAT/CGNAT user individualization, realm isolation, concurrent login burst, client isolation and Token Bucket refill on `/token`);
- failover, with `TOPOLOGY_FAILOVER=1`.

`make topology-browser` drives Chromium with an NSS database trusting only that root. It covers:

- login and consent;
- authorization code with DPoP and the nonce;
- API calls;
- automatic refresh, with `WAIT_REFRESH=1`;
- logout.

The topology does not prove anything about your corporate CA, managed load balancers, network isolation, clock synchronization or PostgreSQL high availability.

### Single VPS behind a shared Caddy (`compose.vps.yml`)

[compose.vps.yml](../compose.vps.yml) extends `compose.prod.yml` for one server whose Caddy is shared with portal-nfse-api: it builds the image locally, publishes no port, joins the `nfse-edge` network and reads the SMTP and first administrator passwords from secrets. `scripts/prod-secrets.sh` creates `.env` and `./secrets`, keeping existing files. The step-by-step guide is `docs/deploy.md` in portal-nfse-api. The proxy-to-Identra hop is plain HTTP on that Docker network, so Identra logs the missing-TLS warning.

### Other proxies: nginx

These points come from the nginx documentation; this configuration was not tested here.

- **Path.** Use `proxy_pass https://upstream_group;` without a URI part, so the request URI passes unchanged. A URI part, or rewrites, alter `@path`.
- **Forwarding headers.**
  - The default `proxy_set_header Host $proxy_host` sends the upstream name, so also set `proxy_set_header X-Forwarded-Host $host` (with the port if it is not the default) and `proxy_set_header X-Forwarded-Proto https`.
  - For `X-Forwarded-For`, either `$remote_addr` or `$proxy_add_x_forwarded_for` works. Identra reads it from the right, skipping addresses in `TRUSTED_PROXIES`, so a value the client prepended is never taken as its address.
- **Retries.** The default `proxy_next_upstream error timeout` also resends a `GET` after it was passed to a backend; only `POST` and `PATCH` are spared, unless `non_idempotent` is set. The resent signed `GET` or UserInfo call would be refused as a replay. Prefer `proxy_next_upstream off` and rely on health checks, or accept that such a retry fails with `401`.
- **Backend TLS.**
  - `proxy_ssl_verify` is **off** by default: set `proxy_ssl_verify on` and `proxy_ssl_trusted_certificate` to the backend CA.
  - Set `proxy_ssl_server_name on` for SNI.
  - Verification uses `proxy_ssl_name`, by default the `proxy_pass` host, which is the upstream group name. Backends in one group therefore need certificates carrying that common name, or a `proxy_ssl_name` they all share.

### Connection pool and request deadline

- **Pool size.** Each instance opens up to `pool_max_conns` connections. Set it in `DATABASE_URL` (`...?pool_max_conns=24`); the pgx default is `max(4, CPUs)`. Size it for the concurrency each instance should serve in parallel, and keep `max_connections` in PostgreSQL above the sum over all instances plus the migrator and maintenance.
- **One connection per request.** Security-critical paths (client assertion and HTTP signature acceptance, idempotent creations) use a single pooled connection per request. Concurrency above the pool size queues instead of deadlocking.
- **Deadline.** Every request runs under a 20 s deadline, including the wait for a pooled connection. Past it, the request fails with `503` (fail-closed) instead of waiting indefinitely.
- **Capacity & load measurement.** `IDENTRA_CAPACITY=1 go test -run TestPostgreSQL19Capacity ./tests/integration/` measures throughput, latency and pool waits for pool sizes and worker counts you choose. See `docs/audits/relatorio-correcoes-auditoria.md` for the reference numbers. For end-to-end load and rate-limiting validation against the Caddy + two-instance topology, run the Grafana k6 script `tests/load/ratelimit.js` (public discovery steady load, `/token` ramp with `429` + dynamic `Retry-After`, cross-instance global brute-force enforcement, and NAT distinct-user logins).

### Clocks

Client assertions, DPoP proofs and HTTP signatures tolerate 5 s of clock skew and live at most 60 s. Keep clients, proxies, Identra instances and PostgreSQL synchronized (NTP or chrony), and alert on skew above 1 s. A client whose clock runs ahead or behind by more than 5 s is refused with `invalid_client`, `invalid_dpop_proof` or `401`.
