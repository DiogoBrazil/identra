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
| `identra_master_key.txt` | An independently generated Master Key. |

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

When `ADMIN_EMAIL` and `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_FILE`, which takes precedence) are set, `identra serve` creates the initial global administrator on startup if none exists yet. Once any global administrator exists the variables are ignored, so they can stay configured. Startup fails if only one of them is set, the password file cannot be read, the e-mail is invalid or the password has fewer than 15 characters. In production, prefer a Docker Secret (see the commented `identra_admin_password` secret in `compose.prod.yml`) and remove the variables after the first start.

### Manual (CLI)

Alternatively, once migrations have succeeded on a fresh database, create the initial global administrator from a password file or `IDENTRA_BOOTSTRAP_PASSWORD`:

```bash
identra bootstrap-admin --email security-admin@example.com --password-file /run/secrets/bootstrap_pw
```

The command refuses to run once any global administrator already exists.

### Administrator MFA

Each administrator enables TOTP in the console under *Segurança da conta* (current password, then a code from the new authenticator); the same screen changes the device or disables TOTP (password and a current code of the active factor). Confirming a new factor keeps the current console session and signs out every other session of that administrator; a session opened before TOTP was enabled no longer works. Sign-in then asks for the code, and a code is accepted once. `POST /api/v1/admin/auth/login` accepts only `Content-Type: application/json` (other content types answer `415`), so scripts must send that header. Sign-in attempts are limited to 20 per 5 minutes per client IP and 10 per 5 minutes per e-mail (each MFA sign-in spends two: password step and code step); the API answers `429 rate_limited`.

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
2. Stop or quiesce write traffic if doing an offline cutover, take a PostgreSQL snapshot, and run:
   ```bash
   DATABASE_URL_FILE=/run/secrets/identra_app_dsn \
   identra rotate-master-key \
     --old-key-file /run/secrets/current_master_key \
     --new-key-file /run/secrets/new_master_key
   ```
3. Atomically re-encrypts `signing_keys`, `user_credentials` (`type='totp'`), and `administrators.totp_secret_enc` inside a transaction.
4. Update `MASTER_KEY_FILE` to point to the new key and restart `identra serve`.

## 6. Outbound E-mail (Verification and Password Reset)

E-mail verification links and self-service password reset are delivered by e-mail through one SMTP relay configured for the whole instance. With `SMTP_HOST` unset, delivery is disabled and every realm's reset pages answer `404`.

| Variable | Default | Notes |
|---|---|---|
| `SMTP_HOST` | — | Enables delivery. Hosts resolving to private/loopback addresses are refused unless `SMTP_ALLOW_PRIVATE_HOST=true` (not allowed in production). |
| `SMTP_PORT` | `587` | |
| `SMTP_TLS` | `starttls` | `starttls` (required, not opportunistic), `tls` (implicit, usually port 465) or `none` (development only; refused in production). |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | — | `SMTP_PASSWORD_FILE` reads the password from a mounted secret. |
| `SMTP_FROM` | — | Required when `SMTP_HOST` is set, e.g. `Identra <no-reply@example.com>`. |

Messages are queued in the encrypted `notification_outbox` and delivered by an in-process worker every 5 seconds. Each job is leased for 2 minutes (several replicas can run safely) and retried with backoff. Administrators then enable recovery per realm in the Admin Console (realm settings → *Recuperação de senha*), choosing the e-mail attribute. Reset links point at `PUBLIC_BASE_URL`, are single use and expire after 15 minutes.

### E-mail verification

Every realm with an e-mail attribute (realm settings → *E-mail e recuperação de senha*) requires users to verify it before signing in. A user with valid credentials but an unverified e-mail sees *Confirme seu e-mail* with a button to request a new link; the message is shown only after the password is proven, so it does not reveal which accounts exist. Realms without an e-mail attribute do not require verification.

- **Self-registration** needs the e-mail attribute and SMTP. The form no longer asks for a password: Identra e-mails a link where the user chooses and confirms the password, which also verifies the e-mail. No session is opened before that.
- **Created by an administrator**: the *E-mail verificado* switch creates the user already verified. Otherwise Identra e-mails a link (choose a password, or only confirm when the administrator set one) and the user list offers *Reenviar e-mail de confirmação*. Without SMTP the user is created but can sign in only after an administrator marks the e-mail verified.
- **Changing the address** (administrator or account page) clears the verification and sends a link to the new address. A password reset link mailed to the previous address is refused; a link mailed to the current address also verifies it. Changing the password on the account page retires pending reset links.
- Links are single use, expire after 24 hours, are bound to the address they were sent to and retire any earlier link. Opening a link never consumes it (mail scanners prefetch URLs): confirmation always takes a form submission.
- Users that existed before migration `00009` are marked verified. The `email_verified` claim is released with `email`.

## 7. Sessions, Logout and Token Revocation

- `GET|POST /realms/{slug}/logout` ends only the SSO session named by the `id_token_hint` `sid` and/or the browser cookie. Without `id_token_hint`, a `GET` redirects to `/realms/{slug}/logout/confirm` and the session ends only when that page's same-origin form, with its anti-forgery token, is posted; RPs should always send `id_token_hint`. It revokes that session's refresh and access tokens across all clients and sends Back-Channel Logout tokens.
- Ending every session of a user: the user's account page (*Encerrar todas as sessões*) or `POST /api/v1/admin/realms/{id}/users/{user_id}/sessions/revoke`. Password change and reset do the same, and so does activating or changing a TOTP factor (on the account page the session that confirmed the code stays). Changing or disabling the factor on the account page asks for the password and a current code (or a recovery code).
- The realm management API (`/realms/{slug}/api/v1`) allows 1200 requests per minute per client IP and 600 per realm and IP (`429`).
- `/token` and `/introspect` allow 600 requests per minute per client IP and 300 per minute per realm and IP (`429 temporarily_unavailable`, `Retry-After: 60`). Keep `TRUSTED_PROXIES` accurate, or every client behind the proxy shares one budget.
- A refresh grant drops scopes removed from the client's `allowed_scopes`; the narrowed scopes apply from the next refresh.
- JWT access tokens validated locally by resource servers remain valid until they expire (60–900 s, per client). Use introspection or `access_token_format: "opaque"` for immediate revocation.

### Integrating an external API

A resource server (an API that receives the user's access token) needs no secret to validate tokens. It needs one only to call Identra itself. See [ADR-0009](adr/0009-contas-de-servico-e-api-de-gerenciamento.md) and [api/management-openapi.yaml](../api/management-openapi.yaml).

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

Migration `00013` creates the supporting indexes with plain `CREATE INDEX`, which locks those tables while it builds; on a large existing database, create them `CONCURRENTLY` beforehand with the same names.

## 8. Observability & Health Checks

- **Liveness**: `GET /healthz` returns `200 {"status":"ok"}`.
- **Readiness**: `GET /readyz` executes `pool.Ping()` with a 2s timeout and returns `503` if PostgreSQL is unreachable.
- **Prometheus Metrics**: Disabled unless `METRICS_ADDR` is configured (e.g., `METRICS_ADDR=127.0.0.1:9090`). Serves `/metrics` on that separate listener with low-cardinality labels (`method`, bounded `route` class, `status` class `2xx`/`4xx`/`5xx`)—never exposing tenant slugs or user IDs.

## 9. Backup & Recovery

- Back up the PostgreSQL volume (`pgdata`) with `pg_dump` or physical WAL snapshots (`pg_basebackup`).
- Store `MASTER_KEY` in an external KMS/vault separately from database backups; database dumps alone cannot decrypt `signing_keys`, TOTP secrets, or encrypted `notification_outbox` payloads without the matching `MASTER_KEY`.
