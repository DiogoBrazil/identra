# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` (`development`) | Yes |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Report security issues privately to the maintainers with:
1. A description of the vulnerability and affected component/endpoint.
2. Step-by-step reproduction instructions or proof-of-concept request traces.
3. Any suggested remediation or impact assessment.

We aim to acknowledge reports within 48 hours and provide an initial remediation plan within 7 days.

## Built-In Security Guarantees

- **Fail-Closed Multi-Tenant Isolation**: All realm-scoped PostgreSQL tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`. The runtime database role (`identra_app`) has `NOBYPASSRLS` and must execute within scoped `WithinRealmTx` transactions.
- **Separated Administrative Domain**: Administrators and admin sessions live in dedicated tables completely separate from realm end users (`users`), with strict cookie scoping (`Path=/api/v1/admin`, `HttpOnly`, `SameSite=Strict`), `Sec-Fetch-Site` checks, and one-time CSRF tokens (`X-CSRF-Token`).
- **Envelope Encryption & Keyed Hashing at Rest**: Realm ES256 private signing keys, TOTP secrets, and encrypted outbox notifications are protected with AES-256-GCM envelope encryption using purpose-bound HKDF subkeys derived from `MASTER_KEY` and authenticated via Associated Data (AAD). Purpose-bound HKDF/HMAC-SHA256 subkeys derived from `MASTER_KEY` also protect sensitive unique/login attribute indexes (`user_unique_attributes`) and `rate_limit_buckets` keys so PII and client IPs are never stored in plaintext.
- **Cryptographic & Protocol Defaults**:
  - Argon2id password hashing + constant-time dummy verification to prevent timing enumeration.
  - Mandatory PKCE `S256`, exact `redirect_uri` matching, and an `HttpOnly` login-binding cookie (`identra_login_binding`, with only its SHA-256 stored on `auth_requests`, migration `00020`) on OAuth 2.0 / OIDC authorization flows to prevent authorization-code injection / login CSRF.
  - Refresh Token Rotation with atomic locking and family revocation upon token reuse; refresh tokens never outlive their SSO session.
  - Logout, password change/reset, "end all sessions", opt-in per-realm account self-deletion (`self_deletion_enabled`, requiring current password + active MFA), and activating or changing a TOTP factor revoke sessions, refresh tokens and issued access tokens in one transaction (activation keeps only the session that confirmed the code; logout and self-deletion also dispatch Back-Channel Logout). JWT access tokens validated locally remain valid until expiry (≤ 15 min); use introspection or opaque access tokens where immediate revocation matters.
  - Sensitive schema attributes are never released as token claims; custom client `ClaimMappings` also reject user-editable attributes (`editable_by_user: true`), except the realm's e-mail attribute while verified, so end users cannot self-assign custom authorization claims, while standard OIDC profile/e-mail claims remain validated against the published schema and expanded protocol/system reserved names.
  - Self-service e-mail changes on `/account` (ADR-0015) require step-up re-authentication (current password + active MFA), stage the proposed address in `email_change_requests` without disrupting the verified current e-mail, send both a single-use confirmation link to the new address and a security alert with a single-use cancellation/veto link to the old address (both `GET`-safe against mail scanners, `POST`-only with CSRF), require confirmation by the current address too for accounts without MFA, or whose factor is less than 7 days old (`email_change_current_confirmation`, on by default), are cancelled by a password change or reset, by ending every session and by disabling the account, notify the previous address on completion, enforce transactional uniqueness under concurrency via `user_unique_attributes`, and revoke all other sessions/tokens (+ Back-Channel Logout) while preserving only the reauthenticated requesting session (or revoking all sessions if confirmed elsewhere). Realms that sign in with the e-mail block unverified accounts across login, MFA completion, session validation, and OIDC token/userinfo/introspection checks. Realms that sign in with another attribute do not: those users authenticate with `email_verified: false`, and completing an e-mail change keeps their sessions (ADR-0016).
  - A realm has one attribute at most of each of e-mail, phone, CPF and CNPJ, unique within the realm, and a single login identifier (ADR-0016). The verified state belongs to one address and never moves to another attribute.
  - Password reset links are only sent to verified recovery e-mail addresses; responses do not reveal whether an account exists, neither by content nor by timing (the account work runs after the response); reset tokens are single use, expire in 15 minutes, are refused once the recovery address no longer is the one they were mailed to, and are retired by a password change.
  - JWT access tokens follow RFC 9068 (`typ: at+jwt`, `scope`); ID tokens are addressed to their client only, so a resource server checking `aud` refuses them. Introspection answers only the issuing client or a confidential client in the token's audience.
  - Rate limiting uses a hybrid Token Bucket / GCRA design (`golang.org/x/time/rate` in 64-shard memory + PostgreSQL `rate_limit_buckets` shared across instances for critical auth/MFA/SMTP flows, fail-closed `503` on DB error, keyed HMAC-SHA256 bucket digests, IPv6 `/64` prefixing, dynamic `Retry-After` on all `429` responses). Sign-in failures separate `(ip_prefix, identifier)`, distributed `identifier`, and canonical `user_id` (defeating multi-identifier rotation without locking out victims from clean IPs; valid sign-ins refund failure tokens). User and administrator TOTP/recovery verification enforce 5 attempts (+1/60 s) per account plus a complementary IP cap; re-proving the current password is limited per user, session, and IP. `/authorize`, `/token`, `/introspect`, `/revoke`, `/userinfo`, `/api/v1/admin/*`, and the realm management API (read/write split) enforce independent per-endpoint policies individualized by `client_id`, `sub`, or `admin_id`.
  - Step-up re-authentication on `/account` protects sensitive account changes: first-time TOTP enrollment requires the current password; changing or disabling an active TOTP factor requires the current password and a current code of the active factor (or, for realm users, a recovery code; a new factor stays pending while the active one keeps working); changing a login identifier or recovery e-mail also requires the current password plus an active TOTP or recovery code when MFA is enabled.
  - Administrator sessions opened before TOTP was enabled stop working; realm user sessions without the factor are revoked when it is activated. The sign-in MFA challenge is bound to the password credential, so a password change or reset voids it, and a first-enrollment challenge is refused once a factor is active.
  - Logout without `id_token_hint` requires a same-origin confirmation carrying the page's anti-forgery token, so a cross-site link or form cannot end the SSO session; `/logout/confirm` reflects `post_logout_redirect_uri` into CSP `form-action` only when that URI is registered for the client. Administrator sign-in accepts only same-site `application/json` requests (login CSRF).
  - No client secrets, `client_secret_basic` or Bearer tokens (ADR-0010):
    - Confidential clients authenticate with `private_key_jwt` (P-256 keys registered per purpose, `typ client-authentication+jwt`, `aud` = realm issuer, single-use `jti`).
    - Every access token is DPoP-bound (`cnf.jkt`, `token_type=DPoP`), with a server nonce challenge on `/token`.
    - Management calls also carry an RFC 9421 HTTP Message Signature covering target, query, authorization, proof and body digest.
    - Each verifier has its own replay namespace. Acceptance is fail-closed: any persistence error refuses the request.
    - Key lookup, signature verification and replay consumption run in one transaction on one pooled connection, so concurrency above the pool size cannot deadlock. Every request has a 20 s deadline.
  - Service accounts (`client_credentials`, ADR-0009) exist only on confidential clients with JWT access tokens and receive DPoP tokens addressed only to their realm's management API (`aud = {issuer}/api/v1`). Creations require an `Idempotency-Key` covered by the signature. Every management call re-checks the client is active, still a service account and still granted the permission, so withdrawing access is immediate. A service account acts only on its own realm, cannot create or change service accounts nor change itself, and sees sensitive attributes masked; the `identra:` scope prefix is reserved so user tokens never carry management permissions.
  - Only global administrators change a realm's status. A refresh grant never carries a scope withdrawn from the client's `allowed_scopes`.
  - CORS on protocol endpoints admits only the `allowed_origins` of the realm's active clients and never credentials; discovery and JWKS stay public.
  - Anti-SSRF outbound HTTP dialer & host validator blocking loopback, RFC 1918/ULA private ranges, CGNAT, link-local/cloud metadata (`169.254.169.254`), multicast, reserved and benchmarking ranges, NAT64 prefixes, zoned IPv6 addresses, and redirects on Back-Channel Logout and SMTP delivery. Logout tokens carry `typ: logout+jwt` and expire after 2 minutes.
  - Strict HTTP security headers on embedded SSR and SPA UIs and APIs: CSP (`default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`) with zero inline scripts/styles, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store` on JSON and problem responses. Access logs and audit metadata record the trusted `client_ip` resolved via `TRUSTED_PROXIES`.

## Production Hardening Checklist

1. Set `ENV=production`, `PUBLIC_BASE_URL=https://...`, `ADMIN_BASE_URL=https://...`, `COOKIE_SECURE=true`, and `RATE_LIMIT_ENABLED=true`. The Docker image defaults to `ENV=production`; the bare binary defaults to `development` (insecure cookies, production checks skipped), so always set `ENV` explicitly outside the image. Startup in `ENV=production` refuses `RATE_LIMIT_ENABLED=false` as well as the published development `MASTER_KEY` and `ADMIN_PASSWORD` from `.env.example` / `compose.yml`.
2. Mount `MASTER_KEY_FILE`, `DATABASE_URL_FILE`, `MIGRATOR_DATABASE_URL_FILE`, `ADMIN_PASSWORD_FILE` (if bootstrapping at startup) and `SMTP_PASSWORD_FILE` via secrets files rather than plain environment variables. Production refuses `SMTP_TLS=none` and `SMTP_ALLOW_PRIVATE_HOST`.
3. Ensure `identra_app` and `identra_migrator` use distinct database credentials and `identra_app` never receives superuser or `BYPASSRLS`.
4. Bind `METRICS_ADDR` (if enabled) strictly to an internal interface or loopback address (`127.0.0.1:9090`) behind your monitoring network, never publicly. Also block `/healthz`, `/readyz`, and `/metrics` from external clients at the reverse proxy (as `deploy/caddy/Caddyfile` does with `404`), while keeping internal upstream health checks pointing directly to the backends.
5. Grant service accounts only the permissions they need (prefer `*:read`). Keep their private keys (`client_auth`, `http_signature`) in files or a vault, distinct from each other and from DPoP keys. Rotate them by registering the new public key before revoking the old one; disable the client to cut access at once.
6. Put Identra behind a reverse proxy that follows the contract in `docs/OPERATIONS.md` §10 and ADR-0011:
   - it preserves method, path, escapes, query, body and signed headers;
   - it sets `X-Forwarded-Host`/`-Proto`/`-For` itself, ignoring client values;
   - it never retries a request after it reached a backend;
   - it blocks external access to `/healthz`, `/readyz`, and `/metrics`.

   Set `TRUSTED_PROXIES` to exactly the proxy addresses: the binary requires it in `ENV=production` (unless `ALLOW_UNPROXIED_PRODUCTION=true` is set explicitly for direct deployments), protecting rate limiting, `client_ip` audit/access logging, host routing, and the verified public target.
7. Protect the proxy → Identra hop. Enable native TLS (`TLS_CERT_FILE`/`TLS_KEY_FILE`) and have the proxy verify the backend certificate, or use an equivalent private, authenticated network. Never expose the backends directly.
8. Keep clocks synchronized (NTP; skew under 5 s between clients, proxies and instances): assertions, DPoP proofs and signatures allow 5 s of skew.
9. Size the pool with `pool_max_conns` in `DATABASE_URL` (default `max(4, CPUs)`) for the expected concurrency per instance. The PostgreSQL `max_connections` limit must cover all instances.
