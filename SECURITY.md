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
- **Envelope Encryption at Rest**: Realm ES256 private signing keys, TOTP secrets, and encrypted outbox notifications are protected with AES-256-GCM envelope encryption using purpose-bound HKDF subkeys derived from `MASTER_KEY` and authenticated via Associated Data (AAD).
- **Cryptographic & Protocol Defaults**:
  - Argon2id password hashing + constant-time dummy verification to prevent timing enumeration.
  - Mandatory PKCE `S256` and exact `redirect_uri` matching on OAuth 2.0 / OIDC authorization flows.
  - Refresh Token Rotation with atomic locking and family revocation upon token reuse; refresh tokens never outlive their SSO session.
  - Logout, password change/reset, "end all sessions" and activating or changing a TOTP factor revoke sessions, refresh tokens and issued access tokens in one transaction (activation keeps only the session that confirmed the code). JWT access tokens validated locally remain valid until expiry (≤ 15 min); use introspection or opaque access tokens where immediate revocation matters.
  - Sensitive schema attributes are never released as token claims; claim mappings are validated against the published schema and protocol-reserved claim names.
  - Password reset responses do not reveal whether an account exists, neither by content nor by timing (the account work runs after the response); reset tokens are single use, expire in 15 minutes, are refused once the recovery address no longer is the one they were mailed to, and are retired by a password change.
  - JWT access tokens follow RFC 9068 (`typ: at+jwt`, `scope`); ID tokens are addressed to their client only, so a resource server checking `aud` refuses them. Introspection answers only the issuing client or a confidential client in the token's audience.
  - Sign-in attempts are rate limited per IP and per normalized identifier (CPF and phone formatting variants share one budget), administrator sign-in included; TOTP and recovery codes allow 5 attempts per 5 minutes per account and replayed TOTP codes are refused for users and administrators. Re-proving the current password (password change, MFA management) has its own per-user budget. `/token`, `/introspect` and the realm management API are limited per client IP.
  - Changing or disabling a TOTP factor requires the current password and a current code of the active factor (or, for realm users, a recovery code); a new factor stays pending while the active one keeps working.
  - Administrator sessions opened before TOTP was enabled stop working; realm user sessions without the factor are revoked when it is activated. The sign-in MFA challenge is bound to the password credential, so a password change or reset voids it, and a first-enrollment challenge is refused once a factor is active.
  - Logout without `id_token_hint` requires a same-origin confirmation carrying the page's anti-forgery token, so a cross-site link or form cannot end the SSO session. Administrator sign-in accepts only same-site `application/json` requests (login CSRF).
  - Service accounts (`client_credentials`, ADR-0009) exist only on confidential clients with JWT access tokens, authenticate with `client_secret_basic`, and receive tokens addressed only to their realm's management API (`aud = {issuer}/api/v1`). Every management call re-checks the client is active, still a service account and still granted the permission, so withdrawing access is immediate. A service account acts only on its own realm, cannot create or change service accounts nor change itself, and sees sensitive attributes masked; the `identra:` scope prefix is reserved so user tokens never carry management permissions.
  - Only global administrators change a realm's status. A refresh grant never carries a scope withdrawn from the client's `allowed_scopes`.
  - CORS on protocol endpoints admits only the `allowed_origins` of the realm's active clients and never credentials; discovery and JWKS stay public.
  - Anti-SSRF outbound HTTP dialer & host validator blocking loopback, RFC 1918/ULA private ranges, CGNAT, link-local/cloud metadata (`169.254.169.254`), multicast, reserved and benchmarking ranges, NAT64 prefixes, zoned IPv6 addresses, and redirects on Back-Channel Logout and SMTP delivery. Logout tokens carry `typ: logout+jwt` and expire after 2 minutes.
  - Strict CSP (`default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`) with zero inline scripts/styles on embedded SSR and SPA UIs.

## Production Hardening Checklist

1. Set `ENV=production`, `PUBLIC_BASE_URL=https://...`, and `COOKIE_SECURE=true`. The Docker image defaults to `ENV=production`; the bare binary defaults to `development` (insecure cookies, production checks skipped), so always set `ENV` explicitly outside the image.
2. Mount `MASTER_KEY_FILE`, `DATABASE_URL_FILE`, `MIGRATOR_DATABASE_URL_FILE` and `SMTP_PASSWORD_FILE` via secrets files rather than plain environment variables. Production refuses `SMTP_TLS=none` and `SMTP_ALLOW_PRIVATE_HOST`.
3. Ensure `identra_app` and `identra_migrator` use distinct database credentials and `identra_app` never receives superuser or `BYPASSRLS`.
4. Bind `METRICS_ADDR` (if enabled) strictly to an internal interface or loopback address (`127.0.0.1:9090`) behind your monitoring network, never publicly.
5. Grant service accounts only the permissions they need (prefer `*:read`), keep their secrets in files or a vault, and rotate them with a grace period; disable the client to cut access at once.
6. Configure `TRUSTED_PROXIES` accurately to match your reverse proxy CIDRs so client IP rate limiting cannot be spoofed.
