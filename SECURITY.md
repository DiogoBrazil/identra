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
  - Logout, password change/reset and "end all sessions" revoke sessions, refresh tokens and issued access tokens in one transaction. JWT access tokens validated locally remain valid until expiry (≤ 15 min); use introspection or opaque access tokens where immediate revocation matters.
  - Sensitive schema attributes are never released as token claims; claim mappings are validated against the published schema and protocol-reserved claim names.
  - Password reset responses do not reveal whether an account exists; reset tokens are single use and expire in 15 minutes.
  - Anti-SSRF outbound HTTP dialer & host validator blocking loopback, RFC 1918/ULA private ranges, link-local/cloud metadata (`169.254.169.254`), multicast, and redirects on Back-Channel Logout and SMTP delivery.
  - Strict CSP (`default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`) with zero inline scripts/styles on embedded SSR and SPA UIs.

## Production Hardening Checklist

1. Set `ENV=production`, `PUBLIC_BASE_URL=https://...`, and `COOKIE_SECURE=true`.
2. Mount `MASTER_KEY_FILE`, `DATABASE_URL_FILE`, `MIGRATOR_DATABASE_URL_FILE` and `SMTP_PASSWORD_FILE` via secrets files rather than plain environment variables. Production refuses `SMTP_TLS=none` and `SMTP_ALLOW_PRIVATE_HOST`.
3. Ensure `identra_app` and `identra_migrator` use distinct database credentials and `identra_app` never receives superuser or `BYPASSRLS`.
4. Bind `METRICS_ADDR` (if enabled) strictly to an internal interface or loopback address (`127.0.0.1:9090`) behind your monitoring network, never publicly.
5. Configure `TRUSTED_PROXIES` accurately to match your reverse proxy CIDRs so client IP rate limiting cannot be spoofed.
