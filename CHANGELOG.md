# Changelog

All notable changes to this project will be documented in this file.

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
