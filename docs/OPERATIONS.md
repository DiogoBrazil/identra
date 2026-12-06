# Identra Operations Runbook

## 1. PostgreSQL 19 Roles & Permissions

Identra enforces defense-in-depth at the database layer using two non-superuser PostgreSQL roles initialized by [deploy/postgres/init-roles.sql](../deploy/postgres/init-roles.sql):

- `identra_migrator`: Owns schema objects and runs `identra migrate`. Do **not** grant this role to the serving runtime container.
- `identra_app`: Runtime role with `NOBYPASSRLS`. Has `SELECT, INSERT, UPDATE, DELETE` on operational tables and strictly `SELECT, INSERT` (append-only) on `audit_events`.

## 2. Database Migrations

Always run migrations before rolling out a new binary version:

```bash
MIGRATOR_DATABASE_URL_FILE=/run/secrets/identra_migrator_dsn identra migrate
```

In production, [compose.prod.yml](../compose.prod.yml) executes a one-shot `migrate` service (`restart: "no"`) that must complete cleanly before `identra serve` starts.

## 3. Initial Global Administrator Bootstrap

Once migrations have succeeded on a fresh database, create the initial global administrator from a password file or `IDENTRA_BOOTSTRAP_PASSWORD`:

```bash
identra bootstrap-admin --email security-admin@example.com --password-file /run/secrets/bootstrap_pw
```

The command refuses to run once any global administrator already exists.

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

## 6. Observability & Health Checks

- **Liveness**: `GET /healthz` returns `200 {"status":"ok"}`.
- **Readiness**: `GET /readyz` executes `pool.Ping()` with a 2s timeout and returns `503` if PostgreSQL is unreachable.
- **Prometheus Metrics**: Disabled unless `METRICS_ADDR` is configured (e.g., `METRICS_ADDR=127.0.0.1:9090`). Serves `/metrics` on that separate listener with low-cardinality labels (`method`, bounded `route` class, `status` class `2xx`/`4xx`/`5xx`)—never exposing tenant slugs or user IDs.

## 7. Backup & Recovery

- Back up the PostgreSQL volume (`pgdata`) with `pg_dump` or physical WAL snapshots (`pg_basebackup`).
- Store `MASTER_KEY` in an external KMS/vault separately from database backups; database dumps alone cannot decrypt `signing_keys`, TOTP secrets, or encrypted `notification_outbox` payloads without the matching `MASTER_KEY`.
