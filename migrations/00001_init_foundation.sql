-- +goose Up
-- +goose StatementBegin

CREATE TABLE realms (
    id           UUID PRIMARY KEY DEFAULT uuidv7(),
    slug         TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    settings     JSONB NOT NULL DEFAULT '{}'::jsonb,
    theme        JSONB NOT NULL DEFAULT '{}'::jsonb,
    version      INT NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT realms_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$')
);

CREATE TABLE administrators (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    totp_secret_enc BYTEA,
    mfa_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    is_global_admin BOOLEAN NOT NULL DEFAULT FALSE,
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    version         INT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE administrator_memberships (
    administrator_id UUID NOT NULL REFERENCES administrators(id) ON DELETE CASCADE,
    realm_id         UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    role             TEXT NOT NULL CHECK (role IN ('realm_admin')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (administrator_id, realm_id)
);

CREATE INDEX idx_admin_memberships_realm_id ON administrator_memberships (realm_id);

CREATE TABLE admin_sessions (
    id               UUID PRIMARY KEY DEFAULT uuidv7(),
    administrator_id UUID NOT NULL REFERENCES administrators(id) ON DELETE CASCADE,
    token_hash       BYTEA NOT NULL UNIQUE,
    csrf_token_hash  BYTEA NOT NULL,
    mfa_verified_at  TIMESTAMPTZ,
    expires_at       TIMESTAMPTZ NOT NULL,
    idle_expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_admin_sessions_admin_id ON admin_sessions (administrator_id) WHERE revoked_at IS NULL;

CREATE TABLE signing_keys (
    id              UUID NOT NULL DEFAULT uuidv7(),
    realm_id        UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    kid             TEXT NOT NULL,
    algorithm       TEXT NOT NULL CHECK (algorithm IN ('ES256', 'RS256')),
    status          TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'revoked')),
    public_jwk      JSONB NOT NULL,
    private_key_enc BYTEA NOT NULL,
    key_version     INT NOT NULL DEFAULT 1,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id),
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, kid)
);

CREATE INDEX idx_signing_keys_realm_status ON signing_keys (realm_id, status);

CREATE TABLE audit_events (
    id             UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id       UUID REFERENCES realms(id) ON DELETE SET NULL,
    event_type     TEXT NOT NULL,
    actor_type     TEXT NOT NULL,
    actor_id       UUID,
    resource_type  TEXT NOT NULL,
    resource_id    TEXT,
    outcome        TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    correlation_id TEXT,
    metadata       JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_events_realm_occurred ON audit_events (realm_id, occurred_at DESC);
CREATE INDEX idx_audit_events_occurred ON audit_events (occurred_at DESC) WHERE realm_id IS NULL;

-- Fail-closed Row-Level Security for realm-scoped tables
ALTER TABLE signing_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE signing_keys FORCE ROW LEVEL SECURITY;

CREATE POLICY signing_keys_realm_isolation ON signing_keys
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_events_realm_isolation ON audit_events
    USING (
        (realm_id IS NOT NULL AND realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
        OR (realm_id IS NULL AND current_setting('identra.global_audit', true) = 'true')
    )
    WITH CHECK (
        (realm_id IS NOT NULL AND realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
        OR (realm_id IS NULL AND current_setting('identra.global_audit', true) = 'true')
    );

-- Defensive privileges for runtime role (append-only audit_events)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON realms, administrators, administrator_memberships, admin_sessions, signing_keys TO identra_app;
        REVOKE ALL ON audit_events FROM identra_app;
        GRANT SELECT, INSERT ON audit_events TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS audit_events_realm_isolation ON audit_events;
DROP POLICY IF EXISTS signing_keys_realm_isolation ON signing_keys;

DROP TABLE IF EXISTS audit_events;
DROP TABLE IF EXISTS signing_keys;
DROP TABLE IF EXISTS admin_sessions;
DROP TABLE IF EXISTS administrator_memberships;
DROP TABLE IF EXISTS administrators;
DROP TABLE IF EXISTS realms;

-- +goose StatementEnd
