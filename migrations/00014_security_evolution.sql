-- +goose Up
-- +goose StatementBegin

CREATE TABLE client_public_keys (
    id            UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id      UUID NOT NULL,
    client_ref_id UUID NOT NULL,
    purpose       TEXT NOT NULL CHECK (purpose IN ('client_auth', 'http_signature')),
    kid           TEXT NOT NULL CHECK (kid ~ '^[A-Za-z0-9._-]{1,128}$'),
    public_jwk    JSONB NOT NULL,
    thumbprint    BYTEA NOT NULL CHECK (octet_length(thumbprint) = 32),
    description   TEXT NOT NULL DEFAULT '',
    not_before    TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (not_before IS NULL OR expires_at IS NULL OR expires_at > not_before),
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE,
    UNIQUE (realm_id, client_ref_id, purpose, kid),
    UNIQUE (realm_id, thumbprint)
);

CREATE INDEX idx_client_public_keys_lookup
    ON client_public_keys (realm_id, client_ref_id, purpose, kid)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_client_public_keys_client
    ON client_public_keys (realm_id, client_ref_id, created_at DESC);

ALTER TABLE auth_requests
    ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT ''
        CHECK (dpop_jkt = '' OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

ALTER TABLE issued_access_tokens
    ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT ''
        CHECK (dpop_jkt = '' OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

ALTER TABLE refresh_token_families
    ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT ''
        CHECK (dpop_jkt = '' OR dpop_jkt ~ '^[A-Za-z0-9_-]{43}$');

CREATE TABLE replay_nonces (
    realm_id   UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('client_assertion', 'dpop_as', 'dpop_userinfo', 'dpop_management', 'http_signature')),
    scope_hash BYTEA NOT NULL CHECK (octet_length(scope_hash) = 32),
    token_hash BYTEA NOT NULL CHECK (octet_length(token_hash) = 32),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, purpose, scope_hash, token_hash)
);

CREATE INDEX idx_replay_nonces_expires
    ON replay_nonces (realm_id, expires_at);

CREATE TABLE dpop_nonces (
    realm_id   UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('as', 'rs')),
    nonce_hash BYTEA NOT NULL CHECK (octet_length(nonce_hash) = 32),
    jkt        TEXT NOT NULL CHECK (jkt ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, role, nonce_hash)
);

CREATE INDEX idx_dpop_nonces_expires
    ON dpop_nonces (realm_id, expires_at);

CREATE TABLE idempotent_operations (
    realm_id            UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    actor_client_ref_id UUID NOT NULL,
    operation           TEXT NOT NULL,
    idempotency_key     TEXT NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._-]{1,128}$'),
    request_digest      BYTEA NOT NULL CHECK (octet_length(request_digest) = 32),
    status_code         INT NOT NULL,
    response_headers    JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_body       JSONB,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, actor_client_ref_id, operation, idempotency_key),
    FOREIGN KEY (realm_id, actor_client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_idempotent_operations_expires
    ON idempotent_operations (realm_id, expires_at);

-- Fail-closed Row-Level Security on all 4 new security tables.
ALTER TABLE client_public_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_public_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY client_public_keys_realm_isolation ON client_public_keys
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE replay_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE replay_nonces FORCE ROW LEVEL SECURITY;
CREATE POLICY replay_nonces_realm_isolation ON replay_nonces
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE dpop_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE dpop_nonces FORCE ROW LEVEL SECURITY;
CREATE POLICY dpop_nonces_realm_isolation ON dpop_nonces
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE idempotent_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotent_operations FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotent_operations_realm_isolation ON idempotent_operations
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            client_public_keys, replay_nonces, dpop_nonces, idempotent_operations
        TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS idempotent_operations_realm_isolation ON idempotent_operations;
DROP POLICY IF EXISTS dpop_nonces_realm_isolation ON dpop_nonces;
DROP POLICY IF EXISTS replay_nonces_realm_isolation ON replay_nonces;
DROP POLICY IF EXISTS client_public_keys_realm_isolation ON client_public_keys;

DROP TABLE IF EXISTS idempotent_operations;
DROP TABLE IF EXISTS dpop_nonces;
DROP TABLE IF EXISTS replay_nonces;

ALTER TABLE refresh_token_families DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE issued_access_tokens DROP COLUMN IF EXISTS dpop_jkt;
ALTER TABLE auth_requests DROP COLUMN IF EXISTS dpop_jkt;

DROP TABLE IF EXISTS client_public_keys;

-- +goose StatementEnd
