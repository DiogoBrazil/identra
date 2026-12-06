-- +goose Up
-- +goose StatementBegin

CREATE TABLE user_schema_versions (
    id             UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id       UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    version_number INT NOT NULL CHECK (version_number >= 1),
    status         TEXT NOT NULL CHECK (status IN ('draft', 'published', 'archived')),
    definition     JSONB NOT NULL,
    json_schema    JSONB NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    published_at   TIMESTAMPTZ,
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, version_number)
);

CREATE UNIQUE INDEX idx_user_schema_one_published
    ON user_schema_versions (realm_id)
    WHERE status = 'published';

CREATE TABLE users (
    id             UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id       UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    locked_until   TIMESTAMPTZ,
    attributes     JSONB NOT NULL DEFAULT '{}'::jsonb,
    schema_version INT NOT NULL DEFAULT 1,
    version        INT NOT NULL DEFAULT 1,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id)
);

CREATE INDEX idx_users_realm_created ON users (realm_id, created_at DESC);

CREATE TABLE user_unique_attributes (
    id                  UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id            UUID NOT NULL,
    user_id             UUID NOT NULL,
    attribute_id        UUID NOT NULL,
    normalized_value    TEXT NOT NULL,
    is_login_identifier BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, attribute_id, normalized_value),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_unique_login_lookup
    ON user_unique_attributes (realm_id, normalized_value)
    WHERE is_login_identifier = TRUE;

CREATE INDEX idx_user_unique_by_user
    ON user_unique_attributes (realm_id, user_id);

CREATE TABLE user_credentials (
    id          UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id    UUID NOT NULL,
    user_id     UUID NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('password', 'totp')),
    secret_data TEXT NOT NULL,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, user_id, type),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

-- Fail-closed Row-Level Security on all identity & schema tables
ALTER TABLE user_schema_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_schema_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY user_schema_versions_realm_isolation ON user_schema_versions
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_realm_isolation ON users
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE user_unique_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_unique_attributes FORCE ROW LEVEL SECURITY;
CREATE POLICY user_unique_attributes_realm_isolation ON user_unique_attributes
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE user_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY user_credentials_realm_isolation ON user_credentials
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON user_schema_versions, users, user_unique_attributes, user_credentials TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS user_credentials_realm_isolation ON user_credentials;
DROP POLICY IF EXISTS user_unique_attributes_realm_isolation ON user_unique_attributes;
DROP POLICY IF EXISTS users_realm_isolation ON users;
DROP POLICY IF EXISTS user_schema_versions_realm_isolation ON user_schema_versions;

DROP TABLE IF EXISTS user_credentials;
DROP TABLE IF EXISTS user_unique_attributes;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS user_schema_versions;

-- +goose StatementEnd
