-- +goose Up
-- +goose StatementBegin

-- Digest of the user's sanitized profile photo in user_avatars; NULL = no photo (initials fallback).
-- Stored on users so account pages and listings know whether a photo exists and version its URL
-- without loading image bytes.
ALTER TABLE users
    ADD COLUMN avatar_sha256 TEXT
        CONSTRAINT users_avatar_sha256_format CHECK (avatar_sha256 ~ '^[0-9a-f]{64}$');

-- One sanitized profile photo per user. The bytes stay out of users.attributes JSONB and out of
-- regular user listings; only the dedicated avatar endpoints read them.
CREATE TABLE user_avatars (
    realm_id     UUID NOT NULL,
    user_id      UUID NOT NULL,
    content_type TEXT NOT NULL CHECK (content_type IN ('image/png')),
    data         BYTEA NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 524288),
    sha256       TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    width        INTEGER NOT NULL CHECK (width BETWEEN 64 AND 256),
    height       INTEGER NOT NULL CHECK (height BETWEEN 64 AND 256),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (realm_id, user_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

-- Fail-closed Row-Level Security, as on every realm-scoped table.
ALTER TABLE user_avatars ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_avatars FORCE ROW LEVEL SECURITY;
CREATE POLICY user_avatars_realm_isolation ON user_avatars
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON user_avatars TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS user_avatars_realm_isolation ON user_avatars;
DROP TABLE IF EXISTS user_avatars;
ALTER TABLE users DROP COLUMN IF EXISTS avatar_sha256;

-- +goose StatementEnd
