-- +goose Up
-- +goose StatementBegin

CREATE TABLE user_sessions (
    id                 UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id           UUID NOT NULL,
    user_id            UUID NOT NULL,
    session_token_hash BYTEA NOT NULL UNIQUE,
    csrf_token_hash    BYTEA NOT NULL,
    auth_time          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    amr                TEXT[] NOT NULL DEFAULT ARRAY['pwd']::text[],
    acr                TEXT NOT NULL DEFAULT '1',
    user_agent_hash    TEXT,
    expires_at         TIMESTAMPTZ NOT NULL,
    idle_expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_user_sessions_user_active
    ON user_sessions (realm_id, user_id)
    WHERE revoked_at IS NULL;

-- Fail-closed Row-Level Security
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;

CREATE POLICY user_sessions_realm_isolation ON user_sessions
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON user_sessions TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS user_sessions_realm_isolation ON user_sessions;
DROP TABLE IF EXISTS user_sessions;

-- +goose StatementEnd
