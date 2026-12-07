-- +goose Up
-- +goose StatementBegin

CREATE TABLE clients (
    id                        UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id                  UUID NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    client_id                 TEXT NOT NULL CHECK (client_id ~ '^[A-Za-z0-9._-]{3,128}$'),
    name                      TEXT NOT NULL,
    description               TEXT NOT NULL DEFAULT '',
    client_type               TEXT NOT NULL CHECK (client_type IN ('public', 'confidential')),
    status                    TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    redirect_uris             TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    post_logout_redirect_uris TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    allowed_origins           TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    audiences                 TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    allowed_scopes            TEXT[] NOT NULL DEFAULT ARRAY['openid']::text[],
    default_scopes            TEXT[] NOT NULL DEFAULT ARRAY['openid']::text[],
    backchannel_logout_uri    TEXT NOT NULL DEFAULT '',
    settings                  JSONB NOT NULL DEFAULT '{}'::jsonb,
    version                   INT NOT NULL DEFAULT 1,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    UNIQUE (realm_id, client_id)
);

CREATE TABLE client_secrets (
    id            UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id      UUID NOT NULL,
    client_ref_id UUID NOT NULL,
    secret_hash   TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_client_secrets_active
    ON client_secrets (realm_id, client_ref_id)
    WHERE revoked_at IS NULL;

CREATE TABLE user_consents (
    id             UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id       UUID NOT NULL,
    user_id        UUID NOT NULL,
    client_ref_id  UUID NOT NULL,
    granted_scopes TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, user_id, client_ref_id),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE client_sessions (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id        UUID NOT NULL,
    user_session_id UUID NOT NULL,
    client_ref_id   UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    logged_out_at   TIMESTAMPTZ,
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, user_session_id) REFERENCES user_sessions (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_client_sessions_user_session
    ON client_sessions (realm_id, user_session_id)
    WHERE logged_out_at IS NULL;

CREATE TABLE auth_requests (
    id                    UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id              UUID NOT NULL,
    client_ref_id         UUID NOT NULL,
    client_id             TEXT NOT NULL,
    redirect_uri          TEXT NOT NULL,
    state                 TEXT NOT NULL DEFAULT '',
    nonce                 TEXT NOT NULL DEFAULT '',
    code_challenge        TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    scopes                TEXT[] NOT NULL,
    response_type         TEXT NOT NULL,
    response_mode         TEXT NOT NULL DEFAULT '',
    prompt                TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    max_age               INT,
    user_id               UUID,
    user_session_id       UUID,
    auth_time             TIMESTAMPTZ,
    amr                   TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    acr                   TEXT NOT NULL DEFAULT '',
    authenticated         BOOLEAN NOT NULL DEFAULT FALSE,
    consented             BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at            TIMESTAMPTZ NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_auth_requests_expires ON auth_requests (expires_at);

CREATE TABLE authorization_codes (
    code_hash       BYTEA PRIMARY KEY,
    realm_id        UUID NOT NULL,
    auth_request_id UUID NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, auth_request_id) REFERENCES auth_requests (realm_id, id) ON DELETE CASCADE
);

CREATE TABLE issued_access_tokens (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id        UUID NOT NULL,
    user_id         UUID NOT NULL,
    client_ref_id   UUID NOT NULL,
    user_session_id UUID,
    scopes          TEXT[] NOT NULL,
    audiences       TEXT[] NOT NULL DEFAULT ARRAY[]::text[],
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_issued_access_tokens_session
    ON issued_access_tokens (realm_id, user_session_id)
    WHERE revoked_at IS NULL;

-- Fail-closed Row-Level Security on all 7 OAuth/OIDC tables
ALTER TABLE clients ENABLE ROW LEVEL SECURITY;
ALTER TABLE clients FORCE ROW LEVEL SECURITY;
CREATE POLICY clients_realm_isolation ON clients
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE client_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY client_secrets_realm_isolation ON client_secrets
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE user_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_consents FORCE ROW LEVEL SECURITY;
CREATE POLICY user_consents_realm_isolation ON user_consents
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE client_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY client_sessions_realm_isolation ON client_sessions
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE auth_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY auth_requests_realm_isolation ON auth_requests
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE authorization_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorization_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY authorization_codes_realm_isolation ON authorization_codes
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE issued_access_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE issued_access_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY issued_access_tokens_realm_isolation ON issued_access_tokens
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            clients, client_secrets, user_consents, client_sessions,
            auth_requests, authorization_codes, issued_access_tokens
        TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS issued_access_tokens_realm_isolation ON issued_access_tokens;
DROP POLICY IF EXISTS authorization_codes_realm_isolation ON authorization_codes;
DROP POLICY IF EXISTS auth_requests_realm_isolation ON auth_requests;
DROP POLICY IF EXISTS client_sessions_realm_isolation ON client_sessions;
DROP POLICY IF EXISTS user_consents_realm_isolation ON user_consents;
DROP POLICY IF EXISTS client_secrets_realm_isolation ON client_secrets;
DROP POLICY IF EXISTS clients_realm_isolation ON clients;

DROP TABLE IF EXISTS issued_access_tokens;
DROP TABLE IF EXISTS authorization_codes;
DROP TABLE IF EXISTS auth_requests;
DROP TABLE IF EXISTS client_sessions;
DROP TABLE IF EXISTS user_consents;
DROP TABLE IF EXISTS client_secrets;
DROP TABLE IF EXISTS clients;

-- +goose StatementEnd
