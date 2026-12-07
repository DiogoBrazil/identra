-- +goose Up
-- +goose StatementBegin

CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id        UUID NOT NULL,
    family_id       UUID NOT NULL,
    user_id         UUID NOT NULL,
    client_ref_id   UUID NOT NULL,
    user_session_id UUID,
    token_hash      BYTEA NOT NULL UNIQUE,
    scopes          TEXT[] NOT NULL,
    amr             TEXT[] NOT NULL DEFAULT ARRAY['pwd']::text[],
    auth_time       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    rotated_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_refresh_tokens_family ON refresh_tokens (realm_id, family_id);
CREATE INDEX idx_refresh_tokens_session ON refresh_tokens (realm_id, user_session_id) WHERE revoked_at IS NULL;

CREATE TABLE mfa_recovery_codes (
    id         UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id   UUID NOT NULL,
    user_id    UUID NOT NULL,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_mfa_recovery_codes_unused
    ON mfa_recovery_codes (realm_id, user_id)
    WHERE used_at IS NULL;

CREATE TABLE action_tokens (
    id                  UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id            UUID NOT NULL,
    user_id             UUID NOT NULL,
    purpose             TEXT NOT NULL CHECK (purpose IN ('password_reset', 'identifier_verification')),
    target_attribute_id UUID,
    target_value        TEXT NOT NULL DEFAULT '',
    token_hash          BYTEA NOT NULL UNIQUE,
    expires_at          TIMESTAMPTZ NOT NULL,
    consumed_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_action_tokens_user ON action_tokens (realm_id, user_id, purpose) WHERE consumed_at IS NULL;

CREATE TABLE notification_outbox (
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id        UUID REFERENCES realms(id) ON DELETE CASCADE,
    channel         TEXT NOT NULL CHECK (channel IN ('smtp')),
    recipient_enc   BYTEA NOT NULL,
    template        TEXT NOT NULL,
    payload_enc     BYTEA NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at         TIMESTAMPTZ
);

CREATE INDEX idx_notification_outbox_pending
    ON notification_outbox (status, next_attempt_at)
    WHERE status = 'pending';

-- Fail-closed Row-Level Security on all security lifecycle tables
ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY refresh_tokens_realm_isolation ON refresh_tokens
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE mfa_recovery_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY mfa_recovery_codes_realm_isolation ON mfa_recovery_codes
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE action_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY action_tokens_realm_isolation ON action_tokens
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

ALTER TABLE notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_outbox_realm_isolation ON notification_outbox
    USING (
        (realm_id IS NOT NULL AND realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
        OR (realm_id IS NULL AND current_setting('identra.global_notify', true) = 'true')
        OR current_setting('identra.global_notify', true) = 'true'
    )
    WITH CHECK (
        (realm_id IS NOT NULL AND realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
        OR (realm_id IS NULL AND current_setting('identra.global_notify', true) = 'true')
    );

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON
            refresh_tokens, mfa_recovery_codes, action_tokens, notification_outbox
        TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP POLICY IF EXISTS notification_outbox_realm_isolation ON notification_outbox;
DROP POLICY IF EXISTS action_tokens_realm_isolation ON action_tokens;
DROP POLICY IF EXISTS mfa_recovery_codes_realm_isolation ON mfa_recovery_codes;
DROP POLICY IF EXISTS refresh_tokens_realm_isolation ON refresh_tokens;

DROP TABLE IF EXISTS notification_outbox;
DROP TABLE IF EXISTS action_tokens;
DROP TABLE IF EXISTS mfa_recovery_codes;
DROP TABLE IF EXISTS refresh_tokens;

-- +goose StatementEnd
