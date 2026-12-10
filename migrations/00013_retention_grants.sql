-- +goose Up
-- The retention janitor (usecase/maintenance) deletes dead rows in batches. The runtime role
-- could not delete refresh token families, and the cutoff columns and cascade lookups had no
-- index, so every batch scanned whole tables.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT DELETE ON refresh_token_families TO identra_app;
    END IF;
END
$$;
-- +goose StatementEnd

CREATE INDEX IF NOT EXISTS idx_issued_access_tokens_expires ON issued_access_tokens (realm_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens (realm_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions (realm_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_action_tokens_expires ON action_tokens (realm_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_notification_outbox_finished ON notification_outbox (created_at) WHERE status <> 'pending';
-- Cascades from user_sessions: the existing client_sessions index is partial and cannot serve them.
CREATE INDEX IF NOT EXISTS idx_client_sessions_session_all ON client_sessions (realm_id, user_session_id);
CREATE INDEX IF NOT EXISTS idx_refresh_families_session ON refresh_token_families (realm_id, user_session_id);

-- +goose Down
DROP INDEX IF EXISTS idx_refresh_families_session;
DROP INDEX IF EXISTS idx_client_sessions_session_all;
DROP INDEX IF EXISTS idx_notification_outbox_finished;
DROP INDEX IF EXISTS idx_admin_sessions_expires;
DROP INDEX IF EXISTS idx_action_tokens_expires;
DROP INDEX IF EXISTS idx_user_sessions_expires;
DROP INDEX IF EXISTS idx_refresh_tokens_expires;
DROP INDEX IF EXISTS idx_issued_access_tokens_expires;
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        REVOKE DELETE ON refresh_token_families FROM identra_app;
    END IF;
END
$$;
-- +goose StatementEnd
