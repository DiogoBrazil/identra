-- +goose Up
-- +goose StatementBegin

-- Two-sided confirmation: when requires_current_confirmation is set, the change only completes after
-- both the new and the current address confirm. The requirement is fixed when the request is created.
ALTER TABLE email_change_requests
    ADD COLUMN requires_current_confirmation BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN new_confirmed_at     TIMESTAMPTZ,
    ADD COLUMN current_confirmed_at TIMESTAMPTZ,
    ADD COLUMN cancel_reason        TEXT;

ALTER TABLE action_tokens DROP CONSTRAINT IF EXISTS action_tokens_purpose_check;
ALTER TABLE action_tokens
    ADD CONSTRAINT action_tokens_purpose_check
        CHECK (purpose IN ('password_reset', 'identifier_verification',
                           'email_change', 'email_change_approve', 'email_change_cancel'));

-- When the active TOTP factor was confirmed. NULL on an active factor means it predates this
-- migration and is treated as long established.
ALTER TABLE user_credentials ADD COLUMN confirmed_at TIMESTAMPTZ;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE action_tokens DROP CONSTRAINT IF EXISTS action_tokens_purpose_check;

-- The previous version completes a change with the new address alone, so requests still waiting for the
-- current address are cancelled instead of being silently downgraded.
DO $$
DECLARE
    rid UUID;
BEGIN
    FOR rid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', rid::text, true);
        UPDATE action_tokens SET consumed_at = clock_timestamp()
        WHERE realm_id = rid AND consumed_at IS NULL AND request_id IN (
            SELECT id FROM email_change_requests
            WHERE realm_id = rid AND status = 'pending' AND requires_current_confirmation);
        UPDATE email_change_requests
        SET status = 'cancelled', cancelled_at = clock_timestamp(), updated_at = clock_timestamp()
        WHERE realm_id = rid AND status = 'pending' AND requires_current_confirmation;
        DELETE FROM action_tokens WHERE realm_id = rid AND purpose = 'email_change_approve';
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

ALTER TABLE action_tokens
    ADD CONSTRAINT action_tokens_purpose_check
        CHECK (purpose IN ('password_reset', 'identifier_verification', 'email_change', 'email_change_cancel'));

ALTER TABLE user_credentials DROP COLUMN confirmed_at;
ALTER TABLE email_change_requests
    DROP COLUMN requires_current_confirmation,
    DROP COLUMN new_confirmed_at,
    DROP COLUMN current_confirmed_at,
    DROP COLUMN cancel_reason;

-- +goose StatementEnd
