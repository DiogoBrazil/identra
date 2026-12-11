-- +goose Up
-- Administrators can now enroll TOTP themselves. A new enrollment waits in totp_pending_secret_enc
-- while the active secret keeps working, and totp_last_timestep rejects a code replayed within its
-- 30-second window.
ALTER TABLE administrators
    ADD COLUMN totp_pending_secret_enc BYTEA,
    ADD COLUMN totp_last_timestep BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE administrators
    DROP COLUMN IF EXISTS totp_pending_secret_enc,
    DROP COLUMN IF EXISTS totp_last_timestep;
