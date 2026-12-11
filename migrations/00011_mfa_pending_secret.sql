-- +goose Up
-- A new TOTP enrollment used to overwrite secret_data and mark the factor disabled, so starting a
-- device change switched MFA off before the new device was proven. The candidate secret now waits
-- in pending_secret_data while the active one keeps authenticating, until the user confirms it.
ALTER TABLE user_credentials ADD COLUMN pending_secret_data TEXT;

-- +goose Down
ALTER TABLE user_credentials DROP COLUMN IF EXISTS pending_secret_data;
