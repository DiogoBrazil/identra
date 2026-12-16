-- +goose Up
ALTER TABLE administrator_memberships
    ADD COLUMN manage_client_credentials boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE administrator_memberships DROP COLUMN manage_client_credentials;
