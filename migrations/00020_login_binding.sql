-- +goose Up
-- Binds a pending OIDC authorization request to the browser that initiated /authorize.
-- The hash of a per-request login-binding cookie nonce is stored here and verified before
-- the authorization code is issued, defeating authorization-code injection / login CSRF.
ALTER TABLE auth_requests
    ADD COLUMN login_binding_hash BYTEA
        CHECK (login_binding_hash IS NULL OR octet_length(login_binding_hash) = 32);

-- +goose Down
ALTER TABLE auth_requests DROP COLUMN IF EXISTS login_binding_hash;
