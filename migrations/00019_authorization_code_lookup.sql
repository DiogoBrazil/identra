-- +goose Up
CREATE INDEX idx_authorization_codes_request ON authorization_codes (realm_id, auth_request_id);

-- +goose Down
DROP INDEX idx_authorization_codes_request;
