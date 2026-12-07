-- +goose Up
CREATE UNIQUE INDEX signing_keys_one_active_per_realm
    ON signing_keys (realm_id) WHERE status = 'active';

-- +goose Down
DROP INDEX signing_keys_one_active_per_realm;
