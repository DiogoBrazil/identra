-- +goose Up
-- +goose StatementBegin

-- Shared GCRA (Token Bucket equivalent) rate-limit buckets for critical multi-instance policies
-- (login failures, MFA, admin auth, self-registration, password recovery, e-mail verification).
-- Uses a conventional LOGGED table so security limits survive PostgreSQL restarts and HA failovers.
-- FILLFACTOR=80 reserves page space for HOT updates, minimizing index churn under repeated hits.
CREATE TABLE rate_limit_buckets (
    policy     TEXT        NOT NULL,
    key_hash   BYTEA       NOT NULL CHECK (octet_length(key_hash) = 32),
    tat        TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (policy, key_hash)
) WITH (fillfactor = 80);

CREATE INDEX idx_rate_limit_buckets_expires
    ON rate_limit_buckets (expires_at);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE rate_limit_buckets TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP TABLE IF EXISTS rate_limit_buckets;

-- +goose StatementEnd
