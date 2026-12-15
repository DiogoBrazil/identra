-- +goose Up
ALTER TABLE notification_outbox
    ADD COLUMN claim_token UUID,
    ADD COLUMN lease_until TIMESTAMPTZ,
    ADD CONSTRAINT outbox_claim_pair CHECK ((claim_token IS NULL) = (lease_until IS NULL));

CREATE INDEX idx_outbox_due ON notification_outbox (next_attempt_at, id) INCLUDE (lease_until)
    WHERE status = 'pending';

-- +goose Down
DROP INDEX idx_outbox_due;
ALTER TABLE notification_outbox DROP CONSTRAINT outbox_claim_pair,
    DROP COLUMN lease_until, DROP COLUMN claim_token;
