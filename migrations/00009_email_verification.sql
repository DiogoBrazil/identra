-- +goose Up
-- Users must verify the realm e-mail attribute before signing in. Existing users are
-- considered verified so the rollout does not lock anybody out.
ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMPTZ;

-- users enforces RLS even for its owner, so the backfill scopes itself to each realm in turn
-- (transaction-local setting), exactly like the application does.
-- +goose StatementBegin
DO $$
DECLARE
    rid UUID;
BEGIN
    FOR rid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', rid::text, true);
        UPDATE users SET email_verified_at = created_at
        WHERE realm_id = rid AND email_verified_at IS NULL;
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE users DROP COLUMN email_verified_at;
