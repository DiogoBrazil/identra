-- +goose Up
-- +goose StatementBegin

-- Legacy grants without a DPoP binding are not accepted by the new policy.
-- The migrator is deliberately NOBYPASSRLS, so visit each realm with the same
-- transaction-local context used by the runtime instead of relying on bypass privileges.
DO $$
DECLARE
    realm_uuid UUID;
BEGIN
    FOR realm_uuid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', realm_uuid::text, true);
        DELETE FROM auth_requests WHERE dpop_jkt = '';
        UPDATE issued_access_tokens
        SET revoked_at = COALESCE(revoked_at, clock_timestamp())
        WHERE dpop_jkt = '';
        UPDATE refresh_token_families
        SET revoked_at = COALESCE(revoked_at, clock_timestamp())
        WHERE dpop_jkt = '';
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

DROP TABLE client_secrets;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

CREATE TABLE client_secrets (
    id            UUID PRIMARY KEY DEFAULT uuidv7(),
    realm_id      UUID NOT NULL,
    client_ref_id UUID NOT NULL,
    secret_hash   TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    expires_at    TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_client_secrets_active
    ON client_secrets (realm_id, client_ref_id)
    WHERE revoked_at IS NULL;
ALTER TABLE client_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE client_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY client_secrets_realm_isolation ON client_secrets
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON client_secrets TO identra_app;
    END IF;
END
$$;

-- Revocations performed by the cutover are intentionally not undone.

-- +goose StatementEnd
