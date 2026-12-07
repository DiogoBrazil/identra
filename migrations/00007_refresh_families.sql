-- +goose Up
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_realm_subject_key UNIQUE (realm_id, id, user_id);

CREATE TABLE refresh_token_families (
    realm_id UUID NOT NULL,
    id UUID NOT NULL,
    user_id UUID NOT NULL,
    user_session_id UUID NOT NULL,
    client_ref_id UUID NOT NULL,
    audiences TEXT[] NOT NULL,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (realm_id, id),
    UNIQUE (realm_id, id, user_id, user_session_id, client_ref_id),
    FOREIGN KEY (realm_id, user_session_id, user_id) REFERENCES user_sessions (realm_id, id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, client_ref_id) REFERENCES clients (realm_id, id) ON DELETE CASCADE
);

ALTER TABLE refresh_token_families ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_token_families FORCE ROW LEVEL SECURITY;
CREATE POLICY refresh_families_realm_isolation ON refresh_token_families
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE ON refresh_token_families TO identra_app;
    END IF;
END
$$;
-- +goose StatementEnd

ALTER TABLE issued_access_tokens ADD COLUMN refresh_family_id UUID;
ALTER TABLE issued_access_tokens ADD CONSTRAINT access_token_refresh_family_fk
    FOREIGN KEY (realm_id, refresh_family_id, user_id, user_session_id, client_ref_id)
    REFERENCES refresh_token_families (realm_id, id, user_id, user_session_id, client_ref_id) ON DELETE CASCADE;
CREATE INDEX access_tokens_refresh_family_idx ON issued_access_tokens (realm_id, refresh_family_id)
    WHERE refresh_family_id IS NOT NULL;

-- Old token families are refused by the new runtime. Existing rows remain available
-- for the release cutover and subsequent retention policy.
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_token_family_binding_fk
    FOREIGN KEY (realm_id, family_id, user_id, user_session_id, client_ref_id)
    REFERENCES refresh_token_families (realm_id, id, user_id, user_session_id, client_ref_id)
    ON DELETE CASCADE NOT VALID;

-- +goose Down
ALTER TABLE refresh_tokens DROP CONSTRAINT refresh_token_family_binding_fk;
ALTER TABLE issued_access_tokens DROP COLUMN refresh_family_id;
DROP TABLE refresh_token_families;
ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_realm_subject_key;
