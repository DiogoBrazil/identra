-- +goose Up
-- +goose StatementBegin

-- Pending self-service e-mail change requests. The current verified address stays active on users
-- until the new address is confirmed via a single-use email_change action token.
CREATE TABLE email_change_requests (
    id                   UUID        PRIMARY KEY DEFAULT uuidv7(),
    realm_id             UUID        NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    user_id              UUID        NOT NULL,
    attribute_id         UUID        NOT NULL,
    attribute_name       TEXT        NOT NULL,
    old_email            TEXT        NOT NULL,
    new_email            TEXT        NOT NULL,
    new_email_normalized TEXT        NOT NULL,
    requested_session_id UUID,
    status               TEXT        NOT NULL CHECK (status IN ('pending', 'completed', 'cancelled', 'superseded', 'expired')),
    expires_at           TIMESTAMPTZ NOT NULL,
    last_sent_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at         TIMESTAMPTZ,
    cancelled_at         TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (realm_id, id),
    CONSTRAINT email_change_requests_user_fk
        FOREIGN KEY (realm_id, user_id) REFERENCES users (realm_id, id) ON DELETE CASCADE
);

-- At most one active pending change per user within a realm; requesting another supersedes the prior one.
CREATE UNIQUE INDEX idx_email_change_one_pending_per_user
    ON email_change_requests (realm_id, user_id)
    WHERE status = 'pending';

CREATE INDEX idx_email_change_expires
    ON email_change_requests (realm_id, expires_at);

ALTER TABLE email_change_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_change_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY email_change_requests_realm_isolation ON email_change_requests
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

-- Explicitly distinguish action_tokens purposes and bind email_change / email_change_cancel tokens
-- to their email_change_requests row with a tenant-safe composite foreign key.
ALTER TABLE action_tokens
    ADD COLUMN request_id UUID;

ALTER TABLE action_tokens
    ADD CONSTRAINT action_tokens_email_change_request_fk
        FOREIGN KEY (realm_id, request_id)
        REFERENCES email_change_requests (realm_id, id)
        ON DELETE CASCADE;

CREATE INDEX idx_action_tokens_request
    ON action_tokens (realm_id, request_id)
    WHERE request_id IS NOT NULL AND consumed_at IS NULL;

ALTER TABLE action_tokens DROP CONSTRAINT IF EXISTS action_tokens_purpose_check;
ALTER TABLE action_tokens
    ADD CONSTRAINT action_tokens_purpose_check
        CHECK (purpose IN ('password_reset', 'identifier_verification', 'email_change', 'email_change_cancel'));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE email_change_requests TO identra_app;
    END IF;
END
$$;

-- Enable self-service editing on the recovery e-mail attribute of existing published realm schemas
-- when that attribute is already visible to users. Admins can still toggle editable_by_user back to
-- false per realm at any time. Scoped per realm because user_schema_versions enforces FORCE RLS.
DO $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT id, settings->>'recovery_email_attribute' AS email_attr
        FROM realms
        WHERE COALESCE(settings->>'recovery_email_attribute', '') <> ''
    LOOP
        PERFORM set_config('identra.realm_id', rec.id::text, true);
        UPDATE user_schema_versions
        SET definition = jsonb_set(
            definition,
            '{attributes}',
            COALESCE(
                (
                    SELECT jsonb_agg(
                        CASE
                            WHEN elem->>'name' = rec.email_attr
                                 AND COALESCE((elem->>'visible_to_user')::boolean, false) = true
                                 AND COALESCE((elem->>'editable_by_user')::boolean, false) = false
                            THEN jsonb_set(elem, '{editable_by_user}', 'true'::jsonb, true)
                            ELSE elem
                        END
                        ORDER BY ord
                    )
                    FROM jsonb_array_elements(definition->'attributes') WITH ORDINALITY AS t(elem, ord)
                ),
                '[]'::jsonb
            ),
            true
        )
        WHERE realm_id = rec.id
          AND status = 'published'
          AND definition ? 'attributes'
          AND EXISTS (
              SELECT 1
              FROM jsonb_array_elements(definition->'attributes') AS a
              WHERE a->>'name' = rec.email_attr
                AND COALESCE((a->>'visible_to_user')::boolean, false) = true
                AND COALESCE((a->>'editable_by_user')::boolean, false) = false
          );
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- This rollback does not revert editable_by_user on the recovery e-mail attribute: the previous value
-- is not recorded, so an administrator changes it back by publishing a new schema version if needed.
ALTER TABLE action_tokens DROP CONSTRAINT IF EXISTS action_tokens_purpose_check;

-- action_tokens enforces RLS even for its owner, so the cleanup scopes itself to each realm in turn.
DO $$
DECLARE
    rid UUID;
BEGIN
    FOR rid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', rid::text, true);
        DELETE FROM action_tokens
        WHERE realm_id = rid AND purpose IN ('email_change', 'email_change_cancel');
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

ALTER TABLE action_tokens
    ADD CONSTRAINT action_tokens_purpose_check
        CHECK (purpose IN ('password_reset', 'identifier_verification'));

DROP INDEX IF EXISTS idx_action_tokens_request;
ALTER TABLE action_tokens DROP CONSTRAINT IF EXISTS action_tokens_email_change_request_fk;
ALTER TABLE action_tokens DROP COLUMN IF EXISTS request_id;

DROP TABLE IF EXISTS email_change_requests;

-- +goose StatementEnd
