-- +goose Up
-- Tells whether the published schema signs users in with an attribute other than the e-mail. Only then
-- does an unverified e-mail not block access. The default is the stricter rule.
ALTER TABLE realms ADD COLUMN login_without_email BOOLEAN NOT NULL DEFAULT false;

-- user_schema_versions enforces RLS even for its owner, so the backfill scopes itself to each realm.
-- +goose StatementBegin
DO $$
DECLARE
    rid UUID;
BEGIN
    FOR rid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', rid::text, true);
        UPDATE realms r SET login_without_email = true
        FROM user_schema_versions s
        WHERE r.id = rid AND s.realm_id = rid AND s.status = 'published'
          AND NOT s.definition @? '$.attributes[*] ? (@.type == "email" && @.login_identifier == true)';
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE realms DROP COLUMN login_without_email;
