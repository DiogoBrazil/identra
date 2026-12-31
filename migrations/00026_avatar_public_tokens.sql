-- +goose Up
-- +goose StatementBegin

-- Opaque 256-bit base64url token identifying a user's current profile photo when the realm
-- enables public_url on its avatar attribute. Rotated on every upload and cleared on removal so
-- old URLs stop working immediately and never expose user_id.
ALTER TABLE users
    ADD COLUMN avatar_public_token TEXT
        CONSTRAINT users_avatar_public_token_format CHECK (avatar_public_token ~ '^[A-Za-z0-9_-]{43}$');

ALTER TABLE user_avatars
    ADD COLUMN public_token TEXT
        CONSTRAINT user_avatars_public_token_format CHECK (public_token ~ '^[A-Za-z0-9_-]{43}$');

-- Backfill existing profile photos under RLS (the migrator does not bypass RLS).
DO $$
DECLARE
    realm_uuid UUID;
BEGIN
    FOR realm_uuid IN SELECT id FROM realms LOOP
        PERFORM set_config('identra.realm_id', realm_uuid::text, true);
        UPDATE user_avatars
        SET public_token = rtrim(
            translate(
                encode(sha256((gen_random_uuid()::text || '-' || gen_random_uuid()::text || '-' || user_id::text)::bytea), 'base64'),
                E'+/\n',
                '-_'
            ),
            '='
        )
        WHERE realm_id = realm_uuid AND public_token IS NULL;

        UPDATE users u
        SET avatar_public_token = a.public_token
        FROM user_avatars a
        WHERE a.realm_id = u.realm_id
          AND a.user_id = u.id
          AND u.realm_id = realm_uuid
          AND u.avatar_public_token IS NULL;
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

ALTER TABLE user_avatars
    ALTER COLUMN public_token SET NOT NULL;

CREATE UNIQUE INDEX idx_user_avatars_realm_public_token
    ON user_avatars (realm_id, public_token);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_user_avatars_realm_public_token;
ALTER TABLE user_avatars DROP COLUMN IF EXISTS public_token;
ALTER TABLE users DROP COLUMN IF EXISTS avatar_public_token;

-- +goose StatementEnd
