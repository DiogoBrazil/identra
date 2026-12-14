-- +goose Up
-- +goose StatementBegin

-- Optional plain-text subtitle shown under the realm name on the sign-in pages ('' = none).
ALTER TABLE realms
    ADD COLUMN subtitle TEXT NOT NULL DEFAULT ''
        CONSTRAINT realms_subtitle_length CHECK (char_length(subtitle) <= 60 AND subtitle = btrim(subtitle)),
    -- Digest of the custom logo in realm_logos; NULL = default Identra mark. Read with the realm on
    -- every page, so pages know whether a logo exists and version its URL without loading the bytes.
    ADD COLUMN logo_sha256 TEXT
        CONSTRAINT realms_logo_sha256_format CHECK (logo_sha256 ~ '^[0-9a-f]{64}$');

-- One sanitized logo per realm. The bytes stay out of the realms row (and of the realm JSON):
-- only the logo endpoints read them.
CREATE TABLE realm_logos (
    realm_id     UUID PRIMARY KEY REFERENCES realms (id) ON DELETE CASCADE,
    content_type TEXT NOT NULL CHECK (content_type IN ('image/png', 'image/webp')),
    data         BYTEA NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 1048576),
    sha256       TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    width        INTEGER CHECK (width BETWEEN 1 AND 4096),
    height       INTEGER CHECK (height BETWEEN 1 AND 4096),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Move logos from the former theme.logo_base64 field. They were validated (PNG or WebP magic
-- bytes, <= 256 KiB) when saved. This runs before row-level security is enabled on realm_logos.
INSERT INTO realm_logos (realm_id, content_type, data, sha256)
SELECT id, theme->>'logo_mime', logo, encode(sha256(logo), 'hex')
FROM (
    SELECT id, theme, decode(theme->>'logo_base64', 'base64') AS logo
    FROM realms
    WHERE theme->>'logo_mime' IN ('image/png', 'image/webp')
      AND COALESCE(theme->>'logo_base64', '') <> ''
) AS legacy;

UPDATE realms r SET logo_sha256 = l.sha256 FROM realm_logos l WHERE l.realm_id = r.id;

UPDATE realms
SET theme = theme - 'logo_mime' - 'logo_base64'
WHERE theme ? 'logo_mime' OR theme ? 'logo_base64';

-- Fail-closed Row-Level Security, as on every realm-scoped table.
ALTER TABLE realm_logos ENABLE ROW LEVEL SECURITY;
ALTER TABLE realm_logos FORCE ROW LEVEL SECURITY;
CREATE POLICY realm_logos_realm_isolation ON realm_logos
    USING (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid)
    WITH CHECK (realm_id = NULLIF(current_setting('identra.realm_id', true), '')::uuid);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON realm_logos TO identra_app;
    END IF;
END
$$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

-- Put logos back into the theme. The migrator does not bypass RLS, so visit each realm with the
-- runtime's transaction-local context.
DO $$
DECLARE
    realm_uuid UUID;
BEGIN
    FOR realm_uuid IN SELECT id FROM realms WHERE logo_sha256 IS NOT NULL LOOP
        PERFORM set_config('identra.realm_id', realm_uuid::text, true);
        UPDATE realms r
        SET theme = r.theme || jsonb_build_object(
            'logo_mime', l.content_type,
            'logo_base64', translate(encode(l.data, 'base64'), E'\n', ''))
        FROM realm_logos l
        WHERE l.realm_id = r.id AND r.id = realm_uuid AND octet_length(l.data) <= 262144;
    END LOOP;
    PERFORM set_config('identra.realm_id', '', true);
END
$$;

DROP POLICY IF EXISTS realm_logos_realm_isolation ON realm_logos;
DROP TABLE IF EXISTS realm_logos;
ALTER TABLE realms DROP COLUMN IF EXISTS logo_sha256, DROP COLUMN IF EXISTS subtitle;

-- +goose StatementEnd
