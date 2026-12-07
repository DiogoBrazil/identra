-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM identra_app;
        ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE USAGE, SELECT ON SEQUENCES FROM identra_app;
        REVOKE ALL ON TABLE goose_db_version FROM identra_app;
        REVOKE ALL ON SEQUENCE goose_db_version_id_seq FROM identra_app;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
SELECT 1;
