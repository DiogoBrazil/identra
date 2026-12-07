-- Identra PostgreSQL 19 initialization script
-- Creates separated roles for migrations (table owner) and runtime (non-superuser, no BYPASSRLS).

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_migrator') THEN
        CREATE ROLE identra_migrator WITH LOGIN PASSWORD 'identra_migrator_dev_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'identra_app') THEN
        CREATE ROLE identra_app WITH LOGIN PASSWORD 'identra_app_dev_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE identra TO identra_migrator;
GRANT CONNECT ON DATABASE identra TO identra_app;
GRANT USAGE, CREATE ON SCHEMA public TO identra_migrator;
GRANT USAGE ON SCHEMA public TO identra_app;

-- Ensure tables and sequences created by identra_migrator grant minimal runtime privileges to identra_app.
ALTER DEFAULT PRIVILEGES FOR ROLE identra_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO identra_app;
ALTER DEFAULT PRIVILEGES FOR ROLE identra_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO identra_app;
