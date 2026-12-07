\set ON_ERROR_STOP on

-- Read role passwords in the database container so they never enter psql arguments.
DO $bootstrap$
DECLARE
    migrator_password text := rtrim(pg_read_file('/run/secrets/identra_migrator_password', 0, 1024), E'\r\n');
    app_password text := rtrim(pg_read_file('/run/secrets/identra_app_password', 0, 1024), E'\r\n');
    superuser_password text := rtrim(pg_read_file('/run/secrets/pg_superuser_password', 0, 1024), E'\r\n');
BEGIN
    IF migrator_password !~ '^[A-Za-z0-9_-]{43,128}$' OR app_password !~ '^[A-Za-z0-9_-]{43,128}$'
        OR migrator_password = app_password OR migrator_password = superuser_password
        OR app_password = superuser_password THEN
        RAISE EXCEPTION 'production database role passwords must be distinct and contain 43 to 128 URL-safe characters';
    END IF;

    PERFORM set_config('password_encryption', 'scram-sha-256', true);
    EXECUTE format('CREATE ROLE identra_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', migrator_password);
    EXECUTE format('CREATE ROLE identra_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD %L', app_password);
    EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO identra_migrator, identra_app', current_database());
END
$bootstrap$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO identra_migrator;
GRANT USAGE ON SCHEMA public TO identra_app;
