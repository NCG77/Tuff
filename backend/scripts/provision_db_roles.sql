-- Idempotent least-privilege role provisioning for Tuff API (PostgreSQL).
--
-- Run as the database owner / migration role AFTER `alembic upgrade head`.
-- The application connects as `tuff_app` (non-owner, NOBYPASSRLS, DML-only)
-- so PostgreSQL Row-Level Security policies are strictly enforced on every
-- tenant table while DDL remains restricted to migrations.
--
-- After running this script, set a strong generated password out-of-band:
--   ALTER ROLE tuff_app WITH PASSWORD '<generated-secret>';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tuff_app') THEN
        CREATE ROLE tuff_app WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    ELSE
        ALTER ROLE tuff_app WITH
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

-- Allow schema lookup, explicitly deny DDL on schema public.
GRANT USAGE ON SCHEMA public TO tuff_app;
REVOKE CREATE ON SCHEMA public FROM tuff_app;

-- Grant DML-only on existing tables and sequences (no TRUNCATE/TRIGGER/DDL).
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM tuff_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tuff_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tuff_app;

-- Ensure future tables/sequences created by the migration owner remain DML-only.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tuff_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO tuff_app;

-- Explicitly grant EXECUTE only on the 4 SECURITY DEFINER webhook lookup functions.
DO $$
DECLARE
    fn_sig text;
    fn_sigs text[] := ARRAY[
        'public.lookup_webhook_token(text)',
        'public.lookup_subscription_owner(text)',
        'public.lookup_paypal_subscription_owner(text)',
        'public.lookup_order_owner(text)'
    ];
BEGIN
    FOREACH fn_sig IN ARRAY fn_sigs LOOP
        IF to_regprocedure(fn_sig) IS NOT NULL THEN
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', fn_sig);
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO tuff_app', fn_sig);
        END IF;
    END LOOP;
END
$$;
