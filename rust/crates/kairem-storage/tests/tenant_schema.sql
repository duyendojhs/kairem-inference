-- On an isolated PostgreSQL 16 database, run "sqlx migrate run" twice from
-- rust/, then run psql -X -f crates/kairem-storage/tests/tenant_schema.sql.
\set ON_ERROR_STOP on
BEGIN;
INSERT INTO kairem.tenants (tenant_id) VALUES
    ('00000000-0000-0000-0000-000000000001'),
    ('00000000-0000-0000-0000-000000000002');
INSERT INTO kairem.memberships (tenant_id, principal_id, role_name)
SELECT tenant_id, tenant_id, 'owner' FROM kairem.tenants;
INSERT INTO kairem.gateway_keys (tenant_id, key_id, principal_id, key_digest)
SELECT tenant_id, '00000000-0000-0000-0000-000000000003', tenant_id, sha256(uuid_send(tenant_id))
FROM kairem.tenants;

SET LOCAL ROLE kairem_runtime;
DO $$
DECLARE
    tenant_a constant uuid := '00000000-0000-0000-0000-000000000001';
    tenant_b constant uuid := '00000000-0000-0000-0000-000000000002';
    shared_id constant uuid := '00000000-0000-0000-0000-000000000003';
    auth_tenant_id uuid;
    auth_principal_id uuid;
BEGIN
    IF (
        SELECT count(*)
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = 'kairem'
          AND c.relname IN ('tenants', 'memberships', 'gateway_keys', 'byok_keys')
          AND c.relrowsecurity
          AND c.relforcerowsecurity
    ) <> 4 THEN
        RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY missing on tenant tables';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'kairem'
          AND tablename = 'byok_keys'
          AND indexname = 'idx_byok_keys_active_provider'
          AND indexdef LIKE '%(tenant_id, provider_id)%'
          AND indexdef LIKE '%WHERE (revoked_at IS NULL)%'
    ) THEN
        RAISE EXCEPTION 'active BYOK partial index missing or malformed';
    END IF;
    IF has_function_privilege('public', 'kairem.authenticate_gateway_key(bytea)', 'EXECUTE') THEN
        RAISE EXCEPTION 'PUBLIC must not have EXECUTE on authenticate_gateway_key';
    END IF;
    IF EXISTS (SELECT FROM kairem.tenants)
        OR EXISTS (SELECT FROM kairem.gateway_keys)
    THEN
        RAISE EXCEPTION 'tenant access without a verified context';
    END IF;

    SELECT auth.tenant_id, auth.principal_id
    INTO auth_tenant_id, auth_principal_id
    FROM kairem.authenticate_gateway_key(sha256(uuid_send(tenant_a))) AS auth;
    IF auth_tenant_id IS DISTINCT FROM tenant_a OR auth_principal_id IS DISTINCT FROM tenant_a THEN
        RAISE EXCEPTION 'authenticate_gateway_key did not resolve active key';
    END IF;
    IF EXISTS (SELECT FROM kairem.authenticate_gateway_key(sha256('unknown-key'::bytea)))
        OR EXISTS (SELECT FROM kairem.authenticate_gateway_key('short'::bytea))
        OR EXISTS (SELECT FROM kairem.authenticate_gateway_key(NULL::bytea))
    THEN
        RAISE EXCEPTION 'authenticate_gateway_key matched invalid or unknown digest';
    END IF;
    PERFORM set_config('kairem.tenant_id', tenant_a::text, true);
    IF (SELECT count(*) FROM kairem.tenants) <> 1
        OR (SELECT count(*) FROM kairem.memberships) <> 1
        OR (SELECT count(*) FROM kairem.gateway_keys WHERE tenant_id = tenant_a) <> 1
        OR EXISTS (SELECT FROM kairem.gateway_keys WHERE tenant_id = tenant_b)
    THEN
        RAISE EXCEPTION 'unexpected tenant visibility';
    END IF;
    UPDATE kairem.gateway_keys SET revoked_at = now() WHERE tenant_id = tenant_b;
    IF FOUND THEN RAISE EXCEPTION 'cross-tenant update succeeded'; END IF;

    BEGIN
        CREATE TABLE kairem.unexpected (id integer);
        RAISE EXCEPTION 'runtime DDL succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.gateway_keys VALUES (tenant_a, shared_id, tenant_a, sha256('duplicate'));
        RAISE EXCEPTION 'duplicate key succeeded';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.gateway_keys VALUES (tenant_a, tenant_a, tenant_b, sha256('wrong principal'));
        RAISE EXCEPTION 'cross-tenant membership succeeded';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.gateway_keys VALUES (tenant_a, tenant_a, tenant_a, 'short');
        RAISE EXCEPTION 'invalid digest succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO kairem.byok_keys VALUES
        (tenant_a, shared_id, 'mock', 1, sha256('salt'), repeat('n', 12)::bytea, sha256('ciphertext'));
    BEGIN
        INSERT INTO kairem.byok_keys VALUES
            (tenant_b, shared_id, 'mock', 1, sha256('salt'), repeat('n', 12)::bytea, sha256('ciphertext'));
        RAISE EXCEPTION 'cross-tenant insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.byok_keys VALUES
            (tenant_a, tenant_a, 'mock', 1, sha256('salt'), 'short', sha256('ciphertext'));
        RAISE EXCEPTION 'invalid nonce succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    PERFORM set_config('kairem.tenant_id', tenant_b::text, true);
    IF EXISTS (SELECT FROM kairem.byok_keys) THEN
        RAISE EXCEPTION 'cross-tenant BYOK visibility';
    END IF;

    PERFORM set_config('kairem.tenant_id', tenant_a::text, true);
    UPDATE kairem.gateway_keys
    SET revoked_at = now()
    WHERE tenant_id = tenant_a AND key_id = shared_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected tenant_a gateway key update to succeed';
    END IF;
    PERFORM set_config('kairem.tenant_id', '', true);
    IF EXISTS (SELECT FROM kairem.gateway_keys) THEN
        RAISE EXCEPTION 'gateway_keys readable after clearing tenant context';
    END IF;
    IF EXISTS (SELECT FROM kairem.authenticate_gateway_key(sha256(uuid_send(tenant_a)))) THEN
        RAISE EXCEPTION 'revoked gateway key still authenticated';
    END IF;
END $$;
ROLLBACK;
