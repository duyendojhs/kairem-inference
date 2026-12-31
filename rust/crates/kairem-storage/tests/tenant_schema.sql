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
BEGIN
    IF EXISTS (SELECT FROM kairem.tenants) THEN
        RAISE EXCEPTION 'tenant access without a verified context';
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
END $$;
ROLLBACK;
