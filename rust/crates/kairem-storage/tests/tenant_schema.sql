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
    ledger_req_1 constant uuid := '00000000-0000-0000-0000-000000000101';
    ledger_req_2 constant uuid := '00000000-0000-0000-0000-000000000102';
    ledger_req_3 constant uuid := '00000000-0000-0000-0000-000000000103';
    ledger_req_4 constant uuid := '00000000-0000-0000-0000-000000000104';
    auth_tenant_id uuid;
    auth_principal_id uuid;
    persisted_cost bigint;
BEGIN
    IF (
        SELECT count(*)
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = 'kairem'
          AND c.relname IN ('tenants', 'memberships', 'gateway_keys', 'byok_keys', 'usage_ledger')
          AND c.relrowsecurity
          AND c.relforcerowsecurity
    ) <> 5 THEN
        RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY missing on tenant tables';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'kairem'
          AND tablename = 'usage_ledger'
          AND indexname = 'idx_usage_ledger_tenant_recorded'
          AND indexdef LIKE '%(tenant_id, recorded_at DESC)%'
    ) THEN
        RAISE EXCEPTION 'usage_ledger tenant_recorded index missing or malformed';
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
        OR EXISTS (SELECT FROM kairem.usage_ledger)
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
    -- Idempotent usage_ledger insert: duplicate request_id is ignored and preserves original cost.
    INSERT INTO kairem.usage_ledger (
        request_id, tenant_id, principal_id, model_id, provider_id,
        status_code, input_tokens, output_tokens, cost_micro_usd
    ) VALUES (
        ledger_req_1, tenant_a, tenant_a, 'gpt-5', 'openai', 200, 120, 45, 3500
    ) ON CONFLICT (request_id) DO NOTHING;
    INSERT INTO kairem.usage_ledger (
        request_id, tenant_id, principal_id, model_id, provider_id,
        status_code, input_tokens, output_tokens, cost_micro_usd
    ) VALUES (
        ledger_req_1, tenant_a, tenant_a, 'gpt-5-retry', 'openai', 200, 999, 999, 999999
    ) ON CONFLICT (request_id) DO NOTHING;
    SELECT cost_micro_usd INTO persisted_cost
    FROM kairem.usage_ledger
    WHERE request_id = ledger_req_1;
    IF (SELECT count(*) FROM kairem.usage_ledger) <> 1 OR persisted_cost <> 3500 THEN
        RAISE EXCEPTION 'usage_ledger ON CONFLICT DO NOTHING did not preserve original row';
    END IF;

    -- Append-only privilege enforcement: UPDATE and DELETE must fail for kairem_runtime.
    BEGIN
        UPDATE kairem.usage_ledger SET cost_micro_usd = 0 WHERE request_id = ledger_req_1;
        RAISE EXCEPTION 'usage_ledger UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        DELETE FROM kairem.usage_ledger WHERE request_id = ledger_req_1;
        RAISE EXCEPTION 'usage_ledger DELETE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    -- Cross-tenant INSERT blocked by RLS WITH CHECK.
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_2, tenant_b, tenant_b, 'gpt-5', 'openai', 200, 10, 10, 100
        );
        RAISE EXCEPTION 'cross-tenant usage_ledger insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    -- Failed subtransaction rollback leaves zero partial rows.
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_3, tenant_a, tenant_a, 'gpt-5', 'openai', 200, 10, 10, 100
        );
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_a, 'gpt-5', 'openai', 99, 10, 10, 100
        );
        RAISE EXCEPTION 'invalid usage_ledger status succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    IF EXISTS (SELECT FROM kairem.usage_ledger WHERE request_id = ledger_req_3) THEN
        RAISE EXCEPTION 'subtransaction rollback left partial usage_ledger row';
    END IF;

    -- Negative token/cost checks and composite membership FK on usage_ledger.
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_a, 'gpt-5', 'openai', 200, -1, 10, 100
        );
        RAISE EXCEPTION 'negative input_tokens succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_a, 'gpt-5', 'openai', 200, 10, -1, 100
        );
        RAISE EXCEPTION 'negative output_tokens succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_a, 'gpt-5', 'openai', 200, 10, 10, -1
        );
        RAISE EXCEPTION 'negative cost_micro_usd succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_a, 'gpt 5', 'openai', 200, 10, 10, 100
        );
        RAISE EXCEPTION 'whitespace model_id succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.usage_ledger (
            request_id, tenant_id, principal_id, model_id, provider_id,
            status_code, input_tokens, output_tokens, cost_micro_usd
        ) VALUES (
            ledger_req_4, tenant_a, tenant_b, 'gpt-5', 'openai', 200, 10, 10, 100
        );
        RAISE EXCEPTION 'cross-tenant principal FK succeeded on usage_ledger';
    EXCEPTION WHEN foreign_key_violation THEN NULL;
    END;

    -- Cross-tenant SELECT and request_id overwrite blocked under tenant_b context.
    PERFORM set_config('kairem.tenant_id', tenant_b::text, true);
    IF EXISTS (SELECT FROM kairem.usage_ledger) THEN
        RAISE EXCEPTION 'cross-tenant usage_ledger visibility';
    END IF;
    INSERT INTO kairem.usage_ledger (
        request_id, tenant_id, principal_id, model_id, provider_id,
        status_code, input_tokens, output_tokens, cost_micro_usd
    ) VALUES (
        ledger_req_1, tenant_b, tenant_b, 'gpt-5', 'openai', 200, 1, 1, 1
    ) ON CONFLICT (request_id) DO NOTHING;
    IF EXISTS (SELECT FROM kairem.usage_ledger) THEN
        RAISE EXCEPTION 'tenant_b inserted colliding request_id';
    END IF;

    PERFORM set_config('kairem.tenant_id', tenant_a::text, true);
    SELECT cost_micro_usd INTO persisted_cost
    FROM kairem.usage_ledger
    WHERE request_id = ledger_req_1;
    IF persisted_cost <> 3500 THEN
        RAISE EXCEPTION 'tenant_a usage_ledger row altered after cross-tenant collision';
    END IF;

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
