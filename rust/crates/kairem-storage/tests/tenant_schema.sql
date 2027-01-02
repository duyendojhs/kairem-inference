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
    persisted_outbox_actual bigint;
    persisted_outbox_status text;
BEGIN
    IF (
        SELECT count(*)
        FROM pg_class AS c
        JOIN pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = 'kairem'
          AND c.relname IN (
              'tenants',
              'memberships',
              'gateway_keys',
              'byok_keys',
              'usage_ledger',
              'audit_chain',
              'settlement_outbox'
          )
          AND c.relrowsecurity
          AND c.relforcerowsecurity
    ) <> 7 THEN
        RAISE EXCEPTION 'FORCE ROW LEVEL SECURITY missing on tenant tables';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'kairem'
          AND tablename = 'settlement_outbox'
          AND indexname = 'idx_settlement_outbox_tenant_pending'
          AND indexdef LIKE '%(tenant_id, created_at)%'
          AND indexdef LIKE '%WHERE (status = ''pending''::text)%'
    ) THEN
        RAISE EXCEPTION 'settlement_outbox pending partial index missing or malformed';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM pg_indexes
        WHERE schemaname = 'kairem'
          AND tablename = 'audit_chain'
          AND indexname = 'idx_audit_chain_tenant_seq'
          AND indexdef LIKE '%(tenant_id, seq_no DESC)%'
    ) THEN
        RAISE EXCEPTION 'audit_chain tenant_seq index missing or malformed';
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
    IF has_function_privilege('public', 'kairem.list_pending_outbox_tenants(integer)', 'EXECUTE') THEN
        RAISE EXCEPTION 'PUBLIC must not have EXECUTE on list_pending_outbox_tenants';
    END IF;
    IF EXISTS (SELECT FROM kairem.tenants)
        OR EXISTS (SELECT FROM kairem.gateway_keys)
        OR EXISTS (SELECT FROM kairem.usage_ledger)
        OR EXISTS (SELECT FROM kairem.audit_chain)
        OR EXISTS (SELECT FROM kairem.settlement_outbox)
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

    -- Append-only global linear audit_chain across tenants (ADR-009, I-03, I-10).
    INSERT INTO kairem.audit_chain (
        seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
        target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
    ) VALUES (
        1, tenant_a, sha256('t-a'::bytea), sha256('p-a'::bytea), 'byok.create',
        shared_id, 1, 1000, decode(repeat('00', 32), 'hex'), sha256('mac-1'::bytea)
    );

    -- Reject gap (seq_no = 4), wrong prev_mac, UPDATE, DELETE, and cross-tenant INSERT.
    BEGIN
        INSERT INTO kairem.audit_chain (
            seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
            target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
        ) VALUES (
            4, tenant_a, sha256('t-a'::bytea), sha256('p-a'::bytea), 'byok.revoke',
            shared_id, 1, 1001, sha256('mac-1'::bytea), sha256('mac-gap'::bytea)
        );
        RAISE EXCEPTION 'audit_chain gap insert succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.audit_chain (
            seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
            target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
        ) VALUES (
            2, tenant_a, sha256('t-a'::bytea), sha256('p-a'::bytea), 'byok.revoke',
            shared_id, 1, 1002, sha256('wrong-prev'::bytea), sha256('mac-bad-prev'::bytea)
        );
        RAISE EXCEPTION 'audit_chain wrong prev_mac insert succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE kairem.audit_chain SET event_kind = 'tampered' WHERE seq_no = 1;
        RAISE EXCEPTION 'audit_chain UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        DELETE FROM kairem.audit_chain WHERE seq_no = 1;
        RAISE EXCEPTION 'audit_chain DELETE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.audit_chain (
            seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
            target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
        ) VALUES (
            2, tenant_b, sha256('t-b'::bytea), sha256('p-b'::bytea), 'byok.create',
            shared_id, 1, 1003, sha256('mac-1'::bytea), sha256('mac-cross'::bytea)
        );
        RAISE EXCEPTION 'cross-tenant audit_chain insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    -- Switch to tenant_b: cannot see tenant_a's row, yet appends seq_no = 2 linked to seq_no = 1.
    PERFORM set_config('kairem.tenant_id', tenant_b::text, true);
    IF EXISTS (SELECT FROM kairem.audit_chain) THEN
        RAISE EXCEPTION 'cross-tenant audit_chain visibility';
    END IF;
    INSERT INTO kairem.audit_chain (
        seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
        target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
    ) VALUES (
        2, tenant_b, sha256('t-b'::bytea), sha256('p-b'::bytea), 'policy.update',
        shared_id, 1, 2000, sha256('mac-1'::bytea), sha256('mac-2'::bytea)
    );
    IF (SELECT count(*) FROM kairem.audit_chain) <> 1 THEN
        RAISE EXCEPTION 'tenant_b should see only its own audit_chain row';
    END IF;

    PERFORM set_config('kairem.tenant_id', tenant_a::text, true);
    IF (SELECT count(*) FROM kairem.audit_chain) <> 1 THEN
        RAISE EXCEPTION 'tenant_a should see only its own audit_chain row';
    END IF;

    -- Durable settlement_outbox: idempotent ON CONFLICT, RLS isolation, UPDATE allowed, DELETE denied.
    INSERT INTO kairem.settlement_outbox (
        tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
        reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
        estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms
    ) VALUES (
        tenant_a, 'lease-outbox-1', 'openai', 'paid-1', 1700000000000,
        2000, 1500, 5000, 1500, 1250, 0, 3, 10000
    ) ON CONFLICT (tenant_id, lease_id) DO NOTHING;

    INSERT INTO kairem.settlement_outbox (
        tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
        reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
        estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms
    ) VALUES (
        tenant_a, 'lease-outbox-1', 'openai', 'paid-1', 1700000000000,
        2000, 999999, 5000, 1500, 999999, 0, 3, 10000
    ) ON CONFLICT (tenant_id, lease_id) DO NOTHING;

    SELECT actual_micro_usd, status
    INTO persisted_outbox_actual, persisted_outbox_status
    FROM kairem.settlement_outbox
    WHERE tenant_id = tenant_a AND lease_id = 'lease-outbox-1';
    IF (SELECT count(*) FROM kairem.settlement_outbox) <> 1
        OR persisted_outbox_actual <> 1500
        OR persisted_outbox_status <> 'pending'
    THEN
        RAISE EXCEPTION 'settlement_outbox ON CONFLICT DO NOTHING did not preserve original row';
    END IF;

    -- Non-negative CHECK and status CHECK constraints enforced.
    BEGIN
        INSERT INTO kairem.settlement_outbox (
            tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
            reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
            estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms
        ) VALUES (
            tenant_a, 'lease-neg', 'openai', 'paid-1', 1700000000000,
            2000, -1, 5000, 1500, 1250, 0, 3, 10000
        );
        RAISE EXCEPTION 'negative settlement_outbox actual_micro_usd succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        INSERT INTO kairem.settlement_outbox (
            tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
            reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
            estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms, status
        ) VALUES (
            tenant_a, 'lease-bad-status', 'openai', 'paid-1', 1700000000000,
            2000, 1500, 5000, 1500, 1250, 0, 3, 10000, 'invalid'
        );
        RAISE EXCEPTION 'invalid settlement_outbox status succeeded';
    EXCEPTION WHEN check_violation THEN NULL;
    END;

    -- Cross-tenant INSERT blocked by RLS WITH CHECK.
    BEGIN
        INSERT INTO kairem.settlement_outbox (
            tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
            reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
            estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms
        ) VALUES (
            tenant_b, 'lease-outbox-b', 'openai', 'paid-1', 1700000000000,
            2000, 1500, 5000, 1500, 1250, 0, 3, 10000
        );
        RAISE EXCEPTION 'cross-tenant settlement_outbox insert succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    -- DELETE strictly denied for kairem_runtime.
    BEGIN
        DELETE FROM kairem.settlement_outbox WHERE lease_id = 'lease-outbox-1';
        RAISE EXCEPTION 'settlement_outbox DELETE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;

    -- Tenant B cannot see or update Tenant A's outbox row, and can insert its own same lease_id.
    PERFORM set_config('kairem.tenant_id', tenant_b::text, true);
    IF EXISTS (SELECT FROM kairem.settlement_outbox) THEN
        RAISE EXCEPTION 'cross-tenant settlement_outbox visibility';
    END IF;
    UPDATE kairem.settlement_outbox
    SET status = 'reconciled', reconciled_at = now()
    WHERE tenant_id = tenant_a AND lease_id = 'lease-outbox-1';
    IF FOUND THEN
        RAISE EXCEPTION 'cross-tenant settlement_outbox UPDATE succeeded';
    END IF;
    INSERT INTO kairem.settlement_outbox (
        tenant_id, lease_id, provider_id, key_id, occurred_at_ms,
        reserved_micro_usd, actual_micro_usd, budget_cap_micro_usd,
        estimated_tokens, actual_tokens, outcome_code, failure_threshold, cooldown_ms
    ) VALUES (
        tenant_b, 'lease-outbox-1', 'openai', 'paid-1', 1700000000000,
        1000, 800, 5000, 1000, 800, 0, 3, 10000
    ) ON CONFLICT (tenant_id, lease_id) DO NOTHING;
    IF (SELECT count(*) FROM kairem.settlement_outbox) <> 1 THEN
        RAISE EXCEPTION 'tenant_b should see only its own settlement_outbox row';
    END IF;

    -- Restart-safe SECURITY DEFINER tenant discovery returns only pending tenant_ids
    -- even with kairem.tenant_id unset, without exposing cross-tenant billing rows.
    PERFORM set_config('kairem.tenant_id', '', true);
    IF EXISTS (SELECT FROM kairem.settlement_outbox) THEN
        RAISE EXCEPTION 'settlement_outbox readable without verified tenant context';
    END IF;
    IF (
        SELECT array_agg(t.tenant_id ORDER BY t.tenant_id)
        FROM kairem.list_pending_outbox_tenants(10) AS t
    ) IS DISTINCT FROM ARRAY[tenant_a, tenant_b] THEN
        RAISE EXCEPTION 'list_pending_outbox_tenants did not return expected pending tenants';
    END IF;

    -- Tenant A cannot mutate immutable billing columns (column-scoped UPDATE grant),
    -- while transitioning status/reconciled_at succeeds.
    PERFORM set_config('kairem.tenant_id', tenant_a::text, true);
    BEGIN
        UPDATE kairem.settlement_outbox
        SET actual_micro_usd = 0
        WHERE tenant_id = tenant_a AND lease_id = 'lease-outbox-1';
        RAISE EXCEPTION 'settlement_outbox immutable column UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    UPDATE kairem.settlement_outbox
    SET status = 'reconciled', reconciled_at = now()
    WHERE tenant_id = tenant_a AND lease_id = 'lease-outbox-1';
    IF NOT FOUND THEN
        RAISE EXCEPTION 'expected tenant_a settlement_outbox reconcile UPDATE to succeed';
    END IF;
    SELECT status INTO persisted_outbox_status
    FROM kairem.settlement_outbox
    WHERE tenant_id = tenant_a AND lease_id = 'lease-outbox-1';
    IF persisted_outbox_status <> 'reconciled' THEN
        RAISE EXCEPTION 'settlement_outbox status did not transition to reconciled';
    END IF;
    IF (
        SELECT array_agg(t.tenant_id ORDER BY t.tenant_id)
        FROM kairem.list_pending_outbox_tenants(10) AS t
    ) IS DISTINCT FROM ARRAY[tenant_b] THEN
        RAISE EXCEPTION 'list_pending_outbox_tenants still included reconciled tenant_a';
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

RESET ROLE;
SET LOCAL ROLE kairem_auditor;
DO $$
DECLARE
    tenant_a constant uuid := '00000000-0000-0000-0000-000000000001';
    shared_id constant uuid := '00000000-0000-0000-0000-000000000003';
BEGIN
    IF (SELECT count(*) FROM kairem.audit_chain) <> 2 THEN
        RAISE EXCEPTION 'kairem_auditor must read all 2 global audit_chain rows';
    END IF;
    BEGIN
        INSERT INTO kairem.audit_chain (
            seq_no, tenant_id, tenant_ref, principal_ref, event_kind,
            target_id, hmac_key_version, occurred_at_ms, prev_mac, entry_mac
        ) VALUES (
            3, tenant_a, sha256('t-a'::bytea), sha256('p-a'::bytea), 'auditor.write',
            shared_id, 1, 3000, sha256('mac-2'::bytea), sha256('mac-3'::bytea)
        );
        RAISE EXCEPTION 'kairem_auditor INSERT succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE kairem.audit_chain SET event_kind = 'tampered' WHERE seq_no = 1;
        RAISE EXCEPTION 'kairem_auditor UPDATE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        DELETE FROM kairem.audit_chain WHERE seq_no = 1;
        RAISE EXCEPTION 'kairem_auditor DELETE succeeded';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END $$;
ROLLBACK;
