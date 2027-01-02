-- Restart-safe, least-privilege tenant discovery for pending settlement_outbox rows
-- under FORCE ROW LEVEL SECURITY (ADR-006, I-03, I-17).

-- Under FORCE ROW LEVEL SECURITY, a non-superuser migration owner also requires
-- an explicit SELECT policy on kairem.settlement_outbox so the SECURITY DEFINER
-- function below can return pending tenant_ids without exposing billing columns.
-- kairem_runtime never inherits the migration owner and remains strictly bound
-- to tenant_scope.
CREATE POLICY migration_owner_outbox_tenant_discovery ON kairem.settlement_outbox
    FOR SELECT
    TO CURRENT_USER
    USING (true);

CREATE OR REPLACE FUNCTION kairem.list_pending_outbox_tenants(p_limit integer)
RETURNS TABLE (tenant_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, kairem
AS $$
    SELECT DISTINCT so.tenant_id
    FROM kairem.settlement_outbox AS so
    WHERE so.status = 'pending'
    ORDER BY so.tenant_id ASC
    LIMIT GREATEST(1, LEAST(p_limit, 1000));
$$;

REVOKE ALL ON FUNCTION kairem.list_pending_outbox_tenants(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kairem.list_pending_outbox_tenants(integer) TO kairem_runtime;
