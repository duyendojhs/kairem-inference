-- Harden tenant tables with FORCE ROW LEVEL SECURITY, add the active BYOK
-- lookup index, and expose a minimal SECURITY DEFINER pre-auth key lookup.

DO $$
DECLARE
    resource text;
BEGIN
    FOREACH resource IN ARRAY ARRAY['tenants', 'memberships', 'gateway_keys', 'byok_keys'] LOOP
        EXECUTE format('ALTER TABLE kairem.%I FORCE ROW LEVEL SECURITY', resource);
    END LOOP;
END $$;

CREATE INDEX idx_byok_keys_active_provider
    ON kairem.byok_keys (tenant_id, provider_id)
    WHERE revoked_at IS NULL;

-- Under FORCE ROW LEVEL SECURITY, a non-superuser migration owner also requires
-- an explicit SELECT policy on kairem.gateway_keys so the SECURITY DEFINER
-- lookup function below can read key digests before kairem.tenant_id is set.
-- kairem_runtime never inherits the migration owner and remains strictly bound
-- to tenant_scope.
CREATE POLICY migration_owner_auth_lookup ON kairem.gateway_keys
    FOR SELECT
    TO CURRENT_USER
    USING (true);

CREATE FUNCTION kairem.authenticate_gateway_key(p_key_digest bytea)
RETURNS TABLE (tenant_id uuid, principal_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT gk.tenant_id, gk.principal_id
    FROM kairem.gateway_keys AS gk
    WHERE p_key_digest IS NOT NULL
      AND octet_length(p_key_digest) = 32
      AND gk.key_digest = p_key_digest
      AND gk.revoked_at IS NULL
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION kairem.authenticate_gateway_key(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kairem.authenticate_gateway_key(bytea) TO kairem_runtime;
