-- Durable, tenant-scoped settlement outbox for fail-closed paid reconciliation (ADR-006, I-03, I-10, I-17).

CREATE TABLE kairem.settlement_outbox (
    tenant_id uuid NOT NULL REFERENCES kairem.tenants,
    lease_id text NOT NULL CHECK (
        octet_length(lease_id) BETWEEN 1 AND 128
        AND lease_id !~ '[[:space:][:cntrl:]:]'
    ),
    provider_id text NOT NULL CHECK (
        octet_length(provider_id) BETWEEN 1 AND 128
        AND provider_id !~ '[[:space:][:cntrl:]:]'
    ),
    key_id text NOT NULL CHECK (
        octet_length(key_id) BETWEEN 1 AND 128
        AND key_id !~ '[[:space:][:cntrl:]:]'
    ),
    occurred_at_ms bigint NOT NULL CHECK (occurred_at_ms >= 0),
    reserved_micro_usd bigint NOT NULL CHECK (reserved_micro_usd >= 0),
    actual_micro_usd bigint NOT NULL CHECK (actual_micro_usd >= 0),
    budget_cap_micro_usd bigint CHECK (budget_cap_micro_usd IS NULL OR budget_cap_micro_usd > 0),
    estimated_tokens bigint NOT NULL CHECK (estimated_tokens >= 0),
    actual_tokens bigint NOT NULL CHECK (actual_tokens >= 0),
    outcome_code smallint NOT NULL CHECK (outcome_code IN (0, 1, 2)),
    failure_threshold integer NOT NULL CHECK (failure_threshold >= 1),
    cooldown_ms bigint NOT NULL CHECK (cooldown_ms >= 0),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'reconciled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    reconciled_at timestamptz,
    UNIQUE (tenant_id, lease_id),
    CHECK (
        (status = 'pending' AND reconciled_at IS NULL)
        OR (status = 'reconciled' AND reconciled_at IS NOT NULL)
    )
);

CREATE INDEX idx_settlement_outbox_tenant_pending
    ON kairem.settlement_outbox (tenant_id, created_at ASC)
    WHERE status = 'pending';

ALTER TABLE kairem.settlement_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE kairem.settlement_outbox FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_scope ON kairem.settlement_outbox
    TO kairem_runtime
    USING (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid);

-- Runtime may enqueue and reconcile status/reconciled_at only; billing columns are immutable and DELETE is forbidden (I-10, I-17).
GRANT SELECT, INSERT, UPDATE (status, reconciled_at) ON kairem.settlement_outbox TO kairem_runtime;
