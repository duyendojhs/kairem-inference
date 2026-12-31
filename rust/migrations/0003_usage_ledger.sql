-- Append-only, tenant-scoped, idempotent usage ledger (ADR-006, ADR-009, I-01, I-03, I-10).

CREATE TABLE kairem.usage_ledger (
    request_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES kairem.tenants,
    principal_id uuid NOT NULL,
    model_id text NOT NULL CHECK (
        octet_length(model_id) BETWEEN 1 AND 128
        AND model_id !~ '[[:space:][:cntrl:]]'
    ),
    provider_id text NOT NULL CHECK (
        octet_length(provider_id) BETWEEN 1 AND 128
        AND provider_id !~ '[[:space:][:cntrl:]]'
    ),
    status_code smallint NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    input_tokens bigint NOT NULL CHECK (input_tokens >= 0),
    output_tokens bigint NOT NULL CHECK (output_tokens >= 0),
    cost_micro_usd bigint NOT NULL CHECK (cost_micro_usd >= 0),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES kairem.memberships
);

CREATE INDEX idx_usage_ledger_tenant_recorded
    ON kairem.usage_ledger (tenant_id, recorded_at DESC);

ALTER TABLE kairem.usage_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE kairem.usage_ledger FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_scope ON kairem.usage_ledger
    TO kairem_runtime
    USING (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid);

-- Append-only runtime grant: strictly no UPDATE or DELETE (ADR-009, I-10).
GRANT SELECT, INSERT ON kairem.usage_ledger TO kairem_runtime;
