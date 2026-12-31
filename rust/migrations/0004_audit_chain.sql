-- Append-only, tamper-evident keyed HMAC-SHA256 audit chain (ADR-009, I-01, I-02, I-03, I-10).

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kairem_auditor') THEN
        CREATE ROLE kairem_auditor NOLOGIN;
    END IF;
    IF EXISTS (
        SELECT FROM pg_roles WHERE rolname = 'kairem_auditor'
        AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolcanlogin)
    ) THEN
        RAISE EXCEPTION 'kairem_auditor must be an unprivileged group role';
    END IF;
END $$;

GRANT USAGE ON SCHEMA kairem TO kairem_auditor;

CREATE TABLE kairem.audit_chain (
    seq_no bigint PRIMARY KEY CHECK (seq_no > 0),
    tenant_id uuid NOT NULL,
    tenant_ref bytea NOT NULL CHECK (octet_length(tenant_ref) = 32),
    principal_ref bytea NOT NULL CHECK (octet_length(principal_ref) = 32),
    event_kind text NOT NULL CHECK (
        octet_length(event_kind) BETWEEN 1 AND 64
        AND event_kind !~ '[[:space:][:cntrl:]]'
    ),
    target_id uuid NOT NULL,
    hmac_key_version integer NOT NULL CHECK (hmac_key_version > 0),
    occurred_at_ms bigint NOT NULL CHECK (occurred_at_ms >= 0),
    prev_mac bytea NOT NULL CHECK (octet_length(prev_mac) = 32),
    entry_mac bytea NOT NULL UNIQUE CHECK (octet_length(entry_mac) = 32),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (seq_no = 1 AND prev_mac = decode(repeat('00', 32), 'hex'))
        OR (seq_no > 1 AND prev_mac <> decode(repeat('00', 32), 'hex'))
    )
);

CREATE INDEX idx_audit_chain_tenant_seq
    ON kairem.audit_chain (tenant_id, seq_no DESC);

CREATE FUNCTION kairem.enforce_audit_chain_insert()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    expected_seq bigint;
    expected_prev_mac bytea;
BEGIN
    -- Serialize audit chain appends globally across tenants to prevent gaps or forks.
    PERFORM pg_catalog.pg_advisory_xact_lock(74740004);

    SELECT a.seq_no + 1, a.entry_mac
    INTO expected_seq, expected_prev_mac
    FROM kairem.audit_chain AS a
    ORDER BY a.seq_no DESC
    LIMIT 1;

    IF NOT FOUND THEN
        expected_seq := 1;
        expected_prev_mac := pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
    END IF;

    IF NEW.seq_no <> expected_seq THEN
        RAISE EXCEPTION 'kairem.audit_chain seq_no must equal % (got %)', expected_seq, NEW.seq_no
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.prev_mac <> expected_prev_mac THEN
        RAISE EXCEPTION 'kairem.audit_chain prev_mac does not match head at seq_no %', expected_seq - 1
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION kairem.enforce_audit_chain_insert() FROM PUBLIC;

CREATE FUNCTION kairem.forbid_audit_chain_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'kairem.audit_chain is append-only'
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

REVOKE ALL ON FUNCTION kairem.forbid_audit_chain_mutation() FROM PUBLIC;

CREATE TRIGGER trg_audit_chain_enforce_insert
    BEFORE INSERT ON kairem.audit_chain
    FOR EACH ROW
    EXECUTE FUNCTION kairem.enforce_audit_chain_insert();

CREATE TRIGGER trg_audit_chain_forbid_mutation
    BEFORE UPDATE OR DELETE ON kairem.audit_chain
    FOR EACH ROW
    EXECUTE FUNCTION kairem.forbid_audit_chain_mutation();

ALTER TABLE kairem.audit_chain ENABLE ROW LEVEL SECURITY;
ALTER TABLE kairem.audit_chain FORCE ROW LEVEL SECURITY;

-- Under FORCE RLS, a non-superuser migration owner needs SELECT on kairem.audit_chain
-- so the SECURITY DEFINER insert trigger can read the previous global chain head.
CREATE POLICY migration_owner_chain_check ON kairem.audit_chain
    FOR SELECT
    TO CURRENT_USER
    USING (true);

CREATE POLICY tenant_scope ON kairem.audit_chain
    TO kairem_runtime
    USING (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid);

CREATE POLICY auditor_read_only ON kairem.audit_chain
    FOR SELECT
    TO kairem_auditor
    USING (true);

-- Append-only runtime grant (no UPDATE/DELETE) and strictly read-only auditor grant.
GRANT SELECT, INSERT ON kairem.audit_chain TO kairem_runtime;
GRANT SELECT ON kairem.audit_chain TO kairem_auditor;
