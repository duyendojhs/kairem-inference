-- Run as the migration owner with CREATEROLE. The application login inherits
-- kairem_runtime, never the migration owner's privileges.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'kairem_runtime') THEN
        CREATE ROLE kairem_runtime NOLOGIN;
    END IF;
    IF EXISTS (
        SELECT FROM pg_roles WHERE rolname = 'kairem_runtime'
        AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolcanlogin)
    ) THEN
        RAISE EXCEPTION 'kairem_runtime must be an unprivileged group role';
    END IF;
END $$;

CREATE SCHEMA kairem;
REVOKE ALL ON SCHEMA kairem FROM PUBLIC;
GRANT USAGE ON SCHEMA kairem TO kairem_runtime;

CREATE TABLE kairem.tenants (
    tenant_id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE kairem.memberships (
    tenant_id uuid NOT NULL REFERENCES kairem.tenants,
    principal_id uuid NOT NULL,
    role_name text NOT NULL CHECK (role_name IN ('owner', 'admin', 'member')),
    PRIMARY KEY (tenant_id, principal_id)
);

CREATE TABLE kairem.gateway_keys (
    tenant_id uuid NOT NULL,
    key_id uuid NOT NULL,
    principal_id uuid NOT NULL,
    key_digest bytea NOT NULL UNIQUE CHECK (octet_length(key_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, key_id),
    FOREIGN KEY (tenant_id, principal_id) REFERENCES kairem.memberships
);

CREATE TABLE kairem.byok_keys (
    tenant_id uuid NOT NULL REFERENCES kairem.tenants,
    key_id uuid NOT NULL,
    provider_id text NOT NULL CHECK (btrim(provider_id) <> ''),
    kek_version integer NOT NULL CHECK (kek_version > 0),
    salt bytea NOT NULL CHECK (octet_length(salt) >= 16),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    -- The encrypted payload includes a 16-byte authentication tag.
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 16),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, key_id)
);

-- The gateway sets this transaction-local value from a verified identity.
-- PostgreSQL resets a local custom setting to an empty string on pool reuse.
DO $$
DECLARE
    resource text;
BEGIN
    FOREACH resource IN ARRAY ARRAY['tenants', 'memberships', 'gateway_keys', 'byok_keys'] LOOP
        EXECUTE format('ALTER TABLE kairem.%I ENABLE ROW LEVEL SECURITY', resource);
        EXECUTE format(
            $policy$CREATE POLICY tenant_scope ON kairem.%I TO kairem_runtime
                USING (tenant_id = NULLIF(current_setting('kairem.tenant_id', true), '')::uuid)$policy$,
            resource
        );
    END LOOP;
END $$;

GRANT SELECT ON kairem.tenants, kairem.memberships TO kairem_runtime;
GRANT SELECT, INSERT, UPDATE (revoked_at) ON kairem.gateway_keys, kairem.byok_keys TO kairem_runtime;
