# ADR-005: Multi-Tenant Isolation & BYOK Envelope Encryption

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-02`, `I-03`, `I-18`, `I-19`

## Context

Kairem hosts multiple tenants sharing gateway infrastructure while managing Bring-Your-Own-Key (BYOK) credentials for upstream AI providers. Any flaw in tenant identity derivation or secret storage risks cross-tenant privilege escalation or mass credential compromise from a database snapshot.

## Decision

1. **Strict Multi-Tenant Isolation (`I-03`):** `tenant_id` MUST be derived exclusively from the cryptographically verified authentication token or gateway API key. Client-supplied headers (`X-Tenant-ID`), query parameters, and request body fields are never trusted as tenant identity. Every PostgreSQL query, Redis key prefix, routing snapshot lookup, and key-pool scope binds to this verified `tenant_id`.
2. **Gateway API Key Verification:** Store only keyed HMAC-SHA256 digests (with server-side secret pepper) of gateway API keys; verify incoming tokens in constant time with zero plaintext persistence.
3. **BYOK Envelope Encryption:**
   - Derive a unique per-secret Data Encryption Key (DEK) via **`HKDF-SHA256(master_kek, tenant_id || per_secret_random_salt)`** so each stored secret supports independent cryptographic erasure.
   - Encrypt each upstream BYOK secret using **`AES-256-GCM`** with a fresh 96-bit CSPRNG nonce and Associated Authenticated Data (AAD) binding **`(tenant_id, provider_id, key_id, kek_version)`**, preventing cross-tenant, cross-provider, and same-tenant cross-row ciphertext transplant.
   - Wrap all decrypted secret buffers in `zeroize::Zeroizing<T>` so plaintext key bytes are scrubbed from RAM immediately on drop (`I-02`).

## Alternatives Rejected

- **Single shared static AES key without tenant AAD:** Allows cross-tenant ciphertext transplant attacks if DB rows are tampered with.
- **Plaintext or base64-encoded provider keys in PostgreSQL:** Exposes all customer provider keys on backup or SQL leakage.
- **Per-request Argon2/bcrypt on API keys:** Violates hot-path latency budgets (`I-19`); high-entropy random API keys are safely authenticated with keyed HMAC-SHA256.

## Consequences

- **Positive:** Database compromise yields zero usable API or BYOK secrets; tenant-bound AAD cryptographically enforces `I-03` at rest.
- **Trade-off:** Root KEK rotation requires an asynchronous envelope re-encryption workflow; memory-scrubbing wrappers require disciplined zero-copy handling to avoid accidental `String` clones.

## Verification Gate

- Cross-tenant integration tests verifying spoofed tenant headers/IDs cannot access or mutate another tenant's policies or keys (`I-03`).
- Crypto test suite asserting `AES-256-GCM` decryption fails when ciphertext, nonce, salt, or AAD `(tenant_id, provider_id, key_id, kek_version)` is altered, verifying `zeroize` drop scrubbing (`I-02`) and constant-time HMAC lookup within `I-19` latency bounds.
