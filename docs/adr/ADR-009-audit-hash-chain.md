# ADR-009: Tamper-Evident Usage Ledger & Keyed Audit Hash Chain

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-10`

## Context

Kairem tracks tenant token spend, BYOK key mutations, and policy changes across async batched writers and crash-recovery replays. Naive billing tables risk double-charging on retries, while unkeyed or mutable audit logs can be silently altered by an attacker who gains PostgreSQL write access.

## Decision

1. **Idempotent Usage Ledger:** Persist every billable inference event in PostgreSQL 16 keyed by unique `request_id` using **`ON CONFLICT (request_id) DO NOTHING`** so retry replays and WAL recovery flushes remain strictly idempotent (`I-10`).
2. **Append-Only Keyed HMAC-SHA256 Audit Chain:** Link security and billing audit records sequentially using **`entry_mac = HMAC-SHA256(KAIREM_AUDIT_HMAC_SECRET, prev_mac || canonical_record_bytes)`** enforced by append-only DB roles (no `UPDATE`/`DELETE` grants for runtime writers). Canonical record bytes explicitly include **`seq_no`** and **`hmac_key_version`**, and the genesis entry binds **`prev_mac` to `32` zero bytes**.
3. **Signed Head Anchor (Separated Key):** Periodically emit and persist a signed head anchor `(seq_no, head_mac, timestamp, anchor_sig)` using a **dedicated anchor signing key strictly separated from `KAIREM_AUDIT_HMAC_SECRET`** and store it in an independent verification sink so offline auditors can detect truncation or full-table replay.
4. **Pseudonymized Tenant Tombstones:** Upon tenant deletion or GDPR erasure, replace tenant PII references with deterministic **pseudonymized `tenant_id` tombstones** rather than deleting ledger/audit rows, preserving cryptographic chain continuity without retaining deleted tenant data.

## Alternatives Rejected

- **Unkeyed SHA-256 hash chain:** An attacker with DB write privileges can modify historical rows and recompute all downstream hashes undetected.
- **Mutable audit/usage rows with soft-delete flags:** Violates non-repudiation and complicates forensic reconciliation.
- **External blockchain/managed ledger service:** Adds unwarranted latency, cost, and external availability dependencies.

## Consequences

- **Positive:** Guarantees exact-once billing attribution and offline-verifiable tamper detection without hot-path overhead.
- **Trade-off:** `KAIREM_AUDIT_HMAC_SECRET` rotation requires versioned key IDs (`hmac_key_version`) embedded in canonical chain inputs.

## Verification Gate

- Offline audit-chain verifier test proving valid chains pass while single-byte edits, row deletions, or reordering fail; idempotency test asserting duplicate `request_id` commits once; erasure test verifying pseudonymized tombstones keep chain validation green (`I-10`).
