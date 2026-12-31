---
name: security-threat-audit
description: "STRIDE and Zero-Trust security audit covering ZPR, zero secret leaks, tenant isolation, SSRF pinning, BYOK crypto, mTLS, and fail-closed spend."
---

# STRIDE & Zero-Trust Security Audit (`I-01..I-04`, `I-10`, `I-11`, `I-17`)

Execute this audit on every change touching authentication, cryptography, outbound HTTP, storage, logging, or billing.

## 1. STRIDE Boundary Checklist
Evaluate **Spoofing, Tampering, Repudiation, Information Disclosure, DoS, and Elevation of Privilege** at every trust boundary (edge -> gateway -> Postgres/Redis -> upstream/local node).

## 2. Privacy, Secrets & Tenant Isolation
1. **Zero-Prompt-Retention (`I-01`):** Prove prompts, completions, tool payloads, and embeddings stay in volatile RAM only—zero DB, log, metric, or trace writes unless explicit tenant opt-in encrypted trace is active.
2. **Zero Secret Leaks (`I-02`):** Verify `zeroize` scrubbing on decrypted keys and redaction of `Authorization`, `x-api-key`, `sk-*`, BYOK keys, and node tokens across logs, error bodies, and panics.
3. **Tenant Isolation (`I-03`, `I-18`):** Derive `tenant_id` strictly from verified auth tokens or mTLS identity—never from request body, query params, or untrusted headers. Confirm every SQL query and Redis key is tenant-scoped.

## 3. Network & SSRF Defense-in-Depth (`I-04`, `I-11`)
1. **SSRF 9-Range Blocklist + IP Pinning (`I-04`):** Enforce HTTPS/port allowlist, **connect-time validated IP pinning** (blocks DNS-rebinding TOCTOU), and re-validation on every HTTP redirect hop. Block: `0.0.0.0/8`, `::`, `::ffff:0:0/96`, loopback, RFC1918, link-local/metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT, IPv6 ULA, and multicast/reserved (`224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `ff00::/8`).
2. **Local Node mTLS (`I-11`):** Confirm `kairem-node` initiates strictly outbound mutually authenticated TLS with zero inbound listening ports and revocable least-privilege tokens.

## 4. Cryptography, Audit & Fail-Closed Spend
- **BYOK Vault (`ADR-005`):** Verify AES-256-GCM + HKDF-SHA256 per-secret DEK + AAD `(tenant_id, provider_id, key_id, kek_version)` with fresh 96-bit nonces.
- **Audit Chain (`I-10`):** Verify idempotent `request_id` ledger writes and keyed HMAC-SHA256 (`KAIREM_AUDIT_HMAC_SECRET`) signed head anchors.
- **Zero Unintended Spend (`I-17`):** Prove `strict-free` never falls over to paid keys and `free-then-paid`/`paid-only` execute atomic pre-flight reservation that fails closed when Redis or cap config is unavailable.
