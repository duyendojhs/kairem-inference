# Privacy Charter — Kairem Universal AI Inference Mesh

This charter defines how Kairem (`kairem.com`, `app.kairem.com`, `api.kairem.com`) handles inference payloads, operational metadata, and tenant credentials in accordance with `docs/BUILD-CONTRACT.md` (`I-01`, `I-02`, `I-03`, `I-10`, `I-11`, `I-17`, `I-18`).

## 1. Data Classification & Default Handling

| Data Class | Default Persistence | Retention | Protection |
| :--- | :--- | :--- | :--- |
| Prompts, completions, tool payloads, embeddings | **None** (volatile memory only, `I-01`) | `0s` post-response | TLS in transit; never logged or written to disk |
| Usage & cost ledger metadata | PostgreSQL 16 (`I-10`) | Tenant billing lifecycle | Tenant-scoped (`I-03`), idempotent per `request_id` |
| Security & billing audit log | PostgreSQL 16 (`I-10`) | Compliance window | Keyed HMAC-SHA256 (`KAIREM_AUDIT_HMAC_SECRET`) chain + signed head anchor, metadata only |
| Opt-in encrypted traces | Disabled by default | Explicit tenant TTL | AES-256-GCM + HKDF-SHA256 tenant-scoped encryption |
| Tenant BYOK provider keys | PostgreSQL 16 (`I-02`, `I-18`) | Until revoked/deleted | AES-256-GCM + HKDF-SHA256 + `zeroize` in RAM |

## 2. Zero-Prompt-Retention (ZPR) by Default (`I-01`)

- **Transient In-Memory Processing:** Prompts, system instructions, chat history, tool arguments, model completions, thinking/reasoning blocks, and embeddings are processed strictly in RAM during request transit and never written to PostgreSQL, Redis, disk, logs, or analytics by default.
- **Redacted Observability:** Structured logs, metrics, and error payloads strip request/response bodies and all secret material (`I-02`).

## 3. Metadata-Only Usage & Audit Ledger (`I-10`)

To guarantee deterministic billing, atomic budget enforcement (`I-17`), and auditability, Kairem records **metadata-only** fields per request:
- `request_id`, `tenant_id`, UTC timestamp, ingress protocol, routed provider/model, and key-pool tier (`free` or `paid`).
- Input, output, and cached token counts; computed cost; TTFT and total latency; HTTP status and error category.
- Keyed **HMAC-SHA256** (`KAIREM_AUDIT_HMAC_SECRET`) audit hash-chain links with a signed head anchor for key-lifecycle, quota, and administrative events.

## 4. Opt-In Encrypted Trace Storage

- Tenants requiring prompt/completion debugging may explicitly opt into **Encrypted Trace Storage** per workspace or routing policy.
- Stored traces are encrypted at rest with tenant-derived keys, strictly bound to a configurable retention TTL with automated expiry purge, and can be disabled or immediately purged at any time.

## 5. Tenant Data Deletion & Cryptographic Erasure

- Tenants may revoke or delete BYOK keys, opt-in trace buckets, or entire workspaces via `app.kairem.com` or the control-plane API.
- Key deletion removes ciphertext and destroys the **per-secret random salt/DEK** (cryptographic erasure), permanently rendering derived key material irrecoverable; opt-in traces are hard-deleted with zero soft-delete retention.
- Upon workspace deletion, retained metadata-only billing and keyed HMAC-SHA256 audit chain entries undergo **`tenant_id` tombstoning/pseudonymization** and are kept solely for financial reconciliation and tamper-evidence verification, containing zero prompt content or secrets.

## 6. No Third-Party Key or Data Sharing (`I-02`, `I-18`)

- Tenant BYOK keys are strictly isolated per tenant and used exclusively to authenticate upstream inference requests explicitly permitted by that tenant's routing policy.
- Kairem never sells, rents, cross-pools, or shares tenant BYOK keys or inference payloads with other tenants, model trainers, or external third parties.
- Requests routed to third-party cloud providers follow that provider's data-handling terms; tenants requiring strict data residency should route to self-hosted `kairem-node` instances (`I-11`).

## 7. Contact

For privacy inquiries, data-deletion verification, or compliance requests, contact `hello@kairem.com`.
