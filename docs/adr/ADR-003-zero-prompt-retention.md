# ADR-003: Zero-Prompt-Retention by Default

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-01`, `I-02`

## Context

Enterprise and developer workloads transmit proprietary source code, credentials, and personal data inside prompts and completions. Logging or caching raw inference payloads by default creates severe breach exposure, regulatory liability, and cross-tenant leakage risk.

## Decision

1. **Zero-Prompt-Retention Default (`I-01`):** Kairem MUST NOT persist, log, index, or cache plaintext prompt text, completion text, tool inputs/outputs, or user PII across disks, PostgreSQL, Redis, stdout/stderr, metrics labels, or error responses.
2. **Redacting Tracing Visitor (`I-02`):** Wrap all `tracing` subscribers in a mandatory redacting field visitor in `kairem-security` that scrubs authorization headers, API keys, and disallowed body/message fields prior to formatting or export.
3. **Metadata-Only Default Telemetry:** Standard logs and ledger records capture strictly non-content telemetry: request ID, verified `tenant_id`, canonical model, provider/key ID, token counts, HTTP status, latency, and routing decision metadata.
4. **Opt-In Encrypted Traces Only:** Tenants requiring payload inspection for debugging or evals must explicitly opt in per policy. Captured traces are envelope-encrypted under the tenant's key (ADR-005), bounded by a short mandatory TTL, and recorded in the audit log.

## Alternatives Rejected

- **Log-then-scrub pipelines:** Leaves plaintext prompts exposed in memory buffers, local log files, or upstream collectors prior to scrubbing.
- **Plaintext Redis semantic/response caching:** Violates `I-01` and introduces cross-tenant data residency risks.
- **Opt-out privacy:** Unsafe default that leaks customer data upon misconfiguration.

## Consequences

- **Positive:** Minimizes breach blast radius, simplifies GDPR/SOC2 posture, and enforces privacy at the architecture layer.
- **Trade-off:** Troubleshooting prompt-specific upstream failures requires correlation IDs or temporary tenant-authorized encrypted capture.

## Verification Gate

- Automated canary-leak meta-test injecting sentinel prompt text and bearer tokens through both success and error paths, asserting zero occurrences in stdout, `tracing` sinks, HTTP errors, PostgreSQL, and Redis (`I-01`, `I-02`).
- Unit tests proving the redacting visitor strips sensitive fields even when explicitly passed to `tracing::error!`.
