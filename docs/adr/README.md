# Architecture Decision Records (ADRs)

This directory holds immutable Architecture Decision Records for **Kairem Universal AI Inference Mesh**.

## Index

| ID | Title | Status | Date | Linked Invariants |
| :--- | :--- | :--- | :--- | :--- |
| [ADR-001](ADR-001-rust-modular-monolith.md) | Rust Modular Monolith & Polyglot Boundaries | Accepted | 2026-12-31 | `I-05`, `I-16`, `I-19` |
| [ADR-002](ADR-002-canonical-ir-and-fast-path.md) | Hub-and-Spoke Canonical IR v1 & Lossless Fast-Path | Accepted | 2026-12-31 | `I-01`, `I-05`, `I-06`, `I-07`, `I-19` |
| [ADR-003](ADR-003-zero-prompt-retention.md) | Zero-Prompt-Retention by Default | Accepted | 2026-12-31 | `I-01`, `I-02` |
| [ADR-004](ADR-004-routing-dsl-and-key-pool.md) | Declarative Routing DSL, 2-Tier Key Pool & Cross-Provider Failover | Accepted | 2026-12-31 | `I-01`, `I-03`, `I-09`, `I-17`, `I-18` |
| [ADR-005](ADR-005-multi-tenant-byok-crypto.md) | Multi-Tenant Isolation & BYOK Envelope Encryption | Accepted | 2026-12-31 | `I-02`, `I-03`, `I-18`, `I-19` |
| [ADR-006](ADR-006-postgres-redis-lua-data-layer.md) | PostgreSQL 16, Redis 7 Atomic Lua & `arc-swap` Data Layer | Accepted | 2026-12-31 | `I-03`, `I-09`, `I-10`, `I-17`, `I-19` |
| [ADR-007](ADR-007-outbound-local-node-tunnel.md) | Outbound Local Node Tunnel Architecture | Accepted | 2026-12-31 | `I-03`, `I-08`, `I-11` |
| [ADR-008](ADR-008-ssrf-defense.md) | SSRF & DNS Rebinding Defense-in-Depth | Accepted | 2026-12-31 | `I-04` |
| [ADR-009](ADR-009-audit-hash-chain.md) | Tamper-Evident Usage Ledger & Keyed Audit Hash Chain | Accepted | 2026-12-31 | `I-10` |
| [ADR-010](ADR-010-edge-vps-topology.md) | Cloudflare Edge & VPS Docker Compose Deployment Topology | Accepted | 2026-12-31 | `I-04`, `I-11`, `I-16` |
| [ADR-011](ADR-011-path-filtered-cicd.md) | Smart Path-Filtered CI/CD & Supply-Chain Hardening | Accepted | 2026-12-31 | `I-12`, `I-13`, `I-16` |
| [ADR-012](ADR-012-test-the-tests-and-rust-oracle.md) | Test-the-Tests & Rust-vs-Python Reference Oracle | Accepted | 2026-12-31 | `I-13`, `I-14`, `I-15`, `I-19` |

## Immutability & Superseding Rule

1. **Never edit an `Accepted` ADR retroactively.** Accepted records are permanent architectural audit trail entries.
2. **To change or reverse a decision**, author a new ADR (`ADR-NNN`) detailing the revised context, decision, and migration path.
3. **Mark supersession in headers only:** When the new ADR is accepted, update only the prior ADR's status to `Superseded by ADR-NNN` and refresh the Index table above.
