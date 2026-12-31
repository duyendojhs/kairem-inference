# Requirements, ADR & Invariant Traceability Matrix

Authoritative end-to-end traceability linking Use Cases (`docs/01-requirements/use-cases.md`), Architecture Decision Records (`docs/adr/ADR-001..012`), frozen Build Contract Invariants (`I-01..I-19`), and Sprint Exit Gates (`S0–S6` per `docs/BUILD-CONTRACT.md`).

## Requirement / Use Case → ADR → Invariant → Sprint Gate

| Requirement / UC | Description | ADRs | Invariants | Target Sprint & Test Gate |
| :--- | :--- | :--- | :--- | :--- |
| **UC-01** | Multi-protocol coding agent (OpenAI / Anthropic / Gemini) | `ADR-001`, `ADR-002`, `ADR-003`, `ADR-004`, `ADR-005` | `I-01`, `I-05`, `I-06`, `I-07`, `I-18`, `I-19` | **S2** — `kairem-proto-*` golden parity, 0-DOM fast-path, 1-byte SSE/UTF-8 fuzz |
| **UC-02** | 5-key ModelScope `85%` `RPM/TPM/RPD` pre-emptive pool rotation | `ADR-004`, `ADR-006` | `I-03`, `I-09`, `I-18` | **S3** — Redis `EVALSHA` 1-RTT stress test, pre-first-byte retry & cooldown sim |
| **UC-03** | Cross-provider canonical failover (`strict-free` / `free-then-paid` / `paid-only`) | `ADR-004`, `ADR-006` | `I-09`, `I-17`, `I-18` | **S3** — `strict-free` zero-spend proof, fail-closed cap & Redis outage tests |
| **UC-04** | Personal local GPU node behind NAT (`kairem-node`) | `ADR-007`, `ADR-010` | `I-03`, `I-08`, `I-11` | **S4** — Outbound-only mTLS + `node_token` revocation & `< 50ms` abort proof |
| **UC-05** | Multi-tenant BYOK vault & tamper-evident billing/audit | `ADR-003`, `ADR-005`, `ADR-006`, `ADR-009` | `I-01`, `I-02`, `I-03`, `I-10`, `I-17`, `I-18` | **S1 / S3** — AAD tamper/zeroize, ZPR canary, HMAC audit verifier (S1) & fail-closed cap (S3) |
| **UC-06** | Rust-vs-Python differential parity & performance floor | `ADR-001`, `ADR-011`, `ADR-012` | `I-12`, `I-15`, `I-19` | **S5** — `100%` oracle parity, `>= 2.0x` RPS, `<= 1/3` p99 & RSS, `cargo-mutants >= 80%` |
| **REQ-NET** | SSRF & DNS-rebinding defense for custom endpoints | `ADR-008`, `ADR-010` | `I-04` | **S1** — Blocked CIDR/IPv6-mapped matrix, connect-time IP pinning, redirect tests |
| **REQ-OPS** | Cloudflare Edge + VPS Docker Compose production topology | `ADR-010` | `I-04`, `I-11` | **S0 / S6** — `verify_compose_env.py --self-test`, standalone `compose.prod.yml` smoke & S6 hardening |
| **REQ-GOV** | Smart path-filtered CI/CD, meta-tests & single-owner lock | `ADR-001`, `ADR-011`, `ADR-012` | `I-12`, `I-13`, `I-14`, `I-15`, `I-16` | **S0** — `invariant-matrix.json` bijection, 40-char SHA pin, `--self-test`, `CI Gate` |

## Invariant Coverage Verification (`I-01`..`I-19`)

| Invariant | Governing ADRs | Primary Sprint Gate | Executable Gate Artifact |
| :--- | :--- | :--- | :--- |
| `I-01` Zero-Prompt-Retention | `ADR-002`, `ADR-003`, `ADR-004` | S1 | Canary-leak redaction & log/DB/Redis scan |
| `I-02` Zero Secret Leakage | `ADR-003`, `ADR-005` | S1 | Redacting `tracing` visitor, `Debug`/`Display` & `zeroize` tests |
| `I-03` Strict Tenant Isolation | `ADR-004`, `ADR-005`, `ADR-006`, `ADR-007` | S1 | Cross-tenant header-spoof & Redis/SQL scope fuzz tests |
| `I-04` SSRF & Private-IP Blocking | `ADR-008`, `ADR-010` | S1 | CIDR/IPv6 blocklist, connect-time IP pinning & redirect tests |
| `I-05` Lossless Fast-Path | `ADR-001`, `ADR-002` | S2 | Zero-DOM allocation & byte-identity `ingress == egress` tests |
| `I-06` Cross-Protocol Semantic Integrity | `ADR-002` | S2 | `kairem-proto-*` OpenAI/Anthropic/Gemini golden round-trips |
| `I-07` 1-Byte SSE & UTF-8 Safety | `ADR-002` | S2 | 1-byte chunk boundary & split multi-byte UTF-8 fuzzer |
| `I-08` Immediate Abort Propagation | `ADR-007` | S2 / S4 | Client disconnect upstream & WSS cancel `< 50ms` timing test |
| `I-09` Bounded Retry & Circuit Breaker | `ADR-004`, `ADR-006` | S3 | Pre-first-byte retry, non-`408/429` `4xx` reject & breaker tests |
| `I-10` Idempotent Ledger & HMAC Audit | `ADR-006`, `ADR-009` | S1 | `request_id` dedup, offline HMAC-SHA256 verifier & tombstones |
| `I-11` Outbound-Only Node & Least Priv | `ADR-007`, `ADR-010` | S4 | Mock `kairem-node` mTLS handshake & instant revocation test |
| `I-12` Offline Deterministic PR Tests | `ADR-011` | S0 | Offline mock/fixture runner; zero external network calls in PR CI |
| `I-13` Zero Silent Skips | `ADR-011`, `ADR-012` | S0 | Static CI ban on `#[ignore]`, `pytest.skip`, `xit` |
| `I-14` Invariant-to-Test Bijection | `ADR-012` | S0 | `docs/04-quality/invariant-matrix.json` bijective CI check |
| `I-15` Test-the-Tests | `ADR-012` | S0 / S5 | Mandatory CI `--self-test` & Nightly `cargo-mutants >= 80%` |
| `I-16` DAG, 40-char SHA & Owner Lock | `ADR-001`, `ADR-011` | S0 | Acyclic crate DAG check, 40-char Action SHA & `duyendojhs` guard |
| `I-17` Zero Unintended Spend | `ADR-004`, `ADR-006` | S3 | `strict-free` zero-spend & fail-closed Redis/cap `EVALSHA` tests |
| `I-18` Key Pool Isolation & Parity | `ADR-004`, `ADR-005` | S3 | Capability-mismatch reject & tenant BYOK AAD isolation tests |
| `I-19` Rust vs Python Oracle Floor | `ADR-001`, `ADR-002`, `ADR-005`, `ADR-006`, `ADR-012` | S5 | Differential parity (`100%`) & `>= 2.0x` RPS / `<= 1/3` p99 & RSS |
