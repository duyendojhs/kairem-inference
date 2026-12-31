# Changelog

All notable changes to **Kairem Universal AI Inference Mesh** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Security Vulnerability Disclosures

Security fixes and vulnerability advisories are tracked in dedicated `### Security` entries under each release and published via [GitHub Security Advisories](https://github.com/duyendojhs/kairem-inference/security/advisories). To report a vulnerability privately, follow the coordinated disclosure policy in [`SECURITY.md`](SECURITY.md).

## [Unreleased]

### Added

- **Sprint S0 — Governance, Contracts, ADRs & CI/CD Foundation:**
  - Froze `docs/BUILD-CONTRACT.md` v1.0 defining product boundaries, 19 non-negotiable system invariants (`I-01..I-19`), decision register (`D-01..D-12`), and sprint exit gates (`S0..S6`), alongside `PRIVACY.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE` (Apache-2.0), and `AGENTS.md`.
  - Authored requirements, 13-crate Rust modular monolith architecture (`docs/02-architecture/`), STRIDE threat model, test strategy, and Architecture Decision Records `ADR-001` through `ADR-012` with full traceability (`docs/traceability.md`).
  - Established extensible AI harness and path-ownership enforcement (`.ai/ownership.json`, `.ai/skills/*/SKILL.md`, `.ai/prompts/*`, `.ai/templates/review-verdict.md`).
  - Added VPS Docker Compose topology (`compose.yml`, `compose.prod.yml`) and self-tested governance, invariant-bijection, single-owner, no-skips, action-SHA, and doc-consistency CI verifiers (`scripts/ci/`).
  - Implemented smart path-filtered CI (`CI Gate`), Security Gate (Gitleaks, Trivy, Bandit, CodeQL, Dependency Review), OpenSSF Scorecard, and nightly verification workflows with 100% 40-character commit-SHA Action pinning.
- **Sprint S1 — Core Rust Workspace, Security Controls & Quality Gates:**
  - Implemented core Rust crates (`kairem-ir`, `kairem-sse`, `kairem-security`, `kairem-storage`, `kairem-gateway`) enforcing strict acyclic crate boundaries (`I-16`).
  - Delivered offline deterministic test suites enforcing Zero-Prompt-Retention (`I-01`), zero secret leakage with AES-256-GCM + HKDF-SHA256 + `zeroize` BYOK vault (`I-02`), auth and PostgreSQL RLS tenant isolation (`I-03`), SSRF private-IP blocking with connect-time IP pinning (`I-04`), and idempotent usage ledger + keyed HMAC-SHA256 audit hash chain (`I-10`).
  - Verified meta-test and supply-chain invariants (`I-12..I-16`), `I-19` benchmark smoke harness, `cargo-fuzz` fuzzing targets, 100.0% core Rust mutation kill rate in Nightly Verification (`kairem-ir` 13/13, `kairem-sse` 9/9, `kairem-security` 333/333; exceeding the `>= 80%` floor, run `53036995951`), and a zero-warning CI/OpenSSF Scorecard pipeline.

### Security

- Enforced zero-warning static analysis (`clippy -D warnings`, `cargo-deny`, CodeQL, Trivy, Bandit, Gitleaks) and private vulnerability reporting via `SECURITY.md` and GitHub Security Advisories.

[Unreleased]: https://github.com/duyendojhs/kairem-inference/compare/main...HEAD
