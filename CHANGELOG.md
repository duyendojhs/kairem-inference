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
- **Sprint S2 — Multi-Protocol Gateway, Canonical IR, 1-Byte SSE & `< 50ms` Abort (`I-05..I-08`):**
  - Expanded `kairem-ir` with Canonical IR v1 (`RawJson` zero-DOM tool schemas/arguments, `Dialect`, `Role`, `ContentBlock`, `ToolDef`, `FinishReason`, `Usage`, `CanonicalRequest`, `CanonicalResponse`, `StreamEvent`, `ProtocolCodec`) and `kairem-sse` with 1-byte chunk & split multi-byte UTF-8 safe `SseDecoder` + SSE-injection-safe `encode_sse_event` (`#125`, `#130`).
  - Implemented all 4 Wave 1 protocol codec crates (`kairem-proto-openai`, `kairem-proto-anthropic`, `kairem-proto-gemini`, `kairem-proto-ollama`) with `#![forbid(unsafe_code)]`, zero DOM expansion, and 1-byte UTF-8 SSE round-trips (`#126`, `#127`).
  - Wired multi-protocol zero-copy `Cow::Borrowed` fast-path (`kairem-gateway::pipeline`) with redacted `ProtocolError` and immediate `< 50ms` upstream abort propagation (`kairem-gateway::abort`, resilient to full-channel backpressure) (`#128`).
  - Activated offline deterministic invariant suites `i05_lossless_fast_path.rs`, `i06_semantic_integrity.rs` (4x4 matrix), `i07_sse_utf8.rs`, `i08_abort_propagation.rs`, and 3rd `cargo-fuzz` harness `sse_decoder` (`#129`), verified in Nightly run `53052463188` (`kairem-ir` 100.0%, `kairem-sse` 97.5%, `kairem-security` 100.0%; B1 `4.47x`, B3 `55.80x` vs Python).
  - Added independent literal native provider wire fixtures for OpenAI, Anthropic, Gemini, and Ollama responses (`rust/crates/kairem-gateway/tests/provider_wire.rs`, `#135` / `#142`) and enforced `docs/HANDOFF.md` ↔ `docs/04-quality/invariant-matrix.json` verifier/count consistency in `scripts/ci/check_docs_consistency.py` (`#141`).

### Security

- Enforced zero-warning static analysis (`clippy -D warnings`, `cargo-deny`, CodeQL, Trivy, Bandit, Gitleaks) and private vulnerability reporting via `SECURITY.md` and GitHub Security Advisories.

[Unreleased]: https://github.com/duyendojhs/kairem-inference/compare/main...HEAD
