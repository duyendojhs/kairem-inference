# Kairem Test Strategy & Verification Pyramid

## 1. Six-Layer Testing Pyramid

| Layer | Scope & Crates | Invariants Verified | Execution Cadence |
| :--- | :--- | :--- | :--- |
| **L1 — Unit & Property** | Pure L0/L1 crates (`kairem-ir`, `kairem-sse`, `kairem-security`): `Box<RawValue>` IR, 1-byte SSE/UTF-8 fuzzing, ADR-005 `AES-256-GCM`/AAD/`zeroize`, redaction | `I-01`, `I-02`, `I-05`, `I-07` | Every PR (`cargo test`, offline `I-12`) |
| **L2 — Component & Contract** | Protocol codecs (`kairem-proto-{openai,anthropic,ollama,gemini}`), `kairem-profiles`, SSRF IP-pinning mocks, Redis `EVALSHA` Lua scripts | `I-04`, `I-06`, `I-09`, `I-17`, `I-18` | Every PR (path-filtered CI Gate) |
| **L3 — Service Integration** | Ephemeral Postgres 16 + Redis 7 Compose stack: tenant isolation, idempotent ledger + `HMAC-SHA256` chain, `kairem-node` mTLS tunnel, `< 50ms` abort | `I-03`, `I-08`, `I-10`, `I-11` | PR on runtime changes + Nightly |
| **L4 — Offline E2E Golden Replay** | Deterministic mock-upstream replay of `UC-01..UC-05` (5-key `85%` rotation, `strict-free`/`free-then-paid`/`paid-only`, local NAT tunnel) | `I-06`, `I-09`, `I-12`, `I-17`, `I-18` | Every PR (`0` live external API calls) |
| **L5 — Differential & Perf (`I-19`)** | Rust `kairem-gateway` vs Python Reference Oracle (`benchmarks/rust-vs-python/`, `ml/oracle/`) under identical offline mock upstream | `I-05`, `I-19` | Nightly from S1 (`B1` fast-path & `B3` 1-byte SSE stress) + Mandatory Gate in S5/S6 |
| **L6 — Chaos, Security & Release** | Fail-closed budget checks (`402` on unset/exceeded cap; `503` on Redis outage per `ADR-006`), upstream `429`/`5xx` storms, `gitleaks`, pinned `bandit`, `trivy`, `dependency-review`, `cargo-audit`, `cargo-deny`, prod compose validation | `I-02`, `I-04`, `I-09`, `I-17` | Security Gate on PR + Nightly + Pre-Release |

## 2. Test-the-Tests Meta-Layer (`I-13`, `I-14`, `I-15`, `I-16`)

Tests themselves are continuously audited so green CI never hides broken guards:
- **Guard `--self-test` Mandate (`I-15`):** Every script under `scripts/ci/*.py` must ship `--self-test` proving both positive and negative failure cases; executed via `scripts/verify.ps1 --all` / `scripts/verify.sh --all`.
- **Python AST Mutation Gate (`check_mutations.py >= 80%`, Active in S0.2):** Mutates production guard logic across `scripts/ci/*.py` (`Compare`, `BoolOp`, `not`, `return`/`if` booleans) and fails CI if kill score drops below `80%` (`python scripts/ci/run_checks.py --mode mutation`).
- **Zero Silent Skips (`I-13`):** `check_no_skips.py` statically rejects `#[ignore]`, `pytest.skip`, `xit`, `.only`, and JUnit skipped/zero-test suites (with XXE guard).
- **Invariant Bijection (`I-14`):** `check_invariants.py` validates 1-to-1 mapping of `I-01..I-19` in `docs/04-quality/invariant-matrix.json` with zero dangling verifiers.
- **Handoff ↔ Matrix Consistency (`#141`):** `check_docs_consistency.py` enforces that `docs/HANDOFF.md` lists every active invariant verifier in matrix order and matches the active/total invariant count, with negative self-tests for drift.
- **Early Mutation Testing Gate (`cargo-mutants >= 80%`, `ADR-012`):**
  - **Starts in Sprint S1** as an early quality gate targeting **`>= 80%` mutation kill score** on **`kairem-ir`**, **`kairem-security`** (crypto/AAD/redaction/auth), and **`kairem-sse`** (1-byte SSE/NDJSON framing & UTF-8 safety) to prevent late test debt.
  - **Mandatory Release Gate (`S5`–`S6`):** Expands across critical routing/budget paths (`kairem-router`, `kairem-storage`) and blocks release if kill score drops below `80%` (`I-15`).

## 3. Polyglot Boundary-Lint, Coverage & Mutation Matrix

| Stack & Scope | Static Lint & Type Gate | Boundary & Architecture Gate | Test, Property & Coverage Gate | Mutation Gate | Activation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Python** (`scripts/ci/`, `ml/`) | `ruff`, `mypy --strict`, `bandit` (`--require-hashes`) | `import-linter` (offline ML vs runtime isolation) | `--self-test`, `pytest`, `hypothesis`, `coverage --branch >= 80%` | `scripts/ci/check_mutations.py >= 80%` | **S0.2 Active** (`scripts/ci/`); S5 (`ml/`) |
| **Rust** (`rust/crates/*`) | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo-deny` | `cargo metadata` / `cargo tree` acyclic 13-crate DAG + L0 zero-net/DB (`I-16`) | `cargo-nextest`, `proptest`, `cargo-fuzz` (1-byte SSE/UTF-8, IR) | `cargo-mutants >= 80%` (`kairem-ir`, `kairem-security`, `kairem-sse` -> `kairem-router`, `kairem-storage`) | **S1+** (early) / **S5–S6** (release) |
| **Frontend** (`frontend/`) | `tsc --noEmit`, `ESLint` | `eslint-plugin-boundaries` (no direct DB/secret imports) | `Vitest`, `Playwright` E2E & a11y/60fps streaming checks | `StrykerJS` on routing/policy/auth state | **S5–S6** |
| **Supply Chain & Release** | `actionlint`, `zizmor`, `CodeQL` | 40-char Action SHA pin (`I-16`), `check_path_ownership.py`, `check_pr_hygiene.py` | `Trivy` (FS/IaC), `Gitleaks v3`, `OpenSSF Scorecard`, `Bandit` (`--require-hashes`) | SLSA Level 3 `actions/attest-build-provenance`, `v*` Tag Protection Ruleset | **S0.1–S0.2 Active** / **S6** (release) |

## 4. Python Reference Oracle Protocol (`I-19`)

1. **Deterministic Corpus:** Identical request/SSE fixtures (text, tool calls, reasoning blocks, errors, 1-byte chunks) run against both `kairem-gateway` (Rust) and the Python Reference Oracle (`ml/oracle/`) behind the same local mock upstream.
2. **Hard Pass Floors (Blocking in S5/S6):**
   - **Semantic Parity:** `100%` exact match on Canonical IR, SSE events, routing policy outcome, and normalized errors.
   - **Throughput (RPS):** Rust `>= 2.0x` Python Oracle hard floor (engineering target `>= 3.0x–4.0x`).
   - **Proxy Latency Overhead (`p99`):** Rust `<= 1/3` Python Oracle (target `<= 1/4`), excluding mock upstream delay.
   - **Peak Memory (RSS):** Rust `<= 1/3` Python Oracle (target `<= 1/4`) under sustained streaming concurrency.
