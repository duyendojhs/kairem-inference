# Sprint S0 Engineering Handoff Baseline

- **Repository:** `duyendojhs/kairem-inference` (Single Owner: `@duyendojhs`)
- **Contract Baseline:** [`docs/BUILD-CONTRACT.md`](BUILD-CONTRACT.md) **v1.0 (Frozen for S0–S6)**
- **Snapshot Date:** `2026-12-31`

## 1. Completed Sprint S0 Baseline

| Deliverable | Path | Status |
| :--- | :--- | :--- |
| Repo Bootstrap, Single-Owner Lock & GitHub Templates | `.github/CODEOWNERS`, `dependabot.yml`, templates | Merged (`main`, PR #11) |
| Frozen Build Contract (`I-01..I-19`, `D-01..D-12`, `S0–S6`) & Policy Charters | `docs/BUILD-CONTRACT.md`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md` | Merged (`main`, PR #15) |
| Requirements (`UC-01..UC-06`), MVP Acceptance & 13-Crate Architecture | `docs/01-requirements/`, `docs/02-architecture/` | Merged (`main`, PR #13) |
| Complete ADR Set (`ADR-001..ADR-012`) & Traceability Matrix | `docs/adr/`, `docs/traceability.md` | Merged (`main`, PR #14, #17) |
| AI Harness & 20-Agent Operating Protocols | `AGENTS.md`, `.ai/` | Merged (`main`, PR #16) |
| Docker Compose Skeleton & Self-Tested Env Validator | `compose.yml`, `compose.prod.yml`, `scripts/ci/verify_compose_env.py` | Merged (`main`, PR #12) |
| Invariant Matrix & Meta-Test Suite (`I-12..I-16`) | `docs/04-quality/invariant-matrix.json`, `scripts/ci/check_*.py`, `scripts/verify.{sh,ps1}` | Merged (`main`, PR #18, #20) |
| Smart Path-Filtered CI Workflow & Required `CI Gate` | `.github/workflows/ci.yml`, `scripts/ci/check_ci_gate_logic.py` | Merged (`main`, PR #21) |
| `Security Gate`, `nightly.yml` & S0 Handoff Baseline | `.github/workflows/security.yml`, `.github/workflows/nightly.yml`, `docs/HANDOFF.md` | Open (PR #22) |

## 2. Live Domain & Cloudflare Edge Setup (`kairem.com`)

- **Active Surfaces (Cloudflare Proxied + SSL/TLS Full Strict + Cloudflare Tunnel):**
  - `https://kairem.com` — Public web, pricing, and docs (`Next.js`).
  - `https://app.kairem.com` — Tenant dashboard, chat workspace, BYOK vault, routing DSL, analytics (`Next.js`).
  - `https://api.kairem.com` — Multi-protocol universal inference API (`kairem-gateway`).
- **Reserved Scale Subdomains:** `tunnel.kairem.com`, `staging-api.kairem.com`, `status.kairem.com`, `docs.kairem.com`.
- **Origin Posture:** VPS runs Docker Compose (`compose.yml` for dev; standalone `compose.prod.yml` for production, validated via `docker compose --env-file .env.example -f compose.prod.yml config -q`) behind `cloudflared`; PostgreSQL 16 and Redis 7 remain strictly internal with zero public host ports, and non-root/resource-limit container hardening is targeted for S6 (`ADR-010`).

## 3. Active Repository Structure

```text
.
├── .ai/                      # 20-agent modular operating workflows & perf audit rules
├── .github/                  # CODEOWNERS, dependabot, templates, ci.yml, security.yml, nightly.yml
├── docs/
│   ├── BUILD-CONTRACT.md     # Frozen v1.0 invariants (I-01..I-19) & sprint gates
│   ├── HANDOFF.md            # This S0 completion baseline & S1 kickoff handoff
│   ├── traceability.md       # UC/Req -> ADR-001..012 -> I-01..I-19 -> S0..S6 matrix
│   ├── 01-requirements/      # product-brief, use-cases (UC-01..06), mvp-acceptance
│   ├── 02-architecture/      # 13-crate DAG, canonical-ir, protocol-matrix, sequences
│   ├── 04-quality/           # invariant-matrix.json (1-to-1 bijection with BUILD-CONTRACT)
│   └── adr/                  # README index + ADR-001..ADR-012 (all Accepted)
├── scripts/                  # verify.sh, verify.ps1, and ci/*.py (--self-test verified)
├── compose.yml / compose.prod.yml / .env.example
└── AGENTS.md / README.md / SECURITY.md / PRIVACY.md / CONTRIBUTING.md
```

## 4. Open Tasks & Next Execution Gates

### Completed Sprint S0 Exit Gate (PR #11–#22)
- **Sprint S0 Complete (`#11`–`#22`):** Frozen contract, governance charters, requirements, 13-crate architecture, `ADR-001..ADR-012`, traceability matrix, Docker Compose baseline, meta-test suite (`I-12..I-16`), path-filtered `CI Gate` (`ci.yml`), `Security Gate` (`security.yml`), and `nightly.yml` verification skeleton are complete.
- **Branch Protection Activation:** Enforce `main` branch protection requiring both `CI Gate` and `Security Gate` status checks upon PR #22 merge.

### Sprint S1 Kickoff Pointers (Rust Core, Storage, Security & Benchmark Foundation)
- **Local Toolchain Prep:** Install `rustup` locally (stable Rust toolchain + `clippy`, `rustfmt`, `cargo-nextest`, `cargo-mutants`) before bootstrapping crates.
- **Workspace Bootstrap (`rust/`):** Initialize the Cargo workspace obeying the acyclic crate DAG (`ADR-001`, `I-16`), starting with core crates `kairem-ir` (Canonical IR), `kairem-sse` (zero-copy SSE parser), and `kairem-security` (ZPR redacting `tracing` visitor, `AES-256-GCM` + `HKDF-SHA256` + AAD BYOK envelope with `zeroize`, connect-time IP-pinning SSRF guard per `ADR-003`, `ADR-005`, `ADR-008`, `I-01`, `I-02`, `I-04`).
- **Rust-vs-Python Benchmark Hook (`benchmarks/rust-vs-python/`):** Seed the reproducible microbenchmark harness early in S1 (mandatory `S5` exit gate per `I-19`) validating `100%` exact parity, `>= 2.0x` RPS hard floor (target `>= 3.0x–4.0x`), `<= 1/3` p99 overhead (target `<= 1/4`), and `<= 1/3` peak RSS RAM (target `<= 1/4`), wired into `nightly.yml`.
- **Storage & Audit Foundations:** Ship PostgreSQL 16 `sqlx` migrations for tenants, encrypted BYOK vault, idempotent usage ledger (`request_id`), and keyed `HMAC-SHA256` audit chain (`ADR-006`, `ADR-009`, `I-03`, `I-10`) with 100% offline PR tests (`I-12`).
