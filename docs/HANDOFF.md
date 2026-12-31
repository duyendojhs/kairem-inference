# Sprint S0 Engineering Handoff Baseline

- **Repository:** `duyendojhs/kairem-inference` (Single Owner: `@duyendojhs`)
- **Contract Baseline:** [`docs/BUILD-CONTRACT.md`](BUILD-CONTRACT.md) **v1.0 (Frozen for S0–S6)**
- **Snapshot Date:** `2026-12-31`

## 1. Completed Sprint S0 Baseline

| Deliverable | Path | Status |
| :--- | :--- | :--- |
| Frozen Build Contract (`I-01..I-19`, `D-01..D-12`, `S0–S6`) | `docs/BUILD-CONTRACT.md` | Merged (`main`) |
| Security, Privacy & Contribution Charters | `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md` | Merged (`main`) |
| Requirements, Use Cases (`UC-01..UC-06`) & MVP Acceptance | `docs/01-requirements/` | Merged (`main`) |
| 13-Crate Modular Architecture, Canonical IR, Sequences & Matrix | `docs/02-architecture/` | Merged (`main`) |
| Complete ADR Set (`ADR-001..ADR-012`) & Index | `docs/adr/` | Batch 1 merged; Batch 2 in PR #17 (Issue #6) |
| End-to-End Traceability Matrix | `docs/traceability.md` | Authored in PR #17 (Issue #6) |
| AI Harness & 20-Agent Operating Protocols | `AGENTS.md`, `.ai/` | Merged (`main`) |
| Docker Compose Skeleton & Self-Tested Env Validator | `compose.yml`, `compose.prod.yml`, `scripts/ci/verify_compose_env.py` | Merged (`main`) |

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
├── .github/                  # CODEOWNERS, dependabot, PR/issue templates (CI workflows next)
├── docs/
│   ├── BUILD-CONTRACT.md     # Frozen v1.0 invariants (I-01..I-19) & sprint gates
│   ├── HANDOFF.md            # This S0 baseline & open-task handoff
│   ├── traceability.md       # UC/Req -> ADR-001..012 -> I-01..I-19 -> S0..S6 matrix
│   ├── 01-requirements/      # product-brief, use-cases (UC-01..06), mvp-acceptance
│   ├── 02-architecture/      # 13-crate DAG, canonical-ir, protocol-matrix, sequences
│   └── adr/                  # README index + ADR-001..ADR-012 (all Accepted)
├── scripts/ci/               # verify_compose_env.py (--self-test verified)
├── compose.yml / compose.prod.yml / .env.example
└── AGENTS.md / README.md / SECURITY.md / PRIVACY.md / CONTRIBUTING.md
```

## 4. Open Tasks & Next Execution Gates

### Remaining Sprint S0 (CI/CD, Meta-Tests & Branch Protection)
- **Issue #8 (`mod:metatest`):** Seed `docs/04-quality/invariant-matrix.json` and implement meta-test suite enforcing `I-12`, `I-13` (zero skips), `I-14` (bijection), `I-15` (`--self-test`), and `I-16` (40-char SHA pinning & single-owner lock).
- **Issue #9 (`mod:cicd`):** Implement smart path-filtered CI workflow (`dorny/paths-filter`, `Swatinem/rust-cache`, `cargo-nextest`) aggregating into a single required `CI Gate` (`ADR-011`).
- **Issue #10 (`mod:cicd`, `type:security`):** Implement `Security Gate`, Nightly skeleton (`cargo-mutants`, `I-19` benchmark hook), and enforce `main` branch protection requiring `CI Gate` + `Security Gate`.

### Upcoming Sprint S1 (Rust Core, Storage, Auth & Security Foundation)
- Bootstrap the 13-crate Cargo workspace (`kairem-gateway`, `kairem-node`, `kairem-ir`, `kairem-security`, `kairem-storage`, etc.) obeying the acyclic crate DAG (`ADR-001`, `I-16`).
- Ship PostgreSQL 16 `sqlx` migrations for tenants, encrypted BYOK vault (`AES-256-GCM` + `HKDF-SHA256` + AAD `(tenant_id, provider_id, key_id, kek_version)` + `zeroize`), idempotent usage ledger (`request_id`), and keyed `HMAC-SHA256` audit chain (`ADR-005`, `ADR-006`, `ADR-009`, `I-02`, `I-03`, `I-10`).
- Ship redacting `tracing` visitor + `Debug`/`Display` ZPR guards (`ADR-003`, `I-01`, `I-02`) and connect-time IP-pinning SSRF guard (`ADR-008`, `I-04`) with 100% offline PR tests (`I-12`).
