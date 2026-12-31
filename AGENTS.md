# Kairem Universal AI Inference Mesh — Agent Entrypoint

This file is the mandatory root entrypoint for every human and AI engineering agent operating in `duyendojhs/kairem-inference`.

## 1. Mandatory Reading Order

Read in strict order before planning or editing any file:
1. `docs/BUILD-CONTRACT.md` — Frozen v1.0 product boundary, stack, `I-01..I-19`, `D-01..D-12`, Sprint Gates.
2. `docs/HANDOFF.md` — Current sprint state, active branches, and open handoff notes.
3. `docs/02-architecture/architecture.md` — 13-crate Rust workspace DAG, data/control planes, protocol flows.
4. `docs/adr/README.md` — Accepted Architecture Decision Records (`ADR-001..ADR-012`).
5. `CONTRIBUTING.md` — Branching, Conventional Commits, PR budget, and merge gates.

For operating hierarchy, forbidden edits, token tiers, and engineering playbooks, read `.ai/AGENTS.md`.

## 2. Single-Owner `duyendojhs` Identity Guard (`I-16`)

Run this guard **before every commit, push, or PR action** — abort immediately if any value differs:

```bash
test "$(gh api user --jq .login)" = "duyendojhs"   # PowerShell: (gh api user --jq .login) -eq "duyendojhs"
git config user.name   # must output: duyendojhs
git config user.email  # must output: duyendo.1603@gmail.com
```

Never switch GitHub accounts, attribute other identities, or write non-English text on GitHub.

## 3. Non-Negotiable Invariants Quick Summary (`I-01..I-19`)

| Group | Invariants (authoritative text in `docs/BUILD-CONTRACT.md`) |
| :--- | :--- |
| Privacy & Security | `I-01` Zero-Prompt-Retention default · `I-02` Zero Secret Leakage (`zeroize`) · `I-03` Auth/mTLS Tenant Isolation · `I-04` SSRF Private-IP Block + Connect-Time IP Pinning |
| Data Plane & Resilience | `I-05` Lossless Fast-Path (`0` DOM JSON) · `I-06` Cross-Protocol Semantic Integrity · `I-07` 1-Byte SSE & UTF-8 Safety · `I-08` `< 50ms` Abort Propagation · `I-09` Pre-First-Byte Bounded Retry & Circuit Breaker |
| Audit & Local Nodes | `I-10` Idempotent Ledger & Keyed HMAC-SHA256 Audit Chain · `I-11` Outbound-Only mTLS `kairem-node` Least Privilege |
| Quality & Supply Chain | `I-12` Offline Deterministic PR Tests · `I-13` Zero Silent Skips · `I-14` `invariant-matrix.json` Bijection · `I-15` Test-the-Tests (`cargo-mutants` + `--self-test`) · `I-16` Crate DAG, 40-char Action SHA Pin & `duyendojhs` Lock |
| Spend & Performance | `I-17` Zero Unintended Spend (fail-closed pre-flight reserve) · `I-18` Tenant Key Pool Isolation & Capability Parity · `I-19` Python Oracle `100%` Parity + `>= 2.0x` RPS, `<= 1/3` p99 & RSS |

## 4. Local Verification & Pull Request Rules

- **Verify Before Reporting Done:** Run `./scripts/verify.sh` (Linux/macOS) or `.\scripts\verify.ps1` (Windows) when present, plus `--self-test` on every touched script in `scripts/ci/`.
- **Strict Scope & Lean PRs:** Edit only explicitly assigned paths. Keep PRs `<= 350` net lines with small atomic Conventional Commits referencing the issue (`<type>(<scope>): <summary> (#<issue>)`).
- **Zero Self-Approval & No Direct `main` Push:** Workers never approve or merge their own PRs. Merging to `main` requires green `CI Gate`, green `Security Gate`, and independent supervisor approval.
