# AI Harness Operating Rules (`.ai/AGENTS.md`)

This harness governs all AI agents collaborating on `duyendojhs/kairem-inference`.

## 1. Workflow Playbooks (`.ai/workflows/*`)

| Playbook | Purpose | When Mandatory |
| :--- | :--- | :--- |
| `.ai/workflows/org-20-agents.md` | 20-agent hierarchy, exclusive path ownership, 3-tier escalation matrix | Every sprint task and review |
| `.ai/workflows/be-delusional.md` | Anti-laziness, negative-case, fuzz, SSRF, and fail-closed verification rigor | Every implementation & test PR |
| `.ai/workflows/aim-100x.md` | 100x architecture bar ($O(N)$ IR, zero-copy `Bytes`, `EVALSHA`, KV affinity) | Every design, ADR, and core PR |
| `.ai/workflows/rust-perf-audit.md` | Mandatory `I-19` Rust-vs-Python Reference Oracle perf diagnostic playbook | Any `I-19` parity/RPS/p99/RSS breach |

## 2. Forbidden Edits Without Explicit Director Authorization

Agents must **never** modify the following without explicit authorization from Director (`dir-kairem`) and a superseding ADR per `docs/BUILD-CONTRACT.md` §5:
- `docs/BUILD-CONTRACT.md` (frozen v1.0 invariants `I-01..I-19` and sprint gates).
- `PRIVACY.md` and `SECURITY.md` (privacy and cryptographic security commitments).
- Weakening or removing entries in `docs/04-quality/invariant-matrix.json`, CI gates, or adding skips (`I-13`).
- Any path outside the worker's assigned row in `.ai/workflows/org-20-agents.md`.

## 3. Model-Tier Token Discipline & Cost Rules

| Tier | Assigned Roles | Allowed Work Scope |
| :--- | :--- | :--- |
| `pro` | Director (`dir-kairem`) only | Strategic architecture, cross-team conflict resolution, ADR/contract approval, P0 escalations |
| `inherit` | 3 Team Leads, 9 Core Workers, 6 Supervisors | Specs, ADRs, Rust/Python/Next.js code, meta-tests, CI gates, adversarial reviews |
| `flash` | Bounded Infra/Mechanical Workers (`wrk-infra`, mechanical chores) | Compose/env skeletons, deterministic config validators, bounded scaffolding |

### Zero Idle Waste Rules
- **No Polling Loops:** Use event-driven completion or single-shot commands; never spin-wait or sleep-poll.
- **Scoped Reads Only:** Read only files required by the task brief and reading order; avoid whole-repo scans.
- **Compact Handoffs:** Report strictly `Status (DONE/BLOCKED/NEEDS_CONTEXT)`, `Branch`, `PR URL`, `Commit SHAs`, `Files Changed`, and `Exact Verification Output`. Stop immediately and escalate when blocked.
