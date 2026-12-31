# AI Harness Operating Rules (`.ai/AGENTS.md`)

This harness governs all AI agents collaborating on `duyendojhs/kairem-inference`. The machine-readable single source of truth for the **extensible** role roster and path globs (initialized with 20 roles as the S0/S0.1 baseline) is [`.ai/ownership.json`](ownership.json).

## 1. Prompts, Templates & Workflows

| Asset | Purpose |
| :--- | :--- |
| `.ai/ownership.json` | Machine-readable extensible role roster (`roster_policy: "extensible"`), model tiers, disjoint worker globs, `shared_chore_paths` |
| `.ai/prompts/{director,worker,supervisor}.md` | DRY role bootstrap prompts (Director, Modular Worker, Independent Supervisor) |
| `.ai/templates/review-verdict.md` | Mandatory PR review comment schema (Verdict, SHA, `file:line` checks, P0/P1/P2, Bug Issues) |
| `.ai/workflows/org-20-agents.md` | Modular org protocol (extensible 20-role baseline), path ownership, 3-tier escalation matrix, review audit rules |
| `.ai/workflows/be-delusional.md` | Anti-laziness, negative-case, 1-byte SSE fuzz, SSRF IP-pinning, fail-closed budget rigor |
| `.ai/workflows/aim-100x.md` | 100x architecture bar ($O(N)$ IR, zero-copy `Bytes`, `EVALSHA`, KV-cache affinity) |
| `.ai/workflows/rust-perf-audit.md` | Mandatory `I-19` Rust-vs-Python Reference Oracle perf diagnostic playbook |

## 2. Extensible Engineering Skill Catalog (`.ai/skills/*/SKILL.md`)

`.ai/skills/*/SKILL.md` is an **extensible skill catalog**: skills may be freely added, upgraded, renamed, or replaced as the codebase evolves. CI dynamically validates every present `SKILL.md` rather than locking a fixed list of skill names. Current S0/S0.1 baseline playbooks:

| Skill Path | Focus | Skill Path | Focus |
| :--- | :--- | :--- | :--- |
| `.ai/skills/planning/SKILL.md` | Scoped sprint/PR decomposition | `.ai/skills/systematic-debugging/SKILL.md` | Root-cause repro & minimal fix |
| `.ai/skills/tdd-invariants/SKILL.md` | Red-green tests mapped to `I-01..I-19` | `.ai/skills/cicd-hardening/SKILL.md` | SHA-pinned workflows & single gates |
| `.ai/skills/rust-hotpath/SKILL.md` | Zero-DOM `Bytes`, `dhat-rs`, Tokio perf | `.ai/skills/security-threat-audit/SKILL.md` | STRIDE, BYOK crypto, SSRF pinning |
| `.ai/skills/protocol-adapter/SKILL.md` | OpenAI/Anthropic/Gemini/Ollama codecs | `.ai/skills/ui-ux-pro/SKILL.md` | Next.js `kairem.com` & `app.kairem.com` |
| `.ai/skills/adversarial-review/SKILL.md` | Evidence-backed PR review & P0/P1/P2 | `.ai/skills/incident-handoff/SKILL.md` | Freeze, triage, and `HANDOFF.md` sync |

## 3. Forbidden Edits Without Explicit Director Authorization

Agents must **never** modify the following without explicit `dir-kairem` authorization and a superseding ADR per `docs/BUILD-CONTRACT.md` §5:
- `docs/BUILD-CONTRACT.md`, `PRIVACY.md`, `SECURITY.md`, or weakening `docs/04-quality/invariant-matrix.json` / CI gates / adding skips (`I-13`).
- Any file outside the worker's assigned globs in `.ai/ownership.json` (or `shared_chore_paths` without a Lead-authorized chore PR).

## 4. Model-Tier Token Discipline & Zero Idle Waste

| Tier | Baseline Roles (extensible in `.ai/ownership.json`) | Allowed Work Scope |
| :--- | :--- | :--- |
| `pro` | `dir-kairem`, `rev-sec`, `rev-arch` | Strategic orchestration, P0 escalation, security/architecture adversarial sign-off |
| `inherit` | Team Leads, Core Workers, `rev-test`, `rev-perf` | Specs, ADRs, 13 Rust crates, Python/Next.js, meta-tests, CI gates, test/perf audits |
| `flash` | `wrk-infra`, `rev-ci`, `rev-docs` | Compose/env infra, CI workflow & cross-doc audits, bounded mechanical chores |

- **Zero Idle Waste:** No polling loops; read only scoped files; hand off compactly (`Status`, `Branch`, `PR URL`, `SHAs`, `Files`, `Exact Verification Output`) and stop immediately on block.
