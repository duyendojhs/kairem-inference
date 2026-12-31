---
name: planning
description: "Spec-first RFC/ADR planning, failure-mode declaration, and bite-sized PR slicing before writing code."
---

# Spec-First Planning & Task Slicing

Never jump directly into coding. Complete every step below before editing any implementation file.

## 1. Contract & Architecture Grounding
1. Read `docs/BUILD-CONTRACT.md` (`I-01..I-19`, frozen stack, sprint exit gates) and `docs/02-architecture/architecture.md`.
2. Read every relevant `docs/adr/ADR-*.md` covering the subsystem you will touch.
3. Verify your exact file scope in `.ai/ownership.json` (and `.ai/workflows/org-20-agents.md`). Never modify unowned paths.
4. If the change alters any frozen invariant, crate boundary, or architecture decision, author an accepted superseding `docs/adr/ADR-NNN.md` per `BUILD-CONTRACT.md` §5 before coding.

## 2. Failure Modes & Review Focus
Explicitly list top failure modes before designing the patch:
- Security/isolation: prompt leakage (`I-01`), secret logging (`I-02`), tenant spoofing (`I-03`), SSRF bypass (`I-04`).
- Concurrency/spend: race conditions in budget debit (`I-17`), partial retries after first byte (`I-09`), leaked upstream streams (`I-08`).
- Performance/framing: accidental DOM parsing (`I-05`), split UTF-8/1-byte SSE corruption (`I-07`), `I-19` RPS/p99/RSS regression.

## 3. Bite-Sized PR Decomposition
Slice every feature into disjoint, reviewable PRs:
- **Size ceiling:** Target `<= 350` net lines per PR (split schema, core logic, and adapters into separate PRs).
- **Explicit contract:** State public interfaces, exact owned file list, linked invariants (`I-XX`), and exact offline verification commands (`I-12`).
- **Atomic commits:** Plan small Conventional Commits referencing `#<issue>`.

## 4. Planning Exit Gate
Stop and confirm before writing code:
- All impacted invariants (`I-01..I-19`) and failure modes are named.
- File ownership is 100% disjoint from concurrent workers.
- Exact red-to-green test commands are defined upfront.
