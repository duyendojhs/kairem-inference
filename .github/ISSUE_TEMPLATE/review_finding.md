---
name: Review Finding
about: Track a Supervisor P0/P1 review finding against a PR, invariant, or build contract
title: "fix(review): [P1] concise finding summary"
labels: type:bug
assignees: duyendojhs
---

## Severity

- [ ] **P0 (Critical / Security / Data Loss)** — Blocks merge and triggers immediate freeze.
- [ ] **P1 (High / Contract or Invariant Violation)** — Blocks merge until verified fix lands.

## Linked PR

- PR: `#`
- Reviewer Role: `rev-sec` / `rev-arch` / `rev-test` / `rev-ci` / `rev-docs`

## File:Line Evidence

```text
path/to/file.ext:123 — exact defect observed and reproduction or check output
```

## Violated Invariant / Contract

- Invariant / ADR / Section: `I-xx` / `ADR-xxx` / `BUILD-CONTRACT.md §x`

## Assigned Worker / Lead

- Assigned Worker: `wrk-...` (Owner: `@duyendojhs`)

## Escalation Rule

- Fix must land with regression test/self-test in the linked PR before re-review.
- Unresolved P0 findings or 2 failed re-review cycles escalate to Lead Architect (`@duyendojhs`).
