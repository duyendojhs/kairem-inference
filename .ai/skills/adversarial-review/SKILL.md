---
name: adversarial-review
description: "Staff-level adversarial PR review requiring file:line evidence, ownership checks, I-01..I-19 audit, P0/P1/P2 triage, and GitHub verdicts."
---

# Staff-Level Adversarial Code Review

Rubber-stamp "LGTM" reviews are strictly forbidden. Assume every PR has a hidden invariant, concurrency, or security defect until disproven by evidence.

## 1. Boundary & Hygiene Pre-Check
1. Verify every changed path against `.ai/ownership.json` (and `.ai/workflows/org-20-agents.md`); immediately reject unauthorized edits.
2. Verify PR size discipline (`<= 350` net lines unless pre-approved), single-owner `@duyendojhs` attribution, and 40-char Action SHA pinning (`I-16`).
3. Confirm all CI checks and offline tests (`I-12`) ran without skips (`I-13`).

## 2. Evidence-Based Invariant Audit (`I-01..I-19`)
Inspect actual code and tests, citing exact `file:line` references for every check:
- **Security & Audit:** ZPR default (`I-01`), zero secret leaks (`I-02`), strict `tenant_id` derivation (`I-03`), SSRF connect-time IP pinning + redirects (`I-04`), idempotent usage ledger & keyed HMAC-SHA256 audit chain (`I-10`), outbound-only mTLS (`I-11`).
- **Correctness & Spend:** Zero-DOM fast-path (`I-05`), `tool_call_id`/`thinking`/`finish_reason` integrity (`I-06`), 1-byte SSE (`I-07`), `< 50ms` abort (`I-08`), pre-first-byte retry (`I-09`), fail-closed budget & `strict-free` (`I-17`), capability parity (`I-18`).
- **Quality:** Invariant matrix bijection (`I-14`), negative/boundary tests & `--self-test`/`cargo-mutants` (`I-15`), `I-19` perf floor.

## 3. Strict Severity Classification
- **P0 (Blocker):** Security flaw, secret/prompt leak, tenant cross-talk, unintended paid spend, or frozen invariant violation. **Block PR and escalate immediately to Director (`dir-kairem`).**
- **P1 (Required Fix):** Functional bug, race condition, missing negative/boundary test, or `I-19` regression. **Request changes and open a tracked GitHub Bug Issue linked to the PR.**
- **P2 (Non-Blocking):** Naming, minor duplication, or doc clarity with a concrete suggested diff.

## 4. Verdict & Closure Protocol
Post the review directly on the GitHub PR (`APPROVE` or `REQUEST_CHANGES`) listing checked `I-XX` IDs, `file:line` evidence, and all opened P1 Bug Issue URLs.
