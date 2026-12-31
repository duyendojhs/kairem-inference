---
name: incident-handoff
description: "Zero-downtime release checks, canary auto-rollback triggers, HANDOFF/traceability updates, and clean worktree/ledger handoff."
---

# Release, Rollback & Cross-Session Handoff

Never leave a deployment half-verified or a session without an exact, reproducible handoff trail.

## 1. Zero-Downtime Graceful Shutdown Check
Before any release or restart of `kairem-gateway` / `kairem-node`:
1. Confirm `SIGTERM` marks readiness unhealthy immediately while draining active HTTP/SSE streams up to the shutdown grace window.
2. Confirm disconnected clients propagate upstream aborts within `< 50ms` (`I-08`) and no orphaned upstream streams burn tokens.
3. Confirm in-flight idempotent usage ledger batches and keyed HMAC-SHA256 audit chain head anchors flush cleanly before process exit (`I-10`).

## 2. Canary & Automated Rollback Triggers
Monitor canary traffic for at least one full evaluation window; trigger **immediate automated rollback** on any condition:
- Gateway `5xx` error rate increases `> 1%` above baseline over 2 minutes.
- Gateway `p99` proxy overhead or peak RSS breaches `I-19` thresholds (`> 1/3` Python Oracle budget).
- Any fail-closed budget anomaly (`I-17`), unintended Tier-2 spend on `strict-free`, or unexpected auth/mTLS rejection spike (`I-03`, `I-11`).

## 3. Cross-Session Documentation Handoff
Update both canonical handoff ledgers before closing a sprint or session:
1. **`docs/HANDOFF.md`:** Record current sprint status, merged PRs/commit SHAs, verified gate outputs, open P1/P0 blockers, and the exact next command for the incoming session.
2. **`docs/traceability.md`:** Sync Issue -> PR -> ADR -> Invariant (`I-01..I-19`) links so zero work is orphaned.

## 4. Clean Workspace & Ledger Exit Gate
- Verify `git status` is clean, all temporary worktrees are removed, and merged local/remote stale branches are pruned.
- Verify `scripts/verify.ps1 --all` exits `0` and offline audit-chain verification passes before reporting DONE.
