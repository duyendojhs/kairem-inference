---
name: tdd-invariants
description: "Red-Green-Refactor TDD, negative/boundary invariant testing, zero skips, and Test-the-Tests enforcement."
---

# TDD & Invariant Verification (`I-12..I-15`)

Every behavior and security guard MUST be proven with failing-first, offline, mutation-resistant tests.

## 1. Strict Red-Green-Refactor Loop
1. **Red:** Write the failing test first and run it to confirm it fails for the exact expected reason.
2. **Green:** Write the minimal production code required to satisfy the test and contract.
3. **Refactor:** Simplify while keeping all tests green and allocations/complexity bounded.

## 2. Mandatory Case Matrix (Positive + Negative + Boundary)
Never ship happy-path-only tests. Include negative and adversarial boundary cases:
- **Streaming (`I-07`, `I-08`):** 1-byte SSE chunks, split multi-byte UTF-8, mid-stream client disconnect `< 50ms`.
- **SSRF (`I-04`):** IPv6 loopback/ULA, IPv4-mapped `::ffff:127.0.0.1`, metadata `169.254.169.254`, redirect to private IP, DNS-rebinding TOCTOU.
- **Spend & Isolation (`I-03`, `I-17`, `I-18`):** `strict-free` under upstream 429/500 (zero paid failover), Redis unreachable fail-closed, concurrent budget race, spoofed `tenant_id` header/body, incompatible capability candidate.

## 3. Bijection, Offline Determinism & Zero Skips
1. **Offline only (`I-12`):** Use deterministic local mocks/fixtures; zero live external network calls in PR CI.
2. **Zero skips (`I-13`):** Never add `#[ignore]`, `pytest.skip`, `xit`, or conditional bypasses in invariant/contract suites.
3. **Bijection (`I-14`):** Tag every invariant test with `@invariant(I-XX)` and keep `docs/04-quality/invariant-matrix.json` 1:1 synchronized.

## 4. Test-the-Tests (`I-15`)
- Every CI guard script MUST implement `--self-test` proving both positive (valid passes) and negative (violation caught) cases.
- From Sprint S1 onward, run `cargo-mutants` on critical crates and enforce `>= 80%` mutation kill rate.
- Never weaken assertions or delete tests to make CI green.
