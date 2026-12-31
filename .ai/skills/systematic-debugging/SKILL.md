---
name: systematic-debugging
description: "4-phase root-cause debugging with deterministic offline repro, Rust/Tokio profiling evidence, and permanent regression tests."
---

# 4-Phase Root-Cause Debugging

Never guess, never patch symptoms, and never silence a failing test (`I-13`). Follow all 4 phases in order.

## Phase 1: Deterministic Offline Repro
1. Reproduce the failure locally with 100% offline fixtures/mocks (`I-12`)—never rely on flaky live endpoints.
2. Shrink the repro to the smallest failing unit/integration test or minimal 1-byte SSE/JSON input.
3. Record exact command, seed, input bytes, and failure output before modifying any production code.

## Phase 2: Isolate Hypothesis With Evidence
Gather concrete runtime evidence before proposing a fix:
- **CPU / Lock contention:** Capture `cargo flamegraph` to identify hot locks, redundant allocations, or accidental JSON DOM parsing (`I-05`).
- **Async stalls / Leaks:** Inspect `tokio-console` for task polls `> 1ms`, blocking calls on worker threads, or leaked upstream streams (`I-08`).
- **Heap / RSS spikes:** Profile with `dhat-rs` to measure allocs per SSE chunk (`<= 2` target) and retained buffers (`I-19`).
- **Control flow / State:** Add temporary redacted structured traces (zero prompts `I-01`, zero secrets `I-02`) and test one falsifiable hypothesis at a time.

## Phase 3: Root-Cause Fix + Regression Lock
1. Fix the root cause at the source—forbid Band-Aid sleeps, blind retries after first byte (`I-09`), or broad error swallowing.
2. Convert the Phase 1 repro into a permanent offline regression test tagged `@invariant(I-XX)` (`I-14`).

## Phase 4: Verification Gate
- Run the full offline test suite, affected `--self-test` guards (`I-15`), and `I-19` benchmarks if on the hot path.
- Confirm zero new skips (`I-13`), zero clippy warnings, and remove all temporary debug instrumentation.
