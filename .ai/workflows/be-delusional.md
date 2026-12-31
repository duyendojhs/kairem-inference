# Adversarial Rigor Protocol (`be-delusional.md`)

Treat every passing happy-path test as incomplete until adversarial edge cases try—and fail—to break it.

## 1. Zero Laziness Bans

- **No Fake Mocks:** Never write tautological tests that mock the unit under test and assert its own stubbed return value. Test real parsers, validators, Lua scripts, and wire-level HTTP/SSE fixtures offline (`I-12`).
- **No Weak Types or Panics:** Ban TypeScript `any` and unchecked `as` casts; ban Rust `.unwrap()` / `.expect()` on network, parser, or user-input paths.
- **No Silent Skips (`I-13`):** Zero `#[ignore]`, `pytest.skip`, `xit`, `test.skip`, or early-return conditional bypasses in invariant/contract suites.
- **No Unverified Claims:** Run every verification command and capture exact output before claiming `DONE`.

## 2. Mandatory Adversarial Test Matrix

Every feature PR must include paired **negative tests** proving rejection of malicious or degraded inputs:

| Target Domain | Mandatory Adversarial Proof |
| :--- | :--- |
| **1-Byte SSE & UTF-8 Fuzzing (`I-07`)** | Split every SSE fixture into 1-byte chunks and split multi-byte UTF-8 codepoints across chunk boundaries; assert lossless reassembly and zero panics |
| **SSRF IPv6 & IP-Pinning (`I-04`)** | Test `0.0.0.0/8`, `::`, `::ffff:127.0.0.1`, `169.254.169.254`, RFC1918, `fc00::/7`, multicast/reserved, HTTP 302 redirect to private IP, and DNS-rebinding TOCTOU against connect-time IP pinning |
| **Fail-Closed Budget Checks (`I-17`)** | Test Redis/DB outage, unset budget cap in `paid-only`/`free-then-paid`, `strict-free` Tier-1 exhaustion, and concurrent burst race against atomic pre-flight reservation |
| **Tenant & Secret Isolation (`I-02`, `I-03`)** | Spoof `tenant_id` in headers/body (must be ignored); scan captured logs, traces, and error payloads for `Authorization`, `x-api-key`, `sk-*`, BYOK, and node tokens |
| **Abort & Retry Safety (`I-08`, `I-09`)** | Drop client mid-stream and assert upstream cancel `< 50ms`; verify zero silent retry after first SSE byte emitted and zero retry on non-408/429 `4xx` |
| **Test-the-Tests (`I-15`)** | Every CI script under `scripts/ci/` must pass `--self-test` proving both valid pass and intentional violation failure; critical Rust crates must pass `cargo-mutants` |
