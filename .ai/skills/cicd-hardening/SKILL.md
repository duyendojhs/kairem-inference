---
name: cicd-hardening
description: "Supply-chain and CI/CD hardening: 40-char Action SHA pinning, least privilege, path filtering, SAST/SBOM, and canary rollback."
---

# CI/CD & Supply-Chain Hardening (`I-12`, `I-16`)

Treat every workflow file and build script as production security infrastructure.

## 1. Workflow Security & Pinning (`I-16`)
1. Pin 100% of third-party GitHub Actions to full **40-char commit SHAs** with a version comment (never mutable `@vN` tags); verify with `scripts/ci/check_action_shas.py`.
2. Declare least-privilege top-level `permissions: contents: read`; elevate permissions only on specific jobs that require them.
3. Set `persist-credentials: false` on every `actions/checkout` step.
4. Keep PR CI 100% offline (`I-12`) with deterministic mocks and single-owner `@duyendojhs` attribution.

## 2. Smart Path-Filtered Execution
1. Use `dorny/paths-filter` to skip unrelated Rust/Python/Frontend/Docker jobs on scoped PRs.
2. Maintain a lightweight, always-executing `CI Gate` aggregator job as the required branch-protection check so skipped jobs never hang PR merges.
3. Run workflow linters **`actionlint`** and **`zizmor`** on every `.github/workflows/*.yml` edit.

## 3. SAST, Secret & Dependency Scanning
1. Enforce **CodeQL** (SAST), **Trivy** (filesystem, container image, IaC/Compose), and **Gitleaks** (secret detection) on PRs and scheduled nightly runs.
2. Pin all SAST, linter, and Python/Rust tool versions in lockfiles/requirements—ban floating unpinned installs in CI.
3. Fail closed on critical/high CVEs or leaked credentials (`I-02`).

## 4. Releases, Provenance & Safe Delivery
- Emit **SLSA build provenance attestations** and **SPDX/CycloneDX SBOMs** for every tagged release artifact/image.
- Deploy via canary rollout with automated rollback on 5xx spike or `I-19` p99 latency budget breach.
