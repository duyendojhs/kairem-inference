# Kairem STRIDE Threat Model

## 1. Trust Boundaries

1. **Edge → Gateway:** Untrusted clients enter `kairem-gateway` over TLS/WAF; `tenant_id` is derived strictly from verified API keys or mTLS identity (`I-03`).
2. **Gateway → Control Plane / Storage:** Next.js (`app.kairem.com`) calls `kairem-gateway` Control API; only `kairem-storage` talks to PostgreSQL 16 and Redis 7 (`I-16`).
3. **Gateway → Upstreams & Local Nodes:** Outbound HTTPS to Tier 1–3 providers crosses SSRF guards (`I-04`); Tier 4 `kairem-node` connects outbound-only via mTLS WSS (`I-11`).
4. **CI/CD & Repo Governance:** All workflows, scripts, and PR merges enforce offline determinism, 40-char Action SHA pinning, and single-owner lock (`I-12..I-16`).

## 2. STRIDE Threat Matrix

| ID | Threat Scenario | STRIDE | Invariants | Concrete Mitigations & Verification |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **2-Tier Key Pool abuse & cross-tenant bleed** (tenant drains another tenant's keys or forces paid spillover) | **I, D, E** | `I-03`, `I-09`, `I-17`, `I-18` | Every Redis `EVALSHA` key/quota lookup is prefixed with verified `tenant_id`; `strict-free` never routes to Tier 2; `85%` `RPM/TPM/RPD` soft-limit rotation, pre-first-byte `429` cooldown, and immediate key disablement on upstream `401`/`403`; `I-18` capability filter prevents invalid fallback. |
| **T-02** | **BYOK KEK/DEK compromise & ciphertext row-swap** (DB attacker swaps encrypted key rows across tenants or dumps memory) | **T, I** | `I-02`, `I-03`, `I-18` | Constant-time HMAC API-key lookup; `AES-256-GCM` with `HKDF-SHA256(master_kek, tenant_id \|\| random_salt)` per-secret key derivation, AAD `(tenant_id, provider_id, key_id, kek_version)` defeating row-swap, and `zeroize` RAM scrubbing immediately after use (`ADR-005`). |
| **T-03** | **SSRF & DNS rebinding TOCTOU** (malicious base URL pivots to `169.254.169.254` or internal RFC1918/Redis) | **S, I, E** | `I-04` | Strict HTTPS + port allowlist, post-DNS CIDR filter (`0.0.0.0/8`, `::`, `::ffff:0:0/96`, loopback, RFC1918, link-local/metadata, CGNAT, ULA, multicast/reserved), **connect-time validated IP pinning**, and re-validation on every redirect hop (`ADR-008`). |
| **T-04** | **Outbound Local Node token theft or session hijack** (stolen `node_token` routes foreign traffic to home GPU) | **S, T, E** | `I-03`, `I-08`, `I-11` | Outbound-only **mTLS client cert + least-privilege revocable `node_token`** bound to verified `tenant_id`; zero inbound ports on home NAT; instant token revocation via Control API; `< 50ms` abort propagation halts local token burn. |
| **T-05** | **Prompt/Response or secret leakage into logs, traces, or errors** | **I** | `I-01`, `I-02` | Zero-Prompt-Retention default keeps prompts/completions volatile (`I-01`); `kairem-security` redacts `Authorization`, `x-api-key`, `sk-*`, BYOK keys, node tokens, and upstream error bodies before logging or client emission (`I-02`). |
| **T-06** | **Budget race conditions & Redis outage** (parallel requests overspend cap or bypass limits during cache outage) | **T, R, D** | `I-10`, `I-17` | Single-RTT atomic `EVALSHA lease_and_reserve.lua` reserves worst-case `micro_usd` pre-flight (`free-then-paid` & `paid-only`); retries reuse `reservation_id`; **fail-closed (`402` if cap unset/exceeded; `503` if Redis unreachable per `ADR-006`)**; `record_outcome.lua` reconciles; idempotent Postgres ledger + keyed `HMAC-SHA256` audit chain with separated-key signed head anchor (`ADR-009`, `I-10`). |
| **T-07** | **CI/CD supply-chain impostor Actions & test bypass** (mutable `@vN` tag hijack, silent skips, or foreign takeover) | **T, E** | `I-12..I-16` | `check_action_shas.py` enforces 40-char commit SHA pinning and `docker://...@sha256:`; `check_single_owner.py` locks `@duyendojhs`; `check_no_skips.py`, `check_invariants.py`, and `--self-test` enforce test integrity; pinned `bandit`, `gitleaks`, `trivy`, and `dependency-review` run in Security Gate; offline PR CI (`I-12`). |

*STRIDE Legend: `S` Spoofing · `T` Tampering · `R` Repudiation · `I` Information Disclosure · `D` Denial of Service · `E` Elevation of Privilege.*

## 3. Residual Risk & Review Cadence

- **Master KEK rotation & HSM:** S1–S6 uses versioned env-injected `master_kek` (`kek_version` in AAD) with offline re-wrap CLI; hardware KMS/HSM integration is deferred post-MVP.
- **Re-audit trigger:** Any new network boundary, protocol codec, or amendment to `BUILD-CONTRACT.md` requires updating this matrix and linked invariant tests (`I-14`).
