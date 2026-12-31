# Security Policy — Kairem Universal AI Inference Mesh

Security controls for `duyendojhs/kairem-inference` are contractually enforced by `docs/BUILD-CONTRACT.md` invariants `I-02`, `I-03`, `I-04`, `I-10`, `I-11`, `I-16`, and `I-18`.

## 1. Vulnerability Reporting

- **Private Contact:** Report suspected security vulnerabilities privately to **`hello@kairem.com`**.
- **Required Details:** Include affected component/file, commit SHA or version, minimal reproduction steps, and estimated security impact.
- **Coordinated Disclosure:** Do not open public GitHub issues, pull requests, or advisories before a fix is validated and released.
- **Response Targets:** Initial acknowledgment within **48 hours**, severity triage within **5 business days**, and coordinated remediation timeline aligned with CVSS severity.

## 2. Security Controls Architecture

| Control Domain | Mechanism | Contract Invariant |
| :--- | :--- | :--- |
| BYOK Vault Encryption | AES-256-GCM + HKDF-SHA256 per-tenant/per-key derivation + tenant AAD | `I-02`, `I-18` |
| Runtime Memory Hygiene | Immediate heap/stack scrubbing via Rust `zeroize`; redacted Debug/Display | `I-02` |
| Tenant Isolation | `tenant_id` resolved exclusively from verified auth token or mTLS identity | `I-03`, `I-18` |
| SSRF & Egress Defense | Scheme/port allowlist + post-DNS IP check + every HTTP redirect hop check | `I-04` |
| Local Node Tunnel | `kairem-node` outbound-only mTLS; zero inbound ports; scoped revocable tokens | `I-11` |
| Tamper-Evident Audit | Append-only SHA-256 hash chain over billing and security events | `I-10` |
| Supply Chain & CI | 40-char Action SHA pinning, single-owner `duyendojhs` lock, Security Gate | `I-16` |

## 3. BYOK Cryptography & Zero Secret Leakage (`I-02`, `I-18`)

- **Authenticated Encryption:** Tenant BYOK keys are encrypted with **AES-256-GCM** using subkeys derived via **HKDF-SHA256** from a versioned master Key Encryption Key (KEK), unique CSPRNG nonces, and tenant-bound AAD to prevent cross-tenant ciphertext replay.
- **Memory Scrubbing:** Decrypted key buffers exist solely for upstream request authentication and are immediately scrubbed via `zeroize`.
- **Boundary Redaction:** `Authorization`, `x-api-key`, `sk-*` tokens, BYOK keys, and node tokens are stripped from logs, traces, metrics, panic output, and HTTP error bodies.

## 4. SSRF & Private-IP Blocking (`I-04`)

- All tenant-configured or dynamic upstream endpoints enforce strict HTTPS/port allowlists and validate resolved IP addresses **after DNS resolution** and on **every redirect hop**.
- Blocked ranges include loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`).

## 5. Local Node Outbound-Only & Least Privilege (`I-11`)

- `kairem-node` establishes strictly outbound mutually authenticated TLS (**mTLS**) tunnels to Kairem; operator hosts require zero open inbound ports.
- Node credentials are scoped to declared models and a single tenant, cannot inspect or mutate control-plane state, and support instant server-side revocation.

## 6. Secret Rotation & CI Security Gate (`I-16`)

- **Key Rotation:** Master KEKs are versioned for zero-downtime re-encryption; API keys, BYOK credentials, and node mTLS certificates support dual-active overlap windows and immediate revocation.
- **Automated Scanning:** Every PR must pass `Security Gate` (Gitleaks secret scan, Trivy vulnerability scan, Bandit Python SAST, Dependency Review) with all third-party GitHub Actions pinned to **40-char commit SHAs**.
