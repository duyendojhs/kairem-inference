# ADR-010: Cloudflare Edge & VPS Docker Compose Deployment Topology

- **Status:** Accepted
- **Date:** 2026-12-31
- **Linked Invariants:** `I-04`, `I-11`

## Context

Kairem requires global edge TLS termination, DDoS protection, and clean multi-surface routing (`kairem.com`, `app.kairem.com`, `api.kairem.com`) while keeping infrastructure simple, reproducible, and low-cost during early sprints (`S0–S6`) without premature Kubernetes complexity.

## Decision

1. **Cloudflare Edge + Tunnel (`I-04`, `I-11`):**
   - Route `kairem.com` (public/docs), `app.kairem.com` (control plane & chat), and `api.kairem.com` (universal inference API) through **Cloudflare Proxied DNS** with **SSL/TLS Full (Strict)** and **Cloudflare Tunnel (`cloudflared`)** so the origin VPS exposes zero public inbound application or database ports.
   - Reserve scale subdomains **`tunnel.kairem.com`**, **`staging-api.kairem.com`**, **`status.kairem.com`**, and **`docs.kairem.com`** for future dedicated surfaces.
2. **VPS Docker Compose First:** Run `kairem-gateway`, PostgreSQL 16, Redis 7, and Next.js on a VPS via **`compose.yml`** (local/dev) and **standalone `compose.prod.yml`** (production with internal-only DB/Redis networks and health checks; non-root users and resource limits are scheduled **S6 hardening targets**, not yet present in S0 `compose.prod.yml`).
3. **Kubernetes Deferral Trigger:** Explicitly defer Kubernetes/Helm orchestration until fleet scale reaches **`>= 3–5` dedicated GPU nodes**, while keeping all services stateless 12-factor containers so migration remains straightforward when triggered.

## Alternatives Rejected

- **Day-1 Kubernetes (EKS/GKE/k3s):** Adds high control-plane cost, YAML sprawl, and operational toil before multi-node GPU scheduling is needed.
- **Direct public VPS IP + manual Nginx Certbot:** Exposes origin IP to direct DDoS and widens inbound attack surface.

## Consequences

- **Positive:** Sub-minute reproducible deployments, zero exposed origin DB/Redis ports, and minimal fixed monthly infrastructure cost.
- **Trade-off:** Vertical VPS scaling and blue/green Compose restarts bound single-host high availability until multi-node scale triggers Kubernetes.

## Verification Gate

- `python scripts/ci/verify_compose_env.py --self-test` validating environment variable contracts and positive/negative cases.
- `docker compose --env-file .env.example -f compose.prod.yml config -q` confirming valid standalone production config with zero public host-port bindings for PostgreSQL or Redis.
