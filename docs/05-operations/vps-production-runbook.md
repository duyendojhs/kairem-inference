# Kairem VPS Production Operations Runbook

- **Owner:** `@duyendojhs`
- **Architecture Baseline:** [`ADR-010`](../adr/ADR-010-edge-vps-topology.md), [`ADR-009`](../adr/ADR-009-audit-hash-chain.md)
- **Linked Invariants:** `I-02`, `I-03`, `I-04`, `I-08`, `I-09`, `I-10`, `I-11`, `I-17`
- **Compose Entrypoint:** [`compose.prod.yml`](../../compose.prod.yml)

This runbook governs single-VPS production deployments of Kairem (`kairem-gateway`, `kairem-web`, PostgreSQL 16, Redis 7, and `cloudflared`) with zero publicly exposed origin application or database ports.

---

## 1. Prerequisites & VPS Host Hardening

### 1.1 Minimum Host Sizing
- **OS:** Ubuntu 24.04 LTS or Debian 12 (x86_64 or arm64).
- **Resources:** 4 vCPU, 4 GB RAM, 40 GB SSD (matches default container `mem_limit` and `cpus` allocations in `compose.prod.yml`).
- **Software:** Docker Engine >= 26 with Compose plugin v2 (`docker compose version`), `openssl`, `curl`, and `ufw`.

### 1.2 Non-Root Deploy User & SSH Lock-Down
1. Create a dedicated non-root operator account (`kairem-ops`) in the `docker` group and disable root password SSH login:
   ```bash
   sudo adduser --disabled-password --gecos "Kairem Ops" kairem-ops
   sudo usermod -aG docker kairem-ops
   sudo install -d -m 0750 -o kairem-ops -g kairem-ops /opt/kairem
   ```
2. Enforce SSH key-only authentication in `/etc/ssh/sshd_config.d/99-kairem-hardening.conf`:
   ```text
   PermitRootLogin no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   ```
   Reload SSH (`sudo systemctl reload ssh`) only after verifying key login in a second terminal.

### 1.3 Host Firewall (UFW Deny-All Inbound)
Per `ADR-010`, all user and node traffic enters via outbound Cloudflare Tunnel (`cloudflared`). The VPS exposes **zero** public HTTP, HTTPS, PostgreSQL, or Redis ports:
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw limit OpenSSH
sudo ufw enable
sudo ufw status verbose
```
Configure Docker daemon log rotation in `/etc/docker/daemon.json` (`max-size: "20m"`, `max-file: "5"`) to prevent disk exhaustion on long-running VPS hosts.

---

## 2. Cloudflare Edge & Tunnel Setup

### 2.1 DNS & SSL/TLS Policy (`I-04`, `I-11`)
1. Configure **SSL/TLS encryption mode = Full (Strict)** and enable **Always Use HTTPS** and **Minimum TLS Version = 1.2** on the `kairem.com` zone.
2. Create **Proxied (orange-cloud)** `CNAME` records pointing to `<tunnel-id>.cfargotunnel.com` for:
   - `kairem.com` (public marketing & docs surface)
   - `app.kairem.com` (control plane & chat console)
   - `api.kairem.com` (universal inference API + `kairem-node` mTLS WSS ingress)
   - Optional scale subdomain `tunnel.kairem.com` when separating node WSS traffic from `api.kairem.com/v1/nodes/connect`.

### 2.2 Cloudflare Tunnel Ingress Rules
In Cloudflare Zero Trust (`Networks -> Tunnels`), configure public hostnames routing strictly over the internal `kairem_edge` Docker network:

| Public Hostname | Origin Service (Docker DNS on `kairem_edge`) | Notes |
| :--- | :--- | :--- |
| `kairem.com` | `http://kairem-web:3000` | Public landing & documentation |
| `app.kairem.com` | `http://kairem-web:3000` | Next.js control plane; talks to `kairem-gateway` via API |
| `api.kairem.com` | `http://kairem-gateway:8080` | OpenAI/Anthropic/Gemini/Ollama inference + `/v1/nodes/connect` WSS |
| Catch-all | `http_status:404` | Mandatory fail-closed fallback |

Store the issued tunnel token in `.env` as `CLOUDFLARE_TUNNEL_TOKEN` (never commit `.env`).

---

## 3. Secret Generation & Rotation

### 3.1 CSPRNG Secret Provisioning (`I-02`, `I-10`)
Copy `.env.example` to `/opt/kairem/.env` and replace every placeholder with high-entropy CSPRNG secrets:
```bash
cp .env.example /opt/kairem/.env
chmod 0600 /opt/kairem/.env

openssl rand -base64 32   # -> KAIREM_MASTER_ENCRYPTION_KEY (32-byte AES-256-GCM master key)
openssl rand -hex 32      # -> KAIREM_API_KEY_HMAC_SECRET (64-char hex)
openssl rand -hex 32      # -> KAIREM_AUDIT_HMAC_SECRET (64-char hex)
openssl rand -hex 24      # -> POSTGRES_PASSWORD
openssl rand -hex 24      # -> REDIS_PASSWORD
```
Set internal container connection strings and runtime web settings in `/opt/kairem/.env`:
- `DATABASE_URL=postgres://kairem:<POSTGRES_PASSWORD>@postgres:5432/kairem`
- `REDIS_URL=redis://:<REDIS_PASSWORD>@redis:6379/0`
- `KAIREM_IMAGE_TAG=<pinned-release-tag>` (never `:latest`)
- `KAIREM_PUBLIC_API_BASE_URL=https://api.kairem.com` (read at runtime by `kairem-web` `/api/config` so the same GHCR image works across staging/production without rebuilding; `KAIREM_DEMO_MODE` stays hard-pinned to `"false"` in `compose.prod.yml`)
- Optional `KAIREM_TUNNEL_BIND_ADDR` when isolating `kairem-node` WSS ingress onto a dedicated bind address (`KAIREM_MODE=production` is set by `compose.prod.yml`)

### 3.2 Secret Rotation Procedure
- **`POSTGRES_PASSWORD` / `REDIS_PASSWORD`:** Update the database/Redis credential first, update `.env`, and recreate `kairem-gateway` (`docker compose --env-file .env -f compose.prod.yml up -d --no-deps --force-recreate kairem-gateway`).
- **`KAIREM_MASTER_ENCRYPTION_KEY` (BYOK Envelope Key):** Re-wrap active `kairem.byok_keys` rows under the incremented key version (`HKDF-SHA256` + `AES-256-GCM` with tenant AAD) before retiring the prior master key version.
- **`KAIREM_AUDIT_HMAC_SECRET`:** Increment `hmac_key_version` when rotating so offline verifiers validate historical segments with the archived key version and new entries with the active key version.
- **`CLOUDFLARE_TUNNEL_TOKEN`:** Rotate inside Cloudflare Zero Trust, update `.env`, and recreate `cloudflared`.

---

## 4. Image Publishing (GHCR), Initial Deploy & PostgreSQL 16 Migrations

### 4.0 Building & Publishing Pinned GHCR Images
Release images (`ghcr.io/duyendojhs/kairem-gateway` and `ghcr.io/duyendojhs/kairem-web`) are built and attested by [`.github/workflows/release-images.yml`](../../.github/workflows/release-images.yml):
- **Automatic release publish:** Pushing a semver tag (`v*`, e.g. `v0.1.0`) builds `linux/amd64` images from `infra/docker/gateway.Dockerfile` and `infra/docker/frontend.Dockerfile`, publishes semver + `sha-*` tags to GHCR, and attaches SLSA provenance (`mode=max`) and SBOM attestations.
- **Manual dry-run or controlled publish:** Trigger `workflow_dispatch` with `publish: false` (default) to verify Docker builds without pushing, or set `publish: true` (with optional `image_tag` override) to push a pinned release tag.
- On the VPS, pin `KAIREM_IMAGE_TAG` in `/opt/kairem/.env` to the published tag (never `:latest`) before pulling images.

### 4.1 Pre-Flight Validation
Validate Compose syntax, strict `:?` secret contracts, and non-root hardening before starting containers:
```bash
python3 scripts/ci/verify_compose_env.py
docker compose --env-file /opt/kairem/.env -f compose.prod.yml --profile tunnel config -q
```

### 4.2 Start Data Plane & Run Migrations (`0001..0005`)
1. Bring up PostgreSQL 16 and Redis 7 on `kairem_internal`:
   ```bash
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml up -d postgres redis
   ```
2. Apply all SQL migrations (`0001_tenants_and_credentials.sql` through `0005_settlement_outbox.sql`) twice from an ephemeral container attached to the `kairem_internal` Compose network (because `postgres` exposes zero host ports on `kairem_internal`, `sqlx` must run inside that internal network):
   ```bash
   INTERNAL_NET=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' \
     "$(docker compose --env-file /opt/kairem/.env -f compose.prod.yml ps -q postgres)")
   docker run --rm --network "$INTERNAL_NET" \
     --env-file /opt/kairem/.env \
     -v "$(command -v sqlx):/usr/local/bin/sqlx:ro" \
     -v "$(pwd)/rust/migrations:/migrations:ro" \
     debian:12.11-slim \
     sh -eu -c 'sqlx migrate run --source /migrations && sqlx migrate run --source /migrations'
   ```
3. On an isolated staging database (never with production tenant rows), execute the RLS & privilege verification suite (`7` `FORCE ROW LEVEL SECURITY` tables, append-only `usage_ledger`/`audit_chain`, and column-scoped `settlement_outbox` grants):
   ```bash
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T postgres \
     psql -X -U "${POSTGRES_USER:-kairem}" -d "${POSTGRES_DB:-kairem}" -v ON_ERROR_STOP=1 \
     < rust/crates/kairem-storage/tests/tenant_schema.sql
   ```

### 4.3 Gateway Config Check & Full Stack Start
1. Run the gateway configuration pre-flight check before exposing traffic:
   ```bash
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml run --rm --no-deps \
     kairem-gateway --check-config
   ```
2. Launch `kairem-gateway`, `kairem-web`, and `cloudflared`:
   ```bash
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml --profile tunnel up -d
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml --profile tunnel ps
   ```

---

## 5. Health Checks, Monitoring & Backup/Restore

### 5.1 Health Endpoints & Container Readiness
`compose.prod.yml` wires `kairem-gateway`'s Docker `healthcheck` directly to `/readyz` (never `/healthz`) so `kairem-web` (`depends_on: kairem-gateway: condition: service_healthy`) waits until PostgreSQL 16 and Redis 7 readiness probes succeed before serving traffic. Verify liveness, readiness, and runtime web config without opening any host port:
```bash
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T kairem-gateway \
  curl -fsS http://127.0.0.1:8080/healthz
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T kairem-gateway \
  curl -fsS http://127.0.0.1:8080/readyz
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T kairem-web \
  node -e "fetch('http://127.0.0.1:3000/api/health').then(r=>process.exit(r.ok?0:1))"
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T kairem-web \
  node -e "fetch('http://127.0.0.1:3000/api/config').then(r=>r.json()).then(c=>{console.log(c);process.exit(c.apiBaseUrl?0:1)})"
```
Monitor container health status, restart counts, `kairem-gateway` latency/error rates, `kairem.settlement_outbox` pending row depth, and Cloudflare Tunnel connector status.

### 5.2 PostgreSQL 16 Backup & Restore
- **Daily Encrypted Backup:**
  ```bash
  TS=$(date -u +%Y%m%dT%H%M%SZ)
  docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T postgres \
    pg_dump -U "${POSTGRES_USER:-kairem}" -d "${POSTGRES_DB:-kairem}" --format=custom --no-owner \
    > "/var/backups/kairem/pg-${TS}.dump"
  chmod 0600 "/var/backups/kairem/pg-${TS}.dump"
  ```
- **Restore Drill (to fresh database):**
  ```bash
  docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T postgres \
    pg_restore -U "${POSTGRES_USER:-kairem}" -d "${POSTGRES_DB:-kairem}" --clean --if-exists --no-owner \
    < "/var/backups/kairem/pg-${TS}.dump"
  ```

### 5.3 Redis 7 AOF Verification
Redis runs with `--appendonly yes` and authenticated `REDISCLI_AUTH` on `kairem_internal`. Verify AOF status and trigger a safe background rewrite when needed:
```bash
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T redis redis-cli INFO persistence
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T redis redis-cli BGREWRITEAOF
```

---

## 6. Incident & Chaos Recovery Drills

Run these drills quarterly in staging and after major upgrades.

### 6.1 Redis Outage (`> 300s`) & `SettlementOutbox` Reconciliation (`I-09`, `I-17`)
1. **Expected Failure Behavior:** While Redis is unreachable, `kairem-gateway` fails closed on new paid-tier budget reservations (zero unintended spend) and persists any post-dispatch unsettled leases into PostgreSQL `kairem.settlement_outbox` (`status = 'pending'`).
2. **Recovery Steps:**
   - Restore the `redis` container (`docker compose --env-file /opt/kairem/.env -f compose.prod.yml up -d redis`) and verify `redis-cli ping` returns `PONG`.
   - Confirm `kairem-gateway` `/readyz` returns `200 OK` and reloads Lua `EVALSHA` scripts automatically on `NOSCRIPT`.
   - Inspect pending outbox rows and confirm `reconcile_pending_settlements` drains them to `reconciled`:
     ```bash
     docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T postgres \
       psql -U "${POSTGRES_USER:-kairem}" -d "${POSTGRES_DB:-kairem}" \
       -c "SELECT status, count(*) FROM kairem.settlement_outbox GROUP BY status;"
     ```

### 6.2 `kairem-node` Credential Revocation (`< 50ms` Halt, `I-08`, `I-11`)
1. Revoke the compromised node credential via the Control API (marks credential revoked and broadcasts `TunnelFrame::Revoke` on the active mTLS WSS hub session).
2. Verify in gateway logs that the hub closes the node session and cancels active streams within `< 50ms`, halting local Ollama/vLLM inference immediately.
3. Confirm subsequent reconnect attempts with the revoked certificate fingerprint or token fail closed before stream registration.

### 6.3 Gateway Rolling Restart
1. Pull the pinned release image (`KAIREM_IMAGE_TAG`) and run `--check-config` first.
2. Recreate only the gateway service without restarting PostgreSQL or Redis:
   ```bash
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml pull kairem-gateway
   docker compose --env-file /opt/kairem/.env -f compose.prod.yml up -d --no-deps --force-recreate kairem-gateway
   ```
3. Verify `/healthz` and `/readyz` pass within `15s`, connected `kairem-node` agents reconnect automatically with bounded backoff, and in-flight client aborts propagate cleanly without leaked Redis leases.

### 6.4 Offline Audit Hash-Chain Verification (`I-10`, `ADR-009`)
Use the read-only `kairem_auditor` PostgreSQL role (which bypasses per-tenant RLS for global linear chain auditing while having zero `INSERT`/`UPDATE`/`DELETE` privileges) to export and verify sequential `seq_no` continuity and `prev_mac -> entry_mac` linkage:
```bash
docker compose --env-file /opt/kairem/.env -f compose.prod.yml exec -T postgres \
  psql -X -U "${POSTGRES_USER:-kairem}" -d "${POSTGRES_DB:-kairem}" -v ON_ERROR_STOP=1 -c "
BEGIN;
SET LOCAL ROLE kairem_auditor;
WITH ordered AS (
  SELECT seq_no, prev_mac, entry_mac,
         LAG(seq_no) OVER (ORDER BY seq_no) AS prior_seq,
         LAG(entry_mac) OVER (ORDER BY seq_no) AS prior_mac
  FROM kairem.audit_chain
)
SELECT count(*) AS chain_breaks
FROM ordered
WHERE (prior_seq IS NULL AND (seq_no <> 1 OR prev_mac <> decode(repeat('00', 32), 'hex')))
   OR (prior_seq IS NOT NULL AND (seq_no <> prior_seq + 1 OR prev_mac <> prior_mac));
COMMIT;
"
```
Expected result: `chain_breaks = 0`. Any non-zero result is a **P0 security incident** requiring immediate snapshot preservation and key rotation.
