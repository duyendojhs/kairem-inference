import Link from "next/link";
import {
  ArrowRightIcon,
  KeyIcon,
  RouteIcon,
  ServerNodeIcon,
  ShieldCheckIcon,
  TerminalIcon,
} from "@/components/Icons";
import { INITIAL_LOCAL_NODES, INITIAL_VAULT_KEYS, SYSTEM_INVARIANTS } from "@/lib/data";
import { formatMicroUsd } from "@/lib/routing";

export default function TenantOverviewPage() {
  const tier1Keys = INITIAL_VAULT_KEYS.filter((k) => k.tier === "tier1-free");
  const tier2Keys = INITIAL_VAULT_KEYS.filter((k) => k.tier === "tier2-paid");
  const rotatingKeys = INITIAL_VAULT_KEYS.filter((k) => k.quotaUsedPct >= 85);
  const activeNodes = INITIAL_LOCAL_NODES.filter((n) => n.status === "connected");

  // Default strict-free policy -> $0.00 paid spend against configured $25.00 optional Tier-2 ceiling
  const currentSpendMicroUsd = 0;
  const hardCapMicroUsd = 25_000_000;
  const spendPct = Math.min(100, Math.round((currentSpendMicroUsd / hardCapMicroUsd) * 100));

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            Tenant Control Plane · Overview
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
            Mesh Telemetry &amp; Invariant Compliance
          </h1>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            href="/app/chat"
            className="inline-flex items-center gap-1.5 rounded-md bg-[var(--color-accent)] px-3.5 py-2 text-xs font-semibold text-[var(--color-on-accent)] hover:opacity-90"
          >
            <TerminalIcon className="h-3.5 w-3.5" />
            <span>Open Chat Playground</span>
          </Link>
          <Link
            href="/app/routing"
            className="inline-flex items-center gap-1.5 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3.5 py-2 text-xs font-medium text-[var(--color-foreground)] hover:border-[var(--color-accent)]"
          >
            <RouteIcon className="h-3.5 w-3.5" />
            <span>Edit Routing Policy</span>
          </Link>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs text-[var(--color-muted-foreground)]">SPEND POLICY</span>
            <ShieldCheckIcon className="h-4 w-4 text-[var(--color-accent)]" />
          </div>
          <p className="mt-2 font-mono text-lg font-semibold text-[var(--color-accent)]">
            strict-free
          </p>
          <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
            Tier-2 paid failover locked (I-17)
          </p>
        </div>

        <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs text-[var(--color-muted-foreground)]">2-TIER KEY POOL</span>
            <KeyIcon className="h-4 w-4 text-[var(--color-accent)]" />
          </div>
          <p className="mt-2 font-mono text-lg font-semibold text-[var(--color-foreground)]">
            {tier1Keys.length} Free · {tier2Keys.length} BYOK
          </p>
          <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
            {rotatingKeys.length} key pre-emptively rotating (&ge;85%)
          </p>
        </div>

        <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs text-[var(--color-muted-foreground)]">LOCAL GPU MESH</span>
            <ServerNodeIcon className="h-4 w-4 text-[var(--color-accent)]" />
          </div>
          <p className="mt-2 font-mono text-lg font-semibold text-[var(--color-foreground)]">
            {activeNodes.length} Nodes Online
          </p>
          <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
            Outbound mTLS · 0 inbound ports (I-11)
          </p>
        </div>

        <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs text-[var(--color-muted-foreground)]">INVARIANTS</span>
            <ShieldCheckIcon className="h-4 w-4 text-[var(--color-accent)]" />
          </div>
          <p className="mt-2 font-mono text-lg font-semibold text-[var(--color-accent)]">
            {SYSTEM_INVARIANTS.length} / {SYSTEM_INVARIANTS.length} Active
          </p>
          <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
            20/20 Kani proofs · ZPR strict (I-01)
          </p>
        </div>
      </div>

      {/* Spend-vs-Hard-Cap + Key Pool Rotation */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section
          aria-labelledby="budget-card-heading"
          className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 id="budget-card-heading" className="text-sm font-semibold text-[var(--color-foreground)]">
              Hard Budget Cap Utilization (Atomic Lua Lease)
            </h2>
            <span className="rounded bg-[var(--color-primary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-accent)]">
              I-17 Fail-Closed
            </span>
          </div>

          <div className="mt-4 flex items-baseline justify-between font-mono">
            <span className="text-2xl font-semibold text-[var(--color-foreground)]">
              {formatMicroUsd(currentSpendMicroUsd)}
            </span>
            <span className="text-xs text-[var(--color-muted-foreground)]">
              Cap: {formatMicroUsd(hardCapMicroUsd)} ({spendPct}%)
            </span>
          </div>

          <div
            role="progressbar"
            aria-label="Hard budget cap utilization"
            aria-valuenow={spendPct}
            aria-valuemin={0}
            aria-valuemax={100}
            className="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-[var(--color-secondary)]"
          >
            <div
              className="h-full rounded-full bg-[var(--color-accent)] transition-all"
              style={{ width: `${Math.max(spendPct, 2)}%` }}
            />
          </div>

          <p className="mt-3 text-xs leading-5 text-[var(--color-muted-foreground)]">
            Active spend mode is <code className="font-mono text-[var(--color-foreground)]">strict-free</code>.
            Switching to <code className="font-mono text-[var(--color-foreground)]">free-then-paid</code>{" "}
            or <code className="font-mono text-[var(--color-foreground)]">paid-only</code> enforces
            pre-flight Redis Lua reservations against this integer micro-USD ceiling.
          </p>

          <Link
            href="/app/routing"
            className="mt-4 inline-flex items-center gap-1.5 font-mono text-xs text-[var(--color-accent)] hover:underline"
          >
            <span>Manage Routing &amp; Budget Policy</span>
            <ArrowRightIcon className="h-3.5 w-3.5" />
          </Link>
        </section>

        <section
          aria-labelledby="keypool-card-heading"
          className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 id="keypool-card-heading" className="text-sm font-semibold text-[var(--color-foreground)]">
              2-Tier Key Pool &amp; 85% Pre-emptive Rotation
            </h2>
            <span className="rounded bg-[var(--color-primary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-muted-foreground)]">
              AES-256-GCM Vault
            </span>
          </div>

          <ul className="mt-4 space-y-3">
            {INITIAL_VAULT_KEYS.map((key) => {
              const isHot = key.quotaUsedPct >= 85;
              return (
                <li
                  key={key.id}
                  className="rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-3"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-[var(--color-foreground)]">{key.label}</span>
                      <span className="rounded bg-[var(--color-secondary)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-muted-foreground)]">
                        {key.tier === "tier1-free" ? "Tier-1 Free" : "Tier-2 Paid"}
                      </span>
                    </div>
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        isHot ? "text-amber-400" : "text-[var(--color-accent)]"
                      }`}
                    >
                      {key.quotaUsedPct}% {isHot ? "· Rotating" : "· Ready"}
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[var(--color-secondary)]">
                    <div
                      className={`h-full rounded-full ${isHot ? "bg-amber-400" : "bg-[var(--color-accent)]"}`}
                      style={{ width: `${key.quotaUsedPct}%` }}
                    />
                  </div>
                </li>
              );
            })}
          </ul>

          <Link
            href="/app/keys"
            className="mt-4 inline-flex items-center gap-1.5 font-mono text-xs text-[var(--color-accent)] hover:underline"
          >
            <span>Open BYOK Vault &amp; Key Pool</span>
            <ArrowRightIcon className="h-3.5 w-3.5" />
          </Link>
        </section>
      </div>

      {/* Active Local GPU Nodes Summary */}
      <section
        aria-labelledby="nodes-summary-heading"
        className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 id="nodes-summary-heading" className="text-sm font-semibold text-[var(--color-foreground)]">
              Connected Outbound Local GPU Nodes (kairem-node)
            </h2>
            <p className="mt-0.5 text-xs text-[var(--color-muted-foreground)]">
              Mutually authenticated TLS reverse tunnels with zero inbound listeners (I-11).
            </p>
          </div>
          <Link
            href="/app/nodes"
            className="inline-flex items-center gap-1.5 font-mono text-xs text-[var(--color-accent)] hover:underline"
          >
            <span>Enroll or Revoke Nodes</span>
            <ArrowRightIcon className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {INITIAL_LOCAL_NODES.map((node) => (
            <div
              key={node.id}
              className="rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-[var(--color-foreground)]">
                  {node.id}
                </span>
                <span className="font-mono text-[11px] text-[var(--color-accent)]">
                  {node.rttMs}ms RTT · {node.engine}
                </span>
              </div>
              <p className="mt-1 text-xs text-[var(--color-muted-foreground)]">
                {node.gpu} · Cert {node.certFingerprint}
              </p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {node.allowedModels.map((model) => (
                  <span
                    key={model}
                    className="rounded bg-[var(--color-secondary)] px-2 py-0.5 font-mono text-[10px] text-[var(--color-foreground)]"
                  >
                    {model}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
