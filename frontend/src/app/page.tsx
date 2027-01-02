import Link from "next/link";
import {
  ArrowRightIcon,
  KeyIcon,
  RouteIcon,
  ServerNodeIcon,
  ShieldCheckIcon,
} from "@/components/Icons";
import { ProtocolQuickstart } from "@/components/ProtocolQuickstart";
import { PublicFooter } from "@/components/PublicFooter";
import { PublicHeader } from "@/components/PublicHeader";
import { SYSTEM_INVARIANTS, VERIFIED_BENCHMARKS } from "@/lib/data";

export default function LandingPage() {
  return (
    <div className="flex min-h-screen flex-col bg-[var(--color-background)]">
      <PublicHeader />

      <main id="main-content" className="flex-1">
        {/* Hero Section */}
        <section className="swiss-grid border-b border-[var(--color-border)]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:px-8 lg:py-24">
            <div className="grid grid-cols-1 items-start gap-12 lg:grid-cols-12">
              <div className="flex flex-col gap-6 lg:col-span-6">
                <div className="inline-flex w-fit items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1 font-mono text-xs text-[var(--color-accent)]">
                  <span className="h-2 w-2 rounded-full bg-[var(--color-accent)]" aria-hidden="true" />
                  <span>RUST DATA PLANE · BUILD CONTRACT v1.0 · ZERO-PROMPT-RETENTION</span>
                </div>

                <h1 className="text-4xl font-semibold tracking-tight text-[var(--color-foreground)] sm:text-5xl">
                  Deterministic AI inference routing across every protocol and GPU.
                </h1>

                <p className="max-w-xl text-base leading-7 text-[var(--color-muted-foreground)]">
                  Kairem unifies OpenAI, Anthropic, Gemini, and Ollama behind one zero-DOM Rust
                  gateway (<code className="font-mono text-[var(--color-foreground)]">api.kairem.com</code>).
                  Enforce <code className="font-mono text-[var(--color-foreground)]">strict-free</code>{" "}
                  zero-spend guarantees, 85% pre-emptive key rotation, fail-closed hard budget caps,
                  and outbound-only mTLS local GPU nodes.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <Link
                    href="/app"
                    className="inline-flex items-center gap-2 rounded-md bg-[var(--color-accent)] px-5 py-2.5 text-sm font-semibold text-[var(--color-on-accent)] transition-opacity hover:opacity-90"
                  >
                    <span>Open Control Plane</span>
                    <ArrowRightIcon className="h-4 w-4" />
                  </Link>
                  <Link
                    href="/docs"
                    className="inline-flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-5 py-2.5 text-sm font-medium text-[var(--color-foreground)] transition-colors hover:border-[var(--color-accent)]"
                  >
                    <span>Protocol &amp; Node Docs</span>
                  </Link>
                </div>

                <dl className="grid grid-cols-2 gap-3 pt-4 sm:grid-cols-4">
                  <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] p-3">
                    <dt className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                      Peak Speedup
                    </dt>
                    <dd className="mt-1 font-mono text-lg font-semibold text-[var(--color-accent)]">
                      18.85x
                    </dd>
                  </div>
                  <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] p-3">
                    <dt className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                      p99 Latency
                    </dt>
                    <dd className="mt-1 font-mono text-lg font-semibold text-[var(--color-foreground)]">
                      30.77x lower
                    </dd>
                  </div>
                  <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] p-3">
                    <dt className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                      Kani Proofs
                    </dt>
                    <dd className="mt-1 font-mono text-lg font-semibold text-[var(--color-foreground)]">
                      20 / 20
                    </dd>
                  </div>
                  <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-card)] p-3">
                    <dt className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                      Oracle Parity
                    </dt>
                    <dd className="mt-1 font-mono text-lg font-semibold text-[var(--color-accent)]">
                      100%
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="lg:col-span-6">
                <ProtocolQuickstart />
              </div>
            </div>
          </div>
        </section>

        {/* Verified Rust-vs-Python Benchmarks (I-19) */}
        <section id="benchmarks" className="border-b border-[var(--color-border)] py-16 lg:py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
              <div>
                <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
                  Invariant I-19 · Verified Offline Harness
                </p>
                <h2 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)] sm:text-3xl">
                  Rust Data Plane vs. Python Reference Oracles (B1–B5)
                </h2>
              </div>
              <p className="max-w-md text-sm text-[var(--color-muted-foreground)]">
                Measured offline on identical fixtures and hardware profiles (77/77 B1–B4 +
                differential parity corpus; 120/120 B5 concurrent HTTP SSE parity). Hard floor:
                100% parity, &ge; 2.0x RPS, &le; 1/3 p99 overhead, and &le; 1/3 peak RSS.
              </p>
            </div>

            <div className="mt-8 overflow-x-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-card)]">
              <table className="w-full min-w-[680px] border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-[var(--color-border)] bg-[var(--color-primary)] font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]">
                    <th scope="col" className="px-4 py-3">
                      Case
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Workload
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Baseline Oracle
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Throughput
                    </th>
                    <th scope="col" className="px-4 py-3">
                      p99 Overhead
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Peak RSS
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Parity
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-border)]">
                  {VERIFIED_BENCHMARKS.map((row) => {
                    const isHighlight = row.id === "B5";
                    return (
                      <tr
                        key={row.id}
                        className={isHighlight ? "bg-[var(--color-muted)]/70" : undefined}
                      >
                        <td className="px-4 py-3.5 font-mono text-xs font-semibold text-[var(--color-accent)]">
                          {row.id}
                        </td>
                        <td className="px-4 py-3.5 font-medium text-[var(--color-foreground)]">
                          {row.workload}
                        </td>
                        <td className="px-4 py-3.5 text-xs text-[var(--color-muted-foreground)]">
                          {row.baseline}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs font-semibold text-[var(--color-accent)]">
                          {row.rpsSpeedup}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[var(--color-foreground)]">
                          {row.p99Reduction}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[var(--color-foreground)]">
                          {row.rssReduction}
                        </td>
                        <td className="px-4 py-3.5 font-mono text-xs text-[var(--color-accent)]">
                          {row.parity}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* 2-Tier Key Pool & Hybrid Mesh Architecture */}
        <section id="architecture" className="border-b border-[var(--color-border)] py-16 lg:py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
              2-Tier Key Pool &amp; Hybrid Deployment
            </p>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)] sm:text-3xl">
              Zero unintended spend across Cloud BYOK and Self-Hosted GPUs
            </h2>

            <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-3">
              <article className="flex flex-col gap-3 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-6">
                <div className="flex items-center justify-between">
                  <KeyIcon className="h-5 w-5 text-[var(--color-accent)]" />
                  <span className="rounded border border-[var(--color-border)] bg-[var(--color-primary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-accent)]">
                    I-17 · Tier-1 / Tier-2
                  </span>
                </div>
                <h3 className="text-base font-semibold text-[var(--color-foreground)]">
                  2-Tier Key Pool &amp; 85% Rotation
                </h3>
                <p className="text-sm leading-6 text-[var(--color-muted-foreground)]">
                  Isolates Tier-1 Free/Promo pools from Tier-2 Paid BYOK vaults encrypted with
                  AES-256-GCM + HKDF-SHA256. Keys hitting 85% RPM/TPM/RPD rotate pre-emptively
                  before hitting upstream 429 walls.
                </p>
              </article>

              <article className="flex flex-col gap-3 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-6">
                <div className="flex items-center justify-between">
                  <RouteIcon className="h-5 w-5 text-[var(--color-accent)]" />
                  <span className="rounded border border-[var(--color-border)] bg-[var(--color-primary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-foreground)]">
                    I-09 · I-18
                  </span>
                </div>
                <h3 className="text-base font-semibold text-[var(--color-foreground)]">
                  Fail-Closed Budget &amp; Capability Parity
                </h3>
                <p className="text-sm leading-6 text-[var(--color-muted-foreground)]">
                  Atomic Redis Lua pre-flight budget leases prevent concurrent spend races. Any
                  failover candidate missing requested tools, vision, structured JSON, or context
                  window is deterministically skipped.
                </p>
              </article>

              <article className="flex flex-col gap-3 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-6">
                <div className="flex items-center justify-between">
                  <ServerNodeIcon className="h-5 w-5 text-[var(--color-accent)]" />
                  <span className="rounded border border-[var(--color-border)] bg-[var(--color-primary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-foreground)]">
                    I-08 · I-11
                  </span>
                </div>
                <h3 className="text-base font-semibold text-[var(--color-foreground)]">
                  Self-Hosted GPU Mesh vs. Cloud
                </h3>
                <p className="text-sm leading-6 text-[var(--color-muted-foreground)]">
                  Connect on-prem Ollama, vLLM, or SGLang GPUs via outbound-only mTLS
                  (<code className="font-mono text-xs text-[var(--color-foreground)]">kairem-node</code>)
                  with zero open inbound firewall ports, instant revocation, and &lt;50ms abort
                  propagation.
                </p>
              </article>
            </div>
          </div>
        </section>

        {/* Non-Negotiable Invariants Grid (I-01..I-19) */}
        <section id="invariants" className="py-16 lg:py-20">
          <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
            <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
              <div>
                <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
                  Bijectively Verified in CI · Zero Silent Skips
                </p>
                <h2 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)] sm:text-3xl">
                  19 Non-Negotiable System Invariants (I-01..I-19)
                </h2>
              </div>
              <div className="inline-flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1.5 font-mono text-xs text-[var(--color-foreground)]">
                <ShieldCheckIcon className="h-4 w-4 text-[var(--color-accent)]" />
                <span>All 19 invariants enforced offline</span>
              </div>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {SYSTEM_INVARIANTS.map((inv) => (
                <div
                  key={inv.id}
                  className="flex flex-col gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-[var(--color-accent)]">
                      {inv.id}
                    </span>
                    <span className="rounded bg-[var(--color-secondary)] px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                      {inv.category}
                    </span>
                  </div>
                  <h3 className="text-sm font-semibold text-[var(--color-foreground)]">
                    {inv.name}
                  </h3>
                  <p className="text-xs leading-5 text-[var(--color-muted-foreground)]">
                    {inv.summary}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <PublicFooter />
    </div>
  );
}
