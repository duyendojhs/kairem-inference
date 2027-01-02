"use client";

import { useMemo, useState } from "react";
import { INITIAL_MODEL_CANDIDATES } from "@/lib/data";
import {
  DEFAULT_ROUTING_POLICY,
  filterEligibleCandidates,
  formatMicroUsd,
  parseUsdToMicroUsd,
  validateRoutingPolicy,
  type RoutingPolicy,
  type SpendMode,
} from "@/lib/routing";
import { AlertTriangleIcon, CheckIcon, RouteIcon, ShieldCheckIcon } from "./Icons";

export function RoutingPolicyEditor() {
  const [spendMode, setSpendMode] = useState<SpendMode>(DEFAULT_ROUTING_POLICY.spendMode);
  const [hardCapUsdInput, setHardCapUsdInput] = useState<string>("");
  const [budgetStoreReachable, setBudgetStoreReachable] = useState<boolean>(true);
  const [preemptiveRotationPct, setPreemptiveRotationPct] = useState<number>(85);
  const [maxRetries, setMaxRetries] = useState<number>(2);
  const [preferLocalNodes, setPreferLocalNodes] = useState<boolean>(true);
  const [tools, setTools] = useState<boolean>(true);
  const [vision, setVision] = useState<boolean>(false);
  const [structuredJson, setStructuredJson] = useState<boolean>(false);
  const [minContextTokens, setMinContextTokens] = useState<number>(32_000);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const policy: RoutingPolicy = useMemo(
    () => ({
      name: `tenant-${spendMode}`,
      spendMode,
      hardBudgetCapMicroUsd: parseUsdToMicroUsd(hardCapUsdInput),
      budgetStoreReachable,
      preemptiveRotationPct,
      requiredCapabilities: {
        tools,
        vision,
        structuredJson,
        minContextTokens,
      },
      maxRetries,
      preferLocalNodes,
    }),
    [
      spendMode,
      hardCapUsdInput,
      budgetStoreReachable,
      preemptiveRotationPct,
      tools,
      vision,
      structuredJson,
      minContextTokens,
      maxRetries,
      preferLocalNodes,
    ]
  );

  const validation = useMemo(() => validateRoutingPolicy(policy), [policy]);
  const evaluation = useMemo(
    () => filterEligibleCandidates(INITIAL_MODEL_CANDIDATES, policy),
    [policy]
  );

  function handleSave(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!validation.valid) {
      setSavedNotice(null);
      return;
    }
    const capDisplay =
      policy.hardBudgetCapMicroUsd && policy.hardBudgetCapMicroUsd > 0
        ? formatMicroUsd(policy.hardBudgetCapMicroUsd)
        : "none (Tier-2 locked)";
    setSavedNotice(`Policy "${policy.name}" compiled and verified (${capDisplay}).`);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            I-17 Fail-Closed Budget · I-18 Capability Parity
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
            Routing DSL &amp; Hard Budget Cap Policy
          </h1>
        </div>

        <div className="inline-flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1.5 font-mono text-xs text-[var(--color-foreground)]">
          <RouteIcon className="h-4 w-4 text-[var(--color-accent)]" />
          <span>
            Paid Failover:{" "}
            <strong
              className={
                validation.allowsPaidFailover
                  ? "text-[var(--color-accent)]"
                  : "text-[var(--color-muted-foreground)]"
              }
            >
              {validation.allowsPaidFailover ? "ENABLED (CAPPED)" : "BLOCKED"}
            </strong>
          </span>
        </div>
      </div>

      {/* Honest Local-Session Preview Notice */}
      <div
        role="note"
        aria-label="Local session preview notice"
        className="flex items-start gap-2.5 rounded-md border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
      >
        <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <span>
          <strong className="font-semibold">Local-session preview:</strong> Routing DSL rules and
          fail-closed budget validations run in local browser session state until tenant
          control-plane CRUD APIs are enabled. Changes are not persisted to Postgres.
        </span>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Editor Form */}
        <form
          onSubmit={handleSave}
          className="space-y-5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5 lg:col-span-7"
        >
          <fieldset className="space-y-2.5">
            <legend className="font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]">
              2-Tier Spend Policy Mode (I-17)
            </legend>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {(["strict-free", "free-then-paid", "paid-only"] as const).map((mode) => {
                const selected = spendMode === mode;
                return (
                  <label
                    key={mode}
                    className={`flex flex-col gap-1 rounded-md border p-3 transition-colors ${
                      selected
                        ? "border-[var(--color-accent)] bg-[var(--color-secondary)]"
                        : "border-[var(--color-border)] bg-[var(--color-primary)] hover:border-[var(--color-muted-foreground)]"
                    }`}
                  >
                    <span className="flex items-center gap-2 font-mono text-xs font-semibold text-[var(--color-foreground)]">
                      <input
                        type="radio"
                        name="spendMode"
                        value={mode}
                        checked={selected}
                        onChange={() => {
                          setSpendMode(mode);
                          setSavedNotice(null);
                        }}
                      />
                      <span>{mode}</span>
                    </span>
                    <span className="text-[11px] text-[var(--color-muted-foreground)]">
                      {mode === "strict-free"
                        ? "Tier-1 Free only · $0 spend"
                        : mode === "free-then-paid"
                          ? "Tier-1 first · capped Tier-2"
                          : "Tier-2 BYOK · capped"}
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="hard-budget-cap"
                className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
              >
                Hard Budget Cap (USD)
              </label>
              <input
                id="hard-budget-cap"
                type="number"
                step="0.50"
                min="0"
                value={hardCapUsdInput}
                onChange={(e) => {
                  setHardCapUsdInput(e.target.value);
                  setSavedNotice(null);
                }}
                placeholder="Required for paid modes (e.g. 25)"
                className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)] placeholder:text-[var(--color-muted-foreground)]"
              />
              <p className="mt-1 font-mono text-[11px] text-[var(--color-muted-foreground)]">
                micro-USD:{" "}
                {policy.hardBudgetCapMicroUsd !== null
                  ? policy.hardBudgetCapMicroUsd.toLocaleString("en-US")
                  : "unset"}
              </p>
            </div>

            <div>
              <label
                htmlFor="preemptive-rotation"
                className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
              >
                Pre-emptive Rotation (%)
              </label>
              <input
                id="preemptive-rotation"
                type="number"
                min={50}
                max={99}
                value={preemptiveRotationPct}
                onChange={(e) => setPreemptiveRotationPct(Number(e.target.value))}
                className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
              />
              <p className="mt-1 font-mono text-[11px] text-[var(--color-muted-foreground)]">
                Default 85% RPM/TPM/RPD rotation
              </p>
            </div>
          </div>

          <fieldset className="space-y-2.5">
            <legend className="font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]">
              Capability Parity Matrix (I-18)
            </legend>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <label className="flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 text-xs text-[var(--color-foreground)]">
                <input
                  type="checkbox"
                  checked={tools}
                  onChange={(e) => setTools(e.target.checked)}
                />
                <span>Function Tools</span>
              </label>
              <label className="flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 text-xs text-[var(--color-foreground)]">
                <input
                  type="checkbox"
                  checked={vision}
                  onChange={(e) => setVision(e.target.checked)}
                />
                <span>Vision / Multimodal</span>
              </label>
              <label className="flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 text-xs text-[var(--color-foreground)]">
                <input
                  type="checkbox"
                  checked={structuredJson}
                  onChange={(e) => setStructuredJson(e.target.checked)}
                />
                <span>Structured JSON</span>
              </label>
            </div>

            <div className="grid grid-cols-1 gap-4 pt-1 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="min-context"
                  className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
                >
                  Min Context Window (tokens)
                </label>
                <select
                  id="min-context"
                  value={minContextTokens}
                  onChange={(e) => setMinContextTokens(Number(e.target.value))}
                  className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
                >
                  <option value={32000}>32,000 tokens</option>
                  <option value={65536}>65,536 tokens</option>
                  <option value={128000}>128,000 tokens</option>
                  <option value={200000}>200,000 tokens</option>
                  <option value={1000000}>1,000,000 tokens</option>
                </select>
              </div>

              <div>
                <label
                  htmlFor="max-retries"
                  className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
                >
                  Pre-First-Byte Retries (I-09)
                </label>
                <input
                  id="max-retries"
                  type="number"
                  min={0}
                  max={5}
                  value={maxRetries}
                  onChange={(e) => setMaxRetries(Number(e.target.value))}
                  className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
                />
              </div>
            </div>
          </fieldset>

          <div className="flex flex-wrap gap-4 border-t border-[var(--color-border)] pt-3 text-xs text-[var(--color-foreground)]">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={preferLocalNodes}
                onChange={(e) => setPreferLocalNodes(e.target.checked)}
              />
              <span>Prefer outbound local GPU nodes first</span>
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={budgetStoreReachable}
                onChange={(e) => setBudgetStoreReachable(e.target.checked)}
              />
              <span>Redis atomic budget store reachable</span>
            </label>
          </div>

          {/* Fail-Closed Errors (I-17) */}
          {validation.errors.length > 0 && (
            <div
              role="alert"
              className="space-y-1.5 rounded-md border border-[var(--color-destructive)] bg-[var(--color-destructive)]/15 p-3.5 text-xs text-red-200"
            >
              {validation.errors.map((err) => (
                <div key={err.code} className="flex items-start gap-2">
                  <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-destructive)]" />
                  <span>{err.message}</span>
                </div>
              ))}
            </div>
          )}

          {validation.warnings.length > 0 && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              {validation.warnings.map((w) => (
                <p key={w}>{w}</p>
              ))}
            </div>
          )}

          {savedNotice && (
            <div
              role="status"
              className="flex items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-accent)]"
            >
              <CheckIcon className="h-4 w-4 shrink-0" />
              <span>{savedNotice}</span>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={!validation.valid}
              className="rounded-md bg-[var(--color-accent)] px-4 py-2 text-xs font-semibold text-[var(--color-on-accent)] transition-opacity hover:opacity-90 disabled:opacity-40"
            >
              Save Routing Policy
            </button>
          </div>
        </form>

        {/* Live Candidate Order + JSON Preview */}
        <div className="space-y-5 lg:col-span-5">
          <section
            aria-label="Deterministic candidate dispatch order"
            className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
          >
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-[var(--color-foreground)]">
                Resolved Dispatch Order ({evaluation.eligible.length} Eligible)
              </h2>
              <ShieldCheckIcon className="h-4 w-4 text-[var(--color-accent)]" />
            </div>

            {evaluation.blockedReason ? (
              <p className="mt-3 rounded-md border border-[var(--color-destructive)]/60 bg-[var(--color-destructive)]/10 p-3 font-mono text-xs text-red-200">
                DISPATCH BLOCKED: {evaluation.blockedReason}
              </p>
            ) : (
              <ol className="mt-3 space-y-2">
                {evaluation.eligible.map((c, idx) => (
                  <li
                    key={c.id}
                    className="flex items-center justify-between gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs"
                  >
                    <div>
                      <span className="mr-2 text-[var(--color-accent)]">#{idx + 1}</span>
                      <span className="text-[var(--color-foreground)]">{c.model}</span>
                      <div className="text-[10px] text-[var(--color-muted-foreground)]">
                        {c.provider} · {c.costTier} · quota {c.quotaUsagePct}%
                      </div>
                    </div>
                    <span className="text-[11px] text-[var(--color-muted-foreground)]">
                      {c.latencyMs}ms
                    </span>
                  </li>
                ))}
              </ol>
            )}

            {evaluation.skipped.length > 0 && (
              <div className="mt-4 border-t border-[var(--color-border)] pt-3">
                <p className="font-mono text-[11px] uppercase tracking-wider text-[var(--color-muted-foreground)]">
                  Deterministically Skipped ({evaluation.skipped.length})
                </p>
                <ul className="mt-2 space-y-1.5 text-[11px] text-[var(--color-muted-foreground)]">
                  {evaluation.skipped.map(({ candidate, reason }) => (
                    <li key={candidate.id} className="font-mono">
                      <span className="text-[var(--color-foreground)]">{candidate.model}</span> —{" "}
                      {reason}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          <section
            aria-label="Live JSON routing policy preview"
            className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
          >
            <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-[var(--color-muted-foreground)]">
              Live Routing DSL JSON Preview
            </h2>
            <pre className="mt-3 overflow-x-auto rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-3 font-mono text-[11px] leading-5 text-[var(--color-foreground)]">
              <code>{JSON.stringify(policy, null, 2)}</code>
            </pre>
          </section>
        </div>
      </div>
    </div>
  );
}
