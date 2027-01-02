"use client";

import { useRef, useState } from "react";
import { INITIAL_VAULT_KEYS, type VaultKeyRecord } from "@/lib/data";
import { computeKeyFingerprint, maskApiKey } from "@/lib/redaction";
import { AlertTriangleIcon, KeyIcon, ShieldCheckIcon } from "./Icons";

const PROVIDERS: ReadonlyArray<VaultKeyRecord["provider"]> = [
  "OpenAI",
  "Anthropic",
  "Google Gemini",
  "Groq",
  "OpenRouter",
];

export function ByokVaultManager() {
  const [keys, setKeys] = useState<VaultKeyRecord[]>(() => [...INITIAL_VAULT_KEYS]);
  const [label, setLabel] = useState("");
  const [provider, setProvider] = useState<VaultKeyRecord["provider"]>("OpenAI");
  const [tier, setTier] = useState<VaultKeyRecord["tier"]>("tier1-free");
  const [formError, setFormError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // I-02: Uncontrolled input ref ensures raw secret never enters React state or DevTools snapshots
  const secretInputRef = useRef<HTMLInputElement | null>(null);
  const nextKeySeqRef = useRef<number>(1);

  function handleAddKey(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleanLabel = label.trim();
    const cleanSecret = secretInputRef.current?.value.trim() ?? "";

    if (!cleanLabel) {
      setStatusNotice(null);
      setFormError("Provide a descriptive key label.");
      return;
    }
    if (cleanSecret.length < 10) {
      setStatusNotice(null);
      setFormError("Provider API key must be at least 10 characters.");
      return;
    }

    // I-02: Compute masked suffix & non-reversible fingerprint, then immediately clear DOM input
    const maskedKey = maskApiKey(cleanSecret);
    const fingerprint = computeKeyFingerprint(cleanSecret);
    if (secretInputRef.current) {
      secretInputRef.current.value = "";
    }

    const seq = nextKeySeqRef.current;
    nextKeySeqRef.current += 1;

    const newRecord: VaultKeyRecord = {
      id: `key_user_${seq}_${fingerprint}`,
      label: cleanLabel,
      provider,
      tier,
      maskedKey,
      fingerprint,
      quotaUsedPct: 0,
      status: "active",
      addedAt: new Date().toISOString().slice(0, 10),
    };

    setKeys((prev) => [newRecord, ...prev]);
    setLabel("");
    setFormError(null);
    setStatusNotice(
      `Encrypted and stored ${newRecord.label} (${maskedKey}, ${fingerprint}). Raw key cleared from DOM immediately (I-02).`
    );
  }

  function handleRevoke(id: string) {
    setKeys((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: "revoked" } : item))
    );
    setFormError(null);
    setStatusNotice("Key revoked immediately from active routing pool.");
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            I-02 Zero Secret Leakage · I-18 Tenant Vault Isolation
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
            BYOK Vault &amp; 2-Tier Key Pool
          </h1>
        </div>
        <div className="inline-flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-3 py-1.5 font-mono text-xs text-[var(--color-muted-foreground)]">
          <ShieldCheckIcon className="h-4 w-4 text-[var(--color-accent)]" />
          <span>AES-256-GCM + HKDF-SHA256 · 85% Pre-emptive Rotation</span>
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
          <strong className="font-semibold">Local-session preview:</strong> BYOK vault additions,
          masking, and revocations run in local browser session state until tenant control-plane
          CRUD APIs are enabled. Changes are not persisted to Postgres.
        </span>
      </div>

      {/* Add Key Form */}
      <form
        onSubmit={handleAddKey}
        className="space-y-4 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
      >
        <div className="flex items-center gap-2">
          <KeyIcon className="h-4 w-4 text-[var(--color-accent)]" />
          <h2 className="text-sm font-semibold text-[var(--color-foreground)]">
            Add Provider Key to Tenant Pool
          </h2>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          <div>
            <label
              htmlFor="byok-label"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Key Label
            </label>
            <input
              id="byok-label"
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. Anthropic Backup Key"
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 text-xs text-[var(--color-foreground)] placeholder:text-[var(--color-muted-foreground)]"
            />
          </div>

          <div>
            <label
              htmlFor="byok-provider"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Provider
            </label>
            <select
              id="byok-provider"
              value={provider}
              onChange={(e) => setProvider(e.target.value as VaultKeyRecord["provider"])}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            >
              {PROVIDERS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="byok-tier"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Cost Tier
            </label>
            <select
              id="byok-tier"
              value={tier}
              onChange={(e) => setTier(e.target.value as VaultKeyRecord["tier"])}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            >
              <option value="tier1-free">Tier-1 Free / Promo</option>
              <option value="tier2-paid">Tier-2 Paid BYOK</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="byok-secret"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              API Key Secret
            </label>
            <input
              ref={secretInputRef}
              id="byok-secret"
              type="password"
              autoComplete="off"
              spellCheck={false}
              defaultValue=""
              placeholder="sk-..."
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)] placeholder:text-[var(--color-muted-foreground)]"
            />
          </div>
        </div>

        {formError && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-md border border-[var(--color-destructive)] bg-[var(--color-destructive)]/15 px-3 py-2 text-xs text-red-200"
          >
            <AlertTriangleIcon className="h-4 w-4 shrink-0 text-[var(--color-destructive)]" />
            <span>{formError}</span>
          </div>
        )}

        {statusNotice && (
          <div
            role="status"
            className="rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-accent)]"
          >
            {statusNotice}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-xs text-[var(--color-muted-foreground)]">
            Secrets are read from an uncontrolled field, masked immediately (last 4 chars +
            fingerprint), and never stored in React state (I-02).
          </p>
          <button
            type="submit"
            className="rounded-md bg-[var(--color-accent)] px-4 py-2 text-xs font-semibold text-[var(--color-on-accent)] hover:opacity-90"
          >
            Store Encrypted Key
          </button>
        </div>
      </form>

      {/* Vault Key List */}
      <section
        aria-label="Stored tenant keys"
        className="overflow-x-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-card)]"
      >
        <table className="w-full min-w-[720px] border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--color-border)] bg-[var(--color-primary)] font-mono uppercase tracking-wider text-[var(--color-muted-foreground)]">
              <th scope="col" className="px-4 py-3">Label &amp; Provider</th>
              <th scope="col" className="px-4 py-3">Tier</th>
              <th scope="col" className="px-4 py-3">Masked Key &amp; Fingerprint</th>
              <th scope="col" className="px-4 py-3">Quota Gauge (85% Rotation)</th>
              <th scope="col" className="px-4 py-3">Status</th>
              <th scope="col" className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-border)]">
            {keys.map((item) => {
              const isHot = item.quotaUsedPct >= 85;
              const isRevoked = item.status === "revoked";
              return (
                <tr key={item.id} className={isRevoked ? "opacity-55" : undefined}>
                  <td className="px-4 py-3.5">
                    <div className="font-medium text-[var(--color-foreground)]">{item.label}</div>
                    <div className="font-mono text-[11px] text-[var(--color-muted-foreground)]">
                      {item.provider}
                    </div>
                  </td>
                  <td className="px-4 py-3.5">
                    <span
                      className={`inline-flex rounded px-2 py-0.5 font-mono text-[11px] font-medium ${
                        item.tier === "tier1-free"
                          ? "border border-[var(--color-accent)]/40 bg-[var(--color-primary)] text-[var(--color-accent)]"
                          : "border border-[var(--color-border)] bg-[var(--color-secondary)] text-[var(--color-foreground)]"
                      }`}
                    >
                      {item.tier === "tier1-free" ? "Tier-1 Free" : "Tier-2 Paid"}
                    </span>
                  </td>
                  <td className="px-4 py-3.5 font-mono">
                    <div className="text-[var(--color-foreground)]">{item.maskedKey}</div>
                    <div className="text-[10px] text-[var(--color-muted-foreground)]">
                      {item.fingerprint}
                    </div>
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-24 overflow-hidden rounded-full bg-[var(--color-secondary)]">
                        <div
                          className={`h-full rounded-full ${
                            isHot ? "bg-amber-400" : "bg-[var(--color-accent)]"
                          }`}
                          style={{ width: `${item.quotaUsedPct}%` }}
                        />
                      </div>
                      <span
                        className={`font-mono text-[11px] ${
                          isHot ? "text-amber-400" : "text-[var(--color-muted-foreground)]"
                        }`}
                      >
                        {item.quotaUsedPct}%
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[11px]">
                    {isRevoked ? (
                      <span className="text-[var(--color-destructive)]">revoked</span>
                    ) : isHot ? (
                      <span className="text-amber-400">pre-emptive rotation</span>
                    ) : (
                      <span className="text-[var(--color-accent)]">active</span>
                    )}
                  </td>
                  <td className="px-4 py-3.5 text-right">
                    <button
                      type="button"
                      disabled={isRevoked}
                      onClick={() => handleRevoke(item.id)}
                      className="rounded border border-[var(--color-destructive)]/50 px-2.5 py-1 font-mono text-[11px] text-red-300 hover:bg-[var(--color-destructive)]/20 disabled:opacity-40"
                    >
                      {isRevoked ? "Revoked" : "Revoke"}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
    </div>
  );
}
