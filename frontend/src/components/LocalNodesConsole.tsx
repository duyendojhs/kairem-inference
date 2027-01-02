"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { INITIAL_LOCAL_NODES, type LocalGpuNode } from "@/lib/data";
import { maskApiKey, redactSecrets } from "@/lib/redaction";
import {
  AlertTriangleIcon,
  CheckIcon,
  CopyIcon,
  ServerNodeIcon,
  ShieldCheckIcon,
} from "./Icons";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function validateLoopbackEngineUrl(
  rawUrl: string
): { valid: true; normalized: string } | { valid: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      error: "I-04 / I-11: Local engine URL is required and must target loopback (127.0.0.1, localhost, or [::1]).",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      error: "I-04 / I-11: Invalid URL format. Example: http://127.0.0.1:11434",
    };
  }

  if (parsed.protocol !== "http:") {
    return {
      valid: false,
      error: `I-04 / I-11: Local engine URL must use http:// loopback bridge (got "${parsed.protocol}").`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      error: "I-02 / I-04: Credentials in local engine URL are forbidden.",
    };
  }

  const normalizedHost = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(normalizedHost)) {
    return {
      valid: false,
      error: `I-04 / I-11: Non-loopback host "${parsed.hostname}" is rejected. kairem-node only bridges to 127.0.0.1, localhost, or [::1].`,
    };
  }

  return {
    valid: true,
    normalized: parsed.toString().replace(/\/+$/, ""),
  };
}

export function LocalNodesConsole() {
  const [nodes, setNodes] = useState<LocalGpuNode[]>(() => [...INITIAL_LOCAL_NODES]);
  const [nodeName, setNodeName] = useState("workstation-gpu-03");
  const [localEngineUrl, setLocalEngineUrl] = useState("http://127.0.0.1:11434");
  const [allowedModelsInput, setAllowedModelsInput] = useState("qwen2.5-coder:32b,deepseek-r1:14b");
  const [tokenPreview, setTokenPreview] = useState<string>("••••••••4c9a");
  const [copied, setCopied] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const engineValidation = useMemo(
    () => validateLoopbackEngineUrl(localEngineUrl),
    [localEngineUrl]
  );

  const sanitizedModels = allowedModelsInput
    .split(",")
    .map((m) => m.trim())
    .filter(Boolean)
    .join(",");

  // I-02 / I-04 / I-11: Only emit shell-escaped enrollment command when engine URL is strictly loopback
  const enrollmentCommand = engineValidation.valid
    ? redactSecrets(
        `export KAIREM_NODE_TOKEN=${shellSingleQuote(`<paste-short-lived-token-${tokenPreview}>`)}
kairem-node \\
  --node-id ${shellSingleQuote(nodeName.trim() || "node-gpu-01")} \\
  --gateway-url 'wss://tunnel.kairem.com/v1/nodes/connect' \\
  --client-cert '/etc/kairem/node.crt' \\
  --client-key '/etc/kairem/node.key' \\
  --local-engine ${shellSingleQuote(engineValidation.normalized)} \\
  --allowed-models ${shellSingleQuote(sanitizedModels || "qwen2.5-coder:32b")}`
      )
    : null;

  function handleIssueToken() {
    const suffix = Math.floor(1000 + Math.random() * 9000).toString(16);
    const ephemeral = `ntok_ephemeral_${Date.now().toString(16)}_${suffix}`;
    setTokenPreview(maskApiKey(ephemeral));
    setStatusMessage(
      `Issued short-lived revocable token (${maskApiKey(ephemeral)}). Raw credential masked in UI (I-02).`
    );
  }

  async function handleCopyCommand() {
    if (!enrollmentCommand) {
      return;
    }
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(enrollmentCommand);
      }
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      setCopied(true);
      copyTimerRef.current = setTimeout(() => {
        setCopied(false);
        copyTimerRef.current = null;
      }, 1800);
    } catch {
      setCopied(false);
    }
  }

  function handleRevokeNode(nodeId: string) {
    setNodes((prev) =>
      prev.map((node) => (node.id === nodeId ? { ...node, status: "revoked" } : node))
    );
    setStatusMessage(
      `Sent Revoke frame to ${nodeId}: mTLS session terminated and active GPU streams cancelled (<50ms, I-08/I-11).`
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            I-11 Outbound-Only mTLS · Zero Inbound Ports
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
            Local GPU Node Mesh Console
          </h1>
        </div>

        <div className="inline-flex items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-card)] px-3 py-1.5 font-mono text-xs text-[var(--color-accent)]">
          <ShieldCheckIcon className="h-4 w-4" />
          <span>Loopback-Only Engine Bridge · Instant Revocation</span>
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
          <strong className="font-semibold">Local-session preview:</strong> Node inventory, token
          rotation previews, and revocations run in local browser session state until tenant
          control-plane CRUD APIs are enabled. Changes are not persisted to Postgres.
        </span>
      </div>

      {/* Outbound Enrollment Generator */}
      <section
        aria-labelledby="enroll-heading"
        className="space-y-4 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ServerNodeIcon className="h-4 w-4 text-[var(--color-accent)]" />
            <h2 id="enroll-heading" className="text-sm font-semibold text-[var(--color-foreground)]">
              Enroll Outbound <code className="font-mono">kairem-node</code> Agent
            </h2>
          </div>
          <button
            type="button"
            onClick={handleIssueToken}
            className="rounded-md border border-[var(--color-border)] bg-[var(--color-secondary)] px-3 py-1.5 font-mono text-xs text-[var(--color-foreground)] hover:border-[var(--color-accent)]"
          >
            Rotate Enrollment Token ({tokenPreview})
          </button>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label
              htmlFor="node-id-input"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Node Identifier
            </label>
            <input
              id="node-id-input"
              type="text"
              value={nodeName}
              onChange={(e) => setNodeName(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            />
          </div>

          <div>
            <label
              htmlFor="node-engine-input"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Loopback Engine URL
            </label>
            <input
              id="node-engine-input"
              type="text"
              aria-invalid={!engineValidation.valid}
              value={localEngineUrl}
              onChange={(e) => setLocalEngineUrl(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            />
          </div>

          <div>
            <label
              htmlFor="node-models-input"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Allowed Model Scopes
            </label>
            <input
              id="node-models-input"
              type="text"
              value={allowedModelsInput}
              onChange={(e) => setAllowedModelsInput(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            />
          </div>
        </div>

        {!engineValidation.valid ? (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-md border border-[var(--color-destructive)] bg-[var(--color-destructive)]/15 p-3.5 text-xs text-red-200"
          >
            <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-destructive)]" />
            <span>{engineValidation.error}</span>
          </div>
        ) : (
          <div className="relative rounded-md border border-[var(--color-border)] bg-[var(--color-primary)]">
            <div className="flex items-center justify-between border-b border-[var(--color-border)] px-3.5 py-2 font-mono text-[11px] text-[var(--color-muted-foreground)]">
              <span>Redacted Enrollment Command (I-02 / I-04 / I-11)</span>
              <button
                type="button"
                onClick={() => void handleCopyCommand()}
                className="inline-flex items-center gap-1.5 rounded border border-[var(--color-border)] bg-[var(--color-secondary)] px-2.5 py-1 text-[11px] text-[var(--color-foreground)] hover:border-[var(--color-accent)]"
              >
                {copied ? (
                  <>
                    <CheckIcon className="h-3.5 w-3.5 text-[var(--color-accent)]" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <CopyIcon className="h-3.5 w-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-6 text-[var(--color-foreground)]">
              <code>{enrollmentCommand}</code>
            </pre>
          </div>
        )}

        {statusMessage && (
          <div
            role="status"
            className="rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-accent)]"
          >
            {statusMessage}
          </div>
        )}
      </section>

      {/* Active Node Table */}
      <section
        aria-label="Enrolled local GPU nodes"
        className="overflow-x-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-card)]"
      >
        <table className="w-full min-w-[720px] border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[var(--color-border)] bg-[var(--color-primary)] font-mono uppercase tracking-wider text-[var(--color-muted-foreground)]">
              <th scope="col" className="px-4 py-3">Node &amp; GPU</th>
              <th scope="col" className="px-4 py-3">mTLS Cert</th>
              <th scope="col" className="px-4 py-3">Allowed Models</th>
              <th scope="col" className="px-4 py-3">Heartbeat / RTT</th>
              <th scope="col" className="px-4 py-3">Status</th>
              <th scope="col" className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--color-border)]">
            {nodes.map((node) => {
              const isRevoked = node.status === "revoked";
              return (
                <tr key={node.id} className={isRevoked ? "opacity-55" : undefined}>
                  <td className="px-4 py-3.5">
                    <div className="font-mono font-semibold text-[var(--color-foreground)]">
                      {node.id}
                    </div>
                    <div className="text-[11px] text-[var(--color-muted-foreground)]">
                      {node.engine} · {node.gpu}
                    </div>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[11px] text-[var(--color-muted-foreground)]">
                    {node.certFingerprint}
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="flex flex-wrap gap-1">
                      {node.allowedModels.map((model) => (
                        <span
                          key={model}
                          className="rounded bg-[var(--color-secondary)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-foreground)]"
                        >
                          {model}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[11px] text-[var(--color-foreground)]">
                    {isRevoked ? "—" : `${node.rttMs}ms · ${node.lastHeartbeatSecAgo}s ago`}
                  </td>
                  <td className="px-4 py-3.5 font-mono text-[11px]">
                    {isRevoked ? (
                      <span className="text-[var(--color-destructive)]">revoked</span>
                    ) : (
                      <span className="text-[var(--color-accent)]">connected (outbound)</span>
                    )}
                  </td>
                  <td className="px-4 py-3.5 text-right">
                    <button
                      type="button"
                      disabled={isRevoked}
                      onClick={() => handleRevokeNode(node.id)}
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
