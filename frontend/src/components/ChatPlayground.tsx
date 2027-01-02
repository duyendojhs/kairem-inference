"use client";

import { useEffect, useRef, useState } from "react";
import {
  fetchRuntimeGatewayConfig,
  getDialectEndpoint,
  getGatewayBaseUrl,
  isDemoModeEnabled,
  streamChatCompletion,
} from "@/lib/gateway";
import { redactSecrets } from "@/lib/redaction";
import type { Dialect, SpendMode } from "@/lib/routing";
import {
  createAbortableStreamController,
  type AbortableStreamHandle,
  type StreamToolCall,
} from "@/lib/sse";
import {
  AlertTriangleIcon,
  ChevronDownIcon,
  ShieldCheckIcon,
  StopCircleIcon,
  TerminalIcon,
} from "./Icons";

const DIALECT_MODELS: Readonly<Record<Dialect, string[]>> = {
  openai: ["gpt-4.1-mini", "gpt-4.1"],
  anthropic: ["claude-sonnet-4", "claude-3-5-haiku"],
  gemini: ["gemini-2.5-flash", "gemini-2.5-pro"],
  ollama: ["qwen2.5-coder:32b", "deepseek-r1:14b"],
};

export function ChatPlayground() {
  const [connectionMode, setConnectionMode] = useState<"live" | "demo">(() =>
    isDemoModeEnabled() ? "demo" : "live"
  );
  const [gatewayBaseUrl, setGatewayBaseUrl] = useState<string>(() => getGatewayBaseUrl());
  const [dialect, setDialect] = useState<Dialect>("openai");
  const [spendMode, setSpendMode] = useState<SpendMode>("strict-free");
  const [model, setModel] = useState<string>(DIALECT_MODELS.openai[0] ?? "gpt-4.1-mini");
  const [prompt, setPrompt] = useState(
    "Verify lossless cross-protocol streaming and Zero-Prompt-Retention headers."
  );

  const [isStreaming, setIsStreaming] = useState(false);
  const [aborted, setAborted] = useState(false);
  const [thinkingOpen, setThinkingOpen] = useState(false);
  const [thinkingText, setThinkingText] = useState("");
  const [responseText, setResponseText] = useState("");
  const [toolCalls, setToolCalls] = useState<StreamToolCall[]>([]);
  const [statusMessage, setStatusMessage] = useState<string>("Idle · Ready to stream");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  // I-02: Uncontrolled ref keeps optional API key strictly in DOM memory, never React state/localStorage
  const apiKeyInputRef = useRef<HTMLInputElement | null>(null);
  const userOverrodeModeRef = useRef<boolean>(false);
  const abortHandleRef = useRef<AbortableStreamHandle | null>(null);
  const requestSeqRef = useRef<number>(0);

  useEffect(() => {
    const controller = new AbortController();
    void fetchRuntimeGatewayConfig(controller.signal).then((config) => {
      if (controller.signal.aborted) {
        return;
      }
      setGatewayBaseUrl(config.apiBaseUrl);
      if (!userOverrodeModeRef.current) {
        setConnectionMode(config.demoMode ? "demo" : "live");
      }
    });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    return () => {
      abortHandleRef.current?.abort("ChatPlayground unmounted (I-08)");
    };
  }, []);

  function handleConnectionModeChange(nextMode: "live" | "demo") {
    if (isStreaming) {
      return;
    }
    userOverrodeModeRef.current = true;
    setConnectionMode(nextMode);
    setErrorMessage(null);
    setStatusMessage(
      nextMode === "live"
        ? `Live Gateway ready · ${gatewayBaseUrl}`
        : "Offline Demo (Explicit) ready · deterministic local frames"
    );
  }

  function handleDialectChange(nextDialect: Dialect) {
    setDialect(nextDialect);
    const nextModels = DIALECT_MODELS[nextDialect];
    setModel(nextModels[0] ?? "");
  }

  function handleAbort() {
    if (abortHandleRef.current && !abortHandleRef.current.isAborted()) {
      abortHandleRef.current.abort("User clicked Abort Stream (I-08)");
      setAborted(true);
      setIsStreaming(false);
      setStatusMessage("Aborted immediately via AbortController (I-08 < 50ms)");
    }
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = prompt.trim();
    if (!trimmed || isStreaming) {
      return;
    }

    // Cancel any lingering handle and advance monotonic sequence to prevent stale-stream races
    abortHandleRef.current?.abort("Superseded by new stream request");
    requestSeqRef.current += 1;
    const seq = requestSeqRef.current;

    const handle = createAbortableStreamController();
    abortHandleRef.current = handle;

    const endpointPath = getDialectEndpoint(dialect, model);
    setIsStreaming(true);
    setAborted(false);
    setThinkingText("");
    setResponseText("");
    setToolCalls([]);
    setErrorMessage(null);
    setStatusMessage(`Streaming ${dialect.toUpperCase()} -> ${endpointPath}`);

    const useLiveGateway = connectionMode === "live";
    const apiKey = useLiveGateway ? apiKeyInputRef.current?.value : undefined;

    const result = await streamChatCompletion({
      dialect,
      spendMode,
      model,
      prompt: trimmed,
      signal: handle.signal,
      apiKey,
      baseUrl: gatewayBaseUrl,
      useLiveGateway,
      onChunk(chunk) {
        if (requestSeqRef.current !== seq) {
          return;
        }
        if (chunk.thinkingDelta) {
          setThinkingText((prev) => prev + chunk.thinkingDelta);
        }
        if (chunk.toolCall) {
          const incoming = chunk.toolCall;
          setToolCalls((prev) => {
            const idx = prev.findIndex((item) => item.id === incoming.id);
            if (idx === -1) {
              return [...prev, incoming];
            }
            const updated = [...prev];
            const existing = updated[idx];
            if (existing) {
              updated[idx] = {
                id: existing.id,
                name: incoming.name || existing.name,
                argumentsDelta: existing.argumentsDelta + incoming.argumentsDelta,
              };
            }
            return updated;
          });
        }
        if (chunk.textDelta) {
          setResponseText((prev) => prev + chunk.textDelta);
        }
      },
    });

    // Guard against an older aborted stream settling after a newer request has started
    if (requestSeqRef.current !== seq) {
      return;
    }

    setIsStreaming(false);
    if (result.aborted || handle.isAborted()) {
      setAborted(true);
      setStatusMessage("Aborted immediately via AbortController (I-08 < 50ms)");
    } else if (result.errorMessage) {
      setErrorMessage(redactSecrets(result.errorMessage));
      setStatusMessage("Request failed (redacted per I-02)");
    } else {
      setStatusMessage(`Completed (${result.transport}) · ZPR strict enforced`);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            Multi-Dialect Streaming · I-01 / I-06 / I-07 / I-08
          </p>
          <h1 className="mt-1 text-2xl font-semibold tracking-tight text-[var(--color-foreground)]">
            Chat Playground
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span
            data-testid="connection-mode-badge"
            className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 font-mono text-xs ${
              connectionMode === "live"
                ? "border-[var(--color-accent)]/40 bg-[var(--color-card)] text-[var(--color-accent)]"
                : "border-amber-500/40 bg-[var(--color-card)] text-amber-300"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                connectionMode === "live" ? "bg-[var(--color-accent)]" : "bg-amber-400"
              }`}
              aria-hidden="true"
            />
            <span>{connectionMode === "live" ? "Live Gateway" : "Offline Demo (Explicit)"}</span>
          </span>

          <div className="inline-flex items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-card)] px-3 py-1.5 font-mono text-xs text-[var(--color-accent)]">
            <ShieldCheckIcon className="h-4 w-4" />
            <span>X-Kairem-ZPR: strict (0 prompt persistence)</span>
          </div>
        </div>
      </div>

      {/* Controls Bar */}
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="space-y-4 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
      >
        <div className="grid grid-cols-1 gap-4 border-b border-[var(--color-border)] pb-4 md:grid-cols-2">
          <div>
            <span className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]">
              Connection Mode
            </span>
            <div
              role="group"
              aria-label="Connection Mode"
              className="mt-1.5 inline-flex rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-0.5 font-mono text-xs"
            >
              <button
                type="button"
                disabled={isStreaming}
                aria-pressed={connectionMode === "live"}
                onClick={() => handleConnectionModeChange("live")}
                className={`rounded px-3 py-1.5 transition-colors disabled:opacity-50 ${
                  connectionMode === "live"
                    ? "bg-[var(--color-accent)] font-semibold text-[var(--color-on-accent)]"
                    : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
                }`}
              >
                Live Gateway
              </button>
              <button
                type="button"
                disabled={isStreaming}
                aria-pressed={connectionMode === "demo"}
                onClick={() => handleConnectionModeChange("demo")}
                className={`rounded px-3 py-1.5 transition-colors disabled:opacity-50 ${
                  connectionMode === "demo"
                    ? "bg-amber-500/20 font-semibold text-amber-200"
                    : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
                }`}
              >
                Offline Demo
              </button>
            </div>
            <p className="mt-1 truncate font-mono text-[11px] text-[var(--color-muted-foreground)]">
              Target: {connectionMode === "live" ? gatewayBaseUrl : "local deterministic demo stream"}
            </p>
          </div>

          <div>
            <label
              htmlFor="chat-api-key"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Gateway API Key (Optional · In-Memory Only)
            </label>
            <input
              ref={apiKeyInputRef}
              id="chat-api-key"
              type="password"
              autoComplete="off"
              spellCheck={false}
              defaultValue=""
              disabled={connectionMode === "demo"}
              placeholder="km_... (never persisted or stored in React state)"
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)] placeholder:text-[var(--color-muted-foreground)] disabled:opacity-50"
            />
          </div>
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div>
            <label
              htmlFor="chat-dialect"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Ingress Dialect
            </label>
            <select
              id="chat-dialect"
              value={dialect}
              onChange={(e) => handleDialectChange(e.target.value as Dialect)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            >
              <option value="openai">OpenAI (/v1/chat/completions)</option>
              <option value="anthropic">Anthropic (/v1/messages)</option>
              <option value="gemini">Gemini (:streamGenerateContent)</option>
              <option value="ollama">Ollama (/api/chat NDJSON)</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="chat-spend-mode"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Spend Mode (I-17)
            </label>
            <select
              id="chat-spend-mode"
              value={spendMode}
              onChange={(e) => setSpendMode(e.target.value as SpendMode)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            >
              <option value="strict-free">strict-free (default · $0 paid spend)</option>
              <option value="free-then-paid">free-then-paid (requires hard cap)</option>
              <option value="paid-only">paid-only (requires hard cap)</option>
            </select>
          </div>

          <div>
            <label
              htmlFor="chat-model"
              className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
            >
              Target Model
            </label>
            <select
              id="chat-model"
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2 font-mono text-xs text-[var(--color-foreground)]"
            >
              {DIALECT_MODELS[dialect].map((item) => (
                <option key={item} value={item}>
                  {item}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div>
          <label
            htmlFor="chat-prompt"
            className="block font-mono text-xs uppercase tracking-wider text-[var(--color-muted-foreground)]"
          >
            Prompt (Volatile Memory Only — Never Logged)
          </label>
          <textarea
            id="chat-prompt"
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Enter a prompt to test streaming SSE / NDJSON framing..."
            className="mt-1.5 w-full rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] px-3 py-2.5 text-sm text-[var(--color-foreground)] placeholder:text-[var(--color-muted-foreground)]"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 font-mono text-xs text-[var(--color-muted-foreground)]">
            <TerminalIcon className="h-4 w-4 text-[var(--color-accent)]" />
            <span role="status" aria-live="polite">
              {statusMessage}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={handleAbort}
              disabled={!isStreaming}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--color-destructive)]/60 bg-[var(--color-destructive)]/15 px-3.5 py-2 text-xs font-semibold text-red-300 transition-colors hover:bg-[var(--color-destructive)]/25 disabled:opacity-40"
            >
              <StopCircleIcon className="h-4 w-4" />
              <span>Abort Stream</span>
            </button>

            <button
              type="submit"
              disabled={isStreaming || prompt.trim().length === 0}
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--color-accent)] px-4 py-2 text-xs font-semibold text-[var(--color-on-accent)] transition-opacity hover:opacity-90 disabled:opacity-50"
            >
              <span>{isStreaming ? "Streaming..." : "Send Stream"}</span>
            </button>
          </div>
        </div>
      </form>

      {/* Error Alert */}
      {errorMessage && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-[var(--color-destructive)] bg-[var(--color-destructive)]/15 p-4 text-xs text-red-200"
        >
          <AlertTriangleIcon className="mt-0.5 h-4 w-4 shrink-0 text-[var(--color-destructive)]" />
          <span>{errorMessage}</span>
        </div>
      )}

      {/* Live Stream Viewer */}
      <section
        aria-label="Streaming response viewer"
        className="space-y-4 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--color-border)] pb-3">
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-[var(--color-foreground)]">
            Canonical Stream Output
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            {aborted && (
              <span className="rounded bg-[var(--color-destructive)]/20 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-300">
                STREAM ABORTED (I-08)
              </span>
            )}
            <span className="rounded bg-[var(--color-secondary)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-muted-foreground)]">
              {dialect} · {model}
            </span>
          </div>
        </div>

        {/* Collapsible Thinking Block (kept mounted with hidden for valid aria-controls) */}
        {thinkingText && (
          <div className="rounded-md border border-[var(--color-border)] bg-[var(--color-primary)]">
            <button
              id="thinking-trace-button"
              type="button"
              aria-expanded={thinkingOpen}
              aria-controls="thinking-trace-panel"
              onClick={() => setThinkingOpen((prev) => !prev)}
              className="flex w-full items-center justify-between px-3.5 py-2.5 font-mono text-xs text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
            >
              <span>Thinking / Reasoning Block (I-06 preserved)</span>
              <ChevronDownIcon
                className={`h-4 w-4 transition-transform ${thinkingOpen ? "rotate-180" : ""}`}
              />
            </button>
            <div
              id="thinking-trace-panel"
              role="region"
              aria-labelledby="thinking-trace-button"
              hidden={!thinkingOpen}
              className="border-t border-[var(--color-border)] px-3.5 py-3 font-mono text-xs leading-5 text-[var(--color-muted-foreground)]"
            >
              {redactSecrets(thinkingText)}
            </div>
          </div>
        )}

        {/* Tool-Call Badges */}
        {toolCalls.length > 0 && (
          <div className="flex flex-wrap gap-2" aria-label="Tool calls emitted">
            {toolCalls.map((tc) => (
              <div
                key={tc.id}
                data-testid="tool-call-badge"
                className="inline-flex flex-wrap items-center gap-2 rounded-md border border-[var(--color-accent)]/40 bg-[var(--color-primary)] px-3 py-1.5 font-mono text-xs"
              >
                <span className="font-semibold text-[var(--color-accent)]">
                  tool_call: {redactSecrets(tc.name || "function")}
                </span>
                <span className="text-[var(--color-muted-foreground)]">
                  id={redactSecrets(tc.id)}
                </span>
                {tc.argumentsDelta && (
                  <code className="text-[11px] text-[var(--color-foreground)]">
                    {redactSecrets(tc.argumentsDelta)}
                  </code>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Assistant Output */}
        <div className="min-h-28 rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-4 text-sm leading-6 text-[var(--color-foreground)]">
          {responseText ? (
            <p className="whitespace-pre-wrap">{redactSecrets(responseText)}</p>
          ) : (
            <p className="font-mono text-xs text-[var(--color-muted-foreground)]">
              Submit a prompt to observe real-time multi-dialect SSE/NDJSON decoding, thinking
              block extraction, tool-call preservation, and instant AbortController cancellation.
            </p>
          )}
        </div>
      </section>
    </div>
  );
}
