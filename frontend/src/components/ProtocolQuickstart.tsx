"use client";

import { useEffect, useRef, useState } from "react";
import { PROTOCOL_SNIPPETS } from "@/lib/data";
import type { Dialect } from "@/lib/routing";
import { CheckIcon, CopyIcon, TerminalIcon } from "./Icons";

export function ProtocolQuickstart() {
  const [selectedDialect, setSelectedDialect] = useState<Dialect>("openai");
  const [snippetMode, setSnippetMode] = useState<"curl" | "sdk">("curl");
  const [copied, setCopied] = useState(false);

  const tabRefs = useRef<Partial<Record<Dialect, HTMLButtonElement | null>>>({});
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const active =
    PROTOCOL_SNIPPETS.find((item) => item.id === selectedDialect) ?? PROTOCOL_SNIPPETS[0]!;
  const activeCode = snippetMode === "curl" ? active.curl : active.sdk;
  const panelId = "quickstart-tabpanel";
  const activeTabId = `quickstart-tab-${active.id}`;

  function selectDialect(next: Dialect, moveFocus = false) {
    setSelectedDialect(next);
    setCopied(false);
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    if (moveFocus) {
      tabRefs.current[next]?.focus();
    }
  }

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, currentIndex: number) {
    const count = PROTOCOL_SNIPPETS.length;
    if (event.key === "ArrowRight") {
      event.preventDefault();
      const next = PROTOCOL_SNIPPETS[(currentIndex + 1) % count];
      if (next) selectDialect(next.id, true);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      const prev = PROTOCOL_SNIPPETS[(currentIndex - 1 + count) % count];
      if (prev) selectDialect(prev.id, true);
    } else if (event.key === "Home") {
      event.preventDefault();
      const first = PROTOCOL_SNIPPETS[0];
      if (first) selectDialect(first.id, true);
    } else if (event.key === "End") {
      event.preventDefault();
      const last = PROTOCOL_SNIPPETS[count - 1];
      if (last) selectDialect(last.id, true);
    }
  }

  async function handleCopy() {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(activeCode);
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

  return (
    <div
      className="rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] shadow-sm"
      aria-label="Multi-protocol quickstart switcher"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--color-border)] px-4 py-3">
        <div role="tablist" aria-label="Protocol dialect" className="flex flex-wrap gap-1.5">
          {PROTOCOL_SNIPPETS.map((snippet, index) => {
            const isSelected = snippet.id === selectedDialect;
            const tabId = `quickstart-tab-${snippet.id}`;
            return (
              <button
                key={snippet.id}
                ref={(el) => {
                  tabRefs.current[snippet.id] = el;
                }}
                id={tabId}
                type="button"
                role="tab"
                tabIndex={isSelected ? 0 : -1}
                aria-selected={isSelected}
                aria-controls={panelId}
                onClick={() => selectDialect(snippet.id)}
                onKeyDown={(e) => handleTabKeyDown(e, index)}
                className={`rounded-md px-3 py-1.5 font-mono text-xs font-medium transition-colors ${
                  isSelected
                    ? "bg-[var(--color-accent)] text-[var(--color-on-accent)]"
                    : "bg-[var(--color-secondary)] text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
                }`}
              >
                {snippet.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-md border border-[var(--color-border)] bg-[var(--color-primary)] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setSnippetMode("curl")}
              aria-pressed={snippetMode === "curl"}
              className={`rounded px-2 py-1 font-mono transition-colors ${
                snippetMode === "curl"
                  ? "bg-[var(--color-secondary)] text-[var(--color-foreground)]"
                  : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
              }`}
            >
              curl
            </button>
            <button
              type="button"
              onClick={() => setSnippetMode("sdk")}
              aria-pressed={snippetMode === "sdk"}
              className={`rounded px-2 py-1 font-mono transition-colors ${
                snippetMode === "sdk"
                  ? "bg-[var(--color-secondary)] text-[var(--color-foreground)]"
                  : "text-[var(--color-muted-foreground)] hover:text-[var(--color-foreground)]"
              }`}
            >
              SDK
            </button>
          </div>

          <button
            type="button"
            onClick={() => void handleCopy()}
            aria-label="Copy snippet"
            className="inline-flex items-center gap-1.5 rounded-md border border-[var(--color-border)] bg-[var(--color-secondary)] px-2.5 py-1.5 font-mono text-xs text-[var(--color-foreground)] transition-colors hover:border-[var(--color-accent)]"
          >
            {copied ? (
              <>
                <CheckIcon className="h-3.5 w-3.5 text-[var(--color-accent)]" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <CopyIcon className="h-3.5 w-3.5 text-[var(--color-muted-foreground)]" />
                <span>Copy</span>
              </>
            )}
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--color-border)] bg-[var(--color-primary)] px-4 py-2 font-mono text-xs">
        <span className="flex items-center gap-2 break-all text-[var(--color-foreground)]">
          <TerminalIcon className="h-3.5 w-3.5 shrink-0 text-[var(--color-accent)]" />
          <span>{active.endpoint}</span>
        </span>
        <span className="text-[var(--color-muted-foreground)]">{active.wireFormat}</span>
      </div>

      <div
        id={panelId}
        role="tabpanel"
        aria-labelledby={activeTabId}
        className="overflow-x-auto p-4"
      >
        <pre className="font-mono text-xs leading-6 text-[var(--color-foreground)]">
          <code>{activeCode}</code>
        </pre>
      </div>
    </div>
  );
}
