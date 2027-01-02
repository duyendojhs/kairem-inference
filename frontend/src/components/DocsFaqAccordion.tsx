"use client";

import { useState } from "react";
import { ChevronDownIcon } from "./Icons";

export interface FaqItem {
  id: string;
  question: string;
  answer: string;
}

const FAQ_ITEMS: readonly FaqItem[] = [
  {
    id: "faq-zpr",
    question: "How does Zero-Prompt-Retention (I-01) work by default?",
    answer:
      "Every gateway request defaults to X-Kairem-ZPR: strict. Prompts, completions, tool arguments, and embeddings remain strictly in volatile RAM and are never written to PostgreSQL, Redis, application logs, or telemetry traces unless a tenant explicitly opts into encrypted trace storage.",
  },
  {
    id: "faq-strict-free",
    question: "Can strict-free ever spill over to a paid BYOK key during an outage?",
    answer:
      "No. Invariant I-17 enforces compile-time and runtime tier gating: strict-free only considers Tier-1 free/promo candidates and returns a deterministic 503 error if all Tier-1 pools are exhausted rather than touching Tier-2 paid keys.",
  },
  {
    id: "faq-fail-closed",
    question: "What happens if Redis is unreachable while using free-then-paid or paid-only?",
    answer:
      "Kairem fails closed (I-17). Paid failover requires an atomic Redis Lua pre-flight budget lease against a positive hard budget cap (hardBudgetCapMicroUsd > 0). If the cap is unset or Redis is unreachable, paid dispatch is blocked immediately.",
  },
  {
    id: "faq-node-ports",
    question: "Does kairem-node require opening inbound firewall ports on my GPU workstation?",
    answer:
      "Never. Invariant I-11 guarantees kairem-node opens zero inbound TCP listeners. It establishes a strictly outbound mutually authenticated TLS WebSocket (wss://) tunnel to Kairem and bridges only to loopback (127.0.0.1/localhost/::1) Ollama, vLLM, or SGLang engines.",
  },
  {
    id: "faq-abort",
    question: "How fast does client stream cancellation halt upstream token generation?",
    answer:
      "Invariant I-08 enforces <50ms abort propagation from client disconnect or AbortController cancellation to both upstream cloud HTTP/SSE streams and local GPU nodes via prioritized StreamCancel frames.",
  },
];

export function DocsFaqAccordion() {
  const [openId, setOpenId] = useState<string | null>(FAQ_ITEMS[0]?.id ?? null);

  return (
    <div className="divide-y divide-[var(--color-border)] rounded-lg border border-[var(--color-border)] bg-[var(--color-card)]">
      {FAQ_ITEMS.map((item) => {
        const isOpen = openId === item.id;
        const buttonId = `${item.id}-button`;
        const panelId = `${item.id}-panel`;
        return (
          <div key={item.id}>
            <h3>
              <button
                id={buttonId}
                type="button"
                aria-expanded={isOpen}
                aria-controls={panelId}
                onClick={() => setOpenId(isOpen ? null : item.id)}
                className="flex w-full items-center justify-between gap-4 px-5 py-4 text-left text-sm font-medium text-[var(--color-foreground)] transition-colors hover:bg-[var(--color-muted)]/60"
              >
                <span>{item.question}</span>
                <ChevronDownIcon
                  className={`h-4 w-4 shrink-0 text-[var(--color-muted-foreground)] transition-transform ${
                    isOpen ? "rotate-180 text-[var(--color-accent)]" : ""
                  }`}
                />
              </button>
            </h3>
            <div
              id={panelId}
              role="region"
              aria-labelledby={buttonId}
              hidden={!isOpen}
              className="border-t border-[var(--color-border)]/60 bg-[var(--color-primary)]/60 px-5 py-4 text-sm leading-6 text-[var(--color-muted-foreground)]"
            >
              {item.answer}
            </div>
          </div>
        );
      })}
    </div>
  );
}
