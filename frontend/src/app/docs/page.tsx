import type { Metadata } from "next";
import Link from "next/link";
import { DocsFaqAccordion } from "@/components/DocsFaqAccordion";
import { ArrowRightIcon, ServerNodeIcon, ShieldCheckIcon, TerminalIcon } from "@/components/Icons";
import { PublicFooter } from "@/components/PublicFooter";
import { PublicHeader } from "@/components/PublicHeader";

export const metadata: Metadata = {
  title: "Documentation",
  description:
    "Kairem Universal AI Inference Mesh developer documentation: multi-protocol compatibility matrix, endpoint reference, 2-tier spend policies, and outbound-only mTLS local GPU nodes.",
};

const ENDPOINTS = [
  {
    dialect: "OpenAI",
    method: "POST",
    path: "/v1/chat/completions",
    framing: "SSE (data: ... / [DONE])",
    authHeader: "Authorization: Bearer $KAIREM_API_KEY",
    fastPath: "Zero-DOM Cow::Borrowed when upstream is OpenAI-compatible",
  },
  {
    dialect: "Anthropic",
    method: "POST",
    path: "/v1/messages",
    framing: "SSE (content_block_start/delta/stop, message_stop)",
    authHeader: "x-api-key: $KAIREM_API_KEY",
    fastPath: "Zero-DOM pass-through + stateful Anthropic lifecycle sealing",
  },
  {
    dialect: "Gemini",
    method: "POST",
    path: "/v1beta/models/{model}:streamGenerateContent?alt=sse",
    framing: "SSE (candidates[].content.parts)",
    authHeader: "x-goog-api-key: $KAIREM_API_KEY",
    fastPath: "Canonical IR thought & functionCall translation",
  },
  {
    dialect: "Ollama",
    method: "POST",
    path: "/api/chat",
    framing: "NDJSON ({ message, done })",
    authHeader: "Authorization: Bearer $KAIREM_API_KEY",
    fastPath: "SIMD memchr NDJSON tap + outbound mTLS local GPU bridge",
  },
];

const SPEND_MODES = [
  {
    mode: "strict-free",
    pools: "Tier-1 Free / Promo & Local GPU Nodes only",
    failover: "Never fails over to Tier-2 paid keys under any error or rate-limit condition.",
    budgetRule: "Zero unintended spend guaranteed (I-17).",
  },
  {
    mode: "free-then-paid",
    pools: "Tier-1 Free first, then Tier-2 Tenant BYOK / Paid",
    failover: "Escalates to Tier-2 only after Tier-1 capacity/health is exhausted.",
    budgetRule: "FAIL-CLOSED unless hardBudgetCapMicroUsd > 0 AND Redis Lua budget store is reachable.",
  },
  {
    mode: "paid-only",
    pools: "Tier-2 Tenant BYOK / Paid only",
    failover: "Dispatches directly to capability-matched Tier-2 keys.",
    budgetRule: "FAIL-CLOSED unless atomic pre-flight budget lease succeeds against hard cap.",
  },
];

export default function DocsPage() {
  return (
    <div className="flex min-h-screen flex-col bg-[var(--color-background)]">
      <PublicHeader />

      <main id="main-content" className="mx-auto w-full max-w-6xl flex-1 px-4 py-12 sm:px-6 lg:px-8">
        <div className="border-b border-[var(--color-border)] pb-8">
          <p className="font-mono text-xs uppercase tracking-widest text-[var(--color-accent)]">
            Developer Documentation · Build Contract v1.0
          </p>
          <h1 className="mt-2 text-3xl font-semibold tracking-tight text-[var(--color-foreground)] sm:text-4xl">
            Protocol Reference, Spend Modes &amp; Outbound GPU Nodes
          </h1>
          <p className="mt-3 max-w-2xl text-sm leading-6 text-[var(--color-muted-foreground)]">
            Point any official OpenAI, Anthropic, Gemini, or Ollama client at{" "}
            <code className="font-mono text-[var(--color-foreground)]">https://api.kairem.com</code>.
            All four ingress dialects translate losslessly across all four egress protocols through
            Canonical IR v1 (<code className="font-mono text-[var(--color-foreground)]">I-06</code>).
          </p>
          <div className="mt-5 flex flex-wrap gap-3">
            <Link
              href="/app/chat"
              className="inline-flex items-center gap-1.5 rounded-md bg-[var(--color-accent)] px-4 py-2 text-xs font-semibold text-[var(--color-on-accent)] hover:opacity-90"
            >
              <span>Test in Chat Playground</span>
              <ArrowRightIcon className="h-3.5 w-3.5" />
            </Link>
            <Link
              href="/app/routing"
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--color-border)] bg-[var(--color-card)] px-4 py-2 text-xs font-medium text-[var(--color-foreground)] hover:border-[var(--color-accent)]"
            >
              <span>Configure Routing Policy</span>
            </Link>
          </div>
        </div>

        {/* Protocol Compatibility Matrix & Endpoint Reference */}
        <section className="mt-10" aria-labelledby="endpoints-heading">
          <div className="flex items-center gap-2">
            <TerminalIcon className="h-5 w-5 text-[var(--color-accent)]" />
            <h2 id="endpoints-heading" className="text-xl font-semibold text-[var(--color-foreground)]">
              Multi-Protocol Endpoint Reference (4x4 Matrix)
            </h2>
          </div>
          <p className="mt-2 text-sm text-[var(--color-muted-foreground)]">
            Same-dialect routes execute on the zero-DOM fast-path (I-05). Cross-dialect routes
            preserve <code className="font-mono text-xs text-[var(--color-foreground)]">tool_call_id</code>,
            roles, <code className="font-mono text-xs text-[var(--color-foreground)]">finish_reason</code>,
            and <code className="font-mono text-xs text-[var(--color-foreground)]">thinking</code> blocks
            with 1-byte UTF-8 SSE safety (I-06, I-07).
          </p>

          <div className="mt-5 overflow-x-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-card)]">
            <table className="w-full min-w-[700px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--color-border)] bg-[var(--color-primary)] font-mono uppercase tracking-wider text-[var(--color-muted-foreground)]">
                  <th scope="col" className="px-4 py-3">Dialect</th>
                  <th scope="col" className="px-4 py-3">Endpoint</th>
                  <th scope="col" className="px-4 py-3">Wire Framing</th>
                  <th scope="col" className="px-4 py-3">Auth Header</th>
                  <th scope="col" className="px-4 py-3">Hot-Path Behavior</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-border)]">
                {ENDPOINTS.map((ep) => (
                  <tr key={ep.dialect}>
                    <td className="px-4 py-3.5 font-mono font-semibold text-[var(--color-accent)]">
                      {ep.dialect}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[var(--color-foreground)]">
                      <span className="mr-1.5 rounded bg-[var(--color-secondary)] px-1.5 py-0.5 text-[10px]">
                        {ep.method}
                      </span>
                      {ep.path}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[var(--color-muted-foreground)]">
                      {ep.framing}
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[var(--color-muted-foreground)]">
                      {ep.authHeader}
                    </td>
                    <td className="px-4 py-3.5 text-[var(--color-foreground)]">{ep.fastPath}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* 2-Tier Spend Modes */}
        <section className="mt-12" aria-labelledby="spend-modes-heading">
          <div className="flex items-center gap-2">
            <ShieldCheckIcon className="h-5 w-5 text-[var(--color-accent)]" />
            <h2 id="spend-modes-heading" className="text-xl font-semibold text-[var(--color-foreground)]">
              2-Tier Spend Modes &amp; Fail-Closed Budget Contract (I-17, I-18)
            </h2>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
            {SPEND_MODES.map((item) => (
              <article
                key={item.mode}
                className="flex flex-col gap-2.5 rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-5"
              >
                <span className="w-fit rounded border border-[var(--color-border)] bg-[var(--color-primary)] px-2.5 py-1 font-mono text-xs font-semibold text-[var(--color-accent)]">
                  {item.mode}
                </span>
                <p className="text-xs font-medium text-[var(--color-foreground)]">{item.pools}</p>
                <p className="text-xs leading-5 text-[var(--color-muted-foreground)]">{item.failover}</p>
                <p className="mt-auto border-t border-[var(--color-border)] pt-2.5 font-mono text-[11px] text-[var(--color-foreground)]">
                  {item.budgetRule}
                </p>
              </article>
            ))}
          </div>
        </section>

        {/* kairem-node Outbound mTLS Setup */}
        <section className="mt-12" aria-labelledby="node-setup-heading">
          <div className="flex items-center gap-2">
            <ServerNodeIcon className="h-5 w-5 text-[var(--color-accent)]" />
            <h2 id="node-setup-heading" className="text-xl font-semibold text-[var(--color-foreground)]">
              Local GPU Bridge via <code className="font-mono">kairem-node</code> (Outbound mTLS, I-11)
            </h2>
          </div>
          <p className="mt-2 text-sm text-[var(--color-muted-foreground)]">
            <code className="font-mono text-[var(--color-foreground)]">kairem-node</code> binds zero
            inbound listening sockets and validates strict{" "}
            <code className="font-mono text-[var(--color-foreground)]">wss://</code> gateway URLs
            plus loopback-only (<code className="font-mono text-[var(--color-foreground)]">127.0.0.1</code>)
            local inference engines.
          </p>

          <div className="mt-4 overflow-x-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-card)] p-4">
            <pre className="font-mono text-xs leading-6 text-[var(--color-foreground)]">
              <code>{`# Export short-lived revocable node credential (never passed as CLI arg in logs)
export KAIREM_NODE_TOKEN="ntok_replace_with_console_issued_token"

# Connect outbound-only mTLS reverse tunnel to Kairem Gateway
kairem-node \\
  --gateway-url wss://tunnel.kairem.com/v1/nodes/connect \\
  --client-cert /etc/kairem/node.crt \\
  --client-key /etc/kairem/node.key \\
  --local-engine http://127.0.0.1:11434 \\
  --allowed-models "qwen2.5-coder:32b,deepseek-r1:14b"`}</code>
            </pre>
          </div>
        </section>

        {/* Accessible FAQ Accordion */}
        <section className="mt-12" aria-labelledby="faq-heading">
          <h2 id="faq-heading" className="text-xl font-semibold text-[var(--color-foreground)]">
            Frequently Asked Questions
          </h2>
          <div className="mt-4">
            <DocsFaqAccordion />
          </div>
        </section>
      </main>

      <PublicFooter />
    </div>
  );
}
