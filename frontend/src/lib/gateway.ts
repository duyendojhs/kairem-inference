/**
 * Typed Kairem Inference Gateway API client.
 * Defaults to live gateway mode (https://api.kairem.com or runtime /api/config apiBaseUrl)
 * with Zero-Prompt-Retention (X-Kairem-ZPR: strict, I-01).
 * Deterministic offline demo streaming is strictly opt-in (explicit Demo Mode only).
 */

import { redactSecrets } from "./redaction";
import type { Dialect, SpendMode } from "./routing";
import { consumeByteStream, type CanonicalStreamChunk } from "./sse";

export const DEFAULT_API_BASE_URL = "https://api.kairem.com";

export const ZPR_DEFAULT_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "X-Kairem-ZPR": "strict",
});

/**
 * Resolves the wire endpoint path for a given dialect and model.
 * Dynamically interpolates the selected model for Gemini streamGenerateContent.
 */
export function getDialectEndpoint(dialect: Dialect, model: string): string {
  switch (dialect) {
    case "openai":
      return "/v1/chat/completions";
    case "anthropic":
      return "/v1/messages";
    case "gemini": {
      const safeModel = encodeURIComponent(model.trim() || "gemini-2.5-flash");
      return `/v1beta/models/${safeModel}:streamGenerateContent?alt=sse`;
    }
    case "ollama":
      return "/api/chat";
  }
}

/**
 * Validates and normalizes a gateway base URL.
 * Requires an explicit http:// or https:// scheme with no embedded credentials;
 * falls back safely to DEFAULT_API_BASE_URL on invalid input (I-02 / I-04).
 */
export function normalizeGatewayBaseUrl(rawUrl?: string | null): string {
  const trimmed = rawUrl?.trim();
  if (!trimmed || !/^https?:\/\//i.test(trimmed)) {
    return DEFAULT_API_BASE_URL;
  }

  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password ||
      parsed.search ||
      parsed.hash
    ) {
      return DEFAULT_API_BASE_URL;
    }
    return parsed.toString().replace(/\/+$/, "");
  } catch {
    return DEFAULT_API_BASE_URL;
  }
}

export function getGatewayBaseUrl(): string {
  return normalizeGatewayBaseUrl(process.env.NEXT_PUBLIC_API_BASE_URL);
}

export function isDemoModeEnabled(): boolean {
  return process.env.NEXT_PUBLIC_KAIREM_DEMO_MODE === "true";
}

export interface RuntimeGatewayConfig {
  apiBaseUrl: string;
  demoMode: boolean;
}

/**
 * Fetches runtime container configuration from GET /api/config in browser context,
 * falling back cleanly to build-time env defaults in SSR or offline unit tests.
 */
export async function fetchRuntimeGatewayConfig(
  signal?: AbortSignal
): Promise<RuntimeGatewayConfig> {
  const fallback: RuntimeGatewayConfig = {
    apiBaseUrl: getGatewayBaseUrl(),
    demoMode: isDemoModeEnabled(),
  };

  if (typeof window === "undefined" || typeof fetch !== "function") {
    return fallback;
  }

  try {
    const response = await fetch("/api/config", {
      method: "GET",
      cache: "no-store",
      signal,
    });
    if (!response.ok) {
      return fallback;
    }
    const payload = (await response.json()) as Partial<RuntimeGatewayConfig>;
    return {
      apiBaseUrl: normalizeGatewayBaseUrl(
        typeof payload.apiBaseUrl === "string" ? payload.apiBaseUrl : undefined
      ),
      demoMode: payload.demoMode === true,
    };
  } catch {
    return fallback;
  }
}

export type GatewayHealthMode = "live" | "degraded" | "unreachable" | "demo";

export interface GatewayHealthStatus {
  mode: GatewayHealthMode;
  baseUrl: string;
  zprEnforced: boolean;
  checkedAtIso: string;
  httpStatus?: number;
}

export interface ProbeGatewayHealthOptions {
  baseUrl?: string;
  demoMode?: boolean;
  signal?: AbortSignal;
}

function isAbortSignal(value: unknown): value is AbortSignal {
  return (
    typeof value === "object" &&
    value !== null &&
    "aborted" in value &&
    typeof (value as AbortSignal).addEventListener === "function"
  );
}

export async function probeGatewayHealth(
  signalOrOptions?: AbortSignal | ProbeGatewayHealthOptions
): Promise<GatewayHealthStatus> {
  const options: ProbeGatewayHealthOptions = isAbortSignal(signalOrOptions)
    ? { signal: signalOrOptions }
    : (signalOrOptions ?? {});
  const baseUrl = options.baseUrl ? normalizeGatewayBaseUrl(options.baseUrl) : getGatewayBaseUrl();
  const demoMode = options.demoMode ?? isDemoModeEnabled();
  const checkedAtIso = new Date().toISOString();

  if (demoMode) {
    return {
      mode: "demo",
      baseUrl,
      zprEnforced: true,
      checkedAtIso,
    };
  }

  if (typeof fetch !== "function") {
    return {
      mode: "unreachable",
      baseUrl,
      zprEnforced: true,
      checkedAtIso,
    };
  }

  try {
    let response = await fetch(`${baseUrl}/readyz`, {
      method: "GET",
      headers: { ...ZPR_DEFAULT_HEADERS },
      signal: options.signal,
    });

    if (response.status === 404) {
      void response.body?.cancel().catch(() => {});
      response = await fetch(`${baseUrl}/healthz`, {
        method: "GET",
        headers: { ...ZPR_DEFAULT_HEADERS },
        signal: options.signal,
      });
    }

    const status = response.status;
    void response.body?.cancel().catch(() => {});

    if (response.ok) {
      return {
        mode: "live",
        baseUrl,
        zprEnforced: true,
        checkedAtIso,
        httpStatus: status,
      };
    }

    if (status === 503) {
      return {
        mode: "degraded",
        baseUrl,
        zprEnforced: true,
        checkedAtIso,
        httpStatus: 503,
      };
    }

    return {
      mode: "unreachable",
      baseUrl,
      zprEnforced: true,
      checkedAtIso,
      httpStatus: status,
    };
  } catch {
    return {
      mode: "unreachable",
      baseUrl,
      zprEnforced: true,
      checkedAtIso,
    };
  }
}

export interface StreamChatOptions {
  dialect: Dialect;
  spendMode: SpendMode;
  model: string;
  prompt: string;
  signal: AbortSignal;
  apiKey?: string;
  baseUrl?: string;
  useLiveGateway?: boolean;
  onChunk: (chunk: CanonicalStreamChunk) => void;
}

export interface StreamChatResult {
  aborted: boolean;
  transport: "live" | "offline-demo";
  endpoint: string;
  httpStatus?: number;
  errorMessage?: string;
}

function buildDialectHeaders(
  dialect: Dialect,
  spendMode: SpendMode,
  apiKey?: string
): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...ZPR_DEFAULT_HEADERS,
    "X-Kairem-Spend-Mode": spendMode,
  };

  if (dialect === "anthropic") {
    headers["anthropic-version"] = "2023-06-01";
  }

  const trimmedKey = apiKey?.trim();
  if (trimmedKey) {
    if (dialect === "anthropic") {
      headers["x-api-key"] = trimmedKey;
    } else if (dialect === "gemini") {
      headers["x-goog-api-key"] = trimmedKey;
    } else {
      headers.Authorization = `Bearer ${trimmedKey}`;
    }
  }

  return headers;
}

function buildDialectPayload(
  dialect: Dialect,
  model: string,
  prompt: string
): Record<string, unknown> {
  switch (dialect) {
    case "openai":
      return {
        model,
        stream: true,
        messages: [{ role: "user", content: prompt }],
      };
    case "anthropic":
      return {
        model,
        max_tokens: 1024,
        stream: true,
        messages: [{ role: "user", content: prompt }],
      };
    case "gemini":
      return {
        contents: [{ role: "user", parts: [{ text: prompt }] }],
      };
    case "ollama":
      return {
        model,
        stream: true,
        messages: [{ role: "user", content: prompt }],
      };
  }
}

function createDemoByteStream(
  dialect: Dialect,
  spendMode: SpendMode,
  model: string,
  prompt: string,
  signal: AbortSignal
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const safeSnippet = redactSecrets(prompt).slice(0, 72);

  const frames: string[] =
    dialect === "anthropic"
      ? [
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 0,
            delta: {
              type: "thinking_delta",
              thinking: `Policy=${spendMode} | ZPR=strict | Evaluating Tier-1 & local GPU mesh candidates for ${model}...`,
            },
          })}\n\n`,
          `event: content_block_start\ndata: ${JSON.stringify({
            type: "content_block_start",
            index: 1,
            content_block: { type: "tool_use", id: "toolu_mesh_01", name: "route_select" },
          })}\n\n`,
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 1,
            delta: {
              type: "input_json_delta",
              partial_json: JSON.stringify({
                tier: spendMode === "paid-only" ? "tier2-paid" : "tier1-free",
                zpr: "strict",
              }),
            },
          })}\n\n`,
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 2,
            delta: {
              type: "text_delta",
              text: `[Anthropic SSE] Routed "${safeSnippet}" via ${model} (${spendMode}). `,
            },
          })}\n\n`,
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 2,
            delta: {
              type: "text_delta",
              text: "Zero-Prompt-Retention active: payload stays in volatile memory only (I-01).",
            },
          })}\n\n`,
          `event: message_delta\ndata: ${JSON.stringify({
            type: "message_delta",
            delta: { stop_reason: "end_turn" },
            usage: { output_tokens: 42 },
          })}\n\n`,
          `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
        ]
      : dialect === "gemini"
        ? [
            `data: ${JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        thought: true,
                        text: `Policy=${spendMode} | Verifying I-18 capability parity & ZPR headers for ${model}.`,
                      },
                    ],
                  },
                },
              ],
            })}\n\n`,
            `data: ${JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        functionCall: {
                          id: "gemini_route_01",
                          name: "route_select",
                          args: { spendMode, zpr: "strict" },
                        },
                      },
                    ],
                  },
                },
              ],
            })}\n\n`,
            `data: ${JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        text: `[Gemini SSE] Routed "${safeSnippet}" via ${model} (${spendMode}). `,
                      },
                    ],
                  },
                },
              ],
            })}\n\n`,
            `data: ${JSON.stringify({
              candidates: [
                {
                  content: {
                    parts: [
                      {
                        text: "Lossless Canonical IR framing complete with 1-byte UTF-8 safety (I-07).",
                      },
                    ],
                  },
                  finishReason: "STOP",
                },
              ],
            })}\n\n`,
          ]
        : dialect === "ollama"
          ? [
              `${JSON.stringify({
                model,
                message: {
                  role: "assistant",
                  thinking: `Outbound mTLS tunnel -> local GPU node (I-11) | policy=${spendMode}.`,
                },
                done: false,
              })}\n`,
              `${JSON.stringify({
                model,
                message: {
                  role: "assistant",
                  tool_calls: [
                    {
                      id: "ollama_node_01",
                      function: {
                        name: "dispatch_local_gpu",
                        arguments: { node: "node-gpu-rtx4090-01", model },
                      },
                    },
                  ],
                },
                done: false,
              })}\n`,
              `${JSON.stringify({
                model,
                message: {
                  role: "assistant",
                  content: `[Ollama NDJSON] Routed "${safeSnippet}" to local GPU mesh (${model}). `,
                },
                done: false,
              })}\n`,
              `${JSON.stringify({
                model,
                message: {
                  role: "assistant",
                  content:
                    "Zero inbound ports opened; <50ms abort cancellation ready (I-08, I-11).",
                },
                done: true,
                done_reason: "stop",
              })}\n`,
            ]
          : [
              `data: ${JSON.stringify({
                id: "chatcmpl-kairem-demo",
                choices: [
                  {
                    index: 0,
                    delta: {
                      reasoning_content: `Policy=${spendMode} | ZPR=strict | Selected zero-DOM fast-path (I-05) for ${model}.`,
                    },
                    finish_reason: null,
                  },
                ],
              })}\n\n`,
              `data: ${JSON.stringify({
                id: "chatcmpl-kairem-demo",
                choices: [
                  {
                    index: 0,
                    delta: {
                      tool_calls: [
                        {
                          index: 0,
                          id: "call_kairem_01",
                          function: {
                            name: "route_select",
                            arguments: JSON.stringify({ spendMode, model, zpr: "strict" }),
                          },
                        },
                      ],
                    },
                    finish_reason: null,
                  },
                ],
              })}\n\n`,
              `data: ${JSON.stringify({
                id: "chatcmpl-kairem-demo",
                choices: [
                  {
                    index: 0,
                    delta: {
                      content: `[OpenAI SSE] Routed "${safeSnippet}" via ${model} (${spendMode}). `,
                    },
                    finish_reason: null,
                  },
                ],
              })}\n\n`,
              `data: ${JSON.stringify({
                id: "chatcmpl-kairem-demo",
                choices: [
                  {
                    index: 0,
                    delta: {
                      content:
                        "Zero-Prompt-Retention enforced; atomic lease settled with 0 unintended spend (I-01, I-17).",
                    },
                    finish_reason: "stop",
                  },
                ],
                usage: { prompt_tokens: 28, completion_tokens: 39 },
              })}\n\n`,
              `data: [DONE]\n\n`,
            ];

  let index = 0;
  let pendingTimer: ReturnType<typeof setTimeout> | null = null;

  return new ReadableStream<Uint8Array>({
    pull(controller) {
      if (signal.aborted) {
        if (pendingTimer) {
          clearTimeout(pendingTimer);
          pendingTimer = null;
        }
        controller.close();
        return;
      }

      if (index >= frames.length) {
        controller.close();
        return;
      }

      const currentFrame = frames[index] ?? "";
      index += 1;

      return new Promise<void>((resolve) => {
        const onAbort = () => {
          if (pendingTimer) {
            clearTimeout(pendingTimer);
            pendingTimer = null;
          }
          resolve();
        };

        signal.addEventListener("abort", onAbort, { once: true });
        pendingTimer = setTimeout(() => {
          signal.removeEventListener("abort", onAbort);
          pendingTimer = null;
          if (!signal.aborted) {
            controller.enqueue(encoder.encode(currentFrame));
          }
          resolve();
        }, 35);
      });
    },
    cancel() {
      if (pendingTimer) {
        clearTimeout(pendingTimer);
        pendingTimer = null;
      }
    },
  });
}

export async function streamChatCompletion(options: StreamChatOptions): Promise<StreamChatResult> {
  const baseUrl = options.baseUrl ? normalizeGatewayBaseUrl(options.baseUrl) : getGatewayBaseUrl();
  const path = getDialectEndpoint(options.dialect, options.model);
  const endpoint = `${baseUrl}${path}`;
  const useLiveGateway = options.useLiveGateway ?? !isDemoModeEnabled();

  if (useLiveGateway) {
    if (typeof fetch !== "function") {
      return {
        aborted: options.signal.aborted,
        transport: "live",
        endpoint,
        errorMessage: "Live gateway fetch is unavailable in this runtime.",
      };
    }

    try {
      const response = await fetch(endpoint, {
        method: "POST",
        headers: buildDialectHeaders(options.dialect, options.spendMode, options.apiKey),
        body: JSON.stringify(buildDialectPayload(options.dialect, options.model, options.prompt)),
        signal: options.signal,
      });

      if (!response.ok || !response.body) {
        const rawErr = await response.text().catch(() => `HTTP ${response.status}`);
        return {
          aborted: options.signal.aborted,
          transport: "live",
          endpoint,
          httpStatus: response.status,
          errorMessage: `Gateway returned ${response.status}: ${redactSecrets(rawErr.slice(0, 4096)).slice(0, 180)}`,
        };
      }

      const result = await consumeByteStream(
        response.body,
        options.dialect,
        options.onChunk,
        options.signal
      );

      return {
        aborted: result.aborted,
        transport: "live",
        endpoint,
        httpStatus: response.status,
      };
    } catch (error) {
      if (options.signal.aborted) {
        return {
          aborted: true,
          transport: "live",
          endpoint,
        };
      }
      const message = error instanceof Error ? error.message : String(error);
      return {
        aborted: false,
        transport: "live",
        endpoint,
        errorMessage: redactSecrets(message),
      };
    }
  }

  const demoStream = createDemoByteStream(
    options.dialect,
    options.spendMode,
    options.model,
    options.prompt,
    options.signal
  );

  const result = await consumeByteStream(
    demoStream,
    options.dialect,
    options.onChunk,
    options.signal
  );
  return {
    aborted: result.aborted,
    transport: "offline-demo",
    endpoint,
  };
}
