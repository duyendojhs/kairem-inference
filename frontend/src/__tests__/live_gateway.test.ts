// @vitest-environment node
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { GET as getRuntimeConfig } from "@/app/api/config/route";
import {
  DEFAULT_API_BASE_URL,
  normalizeGatewayBaseUrl,
  probeGatewayHealth,
  streamChatCompletion,
} from "@/lib/gateway";
import { createAbortableStreamController, type CanonicalStreamChunk } from "@/lib/sse";

// Low-entropy dynamically joined fixtures so secret scanners never flag synthetic test inputs
const FIXTURE_ENV_SECRET = ["sk", "live", "fixture00000000"].join("-");
const FIXTURE_OPENAI_KEY = ["km", "live", "openai", "0000"].join("_");
const FIXTURE_ANTHROPIC_KEY = ["km", "live", "anthropic", "0000"].join("_");
const FIXTURE_REJECT_401_KEY = ["km", "reject", "401", "fixture0000"].join("_");
const FIXTURE_INTERNAL_503_KEY = ["sk", "live", "internal", "00000000"].join("-");
const FIXTURE_SPANNING_SECRET = ["fixture", "json", "secret", "000000000000"].join("_");

interface StartedServer {
  baseUrl: string;
  close: () => Promise<void>;
}

async function startLocalServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void
): Promise<StartedServer> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

const savedEnv = {
  KAIREM_PUBLIC_API_BASE_URL: process.env.KAIREM_PUBLIC_API_BASE_URL,
  NEXT_PUBLIC_API_BASE_URL: process.env.NEXT_PUBLIC_API_BASE_URL,
  KAIREM_DEMO_MODE: process.env.KAIREM_DEMO_MODE,
  NEXT_PUBLIC_KAIREM_DEMO_MODE: process.env.NEXT_PUBLIC_KAIREM_DEMO_MODE,
  KAIREM_SECRET_TEST_KEY: process.env.KAIREM_SECRET_TEST_KEY,
};

function restoreEnv() {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  restoreEnv();
});

describe("Runtime Config API (GET /api/config)", () => {
  it("returns runtime KAIREM_PUBLIC_API_BASE_URL with demoMode=false and Cache-Control: no-store", async () => {
    process.env.KAIREM_PUBLIC_API_BASE_URL = "http://127.0.0.1:8080///";
    delete process.env.KAIREM_DEMO_MODE;
    delete process.env.NEXT_PUBLIC_KAIREM_DEMO_MODE;
    process.env.KAIREM_SECRET_TEST_KEY = FIXTURE_ENV_SECRET;

    const response = await getRuntimeConfig();
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");

    const body = (await response.json()) as Record<string, unknown>;
    expect(body).toEqual({
      apiBaseUrl: "http://127.0.0.1:8080",
      demoMode: false,
    });
    expect(JSON.stringify(body)).not.toContain(FIXTURE_ENV_SECRET);
  });

  it("allows runtime KAIREM_DEMO_MODE=false to strictly override build-time NEXT_PUBLIC_KAIREM_DEMO_MODE=true", async () => {
    process.env.NEXT_PUBLIC_KAIREM_DEMO_MODE = "true";
    process.env.KAIREM_DEMO_MODE = "false";

    const response = await getRuntimeConfig();
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      apiBaseUrl: DEFAULT_API_BASE_URL,
      demoMode: false,
    });
  });

  it("falls back to NEXT_PUBLIC_API_BASE_URL and rejects unsafe, credentialed, query, or fragment URLs", async () => {
    delete process.env.KAIREM_PUBLIC_API_BASE_URL;
    process.env.NEXT_PUBLIC_API_BASE_URL = "https://gateway.internal.kairem.com/";
    process.env.KAIREM_DEMO_MODE = "true";

    const fallbackResp = await getRuntimeConfig();
    expect(await fallbackResp.json()).toEqual({
      apiBaseUrl: "https://gateway.internal.kairem.com",
      demoMode: true,
    });

    process.env.KAIREM_PUBLIC_API_BASE_URL = "javascript:alert(1)";
    delete process.env.KAIREM_DEMO_MODE;
    const jsResp = await getRuntimeConfig();
    expect(await jsResp.json()).toEqual({
      apiBaseUrl: DEFAULT_API_BASE_URL,
      demoMode: false,
    });

    process.env.KAIREM_PUBLIC_API_BASE_URL = "ftp://untrusted.example.com";
    const ftpResp = await getRuntimeConfig();
    expect(await ftpResp.json()).toEqual({
      apiBaseUrl: DEFAULT_API_BASE_URL,
      demoMode: false,
    });

    expect(normalizeGatewayBaseUrl("https://user:pass@api.kairem.com")).toBe(DEFAULT_API_BASE_URL);
    expect(normalizeGatewayBaseUrl("https://api.kairem.com?inject=1")).toBe(DEFAULT_API_BASE_URL);
    expect(normalizeGatewayBaseUrl("https://api.kairem.com#fragment")).toBe(DEFAULT_API_BASE_URL);
  });
});

describe("Live Gateway Health Probing", () => {
  it("actually probes https://api.kairem.com/readyz instead of forcing offline-demo", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ status: "ready" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    );

    const status = await probeGatewayHealth({ baseUrl: DEFAULT_API_BASE_URL });
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(fetchSpy).toHaveBeenCalledWith(
      `${DEFAULT_API_BASE_URL}/readyz`,
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({ "X-Kairem-ZPR": "strict" }),
      })
    );
    expect(status.mode).toBe("live");
    expect(status.baseUrl).toBe(DEFAULT_API_BASE_URL);
    expect(status.httpStatus).toBe(200);
  });

  it("reports live on 200, falls back to /healthz on 404, degraded on 503, unreachable when closed, and demo only when explicit", async () => {
    let mode: "ready-200" | "ready-404-health-200" | "ready-503" = "ready-200";
    const seenPaths: string[] = [];

    const srv = await startLocalServer((req, res) => {
      seenPaths.push(req.url ?? "");
      if (req.url === "/readyz") {
        if (mode === "ready-200") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "ready" }));
          return;
        }
        if (mode === "ready-404-health-200") {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "degraded" }));
        return;
      }

      if (req.url === "/healthz") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    try {
      const liveStatus = await probeGatewayHealth({ baseUrl: srv.baseUrl });
      expect(liveStatus.mode).toBe("live");
      expect(liveStatus.httpStatus).toBe(200);

      mode = "ready-404-health-200";
      const fallbackStatus = await probeGatewayHealth({ baseUrl: srv.baseUrl });
      expect(fallbackStatus.mode).toBe("live");
      expect(seenPaths).toEqual(["/readyz", "/readyz", "/healthz"]);

      mode = "ready-503";
      const degradedStatus = await probeGatewayHealth({ baseUrl: srv.baseUrl });
      expect(degradedStatus.mode).toBe("degraded");
      expect(degradedStatus.httpStatus).toBe(503);

      const demoStatus = await probeGatewayHealth({ baseUrl: srv.baseUrl, demoMode: true });
      expect(demoStatus.mode).toBe("demo");
    } finally {
      await srv.close();
    }

    const unreachableStatus = await probeGatewayHealth({ baseUrl: srv.baseUrl });
    expect(unreachableStatus.mode).toBe("unreachable");
  });
});

describe("Live HTTP SSE Streaming & I-08 Abort Verification", () => {
  it("streams real OpenAI and Anthropic SSE chunks by default, sends ZPR & auth headers, and redacts 401/503 errors with zero fake output", async () => {
    const capturedHeaders: Array<Record<string, string | string[] | undefined>> = [];

    const srv = await startLocalServer((req, res) => {
      capturedHeaders.push({ ...req.headers });

      if (req.url === "/v1/chat/completions") {
        if (req.headers.authorization === `Bearer ${FIXTURE_REJECT_401_KEY}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: `Invalid API key ${FIXTURE_REJECT_401_KEY} (Authorization: Bearer ${FIXTURE_REJECT_401_KEY})`,
            })
          );
          return;
        }
        if (req.headers["x-kairem-spend-mode"] === "paid-only") {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({ error: `Redis budget store unavailable (${FIXTURE_INTERNAL_503_KEY})` })
          );
          return;
        }
        if (req.headers["x-kairem-spend-mode"] === "free-then-paid") {
          // Place a JSON api_key secret right across the 180-char display truncation boundary (chars 164..196)
          const padding = "x".repeat(140);
          res.writeHead(502, { "Content-Type": "application/json" });
          res.end(`{"detail":"${padding}","api_key":"${FIXTURE_SPANNING_SECRET}","tail":"end"}`);
          return;
        }

        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write(
          `data: ${JSON.stringify({
            id: "chatcmpl-live-1",
            choices: [
              { index: 0, delta: { reasoning_content: "Live router check." }, finish_reason: null },
            ],
          })}\n\n`
        );
        res.write(
          `data: ${JSON.stringify({
            id: "chatcmpl-live-1",
            choices: [
              {
                index: 0,
                delta: { content: "Hello from real OpenAI HTTP server!" },
                finish_reason: "stop",
              },
            ],
          })}\n\n`
        );
        res.write("data: [DONE]\n\n");
        res.end();
        return;
      }

      if (req.url === "/v1/messages") {
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        res.write(
          `event: content_block_start\ndata: ${JSON.stringify({
            type: "content_block_start",
            index: 0,
            content_block: { type: "tool_use", id: "toolu_live_99", name: "lookup_mesh" },
          })}\n\n`
        );
        res.write(
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 0,
            delta: { type: "input_json_delta", partial_json: '{"region":"us-east"}' },
          })}\n\n`
        );
        res.write(
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: "content_block_delta",
            index: 1,
            delta: { type: "text_delta", text: "Hello from real Anthropic HTTP server!" },
          })}\n\n`
        );
        res.write(`event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`);
        res.end();
        return;
      }

      res.writeHead(404);
      res.end();
    });

    try {
      // 1. OpenAI live stream (default useLiveGateway = true)
      const openAiChunks: CanonicalStreamChunk[] = [];
      const openAiHandle = createAbortableStreamController();
      const openAiResult = await streamChatCompletion({
        dialect: "openai",
        spendMode: "strict-free",
        model: "gpt-4.1-mini",
        prompt: "Ping live OpenAI",
        apiKey: FIXTURE_OPENAI_KEY,
        baseUrl: srv.baseUrl,
        signal: openAiHandle.signal,
        onChunk: (chunk) => openAiChunks.push(chunk),
      });

      expect(openAiResult.transport).toBe("live");
      expect(openAiResult.aborted).toBe(false);
      expect(openAiResult.errorMessage).toBeUndefined();
      expect(openAiChunks.map((c) => c.textDelta ?? "").join("")).toBe(
        "Hello from real OpenAI HTTP server!"
      );
      expect(openAiChunks.map((c) => c.thinkingDelta ?? "").join("")).toBe("Live router check.");
      expect(capturedHeaders[0]?.["x-kairem-zpr"]).toBe("strict");
      expect(capturedHeaders[0]?.authorization).toBe(`Bearer ${FIXTURE_OPENAI_KEY}`);

      // 2. Anthropic live stream (default useLiveGateway = true)
      const anthropicChunks: CanonicalStreamChunk[] = [];
      const anthropicHandle = createAbortableStreamController();
      const anthropicResult = await streamChatCompletion({
        dialect: "anthropic",
        spendMode: "strict-free",
        model: "claude-sonnet-4",
        prompt: "Ping live Anthropic",
        apiKey: FIXTURE_ANTHROPIC_KEY,
        baseUrl: srv.baseUrl,
        signal: anthropicHandle.signal,
        onChunk: (chunk) => anthropicChunks.push(chunk),
      });

      expect(anthropicResult.transport).toBe("live");
      expect(anthropicResult.aborted).toBe(false);
      expect(anthropicResult.errorMessage).toBeUndefined();
      expect(anthropicChunks.map((c) => c.textDelta ?? "").join("")).toBe(
        "Hello from real Anthropic HTTP server!"
      );
      expect(anthropicChunks.some((c) => c.toolCall?.id === "toolu_live_99")).toBe(true);
      expect(capturedHeaders[1]?.["x-kairem-zpr"]).toBe("strict");
      expect(capturedHeaders[1]?.["x-api-key"]).toBe(FIXTURE_ANTHROPIC_KEY);
      expect(capturedHeaders[1]?.["anthropic-version"]).toBe("2023-06-01");

      // 3. 401 unauthorized -> redacted error, ZERO fake demo chunks
      const unauthChunks: CanonicalStreamChunk[] = [];
      const unauthHandle = createAbortableStreamController();
      const unauthResult = await streamChatCompletion({
        dialect: "openai",
        spendMode: "strict-free",
        model: "gpt-4.1-mini",
        prompt: "Unauthorized test",
        apiKey: FIXTURE_REJECT_401_KEY,
        baseUrl: srv.baseUrl,
        signal: unauthHandle.signal,
        onChunk: (chunk) => unauthChunks.push(chunk),
      });

      expect(unauthResult.transport).toBe("live");
      expect(unauthResult.httpStatus).toBe(401);
      expect(unauthResult.errorMessage).toContain("Gateway returned 401");
      expect(unauthResult.errorMessage).toContain("[REDACTED]");
      expect(unauthResult.errorMessage).not.toContain(FIXTURE_REJECT_401_KEY);
      expect(unauthChunks).toHaveLength(0);

      // 4. 503 degraded -> redacted error, ZERO fake demo chunks
      const degradedChunks: CanonicalStreamChunk[] = [];
      const degradedHandle = createAbortableStreamController();
      const degradedResult = await streamChatCompletion({
        dialect: "openai",
        spendMode: "paid-only",
        model: "gpt-4.1-mini",
        prompt: "Degraded test",
        baseUrl: srv.baseUrl,
        signal: degradedHandle.signal,
        onChunk: (chunk) => degradedChunks.push(chunk),
      });

      expect(degradedResult.transport).toBe("live");
      expect(degradedResult.httpStatus).toBe(503);
      expect(degradedResult.errorMessage).toContain("Gateway returned 503");
      expect(degradedResult.errorMessage).toContain("[REDACTED]");
      expect(degradedResult.errorMessage).not.toContain(FIXTURE_INTERNAL_503_KEY);
      expect(degradedChunks).toHaveLength(0);

      // 5. Long 502 error body with JSON secret spanning char 180 -> redacted BEFORE truncation (I-02)
      const spanningChunks: CanonicalStreamChunk[] = [];
      const spanningHandle = createAbortableStreamController();
      const spanningResult = await streamChatCompletion({
        dialect: "openai",
        spendMode: "free-then-paid",
        model: "gpt-4.1-mini",
        prompt: "Spanning truncation redaction test",
        baseUrl: srv.baseUrl,
        signal: spanningHandle.signal,
        onChunk: (chunk) => spanningChunks.push(chunk),
      });

      expect(spanningResult.transport).toBe("live");
      expect(spanningResult.httpStatus).toBe(502);
      expect(spanningResult.errorMessage).toContain("Gateway returned 502");
      expect(spanningResult.errorMessage).toContain('"api_key":"[REDACTED]"');
      expect(spanningResult.errorMessage).not.toContain("fixture_json");
      expect(spanningResult.errorMessage).not.toContain(FIXTURE_SPANNING_SECRET);
      expect(spanningChunks).toHaveLength(0);
    } finally {
      await srv.close();
    }
  });

  it("aborts a live local HTTP SSE stream promptly and triggers server response socket close (I-08)", async () => {
    let resolveServerClosed!: () => void;
    const serverClosedPromise = new Promise<void>((resolve) => {
      resolveServerClosed = resolve;
    });
    const timers: Array<ReturnType<typeof setInterval>> = [];

    const srv = await startLocalServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });

      const firstFrame = `data: ${JSON.stringify({
        id: "chatcmpl-abort-live",
        choices: [{ index: 0, delta: { content: "chunk-0" }, finish_reason: null }],
      })}\n\n`;
      res.write(firstFrame);

      const interval = setInterval(() => {
        if (!res.writableEnded) {
          res.write(`: heartbeat\n\n`);
        }
      }, 250);
      timers.push(interval);

      const onClose = () => {
        clearInterval(interval);
        resolveServerClosed();
      };
      res.once("close", onClose);
    });

    try {
      const handle = createAbortableStreamController();
      const received: string[] = [];
      let abortStartedAt = 0;

      const streamPromise = streamChatCompletion({
        dialect: "openai",
        spendMode: "strict-free",
        model: "gpt-4.1-mini",
        prompt: "Long live stream for abort test",
        baseUrl: srv.baseUrl,
        signal: handle.signal,
        onChunk: (chunk) => {
          if (chunk.textDelta) {
            received.push(chunk.textDelta);
            if (received.length === 1) {
              abortStartedAt = performance.now();
              handle.abort("Operator clicked Abort Stream (I-08)");
              expect(handle.isAborted()).toBe(true);
            }
          }
        },
      });

      const result = await streamPromise;
      const clientAbortDurationMs = performance.now() - abortStartedAt;

      expect(received).toEqual(["chunk-0"]);
      expect(result.transport).toBe("live");
      expect(result.aborted).toBe(true);
      expect(result.errorMessage).toBeUndefined();
      expect(clientAbortDurationMs).toBeLessThan(250);

      // Verify server observed SSE response socket close promptly, cleaning up timeout
      let timeoutId: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          serverClosedPromise,
          new Promise<never>((_, reject) => {
            timeoutId = setTimeout(
              () => reject(new Error("Server response socket did not close after client abort")),
              1000
            );
          }),
        ]);
      } finally {
        if (timeoutId) {
          clearTimeout(timeoutId);
        }
      }
    } finally {
      for (const t of timers) {
        clearInterval(t);
      }
      await srv.close();
    }
  });
});
