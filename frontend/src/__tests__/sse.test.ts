import { describe, expect, it } from "vitest";
import {
  StreamChunkDecoder,
  consumeByteStream,
  createAbortableStreamController,
  type CanonicalStreamChunk,
} from "@/lib/sse";

describe("I-06 / I-07 Streaming SSE & NDJSON 1-Byte UTF-8 Safety + I-08 Abort", () => {
  it("decodes OpenAI SSE split across arbitrary 1-byte boundaries without UTF-8 corruption", () => {
    const encoder = new TextEncoder();
    const wire = [
      `data: ${JSON.stringify({
        choices: [{ index: 0, delta: { reasoning_content: "Checking route..." }, finish_reason: null }],
      })}\n\n`,
      `data: ${JSON.stringify({
        choices: [{ index: 0, delta: { content: "Xin chào 中文 日本語 🌊🚀" }, finish_reason: null }],
      })}\n\n`,
      `data: [DONE]\n\n`,
    ].join("");

    const rawBytes = encoder.encode(wire);
    const decoder = new StreamChunkDecoder("openai");
    const emitted: CanonicalStreamChunk[] = [];

    for (let i = 0; i < rawBytes.byteLength; i += 1) {
      const singleByte = rawBytes.subarray(i, i + 1);
      emitted.push(...decoder.pushBytes(singleByte));
    }
    emitted.push(...decoder.flush());

    const thinking = emitted.map((c) => c.thinkingDelta ?? "").join("");
    const text = emitted.map((c) => c.textDelta ?? "").join("");
    const sawDone = emitted.some((c) => c.done);

    expect(thinking).toBe("Checking route...");
    expect(text).toBe("Xin chào 中文 日本語 🌊🚀");
    expect(text).not.toContain("\uFFFD");
    expect(sawDone).toBe(true);
  });

  it("handles 1-byte split CRLF (\\r\\n\\r\\n) SSE boundaries without premature frame splitting", () => {
    const encoder = new TextEncoder();
    const wire =
      `event: message\r\ndata: ${JSON.stringify({
        choices: [{ index: 0, delta: { content: "Part A" } }],
      })}\r\n\r\n` +
      `event: message\r\ndata: ${JSON.stringify({
        choices: [{ index: 0, delta: { content: "Part B" } }],
      })}\r\n\r\n` +
      `data: [DONE]\r\n\r\n`;

    const bytes = encoder.encode(wire);
    const decoder = new StreamChunkDecoder("openai");
    const emitted: CanonicalStreamChunk[] = [];

    for (let i = 0; i < bytes.byteLength; i += 1) {
      emitted.push(...decoder.pushBytes(bytes.subarray(i, i + 1)));
    }
    emitted.push(...decoder.flush());

    expect(emitted.map((c) => c.textDelta ?? "").join("")).toBe("Part APart B");
    expect(emitted.filter((c) => c.textDelta).length).toBe(2);
    expect(emitted.at(-1)?.done).toBe(true);
  });

  it("preserves exact Anthropic tool_use ID (toolu_mesh_01) across content_block_start and input_json_delta", () => {
    const encoder = new TextEncoder();
    const wire = [
      `event: content_block_delta\ndata: ${JSON.stringify({
        type: "content_block_delta",
        index: 0,
        delta: { type: "thinking_delta", thinking: "Step 1" },
      })}\n\n`,
      `event: content_block_start\ndata: ${JSON.stringify({
        type: "content_block_start",
        index: 1,
        content_block: { type: "tool_use", id: "toolu_mesh_01", name: "route_select" },
      })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '{"tier":' },
      })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({
        type: "content_block_delta",
        index: 1,
        delta: { type: "input_json_delta", partial_json: '"tier1-free"}' },
      })}\n\n`,
      `event: content_block_delta\ndata: ${JSON.stringify({
        type: "content_block_delta",
        index: 2,
        delta: { type: "text_delta", text: "Sunny in HCMC" },
      })}\n\n`,
      `event: message_stop\ndata: ${JSON.stringify({ type: "message_stop" })}\n\n`,
    ].join("");

    const decoder = new StreamChunkDecoder("anthropic");
    const events = [...decoder.pushBytes(encoder.encode(wire)), ...decoder.flush()];
    const toolEvents = events.filter((e) => e.toolCall !== undefined);

    expect(toolEvents).toHaveLength(3);
    expect(toolEvents.every((e) => e.toolCall?.id === "toolu_mesh_01")).toBe(true);
    expect(toolEvents.map((e) => e.toolCall?.argumentsDelta ?? "").join("")).toBe(
      '{"tier":"tier1-free"}'
    );
    expect(events.some((e) => e.thinkingDelta === "Step 1")).toBe(true);
    expect(events.some((e) => e.textDelta === "Sunny in HCMC")).toBe(true);
    expect(events.at(-1)?.done).toBe(true);
  });

  it("merges multi-chunk and multi-index OpenAI tool_calls under their original call_* IDs", () => {
    const encoder = new TextEncoder();
    const wire = [
      `data: ${JSON.stringify({
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                { index: 0, id: "call_alpha", function: { name: "get_price", arguments: '{"sym":' } },
                { index: 1, id: "call_beta", function: { name: "get_news", arguments: '{"q":' } },
              ],
            },
          },
        ],
      })}\n\n`,
      `data: ${JSON.stringify({
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                { index: 0, function: { arguments: '"NVDA"}' } },
                { index: 1, function: { arguments: '"GPU"}' } },
              ],
            },
          },
        ],
      })}\n\n`,
      `data: [DONE]\n\n`,
    ].join("");

    const decoder = new StreamChunkDecoder("openai");
    const events = [...decoder.pushBytes(encoder.encode(wire)), ...decoder.flush()];

    const merged = new Map<string, { name: string; args: string }>();
    for (const ev of events) {
      if (!ev.toolCall) continue;
      const existing = merged.get(ev.toolCall.id) ?? { name: "", args: "" };
      merged.set(ev.toolCall.id, {
        name: ev.toolCall.name || existing.name,
        args: existing.args + ev.toolCall.argumentsDelta,
      });
    }

    expect(Array.from(merged.keys())).toEqual(["call_alpha", "call_beta"]);
    expect(merged.get("call_alpha")).toEqual({ name: "get_price", args: '{"sym":"NVDA"}' });
    expect(merged.get("call_beta")).toEqual({ name: "get_news", args: '{"q":"GPU"}' });
  });

  it("decodes Gemini SSE and Ollama NDJSON streams across split chunks", () => {
    const encoder = new TextEncoder();

    const geminiWire = `data: ${JSON.stringify({
      candidates: [
        {
          content: { parts: [{ thought: true, text: "Plan" }, { text: "Result" }] },
          finishReason: "STOP",
        },
      ],
    })}\n\n`;
    const geminiDecoder = new StreamChunkDecoder("gemini");
    const geminiEvents = geminiDecoder.pushBytes(encoder.encode(geminiWire));
    expect(geminiEvents[0]?.thinkingDelta).toBe("Plan");
    expect(geminiEvents[0]?.textDelta).toBe("Result");
    expect(geminiEvents[0]?.done).toBe(true);

    const ollamaWire = `${JSON.stringify({
      message: { role: "assistant", thinking: "GPU warm", content: "Hello " },
      done: false,
    })}\r\n${JSON.stringify({
      message: { role: "assistant", content: "世界" },
      done: true,
    })}\r\n`;
    const ollamaBytes = encoder.encode(ollamaWire);
    const ollamaDecoder = new StreamChunkDecoder("ollama");
    const ollamaEvents: CanonicalStreamChunk[] = [];
    for (let i = 0; i < ollamaBytes.byteLength; i += 1) {
      ollamaEvents.push(...ollamaDecoder.pushBytes(ollamaBytes.subarray(i, i + 1)));
    }
    ollamaEvents.push(...ollamaDecoder.flush());

    expect(ollamaEvents.map((e) => e.textDelta ?? "").join("")).toBe("Hello 世界");
    expect(ollamaEvents.some((e) => e.thinkingDelta === "GPU warm")).toBe(true);
    expect(ollamaEvents.at(-1)?.done).toBe(true);
  });

  it("cancels an in-flight ReadableStream immediately (< 50ms) via AbortController (I-08)", async () => {
    const encoder = new TextEncoder();
    let underlyingCancelled = false;
    let pullCount = 0;

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pullCount += 1;
        if (pullCount === 1) {
          controller.enqueue(
            encoder.encode(
              `data: ${JSON.stringify({ choices: [{ delta: { content: "First" } }] })}\n\n`
            )
          );
          return;
        }
        return new Promise<void>(() => {});
      },
      cancel() {
        underlyingCancelled = true;
      },
    });

    const abortHandle = createAbortableStreamController();
    const received: CanonicalStreamChunk[] = [];

    const startedAt = Date.now();
    const consumePromise = consumeByteStream(
      stream,
      "openai",
      (chunk) => {
        received.push(chunk);
        abortHandle.abort("Stop immediately");
      },
      abortHandle.signal
    );

    const outcome = await consumePromise;
    const elapsedMs = Date.now() - startedAt;

    expect(outcome.aborted).toBe(true);
    expect(abortHandle.isAborted()).toBe(true);
    expect(underlyingCancelled).toBe(true);
    expect(received).toHaveLength(1);
    expect(elapsedMs).toBeLessThan(50);
  });
});
