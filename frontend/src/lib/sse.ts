/**
 * I-06 Cross-Protocol Semantic Integrity, I-07 1-Byte SSE Chunk & UTF-8 Safety,
 * and I-08 Immediate Abort Propagation.
 */

import type { Dialect } from "./routing";

export interface StreamToolCall {
  id: string;
  name: string;
  argumentsDelta: string;
}

export interface StreamUsage {
  inputTokens?: number;
  outputTokens?: number;
}

export interface CanonicalStreamChunk {
  dialect: Dialect;
  eventType: string;
  textDelta?: string;
  thinkingDelta?: string;
  toolCall?: StreamToolCall;
  finishReason?: string;
  usage?: StreamUsage;
  done: boolean;
}

/**
 * Byte-safe streaming decoder supporting arbitrary 1-byte chunk splits (including split \r\n\r\n),
 * multi-byte UTF-8 sequences, SSE (OpenAI / Anthropic / Gemini), and Ollama NDJSON.
 */
export class StreamChunkDecoder {
  private readonly dialect: Dialect;
  private readonly utf8Decoder = new TextDecoder("utf-8", { fatal: false });
  private readonly toolIdByBlockIndex = new Map<number, string>();
  private readonly openAiToolIdByIndex = new Map<number, string>();
  private buffer = "";

  constructor(dialect: Dialect) {
    this.dialect = dialect;
  }

  /**
   * Feeds a raw byte chunk (even 1 byte at a time) and emits any complete canonical events.
   */
  pushBytes(bytes: Uint8Array): CanonicalStreamChunk[] {
    if (bytes.byteLength === 0) {
      return [];
    }
    const decoded = this.utf8Decoder.decode(bytes, { stream: true });
    return this.pushText(decoded);
  }

  /**
   * Feeds a decoded text fragment and emits any complete canonical events.
   */
  pushText(fragment: string): CanonicalStreamChunk[] {
    if (!fragment) {
      return [];
    }
    this.buffer += fragment;
    return this.dialect === "ollama" ? this.drainNdjson(false) : this.drainSse(false);
  }

  /**
   * Flushes trailing UTF-8 bytes and any final buffered frame at EOF.
   */
  flush(): CanonicalStreamChunk[] {
    const tail = this.utf8Decoder.decode();
    if (tail) {
      this.buffer += tail;
    }
    return this.dialect === "ollama" ? this.drainNdjson(true) : this.drainSse(true);
  }

  private drainNdjson(isEof: boolean): CanonicalStreamChunk[] {
    const events: CanonicalStreamChunk[] = [];
    let working = this.buffer;
    let trailingCr = "";

    if (!isEof && working.endsWith("\r")) {
      trailingCr = "\r";
      working = working.slice(0, -1);
    }

    const normalized = working.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const lines = normalized.split("\n");
    const remainder = isEof ? "" : (lines.pop() ?? "");
    this.buffer = remainder + trailingCr;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        continue;
      }
      const parsed = parseOllamaNdjsonLine(line);
      if (parsed) {
        events.push(parsed);
      }
    }
    return events;
  }

  private drainSse(isEof: boolean): CanonicalStreamChunk[] {
    const events: CanonicalStreamChunk[] = [];
    let working = this.buffer;
    let trailingCr = "";

    // Hold back a trailing \r when not at EOF so a split \r\n\r\n never prematurely becomes \n\n
    if (!isEof && working.endsWith("\r")) {
      trailingCr = "\r";
      working = working.slice(0, -1);
    }

    const normalized = working.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const frames = normalized.split("\n\n");
    const remainder = isEof ? "" : (frames.pop() ?? "");
    this.buffer = remainder + trailingCr;

    for (const rawFrame of frames) {
      const trimmed = rawFrame.trim();
      if (!trimmed) {
        continue;
      }
      const parsed = this.parseSseFrame(rawFrame);
      if (parsed.length > 0) {
        events.push(...parsed);
      }
    }
    return events;
  }

  private parseSseFrame(frame: string): CanonicalStreamChunk[] {
    let eventType = "message";
    const dataLines: string[] = [];

    for (const line of frame.split("\n")) {
      if (!line || line.startsWith(":")) {
        continue;
      }
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (value.startsWith(" ")) {
        value = value.slice(1);
      }
      if (field === "event") {
        eventType = value;
      } else if (field === "data") {
        dataLines.push(value);
      }
    }

    if (dataLines.length === 0) {
      return [];
    }

    const payload = dataLines.join("\n").trim();
    if (payload === "[DONE]") {
      return [
        {
          dialect: this.dialect,
          eventType: "done",
          done: true,
        },
      ];
    }

    let json: Record<string, unknown>;
    try {
      json = JSON.parse(payload) as Record<string, unknown>;
    } catch {
      return [];
    }

    if (this.dialect === "openai") {
      return this.parseOpenAiChunk(json, eventType);
    }
    if (this.dialect === "anthropic") {
      return [this.parseAnthropicChunk(json, eventType)];
    }
    return [parseGeminiChunk(json, eventType)];
  }

  private parseOpenAiChunk(
    json: Record<string, unknown>,
    eventType: string
  ): CanonicalStreamChunk[] {
    const choices = Array.isArray(json.choices) ? json.choices : [];
    const first = choices[0] as Record<string, unknown> | undefined;
    const delta = (first?.delta as Record<string, unknown> | undefined) ?? {};

    const textDelta = typeof delta.content === "string" ? delta.content : undefined;
    const thinkingDelta =
      typeof delta.reasoning_content === "string"
        ? delta.reasoning_content
        : typeof delta.thinking === "string"
          ? delta.thinking
          : undefined;

    const parsedToolCalls: StreamToolCall[] = [];
    if (Array.isArray(delta.tool_calls) && delta.tool_calls.length > 0) {
      for (let i = 0; i < delta.tool_calls.length; i += 1) {
        const tc = delta.tool_calls[i] as Record<string, unknown>;
        const fn = (tc.function as Record<string, unknown> | undefined) ?? {};
        const tcIndex = typeof tc.index === "number" ? tc.index : i;
        let resolvedId: string;
        if (typeof tc.id === "string" && tc.id.length > 0) {
          resolvedId = tc.id;
          this.openAiToolIdByIndex.set(tcIndex, resolvedId);
        } else {
          resolvedId = this.openAiToolIdByIndex.get(tcIndex) ?? `call_${tcIndex}`;
        }
        parsedToolCalls.push({
          id: resolvedId,
          name: typeof fn.name === "string" ? fn.name : "",
          argumentsDelta: typeof fn.arguments === "string" ? fn.arguments : "",
        });
      }
    }

    const finishReason =
      typeof first?.finish_reason === "string" ? first.finish_reason : undefined;

    const usageObj = json.usage as Record<string, unknown> | undefined;
    const usage: StreamUsage | undefined = usageObj
      ? {
          inputTokens:
            typeof usageObj.prompt_tokens === "number" ? usageObj.prompt_tokens : undefined,
          outputTokens:
            typeof usageObj.completion_tokens === "number"
              ? usageObj.completion_tokens
              : undefined,
        }
      : undefined;

    const primary: CanonicalStreamChunk = {
      dialect: "openai",
      eventType,
      textDelta,
      thinkingDelta,
      toolCall: parsedToolCalls[0],
      finishReason,
      usage,
      done: false,
    };

    if (parsedToolCalls.length <= 1) {
      return [primary];
    }

    const chunks: CanonicalStreamChunk[] = [primary];
    for (let i = 1; i < parsedToolCalls.length; i += 1) {
      chunks.push({
        dialect: "openai",
        eventType,
        toolCall: parsedToolCalls[i],
        done: false,
      });
    }
    return chunks;
  }

  private parseAnthropicChunk(
    json: Record<string, unknown>,
    eventType: string
  ): CanonicalStreamChunk {
    const resolvedType = typeof json.type === "string" ? json.type : eventType;
    const blockIndex = typeof json.index === "number" ? json.index : 0;

    if (resolvedType === "message_stop") {
      return {
        dialect: "anthropic",
        eventType: resolvedType,
        done: true,
      };
    }

    if (resolvedType === "content_block_start") {
      const block = json.content_block as Record<string, unknown> | undefined;
      if (block?.type === "tool_use") {
        const toolId =
          typeof block.id === "string" && block.id.length > 0
            ? block.id
            : `toolu_${blockIndex}`;
        this.toolIdByBlockIndex.set(blockIndex, toolId);
        return {
          dialect: "anthropic",
          eventType: resolvedType,
          toolCall: {
            id: toolId,
            name: typeof block.name === "string" ? block.name : "",
            argumentsDelta: "",
          },
          done: false,
        };
      }
    }

    if (resolvedType === "content_block_delta") {
      const delta = json.delta as Record<string, unknown> | undefined;
      const deltaType = typeof delta?.type === "string" ? delta.type : "";
      if (deltaType === "text_delta" && typeof delta?.text === "string") {
        return {
          dialect: "anthropic",
          eventType: resolvedType,
          textDelta: delta.text,
          done: false,
        };
      }
      if (deltaType === "thinking_delta" && typeof delta?.thinking === "string") {
        return {
          dialect: "anthropic",
          eventType: resolvedType,
          thinkingDelta: delta.thinking,
          done: false,
        };
      }
      if (deltaType === "input_json_delta" && typeof delta?.partial_json === "string") {
        const resolvedId = this.toolIdByBlockIndex.get(blockIndex) ?? `toolu_${blockIndex}`;
        return {
          dialect: "anthropic",
          eventType: resolvedType,
          toolCall: {
            id: resolvedId,
            name: "",
            argumentsDelta: delta.partial_json,
          },
          done: false,
        };
      }
    }

    if (resolvedType === "message_delta") {
      const delta = json.delta as Record<string, unknown> | undefined;
      const usageObj = json.usage as Record<string, unknown> | undefined;
      return {
        dialect: "anthropic",
        eventType: resolvedType,
        finishReason: typeof delta?.stop_reason === "string" ? delta.stop_reason : undefined,
        usage: usageObj
          ? {
              outputTokens:
                typeof usageObj.output_tokens === "number" ? usageObj.output_tokens : undefined,
            }
          : undefined,
        done: false,
      };
    }

    return {
      dialect: "anthropic",
      eventType: resolvedType,
      done: false,
    };
  }
}

function parseGeminiChunk(
  json: Record<string, unknown>,
  eventType: string
): CanonicalStreamChunk {
  const candidates = Array.isArray(json.candidates) ? json.candidates : [];
  const first = candidates[0] as Record<string, unknown> | undefined;
  const content = first?.content as Record<string, unknown> | undefined;
  const parts = Array.isArray(content?.parts) ? content.parts : [];

  let textDelta: string | undefined;
  let thinkingDelta: string | undefined;
  let toolCall: StreamToolCall | undefined;

  for (const part of parts as Array<Record<string, unknown>>) {
    if (part.thought === true && typeof part.text === "string") {
      thinkingDelta = (thinkingDelta ?? "") + part.text;
    } else if (typeof part.text === "string") {
      textDelta = (textDelta ?? "") + part.text;
    } else if (part.functionCall && typeof part.functionCall === "object") {
      const fc = part.functionCall as Record<string, unknown>;
      toolCall = {
        id: typeof fc.id === "string" ? fc.id : "gemini_call_0",
        name: typeof fc.name === "string" ? fc.name : "",
        argumentsDelta: fc.args ? JSON.stringify(fc.args) : "{}",
      };
    }
  }

  const finishReason =
    typeof first?.finishReason === "string" ? first.finishReason : undefined;

  return {
    dialect: "gemini",
    eventType,
    textDelta,
    thinkingDelta,
    toolCall,
    finishReason,
    done: finishReason !== undefined && finishReason !== "",
  };
}

function parseOllamaNdjsonLine(line: string): CanonicalStreamChunk | null {
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(line) as Record<string, unknown>;
  } catch {
    return null;
  }

  const message = (json.message as Record<string, unknown> | undefined) ?? {};
  const textDelta =
    typeof message.content === "string" && message.content.length > 0
      ? message.content
      : typeof json.response === "string" && json.response.length > 0
        ? json.response
        : undefined;
  const thinkingDelta =
    typeof message.thinking === "string" && message.thinking.length > 0
      ? message.thinking
      : undefined;

  let toolCall: StreamToolCall | undefined;
  if (Array.isArray(message.tool_calls) && message.tool_calls.length > 0) {
    const tc = message.tool_calls[0] as Record<string, unknown>;
    const fn = (tc.function as Record<string, unknown> | undefined) ?? {};
    toolCall = {
      id: typeof tc.id === "string" ? tc.id : "ollama_call_0",
      name: typeof fn.name === "string" ? fn.name : "",
      argumentsDelta: fn.arguments ? JSON.stringify(fn.arguments) : "{}",
    };
  }

  const done = json.done === true;
  const finishReason =
    typeof json.done_reason === "string" ? json.done_reason : done ? "stop" : undefined;

  return {
    dialect: "ollama",
    eventType: done ? "done" : "ndjson",
    textDelta,
    thinkingDelta,
    toolCall,
    finishReason,
    done,
  };
}

export interface AbortableStreamHandle {
  readonly signal: AbortSignal;
  abort: (reason?: string) => void;
  isAborted: () => boolean;
  abortedAtMs: () => number | null;
}

/**
 * Creates an I-08 abort handle backed by AbortController for immediate stream cancellation.
 */
export function createAbortableStreamController(): AbortableStreamHandle {
  const controller = new AbortController();
  let abortedTimestamp: number | null = null;

  return {
    signal: controller.signal,
    abort(reason = "Client aborted stream (I-08)") {
      if (!controller.signal.aborted) {
        abortedTimestamp = Date.now();
        controller.abort(new DOMException(reason, "AbortError"));
      }
    },
    isAborted() {
      return controller.signal.aborted;
    },
    abortedAtMs() {
      return abortedTimestamp;
    },
  };
}

/**
 * Consumes a ReadableStream<Uint8Array> with I-07 byte-safe decoding and immediate
 * I-08 AbortSignal propagation that cancels the underlying stream reader.
 */
export async function consumeByteStream(
  stream: ReadableStream<Uint8Array>,
  dialect: Dialect,
  onChunk: (chunk: CanonicalStreamChunk) => void,
  signal?: AbortSignal
): Promise<{ aborted: boolean; eventsEmitted: number }> {
  const decoder = new StreamChunkDecoder(dialect);
  const reader = stream.getReader();
  let eventsEmitted = 0;

  const onAbort = () => {
    void reader.cancel("Client aborted stream (I-08)").catch(() => {
      // Reader already released or closed
    });
  };

  if (signal?.aborted) {
    onAbort();
    reader.releaseLock();
    return { aborted: true, eventsEmitted: 0 };
  }

  signal?.addEventListener("abort", onAbort, { once: true });

  try {
    while (true) {
      if (signal?.aborted) {
        return { aborted: true, eventsEmitted };
      }
      const { value, done } = await reader.read();
      if (signal?.aborted) {
        return { aborted: true, eventsEmitted };
      }
      if (done) {
        break;
      }
      if (value) {
        const events = decoder.pushBytes(value);
        for (const event of events) {
          eventsEmitted += 1;
          onChunk(event);
        }
      }
    }

    const remaining = decoder.flush();
    for (const event of remaining) {
      eventsEmitted += 1;
      onChunk(event);
    }

    return { aborted: Boolean(signal?.aborted), eventsEmitted };
  } finally {
    signal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
}
