"""Offline compatibility checks for the official OpenAI and Anthropic SDKs.

The Rust ``sdk_wire`` example translates handwritten upstream SSE through the
gateway pipeline. A mock transport returns the translated bytes to the real
SDK clients, so no live network or API credentials are used.
"""

from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

import httpx2
from anthropic import Anthropic
from openai import OpenAI

ROOT = Path(__file__).resolve().parents[2]
ADAPTER = Path(
    os.environ.get("KAIREM_SDK_WIRE", ROOT / "rust/target/debug/examples/sdk_wire")
)
if os.name == "nt":
    ADAPTER = ADAPTER.with_name(ADAPTER.name + ".exe")

ANTHROPIC_UPSTREAM = (
    "event: message_start\n"
    'data: {"type":"message_start","message":{"id":"msg_sdk_1","type":"message",'
    '"role":"assistant","model":"claude-sdk","content":[],'
    '"usage":{"input_tokens":9,"output_tokens":0,"cache_read_input_tokens":4}}}\n\n'
    "event: content_block_start\n"
    'data: {"type":"content_block_start","index":0,'
    '"content_block":{"type":"text","text":""}}\n\n'
    "event: content_block_delta\n"
    'data: {"type":"content_block_delta","index":0,'
    '"delta":{"type":"text_delta","text":"Hello "}}\n\n'
    "event: content_block_delta\n"
    'data: {"type":"content_block_delta","index":0,'
    '"delta":{"type":"text_delta","text":"SDK 🌊"}}\n\n'
    "event: content_block_stop\n"
    'data: {"type":"content_block_stop","index":0}\n\n'
    "event: message_delta\n"
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},'
    '"usage":{"output_tokens":2}}\n\n'
    "event: message_stop\n"
    'data: {"type":"message_stop"}\n\n'
)

OPENAI_UPSTREAM = (
    'data: {"id":"chatcmpl-sdk","object":"chat.completion.chunk","created":1,'
    '"model":"gpt-sdk","choices":[{"index":0,"delta":{"role":"assistant"},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-sdk","object":"chat.completion.chunk","created":1,'
    '"model":"gpt-sdk","choices":[{"index":0,"delta":{"content":"Hello "},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-sdk","object":"chat.completion.chunk","created":1,'
    '"model":"gpt-sdk","choices":[{"index":0,"delta":{"content":"Anthropic 🌊"},'
    '"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-sdk","object":"chat.completion.chunk","created":1,'
    '"model":"gpt-sdk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
    'data: {"id":"chatcmpl-sdk","object":"chat.completion.chunk","created":1,'
    '"model":"gpt-sdk","choices":[],"usage":{"prompt_tokens":9,'
    '"completion_tokens":2,"total_tokens":11}}\n\n'
    "data: [DONE]\n\n"
)


def translate(target: str, upstream: str) -> bytes:
    result = subprocess.run(
        [str(ADAPTER), target],
        input=upstream.encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"sdk_wire {target} exited {result.returncode}: "
            f"{result.stderr.decode('utf-8', 'replace')}"
        )
    return result.stdout


def make_client(client_type, wire: bytes):
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method != "POST" or not request.url.path.endswith(
            ("/chat/completions", "/messages")
        ):
            raise AssertionError(f"unexpected SDK request: {request.method} {request.url}")
        return httpx2.Response(
            200,
            headers={"content-type": "text/event-stream; charset=utf-8"},
            content=wire,
        )

    transport = httpx2.MockTransport(handler)
    return client_type(
        api_key="offline-test-key",
        base_url="http://gateway.invalid/v1"
        if client_type is OpenAI
        else "http://gateway.invalid",
        max_retries=0,
        http_client=httpx2.Client(transport=transport),
    )


class OfficialSdkCompatibilityTest(unittest.TestCase):
    def test_openai_sdk_consumes_translated_anthropic_stream(self) -> None:
        self.assertTrue(ADAPTER.is_file(), f"build sdk_wire example first: {ADAPTER}")
        wire = translate("openai", ANTHROPIC_UPSTREAM)
        client = make_client(OpenAI, wire)
        stream = client.chat.completions.create(
            model="claude-sdk",
            messages=[{"role": "user", "content": "ping"}],
            stream=True,
            stream_options={"include_usage": True},
        )
        text = []
        finish_reasons = []
        usages = []
        for chunk in stream:
            if chunk.choices:
                choice = chunk.choices[0]
                if choice.delta.content:
                    text.append(choice.delta.content)
                if choice.finish_reason:
                    finish_reasons.append(choice.finish_reason)
            if chunk.usage is not None:
                cached = (
                    chunk.usage.prompt_tokens_details.cached_tokens
                    if chunk.usage.prompt_tokens_details is not None
                    else None
                )
                usages.append(
                    (
                        chunk.usage.prompt_tokens,
                        chunk.usage.completion_tokens,
                        chunk.usage.total_tokens,
                        cached,
                    )
                )
        self.assertEqual("".join(text), "Hello SDK 🌊")
        self.assertEqual(finish_reasons, ["stop"])
        self.assertEqual(usages, [(9, 2, 11, 4)])

    def test_anthropic_sdk_consumes_translated_openai_stream(self) -> None:
        self.assertTrue(ADAPTER.is_file(), f"build sdk_wire example first: {ADAPTER}")
        wire = translate("anthropic", OPENAI_UPSTREAM)
        client = make_client(Anthropic, wire)
        with client.messages.stream(
            model="gpt-sdk",
            max_tokens=32,
            messages=[{"role": "user", "content": "ping"}],
        ) as stream:
            event_types = []
            text = []
            for event in stream:
                event_types.append(event.type)
                if (
                    event.type == "content_block_delta"
                    and event.delta.type == "text_delta"
                ):
                    text.append(event.delta.text)
            final = stream.get_final_message()
        self.assertEqual("".join(text), "Hello Anthropic 🌊")
        self.assertEqual(final.content[0].text, "Hello Anthropic 🌊")
        self.assertEqual(final.stop_reason, "end_turn")
        self.assertEqual(
            (final.usage.input_tokens, final.usage.output_tokens),
            (9, 2),
        )
        self.assertIn("message_stop", event_types)
        self.assertEqual(event_types.count("message_stop"), 1)


if __name__ == "__main__":
    unittest.main()
