#!/usr/bin/env python3
"""B5 Concurrent HTTP/1.1 SSE Proxy Benchmark (ADR-012, I-19).

Benchmarks the Rust `kairem-gateway` concurrent HTTP SSE proxy (`oracle_harness serve-b5`)
against the Tier-2 High-Performance Python Oracle (`FastAPI + uvloop + pydantic_core + pooled httpx`)
across concurrency levels (default `c = 1, 8, 32`) against a fast, offline loopback mock
Anthropic SSE upstream server (zero external network calls, I-12; zero skips, I-13).

Enforces all 4 I-19 hard floors across every concurrency level:
1. 100% exact byte-for-byte SSE payload parity across all responses.
2. Sustained RPS: Rust >= 2.0x Python (`--min-speedup`).
3. End-to-end gateway p99 latency: Rust <= 1/3 Python (`--min-p99-ratio`).
4. Peak server RSS (`VmHWM` on Linux): Rust <= 1/3 Python (`--min-rss-ratio`).
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.oracle.ir_oracle import compact_json  # noqa: E402
from ml.oracle.stream_oracle import StreamTranslator  # noqa: E402

DEFAULT_RUST_BIN = "rust/target/release/examples/oracle_harness"
DEFAULT_CONCURRENCIES = "1,8,32"
DEFAULT_REQUESTS = 120


def _sse(event: str, payload: dict[str, Any]) -> bytes:
    return f"event: {event}\ndata: {compact_json(payload)}\n\n".encode("utf-8")


def build_b5_openai_request() -> bytes:
    req = {
        "model": "claude-sonnet-4",
        "messages": [
            {"role": "system", "content": "Be concise and deterministic."},
            {"role": "user", "content": "Summarize weather: Xin chào 中文 日本語 🌊🚀"},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "lookup_weather",
                    "description": "Fetch weather by city",
                    "parameters": {
                        "type": "object",
                        "properties": {"city": {"type": "string"}},
                        "required": ["city"],
                    },
                },
            }
        ],
        "max_tokens": 256,
        "temperature": 0.25,
        "stream": True,
    }
    return compact_json(req).encode("utf-8")


def build_b5_anthropic_sse_chunks() -> tuple[bytes, ...]:
    """Build realistic multi-block Anthropic SSE chunks (thinking + UTF-8 text + split tool JSON)."""
    return (
        _sse(
            "message_start",
            {
                "type": "message_start",
                "message": {
                    "id": "msg_b5_01",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4",
                    "content": [],
                    "usage": {"input_tokens": 24, "output_tokens": 0},
                },
            },
        ),
        _sse(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "thinking", "thinking": ""},
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "thinking_delta", "thinking": "Checking weather tool 🌊"},
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "signature_delta", "signature": "sig_b5"},
            },
        )
        + _sse("content_block_stop", {"type": "content_block_stop", "index": 0}),
        _sse(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {"type": "text", "text": ""},
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "text_delta", "text": "Xin chào "},
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "text_delta", "text": "中文 日本語 🚀"},
            },
        )
        + _sse("content_block_stop", {"type": "content_block_stop", "index": 1}),
        _sse(
            "content_block_start",
            {
                "type": "content_block_start",
                "index": 2,
                "content_block": {
                    "type": "tool_use",
                    "id": "tu_b5_1",
                    "name": "lookup_weather",
                    "input": {},
                },
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 2,
                "delta": {"type": "input_json_delta", "partial_json": '{"city":'},
            },
        )
        + _sse(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 2,
                "delta": {"type": "input_json_delta", "partial_json": '"Hanoi"}'},
            },
        )
        + _sse("content_block_stop", {"type": "content_block_stop", "index": 2}),
        _sse(
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use"},
                "usage": {"output_tokens": 19},
            },
        )
        + _sse("message_stop", {"type": "message_stop"}),
    )


def build_expected_openai_sse() -> bytes:
    """Compute authoritative OpenAI SSE wire bytes using the Tier-1 Reference Oracle."""
    translator = StreamTranslator("anthropic", "openai")
    out = bytearray()
    for chunk in build_b5_anthropic_sse_chunks():
        out.extend(translator.feed(chunk))
    out.extend(translator.finish())
    return bytes(out)


def _encode_chunked_wire(chunks: tuple[bytes, ...]) -> bytes:
    out = bytearray()
    for part in chunks:
        if part:
            out.extend(f"{len(part):x}\r\n".encode("ascii"))
            out.extend(part)
            out.extend(b"\r\n")
    out.extend(b"0\r\n\r\n")
    return bytes(out)


# ---------------------------------------------------------------------------
# Fast Offline Loopback Mock Anthropic SSE Upstream Server (HTTP/1.1 Keep-Alive)
# ---------------------------------------------------------------------------

_MOCK_SSE_BODY_CHUNKED = _encode_chunked_wire(build_b5_anthropic_sse_chunks())
_MOCK_SSE_RESPONSE_WIRE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/event-stream; charset=utf-8\r\n"
    b"Cache-Control: no-cache\r\n"
    b"Transfer-Encoding: chunked\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    + _MOCK_SSE_BODY_CHUNKED
)
_MOCK_HEALTHZ_WIRE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: 15\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    b'{"status":"ok"}'
)
_MOCK_400_WIRE = (
    b"HTTP/1.1 400 Bad Request\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: 24\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    b'{"error":"bad_upstream"}'
)
_MOCK_404_WIRE = (
    b"HTTP/1.1 404 Not Found\r\n"
    b"Content-Type: application/json\r\n"
    b"Content-Length: 21\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
    b'{"error":"not_found"}'
)


class _MockAnthropicProtocol(asyncio.Protocol):
    """Zero-sleep HTTP/1.1 keep-alive mock Anthropic SSE upstream server."""

    __slots__ = ("transport", "buf", "validated_first")

    def __init__(self) -> None:
        self.transport: asyncio.Transport | None = None
        self.buf = bytearray()
        self.validated_first = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    def data_received(self, data: bytes) -> None:
        if self.transport is None:
            return
        self.buf.extend(data)
        while True:
            hdr_end = self.buf.find(b"\r\n\r\n")
            if hdr_end == -1:
                return
            header_bytes = bytes(self.buf[:hdr_end])
            lines = header_bytes.split(b"\r\n")
            req_parts = lines[0].split(b" ")
            if len(req_parts) < 2:
                self.transport.close()
                return
            method, target = req_parts[0], req_parts[1]
            content_length = 0
            for ln in lines[1:]:
                colon = ln.find(b":")
                if colon > 0 and ln[:colon].strip().lower() == b"content-length":
                    try:
                        content_length = int(ln[colon + 1 :].strip())
                    except ValueError:
                        self.transport.close()
                        return
            body_start = hdr_end + 4
            total_needed = body_start + content_length
            if len(self.buf) < total_needed:
                return
            body = bytes(self.buf[body_start:total_needed])
            del self.buf[:total_needed]

            if method == b"GET" and target == b"/healthz":
                self.transport.write(_MOCK_HEALTHZ_WIRE)
            elif method == b"POST" and target == b"/v1/messages":
                if not self.validated_first:
                    try:
                        parsed = json.loads(body)
                        valid = (
                            isinstance(parsed, dict)
                            and isinstance(parsed.get("model"), str)
                            and isinstance(parsed.get("messages"), list)
                            and isinstance(parsed.get("max_tokens"), int)
                        )
                    except ValueError:
                        valid = False
                    if not valid:
                        self.transport.write(_MOCK_400_WIRE)
                        continue
                    self.validated_first = True
                self.transport.write(_MOCK_SSE_RESPONSE_WIRE)
            else:
                self.transport.write(_MOCK_404_WIRE)


def _new_event_loop() -> asyncio.AbstractEventLoop:
    try:
        import uvloop  # type: ignore[import-not-found]

        return uvloop.new_event_loop()
    except ImportError:
        return asyncio.new_event_loop()


async def _serve_mock_upstream_async(port: int) -> None:
    loop = asyncio.get_running_loop()
    server = await loop.create_server(_MockAnthropicProtocol, "127.0.0.1", port)
    bound_port = server.sockets[0].getsockname()[1]
    print(json.dumps({"status": "ready", "port": bound_port}), flush=True)
    async with server:
        await server.serve_forever()


def run_mock_upstream(port: int) -> int:
    loop = _new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(_serve_mock_upstream_async(port))
    except KeyboardInterrupt:
        pass
    finally:
        loop.close()
    return 0


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1 Keep-Alive Async Load Client (Zero Framework Overhead)
# ---------------------------------------------------------------------------


async def _read_http_response(
    reader: asyncio.StreamReader,
) -> tuple[int, bytes]:
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head[:-4].split(b"\r\n")
    status_parts = lines[0].split(b" ")
    if len(status_parts) < 2:
        raise RuntimeError(f"malformed HTTP status line: {lines[0]!r}")
    status = int(status_parts[1])
    content_length: int | None = None
    is_chunked = False
    for ln in lines[1:]:
        colon = ln.find(b":")
        if colon <= 0:
            continue
        k = ln[:colon].strip().lower()
        v = ln[colon + 1 :].strip().lower()
        if k == b"content-length":
            content_length = int(v)
        elif k == b"transfer-encoding" and b"chunked" in v:
            is_chunked = True

    if is_chunked:
        body = bytearray()
        while True:
            size_line = await reader.readuntil(b"\r\n")
            size_str = size_line[:-2].split(b";", 1)[0].strip()
            size = int(size_str, 16)
            if size == 0:
                while True:
                    trailer = await reader.readuntil(b"\r\n")
                    if trailer == b"\r\n":
                        break
                break
            body.extend(await reader.readexactly(size))
            crlf = await reader.readexactly(2)
            if crlf != b"\r\n":
                raise RuntimeError("missing CRLF after HTTP chunk")
        return status, bytes(body)

    if content_length is not None:
        return status, await reader.readexactly(content_length)

    return status, await reader.read()


async def _open_keepalive_conn(
    host: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    return reader, writer


@dataclass(slots=True)
class LevelMetrics:
    impl: str
    concurrency: int
    requests: int
    rps: float
    p99_ns: int
    parity_ok: bool
    parity_mismatches: int


async def _run_concurrency_level_async(
    impl: str,
    port: int,
    req_wire: bytes,
    expected_sse: bytes,
    concurrency: int,
    total_requests: int,
) -> LevelMetrics:
    warmup_count = max(concurrency, 8)

    async def warmup_worker(count: int) -> None:
        reader, writer = await _open_keepalive_conn("127.0.0.1", port)
        try:
            for _ in range(count):
                writer.write(req_wire)
                await writer.drain()
                status, body = await _read_http_response(reader)
                if status != 200 or body != expected_sse:
                    raise RuntimeError(
                        f"{impl} warmup parity/status mismatch (status={status}, len={len(body)} vs {len(expected_sse)})"
                    )
        finally:
            writer.close()
            await writer.wait_closed()

    base_w, rem_w = divmod(warmup_count, concurrency)
    await asyncio.gather(
        *(
            warmup_worker(base_w + (1 if idx < rem_w else 0))
            for idx in range(concurrency)
            if base_w + (1 if idx < rem_w else 0) > 0
        )
    )

    latencies: list[int] = []
    mismatches = 0
    base_n, rem_n = divmod(total_requests, concurrency)
    counts = [base_n + (1 if idx < rem_n else 0) for idx in range(concurrency)]

    conns = [
        await _open_keepalive_conn("127.0.0.1", port) for c_n in counts if c_n > 0
    ]
    active_counts = [c_n for c_n in counts if c_n > 0]

    async def bench_worker(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter, count: int
    ) -> tuple[list[int], int]:
        local_lats: list[int] = []
        local_bad = 0
        for _ in range(count):
            t0 = time.perf_counter_ns()
            writer.write(req_wire)
            await writer.drain()
            status, body = await _read_http_response(reader)
            local_lats.append(time.perf_counter_ns() - t0)
            if status != 200 or body != expected_sse:
                local_bad += 1
        return local_lats, local_bad

    try:
        wall_start = time.perf_counter_ns()
        worker_results = await asyncio.gather(
            *(
                bench_worker(r, w, cnt)
                for (r, w), cnt in zip(conns, active_counts, strict=True)
            )
        )
        wall_ns = max(time.perf_counter_ns() - wall_start, 1)
    finally:
        for _, writer in conns:
            writer.close()
        for _, writer in conns:
            try:
                await writer.wait_closed()
            except OSError:
                pass

    for lats, bad in worker_results:
        latencies.extend(lats)
        mismatches += bad

    latencies.sort()
    p99 = latencies[min(len(latencies) - 1, max(0, (len(latencies) * 99 - 1) // 100))]
    rps = round(total_requests * 1_000_000_000 / wall_ns, 2)
    return LevelMetrics(
        impl=impl,
        concurrency=concurrency,
        requests=total_requests,
        rps=rps,
        p99_ns=p99,
        parity_ok=(mismatches == 0),
        parity_mismatches=mismatches,
    )


# ---------------------------------------------------------------------------
# Process Management, Readiness Polling, and Peak RSS (`VmHWM`)
# ---------------------------------------------------------------------------


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def read_pid_vmhwm_kib(pid: int) -> int:
    """Read Linux Peak RSS (`VmHWM`) in KiB from `/proc/<pid>/status`, or 0 off-Linux."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmHWM:") and len(parts := line.split()) >= 2:
                return int(parts[1])
    except (OSError, ValueError):
        return 0
    return 0


def wait_for_healthz(
    port: int, proc: subprocess.Popen[bytes], label: str, timeout_s: float = 15.0
) -> None:
    """Poll `GET /healthz` until `200 OK` without blind fixed sleeps."""
    deadline = time.monotonic() + timeout_s
    req = (
        f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"{label} exited early (rc={rc}): {err.strip()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as sock:
                sock.sendall(req)
                resp = sock.recv(512)
                if b"200 OK" in resp:
                    return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"{label} did not become healthy on 127.0.0.1:{port} within {timeout_s}s")


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


# ---------------------------------------------------------------------------
# Metrics Floor Enforcement & CLI
# ---------------------------------------------------------------------------


def _pos_num(v: object) -> bool:
    return (
        isinstance(v, (int, float))
        and not isinstance(v, bool)
        and math.isfinite(float(v))
        and float(v) > 0.0
    )


def _non_neg_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def parse_concurrencies(raw: str) -> list[int]:
    items = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not items:
        raise ValueError("concurrencies must be a non-empty comma-separated list of integers >= 1")
    out: list[int] = []
    for tok in items:
        if not tok.isdigit():
            raise ValueError(f"invalid concurrency '{tok}'")
        val = int(tok)
        if val <= 0:
            raise ValueError(f"concurrency must be >= 1 (got {val})")
        out.append(val)
    return out


def compare_b5_level(
    concurrency: int,
    py_m: dict[str, object],
    rs_m: dict[str, object],
    py_rss_kib: int,
    rs_rss_kib: int,
    *,
    min_speedup: float = 2.0,
    min_p99_ratio: float = 3.0,
    min_rss_ratio: float = 3.0,
    require_rss: bool = False,
) -> list[str]:
    """Enforce all 4 I-19 hard floors for a B5 concurrency level."""
    tag = f"B5(c={concurrency})"
    if not (_pos_num(min_speedup) and _pos_num(min_p99_ratio) and _pos_num(min_rss_ratio)):
        return [f"{tag}: invalid floor thresholds"]

    errs: list[str] = []
    if py_m.get("parity_ok") is not True:
        errs.append(f"{tag}: python SSE payload parity failed ({py_m.get('parity_mismatches')} mismatches)")
    if rs_m.get("parity_ok") is not True:
        errs.append(f"{tag}: rust SSE payload parity failed ({rs_m.get('parity_mismatches')} mismatches)")

    py_rps, rs_rps = py_m.get("rps"), rs_m.get("rps")
    if not _pos_num(py_rps) or not _pos_num(rs_rps):
        errs.append(f"{tag}: non-positive RPS (py={py_rps!r}, rs={rs_rps!r})")
    else:
        py_f, rs_f = float(py_rps), float(rs_rps)
        if rs_f < min_speedup * py_f:
            errs.append(
                f"{tag}: RPS speedup {rs_f / py_f:.3f}x below floor {min_speedup:.3f}x "
                f"(rust={rs_f:.2f}, python={py_f:.2f})"
            )

    py_p99, rs_p99 = py_m.get("p99_ns"), rs_m.get("p99_ns")
    if not _non_neg_int(py_p99) or not _non_neg_int(rs_p99):
        errs.append(f"{tag}: invalid p99 metrics (py={py_p99!r}, rs={rs_p99!r})")
    else:
        py_i, rs_i = int(py_p99), int(rs_p99)
        if rs_i == 0:
            if py_i <= 0:
                errs.append(f"{tag}: invalid zero p99 for both rust and python")
        elif py_i < min_p99_ratio * rs_i:
            errs.append(
                f"{tag}: p99 ratio {py_i / rs_i:.3f}x below floor {min_p99_ratio:.3f}x "
                f"(python={py_i}ns, rust={rs_i}ns)"
            )

    if not _non_neg_int(py_rss_kib) or not _non_neg_int(rs_rss_kib):
        errs.append(f"{tag}: invalid RSS metrics (py={py_rss_kib!r}, rs={rs_rss_kib!r})")
    elif py_rss_kib > 0 and rs_rss_kib > 0:
        if py_rss_kib < min_rss_ratio * rs_rss_kib:
            errs.append(
                f"{tag}: RSS ratio {py_rss_kib / rs_rss_kib:.3f}x below floor {min_rss_ratio:.3f}x "
                f"(python={py_rss_kib}KiB, rust={rs_rss_kib}KiB)"
            )
    elif require_rss:
        errs.append(
            f"{tag}: missing positive Linux Peak RSS (VmHWM) "
            f"(python={py_rss_kib}KiB, rust={rs_rss_kib}KiB)"
        )

    return errs


def resolve_rust_bin(raw_path: str) -> Path:
    base = Path(raw_path)
    cands = (
        [Path(f"{raw_path}.exe"), base]
        if (os.name == "nt" and base.suffix.lower() != ".exe")
        else [base]
    )
    if not base.is_absolute():
        cands.extend([_REPO_ROOT / c for c in list(cands)])
        cands.extend([_REPO_ROOT / "rust" / c for c in list(cands)])
    return next((c for c in cands if c.is_file()), cands[0])


def _benchmark_target(
    impl: str,
    cmd: list[str],
    env: dict[str, str],
    port: int,
    req_wire: bytes,
    expected_sse: bytes,
    concurrencies: list[int],
    requests_per_level: int,
) -> tuple[dict[int, LevelMetrics], int]:
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_for_healthz(port, proc, impl)
        loop = _new_event_loop()
        asyncio.set_event_loop(loop)
        results: dict[int, LevelMetrics] = {}
        try:
            for conc in concurrencies:
                results[conc] = loop.run_until_complete(
                    _run_concurrency_level_async(
                        impl, port, req_wire, expected_sse, conc, requests_per_level
                    )
                )
        finally:
            loop.close()
        rss_kib = read_pid_vmhwm_kib(proc.pid)
        return results, rss_kib
    finally:
        _terminate_proc(proc)


def _fmt_ratio(val: float | None) -> str:
    if val is None:
        return "n/a"
    if math.isinf(val):
        return "inf"
    return f"{val:.2f}x"


def run_b5_benchmark(
    rust_bin_raw: str,
    concurrencies: list[int],
    requests_per_level: int,
    min_speedup: float,
    min_p99_ratio: float,
    min_rss_ratio: float,
    json_out: Path | None = None,
) -> int:
    rust_bin = resolve_rust_bin(rust_bin_raw)
    if not rust_bin.is_file():
        print(f"ERROR: missing Rust oracle_harness binary: {rust_bin}", file=sys.stderr)
        return 1
    if requests_per_level <= 0:
        print("ERROR: --requests must be >= 1", file=sys.stderr)
        return 1

    req_body = build_b5_openai_request()
    expected_sse = build_expected_openai_sse()

    # Start offline loopback mock Anthropic SSE upstream server in its own process
    mock_proc = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--mock-upstream", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert mock_proc.stdout is not None
        ready_line = mock_proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not ready_line:
            err = mock_proc.stderr.read().decode("utf-8", errors="replace") if mock_proc.stderr else ""
            print(f"ERROR: mock upstream failed to start: {err}", file=sys.stderr)
            return 1
        upstream_port = int(json.loads(ready_line)["port"])
        wait_for_healthz(upstream_port, mock_proc, "mock-anthropic-upstream")
        upstream_url = f"http://127.0.0.1:{upstream_port}"

        py_port = _pick_free_port()
        rs_port = _pick_free_port()

        req_wire_py = (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{py_port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Connection: keep-alive\r\n"
            f"Content-Length: {len(req_body)}\r\n\r\n"
        ).encode("ascii") + req_body

        req_wire_rs = (
            f"POST /v1/chat/completions HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{rs_port}\r\n"
            f"Content-Type: application/json\r\n"
            f"Connection: keep-alive\r\n"
            f"Content-Length: {len(req_body)}\r\n\r\n"
        ).encode("ascii") + req_body

        base_env = os.environ.copy()
        py_env = {
            **base_env,
            "KAIREM_B5_UPSTREAM_URL": upstream_url,
            "PYTHONPATH": str(_REPO_ROOT),
        }

        py_cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "fastapi_oracle:app",
            "--app-dir",
            str(Path(__file__).resolve().parent),
            "--host",
            "127.0.0.1",
            "--port",
            str(py_port),
            "--loop",
            "uvloop",
            "--log-level",
            "warning",
            "--no-access-log",
        ]
        rs_cmd = [str(rust_bin), "serve-b5", str(rs_port), upstream_url]

        py_results, py_rss = _benchmark_target(
            "python-fastapi-uvloop-pydantic-core",
            py_cmd,
            py_env,
            py_port,
            req_wire_py,
            expected_sse,
            concurrencies,
            requests_per_level,
        )
        rs_results, rs_rss = _benchmark_target(
            "rust-serve-b5",
            rs_cmd,
            base_env,
            rs_port,
            req_wire_rs,
            expected_sse,
            concurrencies,
            requests_per_level,
        )
    finally:
        _terminate_proc(mock_proc)

    require_rss = sys.platform.startswith("linux")
    hdr = (
        f"{'Conc':<5} {'Impl':<8} {'RPS':>11} {'p99 (ms)':>10} {'Peak RSS (KiB)':>16} "
        f"{'Parity':>8} {'RPS Speedup':>12} {'p99 Ratio':>10} {'RSS Ratio':>10}"
    )
    print(f"{hdr}\n{'-' * len(hdr)}")

    all_errs: list[str] = []
    report_levels: list[dict[str, object]] = []
    rss_ratio: float | None = (py_rss / rs_rss) if (py_rss > 0 and rs_rss > 0) else None

    for conc in concurrencies:
        pm = py_results[conc]
        rm = rs_results[conc]
        py_dict: dict[str, object] = {
            "rps": pm.rps,
            "p99_ns": pm.p99_ns,
            "parity_ok": pm.parity_ok,
            "parity_mismatches": pm.parity_mismatches,
        }
        rs_dict: dict[str, object] = {
            "rps": rm.rps,
            "p99_ns": rm.p99_ns,
            "parity_ok": rm.parity_ok,
            "parity_mismatches": rm.parity_mismatches,
        }
        level_errs = compare_b5_level(
            conc,
            py_dict,
            rs_dict,
            py_rss,
            rs_rss,
            min_speedup=min_speedup,
            min_p99_ratio=min_p99_ratio,
            min_rss_ratio=min_rss_ratio,
            require_rss=require_rss,
        )
        all_errs.extend(level_errs)
        rps_spd = rm.rps / pm.rps if pm.rps > 0 else 0.0
        p99_r: float | None = (
            (math.inf if pm.p99_ns > 0 else 0.0) if rm.p99_ns == 0 else (pm.p99_ns / rm.p99_ns)
        )
        print(
            f"c={conc:<3} {'python':<8} {pm.rps:>11.2f} {pm.p99_ns / 1e6:>10.3f} {py_rss:>16d} "
            f"{'100%' if pm.parity_ok else 'FAIL':>8} {'1.00x':>12} {'1.00x':>10} "
            f"{_fmt_ratio(1.0 if rss_ratio else None):>10}"
        )
        print(
            f"c={conc:<3} {'rust':<8} {rm.rps:>11.2f} {rm.p99_ns / 1e6:>10.3f} {rs_rss:>16d} "
            f"{'100%' if rm.parity_ok else 'FAIL':>8} {_fmt_ratio(rps_spd):>12} "
            f"{_fmt_ratio(p99_r):>10} {_fmt_ratio(rss_ratio):>10}"
        )
        report_levels.append(
            {
                "concurrency": conc,
                "requests": requests_per_level,
                "python": {**py_dict, "peak_rss_kib": py_rss},
                "rust": {**rs_dict, "peak_rss_kib": rs_rss},
                "rps_speedup": round(rps_spd, 4),
                "p99_ratio": (
                    "inf"
                    if (p99_r is not None and math.isinf(p99_r))
                    else (round(p99_r, 4) if p99_r is not None else None)
                ),
                "rss_ratio": round(rss_ratio, 4) if rss_ratio is not None else None,
                "errors": level_errs,
            }
        )

    if json_out is not None:
        summary = {
            "benchmark": "B5",
            "platform": sys.platform,
            "concurrencies": concurrencies,
            "requests_per_level": requests_per_level,
            "thresholds": {
                "min_speedup": min_speedup,
                "min_p99_ratio": min_p99_ratio,
                "min_rss_ratio": min_rss_ratio,
                "require_rss": require_rss,
            },
            "passed": not all_errs,
            "levels": report_levels,
        }
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n", encoding="utf-8")

    if all_errs:
        print("\n".join(f"ERROR: {e}" for e in all_errs), file=sys.stderr)
        return 1

    print(
        f"OK: B5 concurrent HTTP SSE proxy verified across c={concurrencies} "
        f"(100% parity, RPS >= {min_speedup:.2f}x, p99 ratio >= {min_p99_ratio:.2f}x"
        + (f", RSS ratio >= {min_rss_ratio:.2f}x" if require_rss else ", RSS off-Linux")
        + ")."
    )
    return 0


# ---------------------------------------------------------------------------
# Self-Test Suite (I-15: Positive + Negative Floor & Mock Upstream Proofs)
# ---------------------------------------------------------------------------


def run_self_tests() -> int:
    py_ok: dict[str, object] = {
        "rps": 500.0,
        "p99_ns": 9_000_000,
        "parity_ok": True,
        "parity_mismatches": 0,
    }
    rs_exact: dict[str, object] = {
        "rps": 1000.0,
        "p99_ns": 3_000_000,
        "parity_ok": True,
        "parity_mismatches": 0,
    }

    # Verify expected SSE fixture contains thinking, UTF-8 text, tool_calls, usage, and [DONE]
    expected_sse = build_expected_openai_sse()
    fixture_ok = (
        b"reasoning_content" in expected_sse
        and "Xin chào ".encode("utf-8") in expected_sse
        and b"lookup_weather" in expected_sse
        and b'"prompt_tokens":24' in expected_sse
        and expected_sse.endswith(b"data: [DONE]\n\n")
    )

    # Verify live loopback mock upstream server (GET /healthz + POST /v1/messages)
    mock_ok = False
    mock_proc = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--mock-upstream", "0"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert mock_proc.stdout is not None
        ready = json.loads(mock_proc.stdout.readline().decode("utf-8"))
        mport = int(ready["port"])
        wait_for_healthz(mport, mock_proc, "self-test-mock")

        async def _probe() -> bool:
            reader, writer = await _open_keepalive_conn("127.0.0.1", mport)
            try:
                anth_req = compact_json(
                    {
                        "model": "claude-sonnet-4",
                        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
                        "max_tokens": 64,
                        "stream": True,
                    }
                ).encode("utf-8")
                wire = (
                    f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{mport}\r\n"
                    f"Content-Type: application/json\r\nConnection: keep-alive\r\n"
                    f"Content-Length: {len(anth_req)}\r\n\r\n"
                ).encode("ascii") + anth_req
                writer.write(wire)
                await writer.drain()
                status, body = await _read_http_response(reader)
                expected_anth = b"".join(build_b5_anthropic_sse_chunks())
                return status == 200 and body == expected_anth
            finally:
                writer.close()
                await writer.wait_closed()

        mock_ok = asyncio.run(_probe())
    finally:
        _terminate_proc(mock_proc)

    bad_conc_rejected = False
    try:
        parse_concurrencies("1,0,8")
    except ValueError:
        bad_conc_rejected = True

    checks = [
        (
            "pos_exact_i19_boundary",
            not compare_b5_level(8, py_ok, rs_exact, 45_000, 15_000, require_rss=True),
        ),
        (
            "neg_parity_mismatch_rust",
            any(
                "rust SSE payload parity" in e
                for e in compare_b5_level(
                    8,
                    py_ok,
                    {**rs_exact, "parity_ok": False, "parity_mismatches": 1},
                    45_000,
                    15_000,
                    require_rss=True,
                )
            ),
        ),
        (
            "neg_parity_mismatch_python",
            any(
                "python SSE payload parity" in e
                for e in compare_b5_level(
                    8,
                    {**py_ok, "parity_ok": False, "parity_mismatches": 2},
                    rs_exact,
                    45_000,
                    15_000,
                    require_rss=True,
                )
            ),
        ),
        (
            "neg_rps_below_2x",
            any(
                "RPS speedup" in e
                for e in compare_b5_level(
                    8, py_ok, {**rs_exact, "rps": 999.0}, 45_000, 15_000, require_rss=True
                )
            ),
        ),
        (
            "neg_p99_ratio_below_3x",
            any(
                "p99 ratio" in e
                for e in compare_b5_level(
                    8, py_ok, {**rs_exact, "p99_ns": 3_000_001}, 45_000, 15_000, require_rss=True
                )
            ),
        ),
        (
            "neg_rss_ratio_below_3x",
            any(
                "RSS ratio" in e
                for e in compare_b5_level(8, py_ok, rs_exact, 45_000, 15_001, require_rss=True)
            ),
        ),
        (
            "neg_linux_missing_rss_rejected",
            any(
                "missing positive Linux Peak RSS" in e
                for e in compare_b5_level(8, py_ok, rs_exact, 0, 0, require_rss=True)
            ),
        ),
        (
            "pos_off_linux_zero_rss_allowed",
            not compare_b5_level(8, py_ok, rs_exact, 0, 0, require_rss=False),
        ),
        ("pos_parse_concurrencies", parse_concurrencies("1,8,32") == [1, 8, 32] and bad_conc_rejected),
        ("pos_expected_sse_fixture_semantics", fixture_ok),
        ("pos_loopback_mock_upstream_healthz_and_sse", mock_ok),
    ]

    for name, ok in checks:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name}")
    return 0 if all(ok for _, ok in checks) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="B5 concurrent HTTP/1.1 SSE proxy benchmark (Rust vs FastAPI+uvloop+pydantic_core)."
    )
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--mock-upstream", type=int, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--rust-bin", default=DEFAULT_RUST_BIN)
    parser.add_argument("--concurrencies", default=DEFAULT_CONCURRENCIES)
    parser.add_argument("--requests", type=int, default=DEFAULT_REQUESTS)
    parser.add_argument("--min-speedup", type=float, default=2.0)
    parser.add_argument("--min-p99-ratio", type=float, default=3.0)
    parser.add_argument("--min-rss-ratio", type=float, default=3.0)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.mock_upstream is not None:
        return run_mock_upstream(args.mock_upstream)
    if args.self_test:
        return run_self_tests()
    try:
        concurrencies = parse_concurrencies(args.concurrencies)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return run_b5_benchmark(
        rust_bin_raw=args.rust_bin,
        concurrencies=concurrencies,
        requests_per_level=args.requests,
        min_speedup=args.min_speedup,
        min_p99_ratio=args.min_p99_ratio,
        min_rss_ratio=args.min_rss_ratio,
        json_out=args.json_out,
    )


if __name__ == "__main__":
    sys.exit(main())
