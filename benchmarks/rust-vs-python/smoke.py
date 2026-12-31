#!/usr/bin/env python3
"""Offline Rust-vs-Python B1/B3 reference oracle and benchmark smoke harness (ADR-012, I-19).

Rust contract: `<rust-bin> <B1|B3> <samples>` reads stdin, writes exact result bytes to
stdout (B1: raw payload; B3: b"<count>\\n"), and emits one JSON metrics line on stderr.
"""
from __future__ import annotations
import argparse, json, math, os, platform, re, subprocess, sys, time
from pathlib import Path

_DELIM_RE = re.compile(rb"[\r\n]")
B1_PAYLOAD: bytes = (
    b'{"model":"gpt-5","temperature":1.00,"top_p":0.30000000000000004,"min_p":1e-5,"bias":-0.0,'
    b'"messages":[{"role":"user","content":"escape: \\"quote\\" \\/slash\\/ \\u003ctag\\u003e \\\\path"}],'
    b'"x_vendor":{"cache_control":{"type":"ephemeral"},"order":[3,1,2]}}'
)

def build_b3_fixture() -> tuple[bytes, int]:
    endings = (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\r\r")
    parts = [b"\n\n\r\n\r\n"] + [
        f'event: delta{"\r\n" if i % 2 == 0 else "\n"}data: {{"i":{i},"text":"🌊 中文 日本語 🚀"}}'.encode("utf-8") + endings[i % 4]
        for i in range(64)
    ] + ["data: trailing-partial 🌊中文".encode("utf-8")]
    return b"".join(parts), 64

def forward(payload: bytes, ingress: str = "openai", egress: str = "openai", rewrite: bool = False, middleware: bool = False, stream_rewrite: bool = False) -> bytes:
    """B1 lossless fast-path oracle matching `kairem_ir::Route::passthrough` (ADR-002, I-05)."""
    if ingress == egress and bool(ingress) and not (rewrite or middleware or stream_rewrite):
        return payload
    raise ValueError(f"route ineligible for fast-path ({ingress!r}->{egress!r})")

class FrameTap:
    """Byte-level SSE frame observer matching `kairem_sse::FrameTap` (ADR-002, I-01, I-07)."""
    __slots__ = ("in_frame", "line_has_bytes", "after_cr")
    def __init__(self) -> None:
        self.in_frame, self.line_has_bytes, self.after_cr = False, False, False

    def observe(self, chunk: bytes) -> int:
        if not chunk:
            return 0
        frames, pos, in_f, has_b, after_cr = 0, 0, self.in_frame, self.line_has_bytes, self.after_cr
        for m in _DELIM_RE.finditer(chunk):
            idx = m.start()
            if idx > pos:
                in_f, has_b, after_cr = True, True, False
            delim = chunk[idx]
            if delim == 10 and after_cr:
                after_cr = False
            else:
                if has_b:
                    has_b = False
                elif in_f:
                    frames, in_f = frames + 1, False
                after_cr = delim == 13
            pos = idx + 1
        if pos < len(chunk):
            in_f, has_b, after_cr = True, True, False
        self.in_frame, self.line_has_bytes, self.after_cr = in_f, has_b, after_cr
        return frames

def count_frames(data: bytes) -> int:
    return FrameTap().observe(data)

def peak_rss_kib() -> int:
    """Return process Peak RSS in KiB on Linux/Unix, or 0 cleanly on Windows."""
    if sys.platform.startswith("linux"):
        try:
            for ln in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
                if ln.startswith("VmHWM:") and len(parts := ln.split()) >= 2:
                    return int(parts[1])
        except (OSError, ValueError):
            pass
    if os.name == "posix":
        try:
            import resource
            rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            return rss // 1024 if platform.system() == "Darwin" else rss
        except (ImportError, OSError, ValueError):
            return 0
    return 0

def _pos_num(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) and float(v) > 0.0

def _non_neg_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0

def parse_metrics_line(stderr_bytes: bytes, expected_impl: str, expected_case: str) -> dict[str, object]:
    lines = [ln.strip() for ln in stderr_bytes.decode("utf-8", errors="replace").splitlines() if ln.strip()]
    parsed = next((json.loads(raw) for raw in reversed(lines) if raw.startswith("{") and raw.endswith("}")), None)
    if not isinstance(parsed, dict) or parsed.get("impl") != expected_impl or parsed.get("case") != expected_case:
        raise ValueError(f"{expected_impl}/{expected_case}: invalid metrics header in stderr")
    if not _pos_num(parsed.get("ops_per_sec")) or not _non_neg_int(parsed.get("p99_ns")) or not _non_neg_int(parsed.get("peak_rss_kib")):
        raise ValueError(f"{expected_impl}/{expected_case}: invalid numeric metrics {parsed!r}")
    return parsed

def compare_metrics(case: str, expected_out: bytes, py_out: bytes, rs_out: bytes, py_m: dict[str, object], rs_m: dict[str, object], min_speedup: float = 2.0) -> list[str]:
    """Assert 100% byte-for-byte parity and Rust >= min_speedup * Python throughput (I-19)."""
    if not _pos_num(min_speedup):
        return [f"{case}: invalid min_speedup {min_speedup!r}"]
    errs = [msg for cond, msg in (
        (py_out != expected_out, f"{case}: python output mismatch against expected fixture ({len(py_out)} != {len(expected_out)}B)"),
        (rs_out != expected_out, f"{case}: rust output mismatch against expected fixture ({len(rs_out)} != {len(expected_out)}B)"),
        (rs_out != py_out, f"{case}: rust/python output parity mismatch (rust={len(rs_out)}B, python={len(py_out)}B)"),
        (py_m.get("impl") != "python" or py_m.get("case") != case or rs_m.get("impl") != "rust" or rs_m.get("case") != case, f"{case}: invalid metrics header"),
    ) if cond]
    py_ops, rs_ops = py_m.get("ops_per_sec"), rs_m.get("ops_per_sec")
    if not _pos_num(py_ops) or not _pos_num(rs_ops):
        return errs + [f"{case}: non-positive throughput metrics (py={py_ops!r}, rs={rs_ops!r})"]
    py_f, rs_f = float(py_ops), float(rs_ops)
    if rs_f < min_speedup * py_f:
        errs.append(f"{case}: rust speedup {rs_f / py_f:.3f}x below floor {min_speedup:.3f}x (rust={rs_f:.2f}, python={py_f:.2f})")
    return errs

def run_oracle(case: str, samples: int) -> int:
    if samples <= 0 or case not in ("B1", "B3"):
        print(f"ERROR: invalid oracle case={case!r} or samples={samples}", file=sys.stderr)
        return 1
    payload, latencies, fn = sys.stdin.buffer.read(), [], (forward if case == "B1" else count_frames)
    result = fn(payload)
    start = time.perf_counter_ns()
    for _ in range(samples):
        t0 = time.perf_counter_ns()
        result = fn(payload)
        latencies.append(time.perf_counter_ns() - t0)
    total_ns = max(time.perf_counter_ns() - start, 1)
    latencies.sort()
    p99 = latencies[min(len(latencies) - 1, max(0, (len(latencies) * 99 - 1) // 100))]
    metrics = {"impl": "python", "case": case, "ops_per_sec": round(samples * 1_000_000_000 / total_ns, 2), "p99_ns": p99, "peak_rss_kib": peak_rss_kib()}
    print(json.dumps(metrics, separators=(",", ":")), file=sys.stderr, flush=True)
    sys.stdout.buffer.write(result if isinstance(result, bytes) else f"{result}\n".encode("ascii"))
    sys.stdout.buffer.flush()
    return 0

def resolve_rust_bin(raw_path: str) -> Path:
    base = Path(raw_path)
    cands = [Path(f"{raw_path}.exe"), base] if (os.name == "nt" and base.suffix.lower() != ".exe") else [base]
    if not base.is_absolute():
        rust_root = Path(__file__).resolve().parents[2] / "rust"
        cands.extend([rust_root / c for c in list(cands)])
    return next((c for c in cands if c.is_file()), cands[0])

def _run_proc(cmd: list[str], payload: bytes, label: str) -> tuple[bytes, bytes]:
    try:
        res = subprocess.run(cmd, input=payload, capture_output=True, check=False)
    except OSError as exc:
        raise RuntimeError(f"{label}: failed to execute {cmd[0]!r}: {exc}") from exc
    if res.returncode != 0:
        raise RuntimeError(f"{label}: exit={res.returncode}: {res.stderr.decode('utf-8', errors='replace').strip()}")
    return res.stdout, res.stderr

def run_smoke(rust_bin: str, samples: int, min_speedup: float) -> int:
    rust_path = resolve_rust_bin(rust_bin)
    if samples <= 0 or not _pos_num(min_speedup) or not rust_path.is_file():
        print(f"ERROR: invalid config or missing Rust binary: {rust_path}", file=sys.stderr)
        return 1
    b3_payload, b3_frames = build_b3_fixture()
    sp, rows, errs = str(Path(__file__).resolve()), [], []
    for case, payload, expected in (("B1", B1_PAYLOAD, B1_PAYLOAD), ("B3", b3_payload, f"{b3_frames}\n".encode("ascii"))):
        try:
            py_out, py_err = _run_proc([sys.executable, sp, "--oracle", case, "--samples", str(samples)], payload, f"python/{case}")
            rs_out, rs_err = _run_proc([str(rust_path), case, str(samples)], payload, f"rust/{case}")
            py_m, rs_m = parse_metrics_line(py_err, "python", case), parse_metrics_line(rs_err, "rust", case)
        except (RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        py_ops, rs_ops = float(py_m["ops_per_sec"]), float(rs_m["ops_per_sec"])
        rows.extend([(case, "python", py_ops, int(py_m["p99_ns"]), int(py_m["peak_rss_kib"]), 1.0), (case, "rust", rs_ops, int(rs_m["p99_ns"]), int(rs_m["peak_rss_kib"]), rs_ops / py_ops)])
        errs.extend(compare_metrics(case, expected, py_out, rs_out, py_m, rs_m, min_speedup))
    hdr = f"{'Case':<5} {'Impl':<7} {'Ops/sec':>14} {'p99 (ns)':>12} {'Peak RSS (KiB)':>16} {'Speedup':>9}"
    print(f"{hdr}\n{'-' * len(hdr)}")
    for c, im, ops, p99, rss, spd in rows:
        print(f"{c:<5} {im:<7} {ops:>14.2f} {p99:>12d} {rss:>16d} {spd:>8.2f}x")
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr)
        return 1
    print(f"OK: B1/B3 parity 100% and Rust speedup >= {min_speedup:.2f}x verified.")
    return 0

def run_self_tests() -> int:
    pass_count, combo_ok = 0, True
    for bits in range(16):
        same, rw, mw, sr = bool(bits & 1), bool(bits & 2), bool(bits & 4), bool(bits & 8)
        expect_pass = same and not (rw or mw or sr)
        try:
            out = forward(B1_PAYLOAD, "openai", "openai" if same else "anthropic", rw, mw, sr)
            combo_ok, pass_count = combo_ok and expect_pass and out == B1_PAYLOAD, pass_count + 1
        except ValueError:
            combo_ok = combo_ok and not expect_pass
    def rejects(**kw: object) -> bool:
        try:
            forward(b"{}", **kw)  # type: ignore[arg-type]
            return False
        except ValueError:
            return True
    mixed = "\n\n\r\n\r\nevent: delta\ndata: 🌊\n\ndata: 中文\r\n\r\ndata: bare\r\revent: m\r\ndata: ok\r\n\ndata: tail 🌊".encode("utf-8")
    tap, b3_wire, b3_n = FrameTap(), *build_b3_fixture()
    one_b = tap.observe(b"") + sum(tap.observe(mixed[i : i + 1]) + tap.observe(b"") for i in range(len(mixed)))
    blanks_ok = all(count_frames(s) == 0 and all((t := FrameTap()) and sum(t.observe(s[i : i + k]) for i in range(0, len(s), k)) == 0 for k in range(1, len(s) + 1)) for s in (b"\n\n", b"\r\n\r\n", b"\r\r\r", b"\n\r\n\r\n\n"))
    t3 = FrameTap()
    b3_1b = sum(t3.observe(b3_wire[i : i + 1]) for i in range(len(b3_wire)))
    py_m = {"impl": "python", "case": "B1", "ops_per_sec": 100.0, "p99_ns": 5000, "peak_rss_kib": 10000}
    rs_ok = {"impl": "rust", "case": "B1", "ops_per_sec": 200.0, "p99_ns": 500, "peak_rss_kib": 2000}
    rs_lo = {"impl": "rust", "case": "B1", "ops_per_sec": 199.9, "p99_ns": 500, "peak_rss_kib": 2000}
    sp = str(Path(__file__).resolve())
    oracle_ok = all((res := _run_proc([sys.executable, sp, "--oracle", c, "--samples", "10"], p, f"self-test/{c}"))[0] == exp and float(parse_metrics_line(res[1], "python", c)["ops_per_sec"]) > 0 for c, p, exp in (("B1", B1_PAYLOAD, B1_PAYLOAD), ("B3", b3_wire, b"64\n")))
    checks = [
        ("pos_b1_all_16_combinations", combo_ok and pass_count == 1),
        ("pos_b1_empty_payload", forward(b"", "gemini", "gemini") == b""),
        ("neg_b1_empty_dialect", rejects(ingress="", egress="")),
        ("neg_b1_case_sensitive_dialect", rejects(ingress="gemini", egress="Gemini")),
        ("pos_b3_mixed_endings_and_split_utf8", count_frames(mixed) == 4 and one_b == 4),
        ("pos_b3_leading_blanks_zero", blanks_ok),
        ("pos_b3_64_frame_fixture", count_frames(b3_wire) == b3_n == 64 and b3_1b == 64),
        ("pos_peak_rss_kib_safe", _non_neg_int(peak_rss_kib())),
        ("pos_compare_metrics_exact_2x_pass", not compare_metrics("B1", b"ok", b"ok", b"ok", py_m, rs_ok, 2.0)),
        ("neg_compare_metrics_below_2x_fail", any("below floor" in e for e in compare_metrics("B1", b"ok", b"ok", b"ok", py_m, rs_lo, 2.0))),
        ("neg_compare_metrics_parity_mismatch_fail", any("parity mismatch" in e for e in compare_metrics("B1", b"ok", b"ok", b"bad", py_m, rs_ok, 2.0))),
        ("neg_compare_metrics_python_fixture_mismatch_fail", any("python output mismatch" in e for e in compare_metrics("B1", b"ok", b"bad", b"ok", py_m, rs_ok, 2.0))),
        ("pos_oracle_cli_b1_and_b3", oracle_ok),
    ]
    for name, ok in checks:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name}")
    return 0 if all(ok for _, ok in checks) else 1

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Offline Rust-vs-Python B1/B3 reference oracle and benchmark smoke harness.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--oracle", choices=("B1", "B3"), default=None)
    p.add_argument("--rust-bin", default="target/release/examples/bench_smoke")
    p.add_argument("--samples", type=int, default=2000)
    p.add_argument("--min-speedup", type=float, default=2.0)
    a = p.parse_args(argv)
    if a.self_test:
        return run_self_tests()
    if a.oracle is not None:
        return run_oracle(case=a.oracle, samples=a.samples)
    return run_smoke(rust_bin=a.rust_bin, samples=a.samples, min_speedup=a.min_speedup)

if __name__ == "__main__":
    sys.exit(main())
