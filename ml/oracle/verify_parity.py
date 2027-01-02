#!/usr/bin/env python3
"""Authoritative I-19 Differential Parity & Performance Floor Verifier.

Compares the Pure-Python 3.12 Reference Oracle (`ml/oracle/`) against the Rust
`oracle_harness` binary across the full deterministic differential corpus (IR,
1-byte UTF-8 SSE/NDJSON streaming, 2-tier key pool & routing, and all 13 error
variants), optionally runs `benchmarks/rust-vs-python/bench_suite.py`, and emits
zero-skip JUnit XML validated by `scripts/ci/check_no_skips.py`.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any
import xml.etree.ElementTree as ET

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ml.oracle.corpus import CorpusCase, build_corpus  # noqa: E402
from ml.oracle.ir_oracle import run_parity_ir  # noqa: E402
from ml.oracle.router_oracle import run_parity_errors, run_parity_router  # noqa: E402
from ml.oracle.stream_oracle import run_parity_stream  # noqa: E402

DEFAULT_RUST_BIN = "rust/target/release/examples/oracle_harness"
SUITE_NAME = "python-reference-oracle"
EXPECTED_BENCH_CASES: tuple[str, ...] = ("B1", "B2", "B3", "B4")
_XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

_PY_DISPATCH = {
    "parity-ir": run_parity_ir,
    "parity-stream": run_parity_stream,
    "parity-router": run_parity_router,
    "parity-errors": run_parity_errors,
}


@dataclass(slots=True)
class CaseResult:
    name: str
    classname: str
    elapsed_s: float
    error: str | None = None


def resolve_rust_bin(raw_path: str) -> Path:
    base = Path(raw_path)
    cands = (
        [Path(f"{raw_path}.exe"), base]
        if (os.name == "nt" and base.suffix.lower() != ".exe")
        else [base]
    )
    if not base.is_absolute():
        cands.extend([_REPO_ROOT / c for c in list(cands)])
    return next((c for c in cands if c.is_file()), cands[0])


def run_python_case(case: CorpusCase) -> dict[str, Any]:
    return _PY_DISPATCH[case.subcommand](case.payload)


def run_rust_case(rust_bin: Path, case: CorpusCase) -> dict[str, Any]:
    encoded = json.dumps(case.payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    try:
        proc = subprocess.run(
            [str(rust_bin), case.subcommand],
            input=encoded,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"failed to execute {rust_bin}: {exc}") from exc
    if proc.returncode != 0:
        err_text = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"rust oracle_harness {case.subcommand} failed (exit={proc.returncode}): {err_text}"
        )
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError(f"rust oracle_harness {case.subcommand} returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"rust oracle_harness {case.subcommand} returned non-object JSON")
    return parsed


def _json_strict_eq(a: Any, b: Any) -> bool:
    """Recursive JSON equality that strictly distinguishes `bool` from `int`/`float`."""
    if (type(a) is bool) != (type(b) is bool):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_strict_eq(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(
            _json_strict_eq(x, y) for x, y in zip(a, b, strict=True)
        )
    return bool(a == b)


def _parse_safe_xml(text: str) -> ET.Element:
    """Parse local JUnit XML after rejecting forbidden DOCTYPE/ENTITY declarations."""
    if _XML_DTD_RE.search(text):
        raise ValueError("forbidden XML DOCTYPE/ENTITY declaration")
    return ET.fromstring(text)  # nosec B314 - DOCTYPE/ENTITY blocked above; local JUnit XML only


def compare_case_outputs(
    subcommand: str, py_out: dict[str, Any], rs_out: dict[str, Any]
) -> str | None:
    """Compare Python and Rust oracle outputs strictly per subcommand contract."""
    if subcommand == "parity-ir":
        if not _json_strict_eq(py_out.get("ok"), rs_out.get("ok")):
            return f"ok mismatch: python={py_out!r} rust={rs_out!r}"
        if not py_out.get("ok"):
            if not _json_strict_eq(py_out.get("error_kind"), rs_out.get("error_kind")):
                return f"error_kind mismatch: python={py_out!r} rust={rs_out!r}"
            return None
        if not _json_strict_eq(py_out.get("fast_path"), rs_out.get("fast_path")):
            return f"fast_path mismatch: python={py_out.get('fast_path')!r} rust={rs_out.get('fast_path')!r}"
        py_s = py_out.get("output")
        rs_s = rs_out.get("output")
        if py_out.get("fast_path"):
            if py_s != rs_s:
                return f"fast_path byte mismatch: python={py_s!r} rust={rs_s!r}"
            return None
        try:
            py_j = json.loads(str(py_s))
            rs_j = json.loads(str(rs_s))
        except ValueError as exc:
            return f"translated output not valid JSON: {exc}"
        if not _json_strict_eq(py_j, rs_j):
            return f"translated JSON mismatch: python={py_j!r} rust={rs_j!r}"
        return None

    if subcommand == "parity-stream":
        if not _json_strict_eq(py_out, rs_out):
            return f"stream mismatch: python={py_out!r} rust={rs_out!r}"
        return None

    if subcommand == "parity-router":
        if not _json_strict_eq(py_out, rs_out):
            return f"router mismatch: python={py_out!r} rust={rs_out!r}"
        return None

    if subcommand == "parity-errors":
        if not _json_strict_eq(py_out, rs_out):
            return f"errors mismatch: python={py_out!r} rust={rs_out!r}"
        return None

    return f"unknown subcommand: {subcommand}"


def write_junit_xml(path: Path, results: list[CaseResult]) -> None:
    """Emit zero-skip JUnit XML compliant with `scripts/ci/check_no_skips.py` (I-13)."""
    failures = sum(1 for r in results if r.error is not None)
    total_time = sum(r.elapsed_s for r in results)
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": SUITE_NAME,
            "tests": str(len(results)),
            "failures": str(failures),
            "errors": "0",
            "skipped": "0",
            "time": f"{total_time:.6f}",
        },
    )
    for res in results:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": res.classname,
                "name": res.name,
                "time": f"{res.elapsed_s:.6f}",
            },
        )
        if res.error is not None:
            fail_el = ET.SubElement(tc, "failure", attrib={"message": res.error[:240]})
            fail_el.text = res.error

    tree = ET.ElementTree(suite)
    ET.indent(tree, space="  ")
    path.parent.mkdir(parents=True, exist_ok=True)
    xml_bytes = ET.tostring(suite, encoding="utf-8", xml_declaration=True) + b"\n"
    path.write_bytes(xml_bytes)


def _run_bench_suite(
    rust_bin: Path, samples: int, *, bench_script: Path | None = None
) -> list[CaseResult]:
    script_path = (
        bench_script
        if bench_script is not None
        else _REPO_ROOT / "benchmarks/rust-vs-python/bench_suite.py"
    )
    if not script_path.is_file():
        return [
            CaseResult(
                name="bench_suite",
                classname="oracle.bench",
                elapsed_s=0.0,
                error=f"missing benchmark suite script: {script_path}",
            )
        ]

    with tempfile.TemporaryDirectory() as tmp:
        report_path = Path(tmp) / "bench_report.json"
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "--rust-bin",
                str(rust_bin),
                "--samples",
                str(samples),
                "--json-out",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed = time.perf_counter() - t0
        if proc.stdout:
            print(proc.stdout, end="", flush=True)
        if proc.stderr:
            print(proc.stderr, end="", file=sys.stderr, flush=True)

        if not report_path.is_file():
            err = (
                f"bench_suite exited with code {proc.returncode}"
                if proc.returncode != 0
                else "bench_suite did not emit JSON report"
            )
            return [
                CaseResult(
                    name="bench_suite",
                    classname="oracle.bench",
                    elapsed_s=elapsed,
                    error=err,
                )
            ]

        try:
            data = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("benchmark report root must be a JSON object")
            cases = data.get("cases")
            if not isinstance(cases, list) or not cases:
                raise ValueError("benchmark report missing non-empty 'cases' list")
            if not all(isinstance(entry, dict) for entry in cases):
                raise ValueError("benchmark report 'cases' entries must be JSON objects")
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            return [
                CaseResult(
                    name="bench_report",
                    classname="oracle.bench",
                    elapsed_s=elapsed,
                    error=f"invalid bench report JSON: {exc}",
                )
            ]

        per_case_t = elapsed / len(cases)
        out: list[CaseResult] = []
        seen_cases: set[str] = set()
        for entry in cases:
            cid = str(entry.get("case", "unknown"))
            seen_cases.add(cid)
            errs = entry.get("errors") or []
            if not isinstance(errs, list):
                errs = [str(errs)]
            err_msg = "; ".join(str(e) for e in errs) if errs else None
            out.append(
                CaseResult(
                    name=f"bench_{cid}",
                    classname="oracle.bench",
                    elapsed_s=per_case_t,
                    error=err_msg,
                )
            )

        missing_cases = [c for c in EXPECTED_BENCH_CASES if c not in seen_cases]
        if missing_cases:
            out.append(
                CaseResult(
                    name="bench_missing_cases",
                    classname="oracle.bench",
                    elapsed_s=0.0,
                    error=f"benchmark report missing expected cases: {', '.join(missing_cases)}",
                )
            )

        if proc.returncode != 0 and all(r.error is None for r in out):
            out.append(
                CaseResult(
                    name="bench_exit_code",
                    classname="oracle.bench",
                    elapsed_s=0.0,
                    error=f"bench_suite exited with code {proc.returncode}",
                )
            )
        return out


def run_live_parity(
    rust_bin_raw: str,
    *,
    with_bench: bool = False,
    samples: int = 200,
    junit_path: Path | None = None,
    bench_script: Path | None = None,
    corpus: list[CorpusCase] | None = None,
) -> int:
    rust_bin = resolve_rust_bin(rust_bin_raw)
    if not rust_bin.is_file():
        print(f"ERROR: missing Rust oracle_harness binary: {rust_bin}", file=sys.stderr)
        return 1

    active_corpus = corpus if corpus is not None else build_corpus()
    results: list[CaseResult] = []
    for case in active_corpus:
        t0 = time.perf_counter()
        err: str | None = None
        try:
            py_out = run_python_case(case)
            rs_out = run_rust_case(rust_bin, case)
            err = compare_case_outputs(case.subcommand, py_out, rs_out)
        except Exception as exc:  # noqa: BLE001 - fail-closed per-case reporting
            err = f"execution error: {exc}"
        elapsed = time.perf_counter() - t0
        results.append(
            CaseResult(
                name=case.name,
                classname=f"oracle.{case.subcommand.replace('-', '_')}",
                elapsed_s=elapsed,
                error=err,
            )
        )
        status = "PASS" if err is None else "FAIL"
        print(f"[parity] {status}: {case.name} ({case.subcommand})")
        if err is not None:
            print(f"  -> {err}", file=sys.stderr)

    if with_bench:
        results.extend(_run_bench_suite(rust_bin, samples, bench_script=bench_script))

    if junit_path is not None:
        write_junit_xml(junit_path, results)

    failed = [r for r in results if r.error is not None]
    passed = len(results) - len(failed)
    if failed:
        print(
            f"ERROR: {len(failed)}/{len(results)} parity/bench check(s) failed.",
            file=sys.stderr,
        )
        return 1
    print(f"OK: {passed}/{len(results)} differential parity checks passed with 100% exact match.")
    return 0


def run_self_tests() -> int:
    """I-15 positive & negative self-test proving fail-closed fault detection and JUnit validity."""
    corpus = build_corpus()
    by_name = {c.name: c for c in corpus}
    py_outputs = {c.name: run_python_case(c) for c in corpus}

    checks: list[tuple[str, bool]] = []

    # 1. Corpus coverage floors (>= 25 total; >= 8 IR, >= 6 stream, >= 10 router, >= 1 errors)
    counts = {cmd: sum(1 for c in corpus if c.subcommand == cmd) for cmd in _PY_DISPATCH}
    checks.append(
        (
            "pos_corpus_coverage_floors",
            len(corpus) >= 25
            and counts["parity-ir"] >= 8
            and counts["parity-stream"] >= 6
            and counts["parity-router"] >= 10
            and counts["parity-errors"] >= 1,
        )
    )

    # 2. Positive identity comparison on all corpus cases
    all_self_parity = all(
        compare_case_outputs(c.subcommand, py_outputs[c.name], py_outputs[c.name]) is None
        for c in corpus
    )
    checks.append(("pos_all_corpus_self_parity", all_self_parity))

    # 3. Positive semantic sanity across all 4 oracle domains
    ir_fp = py_outputs["ir_fast_path_openai_verbatim"]
    ir_tr = py_outputs["ir_openai_to_anthropic_full"]
    ir_neg = py_outputs["ir_neg_invalid_json"]
    st_ok = py_outputs["stream_openai_to_anthropic_1b_utf8_tools"]
    st_neg = py_outputs["stream_neg_openai_truncated_eof"]
    rt_spill = py_outputs["router_free_then_paid_spills_and_refunds"]
    rt_alert = py_outputs["router_over_cap_actual_spend_emits_alert"]
    rt_401 = py_outputs["router_auth_401_disables_key_with_alert"]
    err_all = py_outputs["errors_all_13_gateway_route_variants"]

    checks.append(
        (
            "pos_domain_semantics",
            ir_fp["ok"] is True
            and ir_fp["fast_path"] is True
            and ir_fp["output"] == by_name["ir_fast_path_openai_verbatim"].payload["payload"]
            and ir_tr["ok"] is True
            and ir_tr["fast_path"] is False
            and ir_neg == {"ok": False, "error_kind": "invalid_json"}
            and st_ok["ok"] is True
            and b"message_stop" in bytes.fromhex(st_ok["wire_hex"])
            and st_neg == {"ok": False, "error_kind": "invalid_request"}
            and rt_spill["ok"] is True
            and rt_spill["cost_tier"] == "paid"
            and rt_spill["refunded_micro_usd"] == 1200
            and rt_alert["ok"] is True
            and rt_alert["alerts"] == ["BudgetCapExceeded:4000:3000"]
            and rt_401["ok"] is False
            and rt_401["status"] == 401
            and rt_401["alerts"] == ["KeyDisabled:alpha:k1:401"]
            and err_all["BudgetExceeded"] == 402
            and err_all["UpstreamFailedAfterFirstByte"] == 502
            and err_all["UpstreamNonRetryable422"] == 422,
        )
    )

    # 4. Negative fault detection: mutated IR translated output
    mutated_ir = dict(ir_tr)
    parsed_ir = json.loads(ir_tr["output"])
    parsed_ir["max_tokens"] = 999999
    mutated_ir["output"] = json.dumps(parsed_ir)
    checks.append(
        (
            "neg_detects_mutated_ir_output",
            compare_case_outputs("parity-ir", ir_tr, mutated_ir) is not None,
        )
    )

    # 5. Negative fault detection: mutated IR fast-path float formatting
    mutated_fp = dict(ir_fp)
    mutated_fp["output"] = ir_fp["output"].replace("1.00", "1.0")
    checks.append(
        (
            "neg_detects_mutated_fast_path_bytes",
            compare_case_outputs("parity-ir", ir_fp, mutated_fp) is not None,
        )
    )

    # 6. Negative fault detection: mutated stream wire bytes
    mutated_st = dict(st_ok)
    raw_bytes = bytearray(bytes.fromhex(st_ok["wire_hex"]))
    raw_bytes[0] ^= 0x01
    mutated_st["wire_hex"] = raw_bytes.hex()
    checks.append(
        (
            "neg_detects_mutated_stream_bytes",
            compare_case_outputs("parity-stream", st_ok, mutated_st) is not None,
        )
    )

    # 7. Negative fault detection: mutated router decision
    mutated_rt = dict(rt_spill)
    mutated_rt["spent_micro_usd"] = int(rt_spill["spent_micro_usd"]) + 1
    checks.append(
        (
            "neg_detects_mutated_router_decision",
            compare_case_outputs("parity-router", rt_spill, mutated_rt) is not None,
        )
    )

    # 8. Negative fault detection: mutated error status code
    mutated_err = dict(err_all)
    mutated_err["BudgetExceeded"] = 500
    checks.append(
        (
            "neg_detects_mutated_error_status",
            compare_case_outputs("parity-errors", err_all, mutated_err) is not None,
        )
    )

    # 8b. Comparator & CLI edge cases (bool vs int strictness, error_kind/ok mismatch, unknown subcommand, resolve_rust_bin)
    bool_int_ir = {**ir_tr, "output": json.dumps({**json.loads(ir_tr["output"]), "stream": 1})}
    checks.append(
        (
            "neg_comparator_edge_cases",
            compare_case_outputs("parity-ir", ir_tr, bool_int_ir) is not None
            and not _json_strict_eq({"a": [True]}, {"a": [1]})
            and _json_strict_eq({"a": [True, 1]}, {"a": [True, 1]})
            and compare_case_outputs("parity-ir", ir_tr, ir_neg) is not None
            and compare_case_outputs("parity-ir", ir_neg, {"ok": False, "error_kind": "protocol_error"}) is not None
            and compare_case_outputs("parity-ir", ir_fp, ir_tr) is not None
            and compare_case_outputs("parity-ir", ir_tr, {**ir_tr, "output": "not-json"}) is not None
            and compare_case_outputs("unknown-cmd", {}, {}) is not None
            and resolve_rust_bin("nonexistent/oracle_harness").name.startswith("oracle_harness")
            and run_live_parity("nonexistent/oracle_harness") == 1
            and main(["--samples", "0"]) == 1,
        )
    )

    # 9. JUnit XML generation (passing + failing) & zero-skip validation (with B314 DTD guard)
    with tempfile.TemporaryDirectory() as tmp:
        ok_xml = Path(tmp) / "ok.xml"
        fail_xml = Path(tmp) / "fail.xml"
        sample_ok = [
            CaseResult(name=c.name, classname=f"oracle.{c.subcommand}", elapsed_s=0.001)
            for c in corpus
        ]
        write_junit_xml(ok_xml, sample_ok)
        ok_text = ok_xml.read_text(encoding="utf-8")
        root = _parse_safe_xml(ok_text)
        dtd_rejected = False
        try:
            _parse_safe_xml('<!DOCTYPE x [<!ENTITY e "x">]><testsuite tests="1" skipped="0"/>')
        except ValueError:
            dtd_rejected = True
        junit_ok = (
            dtd_rejected
            and root.tag == "testsuite"
            and root.attrib.get("name") == SUITE_NAME
            and root.attrib.get("tests") == str(len(corpus))
            and root.attrib.get("failures") == "0"
            and root.attrib.get("errors") == "0"
            and root.attrib.get("skipped") == "0"
            and len(root.findall("testcase")) == len(corpus)
            and not any(el.tag.endswith("skipped") for el in root.iter())
        )
        checks.append(("pos_junit_xml_valid_zero_skip", junit_ok))

        write_junit_xml(
            fail_xml,
            [CaseResult(name="mutated_case", classname="oracle.test", elapsed_s=0.002, error="mismatch")],
        )
        fail_root = _parse_safe_xml(fail_xml.read_text(encoding="utf-8"))
        fail_ok = (
            fail_root.attrib.get("failures") == "1"
            and fail_root.find("testcase/failure") is not None
        )
        checks.append(("neg_junit_xml_records_failure", fail_ok))

        def _make_stub(stem: str, mutate_errors: bool = False) -> Path:
            py_path = Path(tmp) / f"{stem}.py"
            mutation = (
                "if cmd == 'parity-errors': out['BudgetExceeded'] = 500\n"
                if mutate_errors
                else ""
            )
            py_path.write_text(
                "import json, sys\n"
                f"sys.path.insert(0, {str(_REPO_ROOT)!r})\n"
                "from ml.oracle.verify_parity import _PY_DISPATCH\n"
                "cmd = sys.argv[1]\n"
                "spec = json.loads(sys.stdin.read())\n"
                "out = dict(_PY_DISPATCH[cmd](spec))\n"
                f"{mutation}"
                "print(json.dumps(out, separators=(',', ':'), ensure_ascii=False))\n",
                encoding="utf-8",
            )
            if os.name == "nt":
                wrapper = Path(tmp) / f"{stem}.cmd"
                wrapper.write_text(f'@"{sys.executable}" "{py_path}" %*\n', encoding="utf-8")
                return wrapper
            wrapper = Path(tmp) / f"{stem}.sh"
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
            return wrapper

        def _make_bench_stub(stem: str, report_raw: str | None, exit_code: int) -> Path:
            b_path = Path(tmp) / f"{stem}.py"
            write_snippet = (
                "from pathlib import Path\n"
                f"Path(json_out).write_text({report_raw!r}, encoding='utf-8')\n"
                if report_raw is not None
                else ""
            )
            b_path.write_text(
                "import sys\n"
                "args = sys.argv[1:]\n"
                "json_out = args[args.index('--json-out') + 1]\n"
                f"{write_snippet}"
                f"sys.exit({exit_code})\n",
                encoding="utf-8",
            )
            return b_path

        # 10. Positive & negative end-to-end live parity runner checks (representative 4-domain subset for fast <5s self-test)
        stub_subset = [
            by_name["ir_openai_to_anthropic_full"],
            by_name["stream_openai_to_anthropic_1b_utf8_tools"],
            by_name["router_free_then_paid_spills_and_refunds"],
            by_name["errors_all_13_gateway_route_variants"],
        ]
        ok_stub = _make_stub("stub_ok", mutate_errors=False)
        ok_bench = _make_bench_stub(
            "bench_ok",
            json.dumps(
                {"cases": [{"case": cid, "errors": []} for cid in EXPECTED_BENCH_CASES]}
            ),
            0,
        )
        live_junit = Path(tmp) / "live_ok.xml"
        live_rc = run_live_parity(
            str(ok_stub),
            with_bench=True,
            samples=5,
            junit_path=live_junit,
            bench_script=ok_bench,
            corpus=stub_subset,
        )
        live_root = _parse_safe_xml(live_junit.read_text(encoding="utf-8"))
        checks.append(
            (
                "pos_live_runner_and_bench_end_to_end",
                live_rc == 0
                and live_root.attrib.get("tests") == str(len(stub_subset) + len(EXPECTED_BENCH_CASES))
                and live_root.attrib.get("failures") == "0"
                and live_root.attrib.get("skipped") == "0",
            )
        )

        bad_stub = _make_stub("stub_bad", mutate_errors=True)
        bad_junit = Path(tmp) / "live_bad.xml"
        bad_rc = run_live_parity(str(bad_stub), junit_path=bad_junit, corpus=stub_subset)
        bad_root = _parse_safe_xml(bad_junit.read_text(encoding="utf-8"))
        checks.append(
            (
                "neg_live_runner_fault_injected_stub",
                bad_rc == 1
                and int(bad_root.attrib.get("failures", "0")) > 0
                and bad_root.attrib.get("skipped") == "0"
                and bad_root.find("testcase/failure") is not None,
            )
        )

        # 11. Negative _run_bench_suite checks: failed case, non-zero exit, malformed JSON, empty/missing cases, missing report, missing script
        fail_bench = _make_bench_stub(
            "bench_fail",
            json.dumps(
                {
                    "cases": [
                        {"case": "B1", "errors": []},
                        {"case": "B2", "errors": ["RPS speedup below floor"]},
                        {"case": "B3", "errors": []},
                        {"case": "B4", "errors": []},
                    ]
                }
            ),
            1,
        )
        fail_bench_junit = Path(tmp) / "bench_fail.xml"
        fb_rc = run_live_parity(
            str(ok_stub),
            with_bench=True,
            samples=5,
            junit_path=fail_bench_junit,
            bench_script=fail_bench,
            corpus=stub_subset,
        )
        fb_root = _parse_safe_xml(fail_bench_junit.read_text(encoding="utf-8"))
        checks.append(
            (
                "neg_bench_case_failure_recorded_in_junit",
                fb_rc == 1
                and fb_root.attrib.get("failures") == "1"
                and fb_root.find("testcase[@name='bench_B2']/failure") is not None,
            )
        )

        nz_bench = _make_bench_stub(
            "bench_nz",
            json.dumps({"cases": [{"case": cid, "errors": []} for cid in EXPECTED_BENCH_CASES]}),
            2,
        )
        malformed_bench = _make_bench_stub("bench_malformed", "{not valid json", 0)
        empty_bench = _make_bench_stub("bench_empty", json.dumps({"cases": []}), 0)
        partial_bench = _make_bench_stub(
            "bench_partial", json.dumps({"cases": [{"case": "B1", "errors": []}]}), 0
        )
        noreport_bench = _make_bench_stub("bench_noreport", None, 0)

        nz_res = _run_bench_suite(ok_stub, 5, bench_script=nz_bench)
        mal_res = _run_bench_suite(ok_stub, 5, bench_script=malformed_bench)
        emp_res = _run_bench_suite(ok_stub, 5, bench_script=empty_bench)
        part_res = _run_bench_suite(ok_stub, 5, bench_script=partial_bench)
        norep_res = _run_bench_suite(ok_stub, 5, bench_script=noreport_bench)
        miss_res = _run_bench_suite(ok_stub, 5, bench_script=Path(tmp) / "does_not_exist.py")

        mal_junit = Path(tmp) / "bench_mal.xml"
        write_junit_xml(mal_junit, mal_res)
        mal_root = _parse_safe_xml(mal_junit.read_text(encoding="utf-8"))

        checks.append(
            (
                "neg_bench_malformed_empty_missing_fail_closed",
                any(r.name == "bench_exit_code" and r.error is not None for r in nz_res)
                and len(mal_res) == 1
                and mal_res[0].error is not None
                and mal_root.attrib.get("failures") == "1"
                and len(emp_res) == 1
                and emp_res[0].error is not None
                and any(r.name == "bench_missing_cases" and r.error is not None for r in part_res)
                and len(norep_res) == 1
                and norep_res[0].error is not None
                and len(miss_res) == 1
                and miss_res[0].error is not None,
            )
        )

    for name, ok in checks:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {name}")
    return 0 if all(ok for _, ok in checks) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify 100% differential parity between Python Reference Oracle and Rust oracle_harness (I-19)."
    )
    parser.add_argument("--self-test", action="store_true", help="Run I-15 positive & negative self-tests.")
    parser.add_argument(
        "--rust-bin",
        default=DEFAULT_RUST_BIN,
        help=f"Path to compiled Rust oracle_harness binary (default: {DEFAULT_RUST_BIN}).",
    )
    parser.add_argument(
        "--with-bench",
        action="store_true",
        help="Also run benchmarks/rust-vs-python/bench_suite.py to verify I-19 performance floors.",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=200,
        help="Number of benchmark iterations per case when --with-bench is set (default: 200).",
    )
    parser.add_argument(
        "--junit",
        type=Path,
        default=None,
        help="Optional output path for zero-skip JUnit XML report.",
    )
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_tests()
    if args.samples <= 0:
        print("ERROR: --samples must be >= 1", file=sys.stderr)
        return 1
    return run_live_parity(
        args.rust_bin,
        with_bench=args.with_bench,
        samples=args.samples,
        junit_path=args.junit,
    )


if __name__ == "__main__":
    sys.exit(main())
