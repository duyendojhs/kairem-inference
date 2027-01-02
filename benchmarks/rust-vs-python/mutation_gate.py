#!/usr/bin/env python3
"""Enforce the cargo-mutants >= 80% mutation-kill gate for core Rust crates (ADR-012, I-15)."""
from __future__ import annotations
import argparse, json, os, subprocess, sys, tempfile
from pathlib import Path

FIELDS = ("caught", "missed", "timeout", "unviable", "total_mutants")

def _non_neg_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0

def _valid_floor(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 100

def passes(report: dict[str, object], min_kill_rate: int = 80) -> bool:
    """Return True iff cargo-mutants outcomes.json meets the kill-rate floor."""
    if not isinstance(report, dict) or not _valid_floor(min_kill_rate) or not all(_non_neg_int(report.get(f)) for f in FIELDS):
        return False
    caught, missed, timeout, unviable, total = (int(report[f]) for f in FIELDS)
    viable = caught + missed
    return viable > 0 and timeout == 0 and viable + unviable == total and caught * 100 >= min_kill_rate * viable

def verify(crate: str, min_kill_rate: int = 80, timeout_secs: int = 300, jobs: int | None = None) -> int:
    """Run cargo-mutants for `crate` and enforce `min_kill_rate` against outcomes.json."""
    worker_jobs = min(os.cpu_count() or 1, 2) if jobs is None else jobs
    if (
        not crate
        or crate.startswith("-")
        or not _valid_floor(min_kill_rate)
        or isinstance(timeout_secs, bool)
        or not isinstance(timeout_secs, int)
        or timeout_secs <= 0
        or isinstance(worker_jobs, bool)
        or not isinstance(worker_jobs, int)
        or worker_jobs <= 0
    ):
        print(
            f"ERROR: invalid arguments crate={crate!r} min_kill_rate={min_kill_rate!r} "
            f"timeout_secs={timeout_secs!r} jobs={worker_jobs!r}",
            file=sys.stderr,
        )
        return 1
    ws = Path(__file__).resolve().parents[2] / "rust"
    cwd = ws if (ws / "Cargo.toml").is_file() else None
    with tempfile.TemporaryDirectory(prefix=f"kairem-mutants-{crate}-") as output:
        cmd = [
            "cargo",
            "mutants",
            "-p",
            crate,
            "-j",
            str(worker_jobs),
            "--exclude-re",
            "kani_proofs::|kani_scan::",
            "--output",
            output,
            "--timeout",
            str(timeout_secs),
            "--",
            "--locked",
        ]
        try:
            res = subprocess.run(cmd, cwd=cwd, check=False)
        except OSError as exc:
            print(f"ERROR: failed to execute cargo mutants for {crate}: {exc}", file=sys.stderr)
            return 1
        if res.returncode not in (0, 2):
            print(f"ERROR: cargo mutants failed for {crate} (exit={res.returncode})", file=sys.stderr)
            return 1
        outcomes_path = Path(output) / "mutants.out" / "outcomes.json"
        if not outcomes_path.is_file():
            print(f"ERROR: missing outcomes report for {crate}: {outcomes_path}", file=sys.stderr)
            return 1
        try:
            report = json.loads(outcomes_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: invalid outcomes JSON for {crate}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(report, dict) or not all(_non_neg_int(report.get(f)) for f in FIELDS):
            print(f"ERROR: malformed outcomes report fields for {crate}", file=sys.stderr)
            return 1
        caught, missed, timeout, unviable = (int(report[f]) for f in FIELDS[:4])
        viable = caught + missed
        rate = (caught * 100.0 / viable) if viable > 0 else 0.0
        print(f"{crate}: caught={caught} missed={missed} timeout={timeout} unviable={unviable} kill_rate={rate:.1f}% (floor={min_kill_rate}%)")
        return 0 if passes(report, min_kill_rate) else 1

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run cargo-mutants for a Rust crate and enforce the kill-rate floor.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--min-kill-rate", type=int, default=80)
    p.add_argument("--timeout-secs", type=int, default=300)
    p.add_argument("--jobs", type=int, default=None)
    p.add_argument("crate", nargs="?", help="Target workspace crate name (required unless --self-test).")
    return p

def run_self_tests() -> int:
    def r(c: object, m: object, t: object, u: object, tot: object) -> dict[str, object]:
        return {"caught": c, "missed": m, "timeout": t, "unviable": u, "total_mutants": tot}
    cases: list[tuple[str, bool, bool]] = [
        ("pos_exact_80_pct", passes(r(4, 1, 0, 0, 5), 80), True),
        ("pos_exact_80_with_unviable", passes(r(4, 1, 0, 3, 8), 80), True),
        ("pos_100_pct", passes(r(12, 0, 0, 2, 14), 80), True),
        ("pos_custom_floor_90_pass", passes(r(9, 1, 0, 0, 10), 90), True),
        ("neg_custom_floor_91_fail", passes(r(9, 1, 0, 0, 10), 91), False),
        ("neg_79_pct", passes(r(79, 21, 0, 0, 100), 80), False),
        ("neg_timeout_nonzero", passes(r(9, 0, 1, 0, 10), 80), False),
        ("neg_accounting_mismatch", passes(r(8, 2, 0, 0, 11), 80), False),
        ("neg_zero_viable", passes(r(0, 0, 0, 4, 4), 80), False),
        ("neg_all_zeros", passes(r(0, 0, 0, 0, 0), 80), False),
        ("neg_missing_field", passes({"caught": 5, "missed": 0, "timeout": 0, "unviable": 0}, 80), False),
        ("neg_negative_field", passes(r(5, -1, 0, 1, 5), 80), False),
        ("neg_bool_field", passes(r(True, 0, 0, 0, 1), 80), False),
        ("neg_float_field", passes(r(4.0, 1, 0, 0, 5), 80), False),
        ("neg_non_dict_report", passes([], 80), False),  # type: ignore[arg-type]
        ("neg_invalid_floor", passes(r(5, 0, 0, 0, 5), 101), False),
    ]
    parsed = build_parser().parse_args([])
    cases.append(("neg_cli_missing_crate_no_index_error", not parsed.self_test and not parsed.crate, True))
    cases.append(("neg_invalid_jobs_zero", verify("kairem-ir", jobs=0) == 1, True))
    cases.append(("neg_invalid_jobs_bool", verify("kairem-ir", jobs=True) == 1, True))
    for name, actual, expected in cases:
        print(f"[self-test] {'PASS' if actual is expected else 'FAIL'}: {name} (actual={actual}, expected={expected})")
    return 0 if all(actual is expected for _, actual, expected in cases) else 1

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_tests()
    if not args.crate:
        parser.error("the following arguments are required: crate (unless --self-test is set)")
    return verify(crate=args.crate, min_kill_rate=args.min_kill_rate, timeout_secs=args.timeout_secs, jobs=args.jobs)

if __name__ == "__main__":
    sys.exit(main())
