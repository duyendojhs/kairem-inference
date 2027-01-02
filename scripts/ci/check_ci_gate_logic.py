#!/usr/bin/env python3
"""Evaluate upstream CI job outcomes for the required CI Gate check."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

VALID_OUTCOMES = {"success", "failure", "cancelled", "skipped"}
PLACEHOLDER_DIRS: dict[str, tuple[str, ...]] = {
    "python": ("ml", "benchmarks"),
    "benchmarks": ("benchmarks",),
}
PATH_FILTERED = {"compose", "workflow_lint", "python_quality", "windows_verify", "sdk_compat", "python_oracle", "frontend", *PLACEHOLDER_DIRS}
REQUIRED_JOBS = ("detect", "governance", "rust")
STRICT_EVENTS = {"push", "merge_group"}
VALID_EVENTS = ("pull_request", "push", "merge_group")


def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key '{k}'")
        obj[k] = v
    return obj


def parse_jobs(raw: list[str]) -> tuple[dict[str, str], list[str]]:
    if not raw:
        return {}, ["no jobs provided"]
    if len(raw) == 1 and raw[0].strip().startswith("{"):
        try:
            data = json.loads(raw[0], object_pairs_hook=_no_dup_keys)
        except ValueError as exc:
            return {}, [f"invalid JSON jobs map: {exc}"]
        if not isinstance(data, dict) or not data:
            return {}, ["jobs JSON must be a non-empty object"]
        jobs, errs = {}, []
        for k, v in data.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                errs.append(f"invalid JSON entry for key '{k}'")
            else:
                jobs[k.strip()] = v.strip()
        return jobs, errs

    jobs, errs = {}, []
    for item in raw:
        if "=" not in item:
            errs.append(f"malformed job arg '{item}' (expected KEY=VALUE)")
            continue
        k, v = (part.strip() for part in item.split("=", 1))
        if not k:
            errs.append(f"empty job name in '{item}'")
        elif k in jobs:
            errs.append(f"duplicate job '{k}'")
        else:
            jobs[k] = v
    return jobs, errs


def evaluate_gate(event: str, jobs: dict[str, str], root: Path, rust_changed: str) -> list[str]:
    if event not in VALID_EVENTS:
        return [f"unsupported event '{event}'"]
    errs = [f"missing required job '{req}'" for req in REQUIRED_JOBS if req not in jobs]
    for job, outcome in jobs.items():
        if outcome not in VALID_OUTCOMES:
            errs.append(f"invalid outcome '{outcome}' for job '{job}'")
        elif outcome in {"failure", "cancelled"}:
            errs.append(f"job '{job}' ended with '{outcome}'")
        elif outcome == "skipped":
            if job == "rust" and event == "pull_request" and rust_changed == "false":
                continue
            if job not in PATH_FILTERED:
                errs.append(f"required job '{job}' cannot be skipped")
            elif event in STRICT_EVENTS:
                dirs = PLACEHOLDER_DIRS.get(job)
                if dirs is None or any((root / d).is_dir() for d in dirs):
                    errs.append(f"active job '{job}' cannot be skipped on {event}")
    return errs


def run_self_tests() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        s0 = Path(tmp) / "s0"
        s0.mkdir()

        def run_case(event: str, args: list[str], rust_changed: str = "") -> list[str]:
            jobs, parse_errs = parse_jobs(args)
            return parse_errs or evaluate_gate(event, jobs, s0, rust_changed)

        required = ["detect=success", "governance=success"]
        skipped = [*required, "rust=skipped"]
        cases: list[tuple[str, list[str], str | None]] = [
            ("pos_pr_compose_skipped", run_case("pull_request", [*required, "rust=success", "compose=skipped"]), None),
            ("pos_pr_all_filtered_skipped", run_case("pull_request", [*skipped, "workflow_lint=skipped", "python_quality=skipped", "windows_verify=skipped", "compose=skipped", "sdk_compat=skipped", "python_oracle=skipped", "frontend=skipped"], "false"), None),
            ("pos_push_active_success", run_case("push", [*required, "rust=success", "workflow_lint=success", "python_quality=success", "windows_verify=success", "compose=success", "sdk_compat=success", "python_oracle=success", "frontend=success"]), None),
            ("pos_merge_group_active_success", run_case("merge_group", [*required, "rust=success", "workflow_lint=success", "python_quality=success", "windows_verify=success", "compose=success", "sdk_compat=success", "python_oracle=success", "frontend=success"]), None),
            ("pos_push_placeholder_skipped", run_case("push", [*required, "rust=success", "compose=success", "benchmarks=skipped"]), None),
            ("pos_json_pr", run_case("pull_request", ['{"detect":"success","governance":"success","rust":"success","compose":"skipped"}']), None),
            ("neg_governance_skipped", run_case("pull_request", ["detect=success", "governance=skipped", "compose=success"]), "required job 'governance' cannot be skipped"),
            ("neg_detect_skipped", run_case("pull_request", ["detect=skipped", "governance=success", "compose=success"]), "required job 'detect' cannot be skipped"),
            ("neg_compose_failure", run_case("pull_request", ["detect=success", "governance=success", "compose=failure"]), "job 'compose' ended with 'failure'"),
            ("neg_compose_cancelled", run_case("pull_request", ["detect=success", "governance=success", "compose=cancelled"]), "job 'compose' ended with 'cancelled'"),
            ("neg_pr_lint_failure", run_case("pull_request", ["detect=success", "governance=success", "workflow_lint=failure"]), "job 'workflow_lint' ended with 'failure'"),
            ("neg_pr_python_quality_failure", run_case("pull_request", ["detect=success", "governance=success", "python_quality=failure"]), "job 'python_quality' ended with 'failure'"),
            ("neg_pr_sdk_compat_failure", run_case("pull_request", [*required, "rust=success", "sdk_compat=failure"]), "job 'sdk_compat' ended with 'failure'"),
            ("neg_pr_python_oracle_failure", run_case("pull_request", [*required, "rust=success", "python_oracle=failure"]), "job 'python_oracle' ended with 'failure'"),
            ("neg_pr_frontend_failure", run_case("pull_request", [*required, "rust=success", "frontend=failure"]), "job 'frontend' ended with 'failure'"),
            ("neg_push_compose_skipped", run_case("push", ["detect=success", "governance=success", "compose=skipped"]), "active job 'compose' cannot be skipped on push"),
            ("neg_push_sdk_compat_skipped", run_case("push", [*required, "rust=success", "sdk_compat=skipped"]), "active job 'sdk_compat' cannot be skipped on push"),
            ("neg_merge_group_sdk_compat_skipped", run_case("merge_group", [*required, "rust=success", "sdk_compat=skipped"]), "active job 'sdk_compat' cannot be skipped on merge_group"),
            ("neg_push_python_oracle_skipped", run_case("push", [*required, "rust=success", "python_oracle=skipped"]), "active job 'python_oracle' cannot be skipped on push"),
            ("neg_merge_group_python_oracle_skipped", run_case("merge_group", [*required, "rust=success", "python_oracle=skipped"]), "active job 'python_oracle' cannot be skipped on merge_group"),
            ("neg_push_frontend_skipped", run_case("push", [*required, "rust=success", "frontend=skipped"]), "active job 'frontend' cannot be skipped on push"),
            ("neg_merge_group_frontend_skipped", run_case("merge_group", [*required, "rust=success", "frontend=skipped"]), "active job 'frontend' cannot be skipped on merge_group"),
            ("neg_push_python_quality_skipped", run_case("push", ["detect=success", "governance=success", "workflow_lint=success", "python_quality=skipped", "windows_verify=success", "compose=success"]), "active job 'python_quality' cannot be skipped on push"),
            ("neg_push_windows_skipped", run_case("push", ["detect=success", "governance=success", "workflow_lint=success", "windows_verify=skipped", "compose=success"]), "active job 'windows_verify' cannot be skipped on push"),
            ("neg_merge_group_lint_skipped", run_case("merge_group", ["detect=success", "governance=success", "workflow_lint=skipped", "windows_verify=success", "compose=success"]), "active job 'workflow_lint' cannot be skipped on merge_group"),
            ("neg_push_active_rust_skipped", run_case("push", skipped, "false"), "required job 'rust' cannot be skipped"),
            ("neg_merge_group_rust_skipped", run_case("merge_group", skipped), "required job 'rust' cannot be skipped"),
            ("neg_rust_changed", run_case("pull_request", skipped, "true"), "required job 'rust' cannot be skipped"),
            ("neg_missing_filter", run_case("pull_request", skipped), "required job 'rust' cannot be skipped"),
            ("neg_missing_rust", run_case("pull_request", required, "false"), "missing required job 'rust'"),
            ("neg_rust_failed", run_case("pull_request", [*required, "rust=failure"], "true"), "job 'rust' ended with 'failure'"),
            ("neg_missing_detect", run_case("pull_request", ["governance=success", "compose=success"]), "missing required job 'detect'"),
            ("neg_missing_governance", run_case("pull_request", ["detect=success", "compose=success"]), "missing required job 'governance'"),
            ("neg_invalid_outcome", run_case("pull_request", ["detect=success", "governance=success", "compose=timed_out"]), "invalid outcome 'timed_out' for job 'compose'"),
        ]
        res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
        for n, ok, cnt in res:
            print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
        return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Evaluate upstream CI job outcomes for CI Gate.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--event", choices=VALID_EVENTS, default=None)
    p.add_argument("--rust-changed", default="", help="Rust path-filter output on pull requests.")
    p.add_argument("--jobs", nargs="+", default=None, help="JSON map or KEY=VALUE job outcomes.")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    if a.self_test:
        return run_self_tests()
    if not a.event or not a.jobs:
        p.error("--event and --jobs are required unless --self-test is set")
    jobs, errs = parse_jobs(a.jobs)
    errs = errs or evaluate_gate(a.event, jobs, a.root, a.rust_changed)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr)
        return 1
    print(f"OK: CI Gate passed for event={a.event} ({', '.join(f'{k}={v}' for k, v in jobs.items())}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
