#!/usr/bin/env python3
"""Single authoritative runner for Kairem CI self-tests, governance, and compose checks."""
from __future__ import annotations
import argparse, subprocess, sys, tempfile
from pathlib import Path

SELF_TEST_SCRIPTS = (
    "check_governance.py", "check_invariants.py", "check_action_shas.py",
    "check_single_owner.py", "check_no_skips.py", "check_path_ownership.py",
    "check_docs_consistency.py", "check_ci_gate_logic.py", "verify_compose_env.py",
)
GOVERNANCE_LIVE_SCRIPTS = (
    "check_governance.py", "check_invariants.py", "check_action_shas.py",
    "check_single_owner.py", "check_no_skips.py", "check_path_ownership.py",
    "check_docs_consistency.py",
)
COMPOSE_LIVE_SCRIPTS = ("verify_compose_env.py",)


def validate_registry(root: Path, scripts: tuple[str, ...] = SELF_TEST_SCRIPTS) -> list[str]:
    errs: list[str] = []
    for name in scripts:
        p = root / "scripts/ci" / name
        if not p.is_file():
            errs.append(f"missing script: scripts/ci/{name}")
            continue
        res = subprocess.run([sys.executable, str(p), "--self-test"], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            errs.append(f"self-test failed: scripts/ci/{name} (exit={res.returncode})")
    return errs


def run_mode(root: Path, mode: str) -> int:
    steps: list[tuple[str, tuple[str, ...]]] = []
    if mode in {"self-test-only", "all"}:
        steps.extend((s, ("--self-test",)) for s in SELF_TEST_SCRIPTS)
    if mode in {"governance", "all"}:
        steps.extend((s, ()) for s in GOVERNANCE_LIVE_SCRIPTS)
    if mode in {"compose", "all"}:
        steps.extend((s, ()) for s in COMPOSE_LIVE_SCRIPTS)
    for name, extra in steps:
        p = root / "scripts/ci" / name
        if not p.is_file():
            print(f"ERROR: missing script: scripts/ci/{name}", file=sys.stderr)
            return 1
        print(f"==> scripts/ci/{name}" + (f" {' '.join(extra)}" if extra else ""), flush=True)
        res = subprocess.run([sys.executable, str(p), *extra], check=False)
        if res.returncode != 0:
            return res.returncode
    print(f"ALL CHECKS PASSED (--mode {mode}).")
    return 0


def run_self_tests(root: Path) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "scripts/ci").mkdir(parents=True)
        (t / "scripts/ci/ok.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        (t / "scripts/ci/bad.py").write_text("import sys; sys.exit(1)\n", encoding="utf-8")
        cases = [
            ("pos_registry_all_selftests", validate_registry(root), None),
            ("neg_missing_script", validate_registry(t, ("ok.py", "missing.py")), "missing script: scripts/ci/missing.py"),
            ("neg_failing_selftest", validate_registry(t, ("bad.py",)), "self-test failed: scripts/ci/bad.py"),
        ]
        res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
        for n, ok, cnt in res:
            print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
        return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Run Kairem CI checks from a single source of truth.")
    p.add_argument("--mode", choices=("self-test-only", "governance", "compose", "all"), default="all")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    return run_self_tests(a.root) if a.self_test else run_mode(a.root, a.mode)


if __name__ == "__main__":
    sys.exit(main())
