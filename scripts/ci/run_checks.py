#!/usr/bin/env python3
"""Single authoritative runner for Kairem CI self-tests, governance, and compose checks."""
from __future__ import annotations
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

SELF_TEST_SCRIPTS = (
    "check_governance.py",
    "check_invariants.py",
    "check_action_shas.py",
    "check_single_owner.py",
    "check_no_skips.py",
    "check_path_ownership.py",
    "check_docs_consistency.py",
    "check_ci_gate_logic.py",
    "verify_compose_env.py",
    "check_mutations.py",
    "check_pr_hygiene.py",
    "check_rust_boundaries.py",
)
GOVERNANCE_LIVE_SCRIPTS = (
    "check_governance.py", "check_invariants.py", "check_action_shas.py",
    "check_single_owner.py", "check_no_skips.py", "check_path_ownership.py",
    "check_docs_consistency.py",
)
COMPOSE_LIVE_SCRIPTS = ("verify_compose_env.py",)


def _unregistered(root: Path, scripts: tuple[str, ...]) -> list[str]:
    ci_dir = root / "scripts/ci"
    if not ci_dir.is_dir(): return []
    found = {p.name for p in ci_dir.glob("*.py") if p.name != "run_checks.py" and not p.name.startswith("_")}
    return [f"unregistered checker script: scripts/ci/{u}" for u in sorted(found - set(scripts))]


def validate_registry(root: Path, scripts: tuple[str, ...] = SELF_TEST_SCRIPTS, check_unreg: bool = True) -> list[str]:
    errs = _unregistered(root, scripts) if check_unreg else []
    for name in scripts:
        p = root / "scripts/ci" / name
        if not p.is_file():
            errs.append(f"missing script: scripts/ci/{name}"); continue
        res = subprocess.run([sys.executable, str(p), "--self-test"], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            tail = " | ".join((res.stderr or res.stdout).strip().splitlines()[-3:])
            errs.append(f"self-test failed: scripts/ci/{name} (exit={res.returncode}" + (f": {tail})" if tail else ")"))
    return errs


def run_mode(root: Path, mode: str, st_scripts: tuple[str, ...] = SELF_TEST_SCRIPTS) -> int:
    if mode in {"self-test-only", "all"} and (unreg := _unregistered(root, st_scripts)):
        print("\n".join(f"ERROR: {e}" for e in unreg), file=sys.stderr); return 1
    steps: list[tuple[str, tuple[str, ...]]] = []
    if mode in {"self-test-only", "all"}: steps.extend((s, ("--self-test",)) for s in st_scripts)
    if mode in {"governance", "all"}: steps.extend((s, ()) for s in GOVERNANCE_LIVE_SCRIPTS)
    if mode in {"compose", "all"}: steps.extend((s, ()) for s in COMPOSE_LIVE_SCRIPTS)
    if mode == "mutation": steps.append(("check_mutations.py", ("--min-score", "80")))
    for name, extra in steps:
        p = root / "scripts/ci" / name
        if not p.is_file(): print(f"ERROR: missing script: scripts/ci/{name}", file=sys.stderr); return 1
        print(f"==> scripts/ci/{name}" + (f" {' '.join(extra)}" if extra else ""), flush=True)
        res = subprocess.run([sys.executable, str(p), *extra], check=False)
        if res.returncode != 0: return res.returncode
    print(f"ALL CHECKS PASSED (--mode {mode}).")
    return 0


def run_self_tests(root: Path) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp); (t / "scripts/ci").mkdir(parents=True)
        (t / "scripts/ci/ok.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
        (t / "scripts/ci/bad.py").write_text("import sys; sys.stderr.write('boom\\n'); sys.exit(7)\n", encoding="utf-8")
        flag = t / "ran.flag"
        (t / "scripts/ci/after.py").write_text(f"from pathlib import Path; Path({str(flag)!r}).write_text('x')\n", encoding="utf-8")
        rc_ff = run_mode(t, "self-test-only", st_scripts=("ok.py", "bad.py", "after.py"))
        ff_errs = [] if (rc_ff == 7 and not flag.exists()) else [f"expected fail-fast rc=7, got {rc_ff}"]
        cases = [
            ("pos_registry_all_selftests", validate_registry(root), None),
            ("neg_missing_script", validate_registry(t, ("ok.py", "missing.py"), check_unreg=False), "missing script: scripts/ci/missing.py"),
            ("neg_failing_selftest", validate_registry(t, ("bad.py",), check_unreg=False), "boom"),
            ("neg_unregistered_script", validate_registry(t, ("ok.py",), check_unreg=True), "unregistered checker script: scripts/ci/bad.py"),
            ("pos_run_mode_fail_fast", ff_errs, None),
        ]
        res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
        for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
        return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Run Kairem CI checks from a single source of truth.")
    p.add_argument("--mode", choices=("self-test-only", "governance", "compose", "mutation", "all"), default="all")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    return run_self_tests(a.root) if a.self_test else run_mode(a.root, a.mode)


if __name__ == "__main__": sys.exit(main())
