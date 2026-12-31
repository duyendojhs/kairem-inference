#!/usr/bin/env python3
"""AST mutation testing gate for Kairem CI guard scripts (stdlib only)."""
from __future__ import annotations

import argparse
import ast
import copy
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

DEFAULT_TARGETS = (
    "check_governance.py",
    "check_invariants.py",
    "check_action_shas.py",
    "check_single_owner.py",
    "check_no_skips.py",
    "check_path_ownership.py",
    "check_docs_consistency.py",
    "check_ci_gate_logic.py",
    "verify_compose_env.py",
    "check_pr_hygiene.py",
    "check_rust_boundaries.py",
)
SKIP_FUNCS = frozenset({"run_self_tests", "main"})
CMP_SWAPS: dict[type[ast.cmpop], tuple[type[ast.cmpop], str]] = {
    ast.Eq: (ast.NotEq, "== -> !="),
    ast.NotEq: (ast.Eq, "!= -> =="),
    ast.Lt: (ast.LtE, "< -> <="),
    ast.LtE: (ast.Lt, "<= -> <"),
    ast.Gt: (ast.GtE, "> -> >="),
    ast.GtE: (ast.Gt, ">= -> >"),
    ast.In: (ast.NotIn, "in -> not in"),
    ast.NotIn: (ast.In, "not in -> in"),
    ast.Is: (ast.IsNot, "is -> is not"),
    ast.IsNot: (ast.Is, "is not -> is"),
}
BOOL_SWAPS: dict[type[ast.boolop], tuple[type[ast.boolop], str]] = {
    ast.And: (ast.Or, "and -> or"),
    ast.Or: (ast.And, "or -> and"),
}


def _is_main_guard(node: ast.If) -> bool:
    t = node.test
    return (
        isinstance(t, ast.Compare)
        and len(t.ops) == 1
        and isinstance(t.ops[0], ast.Eq)
        and isinstance(t.left, ast.Name)
        and t.left.id == "__name__"
        and len(t.comparators) == 1
        and isinstance(t.comparators[0], ast.Constant)
        and t.comparators[0].value == "__main__"
    )


class _Mutator(ast.NodeTransformer):
    """Collect mutation sites (target_id=None) or apply a single mutation (target_id=int)."""

    def __init__(self, target_id: int | None = None) -> None:
        self.target_id = target_id
        self.count = 0
        self.sites: list[tuple[int, int, str]] = []
        self._bool_ctx = 0
        self._kw_depth = 0

    def _hit(self, lineno: int, desc: str) -> bool:
        idx = self.count
        self.count += 1
        if self.target_id is None:
            self.sites.append((idx, lineno, desc))
            return False
        return idx == self.target_id

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        return node if node.name in SKIP_FUNCS else self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        return node if node.name in SKIP_FUNCS else self.generic_visit(node)

    def visit_If(self, node: ast.If) -> ast.AST:
        if _is_main_guard(node):
            return node
        self._bool_ctx += 1
        node.test = self.visit(node.test)
        self._bool_ctx -= 1
        node.body = [self.visit(stmt) for stmt in node.body]
        node.orelse = [self.visit(stmt) for stmt in node.orelse]
        return node

    def visit_Return(self, node: ast.Return) -> ast.AST:
        if node.value is not None:
            self._bool_ctx += 1
            node.value = self.visit(node.value)
            self._bool_ctx -= 1
        return node

    def visit_keyword(self, node: ast.keyword) -> ast.AST:
        self._kw_depth += 1
        node.value = self.visit(node.value)
        self._kw_depth -= 1
        return node

    def visit_Compare(self, node: ast.Compare) -> ast.AST:
        node = self.generic_visit(node)
        if len(node.ops) == 1 and type(node.ops[0]) in CMP_SWAPS:
            new_cls, desc = CMP_SWAPS[type(node.ops[0])]
            if self._hit(getattr(node, "lineno", 0), desc):
                node.ops[0] = new_cls()
        return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        node = self.generic_visit(node)
        if type(node.op) in BOOL_SWAPS:
            new_cls, desc = BOOL_SWAPS[type(node.op)]
            if self._hit(getattr(node, "lineno", 0), desc):
                node.op = new_cls()
        return node

    def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
        node = self.generic_visit(node)
        if isinstance(node.op, ast.Not) and self._hit(getattr(node, "lineno", 0), "not X -> X"):
            return node.operand
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, bool) and self._bool_ctx > 0 and self._kw_depth == 0:
            desc = "True -> False" if node.value else "False -> True"
            if self._hit(getattr(node, "lineno", 0), desc):
                node.value = not node.value
        return node


def _eval_mutant(task: tuple[str, int, str, str, int]) -> tuple[str, int, str, bool]:
    label, lineno, desc, mutated_src, timeout = task
    with tempfile.TemporaryDirectory() as tmp:
        mp = Path(tmp) / "mutant.py"
        mp.write_text(mutated_src, encoding="utf-8")
        try:
            res = subprocess.run(
                [sys.executable, str(mp), "--self-test"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            killed = res.returncode != 0
        except subprocess.TimeoutExpired:
            killed = True
    return label, lineno, desc, killed


def run_mutations(targets: list[Path], min_score: float = 80.0, timeout: int = 12, quiet: bool = False) -> tuple[list[str], dict[str, tuple[int, int]]]:
    errs: list[str] = []
    tasks: list[tuple[str, int, str, str, int]] = []
    stats: dict[str, list[int]] = {}
    for path in targets:
        label = path.name
        if not path.is_file():
            errs.append(f"missing target script: {path}")
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            errs.append(f"{label}: SyntaxError: {exc}")
            continue
        collector = _Mutator(target_id=None)
        collector.visit(tree)
        if not collector.sites:
            errs.append(f"{label}: generated 0 mutants")
            continue
        stats[label] = [0, len(collector.sites)]
        for site_id, lineno, desc in collector.sites:
            cloned = copy.deepcopy(tree)
            mutated = _Mutator(target_id=site_id).visit(cloned)
            ast.fix_missing_locations(mutated)
            tasks.append((label, lineno, desc, ast.unparse(mutated), timeout))

    survivors: list[str] = []
    if tasks:
        workers = min(os.cpu_count() or 4, 8, len(tasks))
        with ProcessPoolExecutor(max_workers=workers) as pool:
            for label, lineno, desc, killed in pool.map(_eval_mutant, tasks):
                if killed:
                    stats[label][0] += 1
                else:
                    survivors.append(f"SURVIVED: {label}:{lineno}: {desc}")

    total_k = sum(v[0] for v in stats.values())
    total_n = sum(v[1] for v in stats.values())
    pct = (100.0 * total_k / total_n) if total_n else 0.0
    if not quiet:
        for label, (k, n) in stats.items():
            print(f"[mutants] {label}: {k}/{n} ({100.0 * k / n:.1f}%)")
        for s in survivors:
            print(s)
        print(f"TOTAL: {total_k}/{total_n} ({pct:.1f}%) (min_score={min_score:.1f}%)")
    if total_n == 0 or pct < min_score:
        errs.append(f"mutation kill score {pct:.1f}% is below threshold {min_score:.1f}%")
        errs.extend(survivors)
    return errs, {k: (v[0], v[1]) for k, v in stats.items()}


def run_self_tests() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        r = Path(tmp)
        strong = r / "strong.py"
        strong.write_text(
            "import sys\n"
            "def is_small(x: int) -> bool:\n"
            "    return x < 5\n"
            "def run_self_tests() -> int:\n"
            "    return 0 if (is_small(4) and not is_small(5) and not is_small(6)) else 1\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(run_self_tests())\n",
            encoding="utf-8",
        )
        weak = r / "weak.py"
        weak.write_text(
            "import sys\n"
            "def is_small(x: int) -> bool:\n"
            "    return x < 5\n"
            "def run_self_tests() -> int:\n"
            "    return 0 if (is_small(1) and not is_small(10)) else 1\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(run_self_tests())\n",
            encoding="utf-8",
        )
        bad = r / "bad_syntax.py"
        bad.write_text("def broken(:\n", encoding="utf-8")

        e_strong, st_strong = run_mutations([strong], min_score=80.0, quiet=True)
        e_weak, _ = run_mutations([weak], min_score=80.0, quiet=True)
        e_bad, _ = run_mutations([bad], min_score=80.0, quiet=True)
        cases = [
            ("pos_strong_tests", e_strong if st_strong.get("strong.py") == (1, 1) else ["expected 1/1 kill"], None),
            ("neg_boundary_survivor", e_weak, "SURVIVED:"),
            ("neg_syntax_error", e_bad, "SyntaxError"),
        ]
        res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
        for n, ok, cnt in res:
            print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
        return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Run AST mutation testing on Kairem CI guard scripts.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--min-score", type=float, default=80.0)
    parser.add_argument("--timeout", type=int, default=12)
    parser.add_argument("--target", type=Path, action="append", default=[])
    args = parser.parse_args()
    if args.self_test:
        return run_self_tests()
    targets = args.target or [root / "scripts/ci" / name for name in DEFAULT_TARGETS]
    errs, _ = run_mutations(targets, min_score=args.min_score, timeout=args.timeout)
    if errs:
        print(f"ERROR: {errs[0]}", file=sys.stderr)
        return 1
    print("OK: mutation gate passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
