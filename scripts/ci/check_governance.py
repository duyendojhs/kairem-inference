#!/usr/bin/env python3
"""Verify required Kairem governance files and ADR-001..ADR-012 exist."""
from __future__ import annotations
import argparse, sys, tempfile
from pathlib import Path

REQUIRED = (
    "README.md", "AGENTS.md", ".ai/AGENTS.md", "PRIVACY.md", "SECURITY.md", "CONTRIBUTING.md",
    "compose.yml", "compose.prod.yml", "docs/BUILD-CONTRACT.md", "docs/HANDOFF.md",
    "docs/traceability.md", "docs/01-requirements/product-brief.md",
    "docs/02-architecture/architecture.md", "docs/adr/README.md",
)

def check_repo(root: Path) -> list[str]:
    errs = [f"missing required file: {r}" for r in REQUIRED if not (root / r).is_file()]
    adr_dir = root / "docs/adr"
    for n in range(1, 13):
        if not (adr_dir.is_dir() and any(p.is_file() for p in adr_dir.glob(f"ADR-{n:03d}-*.md"))):
            errs.append(f"missing ADR-{n:03d} file in docs/adr/")
    return errs

def run_self_tests() -> int:
    def run_case(skip_file: str | None = None, skip_adr: int | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = [r for r in REQUIRED if r != skip_file] + [f"docs/adr/ADR-{n:03d}-s.md" for n in range(1, 13) if n != skip_adr]
            for rel in paths:
                p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text("ok\n", encoding="utf-8")
            return check_repo(root)

    cases = [
        ("pos_complete", run_case(), None),
        ("neg_missing_contract", run_case(skip_file="docs/BUILD-CONTRACT.md"), "missing required file: docs/BUILD-CONTRACT.md"),
        ("neg_missing_adr012", run_case(skip_adr=12), "missing ADR-012"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    p = argparse.ArgumentParser(description="Verify Kairem governance files.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_repo(a.root)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: governance verified.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
