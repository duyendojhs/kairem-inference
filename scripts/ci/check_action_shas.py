#!/usr/bin/env python3
"""Verify GitHub Actions workflow uses: references are pinned to 40-char hex SHAs."""
from __future__ import annotations
import argparse, re, sys, tempfile
from pathlib import Path

USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"#\s]+)['\"]?")
SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")

def check_dir(wf_dir: Path) -> list[str]:
    if not wf_dir.is_dir(): return []
    errs: list[str] = []
    for path in sorted(p for p in wf_dir.iterdir() if p.suffix in {".yml", ".yaml"} and p.is_file()):
        for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not raw.lstrip().startswith("#") and (m := USES_RE.match(raw)):
                ref = m.group(1)
                if not ref.startswith(("./", "docker://")) and not SHA_RE.match(ref):
                    errs.append(f"{path.name}:{i}: unpinned action '{ref}' (require 40-char hex SHA)")
    return errs

def run_self_tests() -> int:
    def run_case(yml: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); (p / "ci.yml").write_text(yml, encoding="utf-8")
            return check_dir(p)

    sha = "a" * 40
    cases = [
        ("pos_pinned_local_docker", run_case(f"steps:\n  - uses: actions/checkout@{sha} # v4\n  - uses: ./.github/a\n  - uses: docker://alpine:3.20\n"), None),
        ("neg_tag_v4", run_case("steps:\n  - uses: actions/checkout@v4\n"), "unpinned action 'actions/checkout@v4'"),
        ("neg_short_sha", run_case("steps:\n  - uses: actions/checkout@11bd719\n"), "unpinned action 'actions/checkout@11bd719'"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    p = argparse.ArgumentParser(description="Verify 40-char SHA pinning in GitHub workflows.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--dir", type=Path, default=Path(__file__).resolve().parents[2] / ".github/workflows")
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_dir(a.dir)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print(f"OK: action SHAs verified ({a.dir}).")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
