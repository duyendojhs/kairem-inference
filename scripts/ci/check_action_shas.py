#!/usr/bin/env python3
"""Verify GitHub Actions uses: refs are pinned to 40-char SHAs or docker @sha256 digests."""
from __future__ import annotations
import argparse, re, sys, tempfile
from pathlib import Path

USES_RE = re.compile(r"(?:^|[\s{,-])uses\s*:\s*['\"]?([^'\",}\s]+)['\"]?")
SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
DOCKER_SHA_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")

def check_dirs(dirs: list[Path]) -> list[str]:
    errs: list[str] = []
    for d in dirs:
        if not d.is_dir(): continue
        for path in sorted(p for p in d.rglob("*") if p.suffix in {".yml", ".yaml"} and p.is_file()):
            for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                clean = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0]
                for m in USES_RE.finditer(clean):
                    ref = m.group(1)
                    if ref.startswith("./"): continue
                    if ref.startswith("docker://") and not DOCKER_SHA_RE.match(ref): errs.append(f"{path.name}:{i}: unpinned docker image '{ref}' (require @sha256:<64-hex>)")
                    elif not ref.startswith("docker://") and not SHA_RE.match(ref): errs.append(f"{path.name}:{i}: unpinned action '{ref}' (require 40-char hex SHA)")
    return errs

def run_self_tests() -> int:
    def run_case(yml: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); (p / "ci.yml").write_text(yml, encoding="utf-8")
            (p / "notes.txt").write_text("uses: actions/checkout@v4\n", encoding="utf-8")
            (p / "nested.yml").mkdir()
            return check_dirs([p])

    s40, s64 = "a" * 40, "b" * 64
    cases = [
        ("pos_pinned_all", run_case(f"steps:\n  - uses: actions/checkout@{s40} # v4\n  - uses: ./.github/a\n  - uses: docker://alpine@sha256:{s64}\n"), None),
        ("neg_quoted_v4", run_case('steps:\n  - uses: "actions/checkout@v4"\n'), "unpinned action 'actions/checkout@v4'"),
        ("neg_short_sha", run_case("steps:\n  - uses: actions/checkout@11bd719\n"), "unpinned action 'actions/checkout@11bd719'"),
        ("neg_reusable_main", run_case("jobs:\n  c:\n    uses: org/repo/.github/workflows/ci.yml@main\n"), "unpinned action 'org/repo/.github/workflows/ci.yml@main'"),
        ("neg_flow_map", run_case("steps:\n  - { name: x, uses: actions/setup-node@v4 }\n"), "unpinned action 'actions/setup-node@v4'"),
        ("neg_docker_latest", run_case("steps:\n  - uses: docker://alpine:latest\n"), "unpinned docker image 'docker://alpine:latest'"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    root = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description="Verify 40-char SHA pinning in GitHub workflows/actions.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--dir", type=Path, default=None)
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    dirs = [a.dir] if a.dir else [root / ".github/workflows", root / ".github/actions"]
    errs = check_dirs(dirs)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: action SHAs verified.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
