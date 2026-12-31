#!/usr/bin/env python3
"""Reject silent test skips in JUnit XML reports and source test suites (I-13)."""
from __future__ import annotations
import argparse, re, sys, tempfile, xml.etree.ElementTree as ET
from pathlib import Path

SKIP_RES = tuple(re.compile(p) for p in (r"#\[ignore\b", r"\.skip\(", r"pytest\.mark\.skip\b", r"pytest\.skip\(", r"\bxit\("))
EXTS, SKIP_DIRS = {".rs", ".py", ".ts", ".tsx", ".js", ".jsx"}, {".git", "node_modules", "target", ".venv"}

def check_junit(path: Path) -> list[str]:
    errs: list[str] = []
    for el in ET.parse(path).getroot().iter():
        if el.tag in {"testsuite", "testsuites"} and int(el.attrib.get("skipped", "0")) > 0:
            errs.append(f"{path.name}: JUnit reports skipped tests (skipped={el.attrib['skipped']})")
        elif el.tag == "skipped":
            errs.append(f"{path.name}: JUnit contains <skipped> testcase element")
    return errs

def scan_dir(base: Path) -> list[str]:
    if not base.is_dir(): return []
    errs: list[str] = []
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.suffix not in EXTS or any(d in SKIP_DIRS for d in p.parts): continue
        for i, ln in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if not ln.lstrip().startswith(("//", "# ")):
                errs.extend(f"{p.name}:{i}: forbidden skip pattern ({r.pattern})" for r in SKIP_RES if r.search(ln))
    return errs

def run_self_tests() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        r = Path(tmp); ok_d, bad_d = r / "ok", r / "bad"; ok_d.mkdir(); bad_d.mkdir()
        (r / "ok.xml").write_text('<testsuite tests="2" skipped="0"><testcase name="a"/></testsuite>', encoding="utf-8")
        (r / "bad.xml").write_text('<testsuite tests="2" skipped="1"><testcase name="a"><skipped/></testcase></testsuite>', encoding="utf-8")
        (ok_d / "t.rs").write_text("#[test]\nfn works() {}\n", encoding="utf-8")
        (bad_d / "t.rs").write_text("#[test]\n#[ignore]\nfn skipped() {}\n", encoding="utf-8")
        cases = [
            ("pos_clean_junit_and_src", check_junit(r / "ok.xml") + scan_dir(ok_d), None),
            ("neg_junit_skipped", check_junit(r / "bad.xml"), "JUnit reports skipped tests"),
            ("neg_rust_ignore", scan_dir(bad_d), "forbidden skip pattern"),
        ]
        res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
        for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
        return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    root = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description="Reject silent skips in JUnit XML or test code.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--junit", type=Path, action="append", default=[])
    p.add_argument("--scan", type=Path, action="append", default=[])
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = [e for jp in a.junit for e in check_junit(jp)] + [
        e for sd in (a.scan or [root / d for d in ("rust", "ml", "frontend", "tests")]) for e in scan_dir(sd)
    ]
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: zero silent skips detected.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
