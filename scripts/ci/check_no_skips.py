#!/usr/bin/env python3
"""Reject silent test skips in JUnit XML reports and source test suites (I-13)."""
from __future__ import annotations
import argparse, re, sys, tempfile, xml.etree.ElementTree as ET
from pathlib import Path

SKIP_RES = tuple(re.compile(p) for p in (
    r"#\[\s*ignore\b", r"#\[\s*cfg_attr\([^]]*\bignore\b",
    r"pytest\.mark\.(?:skip|skipif|xfail)\b", r"pytest\.skip\s*\(", r"unittest\.skip\w*", r"\.skipTest\s*\(",
    r"\.(?:skip|fixme|only)\s*(?:\(|\.each\s*\()", r"\bx(?:it|test|describe)\s*\(",
))
EXTS, SKIP_DIRS = {".rs", ".py", ".ts", ".tsx", ".js", ".jsx"}, {".git", "node_modules", "target", ".venv"}
XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

def _to_int(val: str | None) -> int:
    return int(s) if (s := (val or "").strip()).isdigit() else 0

def check_junit(path: Path) -> list[str]:
    raw = path.read_text(encoding="utf-8")
    if XML_DTD_RE.search(raw):
        return [f"{path.name}: forbidden XML DOCTYPE/ENTITY declaration"]
    errs: list[str] = []
    for el in ET.fromstring(raw).iter():  # nosec B314 - DOCTYPE/ENTITY blocked above; local CI JUnit XML only
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in {"testsuite", "testsuites"}:
            if _to_int(el.attrib.get("skipped")) > 0: errs.append(f"{path.name}: JUnit reports skipped tests (skipped={el.attrib['skipped']})")
            if "tests" in el.attrib and _to_int(el.attrib.get("tests")) <= 0: errs.append(f"{path.name}: JUnit reports empty test suite (tests={el.attrib['tests']})")
        elif tag == "skipped": errs.append(f"{path.name}: JUnit contains <skipped> testcase element")
    return errs

def scan_dir(base: Path, must_exist: bool = False) -> list[str]:
    if not base.is_dir():
        return [f"scan directory does not exist: {base}"] if must_exist else []
    errs: list[str] = []
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.suffix not in EXTS or any(d in SKIP_DIRS for d in p.parts): continue
        for i, ln in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if not ln.lstrip().startswith(("//", "# ")):
                errs.extend(f"{p.name}:{i}: forbidden skip pattern ({r.pattern})" for r in SKIP_RES if r.search(ln))
    return errs

def run_self_tests() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        r = Path(tmp)
        def mk(name: str, text: str) -> Path:
            p = r / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text, encoding="utf-8"); return p
        ok_x = mk("ok.xml", '<testsuite tests="2" skipped="0"><testcase name="a"/></testsuite>')
        bad_s = mk("bad_s.xml", '<ns:testsuite xmlns:ns="u" tests="2" skipped="1"><ns:testcase name="a"><ns:skipped/></ns:testcase></ns:testsuite>')
        bad_0 = mk("bad_0.xml", '<testsuite tests="0" skipped=""></testsuite>')
        bad_xxe = mk("bad_xxe.xml", '<!DOCTYPE x [<!ENTITY e "x">]><testsuite tests="1" skipped="0"/>')
        mk("ok/t.rs", "#[test]\nfn works() {}\n"); mk("ok/notes.txt", "#[ignore]\n"); mk("ok/target/t.rs", "#[ignore]\n")
        mk("rs_ign/t.rs", "#[test]\n#[ignore]\nfn s() {}\n")
        mk("rs_cfg/t.rs", '#[cfg_attr(feature = "x", ignore)]\nfn s() {}\n'); mk("py_sk/t.py", '@pytest.mark.skipif(True, reason="x")\ndef test_x(): pass\n')
        mk("js_xt/t.ts", 'xtest("skipped", () => {});\n')
        cases = [
            ("pos_clean", check_junit(ok_x) + scan_dir(r / "ok"), None),
            ("neg_junit_skipped", check_junit(bad_s), "JUnit reports skipped tests"),
            ("neg_junit_empty", check_junit(bad_0), "JUnit reports empty test suite"),
            ("neg_junit_xxe", check_junit(bad_xxe), "forbidden XML DOCTYPE/ENTITY"),
            ("neg_rust_ignore", scan_dir(r / "rs_ign"), "forbidden skip pattern"),
            ("neg_rust_cfg_attr", scan_dir(r / "rs_cfg"), "forbidden skip pattern"),
            ("neg_py_skipif", scan_dir(r / "py_sk"), "forbidden skip pattern"),
            ("neg_js_xtest", scan_dir(r / "js_xt"), "forbidden skip pattern"),
            ("neg_missing_scan_dir", scan_dir(r / "missing_dir", must_exist=True), "scan directory does not exist"),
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
    errs = [e for jp in a.junit for e in check_junit(jp)] + (
        [e for sd in a.scan for e in scan_dir(sd, must_exist=True)]
        if a.scan else
        [e for d in ("rust", "ml", "frontend", "tests") for e in scan_dir(root / d)]
    )
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: zero silent skips detected.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
