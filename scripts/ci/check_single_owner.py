#!/usr/bin/env python3
"""Verify single-owner @duyendojhs lock in CODEOWNERS, docs, workflows, and git author."""
from __future__ import annotations
import argparse, re, sys, tempfile
from pathlib import Path

OWNER = "duyendojhs"
ALLOWED_AUTHORS = {OWNER, "duyendo.1603@gmail.com", f"{OWNER} <duyendo.1603@gmail.com>"}
HANDLE_RE = re.compile(r"(?<!\w)@([A-Za-z][A-Za-z0-9-]{1,38})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")

def check_repo(root: Path, git_author: str | None = None) -> list[str]:
    errs: list[str] = []
    co = root / ".github/CODEOWNERS"
    if not co.is_file(): errs.append("missing .github/CODEOWNERS")
    else:
        owners = [t for r in co.read_text(encoding="utf-8").splitlines() if (ln := r.split("#", 1)[0].strip()) for t in ln.split()[1:]]
        if not owners: errs.append("empty CODEOWNERS (no owner entries)")
        errs.extend(f"unauthorized CODEOWNERS handle: {t}" for t in owners if t != f"@{OWNER}")

    targets = list(root.glob("*.md")) + [p for p in (root / ".ai/AGENTS.md", root / "docs/04-quality/invariant-matrix.json") if p.is_file()] + [
        p for b in (root / "docs", root / ".github") if b.is_dir()
        for p in b.rglob("*") if p.is_file() and p.suffix in {".md", ".yml", ".yaml"}
    ]
    for path in sorted(set(targets)):
        in_fence = False
        for i, ln in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if path.suffix == ".md" and ln.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence; continue
            if not in_fence:
                scan_ln = INLINE_CODE_RE.sub("", ln) if path.suffix == ".md" else ln
                errs.extend(f"{path.relative_to(root)}:{i}: unauthorized handle @{h}" for h in HANDLE_RE.findall(scan_ln) if h != OWNER)
    if git_author is not None and git_author.strip() not in ALLOWED_AUTHORS:
        errs.append(f"unauthorized git author: {git_author}")
    return errs

def run_self_tests() -> int:
    def run_case(co: str, doc: str = "Owner: @duyendojhs.\n```py\n@pytest.fixture\n```\n", author: str | None = OWNER) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / ".github").mkdir()
            (root / ".github/CODEOWNERS").write_text(co, encoding="utf-8")
            (root / "README.md").write_text(doc, encoding="utf-8")
            return check_repo(root, git_author=author)

    cases = [
        ("pos_single_owner", run_case("* @duyendojhs\n"), None),
        ("pos_md_inline_code_tag", run_case("* @duyendojhs\n", doc="Avoid `@v4` or `@vN` tags; owner @duyendojhs.\n"), None),
        ("neg_foreign_codeowner", run_case("* @duyendojhs @outsider\n"), "unauthorized CODEOWNERS handle: @outsider"),
        ("neg_empty_codeowners", run_case("# only comment\n"), "empty CODEOWNERS"),
        ("neg_doc_handle_punct", run_case("* @duyendojhs\n", doc="Owner: @outsider.\n"), "unauthorized handle @outsider"),
        ("neg_bad_git_author", run_case("* @duyendojhs\n", author="other <o@x.com>"), "unauthorized git author"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    p = argparse.ArgumentParser(description="Verify single-owner duyendojhs lock.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument("--git-author", default=None)
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_repo(a.root, git_author=a.git_author)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: single-owner @duyendojhs lock verified.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
