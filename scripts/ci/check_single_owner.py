#!/usr/bin/env python3
"""Verify single-owner @duyendojhs lock in CODEOWNERS, docs, .ai, workflows, and git commits."""
from __future__ import annotations
import argparse, os, re, subprocess, sys, tempfile
from pathlib import Path

OWNER = "duyendojhs"
ALLOWED_AUTHORS = {
    f"{OWNER} <duyendo.1603@gmail.com>",
    f"{OWNER} <90566863+duyendojhs@users.noreply.github.com>",
    "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>",
}
ALLOWED_COMMITTERS = ALLOWED_AUTHORS | {"GitHub <noreply@github.com>"}
ALLOWED_AUTHOR_INPUTS = ALLOWED_AUTHORS | {OWNER, "duyendo.1603@gmail.com"}
ALLOWED_DOC_EMAILS = {
    "duyendo.1603@gmail.com",
    "90566863+duyendojhs@users.noreply.github.com",
    "hello@kairem.com",
    "noreply@github.com",
}
HANDLE_RE = re.compile(r"(?<!\w)@([A-Za-z][A-Za-z0-9-]{1,38})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])")
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(?![A-Za-z0-9-]|\.[A-Za-z0-9])")
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
SCAN_SUFFIXES = {".md", ".yml", ".yaml", ".json", ".txt"}


def check_git_range(root: Path, git_range: str) -> list[str]:
    if not git_range or git_range.startswith("-"):
        return [f"invalid git range (cannot start with '-'): {git_range}"]
    res = subprocess.run(
        ["git", "-C", str(root), "log", "--format=%H%x1f%an <%ae>%x1f%cn <%ce>", git_range, "--"],
        capture_output=True, text=True, check=False,
    )
    if res.returncode != 0:
        return [f"git log failed for range '{git_range}': {res.stderr.strip() or res.stdout.strip()}"]
    lines = [raw for raw in res.stdout.splitlines() if raw.strip()]
    if not lines:
        return [f"empty git range (0 commits audited): {git_range}"]
    errs: list[str] = []
    for raw in lines:
        parts = raw.split("\x1f")
        if len(parts) != 3:
            errs.append(f"malformed git log line: {raw!r}"); continue
        sha, author, committer = parts
        if author not in ALLOWED_AUTHORS:
            errs.append(f"unauthorized commit author on {sha[:8]}: {author}")
        if committer not in ALLOWED_COMMITTERS:
            errs.append(f"unauthorized commit committer on {sha[:8]}: {committer}")
    return errs


def check_repo(root: Path, git_author: str | None = None, git_range: str | None = None) -> list[str]:
    errs: list[str] = []
    co = root / ".github/CODEOWNERS"
    if not co.is_file(): errs.append("missing .github/CODEOWNERS")
    else:
        owners = [t for r in co.read_text(encoding="utf-8").splitlines() if (ln := r.split("#", 1)[0].strip()) for t in ln.split()[1:]]
        if not owners: errs.append("empty CODEOWNERS (no owner entries)")
        errs.extend(f"unauthorized CODEOWNERS handle: {t}" for t in owners if t != f"@{OWNER}")

    targets = list(root.glob("*.md")) + [
        p for b in (root / "docs", root / ".github", root / ".ai") if b.is_dir()
        for p in b.rglob("*") if p.is_file() and p.suffix in SCAN_SUFFIXES
    ]
    for path in sorted(set(targets)):
        in_fence = False
        for i, ln in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if path.suffix == ".md" and ln.lstrip().startswith(("```", "~~~")):
                in_fence = not in_fence; continue
            if not in_fence:
                scan_ln = INLINE_CODE_RE.sub("", ln) if path.suffix == ".md" else ln
                errs.extend(f"{path.relative_to(root)}:{i}: unauthorized handle @{h}" for h in HANDLE_RE.findall(scan_ln) if h != OWNER)
                errs.extend(f"{path.relative_to(root)}:{i}: unauthorized email {em}" for em in EMAIL_RE.findall(scan_ln) if em.lower() not in ALLOWED_DOC_EMAILS)
    if git_author is not None and git_author.strip() not in ALLOWED_AUTHOR_INPUTS:
        errs.append(f"unauthorized git author: {git_author}")
    if git_range is not None:
        errs.extend(check_git_range(root, git_range))
    return errs


def run_self_tests() -> int:
    def run_case(co: str = "* @duyendojhs\n", doc: str = "Owner: @duyendojhs.\n```py\n@pytest.fixture\n```\n",
                 extra: dict[str, str] | None = None, author: str | None = OWNER) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / ".github").mkdir()
            (root / ".github/CODEOWNERS").write_text(co, encoding="utf-8")
            (root / "README.md").write_text(doc, encoding="utf-8")
            for rel, txt in (extra or {}).items():
                p = root / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(txt, encoding="utf-8")
            return check_repo(root, git_author=author)

    def run_git_case(an: str, ae: str, cn: str, ce: str, rev: str = "HEAD") -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            env = {**os.environ, "GIT_AUTHOR_NAME": an, "GIT_AUTHOR_EMAIL": ae, "GIT_COMMITTER_NAME": cn, "GIT_COMMITTER_EMAIL": ce}
            subprocess.run(["git", "init", "-q", str(r)], check=True, env=env)
            (r / "a.txt").write_text("1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(r), "add", "a.txt"], check=True, env=env)
            subprocess.run(["git", "-C", str(r), "-c", "commit.gpgsign=false", "-c", "core.hooksPath=", "commit", "-q", "-m", "init"], check=True, env=env)
            return check_git_range(r, rev)

    cases = [
        ("pos_single_owner", run_case(extra={".ai/ignore.bin": "@outsider\n"}), None),
        ("pos_md_inline_code_tag", run_case(doc="Avoid `@v4` or `@vN` tags; owner @duyendojhs.\n"), None),
        ("pos_github_merge_committer", run_git_case("duyendojhs", "90566863+duyendojhs@users.noreply.github.com", "GitHub", "noreply@github.com"), None),
        ("pos_dependabot_commit_author", run_git_case("dependabot[bot]", "49699333+dependabot[bot]@users.noreply.github.com", "GitHub", "noreply@github.com"), None),
        ("neg_foreign_codeowner", run_case(co="* @duyendojhs @outsider\n"), "unauthorized CODEOWNERS handle: @outsider"),
        ("neg_empty_codeowners", run_case(co="# only comment\n"), "empty CODEOWNERS"),
        ("neg_doc_handle_punct", run_case(doc="Owner: @outsider.\n"), "unauthorized handle @outsider"),
        ("neg_doc_handle_after_fence", run_case(doc="```py\n@pytest.fixture\n```\nOwner: @outsider\n"), "unauthorized handle @outsider"),
        ("neg_yaml_tilde_not_fence", run_case(extra={".github/w.yml": "~~~\nowner: @outsider\n"}), "unauthorized handle @outsider"),
        ("neg_doc_unauthorized_email", run_case(extra={".ai/skills/s/SKILL.md": "Mail outsider@evil.com.\n"}), "unauthorized email outsider@evil.com"),
        ("neg_ai_workflow_handle", run_case(extra={".ai/workflows/w.md": "Reviewer: @outsider\n"}), "unauthorized handle @outsider"),
        ("neg_ai_skill_handle", run_case(extra={".ai/skills/s/SKILL.md": "Contact @outsider.\n"}), "unauthorized handle @outsider"),
        ("neg_bad_git_author", run_case(author="other <o@x.com>"), "unauthorized git author"),
        ("neg_git_range_flag_inject", check_git_range(Path("."), "--all"), "cannot start with '-'"),
        ("neg_foreign_commit_author", run_git_case("outsider", "o@example.com", "duyendojhs", "duyendo.1603@gmail.com"), "unauthorized commit author"),
        ("neg_github_bot_as_author", run_git_case("GitHub", "noreply@github.com", "GitHub", "noreply@github.com"), "unauthorized commit author"),
        ("neg_foreign_committer", run_git_case("duyendojhs", "duyendo.1603@gmail.com", "outsider", "o@example.com"), "unauthorized commit committer"),
        ("neg_empty_git_range", run_git_case("duyendojhs", "duyendo.1603@gmail.com", "duyendojhs", "duyendo.1603@gmail.com", rev="HEAD..HEAD"), "empty git range (0 commits audited)"),
        ("neg_invalid_git_range", run_git_case("duyendojhs", "duyendo.1603@gmail.com", "duyendojhs", "duyendo.1603@gmail.com", rev="nonexistent..HEAD"), "git log failed"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Verify single-owner duyendojhs lock.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument("--git-author", default=None)
    p.add_argument("--git-range", default=None, help="Git revision range to audit commit authors/committers.")
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_repo(a.root, git_author=a.git_author, git_range=a.git_range)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: single-owner @duyendojhs lock verified.")
    return 1 if errs else 0


if __name__ == "__main__": sys.exit(main())
