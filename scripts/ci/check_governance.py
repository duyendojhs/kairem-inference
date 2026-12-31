#!/usr/bin/env python3
"""Verify required Kairem governance, CI, skill, license, hook, and ADR files exist and are non-empty."""
from __future__ import annotations
import argparse, sys, tempfile
from pathlib import Path

REQUIRED = (
    "README.md", "LICENSE", ".editorconfig", ".gitattributes", ".githooks/pre-push",
    "AGENTS.md", ".ai/AGENTS.md", ".ai/ownership.json", ".ai/workflows/org-20-agents.md",
    "PRIVACY.md", "SECURITY.md", "CONTRIBUTING.md", "compose.yml", "compose.prod.yml",
    ".github/workflows/ci.yml", ".github/workflows/security.yml", ".github/workflows/nightly.yml", ".github/dependabot.yml",
    "docs/BUILD-CONTRACT.md", "docs/HANDOFF.md", "docs/traceability.md",
    "docs/01-requirements/product-brief.md", "docs/02-architecture/architecture.md", "docs/02-architecture/threat-model.md",
    "docs/04-quality/invariant-matrix.json", "docs/04-quality/test-strategy.md", "docs/04-quality/s0-review-log.md",
    "docs/adr/README.md", "scripts/verify.sh", "scripts/verify.ps1", "scripts/ci/run_checks.py",
)


def check_repo(root: Path) -> list[str]:
    errs: list[str] = []
    for rel in REQUIRED:
        p = root / rel
        if not p.is_file():
            errs.append(f"missing required file: {rel}")
        elif not p.read_text(encoding="utf-8", errors="ignore").strip():
            errs.append(f"empty required file: {rel}")
    lic = root / "LICENSE"
    if lic.is_file():
        txt = lic.read_text(encoding="utf-8", errors="ignore")
        if "Apache License" not in txt or "Version 2.0" not in txt:
            errs.append("corrupted LICENSE: must contain 'Apache License' and 'Version 2.0'")
    skills_dir = root / ".ai/skills"
    skill_files = sorted(p for p in skills_dir.glob("*/SKILL.md") if p.is_file()) if skills_dir.is_dir() else []
    if not skill_files:
        errs.append("no skill playbooks found under .ai/skills/*/SKILL.md")
    else:
        for sf in skill_files:
            if not sf.read_text(encoding="utf-8", errors="ignore").strip():
                errs.append(f"empty skill playbook: {sf.relative_to(root).as_posix()}")
    adr_dir = root / "docs/adr"
    for n in range(1, 13):
        matches = sorted(p for p in adr_dir.glob(f"ADR-{n:03d}-*.md") if p.is_file()) if adr_dir.is_dir() else []
        if not matches:
            errs.append(f"missing ADR-{n:03d} file in docs/adr/")
        elif not matches[0].read_text(encoding="utf-8", errors="ignore").strip():
            errs.append(f"empty ADR-{n:03d} file in docs/adr/")
    return errs


def run_self_tests() -> int:
    def run_case(skip_file: str | None = None, skip_adr: int | None = None,
                 skills: tuple[str, ...] = ("custom-skill",), overrides: dict[str, str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = ([r for r in REQUIRED if r != skip_file]
                     + [f".ai/skills/{s}/SKILL.md" for s in skills]
                     + [f"docs/adr/ADR-{n:03d}-s.md" for n in range(1, 13) if n != skip_adr])
            for rel in paths:
                p = root / rel; p.parent.mkdir(parents=True, exist_ok=True)
                content = (overrides or {}).get(rel, "Apache License\nVersion 2.0\n" if rel == "LICENSE" else "ok\n")
                p.write_text(content, encoding="utf-8")
            return check_repo(root)

    cases = [
        ("pos_complete", run_case(), None),
        ("neg_missing_contract", run_case(skip_file="docs/BUILD-CONTRACT.md"), "missing required file: docs/BUILD-CONTRACT.md"),
        ("neg_missing_ci_yml", run_case(skip_file=".github/workflows/ci.yml"), "missing required file: .github/workflows/ci.yml"),
        ("neg_no_skills", run_case(skills=()), "no skill playbooks found under .ai/skills/*/SKILL.md"),
        ("neg_empty_skill", run_case(overrides={".ai/skills/custom-skill/SKILL.md": "   \n"}), "empty skill playbook: .ai/skills/custom-skill/SKILL.md"),
        ("neg_corrupted_license", run_case(overrides={"LICENSE": "Apache License\nVersion 1.1\n"}), "corrupted LICENSE"),
        ("neg_empty_file", run_case(overrides={"README.md": "   \n"}), "empty required file: README.md"),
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
