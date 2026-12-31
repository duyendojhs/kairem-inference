#!/usr/bin/env python3
"""Verify cross-document consistency across ADRs, traceability, architecture, ownership, and skills."""
from __future__ import annotations
import argparse, re, sys, tempfile
from pathlib import Path

INV_RE, ADR_RE = re.compile(r"\bI-\d{2}\b"), re.compile(r"\bADR-\d{3}\b")
CRATE_RE = re.compile(r"\bkairem-[a-z][a-z0-9-]*[a-z0-9]\b(?!-\{|\*)")


def _check_skill_yaml(path: Path, rel: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        return [f"{rel}: missing opening '---' YAML frontmatter"]
    try: end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration: return [f"{rel}: missing closing '---' YAML frontmatter"]
    errs, keys = [], {}
    for ln in lines[1:end]:
        s = ln.strip()
        if not s or s.startswith("#"): continue
        if ":" not in s: errs.append(f"{rel}: invalid frontmatter line '{s}'"); continue
        k, v = (part.strip() for part in s.split(":", 1))
        keys[k] = v
        quoted = len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'"))
        if v and not quoted and ": " in v:
            errs.append(f"{rel}: unquoted ': ' in YAML scalar for '{k}'")
    for req in ("name", "description"):
        if not keys.get(req, "").strip("\"'").strip(): errs.append(f"{rel}: missing required frontmatter key '{req}'")
    return errs


def check_repo(root: Path) -> list[str]:
    req = ("docs/BUILD-CONTRACT.md", "docs/adr/README.md", "docs/traceability.md",
           "docs/02-architecture/architecture.md", ".ai/ownership.json", ".ai/workflows/org-20-agents.md")
    if missing := [f"missing {r}" for r in req if not (root / r).is_file()]:
        return missing
    errs: list[str] = []
    contract_invs = set(INV_RE.findall((root / "docs/BUILD-CONTRACT.md").read_text(encoding="utf-8")))
    readme_map: dict[str, set[str]] = {}
    for ln in (root / "docs/adr/README.md").read_text(encoding="utf-8").splitlines():
        if ln.lstrip().startswith("|") and (m := ADR_RE.search(ln)): readme_map[m.group(0)] = set(INV_RE.findall(ln))
    for n in range(1, 13):
        aid = f"ADR-{n:03d}"
        matches = sorted((root / "docs/adr").glob(f"{aid}-*.md"))
        if not matches: errs.append(f"missing {aid} file"); continue
        text = matches[0].read_text(encoding="utf-8")
        lm = re.search(r"Linked Invariants.*", text)
        f_invs = set(INV_RE.findall(lm.group(0))) if lm else set()
        r_invs = readme_map.get(aid, set())
        if not f_invs or f_invs != r_invs:
            errs.append(f"{aid} Linked Invariants mismatch: file={sorted(f_invs)} readme={sorted(r_invs)}")
    trace_txt = (root / "docs/traceability.md").read_text(encoding="utf-8")
    trace_adrs, trace_invs = set(ADR_RE.findall(trace_txt)), set(INV_RE.findall(trace_txt))
    errs.extend(f"docs/traceability.md missing ADR-{n:03d}" for n in range(1, 13) if f"ADR-{n:03d}" not in trace_adrs)
    errs.extend(f"docs/traceability.md missing {i}" for i in sorted(contract_invs - trace_invs))
    skills = sorted((root / ".ai/skills").glob("*/SKILL.md")) if (root / ".ai/skills").is_dir() else []
    inv_sources = sorted((root / "docs/adr").glob("*.md")) + [root / "docs/traceability.md"] + skills
    for p in inv_sources:
        if unk := sorted(set(INV_RE.findall(p.read_text(encoding="utf-8"))) - contract_invs):
            errs.append(f"{p.relative_to(root)}: unknown invariant ID(s): {', '.join(unk)}")
    arch_crates = set(CRATE_RE.findall((root / "docs/02-architecture/architecture.md").read_text(encoding="utf-8")))
    for rel in (".ai/ownership.json", ".ai/workflows/org-20-agents.md"):
        for c in sorted(set(CRATE_RE.findall((root / rel).read_text(encoding="utf-8"))) - arch_crates):
            errs.append(f"{rel}: phantom crate not in architecture.md: {c}")
    for sp in skills:
        errs.extend(_check_skill_yaml(sp, sp.relative_to(root)))
    return errs


def run_self_tests() -> int:
    def run_case(adr1_inv: str = "I-01", skill_body: str = "Use I-01.\n", org_txt: str = "`kairem-ir`\n", skill_desc: str = '"Valid: ok"') -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            for d in ("docs/adr", "docs/02-architecture", ".ai/workflows", ".ai/skills/demo"): (r / d).mkdir(parents=True)
            invs = [f"I-{n:02d}" for n in range(1, 20)]
            (r / "docs/BUILD-CONTRACT.md").write_text(" ".join(invs), encoding="utf-8")
            (r / "docs/02-architecture/architecture.md").write_text("`kairem-ir`\n", encoding="utf-8")
            (r / ".ai/ownership.json").write_text('{"paths": ["rust/crates/kairem-ir/**"]}\n', encoding="utf-8")
            (r / ".ai/workflows/org-20-agents.md").write_text(org_txt, encoding="utf-8")
            rows = []
            for n in range(1, 13):
                inv = adr1_inv if n == 1 else "I-01"
                (r / f"docs/adr/ADR-{n:03d}-x.md").write_text(f"- **Linked Invariants:** `{inv}`\n", encoding="utf-8")
                rows.append(f"| [ADR-{n:03d}](ADR-{n:03d}-x.md) | `I-01` |")
            (r / "docs/adr/README.md").write_text("\n".join(rows), encoding="utf-8")
            (r / "docs/traceability.md").write_text(" ".join(f"ADR-{n:03d}" for n in range(1, 13)) + " " + " ".join(invs), encoding="utf-8")
            (r / ".ai/skills/demo/SKILL.md").write_text(f"---\nname: demo\ndescription: {skill_desc}\n---\n{skill_body}", encoding="utf-8")
            return check_repo(r)

    cases = [
        ("pos_all_consistent", run_case(), None),
        ("neg_adr_readme_mismatch", run_case(adr1_inv="I-02"), "ADR-001 Linked Invariants mismatch"),
        ("neg_unknown_invariant", run_case(skill_body="Checks I-99.\n"), "unknown invariant ID(s): I-99"),
        ("neg_phantom_crate_in_org", run_case(org_txt="`kairem-ir` `kairem-phantom`\n"), "phantom crate not in architecture.md: kairem-phantom"),
        ("neg_bad_skill_yaml", run_case(skill_desc="unquoted: colon"), "unquoted ': ' in YAML scalar"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Verify cross-doc consistency across ADRs, traceability, and skills.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_repo(a.root)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: cross-doc consistency verified.")
    return 1 if errs else 0


if __name__ == "__main__": sys.exit(main())
