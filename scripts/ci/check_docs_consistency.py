#!/usr/bin/env python3
"""Verify cross-document consistency across ADRs, traceability, architecture, ownership, and skills."""
from __future__ import annotations
import argparse, json, re, sys, tempfile
from pathlib import Path

INV_RE, ADR_RE = re.compile(r"\bI-\d{2}\b"), re.compile(r"\bADR-\d{3}\b")
ADR_LINK_RE = re.compile(r"\[ADR-\d{3}\]\(([^)]+)\)")
CRATE_RE = re.compile(r"\bkairem-[a-z][a-z0-9-]*[a-z0-9]\b(?!-\{|\*)")
HANDOFF_VERIFIER_RE = re.compile(r"^- \*\*`(I-\d{2})` \(Active / (?:Full|Partial)[^)]*\):\*\* (.+)$")
HANDOFF_ACTIVE_COUNT_RE = re.compile(r"`(\d+)/(\d+)` Active")
VALID_ADRS = {f"ADR-{n:03d}" for n in range(1, 13)}


def _check_skill_yaml(path: Path, rel: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---": return [f"{rel}: missing opening '---' YAML frontmatter"]
    try: end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration: return [f"{rel}: missing closing '---' YAML frontmatter"]
    errs, keys = [], {}
    for ln in lines[1:end]:
        s = ln.strip()
        if not s or s.startswith("#"): continue
        if ":" not in s: errs.append(f"{rel}: invalid frontmatter line '{s}'"); continue
        k, v = (part.strip() for part in s.split(":", 1))
        if k in keys: errs.append(f"{rel}: duplicate frontmatter key '{k}'")
        keys[k] = v
        if v and v[0] in {"'", '"'}:
            if len(v) < 2 or v[-1] != v[0]: errs.append(f"{rel}: unclosed quote in frontmatter key '{k}'")
        elif v and ": " in v:
            errs.append(f"{rel}: unquoted ': ' in YAML scalar for '{k}'")
    for req in ("name", "description"):
        if not keys.get(req, "").strip("\"'").strip(): errs.append(f"{rel}: missing required frontmatter key '{req}'")
    return errs


def _check_handoff_matrix(root: Path) -> list[str]:
    handoff = root / "docs/HANDOFF.md"
    matrix = root / "docs/04-quality/invariant-matrix.json"
    if not handoff.is_file() or not matrix.is_file():
        return [f"missing {p.relative_to(root).as_posix()}" for p in (handoff, matrix) if not p.is_file()]
    try:
        invariants = json.loads(matrix.read_text(encoding="utf-8")).get("invariants", [])
    except ValueError as exc:
        return [f"invalid invariant-matrix.json: {exc}"]
    active = {it["id"]: it for it in invariants if it.get("status") == "active"}
    found: dict[str, list[str]] = {}
    errs: list[str] = []
    for line in handoff.read_text(encoding="utf-8").splitlines():
        match = HANDOFF_VERIFIER_RE.match(line)
        if not match:
            continue
        iid, tail = match.groups()
        if iid in found:
            errs.append(f"docs/HANDOFF.md: duplicate active verifier entry for {iid}")
        found[iid] = re.findall(r"`([^`]+)`", tail)
    for iid in sorted(set(active) - set(found)):
        errs.append(f"docs/HANDOFF.md: missing active verifier entry for {iid}")
    for iid in sorted(set(found) - set(active)):
        errs.append(f"docs/HANDOFF.md: unknown or non-active invariant entry: {iid}")
    for iid in sorted(set(active) & set(found)):
        declared = active[iid].get("verifier", [])
        expected = [declared] if isinstance(declared, str) else declared
        if found[iid] != expected:
            errs.append(f"docs/HANDOFF.md: {iid} verifier mismatch: handoff={found[iid]} matrix={expected}")
    count = HANDOFF_ACTIVE_COUNT_RE.search(handoff.read_text(encoding="utf-8"))
    if not count:
        errs.append("docs/HANDOFF.md: missing active invariant count")
    elif (int(count.group(1)), int(count.group(2))) != (len(active), len(invariants)):
        errs.append(f"docs/HANDOFF.md: active invariant count mismatch: handoff={count.group(1)}/{count.group(2)} matrix={len(active)}/{len(invariants)}")
    return errs


def check_repo(root: Path) -> list[str]:
    req = ("docs/BUILD-CONTRACT.md", "docs/adr/README.md", "docs/traceability.md",
           "docs/02-architecture/architecture.md", ".ai/ownership.json", ".ai/workflows/org-20-agents.md")
    if missing := [f"missing {r}" for r in req if not (root / r).is_file()]: return missing
    errs: list[str] = _check_handoff_matrix(root)
    contract_invs = set(INV_RE.findall((root / "docs/BUILD-CONTRACT.md").read_text(encoding="utf-8")))
    readme_txt = (root / "docs/adr/README.md").read_text(encoding="utf-8")
    readme_map: dict[str, set[str]] = {}
    for ln in readme_txt.splitlines():
        if ln.lstrip().startswith("|") and (m := ADR_RE.search(ln)):
            readme_map[m.group(0)] = set(INV_RE.findall(ln))
            for target in ADR_LINK_RE.findall(ln):
                if not (root / "docs/adr" / target).is_file(): errs.append(f"docs/adr/README.md broken ADR link: {target}")
    for n in range(1, 13):
        aid = f"ADR-{n:03d}"
        matches = sorted((root / "docs/adr").glob(f"{aid}-*.md"))
        if not matches: errs.append(f"missing {aid} file"); continue
        if len(matches) > 1: errs.append(f"duplicate {aid} files: {[p.name for p in matches]}")
        lm = re.search(r"Linked Invariants.*", matches[0].read_text(encoding="utf-8"))
        f_invs, r_invs = (set(INV_RE.findall(lm.group(0))) if lm else set()), readme_map.get(aid, set())
        if not f_invs or f_invs != r_invs:
            errs.append(f"{aid} Linked Invariants mismatch: file={sorted(f_invs)} readme={sorted(r_invs)}")
    trace_txt = (root / "docs/traceability.md").read_text(encoding="utf-8")
    trace_adrs, trace_invs = set(ADR_RE.findall(trace_txt)), set(INV_RE.findall(trace_txt))
    errs.extend(f"docs/traceability.md missing {a}" for a in sorted(VALID_ADRS - trace_adrs))
    errs.extend(f"docs/traceability.md missing {i}" for i in sorted(contract_invs - trace_invs))
    for rel, txt in (("docs/traceability.md", trace_txt), ("docs/adr/README.md", readme_txt)):
        if unk := sorted(set(ADR_RE.findall(txt)) - VALID_ADRS): errs.append(f"{rel}: unknown ADR ID(s): {', '.join(unk)}")
    skills = sorted((root / ".ai/skills").glob("*/SKILL.md")) if (root / ".ai/skills").is_dir() else []
    inv_sources = (sorted((root / "docs/adr").glob("*.md")) + skills +
                   [root / r for r in ("docs/traceability.md", ".ai/ownership.json", ".ai/workflows/org-20-agents.md", "docs/02-architecture/architecture.md")])
    for p in inv_sources:
        if unk := sorted(set(INV_RE.findall(p.read_text(encoding="utf-8"))) - contract_invs):
            errs.append(f"{p.relative_to(root)}: unknown invariant ID(s): {', '.join(unk)}")
    arch_crates = set(CRATE_RE.findall((root / "docs/02-architecture/architecture.md").read_text(encoding="utf-8")))
    if not arch_crates: errs.append("no kairem-* crates found in docs/02-architecture/architecture.md")
    for rel in (".ai/ownership.json", ".ai/workflows/org-20-agents.md"):
        found = set(CRATE_RE.findall((root / rel).read_text(encoding="utf-8")))
        errs.extend(f"{rel}: phantom crate not in architecture.md: {c}" for c in sorted(found - arch_crates))
        errs.extend(f"{rel}: missing crate from architecture.md: {c}" for c in sorted(arch_crates - found))
    for sp in skills: errs.extend(_check_skill_yaml(sp, sp.relative_to(root)))
    return errs


def run_self_tests() -> int:
    def handoff_with(*, count: str = "19/19", drop: str = "", extra: str = "", replace: tuple[str, str] | None = None) -> str:
        body = "\n".join(f"- **`I-{n:02d}` (Active / Full):** `scripts/v.py`" for n in range(1, 20) if f"I-{n:02d}" != drop)
        if replace:
            body = body.replace(*replace)
        header = f"### Active Invariant Verifiers (`docs/04-quality/invariant-matrix.json`, `{count}` Active, Zero Skips)"
        return "\n".join([header, body] + ([extra] if extra else [])) + "\n"

    def run_case(adr1_inv: str = "I-01", skill_fm: str = '# header comment\n\nname: demo\ndescription: "Valid: ok"', skill_body: str = "Use I-01.\n",
                 org_txt: str = "`kairem-ir`\n", own_txt: str = '{"paths":["rust/crates/kairem-ir/**"]}\n', drop_trace_adr: bool = False,
                 raw_skill: str | None = None, handoff_txt: str | None = None, matrix_txt: str | None = None,
                 drop_handoff: bool = False) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            for d in ("docs/adr", "docs/02-architecture", "docs/04-quality", ".ai/workflows", ".ai/skills/demo"): (r / d).mkdir(parents=True)
            invs = [f"I-{n:02d}" for n in range(1, 20)]
            (r / "docs/BUILD-CONTRACT.md").write_text(" ".join(invs), encoding="utf-8")
            (r / "docs/02-architecture/architecture.md").write_text("`kairem-ir`\n", encoding="utf-8")
            (r / ".ai/ownership.json").write_text(own_txt, encoding="utf-8")
            (r / ".ai/workflows/org-20-agents.md").write_text(org_txt, encoding="utf-8")
            matrix_invs = [{"id": i, "status": "active", "verifier": "scripts/v.py" if i == "I-05" else ["scripts/v.py"]} for i in invs]
            (r / "docs/04-quality/invariant-matrix.json").write_text(
                matrix_txt if matrix_txt is not None else json.dumps({"owner": "@duyendojhs", "invariants": matrix_invs}), encoding="utf-8")
            if not drop_handoff:
                (r / "docs/HANDOFF.md").write_text(handoff_txt if handoff_txt is not None else handoff_with(), encoding="utf-8")
            rows = []
            for n in range(1, 13):
                inv = adr1_inv if n == 1 else "I-01"
                (r / f"docs/adr/ADR-{n:03d}-x.md").write_text(f"- **Linked Invariants:** `{inv}`\n", encoding="utf-8")
                rows.append(f"| [ADR-{n:03d}](ADR-{n:03d}-x.md) | `I-01` |")
            (r / "docs/adr/README.md").write_text("\n".join(rows), encoding="utf-8")
            t_adrs = [f"ADR-{n:03d}" for n in range(1, 12 if drop_trace_adr else 13)]
            (r / "docs/traceability.md").write_text(" ".join(t_adrs + invs), encoding="utf-8")
            (r / ".ai/skills/demo/SKILL.md").write_text(raw_skill if raw_skill is not None else f"---\n{skill_fm}\n---\n{skill_body}", encoding="utf-8")
            return check_repo(r)

    cases = [
        ("pos_all_consistent", run_case(), None),
        ("neg_handoff_verifier_mismatch", run_case(handoff_txt=handoff_with(replace=("`scripts/v.py`", "`scripts/other.py`"))), "docs/HANDOFF.md: I-01 verifier mismatch"),
        ("neg_handoff_missing_entry", run_case(handoff_txt=handoff_with(drop="I-19")), "docs/HANDOFF.md: missing active verifier entry for I-19"),
        ("neg_handoff_unknown_entry", run_case(handoff_txt=handoff_with(extra="- **`I-99` (Active / Full):** `scripts/v.py`")), "docs/HANDOFF.md: unknown or non-active invariant entry: I-99"),
        ("neg_handoff_duplicate_entry", run_case(handoff_txt=handoff_with(extra="- **`I-01` (Active / Full):** `scripts/v.py`")), "docs/HANDOFF.md: duplicate active verifier entry for I-01"),
        ("neg_handoff_count_mismatch", run_case(handoff_txt=handoff_with(count="18/19")), "docs/HANDOFF.md: active invariant count mismatch"),
        ("neg_handoff_missing_count", run_case(handoff_txt="# Handoff\n- **`I-01` (Active / Full):** `scripts/v.py`\n"), "docs/HANDOFF.md: missing active invariant count"),
        ("neg_handoff_absent", run_case(drop_handoff=True), "missing docs/HANDOFF.md"),
        ("neg_matrix_invalid_json", run_case(matrix_txt="{"), "invalid invariant-matrix.json"),
        ("neg_adr_readme_mismatch", run_case(adr1_inv="I-02"), "ADR-001 Linked Invariants mismatch"),
        ("neg_missing_adr_in_traceability", run_case(drop_trace_adr=True), "docs/traceability.md missing ADR-012"),
        ("neg_unknown_invariant", run_case(skill_body="Checks I-99.\n"), "unknown invariant ID(s): I-99"),
        ("neg_unknown_inv_in_ownership", run_case(own_txt='{"invariants":["I-99"],"paths":["rust/crates/kairem-ir/**"]}'), "unknown invariant ID(s): I-99"),
        ("neg_phantom_crate_in_org", run_case(org_txt="`kairem-ir` `kairem-phantom`\n"), "phantom crate not in architecture.md: kairem-phantom"),
        ("neg_bad_skill_yaml", run_case(skill_fm="name: demo\ndescription: unquoted: colon"), "unquoted ': ' in YAML scalar"),
        ("neg_dup_skill_key", run_case(skill_fm='name: demo\nname: dup\ndescription: "ok"'), "duplicate frontmatter key 'name'"),
        ("neg_unclosed_skill_quote", run_case(skill_fm='name: demo\ndescription: "unclosed'), "unclosed quote in frontmatter key 'description'"),
        ("neg_single_quote_char", run_case(skill_fm='name: demo\ndescription: "'), "unclosed quote in frontmatter key 'description'"),
        ("neg_empty_skill_file", run_case(raw_skill=""), "missing opening '---' YAML frontmatter"),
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
