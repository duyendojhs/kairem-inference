#!/usr/bin/env python3
"""Verify 1-to-1 bijection between BUILD-CONTRACT invariants and invariant-matrix.json."""
from __future__ import annotations
import argparse, json, re, sys, tempfile
from pathlib import Path

INV_RE, SPRINT_RE = re.compile(r"\bI-\d{2}\b"), re.compile(r"^S[1-6]$")

def check_repo(root: Path) -> list[str]:
    contract, matrix = root / "docs/BUILD-CONTRACT.md", root / "docs/04-quality/invariant-matrix.json"
    if not contract.is_file() or not matrix.is_file():
        return [f"missing {p.relative_to(root)}" for p in (contract, matrix) if not p.is_file()]
    c_ids = set(INV_RE.findall(contract.read_text(encoding="utf-8")))
    if not c_ids: return ["no invariant IDs found in docs/BUILD-CONTRACT.md"]
    errs, seen = [], set()
    for it in json.loads(matrix.read_text(encoding="utf-8")).get("invariants", []):
        iid, st, ver = it.get("id", ""), it.get("status", ""), it.get("verifier", "")
        if iid in seen: errs.append(f"duplicate invariant id: {iid}")
        seen.add(iid)
        if st not in {"active", "planned"}: errs.append(f"{iid}: invalid status '{st}'")
        if not isinstance(it.get("self_test"), bool) or not ver: errs.append(f"{iid}: invalid verifier/self_test")
        elif st == "active" and not (root / ver).is_file(): errs.append(f"{iid}: missing active verifier: {ver}")
        if st == "planned" and not SPRINT_RE.match(str(it.get("target_sprint", ""))):
            errs.append(f"{iid}: planned invariant missing valid target_sprint")
    errs.extend(f"missing from matrix: {m}" for m in sorted(c_ids - seen))
    errs.extend(f"unknown invariant in matrix: {u}" for u in sorted(seen - c_ids))
    return errs

def run_self_tests() -> int:
    def run_case(invs: list[dict], mk_ver: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "docs/04-quality").mkdir(parents=True)
            (root / "docs/BUILD-CONTRACT.md").write_text(" ".join(f"I-{n:02d}" for n in range(1, 20)), encoding="utf-8")
            (root / "docs/04-quality/invariant-matrix.json").write_text(json.dumps({"invariants": invs}), encoding="utf-8")
            if mk_ver:
                v = root / "scripts/v.py"; v.parent.mkdir(parents=True); v.write_text("pass\n", encoding="utf-8")
            return check_repo(root)

    base = [{"id": f"I-{n:02d}", "title": "t", "status": "active" if n == 14 else "planned",
             **({} if n == 14 else {"target_sprint": "S1"}), "verifier": "scripts/v.py", "self_test": n == 14}
            for n in range(1, 20)]
    cases = [
        ("pos_bijection", run_case(base), None),
        ("neg_missing_i19", run_case(base[:-1]), "missing from matrix: I-19"),
        ("neg_broken_verifier", run_case(base, mk_ver=False), "missing active verifier: scripts/v.py"),
        ("neg_duplicate_id", run_case(base + [base[0]]), "duplicate invariant id: I-01"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1

def main() -> int:
    p = argparse.ArgumentParser(description="Verify invariant bijection.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    errs = check_repo(a.root)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: invariant-matrix.json matches BUILD-CONTRACT.md 1-to-1.")
    return 1 if errs else 0

if __name__ == "__main__": sys.exit(main())
