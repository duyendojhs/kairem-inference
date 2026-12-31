#!/usr/bin/env python3
"""Verify 1-to-1 bijection between BUILD-CONTRACT invariants and invariant-matrix.json."""
from __future__ import annotations
import argparse, json, re, sys, tempfile
from pathlib import Path

INV_RE, SPRINT_RE = re.compile(r"\bI-\d{2}\b"), re.compile(r"^S[1-6]$")

def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj: raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj

def check_repo(root: Path) -> list[str]:
    contract, matrix = root / "docs/BUILD-CONTRACT.md", root / "docs/04-quality/invariant-matrix.json"
    if not contract.is_file() or not matrix.is_file(): return [f"missing {p.relative_to(root)}" for p in (contract, matrix) if not p.is_file()]
    c_ids = set(INV_RE.findall(contract.read_text(encoding="utf-8")))
    if not c_ids: return ["no invariant IDs found in docs/BUILD-CONTRACT.md"]
    try: data = json.loads(matrix.read_text(encoding="utf-8"), object_pairs_hook=_no_dup_keys)
    except ValueError as exc: return [f"invalid invariant-matrix.json: {exc}"]
    errs, seen, root_res = [], set(), root.resolve()
    if data.get("owner") != "@duyendojhs": errs.append(f"invalid matrix owner: {data.get('owner')!r}")
    for it in data.get("invariants", []):
        iid, st, ver = it.get("id", ""), it.get("status", ""), it.get("verifier")
        if iid in seen: errs.append(f"duplicate invariant id: {iid}")
        seen.add(iid)
        if not isinstance(it.get("title"), str) or not it["title"].strip(): errs.append(f"{iid}: empty title")
        if st not in {"active", "planned"}: errs.append(f"{iid}: invalid status '{st}'")
        if not isinstance(it.get("self_test"), bool) or (st == "active" and it.get("self_test") is not True):
            errs.append(f"{iid}: invalid self_test (active requires true)")
        vers = [ver] if isinstance(ver, str) else ver if isinstance(ver, list) else []
        if not vers or not all(isinstance(v, str) and v.strip() for v in vers): errs.append(f"{iid}: invalid verifier field")
        for v in (v for v in vers if isinstance(v, str) and v.strip()):
            vp = Path(v)
            if vp.is_absolute() or ".." in vp.parts or not (root / vp).resolve().is_relative_to(root_res): errs.append(f"{iid}: unsafe verifier path: {v}")
            elif st == "active" and not (root / vp).is_file(): errs.append(f"{iid}: missing active verifier: {v}")
        if st == "planned" and not SPRINT_RE.match(str(it.get("target_sprint", ""))): errs.append(f"{iid}: planned invariant missing valid target_sprint")
    return errs + [f"missing from matrix: {m}" for m in sorted(c_ids - seen)] + [f"unknown invariant in matrix: {u}" for u in sorted(seen - c_ids)]

def run_self_tests() -> int:
    def run_case(raw_json: str, mk_ver: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "docs/04-quality").mkdir(parents=True)
            (root / "docs/BUILD-CONTRACT.md").write_text(" ".join(f"I-{n:02d}" for n in range(1, 20)), encoding="utf-8")
            (root / "docs/04-quality/invariant-matrix.json").write_text(raw_json, encoding="utf-8")
            if mk_ver:
                v = root / "scripts/v.py"; v.parent.mkdir(parents=True); v.write_text("pass\n", encoding="utf-8")
            return check_repo(root)

    base = [{"id": f"I-{n:02d}", "title": "t", "status": "active" if n == 14 else "planned",
             **({} if n == 14 else {"target_sprint": "S1"}), "verifier": ["scripts/v.py"] if n == 14 else "scripts/v.py", "self_test": n == 14}
            for n in range(1, 20)]
    dump = lambda invs: json.dumps({"owner": "@duyendojhs", "invariants": invs})
    cases = [
        ("pos_bijection", run_case(dump(base)), None),
        ("neg_missing_i19", run_case(dump(base[:-1])), "missing from matrix: I-19"),
        ("neg_broken_verifier", run_case(dump(base), mk_ver=False), "missing active verifier: scripts/v.py"),
        ("neg_dup_json_key", run_case('{"owner":"@duyendojhs","owner":"@duyendojhs","invariants":[]}'), "duplicate JSON key"),
        ("neg_empty_title", run_case(dump([{**base[0], "title": "  "}] + base[1:])), "empty title"),
        ("neg_unknown_i99", run_case(dump(base + [{**base[0], "id": "I-99"}])), "unknown invariant in matrix: I-99"),
        ("neg_path_traversal", run_case(dump([{**base[0], "verifier": "../outside"}] + base[1:])), "unsafe verifier path: ../outside"),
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
