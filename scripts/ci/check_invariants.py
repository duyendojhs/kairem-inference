#!/usr/bin/env python3
"""Verify 1-to-1 bijection, coverage declarations, and promotion rules for invariant-matrix.json."""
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
        if st == "active":
            cov, pending = it.get("coverage"), it.get("pending_parts")
            if cov not in {"full", "partial"}:
                errs.append(f"{iid}: active invariant missing valid coverage ('full'|'partial')")
            elif cov == "partial" and (not isinstance(pending, list) or not pending or not all(isinstance(x, str) and x.strip() for x in pending)):
                errs.append(f"{iid}: partial coverage requires non-empty pending_parts list")
            elif cov == "full" and pending:
                errs.append(f"{iid}: full coverage forbids non-empty pending_parts")
        vers = [ver] if isinstance(ver, str) else ver if isinstance(ver, list) else []
        if not vers or not all(isinstance(v, str) and v.strip() for v in vers): errs.append(f"{iid}: invalid verifier field")
        for v in (v for v in vers if isinstance(v, str) and v.strip()):
            vp = Path(v)
            if vp.is_absolute() or ".." in vp.parts or not (root / vp).resolve().is_relative_to(root_res):
                errs.append(f"{iid}: unsafe verifier path: {v}")
            elif st == "active" and not (root / vp).is_file():
                errs.append(f"{iid}: missing active verifier: {v}")
            elif st == "planned" and (root / vp).exists():
                errs.append(f"{iid}: planned verifier already exists on disk (promote to active): {v}")
        if st == "planned" and not SPRINT_RE.match(str(it.get("target_sprint", ""))):
            errs.append(f"{iid}: planned invariant missing valid target_sprint")
    return errs + [f"missing from matrix: {m}" for m in sorted(c_ids - seen)] + [f"unknown invariant in matrix: {u}" for u in sorted(seen - c_ids)]


def run_self_tests() -> int:
    def run_case(raw_json: str, mk_files: tuple[str, ...] = ("scripts/v.py",), mk_contract: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / "docs/04-quality").mkdir(parents=True)
            if mk_contract:
                (root / "docs/BUILD-CONTRACT.md").write_text(" ".join(f"I-{n:02d}" for n in range(1, 20)), encoding="utf-8")
            (root / "docs/04-quality/invariant-matrix.json").write_text(raw_json, encoding="utf-8")
            for rel in mk_files:
                v = root / rel; v.parent.mkdir(parents=True, exist_ok=True); v.write_text("pass\n", encoding="utf-8")
            return check_repo(root)

    base = [
        {"id": f"I-{n:02d}", "title": "t", "status": "active", "coverage": "full" if n == 14 else "partial",
         **({} if n == 14 else {"pending_parts": ["S1: remaining"]}), "verifier": ["scripts/v.py"], "self_test": True}
        if n in {14, 15} else
        {"id": f"I-{n:02d}", "title": "t", "status": "planned", "target_sprint": "S1", "verifier": f"rust/t{n:02d}.rs", "self_test": False}
        for n in range(1, 20)
    ]
    dump = lambda invs: json.dumps({"owner": "@duyendojhs", "invariants": invs})
    rep = lambda idx, patch: [({**x, **patch} if i == idx else x) for i, x in enumerate(base)]
    drop = lambda idx, key: [({k: v for k, v in x.items() if k != key} if i == idx else x) for i, x in enumerate(base)]
    cases = [
        ("pos_bijection", run_case(dump(base)), None),
        ("neg_missing_contract", run_case(dump(base), mk_contract=False), "missing docs"),
        ("neg_missing_i19", run_case(dump(base[:-1])), "missing from matrix: I-19"),
        ("neg_broken_verifier", run_case(dump(base), mk_files=()), "missing active verifier: scripts/v.py"),
        ("neg_dup_json_key", run_case('{"owner":"@duyendojhs","owner":"@duyendojhs","invariants":[]}'), "duplicate JSON key"),
        ("neg_empty_title", run_case(dump(rep(0, {"title": "  "}))), "empty title"),
        ("neg_active_selftest_false", run_case(dump(rep(13, {"self_test": False}))), "invalid self_test"),
        ("neg_blank_verifier", run_case(dump(rep(0, {"verifier": ["   "]}))), "invalid verifier field"),
        ("neg_unknown_i99", run_case(dump(base + [{**base[0], "id": "I-99"}])), "unknown invariant in matrix: I-99"),
        ("neg_path_traversal", run_case(dump(rep(0, {"verifier": "../outside"}))), "unsafe verifier path: ../outside"),
        ("neg_missing_coverage", run_case(dump(drop(13, "coverage"))), "active invariant missing valid coverage"),
        ("neg_partial_empty_pending", run_case(dump(rep(14, {"pending_parts": []}))), "partial coverage requires non-empty pending_parts"),
        ("neg_partial_blank_pending", run_case(dump(rep(14, {"pending_parts": ["   "]}))), "partial coverage requires non-empty pending_parts"),
        ("neg_full_with_pending", run_case(dump(rep(13, {"pending_parts": ["stale"]}))), "full coverage forbids non-empty pending_parts"),
        ("neg_planned_verifier_exists", run_case(dump(base), mk_files=("scripts/v.py", "rust/t01.rs")), "planned verifier already exists on disk"),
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
