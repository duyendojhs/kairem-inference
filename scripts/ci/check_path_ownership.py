#!/usr/bin/env python3
"""Verify .ai/ownership.json roles, disjoint path globs, crate bijection, and changed-file ownership."""
from __future__ import annotations
import argparse, fnmatch, json, re, sys, tempfile
from pathlib import Path

CRATE_RE = re.compile(r"\bkairem-[a-z][a-z0-9-]*[a-z0-9]\b(?!-\{|\*)")
WORKER_CRATE_RE = re.compile(r"^rust/crates/(kairem-[a-z][a-z0-9-]*[a-z0-9])/\*\*$")


def _no_dup_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for k, v in pairs:
        if k in obj: raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def _norm(p: str) -> str:
    return p.strip().replace("\\", "/").removeprefix("./")


def _match_pattern(path: str, pat: str) -> bool:
    path, pat = _norm(path), _norm(pat)
    if Path(path).is_absolute() or ".." in Path(path).parts: return False
    if pat.endswith("/**"):
        base = pat[:-3]
        return path == base or path.startswith(base + "/")
    return fnmatch.fnmatchcase(path, pat)


def _patterns_overlap(a: str, b: str) -> bool:
    a, b = _norm(a), _norm(b)
    if a == b: return True
    ba, bb = (a[:-3] if a.endswith("/**") else None), (b[:-3] if b.endswith("/**") else None)
    if ba is not None and bb is not None:
        return ba == bb or ba.startswith(bb + "/") or bb.startswith(ba + "/")
    if ba is not None: return b == ba or b.startswith(ba + "/") or fnmatch.fnmatchcase(ba, b)
    if bb is not None: return a == bb or a.startswith(bb + "/") or fnmatch.fnmatchcase(bb, a)
    return fnmatch.fnmatchcase(a, b) or fnmatch.fnmatchcase(b, a)


def check_repo(root: Path, role: str | None = None, files: list[str] | None = None) -> list[str]:
    own_p, arch_p = root / ".ai/ownership.json", root / "docs/02-architecture/architecture.md"
    if not own_p.is_file() or not arch_p.is_file():
        return [f"missing {p.relative_to(root)}" for p in (own_p, arch_p) if not p.is_file()]
    try: data = json.loads(own_p.read_text(encoding="utf-8"), object_pairs_hook=_no_dup_keys)
    except ValueError as exc: return [f"invalid .ai/ownership.json: {exc}"]
    errs: list[str] = []
    if data.get("owner") != "@duyendojhs": errs.append(f"invalid owner: {data.get('owner')!r}")
    director, leads = data.get("director"), data.get("team_leads", [])
    workers, sups = data.get("workers", []), data.get("supervisors", [])
    d_cnt = 1 if isinstance(director, dict) and director.get("id") else 0
    role_ids = ([director["id"]] if d_cnt else []) + [r.get("id", "") for r in (*leads, *workers, *sups)]
    if (d_cnt, len(leads), len(workers), len(sups)) != (1, 3, 10, 6) or len(role_ids) != data.get("total_roles") or len(set(role_ids)) != len(role_ids):
        errs.append(f"invalid role counts or duplicate IDs: got {d_cnt}+{len(leads)}+{len(workers)}+{len(sups)} (total_roles={data.get('total_roles')})")
    entries: list[tuple[str, str]] = [("shared_chore_paths", p) for p in data.get("shared_chore_paths", [])]
    worker_map: dict[str, list[str]] = {}
    owned_crates: set[str] = set()
    for w in workers:
        wid, paths = w.get("id", ""), w.get("paths", [])
        worker_map[wid] = paths
        for p in paths:
            entries.append((wid, p))
            if m := WORKER_CRATE_RE.match(_norm(p)): owned_crates.add(m.group(1))
    for i, (oa, pa) in enumerate(entries):
        for ob, pb in entries[i + 1:]:
            if oa != ob and _patterns_overlap(pa, pb):
                errs.append(f"overlapping path ownership: {oa} ({pa}) <-> {ob} ({pb})")
    arch_crates = set(CRATE_RE.findall(arch_p.read_text(encoding="utf-8")))
    errs.extend(f"unowned crate from architecture.md: {c}" for c in sorted(arch_crates - owned_crates))
    errs.extend(f"phantom crate not in architecture.md: {c}" for c in sorted(owned_crates - arch_crates))
    if role is not None:
        if role not in worker_map: errs.append(f"unknown worker role: {role}")
        else:
            for f in (f for f in (files or []) if f.strip()):
                if not any(_match_pattern(f, pat) for pat in worker_map[role]):
                    errs.append(f"unauthorized file for {role}: {_norm(f)}")
    return errs


def run_self_tests() -> int:
    def mk_own(extra_w0: list[str] | None = None, w1_paths: list[str] | None = None) -> dict:
        ws = [{"id": f"wrk-{i}", "paths": [f"dir-{i}/**"]} for i in range(10)]
        ws[0]["paths"] = ["rust/crates/kairem-ir/**"] + (extra_w0 or [])
        ws[1]["paths"] = w1_paths if w1_paths is not None else ["rust/crates/kairem-gateway/**"]
        return {"owner": "@duyendojhs", "total_roles": 20, "shared_chore_paths": ["Cargo.toml"],
                "director": {"id": "dir-1"}, "team_leads": [{"id": f"l-{i}"} for i in range(3)],
                "workers": ws, "supervisors": [{"id": f"s-{i}"} for i in range(6)]}

    def run_case(own: dict, arch: str = "`kairem-ir` `kairem-gateway`\n", role: str | None = None, files: list[str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp); (r / ".ai").mkdir(); (r / "docs/02-architecture").mkdir(parents=True)
            (r / ".ai/ownership.json").write_text(json.dumps(own), encoding="utf-8")
            (r / "docs/02-architecture/architecture.md").write_text(arch, encoding="utf-8")
            return check_repo(r, role=role, files=files)

    cases = [
        ("pos_valid_ownership", run_case(mk_own(), role="wrk-0", files=["rust/crates/kairem-ir/src/lib.rs"]), None),
        ("neg_overlap_paths", run_case(mk_own(extra_w0=["docs/**"], w1_paths=["rust/crates/kairem-gateway/**", "docs/adr/**"])), "overlapping path ownership"),
        ("neg_unowned_crate", run_case(mk_own(), arch="`kairem-ir` `kairem-gateway` `kairem-extra`\n"), "unowned crate from architecture.md: kairem-extra"),
        ("neg_phantom_crate", run_case(mk_own(extra_w0=["rust/crates/kairem-ghost/**"])), "phantom crate not in architecture.md: kairem-ghost"),
        ("neg_unauthorized_file", run_case(mk_own(), role="wrk-0", files=["frontend/page.tsx"]), "unauthorized file for wrk-0: frontend/page.tsx"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res: print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    p = argparse.ArgumentParser(description="Verify .ai/ownership.json and crate bijection.")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    p.add_argument("--role", default=None)
    p.add_argument("--files", default=None, help="Comma-separated changed file paths.")
    a = p.parse_args()
    if a.self_test: return run_self_tests()
    flist = [x.strip() for x in a.files.split(",") if x.strip()] if a.files else None
    errs = check_repo(a.root, role=a.role, files=flist)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: .ai/ownership.json roles, paths, and crates verified.")
    return 1 if errs else 0


if __name__ == "__main__": sys.exit(main())
