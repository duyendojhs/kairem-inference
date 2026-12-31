#!/usr/bin/env python3
"""Verify .ai/ownership.json roles, segment-aware disjoint globs, crate bijection, and file ownership."""
from __future__ import annotations
import argparse, json, re, sys, tempfile
from functools import lru_cache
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


def _is_unsafe(p: object) -> bool:
    if not isinstance(p, str) or not p.strip(): return True
    n = _norm(p)
    return not n or n.startswith("/") or Path(n).is_absolute() or ".." in Path(n).parts


def _seg_match(seg: str, pat: str) -> bool:
    rx = re.escape(pat).replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    return re.fullmatch(rx, seg) is not None


def _segs_overlap(a: str, b: str) -> bool:
    @lru_cache(maxsize=None)
    def dp(i: int, j: int) -> bool:
        if i == len(a) and j == len(b): return True
        if i < len(a) and a[i] == "*": return dp(i + 1, j) or (j < len(b) and dp(i, j + 1))
        if j < len(b) and b[j] == "*": return dp(i, j + 1) or (i < len(a) and dp(i + 1, j))
        if i == len(a) or j == len(b): return False
        return (a[i] == b[j] or a[i] == "?" or b[j] == "?") and dp(i + 1, j + 1)
    return dp(0, 0)


def _match_pattern(path: str, pat: str) -> bool:
    if _is_unsafe(path) or _is_unsafe(pat): return False
    ps, qs = _norm(path).split("/"), _norm(pat).split("/")
    @lru_cache(maxsize=None)
    def dp(i: int, j: int) -> bool:
        if j == len(qs): return i == len(ps)
        if qs[j] == "**": return dp(i, j + 1) or (i < len(ps) and dp(i + 1, j))
        return i < len(ps) and _seg_match(ps[i], qs[j]) and dp(i + 1, j + 1)
    return dp(0, 0)


def _patterns_overlap(a: str, b: str) -> bool:
    sa, sb = _norm(a).split("/"), _norm(b).split("/")
    @lru_cache(maxsize=None)
    def dp(i: int, j: int) -> bool:
        if i == len(sa) and j == len(sb): return True
        if i < len(sa) and sa[i] == "**": return dp(i + 1, j) or (j < len(sb) and dp(i, j + 1))
        if j < len(sb) and sb[j] == "**": return dp(i, j + 1) or (i < len(sa) and dp(i + 1, j))
        if i == len(sa) or j == len(sb): return False
        return _segs_overlap(sa[i], sb[j]) and dp(i + 1, j + 1)
    return dp(0, 0)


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
    d_list = [director] if isinstance(director, dict) else []
    raw_ids = [r.get("id") if isinstance(r, dict) else None for r in (*d_list, *leads, *workers, *sups)]
    if any(not isinstance(x, str) or not x.strip() for x in raw_ids):
        errs.append("blank or non-string role ID in .ai/ownership.json")
    if (len(d_list), len(leads), len(workers), len(sups)) != (1, 3, 10, 6) or len(raw_ids) != data.get("total_roles") or len(set(raw_ids)) != len(raw_ids):
        errs.append(f"invalid role counts or duplicate IDs: got {len(d_list)}+{len(leads)}+{len(workers)}+{len(sups)} (total_roles={data.get('total_roles')})")
    entries: list[tuple[str, str]] = []
    for p in data.get("shared_chore_paths", []):
        if _is_unsafe(p): errs.append(f"unsafe path pattern in shared_chore_paths: {p!r}")
        else: entries.append(("shared_chore_paths", p))
    worker_map: dict[str, list[str]] = {}
    owned_crates: set[str] = set()
    for w in workers:
        wid, paths = w.get("id", ""), w.get("paths")
        if not isinstance(paths, list) or not paths: errs.append(f"empty paths for worker '{wid}'"); continue
        worker_map[wid] = []
        for p in paths:
            if _is_unsafe(p): errs.append(f"unsafe path pattern in {wid}: {p!r}"); continue
            worker_map[wid].append(p); entries.append((wid, p))
            if m := WORKER_CRATE_RE.match(_norm(p)): owned_crates.add(m.group(1))
    for i, (oa, pa) in enumerate(entries):
        for ob, pb in entries[i + 1:]:
            if oa != ob and _patterns_overlap(pa, pb):
                errs.append(f"overlapping path ownership: {oa} ({pa}) <-> {ob} ({pb})")
    arch_crates = set(CRATE_RE.findall(arch_p.read_text(encoding="utf-8")))
    if not arch_crates: errs.append("no kairem-* crates found in docs/02-architecture/architecture.md")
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
    def mk_own(extra_w0: list[str] | None = None, w1_paths: list[str] | None = None, shared: list[str] | None = None, blank_id: bool = False) -> dict:
        ws = [{"id": f"wrk-{i}", "paths": [f"dir-{i}/**"]} for i in range(10)]
        ws[0]["paths"] = ["rust/crates/kairem-ir/**", "docs/*.md"] + (extra_w0 or [])
        ws[1]["paths"] = w1_paths if w1_paths is not None else ["rust/crates/kairem-gateway/**", "docs/adr/**"]
        if blank_id: ws[2]["id"] = "  "
        return {"owner": "@duyendojhs", "total_roles": 20, "shared_chore_paths": shared if shared is not None else ["Cargo.toml"],
                "director": {"id": "dir-1"}, "team_leads": [{"id": f"l-{i}"} for i in range(3)],
                "workers": ws, "supervisors": [{"id": f"s-{i}"} for i in range(6)]}

    def run_case(own: dict, arch: str = "`kairem-ir` `kairem-gateway`\n", role: str | None = None, files: list[str] | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp); (r / ".ai").mkdir(); (r / "docs/02-architecture").mkdir(parents=True)
            (r / ".ai/ownership.json").write_text(json.dumps(own), encoding="utf-8")
            (r / "docs/02-architecture/architecture.md").write_text(arch, encoding="utf-8")
            return check_repo(r, role=role, files=files)

    seg_ok = [] if (not _match_pattern("docs/adr/a.md", "docs/*.md") and _patterns_overlap("scripts/a*.py", "scripts/*b.py")) else ["segment glob bug"]
    cases = [
        ("pos_valid_and_disjoint_seg_glob", run_case(mk_own(), role="wrk-0", files=["rust/crates/kairem-ir/src/lib.rs"]) + seg_ok, None),
        ("neg_overlap_paths", run_case(mk_own(extra_w0=["docs/**"])), "overlapping path ownership"),
        ("neg_shared_chore_overlap", run_case(mk_own(shared=["dir-3/foo.toml"])), "overlapping path ownership: shared_chore_paths"),
        ("neg_midpath_glob_overlap", run_case(mk_own(w1_paths=["rust/crates/kairem-gateway/**", "rust/**/Cargo.toml"])), "overlapping path ownership"),
        ("neg_unowned_crate", run_case(mk_own(), arch="`kairem-ir` `kairem-gateway` `kairem-extra`\n"), "unowned crate from architecture.md: kairem-extra"),
        ("neg_phantom_crate", run_case(mk_own(extra_w0=["rust/crates/kairem-ghost/**"])), "phantom crate not in architecture.md: kairem-ghost"),
        ("neg_unauthorized_file", run_case(mk_own(), role="wrk-0", files=["frontend/page.tsx"]), "unauthorized file for wrk-0: frontend/page.tsx"),
        ("neg_unknown_role", run_case(mk_own(), role="wrk-missing", files=["a.py"]), "unknown worker role: wrk-missing"),
        ("neg_blank_role_id", run_case(mk_own(blank_id=True)), "blank or non-string role ID"),
        ("neg_traversal_in_files", run_case(mk_own(), role="wrk-0", files=["rust/crates/kairem-ir/../../x.rs"]), "unauthorized file for wrk-0"),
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
    if a.files is not None and a.role is None: p.error("--files requires --role")
    if a.self_test: return run_self_tests()
    flist = [x.strip() for x in a.files.split(",") if x.strip()] if a.files else None
    errs = check_repo(a.root, role=a.role, files=flist)
    print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr) if errs else print("OK: .ai/ownership.json roles, paths, and crates verified.")
    return 1 if errs else 0


if __name__ == "__main__": sys.exit(main())
