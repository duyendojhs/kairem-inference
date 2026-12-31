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
    director, leads = data.get("director"), data.get("team_leads")
    workers, sups = data.get("workers"), data.get("supervisors")
    leads = leads if isinstance(leads, list) else []
    workers = workers if isinstance(workers, list) else []
    sups = sups if isinstance(sups, list) else []
    d_list = [director] if isinstance(director, dict) else []
    if len(d_list) != 1: errs.append(f"expected exactly 1 director, got {len(d_list)}")
    if len(leads) < 1: errs.append("at least 1 team_lead is required")
    if len(workers) < 1: errs.append("at least 1 worker is required")
    if len(sups) < 1: errs.append("at least 1 supervisor is required")
    raw_ids = [r.get("id") if isinstance(r, dict) else None for r in (*d_list, *leads, *workers, *sups)]
    if any(not isinstance(x, str) or not x.strip() for x in raw_ids):
        errs.append("blank or non-string role ID in .ai/ownership.json")
    if len(set(raw_ids)) != len(raw_ids):
        errs.append("duplicate role ID in .ai/ownership.json")
    if "total_roles" in data:
        tr = data["total_roles"]
        if type(tr) is not int or tr != len(raw_ids):
            errs.append(f"total_roles mismatch: declared {tr!r}, actual {len(raw_ids)}")
    lead_ids = {r.get("id") for r in leads if isinstance(r, dict) and isinstance(r.get("id"), str) and r.get("id").strip()}
    entries: list[tuple[str, str]] = []
    for p in data.get("shared_chore_paths", []):
        if _is_unsafe(p): errs.append(f"unsafe path pattern in shared_chore_paths: {p!r}")
        else: entries.append(("shared_chore_paths", p))
    worker_map: dict[str, list[str]] = {}
    owned_crates: set[str] = set()
    for w in workers:
        if not isinstance(w, dict): errs.append("non-object entry in workers"); continue
        wid, paths, wlead = w.get("id", ""), w.get("paths"), w.get("lead")
        if not isinstance(wlead, str) or wlead not in lead_ids:
            errs.append(f"worker '{wid}' references unknown lead: {wlead!r}")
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
    def mk_own(extra_w0: list[str] | None = None, w1_paths: list[str] | None = None, shared: list[str] | None = None,
               blank_id: bool = False, workers: list[dict] | None = None, sups: list[dict] | None = None,
               leads: list[dict] | None = None, w0_lead: str = "l-0", total_roles: object = None) -> dict:
        ws = workers if workers is not None else [
            {"id": "wrk-0", "lead": w0_lead, "paths": ["rust/crates/kairem-ir/**", "docs/*.md"] + (extra_w0 or [])},
            {"id": "  " if blank_id else "wrk-1", "lead": "l-0", "paths": w1_paths if w1_paths is not None else ["rust/crates/kairem-gateway/**", "docs/adr/**"]},
        ]
        own: dict[str, object] = {
            "owner": "@duyendojhs", "shared_chore_paths": shared if shared is not None else ["Cargo.toml"],
            "director": {"id": "dir-1"}, "team_leads": leads if leads is not None else [{"id": "l-0"}],
            "workers": ws, "supervisors": sups if sups is not None else [{"id": "s-0"}],
        }
        if total_roles is not None: own["total_roles"] = total_roles
        return own

    def run_case(own: dict, arch: str = "`kairem-ir` `kairem-gateway`\n", role: str | None = None,
                 files: list[str] | None = None, mk_arch: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp); (r / ".ai").mkdir(); (r / "docs/02-architecture").mkdir(parents=True)
            (r / ".ai/ownership.json").write_text(json.dumps(own), encoding="utf-8")
            if mk_arch: (r / "docs/02-architecture/architecture.md").write_text(arch, encoding="utf-8")
            return check_repo(r, role=role, files=files)

    glob_checks = (
        not _match_pattern("docs/adr/a.md", "docs/*.md")
        and _match_pattern("docs/a.md", "docs/a.md")
        and not _match_pattern("docs/a.md/x", "docs/a.md")
        and not _match_pattern("docs", "docs/a.md")
        and _match_pattern("rust/Cargo.toml", "rust/**/Cargo.toml")
        and _match_pattern("rust/a/b/Cargo.toml", "rust/**/Cargo.toml")
        and _patterns_overlap("scripts/a*.py", "scripts/*b.py")
        and _patterns_overlap("rust/**/Cargo.toml", "rust/crates/kairem-ir/**")
        and _patterns_overlap("rust/crates/kairem-ir/**", "rust/**/Cargo.toml")
        and not _patterns_overlap("docs/a", "docs/a/b")
        and not _patterns_overlap("docs/a/b", "docs/a")
        and _segs_overlap("ab.py", "a*b.py")
        and not _segs_overlap("a", "b*")
    )
    seg_ok = [] if glob_checks else ["segment glob bug"]
    one_wrk = mk_own(workers=[{"id": "wrk-0", "lead": "l-0", "paths": ["rust/crates/kairem-ir/**"]}], total_roles=4)
    cases = [
        ("pos_dynamic_5role_no_total", run_case(mk_own(), role="wrk-0", files=["rust/crates/kairem-ir/src/lib.rs"]) + seg_ok, None),
        ("pos_single_worker_valid_total", run_case(one_wrk, arch="`kairem-ir`\n"), None),
        ("neg_missing_arch", run_case(mk_own(), mk_arch=False), "missing docs"),
        ("neg_overlap_paths", run_case(mk_own(extra_w0=["docs/**"])), "overlapping path ownership"),
        ("neg_shared_chore_overlap", run_case(mk_own(shared=["docs/adr/foo.md"])), "overlapping path ownership: shared_chore_paths"),
        ("neg_midpath_glob_overlap", run_case(mk_own(w1_paths=["rust/crates/kairem-gateway/**", "rust/**/Cargo.toml"])), "overlapping path ownership"),
        ("neg_blank_worker_path", run_case(mk_own(extra_w0=["   "])), "unsafe path pattern"),
        ("neg_empty_worker_paths", run_case(mk_own(w1_paths=[])), "empty paths for worker"),
        ("neg_unowned_crate", run_case(mk_own(), arch="`kairem-ir` `kairem-gateway` `kairem-extra`\n"), "unowned crate from architecture.md: kairem-extra"),
        ("neg_phantom_crate", run_case(mk_own(extra_w0=["rust/crates/kairem-ghost/**"])), "phantom crate not in architecture.md: kairem-ghost"),
        ("neg_unauthorized_file", run_case(mk_own(), role="wrk-0", files=["frontend/page.tsx"]), "unauthorized file for wrk-0: frontend/page.tsx"),
        ("neg_unknown_role", run_case(mk_own(), role="wrk-missing", files=["a.py"]), "unknown worker role: wrk-missing"),
        ("neg_blank_role_id", run_case(mk_own(blank_id=True)), "blank or non-string role ID"),
        ("neg_blank_lead_id", run_case(mk_own(leads=[{"id": "  "}])), "blank or non-string role ID"),
        ("neg_traversal_in_files", run_case(mk_own(), role="wrk-0", files=["rust/crates/kairem-ir/../../x.rs"]), "unauthorized file for wrk-0"),
        ("neg_no_workers", run_case(mk_own(workers=[])), "at least 1 worker is required"),
        ("neg_no_supervisors", run_case(mk_own(sups=[])), "at least 1 supervisor is required"),
        ("neg_unknown_lead", run_case(mk_own(w0_lead="l-missing")), "references unknown lead: 'l-missing'"),
        ("neg_mismatched_total_roles", run_case(mk_own(total_roles=99)), "total_roles mismatch"),
        ("neg_bool_total_roles", run_case(mk_own(total_roles=True)), "total_roles mismatch"),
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
