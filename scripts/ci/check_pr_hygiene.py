#!/usr/bin/env python3
"""Validate PR Conventional Commit title and net-line size limits."""
from __future__ import annotations

import argparse
import re
import sys

TITLE_RE = re.compile(
    r"^(feat|fix|docs|test|ci|chore|refactor|perf|build|revert)(\([a-z0-9._/-]+\))?!?: .{3,}$"
)
BOT_AUTHORS = frozenset({"dependabot[bot]", "app/dependabot"})
LARGE_LABEL = "size:approved-large"


def check_pr(
    title: str,
    net_lines: int = 0,
    max_net_lines: int = 350,
    labels: str = "",
    author: str = "",
) -> list[str]:
    errs: list[str] = []
    if not TITLE_RE.match(title.strip()):
        errs.append(f"invalid PR title (require Conventional Commits): {title!r}")
    label_set = {item.strip() for item in labels.split(",") if item.strip()}
    exempt = LARGE_LABEL in label_set or author.strip() in BOT_AUTHORS
    if net_lines > max_net_lines and not exempt:
        errs.append(
            f"PR net lines ({net_lines}) exceeds limit ({max_net_lines}); "
            f"split PR or add '{LARGE_LABEL}' label"
        )
    return errs


def run_self_tests() -> int:
    cases = [
        ("pos_valid_exact_limit", check_pr("feat(router): add cap check", net_lines=350), None),
        ("pos_breaking_no_scope", check_pr("feat!: drop legacy endpoint", net_lines=12), None),
        ("pos_oversized_labeled", check_pr("chore(ci): bulk update", net_lines=900, labels="prio:p1, size:approved-large"), None),
        ("pos_oversized_dependabot", check_pr("chore(deps): bump bandit", net_lines=900, author="dependabot[bot]"), None),
        ("pos_oversized_app_dependabot", check_pr("chore(deps): bump trivy", net_lines=900, author="app/dependabot"), None),
        ("pos_net_deletion", check_pr("refactor(core): delete dead code", net_lines=-500), None),
        ("neg_invalid_title", check_pr("Update some files", net_lines=10), "invalid PR title"),
        ("neg_short_subject", check_pr("fix: ab", net_lines=10), "invalid PR title"),
        ("neg_oversized_unlabeled", check_pr("feat(ci): huge change", net_lines=351, labels="prio:p2", author="duyendojhs"), "exceeds limit (350)"),
    ]
    res = [(n, (not e) if x is None else any(x in m for m in e), len(e)) for n, e, x in cases]
    for n, ok, cnt in res:
        print(f"[self-test] {'PASS' if ok else 'FAIL'}: {n} (errors={cnt})")
    return 0 if all(ok for _, ok, _ in res) else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate PR title and size hygiene.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--title", default=None)
    parser.add_argument("--net-lines", type=int, default=0)
    parser.add_argument("--max-net-lines", type=int, default=350)
    parser.add_argument("--labels", default="")
    parser.add_argument("--author", default="")
    args = parser.parse_args()
    if args.self_test:
        return run_self_tests()
    if args.title is None:
        parser.error("--title is required unless --self-test is set")
    errs = check_pr(args.title, args.net_lines, args.max_net_lines, args.labels, args.author)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs), file=sys.stderr)
        return 1
    print("OK: PR hygiene verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
