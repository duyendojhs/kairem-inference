#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---all}"
case "$MODE" in
  --self-test-only|--governance|--compose|--all) ;;
  *) echo "Usage: $0 [--self-test-only|--governance|--compose|--all]" >&2; exit 2 ;;
esac
PY="$(python3 --version >/dev/null 2>&1 && echo python3 || echo python)"
SCRIPTS=(check_governance.py check_invariants.py check_action_shas.py check_single_owner.py check_no_skips.py verify_compose_env.py)
run_step() { echo "==> scripts/ci/$*"; "$PY" "$ROOT/scripts/ci/$1" "${@:2}"; }
[[ "$MODE" == "--self-test-only" || "$MODE" == "--all" ]] && for s in "${SCRIPTS[@]}"; do run_step "$s" --self-test; done
[[ "$MODE" == "--governance" || "$MODE" == "--all" ]] && for s in "${SCRIPTS[@]:0:5}"; do run_step "$s"; done
[[ "$MODE" == "--compose" || "$MODE" == "--all" ]] && run_step verify_compose_env.py
echo "ALL CHECKS PASSED ($MODE)."
