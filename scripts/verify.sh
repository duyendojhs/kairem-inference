#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---all}"
case "$MODE" in
  --self-test-only|--governance|--compose|--all) ;;
  *) echo "Usage: $0 [--self-test-only|--governance|--compose|--all]" >&2; exit 2 ;;
esac
if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else echo "Python 3 not found in PATH." >&2; exit 1; fi
SCRIPTS=(check_governance.py check_invariants.py check_action_shas.py check_single_owner.py check_no_skips.py verify_compose_env.py)
run_step() { echo "==> scripts/ci/$*"; "$PY" "$ROOT/scripts/ci/$1" "${@:2}"; }
if [[ "$MODE" == "--self-test-only" || "$MODE" == "--all" ]]; then
  for s in "${SCRIPTS[@]}"; do run_step "$s" --self-test; done
fi
if [[ "$MODE" == "--governance" || "$MODE" == "--all" ]]; then
  for s in "${SCRIPTS[@]:0:5}"; do run_step "$s"; done
fi
if [[ "$MODE" == "--compose" || "$MODE" == "--all" ]]; then
  run_step verify_compose_env.py
fi
echo "ALL CHECKS PASSED ($MODE)."
