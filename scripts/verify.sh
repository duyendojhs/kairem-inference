#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [--all|--governance|--compose|--self-test|--self-test-only]" >&2; exit 2
fi
case "${1:---all}" in
  --all) MODE="all" ;;
  --governance) MODE="governance" ;;
  --compose) MODE="compose" ;;
  --self-test|--self-test-only) MODE="self-test-only" ;;
  *) echo "Usage: $0 [--all|--governance|--compose|--self-test|--self-test-only]" >&2; exit 2 ;;
esac
if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else echo "Python 3 not found in PATH." >&2; exit 1; fi
exec "$PY" "$ROOT/scripts/ci/run_checks.py" --mode "$MODE"
