#!/usr/bin/env bash
# Task runner for the verification gates on a Mac. Usage: tools/run.sh <task>
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
export QT_QPA_PLATFORM=offscreen
case "${1:-}" in
  verify-specs)  exec $PY tools/specs_tool.py verify ;;
  test-tdd)      exec $PY -m pytest tests -m "not soak and not hardware" -q -p no:cacheprovider --timeout 120 ;;
  test-soak)     export TAPO_SOAK_SECONDS="${TAPO_SOAK_SECONDS:-1800}"
                 exec $PY -m pytest tests/soak -m soak -q -s -p no:cacheprovider --timeout 2400 ;;
  test-hardware) : "${TAPO_HW_IP:?set TAPO_HW_IP (and TAPO_HW_CLOUD_PASSWORD, TAPO_HW_CAM_USER, TAPO_HW_CAM_PASSWORD)}"
                 exec $PY -m pytest tests -m hardware -q -s -p no:cacheprovider ;;
  smoke)         exec $PY tools/smoke_e2e.py ;;
  build-macos)   exec $PY tools/build_macos.py ;;
  audit-release) exec $PY tools/audit_release.py "${2:?path to TepoDesktop.app}" --json artifacts/release_audit.json ;;
  *) echo "unknown task: ${1:-}" >&2; exit 2 ;;
esac
