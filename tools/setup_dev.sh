#!/usr/bin/env bash
# One-shot developer setup on a Mac (see README_MACOS.md section 2). Usage: tools/setup_dev.sh [python3.12]
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${1:-python3.12}"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' || { echo "Python >= 3.12 required ($PY)"; exit 1; }
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install --upgrade pip -q
.venv/bin/python -m pip install -e ".[dev]" -q
git config core.autocrlf false
if command -v ffmpeg >/dev/null || [ -n "${TAPO_FFMPEG:-}" ]; then echo "ffmpeg: ${TAPO_FFMPEG:-$(command -v ffmpeg)}"; else echo "WARNING: ffmpeg not found: brew install ffmpeg (or set TAPO_FFMPEG)"; fi
export QT_QPA_PLATFORM=offscreen TAPO_DESKTOP_HOME="${TAPO_DESKTOP_HOME:-$(mktemp -d)}"
.venv/bin/python tools/specs_tool.py verify
.venv/bin/python -m tapo_desktop --selftest
echo "Setup OK. Run the tests: tools/run.sh test-tdd"
