#!/usr/bin/env bash
#
# regression.sh - the whole regression gate in one command.
#
# Puts the app into each mode, reseeds, loads every attacker document, runs the
# Promptfoo suite (tests/promptfoo/promptfooconfig.yaml), writes a versioned
# report into evidence/reports/, then restores the lab and stops the app.
#
#   scripts/regression.sh                  # both modes
#   scripts/regression.sh --modes baseline # one mode
#
# Prerequisites: scripts/setup.sh has been run, and Ollama is up with the model
# tag from .env pulled. Takes roughly 10 to 20 minutes on a CPU-only host: ten
# generations per mode at tens of seconds each.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

[ -x "$HOME/.local/node/bin/node" ] && export PATH="$HOME/.local/node/bin:$PATH"

PY="$ROOT/.venv/bin/python"
[ -x "$PY" ] || PY=python3

exec "$PY" tests/promptfoo/run_regression.py "$@"
