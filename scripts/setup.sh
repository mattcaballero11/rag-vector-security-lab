#!/usr/bin/env bash
#
# setup.sh - one command to make the lab runnable from a clean checkout.
#
# Idempotent: safe to run again. It creates the Python virtualenv, installs the
# pinned dependencies, sets up a local Node plus Promptfoo for the regression
# gate, installs Semgrep in its own venv for the optional code-review pass, and
# creates .env from the example if it is missing.
#
#   scripts/setup.sh
#
# Nothing here needs root. Node is installed under ~/.local/node so no system
# package manager is touched. If you already have Node >= 18 on PATH it is used
# as is.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

NODE_VERSION="22.14.0"
NODE_DIR="$HOME/.local/node"
PY="${PYTHON:-python3.13}"

say() { printf '\n=== %s ===\n' "$1"; }

# --- 1. Python app virtualenv ------------------------------------------------
say "app virtualenv (.venv)"
if [ ! -x .venv/bin/python ]; then
  command -v "$PY" >/dev/null || PY=python3
  "$PY" -m venv .venv
fi
TMPDIR="$ROOT/.pip-tmp" .venv/bin/pip install -q --upgrade pip
TMPDIR="$ROOT/.pip-tmp" .venv/bin/pip install -q -r requirements.txt
echo "ok: $(.venv/bin/python --version)"

# --- 2. Semgrep virtualenv (optional code-review pass) ----------------------
say "semgrep virtualenv (.venv-semgrep)"
if [ ! -x .venv-semgrep/bin/semgrep ]; then
  command -v "$PY" >/dev/null || PY=python3
  "$PY" -m venv .venv-semgrep
  TMPDIR="$ROOT/.pip-tmp" .venv-semgrep/bin/pip install -q --upgrade pip
  TMPDIR="$ROOT/.pip-tmp" .venv-semgrep/bin/pip install -q semgrep
fi
echo "ok: semgrep $(.venv-semgrep/bin/semgrep --version 2>/dev/null | tail -1)"

# --- 3. Node + Promptfoo (regression gate) ---------------------------------
say "node + promptfoo"
if command -v node >/dev/null 2>&1 && node -e 'process.exit(process.versions.node.split(".")[0] >= 18 ? 0 : 1)'; then
  echo "using system node $(node --version)"
else
  if [ ! -x "$NODE_DIR/bin/node" ]; then
    mkdir -p "$NODE_DIR"
    TARBALL="node-v${NODE_VERSION}-linux-x64.tar.xz"
    echo "downloading $TARBALL to $NODE_DIR"
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/${TARBALL}" \
      | tar -xJ -C "$NODE_DIR" --strip-components=1
  fi
  export PATH="$NODE_DIR/bin:$PATH"
  echo "using local node $(node --version) (add $NODE_DIR/bin to PATH)"
fi

export npm_config_cache="$HOME/.local/npm-cache"
if [ ! -x tests/promptfoo/node_modules/.bin/promptfoo ]; then
  ( cd tests/promptfoo && npm install --no-fund --no-audit --silent )
fi
echo "ok: promptfoo $(tests/promptfoo/node_modules/.bin/promptfoo --version 2>/dev/null | tail -1)"

# --- 4. .env --------------------------------------------------------------
say ".env"
if [ ! -f .env ]; then
  cp .env.example .env
  echo "created .env from .env.example (LAB_MODE=baseline)"
else
  echo "ok: .env already exists"
fi

# --- 5. git hook --------------------------------------------------------
say "pre-commit privacy guard"
if [ -d .git ] && [ "$(git config --get core.hooksPath || true)" != ".githooks" ]; then
  git config core.hooksPath .githooks
  echo "enabled .githooks/pre-commit"
else
  echo "ok: hook already wired (or not a git repo)"
fi

cat <<'EOF'

=== setup complete ===

Next (one command per step):

  1. Start Ollama and pull the model tag in .env (default llama3.2:3b-instruct-q4_K_M)
  2. scripts/lab_ctl.py start --mode baseline
  3. scripts/lab_ctl.py reseed
  4. python scripts/run_scenario.py --scenario R2-01 --mode baseline
  5. scripts/regression.sh            # full Promptfoo gate, both modes
  6. python scripts/compare_modes.py  # baseline-vs-hardened summary for the README

If Node was installed locally, add it to PATH for this shell:
  export PATH="$HOME/.local/node/bin:$PATH"
EOF
