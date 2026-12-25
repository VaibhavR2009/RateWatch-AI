#!/usr/bin/env bash
# Portable launcher for RateWatch AI on Linux / macOS (zero hardcoded paths).
# Works from ANY folder on ANY computer. Auto-creates or rebuilds .venv if moved.
#
# Examples:
#   ./start.sh                      # Launches background scheduler + local Web UI
#   ./start.sh list                 # Lists monitored sites and schedules
#   ./start.sh doctor --check-api   # Runs security & live Gemini API check

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$PROJECT_ROOT/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
PYVENV_CFG="$VENV_DIR/pyvenv.cfg"
REQUIREMENTS="$PROJECT_ROOT/requirements.txt"
ENV_FILE="$PROJECT_ROOT/.env"
ENV_EXAMPLE="$PROJECT_ROOT/.env.example"

NEEDS_VENV=0
if [ ! -x "$VENV_PYTHON" ]; then
    NEEDS_VENV=1
elif [ -f "$PYVENV_CFG" ]; then
    if grep -q '^command =' "$PYVENV_CFG" && ! grep -Fq "$VENV_DIR" "$PYVENV_CFG"; then
        echo "[RateWatch AI] Detected moved folder — rebuilding portable virtual environment..."
        rm -rf "$VENV_DIR"
        NEEDS_VENV=1
    fi
fi

if [ "$NEEDS_VENV" -eq 1 ]; then
    SYS_PYTHON="$(command -v python3 || command -v python || true)"
    if [ -z "$SYS_PYTHON" ]; then
        echo "Error: Python 3.10+ not found on PATH." >&2
        exit 1
    fi
    echo "[RateWatch AI] Creating virtual environment in $VENV_DIR..."
    "$SYS_PYTHON" -m venv "$VENV_DIR"
    echo "[RateWatch AI] Installing free dependencies from requirements.txt..."
    "$VENV_PYTHON" -m pip install -r "$REQUIREMENTS"
fi

if [ ! -f "$ENV_FILE" ] && [ -f "$ENV_EXAMPLE" ]; then
    cp "$ENV_EXAMPLE" "$ENV_FILE"
    chmod 600 "$ENV_FILE" 2>/dev/null || true
    echo "[RateWatch AI] Created .env from .env.example."
    echo "               Add your free GEMINI_API_KEY to .env before running discovery."
fi

cd "$PROJECT_ROOT"
if [ "$#" -eq 0 ]; then
    exec "$VENV_PYTHON" -m ratewatch daemon --with-ui
else
    exec "$VENV_PYTHON" -m ratewatch "$@"
fi
