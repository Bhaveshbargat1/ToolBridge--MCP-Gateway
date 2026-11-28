#!/usr/bin/env bash
# ==============================================================================
# ToolBridge Enterprise MCP Gateway — One-Click Launcher (POSIX / Linux / macOS)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==============================================================================="
echo "               ToolBridge Enterprise MCP Gateway — One-Click Launcher"
echo "==============================================================================="
echo

# 1. Virtual Environment Check
PYTHON_BIN=""
if [ -f "$SCRIPT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/Scripts/python.exe"
else
    echo "[ERROR] Python virtual environment not found in .venv"
    echo "Please set up the environment first:"
    echo "  python3 -m venv .venv"
    echo "  source .venv/bin/activate && pip install -e ."
    exit 1
fi

STREAMLIT_BIN=""
if [ -f "$SCRIPT_DIR/.venv/bin/streamlit" ]; then
    STREAMLIT_BIN="$SCRIPT_DIR/.venv/bin/streamlit"
elif [ -f "$SCRIPT_DIR/.venv/Scripts/streamlit.exe" ]; then
    STREAMLIT_BIN="$SCRIPT_DIR/.venv/Scripts/streamlit.exe"
fi

# 2. Configuration Check
if [ ! -f "$SCRIPT_DIR/.env" ]; then
    echo "[WARNING] Configuration file .env not found."
    if [ -f "$SCRIPT_DIR/.env.example" ]; then
        echo "Creating .env from .env.example ..."
        cp "$SCRIPT_DIR/.env.example" "$SCRIPT_DIR/.env"
        echo "[OK] Created default .env"
    else
        echo "[ERROR] .env.example not found."
        exit 1
    fi
fi

echo "[*] Python environment: Verified ($PYTHON_BIN)"
echo "[*] Configuration: Verified (.env)"
echo

# 3. Start Gateway Backend in Background
echo "[*] Starting ToolBridge Gateway Backend on port 8000..."
"$PYTHON_BIN" -m toolbridge.api.app &
GATEWAY_PID=$!

cleanup() {
    echo
    echo "[*] Shutting down ToolBridge Gateway (PID $GATEWAY_PID)..."
    kill "$GATEWAY_PID" 2>/dev/null || true
    echo "[OK] Shutdown complete."
}
trap cleanup EXIT INT TERM

# 4. Wait for Gateway Probe
echo "[*] Waiting for gateway to become healthy at http://127.0.0.1:8000/health/live ..."
for i in {1..15}; do
    if curl -sf http://127.0.0.1:8000/health/live >/dev/null 2>&1; then
        echo "[OK] Gateway Backend is alive and healthy!"
        break
    fi
    sleep 1
done

# 5. Start Dashboard
echo
echo "[*] Starting Streamlit Observability Dashboard on port 8501..."
if [ -n "$STREAMLIT_BIN" ]; then
    "$STREAMLIT_BIN" run src/toolbridge/dashboard/app.py --server.port 8501
else
    "$PYTHON_BIN" -m streamlit run src/toolbridge/dashboard/app.py --server.port 8501
fi
