@echo off
setlocal enabledelayedexpansion
title ToolBridge Enterprise MCP Gateway Launcher

echo ===============================================================================
echo                ToolBridge Enterprise MCP Gateway — One-Click Launcher
echo ===============================================================================
echo.

:: 1. Check Python and Virtual Environment
if not exist "%~dp0.venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .venv\Scripts\python.exe
    echo Please create and install dependencies first:
    echo   python -m venv .venv
    echo   .\.venv\Scripts\pip install -e .
    echo.
    pause
    exit /b 1
)

:: 2. Check Configuration File (.env)
if not exist "%~dp0.env" (
    echo [WARNING] Configuration file .env not found.
    if exist "%~dp0.env.example" (
        echo Copying .env.example to .env ...
        copy "%~dp0.env.example" "%~dp0.env" >nul
        echo [OK] Created default .env from template.
    ) else (
        echo [ERROR] Neither .env nor .env.example found.
        pause
        exit /b 1
    )
)

echo [*] Python environment: Verified (.venv)
echo [*] Configuration: Verified (.env)
echo.

:: 3. Start FastAPI Management Gateway Backend
echo [*] Starting ToolBridge Gateway Backend (Port 8000)...
start "ToolBridge Gateway Backend" cmd /k "cd /d \"%~dp0\" && .\.venv\Scripts\python.exe -m toolbridge.api.app"

:: 4. Wait for Gateway Liveness Probe
echo [*] Waiting for gateway to become healthy at http://127.0.0.1:8000/health/live ...
set /a attempts=0
:wait_loop
timeout /t 1 /nobreak >nul
powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/health/live' -TimeoutSec 1 -UseBasicParsing; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }"
if !errorlevel! equ 0 (
    echo [OK] Gateway Backend is alive and healthy!
    goto launch_dashboard
)
set /a attempts+=1
if !attempts! geq 15 (
    echo [WARNING] Gateway probe timed out after 15 seconds. Proceeding to launch dashboard...
    goto launch_dashboard
)
goto wait_loop

:launch_dashboard
echo.
echo [*] Starting Streamlit Observability Dashboard (Port 8501)...
echo [*] Dashboard will open automatically in your browser: http://localhost:8501
echo.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ".\.venv\Scripts\streamlit.exe run src/toolbridge/dashboard/app.py --server.port 8501 --server.headless false"

echo.
echo ToolBridge session closed.
