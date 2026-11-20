@echo off
setlocal
title ToolBridge MCP Gateway Demo Launcher

echo ===============================================================================
echo                      ToolBridge MCP Gateway Demo Launcher
echo ===============================================================================
echo.
echo   [1] Launch ToolBridge Gateway API + Web UI (http://localhost:8000)
echo   [2] Launch Streamlit Observability Dashboard (http://localhost:8501)
echo   [3] Run Automated Test Suite (209 passing tests)
echo   [0] Exit
echo.
echo ===============================================================================
set /p choice="Select an option [1-3, or 0 to exit]: "

if "%choice%"=="1" goto launch_api
if "%choice%"=="2" goto launch_dashboard
if "%choice%"=="3" goto run_tests
if "%choice%"=="0" goto end
goto launch_api

:launch_api
echo.
echo [*] Launching ToolBridge API on http://localhost:8000...
powershell -NoProfile -ExecutionPolicy Bypass -Command ".\.venv\Scripts\python.exe -m toolbridge.api.app"
goto end

:launch_dashboard
echo.
echo [*] Launching Streamlit Dashboard on http://localhost:8501...
powershell -NoProfile -ExecutionPolicy Bypass -Command ".\.venv\Scripts\streamlit.exe run src/toolbridge/dashboard/app.py"
goto end

:run_tests
echo.
echo [*] Running ToolBridge test suite...
.\.venv\Scripts\pytest.exe -q
pause
goto end

:end
