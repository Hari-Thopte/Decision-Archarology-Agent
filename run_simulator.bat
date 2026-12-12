@echo off
title Decision Archaeology Agent — Live Workbench
echo ========================================================
echo   Launching Decision Archaeology Agent Live Workbench
echo ========================================================
echo.

python --version >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [OK] Launching local HTTP server with Python on port 8080...
    start http://localhost:8080/landing.html
    python -m http.server 8080
    goto :end
)

call npx --version >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [OK] Launching local HTTP server with npx serve...
    start http://localhost:8080/landing.html
    call npx serve -p 8080 .
    goto :end
)

echo [INFO] Opening landing.html directly...
start "" "%~dp0landing.html"

:end

