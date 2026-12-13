@echo off
chcp 65001 >nul
title AntiLimity v0.1.1 - Quota Audit & Telemetry
set "AUDIT=%USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py"
if not exist "%AUDIT%" (
    echo [!] Audit script not found: %AUDIT%
    echo Run installer\install.bat first.
    if "%ANTILIMITY_NO_PAUSE%"=="" pause
    exit /b 1
)
set "PYEXE="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "try { (Get-Content -Raw -LiteralPath ($env:USERPROFILE + '\.gemini\config\mcp_config.json') | ConvertFrom-Json).mcpServers.ace.command } catch { '' }"`) do set "PYEXE=%%i"
if "%PYEXE%"=="" set "PYEXE=python"
if "%~1"=="" (
    "%PYEXE%" -B "%AUDIT%" --days 7 --events --radar
) else (
    "%PYEXE%" -B "%AUDIT%" %*
)
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
