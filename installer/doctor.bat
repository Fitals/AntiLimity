@echo off
chcp 65001 >nul
title AntiLimity v0.1.3 - Health Doctor
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "AUDIT=%USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py"
if not exist "%AUDIT%" (
    echo [!] Audit script not found: %AUDIT%
    echo Run installer\install.bat first.
    if "%ANTILIMITY_NO_PAUSE%"=="" pause
    exit /b 1
)
set "PYEXE="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try { (Get-Content -Raw -Encoding UTF8 -LiteralPath ($env:USERPROFILE + '\.gemini\config\mcp_config.json') | ConvertFrom-Json).mcpServers.ace.command } catch { '' }"`) do set "PYEXE=%%i"
if "%PYEXE%"=="" set "PYEXE=python"
if /i "%~1"=="--gc-cache" (
    "%PYEXE%" -B "%AUDIT%" %*
) else if /i "%~1"=="--doctor" (
    "%PYEXE%" -B "%AUDIT%" %*
) else if /i "%~1"=="--mode" (
    "%PYEXE%" -B "%AUDIT%" %*
) else if /i "%~1"=="--admin-status" (
    "%PYEXE%" -B "%AUDIT%" %*
) else if /i "%~1"=="--admin-audit" (
    "%PYEXE%" -B "%AUDIT%" %*
) else if /i "%~1"=="--admin-rollback" (
    "%PYEXE%" -B "%AUDIT%" %*
) else (
    "%PYEXE%" -B "%AUDIT%" --doctor %*
)
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
