@echo off
chcp 65001 >nul
title AntiLimity v0.1.4.1 - Quota Audit & Telemetry
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONDONTWRITEBYTECODE=1"
set "AUDIT=%USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py"
if exist "%AUDIT%" goto :have_audit
echo [!] Audit script not found: %USERPROFILE%\.gemini\config\scripts\agy_quota_audit.py
echo Run installer\install.bat first.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b 1
:have_audit
set "PYEXE="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try { (Get-Content -Raw -Encoding UTF8 -LiteralPath ($env:USERPROFILE + '\.gemini\config\mcp_config.json') | ConvertFrom-Json).mcpServers.ace.command } catch { '' }"`) do set "PYEXE=%%i"
if "%PYEXE%"=="" set "PYEXE=python"
if "%~1"=="" goto :default_audit
"%PYEXE%" -B "%AUDIT%" %*
goto :done
:default_audit
"%PYEXE%" -B "%AUDIT%" --days 7 --events --radar
:done
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
