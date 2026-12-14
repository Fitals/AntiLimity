@echo off
chcp 65001 >nul
title AntiLimity v0.1.4.1 - UltraCode Control
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONDONTWRITEBYTECODE=1"
set "ULTRACODE_PY=%USERPROFILE%\.gemini\config\scripts\ace_ultracode.py"
if exist "%ULTRACODE_PY%" goto :have_uc
set "ULTRACODE_PY=%~dp0..\payload\scripts\ace_ultracode.py"
if exist "%ULTRACODE_PY%" goto :have_uc
echo [!] UltraCode script not found: %USERPROFILE%\.gemini\config\scripts\ace_ultracode.py
echo Run installer\install.bat first.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b 1
:have_uc
set "PYEXE="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try { (Get-Content -Raw -Encoding UTF8 -LiteralPath ($env:USERPROFILE + '\.gemini\config\mcp_config.json') | ConvertFrom-Json).mcpServers.ace.command } catch { '' }"`) do set "PYEXE=%%i"
if "%PYEXE%"=="" set "PYEXE=python"
if "%~1"=="" goto :run_default
"%PYEXE%" -B "%ULTRACODE_PY%" %*
goto :done
:run_default
"%PYEXE%" -B "%ULTRACODE_PY%" status
:done
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
