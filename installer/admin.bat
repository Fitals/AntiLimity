@echo off
chcp 65001 >nul
title AntiLimity v0.1.3 - Admin Mode Control
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONDONTWRITEBYTECODE=1"
set "ADMIN_PY=%USERPROFILE%\.gemini\config\scripts\ace_admin.py"
if not exist "%ADMIN_PY%" (
    if exist "%~dp0..\payload\scripts\ace_admin.py" (
        set "ADMIN_PY=%~dp0..\payload\scripts\ace_admin.py"
    ) else (
        echo [!] Admin Mode script not found: %ADMIN_PY%
        echo Run installer\install.bat first.
        if "%ANTILIMITY_NO_PAUSE%"=="" pause
        exit /b 1
    )
)
set "PYEXE="
for /f "usebackq delims=" %%i in (`powershell -NoProfile -Command "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try { (Get-Content -Raw -Encoding UTF8 -LiteralPath ($env:USERPROFILE + '\.gemini\config\mcp_config.json') | ConvertFrom-Json).mcpServers.ace.command } catch { '' }"`) do set "PYEXE=%%i"
if "%PYEXE%"=="" set "PYEXE=python"
if "%~1"=="" (
    "%PYEXE%" -B "%ADMIN_PY%"
    goto :done
)
if /i "%~1"=="on" (
    if "%~2"=="" (
        "%PYEXE%" -B "%ADMIN_PY%" mode admin --root "%CD%"
    ) else if /i "%~2"=="--json" (
        "%PYEXE%" -B "%ADMIN_PY%" mode admin --root "%CD%" --json
    ) else (
        "%PYEXE%" -B "%ADMIN_PY%" mode admin --root "%~2" %3 %4 %5 %6 %7 %8 %9
    )
    goto :done
)
if /i "%~1"=="off" (
    "%PYEXE%" -B "%ADMIN_PY%" mode default %2 %3 %4 %5 %6 %7 %8 %9
    goto :done
)
"%PYEXE%" -B "%ADMIN_PY%" %*
:done
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
