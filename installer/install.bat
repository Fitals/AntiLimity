@echo off
chcp 65001 >nul
title AntiLimity v0.1.0 (ACE v8.0 + QuotaGuard v8.0) - Installer
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" (
    echo [!] Installation exited with code %RC%. Check the message above.
)
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
