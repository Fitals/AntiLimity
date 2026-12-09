@echo off
chcp 65001 >nul
title AntiLimity v0.1.0 (ACE v8.0 + QuotaGuard v8.0) - Uninstaller
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
