@echo off
chcp 65001 >nul
title AntiLimity v0.1.4.1 - Installer
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if not "%RC%"=="0" (
    echo [!] Installation exited with code %RC%. Check the message above.
)
if "%ANTILIMITY_NO_PAUSE%"=="" pause
exit /b %RC%
