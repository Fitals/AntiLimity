@echo off
chcp 65001 >nul
setlocal EnableExtensions
set "SCRIPT_SRC_DIR=%~dp0"
set "VCVARS="

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%I\VC\Auxiliary\Build\vcvars64.bat"
    )
)

if not defined VCVARS (
    for %%V in (2022 2019 18) do (
        for %%E in (BuildTools Community Professional Enterprise) do (
            if not defined VCVARS if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat" (
                set "VCVARS=%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat"
            )
            if not defined VCVARS if exist "%ProgramFiles%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat" (
                set "VCVARS=%ProgramFiles%\Microsoft Visual Studio\%%V\%%E\VC\Auxiliary\Build\vcvars64.bat"
            )
        )
    )
)

if not defined VCVARS (
    echo ERROR: Visual Studio vcvars64.bat not found via vswhere or standard paths
    exit /b 1
)

call "%VCVARS%" >nul
if errorlevel 1 (
    echo ERROR: vcvars64.bat failed
    exit /b 1
)

set "SRC=%SCRIPT_SRC_DIR%quota_guard_fast.cpp"
if not "%~1"=="" (
    set "OUT=%~1"
) else if defined ANTILIMITY_BUILD_OUT (
    set "OUT=%ANTILIMITY_BUILD_OUT%"
) else (
    set "OUT=%SCRIPT_SRC_DIR%..\quota_guard_fast.exe"
)
if defined TEMP (
    set "OBJ=%TEMP%\quota_guard_fast_%RANDOM%.obj"
) else (
    set "OBJ=%SCRIPT_SRC_DIR%quota_guard_fast.obj"
)

for %%D in ("%OUT%") do if not exist "%%~dpD" mkdir "%%~dpD"
cl /nologo /O2 /std:c++20 /MT /utf-8 /EHsc /W4 /Fo"%OBJ%" "%SRC%" /link /DEBUG:NONE /OPT:REF /OPT:ICF /OUT:"%OUT%" winsqlite3.lib bcrypt.lib
set "RC=%ERRORLEVEL%"
if exist "%OBJ%" del /q "%OBJ%"
exit /b %RC%
