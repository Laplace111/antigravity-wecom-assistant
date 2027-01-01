@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

set "PY_EXE="
if exist "%~dp0.venv\Scripts\python.exe" set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not defined PY_EXE (
    for /f "delims=" %%I in ('where python.exe 2^>nul') do (
        if not defined PY_EXE (
            echo "%%I" | findstr /I /C:"WindowsApps" >nul
            if errorlevel 1 set "PY_EXE=%%I"
        )
    )
)
if not defined PY_EXE (
    where py.exe >nul 2>nul
    if not errorlevel 1 (
        py.exe -3 "%~dp0app.py" %*
        set "RC=%errorlevel%"
        if not "%RC%"=="0" pause
        exit /b %RC%
    )
)
if not defined PY_EXE set "PY_EXE=python.exe"

"%PY_EXE%" "%~dp0app.py" %*
set "RC=%errorlevel%"
if not "%RC%"=="0" pause
exit /b %RC%
