@echo off
setlocal EnableExtensions
rem BareMetal Android Linux v0.5.0 Windows one-click installer.
rem Default: double-click launches the interactive wizard.
rem Arguments are passed through to install.py.
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
    if not errorlevel 1 set "PY_CMD=python"
)
if not defined PY_CMD (
    where py >nul 2>nul
    if not errorlevel 1 (
        py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
        if not errorlevel 1 set "PY_CMD=py -3"
    )
)

if not defined PY_CMD (
    echo.
    echo [ERROR] Python 3.10 or newer was not found.
    echo Please install Python from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH", then run install.bat again.
    echo.
    pause
    exit /b 1
)

if "%~1"=="" (
    %PY_CMD% install.py --interactive
) else (
    %PY_CMD% install.py %*
)
set "RC=%ERRORLEVEL%"

echo.
pause
exit /b %RC%
