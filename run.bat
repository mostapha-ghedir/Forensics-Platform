@echo off
REM dfp - Digital Forensics Platform launcher for Windows
REM Single-file setup + run: creates venv, installs deps, runs self-check, starts web UI
REM Usage: run.bat [--skip-tests] [--port N] [--case DIR] [--no-browser]

setlocal enabledelayedexpansion

set "ROOT=%~dp0"
cd /d "%ROOT%"

set "VENV=%ROOT%venv"
set "PY=%VENV%\Scripts\python.exe"
set "PIP=%VENV%\Scripts\pip.exe"
set "CASE=cases\workspace"
set "PORT=8765"
set "SKIP_TESTS=0"
set "OPEN_BROWSER=1"
set "REINSTALL=0"

REM --- Parse arguments ---
:parse_args
if "%~1"=="" goto :args_done
if "%~1"=="--skip-tests" set "SKIP_TESTS=1" & shift & goto :parse_args
if "%~1"=="--no-browser" set "OPEN_BROWSER=0" & shift & goto :parse_args
if "%~1"=="--reinstall" set "REINSTALL=1" & shift & goto :parse_args
if "%~1"=="--port" (
    if "%~2"=="" (echo ERROR: --port needs a number & pause & exit /b 1)
    set "PORT=%~2" & shift & shift & goto :parse_args
)
if "%~1"=="--case" (
    if "%~2"=="" (echo ERROR: --case needs a directory & pause & exit /b 1)
    set "CASE=%~2" & shift & shift & goto :parse_args
)
if "%~1"=="--help" goto :show_help
if "%~1"=="/?" goto :show_help
echo Unknown argument: %1
echo.
goto :show_help

:args_done

REM --- Colors (ANSI) ---
for /f %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "RED=%ESC%[31m"
set "GRN=%ESC%[32m"
set "YEL=%ESC%[33m"
set "BLU=%ESC%[34m"
set "BLD=%ESC%[1m"
set "RST=%ESC%[0m"

echo %BLD%===========================================%RST%
echo %BLD%   DFP - Digital Forensics Platform   %RST%
echo %BLD%===========================================%RST%
echo.

REM --- Step 1: Find Python >= 3.12 ---
echo %BLD%[1/6] Checking for Python 3.12+ ...%RST%
set "PYCMD="
for %%p in (py -3.14 py -3.13 py -3.12 py -3 python3.14 python3.13 python3.12 python3 python) do (
    if not defined PYCMD (
        %%p -c "import sys; sys.exit(0 if sys.version_info >= (3,12) else 1)" >nul 2>&1
        if not errorlevel 1 set "PYCMD=%%p"
    )
)
if not defined PYCMD (
    echo %RED%ERROR: Python 3.12+ not found on PATH.%RST%
    echo.
    echo Install Python from: https://www.python.org/downloads/
    echo Make sure to check "Add python.exe to PATH" during installation.
    echo Then open a NEW terminal and run this script again.
    echo.
    echo Or use winget:  winget install Python.Python.3.12
    pause
    exit /b 1
)

echo %GRN%  Found: %PYCMD%%RST%
echo.

REM --- Step 2: Create/refresh virtual environment ---
echo %BLD%[2/6] Setting up virtual environment (venv) ...%RST%

if not exist "%VENV%" goto :create_venv

if "%REINSTALL%"=="1" goto :remove_venv

"%PY%" -c "import sys; sys.exit(0)" >nul 2>&1
if errorlevel 1 goto :remove_venv

echo %GRN%  Reusing existing venv%RST%
goto :venv_done

:remove_venv
echo %YEL%  Removing existing venv...%RST%
rmdir /s /q "%VENV%" 2>nul

:create_venv
echo %BLU%  Creating virtual environment...%RST%
%PYCMD% -m venv "%VENV%"
if errorlevel 1 (
    echo %RED%ERROR: Failed to create virtual environment.%RST%
    pause
    exit /b 1
)
echo %GRN%  Created: %VENV%%RST%

:venv_done
echo.

REM --- Step 3: Install dependencies ---
echo %BLD%[3/6] Installing dependencies (dev, volatility, yara, disk) ...%RST%
echo %YEL%  This may take a few minutes on first run (~100 MB download)...%RST%
"%PIP%" install --disable-pip-version-check --progress-bar on --upgrade pip >nul 2>&1

REM Try installing with yara first; if it fails (needs C++ build tools), fall back to core+volatility+disk
"%PIP%" install --disable-pip-version-check --progress-bar on -e ".[dev,volatility,yara,disk]"
if not errorlevel 1 goto :deps_ok

echo %YEL%  yara-python requires Microsoft C++ Build Tools (not installed).%RST%
echo %YEL%  Falling back to core + volatility + disk (yara signals will be skipped).%RST%
echo %YEL%  To enable YARA: install VS Build Tools from https://visualstudio.microsoft.com/visual-cpp-build-tools/%RST%
"%PIP%" install --disable-pip-version-check --progress-bar on -e ".[dev,volatility,disk]"
if errorlevel 1 (
    echo %RED%ERROR: Failed to install dependencies.%RST%
    echo Check your internet connection and try again.
    echo You can also run manually: %PIP% install -e ".[dev,volatility,disk]"
    pause
    exit /b 1
)

:deps_ok
echo %GRN%  Dependencies installed successfully.%RST%
echo.

REM --- Step 4: Self-check (doctor) ---
echo %BLD%[4/6] Running self-check (doctor) ...%RST%
"%PY%" tools/doctor.py
if errorlevel 1 (
    echo %RED%Self-check failed. See output above.%RST%
    pause
    exit /b 1
)
echo %GRN%  Self-check passed.%RST%
echo.

REM --- Step 5: Run tests (optional) ---
if "%SKIP_TESTS%"=="1" goto :skip_tests

echo %BLD%[5/6] Running tests (pytest + ruff + lint-imports) ...%RST%
"%PY%" -m pytest -q
if errorlevel 1 (
    echo %RED%Tests failed. Fix them or run with --skip-tests to bypass.%RST%
    pause
    exit /b 1
)
"%PY%" -m ruff check .
if errorlevel 1 (
    echo %RED%Lint failed. Run: %PY% -m ruff format .%RST%
    pause
    exit /b 1
)
if exist "%VENV%\Scripts\lint-imports.exe" (
    "%VENV%\Scripts\lint-imports.exe" >nul
    if errorlevel 1 (
        echo %RED%Architecture contracts broken (lint-imports).%RST%
        pause
        exit /b 1
    )
)
echo %GRN%  All tests passed, lint clean, contracts kept.%RST%
goto :tests_done

:skip_tests
echo %BLD%[5/6] Skipping tests (--skip-tests specified).%RST%

:tests_done
echo.

REM --- Step 6: Ensure workspace case exists ---
echo %BLD%[6/6] Preparing workspace case ...%RST%
if exist "%CASE%\case.json" goto :case_exists

if not exist "%CASE%" goto :create_case

dir "%CASE%" /b /a-d 2>nul | findstr /r /c:"." >nul
if not errorlevel 1 (
    echo %RED%ERROR: %CASE% exists but is not a dfp case. Choose another folder with --case DIR.%RST%
    pause
    exit /b 1
)

:create_case
echo %BLU%  Creating new workspace case...%RST%
"%PY%" -m dfp.cli.main case init "%CASE%" --name "workspace" >nul
if errorlevel 1 (
    echo %RED%Failed to create case.%RST%
    pause
    exit /b 1
)
echo %GRN%  Workspace case created at %CASE%%RST%
goto :case_done

:case_exists
echo %GRN%  Using existing workspace case at %CASE%%RST%

:case_done
echo.

REM --- Launch Web UI ---
echo %BLD%===========================================%RST%
echo %BLD%   Starting Web UI on http://127.0.0.1:%PORT%   %RST%
echo %BLD%===========================================%RST%
echo.
echo Press Ctrl+C to stop the server.
echo.

set "SERVE_ARGS=%CASE% --port %PORT%"
if "%OPEN_BROWSER%"=="1" set "SERVE_ARGS=%SERVE_ARGS% --open"

"%PY%" -m dfp.cli.main serve %SERVE_ARGS%

echo.
echo %YEL%Server stopped. Press any key to close this window...%RST%
pause
exit /b 0

:show_help
echo %BLD%Usage:%RST% run.bat [options]
echo.
echo %BLD%Options:%RST%
echo   --skip-tests     Skip test suite on startup (faster startup)
echo   --no-browser     Do not open browser automatically
echo   --reinstall      Force recreate virtual environment
echo   --port N         Port for web UI (default: 8765)
echo   --case DIR       Workspace case directory (default: cases\workspace)
echo   --help, /?       Show this help
echo.
echo %BLD%Examples:%RST%
echo   run.bat                    ^<-- Full setup + tests + web UI
echo   run.bat --skip-tests       ^<-- Skip tests, start web UI faster
echo   run.bat --port 8080        ^<-- Custom port
echo   run.bat --case mycase      ^<-- Use different case folder
echo.
pause
exit /b 0