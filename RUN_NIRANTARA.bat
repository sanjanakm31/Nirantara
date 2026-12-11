@echo off
setlocal
cd /d "%~dp0"
title NIRANTARA - Local Portfolio Demo

echo.
echo  NIRANTARA - Infrastructure Operations Platform
echo -----------------------------------------------
echo.

if not exist ".venv\Scripts\python.exe" (
  echo [1/3] Creating the project Python environment...
  where py >nul 2>nul
  if not errorlevel 1 (
    py -3 -m venv .venv
  ) else (
    where python >nul 2>nul
    if errorlevel 1 (
      echo Python 3.11 or newer is required. Install Python or use the existing .venv.
      pause
      exit /b 1
    )
    python -m venv .venv
  )
  if errorlevel 1 goto :error
)

.venv\Scripts\python.exe -c "import sys; sys.exit(0 if sys.version_info >= (3,11) else 1)"
if errorlevel 1 (
  echo Python 3.11 or newer is required. Recreate .venv with a supported Python installation.
  pause
  exit /b 1
)

if not exist ".venv\.nirantara-dependencies-ready" (
  echo [2/3] Installing first-run dependencies...
  .venv\Scripts\python.exe -m pip install --disable-pip-version-check --upgrade pip
  if errorlevel 1 goto :error
  .venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.txt
  if errorlevel 1 goto :error
  echo release-2026-12-11>".venv\.nirantara-dependencies-ready"
) else (
  echo [2/3] Python dependencies already installed.
)

set NIRANTARA_DB_BACKEND=sqlite
set NIRANTARA_DATABASE=%CD%\data\nirantara.db
set NIRANTARA_HOST=127.0.0.1
set NIRANTARA_PORT=8765
set NIRANTARA_DEMO_MODE=true
set NIRANTARA_PUBLIC_DEMO=false
set NIRANTARA_COOKIE_SECURE=false
if "%NIRANTARA_SECRET_KEY%"=="" set NIRANTARA_SECRET_KEY=local-development-only-change-before-deployment

echo.
echo [3/3] Starting NIRANTARA on http://127.0.0.1:8765
echo Local SQLite demo mode. Keep this window open.
echo Press CTRL+C to stop.
echo.
start "NIRANTARA Browser" cmd /c "ping 127.0.0.1 -n 3 ^>nul ^& start http://127.0.0.1:8765"
.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8765
exit /b 0

:error
echo.
echo NIRANTARA could not start. Review the error above.
pause
exit /b 1
