@echo off
setlocal
cd /d "%~dp0"
title NIRANTARA - PostgreSQL Local

if not exist ".venv\Scripts\python.exe" (
  echo Project Python environment not found. Run RUN_NIRANTARA.bat first or create .venv.
  pause
  exit /b 1
)
if not exist ".env.db" (
  echo Private .env.db file not found.
  pause
  exit /b 1
)

set NIRANTARA_DB_BACKEND=postgresql
set NIRANTARA_DEMO_MODE=false
set NIRANTARA_HOST=127.0.0.1
set NIRANTARA_PORT=8765
set NIRANTARA_COOKIE_SECURE=false
if "%NIRANTARA_SECRET_KEY%"=="" for /f "delims=" %%K in ('".venv\Scripts\python.exe" -c "import secrets; print(secrets.token_urlsafe(48))"') do set NIRANTARA_SECRET_KEY=%%K

echo.
echo NIRANTARA - PostgreSQL local verification mode
echo ----------------------------------------------
echo Database: PostgreSQL + PostGIS
 echo URL: http://127.0.0.1:8765
 echo This launcher is for local testing only, not public production.
echo Keep this window open while using NIRANTARA.
echo.
start "NIRANTARA Browser" cmd /c "ping 127.0.0.1 -n 3 ^>nul ^& start http://127.0.0.1:8765"
.venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8765
