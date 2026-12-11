@echo off
setlocal
cd /d "%~dp0"
title NIRANTARA - PostgreSQL Recovery Verification
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\VERIFY_POSTGRES_RECOVERY.ps1"
if errorlevel 1 (
  echo.
  echo Recovery verification failed. Preserve the database and review the error above.
  pause
  exit /b 1
)
echo.
echo PostgreSQL backup, restore rehearsal and read-only retention audit completed.
pause
