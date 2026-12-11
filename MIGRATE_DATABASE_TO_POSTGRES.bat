@echo off
setlocal
cd /d "%~dp0"
title NIRANTARA - PostgreSQL Schema and Data Migration
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\MIGRATE_DATABASE_TO_POSTGRES.ps1"
if errorlevel 1 (
  echo.
  echo Migration did not complete. SQLite remains your working database.
  pause
  exit /b 1
)
echo.
echo Migration completed. Review the report before switching the application.
pause
