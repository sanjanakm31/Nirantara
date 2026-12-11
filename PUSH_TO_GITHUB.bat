@echo off
setlocal
cd /d "%~dp0"
title NIRANTARA - Publish to GitHub

echo.
echo  NIRANTARA - Publish portfolio release to GitHub
echo ------------------------------------------------
echo.
echo First create a NEW EMPTY repository on GitHub.
echo Do not initialize it with a README, license or gitignore.
echo.
set /p REPOSITORY_URL=Paste the repository HTTPS URL: 
if "%REPOSITORY_URL%"=="" (
  echo No repository URL was entered.
  pause
  exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\PUSH_TO_GITHUB.ps1" -RepositoryUrl "%REPOSITORY_URL%"
if errorlevel 1 (
  echo.
  echo GitHub publishing did not complete. Review the message above.
  pause
  exit /b 1
)

echo.
echo GitHub publishing completed.
echo Next: Render Dashboard - New - Blueprint - select your repository.
pause
