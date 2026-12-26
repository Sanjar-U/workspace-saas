@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title WORKSPACE - Start
color 0A

echo ================================================
echo                WORKSPACE START
echo ================================================
echo.
if not exist .env (
  echo [ERROR] .env is missing. Run SETUP.bat first.
  pause
  exit /b 1
)
if not exist node_modules (
  echo [ERROR] Dependencies are missing. Run SETUP.bat first.
  pause
  exit /b 1
)
if not exist packages\database\prisma\workspace.db (
  echo [ERROR] Local database is missing. Run SETUP.bat first.
  pause
  exit /b 1
)
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js is not installed or not in PATH.
  pause
  exit /b 1
)
echo.
echo Starting local API and web application...
echo API: http://127.0.0.1:4000/api/health
echo Web: http://127.0.0.1:5173
echo.
echo Wait until the terminal displays:
echo   WORKSPACE API listening on http://127.0.0.1:4000
echo   VITE ready
echo.
echo Then open http://127.0.0.1:5173 in your browser.
echo Keep this window open while using WORKSPACE.
echo Press Ctrl+C to stop both services.
echo.
call npm run dev
echo.
echo WORKSPACE processes have stopped. If there was an error, save the text above.
pause
