@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title WORKSPACE - Setup
color 0B

echo ================================================
echo              WORKSPACE INSTALLER
echo ================================================
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js not found. Install Node.js 20 LTS or newer:
  echo https://nodejs.org/
  pause
  exit /b 1
)
for /f "tokens=1 delims=.v" %%v in ('node -p "process.versions.node"') do set NODE_MAJOR=%%v
if %NODE_MAJOR% LSS 20 (
  echo [ERROR] Node.js 20 or newer is required. Current version:
  node -v
  pause
  exit /b 1
)
where npm >nul 2>nul
if errorlevel 1 (
  echo [ERROR] npm was not found. Reinstall Node.js.
  pause
  exit /b 1
)

if not exist .env (
  copy .env.example .env >nul
  powershell -NoProfile -Command "$secret=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N'); $p='.env'; $s=Get-Content $p -Raw; $s=$s.Replace('replace-with-at-least-32-random-characters',$secret); Set-Content -Path $p -Value $s -NoNewline"
  echo [OK] Created .env with a generated local session secret.
) else (
  echo [OK] Existing .env preserved.
)
if not exist packages\database mkdir packages\database
copy /Y .env packages\database\.env >nul

echo.
echo [1/3] Installing Node dependencies...
call npm install
if errorlevel 1 goto :fail

echo.
echo [2/3] Generating Prisma client...
call npm run db:generate
if errorlevel 1 goto :fail

echo.
echo [3/3] Creating local SQLite database...
call npm run db:push
if errorlevel 1 goto :fail

echo.
echo ================================================
echo SETUP COMPLETE!
echo Run START.bat to launch WORKSPACE.
echo No Docker or PostgreSQL installation is required.
echo ================================================
pause
exit /b 0

:fail
echo.
echo [ERROR] Setup failed. Read the error above, fix it, and run SETUP.bat again.
pause
exit /b 1
