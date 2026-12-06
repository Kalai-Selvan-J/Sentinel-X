@echo off
setlocal
cd /d "%~dp0"
title SENTINEL-X Local Engine
set "PYTHON_EXE="
for /D %%D in ("%LOCALAPPDATA%\Python\pythoncore-*") do if exist "%%~fD\python.exe" set "PYTHON_EXE=%%~fD\python.exe"
if not defined PYTHON_EXE (
  for /f "delims=" %%P in ('where.exe python 2^>nul') do (
    echo %%P | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
  )
)
if not defined PYTHON_EXE (
  echo Python 3 was not found.
  echo Install Python 3, then run this file again.
  pause
  exit /b 1
)
echo Starting SENTINEL-X with:
echo %PYTHON_EXE%
echo Keep this window open while you use the dashboard. Press Ctrl+C to stop.
echo.
"%PYTHON_EXE%" -u "%~dp0server.py"
if errorlevel 1 (
  echo.
  echo SENTINEL-X stopped because of an error. The details are shown above.
  pause
)
endlocal


