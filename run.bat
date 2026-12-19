@echo off
REM One-command setup and launch for Windows.
REM Double-click this file, or run it from PowerShell / cmd in the project folder.
setlocal

where py >nul 2>nul
if %errorlevel%==0 ( set PY=py ) else ( set PY=python )

echo Installing vulnscan and its dependencies...
%PY% -m pip install -e . --quiet --disable-pip-version-check
if errorlevel 1 (
  echo Retrying with --break-system-packages...
  %PY% -m pip install -e . --break-system-packages --quiet --disable-pip-version-check
)

echo Starting the vulnscan console...
%PY% -m vulnscan.web
endlocal
