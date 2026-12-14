@echo off
setlocal
title Email Security Analyser - Website Server
cd /d "%~dp0"

echo Starting Email Security Analyser Website...
echo.

:: Check for Python
where python >nul 2>nul
if %ERRORLEVEL% equ 0 (
    python run_website.py
    goto end
)

:: Check for py launcher
where py >nul 2>nul
if %ERRORLEVEL% equ 0 (
    py run_website.py
    goto end
)

:: Fallback if python is not in PATH
echo Python was not found in PATH.
echo Checking for Node.js fallback...
where node >nul 2>nul
if %ERRORLEVEL% equ 0 (
    node run_website.mjs
    goto end
)

echo ERROR: Neither Python nor Node.js was found in your PATH.
echo Please install Python 3 or Node.js to run the local server.
echo.
pause

:end
endlocal
