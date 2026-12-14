@echo off
setlocal
cd /d "%~dp0..\.."
if exist "run_website.bat" (
    call run_website.bat
) else (
    echo Launching python server...
    python -m http.server 3000 --directory ..
)
