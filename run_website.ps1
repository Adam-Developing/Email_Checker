# Email Security Analyser - PowerShell Website Runner
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $scriptDir

if (Get-Command python -ErrorAction SilentlyContinue) {
    python run_website.py
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    py run_website.py
} elseif (Get-Command node -ErrorAction SilentlyContinue) {
    node run_website.mjs
} else {
    Write-Error "Neither Python nor Node.js was found in PATH. Please install Python or Node.js."
    Pause
}
