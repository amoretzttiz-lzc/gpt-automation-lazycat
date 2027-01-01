$ErrorActionPreference = 'Stop'
# Portable launcher: resolve paths relative to this script (no machine-specific path).
$projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $projectDir '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) {
    Write-Error "venv python not found: $python. Run ..\deploy_windows.ps1 -InstallRoot .. -ConfirmDeploy first."
    exit 1
}
Set-Location $projectDir
& $python 'start_webui.py' '--no-browser' '--host' '127.0.0.1' '--port' '8765'
