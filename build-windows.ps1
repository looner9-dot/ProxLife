# Builds ProxLife.exe (desktop window) and ProxLife-mcp.exe (MCP stdio server) on Windows.
# Requires Python 3.10+: py -3 -m pip install -r requirements-desktop.txt
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$py = "python"
if (Test-Path ".venv\Scripts\python.exe") { $py = ".\.venv\Scripts\python.exe" }
elseif (-not (Get-Command python -ErrorAction SilentlyContinue)) { $py = "py" }

$root = (Get-Location).Path
$ver = & $py -c "import proxmox_desk; print(proxmox_desk.__version__)"
$work = Join-Path $root "build\windows"
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null

& $py -m PyInstaller `
  --noconfirm --clean --noconsole --onefile `
  --name ProxLife `
  --icon "$root\static\proxlife.ico" `
  --add-data "$root\static;static" `
  --collect-all webview `
  --hidden-import proxmox_desk.mcp_server `
  --distpath "$root\dist" --workpath "$work\pyinstaller" --specpath $work `
  "$root\packaging\entry.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $py -m PyInstaller `
  --noconfirm --clean --console --onefile `
  --name ProxLife-mcp `
  --icon "$root\static\proxlife.ico" `
  --add-data "$root\static;static" `
  --collect-all webview `
  --hidden-import proxmox_desk.mcp_server `
  --distpath "$root\dist" --workpath "$work\pyinstaller-mcp" --specpath $work `
  "$root\packaging\mcp_entry.py"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Built:"
Write-Host "  dist\ProxLife.exe ($ver)"
Write-Host "  dist\ProxLife-mcp.exe"
