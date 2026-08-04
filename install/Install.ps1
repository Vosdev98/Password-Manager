# Install.ps1 — installs Vault PM as a normal Windows desktop app.
#
# User-level only: no administrator rights, no services, no system settings
# touched. Everything lands under %LOCALAPPDATA%\Programs\Vault PM, plus two
# shortcuts and one HKCU uninstall key so it shows up in Add/Remove Programs.
#
# The install is self-contained — it bundles its own copy of node.exe — so the
# app keeps working if Node is later upgraded or removed, and it does not depend
# on the source folder still existing afterwards.

[CmdletBinding()]
param(
  [switch]$NoDesktopShortcut,
  [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$AppName    = 'Vault PM'
$AppId      = 'VaultPM'
$Publisher  = 'DJ Develops'
$SourceRoot = Split-Path $PSScriptRoot -Parent
$Desktop    = Join-Path $SourceRoot 'desktop'
$Target     = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
$Version    = (Get-Content (Join-Path $SourceRoot 'package.json') -Raw | ConvertFrom-Json).version

function Say($msg, $color = 'Gray') { if (-not $Quiet) { Write-Host $msg -ForegroundColor $color } }

Say ""
Say "Installing $AppName $Version" Cyan
Say ("  to {0}" -f $Target)
Say ""

# --- 1. make sure we have something to install -------------------------------
$exe = Join-Path $Desktop 'VaultPM.exe'
if (-not (Test-Path $exe)) {
  Say "Building the app first..."
  & (Join-Path $Desktop 'build.ps1')
}

$node = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $node) { $node = "$env:ProgramFiles\nodejs\node.exe" }
if (-not (Test-Path $node)) {
  throw "Could not find node.exe to bundle. Install Node.js 20+ from https://nodejs.org and re-run."
}

# --- 2. stop a running copy so files are not locked --------------------------
Get-Process -Name 'VaultPM' -ErrorAction SilentlyContinue | ForEach-Object {
  Say "Closing the running copy of $AppName..."
  $_.CloseMainWindow() | Out-Null
  if (-not $_.WaitForExit(5000)) { $_ | Stop-Process -Force }
}
Start-Sleep -Milliseconds 400

# --- 3. copy the payload -----------------------------------------------------
$appDir = Join-Path $Target 'app'
$runDir = Join-Path $Target 'runtime'
foreach ($d in @($Target, $appDir, $runDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }

# the shell + its WebView2 assemblies
Copy-Item $exe $Target -Force
Copy-Item (Join-Path $Desktop 'app.ico') $Target -Force
Get-ChildItem (Join-Path $Desktop 'lib') -Filter *.dll | ForEach-Object { Copy-Item $_.FullName $Target -Force }

# the vault program itself (a stale src/ from an older version would shadow the
# new one, so replace it wholesale rather than merging)
if (Test-Path (Join-Path $appDir 'src')) { Remove-Item (Join-Path $appDir 'src') -Recurse -Force }
Copy-Item (Join-Path $SourceRoot 'src') $appDir -Recurse -Force
Copy-Item (Join-Path $SourceRoot 'package.json') $appDir -Force
foreach ($doc in 'README.md', 'SECURITY.md', 'LICENSE') {
  $p = Join-Path $SourceRoot $doc
  if (Test-Path $p) { Copy-Item $p $Target -Force }
}

# a private copy of the Node runtime
Copy-Item $node (Join-Path $runDir 'node.exe') -Force
Say ("  bundled node {0}" -f (& $node --version))

Copy-Item (Join-Path $PSScriptRoot 'Uninstall.ps1') $Target -Force

# --- 4. shortcuts ------------------------------------------------------------
$shell = New-Object -ComObject WScript.Shell
function New-Shortcut($path) {
  $lnk = $shell.CreateShortcut($path)
  $lnk.TargetPath       = Join-Path $Target 'VaultPM.exe'
  $lnk.WorkingDirectory = $Target
  $lnk.IconLocation     = (Join-Path $Target 'VaultPM.exe') + ',0'
  $lnk.Description      = 'Your offline password vault'
  $lnk.Save()
}

$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
New-Shortcut (Join-Path $startMenu "$AppName.lnk")
Say "  Start Menu shortcut created"

if (-not $NoDesktopShortcut) {
  New-Shortcut (Join-Path ([Environment]::GetFolderPath('Desktop')) "$AppName.lnk")
  Say "  Desktop shortcut created"
}

# --- 5. register with Add/Remove Programs ------------------------------------
$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppId"
New-Item -Path $key -Force | Out-Null
$size = [int]((Get-ChildItem $Target -Recurse -File | Measure-Object Length -Sum).Sum / 1KB)
$props = @{
  DisplayName     = $AppName
  DisplayVersion  = $Version
  DisplayIcon     = Join-Path $Target 'VaultPM.exe'
  Publisher       = $Publisher
  InstallLocation = $Target
  UninstallString = "`"$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe`" -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Target 'Uninstall.ps1')`""
  NoModify        = 1
  NoRepair        = 1
  EstimatedSize   = $size
}
foreach ($k in $props.Keys) {
  New-ItemProperty -Path $key -Name $k -Value $props[$k] `
    -PropertyType $(if ($props[$k] -is [int]) { 'DWord' } else { 'String' }) -Force | Out-Null
}
Say "  registered in Add/Remove Programs"

Say ""
Say "$AppName is installed." Green
Say ("  {0:N0} MB in {1}" -f ($size / 1KB), $Target)
Say "  Launch it from the Start Menu or the desktop icon."
Say ""
