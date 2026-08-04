# Uninstall.ps1 — removes Vault PM.
#
# Deliberately never touches the vault itself. The encrypted vault at
# %USERPROFILE%\.pm is the one thing here that cannot be recreated — there is no
# recovery for it — so uninstalling the app leaves it exactly where it is and
# tells you where to find it. Deleting it stays a manual, deliberate act.

[CmdletBinding()]
param([switch]$Quiet)

$ErrorActionPreference = 'Stop'

$AppName = 'Vault PM'
$AppId   = 'VaultPM'
$Target  = Join-Path $env:LOCALAPPDATA "Programs\$AppName"
$Vault   = Join-Path $env:USERPROFILE '.pm'

# Close a running copy first.
Get-Process -Name 'VaultPM' -ErrorAction SilentlyContinue | ForEach-Object {
  $_.CloseMainWindow() | Out-Null
  if (-not $_.WaitForExit(5000)) { $_ | Stop-Process -Force }
}
Start-Sleep -Milliseconds 400

# Shortcuts.
$links = @(
  (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName.lnk"),
  (Join-Path ([Environment]::GetFolderPath('Desktop')) "$AppName.lnk")
)
foreach ($l in $links) { if (Test-Path $l) { Remove-Item $l -Force } }

# Add/Remove Programs entry.
$key = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$AppId"
if (Test-Path $key) { Remove-Item $key -Recurse -Force }

# Per-user app state: the WebView2 profile and the remembered window position.
# This is cache, not vault data.
$state = Join-Path $env:LOCALAPPDATA 'VaultPM'
if (Test-Path $state) { Remove-Item $state -Recurse -Force -ErrorAction SilentlyContinue }

# Program files. Uninstall.ps1 is running from inside this folder, so hand the
# final delete to a detached shell that waits for us to exit first.
if (Test-Path $Target) {
  $cmd = "Start-Sleep -Seconds 2; Remove-Item -LiteralPath '$Target' -Recurse -Force -ErrorAction SilentlyContinue"
  Start-Process powershell.exe -WindowStyle Hidden `
    -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd
}

$msg = "$AppName has been uninstalled.`n`nYour encrypted vault has NOT been deleted. " +
       "It is still at:`n$Vault`n`nKeep it if you may reinstall or sync to another device. " +
       "If you are certain you want it gone, delete that folder yourself — it cannot be recovered."

if ($Quiet) {
  Write-Host $msg
} else {
  Add-Type -AssemblyName System.Windows.Forms
  [System.Windows.Forms.MessageBox]::Show($msg, "$AppName — uninstalled", 'OK', 'Information') | Out-Null
}
