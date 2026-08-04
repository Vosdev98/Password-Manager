# build.ps1 — compiles VaultPM.exe, the native desktop shell.
#
# Uses the C# compiler that ships with Windows (.NET Framework 4.x), so there is
# no SDK or toolchain to install. The only external inputs are Microsoft's
# WebView2 assemblies, fetched from nuget.org, pinned by version, checked
# against the hash NuGet publishes for that exact package, and then verified to
# carry a valid Microsoft Authenticode signature.

$ErrorActionPreference = 'Stop'

$Root      = $PSScriptRoot
$Lib       = Join-Path $Root 'lib'
$Csc       = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$OutExe    = Join-Path $Root 'VaultPM.exe'

# Pinned to the SDK matching the WebView2 runtime shipped on this machine.
# Bumping this is a deliberate act: update the version AND the hash together,
# taking the hash from https://api.nuget.org/v3/registration5-gz-semver2/microsoft.web.webview2/<ver>.json
$Wv2Version = '1.0.4078.44'
$Wv2Sha512  = 'MH7KiDIR3XXPbJCIdIK/pzhc5DUd8gsJBbFysIFVkakSBCEGjis5/UtyCqlViQbC1FtXTYh/lLZN6vHJNyGo3Q=='

$Wv2Files = [ordered]@{
  'lib/net462/Microsoft.Web.WebView2.Core.dll'     = 'Microsoft.Web.WebView2.Core.dll'
  'lib/net462/Microsoft.Web.WebView2.WinForms.dll' = 'Microsoft.Web.WebView2.WinForms.dll'
  'runtimes/win-x64/native/WebView2Loader.dll'     = 'WebView2Loader.dll'
}

function Get-WebView2 {
  New-Item -ItemType Directory -Force -Path $Lib | Out-Null
  $missing = $Wv2Files.Values | Where-Object { -not (Test-Path (Join-Path $Lib $_)) }
  if (-not $missing) { Write-Host "WebView2 assemblies already present."; return }

  Write-Host "Fetching Microsoft.Web.WebView2 $Wv2Version from nuget.org..."
  $pkg = Join-Path $env:TEMP "microsoft.web.webview2.$Wv2Version.nupkg"
  Invoke-WebRequest -Uri "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/$Wv2Version/microsoft.web.webview2.$Wv2Version.nupkg" `
                    -OutFile $pkg -TimeoutSec 180

  $sha = [Convert]::ToBase64String(
    [System.Security.Cryptography.SHA512]::Create().ComputeHash([IO.File]::ReadAllBytes($pkg)))
  if ($sha -ne $Wv2Sha512) {
    Remove-Item $pkg -Force
    throw "WebView2 package hash mismatch.`n  expected $Wv2Sha512`n  got      $sha"
  }
  Write-Host "  SHA512 matches the published package hash."

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = [IO.Compression.ZipFile]::OpenRead($pkg)
  try {
    foreach ($entry in $Wv2Files.GetEnumerator()) {
      $e = $zip.Entries | Where-Object { $_.FullName -eq $entry.Key }
      if (-not $e) { throw "package is missing $($entry.Key)" }
      [IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $Lib $entry.Value), $true)
    }
  } finally { $zip.Dispose(); Remove-Item $pkg -Force }

  foreach ($name in $Wv2Files.Values) {
    $sig = Get-AuthenticodeSignature (Join-Path $Lib $name)
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') {
      throw "$name failed Authenticode verification (status $($sig.Status))"
    }
    Write-Host ("  {0,-42} signed by Microsoft Corporation" -f $name)
  }
}

# --- build -------------------------------------------------------------------
if (-not (Test-Path $Csc)) { throw "C# compiler not found at $Csc" }
Get-WebView2

if (-not (Test-Path (Join-Path $Root 'app.ico'))) {
  Write-Host "Generating app.ico..."
  & (Join-Path $Root 'make-icon.ps1') | Out-Null
}

Write-Host "Compiling VaultPM.exe..."
$args = @(
  '/nologo', '/target:winexe', '/platform:x64', '/optimize+',
  "/out:$OutExe",
  "/win32icon:$(Join-Path $Root 'app.ico')",
  '/reference:System.dll', '/reference:System.Core.dll',
  '/reference:System.Drawing.dll', '/reference:System.Windows.Forms.dll',
  "/reference:$(Join-Path $Lib 'Microsoft.Web.WebView2.Core.dll')",
  "/reference:$(Join-Path $Lib 'Microsoft.Web.WebView2.WinForms.dll')",
  (Join-Path $Root 'VaultPM.cs')
)
& $Csc $args
if ($LASTEXITCODE -ne 0) { throw "compilation failed (exit $LASTEXITCODE)" }

Write-Host ("Built {0} ({1:N0} bytes)" -f $OutExe, (Get-Item $OutExe).Length) -ForegroundColor Green
