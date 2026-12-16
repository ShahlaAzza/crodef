param(
  [Parameter(Mandatory = $true)]
  [string]$BundleDir,
  [string]$OutputDir = '',
  [string]$BaseFilename = '',
  [string]$Version = '',
  [string]$WinFspMsi = ''
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir '..\..')).Path

if ([string]::IsNullOrWhiteSpace($Version)) {
  $pubspecPath = Join-Path $RepoRoot 'app\pubspec.yaml'
  $verMatch = Select-String -Path $pubspecPath -Pattern '^version:\s*([^\s+]+)' | Select-Object -First 1
  if (-not $verMatch) {
    throw "Failed to parse version from $pubspecPath"
  }
  $Version = $verMatch.Matches[0].Groups[1].Value.TrimStart('v')
}
$Version = $Version.TrimStart('v')

if ($Version -match '^(\d+\.\d+\.\d+)') {
  $numericVersion = $Matches[1]
} else {
  $numericVersion = '0.1.0'
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
  $OutputDir = Join-Path $RepoRoot 'app\dist'
}
if ([string]::IsNullOrWhiteSpace($BaseFilename)) {
  $BaseFilename = "crodef-v$Version-windows-x64-setup"
}

$resolvedBundle = (Resolve-Path $BundleDir).Path
if (-not (Test-Path (Join-Path $resolvedBundle 'crodef.exe'))) {
  throw "crodef.exe not found in bundle directory: $resolvedBundle"
}
if (-not (Test-Path (Join-Path $resolvedBundle 'crodef-cli.exe'))) {
  throw "crodef-cli.exe not found in bundle directory: $resolvedBundle"
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$resolvedOutputDir = (Resolve-Path $OutputDir).Path

$resolvedWinFspMsi = ''
if (-not [string]::IsNullOrWhiteSpace($WinFspMsi)) {
  $resolvedWinFspMsi = (Resolve-Path $WinFspMsi).Path
  if (-not (Test-Path $resolvedWinFspMsi -PathType Leaf)) {
    throw "WinFsp MSI not found: $resolvedWinFspMsi"
  }
}

function Find-Iscc {
  $cmd = Get-Command 'iscc.exe' -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $candidates = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
  )
  foreach ($candidate in $candidates) {
    if ($candidate -and (Test-Path $candidate -PathType Leaf)) {
      return $candidate
    }
  }
  return $null
}

$iscc = Find-Iscc
if (-not $iscc) {
  Write-Host 'ISCC.exe not found; installing Inno Setup via Chocolatey...'
  choco install innosetup -y --no-progress
  $iscc = Find-Iscc
  if (-not $iscc) {
    throw 'Inno Setup compiler (ISCC.exe) not found after installation attempt'
  }
}

$issPath = Join-Path $ScriptDir 'crodef.iss'
$iconFile = (Resolve-Path (Join-Path $RepoRoot 'app\windows\runner\resources\app_icon.ico')).Path
$licenseFile = (Resolve-Path (Join-Path $RepoRoot 'LICENSE-MIT')).Path
$noticeFile = (Resolve-Path (Join-Path $ScriptDir 'NOTICE.txt')).Path

$isccArgs = @(
  "/DMyAppVersion=$Version",
  "/DMyAppNumericVersion=$numericVersion",
  "/DMyBundleDir=$resolvedBundle",
  "/DMyOutputDir=$resolvedOutputDir",
  "/DMyOutputBaseFilename=$BaseFilename",
  "/DMyIconFile=$iconFile",
  "/DMyLicenseFile=$licenseFile",
  "/DMyNoticeFile=$noticeFile"
)
if (-not [string]::IsNullOrWhiteSpace($resolvedWinFspMsi)) {
  $isccArgs += "/DMyWinFspMsi=$resolvedWinFspMsi"
}
$isccArgs += $issPath

Write-Host "Running Inno Setup compiler: $iscc"
& $iscc @isccArgs
if ($LASTEXITCODE -ne 0) {
  throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$installerPath = Join-Path $resolvedOutputDir "$BaseFilename.exe"
if (-not (Test-Path $installerPath -PathType Leaf) -or ((Get-Item $installerPath).Length -le 0)) {
  throw "Expected installer was not produced: $installerPath"
}

Write-Host "Built Windows installer: $installerPath"
