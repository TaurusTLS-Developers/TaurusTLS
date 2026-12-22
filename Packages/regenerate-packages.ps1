<#
.SYNOPSIS
  Regenerates, validates, or bumps TaurusTLS package and project files via VersionManager.

.EXAMPLE
  .\Packages\regenerate-packages.ps1

.EXAMPLE
  .\Packages\regenerate-packages.ps1 -DryRun -VerboseLog

.EXAMPLE
  .\Packages\regenerate-packages.ps1 -Action validate

.EXAMPLE
  .\Packages\regenerate-packages.ps1 -Targets d13_TaurusAll_groupproj,dseattle_TaurusAll_groupproj

.EXAMPLE
  .\Packages\regenerate-packages.ps1 -Action bump -Minor
#>
[CmdletBinding()]
param(
  [ValidateSet('generate', 'validate', 'bump')]
  [string]$Action = 'generate',

  [string]$Workspace = (Split-Path -Parent $PSScriptRoot),

  [string]$Config = 'config/versionmanager.ini',

  [string]$VersionManager = '',

  [string[]]$Targets = @(),

  [string[]]$ExcludeTargets = @(),

  [switch]$Major,

  [switch]$Minor,

  [switch]$NoGenerate,

  [switch]$DryRun,

  [switch]$VerboseLog,

  [string]$LogFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-VersionManagerExecutable {
  param(
    [string]$ExplicitPath,
    [string]$WorkspaceRoot
  )

  if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
    if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
      throw "VersionManager executable not found at explicit path: $ExplicitPath"
    }
    return (Get-Item -LiteralPath $ExplicitPath).FullName
  }

  if (-not [string]::IsNullOrWhiteSpace($env:VERSIONMANAGER)) {
    if (-not (Test-Path -LiteralPath $env:VERSIONMANAGER -PathType Leaf)) {
      throw "VERSIONMANAGER environment variable points to a missing file: $($env:VERSIONMANAGER)"
    }
    return (Get-Item -LiteralPath $env:VERSIONMANAGER).FullName
  }

  foreach ($cmdName in @('versionmanager', 'versionmanager.exe')) {
    $found = Get-Command -Name $cmdName -CommandType Application -ErrorAction SilentlyContinue |
      Select-Object -First 1
    if ($null -ne $found -and -not [string]::IsNullOrWhiteSpace($found.Source)) {
      return $found.Source
    }
  }

<#
  $candidates = @(
    '..\versionmanager\Temp\Bin\Win64\versionmanager.exe',
    '..\versionmanager\Temp\Bin\Win32\versionmanager.exe',
    '..\versionmanager\Temp\Bin\Linux64\versionmanager',
    '..\versionmanager\Bin\versionmanager.exe',
    '..\versionmanager\Bin\versionmanager'
  )

  foreach ($rel in $candidates) {
    $nativeRel = $rel -replace '[\\/]', [System.IO.Path]::DirectorySeparatorChar
    $candidatePath = [System.IO.Path]::GetFullPath((Join-Path $WorkspaceRoot $nativeRel))
    if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
      return $candidatePath
    }
  }
#>
  throw (
    'Could not locate versionmanager executable. Pass -VersionManager <path>, ' +
    'set the VERSIONMANAGER environment variable, or add versionmanager to PATH.'
  )
}

$workspaceFull = [System.IO.Path]::GetFullPath($Workspace)
$exePath = Resolve-VersionManagerExecutable -ExplicitPath $VersionManager -WorkspaceRoot $workspaceFull

$cliArgs = New-Object 'System.Collections.Generic.List[string]'
$cliArgs.Add($Action)
$cliArgs.Add('-w')
$cliArgs.Add($workspaceFull)
$cliArgs.Add('-c')
$cliArgs.Add($Config)

if ($Targets.Count -gt 0) {
  $normalizedTargets = @($Targets | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  if ($normalizedTargets.Count -gt 0) {
    $cliArgs.Add('-t')
    $cliArgs.Add(($normalizedTargets -join ','))
  }
}

if ($ExcludeTargets.Count -gt 0) {
  $normalizedExcludes = @($ExcludeTargets | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
  if ($normalizedExcludes.Count -gt 0) {
    $cliArgs.Add('-x')
    $cliArgs.Add(($normalizedExcludes -join ','))
  }
}

if ($Action -eq 'bump') {
  if ($Major -and $Minor) {
    throw 'Cannot combine -Major and -Minor.'
  }
  if ($Major) {
    $cliArgs.Add('--major')
  }
  if ($Minor) {
    $cliArgs.Add('--minor')
  }
  if (-not $NoGenerate) {
    $cliArgs.Add('--generate')
  }
}

if ($DryRun -and $Action -ne 'validate') {
  $cliArgs.Add('--dry-run')
}

if ($VerboseLog) {
  $cliArgs.Add('--verbose')
}

if (-not [string]::IsNullOrWhiteSpace($LogFile)) {
  $cliArgs.Add('--log-file')
  $cliArgs.Add($LogFile)
}

Write-Host "Running: `"$exePath`" $($cliArgs -join ' ')"
& $exePath @cliArgs
exit $LASTEXITCODE
