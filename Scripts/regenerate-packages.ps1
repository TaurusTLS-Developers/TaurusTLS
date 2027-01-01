<#
.SYNOPSIS
  Regenerates, validates, or bumps TaurusTLS package and project files via VersionManager.

.EXAMPLE
  .\Scripts\regenerate-packages.ps1

.EXAMPLE
  .\Scripts\regenerate-packages.ps1 -DryRun -VerboseLog

.EXAMPLE
  .\Scripts\regenerate-packages.ps1 -Action validate

.EXAMPLE
  .\Scripts\regenerate-packages.ps1 -Targets d13_TaurusAll_groupproj,dseattle_TaurusAll_groupproj

.EXAMPLE
  .\Scripts\regenerate-packages.ps1 -Action bump -Minor
#>
[CmdletBinding()]
param(
  [ValidateSet('generate', 'validate', 'bump')]
  [string]$Action = 'generate',

  [string]$Workspace = (Split-Path -Parent $PSScriptRoot),

  [string]$ToolEnv = 'config/versionmanager-tool.env',

  [string]$Config = '',

  [string]$VersionManager = '',

  [switch]$NoDownload,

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

function Read-ToolEnv {
  param(
    [string]$WorkspaceRoot,
    [string]$ToolEnvPath
  )

  $resolved = $ToolEnvPath
  if (-not [System.IO.Path]::IsPathRooted($resolved)) {
    $resolved = Join-Path $WorkspaceRoot ($resolved -replace '[\\/]', [System.IO.Path]::DirectorySeparatorChar)
  }
  if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
    throw "Pinned versionmanager config not found: $resolved"
  }

  $values = @{}
  foreach ($rawLine in (Get-Content -LiteralPath $resolved -Encoding UTF8)) {
    $line = $rawLine.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) {
      continue
    }
    $eqIndex = $line.IndexOf('=')
    if ($eqIndex -le 0) {
      continue
    }
    $key = $line.Substring(0, $eqIndex).Trim()
    $val = $line.Substring($eqIndex + 1).Trim()
    $values[$key] = $val
  }
  return $values
}

function Get-FileSha256Hex {
  param(
    [string]$Path
  )
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Resolve-VersionManagerExecutable {
  param(
    [string]$ExplicitPath,
    [hashtable]$ToolConfig,
    [switch]$DisableDownload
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

  $vmRepo = $ToolConfig['VM_REPO']
  $vmVersion = $ToolConfig['VM_VERSION']
  if ([string]::IsNullOrWhiteSpace($vmRepo) -or [string]::IsNullOrWhiteSpace($vmVersion)) {
    throw 'config/versionmanager-tool.env must define VM_REPO and VM_VERSION.'
  }

  $isWin = ($env:OS -eq 'Windows_NT') -or
           ($PSVersionTable.PSEdition -eq 'Desktop') -or
           ($PSVersionTable.PSVersion.Major -ge 6 -and $IsWindows)
  $isLin = ($PSVersionTable.PSVersion.Major -ge 6 -and $IsLinux)

  $assetName = ''
  $expectedSha = ''
  $cacheDir = ''

  if ($isWin) {
    $assetName = 'versionmanager.exe'
    $expectedSha = ($ToolConfig['VM_SHA256_WINDOWS'] + '').ToLowerInvariant()
    $baseCache = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { $env:LOCALAPPDATA } else { $env:TEMP }
    $cacheDir = Join-Path $baseCache (Join-Path 'TaurusTLS\versionmanager' $vmVersion)
  } elseif ($isLin) {
    $assetName = 'versionmanager'
    $expectedSha = ($ToolConfig['VM_SHA256_LINUX'] + '').ToLowerInvariant()
    $cacheDir = Join-Path $HOME ".cache/taurustls/versionmanager/$vmVersion"
  }

  if ($assetName -ne '' -and $expectedSha -ne '') {
    $cachedPath = Join-Path $cacheDir $assetName
    if (Test-Path -LiteralPath $cachedPath -PathType Leaf) {
      $actualSha = Get-FileSha256Hex -Path $cachedPath
      if ($actualSha -eq $expectedSha) {
        return $cachedPath
      }
      Write-Warning "Cached versionmanager SHA-256 mismatch (expected $expectedSha, got $actualSha)."
    }

    if (-not $DisableDownload) {
      $downloadUrl = "https://github.com/$vmRepo/releases/download/$vmVersion/$assetName"
      $tempFile = Join-Path ([System.IO.Path]::GetTempPath()) ("versionmanager-" + [guid]::NewGuid().ToString('N') + '-' + $assetName)
      try {
        Write-Host "Downloading pinned versionmanager $vmVersion from $downloadUrl ..."
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
          [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        Invoke-WebRequest -Uri $downloadUrl -OutFile $tempFile -UseBasicParsing

        $downloadedSha = Get-FileSha256Hex -Path $tempFile
        if ($downloadedSha -ne $expectedSha) {
          throw "SHA-256 verification failed for $downloadUrl. Expected: $expectedSha, Actual: $downloadedSha"
        }

        if (-not (Test-Path -LiteralPath $cacheDir -PathType Container)) {
          New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        }
        Move-Item -LiteralPath $tempFile -Destination $cachedPath -Force
        if (-not $isWin) {
          & chmod +x $cachedPath
          if ($LASTEXITCODE -ne 0) {
            throw "Failed to mark $cachedPath executable."
          }
        }
        Write-Host "Verified and cached versionmanager $vmVersion at: $cachedPath"
        return $cachedPath
      } finally {
        if (Test-Path -LiteralPath $tempFile -PathType Leaf) {
          Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
        }
      }
    }
  }

  foreach ($cmdName in @('versionmanager', 'versionmanager.exe')) {
    $found = Get-Command -Name $cmdName -CommandType Application -ErrorAction SilentlyContinue |
      Select-Object -First 1
    if ($null -ne $found -and -not [string]::IsNullOrWhiteSpace($found.Source)) {
      Write-Warning "Using versionmanager from PATH ($($found.Source)); it may differ from pinned version $vmVersion."
      return $found.Source
    }
  }

  throw (
    "Could not locate pinned versionmanager ($vmVersion). " +
    'Pass -VersionManager <path>, set VERSIONMANAGER, remove -NoDownload to auto-download, ' +
    'or add versionmanager to PATH.'
  )
}

$workspaceFull = [System.IO.Path]::GetFullPath($Workspace)
$toolConfig = Read-ToolEnv -WorkspaceRoot $workspaceFull -ToolEnvPath $ToolEnv
if ([string]::IsNullOrWhiteSpace($Config)) {
  if ($toolConfig.ContainsKey('VM_CONFIG') -and -not [string]::IsNullOrWhiteSpace($toolConfig['VM_CONFIG'])) {
    $Config = $toolConfig['VM_CONFIG']
  } else {
    $Config = 'config/versionmanager.ini'
  }
}
$exePath = Resolve-VersionManagerExecutable -ExplicitPath $VersionManager -ToolConfig $toolConfig -DisableDownload:$NoDownload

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
