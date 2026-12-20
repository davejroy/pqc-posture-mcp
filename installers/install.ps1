# Copyright 2026 The pqc-posture-mcp Authors
# SPDX-License-Identifier: Apache-2.0
#
# PQC toolkit installer for Windows (PowerShell 5.1 or 7).
#
#   irm https://github.com/davejroy/pqc-posture-mcp/releases/latest/download/install-all.ps1 | iex
#
# Prefer to read it first?  Download it, open it in Notepad, then run:
#   powershell -ExecutionPolicy Bypass -File .\install-all.ps1
#
# What it does (add -DryRun to see the steps without changing anything):
#   1. Finds uv (a Python tool manager). If missing, downloads the uv installer for a pinned uv version
#      from uv's GitHub release, checks its SHA-512 against the value below, then runs it (skip: -NoUvInstall).
#   2. Downloads the program (one wheel file) and SHA512SUMS from this project's GitHub release.
#   3. Verifies the wheel's GitHub build provenance (when gh is authenticated, or fail-closed with
#      -RequireAttestation) and checks its SHA-512 checksum.
#   4. Installs it with `uv tool install` into its own private folder.
#   5. Runs `pqc-setup install`, which adds it to Claude Desktop and/or Claude Code. It backs up the
#      config file first and leaves your other servers alone.
# It does not need administrator rights and sends no data anywhere.
#
# Options: -Flavor all|posture|skills  -Client auto|desktop|code|codex|gemini|cursor|print  -Targets "a,b"
#          -Fips  -FipsStrict  -RequireAttestation  -DryRun  -Uninstall  -NoUvInstall

[CmdletBinding()]
param(
  [ValidateSet('all', 'posture', 'skills')] [string]$Flavor = '@FLAVOR@',
  [ValidateSet('auto', 'desktop', 'code', 'codex', 'gemini', 'cursor', 'print')] [string]$Client = 'auto',
  [string]$Targets = '',
  [switch]$Fips,
  [switch]$FipsStrict,
  [switch]$RequireAttestation,
  [switch]$DryRun,
  [switch]$Uninstall,
  [switch]$NoUvInstall
)

$ErrorActionPreference = 'Stop'
$Version = '@VERSION@'
# An unstamped copy (run straight from the repo) has no flavor or version baked in.
if ($Version.StartsWith('@')) { $Version = $env:PQC_VERSION }
if ($Flavor.StartsWith('@')) { $Flavor = 'all' }
if (-not $Version) { throw 'Stopped: no version set. Use the installer from the GitHub release page (or set PQC_VERSION).' }
if ($Version -notmatch '^[0-9A-Za-z._-]+$') { throw 'Stopped: version has odd characters.' }
$Repo = 'davejroy/pqc-posture-mcp'
$BaseUrl = if ($env:PQC_BASE_URL) { $env:PQC_BASE_URL } else { "https://github.com/$Repo/releases/download/v$Version" }
if ($BaseUrl -notmatch '^https://' -and $BaseUrl -notmatch '^http://(127\.0\.0\.1|localhost)[:/]') { throw 'Stopped: downloads must use https.' }
$Wheel = "pqc_posture_mcp-$Version-py3-none-any.whl"
# Pinned uv bootstrap: the version-specific installer from uv's GitHub release, checked by SHA-512.
# That installer in turn checks the SHA-256 of the uv archive it downloads.
$UvBootstrapVersion = '0.13.17'
$UvBootstrapUrl = "https://github.com/astral-sh/uv/releases/download/$UvBootstrapVersion/uv-installer.ps1"
$UvBootstrapSha512 = '993a1a451fd0133f42868a76b58717f11b1b4718d60d9a4f9c710b2a5b1dcb592e6f248f094b3cbff9a3ed7787f0b7b2a40698082aa6f580f66fd756b1bb0601'
# TLS floor 1.2, plus 1.3 where the OS has it (Windows 11 / Server 2022, build 20348+, and non-Windows).
# Forcing 1.3 alone breaks Windows 10 / Server 2019, whose SChannel has no TLS 1.3.
$TlsHas13 = ([Environment]::OSVersion.Platform -ne 'Win32NT') -or ([Environment]::OSVersion.Version.Build -ge 20348)
$TlsProtocols = if ($TlsHas13) { @('Tls12', 'Tls13') } else { @('Tls12') }
if ($PSVersionTable.PSEdition -ne 'Core') {
  # Windows PowerShell 5.1 (.NET Framework) defaults lower; this applies to every web call in this session.
  $sp = [Net.SecurityProtocolType]::Tls12
  if ($TlsHas13 -and [enum]::IsDefined([Net.SecurityProtocolType], 'Tls13')) { $sp = $sp -bor [Net.SecurityProtocolType]::Tls13 }
  [Net.ServicePointManager]::SecurityProtocol = $sp
}
function Get-Https([string]$Uri, [string]$OutFile) {
  # PowerShell 7 ignores ServicePointManager, so pass the same floor per request.
  if ($PSVersionTable.PSEdition -eq 'Core') {
    Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile -SslProtocol $TlsProtocols
  } else {
    Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile
  }
}
$Exe = if ([Environment]::OSVersion.Platform -eq 'Win32NT') { '.exe' } else { '' }

function Say($m) { Write-Host $m }
function Run($exe, [string[]]$a) {
  if ($DryRun) { Say "  would run: $exe $($a -join ' ')"; return }
  & $exe @a
  if ($LASTEXITCODE -ne 0) { throw "Stopped: '$exe' failed with exit code $LASTEXITCODE." }
}
function Find-Uv {
  $c = Get-Command uv -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  foreach ($p in @("$HOME\.local\bin\uv$Exe", "$HOME\.cargo\bin\uv$Exe")) { if (Test-Path $p) { return $p } }
  return $null
}

Say "PQC toolkit installer: flavor=$Flavor version=$Version client=$Client"
if ($DryRun) { Say 'DRY RUN: nothing will be changed.' }

if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Say 'Note: this installer is for Windows. On macOS or Linux use install.sh.' }

$uv = Find-Uv

if ($Uninstall) {
  Say 'Removing the PQC entries from Claude and the installed program.'
  if ($uv) {
    $bin = (& $uv tool dir --bin).Trim()
    $setup = Join-Path $bin "pqc-setup$Exe"
    if (Test-Path $setup) { Run $setup @('uninstall', '--client', $Client) }
    if (-not $DryRun) { & $uv tool uninstall pqc-posture-mcp } else { Say "  would run: $uv tool uninstall pqc-posture-mcp" }
  } else { Say 'uv is not installed, so there is nothing of ours to remove.' }
  Say 'Done.'; return
}

# 1. uv
if (-not $uv) {
  if ($NoUvInstall) { throw 'Stopped: uv is not installed. Install it from https://docs.astral.sh/uv/ and run this again.' }
  Say "Step 1: uv is not installed. Installing uv $UvBootstrapVersion with its official installer from"
  Say "  $UvBootstrapUrl (SHA-512 pinned in this script)."
  if ($DryRun) { Say "  would download, verify the SHA-512 of, and run: $UvBootstrapUrl"; $uv = 'uv' }
  else {
    $tmpuv = Join-Path ([IO.Path]::GetTempPath()) ("uv-install-" + [guid]::NewGuid() + '.ps1')
    Get-Https $UvBootstrapUrl $tmpuv
    if ((Get-FileHash -Algorithm SHA512 $tmpuv).Hash.ToLower() -ne $UvBootstrapSha512) {
      Remove-Item $tmpuv -Force -ErrorAction SilentlyContinue
      throw 'Stopped: SHA-512 of the uv installer does not match the pinned value. Nothing was run.'
    }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $tmpuv | Out-Null
    Remove-Item $tmpuv -Force -ErrorAction SilentlyContinue
    $uv = Find-Uv
    if (-not $uv) { throw 'Stopped: uv installed but was not found. Open a new PowerShell window and run this again.' }
  }
} else { Say "Step 1: uv found at $uv" }

# 2 + 3. download and verify
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pqc-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Say "Step 2: download $Wheel and SHA512SUMS from $BaseUrl"
  $wheelPath = Join-Path $tmp $Wheel
  if ($DryRun) { Say '  would verify GitHub build provenance and the SHA-512 of the wheel' }
  else {
    Get-Https "$BaseUrl/SHA512SUMS" (Join-Path $tmp 'SHA512SUMS')
    Get-Https "$BaseUrl/$Wheel" $wheelPath
    $line = Get-Content (Join-Path $tmp 'SHA512SUMS') | Where-Object { $_ -match ('\s\*?' + [regex]::Escape($Wheel) + '$') } | Select-Object -First 1
    if (-not $line) { throw "Stopped: SHA512SUMS has no entry for $Wheel." }
    $want = ($line -split '\s+')[0].ToLower()
    $got = (Get-FileHash -Algorithm SHA512 $wheelPath).Hash.ToLower()
    if ($want -ne $got) { throw "Stopped: SHA-512 does not match for $Wheel. The download was not installed." }
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    $ghAuthed = $false
    if ($gh) {
      if ($env:GH_TOKEN) { $ghAuthed = $true }
      else {
        & $gh.Source auth status 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ghAuthed = $true }
      }
    }
    if ($gh -and $ghAuthed) {
      & $gh.Source attestation verify $wheelPath --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" --source-ref "refs/tags/v$Version"
      if ($LASTEXITCODE -ne 0) { throw "Stopped: GitHub build provenance verification failed for $Wheel." }
      Say "Step 3: GitHub build provenance and SHA-512 verified: $($got.Substring(0, 24))..."
    } elseif ($RequireAttestation) {
      throw "Stopped: Authenticated GitHub CLI (gh) is required for -RequireAttestation. Install https://cli.github.com/, run 'gh auth login' (or set GH_TOKEN), and retry."
    } else {
      Say "Step 3: SHA-512 verified: $($got.Substring(0, 24))..."
      Say "  Note: GitHub CLI (gh) is not installed or authenticated; skipped online SLSA provenance check."
      Say "  For fail-closed provenance verification, run 'gh auth login' and re-run with -RequireAttestation."
    }
    Say '  Trust: SHA512SUMS comes from the same GitHub release as the wheel, so on its own it only proves the'
    Say '  download is intact (not corrupted). Proof that this repository''s release workflow built the wheel'
    Say '  comes from the GitHub/Sigstore build provenance check (gh attestation verify, -RequireAttestation).' 
  }

  # 4. install
  if ($Fips -or $FipsStrict) {
    Say 'Step 4: installing with uv using system Python (FIPS 140-3 mode)'
    Run $uv @('tool', 'install', '--force', '--python-preference', 'only-system', '--python', '>=3.12', $wheelPath)
  } else {
    Say 'Step 4: installing with uv (dependencies come from PyPI)'
    Run $uv @('tool', 'install', '--force', '--python', '>=3.12', $wheelPath)
  }

  # 5. configure client(s)
  Say 'Step 5: connecting to your AI client'
  $bin = if ($DryRun) { '<uv tool bin>' } else { (& $uv tool dir --bin).Trim() }
  $args2 = @('install', '--flavor', $Flavor, '--client', $Client)
  if ($Targets) { $args2 += @('--targets', $Targets) }
  if ($Fips) { $args2 += '--fips' }
  if ($FipsStrict) { $args2 += '--fips-strict' }
  Run (Join-Path $bin "pqc-setup$Exe") $args2
}
finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }

Say ''
Say "Finished. To check it any time:  & '$bin\pqc-setup$Exe' doctor"
Say 'Bottom line: fully quit and reopen Claude Desktop, then ask it to read the getting-started doc.'
