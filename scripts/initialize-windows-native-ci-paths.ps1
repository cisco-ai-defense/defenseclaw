# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')]
    [string]$Leaf,
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$')]
    [string]$DiagnosticsLeaf,
    # Put the state root (and so TEMP/TMP, which
    # Initialize-WindowsNativeTestEnvironment points below it) on the runner
    # work drive (the drive of RUNNER_TEMP, D: on hosted runners) instead of
    # the profile on C:. Hosted runners whose C: is slow made Go test file
    # flushes miss the package timeout (rel-1-0-6:GAP-0443). The base is
    # <drive>\dc-ci, directly below the drive root: the RUNNER_TEMP chain
    # has a NETWORK SERVICE owner, which the audit store rightly refuses as an
    # ancestor owner.
    [switch]$StateOnRunnerDrive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-native-paths.ps1')

if ([string]::IsNullOrWhiteSpace($env:GITHUB_ENV)) {
    throw 'GITHUB_ENV is required to publish Windows-native CI paths.'
}
if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'RUNNER_TEMP is required to isolate Windows-native diagnostics.'
}

if ($StateOnRunnerDrive -and $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    # The test volume below changes the runner: disposable hosted runners only.
    Write-Host "RUNNER_ENVIRONMENT is not github-hosted: the state root stays in the profile"
    $StateOnRunnerDrive = $false
}
if ($StateOnRunnerDrive) {
    # This alters the hosted runner. The state goes on a test volume of its
    # own (an expandable VHDX in RUNNER_TEMP on the runner work drive D:,
    # attached as T:), not on D: itself: the D: root of hosted runners
    # differs from runner to runner (owner NETWORK SERVICE on some, a
    # modify grant to Authenticated Users on others), and the audit store
    # refuses both on an ancestor of its database, as it must. The volume
    # root gets owner Administrators and a protected DACL of Administrators
    # and SYSTEM, the trust chain the profile gives on C:.
    $stateBase = Resolve-SafeWindowsNativeBase (Get-WindowsNativeRunnerDriveBase)
    $volumeRoot = [IO.Path]::GetPathRoot($stateBase)
    if (Test-Path -LiteralPath $volumeRoot) { throw "test volume $volumeRoot already exists" }
    $vhd = Join-Path $env:RUNNER_TEMP 'dc-ci.vhdx'
    $script = Join-Path $env:RUNNER_TEMP 'dc-ci-diskpart.txt'
    [IO.File]::WriteAllLines($script, @(
        "create vdisk file=`"$vhd`" maximum=40960 type=expandable",
        'attach vdisk',
        'create partition primary',
        'format fs=ntfs quick label=dcci',
        "assign letter=$($volumeRoot.Substring(0, 1))"
    ))
    & diskpart.exe /s $script | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $volumeRoot)) { throw "could not attach the test volume $volumeRoot" }
    Remove-Item -LiteralPath $script -Force
    # 8.3 short names on the test volume, as on the profile volume C:: a
    # new non-system NTFS volume makes none, and the gateway tests of short
    # names (TestGAP1553ShortNameTiersNative) need the volume to make them.
    # Names are made when a file is created, so this comes before the
    # state folders; the check creates a long name and reads its short one.
    # A system-wide state of 1 (off for every volume) or 3 (on for the system
    # volume only) overrides the per-volume switch: on this disposable runner
    # the system-wide state is set to 2 (per volume) first. If the volume
    # still makes no short names this warns and goes on, so the ~50 gateway
    # and connector jobs keep running and the one test that needs short names
    # (TestGAP1553ShortNameTiersNative) reports on its own.
    $volumeLetter = $volumeRoot.Substring(0, 2)
    $systemState = [string](& fsutil.exe 8dot3name query | Out-String)
    if ($systemState -match 'registry state is:\s*([13])\b') {
        Write-Host "system-wide 8.3 state is $($Matches[1]); setting it to 2 (per volume) on this runner"
        & fsutil.exe 8dot3name set 2 | Out-Host
    }
    & fsutil.exe 8dot3name set $volumeLetter 0 | Out-Host
    $setExit = $LASTEXITCODE
    $probeFolder = Join-Path $volumeRoot 'dc-ci-short-name-probe'
    $probeFile = Join-Path $probeFolder 'long-name-probe.txt'
    New-Item -ItemType Directory -Force -Path $probeFolder | Out-Null
    [IO.File]::WriteAllText($probeFile, 'x')
    $probeOutput = & cmd.exe /d /c "for %I in (`"$probeFile`") do @echo %~snxI"
    $probeShort = "$probeOutput".Trim()
    Remove-Item -LiteralPath $probeFolder -Recurse -Force
    if (-not $probeShort -or $probeShort -ieq 'long-name-probe.txt') {
        & fsutil.exe 8dot3name query | Out-Host
        & fsutil.exe 8dot3name query $volumeLetter | Out-Host
        Write-Host "::warning::the test volume $volumeRoot makes no 8.3 names (set exit $setExit, probe '$probeShort'); TestGAP1553ShortNameTiersNative and the connector short-name tests will report it"
    } else {
        Write-Host "test volume $volumeRoot makes 8.3 names ($probeShort)"
    }
    $rootSecurity = [Security.AccessControl.DirectorySecurity]::new()
    $rootSecurity.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {
        $rootSecurity.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    $rootSecurity.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    Set-Acl -LiteralPath $volumeRoot -AclObject $rootSecurity
    New-Item -ItemType Directory -Force -Path $stateBase | Out-Null
    # The owners and grants the audit store checks, for the job log.
    for ($path = $stateBase; $path; $path = Split-Path -Parent $path) {
        $acl = Get-Acl -LiteralPath $path
        Write-Host "state base ancestor $path owner $($acl.Owner) access $(($acl.Access | ForEach-Object { $_.IdentityReference }) -join ', ')"
    }
} else {
    # No dot name: the hook policy reads a copy destination below a dot
    # folder (~\.ssh, ~\.config, a .git\hooks) as a startup location, so a
    # test home below a dot-named state root saw every plain copy blocked.
    $stateBase = Resolve-SafeWindowsNativeBase (Join-Path $env:USERPROFILE 'dc-ci')
}
$stateRoot = [IO.Path]::GetFullPath((Join-Path $stateBase $Leaf)).TrimEnd('\')
if (-not (Test-PathWithin $stateRoot $stateBase)) {
    throw "DC_STATE_ROOT must be a strict child of its base: $stateRoot"
}
if ($stateRoot.Length -gt 48) {
    throw "DC_STATE_ROOT exceeds native build path budget: $stateRoot"
}

$lines = [Collections.Generic.List[string]]::new()
$lines.Add("DC_WINDOWS_NATIVE_BASE_ROOT=$stateBase")
$lines.Add("DC_STATE_ROOT=$stateRoot")
$lines.Add("DC_DIAGNOSTICS=$([IO.Path]::GetFullPath((Join-Path $env:RUNNER_TEMP $DiagnosticsLeaf)))")
[IO.File]::AppendAllLines([IO.Path]::GetFullPath($env:GITHUB_ENV), $lines)

if ($env:RUNNER_ENVIRONMENT -eq 'github-hosted') {
    # Disposable hosted Windows runners scan newly written test binaries,
    # scripts, and SQLite temp trees under Windows Defender real-time
    # protection, causing multi-second I/O stalls and intermittent 30s
    # subprocess timeouts under parallel Go/pytest-xdist load. Exclude the
    # runner's ephemeral CI roots best-effort; self-hosted runners are left
    # untouched.
    $exclusionCandidates = @(
        $stateBase,
        $env:RUNNER_TEMP,
        $env:GITHUB_WORKSPACE,
        $env:UV_CACHE_DIR,
        $env:UV_PYTHON_INSTALL_DIR,
        $env:UV_TOOL_DIR,
        $env:UV_TOOL_BIN_DIR
    )
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $exclusionCandidates += (Join-Path $env:LOCALAPPDATA 'go-build')
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $exclusionCandidates += (Join-Path $env:USERPROFILE 'go')
    }
    $exclusions = @(
        $exclusionCandidates |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') } |
            Sort-Object -Unique
    )
    if ($exclusions.Count -gt 0 -and (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) {
        try {
            Add-MpPreference -ExclusionPath $exclusions -ErrorAction Stop
            Write-Host "Added Windows Defender CI exclusions ($($exclusions.Count) paths)"
        } catch {
            Write-Host "Skipped Windows Defender CI exclusions: $($_.Exception.Message)"
        }
    }
}
