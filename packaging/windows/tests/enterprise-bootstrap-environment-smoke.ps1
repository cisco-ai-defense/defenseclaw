# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$Worker,
    [string]$ResultPath,
    [string]$StartSignalPath,
    [int]$HoldMilliseconds = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Race workers must start the way this process was started. Below, the smoke
# clears the profile variables and the production definitions pin
# PSModulePath to the engine module directory. In that minimal environment a
# fresh Windows PowerShell 5.1 resolves its first command (Join-Path) through
# a full module analysis: 20-35 seconds of CPU per worker on a hosted runner,
# which used up the race budget before the race began.
$launchEnvironment = [Environment]::GetEnvironmentVariables('Process')

$installerPath = [IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot '..\install-enterprise.ps1')
)

function Get-ProductionBootstrapDefinitions {
    $source = [IO.File]::ReadAllText($installerPath)
    $executionMarker = '$bootstrapEnvironment = $null'
    $markerIndex = $source.IndexOf(
        $executionMarker,
        [StringComparison]::Ordinal
    )
    if ($markerIndex -le 0 -or
        $source.IndexOf(
            $executionMarker,
            $markerIndex + $executionMarker.Length,
            [StringComparison]::Ordinal
        ) -ge 0) {
        throw 'could not isolate the exact production bootstrap definition region'
    }
    return [scriptblock]::Create($source.Substring(0, $markerIndex))
}

function Invoke-ProtectedEnvironmentProbe {
    param([int]$Hold = 0)

    $probeToken = [Guid]::NewGuid().ToString('N')
    $originalEnvironment = @{}
    foreach ($name in $script:DefenseClawBootstrapEnvironmentNames) {
        $originalEnvironment[$name] = [Environment]::GetEnvironmentVariable(
            $name,
            'Process'
        )
    }
    $hostileRoot = $null
    $probeResult = $null
    try {
        $hostileRoot = [IO.Path]::GetFullPath(
            [IO.Path]::Combine(
                [IO.Path]::GetTempPath(),
                "DefenseClaw-BootstrapHostile-$probeToken"
            )
        )
        [void][IO.Directory]::CreateDirectory($hostileRoot)
        $hostileVolume = [IO.Path]::GetPathRoot($hostileRoot).TrimEnd('\')
        $hostile = @{}
        foreach ($name in $script:DefenseClawBootstrapEnvironmentNames) {
            $hostile[$name] = switch ($name) {
                'HOMEDRIVE' { $hostileVolume; break }
                'HOMEPATH' {
                    $hostileRoot.Substring($hostileVolume.Length)
                    break
                }
                default { [IO.Path]::Combine($hostileRoot, $name) }
            }
            [Environment]::SetEnvironmentVariable(
                $name,
                $hostile[$name],
                'Process'
            )
        }
        $context = $null
        $root = $null
        $cleanupFailure = $null
        try {
            $context = New-DefenseClawBootstrapEnvironment
            $root = [string]$context.Path
            $windowsTemp = [IO.Path]::GetFullPath(
                [IO.Path]::Combine(
                    [Environment]::GetFolderPath(
                        [Environment+SpecialFolder]::Windows
                    ),
                    'Temp'
                )
            ).TrimEnd('\')
            if (-not [string]::Equals(
                    [IO.Path]::GetDirectoryName($root),
                    $windowsTemp,
                    [StringComparison]::OrdinalIgnoreCase
                ) -or
                [IO.Path]::GetFileName($root) -cnotmatch
                    '^DefenseClaw-Bootstrap-[a-f0-9]{32}$') {
                throw "protected bootstrap root is outside exact capability scope: $root"
            }
            [void](Assert-DefenseClawBootstrapOneShotRoot `
                -Path $root `
                -ExpectedSecurity $context.Security `
                -ExpectedParent $windowsTemp `
                -RequireEmpty)

            foreach ($name in @(
                'TEMP',
                'TMP',
                'TMPDIR',
                'LOCALAPPDATA',
                'APPDATA',
                'USERPROFILE',
                'HOME',
                'XDG_CACHE_HOME',
                'XDG_CONFIG_HOME',
                'XDG_DATA_HOME',
                'DOTNET_CLI_HOME',
                'NUGET_PACKAGES'
            )) {
                $actual = [Environment]::GetEnvironmentVariable(
                    $name,
                    'Process'
                )
                if (-not [string]::Equals(
                        $actual,
                        $root,
                        [StringComparison]::Ordinal
                    )) {
                    throw "$name was not pinned to the protected bootstrap root"
                }
            }
            $volume = [IO.Path]::GetPathRoot($root).TrimEnd('\')
            if ([Environment]::GetEnvironmentVariable(
                    'HOMEDRIVE',
                    'Process'
                ) -cne $volume -or
                [Environment]::GetEnvironmentVariable(
                    'HOMEPATH',
                    'Process'
                ) -cne $root.Substring($volume.Length) -or
                [Environment]::GetEnvironmentVariable(
                    'PSModuleAnalysisCachePath',
                    'Process'
                ) -cne 'NUL') {
                throw 'home drive/path or PowerShell module-analysis cache was not pinned'
            }

            # Compile and execute the production WTS interop while the one-shot
            # compiler/cache environment is still protected. The synthetic
            # target-rendering probe below pins selection semantics; this call
            # independently catches PS 5.1 Add-Type, struct-layout, entry-point,
            # and native buffer-management regressions on a real Windows host.
            $nativePath = Initialize-DefenseClawBootstrapNativePath
            foreach ($case in @(
                [pscustomobject]@{
                    Name = 'local/domain user'
                    SID = 'S-1-5-21-1000-2000-3000-1001'
                    Accepted = $true
                },
                [pscustomobject]@{
                    Name = 'Microsoft Entra ID user'
                    SID = 'S-1-12-1-1111111111-2222222222-3333333333-4000000000'
                    Accepted = $true
                },
                [pscustomobject]@{
                    Name = 'truncated Microsoft Entra ID user'
                    SID = 'S-1-12-1-1111111111-2222222222-3333333333'
                    Accepted = $false
                },
                [pscustomobject]@{
                    Name = 'LocalSystem'
                    SID = 'S-1-5-18'
                    Accepted = $false
                },
                [pscustomobject]@{
                    Name = 'LocalService'
                    SID = 'S-1-5-19'
                    Accepted = $false
                },
                [pscustomobject]@{
                    Name = 'NetworkService'
                    SID = 'S-1-5-20'
                    Accepted = $false
                },
                [pscustomobject]@{
                    Name = 'NT SERVICE'
                    SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
                    Accepted = $false
                }
            )) {
                $parsed = [Security.Principal.SecurityIdentifier]::new($case.SID)
                $nativeAccepted = [bool]$nativePath::IsInteractiveUserSID($parsed)
                $scriptAccepted = [bool](
                    Test-DefenseClawInteractiveUserSID -SID $parsed
                )
                if ($nativeAccepted -ne [bool]$case.Accepted -or
                    $scriptAccepted -ne [bool]$case.Accepted) {
                    throw (
                        "interactive SID classification mismatch for $($case.Name): " +
                        "native=$nativeAccepted script=$scriptAccepted " +
                        "expected=$($case.Accepted)"
                    )
                }
            }
            $activeSessionSIDs = @($nativePath::GetActiveSessionSIDs())
            $canonicalActiveSessionSIDs = @(
                foreach ($activeSessionSID in $activeSessionSIDs) {
                    $parsed = [Security.Principal.SecurityIdentifier]::new(
                        [string]$activeSessionSID
                    )
                    if (-not $nativePath::IsInteractiveUserSID($parsed)) {
                        throw "native WTS discovery returned a non-user SID: $($parsed.Value)"
                    }
                    $parsed.Value
                }
            )
            $orderedUniqueActiveSessionSIDs = @(
                $canonicalActiveSessionSIDs |
                    Sort-Object -Unique
            )
            if (($canonicalActiveSessionSIDs -join ',') -cne
                ($orderedUniqueActiveSessionSIDs -join ',')) {
                throw 'native WTS discovery did not return a canonical sorted unique SID set'
            }

            $sections = [Security.AccessControl.AccessControlSections]::Owner `
                -bor [Security.AccessControl.AccessControlSections]::Group `
                -bor [Security.AccessControl.AccessControlSections]::Access
            $actualSecurity = Get-DefenseClawBootstrapDirectorySecurity `
                -Directory ([IO.DirectoryInfo]::new($root)) `
                -Sections $sections
            $rules = $actualSecurity.GetAccessRules(
                $true,
                $true,
                [Security.Principal.SecurityIdentifier]
            )
            $actualSIDs = @(
                $rules |
                    Where-Object {
                        $_.AccessControlType -eq
                            [Security.AccessControl.AccessControlType]::Allow
                    } |
                    ForEach-Object {
                        (
                            [Security.Principal.SecurityIdentifier](
                                $_.IdentityReference
                            )
                        ).Value
                    } |
                    Sort-Object -Unique
            )
            $expectedSIDs = @('S-1-5-18', 'S-1-5-32-544')
            $expectedOwner = 'S-1-5-32-544'
            if (-not [bool]$context.Elevated) {
                $expectedSIDs += [string]$context.CurrentSID
                $expectedOwner = [string]$context.CurrentSID
            }
            $expectedSIDs = @($expectedSIDs | Sort-Object -Unique)
            if (($actualSIDs -join ',') -cne ($expectedSIDs -join ',')) {
                throw (
                    'protected bootstrap DACL principal set mismatch: got ' +
                    "$($actualSIDs -join ','); expected $($expectedSIDs -join ',')"
                )
            }
            $ownerSID = $actualSecurity.GetOwner(
                [Security.Principal.SecurityIdentifier]
            ).Value
            if ($ownerSID -cne $expectedOwner -or
                -not $actualSecurity.AreAccessRulesProtected) {
                throw (
                    'protected bootstrap owner/protection mismatch: got ' +
                    "$ownerSID protected=$($actualSecurity.AreAccessRulesProtected)"
                )
            }

            $nested = [IO.Directory]::CreateDirectory(
                [IO.Path]::Combine($root, 'compiler-output')
            )
            [IO.File]::WriteAllText(
                [IO.Path]::Combine($nested.FullName, 'generated.dll'),
                'test compiler output'
            )
            if ($Hold -gt 0) {
                [Threading.Thread]::Sleep($Hold)
            }
        }
        finally {
            if ($null -ne $context) {
                try {
                    Remove-DefenseClawBootstrapEnvironment -Context $context
                }
                catch {
                    $cleanupFailure = $_.Exception.Message
                }
                finally {
                    Restore-DefenseClawBootstrapEnvironment -Context $context
                }
            }
        }
        if ($null -ne $cleanupFailure) {
            throw "protected bootstrap probe cleanup failed: $cleanupFailure"
        }
        if ([string]::IsNullOrWhiteSpace($root) -or
            (Test-DefenseClawBootstrapPathExists -Path $root)) {
            throw "protected bootstrap root survived exact cleanup: $root"
        }
        foreach ($name in $script:DefenseClawBootstrapEnvironmentNames) {
            $actual = [Environment]::GetEnvironmentVariable($name, 'Process')
            if ($actual -cne $hostile[$name]) {
                throw "bootstrap cleanup did not restore $name exactly"
            }
        }
        $probeResult = [pscustomobject]@{
            root = $root
            elevated = [bool]$context.Elevated
            exact_acl = $true
            all_environment_paths_pinned = $true
            module_analysis_cache_disabled = $true
            native_active_session_discovery_verified = $true
            nested_cleanup_verified = $true
            environment_restore_verified = $true
            hostile_fixture_cleanup_verified = $true
        }
    }
    finally {
        foreach ($name in $script:DefenseClawBootstrapEnvironmentNames) {
            [Environment]::SetEnvironmentVariable(
                $name,
                $originalEnvironment[$name],
                'Process'
            )
        }
        if (-not [string]::IsNullOrWhiteSpace($hostileRoot) -and
            [IO.Directory]::Exists($hostileRoot)) {
            [IO.Directory]::Delete($hostileRoot, $true)
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($hostileRoot) -and
        [IO.Directory]::Exists($hostileRoot)) {
        throw "hostile bootstrap fixture root survived cleanup: $hostileRoot"
    }
    return $probeResult
}

function Invoke-SuppliedBootstrapParentProbe {
    # Exercises the -BootstrapParent code path added for AVC:
    #   1. Happy path — a caller-supplied parent that mirrors the outer
    #      signed Setup EXE's protected scratch dir (SYSTEM+Admins FA,
    #      DACL protected) is accepted; the bootstrap child lands under
    #      that parent and Remove- restores state without touching the
    #      caller-supplied parent itself.
    #   2. Untrusted-ancestor rejection — passing a user-owned path (a
    #      profile subdirectory) trips
    #      Assert-DefenseClawBootstrapExternalParentTrust's owner walk.
    #   3. Reparse-point rejection — a directory junction under the same
    #      protected parent trips the reparse-in-ancestor-chain guard.
    #
    # Fixture roots are staged under the caller's %TEMP% so the smoke
    # harness stays hermetic. The protected parent's SDDL matches
    # exactly what cmd/defenseclaw-enterprise-setup/platform_windows.go
    # createEnterpriseSetupStage emits.
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $elevated = $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    if (-not $elevated) {
        # The probe requires elevation to construct the protected parent.
        # Match the pattern used by the other probes: skip cleanly under
        # a non-elevated harness rather than failing closed.
        #
        # Return the full result-shape (all three contract fields as
        # $false) so downstream property reads under
        # `Set-StrictMode -Version Latest` do not throw when the report
        # emitter walks $suppliedBootstrapParent.supplied_parent_honored
        # et al.
        return [pscustomobject]@{
            skipped = $true
            reason = 'requires elevation to create a protected parent'
            supplied_parent_honored = $false
            untrusted_ancestor_rejected = $false
            reparse_point_rejected = $false
        }
    }

    $originalBootstrapParent = $script:BootstrapParent
    # Stage the protected parent under %ProgramData%, not %TEMP%. The
    # Assert-DefenseClawBootstrapExternalParentTrust walk climbs the
    # ANCESTOR chain from the leaf to the drive root and refuses any
    # ancestor that grants an untrusted principal replacement rights.
    # On CI runners %TEMP% resolves to C:\Users\runneradmin\..., whose
    # ancestor C:\Users\runneradmin is owned by the runner user — so a
    # leaf under %TEMP% fails the ancestor check even when the leaf's
    # own SDDL is admin-only. %ProgramData% is SYSTEM-owned with the
    # Users CreateFiles+AppendData ACE that the walk deliberately
    # tolerates, so the ancestor chain is admin-clean from C:\ down.
    $programData = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::CommonApplicationData
    )
    if ([string]::IsNullOrWhiteSpace($programData) -or
        -not [IO.Directory]::Exists($programData)) {
        $programData = 'C:\ProgramData'
    }
    $protectedParent = [IO.Path]::Combine(
        $programData,
        "DefenseClaw-BootstrapParentSmoke-$([Guid]::NewGuid().ToString('N'))"
    )
    $parentSecurity = [Security.AccessControl.DirectorySecurity]::new()
    $parentSecurity.SetSecurityDescriptorSddlForm(
        'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    )
    $parentDirInfo = [IO.DirectoryInfo]::new($protectedParent)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::Create($parentDirInfo, $parentSecurity)
    }
    else {
        $parentDirInfo.Create($parentSecurity)
    }

    # Dedicated untrusted fixture: a directory whose DACL explicitly grants
    # BUILTIN\Users (S-1-5-32-545) modify access. Staged under
    # %ProgramData% for the same reason as the protected parent — the
    # ancestor chain must be admin-clean so the assert reaches the leaf's
    # own DACL, where the planted Users:Modify ACE is what we want to
    # trip on. Under %TEMP% the walk would reject on the user-owned
    # ancestor before ever reading our planted ACE, masking whether the
    # planted-ACE rejection actually works.
    $untrustedFixture = [IO.Path]::Combine(
        $programData,
        "DefenseClaw-BootstrapUntrustedFixture-$([Guid]::NewGuid().ToString('N'))"
    )
    $untrustedSecurity = [Security.AccessControl.DirectorySecurity]::new()
    # 0x001301BF = FILE_MODIFY_ACCESS (write-like — the exact right the
    # trust walk refuses on untrusted principals). BU = BUILTIN\Users.
    $untrustedSecurity.SetSecurityDescriptorSddlForm(
        'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x001301BF;;;BU)'
    )
    $untrustedDirInfo = [IO.DirectoryInfo]::new($untrustedFixture)
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::Create(
            $untrustedDirInfo, $untrustedSecurity
        )
    }
    else {
        $untrustedDirInfo.Create($untrustedSecurity)
    }

    $bootstrapChildPath = $null
    try {
        # Happy path: supplied protected parent is honored.
        $script:BootstrapParent = $protectedParent
        $context = New-DefenseClawBootstrapEnvironment
        try {
            $bootstrapChildPath = [string]$context.Path
            $parentOfChild = [IO.Path]::GetDirectoryName(
                $bootstrapChildPath
            )
            if (-not [string]::Equals(
                    $parentOfChild,
                    $protectedParent,
                    [StringComparison]::OrdinalIgnoreCase
                ) -or
                [IO.Path]::GetFileName($bootstrapChildPath) -cnotmatch
                    '^DefenseClaw-Bootstrap-[a-f0-9]{32}$') {
                throw (
                    'supplied -BootstrapParent was not honored: root=' +
                    "$bootstrapChildPath parent=$parentOfChild"
                )
            }
            [void](Assert-DefenseClawBootstrapOneShotRoot `
                -Path $bootstrapChildPath `
                -ExpectedSecurity $context.Security `
                -ExpectedParent $protectedParent `
                -RequireEmpty)
            if (-not [string]::Equals(
                    [string]$context.BootstrapParent,
                    $protectedParent,
                    [StringComparison]::OrdinalIgnoreCase
                )) {
                throw (
                    'context.BootstrapParent did not record the supplied parent: ' +
                    [string]$context.BootstrapParent
                )
            }
        }
        finally {
            Restore-DefenseClawBootstrapEnvironment -Context $context
            Remove-DefenseClawBootstrapEnvironment -Context $context
        }
        if ([IO.Directory]::Exists($bootstrapChildPath)) {
            throw (
                'bootstrap child survived Remove-DefenseClawBootstrapEnvironment: ' +
                $bootstrapChildPath
            )
        }
        if (-not [IO.Directory]::Exists($protectedParent)) {
            throw (
                'cleanup removed the caller-supplied protected parent: ' +
                $protectedParent
            )
        }

        # Untrusted-ancestor rejection: point the validator at the fixture
        # we staged with an explicit BUILTIN\Users Modify ACE. Deterministic
        # regardless of whether the harness runs under a normal admin user
        # or LocalSystem — the planted Users:Modify ACE is always
        # write-like for an untrusted principal.
        $untrustedRejected = $false
        try {
            [void](Assert-DefenseClawBootstrapExternalParentTrust `
                -Path $untrustedFixture)
        }
        catch {
            $untrustedRejected = $true
        }
        if (-not $untrustedRejected) {
            throw (
                'Assert-DefenseClawBootstrapExternalParentTrust accepted a ' +
                "fixture with a planted Users:Modify ACE: $untrustedFixture"
            )
        }

        # Reparse-point rejection: create a junction under the protected
        # parent and pass its path to the validator. The ancestor-chain
        # walk refuses any reparse-point node.
        $reparseTarget = [IO.Path]::Combine(
            $protectedParent,
            'reparse-target'
        )
        [void][IO.Directory]::CreateDirectory($reparseTarget)
        $reparseJunction = [IO.Path]::Combine(
            $protectedParent,
            'reparse-junction'
        )
        [void](Microsoft.PowerShell.Management\New-Item `
            -ItemType Junction `
            -Path $reparseJunction `
            -Value $reparseTarget `
            -Force)
        $reparseRejected = $false
        try {
            [void](Assert-DefenseClawBootstrapExternalParentTrust `
                -Path $reparseJunction)
        }
        catch {
            $reparseRejected = $true
        }
        if (-not $reparseRejected) {
            throw (
                'Assert-DefenseClawBootstrapExternalParentTrust accepted a ' +
                "reparse-point parent: $reparseJunction"
            )
        }
    }
    finally {
        $script:BootstrapParent = $originalBootstrapParent
        foreach ($fixture in @($protectedParent, $untrustedFixture)) {
            if ([IO.Directory]::Exists($fixture)) {
                try {
                    [IO.Directory]::Delete($fixture, $true)
                }
                catch {
                    # Best-effort cleanup; log-and-ignore is intentional
                    # so a probe reporting a real failure does not have
                    # its stack overwritten by a cleanup exception.
                }
            }
        }
    }
    return [pscustomobject]@{
        skipped = $false
        supplied_parent_honored = $true
        untrusted_ancestor_rejected = $true
        reparse_point_rejected = $true
    }
}

function Invoke-CollisionNoSeizeProbe {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $elevated = $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
    $expected = New-DefenseClawBootstrapDirectorySecurity `
        -CurrentSID $identity.User `
        -Elevated $elevated
    $foreign = [Security.AccessControl.DirectorySecurity]::new()
    $foreign.SetSecurityDescriptorSddlForm(
        (Get-DefenseClawBootstrapSecuritySDDL -Security $expected)
    )
    $usersSID =
        [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $foreign.AddAccessRule(
        [Security.AccessControl.FileSystemAccessRule]::new(
            $usersSID,
            [Security.AccessControl.FileSystemRights]::ReadAndExecute,
            (
                [Security.AccessControl.InheritanceFlags]::ContainerInherit `
                    -bor
                [Security.AccessControl.InheritanceFlags]::ObjectInherit
            ),
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow
        )
    )
    $windowsTemp = [IO.Path]::Combine(
        [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows),
        'Temp'
    )
    $collisionPath = [IO.Path]::Combine(
        $windowsTemp,
        "DefenseClaw-Bootstrap-$([Guid]::NewGuid().ToString('N'))"
    )
    $directory = [IO.DirectoryInfo]::new($collisionPath)
    try {
        if ($PSVersionTable.PSEdition -eq 'Core') {
            [IO.FileSystemAclExtensions]::Create($directory, $foreign)
            [IO.FileSystemAclExtensions]::Create($directory, $expected)
        }
        else {
            $directory.Create($foreign)
            $directory.Create($expected)
        }
        # The descriptor is judged by meaning: an extra read entry under an
        # allowed owner is accepted and logged, never a reason to fail.
        $script:DefenseClawBootstrapResilienceEvents.Clear()
        [void](Assert-DefenseClawBootstrapOneShotRoot `
            -Path $collisionPath `
            -ExpectedSecurity $expected `
            -ExpectedParent $windowsTemp `
            -RequireEmpty)
        if (@($script:DefenseClawBootstrapResilienceEvents |
                Where-Object { $_ -like 'defenseclaw_accept *extra read entry for S-1-5-32-545*' }).Count -ne 1) {
            throw (
                'an extra read entry on the bootstrap directory was not accepted and logged: ' +
                ($script:DefenseClawBootstrapResilienceEvents -join ' | ')
            )
        }
        # A foreign writer is re-stamped once and re-checked; the write entry
        # must be gone afterwards and the repair logged.
        $writable = Get-DefenseClawBootstrapDirectorySecurity `
            -Directory $directory `
            -Sections ([Security.AccessControl.AccessControlSections]::Access)
        $writable.AddAccessRule(
            [Security.AccessControl.FileSystemAccessRule]::new(
                $usersSID,
                [Security.AccessControl.FileSystemRights]::Modify,
                [Security.AccessControl.InheritanceFlags]::None,
                [Security.AccessControl.PropagationFlags]::None,
                [Security.AccessControl.AccessControlType]::Allow
            )
        )
        Set-DefenseClawBootstrapDirectorySecurity -Directory $directory -Security $writable
        [void](Assert-DefenseClawBootstrapOneShotRoot `
            -Path $collisionPath `
            -ExpectedSecurity $expected `
            -ExpectedParent $windowsTemp `
            -RequireEmpty)
        $restamped = Get-DefenseClawBootstrapDirectorySecurity `
            -Directory $directory `
            -Sections ([Security.AccessControl.AccessControlSections]::Access)
        if (@($restamped.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
                Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-545' }).Count -ne 0 -or
            @($script:DefenseClawBootstrapResilienceEvents |
                Where-Object { $_ -like 'defenseclaw_repair *write-like access*' }).Count -ne 1) {
            throw 'a foreign writer on the bootstrap directory was not re-stamped and logged'
        }
    }
    finally {
        if ([IO.Directory]::Exists($collisionPath)) {
            [IO.Directory]::Delete($collisionPath, $false)
        }
    }
    return $true
}

function Invoke-RenderedEnterpriseTargetsVersionProbe {
    $fixtureRoot = [IO.Path]::Combine(
        [IO.Path]::GetTempPath(),
        "DefenseClaw-TargetMetadata-$([Guid]::NewGuid().ToString('N'))"
    )
    [void][IO.Directory]::CreateDirectory($fixtureRoot)
    try {
        $fixtures = @(
            [pscustomobject]@{
                RelativePath = 'AppData\Roaming\npm\node_modules\@openai\codex\package.json'
                Body = '{"name":"@openai/codex","version":"0.144.3"}'
            },
            [pscustomobject]@{
                RelativePath = 'AppData\Local\Programs\cursor\resources\app\package.json'
                Body = '{"name":"cursor","version":"1.7.54"}'
            },
            [pscustomobject]@{
                RelativePath = '.cursor\extensions\anthropic.claude-code-2.1.208-win32-x64\package.json'
                Body = '{"name":"claude-code","version":"2.1.208"}'
            },
            [pscustomobject]@{
                RelativePath = 'AppData\Roaming\npm\node_modules\@ampcode\cli\package.json'
                Body = '{"name":"@attacker/not-amp","version":"9.9.9"}'
            }
        )
        foreach ($fixture in $fixtures) {
            $path = [IO.Path]::Combine($fixtureRoot, $fixture.RelativePath)
            [void][IO.Directory]::CreateDirectory(
                [IO.Path]::GetDirectoryName($path)
            )
            [IO.File]::WriteAllText(
                $path,
                [string]$fixture.Body,
                [Text.UTF8Encoding]::new($false)
            )
        }

        $rendered = Get-DefenseClawRenderedEnterpriseTargets `
            -Connectors @('codex', 'cursor', 'claudecode', 'amp') `
            -Profiles @([pscustomobject]@{
                SID = 'S-1-5-21-1000-1000-1000-1001'
                UserName = 'fixture-user'
                UserHome = $fixtureRoot
            })
        $blocks = @(
            [regex]::Split($rendered, '(?m)(?=^  - user: )') |
                Where-Object { $_.StartsWith('  - user: ') }
        )
        if ($blocks.Count -ne 4) {
            throw "target renderer emitted $($blocks.Count) rows instead of four"
        }
        foreach ($block in $blocks) {
            $enabled = $block -match '(?m)^    enabled: true\r?$'
            $hasVersion =
                $block -match '(?m)^    agent_version: "[^"]+"\r?$'
            if ($enabled -ne $hasVersion) {
                throw 'target renderer emitted an enabled/version contract mismatch'
            }
        }
        foreach ($expectedVersion in @('0.144.3', '1.7.54', '2.1.208')) {
            if ($rendered -notmatch (
                    '(?m)^    agent_version: "' +
                    [regex]::Escape($expectedVersion) +
                    '"\r?$'
                )) {
                throw "target renderer omitted discovered version $expectedVersion"
            }
        }
        $ampBlock = @(
            $blocks |
                Where-Object { $_ -match '(?m)^    connector: "amp"\r?$' }
        )
        if ($ampBlock.Count -ne 1 -or
            $ampBlock[0] -notmatch '(?m)^    enabled: false\r?$' -or
            $ampBlock[0] -match '(?m)^    agent_version:' -or
            $rendered.Contains('9.9.9')) {
            throw 'target renderer enabled Amp from mismatched package metadata'
        }
        $hostileVersion = "9.9.9`n    enabled: true"
        if (-not [string]::IsNullOrEmpty(
                (ConvertTo-DefenseClawConnectorMetadataVersion `
                    -Value $hostileVersion)
            )) {
            throw 'target renderer accepted a YAML-shaping metadata version'
        }
    }
    finally {
        if ([IO.Directory]::Exists($fixtureRoot)) {
            [IO.Directory]::Delete($fixtureRoot, $true)
        }
    }
    return $true
}

function Invoke-RenderedEnterpriseTargetsActiveSessionProbe {
    $fixtureRoot = [IO.Path]::Combine(
        [IO.Path]::GetTempPath(),
        "DefenseClaw-ActiveTargets-$([Guid]::NewGuid().ToString('N'))"
    )
    $activeHome = [IO.Path]::Combine($fixtureRoot, 'active')
    $disconnectedHome = [IO.Path]::Combine($fixtureRoot, 'disconnected')
    [void][IO.Directory]::CreateDirectory($activeHome)
    [void][IO.Directory]::CreateDirectory($disconnectedHome)
    $activeSID = 'S-1-12-1-1111111111-2222222222-3333333333-4000000000'
    $disconnectedSID = 'S-1-5-21-1000-2000-3000-1002'
    try {
        $profiles = @(
            [pscustomobject]@{
                SID = $activeSID
                UserName = 'active-user'
                UserHome = $activeHome
            },
            [pscustomobject]@{
                SID = $disconnectedSID
                UserName = 'disconnected-user'
                UserHome = $disconnectedHome
            }
        )
        $rendered = Get-DefenseClawRenderedEnterpriseTargets `
            -Connectors @('codex', 'claudecode', 'cursor', 'missing-version') `
            -Profiles $profiles `
            -ActiveSessionSIDs @(
                $activeSID,
                'S-1-5-18',
                'S-1-5-19',
                'S-1-5-20',
                'not-a-sid'
            ) `
            -DeferInactiveProfiles
        $blocks = @(
            [regex]::Split($rendered, '(?m)(?=^  - user: )') |
                Where-Object { $_.StartsWith('  - user: ') }
        )
        $activeBlocks = @(
            $blocks |
                Where-Object {
                    $_ -match (
                        '(?m)^    sid: "' +
                        [regex]::Escape($activeSID) +
                        '"\r?$'
                    )
                }
        )
        $disconnectedBlocks = @(
            $blocks |
                Where-Object {
                    $_ -match (
                        '(?m)^    sid: "' +
                        [regex]::Escape($disconnectedSID) +
                        '"\r?$'
                    )
                }
        )
        $activeImmediateBlocks = @(
            $activeBlocks |
                Where-Object {
                    $_ -match '(?m)^    enabled: true\r?$' -and
                    $_ -notmatch '(?m)^    deferred: true\r?$'
                }
        )
        $disconnectedDeferredBlocks = @(
            $disconnectedBlocks |
                Where-Object {
                    $_ -match '(?m)^    enabled: true\r?$' -and
                    $_ -match '(?m)^    deferred: true\r?$'
                }
        )
        if ($blocks.Count -ne 8 -or
            $activeBlocks.Count -ne 4 -or
            $disconnectedBlocks.Count -ne 4 -or
            $activeImmediateBlocks.Count -ne 3) {
            throw 'active WTS user did not receive exactly three immediate enabled targets'
        }
        if ($disconnectedDeferredBlocks.Count -ne 3) {
            throw 'disconnected WTS user did not receive exactly three deferred enabled targets'
        }
        $missingVersionBlocks = @(
            $blocks |
                Where-Object {
                    $_ -match '(?m)^    connector: "missing-version"\r?$'
                }
        )
        foreach ($block in $missingVersionBlocks) {
            if ($block -notmatch '(?m)^    enabled: false\r?$' -or
                $block -match '(?m)^    agent_version:' -or
                $block -match '(?m)^    deferred:') {
                throw 'missing-version target was enabled or marked deferred'
            }
        }
        if ($missingVersionBlocks.Count -ne 2) {
            throw 'target renderer omitted a missing-version profile row'
        }
        # -NoStart defines a full all-profile plan without claiming immediate
        # Guardian activation or giving any row deferred readiness semantics.
        $plannedRendered = Get-DefenseClawRenderedEnterpriseTargets `
            -Connectors @('codex', 'claudecode', 'cursor', 'missing-version') `
            -Profiles $profiles
        if (-not $plannedRendered.Contains($disconnectedSID) -or
            -not $plannedRendered.Contains('disconnected-user')) {
            throw 'no-start shorthand silently omitted a planned user'
        }
        if ($plannedRendered -match '(?m)^    deferred:') {
            throw 'no-start shorthand marked a planned user deferred'
        }
    }
    finally {
        if ([IO.Directory]::Exists($fixtureRoot)) {
            [IO.Directory]::Delete($fixtureRoot, $true)
        }
    }
    return $true
}

function Invoke-ClaudeWinGetMetadataVersionProbe {
    $fixtureRoot = [IO.Path]::Combine(
        [IO.Path]::GetTempPath(),
        "aw-$([Guid]::NewGuid().ToString('N'))"
    )
    [void][IO.Directory]::CreateDirectory($fixtureRoot)
    $junctionPath = $null
    try {
        $validIdentity = Test-DefenseClawClaudeWinGetIdentity `
            -SignatureStatus 'Valid' `
            -SignerSimpleName 'Anthropic PBC' `
            -ProductName 'Claude Code' `
            -OriginalFilename 'claude.exe' `
            -FileVersion '2.1.229.0'
        if ($validIdentity -cne '2.1.229') {
            throw "WinGet Claude version normalization returned '$validIdentity'"
        }
        foreach ($invalidIdentity in @(
            [pscustomobject]@{
                Status = 'NotSigned'; Signer = 'Anthropic PBC'
                Product = 'Claude Code'; Original = 'claude.exe'
                Version = '2.1.229.0'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Attacker LLC'
                Product = 'Claude Code'; Original = 'claude.exe'
                Version = '2.1.229.0'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Anthropic PBC'
                Product = 'Claude Desktop'; Original = 'claude.exe'
                Version = '2.1.229.0'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Anthropic PBC'
                Product = 'Claude Code'; Original = 'other.exe'
                Version = '2.1.229.0'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Anthropic PBC'
                Product = 'Claude Code'; Original = 'claude.exe'
                Version = ''
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Anthropic PBC'
                Product = 'Claude Code'; Original = 'claude.exe'
                Version = 'not-a-version'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Anthropic PBC'
                Product = 'Claude Code'; Original = 'claude.exe'
                Version = '2.1.229.1'
            }
        )) {
            $rejected = Test-DefenseClawClaudeWinGetIdentity `
                -SignatureStatus $invalidIdentity.Status `
                -SignerSimpleName $invalidIdentity.Signer `
                -ProductName $invalidIdentity.Product `
                -OriginalFilename $invalidIdentity.Original `
                -FileVersion $invalidIdentity.Version
            if (-not [string]::IsNullOrEmpty($rejected)) {
                throw "WinGet Claude identity validation accepted '$rejected'"
            }
        }

        $officialLeaf =
            'Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe'
        $validUserHome = [IO.Path]::Combine($fixtureRoot, 'v')
        $validPackageRoot = [IO.Path]::Combine(
            $validUserHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        $validPackage = [IO.Path]::Combine(
            $validPackageRoot,
            $officialLeaf
        )
        [void][IO.Directory]::CreateDirectory($validPackage)
        $validExecutable = [IO.Path]::Combine($validPackage, 'claude.exe')
        [IO.File]::WriteAllBytes($validExecutable, [byte[]]@(0x4d, 0x5a))
        $validReaderState = @{ Calls = 0 }
        $validReader = {
            param([string]$Root, [string]$Path)
            $validReaderState.Calls++
            if (-not [string]::Equals(
                    [IO.Path]::GetFullPath($Root),
                    [IO.Path]::GetFullPath($validPackageRoot),
                    [StringComparison]::OrdinalIgnoreCase
                ) -or
                -not [string]::Equals(
                    [IO.Path]::GetFullPath($Path),
                    [IO.Path]::GetFullPath($validExecutable),
                    [StringComparison]::OrdinalIgnoreCase
                )) {
                return ''
            }
            return '2.1.229'
        }.GetNewClosure()
        $discovered = Get-DefenseClawClaudeWinGetMetadataVersion `
            -UserHome $validUserHome `
            -ExecutableVersionReader $validReader
        if ($discovered -cne '2.1.229' -or
            [int]$validReaderState.Calls -ne 1) {
            throw 'official WinGet Claude package was not discovered exactly once'
        }

        $missingUserHome = [IO.Path]::Combine($fixtureRoot, 'n')
        [void][IO.Directory]::CreateDirectory([IO.Path]::Combine(
            $missingUserHome,
            'AppData\Local\Microsoft\WinGet\Packages',
            $officialLeaf
        ))
        $missingReaderState = @{ Calls = 0 }
        $missingReader = {
            param([string]$Root, [string]$Path)
            $missingReaderState.Calls++
            return '9.9.9'
        }.GetNewClosure()
        if (-not [string]::IsNullOrEmpty(
                (Get-DefenseClawClaudeWinGetMetadataVersion `
                    -UserHome $missingUserHome `
                    -ExecutableVersionReader $missingReader)
            ) -or
            [int]$missingReaderState.Calls -ne 0) {
            throw 'WinGet Claude discovery accepted a missing executable'
        }

        $hostileUserHome = [IO.Path]::Combine($fixtureRoot, 'h')
        $hostilePackage = [IO.Path]::Combine(
            $hostileUserHome,
            'AppData\Local\Microsoft\WinGet\Packages',
            "${officialLeaf}_hostile"
        )
        [void][IO.Directory]::CreateDirectory($hostilePackage)
        [IO.File]::WriteAllBytes(
            [IO.Path]::Combine($hostilePackage, 'claude.exe'),
            [byte[]]@(0x4d, 0x5a)
        )
        $hostileReaderState = @{ Calls = 0 }
        $hostileReader = {
            param([string]$Root, [string]$Path)
            $hostileReaderState.Calls++
            return '9.9.9'
        }.GetNewClosure()
        if (-not [string]::IsNullOrEmpty(
                (Get-DefenseClawClaudeWinGetMetadataVersion `
                    -UserHome $hostileUserHome `
                    -ExecutableVersionReader $hostileReader)
            ) -or
            [int]$hostileReaderState.Calls -ne 0) {
            throw 'WinGet Claude discovery accepted a similarly named package'
        }

        $multipleUserHome = [IO.Path]::Combine($fixtureRoot, 'm')
        $multiplePackageRoot = [IO.Path]::Combine(
            $multipleUserHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        $multipleVersions = @{}
        foreach ($candidate in @(
            [pscustomobject]@{ Suffix = '8wekyb3d8bbwe'; Version = '2.1.228' },
            [pscustomobject]@{ Suffix = 'SecondSource1'; Version = '2.1.229' }
        )) {
            $package = [IO.Path]::Combine(
                $multiplePackageRoot,
                "Anthropic.ClaudeCode_Microsoft.Winget.Source_$($candidate.Suffix)"
            )
            [void][IO.Directory]::CreateDirectory($package)
            $executable = [IO.Path]::Combine($package, 'claude.exe')
            [IO.File]::WriteAllBytes($executable, [byte[]]@(0x4d, 0x5a))
            $multipleVersions[[IO.Path]::GetFullPath($executable)] =
                [string]$candidate.Version
        }
        $multipleReader = {
            param([string]$Root, [string]$Path)
            return [string]$multipleVersions[[IO.Path]::GetFullPath($Path)]
        }.GetNewClosure()
        $highest = Get-DefenseClawClaudeWinGetMetadataVersion `
            -UserHome $multipleUserHome `
            -ExecutableVersionReader $multipleReader
        if ($highest -cne '2.1.229') {
            throw "multiple WinGet Claude packages selected '$highest'"
        }

        $escapeUserHome = [IO.Path]::Combine($fixtureRoot, 'e')
        $escapePackageRoot = [IO.Path]::Combine(
            $escapeUserHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        [void][IO.Directory]::CreateDirectory($escapePackageRoot)
        $escapeTarget = [IO.Path]::Combine($fixtureRoot, 'escape-target')
        [void][IO.Directory]::CreateDirectory($escapeTarget)
        [IO.File]::WriteAllBytes(
            [IO.Path]::Combine($escapeTarget, 'claude.exe'),
            [byte[]]@(0x4d, 0x5a)
        )
        $junctionPath = [IO.Path]::Combine(
            $escapePackageRoot,
            'Anthropic.ClaudeCode_Microsoft.Winget.Source_EscapeSource1'
        )
        [void](New-Item `
            -ItemType Junction `
            -Path $junctionPath `
            -Target $escapeTarget `
            -ErrorAction Stop)
        $escapeReaderState = @{ Calls = 0 }
        $escapeReader = {
            param([string]$Root, [string]$Path)
            $escapeReaderState.Calls++
            return '9.9.9'
        }.GetNewClosure()
        if (-not [string]::IsNullOrEmpty(
                (Get-DefenseClawClaudeWinGetMetadataVersion `
                    -UserHome $escapeUserHome `
                    -ExecutableVersionReader $escapeReader)
            ) -or
            [int]$escapeReaderState.Calls -ne 0) {
            throw 'WinGet Claude discovery followed a package reparse point'
        }
        [IO.Directory]::Delete($junctionPath, $false)
        $junctionPath = $null

        $precedenceUserHome = [IO.Path]::Combine($fixtureRoot, 'p')
        $npmMetadata = [IO.Path]::Combine(
            $precedenceUserHome,
            'AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\package.json'
        )
        [void][IO.Directory]::CreateDirectory(
            [IO.Path]::GetDirectoryName($npmMetadata)
        )
        [IO.File]::WriteAllText(
            $npmMetadata,
            '{"name":"@anthropic-ai/claude-code","version":"2.1.230"}',
            [Text.UTF8Encoding]::new($false)
        )
        $precedencePackage = [IO.Path]::Combine(
            $precedenceUserHome,
            'AppData\Local\Microsoft\WinGet\Packages',
            $officialLeaf
        )
        [void][IO.Directory]::CreateDirectory($precedencePackage)
        [IO.File]::WriteAllBytes(
            [IO.Path]::Combine($precedencePackage, 'claude.exe'),
            [byte[]]@(0x4d, 0x5a)
        )
        $precedence = Get-DefenseClawConnectorMetadataVersion `
            -Connector 'claudecode' `
            -UserHome $precedenceUserHome
        if ($precedence -cne '2.1.230') {
            throw "npm/WinGet precedence returned '$precedence'"
        }

        $rendered = Get-DefenseClawRenderedEnterpriseTargets `
            -Connectors @('claudecode') `
            -Profiles @([pscustomobject]@{
                SID = 'S-1-5-21-2000-2000-2000-2001'
                UserName = 'eligible-user'
                UserHome = $precedenceUserHome
            })
        if ([regex]::Matches(
                $rendered,
                '(?m)^  - user: "eligible-user"\r?$'
            ).Count -ne 1 -or
            [regex]::Matches(
                $rendered,
                '(?m)^    connector: "claudecode"\r?$'
            ).Count -ne 1 -or
            [regex]::Matches(
                $rendered,
                '(?m)^    agent_version: "2\.1\.230"\r?$'
            ).Count -ne 1 -or
            [regex]::Matches(
                $rendered,
                '(?m)^    enabled: true\r?$'
            ).Count -ne 1) {
            throw 'eligible Claude user did not receive exactly one enabled target'
        }
    }
    finally {
        if ($null -ne $junctionPath -and
            [IO.Directory]::Exists($junctionPath)) {
            [IO.Directory]::Delete($junctionPath, $false)
        }
        if ([IO.Directory]::Exists($fixtureRoot)) {
            [IO.Directory]::Delete($fixtureRoot, $true)
        }
    }
    return $true
}

function New-TestCodexSignedPEFixture {
    param(
        [Parameter(Mandatory)][string]$SectionText,
        [string]$GapText = '',
        [string]$CertificateText = '',
        [string]$UnsignedTail = ''
    )

    $ascii = [Text.Encoding]::ASCII
    $prefixBody = $ascii.GetBytes('signed codex bootstrap section')
    $sectionBody = $ascii.GetBytes($SectionText)
    $gapBody = $ascii.GetBytes($GapText)
    $certificateBody = $ascii.GetBytes($CertificateText)
    $tailBody = $ascii.GetBytes($UnsignedTail)
    $headersSize = 0x200
    $prefixSectionSize = 0x200
    $sectionSize = [Math]::Max(
        0x200,
        [int]([Math]::Ceiling($sectionBody.Length / 512.0) * 512)
    )
    $gapSize = [int]([Math]::Ceiling($gapBody.Length / 8.0) * 8)
    $certificateSize = [Math]::Max(
        8,
        [int]([Math]::Ceiling((8 + $certificateBody.Length) / 8.0) * 8)
    )
    $certificateOffset = (
        $headersSize + $prefixSectionSize + $sectionSize + $gapSize
    )
    $bytes = [byte[]]::new(
        $certificateOffset + $certificateSize + $tailBody.Length
    )

    $bytes[0] = 0x4d
    $bytes[1] = 0x5a
    [BitConverter]::GetBytes([uint32]0x80).CopyTo($bytes, 0x3c)
    $bytes[0x80] = 0x50
    $bytes[0x81] = 0x45
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, 0x84)
    [BitConverter]::GetBytes([uint16]2).CopyTo($bytes, 0x86)
    [BitConverter]::GetBytes([uint16]0xf0).CopyTo($bytes, 0x94)
    [BitConverter]::GetBytes([uint16]0x2022).CopyTo($bytes, 0x96)
    $optionalOffset = 0x98
    [BitConverter]::GetBytes([uint16]0x20b).CopyTo($bytes, $optionalOffset)
    [BitConverter]::GetBytes([uint32]$headersSize).CopyTo(
        $bytes,
        $optionalOffset + 60
    )
    [BitConverter]::GetBytes([uint32]16).CopyTo(
        $bytes,
        $optionalOffset + 108
    )
    [BitConverter]::GetBytes([uint32]$certificateOffset).CopyTo(
        $bytes,
        $optionalOffset + 144
    )
    [BitConverter]::GetBytes([uint32]$certificateSize).CopyTo(
        $bytes,
        $optionalOffset + 148
    )
    $sectionOffset = $optionalOffset + 0xf0
    $ascii.GetBytes('.text').CopyTo($bytes, $sectionOffset)
    [BitConverter]::GetBytes([uint32]$prefixBody.Length).CopyTo(
        $bytes,
        $sectionOffset + 8
    )
    [BitConverter]::GetBytes([uint32]0x1000).CopyTo(
        $bytes,
        $sectionOffset + 12
    )
    [BitConverter]::GetBytes([uint32]$prefixSectionSize).CopyTo(
        $bytes,
        $sectionOffset + 16
    )
    [BitConverter]::GetBytes([uint32]$headersSize).CopyTo(
        $bytes,
        $sectionOffset + 20
    )
    [BitConverter]::GetBytes([uint32]0x60000020).CopyTo(
        $bytes,
        $sectionOffset + 36
    )
    $metadataSectionOffset = $sectionOffset + 40
    $ascii.GetBytes('.rdata').CopyTo($bytes, $metadataSectionOffset)
    [BitConverter]::GetBytes([uint32]$sectionBody.Length).CopyTo(
        $bytes,
        $metadataSectionOffset + 8
    )
    [BitConverter]::GetBytes([uint32]0x2000).CopyTo(
        $bytes,
        $metadataSectionOffset + 12
    )
    [BitConverter]::GetBytes([uint32]$sectionSize).CopyTo(
        $bytes,
        $metadataSectionOffset + 16
    )
    [BitConverter]::GetBytes(
        [uint32]($headersSize + $prefixSectionSize)
    ).CopyTo(
        $bytes,
        $metadataSectionOffset + 20
    )
    [BitConverter]::GetBytes([uint32]0x40000040).CopyTo(
        $bytes,
        $metadataSectionOffset + 36
    )
    $prefixBody.CopyTo($bytes, $headersSize)
    $sectionBody.CopyTo(
        $bytes,
        $headersSize + $prefixSectionSize
    )
    if ($gapBody.Length -gt 0) {
        $gapBody.CopyTo(
            $bytes,
            $headersSize + $prefixSectionSize + $sectionSize
        )
    }
    [BitConverter]::GetBytes([uint32]$certificateSize).CopyTo(
        $bytes,
        $certificateOffset
    )
    [BitConverter]::GetBytes([uint16]0x200).CopyTo(
        $bytes,
        $certificateOffset + 4
    )
    [BitConverter]::GetBytes([uint16]2).CopyTo(
        $bytes,
        $certificateOffset + 6
    )
    if ($certificateBody.Length -gt 0) {
        $certificateBody.CopyTo($bytes, $certificateOffset + 8)
    }
    if ($tailBody.Length -gt 0) {
        $tailBody.CopyTo($bytes, $certificateOffset + $certificateSize)
    }
    Write-Output -NoEnumerate $bytes
}

function Invoke-CodexWinGetMetadataVersionProbe {
    $fixtureRoot = [IO.Path]::Combine(
        [IO.Path]::GetTempPath(),
        "cw-$([Guid]::NewGuid().ToString('N'))"
    )
    [void][IO.Directory]::CreateDirectory($fixtureRoot)
    $ownerSID = 'S-1-5-21-3000-3000-3000-3001'
    $junctionPath = $null
    try {
        [byte[]]$validBytes = New-TestCodexSignedPEFixture `
            -SectionText (
                "codex-cli`0standalone`0buildversion: 0.146.1" +
                "`nplatform: windows"
            )
        $validStream = [IO.MemoryStream]::new($validBytes, $false)
        try {
            $embedded = Get-DefenseClawCodexWinGetEmbeddedVersion `
                -Stream $validStream
        }
        finally {
            $validStream.Dispose()
        }
        if ($embedded -cne '0.146.1') {
            throw "WinGet Codex embedded version returned '$embedded'"
        }
        foreach ($invalidBody in @(
            'standalone buildversion: 0.146.1',
            'codex-cli without a build version',
            'codex-cli buildversion: malformed',
            'codex-cli buildversion: 0.146.1 buildversion: 0.147.0'
        )) {
            [byte[]]$bytes = New-TestCodexSignedPEFixture `
                -SectionText $invalidBody
            $stream = [IO.MemoryStream]::new($bytes, $false)
            try {
                $rejected = Get-DefenseClawCodexWinGetEmbeddedVersion `
                    -Stream $stream
            }
            finally {
                $stream.Dispose()
            }
            if (-not [string]::IsNullOrEmpty($rejected)) {
                throw "WinGet Codex scanner accepted '$invalidBody'"
            }
        }
        foreach ($unsignedFixture in @(
            (New-TestCodexSignedPEFixture `
                -SectionText 'codex-cli' `
                -GapText 'buildversion: 0.146.1'),
            (New-TestCodexSignedPEFixture `
                -SectionText 'codex-cli' `
                -CertificateText 'buildversion: 0.146.1'),
            (New-TestCodexSignedPEFixture `
                -SectionText 'codex-cli' `
                -UnsignedTail 'buildversion: 0.146.1')
        )) {
            $stream = [IO.MemoryStream]::new(
                [byte[]]$unsignedFixture,
                $false
            )
            try {
                $rejected = Get-DefenseClawCodexWinGetEmbeddedVersion `
                    -Stream $stream
            }
            finally {
                $stream.Dispose()
            }
            if (-not [string]::IsNullOrEmpty($rejected)) {
                throw 'WinGet Codex scanner trusted unsigned PE bytes'
            }
        }

        $validIdentity = Test-DefenseClawCodexWinGetIdentity `
            -SignatureStatus 'Valid' `
            -SignerSimpleName 'OpenAI OpCo, LLC' `
            -ProductName '' `
            -OriginalFilename '' `
            -FileVersion '' `
            -EmbeddedVersion '0.146.1'
        if ($validIdentity -cne '0.146.1') {
            throw "WinGet Codex identity returned '$validIdentity'"
        }
        $validPEIdentity = Test-DefenseClawCodexWinGetIdentity `
            -SignatureStatus 'Valid' `
            -SignerSimpleName 'OpenAI OpCo, LLC' `
            -ProductName 'Codex CLI' `
            -OriginalFilename 'codex-x86_64-pc-windows-msvc.exe' `
            -FileVersion '0.146.1.0' `
            -EmbeddedVersion '0.146.1'
        if ($validPEIdentity -cne '0.146.1') {
            throw 'WinGet Codex optional PE identity was not normalized'
        }
        foreach ($invalidIdentity in @(
            [pscustomobject]@{
                Status = 'NotSigned'; Signer = 'OpenAI OpCo, LLC'
                Product = ''; Original = ''; File = ''; Embedded = '0.146.1'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'Attacker LLC'
                Product = ''; Original = ''; File = ''; Embedded = '0.146.1'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'OpenAI OpCo, LLC'
                Product = 'Other'; Original = ''; File = ''; Embedded = '0.146.1'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'OpenAI OpCo, LLC'
                Product = ''; Original = 'codex.exe'; File = ''; Embedded = '0.146.1'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'OpenAI OpCo, LLC'
                Product = ''; Original = ''; File = '0.145.0'; Embedded = '0.146.1'
            },
            [pscustomobject]@{
                Status = 'Valid'; Signer = 'OpenAI OpCo, LLC'
                Product = ''; Original = ''; File = ''; Embedded = ''
            }
        )) {
            $rejected = Test-DefenseClawCodexWinGetIdentity `
                -SignatureStatus $invalidIdentity.Status `
                -SignerSimpleName $invalidIdentity.Signer `
                -ProductName $invalidIdentity.Product `
                -OriginalFilename $invalidIdentity.Original `
                -FileVersion $invalidIdentity.File `
                -EmbeddedVersion $invalidIdentity.Embedded
            if (-not [string]::IsNullOrEmpty($rejected)) {
                throw "WinGet Codex identity accepted '$rejected'"
            }
        }
        if (-not (Test-DefenseClawConnectorMetadataOwnerIdentity `
                -ExpectedSID $ownerSID -ActualOwner $ownerSID) -or
            (Test-DefenseClawConnectorMetadataOwnerIdentity `
                -ExpectedSID $ownerSID -ActualOwner 'S-1-5-18')) {
            throw 'WinGet Codex owner identity did not reject a foreign owner'
        }

        # Windows stamps elevated-admin token creations with BUILTIN\Administrators
        # owner (SID S-1-5-32-544), not the user's own SID. The owner identity
        # check accepts that mismatch iff the target IS a local admin. Built-in
        # Administrator (RID -500) is unconditionally admin — this is the primary
        # QA case: files created by dclawadmin land as Administrators-owned.
        $builtinAdminSID = 'S-1-5-21-3000-3000-3000-500'
        if (-not (Test-DefenseClawConnectorMetadataOwnerIdentity `
                -ExpectedSID $builtinAdminSID `
                -ActualOwner 'S-1-5-32-544')) {
            throw 'WinGet Codex owner identity rejected Administrators-owned file for built-in Administrator target'
        }
        # A non-admin user with an Administrators-owned file is still refused —
        # the widening only kicks in for admin targets. $ownerSID here is a
        # synthetic RID 3001 that is NOT in local Administrators, so the CIM
        # membership check returns false and we fall through to strict reject.
        if (Test-DefenseClawConnectorMetadataOwnerIdentity `
                -ExpectedSID $ownerSID `
                -ActualOwner 'S-1-5-32-544') {
            throw 'WinGet Codex owner identity wrongly widened acceptance for a non-admin target'
        }
        # RID -500 fast path is a pure string match — verify the helper is
        # independently correct without the CIM query in the loop.
        if (-not (Test-DefenseClawConnectorMetadataTargetIsLocalAdmin `
                -ExpectedSID $builtinAdminSID)) {
            throw 'Target-is-local-admin check missed the RID -500 fast path'
        }
        if (Test-DefenseClawConnectorMetadataTargetIsLocalAdmin `
                -ExpectedSID $ownerSID) {
            throw 'Target-is-local-admin check falsely admitted a non-admin synthetic SID'
        }

        $officialLeaf = 'OpenAI.Codex_Microsoft.Winget.Source_8wekyb3d8bbwe'
        $validUserHome = [IO.Path]::Combine($fixtureRoot, 'v')
        $validPackageRoot = [IO.Path]::Combine(
            $validUserHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        $validPackage = [IO.Path]::Combine($validPackageRoot, $officialLeaf)
        [void][IO.Directory]::CreateDirectory($validPackage)
        $validExecutable = [IO.Path]::Combine(
            $validPackage,
            'codex-x86_64-pc-windows-msvc.exe'
        )
        [IO.File]::WriteAllBytes($validExecutable, [byte[]]@(0x4d, 0x5a))
        $validPaths = [Collections.Generic.HashSet[string]]::new(
            [StringComparer]::OrdinalIgnoreCase
        )
        [void]$validPaths.Add([IO.Path]::GetFullPath($validPackage))
        [void]$validPaths.Add([IO.Path]::GetFullPath($validExecutable))
        $ownerValidator = {
            param([string]$Path, [string]$ExpectedOwnerSID)
            return (
                $ExpectedOwnerSID -ceq $ownerSID -and
                $validPaths.Contains([IO.Path]::GetFullPath($Path))
            )
        }.GetNewClosure()
        $validReaderState = @{ Calls = 0 }
        $validReader = {
            param([string]$Root, [string]$Path, [string]$ExpectedOwnerSID)
            $validReaderState.Calls++
            if ($ExpectedOwnerSID -cne $ownerSID -or
                -not [string]::Equals(
                    [IO.Path]::GetFullPath($Root),
                    [IO.Path]::GetFullPath($validPackageRoot),
                    [StringComparison]::OrdinalIgnoreCase
                ) -or
                -not [string]::Equals(
                    [IO.Path]::GetFullPath($Path),
                    [IO.Path]::GetFullPath($validExecutable),
                    [StringComparison]::OrdinalIgnoreCase
                )) {
                return ''
            }
            return '0.146.1'
        }.GetNewClosure()
        $observed = $false
        $discovered = Get-DefenseClawCodexWinGetMetadataVersion `
            -UserHome $validUserHome `
            -OwnerSID $ownerSID `
            -ExecutableVersionReader $validReader `
            -OwnerValidator $ownerValidator `
            -CandidateObserved ([ref]$observed)
        if ($discovered -cne '0.146.1' -or -not $observed -or
            [int]$validReaderState.Calls -ne 1) {
            throw 'official WinGet Codex package was not discovered exactly once'
        }

        $invalidCases = @(
            [pscustomobject]@{
                Name = 'missing executable'; Leaf = $officialLeaf
                CreateExecutable = $false; OwnerValid = $true
                ReaderVersion = '9.9.9'
            },
            [pscustomobject]@{
                Name = 'foreign owner'; Leaf = $officialLeaf
                CreateExecutable = $true; OwnerValid = $false
                ReaderVersion = '9.9.9'
            },
            [pscustomobject]@{
                Name = 'malformed metadata'; Leaf = $officialLeaf
                CreateExecutable = $true; OwnerValid = $true
                ReaderVersion = 'not-a-version'
            },
            [pscustomobject]@{
                Name = 'lookalike package ID'; Leaf = "${officialLeaf}_hostile"
                CreateExecutable = $true; OwnerValid = $true
                ReaderVersion = '9.9.9'
            }
        )
        for ($invalidCaseIndex = 0;
            $invalidCaseIndex -lt $invalidCases.Count;
            $invalidCaseIndex++) {
            $invalidCase = $invalidCases[$invalidCaseIndex]
            $caseHome = [IO.Path]::Combine(
                $fixtureRoot,
                "i$invalidCaseIndex"
            )
            $casePackage = [IO.Path]::Combine(
                $caseHome,
                'AppData\Local\Microsoft\WinGet\Packages',
                $invalidCase.Leaf
            )
            [void][IO.Directory]::CreateDirectory($casePackage)
            if ($invalidCase.CreateExecutable) {
                [IO.File]::WriteAllBytes(
                    [IO.Path]::Combine(
                        $casePackage,
                        'codex-x86_64-pc-windows-msvc.exe'
                    ),
                    [byte[]]@(0x4d, 0x5a)
                )
            }
            $caseReaderState = @{ Calls = 0 }
            $caseVersion = [string]$invalidCase.ReaderVersion
            $caseReader = {
                param([string]$Root, [string]$Path, [string]$ExpectedOwnerSID)
                $caseReaderState.Calls++
                return $caseVersion
            }.GetNewClosure()
            $caseOwnerValid = [bool]$invalidCase.OwnerValid
            $caseOwner = {
                param([string]$Path, [string]$ExpectedOwnerSID)
                return $caseOwnerValid
            }.GetNewClosure()
            $caseObserved = $false
            $caseResult = Get-DefenseClawCodexWinGetMetadataVersion `
                -UserHome $caseHome `
                -OwnerSID $ownerSID `
                -ExecutableVersionReader $caseReader `
                -OwnerValidator $caseOwner `
                -CandidateObserved ([ref]$caseObserved)
            if (-not [string]::IsNullOrEmpty($caseResult) -or
                -not $caseObserved) {
                throw "WinGet Codex accepted $($invalidCase.Name)"
            }
            if (($invalidCase.Name -ne 'malformed metadata') -and
                [int]$caseReaderState.Calls -ne 0) {
                throw "WinGet Codex reader reached $($invalidCase.Name)"
            }
        }

        $belowMinimumReader = {
            param([string]$Root, [string]$Path, [string]$ExpectedOwnerSID)
            return '0.100.0'
        }
        $belowObserved = $false
        $belowMinimum = Get-DefenseClawCodexWinGetMetadataVersion `
            -UserHome $validUserHome `
            -OwnerSID $ownerSID `
            -ExecutableVersionReader $belowMinimumReader `
            -OwnerValidator $ownerValidator `
            -CandidateObserved ([ref]$belowObserved)
        if ($belowMinimum -cne '0.100.0' -or -not $belowObserved -or
            $belowMinimum -ceq '0.131.0') {
            throw 'below-minimum native Codex was replaced by fallback metadata'
        }
        if ((Resolve-DefenseClawConnectorMetadataVersion `
                -DiscoveredVersion $belowMinimum `
                -MinimumVersion '0.131.0' `
                -NativeCandidateObserved $true `
                -DiscoveryFailed $false) -cne '0.100.0' -or
            -not [string]::IsNullOrEmpty(
                (Resolve-DefenseClawConnectorMetadataVersion `
                    -DiscoveredVersion '' `
                    -MinimumVersion '0.131.0' `
                    -NativeCandidateObserved $true `
                    -DiscoveryFailed $false)
            ) -or
            (Resolve-DefenseClawConnectorMetadataVersion `
                -DiscoveredVersion '' `
                -MinimumVersion '0.131.0' `
                -NativeCandidateObserved $false `
                -DiscoveryFailed $false) -cne '0.131.0') {
            throw 'WinGet Codex fallback decision did not remain fail closed'
        }

        $multipleHome = [IO.Path]::Combine($fixtureRoot, 'm')
        $multipleRoot = [IO.Path]::Combine(
            $multipleHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        $multipleVersions = @{}
        $multiplePaths = [Collections.Generic.HashSet[string]]::new(
            [StringComparer]::OrdinalIgnoreCase
        )
        foreach ($candidate in @(
            [pscustomobject]@{ Suffix = '8wekyb3d8bbwe'; Version = '0.145.0' },
            [pscustomobject]@{ Suffix = 'SecondSource1'; Version = '0.146.1' }
        )) {
            $package = [IO.Path]::Combine(
                $multipleRoot,
                "OpenAI.Codex_Microsoft.Winget.Source_$($candidate.Suffix)"
            )
            [void][IO.Directory]::CreateDirectory($package)
            $executable = [IO.Path]::Combine(
                $package,
                'codex-x86_64-pc-windows-msvc.exe'
            )
            [IO.File]::WriteAllBytes($executable, [byte[]]@(0x4d, 0x5a))
            [void]$multiplePaths.Add([IO.Path]::GetFullPath($package))
            [void]$multiplePaths.Add([IO.Path]::GetFullPath($executable))
            $multipleVersions[[IO.Path]::GetFullPath($executable)] =
                [string]$candidate.Version
        }
        $multipleOwner = {
            param([string]$Path, [string]$ExpectedOwnerSID)
            return $multiplePaths.Contains([IO.Path]::GetFullPath($Path))
        }.GetNewClosure()
        $multipleReader = {
            param([string]$Root, [string]$Path, [string]$ExpectedOwnerSID)
            return [string]$multipleVersions[[IO.Path]::GetFullPath($Path)]
        }.GetNewClosure()
        $multipleObserved = $false
        $highest = Get-DefenseClawCodexWinGetMetadataVersion `
            -UserHome $multipleHome `
            -OwnerSID $ownerSID `
            -ExecutableVersionReader $multipleReader `
            -OwnerValidator $multipleOwner `
            -CandidateObserved ([ref]$multipleObserved)
        if ($highest -cne '0.146.1' -or -not $multipleObserved) {
            throw "multiple WinGet Codex packages selected '$highest'"
        }

        $rootEscapeHome = [IO.Path]::Combine($fixtureRoot, 'r')
        $rootEscapeParent = [IO.Path]::Combine(
            $rootEscapeHome,
            'AppData\Local\Microsoft\WinGet'
        )
        [void][IO.Directory]::CreateDirectory($rootEscapeParent)
        $rootEscapeTarget = [IO.Path]::Combine(
            $fixtureRoot,
            'root-escape-target'
        )
        [void][IO.Directory]::CreateDirectory($rootEscapeTarget)
        $junctionPath = [IO.Path]::Combine($rootEscapeParent, 'Packages')
        [void](New-Item `
            -ItemType Junction `
            -Path $junctionPath `
            -Target $rootEscapeTarget `
            -ErrorAction Stop)
        $rootEscapeObserved = $false
        $rootEscapeResult = Get-DefenseClawCodexWinGetMetadataVersion `
            -UserHome $rootEscapeHome `
            -OwnerSID $ownerSID `
            -ExecutableVersionReader $validReader `
            -OwnerValidator { return $true } `
            -CandidateObserved ([ref]$rootEscapeObserved)
        if (-not [string]::IsNullOrEmpty($rootEscapeResult) -or
            -not $rootEscapeObserved) {
            throw 'WinGet Codex discovery treated a reparse package root as absent'
        }
        [IO.Directory]::Delete($junctionPath, $false)
        $junctionPath = $null

        $escapeHome = [IO.Path]::Combine($fixtureRoot, 'e')
        $escapeRoot = [IO.Path]::Combine(
            $escapeHome,
            'AppData\Local\Microsoft\WinGet\Packages'
        )
        [void][IO.Directory]::CreateDirectory($escapeRoot)
        $escapeTarget = [IO.Path]::Combine($fixtureRoot, 'escape-target')
        [void][IO.Directory]::CreateDirectory($escapeTarget)
        [IO.File]::WriteAllBytes(
            [IO.Path]::Combine(
                $escapeTarget,
                'codex-x86_64-pc-windows-msvc.exe'
            ),
            [byte[]]@(0x4d, 0x5a)
        )
        $junctionPath = [IO.Path]::Combine(
            $escapeRoot,
            'OpenAI.Codex_Microsoft.Winget.Source_EscapeSource1'
        )
        [void](New-Item `
            -ItemType Junction `
            -Path $junctionPath `
            -Target $escapeTarget `
            -ErrorAction Stop)
        $escapeObserved = $false
        $escapeResult = Get-DefenseClawCodexWinGetMetadataVersion `
            -UserHome $escapeHome `
            -OwnerSID $ownerSID `
            -ExecutableVersionReader $validReader `
            -OwnerValidator { return $true } `
            -CandidateObserved ([ref]$escapeObserved)
        if (-not [string]::IsNullOrEmpty($escapeResult) -or
            -not $escapeObserved) {
            throw 'WinGet Codex discovery followed a package reparse point'
        }
        [IO.Directory]::Delete($junctionPath, $false)
        $junctionPath = $null

        $precedenceHome = [IO.Path]::Combine($fixtureRoot, 'p')
        $npmMetadata = [IO.Path]::Combine(
            $precedenceHome,
            'AppData\Roaming\npm\node_modules\@openai\codex\package.json'
        )
        [void][IO.Directory]::CreateDirectory(
            [IO.Path]::GetDirectoryName($npmMetadata)
        )
        [IO.File]::WriteAllText(
            $npmMetadata,
            '{"name":"@openai/codex","version":"0.147.0"}',
            [Text.UTF8Encoding]::new($false)
        )
        $precedencePackage = [IO.Path]::Combine(
            $precedenceHome,
            'AppData\Local\Microsoft\WinGet\Packages',
            $officialLeaf
        )
        [void][IO.Directory]::CreateDirectory($precedencePackage)
        [IO.File]::WriteAllBytes(
            [IO.Path]::Combine(
                $precedencePackage,
                'codex-x86_64-pc-windows-msvc.exe'
            ),
            [byte[]]@(0x4d, 0x5a)
        )
        $precedence = Get-DefenseClawConnectorMetadataVersion `
            -Connector 'codex' `
            -UserHome $precedenceHome `
            -OwnerSID $ownerSID
        if ($precedence -cne '0.147.0') {
            throw "npm/WinGet Codex precedence returned '$precedence'"
        }
    }
    finally {
        if ($null -ne $junctionPath -and
            [IO.Directory]::Exists($junctionPath)) {
            [IO.Directory]::Delete($junctionPath, $false)
        }
        if ([IO.Directory]::Exists($fixtureRoot)) {
            [IO.Directory]::Delete($fixtureRoot, $true)
        }
    }
    return $true
}

function Invoke-RenderedEnterpriseConfigRulePackProbe {
    $rendered = Get-DefenseClawRenderedEnterpriseConfig `
        -Mode 'action' `
        -Connectors @('claudecode')
    $guardrailStart = $rendered.IndexOf(
        "guardrail:$([Environment]::NewLine)",
        [StringComparison]::Ordinal
    )
    $nextSection = $rendered.IndexOf(
        "ai_discovery:$([Environment]::NewLine)",
        [StringComparison]::Ordinal
    )
    if ($guardrailStart -lt 0 -or $nextSection -le $guardrailStart) {
        throw 'shorthand config did not emit a bounded guardrail section'
    }
    $guardrailBlock = $rendered.Substring(
        $guardrailStart,
        $nextSection - $guardrailStart
    )
    if ([regex]::Matches(
            $guardrailBlock,
            '(?m)^  rule_pack_dir: ""\r?$'
        ).Count -ne 1) {
        throw 'shorthand config did not explicitly select embedded rule-pack defaults'
    }
    return $true
}

$expectedWindows = [IO.Path]::GetFullPath(
    [IO.Path]::GetDirectoryName([Environment]::SystemDirectory)
).TrimEnd('\')
$registry = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)
$currentVersion = $null
$shellFolders = $null
try {
    $currentVersion = $registry.OpenSubKey(
        'SOFTWARE\Microsoft\Windows\CurrentVersion',
        $false
    )
    $shellFolders = $registry.OpenSubKey(
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
        $false
    )
    if ($null -eq $currentVersion -or $null -eq $shellFolders) {
        throw 'machine known-folder registration is unavailable to the smoke'
    }
    $expectedProgramFiles = [IO.Path]::GetFullPath(
        [string]$currentVersion.GetValue(
            'ProgramFilesDir',
            $null,
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
    ).TrimEnd('\')
    $expectedProgramData = [IO.Path]::GetFullPath(
        [string]$shellFolders.GetValue(
            'Common AppData',
            $null,
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
    ).TrimEnd('\')
} finally {
    # Guard each Dispose independently. If OpenSubKey succeeded for one key
    # but the other returned $null (or threw), the inner try/finally could
    # leak the opened one. Moving the opens into this outer try and
    # nil-checking each dispose keeps both handles paired to this scope.
    if ($null -ne $currentVersion) { $currentVersion.Dispose() }
    if ($null -ne $shellFolders) { $shellFolders.Dispose() }
    $registry.Dispose()
}
foreach ($name in @(
    'ProgramData',
    'ProgramFiles',
    'ProgramFiles(x86)',
    'SystemRoot',
    'windir',
    'HOME',
    'USERPROFILE',
    'HOMEDRIVE',
    'HOMEPATH',
    'APPDATA',
    'LOCALAPPDATA'
)) {
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
}

$productionDefinitions = Get-ProductionBootstrapDefinitions
. $productionDefinitions
if (-not [string]::Equals(
        $trustedWindows,
        $expectedWindows,
        [StringComparison]::OrdinalIgnoreCase
    ) -or
    -not [string]::Equals(
        $trustedProgramFiles,
        $expectedProgramFiles,
        [StringComparison]::OrdinalIgnoreCase
    ) -or
    -not [string]::Equals(
        $trustedProgramData,
        $expectedProgramData,
        [StringComparison]::OrdinalIgnoreCase
    ) -or
    -not [IO.Path]::IsPathRooted($InstallRoot) -or
    -not [IO.Path]::IsPathRooted($StateRoot)) {
    throw 'production bootstrap did not recover exact machine roots from an empty environment'
}
$certificationRunID = [Guid]::NewGuid().ToString('N').Substring(0, 10)
$certificationInstallRoot = [IO.Path]::Combine(
    $expectedProgramFiles,
    'Cisco',
    'Cisco Secure Client',
    'DefenseClaw-Cert',
    $certificationRunID
)
$certificationStateRoot = [IO.Path]::Combine(
    $expectedProgramData,
    'Cisco',
    'Cisco Secure Client',
    'DefenseClaw-Cert',
    $certificationRunID
)
Assert-DefenseClawBootstrapLifecycleScope `
    -LifecycleAction 'Status' `
    -RequestedInstallRoot $certificationInstallRoot `
    -RequestedStateRoot $certificationStateRoot `
    -RequestedGatewayServiceName "DefenseClawCertGateway_$certificationRunID" `
    -RequestedGuardianServiceName "DefenseClawCertGuardian_$certificationRunID" `
    -AllowUnsignedLifecycle $false
foreach ($name in @(
    'New-DefenseClawBootstrapEnvironment',
    'Remove-DefenseClawBootstrapEnvironment',
    'Restore-DefenseClawBootstrapEnvironment',
    'Assert-DefenseClawBootstrapOneShotRoot',
    'Assert-DefenseClawBootstrapCleanupEntry',
    'Test-DefenseClawBootstrapPathExists'
)) {
    if ($null -eq (Get-Command -Name $name -CommandType Function)) {
        throw "production bootstrap definition is unavailable: $name"
    }
}
$retiredCleanupRoot = [IO.Path]::Combine(
    $expectedWindows,
    'Temp',
    ('DefenseClaw-Bootstrap-Retired-' + [Guid]::NewGuid().ToString('N'))
)
$retiredCleanupEntry = [IO.Path]::Combine(
    $retiredCleanupRoot,
    'retired-toolchain-scratch.tmp'
)
$retiredCleanupResult = Assert-DefenseClawBootstrapCleanupEntry `
    -Path $retiredCleanupEntry `
    -Root $retiredCleanupRoot `
    -AllowedAccessSIDs @('S-1-5-18') `
    -AllowedOwnerSIDs @('S-1-5-18') `
    -Directory $false
if ($null -ne $retiredCleanupResult -or
    (Test-DefenseClawBootstrapPathExists -Path $retiredCleanupEntry)) {
    throw 'already-retired bootstrap scratch entry was not treated as absent'
}

if ($Worker) {
    if ([string]::IsNullOrWhiteSpace($ResultPath)) {
        throw 'bootstrap environment worker requires -ResultPath'
    }
    try {
        if (-not [string]::IsNullOrWhiteSpace($StartSignalPath)) {
            # Engine startup, script parsing and the production definition
            # load are finished. Report readiness and enter the race only on
            # the parent's shared start signal so every worker's protected
            # root, compile and cleanup overlap. The wait is bounded so an
            # abandoned worker exits on its own.
            [IO.File]::WriteAllText(
                [IO.Path]::GetFullPath($ResultPath) + '.ready',
                [string]$PID
            )
            $startWait = [Diagnostics.Stopwatch]::StartNew()
            while (-not [IO.File]::Exists($StartSignalPath)) {
                if ($startWait.Elapsed.TotalSeconds -ge 600) {
                    throw 'bootstrap race start signal did not arrive within 600 seconds'
                }
                [Threading.Thread]::Sleep(20)
            }
        }
        $workerResult = Invoke-ProtectedEnvironmentProbe `
            -Hold $HoldMilliseconds
        [IO.File]::WriteAllText(
            [IO.Path]::GetFullPath($ResultPath),
            ($workerResult | ConvertTo-Json -Compress)
        )
        exit 0
    }
    catch {
        [IO.File]::WriteAllText(
            [IO.Path]::GetFullPath($ResultPath),
            ([pscustomobject]@{
                ok = $false
                error = $_.Exception.Message
            } | ConvertTo-Json -Compress)
        )
        exit 1
    }
}

# The certification CODEX_HOME fixture goes under the disposable profile the
# harness passes as TEMP, not beside this script: the product accepts it only
# on a local fixed NTFS volume, and the checkout drive of a hosted runner (D:)
# is not one on every runner. A TEMP off such a volume fails here, naming the
# fixture, rather than as a product refusal.
$certificationCodexParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$certificationCodexDrive = [IO.DriveInfo]::new(
    [IO.Path]::GetPathRoot($certificationCodexParent)
)
$certificationCodexFormat = if ($certificationCodexDrive.IsReady) {
    $certificationCodexDrive.DriveFormat
} else {
    'not-ready'
}
if ($certificationCodexDrive.DriveType -ne [IO.DriveType]::Fixed -or
    -not [string]::Equals(
        $certificationCodexFormat,
        'NTFS',
        [StringComparison]::OrdinalIgnoreCase
    )) {
    throw (
        'smoke fixture: the certification CODEX_HOME needs TEMP on a local ' +
        "fixed NTFS volume; TEMP $certificationCodexParent is on " +
        "$($certificationCodexDrive.Name) " +
        "(type=$($certificationCodexDrive.DriveType) " +
        "format=$certificationCodexFormat)"
    )
}
$certificationCodexHome = [IO.Path]::Combine(
    $certificationCodexParent,
    ".codex-defenseclaw-cert-$certificationRunID"
)
$managedRootsExistedBeforeStatus = @{
    install = [IO.Directory]::Exists($certificationInstallRoot)
    state = [IO.Directory]::Exists($certificationStateRoot)
    codex = [IO.Directory]::Exists($certificationCodexHome)
}
if ($managedRootsExistedBeforeStatus.install -or
    $managedRootsExistedBeforeStatus.state -or
    $managedRootsExistedBeforeStatus.codex) {
    throw 'restricted-environment Status fixture collided with an existing root'
}
$enterpriseModule = $null
try {
    $enterpriseModule = Microsoft.PowerShell.Core\Import-Module `
        -Name ([IO.Path]::GetFullPath(
            (Join-Path $PSScriptRoot '..\DefenseClawEnterprise.psm1')
        )) `
        -Force `
        -PassThru `
        -ErrorAction Stop
    $status = Invoke-DefenseClawEnterpriseLifecycle `
        -Action Status `
        -InstallRoot $certificationInstallRoot `
        -StateRoot $certificationStateRoot `
        -GatewayServiceName "DefenseClawCertGateway_$certificationRunID" `
        -GuardianServiceName "DefenseClawCertGuardian_$certificationRunID" `
        -CertificationCodexHome $certificationCodexHome `
        -AllowUnsigned
}
finally {
    if ($null -ne $enterpriseModule) {
        Microsoft.PowerShell.Core\Remove-Module `
            -ModuleInfo $enterpriseModule `
            -Force `
            -ErrorAction Stop
    }
}
if (-not [bool]$status.ok -or [bool]$status.installed -or
    -not [string]::Equals(
        [string]$status.install_root,
        $certificationInstallRoot,
        [StringComparison]::OrdinalIgnoreCase
    ) -or
    -not [string]::Equals(
        [string]$status.state_root,
        $certificationStateRoot,
        [StringComparison]::OrdinalIgnoreCase
    ) -or
    [IO.Directory]::Exists($certificationInstallRoot) -or
    [IO.Directory]::Exists($certificationStateRoot) -or
    [IO.Directory]::Exists($certificationCodexHome)) {
    throw 'module Status did not remain a read-only absent deployment under the restricted environment'
}


# A compiler scratch folder that answers Access denied until its finalizer
# retires it (the Windows PowerShell 5.1 Add-Type CodeDom folder retires only
# from a finalizer) must not fail the exact cleanup: the cleanup runs the
# pending finalizers and treats the folder as absent once it is gone. A folder
# that still answers Access denied after the finalizers ran is refused. A
# token whose backup privilege is enabled lists any folder whatever its DACL
# (an elevated OpenSSH session); there the unreadable folder cannot be made
# and the case is skipped (a CI runner token has the privilege disabled).
Microsoft.PowerShell.Utility\Add-Type -TypeDefinition @"
using System;
using System.IO;
namespace DefenseClawSmoke
{
    public sealed class RetiringScratch
    {
        private readonly string path;
        public RetiringScratch(string path) { this.path = path; }
        public string Path { get { return path; } }
        ~RetiringScratch()
        {
            try { Directory.Delete(path, false); } catch { }
        }
    }
}
"@
function New-UnreadableScratch {
    param([Parameter(Mandatory)][string]$Root)
    $path = [IO.Path]::Combine($Root, 'abcdefgh')
    [void][IO.Directory]::CreateDirectory($path)
    $security = Get-DefenseClawBootstrapDirectorySecurity `
        -Directory ([IO.DirectoryInfo]::new($path)) `
        -Sections ([Security.AccessControl.AccessControlSections]::Access)
    $security.AddAccessRule(
        [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'),
            [Security.AccessControl.FileSystemRights]::ListDirectory,
            [Security.AccessControl.AccessControlType]::Deny
        )
    )
    $security.AddAccessRule(
        [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.WindowsIdentity]::GetCurrent().User,
            [Security.AccessControl.FileSystemRights]::ListDirectory,
            [Security.AccessControl.AccessControlType]::Deny
        )
    )
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.FileSystemAclExtensions]::SetAccessControl(
            [IO.DirectoryInfo]::new($path),
            $security
        )
    }
    else {
        [IO.DirectoryInfo]::new($path).SetAccessControl($security)
    }
    return $path
}
function Test-ScratchListable {
    param([Parameter(Mandatory)][string]$Path)
    $enumerator = $null
    try {
        $enumerator = [IO.Directory]::EnumerateFileSystemEntries($Path).GetEnumerator()
        [void]$enumerator.MoveNext()
        return $true
    }
    catch {
        return $false
    }
    finally {
        if ($null -ne $enumerator) {
            $enumerator.Dispose()
        }
    }
}
function Invoke-RetiringScratchCleanup {
    param([bool]$KeepScratch)
    $scratchContext = New-DefenseClawBootstrapEnvironment
    $holder = $null
    $failure = $null
    $listable = $false
    try {
        $scratch = New-UnreadableScratch -Root ([string]$scratchContext.Path)
        $listable = Test-ScratchListable -Path $scratch
        $holder = [DefenseClawSmoke.RetiringScratch]::new($scratch)
        if (-not $KeepScratch) {
            $holder = $null
        }
        try {
            Remove-DefenseClawBootstrapEnvironment -Context $scratchContext
        }
        catch {
            $failure = $_.Exception.Message
        }
        if ($KeepScratch) {
            [GC]::KeepAlive($holder)
            $holder = $null
            $retire = [Diagnostics.Stopwatch]::StartNew()
            while ([IO.Directory]::Exists($scratch) -and
                $retire.ElapsedMilliseconds -lt 10000) {
                [GC]::Collect()
                [Threading.Thread]::Sleep(50)
            }
            if ($null -ne $failure) {
                Remove-DefenseClawBootstrapEnvironment -Context $scratchContext
            }
        }
    }
    finally {
        Restore-DefenseClawBootstrapEnvironment -Context $scratchContext
    }
    return [pscustomobject]@{
        Failure = $failure
        Root = [string]$scratchContext.Path
        Listable = $listable
    }
}
$retired = Invoke-RetiringScratchCleanup -KeepScratch $false
if ($retired.Listable) {
    # Skipped on this token (backup privilege enabled); see above.
    $retiringScratchCaseSkipped = $true
}
elseif ($null -ne $retired.Failure -or
    (Test-DefenseClawBootstrapPathExists -Path $retired.Root)) {
    throw "compiler scratch retiring through its finalizer failed the exact cleanup: $($retired.Failure)"
}
$kept = if ($retired.Listable) { $null } else { Invoke-RetiringScratchCleanup -KeepScratch $true }
if ($null -ne $kept -and -not $kept.Listable) {
    if ($null -eq $kept.Failure -or
        $kept.Failure -notmatch 'denied' -or
        (Test-DefenseClawBootstrapPathExists -Path $kept.Root)) {
        throw "an unreadable bootstrap entry that did not retire was not refused (or not removed after it retired): $($kept.Failure)"
    }
}
$single = Invoke-ProtectedEnvironmentProbe
$collisionRejected = Invoke-CollisionNoSeizeProbe
$suppliedBootstrapParent = Invoke-SuppliedBootstrapParentProbe
# Assert the supplied-BootstrapParent contract. When the probe DIDN'T
# skip (harness is elevated), every named path must have passed. A
# future refactor that lets one of these fall to false without throwing
# from within the probe body would otherwise slip through into a
# successful report.
if (-not [bool]$suppliedBootstrapParent.skipped -and
    -not (
        [bool]$suppliedBootstrapParent.supplied_parent_honored -and
        [bool]$suppliedBootstrapParent.untrusted_ancestor_rejected -and
        [bool]$suppliedBootstrapParent.reparse_point_rejected
    )) {
    throw (
        'Invoke-SuppliedBootstrapParentProbe returned without a skip but ' +
        'did not confirm all three supplied-parent contract fields'
    )
}
$renderedTargetsVersionContract = Invoke-RenderedEnterpriseTargetsVersionProbe
$renderedTargetsActiveSessionContract =
    Invoke-RenderedEnterpriseTargetsActiveSessionProbe
$claudeWinGetMetadataContract = Invoke-ClaudeWinGetMetadataVersionProbe
$codexWinGetMetadataContract = Invoke-CodexWinGetMetadataVersionProbe
$renderedConfigEmbeddedRulePack = Invoke-RenderedEnterpriseConfigRulePackProbe
$raceRoot = [IO.Path]::Combine(
    [IO.Path]::GetTempPath(),
    "DefenseClaw-BootstrapEnvironmentRace-$([Guid]::NewGuid().ToString('N'))"
)
[void][IO.Directory]::CreateDirectory($raceRoot)
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
$resultPaths = [Collections.Generic.List[string]]::new()
$raceStartSignalPath = [IO.Path]::Combine($raceRoot, 'start')
# Worker startup (engine start, script parse and the production definition
# load) is bounded separately from the race. The race deadline starts at the
# shared start signal and is one deadline for all six workers, not a fresh
# wait per worker.
$raceStartupSeconds = 120
$raceSeconds = 120
function Get-BootstrapRaceWorkerDiagnostic {
    param([int]$Index)
    $workerProcess = $processes[$Index]
    $state = if ($workerProcess.HasExited) {
        "exited $($workerProcess.ExitCode)"
    }
    else {
        'running'
    }
    $ready = [IO.File]::Exists($resultPaths[$Index] + '.ready')
    $result = if ([IO.File]::Exists($resultPaths[$Index])) {
        [IO.File]::ReadAllText($resultPaths[$Index])
    }
    else {
        'no result'
    }
    return (
        "worker $Index (pid $($workerProcess.Id)) $state, ready=$ready, " +
        "result: $result"
    )
}
try {
    $engine = if ($PSVersionTable.PSEdition -eq 'Core') {
        [IO.Path]::Combine($PSHOME, 'pwsh.exe')
    }
    else {
        [IO.Path]::Combine($PSHOME, 'powershell.exe')
    }
    for ($index = 0; $index -lt 6; $index++) {
        $workerResultPath = [IO.Path]::Combine(
            $raceRoot,
            "worker-$index.json"
        )
        $resultPaths.Add($workerResultPath)
        $arguments = @(
            '-NoLogo',
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            ('"{0}"' -f $PSCommandPath.Replace('"', '\"')),
            '-Worker',
            '-ResultPath',
            ('"{0}"' -f $workerResultPath.Replace('"', '\"')),
            '-StartSignalPath',
            ('"{0}"' -f $raceStartSignalPath.Replace('"', '\"')),
            '-HoldMilliseconds',
            '750'
        ) -join ' '
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $engine
        $start.Arguments = $arguments
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.EnvironmentVariables.Clear()
        foreach ($entry in $launchEnvironment.GetEnumerator()) {
            $start.EnvironmentVariables[[string]$entry.Key] = [string]$entry.Value
        }
        $process = [Diagnostics.Process]::Start($start)
        if ($null -eq $process) {
            throw "could not start bootstrap race worker $index"
        }
        $processes.Add($process)
    }
    $raceClock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $notReady = @(
            for ($index = 0; $index -lt $processes.Count; $index++) {
                if ([IO.File]::Exists($resultPaths[$index] + '.ready')) {
                    continue
                }
                if ($processes[$index].HasExited) {
                    throw (
                        'bootstrap race worker failed before the race: ' +
                        (Get-BootstrapRaceWorkerDiagnostic -Index $index)
                    )
                }
                $index
            }
        )
        if ($notReady.Count -eq 0) {
            break
        }
        if ($raceClock.Elapsed.TotalSeconds -ge $raceStartupSeconds) {
            throw (
                "bootstrap race workers were not ready within $raceStartupSeconds seconds: " +
                (@(
                    foreach ($index in $notReady) {
                        Get-BootstrapRaceWorkerDiagnostic -Index $index
                    }
                ) -join '; ')
            )
        }
        [Threading.Thread]::Sleep(50)
    }
    [IO.File]::WriteAllText($raceStartSignalPath, '')
    $raceClock.Restart()
    for ($index = 0; $index -lt $processes.Count; $index++) {
        $remaining = [Math]::Max(
            0,
            [int](($raceSeconds * 1000) - $raceClock.ElapsedMilliseconds)
        )
        if (-not $processes[$index].WaitForExit($remaining)) {
            throw (
                "bootstrap race did not finish within $raceSeconds seconds of the start signal: " +
                (@(
                    for ($pending = 0; $pending -lt $processes.Count; $pending++) {
                        if (-not $processes[$pending].HasExited) {
                            Get-BootstrapRaceWorkerDiagnostic -Index $pending
                        }
                    }
                ) -join '; ')
            )
        }
        if ($processes[$index].ExitCode -ne 0) {
            throw (
                'bootstrap race worker failed: ' +
                (Get-BootstrapRaceWorkerDiagnostic -Index $index)
            )
        }
    }
    $raceResults = @(
        foreach ($path in $resultPaths) {
            if (-not [IO.File]::Exists($path)) {
                throw "bootstrap race worker did not publish its result: $path"
            }
            [IO.File]::ReadAllText($path) | ConvertFrom-Json
        }
    )
    $uniqueRoots = @(
        $raceResults |
            ForEach-Object { [string]$_.root } |
            Sort-Object -Unique
    )
    if ($uniqueRoots.Count -ne $raceResults.Count) {
        throw 'concurrent bootstrap workers reused a capability root'
    }
    foreach ($root in $uniqueRoots) {
        if (Test-DefenseClawBootstrapPathExists -Path $root) {
            throw "concurrent bootstrap worker left its root behind: $root"
        }
    }
}
finally {
    # Never leave a worker running after a failure: it would keep writing
    # under the race root while it is deleted and hold the caller's pipes.
    foreach ($process in $processes) {
        if (-not $process.HasExited) {
            try {
                $process.Kill()
            }
            catch {
                # The worker may exit between HasExited and Kill.
            }
            [void]$process.WaitForExit(10000)
        }
        $process.Dispose()
    }
    if ([IO.Directory]::Exists($raceRoot)) {
        [IO.Directory]::Delete($raceRoot, $true)
    }
}

$legacyRelativeEnvironmentResidue = @(
    foreach ($name in $script:DefenseClawBootstrapEnvironmentNames) {
        [IO.Directory]::EnumerateDirectories(
            (Get-Location).Path,
            "hostile-*-$name",
            [IO.SearchOption]::TopDirectoryOnly
        )
    }
)
if ($legacyRelativeEnvironmentResidue.Count -ne 0) {
    throw (
        'bootstrap environment smoke left legacy relative environment residue: ' +
        ($legacyRelativeEnvironmentResidue -join ', ')
    )
}

[pscustomobject]@{
    schema_version = 1
    ok = $true
    engine = $PSVersionTable.PSVersion.ToString()
    elevated = [bool]$single.elevated
    exact_acl = [bool]$single.exact_acl
    empty_environment_known_folders_recovered = $true
    restricted_environment_certification_status_scope = $true
    restricted_environment_module_status = $true
    all_environment_paths_pinned =
        [bool]$single.all_environment_paths_pinned
    module_analysis_cache_disabled =
        [bool]$single.module_analysis_cache_disabled
    native_active_session_discovery_verified =
        [bool]$single.native_active_session_discovery_verified
    nested_cleanup_verified = [bool]$single.nested_cleanup_verified
    environment_restore_verified =
        [bool]$single.environment_restore_verified
    hostile_fixture_cleanup_verified =
        [bool]$single.hostile_fixture_cleanup_verified
    existing_collision_rejected_without_acl_seizure =
        [bool]$collisionRejected
    supplied_bootstrap_parent_skipped =
        [bool]$suppliedBootstrapParent.skipped
    supplied_bootstrap_parent_honored =
        [bool]$suppliedBootstrapParent.supplied_parent_honored
    supplied_bootstrap_parent_untrusted_ancestor_rejected =
        [bool]$suppliedBootstrapParent.untrusted_ancestor_rejected
    supplied_bootstrap_parent_reparse_point_rejected =
        [bool]$suppliedBootstrapParent.reparse_point_rejected
    rendered_targets_version_contract =
        [bool]$renderedTargetsVersionContract
    rendered_targets_active_session_contract =
        [bool]$renderedTargetsActiveSessionContract
    claude_winget_metadata_contract =
        [bool]$claudeWinGetMetadataContract
    codex_winget_metadata_contract =
        [bool]$codexWinGetMetadataContract
    rendered_config_embedded_rule_pack =
        [bool]$renderedConfigEmbeddedRulePack
    concurrent_workers = 6
    concurrent_roots_unique = $true
    concurrent_cleanup_verified = $true
} | ConvertTo-Json -Compress
