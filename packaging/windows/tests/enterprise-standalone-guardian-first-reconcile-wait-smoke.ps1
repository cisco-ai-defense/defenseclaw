# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

#Requires -Version 5.1

# GAP-0401: Setup waits for the first reconcile of the guardian it started.
# Past the usual wait it keeps waiting, up to the hard limit, while that
# guardian process is alive and its startup record shows the reconcile still
# moving; a stopped, replaced, stalled or finished guardian and a guardian
# without the record keep the usual limit. Secure Client extends the same way
# outside strict mode; strict Secure Client keeps the usual limit. The error names
# the cause and the guardian log, and the error of a startup reconcile that
# failed (GAP-1506). Runs in a disposable scratch directory with the service
# and status calls replaced.

[CmdletBinding()]
param(
    [string]$ScratchRoot = [IO.Path]::GetTempPath()
)

Microsoft.PowerShell.Core\Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = [IO.Path]::GetFullPath(
    (Microsoft.PowerShell.Management\Join-Path `
        $PSScriptRoot `
        '..\DefenseClawEnterprise.psm1')
)
$module = Microsoft.PowerShell.Core\Import-Module `
    -Name $modulePath `
    -Force `
    -PassThru `
    -ErrorAction Stop

$root = [IO.Path]::Combine(
    [IO.Path]::GetFullPath($ScratchRoot),
    ('dc-guardian-first-reconcile-' + [Guid]::NewGuid().ToString('N'))
)
[void][IO.Directory]::CreateDirectory($root)
try {
    $failures = & $module {
        param([string]$Root)
        $failures = [Collections.Generic.List[string]]::new()
        $originalProfile = Get-DefenseClawEnterpriseProfile
        $saved = @(
            $script:GuardianFirstReconcileTimeoutSeconds,
            $script:GuardianFirstReconcileStallSeconds,
            $script:GuardianFirstReconcileCheckSeconds
        )
        $runtime = [IO.Path]::Combine($Root, 'runtime')
        [void][IO.Directory]::CreateDirectory($runtime)
        $layout = @{
            RuntimeDirectory = $runtime
            StateRoot = $Root
            GuardianLogPath = [IO.Path]::Combine($Root, 'logs', 'guardian', 'hook-guardian.log')
        }
        $script:SmokeRecordPath = [IO.Path]::Combine($runtime, 'hook_guardian_startup.json')
        $script:SmokeStart = [DateTime]::UtcNow

        function script:Write-SmokeStartupRecord {
            param([string]$State, [DateTime]$UpdatedAt, [int64]$ProcessId)
            $body = [ordered]@{
                version = 1
                pid = $ProcessId
                state = $State
                started_at = $script:SmokeStart.ToString('o')
                updated_at = $UpdatedAt.ToUniversalTime().ToString('o')
                targets_done = 3
                targets_total = 10
            }
            if (-not [string]::IsNullOrEmpty($script:SmokeRecordError)) {
                $body.last_error = $script:SmokeRecordError
            }
            [IO.File]::WriteAllText(
                $script:SmokeRecordPath,
                (Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $body -Compress)
            )
        }
        function script:Stop-DefenseClawService { param([string]$Name) }
        function script:Start-DefenseClawService {
            param([string]$Name, [string]$FailureLogPath)
            $script:SmokeStart = [DateTime]::UtcNow
            if (-not [string]::IsNullOrEmpty($script:SmokeRecordState)) {
                Write-SmokeStartupRecord -State $script:SmokeRecordState -UpdatedAt $script:SmokeStart -ProcessId $script:SmokeRecordPid
            }
        }
        $script:SmokeProbeTimeouts = [Collections.Generic.List[object]]::new()
        function script:Get-DefenseClawGuardianStatusReport {
            param($Layout, $GatewayServiceName, $TimeoutSeconds)
            $script:SmokeProbeTimeouts.Add($TimeoutSeconds)
            return $null
        }
        function script:Get-DefenseClawGuardianStateIdentity { param($Layout) return $null }
        function script:Get-DefenseClawServiceProcessId {
            param([string]$Name)
            if ($null -ne $script:SmokeGoneAfter -and
                ([DateTime]::UtcNow - $script:SmokeStart).TotalSeconds -ge $script:SmokeGoneAfter) {
                return [uint32]0
            }
            return [uint32]4242
        }
        function script:Test-DefenseClawGuardianCoverageReport {
            param(
                $Report, $PriorReconcileID, $PriorGeneration, $PriorStateIdentity,
                $CurrentStateIdentity, $ExpectedManifestSHA256, $StartedAfter
            )
            $elapsed = ([DateTime]::UtcNow - $script:SmokeStart).TotalSeconds
            if ($script:SmokeHeartbeat) {
                # The guardian moves on to its next target. Antivirus may
                # hold the file for a moment; the next poll writes it again.
                try {
                    Write-SmokeStartupRecord -State $script:SmokeRecordState -UpdatedAt ([DateTime]::UtcNow) -ProcessId $script:SmokeRecordPid
                }
                catch {
                }
            }
            if ($null -ne $script:SmokeCoveredAfter -and $elapsed -ge $script:SmokeCoveredAfter) {
                return [pscustomobject]@{ ok = $true; generation = 'smoke-generation'; reason = '' }
            }
            return [pscustomobject]@{
                ok = $false
                generation = ''
                reason = 'hook guardian has not completed a reconcile'
            }
        }
        $run = {
            param(
                [string]$Name,
                [string]$RecordState = 'reconciling',
                [int64]$RecordPid = 4242,
                [bool]$Heartbeat = $true,
                $CoveredAfter = $null,
                $GoneAfter = $null,
                [string]$RecordError = ''
            )
            [IO.File]::Delete($script:SmokeRecordPath)
            $script:SmokeRecordError = $RecordError
            $script:SmokeRecordState = $RecordState
            $script:SmokeRecordPid = $RecordPid
            $script:SmokeHeartbeat = $Heartbeat -and -not [string]::IsNullOrEmpty($RecordState)
            $script:SmokeCoveredAfter = $CoveredAfter
            $script:SmokeGoneAfter = $GoneAfter
            $started = [DateTime]::UtcNow
            $result = [ordered]@{ name = $Name; generation = $null; message = ''; seconds = 0.0 }
            try {
                $result.generation = Wait-DefenseClawFreshGuardianReconcile `
                    -Layout $layout `
                    -GatewayServiceName 'DefenseClawGateway' `
                    -GuardianServiceName 'DefenseClawHookGuardian' `
                    -TimeoutSeconds 1
            }
            catch {
                $result.message = [string]$_.Exception.Message
            }
            $result.seconds = ([DateTime]::UtcNow - $started).TotalSeconds
            return [pscustomobject]$result
        }
        $expect = {
            param($Result, [double]$AtLeast, [double]$AtMost, [string[]]$Contains, [string[]]$Lacks = @())
            if ($Result.seconds -lt $AtLeast -or $Result.seconds -gt $AtMost) {
                $failures.Add("$($Result.name): waited $([Math]::Round($Result.seconds, 1)) s, want $AtLeast-$AtMost s ($($Result.message))")
            }
            foreach ($text in $Contains) {
                if (-not ([string]$Result.message).Contains($text)) {
                    $failures.Add("$($Result.name): error lacks '$text': '$($Result.message)'")
                }
            }
            foreach ($text in $Lacks) {
                if (([string]$Result.message).Contains($text)) {
                    $failures.Add("$($Result.name): error has '$text': '$($Result.message)'")
                }
            }
        }
        try {
            Set-DefenseClawEnterpriseProfile -EnterpriseProfile 'Standalone'
            $script:GuardianFirstReconcileTimeoutSeconds = 12
            $script:GuardianFirstReconcileStallSeconds = 4
            $script:GuardianFirstReconcileCheckSeconds = 1
            $log = [string]$layout.GuardianLogPath

            # A long first reconcile that still moves is waited for.
            $result = & $run -Name 'long first reconcile' -CoveredAfter 3
            if ($result.generation -cne 'smoke-generation') {
                $failures.Add("long first reconcile: no coverage after $([Math]::Round($result.seconds, 1)) s: $($result.message)")
            }
            & $expect $result 2.5 7.0 @()

            # One still running at the hard limit names the cause and the log.
            $script:SmokeProbeTimeouts.Clear()
            $result = & $run -Name 'hard limit'
            & $expect $result 11.5 15.5 @("first reconcile is still running after", '3 of 10 targets done', $log, 'last_status=hook guardian has not completed a reconcile')
            # Each status command is bounded by the time left to the hard
            # limit plus a 30 s floor, not the command's 300 s default
            # (rel-1-0-2:GAP-0535).
            $unbounded = @($script:SmokeProbeTimeouts | Where-Object { $null -eq $_ -or [int]$_ -lt 30 -or [int]$_ -gt 43 })
            if ($script:SmokeProbeTimeouts.Count -eq 0 -or $unbounded.Count -gt 0) {
                $failures.Add("hard limit: status command timeouts '$(@($script:SmokeProbeTimeouts) -join ',')', want each 30-43 s")
            }

            # A guardian that stops fails at the usual time, well before the limit
            # (the bounds leave room for a busy host).
            $result = & $run -Name 'stopped guardian' -GoneAfter 0.5
            & $expect $result 0.9 5.0 @('process 4242 is no longer running during its first reconcile', $log)

            # A reconcile that stops moving fails at the stall limit.
            $result = & $run -Name 'stalled reconcile' -Heartbeat $false
            & $expect $result 0.9 9.0 @("first reconcile is still running after", 'last progress', $log)

            # A finished reconcile gets one more read of its records.
            $result = & $run -Name 'finished, then covered' -RecordState 'finished' -CoveredAfter 1.6
            if ($result.generation -cne 'smoke-generation') {
                $failures.Add("finished, then covered: $($result.message)")
            }
            # GAP-0601: a reconcile that finished but whose coverage was not
            # accepted says so, not that the wait ran out.
            $result = & $run -Name 'finished, not covered' -RecordState 'finished'
            & $expect $result 0.9 6.0 @('finished its first reconcile', 'its coverage was not accepted', $log) @('still running', 'did not publish fresh required coverage within', 'guardian_error=')

            # GAP-1506: the startup reconcile failed, so the status stays the
            # earlier guardian's; the error names that reconcile's error from
            # the startup record (bounded, secrets redacted), not only the
            # stale generation.
            $cause = 'enterprise hooks reconcile: revoke stale protected enrollments: ensure configured Claude machine policy: existing Claude machine policy has an unrecognized registered command'
            $result = & $run -Name 'finished, reconcile failed' -RecordState 'finished' -RecordError "$cause token=smoke-secret-1506"
            # PowerShell 5.1 on a busy hosted runner can resume the final poll
            # after the six-second test-only bound. Production wait constants
            # remain unchanged; allow one scheduling interval here.
            & $expect $result 0.9 7.0 @('finished its first reconcile', 'its coverage was not accepted', "guardian_error=$cause token=<redacted>", $log) @('smoke-secret-1506')
            # A guardian that exits on the error still names it.
            $result = & $run -Name 'gone after a failed reconcile' -RecordState 'finished' -RecordError $cause -GoneAfter 0.5
            & $expect $result 0.9 5.0 @('is no longer running during its first reconcile', "guardian_error=$cause")

            # Without a record of this guardian the usual limit stands.
            $result = & $run -Name 'no record' -RecordState ''
            & $expect $result 0.9 5.0 @('did not publish fresh required coverage within', $log)
            $result = & $run -Name 'record of another process' -RecordPid 999
            & $expect $result 0.9 5.0 @('did not publish fresh required coverage within') @('still running')

            # The record reader refuses a record older than this start, of
            # another version or oversized.
            $script:SmokeStart = [DateTime]::UtcNow
            Write-SmokeStartupRecord -State 'reconciling' -UpdatedAt ([DateTime]::UtcNow) -ProcessId 4242
            # A reader without last_error is reported, not a strict-mode stop.
            $readError = {
                param($Read)
                if ($null -eq $Read) { return '<no record>' }
                $property = $Read.PSObject.Properties['last_error']
                if ($null -eq $property) { return '<no last_error>' }
                return [string]$property.Value
            }
            $read = Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1)
            if ($null -eq $read -or $read.state -cne 'reconciling' -or $read.targets_done -ne 3 -or $read.targets_total -ne 10 -or (& $readError $read) -cne '') {
                $failures.Add("record reader: a valid record read as '$read'")
            }
            # last_error is optional and must be a string.
            [IO.File]::WriteAllText($script:SmokeRecordPath, ([IO.File]::ReadAllText($script:SmokeRecordPath) -replace '"targets_total":10', '"targets_total":10,"last_error":"reconcile failed"'))
            $read = Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1)
            if ($null -eq $read -or (& $readError $read) -cne 'reconcile failed') {
                $failures.Add("record reader: last_error read as '$(& $readError $read)'")
            }
            [IO.File]::WriteAllText($script:SmokeRecordPath, ([IO.File]::ReadAllText($script:SmokeRecordPath) -replace '"last_error":"reconcile failed"', '"last_error":{"x":1}'))
            $read = Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1)
            if ($null -eq $read -or (& $readError $read) -cne '') {
                $failures.Add("record reader: a non-string last_error read as '$(& $readError $read)'")
            }
            # GAP-1506 (RV-1506): the guardian writes last_error without HTML
            # escaping, so a 1024-byte error of '&', '<' and '>' keeps the
            # record under the 4096-byte limit and is read whole.
            $wide = ('&' * 512) + ('<>' * 256)
            [IO.File]::WriteAllText($script:SmokeRecordPath, ([IO.File]::ReadAllText($script:SmokeRecordPath) -replace '"last_error":\{"x":1\}', ('"last_error":"' + $wide + '"')))
            $size = (Microsoft.PowerShell.Management\Get-Item -LiteralPath $script:SmokeRecordPath).Length
            $read = Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1)
            $readText = & $readError $read
            if ($size -gt 4096 -or $readText -cne $wide) {
                $failures.Add("record reader: an unescaped 1024-byte last_error ($size bytes) read as $($readText.Length) chars '$($readText.Substring(0, [Math]::Min(40, $readText.Length)))'")
            }
            if ($null -ne (Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(5))) {
                $failures.Add('record reader: a record from before this start was accepted')
            }
            [IO.File]::WriteAllText($script:SmokeRecordPath, ([IO.File]::ReadAllText($script:SmokeRecordPath) -replace '"version":1', '"version":2'))
            if ($null -ne (Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1))) {
                $failures.Add('record reader: a version 2 record was accepted')
            }
            [IO.File]::WriteAllText($script:SmokeRecordPath, (' ' * 5000))
            if ($null -ne (Get-DefenseClawGuardianStartupProgress -Layout $layout -ProcessId 4242 -StartedAfter $script:SmokeStart.AddSeconds(-1))) {
                $failures.Add('record reader: an oversized record was accepted')
            }

            # Secure Client extends the wait the same way: a slow Secure Client
            # laptop rolled a healthy install back at the usual limit.
            $strictName = 'DEFENSECLAW_MANAGED_TRUST_STRICT_ANCESTORS'
            $originalStrict = [Environment]::GetEnvironmentVariable($strictName, 'Process')
            try {
                Set-DefenseClawEnterpriseProfile -EnterpriseProfile 'SecureClient'
                [Environment]::SetEnvironmentVariable($strictName, $null, 'Process')
                $result = & $run -Name 'Secure Client'
                & $expect $result 11.5 15.5 @("first reconcile is still running after", '3 of 10 targets done', $log)

                # Strict Secure Client keeps its usual wait and its error.
                [Environment]::SetEnvironmentVariable($strictName, '1', 'Process')
                $result = & $run -Name 'strict Secure Client'
                & $expect $result 0.9 5.0 @('did not publish fresh required coverage within 1 seconds; last_status=') @($log)
            }
            finally {
                [Environment]::SetEnvironmentVariable($strictName, $originalStrict, 'Process')
            }
        }
        finally {
            Set-DefenseClawEnterpriseProfile -EnterpriseProfile $originalProfile
            $script:GuardianFirstReconcileTimeoutSeconds = $saved[0]
            $script:GuardianFirstReconcileStallSeconds = $saved[1]
            $script:GuardianFirstReconcileCheckSeconds = $saved[2]
        }
        return @($failures)
    } $root
    if (@($failures).Count -gt 0) {
        throw ("guardian first-reconcile wait smoke failed:`n" + (@($failures) -join "`n"))
    }
    Microsoft.PowerShell.Utility\Write-Output 'enterprise-standalone-guardian-first-reconcile-wait-smoke: OK'
}
finally {
    if ([IO.Directory]::Exists($root)) {
        [IO.Directory]::Delete($root, $true)
    }
}
