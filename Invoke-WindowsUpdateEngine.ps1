#Requires -Version 5.1
<#
.SYNOPSIS
    Installs applicable Windows updates using the native Windows Update Agent.
.DESCRIPTION
    Shared engine: All (normal software/drivers/firmware, no feature or unclassified upgrades), Software, SoftwareAndDrivers, DriversOnly or explicitly selected FeatureOnly.
    Uses configured update service; backs up/removes allowlisted disabling values temporarily before servicing and restores them in finalization.
    Includes optional and preview updates if offered and allowed by this mode.
    Installs regular software, drivers/firmware, and feature updates in separate
    batches where applicable. Exclusive updates are installed individually.
    Preflight reports WUA, CBS and other pending reboot indicators, service
    status, update policies and installer readiness before searching.
    Scans when possible even if installation is blocked. Preserves other policies
    or service configuration. Stops at a WUA reboot boundary; rerun after reboot.
    Reports restart requirements and advisories without initiating or scheduling a restart.
    The combined controller owns the final optional evening reboot decision.
    Always attempts to write a structured JSON report to LogDirectory at completion.
.PARAMETER Mode
    Windows update selection: All, Software, SoftwareAndDrivers, DriversOnly or FeatureOnly.
.PARAMETER OverrideDeferrals
    Explicit operator authorization (normally passed by controller after two confirmations).
    Skip known supplemental pause/deferral timing restrictions for WUA-offered updates only.
    Native update source, target release, driver exclusion and unreadable policy safeguards remain unless the explicit temporary timing switch clears writable local driver exclusions.
.PARAMETER TemporarilyOverrideTiming
    Force-mode opt-in: temporarily remove local quality/global timing and driver exclusion values.
.PARAMETER ScanOnly
    Reports selected and excluded updates without downloading or installing.
.PARAMETER FeatureTitle
    Optional wildcard title filter for feature updates (e.g. '*25H2*').
    If multiple feature upgrades are offered, use this to select exactly one.
.PARAMETER AllowInteractive
    Explicit standalone opt-in to interactive installation and source prompts.
    CanRequestUserInput is advisory; otherwise eligible updates are attempted quietly by default.
    ForceQuiet=True and AllowSourcePrompts=False are used for unattended installation.
.PARAMETER LogDirectory
    Text and JSON report directory. Defaults to C:\UpdateLogs.
.PARAMETER ExitWithCode
    Explicitly exits with a process status for unattended execution.
    By default returns a result object and leaves the calling console open.
.PARAMETER NoRebootPrompt
    Retained for compatibility; standalone engine never initiates a restart.
.PARAMETER NoAutoReboot
    Retained for compatibility; standalone engine never initiates a restart.
.PARAMETER PauseOnCompletion
    Waits up to 30 seconds for explicit Y or N after results; blank input is ignored.
    Do not use with unattended execution.
.NOTES
    Run locally in elevated 64-bit Windows PowerShell 5.1 or as SYSTEM.
    Status codes: 0 = successful/no applicable updates; 1 = error or skipped
    selected update; 3010 = reboot required (no errors). Errors take priority.
    By default no exit statement runs; use -ExitWithCode for a process exit code.
    To keep a newly launched PowerShell process open, use powershell.exe -NoExit.
    This script cannot install updates that the configured service does not offer.
    Separate OEM utilities, Store apps and third-party patching are not included.
    Classification depends on update metadata; embedded payloads are not inspected.
#>
[CmdletBinding()]
param(
    [ValidateSet('All','Software','SoftwareAndDrivers','DriversOnly','FeatureOnly')][string]$Mode='All',
    [switch]$OverrideDeferrals,
    [switch]$TemporarilyOverrideTiming,
    [switch]$ScanOnly,
    [string]$FeatureTitle = '*',
    [switch]$AllowInteractive,
    [string]$LogDirectory = 'C:\UpdateLogs',
    [switch]$ExitWithCode,
    [switch]$PauseOnCompletion,
    [switch]$NoRebootPrompt,
    [switch]$NoAutoReboot
)

$ErrorActionPreference = 'Stop'
$UpgradesGuid = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'
$script:Failed = 0
$script:Skipped = 0
$script:Installed = 0
$script:RebootRequired = $false
$script:LogFile = $null
$script:RunError = $false
$script:LogFailed = $false
$script:Stage = 'Initialization'
$script:InstallBlockedReason = $null
$script:PendingRebootIndicators = @()
$script:PreflightInstallReady = $null
$script:WuaRebootPending = $null
$script:RebootAdvisory = $false
$script:ScanBlockedReason = $null
$script:RebootOpportunity = $null
$script:RestartRequested = $false
$systemInfo = $null
$selected = @()
$scanCompleted = $false
$started = Get-Date
$script:JsonFile = Join-Path $LogDirectory ('patching-{0:yyyyMMdd-HHmmss-fff}-{1}.json' -f $started,$PID)
$script:JsonFailed = $false
$script:RestartDecision = 'NotAssessed'
$script:InitialPendingRebootIndicators = @()
$script:PatchEvents = New-Object 'System.Collections.Generic.List[object]'
$script:UpdateInventory = New-Object 'System.Collections.Generic.List[object]'

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    $script:PatchEvents.Add([pscustomobject]@{ TimeLocal=(Get-Date).ToString('o'); Level=$Level; Message=$Message })
    # Retain the original message verbatim in both log formats. Format only
    # its presentation on the console; indent multiline diagnostic payloads.
    if ($Message -match '^========== (.+) ==========$') {
        Write-Host ''
        Write-Host ('-' * 72) -ForegroundColor Cyan
        Write-Host ('  {0}  [{1:HH:mm:ss}]' -f $Matches[1],(Get-Date)) -ForegroundColor Cyan
        Write-Host ('-' * 72) -ForegroundColor Cyan
    } else {
        $parts=@($Message -split '\r?\n')
        $displayLevel=switch ($Level) {'ERROR' {'ERROR'} 'WARN' {'WARN '} default {'INFO '}}
        $color=switch ($Level) {'ERROR' {'Red'} 'WARN' {'Yellow'} default {'Gray'}}
        Write-Host ('  {0:HH:mm:ss} [{1}] {2}' -f (Get-Date),$displayLevel,$parts[0]) -ForegroundColor $color
        for ($p=1;$p -lt $parts.Count;$p++) {Write-Host ('                    {0}' -f $parts[$p]) -ForegroundColor $color}
    }
    if ($script:LogFile -and -not $script:LogFailed) {
        try {
            Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
        } catch {
            $script:LogFailed = $true
            Write-Host ("[ERROR] Cannot write log '{0}': {1}" -f $script:LogFile, $_.Exception.Message) -ForegroundColor Red
        }
    }
}

function Write-ConsoleSection {
    param([string]$Heading)
    Write-Log ('========== {0} ==========' -f $Heading)
}

function Write-ConsoleField {
    param([string]$Label, $Value, [string]$Color='Gray')
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { $Value='Not available / not applicable' }
    Write-Host ('  {0,-29} : {1}' -f $Label,$Value) -ForegroundColor $Color
}

function Format-ConsoleDuration {
    param($Minutes)
    if ($null -eq $Minutes -or [double]$Minutes -lt 0) { return 'Unknown / not applicable' }
    $m=[double]$Minutes
    return ('{0:N1} min ({1}h {2:00}m)' -f $m,[Math]::Floor($m/60),[int][Math]::Floor($m%60))
}

function Format-ConsoleBoolean {
    param($Value)
    if ($null -eq $Value) { return 'Unknown / not checked' }
    if ([bool]$Value) { return 'Yes' }
    return 'No'
}

function Get-ConsoleModeName {
    switch ($Mode) {
        'All' {'All normal updates (software, drivers, firmware; excludes feature and unclassified upgrades)'}
        'Software' {'Software updates only (no drivers, firmware or feature updates)'}
        'SoftwareAndDrivers' {'Software, drivers and firmware (no feature or other upgrades)'}
        'DriversOnly' {'Drivers and firmware only'}
        'FeatureOnly' {'Windows feature updates only'}
        default {$Mode}
    }
}

function Get-ConsoleRestartDecision {
    param([string]$Decision)
    switch ($Decision) {
        'NotAssessed' {'Reboot assessment not yet performed'}
        'NoRestartIndicated' {'No restart needed'}
        'SuppressedScanOnly' {'Audit only - restart disabled'}
        'SuppressedSessionCheckFailed' {'No restart - session checks failed or conflicted'}
        'SuppressedAutomaticRestart' {'No restart - disabled by operator option'}
        'AutomaticImmediateRestart' {'Immediate restart planned - no users logged on'}
        'SuppressedInteractivePrompt' {'No restart - interactive confirmation disabled'}
        'SuppressedPromptUnavailable' {'No restart - confirmation input unavailable'}
        'WaitingForConfirmation' {'Waiting for technician approval'}
        'OperatorDeclined' {'Restart declined by technician'}
        'CancelledInstallerBusy' {'Restart cancelled - Windows Update installer is busy'}
        'CancelledSessionOrTimeChanged' {'Restart cancelled - session activity or time changed'}
        'CancelledSessionIdentityChanged' {'Restart cancelled - logged-on session identity changed'}
        'CancelledUserLoggedOn' {'Restart cancelled - a user logged on'}
        'CancelledJsonWriteFailed' {'Restart cancelled - JSON report could not be saved'}
        'RestartAuthorizedPendingRequest' {'Restart authorized - request not yet issued'}
        'RestartRequestAccepted' {'Restart request accepted by Windows; completion not verified'}
        'RebootAssessmentError' {'Restart assessment or request encountered an error'}
        'Suppressed_BeforeAfterHours' {'No restart - before 6 PM local time'}
        'Suppressed_UnknownInactivity' {'No restart - inactivity duration cannot be verified'}
        'Suppressed_RecentActivityOrThresholdNotMet' {'No restart - at least one session does not meet the 30-minute threshold'}
        default {$Decision}
    }
}

function Get-UpdateDiagnosticMetadata {
    param($Update,[string]$Kind)
    # Optional metadata must never prevent a patch from being selected or attempted.
    $canPrompt=$null
    $rebootBehavior=$null
    $hardwareId=$null
    try {
        $value=$Update.InstallationBehavior.CanRequestUserInput
        if($null -ne $value){$canPrompt=[bool]$value}
    } catch { Write-Log ('Unable to read update interaction metadata: {0}' -f $_.Exception.Message) 'WARN' }
    try {
        $value=$Update.InstallationBehavior.RebootBehavior
        if($null -ne $value){$rebootBehavior=[int]$value}
    } catch { Write-Log ('Unable to read update reboot metadata: {0}' -f $_.Exception.Message) 'WARN' }
    if($Kind -eq 'DriverFirmware'){
        try { $hardwareId=[string]$Update.DriverHardwareID }
        catch { Write-Log ('Unable to read driver hardware ID: {0}' -f $_.Exception.Message) 'WARN' }
    }
    [pscustomobject]@{CanRequestUserInput=$canPrompt;RebootBehavior=$rebootBehavior;DriverHardwareID=$hardwareId}
}

function Set-UpdateConsoleOutcome {
    param($Update,[string]$Outcome,$ResultCode=$null,$HResult=$null,$Reboot=$null)
    # Presentation/inventory enrichment only; never alter patch selection or
    # allow an optional metadata lookup to interrupt the installation.
    try {
        $id=[string]$Update.Identity.UpdateID
        $revision=[int]$Update.Identity.RevisionNumber
        $rows=@($script:UpdateInventory | Where-Object {$_.UpdateId -eq $id -and $_.RevisionNumber -eq $revision})
        if ($rows.Count -eq 1) {
            $row=$rows[0]
            $row.Outcome=$Outcome
            $row.ResultCode=if ($null -ne $ResultCode) {[int]$ResultCode} else {$null}
            $row.HResult=if ($null -ne $HResult) {Format-HResult $HResult} else {$null}
            $row.RebootRequired=if ($null -ne $Reboot) {[bool]$Reboot} else {$null}
            if($row.Kind -eq 'DriverFirmware'){
                Write-Log ('DRIVER RESULT: {0}; UpdateID={1}; Revision={2}; HardwareID={3}; Outcome={4}; ResultCode={5}; HRESULT={6}; RebootRequired={7}' -f $row.Title,$id,$revision,$row.DriverHardwareID,$Outcome,$ResultCode,$(if($null -ne $HResult){Format-HResult $HResult}),$Reboot)
            }
        }
    } catch {
        Write-Log ('Unable to enrich update outcome metadata: {0}' -f $_.Exception.Message) 'WARN'
    }
}

function Show-PatchSummary {
    param([string]$Heading='FINAL PATCHING SUMMARY')
    # Host-only layout; keep the structured success-stream result for automation.
    # Do not use Format-Table, which can truncate long titles or paths in RMM.
    Write-Host ''
    Write-Host ('=' * 72) -ForegroundColor Cyan
    Write-Host ('  {0}  |  {1}' -f $Heading,$env:COMPUTERNAME) -ForegroundColor Cyan
    Write-Host ('=' * 72) -ForegroundColor Cyan
    $status=Get-PatchStatusCode
    $statusText=switch ($status) {1 {'ERROR / INCOMPLETE - review diagnostics'} 3010 {'RESTART REQUIRED'} default {'COMPLETED WITHOUT REPORTED PATCH ERRORS'}}
    $statusColor=switch ($status) {1 {'Red'} 3010 {'Yellow'} default {'Green'}}
    Write-ConsoleField 'Result' $statusText $statusColor
    Write-ConsoleField 'Status code' $status $statusColor
    Write-ConsoleField 'Update mode' (Get-ConsoleModeName)
    Write-ConsoleField 'Scan only' (Format-ConsoleBoolean ([bool]$ScanOnly))
    Write-ConsoleField 'Started (PC local)' ($started.ToString('yyyy-MM-dd HH:mm:ss zzz'))
    Write-ConsoleField 'Elapsed' (((Get-Date)-$started).ToString('hh\:mm\:ss'))
    Write-ConsoleField 'Last processing stage' $script:Stage
    Write-Host ''
    Write-Host '  UPDATE RESULTS' -ForegroundColor Cyan
    Write-ConsoleField 'Scan completed' (Format-ConsoleBoolean $scanCompleted) $(if ($scanCompleted) {'Green'} else {'Yellow'})
    $offered=if ($scanCompleted) {$script:UpdateInventory.Count} else {'Unknown (scan incomplete)'}
    $excluded=if ($scanCompleted) {@($script:UpdateInventory | Where-Object {-not $_.Selected}).Count} else {'Unknown (scan incomplete)'}
    $unconfirmed=[Math]::Max(0,$selected.Count-$script:Installed-$script:Failed-$script:Skipped)
    Write-ConsoleField 'Updates offered' $offered
    Write-ConsoleField 'Selected for this mode' $selected.Count
    Write-ConsoleField 'Excluded by this mode or policy' $excluded
    $policyDeferred=@($script:UpdateInventory|Where-Object {$_.PolicyReason})
    Write-ConsoleField 'Policy deferred' $policyDeferred.Count $(if($policyDeferred.Count){'Yellow'}else{'Gray'})
    Write-ConsoleField 'Installed successfully' $script:Installed Green
    Write-ConsoleField 'Failed / incomplete' $script:Failed $(if ($script:Failed -gt 0) {'Red'} else {'Green'})
    Write-ConsoleField 'Skipped / not started' $script:Skipped $(if ($script:Skipped -gt 0) {'Yellow'} else {'Gray'})
    Write-ConsoleField 'Not attempted / unconfirmed' $unconfirmed $(if ($unconfirmed -gt 0) {'Yellow'} else {'Gray'})
    if ($ScanOnly) {Write-Host '  Audit only: selected updates were not scheduled for installation.' -ForegroundColor Cyan}
    foreach ($u in $script:UpdateInventory) {
        $outcome=$u.Outcome
        if ($u.Selected -and $outcome -in @('Selected','Ready','Downloaded')) {
            if ($ScanOnly) {$outcome='Audit only / selected'} else {$outcome+=' / installation not confirmed'}
        }
        $color=switch -Regex ($outcome) {'^Installed$' {'Green';break} '^Failed' {'Red';break} '^Skipped' {'Yellow';break} '^Excluded' {'Gray';break} default {'Yellow'}}
        Write-Host ('    [{0}] [{1}] {2}' -f $outcome,$u.Kind,$u.Title) -ForegroundColor $color
        if($u.PolicyReason){
            $label=if($u.OverrideAvailable){'override available'}else{'not overridable'}
            Write-Host ('      {0} | {1}' -f $u.PolicyReason,$label) -ForegroundColor Yellow
            continue
        }
        Write-Host ('      Update ID: {0} | Revision: {1}' -f $u.UpdateId,$u.RevisionNumber)
        if($u.Kind -eq 'DriverFirmware') {Write-Host ('      Hardware ID: {0} | May request input: {1} | Reboot behavior: {2}' -f $u.DriverHardwareID,(Format-ConsoleBoolean $u.CanRequestUserInput),$u.RebootBehavior)}
        if ($null -ne $u.ResultCode) {Write-Host ('      WUA result: {0} ({1}) | HRESULT: {2}' -f (Get-ResultName $u.ResultCode),$u.ResultCode,$u.HResult)}
        elseif ($null -ne $u.HResult) {Write-Host ('      HRESULT: {0}' -f $u.HResult) -ForegroundColor Red}
        if ($null -ne $u.RebootRequired) {Write-Host ('      Update requires restart: {0}' -f (Format-ConsoleBoolean $u.RebootRequired))}
    }
    Write-Host ''
    if(@($policyDeferred|Where-Object OverrideAvailable).Count){Write-Host '  Timing deferrals can be overridden with both controller confirmations; native policy still applies.' -ForegroundColor Yellow}
    Write-Host '  WINDOWS UPDATE READINESS' -ForegroundColor Cyan
    Write-ConsoleField 'Preflight install ready' (Format-ConsoleBoolean $script:PreflightInstallReady)
    Write-ConsoleField 'Scan blocker' $(if ($script:ScanBlockedReason) {$script:ScanBlockedReason} else {'None reported'})
    Write-ConsoleField 'Installation blocker' $(if ($script:InstallBlockedReason) {$script:InstallBlockedReason} else {'None reported'})
    Write-ConsoleField 'WUA pending reboot' (Format-ConsoleBoolean $script:WuaRebootPending)
    Write-ConsoleField 'Restart required' (Format-ConsoleBoolean $script:RebootRequired) $(if ($script:RebootRequired) {'Yellow'} else {'Green'})
    Write-ConsoleField 'Registry reboot advisory' (Format-ConsoleBoolean $script:RebootAdvisory)
    Write-ConsoleField 'Initial reboot indicators' $(if ($script:InitialPendingRebootIndicators.Count) {$script:InitialPendingRebootIndicators -join '; '} else {'None reported'})
    Write-ConsoleField 'Latest reboot indicators' $(if ($script:PendingRebootIndicators.Count) {$script:PendingRebootIndicators -join '; '} else {'None reported'})
    Write-Host ''
    Write-Host '  USER SESSIONS AND RESTART DECISION' -ForegroundColor Cyan
    $o=$script:RebootOpportunity
    if ($null -eq $o) {Write-ConsoleField 'Session assessment' 'Not yet available' Yellow}
    else {
        Write-ConsoleField 'Assessment time (PC local)' ($o.LocalTime.ToString('yyyy-MM-dd HH:mm:ss zzz'))
        Write-ConsoleField 'After-hours (18:00-24:00)' (Format-ConsoleBoolean ($o.LocalTime.TimeOfDay -ge [TimeSpan]::FromHours(18)))
        Write-ConsoleField 'Session check successful' (Format-ConsoleBoolean $o.SessionCheckSucceeded)
        Write-ConsoleField 'Detected user sessions' (@($o.Sessions).Count)
        Write-ConsoleField 'No users confirmed' (Format-ConsoleBoolean $o.NoUsersConfirmed)
        Write-ConsoleField 'Console username' $(if ($o.ConsoleUser) {$o.ConsoleUser} elseif ($o.ConsoleCheckSucceeded) {'None reported'} else {'Unknown'})
        Write-ConsoleField 'quser status' $o.Quser.Status
        Write-ConsoleField 'Lock audit (success)' (Format-ConsoleBoolean $o.AuditPolicy.SuccessEnabled)
        Write-ConsoleField 'Lock audit (failure)' (Format-ConsoleBoolean $o.AuditPolicy.FailureEnabled)
        foreach ($s in $o.Sessions) {
            Write-Host ''
            Write-Host ('    Session {0} | {1}\{2} | {3}' -f $s.Id,$s.Domain,$s.User,$s.Station) -ForegroundColor Cyan
            Write-ConsoleField 'Connection state' ('{0} (WTS {1})' -f $s.StateName,$s.State)
            Write-ConsoleField 'Locked' ('{0} (WTS flag {1})' -f $s.Locked,$s.LockFlag)
            Write-ConsoleField 'Idle (effective)' (Format-ConsoleDuration $s.IdleMinutes)
            Write-ConsoleField 'Idle source' $s.IdleSource
            Write-ConsoleField 'Idle (native WTS)' (Format-ConsoleDuration $s.WtsIdleMinutes)
            Write-ConsoleField 'Idle (quser)' (Format-ConsoleDuration $s.QuserIdleMinutes)
            Write-ConsoleField 'Locked (confirmed)' (Format-ConsoleDuration $s.LockedMinutes)
            Write-ConsoleField 'Locked (inferred)' (Format-ConsoleDuration $s.InferredLockedMinutes)
            Write-ConsoleField 'Last verified lock' $s.LastLockTime
            Write-ConsoleField 'LogonUI started' $s.LockEvidence.LogonUIStartTime
            Write-ConsoleField 'Lock evidence source' $s.LockEvidence.Source
            Write-ConsoleField 'Lock evidence' ($s.LockEvidence.Evidence -join '; ')
            Write-ConsoleField 'Security event / record / logon' ('{0} / {1} / {2}' -f $s.LockEvidence.SecurityEventId,$s.LockEvidence.SecurityRecordId,$s.LockEvidence.SecurityLogonId)
            Write-ConsoleField 'Disconnected' (Format-ConsoleDuration $s.DisconnectedMinutes)
            Write-ConsoleField 'Disconnect evidence' $s.DisconnectEvidence.Source
            Write-ConsoleField 'Disconnect event / time' ('{0} / {1}' -f $s.DisconnectEvidence.EventId,$s.DisconnectEvidence.EventTime)
            Write-ConsoleField 'Inactivity assessment' $s.ActivityAssessment
            Write-ConsoleField 'Eligibility basis' $s.EligibilityBasis
            Write-ConsoleField 'Confidence' $s.Confidence $(if ($s.Confidence -eq 'High') {'Green'} else {'Yellow'})
            Write-ConsoleField '30-minute threshold met' (Format-ConsoleBoolean $s.InactivityThresholdMet)
        }
        Write-ConsoleField 'After-hours prompt eligible' (Format-ConsoleBoolean $o.Eligible)
        Write-ConsoleField 'Assessment reason' $o.Reason
        Write-ConsoleField 'Inferred evidence used' (Format-ConsoleBoolean $o.UsesInferredEvidence)
    }
    Write-ConsoleField 'Restart decision' (Get-ConsoleRestartDecision $script:RestartDecision) $(if ($script:RestartRequested) {'Yellow'} else {'Gray'})
    Write-ConsoleField 'Decision code' $script:RestartDecision
    Write-ConsoleField 'Restart request accepted' (Format-ConsoleBoolean $script:RestartRequested)
    Write-Host ''
    Write-Host '  DIAGNOSTICS AND REPORTS' -ForegroundColor Cyan
    $errors=@($script:PatchEvents | Where-Object {$_.Level -eq 'ERROR'})
    $warnings=@($script:PatchEvents | Where-Object {$_.Level -eq 'WARN'})
    Write-ConsoleField 'Error log entries' $errors.Count $(if ($errors.Count) {'Red'} else {'Green'})
    Write-ConsoleField 'Warning log entries' $warnings.Count $(if ($warnings.Count) {'Yellow'} else {'Gray'})
    Write-Host '  Full diagnostic details are retained above and in the reports.' -ForegroundColor Gray
    Write-ConsoleField 'Text log' $script:LogFile
    Write-ConsoleField 'JSON report' $script:JsonFile
    Write-ConsoleField 'Text logging failed' (Format-ConsoleBoolean $script:LogFailed)
    Write-ConsoleField 'JSON logging failed' (Format-ConsoleBoolean $script:JsonFailed)
    Write-Host ''
    Write-Host '  NEXT ACTION' -ForegroundColor Cyan
    if ($script:RestartRequested) {Write-Host '  Reconnect after restart and rerun to verify remaining updates.' -ForegroundColor Yellow}
    elseif ($script:RestartDecision -eq 'WaitingForConfirmation') {Write-Host '  Review user activity and authorization, then approve or decline below.' -ForegroundColor Yellow}
    elseif ($script:RestartDecision -eq 'RestartAuthorizedPendingRequest') {Write-Host '  Restart authorized; final safety checks and restart request follow.' -ForegroundColor Yellow}
    elseif ($script:RebootRequired -or $script:RebootAdvisory) {Write-Host '  A restart is indicated. Coordinate or complete it, then rerun to verify patch status.' -ForegroundColor Yellow}
    elseif ($status -eq 1) {Write-Host '  Review error details and HRESULTs before retrying.' -ForegroundColor Red}
    elseif ($ScanOnly) {Write-Host '  Review selected updates; rerun without -ScanOnly to install.' -ForegroundColor Cyan}
    elseif ($unconfirmed -gt 0) {Write-Host '  Review remaining updates and rerun as appropriate.' -ForegroundColor Yellow}
    else {Write-Host '  No further action indicated by this run.' -ForegroundColor Green}
    Write-Host ('=' * 72) -ForegroundColor Cyan
}

function Get-UpdateKind {
    param($Update)
    $title = [string]$Update.Title
    $upgrade = $false
    $windowsProduct = $false
    $categories = $Update.Categories
    for ($i = 0; $i -lt $categories.Count; $i++) {
        $category = $categories.Item($i)
        if ([string]$category.CategoryID -eq $UpgradesGuid -or $category.Name -eq 'Upgrades') {
            $upgrade = $true
        }
        if ($category.Type -eq 'Product' -and $category.Name -match '^Windows\s+(?:10|11|Server)\b') {
            $windowsProduct = $true
        }
    }
    # WUA UpdateType: 1 = software, 2 = driver. UEFI firmware is normally a driver.
    if ([int]$Update.Type -eq 2 -or $title -match '\b(?:firmware|BIOS|UEFI|microcode)\b') {
        return 'DriverFirmware'
    }
    # Recognize conventional full upgrades as well as enablement packages.
    $osTitle = $title -match '^\s*(?:(?:Feature update (?:to|for)|Upgrade to)\s+)?Windows\s+(?:10|11|Server)\b'
    $featureTitle = $title -match '^\s*(?:Feature update (?:to|for)|Upgrade to)\s+Windows\b' -or
                    $title -match '^\s*Windows\s+(?:10|11)\s*,?\s*version\s+\d{2}H[12]\b' -or
                    ($title -match '\benablement package\b' -and $title -match '\bWindows\s+(?:10|11)\b')
    if ($featureTitle -or ($upgrade -and ($osTitle -or $windowsProduct))) { return 'Feature' }
    # Do not assume every upgrade classification is an OS feature update.
    if ($upgrade) { return 'OtherUpgrade' }
    return 'Software'
}

function Test-NormalUpdateBundle {
    param($Update,[int]$Depth=0)
    if($Depth -gt 16){return $false}
    try{
        if((Get-UpdateKind $Update) -in @('Feature','OtherUpgrade')){return $false}
        $children=$Update.BundledUpdates
        for($i=0;$i -lt $children.Count;$i++){
            if(-not (Test-NormalUpdateBundle -Update $children.Item($i) -Depth ($Depth+1))){return $false}
        }
        return $true
    }catch{return $false}
}

function Format-HResult {
    param($Value)
    return ('0x{0:X8}' -f ([long]$Value -band 4294967295L))
}

function Get-ResultName {
    param([int]$Code)
    switch ($Code) {
        0 { 'NotStarted' }
        1 { 'InProgress' }
        2 { 'Succeeded' }
        3 { 'SucceededWithErrors' }
        4 { 'Failed' }
        5 { 'Aborted' }
        default { "Unknown ($Code)" }
    }
}

function Write-HResultDetail {
    param($Value)
    try {
        $hex = Format-HResult $Value
        $signed = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]([long]$Value -band 4294967295L)), 0)
        $exception = [Runtime.InteropServices.Marshal]::GetExceptionForHR($signed, [IntPtr](-1))
        if ($null -ne $exception) {
            Write-Log ('HRESULT {0}: {1}' -f $hex, $exception.Message) 'ERROR'
        }
    } catch {
        Write-Log ('Unable to resolve HRESULT description: {0}' -f $_.Exception.Message) 'WARN'
    }
}

function Write-ErrorDetail {
    param([System.Management.Automation.ErrorRecord]$Record, [string]$Context)
    Write-Log ('ERROR during {0}: {1}' -f $Context, $Record.Exception.Message) 'ERROR'
    Write-Log ('Error ID: {0}; Category: {1}' -f $Record.FullyQualifiedErrorId, $Record.CategoryInfo) 'ERROR'
    if ($Record.ErrorDetails -and $Record.ErrorDetails.Message) {
        Write-Log ('Error details: {0}' -f $Record.ErrorDetails.Message) 'ERROR'
    }
    $ex = $Record.Exception
    $depth = 0
    while ($null -ne $ex -and $depth -lt 10) {
        Write-Log ('Exception[{0}]: {1}; HRESULT={2}; Message={3}' -f $depth, $ex.GetType().FullName, (Format-HResult $ex.HResult), $ex.Message) 'ERROR'
        if ($ex -is [System.Runtime.InteropServices.COMException]) { Write-HResultDetail $ex.ErrorCode }
        $ex = $ex.InnerException
        $depth++
    }
    if ($Record.InvocationInfo -and $Record.InvocationInfo.PositionMessage) {
        Write-Log ('Location: {0}' -f $Record.InvocationInfo.PositionMessage) 'ERROR'
    }
    if ($Record.ScriptStackTrace) { Write-Log ('PowerShell stack: {0}' -f $Record.ScriptStackTrace) 'ERROR' }
}

function Write-RecentUpdateEvents {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'
            StartTime = $started.AddMinutes(-15)
            Level = @(1,2,3)
        } -MaxEvents 10 -ErrorAction Stop)
        foreach ($event in $events) {
            Write-Log ('Related event (not necessarily causal): {0}; ID={1}; {2}' -f $event.TimeCreated, $event.Id, $event.Message) 'WARN'
        }
    } catch {
        Write-Log ('No recent Windows Update warning/error events retrieved: {0}' -f $_.Exception.Message) 'WARN'
    }
}

function Get-RegistryIndicator {
    param([string]$Path, [string]$ValueName, [string]$Label)
    try {
        $present = Test-Path -LiteralPath $Path -ErrorAction Stop
        if ($present -and $ValueName) {
            $item = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
            $property = $item.PSObject.Properties[$ValueName]
            $present = ($null -ne $property -and @($property.Value | Where-Object { $null -ne $_ -and [string]$_ -ne '' -and [string]$_ -ne '0' }).Count -gt 0)
        }
        if ($present) {
            Write-Log ('PENDING REBOOT INDICATOR: {0}' -f $Label) 'WARN'
            return $Label
        }
        Write-Log ('No pending indicator: {0}' -f $Label)
    } catch {
        Write-Log ('Unable to check {0}: {1}' -f $Label, $_.Exception.Message) 'WARN'
    }
}

function Get-PendingRebootIndicators {
    $wu = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $found = @(
        Get-RegistryIndicator -Path ($wu + '\RebootRequired') -Label 'Windows Update registry RebootRequired'
        Get-RegistryIndicator -Path ($cbs + '\RebootPending') -Label 'CBS RebootPending'
        Get-RegistryIndicator -Path ($cbs + '\RebootInProgress') -Label 'CBS RebootInProgress'
        Get-RegistryIndicator -Path ($sm) -ValueName 'PendingFileRenameOperations' -Label 'PendingFileRenameOperations (advisory)'
        Get-RegistryIndicator -Path ($sm) -ValueName 'PendingFileRenameOperations2' -Label 'PendingFileRenameOperations2 (advisory)'
        Get-RegistryIndicator -Path 'HKLM:\SOFTWARE\Microsoft\Updates' -ValueName 'UpdateExeVolatile' -Label 'UpdateExeVolatile (advisory)'
    )
    try {
        $active = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction Stop).ComputerName
        $configured = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction Stop).ComputerName
        if ($active -and $configured -and $active -ne $configured) {
            $found += 'Pending computer rename (advisory)'
            Write-Log ('PENDING REBOOT INDICATOR: computer rename from {0} to {1}' -f $active, $configured) 'WARN'
        }
    } catch { Write-Log ('Unable to check pending computer rename: {0}' -f $_.Exception.Message) 'WARN' }
    return $found
}

function Write-UpdateEnvironment {
    Write-ConsoleSection '1A | WINDOWS UPDATE SERVICES'
    foreach ($name in @('wuauserv','BITS','CryptSvc','UsoSvc','DoSvc','TrustedInstaller')) {
        try {
            $service = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $name) -ErrorAction Stop
            if ($null -eq $service) {
                Write-Log ('Service {0}: not present' -f $name) 'WARN'
                if ($name -eq 'wuauserv') { $script:ScanBlockedReason = 'Windows Update service (wuauserv) is missing.' }
                continue
            }
            $level = if ($service.StartMode -eq 'Disabled') { 'WARN' } else { 'INFO' }
            Write-Log ('Service {0,-18} | State: {1,-12} | Startup: {2}' -f $name, $service.State, $service.StartMode) $level
            if ($name -eq 'wuauserv' -and $service.StartMode -eq 'Disabled' -and $service.State -ne 'Running') {
                $script:ScanBlockedReason = 'Windows Update service (wuauserv) is disabled and not running. Restore the approved service configuration before retrying.'
            } elseif ($service.StartMode -eq 'Disabled') {
                Write-Log ('{0} is disabled; this may affect updating or downloads. Review service configuration and remediation results.' -f $name) 'WARN'
            }
        } catch { Write-Log ('Unable to inspect service {0}: {1}' -f $name, $_.Exception.Message) 'WARN' }
    }
    Write-ConsoleSection '1B | CONFIGURED UPDATE POLICIES'
    $paths = @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; Names = @('WUServer','WUStatusServer','DisableWindowsUpdateAccess','SetDisableUXWUAccess','DoNotConnectToWindowsUpdateInternetLocations','TargetReleaseVersion','TargetReleaseVersionInfo','ProductVersion','ExcludeWUDriversInQualityUpdate','SetPolicyDrivenUpdateSourceForFeatureUpdates','SetPolicyDrivenUpdateSourceForQualityUpdates','SetPolicyDrivenUpdateSourceForDriverUpdates','SetPolicyDrivenUpdateSourceForOtherUpdates','DeferFeatureUpdatesPeriodInDays','DeferQualityUpdatesPeriodInDays','PauseFeatureUpdatesStartTime','PauseQualityUpdatesStartTime') }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; Names = @('UseWUServer','NoAutoUpdate','AUOptions') }
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'; Names = @('AllowAutoUpdate','SetDisableUXWUAccess','ExcludeWUDriversInQualityUpdate','TargetReleaseVersion','TargetReleaseVersionInfo','ProductVersion','DeferFeatureUpdatesPeriodInDays','DeferQualityUpdatesPeriodInDays','PauseFeatureUpdates','PauseQualityUpdates','SetPolicyDrivenUpdateSourceForFeatureUpdates','SetPolicyDrivenUpdateSourceForQualityUpdates','SetPolicyDrivenUpdateSourceForDriverUpdates','SetPolicyDrivenUpdateSourceForOtherUpdates') }
    )
    foreach ($entry in $paths) {
        try {
            if (-not (Test-Path -LiteralPath $entry.Path -ErrorAction Stop)) { continue }
            $values = Get-ItemProperty -LiteralPath $entry.Path -ErrorAction Stop
            foreach ($name in $entry.Names) {
                $property = $values.PSObject.Properties[$name]
                if ($null -ne $property) {
                    Write-Log ('Configured policy [{0}] {1}={2}' -f $entry.Path, $name, $property.Value)
                }
            }
        } catch { Write-Log ('Unable to read update policy {0}: {1}' -f $entry.Path, $_.Exception.Message) 'WARN' }
    }
    Write-Log 'WUA determines the configured offer set; a read-only guard also enforces deferrals, pauses, driver exclusion and target release.'
}

function Test-UpdateInstallReady {
    param($Session, [string]$Context, $Installer)
    $script:InstallBlockedReason = $null
    if ($null -eq $Installer) { $Installer = $Session.CreateUpdateInstaller() }
    $system = New-Object -ComObject Microsoft.Update.SystemInfo
    $script:WuaRebootPending = [bool]$system.RebootRequired
    $busy = [bool]$Installer.IsBusy
    $requiresRestart = [bool]$Installer.RebootRequiredBeforeInstallation
    Write-Log ("READINESS [{0}]:{1}WUA pending reboot: {2}{1}Installer busy: {3}{1}WUA requires reboot before installation: {4}" -f $Context,[Environment]::NewLine,$script:WuaRebootPending,$busy,$requiresRestart)
    $reasons = @()
    if ($script:WuaRebootPending -or $requiresRestart) {
        $script:RebootRequired = $true
        $reasons += 'Windows Update reports a pending/required reboot; restart before installing additional updates.'
    }
    if ($busy) { $reasons += 'Windows Update installer is busy; another installation or uninstallation is in progress. Retry when it finishes.' }
    if ($reasons.Count -gt 0) {
        $script:InstallBlockedReason = $reasons -join ' '
        Write-Log ('INSTALLATION BLOCKED [{0}]: {1}' -f $Context, $script:InstallBlockedReason) 'WARN'
        return $false
    }
    Write-Log ('INSTALLATION READY [{0}]: No WUA reboot or busy blocker detected. Actual download/install may still fail or be restricted.' -f $Context)
    return $true
}

. (Join-Path $PSScriptRoot 'Get-InteractiveSessionSnapshot.ps1')
. (Join-Path $PSScriptRoot 'Get-WindowsUpdatePolicy.ps1')
$script:PolicySnapshot=$null
$script:UpdateDisablePreInstall=$null
$script:UpdateDisableRestoration=$null
$script:DeferralOverrideReasons=@{}
$script:PolicyOverrideAvailability=@{}
function Get-EnginePolicyBlockReason {
    param($Update,[string]$Kind,$Policy,[string]$Stage)
    $normal=Get-UpdatePolicyBlockReason -Update $Update -Kind $Kind -Policy $Policy
    $key=([string]$Update.Identity.UpdateID)+'|'+([string]$Update.Identity.RevisionNumber)
    $script:PolicyOverrideAvailability[$key]=$false
    if(-not $normal){return $normal}
    $remaining=Get-UpdatePolicyBlockReason -Update $Update -Kind $Kind -Policy $Policy -OverrideDeferrals
    $script:PolicyOverrideAvailability[$key]=(-not [bool]$remaining)
    if(-not $OverrideDeferrals){return $normal}
    if(-not $remaining){
        Write-Log ('DEFERRAL OVERRIDE [{0}] {1}: {2}' -f $Stage,$Update.Title,$normal) 'WARN'
        $script:DeferralOverrideReasons[$key]=$normal
    }
    return $remaining
}



function Get-LockAuditStatus {
    $guid='{0CCE921C-69AE-11D9-BED3-505054503030}'
    $result=[ordered]@{SuccessEnabled=$null;FailureEnabled=$null;RawOutput=$null}
    try {
        $lines=@(& "$env:SystemRoot\System32\auditpol.exe" /get "/subcategory:$guid" /r 2>&1)
        $rc=$LASTEXITCODE
        $result.RawOutput=($lines | ForEach-Object {[string]$_}) -join [Environment]::NewLine
        if ($rc -ne 0) { throw "auditpol exit code $rc" }
        $rows=@($lines | ForEach-Object {[string]$_} | ConvertFrom-Csv | Where-Object {@($_.PSObject.Properties.Value) -contains $guid})
        if ($rows.Count -eq 1) {
            $v=[string](@($rows[0].PSObject.Properties.Value)[-1])
            if ($v -match '^[0-3]$') {
                $result.SuccessEnabled=(([int]$v -band 1) -ne 0)
                $result.FailureEnabled=(([int]$v -band 2) -ne 0)
            }
        }
    } catch { Write-Log ('Audit policy query unavailable: {0}' -f $_.Exception.Message) 'WARN' }
    Write-Log ('Lock audit: success={0}; failure={1}; raw={2}' -f $result.SuccessEnabled,$result.FailureEnabled,$result.RawOutput)
    return [pscustomobject]$result
}

function Get-QuserSnapshot {
    $result=[ordered]@{Status='Unknown';RawOutput=$null;Sessions=@()}
    try {
        # PS 5.1 may turn native stderr into a terminating error under Stop.
        $ErrorActionPreference='Continue'
        $lines=@(& "$env:SystemRoot\System32\quser.exe" 2>&1 | ForEach-Object {[string]$_})
        $rc=$LASTEXITCODE
        $result.RawOutput=$lines -join [Environment]::NewLine
        if ($rc -ne 0) {
            if ($result.RawOutput -match '(?im)^\s*No User exists for \*\s*$') {$result.Status='NoUsers'}
            return [pscustomobject]$result
        }
        $rows=@()
        foreach ($line in $lines) {
            if ($line -match '^\s*USERNAME\s+SESSIONNAME\s+ID\s+STATE\s+IDLE TIME\s+LOGON TIME\s*$' -or [string]::IsNullOrWhiteSpace($line)) {continue}
            if ($line -notmatch '^\s*>?\s*(?<user>\S+)\s+(?:(?<station>\S+)\s+)?(?<id>\d+)\s+(?<state>Active|Disc|Disconnected|Conn|Connected|Idle)\s+(?<idle>\S+)\s+.+$') {
                Write-Log ('Unrecognized quser row: {0}' -f $line) 'WARN'
                return [pscustomobject]$result
            }
            $user=$Matches.user;$id=[int]$Matches.id;$state=$Matches.state;$token=$Matches.idle;$minutes=-1.0
            if ($token -in @('none','.')) {$minutes=0.0}
            elseif ($token -match '^\d+$') {$minutes=[double]$token}
            elseif ($token -match '^(?:(?<d>\d+)\+)?(?<h>\d+):(?<m>[0-5]\d)$') {
                $minutes=([double]$Matches.d*1440)+([double]$Matches.h*60)+[double]$Matches.m
            }
            $rows += [pscustomobject]@{Id=$id;User=$user;State=$state;IdleToken=$token;IdleMinutes=$minutes}
        }
        if ($rows.Count -gt 0) {$result.Status='Users';$result.Sessions=$rows}
    } catch {Write-Log ('quser diagnostic failed: {0}' -f $_.Exception.Message) 'WARN'}
    return [pscustomobject]$result
}

function Get-SessionLogonFloor {
    param($Session,[datetime]$Now)
    try {
        if ($Session.LogonFileTime -le 0) {return $null}
        $t=[datetime]::FromFileTimeUtc($Session.LogonFileTime)
        if ($t.Year -lt 2000 -or $t -gt $Now.ToUniversalTime()) {return $null}
        return $t
    } catch {return $null}
}

function Get-SessionLockEvidence {
    param($Session,[datetime]$Now,$Audit)
    $e=[ordered]@{Minutes=-1.0;InferredMinutes=-1.0;Source='Unavailable';Confidence='Unknown';LastLockTime=$null;LogonUIStartTime=$null;SecurityEventId=$null;SecurityRecordId=$null;SecurityLogonId=$null;Evidence=@()}
    if ($Session.LockFlag -ne 0) {$e.Source='NotCurrentlyLocked';return [pscustomobject]$e}
    $floor=Get-SessionLogonFloor -Session $Session -Now $Now
    $conflict=$false
    if ($null -ne $floor -and $Audit.SuccessEnabled -eq $true) {
        try {
            $xpath="*[System[(EventID=4800 or EventID=4801)] and EventData[Data[@Name='SessionId']='$($Session.Id)']]"
            $event=Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents 1 -ErrorAction Stop
            [xml]$xml=$event.ToXml();$fields=@{}
            foreach ($data in $xml.Event.EventData.Data) {$fields[[string]$data.Name]=[string]$data.'#text'}
            $e.SecurityEventId=$event.Id;$e.SecurityRecordId=$event.RecordId;$e.SecurityLogonId=$fields['TargetLogonId']
            if ($fields['TargetUserName'] -eq $Session.User -and (-not $Session.Domain -or $fields['TargetDomainName'] -eq $Session.Domain) -and
                $event.TimeCreated.ToUniversalTime() -ge $floor -and $event.TimeCreated -le $Now) {
                if ($event.Id -eq 4800) {
                    $e.Minutes=($Now.ToUniversalTime()-$event.TimeCreated.ToUniversalTime()).TotalMinutes
                    $e.LastLockTime=$event.TimeCreated.ToString('o')
                    $e.Source='Security4800';$e.Confidence='High';$e.Evidence+='WTS locked + latest matching Security 4800'
                } else {$conflict=$true}
            } else {Write-Log ('Session {0}: latest Security event did not match current logon.' -f $Session.Id) 'WARN'}
        } catch {Write-Log ('Session {0}: Security lock history unavailable: {1}' -f $Session.Id,$_.Exception.Message) 'WARN'}
    }
    try {
        $ui=@(Get-Process -Name LogonUI -ErrorAction SilentlyContinue | Where-Object {$_.SessionId -eq $Session.Id})
        if ($ui.Count -eq 1) {
            $t=$ui[0].StartTime;$e.LogonUIStartTime=$t.ToString('o')
            if ($null -ne $floor -and $t.ToUniversalTime() -ge $floor -and $t -le $Now) {
                if ($e.Minutes -ge 0) {
                    if ([Math]::Abs(($t-[datetimeoffset]::Parse($e.LastLockTime).LocalDateTime).TotalSeconds) -le 10) {$e.Evidence+='Session-specific LogonUI start corroborates lock event'}
                } elseif (-not $conflict) {
                    $e.InferredMinutes=($Now.ToUniversalTime()-$t.ToUniversalTime()).TotalMinutes
                    $e.Source='WtsLockedAndLogonUI';$e.Confidence='Inferred'
                    $e.Evidence+='WTS currently locked + same-session LogonUI age; continuous locking not proven'
                }
            }
        }
    } catch {Write-Log ('Session {0}: LogonUI evidence unavailable: {1}' -f $Session.Id,$_.Exception.Message) 'WARN'}
    if ($conflict) {$e.Source='ConflictingLockEvidence';$e.Confidence='Unknown';Write-Log 'Latest Security event indicates unlock; duration uncertain.' 'WARN'}
    return [pscustomobject]$e
}

function Get-SessionDisconnectEvidence {
    param($Session,[datetime]$Now)
    $e=[ordered]@{Minutes=-1.0;Source='Unavailable';Confidence='Unknown';EventId=$null;EventTime=$null}
    if ($Session.State -ne 4) {$e.Source='NotDisconnected';return [pscustomobject]$e}
    if ($Session.DisconnectedMinutes -ge 0) {
        $e.Minutes=$Session.DisconnectedMinutes;$e.Source='WTSDisconnectTime';$e.Confidence='High';return [pscustomobject]$e
    }
    $floor=Get-SessionLogonFloor -Session $Session -Now $Now
    if ($null -eq $floor) {return [pscustomobject]$e}
    try {
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';ID=21,23,24,25;StartTime=$floor.ToLocalTime()} -MaxEvents 500 -ErrorAction Stop)
        foreach ($event in $events) {
            [xml]$x=$event.ToXml()
            $node=$x.SelectSingleNode("//*[local-name()='UserData']/*[local-name()='EventXML']")
            if ($null -eq $node) {continue}
            $idNode=$node.SelectSingleNode("*[local-name()='SessionID']")
            $userNode=$node.SelectSingleNode("*[local-name()='User']")
            if ($null -eq $idNode -or $idNode.InnerText -ne [string]$Session.Id) {continue}
            $e.EventId=$event.Id;$e.EventTime=$event.TimeCreated.ToString('o')
            $expected=if ($Session.Domain) {'{0}\{1}' -f $Session.Domain,$Session.User} else {$Session.User}
            if ($event.Id -eq 24 -and $null -ne $userNode -and $userNode.InnerText -eq $expected -and $event.TimeCreated.ToUniversalTime() -ge $floor -and $event.TimeCreated -le $Now) {
                $e.Minutes=($Now.ToUniversalTime()-$event.TimeCreated.ToUniversalTime()).TotalMinutes
                $e.Source='TerminalServices24';$e.Confidence='High'
            }
            break
        }
    } catch {Write-Log ('Session {0}: disconnect history unavailable: {1}' -f $Session.Id,$_.Exception.Message) 'WARN'}
    return [pscustomobject]$e
}

function Get-RebootOpportunity {
    param([string]$Context)
    $now=Get-Date;$afterHours=($now.TimeOfDay -ge [TimeSpan]::FromHours(18))
    Write-Log ('REBOOT ASSESSMENT [{0}]: endpoint local time={1:yyyy-MM-dd HH:mm:ss zzz}; after 18:00={2}' -f $Context,$now,$afterHours)
    $sessions=@();$known=$false;$allQuiet=$false;$inferred=$false
    $audit=Get-LockAuditStatus;$quser=Get-QuserSnapshot
    Write-Log ('quser status={0}; output={1}' -f $quser.Status,$quser.RawOutput)
    $consoleKnown=$false;$consoleUser=$null
    try {
        $computer=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($null -ne $computer) {$consoleKnown=$true;$consoleUser=$computer.UserName}
    } catch {Write-Log ('Console username query failed: {0}' -f $_.Exception.Message) 'WARN'}
    Write-Log ('Console username cross-check: available={0}; user={1}' -f $consoleKnown,$consoleUser)
    try {
        $native=@(Get-InteractiveSessionSnapshot);$known=$true;$allQuiet=$true
        if ($native.Count -eq 0) {
            if ($quser.Status -ne 'NoUsers' -or -not $consoleKnown -or -not [string]::IsNullOrWhiteSpace($consoleUser)) {
                $known=$false;$allQuiet=$false;Write-Log 'WTS empty but quser/console identity did not corroborate no users. No automatic restart.' 'WARN'
            } else {Write-Log 'No logged-on local or RDP users: corroborated by WTS, quser and console identity.'}
        }
        if ($quser.Status -eq 'Users') {
            foreach ($q in $quser.Sessions) {
                if (-not @($native | Where-Object {$_.Id -eq $q.Id -and $_.User -eq $q.User}).Count) {
                    $known=$false;$allQuiet=$false;Write-Log ('Session enumeration disagreement for quser session {0}.' -f $q.Id) 'WARN'
                }
            }
        } elseif ($quser.Status -eq 'NoUsers' -and $native.Count -gt 0) {$known=$false;$allQuiet=$false;Write-Log 'WTS and quser disagree; reboot suppressed.' 'WARN'}
        if ($consoleKnown -and $consoleUser -and -not @($native | Where-Object {('{0}\{1}' -f $_.Domain,$_.User) -eq $consoleUser}).Count) {
            $known=$false;$allQuiet=$false;Write-Log 'Console username not found in WTS; reboot suppressed.' 'WARN'
        }
        foreach ($s in $native) {
            $lock=Get-SessionLockEvidence -Session $s -Now $now -Audit $audit
            $disc=Get-SessionDisconnectEvidence -Session $s -Now $now
            $idle=[double]$s.IdleMinutes;$idleSource=if ($idle -ge 0) {'WTSLastInput'} else {'Unavailable'}
            $q=@($quser.Sessions | Where-Object {$_.Id -eq $s.Id -and $_.User -eq $s.User})
            $qIdle=if ($q.Count -eq 1) {[double]$q[0].IdleMinutes} else {-1.0}
            if ($s.LockFlag -eq 1 -and $s.State -in @(0,1,5) -and $q.Count -eq 1 -and $q[0].State -in @('Active','Conn','Connected','Idle') -and $qIdle -ge 0) {
                if ($idle -lt 0) {$idle=$qIdle;$idleSource='QuserFallback'}
                elseif ($qIdle -lt $idle) {$idle=$qIdle;$idleSource='ConservativeMinimumWTSAndQuser'}
            }
            $quiet=$false;$confidence='Unknown';$basis='InsufficientEvidence'
            if ($s.State -eq 4 -and $disc.Minutes -ge 0) {
                $quiet=($disc.Minutes -ge 30);$basis=$disc.Source;$confidence=$disc.Confidence
            } elseif ($s.State -in @(0,1,5) -and $s.LockFlag -eq 0 -and $lock.Source -ne 'ConflictingLockEvidence') {
                if ($lock.Minutes -ge 30) {$quiet=$true;$basis=$lock.Source;$confidence='High'}
                elseif ($idle -ge 30) {$quiet=$true;$basis='WTSLastInput';$confidence='High'}
                elseif ($lock.Minutes -ge 0) {$basis=$lock.Source;$confidence='High'}
                elseif ($lock.InferredMinutes -ge 30) {$quiet=$true;$basis=$lock.Source;$confidence='Inferred'}
                elseif ($idle -ge 0) {$basis='WTSLastInput';$confidence='High'}
                elseif ($lock.InferredMinutes -ge 0) {$basis=$lock.Source;$confidence='Inferred'}
            } elseif ($s.State -in @(0,1,5) -and $s.LockFlag -eq 1 -and $idle -ge 0) {
                $quiet=($idle -ge 30);$basis=$idleSource;$confidence=if ($idleSource -eq 'QuserFallback') {'Inferred'} else {'High'}
            }
            $state=switch ($s.State) {0 {'Active'} 1 {'Connected'} 2 {'ConnectQuery'} 3 {'Shadow'} 4 {'Disconnected'} 5 {'Idle'} default {'Other/unknown'}}
            $locked=switch ($s.LockFlag) {0 {'Yes'} 1 {'No'} default {'Unknown'}}
            $activity=if ($quiet) {'InactiveThresholdMet'} elseif ($confidence -eq 'High') {'ThresholdNotMet'} else {'UnknownOrUnconfirmed'}
            if (-not $quiet) {$allQuiet=$false}
            if ($quiet -and $confidence -eq 'Inferred') {$inferred=$true}
            $sessions += [pscustomobject][ordered]@{
                Id=$s.Id;User=$s.User;Domain=$s.Domain;Station=$s.Station;State=$s.State;StateName=$state;LockFlag=$s.LockFlag;Locked=$locked
                IdleMinutes=$idle;WtsIdleMinutes=$s.IdleMinutes;QuserIdleMinutes=$qIdle;IdleSource=$idleSource
                DisconnectedMinutes=$disc.Minutes;DisconnectEvidence=$disc;LockedMinutes=$lock.Minutes;InferredLockedMinutes=$lock.InferredMinutes
                LastLockTime=$lock.LastLockTime;LockEvidence=$lock;Confidence=$confidence;ActivityAssessment=$activity;EligibilityBasis=$basis;InactivityThresholdMet=$quiet
                RebootPromptEligible=($quiet -and $afterHours -and $known)
                LogonFileTime=[string]$s.LogonFileTime;ConnectFileTime=[string]$s.ConnectFileTime;DisconnectFileTime=[string]$s.DisconnectFileTime;LastInputFileTime=[string]$s.LastInputFileTime;CurrentFileTime=[string]$s.CurrentFileTime
            }
            Write-Log ("Session {0} | {1}\{2} | {3}{11}Locked: {4}{11}Idle: {5} (source: {6}){11}quser idle: {7}{11}Confirmed lock: {8}{11}Inferred lock: {9}{11}Disconnected: {10}" -f $s.Id,$s.Domain,$s.User,$state,$locked,(Format-ConsoleDuration $idle),$idleSource,(Format-ConsoleDuration $qIdle),(Format-ConsoleDuration $lock.Minutes),(Format-ConsoleDuration $lock.InferredMinutes),(Format-ConsoleDuration $disc.Minutes),[Environment]::NewLine)
            Write-Log ('Session {0}: assessment={1}; basis={2}; confidence={3}; lock evidence={4}; LogonUI started={5}' -f $s.Id,$activity,$basis,$confidence,($lock.Evidence -join '; '),$lock.LogonUIStartTime) $(if ($quiet -and $confidence -eq 'High') {'INFO'} else {'WARN'})
            if ($s.IdleMinutes -lt 0) {Write-Log ('Session {0}: raw WTS FILETIME Logon={1}; Connect={2}; Disconnect={3}; LastInput={4}; Current={5}' -f $s.Id,$s.LogonFileTime,$s.ConnectFileTime,$s.DisconnectFileTime,$s.LastInputFileTime,$s.CurrentFileTime) 'WARN'}
        }
    } catch {$known=$false;$allQuiet=$false;Write-ErrorDetail -Record $_ -Context 'Interactive session assessment (reboot suppressed)'}
    $eligible=($afterHours -and $known -and $allQuiet -and $sessions.Count -gt 0)
    $empty=($known -and $sessions.Count -eq 0)
    $reason=if (-not $known) {'SessionCheckFailedOrConflicting'} elseif ($empty) {'NoUsersConfirmed'} elseif (-not $afterHours) {'BeforeAfterHours'} elseif ($eligible -and $inferred) {'InferredInactivity'} elseif ($eligible) {'ConfirmedInactivity'} elseif (@($sessions | Where-Object {$_.ActivityAssessment -eq 'UnknownOrUnconfirmed'}).Count) {'UnknownInactivity'} else {'RecentActivityOrThresholdNotMet'}
    Write-Log ('Reboot assessment: {0}; prompt eligible={1}; no users confirmed={2}; inferred evidence used={3}' -f $reason,$eligible,$empty,$inferred)
    return [pscustomobject]@{LocalTime=$now;SessionCheckSucceeded=$known;Sessions=$sessions;Eligible=$eligible;NoUsersConfirmed=$empty;Reason=$reason;UsesInferredEvidence=$inferred;AuditPolicy=$audit;Quser=$quser;ConsoleUser=$consoleUser;ConsoleCheckSucceeded=$consoleKnown}
}

function Get-PatchStatusCode {
    if ($script:RunError -or $script:Failed -gt 0 -or $script:Skipped -gt 0 -or $script:LogFailed -or $script:JsonFailed) { return 1 }
    if ($script:RebootRequired) { return 3010 }
    return 0
}

function New-PatchReport {
    param([string]$Phase)
    $sessionData = $null
    if ($null -ne $script:RebootOpportunity) {
        $sessionData = [ordered]@{
            LocalTime = $script:RebootOpportunity.LocalTime.ToString('o')
            SessionCheckSucceeded = $script:RebootOpportunity.SessionCheckSucceeded
            Eligible = $script:RebootOpportunity.Eligible
            NoUsersConfirmed = $script:RebootOpportunity.NoUsersConfirmed
            Reason = $script:RebootOpportunity.Reason
            UsesInferredEvidence = $script:RebootOpportunity.UsesInferredEvidence
            AuditPolicy = $script:RebootOpportunity.AuditPolicy
            Quser = $script:RebootOpportunity.Quser
            ConsoleUser = $script:RebootOpportunity.ConsoleUser
            ConsoleCheckSucceeded = $script:RebootOpportunity.ConsoleCheckSucceeded
            Sessions = @($script:RebootOpportunity.Sessions)
        }
    }
    [pscustomobject][ordered]@{
        SchemaVersion = 2
        Computer = $env:COMPUTERNAME
        Mode = $Mode
        StartedLocal = $started.ToString('o')
        ReportedLocal = (Get-Date).ToString('o')
        Phase = $Phase
        ScanOnly = [bool]$ScanOnly
        ScanCompleted = $scanCompleted
        PreflightInstallReady = $script:PreflightInstallReady
        ScanBlockedReason = $script:ScanBlockedReason
        InstallBlockedReason = $script:InstallBlockedReason
        Stage = $script:Stage
        Selected = $selected.Count
        Installed = $script:Installed
        Failed = $script:Failed
        Skipped = $script:Skipped
        FailedOrSkipped = ($script:Failed+$script:Skipped) # Compatibility with older callers.
        NotAttemptedOrUnconfirmed = [Math]::Max(0,$selected.Count-$script:Installed-$script:Failed-$script:Skipped)
        UpdateInventory = @($script:UpdateInventory.ToArray())
        PolicySnapshot = $script:PolicySnapshot
        UpdateDisablePreInstall = $script:UpdateDisablePreInstall
        UpdateDisableRestoration = $script:UpdateDisableRestoration
        DeferralOverride = [bool]$OverrideDeferrals
        DeferralOverrideReasons = $script:DeferralOverrideReasons
        PolicyDeferred = @($script:UpdateInventory | Where-Object {$_.PolicyReason}).Count
        PendingRebootIndicators = @($script:PendingRebootIndicators)
        InitialPendingRebootIndicators = @($script:InitialPendingRebootIndicators)
        RebootAdvisory = $script:RebootAdvisory
        WuaRebootPending = $script:WuaRebootPending
        RebootRequired = $script:RebootRequired
        RebootOpportunity = $sessionData
        RestartDecision = $script:RestartDecision
        RestartRequested = $script:RestartRequested
        StatusCode = (Get-PatchStatusCode)
        LogFile = $script:LogFile
        LogFailed = $script:LogFailed
        JsonFile = $script:JsonFile
        JsonFailed = $script:JsonFailed
        Events = @($script:PatchEvents.ToArray())
    }
}

function Save-PatchReport {
    param([string]$Phase)
    $tmp = $script:JsonFile + '.tmp'
    try {
        [void][System.IO.Directory]::CreateDirectory($LogDirectory)
        $report = New-PatchReport -Phase $Phase
        $json = ConvertTo-Json -InputObject $report -Depth 12 -ErrorAction Stop
        [System.IO.File]::WriteAllText($tmp,$json,(New-Object System.Text.UTF8Encoding($false)))
        # Publish atomically when replacing an existing checkpoint.
        if ([System.IO.File]::Exists($script:JsonFile)) {
            [System.IO.File]::Replace($tmp,$script:JsonFile,[System.Management.Automation.Language.NullString]::Value)
        } else {
            [System.IO.File]::Move($tmp,$script:JsonFile)
        }
        return $true
    } catch {
        $script:JsonFailed = $true
        Write-Log ('JSON REPORT ERROR: {0}; {1}' -f $script:JsonFile,$_.Exception.Message) 'ERROR'
        return $false
    } finally {
        try { if ([System.IO.File]::Exists($tmp)) { [System.IO.File]::Delete($tmp) } } catch { }
    }
}

function Invoke-RebootAssessment {
    if($ScanOnly){
        $script:RestartDecision='SuppressedScanOnly'
        Write-Log 'Scan-only mode: no restart requested.'
        return
    }
    if($script:RebootRequired -or $script:RebootAdvisory){
        $script:RestartDecision='RestartReportedOnly'
        Write-Log 'Restart requirement/advisory reported only. Use the combined controller for optional evening reboot scheduling.' 'WARN'
    }else{
        $script:RestartDecision='NoRestartIndicated'
        Write-Log 'No restart requirement or advisory detected.'
    }
}

function Install-UpdateBatch {
    param($Session, [object[]]$Entries, [string]$Name)
    if ($Entries.Count -eq 0) { return }
    $script:Stage = 'Preparing batch ' + $Name
    $installer = $Session.CreateUpdateInstaller()
    if (-not (Test-UpdateInstallReady -Session $Session -Installer $installer -Context ('Before batch ' + $Name))) {
        if (-not $script:RebootRequired) { $script:RunError = $true }
        return
    }
    Write-ConsoleSection ('UPDATE BATCH | {0} | {1} update(s)' -f $Name,$Entries.Count)
    Write-Log ('Starting batch {0} ({1} update(s)).' -f $Name, $Entries.Count)
    $lateDisable=Get-WindowsUpdateDisableSnapshot -OverrideTiming:$TemporarilyOverrideTiming
    if(@($lateDisable.Findings|Where-Object {$_.Action -in @('RemoveValue','RepairService')}).Count){
        $script:InstallBlockedReason='Update-disabling settings returned after WUA scan; rerun to remediate and create a fresh WUA session.'
        foreach($finding in $lateDisable.Findings){Write-Log (Format-WindowsUpdateDisableFinding $finding) 'ERROR'}
        $script:RunError=$true
        return
    }
    $policyNow=Get-WindowsUpdatePolicySnapshot
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($entry in $Entries) {
        $update = $entry.Update
        $reason=Get-EnginePolicyBlockReason -Update $update -Kind $entry.Kind -Policy $policyNow -Stage 'Before download'
        if($reason){
            foreach($row in @($script:UpdateInventory | Where-Object {$_.UpdateId -eq [string]$update.Identity.UpdateID -and $_.RevisionNumber -eq [int]$update.Identity.RevisionNumber})){$row.PolicyReason=$reason;$row.OverrideAvailable=[bool]$script:PolicyOverrideAvailability[([string]$update.Identity.UpdateID)+'|'+([string]$update.Identity.RevisionNumber)];$row.Outcome='Deferred by policy'}
            Write-Log ('POLICY DEFER before download: {0}: {1}' -f $entry.Title,$reason) 'WARN'
            continue
        }
        try {
            # WUA interaction metadata is advisory; ForceQuiet remains enabled and there is no interactive fallback.
            if (-not $AllowInteractive -and $entry.CanRequestUserInput -ne $false) {
                Write-Log ('QUIET MODE ADVISORY [{0}]: user interaction may be possible or unknown; attempting quiet installation: {1}' -f $entry.Kind,$entry.Title) 'WARN'
            }
            if (-not $update.EulaAccepted) { $update.AcceptEula() }
            if ($update.IsDownloaded) { [void]$ready.Add($update); Set-UpdateConsoleOutcome -Update $update -Outcome 'Ready' }
            else { [void]$toDownload.Add($update) }
        } catch {
            $script:Skipped++
            Set-UpdateConsoleOutcome -Update $update -Outcome 'Skipped during preparation' -HResult $_.Exception.HResult
            Write-ErrorDetail -Record $_ -Context ('Preparing update: ' + $entry.Title)
        }
    }
    if ($toDownload.Count -gt 0) {
        $script:Stage = 'Downloading batch ' + $Name
        $downloader = $Session.CreateUpdateDownloader()
        $downloader.Updates = $toDownload
        Write-Log ('Downloading {0} update(s).' -f $toDownload.Count)
        try { $downloadResult = $downloader.Download() }
        catch {
            $batchError=$_
            for($i=0;$i -lt $toDownload.Count;$i++){
                Set-UpdateConsoleOutcome -Update ($toDownload.Item($i)) -Outcome 'Unconfirmed: batch download call failed' -HResult $batchError.Exception.HResult
            }
            throw
        }
        Write-Log ('Download result: {0} ({1}); HRESULT: {2}' -f (Get-ResultName $downloadResult.ResultCode), $downloadResult.ResultCode, (Format-HResult $downloadResult.HResult))
        if ([int]$downloadResult.ResultCode -ne 2) {
            $script:RunError = $true
            Write-Log ('Batch download reported {0}.' -f (Get-ResultName $downloadResult.ResultCode)) 'ERROR'
            Write-HResultDetail $downloadResult.HResult
        }
        for ($i = 0; $i -lt $toDownload.Count; $i++) {
            $update = $toDownload.Item($i)
            $result = $downloadResult.GetUpdateResult($i)
            if ([int]$result.ResultCode -eq 2 -and $update.IsDownloaded) {
                [void]$ready.Add($update)
                Set-UpdateConsoleOutcome -Update $update -Outcome 'Downloaded' -ResultCode $result.ResultCode -HResult $result.HResult
                Write-Log ('Downloaded: {0}' -f $update.Title)
            } elseif ([int]$result.ResultCode -eq 0) {
                $script:Skipped++
                Set-UpdateConsoleOutcome -Update $update -Outcome 'Skipped: download not started' -ResultCode $result.ResultCode -HResult $result.HResult
                Write-Log ('Download not started: {0}; HRESULT={1}' -f $update.Title,(Format-HResult $result.HResult)) 'WARN'
            } elseif ([int]$result.ResultCode -eq 1) {
                $script:RunError=$true
                Set-UpdateConsoleOutcome -Update $update -Outcome 'Unconfirmed: download in progress' -ResultCode $result.ResultCode -HResult $result.HResult
                Write-Log ('Download unconfirmed: {0}; HRESULT={1}' -f $update.Title,(Format-HResult $result.HResult)) 'WARN'
            } else {
                $script:Failed++
                Set-UpdateConsoleOutcome -Update $update -Outcome 'Failed / incomplete download' -ResultCode $result.ResultCode -HResult $result.HResult
                Write-Log ('Download failed/incomplete: {0}; result={1} ({2}); HRESULT={3}' -f $update.Title, (Get-ResultName $result.ResultCode), $result.ResultCode, (Format-HResult $result.HResult)) 'ERROR'
                Write-HResultDetail $result.HResult
            }
        }
    }
    if ($ready.Count -eq 0) { return }
    if (-not (Test-UpdateInstallReady -Session $Session -Installer $installer -Context ('After download / before install ' + $Name))) {
        if (-not $script:RebootRequired) { $script:RunError = $true }
        return
    }
    $lateDisable=Get-WindowsUpdateDisableSnapshot -OverrideTiming:$TemporarilyOverrideTiming
    if(@($lateDisable.Findings|Where-Object {$_.Action -in @('RemoveValue','RepairService')}).Count){
        $script:InstallBlockedReason='Update-disabling settings returned after download; rerun to remediate before installation.'
        foreach($finding in $lateDisable.Findings){Write-Log (Format-WindowsUpdateDisableFinding $finding) 'ERROR'}
        $script:RunError=$true
        return
    }
    $policyNow=Get-WindowsUpdatePolicySnapshot
    $allowed=New-Object -ComObject Microsoft.Update.UpdateColl
    for($i=0;$i -lt $ready.Count;$i++){
        $u=$ready.Item($i)
        $reason=Get-EnginePolicyBlockReason -Update $u -Kind (Get-UpdateKind $u) -Policy $policyNow -Stage 'Before install'
        if($reason){
            foreach($row in @($script:UpdateInventory | Where-Object {$_.UpdateId -eq [string]$u.Identity.UpdateID -and $_.RevisionNumber -eq [int]$u.Identity.RevisionNumber})){$row.PolicyReason=$reason;$row.OverrideAvailable=[bool]$script:PolicyOverrideAvailability[([string]$u.Identity.UpdateID)+'|'+([string]$u.Identity.RevisionNumber)];$row.Outcome='Deferred by policy'}
            Write-Log ('POLICY DEFER before install: {0}: {1}' -f $u.Title,$reason) 'WARN'
        }else{[void]$allowed.Add($u)}
    }
    if($allowed.Count -eq 0){return}
    $ready=$allowed
    $script:Stage = 'Installing batch ' + $Name
    $installer.Updates = $ready
    $installer.AllowSourcePrompts = [bool]$AllowInteractive
    $installer.ForceQuiet = -not [bool]$AllowInteractive
    for($i=0;$i -lt $ready.Count;$i++){Write-Log ('Installing update: {0}' -f $ready.Item($i).Title)}
    Write-Log ('Installing {0} update(s).' -f $ready.Count)
    try { $installResult = $installer.Install() }
    catch {
        $batchError=$_
        for($i=0;$i -lt $ready.Count;$i++){
            Set-UpdateConsoleOutcome -Update ($ready.Item($i)) -Outcome 'Unconfirmed: batch installation call failed' -HResult $batchError.Exception.HResult
        }
        throw
    }
    $script:RebootRequired = $script:RebootRequired -or [bool]$installResult.RebootRequired
    Write-Log ('Installation result: {0} ({1}); HRESULT: {2}; reboot: {3}' -f (Get-ResultName $installResult.ResultCode), $installResult.ResultCode, (Format-HResult $installResult.HResult), $installResult.RebootRequired)
    if ([int]$installResult.ResultCode -ne 2) {
        $script:RunError = $true
        Write-Log ('Batch installation reported {0}.' -f (Get-ResultName $installResult.ResultCode)) 'ERROR'
        Write-HResultDetail $installResult.HResult
    }
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $update = $ready.Item($i)
        $result = $installResult.GetUpdateResult($i)
        $script:RebootRequired = $script:RebootRequired -or [bool]$result.RebootRequired
        if ([int]$result.ResultCode -eq 2) {
            $script:Installed++
            Set-UpdateConsoleOutcome -Update $update -Outcome 'Installed' -ResultCode $result.ResultCode -HResult $result.HResult -Reboot $result.RebootRequired
            Write-Log ('Installed: {0}; reboot={1}' -f $update.Title, $result.RebootRequired)
        } elseif ([int]$result.ResultCode -eq 0) {
            $script:Skipped++
            Set-UpdateConsoleOutcome -Update $update -Outcome 'Skipped: installation not started' -ResultCode $result.ResultCode -HResult $result.HResult -Reboot $result.RebootRequired
            Write-Log ('Installation not started: {0}; HRESULT={1}' -f $update.Title,(Format-HResult $result.HResult)) 'WARN'
        } elseif ([int]$result.ResultCode -eq 1) {
            $script:RunError=$true
            Set-UpdateConsoleOutcome -Update $update -Outcome 'Unconfirmed: installation in progress' -ResultCode $result.ResultCode -HResult $result.HResult -Reboot $result.RebootRequired
            Write-Log ('Installation unconfirmed: {0}; HRESULT={1}' -f $update.Title,(Format-HResult $result.HResult)) 'WARN'
        } else {
            $script:Failed++
            Set-UpdateConsoleOutcome -Update $update -Outcome 'Failed / incomplete installation' -ResultCode $result.ResultCode -HResult $result.HResult -Reboot $result.RebootRequired
            Write-Log ('Installation failed/incomplete: {0}; result={1} ({2}); HRESULT={3}' -f $update.Title, (Get-ResultName $result.ResultCode), $result.ResultCode, (Format-HResult $result.HResult)) 'ERROR'
            Write-HResultDetail $result.HResult
        }
    }
}

try {
    Write-Log ('JSON report path: {0}' -f $script:JsonFile)
    [void](Save-PatchReport -Phase 'Started')
    try {
        [void](New-Item -ItemType Directory -Path $LogDirectory -Force)
        $script:LogFile = Join-Path $LogDirectory ('WindowsUpdate-{0}-{1:yyyyMMdd-HHmmss}-{2}.log' -f $Mode, (Get-Date), $PID)
    } catch {
        $script:LogFailed = $true
        Write-ErrorDetail -Record $_ -Context 'Creating the log directory'
    }
    Write-ConsoleSection 'WINDOWS UPDATE | START'
    Write-Log ('Endpoint: {0} | Mode: {1} | Scan only: {2}' -f $env:COMPUTERNAME,(Get-ConsoleModeName),[bool]$ScanOnly)
    Write-Log ('Started (PC local): {0:yyyy-MM-dd HH:mm:ss zzz}' -f $started)
    $script:Stage = 'Checking administrator privileges'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator privileges required. Open an elevated PowerShell console and rerun.'
    }
    Write-Log ('Mode={0}; ScanOnly={1}; Computer={2}' -f $Mode, [bool]$ScanOnly, $env:COMPUTERNAME)
    $script:Stage = 'Preflight: pending reboot and environment checks'
    Write-ConsoleSection '1 | PREFLIGHT - REBOOT, SERVICES AND POLICY CHECKS'
    $script:PendingRebootIndicators = @(Get-PendingRebootIndicators)
    $script:InitialPendingRebootIndicators = @($script:PendingRebootIndicators)
    $script:RebootAdvisory = ($script:PendingRebootIndicators.Count -gt 0)
    if ($script:RebootAdvisory) {
        Write-Log 'Registry reboot indicators detected. These may be stale or unrelated; WUA readiness will determine whether installation can proceed.' 'WARN'
    } else { Write-Log 'No registry reboot indicators found (see warnings for any unavailable checks).' }
    $script:Stage='Checking update-disabling settings before WUA initialization'
    $disable=Get-WindowsUpdateDisableSnapshot -OverrideTiming:$TemporarilyOverrideTiming
    foreach($finding in $disable.Findings){Write-Log (Format-WindowsUpdateDisableFinding $finding) 'ERROR'}
    foreach($err in $disable.Errors){Write-Log ('[WU DISABLED] Inspection incomplete: '+$err) 'WARN'}
    if($ScanOnly){$script:UpdateDisablePreInstall=[pscustomobject]@{Phase='ScanOnly';Before=$disable}}
    else{
        $script:UpdateDisablePreInstall=Repair-WindowsUpdateDisableSettings -Snapshot $disable -LogDirectory $LogDirectory -Phase 'PreInstall' -OverrideTiming:$TemporarilyOverrideTiming
        $fix=$script:UpdateDisablePreInstall
        if($fix.BackupDirectory){Write-Log ('Registry backup: '+$fix.BackupDirectory)}
        foreach($change in $fix.Changes){Write-Log $change}
        if($fix.Restarted){Write-Log 'wuauserv restarted/started after registry remediation.'}
        foreach($err in $fix.Errors){Write-Log ('[WU DISABLED] Remediation: '+$err) 'ERROR'}
        foreach($finding in $fix.After.Findings){Write-Log (Format-WindowsUpdateDisableFinding $finding) 'ERROR'}
        if($fix.Errors.Count -or @($fix.After.Findings|Where-Object {$_.Action -in @('RemoveValue','RepairService')}).Count){
            $script:InstallBlockedReason='Update-disabling registry remediation incomplete; review report and retry.'
            throw $script:InstallBlockedReason
        }
    }
    Write-UpdateEnvironment
    if ($script:ScanBlockedReason) {
        $script:InstallBlockedReason = $script:ScanBlockedReason
        $script:PreflightInstallReady = $false
        Write-Log ('SCAN AND INSTALLATION BLOCKED: {0}' -f $script:ScanBlockedReason) 'ERROR'
        throw $script:ScanBlockedReason
    }
    $script:Stage = 'Initializing Windows Update Agent'
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'WindowsUpdateScripts-' + $Mode
    $searcher = $session.CreateUpdateSearcher()
    $searcher.Online = $true
    # ServerSelection = 0: use the configured default update source (including WSUS).
    $searcher.ServerSelection = 0
    $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $script:Stage = 'Preflight: Windows Update installer readiness'
    try {
        $script:PreflightInstallReady = Test-UpdateInstallReady -Session $session -Context 'Preflight'
    } catch {
        $script:PreflightInstallReady = $null
        $script:InstallBlockedReason = 'Unable to establish installer readiness; will retry after scan.'
        Write-ErrorDetail -Record $_ -Context $script:Stage
    }
    if ($script:PreflightInstallReady -ne $true) {
        Write-Log 'Installation is blocked or readiness is unknown. Continuing with scan only for now, if the configured service permits it.' 'WARN'
    }
    Write-ConsoleSection '2 | ONLINE SCAN AND UPDATE SELECTION'
    Write-Log 'Scanning configured Windows Update service (including optional, non-hidden updates).'
    $script:Stage = 'Searching for applicable updates'
    $scan = $searcher.Search('IsInstalled=0 and IsHidden=0')
    for ($w = 0; $w -lt $scan.Warnings.Count; $w++) {
        $warning = $scan.Warnings.Item($w)
        Write-Log ('WUA search warning: context={0}; HRESULT={1}; {2}' -f $warning.Context, (Format-HResult $warning.HResult), $warning.Message) 'WARN'
        Write-HResultDetail $warning.HResult
    }
    if ([int]$scan.ResultCode -ne 2) {
        throw ('Scan did not fully succeed: {0} ({1}). See preceding WUA warnings.' -f (Get-ResultName $scan.ResultCode), $scan.ResultCode)
    }
    $script:Stage = 'Classifying updates'
    $script:PolicySnapshot=Get-WindowsUpdatePolicySnapshot
    foreach($err in $script:PolicySnapshot.Errors){Write-Log ('Policy read error: '+$err) 'WARN'}
    $selected = @()
    for ($i = 0; $i -lt $scan.Updates.Count; $i++) {
        $update = $scan.Updates.Item($i)
        $kind = Get-UpdateKind $update
        $include = switch ($Mode) {
            'All'         { $kind -in @('Software','DriverFirmware') }
            'Software'    { $kind -eq 'Software' }
            'SoftwareAndDrivers' { $kind -in @('Software','DriverFirmware') }
            'DriversOnly' { $kind -eq 'DriverFirmware' }
            'FeatureOnly' { $kind -eq 'Feature' }
        }
        if ($kind -eq 'Feature' -and $update.Title -notlike $FeatureTitle) { $include = $false }
        if($include -and $Mode -ne 'FeatureOnly' -and -not (Test-NormalUpdateBundle -Update $update)){
            $include=$false
            Write-Log ('EXCLUDE UPGRADE OR UNVERIFIED BUNDLE: '+$update.Title) 'WARN'
        }
        $policyReason=$null
        if($include){$policyReason=Get-EnginePolicyBlockReason -Update $update -Kind $kind -Policy $script:PolicySnapshot -Stage 'Selection'}
        if($policyReason){$include=$false}
        $metadata=Get-UpdateDiagnosticMetadata -Update $update -Kind $kind
        if($kind -eq 'DriverFirmware'){
            Write-Log ('DRIVER METADATA: {0}; UpdateID={1}; Revision={2}; HardwareID={3}; CanRequestUserInput={4}; RebootBehavior={5}' -f $update.Title,$update.Identity.UpdateID,$update.Identity.RevisionNumber,$metadata.DriverHardwareID,(Format-ConsoleBoolean $metadata.CanRequestUserInput),$metadata.RebootBehavior)
        }
        $script:UpdateInventory.Add([pscustomobject]@{ Title=[string]$update.Title; Kind=$kind; Selected=[bool]$include; UpdateId=[string]$update.Identity.UpdateID; RevisionNumber=[int]$update.Identity.RevisionNumber; DriverHardwareID=$metadata.DriverHardwareID; CanRequestUserInput=$metadata.CanRequestUserInput; RebootBehavior=$metadata.RebootBehavior; Outcome=$(if ($policyReason) {'Deferred by policy'} elseif ($include) {'Selected'} else {'Excluded'}); PolicyReason=$policyReason; OverrideAvailable=[bool]$script:PolicyOverrideAvailability[([string]$update.Identity.UpdateID)+'|'+([string]$update.Identity.RevisionNumber)]; ResultCode=$null; HResult=$null; RebootRequired=$null })
        if ($include) {
            $selected += [pscustomobject]@{
                Update = $update; Title = [string]$update.Title; Kind = $kind
                Exclusive = ([int]$update.InstallationBehavior.Impact -eq 2)
                CanRequestUserInput = $metadata.CanRequestUserInput
            }
            Write-Log ('SELECT [{0}] {1}' -f $kind, $update.Title)
        } elseif($policyReason){
            Write-Log ('POLICY DEFER [{0}] {1}: {2}' -f $kind,$update.Title,$policyReason) 'WARN'
        } else {
            Write-Log ('EXCLUDE [{0}] {1}' -f $kind, $update.Title)
        }
    }
    Write-Log ('Scan complete. Offered={0}; Selected={1}; Excluded={2}' -f $scan.Updates.Count, $selected.Count, ($scan.Updates.Count - $selected.Count))
    $scanCompleted = $true
    $features = @($selected | Where-Object { $_.Kind -eq 'Feature' })
    if ($features.Count -gt 1) {
        Write-Log 'Multiple feature updates selected. Specify -FeatureTitle to select only one before installing.' 'WARN'
    }
    $script:Stage = 'Post-scan installation readiness'
    $canInstall = $false
    try {
        $canInstall = Test-UpdateInstallReady -Session $session -Context 'Post-scan'
    } catch {
        $script:InstallBlockedReason = 'Cannot verify WUA installer readiness. No installation attempted.'
        Write-ErrorDetail -Record $_ -Context $script:Stage
        if (-not $ScanOnly) { $script:RunError = $true }
    }
    if ($ScanOnly) {
        Write-Log 'Scan only; no downloads or installations performed.'
    } elseif ($selected.Count -eq 0) {
        Write-Log ('No eligible updates matching this variant. Policy-deferred: {0}' -f @($script:UpdateInventory | Where-Object {$_.PolicyReason}).Count)
    } elseif (-not $canInstall -or $script:RebootRequired) {
        if (-not $script:InstallBlockedReason) { $script:InstallBlockedReason = 'A WUA reboot was detected earlier in this run. Restart and rerun.' }
        Write-Log ('Deferring {0} selected update(s): {1}' -f $selected.Count, $script:InstallBlockedReason) 'WARN'
        if (-not $script:RebootRequired) { $script:RunError = $true }
    } elseif ($features.Count -gt 1) {
        $script:InstallBlockedReason = 'Multiple feature updates selected; narrow the selection with -FeatureTitle.'
        throw $script:InstallBlockedReason
    } else {
        Write-ConsoleSection '3 | DOWNLOAD AND INSTALL'
        # Group ordinary updates by kind; never mix exclusive or feature upgrades.
        foreach ($kind in @('Software','OtherUpgrade','DriverFirmware','Feature')) {
            if ($script:RebootRequired -or $script:InstallBlockedReason) { break }
            $group = @($selected | Where-Object { $_.Kind -eq $kind })
            if ($group.Count -eq 0) { continue }
            $normal = @($group | Where-Object { -not $_.Exclusive -and $_.Kind -ne 'Feature' })
            $exclusive = @($group | Where-Object { $_.Exclusive -or $_.Kind -eq 'Feature' })
            if ($normal.Count -gt 0) { Install-UpdateBatch -Session $session -Entries $normal -Name $kind }
            foreach ($entry in $exclusive) {
                if ($script:RebootRequired -or $script:InstallBlockedReason) { break }
                Install-UpdateBatch -Session $session -Entries @($entry) -Name ($kind + '-Individual')
            }
        }
        $script:RebootRequired = $script:RebootRequired -or [bool]$systemInfo.RebootRequired
    }
    $script:Stage = if ($script:InstallBlockedReason -and -not $ScanOnly -and $selected.Count -gt 0) { 'Installation deferred' } else { 'Completed' }
} catch {
    $script:RunError = $true
    Write-ErrorDetail -Record $_ -Context $script:Stage
} finally {
    if ($script:RunError -or $script:Failed -gt 0 -or $script:Skipped -gt 0) {
        Write-RecentUpdateEvents
    }
    # Refresh reboot status best-effort, including after an exception.
    try {
        if ($null -ne $systemInfo) {
            $script:WuaRebootPending = [bool]$systemInfo.RebootRequired
            $script:RebootRequired = $script:RebootRequired -or $script:WuaRebootPending
        }
    } catch {
        Write-Log ('Unable to refresh reboot status: {0}' -f $_.Exception.Message) 'WARN'
    }
    if(-not $ScanOnly -and $script:UpdateDisablePreInstall){
        $script:UpdateDisableRestoration=Restore-WindowsUpdateDisableSettings -Repair $script:UpdateDisablePreInstall
        foreach($item in $script:UpdateDisableRestoration.Restored){Write-Log ('Restored update setting: '+$item)}
        foreach($err in $script:UpdateDisableRestoration.Errors){$script:RunError=$true;Write-Log ('Registry restoration error: '+$err) 'ERROR'}
    }
    Write-ConsoleSection '4 | UPDATE PROCESSING RESULTS (BEFORE REBOOT DECISION)'
    $remaining = [Math]::Max(0, $selected.Count - $script:Installed - $script:Failed - $script:Skipped)
    if ($script:InstallBlockedReason) { Write-Log ('Installation readiness/blocker: {0}' -f $script:InstallBlockedReason) 'WARN' }
    if ($script:RebootAdvisory) {
        Write-Log ('Initial registry reboot indicators: {0}' -f ($script:PendingRebootIndicators -join '; ')) 'WARN'
        if (-not $script:RebootRequired) { Write-Log 'A restart may still be advisable for registry indicators; WUA did not confirm a required reboot.' 'WARN' }
    }
    Write-Log ('SUMMARY ScanCompleted={0}; Selected={1}; Installed={2}; Failed={3}; Skipped={4}; NotAttemptedOrUnconfirmed={5}; RebootRequired={6}' -f $scanCompleted, $selected.Count, $script:Installed, $script:Failed, $script:Skipped, $remaining, $script:RebootRequired)
    if ($script:RebootRequired) {
        Write-Log 'Restart required; no restart initiated. Rerun afterward to check remaining/newly applicable updates.' 'WARN'
    }
    if ($script:LogFile) { Write-Log ('Log file: {0}' -f $script:LogFile) }
    if ($script:LogFailed) { Write-Log 'Persistent logging failed or is incomplete; retain the console output.' 'WARN' }
    $statusCode = Get-PatchStatusCode
    switch ($statusCode) {
        1    { Write-Log 'COMPLETED WITH ERRORS OR INCOMPLETE UPDATES - review the details above.' 'ERROR' }
        3010 { Write-Log 'COMPLETED - restart required.' 'WARN' }
        0    { Write-Log 'COMPLETED SUCCESSFULLY.' }
    }
    # A final logging failure must also be reflected in the returned status.
    if ($script:LogFailed) { $statusCode = 1 }
    [void](Save-PatchReport -Phase 'UpdateWorkFinished')
}
Write-ConsoleSection '5 | USER SESSIONS AND RESTART ASSESSMENT'
try {
    $script:PendingRebootIndicators = @(Get-PendingRebootIndicators)
    $script:RebootAdvisory = ($script:PendingRebootIndicators.Count -gt 0)
    Invoke-RebootAssessment
} catch {
    $script:RunError = $true
    $script:RestartDecision = 'RebootAssessmentError'
    Write-ErrorDetail -Record $_ -Context 'Final reboot assessment or restart request'
} finally {
    Write-Log ('Final restart decision: {0}' -f $script:RestartDecision)
    Write-Log ('JSON report: {0}' -f $script:JsonFile)
    [void](Save-PatchReport -Phase 'Completed')
}
$statusCode = Get-PatchStatusCode
$result = New-PatchReport -Phase 'Completed'
Show-PatchSummary
if ($PauseOnCompletion -and -not $ExitWithCode -and -not $script:RestartRequested) {
    try {
        Write-Host 'Acknowledge completion (y/N); Y or N only. No valid input in 30 seconds closes the prompt.'
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while($timer.Elapsed.TotalSeconds -lt 30){
            if([Console]::KeyAvailable){
                $key=[Console]::ReadKey($true)
                if($key.KeyChar -in @('y','Y','n','N')){break}
                Write-Host 'Invalid input ignored. Press Y or N.' -ForegroundColor Yellow
            }
            Start-Sleep -Milliseconds 100
        }
    }
    catch { Write-Log ('Pause unavailable: {0}' -f $_.Exception.Message) 'WARN' }
}
# Preserve existing structured output for callers; display summary above is host-only.
$result | Select-Object -Property Computer,Mode,ScanOnly,ScanCompleted,Selected,Installed,Failed,Skipped,FailedOrSkipped,NotAttemptedOrUnconfirmed,RebootRequired,RestartDecision,RestartRequested,StatusCode,JsonFile,JsonFailed,LogFile,LogFailed,InstallBlockedReason,UpdateInventory,PolicyDeferred,PolicySnapshot,DeferralOverride,DeferralOverrideReasons,UpdateDisablePreInstall,UpdateDisableRestoration
if ($ExitWithCode) { exit $statusCode }
