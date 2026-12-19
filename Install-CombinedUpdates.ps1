#Requires -Version 5.1
<#
.SYNOPSIS
    Audits and updates Windows and Microsoft Office, then optionally offers an evening restart.
.DESCRIPTION
    Main controller for separate audit, Office, and Windows Update engines.
    RunMode Fast, Force, and Feature are unattended; Interactive is the default.
    Run locally, elevated, in 64-bit Windows PowerShell 5.1 or as SYSTEM.
    Temporary AC power and session checks/signout precede the audit; then approve updates.
    Inactive over 2h after 18:00 or over 12h at any time defaults signout Yes only with verified evidence.
    Select Updates, Updates and Drivers, Drivers/Firmware, Feature Update or Everything.
    Menu timeout selects All non-feature updates. Feature-only selection needs separate explicit Y.
    No recurring countdown lines. Blank or invalid keys never accept an option.
    Deferral override requires two separate red console confirmations, each default No after 30 seconds.
    Office updates are independent of the Windows menu selection.
    Logoff uses the inactivity-based default and a 30-second admin-only cancellation window.
    No script-generated notifications are sent to user sessions. Explicit signout can lose unsaved work.
    Native Windows, Office, and driver UI is outside the script's full control; no notification policy is changed.
    Only one verified interactive session can be logged off; never log off the executing session.
    Office always uses forceappshutdown=false; there is no direct process termination.
    Windows Update and Office Click-to-Run run in isolated PowerShell background jobs.
    Windows uses the configured source and selected mode, and honors reboot boundaries.
    Office respects channel/source/target policy; an open Office app may defer completion.
    Before the audit (except ScanOnly), export the original active plan and inventory all installed
    power plans. Activate a temporary clone: AC sleep/hibernate Never, lid close Do nothing, AC high
    processor performance. Use High Performance template only on battery-free AC systems when available;
    otherwise preserve original DC settings. Restore original plan and remove clone before final reboot prompt.
    Existing plans and global hibernation capability are not edited.
    After patch attempts, schedules one non-forced restart at 20:00:30 local or at least 30 seconds
    later if it is already after 20:00:30. If that would cross midnight, schedules the next evening.
    Reboot is scheduled only with affirmative Windows restart evidence AND explicit administrator approval.
    After workers, cleanup, summary and saved reports, the final console prompt defaults to No after 300 seconds.
    Approved update runs cancel any previous task of this workflow before starting; no response creates no task.
    Installed updates or an Office application restart alone do not justify a Windows reboot.
    Force mode requests an immediate non-forced restart only for affirmative update restart evidence
    or a nonempty PendingFileRenameOperations / PendingFileRenameOperations2 value.
    Recheck evidence and boot identity at task execution. No daytime catch-up or forced app closure.
    The scheduled action skips if WUA is busy or the combined workflow is still active.
    Group Policy, critical battery thresholds, firmware and Modern Standby may override power settings.
    Logs and reports default to C:\UpdateLogs. Backs up and removes allowlisted update-disabling values;
    preserves update source, deferrals, target release, MDM ownership and restart policies. Never exits the calling console.
.PARAMETER ScanOnly
    Audit only, no prompts, no power changes, no update or restart.
.PARAMETER FeatureTitle
    Wildcard filter for choosing a feature upgrade if more than one is offered.
.PARAMETER OfficeTimeoutMinutes
    Maximum observation time for Office; a timeout does not stop Office servicing.
.PARAMETER NoSignOutPrompt
    Skip the optional signout question for unattended runs.
.PARAMETER NoScheduledReboot
    Suppress the final reboot question. Approved maintenance runs still cancel any previous task of this workflow.
.PARAMETER LogDirectory
    Directory for every worker report and the combined log (default C:\UpdateLogs).
.PARAMETER ScriptDirectory
    Directory containing the worker scripts; defaults to the main script directory.
.PARAMETER ScriptBaseUri
    Optional HTTPS base URL for downloading all dependencies into a private staging directory.
    Prefer a commit-pinned raw URL from a trusted repository. No authentication secrets are embedded.
    Do not combine with ScriptDirectory.
.NOTES
    Version 2.0.15. Test on a representative workstation before fleet deployment.
#>
[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [ValidateSet('Interactive','Fast','Force','Feature')][string]$RunMode='Interactive',
    [string]$FeatureTitle='*',
    [ValidateRange(1,120)][int]$OfficeTimeoutMinutes=30,
    [switch]$NoSignOutPrompt,
    [switch]$NoScheduledReboot,
    [string]$LogDirectory='C:\UpdateLogs',
    [string]$ScriptDirectory=$PSScriptRoot,
    [uri]$ScriptBaseUri
)
$ErrorActionPreference='Stop'
if($ScanOnly -and $RunMode -ne 'Interactive'){throw '-ScanOnly cannot be combined with an unattended RunMode.'}
if($RunMode -eq 'Force' -and $NoScheduledReboot){throw '-NoScheduledReboot conflicts with Force mode.'}
$compact=$RunMode -ne 'Interactive'
$stamp='{0:yyyyMMdd-HHmmss-fff}-{1}' -f (Get-Date),$PID
$logDir=$LogDirectory
$logPath=Join-Path $logDir "CombinedUpdates-$stamp.log"
$jsonPath=Join-Path $logDir "CombinedUpdates-$stamp.json"
$taskName='CombinedUpdates-EveningRestart'
$state=[ordered]@{
    Computer=$env:COMPUTERNAME; Version='2.0.15'; RunMode=$RunMode; StartedLocal=(Get-Date).ToString('o')
    Audit=$null; UpdateApproved=$false; WindowsMode=$null; SignOut='NotRequested'; PowerChanges=@()
    DeferralOverride=$false; DeferralOverrideFirstApproved=$false; DeferralOverrideSecondApproved=$false
    SessionAssessment=$null; SignOutDefaultYes=$false; FeatureUpdateApproved=$false
    UpdateDisablePreAudit=$null; UpdateDisableRestoration=$null
    PowerSnapshotFile=$null; PowerBackupFile=$null; OriginalPowerScheme=$null; TemporaryPowerScheme=$null
    PowerRestoration='NotNeeded'; PowerRestoredLocal=$null
    Windows=$null; Office=$null; Errors=@(); Reboot='NotScheduled'; RebootAtLocal=$null
    RebootEvidence=@(); RebootCheckErrors=@(); WindowsUpdateRequestedRestart=$false; RebootBootMarker=$null
    LogFile=$logPath; JsonFile=$jsonPath; CompletedLocal=$null; RebootDecisionLocal=$null; PriorRebootTaskCancelled=$false
}
$results=@{}
$jobs=@{}
$mutex=$null
$owned=$false
$maintenanceFinalized=$false
$priorTaskClear=$false
$stagingDirectory=$null
$script:maintenancePowerSnapshot=$null
$script:dependencyPaths=@{}
$script:TimedChoiceTimedOut=$false
$script:ExplicitScriptDirectory=$PSBoundParameters.ContainsKey('ScriptDirectory')

function Write-RunLine {
    param([string]$Message,[string]$Level='INFO',[string]$Source='MAIN',[switch]$CompactVisible)
    $line='{0:yyyy-MM-dd HH:mm:ss} [{1,-7}] [{2,-7}] {3}' -f (Get-Date),$Source,$Level,$Message
    $color=switch($Level){'ERROR'{'Red'} 'ALERT'{'Red'} 'WARN'{'Yellow'} 'OK'{'Green'} default{'Gray'}}
    if(-not $compact -or $CompactVisible -or ($Source -eq 'MAIN' -and $Level -eq 'ERROR')){Write-Host $line -ForegroundColor $color}
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8 -ErrorAction Stop
}
function Add-RunError {
    param([string]$Message)
    $state.Errors+= $Message
    Write-RunLine $Message ERROR
}
function Save-CombinedReport {
    $state | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding UTF8 -ErrorAction Stop
}
function Clear-PromptInput {
    # Require a quiet input buffer before a new question, especially the second override.
    # This discards queued keys, pasted input and ordinary key-repeat from the previous question.
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $quiet=[Diagnostics.Stopwatch]::StartNew()
    try{
        while($timer.Elapsed.TotalSeconds -lt 3){
            if([Console]::KeyAvailable){[void][Console]::ReadKey($true);$quiet.Restart()}
            elseif($quiet.ElapsedMilliseconds -ge 750){return $true}
            Start-Sleep -Milliseconds 50
        }
    }catch{return $false}
    return $false
}
function Read-TimedChoice {
    param([string]$Question,[bool]$DefaultYes,[int]$Seconds=30,[switch]$RedWarning,[switch]$RequireConsoleForYes)
    $script:TimedChoiceTimedOut=$false
    $consoleAvailable=Clear-PromptInput
    $level=if($RedWarning){'ALERT'}else{'INFO'}
    $default=if($DefaultYes){'Yes'}else{'No'}
    Write-RunLine "$Question | Default: $default after $Seconds seconds. Press Y or N only." $level
    if(-not $consoleAvailable -and $RequireConsoleForYes){
        Write-RunLine 'Console input unavailable; signout not approved.' WARN;return $false
    }
    if(-not $consoleAvailable){Write-RunLine "Console input unavailable; waiting for timeout default $default." WARN}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while($timer.Elapsed.TotalSeconds -lt $Seconds){
        if($consoleAvailable){
            try{
                if([Console]::KeyAvailable){
                    $key=[Console]::ReadKey($true)
                    if($key.KeyChar -in @('y','Y')){Write-RunLine 'Operator selected Yes.';return $true}
                    if($key.KeyChar -in @('n','N')){Write-RunLine 'Operator selected No.';return $false}
                    # Ignore invalid keys without scrolling or restarting the timeout.
                }
            }catch{
                $consoleAvailable=$false
                if($RequireConsoleForYes){Write-RunLine 'Console input lost; signout not approved.' WARN;return $false}
                Write-RunLine "Console input lost; timeout default remains $default." WARN
            }
        }
        Start-Sleep -Milliseconds 100
    }
    $script:TimedChoiceTimedOut=$true
    Write-RunLine "No valid response: using timeout default $default."
    return $DefaultYes
}
function Initialize-Dependencies {
    $required=@(
        'Get-MissingWindowsUpdates.ps1',
        'Install-OfficeUpdates.ps1',
        'Invoke-WindowsUpdateEngine.ps1',
        'Get-InteractiveSessionSnapshot.ps1',
        'Get-WindowsUpdatePolicy.ps1'
    )
    if($ScriptBaseUri){
        if(-not $ScriptBaseUri.IsAbsoluteUri -or $ScriptBaseUri.Scheme -ne 'https' -or $ScriptBaseUri.UserInfo -or $ScriptBaseUri.Query -or $ScriptBaseUri.Fragment){
            throw 'ScriptBaseUri must be an absolute HTTPS directory URL without credentials, query, or fragment.'
        }
        if($script:ExplicitScriptDirectory){throw 'Specify ScriptDirectory or ScriptBaseUri, not both.'}
        $privateRoot=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
        if(-not $privateRoot){throw 'Private local staging directory unavailable.'}
        $script:stagingDirectory=Join-Path $privateRoot ('UpdateScripts-'+[guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($script:stagingDirectory)
        # Restrict downloaded executable scripts to the running identity and SYSTEM.
        $acl=New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true,$false)
        foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))){
            $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $script:stagingDirectory -AclObject $acl -ErrorAction Stop
        $root=$script:stagingDirectory
        $base=$ScriptBaseUri.AbsoluteUri.TrimEnd('/')+'/'
        foreach($name in $required){
            $url=$base+[uri]::EscapeDataString($name)
            Write-RunLine "Downloading dependency: $name"
            Invoke-WebRequest -Uri $url -UseBasicParsing -MaximumRedirection 0 -OutFile (Join-Path $root $name) -ErrorAction Stop
        }
    }else{
        if(-not $ScriptDirectory){throw 'No script directory. Run the main file from disk, or supply ScriptDirectory or ScriptBaseUri.'}
        $root=(Resolve-Path -LiteralPath $ScriptDirectory -ErrorAction Stop).ProviderPath
    }
    foreach($name in $required){
        $path=Join-Path $root $name
        if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw "Required dependency is missing: $path"}
        $tokens=$null;$parseErrors=$null
        $null=[System.Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$parseErrors)
        if($parseErrors.Count){throw ("Dependency syntax error in {0}: {1}" -f $name,($parseErrors.Message -join '; '))}
        $script:dependencyPaths[$name]=$path
        Write-RunLine "Dependency ready: $name"
    }
}
function Read-WindowsMode {
    $available=Clear-PromptInput
    Write-RunLine 'WINDOWS UPDATE SELECTION (Office will update independently)'
    Write-RunLine '  [1] Updates - normal/security/software updates only'
    Write-RunLine '  [2] Updates and Drivers - same non-feature scope as option 5'
    Write-RunLine '  [3] Drivers/Firmware only'
    Write-RunLine '  [4] Feature Update only (separate confirmation required)'
    Write-RunLine '  [5] All updates (default) - software, drivers and firmware; NO feature upgrades'
    Write-RunLine 'Select 1, 2, 3, 4, or 5. No valid response after 30 seconds selects All non-feature updates.'
    $timer=[Diagnostics.Stopwatch]::StartNew()
    if(-not $available){Write-RunLine 'Console input unavailable; waiting for All non-feature updates timeout default.' WARN}
    while($timer.Elapsed.TotalSeconds -lt 30){
        if($available){
            try{
                if([Console]::KeyAvailable){
                    $key=[Console]::ReadKey($true)
                    switch($key.KeyChar){
                        '1' {return 'Software'}
                        '2' {return 'SoftwareAndDrivers'}
                        '3' {return 'DriversOnly'}
                        '4' {return 'FeatureOnly'}
                        '5' {return 'All'}
                        default {}
                    }
                }
            }catch{$available=$false;Write-RunLine 'Console input lost; timeout default remains All non-feature updates.' WARN}
        }
        Start-Sleep -Milliseconds 100
    }
    Write-RunLine 'No valid response: All non-feature updates selected by timeout.'
    return 'All'
}
function Request-DeferralOverride {
    $state.DeferralOverride=$false
    $state.DeferralOverrideFirstApproved=$false
    $state.DeferralOverrideSecondApproved=$false
    if(Read-TimedChoice 'OVERRIDE: Do you want to install updates that are intentionally deferred? (N/y)' $false 30 -RedWarning){
        $state.DeferralOverrideFirstApproved=$true
        if(Read-TimedChoice 'Are you sure? (N/y)' $false 30 -RedWarning){
            $state.DeferralOverrideSecondApproved=$true
            $state.DeferralOverride=$true
            Write-RunLine 'OVERRIDE APPROVED: known pause/deferral timing safeguards may be bypassed for updates already offered by WUA. Native policy and other restrictions remain in force.' ALERT
        }
    }
    if(-not $state.DeferralOverride){Write-RunLine 'Deferral override not approved. Existing pause and deferral safeguards remain enforced.' OK}
    Save-CombinedReport
}
function Start-Worker {
    param([string]$Name,[string]$WorkerPath,[hashtable]$Options)
    if(-not (Test-Path -LiteralPath $WorkerPath -PathType Leaf)){throw "Worker missing: $WorkerPath"}
    Write-RunLine "Starting $Name worker: $WorkerPath"
    $job=Start-Job -Name ("Updates-$Name-$stamp") -ScriptBlock {
        param([string]$Path,[hashtable]$Arguments)
        $ErrorActionPreference='Stop'
        & $Path @Arguments
    } -ArgumentList $WorkerPath,$Options -ErrorAction Stop
    $jobs[$Name]=$job
}

function Receive-Worker {
    param([string]$Name)
    $job=$jobs[$Name]
    foreach($item in @(Receive-Job -Job $job -ErrorAction Continue -InformationAction Continue *>&1)){
        if($null -eq $item){continue}
        if($item.PSObject.Properties['StatusCode'] -or $item.PSObject.Properties['AuditResult']){
            $results[$Name]=$item
            continue
        }
        $level=if($item -is [System.Management.Automation.ErrorRecord]){'ERROR'}elseif($item -is [System.Management.Automation.WarningRecord]){'WARN'}else{'INFO'}
        if($item -is [System.Management.Automation.InformationRecord]){
            $message=[string]$item.MessageData
        }else{
            $message=($item | Out-String -Width 240).TrimEnd()
        }
        if($message -match '\[WU DISABLED\]'){$level='ALERT'}
        if($message){
            $show=$compact -and $Name -eq 'Windows' -and $message -match 'Installing update:|Installed:|Installation failed/incomplete:|Download failed/incomplete:|Installation not started:|Download not started:|Installation unconfirmed:|Download unconfirmed:|ERROR during Installing batch|ERROR during Downloading batch|Preparing update:|Registry restoration error:'
            Write-RunLine $message $level $Name -CompactVisible:$show
        }
    }
}
function Wait-Workers {
    param([string[]]$Names)
    $pending=@($Names)
    $lastHeartbeat=Get-Date
    while($pending.Count){
        foreach($name in @($pending)){
            Receive-Worker $name
            $job=$jobs[$name]
            if($job.State -in @('Completed','Failed','Stopped','Disconnected')){
                Receive-Worker $name
                if($job.State -ne 'Completed'){
                    $reason=$job.ChildJobs[0].JobStateInfo.Reason
                    Add-RunError "$name worker ended $($job.State): $reason"
                }
                if(-not $results.ContainsKey($name)){Add-RunError "$name worker returned no structured result; completion is unverified."}
                Remove-Job -Job $job -ErrorAction SilentlyContinue
                $jobs.Remove($name)
                $pending=@($pending | Where-Object {$_ -ne $name})
                Write-RunLine "$name worker finished."
            }
        }
        if(((Get-Date)-$lastHeartbeat).TotalSeconds -ge 60 -and $pending.Count){
            Write-RunLine ("Still running: "+($pending -join ', '))
            $lastHeartbeat=Get-Date
        }
        if($pending.Count){Start-Sleep -Seconds 2}
    }
}

# Interactive session inventory is imported from the shared WTS helper at runtime.

function Get-SessionKey {
    param($Session)
    return ('{0}|{1}|{2}|{3}' -f $Session.Id,$Session.Domain,$Session.User,$Session.LogonFileTime)
}
function Invoke-OptionalSignOut {
    try{$assessment=Get-MaintenanceSessionAssessment;$state.SessionAssessment=$assessment;$sessions=@($assessment.Sessions)}
    catch{$state.SignOut='SessionCheckFailed';Write-RunLine ("Cannot verify user sessions; no signout: "+$_.Exception.Message) WARN;return}
    if(-not $sessions.Count){$state.SignOut='NoUsers';Write-RunLine 'No interactive user sessions detected.' OK;return}
    foreach($s in $sessions){
        $away=if($s.AwayMinutes -ge 0){'{0:N1} hours' -f ($s.AwayMinutes/60)}else{'unknown'}
        Write-RunLine ("Session {0}\{1} | {2}/{3} | away {4} | {5}" -f $s.Domain,$s.User,$s.StateName,$s.LockName,$away,$s.ActivityBasis)
    }
    if($ScanOnly -or $NoSignOutPrompt -or $RunMode -in @('Fast','Feature')){$state.SignOut='PromptSuppressed';return}
    if($assessment.Conflicts.Count){$state.SignOut='ConflictingSessionEvidence';Write-RunLine ('Session inventory conflict; no signout: '+($assessment.Conflicts -join '; ')) WARN;return}
    if($sessions.Count -ne 1){$state.SignOut='MultipleSessions';Write-RunLine 'Multiple sessions detected; no automatic selection or bulk signout.' WARN;return}
    $target=$sessions[0]
    if($target.Id -eq (Get-Process -Id $PID).SessionId -or $target.LogonFileTime -le 0){$state.SignOut='ExecutingSessionOrUnverifiedIdentity';Write-RunLine 'Cannot safely sign out executing or unverified session. Use a SYSTEM/RMM console.' WARN;return}
    if($RunMode -eq 'Force'){
        if(-not $target.Confirmed -or $target.AwayMinutes -le 240){$state.SignOut='ForceInactivityNotVerified';return}
        $approvedKey=Get-SessionKey $target
        # Verify identity and inactivity again immediately before logoff.
        $fresh=Get-MaintenanceSessionAssessment;$current=@($fresh.Sessions)
        if($fresh.Conflicts.Count -or $current.Count -ne 1 -or (Get-SessionKey $current[0]) -ne $approvedKey){$state.SignOut='SessionChanged';return}
        $s=$current[0]
        if(-not $s.Confirmed -or $s.AwayMinutes -le 240 -or $s.State -ne $target.State -or $s.LockFlag -ne $target.LockFlag -or $s.ConnectFileTime -ne $target.ConnectFileTime -or $s.DisconnectFileTime -ne $target.DisconnectFileTime -or $s.LastInputFileTime -ne $target.LastInputFileTime){$state.SignOut='ActivityChanged';return}
        Write-RunLine ('Force signout: '+$target.User+' (verified >4h away).') WARN -CompactVisible
        $output=& "$env:SystemRoot\System32\logoff.exe" "$($target.Id)" 2>&1
        $code=$LASTEXITCODE
        foreach($line in $output){Write-RunLine ([string]$line)}
        if($code -ne 0){$state.SignOut='LogoffFailed';Add-RunError "logoff.exe returned $code.";return}
        $state.SignOut='LogoffRequested';Start-Sleep -Seconds 5;return
    }
    $defaultYes=[bool]$target.DefaultYes
    $state.SignOutDefaultYes=$defaultYes
    $choice=if($defaultYes){'(Y/n)'}else{'(y/N)'}
    Write-RunLine 'WARNING: Signout occurs before the update audit, sends no user warning, and may lose unsaved work.' WARN
    if(-not (Read-TimedChoice ("Sign out {0}\{1}? {2}" -f $target.Domain,$target.User,$choice) $defaultYes 30 -RequireConsoleForYes)){$state.SignOut='Declined';return}
    $timeoutApproval=$script:TimedChoiceTimedOut
    $approvedKey=Get-SessionKey $target
    Write-RunLine 'Signout approved. 30-second cancellation window; press N or Esc to cancel. No user popup.' WARN
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while($timer.Elapsed.TotalSeconds -lt 30){
        try{
            if([Console]::KeyAvailable){
                $key=[Console]::ReadKey($true)
                if($key.Key -in @('N','Escape')){$state.SignOut='Cancelled';Write-RunLine 'Signout cancelled by technician.' WARN;return}
            }
        }catch{$state.SignOut='CancellationInputLost';Write-RunLine 'Cancellation input unavailable; signout cancelled.' WARN;return}
        Start-Sleep -Milliseconds 250
    }
    try{$fresh=Get-MaintenanceSessionAssessment;$current=@($fresh.Sessions)}
    catch{$state.SignOut='FinalSessionCheckFailed';Write-RunLine 'Final session check failed; signout cancelled.' WARN;return}
    if($fresh.Conflicts.Count -or $current.Count -ne 1 -or (Get-SessionKey $current[0]) -ne $approvedKey){
        $state.SignOut='SessionChanged';Write-RunLine 'Session identity or inventory changed; signout cancelled.' WARN;return
    }
    $s=$current[0]
    if($s.State -ne $target.State -or $s.LockFlag -ne $target.LockFlag -or $s.ConnectFileTime -ne $target.ConnectFileTime -or $s.DisconnectFileTime -ne $target.DisconnectFileTime -or $s.LastInputFileTime -ne $target.LastInputFileTime -or ($timeoutApproval -and -not $s.DefaultYes)){
        $state.SignOut='ActivityChanged';Write-RunLine 'Session activity/state changed or timeout eligibility no longer verified; signout cancelled.' WARN;return
    }
    $output=& "$env:SystemRoot\System32\logoff.exe" "$($target.Id)" 2>&1
    $code=$LASTEXITCODE
    foreach($line in $output){Write-RunLine ([string]$line)}
    if($code -ne 0){$state.SignOut='LogoffFailed';Add-RunError "logoff.exe returned $code.";return}
    $state.SignOut='LogoffRequested'
    Start-Sleep -Seconds 5
    try{
        if(@(Get-InteractiveSessionSnapshot).Count -eq 0){$state.SignOut='NoUsersAfterLogoff';Write-RunLine 'Signout verified; no interactive sessions remain.' OK}
        else{Write-RunLine 'A user session remains or a new user logged on. Office remains non-forced.' WARN}
    }catch{Write-RunLine 'Post-signout session verification unavailable.' WARN}
}

function Invoke-MaintenancePowerCfg {
    param([string[]]$Arguments)
    $ErrorActionPreference='Continue'
    $out=& "$env:SystemRoot\System32\powercfg.exe" @Arguments 2>&1
    $code=$LASTEXITCODE
    [pscustomobject]@{ExitCode=$code;Text=(@($out|ForEach-Object{[string]$_}) -join [Environment]::NewLine)}
}
function Get-MaintenanceActiveScheme {
    $r=Invoke-MaintenancePowerCfg -Arguments @('/getactivescheme')
    $id=[regex]::Match($r.Text,'(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b').Value
    if($r.ExitCode -ne 0 -or -not $id){throw "Cannot identify active power scheme: $($r.Text)"}
    return $id.ToLowerInvariant()
}
function Set-MaintenanceACPower {
    Write-RunLine 'POWER SNAPSHOT: Capturing original power settings before changing anything.'
    $original=Get-MaintenanceActiveScheme
    $list=Invoke-MaintenancePowerCfg -Arguments @('/list')
    if($list.ExitCode -ne 0){throw "Power plan enumeration failed: $($list.Text)"}
    $ids=@([regex]::Matches($list.Text,'(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b')|ForEach-Object{$_.Value.ToLowerInvariant()}|Sort-Object -Unique)
    if($original -notin $ids){throw 'Active scheme absent from plan inventory.'}
    $inventory=@()
    foreach($id in $ids){
        $query=Invoke-MaintenancePowerCfg -Arguments @('/qh',$id)
        if($query.ExitCode -ne 0){throw "Cannot capture power plan settings for $id : $($query.Text)"}
        $inventory+=[pscustomobject]@{Scheme=$id;Settings=$query.Text}
    }
    $sleep=Invoke-MaintenancePowerCfg -Arguments @('/a')
    $requests=Invoke-MaintenancePowerCfg -Arguments @('/requests')
    $source=$original
    $high='8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    try{
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        $status=[System.Windows.Forms.SystemInformation]::PowerStatus
        $noBattery=($status.BatteryChargeStatus -ne [System.Windows.Forms.BatteryChargeStatus]::Unknown -and ($status.BatteryChargeStatus -band [System.Windows.Forms.BatteryChargeStatus]::NoSystemBattery))
        if($noBattery -and $status.PowerLineStatus -eq [System.Windows.Forms.PowerLineStatus]::Online -and $high -in $ids){$source=$high}
        if($status.PowerLineStatus -ne [System.Windows.Forms.PowerLineStatus]::Online){Write-RunLine 'AC power not confirmed. Battery settings remain unchanged; connect AC for maintenance.' WARN}
    }catch{Write-RunLine ('Power source unavailable; cloning original plan: '+$_.Exception.Message) WARN}
    $temporary=[guid]::NewGuid().ToString()
    $snapshotPath=Join-Path $logDir "PowerSnapshot-$stamp.json"
    $backupPath=Join-Path $logDir "PowerSnapshot-$stamp.pow"
    $export=Invoke-MaintenancePowerCfg -Arguments @('/export',$backupPath,$original)
    if($export.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $backupPath -PathType Leaf) -or (Get-Item -LiteralPath $backupPath -ErrorAction Stop).Length -le 0){throw "Original plan export failed. No plan changed: $($export.Text)"}
    $snapshot=[pscustomobject][ordered]@{
        Computer=$env:COMPUTERNAME;CapturedLocal=(Get-Date).ToString('o')
        OriginalScheme=$original;TemporaryScheme=$temporary;TemplateScheme=$source
        OriginalPlanBackup=$backupPath;PowerPlanList=$list.Text;AllPlanSettings=$inventory
        AvailableSleepStates=$sleep.Text;SleepStateQueryExitCode=$sleep.ExitCode
        InitialPowerRequests=$requests.Text;PowerRequestsQueryExitCode=$requests.ExitCode
        RecoveryInstructions=@("Run elevated: powercfg /setactive $original",
            ('If original plan is missing, first run: powercfg /import "{0}" {1}' -f $backupPath,$original),
            "After verifying original plan active: powercfg /delete $temporary")
    }
    $snapshot | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $snapshotPath -Encoding UTF8 -ErrorAction Stop
    $check=Get-Content -LiteralPath $snapshotPath -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    if($check.OriginalScheme -ne $original -or $check.TemporaryScheme -ne $temporary){throw 'Power snapshot verification failed. No plan changed.'}
    $script:maintenancePowerSnapshot=$snapshot
    $state.PowerSnapshotFile=$snapshotPath;$state.PowerBackupFile=$backupPath
    $state.OriginalPowerScheme=$original;$state.TemporaryPowerScheme=$temporary
    $state.PowerRestoration='Pending'
    Write-RunLine ("Power snapshot saved: "+$snapshotPath) OK
    Write-RunLine ("Original plan export: "+$backupPath) OK
    Save-CombinedReport
    if((Get-MaintenanceActiveScheme) -ne $original){throw 'Active plan changed during snapshot; not applying temporary settings.'}
    $duplicate=Invoke-MaintenancePowerCfg -Arguments @('/duplicatescheme',$source,$temporary)
    if($duplicate.ExitCode -ne 0){throw "Temporary plan creation failed: $($duplicate.Text)"}
    $rename=Invoke-MaintenancePowerCfg -Arguments @('/changename',$temporary,'Temporary Update Maintenance')
    if($rename.ExitCode -ne 0){Write-RunLine ("Could not name temporary scheme: "+$rename.Text) WARN}
    $sleepSubgroup='238c9fa8-0aad-41ed-83f4-97be242c8f20'
    $buttonsSubgroup='4f971e89-eebd-4455-a8de-9e59040e7347'
    $processor='54533251-82be-4824-96c1-47b60b740d00'
    foreach($setting in @(
        @{Label='AC sleep timeout (Never)';Subgroup=$sleepSubgroup;Setting='29f6c1db-86da-48c5-9fdb-f2b67b1f44da';Value=0},
        @{Label='AC hibernate timeout (Never)';Subgroup=$sleepSubgroup;Setting='9d7815a6-7ee4-497e-8888-515a05f02364';Value=0},
        @{Label='AC lid-close action (Do nothing)';Subgroup=$buttonsSubgroup;Setting='5ca83367-6e45-459f-a27b-476b1d01c936';Value=0},
        @{Label='AC maximum processor performance (100%)';Subgroup=$processor;Setting='bc5038f7-23e0-4960-96da-33abaf5935ec';Value=100},
        @{Label='AC minimum processor performance (100%)';Subgroup=$processor;Setting='893dee8e-2bef-41e0-89c6-b55d0929964c';Value=100},
        @{Label='AC energy performance preference (Performance)';Subgroup=$processor;Setting='PERFEPP';Value=0},
        @{Label='AC energy performance preference class 1 (Performance)';Subgroup=$processor;Setting='PERFEPP1';Value=0}
    )){
        $r=Invoke-MaintenancePowerCfg -Arguments @('/setacvalueindex',$temporary,$setting.Subgroup,$setting.Setting,[string]$setting.Value)
        $state.PowerChanges+=[pscustomobject]@{Setting=$setting.Label;Scheme=$temporary;PowerSource='AC';Value=$setting.Value;ExitCode=$r.ExitCode}
        if($r.ExitCode -eq 0){Write-RunLine "$($setting.Label): configured." OK}
        else{Write-RunLine "$($setting.Label): unsupported or failed (exit $($r.ExitCode)): $($r.Text)" WARN}
    }
    if((Get-MaintenanceActiveScheme) -ne $original){throw 'Active plan changed during setup; not replacing the new selection.'}
    $activate=Invoke-MaintenancePowerCfg -Arguments @('/setactive',$temporary)
    if($activate.ExitCode -ne 0 -or (Get-MaintenanceActiveScheme) -ne $temporary){throw "Could not activate temporary plan: $($activate.Text)"}
    $state.PowerRestoration='TemporaryPlanActive'
    Write-RunLine 'Temporary AC maintenance power plan active. Existing plans not modified; original DC settings preserved on battery-capable systems.' OK
    Write-RunLine 'Keep PC plugged in. Policy, firmware, Modern Standby, manual power actions and network outages can still interrupt updates.' WARN
    Save-CombinedReport
}
function Restore-MaintenancePower {
    if(-not $script:maintenancePowerSnapshot){return}
    $trusted=$script:maintenancePowerSnapshot
    try{
        $saved=Get-Content -LiteralPath $state.PowerSnapshotFile -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
        if($saved.Computer -ne $env:COMPUTERNAME -or $saved.OriginalScheme -ne $trusted.OriginalScheme -or $saved.TemporaryScheme -ne $trusted.TemporaryScheme -or $saved.OriginalPlanBackup -ne $trusted.OriginalPlanBackup){throw 'Saved snapshot does not match original record.'}
    }catch{
        Write-RunLine ("Snapshot could not be verified; using original in-memory record: "+$_.Exception.Message) WARN
        $saved=$trusted
    }
    $original=[string]$saved.OriginalScheme
    $temporary=[string]$saved.TemporaryScheme
    $current=Get-MaintenanceActiveScheme
    if($current -eq $temporary){
        $list=Invoke-MaintenancePowerCfg -Arguments @('/list')
        if($list.ExitCode -ne 0){throw "Cannot verify original plan availability: $($list.Text)"}
        if($list.Text -notmatch [regex]::Escape($original)){
            if(-not (Test-Path -LiteralPath $saved.OriginalPlanBackup -PathType Leaf)){throw 'Original plan and export are missing.'}
            $import=Invoke-MaintenancePowerCfg -Arguments @('/import',$saved.OriginalPlanBackup,$original)
            if($import.ExitCode -ne 0){throw "Original plan import failed: $($import.Text)"}
        }
        $restore=Invoke-MaintenancePowerCfg -Arguments @('/setactive',$original)
        if($restore.ExitCode -ne 0 -or (Get-MaintenanceActiveScheme) -ne $original){throw "Original power plan restoration failed: $($restore.Text)"}
        Write-RunLine ("Original power plan restored: "+$original) OK
    }elseif($current -eq $original){Write-RunLine 'Original power plan is already active.' OK}
    else{
        Write-RunLine ("A different plan became active during maintenance ($current); preserving newer selection. Original plan was not modified.") WARN
        $state.PowerRestoration='ExternalPlanPreserved'
    }
    $list=Invoke-MaintenancePowerCfg -Arguments @('/list')
    if($list.ExitCode -ne 0){throw "Cannot verify temporary scheme cleanup: $($list.Text)"}
    if($list.Text -match [regex]::Escape($temporary)){
        if((Get-MaintenanceActiveScheme) -eq $temporary){throw 'Temporary plan remains active; refusing deletion.'}
        $delete=Invoke-MaintenancePowerCfg -Arguments @('/delete',$temporary)
        if($delete.ExitCode -ne 0){throw "Temporary plan deletion failed: $($delete.Text)"}
        $verify=Invoke-MaintenancePowerCfg -Arguments @('/list')
        if($verify.ExitCode -ne 0 -or $verify.Text -match [regex]::Escape($temporary)){throw 'Unable to verify temporary plan removal.'}
        Write-RunLine 'Temporary maintenance power plan removed.' OK
    }
    if($state.PowerRestoration -ne 'ExternalPlanPreserved'){$state.PowerRestoration='Restored'}
    $state.PowerRestoredLocal=(Get-Date).ToString('o')
    Write-RunLine ("Power configuration final status: "+$state.PowerRestoration) OK
    Write-RunLine ("Original snapshot retained: "+$state.PowerSnapshotFile)
}

function Get-RestartEvidence {
    $reasons=@();$errors=@()
    $wu='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
    $cbs='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing'
    $sm='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach($entry in @(
        @{Path=($wu+'\RebootRequired');Label='Windows Update registry RebootRequired'},
        @{Path=($cbs+'\RebootPending');Label='CBS RebootPending'},
        @{Path=($cbs+'\RebootInProgress');Label='CBS RebootInProgress'}
    )){
        try{if(Test-Path -LiteralPath $entry.Path -ErrorAction Stop){$reasons+=$entry.Label}}
        catch{$errors+=($entry.Label+': '+$_.Exception.Message)}
    }
    try{
        $p=Get-ItemProperty -LiteralPath $sm -ErrorAction Stop
        foreach($name in @('PendingFileRenameOperations','PendingFileRenameOperations2')){
            if(@($p.$name | Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_)}).Count){$reasons+=$name}
        }
    }catch{$errors+=('Session Manager: '+$_.Exception.Message)}
    try{
        $p='HKLM:\SOFTWARE\Microsoft\Updates'
        if(Test-Path -LiteralPath $p -ErrorAction Stop){
            $v=(Get-ItemProperty -LiteralPath $p -ErrorAction Stop).UpdateExeVolatile
            if($null -ne $v -and [int]$v -ne 0){$reasons+='UpdateExeVolatile'}
        }
    }catch{$errors+=('UpdateExeVolatile: '+$_.Exception.Message)}
    try{
        $active=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction Stop).ComputerName
        $configured=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction Stop).ComputerName
        if($active -and $configured -and $active -ne $configured){$reasons+='Pending computer rename'}
    }catch{$errors+=('Computer rename: '+$_.Exception.Message)}
    try{
        $netlogon=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon' -ErrorAction Stop
        if($null -ne $netlogon.JoinDomain -or $null -ne $netlogon.AvoidSpnSet){$reasons+='Pending domain join (Netlogon)'}
    }catch{$errors+=('Netlogon: '+$_.Exception.Message)}
    try{
        $system=New-Object -ComObject Microsoft.Update.SystemInfo
        if($system.RebootRequired){$reasons+='Windows Update Agent RebootRequired'}
        $session=New-Object -ComObject Microsoft.Update.Session
        if($session.CreateUpdateInstaller().RebootRequiredBeforeInstallation){$reasons+='Windows Update installer requires reboot before installation'}
    }catch{$errors+=('Windows Update Agent: '+$_.Exception.Message)}
    try{
        if(Get-Service -Name CcmExec -ErrorAction SilentlyContinue){
            $ccm=Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
            if($ccm.ReturnValue -ne 0){$errors+=("Configuration Manager return value: "+$ccm.ReturnValue)}
            elseif($ccm.RebootPending -or $ccm.IsHardRebootPending){$reasons+='Configuration Manager client reboot pending'}
        }
    }catch{$errors+=('Configuration Manager: '+$_.Exception.Message)}
    [pscustomobject]@{Reasons=@($reasons|Sort-Object -Unique);Errors=@($errors)}
}
# Force-specific restart evidence. Keep the interactive restart assessment unchanged.
function Get-ForceRestartEvidence {
    param($WindowsResult)
    $evidence=Get-RestartEvidence
    $triggerReasons=@(
        'Windows Update registry RebootRequired',
        'CBS RebootPending',
        'PendingFileRenameOperations',
        'PendingFileRenameOperations2',
        'Windows Update Agent RebootRequired',
        'Windows Update installer requires reboot before installation',
        'Configuration Manager client reboot pending'
    )
    $reasons=@($evidence.Reasons|Where-Object {$_ -in $triggerReasons})
    $advisories=@($evidence.Reasons|Where-Object {$_ -notin $triggerReasons})
    # The worker's RebootRequired is set only from native WUA readiness,
    # system information or actual installation results, not registry advisories.
    $explicit=@($WindowsResult.UpdateInventory|Where-Object {$_.RebootRequired -eq $true})
    $windowsRequested=($WindowsResult.RebootRequired -eq $true -or $explicit.Count -gt 0)
    if($windowsRequested){$reasons+='Windows Update worker reported a native restart requirement'}
    [pscustomobject]@{
        Reasons=@($reasons|Sort-Object -Unique)
        Errors=@($evidence.Errors)
        AdvisoryOnly=@($advisories)
        WindowsUpdateRequestedRestart=$windowsRequested
    }
}
function Get-BootMarker {
    $boot=(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    if(-not $boot){throw 'LastBootUpTime unavailable.'}
    return ([datetime]$boot).ToUniversalTime().Ticks.ToString([Globalization.CultureInfo]::InvariantCulture)
}
function Clear-PriorWorkflowRestart {
    # Enumerate root tasks with terminating errors; do not confuse denied access with absence.
    $existing=@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object {$_.TaskName -eq $taskName})
    foreach($task in $existing){
        Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
        $state.PriorRebootTaskCancelled=$true
        Write-RunLine 'Cancelled previous combined-workflow reboot task; fresh approval will be required.' WARN
    }
    if(@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object {$_.TaskName -eq $taskName}).Count){
        throw 'Could not verify removal of prior workflow reboot task.'
    }
}
function Set-RestartDecision {
    $evidence=Get-RestartEvidence
    $explicit=@($state.Windows.UpdateInventory | Where-Object {$_.RebootRequired -eq $true})
    $state.RebootEvidence=@($evidence.Reasons)
    $state.RebootCheckErrors=@($evidence.Errors)
    $state.WindowsUpdateRequestedRestart=($explicit.Count -gt 0)
    if($state.WindowsUpdateRequestedRestart){$state.RebootEvidence+= 'Windows Update installation result explicitly requires reboot'}
    foreach($reason in $state.RebootEvidence){Write-RunLine ("Reboot evidence: "+$reason) WARN}
    foreach($err in $state.RebootCheckErrors){Write-RunLine ("Reboot check incomplete: "+$err) WARN}
    $winInstalled=if($state.Windows){[int]$state.Windows.Installed}else{0}
    $officeChanged=($state.Office -and $state.Office.UpdateRequested -and $state.Office.UpdateCompletionVerified -and $state.Office.BeforeBuild -and $state.Office.AfterBuild -and $state.Office.BeforeBuild -ne $state.Office.AfterBuild)
    Write-RunLine ("Reboot assessment: Windows installed={0}; Office build change verified={1}; positive reboot evidence={2}" -f $winInstalled,[bool]$officeChanged,$state.RebootEvidence.Count)
    if($state.Office -and $state.Office.ApplicationRestartMayBeNeeded){
        Write-RunLine 'Office may need an application restart; this alone is not a Windows reboot requirement.' WARN
    }
    if(-not $state.RebootEvidence.Count){
        $state.Reboot=if($evidence.Errors.Count){'NotScheduledNoVerifiedRequirement'}else{'NotRequired'}
        Write-RunLine 'No affirmative Windows restart requirement found. No automatic reboot will be scheduled.' OK
        return
    }
    $state.RebootBootMarker=Get-BootMarker
    $state.Reboot='AwaitingAdministratorApproval'
    Write-RunLine 'Windows restart evidence found. No reboot task has been scheduled.' WARN
}

function Request-FinalRestartApproval {
    if($state.Reboot -ne 'AwaitingAdministratorApproval'){return}
    Write-RunLine 'All update work and reports are complete. Closing this console now will not schedule a reboot.' OK
    if(-not (Read-TimedChoice 'Would you like to schedule a reboot after 8 PM PC-local? (y/N)' $false 300)){
        $state.Reboot=if($script:TimedChoiceTimedOut){'NotScheduledApprovalTimedOut'}else{'NotScheduledAdministratorDeclined'}
        $state.RebootDecisionLocal=(Get-Date).ToString('o')
        Write-RunLine 'No reboot scheduled. Administrator approval was not given.' OK
        return
    }
    $state.RebootDecisionLocal=(Get-Date).ToString('o')
    # Recheck boot and live evidence after the decision window.
    if((Get-BootMarker) -ne $state.RebootBootMarker){
        $state.Reboot='NotScheduledAlreadyRestarted'
        Write-RunLine 'Windows has already restarted. No reboot scheduled.' OK
        return
    }
    $fresh=Get-RestartEvidence
    $state.RebootEvidence=@($fresh.Reasons)
    $state.RebootCheckErrors=@($fresh.Errors)
    if($state.WindowsUpdateRequestedRestart){$state.RebootEvidence+='Windows Update installation result explicitly requires reboot'}
    if(-not $state.RebootEvidence.Count){
        $state.Reboot='NotScheduledRequirementCleared'
        Write-RunLine 'Restart evidence no longer present. No reboot scheduled.' OK
        return
    }
    Register-EveningRestart
}

function Register-EveningRestart {
    $now=Get-Date
    $at=$now.Date.AddHours(20).AddSeconds(30)
    if($now.AddSeconds(30) -gt $at){
        $at=$now.AddSeconds(30)
        if($at.Date -ne $now.Date){$at=$now.Date.AddDays(1).AddHours(20).AddSeconds(30)}
    }
    # All executable task logic lives in the task action; no writable script path is executed as SYSTEM.
    $taskBody=@'
$ErrorActionPreference='Stop'
$log='__REBOOT_LOG__'
function Note([string]$m){Add-Content -LiteralPath $log -Encoding UTF8 -Value ("{0:o} {1}" -f (Get-Date),$m)}
__REBOOT_FUNCTIONS__
$m=$null;$owned=$false
try{
    if((Get-Date).Hour -lt 20){Note 'Skipped: outside the evening reboot window.';exit 2}
    $m=New-Object System.Threading.Mutex($false,'Global\WindowsUpdateScripts.CombinedPatching')
    try{$owned=$m.WaitOne(0)}catch [System.Threading.AbandonedMutexException]{$owned=$true}
    if(-not $owned){Note 'Skipped: combined update workflow is still running.';exit 2}
    $wua=New-Object -ComObject Microsoft.Update.Session
    if($wua.CreateUpdateInstaller().IsBusy){Note 'Skipped: Windows Update installer busy.';exit 2}
    if((Get-BootMarker) -ne '__BOOT_MARKER__'){Note 'Skipped: Windows has already restarted since scheduling.';exit 0}
    $evidence=Get-RestartEvidence
    foreach($err in $evidence.Errors){Note ('Reboot check incomplete: '+$err)}
    $explicit=__EXPLICIT_WUA__
    if(-not $evidence.Reasons.Count -and -not $explicit){Note 'Skipped: no longer any affirmative Windows reboot requirement.';exit 0}
    Note ('Reboot reasons: '+($evidence.Reasons -join '; ')+'; same-boot update result='+$explicit)
    Note 'Requesting normal restart without forced closure. Open applications may block the reboot.'
    $output=& "$env:SystemRoot\System32\shutdown.exe" /r /t 0 2>&1
    $code=$LASTEXITCODE
    foreach($line in $output){Note ([string]$line)}
    Note "shutdown.exe exit code: $code"
    exit $code
}catch{try{Note ("Restart failed: "+$_.Exception.Message)}catch{};exit 1}
finally{if($owned -and $m){$m.ReleaseMutex()};if($m){$m.Dispose()}}
'@
    $rebootLog=Join-Path $logDir 'CombinedUpdates-Reboot.log'
    $taskBody=$taskBody.Replace('__REBOOT_LOG__',$rebootLog.Replace("'","''"))
    $functions='function Get-RestartEvidence {'+[Environment]::NewLine+(Get-Command Get-RestartEvidence -CommandType Function).Definition+[Environment]::NewLine+'}'+[Environment]::NewLine+'function Get-BootMarker {'+[Environment]::NewLine+(Get-Command Get-BootMarker -CommandType Function).Definition+[Environment]::NewLine+'}'
    $taskBody=$taskBody.Replace('__REBOOT_FUNCTIONS__',$functions).Replace('__BOOT_MARKER__',$state.RebootBootMarker)
    $taskBody=$taskBody.Replace('__EXPLICIT_WUA__',$(if($state.WindowsUpdateRequestedRestart){'$true'}else{'$false'}))
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($taskBody))
    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $trigger=New-ScheduledTaskTrigger -Once -At $at
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings=New-ScheduledTaskSettingsSet -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'One-time update restart; normal shutdown, no forced app closure; no missed-run catch-up.' -Force -ErrorAction Stop | Out-Null
    $verified=Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    if($verified.State -eq 'Disabled'){throw 'Reboot task is disabled.'}
    $state.Reboot='Scheduled'
    $state.RebootAtLocal=$at.ToString('o')
    Write-RunLine ("ADVISORY: One-time non-forced reboot scheduled for {0:yyyy-MM-dd HH:mm:ss} PC-local. Save work; leave PC powered on and connected to AC." -f $at) WARN
    Write-RunLine "Task: $taskName | No forced closure, no daytime catch-up. A busy installer or blocking app can prevent restart." WARN
    Write-RunLine 'Reboot schedule is logged only; no user notification popup is sent.'
}
function Get-WindowsOutcomeSummary {
    param($Windows)
    # Compatibility with preceding engine/report versions.
    if($Windows.PSObject.Properties['Failed'] -and $Windows.PSObject.Properties['Skipped']){
        return ('{0} failed | {1} skipped' -f $Windows.Failed,$Windows.Skipped)
    }
    return ('{0} failed/skipped (legacy report)' -f $Windows.FailedOrSkipped)
}
function Show-CombinedSummary {
    if($compact){
        if($state.Windows){
            $w=$state.Windows
            Write-RunLine ('Windows: {0} installed | {1} | {2} policy deferred | {3} unconfirmed' -f $w.Installed,(Get-WindowsOutcomeSummary $w),$w.PolicyDeferred,$w.NotAttemptedOrUnconfirmed) -CompactVisible
            if($w.InstallBlockedReason){Write-RunLine ('Windows: '+$w.InstallBlockedReason) WARN -CompactVisible}
        }else{Write-RunLine 'Windows: result unavailable' WARN -CompactVisible}
        if($state.Office){Write-RunLine ('Office: {0} ({1} -> {2})' -f $state.Office.Status,$state.Office.BeforeBuild,$state.Office.AfterBuild) -CompactVisible}
        elseif($RunMode -eq 'Feature'){Write-RunLine 'Office: skipped' -CompactVisible}
        else{Write-RunLine 'Office: result unavailable' WARN -CompactVisible}
        if($RunMode -eq 'Force'){
            if($state.RebootEvidence.Count){Write-RunLine ('Restart reason: '+($state.RebootEvidence -join '; ')) WARN -CompactVisible}
            Write-RunLine ('Restart: '+$state.Reboot) -CompactVisible
        }else{
            Write-RunLine ('Restart: {0} | Windows requires restart: {1}' -f $state.Reboot,$state.Windows.RebootRequired) -CompactVisible
        }
        if($state.Errors.Count){Write-RunLine ('Workflow issues: '+$state.Errors.Count) WARN -CompactVisible}
        Write-RunLine ('Full log: '+$logPath) -CompactVisible
        Write-RunLine ('JSON report: '+$jsonPath) -CompactVisible
    }
    Write-RunLine ('='*66)
    Write-RunLine 'COMBINED UPDATE SUMMARY'
    if($state.Audit){
        Write-RunLine ("Audit Windows: "+$state.Audit.WindowsText)
        Write-RunLine ("Audit Office : "+$state.Audit.OfficeText)
    }
    if($state.Windows){
        $w=$state.Windows
        Write-RunLine ("Windows: {0} installed | {1} | {2} not attempted/unconfirmed | reboot required: {3}" -f $w.Installed,(Get-WindowsOutcomeSummary $w),$w.NotAttemptedOrUnconfirmed,$w.RebootRequired)
        $installed=@($w.UpdateInventory | Where-Object {$_.Selected -and $_.Outcome -eq 'Installed'})
        $failed=@($w.UpdateInventory | Where-Object {$_.Selected -and $_.Outcome -match 'Failed|Skipped'})
        if($installed.Count){
            $kinds=@($installed | Group-Object Kind | ForEach-Object {"$($_.Name): $($_.Count)"})
            Write-RunLine ("Installed by type: "+($kinds -join ' | ')) OK
        }
        foreach($failure in @($failed | Select-Object -First 5)){
            Write-RunLine ("Failed/skipped: {0} | {1} | {2}" -f $failure.Title,$failure.Outcome,$failure.HResult) WARN
        }
        if($failed.Count -gt 5){Write-RunLine ("{0} additional failed/skipped updates; see Windows report." -f ($failed.Count-5)) WARN}
        $deferred=@($w.UpdateInventory|Where-Object {$_.PolicyReason})
        Write-RunLine ("Policy deferred (selected mode): "+$deferred.Count) $(if($deferred.Count){'WARN'}else{'INFO'})
        foreach($entry in $deferred){
            $label=if($entry.OverrideAvailable){'override available'}else{'not overridable'}
            Write-RunLine ("Deferred: {0} | {1} | {2}" -f $entry.Title,$entry.PolicyReason,$label) WARN
        }
        if(@($deferred|Where-Object OverrideAvailable).Count){Write-RunLine 'Timing deferrals can be overridden on a subsequent run with both confirmations, if Windows permits.' WARN}
        if($w.InstallBlockedReason){Write-RunLine ("Windows blocker: "+$w.InstallBlockedReason) WARN}
        Write-RunLine ("Windows result code: {0} | report: {1}" -f $w.StatusCode,$w.JsonFile)
    }else{
        if($state.WindowsMode -eq 'None'){Write-RunLine 'Windows: feature-only selection declined; Windows installation skipped.'}
        elseif($state.UpdateApproved){Write-RunLine 'Windows: result unavailable.' WARN}
        if($state.Audit -and $state.Audit.DeferredUpdates.Count){
            Write-RunLine ("Policy deferred at audit: "+$state.Audit.DeferredUpdates.Count) WARN
            foreach($entry in $state.Audit.DeferredUpdates){
                $label=if($entry.OverrideAvailable){'override available'}else{'not overridable'}
                Write-RunLine ("Deferred: {0} | {1} | {2}" -f $entry.Title,$entry.PolicyReason,$label) WARN
            }
            if(@($state.Audit.DeferredUpdates|Where-Object OverrideAvailable).Count){Write-RunLine 'Timing deferrals can be overridden with both confirmations, if Windows permits.' WARN}
        }
    }
    if($state.Office){
        $o=$state.Office
        Write-RunLine ("Office: {0} | {1} -> {2} | target: {3} | verified: {4}" -f $o.Status,$o.BeforeBuild,$o.AfterBuild,$o.ExpectedBuild,$o.UpdateCompletionVerified)
        Write-RunLine ("Office detail: "+$o.Detail)
    }elseif($state.UpdateApproved -and $RunMode -ne 'Feature'){Write-RunLine 'Office: result unavailable.' WARN}
    Write-RunLine ("Windows mode: "+$state.WindowsMode)
    Write-RunLine ("Feature update approved: "+$state.FeatureUpdateApproved)
    Write-RunLine ("Deferral override approved: "+$state.DeferralOverride)
    if($state.UpdateDisableRestoration){Write-RunLine ('Registry restoration: '+$state.UpdateDisableRestoration.Restored.Count+' restored; '+$state.UpdateDisableRestoration.Errors.Count+' issues')}
    if($state.Windows.UpdateDisableRestoration){Write-RunLine ('Worker registry restoration: '+$state.Windows.UpdateDisableRestoration.Restored.Count+' restored; '+$state.Windows.UpdateDisableRestoration.Errors.Count+' issues')}
    Write-RunLine ("Signout: "+$state.SignOut)
    if($state.UpdateDisablePreAudit -and $state.UpdateDisablePreAudit.BackupDirectory){Write-RunLine ("WU registry backup (pre-audit): "+$state.UpdateDisablePreAudit.BackupDirectory)}
    if($state.Windows -and $state.Windows.UpdateDisablePreInstall.BackupDirectory){Write-RunLine ("WU registry backup (pre-install): "+$state.Windows.UpdateDisablePreInstall.BackupDirectory)}
    Write-RunLine ("Power restoration: "+$state.PowerRestoration)
    if($state.PowerSnapshotFile){Write-RunLine ("Power snapshot: "+$state.PowerSnapshotFile)}
    Write-RunLine ("Restart: {0} {1}" -f $state.Reboot,$state.RebootAtLocal)
    foreach($err in $state.Errors){Write-RunLine ("Workflow issue: "+$err) ERROR}
    Write-RunLine ("Logs: "+$logPath)
    Write-RunLine ("Report: "+$jsonPath)
    if($state.Reboot -eq 'Scheduled'){Write-RunLine 'Rerun after reboot to verify remaining Windows/Office updates.'}
    elseif($state.UpdateApproved){Write-RunLine 'Rerun the audit to verify remaining updates as needed.'}
    Write-RunLine ('='*66)
}

# Worker scripts are external files, resolved and validated by Initialize-Dependencies.

# Run automatically when the combined script is executed.
try{
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Run in an elevated Windows PowerShell console.'}
    if([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess){throw 'Run in 64-bit Windows PowerShell.'}
    $logDir=[IO.Path]::GetFullPath($logDir)
    $logPath=Join-Path $logDir "CombinedUpdates-$stamp.log"
    $jsonPath=Join-Path $logDir "CombinedUpdates-$stamp.json"
    $state.LogFile=$logPath;$state.JsonFile=$jsonPath
    [void][IO.Directory]::CreateDirectory($logDir)
    $mutex=New-Object System.Threading.Mutex($false,'Global\WindowsUpdateScripts.CombinedPatching')
    try{$owned=$mutex.WaitOne(0)}catch [System.Threading.AbandonedMutexException]{$owned=$true}
    if(-not $owned){throw 'Another combined patch workflow or its reboot action is active.'}
    Write-RunLine ("COMBINED UPDATE | {0} | {1:o} | {2}" -f $env:COMPUTERNAME,(Get-Date),$RunMode) -CompactVisible
    Save-CombinedReport
    if(-not $ScanOnly){Set-MaintenanceACPower}
    Initialize-Dependencies
    . $script:dependencyPaths['Get-InteractiveSessionSnapshot.ps1']
    try{if($RunMode -in @('Fast','Feature')){$state.SignOut='PromptSuppressed'}else{Invoke-OptionalSignOut}}
    catch{$state.SignOut='SignOutError';Add-RunError ("Session assessment/signout failed: "+$_.Exception.Message)}
    . $script:dependencyPaths['Get-WindowsUpdatePolicy.ps1']
    Write-RunLine 'PREFLIGHT | Windows Update disabling settings'
    $disable=Get-WindowsUpdateDisableSnapshot -OverrideTiming:($RunMode -eq 'Force')
    foreach($finding in $disable.Findings){Write-RunLine (Format-WindowsUpdateDisableFinding $finding) ALERT}
    foreach($err in $disable.Errors){Write-RunLine ('[WU DISABLED] Inspection incomplete: '+$err) ALERT}
    if(-not $disable.Findings.Count -and -not $disable.Errors.Count){Write-RunLine 'No known disabling settings detected.' OK}
    if($ScanOnly){$state.UpdateDisablePreAudit=[pscustomobject]@{Phase='AuditReadOnly';Before=$disable}}
    else{
        $state.UpdateDisablePreAudit=Repair-WindowsUpdateDisableSettings -Snapshot $disable -LogDirectory $logDir -Phase 'PreAudit' -OverrideTiming:($RunMode -eq 'Force')
        $fix=$state.UpdateDisablePreAudit
        if($fix.BackupDirectory){Write-RunLine ('Registry backup: '+$fix.BackupDirectory)}
        foreach($change in $fix.Changes){Write-RunLine $change OK}
        if($fix.Restarted){Write-RunLine 'wuauserv restarted/started after registry remediation.' OK}
        foreach($err in $fix.Errors){Add-RunError ('Windows Update remediation: '+$err)}
        foreach($finding in $fix.After.Findings){Write-RunLine (Format-WindowsUpdateDisableFinding $finding) ALERT}
    }
    Save-CombinedReport
    if(-not $compact){
        Start-Worker 'Audit' $script:dependencyPaths['Get-MissingWindowsUpdates.ps1'] @{PassThru=$true}
        Wait-Workers @('Audit')
        if($results.ContainsKey('Audit')){$state.Audit=$results['Audit']}
    }else{Write-RunLine 'Separate audit skipped; Windows worker performs the required online scan.'}
    Save-CombinedReport
    if($ScanOnly){Write-RunLine 'Audit-only mode: no changes made.'}
    elseif($compact -or (Read-TimedChoice 'Do you want to do updates? (Y/n)' $true)){
        $state.UpdateApproved=$true
        # Cancel any prior task before starting maintenance, so closing the console at
        # the final question cannot leave an old automatic task behind.
        try{Clear-PriorWorkflowRestart;$priorTaskClear=$true}
        catch{$state.Reboot='PriorTaskRemovalUnverified';Add-RunError ("Could not verify removal of previous reboot task; no new reboot will be scheduled: "+$_.Exception.Message)}
        if($compact){
            $state.WindowsMode=if($RunMode -eq 'Feature'){'FeatureOnly'}else{'All'}
            $state.FeatureUpdateApproved=($RunMode -eq 'Feature')
            $state.DeferralOverride=($RunMode -eq 'Force')
        }else{
        $state.WindowsMode=Read-WindowsMode
        if($state.WindowsMode -eq 'FeatureOnly'){
            $state.FeatureUpdateApproved=Read-TimedChoice 'Install Windows FEATURE UPDATE as a separate operation? (y/N)' $false 30 -RedWarning
            if(-not $state.FeatureUpdateApproved){
                $state.WindowsMode='None'
                Write-RunLine 'Feature update not approved; no Windows updates will be installed. Office remains independent.' WARN
            }
        }
        if($state.WindowsMode -ne 'None'){Request-DeferralOverride}
        }
        $engineMode=$state.WindowsMode
        Write-RunLine ("Selected Windows mode: "+$state.WindowsMode+"; Office enabled: "+($RunMode -ne 'Feature'))
        Save-CombinedReport
        # Both workers launch before waiting. The Office worker cannot close apps and
        # the Windows worker cannot initiate a restart.
        $running=@()
        if($RunMode -ne 'Feature'){try{
            Start-Worker 'Office' $script:dependencyPaths['Install-OfficeUpdates.ps1'] @{NoForceAppShutdown=$true;TimeoutMinutes=$OfficeTimeoutMinutes;LogDirectory=$logDir}
            $running+='Office'
        }catch{Add-RunError ("Office worker launch failed: "+$_.Exception.Message)}}
        if($engineMode -ne 'None'){try{
            Start-Worker 'Windows' $script:dependencyPaths['Invoke-WindowsUpdateEngine.ps1'] @{Mode=$engineMode;OverrideDeferrals=$state.DeferralOverride;TemporarilyOverrideTiming=($RunMode -eq 'Force');LogDirectory=$logDir;NoRebootPrompt=$true;NoAutoReboot=$true;FeatureTitle=$FeatureTitle}
            $running+='Windows'
        }catch{Add-RunError ("Windows worker launch failed: "+$_.Exception.Message)}}
        if($running.Count){Wait-Workers $running}
        if($results.ContainsKey('Windows')){
            $state.Windows=$results['Windows']
            if($state.Windows.StatusCode -eq 1){Add-RunError 'Windows reported errors or incomplete updates; see per-update details and Windows JSON.'}
            if($state.Windows.PolicyDeferred -gt 0){Write-RunLine ("Windows updates deferred by policy: "+$state.Windows.PolicyDeferred) WARN}
            if($state.Windows.NotAttemptedOrUnconfirmed -gt 0){Write-RunLine 'Some Windows updates were deferred or unconfirmed; review policy and readiness before retrying.' WARN}
        }
        if($results.ContainsKey('Office')){
            $state.Office=$results['Office']
            if($state.Office.StatusCode -eq 1){Add-RunError 'Office reported an error; see Office JSON and log.'}
            elseif($state.Office.StatusCode -eq 2){Write-RunLine 'Office deferred, unsupported, at policy target, or not fully verified; review Office detail.' WARN}
        }
        Save-CombinedReport
        $maintenanceFinalized=$true
    }else{Write-RunLine 'Updates declined; temporary power changes will be restored. No new reboot scheduled.'}
}catch{
    try{Add-RunError ("Workflow failure: "+$_.Exception.Message+" | "+$_.ScriptStackTrace)}
    catch{Write-Host ("Workflow/logging failure: "+$_.Exception.Message) -ForegroundColor Red}
}finally{
    # Never stop a running servicing worker merely because orchestration encountered an error.
    if($jobs.Count){
        Write-Host 'Waiting for remaining update workers; they will not be forcibly terminated.' -ForegroundColor Yellow
        foreach($name in @($jobs.Keys)){
            $job=$jobs[$name]
            try{
                Wait-Job -Job $job | Out-Null
                Receive-Worker $name
                if($results.ContainsKey($name)){if($name -eq 'Windows'){$state.Windows=$results[$name]}elseif($name -eq 'Office'){$state.Office=$results[$name]}else{$state.Audit=$results[$name]}}
                Remove-Job -Job $job -ErrorAction SilentlyContinue
                $jobs.Remove($name)
            }catch{Write-Host ("Worker finalization error: "+$_.Exception.Message) -ForegroundColor Red}
        }
    }
    try{
        # Restore exact original update-block values after all workers have finished.
        if(-not $ScanOnly -and $state.UpdateDisablePreAudit){
            $state.UpdateDisableRestoration=Restore-WindowsUpdateDisableSettings -Repair $state.UpdateDisablePreAudit
            foreach($item in $state.UpdateDisableRestoration.Restored){Write-RunLine ('Restored update setting: '+$item) OK}
            foreach($err in $state.UpdateDisableRestoration.Errors){Add-RunError ('Registry restoration error: '+$err)}
        }
        # Restore power even if audit, approval or servicing failed.
        try{Restore-MaintenancePower}
        catch{
            $state.PowerRestoration='RestoreFailed'
            Add-RunError ("Power restoration incomplete: "+$_.Exception.Message+" | Snapshot: "+$state.PowerSnapshotFile)
            if($state.OriginalPowerScheme){Write-RunLine ("Manual recovery (elevated): powercfg /setactive "+$state.OriginalPowerScheme) WARN}
        }
        # All workers, power restoration, dependency cleanup and final assessment precede the prompt.
        if($script:stagingDirectory -and -not $jobs.Count){
            try{Remove-Item -LiteralPath $script:stagingDirectory -Recurse -Force -ErrorAction Stop}
            catch{Add-RunError ("Dependency cleanup failed: "+$_.Exception.Message)}
        }
        if($state.UpdateApproved -and $maintenanceFinalized -and -not $jobs.Count -and $priorTaskClear -and $state.PowerRestoration -in @('Restored','ExternalPlanPreserved','NotNeeded') -and -not $state.UpdateDisableRestoration.Errors -and -not $state.Windows.UpdateDisableRestoration.Errors){
            if($RunMode -eq 'Force'){
                try{
                # No separate logoff for active users; a restart itself still ends sessions.
                if(-not $state.Windows -or -not $state.Office){$state.Reboot='NotScheduledMaintenanceIncomplete';throw 'Force restart suppressed: worker result missing.'}
                if($state.Windows.LogFailed -or $state.Windows.JsonFailed -or $state.Office.LogFailed -or $state.Office.JsonFailed){$state.Reboot='NotScheduledLoggingIncomplete';throw 'Force restart suppressed: worker logging incomplete.'}
                # Assess affirmative Microsoft update restart requirements and pending
                # file renames after both workers and policy/power restoration finish.
                $evidence=Get-ForceRestartEvidence -WindowsResult $state.Windows
                $state.RebootEvidence=@($evidence.Reasons)
                $state.RebootCheckErrors=@($evidence.Errors)
                $state.WindowsUpdateRequestedRestart=[bool]$evidence.WindowsUpdateRequestedRestart
                $state.RebootDecisionLocal=(Get-Date).ToString('o')
                foreach($reason in $evidence.Reasons){Write-RunLine ('Force reboot evidence: '+$reason) WARN}
                foreach($reason in $evidence.AdvisoryOnly){Write-RunLine ('Force reboot advisory only (not a trigger): '+$reason) WARN}
                foreach($err in $evidence.Errors){Write-RunLine ('Force reboot check incomplete: '+$err) WARN}
                if(-not $state.RebootEvidence.Count){
                    $state.Reboot=if($state.RebootCheckErrors.Count){'NotScheduledNoVerifiedRequirement'}else{'NotRequired'}
                    Write-RunLine 'No verified update restart requirement or pending file rename operation. No restart requested.' OK
                }else{
                    if((Get-Service wuauserv -ErrorAction Stop).Status -eq 'Running'){
                        $rebootSession=New-Object -ComObject Microsoft.Update.Session
                        if($rebootSession.CreateUpdateInstaller().IsBusy){$state.Reboot='NotScheduledInstallerBusy';throw 'Force restart suppressed: WUA installer is busy.'}
                    }
                    $state.Reboot='AutomaticRestartRequested'
                    Write-RunLine 'Force restart required; requesting it after final reports. This will end signed-in sessions.' WARN
                }
                }catch{
                    if($state.Reboot -eq 'NotScheduled'){$state.Reboot='NotScheduledAssessmentFailed'}
                    Add-RunError ('Automatic restart suppressed: '+$_.Exception.Message)
                }
            }elseif($RunMode -in @('Fast','Feature') -or $NoScheduledReboot){
                $state.Reboot='SuppressedBySwitch'
                Write-RunLine 'Final reboot question suppressed. No reboot scheduled.'
            }else{
                try{Set-RestartDecision}
                catch{$state.Reboot='NotScheduledAssessmentFailed';Add-RunError ("Reboot assessment failed: "+$_.Exception.Message)}
            }
        }elseif($state.UpdateApproved -and $state.Reboot -eq 'NotScheduled'){
            $state.Reboot='NotScheduledMaintenanceIncomplete'
        }
        $state.CompletedLocal=(Get-Date).ToString('o')
        # Persist completion before asking anything. If this checkpoint fails, do not schedule.
        Save-CombinedReport
        Show-CombinedSummary
        if($state.Reboot -eq 'AutomaticRestartRequested'){
            # /t 0 without /f avoids explicitly forcing applications closed; Windows may veto.
            try{
                $output=& "$env:SystemRoot\System32\shutdown.exe" /r /t 0 /c 'Windows Update Force maintenance complete' 2>&1
                $code=$LASTEXITCODE
                if($code -ne 0){throw "shutdown.exe returned $code : $output"}
            }catch{$state.Reboot='AutomaticRestartFailed';Add-RunError ('Automatic restart failed: '+$_.Exception.Message);Save-CombinedReport}
        }elseif($state.Reboot -eq 'AwaitingAdministratorApproval'){
            try{Request-FinalRestartApproval}
            catch{$state.Reboot='ScheduleFailed';Add-RunError ("Reboot scheduling failed: "+$_.Exception.Message)}
            # Only reboot-decision reporting remains after the question.
            Save-CombinedReport
            Write-RunLine ("FINAL REBOOT DECISION: {0} {1}" -f $state.Reboot,$state.RebootAtLocal)
        }
    }catch{
        Write-Host ("Final summary/report failure: "+$_.Exception.Message) -ForegroundColor Red
    }finally{
        if($owned -and $mutex){$mutex.ReleaseMutex()}
        if($mutex){$mutex.Dispose()}
    }
}
