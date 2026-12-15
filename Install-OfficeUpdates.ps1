#Requires -Version 5.1
<#
.SYNOPSIS
    Channel-aware Microsoft Office Click-to-Run audit and update.
.DESCRIPTION
    Compares authoritative installed C2R inventory to Microsoft's live file-list
    API. Requests update via OfficeC2RClient, preserving channel and policies.
    Always requests a non-forced update, regardless of interactive session state.
    Does not terminate Office, Edge WebView2, or other processes.
    Open Office applications may delay servicing or require a restart.
    The final Invoke-OfficeUpdate call executes the workflow automatically.

    Verifies installed build, not just launcher exit. Never reboots Windows.
    Falls back to Microsoft Learn release history for the main production channels.
    Local UpdatesEnabled=False is advisory: manual updating remains permitted.
    Explicit management policies, custom sources and version targets are respected.
    Existing channel assignments are not rewritten; existing transitions may complete.
    MSI/Store Office is not serviced. Unknown channels or version targets defer.
    Logs to the configurable LogDirectory (default C:\UpdateLogs).
.PARAMETER ScanOnly
    Inventory and comparison only; never launches updater or closes apps.
.PARAMETER NoForceAppShutdown
    Retained for compatibility; all updates are non-forced regardless of this switch.
.PARAMETER LogDirectory
    Directory for Office text and JSON reports. Defaults to C:\UpdateLogs.
.PARAMETER TimeoutMinutes
    Maximum observation time after update submission. Does not cancel servicing.
.PARAMETER ExitWithCode
    Explicit process exit. 0 verified current/updated; 1 error; 2 deferred,
    unsupported or unverified. Does not suppress the approval prompt.
    Does not prompt for or force application closure.
    Default returns a result object without exit.
.NOTES
    Run elevated in 64-bit Windows PowerShell 5.1 or as SYSTEM.
    https://learn.microsoft.com/en-us/office/client-developer/shared/manageability-applications-with-the-office-365-click-to-run-installer
    https://learn.microsoft.com/en-us/microsoft-365-apps/updates/microsoft-guidance-on-office-build-install
    https://learn.microsoft.com/en-us/microsoft-365-apps/updates/change-update-channels
#>
[CmdletBinding()]
param(
    [switch]$ScanOnly,
    [switch]$NoForceAppShutdown,
    [string]$LogDirectory='C:\UpdateLogs',
    [ValidateRange(1,120)][int]$TimeoutMinutes=30,
    [switch]$ExitWithCode
)
$ErrorActionPreference='Stop'
$started=Get-Date
$stamp='{0:yyyyMMdd-HHmmss-fff}-{1}' -f $started,$PID
$script:events=New-Object 'System.Collections.Generic.List[object]'
$script:logFailed=$false;$script:jsonFailed=$false
$script:logPath=Join-Path $LogDirectory "patching-office-$stamp.log"
$script:jsonPath=Join-Path $LogDirectory "patching-office-$stamp.json"
$r=[ordered]@{
    SchemaVersion=4;Computer=$env:COMPUTERNAME;StartedLocal=$started.ToString('o')
    ReportedLocal=$null;Phase='Starting';ScanOnly=[bool]$ScanOnly;Status='NotStarted';StatusCode=2
    Detail=$null;Before=$null;After=$null;Policy=$null;Release=$null;ExpectedBuild=$null
    LatestComparison=$null;UpdaterPath=$null;UpdaterArguments=$null;UpdaterPID=$null;UpdaterExitCode=$null
    ForceAppShutdown=$false;ForceDecisionLocal=$null;AppsBefore=@();AppsAfter=@()
    ClosureDecision='NotAssessed';ClosureApproved=$false;ClosureApprovalLocal=$null
    ClosureCandidates=@();ClosureAttemptResults=@();ClosureRemaining=@();ClosureAssessmentLocal=$null
    ClosureRemainingKnown=$false;ClosureError=$false
    OriginalAppsStillRunning=@();OriginalAppsExited=@();ApplicationRestartMayBeNeeded=$false
    UpdateCompletionVerified=$false;UpdateRequested=$false;UpdateHintsBefore=$null;UpdateHintsAfter=$null
    RelatedEvents=@();LogFile=$script:logPath;JsonFile=$script:jsonPath;LogFailed=$false;JsonFailed=$false;Events=@()
}
$mutex=$null;$owned=$false;$script:client=$null
$channels=@{
    '492350f6-3a01-4f97-b9c0-c7c6ddf67d60'=@('Current','Current Channel')
    '55336b82-a18d-4dd6-b5f6-9e5095c314a6'=@('MonthlyEnterprise','Monthly Enterprise Channel')
    '7ffbc6bf-bc32-4f92-8982-f9dd17fd3114'=@('SemiAnnual','Semi-Annual Enterprise Channel')
    '64256afe-f5d9-4f86-8936-8840a6a4f5be'=@('CurrentPreview','Current Channel (Preview)')
    'b8f9b850-328d-4355-9145-c59439a0c4cf'=@('SemiAnnualPreview','Semi-Annual Enterprise Channel (Preview)')
    '5440fd1f-7ecb-4221-8110-145efaa6372f'=@('BetaChannel','Beta Channel')
    '5030841d-c919-4594-8d2d-84ae4f96e58e'=@('PerpetualVL2021','Office LTSC 2021')
    '7983bac0-e531-40cf-be00-fd24fe66619c'=@('PerpetualVL2024','Office LTSC 2024')
    'f2e724c1-748f-4b47-8fb8-8e0d210e9208'=@('PerpetualVL2019','Office 2019 volume')
}
function Write-OfficeLog {
    param([string]$Message,[ValidateSet('INFO','WARN','ERROR','OK')][string]$Level='INFO')
    $t=Get-Date
    $script:events.Add([pscustomobject]@{TimeLocal=$t.ToString('o');Level=$Level;Message=$Message})
    $color=switch($Level){'WARN'{'Yellow'} 'ERROR'{'Red'} 'OK'{'Green'} default{'Gray'}}
    $parts=@($Message -split '\r?\n')
    Write-Host ('  {0:HH:mm:ss} [{1,-5}] {2}' -f $t,$Level,$parts[0]) -ForegroundColor $color
    foreach($part in @($parts | Select-Object -Skip 1)){Write-Host ('                  '+$part) -ForegroundColor $color}
    if(-not $script:logFailed){
        try{Add-Content -LiteralPath $script:logPath -Value ('{0:o} [{1}] {2}' -f $t,$Level,$Message) -Encoding UTF8}
        catch{$script:logFailed=$true;Write-Host ('  TEXT LOG ERROR: '+$_.Exception.Message) -ForegroundColor Red}
    }
}
function Section {
    param([string]$Name)
    Write-Host ''
    Write-Host ('='*72) -ForegroundColor Cyan
    Write-Host ('  '+$Name) -ForegroundColor Cyan
    Write-Host ('='*72) -ForegroundColor Cyan
    $script:events.Add([pscustomobject]@{TimeLocal=(Get-Date).ToString('o');Level='INFO';Message=$Name})
    if(-not $script:logFailed){try{Add-Content -LiteralPath $script:logPath -Value $Name -Encoding UTF8}catch{$script:logFailed=$true}}
}
function Set-Result {
    param([string]$Status,[int]$Code,[string]$Detail)
    $r.Status=$Status;$r.StatusCode=$Code;$r.Detail=$Detail
    $level=switch($Code){0{'OK'} 1{'ERROR'} default{'WARN'}}
    Write-OfficeLog ('{0}: {1}' -f $Status,$Detail) $level
}
function Save-Report {
    param([string]$Phase)
    $r.Phase=$Phase;$r.ReportedLocal=(Get-Date).ToString('o')
    $r.LogFailed=$script:logFailed;$r.JsonFailed=$script:jsonFailed
    $r.Events=@($script:events.ToArray())
    if($script:logFailed -or $script:jsonFailed){$r.StatusCode=1}
    $tmp=$script:jsonPath+'.tmp'
    try{
        [void][IO.Directory]::CreateDirectory($LogDirectory)
        $json=ConvertTo-Json -InputObject $r -Depth 12
        [IO.File]::WriteAllText($tmp,$json,(New-Object System.Text.UTF8Encoding($false)))
        if([IO.File]::Exists($script:jsonPath)){
            [IO.File]::Replace($tmp,$script:jsonPath,[System.Management.Automation.Language.NullString]::Value)
        }else{[IO.File]::Move($tmp,$script:jsonPath)}
        return $true
    }catch{
        $script:jsonFailed=$true;$r.JsonFailed=$true;$r.StatusCode=1
        Write-OfficeLog ('JSON report failure: '+$_.Exception.Message) ERROR
        return $false
    }finally{try{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}catch{}}
}
function Read-Reg {
    param([string]$Path,[string[]]$Names)
    $data=[ordered]@{}
    $view=if([Environment]::Is64BitOperatingSystem){[Microsoft.Win32.RegistryView]::Registry64}else{[Microsoft.Win32.RegistryView]::Registry32}
    $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
    try{
        $key=$base.OpenSubKey($Path)
        if($null -eq $key){return $null}
        try{foreach($name in $Names){$data[$name]=$key.GetValue($name,$null)}}
        finally{$key.Dispose()}
    }finally{$base.Dispose()}
    return [pscustomobject]$data
}
function Convert-Build {
    param($Value)
    if([string]$Value -match '^16\.0\.\d{4,6}\.\d{1,6}$'){return [version]([string]$Value)}
    return $null
}
function Get-ChannelId {
    param($Value)
    if([string]$Value -match '(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'){return $Matches[1].ToLowerInvariant()}
    if($Value){
        $alias=([string]$Value).Trim()
        foreach($id in $channels.Keys){if($channels[$id][0] -eq $alias){return $id}}
        switch($alias){
            'Monthly' {return '492350f6-3a01-4f97-b9c0-c7c6ddf67d60'}
            'Deferred' {return '7ffbc6bf-bc32-4f92-8982-f9dd17fd3114'}
            'FirstReleaseCurrent' {return '64256afe-f5d9-4f86-8936-8840a6a4f5be'}
            'FirstReleaseDeferred' {return 'b8f9b850-328d-4355-9145-c59439a0c4cf'}
            'InsiderFast' {return '5440fd1f-7ecb-4221-8110-145efaa6372f'}
        }
    }
    return $null
}
function Get-OfficeState {
    $cfg=Read-Reg 'SOFTWARE\Microsoft\Office\ClickToRun\Configuration' @('VersionToReport','ClientVersionToReport','ProductReleaseIds','Platform','UpdateChannel','CDNBaseUrl','UpdateUrl','UnmanagedUpdateURL','UpdateToVersion','UpdatesEnabled','OfficeMgmtCOM','InstallationPath','AudienceId','AudienceData')
    $inv=Read-Reg 'SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0' @('OfficePackageVersion','OfficeProductReleaseIds')
    if($null -eq $cfg -and $null -eq $inv){return $null}
    $v=if($inv){Convert-Build $inv.OfficePackageVersion}else{$null}
    $id=if($cfg.UpdateChannel){Get-ChannelId $cfg.UpdateChannel}else{Get-ChannelId $cfg.CDNBaseUrl}
    $name=if($id -and $channels.ContainsKey($id)){$channels[$id][1]}else{'Unknown'}
    $files=@()
    $roots=@($cfg.InstallationPath)
    foreach($var in @('ProgramFiles','ProgramFiles(x86)')){
        $root=[Environment]::GetEnvironmentVariable($var)
        if($root){$roots+= Join-Path $root 'Microsoft Office'}
    }
    foreach($root in @($roots | Where-Object {$_} | Select-Object -Unique)){
        foreach($exe in @('WINWORD.EXE','EXCEL.EXE','OUTLOOK.EXE','POWERPNT.EXE','MSACCESS.EXE','VISIO.EXE','WINPROJ.EXE')){
            foreach($sub in @('root\Office16','Office16')){
                $p=Join-Path $root (Join-Path $sub $exe)
                if(Test-Path -LiteralPath $p -PathType Leaf){
                    try{$f=Get-Item -LiteralPath $p;$files += [pscustomobject]@{Path=$p;FileVersion=$f.VersionInfo.FileVersion;ProductVersion=$f.VersionInfo.ProductVersion}}catch{}
                }
            }
        }
    }
    return [pscustomobject]@{
        InstalledBuild=if($v){$v.ToString()}else{$null}
        VersionSource=if($v){'ClickToRun Inventory OfficePackageVersion'}else{'Unavailable - telemetry/file versions diagnostic only'}
        Products=if($inv.OfficeProductReleaseIds){$inv.OfficeProductReleaseIds}else{$cfg.ProductReleaseIds}
        Platform=$cfg.Platform;ChannelId=$id;ChannelName=$name;Configuration=$cfg;Inventory=$inv;OfficeBinaries=$files
    }
}
function Get-OfficePolicies {
    $names=@('UpdatePath','UpdateBranch','UpdateTargetVersion','TargetVersion','EnableAutomaticUpdates','OfficeMgmtCOM','UpdateDeadline','HideEnableDisableUpdates','HideUpdateNotifications')
    return [pscustomobject]@{
        Cloud=(Read-Reg 'SOFTWARE\Policies\Microsoft\cloud\office\16.0\Common\officeupdate' $names)
        GroupPolicy=(Read-Reg 'SOFTWARE\Policies\Microsoft\office\16.0\Common\officeupdate' $names)
    }
}
function Is-Enabled {param($Value) return ([string]$Value -match '^(1|true|yes)$')}
function Is-Disabled {param($Value) return ($null -ne $Value -and [string]$Value -match '^(0|false|no)$')}
function Resolve-OfficeSource {
    param($State,$Policy)
    $cfg=$State.Configuration
    $candidates=@(
        @{Name='Cloud UpdatePath';Value=$Policy.Cloud.UpdatePath;IsPath=$true},
        @{Name='Cloud UpdateBranch';Value=$Policy.Cloud.UpdateBranch;IsPath=$false},
        @{Name='Policy UpdatePath';Value=$Policy.GroupPolicy.UpdatePath;IsPath=$true},
        @{Name='Policy UpdateBranch';Value=$Policy.GroupPolicy.UpdateBranch;IsPath=$false},
        @{Name='ODT UpdateUrl';Value=$cfg.UpdateUrl;IsPath=$true},
        @{Name='UnmanagedUpdateURL';Value=$cfg.UnmanagedUpdateURL;IsPath=$true},
        @{Name='CDNBaseUrl';Value=$cfg.CDNBaseUrl;IsPath=$true}
    )
    $chosen=@($candidates|Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.Value)}|Select-Object -First 1)
    $id=$State.ChannelId;$source=if($cfg.UpdateChannel){'UpdateChannel'}else{'CDNBaseUrl'};$custom=$false;$transition=$false
    if($chosen.Count){
        # CDNBaseUrl is the original install channel and may differ from the
        # currently configured UpdateChannel. Do not mislabel it as the active source.
        if($chosen[0].Name -ne 'CDNBaseUrl' -or -not $cfg.UpdateChannel){$source=$chosen[0].Name}
        $value=[string]$chosen[0].Value
        $candidateId=Get-ChannelId $value
        if($chosen[0].IsPath -and $value -notmatch '^https?://officecdn\.microsoft\.com(?:\.edgesuite\.net)?/pr/[0-9a-f-]{36}/?$'){$custom=$true}
        if($chosen[0].Name -ne 'CDNBaseUrl' -and $candidateId -and $id -and $candidateId -ne $id){$transition=$true}
        if(-not $id){$id=$candidateId}
        if(-not $candidateId -and -not $custom -and $chosen[0].Name -ne 'CDNBaseUrl'){$transition=$true}
    }
    $pins=@($Policy.Cloud.UpdateTargetVersion,$Policy.Cloud.TargetVersion,$Policy.GroupPolicy.UpdateTargetVersion,$Policy.GroupPolicy.TargetVersion,$cfg.UpdateToVersion)|Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_)}|Select-Object -Unique
    $managed=(Is-Enabled $cfg.OfficeMgmtCOM) -or (Is-Enabled $Policy.Cloud.OfficeMgmtCOM) -or (Is-Enabled $Policy.GroupPolicy.OfficeMgmtCOM)
    $localDisabled=Is-Disabled $cfg.UpdatesEnabled
    $policyDisabled=(Is-Disabled $Policy.Cloud.EnableAutomaticUpdates) -or (Is-Disabled $Policy.GroupPolicy.EnableAutomaticUpdates)
    $baseId=Get-ChannelId $cfg.CDNBaseUrl
    $audienceId=Get-ChannelId $cfg.AudienceId
    $baseName=if($baseId -and $channels.ContainsKey($baseId)){$channels[$baseId][1]}else{$baseId}
    $audienceName=if($audienceId -and $channels.ContainsKey($audienceId)){$channels[$audienceId][1]}else{$audienceId}
    # Keep the legacy aggregate diagnostic but no longer use it as a blocker.
    return [pscustomobject]@{
        ChannelId=$id;Source=$source;CustomSource=$custom;ChannelTransition=$transition
        TargetVersions=@($pins);ExternallyManaged=$managed
        UpdatesDisabled=($localDisabled -or $policyDisabled)
        LocalAutomaticUpdatesDisabled=$localDisabled;PolicyAutomaticUpdatesDisabled=$policyDisabled
        OriginalChannelId=$baseId;OriginalChannelName=$baseName
        AudienceChannelId=$audienceId;AudienceChannelName=$audienceName;AudienceData=$cfg.AudienceData
        OriginalChannelDiffers=[bool]($baseId -and $id -and $baseId -ne $id)
        AudienceChannelDiffers=[bool]($audienceId -and $id -and $audienceId -ne $id)
    }
}
function Get-LatestRelease {
    param([string]$Id,[string]$Platform)
    if(-not $Id -or -not $channels.ContainsKey($Id)){throw 'Unrecognized Office channel GUID.'}
    if($Platform -notin @('x64','x86')){throw ('Unsupported or unknown Office architecture: '+$Platform)}
    $name=$channels[$Id][0]
    $uri='https://clients.config.office.net/releases/v1.0/filelist?channel={0}&arch={1}' -f [uri]::EscapeDataString($name),$Platform
    Write-OfficeLog ('Microsoft release discovery: '+$uri)
    $previousTls=[Net.ServicePointManager]::SecurityProtocol
    try{
        [Net.ServicePointManager]::SecurityProtocol=$previousTls -bor [Net.SecurityProtocolType]::Tls12
        $response=Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 45 -ErrorAction Stop
    }finally{[Net.ServicePointManager]::SecurityProtocol=$previousTls}
    $items=if($response.PSObject.Properties['value']){$response.value}elseif($response.PSObject.Properties['files']){$response.files}elseif($response.PSObject.Properties['fileList']){$response.fileList}else{$response}
    $builds=@()
    foreach($item in @($items)){
        if([string]$item.url -match ('^https?://officecdn\.microsoft\.com(?:\.edgesuite\.net)?/pr/'+[regex]::Escape($Id)+'/office/data/(16\.0\.\d{4,6}\.\d{1,6})/')){
            $builds += $Matches[1]
        }
    }
    $unique=@($builds|Sort-Object -Unique)
    if($unique.Count -ne 1){throw ('Release API did not return one unambiguous build for requested channel. Candidates: '+($unique -join ', '))}
    return [pscustomobject]@{Build=$unique[0];ChannelId=$Id;Channel=$channels[$Id][1];ApiChannel=$name;Source=$uri;QueriedLocal=(Get-Date).ToString('o');MatchingFiles=$builds.Count;Method='Microsoft file-list API'}
}
function Get-LatestReleaseFromHistory {
    param([string]$Id)
    $name=$channels[$Id][0]
    $labels=@{
        Current='^Current Channel$'
        MonthlyEnterprise='^Monthly Enterprise Channel$'
        SemiAnnual='^Semi-Annual Enterprise Channel(?:\s*\(.*\))?$'
    }
    if(-not $labels.ContainsKey($name)){throw 'No validated release-history fallback for this channel.'}
    $uri='https://learn.microsoft.com/en-us/officeupdates/update-history-microsoft365-apps-by-date'
    Write-OfficeLog ('Falling back to Microsoft supported versions table: '+$uri) WARN
    $previousTls=[Net.ServicePointManager]::SecurityProtocol
    try{
        [Net.ServicePointManager]::SecurityProtocol=$previousTls -bor [Net.SecurityProtocolType]::Tls12
        $html=(Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 45 -ErrorAction Stop).Content
    }finally{[Net.ServicePointManager]::SecurityProtocol=$previousTls}
    $builds=@()
    foreach($table in [regex]::Matches($html,'(?is)<table\b[^>]*>.*?</table>')){
        $rows=@([regex]::Matches($table.Value,'(?is)<tr\b[^>]*>.*?</tr>'))
        if($rows.Count -lt 2){continue}
        $headers=@([regex]::Matches($rows[0].Value,'(?is)<th\b[^>]*>(.*?)</th>') | ForEach-Object {
            [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>','')).Trim()
        })
        if($headers.Count -lt 4 -or $headers[0] -ne 'Channel' -or $headers[1] -ne 'Version' -or $headers[2] -ne 'Build' -or $headers[3] -ne 'Latest release date'){continue}
        foreach($row in @($rows | Select-Object -Skip 1)){
            $cells=@([regex]::Matches($row.Value,'(?is)<td\b[^>]*>(.*?)</td>') | ForEach-Object {
                [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>','')).Trim()
            })
            if($cells.Count -lt 4 -or $cells[0] -notmatch $labels[$name]){continue}
            if($cells[2] -match '^\d{4,6}\.\d{1,6}$'){$builds += [version]('16.0.'+$cells[2])}
        }
    }
    if(-not $builds.Count){throw 'Microsoft supported versions table did not yield a valid build for this channel.'}
    $latest=@($builds | Sort-Object -Descending | Select-Object -First 1)[0]
    return [pscustomobject]@{Build=$latest.ToString();ChannelId=$Id;Channel=$channels[$Id][1];ApiChannel=$name;Source=$uri;QueriedLocal=(Get-Date).ToString('o');MatchingFiles=$null;Method='Microsoft Learn supported versions table'}
}

function Get-OfficeApps {
    param([switch]$IncludeWebView)
    # Application executables only. Do not terminate OfficeClickToRun,
    # OfficeC2RClient, Windows services, Edge browser or OneDrive sync.
    $names=@('WINWORD','EXCEL','OUTLOOK','POWERPNT','MSACCESS','MSPUB','ONENOTE','ONENOTEM','VISIO','WINPROJ','LYNC','GROOVE','INFOPATH','MSOSYNC','MSOUC','MSTORE','OLK','OfficeHub','Microsoft.MicrosoftOfficeHub','TEAMS','MS-TEAMS','UCMapi','MSOHTMED')
    if($IncludeWebView){$names+=@('msedgewebview2','msedgewebview')}
    # Enumerate all sessions, including SYSTEM and disconnected RDP sessions.
    # Enumerating all processes avoids treating a missing named process as an error.
    foreach($p in @(Get-Process -ErrorAction Stop | Where-Object {$_.ProcessName -in $names})){
        $start=$null;$path=$null
        try{$start=$p.StartTime.ToUniversalTime().ToString('o')}catch{}
        try{$path=$p.Path}catch{}
        $kind=if($p.ProcessName -in @('msedgewebview2','msedgewebview')){'EdgeWebView'}else{'OfficeApplication'}
        [pscustomobject]@{Name=$p.ProcessName;PID=$p.Id;SessionId=$p.SessionId;StartedUtc=$start;Path=$path;Kind=$kind}
    }
}

function Set-NonForcedOfficeClosure {
    $r.ForceAppShutdown=$false
    $r.ClosureDecision='NonForcedOnly'
    $r.ClosureAssessmentLocal=(Get-Date).ToString('o')
    $r.ClosureCandidates=@(Get-OfficeApps -IncludeWebView)
    $r.ClosureRemaining=@($r.ClosureCandidates)
    $r.ClosureRemainingKnown=$true
    Write-OfficeLog 'Non-forced update only. No Office or WebView2 process will be terminated.' WARN
}

function Get-UpdateHints {
    # Undocumented C2R values are clues only, not success contracts.
    Read-Reg 'SOFTWARE\Microsoft\Office\ClickToRun\Updates' @('UpdateToVersion','UpdateReadyToApply','UpdateAvailable','UpdateDetectionLastRunTime','UpdateDownloadLastRunTime','UpdateApplyLastRunTime','UpdateDownloadState','UpdateApplyState','UpdateErrorCode')
}
function Get-RelatedEvents {
    try{
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=$started;Level=1,2,3} -MaxEvents 200 -ErrorAction Stop | Where-Object {$_.ProviderName -match 'Office|ClickToRun|Click-to-Run'})
        foreach($e in $events){[pscustomobject]@{Time=$e.TimeCreated.ToString('o');Id=$e.Id;Provider=$e.ProviderName;Level=$e.LevelDisplayName;Message=$e.Message}}
    }catch{Write-OfficeLog ('Application event query: '+$_.Exception.Message) WARN}
}
function Show-Summary {
    Write-Host ''
    Write-Host ('='*72) -ForegroundColor Cyan
    Write-Host ('  FINAL OFFICE PATCHING SUMMARY | '+$env:COMPUTERNAME) -ForegroundColor Cyan
    Write-Host ('='*72) -ForegroundColor Cyan
    $color=switch($r.StatusCode){0{'Green'} 1{'Red'} default{'Yellow'}}
    $fields=[ordered]@{
        'Result'=$r.Status;'Detail'=$r.Detail;'Status code'=$r.StatusCode
        'Elapsed'=((Get-Date)-$started).ToString()
        'Products'=$r.Before.Products;'Architecture'=$r.Before.Platform
        'Configured channel'=$r.Before.ChannelName;'Channel GUID'=$r.Before.ChannelId
        'Original install channel'=$r.Policy.ResolvedSource.OriginalChannelName
        'Audience channel (before)'=$r.Policy.ResolvedSource.AudienceChannelName
        'Audience GUID (after)'=$r.After.Configuration.AudienceId
        'Audience metadata (after)'=$r.After.Configuration.AudienceData
        'Local auto-updates disabled'=$r.Policy.ResolvedSource.LocalAutomaticUpdatesDisabled
        'Policy auto-updates disabled'=$r.Policy.ResolvedSource.PolicyAutomaticUpdatesDisabled
        'External update management'=$r.Policy.ResolvedSource.ExternallyManaged
        'Custom update source'=$r.Policy.ResolvedSource.CustomSource
        'Configured version pin(s)'=$r.Policy.ResolvedSource.TargetVersions
        'Installed before'=$r.Before.InstalledBuild;'Latest published build'=$r.Release.Build
        'Expected build'=$r.ExpectedBuild;'Installed after'=$r.After.InstalledBuild
        'Release lookup method'=$r.Release.Method;'Release source'=$r.Release.Source
        'Version comparison'=$r.LatestComparison;'Update requested'=$r.UpdateRequested
        'Updater exit code'=$r.UpdaterExitCode;'Completion verified'=$r.UpdateCompletionVerified
        'Forced closure decision'=$r.ClosureDecision
        'Technician approved closure'=$r.ClosureApproved
        'Approval local time'=$r.ClosureApprovalLocal
        'Closure candidates'=@($r.ClosureCandidates).Count
        'Force-terminated processes'=@($r.ClosureAttemptResults | Where-Object {$_.Outcome -eq 'Terminated'}).Count
        'Closure errors / unconfirmed'=@($r.ClosureAttemptResults | Where-Object {$_.Outcome -notin @('Terminated','AlreadyExited')}).Count
        'Remaining after closure pass'=if($r.ClosureRemainingKnown){@($r.ClosureRemaining).Count}else{'Unknown / not assessed'}
        'Native forced closure permitted'=$r.ForceAppShutdown;'Apps running before'=@($r.AppsBefore).Count
        'Original apps exited'=@($r.OriginalAppsExited).Count
        'Original apps still running'=@($r.OriginalAppsStillRunning).Count
        'Office restart may be needed'=$r.ApplicationRestartMayBeNeeded
        'Windows restart requested'='No';'Text log'=$r.LogFile;'JSON report'=$r.JsonFile
        'Text log failed'=$r.LogFailed;'JSON log failed'=$r.JsonFailed
    }
    foreach($key in $fields.Keys){
        $v=$fields[$key];if($null -eq $v -or [string]::IsNullOrWhiteSpace([string]$v)){$v='Not available / not applicable'}
        $c=if($key -in @('Result','Detail','Status code')){$color}else{'Gray'}
        Write-Host ('  {0,-30}: {1}' -f $key,($v -join ', ')) -ForegroundColor $c
    }
    foreach($a in $r.ClosureAttemptResults){
        $c=if($a.Outcome -eq 'Terminated'){'Green'}elseif($a.Outcome -eq 'AlreadyExited'){'Gray'}else{'Yellow'}
        Write-Host ('  Closure: {0} | {1} PID={2} session={3} {4} {5}' -f $a.Outcome,$a.Name,$a.PID,$a.SessionId,$a.Error,$a.HResult) -ForegroundColor $c
    }
    foreach($a in $r.ClosureRemaining){Write-Host ('  Remaining after closure: {0} PID={1} session={2}' -f $a.Name,$a.PID,$a.SessionId) -ForegroundColor Yellow}
    foreach($a in $r.OriginalAppsExited){Write-Host ('  Exited: {0} PID={1} session={2} (cause not verified)' -f $a.Name,$a.PID,$a.SessionId)}
    foreach($a in $r.OriginalAppsStillRunning){Write-Host ('  Still running: {0} PID={1} session={2}' -f $a.Name,$a.PID,$a.SessionId) -ForegroundColor Yellow}
    if($r.ApplicationRestartMayBeNeeded){Write-Host '  NEXT: Close all Office applications, reopen if needed, and rerun verification.' -ForegroundColor Yellow}
    if($r.StatusCode -ne 0){Write-Host '  Review diagnostics and JSON report before retrying.' -ForegroundColor Yellow}
}
function Invoke-OfficePatch {
    Section '1 | OFFICE INVENTORY AND UPDATE POLICY'
    $r.Before=Get-OfficeState
    if($null -eq $r.Before){Set-Result 'NoClickToRunDetected' 2 'No Click-to-Run installation found. MSI/Store Office is outside this script; check separately.';return}
    $r.After=$r.Before
    Write-OfficeLog ('Products: {0}; architecture: {1}; channel: {2} ({3}); installed: {4}; source: {5}' -f ($r.Before.Products -join ','),$r.Before.Platform,$r.Before.ChannelName,$r.Before.ChannelId,$r.Before.InstalledBuild,$r.Before.VersionSource)
    Write-OfficeLog ('Configuration / inventory: '+(ConvertTo-Json $r.Before -Depth 7 -Compress))
    $r.Policy=Get-OfficePolicies;$source=Resolve-OfficeSource $r.Before $r.Policy
    $r.Policy|Add-Member -NotePropertyName ResolvedSource -NotePropertyValue $source
    Write-OfficeLog ('Policy and configured source: '+(ConvertTo-Json $r.Policy -Depth 7 -Compress))
    Write-OfficeLog ('Configured channel: {0} | Original installation channel: {1} | Audience channel: {2} | Audience data: {3}' -f $r.Before.ChannelName,$source.OriginalChannelName,$source.AudienceChannelName,$source.AudienceData)
    if($source.OriginalChannelDiffers){Write-OfficeLog 'Original CDNBaseUrl differs from configured channel. Using the configured update channel for comparison; no registry changes.' WARN}
    if($source.AudienceChannelDiffers){Write-OfficeLog 'Audience metadata differs from configured channel; an existing channel transition may be pending. Allow Office to service its existing assignment; the script does not initiate a channel switch.' WARN}
    $r.AppsBefore=@(Get-OfficeApps);$r.UpdateHintsBefore=Get-UpdateHints
    Write-OfficeLog ('Office processes: '+(ConvertTo-Json -InputObject $r.AppsBefore -Depth 4 -Compress))
    Section '2 | CHANNEL RELEASE COMPARISON'
    if(-not $r.Before.InstalledBuild){Set-Result 'InstalledVersionUnverified' 2 'Authoritative OfficePackageVersion missing or invalid; cannot safely verify update.';return}
    if($source.ChannelTransition){Set-Result 'ChannelTransitionOrConflict' 2 'Configured source or policy differs from active channel. Resolve assignment first; no channel changes made.';return}
    try{$r.Release=Get-LatestRelease -Id $source.ChannelId -Platform $r.Before.Platform}
    catch{
        Write-OfficeLog ('File-list API lookup failed: '+$_.Exception.Message) WARN
        try{$r.Release=Get-LatestReleaseFromHistory -Id $source.ChannelId}
        catch{Set-Result 'LatestVersionUnknown' 2 ('Cannot verify latest release: '+$_.Exception.Message);return}
    }
    $current=[version]$r.Before.InstalledBuild;$latest=[version]$r.Release.Build
    $r.LatestComparison=if($current -eq $latest){'Current'}elseif($current -gt $latest){'NewerThanPublished'}else{'Behind'}
    Write-OfficeLog ('Installed: {0} | Published: {1} | Comparison: {2}' -f $current,$latest,$r.LatestComparison)
    if($source.LocalAutomaticUpdatesDisabled){
        Write-OfficeLog 'ADVISORY: Local automatic Office updates are disabled (UpdatesEnabled=False). Manual update will be attempted if otherwise eligible. The preference will not be changed.' WARN
    }
    if($source.CustomSource){
        Set-Result 'CustomUpdateSource' 2 'Custom update source detected. Public CDN build is diagnostic only; available build at configured source is unverified.';return
    }
    if($source.ExternallyManaged){
        Set-Result 'ExternallyManagedUpdates' 2 'OfficeMgmtCOM indicates external management. Defer to the approved update manager.';return
    }
    if($source.PolicyAutomaticUpdatesDisabled){
        Set-Result 'AutomaticUpdatesDisabledByPolicy' 2 'Explicit machine update policy disables automatic updates. Manual patching deferred for policy review; no policy changed.';return
    }
    $expected=$latest
    if($source.TargetVersions.Count -gt 0){
        if($source.TargetVersions.Count -ne 1){Set-Result 'ConflictingVersionPolicies' 2 'Multiple version targets configured; review policy.';return}
        $pin=Convert-Build $source.TargetVersions[0]
        if($null -eq $pin -or $pin -gt $latest){Set-Result 'TargetVersionUnverified' 2 'Target build could not be validated against published release.';return}
        $expected=$pin
        if($expected -lt $latest){Write-OfficeLog ('Configured target {0} below public channel latest {1}; not overriding policy.' -f $expected,$latest) WARN}
    }
    $r.ExpectedBuild=$expected.ToString()
    Write-OfficeLog ('Comparison target: {0}; native updater will use existing source/channel and version policy.' -f $expected)
    if($current -gt $expected){Set-Result 'NewerThanTarget' 2 'Installed build newer than comparison target. No downgrade requested.';return}
    if($current -eq $expected){
        $r.UpdateCompletionVerified=$true
        if($expected -lt $latest){Set-Result 'AtPolicyTarget' 2 'At configured target, below public channel latest.'}else{Set-Result 'AlreadyCurrent' 0 'Installed inventory matches latest published channel build.'}
        return
    }
    if($ScanOnly){Set-Result 'UpdateAvailableAuditOnly' 2 'Newer permitted build available; audit made no changes.';return}
    if(-not (Save-Report 'BeforeUpdate')){Set-Result 'ReportWriteFailed' 1 'Cannot persist pre-update report. Update not submitted.';return}
    Section '3 | SUBMIT OFFICE UPDATE'
    $clientPaths=@()
    foreach($var in @('CommonProgramFiles','CommonProgramFiles(x86)')){
        $common=[Environment]::GetEnvironmentVariable($var)
        if($common){$clientPaths+= Join-Path $common 'Microsoft Shared\ClickToRun\OfficeC2RClient.exe'}
    }
    $found=@($clientPaths|Where-Object {Test-Path -LiteralPath $_ -PathType Leaf}|Select-Object -First 1)
    if(-not $found.Count){Set-Result 'UpdaterMissing' 1 'OfficeC2RClient.exe not found.';return}
    $r.UpdaterPath=$found[0]
    $svc=Get-Service -Name ClickToRunSvc -ErrorAction Stop
    Write-OfficeLog ('ClickToRunSvc state: '+$svc.Status)
    $sig=Get-AuthenticodeSignature -FilePath $r.UpdaterPath
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation'){Set-Result 'UpdaterSignatureUnverified' 1 'Updater signature could not be verified as Microsoft.';return}
    # Preserve original Office application inventory for final restart checks.
    $r.AppsBefore=@(Get-OfficeApps)
    Set-NonForcedOfficeClosure
    $r.ForceDecisionLocal=(Get-Date).ToString('o')
    $r.UpdaterArguments="/update user displaylevel=false forceappshutdown=false"
    Write-OfficeLog ('Submitting: {0} {1}' -f $r.UpdaterPath,$r.UpdaterArguments)
    if(-not (Save-Report 'ReadyToSubmit')){Set-Result 'ReportWriteFailed' 1 'Cannot save final pre-update report; update not submitted.';return}
    $script:client=Start-Process -FilePath $r.UpdaterPath -ArgumentList $r.UpdaterArguments -WindowStyle Hidden -PassThru -ErrorAction Stop
    $r.UpdateRequested=$true;$r.UpdaterPID=$script:client.Id
    [void](Save-Report 'UpdateSubmitted')
    Section '4 | VERIFY INSTALLED BUILD'
    $timer=[Diagnostics.Stopwatch]::StartNew();$last='';$stable=0;$lastLog=-60
    while($timer.Elapsed.TotalMinutes -lt $TimeoutMinutes){
        try{
            $r.After=Get-OfficeState
            if($script:client.HasExited){$r.UpdaterExitCode=$script:client.ExitCode}
            $observed=if($r.After.InstalledBuild){[version]$r.After.InstalledBuild}else{$null}
            if($r.After -and $r.After.ChannelId -ne $r.Before.ChannelId){Set-Result 'ChannelChangedDuringUpdate' 2 'Channel changed during servicing. Reassess against new channel.';return}
            if($last -ne [string]$observed -or $timer.Elapsed.TotalSeconds-$lastLog -ge 60){
                Write-OfficeLog ('Installed inventory: {0}; target: {1}; client exit: {2}; elapsed: {3:N1} min' -f $observed,$expected,$r.UpdaterExitCode,$timer.Elapsed.TotalMinutes)
                $lastLog=$timer.Elapsed.TotalSeconds
            }
            $last=[string]$observed
            if($null -ne $observed -and $observed -eq $expected){$stable++}else{$stable=0}
            if($stable -ge 2){
                $r.UpdateCompletionVerified=$true
                if($expected -lt $latest){Set-Result 'UpdatedToPolicyTarget' 2 'Installed target verified; public channel latest is newer.'}
                elseif($null -ne $r.UpdaterExitCode -and $r.UpdaterExitCode -ne 0){Set-Result 'BuildVerifiedClientError' 1 'Target inventory verified but updater returned nonzero exit; review diagnostics.'}
                else{Set-Result 'UpdatedVerified' 0 'Authoritative installed inventory now matches target build.'}
                return
            }
        }catch{$stable=0;Write-OfficeLog ('Verification query failed; retrying: '+$_.Exception.Message) WARN}
        Start-Sleep -Seconds 10
    }
    $r.AppsAfter=@(Get-OfficeApps);$r.UpdateHintsAfter=Get-UpdateHints
    if($null -ne $r.UpdaterExitCode -and $r.UpdaterExitCode -ne 0){
        Set-Result 'UpdaterErrorBuildUnverified' 1 ('Updater exit {0}; target not verified. Office may need to close/restart.' -f $r.UpdaterExitCode)
    }elseif($r.AppsAfter.Count -gt 0){
        $r.ApplicationRestartMayBeNeeded=$true
        Set-Result 'PossiblyWaitingForOfficeRestart' 2 'Target not verified within observation window; apps remain open. Close/restart Office and rerun. Servicing may still be running.'
    }else{
        Set-Result 'UpdateCompletionUnverified' 2 'Target not verified within observation window. Update may be downloading, applying, withheld by policy/rollout, or failed. Servicing was not cancelled.'
    }
}
function Invoke-OfficeUpdate {
    try{
        [void][IO.Directory]::CreateDirectory($LogDirectory)
        Section 'MICROSOFT OFFICE | CHANNEL-AWARE PATCHING'
        Write-OfficeLog ('Endpoint: {0}; PC local time: {1:o}; scan only: {2}; timeout: {3} min' -f $env:COMPUTERNAME,$started,[bool]$ScanOnly,$TimeoutMinutes)
        [void](Save-Report 'Started')
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        $principal=New-Object Security.Principal.WindowsPrincipal($identity)
        if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator privileges required.'}
        if([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess){throw 'Run in 64-bit PowerShell.'}
        $mutex=New-Object System.Threading.Mutex($false,'Global\WindowsUpdateScripts.OfficePatching')
        try{$owned=$mutex.WaitOne(0)}catch [System.Threading.AbandonedMutexException]{$owned=$true}
        if(-not $owned){Set-Result 'AnotherScriptRunning' 2 'Another Office patching script holds mutex; no update started.'}
        else{Invoke-OfficePatch}
    }catch{
        Set-Result 'Error' 1 $_.Exception.Message
        Write-OfficeLog ('Exception: {0}; HRESULT: 0x{1:X8}; Error ID: {2}; Category: {3}' -f $_.Exception.GetType().FullName,([long]$_.Exception.HResult -band 4294967295L),$_.FullyQualifiedErrorId,$_.CategoryInfo) ERROR
        Write-OfficeLog ([string]$_.InvocationInfo.PositionMessage) ERROR
        Write-OfficeLog ([string]$_.ScriptStackTrace) ERROR
    }finally{
        try{
            if($owned){
                $r.AppsAfter=@(Get-OfficeApps);$r.UpdateHintsAfter=Get-UpdateHints
                foreach($a in $r.AppsBefore){
                    $same=@($r.AppsAfter|Where-Object {$_.PID -eq $a.PID -and $_.Name -eq $a.Name -and (-not $a.StartedUtc -or -not $_.StartedUtc -or $_.StartedUtc -eq $a.StartedUtc)})
                    if($same.Count){$r.OriginalAppsStillRunning+= $a}else{$r.OriginalAppsExited+= $a}
                }
                if($r.UpdateRequested -and $r.OriginalAppsStillRunning.Count){
                    $r.ApplicationRestartMayBeNeeded=$true
                    Write-OfficeLog 'Original Office processes remain running. Loaded binaries may still be old; close/restart to verify runtime version.' WARN
                    if($r.StatusCode -eq 0){$r.Status='InstalledBuildVerifiedAppRestartMayBeNeeded';$r.StatusCode=2;$r.Detail='Installed target verified; original processes remain open, runtime completion not confirmed.'}
                }
                if($r.UpdateRequested -and -not $r.UpdateCompletionVerified -and $r.AppsAfter.Count){$r.ApplicationRestartMayBeNeeded=$true}
                if($r.ClosureError -and $r.StatusCode -eq 0){
                    $r.Status='BuildVerifiedClosureErrors';$r.StatusCode=1
                    $r.Detail='Installed target verified, but one or more requested process terminations failed or could not be confirmed.'
                }
                if($r.UpdateRequested -and $script:client -and $script:client.HasExited){$r.UpdaterExitCode=$script:client.ExitCode}
                if($r.UpdateRequested -and $null -ne $r.UpdaterExitCode -and $r.UpdaterExitCode -ne 0 -and $r.StatusCode -eq 0){$r.Status='BuildVerifiedClientError';$r.StatusCode=1}
                if($r.UpdateRequested -and (-not $r.UpdateCompletionVerified -or $r.StatusCode -eq 1)){$r.RelatedEvents=@(Get-RelatedEvents)}
                Write-OfficeLog ('Original Office processes exited: {0}; still running: {1}; currently running: {2}' -f $r.OriginalAppsExited.Count,$r.OriginalAppsStillRunning.Count,$r.AppsAfter.Count)
                Write-OfficeLog ('Final update hints: '+(ConvertTo-Json -InputObject $r.UpdateHintsAfter -Compress))
                foreach($event in $r.RelatedEvents){Write-OfficeLog ('Related Application event (not necessarily causal): '+(ConvertTo-Json $event -Compress)) WARN}
            }
        }catch{Write-OfficeLog ('Final diagnostics incomplete: '+$_.Exception.Message) ERROR;$r.StatusCode=1}
        try{if($owned -and $mutex){$mutex.ReleaseMutex()};if($mutex){$mutex.Dispose()}}catch{}
        [void](Save-Report 'Completed')
        Show-Summary
    }
    [pscustomobject]$r | Select-Object Computer,Status,StatusCode,Detail,ExpectedBuild,UpdateRequested,UpdateCompletionVerified,ApplicationRestartMayBeNeeded,ClosureDecision,ClosureApproved,ClosureError,UpdaterExitCode,LogFile,JsonFile,LogFailed,JsonFailed,@{Name='BeforeBuild';Expression={$_.Before.InstalledBuild}},@{Name='AfterBuild';Expression={$_.After.InstalledBuild}}
    if($ExitWithCode){exit $r.StatusCode}
}

# Execute the complete workflow when this file is run or pasted into PowerShell.
# Default: non-forced servicing; no process termination.
Invoke-OfficeUpdate
