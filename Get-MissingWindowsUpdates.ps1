#Requires -Version 5.1
<#
.SYNOPSIS
    Reports missing, applicable Windows updates without installing anything.
.DESCRIPTION
    Runs an online Windows Update Agent (WUA) scan against the configured
    update source (Windows Update, Microsoft Update or WSUS, as configured).
    Includes optional, non-hidden updates and excludes superseded updates
    according to WUA's normal search behavior.

    Reports normal/security updates, drivers/firmware and OS feature updates.
    Does not register update services, download payloads, accept EULAs,
    install updates, change policy or restart the computer.

    If WUA reports a blocking reboot or a busy installer, reports the blocker
    rather than presenting the offered updates as currently installable.
    Applicability and global installer readiness are not a guarantee that
    an individual update will download or install successfully.

    Also reports Office Click-to-Run build, configured channel and release lag.
    Office metadata is queried from Microsoft; no Office updates are initiated.
    Run in Windows PowerShell 5.1, preferably elevated or as SYSTEM.
    No external modules are required. Does not exit the calling console.
#>
[CmdletBinding()]
param([switch]$PassThru)
. (Join-Path $PSScriptRoot 'Get-WindowsUpdatePolicy.ps1')

function Get-UpdateGroup {
    param([Parameter(Mandatory)] $Update)

    $title = [string]$Update.Title
    if ([int]$Update.Type -eq 2 -or
        $title -match '\b(?:firmware|BIOS|UEFI|microcode)\b') {
        return 'DriverFirmware'
    }

    $upgrade = $false
    $windowsProduct = $false
    $categories = $Update.Categories
    for ($i = 0; $i -lt $categories.Count; $i++) {
        $category = $categories.Item($i)
        if ([string]$category.CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5' -or
            $category.Name -eq 'Upgrades') {
            $upgrade = $true
        }
        if ($category.Type -eq 'Product' -and
            $category.Name -match '^Windows\s+(?:10|11|Server)\b') {
            $windowsProduct = $true
        }
    }

    $osTitle = $title -match '^\s*(?:(?:Feature update (?:to|for)|Upgrade to)\s+)?Windows\s+(?:10|11|Server)\b'
    $featureTitle = (
        $title -match '^\s*(?:Feature update (?:to|for)|Upgrade to)\s+Windows\b' -or
        $title -match '^\s*Windows\s+(?:10|11)\s*,?\s*version\s+\d{2}H[12]\b' -or
        ($title -match '\benablement package\b' -and $title -match '\bWindows\s+(?:10|11)\b')
    )

    if ($featureTitle -or ($upgrade -and ($osTitle -or $windowsProduct))) {
        return 'Feature'
    }
    if($upgrade){return 'OtherUpgrade'}
    return 'Software'
}

function Write-UpdateGroup {
    param(
        [string]$Heading,
        [AllowEmptyCollection()][object[]]$Entries
    )
    Write-Host ''
    Write-Host ('{0} ({1})' -f $Heading, $Entries.Count) -ForegroundColor Cyan
    Write-Host ('-' * 64) -ForegroundColor DarkGray
    if ($Entries.Count -eq 0) {
        Write-Host '  None' -ForegroundColor DarkGray
        return
    }
    foreach ($entry in $Entries | Sort-Object -Property Title, KB) {
        $label = $entry.Title
        if ($entry.KB) {
            $missingKB = @($entry.KB -split ', ' | Where-Object {
                $label -notmatch ('(?i)\b' + [regex]::Escape($_) + '\b')
            })
            if ($missingKB.Count -gt 0) {
                $label += ' [' + ($missingKB -join ', ') + ']'
            }
        }
        Write-Host ('  - ' + $label)
    }
}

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


# Office audit helpers (derived from the standalone Office updater).
function Get-OfficeHistory {
    param([string]$Id)
    $name = $channels[$Id][0]
    $labels = @{
        Current = '^Current Channel$'
        MonthlyEnterprise = '^Monthly Enterprise Channel$'
        SemiAnnual = '^Semi-Annual Enterprise Channel(?:\s*\((?!Preview)[^)]*\))?$'
        SemiAnnualPreview = '^Semi-Annual Enterprise Channel\s*\(Preview\)$'
    }
    $lt = @{PerpetualVL2021='2021';PerpetualVL2024='2024'}
    if ($labels.ContainsKey($name)) {
        $uri = 'https://learn.microsoft.com/en-us/officeupdates/update-history-microsoft365-apps-by-date'
    } elseif ($lt.ContainsKey($name)) {
        $uri = 'https://learn.microsoft.com/en-us/officeupdates/update-history-office-' + $lt[$name]
    } else { throw 'No validated release history for this channel.' }
    $tls = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $tls -bor [Net.SecurityProtocolType]::Tls12
        $html = (Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop).Content
    } finally { [Net.ServicePointManager]::SecurityProtocol = $tls }
    $culture = [Globalization.CultureInfo]::GetCultureInfo('en-US')
    $records = @(
        foreach ($table in [regex]::Matches($html,'(?is)<table\b[^>]*>.*?</table>')) {
            $rows = @([regex]::Matches($table.Value,'(?is)<tr\b[^>]*>.*?</tr>'))
            if ($rows.Count -lt 2) { continue }
            $headers = @([regex]::Matches($rows[0].Value,'(?is)<th\b[^>]*>(.*?)</th>') | ForEach-Object {
                [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>','')).Trim()
            })
            if ($lt.ContainsKey($name)) {
                # The volume-licensed table precedes the retail table on these pages.
                if ($headers.Count -ne 2 -or $headers[0] -ne 'Release date' -or $headers[1] -ne 'Version number') { continue }
                $expectedVersion = if ($name -eq 'PerpetualVL2024') {'2408'} else {'2108'}
                foreach ($row in @($rows | Select-Object -Skip 1)) {
                    $cells = @([regex]::Matches($row.Value,'(?is)<td\b[^>]*>(.*?)</td>') | ForEach-Object {
                        [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>','')).Trim()
                    })
                    if ($cells.Count -ne 2) { continue }
                    $date = [datetime]::MinValue
                    if (-not [datetime]::TryParse($cells[0],$culture,[Globalization.DateTimeStyles]::None,[ref]$date)) { continue }
                    if ($cells[1] -match ('Version\s+('+ $expectedVersion +')\s*\(Build\s+(\d{4,6}\.\d{1,6})\)')) {
                        [pscustomobject]@{Version=$Matches[1];Build=[version]('16.0.'+$Matches[2]);Date=$date.Date;PublishedReference=$true}
                    }
                }
                # Do not read retail rows, even when they contain the same version.
                break
            }
            if ($headers.Count -ge 4 -and $headers[0] -eq 'Channel' -and $headers[1] -eq 'Version' -and $headers[2] -eq 'Build' -and $headers[3] -eq 'Latest release date') {
                foreach ($row in @($rows | Select-Object -Skip 1)) {
                    $cells = @([regex]::Matches($row.Value,'(?is)<td\b[^>]*>(.*?)</td>') | ForEach-Object {
                        [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>','')).Trim()
                    })
                    if ($cells.Count -lt 4 -or $cells[0] -notmatch $labels[$name] -or $cells[2] -notmatch '^\d{4,6}\.\d{1,6}$') { continue }
                    $date = [datetime]::MinValue
                    if ([datetime]::TryParse($cells[3],$culture,[Globalization.DateTimeStyles]::None,[ref]$date)) {
                        [pscustomobject]@{Version=$cells[1];Build=[version]('16.0.'+$cells[2]);Date=$date.Date;PublishedReference=$true}
                    }
                }
                continue
            }
            if ($headers.Count -lt 3 -or $headers[0] -ne 'Year' -or $headers[1] -ne 'Release Date') { continue }
            $idx = -1
            for ($h=2; $h -lt $headers.Count; $h++) {
                if ($headers[$h] -match $labels[$name]) { $idx=$h; break }
            }
            if ($idx -lt 0) { continue }
            $year = ''
            foreach ($row in @($rows | Select-Object -Skip 1)) {
                $cells = @([regex]::Matches($row.Value,'(?is)<td\b[^>]*>(.*?)</td>') | ForEach-Object {
                    [Net.WebUtility]::HtmlDecode(($_.Groups[1].Value -replace '<[^>]+>',' ')).Trim()
                })
                if ($cells.Count -eq 0) { continue }
                $offset = 0
                if ($cells[0] -match '^\d{4}$') { $year=$cells[0] }
                elseif ($cells.Count -eq ($headers.Count-1) -and $year) { $offset=1 }
                else { continue }
                if ($cells.Count -le ($idx-$offset)) { continue }
                $date = [datetime]::MinValue
                if (-not [datetime]::TryParse(($cells[1-$offset]+' '+$year),$culture,[Globalization.DateTimeStyles]::None,[ref]$date)) { continue }
                foreach ($m in [regex]::Matches($cells[$idx-$offset],'(?i)Version\s+(\d{4})\s*\(Build\s+(\d{4,6}\.\d{1,6})\)')) {
                    [pscustomobject]@{Version=$m.Groups[1].Value;Build=[version]('16.0.'+$m.Groups[2].Value);Date=$date.Date;PublishedReference=$false}
                }
            }
        }
    )
    if (-not $records.Count) { throw 'No matching channel release history was returned.' }
    # If a build is listed twice, use its first release date.
    return @($records | Group-Object Build | ForEach-Object {
        $first = $_.Group | Sort-Object Date | Select-Object -First 1
        $first.PublishedReference = [bool](@($_.Group | Where-Object PublishedReference).Count)
        $first
    })
}

function Write-OfficeField {
    param([string]$Label,$Value,[string]$Color='Gray')
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { $Value='Unknown' }
    Write-Host ('  {0,-25} {1}' -f ($Label+':'),$Value) -ForegroundColor $Color
}

# Summary state is separate from detailed console diagnostics.
$script:AuditSummary = [ordered]@{
    WindowsText = 'Unknown - audit not completed'
    WindowsColor = 'Yellow'
    WindowsAction = $null
    DeferredUpdates = @()
    PolicyInventoryComplete = $false
    InstallerBlockers = @()
    UpdateDisableSnapshot = $null
    OfficeText = 'Unknown - audit not completed'
    OfficeColor = 'Yellow'
    OfficeAction = $null
}

function Invoke-OfficeAudit {
    $ErrorActionPreference = 'Stop'
    Write-Host ''
    Write-Host 'MICROSOFT OFFICE / MICROSOFT 365 APPS' -ForegroundColor Cyan
    Write-Host ('-' * 64) -ForegroundColor DarkGray
    try {
        $state = Get-OfficeState
        if ($null -eq $state) {
            $script:AuditSummary.OfficeText = 'No Click-to-Run detected'
            $script:AuditSummary.OfficeColor = 'Gray'
            Write-Host '  No Click-to-Run Office detected. MSI/Store Office version and channel not assessed.' -ForegroundColor DarkGray
            return
        }
        $source = Resolve-OfficeSource $state (Get-OfficePolicies)
        $id = $source.ChannelId
        $channel = if ($id -and $channels.ContainsKey($id)) { $channels[$id][1] } else { 'Unknown' }
        Write-OfficeField 'Products' ($state.Products -join ', ')
        Write-OfficeField 'Architecture' $state.Platform
        Write-OfficeField 'Configured channel' $channel
        if ($source.OriginalChannelDiffers) { Write-OfficeField 'Original channel' $source.OriginalChannelName }
        if ($source.AudienceChannelDiffers) { Write-OfficeField 'Audience channel' $source.AudienceChannelName 'Yellow' }
        Write-OfficeField 'Installed build' $state.InstalledBuild
        if (-not $state.InstalledBuild) {
            Write-OfficeField 'Reported build (unverified)' $state.Configuration.VersionToReport 'Yellow'
            $script:AuditSummary.OfficeText = 'Unknown - installed build unverified'
            $script:AuditSummary.OfficeAction = 'Verify Office inventory'
            Write-OfficeField 'Status' 'UNKNOWN - installed package inventory unavailable.' 'Yellow'
            return
        }
        $current = [version]$state.InstalledBuild
        if ($source.ChannelTransition -or $source.AudienceChannelDiffers) {
            Write-OfficeField 'Channel advisory' 'Channel assignment differs; comparison is against configured channel only.' 'Yellow'
        }
        if (-not $id -or -not $channels.ContainsKey($id)) {
            $script:AuditSummary.OfficeText = 'Unknown - channel not identified'
            $script:AuditSummary.OfficeAction = 'Verify Office channel'
            Write-OfficeField 'Status' 'UNKNOWN - channel could not be identified.' 'Yellow'
            return
        }

        $release = $null
        $history = @()
        $apiError = $null
        $historyError = $null
        try { $release = Get-LatestRelease -Id $id -Platform $state.Platform }
        catch { $apiError = $_.Exception.Message }
        try { $history = @(Get-OfficeHistory -Id $id) }
        catch { $historyError = $_.Exception.Message }
        $published = @($history | Where-Object PublishedReference)
        if ($release) {
            $latest = [version]$release.Build
            Write-OfficeField 'Reference' $release.Method
        } elseif ($published.Count) {
            $latest = ($published | Sort-Object Build -Descending | Select-Object -First 1).Build
            Write-OfficeField 'Reference' 'Microsoft Learn release history (API unavailable)'
        } else {
            $script:AuditSummary.OfficeText = 'Unknown - latest build unavailable'
            $script:AuditSummary.OfficeAction = 'Retry Office release lookup'
            Write-OfficeField 'Status' 'UNKNOWN - latest channel build unavailable.' 'Yellow'
            if ($apiError) { Write-OfficeField 'Release API' $apiError 'Yellow' }
            if ($historyError) { Write-OfficeField 'Release history' $historyError 'Yellow' }
            return
        }
        $installedRecord = $history | Where-Object { $_.Build -eq $current } | Select-Object -First 1
        $latestRecord = $history | Where-Object { $_.Build -eq $latest } | Select-Object -First 1
        if ($installedRecord) {
            Write-OfficeField 'Installed version' $installedRecord.Version
            Write-OfficeField 'Installed release date' ($installedRecord.Date.ToString('yyyy-MM-dd'))
        } else { Write-OfficeField 'Installed version' 'Unknown - exact build not matched in channel history' }
        Write-OfficeField 'Latest channel build' $latest
        if ($latestRecord) {
            Write-OfficeField 'Latest channel version' $latestRecord.Version
            Write-OfficeField 'Latest release date' ($latestRecord.Date.ToString('yyyy-MM-dd'))
        }
        if ($current -lt $latest) {
            $script:AuditSummary.OfficeText = ('Behind channel ({0} -> {1})' -f $current,$latest)
            $script:AuditSummary.OfficeAction = 'Update Office'
            Write-OfficeField 'Channel status' 'BEHIND' 'Yellow'
            if ($installedRecord -and $latestRecord -and $latestRecord.Date -ge $installedRecord.Date) {
                $days = ($latestRecord.Date - $installedRecord.Date).Days
                $script:AuditSummary.OfficeText = ('{0} days behind ({1} -> {2})' -f $days,$current,$latest)
                Write-OfficeField 'Release-date lag' ("{0} day(s) behind latest build" -f $days) 'Yellow'
            } else { Write-OfficeField 'Release-date lag' 'Unknown - exact release dates not available' 'Yellow' }
        } elseif ($current -eq $latest) {
            $script:AuditSummary.OfficeText = ('Current ({0})' -f $current)
            $script:AuditSummary.OfficeColor = 'Green'
            Write-OfficeField 'Channel status' 'CURRENT' 'Green'
            Write-OfficeField 'Release-date lag' '0 days' 'Green'
        } else {
            $script:AuditSummary.OfficeText = 'Newer than published reference'
            $script:AuditSummary.OfficeAction = 'Verify Office channel/build'
            Write-OfficeField 'Channel status' 'NEWER THAN PUBLISHED REFERENCE - verify channel assignment' 'Yellow'
        }

        if ($source.TargetVersions.Count) { Write-OfficeField 'Configured target(s)' ($source.TargetVersions -join ', ') 'Yellow' }
        if ($source.CustomSource) { Write-OfficeField 'Availability' 'Custom update source; public build is reference only.' 'Yellow' }
        elseif ($source.ExternallyManaged) { Write-OfficeField 'Availability' 'Externally managed; approved build not verified.' 'Yellow' }
        elseif ($source.ChannelTransition -or $source.AudienceChannelDiffers) { Write-OfficeField 'Availability' 'Channel transition/conflict; actual target not verified.' 'Yellow' }
        elseif ($source.TargetVersions.Count -gt 1) { Write-OfficeField 'Availability' 'Conflicting version targets; actual target not verified.' 'Yellow' }
        elseif ($source.TargetVersions.Count -eq 1) {
            $pin = Convert-Build $source.TargetVersions[0]
            if (-not $pin -or $pin -gt $latest) { Write-OfficeField 'Availability' 'Configured target could not be validated.' 'Yellow' }
            elseif ($current -eq $pin) { Write-OfficeField 'Availability' 'At configured target; no newer permitted build confirmed.' 'Green' }
            elseif ($current -gt $pin) { Write-OfficeField 'Availability' 'Above configured target; no downgrade assessed.' 'Yellow' }
            else { Write-OfficeField 'Availability' 'Below configured target; actual download not tested.' 'Yellow' }
        } elseif ($current -lt $latest) { Write-OfficeField 'Availability' 'Newer public channel build published; rollout/download not tested.' 'Yellow' }
        # Summarize the policy-aware next action, not just the public CDN comparison.
        if ($source.CustomSource -or $source.ExternallyManaged -or $source.ChannelTransition -or $source.AudienceChannelDiffers -or $source.TargetVersions.Count -gt 1 -or $source.PolicyAutomaticUpdatesDisabled) {
            $script:AuditSummary.OfficeColor = 'Yellow'
            $script:AuditSummary.OfficeAction = if ($source.CustomSource) {'Verify custom Office update source'} elseif ($source.ExternallyManaged) {'Check managed Office updates'} elseif ($source.ChannelTransition -or $source.AudienceChannelDiffers) {'Verify Office channel assignment'} elseif ($source.TargetVersions.Count -gt 1) {'Resolve Office target conflict'} else {'Review Office update policy'}
            if ($current -lt $latest) {
                $script:AuditSummary.OfficeText = $script:AuditSummary.OfficeText -replace '^Update available', 'Behind public channel'
            }
        } elseif ($source.TargetVersions.Count -eq 1) {
            if (-not $pin -or $pin -gt $latest) {
                $script:AuditSummary.OfficeAction = 'Verify Office version target'
                $script:AuditSummary.OfficeColor = 'Yellow'
                $script:AuditSummary.OfficeText = $script:AuditSummary.OfficeText -replace '^Update available', 'Behind public channel'
            } elseif ($current -eq $pin) {
                $script:AuditSummary.OfficeText = ('At policy target ({0})' -f $current)
                $script:AuditSummary.OfficeAction = $null
                $script:AuditSummary.OfficeColor = 'Green'
            } elseif ($current -gt $pin) {
                $script:AuditSummary.OfficeText = ('Above policy target ({0})' -f $pin)
                $script:AuditSummary.OfficeAction = 'Review Office version target; no downgrade'
                $script:AuditSummary.OfficeColor = 'Yellow'
            } else {
                $script:AuditSummary.OfficeText = ('Below policy target ({0} -> {1})' -f $current,$pin)
                $script:AuditSummary.OfficeAction = 'Update Office to policy target'
                $script:AuditSummary.OfficeColor = 'Yellow'
            }
        }
        if ($source.PolicyAutomaticUpdatesDisabled) { Write-OfficeField 'Policy advisory' 'Automatic updates disabled by machine policy.' 'Yellow' }
        elseif ($source.LocalAutomaticUpdatesDisabled) { Write-OfficeField 'Local advisory' 'Automatic updates disabled locally.' 'Yellow' }
    } catch {
        $hex = '0x{0:X8}' -f ([long]$_.Exception.HResult -band 4294967295L)
        $script:AuditSummary.OfficeText = 'Audit failed - status unknown'
        $script:AuditSummary.OfficeAction = 'Investigate Office audit error'
        $script:AuditSummary.OfficeColor = 'Red'
        Write-OfficeField 'Office audit failed' ($hex+' | '+$_.Exception.Message) 'Red'
    }
}

function Invoke-WindowsUpdateAudit {
$ErrorActionPreference = 'Stop'
$stage = 'Initializing Windows Update Agent'
try {
    Write-Host ('WINDOWS UPDATE AUDIT | {0}' -f $env:COMPUTERNAME) -ForegroundColor Cyan
    $script:AuditSummary.UpdateDisableSnapshot=Get-WindowsUpdateDisableSnapshot
    foreach($finding in $script:AuditSummary.UpdateDisableSnapshot.Findings){Write-Host (Format-WindowsUpdateDisableFinding $finding) -ForegroundColor Red}
    foreach($err in $script:AuditSummary.UpdateDisableSnapshot.Errors){Write-Host ('[WU DISABLED] Inspection incomplete: '+$err) -ForegroundColor Red}
    Write-Host 'Scanning configured update source (including optional updates)...'

    $session = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
    $session.ClientApplicationID = 'WindowsUpdateScripts-Audit'
    $searcher = $session.CreateUpdateSearcher()
    $searcher.ServerSelection = 0
    $searcher.Online = $true
    $searcher.IncludePotentiallySupersededUpdates = $false

    $stage = 'Scanning for missing applicable updates'
    $scan = $searcher.Search('IsInstalled=0 and IsHidden=0')
    for ($i = 0; $i -lt $scan.Warnings.Count; $i++) {
        $warning = $scan.Warnings.Item($i)
        $hex = '0x{0:X8}' -f ([long]$warning.HResult -band 4294967295L)
        Write-Warning ('WUA scan warning ({0}): {1}' -f $hex, $warning.Message)
    }
    if ([int]$scan.ResultCode -ne 2) {
        throw ('WUA scan did not fully succeed (ResultCode={0}). No definitive update inventory is available.' -f $scan.ResultCode)
    }

    $stage = 'Checking installer readiness'
    $system = New-Object -ComObject Microsoft.Update.SystemInfo -ErrorAction Stop
    $installer = $session.CreateUpdateInstaller()
    $blockers = @()
    if ($system.RebootRequired -or $installer.RebootRequiredBeforeInstallation) {
        $blockers += 'Windows Update requires a restart before further servicing.'
    }
    if ($installer.IsBusy) {
        $blockers += 'Windows Update installer is busy.'
    }
    $script:AuditSummary.InstallerBlockers=@($blockers)
    $stage = 'Classifying applicable updates'
    $policy=Get-WindowsUpdatePolicySnapshot
    foreach($err in $policy.Errors){Write-Warning ('Policy read incomplete: '+$err)}
    $seen = @{}
    $entries = @(
        for ($i = 0; $i -lt $scan.Updates.Count; $i++) {
            $update = $scan.Updates.Item($i)
            $id = [string]$update.Identity.UpdateID
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $kb = @(
                for ($j = 0; $j -lt $update.KBArticleIDs.Count; $j++) {
                    $article = [string]$update.KBArticleIDs.Item($j)
                    if ($article) { 'KB' + ($article -replace '^KB', '') }
                }
            )
            $kind=Get-UpdateGroup -Update $update
            $reason=Get-UpdatePolicyBlockReason -Update $update -Kind $kind -Policy $policy
            $overrideAvailable=$false
            if($reason){$overrideAvailable=-not [bool](Get-UpdatePolicyBlockReason -Update $update -Kind $kind -Policy $policy -OverrideDeferrals)}
            [pscustomobject]@{
                Title=[string]$update.Title; KB=$kb -join ', '; Group=$kind
                UpdateId=$id; PolicyReason=$reason; OverrideAvailable=[bool]$overrideAvailable
            }
        }
    )

    $deferred=@($entries | Where-Object {$_.PolicyReason})
    $entries=@($entries | Where-Object {-not $_.PolicyReason})
    $script:AuditSummary.DeferredUpdates=@($deferred)
    $script:AuditSummary.PolicyInventoryComplete=($policy.Errors.Count -eq 0)
    Write-Host ("POLICY DEFERRED ({0})" -f $deferred.Count) -ForegroundColor $(if($deferred.Count){'Yellow'}else{'Gray'})
    foreach($entry in $deferred){
        $label=if($entry.OverrideAvailable){'override available'}else{'not overridable'}
        Write-Host ("  - {0} | {1} | {2}" -f $entry.Title,$entry.PolicyReason,$label) -ForegroundColor Yellow
    }
    if(@($deferred|Where-Object OverrideAvailable).Count){
        Write-Host 'Timing deferrals can be overridden with both administrator confirmations; Windows must still permit installation.' -ForegroundColor Yellow
    }
    Write-Host 'Updates withheld by the configured update source cannot be listed or overridden here.' -ForegroundColor Gray
    if ($blockers.Count -gt 0) {
        $script:AuditSummary.WindowsText = ('{0} offered - installation blocked' -f $scan.Updates.Count)
        $actions = @()
        if ($system.RebootRequired -or $installer.RebootRequiredBeforeInstallation) { $actions += 'Restart Windows' }
        if ($installer.IsBusy) { $actions += 'Wait for installer' }
        $script:AuditSummary.WindowsAction = ($actions -join '; ') + ', then rescan'
        Write-Host ''
        Write-Host ('INSTALLATION BLOCKED | {0} applicable update(s) offered' -f $scan.Updates.Count) -ForegroundColor Yellow
        foreach ($blocker in $blockers) { Write-Warning $blocker }
        Write-Host 'Resolve the blocker and rerun the audit. Offered updates are not listed as currently installable.'
        if($deferred.Count){$script:AuditSummary.WindowsText += (' | {0} policy-deferred' -f $deferred.Count)}
        return
    }
    $softwareCount = @($entries | Where-Object Group -eq 'Software').Count
    $otherUpgradeCount=@($entries|Where-Object Group -eq 'OtherUpgrade').Count
    $driverCount = @($entries | Where-Object Group -eq 'DriverFirmware').Count
    $featureCount = @($entries | Where-Object Group -eq 'Feature').Count
    $script:AuditSummary.WindowsText = ('{0} missing | {1} normal/security, {2} drivers/firmware, {3} feature' -f $entries.Count,$softwareCount,$driverCount,$featureCount)
    if($otherUpgradeCount){$script:AuditSummary.WindowsText += (' | {0} unclassified upgrade(s) excluded' -f $otherUpgradeCount)}
    if($deferred.Count){$script:AuditSummary.WindowsText += (' | {0} policy-deferred' -f $deferred.Count)}
    $script:AuditSummary.WindowsColor = if ($entries.Count -or $deferred.Count -or $policy.Errors.Count) { 'Yellow' } else { 'Green' }
    if($deferred.Count -and -not $entries.Count){$script:AuditSummary.WindowsAction='Wait for update policy eligibility; rescan'}
    if ($entries.Count) { $script:AuditSummary.WindowsAction = 'Install applicable Windows updates' }

    Write-UpdateGroup -Heading 'Normal / Security Updates' -Entries @($entries | Where-Object Group -eq 'Software')
    Write-UpdateGroup -Heading 'Drivers / Firmware' -Entries @($entries | Where-Object Group -eq 'DriverFirmware')
    Write-UpdateGroup -Heading 'Feature Updates (separate approval required)' -Entries @($entries | Where-Object Group -eq 'Feature')
    if($otherUpgradeCount){Write-UpdateGroup -Heading 'Unclassified upgrades (excluded)' -Entries @($entries|Where-Object Group -eq 'OtherUpgrade')}
    Write-Host ''
    Write-Host ('NORMAL UPDATES: {0} | FEATURE UPDATES: {1}' -f ($softwareCount+$driverCount),$featureCount) -ForegroundColor $(if ($entries.Count) { 'Yellow' } else { 'Green' })
    if ($entries.Count -eq 0) {
        if($deferred.Count){Write-Host 'No policy-eligible updates; deferred updates are not counted as installable.' -ForegroundColor Yellow}
        elseif($policy.Errors.Count){Write-Warning 'No offered updates; policy could not be fully verified.'}
        else{Write-Host 'No missing, non-hidden updates were offered by the configured source.' -ForegroundColor Green}
    }
} catch {
    $hex = '0x{0:X8}' -f ([long]$_.Exception.HResult -band 4294967295L)
    Write-Host ''
    $script:AuditSummary.WindowsText = 'Audit failed - status unknown'
    $script:AuditSummary.WindowsAction = 'Investigate Windows Update audit error'
    $script:AuditSummary.WindowsColor = 'Red'
    Write-Host ('AUDIT FAILED | {0}' -f $stage) -ForegroundColor Red
    Write-Host ('  {0} | {1}' -f $hex, $_.Exception.Message) -ForegroundColor Red
    Write-Host 'Update availability could not be verified. Do not interpret this as an up-to-date system.' -ForegroundColor Yellow
}

}

function Write-FinalAuditSummary {
    Write-Host ''
    Write-Host ('=' * 64) -ForegroundColor Cyan
    Write-Host 'UPDATE SUMMARY' -ForegroundColor Cyan
    Write-Host ('Windows : ' + $script:AuditSummary.WindowsText) -ForegroundColor $script:AuditSummary.WindowsColor
    Write-Host ('Office  : ' + $script:AuditSummary.OfficeText) -ForegroundColor $script:AuditSummary.OfficeColor
    $actions = @($script:AuditSummary.WindowsAction, $script:AuditSummary.OfficeAction) | Where-Object { $_ }
    if (@($actions).Count) {
        Write-Host ('Needed  : ' + ($actions -join '; ')) -ForegroundColor Yellow
    } elseif ($script:AuditSummary.WindowsColor -eq 'Green' -and $script:AuditSummary.OfficeColor -eq 'Green') {
        Write-Host 'Needed  : Nothing - no updates identified' -ForegroundColor Green
    } else {
        Write-Host 'Needed  : No additional action identified within audit scope' -ForegroundColor Gray
    }
}

Invoke-WindowsUpdateAudit
Invoke-OfficeAudit
Write-FinalAuditSummary

if($PassThru){
    [pscustomobject]@{AuditResult=$true;WindowsText=$script:AuditSummary.WindowsText;OfficeText=$script:AuditSummary.OfficeText;WindowsAction=$script:AuditSummary.WindowsAction;OfficeAction=$script:AuditSummary.OfficeAction;DeferredUpdates=@($script:AuditSummary.DeferredUpdates);PolicyInventoryComplete=$script:AuditSummary.PolicyInventoryComplete;InstallerBlockers=@($script:AuditSummary.InstallerBlockers);UpdateDisableSnapshot=$script:AuditSummary.UpdateDisableSnapshot}
}
