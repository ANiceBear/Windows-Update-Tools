#Requires -Version 5.1
# Shared policy guard and reversible update-block remediation; dot-source from audit and installer.
function Get-WindowsUpdatePolicySnapshot {
    $sources=@(
        @{Name='GroupPolicy';Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'},
        @{Name='MDM effective device policy';Path='HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update'},
        @{Name='Local Windows Update settings';Path='HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'}
    )
    $names=@('DeferQualityUpdates','DeferQualityUpdatesPeriodInDays','DeferFeatureUpdates','DeferFeatureUpdatesPeriodInDays','PauseQualityUpdates','PauseFeatureUpdates','PauseQualityUpdatesStartTime','PauseFeatureUpdatesStartTime','PauseQualityUpdatesEndTime','PauseFeatureUpdatesEndTime','PauseUpdatesStartTime','PauseUpdatesExpiryTime','ExcludeWUDriversInQualityUpdate','TargetReleaseVersion','TargetReleaseVersionInfo','ProductVersion','DisableWindowsUpdateAccess')
    $rows=@();$errors=@()
    foreach($source in $sources){
        try{
            if(-not (Test-Path -LiteralPath $source.Path -ErrorAction Stop)){continue}
            $p=Get-ItemProperty -LiteralPath $source.Path -ErrorAction Stop
            $values=@{}
            foreach($name in $names){
                $property=$p.PSObject.Properties[$name]
                if($null -ne $property -and $null -ne $property.Value -and [string]$property.Value -ne ''){$values[$name]=$property.Value}
            }
            if($values.Count){$rows+=[pscustomobject]@{Source=$source.Name;Values=$values}}
        }catch{$errors+=($source.Name+': '+$_.Exception.Message)}
    }
    [pscustomobject]@{Sources=@($rows);Errors=@($errors);CheckedAt=(Get-Date).ToUniversalTime().ToString('o')}
}
function Convert-UpdatePolicyDate {
    param($Value)
    if($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)){return $null}
    $parsed=[datetimeoffset]::MinValue
    if([datetimeoffset]::TryParse([string]$Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal,[ref]$parsed)){return $parsed.UtcDateTime}
    return $null
}
function Get-UpdatePolicyBlockReason {
    param($Update,[string]$Kind,$Policy,[switch]$OverrideDeferrals)
    if(@($Policy.Errors).Count){return 'Policy read incomplete; defer installation until policy can be verified.'}
    $now=[datetime]::UtcNow
    $class=if($Kind -in @('Feature','OtherUpgrade')){'Feature'}elseif($Kind -eq 'Software'){'Quality'}else{$null}
    $reasons=@();$timingReasons=@()
    foreach($row in $Policy.Sources){
        $v=$row.Values;$source=$row.Source
        if([string]$v.DisableWindowsUpdateAccess -eq '1'){$reasons+="$source disables Windows Update access."}
        if($Kind -eq 'DriverFirmware' -and [string]$v.ExcludeWUDriversInQualityUpdate -eq '1'){$reasons+="$source excludes Windows Update drivers/firmware."}
        $globalEnd=Convert-UpdatePolicyDate $v.PauseUpdatesExpiryTime
        $globalStart=Convert-UpdatePolicyDate $v.PauseUpdatesStartTime
        if(($v.ContainsKey('PauseUpdatesExpiryTime') -and -not $globalEnd) -or ($v.ContainsKey('PauseUpdatesStartTime') -and -not $globalStart)){$reasons+="$source global pause date could not be parsed."}
        elseif($globalEnd -and $globalEnd -gt $now -and (-not $globalStart -or $globalStart -le $now)){$timingReasons+="$source global update pause until $($globalEnd.ToString('yyyy-MM-dd HH:mm')) UTC."}
        elseif(-not $globalEnd -and $globalStart -and $globalStart -le $now -and $globalStart.AddDays(35) -gt $now){$timingReasons+="$source global update pause is active."}
        if($class){
            $startName='Pause'+$class+'UpdatesStartTime';$endName='Pause'+$class+'UpdatesEndTime';$flagName='Pause'+$class+'Updates'
            $start=Convert-UpdatePolicyDate $v[$startName];$end=Convert-UpdatePolicyDate $v[$endName]
            if(($v.ContainsKey($startName) -and -not $start) -or ($v.ContainsKey($endName) -and -not $end)){$reasons+="$source $class pause date could not be parsed."}
            elseif($end){if($end -gt $now -and (-not $start -or $start -le $now)){$timingReasons+="$source $class pause until $($end.ToString('yyyy-MM-dd HH:mm')) UTC."}}
            elseif($start){if($start -le $now -and $start.AddDays(35) -gt $now){$timingReasons+="$source $class pause until $($start.AddDays(35).ToString('yyyy-MM-dd HH:mm')) UTC."}}
            elseif([string]$v[$flagName] -eq '1'){$timingReasons+="$source $class pause flag is enabled (no expiry available)."}
            $dayName='Defer'+$class+'UpdatesPeriodInDays';$enableName='Defer'+$class+'Updates'
            if($v.ContainsKey($dayName) -and (-not $v.ContainsKey($enableName) -or [string]$v[$enableName] -ne '0')){
                $days=0
                $maxDays=if($class -eq 'Quality'){30}else{365}
                if(-not [int]::TryParse([string]$v[$dayName],[ref]$days) -or $days -lt 0 -or $days -gt $maxDays){$reasons+="$source $class deferral period invalid; review policy."}
                elseif($days -gt 0){
                    # Last publication on the configured server is not necessarily original release.
                    try{
                        $published=[datetime]$Update.LastDeploymentChangeTime
                        $published=[datetime]::SpecifyKind($published,[DateTimeKind]::Utc)
                        if($published.Year -lt 2000 -or $published -gt $now){throw 'Invalid WUA publication date'}
                        $eligible=$published.AddDays($days)
                        if($now -lt $eligible){$timingReasons+="$source $class deferral ($days days): eligible no earlier than $($eligible.ToString('yyyy-MM-dd HH:mm')) UTC (WUA publication date)."}
                    }catch{$reasons+="$source $class deferral ($days days): publication date unavailable; defer conservatively."}
                }
            }
        }
        if($Kind -eq 'Feature'){
            $target=[string]$v.TargetReleaseVersionInfo
            $flag=[string]$v.TargetReleaseVersion
            if(-not $target -and $flag -match '^\d{2}H[12]$'){$target=$flag}
            if($flag -eq '0'){$target=''}
            if($target -or $flag -eq '1'){
                if(-not $target){$reasons+="$source target release enabled without a readable version."}
                else{
                    $title=[string]$Update.Title
                    $versionMatch=[regex]::Match($title,'(?i)\b\d{2}H[12]\b')
                    if(-not $versionMatch.Success -or $versionMatch.Value -ne $target){$reasons+="$source target release $target does not match the offered feature update (or version is unknown)."}
                    $product=[string]$v.ProductVersion
                    if($product -and $title -notmatch ('(?i)\b'+[regex]::Escape($product)+'\b')){$reasons+="$source target product $product does not match the offered feature update (or product is unknown)."}
                }
            }
        }
    }
    if(-not $OverrideDeferrals){$reasons+=@($timingReasons)}
    if($reasons.Count){return ($reasons|Sort-Object -Unique) -join '; '}
    return $null
}


# Known disabling values only. Never delete policy trees or edit MDM provider state.
function Get-WindowsUpdateDisableSnapshot {
    param([switch]$OverrideTiming)
    $roots=@(
        @{Path='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate';Source='Policy';Writable=$true},
        @{Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate';Source='Legacy policy';Writable=$true}
    )
    $errors=@();$findings=@()
    $cache='HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\GPCache'
    try{
        if(Test-Path -LiteralPath $cache -ErrorAction Stop){
            foreach($key in @(Get-ChildItem -LiteralPath $cache -ErrorAction Stop|Where-Object {$_.PSChildName -match '^CacheSet\d+$'})){
                $roots+=@{Path=($cache+'\'+$key.PSChildName+'\WindowsUpdate');Source='GP cache';Writable=$true}
            }
        }
    }catch{$errors+=('GP cache: '+$_.Exception.Message)}
    $roots+=@{Path='HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Update';Source='MDM effective policy';Writable=$false}
    $locations=@()
    foreach($root in $roots){
        $locations+=$root
        if($root.Source -ne 'MDM effective policy'){$locations+=@{Path=($root.Path+'\AU');Source=$root.Source;Writable=$root.Writable}}
    }
    $locations+=@{Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update';Source='Local automatic updates';Writable=$true}
    $locations+=@{Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer';Source='Legacy Explorer policy';Writable=$true}
    foreach($loc in $locations){
        try{
            if(-not (Test-Path -LiteralPath $loc.Path -ErrorAction Stop)){continue}
            $key=Get-Item -LiteralPath $loc.Path -ErrorAction Stop
            $names=@($key.GetValueNames())
            foreach($name in @('NoAutoUpdate','DisableWindowsUpdateAccess','SetDisableUXWUAccess','DisableUXWUAccess','AllowAutoUpdate','DoNotConnectToWindowsUpdateInternetLocations','AUOptions','AllowUpdateService','NoWindowsUpdate')){
                if($loc.Source -eq 'Legacy Explorer policy' -and $name -ne 'NoWindowsUpdate'){continue}
                if($name -notin $names){continue}
                $value=$key.GetValue($name);$kind=[string]$key.GetValueKind($name)
                $reason=$null;$action='ReportOnly'
                switch($name){
                    'NoAutoUpdate' {if([string]$value -eq '1'){$reason='Automatic updates disabled';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'DisableWindowsUpdateAccess' {if([string]$value -eq '1'){$reason='Windows Update access restricted';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'SetDisableUXWUAccess' {if([string]$value -eq '1'){$reason='Windows Update Settings UI restricted';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'DisableUXWUAccess' {if([string]$value -eq '1'){$reason='Windows Update UI restricted';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'AllowAutoUpdate' {if($loc.Source -eq 'MDM effective policy' -and [string]$value -eq '5'){$reason='MDM automatic updates disabled; correct at management source'}}
                    'DoNotConnectToWindowsUpdateInternetLocations' {if([string]$value -eq '1'){$reason='Public update endpoints restricted; preserve managed source'}}
                    'AUOptions' {if([string]$value -eq '1'){$reason='Legacy/unsupported automatic update option';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'NoWindowsUpdate' {if([string]$value -eq '1'){$reason='Legacy Windows Update restriction';if($loc.Writable -and $kind -eq 'DWord'){$action='RemoveValue'}}}
                    'AllowUpdateService' {if([string]$value -eq '0'){$reason='Update service restricted; correct at management source'}}
                }
                if($reason){$findings+=[pscustomobject]@{Path=$loc.Path;Name=$name;Value=$value;Kind=$kind;Source=$loc.Source;Reason=$reason;Action=$action}}
            }
        }catch{$errors+=($loc.Path+': '+$_.Exception.Message)}
    }
    if($OverrideTiming){
        # Force (non-feature) temporarily clears only writable quality/global timing and driver exclusion values.
        $timingRoots=@($roots|Where-Object {$_.Writable})+@(@{Path='HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings';Source='Local settings';Writable=$true})
        $timingNames=@('DeferQualityUpdates','DeferQualityUpdatesPeriodInDays','PauseQualityUpdates','PauseQualityUpdatesStartTime','PauseQualityUpdatesEndTime','PauseUpdatesStartTime','PauseUpdatesExpiryTime','ExcludeWUDriversInQualityUpdate')
        foreach($loc in $timingRoots){
            try{
                if(-not (Test-Path -LiteralPath $loc.Path -ErrorAction Stop)){continue}
                $key=Get-Item -LiteralPath $loc.Path -ErrorAction Stop
                foreach($name in $timingNames){
                    if($name -notin @($key.GetValueNames())){continue}
                    $kind=[string]$key.GetValueKind($name);$value=$key.GetValue($name)
                    if($kind -notin @('DWord','String')){continue}
                    if([string]$value -in @('','0')){continue}
                    $findings+=[pscustomobject]@{Path=$loc.Path;Name=$name;Value=$value;Kind=$kind;Source=$loc.Source;Reason='Force-mode timing/driver exclusion override';Action='RemoveValue'}
                }
            }catch{$errors+=($loc.Path+': '+$_.Exception.Message)}
        }
    }
    try{
        $wu='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        $au=Get-ItemProperty -LiteralPath ($wu+'\AU') -ErrorAction SilentlyContinue
        $server=Get-ItemProperty -LiteralPath $wu -ErrorAction SilentlyContinue
        if($au -and [string]$au.UseWUServer -eq '1'){
            $url=$null
            if(-not [uri]::TryCreate([string]$server.WUServer,[UriKind]::Absolute,[ref]$url) -or $url.Scheme -notin @('http','https')){
                $findings+=[pscustomobject]@{Path=$wu;Name='WUServer';Value=[string]$server.WUServer;Kind='String';Source='Policy';Reason='WSUS enabled but endpoint missing or invalid';Action='ReportOnly'}
                # Only an objectively invalid/blank WSUS endpoint can justify temporarily
                # falling back to the normal public source. Never redirect a valid WSUS.
                $auKey=Get-Item -LiteralPath ($wu+'\AU') -ErrorAction Stop
                if([string]$auKey.GetValueKind('UseWUServer') -eq 'DWord'){
                    $findings+=[pscustomobject]@{Path=($wu+'\AU');Name='UseWUServer';Value=1;Kind='DWord';Source='Policy';Reason='Invalid WSUS endpoint prevents configured scan';Action='RemoveValue'}
                    foreach($entry in @($findings|Where-Object {$_.Path -eq $wu -and $_.Name -eq 'DoNotConnectToWindowsUpdateInternetLocations' -and $_.Kind -eq 'DWord'})){
                        $entry.Action='RemoveValue';$entry.Reason='Public fallback blocked while WSUS endpoint is invalid'
                    }
                }
            }
        }
    }catch{$errors+=('WSUS check: '+$_.Exception.Message)}
    foreach($service in @('wuauserv','BITS','CryptSvc','UsoSvc','DoSvc','TrustedInstaller')){
        $path='HKLM:\SYSTEM\CurrentControlSet\Services\'+$service
        try{
            if(-not (Test-Path -LiteralPath $path -ErrorAction Stop)){
                if($service -eq 'wuauserv'){$errors+='Windows Update service registry key missing'}
                continue
            }
            $key=Get-Item -LiteralPath $path -ErrorAction Stop
            if([string]$key.GetValue('Start') -eq '4'){
                $action=if([string]$key.GetValueKind('Start') -eq 'DWord'){'RepairService'}else{'ReportOnly'}
                $findings+=[pscustomobject]@{Path=$path;Name='Start';Value=4;Kind=[string]$key.GetValueKind('Start');Source='Service';Reason=($service+' service disabled');Action=$action}
            }
        }catch{$errors+=($path+': '+$_.Exception.Message)}
    }
    [pscustomobject]@{CheckedLocal=(Get-Date).ToString('o');Findings=@($findings);Errors=@($errors)}
}
function Format-WindowsUpdateDisableFinding {
    param($Finding)
    $value=if([string]::IsNullOrWhiteSpace([string]$Finding.Value)){'<blank>'}else{[string]$Finding.Value}
    return ('[WU DISABLED] {0}\{1} = {2} | {3} | {4}' -f $Finding.Path,$Finding.Name,$value,$Finding.Reason,$Finding.Action)
}
function Repair-WindowsUpdateDisableSettings {
    param($Snapshot,[string]$LogDirectory,[string]$Phase,[switch]$OverrideTiming)
    $result=[ordered]@{Phase=$Phase;Before=$Snapshot;BackupDirectory=$null;Changes=@();Errors=@();Restarted=$false;After=$null;Modified=@();OriginalValues=@()}
    $targets=@($Snapshot.Findings|Where-Object {$_.Action -in @('RemoveValue','RepairService')})
    try{
        if($targets.Count){
            if($Snapshot.Errors.Count){throw 'Registry inspection incomplete; no destructive remediation attempted.'}
            $svc=Get-Service -Name wuauserv -ErrorAction Stop
            if($svc.Status -eq 'Running'){
                $session=New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
                if($session.CreateUpdateInstaller().IsBusy){throw 'WUA installer is busy; registry remediation and service restart deferred.'}
            }elseif($svc.Status -ne 'Stopped'){throw "wuauserv is in transitional state $($svc.Status); retry later."}
            $dir=Join-Path $LogDirectory ('WU-RegistryBackup-'+(Get-Date -Format 'yyyyMMdd-HHmmss-fff')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
            [void][IO.Directory]::CreateDirectory($dir)
            $result.BackupDirectory=$dir
            # All affected parent keys exported before changing even one value.
            $n=0
            foreach($path in @($targets|ForEach-Object{$_.Path}|Sort-Object -Unique)){
                $n++
                $regPath=$path -replace '^HKLM:\\','HKEY_LOCAL_MACHINE\'
                $file=Join-Path $dir ('Key-{0:D2}.reg' -f $n)
                $output=& "$env:SystemRoot\System32\reg.exe" export $regPath $file /y /reg:64 2>&1
                $rc=$LASTEXITCODE
                if($rc -ne 0 -or -not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file).Length -le 0){throw "Registry export failed for $path : $output"}
            }
            $manifest=Join-Path $dir 'OriginalValues.json'
            [pscustomobject]@{Computer=$env:COMPUTERNAME;Phase=$Phase;CapturedLocal=(Get-Date).ToString('o');Values=$targets}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $manifest -Encoding UTF8 -ErrorAction Stop
            $verified=Get-Content -LiteralPath $manifest -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
            if(@($verified.Values).Count -ne $targets.Count){throw 'Registry backup verification failed.'}
            $result.OriginalValues=@($targets)
            foreach($target in $targets){
                try{
                    $key=Get-Item -LiteralPath $target.Path -ErrorAction Stop
                    if($target.Name -notin @($key.GetValueNames())){continue}
                    if([string]$key.GetValue($target.Name) -ne [string]$target.Value -or [string]$key.GetValueKind($target.Name) -ne $target.Kind){throw 'Value changed since backup; not modifying it.'}
                    if($target.Action -eq 'RepairService'){
                        $serviceName=Split-Path -Path $target.Path -Leaf
                        Set-Service -Name $serviceName -StartupType Manual -ErrorAction Stop
                        $result.Modified+= $target
                        if([int](Get-ItemProperty -LiteralPath $target.Path -Name Start -ErrorAction Stop).Start -ne 3){throw 'Could not verify Manual startup.'}
                        $result.Changes+=($target.Path+'\Start: 4 -> 3')
                    }else{
                        Remove-ItemProperty -LiteralPath $target.Path -Name $target.Name -ErrorAction Stop
                        $result.Modified+= $target
                        if($target.Name -in @((Get-Item -LiteralPath $target.Path -ErrorAction Stop).GetValueNames())){throw 'Value still present or reapplied.'}
                        $result.Changes+=($target.Path+'\'+$target.Name+': removed')
                    }
                }catch{$result.Errors+=($target.Path+'\'+$target.Name+': '+$_.Exception.Message)}
            }
            # Recheck busy state before a restart; never force-stop dependent services.
            if($result.Modified.Count){
                $svc=Get-Service -Name wuauserv -ErrorAction Stop
                if($svc.Status -eq 'Running'){
                    $session=New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
                    if($session.CreateUpdateInstaller().IsBusy){throw 'WUA became busy; service restart deferred.'}
                    Restart-Service -Name wuauserv -ErrorAction Stop
                }elseif($svc.Status -eq 'Stopped'){Start-Service -Name wuauserv -ErrorAction Stop}
                else{throw "wuauserv is in transitional state $($svc.Status); restart deferred."}
                (Get-Service -Name wuauserv -ErrorAction Stop).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
                $result.Restarted=$true
            }
        }
    }catch{$result.Errors+=$_.Exception.Message}
    $result.After=Get-WindowsUpdateDisableSnapshot -OverrideTiming:$OverrideTiming
    if($result.BackupDirectory){
        try{[pscustomobject]$result|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $result.BackupDirectory 'RemediationResult.json') -Encoding UTF8 -ErrorAction Stop}
        catch{$result.Errors+=('Could not save remediation result: '+$_.Exception.Message)}
    }
    [pscustomobject]$result
}

# Restore only values changed by this pass. A newer nonmatching external policy
# is preserved and reported rather than overwritten. The original manifest
# and parent-key exports also survive termination or power loss.
function Restore-WindowsUpdateDisableSettings {
    param($Repair)
    $result=[ordered]@{Restored=@();Errors=@();BackupDirectory=$null}
    if(-not $Repair){return [pscustomobject]$result}
    $result.BackupDirectory=$Repair.BackupDirectory
    foreach($target in @($Repair.Modified)){
        try{
            $key=Get-Item -LiteralPath $target.Path -ErrorAction Stop
            $exists=$target.Name -in @($key.GetValueNames())
            if($exists -and [string]$key.GetValue($target.Name) -eq [string]$target.Value -and [string]$key.GetValueKind($target.Name) -eq $target.Kind){continue}
            if($target.Action -eq 'RepairService'){
                if(-not $exists -or [string]$key.GetValue('Start') -ne '3'){throw 'Service startup changed externally; preserving current setting.'}
                Set-Service -Name (Split-Path -Path $target.Path -Leaf) -StartupType Disabled -ErrorAction Stop
            }else{
                if($exists){throw 'Value changed externally; preserving newer setting.'}
                New-ItemProperty -LiteralPath $target.Path -Name $target.Name -Value $target.Value -PropertyType $target.Kind -ErrorAction Stop|Out-Null
            }
            $key=Get-Item -LiteralPath $target.Path -ErrorAction Stop
            if($target.Name -notin @($key.GetValueNames()) -or [string]$key.GetValue($target.Name) -ne [string]$target.Value -or [string]$key.GetValueKind($target.Name) -ne $target.Kind){throw 'Original value could not be verified.'}
            $result.Restored+=($target.Path+'\'+$target.Name)
        }catch{$result.Errors+=($target.Path+'\'+$target.Name+': '+$_.Exception.Message)}
    }
    if($result.BackupDirectory){
        try{[pscustomobject]$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $result.BackupDirectory 'RestorationResult.json') -Encoding UTF8 -ErrorAction Stop}
        catch{$result.Errors+=('Could not save restoration result: '+$_.Exception.Message)}
    }
    [pscustomobject]$result
}
