#Requires -Version 5.1
# Shared read-only policy guard; dot-source from audit and installer.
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
