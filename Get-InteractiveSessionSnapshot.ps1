#Requires -Version 5.1
# Shared native WTS interactive-session inventory. Dot-source to import the function.
function Get-InteractiveSessionSnapshot {
    # Use native WTS APIs, not localized quser output or the caller's idle time.
    if (-not ('WURebootSession.NativeV3' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace WURebootSession {
    public static class NativeV3 {
        [StructLayout(LayoutKind.Sequential)]
        private struct SessionInfo {
            public int Id; public IntPtr Station; public int State;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode, Pack=8)]
        private struct Level1 {
            public uint SessionId; public int SessionState; public int SessionFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=33)] public string Station;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=21)] public string User;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=18)] public string Domain;
            public long LogonTime, ConnectTime, DisconnectTime, LastInputTime, CurrentTime;
            public uint IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames, IncomingCompressedBytes, OutgoingCompressedBytes;
        }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode, Pack=8)]
        private struct InfoEx { public uint Level; public Level1 Data; }
        public sealed class Session {
            public int Id; public string User, Domain, Station;
            public int State, LockFlag;
            public double IdleMinutes, DisconnectedMinutes;
            public long LogonFileTime, ConnectFileTime, DisconnectFileTime, LastInputFileTime, CurrentFileTime;
        }
        [DllImport("wtsapi32.dll", EntryPoint="WTSEnumerateSessionsW", SetLastError=true)]
        private static extern bool Enumerate(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
        [DllImport("wtsapi32.dll", EntryPoint="WTSQuerySessionInformationW", SetLastError=true)]
        private static extern bool Query(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);
        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr buffer);
        private static string QueryString(int id, int infoClass) {
            IntPtr p; int n;
            if (!Query(IntPtr.Zero,id,infoClass,out p,out n))
                throw new Win32Exception(Marshal.GetLastWin32Error(),"WTS session "+id+" identity query failed.");
            try { return p==IntPtr.Zero || n<2 ? "" : Marshal.PtrToStringUni(p); }
            finally { if(p!=IntPtr.Zero) WTSFreeMemory(p); }
        }
        private static double Minutes(long now, long then, long logon) {
            if(now<=0 || then<=0 || logon<=0 || then<logon || then>now) return -1;
            return (now-then)/(double)TimeSpan.TicksPerMinute;
        }
        public static Session[] Read() {
            IntPtr buffer; int count;
            if(!Enumerate(IntPtr.Zero,0,1,out buffer,out count))
                throw new Win32Exception(Marshal.GetLastWin32Error(),"WTSEnumerateSessions failed.");
            var result=new List<Session>();
            try {
                int size=Marshal.SizeOf(typeof(SessionInfo));
                for(int i=0;i<count;i++) {
                    var row=(SessionInfo)Marshal.PtrToStructure(IntPtr.Add(buffer,i*size),typeof(SessionInfo));
                    // Session zero is services; listeners are not user sessions.
                    if(row.Id==0 || row.State==6) continue;
                    string user=QueryString(row.Id,5);
                    if(String.IsNullOrEmpty(user)) continue;
                    string domain=QueryString(row.Id,7);
                    IntPtr p; int n;
                    if(!Query(IntPtr.Zero,row.Id,25,out p,out n))
                        throw new Win32Exception(Marshal.GetLastWin32Error(),"WTSSessionInfoEx failed for session "+row.Id+".");
                    try {
                        if(p==IntPtr.Zero || n<Marshal.SizeOf(typeof(InfoEx)))
                            throw new InvalidOperationException("Incomplete WTS extended session data.");
                        var info=(InfoEx)Marshal.PtrToStructure(p,typeof(InfoEx));
                        var d=info.Data;
                        if(info.Level!=1 || d.SessionId!=(uint)row.Id || String.IsNullOrEmpty(d.User) ||
                           !String.Equals(d.User,user,StringComparison.OrdinalIgnoreCase) || d.SessionState!=row.State)
                            throw new InvalidOperationException("Session data changed or could not be validated; retry assessment.");
                        result.Add(new Session {
                            Id=row.Id, User=user, Domain=domain, Station=Marshal.PtrToStringUni(row.Station),
                            State=d.SessionState, LockFlag=d.SessionFlags, LogonFileTime=d.LogonTime,
                            ConnectFileTime=d.ConnectTime, DisconnectFileTime=d.DisconnectTime,
                            LastInputFileTime=d.LastInputTime, CurrentFileTime=d.CurrentTime,
                            IdleMinutes=Minutes(d.CurrentTime,d.LastInputTime,d.LogonTime),
                            DisconnectedMinutes=d.SessionState==4 && d.DisconnectTime>=d.ConnectTime ?
                                Minutes(d.CurrentTime,d.DisconnectTime,d.LogonTime) : -1
                        });
                    } finally { if(p!=IntPtr.Zero) WTSFreeMemory(p); }
                }
            } finally { if(buffer!=IntPtr.Zero) WTSFreeMemory(buffer); }
            return result.ToArray();
        }
    }
}
'@ -ErrorAction Stop
    }
    if ([Environment]::OSVersion.Version -lt [version]'6.2') {
        throw 'This session assessment requires Windows 8 / Server 2012 or newer (older lock flags differ).'
    }
    [WURebootSession.NativeV3]::Read()
}



# Read-only, endpoint-local activity assessment for a destructive signout decision.
# Never use GetLastInputInfo in Session 0: it reports the calling session only.
function Get-MaintenanceSessionAssessment {
    $native=@(Get-InteractiveSessionSnapshot)
    $now=Get-Date
    $qRows=@();$qKnown=$false;$qEmpty=$false
    try{
        $ErrorActionPreference='Continue'
        $raw=@(& "$env:SystemRoot\System32\quser.exe" 2>&1|ForEach-Object{[string]$_})
        $rc=$LASTEXITCODE
        if($rc -ne 0 -and ($raw -join ' ') -match '(?i)No User exists for \*'){$qKnown=$true;$qEmpty=$true}
        elseif($rc -eq 0){
            $recognized=$true
            foreach($line in $raw){
                if([string]::IsNullOrWhiteSpace($line) -or $line -match '^\s*USERNAME\s+SESSIONNAME\s+ID\s+STATE\s+IDLE TIME\s+LOGON TIME\s*$'){continue}
                if($line -notmatch '^\s*>?\s*(?<user>\S+)\s+(?:(?<station>\S+)\s+)?(?<id>\d+)\s+(?<state>Active|Disc|Disconnected|Conn|Connected|Idle)\s+(?<idle>\S+)\s+.+$'){$recognized=$false;break}
                $user=$Matches.user;$id=[int]$Matches.id;$state=$Matches.state;$token=$Matches.idle;$minutes=-1.0
                if($token -in @('none','.')){$minutes=0.0}
                elseif($token -match '^\d+$'){$minutes=[double]$token}
                elseif($token -match '^(?:(?<d>\d+)\+)?(?<h>\d+):(?<m>[0-5]\d)$'){$minutes=([double]$Matches.d*1440)+([double]$Matches.h*60)+[double]$Matches.m}
                $qRows+=[pscustomobject]@{Id=$id;User=$user;State=$state;IdleMinutes=$minutes}
            }
            $qKnown=($recognized -and $qRows.Count -gt 0)
        }
    }catch{}finally{$ErrorActionPreference='Stop'}
    $conflicts=@()
    if($qKnown){
        if($qEmpty -and $native.Count){$conflicts+='quser reports no users while WTS reports sessions'}
        elseif(-not $qEmpty){
            foreach($q in $qRows){
                if(-not @($native|Where-Object {$_.Id -eq $q.Id -and $_.User -eq $q.User}).Count){$conflicts+="quser session $($q.Id) identity differs from WTS"}
            }
            foreach($s in $native){
                if(-not @($qRows|Where-Object {$_.Id -eq $s.Id -and $_.User -eq $s.User}).Count){$conflicts+="WTS session $($s.Id) missing from quser"}
            }
        }
    }
    try{
        $console=(Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).UserName
        if($console -and -not @($native|Where-Object {('{0}\{1}' -f $_.Domain,$_.User) -eq $console -or $_.User -eq $console}).Count){$conflicts+='Console username differs from WTS inventory'}
    }catch{}
    $rows=@()
    foreach($s in $native){
        $away=-1.0;$basis='Unknown';$confirmed=$false
        $stateName=switch($s.State){0{'Active'} 1{'Connected'} 2{'Connecting'} 3{'Shadow'} 4{'Disconnected'} 5{'Idle'} default{'Unknown'}}
        $lockName=switch($s.LockFlag){0{'Locked'} 1{'Unlocked'} default{'Unknown'}}
        $validClock=$false;$floor=$null
        try{
            $floor=[datetime]::FromFileTimeUtc($s.LogonFileTime)
            $sample=[datetime]::FromFileTimeUtc($s.CurrentFileTime)
            $validClock=($floor.Year -ge 2000 -and $floor -le $sample -and [Math]::Abs(($now.ToUniversalTime()-$sample).TotalSeconds) -le 120)
        }catch{}
        $q=@($qRows|Where-Object {$_.Id -eq $s.Id -and $_.User -eq $s.User})
        $conflict=$false
        if($qKnown -and $q.Count -eq 1){
            if(($s.State -eq 4) -ne ($q[0].State -in @('Disc','Disconnected'))){$conflict=$true}
        }
        if($validClock -and -not $conflict){
            if($s.State -eq 4 -and $s.DisconnectedMinutes -ge 0){
                $away=[double]$s.DisconnectedMinutes;$basis='WTS disconnected duration';$confirmed=$true
            }elseif($s.State -eq 4){
                # If WTS has no reliable timestamp, require the latest same-session event
                # to be a disconnect for this exact account, within this logon lifetime.
                try{
                    $xp="*[System[(EventID=21 or EventID=23 or EventID=24 or EventID=25)] and UserData/*[SessionID='$($s.Id)']]"
                    # Namespace-sensitive XPath may not work on all hosts; use bounded event enumeration.
                    $events=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';ID=21,23,24,25;StartTime=$floor.ToLocalTime()} -MaxEvents 500 -ErrorAction Stop)
                    foreach($event in $events){
                        [xml]$xml=$event.ToXml()
                        $idNode=$xml.SelectSingleNode("//*[local-name()='UserData']//*[local-name()='SessionID']")
                        if(-not $idNode -or $idNode.InnerText -ne [string]$s.Id){continue}
                        $userNode=$xml.SelectSingleNode("//*[local-name()='UserData']//*[local-name()='User']")
                        $expected=if($s.Domain){'{0}\{1}' -f $s.Domain,$s.User}else{$s.User}
                        if($event.Id -eq 24 -and $userNode -and $userNode.InnerText -eq $expected -and $event.TimeCreated.ToUniversalTime() -ge $floor -and $event.TimeCreated -le $now){
                            $away=($now.ToUniversalTime()-$event.TimeCreated.ToUniversalTime()).TotalMinutes
                            $basis='Terminal Services disconnect event 24';$confirmed=$true
                        }
                        break
                    }
                }catch{}
            }elseif($s.State -in @(0,1,5) -and $s.LockFlag -in @(0,1)){
                if($s.IdleMinutes -ge 0){
                    $away=[double]$s.IdleMinutes;$basis='WTS last input';$confirmed=$true
                    # Recent reconnect or newer quser input reduces, never increases, eligibility.
                    try{
                        if($s.ConnectFileTime -gt 0 -and $s.ConnectFileTime -ge $s.LogonFileTime -and $s.ConnectFileTime -le $s.CurrentFileTime){
                            $sinceConnect=($s.CurrentFileTime-$s.ConnectFileTime)/[double][TimeSpan]::TicksPerMinute
                            if($sinceConnect -lt $away){$away=$sinceConnect;$basis='WTS recent connection'}
                        }
                    }catch{}
                    if($q.Count -eq 1 -and $q[0].IdleMinutes -ge 0 -and $q[0].IdleMinutes -lt $away){$away=[double]$q[0].IdleMinutes;$basis='WTS/quser conservative minimum'}
                }
                if($s.LockFlag -eq 0){
                    try{
                        $xp="*[System[(EventID=4800 or EventID=4801)] and EventData[Data[@Name='SessionId']='$($s.Id)']]"
                        $event=Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 1 -ErrorAction Stop
                        [xml]$xml=$event.ToXml();$fields=@{}
                        foreach($field in $xml.Event.EventData.Data){$fields[[string]$field.Name]=[string]$field.'#text'}
                        if($fields.TargetUserName -eq $s.User -and (-not $s.Domain -or $fields.TargetDomainName -eq $s.Domain) -and $event.TimeCreated.ToUniversalTime() -ge $floor -and $event.TimeCreated -le $now){
                            if($event.Id -eq 4800){
                                $locked=($now.ToUniversalTime()-$event.TimeCreated.ToUniversalTime()).TotalMinutes
                                if($away -lt 0 -or $locked -lt $away){$away=$locked;$basis='WTS lock / Security 4800';$confirmed=$true}
                            }else{$conflict=$true}
                        }
                    }catch{}
                }
            }
        }
        if($conflict -or $conflicts.Count){$confirmed=$false;$basis='Conflicting session evidence'}
        $eligible=($confirmed -and ($away -gt 720 -or ($away -gt 120 -and $now.TimeOfDay -ge [TimeSpan]::FromHours(18))))
        $rows+=[pscustomobject]@{
            Id=$s.Id;User=$s.User;Domain=$s.Domain;State=$s.State;StateName=$stateName;LockFlag=$s.LockFlag;LockName=$lockName
            LogonFileTime=$s.LogonFileTime;ConnectFileTime=$s.ConnectFileTime;DisconnectFileTime=$s.DisconnectFileTime;LastInputFileTime=$s.LastInputFileTime
            IdleMinutes=$s.IdleMinutes;DisconnectedMinutes=$s.DisconnectedMinutes;AwayMinutes=$away
            ActivityBasis=$basis;Confirmed=$confirmed;DefaultYes=$eligible
        }
    }
    [pscustomobject]@{Sessions=@($rows);Conflicts=@($conflicts);LocalTime=$now.ToString('o');QuserCorroborated=$qKnown}
}
