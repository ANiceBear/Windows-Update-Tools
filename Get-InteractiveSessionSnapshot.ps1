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

