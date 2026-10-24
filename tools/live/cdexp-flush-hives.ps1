<#
.SYNOPSIS
  Live response: flush every loaded registry hive to disk before imaging, and log what changed.

.DESCRIPTION
  SPOLIATION WARNING. This writes to the system you run it on. RegFlushKey makes Windows write each hive's pending
  changes to its transaction logs (.LOG1, .LOG2) and possibly to the hive file itself: their contents, sizes and
  timestamps change, and NTFS records the writes in $LogFile and $UsnJrnl. Run it only as a deliberate,
  recorded live-response step, on a system you may change, and keep the log it writes with your case notes. Never
  run it on a system that must be preserved as found. Cloud Disk Explorer itself never writes to evidence; this is
  a separate tool for the live machine.

  Why: on Windows 8.1 and later, the newest registry changes are often only in the hives' transaction logs or still
  in memory. After a flush, an image taken next holds them (cdexp replays the logs when it reads a hive).

  What it does, in order: lists the loaded hives that have a file (HKLM\SYSTEM\CurrentControlSet\Control\hivelist),
  shows them with this warning and asks to go on (unless -Yes), records each hive's .LOG1 and .LOG2 size and last
  write time, calls RegFlushKey on the hive's root key (opened with write access, though nothing is written to the
  key: a read-only handle's flush is refused; or with the backup privilege), records the logs again, and writes a JSON log of all of it. Run it as an administrator (or SYSTEM). -WhatIf lists the hives and writes nothing
  to the registry.

.PARAMETER WhatIf
  List the hives that would be flushed; flush nothing.

.PARAMETER Yes
  Do not ask before flushing (the warning is still shown).

.PARAMETER Log
  Where to write the JSON log (default: cdexp-flush-hives-<UTC time>.json in the current folder).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File cdexp-flush-hives.ps1 -WhatIf
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File cdexp-flush-hives.ps1 -Log E:\case42\flush-log.json
#>
[CmdletBinding()]
param(
    [switch]$WhatIf,
    [switch]$Yes,
    [string]$Log
)

$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class CdexpRegistry {
    public static readonly UIntPtr HKEY_LOCAL_MACHINE = new UIntPtr(0x80000002u);
    public static readonly UIntPtr HKEY_USERS = new UIntPtr(0x80000003u);
    const uint REG_OPTION_BACKUP_RESTORE = 0x4;
    const uint KEY_READ = 0x20019;
    const uint KEY_SET_VALUE = 0x2, KEY_CREATE_SUB_KEY = 0x4;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyExW(UIntPtr hKey, string subKey, uint options, uint samDesired, out UIntPtr result);
    [DllImport("advapi32.dll")]
    static extern int RegFlushKey(UIntPtr hKey);
    [DllImport("advapi32.dll")]
    static extern int RegCloseKey(UIntPtr hKey);

    // Opens the hive's root key and flushes it; returns the Win32 code. RegFlushKey needs more than read access (on
    // SAM, as SYSTEM on Windows 11, a flush is refused through a read-only or read and set-value handle, and allowed
    // through one that may also create subkeys), so the key is opened that way, though nothing is set or created;
    // failing that, with the backup privilege, whatever its ACL.
    public static int Flush(UIntPtr root, string subKey) {
        UIntPtr key;
        int status = RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY, out key);
        if (status != 0) status = RegOpenKeyExW(root, subKey, REG_OPTION_BACKUP_RESTORE, KEY_READ, out key);
        if (status != 0) return status;
        try { return RegFlushKey(key); } finally { RegCloseKey(key); }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LUID { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)]
    struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attributes; }
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state, uint length,
                                             IntPtr previous, IntPtr returnLength);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    // Enables a privilege the account holds (SeBackupPrivilege); returns the Win32 error, 0 when enabled.
    public static int Enable(string privilege) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) return Marshal.GetLastWin32Error();
        try {
            TOKEN_PRIVILEGES state = new TOKEN_PRIVILEGES();
            state.Count = 1;
            state.Attributes = 2;   // SE_PRIVILEGE_ENABLED
            if (!LookupPrivilegeValueW(null, privilege, out state.Luid)) return Marshal.GetLastWin32Error();
            AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            return Marshal.GetLastWin32Error();   // ERROR_NOT_ALL_ASSIGNED (1300) when the account lacks it
        } finally { CloseHandle(token); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint QueryDosDeviceW(string device, StringBuilder target, int max);

    // The NT device name of a drive letter ("C:" -> "\Device\HarddiskVolume3"), or null.
    public static string DeviceOf(string drive) {
        StringBuilder target = new StringBuilder(1024);
        return QueryDosDeviceW(drive, target, target.Capacity) == 0 ? null : target.ToString();
    }
}
'@

function Get-Hives {
    # Loaded hives with a file: \REGISTRY\MACHINE\SYSTEM = \Device\HarddiskVolumeN\Windows\System32\config\SYSTEM
    $list = Get-Item -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\hivelist'
    $devices = @{}
    foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
        $letter = $drive.Name.TrimEnd('\')
        $device = [CdexpRegistry]::DeviceOf($letter)
        if ($device) { $devices[$device] = $letter }
    }
    foreach ($name in $list.GetValueNames()) {
        $file = ([string]$list.GetValue($name)).TrimEnd([char]0)    # the values end in a NUL
        if (-not $file) { continue }                    # a volatile hive (HARDWARE): nothing on disk
        $path = $file
        foreach ($device in $devices.Keys) {
            if ($file.StartsWith($device + '\', [StringComparison]::OrdinalIgnoreCase)) {
                $path = $devices[$device] + $file.Substring($device.Length); break
            }
        }
        if ($name -match '^\\REGISTRY\\MACHINE\\(.+)$') { $root = 'HKLM'; $sub = $Matches[1] }
        elseif ($name -match '^\\REGISTRY\\USER\\(.+)$') { $root = 'HKU'; $sub = $Matches[1] }
        else { continue }
        [pscustomobject]@{ Key = "$root\$sub"; Root = $root; SubKey = $sub; File = $path }
    }
}

function Get-LogState([string]$file) {
    $state = [ordered]@{}
    foreach ($suffix in '', '.LOG1', '.LOG2') {
        $item = Get-Item -LiteralPath ($file + $suffix) -Force -ErrorAction SilentlyContinue
        $state["file$suffix"] = if ($item) {
            [ordered]@{ size = $item.Length; written_utc = $item.LastWriteTimeUtc.ToString('o') }
        } else { $null }
    }
    $state
}

$warning = @'
SPOLIATION WARNING: flushing the registry writes to THIS system. Each hive's transaction logs (.LOG1, .LOG2), and
possibly the hive file, change in content, size and timestamps; NTFS records the writes ($LogFile, $UsnJrnl). Do this
only as a deliberate live-response step on a system you may change, and keep the log with your case notes.
'@

$hives = @(Get-Hives)
Write-Host $warning -ForegroundColor Yellow
Write-Host ("{0} loaded hive(s) with a file:" -f $hives.Count)
$hives | ForEach-Object { Write-Host ("  {0,-60} {1}" -f $_.Key, $_.File) }

if ($WhatIf) {
    Write-Host 'WhatIf: nothing flushed.'
    return
}
if (-not $Yes) {
    $answer = Read-Host 'Type FLUSH to write these hives to disk now'
    if ($answer -cne 'FLUSH') { Write-Host 'Not flushed.'; return }
}

$privilege = [CdexpRegistry]::Enable('SeBackupPrivilege')
$started = (Get-Date).ToUniversalTime()
$results = foreach ($hive in $hives) {
    $before = Get-LogState $hive.File
    $root = if ($hive.Root -eq 'HKLM') { [CdexpRegistry]::HKEY_LOCAL_MACHINE } else { [CdexpRegistry]::HKEY_USERS }
    $status = [CdexpRegistry]::Flush($root, $hive.SubKey)
    $after = Get-LogState $hive.File
    [ordered]@{
        key = $hive.Key; file = $hive.File; status = $status
        result = if ($status -eq 0) { 'flushed' } else { (New-Object ComponentModel.Win32Exception $status).Message }
        flushed_utc = (Get-Date).ToUniversalTime().ToString('o'); before = $before; after = $after
    }
}

$record = [ordered]@{
    tool = 'cdexp-flush-hives.ps1'; warning = $warning.Trim(); computer = $env:COMPUTERNAME
    account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    backup_privilege = if ($privilege -eq 0) { 'enabled' } else { "not enabled (Win32 error $privilege)" }
    started_utc = $started.ToString('o'); finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    hives = @($results)
}
if (-not $Log) { $Log = Join-Path (Get-Location) ("cdexp-flush-hives-{0}.json" -f $started.ToString('yyyyMMddTHHmmssZ')) }
$record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Log -Encoding UTF8
$failed = @($results | Where-Object { $_.status -ne 0 })
Write-Host ("Flushed {0} of {1} hive(s); log: {2}" -f ($results.Count - $failed.Count), $results.Count, $Log)
$failed | ForEach-Object { Write-Host ("  not flushed: {0}: {1}" -f $_.key, $_.result) -ForegroundColor Red }
