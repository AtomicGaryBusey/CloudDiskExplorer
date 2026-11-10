# Storage Spaces pools on Windows Server 2025 (build 26100, pool version 29; the logwrap stages on Server 2022), for
# what the reader has not seen on a real image yet. Run as SYSTEM through tests/azure/launch-task.py, one stage per step:
#   python3 tests/azure/launch-task.py tests/azure/seed-spaces-2025.ps1 C:\fixtures sp25 \
#       "-Dir C:\fixtures -Stage wrap -Upload '<container URL with a write SAS>'" \
#       tests/azure/seed-spaces-2025.ps1 "-Dir C:\fixtures -Stage stale -Upload '...'" \
#       tests/azure/seed-spaces-2025.ps1 "-Dir C:\fixtures -Stage cached -Upload '...'"
#
# Each stage builds its own pool of three dynamic VHDX members (diskpart; no Hyper-V on Server), detaches it, zips
# its folder to <Stage>.zip and uploads that to the container (a block blob, one PUT):
#   wrap   - a fixed 3-column parity space, no file system, the default 1 GiB write-back cache (SPCACHE): 3,000 writes
#            of one 4 KiB block each into distinct 512 KiB chunks. Each write to a chunk not in the cache takes a log
#            slot and a cache block, so the 1,024 slots wrap and the 2,038 blocks run out: a checkpoint, destaging.
#            Every block holds "SPCT", 7 and its own block number in the space; wrap-check.csv holds the SHA-256 of
#            each as Windows reads it back.
#   stale  - a fixed parity space with NTFS: files, then m1 detached while the space is online, more files written
#            degraded. away\ holds the three members then (m1 as detached). Then all three attached again and the
#            space brought online: returned\ holds them after Windows took m1 back. manifest-<snapshot>.csv: every
#            file's SHA-256 as Windows read it at that point.
#   stale7, stale11 - the same with dual parity over 7 columns and with local reconstruction codes over 11 (seven and
#            eleven members): which member missed the writes can be told from the global parity.
#   cached - a simple and a two-way mirror space (one column each) with -WriteCacheSize 1GB, NTFS and files:
#            whether Windows gives them a cache, and what it holds. manifest-<space>.csv as above.
#   dual8, dual9, dual10 - a clean dual-parity space of 8, 9 or 10 columns (6, 7, 8 data units) with NTFS and files,
#            asked for with no write-back cache so that every write reaches the members with its parity: checks the
#            global parity's weights for those widths. manifest.csv as above.
#   logwrap, logwrap-small - for Windows Server 2022 (the SPACELOG cache): a fixed 3-column parity space, no file
#            system, with the default cache (logwrap) or a 64 MB one (logwrap-small, if Windows takes it). 64 KiB writes
#            into distinct 512 KiB stripes, enough to fill the log once and a quarter (logwrap) or about three times
#            (logwrap-small); then the first 500 offsets written again (stamp 8, not 7). Each write's first 4 KiB is
#            stamped ("SPCT", 7 or 8, its block number), the rest zeros. wrap-check.csv: the SHA-256 of each 64 KiB as
#            Windows reads it back at the end.
#   cut    - (research backlog SS-1; Server 2022 and 2025) two fixed 3-column parity spaces, raw: Cached (the default
#            write-back cache) and Bare (asked for none). 1,024 settled writes each (stamp 7), two minutes idle, then one
#            writer process per space (stamp 9: whole rows, and every third write one 4 KiB block) until the system is
#            crashed 75 seconds later. writes-<space>.csv logs each write once Windows completed it (write-through).
#   regen  - (SS-5) one such space: 2,048 writes (stamp 7), m1 detached, 6,144 more written degraded (stamp 8), m1
#            attached again, and the system crashed while Windows brings m1 up to date.
#   rebuild - (SS-5) the same, but m1 stays away: a fourth member is added, m1 retired, the space repaired onto the new
#            member, and the system crashed during the repair.
#   The crash: a SYSTEM process marks itself critical and exits (a bugcheck; no dump, automatic restart), so nothing is
#   flushed or detached cleanly. A startup task then runs this script with -Phase after: crash\ holds the members as
#   the crash left them; then they are attached, Windows recovers the spaces (and the repair runs to its end), and
#   recovered\ holds them after. heads-<space>.bin: for every 4 KiB block of each space as Windows reads it at the end,
#   its first 24 bytes ("SPCT", stamp, block number, write number) and a byte 1 when the rest is zeros (32 bytes per
#   block). notes.txt (written through, so it survives the crash): what was done when, with the repair's progress.
# Every stage also writes extents-*.csv (Get-PhysicalExtent) and <Stage>.log facts (Get-VirtualDisk, pool version).
param([string]$Dir = "C:\fixtures",
      [ValidateSet('wrap', 'stale', 'stale7', 'stale11', 'cached', 'dual8', 'dual9', 'dual10', 'logwrap', 'logwrap-small',
                   'cut', 'regen', 'rebuild')]
      [string]$Stage, [string]$Upload, [ValidateSet('', 'after')][string]$Phase = '')
$ErrorActionPreference = "Stop"
$work = Join-Path $Dir $Stage
$pool = "cdexp-$Stage"
if ($Phase -ne 'after') {
    if (Get-StoragePool -FriendlyName $pool -ErrorAction SilentlyContinue) {     # an earlier run's pool
        Set-StoragePool -FriendlyName $pool -IsReadOnly $false -ErrorAction SilentlyContinue
        Get-VirtualDisk -StoragePool (Get-StoragePool -FriendlyName $pool) | Remove-VirtualDisk -Confirm:$false
        Remove-StoragePool -FriendlyName $pool -Confirm:$false
    }
    Get-ChildItem $work -Recurse -Filter *.vhdx -ErrorAction SilentlyContinue |
        ForEach-Object { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction SilentlyContinue | Out-Null }
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
    New-Item -ItemType Directory -Force $work | Out-Null
    Set-Content (Join-Path $Dir "$Stage.progress") "started $(Get-Date -Format o)"
}
function Progress($text) { Add-Content (Join-Path $Dir "$Stage.progress") "$(Get-Date -Format HH:mm:ss) $text" }
# appended and written through, so that what is noted before a crash is on the disk after it
function Durable($path, $text) {
    $fs = New-Object IO.FileStream($path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096,
                                   [IO.FileOptions]::WriteThrough)
    $bytes = [Text.Encoding]::UTF8.GetBytes("$text`r`n")
    $fs.Write($bytes, 0, $bytes.Length)
    $fs.Flush($true)
    $fs.Close()
}
function Note($text) {
    Durable (Join-Path $work 'notes.txt') "$(Get-Date -Format o) $text"
    Durable (Join-Path $Dir "$Stage.progress") "$(Get-Date -Format HH:mm:ss) $text"
}

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
}
# attach and detach through the Storage module: diskpart's "detach vdisk" said "already detached" of members that
# Get-DiskImage showed attached, and they stayed open
# After a crash, Mount-DiskImage refuses the members with "Access is denied" (diskpart shows them in state Added) while
# diskpart attaches them
function Attach($i) {
    $path = "$work\m$i.vhdx"
    if ((Get-DiskImage -ImagePath $path -ErrorAction SilentlyContinue).Attached) { return }
    try { Mount-DiskImage -ImagePath $path -StorageType VHDX | Out-Null }
    catch { Invoke-DiskPart "select vdisk file=`"$path`"`r`nattach vdisk" }
}
function Detach($i) {
    try { Dismount-DiskImage -ImagePath "$work\m$i.vhdx" | Out-Null }
    catch { Invoke-DiskPart "select vdisk file=`"$work\m$i.vhdx`"`r`ndetach vdisk" }
    if ((Get-DiskImage -ImagePath "$work\m$i.vhdx").Attached) { throw "m$i is still attached" }
}

Add-Type -TypeDefinition @"
public static class Seed {
    // a file of `size` bytes: every 4 KiB block "SPCT", the file number, the block number, then a 64-byte pattern
    public static byte[] Stamped(int n, long size) {
        long blocks = (size + 4095) / 4096;
        var bytes = new byte[blocks * 4096];
        var pattern = new byte[64];
        new System.Random(n).NextBytes(pattern);
        for (long at = 0; at < bytes.Length; at += 64) System.Buffer.BlockCopy(pattern, 0, bytes, (int)at, 64);
        var magic = System.Text.Encoding.ASCII.GetBytes("SPCT");
        for (long b = 0; b < blocks; b++) {
            System.Buffer.BlockCopy(magic, 0, bytes, (int)(b * 4096), 4);
            System.Buffer.BlockCopy(System.BitConverter.GetBytes(n), 0, bytes, (int)(b * 4096 + 4), 4);
            System.Buffer.BlockCopy(System.BitConverter.GetBytes(b), 0, bytes, (int)(b * 4096 + 8), 8);
        }
        System.Array.Resize(ref bytes, (int)size);
        return bytes;
    }
}
"@
# The cut, regen and rebuild stages' raw writes, the read of every block at the end, and the crash.
$cutCode = @"
using System;
using System.IO;
using System.Text;
public static class Cut {
    // a write's bytes: every 4 KiB block "SPCT", the stamp, its block number in the space, the write's number; the rest
    // zeros
    public static void Fill(byte[] buf, int length, long at, int stamp, long k) {
        Array.Clear(buf, 0, length);
        for (int o = 0; o < length; o += 4096) {
            buf[o] = 0x53; buf[o + 1] = 0x50; buf[o + 2] = 0x43; buf[o + 3] = 0x54;
            BitConverter.GetBytes(stamp).CopyTo(buf, o + 4);
            BitConverter.GetBytes((at + o) / 4096).CopyTo(buf, o + 8);
            BitConverter.GetBytes(k).CopyTo(buf, o + 16);
        }
    }
    // Writes numbered k0, k0+1, ...: write k goes to row firstRow + (k * 40503) mod rows (rows a power of two, so each
    // row once per cycle), the whole row, except every third write: one 4 KiB block of the row. Each is written
    // through and flushed, then logged (k, offset, length, stamp; the log written through too). Stops after `count`
    // writes or `seconds` (0: no limit); returns the next k.
    public static long Run(string device, string log, int stamp, long firstRow, long rows, int rowBytes, long count,
                           int seconds, long k0) {
        var fs = new FileStream(device, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite, 4096,
                                FileOptions.WriteThrough);
        var lg = new FileStream(log, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        var buf = new byte[rowBytes];
        var clock = System.Diagnostics.Stopwatch.StartNew();
        long k = k0;
        for (; k < k0 + count && (seconds == 0 || clock.Elapsed.TotalSeconds < seconds); k++) {
            long row = firstRow + (k * 40503L) % rows;
            bool small = k % 3 == 0;
            int length = small ? 4096 : rowBytes;
            long at = row * rowBytes + (small ? ((k / 3) % (rowBytes / 4096)) * 4096 : 0);
            Fill(buf, length, at, stamp, k);
            fs.Seek(at, SeekOrigin.Begin);
            fs.Write(buf, 0, length);
            fs.Flush(true);
            var line = Encoding.ASCII.GetBytes(k + "," + at + "," + length + "," + stamp + "\n");
            lg.Write(line, 0, line.Length);
            lg.Flush(true);
        }
        fs.Close();
        lg.Close();
        return k;
    }
    // every 4 KiB block of the first `size` bytes: its first 24 bytes, then 1 if the rest is zeros, padded to 32
    public static void Heads(string device, long size, string output) {
        var fs = new FileStream(device, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096);
        var o = new FileStream(output, FileMode.Create);
        var buf = new byte[1 << 20];
        var rec = new byte[32];
        for (long at = 0; at < size; at += buf.Length) {
            int want = (int)Math.Min(buf.Length, size - at), n = 0;
            while (n < want) {
                int r = fs.Read(buf, n, want - n);
                if (r <= 0) throw new IOException("short read at " + (at + n));
                n += r;
            }
            for (int b = 0; b < n; b += 4096) {
                Array.Clear(rec, 0, 32);
                Buffer.BlockCopy(buf, b, rec, 0, 24);
                bool zero = true;
                for (int i = b + 24; i < b + 4096; i++) if (buf[i] != 0) { zero = false; break; }
                rec[24] = (byte)(zero ? 1 : 0);
                o.Write(rec, 0, 32);
            }
        }
        o.Close();
        fs.Close();
    }
}
public static class Crash {
    [System.Runtime.InteropServices.DllImport("ntdll.dll")]
    static extern int RtlSetProcessIsCritical([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.U1)] bool on,
                                              IntPtr old, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.U1)] bool check);
    // this process becomes critical and exits: the system stops at once (bug check 0xEF)
    public static int Now() {
        System.Diagnostics.Process.EnterDebugMode();
        int status = RtlSetProcessIsCritical(true, IntPtr.Zero, false);
        if (status != 0) return status;
        Environment.Exit(1);
        return 0;
    }
}
"@
Add-Type -TypeDefinition $cutCode

if ($Phase -ne 'after') {
    $count = @{ stale7 = 7; stale11 = 11; dual8 = 8; dual9 = 9; dual10 = 10 }[$Stage]
    if (-not $count) { $count = 3 }
    $memberMB = if ($Stage -in 'logwrap', 'cut') { 16384 } else { 8192 }
    foreach ($i in 1..$count) {
        Invoke-DiskPart "create vdisk file=`"$work\m$i.vhdx`" maximum=$memberMB type=expandable"
        Attach $i
    }
    Start-Sleep 5
    $disks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq $memberMB * 1MB }
    if (@($disks).Count -ne $count) { throw "expected $count poolable disks: " + (Get-PhysicalDisk | Format-Table FriendlyName, Size, CanPool, CannotPoolReason | Out-String) }
    $sub = (Get-StorageSubSystem | Select-Object -First 1).FriendlyName
    New-StoragePool -FriendlyName $pool -StorageSubSystemFriendlyName $sub -PhysicalDisks $disks | Out-Null
    "Windows: $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
    "Pool version: $((Get-StoragePool $pool).Version)"
}

function Online($vd) {
    $disk = $vd | Get-Disk
    if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
    if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
    $vd | Get-Disk
}
function Formatted($vd, $label) {
    $disk = Online $vd
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false | Out-Null
    "$($part.DriveLetter):\"
}
function Root($name) { "$((Get-VirtualDisk $name | Get-Disk | Get-Partition | Where-Object DriveLetter).DriveLetter):\" }
function WriteFiles($root, [int]$first, [string]$dir) {
    New-Item -ItemType Directory -Force "$root$dir" | Out-Null
    $n = $first
    foreach ($size in 1, 4097, 262145, 1048576, 3000000, 6291456) {
        $n++
        [IO.File]::WriteAllBytes("$root$dir\f$('{0:d3}' -f $n)_$size.bin", [Seed]::Stamped($n, $size))
    }
    Write-VolumeCache -DriveLetter $root[0]
}
function Manifest($root, $csv) {
    Get-ChildItem -Recurse -File $root | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
        ForEach-Object { [pscustomobject]@{ path = $_.FullName.Substring(3).Replace('\', '/'); size = $_.Length;
            sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() } } |
        Export-Csv -NoTypeInformation -Path (Join-Path $work $csv)
}
function Extents($name, $tag) {
    Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk $name) | Select-Object ColumnNumber, CopyNumber,
        PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId, OperationalStatus |
        Export-Csv -NoTypeInformation -Path (Join-Path $work "extents-$tag.csv")
}
function Offline($names) {
    foreach ($name in $names) {
        $disk = Get-VirtualDisk $name | Get-Disk -ErrorAction SilentlyContinue
        if ($disk -and -not $disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $true }
    }
}
function Facts { Get-VirtualDisk | Format-Table FriendlyName, ResiliencySettingName, ProvisioningType, Size, WriteCacheSize, HealthStatus, OperationalStatus | Out-String }
function ZipUpload {
    Progress "zipping"
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = Join-Path $Dir "$Stage.zip"
    if (Test-Path $zip) { Remove-Item $zip }
    [IO.Compression.ZipFile]::CreateFromDirectory($work, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
    "zip: $((Get-Item $zip).Length) bytes"
    if ($Upload) {
        $parts = $Upload.Split('?', 2)
        foreach ($try in 1..10) {       # after a restart the network may not be up yet
            try {
                Invoke-WebRequest -UseBasicParsing -Method Put -InFile $zip -Uri "$($parts[0])/$Stage.zip?$($parts[1])" `
                    -Headers @{ 'x-ms-blob-type' = 'BlockBlob'; 'x-ms-version' = '2021-08-06' } | Out-Null
                break
            } catch {
                if ($try -eq 10) { throw }
                "upload try $try failed: $_"
                Start-Sleep 30
            }
        }
        Progress "uploaded"
    }
}
function NoteExtents($name, $tag) {
    $csv = Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk $name) | Select-Object ColumnNumber, CopyNumber,
        PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId, OperationalStatus | ConvertTo-Csv -NoTypeInformation
    Durable (Join-Path $work "extents-$tag.csv") ($csv -join "`r`n")
}
# The startup task that runs this script again with -Phase after, and the crash settings: armed when a crash stage
# starts, minutes before the crash. Registered seconds before it, the task was lost with the unflushed registry and
# task files (all four VMs of the first run restarted without it).
function ArmAfter {
    $after = Join-Path $Dir "$Stage-after.ps1"
    Set-Content $after @"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '$PSCommandPath' -Dir '$Dir' -Stage $Stage -Phase after -Upload '$Upload' ``
    *> '$Dir\$Stage-after.log'
Set-Content '$Dir\$Stage-after.done' `$LASTEXITCODE
"@
    $action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$after`""
    Register-ScheduledTask -TaskName "$Stage-after" -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
        -User SYSTEM -RunLevel Highest -Force | Out-Null
    $crash = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
    Set-ItemProperty $crash -Name AutoReboot -Value 1
    Set-ItemProperty $crash -Name CrashDumpEnabled -Value 0
    Note "armed: the startup task $Stage-after"
}
# the system is stopped at once
function CrashNow {
    Note "crashing now"
    $status = [Crash]::Now()
    throw "RtlSetProcessIsCritical failed: $status"
}
function Space4G($name, [switch]$NoCache) {
    $spec = @{ StoragePoolFriendlyName = $pool; FriendlyName = $name; ResiliencySettingName = 'Parity'; NumberOfColumns = 3;
               ProvisioningType = 'Fixed'; Size = 4GB }
    if ($NoCache) {
        try { return New-VirtualDisk @spec -WriteCacheSize 0 } catch { Note "$name with -WriteCacheSize 0 refused: $_" }
    }
    New-VirtualDisk @spec
}
function Device($vd) { "\\.\PhysicalDrive$((Online $vd).Number)" }
function RowBytes($vd) { [int]($vd.Interleave * ($vd.NumberOfColumns - $vd.PhysicalDiskRedundancy)) }

if ($Phase -eq 'after') {
    Start-Sleep 60                      # let the system settle after the restart
    Note "after the restart: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"
    New-Item -ItemType Directory -Force "$work\crash", "$work\recovered" | Out-Null
    # once only: a second run of this phase (after one that failed later) must not copy members it attached
    foreach ($m in Get-ChildItem "$work\m*.vhdx") {
        if (Test-Path "$work\crash\$($m.Name)") { Note "crash\$($m.Name) kept from an earlier run"; continue }
        Copy-Item $m.FullName "$work\crash\"
        Note "copied $($m.Name) as the crash left it"
    }
    $present = if ($Stage -eq 'rebuild') { 2..4 } else { 1..3 }     # rebuild: m1 stays away
    foreach ($i in $present) { Attach $i }
    Start-Sleep 15
    try { Set-StoragePool -FriendlyName $pool -IsReadOnly $false } catch { Note "Set-StoragePool: $_" }
    Get-VirtualDisk -StoragePool (Get-StoragePool $pool) | Where-Object OperationalStatus -eq 'Detached' |
        ForEach-Object { try { $_ | Connect-VirtualDisk } catch { Note "Connect-VirtualDisk $($_.FriendlyName): $_" } }
    $names = @(Get-VirtualDisk -StoragePool (Get-StoragePool $pool) | ForEach-Object FriendlyName)
    foreach ($name in $names) { Online (Get-VirtualDisk $name) | Out-Null }
    Note ("after attaching:`r`n" + (Facts))
    $deadline = (Get-Date).AddMinutes(30)
    while ((Get-StorageJob | Where-Object JobState -eq 'Running') -and (Get-Date) -lt $deadline) { Start-Sleep 5 }
    Note ("jobs: " + (Get-StorageJob | Format-Table Name, JobState, PercentComplete | Out-String) + (Facts))
    foreach ($name in $names) {
        $vd = Get-VirtualDisk $name
        Extents $name "recovered-$name"
        $disk = Online $vd
        [Cut]::Heads("\\.\PhysicalDrive$($disk.Number)", [long]$disk.Size, "$work\heads-$name.bin")
        Note "$name read back: $($vd.Size) bytes, rows of $(RowBytes $vd) bytes"
    }
    Offline $names
    foreach ($i in $present) { Detach $i }
    foreach ($m in Get-ChildItem "$work\m*.vhdx") { Move-Item $m.FullName "$work\recovered\" }
    Unregister-ScheduledTask -TaskName "$Stage-after" -Confirm:$false -ErrorAction SilentlyContinue
    ZipUpload
    "done"
    exit 0
}

if ($Stage -eq 'cut') {
    ArmAfter
    $spaces = @((Space4G Cached), (Space4G Bare -NoCache))
    Facts
    $writers = @()
    foreach ($vd in $spaces) {
        $name = $vd.FriendlyName
        $vd = Get-VirtualDisk $name
        $dev, $row = (Device $vd), (RowBytes $vd)
        $rows = [long]($vd.Size / $row)
        Note "$name`: $dev, interleave $($vd.Interleave), $rows rows of $row bytes, write cache $($vd.WriteCacheSize)"
        $next = [Cut]::Run($dev, "$work\writes-$name.csv", 7, 0, 1024, $row, 1024, 0, 0)
        Extents $name "settled-$name"
        $writers += @{ name = $name; dev = $dev; row = $row; rows = $rows }
    }
    Note "settled writes done; two minutes idle"
    Start-Sleep 120
    $code = Join-Path $Dir 'cut-code.cs'
    Set-Content $code $cutCode
    foreach ($w in $writers) {
        $script = Join-Path $Dir "writer-$($w.name).ps1"
        Set-Content $script @"
Add-Type -TypeDefinition (Get-Content -Raw '$code')
[Cut]::Run('$($w.dev)', '$work\writes-$($w.name).csv', 9, 0, $($w.rows), $($w.row), 100000000, 600, 100000)
"@
        Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$script`"" -WindowStyle Hidden
    }
    Note "writers started"
    Start-Sleep 75
    foreach ($w in $writers) { Note "$($w.name): $(@(Get-Content "$work\writes-$($w.name).csv").Count) writes logged" }
    CrashNow
}

if ($Stage -in 'regen', 'rebuild') {
    ArmAfter
    $vd = Space4G Regen
    Facts
    $vd = Get-VirtualDisk Regen
    $dev, $row = (Device $vd), (RowBytes $vd)
    Note "Regen: $dev, interleave $($vd.Interleave), rows of $row bytes, write cache $($vd.WriteCacheSize)"
    [Cut]::Run($dev, "$work\writes-Regen.csv", 7, 0, 2048, $row, 2048, 0, 0) | Out-Null
    Extents Regen 'healthy'
    Detach 1                                            # pulled while the space is online
    Start-Sleep 5
    Note ("m1 detached:`r`n" + (Facts))
    [Cut]::Run($dev, "$work\writes-Regen.csv", 8, 0, 4096, $row, 6144, 0, 10000) | Out-Null
    Note "written degraded"
    Extents Regen 'away'
    if ($Stage -eq 'regen') {
        Offline @('Regen')
        Attach 1
        Start-Sleep 5
        try { Set-StoragePool -FriendlyName $pool -IsReadOnly $false } catch { Note "Set-StoragePool: $_" }
        Online (Get-VirtualDisk Regen) | Out-Null
        Note "m1 attached again"
    } else {
        Invoke-DiskPart "create vdisk file=`"$work\m4.vhdx`" maximum=8192 type=expandable"
        Attach 4
        Start-Sleep 5
        Add-PhysicalDisk -StoragePoolFriendlyName $pool -PhysicalDisks (Get-PhysicalDisk -CanPool $true |
            Where-Object Size -eq 8GB)
        $lost = Get-StoragePool $pool | Get-PhysicalDisk | Where-Object OperationalStatus -ne 'OK'
        Note ("m4 added; lost: " + ($lost | Format-Table UniqueId, OperationalStatus, Usage | Out-String))
        foreach ($d in $lost) { Set-PhysicalDisk -UniqueId $d.UniqueId -Usage Retired }
        Repair-VirtualDisk -FriendlyName Regen -AsJob | Out-Null
        Note "repair started"
    }
    $deadline, $last, $started = (Get-Date).AddMinutes(10), '', $null
    while ((Get-Date) -lt $deadline) {
        $jobs = @(Get-StorageJob | Where-Object JobState -eq 'Running')
        $text = ($jobs | ForEach-Object { "$($_.Name) $($_.PercentComplete)%" }) -join '; '
        if ($text -ne $last) { Note "jobs: $text"; $last = $text }
        if ($jobs | Where-Object { $_.PercentComplete -ge 10 -and $_.PercentComplete -le 90 }) { break }
        if ($jobs) { $started = Get-Date }
        if (-not $jobs -and $started) { Note "the job ended before 10% was seen"; break }
        if (-not $jobs -and -not $started -and $Stage -eq 'regen' -and (Get-Date) -gt $deadline.AddMinutes(-9)) {
            Note "no job after a minute: Repair-VirtualDisk"
            Repair-VirtualDisk -FriendlyName Regen -AsJob | Out-Null
            $started = Get-Date
        }
        Start-Sleep -Milliseconds 250
    }
    Note ("at the crash:`r`n" + (Facts) + (Get-StoragePool $pool | Get-PhysicalDisk |
        Format-Table UniqueId, OperationalStatus, HealthStatus, Usage | Out-String))
    NoteExtents Regen 'repairing'
    CrashNow
}

if ($Stage -eq 'wrap') {
    $vd = New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName Wrap -ResiliencySettingName Parity -NumberOfColumns 3 `
        -ProvisioningType Fixed -Size 2GB
    Facts
    $disk = Online $vd
    $fs = New-Object IO.FileStream("\\.\PhysicalDrive$($disk.Number)", [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::WriteThrough)
    $magic = [Text.Encoding]::ASCII.GetBytes('SPCT')
    $block = New-Object byte[] 4096
    $offsets = foreach ($k in 0..2999) { [long]$k * 512KB + ($k % 128) * 4096 }
    foreach ($at in $offsets) {
        [Array]::Clear($block, 0, 4096)
        [Buffer]::BlockCopy($magic, 0, $block, 0, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes(7), 0, $block, 4, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes([long]($at / 4096)), 0, $block, 8, 8)
        $fs.Seek($at, 'Begin') | Out-Null
        $fs.Write($block, 0, 4096)
        $fs.Flush($true)
    }
    Progress "3000 writes done"
    $sha = [Security.Cryptography.SHA256]::Create()
    $back = New-Object byte[] 4096
    $offsets | ForEach-Object {
        $fs.Seek($_, 'Begin') | Out-Null
        if ($fs.Read($back, 0, 4096) -ne 4096) { throw "short read back at $_" }
        [pscustomobject]@{ offset = $_; length = 4096; sha256 = [BitConverter]::ToString($sha.ComputeHash($back)).Replace('-', '').ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work 'wrap-check.csv')
    $fs.Close()
    Extents Wrap 'Wrap'
    Facts
    Offline @('Wrap')
    foreach ($i in 1..3) { Detach $i }
}

if ($Stage -like 'stale*') {
    # stale: single parity, 3 columns; stale7: dual parity, 7 columns (5 data); stale11: dual parity, 11 columns
    # (Windows uses local reconstruction codes from 11: two groups of 4 data units)
    $redundancy = if ($count -gt 3) { 2 } else { 1 }
    $vd = New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName Stale -ResiliencySettingName Parity `
        -NumberOfColumns $count -PhysicalDiskRedundancy $redundancy -ProvisioningType Fixed -Size 2GB
    Get-VirtualDisk Stale | Format-List NumberOfColumns, PhysicalDiskRedundancy, NumberOfGroups, Interleave, Size | Out-String
    $root = Formatted $vd 'Stale'
    WriteFiles $root 0 'before'
    Extents Stale 'healthy'
    Detach 1                                   # pulled while the space is online
    Start-Sleep 5
    Facts
    WriteFiles (Root 'Stale') 50 'away'
    Manifest (Root 'Stale') 'manifest-away.csv'
    Progress "written degraded"
    Offline @('Stale')
    foreach ($i in 2..$count) { Detach $i }
    New-Item -ItemType Directory -Force "$work\away" | Out-Null
    foreach ($i in 1..$count) { Copy-Item "$work\m$i.vhdx" "$work\away" }
    foreach ($i in 1..$count) { Attach $i }
    Start-Sleep 10
    try { Set-StoragePool -FriendlyName $pool -IsReadOnly $false } catch { "Set-StoragePool: $_" }
    Get-StoragePool $pool | Format-List IsReadOnly, ReadOnlyReason, HealthStatus, OperationalStatus | Out-String
    Get-StoragePool $pool | Get-PhysicalDisk | Format-Table UniqueId, OperationalStatus, HealthStatus, Usage | Out-String
    Online (Get-VirtualDisk Stale) | Out-Null
    Start-Sleep 10
    Facts
    Get-StorageJob | Format-Table Name, JobState, PercentComplete | Out-String
    Manifest (Root 'Stale') 'manifest-returned.csv'
    Extents Stale 'returned'
    Offline @('Stale')
    foreach ($i in 1..$count) { Detach $i }
    New-Item -ItemType Directory -Force "$work\returned" | Out-Null
    foreach ($i in 1..$count) { Move-Item "$work\m$i.vhdx" "$work\returned" }
}

if ($Stage -like 'dual*') {
    $spec = @{ StoragePoolFriendlyName = $pool; FriendlyName = 'Dual'; ResiliencySettingName = 'Parity';
               NumberOfColumns = $count; PhysicalDiskRedundancy = 2; ProvisioningType = 'Fixed'; Size = 2GB }
    try { $vd = New-VirtualDisk @spec -WriteCacheSize 0 }
    catch { "-WriteCacheSize 0 refused: $_"; $vd = New-VirtualDisk @spec }
    Get-VirtualDisk Dual | Format-List NumberOfColumns, PhysicalDiskRedundancy, NumberOfGroups, Interleave, Size, WriteCacheSize | Out-String
    $root = Formatted $vd 'Dual'
    WriteFiles $root 0 'one'
    WriteFiles $root 50 'two'
    Manifest $root 'manifest.csv'
    Extents Dual 'Dual'
    Facts
    Offline @('Dual')
    foreach ($i in 1..$count) { Detach $i }
}

if ($Stage -like 'logwrap*') {
    # Server 2022's cache log holds column cells; a 64 KiB write is one record of 64 KiB and a header sector
    $spec = @{ StoragePoolFriendlyName = $pool; FriendlyName = 'Wrap'; ResiliencySettingName = 'Parity';
               NumberOfColumns = 3; ProvisioningType = 'Fixed' }
    if ($Stage -eq 'logwrap') { $vd = New-VirtualDisk @spec -Size 11GB; $writes = 20000 }
    else {
        try { $vd = New-VirtualDisk @spec -Size 2GB -WriteCacheSize 64MB }
        catch { "-WriteCacheSize 64MB refused: $_"; $vd = New-VirtualDisk @spec -Size 2GB }
        $writes = 3000
    }
    Facts
    $disk = Online $vd
    $fs = New-Object IO.FileStream("\\.\PhysicalDrive$($disk.Number)", [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
        [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::WriteThrough)
    $magic = [Text.Encoding]::ASCII.GetBytes('SPCT')
    $block = New-Object byte[] 65536
    $offsets = foreach ($k in 0..($writes - 1)) { [long]$k * 512KB + ($k % 8) * 64KB }
    $plan = @($offsets | ForEach-Object { , @($_, 7) }) + @($offsets[0..499] | ForEach-Object { , @($_, 8) })
    $n = 0
    foreach ($step in $plan) {
        $at, $stamp = $step
        [Array]::Clear($block, 0, $block.Length)
        [Buffer]::BlockCopy($magic, 0, $block, 0, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes([int]$stamp), 0, $block, 4, 4)
        [Buffer]::BlockCopy([BitConverter]::GetBytes([long]($at / 4096)), 0, $block, 8, 8)
        $fs.Seek($at, 'Begin') | Out-Null
        $fs.Write($block, 0, $block.Length)
        $fs.Flush($true)
        if (++$n % 2000 -eq 0) { Progress "$n of $($plan.Count) writes" }
    }
    Progress "writes done"
    $sha = [Security.Cryptography.SHA256]::Create()
    $back = New-Object byte[] 65536
    $offsets | ForEach-Object {
        $fs.Seek($_, 'Begin') | Out-Null
        if ($fs.Read($back, 0, $back.Length) -ne $back.Length) { throw "short read back at $_" }
        [pscustomobject]@{ offset = $_; length = $back.Length; sha256 = [BitConverter]::ToString($sha.ComputeHash($back)).Replace('-', '').ToLower() }
    } | Export-Csv -NoTypeInformation -Path (Join-Path $work 'wrap-check.csv')
    $fs.Close()
    Extents Wrap 'Wrap'
    Facts
    Offline @('Wrap')
    foreach ($i in 1..3) { Detach $i }
}

if ($Stage -eq 'cached') {
    $made = @()
    foreach ($spec in @(@{ name = 'Simple'; args = @{ ResiliencySettingName = 'Simple'; NumberOfColumns = 1 } },
                        @{ name = 'Mirror'; args = @{ ResiliencySettingName = 'Mirror'; NumberOfDataCopies = 2; NumberOfColumns = 1 } })) {
        $a = $spec.args
        try {
            $vd = New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName $spec.name -ProvisioningType Fixed -Size 2GB `
                -WriteCacheSize 1GB @a
        } catch {
            "$($spec.name) with -WriteCacheSize 1GB refused: $_"
            continue
        }
        $root = Formatted $vd $spec.name
        WriteFiles $root 0 'data'
        Manifest $root "manifest-$($spec.name).csv"
        Extents $spec.name $spec.name
        $made += $spec.name
    }
    Facts
    Offline $made
    foreach ($i in 1..3) { Detach $i }
}

ZipUpload
"done"
