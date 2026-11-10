# Makes the members for research backlog SS-5's mirror half: a two-way mirror space imaged while Windows repairs it.
# Run in the Parallels "Windows 11 (Personal)" VM as SYSTEM (prlctl exec), one stage per run:
#   powershell -ExecutionPolicy Bypass -File make-spaces-mirror-repair-windows.ps1 -Stage regen
#   powershell -ExecutionPolicy Bypass -File make-spaces-mirror-repair-windows.ps1 -Stage rebuild
# Each stage builds its own pool of three dynamic 8 GB VHDX members and one fixed two-way mirror space of 2 GiB (one
# column), with no file system: 8,192 writes (stamp 7, one per 256 KiB row), m1 detached while the space is online,
# 8,192 more written degraded (stamp 8; each write's rows as in tests/azure/seed-spaces-2025.ps1: whole rows, every
# third write one 4 KiB block). Then
#   regen   - m1 attached again: Windows brings it up to date;
#   rebuild - m1 stays away: a fourth member added, m1 retired, the space repaired onto the new member.
# A writer process (stamp 9) writes to the space from just before that until the image is taken: a 1 GiB repair took
# under 3 seconds alone, and an image is as likely to be taken of a space in use. While the job runs (between 5% and
# 95%, or as soon as one is seen), a VSS shadow copy of C: is taken and the members copied out of it (image\), with
# the writer's log as it stood then (image\writes-during.csv: the writes completed before the image, and perhaps one
# completed but not yet logged): the members as an image taken during the repair would hold them. The job is let finish; then
# heads-Regen.bin holds, for every 4 KiB block as Windows reads it, its first 24 bytes ("SPCT", stamp, block number,
# write number) and a byte 1 when the rest is zeros (32 bytes per block). writes-Regen.csv logs every write once
# Windows completed it (written through); notes.txt what was done when; extents-*.csv Get-PhysicalExtent's maps.
# The output folder is \\Mac\Home\AzureVhdExplorer\.cache\spaces-mirror-repair\<Stage>; the local members are deleted.
param([ValidateSet('regen', 'rebuild')][string]$Stage)
$ErrorActionPreference = 'Stop'
$work = "C:\cdexp-scratch\mirror-$Stage"
$out = "\\Mac\Home\AzureVhdExplorer\.cache\spaces-mirror-repair\$Stage"
$pool = "cdexp-mirror-$Stage"
if (Get-StoragePool -FriendlyName $pool -ErrorAction SilentlyContinue) {     # an earlier run's pool
    Set-StoragePool -FriendlyName $pool -IsReadOnly $false -ErrorAction SilentlyContinue
    Get-VirtualDisk -StoragePool (Get-StoragePool -FriendlyName $pool) | Remove-VirtualDisk -Confirm:$false
    Remove-StoragePool -FriendlyName $pool -Confirm:$false
}
Get-ChildItem $work -Filter *.vhdx -ErrorAction SilentlyContinue |
    ForEach-Object { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction SilentlyContinue | Out-Null }
foreach ($d in $work, $out) { if (Test-Path $d) { Remove-Item -Recurse -Force $d } }
New-Item -ItemType Directory -Force $work, "$out\image" | Out-Null

function Durable($path, $text) {
    $fs = New-Object IO.FileStream($path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096,
                                   [IO.FileOptions]::WriteThrough)
    $bytes = [Text.Encoding]::UTF8.GetBytes("$text`r`n")
    $fs.Write($bytes, 0, $bytes.Length)
    $fs.Flush($true)
    $fs.Close()
}
function Note($text) { Durable "$out\notes.txt" "$(Get-Date -Format o) $text"; "$(Get-Date -Format HH:mm:ss) $text" }
function Attach($i) {
    $path = "$work\m$i.vhdx"
    if (-not (Get-DiskImage -ImagePath $path).Attached) { Mount-DiskImage -ImagePath $path -StorageType VHDX | Out-Null }
}
function Detach($i) {
    Dismount-DiskImage -ImagePath "$work\m$i.vhdx" | Out-Null
    if ((Get-DiskImage -ImagePath "$work\m$i.vhdx").Attached) { throw "m$i is still attached" }
}
function Online($vd) {
    $disk = $vd | Get-Disk
    if ($disk.IsOffline) { Set-Disk -Number $disk.Number -IsOffline $false }
    if ($disk.IsReadOnly) { Set-Disk -Number $disk.Number -IsReadOnly $false }
    $vd | Get-Disk
}
function Extents($tag) {
    Get-PhysicalExtent -VirtualDisk (Get-VirtualDisk Regen) | Select-Object ColumnNumber, CopyNumber,
        PhysicalDiskOffset, Size, VirtualDiskOffset, PhysicalDiskUniqueId, OperationalStatus |
        Export-Csv -NoTypeInformation -Path "$out\extents-$tag.csv"
}
function Facts {
    (Get-VirtualDisk | Format-Table FriendlyName, ResiliencySettingName, Size, HealthStatus, OperationalStatus | Out-String) +
    (Get-StoragePool $pool | Get-PhysicalDisk | Format-Table UniqueId, Size, OperationalStatus, HealthStatus, Usage | Out-String)
}
# Cut.Run (the writes) and Cut.Heads (the read back), as in tests/azure/seed-spaces-2025.ps1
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
"@
Add-Type -TypeDefinition $cutCode

foreach ($i in 1..3) { New-VHD -Path "$work\m$i.vhdx" -SizeBytes 8GB -Dynamic | Out-Null; Attach $i }
Start-Sleep 5
$disks = Get-PhysicalDisk -CanPool $true | Where-Object Size -eq 8GB
if (@($disks).Count -ne 3) { throw "expected 3 poolable disks: " + (Get-PhysicalDisk | Format-Table FriendlyName, Size, CanPool | Out-String) }
$sub = (Get-StorageSubSystem | Select-Object -First 1).FriendlyName
New-StoragePool -FriendlyName $pool -StorageSubSystemFriendlyName $sub -PhysicalDisks $disks | Out-Null
Note "Windows $([Environment]::OSVersion.Version), pool version $((Get-StoragePool $pool).Version)"
New-VirtualDisk -StoragePoolFriendlyName $pool -FriendlyName Regen -ResiliencySettingName Mirror -NumberOfDataCopies 2 `
    -NumberOfColumns 1 -ProvisioningType Fixed -Size 2GB | Out-Null
$vd = Get-VirtualDisk Regen
$dev = "\\.\PhysicalDrive$((Online $vd).Number)"
$row = [int]($vd.Interleave * $vd.NumberOfColumns)
$rows = [long]($vd.Size / $row)
Note "Regen: $dev, interleave $($vd.Interleave), $rows rows of $row bytes, write cache $($vd.WriteCacheSize)"
[Cut]::Run($dev, "$out\writes-Regen.csv", 7, 0, $rows, $row, $rows, 0, 0) | Out-Null
Extents healthy
Detach 1                                                # pulled while the space is online
Start-Sleep 5
Note ("m1 detached:`r`n" + (Facts))
[Cut]::Run($dev, "$out\writes-Regen.csv", 8, 0, $rows, $row, $rows, 0, 10000) | Out-Null
Note "written degraded"
Extents away
$code = "$work\cut-code.cs"
Set-Content $code $cutCode
Set-Content "$work\writer.ps1" @"
Add-Type -TypeDefinition (Get-Content -Raw '$code')
[Cut]::Run('$dev', '$work\writes-during.csv', 9, 0, $rows, $row, 100000000, 900, 100000)
"@
$writer = Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$work\writer.ps1`"" -WindowStyle Hidden -PassThru
Start-Sleep 5
Note "writer started (pid $($writer.Id)): $(@(Get-Content "$work\writes-during.csv").Count) writes so far"
if ($Stage -eq 'regen') {
    Attach 1
    Note "m1 attached again"
} else {
    New-VHD -Path "$work\m4.vhdx" -SizeBytes 8GB -Dynamic | Out-Null
    Attach 4
    Start-Sleep 2
    Add-PhysicalDisk -StoragePoolFriendlyName $pool -PhysicalDisks (Get-PhysicalDisk -CanPool $true | Where-Object Size -eq 8GB)
    $lost = Get-StoragePool $pool | Get-PhysicalDisk | Where-Object OperationalStatus -ne 'OK'
    foreach ($d in $lost) { Set-PhysicalDisk -UniqueId $d.UniqueId -Usage Retired }
    Repair-VirtualDisk -FriendlyName Regen -AsJob | Out-Null
    Note "m4 added, m1 retired, repair started"
}
$deadline, $last, $seen, $shadow = (Get-Date).AddMinutes(10), '', $false, $null
while ((Get-Date) -lt $deadline) {
    $jobs = @(Get-StorageJob | Where-Object JobState -eq 'Running')
    $text = ($jobs | ForEach-Object { "$($_.Name) $($_.PercentComplete)%" }) -join '; '
    if ($text -ne $last) { Note "jobs: $text"; $last = $text }
    if ($jobs) { $seen = $true }
    if ($jobs | Where-Object { $_.PercentComplete -le 95 }) {
        $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
        $shadow = Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $r.ShadowID
        Note ("shadow copy taken (return $($r.ReturnValue)); jobs then: " +
              ((Get-StorageJob | ForEach-Object { "$($_.Name) $($_.JobState) $($_.PercentComplete)%" }) -join '; ') + "`r`n" + (Facts))
        break
    }
    if (-not $jobs -and $seen) { Note "the job ended before it was seen running"; break }
    if (-not $jobs -and -not $seen -and $Stage -eq 'regen' -and (Get-Date) -gt $deadline.AddMinutes(-9)) {
        Note "no job after a minute: Repair-VirtualDisk"
        Repair-VirtualDisk -FriendlyName Regen -AsJob | Out-Null
        $seen = $true
    }
    Start-Sleep -Milliseconds 50
}
Extents repairing
Stop-Process -Id $writer.Id -Force
Start-Sleep 1
Copy-Item "$work\writes-during.csv" "$out\"
Note "writer stopped: $(@(Get-Content "$out\writes-during.csv").Count) writes logged"
if ($shadow) {
    $link = "C:\cdexp-scratch\shadow-$Stage"
    if (Test-Path $link) { cmd /c rmdir $link | Out-Null }
    cmd /c mklink /d $link "$($shadow.DeviceObject)\" | Out-Null
    $members = if ($Stage -eq 'regen') { 1..3 } else { 1..4 }
    foreach ($i in $members) { Copy-Item "$link\cdexp-scratch\mirror-$Stage\m$i.vhdx" "$out\image\" }
    Copy-Item "$link\cdexp-scratch\mirror-$Stage\writes-during.csv" "$out\image\" 
    cmd /c rmdir $link | Out-Null
    $shadow | Remove-CimInstance
    Note "members copied from the shadow copy, which is deleted"
}
$deadline = (Get-Date).AddMinutes(30)
while ((Get-StorageJob | Where-Object JobState -eq 'Running') -and (Get-Date) -lt $deadline) { Start-Sleep 5 }
Note ("jobs ended:`r`n" + (Get-StorageJob | Format-Table Name, JobState, PercentComplete | Out-String) + (Facts))
Extents repaired
$vd = Get-VirtualDisk Regen
[Cut]::Heads("\\.\PhysicalDrive$((Online $vd).Number)", [long]$vd.Size, "$out\heads-Regen.bin")
Note "read back as Windows reads it"
Remove-VirtualDisk -FriendlyName Regen -Confirm:$false
Get-StoragePool $pool | Get-PhysicalDisk | Where-Object Usage -eq Retired |
    ForEach-Object { Remove-PhysicalDisk -StoragePoolFriendlyName $pool -PhysicalDisks $_ -Confirm:$false -ErrorAction SilentlyContinue }
Remove-StoragePool -FriendlyName $pool -Confirm:$false
Get-ChildItem $work -Filter *.vhdx | ForEach-Object { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction SilentlyContinue | Out-Null }
Remove-Item -Recurse -Force $work
Note "done"
