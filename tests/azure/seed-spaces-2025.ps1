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
# Every stage also writes extents-*.csv (Get-PhysicalExtent) and <Stage>.log facts (Get-VirtualDisk, pool version).
param([string]$Dir = "C:\fixtures",
      [ValidateSet('wrap', 'stale', 'stale7', 'stale11', 'cached', 'dual8', 'dual9', 'dual10', 'logwrap', 'logwrap-small')]
      [string]$Stage, [string]$Upload)
$ErrorActionPreference = "Stop"
$work = Join-Path $Dir $Stage
$pool = "cdexp-$Stage"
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
function Progress($text) { Add-Content (Join-Path $Dir "$Stage.progress") "$(Get-Date -Format HH:mm:ss) $text" }

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
}
# attach and detach through the Storage module: diskpart's "detach vdisk" said "already detached" of members that
# Get-DiskImage showed attached, and they stayed open
function Attach($i) { Mount-DiskImage -ImagePath "$work\m$i.vhdx" -StorageType VHDX | Out-Null }
function Detach($i) {
    Dismount-DiskImage -ImagePath "$work\m$i.vhdx" | Out-Null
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

$count = @{ stale7 = 7; stale11 = 11; dual8 = 8; dual9 = 9; dual10 = 10 }[$Stage]
if (-not $count) { $count = 3 }
$memberMB = if ($Stage -eq 'logwrap') { 16384 } else { 8192 }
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

Progress "zipping"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = Join-Path $Dir "$Stage.zip"
if (Test-Path $zip) { Remove-Item $zip }
[IO.Compression.ZipFile]::CreateFromDirectory($work, $zip, [IO.Compression.CompressionLevel]::Optimal, $false)
"zip: $((Get-Item $zip).Length) bytes"
if ($Upload) {
    $parts = $Upload.Split('?', 2)
    Invoke-WebRequest -UseBasicParsing -Method Put -InFile $zip -Uri "$($parts[0])/$Stage.zip?$($parts[1])" `
        -Headers @{ 'x-ms-blob-type' = 'BlockBlob'; 'x-ms-version' = '2021-08-06' } | Out-Null
    Progress "uploaded"
}
"done"
