# Storage Spaces mirror (and parity) pools on four VHDX files, for observing the slab tables of resilient spaces.
# Run as SYSTEM through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/seed-spaces-mirror.ps1 C:\fixtures seed-spaces "-Dir C:\fixtures\spaces"
#
# Makes, in $Dir: m1.vhdx..m4.vhdx (dynamic, 6 GiB each, the pool "MirrorPool"), and manifest.json with:
#   - for each space (Mirror1: two-way mirror, 1 column; Mirror2: two-way mirror, 2 columns, 64 KiB interleave;
#     Parity3: single parity, 3 columns, 64 KiB interleave) Windows' description of it and every physical extent
#     (Get-PhysicalExtent: virtual offset, physical offset, size, column, copy, disk), the ground truth for the
#     slab tables cdexp decodes
#   - each member's disk unique ID and which VHDX file it is
#   - the files on each space's NTFS volume (path, size, SHA-256)
# The VHDX files are detached at the end (the pool goes with them).
param([string]$Dir = "C:\fixtures\spaces")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force $Dir | Out-Null

function Invoke-DiskPart([string]$text) {
    $f = Join-Path $env:TEMP "dp-$([guid]::NewGuid()).txt"
    Set-Content -Path $f -Value $text -Encoding ascii
    $out = diskpart.exe /s $f
    Remove-Item $f
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $out" }
    $out
}

Add-Type -TypeDefinition @"
public static class Seed {
    public static byte[] Text(string tag, int length) {
        var sb = new System.Text.StringBuilder(length + 64);
        for (int i = 0; sb.Length < length; i++) sb.AppendFormat("{0} line {1:D9}\r\n", tag, i);
        var b = System.Text.Encoding.ASCII.GetBytes(sb.ToString());
        System.Array.Resize(ref b, length);
        return b;
    }
}
"@

# Clean up a previous run.
if (Get-StoragePool -FriendlyName MirrorPool -ErrorAction SilentlyContinue) {
    Get-VirtualDisk -StoragePool (Get-StoragePool -FriendlyName MirrorPool) | Remove-VirtualDisk -Confirm:$false
    Remove-StoragePool -FriendlyName MirrorPool -Confirm:$false
}
foreach ($i in 1..4) {
    $f = "$Dir\m$i.vhdx"
    if (Test-Path $f) { Dismount-DiskImage -ImagePath $f -ErrorAction SilentlyContinue | Out-Null; Remove-Item $f -Force }
}

foreach ($i in 1..4) {
    Invoke-DiskPart "create vdisk file=`"$Dir\m$i.vhdx`" maximum=6144 type=expandable`nselect vdisk file=`"$Dir\m$i.vhdx`"`nattach vdisk" | Out-Null
}
Start-Sleep 5
$candidates = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -eq 6GB }
if (@($candidates).Count -ne 4) {
    throw "expected 4 poolable 6 GiB disks, found: " + (Get-PhysicalDisk | Format-Table FriendlyName, Size, CanPool, CannotPoolReason, BusType | Out-String)
}
$sub = (Get-StorageSubSystem | Select-Object -First 1).FriendlyName
New-StoragePool -FriendlyName MirrorPool -StorageSubSystemFriendlyName $sub -PhysicalDisks $candidates | Out-Null

$manifest = [ordered]@{ windows = (Get-CimInstance Win32_OperatingSystem).Caption; members = @(); spaces = [ordered]@{} }
foreach ($pd in Get-StoragePool -FriendlyName MirrorPool | Get-PhysicalDisk) {
    $disk = Get-Disk | Where-Object { $_.SerialNumber -eq $pd.SerialNumber -and $_.Size -eq $pd.Size } | Select-Object -First 1
    # (not ObjectId, DeviceId or Location: they carry the host name and paths)
    $manifest.members += [ordered]@{ unique_id = $pd.UniqueId; serial = $pd.SerialNumber; number = $disk.Number }
}

$specs = @(
    @{ name = "Mirror1"; args = @{ ResiliencySettingName = "Mirror"; NumberOfDataCopies = 2; NumberOfColumns = 1 }; letter = "M"; size = 2GB },
    @{ name = "Mirror2"; args = @{ ResiliencySettingName = "Mirror"; NumberOfDataCopies = 2; NumberOfColumns = 2; Interleave = 65536 }; letter = "N"; size = 2GB },
    @{ name = "Parity3"; args = @{ ResiliencySettingName = "Parity"; NumberOfColumns = 3; Interleave = 65536 }; letter = "P"; size = 1GB }
)
foreach ($s in $specs) {
    $a = $s.args
    New-VirtualDisk -StoragePoolFriendlyName MirrorPool -FriendlyName $s.name -Size $s.size -ProvisioningType Fixed @a | Out-Null
    $vd = Get-VirtualDisk -FriendlyName $s.name
    $vd | Get-Disk | Initialize-Disk -PartitionStyle GPT -PassThru |
        New-Partition -DriveLetter $s.letter -UseMaximumSize |
        Format-Volume -FileSystem NTFS -NewFileSystemLabel $s.name -Confirm:$false | Out-Null
    $root = "$($s.letter):\"
    Set-Content -Path "$root\hello.txt" -Value "hello from $($s.name)" -Encoding ascii -NoNewline
    New-Item -ItemType Directory "$root\data" | Out-Null
    [IO.File]::WriteAllBytes("$root\data\big.txt", [Seed]::Text($s.name, 20MB))
    foreach ($n in 1..40) { [IO.File]::WriteAllBytes("$root\data\small-$n.txt", [Seed]::Text("$($s.name)-$n", 5000 + 997 * $n)) }
    Write-VolumeCache -DriveLetter $s.letter
    $files = Get-ChildItem -Recurse -File $root | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
        Sort-Object FullName | ForEach-Object {
            [ordered]@{ path = $_.FullName.Substring(2).Replace('\', '/'); size = $_.Length;
                        sha256 = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() } }
    $extents = $vd | Get-PhysicalExtent | Sort-Object VirtualDiskOffset, CopyNumber, ColumnNumber | ForEach-Object {
        [ordered]@{ virtual = $_.VirtualDiskOffset; physical = $_.PhysicalDiskOffset; size = $_.Size; column = $_.ColumnNumber;
                    copy = $_.CopyNumber; disk = $_.PhysicalDiskUniqueId } }
    $manifest.spaces[$s.name] = [ordered]@{
        unique_id = $vd.UniqueId; size = $vd.Size; footprint = $vd.FootprintOnPool;
        resiliency = $vd.ResiliencySettingName; copies = $vd.NumberOfDataCopies; columns = $vd.NumberOfColumns;
        interleave = $vd.Interleave; redundancy = $vd.PhysicalDiskRedundancy; parity_layout = $vd.ParityLayout;
        partition_offset = (Get-Partition -DriveLetter $s.letter).Offset; files = @($files); extents = @($extents) }
}

# Detach: the pool goes offline with its members.
foreach ($s in $specs) { Get-VirtualDisk -FriendlyName $s.name | Disconnect-VirtualDisk -ErrorAction SilentlyContinue }
foreach ($i in 1..4) { Dismount-DiskImage -ImagePath "$Dir\m$i.vhdx" -ErrorAction SilentlyContinue | Out-Null }
Start-Sleep 3
$manifest.vhdx = [ordered]@{}
foreach ($i in 1..4) {
    $f = Get-Item "$Dir\m$i.vhdx"
    $manifest.vhdx["m$i.vhdx"] = [ordered]@{ size = $f.Length; sha256 = (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower() }
}
$manifest | ConvertTo-Json -Depth 8 | Set-Content -Path "$Dir\manifest.json" -Encoding utf8
"done"
