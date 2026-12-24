# TRIM measurement for deleted files. Run ELEVATED, once. Touches only C:\Users\USER\cdx64-runs\ntfs-vs-win and the
# virtual disks it creates there; reads the TRIM setting (fsutil behavior query DisableDeleteNotify), changes nothing
# system-wide. Every disk it partitions is checked first: attached from one of our image files, not boot or system, RAW.
$ErrorActionPreference = 'Stop'
$Base = 'C:\Users\USER\cdx64-runs\ntfs-vs-win'
$Img = "$Base\trim"; $Mnt = "$Base\mnt"
$Py = 'C:\Python313\python.exe'; $Tool = "$Base\tools\trim_files.py"
New-Item -ItemType Directory -Force $Img, $Mnt | Out-Null
Start-Transcript -Path "$Img\trim.log" -Append | Out-Null
fsutil behavior query DisableDeleteNotify | Out-File "$Img\disabledeletenotify.txt"
Get-Content "$Img\disabledeletenotify.txt"
$results = [ordered]@{}

function Invoke-Diskpart([string[]]$lines) {
    $f = "$Img\diskpart-$([guid]::NewGuid().ToString('N')).txt"
    Set-Content -Path $f -Value $lines -Encoding ascii
    $out = & diskpart.exe /s $f 2>&1 | Out-String
    Remove-Item $f
    Write-Host $out
    if ($LASTEXITCODE -ne 0) { throw "diskpart exit $LASTEXITCODE" }
}

function Get-OurDisk([string]$path) {
    $d = Get-DiskImage -ImagePath $path | Get-Disk
    if ($d.IsBoot -or $d.IsSystem -or $d.Number -eq 0) { throw "refusing disk $($d.Number): boot or system" }
    if ($d.Location -ne $path) { throw "disk $($d.Number) location '$($d.Location)' is not $path" }
    return $d
}

function Mount-Ours($path, $mp) {
    Mount-DiskImage -ImagePath $path | Out-Null
    Start-Sleep 3
    $d = Get-OurDisk $path
    $p = Get-Partition -DiskNumber $d.Number | Where-Object Type -eq 'Basic' | Select-Object -First 1
    if ($p.AccessPaths -notcontains $mp) { Add-PartitionAccessPath -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber -AccessPath $mp }
    return $p
}

function Dismount-Ours($path, $mp) {
    $d = Get-OurDisk $path
    Get-Partition -DiskNumber $d.Number | Where-Object { $_.AccessPaths -contains $mp } | ForEach-Object {
        Remove-PartitionAccessPath -DiskNumber $d.Number -PartitionNumber $_.PartitionNumber -AccessPath $mp }
    Dismount-DiskImage -ImagePath $path | Out-Null
}

function Measure-One($name, $sizeMB, $fs) {
    $path = "$Img\$name.vhdx"; $rec = "$Img\$name"; $mp = "$Mnt\$name\"
    Write-Host "===== $name $(Get-Date -Format o)"
    try {
        if (Test-Path $path) { throw "$path already exists" }
        New-Item -ItemType Directory -Force $rec, $mp | Out-Null
        Invoke-Diskpart @("create vdisk file=`"$path`" maximum=$sizeMB type=expandable", "attach vdisk")
        $d = Get-OurDisk $path
        if ($d.PartitionStyle -ne 'RAW') { throw "new disk is not RAW" }
        Initialize-Disk -Number $d.Number -PartitionStyle GPT
        $part = New-Partition -DiskNumber $d.Number -UseMaximumSize
        if ($fs -eq 'DevDrive') { Format-Volume -Partition $part -DevDrive -NewFileSystemLabel $name -Confirm:$false -Force | Out-Null }
        else { Format-Volume -Partition $part -FileSystem $fs -AllocationUnitSize 4096 -NewFileSystemLabel $name -Confirm:$false -Force | Out-Null }
        Add-PartitionAccessPath -DiskNumber $d.Number -PartitionNumber $part.PartitionNumber -AccessPath $mp
        $p = Get-Partition -DiskNumber $d.Number -PartitionNumber $part.PartitionNumber
        $v = $p | Get-Volume
        @{offset = $p.Offset; cluster = $v.AllocationUnitSize; fs = $v.FileSystem } |
            ConvertTo-Json | Set-Content "$rec\volume.json"
        & $Py -I $Tool $mp $rec write 2>&1 | Tee-Object -FilePath "$rec\write.log"
        Write-VolumeCache -Path $mp.TrimEnd('\') -ErrorAction SilentlyContinue
        & $Py -I $Tool $mp $rec delete 2>&1 | Tee-Object -FilePath "$rec\delete.log"
        Write-VolumeCache -Path $mp.TrimEnd('\') -ErrorAction SilentlyContinue
        Start-Sleep 5
        Dismount-Ours $path $mp
        Copy-Item $path "$Img\$name-after-delete.vhdx"
        $p = Mount-Ours $path $mp
        try {
            $p | Get-Volume | Optimize-Volume -ReTrim -Verbose 4>&1 | Out-File "$rec\retrim.txt"
            $retrim = 'ok'
        } catch { $retrim = "ERROR: $_"; "$_" | Out-File "$rec\retrim.txt" -Append }
        Write-VolumeCache -Path $mp.TrimEnd('\') -ErrorAction SilentlyContinue
        Start-Sleep 5
        Dismount-Ours $path $mp
        Copy-Item $path "$Img\$name-after-retrim.vhdx"
        $results[$name] = "done; retrim $retrim"
    } catch {
        $results[$name] = "ERROR: $_"
        Write-Host "ERROR in $name : $_"
        try { if ((Get-DiskImage -ImagePath $path -ErrorAction SilentlyContinue).Attached) { Dismount-Ours $path $mp } } catch { }
    }
    if ((Test-Path $mp) -and -not (Get-ChildItem -Force $mp)) { Remove-Item $mp }
}

Measure-One 'trim-ntfs'  256   'NTFS'
Measure-One 'trim-exfat' 256   'exFAT'
Measure-One 'trim-refs'  51200 'DevDrive'

$results | ConvertTo-Json | Set-Content "$Img\TRIM-DONE.json"
Get-ChildItem $Img -Filter *.vhdx | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "DONE $(Get-Date -Format o)"
Stop-Transcript | Out-Null
