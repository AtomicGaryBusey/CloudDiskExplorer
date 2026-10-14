# On a Hyper-V host (Azure VM, Windows Server 2022, nested virtualization): build a Windows Server 2012 R2 guest
# from the ISO without booting the DVD, let it make the ReFS 1.2 fixture (tests/azure/seed-refs.ps1) by itself,
# and collect the result. See tests/azure/refs1x/README.md. Run as SYSTEM through tests/azure/launch-task.py:
#   python3 tests/azure/launch-task.py tests/azure/refs1x/host-build.ps1 C:\fixtures host-build "-Iso C:\refs1x\ws2012r2.iso"
# Expects C:\refs1x\payload with seed-refs.ps1, guest-run.ps1, SetupComplete.cmd and unattend.xml.
# Progress (host steps, and the guest's own steps read from Hyper-V key-value exchange): C:\fixtures\host.progress.
# -IsoSha256: the hash host-fetch.ps1 printed for the download (compared there with the file's hash on the machine
# it was uploaded from); recorded here, not recomputed: hashing 4 GB twice on the host took minutes for nothing.
param([string]$Iso = "C:\refs1x\ws2012r2.iso", [string]$Work = "C:\refs1x", [int]$GuestMinutes = 90, [string]$IsoSha256 = "")
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force C:\fixtures, $Work | Out-Null
$progress = "C:\fixtures\host.progress"
Remove-Item $progress -ErrorAction SilentlyContinue
function Step([string]$what) { Add-Content -Path $progress -Value "$((Get-Date).ToUniversalTime().ToString('o')) $what" }
trap { Step "ERROR: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; break }
Step "start"
$report = [ordered]@{}

# -- the ISO: hash and Microsoft's signatures on its setup and boot files -------------------------------------
$report.iso_sha256 = $IsoSha256
Dismount-DiskImage -ImagePath $Iso -ErrorAction SilentlyContinue | Out-Null   # left attached by a failed run
$img = Mount-DiskImage -ImagePath $Iso -PassThru
$dvd = ($img | Get-Volume).DriveLetter + ":"
$report.signatures = @(foreach ($f in "setup.exe", "sources\setup.exe", "efi\boot\bootx64.efi", "bootmgr.efi") {
    $s = Get-AuthenticodeSignature "$dvd\$f"
    [ordered]@{ file = $f; status = [string]$s.Status; signer = $s.SignerCertificate.Subject }
})
Step "ISO (sha256 from the fetch: $($report.iso_sha256)); signatures: $(($report.signatures | ForEach-Object { "$($_.file)=$($_.status)" }) -join ', ')"
# Setup must carry a valid Microsoft signature; the EFI files are recorded only.
if ($report.signatures | Where-Object { $_.file -like "*setup.exe" -and ($_.status -ne "Valid" -or $_.signer -notmatch "Microsoft") }) {
    throw "setup.exe on the ISO is not validly signed by Microsoft"
}
$images = Get-WindowsImage -ImagePath "$dvd\sources\install.wim"
$report.images = @($images | ForEach-Object { "$($_.ImageIndex): $($_.ImageName)" })
$pick = $images | Where-Object { $_.ImageName -match "Datacenter" -and $_.ImageName -match "Core" } | Select-Object -First 1
if (-not $pick) { throw "no Datacenter Core image in install.wim: $($report.images -join '; ')" }
Step "applying image $($pick.ImageIndex): $($pick.ImageName)"

# -- a Gen2 system disk with the image applied (reused if a previous run already applied it) -------------------
$vhd = "$Work\refs12-os.vhdx"
if (Get-VM -Name refs12 -ErrorAction SilentlyContinue) { Stop-VM -Name refs12 -TurnOff -Force -ErrorAction SilentlyContinue; Remove-VM -Name refs12 -Force }
$reuse = $false
if (Test-Path $vhd) {
    Dismount-VHD -Path $vhd -ErrorAction SilentlyContinue
    $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
    $win = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}" } | Select-Object -First 1
    if ($win -and -not $win.DriveLetter) { $win | Add-PartitionAccessPath -AssignDriveLetter; $win = Get-Partition -DiskNumber $disk.Number -PartitionNumber $win.PartitionNumber }
    if ($win -and (Test-Path "$($win.DriveLetter):\Windows\System32\ntoskrnl.exe")) { $reuse = $true; Step "reusing the applied image on $vhd" }
    else { Dismount-VHD -Path $vhd; Remove-Item $vhd -Force }
}
if (-not $reuse) {
    New-VHD -Path $vhd -SizeBytes 40GB -Dynamic | Out-Null
    $disk = Mount-VHD -Path $vhd -Passthru | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
    Format-Volume -Partition $efi -FileSystem FAT32 -NewFileSystemLabel System -Confirm:$false | Out-Null
    New-Partition -DiskNumber $disk.Number -Size 128MB -GptType "{e3c9e316-0b5c-4db8-817d-f92df00215ae}" | Out-Null
    $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -GptType "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"
    Format-Volume -Partition $win -FileSystem NTFS -NewFileSystemLabel Windows -Confirm:$false | Out-Null
    $win | Add-PartitionAccessPath -AssignDriveLetter
    $win = Get-Partition -DiskNumber $disk.Number -PartitionNumber $win.PartitionNumber
    Expand-WindowsImage -ImagePath "$dvd\sources\install.wim" -Index $pick.ImageIndex -ApplyPath "$($win.DriveLetter):\" | Out-Null
    Step "image applied to $($win.DriveLetter):"
}
$W = "$($win.DriveLetter):"
# The EFI system partition gets a letter through diskpart (unless it already has one). The guest's own bcdboot
# writes the boot files: the host's (Server 2022) writes them too but then fails to create a recovery store
# (EFI\Microsoft\Recovery\BCD, status c000003a) and reports failure.
$efi = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}" }
$dp = Join-Path $env:TEMP "efi.txt"
$assigned = $false
if ($efi.DriveLetter) { $S = "$($efi.DriveLetter):" } else {
    $free = [char[]]"STUVXYZ" | Where-Object { -not (Test-Path "${_}:\") } | Select-Object -First 1
    Set-Content $dp "select disk $($disk.Number)`nselect partition $($efi.PartitionNumber)`nassign letter=$free" -Encoding ascii
    diskpart.exe /s $dp | Out-Null
    $S = "${free}:"; $assigned = $true
}
if (-not (Test-Path "$S\")) { throw "could not give the EFI partition a drive letter" }
& "$W\Windows\System32\bcdboot.exe" "$W\Windows" /s $S /f UEFI | Out-Null
if ($LASTEXITCODE -ne 0) { throw "bcdboot failed ($LASTEXITCODE)" }
Step "boot files written to $S"
Set-Content $dp "select disk $($disk.Number)`nselect partition $($efi.PartitionNumber)`nremove letter=$($S.TrimEnd(':'))" -Encoding ascii
diskpart.exe /s $dp | Out-Null

# -- unattend (a random administrator password, never stored), payload, SetupComplete ---------------------------
$chars = [char[]]"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
$pw = -join (1..24 | ForEach-Object { $chars | Get-Random }) + "!7a"
New-Item -ItemType Directory -Force "$W\Windows\Panther", "$W\Windows\Setup\Scripts", "$W\payload" | Out-Null
(Get-Content "$Work\payload\unattend.xml" -Raw).Replace("__ADMIN_PASSWORD__", $pw) | Set-Content "$W\Windows\Panther\unattend.xml" -Encoding UTF8
$pw = $null
Copy-Item "$Work\payload\seed-refs.ps1", "$Work\payload\guest-run.ps1" "$W\payload\"
Copy-Item "$Work\payload\SetupComplete.cmd" "$W\Windows\Setup\Scripts\SetupComplete.cmd"
if (Test-Path "$W\fixtures") {
    # This disk already went through setup (SetupComplete.cmd will not run again): start the runner from a local
    # Group Policy machine startup script (runs as SYSTEM at boot) and clear the previous attempt's output.
    Remove-Item "$W\fixtures" -Recurse -Force
    $gp = "$W\Windows\System32\GroupPolicy"
    New-Item -ItemType Directory -Force "$gp\Machine\Scripts\Startup", "$gp\Machine\Scripts\Shutdown" | Out-Null
    Set-Content "$gp\Machine\Scripts\Startup\cdexp-run.cmd" "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\payload\guest-run.ps1 > C:\payload\guest-run.log 2>&1" -Encoding ascii
    Set-Content "$gp\Machine\Scripts\scripts.ini" "[Startup]`r`n0CmdLine=cdexp-run.cmd`r`n0Parameters=`r`n" -Encoding Unicode
    Set-Content "$gp\gpt.ini" "[General]`r`ngPCMachineExtensionNames=[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]`r`nVersion=$(Get-Random -Minimum 2 -Maximum 60000)`r`n" -Encoding ascii
    Step "rerun on the set-up guest: runner registered as a startup script"
}
Dismount-VHD -Path $vhd
Dismount-DiskImage -ImagePath $Iso | Out-Null
Step "system disk ready"

# -- run the guest; follow its progress through key-value exchange ------------------------------------------------
New-VM -Name refs12 -Generation 2 -MemoryStartupBytes 2GB -VHDPath $vhd | Out-Null
Set-VMProcessor -VMName refs12 -Count 2
Set-VMFirmware -VMName refs12 -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Enable-VMIntegrationService -VMName refs12 -Name "Key-Value Pair Exchange"
Start-VM -Name refs12
Step "guest started"
$deadline = (Get-Date).AddMinutes($GuestMinutes); $last = ""
while ((Get-VM -Name refs12).State -ne "Off") {
    if ((Get-Date) -gt $deadline) { Stop-VM -Name refs12 -TurnOff -Force; throw "the guest did not finish in $GuestMinutes minutes (last: $last)" }
    Start-Sleep 15
    $cs = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='refs12'"
    $kvp = Get-CimAssociatedInstance -InputObject $cs -ResultClassName Msvm_KvpExchangeComponent -ErrorAction SilentlyContinue
    foreach ($item in @($kvp.GuestExchangeItems)) {
        if (-not $item) { continue }
        $x = [xml]$item
        $name = ($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq "Name" }).VALUE
        $data = ($x.INSTANCE.PROPERTY | Where-Object { $_.NAME -eq "Data" }).VALUE
        if ($name -eq "cdexp-progress" -and $data -ne $last) { Step "guest: $data"; $last = $data }
    }
}
Step "guest off"

# -- collect: the guest's disk read-only, its C:\fixtures copied out; never attach the ReFS VHD on this host ------
Mount-VHD -Path $vhd -ReadOnly
$gdisk = Get-VHD -Path $vhd | Get-Disk
$gwin = Get-Partition -DiskNumber $gdisk.Number | Where-Object { $_.Type -eq "Basic" } | Sort-Object Size -Descending | Select-Object -First 1
if (-not $gwin.DriveLetter) { $gwin | Add-PartitionAccessPath -AssignDriveLetter; $gwin = Get-Partition -DiskNumber $gdisk.Number -PartitionNumber $gwin.PartitionNumber }
$out = "C:\fixtures\refs12"
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item "$($gwin.DriveLetter):\fixtures" $out -Recurse
Copy-Item "$($gwin.DriveLetter):\payload\guest-run.log" $out -ErrorAction SilentlyContinue
Dismount-VHD -Path $vhd
$report.collected = @(Get-ChildItem $out | ForEach-Object { "$($_.Name) $($_.Length)" })
$report | ConvertTo-Json -Depth 4 | Set-Content "$out\host-report.json" -Encoding UTF8
& tar.exe -czf C:\fixtures\refs12.tgz -C C:\fixtures refs12
Step "packed C:\fixtures\refs12.tgz $((Get-Item C:\fixtures\refs12.tgz).Length) sha256 $((Get-FileHash C:\fixtures\refs12.tgz).Hash.ToLower())"
Step "HOSTDONE"
