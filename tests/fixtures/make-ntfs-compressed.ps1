# Make ntfs-compressed.vhd (NTFS, files that Windows compressed: compact /c) and ntfs-compressed.txt: each file's name, size and SHA-256
# as Windows reads it. Made on Windows 11 (build 26200); run as an administrator: make-ntfs-compressed.ps1 WORK_FOLDER OUTPUT_FOLDER
param($w, $out)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory $w | Out-Null
$vhd = "$w\ntfs-compressed.vhd"; $m = "$w\m"; New-Item -ItemType Directory $m | Out-Null
"create vdisk file=$vhd maximum=16 type=fixed`r`nselect vdisk file=$vhd`r`nattach vdisk`r`ncreate partition primary`r`nformat fs=ntfs label=PACKED quick`r`nassign mount=$m" | Set-Content "$w\make.txt" -Encoding ASCII
diskpart /s "$w\make.txt" | Out-Null
New-Item -ItemType Directory "$m\c" | Out-Null
compact /c "$m\c" | Out-Null
$rng = New-Object Random 7
function Words($n) { $b = [Text.Encoding]::ASCII.GetBytes("$n the same words "); $o = New-Object byte[] $n; for ($i = 0; $i -lt $n; $i++) { $o[$i] = $b[$i % $b.Length] }; ,$o }
function Save($name, $data) { [IO.File]::WriteAllBytes("$m\c\$name.bin", $data) }
# The last unit takes as many bytes on the disk as it has: 1, 17 and 33 clusters of words; 2 and 17 clusters, half of them random
foreach ($k in 1, 2, 17, 33) { Save "words-$k" (Words ($k * 4096)) }
foreach ($k in 1, 2, 3, 17) {
  $x = Words ($k * 4096); $h = New-Object byte[] ($k * 2048); $rng.NextBytes($h); [Array]::Copy($h, $x, $h.Length); Save "half-$k" $x
}
foreach ($k in 1, 2, 15) { $r = New-Object byte[] ($k * 4096); $rng.NextBytes($r); Save "random-$k" $r }
foreach ($n in 4095, 4097, 65535) { Save "size-$n" (Words $n) }
# Units that end in zeros, or are all zeros, with more after them
$z = New-Object byte[] 200000; $t = Words 30001; [Array]::Copy($t, 0, $z, 0, 30001); [Array]::Copy($t, 0, $z, 131072, 30001); [Array]::Copy($t, 0, $z, 199000, 1000); Save "zeros-between" $z
$z = New-Object byte[] 70000; $z[0] = 65; $z[69999] = 90; Save "zeros-but-two" $z
Get-ChildItem "$m\c" | ForEach-Object { "$($_.Name) $($_.Length) $((Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower())" } | Set-Content "$w\ntfs-compressed.txt" -Encoding ASCII
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$w\detach.txt" -Encoding ASCII
diskpart /s "$w\detach.txt" | Out-Null
Copy-Item $vhd, "$w\ntfs-compressed.txt" $out
