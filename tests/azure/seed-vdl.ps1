# Plant files whose ValidDataLength is below their size, over clusters that hold older data, and
# record Windows' own view (hash, size, valid data length) in T:\vdl-manifest.json.
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force T:\vdl | Out-Null
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
# 1. Fill free clusters with random data, then free them again.
foreach ($i in 1..4) {
    $buf = New-Object byte[] (8MB); $rng.GetBytes($buf)
    [IO.File]::WriteAllBytes("T:\vdl\stale$i.bin", $buf)
}
Remove-Item T:\vdl\stale*.bin
# 2. A preallocated file (SetEndOfFile): 8 MiB, valid data length 0.
fsutil file createnew T:\vdl\prealloc.bin 8388608 | Out-Null
# 3. A file extended past what was written: 1 MiB of 'A', then size set to 6 MiB.
$fs = [IO.File]::Open("T:\vdl\partial.bin", "Create", "ReadWrite")
$a = New-Object byte[] (1MB); for ($j = 0; $j -lt $a.Length; $j++) { $a[$j] = 65 }
$fs.Write($a, 0, $a.Length); $fs.SetLength(6MB); $fs.Close()
$out = @()
foreach ($name in "prealloc.bin", "partial.bin") {
    $path = "T:\vdl\$name"
    $out += [ordered]@{
        path = "/vdl/$name"; size = (Get-Item $path).Length
        sha256 = (Get-FileHash $path -Algorithm SHA256).Hash.ToLower()
        valid_data = [string](fsutil file queryValidData $path)
    }
}
$out | ConvertTo-Json | Set-Content T:\vdl-manifest.json
$out | ConvertTo-Json
