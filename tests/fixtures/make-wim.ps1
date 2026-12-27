# WIM files made by Windows' DISM, for tests/test_wim.py, and what Windows says of the files that were put in them
# (wim-files.json). Run as an administrator in Windows 10 or later:
#   powershell -NoProfile -ExecutionPolicy Bypass -File make-wim.ps1 -Out C:\cdexp-scratch\wim
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Out | Out-Null
$src = Join-Path $Out 'src'
New-Item -ItemType Directory $src, "$src\folder", "$src\folder\deeper", "$src\empty folder" | Out-Null
function Bytes($path, [byte[]]$data) { [IO.File]::WriteAllBytes($path, $data) }
function Text($path, $text) { Bytes $path ([Text.Encoding]::UTF8.GetBytes($text)) }
$lines = -join (1..9000 | ForEach-Object { "line $_ of a text that compresses well, $($_ * 7919 % 1000)`r`n" })
Text "$src\text.txt" $lines
Text "$src\small.txt" "hello from a small file"
Text "$src\folder\the same.txt" "hello from a small file"
Bytes "$src\empty.dat" @()
$random = New-Object Random 5
$piece = New-Object byte[] 32768
$random.NextBytes($piece)
Bytes "$src\folder\random.bin" $piece
# code with x86 call instructions, which LZX changes and changes back
$code = New-Object byte[] 100000
for ($i = 0; $i -lt 100000; $i += 5) { $code[$i] = 0xE8; [BitConverter]::GetBytes([int](500000 - $i)).CopyTo($code, $i + 1) }
Bytes "$src\folder\deeper\calls.bin" $code
Text "$src\$([char]0x00FC)n$([char]0x00EF)c$([char]0x00F6)de $([char]0x65E5)$([char]0x672C).txt" "a name that is not ASCII"
Set-Content -LiteralPath "$src\small.txt" -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
Set-Content -LiteralPath "$src\folder" -Stream 'on a folder' -Value 'a stream of a folder'
cmd /c mklink /H "$src\folder\hard link.txt" "$src\text.txt" | Out-Null
cmd /c mklink "$src\link.txt" 'folder\random.bin' | Out-Null
cmd /c mklink /J "$src\junction" "$src\folder\deeper" | Out-Null
(Get-Item "$src\empty.dat").Attributes = 'Hidden, System, ReadOnly'
$when = [DateTime]::new(2024, 2, 29, 12, 34, 56, [DateTimeKind]::Utc)
$n = 0
Get-ChildItem $src -Recurse -Force | Where-Object { $_.Attributes -notmatch 'ReparsePoint|ReadOnly' } | Sort-Object FullName | ForEach-Object {
  $n++; $_.CreationTimeUtc = $when.AddDays(-$n); $_.LastWriteTimeUtc = $when.AddHours($n).AddTicks($n); $_.LastAccessTimeUtc = $when.AddDays($n) }
function Said($root) {
  Get-ChildItem $root -Recurse -Force | Where-Object { $_.FullName -notlike "$root\junction\*" } | ForEach-Object {
    $one = [ordered]@{ path = $_.FullName.Substring($root.Length).Replace('\', '/'); dir = $_.PSIsContainer; attributes = [int]$_.Attributes
      created = $_.CreationTimeUtc.ToFileTimeUtc(); written = $_.LastWriteTimeUtc.ToFileTimeUtc(); streams = [ordered]@{} }
    if (-not ($_.Attributes -band 1024)) {
      if (-not $_.PSIsContainer) { $one.size = $_.Length; $one.sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() }
      foreach ($s in Get-Item -LiteralPath $_.FullName -Stream * -ErrorAction SilentlyContinue) {
        if ($s.Stream -ne ':$DATA') { $one.streams[$s.Stream] = $s.Length } } }
    $one } }
$said = [ordered]@{ first = @(Said $src) }
function Dism { & dism.exe /English @args | Out-Null; if ($LASTEXITCODE) { throw "dism $args : $LASTEXITCODE" } }
foreach ($kind in 'none', 'fast', 'max') {
  Dism /Capture-Image "/ImageFile:$Out\$kind.wim" "/CaptureDir:$src" '/Name:first' "/Compress:$kind" }
# a second image in one of them: a file changed, one gone; then the first image taken away, its data left in the file
Text "$src\small.txt" "changed since the first image"
Remove-Item "$src\folder\random.bin"
$said.second = @(Said $src)
Copy-Item "$Out\max.wim" "$Out\two.wim"
Dism /Append-Image "/ImageFile:$Out\two.wim" "/CaptureDir:$src" '/Name:second'
Copy-Item "$Out\two.wim" "$Out\left.wim"
Dism /Delete-Image "/ImageFile:$Out\left.wim" /Index:1
# solid, with LZMS (an .esd)
Dism /Export-Image "/SourceImageFile:$Out\max.wim" /SourceIndex:1 "/DestinationImageFile:$Out\solid.esd" /Compress:recovery
# split: data that LZX cannot make smaller, and xz can
$big = New-Object byte[] 1500000
foreach ($seed in 1, 2) {
  (New-Object Random $seed).NextBytes($piece)
  for ($i = 0; $i -lt $big.Length; $i += 32768) { [Array]::Copy($piece, 0, $big, $i, [Math]::Min(32768, $big.Length - $i)) }
  Bytes "$src\big$seed.bin" $big }
$said.split = @(Said $src)
Dism /Capture-Image "/ImageFile:$Out\whole.wim" "/CaptureDir:$src" '/Name:split' /Compress:max
Dism /Split-Image "/ImageFile:$Out\whole.wim" "/SWMFile:$Out\split.swm" /FileSize:2
Remove-Item "$Out\whole.wim"
[IO.File]::WriteAllText("$Out\wim-files.json", ($said | ConvertTo-Json -Depth 6))
