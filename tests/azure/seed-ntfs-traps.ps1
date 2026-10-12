# Plant NTFS edge cases and traps for cdexp tests (runs as SYSTEM via `az vm run-command invoke`).
#
# LUN 0  -> T: plain NTFS with traps (links, hard links, streams, hostile names, compression, ...)
# LUN 1+2 -> Storage Spaces pool, simple (striped) virtual disk, 2 columns -> S: NTFS
#
# Everything Windows reports about each trap (link targets, link counts, which operations Windows
# refused) is written to T:\_manifest.json, the ground truth the cdexp tests compare against.
$ErrorActionPreference = "Continue"
$manifest = [ordered]@{ created = (Get-Date).ToUniversalTime().ToString("o"); results = [ordered]@{}; hashes = [ordered]@{} }
function Note($key, $value) { $manifest.results[$key] = $value }
function Attempt($key, [scriptblock]$block) {
    try { $r = & $block; Note $key ([ordered]@{ ok = $true; detail = "$r" }) }
    catch { Note $key ([ordered]@{ ok = $false; error = $_.Exception.Message }) }
}

# --- disks ---------------------------------------------------------------------------------
$traps = Get-Disk | Where-Object { $_.Location -match "LUN 0" -and $_.PartitionStyle -eq "RAW" }
if ($traps) {
    $traps | Initialize-Disk -PartitionStyle GPT -PassThru | New-Partition -DriveLetter T -UseMaximumSize |
        Format-Volume -FileSystem NTFS -NewFileSystemLabel TRAPS -Confirm:$false | Out-Null
}
$poolDisks = Get-PhysicalDisk -CanPool $true | Where-Object { $_.Size -lt 10GB }
if ($poolDisks.Count -ge 2 -and -not (Get-StoragePool -FriendlyName AzvhdPool -ErrorAction SilentlyContinue)) {
    $sub = (Get-StorageSubSystem | Select-Object -First 1).FriendlyName
    New-StoragePool -FriendlyName AzvhdPool -StorageSubSystemFriendlyName $sub -PhysicalDisks $poolDisks | Out-Null
    New-VirtualDisk -StoragePoolFriendlyName AzvhdPool -FriendlyName AzvhdStripe -ResiliencySettingName Simple `
        -NumberOfColumns 2 -Interleave 65536 -UseMaximumSize | Out-Null
    Get-VirtualDisk -FriendlyName AzvhdStripe | Get-Disk | Initialize-Disk -PartitionStyle GPT -PassThru |
        New-Partition -DriveLetter S -UseMaximumSize | Format-Volume -FileSystem NTFS -NewFileSystemLabel SPACES -Confirm:$false | Out-Null
}
Note "storage_spaces" ([ordered]@{ pool = (Get-StoragePool -FriendlyName AzvhdPool -ErrorAction SilentlyContinue).FriendlyName;
    vdisk = (Get-VirtualDisk -FriendlyName AzvhdStripe -ErrorAction SilentlyContinue | Select-Object FriendlyName, NumberOfColumns, Interleave, ResiliencySettingName, Size) })

$T = "T:\"
# --- links ---------------------------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\links\dirtarget" | Out-Null
Set-Content -NoNewline "$T\links\target.txt" "link target content"
Set-Content -NoNewline "$T\links\dirtarget\inside.txt" "inside dir target"
Push-Location "$T\links"
Attempt "symlink_file_abs"     { cmd /c mklink "T:\links\sym-abs.txt" "T:\links\target.txt" }
Attempt "symlink_file_rel"     { cmd /c mklink "sym-rel.txt" "target.txt" }
Attempt "symlink_dir"          { cmd /c mklink /D "symdir" "dirtarget" }
Attempt "junction"             { cmd /c mklink /J "T:\links\junction" "T:\links\dirtarget" }
Attempt "junction_to_parent"   { cmd /c mklink /J "T:\links\loop-up" "T:\links" }
Attempt "symlink_dangling"     { cmd /c mklink "dangling.txt" "does-not-exist.txt" }
Attempt "symlink_loop"         { cmd /c mklink "loop-a" "loop-b"; cmd /c mklink "loop-b" "loop-a" }
Attempt "symlink_unc"          { cmd /c mklink "unc.txt" "\\server\share\file.txt" }
Pop-Location
$targets = [ordered]@{}
foreach ($item in Get-ChildItem "$T\links" -Force) { if ($item.LinkType) { $targets[$item.Name] = [ordered]@{ type = $item.LinkType; target = "$($item.Target)" } } }
Note "link_targets" $targets

# --- hard links up to the 1,023 cap --------------------------------------------------------
New-Item -ItemType Directory -Force "$T\hardlinks\many" | Out-Null
Set-Content -NoNewline "$T\hardlinks\base.txt" "one file, many names"
$made = 0
for ($i = 1; $i -le 1100; $i++) {
    $r = cmd /c "fsutil hardlink create T:\hardlinks\many\link$i.txt T:\hardlinks\base.txt 2>&1"
    if ($LASTEXITCODE -ne 0) { Note "hardlink_failure" ([ordered]@{ at = $i; message = "$r" }); break }
    $made++
}
Note "hardlinks_created" $made
Note "hardlink_count_reported" ((cmd /c "fsutil hardlink list T:\hardlinks\base.txt" | Measure-Object).Count)

# --- alternate data streams -----------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\ads\dir-with-stream" | Out-Null
Set-Content -NoNewline "$T\ads\many.txt" "main"
for ($i = 1; $i -le 50; $i++) { Set-Content -NoNewline -Path "$T\ads\many.txt" -Stream "s$i" -Value "stream $i" }
Set-Content -NoNewline -Path "$T\ads\dir-with-stream" -Stream "hidden" -Value "a stream on a directory"
Set-Content -NoNewline "$T\ads\big.txt" "main"
$big = New-Object byte[] (5MB); (New-Object Random 7).NextBytes($big)
$fs = [IO.File]::Open("\\?\T:\ads\big.txt:bigstream", "Create"); $fs.Write($big, 0, $big.Length); $fs.Close()
Set-Content -NoNewline "$T\ads\empty-stream.txt" "main"
$fs = [IO.File]::Open("\\?\T:\ads\empty-stream.txt:empty", "Create"); $fs.Close()
# Unicode stream name built from code points (Run Command does not pass non-ASCII script text intact)
$uname = -join ([char[]](0x6D41, 0x2D, 0x30B9, 0x30C8, 0x30EA, 0x30FC, 0x30E0))
Attempt "ads_unicode_name" { Set-Content -NoNewline -Path "$T\ads\many.txt" -Stream $uname -Value "unicode stream" }
Attempt "ads_on_hardlinked" { Set-Content -NoNewline -Path "$T\hardlinks\base.txt" -Stream "note" -Value "stream on a hard-linked file" }
Attempt "ads_on_symlink" { Set-Content -NoNewline -Path "$T\links\sym-abs.txt" -Stream "onlink" -Value "stream on the link itself" }

# --- $INDEX_ALLOCATION / $I30 tricks --------------------------------------------------------
Attempt "mkdir_index_allocation" { New-Item -ItemType Directory "\\?\T:\idx\made-by-stream::`$INDEX_ALLOCATION" -Force | Out-Null; (Test-Path "T:\idx\made-by-stream") }
Attempt "file_named_i30_stream"  { Set-Content -NoNewline "\\?\T:\idx\plain.txt" "x"; cmd /c "type nul > `"T:\idx\plain.txt:`$I30:`$INDEX_ALLOCATION`" 2>&1" }

# --- names Win32 cannot handle ----------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\names" | Out-Null
foreach ($n in @("trailingdot.", "trailingspace ", "CON", "NUL.txt", "aux", "COM1.log", "LPT9", " leadingspace", "con.d")) {
    Attempt "name:$n" { $fs = [IO.File]::Create("\\?\T:\names\$n"); $w = [Text.Encoding]::UTF8.GetBytes("name [$n]"); $fs.Write($w, 0, $w.Length); $fs.Close() }
}
Attempt "name:255chars" { [IO.File]::WriteAllText("\\?\T:\names\" + ("n" * 251) + ".txt", "255") }
$deep = "\\?\T:\deep"
for ($i = 1; $i -le 40; $i++) { $deep += "\" + ("d{0:00}" -f $i) + ("_" * 25) }
Attempt "deep_path" { [IO.Directory]::CreateDirectory($deep) | Out-Null; [IO.File]::WriteAllText("$deep\bottom.txt", "deep"); $deep.Length }
Attempt "bidi_name" { [IO.File]::WriteAllText("\\?\T:\names\invoice" + [char]0x202E + "fdp.exe", "rtlo") }

# --- case sensitivity -----------------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\case" | Out-Null
Attempt "case_sensitive_dir" { cmd /c "fsutil.exe file setCaseSensitiveInfo T:\case enable 2>&1" }
Attempt "case_twins" { [IO.File]::WriteAllText("T:\case\a.txt", "lower"); [IO.File]::WriteAllText("T:\case\A.TXT", "UPPER"); (Get-ChildItem T:\case).Count }

# --- special file types ------------------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\special" | Out-Null
Attempt "sparse" {
    $f = "T:\special\sparse.bin"; [IO.File]::WriteAllBytes($f, [byte[]]@()); cmd /c "fsutil sparse setflag $f" | Out-Null
    $s = [IO.File]::Open($f, "Open"); $s.SetLength(1GB); $s.Seek(1GB - 4096, "Begin") | Out-Null
    $tail = [Text.Encoding]::ASCII.GetBytes("end of sparse file"); $s.Write($tail, 0, $tail.Length); $s.Close()
    cmd /c "fsutil sparse setrange $f 0 1069547520" | Out-Null; "sparse"
}
Attempt "lznt1_compressed" { 1..2000 | ForEach-Object { "compressible line $_" } | Set-Content "T:\special\compressed.txt"; cmd /c "compact /c T:\special\compressed.txt" }
Attempt "wof_xpress4k" { 1..2000 | ForEach-Object { "wof line $_" } | Set-Content "T:\special\wof-xpress.txt"; cmd /c "compact /c /exe:xpress4k T:\special\wof-xpress.txt" }
Attempt "wof_lzx" { 1..2000 | ForEach-Object { "lzx line $_" } | Set-Content "T:\special\wof-lzx.txt"; cmd /c "compact /c /exe:lzx T:\special\wof-lzx.txt" }
Attempt "efs" { Set-Content -NoNewline "T:\special\efs.txt" "secret via EFS"; cmd /c "cipher /e T:\special\efs.txt" }
Attempt "fragmented" {
    $a = [IO.File]::Open("T:\special\frag-a.bin", "Create"); $b = [IO.File]::Open("T:\special\frag-b.bin", "Create")
    $chunk = New-Object byte[] 65536; $rng = New-Object Random 3
    for ($i = 0; $i -lt 400; $i++) { $rng.NextBytes($chunk); $a.Write($chunk, 0, 65536); $a.Flush($true); $rng.NextBytes($chunk); $b.Write($chunk, 0, 65536); $b.Flush($true) }
    $a.Close(); $b.Close(); (cmd /c "fsutil file queryextents T:\special\frag-a.bin" | Measure-Object).Count
}
Attempt "timestamps_extreme" {
    [IO.File]::WriteAllText("T:\special\old.txt", "old"); [IO.File]::SetCreationTimeUtc("T:\special\old.txt", [datetime]"1601-01-02")
    [IO.File]::WriteAllText("T:\special\future.txt", "future"); [IO.File]::SetLastWriteTimeUtc("T:\special\future.txt", [datetime]"9999-12-31")
}
Attempt "deleted_name_reused" { [IO.File]::WriteAllText("T:\special\reused.txt", "first version"); Remove-Item "T:\special\reused.txt"; [IO.File]::WriteAllText("T:\special\reused.txt", "second version") }

# --- big directory (B+tree index) -----------------------------------------------------------------
New-Item -ItemType Directory -Force "$T\bigdir" | Out-Null
for ($i = 0; $i -lt 100000; $i++) { [IO.File]::Create("T:\bigdir\f{0:000000}.txt" -f $i).Close() }
Note "bigdir_count" (Get-ChildItem T:\bigdir | Measure-Object).Count

# --- Storage Spaces content ------------------------------------------------------------------------
if (Test-Path "S:\") {
    New-Item -ItemType Directory -Force "S:\spaces-test" | Out-Null
    [IO.File]::WriteAllText("S:\spaces-test\known.txt", "azvhd storage spaces content")
    $data = New-Object byte[] (30MB); (New-Object Random 11).NextBytes($data); [IO.File]::WriteAllBytes("S:\spaces-test\random-30M.bin", $data)
    foreach ($f in Get-ChildItem S:\spaces-test -File) { $manifest.hashes["S:" + $f.FullName.Substring(2)] = (Get-FileHash $f.FullName).Hash.ToLower() }
}

# --- hashes of regular files on T: (not through links) ----------------------------------------------
foreach ($f in @("links\target.txt", "links\dirtarget\inside.txt", "hardlinks\base.txt", "ads\many.txt", "ads\big.txt",
                 "special\compressed.txt", "special\wof-xpress.txt", "special\wof-lzx.txt", "special\frag-a.bin",
                 "special\frag-b.bin", "special\reused.txt")) {
    $p = "T:\$f"; if (Test-Path -LiteralPath $p) { $manifest.hashes["T:\$f"] = (Get-FileHash -LiteralPath $p).Hash.ToLower() }
}
$s = [IO.File]::Open("\\?\T:\ads\big.txt:bigstream", "Open"); $sha = [Security.Cryptography.SHA256]::Create()
$manifest.hashes["T:\ads\big.txt:bigstream"] = ([BitConverter]::ToString($sha.ComputeHash($s))).Replace("-", "").ToLower(); $s.Close()

$manifest | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 "T:\_manifest.json"
"done: hardlinks=$made; results=$($manifest.results.Count)"
