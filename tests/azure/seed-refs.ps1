# Build DIR\refs-TAG.vhd: a ReFS volume made by this Windows version, filled with the features the reader must
# handle (docs/design/refs-plan.md, phase 1), and DIR\refs-TAG.json: a manifest of what is on it and of what was
# deleted, renamed, moved and overwritten. Runs as SYSTEM via `az vm run-command invoke` on Windows Server
# 2019 (ReFS 3.4), 2022 (3.7) or 2025 (3.14), and 2012 R2 (ReFS 1.2; 64 KiB clusters only, PowerShell 4: no
# PowerShell 5 syntax here). ASCII only: Windows PowerShell reads scripts as ANSI.
#
#   az vm run-command invoke -g RG -n VM --command-id RunPowerShellScript --scripts @tests/azure/seed-refs.ps1 \
#     --parameters "Dir=C:\fixtures" "Tag=2019" "ClusterKB=4"
#
# Windows upgrades a ReFS volume's version whenever it mounts it: the VHD is detached at the end and must never
# be attached on another Windows version. It is copied out of a snapshot of the VM's disk with cdexp.
param(
    [string]$Dir = "C:\fixtures",
    [string]$Tag = "test",
    [int]$ClusterKB = 4,
    [int]$SizeMB = 2048  # 1 GiB is too small: format fails with status 112 (disk full) on Server 2019
)
$ErrorActionPreference = "Stop"
$vhd = "$Dir\refs-$Tag.vhd"
$manifestPath = "$Dir\refs-$Tag.json"
$L = "R"
$root = "${L}:\"
# Evidence if the script stops: a transcript, the error and its line, and timestamped progress.
New-Item -ItemType Directory -Force $Dir | Out-Null
Remove-Item -ErrorAction SilentlyContinue "$Dir\refs-$Tag.error", "$Dir\refs-$Tag.progress"
Start-Transcript -Path "$Dir\refs-$Tag.transcript" -Force | Out-Null
trap {
    "FAILED at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" | Set-Content "$Dir\refs-$Tag.error"
    Stop-Transcript | Out-Null
    break
}
function Step([string]$what) { "$((Get-Date).ToUniversalTime().ToString('o')) $what" | Add-Content "$Dir\refs-$Tag.progress" }
Step "start"

Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RefsSeed {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [StructLayout(LayoutKind.Sequential)] struct FILE_ID_INFO { public ulong Vsn; public ulong Lo; public ulong Hi; }
    [StructLayout(LayoutKind.Sequential)] struct FILE_BASIC_INFO { public long C; public long A; public long W; public long Ch; public uint Attr; }
    [StructLayout(LayoutKind.Sequential)] struct DUP { public IntPtr Src; public long SrcOff; public long DstOff; public long Count; }
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "GetFileInformationByHandleEx")]
    static extern bool GetId(SafeFileHandle h, int cls, out FILE_ID_INFO info, int size);
    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "GetFileInformationByHandleEx")]
    static extern bool GetBasic(SafeFileHandle h, int cls, out FILE_BASIC_INFO info, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, ref DUP inb, int insize, IntPtr outb, int outsize, out int ret, IntPtr ov);

    // id (128-bit, as a little-endian integer in hex), created, modified, changed, accessed (FILETIME), attributes
    public static string[] Facts(string path) {
        // FILE_READ_ATTRIBUTES, share all, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        using (SafeFileHandle h = CreateFileW(path, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) throw new System.ComponentModel.Win32Exception();
            FILE_ID_INFO id; FILE_BASIC_INFO b;
            if (!GetId(h, 18, out id, Marshal.SizeOf(typeof(FILE_ID_INFO)))) throw new System.ComponentModel.Win32Exception();
            if (!GetBasic(h, 0, out b, Marshal.SizeOf(typeof(FILE_BASIC_INFO)))) throw new System.ComponentModel.Win32Exception();
            return new string[] { id.Hi.ToString("x16") + id.Lo.ToString("x16"), b.C.ToString(), b.W.ToString(),
                                  b.Ch.ToString(), b.A.ToString(), b.Attr.ToString() };
        }
    }

    // Deterministic, compressible content: each 4 KiB block starts with "TAG block N\n", the rest is N % 251.
    static byte[] Block(string tag, long n) {
        byte[] block = new byte[4096];
        byte fill = (byte)(n % 251);
        for (int k = 0; k < block.Length; k++) block[k] = fill;
        byte[] head = System.Text.Encoding.ASCII.GetBytes(tag + " block " + n + "\n");
        Array.Copy(head, block, head.Length);
        return block;
    }
    public static void Pattern(string path, string tag, long offset, long size, bool create) {
        using (FileStream fs = new FileStream(path, create ? FileMode.Create : FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite)) {
            fs.Seek(offset, SeekOrigin.Begin);
            for (long i = 0; i < size; i += 4096) {
                int len = (int)Math.Min(4096, size - i);
                fs.Write(Block(tag, (offset + i) / 4096), 0, len);
            }
        }
    }
    // Two files grown in alternating chunks, flushed each time, so that their extents interleave.
    public static void Interleave(string a, string b, long total, int chunk) {
        using (FileStream fa = new FileStream(a, FileMode.Create, FileAccess.Write, FileShare.Read))
        using (FileStream fb = new FileStream(b, FileMode.Create, FileAccess.Write, FileShare.Read)) {
            for (long off = 0; off < total; off += chunk) {
                for (long i = 0; i < chunk; i += 4096) {
                    fa.Write(Block("frag-a", (off + i) / 4096), 0, 4096);
                    fb.Write(Block("frag-b", (off + i) / 4096), 0, 4096);
                }
                fa.Flush(true); fb.Flush(true);
            }
        }
    }
    // Write a named stream ("file:name") unbuffered and always close it. Set-Content -Stream leaves a buffered
    // stream open when the write fails (ReFS 3.4 refuses streams of 128 KiB or more); the garbage collector
    // later flushes it, fails again, and the unhandled IOException kills PowerShell.
    public static void WriteStream(string path, byte[] data) {
        using (SafeFileHandle h = CreateFileW(path, 0x40000000, 0, IntPtr.Zero, 2, 0, IntPtr.Zero)) {
            if (h.IsInvalid) throw new System.ComponentModel.Win32Exception();
            using (FileStream fs = new FileStream(h, FileAccess.Write, 1)) { fs.Write(data, 0, data.Length); fs.Flush(true); }
        }
    }
    public static void SetLength(string path, long size) {
        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite)) fs.SetLength(size);
    }
    // FSCTL_DUPLICATE_EXTENTS_TO_FILE: block clone. dst must already be at least dstOff + count long.
    public static void Clone(string src, string dst, long srcOff, long dstOff, long count) {
        using (FileStream s = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        using (FileStream d = new FileStream(dst, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite)) {
            DUP dup = new DUP();
            dup.Src = s.SafeFileHandle.DangerousGetHandle(); dup.SrcOff = srcOff; dup.DstOff = dstOff; dup.Count = count;
            int ret;
            if (!DeviceIoControl(d.SafeFileHandle, 0x00098344, ref dup, Marshal.SizeOf(typeof(DUP)), IntPtr.Zero, 0, out ret, IntPtr.Zero))
                throw new System.ComponentModel.Win32Exception();
        }
    }
}
"@

function Sha($bytes) {
    # An empty stream reads back as $null (a 200 KiB stream that ReFS 3.4 refused exists, empty).
    if ($null -eq $bytes) { $bytes = New-Object byte[] 0 }
    $sha = [Security.Cryptography.SHA256]::Create()
    ([BitConverter]::ToString($sha.ComputeHash([byte[]]$bytes)) -replace "-", "").ToLower()
}
function FileSha([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower() }
function Now { [DateTime]::UtcNow.ToFileTimeUtc() }
function Flush { Write-VolumeCache -DriveLetter $L }
function Rel([string]$path) { "/" + $path.Substring($root.Length).Replace("\", "/") }
$actions = New-Object System.Collections.ArrayList
$notes = New-Object System.Collections.ArrayList
function Log($op, $path, $extra) {
    $entry = [ordered]@{ op = $op; path = $path; time = (Now) }
    if ($extra) { foreach ($k in $extra.Keys) { $entry[$k] = $extra[$k] } }
    [void]$actions.Add($entry)
}
function Try-Feature([string]$name, [scriptblock]$body) {
    try { & $body; [void]$notes.Add("$name`: ok") }
    catch { [void]$notes.Add("$name`: FAILED: $($_.Exception.Message)") }
}

Step "vhd"
# -- the VHD -----------------------------------------------------------------------------------------------
New-Item -ItemType Directory -Force $Dir | Out-Null
if (Test-Path $vhd) {
    "select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\r0.txt"
    diskpart /s "$env:TEMP\r0.txt" | Out-Null
    Remove-Item $vhd
}
"create vdisk file=$vhd maximum=$SizeMB type=fixed" | Set-Content "$env:TEMP\r1.txt"
diskpart /s "$env:TEMP\r1.txt" | Out-Null
# A new fixed VHD isn't zeroed: write zeros so that unused space compresses to nothing (footer left alone).
$stream = [IO.File]::Open($vhd, "Open", "ReadWrite")
$zeros = New-Object byte[] (1MB)
for ($i = 0; $i -lt $SizeMB; $i++) { $stream.Write($zeros, 0, $zeros.Length) }
$stream.Close()
@"
select vdisk file=$vhd
attach vdisk
convert gpt
create partition primary
assign letter=$L
"@ | Set-Content "$env:TEMP\r2.txt"
diskpart /s "$env:TEMP\r2.txt" | Out-Null
Start-Sleep -Seconds 3
Format-Volume -DriveLetter $L -FileSystem ReFS -AllocationUnitSize ($ClusterKB * 1024) -NewFileSystemLabel "REFS$Tag" -Confirm:$false | Out-Null
$formatted = Now
Step "formatted"
fsutil usn createjournal m=4194304 a=1048576 "${L}:" | Out-Null

# -- content -----------------------------------------------------------------------------------------------
foreach ($d in "docs", "data", "links", "many", "gone", "deep") { New-Item -ItemType Directory "$root$d" | Out-Null }
[IO.File]::WriteAllText("${root}docs\readme.txt", "Cloud Disk Explorer ReFS fixture, Windows $Tag.`r`n")
[IO.File]::WriteAllBytes("${root}docs\empty.txt", [byte[]]@())
[IO.File]::WriteAllBytes("${root}docs\one.bin", [byte[]]@(0x41))
$uni = "caf" + [char]0xE9 + " " + [char]::ConvertFromUtf32(0x1F600) + " " + [char]0x4E2D + [char]0x6587 + ".txt"
[IO.File]::WriteAllText("${root}docs\$uni", "unicode name`r`n")
[RefsSeed]::Pattern("${root}data\pattern-1m.bin", "pattern-1m", 0, 1MB, $true)
[RefsSeed]::Pattern("${root}data\pattern-17m.bin", "pattern-17m", 0, 17MB + 1234, $true)
[RefsSeed]::Interleave("${root}data\frag-a.bin", "${root}data\frag-b.bin", 8MB, 64KB)

Try-Feature "extended (written 10 bytes, length 4 MiB)" {
    [IO.File]::WriteAllBytes("${root}data\extended.bin", [Text.Encoding]::ASCII.GetBytes("0123456789"))
    [RefsSeed]::SetLength("${root}data\extended.bin", 4MB)
}
Try-Feature "sparse (256 MiB, data at 0 and 128 MiB)" {
    [IO.File]::WriteAllBytes("${root}data\sparse.bin", [byte[]]@())
    fsutil sparse setflag "${root}data\sparse.bin" | Out-Null
    [RefsSeed]::Pattern("${root}data\sparse.bin", "sparse", 0, 64KB, $false)
    [RefsSeed]::Pattern("${root}data\sparse.bin", "sparse", 128MB, 64KB, $false)
    [RefsSeed]::SetLength("${root}data\sparse.bin", 256MB)
}
Try-Feature "integrity stream" {
    [IO.File]::WriteAllBytes("${root}data\integrity.bin", [byte[]]@())
    Set-FileIntegrity -FileName "${root}data\integrity.bin" -Enable $true
    [RefsSeed]::Pattern("${root}data\integrity.bin", "integrity", 0, 256KB, $false)
}
Try-Feature "block clone (1 MiB of clone-src at 1 MiB in clone.bin)" {
    [RefsSeed]::Pattern("${root}data\clone-src.bin", "clone-src", 0, 2MB, $true)
    [RefsSeed]::Pattern("${root}data\clone.bin", "clone-own", 0, 1MB, $true)
    [RefsSeed]::SetLength("${root}data\clone.bin", 2MB)
    Flush
    [RefsSeed]::Clone("${root}data\clone-src.bin", "${root}data\clone.bin", 0, 1MB, 1MB)
}
function StreamBytes([int]$size) {
    $bytes = New-Object byte[] $size
    for ($i = 0; $i -lt $size; $i++) { $bytes[$i] = [byte]($i % 253) }
    , $bytes
}
Try-Feature "alternate data stream (100 B)" {
    [RefsSeed]::WriteStream("${root}docs\readme.txt:small", [Text.Encoding]::ASCII.GetBytes("s" * 98 + "`r`n"))
}
Try-Feature "alternate data stream (64 KiB)" { [RefsSeed]::WriteStream("${root}docs\readme.txt:mid", (StreamBytes 64KB)) }
Try-Feature "alternate data stream (200 KiB)" { [RefsSeed]::WriteStream("${root}docs\readme.txt:big", (StreamBytes 200KB)) }
# Links through mklink: New-Item -ItemType HardLink/SymbolicLink/Junction needs PowerShell 5 (not on Server 2012 R2).
Try-Feature "hard link" {
    cmd /c mklink /H "${root}docs\hardlink.txt" "${root}docs\readme.txt" | Out-Null
    if (-not (Test-Path -LiteralPath "${root}docs\hardlink.txt")) { throw "mklink /H failed" }
}
Try-Feature "symbolic links" {
    cmd /c mklink "${root}links\to-readme.txt" "${root}docs\readme.txt" | Out-Null
    if (-not (Test-Path -LiteralPath "${root}links\to-readme.txt")) { throw "mklink failed" }
    # mklink stores a relative target as written.
    cmd /c mklink "${root}links\relative.txt" "..\docs\one.bin" | Out-Null
    if (-not (Test-Path -LiteralPath "${root}links\relative.txt")) { throw "mklink failed" }
}
Try-Feature "junction" {
    cmd /c mklink /J "${root}links\junction" "${root}docs" | Out-Null
    if (-not (Test-Path -LiteralPath "${root}links\junction")) { throw "mklink /J failed" }
}
Step "features done"
for ($i = 0; $i -lt 2000; $i++) {
    [IO.File]::WriteAllText(("${root}many\file-{0:d4}.txt" -f $i), "file $i`r`n")
    if ($i % 250 -eq 249) { Step "many $($i + 1)" }
}
$deep = $root + "deep"
for ($i = 1; $i -le 12; $i++) { $deep = "$deep\level$i"; New-Item -ItemType Directory $deep | Out-Null }
[IO.File]::WriteAllText("$deep\bottom.txt", "twelve levels down`r`n")

Try-Feature "API-set times" {
    $p = "${root}docs\backdated.txt"
    [IO.File]::WriteAllText($p, "times set through the API`r`n")
    [IO.File]::SetCreationTimeUtc($p, (New-Object DateTime 2001, 2, 3, 4, 5, 6, ([DateTimeKind]::Utc)))
    [IO.File]::SetLastWriteTimeUtc($p, (New-Object DateTime 2002, 3, 4, 5, 6, 7, ([DateTimeKind]::Utc)))
    [IO.File]::SetLastAccessTimeUtc($p, (New-Object DateTime 2003, 4, 5, 6, 7, 8, ([DateTimeKind]::Utc)))
}
[IO.File]::WriteAllText("${root}docs\hidden-readonly.txt", "hidden and read-only`r`n")
(Get-Item -LiteralPath "${root}docs\hidden-readonly.txt").Attributes = "Hidden, ReadOnly"

# Overwritten in place three times (copy-on-write may keep older versions in free space).
$versions = @()
foreach ($v in 1..3) {
    $text = "edited.txt version $v " + ("v$v" * 2000)
    [IO.File]::WriteAllText("${root}docs\edited.txt", $text)
    Flush
    $versions += Sha ([Text.Encoding]::UTF8.GetBytes($text))
    Start-Sleep -Milliseconds 500
}
Log "overwrite" "/docs/edited.txt" @{ versions_sha256 = $versions }

# Deleted, renamed and moved; each written and flushed first so it reached the disk.
[RefsSeed]::Pattern("${root}gone\deleted-100k.bin", "deleted-100k", 0, 100KB, $true)
[IO.File]::WriteAllText("${root}gone\deleted-small.txt", "this file was deleted`r`n")
New-Item -ItemType Directory "${root}gone\deleted-dir" | Out-Null
foreach ($n in 1..3) { [IO.File]::WriteAllText("${root}gone\deleted-dir\inner-$n.txt", "inner $n`r`n") }
[IO.File]::WriteAllText("${root}docs\before-rename.txt", "renamed`r`n")
[IO.File]::WriteAllText("${root}docs\moving.txt", "moved to another directory`r`n")
Flush
Start-Sleep -Seconds 2
$gone = @{}
foreach ($f in Get-ChildItem -LiteralPath "${root}gone" -Recurse -File) {
    $gone[(Rel $f.FullName)] = @{ id = ([RefsSeed]::Facts($f.FullName))[0]; size = $f.Length; sha256 = FileSha $f.FullName }
}
foreach ($k in $gone.Keys) { Log "delete" $k $gone[$k] }
Remove-Item -LiteralPath "${root}gone\deleted-100k.bin", "${root}gone\deleted-small.txt"
Remove-Item -LiteralPath "${root}gone\deleted-dir" -Recurse
$id = ([RefsSeed]::Facts("${root}docs\before-rename.txt"))[0]
Rename-Item -LiteralPath "${root}docs\before-rename.txt" "after-rename.txt"
Log "rename" "/docs/before-rename.txt" @{ to = "/docs/after-rename.txt"; id = $id }
$id = ([RefsSeed]::Facts("${root}docs\moving.txt"))[0]
Move-Item -LiteralPath "${root}docs\moving.txt" "${root}data\moved.txt"
Log "move" "/docs/moving.txt" @{ to = "/data/moved.txt"; id = $id }
Flush

Step "deletes, renames and moves done"
# -- manifest ----------------------------------------------------------------------------------------------
function Entry([string]$path, [string]$kind) {
    $f = [RefsSeed]::Facts($path)
    $e = [ordered]@{ path = (Rel $path); kind = $kind; id = $f[0]; created = [long]$f[1]; modified = [long]$f[2]
                     changed = [long]$f[3]; accessed = [long]$f[4]; attributes = [long]$f[5] }
    if ($kind -eq "file") {
        $item = Get-Item -LiteralPath $path -Force
        $e.size = $item.Length
        $e.sha256 = FileSha $path
        $streams = @(Get-Item -LiteralPath $path -Stream * -Force | Where-Object { $_.Stream -ne ':$DATA' })
        if ($streams.Count) {
            $e.streams = [ordered]@{}
            foreach ($s in $streams) {
                $bytes = [byte[]](Get-Content -LiteralPath $path -Stream $s.Stream -Encoding Byte -Raw)
                $e.streams[$s.Stream] = @{ size = $s.Length; sha256 = (Sha $bytes) }
            }
        }
        $links = @(fsutil hardlink list $path)
        if ($links.Count -gt 1) { $e.hardlinks = @($links | ForEach-Object { $_.Replace("\", "/") }) }
    } elseif ($kind -ne "dir") {
        $e.target = (LinkInfo $path).target
    }
    $e
}
# PowerShell 4 (Server 2012 R2) has no LinkType or Target on file-system items: read them from fsutil there.
function LinkInfo([string]$path) {
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSObject.Properties["LinkType"]) { return @{ type = [string]$item.LinkType; target = [string]$item.Target } }
    $q = fsutil reparsepoint query $path | Out-String
    $type = if ($q -match "Mount Point") { "Junction" } elseif ($q -match "Symbolic Link") { "SymbolicLink" } else { "" }
    $print = [regex]::Match($q, "Print Name:\s*(.*)").Groups[1].Value.Trim()
    @{ type = $type; target = $print }
}
$entries = New-Object System.Collections.ArrayList
function Walk([string]$dir) {
    foreach ($p in [IO.Directory]::GetFileSystemEntries($dir)) {
        $name = Split-Path $p -Leaf
        if ($dir -eq $root.TrimEnd("\") -or $dir -eq $root) { if ($name -eq "System Volume Information") { continue } }
        $attr = [IO.File]::GetAttributes($p)
        $isDir = ($attr -band [IO.FileAttributes]::Directory) -ne 0
        if ($attr -band [IO.FileAttributes]::ReparsePoint) {
            $kind = if ($isDir) { (LinkInfo $p).type.ToLower() } else { "symlink" }
            [void]$entries.Add((Entry $p $kind))
        } elseif ($isDir) {
            [void]$entries.Add((Entry $p "dir"))
            Walk $p
        } else {
            [void]$entries.Add((Entry $p "file"))
        }
    }
}
$rootFacts = [RefsSeed]::Facts($root)
Walk $root
$os = Get-CimInstance Win32_OperatingSystem
$manifest = [ordered]@{
    windows = "$($os.Caption) $($os.Version)"
    tag = $Tag
    cluster_kb = $ClusterKB
    size_mb = $SizeMB
    label = "REFS$Tag"
    formatted = $formatted
    root_id = $rootFacts[0]
    refsinfo = @(fsutil fsinfo refsinfo "${L}:" | Where-Object { $_.Trim() })
    usn_journal = @(fsutil usn queryjournal "${L}:" | Where-Object { $_.Trim() })
    last_access_updates = @(fsutil behavior query disablelastaccess | Where-Object { $_.Trim() })
    features = $notes
    actions = $actions
    entries = $entries
}
Flush
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content "$env:TEMP\r3.txt"
diskpart /s "$env:TEMP\r3.txt" | Out-Null
Step "detached"
$manifest.vhd_sha256 = FileSha $vhd
$json = $manifest | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($manifestPath, $json, (New-Object Text.UTF8Encoding $false))
Step "manifest written"
Stop-Transcript | Out-Null

"$vhd detached; manifest $manifestPath, $($entries.Count) entries, $($actions.Count) actions"
$manifest.refsinfo | Select-Object -First 3
$notes
