# Makes tests/fixtures/ntfs-longnames.vhd (xz it on the Mac) and ntfs-longnames.json: an 8 MiB fixed VHD, MBR, one
# NTFS volume (label LONGNAMES) holding names Windows itself writes only through \\?\ paths, for cp's renaming and
# long-path handling: two 255-unit names (Cyrillic, 510 UTF-8 bytes; and ASCII), a name ending in a dot, one ending
# in a space, a leaf whose exported path passes 260 characters, and a file in a folder named CON. The JSON gives each
# file's size and SHA-256, computed here from the bytes written.
# Run as an administrator (diskpart), in Windows PowerShell 5.1 or PowerShell 7, on Windows 10 or 11:
#   powershell -ExecutionPolicy Bypass -File make-ntfs-longnames.ps1 -OutDir C:\cdexp-scratch
# OutDir must be an ASCII path (diskpart's script is written in ASCII). The VHD is left detached in OutDir; its bytes
# differ from run to run (the NTFS serial number and times), the file list and contents do not.
# Uses diskpart, not Hyper-V's New-VHD, so it runs where the Hyper-V module is missing (Home editions).
# Written by the Cloud Disk Explorer (RTX) session on Windows 11 ARM64, 2026-12-02; the committed image was made with
# it in the Windows 11 ARM64 Parallels VM.
param([Parameter(Mandatory = $true)][string]$OutDir)
$ErrorActionPreference = 'Stop'

$OutDir = [IO.Path]::GetFullPath($OutDir)
New-Item -ItemType Directory -Force $OutDir | Out-Null
$vhd = Join-Path $OutDir 'ntfs-longnames.vhd'
$json = Join-Path $OutDir 'ntfs-longnames.json'
if (Test-Path $vhd) { throw "$vhd exists: remove it (detach it first if it is attached)" }

function Invoke-DiskPart([string[]]$Lines) {
    $script = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllLines($script, $Lines, [Text.Encoding]::ASCII)
        $out = & diskpart.exe /s $script
        if ($LASTEXITCODE -ne 0) { throw "diskpart failed ($LASTEXITCODE):`n$($out -join "`n")" }
    } finally {
        Remove-Item $script -ErrorAction SilentlyContinue
    }
}

# a drive letter no volume, network drive or subst uses, from Z down
$used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
$letter = 90..68 | ForEach-Object { [string][char]$_ } | Where-Object { $used -notcontains $_ } | Select-Object -First 1
if (-not $letter) { throw 'no free drive letter' }

# path on the volume ('/'-separated, as cdexp names it) -> contents (UTF-8, no BOM)
$cyrillic = ([string][char]0x0416) * 251 + '.txt'        # U+0416 x 251 + .txt: 255 UTF-16 units, 510 UTF-8 bytes
$files = [ordered]@{
    ('/' + $cyrillic)                                = "cyrillic, 255 UTF-16 units (510 UTF-8 bytes)`n"
    ('/' + ('a' * 251) + '.txt')                     = "ascii, 255 units`n"
    '/dot.'                                          = "name ends in a dot`n"
    '/space '                                        = "name ends in a space`n"
    ('/deep/' + ((@('d' * 60) * 5) -join '/') + '/leaf.txt') = "a path over 260 characters once exported`n"
    '/CON/inside.txt'                                = "a folder named CON`n"
}

Invoke-DiskPart @(
    "create vdisk file=`"$vhd`" maximum=8 type=fixed",
    "select vdisk file=`"$vhd`"",
    'attach vdisk',
    'create partition primary',
    'format fs=ntfs quick label=LONGNAMES',
    "assign letter=$letter"
)
$utf8 = New-Object Text.UTF8Encoding $false
$sha = [Security.Cryptography.SHA256]::Create()
$record = [ordered]@{}
try {
    foreach ($path in $files.Keys) {
        $full = "\\?\${letter}:" + $path.Replace('/', '\')     # \\?\: no trimming of dots and spaces, no MAX_PATH
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($full)) | Out-Null
        $bytes = $utf8.GetBytes($files[$path])
        [IO.File]::WriteAllBytes($full, $bytes)
        $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
        $record[$path] = [ordered]@{ size = $bytes.Length; sha256 = $hash }
        Write-Host ('{0,3} units in the name: {1}' -f $path.Substring($path.LastIndexOf('/') + 1).Length, $path)
    }
} finally {
    Invoke-DiskPart @("select vdisk file=`"$vhd`"", 'detach vdisk')    # flushes the volume
}
[IO.File]::WriteAllText($json, (ConvertTo-Json -InputObject ([ordered]@{ files = $record }) -Depth 4), $utf8)
Write-Host "wrote $json"
Write-Host ('{0}  {1}' -f (Get-FileHash $vhd -Algorithm SHA256).Hash.ToLowerInvariant(), $vhd)
