# Second pass for seed-ntfs-traps.ps1: hard links up to the 1,023 cap (PowerShell), WOF-compressed
# files on C: (WOF needs the system volume), EFS retry, and a Volume Shadow Copy of T: followed by
# changes so that the shadow holds previous versions. Appends results to T:\_manifest.json.
$ErrorActionPreference = "Continue"
$m = Get-Content T:\_manifest.json -Raw | ConvertFrom-Json
function Note($k, $v) { $m.results | Add-Member -NotePropertyName $k -NotePropertyValue $v -Force }

# Hard links: base.txt plus up to 1,100 more names; NTFS allows 1,024 names per file.
$made = 0; $err = $null
for ($i = 1; $i -le 1100; $i++) {
    try { New-Item -ItemType HardLink -Path "T:\hardlinks\many\link$i.txt" -Target "T:\hardlinks\base.txt" -ErrorAction Stop | Out-Null; $made++ }
    catch { $err = "at $i : $($_.Exception.Message)"; break }
}
Note "hardlinks_created" $made
Note "hardlink_failure" $err
Note "hardlink_count_reported" ((cmd /c "fsutil hardlink list T:\hardlinks\base.txt" | Measure-Object).Count)

# WOF compression on the system volume.
New-Item -ItemType Directory -Force C:\EvidenceTest\wof | Out-Null
1..3000 | ForEach-Object { "wof xpress line $_" } | Set-Content C:\EvidenceTest\wof\wof-xpress.txt
1..3000 | ForEach-Object { "wof lzx line $_" } | Set-Content C:\EvidenceTest\wof\wof-lzx.txt
Note "wof_xpress4k" "$(cmd /c 'compact /c /exe:xpress4k C:\EvidenceTest\wof\wof-xpress.txt' 2>&1)"
Note "wof_lzx" "$(cmd /c 'compact /c /exe:lzx C:\EvidenceTest\wof\wof-lzx.txt' 2>&1)"
$h = [ordered]@{}
foreach ($f in Get-ChildItem C:\EvidenceTest\wof -File) { $h["C:\EvidenceTest\wof\" + $f.Name] = (Get-FileHash $f.FullName).Hash.ToLower() }
Note "wof_hashes" $h

# EFS: SYSTEM normally has no EFS certificate; try anyway and record the outcome.
Set-Content -NoNewline T:\special\efs.txt "secret via EFS"
Note "efs_retry" "$(cmd /c 'cipher /e /a T:\special\efs.txt' 2>&1)"
Note "efs_attributes" "$((Get-Item T:\special\efs.txt).Attributes)"

# Volume Shadow Copy, then change the volume so the shadow holds previous versions.
[IO.File]::WriteAllText("T:\vss-before.txt", "version 1 (in the shadow copy)")
[IO.File]::WriteAllText("T:\vss-deleted.txt", "deleted after the shadow copy")
Note "vss_create" "$(cmd /c 'vssadmin create shadow /for=T:' 2>&1)"
[IO.File]::WriteAllText("T:\vss-before.txt", "version 2 (live)")
Remove-Item T:\vss-deleted.txt
Note "vss_list" "$(cmd /c 'vssadmin list shadows /for=T:' 2>&1)"

$m | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 T:\_manifest.json
"pass 2 done: hardlinks=$made err=$err"
