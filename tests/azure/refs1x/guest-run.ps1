# Runs inside the Windows Server 2012 R2 guest as SYSTEM, from C:\Windows\Setup\Scripts\SetupComplete.cmd, once
# setup finishes. Starts seed-refs.ps1 (ReFS 1.2, 64 KiB clusters: the only size ReFS 1.x formats), copies each
# progress line into Hyper-V key-value exchange (guest-to-host item "cdexp-progress") so the host can follow,
# and shuts the guest down when the seed ends. PowerShell 4: no PowerShell 5 syntax.
$ErrorActionPreference = "Continue"
$kvp = "HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest"
function Publish([string]$text) {
    if (-not (Test-Path $kvp)) { New-Item -Path $kvp -Force | Out-Null }
    Set-ItemProperty -Path $kvp -Name "cdexp-progress" -Value ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $text)
}
Publish "guest started"
New-Item -ItemType Directory -Force C:\fixtures | Out-Null
$seedArgs = "-NoProfile -ExecutionPolicy Bypass -File C:\payload\seed-refs.ps1 -Dir C:\fixtures -Tag 2012r2 -ClusterKB 64"
$p = Start-Process -FilePath powershell.exe -ArgumentList $seedArgs -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput C:\fixtures\seed.out -RedirectStandardError C:\fixtures\seed.err
$last = ""
while (-not $p.HasExited) {
    Start-Sleep 5
    $line = Get-Content C:\fixtures\refs-2012r2.progress -ErrorAction SilentlyContinue | Select-Object -Last 1
    if ($line -and $line -ne $last) { Publish $line; $last = $line }
}
$err = Get-Content C:\fixtures\refs-2012r2.error -ErrorAction SilentlyContinue
if ($err) { Publish "SEEDERROR $err" } else { Publish "SEEDDONE exit $($p.ExitCode)" }
Start-Sleep 20
Stop-Computer -Force
