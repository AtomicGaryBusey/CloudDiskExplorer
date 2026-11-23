# Makes tests/fixtures/evtx-windows.evtx: Windows writes 20 known events (two sources, every entry type, a message
# with non-ASCII text and an escape character, one with raw data) to a new log of its own, CdexpTest, exports only
# that log with wevtutil, and removes the log again, so the VM is left as it was. No other log is read or exported:
# Application, System and Security hold the VM owner's own data. Run as SYSTEM (prlctl exec ... powershell -NoProfile
# -File \\Mac\Home\AzureVhdExplorer\tests\fixtures\make-evtx-windows.ps1), in Windows PowerShell 5.1 (Write-EventLog).
# Prints each event's ID and the UTC time just before it was written, for the test to check against.
$ErrorActionPreference = 'Stop'
# Each event names the computer that wrote it, and the log is committed: run it only on a computer renamed to a
# neutral CDEXP-... name (the owner renames the VM; an agent may not), never under the owner's own machine name.
if ($env:COMPUTERNAME -notmatch '^CDEXP-') { throw "the computer is named $($env:COMPUTERNAME), not CDEXP-...: rename it first" }
$out = '\\Mac\Home\AzureVhdExplorer\.cache\vm'
$log = 'CdexpTest'
New-Item -ItemType Directory -Force C:\cdexp-scratch | Out-Null
New-Item -ItemType Directory -Force $out | Out-Null
if ([System.Diagnostics.EventLog]::Exists($log)) { Remove-EventLog -LogName $log }
New-EventLog -LogName $log -Source 'cdexp-test', 'cdexp-other'
$raw = [System.Text.Encoding]::Unicode.GetBytes('cdexp raw data')
$types = 'Information', 'Warning', 'Error', 'SuccessAudit', 'FailureAudit'
for ($n = 1; $n -le 20; $n++) {
    $source = if ($n % 4 -eq 0) { 'cdexp-other' } else { 'cdexp-test' }
    $type = $types[($n - 1) % 5]
    $message = "cdexp test event $n"
    if ($n -eq 7) { $message = "cdexp test event 7: Données privées, esc " + [char]27 + "[31m red" }
    "$(1000 + $n) $source $type " + (Get-Date).ToUniversalTime().ToString('o')
    if ($n -eq 11) {
        Write-EventLog -LogName $log -Source $source -EventId (1000 + $n) -EntryType $type -Category 3 -Message $message -RawData $raw
    } else {
        Write-EventLog -LogName $log -Source $source -EventId (1000 + $n) -EntryType $type -Message $message
    }
    Start-Sleep -Milliseconds 100
}
$file = 'C:\cdexp-scratch\evtx-windows.evtx'
if (Test-Path $file) { Remove-Item $file }
wevtutil epl $log $file
if ($LASTEXITCODE -ne 0) { throw "wevtutil epl failed: $LASTEXITCODE" }
Remove-EventLog -LogName $log
Copy-Item $file "$out\evtx-windows.evtx" -Force
Remove-Item $file
"exported $((Get-Item "$out\evtx-windows.evtx").Length) bytes; log $log removed: $(-not [System.Diagnostics.EventLog]::Exists($log))"
