# Plant a real EFS-encrypted file on the traps volume (T:). EFS needs a user with a password-based
# logon (SYSTEM can't encrypt), so this creates a local user with a random password that is never
# printed, and runs `cipher /e` as that user through a scheduled task. Ground truth goes to
# T:\efs-manifest.json: the plaintext's SHA-256 and the attributes Windows reports.
$ErrorActionPreference = "Stop"
$user = "azvhdefs"
$chars = [char[]]"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+"
$password = -join (1..24 | ForEach-Object { $chars | Get-Random })
if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $user -Password (ConvertTo-SecureString $password -AsPlainText -Force) -PasswordNeverExpires | Out-Null
} else {
    Set-LocalUser -Name $user -Password (ConvertTo-SecureString $password -AsPlainText -Force)
}
New-Item -ItemType Directory -Force T:\efs | Out-Null
$plain = "EFS test file for azvhd: this text is encrypted with the user's EFS key.`r`n" * 200
Set-Content -Path T:\efs\secret.txt -Value $plain -NoNewline -Encoding ascii
$sha = (Get-FileHash T:\efs\secret.txt -Algorithm SHA256).Hash.ToLower()
icacls T:\efs /grant "${user}:(OI)(CI)F" | Out-Null
# Scheduled tasks with a stored password need "Log on as a batch job", which Administrators have.
Add-LocalGroupMember -Group Administrators -Member $user -ErrorAction SilentlyContinue
$script = 'cipher /e /a T:\efs\secret.txt > T:\efs-cipher.log 2>&1'
$action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c $script"
Register-ScheduledTask -TaskName "azvhd-efs" -Action $action -User $user -Password $password -RunLevel Limited -Force | Out-Null
Start-ScheduledTask -TaskName "azvhd-efs"
$deadline = (Get-Date).AddSeconds(90)
do { Start-Sleep -Seconds 3; $task = Get-ScheduledTask -TaskName "azvhd-efs" } while ($task.State -eq "Running" -or ((Get-ScheduledTaskInfo -TaskName "azvhd-efs").LastTaskResult -eq 267011 -and (Get-Date) -lt $deadline))
$taskResult = (Get-ScheduledTaskInfo -TaskName "azvhd-efs").LastTaskResult
Unregister-ScheduledTask -TaskName "azvhd-efs" -Confirm:$false
# The user (and with it the only copy of the password) is removed: the file stays encrypted with a
# key nobody can unlock without the user's DPAPI secrets, as in a real case.
Remove-LocalUser -Name $user
$item = Get-Item T:\efs\secret.txt
$manifest = [ordered]@{
    path = "/efs/secret.txt"; plaintext_sha256 = $sha; size = $item.Length
    attributes = [int]$item.Attributes; attributes_text = "$($item.Attributes)"
    encrypted = [bool]($item.Attributes -band [IO.FileAttributes]::Encrypted)
    task_result = $taskResult
    cipher_log = [string](Get-Content T:\efs-cipher.log -Raw -ErrorAction SilentlyContinue)
}
$manifest | ConvertTo-Json | Set-Content T:\efs-manifest.json
$manifest | ConvertTo-Json
