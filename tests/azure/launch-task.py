"""Wrap a PowerShell script so that `az vm run-command invoke` starts it as a SYSTEM scheduled task and returns.

run-command ends long scripts early without an error (seed-refs.ps1 stopped part-way on Server 2019), so long
seeds run as a task that writes DIR\\NAME.log and DIR\\NAME.done; poll with a second run-command.

    python3 tests/azure/launch-task.py tests/azure/seed-refs.ps1 C:\\fixtures seed-refs-2019 \\
        "-Dir C:\\fixtures -Tag 2019 -ClusterKB 4" > launch.ps1
    az vm run-command invoke ... --scripts @launch.ps1
"""
import base64
import sys

script, folder, name, args = sys.argv[1:5]
payload = base64.b64encode(open(script, "rb").read()).decode()
print(f"""$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force '{folder}' | Out-Null
Remove-Item -ErrorAction SilentlyContinue '{folder}\\{name}.done', '{folder}\\{name}.log'
[IO.File]::WriteAllBytes('{folder}\\{name}.ps1', [Convert]::FromBase64String('{payload}'))
$cmd = "& '{folder}\\{name}.ps1' {args} *> '{folder}\\{name}.log'; Set-Content '{folder}\\{name}.done' `$LASTEXITCODE"
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument ("-NoProfile -ExecutionPolicy Bypass -Command " + '"' + $cmd + '"')
Register-ScheduledTask -TaskName '{name}' -Action $action -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName '{name}'
"started task {name}"
""")
