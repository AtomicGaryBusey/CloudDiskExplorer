"""Wrap a PowerShell script so that `az vm run-command invoke` starts it as a SYSTEM scheduled task and returns.

run-command ends long scripts early without an error (seed-refs.ps1 stopped part-way on Server 2019), so long
seeds run as a task that writes DIR\\NAME.log and DIR\\NAME.done; poll with a second run-command.

    python3 tests/azure/launch-task.py tests/azure/seed-refs.ps1 C:\\fixtures seed-refs-2019 \\
        "-Dir C:\\fixtures -Tag 2019 -ClusterKB 4" > launch.ps1
    az vm run-command invoke ... --scripts @launch.ps1

More SCRIPT ARGS pairs after the first run in order in the same task, each logging to DIR\\NAME-N.log (N from 2),
and the task stops at the first that fails. NAME.done is written once, at the end, with the last exit code, or 1 with
the error in NAME.error if a script threw. Chaining keeps a VM working while nobody is watching it, instead of
waiting idle for the next launch:

    python3 tests/azure/launch-task.py tests/azure/seed-dedup.ps1 W:\\fixtures seed-dedup \\
        "-Dir W:\\fixtures -Tag 2025" tests/azure/seed-dedup-orphans.ps1 "-Dir W:\\fixtures -Tag 2025" > launch.ps1

The scripts are embedded in what this prints: run it again after editing one.
"""
import base64
import sys

script, folder, name, args, *more = sys.argv[1:]
if len(more) % 2:
    sys.exit("usage: launch-task.py SCRIPT FOLDER NAME ARGS [SCRIPT ARGS]...")
steps = [(script, args)] + list(zip(more[::2], more[1::2]))
writes, commands = [], []
for n, (path, step_args) in enumerate(steps, 1):
    base = name if n == 1 else f"{name}-{n}"
    payload = base64.b64encode(open(path, "rb").read()).decode()
    writes.append(f"[IO.File]::WriteAllBytes('{folder}\\{base}.ps1', [Convert]::FromBase64String('{payload}'))")
    commands.append(f"& '{folder}\\{base}.ps1' {step_args} *> '{folder}\\{base}.log'")
logs = ", ".join(f"'{folder}\\{name if n == 1 else f'{name}-{n}'}.log'" for n in range(1, len(steps) + 1))
# Each step runs only if the one before it succeeded. A script that throws ends the chain; the error goes to
# NAME.error and NAME.done still gets written (as 1), so whoever polls for it is not left waiting.
chain = "; ".join(commands[:1] + [f"if (`$?) {{ {c} }}" for c in commands[1:]])
newline = "\n"
command = (f"try {{ {chain}; `$code = [int]`$LASTEXITCODE }} "
           f"catch {{ `$_ | Out-String | Set-Content '{folder}\\{name}.error'; `$code = 1 }}; "
           f"Set-Content '{folder}\\{name}.done' `$code")
print(f"""$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force '{folder}' | Out-Null
Remove-Item -ErrorAction SilentlyContinue '{folder}\\{name}.done', '{folder}\\{name}.error', {logs}
{newline.join(writes)}
$cmd = "{command}"
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument ("-NoProfile -ExecutionPolicy Bypass -Command " + '"' + $cmd + '"')
Register-ScheduledTask -TaskName '{name}' -Action $action -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName '{name}'
"started task {name}"
""")
