"""Wrap a PowerShell script so that `az vm run-command invoke` starts it as a SYSTEM scheduled task and returns.

run-command ends long scripts early without an error (seed-refs.ps1 stopped part-way on Server 2019), so long
seeds run as a task that writes DIR\\NAME.log and DIR\\NAME.done; poll with a second run-command.

    python3 tests/azure/launch-task.py tests/azure/seed-refs.ps1 C:\\fixtures seed-refs-2019 \\
        "-Dir C:\\fixtures -Tag 2019 -ClusterKB 4" > launch.ps1
    az vm run-command invoke ... --scripts @launch.ps1

More SCRIPT ARGS pairs after the first run in order in the same task, each logging to DIR\\NAME-N.log (N from 2),
each in its own PowerShell process, and the task stops at the first that exits non-zero (a script that throws exits
1). NAME.done is written at the end with that exit code, or 0, and NAME.error names the step that failed. Chaining
keeps a VM working while nobody is watching it, instead of waiting idle for the next launch:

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


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


writes, runner = [], []
for n, (path, step_args) in enumerate(steps, 1):
    base = name if n == 1 else f"{name}-{n}"
    payload = b64(open(path, "rb").read())
    writes.append(f"[IO.File]::WriteAllBytes('{folder}\\{base}.ps1', [Convert]::FromBase64String('{payload}'))")
    # Each step is its own process: scripts can't collide (two that Add-Type the same name did, in one session), and
    # a script that throws exits 1. Its output and errors go to its log.
    runner.append(f"""& powershell.exe -NoProfile -ExecutionPolicy Bypass -File '{folder}\\{base}.ps1' {step_args} `
    *> '{folder}\\{base}.log'
if ($LASTEXITCODE -ne 0) {{
    "step {n} ({base}.ps1) exited $LASTEXITCODE; see {base}.log" | Set-Content '{folder}\\{name}.error'
    Set-Content '{folder}\\{name}.done' $LASTEXITCODE
    exit
}}""")
runner.append(f"Set-Content '{folder}\\{name}.done' 0")
run = b64("\n".join(runner).encode())
logs = ", ".join(f"'{folder}\\{name if n == 1 else f'{name}-{n}'}.log'" for n in range(1, len(steps) + 1))
newline = "\n"
print(f"""$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force '{folder}' | Out-Null
Remove-Item -ErrorAction SilentlyContinue '{folder}\\{name}.done', '{folder}\\{name}.error', {logs}
{newline.join(writes)}
[IO.File]::WriteAllBytes('{folder}\\{name}-run.ps1', [Convert]::FromBase64String('{run}'))
$action = New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"{folder}\\{name}-run.ps1`""
Register-ScheduledTask -TaskName '{name}' -Action $action -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName '{name}'
"started task {name}"
""")
