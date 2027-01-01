"""PowerShell's command history (PSReadLine): Users\\NAME\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\
HOST_history.txt, one file per host program (ConsoleHost for powershell.exe and pwsh.exe, "Visual Studio Code Host").

PSReadLine appends each command a person enters, as typed. A command of several lines is written with a backtick at
the end of each line but its last. It records no times: the file's own modified time is when its last line was
written, and nothing else in the file says when. What can be set beside a line is when its PROGRAM ran, from other
evidence (Prefetch keeps a program's last eight run times): candidates, never the line's own time.
"""

from __future__ import annotations

import re

# in whatever profile: a user's, SYSTEM's (System32 and SysWOW64, config\\systemprofile), a service account's, an older installation's
_UNDER = r"/appdata/roaming/microsoft/windows/powershell/psreadline/[^/]+\Z"       # the profile folder, at once followed by this
HISTORY = re.compile(r"(?i)^/(?:.*/)?appdata/roaming/microsoft/windows/powershell/psreadline/[^/]+_history\.txt\Z")
ACCOUNTS = (
    (re.compile(r"(?i)^(?:/windows\.old)?/(?:users|documents and settings)/([^/]+)" + _UNDER), None),
    (re.compile(r"(?i)^(?:/windows\.old)?/(?:windows|winnt)/(?:system32|syswow64)/config/systemprofile" + _UNDER), "SYSTEM"),
    (re.compile(r"(?i)^(?:/windows\.old)?/(?:windows|winnt)/serviceprofiles/([^/]+)" + _UNDER), None))
MAX_HISTORY = 32 << 20          # PSReadLine keeps 4096 commands by default; a file past this is not read
MAX_COMMANDS = 200_000
MAX_COMMAND = 16_384            # characters of one command given (a pasted script can be long); the rest is counted

CMDLET = re.compile(r"^[A-Za-z]+-[A-Za-z][A-Za-z0-9]*\Z")
KEYWORDS = {"if", "foreach", "for", "while", "do", "switch", "function", "try", "return", "param", "filter", "class",
            "using", "throw", "exit", "break", "continue"}
# PowerShell's own aliases and commands of cmd.exe that start no program of their name
BUILT_IN = {"cd", "ls", "dir", "cat", "echo", "cls", "clear", "pwd", "rm", "del", "cp", "copy", "mv", "move", "type",
            "set", "sl", "gci", "gc", "ni", "md", "mkdir", "rd", "rmdir", "ren", "history", "h", "man", "help", "iex",
            "iwr", "irm", "curl", "wget", "ps", "kill", "sleep", "sort", "where", "select", "foreach", "ft", "fl",
            "gm", "measure", "tee", "diff", "compare", "start", "saps", "sajb", "ii", "popd", "pushd", "exit", "%", "?"}


def account(path: str) -> str | None:
    """Whose history a path is: the profile folder's name, or SYSTEM. None where the folder is not where Windows keeps a profile:
    a copy, in which any name can stand."""
    for pattern, name in ACCOUNTS:
        if found := pattern.match(path):
            return name or found[1]
    return None


def commands(text: str) -> tuple[list[tuple[int, str]], int]:
    """[(the line a command starts on, counted from 1; the command)], and how many more were not given (past
    MAX_COMMANDS). Lines ending in a backtick are joined with the next, as PSReadLine wrote one command."""
    out, pending, began, more = [], [], 0, 0
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            began = number
        if line.endswith("`"):
            pending.append(line[:-1])
            continue
        pending.append(line)
        command = "\n".join(pending)
        pending = []
        if not command.strip():
            continue
        if len(out) >= MAX_COMMANDS:
            more += 1
        else:
            out.append((began, command))
    if pending and "".join(pending).strip():        # a file that ends inside a continued command
        if len(out) >= MAX_COMMANDS:
            more += 1
        else:
            out.append((began, "\n".join(pending)))
    return out, more


def program(command: str) -> tuple[str | None, str]:
    """(the program a command would start, as a lower-case file name without its folder; what the first word is):
    "program" (an .exe, or a bare name that is no cmdlet, alias or keyword: PowerShell looks it up on the PATH),
    "script" (.ps1, .bat, .cmd, .vbs, .js, .py), "cmdlet" (Verb-Noun), "built-in" (an alias or keyword),
    "expression" (begins with a variable, a bracket, a quote that is no path, or a number) or "empty". Only the
    first command of a pipeline or a ;-separated line is looked at."""
    text = command.strip()
    if not text:
        return None, "empty"
    if text[0] in "&.":                               # the call operator, or dot-sourcing: what follows is run
        rest = text[1:].lstrip()
        if text[0] == "&" or (text.startswith(". ") or text.startswith(".\t")):
            text = rest
    if not text:
        return None, "empty"
    if text[0] in "\"'":
        end = text.find(text[0], 1)
        word = text[1:end] if end > 0 else text[1:]
        quoted = True
    else:
        word = re.split(r"[\s|;]", text, maxsplit=1)[0]
        quoted = False
    if not word or (not quoted and (word[0] in "$[({@#" or word[0].isdigit())):
        return None, "expression"
    name = re.split(r"[\\/]", word)[-1].lower()
    if not name:
        return None, "expression"
    stem, dot, ext = name.rpartition(".")
    if dot and ext in ("exe", "com"):
        return name, "program"
    if dot and ext in ("ps1", "bat", "cmd", "vbs", "js", "py", "psm1"):
        return name, "script"
    if quoted and not re.search(r"[\\/]", word) and not dot:
        return None, "expression"                     # a quoted string that is no path: a value, not a command
    if CMDLET.match(name):
        return None, "cmdlet"
    if name in KEYWORDS or name in BUILT_IN:
        return None, "built-in"
    return name, "program"                            # a bare name: PowerShell looks for NAME.exe (and others) on PATH
