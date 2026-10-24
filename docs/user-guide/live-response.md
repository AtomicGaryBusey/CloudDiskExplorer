# Live response: flushing registry hives before imaging

> **SPOLIATION WARNING.** Everything on this page writes to the system you run it on. Cloud Disk Explorer itself
> never writes to evidence: this is a separate tool, for a live Windows machine, to be used only as a deliberate,
> recorded live-response step, on a system you are allowed to change. **Never run it on a system that must be
> preserved as found.**
>
> What it changes: each loaded hive's transaction logs (`.LOG1`, `.LOG2`) and possibly the hive file itself, in
> content and size; NTFS records those writes in `$LogFile` and `$UsnJrnl`; and the flush can make Windows write a
> hive whose changes it would otherwise have kept in memory a while longer. Keep the tool's log with your case
> notes, and say in your report that the flush was done, when, and by whom.

## Why

On Windows 8.1 and later the newest registry changes are often only in a hive's transaction logs, and some may
still be in memory. An image of the disk then holds a hive file older than the system's registry. Cloud Disk Explorer
replays the logs when it reads a hive (`reg`, `timezone`, `accounts`, ...), but it can only replay what reached the
disk. Flushing the hives first puts the in-memory changes in the logs, so the image holds them.

## The tool

`tools/live/cdexp-flush-hives.ps1` (PowerShell 5.1 or later; run it as an administrator or as SYSTEM):

```powershell
# List the hives it would flush; change nothing
powershell -ExecutionPolicy Bypass -File cdexp-flush-hives.ps1 -WhatIf

# Flush, after typing FLUSH at the prompt; the log goes where you say (on your evidence drive, not the system's)
powershell -ExecutionPolicy Bypass -File cdexp-flush-hives.ps1 -Log E:\case42\flush-hives.json
```

It lists the loaded hives that have a file (from `HKLM\SYSTEM\CurrentControlSet\Control\hivelist`; volatile hives
such as `HARDWARE` have none), shows the warning above, and asks before doing anything (`-Yes` skips the question,
not the warning). For each hive it records the hive file's, `.LOG1`'s and `.LOG2`'s size and last write time,
calls `RegFlushKey` on the hive's root key, and records them again. The JSON log names the tool, the computer and
account it ran as, the start and end times (UTC), and each hive's key, file, result and before/after state.

The root key is opened with write access, though nothing is set or created in it: `RegFlushKey` refuses a read-only
handle on some hives (SAM). If that open fails it tries again with the backup privilege.

## What a flush looked like

On a Windows 11 (build 26200) test machine, run as SYSTEM: all ten loaded hives flushed (SOFTWARE, SYSTEM, the BCD
store, DEFAULT, SECURITY, SAM, the two service accounts' and one user's NTUSER.DAT and UsrClass.dat). `SYSTEM.LOG1`
grew from 20,480 to 163,840 bytes, and a service account's log changed too; the logs' last write times did not move,
so the log's sizes, not the files' timestamps, are what show a flush wrote. Write the log to a drive other than the
system's, or it becomes one more file written to the system.
