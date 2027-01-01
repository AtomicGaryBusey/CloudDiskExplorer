# Linux audit log: design (Linux platform engineer, 2026-12-31)

[S] = read today in the source: audit-userspace 4.0.2, Linux 6.8 kernel/audit.c and auditsc.c. [C] = known, to be confirmed on a log made in
the test VM before code rests on it.

## One analysis: `linuxaudit`, one row per EVENT
An event is several records (lines) of one time and serial, so a row per line would show one command as five to eight rows.

Columns: time, serial, node, kind, types, result, auid, uid, euid, account, session, tty, address, pid, ppid, comm, exe, command, command_from,
cwd, paths, syscall, exit, key, message, records, source, line, note

- `kind`: a word of ours, by the record types: login | logout | sign-in check | sudo or su | command | file | account change | service | boot or
  shutdown | audit settings | denied (SELinux, AppArmor, seccomp) | network | lost records | other. The table says from which types; `types`
  always has the log's own names, so nothing rests on our word alone.
- `auid` is the account that signed in, and stays through sudo and su: shown apart from `uid` and `euid`. 4294967295 = not set, said so, never
  an account.
- `account` only as the record names it. A name looked up in the image's own /etc/passwd is marked as such: the log of another machine, or an
  account since removed, would get a wrong name without a word.
- `message`: the rest of the fields, so that no field is lost.

## 1. Where
- `/var/log/audit/audit.log`, then `audit.log.1` ... : .1 is the newest of the old ones [S rotate_logs]. `log_file` in /etc/audit/auditd.conf moves
  it [S]: both the named place and the default are looked at. Packed copies (.gz, .xz, .zst) as the text logs do.
- With no auditd, the kernel's records go to the kernel log as `audit: type=1400 audit(...)`, with a NUMBER for the type and rate-limited [S], so to
  syslog, kern.log or the journal. journald can also take them itself (_TRANSPORT=audit) [C].
  First version: the audit.log files. Second commit: the lines in text logs and the journal, marked `source`, with "the kernel limits how many it
  prints: some can be missing". An Ubuntu desktop has only these.

## 2. A line
- `[node=N ]type=T msg=audit(SECONDS.MILLI:SERIAL): fields`. Time is UTC from the machine's clock. The serial starts again at each boot, so a
  serial alone is no key: node + time + serial is, as in ausearch [S].
- Values: `"text"` as it is, or hex without quotation marks when it holds a space, a quotation mark, a control character or a byte above 0x7E [S].
  Which fields can be hex is a list (comm, exe, name, cwd, acct, proctitle, cmd, key, a0..aN of EXECVE, ...) [S typetab.h]. Not by looks: an
  account named `deadbeef` stands in quotation marks, and `ses=10` is no hex.
- Decoded bytes that are not UTF-8 are shown escaped, never replaced without a word. proctitle and key have separators (0x00, 0x01) [S].
- ENRICHED (the default here [S]): after byte 0x1D come names for the numbers (AUID="alex", SYSCALL=openat), put there by the machine itself at the
  time. Better than any lookup of ours: preferred, and `note` says when it and the number's account in the image disagree.
- User-space records carry `msg='op=... acct=... exe=... res=success'`: fields inside a field. The program writes that text, so a value in it can imitate
  other fields. Only the outer fields are the kernel's: auid, uid, pid and ses are taken from outside the quotation marks, never from inside.
- Long command lines: EXECVE can be several records, arguments cut in pieces (`a1_len=`, `a1[0]=`) [S]. Joined in order; a missing piece is said.
- `command`: from EXECVE, else USER_CMD, else PROCTITLE. `command_from` says which: PROCTITLE is what the process says of itself and is cut short.
- syscall numbers need `arch`. Without the enriched name: a small table for x86_64 and aarch64 of the calls that rules name; else the number.

## 3. Lost, cut, changed: what an examiner must see
- Gaps in the serial within one boot: one row `lost records`, with from, to and how many. WORDING: "N serial numbers are not in the log". The reason
  is not known from that: dropped by the kernel, excluded by a rule (an excluded event takes a number [C]), rotated away, or removed.
  Neighbouring files are read together, so a rotation makes no gap.
- Events come slightly out of order, and records of two events are mixed [S: ausearch keeps a list of open events]. So a gap is counted only over a
  whole file, never at the first missing number.
- DAEMON_START, DAEMON_END, DAEMON_ROTATE, CONFIG_CHANGE (rules removed, audit_enabled=0), and time between an end and the next start: rows.
- Time running backwards while the serial goes on: a note (the clock was set).
- An event with no end, a line cut short, a line that is no record: counted, and the first ones shown by line number.
- Serial smaller than the one before with a later time = a new boot. Said as "the numbering starts again", not as "reboot", unless a SYSTEM_BOOT says so.

## 4. Settings
One row each for what the image says: auditd.conf (log_format, max_log_file, num_logs, max_log_file_action), and the rules in /etc/audit/audit.rules and
rules.d. With `num_logs` x `max_log_file` small, old events are gone by rotation: a note. Rules tell what was NOT recorded: no execve rule, no commands.
The files say what was set at the next start, not what was loaded at the time.

## 5. Secrets
Command lines can hold passwords, and USER_TTY / TTY records hold what was typed, passwords with it. cdexp's rule of the containers: TTY data is not shown;
the row says that there is some, how many bytes, and the file and line. Command lines are evidence and are shown, as shell history is. Your call.

## 6. Limits
Line 64 KiB (auditd's own is 8,970 [S]); records of one event 4,096; open events 1,000, the oldest closed first and said; arguments 10,000; decoded value
1 MiB; rows and file sizes as in the text logs. Streamed: a file is never held whole.

## 7. Tests
- Real logs from the Linux x64 VM: the owner allowed installing there what the tests need, and auditd is such a thing. Nothing is installed on this
  machine. An ARM64 log would need the package in the small test VM here: a question to the owner, later.
- The check is `ausearch -i` / `aureport` on the same file, in the VM: same events, same values, or a reason.
- By hand, from the source: pieces of EXECVE, hex at every list field, forged fields inside msg='', 0x1D, mixed events, a gap over a rotation, two boots,
  a cut last line, AppArmor and SELinux. One mutant that must fail for each rule.

## Commits
a. the reader and analysis on audit.log (CLI, GUI, docs); b. settings and rules; c. audit lines in text logs and the journal.

## Decided (the lead, 2026-12-31)
1. The name is `linuxaudit`.
2. One row per event; `--records` gives the single records.
3. The typed text of TTY and USER_TTY records is never shown, in no column, `message` and `--records` included: only that it is there, its length, file and
   line. Command lines are shown; the documentation says that they can hold passwords.
4. `file` and `other` events are left out of the output unless asked, and the output says how many of each and which option brings them in.

Added by the lead:
- Work and memory are bounded for a file made to be slow: events of millions of lines, one serial for ever, hex of any length, EXECVE pieces that claim a
  huge count. A limit reached is told, and one made-up event does not hide the others. Events are grouped over a window, not over the whole file.
- Whoever had root can forge all of it. An impossible order (time back while the serial goes forward, one key twice with other contents) is flagged; no
  row is dropped for it.
- The window must not join two boots that have the same serial: tested with two boots in one second.
- "Not set" for `auid` is never written as "no one signed in": without pam_loginuid it is not set for real sign-ins too.
- A system call is named only where there is a table for its `arch`; else the number.
- Old files also as .gz, .xz and .zst; a `log_file` at another place once (b) reads auditd.conf.
