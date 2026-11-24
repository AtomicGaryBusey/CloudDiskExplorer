# cdexp cron collector

A one-purpose macOS app for research and validation. It copies a Mac's cron and at files, and what Apple's own tools
say about them, so that `cdexp persistence`'s reading of them (`cdexp/macsched.py`) can be checked against a real
Mac. It is not part of cdexp, and it does not read disk images.

## What it does

| Mode | Runs as | Does |
|---|---|---|
| `seed OUT` | you | Makes a test crontab for you (three `/usr/bin/true` jobs), piped in, and queues three at jobs (`/usr/bin/true`: queues `a` and `c` in 30 and 45 days, and the batch queue `b` in 40). Each is marked `cdexp-seed`. It stops if you already have a crontab. atrun is disabled on a Mac by default, so the at jobs do not run. |
| `collect OUT` | root (the app asks for your password) | Copies `/etc/crontab` (if there is one), the allow and deny files, and the files of `/usr/lib/cron/tabs`, `jobs` (with `.SEQ`), `spool` and `tmp` into `OUT/files`, with each file's owner, mode, links, size and times in `OUT/stat.txt`. Copies Background Task Management's store (`/private/var/db/com.apple.backgroundtaskmanagement/*.btm`). Saves Apple's view in `OUT/truth`: `crontab -u USER -l` for each crontab, `atq`, `at -c N` for each job, the `com.apple.atrun` and `com.vix.cron` overrides, `sfltool dumpbtm`, and `sw_vers`. Gives the copies to you. |
| `clean OUT` | you | Removes the seed crontab, only if it is unchanged, and each at job whose commands are the seed's. |

`OUT` is an empty folder that you own, named by an absolute path of letters, digits and `/ . _ -`. The app reads only
the paths above, writes only into `OUT`, and opens no network. Everything it runs is compiled into it: no script is
read from disk, so its code signature covers everything that runs as root.

## Use it

1. Build it: `tools/mac-cron-collector/build.sh ~/Applications/cdexp-research`. That makes
   `CdexpCronCollector.app` there, signed ad hoc, with the commit it was built from in its version. Build it in your
   home folder: on macOS 27.2.1, adding an app from `/private/tmp` to Full Disk Access seemed to work but added
   nothing to the list. A rebuild moves the old build into `previous/`; remove the old build's Full Disk Access
   entry.
2. Give it Full Disk Access for `collect`: System Settings > Privacy & Security > Full Disk Access > **+** > that app.
   Root alone reads `/usr/lib/cron` (macOS 27.2.1), but Background Task Management's store needs this access. The
   app becomes root through `sudo`, with its own password dialog, so that the access holds: AppleScript's
   `with administrator privileges`, which the first version used, runs the command through a helper of its own,
   without the app's access (the [Wi-Fi collector](../mac-wifi-collector/README.md) found this). The password is
   given to `sudo` once, on standard input, and not kept. `seed` and `clean` run as you and need neither.
3. Run each mode with `open`, so that the app, not Terminal, is the program macOS checks:
   `open -W DEST/CdexpCronCollector.app --args seed OUT1`, then `collect OUT2`, then `clean OUT3`. Each mode writes
   what it did to `OUT/app.txt`.
4. Compare: `.venv/bin/python tools/mac-cron-collector/check.py OUT2`. It prints counts and mismatches, not the
   commands. It also checks what Apple's source says is beside the jobs (research log 103): the tab header's file and
   time, against the file's time; at's `# mail` login, execute bit and batch queue, against `atq`; and `.SEQ`
   against the job numbers. From `sfltool dumpbtm` it prints only the lines about cron and atrun.
5. Remove the app from Full Disk Access (select it, **-**). Keep the app: it is for checking later macOS releases.

## Data

The copies hold the Mac's real crontabs and at jobs, and Background Task Management's list of its login items:
personal data. Keep them in a scratch folder, out of commits,
fixtures and docs, and delete them after the comparison.
