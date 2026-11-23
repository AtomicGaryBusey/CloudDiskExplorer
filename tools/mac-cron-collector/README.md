# cdexp cron collector

A one-purpose macOS app for research and validation. It copies a Mac's cron and at files, and what Apple's own tools
say about them, so that `cdexp persistence`'s reading of them (`cdexp/macsched.py`) can be checked against a real
Mac. It is not part of cdexp, and it does not read disk images.

## What it does

| Mode | Runs as | Does |
|---|---|---|
| `seed OUT` | you | Makes a test crontab for you (three `/usr/bin/true` jobs) and queues two at jobs (`/usr/bin/true`, in 30 and 45 days). Each is marked `cdexp-seed`. It stops if you already have a crontab. atrun is disabled on a Mac by default, so the at jobs do not run. |
| `collect OUT` | root (macOS asks for an administrator's password) | Copies `/etc/crontab` (if there is one) and the files of `/usr/lib/cron/tabs` and `/usr/lib/cron/jobs` into `OUT/files`, with each file's owner, mode, size and times in `OUT/stat.txt`. Saves Apple's view in `OUT/truth`: `crontab -u USER -l` for each crontab, `atq`, `at -c N` for each job, the `com.apple.atrun` override, and `sw_vers`. Gives the copies to you. |
| `clean OUT` | you | Removes the seed crontab, only if it is unchanged, and each at job whose commands are the seed's. |

`OUT` is an empty folder that you own, named by an absolute path of letters, digits and `/ . _ -`. The app reads only
the paths above, writes only into `OUT`, and opens no network. Everything it runs is compiled into it: no script is
read from disk, so its code signature covers everything that runs as root.

## Use it

1. Build it: `tools/mac-cron-collector/build.sh DEST`. That makes `DEST/CdexpCronCollector.app`, signed ad hoc.
2. Give it Full Disk Access: System Settings > Privacy & Security > Full Disk Access > **+** > that app. macOS's
   privacy protection covers `/usr/lib/cron`. The access is given to that exact build.
3. Run each mode with `open`, so that the app, not Terminal, is the program macOS checks:
   `open -W DEST/CdexpCronCollector.app --args seed OUT1`, then `collect OUT2`, then `clean OUT3`. Each mode writes
   what it did to `OUT/app.txt`.
4. Compare: `.venv/bin/python tools/mac-cron-collector/check.py OUT2`. It prints counts and mismatches, not the
   commands.
5. Remove the app from Full Disk Access (select it, **-**), then delete the app.

## Data

The copies hold the Mac's real crontabs and at jobs: personal data. Keep them in a scratch folder, out of commits,
fixtures and docs, and delete them after the comparison.
