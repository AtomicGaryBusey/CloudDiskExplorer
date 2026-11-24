# cdexp Wi-Fi collector

A one-purpose macOS app for research and validation. It copies a Mac's remembered Wi-Fi network files, and the list
Apple's own `networksetup` gives, so that `cdexp network`'s reading of them (`cdexp/macsys.py`) can be checked
against a real Mac. It is not part of cdexp, and it does not read disk images. It is built like the
[cron collector](../mac-cron-collector/README.md).

## What it does

`collect OUT` copies as root, where each is a plain file:

- `/Library/Preferences/com.apple.wifi.known-networks.plist` (macOS 11 and later)
- `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist` and its `.backup`
- `/Library/Preferences/SystemConfiguration/com.apple.wifi.message-tracer.plist` (counts of joins, roams and failed
  joins, documented up to macOS 11)

into `OUT/files`, with each file's owner, mode, size and times in `OUT/stat.txt`. It saves Apple's view in
`OUT/truth`: `networksetup -listallhardwareports`, `networksetup -listpreferredwirelessnetworks` for the Wi-Fi
device, `sw_vers` and the time. Then it gives the copies to you.

**How it becomes root.** The files need both root and Full Disk Access. The app shows its own password dialog and
gives the password to `sudo -S` once, on standard input, which runs the copy. The password is not kept, written or
logged. A `sudo` the app starts itself keeps the app as the program macOS checks, so the app's Full Disk Access holds.
AppleScript's `with administrator privileges` (which the cron collector uses) does not do this. On macOS 27.2.1 it
runs the command through a helper of its own, which does not have the app's access, so the copy was refused as root
with `Operation not permitted`.

`OUT` is an empty folder that you own, named by an absolute path of letters, digits and `/ . _ -`. The app reads only
the paths above, writes only into `OUT`, opens no network, and changes no setting: it joins and forgets nothing.
Everything it runs is compiled into it, so its code signature covers everything that runs as root. It does not read
the keychain, so no Wi-Fi password is copied.

## Use it

1. Build it: `tools/mac-wifi-collector/build.sh DEST`. That makes `DEST/CdexpWifiCollector.app`, signed ad hoc, with
   the commit it was built from in its version.
   Put `DEST` in your home folder, such as `~/Applications/cdexp-research`. On macOS 27.2.1, adding an app from
   `/private/tmp` to Full Disk Access seemed to work but added nothing to the list.
2. Give it Full Disk Access: System Settings > Privacy & Security > Full Disk Access > **+** > that app. The access
   is given to that exact build: after a rebuild, remove the entry and add the app again.
3. Run it with `open`, so that the app, not Terminal, is the program macOS checks:
   `open -W DEST/CdexpWifiCollector.app --args collect OUT`. Type your login password in its dialog. It writes what
   it did to `OUT/app.txt`.
4. Compare: `.venv/bin/python tools/mac-wifi-collector/check.py OUT`. It prints counts and mismatches, never a
   network's name. It counts Passpoint (Hotspot 2.0) profiles on their own: they have no SSID, and `networksetup`
   does not list them. For the message tracer, it counts the names that are in `networksetup`'s list,
   comparing a name macOS shortened by its first and last bytes and its length.
5. Remove the app from Full Disk Access (select it, **-**). Keep the app: it is for checking later macOS releases.
   A rebuild moves the old build into `previous/`.

## Data

The copies hold the Mac's remembered networks: their names, access points' hardware addresses, times and, in the
newer list, places. That is personal data. Keep them in a scratch folder, out of commits, fixtures and docs, and
delete them after the comparison.
