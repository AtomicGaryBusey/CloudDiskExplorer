# cdexp Wi-Fi collector

A one-purpose macOS app for research and validation. It copies a Mac's remembered Wi-Fi network files, and the list
Apple's own `networksetup` gives, so that `cdexp network`'s reading of them (`cdexp/macsys.py`) can be checked
against a real Mac. It is not part of cdexp, and it does not read disk images. It is built like the
[cron collector](../mac-cron-collector/README.md).

## What it does

`collect OUT` runs as root (macOS asks for an administrator's password). It copies, where each is a plain file:

- `/Library/Preferences/com.apple.wifi.known-networks.plist` (macOS 11 and later)
- `/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist` and its `.backup`

into `OUT/files`, with each file's owner, mode, size and times in `OUT/stat.txt`. It saves Apple's view in
`OUT/truth`: `networksetup -listallhardwareports`, `networksetup -listpreferredwirelessnetworks` for the Wi-Fi
device, `sw_vers` and the time. Then it gives the copies to you.

`OUT` is an empty folder that you own, named by an absolute path of letters, digits and `/ . _ -`. The app reads only
the paths above, writes only into `OUT`, opens no network, and changes no setting: it joins and forgets nothing.
Everything it runs is compiled into it, so its code signature covers everything that runs as root. It does not read
the keychain, so no Wi-Fi password is copied.

## Use it

1. Build it: `tools/mac-wifi-collector/build.sh DEST`. That makes `DEST/CdexpWifiCollector.app`, signed ad hoc.
2. Give it Full Disk Access: System Settings > Privacy & Security > Full Disk Access > **+** > that app.
3. Run it with `open`, so that the app, not Terminal, is the program macOS checks:
   `open -W DEST/CdexpWifiCollector.app --args collect OUT`. It writes what it did to `OUT/app.txt`.
4. Compare: `.venv/bin/python tools/mac-wifi-collector/check.py OUT`. It prints counts and mismatches, never a
   network's name.
5. Remove the app from Full Disk Access (select it, **-**), then delete the app.

## Data

The copies hold the Mac's remembered networks: their names, access points' hardware addresses, times and, in the
newer list, places. That is personal data. Keep them in a scratch folder, out of commits, fixtures and docs, and
delete them after the comparison.
