// cdexp Wi-Fi collector: copies a Mac's remembered Wi-Fi network files, and what Apple's own tool says about them,
// for checking cdexp/macsys.py's reading of them against a real Mac. Research and validation only. See README.md.
//
//   open -W CdexpWifiCollector.app --args collect OUT   the copies and networksetup's list, as root (asks)
//
// It needs Full Disk Access for the run (macOS's privacy protection covers the Wi-Fi files), given in System
// Settings and taken away after. Everything it runs is in this file, so the code signature covers it: no script is
// read from disk. It reads only the paths below, writes only into OUT (an empty folder you own), and opens no
// network. It changes no setting and joins or forgets no network.

import Foundation

// Run as root: $1 is OUT, $2 the user to give the copies back to. Every expansion is quoted.
let collectScript = """
set -u
OUT="$1"; OWNER="$2"
umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
mkdir -p "$OUT/files" "$OUT/truth" || exit 1
exec 2>>"$OUT/log.txt"
copy() {
  dst="$OUT/files$1"
  mkdir -p "$(dirname "$dst")" && cp -p "$1" "$dst" &&
    stat -f '%N uid=%u gid=%g mode=%Sp size=%z mtime=%m btime=%B' "$1" >> "$OUT/stat.txt"
}
for f in /Library/Preferences/com.apple.wifi.known-networks.plist \\
         /Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist \\
         /Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist.backup; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then copy "$f"; else echo "$f: not a plain file" >> "$OUT/stat.txt"; fi
done
networksetup -listallhardwareports > "$OUT/truth/hardwareports.txt"
dev=$(awk '/^Hardware Port: (Wi-Fi|AirPort)$/ { getline; if ($1 == "Device:") { print $2; exit } }' "$OUT/truth/hardwareports.txt")
echo "$dev" > "$OUT/truth/wifi-device.txt"
if [ -n "$dev" ]; then
  networksetup -listpreferredwirelessnetworks "$dev" > "$OUT/truth/preferred.txt"
fi
sw_vers > "$OUT/truth/sw_vers.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/truth/collected-at.txt"
echo done > "$OUT/done.txt"
chown -R "$OWNER" "$OUT"
"""

/// A Swift string as an AppleScript string literal.
func appleScriptLiteral(_ text: String) -> String {
    "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

func note(_ out: String?, _ text: String) {
    FileHandle.standardError.write((text + "\n").data(using: .utf8)!)
    if let out = out, let h = FileHandle(forWritingAtPath: out + "/app.txt") ?? {
        FileManager.default.createFile(atPath: out + "/app.txt", contents: nil, attributes: [.posixPermissions: 0o600])
        return FileHandle(forWritingAtPath: out + "/app.txt")
    }() {
        h.seekToEndOfFile()
        h.write((text + "\n").data(using: .utf8)!)
        h.closeFile()
    }
}

func fail(_ out: String?, _ text: String) -> Never {
    note(out, "error: " + text)
    exit(1)
}

let args = CommandLine.arguments
guard args.count == 3, args[1] == "collect" else {
    fail(nil, "usage: open -W CdexpWifiCollector.app --args collect OUT")
}
let out = args[2]

// OUT: an absolute path of plain characters, an existing, empty folder this user owns, not a link
let plain = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-")
guard out.hasPrefix("/"), !out.contains(".."), out.unicodeScalars.allSatisfy({ plain.contains($0) }) else {
    fail(nil, "OUT must be an absolute path of letters, digits and / . _ - only: \(out)")
}
let fm = FileManager.default
guard let attrs = try? fm.attributesOfItem(atPath: out), attrs[.type] as? FileAttributeType == .typeDirectory,
      (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else {
    fail(nil, "OUT must be an existing folder you own (not a link): \(out)")
}
guard (try? fm.contentsOfDirectory(atPath: out))?.isEmpty == true else {
    fail(nil, "OUT must be empty")
}
let user = NSUserName()
guard !user.isEmpty, user.unicodeScalars.allSatisfy({ plain.contains($0) && $0 != "/" }) else {
    fail(out, "an unusual user name: \(user)")
}

// as root: macOS asks for an administrator's name and password itself
let source = "do shell script \"/bin/sh -c \" & quoted form of \(appleScriptLiteral(collectScript)) & "
    + "\" collector \" & quoted form of \(appleScriptLiteral(out)) & \" \" & "
    + "quoted form of \(appleScriptLiteral(user)) with administrator privileges"
var error: NSDictionary?
NSAppleScript(source: source)?.executeAndReturnError(&error)
if let error = error {
    fail(out, "collect: \(error)")
}
note(out, "collect: done")
