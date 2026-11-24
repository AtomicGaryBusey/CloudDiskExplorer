// cdexp cron collector: copies a Mac's cron and at files, and what Apple's own tools say about them, for checking
// cdexp/macsched.py against a real Mac. Research and validation only. See README.md.
//
//   open -W CdexpCronCollector.app --args seed OUT      a test crontab and three at jobs, as you (never over yours)
//   open -W CdexpCronCollector.app --args collect OUT   the copies and Apple's tools' output, as root (asks)
//   open -W CdexpCronCollector.app --args clean OUT     removes exactly what seed made
//
// collect needs Full Disk Access for the run, for Background Task Management's store, given in System Settings and
// taken away after (root alone reads /usr/lib/cron). Everything it runs is in this file, so the code signature
// covers it: no script is read from disk. It reads only the paths below, writes only into OUT (an empty folder you
// own), and opens no network. It changes no setting.
//
// Root and Full Disk Access must hold in one process. AppleScript's "with administrator privileges" runs the command
// through a helper macOS judges on its own, without this app's Full Disk Access (macOS 27.2.1, the Wi-Fi collector).
// So the app asks for the password itself and gives it to sudo on its standard input; sudo, started by the app,
// keeps the app's Full Disk Access. The password is kept only in memory, for that one call.

import AppKit
import Foundation

let marker = "cdexp-seed"
let seedCrontab = """
# \(marker): a test crontab made by the cdexp cron collector; its clean mode removes it
17 3 * * 1 /usr/bin/true # \(marker) weekly
*/30 9-17 * * 1-5 /usr/bin/true # \(marker) workdays
@reboot /usr/bin/true # \(marker) reboot

"""
// a, c: run at their time; b: a batch queue (atrun runs it once the load is low)
let seedAtJobs: [(queue: String, when: String)] = [("a", "now + 30 days"), ("c", "now + 45 days"), ("b", "now + 40 days")]

// Run as root by `collect`: $1 is OUT, $2 the user to give the copies back to. Every expansion is quoted.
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
    stat -f '%N uid=%u gid=%g mode=%Sp octal=%p links=%l size=%z mtime=%m btime=%B' "$1" >> "$OUT/stat.txt"
}
stat -f '%N uid=%u gid=%g mode=%Sp' /private/var/at /private/var/at/tabs /private/var/at/jobs >> "$OUT/stat.txt"
[ -f /private/etc/crontab ] && copy /private/etc/crontab
for f in /private/var/at/cron.allow /private/var/at/cron.deny /private/var/at/at.allow /private/var/at/at.deny; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then copy "$f"; fi
done
for dir in /private/var/at/tabs /private/var/at/jobs /private/var/at/spool /private/var/at/tmp; do
  [ -d "$dir" ] || { echo "$dir: not there" >> "$OUT/stat.txt"; continue; }
  ls -la "$dir" > "$OUT/truth/ls-$(basename "$dir").txt"
  for f in "$dir"/* "$dir"/.[!.]*; do
    if [ -f "$f" ] && [ ! -L "$f" ]; then copy "$f"; fi
  done
done
n=0
for f in /private/var/at/tabs/*; do
  [ -f "$f" ] || continue
  n=$((n + 1))
  basename "$f" > "$OUT/truth/crontab-$n.user"
  crontab -u "$(basename "$f")" -l > "$OUT/truth/crontab-$n.txt"
done
atq > "$OUT/truth/atq.txt"
for j in $(awk '$1 ~ /^[0-9]+$/ && length($1) < 7 { print $1 }' "$OUT/truth/atq.txt"); do   # atq: the job number first
  at -c "$j" > "$OUT/truth/at-$j.txt"
done
launchctl print-disabled system | grep -E 'com\\.apple\\.atrun|com\\.vix\\.cron' > "$OUT/truth/launchd-overrides.txt"
# Background Task Management: Apple's own listing, and its store (Full Disk Access)
sfltool dumpbtm > "$OUT/truth/dumpbtm.txt" 2>&1
for f in /private/var/db/com.apple.backgroundtaskmanagement/*.btm; do
  if [ -f "$f" ] && [ ! -L "$f" ]; then copy "$f"; fi
done
sw_vers > "$OUT/truth/sw_vers.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/truth/collected-at.txt"
echo done > "$OUT/done.txt"
chown -R "$OWNER" "$OUT"
"""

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

@discardableResult
func run(_ tool: String, _ args: [String], input: String? = nil) -> (status: Int32, out: String, err: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: tool)
    p.arguments = args
    let o = Pipe(), e = Pipe(), i = Pipe()
    p.standardOutput = o
    p.standardError = e
    p.standardInput = i
    do { try p.run() } catch { return (-1, "", "\(error)") }
    if let input = input { i.fileHandleForWriting.write(input.data(using: .utf8)!) }
    i.fileHandleForWriting.closeFile()
    let out = String(decoding: o.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    let err = String(decoding: e.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    p.waitUntilExit()
    return (p.terminationStatus, out, err)
}

/// The user's password, asked in the app's own window (a secure field), or nil when cancelled.
func askPassword(_ user: String) -> String? {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    app.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.messageText = "cdexp cron collector"
    alert.informativeText = "To copy this Mac's cron and at files as root, enter the password of \(user). "
        + "It is given to sudo once and not kept."
    alert.addButton(withTitle: "Copy")
    alert.addButton(withTitle: "Cancel")
    let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
    alert.accessoryView = field
    alert.window.initialFirstResponder = field
    guard alert.runModal() == .alertFirstButtonReturn else { return nil }
    return field.stringValue
}

let args = CommandLine.arguments
guard args.count == 3, ["seed", "collect", "clean"].contains(args[1]) else {
    fail(nil, "usage: open -W CdexpCronCollector.app --args seed|collect|clean OUT")
}
let mode = args[1], out = args[2]

// OUT: an absolute path of plain characters, an existing folder this user owns, not a link
let plain = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-")
guard out.hasPrefix("/"), !out.contains(".."), out.unicodeScalars.allSatisfy({ plain.contains($0) }) else {
    fail(nil, "OUT must be an absolute path of letters, digits and / . _ - only: \(out)")
}
let fm = FileManager.default
guard let attrs = try? fm.attributesOfItem(atPath: out), attrs[.type] as? FileAttributeType == .typeDirectory,
      (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else {
    fail(nil, "OUT must be an existing folder you own (not a link): \(out)")
}
let user = NSUserName()
guard !user.isEmpty, user.unicodeScalars.allSatisfy({ plain.contains($0) && $0 != "/" }) else {
    fail(out, "an unusual user name: \(user)")
}

switch mode {
case "seed":
    let mine = run("/usr/bin/crontab", ["-l"])
    if mine.status == 0 && !mine.out.isEmpty {
        fail(out, "you already have a crontab: seed never replaces it")
    }
    note(out, "crontab -l before: status \(mine.status) \(mine.err.trimmingCharacters(in: .whitespacesAndNewlines))")
    // piped in, so crontab's header names "-" as the file installed; the time is checked against this one
    note(out, "seeded at \(Int(Date().timeIntervalSince1970))")
    let put = run("/usr/bin/crontab", ["-"], input: seedCrontab)
    note(out, "crontab: status \(put.status) \(put.err.trimmingCharacters(in: .whitespacesAndNewlines))")
    for job in seedAtJobs {
        let made = run("/usr/bin/at", ["-q", job.queue] + job.when.split(separator: " ").map(String.init),
                       input: "/usr/bin/true # \(marker)\n")
        note(out, "at -q \(job.queue) \(job.when): status \(made.status) "
                  + made.err.trimmingCharacters(in: .whitespacesAndNewlines))
    }
case "clean":
    let mine = run("/usr/bin/crontab", ["-l"])
    if mine.status == 0 && mine.out == seedCrontab {
        let gone = run("/usr/bin/crontab", ["-r"])
        note(out, "crontab -r: status \(gone.status) \(gone.err.trimmingCharacters(in: .whitespacesAndNewlines))")
    } else if mine.status == 0 && !mine.out.isEmpty {
        note(out, "your crontab is not the seed one: left as it is")
    } else {
        note(out, "no crontab to remove")
    }
    let queued = run("/usr/bin/atq", [])
    for line in queued.out.split(separator: "\n") {
        // atq prints the job number first (macOS 27.2.1)
        for word in line.split(whereSeparator: { $0 == " " || $0 == "\t" }).prefix(1) where word.allSatisfy(\.isNumber) && word.count < 7 {
            let job = run("/usr/bin/at", ["-c", String(word)])
            if job.status == 0 && job.out.contains("/usr/bin/true # \(marker)") {
                let gone = run("/usr/bin/atrm", [String(word)])
                note(out, "atrm \(word): status \(gone.status) \(gone.err.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
        }
    }
default:   // collect, as root, through sudo with the app's own password dialog
    guard (try? fm.contentsOfDirectory(atPath: out))?.isEmpty == true else {
        fail(out, "OUT must be empty for collect")
    }
    guard var password = askPassword(user), !password.isEmpty else {
        fail(out, "cancelled")
    }
    // sudo -S reads the password from standard input; -k ignores any cached credentials; -p "" prints no prompt
    let sudo = Process()
    sudo.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
    sudo.arguments = ["-S", "-k", "-p", "", "/bin/sh", "-c", collectScript, "collector", out, user]
    let input = Pipe(), errors = Pipe()
    sudo.standardInput = input
    sudo.standardOutput = FileHandle.nullDevice
    sudo.standardError = errors
    do { try sudo.run() } catch { fail(out, "sudo: \(error)") }
    input.fileHandleForWriting.write((password + "\n").data(using: .utf8)!)
    input.fileHandleForWriting.closeFile()
    password = String(repeating: "\0", count: password.count)
    let said = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    sudo.waitUntilExit()
    if sudo.terminationStatus != 0 {
        fail(out, "collect: sudo exit \(sudo.terminationStatus): \(said.trimmingCharacters(in: .whitespacesAndNewlines))")
    }
    note(out, "collect: done")
}
