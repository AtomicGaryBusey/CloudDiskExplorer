// What Foundation reads from bookmark data without resolving it, to check cdexp/bookmark.py against: for each file
// of bookmark bytes named on the command line, one line of KEY=VALUE pairs, tab-separated.
//
//   swiftc -o bookmark-values bookmark-values.swift && ./bookmark-values a.bookmark b.bookmark ...
import Foundation

let keys: [URLResourceKey] = [.pathKey, .creationDateKey, .volumeNameKey, .volumeUUIDStringKey, .volumeURLKey,
                              .volumeTotalCapacityKey, .volumeCreationDateKey, .fileResourceIdentifierKey]
let iso = ISO8601DateFormatter()
iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
for path in CommandLine.arguments.dropFirst() {
    guard let data = FileManager.default.contents(atPath: path) else { print("\(path)\tunreadable"); continue }
    let values = NSURL.resourceValues(forKeys: keys, fromBookmarkData: data) ?? [:]
    var out = [path]
    for key in keys {
        guard let v = values[key] else { continue }
        if let d = v as? Date { out.append("\(key.rawValue)=\(iso.string(from: d))") }
        else if let u = v as? URL { out.append("\(key.rawValue)=\(u.path)") }
        else { out.append("\(key.rawValue)=\(v)") }
    }
    print(out.joined(separator: "\t"))
}
