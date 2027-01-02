import type { Entry } from "./api";

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = n / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(value < 10 ? 2 : value < 100 ? 1 : 0)} ${units[unit]}`;
}

/** A size as an exact integer: the server sends one past 2^53-1 as a decimal string, so JavaScript cannot round it
 * (server.py's _js_exact), which a sum with + would join as text and a < would compare as text (the engineering
 * review's D-803). Null where there is none or it is not an integer. */
export function exactSize(n: number | string | null | undefined): bigint | null {
  if (n === null || n === undefined) return null;
  try {
    return BigInt(n);
  } catch {
    return null;
  }
}

export function formatCount(n: number): string {
  return n.toLocaleString("en-US");
}

/** "2024-01-02T03:04:05.1234567Z" -> "2024-01-02 03:04:05" (UTC, for the grid). */
export function formatTime(iso: string | null): string {
  if (!iso) return "";
  return iso.replace("T", " ").replace(/(\.\d+)?Z$/, "");
}

/** A listed time, and whether it is UTC: FAT, and an exFAT entry with no offset, record the writer's wall clock, which
 * is UTC only once a zone of record converts it (entry.times; the raw field holds the wall clock as if UTC). */
export function listedTime(entry: Entry, which: "mtime" | "btime"): { iso: string | null; utc: boolean } {
  const both = entry.times?.[which];
  if (both) return both.utc ? { iso: both.utc, utc: true } : { iso: entry[which], utc: false };
  return { iso: entry[which], utc: !entry.local_times };
}

/** Full precision for the Properties pane. */
export function formatTimeFull(iso: string | null, digits = 7): string {
  if (!iso) return "—";
  // The server trims trailing zeros; show at least NTFS's seven digits (100 ns), or nine for a file system that keeps
  // nanoseconds (APFS), so precision is visible.
  const [, whole, fraction = ""] = iso.match(/^([^.Z]+)(?:\.(\d+))?Z?$/) ?? [];
  if (!whole) return iso.replace("T", " ").replace("Z", " UTC");
  return `${whole.replace("T", " ")}.${fraction.padEnd(digits, "0")} UTC`;
}

export function kindLabel(entry: Entry): string {
  switch (entry.kind) {
    case "dir":
      return "Folder";
    case "file":
      return "File";
    case "symlink":
      return "Symbolic link";
    default:
      return "Other";
  }
}

export function parentPath(path: string): string {
  if (path === "/" || !path) return "/";
  const parent = path.replace(/\/[^/]*$/, "");
  return parent === "" ? "/" : parent;
}

export function baseName(path: string): string {
  if (path === "/") return "/";
  return path.split("/").pop() ?? path;
}

export function fsLabel(fs: string | null): string {
  if (!fs) return "unknown";
  return { ntfs: "NTFS", ext: "ext2/3/4", xfs: "XFS", fat: "FAT", exfat: "exFAT", refs: "ReFS", iso9660: "ISO 9660", udf: "UDF", hfs: "HFS+", apfs: "APFS", archive: "archive" }[fs] ?? fs;
}

/** What a file system calls the extra streams of a file: NTFS and ReFS alternate data streams, UDF named streams,
 *  HFS+ and APFS extended attributes (the resource fork among them). */
export function streamNoun(fs: string | null | undefined, plural = true): string {
  const noun =
    fs === "ntfs" || fs === "refs" ? "alternate data stream" : fs === "udf" ? "named stream" : fs === "hfs" || fs === "apfs" || fs === "jffs2" ? "extended attribute" : "stream";
  return plural ? `${noun}s` : noun;
}

/** A name that reads like something else: a leading space, or a trailing dot or space ("...", ". ",
 *  "file. ."). Windows strips trailing dots and spaces, so its own tools show another name. */
export const ambiguousName = (name: string) => name.startsWith(" ") || name.endsWith(".") || name.endsWith(" ");

/** printable(), quoted when the name is ambiguous, as `cdexp ls` prints it. */
export function displayName(name: string): string {
  const shown = printable(name);
  return ambiguousName(name) ? `'${shown}'` : shown;
}

/** Emoji, emoji modifiers and VS16: what a zero-width joiner may join (the same ranges as cdexp/cli.py). */
const EMOJI: [number, number][] = [[0x2300, 0x23ff], [0x2600, 0x27bf], [0x2b00, 0x2bff], [0x1f000, 0x1faff], [0xfe0f, 0xfe0f]];
const within = (ch: string | undefined, ranges: [number, number][]) => {
  const cp = ch?.codePointAt(0);
  return cp !== undefined && ranges.some(([lo, hi]) => cp >= lo && cp <= hi);
};
const isEmoji = (ch: string | undefined) => within(ch, EMOJI);

/** Printable by Unicode's word, but shown as nothing or as a blank (names.BLANK in cdexp/names.py, the same ranges). */
const BLANK: [number, number][] = [[0x34f, 0x34f], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180d], [0x180f, 0x180f], [0x2800, 0x2800],
  [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xffa0, 0xffa0], [0x16fe4, 0x16fe4], [0x1d159, 0x1d159], [0xe0100, 0xe01ef]];
/** What the text and emoji styles (U+FE0E, U+FE0F) are for: names.STYLED. */
const STYLED: [number, number][] = [...EMOJI.slice(0, 4), [0xa9, 0xa9], [0xae, 0xae], [0x203c, 0x203c], [0x2049, 0x2049], [0x2122, 0x2122],
  [0x2139, 0x2139], [0x2194, 0x21aa], [0x25aa, 0x25fe], [0x2934, 0x2935], [0x3030, 0x3030], [0x303d, 0x303d], [0x3297, 0x3297], [0x3299, 0x3299]];

/** names.shows_nothing: the style of an emoji, directly after it or in a keycap, is part of it. */
const showsNothing = (chars: string[], i: number) => {
  if (!within(chars[i], BLANK)) return false;
  const style = chars[i] === "\ufe0f";
  if (!style && chars[i] !== "\ufe0e") return true;
  return !(within(chars[i - 1], STYLED) || (style && /^[0-9#*]$/.test(chars[i - 1] ?? "") && chars[i + 1] === "\u20e3"));
};

/** What Python's str.isprintable() rejects, so the CLI's _printable escapes: controls, format characters
 * (bidi overrides, zero-width and tag characters, soft hyphen), surrogates, private use, unassigned code
 * points, and every separator except the ASCII space (no-break and other look-alike spaces, U+2028/2029). */
const NOT_PRINTABLE = /^[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}]$/u;

/** Show non-printable characters as escapes (\xNN, \uNNNN, \UNNNNNNNN) by the CLI's rule (_printable in
 * cdexp/cli.py), so a name reads the same in both and `cdexp` accepts it typed back. Names come from
 * evidence and may be crafted to hide or disguise characters (ESC, U+202E, U+2060), or to look like another
 * name by a character that shows as nothing (U+3164).
 * A zero-width joiner between two emoji is part of an emoji sequence (a family, a profession) and is kept;
 * anywhere else it is escaped like any invisible character. */
export function printable(name: string): string {
  let out = "";
  const chars = [...name];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0)!;
    const joiner = cp === 0x200d && isEmoji(chars[i - 1]) && isEmoji(chars[i + 1]);
    if (joiner || ch === " " || (!NOT_PRINTABLE.test(ch) && !showsNothing(chars, i))) { out += ch; continue; }
    const hex = cp.toString(16);
    out += cp <= 0xff ? `\\x${hex.padStart(2, "0")}`
      : cp >= 0xd800 && cp <= 0xdfff ? `\\u${hex.toUpperCase()}`     // half a surrogate pair: as the index stores it
      : cp <= 0xffff ? `\\u${hex.padStart(4, "0")}` : `\\U${hex.padStart(8, "0")}`;
  }
  return out;
}

/** A new folder for an export or an analysis's files, under the examiner's home folder: joined with the separator
 * that folder uses (C:\Users\x on Windows), and stamped with the UTC time, marked Z. */
export function stampedFolder(home: string, disk: string, what?: string): string {
  const sep = home.includes("\\") && !home.includes("/") ? "\\" : "/";
  const iso = new Date().toISOString();
  const stamp = `${iso.slice(0, 10)}T${iso.slice(11, 19).replace(/:/g, "-")}Z`;
  const name = [disk.replace(/[^\w.-]+/g, "_"), what, stamp].filter(Boolean).join("-");
  return [home.replace(/[\\/]+$/, ""), "cdexp-export", name].join(sep);
}

/** Text as a filter compares it: letters in any case (ß and SS, σ and ς are the same), and an accent in one form (a file system can keep é as e and an accent). */
export function looked(text: string): string {
  return text.toUpperCase().toLowerCase().replace(/ς/g, "σ").normalize("NFC");
}

/** What an opened Azure disk reads: its snapshot's name, or ACCOUNT/CONTAINER/BLOB for a page blob opened, which has
 *  no snapshot (the engineering review's D-804: o.snapshot.split crashed the whole app). Here, with the other pure
 *  helpers, so it runs under node in the tests. */
export const azureOpenedName = (o: { snapshot?: string; blob?: { account: string; container: string; blob: string } }) =>
  o.snapshot ? o.snapshot.split("/").pop() ?? o.snapshot
    : o.blob ? `${o.blob.account}/${o.blob.container}/${o.blob.blob}` : "(not known)";

// The cloud panels' search: the text typed, found anywhere in a name, letters in any case. Spaces at its ends are
// left out (pasted with a name, most often); an empty search matches everything.
export function matchesSearch(name: string, search: string): boolean {
  const wanted = looked(search.trim());
  return wanted === "" || looked(name).includes(wanted);
}
