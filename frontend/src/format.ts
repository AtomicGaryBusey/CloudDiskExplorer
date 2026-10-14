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

export function formatCount(n: number): string {
  return n.toLocaleString("en-US");
}

/** "2024-01-02T03:04:05.1234567Z" -> "2024-01-02 03:04:05" (UTC, for the grid). */
export function formatTime(iso: string | null): string {
  if (!iso) return "";
  return iso.replace("T", " ").replace(/(\.\d+)?Z$/, "");
}

/** Full precision for the Properties pane. */
export function formatTimeFull(iso: string | null): string {
  if (!iso) return "—";
  // The server trims trailing zeros; show at least NTFS's seven digits (100 ns) so precision is visible.
  const [, whole, digits = ""] = iso.match(/^([^.Z]+)(?:\.(\d+))?Z?$/) ?? [];
  if (!whole) return iso.replace("T", " ").replace("Z", " UTC");
  return `${whole.replace("T", " ")}.${digits.padEnd(7, "0")} UTC`;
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

/** Show control and other non-printable characters as visible escapes (\xNN, \uNNNN), like the CLI.
 * Names come from evidence and may be crafted to hide or disguise characters (ESC, U+202E). */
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
const isEmoji = (ch: string | undefined) => {
  const cp = ch?.codePointAt(0);
  return cp !== undefined && EMOJI.some(([lo, hi]) => cp >= lo && cp <= hi);
};

/** A zero-width joiner between two emoji is part of an emoji sequence (a family, a profession) and is kept;
 * anywhere else it is escaped like any invisible character. */
export function printable(name: string): string {
  let out = "";
  const chars = [...name];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0)!;
    const joiner = cp === 0x200d && isEmoji(chars[i - 1]) && isEmoji(chars[i + 1]);
    const invisible = !joiner && (cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0xfeff);
    if (!invisible) { out += ch; continue; }
    out += cp <= 0xff ? `\\x${cp.toString(16).padStart(2, "0")}` : `\\u${cp.toString(16).padStart(4, "0")}`;
  }
  return out;
}
