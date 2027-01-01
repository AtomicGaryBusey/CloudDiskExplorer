// What a file's bytes say as text, for the viewer. No import: tests/test_viewer_text.py runs this file alone.

/** The encodings that can be chosen, by the browser's names for them, with the name shown. */
export const ENCODINGS: ReadonlyArray<readonly [string, string]> = [
  ["utf-8", "UTF-8"],
  ["utf-16le", "UTF-16 LE"],
  ["utf-16be", "UTF-16 BE"],
  ["windows-1252", "Windows-1252 (Western)"],
  ["windows-1250", "Windows-1250 (Central European)"],
  ["windows-1251", "Windows-1251 (Cyrillic)"],
  ["windows-1253", "Windows-1253 (Greek)"],
  ["windows-1254", "Windows-1254 (Turkish)"],
  ["windows-1255", "Windows-1255 (Hebrew)"],
  ["windows-1256", "Windows-1256 (Arabic)"],
  ["ibm866", "IBM866 (Cyrillic, DOS)"],
  ["koi8-r", "KOI8-R (Russian)"],
  ["shift_jis", "Shift_JIS (Japanese)"],
  ["euc-jp", "EUC-JP (Japanese)"],
  ["euc-kr", "EUC-KR (Korean)"],
  ["gb18030", "GB18030 (Simplified Chinese)"],
  ["big5", "Big5 (Traditional Chinese)"],
];

const LOOKED_AT = 64 * 1024;          // bytes that the order of UTF-16 with no mark is told from

/** The text, or null where the bytes are not valid in the encoding. `cut`: more bytes follow, so the last character may be in part. */
function strict(bytes: Uint8Array, encoding: string, cut: boolean): string | null {
  try {
    return new TextDecoder(encoding, { fatal: true }).decode(bytes, { stream: cut });
  } catch {
    return null;
  }
}

/** UTF-16 with no byte order mark, where the text is mostly of Latin letters: every second byte of those is zero. Other scripts
 * have no such sign, and are left to the reader's choice. */
function unmarked(bytes: Uint8Array): string | null {
  const head = bytes.subarray(0, Math.min(bytes.length, LOOKED_AT) & ~1);
  const zeros = [0, 0];
  head.forEach((byte, at) => {
    if (!byte) zeros[at & 1]++;
  });
  const pairs = head.length / 2;
  const encoding = zeros[1] * 2 >= pairs && !zeros[0] ? "utf-16le" : zeros[0] * 2 >= pairs && !zeros[1] ? "utf-16be" : null;
  const text = pairs && encoding ? strict(head, encoding, true) : null;
  // eslint-disable-next-line no-control-regex
  return text !== null && !/[\x00-\x08\x0e-\x1f]/.test(text) ? encoding : null;
}

/** The text and how it was read. With no encoding `chosen`: a byte order mark's, else UTF-16 where every second byte says so, else
 * UTF-8 where the bytes are valid in it, else Windows-1252. */
export function decodeText(bytes: Uint8Array, cut = false, chosen = ""): { text: string; encoding: string } {
  const loose = (encoding: string, from = 0) => new TextDecoder(encoding).decode(bytes.subarray(from), { stream: cut });
  if (chosen) {
    const name = ENCODINGS.find(([id]) => id === chosen)?.[1] ?? chosen;
    const text = strict(bytes, chosen, cut);
    return text !== null ? { text, encoding: `${name}, as chosen` }
      : { text: loose(chosen), encoding: `${name}, as chosen: some of its bytes are not valid in that, and each such place shows \ufffd` };
  }
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)
    return { text: loose("utf-8", 3), encoding: "UTF-8 (with a byte order mark)" };
  if (bytes[0] === 0xff && bytes[1] === 0xfe)
    return { text: loose("utf-16le", 2), encoding: "UTF-16 LE (with a byte order mark)" };
  if (bytes[0] === 0xfe && bytes[1] === 0xff)
    return { text: loose("utf-16be", 2), encoding: "UTF-16 BE (with a byte order mark)" };
  const guess = unmarked(bytes);
  if (guess)
    return { text: loose(guess), encoding: `${guess === "utf-16le" ? "UTF-16 LE" : "UTF-16 BE"} (no byte order mark: told from its zero bytes)` };
  const text = strict(bytes, "utf-8", cut);
  return text !== null ? { text, encoding: "UTF-8" } : { text: loose("windows-1252"), encoding: "Windows-1252 (not valid UTF-8)" };
}
