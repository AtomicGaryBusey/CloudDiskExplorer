// What a file's bytes say as text, for the viewer. No import: tests/test_viewer_text.py runs this file alone.

/** The encodings that can be chosen, by the browser's names for them (those of DOS are of DOS, below), with the name shown. */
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
  ["windows-1257", "Windows-1257 (Baltic)"],
  ["windows-1258", "Windows-1258 (Vietnamese)"],
  ["windows-874", "Windows-874 (Thai)"],
  ["cp437", "DOS 437 (United States)"],
  ["cp850", "DOS 850 (Western)"],
  ["cp852", "DOS 852 (Central European)"],
  ["cp737", "DOS 737 (Greek)"],
  ["cp857", "DOS 857 (Turkish)"],
  ["cp862", "DOS 862 (Hebrew)"],
  ["ibm866", "IBM866 (Cyrillic, DOS)"],
  ["koi8-r", "KOI8-R (Russian)"],
  ["koi8-u", "KOI8-U (Ukrainian)"],
  ["iso-8859-2", "ISO 8859-2 (Central European)"],
  ["iso-8859-3", "ISO 8859-3 (Maltese, Esperanto)"],
  ["iso-8859-4", "ISO 8859-4 (Northern European)"],
  ["iso-8859-5", "ISO 8859-5 (Cyrillic)"],
  ["iso-8859-6", "ISO 8859-6 (Arabic)"],
  ["iso-8859-7", "ISO 8859-7 (Greek)"],
  ["iso-8859-8", "ISO 8859-8 (Hebrew)"],
  ["iso-8859-10", "ISO 8859-10 (Nordic)"],
  ["iso-8859-13", "ISO 8859-13 (Baltic)"],
  ["iso-8859-14", "ISO 8859-14 (Celtic)"],
  ["iso-8859-15", "ISO 8859-15 (Western, with the euro sign)"],
  ["iso-8859-16", "ISO 8859-16 (Romanian)"],
  ["macintosh", "Mac Roman (Western)"],
  ["x-mac-cyrillic", "Mac Cyrillic"],
  ["shift_jis", "Shift_JIS (Japanese)"],
  ["euc-jp", "EUC-JP (Japanese)"],
  ["iso-2022-jp", "ISO-2022-JP (Japanese, mail)"],
  ["euc-kr", "EUC-KR (Korean)"],
  ["gb18030", "GB18030 (Simplified Chinese)"],
  ["big5", "Big5 (Traditional Chinese)"],
];

/** What the bytes from 128 on are in the code pages of DOS, which browsers do not have. */
export const DOS: Readonly<Record<string, string>> = {
  cp437: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0",
  cp850: "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u00ad±‗¾¶§÷¸°¨·¹³²■\u00a0",
  cp852: "ÇüéâäůćçłëŐőîŹÄĆÉĹĺôöĽľŚśÖÜŤťŁ×čáíóúĄąŽžĘę¬źČş«»░▒▓│┤ÁÂĚŞ╣║╗╝Żż┐└┴┬├─┼Ăă╚╔╩╦╠═╬¤đĐĎËďŇÍÎě┘┌█▄ŢŮ▀ÓßÔŃńňŠšŔÚŕŰýÝţ´\u00ad˝˛ˇ˘§÷¸°¨˙űŘř■\u00a0",
  cp737: "ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩαβγδεζηθικλμνξοπρσςτυφχψ░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀ωάέήϊίόύϋώΆΈΉΊΌΎΏ±≥≤ΪΫ÷≈°∙·√ⁿ²■\u00a0",
  cp857: "ÇüéâäàåçêëèïîıÄÅÉæÆôöòûùİÖÜø£ØŞşáíóúñÑĞğ¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ºªÊËÈ�ÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµ�×ÚÛÙìÿ¯´\u00ad±�¾¶§÷¸°¨·¹³²■\u00a0",
  cp862: "אבגדהוזחטיךכלםמןנסעףפץצקרשת¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0",
};

/** The browser's names for the code pages that cdexp finds in a disk's Windows or Linux (Python's names). */
const SYSTEM: Readonly<Record<string, string>> = {
  cp874: "windows-874", cp932: "shift_jis", cp936: "gb18030", gb18030: "gb18030", cp949: "euc-kr", cp950: "big5", big5hkscs: "big5", euc_jp: "euc-jp",
  "koi8-r": "koi8-r", "koi8-u": "koi8-u", "iso8859-2": "iso-8859-2", "iso8859-3": "iso-8859-3", "iso8859-4": "iso-8859-4",
  "iso8859-5": "iso-8859-5", "iso8859-6": "iso-8859-6", "iso8859-7": "iso-8859-7", "iso8859-8": "iso-8859-8", "iso8859-10": "iso-8859-10",
  "iso8859-13": "iso-8859-13", "iso8859-14": "iso-8859-14", "iso8859-15": "iso-8859-15", "iso8859-16": "iso-8859-16",
  cp1250: "windows-1250", cp1251: "windows-1251", cp1252: "windows-1252", cp1253: "windows-1253", cp1254: "windows-1254", cp1255: "windows-1255",
  cp1256: "windows-1256", cp1257: "windows-1257", cp1258: "windows-1258",
};

const LOOKED_AT = 64 * 1024;          // bytes that the order of UTF-16 with no mark is told from

function dos(bytes: Uint8Array, page: string): string {
  const parts: string[] = [];
  for (let at = 0; at < bytes.length; at += 8192)
    parts.push(Array.from(bytes.subarray(at, at + 8192), (b) => (b < 128 ? String.fromCharCode(b) : DOS[page][b - 128])).join(""));
  return parts.join("");
}

/** The text, or null where the bytes are not valid in the encoding. `cut`: more bytes follow, so the last character may be in part. */
function strict(bytes: Uint8Array, encoding: string, cut: boolean): string | null {
  if (DOS[encoding]) {
    const text = dos(bytes, encoding);
    return text.includes("\ufffd") ? null : text;
  }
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

/** UTF-16 with no byte order mark in a script whose letters share their first byte (Greek, Cyrillic, Hebrew, Arabic, the scripts of India, Thai): half or
 * more of the characters have that byte, always on the same side, and the rest are of Latin-1 or General Punctuation. In UTF-8 such bytes are control characters. */
function unmarkedScript(bytes: Uint8Array): string | null {
  const head = bytes.subarray(0, Math.min(bytes.length, LOOKED_AT) & ~1);
  const pairs = head.length / 2;
  if (!head.some((byte) => byte < 32 && byte !== 9 && byte !== 10 && byte !== 13)) return null;          // usual text: a tab and a line's end are numbers of scripts too
  const fits = ([["utf-16le", 1], ["utf-16be", 0]] as const).filter(([encoding, side]) => {
    const counts = new Array<number>(256).fill(0);
    for (let at = side; at < head.length; at += 2) counts[head[at]]++;
    const script = [0x03, 0x04, 0x05, 0x06, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x10].reduce((best, byte) => (counts[byte] > counts[best] ? byte : best), 0x03);
    if (pairs < 4 || counts[script] * 2 < pairs || counts[script] + counts[0] + counts[0x20] < pairs) return false;
    const text = strict(head, encoding, true);
    // eslint-disable-next-line no-control-regex
    return text !== null && !/[\x00-\x08\x0e-\x1f\x7f-\x9f]|\p{Cn}/u.test(text);
  });
  return fits.length === 1 ? fits[0][0] : null;
}

// a character of UTF-8, or one byte that is none
const UTF8 = /[\x00-\x7f]+|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2}|[\x80-\xff]/g; // eslint-disable-line no-control-regex

/** The text of a YARA rules file, as cdexp/yarascan.py source() reads it: a byte that is not UTF-8 becomes \xNN, which finds that same byte. After a backslash
 * that escapes it, it stays a fault, which the engine names. */
export function rulesText(bytes: Uint8Array): string {
  const wide = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "";
  if (wide) return new TextDecoder(wide, { fatal: true }).decode(bytes);          // a fault is raised: with \ufffd in it, a string would look for that
  const text = strict(bytes, "utf-8", false);
  if (text !== null) return text;
  const mark = bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
  const binary = Array.from(bytes.subarray(mark), (b) => String.fromCharCode(b)).join("");
  const slashesAt = (text: string) => {
    let n = 0;
    while (text[text.length - 1 - n] === "\\") n++;
    return n;
  };
  let slashes = 0;                    // at the end of what is before
  return binary.replace(UTF8, (found) => {
    const escaped = slashes % 2 === 1;
    slashes = slashesAt(found);
    if (found.length === 1 && found >= "\x80") return escaped ? "\ufffd" : `\\x${found.charCodeAt(0).toString(16)}`;
    return found < "\x80" ? found : new TextDecoder("utf-8", { ignoreBOM: true }).decode(Uint8Array.from(found, (c) => c.charCodeAt(0)));
  });
}

/** The text and how it was read. With no encoding `chosen`: a byte order mark's, else UTF-16 where every second byte says so, else
 * UTF-8 where the bytes are valid in it, else the code page of the disk's own system (`system`, by Python's name), else Windows-1252. */
export function decodeText(bytes: Uint8Array, cut = false, chosen = "", system = "", source = "", basis = "system"): { text: string; encoding: string } {
  const loose = (encoding: string, from = 0) => (DOS[encoding] ? dos(bytes.subarray(from), encoding)
    : new TextDecoder(encoding).decode(bytes.subarray(from), { stream: cut }));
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
  const script = unmarkedScript(bytes);
  if (script)
    return { text: loose(script), encoding: `${script === "utf-16le" ? "UTF-16 LE" : "UTF-16 BE"} (no byte order mark: a guess from its letters)` };
  const text = strict(bytes, "utf-8", cut);
  if (text !== null) return { text, encoding: "UTF-8" };
  const own = SYSTEM[system];
  const whose = own ? strict(bytes, own, cut) : null;
  if (whose !== null) return { text: whose, encoding: `${ENCODINGS.find(([id]) => id === own)?.[1]}, ${basis === "system" ? "as" : "a guess:"} ${source} on this disk says${basis === "system" ? "" : " so"} (not valid UTF-8)` };
  const named = system && system !== "utf-8" ? `, and ${own ? "not valid in " : "cdexp's viewer cannot read "}${system}, which ${source} on this disk names` : "";
  return { text: loose("windows-1252"), encoding: `Windows-1252, a guess (not valid UTF-8${named})` };
}

/** What is drawn as nothing, or turns the order of what stands beside it: controls, marks and overrides of direction, characters of no width, tags. A joiner
 *  is usual in Arabic, Persian, the scripts of India and emoji, and is counted only behind a Latin, Greek or Cyrillic letter or a digit. */
// eslint-disable-next-line no-control-regex, no-misleading-character-class
const UNSEEN = /[\0-\x08\x0b\x0e-\x1f\x7f-\x9f\xad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]|(?<=[\p{Script=Latin}\p{Script=Greek}\p{Script=Cyrillic}0-9])[\u200c\u200d]/gu;
const codeOf = (found: string) => `U+${found.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`;

/** How many of such characters the text has, and which; "" for none. */
export function unseen(text: string): string {
  const counts = new Map<string, number>();
  let all = 0;
  for (const [found] of text.matchAll(UNSEEN)) {
    counts.set(found, (counts.get(found) ?? 0) + 1);
    all++;
  }
  if (!all) return "";
  const most = [...counts].sort((a, b) => b[1] - a[1]);
  const named = most.slice(0, 5).map(([found, n]) => `${codeOf(found)}${n > 1 ? ` (${n} times)` : ""}`).join(", ");
  return `${all === 1 ? "1 character" : `${all} characters`} in this text cannot be seen, or can change the order in which the text is drawn: ${named}${most.length > 5 ? " and others" : ""}.`;
}

/** The text with the code of each of them in its place. */
export const withCodes = (text: string): string => text.replace(UNSEEN, (found) => `\u27e8${codeOf(found)}\u27e9`);

const BASIS: Record<string, string> = { system: "as the system says", copy: "a guess, from another file", guessed: "a guess", chosen: "as chosen" };

/** In which character set a result's row was read, where its text was not in Unicode: "cp1251, a guess". */
export function readAs(row: Record<string, unknown>): string {
  const { text_encoding: name, text_encoding_basis: basis } = row;
  if (typeof name !== "string" || !name) return "";
  return typeof basis === "string" && basis ? `${name}, ${Object.hasOwn(BASIS, basis) ? BASIS[basis] : basis}` : name;
}
