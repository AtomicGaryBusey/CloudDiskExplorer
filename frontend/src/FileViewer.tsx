// The file viewer (the owner's request of 2026-12-18): a file's first bytes, up to the viewer's cap (a setting, 1 to
// 100 MiB), shown as text, as an image, or as a hex dump. Evidence is only shown: text goes into a <pre> as text, an
// image is drawn from a blob with an image type the viewer sets itself (never SVG, never the file's own word), and
// nothing from the file is run. Each view is recorded in an open case by the server ("GET view").
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Dropdown,
  Option,
  Spinner,
  Tab,
  TabList,
} from "@fluentui/react-components";
import { Warning16Regular } from "@fluentui/react-icons";
import { api, ApiError, startDownload, viewCarved, viewFile, type Entry, type Viewed } from "./api";
import { displayName } from "./format";
import { decodeText, ENCODINGS, unseen, withCodes } from "./text";

const TEXT = new Set(["txt", "log", "csv", "tsv", "json", "xml", "ini", "inf", "cfg", "conf", "md", "html", "htm",
  "yaml", "yml", "reg", "bat", "cmd", "ps1", "sh", "py", "js", "css", "sql", "eml", "rtf", "url", "lst", "nfo"]);
const IMAGES: Record<string, string> = { jpg: "image/jpeg", jpeg: "image/jpeg", jpe: "image/jpeg", png: "image/png",
  gif: "image/gif", bmp: "image/bmp", webp: "image/webp", ico: "image/x-icon" };
const HEX_SHOWN = 64 * 1024;          // bytes drawn as hex at most: the rest of what was read is downloaded
type Mode = "text" | "image" | "hex";

function extensionOf(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

/** Offset, sixteen bytes in hex and their printable ASCII, a line each. */
export function hexDump(bytes: Uint8Array, limit = HEX_SHOWN): string {
  const lines: string[] = [];
  const end = Math.min(bytes.length, limit);
  for (let at = 0; at < end; at += 16) {
    const row = bytes.subarray(at, Math.min(at + 16, end));
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ").padEnd(47, " ");
    const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${at.toString(16).padStart(8, "0")}  ${hex}  ${ascii}`);
  }
  return lines.join("\n");
}

function sizeText(n: number): string {
  return n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} bytes`;
}

type Notify = (text: string, kind: "error" | "info") => void;

export function FileViewer({ disk, volume, entry, notify, ...rest }: {
  disk: string;
  volume: string;
  entry: Entry;
  notify: Notify;
  onClose: () => void;
  onOpenInside?: () => void;
}) {
  const read = useCallback(() => viewFile(disk, volume, entry, entry.stream ?? ""), [disk, volume, entry]);
  const download = () =>
    startDownload(disk, volume, entry, entry.stream ?? "").then(
      (started) => started && notify(`Downloading ${displayName(entry.name)}`, "info"),
      (e) => notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error"),
    );
  const system = useCallback(() => api.encoding(disk, volume).then((e) => [e.text_encoding ?? "", e.text_encoding_source ?? "", e.text_encoding_basis ?? "system"] as const), [disk, volume]);
  return <Viewer name={entry.name} stream={!!entry.stream} read={read} system={system} onDownload={download} {...rest} />;
}

/** A carved picture (a row of a carve's results). It is a file on this computer already: no Download. */
export function CarvedViewer({ jobId, row, name, onClose }: { jobId: string; row: number; name: string; onClose: () => void }) {
  const read = useCallback(() => viewCarved(jobId, row, name), [jobId, row, name]);
  return <Viewer name={name} read={read} onClose={onClose} />;
}

function Viewer({ name, stream, read, system, onDownload, onClose, onOpenInside }: {
  name: string;
  stream?: boolean;
  /** The first bytes; null when the examiner chose not to open a known-bad file. */
  read: () => Promise<Viewed | null>;
  /** The code page of the disk's own system, for text that is not in Unicode. */
  system?: () => Promise<readonly [string, string, string]>;
  onDownload?: () => void;
  onClose: () => void;
  /** Open the file as a disk (Open inside), offered when its first bytes say cdexp can, whatever its name. */
  onOpenInside?: () => void;
}) {
  const ext = extensionOf(name);
  const [viewed, setViewed] = useState<Viewed | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tooLarge, setTooLarge] = useState(false);
  const [mode, setMode] = useState<Mode>(TEXT.has(ext) ? "text" : IMAGES[ext] ? "image" : "hex");
  const [encoding, setEncoding] = useState("");          // the reader's choice; "": told from the bytes
  const [page, setPage] = useState<readonly [string, string, string]>(["", "", ""]);          // the file that says so, and whether it is the system's own
  useEffect(() => {
    let current = true;
    system?.().then((found) => current && setPage(found), () => undefined);          // not known: the viewer says that it guesses
    return () => {
      current = false;
    };
  }, [system]);
  useEffect(() => {
    let current = true;
    read().then(
      (v) => {
        if (!current) return;
        if (v === null) onClose();          // a known-bad file the examiner chose not to open
        else setViewed(v);
      },
      (e) => {
        if (!current) return;
        if (e instanceof ApiError && e.code === "too_large_to_view") setTooLarge(true);
        setError(e instanceof Error ? e.message : String(e));
      },
    );
    return () => {
      current = false;
    };
  }, [read, onClose]);
  const bytes = useMemo(() => (viewed ? new Uint8Array(viewed.bytes) : null), [viewed]);
  const decoded = useMemo(() => (bytes && mode === "text" ? decodeText(bytes, viewed?.cut, encoding, ...page) : null), [bytes, mode, viewed, encoding, page]);
  const hidden = useMemo(() => (decoded ? unseen(decoded.text) : ""), [decoded]);
  const [codes, setCodes] = useState(false);
  const shownText = useMemo(() => (decoded && (codes && hidden ? withCodes(decoded.text) : decoded.text)), [decoded, codes, hidden]);
  const imageUrl = useMemo(() => {
    // an image only where the whole file was read: a cut one would draw as broken
    if (!viewed || mode !== "image" || viewed.cut || viewed.cutShort || !IMAGES[ext]) return null;
    return URL.createObjectURL(new Blob([viewed.bytes], { type: IMAGES[ext] }));
  }, [viewed, mode, ext]);
  useEffect(() => () => {
    if (imageUrl) URL.revokeObjectURL(imageUrl);
  }, [imageUrl]);

  return (
    <Dialog open onOpenChange={(_, d) => !d.open && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: "min(1100px, 95vw)", width: "95vw" }} aria-label={`View ${displayName(name)}`}>
        <DialogBody>
          <DialogTitle><bdi dir="ltr">{displayName(name)}</bdi></DialogTitle>
          <DialogContent style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {!viewed && !error && <Spinner label="Reading…" />}
            {error && (
              <span role="alert">
                {tooLarge ? `This file is larger than the viewer shows (100 MiB)${onDownload ? ": download it instead" : ": open it from the output folder"}.` : `Not shown: ${error}`}
              </span>
            )}
            {viewed && (
              <>
                <TabList selectedValue={mode} onTabSelect={(_, d) => setMode(d.value as Mode)} size="small">
                  <Tab value="text">Text</Tab>
                  {IMAGES[ext] && <Tab value="image">Image</Tab>}
                  <Tab value="hex">Hex</Tab>
                </TabList>
                <span data-testid="viewer-status" style={{ color: "var(--colorNeutralForeground3)" }}>
                  {viewed.cut
                    ? `The first ${sizeText(viewed.bytes.byteLength)} of ${sizeText(viewed.size)} (the viewer's limit, set in Settings).`
                    : `${sizeText(viewed.size)}.`}
                  {decoded ? ` Read as ${decoded.encoding}.` : ""}
                  {mode === "hex" && viewed.bytes.byteLength > HEX_SHOWN ? ` Hex shows the first ${sizeText(HEX_SHOWN)}.` : ""}
                </span>
                {mode === "text" && (
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span id="viewer-encoding-label">Encoding</span>
                    <Dropdown size="small" aria-labelledby="viewer-encoding-label" data-testid="viewer-encoding" selectedOptions={[encoding]}
                      value={ENCODINGS.find(([id]) => id === encoding)?.[1] ?? "Automatic"}
                      onOptionSelect={(_, d) => setEncoding(d.optionValue ?? "")}>
                      <Option value="">Automatic</Option>
                      {ENCODINGS.map(([id, shown]) => <Option key={id} value={id}>{shown}</Option>)}
                    </Dropdown>
                  </div>
                )}
                {hidden && (
                  <span data-testid="viewer-unseen" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {hidden}
                    <Checkbox label="Show their codes" checked={codes} onChange={(_, d) => setCodes(!!d.checked)} />
                  </span>
                )}
                {viewed.cutShort && (
                  <span data-testid="viewer-cut-short" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    {`Cut short, not the whole file: ${viewed.cutShort}.`}
                  </span>
                )}
                {viewed.neverRead && (
                  <span data-testid="viewer-never-read" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    {`${viewed.neverRead}.`}
                  </span>
                )}
                {viewed.damagePassed && (
                  <span data-testid="viewer-damage-passed" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {`${viewed.damagePassed}.`}
                  </span>
                )}
                {viewed.dataErrors && (
                  <span data-testid="viewer-data-errors" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {`${viewed.dataErrors}.`}
                  </span>
                )}
                {viewed.recovery && (viewed.recovery === "unknown" || viewed.recovery.inUse > 0) && (
                  <span data-testid="viewer-recovery" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {viewed.recovery === "unknown"
                      ? "Deleted file: whether its clusters still hold its own bytes is not known, so this may be a later file's data."
                      : `Deleted file: ${viewed.recovery.inUse} of its ${viewed.recovery.clusters} clusters are in use again, so this is most likely a later file's data, in whole or in part.`}
                  </span>
                )}
                {viewed.encrypted && (
                  <span data-testid="viewer-encrypted" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {`This file is encrypted (${viewed.encrypted === "efs" ? "EFS" : viewed.encrypted}): what you see are its encrypted bytes, as they are stored.`}
                  </span>
                )}
                {viewed.secondFat && (
                  <span data-testid="viewer-second-fat" role="note" style={{ color: "var(--colorPaletteDarkOrangeForeground1)" }}>
                    <Warning16Regular className="warn-icon" aria-label="Warning" />
                    {`The first FAT is damaged at ${viewed.secondFat.used} of the ${viewed.secondFat.links} links of this file's cluster chain: they were read from the second FAT, so which clusters are the file's rests on that copy.`}
                  </span>
                )}
                {mode === "text" && decoded && (
                  <pre data-testid="viewer-text" role="region" aria-label="File contents, as text" tabIndex={0} style={{ maxHeight: "60vh", overflow: "auto", whiteSpace: "pre-wrap", unicodeBidi: "plaintext", margin: 0,
                    fontFamily: "var(--fontFamilyMonospace)", fontSize: 12 }}>{shownText}</pre>
                )}
                {mode === "image" && (imageUrl
                  ? <img data-testid="viewer-image" src={imageUrl} alt={displayName(name)}
                      style={{ maxWidth: "100%", maxHeight: "60vh", objectFit: "contain", alignSelf: "center" }} />
                  : <span>The image is larger than the viewer&apos;s limit, so it cannot be drawn: download it, or raise the limit in Settings.</span>)}
                {mode === "hex" && bytes && (
                  <pre data-testid="viewer-hex" role="region" aria-label="File contents, as a hex dump" tabIndex={0} style={{ maxHeight: "60vh", overflow: "auto", margin: 0,
                    fontFamily: "var(--fontFamilyMonospace)", fontSize: 12 }}>{hexDump(bytes)}</pre>
                )}
              </>
            )}
          </DialogContent>
          <DialogActions>
            {viewed?.openableAs && onOpenInside && !stream && (
              <Button data-testid="viewer-open-inside" title={`Its first bytes are those of a ${viewed.openableAs}`}
                onClick={onOpenInside}>Open inside ({viewed.openableAs})</Button>
            )}
            {onDownload && <Button onClick={onDownload}>Download</Button>}
            <Button appearance="primary" onClick={onClose}>Close</Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
