import { Button, Tooltip } from "@fluentui/react-components";
import { ArrowDownload16Regular, Copy16Regular, Dismiss20Regular } from "@fluentui/react-icons";
import type React from "react";
import { useEffect, useState } from "react";
import { api, startDownload, type DiskInfo, type Entry, type VolumeInfo } from "./api";
import { displayName, formatBytes, formatCount, formatTimeFull, fsLabel, kindLabel, printable } from "./format";

export type PropertiesTarget =
  | { kind: "entry"; disk: string; volume: string; entry: Entry; volumeInfo?: VolumeInfo }
  | { kind: "disk"; info: DiskInfo }
  | null;

interface Props {
  target: PropertiesTarget;
  width: number;
  onClose: () => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
}

function Prop({
  name,
  value,
  mono,
  copy,
  warn,
}: {
  name: string;
  value: React.ReactNode;
  mono?: boolean;
  copy?: string;
  warn?: string;
}) {
  return (
    <div className="prop">
      <span className="key">{name}</span>
      <span className={`value${mono ? " mono" : ""}`}>
        {value}
        {warn && <div className="warn">{warn}</div>}
      </span>
      {copy !== undefined ? (
        <Tooltip content={`Copy ${name.toLowerCase()}`} relationship="label">
          <Button
            className="copy"
            size="small"
            appearance="subtle"
            icon={<Copy16Regular />}
            onClick={() => navigator.clipboard.writeText(copy)}
          />
        </Tooltip>
      ) : (
        <span />
      )}
    </div>
  );
}

function secondsApart(a: string | null, b: string | null): number | null {
  if (!a || !b) return null;
  return Math.abs(Date.parse(a) - Date.parse(b)) / 1000;
}

function EntryProperties({ disk, volume, entry: listed, volumeInfo, notify }: Extract<PropertiesTarget, { kind: "entry" }> & {
  notify: Props["notify"];
}) {
  // Listings carry the indexed fields; the single-entry endpoint adds details read from the volume
  // (the NTFS valid data length). Show the listed entry at once and merge the details when they come.
  const [details, setDetails] = useState<Entry | null>(null);
  useEffect(() => {
    let current = true;
    setDetails(null);
    if (listed.kind === "file") {
      api
        .entry(disk, volume, listed.path, listed.ref)
        .then((e) => current && setDetails(e))
        .catch(() => undefined); // details are optional
    }
    return () => {
      current = false;
    };
  }, [disk, volume, listed.path, listed.ref, listed.kind]);
  const entry: Entry = details && details.ref === listed.ref ? { ...listed, ...details } : listed;
  const ntfs = volumeInfo?.fs_type === "ntfs";
  const refLabel = ntfs ? "MFT record (segment)" : "Inode";
  const streams = Object.entries(entry.streams ?? {});
  // A $STANDARD_INFORMATION time earlier than its $FILE_NAME twin is common on clean systems (setup,
  // servicing, copies and moves rewrite $FILE_NAME times): 92% of entries on a stock Windows Server
  // 2019 volume. Flag it only together with a whole-second SI time, which many timestomping tools
  // leave behind (212 entries on the same volume). See docs/research-log.md.
  const wholeSecond = (iso: string) => /\.0+(Z|[+-]|$)|:\d\d(Z|[+-]|$)/.test(iso);
  const stomp = (si: string | null, fn: string | null) =>
    si && fn && Date.parse(si) < Date.parse(fn) && (secondsApart(si, fn) ?? 0) > 1 && wholeSecond(si)
      ? "Whole-second time earlier than the $FILE_NAME time: check for timestomping"
      : undefined;
  const time = (iso: string | null) => <span className="mono">{formatTimeFull(iso)}</span>;
  return (
    <>
      <div className="prop-section">General</div>
      <Prop name="Name" value={displayName(entry.name) || "/"} copy={entry.name} />
      <Prop name="Path" value={printable(entry.path)} mono copy={entry.path} />
      <Prop name="Kind" value={kindLabel(entry)} />
      {entry.kind !== "dir" && (
        <Prop
          name="Size"
          value={entry.size === null ? "unknown" : `${formatBytes(entry.size)} (${formatCount(entry.size)} bytes)`}
        />
      )}
      <Prop
        name="Deleted"
        value={entry.deleted ? "Yes: recovered from filesystem metadata; contents may be overwritten" : "No"}
      />
      <Prop name={refLabel} value={entry.ref ?? "—"} mono copy={entry.ref === null ? undefined : String(entry.ref)} />
      {entry.link && <Prop name="Link target" value={entry.link} mono copy={entry.link} />}
      {entry.attributes && entry.attributes.length > 0 && (
        <Prop
          name="Attributes"
          value={entry.attributes.join(", ")}
          warn={
            entry.attributes.includes("encrypted (EFS)")
              ? "EFS-encrypted: exports contain ciphertext and the $EFS key blobs, not the plain contents"
              : undefined
          }
        />
      )}
      {entry.reparse && <Prop name="Reparse point" value={entry.reparse} mono />}
      {entry.valid_data_length !== null && entry.valid_data_length !== undefined && (
        <Prop
          name="Valid data length"
          value={`${formatCount(entry.valid_data_length)} bytes`}
          warn="Bytes past the valid data length read as zeros, as on Windows. The clusters there may hold older data (cdexp cat --raw)."
        />
      )}
      <Prop name="Disk" value={disk} />
      <Prop name="Volume" value={volumeInfo ? `${volume} (${fsLabel(volumeInfo.fs_type)})` : volume} />

      <div className="prop-section">{ntfs ? "Timestamps ($STANDARD_INFORMATION, UTC)" : "Timestamps (UTC)"}</div>
      <Prop name="Created" value={time(entry.btime)} warn={ntfs ? stomp(entry.btime, entry.fn_btime) : undefined} />
      <Prop name="Modified" value={time(entry.mtime)} warn={ntfs ? stomp(entry.mtime, entry.fn_mtime) : undefined} />
      <Prop name={ntfs ? "MFT entry changed" : "Metadata changed"} value={time(entry.ctime)} />
      <Prop name="Accessed" value={time(entry.atime)} />

      {(entry.fn_btime || entry.fn_mtime) && (
        <>
          <div className="prop-section">$FILE_NAME timestamps (UTC)</div>
          <Prop name="$FILE_NAME created" value={time(entry.fn_btime)} />
          <Prop name="$FILE_NAME modified" value={time(entry.fn_mtime)} />
        </>
      )}

      {streams.length > 0 && (
        <>
          <div className="prop-section">Alternate data streams</div>
          {streams.map(([name, size]) => (
            <div className="prop" key={name}>
              <span className="key">:{name}</span>
              <span className="value mono">{formatBytes(size)}</span>
              <Tooltip content={`Download stream :${name}`} relationship="label">
                <Button
                  size="small"
                  appearance="subtle"
                  icon={<ArrowDownload16Regular />}
                  onClick={() =>
                    startDownload(disk, volume, entry, name).catch((e) =>
                      notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error"),
                    )
                  }
                />
              </Tooltip>
            </div>
          ))}
        </>
      )}
    </>
  );
}

function DiskProperties({ info }: { info: DiskInfo }) {
  return (
    <>
      <div className="prop-section">Disk</div>
      <Prop name="Name" value={info.name} copy={info.name} />
      <Prop name="Source" value={info.description} mono />
      <Prop name="Size" value={`${formatBytes(info.size)} (${formatCount(info.size)} bytes)`} />
      <Prop name="VHD" value={info.vhd ? `${info.vhd.type}, ${formatBytes(info.vhd.size)}` : "No footer (raw image)"} />
      {info.written_bytes !== null && (
        <Prop
          name="Written"
          value={`${formatBytes(info.written_bytes)} (${((100 * info.written_bytes) / info.size).toFixed(1)}%) in ${formatCount(
            info.page_ranges ?? 0,
          )} page ranges`}
        />
      )}
      <div className="prop-section">Volumes</div>
      {info.volumes.map((v) => (
        <Prop
          key={v.label}
          name={`Volume ${v.label}`}
          value={`${fsLabel(v.fs_type)}, ${formatBytes(v.size)}, ${v.description}${v.indexed ? ", indexed" : ""}`}
        />
      ))}
    </>
  );
}

export function PropertiesPane({ target, width, onClose, notify }: Props) {
  return (
    <aside className="properties" style={{ width }} aria-label="Properties">
      <div className="pane-header">
        Properties
        <span className="spacer" />
        <Tooltip content="Close properties" relationship="label">
          <Button size="small" appearance="subtle" icon={<Dismiss20Regular />} onClick={onClose} />
        </Tooltip>
      </div>
      <div className="content">
        {target?.kind === "entry" ? (
          <EntryProperties {...target} notify={notify} />
        ) : target?.kind === "disk" ? (
          <DiskProperties info={target.info} />
        ) : (
          <p style={{ color: "var(--colorNeutralForeground3)" }}>Select an item to see its properties.</p>
        )}
      </div>
    </aside>
  );
}
