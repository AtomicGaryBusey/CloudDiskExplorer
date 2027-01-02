import { Button, Checkbox, Input, Radio, RadioGroup, Select, Tooltip } from "@fluentui/react-components";
import { ArrowDownload16Regular, Copy16Regular, Dismiss20Regular, Warning16Regular } from "@fluentui/react-icons";
import type React from "react";
import { useEffect, useState } from "react";
import { api, startDownload, type DownloadVariant, type DiskInfo, type Entry, type GuidInfo, type NtfsDetails, type VolumeInfo } from "./api";
import { displayName, exactSize, formatBytes, formatCount, formatTimeFull, fsLabel, kindLabel, printable, streamNoun } from "./format";
import { PathText } from "./PathText";

/** Whether a file's valid data ends before its size, both known: compared as exact integers (D-803), never as text. */
function validShort(valid: number | string | null | undefined, size: number | string | null | undefined): boolean {
  const v = exactSize(valid);
  const n = exactSize(size);
  return v !== null && n !== null && v < n;
}

export type PropertiesTarget =
  | { kind: "entry"; disk: string; volume: string; entry: Entry; volumeInfo?: VolumeInfo }
  | { kind: "disk"; info: DiskInfo }
  | null;

interface Props {
  target: PropertiesTarget;
  width: number;
  onClose: () => void;
  notify: (message: string, intent?: "success" | "error" | "info") => void;
  /** The volume's zone of record was set or cleared: the listing's times change with it. */
  onZoneChanged: () => void;
  /** The character set of a volume's old names was set or cleared: its index is no longer used. */
  onEncodingChanged: (disk: string) => void;
}

/** Rows for a file's extended attributes: Linux allows thousands. */
const XATTRS_SHOWN = 50;

function Prop({
  name,
  value,
  mono,
  prose,
  copy,
  warn,
}: {
  name: string;
  value: React.ReactNode;
  mono?: boolean;
  prose?: boolean;
  copy?: string;
  warn?: string;
}) {
  return (
    <div className="prop">
      <span className="key">{name}</span>
      <span className={`value${mono ? " mono" : ""}${prose ? " prose" : ""}`}>
        {value}
        {warn && <div className="warn"><Warning16Regular className="warn-icon" aria-label="Warning" />{warn}</div>}
      </span>
      {copy !== undefined ? (
        <span className="copy-buttons">
          {/* The copy is the text shown: escaped as the CLI prints it and accepts it back, so a name holding a line
              break, an escape sequence or a bidi override cannot turn into something else where it is pasted. */}
          <Tooltip content={`Copy ${name.toLowerCase()} as shown (escaped, as cdexp prints and accepts it)`} relationship="label">
            <Button
              className="copy"
              size="small"
              appearance="subtle"
              icon={<Copy16Regular />}
              onClick={() => navigator.clipboard.writeText(printable(copy))}
            />
          </Tooltip>
          {printable(copy) !== copy && (
            <Tooltip
              content={`Copy the exact characters of the ${name.toLowerCase()}, control and invisible characters included. Paste them only where they cannot run as a command.`}
              relationship="label"
            >
              <Button className="copy" size="small" appearance="subtle" onClick={() => navigator.clipboard.writeText(copy)}>
                raw
              </Button>
            </Tooltip>
          )}
        </span>
      ) : (
        <span />
      )}
    </div>
  );
}

/** Another deleted entry claims some of this one's clusters, in cdexp stat's words (cli.py, _shared_said). */
function SharedClusters({ state, stream }: {
  state: { shared_with?: string; shared_same_time?: boolean; shared_unchecked?: boolean }; stream?: string;
}) {
  if (!state.shared_with) {
    return state.shared_unchecked ? (
      <Prop
        name="Clusters also claimed by"
        value="not known"
        warn="The volume has more deleted entries than cdexp compares, so these contents may be another deleted file's"
      />
    ) : null;
  }
  return (
    <Prop
      name={stream ? `${printable(stream)}: clusters also claimed by` : "Clusters also claimed by"}
      value={printable(state.shared_with)}
      mono
      warn={state.shared_same_time
        ? "Deleted too, with the same first cluster and time created: an earlier name of this file, or another file, whose contents these may be"
        : "Deleted too: one was written over the other, so these contents may be that one's"}
    />
  );
}

/** What is left of a deleted ext inode, or of a deleted name in a folder's directory blocks. */
function ExtRecovery({ found }: { found: NonNullable<Entry["ext_recovery"]> }) {
  // a small number in dtime is the next orphan inode's, not a time
  const deleted = found.dtime !== null && found.dtime > 100_000_000 ? new Date(found.dtime * 1000).toISOString() : null;
  return (
    <>
      {found.inode !== null && <Prop name="Inode it named" value={found.inode} mono />}
      {found.uid !== null && <Prop name="Owner in the inode" value={`uid ${found.uid}, gid ${found.gid}`} />}
      {found.mode !== null && <Prop name="Mode in the inode" value={found.mode} mono />}
      {found.links !== null && <Prop name="Links in the inode" value={found.links} mono />}
      {deleted && <Prop name="Inode deleted" value={formatTimeFull(deleted, 0)} mono />}
      {found.block !== null && <Prop name="Name found at" value={`byte ${found.offset_in_block} of directory block ${found.block}`} />}
    </>
  );
}

function secondsApart(a: string | null, b: string | null): number | null {
  if (!a || !b) return null;
  return Math.abs(Date.parse(a) - Date.parse(b)) / 1000;
}

/** The zone of record, with a control to set it as `cdexp zone` does: for this volume or every volume of the disk,
 *  remembered or for this session only; an empty zone clears the examiner's, leaving what the evidence says. */
function ZoneEditor({ disk, volume, shown, notify, onChanged }: {
  disk: string; volume: string; shown: string; notify: Props["notify"]; onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [scope, setScope] = useState<"volume" | "disk">("volume");
  const [save, setSave] = useState(true);
  const [busy, setBusy] = useState(false);
  const apply = async (zone: string | null) => {
    setBusy(true);
    try {
      await api.setZone(disk, scope === "volume" ? volume : null, zone, save);
      notify(zone ? `Zone of record set to ${zone}${save ? "" : " for this session"}; refresh a folder to see its times on it`
                  : "The examiner's zone cleared; the evidence's own is used again", "success");
      setOpen(false);
      onChanged();
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
    } finally {
      setBusy(false);
    }
  };
  if (!open) {
    return (
      <>
        {shown}{" "}
        <Button size="small" appearance="subtle" onClick={() => setOpen(true)}>Set zone…</Button>
      </>
    );
  }
  return (
    <div className="zone-editor">
      <div>{shown}</div>
      <Input className="mono" size="small" value={text} placeholder="America/Chicago, UTC-05:00 or UTC"
             aria-label="Zone (cdexp zone ZONE)" onChange={(_, d) => setText(d.value)} />
      <RadioGroup value={scope} onChange={(_, d) => setScope(d.value as "volume" | "disk")}>
        <Radio value="volume" label="This volume" />
        <Radio value="disk" label="Every volume of the disk" />
      </RadioGroup>
      <Checkbox checked={save} onChange={(_, d) => setSave(!!d.checked)} label="Remember it (otherwise this session only)" />
      <div>
        <Button size="small" appearance="primary" disabled={busy || !text.trim()} onClick={() => apply(text.trim())}>Set</Button>{" "}
        <Button size="small" disabled={busy} onClick={() => apply(null)}>Clear the examiner's zone</Button>{" "}
        <Button size="small" appearance="subtle" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </div>
  );
}

/** File systems with names that are only bytes in some code page. */
const OLD_NAMES = ["fat", "archive", "iso9660"];

/** The character set that a volume's old names are read in, with a control to set it as `cdexp encoding` does. */
function EncodingEditor({ disk, volume, notify, onChanged }: {
  disk: string; volume: string; notify: Props["notify"]; onChanged: (disk: string) => void;
}) {
  const [known, setKnown] = useState<Awaited<ReturnType<typeof api.encoding>> | null>(null);
  const [failed, setFailed] = useState("");
  const [open, setOpen] = useState(false);
  const [chosen, setChosen] = useState("");
  const [scope, setScope] = useState<"volume" | "disk">("volume");
  const [save, setSave] = useState(true);
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);
  useEffect(() => {
    let stale = false;
    setFailed("");
    api.encoding(disk, volume).then(
      (d) => { if (!stale) { setKnown(d); setChosen(d.encoding ?? ""); } },
      (e) => { if (!stale) setFailed(e instanceof Error ? e.message : String(e)); });
    return () => { stale = true; };
  }, [disk, volume, reload]);
  const apply = async (encoding: string | null) => {
    setBusy(true);
    try {
      await api.setEncoding(disk, scope === "volume" ? volume : null, encoding, save);
      notify(encoding ? `Old names are read as ${encoding}${save ? "" : " for this session"}. Build the index again to see them`
                      : "The character set is cleared. Build the index again to see the names as before", "success");
      setOpen(false);
      setReload((n) => n + 1);
      onChanged(disk);
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "error");
    } finally {
      setBusy(false);
    }
  };
  if (failed) return <>Could not be read: {printable(failed)}</>;
  if (!known) return <>…</>;
  const set = known.encodings.find((c) => c.name === known.encoding);
  const shown = known.encoding ? `${known.encoding}${set ? ` (${set.label})` : ""}, set by the examiner` : "None set";
  if (!open) {
    return (
      <>
        {shown}{" "}
        <Button size="small" appearance="subtle" onClick={() => setOpen(true)}>Set character set…</Button>
      </>
    );
  }
  return (
    <div className="zone-editor">
      <div>{shown}</div>
      <Select size="small" value={chosen} aria-label="Character set of old names" onChange={(_, d) => setChosen(d.value)}>
        <option value="">Choose…</option>
        {known.encoding && !set && <option value={known.encoding}>{known.encoding}</option>}
        {known.encodings.map((c) => <option key={c.name} value={c.name}>{`${c.label} (${c.name})`}</option>)}
      </Select>
      <RadioGroup value={scope} onChange={(_, d) => setScope(d.value as "volume" | "disk")}>
        <Radio value="volume" label="This volume" />
        <Radio value="disk" label="Every volume of the disk" />
      </RadioGroup>
      <Checkbox checked={save} onChange={(_, d) => setSave(!!d.checked)} label="Remember it (otherwise this session only)" />
      <div>
        <Button size="small" appearance="primary" disabled={busy || !chosen} onClick={() => apply(chosen)}>Set</Button>{" "}
        <Button size="small" disabled={busy} onClick={() => apply(null)}>Clear the character set</Button>{" "}
        <Button size="small" appearance="subtle" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </div>
  );
}

function EntryProperties({ disk, volume, entry: listed, volumeInfo, notify, onZoneChanged }: Extract<PropertiesTarget, { kind: "entry" }> & {
  notify: Props["notify"];
} & { onZoneChanged: () => void }) {
  // Listings carry the indexed fields; the single-entry endpoint adds details read from the volume
  // (the NTFS valid data length). Show the listed entry at once and merge the details when they come.
  const [details, setDetails] = useState<Entry | null>(null);
  const [reload, setReload] = useState(0);     // bumped after the zone of record changes: the times are read again
  useEffect(() => {
    let current = true;
    setDetails(null);
    if (listed.kind === "file" || listed.kind === "dir") {
      api
        .entry(disk, volume, listed.path, listed.ref, listed.deleted)
        .then((e) => current && setDetails(e))
        .catch(() => undefined); // details are optional
    }
    return () => {
      current = false;
    };
  }, [disk, volume, listed.path, listed.ref, listed.deleted, listed.kind, reload]);
  const entry: Entry = details && details.ref === listed.ref ? { ...listed, ...details } : listed;
  const ntfs = volumeInfo?.fs_type === "ntfs";
  const refs = volumeInfo?.fs_type === "refs";
  const archived = volumeInfo?.fs_type === "archive";
  // attributes hold the POSIX mode (HFS+, APFS and the other Unix file systems: the server words it "mode ...")
  const posixMode = entry.attributes?.length === 1 && entry.attributes[0].startsWith("mode ");
  const fat = volumeInfo?.fs_type === "fat" || volumeInfo?.fs_type === "exfat";   // ref: the directory entry's offset
  const refLabel = ntfs ? "MFT record (segment)" : refs ? "File ID (directory:file)" : archived ? "Archive reference"
    : fat ? "Directory entry (byte offset)" : "Inode";
  // ReFS: the index packs the 128-bit file ID as (directory object ID << 32) | ordinal; @N uses that number.
  const refText = (ref: number | string) => {
    const n = BigInt(ref);   // exact for both forms the server sends
    return refs ? `0x${(n >> 32n).toString(16)}:0x${(n & 0xffffffffn).toString(16)}  (@${ref})` : String(ref);
  };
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
  // APFS: no API sets a name's date_added, so a forged creation time stays earlier than it. On a macOS 27 Data volume
  // in ordinary use 10,407 files have a whole-second birth over a minute before they were added (installers and
  // archives keep their files' times), 69 of them under /Users; every forged one tested did. See docs/research-log.md.
  const apfsStomp = (birth: string | null, added: string | null | undefined) =>
    birth && added && wholeSecond(birth) && Date.parse(added) - Date.parse(birth) > 60_000
      ? "Whole-second creation time well before the file was added to this folder: check for timestomping " +
        "(installers and archives also keep old times)"
      : undefined;
  // Whole seconds or milliseconds are worth noting (forgery tools often write them, and so do
  // package extractors: see docs/findings/ntfs-timestamps-on-real-systems.md).
  const precisionNote = (iso: string | null | undefined) => {
    const digits = iso?.match(/\.(\d+)/)?.[1] ?? (iso ? "" : null);
    if (digits === null) return "";
    const padded = digits.padEnd(9, "0");
    return /^0+$/.test(padded) ? "  (whole second)" : /^\d{3}0{6}$/.test(padded) ? "  (whole millisecond)" : "";
  };
  // exFAT records the writer's UTC offset with each time; without one the time is the writer's local time.
  const zoneNote = (which: "btime" | "mtime" | "atime", iso: string | null | undefined) => {
    if (entry.local_times && iso) return "The writer's local time: FAT records no zone, shown as if UTC";
    const offsets = entry.utc_offsets;
    if (!offsets || !iso) return "";
    const minutes = offsets[which];
    if (minutes === null) return "No UTC offset recorded: the writer's local time, shown as if UTC";
    const sign = minutes < 0 ? "-" : "+";
    const abs = Math.abs(minutes);
    const text = minutes === 0 ? "UTC" : `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, "0")}:${String(abs % 60).padStart(2, "0")}`;
    return `Written at ${text}`;
  };
  // Each time on two clocks (entry.times, from the zone of record): UTC, and local with its offset.
  const time = (iso: string | null | undefined, which?: "btime" | "mtime" | "atime", key?: "btime" | "mtime" | "ctime" | "atime") => {
    const both = key ? entry.times?.[key] : undefined;
    return (
    <span className="mono">
      {both ? (both.utc ? formatTimeFull(both.utc, volumeInfo?.fs_type === "apfs" ? 9 : 7) : "UTC unknown")
            : formatTimeFull(iso ?? null, volumeInfo?.fs_type === "apfs" ? 9 : 7)}
      {both?.local && (
        <span className="zone-note">
          Local {both.local}
          {both.basis === "recorded" ? " (recorded by the volume)" : ""}
          {both.basis?.startsWith("recorded by macOS") ? " (recorded by macOS with the sign inverted; corrected)" : ""}
        </span>
      )}
      {both?.note && <span className="zone-note">{both.note}</span>}
      {both?.flag && (
        <span className="time-flag">
          <Warning16Regular className="warn-icon" aria-label="Warning" />
          {both.flag.charAt(0).toUpperCase() + both.flag.slice(1)}
        </span>
      )}
      {(ntfs || volumeInfo?.fs_type === "apfs") && precisionNote(iso) && <span className="time-note">{precisionNote(iso)}</span>}
      {which && !both && zoneNote(which, iso) && <span className="zone-note">{zoneNote(which, iso)}</span>}
    </span>
    );
  };
  return (
    <>
      <div className="prop-section">General</div>
      <Prop name="Name" value={displayName(entry.name) || "/"} copy={entry.name} />
      <Prop name="Path" value={<PathText path={printable(entry.path)} />} mono copy={entry.path} />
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
      <Prop name={refLabel} value={entry.ref === null ? "—" : refText(entry.ref)} mono copy={entry.ref === null ? undefined : String(entry.ref)} />
      {entry.ntfs?.sequence !== undefined && (
        <Prop
          name="Sequence number"
          value={entry.ntfs.sequence}
          mono
          warn={
            entry.deleted && entry.ntfs.in_use
              ? "The MFT record now holds another file"
              : undefined
          }
        />
      )}
      {entry.kind === "file" && entry.file_type !== undefined && (
        <Prop
          name="File type"
          value={entry.file_type ?? "Not recognized"}
          warn={entry.type_mismatch ? entry.type_mismatch.charAt(0).toUpperCase() + entry.type_mismatch.slice(1) : undefined}
        />
      )}
      {(entry.folder_classes ?? []).map((c) => (
        <Prop key={`folder-class-${c.key}`} name="Shows its folder as"
              value={`${c.name ?? "A CLSID cdexp has no name for"} (${c.key} {${c.clsid}})`} prose />
      ))}
      {(entry.never_read ?? []).map((gap) => (
        <Prop key={`never-read-${gap.stream}`} name={gap.stream ? `Never read (${printable(gap.stream)})` : "Never read"}
          value={gap.bytes === null ? "Not known" : `${formatCount(gap.bytes)} bytes`} warn={gap.said} />
      ))}
      {entry.entry_note && <Prop name="Note" value={entry.entry_note} prose />}
      {entry.recovery_note && <Prop name="Recovered" value={entry.recovery_note} prose />}
      {(entry.attribute_history ?? []).map((h, i) => (
        <Prop key={`attr-history-${i}`} name="Earlier attribute"
              value={`${printable(h.name ?? "?")}=${printable(h.value ?? "?")} (${h.state})`} prose />
      ))}
      {entry.fat_recovery && (
        <>
          <Prop name="8.3 name" value={printable(entry.fat_recovery.short_name ?? "")} mono />
          <Prop name="Name from" value={`${entry.fat_recovery.name_from}; long name entries: ${entry.fat_recovery.long_name}`} prose />
          <Prop
            name="First cluster"
            value={
              entry.fat_recovery.cluster === null
                ? `Unknown: one of ${(entry.fat_recovery.cluster_candidates ?? []).join(", ")}`
                : (entry.fat_recovery.cluster_candidates ?? []).length > 1
                  ? `${entry.fat_recovery.cluster}, inferred (of ${(entry.fat_recovery.cluster_candidates ?? []).join(", ")})`
                  : String(entry.fat_recovery.cluster)
            }
            mono
            warn={
              entry.fat_recovery.cluster_from && entry.fat_recovery.cluster === null
                ? "The high 16 bits of the first cluster are 0, as Windows leaves them when it deletes on FAT32"
                : entry.fat_recovery.cluster_from?.startsWith("inferred")
                  ? `The high 16 bits of the first cluster are 0, as Windows leaves them when it deletes on FAT32; ${entry.fat_recovery.cluster_from}`
                  : undefined
            }
          />
          {entry.kind === "file" && entry.fat_recovery.contents !== "empty" && (
            <Prop
              name="Contents"
              prose
              value={
                entry.fat_recovery.contents === "contiguous and free"
                  ? "Read as one contiguous run from the first cluster (all its clusters are free)"
                  : `Not readable: ${entry.fat_recovery.contents}`
              }
              warn={
                entry.fat_recovery.contents === "contiguous and free"
                  ? "The FAT chain was freed: a fragmented file is wrong after its first fragment, and so is one written over by a file deleted since."
                  : undefined
              }
            />
          )}
          <SharedClusters state={entry.fat_recovery} />
        </>
      )}
      {entry.exfat_recovery && (
        <>
          <Prop name="First cluster" value={entry.exfat_recovery.cluster ?? "None recorded"} mono />
          <Prop
            name="Contents"
            prose
            value={
              (entry.exfat_recovery.contents === "contiguous and free"
                ? "Read as one contiguous run from the first cluster (all its clusters are free)"
                : printable(entry.exfat_recovery.contents)) +
              (entry.exfat_recovery.now_at ? `; a live directory starts there now: ${printable(entry.exfat_recovery.now_at)}` : "")
            }
          />
          <SharedClusters state={entry.exfat_recovery} />
        </>
      )}
      {entry.carved && <Prop name="Read from" value={printable(entry.carved)} prose />}
      {entry.ext_recovery && <ExtRecovery found={entry.ext_recovery} />}
      {entry.xfs_recovery && (
        <>
          <Prop name="Inode it named" mono
                value={entry.xfs_recovery.inode ?? (entry.xfs_recovery.inode_low32 === null ? "Not left"
                  : `Its low 32 bits only: ${entry.xfs_recovery.inode_low32}`)} />
          {entry.xfs_recovery.offset_in_directory !== null && (
            <Prop name="Entry at" value={`byte ${entry.xfs_recovery.offset_in_directory} of the folder's directory data`} />
          )}
        </>
      )}
      {entry.udf_recovery && entry.udf_recovery.entry_offset !== null && (
        <Prop name="File Entry at" value={`byte ${entry.udf_recovery.entry_offset}${entry.udf_recovery.unique_id !== null ? `, unique ID ${entry.udf_recovery.unique_id}` : ""}`} mono />
      )}
      {entry.owner ? (
        <>
          <Prop name="Owner" value={`${printable(entry.owner.user ?? "no name")} (uid ${entry.owner.uid}), group ${printable(entry.owner.group ?? "no name")} (gid ${entry.owner.gid})`} />
          <Prop name="Permissions" value={`${entry.owner.permissions} (${entry.owner.mode})`} mono />
          <Prop name="Links" value={entry.owner.links} mono />
          {entry.owner.dtime && <Prop name="Inode deleted" value={formatTimeFull(entry.owner.dtime, 0)} mono />}
        </>
      ) : (
        entry.unix_owner && <Prop name="Owner" value={`uid ${entry.unix_owner.uid}, gid ${entry.unix_owner.gid}`} />
      )}
      {entry.mac_name !== undefined && <Prop name="Name on a Mac" value={printable(entry.mac_name)} />}
      {entry.mac_link !== undefined && <Prop name="Link kept as a file" value={`-> ${printable(entry.mac_link)}`} />}
      {entry.xattrs && (
        <Prop
          name="Extended attributes"
          value={formatCount(entry.xattrs.attributes.length) +
            (entry.xattrs.attributes.length > XATTRS_SHOWN ? ` (the first ${XATTRS_SHOWN} here; cdexp stat lists all)` : "")}
          warn={entry.xattrs.problems.length ? printable(entry.xattrs.problems.join(". ")) : undefined}
        />
      )}
      {entry.xattrs?.attributes.slice(0, XATTRS_SHOWN).map((a, i) => (
        <Prop
          key={i}
          name={printable(a.name)}
          value={`${printable(a.meaning ?? a.preview ?? "Not read")} (${formatCount(a.size)} bytes, ${a.where})`}
          mono
        />
      ))}
      {entry.ntfs_recovery && (
        <Prop
          name="Contents"
          prose
          value={`${entry.ntfs_recovery.in_use_now} of ${entry.ntfs_recovery.clusters} clusters in use again`}
          warn={!entry.ntfs_recovery.contents.startsWith("free now:") ? `Deleted: ${entry.ntfs_recovery.contents}` : undefined}
        />
      )}
      {Object.entries(entry.clusters_shared_with ?? {}).map(([stream, path]) => (
        <SharedClusters key={stream} state={{ shared_with: path }} stream={stream} />
      ))}
      {entry.link && <Prop name="Link target" value={printable(entry.link)} mono copy={entry.link} />}
      {entry.mac_flags && entry.mac_flags.length > 0 && <Prop name="Flags" value={entry.mac_flags.join(", ")} />}
      {entry.attributes && entry.attributes.length > 0 && (
        <Prop
          name={posixMode ? "Mode" : "Attributes"}
          value={posixMode ? entry.attributes.join(", ").replace(/^mode /, "") : entry.attributes.join(", ")}
          mono={posixMode}
          warn={
            entry.attributes.includes("encrypted (EFS)")
              ? "EFS-encrypted: exports contain ciphertext and the $EFS key blobs, not the plain contents"
              : undefined
          }
        />
      )}
      {entry.reparse && <Prop name="Reparse point" value={entry.reparse} mono />}
      {entry.refs && entry.refs.shared_clusters > 0 && (
        <Prop
          name="Shared clusters"
          value={`${formatCount(entry.refs.shared_clusters)} of ${formatCount(entry.refs.clusters)}: other files point at the same clusters (block clone or deduplication)`}
        />
      )}
      {entry.refs?.data && (
        <Prop
          name="Data"
          prose
          value={entry.refs.data.charAt(0).toUpperCase() + entry.refs.data.split(":")[0].slice(1)}
          warn={entry.refs.data.slice(entry.refs.data.indexOf(":") + 2)}
        />
      )}
      {entry.archive && entry.archive.length > 0 && (
        <>
          <div className="prop-section">Archive</div>
          {entry.archive.map(([label, value]) => (
            <Prop
              key={label}
              name={label.charAt(0).toUpperCase() + label.slice(1)}
              value={printable(value)}
              mono={label === "CRC-32" || label === "stored name" || label === "mode"}
              warn={label === "encrypted" ? "Encrypted: listed, not decrypted" : undefined}
            />
          ))}
        </>
      )}
      {entry.valid_data_length !== null && entry.valid_data_length !== undefined && (
        <Prop
          name="Valid data length"
          value={`${formatCount(entry.valid_data_length)} bytes`}
          warn="Bytes past the valid data length read as zeros, as on Windows. The clusters there may hold older data (cdexp cat --raw)."
        />
      )}
      {entry.dedup && "error" in entry.dedup && (
        <Prop name="Deduplication" value="Contents not readable" warn={entry.dedup.error} />
      )}
      {entry.dedup && "store" in entry.dedup && (
        <Prop name="Deduplication" value={`${formatCount(entry.dedup.chunks)} chunks in chunk store ${entry.dedup.store}`} mono />
      )}
      {entry.dedup && "recalled" in entry.dedup && entry.dedup.recalled.length > 0 && (
        <Prop
          name="Recalled"
          value={`${formatCount(entry.dedup.recalled_bytes)} bytes in ${formatCount(entry.dedup.recalled_ranges)} range(s): ${entry.dedup.recalled
            .map(([a, b]) => `${a}-${b}`)
            .join(", ")}${entry.dedup.recalled_ranges > entry.dedup.recalled.length ? ", ..." : ""}`}
          warn="Written to since it was optimized. The chunk store keeps these ranges as they were before (cdexp cat --before-recall)."
        />
      )}
      {ntfs && (entry.kind === "file" || entry.kind === "dir") && entry.ref !== null && !entry.stream && (
        <div className="prop-actions" style={{ display: "flex", flexWrap: "wrap", gap: 4, padding: "6px 0" }}>
          {(
            [
              ...(entry.kind === "file"
                ? [["slack", "Download file slack", "cdexp cat --slack: from the end of the file to the end of its last cluster"]]
                : []),
              ["record-slack", "Download MFT record slack", "cdexp cat --record-slack: the bytes after the end of the MFT record"],
              ...(entry.kind === "dir" && entry.ntfs?.dir_data !== undefined
                ? [["dir-data", "Download the hidden $DATA", "cdexp cat 'DIR::$DATA': the directory's unnamed $DATA attribute"]]
                : []),
              ...(validShort(entry.valid_data_length, entry.size)
                ? [["raw", "Download raw (past valid data length)", "cdexp cat --raw: the clusters past the valid data length as stored on disk"]]
                : []),
              ...(entry.dedup && "recalled" in entry.dedup && entry.dedup.recalled.length > 0
                ? [["before-recall", "Download before recall", "cdexp cat --before-recall: the file as the chunk store holds it, before it was last written to"]]
                : []),
            ] as [DownloadVariant, string, string][]
          ).map(([variant, label, hint]) => (
            <Tooltip key={variant} content={hint} relationship="description">
              <Button
                size="small"
                icon={<ArrowDownload16Regular />}
                onClick={() =>
                  startDownload(disk, volume, entry, "", variant).catch((e) =>
                    notify(`Download failed: ${e instanceof Error ? e.message : e}`, "error"),
                  )
                }
              >
                {label}
              </Button>
            </Tooltip>
          ))}
        </div>
      )}
      <Prop name="Disk" value={printable(disk)} />
      <Prop name="Volume" value={volumeInfo ? `${printable(volume)} (${fsLabel(volumeInfo.fs_type)})` : printable(volume)} />
      {entry.on && <Prop name="On" value={printable(entry.on)} />}

      {entry.ntfs && Object.keys(entry.ntfs).some((k) => !["time_pattern", "fn_dos", "sequence", "in_use"].includes(k)) && (
        <NtfsSection info={entry.ntfs} />
      )}

      <div className="prop-section">{ntfs ? "Timestamps ($STANDARD_INFORMATION)" : "Timestamps"}</div>
      {entry.times && (
        <Prop
          name="Zone"
          prose
          value={
            <ZoneEditor disk={disk} volume={volume} notify={notify} onChanged={() => { setReload((n) => n + 1); onZoneChanged(); }}
                        shown={entry.zone ? `${entry.zone.name} (${entry.zone.source})` : "None set or found"} />
          }
          warn={!entry.zone && entry.local_times ? "FAT records the writer's local time with no zone: UTC is unknown until a zone is set" : undefined}
        />
      )}
      <Prop name="Created" value={time(entry.btime, "btime", "btime")}
            warn={ntfs ? stomp(entry.btime, entry.fn_btime) : apfsStomp(entry.btime, entry.added)} />
      <Prop name="Modified" value={time(entry.mtime, "mtime", "mtime")} warn={ntfs ? stomp(entry.mtime, entry.fn_mtime) : undefined} />
      <Prop name={ntfs ? "MFT entry changed" : "Metadata changed"} value={time(entry.ctime, undefined, "ctime")} />
      <Prop name="Accessed" value={time(entry.atime, "atime", "atime")} />
      {entry.added && <Prop name="Added to folder" value={time(entry.added)} />}

      {(entry.fn_btime || entry.fn_mtime) && (
        <>
          <div className="prop-section">$FILE_NAME timestamps (UTC)</div>
          <Prop name="$FILE_NAME created" value={time(entry.fn_btime)} />
          <Prop name="$FILE_NAME modified" value={time(entry.fn_mtime)} />
          {entry.fn_ctime !== undefined && <Prop name="$FILE_NAME changed" value={time(entry.fn_ctime)} />}
          {entry.fn_atime !== undefined && <Prop name="$FILE_NAME accessed" value={time(entry.fn_atime)} />}
          {entry.ntfs?.fn_dos?.map((value, i) => (
            <Prop key={i} name={`$FILE_NAME (8.3 name) ${["created", "modified", "changed", "accessed"][i]}`} value={time(value)} />
          ))}
          {entry.ntfs?.time_pattern && (
            <Prop
              name="Time pattern"
              value={entry.ntfs.time_pattern}
              mono
              copy={entry.ntfs.time_pattern}
              warn={undefined}
            />
          )}
        </>
      )}

      {streams.length > 0 && (
        <>
          <div className="prop-section">{streamNoun(volumeInfo?.fs_type).replace(/^./, (c) => c.toUpperCase())}</div>
          {streams.map(([name, size]) => (
            <div className="prop" key={name}>
              <span className="key">:{printable(name)}</span>
              <span className="value mono">{formatBytes(size)}</span>
              <Tooltip content={`Download stream :${printable(name)}`} relationship="label">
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

const ID_LABELS = {
  object_id: "Object ID",
  birth_volume_id: "Birth volume ID",
  birth_object_id: "Birth object ID",
  domain_id: "Domain ID",
} as const;

function guidText(g: GuidInfo) {
  return g.time ? `${g.guid} (made ${g.time.replace("T", " ").slice(0, 19)} UTC on node ${g.node})` : g.guid;
}

/** Metadata that the native NT API sets and Explorer never shows; the same as `cdexp stat`. */
function NtfsSection({ info }: { info: NtfsDetails }) {
  const ids = info.object_id ?? {};
  return (
    <>
      <div className="prop-section">NTFS metadata</div>
      {info.owner && <Prop name="Owner" value={printable(info.owner)} mono copy={info.owner} />}
      {info.group && <Prop name="Group" value={printable(info.group)} mono />}
      {info.short_name && (
        <Prop
          name="8.3 short name"
          value={printable(info.short_name)}
          mono
          warn={
            info.short_name_generated
              ? undefined
              : "Not derived from the long name: left by a rename, or set with SetFileShortName (which can hide a file behind another name)"
          }
        />
      )}
      {(["object_id", "birth_volume_id", "birth_object_id", "domain_id"] as const).map(
        (key) =>
          ids[key] && (
            <Prop key={key} name={ID_LABELS[key]} value={guidText(ids[key]!)} mono copy={ids[key]!.guid} />
          ),
      )}
      {info.eas && (
        <Prop
          name="Extended attributes"
          value={`${info.eas.length} in ${formatCount(info.ea_size ?? 0)} bytes`}
          warn={
            info.eas.some((ea) => !ea.known) || info.ea_problem
              ? "Not all of these are EAs that Windows writes itself. Extended attributes (NtSetEaFile) are invisible " +
                "to Explorer and most tools; malware has hidden data in them. Exports include them as NAME[$EA]." +
                (info.ea_problem ? ` ${info.ea_problem}.` : "")
              : undefined
          }
        />
      )}
      {info.eas?.map((ea) => (
        <Prop
          key={ea.name}
          name={`EA ${printable(ea.name)}`}
          value={`${formatCount(ea.size)} bytes${ea.flags & 0x80 ? " (NEED_EA)" : ""}${ea.known ? ` — ${ea.known}` : ""}: ${printable(ea.preview)}`}
          mono
        />
      ))}
      {info.dir_data !== undefined && (
        <Prop
          name="Unnamed $DATA on a directory"
          value={`${formatCount(info.dir_data)} bytes`}
          mono
          warn="NTFS never gives a directory an unnamed $DATA attribute and Windows never shows one: it was most likely written by editing the MFT directly, which keeps it out of Windows' view (cdexp cat 'DIR::$DATA')."
        />
      )}
      {info.record_slack && (
        <Prop
          name="MFT record slack"
          value={`${formatCount(info.record_slack.nonzero)} of ${formatCount(info.record_slack.size)} bytes not zero` +
            (info.record_slack.names.length ? `; names: ${info.record_slack.names.map(printable).join(", ")}` : "")}
          mono
        />
      )}
      {info.txf && (
        <Prop name="Transactional NTFS" value="$TXF_DATA present" warn="The file took part in an NTFS transaction (TxF). TxF is deprecated and rarely used by applications, though Windows servicing used it on Vista and 7; malware has used it (process doppelgänging)" />
      )}
    </>
  );
}

function DiskProperties({ info, notify, onEncodingChanged }: {
  info: DiskInfo; notify: Props["notify"]; onEncodingChanged: Props["onEncodingChanged"];
}) {
  return (
    <>
      <div className="prop-section">Disk</div>
      <Prop name="Name" value={printable(info.name)} copy={info.name} />
      <Prop name="Source" value={printable(info.description)} mono />
      <Prop name="Size" value={`${formatBytes(info.size)} (${formatCount(info.size)} bytes)`} />
      {info.image ? (
        <Prop name="Image" value={info.image} />
      ) : (
        <Prop name="VHD" value={info.vhd ? `${info.vhd.type}, ${formatBytes(info.vhd.size)}` : "No footer (raw image)"} />
      )}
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
          name={`Volume ${printable(v.label)}`}
          value={`${fsLabel(v.fs_type)}, ${formatBytes(v.size)}, ${printable(v.description)}${v.indexed ? ", indexed" : ""}`}
        />
      ))}
      {info.volumes.some((v) => OLD_NAMES.includes(v.fs_type ?? "")) && <div className="prop-section">Character set of old names</div>}
      {info.volumes.filter((v) => OLD_NAMES.includes(v.fs_type ?? "")).map((v) => (
        <Prop
          key={`names-${info.name}-${v.label}`}
          name={`Volume ${printable(v.label)}`}
          value={<EncodingEditor disk={info.name} volume={v.label} notify={notify} onChanged={onEncodingChanged} />}
        />
      ))}
    </>
  );
}

export function PropertiesPane({ target, width, onClose, notify, onZoneChanged, onEncodingChanged }: Props) {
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
          <EntryProperties {...target} notify={notify} onZoneChanged={onZoneChanged} />
        ) : target?.kind === "disk" ? (
          <DiskProperties info={target.info} notify={notify} onEncodingChanged={onEncodingChanged} />
        ) : (
          <p style={{ color: "var(--colorNeutralForeground3)" }}>Select an item to see its properties.</p>
        )}
      </div>
    </aside>
  );
}
