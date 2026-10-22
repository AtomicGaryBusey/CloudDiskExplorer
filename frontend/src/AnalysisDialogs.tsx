// The Analyze menu and one options dialog per analysis. Every field mirrors a flag of the CLI command
// of the same name (docs/user-guide/cli.md), and the server runs the CLI's own code with them.
import { useEffect, useState } from "react";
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
  Field,
  Input,
  MenuDivider,
  MenuItem,
  MessageBar,
  MessageBarBody,
  Option,
  Radio,
  RadioGroup,
  Spinner,
  Textarea,
  Tooltip,
} from "@fluentui/react-components";
import {
  Clock16Regular,
  DocumentSearch16Regular,
  History16Regular,
  ShieldCheckmark16Regular,
  SplitVertical16Regular,
  CalendarLtr16Regular,
  Toolbox16Regular,
} from "@fluentui/react-icons";
import { api, isLocked, type AnalysisKind, type CollectTarget, type DiskInfo, type Job } from "./api";
import type { DiskState } from "./ExplorerTree";

export interface AnalysisRequest {
  disk: string;
  /** null for disk-level analyses (pageranges). */
  volume: string | null;
  kind: AnalysisKind;
  fsType: string | null;
}

export const ANALYSIS_TITLES: Record<AnalysisKind, string> = {
  "check-volume": "Check volume",
  "check-archive": "Check archive",
  "check-times": "Check timestamps",
  journal: "Change journal",
  "index-slack": "Index slack",
  logfile: "$LogFile",
  dedup: "Deduplication",
  mlog: "Metadata log",
  "fat-orphans": "Orphaned FAT directories",
  "udf-history": "Earlier UDF directories",
  owner: "Owner of offsets",
  "recycle-bin": "Recycle Bin",
  timeline: "Timeline",
  collect: "Collect",
  diff: "Compare volumes",
  pageranges: "Page ranges",
  "check-disk": "Check disk",
  "check-image": "Check image",
};

// Analyses limited to some file systems (the server checks too: cdexp/gui/analysis.py KINDS).
const ONLY_ON: Partial<Record<AnalysisKind, string[]>> = {
  "check-volume": ["ntfs", "refs"],
  "check-archive": ["archive"],
  "check-times": ["ntfs", "apfs"],
  journal: ["ntfs", "refs"],
  "index-slack": ["ntfs", "refs"],
  logfile: ["ntfs"],
  dedup: ["ntfs"],
  mlog: ["refs"],
  "fat-orphans": ["fat"],
  "udf-history": ["udf"],
};

const MENU: { kind: AnalysisKind; label: string; icon: JSX.Element; hint: string }[] = [
  { kind: "check-volume", label: "Check volume…", icon: <ShieldCheckmark16Regular />, hint: "cdexp check-volume: NTFS $MFTMirr, boot sector backup, $BadClus, $Extend indexes; ReFS boot record, superblock and checkpoint copies, metadata checksums" },
  { kind: "check-archive", label: "Check archive…", icon: <ShieldCheckmark16Regular />, hint: "cdexp check-archive: read every member and check it against its stored CRC-32 (zip, 7z, RAR), its blocks' checksums (cab) or the gzip/bzip2/xz stream's own checks; zip local headers against the central directory" },
  { kind: "check-times", label: "Check timestamps…", icon: <Clock16Regular />, hint: "cdexp check-times: NTFS $SI times against $I30, $UsnJrnl and $LogFile; APFS times against when each file was added to its folder" },
  { kind: "journal", label: "Change journal…", icon: <History16Regular />, hint: "cdexp journal: the $UsnJrnl with reasons and paths" },
  { kind: "logfile", label: "$LogFile…", icon: <History16Regular />, hint: "cdexp logfile: NTFS's transaction log: each logged operation, the MFT record it acts on, and the names and times it writes" },
  { kind: "dedup", label: "Deduplication…", icon: <DocumentSearch16Regular />, hint: "cdexp dedup: every stream in the Data Deduplication chunk store and the files that name it; streams no file names (deleted or rewritten files, until garbage collection) are rebuilt" },
  { kind: "mlog", label: "Metadata log…", icon: <DocumentSearch16Regular />, hint: "cdexp mlog: ReFS's metadata log as a timeline of creates, renames, moves, hard links and deletes" },
  { kind: "udf-history", label: "Earlier directory versions…", icon: <History16Regular />, hint: "cdexp udf-history: files and folders earlier versions of the UDF directories still name (write-once and VAT discs keep them): deleted and renamed ones, with their data (reads the whole volume)" },
  { kind: "fat-orphans", label: "Orphaned directories…", icon: <DocumentSearch16Regular />, hint: "cdexp fat-orphans: FAT directories deleted with their parent, found by their \".\" entry at the start of a free cluster (reads the start of every free cluster)" },
  { kind: "recycle-bin", label: "Recycle Bin…", icon: <History16Regular />, hint: "cdexp recycle-bin: the Recycle Bin's records (INFO2 to Windows XP, $I from Vista): each deleted item's original path, when it was deleted, its size, and whether the item is still there" },
  { kind: "owner", label: "Owner of offsets…", icon: <DocumentSearch16Regular />, hint: "cdexp owner: which file's data is at each byte offset (the entry, the stream and the offset within it; deleted entries too); reads every file's location once" },
  { kind: "index-slack", label: "Index slack…", icon: <DocumentSearch16Regular />, hint: "cdexp index-slack: deleted, renamed and moved entries (NTFS $I30 slack; ReFS node slack and old directory pages)" },
  { kind: "timeline", label: "Timeline…", icon: <CalendarLtr16Regular />, hint: "cdexp timeline: a bodyfile for mactime" },
  { kind: "collect", label: "Collect…", icon: <Toolbox16Regular />, hint: "cdexp collect: a built-in triage artifact set" },
  { kind: "diff", label: "Compare with…", icon: <SplitVertical16Regular />, hint: "cdexp diff: files added, removed and modified" },
];

/** Menu items for the Analyze menu (place inside a MenuList). */
export function AnalyzeMenuItems({
  fsType,
  disabled,
  onPick,
}: {
  fsType: string | null | undefined;
  disabled?: boolean;
  onPick: (kind: AnalysisKind) => void;
}) {
  return (
    <>
      {MENU.map((item, i) => {
        const only = ONLY_ON[item.kind];
        const ntfsOnly = !!only && !only.includes(fsType ?? "");
        const node = (
          <MenuItem
            key={item.kind}
            icon={item.icon}
            disabled={disabled || ntfsOnly}
            onClick={() => onPick(item.kind)}
          >
            {item.label}
          </MenuItem>
        );
        return (
          <span key={item.kind} style={{ display: "contents" }}>
            {i === 5 && <MenuDivider />}
            <Tooltip content={ntfsOnly ? (only!.includes("archive") ? "Archives only" : `${only!.map((f) => (f === "ntfs" ? "NTFS" : "ReFS")).join(" and ")} volumes only`) : item.hint} relationship="description" positioning="after">
              {node}
            </Tooltip>
          </span>
        );
      })}
    </>
  );
}

const CHECKS = ["mftmirr", "i30", "usn", "logfile", "history"] as const;
const REASONS = [
  "DATA_OVERWRITE", "DATA_EXTEND", "DATA_TRUNCATION", "NAMED_DATA_OVERWRITE", "NAMED_DATA_EXTEND",
  "NAMED_DATA_TRUNCATION", "FILE_CREATE", "FILE_DELETE", "EA_CHANGE", "SECURITY_CHANGE", "RENAME_OLD_NAME",
  "RENAME_NEW_NAME", "INDEXABLE_CHANGE", "BASIC_INFO_CHANGE", "HARD_LINK_CHANGE", "COMPRESSION_CHANGE",
  "ENCRYPTION_CHANGE", "OBJECT_ID_CHANGE", "REPARSE_POINT_CHANGE", "STREAM_CHANGE", "TRANSACTED_CHANGE",
  "INTEGRITY_CHANGE", "DESIRED_STORAGE_CLASS_CHANGE", "CLOSE",
];
const DIFF_ONLY = ["added", "removed", "modified", "moved", "deleted"] as const;

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);

const stampedFolder = (home: string, disk: string, what: string) => {
  const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
  return `${home}/cdexp-export/${disk.replace(/[^\w.-]+/g, "_")}-${what}-${stamp}`;
};

export function AnalysisDialog({
  request,
  home,
  disks,
  diskInfo,
  onLoadDisk,
  onClose,
  onStarted,
}: {
  request: AnalysisRequest | null;
  home: string;
  disks: string[];
  diskInfo: Record<string, DiskState>;
  onLoadDisk: (name: string) => void;
  onClose: () => void;
  onStarted: (job: Job) => void;
}) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Shared fields.
  const [path, setPath] = useState("/");
  const [folder, setFolder] = useState("");
  const [slackToo, setSlackToo] = useState(false);
  const [unownedToo, setUnownedToo] = useState(false);
  const [ramSlack, setRamSlack] = useState(false);
  const [integrity, setIntegrity] = useState(false);
  const [allRegions, setAllRegions] = useState(false);
  const [useFolder, setUseFolder] = useState(false);
  // check-times
  const [only, setOnly] = useState<string[]>([]);
  const [history, setHistory] = useState(false);
  const [also, setAlso] = useState("");
  // journal
  const [reasons, setReasons] = useState<string[]>([]);
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [name, setName] = useState("");
  const [ref, setRef] = useState("");
  const [rules, setRules] = useState<"none" | "default" | "file">("none");
  const [rulesFile, setRulesFile] = useState("");
  const [summary, setSummary] = useState(false);
  // logfile
  const [record, setRecord] = useState("");
  const [offsets, setOffsets] = useState("");
  const [diskOffset, setDiskOffset] = useState(false);
  // index-slack
  const [all, setAll] = useState(false);
  const [oldPages, setOldPages] = useState(false);
  const [extractDeleted, setExtractDeleted] = useState(false);
  // timeline / collect
  const [deleted, setDeleted] = useState(true);
  const [streams, setStreams] = useState(true);
  const [dryRun, setDryRun] = useState(true);
  const [targets, setTargets] = useState<CollectTarget[] | null>(null);
  const [chosen, setChosen] = useState<string[]>([]);
  const [maxSizeGiB, setMaxSizeGiB] = useState("16");
  // diff
  const [otherDisk, setOtherDisk] = useState("");
  const [otherVolume, setOtherVolume] = useState("");
  const [diffOnly, setDiffOnly] = useState<string[]>([]);
  const [rootA, setRootA] = useState("");
  const [rootB, setRootB] = useState("");
  const [diffUnder, setDiffUnder] = useState("");
  const [diffExclude, setDiffExclude] = useState("");
  const [diffDeleted, setDiffDeleted] = useState(false);
  const [diffHash, setDiffHash] = useState(false);
  const [labelA, setLabelA] = useState("");
  const [labelB, setLabelB] = useState("");

  useEffect(() => {
    if (!request) return;
    setError(null);
    setBusy(false);
    setPath("/");
    setOnly([]);
    setHistory(false);
    setAlso("");
    setReasons([]);
    setSince("");
    setUntil("");
    setName("");
    setRef("");
    setRules("none");
    setRulesFile("");
    setSummary(false);
    setRecord("");
    setAll(false);
    setDeleted(request.kind === "timeline");
    setStreams(true);
    setDryRun(true);
    setChosen([]);
    setOtherDisk("");
    setOtherVolume("");
    setDiffOnly([]);
    setRootA("");
    setRootB("");
    setDiffUnder("");
    setDiffExclude("");
    setDiffDeleted(false);
    setDiffHash(false);
    setLabelA("");
    setLabelB("");
    setUseFolder(false);
    setFolder(stampedFolder(home, request.disk, request.kind === "check-volume" ? "badclus" : request.kind));
    if (request.kind === "collect") {
      setTargets(null);
      api.collectTargets().then(
        (list) => {
          setTargets(list);
          setChosen(list.filter((t) => request.fsType && t.default_for.includes(request.fsType)).map((t) => t.name));
        },
        (e) => setError(e instanceof Error ? e.message : String(e)),
      );
    }
  }, [request, home]);

  if (!request) return null;
  const { kind } = request;
  const toggle = (list: string[], value: string, on: boolean) =>
    on ? [...list.filter((v) => v !== value), value] : list.filter((v) => v !== value);

  const otherInfo = otherDisk ? diskInfo[otherDisk] : undefined;
  const otherVolumes =
    otherInfo && otherInfo !== "loading" && !("error" in otherInfo)
      ? (otherInfo as DiskInfo).volumes.filter((v) => v.fs_type && !isLocked(v))
      : [];

  const body = (): Record<string, unknown> | string => {
    switch (kind) {
      case "check-volume":
        return {
          ...(useFolder ? { extract_bad: folder.trim() } : {}),
          ...(slackToo ? { extract_slack: folder.trim() } : {}),
          ...(unownedToo ? { extract_unowned: folder.trim() } : {}),
          ...(ramSlack ? { ram_slack: true } : {}),
          ...(integrity ? { integrity: true } : {}),
        };
      case "check-disk":
        return useFolder ? { extract: folder.trim(), ...(allRegions ? { extract_all: true } : {}) } : {};
      case "check-image":
        return {};
      case "check-times": {
        const b: Record<string, unknown> = { path: path.trim() || "/" };
        if (only.length) b.only = only;
        if (history) b.history = true;
        const extra = lines(also);
        if (extra.length) b.also = extra;
        return b;
      }
      case "journal": {
        const b: Record<string, unknown> = {};
        if (reasons.length) b.reason = reasons;
        if (since.trim()) b.since = since.trim();
        if (until.trim()) b.until = until.trim();
        if (name.trim()) b.name = name.trim();
        if (ref.trim()) {
          if (!/^\d+$/.test(ref.trim())) return "The MFT segment must be a whole number.";
          b.ref = Number(ref.trim());
        }
        if (rules === "default") b.rules = "default";
        if (rules === "file") {
          if (!rulesFile.trim()) return "Enter the path of the rules file.";
          b.rules = rulesFile.trim();
        }
        if (summary) b.summary = true;
        return b;
      }
      case "index-slack":
        return {
          path: path.trim() || "/",
          ...(all ? { all: true } : {}),
          ...(request?.fsType === "refs" && oldPages ? { old_pages: true } : {}),
          ...(request?.fsType === "refs" && extractDeleted ? { extract: folder.trim() } : {}),
        };
      case "logfile":
        if (!record.trim()) return {};
        if (!/^\d+$/.test(record.trim())) return "The MFT record must be a whole number.";
        return { record: Number(record.trim()) };
      case "dedup":
        return extractDeleted ? { extract: folder.trim() } : {};
      case "mlog":
      case "fat-orphans":
      case "recycle-bin":
        return {};
      case "udf-history":
        return extractDeleted ? { extract: folder.trim() } : {};
      case "owner": {
        const list = offsets.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
        if (!list.length) return "Enter at least one byte offset.";
        if (list.some((x) => !/^(\d+|0x[0-9a-fA-F]+)$/.test(x))) return "Offsets are whole numbers of bytes, or hex with 0x.";
        return { offsets: list, ...(diskOffset ? { disk_offset: true } : {}) };
      }
      case "check-archive":
        return {};
      case "timeline":
        return { deleted };
      case "collect": {
        const gib = Number(maxSizeGiB.trim() || "0");
        if (!Number.isFinite(gib) || gib < 0) return "The size limit must be a number of GiB (0: no limit).";
        const b: Record<string, unknown> = { deleted, streams, max_size: Math.round(gib * 2 ** 30) };
        if (chosen.length) b.targets = chosen;
        if (dryRun) b.dry_run = true;
        else b.output = folder.trim();
        return b;
      }
      case "diff":
        if (!otherDisk || !otherVolume) return "Choose the disk and volume to compare with.";
        return { other_disk: otherDisk, other_volume: otherVolume, ...(diffOnly.length ? { only: diffOnly } : {}),
                 ...(rootA.trim() ? { root_a: rootA.trim() } : {}), ...(rootB.trim() ? { root_b: rootB.trim() } : {}),
                 ...(diffUnder.trim() ? { under: diffUnder.trim() } : {}),
                 ...(diffExclude.trim() ? { exclude: diffExclude.split("\n").map((x) => x.trim()).filter(Boolean) } : {}),
                 ...(diffDeleted ? { deleted: true } : {}), ...(diffHash ? { hash: true } : {}),
                 ...(labelA.trim() ? { label_a: labelA.trim() } : {}), ...(labelB.trim() ? { label_b: labelB.trim() } : {}) };
      case "pageranges":
        return {};
    }
  };

  const submit = async () => {
    const b = body();
    if (typeof b === "string") return setError(b);
    setBusy(true);
    setError(null);
    try {
      onStarted(await api.startAnalysis(request.disk, request.volume, kind, b));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const cli = `cdexp ${kind}`;
  const where = request.volume === null ? request.disk : `${request.disk} / volume ${request.volume}`;

  return (
    <Dialog open onOpenChange={(_, d) => !d.open && !busy && onClose()} modalType="modal">
      <DialogSurface style={{ maxWidth: 640 }}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!busy) submit();
          }}
        >
          <DialogBody>
            <DialogTitle>
              {ANALYSIS_TITLES[kind]}: {where}
            </DialogTitle>
            <DialogContent style={{ display: "flex", flexDirection: "column", gap: 12, maxHeight: "65vh", overflowY: "auto" }}>
              <span>
                Runs <span className="mono">{cli}</span> with the options below, in the background. The results open in a
                tab when it finishes and can be saved in the same formats as the command line.
              </span>

              {kind === "check-volume" && request.fsType === "refs" && (
                <>
                  <span>
                    Checks the boot record and its backup, the three superblock copies, both checkpoints, both copies of
                    the container and object tables, and every metadata page's checksum.
                  </span>
                  <Checkbox
                    checked={integrity}
                    onChange={(_, d) => setIntegrity(!!d.checked)}
                    label="Also read every integrity stream and check each cluster's checksum: reads file data (--integrity)"
                  />
                </>
              )}

              {kind === "check-volume" && request.fsType !== "refs" && (
                <>
                  <span>
                    Compares <span className="mono">$MFTMirr</span> with <span className="mono">$MFT</span>, the boot sector
                    with its backup, lists clusters <span className="mono">$BadClus</span> marks bad, and checks{" "}
                    <span className="mono">$Extend/$Reparse</span> and <span className="mono">$ObjId</span> against the files.
                  </span>
                  <Checkbox
                    checked={useFolder}
                    onChange={(_, d) => setUseFolder(!!d.checked)}
                    label="Export the clusters marked bad, with hashes (--extract-bad)"
                  />
                  <Checkbox
                    checked={slackToo}
                    onChange={(_, d) => setSlackToo(!!d.checked)}
                    label="Export the file system slack and volume slack, with hashes (--extract-slack)"
                  />
                  <Checkbox
                    checked={unownedToo}
                    onChange={(_, d) => setUnownedToo(!!d.checked)}
                    label="Export clusters marked used that no file owns, with hashes (--extract-unowned)"
                  />
                  <Checkbox
                    checked={ramSlack}
                    onChange={(_, d) => setRamSlack(!!d.checked)}
                    label="Also check every file's RAM slack: reads one sector per file, 2-3 minutes on a system volume (--ram-slack)"
                  />
                  {(useFolder || slackToo || unownedToo) && (
                    <Field label="Folder on this computer" hint="An absolute path; created if needed.">
                      <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                    </Field>
                  )}
                </>
              )}

              {(kind === "check-times" || kind === "index-slack") && (
                <Field label="Folder to check (PATH)" hint="This folder and everything under it.">
                  <Input className="mono" value={path} onChange={(_, d) => setPath(d.value)} />
                </Field>
              )}

              {kind === "check-times" && request.fsType === "apfs" && (
                <span>
                  Compares each entry&apos;s four times with each other and with when it was added to its folder, which
                  no program can set. A forged creation time stays earlier than that; so do files an installer or
                  archive put there, so these findings are leads.
                </span>
              )}

              {kind === "check-times" && request.fsType !== "apfs" && (
                <>
                  <Field label="Checks (--only)" hint="None ticked: mftmirr, i30, usn and logfile, plus history with older copies.">
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                      {CHECKS.map((c) => (
                        <Checkbox
                          key={c}
                          label={<span className="mono">{c}</span>}
                          checked={only.includes(c)}
                          onChange={(_, d) => setOnly(toggle(only, c, !!d.checked))}
                        />
                      ))}
                    </div>
                  </Field>
                  <Checkbox
                    checked={history}
                    onChange={(_, d) => setHistory(!!d.checked)}
                    label="Use older copies: the volume's shadow copies and the sources below (--history)"
                  />
                  <Field
                    label="Older snapshots of the same disk (--also), one per line"
                    hint="NAME[:VOLUME]: a saved disk (add a URL or image path as a disk first). Accepted only if the NTFS serial number matches."
                  >
                    <Textarea className="mono" value={also} onChange={(_, d) => setAlso(d.value)} rows={2} resize="vertical" />
                  </Field>
                </>
              )}

              {kind === "journal" && (
                <>
                  <Field label="Reasons (--reason)" hint="Records with any of these. None: every record.">
                    <Dropdown
                      multiselect
                      placeholder="Any reason"
                      selectedOptions={reasons}
                      value={reasons.join(", ")}
                      onOptionSelect={(_, d) => setReasons(d.selectedOptions)}
                    >
                      {REASONS.map((r) => (
                        <Option key={r} value={r}>
                          {r}
                        </Option>
                      ))}
                    </Dropdown>
                  </Field>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Since (--since)" hint="ISO 8601; UTC unless it says otherwise" style={{ flex: 1 }}>
                      <Input className="mono" value={since} placeholder="2026-03-04T17:00:00Z" onChange={(_, d) => setSince(d.value)} />
                    </Field>
                    <Field label="Until (--until)" style={{ flex: 1 }}>
                      <Input className="mono" value={until} onChange={(_, d) => setUntil(d.value)} />
                    </Field>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Name (--name)" hint="Wildcards * and ?; any case" style={{ flex: 2 }}>
                      <Input className="mono" value={name} onChange={(_, d) => setName(d.value)} />
                    </Field>
                    <Field label="MFT segment (--ref)" hint="The file, or files in it" style={{ flex: 1 }}>
                      <Input className="mono" value={ref} onChange={(_, d) => setRef(d.value)} />
                    </Field>
                  </div>
                  <Field label="Rules (--rules)">
                    <RadioGroup value={rules} onChange={(_, d) => setRules(d.value as typeof rules)} layout="horizontal">
                      <Radio value="none" label="None" />
                      <Radio value="default" label="Built-in set" />
                      <Radio value="file" label="Rules file (ntfstool format)" />
                    </RadioGroup>
                  </Field>
                  {rules === "file" && (
                    <Field label="Rules file on this computer">
                      <Input className="mono" value={rulesFile} onChange={(_, d) => setRulesFile(d.value)} />
                    </Field>
                  )}
                  <Checkbox
                    checked={summary}
                    onChange={(_, d) => setSummary(!!d.checked)}
                    label="Totals instead of records (--summary)"
                  />
                </>
              )}

              {kind === "owner" && (
                <>
                  <Field label="Byte offsets" hint="One or more, separated by spaces, commas or lines: decimal, or hex with 0x.">
                    <Textarea className="mono" value={offsets} onChange={(_, d) => setOffsets(d.value)} rows={3} resize="vertical" />
                  </Field>
                  <Checkbox
                    checked={diskOffset}
                    onChange={(_, d) => setDiskOffset(!!d.checked)}
                    label="Offsets are the disk's, not the volume's (--disk-offset)"
                  />
                </>
              )}

              {kind === "logfile" && (
                <Field label="MFT record (--record)" hint="Only operations on this record, and index entries for it. Empty: every record.">
                  <Input className="mono" value={record} onChange={(_, d) => setRecord(d.value)} />
                </Field>
              )}

              {kind === "index-slack" && (
                <Checkbox
                  checked={all}
                  onChange={(_, d) => setAll(!!d.checked)}
                  label="Also list stale copies of entries the directory still has (--all)"
                />
              )}
              {kind === "index-slack" && request?.fsType === "refs" && (
                <>
                  <Checkbox
                    checked={oldPages}
                    onChange={(_, d) => setOldPages(!!d.checked)}
                    label="Also read old copies of directory tables anywhere on the volume: recovers deleted files' data and deleted folders' contents; reads the whole volume (--old-pages)"
                  />
                  <Checkbox
                    checked={extractDeleted}
                    onChange={(_, d) => setExtractDeleted(!!d.checked)}
                    label="Write the recovered deleted files to a folder, with a manifest (--extract)"
                  />
                  {extractDeleted && (
                    <Field label="Folder on this computer" hint="An absolute path; created if needed.">
                      <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                    </Field>
                  )}
                </>
              )}

              {kind === "dedup" && (
                <>
                  <Checkbox
                    checked={extractDeleted}
                    onChange={(_, d) => setExtractDeleted(!!d.checked)}
                    label="Write the streams no file names (deleted or rewritten files) to a folder, with a manifest (--extract)"
                  />
                  {extractDeleted && (
                    <Field label="Folder on this computer" hint="An absolute path; created if needed.">
                      <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                    </Field>
                  )}
                </>
              )}

              {kind === "udf-history" && (
                <>
                  <span>
                    Write-once and VAT discs keep every earlier version of each directory: this reads the whole volume for
                    them and lists the files and folders they name that the current tree no longer does (deleted or
                    renamed), with their names over time and where their data is.
                  </span>
                  <Checkbox
                    checked={extractDeleted}
                    onChange={(_, d) => setExtractDeleted(!!d.checked)}
                    label="Write the files whose data is recorded to a folder, with a manifest (--extract)"
                  />
                  {extractDeleted && (
                    <Field label="Folder on this computer" hint="An absolute path; created if needed.">
                      <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                    </Field>
                  )}
                </>
              )}

              {kind === "timeline" && (
                <Checkbox
                  checked={deleted}
                  onChange={(_, d) => setDeleted(!!d.checked)}
                  label="Include deleted entries (clear for --no-deleted)"
                />
              )}

              {kind === "collect" && (
                <>
                  <Field label="Targets (-t)" hint="Ticked by default: this filesystem's default set.">
                    {targets === null ? (
                      <Spinner size="tiny" label="Loading targets…" labelPosition="after" />
                    ) : (
                      <div style={{ display: "flex", flexDirection: "column" }}>
                        {targets.map((t) => (
                          <Tooltip key={t.name} content={t.patterns.join("\n")} relationship="description" positioning="after">
                            <Checkbox
                              checked={chosen.includes(t.name)}
                              onChange={(_, d) => setChosen(toggle(chosen, t.name, !!d.checked))}
                              label={
                                <span>
                                  <span className="mono">{t.name}</span> — {t.description}
                                </span>
                              }
                            />
                          </Tooltip>
                        ))}
                      </div>
                    )}
                  </Field>
                  <Checkbox checked={deleted} onChange={(_, d) => setDeleted(!!d.checked)} label="Include deleted files (--deleted)" />
                  <Checkbox
                    checked={streams}
                    onChange={(_, d) => setStreams(!!d.checked)}
                    label="Include alternate data streams and extended attributes (clear for --no-streams)"
                  />
                  <Field
                    label="Skip files larger than, in GiB (--max-size)"
                    hint="0 collects every size. Folders such as /tmp can hold sparse files that claim terabytes."
                  >
                    <Input
                      className="mono"
                      inputMode="decimal"
                      value={maxSizeGiB}
                      onChange={(_, d) => setMaxSizeGiB(d.value)}
                    />
                  </Field>
                  <RadioGroup value={dryRun ? "dry" : "copy"} onChange={(_, d) => setDryRun(d.value === "dry")}>
                    <Radio value="dry" label="List the matching files only (--dry-run)" />
                    <Radio value="copy" label="Copy them, with hashes and a manifest (-o)" />
                  </RadioGroup>
                  {!dryRun && (
                    <Field label="Output folder on this computer" required hint="An absolute path; created if needed.">
                      <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                    </Field>
                  )}
                </>
              )}

              {kind === "diff" && (
                <>
                  <span>
                    This volume is A. Lists what was added, removed, modified, moved or (with deleted entries) deleted
                    in B.
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Disk B" style={{ flex: 1 }}>
                      <Dropdown
                        placeholder="Choose a disk"
                        selectedOptions={otherDisk ? [otherDisk] : []}
                        value={otherDisk}
                        onOptionSelect={(_, d) => {
                          const value = d.optionValue ?? "";
                          setOtherDisk(value);
                          setOtherVolume("");
                          if (value && !(value in diskInfo)) onLoadDisk(value);
                        }}
                      >
                        {disks.map((n) => (
                          <Option key={n} value={n}>
                            {n}
                          </Option>
                        ))}
                      </Dropdown>
                    </Field>
                    <Field label="Volume B" style={{ flex: 1 }}>
                      <Dropdown
                        placeholder={otherInfo === "loading" ? "Opening…" : "Choose a volume"}
                        disabled={!otherVolumes.length}
                        selectedOptions={otherVolume ? [otherVolume] : []}
                        value={otherVolume}
                        onOptionSelect={(_, d) => setOtherVolume(d.optionValue ?? "")}
                      >
                        {otherVolumes.map((v) => (
                          <Option key={v.label} value={v.label} text={v.label}>
                            {v.label} ({v.fs_type}){v.indexed ? "" : " — not indexed"}
                          </Option>
                        ))}
                      </Dropdown>
                    </Field>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Folder in A (--root-a)" style={{ flex: 1 }}>
                      <Input className="mono" value={rootA} placeholder="/" onChange={(_, d) => setRootA(d.value)} />
                    </Field>
                    <Field label="Folder in B (--root-b)" style={{ flex: 1 }}>
                      <Input className="mono" value={rootB} placeholder="/" onChange={(_, d) => setRootB(d.value)} />
                    </Field>
                  </div>
                  <span style={{ color: "var(--colorNeutralForeground3)" }}>
                    Empty: the whole volume. A Time Machine backup is compared from its own dated folder by itself; to
                    compare one with the Mac, give B its Data folder (/2026-10-20-165427.backup/Data).
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Under (--under)" style={{ flex: 1 }}>
                      <Input className="mono" value={diffUnder} placeholder="/Users" onChange={(_, d) => setDiffUnder(d.value)} />
                    </Field>
                    <Field label="Exclude (--exclude), one per line" style={{ flex: 1 }}>
                      <Textarea className="mono" value={diffExclude} placeholder="*/AppData/*" resize="vertical" onChange={(_, d) => setDiffExclude(d.value)} />
                    </Field>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Name for A (--label-a)" style={{ flex: 1 }}>
                      <Input value={labelA} placeholder="A" onChange={(_, d) => setLabelA(d.value)} />
                    </Field>
                    <Field label="Name for B (--label-b)" style={{ flex: 1 }}>
                      <Input value={labelB} placeholder="B" onChange={(_, d) => setLabelB(d.value)} />
                    </Field>
                  </div>
                  <Checkbox checked={diffDeleted} onChange={(_, d) => setDiffDeleted(!!d.checked)}
                            label="Include deleted entries: what was deleted in B, and what was made and deleted between them (--deleted)" />
                  <Checkbox checked={diffHash} onChange={(_, d) => setDiffHash(!!d.checked)}
                            label="Compare contents where size and times match, and find moved copies by contents (--hash: reads those files)" />
                  <Field label="Only (--only)" hint="None ticked: all changes.">
                    <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {DIFF_ONLY.map((c) => (
                        <Checkbox
                          key={c}
                          label={c}
                          checked={diffOnly.includes(c)}
                          onChange={(_, d) => setDiffOnly(toggle(diffOnly, c, !!d.checked))}
                        />
                      ))}
                    </div>
                  </Field>
                </>
              )}

              {kind === "check-disk" && (
                <>
                  <span>
                    Lists what was written outside every partition (Azure Get Page Ranges, or a scan of a local image),
                    names the structures that explain it (partition tables, backup boot sectors, stale VHD footers, data
                    Azure writes) and reports the rest, which no file system tool looks at.
                  </span>
                  <Checkbox
                    checked={useFolder}
                    onChange={(_, d) => setUseFolder(!!d.checked)}
                    label="Export the unexplained regions, with hashes (--extract)"
                  />
                  {useFolder && (
                    <>
                      <Checkbox
                        checked={allRegions}
                        onChange={(_, d) => setAllRegions(!!d.checked)}
                        label="Every region with data, not only the unexplained ones (--extract-all)"
                      />
                      <Field label="Folder on this computer" hint="An absolute path; created if needed.">
                        <Input className="mono" value={folder} onChange={(_, d) => setFolder(d.value)} />
                      </Field>
                    </>
                  )}
                </>
              )}

              {kind === "check-image" && (
                <span>
                  Reads every chunk of the EnCase image, checks each one's checksum, and compares the MD5 and SHA-1 of
                  the media with the ones stored when the image was made. This reads the whole image.
                </span>
              )}

              {kind === "pageranges" && (
                <span>Lists the byte ranges of the disk that were ever written (Azure Get Page Ranges).</span>
              )}

              {error && (
                <MessageBar intent="error">
                  <MessageBarBody>{error}</MessageBarBody>
                </MessageBar>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || (kind === "collect" && (targets === null || (!dryRun && !folder.trim())))}
                icon={busy ? <Spinner size="tiny" /> : undefined}
              >
                Run
              </Button>
            </DialogActions>
          </DialogBody>
        </form>
      </DialogSurface>
    </Dialog>
  );
}
