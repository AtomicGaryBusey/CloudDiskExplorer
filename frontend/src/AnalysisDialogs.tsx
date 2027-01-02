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
  Menu,
  MenuDivider,
  MenuItem,
  MenuList,
  MenuPopover,
  MenuTrigger,
  Option,
  Radio,
  RadioGroup,
  Spinner,
  Textarea,
  tokens,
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
import { api, isLocked, type AnalysisKind, type CarvePlan, type CollectTarget, type DiskInfo, type Job } from "./api";
import type { DiskState } from "./ExplorerTree";
import { stampedFolder } from "./format";
import { rulesText } from "./text";
import { CARVE_TYPES, CarveFields, carveProblem } from "./CarveFields";
import { DiffEstimate } from "./DiffEstimate";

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
  "f2fs-deleted": "Deleted F2FS files",
  "reiserfs-deleted": "Deleted ReiserFS files",
  owner: "Owner of offsets",
  "recycle-bin": "Recycle Bin",
  timeline: "Timeline",
  collect: "Collect",
  diff: "Compare volumes",
  "mail-diff": "Compare mail",
  pageranges: "Page ranges",
  "check-disk": "Check disk",
  "check-image": "Check image",
  carve: "Carve pictures",
  "ext-deleted": "Deleted ext inodes",
  "ext-journal": "ext journal",
  evtx: "Event logs",
  prefetch: "Prefetch",
  execution: "Execution evidence",
  hashset: "Hash sets",
  lnk: "Shortcuts",
  jumplists: "Jump lists",
  "ps-history": "PowerShell history",
  shellbags: "Shellbags",
  "browser-history": "Browser history",
  mail: "Mail stores",
  "doc-meta": "Document metadata",
  exif: "Photo EXIF",
  logins: "Login records",
  pcap: "Packet captures",
  "text-logs": "Text logs",
  linuxaudit: "Linux audit log",
  "systemd-journal": "systemd journal",
  zipscan: "ZIP records",
  "search-index": "Search index",
  srum: "SRUM",
  tasks: "Scheduled tasks",
  tcc: "Privacy grants (TCC)",
  biome: "Biome streams",
  quarantine: "Downloads (quarantine)",
  fsevents: "FSEvents",
  persistence: "What starts by itself",
  installs: "Install history",
  recent: "Recent items",
  "ds-store": ".DS_Store files",
  spotlight: "Spotlight store",
  grep: "Content search",
  "xfs-deleted": "XFS deleted files",
  "xfs-log": "XFS log",
  yara: "YARA scan",
  "unified-log": "Unified logs",
  explorer: "Explorer history",
  "sticky-notes": "Sticky Notes",
  "google-drive": "Google Drive",
  "free-search": "Free-space search",
  sqlite: "SQLite records",
  packages: "Linux packages",
  webapps: "Web applications",
  "ai-agents": "AI agents and apps",
  "ai-settings": "AI agent settings",
  "browser-profiles": "Browsers and profiles",
  containers: "Containers",
  "clock-changes": "Clock changes",
  burns: "Disc burns",
  "forte-agent": "Forté Agent news",
  launched: "Programs run",
  "zfs-history": "ZFS pool history",
  "crypto-inventory": "Cryptography inventory",
  "nonzero-map": "Non-zero map",
  "mft-search": "MFT records",
};

// Those that take --clock-corrected and give it in columns of its own (timeline and browser-history have their own box)
const CLOCK_KINDS: AnalysisKind[] = ["journal", "evtx", "lnk", "jumplists", "shellbags", "explorer", "launched", "prefetch",
                                     "execution", "srum", "tasks"];

// Analyses limited to some file systems (the server checks too: cdexp/gui/analysis.py KINDS).
const ONLY_ON: Partial<Record<AnalysisKind, string[]>> = {
  "check-volume": ["ntfs", "refs", "fat", "exfat", "udf", "xfs", "btrfs"],
  "check-archive": ["archive"],
  "check-times": ["ntfs", "apfs", "fat", "exfat"],
  journal: ["ntfs", "refs"],
  "index-slack": ["ntfs", "refs"],
  logfile: ["ntfs"],
  burns: ["ntfs"],
  dedup: ["ntfs"],
  mlog: ["refs"],
  "fat-orphans": ["fat"],
  "udf-history": ["udf"],
  "f2fs-deleted": ["f2fs"],
  "reiserfs-deleted": ["reiserfs"],
  "ext-deleted": ["ext"],
  "ext-journal": ["ext"],
  "free-search": ["ext", "ntfs", "fat", "exfat"],
  "xfs-deleted": ["xfs"],
  "xfs-log": ["xfs"],
  "zfs-history": ["zfs"],
};

// Those that read the volume itself: offered with no index too, and where no file system opens (the server's needs_index).
const NO_INDEX: AnalysisKind[] = ["nonzero-map", "mft-search", "carve"];

const MENU: { kind: AnalysisKind; label: string; icon: JSX.Element; hint: string; group?: string }[] = [
  { kind: "check-volume", label: "Check volume…", icon: <ShieldCheckmark16Regular />, hint: "cdexp check-volume: NTFS $MFTMirr, boot sector backup, $BadClus, $Extend indexes; ReFS boot record, superblock and checkpoint copies, metadata checksums; FAT copies, cluster chains and lost chains; exFAT boot checksums, entry sets, chains against the bitmap; UDF anchors, descriptor copies and integrity descriptor; XFS version 5 checksums of its own structures; Btrfs every copy of its tree blocks, and of its data" },
  { kind: "check-archive", label: "Check archive…", icon: <ShieldCheckmark16Regular />, hint: "cdexp check-archive: read every member and check it against its stored CRC-32 (zip, 7z, RAR), its blocks' checksums (cab) or the gzip/bzip2/xz stream's own checks; zip local headers against the central directory" },
  { kind: "check-times", label: "Check timestamps…", icon: <Clock16Regular />, hint: "cdexp check-times: NTFS $SI times against $I30, $UsnJrnl and $LogFile; APFS times against when each file was added to its folder" },
  { kind: "journal", label: "Change journal…", icon: <History16Regular />, hint: "cdexp journal: the $UsnJrnl with reasons and paths" },
  { kind: "logfile", label: "$LogFile…", icon: <History16Regular />, hint: "cdexp logfile: NTFS's transaction log: each logged operation, the MFT record it acts on, and the names and times it writes" },
  { kind: "dedup", label: "Deduplication…", icon: <DocumentSearch16Regular />, hint: "cdexp dedup: every stream in the Data Deduplication chunk store and the files that name it; streams no file names (deleted or rewritten files, until garbage collection) are rebuilt" },
  { kind: "mlog", label: "Metadata log…", icon: <DocumentSearch16Regular />, hint: "cdexp mlog: ReFS's metadata log as a timeline of creates, renames, moves, hard links and deletes" },
  { kind: "udf-history", label: "Earlier directory versions…", icon: <History16Regular />, hint: "cdexp udf-history: files and folders earlier versions of the UDF directories still name (write-once and VAT discs keep them): deleted and renamed ones, with their data (reads the whole volume)" },
  { kind: "fat-orphans", label: "Orphaned directories…", icon: <DocumentSearch16Regular />, hint: "cdexp fat-orphans: FAT directories no live directory names any more (deleted with their parent, or left by a reformat), found by their \".\" entry at the start of a free cluster (reads the start of every free cluster)" },
  { kind: "recycle-bin", label: "Recycle Bin…", icon: <History16Regular />, hint: "cdexp recycle-bin: the Recycle Bin's records (INFO2 to Windows XP, $I from Vista): each deleted item's original path, when it was deleted, its size, and whether the item is still there" },
  { kind: "owner", label: "Owner of offsets…", icon: <DocumentSearch16Regular />, hint: "cdexp owner: which file's data is at each byte offset (the entry, the stream and the offset within it; deleted entries too); reads every file's location once" },
  { kind: "index-slack", label: "Index slack…", icon: <DocumentSearch16Regular />, hint: "cdexp index-slack: deleted, renamed and moved entries (NTFS $I30 slack; ReFS node slack and old directory pages)" },
  { kind: "timeline", label: "Timeline…", icon: <CalendarLtr16Regular />, hint: "cdexp timeline: a bodyfile for mactime" },
  { kind: "collect", label: "Collect…", icon: <Toolbox16Regular />, hint: "cdexp collect: a built-in triage artifact set" },
  { kind: "diff", label: "Compare with…", icon: <SplitVertical16Regular />, hint: "cdexp diff: files added, removed and modified" },
  { group: "Windows artifacts", kind: "evtx", label: "Event logs…", icon: <DocumentSearch16Regular />, hint: "cdexp evtx: Windows event logs (.evtx, and XP's .evt), filtered by event ID, provider and time; records the header no longer counts are recovered" },
  { group: "Windows artifacts", kind: "forte-agent", label: "Forté Agent news…", icon: <DocumentSearch16Regular />, hint: "cdexp forte-agent: Forté Agent, the Windows newsreader: the account (a saved password said as saved, never given), the groups subscribed, its folders, and each full article kept, marked where it is the account's own post" },
  { group: "Windows artifacts", kind: "burns", label: "Disc burns…", icon: <History16Regular />, hint: "cdexp burns: disc burns that left staging files (DAT, FIL and POST#####.tmp) in the change journal, grouped into burns, with the cdrom driver's events; the burn type is not inferred" },
  { group: "Windows artifacts", kind: "clock-changes", label: "Clock changes…", icon: <History16Regular />, hint: "cdexp clock-changes: each change of the system clock Windows logged (Kernel-General 1, Security 4616), with the jump and who made it; large jumps flagged" },
  { group: "Windows artifacts", kind: "prefetch", label: "Prefetch…", icon: <History16Regular />, hint: "cdexp prefetch: each Prefetch file's executable, run count, last run times, volumes and loaded files" },
  { group: "Windows artifacts", kind: "execution", label: "Execution evidence…", icon: <History16Regular />, hint: "cdexp execution: UserAssist, the Shimcache and Amcache" },
  { group: "Windows artifacts", kind: "lnk", label: "Shortcuts…", icon: <DocumentSearch16Regular />, hint: "cdexp lnk: Windows shortcut files: their targets, the targets' times, volumes and machines" },
  { group: "Windows artifacts", kind: "jumplists", label: "Jump lists…", icon: <DocumentSearch16Regular />, hint: "cdexp jumplists: each program's recent and pinned items, with the programs named from their AppIDs" },
  { group: "Windows artifacts", kind: "ps-history", label: "PowerShell history…", icon: <DocumentSearch16Regular />, hint: "cdexp ps-history: what was typed at a PowerShell prompt, with each program's Prefetch run times beside it as candidates (the history records no times)" },
  { group: "Windows artifacts", kind: "shellbags", label: "Shellbags…", icon: <DocumentSearch16Regular />, hint: "cdexp shellbags: the folders Explorer kept view settings for, which remain after the folders are gone" },
  { group: "Windows artifacts", kind: "browser-history", label: "Browser history…", icon: <History16Regular />, hint: "cdexp browser-history: visits, searches and downloads of Chromium browsers, Firefox, Safari and Internet Explorer" },
  { group: "Windows artifacts", kind: "explorer", label: "Explorer history…", icon: <History16Regular />, hint: "cdexp explorer: Explorer's searches, typed paths, Run dialog, recent documents, Open and Save dialogs' files and folders, and the disc burning setting" },
  { group: "Windows artifacts", kind: "google-drive", label: "Google Drive…", icon: <History16Regular />, hint: "cdexp google-drive: the Drive client's sync log and its databases' rows, live and deleted" },
  { group: "Windows artifacts", kind: "sticky-notes", label: "Sticky Notes…", icon: <History16Regular />, hint: "cdexp sticky-notes: each user's Sticky Notes with their times, and deleted notes' traces" },
  { group: "Windows artifacts", kind: "tasks", label: "Scheduled tasks…", icon: <CalendarLtr16Regular />, hint: "cdexp tasks: each scheduled task's file and registry copy, its last run and result, and hidden, removed or altered tasks" },
  { group: "Windows artifacts", kind: "srum", label: "SRUM…", icon: <Clock16Regular />, hint: "cdexp srum: per program and user, about hourly, the bytes each sent and received, its CPU and disk use, and the network connections (SRUDB.dat)" },
  { group: "Windows artifacts", kind: "search-index", label: "Search index…", icon: <DocumentSearch16Regular />, hint: "cdexp search-index: what Windows Search indexed (Windows.edb): files, Outlook messages and attachments, IE history and Sticky Notes, with their text, deleted ones too" },
  { group: "Windows artifacts", kind: "mail-diff", label: "Compare mail with…", icon: <SplitVertical16Regular />, hint: "cdexp mail-diff: this volume's mail against another's, message by message: added, removed, moved, deleted" },
  { group: "Windows artifacts", kind: "mail", label: "Mail stores…", icon: <DocumentSearch16Regular />, hint: "cdexp mail: Outlook PST and OST (with messages from their unused space), Outlook Express .dbx, mbox files, Maildir folders, and .eml and .emlx files" },
  { group: "Windows artifacts", kind: "text-logs", label: "Text logs (mIRC)…", icon: <DocumentSearch16Regular />, hint: "cdexp text-logs: mIRC's chat logs (and Linux logs), each line's time in UTC by the zone of record" },
  { group: "macOS", kind: "tcc", label: "Privacy grants (TCC)…", icon: <ShieldCheckmark16Regular />, hint: "cdexp tcc: which apps the system or a user allowed or denied Full Disk Access, the camera, the microphone, the screen, control of other apps and so on, and when (TCC.db)" },
  { group: "macOS", kind: "biome", label: "Biome streams…", icon: <History16Regular />, hint: "cdexp biome: what was used and when (macOS 14 and later): apps in focus, web usage, Safari visits, menu items, and every other Biome stream's records" },
  { group: "macOS", kind: "quarantine", label: "Downloads (quarantine)…", icon: <DocumentSearch16Regular />, hint: "cdexp quarantine: where downloaded files came from: their quarantine and where-from attributes joined to the user's quarantine events, and events whose file is gone" },
  { group: "macOS", kind: "spotlight", label: "Spotlight store…", icon: <DocumentSearch16Regular />, hint: "cdexp spotlight: the metadata Spotlight kept of each file (kind, dates, last use, use count, download source), deleted files' too, with their paths" },
  { group: "macOS", kind: "ds-store", label: ".DS_Store files…", icon: <DocumentSearch16Regular />, hint: "cdexp ds-store: the items the Finder recorded in each folder (often since deleted or moved), their recorded times, sizes, comments and Trash put-back places" },
  { group: "macOS", kind: "recent", label: "Recent items…", icon: <History16Regular />, hint: "cdexp recent: each user's recent apps, documents, servers and folders, each app's Open Recent, the Finder sidebar and tags, with where each item was" },
  { group: "macOS", kind: "installs", label: "Install history…", icon: <History16Regular />, hint: "cdexp installs: each install (macOS updates, packages, App Store apps, security data) and each package receipt, by time; or the files a package installed, compared with the volume" },
  { group: "macOS", kind: "fsevents", label: "FSEvents…", icon: <History16Regular />, hint: "cdexp fsevents: the volume's file-system change history (/.fseventsd): each path's creations, removals, renames and changes, deleted files' names too, dated by its page files" },
  { group: "macOS", kind: "unified-log", label: "Unified logs…", icon: <History16Regular />, hint: "cdexp unified-log: every event of the unified logs (.tracev3) as log show prints it, with its time, process, subsystem and message; filter by time, process, subsystem or text" },
  { group: "Any volume", kind: "pcap", label: "Packet captures…", icon: <DocumentSearch16Regular />, hint: "cdexp pcap: conversations in .pcap and .pcapng captures, and the DNS names, HTTP hosts and TLS server names in them" },
  { group: "Linux", kind: "logins", label: "Login records…", icon: <History16Regular />, hint: "cdexp logins: utmp, wtmp, btmp and lastlog: who logged in, from where and when" },
  { group: "Linux", kind: "text-logs", label: "Text logs…", icon: <DocumentSearch16Regular />, hint: "cdexp text-logs: syslog, auth.log and Apache's logs (and mIRC's), each line's time in UTC" },
  { group: "Linux", kind: "linuxaudit", label: "Audit log…", icon: <DocumentSearch16Regular />, hint: "cdexp linuxaudit: the audit daemon's log (/var/log/audit): one row per event, with who signed in and who it ran as, and the serial numbers that are not in the log" },
  { group: "Linux", kind: "systemd-journal", label: "systemd journal…", icon: <History16Regular />, hint: "cdexp systemd-journal: systemd's journal files, one row per entry with its time in UTC, boot, unit, sender and message" },
  { group: "Any volume", kind: "sqlite", label: "SQLite records…", icon: <DocumentSearch16Regular />, hint: "cdexp sqlite: any SQLite database's records without SQLite, live, older copies in its -wal, and deleted ones, the file read even when deleted or written over" },
  { group: "Windows artifacts", kind: "launched", label: "Programs run…", icon: <History16Regular />, hint: "cdexp launched: every program Windows recorded as run, one row each: Prefetch's run counts, UserAssist, BAM, the Shimcache and Amcache (seen, not run) and jump lists, joined by file name" },
  { group: "Any volume", kind: "zfs-history", label: "ZFS pool history…", icon: <History16Regular />, hint: "cdexp zfs-history: a ZFS pool's history, as zpool history -il shows it: every zpool and zfs command run on it with its time, host and uid, and ZFS's own events (a ZFS dataset's volume)" },
  { group: "Any volume", kind: "crypto-inventory", label: "Cryptography inventory…", icon: <DocumentSearch16Regular />, hint: "cdexp crypto-inventory: the cryptography a volume holds or uses (certificates, private key types, SSH, TLS settings, disk encryption, Windows certificate stores), each classed by what breaks it: broken now, quantum-vulnerable, post-quantum hybrid, post-quantum, symmetric" },
  { group: "Any volume", kind: "nonzero-map", label: "Non-zero map…", icon: <DocumentSearch16Regular />, hint: "cdexp nonzero-map: the volume's non-zero blocks as runs, where data is or was (deleted or not); with --live, how much of each run is in live files" },
  { group: "Linux", kind: "packages", label: "Packages…", icon: <History16Regular />, hint: "cdexp packages: what is installed (dpkg, rpm) and when each was installed, upgraded or removed (dpkg.log, apt's history: the command and who asked)" },
  { group: "Any volume", kind: "mft-search", label: "MFT records…", icon: <DocumentSearch16Regular />, hint: "cdexp mft-search: NTFS's file records (MFT) anywhere on the volume, for one whose $MFT is lost or that was formatted since; reads all of the volume" },
  { group: "Linux", kind: "containers", label: "Containers…", icon: <DocumentSearch16Regular />, hint: "cdexp containers: the containers, pods, images and volumes of Docker, Podman and containerd, with their state, times, mounts, ports and privileges as the engine recorded them, and what nothing names any more" },
  { group: "Linux", kind: "webapps", label: "Web applications…", icon: <DocumentSearch16Regular />, hint: "cdexp webapps: the sites and aliases Apache and nginx serve, and under them Drupal, WordPress, Joomla, phpMyAdmin and the like with their versions" },
  { group: "Any volume", kind: "persistence", label: "What starts by itself…", icon: <DocumentSearch16Regular />, hint: "cdexp persistence: on Windows, Run keys, services and drivers, Winlogon, Startup folders and PowerShell profiles, each with whether its file is there; on macOS, launchd jobs, login items and hooks; on Linux, cron jobs, systemd units, start files and SSH keys" },
  { group: "Any volume", kind: "browser-profiles", label: "Browsers and profiles…", icon: <DocumentSearch16Regular />, hint: "cdexp browser-profiles: the browsers that the volume has or had and the profiles of each, for which account, in which version, when made and last used, what each holds, and which of them a tool of an AI agent made" },
  { group: "Any volume", kind: "ai-agents", label: "AI agents and apps…", icon: <DocumentSearch16Regular />, hint: "cdexp ai-agents: the AI agents and AI apps that the volume has or had (Claude Code, Codex, Cursor, Copilot and others), for which account, and where their sessions, settings and logs are; no file is opened" },
  { group: "Any volume", kind: "ai-settings", label: "AI agent settings…", icon: <DocumentSearch16Regular />, hint: "cdexp ai-settings: what the settings of AI agents start, allow and trust (hooks, MCP servers, permission checks that are turned off, trusted folders, addresses of requests)" },
  { group: "Any volume", kind: "grep", label: "Search file contents…", icon: <DocumentSearch16Regular />, hint: "cdexp grep: search the contents of the volume's files (by name, folder and deleted state) for text, bytes or regular expressions, in one job" },
  { group: "Any volume", kind: "yara", label: "YARA scan…", icon: <DocumentSearch16Regular />, hint: "cdexp yara: scan the volume's files (by name, folder and deleted state) with YARA rules, each file read whole; one row per rule that matched" },
  { group: "Linux", kind: "xfs-deleted", label: "XFS deleted files…", icon: <DocumentSearch16Regular />, hint: "cdexp xfs-deleted: deleted files from the free inodes that still hold their extents, named from the entries left in directory blocks, with their times and whether their blocks are still free" },
  { group: "Linux", kind: "xfs-log", label: "XFS log…", icon: <DocumentSearch16Regular />, hint: "cdexp xfs-log: the log's inode copies, directory entries and freed extents, oldest first, the records the volume no longer needs too: files made and deleted before their inodes were written in place, with their names, sizes, extents and data" },
  { group: "Any volume", kind: "free-search", label: "Search free space…", icon: <DocumentSearch16Regular />, hint: "cdexp free-search: search only the space the file system marks free (ext, NTFS, FAT, exFAT), where deleted files' data stays, for text (UTF-8 and UTF-16LE) or bytes" },
  { group: "Linux", kind: "reiserfs-deleted", label: "Deleted ReiserFS files…", icon: <DocumentSearch16Regular />, hint: "cdexp reiserfs-deleted: deleted files and folders the ReiserFS journal's copies of leaves still hold, with their names, folders, times and data" },
  { group: "Linux", kind: "f2fs-deleted", label: "Deleted F2FS files…", icon: <DocumentSearch16Regular />, hint: "cdexp f2fs-deleted: deleted files whose inodes' older copies F2FS's log still holds (Android's userdata), with their names, folders, times and data" },
  { group: "Linux", kind: "ext-deleted", label: "Deleted inodes…", icon: <DocumentSearch16Regular />, hint: "cdexp ext-deleted: ext's deleted inodes, their names and folders from the journal, and their data where an earlier copy still gives it" },
  { group: "Linux", kind: "ext-journal", label: "ext journal…", icon: <History16Regular />, hint: "cdexp ext-journal: the jbd2 journal's transactions and the blocks they logged" },
  { group: "Any volume", kind: "doc-meta", label: "Document metadata…", icon: <DocumentSearch16Regular />, hint: "cdexp doc-meta: who wrote an Office document or PDF and when, as the document says" },
  { group: "Any volume", kind: "exif", label: "Photo EXIF…", icon: <DocumentSearch16Regular />, hint: "cdexp exif: cameras, times and GPS positions from photos" },
  { group: "Any volume", kind: "hashset", label: "Hash sets…", icon: <DocumentSearch16Regular />, hint: "cdexp hashset: files hashed (MD5, SHA-1, SHA-256) and looked up in registered hash sets: known-good ones (such as the NSRL) set aside, known-bad ones flagged (reads every file it hashes)" },
  { group: "Any volume", kind: "carve", label: "Carve pictures…", icon: <DocumentSearch16Regular />, hint: "cdexp carve: pictures found by their contents with PhotoRec, a separate program, also where no file names them any more" },
  { group: "Any volume", kind: "zipscan", label: "ZIP records…", icon: <DocumentSearch16Regular />, hint: "cdexp zipscan: every ZIP record in a file or a byte range, intact or not" },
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
  const FS_NAMES: Record<string, string> = { ntfs: "NTFS", refs: "ReFS", apfs: "APFS", fat: "FAT", udf: "UDF", ext: "ext" };
  const item = (entry: (typeof MENU)[number]) => {
    const only = ONLY_ON[entry.kind];
    const elsewhere = !!only && !only.includes(fsType ?? "");
    const reason = !elsewhere ? entry.hint : only!.includes("archive") ? "Archives only"
      : `${only!.map((f) => FS_NAMES[f] ?? f).join(" and ")} volumes only`;
    return (
      <Tooltip key={entry.kind} content={reason} relationship="description" positioning="after">
        <MenuItem icon={entry.icon} disabled={(disabled && !NO_INDEX.includes(entry.kind)) || elsewhere} onClick={() => onPick(entry.kind)}>
          {entry.label}
        </MenuItem>
      </Tooltip>
    );
  };
  const plain = MENU.filter((entry) => !entry.group);
  const groups = [...new Set(MENU.filter((entry) => entry.group).map((entry) => entry.group!))];
  return (
    <>
      {plain.map((entry, i) => (
        <span key={entry.kind} style={{ display: "contents" }}>
          {i === 5 && <MenuDivider />}
          {item(entry)}
        </span>
      ))}
      <MenuDivider />
      {groups.map((group) => (
        // A submenu each, so the menu stays as short as it was (a long one ran off small windows)
        <Menu key={group} positioning={{ position: "after", align: "top" }}>
          <MenuTrigger disableButtonEnhancement>
            <MenuItem icon={<DocumentSearch16Regular />} 
                      disabled={disabled && !MENU.some((entry) => entry.group === group && NO_INDEX.includes(entry.kind))}>
              {group}
            </MenuItem>
          </MenuTrigger>
          <MenuPopover>
            <MenuList>{MENU.filter((entry) => entry.group === group).map(item)}</MenuList>
          </MenuPopover>
        </Menu>
      ))}
    </>
  );
}

// The artifact analyses that take paths, and what they read with none.
const PATH_HINTS: Partial<Record<AnalysisKind, string>> = {
  hashset: "Empty: every file of the volume (on a cloud disk, all of its data is read).",
  evtx: "Empty: /Windows/System32/winevt/Logs and /Windows/System32/config (XP's .evt).",
  "browser-history": "Empty: every profile the index has.",
  mail: "Empty: every .pst, .ost and .dbx, every mbox beside a Thunderbird .msf, NAME.mbox, NAME.mbx and /var/mail files, every Maildir, and every .eml and .emlx.",
  "doc-meta": "Empty: every Office document and PDF the index has, live and deleted.",
  prefetch: "Empty: /Windows/Prefetch.",
  lnk: "Empty: every user's Recent and Office Recent folders (XP's too).",
  jumplists: "Empty: every user's Recent folder.",
  "ps-history": "Empty: every user's PSReadLine folder.",
  shellbags: "Empty: every user's NTUSER.DAT and UsrClass.dat.",
  exif: "Empty: every file named as an image.",
  logins: "Empty: /var/log/wtmp*, btmp*, utmp, lastlog and lastlog2.",
  pcap: "Empty: every .pcap, .pcapng, .cap and .dmp capture on the volume.",
  "text-logs": "Empty: the usual logs in /var/log and its apache2, httpd and nginx folders, and every mIRC/logs folder.",
  linuxaudit: "Empty: audit.log and its old files in /var/log/audit.",
  "systemd-journal": "Empty: /var/log/journal and /run/log/journal (.journal and .journal~).",
  "search-index": "Empty: /ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb.",
  srum: "Empty: /Windows/System32/sru/SRUDB.dat.",
  explorer: "Empty: every user's NTUSER.DAT.",
  "sticky-notes": "Empty: every user's Sticky Notes file.",
  "google-drive": "Empty: every user's Google Drive folders.",
  sqlite: "A database file (its -wal beside it is read too); required.",
};

const CHECKS = ["mftmirr", "i30", "records", "usn", "logfile", "history"] as const;
const REASONS = [
  "DATA_OVERWRITE", "DATA_EXTEND", "DATA_TRUNCATION", "NAMED_DATA_OVERWRITE", "NAMED_DATA_EXTEND",
  "NAMED_DATA_TRUNCATION", "FILE_CREATE", "FILE_DELETE", "EA_CHANGE", "SECURITY_CHANGE", "RENAME_OLD_NAME",
  "RENAME_NEW_NAME", "INDEXABLE_CHANGE", "BASIC_INFO_CHANGE", "HARD_LINK_CHANGE", "COMPRESSION_CHANGE",
  "ENCRYPTION_CHANGE", "OBJECT_ID_CHANGE", "REPARSE_POINT_CHANGE", "STREAM_CHANGE", "TRANSACTED_CHANGE",
  "INTEGRITY_CHANGE", "DESIRED_STORAGE_CLASS_CHANGE", "CLOSE",
];
const AUDIT_KINDS = ["typed input", "denied", "audit settings", "command", "login", "logout", "sign-in check", "session", "account change", "service", "boot or shutdown", "software", "kernel module", "clock", "network", "file", "anomaly", "integrity", "virtual machine", "security policy", "lost records", "other"] as const;     // cdexp/linuxaudit.py KIND_NAMES
const DIFF_ONLY = ["added", "removed", "modified", "moved", "deleted"] as const;

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);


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
  const [rules, setRules] = useState<"none" | "default">("none");
  const [journalRows, setJournalRows] = useState<"records" | "files" | "totals">("records");
  const [closesOnly, setClosesOnly] = useState(false);
  const [lifecycleReasons, setLifecycleReasons] = useState<string[]>([]);
  const [journalUnder, setJournalUnder] = useState("");
  const [keepUnresolved, setKeepUnresolved] = useState(false);
  const [journalExclude, setJournalExclude] = useState("");
  // logfile
  const [record, setRecord] = useState("");
  const [offsets, setOffsets] = useState("");
  const [clockTimes, setClockTimes] = useState("");
  const [containerRoots, setContainerRoots] = useState("");
  const [auditKinds, setAuditKinds] = useState<string[]>([]);
  const [auditAll, setAuditAll] = useState(false);
  const [auditRecords, setAuditRecords] = useState(false);
  const [address, setAddress] = useState("");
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
  const [diffHashChanged, setDiffHashChanged] = useState(false);
  const [diffHashMiB, setDiffHashMiB] = useState("");
  const [diffFetchMiB, setDiffFetchMiB] = useState("");
  const [diffInto, setDiffInto] = useState(false);
  const [diffQuiet, setDiffQuiet] = useState(false);
  const [labelA, setLabelA] = useState("");
  const [labelB, setLabelB] = useState("");
  // the artifact analyses (evtx, prefetch, lnk, mail, doc-meta, ...)
  const [paths, setPaths] = useState("");
  const [after, setAfter] = useState("");
  const [before, setBefore] = useState("");
  const [eventIds, setEventIds] = useState("");
  const [providers, setProviders] = useState("");
  const [byTime, setByTime] = useState(false);
  const [carveFree, setCarveFree] = useState(false);
  const [historyKinds, setHistoryKinds] = useState<string[]>([]);
  const [searchUrls, setSearchUrls] = useState(false);
  const [bodies, setBodies] = useState(false);
  const [clockCorrected, setClockCorrected] = useState(false);
  // check-image: a sample of the chunks instead of the whole image
  // carve
  const [carvePlan, setCarvePlan] = useState<CarvePlan | null>(null);
  const [carveTypes, setCarveTypes] = useState<string[]>([]);
  const [freeOnly, setFreeOnly] = useState(false);
  const [sampling, setSampling] = useState(false);
  const [samplePercent, setSamplePercent] = useState("5");
  const [sampleSeed, setSampleSeed] = useState("");
  const [sampleResume, setSampleResume] = useState(false);
  const [byContent, setByContent] = useState(false);
  const [recovered, setRecovered] = useState(false);
  const [loadedFiles, setLoadedFiles] = useState(false);
  const [names, setNames] = useState("");
  const [sources, setSources] = useState<string[]>([]);
  const [srumTables, setSrumTables] = useState<string[]>([]);
  const [hashing, setHashing] = useState(true);
  const [journalVolume, setJournalVolume] = useState("");
  const [f2fsEarlier, setF2fsEarlier] = useState(false);
  const [grep, setGrep] = useState("");
  const [limit, setLimit] = useState("");
  const [ulProcess, setUlProcess] = useState("");
  const [ulSubsystem, setUlSubsystem] = useState("");
  const [fsePath, setFsePath] = useState("");
  const [fseFlags, setFseFlags] = useState<string[]>([]);
  const [zipOffset, setZipOffset] = useState("");
  const [zipLength, setZipLength] = useState("");
  const [nzStart, setNzStart] = useState("");
  const [nzMinRun, setNzMinRun] = useState("");
  const [nzGranularity, setNzGranularity] = useState("");
  const [nzMaxRuns, setNzMaxRuns] = useState("");
  const [nzLive, setNzLive] = useState(false);
  const [indexStores, setIndexStores] = useState<string[]>([]);
  const [wholeText, setWholeText] = useState(false);
  const [freeTexts, setFreeTexts] = useState("");
  const [sqliteTables, setSqliteTables] = useState("");
  const [sqliteStates, setSqliteStates] = useState<string[]>([]);
  const [freeHex, setFreeHex] = useState("");
  const [freeCase, setFreeCase] = useState(false);
  const [freeEncodings, setFreeEncodings] = useState("");
  const [freeLimit, setFreeLimit] = useState("");
  const [grepRegex, setGrepRegex] = useState("");
  const [yaraRules, setYaraRules] = useState("");
  const [yaraFile, setYaraFile] = useState("");
  const [grepName, setGrepName] = useState("");
  const [grepExclude, setGrepExclude] = useState("");
  const [grepDeleted, setGrepDeleted] = useState<"include" | "exclude" | "only">("include");
  // hashset
  const [hashSets, setHashSets] = useState<{ name: string; kind: string }[] | null>(null);
  const [chosenSets, setChosenSets] = useState<string[]>([]);
  const [hashShow, setHashShow] = useState("matches");
  const [hashDeleted, setHashDeleted] = useState(false);
  const [hashMaxMiB, setHashMaxMiB] = useState("");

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
    setJournalRows("records");
    setClosesOnly(false);
    setLifecycleReasons([]);
    setJournalUnder("");
    setKeepUnresolved(false);
    setJournalExclude("");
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
    setDiffHashChanged(false);
    setDiffInto(false);
    setLabelA("");
    setLabelB("");
    setPaths("");
    setAfter("");
    setBefore("");
    setEventIds("");
    setProviders("");
    setByTime(false);
    setHistoryKinds([]);
    setSearchUrls(false);
    setBodies(false);
    setClockCorrected(false);
    setCarvePlan(null);
    setCarveTypes(CARVE_TYPES.map(([type]) => type));
    setFreeOnly(false);
    setSampling(false);
    setSamplePercent("5");
    setSampleSeed("");
    setSampleResume(false);
    setByContent(false);
    setRecovered(false);
    setLoadedFiles(false);
    setNames("");
    setSources([]);
    setHashing(true);
    setF2fsEarlier(false);
    setGrep("");
    setLimit("");
    setUlProcess("");
    setUlSubsystem("");
    setFsePath("");
    setGrepRegex("");
    setGrepName("");
    setGrepExclude("");
    setGrepDeleted("include");
    setFseFlags([]);
    setZipOffset("");
    setZipLength("");
    setNzStart("");
    setNzMinRun("");
    setNzGranularity("");
    setNzMaxRuns("");
    setNzLive(false);
    setIndexStores([]);
    setWholeText(false);
    setUseFolder(false);
    setFolder(stampedFolder(home, request.disk, request.kind === "check-volume" ? "badclus" : request.kind));
    setChosenSets([]);
    setHashShow("matches");
    setHashDeleted(false);
    setHashMaxMiB("");
    // the 22 the reset left out, so one request's choices never carry into the next (the engineering review's
    // D-824), each to its useState start
    setAllRegions(false);
    setCarveFree(false);
    setDiffQuiet(false);
    setDiffHashMiB("");
    setDiffFetchMiB("");
    setDiskOffset(false);
    setExtractDeleted(false);
    setFreeCase(false);
    setFreeHex("");
    setFreeEncodings("");
    setFreeLimit("");
    setFreeTexts("");
    setIntegrity(false);
    setJournalVolume("");
    setMaxSizeGiB("16");
    setOffsets("");
    setClockTimes("");
    setContainerRoots("");
    setAuditKinds([]);
    setAuditAll(false);
    setAuditRecords(false);
    setAddress("");
    setOldPages(false);
    setRamSlack(false);
    setSlackToo(false);
    setSqliteStates([]);
    setSqliteTables("");
    setSrumTables([]);
    setUnownedToo(false);
    setYaraFile("");
    setYaraRules("");
    if (request.kind === "hashset") {
      setHashSets(null);
      api.hashSets().then(
        (list) => {
          setHashSets(list);
          setChosenSets(list.map((s) => s.name));
        },
        (e) => setError(e instanceof Error ? e.message : String(e)),
      );
    }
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
    if (request.kind === "carve") {
      let closed = false;       // a slow answer is not for the dialog opened after it
      api.carvePlan(request.disk, request.volume).then(
        (plan) => !closed && setCarvePlan(plan),
        (e) => !closed && setError(e instanceof Error ? e.message : String(e)),
      );
      return () => {
        closed = true;
      };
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
      case "carve":
        if (!carveTypes.length) return "Choose at least one kind of picture.";
        return { out: folder.trim(), types: carveTypes.join(","), ...(freeOnly ? { free_only: true } : {}) };
      case "check-disk":
        return useFolder ? { extract: folder.trim(), ...(allRegions ? { extract_all: true } : {}) } : {};
      case "check-image": {
        if (!sampling) return {};
        const share = samplePercent.trim(), seed = sampleSeed.trim();
        if (!/^\d*\.?\d+$/.test(share) || !(Number(share) > 0 && Number(share) <= 100))
          return "The share to sample is a percentage above 0, up to 100.";
        if (seed && !/^\d+$/.test(seed)) return "The seed is a whole number.";
        return { sample: share, ...(seed ? { seed } : {}), ...(sampleResume ? { resume: true } : {}) };
      }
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
        if (ref.trim()) b.ref = ref.trim();      // the server says what a segment looks like
        if (rules === "default") b.rules = "default";
        if (journalUnder.trim()) {
          b.under = journalUnder.trim();
          if (keepUnresolved) b.keep_unresolved = true;
        }
        if (lines(journalExclude).length) b.exclude = lines(journalExclude);
        if (closesOnly) b.closes_only = true;
        if (journalRows === "totals") b.summary = true;
        if (journalRows === "files") {
          b.lifecycles = true;
          if (lifecycleReasons.length) b.lifecycle_reason = lifecycleReasons;
        }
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
        return { deleted, ...(clockCorrected ? { clock_corrected: true } : {}) };
      case "collect": {
        const gib = Number(maxSizeGiB.trim() || "0");
        if (!Number.isFinite(gib) || gib < 0) return "The size limit must be a number of GiB (0: no limit).";
        const b: Record<string, unknown> = { deleted, streams, max_size: Math.round(gib * 2 ** 30) };
        if (chosen.length) b.targets = chosen;
        if (dryRun) b.dry_run = true;
        else b.output = folder.trim();
        return b;
      }
      case "diff": {
        if (!otherDisk || !otherVolume) return "Choose the disk and volume to compare with.";
        const cap = diffHash || diffHashChanged ? hashCap() : {};
        if (typeof cap === "string") return cap;
        const most = fetchLimit();
        if (typeof most === "string") return most;
        return { other_disk: otherDisk, other_volume: otherVolume, ...cap, ...most, ...(diffOnly.length ? { only: diffOnly } : {}),
                 ...(rootA.trim() ? { root_a: rootA.trim() } : {}), ...(rootB.trim() ? { root_b: rootB.trim() } : {}),
                 ...(diffUnder.trim() ? { under: diffUnder.trim() } : {}),
                 ...(diffExclude.trim() ? { exclude: diffExclude.split("\n").map((x) => x.trim()).filter(Boolean) } : {}),
                 ...(diffDeleted ? { deleted: true } : {}), ...(diffHash ? { hash: true } : diffHashChanged ? { hash_changed: true } : {}),
                 ...(diffInto ? { into_images: true } : {}),
                 ...(diffQuiet ? { noise: "exclude" } : {}),
                 ...(labelA.trim() ? { label_a: labelA.trim() } : {}), ...(labelB.trim() ? { label_b: labelB.trim() } : {}) };
      }
      case "pageranges":
        return {};
      case "clock-changes":
        return lines(clockTimes).length ? { check_times: lines(clockTimes) } : {};
      case "containers":
        return lines(containerRoots).length ? { root: lines(containerRoots) } : {};
      case "ext-journal":
        return journalVolume.trim() ? { journal_volume: journalVolume.trim() } : {};
      case "packages":
      case "webapps":
      case "ai-agents":
      case "ai-settings":
      case "browser-profiles":
      case "burns":
      case "forte-agent":
      case "launched":
      case "zfs-history":
      case "mft-search":
      case "crypto-inventory":
        return {};
      case "ext-deleted":
        return { ...(hashing ? {} : { hash: false }), ...times(),
                 ...(journalVolume.trim() ? { journal_volume: journalVolume.trim() } : {}) };
      case "f2fs-deleted":
        return { ...(hashing ? {} : { hash: false }), ...(f2fsEarlier ? { earlier: true } : {}) };
      case "reiserfs-deleted":
        return hashing ? {} : { hash: false };
      case "sqlite": {
        const list = lines(paths);
        if (!list.length) return "Enter the database file to read.";
        return { path: list, ...(lines(sqliteTables).length ? { table: lines(sqliteTables) } : {}),
                 ...(sqliteStates.length ? { state: sqliteStates } : {}) };
      }
      case "grep": {
        const texts = lines(freeTexts), hexes = lines(freeHex), regexes = lines(grepRegex);
        const encodings = freeEncodings.split(/[\s,]+/).filter(Boolean);
        if (!texts.length && !hexes.length && !regexes.length) return "Enter text, hex bytes or a regular expression to find.";
        if (hexes.some((h) => !/^([0-9a-fA-F]{2}\s*)+$/.test(h))) return "Hex bytes are pairs of hex digits, like 4d5a90.";
        const mib = freeLimit.trim();
        if (mib && !/^\d+$/.test(mib)) return "The size limit is a whole number of MiB.";
        return { ...(texts.length ? { text: texts } : {}), ...(hexes.length ? { hex: hexes } : {}),
                 ...(regexes.length ? { regex: regexes } : {}), ...(freeCase ? { ignore_case: true } : {}),
                 ...(encodings.length ? { encoding: encodings } : {}),
                 ...(grepName.trim() ? { name: grepName.trim() } : {}), ...(fsePath.trim() ? { under: fsePath.trim() } : {}),
                 ...(lines(grepExclude).length ? { exclude: lines(grepExclude) } : {}),
                 ...(grepDeleted !== "include" ? { deleted: grepDeleted } : {}),
                 ...(mib ? { max_size: Number(mib) * 1048576 } : {}) };
      }
      case "yara": {
        if (!yaraRules.trim()) return "Enter YARA rules, or load a rules file.";
        if (new Blob([yaraRules]).size > 1000000) return "The rules are more than 1 MB: scan with `cdexp yara --rules` at the terminal.";
        const mib = freeLimit.trim();
        if (mib && !/^\d+$/.test(mib)) return "The size limit is a whole number of MiB.";
        return { rules: yaraRules,
                 ...(grepName.trim() ? { name: grepName.trim() } : {}), ...(fsePath.trim() ? { under: fsePath.trim() } : {}),
                 ...(lines(grepExclude).length ? { exclude: lines(grepExclude) } : {}),
                 ...(grepDeleted !== "include" ? { deleted: grepDeleted } : {}),
                 ...(mib ? { max_size: Number(mib) * 1048576 } : {}) };
      }
      case "free-search": {
        const texts = lines(freeTexts), hexes = lines(freeHex);
        const encodings = freeEncodings.split(/[\s,]+/).filter(Boolean);
        if (!texts.length && !hexes.length) return "Enter text or hex bytes to find.";
        if (hexes.some((h) => !/^([0-9a-fA-F]{2}\s*)+$/.test(h))) return "Hex bytes are pairs of hex digits, like 4d5a90.";
        const mib = freeLimit.trim();
        if (mib && !/^\d+$/.test(mib)) return "The limit is a whole number of MiB.";
        return { ...(texts.length ? { text: texts } : {}), ...(hexes.length ? { hex: hexes } : {}),
                 ...(freeCase ? { ignore_case: true } : {}),
                 ...(encodings.length ? { encoding: encodings } : {}), ...(mib ? { max_bytes: Number(mib) * 1048576 } : {}) };
      }
      case "evtx": {
        const ids = eventIds.split(/[\s,]+/).filter(Boolean);
        if (ids.some((x) => !/^\d+$/.test(x) || Number(x) > 65535)) return "Event IDs are whole numbers from 0 to 65535.";
        return { ...withPaths(), ...(ids.length ? { ids: ids.map(Number) } : {}),
                 ...(lines(providers).length ? { providers: lines(providers) } : {}), ...times(),
                 ...(byTime ? { sort: "time" } : {}), ...(carveFree ? { free: true } : {}) };
      }
      case "browser-history":
        return { ...withPaths(), ...(historyKinds.length ? { kinds: historyKinds } : {}), ...times(),
                 ...(searchUrls ? { search_urls: true } : {}),
                 ...(clockCorrected && request?.fsType === "ntfs" ? { clock_corrected: true } : {}) };
      case "mail":
        return { ...withPaths(), ...(bodies ? { bodies: true } : {}) };
      case "mail-diff":
        if (!otherDisk || !otherVolume) return "Choose the disk and volume to compare with.";
        return { other_disk: otherDisk, other_volume: otherVolume };
      case "doc-meta":
        if (byContent && !lines(paths).length) return "Reading by contents needs a folder: enter one.";
        return { ...withPaths(), ...(byContent ? { by_content: true } : {}), ...(recovered ? { recovered: true } : {}) };
      case "prefetch":
        return { ...withPaths(), ...(loadedFiles ? { files: true } : {}),
                 ...(lines(names).length ? { name: lines(names) } : {}) };
      case "execution":
        return sources.length ? { sources } : {};
      case "srum":
        return { ...withPaths(), ...(srumTables.length ? { tables: srumTables } : {}) };
      case "installs": {
        const packages = grep.split(/[\s,]+/).filter(Boolean);
        return packages.length ? { files: packages, ...(loadedFiles ? { check: true } : {}) } : {};
      }
      case "tasks":
      case "tcc":
      case "recent":
        return {};
      case "xfs-deleted":
        return hashing ? {} : { no_hash: true };
      case "xfs-log":
        return { ...(hashing ? {} : { no_hash: true }), ...(journalVolume.trim() ? { log_volume: journalVolume.trim() } : {}) };
      case "spotlight":
        return { ...(grep.trim() ? { grep: grep.trim() } : {}), ...(loadedFiles ? { deleted_only: true } : {}),
                 ...(wholeText ? { attributes: true } : {}) };
      case "ds-store":
        return { ...(fsePath.trim() ? { under: fsePath.trim() } : {}), ...(loadedFiles ? { records: true } : {}) };
      case "quarantine":
      case "persistence":
        return loadedFiles ? { all: true } : {};
      case "fsevents":
        return { ...(fsePath.trim() ? { path: fsePath.trim() } : {}), ...(grep.trim() ? { grep: grep.trim() } : {}),
                 ...(fseFlags.length ? { flags: fseFlags } : {}) };
      case "biome":
        return lines(names).length ? { streams: lines(names) } : {};
      case "explorer":
      case "sticky-notes":
      case "google-drive":
      case "lnk":
      case "jumplists":
      case "ps-history":
      case "shellbags":
      case "exif":
      case "logins":
      case "pcap":
        return withPaths();
      case "text-logs":
        return { ...withPaths(), ...(address.trim() ? { address: address.trim() } : {}),
                 ...(grep.trim() ? { grep: grep.trim() } : {}), ...times() };
      case "linuxaudit":
        return { ...withPaths(), ...(auditKinds.length ? { kind: auditKinds } : {}), ...(auditAll ? { all: true } : {}),
                 ...(auditRecords ? { records: true } : {}), ...(grep.trim() ? { grep: grep.trim() } : {}), ...times() };
      case "systemd-journal": {
        const most = limit.trim();
        if (most && !/^0*[1-9]\d*$/.test(most)) return "The limit is a whole number of entries, 1 or more.";
        return { ...withPaths(), ...(lines(names).length ? { unit: lines(names) } : {}),
                 ...(grep.trim() ? { grep: grep.trim() } : {}), ...times(), ...(most ? { limit: Number(most) } : {}),
                 ...(loadedFiles ? { fields: true } : {}) };
      }
      case "unified-log":
        return { ...times(), ...(grep.trim() ? { grep: grep.trim() } : {}), ...(loadedFiles ? { fast: true } : {}),
                 ...(ulProcess.trim() ? { process: ulProcess.trim() } : {}),
                 ...(ulSubsystem.trim() ? { subsystem: ulSubsystem.trim() } : {}) };
      case "search-index":
        return { ...withPaths(), ...(indexStores.length ? { stores: indexStores } : {}),
                 ...(grep.trim() ? { grep: grep.trim() } : {}), ...(wholeText ? { text: true } : {}) };
      case "hashset": {
        if (!chosenSets.length) return "Choose a hash set.";
        const mib = hashMaxMiB.trim();
        if (mib && !/^\d+$/.test(mib)) return "The size limit is a whole number of MiB.";
        return { sets: chosenSets, ...withPaths(), ...(hashShow !== "matches" ? { show: hashShow } : {}),
                 ...(hashDeleted ? { deleted: true } : {}), ...(mib ? { max_size: Number(mib) * 1048576 } : {}) };
      }
      case "nonzero-map": {
        const number = (x: string) => /^(\d+|0x[0-9a-fA-F]+)$/.test(x.trim());
        const fields: [string, string, string][] = [["start", nzStart, "The start"], ["min_run", nzMinRun, "The shortest run"],
                                                    ["granularity", nzGranularity, "The block size"],
                                                    ["max_runs", nzMaxRuns, "The most runs"]];
        const bad = fields.find(([, v]) => v.trim() && !number(v));
        if (bad) return `${bad[2]} is a whole number, or hex with 0x.`;
        return { ...Object.fromEntries(fields.filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()])),
                 ...(nzLive ? { live: true } : {}) };
      }
      case "zipscan": {
        const number = (x: string) => /^(\d+|0x[0-9a-fA-F]+)$/.test(x.trim());
        if (zipOffset.trim() && !number(zipOffset)) return "The offset is a whole number of bytes, or hex with 0x.";
        if (zipLength.trim() && !number(zipLength)) return "The length is a whole number of bytes, or hex with 0x.";
        if (!path.trim() || path.trim() === "/") return "Enter the file to scan.";
        return { path: path.trim(), ...(zipOffset.trim() ? { offset: zipOffset.trim() } : {}),
                 ...(zipLength.trim() ? { length: zipLength.trim() } : {}) };
      }
    }
  };

  function withPaths(): Record<string, unknown> {
    const list = lines(paths);
    return list.length ? { path: list } : {};
  }
  // diff's --hash-max-size as typed: nothing for no limit, or what is wrong with it
  function hashCap(): { hash_max_size?: number } | string {
    const mib = diffHashMiB.trim();
    if (!mib) return {};
    return /^0*[1-9]\d*$/.test(mib) ? { hash_max_size: Number(mib) * 1048576 } : "The largest file to hash is a whole number of MiB, 1 or more.";
  }

  // diff's --fetch-limit as typed, likewise
  function fetchLimit(): { fetch_limit?: number } | string {
    const mib = diffFetchMiB.trim();
    if (!mib) return {};
    return /^\d+$/.test(mib) ? { fetch_limit: Number(mib) * 1048576 } : "The most to download is a whole number of MiB, 0 or more.";
  }

  // the diff as --hash-estimate takes it: the dialog's options, the size limit whether or not contents are ticked, and not the most to download
  function estimateOptions(): Record<string, unknown> | string {
    const diff = body(), cap = hashCap();
    return typeof diff === "string" ? diff : typeof cap === "string" ? cap : { ...diff, ...cap, fetch_limit: undefined };
  }

  function times(): Record<string, unknown> {
    return { ...(after.trim() ? { after: after.trim() } : {}), ...(before.trim() ? { before: before.trim() } : {}) };
  }

  const submit = async () => {
    let b = body();
    if (typeof b === "string") return setError(b);
    // of the journal, only with its records: totals and one row per file have no time of each record to correct
    if (clockCorrected && CLOCK_KINDS.includes(kind) && request.fsType === "ntfs" && !(kind === "journal" && journalRows !== "records"))
      b = { ...b, clock_corrected: true };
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

              {kind === "check-volume" && request.fsType === "fat" && (
                <span>
                  Compares the FAT copies and FAT32&apos;s backup boot sector, checks FSInfo&apos;s free count and the
                  volume&apos;s dirty flags, follows every live file&apos;s and folder&apos;s cluster chain (loops, cross-links,
                  chains shorter or longer than the size needs), and lists clusters in use that nothing reaches (what
                  chkdsk would gather into FOUND.000). Nothing is repaired.
                </span>
              )}

              {kind === "check-volume" && request.fsType === "exfat" && (
                <span>
                  Checks the boot region&apos;s checksums and its backup copy, the volume&apos;s dirty and media-failure flags and
                  its percent in use, every live entry set&apos;s checksum and name hash, each live file&apos;s and folder&apos;s
                  clusters (a FAT chain, or a contiguous run) against the allocation bitmap, cross-links, and clusters
                  the bitmap marks in use that nothing reaches. Nothing is repaired.
                </span>
              )}

              {kind === "check-volume" && request.fsType === "udf" && (
                <span>
                  Checks the anchors at sectors 256, N-256 and N, every descriptor&apos;s CRC, the main volume descriptor
                  sequence against its reserve copy, and the logical volume integrity descriptor: open or closed, its free
                  space, file and directory counts and next unique ID against the volume&apos;s. Nothing is repaired.
                </span>
              )}

              {kind === "check-volume" && request.fsType === "xfs" && (
                <span>
                  Checks the checksum that Linux wrote into every block of the volume&apos;s own structures, and that each
                  block is where it says it belongs: allocation group headers, B+trees, inodes, folders, extended
                  attributes and symbolic links. XFS keeps no checksum of files&apos; contents, and version 4 volumes have
                  none at all. Nothing is repaired.
                </span>
              )}

              {kind === "check-volume" && request.fsType === "btrfs" && (
                <>
                  <span>
                    Checks the superblock&apos;s copies, and every copy of every block of the volume&apos;s trees (folders,
                    names, times, places of files, checksums), as Linux&apos;s <span className="mono">btrfs scrub</span>{" "}
                    does. Nothing is repaired.
                  </span>
                  <Checkbox
                    checked={integrity}
                    onChange={(_, d) => setIntegrity(!!d.checked)}
                    label="Also check every copy of all data that has a checksum: reads file data (--integrity)"
                  />
                </>
              )}

              {kind === "check-volume" && !["refs", "fat", "exfat", "udf", "xfs", "btrfs"].includes(request.fsType ?? "") && (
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
                  <Field label="Checks (--only)" hint="None ticked: mftmirr, i30, records (whole-second times in all eight, which needs no log), usn and logfile, plus history with older copies.">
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
                    <Field label="MFT segment (--ref)" hint="The file, or files in it; SEGMENT-SEQUENCE: that file alone" style={{ flex: 1 }}>
                      <Input className="mono" value={ref} onChange={(_, d) => setRef(d.value)} />
                    </Field>
                  </div>
                  <Field label="In this folder (--under)" hint="A path on the volume. Empty: every folder.">
                    <Input className="mono" value={journalUnder} placeholder="/Users" onChange={(_, d) => setJournalUnder(d.value)} />
                  </Field>
                  {journalUnder.trim() && (
                    <Checkbox checked={keepUnresolved} onChange={(_, d) => setKeepUnresolved(!!d.checked)}
                              label="Also files whose folder is not known (--keep-unresolved)" />
                  )}
                  <Field label="Leave out (--exclude)" hint="Path patterns, one on each line; wildcards * and ?">
                    <Textarea className="mono" rows={2} value={journalExclude} onChange={(_, d) => setJournalExclude(d.value)} />
                  </Field>
                  <Field label="Rules (--rules)">
                    <RadioGroup value={rules} onChange={(_, d) => setRules(d.value as typeof rules)} layout="horizontal">
                      <Radio value="none" label="None" />
                      <Radio value="default" label="Built-in set" />
                    </RadioGroup>
                  </Field>
                  <Field label="Rows">
                    <RadioGroup value={journalRows} onChange={(_, d) => setJournalRows(d.value as typeof journalRows)}>
                      <Radio value="records" label="Each record" />
                      <Radio value="files" label="One for each file: its history (--lifecycles)" />
                      <Radio value="totals" label="Totals only (--summary)" />
                    </RadioGroup>
                  </Field>
                  {journalRows === "files" && (
                    <Field label="Only files that had one of these reasons (--lifecycle-reason)" hint="None: every file. Each file's whole history is kept.">
                      <Dropdown multiselect placeholder="Any reason" selectedOptions={lifecycleReasons} value={lifecycleReasons.join(", ")}
                                onOptionSelect={(_, d) => setLifecycleReasons(d.selectedOptions)}>
                        {REASONS.map((r) => (
                          <Option key={r} value={r}>
                            {r}
                          </Option>
                        ))}
                      </Dropdown>
                    </Field>
                  )}
                  <Checkbox checked={closesOnly} onChange={(_, d) => setClosesOnly(!!d.checked)}
                            label="One record for each change, not one for each step of it (--closes-only)" />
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

              {kind === "clock-changes" && (
                <Field label="Times to check (--check-time)" hint="One per line, at most 200: ISO 8601, UTC unless it says otherwise. Each is judged in the results: written on a wrong clock or not, or not known. Empty: only the changes.">
                  <Textarea className="mono" value={clockTimes} onChange={(_, d) => setClockTimes(d.value)} rows={3} resize="vertical" />
                </Field>
              )}

              {kind === "containers" && (
                <Field label="Other stores (--root)" hint="One per line, ENGINE:PATH, for a store that nothing on this volume names: docker:/docker on a volume that was mounted at /var/lib. ENGINE is docker, podman or containerd. Empty: the usual folders and those that the configuration names.">
                  <Textarea className="mono" value={containerRoots} onChange={(_, d) => setContainerRoots(d.value)} rows={3} resize="vertical" />
                </Field>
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

              {PATH_HINTS[kind] !== undefined && (
                <Field label="Paths (PATH ...)" hint={kind === "sqlite" ? `One per line. ${PATH_HINTS[kind]}` : `One per line: a file, or a folder for every one under it. ${PATH_HINTS[kind]}`}>
                  <Textarea className="mono" value={paths} onChange={(_, d) => setPaths(d.value)} rows={2} resize="vertical" />
                </Field>
              )}
              {(kind === "evtx" || kind === "browser-history" || kind === "text-logs" || kind === "linuxaudit" || kind === "ext-deleted" ||
                kind === "systemd-journal" || kind === "unified-log") && (
                <div style={{ display: "flex", gap: 8 }}>
                  <Field label="After (--after)" hint="ISO 8601; UTC unless it says otherwise" style={{ flex: 1 }}>
                    <Input className="mono" value={after} placeholder="2015-03-24T00:00:00Z" onChange={(_, d) => setAfter(d.value)} />
                  </Field>
                  <Field label="Before (--before)" style={{ flex: 1 }}>
                    <Input className="mono" value={before} onChange={(_, d) => setBefore(d.value)} />
                  </Field>
                </div>
              )}
              {kind === "evtx" && (
                <>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Event IDs (--id)" hint="Separated by spaces or commas" style={{ flex: 1 }}>
                      <Input className="mono" value={eventIds} placeholder="4624 4625" onChange={(_, d) => setEventIds(d.value)} />
                    </Field>
                    <Field label="Providers (--provider)" hint="One per line, any case" style={{ flex: 1 }}>
                      <Textarea className="mono" value={providers} onChange={(_, d) => setProviders(d.value)} rows={1} resize="vertical" />
                    </Field>
                  </div>
                  <Checkbox checked={byTime} onChange={(_, d) => setByTime(!!d.checked)} label="All rows by time, not each file in record order (--sort time)" />
                  <Checkbox checked={carveFree} onChange={(_, d) => setCarveFree(!!d.checked)} label="Also carve chunks from free space, NTFS and ext (--free: reads all of it)" />
                </>
              )}
              {kind === "browser-history" && (
                <Field label="Kinds (--kind)" hint="None ticked: all. Use: the time on a page and the keys pressed (Firefox). Tab: open and recently closed tabs (Firefox, Chromium browsers)">
                  <div style={{ display: "flex", gap: 12 }}>
                    {["visit", "search", "download", "use", "tab"].map((k) => (
                      <Checkbox key={k} label={k} checked={historyKinds.includes(k)}
                                onChange={(_, d) => setHistoryKinds(toggle(historyKinds, k, !!d.checked))} />
                    ))}
                  </div>
                </Field>
              )}
              {kind === "browser-history" && (
                <Checkbox checked={searchUrls} onChange={(_, d) => setSearchUrls(!!d.checked)}
                          label="A row for every visit of a search's URL, not one for each search (--search-urls)" />
              )}
              {kind === "browser-history" && request?.fsType === "ntfs" && (
                <Checkbox
                  checked={clockCorrected}
                  onChange={(_, d) => setClockCorrected(!!d.checked)}
                  label="Beside each time written on a fast clock that Windows later set back, the corrected time (--clock-corrected; an inference, said in clock_note)"
                />
              )}
              {kind === "mail" && (
                <Checkbox checked={bodies} onChange={(_, d) => setBodies(!!d.checked)} label="Each message's whole text in a body column (--bodies)" />
              )}
              {kind === "doc-meta" && (
                <>
                  <Checkbox checked={byContent} onChange={(_, d) => setByContent(!!d.checked)}
                            label="Under the folders named, also documents under names that are not a document's (renamed, perhaps to hide them), found by their first bytes (--by-content)" />
                  <Checkbox checked={recovered} onChange={(_, d) => setRecovered(!!d.checked)}
                            label="Also the documents this volume's recovery finds: fat-orphans, udf-history or ext-deleted (--recovered)" />
                </>
              )}
              {kind === "prefetch" && (
                <>
                  <Field label="Executables (--name)" hint="One per line, wildcards * and ?, any case; picked by the files' names before any is read">
                    <Textarea className="mono" value={names} onChange={(_, d) => setNames(d.value)} rows={1} resize="vertical" />
                  </Field>
                  <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)} label="List the files each run loaded (--files)" />
                </>
              )}
              {kind === "execution" && (
                <Field label="Sources (--source)" hint="None ticked: all four">
                  <div style={{ display: "flex", gap: 12 }}>
                    {["userassist", "shimcache", "amcache", "bam"].map((k) => (
                      <Checkbox key={k} label={k} checked={sources.includes(k)}
                                onChange={(_, d) => setSources(toggle(sources, k, !!d.checked))} />
                    ))}
                  </div>
                </Field>
              )}
              {kind === "quarantine" && (
                <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                          label="Every file macOS marked, not only downloads (--all; sandboxed apps' files are marked too)" />
              )}
              {kind === "spotlight" && (
                <>
                  <Field label="Paths holding (--grep)" hint="Plain text, any case">
                    <Input className="mono" value={grep} placeholder="/Users/" onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                            label="Only items whose file is no longer on the volume (--deleted-only)" />
                  <Checkbox checked={wholeText} onChange={(_, d) => setWholeText(!!d.checked)}
                            label="Every value Spotlight kept, as JSON (--attributes)" />
                </>
              )}
              {kind === "ds-store" && (
                <>
                  <Field label="Under (--under)" hint="Only .DS_Store files under this folder; empty: the whole volume">
                    <Input className="mono" value={fsePath} placeholder="/Users" onChange={(_, d) => setFsePath(d.value)} />
                  </Field>
                  <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                            label="One row per record, with its code and value (--records)" />
                </>
              )}
              {kind === "installs" && (
                <>
                  <Field label="Files of these packages (--files)"
                         hint="Package identifiers or patterns, separated by spaces: com.apple.pkg.* or * for all. Empty: the install history and receipts">
                    <Input className="mono" value={grep} placeholder="com.example.*" onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Checkbox checked={loadedFiles} disabled={!grep.trim()} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                            label="Read each file and compare its checksum too (--check)" />
                </>
              )}
              {kind === "persistence" && (
                <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                          label="All of them (--all): Windows services that start only on request or are disabled, Apple's own jobs, and every unit of Linux packages" />
              )}
              {kind === "fsevents" && (
                <>
                  <Field label="Paths holding (--grep)" hint="Plain text, any case">
                    <Input className="mono" value={grep} placeholder="/Users/" onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Field label="Flags (--flag)" hint="None ticked: every record; ticked: records with any of them">
                    <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                      {["created", "removed", "renamed", "modified", "inode-metadata", "mode-or-owner", "xattr-modified",
                        "xattr-removed", "finder-info", "cloned", "mount-or-unmount"].map((k) => (
                        <Checkbox key={k} label={k} checked={fseFlags.includes(k)}
                                  onChange={(_, d) => setFseFlags(toggle(fseFlags, k, !!d.checked))} />
                      ))}
                    </div>
                  </Field>
                  <Field label="Folder (--path)" hint="Empty: /.fseventsd, the volume's own">
                    <Input className="mono" value={fsePath} placeholder="/.fseventsd" onChange={(_, d) => setFsePath(d.value)} />
                  </Field>
                </>
              )}
              {kind === "biome" && (
                <Field label="Streams (--stream)" hint="One per line, such as App.InFocus or App.WebUsage; empty: every stream">
                  <Textarea className="mono" value={names} onChange={(_, d) => setNames(d.value)} rows={1} resize="vertical" />
                </Field>
              )}
              {kind === "srum" && (
                <Field label="Tables (--table)" hint="None ticked: all three">
                  <div style={{ display: "flex", gap: 12 }}>
                    {["network", "app", "connectivity"].map((k) => (
                      <Checkbox key={k} label={k} checked={srumTables.includes(k)}
                                onChange={(_, d) => setSrumTables(toggle(srumTables, k, !!d.checked))} />
                    ))}
                  </div>
                </Field>
              )}
              {kind === "search-index" && (
                <>
                  <Field label="Stores (--store)" hint="None ticked: every store">
                    <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                      {["file", "mapi15", "iehistory", "StickyNotes", "csc"].map((k) => (
                        <Checkbox key={k} label={k} checked={indexStores.includes(k)}
                                  onChange={(_, d) => setIndexStores(toggle(indexStores, k, !!d.checked))} />
                      ))}
                    </div>
                  </Field>
                  <Field label="Matching (--grep)" hint="A regular expression, any case, on path, URL, subject and indexed text">
                    <Input className="mono" value={grep} onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Checkbox checked={wholeText} onChange={(_, d) => setWholeText(!!d.checked)} label="Each item's whole indexed text (--text)" />
                </>
              )}
              {kind === "systemd-journal" && (
                <>
                  <Field label="Units (--unit)" hint="One per line: entries from or about these units; * and ? as wildcards; a name with no type is a .service">
                    <Textarea className="mono" value={names} onChange={(_, d) => setNames(d.value)} rows={1} resize="vertical" />
                  </Field>
                  <Field label="Messages matching (--grep)" hint="A regular expression, any case">
                    <Input className="mono" value={grep} onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Field label="Stop after (--limit)" hint="A number of entries. Empty: every entry.">
                    <Input className="mono" value={limit} inputMode="numeric" onChange={(_, d) => setLimit(d.value)} />
                  </Field>
                  <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                            label="Every field of each entry too, as JSON (--fields)" />
                </>
              )}
              {kind === "unified-log" && (
                <>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Process (--process)" hint="Part of its path, any case" style={{ flex: 1 }}>
                      <Input className="mono" value={ulProcess} placeholder="Safari" onChange={(_, d) => setUlProcess(d.value)} />
                    </Field>
                    <Field label="Subsystem (--subsystem)" hint="Its beginning" style={{ flex: 1 }}>
                      <Input className="mono" value={ulSubsystem} placeholder="com.apple.TCC" onChange={(_, d) => setUlSubsystem(d.value)} />
                    </Field>
                  </div>
                  <Field label="Messages matching (--grep)" hint="A regular expression, any case">
                    <Input className="mono" value={grep} onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Checkbox checked={loadedFiles} onChange={(_, d) => setLoadedFiles(!!d.checked)}
                            label="Fast with a time window (--fast): skip the parts of the logs their catalogs date outside it. Those dates can be edited; the skipped parts are counted in the notes" />
                </>
              )}
              {kind === "text-logs" && (
                <>
                  <Field label="Address (--address)" hint="One IP address or host: every line and login record naming it, from all the logs, in time order. Empty: every line.">
                    <Input className="mono" value={address} onChange={(_, d) => setAddress(d.value)} />
                  </Field>
                  <Field label="Lines matching (--grep)" hint="A regular expression">
                    <Input className="mono" value={grep} onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                </>
              )}
              {kind === "linuxaudit" && (
                <>
                  <Field label="Kinds (--kind)" hint="Empty: every kind but file and other, which are counted and left out.">
                    <Dropdown multiselect selectedOptions={auditKinds} value={auditKinds.join(", ")} placeholder="Every kind but file and other"
                              onOptionSelect={(_, d) => setAuditKinds(d.selectedOptions)}>
                      {AUDIT_KINDS.map((k) => <Option key={k} value={k}>{k}</Option>)}
                    </Dropdown>
                  </Field>
                  <Field label="Events matching (--grep)" hint="A regular expression">
                    <Input className="mono" value={grep} onChange={(_, d) => setGrep(d.value)} />
                  </Field>
                  <Checkbox checked={auditAll} onChange={(_, d) => setAuditAll(!!d.checked)} label="The kinds file and other too (--all)" />
                  <Checkbox checked={auditRecords} onChange={(_, d) => setAuditRecords(!!d.checked)} label="One row per record of the log (--records)" />
                </>
              )}
              {(kind === "ext-deleted" || kind === "xfs-deleted" || kind === "xfs-log") && (
                <Checkbox checked={hashing} onChange={(_, d) => setHashing(!!d.checked)}
                          label={kind === "xfs-log"
                            ? "Read the free blocks of each file no longer there for its SHA-256 (off: --no-hash, faster)"
                            : "Read each recoverable file for its type and SHA-256 (off: --no-hash, faster)"} />
              )}
              {kind === "f2fs-deleted" && (
                <>
                  <span>
                    F2FS leaves a deleted file's inode in its log until the segment is cleaned: this reads every node
                    segment and lists the files whose inode copies are no longer live, with their own names, folders,
                    times and the data those copies still name.
                  </span>
                  <Checkbox checked={hashing} onChange={(_, d) => setHashing(!!d.checked)}
                            label="Read each file's data for its SHA-256 (off: --no-hash, faster)" />
                  <Checkbox checked={f2fsEarlier} onChange={(_, d) => setF2fsEarlier(!!d.checked)}
                            label="Also earlier versions of live files (--earlier)" />
                </>
              )}
              {kind === "reiserfs-deleted" && (
                <>
                  <span>
                    ReiserFS logs whole leaves of its tree: this reads the journal's committed transactions and lists
                    the files and folders their copies of leaves still hold and the live tree does not, with their
                    names, folders, times and data. The journal is a ring: only its latest transactions are there.
                  </span>
                  <Checkbox checked={hashing} onChange={(_, d) => setHashing(!!d.checked)}
                            label="Read each file's data for its SHA-256 (off: --no-hash, faster)" />
                </>
              )}
              {kind === "sqlite" && (
                <>
                  <Field label="Tables (--table)" hint="One per line; empty: every table">
                    <Textarea className="mono" value={sqliteTables} onChange={(_, d) => setSqliteTables(d.value)} rows={2} />
                  </Field>
                  <Field label="States (--state)" hint="None ticked: all">
                    <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                      {["live", "older copy", "deleted"].map((k) => (
                        <Checkbox key={k} label={k} checked={sqliteStates.includes(k)}
                                  onChange={(_, d) => setSqliteStates(toggle(sqliteStates, k, !!d.checked))} />
                      ))}
                    </div>
                  </Field>
                </>
              )}
              {kind === "grep" && (
                <>
                  <Field label="Text (--text)" hint="One per line; each searched as UTF-8, as UTF-16LE and in the character sets below">
                    <Textarea className="mono" value={freeTexts} onChange={(_, d) => setFreeTexts(d.value)} rows={2} />
                  </Field>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Bytes (--hex)" hint="One per line, in hex" style={{ flex: 1 }}>
                      <Textarea className="mono" value={freeHex} onChange={(_, d) => setFreeHex(d.value)} rows={1} />
                    </Field>
                    <Field label="Regular expressions (--regex)" hint="One per line, over the bytes as UTF-8" style={{ flex: 1 }}>
                      <Textarea className="mono" value={grepRegex} onChange={(_, d) => setGrepRegex(d.value)} rows={1} />
                    </Field>
                  </div>
                  <Field label="Character sets (--encoding)" hint="Names such as cp1251 or shift_jis; empty: those of the disk's own system, for letters outside ASCII">
                    <Input className="mono" value={freeEncodings} placeholder="cp1251 koi8-r" onChange={(_, d) => setFreeEncodings(d.value)} />
                  </Field>
                  <Checkbox checked={freeCase} onChange={(_, d) => setFreeCase(!!d.checked)} label="Any case (--ignore-case)" />
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Names (--name)" hint="* and ?, any case; empty: every file" style={{ flex: 1 }}>
                      <Input className="mono" value={grepName} placeholder="*.txt" onChange={(_, d) => setGrepName(d.value)} />
                    </Field>
                    <Field label="Under (--under)" hint="Empty: the whole volume" style={{ flex: 1 }}>
                      <Input className="mono" value={fsePath} placeholder="/Users" onChange={(_, d) => setFsePath(d.value)} />
                    </Field>
                  </div>
                  <Field label="Leave out (--exclude)" hint="One whole-path pattern per line; * crosses /">
                    <Textarea className="mono" value={grepExclude} placeholder="/Windows/*" onChange={(_, d) => setGrepExclude(d.value)} rows={1} />
                  </Field>
                  <Field label="Deleted files (--deleted)">
                    <RadioGroup value={grepDeleted} onChange={(_, d) => setGrepDeleted(d.value as typeof grepDeleted)} layout="horizontal">
                      <Radio value="include" label="Searched where readable" />
                      <Radio value="exclude" label="Left out" />
                      <Radio value="only" label="Only them" />
                    </RadioGroup>
                  </Field>
                  <Field label="Skip files larger than (MiB; --max-size)" hint="Empty: 256 MiB">
                    <Input className="mono" value={freeLimit} onChange={(_, d) => setFreeLimit(d.value)} />
                  </Field>
                </>
              )}
              {kind === "yara" && (
                <>
                  <Field label="Rules" hint={yaraFile ? `From ${yaraFile}; include statements are not followed here (use cdexp yara --rules at the terminal for those, and for sets over 1 MB)` : "YARA rules, or load a .yar file; include statements are not followed here"}>
                    <Textarea className="mono" value={yaraRules} onChange={(_, d) => { setYaraRules(d.value); setYaraFile(""); }} rows={6} resize="vertical"
                              placeholder={'rule example { strings: $a = "text" condition: $a }'} />
                  </Field>
                  <input type="file" accept=".yar,.yara,.rule,.rules,.txt" aria-label="Load a rules file"
                         onChange={(e) => {
                           const file = e.target.files?.[0];
                           if (!file) return;
                           file.arrayBuffer().then((data) => { setYaraRules(rulesText(new Uint8Array(data))); setYaraFile(file.name); })
                             .catch(() => { setYaraRules(""); setYaraFile(`${file.name}: not read, as its UTF-16 is damaged or the file could not be opened`); });
                         }} />
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Names (--name)" hint="* and ?, any case; empty: every file" style={{ flex: 1 }}>
                      <Input className="mono" value={grepName} placeholder="*.exe" onChange={(_, d) => setGrepName(d.value)} />
                    </Field>
                    <Field label="Under (--under)" hint="Empty: the whole volume" style={{ flex: 1 }}>
                      <Input className="mono" value={fsePath} placeholder="/Users" onChange={(_, d) => setFsePath(d.value)} />
                    </Field>
                  </div>
                  <Field label="Leave out (--exclude)" hint="One whole-path pattern per line; * crosses /">
                    <Textarea className="mono" value={grepExclude} placeholder="/Windows/WinSxS/*" onChange={(_, d) => setGrepExclude(d.value)} rows={1} />
                  </Field>
                  <Field label="Deleted files (--deleted)">
                    <RadioGroup value={grepDeleted} onChange={(_, d) => setGrepDeleted(d.value as typeof grepDeleted)} layout="horizontal">
                      <Radio value="include" label="Scanned where readable" />
                      <Radio value="exclude" label="Left out" />
                      <Radio value="only" label="Only them" />
                    </RadioGroup>
                  </Field>
                  <Field label="Skip files larger than (MiB; --max-size)" hint="Empty: 256 MiB">
                    <Input className="mono" value={freeLimit} onChange={(_, d) => setFreeLimit(d.value)} />
                  </Field>
                </>
              )}
              {kind === "free-search" && (
                <>
                  <Field label="Text (--text)" hint="One per line; each searched as UTF-8, as UTF-16LE and in the character sets below">
                    <Textarea className="mono" value={freeTexts} onChange={(_, d) => setFreeTexts(d.value)} />
                  </Field>
                  <Field label="Bytes (--hex)" hint="One per line, in hex">
                    <Textarea className="mono" value={freeHex} onChange={(_, d) => setFreeHex(d.value)} />
                  </Field>
                  <Field label="Character sets (--encoding)" hint="Names such as cp1251 or shift_jis; empty: those of the disk's own system, for letters outside ASCII">
                    <Input className="mono" value={freeEncodings} placeholder="cp1251 koi8-r" onChange={(_, d) => setFreeEncodings(d.value)} />
                  </Field>
                  <Checkbox checked={freeCase} onChange={(_, d) => setFreeCase(!!d.checked)} label="Any case (--ignore-case)" />
                  <Field label="At most (MiB of free space; --max-bytes)" hint="Empty: all of it">
                    <Input className="mono" value={freeLimit} onChange={(_, d) => setFreeLimit(d.value)} />
                  </Field>
                </>
              )}
              {kind === "hashset" && (
                <>
                  {hashSets === null ? (
                    <span>Loading the registered hash sets…</span>
                  ) : hashSets.length === 0 ? (
                    <span>
                      No hash sets are registered. Register one on this computer with{" "}
                      <code>cdexp hashsets add NAME PATH --known-good</code> (or <code>--known-bad</code>): NSRL RDS v3,
                      NSRL RDS 2.x or hashdeep CSV, or a list of MD5, SHA-1 or SHA-256 hashes.
                    </span>
                  ) : (
                    <Field label="Sets (--set)">
                      <div style={{ display: "flex", flexDirection: "column" }}>
                        {hashSets.map((s) => (
                          <Checkbox
                            key={s.name}
                            checked={chosenSets.includes(s.name)}
                            onChange={(_, d) => setChosenSets(toggle(chosenSets, s.name, !!d.checked))}
                            label={`${s.name} (${s.kind})`}
                          />
                        ))}
                      </div>
                    </Field>
                  )}
                  <Field label="List (--show)">
                    <RadioGroup value={hashShow} onChange={(_, d) => setHashShow(d.value)}>
                      <Radio value="matches" label="Files in any set" />
                      <Radio value="known-bad" label="Known-bad files" />
                      <Radio value="not-known-good" label="Every file no known-good set holds" />
                      <Radio value="all" label="Every file hashed" />
                    </RadioGroup>
                  </Field>
                  <Checkbox checked={hashDeleted} onChange={(_, d) => setHashDeleted(!!d.checked)} label="Deleted files too (best effort; --deleted)" />
                  <Field label="Skip files larger than (MiB; --max-size)" hint="Empty: hash every file">
                    <Input className="mono" value={hashMaxMiB} onChange={(_, d) => setHashMaxMiB(d.value)} />
                  </Field>
                </>
              )}
              {kind === "ext-journal" && (
                <span>Lists the jbd2 journal's transactions, the blocks each logged and what they held.</span>
              )}
              {kind === "xfs-log" && (
                <Field label="Log on another volume (--log-volume)"
                       hint="Only for an external log (mounted with -o logdev=): the label of this disk's volume that holds it. Leave empty otherwise">
                  <Input className="mono" value={journalVolume} onChange={(_, d) => setJournalVolume(d.value)} />
                </Field>
              )}
              {(kind === "ext-deleted" || kind === "ext-journal") && (
                <Field label="Journal on another volume (--journal-volume)"
                       hint="Only for an external journal: the label of this disk's volume that holds it (a note says so when the journal is elsewhere). Leave empty otherwise">
                  <Input className="mono" value={journalVolume} onChange={(_, d) => setJournalVolume(d.value)} />
                </Field>
              )}
              {kind === "mft-search" && (
                <span>
                  Looks for NTFS&apos;s file records all over the volume: for one whose $MFT is lost, and for what an older one left
                  from before a format. No index and no file system are needed. It reads the whole volume, so from a cloud disk
                  that is as much to download.
                </span>
              )}
              {kind === "nonzero-map" && (
                <>
                  <span>
                    The volume's blocks that hold anything but zeros, as runs: where data is or was, deleted or not.
                    Each field may be left empty for the command's default.
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="From byte (--start)" hint="A multiple of the block size; where a scan stopped" style={{ flex: 1 }}>
                      <Input className="mono" value={nzStart} onChange={(_, d) => setNzStart(d.value)} />
                    </Field>
                    <Field label="Shortest run (--min-run)" hint="Default 1 MiB" style={{ flex: 1 }}>
                      <Input className="mono" value={nzMinRun} onChange={(_, d) => setNzMinRun(d.value)} />
                    </Field>
                  </div>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="Block size (--granularity)" hint="A power of two, default 4096" style={{ flex: 1 }}>
                      <Input className="mono" value={nzGranularity} onChange={(_, d) => setNzGranularity(d.value)} />
                    </Field>
                    <Field label="Most runs (--max-runs)" hint="Default 1000" style={{ flex: 1 }}>
                      <Input className="mono" value={nzMaxRuns} onChange={(_, d) => setNzMaxRuns(d.value)} />
                    </Field>
                  </div>
                  <Checkbox checked={nzLive} onChange={(_, d) => setNzLive(!!d.checked)}
                            label="Also say how much of each run is in live files' extents (--live; needs the index)" />
                </>
              )}
              {kind === "zipscan" && (
                <>
                  <Field label="File (PATH)" hint="The file to scan for ZIP records, intact or not">
                    <Input className="mono" value={path === "/" ? "" : path} onChange={(_, d) => setPath(d.value)} />
                  </Field>
                  <div style={{ display: "flex", gap: 8 }}>
                    <Field label="From byte (--offset)" style={{ flex: 1 }}>
                      <Input className="mono" value={zipOffset} onChange={(_, d) => setZipOffset(d.value)} />
                    </Field>
                    <Field label="Bytes (--length)" hint="Empty: to the end" style={{ flex: 1 }}>
                      <Input className="mono" value={zipLength} onChange={(_, d) => setZipLength(d.value)} />
                    </Field>
                  </div>
                </>
              )}

              {kind === "timeline" && (
                <>
                  <Checkbox
                    checked={deleted}
                    onChange={(_, d) => setDeleted(!!d.checked)}
                    label="Include deleted entries (clear for --no-deleted)"
                  />
                  {request?.fsType === "ntfs" && (
                    <Checkbox
                      checked={clockCorrected}
                      onChange={(_, d) => setClockCorrected(!!d.checked)}
                      label="Correct times written on a fast clock that Windows later set back (--clock-corrected; an inference, said in each name)"
                    />
                  )}
                </>
              )}

              {kind === "collect" && (
                <>
                  <Field label="Targets (-t)" hint="Ticked by default: this filesystem's default set.">
                    {targets === null ? (
                      <Spinner size="tiny" label="Loading targets…" labelPosition="after" />
                    ) : (
                      <div style={{ display: "flex", flexDirection: "column" }}>
                        {targets.map((t) => (
                          <Tooltip key={t.name} content={[...t.patterns.slice(0, 40), ...(t.patterns.length > 40 ? [`and ${t.patterns.length - 40} more: cdexp collect --list --verbose`] : [])].join("\n")} relationship="description" positioning="after">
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

              {(kind === "diff" || kind === "mail-diff") && (
                <>
                  <span>
                    {kind === "mail-diff"
                      ? "This volume is A. Lists the messages added, removed, moved to other folders or deleted in B, matched by Message-ID (else by subject, sender and time)."
                      : "This volume is A. Lists what was added, removed, modified, moved or (with deleted entries) deleted in B."}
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
                  {kind === "diff" && (<>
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
                  <Checkbox checked={diffHash} onChange={(_, d) => { setDiffHash(!!d.checked); if (d.checked) setDiffHashChanged(false); }}
                            label="Compare contents where size and times match, and find moved copies by contents (--hash: reads those files)" />
                  <Checkbox checked={diffHashChanged} onChange={(_, d) => { setDiffHashChanged(!!d.checked); if (d.checked) setDiffHash(false); }}
                            label="Compare contents only of files that already show a change, and of moved ones (--hash-changed: reads far less, but does not find a file whose contents alone changed)" />
                  <Field label="Largest file to hash, in MiB (--hash-max-size)" hint="With either of the two above: larger files are not read. Empty: no limit.">
                    <Input className="mono" value={diffHashMiB} inputMode="numeric" onChange={(_, d) => setDiffHashMiB(d.value)} />
                  </Field>
                  <DiffEstimate disk={request.disk} volume={request.volume} options={estimateOptions()} />
                  <Field label="Most to download from remote disks, in MiB (--fetch-limit)"
                         hint="The comparison stops with an error before it goes over. Empty: no limit.">
                    <Input className="mono" value={diffFetchMiB} inputMode="numeric" onChange={(_, d) => setDiffFetchMiB(d.value)} />
                  </Field>
                  <Checkbox checked={diffInto} onChange={(_, d) => setDiffInto(!!d.checked)}
                            label="Compare inside disk images that changed (VHD, VMDK, E01, …): their largest file system, one level deep, up to 8 (--into-images)" />
                  <Checkbox checked={diffQuiet} onChange={(_, d) => setDiffQuiet(!!d.checked)}
                            label="Leave out what the system changes on its own: Spotlight, fseventsd, ._ files, browser caches, the search index, paging files (--noise exclude; counted in the summary)" />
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
                  </>)}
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

              {kind === "carve" && (
                <CarveFields plan={carvePlan} volume={request.volume} types={carveTypes} onTypes={setCarveTypes}
                             freeOnly={freeOnly} onFreeOnly={setFreeOnly} folder={folder} onFolder={setFolder}
                             freeSpaceRead={ONLY_ON["free-search"]!.includes(request.fsType ?? "")} />
              )}

              {kind === "check-image" && (
                <>
                  <span>
                    Reads every chunk of the EnCase image (checking each one's checksum), every page of the AFF
                    image, or every chunk of the AFF4 image's streams, and compares the hashes (MD5 and SHA-1; SHA-256
                    too for AFF; for AFF4 each stream's, whichever it stores) with the ones stored when the image was
                    made. For a DMG: every chunk, and each partition's CRC-32 (no sampling). Without sampling, this reads
                    the whole image.
                  </span>
                  <Checkbox checked={sampling} onChange={(_, d) => setSampling(!!d.checked)}
                            label="Check a sample of the chunks only (--sample): not a verification of the image, and no hash is computed" />
                  {sampling && (
                    <>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        <Field label="Percent of the chunks (--sample)" hint="Above 0, up to 100" style={{ flex: 1 }}>
                          <Input className="mono" value={samplePercent} inputMode="decimal" onChange={(_, d) => setSamplePercent(d.value)} />
                        </Field>
                        <Field label="Seed (--seed)" hint="Empty: a random one, said in the results. The same seed picks the same chunks." style={{ flex: 1 }}>
                          <Input className="mono" value={sampleSeed} inputMode="numeric" onChange={(_, d) => setSampleSeed(d.value)} />
                        </Field>
                      </div>
                      <Checkbox checked={sampleResume} onChange={(_, d) => setSampleResume(!!d.checked)}
                                label="Go on with an interrupted sample of this image (--resume)" />
                    </>
                  )}
                </>
              )}

              {CLOCK_KINDS.includes(kind) && request.fsType === "ntfs" && (
                <Checkbox checked={clockCorrected} disabled={kind === "journal" && journalRows !== "records"}
                          onChange={(_, d) => setClockCorrected(!!d.checked)}
                          label="Correct times by the logged clock changes (--clock-corrected): an inference, given in time_corrected and clock_note columns; the recorded times stay as they are" />
              )}

              {kind === "pageranges" && (
                <span>Lists the byte ranges of the disk that were ever written (Azure Get Page Ranges).</span>
              )}

              {error && (
                // keyed by the message, so each new one is scrolled to: a long form puts it below the fold. Not a
                // MessageBar: its fixed height cut off messages of several lines (a YARA compile error's)
                <div role="alert" key={error} ref={(el) => el?.scrollIntoView({ block: "end" })}
                     style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", padding: "8px 12px", borderRadius: tokens.borderRadiusMedium,
                              border: `1px solid ${tokens.colorPaletteRedBorder1}`, background: tokens.colorPaletteRedBackground1,
                              color: tokens.colorNeutralForeground1, fontFamily: error.includes("\n") ? tokens.fontFamilyMonospace : undefined }}>
                  {error}
                </div>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={onClose} disabled={busy}>
                Cancel
              </Button>
              <Button
                appearance="primary"
                type="submit"
                disabled={busy || (kind === "carve" && (!carvePlan || !!carveProblem(carvePlan) || !folder.trim())) || (kind === "collect" && (targets === null || (!dryRun && !folder.trim())))}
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
