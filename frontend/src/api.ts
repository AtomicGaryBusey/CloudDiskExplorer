// Client for the cdexp gui JSON API. Every request carries the per-process token, which the
// server hands to the page in the URL fragment (#token=...). The fragment is never sent over the
// network; we move it to sessionStorage and strip it from the address bar.

export type Kind = "file" | "dir" | "symlink" | "other";

export interface Entry {
  /** The known-bad hash sets a finished hash-set job matched this file to (server feature known-bad-confirm). */
  known_bad?: string;
  path: string;
  parent_path: string | null;
  name: string;
  kind: Kind;
  size: number | null;
  /** A number, or a decimal string when a browser cannot hold it exactly (a macOS system volume's inodes are near 2^60). */
  ref: number | string | null;
  deleted: boolean;
  btime: string | null;
  mtime: string | null;
  ctime: string | null;
  atime: string | null;
  fn_btime: string | null;
  fn_mtime: string | null;
  /** NTFS $FILE_NAME "MFT entry changed" and accessed times (null on indexes from before schema 6). */
  fn_ctime?: string | null;
  fn_atime?: string | null;
  /** The Mac as it boots (a merged APFS volume): the volume that holds this entry, and its inode there. */
  on?: string | null;
  /** APFS: when the name was put in its folder (date_added; no API sets it). */
  added?: string | null;
  link: string | null;
  streams: Record<string, number>;
  /** Windows file attributes (NTFS, FAT, exFAT); null where the filesystem has none. */
  attributes?: string[] | null;
  /** exFAT: the UTC offset each time was recorded at, in minutes east of UTC; null: recorded without one. */
  utc_offsets?: { btime: number | null; mtime: number | null; atime: number | null };
  /** What a file's contents are, from its first bytes ("Word document (Office Open XML)", "text"), and why its extension
   * does not fit them; on the single-entry endpoint, and on ls/find with types=1. */
  file_type?: string | null;
  type_mismatch?: string | null;
  /** Only from the single-entry endpoint: a desktop.ini's CLSIDs, which say what Explorer shows its folder as; `name` is
   * null for one cdexp has no name for. */
  folder_classes?: { key: string; clsid: string; name: string | null }[];
  /** FAT: true. Its times are the writer's local wall clock (FAT records no zone), sent as if UTC. */
  local_times?: boolean;
  /** Each time on two clocks, from the volume's zone of record: `utc` (null when unknown: a FAT time with no zone),
   * `local` (with its offset; no offset when the zone is unknown), `basis` (what they rest on) and `note` (a repeated or
   * skipped hour at a daylight-saving change). */
  times?: Partial<Record<"btime" | "mtime" | "ctime" | "atime", { utc: string | null; local: string | null; basis: string; note?: string; flag?: string }>>;
  /** Only from the single-entry endpoint: the zone of record and where it comes from, or null. */
  zone?: { name: string; source: string } | null;
  /** JFFS2, deleted entries only: what it was read from (the inode whose nodes are still on the flash, the deleting
   * entry's version and time), or that only its name is left. */
  recovery_note?: string;
  /** A member of an archive that is cut short inside it: how much of the file is there. */
  cut_short?: string;
  /** A live entry's own note: a name "." or "..", a second entry of one name, a folder that could not be reached. */
  entry_note?: string;
  attribute_history?: { name: string | null; value: string | null; state: string }[];
  /** FAT: a deleted entry's recovery and how far to trust it: its 8.3 name ("?" for a lost first character), where
   * its name came from, the long-name checksum result, the first cluster (null when FAT32 cleared its high 16 bits and
   * the candidates leave it open), and `contents`: "contiguous and free" (read on that assumption), "clusters in use
   * again", "first cluster ambiguous", "first cluster outside the data area", "empty" or "directory". */
  fat_recovery?: {
    short_name: string | null;
    name_from: string;
    long_name: string;
    first_char: string;
    cluster: number | null;
    cluster_candidates?: number[];
    cluster_from?: string;
    contents: string;
    /** Another deleted entry that claims some of the same clusters: one was written over the other. */
    shared_with?: string;
    /** That entry has the same first cluster and time created: it may be this file under an earlier name. */
    shared_same_time?: boolean;
    /** Not all deleted entries were compared (there are too many): `shared_with` missing says nothing. */
    shared_unchecked?: boolean;
  };
  /** exFAT: a deleted entry's first cluster and what can be said of its contents; `now_at`, a live directory that
   * starts at that cluster now; `shared_with` and `shared_same_time` as in fat_recovery. */
  exfat_recovery?: {
    cluster: number | null;
    contents: string;
    now_at?: string;
    shared_with?: string;
    shared_same_time?: boolean;
    /** Not all deleted entries were compared (there are too many): `shared_with` missing says nothing. */
    shared_unchecked?: boolean;
  };
  /** An entry read where it is, not from the index: what it was read from and how far to trust it. */
  carved?: string;
  /** ext: a deleted inode read where it is, or a deleted name from a folder's directory blocks. */
  ext_recovery?: {
    inode: number | null;
    uid: number | null;
    gid: number | null;
    /** Octal digits. */
    mode: string | null;
    links: number | null;
    /** Seconds since 1970. */
    dtime: number | null;
    block: number | null;
    offset_in_block: number | null;
    inode_names: number | null;
    live_namesake: number | null;
  };
  /** XFS: a deleted name from a folder's directory blocks. */
  xfs_recovery?: { inode: number | null; inode_low32: number | null; offset_in_directory: number | null; live_namesake: number | null };
  /** UDF: a File Entry read by its byte. */
  udf_recovery?: { entry_offset: number | null; unique_id: number | string | null; contents: string | null };
  /** ext, XFS, APFS and HFS+, a live entry in a listing: the ids its inode records. */
  unix_owner?: { uid: number; gid: number };
  /** APFS and HFS+: the file's flags as words (feature mac-flags); [] where it has none. */
  mac_flags?: string[];
  /** Single entry (feature appledouble): the name as a Mac shows it, and where a symbolic link kept as a file leads. */
  mac_name?: string;
  mac_link?: string;
  /** ext, single entry: the owner and mode its inode records, with the names the volume's passwd and group give. */
  owner?: {
    uid: number;
    gid: number;
    user: string | null;
    group: string | null;
    mode: string;
    permissions: string;
    file_type: string;
    links: number;
    dtime: string | null;
  } | null;
  /** ext, XFS, Btrfs, F2FS and EROFS, single entry: its extended attributes (feature linux-xattrs); on any, those in its ._ file (appledouble). Absent where it has none. */
  xattrs?: {
    attributes: {
      name: string;
      size: number;
      where: string;
      meaning: string | null;
      preview: string | null;
      sha256: string | null;
      value_hex?: string;
    }[];
    problems: string[];
  };
  /** NTFS, a deleted file: how many of its clusters are in use again now, and what that says of its contents. */
  /** NTFS: another deleted file that names some of this deleted one's clusters too, by stream ("": its contents). */
  clusters_shared_with?: Record<string, string>;
  ntfs_recovery?: { clusters: number; in_use_now: number; contents: string } | null;
  /** NTFS reparse point type, e.g. "symlink (0xa000000c)". */
  reparse?: string | null;
  /** Only in search results: this result is the entry's NTFS alternate data stream of this name. */
  stream?: string;
  /** Only from the single-entry endpoint on NTFS: metadata Explorer never shows (see `cdexp stat`). */
  ntfs?: NtfsDetails;
  refs?: { shared_clusters: number; clusters: number; data?: string };
  /** Only from the single-entry endpoint in an archive: what the archive records (compression, packed size,
   *  CRC-32, encryption, owner, ...) as [label, value] pairs, as `cdexp stat` prints them. */
  archive?: [string, string][];
  /** Only from the single-entry endpoint: what of the contents ("") or of a stream lies on sectors the image's
   *  acquisition could not read, in words. bytes null: only reading it would tell. */
  never_read?: { stream: string; bytes: number | null; said: string }[];
  /** Only from the single-entry endpoint: NTFS valid data length, when below the size. */
  valid_data_length?: number | null;
  /** Only from the single-entry endpoint, for a deduplicated NTFS file: its chunk store, and the byte ranges
   *  written to since it was optimized (the chunk store keeps them as they were: `cat --before-recall`). */
  /** recalled: the first 8 ranges written to since optimization; recalled_bytes and recalled_ranges: all of them. */
  dedup?:
    | { store: string; chunks: number; recalled: [number, number][]; recalled_bytes: number; recalled_ranges: number }
    | { error: string }
    | null;
}

export interface GuidInfo {
  guid: string;
  /** Version 1 UUIDs only: when and on which node (usually a MAC address) the ID was made. */
  time?: string;
  node?: string;
}

export interface NtfsDetails {
  owner?: string;
  group?: string;
  short_name?: string;
  short_name_generated?: boolean;
  object_id?: Partial<Record<"object_id" | "birth_volume_id" | "birth_object_id" | "domain_id", GuidInfo>>;
  /** `known` describes an EA that Windows writes itself (code integrity, kernel caches, WSL). */
  eas?: { name: string; flags: number; size: number; preview: string; known: string | null }[];
  ea_size?: number;
  ea_problem?: string;
  txf?: boolean;
  /** The eight MACB times as a pattern, in the notation of Galhuber and Luh (ARES 2021). */
  time_pattern?: string;
  /** The MFT record's sequence number, and whether the record is in use now. */
  sequence?: number;
  in_use?: boolean;
  /** Bytes after the record's end-of-attributes marker; often earlier file names. */
  record_slack?: { size: number; nonzero: number; names: string[] };
  /** A directory's unnamed $DATA attribute (its size): NTFS never creates one, so it holds hidden data. */
  dir_data?: number;
  /** The 8.3 name's $FILE_NAME times (B, M, C, A) when they differ from the long name's. */
  fn_dos?: (string | null)[];
}

/** Several entries can share a path (deleted + live), so entries are addressed by path and ref. */
export const entryKey = (e: Pick<Entry, "path" | "ref" | "deleted" | "stream">) =>
  `${e.path}\u0000${e.ref ?? ""}\u0000${e.deleted ? 1 : 0}\u0000${e.stream ?? ""}`;

/** Where a saved disk lives, for the Explorer tree (see docs/reference/gui-api.md). */
export interface Placement {
  cloud: "azure" | "aws" | "gcp" | "unplaced" | "web" | "local";
  /** Google Cloud: project and zone of a snapshot read through a reader VM. */
  project?: string | null;
  zone?: string | null;
  /** AWS: account ID, region, and the instance and volume a snapshot came from. */
  account?: string | null;
  region?: string | null;
  instance?: string | null;
  instance_name?: string | null;
  volume?: string | null;
  tenant_id?: string | null;
  tenant_name?: string | null;
  subscription_id?: string | null;
  subscription_name?: string | null;
  resource_group?: string | null;
  kind?: "snapshot" | "disk" | "blob" | "volume";
  resource_name?: string | null;
  resource_id?: string | null;
  source_disk?: string | null;
  vm?: string | null;
  storage_account?: string | null;
  container?: string | null;
  blob?: string | null;
  host?: string | null;
  path?: string | null;
}

export interface DiskSummary {
  name: string;
  description: string;
  /** Missing from servers older than the tree hierarchy. */
  placement?: Placement;
}

export interface VolumeInfo {
  label: string;
  size: number;
  fs_type: string | null;
  description: string;
  offset: number | null;
  indexed: boolean;
  /** How many problems the build of the index noted, and the first of them; absent when none. */
  problem_count?: number;
  problems?: string[];
  /** Why there is no LABEL@replayed view of this volume, though its journal holds what is not in place. */
  not_replayed?: string;
  /** Of LABEL@replayed: the volume it was made of, and what it is (also its index's first problem). */
  replayed?: { of: string; note: string };
  /** "bitlocker" or "luks" for an encrypted volume, "archive" for a password-protected archive, "apfs" for an encrypted
   *  APFS volume (FileVault), "zfs" for a ZFS dataset with native encryption, else null. */
  encryption: "bitlocker" | "luks" | "archive" | "apfs" | "zfs" | null;
  /** A key is saved for this volume (by Unlock… or `cdexp unlock`). */
  key_saved: boolean;
  /** Encrypted, and no saved key unlocks it: it cannot be opened or indexed until unlocked. */
  locked?: boolean;
}

/** The name of a volume's encryption as the GUI shows it (a ZFS dataset was called LUKS: the docs read-through of
 *  2026-12-12). */
export const encryptionName = (e: VolumeInfo["encryption"]) =>
  e === "bitlocker" ? "BitLocker" : e === "archive" ? "Archive" : e === "apfs" ? "FileVault" : e === "zfs" ? "ZFS"
    : "LUKS";

/** An encrypted volume that must be unlocked before it can be opened or indexed. */
export const isLocked = (v: Pick<VolumeInfo, "encryption" | "key_saved" | "locked">) =>
  !!v.encryption && (v.locked ?? !v.key_saved);

/** Exactly one unlock method. File contents are sent base64-encoded; nothing is echoed back. */
export type UnlockBody =
  | { recovery_password: string }
  | { bek_base64: string }
  | { passphrase: string }
  | { keyfile_base64: string }
  | { keyvault: true; snapshot?: string; vault?: string }
  | { password: string };

/** An unlock body plus, for LUKS, a detached header on another volume (`unlock --header LABEL:PATH`). */
export type UnlockRequestBody = UnlockBody & { header?: string };

export interface UnlockResult {
  unlocked: true;
  encryption: "bitlocker" | "luks" | "archive" | "apfs" | "zfs" | "image";
  fs_type: string | null;
}

export interface DiskInfo extends DiskSummary {
  size: number;
  vhd: { type: string; size: number } | null;
  image: string | null;
  /** What an EnCase (E01) image records about its acquisition: case details, stored hashes, unread sectors; a DMG's stored checksums. */
  evidence: { key: string; value: string }[];
  written_bytes: number | null;
  page_ranges: number | null;
  volumes: VolumeInfo[];
}

export type AnalysisKind =
  | "mail-diff"
  | "check-volume"
  | "check-archive"
  | "check-times"
  | "journal"
  | "index-slack"
  | "logfile"
  | "dedup"
  | "mlog"
  | "fat-orphans"
  | "udf-history"
  | "f2fs-deleted"
  | "reiserfs-deleted"
  | "owner"
  | "recycle-bin"
  | "timeline"
  | "collect"
  | "diff"
  | "pageranges"
  | "check-disk"
  | "check-image"
  | "carve"
  | "ext-deleted"
  | "ext-journal"
  | "evtx"
  | "prefetch"
  | "execution"
  | "lnk"
  | "jumplists"
  | "ps-history"
  | "shellbags"
  | "browser-history"
  | "mail"
  | "doc-meta"
  | "exif"
  | "logins"
  | "pcap"
  | "text-logs"
  | "systemd-journal"
  | "zipscan"
  | "search-index"
  | "srum"
  | "tasks"
  | "tcc"
  | "biome"
  | "quarantine"
  | "fsevents"
  | "persistence"
  | "installs"
  | "recent"
  | "ds-store"
  | "spotlight"
  | "grep"
  | "xfs-deleted"
  | "xfs-log"
  | "yara"
  | "unified-log"
  | "explorer"
  | "sticky-notes"
  | "google-drive"
  | "free-search"
  | "sqlite"
  | "packages"
  | "webapps"
  | "ai-agents"
  | "ai-settings"
  | "browser-profiles"
  | "containers"
  | "linuxaudit"
  | "clock-changes"
  | "burns"
  | "forte-agent"
  | "hashset"
  | "launched"
  | "zfs-history"
  | "crypto-inventory"
  | "nonzero-map"
  | "mft-search";

export type ResultFormat = "csv" | "json" | "bodyfile" | "txt";

export interface Job {
  id: string;
  kind: "index" | "export" | "analysis" | "azure" | "aws" | "gcp";
  title: string;
  progress: number | null;
  status: "running" | "done" | "error" | "cancelled";
  message: string;
  started: number;
  finished: number | null;
  cancellable: boolean;
  disk?: string;
  volume?: string;
  output?: string;
  errors?: string[];
  /** Analysis jobs: which analysis. */
  analysis?: AnalysisKind;
  /** Analysis jobs, once done: the row count and the formats the results can be saved in. */
  result?: { rows: number; formats: ResultFormat[] };
  /** A cancelled analysis that kept the rows found before the cancel: how many. */
  partial_rows?: number;
}

/** Whether an analysis has results to open: done, or cancelled with the rows found before the cancel kept (the
 * engineering review's D-820: those were offered by the server, never by the GUI). */
export function hasResults(job: Job): boolean {
  return job.kind === "analysis" && (job.status === "done" || (job.status === "cancelled" && !!job.partial_rows));
}

export interface ResultColumn {
  key: string;
  label: string;
}

/** What a carve takes, told before it starts: PhotoRec's version or what is wrong with it, and the room for the copy. */
export interface CarvePlan {
  photorec: string | null;
  problem: string | null;
  size: number;
  /** Bytes copied to this computer first; 0 where PhotoRec reads the image file itself. */
  copied: number;
  needed: number;
  free: number | null;
}

export interface ResultPage {
  analysis: AnalysisKind;
  total: number;
  offset: number;
  columns: ResultColumn[];
  rows: Record<string, unknown>[];
  summary: { coverage?: Record<string, unknown>; notes?: string[]; text?: string; [key: string]: unknown };
  formats: ResultFormat[];
}

export interface CollectTarget {
  name: string;
  description: string;
  patterns: string[];
  default_for: string[];
}

export interface AzureSubscription {
  id: string;
  name: string;
  isDefault?: boolean;
}

export interface AzureResource {
  kind: "disk" | "snapshot";
  id: string;
  name: string;
  resourceGroup: string;
  location: string;
  osType: string | null;
  sizeGb: number | null;
  state: string | null;
  vm: string | null;
  source: string | null;
  warning: string | null;
}

export interface AzureTenant {
  id: string;
  name: string | null;
  domain: string | null;
  subscriptions: AzureSubscription[];
}

export interface AzureStorageAccount {
  name: string;
  resourceGroup: string;
  id: string;
  kind: string | null;
}

export interface AzureBlob {
  name: string;
  size: number | null;
  type: string | null;
}

/** A disk opened with `azure open`: a snapshot's, or a page blob's (which has no snapshot: the engineering review's
 *  D-804, its row's snapshot.split crashed the whole app). */
export interface AzureOpened {
  snapshot?: string;
  blob?: { subscription: string; account: string; container: string; blob: string };
  created_by_cdexp: boolean;
  expires: number;
}


export interface AwsIdentity {
  account: string;
  arn: string;
  profile: string | null;
  region: string | null;
}

/** An EBS volume or one of the account's snapshots (`cdexp aws disks`). */
export interface AwsResource {
  kind: "volume" | "snapshot";
  id: string;
  name: string | null;
  sizeGb: number;
  state: string;
  encrypted: boolean;
  kms_key?: string | null;
  /** What has to be true before it can be read, or null. */
  warning?: string | null;
  instance: string | null;
  instance_name: string | null;
  zone?: string;
  volume?: string | null;
  started?: string | null;
  description?: string | null;
  /** A snapshot another account shared with this one (its owner's account ID in `owner`). */
  shared?: boolean;
  owner?: string | null;
  created_by_cdexp?: boolean;
}

export interface GcpProject {
  id: string;
  name: string | null;
  number: string | null;
}

/** A persistent disk or snapshot (`cdexp gcp disks`). */
export interface GcpResource {
  kind: "disk" | "snapshot";
  name: string;
  zone: string | null;
  sizeGb: number;
  state: string | null;
  instance: string | null;
  source: string | null;
  /** A customer's own key, not Google's: `customer_key` says which kind. */
  encrypted: boolean;
  customer_key?: "managed" | "supplied" | "unknown" | null;
  kms_key?: string | null;
  source_customer_key?: "managed" | "supplied" | "unknown" | null;
  /** What has to be true before it can be read, or null. */
  warning?: string | null;
  created?: string | null;
  created_by_cdexp: boolean;
}

export interface GcpOpened {
  project: string;
  zone: string;
  snapshot: string;
  vm: string;
  disk: string;
  created_by_cdexp: boolean;
  started: number;
  /** When Google deletes the reader VM (Unix time); its disk then stays until close or cleanup. */
  expires?: number;
  device?: string;
  spot?: boolean;
}

export interface GcpLeftover {
  name: string;
  zone: string | null;
  sizeGb: number;
  created: string;
  /** Google's number of it is the one kept when this computer made it: only such a disk is deleted. */
  made_here: boolean;
  why: string | null;
}

export interface AwsOpened {
  snapshot: string;
  region: string;
  profile: string | null;
  created_by_cdexp: boolean;
}

export const FIND_FILTERS = [
  "acl",
  "compressed-end",
  "dir-data",
  "ea",
  "encrypted",
  "mac-dataless",
  "mac-hidden",
  "metacopy",
  "mixed-utc-offsets",
  "object-id",
  "odd-short-name",
  "recalled",
  "short-name",
  "truncated-times",
  "txf",
  "unusual-ea",
  "user-ea",
] as const;
export type FindFilter = (typeof FIND_FILTERS)[number];

export type DownloadVariant = "" | "slack" | "record-slack" | "raw" | "dir-data" | "before-recall";

export interface ServerInfo {
  version: string;
  find_limit: number;
  home: string;
  /** cdexp/about.py: the same text as `cdexp about`. */
  about?: {
    name: string;
    version: string;
    license: string;
    independence: string;
    also_independent: string;
    trademarks: string;
  };
}

/** GET /api/case: whether a case is open (`cdexp case open`); the GUI's actions are recorded only then. */
export type CaseStatus =
  | { open: false }
  | { open: true; name: string | null; authority: string | null; record: string };

/** A record's check (GET /api/case/verify; POST /api/case/close returns it too). */
export interface CaseCheck {
  record: string;
  lines: number;
  last_hash: string | null;
  problems: string[];
}

/** GET /api/folders: the folders inside one folder of this computer, for choosing a case folder. */
export interface FolderList {
  path: string;
  parent: string | null;
  roots: string[];
  home: string;
  folders: string[];
  cut: boolean;
  has_record: boolean;
}

/** A note or bookmark line of the open case's record (feature case-notes): `cdexp case note` / `case bookmark`. */
export interface CaseNoteLine {
  seq: number;
  event: "note" | "bookmark";
  at: string;
  examiner: string;
  /** Who wrote the line when not the examiner it names (an agent through the MCP server). */
  written_by?: string;
  text?: string;
  item?: {
    disk: string;
    volume: string;
    fs: string | null;
    path: string;
    ref: number | string | null;
    kind: string;
    size: number;
    deleted: boolean;
    sha256?: string;
    /** Why the hash may not be the file's own: a deleted file whose clusters are in use again, or not known. */
    sha256_note?: string;
  };
}

const TOKEN_KEY = "cdexp-token";

function readToken(): string {
  const match = window.location.hash.match(/token=([^&]+)/);
  if (match) {
    sessionStorage.setItem(TOKEN_KEY, decodeURIComponent(match[1]));
    history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  return sessionStorage.getItem(TOKEN_KEY) ?? "";
}

export const token = readToken();

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public code: string,
    public job: string | null = null,
    /** The error answer's other fields (a known_bad refusal's `sets`). */
    public detail: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<{ data: T; response: Response }> {
  const headers: Record<string, string> = { "X-Cdexp-Token": token };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch {
    throw new ApiError("Cannot reach the Cloud Disk Explorer server. Is it still running?", 0, "offline");
  }
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text };
  }
  if (!response.ok) {
    const err = (data ?? {}) as { error?: string; code?: string; job?: string | null } & Record<string, unknown>;
    throw new ApiError(err.error ?? `HTTP ${response.status}`, response.status, err.code ?? "error", err.job ?? null, err);
  }
  return { data: data as T, response };
}

const enc = encodeURIComponent;
const volBase = (disk: string, volume: string) => `/api/disks/${enc(disk)}/volumes/${enc(volume)}`;

/** A case folder in the Open case dialog's list: `record` false when the folder no longer holds one. */
export interface RecentCase {
  dir: string;
  opened: string;
  record: boolean;
}

export const api = {
  info: async () => (await call<ServerInfo>("GET", "/api/info")).data,
  caseStatus: async () => (await call<CaseStatus>("GET", "/api/case")).data,
  caseOpen: async (dir: string, name: string | null, authority: string | null) =>
    (await call<CaseStatus & { reopened: boolean }>("POST", "/api/case/open", { dir, name, authority })).data,
  caseClose: async () => (await call<CaseCheck>("POST", "/api/case/close", {})).data,
  /** The case folders this GUI opened, newest first (paths only; the owner's decision of 2026-12-06). */
  caseRecent: async () => (await call<RecentCase[]>("GET", "/api/case/recent")).data,
  caseForget: async (dir: string) =>
    (await call<RecentCase[]>("DELETE", `/api/case/recent?dir=${encodeURIComponent(dir)}`)).data,
  caseAuthority: async (text: string) => (await call<CaseStatus>("POST", "/api/case/authority", { text })).data,
  /** `dir`: a closed record's folder; without it, the open case. */
  caseVerify: async (dir?: string) =>
    (await call<CaseCheck>("GET", "/api/case/verify" + (dir ? `?dir=${encodeURIComponent(dir)}` : ""))).data,
  caseReport: async (format: "md" | "json", dir?: string) =>
    (await call<{ format: string; verifies: boolean; body: string; name: string; warnings?: string[] }>(
      "GET", `/api/case/report?format=${format}` + (dir ? `&dir=${encodeURIComponent(dir)}` : ""))).data,
  /** Whether the source of an open disk was seen to change since it was opened; null: not known. Reads nothing of the disk. */
  sourceChanged: async (disk: string) =>
    (await call<{ source_changed: boolean | null }>("GET", `/api/disks/${encodeURIComponent(disk)}/source`)).data.source_changed,
  folders: async (path?: string, hidden = false) => {
    const query = [path ? `path=${encodeURIComponent(path)}` : "", hidden ? "hidden=1" : ""].filter(Boolean).join("&");
    return (await call<FolderList>("GET", "/api/folders" + (query ? `?${query}` : ""))).data;
  },
  /** Make one folder inside `path` (private to the examiner); the listing of `path` with `made`. */
  newFolder: async (path: string, name: string, hidden = false) =>
    (await call<FolderList & { made: string }>("POST", "/api/folders", { path, name, hidden })).data,
  caseNotes: async () => (await call<CaseNoteLine[]>("GET", "/api/case/notes")).data,
  caseNote: async (text: string) => (await call<CaseNoteLine>("POST", "/api/case/note", { text })).data,
  bookmark: async (disk: string, volume: string, entry: Entry, note: string, hash: boolean) =>
    (
      await call<CaseNoteLine>("POST", `${volBase(disk, volume)}/bookmark`, {
        path: entry.path,
        ref: entry.ref ?? null,
        deleted: !!entry.deleted,
        note: note || null,
        hash,
      })
    ).data,
  disks: async () => (await call<DiskSummary[]>("GET", "/api/disks")).data,
  addDisk: async (name: string, url: string) => (await call<DiskSummary>("POST", "/api/disks", { name, url })).data,
  removeDisk: async (name: string) => (await call<unknown>("DELETE", `/api/disks/${enc(name)}`)).data,
  /** With refresh, the server re-reads the source URL and the volume list (e.g. after a CLI unlock). */
  disk: async (name: string, refresh = false) =>
    (await call<DiskInfo>("GET", `/api/disks/${enc(name)}${refresh ? "?refresh=1" : ""}`)).data,
  /** The examiner's zone of record for one volume, or with volume null every volume of the disk; zone null clears
   *  it. save=false keeps it for this session only (`cdexp zone`). */
  setZone: async (disk: string, volume: string | null, zone: string | null, save = true) =>
    (await call<{ zone: string | null; saved: boolean }>("POST", `/api/disks/${enc(disk)}/zone`, { volume, zone, save }))
      .data,
  /** The character set of a volume's old names (FAT's short names, archives, discs without Joliet), and those to choose from. */
  encoding: async (disk: string, volume: string) =>
    (await call<{ encoding: string | null; has_old_names: boolean; text_encoding?: string | null; text_encoding_source?: string | null; text_encoding_basis?: string | null; encodings: { name: string; label: string }[] }>("GET", `${volBase(disk, volume)}/encoding`)).data,
  /** Set it for one volume, or with volume null the whole disk; encoding null clears it. Such a volume must then be indexed again (`cdexp encoding`). */
  setEncoding: async (disk: string, volume: string | null, encoding: string | null, save = true) =>
    (await call<{ encoding: string | null; saved: boolean }>("POST", `/api/disks/${enc(disk)}/encoding`, { volume, encoding, save })).data,
  unlock: async (disk: string, volume: string, body: UnlockRequestBody) =>
    (await call<UnlockResult>("POST", `${volBase(disk, volume)}/unlock`, body)).data,
  /** An encrypted Apple disk image (DMG, sparse image, sparse bundle): checked, then saved like `cdexp unlock -v image`. */
  unlockImage: async (disk: string, key: { password: string } | { keyfile_base64: string }) =>
    (await call<{ unlocked: boolean }>("POST", `/api/disks/${enc(disk)}/unlock-image`, key)).data,
  /** One page of a folder (the server's ls_limit entries at most); `more` says further pages follow,
   *  the next starting at offset + the entries returned. */
  ls: async (disk: string, volume: string, path: string, deleted = true, offset = 0) => {
    const { data, response } = await call<Entry[]>(
      "GET",
      `${volBase(disk, volume)}/ls?path=${enc(path)}&deleted=${deleted ? 1 : 0}${offset ? `&offset=${offset}` : ""}`,
    );
    const note = response.headers.get("X-Cdexp-Note");
    return {
      entries: data,
      more: response.headers.get("X-Cdexp-Truncated") === "1",
      // Why a folder lists nothing, or that the index could not read it (its contents are missing, not absent)
      note: note ? decodeURIComponent(note) : null,
    };
  },
  /** `deleted`: the row is a deleted one. With no ref (an ext or XFS name from a folder's blocks), its path alone
   * would give a live file of the same name, so the server is told to give only a deleted entry. */
  entry: async (disk: string, volume: string, path: string, ref?: number | string | null, deleted = false) =>
    (
      await call<Entry>(
        "GET",
        `${volBase(disk, volume)}/entry?path=${enc(path)}${ref !== null && ref !== undefined ? `&ref=${ref}` : ""}` +
          (deleted && (ref === null || ref === undefined) ? "&deleted=1" : ""),
      )
    ).data,
  find: async (disk: string, volume: string, pattern: string, deleted = true, filters: FindFilter[] = []) => {
    const { data, response } = await call<Entry[]>(
      "GET",
      `${volBase(disk, volume)}/find?pattern=${enc(pattern)}&deleted=${deleted ? 1 : 0}` +
        (filters.length ? `&with=${enc(filters.join(","))}` : ""),
    );
    const note = response.headers.get("X-Cdexp-Note");
    // What the search did not read, or could not: a list that lacks it is not whole
    return {
      entries: data,
      truncated: response.headers.get("X-Cdexp-Truncated") === "1",
      note: note ? decodeURIComponent(note) : null,
    };
  },
  index: async (disk: string, volume: string, rebuild = false) =>
    (await call<{ job: Job | null; indexed?: boolean }>("POST", `${volBase(disk, volume)}/index`, { rebuild })).data,
  exportFiles: async (disk: string, volume: string, entries: Entry[], output: string, deleted: boolean, streams = true) =>
    (
      await call<{ job: Job }>("POST", `${volBase(disk, volume)}/export`, {
        paths: entries.map((e) => ({
          path: e.path,
          ref: e.ref,
          ...(e.stream ? { stream: e.stream } : {}),
          ...(e.deleted && e.ref === null ? { deleted: true } : {}),   // not the live file at its path
        })),
        output,
        recursive: true,
        deleted,
        streams,
      })
    ).data,
  jobs: async () => (await call<Job[]>("GET", "/api/jobs")).data,
  clearJobs: async () => (await call<Job[]>("DELETE", "/api/jobs")).data,
  cancelJob: async (id: string) => (await call<Job>("POST", `/api/jobs/${enc(id)}/cancel`)).data,
  downloadTicket: async (disk: string, volume: string, entry: Entry, stream = "", variant: DownloadVariant = "",
                         confirmKnownBad = false) =>
    (
      await call<{ ticket: string }>("POST", `${volBase(disk, volume)}/download-ticket`, {
        path: entry.path,
        ref: entry.ref,
        stream,
        ...(variant ? { variant } : {}),
        ...(confirmKnownBad ? { confirm_known_bad: true } : {}),
        ...(entry.deleted && entry.ref === null ? { deleted: true } : {}),   // not the live file at its path
      })
    ).data.ticket,
  /** Open a file of a volume (a disk image or an archive) as a disk of its own, for browsing (POST .../open-inner):
   *  `inner:DISK#VOLUME:PATH`, kept until the server stops or it is removed. Its name and volumes. */
  openInner: async (disk: string, volume: string, path: string) =>
    (await call<DiskInfo & { name: string }>("POST", `${volBase(disk, volume)}/open-inner`, { path })).data,
  /** Start an analysis on a volume, or (volume null) a disk-level one such as pageranges. */
  startAnalysis: async (disk: string, volume: string | null, kind: AnalysisKind, body: Record<string, unknown>) =>
    (
      await call<{ job: Job }>(
        "POST",
        volume === null ? `/api/disks/${enc(disk)}/analysis/${enc(kind)}` : `${volBase(disk, volume)}/analysis/${enc(kind)}`,
        body,
      )
    ).data.job,
  result: async (jobId: string, offset = 0, limit = 500) =>
    (await call<ResultPage>("GET", `/api/jobs/${enc(jobId)}/result?offset=${offset}&limit=${limit}`)).data,
  resultTicket: async (jobId: string, format: ResultFormat) =>
    (await call<{ ticket: string }>("POST", `/api/jobs/${enc(jobId)}/result-ticket`, { format })).data.ticket,
  /** What NAME.provenance.json says of a result saved in `format`: its analysis, volumes, build, SHA-256 and size. */
  resultProvenance: async (jobId: string, format: ResultFormat, bom = false) =>
    (await call<{ output: string } & Record<string, unknown>>(
      "GET", `/api/jobs/${enc(jobId)}/result/provenance?format=${enc(format)}${bom ? "&bom=1" : ""}`)).data,
  collectTargets: async () => (await call<CollectTarget[]>("GET", "/api/collect-targets")).data,
  /** The registered hash sets (`cdexp hashsets add`): names and kinds, never their paths. */
  carvePlan: async (disk: string, volume: string | null) =>
    (await call<CarvePlan>("GET", `/api/disks/${enc(disk)}/carve-plan${volume === null ? "" : `?volume=${enc(volume)}`}`)).data,
  hashSets: async () => (await call<{ name: string; kind: "known-good" | "known-bad" }[]>("GET", "/api/hashsets")).data,
  azureSubscriptions: async () => (await call<AzureSubscription[]>("GET", "/api/azure/subscriptions")).data,
  azureResources: async (subscription: string) =>
    (await call<AzureResource[]>("GET", `/api/azure/resources?subscription=${enc(subscription)}`)).data,
  azureTenants: async () => (await call<AzureTenant[]>("GET", "/api/azure/tenants")).data,
  azureStorageAccounts: async (subscription: string) =>
    (await call<AzureStorageAccount[]>("GET", `/api/azure/storage-accounts?subscription=${enc(subscription)}`)).data,
  /** Hold a storage account's secondary key (key2) for this session: fetched with the sign-in, or typed in and
   * accepted only once confirmed to be key2. The key is never sent back. */
  takeStorageKey: async (subscription: string, account: string, how: { fetch: true } | { key: string }) =>
    (await call<{ account: string; key: string }>("POST", "/api/azure/storage-key", { subscription, account, ...how })).data,
  forgetStorageKey: async (account: string) =>
    (await call<unknown>("DELETE", `/api/azure/storage-key/${enc(account)}`)).data,
  storageKeys: async () => (await call<string[]>("GET", "/api/azure/storage-keys")).data,
  azureContainers: async (subscription: string, account: string) =>
    (await call<string[]>("GET", `/api/azure/containers?subscription=${enc(subscription)}&account=${enc(account)}`)).data,
  azureBlobs: async (subscription: string, account: string, container: string) =>
    (
      await call<AzureBlob[]>(
        "GET",
        `/api/azure/blobs?subscription=${enc(subscription)}&account=${enc(account)}&container=${enc(container)}`,
      )
    ).data,
  locateDisk: async (name: string) =>
    (await call<{ placement: Placement }>("POST", `/api/disks/${enc(name)}/locate`)).data,
  placeDisk: async (name: string, resourceId: string) =>
    (await call<{ placement: Placement }>("POST", `/api/disks/${enc(name)}/place`, { resource_id: resourceId })).data,
  gcpProjects: async () => (await call<{ projects: GcpProject[]; default: string | null }>("GET", "/api/gcp/projects")).data,
  gcpResources: async (project: string) =>
    (await call<{ project: string; resources: GcpResource[] }>("GET", `/api/gcp/resources?project=${enc(project)}`)).data,
  gcpOpened: async () => (await call<Record<string, GcpOpened>>("GET", "/api/gcp/opened")).data,
  gcpLeftovers: async (project: string) =>
    (await call<GcpLeftover[]>("GET", `/api/gcp/leftovers?project=${enc(project)}`)).data,
  gcpCleanup: async (project: string) => (await call<{ deleted: string[] }>("POST", "/api/gcp/cleanup", { project })).data,
  gcpOpen: async (body: {
    target: string;
    name: string;
    snapshot: boolean;
    project?: string;
    zone?: string;
    hours?: number;
    spot?: boolean;
    new_reader?: boolean;
  }) =>
    (await call<{ job: Job }>("POST", "/api/gcp/open", body)).data.job,
  gcpClose: async (name: string, deleteSnapshot: boolean) =>
    (await call<{ job: Job }>("POST", `/api/gcp/opened/${enc(name)}/close`, { delete_snapshot: deleteSnapshot })).data.job,
  awsProfiles: async () => (await call<{ profiles: string[]; default: string | null }>("GET", "/api/aws/profiles")).data,
  awsIdentity: async (profile: string, region: string) =>
    (await call<AwsIdentity>("GET", `/api/aws/identity?profile=${enc(profile)}&region=${enc(region)}`)).data,
  awsResources: async (profile: string, region: string) =>
    (
      await call<{ region: string; resources: AwsResource[] }>(
        "GET",
        `/api/aws/resources?profile=${enc(profile)}&region=${enc(region)}`,
      )
    ).data,
  awsOpened: async () => (await call<Record<string, AwsOpened>>("GET", "/api/aws/opened")).data,
  awsOpen: async (body: { target: string; name: string; snapshot: boolean; region?: string; profile?: string }) =>
    (await call<{ job: Job }>("POST", "/api/aws/open", body)).data.job,
  awsClose: async (name: string, deleteSnapshot: boolean) =>
    (await call<{ closed: string }>("POST", `/api/aws/opened/${enc(name)}/close`, { delete_snapshot: deleteSnapshot }))
      .data,
  azureOpened: async () => (await call<Record<string, AzureOpened>>("GET", "/api/azure/opened")).data,
  azureOpen: async (body: { target: string; name: string; snapshot: boolean; duration: string; subscription?: string }) =>
    (await call<{ job: Job }>("POST", "/api/azure/open", body)).data.job,
  azureRenew: async (name: string, duration: string) =>
    (await call<{ expires: number }>("POST", `/api/azure/opened/${enc(name)}/renew`, { duration })).data,
  azurePreserve: async (
    name: string,
    body: { to: string; create_container?: boolean; sha256?: boolean; compare?: boolean; legal_hold?: string; retention_days?: number; resume?: boolean },
  ) => (await call<{ job: Job }>("POST", `/api/azure/opened/${enc(name)}/preserve`, body)).data.job,
  awsPreserve: async (
    name: string,
    body: { to_region?: string; kms_key?: string; lock_days?: number; sha256?: boolean; compare?: boolean; resume?: boolean },
  ) => (await call<{ job: Job }>("POST", `/api/aws/opened/${enc(name)}/preserve`, body)).data.job,
  gcpPreserve: async (
    name: string,
    body: { to_project: string; snapshot_name?: string; storage_location?: string; sha256?: boolean; compare?: boolean; resume?: boolean },
  ) => (await call<{ job: Job }>("POST", `/api/gcp/opened/${enc(name)}/preserve`, body)).data.job,
  azureClose: async (name: string, deleteSnapshot: boolean) =>
    (await call<{ closed: string }>("POST", `/api/azure/opened/${enc(name)}/close`, { delete_snapshot: deleteSnapshot }))
      .data,
};

function clickLink(href: string, name: string) {
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  a.rel = "noopener noreferrer";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

/** Save an analysis's results in one of the CLI's formats, through a single-use ticket, and NAME.provenance.json
 * beside them, as the CLI writes beside an --output file: the analysis, the volumes it read, the build, and the
 * results' SHA-256 and size (the same bytes the download gives). */
export async function saveResult(jobId: string, format: ResultFormat) {
  // a CSV starts with UTF-8's byte order mark, so Excel reads it as UTF-8 (as the CLI's -o; D-1001), and the provenance
  // hashes those same bytes; the API's other callers ask without it
  const bom = format === "csv";
  const ticket = await api.resultTicket(jobId, format);
  clickLink(`/api/jobs/${enc(jobId)}/result/download?ticket=${enc(ticket)}${bom ? "&bom=1" : ""}`, "");
  const provenance = await api.resultProvenance(jobId, format, bom);
  const url = URL.createObjectURL(new Blob([JSON.stringify(provenance, null, 1) + "\n"], { type: "application/json" }));
  try {
    clickLink(url, `${provenance.output}.provenance.json`);
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
}

export interface Settings {
  /** Ask before downloading a file a hash-set job matched to a known-bad set (on in a fresh install). */
  confirm_known_bad: boolean;
  /** For a web source with no strong version marker: give bytes already read again without asking the source
   *  (off in a fresh install: every read asks the source). */
  reuse_unversioned_reads: boolean;
  /** The file viewer's cap in bytes: 8 MiB in a fresh install, 1 to 100 MiB (the owner's choice, 2026-12-18). */
  viewer_max_bytes: number;
}

export const settingsApi = {
  get: async () => (await call<Settings>("GET", "/api/settings")).data,
  save: async (changes: Partial<Settings>) => (await call<Settings>("POST", "/api/settings", changes)).data,
};

/** The cache's folders of local images that are of one state. */
export interface CacheState {
  state: string;
  meaning: string;
  folders: number;
  bytes: number;
  can_be_cleared: boolean;
}

export const cacheApi = {
  get: async () => (await call<{ cache: string; states: CacheState[] }>("GET", "/api/cache")).data,
  clear: async (state: string) =>
    (await call<{ deleted: number; deleted_bytes: number; left: number; leftovers: number; states: CacheState[] }>("POST", "/api/cache/clear", { state })).data,
};

/** A file matched to a known-bad set, and whether it is asked for to be shown here, not to be downloaded. */
export interface KnownBadFile {
  name: string;
  toView?: boolean;
  /** The disk's kept marks could not be read, so each of its files is asked about. */
  unknown?: boolean;
}

/** What asks the examiner whether to download or show a file matched to a known-bad set (the app's dialog). */
let askKnownBad: ((file: KnownBadFile, message: string) => Promise<boolean>) | null = null;
export function setKnownBadAsk(ask: ((file: KnownBadFile, message: string) => Promise<boolean>) | null) {
  askKnownBad = ask;
}

/** Plain links cannot send headers, so a download link carries a single-use ticket, never the token. False when the
 * examiner declined to download a file matched to a known-bad hash set. */
/** What the file viewer shows: a file's first bytes up to the viewer's cap, its whole size, and whether it was cut. */
export interface Viewed {
  bytes: ArrayBuffer;
  size: number;
  cap: number;
  cut: boolean;
  /** What the first bytes say the file is, where cdexp opens it inside (an archive or a disk image): "" otherwise. */
  openableAs: string;
  /** Of a deleted file: how many clusters it was read from and how many are in use again now (a later file's), or
   *  "unknown". Null for a live file, and for one kept in no cluster. */
  recovery: { clusters: number; inUse: number } | "unknown" | null;
  /** Of a file on a damaged FAT volume: how many links of its cluster chain were read from the second FAT, of how many. */
  secondFat: { used: number; links: number } | null;
  /** "efs" or "fscrypt" when the bytes are encrypted ones, as they are stored. "" for any other file. */
  encrypted: string;
  /** Of a member of an archive that is cut short inside it: how much of the file is there. "" for any other. */
  cutShort: string;
  /** How much of what was read lies on sectors the image's acquisition could not read, and where. "" for none. */
  neverRead: string;
  /** How much of the file lies on sectors that the image holds as read with a data error, and where. "" for none. */
  dataErrors: string;
  /** What damage the file's place on the volume was read past (an MFT record, Btrfs tree blocks). "" for none. */
  damagePassed: string;
}

/** X-Cdexp-Recovery: "2 1", or "unknown". Any other form reads as unknown, never as nothing to say. */
function recoveryOf(header: string | null): Viewed["recovery"] {
  if (header === null) return null;
  const found = /^(\d+) (\d+)$/.exec(header);
  return found ? { clusters: Number(found[1]), inUse: Number(found[2]) } : "unknown";
}

/** X-Cdexp-Second-Fat: "1 3". */
function secondFatOf(header: string | null): Viewed["secondFat"] {
  const found = /^(\d+) (\d+)$/.exec(header ?? "");
  return found ? { used: Number(found[1]), links: Number(found[2]) } : null;
}

/** A file's first bytes for the viewer (GET .../view, recorded in an open case as "GET view"). A known-bad file asks
 *  first, as a download does; null when the examiner declines. */
export async function viewFile(disk: string, volume: string, entry: Entry, stream = ""): Promise<Viewed | null> {
  const fetchView = (confirm: boolean) => {
    const query = new URLSearchParams({ path: entry.path, stream });
    if (entry.ref !== null && entry.ref !== undefined) query.set("ref", String(entry.ref));
    if (entry.deleted && (entry.ref === null || entry.ref === undefined)) query.set("deleted", "1");   // as a ticket
    if (confirm) query.set("confirm_known_bad", "1");
    return fetchViewed(`${volBase(disk, volume)}/view?${query}`);
  };
  return viewOnceAsked(entry, fetchView);
}

/** What `fetchView` gives, asked again with the confirmation where the file matched a known-bad set and the examiner says
 *  yes to it; null where they say no. */
async function viewOnceAsked(file: { name: string }, fetchView: (confirm: boolean) => Promise<Viewed>): Promise<Viewed | null> {
  try {
    return await fetchView(false);
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "known_bad" || !askKnownBad) throw e;
    if (!(await askKnownBad({ name: file.name, toView: true, unknown: e.detail.marks_unread === true }, typeof e.detail.sets === "string" ? e.detail.sets : e.message))) return null;
    return await fetchView(true);
  }
}

/** A carved picture, by its row of the carve's results: the server reads it where the carve wrote it, if it is unchanged. */
export const viewCarved = (jobId: string, row: number, name: string): Promise<Viewed | null> =>
  viewOnceAsked({ name }, (confirm) => fetchViewed(`/api/jobs/${enc(jobId)}/carved?row=${row}${confirm ? "&confirm_known_bad=1" : ""}`));

async function fetchViewed(url: string): Promise<Viewed> {
  let response: Response;
  try {
    response = await fetch(url, { headers: { "X-Cdexp-Token": token }, cache: "no-store" });
  } catch {
    throw new ApiError("Cannot reach the Cloud Disk Explorer server. Is it still running?", 0, "offline");
  }
  if (!response.ok) {
    let err: { error?: string; code?: string } & Record<string, unknown> = {};
    try {
      err = await response.json();
    } catch {
      // not JSON: the status alone
    }
    throw new ApiError(err.error ?? `HTTP ${response.status}`, response.status, err.code ?? "error", null, err);
  }
  return {
    bytes: await response.arrayBuffer(),
    size: Number(response.headers.get("X-Cdexp-Size") ?? "0"),
    cap: Number(response.headers.get("X-Cdexp-View-Cap") ?? "0"),
    cut: response.headers.get("X-Cdexp-View-Cut") === "1",
    openableAs: decodeURIComponent(response.headers.get("X-Cdexp-Openable") ?? ""),
    recovery: recoveryOf(response.headers.get("X-Cdexp-Recovery")),
    secondFat: secondFatOf(response.headers.get("X-Cdexp-Second-Fat")),
    encrypted: response.headers.get("X-Cdexp-Encrypted") ?? "",
    cutShort: decodeURIComponent(response.headers.get("X-Cdexp-Cut-Short") ?? ""),
    neverRead: decodeURIComponent(response.headers.get("X-Cdexp-Never-Read") ?? ""),
    dataErrors: decodeURIComponent(response.headers.get("X-Cdexp-Data-Errors") ?? ""),
    damagePassed: decodeURIComponent(response.headers.get("X-Cdexp-Damage-Passed") ?? ""),
  };
}

export async function startDownload(disk: string, volume: string, entry: Entry, stream = "", variant: DownloadVariant = ""):
    Promise<boolean> {
  let ticket: string;
  try {
    ticket = await api.downloadTicket(disk, volume, entry, stream, variant);
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "known_bad" || !askKnownBad) throw e;
    if (!(await askKnownBad({ name: entry.name, unknown: e.detail.marks_unread === true }, typeof e.detail.sets === "string" ? e.detail.sets : e.message))) return false;
    ticket = await api.downloadTicket(disk, volume, entry, stream, variant, true);
  }
  const suffix = variant === "slack" ? ".slack" : variant === "record-slack" ? ".record-slack" : variant === "raw" ? ".raw" : "";
  clickLink(`${volBase(disk, volume)}/download?ticket=${enc(ticket)}`, (stream ? `${entry.name}_${stream}` : entry.name) + suffix);
  return true;
}
