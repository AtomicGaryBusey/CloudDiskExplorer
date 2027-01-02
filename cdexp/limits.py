"""The limitations register: what this build cannot read or stops short of, and how it tells the examiner.

ISO/IEC 27041 5.5.1 asks that a tool's requirements state its limits of operation, and 5.7.2 that a function with no
assessment be listed as unassessed rather than left out. The register has two parts:

- KNOWN: each known limit, in words, with how the tool reports it at the time it is met (a note, a problem, a
  refusal, a column) and the test that shows the report appears. `test` None means the report is not tested yet;
  `reported` None means the tool does not say so at the time (the documentation is all there is).
- caps(): every module-level MAX_* constant in cdexp's source, read from the source itself (not imported, so an
  optional reader missing does not hide its caps), with its value and the comment beside it. They are the bounds
  the readers enforce against damaged or hostile input; most are far above anything a real disk holds.

A practitioner cites the register of the build used: `cdexp limits` prints it with the build's version.
"""

from __future__ import annotations

import ast
import io
import operator
import tokenize
from dataclasses import asdict, dataclass
from functools import lru_cache
from pathlib import Path

from . import aiplaces, build

PACKAGE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Limit:
    id: str                 # short and stable: the name a report or a test cites
    area: str               # the reader or analysis it belongs to
    limit: str              # what is not read, or where reading stops
    reported: str | None    # how the examiner is told when it is met; None: not told at the time
    test: str | None        # the test that shows the report appears (tests/FILE.py::NAME); None: unassessed
    since: str | None = None    # the commit that first reported it, where known


_UNTRACED = "before bf61be93 (the package rename)"

KNOWN: list[Limit] = [
    # What a reader does not read
    Limit("windows-persistence-places", "persistence (Windows)", "of what starts by itself on Windows, not read: Office add-ins, "
          "browser extensions, Winsock providers, credential providers and Explorer's own extensions; "
          "the places read were compared with three published images (Windows XP, 7 and 10), none of which had a program in AppInit_DLLs, AppCertDlls, "
          "SilentProcessExit or a Startup folder, a Group Policy script, or a WMI event subscription other than those of Windows", "a note in each result: \"Not read here: Office add-ins, ...: that none is listed says "
          "nothing of them\"", "tests/test_persistence.py::test_a_windows_whose_hives_cannot_be_read_is_not_said_to_hold_none"),
    Limit("browser-profiles-known", "browser-profiles", "browsers that are not Chromium, Firefox, Safari or Internet Explorer inside; the old Edge, whose history is in the same WebCacheV01.dat as Internet "
          "Explorer's and is listed under that name; the names of Safari's profiles; the newer list of profiles of Firefox (`Profile Groups`); and a program of a browser that no account has started", "a note when "
          "nothing is found, which names this list", "tests/test_browserprofiles.py::test_a_volume_with_none_says_what_was_looked_for"),
    Limit("ai-settings-files", "ai-settings", "settings of AI agents that are not read: files in YAML (Goose, Continue, DeepSeek's desktop app, Kiro's permissions) and JSON5 that is more than "
          "JSON with comments (OpenClaw), what an app keeps in a database (Cursor's and VS Code's `state.vscdb`), policies in the registry and in macOS profiles, options given "
          "when an app is started (`--dangerously-skip-permissions` and others), what rule files and skills say, settings that are deleted, and those behind a link", "a note when nothing is found, and one for "
          "each file that was not read", "tests/test_aisettings.py::test_what_is_not_read_is_named"),
    Limit("ai-agents-places", "ai-agents", f"AI apps whose places are not known: {', '.join(aiplaces.NOT_KNOWN)}; nor what a package of a Linux distribution installs for all accounts. Of the places that are known, those of some apps come from the app's "
          "source code or its maker's documents and were not seen on a real installation (`seen` in cdexp/aiplaces.py)", "a note in each result: \"cdexp does not know the places of ...\", and `apps_not_known` in the summary",
          "tests/test_aiagents.py::test_a_volume_with_none_says_what_was_looked_for"),
    Limit("efs-ciphertext", "NTFS, ReFS", "EFS-encrypted files are exported as their ciphertext: they are not decrypted",
          "the export's notes: \"EFS-encrypted: contents are ciphertext (the user's EFS key is needed to decrypt)\"; cat, hashset: "
          "\"encrypted (EFS): its contents are given as they are stored\"; the GUI's viewer",
          "tests/test_regressions.py::test_efs_files_are_flagged", _UNTRACED),
    Limit("fscrypt-ciphertext", "ext4, F2FS", "files that fscrypt encrypts (Android) are read and exported as they are stored: they are not decrypted, and "
          "their names are as Linux shows them without the key",
          "stat, cat, the export's notes, hashset: \"encrypted (fscrypt): its contents are given as they are stored\"",
          "tests/test_fscrypt.py::test_contents_that_leave_the_volume_are_said_to_be_encrypted"),
    Limit("refs-compression", "ReFS", "ReFS 3.9+ compressed data (LZ4, ZSTD) is not decoded; no volume with it could be "
          "made to test against", "a note on each ReFS 3.9 or later volume: \"ReFS 3.N can compress files (LZ4, ZSTD), which "
          "is not decoded: a compressed file's contents would be read as stored\" (not file by file: how a "
          "compressed file is marked is not known)",
          "tests/test_refs_reader.py::test_a_volume_that_can_compress_says_compression_is_not_decoded"),
    Limit("refs-mlog-not-replayed", "ReFS", "changes only in the metadata log, after the last checkpoint, are not "
          "replayed into the listing", "`mlog`'s in_checkpoint = no and the note \"N of them were logged after the "
          "checkpoint\"; reading such a file: \"only in ReFS's metadata log\"",
          "tests/test_refs_efs.py::test_changes_only_in_the_log_are_reported", "b99fc58e"),
    Limit("refs1x-refcounts", "ReFS 1.x", "block reference counts are not read",
          "a note on each ReFS 1.x volume: \"ReFS 1.N: block reference counts are not read\"",
          "tests/test_refs1x.py::test_the_volume_says_its_reference_counts_are_not_read"),
    Limit("cloud-placeholder", "NTFS", "a cloud files placeholder (OneDrive and others) has no contents on the disk",
          "reading it: \"cloud files placeholder: the contents are not on this disk\"",
          "tests/test_limits_reported.py::test_cloud_placeholder_is_refused_not_read_as_zeros", _UNTRACED),
    Limit("apfs-cloud-folder", "APFS", "the files of a folder that is only in iCloud or another cloud service are not on the disk, or not "
          "all, so they are not listed", "ls, stat and info: \"macOS marks it dataless\"",
          "tests/test_apfs_cloud_folders.py::test_every_listing_says_so"),
    Limit("overlay-metadata-only", "ext, XFS, Btrfs, F2FS, EROFS", "a file of a container's upper layer that overlayfs marks as "
          "metadata only (its owner, mode or times were changed, and not its contents) is not read from the lower layer that "
          "has its contents", "reading it: \"its contents are not in it: overlayfs marks it as metadata only\"",
          "tests/test_overlayfs.py::test_a_file_that_is_metadata_only_is_not_read_as_zeros"),
    Limit("containers-kubernetes", "containers", "Kubernetes' own records (etcd, the kubelet's folder), LXC and images in an archive are not "
          "read", "a note on every result: \"not read: Kubernetes' own records\"",
          "tests/test_containers.py::test_what_is_not_read_is_said"),
    Limit("containers-freed-pages", "containers", "what a database of Docker or containerd held in pages that it freed since is not read",
          "in the store's note: \"metadata.db has N freed page(s)\"", "tests/test_containers.py::test_what_is_not_read_is_said"),
    Limit("linuxaudit-kernel-log", "linuxaudit", "the audit lines that the kernel writes to its own log or the journal, as it does with no "
          "auditd, are not put together as events", "with no audit log: \"without auditd the kernel's audit lines are in the kernel log and the "
          "journal\"", "tests/test_linuxaudit.py::test_no_log_is_said"),
    Limit("linuxaudit-typed-text", "linuxaudit", "text that a person typed, which the log can hold with passwords in it, is not shown",
          "in the event's note: \"N bytes of typed text are in this log\"", "tests/test_linuxaudit.py::test_typed_text_is_never_given"),
    Limit("cdi-not-read", "optical images", "DiscJuggler CDI images are not read",
          "refused by its trailer: \"a DiscJuggler CDI image (version N): CDI images are not read\"",
          "tests/test_rawcd.py::test_a_discjuggler_cdi_image_is_refused_by_name"),
    Limit("cue-multisession-one-file", "optical images", "a cue sheet FILE holding tracks of more than one session is "
          "not read", "refused: \"the cue sheet's FILE ... holds tracks of two sessions\"",
          "tests/test_rawcd.py::test_cue_sessions_that_cannot_be_placed_are_refused", "58ff53fc"),
    Limit("apfs-hardware-keys", "APFS", "a volume whose keys are held by the Mac's own hardware (Secure Enclave) is "
          "not read", "refused: \"keys are tied to the Mac that encrypted it (its Secure Enclave)\"",
          "tests/test_dmg.py::test_apfs_keys_tied_to_a_secure_enclave_are_said_so", "2777e8d6"),
    Limit("xfslog-quota-realtime", "xfs-log", "quota and realtime items in the XFS log are not read",
          "a note counting them: \"quota and realtime items in the log are not read: N quota item(s), ...\"",
          "tests/test_xfs_log.py::test_quota_and_realtime_items_are_counted_and_said_not_read"),
    Limit("jffs2-oob", "JFFS2", "a NAND dump's out-of-band bytes (cleanmarkers, ECC, bad-block marks) are taken out "
          "and not read", "a problem: \"read as a NAND dump: ... bytes out of band, taken out\"",
          "tests/test_flashfs.py::test_a_nand_dump_with_its_out_of_band_areas", "120da3fc"),
    Limit("gdrive-drivefs", "google-drive", "Drive for desktop (DriveFS) is not read, only the older Backup and Sync "
          "client's databases", "a note naming its folders: \"Drive for desktop (DriveFS) is not read, and its "
          "folder is here: ...\"", "tests/test_gdrive.py::test_a_drive_for_desktop_folder_is_named_as_not_read"),
    Limit("rpm-berkeleydb", "packages", "rpm's Berkeley DB package database is not read (rpmdb.sqlite is)",
          "a problem: \"rpm's Berkeley DB package database is not read\"",
          "tests/test_limits_reported.py::test_rpm_berkeley_db_is_a_problem_not_silence"),
    Limit("wim-large-chunks", "WIM images", "data in LZMS chunks of more than 64 MiB (wimlib can make them, DISM does not) is not decompressed",
          "an error for each file: \"a solid block with LZMS compression in chunks of N bytes is not decompressed\"",
          "tests/test_wim.py::test_a_solid_block_that_cannot_be_is_an_error"),
    # Where reading rests on something it cannot check
    Limit("systemd-journal-unchecked", "systemd-journal", "the hashes of a journal's values and the seals of a sealed "
          "journal are not checked", "a note on every run: \"The entries' hashes and a sealed journal's seals are not "
          "checked (journalctl --verify does)\"", "tests/test_systemdjournal.py::test_the_rows"),
    Limit("systemd-journal-damaged-walk", "systemd-journal", "an entry past a damaged object, which no list in the file "
          "leads to, is not found", "a note: \"the walk over its objects stops at ...\"",
          "tests/test_systemdjournal.py::test_loops_and_repeats_in_the_lists_end"),
    Limit("spaces-mirror-copy", "Storage Spaces", "a mirror is read from its lowest-numbered copy; one imaged during a "
          "repair may be stale there", "only by check-disk: \"mirror copies differ (Storage Spaces; reads use the "
          "lowest-numbered copy)\"; reads themselves say nothing",
          "tests/test_spaces.py::test_mirror_copies_compared_and_chosen", "6889de58"),
    Limit("gcp-no-allocation", "Google Cloud", "Google Cloud does not say which parts of a disk were written, so "
          "unwritten regions are read, not skipped", "check-disk's written ranges from: \"a scan for non-zero "
          "sectors (Google Cloud does not say which parts of a disk were written: unwritten regions are read)\"",
          "tests/test_allocated.py::test_a_google_cloud_disk_says_why_its_unwritten_regions_are_read"),
    Limit("fat-recovery-assumed-contiguous", "FAT, exFAT", "a deleted file is read as one run from its first cluster "
          "(the chain is gone): fragments of other files can be in it",
          "fat_recovery / exfat_recovery contents: \"contiguous and free\" (an assumption) or \"clusters in use "
          "again\" (not read)",
          "tests/test_exfat_deleted.py::test_a_deleted_file_whose_clusters_are_in_use_again_is_not_read"),
    Limit("ext-recovery-reallocated", "ext-deleted", "a deleted file's blocks may be another file's now",
          "the recovery column: \"partly reallocated: N of M blocks are in use now\"",
          "tests/test_ext_journal.py::test_reallocated_blocks_are_said_to_be_in_use", "a91f4c88"),
    Limit("carve-sector-aligned", "carve (PhotoRec)", "a picture that does not start on a 512-byte sector boundary is "
          "not carved (PhotoRec looks for headers at sector starts)", "the carve note: \"Files not starting on a "
          "sector boundary are not found\"", "tests/test_carve.py::test_published_graphic_carving_images"),
    Limit("carve-fragments", "carve (PhotoRec)", "fragments out of order, or braided with another file's, are joined "
          "wrongly or not at all; a TIFF, which has no end marker, may carry the bytes that follow it",
          "the carve note: \"fragments out of order are joined wrongly or not at all\"",
          "tests/test_carve.py::test_published_graphic_carving_images"),
    Limit("reiser-f2fs-live-overlap", "reiserfs-deleted, f2fs-deleted", "a deleted file's blocks may be held by a "
          "live file, or have been written again by one deleted since", "the live_overlap and reused_by columns, and a "
          "note",
          "tests/test_limits_reported.py::test_a_deleted_files_blocks_held_by_a_live_file_are_said"),
    Limit("macos-wifi-unchecked", "network (macOS)", "the remembered Wi-Fi networks' names are checked against "
          "networksetup on a real Mac (macOS 27.2.1); their times, access points, places and private MAC addresses "
          "are read by key name, and no Apple tool shows them to check against", "a note: \"Wi-Fi networks: the "
          "names are checked against networksetup on a real Mac (macOS 27.2.1); the times, access points, places and "
          "private MAC addresses are read by key name and not checked against an Apple tool (none shows them); the "
          "keys under `more` are named by Apple's CoreWiFi and given as the type found\"",
          "tests/test_macsys.py::test_remembered_wifi_networks_from_both_lists"),
    Limit("macos-wifi-counts-unchecked", "network (macOS)", "com.apple.wifi.message-tracer.plist (counts of joins, "
          "roams and failed joins by network): its network names are checked against networksetup on macOS 27.2.1, "
          "which wrote joins only; the counts, and the roams and failed joins osxripper and MARS read (documented to "
          "macOS 11), are not checked against an Apple tool, and macOS keeps only the start and end of a name over "
          "24 bytes", "a note: \"Wi-Fi counts: com.apple.wifi.message-tracer.plist's network names are checked "
          "against networksetup ...\"; a shortened name is marked \"shortened by macOS\"",
          "tests/test_macsys.py::test_every_key_corewifi_names_is_read"),
    Limit("macos-cron-btm-unchecked", "persistence (macOS)", "on newer macOS, cron and atrun run a job only when "
          "Background Task Management has cron enabled (Apple's cron-52 and system_cmds-1042 source); where BTM keeps "
          "that switch is read from uid -2's BackgroundItems-v18 store (BTMSubsystemCron in its userSettings' "
          "enablementStatus: true with Login Items & Extensions > Legacy Background Tasks on, false with it off, both "
          "seen on macOS 27.2.1); that cron and atrun then run no job is Apple's source, not watched; of what that source says is beside the jobs, the tab header, at's # mail line, "
          "the batch queues, .SEQ and a queued job's execute bit were checked on macOS 27.2.1; a started job's "
          "cleared bit, spool and tmp were not seen there", "a note: \"Background Task Management has cron on (...)\", or, without the setting, \"cron and at on newer "
          "macOS: ... whether these jobs run is not shown\"; off, each cron and at job's disabled says so",
          "tests/test_persistence.py::test_what_apple_s_cron_and_at_write_beside_the_jobs"),
    Limit("macos-periodic-unchecked", "persistence (macOS)", "periodic scripts and settings are read by the layout "
          "periodic(8) documents for older macOS and not checked on a real Mac (macOS 27 has no periodic; cron and at "
          "were checked on macOS 27.2.1)", "a note: \"periodic scripts and settings are read by the layout periodic(8) "
          "documents for older macOS, and not yet checked on a real Mac\"",
          "tests/test_persistence.py::test_cron_at_and_periodic_on_a_mac"),
    Limit("macos-wifi-update-history", "network (macOS)", "the older Wi-Fi list's UpdateHistory is read for its first "
          "32 earlier versions only, and they share the file's caps (2,000 networks, 20,000 access points and "
          "channels)", "a note: \"UpdateHistory holds N earlier versions of the list: the first 32 are read\"",
          "tests/test_macsys.py::test_earlier_versions_share_the_file_s_caps"),
    # What could not be read on this disk
    Limit("index-unread-folders", "index", "a folder the index build could not read is missing from every listing",
          "a note: \"this directory could not be read when the index was built\"; X-Cdexp-Unread in the API",
          "tests/test_unreadable_dirs.py::test_a_directory_that_keeps_failing_is_recorded", "9f48f6ea"),
    Limit("remote-read-failures", "remote sources", "a read that fails after every retry leaves its bytes out of "
          "the output", "\"INCOMPLETE: N files were not read because the source did not answer\" and exit status 3 (CLI), source_failures "
          "and read_failures (API)",
          "tests/test_blob.py::test_cp_over_http_reports_a_file_it_could_not_read", "d50c6fcf"),
    # Caps that cut output short (all caps: `cdexp limits --caps`)
    Limit("cap-pcap-files", "pcap", "at most MAX_PCAP_FILES capture files are read, the first by path",
          "a problem: \"more than N capture files: the first N by path read\"",
          "tests/test_pcap.py::test_more_captures_than_are_read_is_said", "0f7d065e"),
    Limit("cap-free-search-hits", "free-search", "the search stops at its hit cap",
          "\"more than N hits: the search stopped at offset ...\"", "tests/test_freesearch.py::test_limits"),
    Limit("cap-ext-earlier-files", "ext-deleted", "earlier files past MAX_EARLIER_FILES are not listed",
          "\"N earlier file(s) not listed: more than ...\"",
          "tests/test_ext_journal.py::test_earlier_files_past_the_cap_are_counted"),
    Limit("cap-fsevents-members", "fsevents", "a file's gzip members past MAX_MEMBERS are not read",
          "\"more than N gzip members: the rest not read\"", "tests/test_fsevents.py::test_gzip_members_are_bounded"),
    Limit("cap-webcache-rows", "browser-history", "WebCache container entries past the cap are not read",
          "\"more than N entries in the WebCache's containers: the rest are not read\"",
          "tests/test_browsers.py::test_a_crafted_containers_table_reads_each_container_once"),
    Limit("cap-shadow-lookups", "recycle-bin", "only the first MAX_SHADOW_LOOKUPS shadow copies are searched for an "
          "item not on the volume", "\"N shadow copies: only the first M were searched for items not on the volume\"",
          "tests/test_recycle_bin.py::test_an_item_gone_from_the_volume_is_looked_for_in_its_shadow_copies"),
    Limit("cap-bin-names", "recycle-bin", "the change journal pass follows at most MAX_BIN_NAMES bin names, so "
          "removed can be empty for an item that did leave", "\"more than N Recycle Bin names in the change journal: "
          "the rest were not followed\"",
          "tests/test_recycle_bin.py::test_when_an_item_left_the_bin_comes_from_the_change_journal"),
    Limit("cap-ext-copies-names", "ext-deleted", "at most MAX_COPIES_PER_INODE journal copies and MAX_NAMES_PER_INODE "
          "names are kept per inode", "a note naming the inodes: \"N inode(s) cut short (...): more than ...\", "
          "and inodes_cut_short in the summary",
          "tests/test_ext_journal.py::test_journal_copies_and_names_past_their_cap_are_said"),
    Limit("cap-search-unplaced", "search-index", "past 1000 rows waiting for their drive letter, the letter is "
          "decided early and rows can get on_volume null", "a note naming the letters: \"on_volume: L: (N row(s)) "
          "taken as another drive's after 1000 rows waited ...\"",
          "tests/test_winsearch.py::test_a_drive_letter_decided_at_the_waiting_cap_is_said"),
]


def known() -> list[dict]:
    return [asdict(item) for item in KNOWN]


_OPS = {ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.Mult: operator.mul, ast.Add: operator.add,
        ast.Sub: operator.sub, ast.Pow: operator.pow, ast.FloorDiv: operator.floordiv, ast.BitOr: operator.or_}


def _value(node: ast.AST, names: dict):
    """An integer constant expression's value (1 << 20, 16 * 2**20, 10_000, another cap's name), or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _value(node.operand, names)
        return -inner if inner is not None else None
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        left, right = _value(node.left, names), _value(node.right, names)
        if left is None or right is None:
            return None
        if isinstance(node.op, (ast.LShift, ast.Pow)) and right > 64:
            return None
        return _OPS[type(node.op)](left, right)
    return None


def _comments(source: str) -> dict[int, str]:
    found: dict[int, str] = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type == tokenize.COMMENT:
                found[token.start[0]] = token.string.lstrip("#").strip()
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return found


def _module_caps(path: Path) -> list[dict]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    comments = _comments(source)
    lines = source.splitlines()
    module = ".".join(("cdexp", *path.relative_to(PACKAGE).with_suffix("").parts))
    names: dict = {}
    out = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name, value_node = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            name, value_node = node.target.id, node.value
        else:
            continue
        value = _value(value_node, names)
        if value is not None:
            names[name] = value
        if not name.startswith("MAX_"):
            continue
        comment = next((comments[n] for n in range(node.lineno, (node.end_lineno or node.lineno) + 1)
                        if n in comments), None)
        if comment is None and node.lineno - 1 in comments and lines[node.lineno - 2].lstrip().startswith("#"):
            comment = comments[node.lineno - 1]       # a comment on the line above, of its own
        out.append({"module": module, "name": name, "value": value,
                    "expression": None if isinstance(value_node, ast.Constant) else ast.unparse(value_node),
                    "line": node.lineno, "comment": comment})
    return out


@lru_cache(maxsize=1)
def _caps() -> tuple:
    found = []
    for path in sorted(PACKAGE.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        found.extend(_module_caps(path))
    return tuple(found)


def caps() -> list[dict]:
    """Every MAX_* constant in cdexp's own modules, by module and line."""
    return [dict(item) for item in _caps()]


def register(with_caps: bool = True) -> dict:
    known_limits = known()
    out = {"build": build.stamp(), "known": known_limits,
           "unassessed": [item["id"] for item in known_limits if item["test"] is None],
           "not_reported": [item["id"] for item in known_limits if item["reported"] is None]}
    if with_caps:
        out["caps"] = caps()
    return out


def text(with_caps: bool = False) -> str:
    data = register(with_caps)
    lines = [f"Cloud Disk Explorer {data['build']['version']}: limitations register", ""]
    for item in data["known"]:
        lines.append(f"{item['id']}  ({item['area']})")
        lines.append(f"  limit:     {item['limit']}")
        lines.append(f"  reported:  {item['reported'] or 'NOT REPORTED at the time: documented only'}")
        lines.append(f"  test:      {item['test'] or 'none: unassessed'}")
    lines.append("")
    lines.append(f"{len(data['known'])} known limit(s); {len(data['unassessed'])} without a test of their report; "
                 f"{len(data['not_reported'])} not reported at the time")
    if with_caps:
        lines.append("")
        lines.append(f"{len(data['caps'])} cap(s) (MAX_* constants), the bounds readers enforce:")
        for cap in data["caps"]:
            value = cap["value"] if cap["value"] is not None else cap["expression"]
            lines.append(f"  {cap['module']}.{cap['name']} = {value}" + (f"  # {cap['comment']}" if cap["comment"] else ""))
    else:
        lines.append(f"{len(data['caps']) if 'caps' in data else len(caps())} cap(s) (MAX_* constants): `cdexp limits "
                     f"--caps` lists them")
    return "\n".join(lines)
