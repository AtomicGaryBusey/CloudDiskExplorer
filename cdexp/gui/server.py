"""Local web server for the cdexp GUI: a JSON API under /api plus the built frontend.

Security model:
- The server binds to 127.0.0.1 only, and requests whose Host header is not 127.0.0.1:PORT or
  localhost:PORT are rejected, which defeats DNS rebinding.
- Every /api request must carry a random per-process session token in the X-Cdexp-Token header.
  It is never accepted in a URL. The page learns it from its URL fragment (#token=..., never sent
  to the server). Because process arguments are visible to other local users, the browser is not
  launched with that URL: as Jupyter does, `cdexp gui` writes a launch page (mode 0600, in a 0700
  directory under the config dir) that redirects to it, opens the browser on the file:// path, and
  deletes the file shortly afterwards. With --no-browser the URL is printed on the terminal.
- Downloads use plain links, which cannot send headers, so the page first asks for a single-use
  ticket (60 s, bound to one disk, volume and path) and puts only that in the URL.
- No CORS headers are ever sent, OPTIONS is refused, and JSON bodies must be application/json,
  so other origins cannot make preflighted requests or read responses.
- Unlock keys (passphrases, recovery passwords, key files) are never echoed in responses, errors or
  logs, and failed unlock attempts are rate-limited per volume.
- SAS query strings never appear in API responses: errors are scrubbed and each response is
  checked for the open disks' SAS tokens. File contents are never echoed in error messages.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import heapq
import hmac
import itertools
import json
import mimetypes
import os
import re
import secrets
import socket
import sqlite3
import struct
import contextlib
import contextvars
import io
import sys
import threading
import types
import weakref
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .. import (__version__, account, ansi, applesparse, blob, bulkhash, cli, desktopini, files, knownbad, neverread, optional, parallels,
                nameencoding, private, zoneofrecord)
from ..index import IN_PART, build_index, gaps_said, meta_gaps, meta_try_again
from .export import collect_targets, export
from .analysis import CSV_BOM, Analyses, clean_stale_results
from .jobs import JobManager
from ..disk import at_place, holds_note, merged_data_label
from .state import (fs_locked, inner_title, MAX_KEY_FILE, MAX_KEY_TEXT, ApiError, DiskView, Library, VolumeState, entry_json, held_secrets,
                    hold_source, iso_time, redactable, release_source, resolve_entry, retry_after, scrub, source_waiting, waiting_on)

STATIC = Path(__file__).parent / "static"
FIND_LIMIT = 5000
MAX_FIND_LIMIT = 20_000         # entries of one answer, for a client that asks for more than FIND_LIMIT
FEATURES = ["disk-replaced", "browser-profiles", "collect-linux-browsers", "collect-browser-tabs", "browser-safari-tabs", "row-text-encoding", "text-encoding", "search-encodings", "old-texts", "system-code-pages", "name-encoding", "browser-older-copies", "browser-driven-by", "browser-visit-source", "browser-copied-by", "browser-page-use", "browser-tabs", "search-every-script", "mail-sender-address", "ai-settings-instructions", "browser-ai-service", "collect-ai-agents", "ai-agents-installed", "ai-agents-not-known", "launched-not-compared", "ai-settings", "ai-agents", "persistence-windows", "collect-groups", "search-index-accounts", "system-own-hive", "chromium-by-folders", "launched-store-package", "store-packages", "encrypted-said", "program-system-component", "elsewhere", "systems-in-folders", "phone-places", "fscrypt-said", "evtx-header-time", "left-out-no-time", "system-user-programs", "lnk-as-windows", "known-bad-kept", "cache-folders", "registry-without-logs", "keep-alive", "carve-view", "carve-plan", "registry-newer-logs", "mail-eudora", "mail-eml", "mail-maildir", "hashset-not-hashed", "export-known-bad-compared", "export-known-bad", "appledouble", "mac-owner", "mac-flags", "apfs-cloud-folders", "overlay-metacopy-erofs", "overlay-metacopy", "disk-source-changed", "result-source-changed", "source-reads", "replayed-fast-commits", "replayed-btrfs", "export-left-out", "index-never-read", "check-volume-btrfs", "evtx-audit-policy", "find-pages", "rock-ridge-owner", "find-compressed-end", "logfile-damage-fields", "find-xattrs-btrfs-f2fs-erofs", "f2fs-erofs-xattrs", "fat-orphans-volume-geometry", "linux-sudo-unmatched", "journal-overwritten-before-delete", "btrfs-xattrs", "find-xattrs", "linux-xattr-download", "persistence-capabilities", "linux-xattrs", "qcow2-snapshots", "check-image-dmg", "volume-missing-bytes", "unreadable-why", "journal-absence-known", "udf-renamed", "diff-hash-changed", "clock-changes-basis", "srum-clock-corrected", "diff-fetch-limit", "diff-estimate-kept", "diff-held-sizes", "expect-builds", "pattern-timeout", "index-build", "xfs-checksums-said", "btrfs-contents-checked", "partial-dirs", "damage-passed", "check-volume-xfs", "search-errors-unexpected", "floppy-data-errors", "job-cancel-requested", "job-source-trying", "diff-csv", "floppy-never-read", "mft-search", "never-read", "clock-sessions-log-order", "ntfs-clusters-shared", "second-fat-entry-note", "index-kept-before", "index-unanswered-dirs", "source-failures", "second-fat-said", "volumes-as-linux", "index-warnings-kept", "luks2-header-choice", "luks2-second-header", "slack-inode-fields", "replayed-view-xfs", "replayed-view", "journal-verdict", "disk-start-beside", "copies-not-whole", "only-zeros", "journal-not-replayed", "index-problems", "boot-sector-copy", "fat-damaged-folders", "read-failures-always", "registry-text-utf16", "doc-meta-recovery", "mail-cut-short", "mail-windows-db", "ext-deleted-file-key", "linux-account-logs", "zipscan-offset-base", "find-type", "refs-log-deleted", "archive-cut-short", "export-cut-short", "check-disk-not-readable", "lnk-string-limit", "ntfs-damaged-records", "no-rows-everywhere", "sqlite-wal-left", "browser-searches", "recycle-bin-was-empty", "evtx-values-as-windows", "deleted-clusters-shared", "hfs-finder-info", "partition-table-chains", "ext-deleted-modified-from", "ext-deleted-overwritten", "xfs-deleted-log-check", "entry-note", "clock-estimate-bounds", "clock-after-correction", "registry-clock-corrected", "diff-hash-estimate", "launched-first-why",
            "no-rows", "explorer-used-estimate", "usb-tied-by", "usb-shared-serial", "filezilla-queue", "browser-tor", "browser-no-ad-hosts", "exif-copied",
            "fat-orphans-unplaced", "fat-orphans-end-check", "check-disk-placed", "gpt-backup", "raw-source", "zip-beside-volume", "systemd-journal", "narrow-panes", "gui-cloud-key-warnings",
            "refs-log-latest", "logfile-long-names", "volume-at-containers", "logins-arm64", "packages-dpkg-updates", "packages-per-arch",
            "qnx-deleted-names", "gcp-readers-lock", "check-image-sample", "cloud-key-notes", "usb-xp-setupapi", "mail-mime-parts", "diff-categories-windows", "deleted-clusters-in-use", "browser-url-kind", "clock-time-estimated", "clock-corrected-journal-lnk", "journal-path-before-delete", "journal-path-now", "journal-wipe-renames", "text-logs-address", "system-uninstall-command", "browser-url-accounts", "text-logs-chat-nicks", "ext-deleted-again", "clock-changes-guest-clock", "clock-changes-check-times", "journal-under-follows", "evtx-linked-logon", "system-against", "export-output-identity", "registry-java-prefs", "reuse-unversioned-setting", "case-notes", "case-written-by", "diff-older-first-likely", "diff-atime", "diff-accessed-named", "text-logs-group", "text-logs-no-kernel", "job-progress-phase", "partition-table", "evtx-event-pairs", "doc-meta-preview", "text-logs-collapse", "text-logs-collapse-repeated", "clock-corrected-evtx-prefetch", "prefetch-list-run-counts", "ext-deleted-names", "journal-lifecycle-reason", "journal-names-outside-bin", "guest-clock", "launched", "forte-agent", "find-filters", "timezone", "registry", "registry-segments", "registry-case-duplicates", "open-inner", "accounts", "network", "system", "utc-offsets", "transient-disks", "unlock-unsaved", "raw-read", "volume-at",
            "volume-metadata", "fat-deleted", "fat-orphans",
            "diff-filters", "diff-move-hash", "diff-hash-max-size", "diff-noise", "udf-history", "f2fs-deleted", "reiserfs-deleted", "times-local", "file-types", "owner", "recycle-bin", "recycle-bin-shadows", "recycle-bin-shadow-records",
            "owner-cluster", "find-times", "find-changed", "evtx", "evtx-sort", "pcap", "evtx-evt", "evtx-decoded", "evtx-free", "check-volume-fat", "check-volume-udf", "check-volume-exfat", "open-inner-nested", "separator-safe-lists", "pcap-macs-agents", "journal-lifecycles", "pcap-http", "journal-names", "timeline-fractions", "check-times-records", "slack-layout", "ea-values", "timezone-history", "clock-changes-windows", "pcap-request-status", "journal-replacements", "search-index-on-volume", "volume-metadata-local",
            "journal-under", "usb", "usb-pairing", "journal-filters", "journal-renames", "journal-closes", "download-range", "mail", "mail-message-unused", "mail-message-store", "mail-message-store-path", "mail-message-store-index", "ext-deleted-exclude", "ext-deleted-uid", "ext-deleted-holder", "logins-remote", "file-viewer", "mail-bodies", "mail-mbox", "mail-dbx", "browser-history", "browser-index-dat", "lnk", "jumplists", "ps-history", "shellbags", "shellitems-named", "shellitems-mtp", "shellbags-device", "exif", "exif-default-path", "zipscan", "logins", "text-logs", "doc-meta", "doc-meta-by-content", "doc-meta-recovered", "doc-meta-pdf", "search-index", "search-index-windows-db", "explorer", "sticky-notes", "google-drive", "free-search", "free-search-ntfs-fat-exfat", "sqlite", "packages", "clock-changes", "linux-accounts", "ext-owner", "ext-deleted", "ext-deleted-times", "ext-journal", "ext-likely-name", "ext-likely-from", "prefetch", "prefetch-files", "prefetch-names", "prefetch-files-matching", "text-logs-mirc-sessions", "srum", "tasks", "tcc", "biome", "quarantine", "fsevents", "persistence", "installs", "recent", "ds-store", "spotlight", "grep", "xfs-deleted", "unified-log", "jumplist-appids", "execution", "burns", "journal-name-lifecycles", "check-archive-path", "registry-out-of-sequence", "hashset", "hashsets-list", "find-excludes", "unlock-passwords", "preserve-custody-dir", "download-ea", "installs-files", "xfs-log", "yara", "diff-roots", "read-failures", "journal-name-times", "optional-readers", "ext-likely-basis", "evtx-decoded-logons", "mail-owner", "mail-owner-oe-accounts", "browser-host-same-as", "exif-video", "journal-deleted-as", "analysis-partial", "recycle-bin-removed", "recycle-bin-paths", "fat-carved-ref", "at-ref", "on-volume-words", "diff-by-folder", "pcap-local", "check-archive-folder", "evtx-driver-packets", "ref-sequence", "ext-likely-seen", "doc-meta-text", "ext-earlier-files", "ext-names-now", "ext-external-journal", "diff-into-images", "mail-diff", "check-times-fat", "clock-corrected", "accounts-backup", "system-profiles", "fat-entries", "doc-meta-doc-text", "explorer-office-mru", "diff-sides-order", "diff-record-reuse", "find-unread-note", "read-failures-per-job", "source-unreachable", "text-logs-utc-year", "lnk-coverage", "job-outage-wait", "raw-outage-wait", "disk-source-waiting", "volume-metadata-residue", "zipscan-implausible", "prefetch-only-here", "browser-search-once", "browser-visits-once", "carve", "carve-output-identity", "browser-clock-corrected", "writer-utc-offsets", "mail-message", "case-recent", "unix-owner", "find-mode", "webapps", "webapps-packaged", "containers", "linuxaudit", "text-logs-mirc", "text-logs-chat-identities", "persistence-setuid", "folders-hidden", "folders-new", "journal-recycled", "clock-changes-slow", "recycle-bin-contents-info", "mail-attachment-hashes", "ext-deleted-entries", "accounts-line-moved", "network-linux", "persistence-linux", "find-allocated", "xfs-slack-names", "xfs-slack-recovery", "slack-name-404", "slack-name-404-hive", "exfat-no-bitmap", "fat-active-copy", "find-shared-cut", "unread-many", "recovery-unread-rows", "find-shared", "job-busy-seconds", "apfs-extents", "fat-folders-live", "nonzero-map", "doc-meta-xls-ppt-text", "raw-past-end", "raw-lock-per-chunk", "volume-source-waiting", "ls-slack-paged", "evtx-ranges", "source-waiting-retry-after", "ls-slack-counts", "unread-flag", "diff-summary-roots", "diff-root-route", "diff-root-bytes", "find-unread-anywhere", "diff-root-deleted", "download-range-to-eof", "nonzero-bytes-read", "outage-waited-seconds", "unread-any-case", "unread-unnamed", "diff-root-unread", "source-waiting-all-routes", "parse-thread-safe", "download-kind-header", "nonzero-live", "nonzero-not-live-ranges", "download-link-cut", "info-commit", "udf-history-unread-bytes", "diff-likely-older", "prefetch-list", "unread-route", "recovery-unread-bytes", "slack-live-namesake", "diff-root-allocated", "job-source-waiting-left", "clock-changes-past-old-by", "jffs2-deleted", "posix-mode", "qnx-deleted", "xfs-log-forks", "jffs2-xattr", "info-build", "usb-mount-paired-by", "limits", "validation", "macos-system", "linux-system", "nonzero-not-stored", "case-status", "case-manage", "result-provenance", "download-hashes", "dedup-in-delete-log", "known-bad-confirm", "xfs-log-volume", "diff-root-largest", "diff-root-images", "zfs", "zpool-source", "zfs-encryption", "zfs-txg", "zfs-history", "zfs-xattrs", "hashset-rows", "manifest-sha384", "custody-sha384", "check-image-sha384", "case-record-sha384", "hashset-sha384", "archive-check-sha384", "zfs-sha512", "pcap-tls-hellos", "persistence-ssh-certs", "zfs-blake3", "zfs-skein", "zfs-edonr", "crypto-inventory", "folder-classes"]   # GET /api/info: what this server offers beyond the original API

# "parse-thread-safe" is true of this process only when the fix is in place (cstructfix.py): analyses that run at the
# same time no longer lose records to dissect.cstruct's shared expression state. A server without the feature can
# (asked by the MCP server, 2026-11-12, to caution results of jobs that ran beside others on an older cdexp).
try:
    from .. import cstructfix as _cstructfix

    if not _cstructfix._patched:
        FEATURES.remove("parse-thread-safe")
except ImportError:
    FEATURES.remove("parse-thread-safe")
FEATURES = tuple(FEATURES)          # it does not change while the server runs: a client may ask for it once (gui-api.md)
MAX_TYPE_CANDIDATES = 200_000   # files find?type_mismatch=1 reads the first bytes of, at most
MAX_RAW_JSON = 64 << 10    # bytes one GET /bytes returns as JSON; larger reads are downloads (raw-ticket)
MAX_UNREAD_RANGES = 1000   # unread ranges one GET /unread lists (all are counted)
MAX_UNREAD_ASKED = 256          # ranges asked of GET .../unread in one request (`ranges`)
MAX_HIVE = 512 << 20       # a registry hive read for /registry (a SYSTEM hive is tens of MB)
HIVE_CACHE = 4             # parsed hives kept for /registry, most recently used last
MAX_TRANSIENT = 32         # images open through open-inner at once
MAX_NESTING = 4            # open-inner on an image open-inner opened, at most this deep
LS_LIMIT = 10000  # entries per page of a directory listing
DIFF_ROOT_ALLOCATED = 10000         # files diff-root's allocated=1 reads the runs of, by default
DIFF_ROOT_LARGEST = 5               # diff-root's largest: the live files under the root, biggest first
DIFF_ROOT_IMAGES = 100              # diff-root's images=1: the disk images under the root sized, biggest first
DIFF_ROOT_IMAGES_SECONDS = 30.0     # ... for at most this long in all; the rest counted as not sized
DIFF_ROOT_ALLOCATED_MAX = 1_000_000  # and at most, with allocated_limit
DIFF_ROOT_ALLOCATED_BATCH = 256      # files read under one hold of the volume's lock
TICKET_SECONDS = 60
LAUNCH_FILE_SECONDS = 15  # how long the browser launch page (which holds the token) exists
MAX_BODY = 1 << 20
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
# Fluent UI (Griffel) injects <style> elements at runtime, hence 'unsafe-inline' for styles only.
# img-src blob: for the file viewer's images: a blob URL is made only by the page's own script, from bytes it
# fetched, and an <img> runs nothing (the owner's request of 2026-12-18); scripts, frames and objects stay 'self'/none
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


_VAULT_NAME = re.compile(r"[A-Za-z0-9-]{3,24}")


class _VaultKeys:
    """Candidate keys: every Azure Disk Encryption secret in a Key Vault, fetched lazily."""

    def __init__(self, vault: str, encryption: str):
        self.vault, self.encryption = vault, encryption

    def __iter__(self):
        try:
            for _secret, _tags, key in cli.vault_candidates(self.vault, self.encryption):
                yield key
        except cli.KeyVaultError as exc:
            status = 502 if exc.code == "azure" else 422
            raise ApiError(status, scrub(exc), "keyvault_failed") from None


def _key_label(label: str) -> str:
    """The volume whose key opens `label`: an APFS snapshot's or an earlier ZFS state's is its volume's, and a merged
    Mac volume's (LABEL:apfsN+apfsM) is its Data volume's."""
    base = label.removesuffix("@replayed").partition("@snap")[0].partition("@txg")[0]
    return merged_data_label(base) or base


def _save_flag(body) -> tuple[dict, bool]:
    """(the body without "save", whether to save the key): save=false keeps a key in memory only (unlock-unsaved)."""
    if not isinstance(body, dict) or "save" not in body:
        return body, True
    save = body["save"]
    if not isinstance(save, bool):
        raise ApiError(400, "save must be true or false", "bad_request")
    return {k: v for k, v in body.items() if k != "save"}, save


def _base_source(source: str) -> str:
    """The source at the bottom of an inner: and snapshot: chain (a saved disk's name, a URL or a path); others as
    they are."""
    from ..inner import split_outer

    while source.startswith(("inner:", "snapshot:")):
        source = split_outer(source)[0] if source.startswith("inner:") else source.partition("#")[2]
    return source


def slack_name(state, path: str) -> tuple[str, dict] | None:
    """ext and XFS: when `path` is one of the deleted names `ls` lists from a live folder's own directory blocks
    (cli.slack_entries), why it is not found, and its inode: such a name has no index entry, so the 404 is not an
    absence (asked by the MCP server, 2026-11-19). None otherwise. Takes index_lock, releases it, then fs_lock (the
    order is fs_lock, then index_lock): call it with neither held."""
    with state.index_lock:
        found = cli.slack_name_folder(state.require_index(), path)
    if found is None:
        return None
    with fs_locked(state):
        said = cli.slack_name(state.open_volume(), *found)
    return (said[0], {"inode": said[1]}) if said else None


def _paths_ok(body: str) -> bool:
    """A source made of paths (optical:, chain:, parents:, spaces:, md:, vg:, ldm:, zpool:): a plain space inside a
    member is a path's own (C:\\Users\\Jo Smith\\pool, /Volumes/Evidence Drive/a.vhdx), so it is allowed; any other
    whitespace (a tab, a line break, which would split a log or case record's line) is not, nor a member that begins
    or ends with a space (a pasted list's separator, not a path). Refusing every space kept the GUI from opening a set
    whose images were in a folder named with one (found 2026-12-14, the suite run from a drive named Agent Backup)."""
    if any(c.isspace() and c != " " for c in body):
        return False
    return all(part == part.strip() for part in re.split(r"[+#]", body))


class App:
    """Everything the request handlers share."""

    def __init__(self, token: str | None = None):
        self.token = token or secrets.token_urlsafe(32)
        self.library = Library()
        self.jobs = JobManager()
        self.analyses = Analyses(self)
        # Verified secondary keys of storage accounts, in memory only: {account (lower case): (subscription, key)}.
        self.storage_keys: dict[str, tuple[str, str]] = {}
        clean_stale_results()
        self.port = 0
        self.lock = threading.Lock()
        self._cloud_opening: set[str] = set()      # names an azure, aws or gcp open is saving (under self.lock)
        # ticket -> (expiry, disk, volume, path, ref, stream, variant)
        self._tickets: dict[str, tuple] = {}
        self._raw_tickets: dict[str, tuple] = {}   # ticket -> (expiry, disk, volume or None, offset, length)
        # (disk, volume, hive path, ref, unordered) -> (the DiskState that parsed it, weakly; dissect hive, Replay).
        # An entry is used only by the same DiskState: a name re-pointed at another image (remove and add, a saved
        # URL replaced, a transient name reused, a refresh) opens a new one, so the old image's hive is never served
        # for it. Read and changed under self.lock: volumes do not share an fs_lock (the engineering review's D-807).
        self._hives: dict[tuple, tuple] = {}
        # {(disk, volume): {path: the sets that matched}}: files a finished hash-set job matched to a known-bad set
        # (note_known_bad), asked about before they are downloaded and marked in the folder view
        self._known_bad: dict[tuple[str, str], dict[str, str]] = {}
        # {(disk, volume): {SHA-256: the sets that matched}}: the contents of those files, for what an export says of a copy
        self._known_bad_contents: dict[tuple[str, str], dict[str, str]] = {}
        # {(disk, volume): (the index build that was read, how much of it was looked up in a known-bad set)}, and
        # {disk: how often its name was given up}
        self._known_bad_compared: dict[tuple[str, str], tuple] = {}
        self._forgotten: dict[str, int] = {}
        # {disk: what its name stood for (knownbad.evidence) when its kept marks were read, and the file of them (knownbad.state)}
        self._recalled: dict[str, tuple] = {}
        self._marks_unread: dict[str, str] = {}     # {disk: why its kept marks could not be read}: each file is asked about
        self._marks = threading.Lock()              # held around those files, and never taken under self.lock

    # -- known-bad files ------------------------------------------------------------------------

    def times_forgotten(self, name: str) -> int:
        self._recall(name)          # so that what the name stands for now is known when the job has ended
        with self.lock:
            return self._forgotten.get(name, 0)

    def _recall(self, name: str) -> None:
        """The marks that an earlier run of the GUI, or `cdexp hashset`, kept for this disk, taken in once, and again when another process
        has written more. Where its name stands for another disk since (`cdexp add`, or a cloud disk closed and opened), or the disk was
        removed there, what is held is not that one's."""
        before = self._recalled.get(name)
        if before is not None:
            try:
                now = knownbad.evidence(name), knownbad.state(name)
            except knownbad.Unread:         # not told now: as before
                return
            if now == before:
                return
            if now[0] != before[0] or now[1] is None:
                self.forget_known_bad(name, removed=False)
        with self._marks:
            if self._recalled.get(name) != before and name in self._recalled:       # (another request did it)
                return
            source, there = None, knownbad.state(name)
            try:
                source = knownbad.evidence(name)
                kept = knownbad.recall(name)
            except knownbad.Unread as exc:
                self._marks_unread[name] = str(exc)
                if exc.lasting:
                    self._recalled[name] = source, there
                return
            self._marks_unread.pop(name, None)
            late = {}           # found by this run, as while the kept ones could not be read
            with self.lock:
                for label in {label for disk, label in self._known_bad_compared if disk == name}:
                    held = self._marks_of(name, label)
                    # what another process wrote after this one had read is the later of the two: else each puts its own index build back
                    late[label] = knownbad.joined(held, kept[label]) if before is not None and label in kept else knownbad.joined(kept.get(label), held)
                for label in {*kept, *late}:
                    marks = late[label] if label in late else kept[label]
                    self._known_bad[name, label], self._known_bad_contents[name, label] = marks.files, marks.contents
                    self._known_bad_compared[name, label] = (marks.build, marks.compared)
                self._recalled[name] = source, there
            for label, marks in late.items():
                if marks == kept.get(label):
                    continue
                try:
                    self._recalled[name] = source, knownbad.keep(name, label, marks, source, self._recalled[name][1])
                except (OSError, knownbad.Unread):      # (its job has said that they were not saved)
                    pass

    def _marks_of(self, name: str, label: str) -> knownbad.Marks:
        """A copy of what is held of a volume. Under self.lock."""
        build, most = self._known_bad_compared.get((name, label), (None, "no"))
        return knownbad.Marks(build, most, dict(self._known_bad.get((name, label), {})), dict(self._known_bad_contents.get((name, label), {})))

    def known_bad_compared(self, name: str, label: str, build: str | None) -> str:
        """How much of the volume hash-set jobs looked up in a known-bad set: the most that one job did. `build`: the index it is asked for. A job that read another one says nothing of it: the disk can have changed."""
        self._recall(name)
        with self.lock:
            read, compared = self._known_bad_compared.get((name, label), (None, "no"))
            return compared if build and read == build else "no"

    def note_known_bad(self, name: str, label: str, rows, compared: str = "no", build: str | None = None,
                       at: int | None = None) -> str | None:
        """A finished hash-set job's rows: each file it matched to a known-bad set, by path (a deleted file and a
        live one at the same path are both asked about: the cautious reading). `at`: times_forgotten when the job started. If the
        name was given up since, the rows are another disk's, and nothing is noted. Returns what to tell where they could not be kept."""
        found = knownbad.Found()
        for _ in found.seen(rows):
            pass
        self._recall(name)
        with self._marks:
            with self.lock:
                if at is not None and at != self._forgotten.get(name, 0):
                    return None
                if found.files:
                    self._known_bad.setdefault((name, label), {}).update(found.files)
                    self._known_bad_contents.setdefault((name, label), {}).update(found.contents)
                read, before = self._known_bad_compared.get((name, label), (None, "no"))
                most = max(before if read == build else "no", compared, key=knownbad.COMPARED.index)
                self._known_bad_compared[name, label] = (build, most)
                marks = self._marks_of(name, label)
            if marks.files or most != "no":
                try:
                    if name not in self._recalled:
                        raise knownbad.Unread(self._marks_unread.get(name, "the disk was removed"), lasting=False)
                    source, seen = self._recalled[name]
                    self._recalled[name] = source, knownbad.keep(name, label, marks, source, seen)
                except (OSError, knownbad.Unread) as exc:
                    return (f"the known-bad marks were not saved ({getattr(exc, 'strerror', None) or exc}): after a restart of the GUI it "
                            f"does not ask before such a file is shown or downloaded, until the hash sets are run again")
        return None

    def known_bad_contents(self, name: str, label: str, sha256: str) -> str | None:
        """The sets, if a copy with this SHA-256 has the contents of a file that a hash-set job matched. Not by the path: a deleted and a
        live file can have the same one, and the name of a disk can be given to another image (the commit's security review, 2026-12-30)."""
        if name not in self._recalled:          # (asked for each file of an export, which looks at what the name stands for before)
            self._recall(name)
        with self.lock:
            return self._known_bad_contents.get((name, label), {}).get(sha256)

    def refuse_known_bad_copy(self, name: str, copy: str, sha256: str, confirmed: bool) -> None:
        """As refuse_known_bad, for a file that was carved and has no path: by its contents, whichever volume of the
        disk the matched file is in (a whole disk can be carved, and a copy of the file can be anywhere on it)."""
        from . import settings

        self._recall(name)
        with self.lock:
            sets = next((held[sha256] for (disk, _), held in self._known_bad_contents.items() if disk == name and sha256 in held), None)
        if not sets:
            self._refuse_unknown(name, copy, confirmed)
        if sets and not confirmed and settings.load()["confirm_known_bad"]:
            raise ApiError(409, f"{copy} has the contents of a file that matched a known-bad hash set ({sets}); confirm to see it "
                                f"(confirm_known_bad)", "known_bad", sets=sets)

    def forget_known_bad(self, name: str, removed: bool = True) -> None:
        """The disk of this name was removed, or is another one now: what is kept of the earlier one is then not read for it."""
        with self._marks:
            with self.lock:
                self._forgotten[name] = self._forgotten.get(name, 0) + 1
                for held in (self._known_bad, self._known_bad_contents, self._known_bad_compared):
                    for key in [key for key in held if key[0] == name]:
                        del held[key]
            if removed:
                knownbad.forget(name)
            self._recalled.pop(name, None)          # (what is kept now is read when it is next asked for)

    def known_bad(self, name: str, label: str, path: str) -> str | None:
        self._recall(name)
        with self.lock:
            return self._known_bad.get((name, label), {}).get(str(path))

    def mark_known_bad(self, name: str, label: str, rows: list) -> list:
        """ls and find rows with `known_bad` (the sets that matched) where a hash-set job matched the file."""
        self._recall(name)
        with self.lock:
            held = self._known_bad.get((name, label))
        if held:
            for row in rows:
                if isinstance(row, dict) and row.get("path") in held:
                    row["known_bad"] = held[row["path"]]
        return rows

    def _refuse_unknown(self, name: str, what: str, confirmed: bool) -> None:
        """409 known_bad for any file of a disk whose kept marks could not be read: whether it is one of them is not known."""
        from . import settings

        why = self._marks_unread.get(name)
        if why and not confirmed and settings.load()["confirm_known_bad"]:
            raise ApiError(409, f"whether {what} matched a known-bad hash set is not known: the marks kept for this disk could not be read "
                                f"({why}). To mark its files again, remove the disk, add it, and run the hash sets", "known_bad", marks_unread=True)

    def refuse_known_bad(self, name: str, label: str, path: str, confirmed: bool) -> None:
        """409 known_bad for a file matched to a known-bad set, unless confirmed or the setting is off."""
        from . import settings

        sets = self.known_bad(name, label, path)
        if not sets:
            self._refuse_unknown(name, path, confirmed)
        if sets and not confirmed and settings.load()["confirm_known_bad"]:
            raise ApiError(409, f"{path} matched a known-bad hash set ({sets}); confirm to download it "
                                f"(confirm_known_bad)", "known_bad", sets=sets)

    # -- download tickets --------------------------------------------------------------------

    @staticmethod
    def _not_found(state, path, index=None, volume=None) -> ApiError:
        """The 404 for a path the index has no entry at: with why, and `unread: true`, when it is under a directory
        the index build could not read, so the absence is the index's gap and not known of the volume (ls said so;
        entry, the downloads, open-inner and the registry's hive did not: asked by the MCP server, 2026-11-12).
        `index` when the caller holds index_lock, and `volume` (the parsed volume) when it holds fs_lock too: a slack
        name is looked for with neither held, or with both."""
        gap = None
        text = str(path or "")
        # an "@N" path names an entry by its ref, not a place; any other is a path, a leading slash or not, and a
        # folder named @eaDir is one (the adversarial review of 2026-11-12: every "@..." was skipped)
        if text and not (re.fullmatch(r"@\d+", text) or cli.AT_REF.fullmatch(text)
                         or cli.REF_WITH_SEQUENCE.fullmatch(text)):
            if index is not None:
                gap = cli.unread_note(index, str(path))
            else:
                with state.index_lock:
                    gap = cli.unread_note(state.require_index(), str(path))
        if gap:
            return ApiError(404, f"not found: {path} ({gap})", "not_found", unread=True)
        if index is None:
            slack = slack_name(state, text) if text else None
        elif volume is not None:
            found = cli.slack_name_folder(index, text)
            said = cli.slack_name(volume, *found) if found else None
            slack = (said[0], {"inode": said[1]}) if said else None
        else:
            slack = None
        if slack is not None:
            return ApiError(404, f"not found: {path} ({slack[0]})", "not_found", slack_name=True, **slack[1])
        return ApiError(404, f"not found: {path}", "not_found")

    def downloadable(self, name, label, path, ref=None, stream="", variant="", deleted=False):
        """Resolve a file (and optional NTFS alternate data stream) for download; directories only for
        their MFT record slack (`cat DIR --record-slack`). `deleted`: the row picked was a deleted one, so a live
        file at its path is not it (resolve_entry)."""
        state = self.volume(name, label)
        with state.index_lock:
            entry = resolve_entry(state.require_index(), str(path), ref, deleted=deleted)
        if entry is None:
            entry = state.carved_entry(path, ref)       # FAT: a directory entry the index lacks, by its offset
        if entry is None:
            raise self._not_found(state, path)
        if entry["kind"] == "dir" and variant not in ("record-slack", "dir-data", "ea"):
            raise ApiError(400, f"{entry['path']} is a directory; use export", "is_directory")
        stream = str(stream or "")
        if variant == "ea":     # `cat --ea NAME`: stream names the extended attribute, not a stream
            if not stream:
                raise ApiError(400, "variant ea needs the extended attribute's name in stream", "bad_request")
            return state, entry, stream
        if stream and stream not in entry_json(entry)["streams"]:
            raise ApiError(404, f"{entry['path']} has no stream {stream!r}", "no_stream")
        return state, entry, stream

    def issue_ticket(self, name, label, body) -> dict:
        variant = body.get("variant") or ""
        if variant not in ("", "raw", "slack", "record-slack", "dir-data", "before-recall", "ea"):
            raise ApiError(400, "variant must be raw, slack, record-slack, dir-data, before-recall or ea (cat --raw, "
                                "--slack, --record-slack, cat DIR::$DATA, cat --before-recall, cat --ea NAME with "
                                "the name in stream)", "bad_request")
        _, entry, stream = self.downloadable(name, label, body.get("path", ""), body.get("ref"), body.get("stream"),
                                             variant, body.get("deleted") is True)
        self.refuse_known_bad(name, label, entry["path"], body.get("confirm_known_bad") is True)
        ticket = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self.lock:
            self._tickets = {k: v for k, v in self._tickets.items() if v[0] > now}
            # the entry's deleted flag too: one with no ref is found again by its path, which a live file can share
            # (the commit security review of b28f61c)
            self._tickets[ticket] = (now + TICKET_SECONDS, name, label, entry["path"], entry["ref"], stream, variant,
                                     bool(entry["deleted"]))
        return {"ticket": ticket, "expires_in": TICKET_SECONDS}

    def redeem_ticket(self, ticket: str, name, label, consume: bool = True) -> tuple:
        """Consume a ticket; return the (path, ref, stream, variant, deleted) it grants if issued for this disk and
        volume.

        With consume=False (HEAD requests) the ticket is checked but stays valid.
        """
        with self.lock:
            grant = self._tickets.pop(ticket, None) if consume else self._tickets.get(ticket)
        if grant is None or grant[0] < time.monotonic() or grant[1:3] != (name, label):
            raise ApiError(401, "download ticket is missing, expired, already used, or for another file",
                           "bad_ticket")
        return grant[3:]

    # -- raw bytes ---------------------------------------------------------------------------

    def raw_range(self, name, values, limit=None) -> tuple:
        """(volume label or None, offset, length) of a raw read, checked: the disk or volume exists and is not
        locked, the length is at most `limit`."""
        from .. import rawread

        label = values.get("volume")
        label = None if label is None or label == "" else str(label)    # volume 0 as a JSON number is volume "0"
        if label is not None:
            self.volume(name, str(label))       # 404 for unknown volumes, 423 for locked ones
        else:
            self._layout(name)                  # 404 for unknown disks
        try:
            offset = rawread.parse_number(values.get("offset", ""), "offset")
            length = rawread.parse_number(values.get("length", "512"), "length")
        except ValueError as exc:
            raise ApiError(400, str(exc), "bad_request") from None
        if limit is not None and length > limit:
            raise ApiError(400, f"length must be at most {limit} bytes here; download larger ranges with a "
                                f"raw-ticket", "bad_request")
        return label, offset, length

    def raw_chunks(self, name, label, offset, length):
        """(chunks, size): the bytes. A volume's are read with its parser lock held for each piece, not for the
        whole stream: a download of a volume had held the lock from its first byte to its last, and every other
        call on that volume waited behind it (asked by the MCP server, 2026-11-12). A call that finds the lock held
        by a read that is waiting out an outage of the disk's source does not queue behind it: 503 source_waiting."""
        from .. import rawread

        if label is None:
            view = DiskView(self.library.disk(name).disk)
            return self._past_end(rawread.chunks(view, view.size, offset, length), view.size, offset, length,
                                  "the disk"), view.size
        state = self.volume(name, label)

        def locked():
            with fs_locked(state):      # (503 source_waiting when a read waiting out an outage holds it)
                size = state.open_volume().size
            yield size
            position, end = offset, min(offset + length, size)
            first = True
            while position < end:
                # Only the first piece is refused when a waiting read holds the volume: by the next, the 200 and
                # part of the body are sent, and a 503 there cut the download with a reset connection (the
                # adversarial review of 2026-11-12). Later pieces queue, as the download's own patience allows
                with (fs_locked(state) if first else state.fs_lock):
                    first = False
                    fh = state.open_volume().fh         # the volume as it is open now: it can be opened again
                    fh.seek(position)
                    data = fh.read(min(rawread.CHUNK, end - position))
                if not data:
                    return
                yield data
                position += len(data)

        pieces = locked()
        size = next(pieces)
        return self._past_end(pieces, size, offset, length, f"volume {label}"), size

    @staticmethod
    def _past_end(pieces, size, offset, length, what):
        if offset >= size and length:
            pieces.close()
            # its own code, and the size: a client that resumes a download cut at the very end tells "nothing more
            # to read" from a bad request without matching the text (asked by the MCP server, 2026-11-12)
            raise ApiError(400, f"{what} has {size} bytes; offset {offset} is past its end", "past_end", size=size)
        return pieces

    def carve_plan(self, name, query) -> dict:
        """What a carve of the disk, or of its volume, takes: PhotoRec's version or what is wrong with it, the bytes copied to
        this computer first, and the room for them (carve.plan). Nothing is read of the evidence but the volume's opening."""
        from .. import carve

        label = query.get("volume")
        if label in (None, ""):
            self.disk_info(name)        # 404 for unknown disks
            told = carve.plan(DiskView(self.library.disk(name).disk), None)
        else:
            state = self.volume(name, str(label))
            with state.fs_lock:
                size = state.open_volume().size
            told = carve.plan(None, types.SimpleNamespace(size=size))
        if told["problem"]:
            told["problem"] = scrub(told["problem"])
        return told

    def unread(self, name, query) -> dict:
        """The parts of a range of the disk, or of a volume, that the disk image says its acquisition could not read
        (EWF's error2, AFF's missing pages, AFF4's unreadable data): zeros in the image, not the evidence's bytes. So
        a hash or an export of any range can say whether it holds such bytes, without a recovery row to tell it
        (asked by the MCP server, 2026-11-12). Reads nothing of the evidence: the record is the image's own."""
        from .. import ops, rawread

        label = query.get("volume")
        label = None if label is None or label == "" else str(label)
        if query.get("ranges", "") != "":
            # several ranges in one request, OFFSET:LENGTH joined by commas (OFFSET+LENGTH too: a "+" in a query
            # arrives as a space unless sent as %2B, so a space is taken as one): a file of many runs cost a request
            # a run (asked by the cdexp MCP server, 2026-11-19). Each answered as a request of its own would be
            parts = str(query["ranges"]).split(",")
            if len(parts) > MAX_UNREAD_ASKED:
                raise ApiError(400, f"ranges takes at most {MAX_UNREAD_ASKED} ranges, not {len(parts)}", "bad_request")
            if query.get("offset", "") != "" or query.get("length", "") != "":
                raise ApiError(400, "give ranges, or offset and length, not both", "bad_request")
            asked = []
            for part in parts:
                pieces = re.split(r"[:+ ]", part.strip())
                if len(pieces) != 2 or not all(pieces):
                    raise ApiError(400, f"a range is OFFSET:LENGTH, not {part.strip()[:40]!r}", "bad_request")
                asked.append(tuple(pieces))
            each = [self.unread(name, {"volume": label, "offset": start, "length": size}) for start, size in asked]
            known = all(item["known"] for item in each)
            out = {"volume": label, "known": known,
                   "unread_bytes": sum(item["unread_bytes"] for item in each) if known else None,
                   "results": each}
            if not known:
                out["note"] = each[0].get("note")
            return out
        try:
            offset = rawread.parse_number(query.get("offset", "0") or "0", "offset")
            length = rawread.parse_number(query["length"], "length") if query.get("length", "") != "" else None
        except ValueError as exc:
            raise ApiError(400, str(exc), "bad_request") from None
        disk = self.library.disk(name).disk
        base, size = 0, disk.size
        if label is not None:
            state = self.volume(name, label)
            with fs_locked(state):
                volume = state.open_volume()
                if not volume.is_contiguous:
                    return {"volume": label, "offset": offset, "length": length, "known": False, "unread_bytes": None,
                            "ranges": [], "truncated": False,
                            "note": "this volume is not one range of the disk (LVM, a storage space, a shadow copy): "
                                    "the image's record of unread sectors cannot be laid over it here"}
                base, size = volume.offset, volume.size
        if offset > size:
            raise ApiError(400, f"offset {offset} is past the end ({size} bytes)", "past_end", size=size)
        length = size - offset if length is None else min(length, size - offset)
        found = ops.unread_ranges(disk, base + offset, length)
        if found is None:
            return {"volume": label, "offset": offset, "length": length, "known": False, "unread_bytes": None,
                    "ranges": [], "truncated": False,
                    "note": "this image keeps no record of sectors its acquisition could not read (a raw image, or "
                            "a format without one): whether the range holds such sectors is not known from it"}
        shown = found[:MAX_UNREAD_RANGES]
        return {"volume": label, "offset": offset, "length": length, "known": True,
                "unread_bytes": sum(n for _, n in found), "range_count": len(found),
                "ranges": [{"offset": start - base, "length": n} for start, n in shown],
                "truncated": len(found) > len(shown)}

    def raw_bytes(self, name, query) -> dict:
        """A small read as JSON: base64 and `hexdump -C` lines."""
        from .. import rawread

        label, offset, length = self.raw_range(name, query, MAX_RAW_JSON)
        pieces, size = self.raw_chunks(name, label, offset, length)
        try:
            data = b"".join(pieces)
        except ApiError:
            raise
        except Exception as exc:
            raise ApiError(502, f"cannot read {name!r}: {scrub(exc)}", "read_failed") from None
        found = {"volume": label, "offset": offset, "length": length, "size": size, "read": len(data),
                 "base64": base64.b64encode(data).decode("ascii"), "hex": list(rawread.hex_lines(data, offset))}
        decode = query.get("decode") or ""
        if decode == "fat":        # FAT directory entries (read --fat-entries)
            from .. import fatdirent, nameencoding

            found["fat_entries"] = fatdirent.decode(data, offset, nameencoding.of_raw(self.library.disk(name).disk, label))
        elif decode:
            raise ApiError(400, "decode is fat (FAT directory entries) or left out", "bad_request")
        return found

    def issue_raw_ticket(self, name, body) -> dict:
        label, offset, length = self.raw_range(name, body)
        ticket = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self.lock:
            self._raw_tickets = {k: v for k, v in self._raw_tickets.items() if v[0] > now}
            self._raw_tickets[ticket] = (now + TICKET_SECONDS, name, label, offset, length)
        return {"ticket": ticket, "expires_in": TICKET_SECONDS}

    def redeem_raw_ticket(self, ticket: str, name, consume: bool = True) -> tuple:
        """(volume or None, offset, length) a raw ticket grants, if it was issued for this disk."""
        with self.lock:
            grant = self._raw_tickets.pop(ticket, None) if consume else self._raw_tickets.get(ticket)
        if grant is None or grant[0] < time.monotonic() or grant[1] != name:
            raise ApiError(401, "raw ticket is missing, expired, already used, or for another disk", "bad_ticket")
        return grant[2:]

    # -- disks -------------------------------------------------------------------------------

    def list_disks(self):
        from .. import placement

        saved = [{"name": name, "description": cli._describe(value), "placement": _scrubbed(placement.of(name, value))}
                 for name, value in sorted(cli._load_sources().items())]
        return saved + [{"name": name, "description": cli._describe(source, hide_paths=True), "placement": None,
                         "transient": True}
                        for name, source in sorted(self.library.transient.items())]

    def open_inner(self, name, label, body) -> dict:
        """Open a disk image stored as a file on a saved disk's volume (`inner:NAME#LABEL:PATH`), or on an image opened
        this way (a zip inside an opened VMDK: its own inner: source is the outer one), for browsing, without saving
        it: it lasts until the server stops or it is removed. Returns its name for the other routes."""
        from ..inner import split

        with self.lock:
            outer = self.library.transient.get(name)
        if outer is None and name not in cli._load_sources():
            raise ApiError(404, f"unknown disk {name!r}: open-inner reads images on saved disks and on images it "
                                f"opened", "no_disk")
        if outer is not None and outer.startswith("inner:") and outer.count("inner:") >= MAX_NESTING:
            raise ApiError(400, f"images nested more than {MAX_NESTING} deep are not opened", "bad_request")
        state = self.volume(name, label)
        path = str(body.get("path", "")).strip()
        if not path:
            raise ApiError(400, "path (the image file on this volume) is required", "bad_request")
        with state.index_lock:
            row = resolve_entry(state.require_index(), path, None)
        if row is None:
            raise self._not_found(state, path)
        if row["kind"] != "file":
            raise ApiError(400, f"{row['path']} is a {row['kind']}, not an image file", "bad_request")
        source = f"inner:{outer if outer is not None else name}#{label}:{row['path']}"
        try:
            split(source)
        except ValueError as exc:
            raise ApiError(400, str(exc), "bad_request") from None
        inner_name = "inner-" + hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()[:12]
        if inner_name in cli._load_sources():   # a saved disk by that name must never be shadowed
            raise ApiError(409, f"a saved disk is named {inner_name!r}; rename it to open this image", "name_taken")
        with self.lock:
            if inner_name not in self.library.transient and len(self.library.transient) >= MAX_TRANSIENT:
                raise ApiError(409, f"at most {MAX_TRANSIENT} images are open this way; remove one first", "busy")
            known = inner_name in self.library.transient
            self.library.transient[inner_name] = source
        # The outer transient disk's URL is in this source too: held for as long as this image is open, so its SAS stays
        # redacted after the outer disk is closed (released when this one is)
        if not known:
            hold_source(source)
        try:
            layout = self._layout(inner_name)
        except ApiError as exc:
            if not known and exc.code != "image_locked":        # an encrypted one stays, to be unlocked (D-808)
                self._close_transient(inner_name)
            raise
        return {"name": inner_name, "description": cli._describe(source, hide_paths=True), "transient": True, **layout}

    def add_disk(self, body):
        transient = body.get("transient", False)
        if not isinstance(transient, bool):
            raise ApiError(400, "transient must be true or false", "bad_request")
        name = str(body.get("name", "")).strip()
        url = str(body.get("url", "")).strip()
        if cli.disk_name_problem(name):
            raise ApiError(400, "a disk name is required (no slashes or control characters, not . or ..)", "bad_name")
        if not url or url == "-":
            raise ApiError(400, "a SAS URL, @/path/to/file holding the URL, an ebs:// snapshot or an image path is "
                                "required", "bad_url")
        if url.startswith("@"):
            # Only a file holding one http(s) URL is accepted; its contents are never echoed back.
            try:
                held = Path(url[1:]).expanduser().read_text(errors="replace", encoding="utf-8").strip()
            except OSError:
                raise ApiError(400, f"cannot read {url[1:]}", "bad_url") from None
            if not held.startswith(("http://", "https://")) or any(c.isspace() for c in held):
                raise ApiError(400, f"{url[1:]} does not contain a single http(s) URL", "bad_url")
        elif url.startswith("optical:"):
            body = url[len("optical:"):]
            if not body or not _paths_ok(body):
                raise ApiError(400, "optical:DATA[+CUE or MDS][#TRACK]: saved names, URLs or paths", "bad_url")
        elif url.startswith("chain:"):
            parts = url[len("chain:"):].split("+")
            if len(parts) < 2 or not all(parts) or not _paths_ok(url):
                raise ApiError(400, "chain:CHILD+PARENT[+...]: a differencing VHD or VHDX chain, child first; saved "
                                    "names, URLs or paths", "bad_url")
        elif url.startswith("parents:"):
            folders, sep, child = url[len("parents:"):].partition("#")
            if not sep or not child or not all(folders.split("+")) or not _paths_ok(url):
                raise ApiError(400, "parents:DIR[+DIR...]#CHILD: folders (paths or URLs) to look for a differencing "
                                    "disk's parents in, then the disk; saved name, URL or path", "bad_url")
        elif url.startswith("snapshot:"):
            which, _, child = url[len("snapshot:"):].partition("#")
            if not which or not child or not _paths_ok(child):
                raise ApiError(400, "snapshot:ID#IMAGE: an internal snapshot of a qcow2 image, by its ID or name, then "
                                    "the image; saved name, URL or path", "bad_url")
        elif url.startswith("raw:"):
            if not Path(url[len("raw:"):]).expanduser().is_file():
                raise ApiError(400, "raw:PATH: an existing local image file, read as it is", "bad_url")
        elif url.startswith("parts:"):
            pieces = url[len("parts:"):].split("+")
            if len(pieces) < 2 or not all(pieces):
                raise ApiError(400, "parts:FIRST+SECOND[+...]: the parts of a split archive or image, in order; saved "
                                    "names, URLs or paths", "bad_url")
        elif url.startswith("inner:"):
            from ..inner import split

            try:
                split(url)
            except ValueError as exc:
                raise ApiError(400, str(exc), "bad_url") from None
        elif url.startswith(("spaces:", "md:", "vg:", "ldm:", "zpool:")):
            kind, _, body = url.partition(":")
            if not body or not _paths_ok(body):
                what = {"spaces": "spaces:A+B[#SPACE]", "md": "md:A+B[#ARRAY]", "vg": "vg:A+B[#VG]",
                        "ldm": "ldm:A+B[#VOLUME]", "zpool": "zpool:A+B[+...]"}[kind]
                raise ApiError(400, f"{what}: the member disks; saved names, URLs or paths", "bad_url")
        elif url.startswith("gcp://"):
            raise ApiError(400, "a gcp:// source is made by gcp open (it needs its reader VM's token)", "bad_url")
        elif url.startswith("ebs://"):
            from ..blob import RemoteError
            from ..ebs import parse

            try:
                parse(url)
            except RemoteError as exc:
                raise ApiError(400, str(exc), "bad_url") from None
        elif not url.startswith(("http://", "https://")) and not Path(url).expanduser().is_file() \
                and not applesparse.is_sparse_bundle(str(Path(url).expanduser())) \
                and not parallels.is_hdd_bundle(parallels.split_selector(str(Path(url).expanduser()))[0]):
            # a .sparsebundle and a Parallels .hdd (BUNDLE#{GUID} for one of its snapshots) are folders
            raise ApiError(400, "not a URL, an existing image file, or a sparse bundle or Parallels .hdd folder",
                           "bad_url")
        if transient:
            return self._add_transient(name, url)
        if name in self.library.transient:
            raise ApiError(409, f"{name!r} is open as a transient disk; remove it first", "name_taken")
        try:
            before = self._evidence(name), self.library._stands_for(name)
            cli.cmd_add(SimpleNamespace(name=name, url=url))  # same normalization and 0600 storage as the CLI
        except OSError as exc:
            raise ApiError(400, scrub(f"cannot save disk: {exc}"), "bad_url") from None
        except SystemExit as exc:   # a name opened through a cloud command: closed there first
            raise ApiError(409, scrub(exc), "cloud_opened") from None
        self.library.forget(name)  # a replaced URL takes effect on the next request
        if before[0] is None or before != (self._evidence(name), self.library._stands_for(name)):        # (a new access link for the same evidence takes no mark away)
            self._another_image(name)
        return {"name": name, "description": cli._describe(cli._load_sources()[name])}

    @staticmethod
    def _evidence(name: str) -> str | None:
        try:
            return knownbad.evidence(name)
        except knownbad.Unread:
            return None

    def _add_transient(self, name: str, url: str) -> dict:
        """A disk held in memory only (POST /api/disks with transient): its URL is never written anywhere, and it is
        gone when the server stops or it is removed. Its keys are never saved either."""
        if url.startswith("@"):
            raise ApiError(400, "a transient disk takes the URL itself, not @FILE (a file is already a saved place)",
                           "bad_url")
        if name in cli._load_sources():   # a saved disk by that name must never be shadowed
            raise ApiError(409, f"a saved disk is named {name!r}", "name_taken")
        if not url.startswith(("http://", "https://", "ebs://")) and ":" not in url.split("/", 1)[0]:
            url = str(Path(url).expanduser().resolve())   # a local image: absolute, as `cdexp add` stores it
        with self.lock:
            if name in self._cloud_opening:      # a cloud open is saving this name (D-809)
                raise ApiError(409, f"{name!r} is being opened from the cloud", "name_taken")
            if name not in self.library.transient and len(self.library.transient) >= MAX_TRANSIENT:
                raise ApiError(409, f"at most {MAX_TRANSIENT} disks are open this way; remove one first", "busy")
            previous = self.library.transient.get(name)
            self.library.transient[name] = url
        for one in cli.source_urls(url):
            blob.never_written(one)
        hold_source(url)
        if previous is not None:
            release_source(previous)
        self.library.forget(name)
        self.forget_known_bad(name)
        self.library.drop(name)
        try:
            layout = self._layout(name)
        except ApiError as exc:
            # An encrypted image (423 image_locked) stays open, so unlock-image can find it by its name: removed, it
            # could never be unlocked (the engineering review's D-808)
            if exc.code != "image_locked":
                self.remove_disk(name)
            raise
        return {"name": name, "description": cli._describe(url, hide_paths=True), "transient": True, **layout}

    def remove_disk(self, name):
        if name in self.library.transient:   # open-inner or transient: forget it, nothing is saved
            self._close_transient(name)
            return {"removed": name}
        from .. import placement, private

        if name not in cli._load_sources():
            raise ApiError(404, f"unknown disk {name!r}", "no_disk")
        try:
            cli._refuse_cloud_name(name, "nothing is left to remove")
        except SystemExit as exc:   # its SAS file, access grant or reader token would stay behind
            raise ApiError(409, scrub(exc), "cloud_opened") from None
        with private.changing(cli._sources_file()) as sources:
            sources.pop(name, None)
        self.library.drop(name)

        placement.forget(name)
        self.library.forget(name)
        self.forget_known_bad(name)
        # Images open-inner opened from it, at any depth, would read through handles left open and then fail on their
        # next reopen naming a disk that is gone: they are closed with it. (One opened from another opened image
        # stays open when that one is closed: its source names the saved disk itself, not the image's handles.)
        under = self._opened_from(name)
        for inner in under:
            self._close_transient(inner)
        return {"removed": name, **({"closed": sorted(under)} if under else {})}

    def _close_transient(self, name):
        with self.lock:
            source = self.library.transient.pop(name, None)
        self.library.forget(name)
        self.forget_known_bad(name)
        self.library.drop(name)
        if source:
            release_source(source)

    def _layout(self, name) -> dict:
        return self._when_read(name, lambda state, **how: state.layout(**how))

    def _volumes_near(self, name, label) -> list:
        """The rows `label` is looked for among: the disk's volumes, or those at the offset it names."""
        listed = self._layout(name)["volumes"]          # (404 for an unknown disk)
        return self._when_read(name, lambda state, **how: state.at_volumes(label, **how)) if at_place(label) else listed

    def _when_read(self, name, read):
        state = self.library.disk(name)
        # The layout is behind the disk's lock, held while it is first read. While a read of this disk waits out an
        # outage, a request does not queue there: the cached layout if it can be had at once, else 503
        # source_waiting (asked by the MCP server, 2026-11-12: the volume routes waited on it unsaid)
        waiting = source_waiting(name)
        if waiting is not None:
            known = read(state, nowait=True)
            if known is not None:
                return known
            raise ApiError(503, f"the volumes of {name} are not known yet, and a read of it is waiting out an outage "
                                f"of its source: {waiting}. Try again when it has ended", "source_waiting",
                           retry=True, source_waiting=waiting, **retry_after(name))
        try:
            return read(state)
        except ApiError:
            raise
        except Exception as exc:
            raise ApiError(502, f"cannot read disk {name!r}: {scrub(exc, state.secret())}", "read_failed") from None

    def disk_info(self, name, refresh=False):
        """The disk's description and layout, and `source_waiting` while a read of it waits out an outage of its
        source. While one does, this reads nothing and waits on no lock a read can hold: the layout is left out
        (`layout_skipped`) if it is not already known, or is being read."""
        waiting = source_waiting(name)
        if waiting is not None:
            state = self.library.opened(name)
            layout = state.layout(nowait=True) if state is not None else None
            source = self.library.transient.get(name) or cli._load_sources().get(name, "")
            transient = name in self.library.transient
            return {"name": name, "description": cli._describe(source, hide_paths=transient), **(layout or {}),
                    **({"layout_skipped": True} if layout is None else {}),
                    **({"transient": True} if transient else {}), "source_waiting": waiting, **retry_after(name)}
        if refresh:
            self.refresh_disk(name)
        layout = self._layout(name)
        source = self.library.transient.get(name) or cli._load_sources().get(name, "")
        transient = name in self.library.transient
        return {"name": name, "description": cli._describe(source, hide_paths=transient), **layout,
                **({"transient": True} if transient else {}), "source_changed": self.library.source_changed(name)}

    def volume(self, name, label, allow_locked=False) -> VolumeState:
        near = self._volumes_near(name, label)
        base = _key_label(label)
        # a dataset at an earlier pool state (@txgN) is not listed: its dataset is, and opening it checks the txg
        info = next((v for v in near if v["label"] == (base if "@txg" in label else label)), None)
        if info is None and (place := at_place(label)):
            if place in (label, label.partition("@vss")[0], label.removesuffix("@replayed")) or not near:
                return self.library.disk(name).volume(label)   # a file system at an offset (get_volume checks it)
            raise ApiError(404, f"no volume {label!r} on {name!r}: {place} is {near[0]['description']}", "no_volume")
        if info is None and label.endswith("@replayed"):    # not listed: opening it says why there is none
            info = next((v for v in near if v["label"] == label.removesuffix("@replayed")), None)
        if info is None:
            raise ApiError(404, f"no volume {label!r} on {name!r}", "no_volume")
        if info.get("locked") and not allow_locked and base not in self.library.keys(name):
            raise ApiError(423, f"volume {base} is {info['encryption']}-encrypted; unlock it with Unlock… in the "
                                f"GUI or `cdexp unlock {name} -v {base} ...`", "locked")
        return self.library.disk(name).volume(label)

    # -- unlocking ---------------------------------------------------------------------------

    def unlock(self, name, label, body) -> dict:
        """Verify and save a key for an encrypted volume, like `cdexp unlock`.

        Key material is never echoed: every error message here is fixed text.
        """
        self.volume(name, label, allow_locked=True)  # 404 for unknown disks and volumes
        label = _key_label(label)
        body, save = _save_flag(body)
        info = next((v for v in self._volumes_near(name, label) if v["label"] == label), None)
        if set(body) == {"keyfile_base64"} and info and info.get("encryption") == "zfs":   # a raw or hex key file
            value = body["keyfile_base64"]
            if not isinstance(value, str) or not value or len(value) > (MAX_KEY_FILE // 3 + 1) * 4 + 4:
                raise ApiError(400, f"keyfile_base64 must be base64 of a file of at most {MAX_KEY_FILE // 1024} KiB",
                               "bad_request")
            try:
                data = base64.b64decode(value, validate=True)
            except (binascii.Error, ValueError):
                raise ApiError(400, "keyfile_base64 is not valid base64", "bad_request") from None
            if not data or len(data) > MAX_KEY_FILE:
                raise ApiError(400, "the file must be 1 byte to 64 KiB", "bad_request")
            return self.library.disk(name).unlock_archive(label, data, save)
        if set(body) == {"passphrase"} and info and info.get("encryption") in ("apfs", "zfs"):
            body = {"password": body["passphrase"]}   # an APFS password or ZFS passphrase (as the MCP server sends it)
        if "password" in body:   # an archive's or APFS volume's password, as `cdexp unlock --password-file`
            password = body["password"]
            if set(body) != {"password"} or not isinstance(password, str) or not password or len(password) > MAX_KEY_TEXT:
                raise ApiError(400, f"password must be a non-empty string of at most {MAX_KEY_TEXT} characters, "
                                    f"given alone", "bad_request")
            return self.library.disk(name).unlock_archive(label, password, save)
        if "passwords" in body:  # several, tried in order, as `cdexp unlock --password-file` with one per line
            passwords = body["passwords"]
            if set(body) != {"passwords"} or not isinstance(passwords, list) or not 1 <= len(passwords) <= 16 or \
                    not all(isinstance(p, str) and p and len(p) <= MAX_KEY_TEXT for p in passwords):
                raise ApiError(400, f"passwords must be a list of 1 to 16 non-empty strings of at most {MAX_KEY_TEXT} "
                                    f"characters, given alone", "bad_request")
            return self.library.disk(name).unlock_archive(label, passwords, save)
        methods = [m for m in ("recovery_password", "bek_base64", "passphrase", "keyfile_base64", "keyvault")
                   if m in body]
        extra = set(body) - {"recovery_password", "bek_base64", "passphrase", "keyfile_base64", "keyvault",
                             "snapshot", "vault", "header"}
        header = body.get("header")
        if header is not None and (not isinstance(header, str) or not re.fullmatch(r"[^:\s]+:/\S.*", header)
                                   or "recovery_password" in body or "bek_base64" in body):
            raise ApiError(400, "header must be LABEL:/PATH of a detached LUKS header (with a LUKS key)", "bad_request")
        if len(methods) != 1 or extra or (("snapshot" in body or "vault" in body) and methods != ["keyvault"]):
            raise ApiError(400, "give exactly one of recovery_password, bek_base64, passphrase, keyfile_base64 "
                                "or keyvault (snapshot and vault only with keyvault)", "bad_request")
        method = methods[0]
        value = body[method]
        allowed = {"bitlocker": ("recovery_password", "bek_base64", "keyvault"),
                   "luks": ("passphrase", "keyfile_base64", "keyvault")}

        def get_key(encryption):
            if method not in allowed[encryption]:
                raise ApiError(400, f"{method} cannot unlock a {encryption} volume", "wrong_method")
            if method in ("recovery_password", "passphrase"):
                if not isinstance(value, str) or not value or len(value) > MAX_KEY_TEXT:
                    raise ApiError(400, f"{method} must be a non-empty string of at most {MAX_KEY_TEXT} characters",
                                   "bad_request")
                return {method: value}
            if method in ("bek_base64", "keyfile_base64"):
                if not isinstance(value, str) or not value or len(value) > (MAX_KEY_FILE // 3 + 1) * 4 + 4:
                    raise ApiError(400, f"{method} must be base64 of a file of at most {MAX_KEY_FILE // 1024} KiB",
                                   "bad_request")
                try:
                    data = base64.b64decode(value, validate=True)
                except (binascii.Error, ValueError):
                    raise ApiError(400, f"{method} is not valid base64", "bad_request") from None
                if not data or len(data) > MAX_KEY_FILE:
                    raise ApiError(400, f"the file must be 1 byte to {MAX_KEY_FILE // 1024} KiB", "bad_request")
                return {"bek" if method == "bek_base64" else "keyfile": data}
            # Key Vault (Azure Disk Encryption), through the az CLI; runs synchronously.
            if value is not True:
                raise ApiError(400, "keyvault must be true", "bad_request")
            snapshot = body.get("snapshot")
            if snapshot is not None and (not isinstance(snapshot, str) or not snapshot.strip()):
                raise ApiError(400, "snapshot must be a snapshot name or resource ID", "bad_request")
            vault = body.get("vault")
            if vault is not None and (not isinstance(vault, str) or not _VAULT_NAME.fullmatch(vault.strip())):
                raise ApiError(400, "vault must be a Key Vault name (3-24 letters, digits and hyphens)", "bad_request")
            snapshot = snapshot.strip() if snapshot else None
            if vault:
                # Try every Azure Disk Encryption secret in the vault (unlock_volume tries each).
                return _VaultKeys(vault.strip(), encryption)
            try:
                return cli.keyvault_key(name, encryption, snapshot)
            except cli.KeyVaultError as exc:
                if exc.code == "no_ade":
                    # A data disk added after ADE was enabled: no settings on the snapshot, but its key is
                    # in the VM's vault. Find the vault as `cdexp unlock --keyvault` does.
                    recorded = snapshot or cli._azure_state().get(name, {}).get("snapshot")
                    inferred = cli.infer_vault(recorded) if recorded else None
                    if inferred:
                        return _VaultKeys(inferred, encryption)
                    raise ApiError(422, "this snapshot has no Azure Disk Encryption settings, and its vault could not "
                                        "be found through the VM; enter the Key Vault name", "no_vault") from None
                if exc.code == "no_snapshot":
                    raise ApiError(400, "Key Vault needs the snapshot: give its name or resource ID, or open the "
                                        "disk with `cdexp azure open`", "no_snapshot") from None
                status = 502 if exc.code == "azure" else 422
                raise ApiError(status, scrub(exc), "keyvault_failed") from None
            except Exception:
                raise ApiError(502, "Key Vault returned a key Cloud Disk Explorer could not read", "keyvault_failed") from None

        try:
            return self.library.disk(name).unlock_volume(label, get_key, header=header, save=save)
        except ApiError:
            raise
        except Exception as exc:
            # Fixed text only: an unexpected exception could carry key material.
            print(cli._printable(f"cdexp gui: unlock {label}: {type(exc).__name__}"), file=sys.stderr)
            raise ApiError(500, "unlock failed unexpectedly", "internal") from None

    def unlock_image(self, name, body) -> dict:
        """Check and save an encrypted image's password (an Apple disk image, a LUKS qcow2, an AFF4 container), or an
        encrypted AFF4 container's certificate private key (keyfile_base64), like `cdexp unlock DISK -v image`."""
        body, save = _save_flag(body)
        keyfile = None
        if isinstance(body, dict) and set(body) == {"keyfile_base64"}:
            value = body["keyfile_base64"]
            if not isinstance(value, str) or not value or len(value) > (MAX_KEY_FILE // 3 + 1) * 4 + 4:
                raise ApiError(400, f"keyfile_base64 must be base64 of a file of at most {MAX_KEY_FILE // 1024} KiB",
                               "bad_request")
            try:
                keyfile = base64.b64decode(value, validate=True)
            except (binascii.Error, ValueError):
                raise ApiError(400, "keyfile_base64 is not valid base64", "bad_request") from None
            if not keyfile or len(keyfile) > MAX_KEY_FILE:
                raise ApiError(400, f"the file must be 1 byte to {MAX_KEY_FILE // 1024} KiB", "bad_request")
            password = None
        else:
            password = body.get("password") if isinstance(body, dict) else None
            if set(body or {}) != {"password"} or not isinstance(password, str) or not password \
                    or len(password) > MAX_KEY_TEXT:
                raise ApiError(400, f"give password (a non-empty string of at most {MAX_KEY_TEXT} characters) or "
                                    f"keyfile_base64, alone", "bad_request")
        try:
            return self.library.unlock_image(name, password, save, keyfile=keyfile)
        except ApiError:
            raise
        except Exception as exc:
            # Fixed text only: an unexpected exception could carry the password.
            print(cli._printable(f"cdexp gui: unlock image {name}: {type(exc).__name__}"), file=sys.stderr)
            raise ApiError(500, "unlock failed unexpectedly", "internal") from None

    # -- index -------------------------------------------------------------------------------

    def start_index(self, name, label, body):
        state = self.volume(name, label)
        rebuild = bool(body.get("rebuild"))
        if rebuild and any(j["status"] == "running" and j["kind"] == "analysis" and j.get("disk") == name
                           and j.get("volume") == label for j in self.jobs.list()):
            raise ApiError(409, "an analysis of this volume is running; rebuild the index when it has finished",
                           "busy")
        with self.lock:
            if state.index_job is not None:
                try:
                    job = self.jobs.get(state.index_job)
                except ApiError:            # cleared from the list since: as good as finished (D-801)
                    job = None
                if job is not None and job.status == "running":
                    return {"job": job.to_json()}
            if state.is_indexed() and not rebuild:
                return {"job": None, "indexed": True}

            def work(job):
                pattern = re.compile(r"(\d+)/(\d+) chunks")

                def log(message):
                    job.check_cancelled()   # a cancelled build stops at its next message (Cancelled is not an Exception)
                    match = pattern.search(message)
                    progress = int(match[1]) / max(1, int(match[2])) if match else None
                    job.update(message.strip(), progress)

                try:
                    with state.fs_lock:
                        volume = state.open_volume()
                        if not volume.fs_type:
                            raise ApiError(409, f"volume {label} has no recognized filesystem" + holds_note(volume),
                                           "no_filesystem")
                        state.reset_index()
                        start = time.perf_counter()
                        index = build_index(volume, state.disk_state.disk, state.index_path, log=log)
                        job.account.index_short(index.unanswered(), account.rebuild(name, label))
                        index.db.close()
                    state.reset_index()
                    # of the index that is there now: the new one, or the one made before where that stays
                    meta, gaps = index_meta(state), ""
                    missing = int(meta.get("unreadable_dirs") or 0)
                    if missing:     # the signal a client checks: the job is done, but the index has gaps
                        why = json.loads(meta.get("unreadable_paths") or "{}")
                        paths = list(why)
                        job.meta.update(incomplete=True, unreadable_dirs=missing, unreadable_paths=paths[:20],
                                        unreadable_why={path: why[path] for path in paths[:20]},
                                        partial_dirs=meta_gaps(meta)[1], not_here_dirs=int(meta.get("not_here_dirs") or 0))
                        lost = meta.get("unanswered_dirs")      # None: the file system's reader does not tell the two apart
                        if lost is not None:
                            job.meta["unanswered_dirs"] = int(lost)
                        gaps = f"{gaps_said(*meta_gaps(meta))} (e.g. {paths[0] if paths else '?'}); {meta_try_again(meta)}"
                    if index.kept_before:
                        job.meta.update(kept_before=True)
                        return f"Not replaced: {index.kept_before}" + (f". It has gaps of its own: {gaps}" if gaps else "")
                    return (f"Indexed in {time.perf_counter() - start:.1f}s ({index_summary(state)})"
                            + (f", with gaps: {gaps}" if gaps else ""))
                finally:
                    # under the lock start_index holds while it starts this job and records its id, so a job that
                    # ends at once (no file system) clears its id after it was recorded, never before; and only its
                    # own (the engineering review's D-801: index_job was left pointing at a finished job)
                    with self.lock:
                        if state.index_job == job.id:
                            state.index_job = None

            job = self.jobs.start("index", f"Index {inner_title(name, state.disk_state.source)} / {label}", work,
                                  disk=name, volume=label)
            state.index_job = job.id
            return {"job": job.to_json()}

    # -- browsing ----------------------------------------------------------------------------

    def ls(self, name, label, query):
        """One page of a directory's entries (at most LS_LIMIT: a hostile volume can put millions in one
        directory), and whether more follow. The next page starts at offset + the entries returned."""
        state = self.volume(name, label)
        include_deleted = query.get("deleted", "1") != "0"
        limit = _count(query, "limit", LS_LIMIT, 1, LS_LIMIT)
        offset = _count(query, "offset", 0, 0, None)
        zone = _zone_of(state)   # before index_lock: resolving takes it too
        path, ref = _sequence_ref(state, query)
        carved = None
        with state.index_lock:
            found = resolve_entry(state.require_index(), path, ref)
        if found is None:
            carved = state.carved_entry(path, ref)    # FAT: a directory entry the index lacks, by its offset
            if carved is None:      # with no lock held: a deleted slack name's 404 reads its folder's blocks
                raise self._not_found(state, query.get("path") or "/")
        with state.index_lock:
            index = state.require_index()
            entry = carved or found   # @N as the CLI takes it
            fs_type = index.meta().get("fs_type")
            mac = fs_type == "exfat" and zoneofrecord.mac_traces(index)
            note, more, indexed = None, False, 0
            # Whether this folder, or one above it, could not be read when the index was built: a flag that names no
            # text. The note's words begin with the folder's path, which is evidence: a client telling "not read"
            # by the note could be made to miss it by a folder's name (the MCP server's security review, 2026-11-12)
            unread = cli.unread_note(index, entry["path"], unnamed=False)
            told = {}
            if entry["kind"] != "dir":
                rows = [entry]
            else:
                rows = index.children(entry["path"], include_deleted, limit=limit + 1, offset=offset)
                more, rows = len(rows) > limit, rows[:limit]
                if not unread and not rows and not offset:
                    # a folder that lists nothing, on a volume with unread folders the index does not name: it may
                    # be one of them, and "0" would say it was read (the adversarial review of 2026-11-12)
                    unread = cli.unread_note(index, entry["path"])
                if not more and fs_type in cli.SLACK_FS and include_deleted:
                    # how many indexed entries the folder has: where its slack names start among the offsets
                    indexed = offset + len(rows) if rows or not offset else index.child_count(entry["path"])
                # why a deleted directory lists nothing, or that the index could not read this one
                # both, when both hold: the unread note had lost its place to the other (the MCP server)
                note = "; ".join(filter(None, [cli.empty_listing_note(entry, rows or offset, fs_type),
                                                unread])) or None     # (a page past the end is not an empty folder)
            told["X-Cdexp-Unread"] = "1" if unread else "0"
        if entry["kind"] == "dir" and include_deleted and fs_type in cli.SLACK_FS and not more:
            # after the indexed entries: the deleted names the folder's own blocks still hold, which the index has
            # not (the MCP server's round r1110, carried over: ls /tmp listed none of those ext-deleted found).
            # They are paged like the rest, at the offsets after the indexed entries, in the blocks' order: every
            # one had been added to any page past the indexed entries, whatever its offset and limit, so a client
            # paging by offset saw them again (the MCP server, 2026-11-12)
            with fs_locked(state):
                slack, slack_note = cli.slack_entries(state.open_volume(), entry)
            total = len(slack)
            # the counts as headers, so a client need not read them out of the note (asked by the MCP server,
            # 2026-11-12): the folder's indexed entries, its slack names, and whether those are all of them
            told |= {"X-Cdexp-Indexed": str(indexed), "X-Cdexp-Slack-Names": str(total),
                    "X-Cdexp-Slack-State": "read" if slack_note is None else
                    "not-read" if slack_note.startswith(cli.EXT_SLACK_UNREAD) else "capped"}
            begin = max(0, offset - indexed)
            slack = slack[begin:begin + limit - len(rows)]
            more = begin + len(slack) < total
            rows = list(rows) + slack
            note = "; ".join(filter(None, [note, slack_note])) or (f"{total} deleted name(s) from this folder's directory blocks' slack, "
                                          f"after its {indexed} indexed entries; each names an inode "
                                          + ("(@N reads it)" if fs_type == "ext" else
                                             "(xfs-deleted reads its old blocks)")
                                          if total else None)
        if fs_type == "exfat" and entry["kind"] == "dir" and not rows and not offset:
            with fs_locked(state):
                empty = cli.exfat_empty_note(types.SimpleNamespace(volume=state.open_volume(),
                                                                   disk=state.disk_state.disk), entry)
            note = "; ".join(filter(None, [empty, note])) or None
        if entry["kind"] == "dir" and fs_type == "fat" and entry["path"] == "/" and not note and not offset:
            with fs_locked(state):         # the root's label entries, which are not files and are not listed
                note = cli.fat_label_note(state.open_volume(), entry)
        listed = _with_zone([entry_json(row, fs_type, zone, mac) for row in rows], zone)
        if query.get("types", "0") not in ("", "0"):   # what each file is (reads its first bytes): asked for
            self._add_types(state, rows, listed)
        if query.get("owner", "0") not in ("", "0"):
            self._add_owners(state, rows, listed)
        if query.get("allocated", "0") not in ("", "0"):
            self._add_allocated(state, rows, listed)
        if query.get("shared", "0") not in ("", "0"):
            self._add_shared(state, rows, listed)
        return listed, more, note, told

    @staticmethod
    def _add_shared(state, rows, listed) -> None:
        """`shared_bytes`, `shared_with` and `shared_with_more` on each listed file: what of its extents other live
        entries hold too (owner.shared), from the volume's extent table, which must be built (the `owner` analysis
        builds it): building it reads every file's location, which is a job's work and not a listing's (asked by
        the MCP server, 2026-11-12: a clone's bytes counted once in what a diff reads)."""
        from .. import owner

        with state.index_lock:
            index = state.require_index()
            table = owner.ready(index)
            if table is None:
                raise ApiError(409, "shared needs the volume's extent table, which is not built (or is of an older "
                                    "index): run the owner analysis on this volume once (any offset), then ask again",
                               "extents_not_built")
            for row, item in zip(rows, listed):
                if item.get("stream") or row["id"] is None or row["kind"] != "file":
                    item.update(shared_bytes=None, shared_with=None, shared_with_more=None, shared_cut=None)
                else:
                    item.update(owner.shared(index, table, row["id"]))

    @staticmethod
    def _add_allocated(state, rows, listed) -> None:
        """`allocated` on each listed file: the bytes its contents take on the volume (files.allocated_bytes), its
        runs read for each; null where not known."""
        with fs_locked(state):
            volume = state.open_volume()
            for row, item in zip(rows, listed):
                item["allocated"] = None if item.get("stream") or row["id"] is None else \
                    files.allocated_bytes(volume, row)

    @staticmethod
    def _add_owners(state, rows, listed) -> None:
        """ext: `owner` on each listed entry (uid, gid and their names, mode, permissions, links, dtime), as the entry
        route gives it, its inode read for each; the passwd and group files read once (the MCP server's round r1110,
        carried over: find's owner was null on ext, and each file's uid took a stat). Other file systems: none."""
        from .. import linuxusers

        with fs_locked(state), state.index_lock:
            volume = state.open_volume()
            if volume.fs_type != "ext":
                return
            try:
                users, groups = linuxusers.names(volume, state.disk_state.disk, state.require_index())
            except Exception:
                users, groups = {}, {}
            for row, item in zip(rows, listed):
                if row["id"] is None:       # read where it is (a deleted inode or name): its fields were kept
                    extra = cli._ntfs_extra(row)
                    owner = {k: extra.get(k) for k in ("uid", "gid", "mode", "links", "dtime")} \
                        if extra.get("uid") is not None else None
                else:
                    try:
                        owner = linuxusers.owner_of_node(volume.fs.get_inode(row["ref"]))
                    except Exception:
                        owner = None
                if owner:
                    owner["user"], owner["group"] = users.get(owner["uid"]), groups.get(owner["gid"])
                    if owner.get("dtime"):
                        owner["dtime"] = iso_time(owner["dtime"] * 1_000_000_000)
                item["owner"] = owner

    @staticmethod
    def _add_types(state, rows, listed) -> None:
        """file_type and type_mismatch on each listed file (filetype.py), read under the volume's parser lock."""
        with fs_locked(state):
            volume = state.open_volume()
            for row, item in zip(rows, listed):
                if row["kind"] == "file" and not item.get("stream"):   # a stream result is not the file's contents
                    item.update(files.file_type(volume, row))

    # -- the examiner's notes and bookmarks, in the open case's record (cdexp case note / bookmark / notes) --------

    @staticmethod
    def _case_call(call, *args):
        """case.py's refusals (no case open, an empty or too long note) as API errors."""
        from .. import case

        try:
            return call(*args)
        except SystemExit as exc:
            message = str(exc.code)
            raise ApiError(409 if case.current(cli.CONFIG) is None else 400, message,
                           "no_case" if case.current(cli.CONFIG) is None else "bad_note") from None
        except (OSError, ValueError) as exc:
            raise ApiError(500, f"the examination record was not written: {exc}", "record_failed") from None

    # -- the case itself: opened, closed, checked and reported from the GUI as from a terminal ------------------

    MAX_CASE_NAME, MAX_AUTHORITY, MAX_FOLDERS = 200, 500, 2000

    @staticmethod
    def case_status() -> dict:
        from .. import case

        state = case.current(cli.CONFIG)
        if state is None:
            return {"open": False}
        return {"open": True, "name": state.get("name"), "authority": state.get("authority"),
                "record": str(Path(state["dir"]) / case.RECORD)}

    @staticmethod
    def _case_text(body: dict, key: str, limit: int) -> str | None:
        """An optional line of text of the case (its name, its authority): None when absent or blank."""
        value = body.get(key)
        if value is None:
            return None
        if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ApiError(400, f"{key} must be one line of text, up to {limit} characters", "bad_case")
        return value.strip() or None

    @staticmethod
    def _case_folder(text, must_hold_a_record: bool = False) -> Path:
        """A case folder named in a request: a full path (the server's working folder means nothing to a page)."""
        from .. import case

        if not isinstance(text, str) or not text.strip() or "\x00" in text:
            raise ApiError(400, "dir must be the case folder's full path", "bad_case")
        folder = Path(text.strip()).expanduser()
        if not folder.is_absolute():
            raise ApiError(400, f"{text.strip()!r} is not a full path: name the case folder from its root",
                           "bad_case")
        if folder.exists() and not folder.is_dir():
            raise ApiError(400, f"{folder} is a file: a case is kept in a folder", "bad_case")
        if must_hold_a_record and not (folder / case.RECORD).is_file():
            raise ApiError(404, f"no {case.RECORD} in {folder}", "no_record")
        return folder

    def case_open(self, body: dict) -> dict:
        """Open a case (a new folder, or an earlier record that still verifies) as `cdexp case open` does."""
        from .. import case

        folder = self._case_folder(body.get("dir"))
        name, authority = self._case_text(body, "name", self.MAX_CASE_NAME), \
            self._case_text(body, "authority", self.MAX_AUTHORITY)
        if case.current(cli.CONFIG) is not None:
            raise ApiError(409, f"case {case.current(cli.CONFIG).get('name')!r} is open: close it first", "case_open")
        reopened = (folder / case.RECORD).exists()
        try:
            case.open_case(cli.CONFIG, folder, name, authority, via="gui")
        except SystemExit as exc:      # another case opened meanwhile, or a record that does not verify
            raise ApiError(409, str(exc.code), "case_open" if case.current(cli.CONFIG) is not None
                           else "record_unverified") from None
        except (OSError, ValueError) as exc:
            raise ApiError(500, f"the case was not opened: {exc}", "record_failed") from None
        try:                    # the Open case dialog's recent folders (the owner's decision of 2026-12-06)
            from . import settings

            settings.remember_case(str(folder.resolve()))
        except OSError:
            pass                # a convenience: the case is open either way
        return {**self.case_status(), "reopened": reopened}

    def case_close(self) -> dict:
        """Close the open case: its record's line count and last hash (for the examiner's notes), and any problem
        its check found."""
        from .. import case

        state = case.current(cli.CONFIG)
        if state is None:
            raise ApiError(409, "no case is open", "no_case")
        try:
            check = case.close_case(cli.CONFIG, via="gui")
        except SystemExit as exc:
            raise ApiError(409, str(exc.code), "no_case") from None
        except (OSError, ValueError) as exc:
            raise ApiError(500, f"the case was not closed: {exc}", "record_failed") from None
        return {"open": False, "name": state.get("name"), **check}

    def case_authority(self, body: dict) -> dict:
        from .. import case

        if "text" not in body:
            raise ApiError(400, "text must be the authority (empty for none)", "bad_case")
        text = self._case_text(body, "text", self.MAX_AUTHORITY)
        if case.current(cli.CONFIG) is None:
            raise ApiError(409, "no case is open", "no_case")
        try:
            case.set_authority(cli.CONFIG, text or "", via="gui")
        except SystemExit as exc:
            raise ApiError(409, str(exc.code), "no_case") from None
        except (OSError, ValueError) as exc:
            raise ApiError(500, f"the examination record was not written: {exc}", "record_failed") from None
        return self.case_status()

    def _case_dir(self, query: dict) -> Path:
        """The folder a check or a report is of: the one named, else the open case's."""
        from .. import case

        if query.get("dir"):
            return self._case_folder(query["dir"], must_hold_a_record=True)
        state = case.current(cli.CONFIG)
        if state is None:
            raise ApiError(409, "no case is open: name a case folder", "no_case")
        folder = Path(state["dir"])
        if not (folder / case.RECORD).is_file():
            raise ApiError(404, f"no {case.RECORD} in {folder}", "no_record")
        return folder

    def case_verify(self, query: dict) -> dict:
        from .. import case

        folder = self._case_dir(query)
        try:
            return case.verify(folder)
        except OSError as exc:
            raise ApiError(500, f"the record was not read: {exc}", "record_failed") from None

    def case_report(self, query: dict) -> dict:
        """The draft report sections of a record, as `cdexp case report` writes them (Markdown, or its facts as
        JSON). Returned, not written: the page saves it where the examiner chooses."""
        from .. import casereport

        fmt = query.get("format") or "md"
        if fmt not in ("md", "json"):
            raise ApiError(400, "format is md or json", "bad_case")
        folder = self._case_dir(query)
        try:
            data = casereport.draft(folder)
        except SystemExit as exc:
            raise ApiError(404, str(exc.code), "no_record") from None
        except (OSError, ValueError) as exc:
            raise ApiError(500, f"the record was not read: {exc}", "record_failed") from None
        body = json.dumps(data, indent=1) if fmt == "json" else casereport.markdown(data)
        return {"format": fmt, "verifies": bool(data["record"]["verifies"]), "body": body + "\n",
                "name": f"case-report.{fmt}", "warnings": casereport.warnings(data)}

    def folders(self, query: dict) -> dict:
        """The folders inside one folder of this computer, for choosing a case folder: names only, never files or
        their contents. With no path, the examiner's home folder."""
        from .. import case

        from ..winpath import offered as winpath_offered

        home = cli.home_dir() or Path.home()
        folder = self._case_folder(query["path"]) if query.get("path") else Path(home)
        if query.get("hidden", "0") not in ("0", "1"):
            raise ApiError(400, "hidden must be 0 or 1", "bad_request")
        hidden = query.get("hidden") == "1"     # names that begin with a dot too (feature folders-hidden)
        try:
            folder = folder.resolve()
            names = []
            with os.scandir(folder) as found:
                for entry in found:
                    try:
                        if entry.is_dir() and (hidden or not entry.name.startswith(".")) and \
                                winpath_offered(entry):
                            names.append(entry.name)
                    except OSError:
                        continue
        except NotADirectoryError:
            raise ApiError(400, f"{folder} is not a folder", "bad_case") from None
        except FileNotFoundError:
            raise ApiError(404, f"{folder} does not exist", "no_folder") from None
        except OSError as exc:
            raise ApiError(403, f"{folder} cannot be listed: {exc.strerror or exc}", "no_access") from None
        names.sort(key=str.lower)
        parent = folder.parent
        from ..winpath import roots

        return {"path": str(folder), "parent": None if parent == folder else str(parent), "roots": roots(),
                "home": str(home),
                "folders": names[:self.MAX_FOLDERS], "cut": len(names) > self.MAX_FOLDERS,
                "has_record": (folder / case.RECORD).is_file()}

    MAX_FOLDER_NAME = 255

    def new_folder(self, body: dict) -> dict:
        """One new folder inside a folder of this computer, for a case folder (feature folders-new): made private to
        the examiner (as a case folder is), never over anything that exists; the listing of where it was made."""
        from .. import private

        parent = self._case_folder(body.get("path"))
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > self.MAX_FOLDER_NAME or name.strip() in (
                ".", "..") or any(c in name for c in "/\\\x00:") or any(ord(c) < 32 for c in name):
            raise ApiError(400, "name must be one folder name: no / \\ : or control characters, not . or ..",
                           "bad_name")
        hidden = body.get("hidden", False)
        if not isinstance(hidden, bool):
            raise ApiError(400, "hidden must be true or false", "bad_request")
        if not parent.is_dir():
            raise ApiError(404, f"{parent} is not a folder", "no_folder")
        target = parent / name.strip()
        try:                    # mkdir refuses anything there, a link (even a dangling one) included
            target.mkdir(mode=0o700)
            private.keep_private(target)
        except FileExistsError:
            raise ApiError(409, f"{target} already exists", "exists") from None
        except OSError as exc:
            raise ApiError(403, f"{target} could not be made: {exc.strerror or exc}", "no_access") from None
        # listed as the picker asked: with hidden folders when its box is ticked (they vanished until the examiner moved
        # elsewhere: the engineering review's D-815)
        return {**self.folders({"path": str(parent), "hidden": "1" if hidden else "0"}), "made": str(target.resolve())}

    def case_note(self, body: dict) -> dict:
        from .. import case

        text = body.get("text")
        if not isinstance(text, str):
            raise ApiError(400, "text must be a string", "bad_note")
        return self._case_call(case.add_note, cli.CONFIG, text, body.get("written_by"))

    def refresh_disk(self, name: str) -> None:
        """Pick up a changed source (a renewed SAS, a replaced URL): the disk reopens on its next request, unless a
        running job is reading it."""
        busy = self._read_by_a_job({name})
        if self.library.replaced(name):
            if self._read_by_a_job({name, *self._opened_from(name)}):
                return          # (it stays as it is, and every read under the name is refused: Library._same)
            self._another_image(name)
        self.library.refresh(name, busy=busy)

    def _read_by_a_job(self, names: set[str]) -> bool:
        return any(j["status"] == "running" and j.get("disk") in names for j in self.jobs.list())

    def _opened_from(self, name: str) -> list[str]:
        """The images that open-inner opened from a saved disk, at any depth."""
        with self.lock:
            return [n for n, s in self.library.transient.items() if s != name and _base_source(s) == name]

    def _another_image(self, name: str) -> None:
        """A name stands for another image now: nothing that was set for the earlier one in this session is used for it,
        and the images opened from inside the earlier one are closed."""
        self.library.drop(name)
        self.forget_known_bad(name, removed=False)
        for inner in self._opened_from(name):
            self._close_transient(inner)

    def bookmark(self, name, label, body: dict) -> dict:
        """Bookmark one entry (body: path or ref, as the entry route takes them; note; hash) in the open case."""
        from .. import case

        if case.current(cli.CONFIG) is None:      # before reading the evidence: a bookmark needs somewhere to go
            raise ApiError(409, "no case is open: open one from the title bar, or with cdexp case open DIR", "no_case")
        self._case_call(case._written_by, body.get("written_by"))      # refused before reading, as a bad note
        note = body.get("note")
        if note is not None and not isinstance(note, str):
            raise ApiError(400, "note must be a string", "bad_note")
        query = {"path": body.get("path", "/"), "ref": None if body.get("ref") is None else str(body.get("ref")),
                 "deleted": "1" if body.get("deleted") else ""}
        state = self.volume(name, label)
        path, ref = _sequence_ref(state, query)
        with state.index_lock:
            index = state.require_index()
            row = resolve_entry(index, path, ref, deleted=query["deleted"] == "1")
            fs_type = index.meta().get("fs_type")
        if row is None:
            # a directory entry the index lacks, by its offset, as the entry route finds it (the engineering
            # review's D-813: a file fat-orphans recovered could be shown and downloaded, not bookmarked)
            row = state.carved_entry(path, ref)
        if row is None:
            raise self._not_found(state, query.get("path"))
        sha256, doubt = None, ""
        if body.get("hash"):
            if row["kind"] != "file":
                raise ApiError(400, f"{row['path']} is a {row['kind']}: only a file's contents are hashed", "not_a_file")
            with fs_locked(state):
                try:
                    sha256 = neverread.hash_of(state.open_volume(), state.disk_state.disk, row)
                    doubt = files.recovery_said(files.deleted_clusters(state.open_volume(), row), "SHA-256") or \
                        "; ".join(filter(None, (files.encrypted_said(state.open_volume(), row), files.damage_passed_said(state.open_volume(), row))))
                except files.CutShort as exc:
                    raise ApiError(502, f"cannot hash {row['path']}: {scrub(exc)}", "read_failed") from None
                except files.NeverRead as exc:      # no failed read: asked again, it is the same
                    raise ApiError(409, f"cannot hash {row['path']}: {scrub(exc)}", "never_read") from None
        item = case.bookmark_item(name, label, fs_type, row, sha256, doubt)
        return self._case_call(case.add_bookmark, cli.CONFIG, item, note or None, body.get("written_by"))

    def case_notes(self) -> list:
        from .. import case

        state = case.current(cli.CONFIG)
        if state is None:
            raise ApiError(409, "no case is open: open one from the title bar, or with cdexp case open DIR", "no_case")
        path = Path(state["dir"]) / case.RECORD
        return case.noted(Path(state["dir"])) if path.is_file() else []

    def entry(self, name, label, query):
        state = self.volume(name, label)
        zone = _zone_of(state)   # before index_lock: resolving takes it too
        path, ref = _sequence_ref(state, query)
        with state.index_lock:
            index = state.require_index()
            row = resolve_entry(index, path, ref, deleted=query.get("deleted") == "1")
            fs_type = index.meta().get("fs_type")
            mac = fs_type == "exfat" and zoneofrecord.mac_traces(index)
            gap = cli.folder_gap(index, row) if row is not None else None
        if row is None:
            row = state.carved_entry(path, ref)         # FAT: a directory entry the index lacks, by its offset
        if row is None:
            raise self._not_found(state, query.get("path"))
        result = _with_zone([entry_json(row, fs_type, zone, mac)], zone)[0]
        result["on"] = None   # the Mac as it boots: the volume that holds the entry, and its inode there (as stat)
        result["file_type"] = result["type_mismatch"] = None   # what the contents are (filetype.py), as stat shows
        if row["kind"] == "file":
            try:
                self._add_types(state, [row], [result])
            except ApiError as exc:
                if exc.code == "source_waiting":   # never an answer with its details silently missing
                    raise
            except Exception:
                pass
        result["folder_classes"] = []       # a desktop.ini: what it says Explorer shows its folder as (as stat)
        try:
            with fs_locked(state):
                result["folder_classes"] = desktopini.of_entry(state.open_volume(), row)
                if second := "; ".join(filter(None, (files.damage_passed_said(state.open_volume(), row),
                                                     files.not_checked_said(state.open_volume(), row), gap))):
                    kept = result.get("entry_note") or ""
                    if second not in kept:      # (JFFS2: said there already)
                        result["entry_note"] = second if kept in second else f"{kept}; {second}"
                origin = getattr(state.open_volume().fs, "origin", None)
                found = origin(row["ref"]) if callable(origin) and row["ref"] is not None else None
            if found:
                result["on"] = f"{found[0]}, inode {found[1]}"
        except ApiError as exc:
            if exc.code == "source_waiting":   # never an answer with its details silently missing
                raise
        except Exception:
            pass  # details only
        result["never_read"] = []           # what of it lies on sectors the acquisition could not read (as stat)
        try:
            with fs_locked(state):
                result["never_read"] = [{"stream": name, "bytes": gap and gap.bytes,
                                         "said": gap.said() if gap else neverread.NOT_KNOWN} for name, gap in
                                        neverread.of_entry(state.open_volume(), state.disk_state.disk, row)]
        except ApiError as exc:
            if exc.code == "source_waiting":   # never an answer with its details silently missing
                raise
        except Exception:
            pass  # details only
        if fs_type == "ntfs" and row["deleted"]:
            with state.index_lock:
                shared = files.ntfs_shared_with(row, state.require_index())
            if shared:
                result["clusters_shared_with"] = shared     # by stream, "" the file's own contents
        result["valid_data_length"] = None
        result["dedup"] = None
        if row["kind"] == "file" and row["ref"] is not None and row["size"] and \
                ("reparse_tag" in row.keys() and row["reparse_tag"]) == files.DEDUP_TAG:
            # Where the contents are, and the ranges written since optimization (cdexp stat shows the same).
            try:
                with fs_locked(state):
                    fh = files.open_entry(state.open_volume(), row)[0]
                    total, count = fh.recalled_summary()
                    result["dedup"] = {"store": fh.store.guid, "chunks": len(fh.chunks),
                                       "recalled": fh.recalled_ranges(8), "recalled_bytes": total,
                                       "recalled_ranges": count}
            except files.ContentsUnavailable as exc:
                result["dedup"] = {"error": scrub(str(exc))}
            except ApiError as exc:
                if exc.code == "source_waiting":   # never an answer with its details silently missing
                    raise
            except Exception:
                pass  # details only
        if row["kind"] == "file" and row["ref"] is not None and row["size"]:
            try:
                with fs_locked(state):
                    volume = state.open_volume()
                    if volume.fs_type == "ntfs":
                        record = volume.fs.mft.get(row["ref"])
                        valid = files.valid_data_length(record)
                        if valid is not None and valid < row["size"]:
                            result["valid_data_length"] = valid
                        if row["deleted"]:
                            # whether its clusters are its own still (the MCP server's round r1218)
                            result["ntfs_recovery"] = files.ntfs_clusters_in_use(
                                volume.fs, record, files.ntfs_shared(row))
            except ApiError as exc:
                if exc.code == "source_waiting":   # never an answer with its details silently missing
                    raise
            except Exception:
                pass  # details only; the entry itself is still shown
        try:
            with fs_locked(state):
                volume = state.open_volume()
                if volume.fs_type == "ntfs":
                    # Owner, 8.3 name, object and birth IDs, extended attributes, TxF (cdexp stat shows the same).
                    from .. import ntfsmeta

                    details = ntfsmeta.details(volume.fs, row)
                    if "fn_dos" in details:  # ns integers exceed JavaScript's exact range: send text
                        details["fn_dos"] = [iso_time(t) for t in details["fn_dos"]]
                    result["ntfs"] = details
                elif volume.fs_type == "refs" and row["kind"] == "file" and not row["deleted"]:
                    found = volume.fs.lookup(row["path"]) if hasattr(volume.fs, "lookup") else None
                    if found is not None:
                        shared, total = volume.fs.sharing(found)
                        result["refs"] = {"shared_clusters": shared, "clusters": total}
                elif volume.fs_type == "refs" and files.refs_rebuilt(volume, row):
                    result["refs"] = {"shared_clusters": 0, "clusters": 0, "data": files.REFS_REBUILT}
                elif volume.fs_type == "archive":
                    from ..archive import details_for

                    result["archive"] = details_for(volume.fs, row)
        except ApiError as exc:
            if exc.code == "source_waiting":   # never an answer with its details silently missing
                raise
        except Exception:
            pass
        result["owner"] = None
        try:
            with fs_locked(state), state.index_lock:
                volume = state.open_volume()
                if volume.fs_type == "ext":
                    # uid, gid and their names from /etc/passwd and /etc/group, mode, links (cdexp stat shows the same)
                    from .. import linuxusers

                    owner = linuxusers.ext_owner(volume, state.disk_state.disk, state.require_index(), row)
                    if owner and owner["dtime"]:
                        owner["dtime"] = iso_time(owner["dtime"] * 1_000_000_000)
                    result["owner"] = owner
        except ApiError as exc:
            if exc.code == "source_waiting":   # never an answer with its details silently missing
                raise
        except Exception:
            pass  # details only
        from .. import account, appledouble, xattrs

        try:
            with fs_locked(state):
                held = xattrs.details(state.open_volume(), row)     # xattrs.READ_ON (cdexp stat shows the same)
        except ApiError as exc:
            if exc.code == "source_waiting":
                raise
            held = {"attributes": [], "problems": [account.NOT_READ]}
        except Exception:
            held = {"attributes": [], "problems": [account.NOT_READ]}
        if (shown := appledouble.mac_name(row["name"])) is not None:
            result["mac_name"] = shown
        try:
            with fs_locked(state):
                double = appledouble.details(state.open_volume(), state.disk_state.disk, state.require_index(), row)    # (cdexp stat shows the same)
                leads = appledouble.link_of(state.open_volume(), state.disk_state.disk, row)
            if leads is not None:
                result["mac_link"] = leads
        except ApiError as exc:
            if exc.code == "source_waiting":
                raise
            double = {"attributes": [], "problems": [f"AppleDouble file: {account.NOT_READ}"]}
        except Exception:
            double = {"attributes": [], "problems": [f"AppleDouble file: {account.NOT_READ}"]}
        if held or double:
            result["xattrs"] = {part: [*(held or {}).get(part, ()), *(double or {}).get(part, ())] for part in ("attributes", "problems")}
        return result

    def find(self, name, label, query, told: dict | None = None):
        """find, as the CLI's: (entries, truncated). `told`, where given, gets "note": what a search by type read, and
        "index_build": the build of the index that was read."""
        state = self.volume(name, label)
        filters = [f for f in query.get("with", "").split(",") if f]
        if set(filters) - set(cli.WITH_NAMES):
            raise ApiError(400, f"with must be among {', '.join(cli.WITH_NAMES)}", "bad_request")
        wanted_type = None
        if query.get("type", "").strip():                # find --type (feature find-type)
            from .. import filetype

            try:
                wanted_type = filetype.wanted_types([query["type"][:2000]])
            except ValueError as exc:
                raise ApiError(400, f"type: {exc}", "bad_request") from None
        pattern = query.get("pattern", "").strip() or ("*" if filters or wanted_type or query.get("utc_offset", "").strip()
                                                       or query.get("mode", "").strip() else "")
        if not pattern:
            raise ApiError(400, "pattern is required", "bad_pattern")
        if query.get("deleted", "1") not in ("0", "1", "only"):
            raise ApiError(400, "deleted must be 0, 1 or only", "bad_request")
        deleted = {"include_deleted": query.get("deleted", "1") != "0", "only_deleted": query.get("deleted") == "only"}
        kinds = [k for k in query.get("kind", "").split(",") if k]
        if set(kinds) - set(cli.FIND_KINDS):
            raise ApiError(400, f"kind must be among {', '.join(cli.FIND_KINDS)}", "bad_request")
        excludes = [e.strip() for e in getattr(query, "lists", {}).get("exclude", [query.get("exclude", "")])
                    if e.strip()]
        if len(excludes) > 64:
            raise ApiError(400, "at most 64 exclude patterns", "bad_request")
        zone = None
        if query.get("utc_offset", "").strip():
            try:
                zone = cli.offset_filter(cli.parse_utc_offset(query["utc_offset"]))
            except ValueError as exc:
                raise ApiError(400, str(exc), "bad_request") from None
        try:
            times = cli.find_times({k: query.get(k) or None for k in cli.FIND_TIME_KEYS})
        except SystemExit as exc:
            raise ApiError(400, str(exc), "bad_request") from None
        clock = _zone_of(state)   # the zone of record, for `times` (before index_lock: resolving takes it too)
        limit, offset = _count(query, "limit", FIND_LIMIT, 1, MAX_FIND_LIMIT), _count(query, "offset", 0, 0, 10**12)
        paged = [key for key in ("limit", "offset") if query.get(key, "") != ""]
        if paged and (wanted_type is not None or query.get("type_mismatch", "0") not in ("", "0")):
            raise ApiError(400, f"{paged[0]} is not for a search that reads files' contents (type, type_mismatch)", "bad_request")
        mode = None
        if query.get("mode", "").strip():               # find --mode (feature find-mode)
            if len(query["mode"]) > 32:
                raise ApiError(400, "mode: setuid, setgid, sticky, world-writable, or octal bits", "bad_request")
        with state.index_lock, _one_build(state.require_index()) as (index, build):
            if query.get("index_build", "") not in ("", build):
                raise ApiError(409, "the volume's index was built again since: its entries can be others, so begin at the first "
                                    "page", "index_changed")
            if told is not None:
                told["index_build"] = build
            if query.get("mode", "").strip():
                # the file system as the index records it: state.volume is None until the volume is opened, and
                # find needs only the index (the engineering review's D-805: an AttributeError, a 500)
                try:
                    mode = cli.mode_filter(query["mode"], index.meta().get("fs_type"), index.meta())
                except SystemExit as exc:
                    raise ApiError(400, str(exc), "bad_request") from None
            try:
                having, in_inodes = cli.with_filters(filters, index.meta().get("fs_type"))
            except SystemExit as exc:
                raise ApiError(400, str(exc), "bad_request") from None
            if paged and in_inodes:
                raise ApiError(400, f"{paged[0]} is not for a `with` that reads the files' inodes ({', '.join(in_inodes)})", "bad_request")
            keep = cli.find_filter(query.get("under"), kinds, excludes,
                                   index.meta().get("fs_type") in ("ntfs", "fat", "exfat", "refs"), times)
            # Both queries come in path order, so merging them keeps the results in order, and reading
            # stops after `limit` + 1 entries (after `offset`) that pass every filter ('*' matches them all).
            names = ((row["path"], "", row) for row in index.find(pattern, **deleted)
                     if keep(row) and all(has(row) for has in having) and (zone is None or zone(row))
                     and (mode is None or mode(row)))
            # Alternate data stream names match too (*.dll finds C:\Windows\Tracing:x.dll); such a
            # result is the owning entry plus "stream". `find --with` lists entries, not streams.
            streams = iter(()) if filters or zone is not None or mode is not None or wanted_type is not None else \
                ((row["path"], stream, row) for row, stream in index.find_streams(pattern, **deleted) if keep(row))
            mismatch_only = query.get("type_mismatch", "0") not in ("", "0")
            merged = heapq.merge(names, streams, key=lambda item: item[:2])
            by_read = mismatch_only or wanted_type is not None
            cut = False
            if by_read or in_inodes:   # every candidate: read below, outside the index lock
                candidates = list(itertools.islice(merged, MAX_TYPE_CANDIDATES + 1))
                cut = len(candidates) > MAX_TYPE_CANDIDATES
                found = [item for item in candidates[:MAX_TYPE_CANDIDATES]
                         if not item[1] and (item[2]["kind"] == "file" or not by_read)]
            else:
                found = list(itertools.islice(merged, offset, offset + limit + 1))
            fs_type = index.meta().get("fs_type")
            mac = fs_type == "exfat" and zoneofrecord.mac_traces(index)
        attributes: dict = {}
        if in_inodes:       # find --with ea, user-ea and acl on cli.IN_INODES (feature find-xattrs), and compressed-end
            with fs_locked(state):
                held, said, whole = cli.having_read(state.open_volume(), [item[2] for item in found], in_inodes,
                                                    None if by_read else FIND_LIMIT)
            attributes = {id(found[at][2]): names for at, names in held.items() if names[1]}
            found = [found[at] for at in held]
            if told is not None:
                told["note"] = said + (f"; only the first {MAX_TYPE_CANDIDATES} entries the other filters leave were taken"
                                       if cut else "")
            cut = cut or not whole

        def named(rows, results):
            for row, result in zip(rows, results):
                if id(row) in attributes:
                    names, count = attributes[id(row)]
                    result.update(xattr_names=list(names), xattr_count=count)
        if wanted_type is not None:
            with fs_locked(state):
                volume = state.open_volume()
                rows = [item[2] for item in found]
                typed, counts = files.by_type(volume, rows, wanted_type, None if mismatch_only else FIND_LIMIT)
            if told is not None:
                told["note"] = "".join(f"{n}. " for n in [told.get("note")] if n) + files.by_type_note(counts) + (
                    f"; only the first {MAX_TYPE_CANDIDATES} entries the other filters leave were taken"
                    if cut and not in_inodes else "")
            if mismatch_only:
                typed = {at: kind for at, kind in typed.items() if kind["type_mismatch"]}
            results = _with_zone([{**entry_json(rows[at], fs_type, clock, mac), **kind}
                                  for at, kind in list(typed.items())[:FIND_LIMIT]], clock)
            shown = [rows[at] for at in list(typed)[:FIND_LIMIT]]
            named(shown, results)
            self._add_extras(state, query, shown, results)
            return results, len(typed) > FIND_LIMIT or counts["not_reached"] > 0 or cut
        if mismatch_only:
            kinds = []
            with fs_locked(state):
                volume = state.open_volume()
                for item in found:
                    kind = files.file_type(volume, item[2])
                    if kind["type_mismatch"]:
                        kinds.append((item, kind))
                        if len(kinds) > FIND_LIMIT:
                            break
            found = [item for item, _ in kinds]
            results = _with_zone([{**entry_json(item[2], fs_type, clock, mac), **kind}
                                  for item, kind in kinds[:FIND_LIMIT]], clock)
            named([item[2] for item in found], results)
            return results, len(found) > FIND_LIMIT or cut
        results = _with_zone([{**entry_json(row, fs_type, clock, mac), "stream": stream} if stream
                              else entry_json(row, fs_type, clock, mac) for _, stream, row in found[:limit]], clock)
        if query.get("types", "0") not in ("", "0"):
            self._add_types(state, [row for _, _, row in found[:limit]], results)
        named([row for _, _, row in found[:limit]], results)
        self._add_extras(state, query, [row for _, _, row in found[:limit]], results)
        return results, len(found) > limit or cut

    def _add_extras(self, state, query, rows, results) -> None:
        """find's owner, allocated and shared columns, where asked for."""
        if query.get("owner", "0") not in ("", "0"):
            self._add_owners(state, rows, results)
        if query.get("allocated", "0") not in ("", "0"):
            self._add_allocated(state, rows, results)
        if query.get("shared", "0") not in ("", "0"):
            self._add_shared(state, rows, results)

    def diff_root(self, name, label, query) -> dict:
        """Where `diff` would compare this volume from: the folder given (`root`), else a Time Machine backup's own
        folder when the volume's top level has exactly one, else "/". Read from the index alone, by diff's own
        rule (ops._diff_root), so a client need not copy the rule to know it before a job (asked by the MCP
        server, 2026-11-12)."""
        from .. import ops

        state = self.volume(name, label)
        given = query.get("root") or None
        with state.index_lock:
            side = SimpleNamespace(index=state.require_index(), volume=SimpleNamespace(label=label))
            try:
                root = ops._diff_root(side, given)
            except SystemExit as exc:
                raise ApiError(400, str(exc), "bad_request") from None
            # what lies under it, from the index: a client sizing a side by find stopped at find's limit on a real
            # backup folder (asked by the MCP server, 2026-11-12). Logical sizes of the live files, each name
            # counted (a hard-linked file once per name); not the bytes they take on disk, which the index has not
            where, args = ("", ()) if root == "/" else (" AND path >= ? AND path < ?", (root + "/", root + "0"))

            def total(deleted: int) -> tuple[int, int]:
                query = "FROM entries WHERE kind = 'file' AND deleted = ?" + where
                try:
                    return tuple(side.index.db.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) " + query,
                                                       (deleted, *args)).fetchone())
                except sqlite3.OperationalError:    # sizes are evidence: their sum past 2^63 was a 500
                    sizes = [row[0] or 0 for row in side.index.db.execute("SELECT size " + query, (deleted, *args))]
                    return len(sizes), sum(sizes)
            files, size = total(0)
            gone, gone_size = total(1)
            # the largest live files under it, so a client can offer a diff that leaves them out (the MCP server's
            # round r1204: a hashed diff refused at 115 minutes, most of it one 8 GB VM.vmdk, which find, capped and
            # in no size order, could not name)
            largest = [{"path": row[0], "size": row[1], "ref": row[2]} for row in side.index.db.execute(
                "SELECT path, size, ref, exact FROM entries WHERE kind = 'file' AND deleted = 0" + where
                + " ORDER BY size DESC, path LIMIT ?", (*args, DIFF_ROOT_LARGEST))]
            # folders under the root the index build could not read: the totals leave out what they hold (the
            # adversarial review of 2026-11-12: a side sized short, and nothing said)
            low = root.casefold()
            unread = sum(1 for p in side.index.unreadable()
                         if root == "/" or p.casefold() == low or p.casefold().startswith(low + "/"))
            unnamed = side.index.unread_unnamed()
        # the deleted entries a diff with `deleted` also reads, apart: their sizes are what the entries say, and a
        # deleted file's contents are often not all there to read
        found = {"root": root, "chosen": root != "/" and not given, "files": files, "bytes": size,
                 "deleted_files": gone, "deleted_bytes": gone_size, "largest": largest, "unread_dirs": unread,
                 "unread_dirs_unnamed": unnamed}
        if query.get("images") == "1":
            found["images"] = self._images_under(state, label, where, args)
        if query.get("allocated") == "1":
            found["allocated"] = self._allocated_under(state, where, args,
                                                       _count(query, "allocated_limit", DIFF_ROOT_ALLOCATED, 1,
                                                              DIFF_ROOT_ALLOCATED_MAX))
        return found

    @staticmethod
    def _images_under(state, label: str, where: str, args: tuple) -> dict:
        """diff-root's images=1: the disk images under the root a diff with into_images may open (a live file named
        as ops.INNER_IMAGES names them; diff opens the ones changed on both sides), each with its file size and its
        logical size, read by opening it as diff opens it (inner:SOURCE#VOLUME:PATH: headers and tables, no
        contents). That size is no limit on what a hashed into_images diff reads inside: files there can be sparse,
        compressed or share clusters, and each is hashed at its own size (the MCP server's round r1212: one ran at
        2 MB/s inside a VM image its sizing never saw). The biggest DIFF_ROOT_IMAGES files, for
        DIFF_ROOT_IMAGES_SECONDS at most; the rest counted as not sized, with why."""
        import time

        from .. import inner as inner_mod
        from .. import ops

        like = " OR ".join("lower(name) LIKE ?" for _ in ops.INNER_IMAGES)
        patterns = tuple("%" + suffix for suffix in ops.INNER_IMAGES)
        with state.index_lock:
            db = state.require_index().db
            sql = f"FROM entries WHERE kind = 'file' AND deleted = 0 AND ({like})" + where
            count = db.execute("SELECT COUNT(*) " + sql, (*patterns, *args)).fetchone()[0]
            rows = [tuple(row) for row in db.execute("SELECT path, size " + sql + " ORDER BY size DESC, path LIMIT ?",
                                                     (*patterns, *args, DIFF_ROOT_IMAGES))]
        source = state.disk_state.source
        listed, logical, unsized = [], 0, count - len(rows)
        started = time.monotonic()
        for path, size in rows:
            entry = {"path": path, "size": size, "logical_size": None, "error": None}
            inner = f"inner:{source}#{label}:{path}"
            if time.monotonic() - started > DIFF_ROOT_IMAGES_SECONDS:
                entry["error"] = f"not sized: diff-root sizes images for {DIFF_ROOT_IMAGES_SECONDS:.0f} s at most"
            elif inner_mod.split(inner) != (source, label, path):
                entry["error"] = "its path holds \"#/\" or \":/\", which an inner: source cannot name"
            else:
                disk = None
                try:
                    disk = cli.open_any(inner)
                    entry["logical_size"] = int(disk.size)
                except (SystemExit, Exception) as exc:    # a damaged or locked image: said, the rest sized
                    message = exc.code if isinstance(exc, SystemExit) else f"{type(exc).__name__}: {exc}"
                    entry["error"] = scrub(str(message))[:300]
                finally:
                    if disk is not None:
                        try:
                            disk.close()
                        except Exception:
                            pass
            if entry["logical_size"] is None:
                unsized += 1
            else:
                logical += entry["logical_size"]
            listed.append(entry)
        return {"count": count, "listed": listed, "logical_bytes": logical, "unsized": unsized,
                "names": list(ops.INNER_IMAGES)}

    @staticmethod
    def _allocated_under(state, where: str, args: tuple, limit: int) -> dict:
        """diff-root's allocated=1: the bytes the live files under the root take on the volume (files.allocated_bytes:
        each file's data runs read), for at most `limit` files in path order, so a client can size a hashed diff by
        what it reads rather than by logical sizes (asked by the MCP server, 2026-11-12, after diff-root-bytes). The
        volume's lock is taken for each batch, not for the whole walk. Each name is counted, as in `bytes`: a hard
        link's runs, and runs a clone shares with another file, count once per file."""
        with state.index_lock:
            rows = state.require_index().db.execute(
                "SELECT * FROM entries WHERE kind = 'file' AND deleted = 0" + where + " ORDER BY path LIMIT ?",
                (*args, limit + 1)).fetchall()
        complete = len(rows) <= limit
        rows = rows[:limit]
        total = known = 0
        for at in range(0, len(rows), DIFF_ROOT_ALLOCATED_BATCH):
            with fs_locked(state):
                volume = state.open_volume()
                for row in rows[at:at + DIFF_ROOT_ALLOCATED_BATCH]:
                    taken = files.allocated_bytes(volume, row)
                    if taken is not None:
                        total += taken
                        known += 1
        return {"bytes": total, "files_read": len(rows), "files_unknown": len(rows) - known, "complete": complete,
                "limit": limit}

    def unread_under(self, name, label, under) -> str | None:
        """find's note when `under` is a directory the index build could not list, or under one: an empty or short
        result there is the index's gap, not the volume's (the cdexp MCP server's round r1109: /usr/php, which the
        build could not read, found nothing and looked empty)."""
        state = self.volume(name, label)
        with state.index_lock:
            index = state.require_index()
            above = cli.unread_note(index, under) if under else None
            if above:
                return above
            # Unread folders below `under` (anywhere, with none given) could hold matches too: a find for a name
            # that matches nothing is then not an absence (asked by the MCP server, 2026-11-12: its offers were
            # decided by finds with no `under`, which said nothing of the index's gaps)
            total = int(index.meta().get("unreadable_dirs") or 0)
            if not total:
                return None
            root = "/" + under.strip("/") if under and under.strip("/") else "/"
            known = list(index.unreadable())
            low = root.casefold()   # any case, folded as find folds: a folder flagged that need not be is the safe mistake
            inside = [p for p in known if root == "/" or p.casefold() == low or p.casefold().startswith(low + "/")]
            unnamed = max(0, total - len(known))        # counted, not named: they could be anywhere
            if not inside and not unnamed:
                return None
            where = "the volume" if root == "/" else root
            # names are evidence and can be thousands of characters: cut, so the note still fits a header line
            shown = ", ".join(p if len(p) <= 200 else p[:200] + "... (cut)" for p in inside[:3]) + \
                (f" and {len(inside) - 3} more" if len(inside) > 3 else "")
            named = index.unreadable()
            partial = (meta_gaps(index.meta())[1] if root == "/" else
                       sum(str(named[p]).startswith(IN_PART) for p in inside))
            lost = (len(inside) + unnamed if root == "/" else len(inside)) - partial
            read = " and ".join(filter(None, [lost and f"{lost} folder(s) under {where} could not be read",
                                              partial and (f"{partial} " + ("" if lost else f"folder(s) under {where} ")
                                                           + "were read in part")]))
            return (f"{read} when the index was built" + (f" ({shown})" if shown else "") +
                    (f"; {unnamed} more on the volume are not named and may be under it" if unnamed and root != "/"
                     else "") +
                    f": what they hold {'is' if lost else 'can be'} missing from the index, so a match there "
                    f"{'is' if lost else 'can be'} not found and no match is not "
                    "an absence; " + meta_try_again(index.meta()))

    # -- time zone and registry -----------------------------------------------------------------

    def timezone(self, name, label) -> dict:
        """`cdexp timezone`: the zone the system on this volume was set to, and where that was read."""
        from .. import norows, registry, timezone

        state = self.volume(name, label)
        with fs_locked(state), state.index_lock:
            volume = state.open_volume()
            index = state.require_index()
            try:
                found = timezone.find(volume, state.disk_state.disk, index, history=True)
            except (timezone.TimezoneError, registry.HiveError, files.ContentsUnavailable) as exc:
                raise ApiError(422, scrub(str(exc)), "unreadable") from None
            below = None if found else norows.unix_below(index)
        return {"volume": label, "fs_type": volume.fs_type, "found": found, **({"system_in_folder": below} if below else {})}

    def zone(self, name, label) -> dict:
        """A volume's zone of record and where it comes from (cdexp zone)."""
        zone = self.volume(name, label).zone()
        return {"volume": label, "zone": {"name": zone.name, "source": zone.source} if zone else None}

    def encoding(self, name, label) -> dict:
        """The character set of a volume's old names: what the examiner set, and those to choose from (cdexp encoding)."""
        volume = self.volume(name, label)
        with volume.fs_lock:
            opened = volume.open_volume()
        text = volume.text_encoding()
        return {"volume": label, "text_encoding": text and text[0], "text_encoding_source": text and cli._printable(text[1]), "text_encoding_basis": text and text[2], "encoding": opened.name_encoding, "has_old_names": opened.fs_type in nameencoding.KINDS,
                "encodings": [{"name": codec, "label": whose} for codec, whose in nameencoding.OFFERED.items()]}

    def set_encoding(self, name, body) -> dict:
        """Set it for a disk or one volume, or with null clear it; what is indexed has to be indexed again (cdexp encoding)."""
        self._layout(name)                         # 404 for unknown disks
        body, save = _save_flag(body)
        label, encoding = body.get("volume"), body.get("encoding")
        if label is not None and not isinstance(label, str) or encoding is not None and not isinstance(encoding, str):
            raise ApiError(400, "volume and encoding must be text or null", "bad_request")
        if label is not None:
            self.volume(name, label, allow_locked=True)
        try:
            saved = self.library.set_encoding(name, label, encoding, save)
        except nameencoding.EncodingError as exc:
            raise ApiError(400, str(exc), "bad_encoding") from None
        return {"disk": name, "volume": label, "encoding": nameencoding.parse(encoding) if encoding is not None else None, "saved": saved}

    def set_zone(self, name, body) -> dict:
        """The examiner's zone for a disk (all volumes) or one volume, or with zone null, none (cdexp zone)."""
        from .. import zoneofrecord

        self._layout(name)                         # 404 for unknown disks
        body, save = _save_flag(body)
        save = save and name not in self.library.transient    # nothing about a transient disk is saved
        label, zone = body.get("volume"), body.get("zone")
        if label is not None and not isinstance(label, str) or zone is not None and not isinstance(zone, str):
            raise ApiError(400, "volume and zone must be text or null", "bad_request")
        if label is not None:
            self.volume(name, label, allow_locked=True)
        try:
            if save:
                zoneofrecord.set_examiner_zone(cli.CONFIG, name, label, zone)
            else:
                if zone is not None:
                    zoneofrecord.parse(zone, "check")
                self.library.set_session_zone(name, label, zone)
        except zoneofrecord.ZoneError as exc:
            raise ApiError(400, str(exc), "bad_zone") from None
        disk_state = self.library.disk(name)
        for state in list(disk_state._volumes.values()):
            state._zone = ...
        return {"disk": name, "volume": label, "zone": zone, "saved": save}

    def volume_metadata(self, name, label) -> dict:
        """`cdexp volinfo`: what the volume records about itself (no index needed)."""
        from .. import volmeta

        state = self.volume(name, label)
        with fs_locked(state):
            volume = state.open_volume()
            meta = volmeta.read(volume, state.disk_state.disk if label.startswith("at:") else None)
        meta["notes"] = [scrub(note) for note in meta["notes"]]
        if at_place(label) == label:    # what the disk's own `volumes` does not list, in the same shape
            meta["volumes"] = [dict(v, **state.disk_state.volume(v["label"]).index_said())
                               for v in self._volumes_near(name, label)]
        return {"volume": label, **meta}

    def windows_view(self, name, label, view: str, query=None) -> dict:
        """`cdexp accounts`, `cdexp network` and `cdexp system`: what each Windows installation's hives say about its
        accounts, its network, or the system and its installed programs. An unreadable hive is an error finding, not
        a failed request."""
        from .. import norows, winsys

        find = {"accounts": winsys.find_accounts, "network": winsys.find_network, "system": winsys.find_system,
                "usb": winsys.find_usb}[view]
        state = self.volume(name, label)
        with fs_locked(state), state.index_lock:
            volume = state.open_volume()
            index = state.require_index()
            found = find(volume, state.disk_state.disk, index)
            below = norows.unix_below(index) if not found and view != "usb" else None
        source = state.disk_state.source if view == "system" else ""   # resolved already: the disk's own source
        if source.startswith("inner:"):
            # the guest's clock against the host's, for an inner image (the MCP server's round r1203, ask 3)
            outer = cli.outer_modified(source)
            for finding in found:
                anchor = cli.guest_clock(finding.get("shutdown_time"), outer)
                if anchor:
                    finding["guest_clock"] = anchor
        against = str((query or {}).get("against") or "").strip()
        if view == "system" and against:
            # each installation's programs against another volume of this disk (a shadow copy such as 1@vss1): what
            # the CLI's --against gives (the MCP server's round r1221: the difference offered as a call, not made).
            # The other volume is opened after this one's locks are let go: never two volumes' locks at once
            if against == label:
                raise ApiError(400, "against names this same volume", "bad_request")
            other = self.volume(name, against)
            with fs_locked(other), other.index_lock:
                theirs = winsys.find_system(other.open_volume(), other.disk_state.disk, other.require_index())
            cli.programs_against(found, theirs, against)
        if self._clock_asked(query):
            from .. import ops

            clock, notes = state.clock()        # with every lock let go
            for finding in found:
                finding["clock_times"] = ops.clock_finding(clock, finding)
                finding["clock_notes"] = [scrub(note) for note in [*notes, ops.REGISTRY_ELSEWHERE]]
        for finding in found:
            for field in ("error", "software_error", "system_error"):
                if finding.get(field):
                    finding[field] = scrub(finding[field])
        return {"volume": label, "fs_type": volume.fs_type, "found": found, **({"system_in_folder": below} if below else {})}

    @staticmethod
    def _clock_asked(query) -> bool:
        """clock_corrected on a GET route."""
        return str((query or {}).get("clock_corrected", "")).lower() in ("1", "true", "yes")

    def registry_key(self, name, label, query) -> dict:
        """`cdexp reg`: a key of a hive file on this volume, with the hive's transaction logs replayed."""
        from .. import registry

        state = self.volume(name, label)
        hive_path = str(query.get("hive", "")).strip()
        if not hive_path:
            raise ApiError(400, "hive (the path of a hive file) is required", "bad_request")
        with fs_locked(state), state.index_lock:
            index = state.require_index()
            row = resolve_entry(index, hive_path, None)
            if row is None and index.meta().get("fs_type") in ("ntfs", "fat", "exfat", "refs"):
                rows = index.lookup_all(hive_path, case_insensitive=True)   # Windows paths ignore case
                row = next((r for r in rows if not r["deleted"]), rows[0] if rows else None)
            if row is None:
                raise self._not_found(state, hive_path, index, state.open_volume())
            if row["kind"] != "file":
                raise ApiError(400, f"{row['path']} is a {row['kind']}, not a hive file", "bad_request")
            if row["size"] > MAX_HIVE:
                raise ApiError(422, f"{row['path']} is larger than {MAX_HIVE} bytes", "unreadable")
            unordered, alone = (str(query.get(asked, "")).lower() in ("1", "true", "yes") for asked in ("out_of_sequence", "without_logs"))
            if unordered and alone:
                raise ApiError(400, "out_of_sequence and without_logs exclude each other", "bad_request")
            cache_key = (name, label, row["path"], row["ref"], unordered, alone)
            with self.lock:
                entry = self._hives.pop(cache_key, None)
            cached = entry[1:] if entry is not None and entry[0]() is state.disk_state else None
            if cached is None:
                volume = state.open_volume()
                disk = state.disk_state.disk
                try:
                    primary = b"".join(files.stream(volume, disk, row))
                    # the hive's own logs, in its own state (a deleted hive's deleted ones: D-711)
                    log_rows, log_notes = registry.log_entries(index, row, True, MAX_HIVE)
                    if alone:
                        log_rows, log_notes = [], [*registry.left_out(log_rows), *log_notes]
                    logs = [b"".join(files.stream(volume, disk, r)) for r in log_rows]
                    cached = registry.open_hive(primary, logs, unordered)
                    cached[1].notes[:0] = log_notes
                except (registry.HiveError, files.ContentsUnavailable) as exc:
                    raise ApiError(422, scrub(str(exc)), "unreadable") from None
            with self.lock:
                self._hives[cache_key] = (weakref.ref(state.disk_state), *cached)
                while len(self._hives) > HIVE_CACHE:
                    self._hives.pop(next(iter(self._hives)))
        hive, replayed = cached
        segments = None
        if query.get("segments") not in (None, ""):
            try:
                segments = json.loads(str(query.get("segments")))
            except ValueError:
                segments = None
            if not isinstance(segments, list) or not all(isinstance(s, str) for s in segments):
                raise ApiError(400, 'segments must be a JSON list of key names, e.g. ["Software","JavaSoft"]',
                               "bad_request")
        try:
            with ansi.reading(lambda: state.code_pages()):
                key = registry.key_json(hive, str(query.get("key", "")), segments=segments)
        except KeyError:
            parts = segments if segments is not None else registry.path_parts(str(query.get("key", "")))
            lost = registry.lost_beside(hive, parts)
            raise ApiError(404, f"no key {chr(92).join(parts)!r} in {row['path']}" + (f" ({lost})" if lost else ""),
                           "no_key") from None
        if self._clock_asked(query):
            from .. import ops

            clock, notes = state.clock()
            ops.clock_key(clock, key)
            key["clock_notes"] = [scrub(note) for note in [*notes, ops.REGISTRY_ELSEWHERE]]
        key["hive"] = row["path"]
        key["replay"] = {"dirty": replayed.dirty, "format": replayed.format, "applied": replayed.applied,
                         "out_of_sequence": replayed.out_of_sequence, "notes": replayed.notes}
        return key

    def held_key(self, account: str) -> str | None:
        with self.lock:
            held = self.storage_keys.get(account.lower())
        return held[1] if held else None

    def held_keys(self) -> tuple[list[str], list[str]]:
        """(the accounts, their keys) held, read under the lock: every reply's redaction iterated the dict while a
        request could change it, a rare RuntimeError (the engineering review's D-807)."""
        with self.lock:
            return sorted(self.storage_keys), [key for _, key in self.storage_keys.values()]

    def forget_key(self, account: str) -> None:
        with self.lock:
            self.storage_keys.pop(account.lower(), None)

    def take_storage_key(self, body) -> dict:
        """Hold a storage account's secondary key for this session: fetched (key2 only), or typed in and
        accepted only once confirmed to be key2. Never echoed, logged or written to disk."""
        subscription = _subscription(body)
        account = _storage_name(body, "account")
        key, fetch = body.get("key"), body.get("fetch") is True
        if fetch == (key is not None):
            raise ApiError(400, "give either key (the secondary key) or fetch: true", "bad_request")
        if key is not None and (not isinstance(key, str) or not 20 <= len(key.strip()) <= 200):
            raise ApiError(400, "the key must be a storage account access key", "bad_request")
        azure = _azure_module()
        try:
            if fetch:
                value = azure.secondary_key(subscription, account)
            else:
                value = key.strip()
                azure.verify_secondary_key(subscription, account, value)
        except azure.AzureError as exc:
            message = str(exc).replace(key.strip(), "<redacted>") if key else str(exc)
            raise ApiError(422 if "secondary" in message else 502, scrub(message), "bad_key") from None
        with self.lock:
            self.storage_keys[account.lower()] = (subscription, value)
        return {"account": account, "key": "secondary (key2), verified", "held": "in memory for this session"}

    def index_running(self, state: VolumeState) -> bool:
        if state.index_job is None:
            return False
        try:
            return self.jobs.get(state.index_job).status == "running"
        except ApiError:
            return False

    def _cloud_name_free(self, name: str, reserve: bool = False) -> None:
        """A cloud open saves NAME, but a disk open without saving (transient, read first by Library._source) or
        another cloud open already being saved under it would shadow it: every read of NAME would go to another
        source than the one just opened (the engineering review's D-809). Refused as add_disk refuses it."""
        with self.lock:
            if name in self.library.transient:
                raise ApiError(409, f"{name!r} names a disk open without saving; remove it first, or choose another "
                                    f"name", "name_taken")
            if name in self._cloud_opening:
                raise ApiError(409, f"{name!r} is being opened already", "name_taken")
            if reserve:
                self._cloud_opening.add(name)

    def _cloud_reserved(self, name: str, work):
        """WORK with NAME held for it: no transient disk or other cloud open takes NAME until it ends."""
        self._cloud_name_free(name, reserve=True)

        def held(job):
            try:
                return work(job)
            finally:
                with self.lock:
                    self._cloud_opening.discard(name)
        return held

    def azure_open(self, body):
        """`cdexp azure open` as a job: snapshotting a disk takes a while."""
        target, name = body.get("target"), body.get("name")
        if not isinstance(target, str) or not target.strip():
            raise ApiError(400, "target (a disk or snapshot name, or a resource ID) is required", "bad_request")
        if not isinstance(name, str) or cli.disk_name_problem(name):
            raise ApiError(400, "a name is required (no slashes or control characters, not . or ..)", "bad_name")
        duration = _duration(body.get("duration", "4h"))
        if name in cli._load_sources():
            raise ApiError(409, f"{name!r} is already a saved name; choose another, or renew or remove it first",
                           "name_taken")
        self._cloud_name_free(name)
        subscription = body.get("subscription")
        if subscription is not None and not isinstance(subscription, str):
            raise ApiError(400, "subscription must be text", "bad_request")
        snapshot = body.get("snapshot") is True

        held = None
        if not target.startswith("/") and target.count("/") >= 2:
            held = self.held_key(target.split("/", 1)[0])

        def work(job):
            _azure_call(lambda: cli.azure_open(target.strip(), name, snapshot, duration, subscription,
                                               lambda message: job.update(str(message), None), key=held))
            self.library.forget(name)
            return f"Opened {name}; it is in the disk list"

        job = self.jobs.start("azure", f"Open {target.strip().rsplit('/', 1)[-1]} as {name}", self._cloud_reserved(name, work), disk=name)
        return {"job": job.to_json()}

    def azure_preserve(self, name: str, body: dict) -> dict:
        """`cdexp azure preserve` as a job: the copy runs server-side, then the checks; minutes for a large disk."""
        if name not in cli._load_sources():
            raise ApiError(404, f"no saved disk {name!r}", "not_found")
        to = body.get("to")
        if not isinstance(to, str) or not re.fullmatch(r"[a-z0-9]{3,24}/[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?(/[^\x00-\x1f]{1,1024})?", to):
            raise ApiError(400, "to must be ACCOUNT/CONTAINER[/BLOB] (Azure account and container naming)", "bad_request")
        hold = body.get("legal_hold")
        if hold is not None and (not isinstance(hold, str) or not re.fullmatch(r"[A-Za-z0-9]{3,23}", hold)):
            raise ApiError(400, "legal_hold must be 3 to 23 letters and digits", "bad_request")
        days = body.get("retention_days")
        if days is not None and (not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 146000):
            raise ApiError(400, "retention_days must be 1 to 146000", "bad_request")
        flags = {k: body.get(k) is True for k in ("create_container", "sha256", "compare", "resume")}
        subscription = body.get("subscription")
        if subscription is not None and (not isinstance(subscription, str) or not 0 < len(subscription) <= 256
                                         or any(ord(c) < 32 for c in subscription)):
            raise ApiError(400, "subscription must be a subscription ID or name", "bad_request")
        custody = _custody_dir(body)

        def work(job):
            record = _azure_call(lambda: cli.azure_preserve(
                name, to, lambda message: job.update(str(message).strip(), None), subscription=subscription,
                legal_hold=hold, retention_days=days, create_container=flags["create_container"],
                sha256=flags["sha256"], compare_full=flags["compare"], resume=flags["resume"], custody_dir=custody))
            job.meta["custody"] = record["custody_file"]
            d = record["destination"]
            return (f"Preserved {name} as {d['account']}/{d['container']}/{d['blob']}, verified"
                    + (f"; SHA-256 {record['verification']['sha256']}" if record["verification"].get("sha256") else "")
                    + f"; custody record {record['custody_file']}")

        job = self.jobs.start("azure", f"Preserve {name} to {to}", work, disk=name)
        return {"job": job.to_json()}

    def aws_open(self, body):
        """`cdexp aws open` as a job: snapshotting a volume takes minutes."""
        target, name = body.get("target"), body.get("name")
        if not isinstance(target, str) or not target.strip():
            raise ApiError(400, "target (a snapshot or volume ID, or its Name tag) is required", "bad_request")
        if not isinstance(name, str) or cli.disk_name_problem(name):
            raise ApiError(400, "a name is required (no slashes or control characters, not . or ..)", "bad_name")
        if name in cli._load_sources():
            raise ApiError(409, f"{name!r} is already a saved name; choose another, or remove it first", "name_taken")
        self._cloud_name_free(name)
        region, profile = _aws_where(body)
        snapshot = body.get("snapshot") is True

        def work(job):
            _aws_call(lambda: cli.aws_open(target.strip(), name, snapshot, region, profile,
                                           lambda message: job.update(str(message), None)))
            self.library.forget(name)
            return f"Opened {name}; it is in the disk list"

        job = self.jobs.start("aws", f"Open {target.strip()} as {name}", self._cloud_reserved(name, work), disk=name)
        return {"job": job.to_json()}

    def gcp_open(self, body):
        """`cdexp gcp open` as a job: a reader VM takes a minute or two to start."""
        target, name = body.get("target"), body.get("name")
        if not isinstance(target, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target.strip()):
            raise ApiError(400, "target (a snapshot or disk name) is required", "bad_request")
        if not isinstance(name, str) or cli.disk_name_problem(name):
            raise ApiError(400, "a name is required (no slashes or control characters, not . or ..)", "bad_name")
        if name in cli._load_sources():
            raise ApiError(409, f"{name!r} is already a saved name; choose another, or remove it first", "name_taken")
        self._cloud_name_free(name)
        project, zone = _gcp_where(body)
        snapshot = body.get("snapshot") is True
        hours = body.get("hours")
        if hours is not None and (isinstance(hours, bool) or not isinstance(hours, (int, float))):
            raise ApiError(400, "hours must be a number", "bad_request")
        spot, new_reader = body.get("spot") is True, body.get("new_reader") is True

        def work(job):
            _gcp_call(lambda: cli.gcp_open(target.strip(), name, snapshot, project, zone,
                                           lambda message: job.update(str(message), None), hours=hours, spot=spot,
                                           new_reader=new_reader))
            self.library.forget(name)
            return f"Opened {name}; it is in the disk list (its reader VM runs until you close it)"

        job = self.jobs.start("gcp", f"Open {target.strip()} as {name}", self._cloud_reserved(name, work), disk=name)
        return {"job": job.to_json()}

    def gcp_close(self, name, body):
        """`cdexp gcp close` as a job: deleting the reader VM takes a minute."""
        entry = cli._gcp_state().get(name)
        if entry is None:
            raise ApiError(404, f"{name!r} was not opened with gcp open", "not_found")
        delete_snapshot = bool(body.get("delete_snapshot"))
        if delete_snapshot and not entry.get("created_by_cdexp"):
            raise ApiError(409, "refusing to delete a snapshot Cloud Disk Explorer did not create", "not_ours")
        self.library.forget(name)  # closes the disk and its tunnel

        def work(job):
            _gcp_call(lambda: cli.gcp_close(name, delete_snapshot, lambda message: job.update(str(message), None)))
            return f"Closed {name}: its reader VM and disk are deleted"

        job = self.jobs.start("gcp", f"Close {name}", work, disk=name)
        return {"job": job.to_json()}

    def aws_preserve(self, name: str, body: dict) -> dict:
        """`cdexp aws preserve` as a job: EBS copies the snapshot, then the checks; minutes to hours."""
        if name not in cli._aws_state():
            raise ApiError(404, f"{name!r} was not opened with aws open", "not_found")
        region, kms, days = body.get("to_region"), body.get("kms_key"), body.get("lock_days")
        if region is not None and (not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region)):
            raise ApiError(400, "to_region must be an AWS region such as us-west-2", "bad_request")
        if kms is not None and (not isinstance(kms, str) or not re.fullmatch(r"[A-Za-z0-9:/_\-]{1,2048}", kms)):
            raise ApiError(400, "kms_key must be a KMS key ID, ARN or alias", "bad_request")
        if days is not None and (not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 36500):
            raise ApiError(400, "lock_days must be 1 to 36500", "bad_request")
        flags = {k: body.get(k) is True for k in ("sha256", "compare", "resume")}
        custody = _custody_dir(body)

        def work(job):
            record = _aws_call(lambda: cli.aws_preserve(
                name, lambda message: job.update(str(message).strip(), None), to_region=region, kms_key=kms,
                lock_days=days, sha256=flags["sha256"], compare_full=flags["compare"], resume=flags["resume"],
                custody_dir=custody))
            job.meta["custody"] = record["custody_file"]
            d = record["destination"]
            return (f"Preserved {name} as {d['snapshot']} ({d['region']}), verified"
                    + (f"; SHA-256 {record['verification']['sha256']}" if record["verification"].get("sha256") else "")
                    + ("; locked in governance mode" if (record.get("protection") or {}).get("lock") else "")
                    + f"; custody record {record['custody_file']}")

        job = self.jobs.start("aws", f"Preserve {name}" + (f" to {region}" if region else ""), work, disk=name)
        return {"job": job.to_json()}

    def gcp_preserve(self, name: str, body: dict) -> dict:
        """`cdexp gcp preserve` as a job: a temporary disk and a snapshot in the evidence project, then the checks."""
        if name not in cli._gcp_state():
            raise ApiError(404, f"{name!r} was not opened with gcp open", "not_found")
        project, snapshot, location = body.get("to_project"), body.get("snapshot_name"), body.get("storage_location")
        if not isinstance(project, str) or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project):
            raise ApiError(400, "to_project must be a Google Cloud project ID", "bad_request")
        if snapshot is not None and (not isinstance(snapshot, str) or not re.fullmatch(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?", snapshot)):
            raise ApiError(400, "snapshot_name: lowercase letters, digits and hyphens, starting with a letter", "bad_request")
        if location is not None and (not isinstance(location, str) or not re.fullmatch(r"[a-z0-9-]{2,40}", location)):
            raise ApiError(400, "storage_location must be a region or multi-region such as us or us-central1",
                           "bad_request")
        flags = {k: body.get(k) is True for k in ("sha256", "compare", "resume")}
        custody = _custody_dir(body)

        def work(job):
            record = _gcp_call(lambda: cli.gcp_preserve(
                name, project, lambda message: job.update(str(message).strip(), None), snapshot_name=snapshot,
                storage_location=location, sha256=flags["sha256"], compare_full=flags["compare"],
                resume=flags["resume"], custody_dir=custody))
            job.meta["custody"] = record["custody_file"]
            d, v = record["destination"], record["verification"]
            return (f"Preserved {name} as {d['project']}/{d['snapshot']}, verified"
                    + ("" if v.get("content_checked") else " (provenance and size; not read)")
                    + (f"; SHA-256 {v['sha256']}" if v.get("sha256") else "")
                    + f"; custody record {record['custody_file']}")

        job = self.jobs.start("gcp", f"Preserve {name} to {project}", work, disk=name)
        return {"job": job.to_json()}

    def start_export(self, name, label, body):
        state = self.volume(name, label)
        paths = body.get("paths")
        def valid(item):
            return isinstance(item, str) or (isinstance(item, dict) and isinstance(item.get("path"), str))

        if not isinstance(paths, list) or not paths or not all(valid(p) for p in paths):
            raise ApiError(400, 'paths must be a non-empty list of paths, "@N", or {"path", "ref"} objects',
                           "bad_paths")
        output = str(body.get("output", "")).strip()
        if not output:
            raise ApiError(400, "an output folder is required", "bad_output")
        output_path = Path(output).expanduser()
        if not output_path.is_absolute():
            raise ApiError(400, "the output folder must be an absolute path", "bad_output")
        if output_path.exists() and not output_path.is_dir():
            raise ApiError(400, f"{output_path} is not a folder", "bad_output")
        folders: list = []
        left = files.LeftOut()
        targets = collect_targets(state, paths, bool(body.get("recursive", True)), bool(body.get("streams", True)),
                                  folders, left, bool(body.get("deleted", False)))
        short = 0
        if folders:
            with state.index_lock:
                short = state.require_index().unanswered(folders)

        def work(job):
            job.account.index_short(short, account.rebuild(name, label))
            return export(job, state, targets, output_path, deleted, anchor=anchor, left=left,
                          known_bad=lambda sha256: self.known_bad_contents(name, label, sha256),
                          compared=lambda build: self.known_bad_compared(name, label, build))
        deleted = bool(body.get("deleted", False))
        title = f"Export {len(paths)} item(s) from {name} / {label}"
        anchor = self._output_anchor(output_path, body)
        try:
            job = self.jobs.start("export", title,
                                  work,
                                  disk=name, volume=label, output=str(output_path))
        except BaseException:
            if anchor is not None:
                anchor.close()
            raise
        return {"job": job.to_json()}

    @staticmethod
    def _output_anchor(output_path, body):
        """`output_identity` (feature export-output-identity): the caller has checked the output folder and names the
        object it checked. The folder must exist and be that object; it is opened here, before any work, and the
        export writes relative to it. Anything else is refused with 409 output_changed and nothing is written: no
        part of the path is created. Without the field the export is by path, as before."""
        if "output_identity" not in body:
            return None
        from .. import outdir

        try:
            identity = outdir.parse_identity(body["output_identity"])
        except ValueError as exc:
            raise ApiError(400, str(exc), "bad_output_identity") from None
        try:
            return outdir.OutputDir(output_path, identity)
        except outdir.Changed as exc:
            raise ApiError(409, scrub(str(exc)), "output_changed") from None
        except outdir.Unsupported as exc:
            raise ApiError(501, scrub(str(exc)), "output_identity_unsupported") from None
        except OSError as exc:
            # a folder that cannot be opened or identified (no rights, a file system that gives no identity): the
            # custody of what would be written is unproven, so it is refused, as a changed folder is
            raise ApiError(409, scrub(f"the output folder could not be opened and identified: {exc}"),
                           "output_changed") from None


def _azure_module():
    from .. import azure

    return azure


# The examination record (cdexp/case.py) of a GUI session: what reads or exports evidence, and what changes state.
# Browsing (ls, find, entry, metadata), polling and the tickets before a download are not recorded; the download is.
_RECORDED_GETS = {"download", "view", "bytes", "raw", "registry", "accounts", "network", "system", "usb"}
_NOT_RECORDED_POSTS = {"download-ticket", "raw-ticket", "result-ticket",
                       "note", "bookmark"}   # these two write their own line (case.add_note, case.add_bookmark)
_OWN_LINE_ROUTES = {("case", "open"), ("case", "close"), ("case", "authority")}   # as those two: case.py's own line
_SECRET_BODIES = {"unlock", "unlock-image", "storage-key"}    # a password or key in the body: its fields not recorded


def recorded_action(method: str, parts: list) -> tuple[str, str | None, str | None, bool] | None:
    """(action, disk, volume, secret body) when this API request goes in an open case's record, else None. The
    action is the route with the disk and volume taken out: "GET download", "POST analysis journal"."""
    if method == "HEAD" or not parts:
        return None
    disk = volume = None
    rest = list(parts)
    if rest[0] == "disks" and len(rest) >= 2:
        disk, rest = rest[1], rest[2:]
        if len(rest) >= 2 and rest[0] == "volumes":
            volume, rest = rest[1], rest[2:]
    elif rest[0] in ("azure", "aws", "gcp") and len(rest) >= 3 and rest[1] == "opened":
        disk, rest = rest[2], [rest[0], *rest[3:]]
    elif rest[0] == "jobs" and len(rest) >= 2:
        rest = ["jobs", *rest[2:]]
    last = rest[-1] if rest else ""
    if method == "GET":
        if last not in _RECORDED_GETS and rest not in (["jobs", "result", "download"], ["jobs", "carved"]):
            return None
    elif last in _NOT_RECORDED_POSTS or tuple(rest) in _OWN_LINE_ROUTES:
        return None
    action = " ".join([method, *rest]) if rest else f"{method} disk"
    return action, disk, volume, last in _SECRET_BODIES


class _Query(dict):
    """A request's query: each parameter's last value, and in `lists` every value of each."""
    lists: dict = {}


def _custody_dir(body: dict):
    """A preserve's custody_dir (`--custody-dir`): an absolute folder on this computer, or None for the default."""
    value = body.get("custody_dir")
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 4096:
        raise ApiError(400, "custody_dir must be an absolute folder", "bad_output")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ApiError(400, "custody_dir must be an absolute folder", "bad_output")
    if path.exists() and not path.is_dir():
        raise ApiError(400, f"{path} is not a folder", "bad_output")
    return path


def _azure_call(func):
    """Run an `az`-backed call; its errors become 502 azure (bad input from the CLI's checks, 400)."""
    from ..azure import AzureError

    try:
        return func()
    except AzureError as exc:
        raise ApiError(502, scrub(f"azure: {exc}"), "azure") from None
    except SystemExit as exc:
        raise ApiError(400, scrub(str(exc.code)), "bad_request") from None


def _subscription(query) -> str:  # (also a JSON body)
    subscription = query.get("subscription", "")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", subscription):
        raise ApiError(400, "subscription must be a subscription ID", "bad_request")
    return subscription


def _storage_name(query, key: str) -> str:
    value = query.get(key, "")
    if not re.fullmatch(r"[a-z0-9]{3,24}" if key == "account" else r"[a-z0-9$][a-z0-9-]{2,62}", value):
        raise ApiError(400, f"{key} is not a valid storage {key} name", "bad_request")
    return value


def _aws_where(params: dict) -> tuple[str | None, str | None]:
    """(region, profile) from a query or body; None for either means the AWS CLI's defaults."""
    out = []
    for key in ("region", "profile"):
        value = params.get(key)
        if isinstance(value, list):
            value = value[0] if value else None
        value = value or None  # empty: the AWS CLI's default
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[\w.@+-]{1,64}", value)):
            raise ApiError(400, f"{key} must be a name like us-east-2", "bad_request")
        out.append(value or None)
    return out[0], out[1]


def _aws_call(func):
    """Run a boto3-backed call; its errors become 502 aws (bad input from the CLI's checks, 400)."""
    from ..aws import AwsError
    from ..blob import RemoteError

    try:
        return func()
    except (AwsError, RemoteError) as exc:
        raise ApiError(502, scrub(f"aws: {exc}"), "aws") from None
    except SystemExit as exc:
        raise ApiError(400, scrub(str(exc.code)), "bad_request") from None


def _gcp_where(params: dict) -> tuple[str | None, str | None]:
    """(project, zone) from a query or body; None for either means gcloud's default (or the disk's zone)."""
    out = []
    for key in ("project", "zone"):
        value = params.get(key) or None
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,62}", value)):
            raise ApiError(400, f"{key} must be an ID like my-project-123 or us-central1-a", "bad_request")
        out.append(value)
    return out[0], out[1]


GCP_CLEANUP_WAIT = 20.0     # seconds: the cleanup is a request the page waits for, not a job


def _gcp_call(func):
    """Run a gcloud-backed call; its errors become 502 gcp (409 gcp_busy when another command has the readers; bad
    input from the CLI's checks, 400)."""
    from ..blob import RemoteError
    from ..gcp import ComputeDisabled, GcpError, ReadersBusy

    try:
        return func()
    except ReadersBusy as exc:
        raise ApiError(409, scrub(f"gcp: {exc}"), "gcp_busy") from None
    except ComputeDisabled as exc:
        raise ApiError(502, scrub(f"gcp: {exc}"), "compute_disabled") from None
    except (GcpError, RemoteError) as exc:
        raise ApiError(502, scrub(f"gcp: {exc}"), "gcp") from None
    except SystemExit as exc:
        raise ApiError(400, scrub(str(exc.code)), "bad_request") from None


def _aws_profiles() -> list[str]:
    try:
        import boto3

        return sorted(boto3.Session().available_profiles)
    except Exception:
        return []


def _scrubbed(placement: dict) -> dict:
    """A placement never carries a URL query (SAS); local paths are the user's own."""
    return {k: (scrub(v) if isinstance(v, str) else v) for k, v in placement.items()}


def _duration(value) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"\d+(\.\d+)?[smhd]|\d+", value.strip()):
        raise ApiError(400, "duration must be like 30m, 4h or 1d", "bad_request")
    try:
        cli._parse_duration(value.strip())
    except SystemExit as exc:
        raise ApiError(400, str(exc.code), "bad_request") from None
    return value.strip()


def _quoted(text: str, safe: str) -> str:
    """Percent-encoded for a header. Evidence can hold a name that is no UTF-8 (an extended attribute's): its odd bytes
    are written as \\udcNN, where quote alone raised, and one such name failed the whole answer."""
    return quote(text, safe=safe, errors="backslashreplace")


def _note_header(note) -> dict:
    """X-Cdexp-Note for a note, percent-encoded. A note quotes names from the evidence, and encoded they grow up to
    ninefold: one header line of over 65,536 bytes is refused by Python's http.client, which lost the rows and the
    flags with it (the adversarial review of 2026-11-12). Cut at 4,000 characters, said."""
    if not note:
        return {}
    if len(note) > 4000:
        note = note[:4000] + "... (the note is cut here)"
    return {"X-Cdexp-Note": _quoted(note, safe=" :;,()/$")}


@contextlib.contextmanager
def _one_build(index):
    """(index, which build of it): that one is read until the end, though another program puts a new one in its place."""
    build = index.hold()
    try:
        yield index, build
    finally:
        index.db.rollback()


def _count(query, key, default, low, high):
    """A whole-number query parameter from low to high (high None: no upper bound)."""
    try:
        value = int(query.get(key, default))
    except ValueError:
        raise ApiError(400, f"{key} must be a whole number", "bad_request") from None
    if high is None:
        high = (1 << 63) - 1        # what the index can be asked: a larger one was a 500 (OverflowError)
    if value < low or value > high:
        raise ApiError(400, f"{key} must be from {low}" + (f" to {high}" if high < (1 << 63) - 1 else " up"),
                       "bad_request")
    return value


def _zone_of(state):
    """A volume's zone of record for entries' `times`; Ellipsis (no `times`) for a state that cannot resolve one."""
    resolve = getattr(state, "zone", None)
    return resolve() if callable(resolve) else ...


def _ticket_route(parts) -> bool:
    """The three download routes a single-use ticket opens (without the session token)."""
    return (len(parts) == 5 and parts[0] == "disks" and parts[2] == "volumes" and parts[4] == "download") or \
        (len(parts) == 3 and parts[0] == "disks" and parts[2] == "raw") or \
        (len(parts) == 4 and parts[0] == "jobs" and parts[2:] == ["result", "download"])


def index_meta(state: VolumeState) -> dict:
    with state.index_lock:
        index = state.get_index()
        return index.meta() if index else {}


def index_summary(state: VolumeState) -> str:
    meta = index_meta(state)
    count, partial = meta_gaps(meta)
    return (f"{meta.get('names', '?')} names" + (f", {count - partial} unreadable directories" if count > partial else "")
            + (f", {partial} directories read in part" if partial else ""))


def _with_zone(rows: list, zone) -> list:
    """Each row with `zone`, the zone of record its times were read with ({name, source}, or None where none is set),
    as the entry route gives it: a listing's rows had the converted times but not the zone, so the Properties pane
    said "None set or found" for a symlink or device, the kinds it does not ask the entry route about (the
    engineering review's D-822). `zone` is ... where the zone was not looked up: then nothing is added."""
    if zone is not ...:
        said = {"name": zone.name, "source": zone.source} if zone else None
        for row in rows:
            row["zone"] = said
    return rows


READ_AHEAD = 16 << 20       # of a download read before its headers are sent, where only reading it tells what they say


def _ahead(first: bytes, chunks, limit: int):
    """(the first chunks as one, up to `limit` bytes and the chunk that passes it, and the rest)."""
    held, size = [first], len(first)
    while size <= limit and (chunk := next(chunks, None)) is not None:
        held.append(chunk)
        size += len(chunk)
    return b"".join(held), chunks


def _up_to_the_cut(chunks, at_cut):
    """`chunks` as far as the file goes; at_cut() is called where its archive ends inside it."""
    from .. import files

    try:
        yield from chunks
    except files.CutShort:
        at_cut()


def _read_under(lock, chunks):
    """`chunks`, each read with `lock` held and handed on with it released: the caller writes it to a client
    without holding the volume's parser (the engineering review's D-814)."""
    while True:
        with lock:
            try:
                data = next(chunks)
            except StopIteration:
                return
        yield data


class Handler(BaseHTTPRequestHandler):
    server_version = "cdexp-gui"
    sys_version = ""
    app: App  # set on the subclass created by make_server
    # An answer is two writes, its headers and its body: with Nagle's algorithm, the second of a later request on the
    # same connection waits for the client's delayed acknowledgement of the first (about 40 ms)
    disable_nagle_algorithm = True
    _first = True               # this connection's first request is still to come

    def setup(self):
        super().setup()
        self.rfile = _Requests(self.connection, self.rfile)

    def log_message(self, format, *args):
        pass  # request paths can name evidence files; keep the console quiet

    def handle_one_request(self):
        """One request, its headers whole within HEADER_SECONDS of the connection waiting for them: before they are,
        nothing has been checked (not the Host, not the token), so a connection that sent part of a request, a byte
        now and then, or nothing at all, held a thread for as long as it liked.

        The handler reads the headers itself, in waits of HEADER_POLL at most, and gives up at the deadline (counted
        from here, not from the last byte) or when the server has asked this connection to make room. Nothing has
        to wake it from outside: closing a socket from another thread does not end a read on Windows (the Windows
        x64 run of the first version, whose watch thread did that: the threads stayed, and their places with
        them). Then the request is handled as before, each socket operation with REQUEST_SECONDS.

        A connection whose last request had the session token may send another (feature keep-alive): it may wait
        IDLE_SECONDS before the first byte of it, and then has HEADER_SECONDS as a new one has. Each request is handled
        in a context of its own, as each was when it had a thread of its own: nothing that one sets is there for the next."""
        if not self._read_head():
            self.close_connection = True
            return
        self._first = False
        with contextlib.suppress(OSError):
            self.connection.settimeout(REQUEST_SECONDS)
        contextvars.copy_context().run(super().handle_one_request)

    def parse_request(self) -> bool:
        """http.server's, then what must be sure before a connection can carry another request: where this one ends. One
        that says it in two ways, or in a way not read here, is refused and its connection closed: what follows could be
        taken for a request of its own. An HTTP/1.0 client is answered as before, in HTTP/1.0."""
        self._answered = False          # this request's answer has begun
        self._body_read = False         # and its body, if it has one, is read
        self._keep = False              # the client may send another: http.server's word, used once the token is checked
        self.protocol_version = "HTTP/1.1"      # else http.server takes every connection for one that closes
        understood = super().parse_request()
        keep, self.close_connection = not self.close_connection, True
        if not understood:
            return False
        if self.request_version != "HTTP/1.1":
            self.protocol_version, keep = "HTTP/1.0", False
        self._keep = keep
        lengths = self.headers.get_all("Content-Length") or []
        if (self.headers.defects or self.headers.get_payload() or any("\n" in value or "\r" in value for value in self.headers.values())
                or "Transfer-Encoding" in self.headers or len(lengths) > 1
                or not all(re.fullmatch(r"[0-9]{1,18}", length, re.ASCII) for length in lengths)):
            self._body_read = True      # where it ends is not known: nothing more is read
            self._error(400, "a request needs plain headers, one Content-Length at most, and no Transfer-Encoding", "bad_request")
            return False
        return True

    def _read_head(self) -> bool:
        """Whether a request's headers are there whole, in self.rfile (with whatever came with them); False when they did
        not come whole in time, the client left, or the server asked for this connection's place."""
        server, connection = self.server, self.connection
        waiting = getattr(server, "waiting", None)
        data = self.rfile.held
        idle = not self._first and not data
        deadline = time.monotonic() + (IDLE_SECONDS if idle else HEADER_SECONDS)
        if waiting is not None:
            waiting(connection, True)
        try:
            while b"\r\n\r\n" not in data and b"\n\n" not in data and len(data) <= MAX_HEAD:
                left = deadline - time.monotonic()
                if left <= 0 or (waiting is not None and server.asked_to_leave(connection)):
                    return False
                connection.settimeout(min(left, HEADER_POLL))
                try:
                    # never past MAX_HEAD and the four bytes of an ending: the last read could take the head 64 KiB
                    # over its bound, and a head ending in those bytes went on (the review of F3, noted 2026-12-04)
                    piece = connection.recv(min(65536, MAX_HEAD + 4 - len(data)))
                except TimeoutError:
                    continue
                except OSError:
                    return False
                if not piece:
                    return False
                if idle:                # the next request has begun
                    idle, deadline = False, time.monotonic() + HEADER_SECONDS
                data += piece
            # Only a request whose headers have ended goes on: one that filled MAX_HEAD without ending them would
            # be read on by the parser with each wait at REQUEST_SECONDS, the deadline behind it (the commit
            # security review of d41d10b2)
            self.rfile.held = data
            return b"\r\n\r\n" in data or b"\n\n" in data
        finally:
            if waiting is not None:
                waiting(connection, False)

    # -- plumbing ----------------------------------------------------------------------------

    def _headers(self, status, content_type, extra=None, length=None):
        self._drain()               # a body that no one read would be taken for the next request
        self._answered = True
        if self.close_connection and self.protocol_version == "HTTP/1.1":
            extra = {**(extra or {}), "Connection": "close"}
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if length is not None:
            self.send_header("Content-Length", str(length))
        for key, value in {**SECURITY_HEADERS, **(extra or {})}.items():
            self.send_header(key, value)
        self.end_headers()

    def _json(self, status, payload, extra=None):
        if status == 202 and isinstance(payload, dict):
            started = payload.get("job", payload)
            if isinstance(started, dict) and isinstance(started.get("id"), str):
                self._job = started["id"]
                if getattr(self, "_start", None) is not None:
                    try:
                        self.app.jobs.get(self._job).attach_record(self._start, self._job_ended)
                    except ApiError:
                        pass
        body = json.dumps(_js_exact(payload)).encode()
        # last line of defence: no SAS token or key
        secrets = {*held_secrets(), *redactable([*self.app.library.secrets(), *self.app.held_keys()[1]])}
        if found := [secret for secret in secrets if json.dumps(secret)[1:-1].encode() in body]:
            body = json.dumps(_js_exact(_without(payload, sorted(found, key=len, reverse=True)))).encode()
        self._record_reply()        # before the reply: whoever has the reply finds its line in the record
        self._headers(status, "application/json", {"Cache-Control": "no-store", **(extra or {})}, len(body))
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, status, message, code="error", **extra):
        if self._answered:
            return self._abort()        # never a second answer after a part of the first
        self._json(status, {"error": scrub(message), "code": code, **extra})

    def _drain(self) -> None:
        """Read a request body nothing has read before an early reply (a wrong token or Host, a refused method or
        type). Left in the socket, it makes Windows reset the connection when it closes, and the client can lose the
        reply (WinError 10053/10054 instead of the 401). One larger than MAX_BODY is not read: the connection closes."""
        if getattr(self, "_body_read", True):
            return
        self._body_read = True
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if not 0 < length <= MAX_BODY:
            self.close_connection = self.close_connection or bool(length)
            return
        # briefly: a client that announces a body and sends none must not hold the reply up
        previous = self.connection.gettimeout()
        try:
            self.connection.settimeout(0.5)
            if len(self.rfile.read(length)) < length:
                self.close_connection = True
        except OSError:
            self.close_connection = True
        finally:
            self.connection.settimeout(previous)

    def _host_ok(self) -> bool:
        port = self.server.server_port
        return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _token_ok(self) -> bool:
        supplied = self.headers.get("X-Cdexp-Token", "")
        return bool(supplied) and hmac.compare_digest(supplied.encode(), self.app.token.encode())

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "bad Content-Length", "bad_request") from None
        if length < 0:
            raise ApiError(400, "bad Content-Length", "bad_request")
        if length > MAX_BODY:
            raise ApiError(413, "request body too large", "too_large")
        if not length:
            self._body_read = True
            return {}
        if "application/json" not in self.headers.get("Content-Type", ""):
            raise ApiError(415, "expected application/json", "bad_content_type")
        try:
            data = self.rfile.read(length)
            self._body_read = True
            body = json.loads(data)
        except ValueError:
            raise ApiError(400, "invalid JSON", "bad_json") from None
        if not isinstance(body, dict):
            raise ApiError(400, "expected a JSON object", "bad_json")
        self._request_body = body           # for the examination record (_record)
        return body

    def _record_begin(self, method: str, parts: list, query: dict) -> None:
        """This request's "gui started" line, before it is handled, if it is one recorded: a session request's
        here, a ticketed download's once its ticket is redeemed (_download, _raw_download_in, _result_download).
        A GUI stopped during a long download, or during the job a request started, leaves this line with no end."""
        found = recorded_action(method, parts)
        if found is None or self._start is not None or not getattr(self, "_authenticated", False):
            return
        from .. import case

        action, disk, volume, _ = found
        self._start = case.record_gui_start(cli.CONFIG, action, disk, volume,
                                            dict(self._redeemed if self._redeemed is not None else query),
                                            lambda message: print(cli._printable(message), file=sys.stderr))

    def _job_ended(self, job) -> None:
        """A job's end line in the record (Job.attach_record calls it once, from the job's thread or this one)."""
        from .. import case

        case.record_gui_job_end(cli.CONFIG, job.record, job.id, job.kind, job.status, job.message, job.started,
                                job.finished, lambda message: print(cli._printable(message), file=sys.stderr),
                                exports=job.exports, source_reads=job.meta.get("source_reads"))

    def _record_reply(self) -> None:
        """This request's line, written before its reply is sent (a download's: before the end of its body). The
        line used to be written after the reply, so a client that had its answer and at once closed the case, or
        read the record, could find the request missing from it: the last action before a close is the one an
        examination record must not lose (seen on a loaded Windows 11 ARM64 machine, 2026-12-03). Once per request;
        a reply sent before the request is one to record (a wrong token or Host) has nothing pending."""
        pending, self._pending = getattr(self, "_pending", None), None
        if pending is not None:
            method, parts, query = pending
            self._record(method, parts, query, self._status)

    def _record(self, method: str, parts: list, query: dict, status) -> None:
        """This request's line in the open case's examination record, if it is one recorded (recorded_action)."""
        found = recorded_action(method, parts)
        if found is None or not getattr(self, "_authenticated", False):
            return
        if self._redeemed is not None:          # a ticketed download: what the ticket names, not the query's fields
            query = self._redeemed
        from .. import case

        action, disk, volume, secret_body = found
        body = None if secret_body else getattr(self, "_request_body", {})
        case.record_gui(cli.CONFIG, action, disk, volume, dict(query), body, status,
                        lambda message: print(cli._printable(message), file=sys.stderr), start=self._start,
                        job=self._job, sent=self._sent)

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_OPTIONS(self):
        # No CORS: refuse preflights outright so no other origin is ever granted access.
        self._error(405, "method not allowed", "method")

    do_PUT = do_PATCH = do_OPTIONS

    def _dispatch(self, method):
        if not self._host_ok():
            return self._error(HTTPStatus.MISDIRECTED_REQUEST, "bad Host header", "bad_host")
        url = urlsplit(self.path)
        raw = url.path
        if not raw.startswith("/api/") and raw != "/api":
            if method not in ("GET", "HEAD"):
                return self._error(405, "method not allowed", "method")
            return self._static(raw)
        # Split before unquoting so encoded "/" in volume labels (lvm:vg/lv) stays in one segment.
        parts = [unquote(p) for p in raw.split("/")[2:]]
        parsed = parse_qs(url.query, keep_blank_values=True)
        query = _Query({k: v[-1] for k, v in parsed.items()})
        query.lists = parsed      # a repeated parameter's every value (find's exclude)
        # The only API requests without the header are the two download routes carrying a single-use
        # ticket (checked in _download and _result_download). The session token is never read from a URL.
        public = method in ("GET", "HEAD") and "ticket" in query and _ticket_route(parts)
        if not public and not self._token_ok():
            return self._error(401, "missing or wrong X-Cdexp-Token", "bad_token")
        if not public:
            self.close_connection = not self._keep      # only the session's own requests keep their connection
        self._request_body = {}
        # The examination record takes a request only from the session (its token), or once its ticket is redeemed:
        # a forged ticket must not put a path of its sender's choosing in the record (commit review, 2026-11-21).
        self._authenticated = not public
        self._redeemed = None
        self._cut_sent = False              # _stream sent all there is of a file that is cut short, not the file
        self._not_whole = ""                # why what is sent is not the whole file it is of, for the record's line
        self._damage_passed = ""            # and what damage it was read past, where only reading it tells
        self._at_the_end = None             # called once all is sent, or no more will be, before that line is made
        self._sent = None                   # what _stream sent: its sha256, size and whether it ended
        self._start = self._job = None      # this request's "gui started" line, and the job it started
        self._parts = parts
        self._record_begin(method, parts, query)
        self._status = "ok"                 # what the record's line says of the reply, set before the reply is sent
        self._pending = (method, parts, query)
        try:
            self._api(method, parts, query)
        except ApiError as exc:
            self._status = exc.status
            self._error(exc.status, exc.message, exc.code, **exc.extra)
        except (BrokenPipeError, ConnectionResetError):
            self._status = "connection closed"
            self.close_connection = True
        except Exception as exc:
            self._status = 500
            # Escaped like the CLI's output: the text can quote evidence names (control and bidi characters).
            print(cli._printable(scrub(f"cdexp gui: {method} {raw}: {type(exc).__name__}: {exc}")),
                  file=sys.stderr)
            self._error(500, f"{type(exc).__name__}: {exc}", "internal")
        finally:
            self._record_reply()            # a reply that never reached its last bytes: the line is written here

    def _api(self, method, parts, query):
        app = self.app
        route = (method if method != "HEAD" else "GET", *parts)
        match route:
            case ("GET", "info"):
                from ..about import COMMIT as about_commit
                from ..about import as_json

                from .. import build

                return self._json(200, {"version": __version__, "commit": about_commit, "build": build.stamp(),
                                        "find_limit": FIND_LIMIT,
                                        "ls_limit": LS_LIMIT,
                                        "home": str(cli.home_dir()) if cli.home_dir() is not None else None, "about": as_json(), "features": FEATURES,
                                        "optional_readers": optional.readers()})
            case ("GET", "case"):
                # whether a case is open (cdexp case open, in a terminal): what this GUI does is recorded only then
                from .. import case

                return self._json(200, app.case_status())
            case ("POST", "case", "open"):
                return self._json(201, app.case_open(self._body()))
            case ("POST", "case", "close"):
                return self._json(200, app.case_close())
            case ("GET", "case", "recent"):
                # the case folders this GUI opened, newest first (paths only; the owner's decision of 2026-12-06)
                from . import settings

                return self._json(200, settings.recent_cases())
            case ("DELETE", "case", "recent"):
                from . import settings

                folder = query.get("dir", "")
                if not folder or len(folder) > settings.MAX_RECENT_PATH:
                    raise ApiError(400, "dir must be a case folder from the list", "bad_case")
                return self._json(200, settings.forget_case(folder))
            case ("POST", "case", "authority"):
                return self._json(200, app.case_authority(self._body()))
            case ("GET", "case", "verify"):
                return self._json(200, app.case_verify(query))
            case ("GET", "case", "report"):
                return self._json(200, app.case_report(query))
            case ("GET", "folders"):
                return self._json(200, app.folders(query))
            case ("POST", "folders"):
                return self._json(201, app.new_folder(self._body()))
            case ("POST", "case", "note"):
                return self._json(201, app.case_note(self._body()))
            case ("GET", "case", "notes"):
                return self._json(200, app.case_notes())
            case ("POST", "disks", name, "volumes", label, "bookmark"):
                return self._json(201, app.bookmark(name, label, self._body()))
            case ("GET", "limits"):
                # the limitations register of this build (standards item 6); caps=1 adds every reader's MAX_* bound
                from .. import limits

                return self._json(200, limits.register(with_caps=query.get("caps", "") in ("1", "true")))
            case ("GET", "validation"):
                # each function's requirements and their tests (standards item 7); running them is the CLI's
                from .. import validation

                return self._json(200, validation.published())
            case ("GET", "hashsets"):
                # the registered hash sets for the hashset analysis: names and kinds, never their paths
                from .. import hashset

                try:
                    sets = hashset.registry(cli.CONFIG)
                except hashset.HashSetError:
                    raise ApiError(500, "the hash set registry could not be read", "internal") from None
                return self._json(200, [{"name": n, "kind": v["kind"]} for n, v in sorted(sets.items())])
            case ("GET", "disks"):
                return self._json(200, app.list_disks())
            case ("POST", "disks"):
                return self._json(201, app.add_disk(self._body()))
            case ("GET", "disks", name):
                return self._json(200, app.disk_info(name, refresh=query.get("refresh", "0") not in ("", "0")))
            case ("GET", "disks", name, "source"):
                return self._json(200, {"source_changed": app.library.source_changed(name)})
            case ("DELETE", "disks", name):
                return self._json(200, app.remove_disk(name))
            case ("POST", "disks", name, "volumes", label, "unlock"):
                return self._json(200, app.unlock(name, label, self._body()))
            case ("POST", "disks", name, "unlock-image"):
                return self._json(200, app.unlock_image(name, self._body()))
            case ("POST", "disks", name, "volumes", label, "index"):
                return self._json(202, app.start_index(name, label, self._body()))
            case ("GET", "disks", name, "volumes", label, "ls"):
                rows, truncated, note, told = app.ls(name, label, query)
                return self._json(200, app.mark_known_bad(name, label, rows), {"X-Cdexp-Truncated": "1" if truncated else "0", **told,
                                              **_note_header(note)})
            case ("GET", "disks", name, "volumes", label, "entry"):
                return self._json(200, app.entry(name, label, query))
            case ("POST", "disks", name, "volumes", label, "open-inner"):
                return self._json(201, app.open_inner(name, label, self._body()))
            case ("GET", "disks", name, "volumes", label, "zone"):
                return self._json(200, app.zone(name, label))
            case ("GET", "disks", name, "volumes", label, "encoding"):
                return self._json(200, app.encoding(name, label))
            case ("POST", "disks", name, "encoding"):
                return self._json(200, app.set_encoding(name, self._body()))
            case ("POST", "disks", name, "zone"):
                return self._json(200, app.set_zone(name, self._body()))
            case ("GET", "disks", name, "volumes", label, "diff-root"):
                return self._json(200, app.diff_root(name, label, query))
            case ("GET", "disks", name, "volumes", label, "metadata"):
                return self._json(200, app.volume_metadata(name, label))
            case ("GET", "disks", name, "volumes", label, "timezone"):
                return self._json(200, app.timezone(name, label))
            case ("GET", "disks", name, "volumes", label, ("accounts" | "network" | "system" | "usb") as view):
                return self._json(200, app.windows_view(name, label, view, query))
            case ("GET", "disks", name, "volumes", label, "registry"):
                return self._json(200, app.registry_key(name, label, query))
            case ("GET", "disks", name, "volumes", label, "find"):
                told: dict = {}
                rows, truncated = app.find(name, label, query, told)
                note = " ".join(filter(None, [app.unread_under(name, label, query.get("under")), told.get("note")])) \
                    or None
                return self._json(200, app.mark_known_bad(name, label, rows), {"X-Cdexp-Truncated": "1" if truncated else "0",
                                              "X-Cdexp-Unread": "1" if app.unread_under(name, label,
                                                                                         query.get("under")) else "0",
                                              **({"X-Cdexp-Index-Build": told["index_build"]} if told.get("index_build") else {}),
                                              **_note_header(note)})
            case ("POST", "disks", name, "volumes", label, "download-ticket"):
                return self._json(201, app.issue_ticket(name, label, self._body()))
            case ("GET", "disks", name, "volumes", label, "download"):
                return self._download(name, label, query)
            case ("GET", "disks", name, "volumes", label, "view"):
                return self._view(name, label, query)
            case ("GET", "disks", name, "bytes"):
                return self._json(200, app.raw_bytes(name, query))
            case ("GET", "disks", name, "carve-plan"):
                return self._json(200, app.carve_plan(name, query))
            case ("GET", "disks", name, "unread"):
                return self._json(200, app.unread(name, query))
            case ("POST", "disks", name, "raw-ticket"):
                return self._json(201, app.issue_raw_ticket(name, self._body()))
            case ("GET", "disks", name, "raw"):
                return self._raw_download(name, query)
            case ("POST", "disks", name, "volumes", label, "export"):
                return self._json(202, app.start_export(name, label, self._body()))
            case ("POST", "disks", name, "volumes", label, "analysis", kind):
                return self._json(202, app.analyses.start(name, label, kind, self._body()))
            case ("POST", "disks", name, "analysis", kind):
                return self._json(202, app.analyses.start(name, None, kind, self._body()))
            case ("GET", "collect-targets"):
                from .. import targets

                return self._json(200, [{"name": name, "description": target["description"],
                                         "patterns": target["patterns"],
                                         "groups": targets.groups_of(target["patterns"]),
                                         "default_for": sorted(fs for fs, names in targets.DEFAULTS.items()
                                                               if name in names)}
                                        for name, target in targets.TARGETS.items()])
            case ("GET", "jobs", job_id, "result"):
                return self._json(200, app.analyses.page(job_id, query))
            case ("POST", "jobs", job_id, "result-ticket"):
                return self._json(201, app.analyses.issue_ticket(job_id, self._body()))
            case ("GET", "jobs", job_id, "result", "provenance"):
                # NAME.provenance.json for a result downloaded in `format` (the CLI's OUTPUT.provenance.json)
                return self._json(200, self.app.analyses.provenance(job_id, query.get("format", "csv"),
                                                                    query.get("bom") == "1"))
            case ("GET", "jobs", job_id, "carved"):
                return self._carved(job_id, query)
            case ("GET", "jobs", job_id, "result", "download"):
                return self._result_download(job_id, query)
            case ("POST", "disks", name, "locate"):
                from .. import placement

                if name not in cli._load_sources():
                    raise ApiError(404, f"unknown disk {name!r}", "no_disk")
                return self._json(200, _scrubbed(_azure_call(lambda: placement.locate(name))))
            case ("POST", "disks", name, "place"):
                from .. import placement

                resource_id = self._body().get("resource_id")
                if not isinstance(resource_id, str):
                    raise ApiError(400, "resource_id is required", "bad_request")
                return self._json(200, _scrubbed(_azure_call(lambda: placement.place(name, resource_id.strip()))))
            case ("GET", "azure", "tenants"):
                def tenants():
                    from .. import placement

                    azure = _azure_module()
                    placement.remember_accounts(azure.accounts())
                    return azure.tenants()
                return self._json(200, _azure_call(tenants))
            case ("GET", "azure", "storage-accounts"):
                return self._json(200, _azure_call(lambda: _azure_module().storage_accounts(_subscription(query))))
            case ("GET", "azure", "containers"):
                account = _storage_name(query, "account")
                return self._json(200, _azure_call(lambda: _azure_module().containers(
                    _subscription(query), account, app.held_key(account))))
            case ("GET", "azure", "blobs"):
                account = _storage_name(query, "account")
                return self._json(200, _azure_call(lambda: _azure_module().blobs(
                    _subscription(query), account, _storage_name(query, "container"), app.held_key(account))))
            case ("GET", "azure", "storage-keys"):
                return self._json(200, app.held_keys()[0])
            case ("POST", "azure", "storage-key"):
                return self._json(200, app.take_storage_key(self._body()))
            case ("DELETE", "azure", "storage-key", account):
                app.forget_key(account)
                return self._json(200, {"forgotten": account})
            case ("GET", "azure", "subscriptions"):
                return self._json(200, _azure_call(lambda: [{"id": s["id"], "name": s["name"],
                                                             "isDefault": bool(s.get("isDefault"))}
                                                            for s in _azure_module().subscriptions()]))
            case ("GET", "azure", "resources"):
                subscription = query.get("subscription", "")
                if not re.fullmatch(r"[0-9a-fA-F-]{36}", subscription):
                    raise ApiError(400, "subscription must be a subscription ID", "bad_request")
                return self._json(200, _azure_call(lambda: cli.azure_resources(subscription)))
            case ("GET", "azure", "opened"):
                return self._json(200, cli._azure_state())
            case ("POST", "azure", "open"):
                return self._json(202, app.azure_open(self._body()))
            case ("POST", "azure", "opened", name, "renew"):
                body = self._body()
                opened = cli._azure_state().get(name, {})
                blob = opened.get("blob")
                # The held key renews only what was signed with it; a user delegation SAS stays one.
                held = app.held_key(blob["account"]) if blob and opened.get("signed_with") == "secondary key" else None
                renewed = _azure_call(lambda: {"expires": cli.azure_renew(
                    name, _duration(body.get("duration", "4h")), lambda *_: None, key=held)["expires"]})
                # the open disk reads with the new SAS from the next request: it kept the old one, which may have
                # expired, until the page refreshed the disk (the engineering review's D-811). A job reading it keeps
                # its own until it ends, as a refresh does.
                app.refresh_disk(name)
                return self._json(200, renewed)
            case ("POST", "azure", "opened", name, "preserve"):
                return self._json(202, app.azure_preserve(name, self._body()))
            case ("POST", "azure", "opened", name, "close"):
                body = self._body()
                entry = cli._azure_state().get(name)
                if entry is None:
                    raise ApiError(404, f"{name!r} was not opened with azure open", "not_found")
                if body.get("delete_snapshot") and not cli._created_by_us(entry):
                    raise ApiError(409, "refusing to delete a snapshot Cloud Disk Explorer did not create", "not_ours")
                _azure_call(lambda: cli.azure_close(name, bool(body.get("delete_snapshot")), lambda *_: None))
                app.library.forget(name)
                return self._json(200, {"closed": name})
            case ("GET", "gcp", "projects"):
                from .. import gcp

                return self._json(200, _gcp_call(lambda: {"projects": gcp.projects(),
                                                          "default": gcp.default_project()}))
            case ("GET", "gcp", "resources"):
                project, _ = _gcp_where(query)
                from .. import gcp

                def listing():
                    where = project or gcp.default_project()
                    if not where:
                        raise SystemExit("no project: choose one, or `gcloud config set project ID`")
                    return {"project": where, "resources": gcp.resources(where)}
                return self._json(200, _gcp_call(listing))
            case ("GET", "gcp", "leftovers"):
                project, _ = _gcp_where(query)
                from .. import gcp

                return self._json(200, _gcp_call(lambda: gcp.leftover_disks(cli._gcp_project(project))))
            case ("POST", "gcp", "cleanup"):
                project, _ = _gcp_where(self._body())
                deleted = _gcp_call(lambda: cli.gcp_cleanup(cli._gcp_project(project), lambda *_: None,
                                                             wait=GCP_CLEANUP_WAIT))
                for name in list(app.library._disks):
                    if name not in cli._load_sources():
                        app.library.forget(name)
                return self._json(200, {"deleted": deleted})
            case ("GET", "gcp", "opened"):
                return self._json(200, cli._gcp_state())
            case ("POST", "gcp", "open"):
                return self._json(202, app.gcp_open(self._body()))
            case ("POST", "gcp", "opened", name, "close"):
                return self._json(202, app.gcp_close(name, self._body()))
            case ("POST", "gcp", "opened", name, "preserve"):
                return self._json(202, app.gcp_preserve(name, self._body()))
            case ("GET", "aws", "profiles"):
                return self._json(200, {"profiles": _aws_profiles(), "default": os.environ.get("AWS_PROFILE")})
            case ("GET", "aws", "identity"):
                region, profile = _aws_where(query)
                from .. import aws

                return self._json(200, _aws_call(lambda: aws.identity(profile, region)))
            case ("GET", "aws", "resources"):
                region, profile = _aws_where(query)
                from .. import aws

                def listing():
                    where = aws.session_region(region, profile)
                    return {"region": where, "resources": aws.resources(where, profile)}
                return self._json(200, _aws_call(listing))
            case ("GET", "aws", "opened"):
                return self._json(200, cli._aws_state())
            case ("POST", "aws", "open"):
                return self._json(202, app.aws_open(self._body()))
            case ("POST", "aws", "opened", name, "preserve"):
                return self._json(202, app.aws_preserve(name, self._body()))
            case ("POST", "aws", "opened", name, "close"):
                body = self._body()
                entry = cli._aws_state().get(name)
                if entry is None:
                    raise ApiError(404, f"{name!r} was not opened with aws open", "not_found")
                if body.get("delete_snapshot") and not entry.get("created_by_cdexp"):
                    raise ApiError(409, "refusing to delete a snapshot Cloud Disk Explorer did not create", "not_ours")
                _aws_call(lambda: cli.aws_close(name, bool(body.get("delete_snapshot")), lambda *_: None))
                app.library.forget(name)
                return self._json(200, {"closed": name})
            case ("GET", "cache"):
                from .. import cachefolders

                return self._json(200, {"cache": str(cli.CACHE), "states": cachefolders.totals(cachefolders.survey(cli.CACHE))})
            case ("POST", "cache", "clear"):
                from .. import cachefolders

                state = self._body().get("state")
                if state not in cachefolders.CLEARED:
                    raise ApiError(400, f"state must be one of {', '.join(cachefolders.CLEARED)}", "bad_request")
                rows = [row for row in cachefolders.survey(cli.CACHE) if row["state"] == state]
                gone, left = cachefolders.clear(cli.CACHE, rows)
                return self._json(200, {"deleted": len(gone), "deleted_bytes": sum(row["bytes"] for row in gone), "left": len(left),
                                        "leftovers": len(cachefolders.leftovers(cli.CACHE)),
                                        "states": cachefolders.totals(cachefolders.survey(cli.CACHE))})
            case ("GET", "settings"):
                from . import settings

                return self._json(200, settings.load())
            case ("POST", "settings"):
                from . import settings

                try:
                    return self._json(200, settings.save(self._body()))
                except ValueError as exc:
                    raise ApiError(400, str(exc), "bad_request") from None
            case ("GET", "jobs"):
                return self._json(200, app.jobs.list())
            case ("DELETE", "jobs"):
                before = {job["id"] for job in app.jobs.list()}
                app.jobs.clear_finished()
                app.analyses.forget(before - {job["id"] for job in app.jobs.list()})
                return self._json(200, app.jobs.list())
            case ("POST", "jobs", job_id, "cancel"):
                job = app.jobs.get(job_id)
                job.cancel_requested.set()
                return self._json(200, job.to_json())
        raise ApiError(404, "no such API endpoint", "no_route")

    def _view(self, name, label, query):
        """A file's contents for the GUI's viewer (feature file-viewer; the owner's choices, 2026-12-18): its first
        bytes up to the viewer's cap (the setting viewer_max_bytes, 1 to 100 MiB), recorded in an open case as "GET
        view". A file over 100 MiB is refused (413 too_large_to_view): it is downloaded instead. The bytes go as a
        download's do, with what the viewer needs to say beside them: X-Cdexp-Size, X-Cdexp-View-Cap and
        X-Cdexp-View-Cut ("1" when the file is longer than the cap). The browser shows them; nothing in them runs.
        A file whose archive is cut short inside it is shown as far as it goes, with X-Cdexp-Cut-Short."""
        from . import settings

        if query.get("variant") or "ticket" in query:
            raise ApiError(400, "view shows a file's contents: no variant, and no ticket", "bad_request")
        if any(query.get(k, "") != "" for k in ("offset", "length", "tail")):
            raise ApiError(400, "view reads from a file's start, up to the viewer's cap", "bad_request")
        cap = settings.load()["viewer_max_bytes"]
        stream = query.get("stream", "")
        state, entry, stream = self.app.downloadable(name, label, query.get("path", ""), query.get("ref"), stream, "",
                                                     query.get("deleted") == "1")
        size = (entry_json(entry)["streams"].get(stream) if stream else entry["size"]) or 0
        if size > settings.VIEWER_MAX:
            raise ApiError(413, f"{entry['path']} is {size} bytes, more than the viewer shows "
                                f"({settings.VIEWER_MAX} bytes): download it instead", "too_large_to_view")
        shown = _Query(query)
        shown.lists = getattr(query, "lists", {})
        shown.update(offset="0", length=str(cap))
        self._view_headers = {"X-Cdexp-Size": str(size), "X-Cdexp-View-Cap": str(cap),
                              "X-Cdexp-View-Cut": "1" if size > cap else "0"}
        try:
            return self._download(name, label, shown)
        finally:
            self._view_headers = None

    def _download(self, name, label, query):
        from .. import files

        if "ticket" in query:  # the ticket alone decides what is downloaded
            path, ref, stream, variant, deleted = self.app.redeem_ticket(query["ticket"], name, label,
                                                                consume=self.command != "HEAD")
            self._authenticated = True
            self._redeemed = {"path": path, "ref": ref, "stream": stream, "variant": variant, "deleted": deleted,
                              "by": "ticket"}
            self._record_begin(self.command, self._parts, query)
        else:  # header-authenticated (scripts, tests)
            path, ref, stream = query.get("path", ""), query.get("ref"), query.get("stream", "")
            variant = query.get("variant", "")
            deleted = query.get("deleted") == "1"
            confirm = query.get("confirm_known_bad") == "1"
        # a ticket holds the resolved entry's path, ref and deleted flag; a direct request may say its row was deleted
        state, entry, stream = self.app.downloadable(name, label, path, ref, stream, variant, deleted)
        if "ticket" not in query:       # a ticket's file was asked about when it was issued
            self.app.refuse_known_bad(name, label, entry["path"], confirm)
        start, length = self._range(query, entry, stream, variant)
        filename = (entry["name"] or "download") + (f"_{stream}" if stream else "") + (f".{variant}" if variant else "")
        fallback = re.sub(r'[^A-Za-z0-9._ -]', "_", filename)
        disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{_quoted(filename, safe='')}"
        size = entry_json(entry)["streams"][stream] if stream and variant != "ea" else None
        # What the entry is, beside its bytes: a symbolic link's download is its target's text, which a client took
        # for a file's contents without a second request (asked by the MCP server, 2026-11-12)
        told = {"X-Cdexp-Kind": str(entry["kind"]), **(getattr(self, "_view_headers", None) or {})}
        link = entry["link"] if "link" in entry.keys() else None      # (an entry decoded where it is may have none)
        if link:
            told["X-Cdexp-Link"] = _quoted(str(link)[:4000], safe="/")
            told["X-Cdexp-Link-Cut"] = "1" if len(str(link)) > 4000 else "0"     # said, not guessed by length
        with fs_locked(state):
            volume = state.open_volume()
            chunks = self._variant_chunks(volume, state, entry, size, stream, variant) if (start, length) == (0, None) \
                else files.stream(volume, state.disk_state.disk, entry, size=size, ads=stream, start=start,
                                  length=length)
            if variant == "slack":     # where the slack lies, as cat --slack says it: in a header beside the bytes
                data = b"".join(chunks)
                told["X-Cdexp-Slack"] = json.dumps(files.slack_layout(volume, entry, data, stream),
                                                   separators=(",", ":"))
                chunks = iter([data])
            look = None
            if variant in ("", "raw", "dir-data", "before-recall"):
                look = neverread.Look(volume, state.disk_state.disk, entry, stream, size,
                                      files.DATA_ATTRIBUTE if variant == "dir-data" else None, start, length,
                                      variant == "raw", variant == "before-recall")
                chunks = look.over(chunks)
                if variant != "dir-data" and (how := files.encryption(volume, entry, stream)):
                    told["X-Cdexp-Encrypted"] = how         # the bytes are ciphertext
            cut = files.cut_short(entry)
            if cut:                 # an archive's member that the archive ends inside
                told["X-Cdexp-Cut-Short"] = _quoted(cut, safe=" (),:")
                if getattr(self, "_view_headers", None):
                    # the viewer says so; a download is broken off there instead
                    chunks = _up_to_the_cut(chunks, lambda: vars(self).update(_cut_sent=True, _not_whole=cut))
            try:
                first = next(chunks, b"")
                if look is not None and (look.pending or getattr(volume, "fs_type", None) == "btrfs"):
                    # only reading it tells: a small file is, before its headers
                    first, chunks = _ahead(first, chunks, READ_AHEAD)
            except Exception as exc:
                note = self._reused_note(state, volume, entry)
                raise ApiError(502, f"cannot read {entry['path']}: {scrub(exc)}" + (f"; {note}" if note else ""),
                               "read_failed") from None
            recovery = files.deleted_clusters(volume, entry, stream, variant)
            if recovery is not None:        # a deleted file's bytes may be a later file's: said beside them
                told["X-Cdexp-Recovery"] = recovery if isinstance(recovery, str) else "{} {}".format(*recovery)
                self._not_whole = files.overwritten(recovery, "download")
                if (start, length) == (0, None) and (blank := self._only_zeros(volume, entry, stream, variant, first,
                                                                               recovery, size)):
                    told["X-Cdexp-Only-Zeros"] = blank
            try:
                second = files.second_fat(volume, entry)
            except (files.ContentsUnavailable, OSError, ValueError):
                second = None
            if second:              # a FAT file whose cluster chain rests on the second FAT
                told["X-Cdexp-Second-Fat"] = "{} {}".format(*second)
            elif passed := files.place_damage_said(volume, entry):      # a damaged MFT record, XFS inode, Btrfs tree block or JFFS2 node
                told["X-Cdexp-Damage-Passed"] = _quoted(passed, safe=" (),:'")
            if wrong := files.data_errors_said(volume, entry):      # a floppy's sectors whose checksum was wrong
                told["X-Cdexp-Data-Errors"] = _quoted(wrong, safe=" (),:'")
            if look is not None and look.gap:       # sectors the acquisition could not read: not the evidence's
                told["X-Cdexp-Never-Read"] = _quoted(look.gap.said(), safe=" (),:'")
                self._not_whole = "; ".join(filter(None, [self._not_whole, look.gap.said()]))
            elif look is not None and look.pending:        # sent before it is all read
                told["X-Cdexp-Never-Read"] = _quoted(neverread.NOT_KNOWN, safe=" (),:'")
                chunks = self._told_at_the_end(chunks, look)
            if getattr(volume, "fs_type", None) == "btrfs":     # what the header above says is of what was read ahead
                self._at_the_end = lambda: self._damage_at_the_end(state, volume, entry)
        if getattr(self, "_view_headers", None) and not stream:
            # what the viewer's first bytes say the file is, where cdexp opens it inside: Open inside is offered by
            # content, not only by a name (a renamed archive or image)
            from .. import inner

            told["X-Cdexp-Openable"] = _quoted(inner.openable_as(first) or "", safe=" ()")
        # Sent with the volume's lock released, each later chunk read with it held: the lock was held while every
        # chunk was written, so a slow or stalled client (up to REQUEST_SECONDS) held up every other request that
        # needs the volume (the engineering review's D-814). No Content-Length, so a file whose recorded size is
        # wrong is never padded or cut short.
        self._stream("application/octet-stream", {"Content-Disposition": disposition,
                                                  "Cache-Control": "no-store", **told}, first,
                     _read_under(state.fs_lock, chunks))

    def _damage_at_the_end(self, state, volume, entry):
        """What the record's line says of the damage found while a file was read, whether or not all of it was sent."""
        with state.fs_lock:             # it reads the volume
            self._damage_passed = files.place_damage_said(volume, entry)

    def _told_at_the_end(self, chunks, look):
        """The chunks, and then what the record's line says of sectors the acquisition could not read."""
        try:
            yield from chunks
        finally:
            if look.gap:
                self._not_whole = "; ".join(filter(None, [self._not_whole, look.gap.said()]))

    @staticmethod
    def _only_zeros(volume, entry, stream, variant, first, recovery, size) -> str | None:
        """What the headers can say of a deleted file that reads as zeros, when only its `first` piece has been read: "whole",
        or "first N" where there is more of it."""
        from .. import onlyzeros

        zeros = onlyzeros.of_entry(volume, entry, stream, variant)
        if zeros is None:
            return None
        zeros.take(first)
        if not onlyzeros.all_zeros(zeros, recovery):
            return None
        return "whole" if len(first) >= ((size if stream else entry["size"]) or 0) else f"first {len(first)}"

    @staticmethod
    def _reused_note(state, volume, entry) -> str | None:
        """A deleted FAT or exFAT file whose clusters are in use again: which live files hold them now (cli.reused_note;
        the cdexp MCP server's round 12, hash_files). Called with fs_lock held; index_lock is taken after it."""
        try:
            with state.index_lock:
                return cli.reused_note(SimpleNamespace(volume=volume, index=state.require_index()), entry)
        except Exception:
            return None

    @staticmethod
    def _range(query, entry, stream, variant) -> tuple[int, int | None]:
        """`offset` and `length`, or `tail`: a range of the file, read from there (the whole file without them)."""
        from .. import rawread

        given = {k: query[k] for k in ("offset", "length", "tail") if query.get(k, "") != ""}
        if not given:
            return 0, None
        if variant:
            raise ApiError(400, "offset, length and tail read a file's contents, not a variant", "bad_request")
        if "tail" in given and len(given) > 1:
            raise ApiError(400, "tail cannot be used with offset or length", "bad_request")
        try:
            numbers = {k: rawread.parse_number(v, k) for k, v in given.items()}
        except ValueError as exc:
            raise ApiError(400, str(exc), "bad_request") from None
        size = (entry_json(entry)["streams"].get(stream) if stream else entry["size"]) or 0
        if "tail" in numbers:
            return max(0, size - numbers["tail"]), numbers["tail"]
        return numbers.get("offset", 0), numbers.get("length")

    def _raw_download(self, name, query):
        """Raw bytes of the disk or a volume at an offset, by a single-use ticket or with the session token. A long
        read waits out a short outage of the disk's source, within blob.RAW_PATIENCE (under the cdexp MCP server's
        600 s read timeout), before the download is cut (its round r1110: search_bytes over a whole disk cut off)."""
        from .. import blob

        with waiting_on(name) as waits, blob.FAILED_REQUESTS.counted(patient=True, budget=blob.RAW_PATIENCE,
                                                                      waiting=waits):
            self._raw_download_in(name, query)

    def _raw_download_in(self, name, query):
        if "ticket" in query:   # the ticket alone decides what is read
            label, offset, length = self.app.redeem_raw_ticket(query["ticket"], name, consume=self.command != "HEAD")
            self._authenticated = True
            self._redeemed = {"volume": label, "offset": offset, "length": length, "by": "ticket"}
            self._record_begin(self.command, self._parts, query)
        else:
            label, offset, length = self.app.raw_range(name, query)
        pieces, _ = self.app.raw_chunks(name, label, offset, length)
        filename = re.sub(r"[^A-Za-z0-9._-]", "_", f"{name}-{label or 'disk'}-{offset}-{length}.bin")
        try:
            first = next(pieces, b"")
        except ApiError:
            raise
        except Exception as exc:
            raise ApiError(502, f"cannot read {name!r}: {scrub(exc)}", "read_failed") from None
        self._stream("application/octet-stream", {"Content-Disposition": f'attachment; filename="{filename}"',
                                                  "Cache-Control": "no-store"}, first, pieces)

    def _variant_chunks(self, volume, state, entry, size, stream, variant):
        """The bytes `cdexp cat` writes: the file, or with --slack, --record-slack, --raw, --before-recall or --ea."""
        if variant == "ea":     # one extended attribute's whole value (an entry's stop at 4 KiB)
            from .. import xattrs

            ref = xattrs.inode_of(volume, entry)
            if volume.fs_type not in ("ntfs", *xattrs.READ_ON) or ref is None:
                raise ApiError(400, "extended attributes are read on NTFS, ext, XFS, Btrfs, F2FS and EROFS only (macOS's are streams)", "bad_request")
            if volume.fs_type != "ntfs":
                try:
                    return iter([xattrs.value_of(volume, ref, stream)[0]])
                except xattrs.NoAttribute as exc:
                    raise ApiError(404, f"{entry['path']} has no extended attribute {stream!r} (it has: {exc})", "no_stream") from None
                except ValueError as exc:
                    raise ApiError(422, f"{entry['path']}: {stream}: {exc}", "unreadable") from None
            from ..ntfsmeta import read_eas

            eas = read_eas(volume.fs, entry["ref"])[0] if '"ea"' in (entry["ntfs"] or "") else []
            found = [ea for ea in eas if ea["name"] == stream] or \
                [ea for ea in eas if ea["name"].upper() == stream.upper()]
            if not found:
                raise ApiError(404, f"{entry['path']} has no extended attribute {stream!r}", "no_stream")
            return iter([found[0]["value"]])
        if variant == "record-slack":
            if volume.fs_type != "ntfs" or entry["ref"] is None:
                raise ApiError(400, "record slack exists only for NTFS MFT records", "bad_request")
            from ..ntfsmeta import record_slack

            return iter([record_slack(volume.fs, entry["ref"])])
        if variant == "dir-data":  # `cat DIR::$DATA`: a directory's unnamed $DATA attribute
            if '"dir_data"' not in (entry["ntfs"] or ""):
                raise ApiError(404, f"{entry['path']} has no unnamed $DATA attribute", "no_stream")
            return files.stream(volume, state.disk_state.disk, entry, attr_type=files.DATA_ATTRIBUTE)
        if variant == "before-recall":  # a deduplicated file as the chunk store has it, before its last writes
            if stream:
                raise ApiError(400, "before-recall reads a file's main contents", "bad_request")
            return files.stream(volume, state.disk_state.disk, entry, before_recall=True)
        if variant == "slack":
            try:
                return iter([files.slack(volume, entry, stream)])
            except ValueError as exc:
                raise ApiError(400, f"{entry['path']}: {exc}", "bad_request") from None
        return files.stream(volume, state.disk_state.disk, entry, size=size, ads=stream, raw=variant == "raw")

    def _carved(self, job_id, query):
        """A carved file's first bytes up to the viewer's cap, as _view gives a file's (Analyses.carved_file)."""
        from . import settings

        row, data = self.app.analyses.carved_file(job_id, query)
        disk = self.app.jobs.get(job_id).meta["disk"]
        self.app.refuse_known_bad_copy(disk, row["file"], row["sha256"], query.get("confirm_known_bad") == "1")
        self._redeemed = {"job": job_id, "row": query["row"], "file": row["file"], "file_sha256": row["sha256"]}
        cap = settings.load()["viewer_max_bytes"]
        self._stream("application/octet-stream", {
            "Content-Disposition": f'attachment; filename="{row["file"]}"', "Cache-Control": "no-store", "X-Cdexp-Size": str(len(data)),
            "X-Cdexp-View-Cap": str(cap), "X-Cdexp-View-Cut": "1" if len(data) > cap else "0"}, data[:cap], iter(()))

    def _result_download(self, job_id, query):
        if "ticket" not in query:
            raise ApiError(401, "a result download needs a ticket", "bad_ticket")
        stored, fmt, filename = self.app.analyses.redeem(job_id, query["ticket"], consume=self.command != "HEAD")
        self._authenticated = True
        self._redeemed = {"job": job_id, "format": fmt, "file": filename, "by": "ticket"}
        self._record_begin(self.command, self._parts, query)
        fallback = re.sub(r'[^A-Za-z0-9._ -]', "_", filename)
        disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{_quoted(filename, safe='')}"
        content_type = {"csv": "text/csv", "json": "application/json"}.get(fmt, "text/plain") + "; charset=utf-8"
        chunks = (chunk.encode("utf-8") for chunk in stored.result.render(fmt, stored.rows()))
        try:
            first = next(chunks, b"") if self.command != "HEAD" else b""
        except Exception as exc:
            raise ApiError(500, f"cannot write the result: {scrub(exc)}", "internal") from None
        if fmt == "csv" and query.get("bom") == "1" and self.command != "HEAD":
            first = CSV_BOM + first     # the Download button's CSV, for Excel (D-1001)
        self._stream(content_type, {"Content-Disposition": disposition, "Cache-Control": "no-store"}, first, chunks)

    def _stream(self, content_type, extra, first, chunks):
        """Send a 200 response of unknown length: `first`, then the rest of `chunks`.

        An error after the headers must not look like the end of the file (nor append an error
        response to it). An HTTP/1.1 client (every browser) gets a chunked body, which is complete only
        with its final empty chunk; on an error that chunk is never sent and the connection is reset,
        so the browser marks the download failed. An HTTP/1.0 client gets the bytes until the
        connection ends, and a reset instead of a normal close tells it the response is incomplete.
        """
        chunked = self.request_version == "HTTP/1.1"
        if chunked:
            self.protocol_version = "HTTP/1.1"  # the status line; Connection: close still ends the exchange
        self._headers(200, content_type, {**extra, "Connection": "close",
                                          **({"Transfer-Encoding": "chunked"} if chunked else {})})
        if self.command == "HEAD":
            return
        # What was sent, for the examination record's line (_record): its SHA-256 and size, and whether it ended
        # (complete False: the client went away or the read failed after the headers, so a copy is partial).
        digest, size, complete = bulkhash.sha256(), 0, False

        def sent() -> dict:
            if self._at_the_end is not None:
                self._at_the_end()
                self._at_the_end = None
            return {"sha256": digest.hexdigest(), "size": size, "complete": complete,
                    **({"not_whole": self._not_whole} if self._not_whole else {}),
                    **({"damage_passed": self._damage_passed} if self._damage_passed else {})}
        try:
            for data in itertools.chain([first], chunks):
                if data:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data) if chunked else data)
                    digest.update(data)
                    size += len(data)
            complete = not self._cut_sent
            if chunked:
                # every byte is sent; the line goes in the record before the chunk that tells the client so
                self._sent = sent()
                self._record_reply()
                self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            return  # the client went away
        except Exception as exc:
            print(cli._printable(scrub(f"cdexp gui: {self.command} {urlsplit(self.path).path}: download cut short: "
                                       f"{type(exc).__name__}: {exc}")), file=sys.stderr)
            if isinstance(exc, files.CutShort):
                self._not_whole = str(exc)
            self._abort()
            return
        finally:
            self._sent = sent()

    def _abort(self):
        """Reset the connection (RST, not FIN), so the client cannot take what it has as the whole response."""
        self.close_connection = True
        try:
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            self.connection.close()  # closes for real once the request's file objects are closed too
            self.rfile.close()
        except OSError:
            pass

    def _static(self, raw):
        path = unquote(raw).lstrip("/") or "index.html"
        root = STATIC.resolve()
        if "\x00" in path:
            # said before resolving: POSIX's resolve() raises on a NUL, Windows' does not and gives a path no file
            # has, so the shell would be served with a 200 (Windows ARM64's evening run of 3885abf2)
            body = b"cdexp gui: not a path\n"
            self._headers(400, "text/plain; charset=utf-8", length=len(body))
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        try:
            target = (STATIC / path).resolve()
            asset = target.is_relative_to(root) and target.is_file()
        except (ValueError, OSError):
            # a path no file system takes (a NUL in it): a 400, not a dropped connection, as this runs outside
            # _dispatch's own guard (the engineering review's D-802)
            body = b"cdexp gui: not a path\n"
            self._headers(400, "text/plain; charset=utf-8", length=len(body))
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        if not asset:
            target = root / "index.html"  # single-page app: unknown paths get the shell
            if not target.is_file():
                body = b"cdexp gui: the frontend is not built (see frontend/README.md)\n"
                self._headers(503, "text/plain; charset=utf-8", length=len(body))
                if self.command != "HEAD":                  # a HEAD's answer has no body (D-802)
                    self.wfile.write(body)
                return
        data = target.read_bytes()
        content_type = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or target.suffix in (".js", ".json", ".svg"):
            content_type = {".js": "text/javascript", ".json": "application/json",
                            ".svg": "image/svg+xml"}.get(target.suffix, content_type) + "; charset=utf-8"
        # immutable only for an asset itself served: the shell sent for a missing /assets/x.js is not one (D-802)
        cache = "public, max-age=31536000, immutable" if asset and "/assets/" in f"/{path}" else "no-store"
        self._headers(200, content_type, {"Cache-Control": cache, "Content-Security-Policy": CSP}, len(data))
        if self.command != "HEAD":
            self.wfile.write(data)


JS_MAX_INT = (1 << 53) - 1   # Number.MAX_SAFE_INTEGER


def _without(value, secrets: list[str]):
    """`value` with every secret taken out of its texts. Not out of the reply's bytes: a saved disk's URL that ended in ?2 took
    each 2 out of its numbers (the Windows x64 engineer, 2026-12-24)."""
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, "<redacted>")
        return value
    if isinstance(value, dict):
        return {_without(k, secrets): _without(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_without(v, secrets) for v in value]
    return value


def _js_exact(value):
    """`value` with every integer a browser cannot hold exactly sent as a decimal string. A macOS system volume's
    inode numbers are near 2^60 (and a merged Mac volume's Data entries carry a bit above that): as JSON numbers a
    browser rounds them, and the ref it sends back no longer names the entry. The server reads refs as text too."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return str(value) if not -JS_MAX_INT <= value <= JS_MAX_INT else value
    if isinstance(value, dict):
        return {k: _js_exact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_js_exact(v) for v in value]
    return value


HEADER_SECONDS = 10         # a request's headers must arrive whole within this, or the connection is closed
IDLE_SECONDS = 30           # how long a connection that had an answer may wait before it begins its next request
HEADER_POLL = 0.25          # the longest one wait for them: how soon a handler sees its deadline or a call to leave
MAX_HEAD = 256 << 10        # bytes read looking for the end of the headers (http.server refuses longer lines itself)


class _Requests:
    """What a connection's handler reads its requests from: `held`, the bytes that have come and no one has read, then the
    connection, one receive at a time (the connection's buffered reader would wait to fill the whole buffer asked for: a
    request body shorter than that, sent after its headers, was waited on until the client gave up). It is one for all
    requests of the connection: bytes that came with a request and are not its own are the next one's. `rest` is the
    connection's own reader, closed with this one so the socket under it is closed."""

    closed = False

    def __init__(self, connection, rest):
        self.connection, self.rest, self.held = connection, rest, b""

    def _take(self, n: int) -> bytes:
        taken, self.held = self.held[:n], self.held[n:]
        return taken

    def readline(self, limit: int) -> bytes:
        """A line of the headers. They are all held (Handler._read_head), so nothing is received for one."""
        end = self.held.find(b"\n", 0, limit)
        return self._take(limit if end < 0 else end + 1)

    def read(self, n: int) -> bytes:
        """`n` bytes, or fewer where the client has closed. A wait that ends in an error loses none that came."""
        parts, size = [self.held], len(self.held)
        try:
            while size < n and (piece := self.connection.recv(min(65536, n - size))):
                parts.append(piece)
                size += len(piece)
        finally:
            self.held = b"".join(parts)
        return self._take(n)

    def close(self) -> None:
        self.closed = True
        self.rest.close()           # left open, the socket under it is never closed


REQUEST_SECONDS = 600       # after them: a socket operation of the request and its answer
MAX_CONNECTIONS = 64        # connections served at once (the GUI's page uses a handful, an API client a few)
# Handler threads alive at most, those asked to leave included: an evicted connection's thread lives on until it sees
# the call (HEADER_POLL), so a flood of idle connections, each evicting another, kept them all alive (1,000 threads
# for 1,000 connections opened in 0.08 s; measured 2026-12-05, the review of F3's note on sustained churn)
THREADS_PER_PLACE = 2        # so at most 2 * MAX_CONNECTIONS handler threads


class BoundedServer(ThreadingHTTPServer):
    """The GUI's server, serving at most MAX_CONNECTIONS connections at once, so connections that send nothing cannot
    use up the process's threads. When one more comes at the cap, the connection that has waited longest without
    sending its headers (one between two requests too) is asked to leave, and does within HEADER_POLL: connections
    that say nothing cannot keep a real request out (the commit security review of the first version, which closed the newcomer). Only when every
    connection is a request being answered is the newcomer closed. A client that goes away, or is closed for
    sending no headers in time, is not a fault to print."""

    # connections the system holds for the server before it takes them: socketserver's 5 made a burst of more than
    # about six (a browser loading the page, an API client beside it) wait a second on Linux for the kernel to try
    # again, before any of this server's own limits was reached (the Linux ARM64 run of the first version)
    request_queue_size = 128

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._open = 0              # handler threads alive
        self._leaving = 0           # of them, those asked to leave: their places are as good as free
        self._open_lock = threading.Lock()
        self.refused = 0            # newcomers closed at the cap, every connection being a request in progress
        self.evicted = 0            # connections asked to leave at the cap, for sending no headers
        self._waiting: dict = {}    # connection -> when it began to wait for its headers (monotonic)
        self._asked: set = set()    # connections asked to leave
        self._closing = False       # the server is closed: connections that wait for a request end

    def waiting(self, connection, on: bool) -> None:
        with self._open_lock:
            if on:
                self._waiting[connection] = time.monotonic()
            else:
                self._waiting.pop(connection, None)
                if connection in self._asked:
                    self._asked.discard(connection)
                    self._leaving -= 1

    def asked_to_leave(self, connection) -> bool:
        return self._closing or connection in self._asked

    def server_close(self):
        self._closing = True
        super().server_close()

    def process_request(self, request, client_address):
        with self._open_lock:
            if self._open >= THREADS_PER_PLACE * MAX_CONNECTIONS:
                self.refused += 1               # the hard ceiling: those asked to leave have not yet gone
                self.shutdown_request(request)
                return
            if self._open - self._leaving >= MAX_CONNECTIONS:
                longest = min((c for c in self._waiting if c not in self._asked), key=self._waiting.get,
                              default=None)
                if longest is None:
                    self.refused += 1           # every connection is a request being answered
                    self.shutdown_request(request)
                    return
                self.evicted += 1
                self._asked.add(longest)        # its handler sees this within HEADER_POLL, and ends
                self._leaving += 1
            self._open += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._open_lock:
                self._open -= 1

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (TimeoutError, ConnectionError, BrokenPipeError)):
            return                  # expected: a client that left, or one closed at the header deadline
        super().handle_error(request, client_address)


def make_server(port: int = 0, app: App | None = None) -> tuple[ThreadingHTTPServer, App]:
    app = app or App()
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = BoundedServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    app.port = server.server_port
    return server, app


def session_url(app: App) -> str:
    return f"http://127.0.0.1:{app.port}/#token={app.token}"


def write_launch_file(app: App) -> Path:
    """A page that redirects to the session URL, readable only by this user.

    The browser is opened on this file rather than on the URL, so the token never appears in a
    process command line (which other local users can read).
    """
    directory = cli.CONFIG / "gui"
    private.mkdir(directory)
    directory.chmod(0o700)  # also tighten a directory that already existed
    path = directory / f"launch-{secrets.token_hex(8)}.html"
    target = json.dumps(session_url(app))
    page = ("<!doctype html><meta charset=utf-8><meta name=referrer content=no-referrer>"
            f"<title>Cloud Disk Explorer</title><script>location.replace({target});</script>"
            "<p>Opening Cloud Disk Explorer&hellip;</p>")
    fd = private.open_new(path, os.O_WRONLY | os.O_EXCL)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(page)
    return path


def _sequence_ref(state, query) -> tuple[str, object]:
    """(path, ref) of a request: "@SEGMENT-SEQUENCE" (NTFS) checked against the MFT record and turned into the row's
    own path and ref, so the route resolves it as any other (fs_lock before index_lock, as elsewhere)."""
    path, ref = query.get("path", "/"), query.get("ref")
    if ref is None and cli.REF_WITH_SEQUENCE.fullmatch(path or ""):
        with fs_locked(state), state.index_lock:
            row = resolve_entry(state.require_index(), path, None, state.open_volume())
        if row is None:
            raise ApiError(404, f"not found: {path}", "not_found")
        return row["path"], row["ref"]
    return path, ref


def launch_browser(app: App, opener=None, delete_after: float = LAUNCH_FILE_SECONDS) -> Path:
    """Open the browser via a private launch file, deleted after `delete_after` seconds."""
    if opener is None:
        import webbrowser

        opener = webbrowser.open
    path = write_launch_file(app)
    timer = threading.Timer(delete_after, path.unlink, kwargs={"missing_ok": True})
    timer.daemon = True
    timer.start()
    app.launch_files = [*getattr(app, "launch_files", []), path]
    opener(path.as_uri())
    return path


def _detach_stdin() -> int:
    """Take the parent's stdin pipe away from file descriptor 0 for the watcher alone, and put the null device there.

    A child cdexp starts while the GUI runs (git for the build stamp, bsdtar, PhotoRec, az, ...) inherits fd 0
    unless told otherwise. On Windows, a child probing an inherited pipe handle blocks while the watcher's read on
    that same pipe is pending: `git status` hung GET /api/info until the pipe closed (found on Windows 11 ARM64,
    2026-12-02). With the null device on fd 0 no child, library code's included, can inherit the pipe. The
    watcher's copy is not inheritable (os.dup). Returns that copy's descriptor."""
    watched = os.dup(0)
    null = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(null, 0)    # on Windows the C runtime also sets the process's standard input handle (SetStdHandle)
    finally:
        os.close(null)
    return watched


def _stop_at_stdin_eof(server, watched: int) -> None:
    """--exit-on-stdin-eof: a parent that holds our stdin open as a pipe stops us by closing it, or by dying, even
    by SIGKILL (macOS has no PR_SET_PDEATHSIG). Whatever is written to stdin is read and ignored. `watched` is the
    pipe's descriptor from _detach_stdin."""
    try:
        with open(watched, "rb", buffering=0) as pipe:
            while pipe.read(65536):
                pass
    except (OSError, ValueError):
        pass
    try:
        print("cdexp gui: stdin closed; stopping", file=sys.stderr, flush=True)
    except (OSError, ValueError):
        pass            # stderr was a pipe to that parent too, and nobody reads it any more
    server.shutdown()   # serve_forever returns and run() cleans up as after Ctrl+C


def run(args) -> None:
    server, app = make_server(args.port)
    if args.no_browser:
        # The user's own terminal: print the session URL to open by hand.
        print(f"cdexp gui running at {session_url(app)}", flush=True)
    else:
        print(f"cdexp gui running at http://127.0.0.1:{app.port}/ (opening your browser; "
              "use --no-browser to print a link instead)", flush=True)
        threading.Thread(target=launch_browser, args=(app,), daemon=True).start()
    print("Press Ctrl+C to stop.", file=sys.stderr, flush=True)
    if getattr(args, "exit_on_stdin_eof", False):
        threading.Thread(target=_stop_at_stdin_eof, args=(server, _detach_stdin()), name="cdexp-stdin-watch",
                         daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        app.analyses.close()
        app.library.close()
        for path in getattr(app, "launch_files", []):
            path.unlink(missing_ok=True)
