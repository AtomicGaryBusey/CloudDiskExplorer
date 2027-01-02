"""cdexp command line: browse and extract files from a remote (or local) disk image."""

from __future__ import annotations

import argparse
import contextlib
import base64
import contextvars
import csv
import errno
import hashlib
import json
import logging
import os
import re
import sys
import time
import weakref
import warnings
from stat import S_ISREG
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import account, awake, bounded, bulkhash, cachefolders
from . import ansi, desktopini, fatdeleted, files, nameencoding, private, sourcereads, textform, winpath
from .blob import RemoteError, as_opened_now, in_memory_only, kept_by_all_sources, recorded, scrub, sources_noted
from .disk import (AT_LABEL, UnlockError, VolumeLocked, describe_swap, detect_encryption, detect_filesystem,
                   encryption_left, encryption_of, find_detached_header, get_volume, holds_note, merged_data_label, no_volume_at, open_source, read_footer,
                   resolve_key, unlock, volumes, volumes_at, volumes_for)
from .index import IN_PART, build_index, gaps_said, meta_gaps, meta_try_again, open_index, other_kind, other_source, recorded_problems
from .names import EMOJI, shows_nothing, within
from .unread import NOT_HERE, answered, unanswered

APP_DIR = "clouddiskexplorer"
LEGACY_DIR = "azvhd"  # the folder name before the rename to Cloud Disk Explorer (2026-10-12)


def home_dir() -> Path | None:
    """The user's home folder, or None where there is none to find: on Windows a process started without
    USERPROFILE (a service, a scheduled task, a launcher that passes a minimal environment), for which Path.home()
    raises. cdexp started there stopped with a traceback even when both of its folders were named (Windows 11
    x64, 2026-12-03)."""
    try:
        return Path.home()
    except (RuntimeError, KeyError):
        return None


def _app_dir(kind: str, env: str) -> Path:
    """~/.config or ~/.cache folder, unless CDEXP_<env> (or the older AZVHD_<env>) names one."""
    from .winpath import root       # a deep folder on Windows: in the form that takes long paths below it

    for name in (f"CDEXP_{env}", f"AZVHD_{env}"):
        if os.environ.get(name):
            return root(os.environ[name])
    home = home_dir()
    if home is None:
        raise SystemExit(f"cdexp: this process has no home folder (on Windows: USERPROFILE is not set), so there "
                         f"is no default {kind} folder: name both folders with CDEXP_CONFIG and CDEXP_CACHE")
    return root(home / f".{kind}" / APP_DIR)


CACHE = _app_dir("cache", "CACHE")
CONFIG = _app_dir("config", "CONFIG")


def log(message: str) -> None:
    """A progress or status line on stderr. Messages carry names, labels and error text from the evidence
    (and from the libraries that read it), so the whole line is escaped here (_printable): no escape
    sequence, carriage return or line break from a disk reaches the terminal, even from a call site that
    forgot to escape its own values."""
    print(_printable(str(message)), file=sys.stderr, flush=True)


class _EscapedLog(logging.Handler):
    """Where the libraries' own log messages and Python warnings go (dissect logs what it could not parse, often
    with a name or string from the evidence): through log(), escaped and scrubbed like every other stderr line.
    Without it Python's last-resort handler prints them raw."""

    def emit(self, record):
        try:
            log(f"{record.levelname.lower()}: {record.name}: {scrub(record.getMessage())}")
        except Exception:
            self.handleError(record)


def _route_library_output() -> None:
    root = logging.getLogger()
    if not any(isinstance(h, _EscapedLog) for h in root.handlers):
        root.addHandler(_EscapedLog(logging.WARNING))
    warnings.showwarning = lambda message, category, filename, lineno, file=None, line=None: \
        log(f"warning: {category.__name__}: {scrub(str(message))}")


def _out(message: str = "") -> None:
    """A line of a listing on stdout (info, stat, the cloud listings: names and tags there come from the
    evidence or from the account under investigation), escaped like log() but keeping tabs."""
    print("\t".join(map(_printable, str(message).split("\t"))))


# -- sources ---------------------------------------------------------------------------------

def _sources_file() -> Path:
    return CONFIG / "sources.json"


def _load_sources() -> dict:
    return private.load(_sources_file())


# A saved disk's name: also a file name (sas/NAME for `azure open`), so no slashes, control characters, "." or "..".
DISK_NAME = re.compile(r"[^\x00-\x1f\x7f/\\]{1,100}")


def disk_name_problem(name: str) -> str | None:
    """Why `name` can't be saved as a disk name, or None."""
    if not DISK_NAME.fullmatch(name) or name in (".", ".."):
        return (f"{_printable(name)!r} can't be a disk name: use 1 to 100 characters, without slashes or control "
                f"characters, and not . or ..")
    return None


def check_disk_name(name: str) -> None:
    problem = disk_name_problem(name)
    if problem:
        raise SystemExit(problem)


def _created_by_us(entry: dict) -> bool:
    """Whether a recorded snapshot was made by this tool (records from before the rename say azvhd)."""
    return bool(entry.get("created_by_cdexp") or entry.get("created_by_azvhd"))


def migrate_legacy_dirs() -> None:
    """Move ~/.config/azvhd and ~/.cache/azvhd (the tool's earlier name) to the current folders, once.

    Saved sources that point at a SAS file ("@path") name the old folder, so they are rewritten too.
    Nothing happens when a folder was chosen with an environment variable or the new one exists.
    """
    home = home_dir()
    if home is None:
        return                      # no home: both folders were named, and there is no old one to look for
    for kind, current in (("config", CONFIG), ("cache", CACHE)):
        legacy = home / f".{kind}" / LEGACY_DIR
        if current == home / f".{kind}" / APP_DIR and not current.exists() and legacy.is_dir():
            legacy.rename(current)
            private.keep_private(current)       # on Windows: the access list the umask's 0700 gives elsewhere
            log(f"moved {legacy} to {current} (Cloud Disk Explorer's folder; the tool was called azvhd before)")
    if CONFIG != home / ".config" / APP_DIR:
        return
    old_prefix = f"@{home / '.config' / LEGACY_DIR}{os.sep}"
    renamed = {name: f"@{CONFIG}{os.sep}{value[len(old_prefix):]}"
               for name, value in _load_sources().items() if isinstance(value, str) and value.startswith(old_prefix)}
    if renamed:
        with private.changing(_sources_file()) as sources:
            sources.update(renamed)


def _keys_file(disk: str) -> Path:
    return CONFIG / "keys" / f"{hashlib.sha256(disk.encode()).hexdigest()[:16]}.json"


def _key_binding(disk: str) -> str | None:
    """What a disk name stands for, hashed: saved keys apply only while the name still names the same evidence.

    For a name opened with `azure open` it is the snapshot or blob (its SAS URL changes when renewed); for a Google
    Cloud reader, the snapshot (the reader VM changes when reopened); otherwise the source without its query (a SAS
    or token). None when the name resolves to nothing."""
    entry = _azure_state().get(disk) if _azure_state_file().exists() else None
    if entry:
        basis = "azure:" + (entry.get("snapshot") or json.dumps(entry.get("blob"), sort_keys=True))
    else:
        try:
            source = resolve_source(disk)
        except (SystemExit, OSError, ValueError):
            return None
        if source.startswith("gcp://"):
            from . import gcp

            try:
                project, _, _, device, snapshot = gcp.parse_full(source)
                if snapshot:
                    source = f"gcp-snapshot:{project}/{snapshot}/{device}"
            except gcp.GcpError:
                pass
        basis = _describe(source)
    return hashlib.sha256(basis.encode()).hexdigest()[:32]


_key_mismatch_told: set[str] = set()


def load_keys(disk: str) -> dict:
    """Unlock keys saved for a disk: {volume label: key} (see disk.unlock). Keys saved while the name stood for other
    evidence are not returned (files from before the binding was recorded still load)."""
    saved = private.load(_keys_file(disk))
    if not saved:
        return {}
    binding = saved.get("binding")
    if binding is not None and binding != _key_binding(disk):
        if disk not in _key_mismatch_told:
            _key_mismatch_told.add(disk)
            log(f"note: the keys saved for {disk!r} were saved for other evidence under that name; they are not used")
        return {}
    keys = {}
    for label, spec in saved.get("volumes", {}).items():
        key = {}
        for name, value in spec.items():
            if isinstance(value, dict) and "base64" in value:
                key[name] = base64.b64decode(value["base64"])
            elif name in ("bek", "keyfile") and isinstance(value, str):
                key[name] = base64.b64decode(value)  # files saved before typed values
            else:
                key[name] = value
        keys[label] = key
    return keys


def save_key(disk: str, label: str, key: dict) -> Path:
    """Save a verified key, readable only by this user (private.py). Bytes values are stored as {"base64": ...} so they round-trip."""
    path = _keys_file(disk)
    binding = _key_binding(disk)
    with private.changing(path) as saved:
        if saved.get("binding") not in (None, binding):
            saved.clear()             # keys of the evidence the name stood for before: not merged with these
        saved["disk"] = _describe(disk)  # never a raw SAS URL
        if binding is not None:
            saved["binding"] = binding
        saved.setdefault("volumes", {})[label] = {
            name: {"base64": base64.b64encode(value).decode()} if isinstance(value, bytes) else value
            for name, value in key.items()}
    return path


def resolve_source(name: str) -> str:
    """A saved name, "-" (read the URL from $CDEXP_URL), a URL, or a local path."""
    if name == "-":
        url = os.environ.get("CDEXP_URL")
        if not url:
            raise SystemExit("CDEXP_URL is not set")
        return url
    sources = _load_sources()
    if name in sources:
        value = sources[name]
        # "@/path" entries point at a file holding the URL, so a renewed SAS is picked up automatically.
        return private.read_text(value[1:]).strip() if value.startswith("@") else value
    if name.startswith(("http://", "https://", "ebs://", "gcp://", "md:", "zpool:", "ldm:", "vg:", "spaces:", "optical:", "chain:", "inner:", "parts:",
                        "parents:", "raw:", "snapshot:")) \
            or winpath.exists(name):
        return name
    raise SystemExit(f"unknown disk {name!r}; add it with `cdexp add {name} URL` or pass a URL/path")


def _image_password(keys: dict | None) -> str | None:
    from .applecrypt import IMAGE_LABEL

    return ((keys or {}).get(IMAGE_LABEL) or {}).get("password")


def _image_private_key(keys: dict | None) -> bytes | None:
    """An encrypted AFF4 container's certificate private key, saved by `cdexp unlock DISK -v image --keyfile`."""
    from .applecrypt import IMAGE_LABEL

    found = ((keys or {}).get(IMAGE_LABEL) or {}).get("keyfile")
    return found if isinstance(found, bytes) else None


def _decrypted(disk, password: str | None, private_key: bytes | None = None):
    """An encrypted Apple disk image (DMG or sparse image) as its decrypted data, opened by its password or (an image
    encrypted to a certificate) the certificate's private key; any other disk unchanged."""
    from . import applecrypt

    header = applecrypt.read_header(disk)
    if not applecrypt.is_encrypted(header):
        return disk
    if password is None and private_key is None:
        disk.close()
        raise applecrypt.ImageLocked(f"an encrypted Apple disk image ({applecrypt.describe_header(header)}): unlock "
                                     f"it with `cdexp unlock DISK -v {applecrypt.IMAGE_LABEL}`", header)
    try:
        return applecrypt.EncryptedImage(disk, applecrypt.AppleCipher(header, password, private_key))
    except applecrypt.AppleCryptError as exc:
        disk.close()
        raise SystemExit(f"encrypted Apple disk image: {exc}")


def _say_encrypted(inner, disk):
    """`inner`, read from the decrypted data `disk` of an encrypted image, describes itself as encrypted too."""
    from .applecrypt import EncryptedImage

    if inner is not disk and isinstance(disk, EncryptedImage):
        plain = inner.describe
        how = ", opened with a certificate's private key" if disk.cipher.opened_by == "certificate" else ""
        inner.describe = lambda: f"{plain()}, encrypted (AES-{disk.cipher.bits}{how})"
    return inner


def open_any(source: str, keys: dict | None = None):
    """Open a disk source (see _open_any); `main` closes it when the command ends, if the command did not."""
    with sources_noted() as noted, in_memory_only(source_urls(source)):
        disk = _open_any(source, keys)
    with contextlib.suppress(AttributeError):       # (a disk class with no room for it: its version is not known)
        disk.cdexp_sources = noted      # what an index records of its source (blob.source_version)
        kept_by_all_sources(disk, source, CACHE)
    sourcereads.using(disk)
    try:
        LEFT_OPEN.add(disk)
    except TypeError:                       # a disk class that takes no weak reference: left to the caller
        pass
    return disk


def _open_snapshot(source: str, keys: dict | None):
    """snapshot:ID#IMAGE: the image opened as it is anywhere else (its password, its backing files), then turned to
    the snapshot's own tables."""
    from . import qcow

    which, _, child = source[len("snapshot:"):].partition("#")
    if not which or not child:
        raise SystemExit("snapshot:ID#IMAGE: the ID or name of an internal snapshot (`cdexp info IMAGE` lists them), "
                         "then the qcow2 image")
    child = resolve_source(child)
    if child.startswith("snapshot:"):
        raise SystemExit("snapshot:ID#IMAGE: the image is already named as one of its snapshots")
    disk = _open_any(child, keys)
    try:
        if not isinstance(disk, qcow.QcowDisk):
            raise SystemExit("snapshot:ID#IMAGE: not a qcow2 image, whose internal snapshots these are")
        disk.at_snapshot(which)
    except (qcow.QcowError, SystemExit) as exc:
        disk.close()
        raise SystemExit(f"qcow2: {exc}" if isinstance(exc, qcow.QcowError) else str(exc)) from None
    except BaseException:
        disk.close()
        raise
    return disk


def _container_or_volume(disk, source: str, keys: dict | None, found: tuple):
    """`disk` starts with a disk image's first bytes and with a volume of its own (start.head_over_volume): the disk
    inside when it opens and holds something cdexp knows, else `disk` as it is, its first bytes being left from an
    earlier use. `info` says it either way."""
    from .blob import FAILED_REQUESTS

    name, under = found
    inner, failed_before = None, FAILED_REQUESTS.count
    try:
        inner = _open_any(source, keys, settled=True)
        known = False
        if not callable(getattr(inner, "describe", None)):
            why = "lead to nothing"             # its reader looked further than the magic, and it is none
        elif "floppy" in name:                  # these are read as far as they go: any start of one opens
            why = "would be all there is of so small an image"
        else:
            listed = volumes(inner)
            known = len(listed) > 1 or listed[0].fs_type or listed[0].tree or encryption_left(listed[0].fh)
            why = "open as a disk that holds nothing cdexp knows"
            if under.kind and listed[0].fs_type == under.kind:      # tables of zeros lead back to the disk itself
                known, why = False, "lead back to the volume here"
    except (SystemExit, Exception) as exc:
        gone = unanswered(exc)
        if gone is not None:        # the source did not answer: not a "no"
            raise gone
        known, why = False, f"do not open ({exc})"
    if known:
        disk.close()
        inner.cdexp_start = f"the file itself starts with a volume too ({under.what}): raw:PATH opens a local file as it is"
        return inner
    if inner is not None:
        inner.close()
    failed = FAILED_REQUESTS.count - failed_before
    if failed:      # a container reads its source itself, where unread.answered does not see it, and can call that a "no"
        disk.close()
        raise RemoteError(f"the disk starts with the first bytes of {name}, and {failed} read(s) from its source failed "
                          f"while that was opened, so it is not known whether it is one; run it again")
    disk.cdexp_start = f"the disk starts with the first bytes of {name} too, which {why}: read as the disk it is " \
                       f"({under.what}), those bytes most likely left from an earlier use of it"
    return disk


def _open_any(source: str, keys: dict | None = None, settled: bool = False):
    """Open a disk source: URL, image path, "spaces:A+B[#Space]" (a Storage Spaces virtual disk),
    "optical:DATA[+CUE|MDS][#TRACK]" (a raw CD image and its descriptor) or "chain:CHILD+PARENT[+...]" (a
    differencing VHD or VHDX chain, child first) or "inner:SOURCE#[VOLUME:]PATH" (a file inside another source,
    such as a VHD in a zip). VHDX, dynamic VHD and DMG files are opened as the disk inside. `keys` are the disk's
    saved keys (load_keys): an encrypted Apple disk image needs its password there, under "image"."""
    if source.startswith("raw:"):       # raw:PATH: the file's own bytes as the disk, whatever container they look like
        path = resolve_source(source[len("raw:"):])
        if not os.path.isfile(path):
            raise SystemExit("raw:PATH: a local image file (or a saved name for one), read as it is")
        return open_source(path, cache_dir=CACHE)
    if source.startswith("snapshot:"):  # snapshot:ID#IMAGE: a qcow2 image as it was at one of its internal snapshots
        return _open_snapshot(source, keys)
    password = _image_password(keys)
    private_key = _image_private_key(keys)
    search: list[str] = []
    if source.startswith("parents:"):   # parents:DIR[+DIR...]#CHILD: folders to look for its parents in too
        folders, sep, child = source[len("parents:"):].partition("#")
        search = [f for f in folders.split("+") if f]
        if not sep or not search or not child:
            raise SystemExit("parents:DIR[+DIR...]#CHILD: the folders (paths or URLs) to look for a differencing "
                             "disk's parents in, then the disk")
        source = resolve_source(child)
        if source.startswith(("snapshot:", "parents:", "chain:", "inner:", "parts:", "md:", "zpool:", "ldm:", "vg:", "spaces:", "optical:")):
            raise SystemExit("parents:DIR#CHILD: the child is a VHD, VHDX or VHD Set file or URL (or a saved name "
                             "for one)")
    from .archive.start import head_over_volume

    if source.startswith("inner:"):
        disk = _open_inner(source, whole_set=True)
        beneath = None if settled else head_over_volume(disk)
        if beneath:
            return _container_or_volume(disk, source, keys, beneath)
        try:
            inner = _open_container(disk, source, opener=_inner_parent_opener(source), password=password)
        except ContainerError as exc:
            disk.close()
            raise SystemExit(f"inner: {exc}")
        if inner is None:
            from . import aff, aff4, ewf, udif

            disk = _decrypted(disk, password, private_key)
            inner = _open_ad1(source, disk, password, private_key, nested=True)
            if inner is not None:
                pass                        # an AD1's files: its volume is the file list (archive/ad1fs.py)
            elif ewf.is_ewf(disk):
                inner = _open_ewf(source, disk, nested=True)
            elif aff.is_aff(disk):
                inner = _open_aff(source, disk)
            elif aff4.is_aff4(disk):
                inner = _open_aff4(source, disk, siblings=False, password=password, private_key=private_key)
            elif udif.is_udif(disk):
                try:
                    inner = udif.UdifDisk(disk)
                except udif.UdifError as exc:
                    disk.close()
                    raise SystemExit(f"DMG: {exc}")
            else:
                _say_no_trailer(disk, source)
        if inner is None:
            inner = _open_floppy(disk)
            if inner is disk:
                return disk
        container = inner.describe
        inner.describe = lambda: f"{container()}; {disk.describe()}"   # say where it came from too
        return inner
    if source.startswith("optical:"):
        from . import rawcd

        try:
            return rawcd.open_optical(source, resolve_source, open_source, cache_dir=CACHE)
        except rawcd.RawCdError as exc:
            raise SystemExit(f"optical: {exc}")
    if source.startswith("spaces:"):
        from . import spaces

        try:
            return spaces.open_space(source, resolve_source, _open_unwrapped, cache_dir=CACHE)
        except (spaces.SpacesError, ContainerError) as exc:
            raise SystemExit(f"storage spaces: {exc}")
    if source.startswith("md:"):
        from . import mdraid

        try:
            return mdraid.open_array(source, resolve_source, _open_unwrapped, cache_dir=CACHE)
        except (mdraid.MdError, ContainerError) as exc:
            raise SystemExit(f"md raid: {exc}")
    if source.startswith("zpool:"):
        from .zfs.volume import ZfsError, open_pool

        try:
            return open_pool(source, resolve_source, _open_unwrapped, cache_dir=CACHE)
        except (ZfsError, ContainerError) as exc:
            raise SystemExit(f"zfs pool: {exc}")
    if source.startswith("ldm:"):
        from . import ldm

        try:
            return ldm.open_volume(source, resolve_source, _open_unwrapped, cache_dir=CACHE)
        except (ldm.LdmError, ContainerError) as exc:
            raise SystemExit(f"dynamic disk: {exc}")
    if source.startswith("vg:"):
        from . import lvmvg

        try:
            return lvmvg.open_vg(source, resolve_source, _open_unwrapped, cache_dir=CACHE)
        except (lvmvg.LvmError, ContainerError) as exc:
            raise SystemExit(f"lvm: {exc}")
    from . import applesparse, parallels

    bundle, snapshot = parallels.split_selector(source)
    if parallels.is_hdd_bundle(bundle):   # a Parallels .hdd folder (BUNDLE#{GUID}: as it was at that snapshot)
        def dmg(path):   # an image made from a DMG reads it, found beside the bundle
            return open_any(path, keys)
        opener = parallels.local_opener(bundle) if not bundle.startswith(("http://", "https://")) else \
            _band_opener(bundle)
        try:
            return parallels.HddBundleDisk(bundle, opener, open_dmg=dmg, snapshot=snapshot)
        except parallels.ParallelsError as exc:
            raise SystemExit(f"Parallels disk: {exc}")
    if applesparse.is_sparse_bundle(source):   # a .sparsebundle folder, or its Info.plist (a path or URL)
        try:
            return applesparse.SparseBundleDisk(source, _band_opener(source), password=password,
                                                private_key=private_key)
        except applesparse.SparseError as exc:
            raise SystemExit(f"sparse bundle: {exc}")
    if source.startswith("chain:"):  # a differencing chain given explicitly: chain:CHILD+PARENT[+...]
        return _open_chain([resolve_source(part) for part in source[6:].split("+")])
    if source.startswith("parts:"):  # a split set given explicitly: parts:FIRST+SECOND[+...]
        disk = _open_parts([resolve_source(part) for part in source[6:].split("+")])
    elif _is_afd(source):           # an AFD: a folder of AFF files, file_000.aff, file_001.aff, ...
        return _open_afd(source)
    else:
        from .parts import discover, missing, next_name

        cloud = source.startswith(("ebs://", "gcp://"))
        found = discover(source, cache_dir=CACHE) if not cloud else None
        disk = _open_parts(found) if found else open_source(source, cache_dir=CACHE)
        lacking = missing(source, found) if not cloud else None
        if lacking:
            log(f"warning: {lacking}")
            disk.cdexp_incomplete = lacking
        elif not cloud:
            disk.cdexp_next_part = next_name(source, found)
        try:
            # tracked from here: a probe below that fails (a remote source's error on its first read) left this disk
            # open until garbage collection, its audit log and page store with it (the Windows x86 session,
            # 2026-12-03; on Windows the cache folder then cannot be removed). `main` closes it as the command ends.
            LEFT_OPEN.add(disk)
        except TypeError:
            pass
        beneath = None if settled else head_over_volume(disk)
        if beneath:
            return _container_or_volume(disk, source, keys, beneath)
        from . import ewf

        if not found and ewf.is_ewf(disk):   # an EnCase image: the disk is inside its segment files
            return _open_ewf(source, disk)
        from . import aff

        if not found and aff.is_aff(disk):   # an AFF image: the disk is in its pages
            return _open_aff(source, disk)
        from . import aff4

        if not found and aff4.is_aff4(disk):   # an AFF4 container (with the rest of a striped set beside it)
            return _open_aff4(source, disk, password=password, private_key=private_key)
        if not found:
            opened = _open_ad1(source, disk, password, private_key)
            if opened is not None:
                return opened               # an AD1's files: its volume is the file list (archive/ad1fs.py)
    from . import udif, vhdset

    if vhdset.is_vhd_set(disk):   # a Hyper-V VHD Set: the disk is in the .avhdx it names, beside it
        try:
            name = vhdset.current_file(disk)
            try:   # what the checkpoints are, for `info`; a damaged record does not stop the disk being read
                snapshots = vhdset.snapshots(disk)
            except vhdset.VhdSetError as exc:
                snapshots = str(exc)
        except vhdset.VhdSetError as exc:
            raise SystemExit(f"VHD Set: {exc}")
        finally:
            disk.close()
        from .parts import sibling

        try:
            inner = _open_parent(sibling(source, name), search=search)
        except ContainerError as exc:
            raise SystemExit(f"VHD Set: its current file {name}: {exc}")
        held = inner.describe
        count = "snapshots unreadable" if isinstance(snapshots, str) else \
            f"{len(snapshots)} snapshot{'' if len(snapshots) == 1 else 's'}"
        inner.describe = lambda: f"Hyper-V VHD Set, current file {name}, {count}; {held()}"
        inner.vhd_set_snapshots = snapshots
        return inner
    try:  # a VHDX or a dynamic/differencing VHD: the disk is inside, in blocks (partly in parents, if differencing)
        inner = _open_container(disk, source, opener=_parent_opener(source, search=search), search=search,
                                password=password)
    except ContainerError as exc:
        disk.close()
        raise SystemExit(str(exc))
    if inner is not None:
        return inner
    disk = _decrypted(disk, password, private_key)   # an encrypted DMG or sparse image: what is inside is one of the others
    reason = udif.encrypted_reason(disk)
    if reason:
        disk.close()
        raise SystemExit(f"DMG: {reason}")
    if applesparse.is_sparse_image(disk):   # a .sparseimage: the disk in bands, only those written stored
        try:
            return _say_encrypted(applesparse.SparseImageDisk(disk), disk)
        except applesparse.SparseError as exc:
            disk.close()
            raise SystemExit(f"sparse image: {exc}")
    if udif.is_udif(disk):  # an Apple disk image: the disk is inside, in (compressed) chunks
        count = udif.segment_count(disk)
        if count > 1 and not source.startswith("parts:") and getattr(disk, "boundaries", None) is None:
            # The first of a segmented image (hdiutil segment): its .dmgpart files are beside it.
            names = udif.segment_names(source, count)
            disk.close()
            if names is None:
                raise SystemExit(f"DMG: segment of a {count}-part image; open the first part (X.dmg), with its "
                                 f".dmgpart files beside it, or give them as parts:X.dmg+X.002.dmgpart+...")
            try:
                disk = _open_parts(names)
            except (OSError, RemoteError) as exc:
                raise SystemExit(f"DMG: a {count}-part segmented image, but a part is missing or unreadable: {exc}")
        try:
            return _say_encrypted(udif.UdifDisk(disk), disk)
        except udif.UdifError as exc:
            disk.close()
            raise SystemExit(f"DMG: {exc}")
    _say_no_trailer(disk, source)
    return _say_encrypted(_open_floppy(disk), disk)


def _say_no_trailer(disk, source: str) -> None:
    """Of a file named X.dmg with no koly trailer and no file system: a DMG keeps what tells where its disk lies at its
    end, so one that is cut short passed for an empty disk, or for the xz or bzip2 data that its first chunk is. One
    written with no compression and no trailer (a plain disk) is not meant."""
    from .parts import _split_name

    if not _split_name(source)[1].lower().endswith(".dmg") or getattr(disk, "cdexp_incomplete", None):
        return
    streams = {f"archive:{name}" for name in ("gzip", "bzip2", "xz", "zstd")}
    from .disk import encryption_of, holds_note
    from .partsaid import known_at

    whole, *others = found = volumes(disk) or [None]
    if whole is None or others or whole.offset or (whole.fs_type and whole.tree not in streams):
        return                  # a disk with partitions, or with a file system
    if holds_note(whole) or encryption_of(whole, found)[0] or known_at(disk, 0, disk.size):
        return                  # something known, such as a locked volume, or a start that was not read
    disk.cdexp_incomplete = ("no DMG trailer at its end, and no file system in it, though it is named .dmg: cut short, most "
                             "likely (a copy that stopped). Where its disk lies was at the end, so the disk cannot be read")
    log(f"warning: {disk.cdexp_incomplete}")


def _band_opener(source: str):
    """Opens a sparse bundle's files (Info.plist, token, bands/N) beside `source`: None for one that does not exist
    (a band never written), anything else an error."""
    from .applesparse import local_band_opener

    if not source.startswith(("http://", "https://")):
        return local_band_opener(source)

    def remote(path: str):
        try:
            return open_source(path, cache_dir=CACHE)
        except RemoteError as exc:
            if getattr(exc, "status", None) == 404:
                return None
            raise
    return as_opened_now(remote)


def _inner_segments(source: str) -> list[str]:
    """The other segment files of an E01 set inside another source (inner:OUTER#[VOLUME:]/folder/X.E01): X.E02, ...
    in the same folder of the same volume, as inner: sources, up to the first name that is missing."""
    from . import ewf, inner

    outer, label, path = inner.split(source)
    folder = path.rsplit("/", 1)[0]
    names = ewf.segment_names(path) or []
    if not names:
        return []
    session = Session(SimpleNamespace(disk=outer, volume=label, rebuild=False))
    found = []
    try:
        for name in names:
            candidate = f"{folder}/{name.rsplit('/', 1)[-1]}"
            rows = session.index.lookup_all(candidate, case_insensitive=session.case_insensitive)
            if not any(r["kind"] == "file" for r in rows):
                break
            found.append(f"inner:{outer}#{'' if label == 'auto' else label + ':'}{candidate}")
    finally:
        session.close()
    return found


def _open_ad1(source: str, first, password=None, private_key: bytes | None = None, nested: bool = False):
    """An AD1 (FTK Imager's logical image) whose first segment is open as `first`: its segments' data joined
    (ad1.Ad1Stream), decrypted with `password` or a certificate's `private_key` when it is encrypted (ad1.Ad1Locked
    without the right one); None when `first` is not an AD1. The other segments (X.ad2 ...) are found beside it;
    inside another source (`nested`), only a set of one segment is read."""
    from . import ad1
    from .keyfiles import KeyFileError, rsa_private_key
    from .parts import sibling

    kind = ad1.kind_of(first)
    if kind is None:
        return None
    opened = [first]
    try:
        key = None
        if kind == "adcrypt":
            first.seek(0)
            header = ad1.crypt_header(first.read(ad1.CRYPT_HEADER))
            try:
                rsa = rsa_private_key(private_key) if private_key is not None else None
            except KeyFileError as exc:
                raise ad1.Ad1Locked(f"the key file: {exc}") from None
            key = ad1.unwrap_key(header, password, rsa)
        inside = ad1.first_segment_header(first, key)
        if key is not None and not inside.startswith(ad1.SEGMENT):
            from . import ewf

            if inside[:8] not in (ewf.MAGIC, ewf.LOGICAL) + ewf.EWF2:
                raise ad1.Ad1Error("an AD-encrypted (ADCRYPT) file whose contents are neither an AD1 nor an E01")
            return _open_ewf(source, ad1.AdCryptFile(first, key, 0), nested, key)    # FTK's encrypted E01 or SMART
        number, count, _ = ad1.segment_header(inside)
        if number != 1:
            raise ad1.Ad1Error(f"segment {number} of {count}: open the set's first segment (X.ad1)")
        if count > 1:
            if nested:
                raise ad1.Ad1Error(f"a set of {count} segments inside another source: copy them out together "
                                   f"(cdexp cp) and open the first")
            if count > ad1.MAX_SEGMENTS:
                raise ad1.Ad1Error(f"{count} segments")
            remote = source.startswith(("http://", "https://"))
            # a URL's name from its path, without its ?query (a SAS signature): "X.ad1?sig=..." was refused as not
            # X.ad1; and each sibling from the whole URL, so it keeps the query (the engineering review's D-521)
            from urllib.parse import urlsplit

            first = urlsplit(source).path.rsplit("/", 1)[-1] if remote else os.path.basename(source)
            for name in ad1.segment_names(first, count)[1:]:
                path = sibling(source, name) if remote else os.path.join(os.path.dirname(source), name)
                if not remote and not os.path.isfile(path):
                    raise ad1.Ad1Error(f"segment {name} of {count} is not beside the first")
                opened.append(open_source(path, cache_dir=CACHE))
        return ad1.Ad1Stream(opened, key, [source])
    except ad1.Ad1Locked:
        for fh in opened:
            fh.close()
        raise                               # its password or key is wanted: said as it is, for a caller to ask
    except (ad1.Ad1Error, OSError, RemoteError) as exc:
        for fh in opened:
            fh.close()
        raise SystemExit(f"AD1: {exc}")


def _open_ewf(source: str, first, nested: bool = False, key: bytes | None = None):
    """The disk inside an EWF-E01 set whose first segment is open as `first`; the other segments are found beside
    it (X.E02, ...): files in the same folder, or, inside another source (`nested`: inner:), files in the same folder
    of the same volume there. With `key`, the set is FTK Imager's AD-encrypted (ADCRYPT) one: `first` is already
    decrypted (ad1.AdCryptFile), and each other segment is decrypted by its place in the set."""
    from . import ewf

    reason = ewf.refusal(first)
    if reason:
        first.close()
        raise SystemExit(f"E01: {reason}")
    try:
        names = [source] + (_inner_segments(source) if nested else ewf.discover(source, cache_dir=CACHE))
    except OSError as exc:      # a probe for the next segment got no answer (parts.ProbeFailed): the set's end unknown
        first.close()
        raise SystemExit(f"E01: {exc}")
    segments = [first]
    try:
        for index, name in enumerate(names[1:], 1):
            opened = _open_inner(name) if nested else open_source(name, cache_dir=CACHE)
            if key is not None:
                from .ad1 import AdCryptFile

                opened = AdCryptFile(opened, key, index)
            segments.append(opened)
        if len(segments) > 1:
            log(f"EnCase image: {len(segments)} segment files")
        if ewf.kind_of(first) == "ewf2":
            from .ewf2 import Ewf2Disk

            return Ewf2Disk(segments, [scrub(n) for n in names])
        return ewf.EwfDisk(segments, [scrub(n) for n in names])     # a URL anywhere in it (inner:) loses its query
    except (ewf.EwfError, OSError) as exc:
        for segment in segments:
            segment.close()
        raise SystemExit(f"E01: {exc}")


MAX_AFD_FILES = 10_000


def _is_afd(source: str) -> bool:
    if source.startswith(("http://", "https://")):
        from urllib.parse import urlsplit

        return urlsplit(source).path.rstrip("/").lower().endswith(".afd")
    return "://" not in source and os.path.isdir(source) and source.rstrip("/").lower().endswith(".afd")


def _open_afd(source: str):
    """The disk in an AFD folder: its AFF files in order, from file_000.aff to the first number missing (a URL's
    folder cannot be listed, so the names are tried in turn), read as one image."""
    from . import aff
    from .parts import sibling

    folder = source if source.startswith(("http://", "https://")) else source.rstrip("/")
    if folder.startswith(("http://", "https://")):
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(folder)
        folder = urlunsplit(parts._replace(path=parts.path.rstrip("/") + "/"))
    opened = []
    try:
        for number in range(MAX_AFD_FILES):
            name = f"file_{number:03d}.aff"
            path = sibling(folder, name) if folder.startswith(("http://", "https://")) else os.path.join(folder, name)
            if "://" not in path and not os.path.isfile(path):
                break
            try:
                fh = open_source(path, cache_dir=CACHE)
            except (OSError, RemoteError):
                if number and path.startswith(("http://", "https://")):
                    break                       # past the last file of a remote folder
                raise
            opened.append((fh, recorded(path) if path.startswith(("http://", "https://")) else path))
        if not opened:
            raise SystemExit(f"AFD: no file_000.aff in {recorded(source) if '://' in source else source}")
        first, *rest = opened
        return aff.AffDisk(first[0], first[1], more=rest)
    except (aff.AffError, OSError) as exc:
        for fh, _ in opened:
            fh.close()
        raise SystemExit(f"AFD: {exc}")


def _open_aff(source: str, fh):
    """The disk inside an AFF file open as `fh`."""
    from . import aff

    try:
        return aff.AffDisk(fh, recorded(source) if source.startswith(("http://", "https://")) else source)
    except (aff.AffError, OSError) as exc:
        fh.close()
        raise SystemExit(f"AFF: {exc}")


def _open_aff4(source: str, fh, siblings: bool = True, password: str | None = None,
               private_key: bytes | None = None):
    """The disk inside an AFF4 container open as `fh`, with the other files of a striped set (NAME_1.aff4,
    NAME_2.aff4, ...) beside it when its map names streams it does not hold: looked for in its folder, or for a URL
    tried in turn up to the first missing. A logical image (files) is `fh` itself, its volume the file list; an
    encrypted container is the one inside it, decrypted with `password` or a certificate's `private_key`
    (aff4.Aff4Locked without the right one)."""
    from . import aff4
    from .parts import sibling

    shown = recorded(source) if source.startswith(("http://", "https://")) else source
    opened = []
    try:
        try:
            return aff4.Aff4Disk(fh, shown)
        except aff4.Aff4Logical:
            return fh                       # files, not a disk: its volume is the file list (archive/aff4l.py)
        except aff4.Aff4Encrypted:
            if isinstance(fh, aff4.Aff4Decrypted):
                raise aff4.Aff4Error("an encrypted container inside an encrypted container: not read") from None
            inner = aff4.Aff4Decrypted(fh, shown, password, private_key)
            if not aff4.is_aff4(inner):
                inner.close()
                raise aff4.Aff4Error("the decrypted stream is not an AFF4 container") from None
            return _open_aff4(source, inner, siblings=False)   # once: a container encrypted inside is refused
        except aff4.Aff4Error as exc:
            if not siblings or "in no container of the set" not in str(exc):
                raise
            remote = source.startswith(("http://", "https://"))
            base = source.rsplit("/", 1)[0] + "/" if remote else os.path.dirname(source)
            name = source.rsplit("/", 1)[-1] if remote else os.path.basename(source)
            for other in aff4.sibling_names(name):
                path = sibling(base, other) if remote else os.path.join(base, other)
                if not remote and not os.path.isfile(path):
                    continue
                try:
                    if remote:
                        from .parts import _exists

                        if not _exists(path, CACHE):    # past the last file of the set: its 404 is no failed read
                            break
                    # opened outside the probe: a failure reading a file that is there is counted
                    opened.append((open_source(path, cache_dir=CACHE), recorded(path) if remote else path))
                except (OSError, RemoteError) as exc:
                    from .parts import ProbeFailed

                    if remote and not isinstance(exc, ProbeFailed):
                        break                       # past the last file of the set
                    raise
            if not opened:
                raise
            return aff4.Aff4Disk(fh, shown, more=opened)
    except aff4.Aff4Locked:
        fh.close()
        raise                               # its password is wanted: said as it is, for a caller to ask
    except (aff4.Aff4Error, OSError) as exc:
        fh.close()
        for other, _ in opened:
            other.close()
        raise SystemExit(f"AFF4: {exc}")


def _open_floppy(disk):
    """The sectors inside an ImageDisk (.imd) or Teledisk (.td0) floppy image, or `disk` itself."""
    from . import floppy

    try:
        inner = floppy.open_container(disk)
    except floppy.FloppyError as exc:
        disk.close()
        raise SystemExit(f"floppy image: {exc}")
    return inner if inner is not None else disk


def _open_parts(sources: list[str]):
    """The parts of a split set joined end to end (see parts.py)."""
    from .parts import ConcatDisk

    if len(sources) < 2:
        raise SystemExit("parts: needs two or more parts, in order")
    disks = []
    try:
        for part in sources:
            disks.append(open_source(part, cache_dir=CACHE))
    except Exception:
        for disk in disks:
            disk.close()
        raise
    log(f"split set: {len(disks)} parts")
    return ConcatDisk(disks, [recorded(p) if p.startswith(("http://", "https://")) else p for p in sources],
                      cache_root=CACHE)


def _open_inner(source: str, whole_set: bool = False):
    """inner:SOURCE#[VOLUME:]PATH: the file at PATH in SOURCE's volume, as a disk (see inner.py). `whole_set`: with the
    other parts beside it there, when it begins a split set (parts.py)."""
    from . import inner

    try:
        outer, label, path = inner.split(source)
    except ValueError as exc:
        raise SystemExit(str(exc))
    session = Session(SimpleNamespace(disk=outer, volume=label, rebuild=False))
    row = session.entry(path)
    if row["kind"] != "file":
        session.close()
        raise SystemExit(f"inner: {_printable(path)} is a {row['kind']}, not a file")
    try:
        fh, runs, unit = files.open_entry(session.volume, row)
    except files.ContentsUnavailable as exc:
        session.close()
        raise SystemExit(f"inner: {_printable(path)}: {exc}")
    what = f"{_printable(row['path'])} in volume {session.volume.label} of {_describe(outer)}"
    fs = session.volume.fs
    if session.volume.fs_type == "archive":
        what += f" ({fs.summary()}"
        method = fs.entry(row["ref"]).info.get("method") if row["ref"] is not None else None
        what += f", {method})" if method else ")"
    disk = inner.InnerDisk(fh, row["size"] or 0, session.disk, session.volume, runs, unit,
                           f"{session.volume.label}:{row['path']}", what, close=session.disk.close)
    cut = files.cut_short(row)
    if cut:         # the archive around it ends inside the file: said as a split set's missing part is
        disk.cdexp_incomplete = f"cut short, not the whole file: {cut}"
        log(f"warning: {_printable(path)} is {disk.cdexp_incomplete}")
    if whole_set:
        try:
            disk = _inner_set(session, row, disk)
        except BaseException:
            disk.close()
            raise
    if session._index is not None:   # only needed to find the files; the volume and disk stay open
        session._index.db.close()
        session._index = None
    return disk


def _inner_set(session, row, first, look=None):
    """The split set that `first`, the file of `row` inside another source, begins there, joined with the parts beside it
    as one on this computer is; `first` itself when it begins none. The parts share its volume, which it closes. `look`: the
    inner.Folder of an earlier call, which keeps a folder's list."""
    from . import inner
    from .parts import ConcatDisk, discover, missing, next_name

    if row["deleted"]:
        return first
    path, look = row["path"], look or inner.Folder(session)
    found = discover(path, look=look)
    lacking = missing(path, found, look)
    disk = first
    if found and any(look.row(part)["id"] == row["id"] for part in found):
        disks = []
        for part in found:
            one = look.row(part)
            if one["id"] == row["id"]:
                disks.append(first)
                continue
            try:
                fh, runs, unit = files.open_entry(session.volume, one)
            except files.ContentsUnavailable as exc:
                raise SystemExit(f"inner: {_printable(part)}, a part of the set: {exc}")
            disks.append(inner.InnerDisk(fh, one["size"] or 0, session.disk, session.volume, runs, unit,
                                         f"{session.volume.label}:{one['path']}", ""))
            cut = files.cut_short(one)
            lacking = lacking or (f"cut short, not the whole file: {cut}" if cut else None)
        disk = ConcatDisk(disks, [_printable(part) for part in found], inside=True)
        disk.cdexp_parts = found
        joined = disk.describe
        disk.describe = lambda: f"{joined()}, {first.describe()}"
        log(f"split set: {len(disks)} parts")
        lacking = lacking or getattr(first, "cdexp_incomplete", None)
    if lacking:
        if disk is not first or not getattr(first, "cdexp_incomplete", None):
            log(f"warning: {_printable(path)}: {_printable(lacking)}")
        disk.cdexp_incomplete = lacking
    else:
        after = next_name(path, found, look)
        disk.cdexp_next_part = _printable(after) if after else None
    return disk


def evidence_lines(disk) -> list[tuple[str, str]]:
    """What an EnCase image records about its acquisition, for `info` and the GUI: case details, segment files,
    the stored hashes, and the sectors that could not be read; a VHD Set's snapshots, each with the .avhdx that
    holds it (open that file to read the disk as it was); how many checksums a DMG keeps. Empty for other sources."""
    shots = getattr(disk, "parallels_snapshots", None)
    if shots and len(shots) > 1:   # a Parallels bundle's snapshot tree: the base, the snapshots, the current state
        lines = []
        for guid, parent in shots:
            notes = ["the base" if parent == "{00000000-0000-0000-0000-000000000000}" else f"after {parent}"]
            notes += ["current state"] if guid == disk.current else []
            notes += ["read here"] if guid == disk.snapshot else [f"open as SOURCE#{guid}"]
            lines.append(("snapshot", f"{guid}, " + ", ".join(notes)))
        return lines
    if hasattr(disk, "at_snapshot"):       # a qcow2's internal snapshots
        from . import qcow

        lines = []
        for shot, selector in list(zip(disk.snapshots, disk.selectors()))[:MAX_SNAPSHOTS_SHOWN]:
            lines.append(("snapshot", _printable(
                f"{qcow.clipped(shot.id)}, {qcow.clipped(shot.name)!r}, {_time(shot.taken)}, "
                + (f"with {shot.memory} bytes of the machine's memory and state, " if shot.memory else "")
                + ("read here" if shot is disk.snapshot else f"open as snapshot:{selector}#SOURCE"))))
        if len(disk.snapshots) > len(lines):
            lines.append(("snapshot", f"and {len(disk.snapshots) - len(lines)} more"))
        return lines
    tables = getattr(disk, "tables", None)
    if tables is not None and hasattr(disk, "master_stored"):      # a DMG: what check-image compares
        kept = sum(table.stored[0] != 0 for table in tables)
        return [("stored checksums", f"of {kept} of its {len(tables)} partitions; check-image compares them")]
    snapshots = getattr(disk, "vhd_set_snapshots", None)
    if isinstance(snapshots, str):
        return [("snapshots", f"unreadable: {_printable(snapshots)}")]
    if snapshots is not None:
        return [("snapshot", f"{s.id}, {_time(s.created) if s.created is not None else 'time unknown'}, in {s.file}")
                for s in snapshots]
    aff = getattr(disk, "aff_evidence", None)
    if aff is not None:     # an AFF image: what aimage recorded, and the hashes it stored
        lines = [(label, str(aff[key])) for key, label in (
            ("device_model", "device"), ("device_manufacturer", "manufacturer"), ("device_sn", "serial number"),
            ("acquisition_date", "acquired"), ("acquisition_commandline", "command"), ("creator", "made by"),
            ("afflib_version", "afflib version"), ("case_num", "case number")) if aff.get(key)]
        lines.append(("pages", f"{aff['pages']} of {disk.page_size} bytes, in {aff['segments']} segments"))
        if disk.missing:
            lines.append(("not in the file", f"{disk.missing_pages} page(s), read as zeros: "
                                             + ", ".join(str(a) if n == 1 else f"{a}-{a + n - 1}"
                                                         for a, n in disk.missing[:MAX_ERROR_RANGES])))
        if aff.get("bad_sectors"):
            lines.append(("bad sectors", f"{aff['bad_sectors']} could not be read when the image was made"))
        for key, label in (("md5", "stored MD5"), ("sha1", "stored SHA-1"), ("sha256", "stored SHA-256")):
            lines.append((label, aff.get(key) or "none"))
        return [(k, _printable(v)) for k, v in lines]
    a4 = getattr(disk, "aff4_evidence", None)
    if a4 is not None:      # an AFF4 container: the device and acquisition it records, and its streams' hashes
        lines = [(label, str(a4[key])) for key, label in (
            ("diskMake", "make"), ("diskModel", "model"), ("diskSerial", "serial number"),
            ("diskFirmware", "firmware"), ("diskInterfaceType", "interface"), ("diskDeviceName", "device"),
            ("startTime", "acquired"), ("endTime", "acquisition ended"),
            ("acquisitionCompletionState", "completion"), ("caseName", "case"), ("caseNumber", "case number"),
            ("evidenceNumber", "evidence number"), ("examiner", "examiner"), ("tool", "made by")) if a4.get(key)]
        lines.append(("image", a4["image"]))
        if a4["files"] > 1:
            lines.append(("files", f"{a4['files']} containers of a striped set"))
        for s in a4["streams"]:
            stored = ", ".join(f"{k.upper()} {v}" for k, v in sorted(s["hashes"].items())) or "no hash stored"
            lines.append(("stream", f"{s['urn']}: {s['size']} bytes, {s['chunk_size']}-byte chunks, "
                                    f"{s['compression']}; {stored} (of the stream)"))
        return [(k, _printable(v)) for k, v in lines]
    evidence = getattr(disk, "evidence", None)
    if evidence is None:
        return []
    from .ewf import media_name as ewf_media_name

    media = evidence.media
    lines = [(key, value) for key, value in evidence.details.items()]
    if getattr(disk, "l01", None) is not None:      # EnCase 7 declares 524160 sectors in any L01
        lines.append(("media", f"{ewf_media_name(media.media_type)}, {disk.size} bytes of "
                               f"files' data (the ltree's total; the volume section declares {media.sector_count} "
                               f"sectors of {media.bytes_per_sector} bytes)"))
    else:
        lines.append(("media", f"{ewf_media_name(media.media_type)}, "
                               f"{media.sector_count} sectors of {media.bytes_per_sector} bytes"))
    if getattr(media, "flags_recorded", False):
        from .ewf import media_flags

        lines.append(("media flags", media_flags(media.flags)))
    lines.append(("segment files", str(evidence.segments)))
    if media.guid:
        lines.append(("set GUID", media.guid))
    lines.append(("stored MD5", evidence.md5 or "none"))
    lines.append(("stored SHA-1", evidence.sha1 or "none"))
    if evidence.errors:
        count = sum(n for _, n in evidence.errors)
        lines.append(("not read", f"{count} sectors in {len(evidence.errors)} range(s) could not be read when "
                                  "the image was made (zeros here)"))
        size = media.bytes_per_sector
        for first, n in evidence.errors[:MAX_ERROR_RANGES]:   # where, so `owner` or check-image can place them
            where = f"sector {first}" if n == 1 else f"sectors {first}-{first + n - 1}"
            lines.append(("not read at", f"{where} (disk bytes {first * size}+{n * size})"))
        if len(evidence.errors) > MAX_ERROR_RANGES:
            lines.append(("not read at", f"... {len(evidence.errors) - MAX_ERROR_RANGES} more ranges (check-image "
                                         f"lists them all)"))
    if evidence.table_repairs:
        lines.append(("tables", f"{evidence.table_repairs} damaged chunk table(s); their table2 copy is used"))
    return [(k, _printable(v)) for k, v in lines]


MAX_SNAPSHOTS_SHOWN = 100     # a qcow2's internal snapshots listed by `info`
MAX_ERROR_RANGES = 20     # an E01's unread ranges listed by `info`


def image_format(disk) -> str | None:
    """What a container image (VHDX, DMG) or an archive says about itself, and a split set's missing part; None for raw
    images and fixed VHDs. With a ZIP, a DMG or a VHD that is a file at the end of the disk, that is said too."""
    from .archive.tail import foreign_trailer
    from .parts import last_parts_missing

    said, trailer = _format_of(disk), foreign_trailer(disk)
    said = [f"{said or 'disk image'}; {trailer}" if trailer else said, getattr(disk, "cdexp_incomplete", None),
            last_parts_missing(disk), getattr(disk, "cdexp_start", None)]
    return "; ".join(text for text in said if text) or None


def _format_of(disk) -> str | None:
    """image_format, but for a disk image's trailer at the end and a split set's missing part."""
    describe = getattr(disk, "describe", None)
    container = describe() if callable(describe) else None
    from .archive import FORMAT_NAMES, locate
    from .archive.start import whole_zip
    from .unread import Lost, Soft

    with answered():
        found = locate(Soft(disk, Lost())) if container is None or hasattr(disk, "boundaries") else None
    if found is None:
        return container
    kind, at = found
    if kind == "zip":
        from .archive.tail import tail_zip

        with answered():
            zipped = tail_zip(Soft(disk, Lost()))     # found from its end only: the image's format when its volumes say so
        if zipped:
            vols = volumes(disk, detect=False)
            if any(zipped.said in v.description for v in vols):
                return container
            if not any(v.tree == "archive:zip" for v in vols):
                return f"{container or 'disk image'}; {zipped.said}: {zipped.copy_out}"
    if kind not in ("adf", "d64") and not (kind == "zip" and whole_zip(disk)) \
            and any(v.beside and v.tree == f"archive:{kind}" for v in volumes(disk, detect=False)):
        return container                # volume 0's description names it (archive/start.py)
    what = f"{kind}-compressed data" if kind in ("gzip", "bzip2", "xz", "zstd") else \
        FORMAT_NAMES[kind] if kind in ("adf", "d64") else f"{FORMAT_NAMES[kind]} archive"
    what += f", self-extracting ({at} bytes of program before it)" if at else ""
    return f"{what}; {container}" if container else what


def source_urls(source: str) -> list[str]:
    """Every http(s) URL a disk's source is made of, split as cdexp splits it to open it."""
    if source.startswith(("http://", "https://")):
        return [source]
    if source.startswith("inner:"):
        from .inner import split_outer

        return source_urls(split_outer(source)[0])
    kind, colon, body = source.partition(":")
    if kind == "raw":
        return source_urls(body)
    if kind == "snapshot":
        return source_urls(body.partition("#")[2])
    if kind == "parents":
        folders, _, child = body.partition("#")
        return [url for folder in folders.split("+") for url in source_urls(folder)] + source_urls(child)
    joined = joined_members(source)
    return [url for part in joined[0] for url in source_urls(part)] if joined else []


def joined_members(source: str) -> tuple[list[str], str] | None:
    """The members of a source that joins several with +, and what it picks from them after a "#": each kind split as
    its opener splits it. chain:, parts: and zpool: pick nothing, so a "#" there is a member's own. None for others."""
    kind, colon, body = source.partition(":")
    if colon and kind in ("chain", "parts", "zpool"):
        return body.split("+"), ""
    if colon and kind in ("optical", "md", "ldm", "vg", "spaces"):
        body, _, selector = body.partition("#")
        return body.split("+"), selector
    return None


def _local_identity(source: str, files: list | None = None) -> str:
    """Path, size and modification time of a local image; for chain:, spaces: and optical: sources, of every
    member (a differencing disk's contents depend on its parents too), plus what follows "#". Each file is added to
    `files`, as [path, size, time in ns]."""
    parts, selector = [source], ""
    if source.startswith("inner:"):   # the outer source's identity, plus the file inside it
        from .inner import split_outer

        outer, selector = split_outer(source)
        return f"inner:{_local_identity(outer, files)}#{selector}"
    if source.startswith("raw:"):       # not the identity of the disk inside the same file
        return f"raw:{_local_identity(source[len('raw:'):], files)}"
    if source.startswith("snapshot:"):  # nor that of the image's current state
        which, _, child = source[len("snapshot:"):].partition("#")
        with contextlib.suppress(SystemExit):
            child = resolve_source(child)
        return f"snapshot:{which}#{_local_identity(child, files)}"
    if source.startswith("parents:"):   # the child's identity; the parents found are added by _chain_identity
        folders, _, child = source[len("parents:"):].partition("#")
        return f"parents:{folders}#{_local_identity(child, files)}"
    parts, selector = joined_members(source) or (parts, selector)
    out = []
    for part in parts:
        try:
            part = resolve_source(part)
        except SystemExit:
            pass
        if winpath.exists(part):
            stat = os.stat(part)
            out.append(f"{os.path.abspath(part)}|{stat.st_size}|{stat.st_mtime_ns}")
            if files is not None:
                files.append([os.path.abspath(part), stat.st_size, stat.st_mtime_ns])
        else:
            out.append(recorded(part) if part.startswith(("http://", "https://")) else part)
    return "+".join(out) + (f"#{selector}" if selector else "")


def _chain_identity(disk, files: list | None = None) -> str:
    """The parents a differencing disk actually opened, each as _local_identity gives it: a local index built on a
    chain is not reused once a parent is replaced, wherever the parent was found (beside the child, a parents:
    folder, a VHD Set's .avhdx)."""
    # A Parallels bundle's image files: writing to one changes neither the folder's size nor its time
    out = [_local_identity(path, files) for path in getattr(disk, "identity_files", None) or []
           if isinstance(path, str) and not path.startswith(("http://", "https://"))]
    # A sparse bundle's bands, the same way: a band rewritten in place changes neither the folder's size nor time
    bands = disk.band_identity() if hasattr(disk, "band_identity") else None
    if bands:
        out.append(bands)
    layer = getattr(disk, "parent", None)
    while layer is not None and len(out) < MAX_CHAIN:
        source = getattr(layer, "source", "")
        if source:
            out.append(_local_identity(source, files))
        out += [_local_identity(path, files) for path in getattr(layer, "identity_files", None) or []
                if isinstance(path, str) and not path.startswith(("http://", "https://"))]
        layer = getattr(layer, "parent", None)
    return "".join(f"<{part}" for part in out)


class ContainerError(Exception):
    pass


class PlainFile(ContainerError):
    """A parent that is there and holds no disk image cdexp knows. A qcow2 whose header does not say what its backing
    file is reads such a one as raw, as QEMU does (qcow.py)."""

    plain_file = True


@answered()
def _unsupported_format(disk) -> str | None:
    """The name of a disk image format cdexp does not read yet, from its first bytes, or None. Refused by name rather
    than read as a raw disk with no file system (the cdexp MCP server opened a VM's .vmdk that way)."""
    try:
        disk.seek(0)
        head = disk.read(512)
    except RemoteError:
        raise                 # the source did not answer: not a "no" (an E01 was opened as a raw disk)
    except OSError:
        return None
    return None


def _open_container(disk, source: str, opener=None, parent=None, search=(), password=None):
    """The disk inside a VHDX or a dynamic/differencing VHD, or None if `disk` is neither. `search`: folders to look
    for a differencing disk's parent in, besides where its locators point (parents:DIR#CHILD)."""
    from . import aff, qcow, vdi, vhd, vhdx, vmdk

    if aff.is_aff(disk):            # an AFF image, wherever it was found (inside an archive too)
        try:
            return aff.AffDisk(disk, recorded(source) if source.startswith(("http://", "https://")) else source)
        except aff.AffError as exc:
            raise ContainerError(f"AFF: {exc}") from None
    unsupported = _unsupported_format(disk)
    if unsupported:
        raise ContainerError(f"{unsupported}: not supported yet; cdexp would read it as a raw disk and find nothing")
    try:
        disk.seek(0)
        head = disk.read(len(b"# Disk DescriptorFile"))
    except OSError as exc:
        if unanswered(exc) is not None:
            raise
        head = b""
    if qcow.is_qcow(disk) and _unsupported_format(disk) is None:      # qcow2, and the first qcow (version 1)
        try:
            return qcow.QcowDisk(disk, source, opener=opener, parent=parent, search=search,
                                 open_raw=(_inner_raw_opener(source) if source.startswith("inner:") else
                                           _raw_backing_opener) if opener is not None else None, password=password)
        except qcow.QcowLocked:
            raise                           # its password is wanted: said as it is, for a caller to ask
        except qcow.QcowError as exc:
            raise ContainerError(f"qcow2: {exc}") from None
    if vdi.is_vdi(disk):
        try:
            return vdi.VdiDisk(disk, source, opener=opener, parent=parent, search=search)
        except vdi.VdiError as exc:
            raise ContainerError(f"VDI: {exc}") from None
    if head == b"# Disk DescriptorFile":       # a VMDK descriptor: its extents are files beside it
        try:
            disk.seek(0)
            text = disk.read(vmdk.MAX_DESCRIPTOR).split(b"\0", 1)[0].decode("utf-8", "replace")
            composite = vmdk.VmdkComposite(text, source, _extent_opener(source), opener=opener, parent=parent,
                                           search=search)
            disk.close()                        # the descriptor is read; the extents are the composite's own
            return composite
        except vmdk.VmdkError as exc:
            raise ContainerError(f"VMDK: {exc}") from None
    try:
        if vhdx.is_vhdx(disk):
            return vhdx.VhdxDisk(disk, source, opener=opener, parent=parent, search=search)
        if vhd.sparse_type(disk):
            return vhd.VhdDisk(disk, source, opener=opener, parent=parent, search=search)
        if vmdk.is_sparse(disk):
            return vmdk.VmdkDisk(disk, source, opener=opener, parent=parent, search=search)
        extent = vmdk.snapshot_extent(disk)
        if extent:
            # read as it is (raw): what an on-disk header says never hides the bytes (a commit security review,
            # 2026-12-03, of a first version that refused the file); the examiner is told what it most likely is
            log(f"warning: {_printable(source)} has the header of an ESXi snapshot's {extent} extent: read here as "
                "the file it is (its tables and the grains the snapshot changed). The disk it belongs to is read "
                "through the descriptor that names it (the .vmdk beside it without -delta or -sesparse), which names "
                "its parent too")
    except vmdk.VmdkError as exc:
        raise ContainerError(f"VMDK: {exc}") from None
    except vhdx.VhdxError as exc:
        raise ContainerError(f"VHDX: {exc}") from None
    except vhd.VhdError as exc:
        raise ContainerError(f"VHD: {exc}") from None
    return None


_ASSEMBLED = ("spaces:", "md:", "zpool:", "ldm:", "vg:")
_assembling: contextvars.ContextVar[tuple] = contextvars.ContextVar("assembling", default=())


def _open_unwrapped(source: str, cache_dir=None):
    """A source opened as its disk: the disk inside a VHDX or dynamic VHD (Storage Spaces members can be), and an array
    or a volume saved under a name (LVM on a RAID: `cdexp add arr md:A+B`, then `vg:arr#VG/LV`)."""
    if source.startswith(_ASSEMBLED):
        around = _assembling.get()
        if source in around or len(around) > 8:
            raise ContainerError(f"{_printable(source)} is made of itself")
        token = _assembling.set((*around, source))
        try:
            return open_any(source)
        finally:
            _assembling.reset(token)
    disk = open_source(source, cache_dir=cache_dir)
    from .archive.start import head_over_volume

    if head_over_volume(disk):      # an array's member whose unused first bytes hold an old image's header
        return disk
    try:
        inner = _open_container(disk, source, opener=_parent_opener(source))
    except ContainerError:
        disk.close()
        raise
    return inner if inner is not None else disk


MAX_CHAIN = 64   # differencing disks found through parent locators (Hyper-V allows 50 checkpoints)


def _chain_key(source: str):
    """What makes two names of a chain member the same disk: the file (device and inode), or the URL without its
    query."""
    if source.startswith(("http://", "https://")):
        return source.split("?", 1)[0]
    try:
        st = os.stat(source)
        return st.st_dev, st.st_ino
    except OSError:
        return os.path.realpath(source)


def _extent_opener(descriptor: str):
    """Opens a VMDK extent a descriptor names: by its file name only, beside the descriptor (a local file or the same
    URL's folder); a local one must be a regular file."""
    from .parts import sibling
    from .vhd import file_name

    def open_extent(name: str):
        plain = file_name(name)
        if not plain:
            raise ContainerError(f"an extent named {name[:200]!r}: not a file name")
        if descriptor.startswith("inner:"):
            # a descriptor inside another source (a VM's .vmdk in a VMFS datastore, a disk set in an archive): its
            # extents are the files beside it there, in the same folder of the same volume, as its E01 segments
            # are (never looked for on this computer). Before 2026-12-03 a datastore's VM disk could not be opened.
            from . import inner

            outer, label, path = inner.split(descriptor)
            folder = path.rsplit("/", 1)[0]
            try:
                return _open_inner(f"inner:{outer}#{'' if label == 'auto' else label + ':'}{folder}/{plain}")
            except SystemExit as exc:
                raise ContainerError(f"the extent {plain!r} beside the descriptor: {exc}") from None
        # Beside a plain local file or an http(s) URL only: an image inside an archive or another source (parts:,
        # ...) has no folder of its own, and its extents are never looked for on this computer
        if not (descriptor.startswith(("http://", "https://")) or os.path.isfile(descriptor)):
            raise ContainerError(f"the extent {plain!r}: this source has no folder of files beside it (give the "
                                 f"descriptor and its extents as files)")
        path = sibling(descriptor, plain)
        if "://" not in path:
            try:
                mode = os.stat(path).st_mode
            except OSError as exc:
                raise ContainerError(f"the extent {plain!r}: {exc.strerror or exc}") from None
            if not S_ISREG(mode):
                raise ContainerError(f"the extent {plain!r}: not a regular file")
        return open_source(path, cache_dir=CACHE)
    return as_opened_now(open_extent)


def _raw_backing_opener(source: str):
    """A qcow2 image's raw backing file (its format extension says raw): a regular file, or a URL (qcow.py passes only
    the file name of the name the image gives, beside it). For an image inside another source, _inner_raw_opener."""
    if "://" not in source:
        try:
            mode = os.stat(source).st_mode
        except OSError as exc:
            raise ContainerError(f"{source}: {exc.strerror or exc}") from None
        if not S_ISREG(mode):
            raise ContainerError(f"{source}: not a regular file")
    return open_source(source, cache_dir=CACHE)


def _inner_raw_opener(child: str):
    """A raw backing file for a qcow2 image inside another source: the file of that name beside the image in the same
    folder of the same volume. qcow.py already passes only a file name for a raw one; this takes the file name again,
    so no candidate's path is followed here whatever passes it."""
    from . import inner
    from .vhd import file_name

    outer, label, path = inner.split(child)
    folder = path.rsplit("/", 1)[0]

    def open_raw(candidate: str):
        name = file_name(candidate)
        if not name:
            raise ContainerError(f"a backing file named {candidate[:200]!r}: not a file name")
        try:
            return _open_inner(f"inner:{outer}#{'' if label == 'auto' else label + ':'}{folder}/{name}")
        except SystemExit as exc:
            raise ContainerError(f"{name} beside it: {exc}") from None
    return open_raw


def _inner_parent_opener(child: str, seen: tuple = ()):
    """The opener a snapshot or differencing disk inside another source (inner:) uses for its parent: by the file
    name of the name it gives, beside it in the same folder of the same volume, never on this computer (an ESXi
    snapshot's parent in its datastore, a differencing VHDX's in an archive). Before 2026-12-03 such a child was
    refused ("its parent is needed"). The chain is checked as a local one is: a loop, or more than MAX_CHAIN."""
    from . import inner
    from .vhd import file_name

    outer, label, path = inner.split(child)
    folder = path.rsplit("/", 1)[0]
    seen = seen + (child,)

    def open_parent(candidate: str):
        name = file_name(candidate)
        if not name:
            raise ContainerError(f"a parent named {candidate[:200]!r}: not a file name")
        source = f"inner:{outer}#{'' if label == 'auto' else label + ':'}{folder}/{name}"
        if source in seen:
            raise ContainerError(f"{name}: already in this chain (the parent names loop)")
        if len(seen) >= MAX_CHAIN:
            raise ContainerError(f"a chain deeper than {MAX_CHAIN} disks")
        try:
            disk = _open_inner(source)
        except SystemExit as exc:
            raise ContainerError(f"{name} beside it: {exc}") from None
        try:
            wrapped = _open_container(disk, source, opener=_inner_parent_opener(source, seen))
        except ContainerError:
            disk.close()
            raise
        return wrapped if wrapped is not None else disk
    return open_parent


def _parent_opener(child: str, seen: tuple = (), search=()):
    """The opener a differencing disk uses for the parent its locator names, knowing the chain so far."""
    seen = seen + (_chain_key(child),)
    return lambda source: _open_parent(source, seen, search)


def _open_parent(source: str, seen: tuple = (), search=()):
    """Open the parent of a differencing VHD or VHDX (and, recursively, its own parent). The locators come from the
    evidence: a parent already in the chain (a loop), a chain deeper than MAX_CHAIN, and anything local that is
    not a regular file (a FIFO or a terminal would block) are refused."""
    if _chain_key(source) in seen:
        shown = recorded(source) if source.startswith(("http://", "https://")) else source
        raise ContainerError(f"{shown}: already in this differencing chain (the parent locators loop)")
    if len(seen) >= MAX_CHAIN:
        raise ContainerError(f"a differencing chain deeper than {MAX_CHAIN} disks; give it as chain:CHILD+PARENT+...")
    if "://" not in source:
        try:
            mode = os.stat(source).st_mode
        except OSError as exc:
            raise ContainerError(f"{source}: {exc.strerror or exc}") from None
        if not S_ISREG(mode):
            raise ContainerError(f"{source}: not a regular file, so not a differencing disk's parent")
    disk = open_source(source, cache_dir=CACHE)
    try:
        inner = _open_container(disk, source, opener=_parent_opener(source, seen, search), search=search)
    except ContainerError:
        disk.close()
        raise
    if inner is None:
        disk.close()
        raise PlainFile(f"{source}: not a VHD or VHDX, so not a differencing disk's parent")
    return inner


def _open_chain(sources: list[str]):
    """chain:CHILD+PARENT[+...]: each named parent is used as given (its locators are not followed)."""
    parent = None
    opened = []
    try:
        for source in reversed(sources):
            disk = open_source(source, cache_dir=CACHE)
            opened.append(disk)
            inner = _open_container(disk, source, parent=parent)
            if inner is None:
                raise ContainerError(f"{source}: not a VHD or VHDX")
            parent = inner
    except ContainerError as exc:
        for disk in opened:
            disk.close()
        raise SystemExit(str(exc))
    return parent


def index_file_name(label: str) -> str:
    """The file name of a volume's index. A plain label ("0", "1", "iso") is kept as it is; any other label
    gets a hash of the whole label, since LVM and APFS names come from the evidence and can hold any
    character: two labels must never share an index ("lvm:a_b/c" and "lvm:a/b_c" once both became
    index-lvm_a_b_c). The "_" before the hash cannot occur in a plain label."""
    if re.fullmatch(r"[A-Za-z0-9.-]{1,64}", label):
        return f"index-{label}.sqlite"
    digest = hashlib.sha256(label.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return f"index-{re.sub(r'[^A-Za-z0-9.-]', '_', label)[:48]}_{digest}.sqlite"


OPENED: list[dict] = []     # the disks and volumes this command's Sessions opened (main clears it), for provenance
LEFT_OPEN: weakref.WeakSet = weakref.WeakSet()   # disks and Sessions opened, not yet collected: main closes them


class Session:
    """An opened disk plus a selected volume and its index."""

    def __init__(self, args, need_volume=True):
        self.source = resolve_source(args.disk)
        self.keys = load_keys(args.disk)
        from .applecrypt import ImageLocked

        try:
            self.disk = open_any(self.source, self.keys)
            self.disk.cdexp_encodings = nameencoding.chosen(CONFIG, args.disk)
        except ImageLocked as exc:
            raise SystemExit(str(exc).replace("DISK", _describe(args.disk))) from None   # never a SAS token
        self.volume = None
        if need_volume:
            try:
                try:
                    self.volume = get_volume(self.disk, args.volume, keys=self.keys)
                except VolumeLocked as exc:         # at an offset: said as a listed volume's lock is, below
                    raise SystemExit(f"volume {args.volume} is {exc.encryption}-encrypted; unlock it first with "
                                     f"`cdexp unlock {args.disk} -v {exc.label} ...`") from None
                except (UnlockError, KeyError) as exc:      # (a pool's or volume's name in it is evidence)
                    raise SystemExit(_printable(str(exc).strip("'\"")))
                if self.volume.encryption and not self.volume.unlocked:
                    raise SystemExit(f"volume {self.volume.label} is {self.volume.encryption}-encrypted; "
                                     f"unlock it first with `cdexp unlock {args.disk} -v {self.volume.label} ...`")
            except BaseException:
                self.disk.close()           # no Session to close it: on Windows an open file stays locked
                raise
        self._index = None
        self.rebuild = getattr(args, "rebuild", False)
        self.disk_name = args.disk
        self._zone = ...
        from .case import text_of

        # what this command read, for OUTPUT.provenance.json (the disk as the examination record writes it: a URL
        # as its host and file name)
        if getattr(self.volume, "replay", None) is not None:
            log(f"note: volume {_printable(self.volume.label)} is {self.volume.replay.short}")
        OPENED.append({"disk": text_of(str(args.disk)), "volume": self.volume.label if self.volume else None,
                       "fs_type": self.volume.fs_type if self.volume else None})
        LEFT_OPEN.add(self)                 # closed when `main` ends, if the command left it open

    @property
    def index_path(self) -> Path:
        path = _index_path(self.source, self.disk, self.volume.label)
        if self.disk.cache_path is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            if cachefolders.recorded(path.parent) is None:
                files: list = []
                _local_identity(self.source, files), _chain_identity(self.disk, files)
                cachefolders.record(path.parent, self.source, files)
        return path

    @property
    def index(self):
        if self._index is None:
            path = self.index_path
            if path.exists() and not self.rebuild:
                index = open_index(path)
                meta = index.meta()
                place = getattr(self.volume, "place", getattr(self.volume, "offset", None))
                # An earlier reading of the partition table put it elsewhere:
                moved = isinstance(place, int) and meta.get("volume_offset") not in (None, str(place))
                # built for this volume, of this version of the disk's source
                if index.complete and meta.get("volume") == self.volume.label and not moved \
                        and not other_kind(meta, self.volume) and not other_source(meta, self.disk):
                    self._index = index
                    if meta.get("unreadable_dirs") not in (None, "0"):
                        log(f"warning: {gaps_said(*meta_gaps(meta), ' when this index was built', 'it')} (cdexp index "
                            f"lists them in unreadable_paths); {meta_try_again(meta)}")
                    return index
                index.db.close()
            if not self.volume.fs_type:
                raise SystemExit(f"volume {self.volume.label} has no recognized filesystem"
                                 + _printable(holds_note(self.volume)))
            log(f"building index for volume {self.volume.label} ({self.volume.fs_type}); this is a one-time cost")
            start = time.perf_counter()
            self._index = build_index(self.volume, self.disk, path, log=log)
            log(f"index built in {time.perf_counter() - start:.1f}s; {self.disk.stats}")
        return self._index

    @property
    def case_insensitive(self) -> bool:
        return self.volume is not None and self.volume.fs_type in ("ntfs", "fat", "exfat", "refs")

    def entry(self, path: str):
        """Resolve a path, or @N for MFT segment / inode number N, or on NTFS @SEGMENT-SEQUENCE (one file of a segment).

        Several entries can share a path (e.g. a deleted file and its live replacement). The live
        one is used, with a warning listing the others so they can be addressed as @N.
        """
        if re.fullmatch(r"@\d+", path):
            try:
                row = ref_entry(self.volume, self.index, int(path[1:]))
            except ValueError as exc:
                raise SystemExit(f"no entry with reference {path[1:]}: {exc}") from None
            if row is None:
                raise SystemExit(f"no entry with reference {path[1:]}")
            if row["id"] is None:
                said = json.loads(row["ntfs"] or "{}").get("carved") or CARVED_NOTE
                getattr(self, "note", log)(f"note: @{path[1:]}: {said}")
            return row
        at = AT_REF.fullmatch(path) or (UDF_CARVED_PATH.fullmatch(path) if self.volume is not None
                                        and self.volume.fs_type == "udf" else None)
        if at:
            try:
                row = at_entry(self.volume, self.index, int(at[1]))
            except ValueError as exc:
                raise SystemExit(f"no entry at byte {at[1]}: {exc}") from None
            if row is None:
                raise SystemExit(f"no entry at byte {at[1]}")
            if row["id"] is None:
                note = UDF_CARVED_NOTE if self.volume.fs_type == "udf" else CARVED_NOTE
                getattr(self, "note", log)(f"note: @at:{at[1]}: {note}")
            return row
        if REF_WITH_SEQUENCE.fullmatch(path):
            try:
                row, note = entry_with_sequence(self.volume, self.index, path)
            except LookupError as exc:
                raise SystemExit(str(exc)) from None
            if note:
                getattr(self, "note", log)(f"note: {note}")
            return row
        rows = self.index.lookup_all(path, case_insensitive=self.case_insensitive)
        if not rows and _unescape(path) != path:
            rows = self.index.lookup_all(_unescape(path), case_insensitive=self.case_insensitive)
        if not rows:
            raise SystemExit(self._not_found(path))
        if len(rows) > 1:
            others = ", ".join(f"@{r['ref']}{' (deleted)' if r['deleted'] else ''}" for r in rows[1:])
            getattr(self, "note", log)(f"note: {len(rows)} entries share this path; using @{rows[0]['ref']}"
                f"{' (deleted)' if rows[0]['deleted'] else ''}. Others: {others}")
        return rows[0]

    def _exists(self, path: str) -> bool:
        """A path as typed, or with \\xNN / \\uNNNN escapes turned into characters (names are shown escaped).

        The typed text is tried first: names that are not valid Unicode are stored as escape text
        (lone UTF-16 surrogates as \\uD83D, bytes that are not UTF-8 as \\xff; see names.py)."""
        return bool(self.index.lookup_all(path, case_insensitive=self.case_insensitive)
                    or self.index.lookup_all(_unescape(path), case_insensitive=self.case_insensitive))

    def entry_and_stream(self, path: str):
        """Resolve PATH, or on NTFS, ReFS, UDF, HFS+, APFS and JFFS2 the Windows stream syntax NAME:STREAM[:$TYPE]
        (the others: $DATA only; UDF's are its named streams, HFS+, APFS and JFFS2's extended attributes).

        Returns (entry, stream name, attribute type or None). Examples: "f::$DATA" (main stream),
        "f:Zone.Identifier", "f:Zone.Identifier:$DATA", "dir:$I30:$INDEX_ALLOCATION" (raw directory
        index). The full path is tried first, so a POSIX-namespace file whose name contains ":"
        still resolves as a file.
        """
        if re.fullmatch(r"@\d+", path) or REF_WITH_SEQUENCE.fullmatch(path) or AT_REF.fullmatch(path) \
                or UDF_CARVED_PATH.fullmatch(path) or self._exists(path):
            return self.entry(path), "", None
        if self.volume.fs_type in ("ntfs", "refs", "udf", "hfs", "apfs", "jffs2", "zfs"):
            prefix, _, last = path.rpartition("/")
            prefix = prefix + "/" if path.startswith("/") or prefix else ""
            for i, ch in enumerate(last):
                if ch != ":":
                    continue
                base = prefix + last[:i]
                if not (re.fullmatch(r"@\d+", base) or self._exists(base)):
                    continue
                row = self.entry(base)
                rest = _unescape(last[i + 1 :])
                stream, attr = rest, "$DATA"
                match = re.fullmatch(r"(.*):(\$[A-Za-z_]+)", rest)
                if match and match[2].upper() in NTFS_ATTRIBUTE_TYPES:
                    stream, attr = match[1], match[2].upper()
                if attr != "$DATA":
                    if self.volume.fs_type != "ntfs":
                        raise SystemExit(f"{attr} attributes exist only on NTFS")
                    return row, stream, NTFS_ATTRIBUTE_TYPES[attr]
                streams = json.loads(row["streams"] or "{}")
                if stream == "" or stream in streams:
                    return row, stream, None
                raise SystemExit(f"{_printable(base)} has no stream {_printable(stream)!r}"
                                 + (f"; streams: {', '.join(map(_printable, streams))}" if streams else ""))
        raise SystemExit(self._not_found(path))

    def _not_found(self, path: str) -> str:
        """Why `path` is not found: under a folder the index build could not read (unread_note), or a deleted name
        left in its folder's blocks (slack_name), or neither."""
        why = unread_note(self.index, _unescape(path))
        if why is None and self.volume is not None:
            found = slack_name_folder(self.index, path)
            said = slack_name(self.volume, *found) if found else None
            why = said[0] if said else None
        if why is None and (other := self.index.other_form(_unescape(path))) is not None:
            why = f"{other['path']} is here: its name has other capitals, or its accents in another form. Give it as @{other['ref']}"
        return f"not found: {_printable(path)}" + (f" ({_printable(why)})" if why else "") + _slash_hint(path)

    def zone(self):
        """The volume's zone of record (zoneofrecord.resolve), or None: the examiner's, its system's, or that of
        another volume of the disk already indexed."""
        if self._zone is ...:
            from . import zoneofrecord

            self._zone = zoneofrecord.resolve(CONFIG, self.disk_name, self.volume.label, self.volume, self.disk,
                                              self.index, self.other_indexes())
        return self._zone

    def other_indexes(self):
        """For each other volume of the disk that is indexed, a function that gives (label, volume, disk, index). Who calls it closes the index."""
        base = self.index_path.parent
        for vol in volumes(self.disk, detect=False):
            path = base / index_file_name(vol.label)
            if vol.label == self.volume.label or not path.exists():
                continue

            def opener(vol=vol, path=path):
                index = open_index(path)
                try:
                    if not index.complete:
                        raise ValueError("an index being built")
                    if other_kind(index.meta(), vol) or other_source(index.meta(), self.disk):
                        raise ValueError("an index of what an earlier build took the volume for")
                    return vol.label, get_volume(self.disk, vol.label, keys=self.keys), self.disk, index
                except BaseException:   # who calls it closes the index it is given; this one it never got
                    index.db.close()
                    raise
            yield opener

    def locale(self) -> tuple[str, str, str, str] | None:
        """The character set (unixtext.Locale) of this volume's Linux or Unix, or of the one on another indexed volume of the disk (unixtext.of_volume). That one is a guess: the
        volume can be another system's, or one that every account can write."""
        from . import unixtext

        found = unixtext.of_volume(self.volume, self.disk, self.index)
        for other in () if found and found.basis == "system" else self.other_indexes():     # /var or /home can be a volume of its own
            try:
                label, volume, disk, index = other()
            except Exception:
                continue
            try:
                theirs = unixtext.of_volume(volume, disk, index)
            finally:
                index.db.close()
            if theirs and (theirs.basis == "system" or not found):
                found = unixtext.Locale(theirs.codec, f"{theirs.source} on volume {label}", "copy", "that volume can be another system's")
                if theirs.basis == "system":
                    break
        return found

    def code_pages(self) -> dict | None:
        """The code pages of this volume's Windows, or of the one on another indexed volume of the disk (ansi.of_volume). That one is a guess, with the
        volume's label as "volume": it can be another computer's."""
        from . import ansi

        found = ansi.of_volume(self.volume, self.disk, self.index)
        for other in () if found and found["basis"] == "system" else self.other_indexes():      # a real Windows anywhere comes before a copy
            try:
                label, volume, disk, index = other()
            except Exception:
                continue
            try:
                theirs = ansi.of_volume(volume, disk, index)
            finally:
                index.db.close()
            if theirs and (theirs["basis"] == "system" or not found):
                found = {**theirs, "source": f"{theirs['source']} on volume {label}"}
                if theirs["basis"] == "system":
                    found |= {"basis": "copy", "volume": label}
                    break
        return found

    def indexed_volumes(self) -> list:
        """(label, disk offset, size, run) of each volume one range of the disk holds, as ops.place_findings takes
        them: run(fn) calls fn(volume, index) when the volume has a complete index here, else run is None. Nothing is
        indexed for this."""
        found = []
        for vol in volumes(self.disk, detect=False):
            if vol.offset is None or not vol.size:
                continue
            probe = Session.__new__(Session)
            probe.disk, probe.source, probe.volume = self.disk, self.source, vol
            path = probe.index_path
            run = None
            if path.exists():
                def run(fn, vol=vol, path=path):
                    index = open_index(path)
                    try:
                        if not index.complete or index.meta().get("volume") != vol.label \
                                or other_kind(index.meta(), vol) or other_source(index.meta(), self.disk):
                            raise ValueError("its index is incomplete or of another volume: index it again")
                        return fn(get_volume(self.disk, vol.label, keys=self.keys), index)
                    finally:
                        index.db.close()
            found.append((vol.label, vol.offset, vol.size, run))
        return found

    def matcher(self, regex: re.Pattern):
        """What an analysis matches the caller's own pattern with. Here the pattern itself: a person can stop it."""
        return regex

    def close(self):
        if self._index is not None:
            self._index.db.close()
        self.disk.close()


# -- formatting ------------------------------------------------------------------------------

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


REF_WITH_SEQUENCE = re.compile(r"@(\d+)-(\d+)")

CARVED_NOTE = ("not in the index: the directory entry at this byte of the volume, decoded where it is (an orphaned "
               "directory's file, as fat-orphans names it by entry_offset, or an entry carved from free space). Read "
               "as a deleted entry: one contiguous run from its first cluster while those clusters are free")


def carved_fat_entry(volume, ref: int) -> dict | None:
    """FAT: an index-row-shaped entry for the 8.3 directory entry at volume byte `ref` when the index has none there
    (the cdexp MCP server's eval round 7: files fat-orphans recovers, as entries the file commands and routes take
    by @N). None on other file systems; ValueError when no entry can be at that byte."""
    if volume is None or volume.fs_type != "fat":
        return None
    from . import fatdeleted
    from .index import _time
    from .names import escape_component, escape_lone_surrogates

    found = fatdeleted.entry_at(volume.fs, ref)
    name = escape_component(escape_lone_surrogates(found.name)) or "?"
    folder = f"/(directory entry at {ref})"
    is_dir = found.is_directory()
    return {"id": None, "path": f"{folder}/{name}", "parent_path": folder, "name": name,
            "kind": "dir" if is_dir else "file", "size": 0 if is_dir else found.size, "ref": ref, "deleted": 1,
            "btime": _time(found, "ctime"), "mtime": _time(found, "mtime"), "ctime": None,
            "atime": _time(found, "atime"), "fn_btime": None, "fn_mtime": None, "link": None, "streams": None,
            "attributes": None, "reparse_tag": None, "ntfs": json.dumps({**found.extra(), "carved": CARVED_NOTE}),
            "fn_ctime": None, "fn_atime": None, "added": None}


AT_REF = re.compile(r"@at:(\d+)")
UDF_CARVED_PATH = re.compile(r"/\(file entry at (\d+)\)")
UDF_CARVED_NOTE = ("the File Entry at this byte of the volume, decoded where it is: an earlier directory version's file, "
                   "as udf-history names it by entry_offset. Its name is in the directory version that listed it, "
                   "not here: udf-history's row gives it. Extents not recorded read as zeros")


def carved_udf_entry(volume, offset: int) -> dict:
    """UDF: an index-row-shaped entry for the (Extended) File Entry at volume byte `offset` (udfhistory.entry_at):
    the files udf-history recovers, as entries the file commands and routes take by `@at:OFFSET`. ValueError when
    none is there."""
    from . import udfhistory

    found = udfhistory.entry_at(volume.fs, offset)
    name = f"(file entry at {offset})"
    times = found.times
    unrecorded = found.embedded is None and any(o is None for o, _ in found.runs)
    extra = {"carved": UDF_CARVED_NOTE, "entry_offset": offset, "unique_id": found.unique_id,
             "contents": "recorded (in the file entry)" if found.embedded is not None else
             ("not recorded" if unrecorded or not found.runs and found.size else "recorded") + found.past_said}
    return {"id": None, "path": f"/{name}", "parent_path": "/", "name": name,
            "kind": "dir" if found.is_dir else "file", "size": 0 if found.is_dir else found.size, "ref": None,
            "deleted": 1, "btime": times.get("btime"), "mtime": times.get("mtime"), "ctime": times.get("ctime"),
            "atime": times.get("atime"), "fn_btime": None, "fn_mtime": None, "link": None, "streams": None,
            "attributes": None, "reparse_tag": None, "ntfs": json.dumps(extra), "fn_ctime": None, "fn_atime": None,
            "added": None}


def at_entry(volume, index, offset: int):
    """`@at:OFFSET`: the entry recorded at that byte of the volume. On UDF the File Entry there (carved_udf_entry);
    on FAT and exFAT, whose @N is already that byte, the same as @N. ValueError on other file systems, or when no
    entry can be there; None when neither the index nor the volume has one."""
    fs_type = getattr(volume, "fs_type", None)
    if fs_type == "udf":
        return carved_udf_entry(volume, offset)
    if fs_type in ("fat", "exfat"):
        return ref_entry(volume, index, offset)
    raise ValueError(f"@at:OFFSET names an entry by the byte it is recorded at, on UDF, FAT and exFAT; this volume "
                     f"is {fs_type}: use @N")


EXT_CARVED_NOTE = ("not in the index: the inode read where it is in its inode table, deleted. A deleted inode keeps no "
                   "name (ext-deleted gives its likely one), and ext4 clears a deleted file's block map, so its "
                   "contents are mostly not readable here; a fast symlink keeps its target (link)")
EXT_SLACK_NOTE = ("a deleted name left in this folder's own directory blocks (in the slack of a live entry), with "
                  "the inode number it named; ")
MAX_EXT_SLACK_NAMES = 4096      # deleted names one listing gives from a folder's directory blocks
MAX_EXT_DIR_BLOCKS = 1024       # directory blocks read for them


def _ext_kind(kind: str | None) -> str | None:
    """A file type as one word, whether a directory entry or an inode gave it ("directory" and "dir" alike)."""
    return "directory" if kind in ("dir", "directory") else kind


def _ext_link(inode: dict) -> str | None:
    """A fast symlink's target, kept in its inode also when deleted; None for others."""
    from . import extdeleted

    data = extdeleted.inline_data(inode) if inode["kind"] == "symlink" and "i_block" in inode else None
    return data.decode("utf-8", "surrogateescape") if data else None


def _ext_size_cleared(inode: dict, kind: str) -> bool:
    """Whether a deleted inode's size of 0 is what clearing it with its block map left (ext3, ext4)."""
    from . import extdeleted

    return inode["size"] == 0 and kind not in ("dir", "directory", "symlink") and "i_block" in inode \
        and not extdeleted.extents(inode) and not extdeleted.inline_data(inode)


def _ext_row(number: int | None, inode: dict, path: str, name: str, extra: dict, kind: str | None = None) -> dict:
    """`number` None: a name whose inode another file holds now, or none: no ref, so nothing reads that file's contents
    or fields as this name's (the commit security review of 26779b6)."""
    fields = extra.get("inode_fields")              # a folder's deleted name: nothing of the inode's is its own
    link = _ext_link(inode) if fields is None and (kind or "symlink") == "symlink" else None
    shown = kind or inode["kind"]
    size = inode["size"] if fields is None else None
    if number is not None and _ext_size_cleared(inode, shown):
        # a deleted inode's size is cleared with its block map (ext3, ext4): 0 is not "an empty file"
        size = None
        extra = {**extra, "size_cleared": True}
        if extra.get("carved"):
            extra["carved"] += ("; its size is not known: the inode's is 0, cleared with its blocks when it was "
                                "deleted (a file that was empty reads the same)")
    return {"id": None, "path": path, "parent_path": path.rsplit("/", 1)[0] or "/", "name": name,
            "kind": "dir" if shown in ("dir", "directory") else "symlink" if shown == "symlink" else "file",
            "size": size, "ref": number, "deleted": 1, "btime": inode["crtime"], "mtime": inode["mtime"],
            "ctime": inode["ctime"], "atime": inode["atime"], "fn_btime": None, "fn_mtime": None, "link": link,
            "streams": None, "attributes": None, "reparse_tag": None,
            "ntfs": json.dumps({**extra, "uid": inode["uid"], "gid": inode["gid"], "mode": inode["mode_octal"],
                                "links": inode["links"], "dtime": inode["dtime"]}),
            "fn_ctime": None, "fn_atime": None, "added": None}


def carved_ext_entry(volume, ref: int) -> dict | None:
    """ext: an index-row-shaped entry for inode `ref` when the index has none (a deleted inode, as ext-deleted lists
    them), read where it is (the MCP server's round r1110, carried over: @1177370, a deleted root-owned symlink, was a
    bare not_found). None on other file systems; ValueError when the inode is past the tables or free."""
    if volume is None or volume.fs_type != "ext":
        return None
    from . import extdeleted

    # ext's own inodes are 1 to 10 (the journal is 8, the resize inode 7), by the format: not the superblock's
    # s_first_ino, which is the evidence's to set, and raising it must hide nothing (the commit security review of
    # a059f62). They are not files: never shown as deleted or orphaned
    if ref != 2 and ref < 11:
        raise ValueError(f"inode {ref} is one of the file system's own reserved inodes (1 to 10), not a file")
    if getattr(volume, "replay", None) is not None:
        raise ValueError(f"inode {ref} has no name on {volume.label}: what is left of deleted files is read from the "
                         f"volume as it lies, {volume.label.removesuffix('@replayed')}")
    inode = extdeleted.Layout(volume.fs).read_inode(ref)
    if inode is None:
        raise ValueError(f"inode {ref} is past the volume's inode tables")
    if inode["mode"] == 0:
        raise ValueError(f"inode {ref} is free (never used, or cleared): no file's fields are left in it")
    state = "deleted" if extdeleted.is_deleted(inode) else ("in use, though the index has no name for it (an orphan, "
                                                             "or made after the index was built)")
    name = f"(inode {ref})"
    row = _ext_row(ref, inode, f"/{name}", name, {"carved": EXT_CARVED_NOTE.replace("deleted.", f"{state}.", 1),
                                                  "inode": ref})
    row["deleted"] = 1 if extdeleted.is_deleted(inode) else 0       # an inode in use is not a deleted entry
    return row


def fat_label_note(volume, folder: dict) -> str | None:
    """FAT: a note for a listing of the root directory, which holds volume label entries (live, and deleted ones)
    that are not files and are not listed (the MCP server's round r1110c, item 5: a label showed only in volinfo).
    None for another folder or file system, or a root with none."""
    if volume is None or volume.fs_type != "fat" or folder["kind"] != "dir" or folder["path"] != "/":
        return None
    from . import volmeta

    fields, notes = {}, []
    try:
        volmeta._fat(volume, fields, notes)
    except Exception:
        return None
    said = []
    if fields.get("label") is not None:
        said.append(f"a volume label entry, {fields['label']!r}"
                    + (f" (written {fields['label_written_local']}, the writer's clock)"
                       if fields.get("label_written_local") else ""))
    said += [n for n in notes if n.startswith("deleted volume label entries")]
    if not said:
        return None
    return ("the root directory also holds " + "; and ".join(said) + ": label entries are not files and are not "
            "listed (volinfo gives them, and read --fat-entries the root's raw entries)")


EXT_SLACK_UNREAD = "its directory blocks were not read for deleted names"     # how ext_slack_entries' note begins then


def ext_slack_entries(volume, folder: dict) -> tuple[list[dict], str | None]:
    """ext: the deleted names a folder's own directory blocks still hold (extdeleted.dir_entries' slack), as deleted
    index-row-shaped entries under it, each with its inode's fields while that inode is still a deleted one (the MCP
    server's round r1110, carried over: ls /tmp listed none of the dozens ext-deleted found there). ([], None) on
    other file systems; a note when there were more than MAX_EXT_SLACK_NAMES or the blocks could not be read."""
    if volume is None or volume.fs_type != "ext" or folder["kind"] != "dir" or folder["ref"] is None \
            or folder["deleted"] or getattr(volume, "replay", None) is not None:       # (the volume's own `ls` does)
        return [], None
    from . import extdeleted
    from .names import escape_component, escape_lone_surrogates

    try:
        layout = extdeleted.Layout(volume.fs)
        inode = layout.read_inode(folder["ref"])
        runs = extdeleted.extents(inode, layout.read_block) if inode else []
    except Exception as exc:
        return [], f"{EXT_SLACK_UNREAD}: {str(exc)[:200]}"
    out, blocks, more = [], 0, False
    seen = set()
    slack: list = []            # (block, entry) of the names left in slack
    live: dict = {}             # inode -> the name a live entry of this folder gives it
    named: dict = {}            # name -> the inode a live entry of this folder gives it
    for _logical, physical, length, _uninit in runs:
        for block in range(physical, physical + length):
            if blocks >= MAX_EXT_DIR_BLOCKS:
                more = True
                break
            blocks += 1
            for found in extdeleted.dir_entries(layout.read_block(block), layout.inodes_count, layout.filetype) or ():
                if found["state"] == "live":
                    live.setdefault(found["inode"], found["name"])
                    named.setdefault(found["name"], found["inode"])
                    continue
                key = (found["inode"], found["name"])
                if key in seen or found["name"] in (b".", b".."):
                    continue    # "." and ".." name no file and would read as a step of the path (the review)
                # every distinct name of the blocks read is kept here (the blocks are the bound): a cap on this
                # list let repeats of one name crowd the others out unsaid (the commit security review of a059f62)
                seen.add(key)
                slack.append((block, found))
    # How many deleted names of this folder give each inode number: an inode's fields are its last holder's, so of
    # several names with one number at most one is the file they describe (the MCP server's round r1112: two names
    # of /tmp shown with one inode's times and size, as if both were that file)
    sharing: dict = {}
    for _block, found in slack:
        if live.get(found["inode"]) != found["name"]:
            sharing[found["inode"]] = sharing.get(found["inode"], 0) + 1
    for block, found in slack:
        if live.get(found["inode"]) == found["name"]:
            continue        # a stale copy of an entry that is live under the same name: nothing was deleted
        if len(out) >= MAX_EXT_SLACK_NAMES:
            more = True
            break
        name = escape_component(escape_lone_surrogates(found["name"].decode("utf-8", "surrogateescape")))
        number = found["inode"]
        held = layout.read_inode(number)
        ref = number
        if held is not None and extdeleted.is_deleted(held):
            # its fields given as the inode's (inode_fields), never as this name's own: they are the last file to
            # hold the number, which may be a later one (the MCP server's round r1218: /tmp's apparmor.config.NRku6G
            # shown with ofs-lib.c's times); ext-deleted weighs which name was that file
            why = (f"inode {number} is deleted too: its fields are given as inode_fields, as the last file to hold "
                   f"that number left them, which may be this name's or a later file's (ext-deleted weighs the "
                   f"names and says which)")
            if sharing.get(number, 0) > 1:
                why += (f". {sharing[number]} deleted names of this folder give inode {number}: the fields are of "
                        f"one file, the last to hold it, so they describe at most one of those names, and are "
                        f"given as inode_fields, not as this name's own size and times (ext-deleted weighs which "
                        f"name was that file's)")
        else:
            ref = None          # another file's now, or none: nothing is read by it for this name
            if number in live:
                # the same inode, live in this folder under another name: a rename leaves the old name here, and
                # a directory block's split leaves a copy (the adversarial review of 2026-11-12: such a name was
                # said to be another file's)
                now = escape_component(escape_lone_surrogates(live[number].decode("utf-8", "surrogateescape")))
                why = (f"inode {number} is live in this folder as {now}: this name is that file's earlier one "
                       f"here (it was renamed), or a deleted file's whose inode number {now} was then given; the "
                       f"directory entries alone do not say which, and the inode's fields are {now}'s, not given "
                       f"here")
            else:
                # which of the two, from the inode bitmap, and so why ext-deleted (deleted inodes only) has no row
                # for it (the MCP server's round r1219: /tmp/ofs-lib.so and .update.php.swp, null times and ref, and
                # no ext-deleted row, with no word why)
                in_use = layout.inode_in_use(number)
                state = ("in use now (by another file, or by this one under a name in another folder, if it was "
                         "moved)" if in_use else
                         "free, with no deletion time kept in it" if in_use is False else
                         "in use or free (the inode bitmap could not be read)")
                why = (f"inode {number} is not a deleted one now: {state}. Its fields are not given, and ext-deleted, "
                       f"which lists deleted inodes, has no row for this name: the name alone is what is left of "
                       f"the file, undated")
            held = {"kind": found["type"] or "file", "size": None, "crtime": None, "mtime": None,
                    "ctime": None, "atime": None, "uid": None, "gid": None, "mode_octal": None,
                    "links": None, "dtime": None, "mode": 0}
        path = f"{folder['path'].rstrip('/')}/{name}"
        extra = {"carved": EXT_SLACK_NOTE + why, "inode": number, "inode_names": sharing.get(number, 1),
                 "block": block, "offset_in_block": found["offset"]}
        # The entry's own type (ext4's dirent file type) against the inode's: a regular file's name whose inode a
        # directory holds now is not that directory (the MCP server's round r1212: /tmp/resolvconf.config.LHjPM6 shown
        # with a directory's times, owner and mode, its inode 1177366 reused by a directory made after the name)
        mismatch = (ref is not None and found["type"] is not None and held.get("kind") is not None
                    and _ext_kind(found["type"]) != _ext_kind(held["kind"]))
        if mismatch:
            extra["carved"] += (f". This entry names a {found['type']}, but inode {number} now holds a "
                                f"{held['kind']}: a later file of that number, not this name's; its fields are given "
                                f"as inode_fields, not as this name's, and nothing is read through it")
        shared = ref is not None and (sharing.get(number, 0) > 1 or mismatch)
        if ref is not None:
            # where the files that held this inode before its last are named (the MCP server's round r1220: /tmp's
            # 37292.c surfaced only in ext-deleted, as an earlier file of the inode a slack name gave, and ls did not
            # point there): ext-deleted reads the journal's copies of the inode, too slow to read for each listing
            extra["earlier_files"] = (f"ext-deleted lists inode {number}: its last file's row, and a row for each "
                                      f"earlier file the journal kept a copy of (earlier_file), with their names and "
                                      f"times; this name may be one of them")
            # several names, or a later file of another type, one inode's fields: kept, as the inode's, and not
            # shown as this name's own, its owner and mode too (the MCP server's round r1204: /tmp's ccK6FJ39.s and
            # ca-certificates.template, both on inode 1177373, read as sharing one file's times and size; round
            # r1212: their times were withheld but their owner still given)
            extra["inode_fields"] = {"kind": held.get("kind"),
                                     "size": None if _ext_size_cleared(held, held.get("kind")) else held["size"],
                                     "link": _ext_link(held),
                                     "created": _time_full(held["crtime"], nine=True)
                                     if held.get("crtime") is not None else None,
                                     "modified": _time_full(held["mtime"], nine=True)
                                     if held.get("mtime") is not None else None,
                                     "changed": _time_full(held["ctime"], nine=True)
                                     if held.get("ctime") is not None else None,
                                     "accessed": _time_full(held["atime"], nine=True)
                                     if held.get("atime") is not None else None,
                                     "uid": held.get("uid"), "gid": held.get("gid"), "mode": held.get("mode_octal"),
                                     "links": held.get("links"), "dtime": held.get("dtime"),
                                     # i_dtime as a time beside the raw seconds (the MCP server's round r1218: a raw
                                     # epoch among ISO times), or, on an inode with no links and a value below any
                                     # real deletion time (1990), the next orphan's inode, as ext-deleted says it
                                     **_dtime_fields(held.get("dtime"), held.get("links"))}
            # One name alone: @N kept (it opens the inode as "/(inode N)", not under this name), its size, times,
            # owner and mode given only as the inode's, the last holder's, which may be a later file (the MCP server's
            # round r1218: apparmor.config.NRku6G shown with ofs-lib.c's times; tests/linuxvm: 10 of 100 names on ext2
            # volumes were not the last holder's)
            held = dict(held, crtime=None, mtime=None, ctime=None, atime=None, uid=None, gid=None,
                        mode_octal=None, links=None, dtime=None)
            if shared:
                # nor is the inode's data given as this name's: opened by ref, every name sharing the inode read its
                # last holder's file (the MCP server's round r1214: /tmp's sh-thd-2797907191 and others on inode
                # 1177364, whose last holder ext-deleted names /tmp/37292.c). The number stays in `inode`, as @N
                ref = None
            if sharing.get(number, 0) > 1:
                extra["carved"] += (f". Its data is not given as this name's either: read the inode as @{number}, "
                                    f"which gives its last holder's file; ext-deleted's likely_name says which name "
                                    f"that was")
        _say_live_namesake(extra, named.get(found["name"]), path)
        out.append(_ext_row(ref, held, path, name, extra, found["type"]))
    note = (f"more deleted names than {MAX_EXT_SLACK_NAMES}, or directory blocks than {MAX_EXT_DIR_BLOCKS}: the "
            f"rest are not listed") if more else None
    return out, note


def _say_live_namesake(extra: dict, inode, path: str) -> None:
    """A deleted name of a folder's blocks that a live entry of the same folder has too: the path is the live file's,
    so anything opening this row by its path reads that file, not this name (the adversarial review of 2026-11-12,
    reproduced 2026-11-20: the GUI downloaded such a row, with no ref, by its path alone). Said in `carved`, and the
    live file's inode given as `live_namesake`."""
    if inode is None:
        return
    extra["live_namesake"] = inode
    extra["carved"] += (f"; a live file of this folder has this name too (inode {inode}): the path {path} opens that "
                        f"file, not this name")


XFS_SLACK_NOTE = ("a deleted name left in a free region of this folder's own directory blocks, with the inode "
                  "number it named; ")
XFS_FTYPES = {1: "file", 2: "dir", 7: "symlink"}


def xfs_slack_entries(volume, folder: dict) -> tuple[list[dict], str | None]:
    """XFS: the deleted names a live folder's own directory blocks still hold in their free regions
    (xfsdeleted.freed_names, as xfs-deleted reads them), as deleted index-row-shaped entries under it, each with the
    times of the inode it named (inode_fields) while that inode is free and keeps its extents. No ref: a free inode is not opened
    as a file here (xfs-deleted reads its old blocks while they are free, and says whether they are). A short-form
    folder (in its inode) keeps no deleted names. ([], None) on other file systems; a note when there were more
    than MAX_EXT_SLACK_NAMES or the blocks could not be read. Asked by the audit of 2026-10-27 (deleted XFS entries
    in the GUI's tree)."""
    if volume is None or volume.fs_type != "xfs" or folder["kind"] != "dir" or folder["ref"] is None \
            or folder["deleted"] or getattr(volume, "replay", None) is not None:       # (the volume's own `ls` does)
        return [], None
    from . import xfsdeleted as X
    from .names import escape_component, escape_lone_surrogates

    fs = volume.fs
    try:
        geo = X.Geometry(fs.sb)
        node = fs.get_inode(folder["ref"])
        if node.inode.di_format not in (2, 3):         # short-form: its entries are in the inode, no free regions
            return [], None
        data = node.open().read(min(X.MAX_DIR_BYTES, MAX_EXT_DIR_BLOCKS * geo.dir_block))
    except Exception as exc:
        return [], f"{EXT_SLACK_UNREAD}: {str(exc)[:200]}"
    live, named = {}, {}
    try:
        for name, child in node.listdir().items():
            live.setdefault(getattr(child, "inum", None), name)
            named.setdefault(name, getattr(child, "inum", None))
    except Exception:
        pass
    out, seen, more = [], set(), False
    for at in range(0, len(data), geo.dir_block):
        for found in X.freed_names(data[at:at + geo.dir_block], geo):
            whole, low = found["inode"], found["inode_low32"]
            number = whole if whole is not None else (low if geo.inode_valid(low) else None)
            key = (number, found["name"])
            if key in seen or found["name"] in (b".", b".."):
                continue
            seen.add(key)
            if len(out) >= MAX_EXT_SLACK_NAMES:
                more = True
                break
            name = escape_component(escape_lone_surrogates(found["name"].decode("utf-8", "surrogateescape")))
            if number is not None and live.get(number) == name:
                continue        # a stale copy of an entry live under the same name: nothing was deleted
            fields, why = None, None
            if whole is None:
                why = (f"its inode number's high 32 bits were overwritten when the region was freed; {low} is its low "
                       f"32 bits" + (", taken as the number (it fits this volume)" if number is not None else
                                     ", which is not an inode number of this volume"))
            held = None
            if number is not None and geo.inode_valid(number):
                agshift = geo.agblklog + geo.inopblog
                try:
                    fs.fh.seek(geo.inode_byte(number >> agshift, number & ((1 << agshift) - 1)))
                    raw = fs.fh.read(geo.inode_size)
                    held = X.deleted_inode(raw, geo) if len(raw) == geo.inode_size else None
                except Exception:
                    held = None
            if held is not None:
                # as the inode's, never as this name's own, as on ext: the entry does not say which file it was of
                fields = {to: _time_full(held[to], nine=True) if held.get(to) is not None else None
                          for to in ("created", "modified", "changed", "accessed")}
                said = (f"inode {number} is free and keeps its extents: its times are given as inode_fields, as the "
                        f"last file to hold that number left them, which may be this name's or a later file's; "
                        f"xfs-deleted reads its old blocks while they are free")
            elif number is not None and number in live:
                said = (f"inode {number} is live in this folder as {escape_component(str(live[number]))}: this name is "
                        f"that file's earlier one here (it was renamed), or a deleted file's whose inode number was "
                        f"then given to it; its fields are not given here")
            else:
                said = (f"inode {number} is not a free inode with extents now: in use, or free with none left (a "
                        f"file made and deleted within one mount leaves none); its fields are not given"
                        if number is not None else "no inode number is left for it")
            path = f"{folder['path'].rstrip('/')}/{name}"
            kind = XFS_FTYPES.get(found["ftype"], "file") if found["ftype"] is not None else "file"
            extra = {"carved": XFS_SLACK_NOTE + "; ".join(filter(None, [why, said])), "inode": number,
                     "inode_low32": low, "offset_in_directory": at + found["offset"]}
            if fields is not None:
                extra["inode_fields"] = fields
            _say_live_namesake(extra, named.get(name), path)
            out.append({"id": None, "path": path, "parent_path": path.rsplit("/", 1)[0] or "/", "name": name,
                        "kind": "dir" if kind == "dir" else "symlink" if kind == "symlink" else "file",
                        "size": None, "ref": None, "deleted": 1, "btime": None, "mtime": None, "ctime": None,
                        "atime": None,
                        "fn_btime": None, "fn_mtime": None, "link": None, "streams": None, "attributes": None,
                        "reparse_tag": None, "ntfs": json.dumps(extra), "fn_ctime": None, "fn_atime": None,
                        "added": None})
        if more:
            break
    note = f"more deleted names than {MAX_EXT_SLACK_NAMES}: the rest are not listed" if more else None
    return out, note


def slack_entries(volume, folder: dict) -> tuple[list[dict], str | None]:
    """The deleted names a folder's own directory blocks still hold: ext (ext_slack_entries) and XFS
    (xfs_slack_entries); ([], None) elsewhere."""
    if volume is not None and volume.fs_type == "xfs":
        return xfs_slack_entries(volume, folder)
    return ext_slack_entries(volume, folder)


SLACK_FS = ("ext", "xfs")       # file systems whose folders' deleted names ls lists from their blocks


def slack_name_folder(index, path: str):
    """The live folder a not-found `path` would be a slack name in (ext and XFS), or None: the index part of
    slack_name, so a caller can take the index's lock for it alone."""
    text = path.rstrip("/")
    if not text or text.startswith("@") or index.meta().get("fs_type") not in SLACK_FS:
        return None
    folder_path, _, name = text.rpartition("/")
    folder = next((r for r in index.lookup_all(folder_path or "/") if r["kind"] == "dir" and not r["deleted"]), None)
    return (folder, name) if folder is not None else None


def slack_name(volume, folder: dict, name: str) -> tuple[str, int | None] | None:
    """ext and XFS: when `name` is one of the deleted names ls lists from live `folder`'s own directory blocks
    (slack_entries), why its path is not found, and the inode it named: such a name has no index entry, so "not
    found" is not an absence (asked by the cdexp MCP server, 2026-11-19, for the API; the CLI's too). None
    otherwise."""
    rows, _ = slack_entries(volume, folder)
    row = next((r for r in rows if r["name"] == name), None)
    if row is None:
        return None
    inode = _ntfs_extra(row).get("inode")
    carved = _ntfs_extra(row).get("carved") or ""
    said = carved[len(EXT_SLACK_NOTE):] if carved.startswith(EXT_SLACK_NOTE) else ""
    # ext gives a ref only while the inode is a deleted one still (ext_slack_entries): with none, the inode is
    # another file's now, or free, and @N would open that, not this name (the cdexp MCP server, 2026-11-19)
    how = (f"open it by its inode as @{row['ref']}" if row["ref"] is not None else
           "no inode number is left for it" if inode is None else
           (f"it is not opened as @{inode}, which would give the inode, not this name: {said}" if said else
            f"inode {inode} is not this name's now (another file's, or free), so @{inode} does not open it")
           if volume.fs_type == "ext" else
           "xfs-deleted reads the blocks of the inode it named while they are free")
    return (f"a deleted name that {folder['path']}'s directory blocks still hold, as ls lists it: it has no index "
            f"entry, so this is not an absence; {how}"), inode


def ref_entry(volume, index, ref: int):
    """The index's entry with ref N, or on FAT the directory entry at byte N decoded where it is (carved_fat_entry),
    or on ext a deleted inode read where it is (carved_ext_entry); None when none. ValueError says why nothing can be
    there."""
    row = index.lookup_ref(ref)
    if row is not None:
        return row
    return carved_fat_entry(volume, ref) or carved_ext_entry(volume, ref)


def entry_with_sequence(volume, index, path: str):
    """(index row, a note or None) for "@SEGMENT-SEQUENCE" on NTFS: the file the journal and $LogFile name that way,
    only while its MFT record still holds it. In use with that sequence: that file. Free with that sequence or the
    next (NTFS adds one when it frees a record): that file, deleted. Anything else: LookupError, as the record holds
    another file now (the cdexp MCP server's eval round r1104: @N gave whatever the segment held, silently)."""
    found = REF_WITH_SEQUENCE.fullmatch(path)
    segment, sequence = int(found[1]), int(found[2])
    if getattr(volume, "fs_type", None) != "ntfs":
        raise LookupError(f"@SEGMENT-SEQUENCE ({path}) names an NTFS file; this volume is "
                          f"{getattr(volume, 'fs_type', None)}: use @N")
    try:
        header = volume.fs.mft.get(segment).header
        now, in_use = header.SequenceNumber, bool(header.Flags & 1)
    except Exception as exc:
        raise LookupError(f"MFT segment {segment} could not be read: {exc}") from None
    row = index.lookup_ref(segment)
    if in_use and now == sequence:
        if row is None:
            raise LookupError(f"no entry with reference {segment}")
        return row, None
    if not in_use and now in (sequence, sequence + 1):
        if row is None:
            raise LookupError(f"MFT segment {segment} is free (sequence {now}), and the index has no entry for it: "
                              f"{segment}-{sequence} was deleted and its name is gone")
        return row, (f"{segment}-{sequence} is deleted: its MFT record is free (sequence {now}, as NTFS leaves it when "
                     f"it frees a record)")
    raise LookupError(f"MFT segment {segment} now holds sequence {now} ({'in use' if in_use else 'free'}), not "
                      f"{sequence}: the file {segment}-{sequence} is gone and its record was used again since; "
                      f"`journal --ref {segment}-{sequence}` lists what the change journal kept of it")


def _time(ns) -> str:
    """UTC time for ns since 1970 (int, or decimal text for values outside 64 bits)."""
    if ns is None:
        return "-"
    try:
        return (_EPOCH + timedelta(microseconds=int(ns) // 1000)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return f"(out of range: {int(ns)} ns since 1970)"


def manifest_times(entry, fs_type: str | None, zone) -> list[str]:
    """btime, mtime, ctime, atime for an export manifest: UTC with a Z, with every fractional digit kept; a FAT (or
    offset-less exFAT) time with no zone of record as its wall clock with no Z, as `ls -l` shows it."""
    from . import zoneofrecord

    both = zoneofrecord.times(entry, fs_type, zone)
    out = []
    for key in ("btime", "mtime", "ctime", "atime"):
        found = both.get(key) or {}
        out.append(found.get("utc") or found.get("local") or _time(entry[key]))
    return out


def _ns(value) -> int | None:
    """An index time (int, or decimal text outside 64 bits) as int ns since 1970."""
    return None if value is None else int(value)


def _time_local(ns) -> str:
    """A time recorded in the writer's local time with no zone (FAT), without the Z that would call it UTC."""
    shown = _time_full(ns)
    return shown[:-1] if shown.endswith("Z") else shown


DTIME_ORPHAN_BELOW = 631_152_000      # 1990-01-01: an i_dtime below it on an unlinked inode is an orphan list link


def _dtime_fields(dtime, links) -> dict:
    """An ext inode's i_dtime, read: {"deleted": ISO time} or {"orphan_next_inode": N}, or neither where it is 0."""
    if not dtime or not isinstance(dtime, int):
        return {"deleted": None}
    if not links and dtime < DTIME_ORPHAN_BELOW:
        return {"deleted": None, "orphan_next_inode": dtime}
    return {"deleted": _time_full(dtime * 1_000_000_000)}


def _time_full(ns, nine: bool = False) -> str:
    """UTC time with all seven fractional digits NTFS stores (100 ns), for `stat`; nine for a time that has
    nanoseconds (APFS, ext4, XFS)."""
    if ns is None:
        return "-"
    ns = int(ns)
    seconds, rest = divmod(ns, 1_000_000_000)
    try:
        whole = (_EPOCH + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S")
    except (ValueError, OverflowError):
        return f"(out of range: {ns} ns since 1970)"
    return f"{whole}.{rest:09d}Z" if nine or rest % 100 else f"{whole}.{rest // 100:07d}Z"


def _size(n) -> str:
    if n is None:
        return "?"
    for unit in ("B", "K", "M", "G", "T"):
        if n < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return str(n)


# NTFS attribute types addressable as NAME:STREAM:$TYPE (Windows stream syntax).
NTFS_ATTRIBUTE_TYPES = {
    "$STANDARD_INFORMATION": 0x10, "$ATTRIBUTE_LIST": 0x20, "$FILE_NAME": 0x30, "$OBJECT_ID": 0x40,
    "$SECURITY_DESCRIPTOR": 0x50, "$VOLUME_NAME": 0x60, "$VOLUME_INFORMATION": 0x70, "$DATA": 0x80,
    "$INDEX_ROOT": 0x90, "$INDEX_ALLOCATION": 0xA0, "$BITMAP": 0xB0, "$REPARSE_POINT": 0xC0,
    "$EA_INFORMATION": 0xD0, "$EA": 0xE0, "$LOGGED_UTILITY_STREAM": 0x100,
}


_EMOJI = EMOJI + ((0xFE0F, 0xFE0F),)


def _emoji(c: str) -> bool:
    """Emoji, emoji modifiers and VS16: the characters a zero-width joiner may join (the GUI uses the same
    ranges, frontend/src/format.ts)."""
    return within(c, _EMOJI)


def _printable(name: str) -> str:
    """Escape non-printable characters (\\xNN, \\uNNNN, \\UNNNNNNNN) so names can be typed back exactly, and those that show as
    nothing or as a blank though they count as printable (names.shows_nothing), so that no two names look the same for them.

    A zero-width joiner between two emoji is part of an emoji sequence (a family, a profession, a flag)
    and is kept; anywhere else it is escaped like any invisible character. Half of a surrogate pair is written as
    the index stores it (\\uD83D, names.py), so a name reads the same in a listing, a manifest and a message."""
    if name.isascii() and name.isprintable():
        return name
    out = []
    for i, c in enumerate(name):
        if c.isprintable() and not shows_nothing(name, i) or (c == "\u200d" and 0 < i < len(name) - 1 and _emoji(name[i - 1])
                               and _emoji(name[i + 1])):
            out.append(c)
        else:
            n = ord(c)
            out.append(f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04X}" if 0xD800 <= n <= 0xDFFF
                       else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}")
    return "".join(out)


_LAYOUT = re.compile(r"(\r\n|\n|\t)")


def _terminal(text: str) -> str:
    """_printable for whole lines of output: line breaks (\\n, \\r\\n) and tabs are kept, everything else that
    is not printable (ESC, BEL, a lone \\r, C1 controls, bidi overrides) is escaped."""
    return "".join(part if part in ("\n", "\r\n", "\t") else _printable(part) for part in _LAYOUT.split(text))


def _ambiguous(name: str) -> bool:
    """A name that reads like something else: a leading space, or a trailing dot or space ("...",
    ". ", "b ", "file. ."). Windows strips trailing dots and spaces, so its tools see another name."""
    return name[:1] == " " or name[-1:] in (".", " ")


def _shown(text: str, path: bool = False, stream: str | None = None) -> str:
    """_printable, quoted shell-style when a name (or, for a path, any component) is ambiguous.

    With `stream`, the result is PATH:STREAM; only the path's components decide the quoting.
    """
    parts = text.split("/") if path else [text]
    if stream is not None:
        text = f"{text}:{stream}"
    shown = _printable(text)
    if any(_ambiguous(p) for p in parts):
        shown = "'" + shown.replace("'", "'\\''") + "'"
    return shown


def _unescape(name: str) -> str:
    return re.sub(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))",
                  lambda m: chr(int(m[1] or m[2] or m[3], 16)), name)


def _ref_hint(row) -> str:
    return f"  @{row['ref']}" if row["deleted"] and row["ref"] is not None else ""


_ATTRIBUTE_FLAGS = [(0x1, "read-only"), (0x2, "hidden"), (0x4, "system"), (0x20, "archive"), (0x100, "temporary"),
                    (0x200, "sparse"), (0x400, "reparse point"), (0x800, "compressed"), (0x1000, "offline"),
                    (0x2000, "not content indexed"), (0x4000, "encrypted (EFS)"), (0x40000, "recall on open"),
                    (0x400000, "recall on data access")]


def _attribute_names(value: int) -> list[str]:
    return [name for bit, name in _ATTRIBUTE_FLAGS if value & bit]


# What the index's `attributes` column holds besides Windows file attributes (NTFS, ReFS, FAT, exFAT, archives): ISO 9660
# file flags, UDF file characteristics, and on the Unix file systems below the POSIX mode (all but HFS+ and APFS were
# read as Windows attributes before 2026-11-21: a 0o100644 file showed as "system, archive, temporary").
POSIX_MODE_FS = frozenset({"hfs", "apfs", "reiserfs", "f2fs", "erofs", "squashfs", "btrfs", "vmfs", "ufs", "qnx", "zfs",
                           "cramfs", "jffs2", "ext", "xfs"})   # ext, XFS: from index.UNIX_READER 2 (2026-12-06)
_ISO_FLAGS = [(0x01, "hidden"), (0x02, "directory"), (0x04, "associated file"), (0x08, "record format"),
              (0x10, "permissions in its extended attribute record"), (0x80, "more extents follow")]
_UDF_FLAGS = [(0x01, "hidden"), (0x02, "directory"), (0x04, "deleted"), (0x08, "parent")]


def attribute_names(value: int, fs_type: str | None) -> list[str]:
    """The `attributes` column as words, read as the file system that wrote it means it."""
    if fs_type in POSIX_MODE_FS:
        from .names import mode_text

        return [f"mode {mode_text(value)} ({value & 0o7777:04o}{f'; {value:#x} as stored, and a mode has 16 bits' if value >> 16 else ''})"]
    if fs_type in ("iso9660", "udf"):
        return [name for bit, name in (_ISO_FLAGS if fs_type == "iso9660" else _UDF_FLAGS) if value & bit]
    return _attribute_names(value)


def _flag(row) -> str:
    return {"dir": "d", "file": "-", "symlink": "l", "junction": "j"}.get(row["kind"], "?") + ("x" if row["deleted"] else " ")


# -- commands --------------------------------------------------------------------------------

def _cloud_opened(name: str) -> str | None:
    """The cloud ("azure", "aws" or "gcp") whose `open` made this name, or None. Such a name has state beyond its
    saved source (a SAS file, an access grant, a reader VM and its token) that only `CLOUD close` cleans up."""
    for cloud, state_file in (("azure", _azure_state_file), ("aws", _aws_state_file), ("gcp", _gcp_state_file)):
        if name in private.load(state_file()):
            return cloud
    return None


def _refuse_cloud_name(name: str, doing: str) -> None:
    cloud = _cloud_opened(name)
    if cloud:
        raise SystemExit(f"{name!r} was opened with `cdexp {cloud} open`: `cdexp {cloud} close {name}` revokes its "
                         f"access and forgets it, then {doing}")


def cmd_add(args):
    check_disk_name(args.name)
    _refuse_cloud_name(args.name, "the name can be used again")
    url = args.url
    if url == "-":
        url = sys.stdin.readline().strip()
    elif url.startswith("@"):
        path = Path(url[1:]).expanduser().resolve()
        path.read_text(encoding="utf-8")  # fail now if unreadable
        url = f"@{path}"
    elif url.startswith("raw:") and Path(url[len("raw:"):]).expanduser().is_file():
        url = f"raw:{Path(url[len('raw:'):]).expanduser().resolve()}"
    elif url.startswith("snapshot:"):
        which, _, child = url.partition("#")
        if Path(child).expanduser().is_file():
            url = f"{which}#{Path(child).expanduser().resolve()}"
    elif not url.startswith(("http://", "https://", "md:", "zpool:", "ldm:", "vg:", "spaces:", "ebs://", "gcp://", "optical:", "chain:", "inner:", "parts:",
                             "parents:", "raw:")):
        url = str(Path(url).expanduser().resolve())
    with private.changing(_sources_file()) as sources:
        sources[args.name] = url
    log(f"saved {args.name} -> {_describe(url)}")


def _describe(value: str, hide_paths: bool = False) -> str:
    """A disk source as it may be shown: URLs without their query or user:password@; with `hide_paths` (a disk
    opened for the session, whose whole URL is held as a secret), a URL as neither host nor path: a path can carry a
    token (a share link), and a host can name an account or bucket (Azure storage, S3)."""
    from .blob import redact_source

    def again(part: str) -> str:
        return _describe(part, hide_paths)
    if value.startswith("@"):
        return f"URL in {value[1:]}"
    value = redact_source(value)        # every URL's query and user:password@ out before any split on +
    if value.startswith("inner:"):
        from .inner import split_outer

        outer, selector = split_outer(value)
        return f"inner:{again(outer)}#{selector}"
    if value.startswith("snapshot:"):
        which, sep, child = value.partition("#")
        return which + (f"#{again(child)}" if sep else "")
    if value.startswith("raw:"):
        return f"raw:{again(value[4:])}"
    if value.startswith("parents:"):   # folders, then the child: each URL redacted
        folders, sep, child = value[len("parents:"):].partition("#")
        return "parents:" + "+".join(again(f) for f in folders.split("+")) + (f"#{again(child)}" if sep else "")
    for prefix in ("chain:", "optical:", "md:", "zpool:", "ldm:", "vg:", "spaces:", "parts:"):  # chains of names, paths and URLs: redact each URL
        if value.startswith(prefix):
            return prefix + "+".join(again(part) for part in value[len(prefix):].split("+"))
    if not value.startswith(("http://", "https://")):
        return value
    if hide_paths:
        return "URL (its host and path are not shown)"
    return recorded(value)


def cmd_limits(args):
    from . import limits
    if args.format == "json":
        print(json.dumps(limits.register(with_caps=args.caps), indent=2))
    else:
        print(limits.text(with_caps=args.caps))


def cmd_validation(args):
    from . import validation
    if args.compare:
        if args.run or args.function or args.output_dir or args.temp:
            raise SystemExit("--compare takes only the runs' folders (and --format)")
        if len(args.compare) < 2:
            raise SystemExit("--compare needs two or more runs")
        try:
            found = validation.compare(args.compare)
        except (ValueError, OSError, KeyError) as exc:
            raise SystemExit(f"--compare: {exc}")
        if args.format == "json":
            print(json.dumps(found, indent=2, default=str))
        else:
            print(f"{found['compared']} requirement and test outcomes compared ({', '.join(found['kind'])}): "
                  + ("the same in every run" if found["same"] else f"{len(found['differences'])} difference(s)"))
            for d in found["differences"]:
                what = d.get("difference") or f"{d.get('first')} -> {d.get('this')}"
                where = " ".join(x for x in (d["function"], d.get("requirement"), d.get("test")) if x)
                print(f"  {d['run']}: {where}: {what}")
        if not found["same"]:
            raise SystemExit(1)
        return
    if not args.run:
        if args.output_dir or args.temp:
            raise SystemExit("--output-dir and --temp go with --run")
        chosen = {f.id for f in validation.select(args.function)}
        if args.format == "json":
            data = validation.published()
            data["functions"] = [f for f in data["functions"] if f["id"] in chosen]
            print(json.dumps(data, indent=2))
        else:
            print(validation.text(chosen))
        return
    if not args.output_dir:
        raise SystemExit("--run needs --output-dir")
    index = validation.run(args.function, args.output_dir, args.temp, log=log)
    if args.format == "json":
        print(json.dumps(index, indent=2))
    failed = [r for r in index["reports"] if r["verdict"].startswith("not met")]
    if failed:
        raise SystemExit(f"{len({r['function'] for r in failed})} function(s) not met; see {args.output_dir}")


def cmd_reproduce(args):
    from . import reproduce
    if args.compare:
        if args.output or args.probe or args.temp or args.fixtures:
            raise SystemExit("--compare takes only the runs' files (and --format)")
        if len(args.compare) < 2:
            raise SystemExit("--compare needs two or more runs")
        runs = [json.loads(Path(p).read_text(encoding="utf-8")) for p in args.compare]
        result = reproduce.compare(runs, [str(p) for p in args.compare])
        print(json.dumps(result, indent=2) if args.format == "json" else reproduce.compare_text(result))
        if result["unexpected"]:
            raise SystemExit(f"{result['unexpected']} difference(s) not expected")
        return
    if not args.output:
        raise SystemExit("give --output FILE for this run, or --compare RUN RUN ...")
    data = reproduce.run(args.temp, args.probe, log=log, fixtures=args.fixtures)
    Path(args.output).write_text(json.dumps(data, indent=2), encoding="utf-8")
    log(f"{len(data['probes'])} probe(s) written to {args.output}")


def cmd_remove(args):
    """Forget a saved name (as Remove in the GUI): the saved URL goes; cached data and keys stay."""
    with private.changing(_sources_file()) as sources:
        if args.name not in sources:
            raise SystemExit(f"unknown name {args.name!r}; see `cdexp sources`")
        _refuse_cloud_name(args.name, "nothing is left to remove")
        del sources[args.name]
    from . import placement

    placement.forget(args.name)
    log(f"removed {args.name}; its cache and any saved keys are kept (`cdexp info` shows the cache path before removal)")


def cmd_sources(args):
    if not args.tree:
        for name, value in sorted(_load_sources().items()):
            _out(f"{name}\t{_describe(value)}")
        return
    for line in source_tree(_load_sources()):
        _out(line)


def source_tree(sources: dict) -> list[str]:
    """Saved names grouped as the GUI's Explorer tree groups them (`sources --tree`)."""
    from . import placement

    def short(guid):
        return f" ({guid[:8]}…)" if guid else ""

    tree: dict = {}
    for name, value in sources.items():
        p = placement.of(name, value)
        if p["cloud"] == "gcp":
            label = f"{p['resource_name']}  [{name}]"
            project, zone = p.get("project") or "unknown project", p.get("zone") or "unknown zone"
            if p.get("instance"):
                path = ["Google Cloud", project, zone, "VM instances", p["instance"], label]
            else:
                path = ["Google Cloud", project, zone, "Disks and snapshots", label]
        elif p["cloud"] == "aws":
            account = f"account {p.get('account') or 'unknown'}"
            label = (f"{p['resource_name']} ({p['resource_id']})" if p.get("resource_name") else p["resource_id"]) \
                + f"  [{name}]"
            region = p.get("region") or "unknown region"
            if p.get("instance"):
                instance = p["instance"] + (f" ({p['instance_name']})" if p.get("instance_name") else "")
                path = ["AWS", account, region, "Instances", instance, label]
            else:
                path = ["AWS", account, region, "Volumes and snapshots", label]
        elif p["cloud"] == "azure":
            tenant = (p.get("tenant_name") or p.get("tenant_id") or "unknown tenant") + short(p.get("tenant_id"))
            sub = (p.get("subscription_name") or p.get("subscription_id") or "unknown subscription") \
                + short(p.get("subscription_id"))
            group = p.get("resource_group") or "unknown resource group"
            if p["kind"] == "blob":
                path = ["Azure", tenant, sub, group, "Storage accounts", p["storage_account"], p["container"],
                        f"{p['blob']}  [{name}]"]
            elif p.get("vm"):
                path = ["Azure", tenant, sub, group, "Virtual machines", p["vm"], f"{p['resource_name']}  [{name}]"]
            else:
                path = ["Azure", tenant, sub, group, "Disks and snapshots", f"{p['resource_name']}  [{name}]"]
        elif p["cloud"] == "local":
            path = ["Local images", f"{name}  ({_printable(p['path'])})"]
        elif p["cloud"] == "web":
            path = ["Web URLs", f"{name}  ({p.get('host')})"]
        else:
            path = ["Unplaced SAS URLs", f"{name}  ({p.get('host')})"]
        node = tree
        for part in path:
            node = node.setdefault(part, {})
    lines: list[str] = []

    def merge(node: dict) -> dict:
        """Azure names are case-insensitive (one resource group comes back as both "Rg" and "RG"): merge
        children that differ only in case, keeping the spelling with lowercase letters."""
        merged: dict = {}
        spelling: dict = {}
        def combine(a: dict, b: dict) -> dict:
            out = dict(a)
            for key, child in b.items():
                out[key] = combine(out[key], child) if key in out else child
            return out

        for key, child in node.items():
            low = key.lower()
            if low in merged:
                merged[low] = combine(merged[low], child)
                if key != key.upper():
                    spelling[low] = key
            else:
                merged[low], spelling[low] = child, key
        return {spelling[low]: merge(child) for low, child in merged.items()}

    tree = merge(tree)

    top = ["Azure", "AWS", "Google Cloud", "Local images", "Web URLs", "Unplaced SAS URLs"]   # as in the GUI

    def walk(node, depth):
        order = (lambda k: (top.index(k) if k in top else len(top), k.lower())) if depth == 0 else str.lower
        for key in sorted(node, key=order):
            lines.append("  " * depth + _printable(key))
            walk(node[key], depth + 1)
    walk(tree, 0)
    return lines


def cmd_locate(args):
    from . import placement

    p = placement.locate(args.name)
    log(f"{args.name}: subscription {p.get('subscription_name') or p.get('subscription_id')}, "
        f"resource group {p.get('resource_group')}")


def cmd_place(args):
    from . import placement

    p = placement.place(args.name, args.resource_id)
    log(f"{args.name}: {p['kind']} {p['resource_name']} in {p['resource_group']}"
        + (f" (VM {p['vm']})" if p.get("vm") else ""))


def _place_at(text: str) -> str:
    """`info -v`: a place on the disk, at:OFFSET[:SIZE]; its listed volumes are shown without being named."""
    if not AT_LABEL.fullmatch(text):
        raise argparse.ArgumentTypeError("info lists every volume of the partition table; -v adds a place it does not "
                                         "list, at:OFFSET or at:OFFSET:SIZE, in bytes, decimal")
    return text


def _lvm_inside(name: str, vol) -> list[str]:
    """What to say of the LVM volumes an unlocked LUKS volume holds, as installers make them: how each is opened."""
    from .disk import _whole_disk_lvm

    found = _whole_disk_lvm(vol)
    lines = [f"volume {_printable(vol.label)} is a physical volume of LVM inside its encryption; each volume of the "
             "group opens as a disk:"] if found else []
    for lvm in found:
        path, note = lvm.label.removeprefix("lvm:"), lvm.description.removeprefix("LVM logical volume").strip()
        lines.append(f"  {_printable(f'vg:{_describe(name)}#{path}')} {_size(lvm.size):>8} {_printable(note)}".rstrip())
    return lines


MAX_PROBLEMS_SHOWN = 20             # of an index's problems, in `info` and the API's volume list


def _index_path(source, disk, label: str) -> Path:
    """Where the index of the volume `label` is kept, if there is one; no folder is made."""
    base = disk.cache_path
    if base is None:
        key = hashlib.sha256((_local_identity(source) + _chain_identity(disk)).encode())
        base = CACHE / f"local-{key.hexdigest()[:24]}"
    return base / index_file_name(label)


def problem_lines(problems: list[str]) -> list[str]:
    """An index's problems as `info` lists them: the first MAX_PROBLEMS_SHOWN, and how many more there are."""
    lines = [f"note: {_printable(problem)}" for problem in problems[:MAX_PROBLEMS_SHOWN]]
    if len(problems) > MAX_PROBLEMS_SHOWN:
        lines.append(f"and {len(problems) - MAX_PROBLEMS_SHOWN} more notes (`cdexp index` prints them all)")
    return lines


def _say_problems(session) -> None:
    """One line on stderr when the index has problems, never the problems themselves: a listing read without them
    can be taken for all the volume held, as the system that wrote it would show it."""
    count = len(session.index.problems())
    if count:
        log(f"note: volume {_printable(session.volume.label)}: {count} problem{'s' if count > 1 else ''} noted when it "
            f"was indexed, which can bear on what is listed or copied: `cdexp info {_describe(session.disk_name)}` "
            f"gives {'them' if count > 1 else 'it'}")


def _short_index(session, paths=None, below: bool = True) -> None:
    """Tell the command's account of the folders its index misses because the disk's source did not answer when it was
    built, where they bear on `paths` (index.Index.unanswered): the command then ends with account.EXIT_STATUS."""
    run = account.current()
    if run is not None:
        folders = session.index.unanswered(paths, below)
        if folders:
            run.index_short(folders, account.rebuild(session.disk_name, session.volume.label))


def _info_replayed(disk, vols, keys) -> None:
    """The volumes whose journal holds what is not in place, as LABEL@replayed, or why there is no such view."""
    from . import replayed

    for vol in vols:
        if vol.fs_type not in replayed.MADE_OF and vol.label not in keys:
            continue
        try:
            view, why = replayed.offered(get_volume(disk, vol.label, keys=keys))
        except (UnlockError, KeyError, SystemExit):
            continue
        if view is not None:
            _out(f"  [{_printable(view.label)}] {_printable(view.description)}")
        elif why:
            _out(f"  [{_printable(vol.label)}] no {_printable(vol.label)}{replayed.SUFFIX} view: {_printable(why)}")


def cmd_info(args):
    session = Session(args, need_volume=False)
    disk = session.disk
    _out(f"source:   {_describe(session.source)}")
    _out(f"size:     {disk.size} ({disk.size / 2**30:.2f} GiB)")
    image = image_format(disk)
    footer = read_footer(disk)
    if image:
        _out(f"image:    {image}")
        lines = list(evidence_lines(disk))
        width = max([17] + [len(key) + 1 for key, _ in lines])
        for key, value in lines:
            _out(f"  {key + ':':<{width}} {value}")
    elif footer:
        _out(f"vhd:      {footer.disk_type} VHD, {footer.current_size / 2**30:.2f} GiB")
    else:
        _out("vhd:      no footer (raw image)")
    if disk.allocated is not None:
        used = sum(end - start for start, end in disk.allocated)
        # a share of the size only where there is one: a 0-byte sparse or page-blob disk raised ZeroDivisionError
        # (the engineering review's D-710)
        share = f" ({100 * used / disk.size:.1f}%)" if disk.size else ""
        _out(f"written:  {used / 2**30:.2f} GiB{share} in {len(disk.allocated)} page ranges")
    if disk.cache_path is not None:
        _out(f"cache:    {disk.cache_path}")
    from .blob import not_pinned_lines

    for line in not_pinned_lines():
        _out(f"version:  {_printable(line)}")
    _out("volumes:")
    keys = load_keys(args.disk)
    all_vols = volumes(disk)
    for place in dict.fromkeys(getattr(args, "at", None) or ()):     # what the table does not list there
        try:
            all_vols += volumes_at(disk, place, detect=True)
        except KeyError as exc:
            raise SystemExit(exc.args[0]) from None
    detached = ...  # looked up at most once, only if needed
    for vol in all_vols:
        where = f"@{vol.offset}" if vol.offset is not None else ""
        kind = vol.fs_type or "-"
        encryption = (detect_encryption if vol.tree else encryption_left)(vol.fh) if not vol.fs_type else None
        if not vol.fs_type and getattr(vol.fh, "cdexp_encrypted", None) in ("apfs", "zfs"):
            encryption = vol.fh.cdexp_encrypted   # encrypted inside the file system (FileVault, ZFS native)
        if not vol.fs_type and not encryption and vol.size > 2 << 30:
            if detached is ...:
                detached = find_detached_header(all_vols)
            if detached:
                encryption = f"luks, header {detached}"
        if not vol.fs_type and not encryption:
            from . import mdraid, spaces

            if spaces.is_member(vol.fh):
                try:
                    member = spaces.parse_member(vol.fh)
                    names = [sp.name for sp in member.spaces.values() if sp.name]
                    kind = f"storage-spaces member (spaces: {', '.join(names) or 'none'}; " \
                           f"open with spaces:DISK1+DISK2...)"
                except spaces.SpacesError as exc:
                    kind = f"storage-spaces member ({exc})"
            elif mdraid.is_md(vol.fh):
                kind = mdraid.describe_member(vol.fh)
            elif swap := describe_swap(vol.fh):
                kind = swap
            elif getattr(vol, "ldm_container", False) or any(mark in vol.description.lower() for mark in ("type=0x42", "af9b60a0-1431-4f62-bc68-3311714a69ad")):
                from . import ldm

                try:
                    said = ldm.describe_member(disk)   # its private header is at the disk's own offsets
                except Exception as exc:               # never the listing's end, whatever the database holds
                    said = f"Windows dynamic disk (its LDM database was not read: {type(exc).__name__})"
                if said:
                    kind = said
        if encryption:
            kind = f"{encryption} ({'key saved' if vol.label in keys else 'locked'})"
        if getattr(vol.fs, "cdexp_mirrored", None):
            where += f"  ($MFT records {vol.fs.cdexp_mirrored} broken: opened through $MFTMirr)"
        if vol.fs_type == "refs":
            kind = f"refs {vol.fs.version}"
            where += f"  ({vol.fs.describe()})"
        _out(f"  [{_printable(vol.label)}] {_size(vol.size):>8} {kind:6} {_printable(vol.description)} {where}")
        for line in problem_lines(recorded_problems(_index_path(session.source, disk, vol.label), vol, disk)):
            _out(f"      {line}")
    # Volume Shadow Copies on volumes cdexp can read (encrypted ones need a saved key).
    for vol in all_vols:
        try:
            if vol.label in keys or vol.fs_type == "ntfs":
                opened = get_volume(disk, vol.label, keys=keys)
                if opened.fs_type != "ntfs":
                    if opened.unlocked and not opened.fs_type:
                        for line in _lvm_inside(args.disk, opened):
                            _out(f"  {line}")
                    continue
                from .disk import shadow_copies

                for index, created, _store in shadow_copies(opened.fh):
                    _out(f"  [{_printable(vol.label)}@vss{index}] Volume Shadow Copy {index} of volume "
                          f"{_printable(vol.label)}, created {_time(created)}")
        except (UnlockError, KeyError, SystemExit):
            continue
    _info_replayed(disk, all_vols, keys)
    # APFS snapshots (listed for a locked volume too: the snapshot list is not encrypted).
    for vol in all_vols:
        if not (vol.tree or "").startswith("apfs:"):
            continue
        from .apple import apfs_snapshots

        try:
            snaps = apfs_snapshots(vol.fh, int(vol.tree[5:]))
        except Exception as exc:
            _out(f"  [{_printable(vol.label)}] snapshots not readable: {_printable(str(exc))[:200]}")
            continue
        for number, name, created, _xid in snaps:
            _out(f"  [{_printable(vol.label)}@snap{number}] APFS snapshot {_printable(name)!r} of volume "
                 f"{_printable(vol.label)}, created {_time(created)}")
    log(str(disk.stats))
    session.close()


def cmd_index(args):
    args.rebuild = True
    session = Session(args)
    meta = session.index.meta()
    _short_index(session)
    print(json.dumps(meta, indent=2))
    session.close()


def _listed_time(row, key: str, fs_type, zone, mode: str, mac_volume: bool = False) -> str:
    """One time for `ls -l`: UTC (the default; a FAT time with no zone of record is its wall clock, no Z), local
    (with its offset), or both."""
    from . import zoneofrecord

    if row[key] is None:
        return "-"
    both = zoneofrecord.times(row, fs_type, zone, mac_volume).get(key) or {}
    # Whole seconds, as ls -l shows times: the fraction dropped, the Z or the offset kept
    utc = re.sub(r"\.\d+", "", both["utc"]) if both.get("utc") else None
    local = re.sub(r"\.\d+", "", both["local"]) if both.get("local") else None
    if mode == "local":
        return local or utc or "-"
    if mode == "both":
        return f"{utc or 'UTC?'} {local or 'local?'}"
    return utc or local or "-"


def cmd_ls(args):
    session = Session(args)
    entry = session.entry(args.path)
    _say_problems(session)
    if entry["kind"] == "dir":
        _short_index(session, entry["path"], below=False)
    rows = session.index.children(entry["path"], include_deleted=not args.no_deleted) if entry["kind"] == "dir" else [entry]
    slack_note = None
    if entry["kind"] == "dir" and not args.no_deleted and session.volume.fs_type in SLACK_FS:
        # deleted names the folder's own blocks still hold, which the index has not (ext and XFS keep them there)
        slack, slack_note = slack_entries(session.volume, entry)
        rows = list(rows) + slack
        if slack:
            log(f"note: {_shown(entry['path'], path=True)}: {len(slack)} deleted name(s) from its directory blocks' "
                f"slack, marked deleted; each names an inode "
                + ("(@N reads it)" if session.volume.fs_type == "ext" else "(xfs-deleted reads its old blocks)"))
    mode = getattr(args, "times", "utc")
    zone = session.zone() if args.long else None
    fs_type = session.volume.fs_type
    from . import zoneofrecord

    mac = fs_type == "exfat" and args.long and zoneofrecord.mac_traces(session.index)
    for row in rows:
        if args.long:
            streams = json.loads(row["streams"] or "{}")
            print(f"{_flag(row)} {_size(row['size']):>8}  {_listed_time(row, 'mtime', fs_type, zone, mode, mac)}  "
                  f"{_listed_time(row, 'btime', fs_type, zone, mode, mac)}  {_shown(row['name'])}"
                  + (f" -> {_printable(row['link'])}" if row["link"] else _link_unread(row))
                  + (f"  [+{len(streams)} stream{'s' if len(streams) > 1 else ''}: {', '.join(map(_printable, streams))}]" if streams else "")
                  + _markers(row))
        else:
            print(_shown(row["name"]) + ("/" if row["kind"] == "dir" else ""))
    why = empty_listing_note(entry, rows, fs_type) or (unread_note(session.index, entry["path"], unnamed=not rows)
                                                        if entry["kind"] == "dir" else None)
    if fs_type == "exfat" and not rows and (empty := exfat_empty_note(session, entry)):
        why = f"{empty}; {why}" if why else empty
    if slack_note:          # said beside any other note, never in place of it
        log(f"note: {_shown(entry['path'], path=True)}: {_printable(slack_note)}")
    label_note = fat_label_note(session.volume, entry)
    if label_note:
        log(f"note: {_shown(entry['path'], path=True)}: {_printable(label_note)}")
    if why:
        log(f"note: {_shown(entry['path'], path=True)}: {_printable(why)}")
    own = json.loads(entry["streams"] or "{}") if entry["kind"] == "dir" else {}
    if own:  # a directory's own streams never show up as a child (the root's especially)
        noun = {"hfs": "extended attribute", "apfs": "extended attribute", "udf": "named stream"}.get(
            session.volume.fs_type, "alternate data stream")
        log(f"note: {_shown(entry['path'], path=True)} itself has {len(own)} {noun}"
            f"{'s' if len(own) > 1 else ''}: {', '.join(map(_printable, own))} (read with cat PATH:STREAM)")
    session.close()


def cmd_tree(args):
    session = Session(args)
    root = session.entry(args.path)["path"]
    _short_index(session, root)
    _say_problems(session)
    gaps = session.index.unreadable()

    def show(path, prefix, depth):
        children = session.index.children(path, include_deleted=not args.no_deleted)
        for i, row in enumerate(children):
            last = i == len(children) - 1
            mark = (" (deleted)" if row["deleted"] else "") + (" (cut short)" if _ntfs_extra(row).get("cut_short") else "")
            if row["kind"] == "dir" and (why := gaps.get(row["path"])):
                mark += (" (not all on this disk)" if why.endswith(NOT_HERE) else " (read in part)" if why.startswith(IN_PART)
                         else " (could not be read)")
            streams = json.loads(row["streams"] or "{}")
            extra = f"  [+{len(streams)} stream{'s' if len(streams) > 1 else ''}]" if streams else ""
            print(f"{prefix}{'└── ' if last else '├── '}{_shown(row['name'])}{'/' if row['kind'] == 'dir' else ''}{mark}{extra}")
            if row["kind"] == "dir" and (args.depth is None or depth < args.depth):
                show(row["path"], prefix + ("    " if last else "│   "), depth + 1)

    print(_printable(root))
    show(root, "", 1)
    session.close()


NTFS_FIRST = 743_731_200 * 1_000_000_000      # 1993-07-27 00:00 UTC, Windows NT 3.1's release: no NTFS time before


def unread_note(index, path: str, unnamed: bool = True) -> str | None:
    """When `path` is a directory the index build could not list, or under one: what is missing, and what to do (ls,
    not found, and the API's X-Cdexp-Note). With `unnamed`, also when the build could not read more directories than
    it kept the names of (index.MAX_UNREADABLE_KEPT): `path` may then be one of them or under one, and saying
    nothing would be saying it was read (the adversarial review of 2026-11-12)."""
    found = index.unread_above(path)
    if found is None:
        more = index.unread_unnamed() if unnamed else 0
        if not more:
            return None
        return (f"{more} directories the index build could not read are not named in the index (it keeps the first "
                f"{len(index.unreadable())}): this path may be one of them or under one, so what is missing here may "
                f"be missing from the index, not absent from the volume; {meta_try_again(index.meta())}")
    directory, why = found
    here = "/" + path.strip("/") if path.strip("/") else "/"
    return (f"{'this directory' if directory.casefold() == here.casefold() else directory[:300]} "
            + (f"was read in part when the index was built ({why[len(IN_PART):]}): some of its entries can be missing from "
               f"the index{'' if why.endswith(NOT_HERE) else ', or wrong'}; " if why.startswith(IN_PART) else
               f"could not be read when the index was built ({why}): what it holds is missing from the index, not "
               f"absent from the volume; ") + ("index the volume again to try it again"
                                           if index.meta().get("unanswered_dirs") is None or index.unanswered(directory, below=False)
                                           else "indexing again would not bring them back: they are not on this disk" if why.endswith(NOT_HERE)
                                           else "indexing again would not bring it back: it is damaged or overwritten on the disk"))


def folder_gap(index, entry) -> str | None:
    """unread_note of a folder that is itself one the index could not list, or not whole; None for any other entry (stat, and
    the API's `entry_note`)."""
    if entry["kind"] != "dir" or entry["deleted"] or entry["path"] not in index.unreadable():
        return None
    return unread_note(index, entry["path"])


def empty_listing_note(entry, rows, fs_type) -> str | None:
    """Why a deleted directory lists nothing, where the volume tells; what a live exFAT directory that lists nothing
    was read from; and a live exFAT directory whose clusters the allocation bitmap marks free, listing or not (ls, and
    the API's X-Cdexp-Note)."""
    if entry["kind"] != "dir":
        return None
    if not entry["deleted"]:
        return _exfat_dir_note(_ntfs_extra(entry).get("exfat_dir"), rows) if fs_type == "exfat" else None
    if rows:
        return None
    state = _ntfs_extra(entry).get("exfat_deleted") if fs_type == "exfat" else None
    if state and state["contents"] == "first cluster in use again":
        return ("a deleted directory whose first cluster is in use again"
                + (f"; a live directory starts there now: {state['now_at']}" if state.get("now_at") else ""))
    if fs_type == "udf" and entry["mtime"] is None and entry["btime"] is None:
        return ("a deleted UDF directory whose own file entry is gone (no times, nothing listed here); earlier "
                "versions of the directories may still list it and what it held: udf-history")
    return None


def _exfat_dir_note(state, rows) -> str | None:
    """The note on a live exFAT directory (index.py's exfat_dir; none in an index built before EXFAT_READER 3)."""
    if not state:
        return None
    if state.get("error"):
        return None if rows else f"its clusters could not be followed ({state['error']}), so nothing was read"
    count, free = state.get("clusters") or 0, state.get("free")
    said = []
    if free:
        said.append(f"{free} of its {count} cluster{'s' if count != 1 else ''} (from cluster {state['cluster']}) "
                    f"{'is' if free == 1 else 'are'} marked free in the allocation bitmap, though the directory is "
                    f"live: the volume disagrees with itself (removed uncleanly, or crafted), and the next file "
                    f"written may overwrite what it lists")
    if not rows:
        said.append("no first cluster, so nothing was read: an empty directory, or its entry was damaged" if not count
                    else f"nothing listed from its {count} cluster{'s' if count != 1 else ''} (from cluster "
                         f"{state['cluster']}, at volume offset {state.get('offset')}): they were read, and the "
                         f"directory is not missing from the index (its raw bytes: read -v VOLUME DISK OFFSET)")
    return "; ".join(said) or None


MAX_EMPTY_PEEK = 64 << 10        # bytes of a folder that lists nothing read to say whether it is empty


def exfat_empty_note(session, entry) -> str | None:
    """Whether a live exFAT folder that lists nothing is empty, by its own first entries, read now (the MCP server's
    round r1224, a repeat: ls of an empty $R folder said what was read, and not that it is empty). An entry of type 0
    ends a folder. Never "empty" of sectors the image's acquisition could not read, which are zeros too."""
    from .ops import unread_in_runs

    state = _ntfs_extra(entry).get("exfat_dir") if entry["kind"] == "dir" and not entry["deleted"] else None
    if not state or state.get("error") or state.get("offset") is None:
        return None
    volume, at = session.volume, state["offset"]
    size = min(volume.fs.cluster_size, MAX_EMPTY_PEEK)
    try:
        volume.fs.fh.seek(at)
        data = volume.fs.fh.read(size)
    except Exception as exc:        # noqa: BLE001 - said, and the listing stands
        return f"whether it is empty is not known: its first cluster could not be read ({_printable(str(exc))[:200]})"
    if len(data) < size:
        return "whether it is empty is not known: its first cluster lies past the end of the image"
    if unread_in_runs(session, [(at, size)]):
        return ("whether it is empty is not known: its first cluster has sectors the image says its acquisition could "
                "not read, which are zeros in the image")
    end = next((i for i in range(0, size, 32) if data[i] == 0), size)
    if end:
        return (f"it is not empty: its first {size} bytes hold {end // 32} entries"
                + (" before the end marker" if end < size else "") + ", none of them listed (deleted ones left out, or "
                "entries that do not decode)")
    left = size - data[32:].count(0) - 32
    return ("it is empty: its first entry is the end marker" + (
        f", though {left} of the next {size - 32} bytes are not zero (entries may have been there before: read them)" if left
        else f", and the next {size - 32} bytes are zeros"))


HOLDER_UNKNOWN = "not known: the disk's source did not answer while the files' locations were read; run it again"


def _held_now(session, row, cluster, table=None) -> str | None:
    """FAT and exFAT: the live files whose data is in a deleted entry's clusters now (its first cluster and size, as
    owner.py places it), or None; HOLDER_UNKNOWN when that could not be read. `table` is owner.build's, when the caller
    asks for many (built here otherwise)."""
    from . import owner

    if not isinstance(cluster, int) or cluster < 2:
        return None
    start = owner.cluster_start(session.volume, cluster)
    if start is None:
        return None
    unit = session.volume.fs.cluster_size
    try:
        table = table if table is not None else owner.build(session.volume, session.index, log)
        end = start + max(1, -(-(row["size"] or 0) // unit)) * unit
        found, more = owner.overlapping(session.index, table, start, end)
    except owner.NotBuilt:
        return HOLDER_UNKNOWN
    except Exception:
        return None
    live = []
    name = row["path"].rsplit("/", 1)[-1].lower()
    for item in found:
        if item["deleted"]:
            continue
        said = _printable(item["path"])
        # the same name and size over its first cluster: this file moved, not another one (the MCP server's round r1220:
        # the USB case's /NGDC_blank.doc "belongs to another file now", held by /NGDC things/NGDC_blank.doc)
        try:
            holder = session.index.lookup(item["path"])
        except Exception:
            holder = None
        leaf = item["path"].rsplit("/", 1)[-1].lower()
        same_size = holder is not None and holder["size"] == row["size"]
        if same_size and leaf == name:
            said += (" (the same name and size, over this entry's first cluster: likely this file, moved there, as "
                     "a move writes a new entry and marks the old one deleted)")
        elif same_size and leaf.startswith("$r") and "/$recycle.bin/" in item["path"].lower() + "/" \
                and leaf.rsplit(".", 1)[-1:] == name.rsplit(".", 1)[-1:] and "." in name:
            said += (" (the same size and extension, over this entry's first cluster: likely this file, moved to "
                     "the Recycle Bin, which renames it $R...)")
        live.append(said)
    return ", ".join(live) + (f" and {more} more" if more else "") if live else None


def reused_note(session, row) -> str | None:
    """For a deleted FAT or exFAT entry whose clusters are in use again: the live files that hold them now, as a
    clause to add to the error of a read that failed for it (the cdexp MCP server's round 12: hash_files said only
    that the clusters were in use, not by what). None for any other entry."""
    if not row["deleted"] or session.volume.fs_type not in ("fat", "exfat"):
        return None
    extra = _ntfs_extra(row)
    state = extra.get("exfat_deleted") or extra.get("fat_deleted") or {}
    if "in use again" not in str(state.get("contents") or ""):
        return None
    held = _held_now(session, row, state.get("cluster"))
    if held == HOLDER_UNKNOWN:
        return f"its clusters are in use again, by which file is {held}"
    return (f"its clusters are held now by {held}" if held else
            "its clusters are in use again by data no indexed file holds (an orphaned directory's file, or metadata)")


def _shared_said(state: dict) -> list[tuple[str, str]]:
    """stat's line for a deleted file whose clusters another deleted entry claims too (FAT and exFAT: fatdeleted.Claims;
    NTFS: index._mark_claims)."""
    other = state.get("shared_with")
    if not other:
        return [("clusters also claimed by", "not known: the volume has more deleted entries than cdexp compares, so these "
                 "contents may be another deleted file's")] if state.get("shared_unchecked") else []
    why = "deleted too, with the same first cluster and time created: an earlier name of this file, or another file, " \
          "whose contents these may be" if state.get("shared_same_time") else \
          "deleted too: one was written over the other, so these contents may be that one's"
    return [("clusters also claimed by", f"{_printable(other)} ({why})")]


def _exif_fields(session, row, file_type: str | None = None, opened=None) -> list[tuple[str, str]]:
    """stat's lines for a photo: where its GPS says it was taken, and when (exif.py); none when it says neither."""
    from . import exif

    if opened is None and not (exif.is_image_name(row["name"]) or file_type in exif.IMAGE_TYPES):
        return []
    try:
        fh = opened if opened is not None else files.open_entry(session.volume, row)[0]
    except Exception:
        return []
    photo = exif.read(fh, row["size"])
    fields = []
    if photo.latitude is not None:
        extra = [photo.map_datum or "datum not recorded"]
        if photo.altitude is not None:
            extra.append(f"altitude {photo.altitude:g} m")
        if photo.gps_time:
            extra.append(f"GPS time {photo.gps_time}")
        fields.append(("GPS position", f"{photo.latitude}, {photo.longitude} ({_printable('; '.join(extra))})"))
        for sign in photo.gps_edit_signs:
            fields.append(("GPS edit sign", _printable(sign)))
    if photo.datetime_original:
        local = "DateTimeOriginal" in photo.local_times
        fields.append(("taken (EXIF DateTimeOriginal)", photo.datetime_original +
                       ("  (the writer's local clock, the camera's or the software's, no offset "
                        "recorded)" if local else "")))
    return fields


def refs_data_note(fs, row) -> str | None:
    """ReFS: why a file's bytes read as zeros where its data stream says so: every extent sparse or unwritten (no
    clusters behind its size), or a valid data length short of its size. None where its data is allocated whole. (On
    a Windows 11 Dev Drive volume detached before a flush, every file kept its size and read as zeros, its one extent
    sparse, while its text lay in the volume's free space: the RTX laptop's ReFS image of 2026-12-03.)"""
    try:
        entry = fs.lookup(row["path"], row["ref"])
        data = next((st for st in fs.streams(entry) if st.name == ""), None) if entry is not None else None
    except Exception:
        return None
    if data is None or data.inline is not None or not data.size:
        return None
    if data.extents and all(e.sparse or e.unwritten for e in data.extents):
        clusters = sum(e.length for e in data.extents)
        return (f"not allocated: its {clusters} cluster(s) are all sparse or unwritten, with no disk space behind "
                f"them, so its {data.size} bytes read as zeros though its size was recorded: a sparse file, or a "
                f"write the volume never committed (its contents, if written, may lie in free space)")
    if data.valid < data.size:
        return (f"valid data length {data.valid} of {data.size} bytes: the {data.size - data.valid} after it read "
                f"as zeros (written past it, or never written)")
    return None


def cmd_stat(args):
    session = Session(args)
    row = session.entry(args.path)
    fields = [("path", row["path"]), ("kind", row["kind"]), ("size", row["size"]),
              ("ref", row["ref"]), ("deleted", bool(row["deleted"]))]
    if session.volume.fs_type == "refs" and row["ref"] is not None:
        # Windows' 128-bit ID puts the directory in the high 64 bits on ReFS 3.x and in the low 64 bits on 1.x;
        # shown here the same way on both.
        fields.insert(4, ("file id", f"0x{row['ref'] >> 32:x}:0x{row['ref'] & 0xFFFFFFFF:x} (directory:file)"))
    if session.volume.fs_type == "refs" and row["kind"] == "file" and (row["size"] or 0) > 0:
        said = refs_data_note(session.volume.fs, row)
        if said:
            fields.append(("data", said))
    origin = getattr(session.volume.fs, "origin", None)   # the Mac as it boots: which volume holds this entry
    found = origin(row["ref"]) if callable(origin) and row["ref"] is not None else None
    if found:
        fields.append(("on", f"{found[0]}, inode {found[1]}"))
    if row["link"]:
        fields.append(("link", row["link"]))
    labels = {"btime": "created", "mtime": "modified", "ctime": "changed (metadata)", "atime": "accessed",
              "fn_btime": "$FILE_NAME created", "fn_mtime": "$FILE_NAME modified",
              "fn_ctime": "$FILE_NAME changed", "fn_atime": "$FILE_NAME accessed",
              "added": "added to its folder"}
    from . import timestamps

    keys = row.keys()
    from . import zoneofrecord

    zone = session.zone()
    pairs = zoneofrecord.times(row, session.volume.fs_type, zone,
                               session.volume.fs_type == "exfat" and zoneofrecord.mac_traces(session.index))
    found = indexed_offsets(row) if session.volume.fs_type == "exfat" else None
    zones = dict(zip(("btime", "mtime", "atime"), found)) if found else {}
    for key, label in labels.items():
        if key in keys and row[key] is not None:
            # Whole seconds or milliseconds mean something only where times are finer (not FAT, exFAT, HFS+)
            coarse = session.volume.fs_type in ("fat", "exfat", "hfs", "iso9660", "udf")
            mark = None if coarse else timestamps.precision(_ns(row[key]))
            nine = session.volume.fs_type in ("apfs", "ext", "xfs")   # nanosecond times
            both = pairs.get(key) or zoneofrecord.pair(_ns(row[key]), False, zone)
            if session.volume.fs_type == "ntfs" and _ns(row[key]) < NTFS_FIRST and not both.get("flag"):
                both = {**both, "flag": "before NTFS existed (Windows NT 3.1, 1993): a time cleared or forged, "
                                        "not one Windows wrote"}
            if key in zones:   # the offset as recorded, or, for an entry macOS wrote, what that recording means
                mac = both.get("basis", "").startswith("recorded by macOS") or "macOS's inverted sign" in \
                    both.get("basis", "")
                mark = ", ".join(filter(None, [mark, both["basis"] if mac else _zone_note(zones[key])]))
            shown = (both["utc"] if both["utc"] and not nine else _time_full(row[key], nine) if both["utc"]
                     else "UTC unknown")
            if both["local"]:
                shown += f"  local {both['local']}"
            if both.get("note"):
                mark = ", ".join(filter(None, [mark, both["note"]]))
            if both.get("flag"):
                mark = ", ".join(filter(None, [mark, "! " + both["flag"]]))
            fields.append((label, shown + (f"  ({mark})" if mark else "")))
    fields.append(("zone", f"{zone.label} ({zone.source})" if zone else
                           "none: " + ("FAT records the writer's local time with no zone, so UTC is unknown"
                                       if session.volume.fs_type == "fat" else "local times are not shown")
                           + f"; set one with `cdexp zone {_printable(session.disk_name)} -v "
                             f"{_printable(session.volume.label)} ZONE`"))
    if session.volume.fs_type == "ntfs" and "fn_ctime" in keys:
        si = tuple(_ns(row[k]) for k in ("btime", "mtime", "ctime", "atime"))
        fn = tuple(_ns(row[k]) for k in ("fn_btime", "fn_mtime", "fn_ctime", "fn_atime"))
        shown = timestamps.pattern(si, fn)
        if shown:
            fields.append(("time pattern", shown))
        dos = _ntfs_extra(row).get("fn_dos")
        if dos:
            for name, value in zip(("created", "modified", "changed", "accessed"), dos):
                fields.append((f"$FILE_NAME (8.3) {name}", _time_full(value)))
    if row["ref"] is not None:
        names = session.index.db.execute("SELECT COUNT(*) FROM entries WHERE ref = ? AND deleted = ?",
                                         (row["ref"], row["deleted"])).fetchone()[0]
        if names > 1:
            fields.append(("hard links", f"{names} names for this {'MFT record' if session.volume.fs_type == 'ntfs' else 'file' if session.volume.fs_type == 'refs' else 'inode'}"))
    if row["kind"] == "file" and row["size"]:   # what the contents are, and whether the extension says so
        kind = files.file_type(session.volume, row)
        said = kind["file_type"] or "not recognized"
        if kind["file_type"] is None:
            try:
                files.open_entry(session.volume, row)
            except files.ContentsUnavailable:
                said = "not known: its contents cannot be read"
            except Exception:       # said where they are read
                pass
        fields.append(("file type", said))
        if kind["type_mismatch"]:
            fields.append(("type mismatch", kind["type_mismatch"]))
        fields.extend(("shows its folder as", desktopini.said(r)) for r in desktopini.of_entry(session.volume, row))
        fields.extend(_exif_fields(session, row, kind["file_type"]))
    if session.volume.fs_type == "ntfs" and row["deleted"] and row["ref"] is not None:
        shared = files.ntfs_shared_with(row, session.index)
        if row["kind"] == "file" and row["size"]:       # whether its clusters are its own still
            try:
                state = files.ntfs_clusters_in_use(session.volume.fs, session.volume.fs.mft.get(row["ref"]),
                                                   files.ntfs_shared(row))
            except Exception as exc:
                state = {"contents": f"whether its clusters are in use again: {account.NOT_READ}"} \
                    if unanswered(exc) else None
            if state:
                fields.append(("contents", state["contents"]))
        for stream, other in shared.items():
            for what, who in _shared_said({"shared_with": other}):
                fields.append((f"{_printable(stream)}: {what}" if stream else what, who))
    exfat_state = _ntfs_extra(row).get("exfat_deleted") if session.volume.fs_type == "exfat" else None
    if exfat_state:   # a deleted exFAT entry: what can be said of its contents (index._exfat_deleted_state)
        fields.append(("first cluster", exfat_state.get("cluster")))
        fields.append(("contents", exfat_state["contents"] + (f"; a live directory starts there now: "
                                                             f"{_printable(exfat_state['now_at'])}"
                                                             if exfat_state.get("now_at") else "")))
        fields.extend(_shared_said(exfat_state))
        if "in use again" in exfat_state["contents"]:
            held = _held_now(session, row, exfat_state.get("cluster"))
            if held:
                fields.append(("held now by", held))
    elif session.volume.fs_type == "exfat" and row["ref"] is not None and not row["deleted"] and row["path"] != "/":
        try:   # a live entry: where its data starts and how its clusters are found
            live = session.volume.fs.entry_at(row["ref"])
        except Exception:
            live = None
        if live is not None and live.allocated and live.first_cluster >= 2:
            start = session.volume.fs.cluster_offset(live.first_cluster)
            fields.append(("first cluster", f"{live.first_cluster} (volume byte {start})"))
            fields.append(("cluster chain", "contiguous (NoFatChain: the FAT is not used)" if live.contiguous else
                                            "the FAT's chain"))
        if live is not None and live.valid < live.size:
            fields.append(("valid data length", f"{live.valid} of {live.size} bytes (the rest reads as zeros)"))
    recovered = _ntfs_extra(row).get("fat_deleted") if session.volume.fs_type == "fat" else None
    if recovered:   # a deleted FAT entry (fatdeleted.py): what was recovered, and how far to trust it
        fields.append(("8.3 name", f"{_ntfs_extra(row).get('fat_short')} (first character "
                                   f"{recovered.get('first_char', '?')})"))
        fields.append(("name from", f"{recovered['name_from']}; long name entries: {recovered.get('long_name', '?')}"))
        if recovered.get("read_in"):
            fields.append(("entry read in", recovered["read_in"]))
        if "recorded_cluster" in recovered:
            fields.append(("first cluster", f"{recovered['recorded_cluster']} as recorded, under a geometry that is not "
                                            f"this volume's"))
        elif "cluster_candidates" in recovered:
            shown = ", ".join(map(str, recovered["cluster_candidates"]))
            fields.append(("first cluster", f"{recovered['cluster'] if recovered['cluster'] is not None else '?'} "
                                            f"(from {recovered['cluster_from']}; candidates {shown})"))
        else:
            fields.append(("first cluster", recovered["cluster"]))
        notes = {fatdeleted.READABLE: "read as one contiguous run from the first cluster, whose clusters are all free "
                                      "(the FAT chain was freed: a fragmented file is wrong after its first fragment, "
                                      "and so is one written over by a file deleted since)",
                 fatdeleted.IN_USE: "not readable: some of those clusters belong to other files now",
                 fatdeleted.AMBIGUOUS: "not readable: the first cluster is one of the candidates (read them with "
                                       "`cdexp read`)",
                 fatdeleted.OUTSIDE: "not readable: the first cluster is outside the data area",
                 fatdeleted.UNPLACED: f"not readable: {fatdeleted.UNPLACED}"}
        if recovered["contents"] in notes:
            fields.append(("contents", notes[recovered["contents"]]))
        fields.extend(_shared_said(recovered))
        held = _held_now(session, row, recovered["cluster"]) if recovered["contents"] == fatdeleted.IN_USE else None
        if held:
            fields.append(("held now by", held))
    from . import neverread

    for name, gap in neverread.of_entry(session.volume, session.disk, row):
        fields.append((f"never read (stream {name})" if name else "never read", gap.said() if gap else neverread.NOT_KNOWN))
    second = "; ".join(filter(None, (files.damage_passed_said(session.volume, row),     # (a file's chain was followed for
                                      files.not_checked_said(session.volume, row))))    # its type, above)
    if gap := folder_gap(session.index, row):
        fields.append(("listing", gap))
    kept = _ntfs_extra(row).get("recovery_note") or ""
    if second and (second not in kept or kept in second):       # (JFFS2: what is kept can say it and more)
        fields.append(("note", second))
    if (_ntfs_extra(row).get("recovery_note") or second) not in second:     # what a deleted entry was read from; what is odd in a live one
        fields.append(("recovered" if row["deleted"] else "note", _ntfs_extra(row)["recovery_note"]))
    for earlier in _ntfs_extra(row).get("attribute_history") or ():  # JFFS2: attributes since removed or replaced
        fields.append(("earlier attribute", f"{_printable(earlier['name'] or '?')}="
                                            f"{_printable(earlier['value'] if earlier['value'] is not None else '?')} "
                                            f"({earlier['state']})"))
    attributes = row["attributes"] if "attributes" in row.keys() else None
    if attributes and session.volume.fs_type == "ext":
        pass                # ext's owner, group and mode are read from its inode below, with the users' names
    elif attributes and session.volume.fs_type in POSIX_MODE_FS:
        fields.append(("mode", attribute_names(attributes, session.volume.fs_type)[0][len("mode "):]))
        ids = _ntfs_extra(row)
        if isinstance(ids.get("uid"), int) and isinstance(ids.get("gid"), int) and not row["deleted"]:
            fields.append(("owner", f"uid {ids['uid']}, gid {ids['gid']}"))
    elif attributes:
        fields.append(("attributes", f"{attributes:#x} "
                                     f"({', '.join(attribute_names(attributes, session.volume.fs_type)) or 'none'})"))
    if flags := _ntfs_extra(row).get("bsd_flags"):
        from .apple import flag_names

        fields.append(("flags", f"{', '.join(flag_names(flags))} ({flags:#x})"))
    if (held := _ntfs_extra(row)).get("posix_mode") is not None:        # Rock Ridge
        fields.append(("mode", attribute_names(held["posix_mode"], "hfs")[0][len("mode "):]))
        fields.append(("owner", f"uid {held['uid']}, gid {held['gid']}"))
    if session.volume.fs_type == "refs" and row["kind"] == "file" and not row["deleted"]:
        from .refs.fs import RefsFS

        if isinstance(session.volume.fs, RefsFS):
            found = session.volume.fs.lookup(row["path"], row["ref"])
            if found is not None:
                shared, total = session.volume.fs.sharing(found)
                if shared:
                    fields.append(("shared clusters", f"{shared} of {total} (other files point at the same clusters: "
                                                      f"block clone or deduplication)"))
    if session.volume.fs_type == "refs" and files.refs_rebuilt(session.volume, row):
        fields.append(("data", files.REFS_REBUILT))
    if session.volume.fs_type == "archive":
        from .archive import ArchiveError, details_for

        try:
            fields.extend(details_for(session.volume.fs, row))
        except ArchiveError as exc:
            fields.append(("archive", f"member details unreadable: {exc}"))
    if session.volume.fs_type == "ntfs" and row["ref"] is not None and row["kind"] == "file":
        try:
            valid = files.valid_data_length(session.volume.fs.mft.get(row["ref"]))
        except Exception:
            valid = None
        if valid is not None and row["size"] and valid < row["size"]:
            fields.append(("valid data length", f"{valid} (bytes past it read as zeros; `cat --raw` shows the disk)"))
    tag = row["reparse_tag"] if "reparse_tag" in row.keys() else None
    if tag is not None:
        from .mftfast import REPARSE_NAMES

        fields.append(("reparse", "interix symlink" if tag == 0 else f"{REPARSE_NAMES.get(tag, 'unknown')} ({tag:#010x})"))
    if tag == files.DEDUP_TAG and session.volume.fs_type == "ntfs" and row["kind"] == "file":
        fields.extend(_dedup_fields(session, row))
    for name, size in json.loads(row["streams"] or "{}").items():
        fields.append((f"stream :{_printable(name)}", size))
    if session.volume.fs_type == "ext":
        from . import linuxusers

        owner = linuxusers.ext_owner(session.volume, session.disk, session.index, row)
        if owner:
            reused = "  (the inode is read as it is now: a deleted entry's may hold another file)" \
                if row["deleted"] else ""
            fields.append(("owner", f"{owner['uid']}" + (f" ({owner['user']})" if owner["user"] else "")))
            fields.append(("group", f"{owner['gid']}" + (f" ({owner['group']})" if owner["group"] else "")))
            fields.append(("mode", f"{owner['permissions']} ({owner['mode']}, {owner['file_type']}){reused}"))
            fields.append(("links", owner["links"]))
            if owner["dtime"]:
                fields.append(("deleted at", f"{_time(owner['dtime'] * 1_000_000_000)} (i_dtime)"))
    from . import appledouble, xattrs

    def attributes(what, held, note=""):
        fields.append((what, f"{len(held['attributes'])}{note}"))
        for a in held["attributes"]:
            said = a["meaning"] or a["preview"]
            digest = f"  (SHA-256 {a['sha256']})" if a["sha256"] and "value_hex" not in a else ""
            fields.append((f"  {_printable(a['name'])}", f"{a['size']} bytes, {_printable(a['where'])}" + (f": {_printable(said)}" if said else "") + digest))
        fields.extend(("  not read", _printable(p)) for p in held["problems"])

    held = xattrs.details(session.volume, row)              # those of READ_ON
    if held:
        attributes("extended attributes", held, "  (the inode is read as it is now: a deleted entry's may hold another file)" if row["deleted"] else "")
    if (shown := appledouble.mac_name(row["name"])) is not None:
        fields.append(("name on a Mac", _printable(shown)))
    if (leads := appledouble.link_of(session.volume, session.disk, row)) is not None:
        fields.append(("link kept as a file", f"-> {_printable(leads)}"))
    double = appledouble.details(session.volume, session.disk, session.index, row)
    if double:
        attributes("AppleDouble", double, "  (kept by macOS in a ._ file)")
    if session.volume.fs_type == "ntfs":
        from . import ntfsmeta

        info = ntfsmeta.details(session.volume.fs, row)
        if "owner" in info:
            fields.append(("owner", info["owner"]))
        if info.get("group"):
            fields.append(("group", info["group"]))
        if "short_name" in info:
            note = "" if info["short_name_generated"] else \
                "  (not derived from the long name: left by a rename, or set with SetFileShortName)"
            fields.append(("8.3 short name", info["short_name"] + note))
        for name, guid in info.get("object_id", {}).items():
            extra = f"  (made {guid['time']} on node {guid['node']})" if "time" in guid else ""
            fields.append((name.replace("_", " "), guid["guid"] + extra))
        if "eas" in info:
            fields.append(("extended attributes", f"{len(info['eas'])} in {info['ea_size']} bytes"
                           + (f"; {info['ea_problem']}" if "ea_problem" in info else "")
                           + "  (export with cp; raw: cat PATH::$EA; one value: cat --ea NAME PATH)"))
            for ea in info["eas"]:
                need = " NEED_EA" if ea["flags"] & ntfsmeta.FILE_NEED_EA else ""
                known = f" ({ea['known']})" if ea["known"] else ""
                digest = f"  (SHA-256 {ea['sha256']})" if ea.get("sha256") else ""
                fields.append((f"  EA {_printable(ea['name'])}", f"{ea['size']} bytes{need}{known}: {ea['preview']}"
                                                                 f"{digest}"))
        if info.get("txf"):
            fields.append(("TxF", "$TXF_DATA present: changed in an NTFS transaction (TxF)"))
        if "dir_data" in info:
            fields.append(("$DATA (directory)", f"{info['dir_data']} bytes in an unnamed $DATA attribute: NTFS never "
                                                 f"gives a directory one, so this is hidden data "
                                                 f"(cat '{_printable(row['path'])}::$DATA')"))
        if "sequence" in info:
            note = "" if info["in_use"] else " (the record is free; NTFS raised the sequence number when it was freed)"
            if row["deleted"] and info["in_use"]:
                note = " (the record now holds another file)"
            fields.append(("sequence", f"{info['sequence']}{note}"))
        if "record_slack" in info:
            slack = info["record_slack"]
            names = f"; names: {', '.join(map(_printable, slack['names']))}" if slack["names"] else ""
            fields.append(("record slack", f"{slack['nonzero']} of {slack['size']} bytes not zero{names}  "
                                           f"(cat --record-slack)"))
    fields = [(_printable(key), value) for key, value in fields]  # keys hold EA names from the evidence
    width = max(len(k) for k, _ in fields)
    for key, value in fields:
        print(f"{key:<{width}}  {_printable(str(value))}")
    session.close()


def _ntfs_extra(row) -> dict:
    return json.loads(row["ntfs"]) if "ntfs" in row.keys() and row["ntfs"] else {}


def _link_unread(row) -> str:
    """What `ls -l` gives for a symbolic link whose target could not be read, "" for any other entry."""
    from .index import LINK_UNREAD

    note = _ntfs_extra(row).get("recovery_note") if row["kind"] == "symlink" else None
    return " -> (its target could not be read)" if note and note.startswith(LINK_UNREAD) else ""


def _odd_short_name(row) -> bool:
    from .ntfsmeta import generated_short_name

    short = _ntfs_extra(row).get("short")
    return bool(short) and not generated_short_name(row["name"], short)


def _unusual_eas(row) -> list[str]:
    """EA names Windows doesn't write itself; all of them when the names are unknown (non-resident $EA)."""
    from .ntfsmeta import unusual_eas

    extra = _ntfs_extra(row)
    if "ea" not in extra:
        return []
    return unusual_eas(extra["ea_names"]) if "ea_names" in extra else ["?"]


WITH_FILTERS = {
    "ea": lambda row: "ea" in _ntfs_extra(row),
    "unusual-ea": lambda row: bool(_unusual_eas(row)),
    "txf": lambda row: bool(_ntfs_extra(row).get("txf")),
    "object-id": lambda row: "object_id" in _ntfs_extra(row),
    "dir-data": lambda row: "dir_data" in _ntfs_extra(row),
    "recalled": lambda row: bool(_ntfs_extra(row).get("dedup_recalled")),
    "short-name": lambda row: "short" in _ntfs_extra(row),
    "odd-short-name": _odd_short_name,
    "truncated-times": lambda row: _truncated(row),
    "mixed-utc-offsets": lambda row: _mixed_offsets(row),
    "encrypted": lambda row: _ntfs_extra(row).get("encrypted") == "fscrypt",        # (NTFS and ReFS: with_filters)
    "mac-hidden": lambda row: bool(_ntfs_extra(row).get("bsd_flags", 0) & 0x8000),
    "mac-dataless": lambda row: bool(_ntfs_extra(row).get("bsd_flags", 0) & 0x40000000),
}
IN_RECORDS = ("compressed-end",)       # ntfsfix.compressed_ends: found in the MFT, not in the index
IN_INODES = ("ext", "xfs", "btrfs", "f2fs", "erofs")     # xattrs.READ_ON: the index does not keep their attributes
WITH_ONLY = {"mixed-utc-offsets": ("exfat",), "encrypted": ("ntfs", "refs", "ext", "f2fs"), "mac-hidden": ("hfs", "apfs"), "mac-dataless": ("hfs", "apfs"), "ea": ("ntfs", *IN_INODES), "user-ea": IN_INODES, "acl": IN_INODES, "metacopy": IN_INODES,
             **dict.fromkeys(("unusual-ea", "txf", "object-id", "dir-data", "recalled", "short-name", "odd-short-name",
                              *IN_RECORDS), ("ntfs",))}
WITH_NAMES = sorted({*WITH_FILTERS, *WITH_ONLY})


def with_filters(names, fs_type: str | None) -> tuple[list, list]:
    """find --with: (the tests of these filters on an index row, those of them that read the inodes of what is left:
    xattrs.having, on IN_INODES). One whose data the index of such a volume never holds is refused: it
    found nothing, which read as "no file here has one" (an ext file's extended attributes)."""
    for name in names:
        only = WITH_ONLY.get(name)
        if only and fs_type not in only:
            *first, last = ({"ntfs": "NTFS", "refs": "ReFS", "exfat": "exFAT", "xfs": "XFS", "btrfs": "Btrfs", "f2fs": "F2FS",
                             "erofs": "EROFS", "hfs": "HFS+", "apfs": "APFS"}.get(fs, fs) for fs in only)
            where = f"{', '.join(first)} and {last}" if first else last
            raise SystemExit(f"--with {name}: cdexp looks for this on {where} only, and this volume is "
                             f"{fs_type or 'of another kind'}")
    read = [name for name in dict.fromkeys(names) if fs_type in IN_INODES and "ext" in WITH_ONLY.get(name, ()) and name != "encrypted"]
    read += [name for name in dict.fromkeys(names) if name in IN_RECORDS]
    tests = dict(WITH_FILTERS)
    if fs_type in ("ntfs", "refs"):         # EFS's attribute: elsewhere the column can hold a mode, whose 0x4000 is a folder
        tests["encrypted"] = lambda row: bool((row["attributes"] or 0) & 0x4000)
    return [tests[name] for name in names if name not in read], read


def having_read(volume, rows, names, stop_after: int | None = None) -> tuple[dict, str, bool]:
    """The rows that have what with_filters' second list asks for: see xattrs.having."""
    from . import ntfsfix, xattrs

    if volume.fs_type == "ntfs":
        return ntfsfix.compressed_ends(volume, rows, stop_after)
    return xattrs.having(volume, rows, names, stop_after)


def _dedup_fields(session, row) -> list:
    """stat: where a deduplicated file's contents are, and which ranges were written to since it was optimized."""
    try:
        fh = files.open_entry(session.volume, row)[0]
    except files.ContentsUnavailable as exc:
        return [("deduplication", f"contents not readable: {exc}")]
    fields = [("deduplication", f"{len(fh.chunks)} chunks in chunk store {fh.store.guid}")]
    total, count = fh.recalled_summary()
    if count:
        shown = ", ".join(f"{start}-{end}" for start, end in fh.recalled_ranges(8)) + (", ..." if count > 8 else "")
        fields.append(("recalled", f"{total} bytes in {count} range(s), "
                                   f"written to since it was optimized: {shown}  (the chunk store keeps them as "
                                   f"they were: `cat --before-recall`)"))
    return fields


def indexed_offsets(row) -> list | None:
    """An exFAT entry's recorded UTC offsets (minutes east) for its created, modified and accessed times, None for a
    time recorded without one; None for an entry with none indexed (the root, which has no directory entry)."""
    found = _ntfs_extra(row).get("utc_offsets")
    return list(found) if isinstance(found, list) and len(found) == 3 else None


def utc_offsets(row) -> list:
    return indexed_offsets(row) or [None, None, None]


def _zone_note(minutes) -> str:
    from .timezone import utc_offset

    return (f"written at {utc_offset(minutes)}" if isinstance(minutes, int)
            else "no UTC offset recorded: the writer's local time, shown as if UTC")


def parse_utc_offset(text: str):
    """'+04:00', '-0430', '+5', 'UTC-5', 'UTC+05:30', 'UTC' or 'none' as minutes east of UTC ('none': None)."""
    text = text.strip()
    if text.lower() == "none":
        return None
    if text.upper() in ("UTC", "GMT", "Z"):
        return 0
    match = re.fullmatch(r"(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?", text, re.IGNORECASE)
    if not match:
        raise ValueError(f"not a UTC offset: {text!r} (use +04:00, -0430, UTC-5 or none)")
    minutes = (-1 if match.group(1) == "-" else 1) * (int(match.group(2)) * 60 + int(match.group(3) or 0))
    if minutes % 15 or not -16 * 60 <= minutes <= 15 * 60 + 45:   # 7-bit signed quarter hours
        raise ValueError(f"not a UTC offset exFAT can record: {text!r} (15-minute steps from -16:00 to +15:45)")
    return minutes


def offset_filter(minutes):
    """Rows with a time recorded at `minutes` east of UTC (None: a time recorded without an offset)."""
    def test(row):
        found = indexed_offsets(row)
        times = (row["btime"], row["mtime"], row["atime"])
        return found is not None and any(t is not None and o == minutes for t, o in zip(times, found))
    return test


def _mixed_offsets(row) -> bool:
    times = (row["btime"], row["mtime"], row["atime"])
    return len({o for t, o in zip(times, utc_offsets(row)) if t is not None}) > 1


def _truncated(row) -> bool:
    from .timestamps import truncated_si

    return truncated_si(tuple(_ns(row[k]) for k in ("btime", "mtime", "ctime", "atime")))


def _markers(row) -> str:
    """ls -l markers: a member of an archive that is cut short inside it, and NTFS metadata that Explorer never
    shows."""
    extra = _ntfs_extra(row)
    marks = []
    if extra.get("cut_short"):      # an archive's member that the archive ends inside: `stat` says how much is there
        marks.append("cut short")
    unusual = _unusual_eas(row)
    if unusual:  # Windows' own code integrity and kernel cache EAs are on thousands of files: not marked
        marks.append(f"EA {', '.join(map(_printable, unusual))}")
    if extra.get("txf"):
        marks.append("TxF")
    if extra.get("dedup_recalled"):
        marks.append("recalled")
    if _odd_short_name(row):
        marks.append(f"8.3 {_printable(extra['short'])}?")
    return f"  [{', '.join(marks)}]" if marks else ""


FIND_KINDS = ("file", "dir", "symlink", "junction", "other")


def find_filter(under: str | None = None, kinds=None, exclude=(), case_insensitive: bool = False, times=None):
    """`find`'s --under, --kind and --exclude as one test on index rows, applied as rows are read (so before any
    limit on the number of results). `under` keeps entries inside that folder, compared ignoring case where the file
    system does; `exclude` patterns (* and ?, ignoring ASCII case, as the name pattern) are matched against the whole
    path, so '/.Spotlight-V100*' leaves out a folder and everything in it. `times`: {"btime" or "mtime": (after,
    before)} in ns, either None; an entry without that time is left out."""
    tests = []
    for key, (after, before) in (times or {}).items():
        if after is not None:
            tests.append(lambda row, key=key, after=after: row[key] is not None and row[key] >= after)
        if before is not None:
            tests.append(lambda row, key=key, before=before: row[key] is not None and row[key] < before)
    prefix = "/" + under.strip("/") if under and under.strip("/") else None
    if prefix:
        fold = textform.key if case_insensitive else str
        inside = fold(prefix) + "/"
        tests.append(lambda row: fold(row["path"]).startswith(inside))
    if kinds:
        wanted = set(kinds)
        tests.append(lambda row: row["kind"] in wanted)
    for pattern in exclude or ():
        regex = bounded.wildcard(pattern)
        tests.append(lambda row, regex=regex: not regex.fullmatch(row["path"]))
    return lambda row: all(test(row) for test in tests)


# "changed": the inode change time (ext, XFS, HFS+, APFS) or the MFT entry's modified time (NTFS): when the entry's
# metadata last changed, which a timestamp forger who sets the other times often leaves (FAT has none)
FIND_TIMES = {"created": "btime", "modified": "mtime", "changed": "ctime"}
FIND_TIME_KEYS = tuple(f"{word}_{side}" for word in FIND_TIMES for side in ("after", "before"))


def find_times(after_before: dict) -> dict:
    """{"created_after": text, ...} as find_filter's `times`; raises SystemExit on a bad time."""
    found = {}
    for word, key in FIND_TIMES.items():
        after, before = _when(after_before.get(f"{word}_after")), _when(after_before.get(f"{word}_before"))
        if after is not None or before is not None:
            found[key] = (after, before)
    return found


MODE_WORDS = {"setuid": 0o4000, "setgid": 0o2000, "sticky": 0o1000, "world-writable": 0o0002}


def mode_filter(text: str, fs_type: str | None, meta: dict | None = None):
    """find --mode: entries whose POSIX mode has every bit asked for, by a word (setuid, setgid, sticky,
    world-writable) or octal digits (4000; 0002). The Unix file systems only (POSIX_MODE_FS: ext and XFS from the
    owner's decision of 2026-12-06), and a Rock Ridge tree, whose index (`meta`) counts the modes it holds."""
    rock_ridge = fs_type == "iso9660" and str((meta or {}).get("posix_modes") or "0") != "0"
    if fs_type not in POSIX_MODE_FS and not rock_ridge:
        raise SystemExit(f"--mode: {fs_type or 'this'} volumes keep no POSIX mode (it is kept on "
                         f"{', '.join(sorted(POSIX_MODE_FS))})")
    word = text.strip().lower()
    if word in MODE_WORDS:
        bits = MODE_WORDS[word]
    elif re.fullmatch(r"0?[0-7]{1,4}", word):
        bits = int(word, 8)
    else:
        raise SystemExit(f"--mode: {', '.join(MODE_WORDS)}, or octal permission bits such as 4000")
    if not bits:
        raise SystemExit("--mode: name at least one bit")

    def keep(row) -> bool:
        mode = _ntfs_extra(row).get("posix_mode") if rock_ridge else row["attributes"] if "attributes" in row.keys() else None
        return isinstance(mode, int) and mode & bits == bits
    return keep


def cmd_find(args):
    session = Session(args)
    times = find_times({k: getattr(args, k, None) for k in FIND_TIME_KEYS})
    if times and session.volume.fs_type in ("fat", "exfat"):
        log("note: FAT times (and exFAT times recorded without an offset) are the writer's local time, compared here "
            "as if UTC")
    _say_problems(session)
    _short_index(session, args.under)
    keep = find_filter(args.under, args.kind, args.exclude, session.case_insensitive, times)
    deleted = {"include_deleted": not args.no_deleted, "only_deleted": args.deleted_only}
    having, in_inodes = with_filters(args.with_ or [], session.volume.fs_type)
    found = [(row["path"], row, None) for row in session.index.find(args.pattern, **deleted) if keep(row)]
    # Alternate data stream names match too: *.dll finds C:\Windows\Tracing:x.dll.
    found += [(row["path"], row, name) for row, name in session.index.find_streams(args.pattern, **deleted) if keep(row)]
    if having:
        found = [item for item in found if item[2] is None and all(has(item[1]) for has in having)]
    wanted_type = None
    if getattr(args, "type", None):
        from . import filetype

        try:
            wanted_type = filetype.wanted_types(args.type)
        except ValueError as exc:
            raise SystemExit(f"--type: {exc}")
    if args.utc_offset is not None:
        try:
            wanted = offset_filter(parse_utc_offset(args.utc_offset))
        except ValueError as exc:
            raise SystemExit(str(exc))
        found = [item for item in found if item[2] is None and wanted(item[1])]
    if getattr(args, "mode", None):
        wanted_mode = mode_filter(args.mode, session.volume.fs_type, session.index.meta())
        found = [item for item in found if item[2] is None and wanted_mode(item[1])]
    kinds, named = {}, {}
    if in_inodes:
        from . import xattrs

        found = sorted((item for item in found if item[2] is None), key=lambda item: item[0])
        held, said, _ = having_read(session.volume, [item[1] for item in found], in_inodes)
        named = {id(found[at]): names for at, names in held.items() if names[1]}
        found = [found[at] for at in held]
        log("note: " + _printable(said))
    if wanted_type is not None:
        # last of the filters that drop rows, as it reads each candidate's first bytes
        found = sorted((item for item in found if item[2] is None), key=lambda item: item[0])
        typed, counts = files.by_type(session.volume, [item[1] for item in found], wanted_type)
        if getattr(args, "type_mismatch", False):
            typed = {at: kind for at, kind in typed.items() if kind["type_mismatch"]}
        kinds = {id(found[at]): kind for at, kind in typed.items()}
        found = [found[at] for at in typed]
        log("note: " + files.by_type_note(counts))
    elif getattr(args, "type_mismatch", False):
        # Reads each candidate's first bytes: after every other filter, so as few files as possible are read
        for item in found:
            if item[2] is None and item[1]["kind"] == "file":
                kind = files.file_type(session.volume, item[1])
                if kind["type_mismatch"]:
                    kinds[id(item)] = kind
        found = [item for item in found if id(item) in kinds]
    table = None
    if getattr(args, "shared", False):
        # the volume's extent table (owner.build), as the owner analysis builds it: once per index, reading every
        # file's location (the API refuses until it is built; here the examiner asked, so it is built now)
        from . import owner

        table = owner.ready(session.index)
        if table is None:
            log("building the volume's extent table (once per index: every file's location is read) ...")
            table = owner.build(session.volume, session.index, log)
    for item in sorted(found, key=lambda item: (item[0], item[2] or "")):
        _, row, stream = item
        size = row["size"] if stream is None else json.loads(row["streams"])[stream]
        shown = _shown(row["path"], path=True, stream=stream)
        what = f"  [contents: {kinds[id(item)]['file_type']}]" if id(item) in kinds else ""
        what += f"  [attributes: {_printable(xattrs.names_shown(*named[id(item)]))}]" if id(item) in named else ""
        what += _find_extras(session, args, table, row, stream)
        print(f"{_flag(row)} {_size(size):>8}  {shown}{_ref_hint(row)}{what}")
    session.close()


def _find_extras(session, args, table, row, stream) -> str:
    """find's --allocated and --shared columns for one row, as the API's allocated=1 and shared=1 give them (asked
    by the cdexp MCP server for the API, 2026-11-11 and 11-12; the CLI's since 2026-11-19). Files only: a stream,
    a directory or an entry not in the index shows none."""
    if stream is not None or row["id"] is None or row["kind"] != "file":
        return ""
    out = ""
    if getattr(args, "allocated", False):
        found = files.allocated_bytes(session.volume, row)
        out += f"  [allocated: {'unknown' if found is None else _size(found)}]"
    if table is not None:
        from . import owner

        found = owner.shared(session.index, table, row["id"])
        if found["shared_bytes"] or found["shared_cut"]:
            names = ", ".join(_shown(p, path=True) for p in found["shared_with"])
            more = f" and {found['shared_with_more']} more" if found["shared_with_more"] else ""
            cut = "; more extents than were looked at, so it can be short" if found["shared_cut"] else ""
            out += f"  [shared: {_size(found['shared_bytes'])} with {names or 'none found'}{more}{cut}]"
    return out


def timezone_lines(finding: dict) -> list[str]:
    """A `timezone` finding as text lines (CLI and GUI result views)."""
    from .timezone import utc_offset

    def offset(minutes):
        return utc_offset(minutes) if isinstance(minutes, int) else "-"

    where = f" ({finding['location']} location)" if finding.get("location") in ("system", "elsewhere") else \
        (f" ({finding['location']})" if finding.get("location") else "")
    lines = [f"source:          {finding['source']}, {_printable(finding['artifact'] or '-')}{where}"]
    if finding.get("error"):
        return lines + [f"error:           {_printable(finding['error'])}"]
    if finding["source"] == "Windows registry":
        lines.append(f"time zone:       {_printable(str(finding['name']))}")
        lines.append(f"standard time:   {offset(finding['standard_offset'])}"
                     f" ({_printable(str(finding['standard_name']))})")
        if finding["daylight_starts"]:
            lines.append(f"daylight time:   {offset(finding['daylight_offset'])}"
                         f" ({_printable(str(finding['daylight_name']))}), from {finding['daylight_starts']}"
                         f" to {finding['standard_starts'] or '-'}")
        else:
            lines.append("daylight time:   none (no daylight-saving rule)")
        lines.append(f"in effect:       {offset(finding['active_offset'])} when the key was last written "
                     f"({_time(finding['written'])})")
        lines.append(f"key:             {finding['key']}")
        for old in finding.get("earlier") or []:
            fits = old["candidates"]
            said = ("; of this installation's zones " + ("only " if len(fits) == 1 else "") + "; ".join(
                f"{_printable(z['name'])} ({offset(z['standard_offset'])}" + (
                    f", daylight {offset(z['daylight_offset'])}" if z["daylight_offset"] is not None else "") + ")"
                for z in fits) + (" fits" if len(fits) == 1 else " fit")) if fits else (
                "; no zone of this installation fits" if old["zones_read"] else
                "; this installation's zone list (SOFTWARE) could not be read")
            lines.append(f"earlier:         {old['value']} once held a longer value: its data cell still ends "
                         f"\"...{_printable(old['remains'])}\" ({old['covered']} characters written over){said}")
            change = old.get("changed")
            if change:
                lines.append(f"changed:         between {_time(change['last_seen'])} (record {change['last_record']}, "
                             f"the last daily uptime event naming {_printable(change['from'])}) and "
                             f"{_time(change['first_after'])} (record {change['first_record_after']}, the first naming "
                             f"{_printable(change['to'])}); times as that clock showed them")
        for run in finding.get("history") or []:
            lines.append(f"history:         {_printable(run['zone'])} ({offset(run['offset'])}): {run['events']} daily "
                         f"uptime event(s) (6013), records {run['first_record']}-{run['last_record']}, logged "
                         f"{_time(run['first'])} to {_time(run['last'])}"
                         + (f"; out of time order: logged later than record {run['out_of_order']}, which was written "
                            f"after it, so the clock was set back between them and these times are not when it was "
                            f"in force" if run.get("out_of_order") else ""))
        if finding.get("dynamic_daylight_disabled"):
            lines.append("note:            automatic daylight-saving adjustment was turned off")
        if finding.get("real_time_is_universal") is not None:
            lines.append(f"note:            RealTimeIsUniversal = {int(finding['real_time_is_universal'])} (the "
                         f"hardware clock {'is' if finding['real_time_is_universal'] else 'is not'} kept in UTC)")
        replay = finding["replay"]
        logs = ", ".join(_printable(p.rsplit("/", 1)[-1]) for p in finding["logs"]) or "none"
        state = ("the hive's last write did not finish" if replay["dirty"] else "the hive was clean")
        done = (f"{replay['applied']} {'entries' if replay['format'] == 'new' else 'pages'} replayed"
                if replay["applied"] else "nothing replayed")
        lines.append(f"transaction logs: {logs}; {state}; {done}")
        lines += [f"note:            {_printable(n)}" for n in replay["notes"]]
    elif finding["source"] == "exFAT timestamps":
        lines.append("time zones:      the UTC offset each writer recorded with its timestamps (no zone name):")
        for minutes, count in finding["offsets"].items():
            lines.append(f"                 {utc_offset(int(minutes)):<10} {count} timestamps")
        if finding["without_offset"]:
            lines.append(f"                 {'none':<10} {finding['without_offset']} timestamps (the writer recorded "
                         f"local time without its offset)")
    else:
        lines.append(f"time zone:       {_printable(str(finding['name'] or '-'))}")
        if "standard_offset" in finding:
            daylight = (f", daylight {offset(finding['daylight_offset'])}" if finding.get("daylight_offset") is not None
                        else ", no daylight saving")
            then = (f"; {offset(finding['offset_then'])} when written" if finding.get("offset_then") is not None
                    else "")
            lines.append(f"offsets:         standard {offset(finding['standard_offset'])}{daylight} "
                         f"({finding['rules_year']} rules, from this computer's tz database){then}")
        if finding.get("link"):
            lines.append(f"link:            {_printable(finding['artifact'])} -> {_printable(finding['link'])}")
        if finding.get("written") is not None:
            lines.append(f"written:         {_time(finding['written'])}")
        if finding.get("rule"):
            lines.append(f"POSIX rule:      {_printable(finding['rule'])}")
        if finding.get("timezone_file") is not None:
            lines.append(f"/etc/timezone:   {_printable(finding['timezone_file'])}")
        if finding.get("settings"):
            parts = []
            if finding.get("settings_city"):
                parts.append(f"city shown {_printable(finding['settings_city'])!r}")
            if finding.get("zone_chosen") is not None:
                parts.append(f"timezoneset = {str(finding['zone_chosen']).lower()}")
            for key in ("auto_time_zone", "auto_time"):
                if key in finding:
                    parts.append(f"{key} = {int(finding[key])} ({'from the network' if finding[key] else 'set by hand'})")
            lines.append(f"settings:        {_printable(finding['settings'])}: {'; '.join(parts) or 'nothing about the zone'}")
            wal = finding.get("settings_wal")
            if wal:
                lines.append(f"                 its write-ahead log {_printable(wal['path'].rsplit('/', 1)[-1])}: "
                             f"{wal['applied']} of {wal['frames']} frames applied ({wal['pages']} pages), in memory")
    lines += [f"note:            {_printable(n)}" for n in finding["notes"]]
    return lines


def cmd_timezone(args):
    """The time zone the system on a volume was set to, with the artifact it came from."""
    from . import norows, registry, timezone

    session = Session(args)
    try:
        found = timezone.find(session.volume, session.disk, session.index, history=True)
    except (timezone.TimezoneError, registry.HiveError) as exc:
        raise SystemExit(f"volume {session.volume.label}: {exc}")
    below = None if found else norows.unix_below(session.index)
    if args.json:
        print(json.dumps({"volume": session.volume.label, "fs_type": session.volume.fs_type, "found": found,
                          **({"system_in_folder": below} if below else {})}, indent=2))
    elif not found:
        why = (" A FAT volume (a memory card, a USB drive) records local times with no offset, so it cannot tell the "
               "zone itself." if session.volume.fs_type == "fat" else "")
        print(f"volume {session.volume.label} ({session.volume.fs_type}): no time zone setting found (looked for "
              f"a Windows SYSTEM hive, /etc/localtime and /etc/timezone, iOS's /private/var/db/timezone and Android's "
              f"persist.sys.timezone).{why}" + (f" {below[0].upper()}{below[1:]}." if below else ""))
    for finding in found if not args.json else ():
        print(f"volume {session.volume.label} ({session.volume.fs_type})")
        for line in timezone_lines(finding):
            print(f"  {line}")
    session.close()


def volinfo_lines(meta: dict) -> list[str]:
    """The fields of a volume's metadata, one per line, then its notes; every value escaped (it is evidence)."""
    def text(value) -> str:
        if isinstance(value, bool):
            return "yes" if value else "no"
        if isinstance(value, dict):
            return ", ".join(f"{k} {text(v)}" for k, v in value.items() if v is not None)
        if isinstance(value, list):
            return "; ".join(text(v) for v in value) or "-"
        return _printable(str(value))

    fields = meta["fields"]
    width = max((len(key) for key in fields), default=0) + 1
    lines = [f"{(key + ':').ljust(width)} {text(value)}" for key, value in fields.items() if value is not None]
    lines += [f"note: {_printable(note)}" for note in meta["notes"]]
    return lines


def cmd_volinfo(args):
    """What a volume records about itself: label, serial, identifiers, the software that wrote it."""
    from . import volmeta

    session = Session(args)
    meta = volmeta.read(session.volume, session.disk)
    if args.json:
        print(json.dumps({"volume": session.volume.label, **meta}, indent=2))
    else:
        print(f"volume {_printable(session.volume.label)} ({session.volume.fs_type or 'no recognized file system'})")
        for line in volinfo_lines(meta):
            print(f"  {line}")
    session.close()


def cmd_zone(args):
    """A volume's zone of record: show it and where it comes from, or set or clear the examiner's."""
    from . import zoneofrecord

    label = None if args.all_volumes else args.volume
    if args.clear or args.zone:
        try:
            zoneofrecord.set_examiner_zone(CONFIG, args.disk, None if args.all_volumes else
                                           (label if label != "auto" else None), None if args.clear else args.zone)
        except zoneofrecord.ZoneError as exc:
            raise SystemExit(str(exc))
        if label == "auto" and not args.all_volumes:
            log("note: no -v given: set for every volume of the disk")
    session = Session(args)
    zone = session.zone()
    print(f"volume {_printable(session.volume.label)}: " + (f"{zone.label} ({zone.source})" if zone else
                                                           "no zone of record (local times not shown; UTC of a FAT "
                                                           "time unknown)"))
    session.close()


def cmd_encoding(args):
    """The character set of a volume's old names: show it, or set or clear the examiner's."""
    if args.list:
        for codec, whose in nameencoding.OFFERED.items():
            print(f"{codec:<14} {whose}")
        return
    if not args.disk:
        raise SystemExit("which disk? cdexp encoding DISK [-v LABEL] [NAME]")
    label = None if args.all_volumes or args.volume == "auto" else args.volume
    if args.clear or args.encoding:
        try:
            nameencoding.choose(CONFIG, args.disk, label, None if args.clear else args.encoding)
        except nameencoding.EncodingError as exc:
            raise SystemExit(str(exc))
        if args.volume == "auto" and not args.all_volumes:
            log("note: no -v given: set for every volume of the disk")
    session = Session(args)
    volume = session.volume
    if volume.fs_type not in nameencoding.KINDS:
        said = f"{volume.fs_type or 'no file system'}: its names are in Unicode, or say their character set, so none is set for it"
    elif volume.name_encoding:
        said = f"{volume.name_encoding} ({nameencoding.OFFERED.get(volume.name_encoding, 'another')}), set by the examiner"
    else:
        said = "none set: names that say no character set are read as cdexp guesses"
    print(f"volume {_printable(volume.label)}: {said}")
    session.close()


def _hive_header(finding: dict) -> list[str]:
    where = f" ({finding['location']} location)" if finding.get("location") in ("system", "elsewhere") else \
        (f" ({finding['location']})" if finding.get("location") else "")
    lines = [f"hive:            {_printable(finding['artifact'] or '-')}{where}"]
    if finding.get("error"):
        lines.append(f"error:           {_printable(finding['error'])}")
    return lines


def _replay_line(finding: dict) -> list[str]:
    replay = finding["replay"]
    logs = ", ".join(_printable(p.rsplit("/", 1)[-1]) for p in finding["logs"]) or "none"
    state = "the hive's last write did not finish" if replay["dirty"] else "the hive was clean"
    done = (f"{replay['applied']} {'entries' if replay['format'] == 'new' else 'pages'} replayed"
            if replay["applied"] else "nothing replayed")
    return ([f"transaction logs: {logs}; {state}; {done}"]
            + [f"note:            {_printable(n)}" for n in replay["notes"]])


def linux_accounts_lines(finding: dict) -> list[str]:
    """A Linux `accounts` finding (linuxusers.py) as text lines: never a password hash, only its algorithm."""
    lines = [f"passwd:          {_printable(finding['artifact'] or '-')}"
             + (f", shadow {_printable(finding['shadow'])}" if finding.get("shadow") else ", no shadow")]
    if finding.get("error"):
        return lines + [f"error:           {_printable(finding['error'])}"]
    lines.append(f"sudoers:         {_printable(', '.join(finding['sudoers'])) or '-'} ({finding['sudo_rules']} "
                 f"rule(s))")
    for rule in finding.get("sudo_unmatched") or []:
        lines.append(f"  names no account listed: {_printable(', '.join(rule['who']))} {_printable(rule['rule'])}  "
                     f"({_printable(rule['file'])}:{rule['line']}" + (", NOPASSWD" if rule["nopasswd"] else "")
                     + (", membership incomplete: an alias was cut at a cap" if rule["membership_incomplete"] else "") + ")")
    for said in finding.get("sudoers_times") or []:
        lines.append(f"  {_printable(said['path'])}: modified {said['modified'] or '-'}, changed "
                     f"{said['changed'] or '-'}")
    for user in finding["users"]:
        lines.append(f"account {user['uid'] if user['uid'] is not None else '?'}: {_printable(user['name'])}"
                     + (f"  ({_printable(user['gecos'])})" if user.get("gecos") else ""))
        lines.append(f"  group:            {user['gid'] if user['gid'] is not None else '?'}"
                     + (f" ({_printable(user['primary_group'])})" if user.get("primary_group") else ""))
        lines.append(f"  groups:           {_printable(', '.join(user['groups'])) or '-'}")
        lines.append(f"  home, shell:      {_printable(user['home'] or '-')}, {_printable(user['shell'] or '-')}"
                     + ("" if user["login_shell"] else "  (no login shell)"))
        password = user.get("password")
        if password:
            state = ("empty (no password)" if password["empty"] else
                     ", ".join(filter(None, [password["algorithm"] or "none set",
                                             "locked" if password["locked"] else None])))
            lines.append(f"  password:         {state}  (from {password['source']})")
            if password.get("last_change") or password.get("must_change"):
                lines.append(f"  changed:          {password['last_change'] or '-'}"
                             + ("  (must change at next login)" if password.get("must_change") else ""))
            ages = ", ".join(f"{label} {password[key]}" for key, label in (
                ("min_days", "min"), ("max_days", "max"), ("warn_days", "warn"), ("inactive_days", "inactive"))
                if password.get(key) is not None)
            if ages:
                lines.append(f"  ageing (days):    {ages}")
            if password.get("expires"):
                lines.append(f"  expires:          {password['expires']}")
        for rule in user["sudo"]:
            lines.append(f"  sudo:             {_printable(rule['rule'])}  ({_printable(rule['file'])}:{rule['line']}"
                         + (", NOPASSWD" if rule["nopasswd"] else "")
                         + (", membership incomplete: an alias was cut at a cap" if rule.get("membership_incomplete")
                            else "")
                         + (f", but this account is excluded ({_printable(rule['excluded'])})" if rule.get("excluded")
                            else "") + ")")
        since = user.get("since_backup")
        if since:
            lines.append(f"  since backup:     " + ("added (not in passwd-)" if since == "added" else
                                                     "changed: " + _printable(", ".join(since))))
            was = user.get("backup_values") or {}
            if was:
                lines.append("  in the backup:    " + _printable(", ".join(f"{k} {v}" for k, v in was.items())))
        lines += [f"  note:             {_printable(n)}" for n in user.get("notes", [])]
        lines += _account_log_lines(user)
    lines.append(f"groups:          {len(finding['groups'])}")
    backup = finding.get("backup")
    if backup:
        lines.append(f"backup:          {_printable(backup['passwd'])} (written {backup['passwd_backup_written'] or '?'};"
                     f" passwd {backup['passwd_written'] or '?'}): {backup['added']} added, {backup['changed']} "
                     f"changed, {len(backup['removed'])} removed since")
        for user in backup["removed"]:
            lines.append(f"  removed:          {user['uid'] if user['uid'] is not None else '?'}: "
                         f"{_printable(user['name'])}, home {_printable(user['home'] or '-')}, shell "
                         f"{_printable(user['shell'] or '-')}")
            lines += _account_log_lines(user)
        for change in backup["group_changes"]:
            what = change["change"] if change["change"] != "changed" else ", ".join(filter(None, [
                ("joined " + ", ".join(change["joined"])) if change["joined"] else None,
                ("left " + ", ".join(change["left"])) if change["left"] else None,
                f"gid was {change['gid_was']}" if "gid_was" in change else None]))
            lines.append(f"  group {_printable(change['group'])}: {_printable(what)}")
            lines += _account_log_lines(change)
    logs = finding.get("account_logs") or {}
    for said in logs.get("files") or []:
        lines.append(f"log:             {_printable(said['path'])}: {said['lines']} lines, {said['events']} of account "
                     f"tools, {said['first'] or '?'} to {said['last'] or '?'}")
    for gone in logs.get("log_only") or []:
        lines.append(f"only in logs:    {gone['kind']} {_printable(gone['name'])} (not in passwd or group now)")
        lines += _account_log_lines(gone)
    lines += [f"note:            {_printable(n)}" for n in finding["notes"] + (logs.get("notes") or [])]
    return lines


ACCOUNT_LOG_SHOWN = 8       # log lines shown for one account as text; --json has all that were linked


def _account_log_lines(target: dict) -> list[str]:
    """An account's (or group's) linked log lines as text: the first and the newest, when there are many."""
    found = target.get("log_lines") or []
    head = ACCOUNT_LOG_SHOWN // 2
    left = target.get("log_lines_left_out", 0) + max(0, len(found) - ACCOUNT_LOG_SHOWN)
    if len(found) > ACCOUNT_LOG_SHOWN:
        found = found[:head] + found[-head:]
    lines = []
    for e in found:
        said = ", ".join(f"{k} {e[k]}" for k in ("uid", "gid", "home", "shell", "by") if e.get(k) is not None)
        if e.get("groups"):
            said = ", ".join(filter(None, [said, "group " + ", ".join(e["groups"])]))
        lines.append(f"  log:              {_printable(e['file'])}:{e['line']}  {e['time'] or e['time_local'] or '?'}  "
                     f"{_printable(e['program'])}: {_printable(e['action'])}"
                     + (f" ({_printable(said)})" if said else "") + f"  [{_printable(e['basis'])}]")
    if left:
        lines.append(f"  log:              {left} more line(s) between (--json lists up to 50)")
    if target.get("log_note"):
        lines.append(f"  log note:         {_printable(target['log_note'])}")
    return lines


def _mac_header(finding: dict, what: str) -> list[str]:
    lines = [f"macOS {what}: {finding.get('artifact') or '-'}"]
    if finding.get("error"):
        lines.append(f"  error: {finding['error']}")
    return lines


def linux_system_lines(finding: dict) -> list[str]:
    """A Linux `system` finding (linuxsys.py) as text lines."""
    lines = [f"Linux system: {_printable(finding.get('artifact') or '-')}"]
    if finding.get("error"):
        return lines + [f"  error: {_printable(finding['error'])}"]
    p = lambda v: _printable(str(v)) if v is not None else "-"
    lines.append(f"distribution:    {p(finding.get('name'))}" + (f" (id {p(finding['id'])}, version "
                                                                f"{p(finding.get('version_id'))}"
                                                                + (f", {p(finding['codename'])}" if finding.get("codename")
                                                                   else "") + ")" if finding.get("id") else ""))
    if finding.get("debian_version"):
        lines.append(f"debian_version:  {p(finding['debian_version'])}")
    if finding.get("redhat_release"):
        lines.append(f"redhat-release:  {p(finding['redhat_release'])}")
    lines.append(f"host name:       {p(finding.get('hostname'))}")
    lines.append(f"zone:            {p(finding.get('zone'))}")
    for kernel in finding.get("kernels") or []:
        lines.append(f"kernel:          {p(kernel['kernel'])}  ({p(', '.join(kernel['found']))})")
    shown = finding.get("boots") or []
    for boot in shown[-20:]:
        # the year syslog's line lacks, said as inferred; and the other logs with the same boot (the MCP server's
        # round r1217)
        year = (f" {boot['year']}" if boot.get("year") and not str(boot.get("logged") or "")[:4].isdigit() else "")
        also = "".join(f", {p(other)}" for other in boot.get("also_in") or [])
        lines.append(f"boot:            {p(boot['logged'])}{year}  kernel {p(boot['kernel'])}  ({p(boot['log'])}{also})")
    if finding.get("boots_count", 0) > 20:
        lines.append(f"                 ({finding['boots_count']} boots logged: the last 20 of those listed shown; "
                     f"--format json lists them)")
    for clue in finding.get("install_clues") or []:
        lines.append(f"install clue:    {p(clue['path'])}  created {_time(clue.get('created'))}, modified "
                     f"{_time(clue.get('modified'))}  ({p(clue['what'])})")
    lines.append("packages:        cdexp packages lists every package and its history")
    return lines + [f"note:            {_printable(n)}" for n in finding.get("notes") or []]


def mac_system_lines(finding: dict) -> list[str]:
    """A macOS `system` finding (macsys.py) as text lines."""
    lines = _mac_header(finding, "system")
    if finding.get("error"):
        return lines
    product = " ".join(p for p in (finding.get("product"), finding.get("version")) if p) or "-"
    lines.append(f"product:         {product}" + (f" (build {finding['build']})" if finding.get("build") else ""))
    lines.append(f"computer name:   {finding.get('computer_name') or '-'}")
    lines.append(f"local host name: {finding.get('local_host_name') or '-'}"
                 + (f"; host name {finding['host_name']}" if finding.get("host_name") else ""))
    if finding.get("model"):
        lines.append(f"model:           {finding['model']}")
    lines.append(f"setup finished:  {_time(finding.get('setup_done'))} (.AppleSetupDone made)")
    for item in finding.get("os_installs") or []:
        lines.append(f"installed:       {item['name']} at {_time(item['time'])}"
                     + (f" (by {item['process']})" if item.get("process") else "") + " (InstallHistory.plist)")
    if finding.get("last_user"):
        lines.append(f"last user:       {finding['last_user']} (the login window's)")
    lines.append("programs:        cdexp installs lists every install and package receipt")
    return lines + [f"note:            {n}" for n in finding.get("notes") or []]


def mac_accounts_lines(finding: dict) -> list[str]:
    """A macOS `accounts` finding (macsys.py) as text lines: the people's accounts in full, macOS's own counted."""
    lines = _mac_header(finding, "local directory")
    if finding.get("error"):
        return lines
    users = finding.get("users") or []
    service = [u for u in users if u.get("service")]
    lines.append(f"accounts:        {len(users) - len(service)}, and {len(service)} of macOS's own (uid under 500 "
                 f"or a name starting with _; --json has them)")
    for u in users:
        if u.get("service"):
            continue
        flags = [f for f, on in (("hidden", u.get("hidden")), ("disabled", u.get("disabled")),
                                 ("SecureToken", u.get("secure_token"))) if on]
        lines.append(f"  {u['name']}  uid {u.get('uid')}, group {u.get('primary_group') or u.get('gid')}"
                     + (f"  ({', '.join(flags)})" if flags else ""))
        lines.append(f"    name {u.get('real_name') or '-'}, home {u.get('home') or '-'}, shell {u.get('shell') or '-'}")
        lines.append(f"    created {_time(u.get('created'))}, password set {_time(u.get('password_set'))}, "
                     f"failed logins {u.get('failed_logins') if u.get('failed_logins') is not None else '-'}"
                     + (f" (last {_time(u['last_failed_login'])})" if u.get("last_failed_login") else ""))
        lines.append(f"    password hashes: {', '.join(u.get('password_hashes') or []) or 'none'} (never shown)"
                     + (f"; hint {u['hint']!r}" if u.get("hint") else ""))
        lines.append(f"    groups: {', '.join(u.get('groups') or []) or '-'}")
        lines.append(f"    GeneratedUID {u.get('generated_uid') or '-'}; record {u['file']}")
    admins = next((g for g in finding.get("groups") or [] if g["name"] == "admin"), None)
    if admins is not None:
        lines.append(f"admin group:     {', '.join(admins['users']) or '-'} (named in the group's record)")
    lines.append(f"groups:          {len(finding.get('groups') or [])} (--json has them)")
    return lines + [f"note:            {n}" for n in finding.get("notes") or []]


def _mac_said(item: dict | None) -> str:
    """What a MAC address's mac_info (macaddr.py) adds to a text line: its vendor, or why it names none."""
    info = (item or {}).get("mac_info") or {}
    if info.get("vendor"):
        return f" [{_printable(info['vendor'])}]"
    if info.get("administered") == "local" and not info.get("group"):
        return " [locally administered: no vendor]"
    return ""


def mac_network_lines(finding: dict) -> list[str]:
    """A macOS `network` finding (macsys.py) as text lines."""
    lines = _mac_header(finding, "network settings")
    if finding.get("error"):
        return lines
    lines.append(f"computer name:   {finding.get('computer_name') or '-'}; local host name "
                 f"{finding.get('local_host_name') or '-'}" + (f"; host name {finding['host_name']}"
                                                                if finding.get("host_name") else ""))
    macs = {i["device"]: i for i in finding.get("interfaces") or [] if i.get("device")}
    lines.append(f"services:        {len(finding.get('services') or [])}, in the order macOS tries them")
    for s in finding.get("services") or []:
        mac = (macs.get(s.get("device")) or {}).get("mac")
        parts = [f"IPv4 {s.get('ipv4') or '-'}"] + [f"address {a}" for a in s.get("ipv4_addresses") or []]
        if s.get("ipv4_router"):
            parts.append(f"router {s['ipv4_router']}")
        parts.append(f"IPv6 {s.get('ipv6') or '-'}")
        if s.get("dns"):
            parts.append(f"DNS {', '.join(s['dns'])}")
        lines.append(f"  {s.get('name') or s['id']}: {s.get('device') or '-'}"
                     + (f" ({mac}{_mac_said(macs.get(s.get('device')))})" if mac else "")
                     + f", {'; '.join(parts)}" + ("  [hidden]" if s.get("hidden") else ""))
    for i in finding.get("interfaces") or []:
        if i.get("device") not in {s.get("device") for s in finding.get("services") or []}:
            lines.append(f"  interface {i.get('device') or '-'} ({i.get('mac') or '-'}{_mac_said(i)}): "
                         f"{i.get('name') or '-'}, no service")
    lines.append(f"DHCP leases:     {len(finding.get('leases') or [])}")
    for lease in finding.get("leases") or []:
        lines.append(f"  {lease['interface']}: {lease.get('address') or '-'} from {_time(lease.get('start'))} for "
                     f"{lease.get('length')} s" + (f", router {lease['router']}" if lease.get("router") else "")
                     + (f" ({lease['router_mac']})" if lease.get("router_mac") else "") + f"  [{lease['file']}]")
    wifi = finding.get("wifi") or []
    lines.append(f"Wi-Fi networks:  {len(wifi)} remembered" + (f" ({', '.join(finding['wifi_files'])})"
                                                                if finding.get("wifi_files") else ""))
    for net in wifi:
        lines.extend(_mac_wifi_lines(net))
    settings = finding.get("wifi_settings") or {}
    if settings:
        shown = []
        for key, value in settings.items():
            if isinstance(value, dict) and value.get("present"):
                shown.append(f"{key} present" + (f" ({value['size']} bytes)" if value.get("size") is not None else ""))
            elif key == "private_mac_rotation_key_time":
                shown.append(f"private address key rotated {_time(value)}" if value is not None else "")
            else:
                shown.append(f"{key.replace('_', ' ')} {value}")
        lines.append("Wi-Fi settings:  " + "; ".join(x for x in shown if x))
    counts = finding.get("wifi_counts")
    if counts:
        lines.append(f"Wi-Fi counts:    {len(counts['counts'])} network(s) ({counts['file']})"
                     + (f"; last sent {_time(counts['last_submitted'])}" if counts.get("last_submitted") else "")
                     + (f"; {counts['pending']} pending" if counts.get("pending") else ""))
        for row in counts["counts"]:
            parts = [f"{label} {row[field]}" for label, field in (
                ("joined", "associations"), ("joined (internal)", "internal_associations"), ("roamed", "roams"),
                ("failed to join", "failed_joins")) if row.get(field) is not None]
            name = f"'{row['name']}'" + (f" (shortened by macOS; {row['length']} bytes)" if row.get("partial") else "")
            lines.append(f"  {name}: " + ", ".join(parts))
    return lines + [f"note:            {n}" for n in finding.get("notes") or []]


def _mac_wifi_lines(net: dict) -> list[str]:
    """One remembered Wi-Fi network (macsys._wifi_network) as text lines."""
    name, passpoint = net.get("name"), net.get("passpoint") or {}
    if name is not None:
        name = f"'{name}'"                                   # escaped with the whole line (_registry_view)
    elif passpoint:                                         # a Passpoint (Hotspot 2.0) profile has no SSID
        name = "(Passpoint" + (f" '{passpoint['display_name']}'" if passpoint.get("display_name") else "") + \
            (f", domain {passpoint['domain']}" if passpoint.get("domain") else "") + ")"
    else:
        name = "(no name)"
    security = net.get("security")
    security = ", ".join(map(str, security)) if isinstance(security, list) else security
    times = [(label, net.get(field)) for label, field in (
        ("added", "added"), ("updated", "updated"), ("joined by the user", "joined_by_user"),
        ("joined by the system", "joined_by_system"), ("last connected", "last_connected"),
        ("last auto-join", "last_auto_join"), ("last manual join", "last_manual_join"),
        ("last seen", "last_discovered"), ("last disconnected", "last_disconnect"),
        ("captive portal login", "captive_login"))]
    marks = [word for word, field in (("hidden", "hidden"), ("possibly hidden", "possibly_hidden"),
                                      ("personal hotspot", "personal_hotspot"),
                                      ("captive portal", "captive"), ("disabled", "disabled"),
                                      ("temporarily disabled", "temporarily_disabled"),
                                      ("auto-join off", "auto_join_disabled"), ("public", "public"),
                                      ("moving", "moving"), ("managed by MDM", "managed_by_mdm")) if net.get(field)]
    head = f"  {name}" + (f" (SSID bytes {net['ssid_hex']})" if net.get("ssid_hex") else "")
    head += f": security {security if security not in (None, '') else '-'}"
    if net.get("preferred"):
        head += f"; preferred #{net['preferred']}"
    if net.get("same_record_as"):
        head += f"; the same record as {net['same_record_as']}"
    if net.get("from_update_history"):
        head += "; from an earlier version of the list (its UpdateHistory" + \
            (f", version {net['archived_version']}" if net.get("archived_version") is not None else "") + \
            (f", archived {_time(net['archived'])}" if net.get("archived") else "") + ")"
    lines = [head + "".join(f"  [{m}]" for m in marks)]
    shown = [f"{label} {_time(value)}" for label, value in times if value is not None]
    if net.get("last_disconnect_reason") is not None:
        shown.append(f"disconnect reason {net['last_disconnect_reason']}")
    if shown:
        lines.append("    " + "; ".join(shown))
    if net.get("private_mac"):
        lines.append(f"    private MAC address {net['private_mac']}" + (
            f", since {_time(net['private_mac_updated'])}" if net.get("private_mac_updated") is not None else ""))
    facts = []
    if net.get("roaming_profile"):
        facts.append(f"roaming profile {net['roaming_profile']}")
    if net.get("joined_by_system_week") is not None:
        facts.append(f"JoinedBySystemAtWeek {net['joined_by_system_week']}")
    if net.get("broken_backhaul"):
        facts.append(f"backhaul {net['broken_backhaul']}" + (
            f" ({_time(net['broken_backhaul_updated'])})" if net.get("broken_backhaul_updated") is not None else ""))
    if net.get("private_mac_evaluated") is not None:
        facts.append(f"private address evaluated {_time(net['private_mac_evaluated'])}")
    if net.get("profile_uuid"):
        facts.append(f"configuration profile {net['profile_uuid']}")
    if net.get("network_id"):
        facts.append(f"network ID {net['network_id']}")
    if facts:
        lines.append("    " + "; ".join(facts))
    for label, field in (("other networks at the same place", "collocated"), ("seamless with", "seamless_ssids")):
        if net.get(field):
            lines.append(f"    {label}: " + ", ".join(f"'{n}'" for n in net[field]) + (
                f" ({net[field + '_count']} in all)" if net[field + "_count"] > len(net[field]) else ""))
    if net.get("user_preferred_names"):
        lines.append("    UserPreferredNetworkNames: " + ", ".join(
            f"'{u['name']}'" + (f" {_time(u['time'])}" if u.get("time") is not None else "")
            for u in net["user_preferred_names"]) + (
            f" ({net['user_preferred_names_count']} in all)"
            if net["user_preferred_names_count"] > len(net["user_preferred_names"]) else ""))
    for item in net.get("more") or []:
        value = item.get("value")
        if item["type"] == "time":
            text = _time(value) if value is not None else "-"
        elif item["type"] in ("list", "dictionary"):
            text = f"{item['type']} of {item['count']}" + (
                ": " + ", ".join(map(str, value)) if value else "")
        else:
            text = repr(value) if isinstance(value, str) else str(value)
        lines.append(f"    {item['key']}: {text}")
    if passpoint.get("realms"):
        lines.append("    Passpoint realms: " + ", ".join(passpoint["realms"]) + (
            f" ({passpoint['realms_count']} in all)" if passpoint["realms_count"] > len(passpoint["realms"]) else ""))
    for ap in net.get("access_points") or []:
        line = f"    access point {ap.get('bssid') or '-'}"
        if ap.get("channel") is not None:
            line += f", channel {ap['channel']}"
        if ap.get("dhcp_server"):
            line += f", DHCP server {ap['dhcp_server']}"
        if ap.get("ipv4_signature"):
            line += f", IPv4 signature {ap['ipv4_signature']}"
        if ap.get("ipv6_signature"):
            line += f", IPv6 signature {ap['ipv6_signature']}"
        if ap.get("last_associated") is not None:
            line += f", last joined {_time(ap['last_associated'])}"
        if ap.get("latitude") is not None and ap.get("longitude") is not None:
            line += f", the Mac at {ap['latitude']}, {ap['longitude']}"
            if ap.get("location_accuracy") is not None:
                line += f" (within {ap['location_accuracy']} m)"
            if ap.get("location_time") is not None:
                line += f" at {_time(ap['location_time'])}"
        lines.append(line)
    if (net.get("access_points_count") or 0) > len(net.get("access_points") or []):
        lines.append(f"    ... {net['access_points_count']} access points in all")
    if net.get("other_bssids"):
        lines.append(f"    other access points: {', '.join(net['other_bssids'])}"
                     + (f" ({net['other_bssids_count']} in all)"
                        if net["other_bssids_count"] > len(net["other_bssids"]) else ""))
    if net.get("channels"):
        lines.append("    channels: " + ", ".join(
            f"{c.get('channel')}" + (f" at {_time(c['time'])}" if c.get("time") is not None else "")
            for c in net["channels"]) + (f" ({net['channels_count']} in all)"
                                         if net["channels_count"] > len(net["channels"]) else ""))
    if net.get("keys_not_read"):
        lines.append(f"    not read: {', '.join(net['keys_not_read'])}")
    return lines


def accounts_lines(finding: dict) -> list[str]:
    """An `accounts` finding as text lines."""
    if finding.get("system") == "macos":
        return mac_accounts_lines(finding)
    if finding.get("system") == "linux":
        return linux_accounts_lines(finding)
    lines = _hive_header(finding)
    if finding.get("error"):
        return lines
    lines.append(f"computer SID:    {finding['machine_sid'] or '-'}")
    for user in finding["users"]:
        lines.append(f"account {user['rid']}: {_printable(str(user.get('name')))}"
                     + (f"  ({_printable(user['full_name'])})" if user.get("full_name") else ""))
        lines.append(f"  SID:              {user['sid'] or '-'}")
        if user.get("microsoft_account"):
            lines.append(f"  Microsoft account: {_printable(user['microsoft_account'])}")
        lines.append(f"  flags:            {', '.join(user.get('flag_names', [])) or '-'}")
        lines.append(f"  groups:           {_printable(', '.join(user['groups'])) or '-'}")
        lines.append(f"  last logon:       {_time(user.get('last_logon'))}  (logons: {user.get('logon_count', '-')})")
        lines.append(f"  last failed:      {_time(user.get('last_failed_logon'))}  (bad password count: "
                     f"{user.get('failed_logon_count', '-')})")
        lines.append(f"  password set:     {_time(user.get('password_last_set'))}")
        if user.get("account_expires"):
            lines.append(f"  expires:          {_time(user['account_expires'])}")
        lines.append(f"  name key written: {_time(user.get('names_key_written'))}  (often when the account was "
                     f"made)")
        for field, label in (("comment", "comment"), ("user_comment", "user comment"), ("profile_path", "profile"),
                             ("home_directory", "home folder"), ("logon_script", "logon script"),
                             ("password_hint", "password hint")):
            if user.get(field):
                lines.append(f"  {label + ':':<17} {_printable(user[field])}")
        lines += [f"  note:             {_printable(n)}" for n in user["notes"]]
    lines += [f"note:            {_printable(n)}" for n in finding["notes"]]
    return lines + _replay_line(finding)


def _adapter_lines(adapter: dict, indent: str) -> list[str]:
    lines = []
    kind = "DHCP" if adapter["dhcp"] else "static"
    lines.append(f"{indent}addresses:   {', '.join(adapter['addresses']) or '-'} ({kind})"
                 + (f", mask {', '.join(adapter['subnet_masks'])}" if adapter["subnet_masks"] else ""))
    lines.append(f"{indent}gateways:    {', '.join(adapter['gateways']) or '-'}")
    lines.append(f"{indent}DNS servers: {', '.join(adapter['dns_servers']) or '-'}")
    if adapter.get("domain"):
        lines.append(f"{indent}domain:      {_printable(adapter['domain'])}")
    if adapter["dhcp"] and (adapter.get("dhcp_server") or adapter.get("lease_obtained")):
        lines.append(f"{indent}DHCP server: {adapter.get('dhcp_server') or '-'}, lease from "
                     f"{_time(adapter.get('lease_obtained'))} to {_time(adapter.get('lease_expires'))}")
    lines += [f"{indent}note:        {_printable(n)}" for n in adapter.get("notes", [])]
    return lines


def linux_network_lines(finding: dict) -> list[str]:
    """A Linux `network` finding (linuxnet.py) as text lines."""
    lines = [f"Linux network settings: {finding.get('artifact') or '/etc'}"]
    if finding.get("error"):
        return lines + [f"  error: {finding['error']}"]
    lines.append(f"host name:       {finding['host_name'] or '-'}"
                 + (f"  ({finding['host_name_from']})" if finding.get("host_name_from") else ""))
    lines.append(f"interfaces:      {len(finding['interfaces'])} configured")
    for item in finding["interfaces"]:
        parts = [item.get("method") or "?", item.get("family") or ""]
        for key in ("address", "netmask", "gateway", "dns", "mac", "ssid"):
            if item.get(key):
                parts.append(f"{key} {item[key]}" + (_mac_said(item) if key == "mac" else ""))
        lines.append(f"  {item['name']}: {' '.join(filter(None, parts))}"
                     + ("" if item.get("at_boot") else "  (not brought up at boot)")
                     + f"  [{item['source']}" + (f":{item['line']}]" if item.get("line") else "]"))
    for item in finding["interface_names"]:
        lines.append(f"  {item['name']} is {item['mac']}{_mac_said(item)} (udev's persistent net rules)")
    lines.append(f"DHCP leases:     {len(finding['leases'])}"
                 + (f"; addresses held: {', '.join(finding['lease_addresses'][:20])}" if finding["leases"] else ""))
    for lease in finding["leases"][-50:]:
        lines.append(f"  {lease['interface'] or '?'}: {lease['address']}"
                     + (f"/{lease['netmask']}" if lease["netmask"] else "")
                     + (f" from server {lease['server']}" if lease["server"] else "")
                     + (f", router {lease['routers']}" if lease["routers"] else "")
                     + (f", DNS {lease['dns']}" if lease["dns"] else "")
                     + (f", {lease['start']} to {lease['expire']}" if lease["start"] and lease["expire"] else
                        f", expires {lease['expire']}" if lease["expire"] else "")
                     + f"  [{lease['source']}]")
    if len(finding["leases"]) > 50:
        lines.append(f"  ({len(finding['leases']) - 50} earlier leases not shown: --json has them all)")
    if finding["resolvers"] or finding["search"]:
        lines.append(f"resolvers:       {', '.join(finding['resolvers']) or '-'}"
                     + (f"  (search {finding['search']})" if finding["search"] else ""))
    for host in finding["hosts"][:50]:
        lines.append(f"  hosts: {host['address']}  {' '.join(host['names'])}")
    for note in finding["notes"]:
        lines.append(f"note:            {note}")
    return lines


def file_transfer_lines(finding: dict) -> list[str]:
    """A FileZilla profile's servers and last tabs as text lines (a stored password's value never given)."""
    if finding.get("error"):
        return [f"FileZilla: {_printable(finding['error'])}"]
    lines = [f"FileZilla profile {_printable(finding['artifact'])}"
             + (f" (user {_printable(finding['user'])})" if finding.get("user") else "")]
    for server in finding["servers"]:
        where = f"{server['host'] or '?'}" + (f":{server['port']}" if server.get("port") else "")
        lines.append(f"  {server['source']} server {_printable(where)}  {server['protocol'] or ''}"
                     + (f"  user {_printable(server['user'])}" if server.get("user") else "")
                     + (f"  logon {server['logon_type']}" if server.get("logon_type") else "")
                     + ("  [a password is stored]" if server.get("password_stored") else "")
                     + (f"  name {_printable(server['name'])}" if server.get("name") else ""))
    for tab in finding["tabs"]:
        lines.append(f"  last tab {_printable(tab['host'] or '?')}" + (" (connected)" if tab["connected"] else "")
                     + (f"  remote {_printable(tab['remote_path'])}" if tab.get("remote_path") else "")
                     + (f"  local {_printable(tab['local_path'])}" if tab.get("local_path") else ""))
    queue = finding.get("queue")
    if queue:
        lines.append(f"  queue ({_printable(queue['path'].rsplit('/', 1)[-1])}): {_printable(queue['said'])}")
        for t in queue["transfers"]:
            names = " -> ".join(_printable(n) for n in (t["source_file"], t["target_file"]) if n)
            lines.append(f"    {names or '?'}  server {_printable(t['host'] or '?')}"
                         + (f"  remote {_printable(t['remote_path'] or t['remote_path_raw'])}" if t["remote_path_raw"] else "")
                         + (f"  local {_printable(t['local_path'])}" if t["local_path"] else "")
                         + (f"  {t['size']} bytes" if isinstance(t["size"], int) and t["size"] >= 0 else "")
                         + (f"  {t['errors']} error(s)" if t["errors"] else ""))
        lines += [f"  note: {_printable(n)}" for n in queue["notes"]]
    lines += [f"  note: {_printable(n)}" for n in finding.get("notes") or []]
    return lines


def network_lines(finding: dict) -> list[str]:
    """A `network` finding as text lines."""
    if finding.get("system") == "macos":
        return mac_network_lines(finding)
    if finding.get("system") == "linux":
        return linux_network_lines(finding)
    if finding.get("system") == "file-transfer":
        return file_transfer_lines(finding)
    lines = _hive_header(finding)
    if finding.get("error"):
        return lines
    lines.append(f"computer name:   {_printable(str(finding['computer_name'] or '-'))}"
                 + (f" (host name {_printable(finding['host_name'])})" if finding.get("host_name")
                    and finding["host_name"] != finding["computer_name"] else ""))
    if finding.get("domain"):
        lines.append(f"domain:          {_printable(finding['domain'])}")
    for adapter in finding["adapters"]:
        name = adapter.get("connection_name") or "(no connection name)"
        about = f", {adapter['description']}" if adapter.get("description") else ""
        lines.append(f"adapter {_printable(name)}{_printable(about)}  {adapter['guid']}"
                     + ("" if adapter["has_address"] else "  [no address]"))
        lines += _adapter_lines(adapter, "  ")
        for earlier in adapter["earlier_networks"]:
            lines.append(f"  earlier network (key written {_time(earlier['written'])}):")
            lines += _adapter_lines(earlier, "    ")
    adapter_names = {a["guid"].upper(): a.get("connection_name") for a in finding["adapters"]}
    for profile in finding["profiles"]:
        if profile.get("source") == "WZC":
            where = adapter_names.get(profile["guid"].upper())
            lines.append(f"wireless network {_printable(str(profile['name']))} (WZC {profile['value']}"
                         + (", last in use" if profile["active"] else "") + f"): BSSID {profile['bssid'] or '-'}, "
                         f"{profile['mode']}, on {_printable(where) if where else profile['guid']}; key written "
                         f"{_time(profile['written'])}")
            continue
        lines.append(f"network profile {_printable(str(profile['name']))} ({profile['type'] or '?'}, "
                     f"{profile['category'] or '?'}): first {profile['created_local'] or '-'}, last "
                     f"{profile['last_connected_local'] or '-'} (local time)")
        for signature in profile["signatures"]:
            lines.append(f"  gateway MAC {signature['gateway_mac'] or '-'}"
                         + (f", DNS suffix {_printable(signature['dns_suffix'])}" if signature.get("dns_suffix")
                            else ""))
    if finding.get("software"):
        lines.append(f"descriptions and profiles from {_printable(finding['software'])}")
    if finding.get("software_error"):
        lines.append(f"note:            SOFTWARE hive: {_printable(finding['software_error'])}")
    lines += [f"note:            {_printable(n)}" for n in finding["notes"]]
    return lines + _replay_line(finding)


def guest_clock_lines(anchor: dict | None) -> list[str]:
    """A system finding's guest_clock (see guest_clock) as text lines; none where there is none."""
    if not anchor:
        return []
    sign = "+" if anchor["offset_seconds"] > 0 else ""
    return [f"guest clock:     {sign}{anchor['offset_seconds']} s against the host: last shutdown "
            f"{_time(anchor['guest_shutdown'])} (guest), the virtual disk {_printable(anchor['host_file'])} "
            f"last modified {_time(anchor['host_modified'])} (host, {anchor['host_fs']})",
            f"                 {_printable(anchor['note'])}"]


def system_lines(finding: dict) -> list[str]:
    """A `system` finding as text lines."""
    if finding.get("system") == "macos":
        return mac_system_lines(finding)
    if finding.get("system") == "linux":
        return linux_system_lines(finding)
    lines = _hive_header(finding)
    if finding.get("error"):
        return lines
    version = ", ".join(part for part in (
        finding["current_version"] and f"version {finding['current_version']}",
        finding["build"] and f"build {finding['build']}" + (f".{finding['update_build']}"
                                                              if finding.get("update_build") is not None else ""),
        finding["service_pack"], finding["display_version"], finding["edition"]) if part)
    lines.append(f"product:         {_printable(finding['product_name'] or '-')}"
                 + (f" ({_printable(version)})" if version else ""))
    lines.append(f"owner:           {_printable(finding['registered_owner'] or '-')}"
                 + (f", organization {_printable(finding['registered_organization'])}"
                    if finding.get("registered_organization") else ""))
    lines.append(f"installed:       {_time(finding['install_date'])} (InstallDate)"
                 + (f", {_time(finding['install_time'])} (InstallTime)" if finding.get("install_time") else ""))
    if finding.get("system_root"):
        lines.append(f"system root:     {_printable(finding['system_root'])}")
    pages = finding.get("code_pages")
    if pages:
        lines.append(f"code pages:      ANSI {pages['ansi'] or '-'}, OEM {pages['oem'] or '-'}, Mac {pages['mac'] or '-'}  ({pages['key']})")
    logon = finding.get("last_logon")
    if logon:
        who = ", ".join(_printable(p) for p in (logon.get("display_name"), logon.get("sid")) if p)
        lines.append(f"last logon:      {_printable(logon['user'])}" + (f" ({who})" if who else "")
                     + f"  ({logon['source']}, key written {_time(logon['written'])})")
        if logon.get("note"):
            lines.append(f"                 {logon['note']}")
        sam = logon.get("sam") or {}
        if sam.get("latest_user"):
            lines.append(f"SAM last logon:  {_printable(sam['latest_user'])} at {_time(sam['latest_last_logon'])}"
                         + (f"; {_printable(logon['user'])}'s own at {_time(sam['user_last_logon'])}"
                            if sam.get("user_last_logon") and sam.get("latest_last_logon") != sam["user_last_logon"]
                            else ""))
    shown = [p for p in finding.get("profiles") or [] if not p.get("service")]
    if shown:
        lines.append(f"profiles:        {len(shown)} (ProfileList; loaded at logon, unloaded at logoff), latest first")
        for p in sorted(shown, key=lambda p: p.get("loaded") or p.get("written") or 0, reverse=True):
            who = _printable(p["user"]) if p.get("user") else "not in the SAM (a domain account, or deleted)"
            lines.append(f"  {_printable(p['sid'])}: {_printable(p['path'] or '-')}  ({who})"
                         + ("  [a .bak copy: a profile Windows could not load]" if p.get("backup") else ""))
            lines.append(f"    loaded {_time(p['loaded'])}, unloaded {_time(p['unloaded'])}, key written "
                         f"{_time(p['written'])}")
    lines.append(f"values from:     {finding['key']}")
    if finding.get("shutdown_key"):
        lines.append(f"last shutdown:   {_time(finding['shutdown_time'])} ({_printable(finding['system'])}, "
                     f"{finding['shutdown_key']} ShutdownTime)")
    lines += guest_clock_lines(finding.get("guest_clock"))
    if finding.get("system_error"):
        lines.append(f"note:            SYSTEM hive: {_printable(finding['system_error'])}")
    own = sum(1 for program in finding["programs"] if program.get("user"))
    hidden = sum(1 for program in finding["programs"] if program.get("system_component"))
    lines.append(f"programs:        {len(finding['programs'])} (Uninstall keys with a DisplayName)"
                 + (f", {own} of them for one account alone" if own else "")
                 + (f", {hidden} of them left out of Windows' own list of apps (SystemComponent = 1): a program can set that to hide" if hidden else ""))
    for program in finding["programs"]:
        about = ", ".join(_printable(part) for part in (program["version"], program["publisher"]) if part)
        lines.append(f"  {_printable(program['name'])}" + (f"  ({about})" if about else "")
                     + ("  [32-bit]" if program["wow64"] else "")
                     + (f"  [for {_printable(program['user'])} alone]" if program.get("user") else "")
                     + ("  [not in Windows' own list]" if program.get("system_component") else ""))
        lines.append(f"    installed {_printable(program['install_date'] or '-')}, key written "
                     f"{_time(program['written'])}"
                     + (f", in {_printable(program['install_location'])}" if program.get("install_location") else ""))
        lines.append(f"    key {_printable(program['key'])}" + (f", in {_printable(program['hive'])}" if program.get("hive") else ""))
    packages = finding.get("store_packages") or []
    if packages:
        lines.append(f"store packages:  {len(packages)}, each for one account (Microsoft Store apps, parts of Windows, libraries)")
    for package in packages:
        about = ", ".join(_printable(part) for part in (package["version"], package["architecture"]) if part)
        place = package["location"]
        usual = (place or "").lower() == "c:\\program files\\windowsapps\\" + package["package"].lower()
        lines.append(f"  {_printable(package['display_name'] or package['name'])}" + (f"  ({about})" if about else "")
                     + (f"  [for {_printable(package['user'])}]" if package["profile"] else
                        f"  [in {_printable(package['hive'])}, not where Windows keeps an account's]"))
        lines.append(f"    registered {_time(package['written'])}, {_printable(package['package'])}"
                     + ("" if usual else f", in {_printable(place)}" if place else ", no folder given"))
    against = finding.get("programs_against")
    if against:
        lines += programs_against_lines(against)
    lines += [f"note:            {_printable(n)}" for n in finding["notes"]]
    return lines + _replay_line(finding)


def programs_against_lines(against: dict) -> list[str]:
    """--against's comparison of the installed programs, as text lines."""
    label = _printable(against["volume"])
    if against.get("error"):
        return [f"against {label}: {_printable(against['error'])}"]
    lines = [f"against {label}: {len(against['added'])} added, {len(against['removed'])} removed, "
             f"{len(against['changed'])} changed (matched by Uninstall key)"]
    for what, programs in (("added", against["added"]), ("removed", against["removed"])):
        for program in programs:
            lines.append(f"  {what:<8}{_printable(program['name'])}  key {_printable(program['key'])}"
                         + (f" in {_printable(program['hive'])}" if program.get("hive") else "") + f", written {_time(program['written'])}")
    for change in against["changed"]:
        fields = "; ".join(f"{f}: {_printable(str(v[0]))} -> {_printable(str(v[1]))}" for f, v in change["fields"].items()
                           if f != "written")
        lines.append(f"  changed {_printable(change['name'])}  key {_printable(change['key'])}"
                     + (f": {fields}" if fields else ": key rewritten"))
    for dup in against.get("duplicates") or ():
        program = dup["program"]
        lines.append(f"  NOT MATCHED ({dup['side']}, its key held more than once) {_printable(program['name'])}  key "
                     f"{_printable(program['key'])}")
    for left in against.get("not_compared") or ():
        lines.append(f"  NOT COMPARED: the programs of {_printable(left['hive'])} ({left['why']})")
    return lines


MAC_USB = ("macOS keeps no registry of the USB devices it saw, as Windows does: its unified logs (`cdexp unified-log`) "
           "are where a device's arrival is recorded")


def clock_lines(times: list) -> list[str]:
    """--clock-corrected's times of a finding, in words: each with its fields, and each reason once."""
    lines, reasons = [], {}
    for t in times:
        given = (f"corrected {t['corrected']}" if t["corrected"] else
                 f"estimated {t['estimated']}, not corrected" if t["estimated"] else t["verdict"].replace("_", " "))
        number = reasons.setdefault(t["note"], len(reasons) + 1)
        lines.append(f"{t['time']}  {given}  [clock note {number}]  {', '.join(t['fields'][:4])}"
                     + (f" and {len(t['fields']) - 4} more" if len(t["fields"]) > 4 else ""))
    return (["times against the clock changes this Windows logged:"] if lines else []) + lines \
        + [f"clock note {number}: {note}" for note, number in reasons.items()]


def _registry_view(args, find, lines, what: str, mac_hint: str | None = None, annotate=None):
    from . import norows

    session = Session(args)
    found = find(session.volume, session.disk, session.index)
    if annotate is not None:
        annotate(session, found)
    if getattr(args, "clock_corrected", False):          # refuses a volume that is not NTFS itself
        from . import ops

        notes: list = []
        clock = ops.clock_known(session, log, notes=notes)
        for finding in found:
            finding["clock_times"] = ops.clock_finding(clock, finding)
        for note in [*notes, f"--clock-corrected: {ops.REGISTRY_ELSEWHERE}"]:
            log(f"note: {_printable(note)}")
    if mac_hint and not found:
        from . import macsys

        if macsys.is_macos(session.index):
            print(f"volume {session.volume.label} ({session.volume.fs_type}): {mac_hint}")
            session.close()
            return
    # Linux and macOS are read at the root alone: "none found" of a collection's zip that has them in a folder (2027-01-01)
    below = norows.unix_below(session.index) if not found and "macOS" in what else None
    if args.json:
        print(json.dumps({"volume": session.volume.label, "fs_type": session.volume.fs_type, "found": found,
                          **({"system_in_folder": below} if below else {})}, indent=2, default=str))
    elif not found:
        print(f"volume {session.volume.label} ({session.volume.fs_type}): no {what} found" + (f"; {below}" if below else ""))
    for finding in found if not args.json else ():
        print(f"volume {session.volume.label} ({session.volume.fs_type})")
        for line in lines(finding):
            print(f"  {_printable(line)}")   # every line carries hive strings: escaped here once, whatever a field missed
        for line in clock_lines(finding.get("clock_times") or []):
            print(f"  {_printable(line)}")
    session.close()


def cmd_accounts(args):
    """The local accounts and groups in each Windows installation's SAM hive on a volume, and a Linux root's
    /etc/passwd, shadow, group and sudoers."""
    from . import winsys

    _registry_view(args, winsys.find_accounts, accounts_lines,
                   "SAM hive (.../System32/config/SAM), /etc/passwd or macOS local directory")


def cmd_network(args):
    """The computer name, network adapters and remembered networks of each Windows installation on a volume."""
    from . import winsys

    _registry_view(args, winsys.find_network, network_lines,
                   "SYSTEM hive (.../System32/config/SYSTEM), Linux /etc or macOS network settings")


def outer_modified(source: str) -> dict | None:
    """For an inner: source, the outer file's last-modified time on its own volume, and that volume's file system:
    the host's clock at the virtual disk's last write. None for any other source, or where it is not read."""
    from . import inner

    if not source.startswith("inner:"):
        return None
    try:
        outer, label, path = inner.split(source)
        session = Session(SimpleNamespace(disk=outer, volume=label, rebuild=False))
    except (ValueError, SystemExit):
        return None
    try:
        row = session.entry(path)
        return {"path": row["path"], "modified": row["mtime"], "fs_type": session.volume.fs_type,
                "volume": session.volume.label}
    except SystemExit:
        return None
    finally:
        session.close()


def guest_clock(shutdown_ns, outer: dict | None) -> dict | None:
    """The guest's last shutdown (its own clock) against the outer file's last write (the host's): a virtual disk is
    last written as its guest shuts down, so their difference estimates how far the guest's clock was off, where no
    correction was logged (the MCP server's round r1203, ask 3). An anchor, not a measurement: a host that wrote the
    file later (compacting, copying it in place, a snapshot merged) makes it later, and a guest that wrote after
    ShutdownTime (rare) makes it earlier."""
    if shutdown_ns is None or not outer or outer.get("modified") is None:
        return None
    offset = (int(shutdown_ns) - int(outer["modified"])) // 1_000_000_000
    local = outer["fs_type"] in ("fat", "exfat", "archive")
    return {"guest_shutdown": shutdown_ns, "host_modified": outer["modified"], "offset_seconds": offset,
            "host_file": f"{outer['volume']}:{outer['path']}", "host_fs": outer["fs_type"],
            "note": ("the guest's ShutdownTime less the host file's last write: " +
                     ("ahead" if offset > 0 else "behind" if offset < 0 else "the same") +
                     " by that much, if the file was last written at that shutdown (a later write by the host makes "
                     "the guest look behind; check clock-changes for corrections it logged). It measures the last "
                     "session only: an earlier one can have run off and been set right at its next boot, and a small "
                     "offset here says nothing of it (clock-changes' summary.guest_clock says which times it stands for, and "
                     "summary.sessions the other sessions)"
                     + ("; the host's time is a FAT or exFAT volume's or an archive member's (a ZIP's), which can be "
                        "its writer's local clock with no zone: the offset may include that zone" if local else ""))}


def programs_against(found: list, theirs: list, label: str) -> None:
    """Each Windows installation's programs in `found` against the same installation's in `theirs` (another volume
    of the disk, a shadow copy such as 1@vss1), matched by the hive's path: `programs_against` on each finding. The
    CLI's --against and the GUI API's against= alike."""
    from . import winsys

    by_path = {f.get("artifact"): f for f in theirs if f.get("system") not in ("macos", "linux") and not f.get("error")}
    for finding in found:
        if finding.get("system") in ("macos", "linux") or finding.get("error"):
            continue
        then = by_path.get(finding.get("artifact"))
        if then is None:
            finding["programs_against"] = {"volume": label, "error": "no SOFTWARE hive at this path there"}
            continue
        skipped = winsys.not_comparable(finding, then)
        now, before = ([p for p in side["programs"] if (p.get("hive") or "").lower() not in skipped] for side in (finding, then))
        finding["programs_against"] = {"volume": label, **winsys.compare_programs(now, before),
                                       "not_compared": [{"hive": hive or finding.get("artifact"), "why": why} for hive, why in sorted(skipped.items())]}


def cmd_system(args):
    """The product, version, owner, install date, last shutdown and installed programs of each Windows installation
    on a volume; for an inner image, the guest's clock against the host's (guest_clock)."""
    from . import winsys

    def anchor_guest_clock(session, found):
        """From the session's own source, resolved as it was opened (x64's run at 3474e3ea: args.disk read a second
        time failed where a caller's args held none)."""
        outer = outer_modified(session.source)
        for finding in found:
            anchor = guest_clock(finding.get("shutdown_time"), outer)
            if anchor:
                finding["guest_clock"] = anchor
        if getattr(args, "against", None):
            compare_against(found)

    def compare_against(found):
        """--against LABEL: each installation's programs against the same installation's on another volume of this
        disk (a shadow copy such as 1@vss1), matched by the hive's path."""
        other = Session(argparse.Namespace(**{**vars(args), "volume": args.against}))
        try:
            programs_against(found, winsys.find_system(other.volume, other.disk, other.index), args.against)
        finally:
            other.close()

    _registry_view(args, winsys.find_system, system_lines,
                   "SOFTWARE hive (.../System32/config/SOFTWARE), macOS SystemVersion.plist or Linux /etc/os-release",
                   annotate=anchor_guest_clock)


def _and_more(count: int | None) -> str:
    return f" and {count} more" if count else ""


def usb_lines(finding: dict) -> list[str]:
    """A `usb` finding as text lines."""
    lines = _hive_header(finding)
    if finding.get("error"):
        return lines
    lines.append(f"devices:         {len(finding['devices'])} (Enum\\USBSTOR, control set {finding['control_set']})")
    for d in finding["devices"]:
        name = " ".join(_printable(p) for p in (d["vendor"], d["product"], d["revision"]) if p) or _printable(d["class"])
        ids = f", USB {d['vid']}:{d['pid']}" if d["vid"] else f", USB one of {', '.join(d['usb_candidates'])}" \
            f"{_and_more(d.get('usb_candidates_more'))}" if d.get("usb_candidates") else ""
        serial = _printable(d["serial"]) + ("" if d["serial_from_device"] else " (made by Windows: the device has none)")
        lines.append(f"  {name}  serial {serial}{ids}")
        if d["friendly_name"]:
            lines.append(f"    name:            {_printable(d['friendly_name'])}")
        for field, label in (("first_installed", "first installed"), ("installed", "installed"),
                             ("last_arrival", "last arrival"), ("last_removal", "last removal")):
            if d[field] is not None:
                lines.append(f"    {label + ':':<17}{_time(d[field])}")
        if d["setupapi_first_install_local"]:
            what = ("first finished install setupapi.log still holds" if d.get("setupapi_log") == "setupapi.log"
                    else "first install")
            lines.append(f"    setupapi:        {d['setupapi_first_install_local']} (local time, {what})")
        if d.get("setupapi_unfinished_local"):
            lines.append(f"    setupapi:        {d['setupapi_unfinished_local']} (local time, an install of it in "
                         f"setupapi.log not shown to have finished: {d['setupapi_unfinished']})")
        lines.append(f"    key:             {_printable(d['key'])} (written {_time(d['key_written'])})")
    def which(record):
        """What to say of a record whose serial number does not tell which listed device it means."""
        keys = record.get("device_candidates") or ()
        return f"  [{len(keys) + (record.get('device_candidates_more') or 0)} listed device(s) have this serial: which it was is not known]" \
            if record.get("device_serial") and keys else ""

    for m in finding["mounted"]:
        what = {"mbr": lambda: f"MBR disk signature {m['disk_signature']}, partition at byte {m['partition_offset']}",
                "gpt": lambda: f"GPT partition {m['partition_guid']}",
                "device": lambda: _printable(m["device"]),
                "unknown": lambda: "not decoded"}[m["kind"]]()
        lines.append(f"mounted:         {_printable(m['name'])} = {what}")
        if m.get("tied_by"):
            tied = m.get("device_serial") or ("one of " if len(m.get("candidates") or ()) > 1 else "") + ", ".join(
                m.get("candidates") or ()) + _and_more(m.get("candidates_more")) or ("this disk" if m.get("this_disk_volume") is not None else "-")
            lines.append(f"  device:        {_printable(tied)} ({_printable(m['tied_by'])}){which(m)}")
    for v in finding["volume_names"]:
        lines.append(f"volume name:     {_printable(v['label'] or '-')}  serial {v['volume_serial'] or '-'}  "
                     f"(EMDMgmt, written {_time(v['written'])})")
        if v.get("device_serial"):
            lines.append(f"  device:        {_printable(v['device_serial'])} ({_printable(v['paired_by'])}){which(v)}")
        elif v.get("candidates"):
            lines.append(f"  device:        {'one of' if len(v['candidates']) > 1 else 'perhaps'} {', '.join(_printable(c) for c in v['candidates'])}"
                         + _and_more(v.get("candidates_more")))
        if not v.get("device_serial") and v.get("unpaired"):
            lines.append(f"  not paired:    {_printable(v['unpaired'])}")
        if not v.get("device_serial") and v.get("would_decide"):
            lines.append(f"  which it was:  {_printable(v['would_decide'])}")
        if v.get("volume_guid"):
            disk = (f", MBR disk signature {v['disk_signature']}, partition at byte {v['partition_offset']}"
                    if v.get("disk_signature") else "")
            letter = f" as {_printable(v['drive_letter'])}" if v.get("drive_letter") else ""
            lines.append(f"  mounted:       {_printable(v['volume_guid'])}{letter} by {_printable(v['mounted_by'])} "
                         f"(not proven: MountPoints2 written within {_pair_seconds()} s){disk}")
    for p in finding.get("portable_devices", []):
        ids = f", USB {p['vid']}:{p['pid']}" if p.get("vid") else ""
        lines.append(f"portable device: {_printable(p['friendly_name'] or '-')}  ({p['kind']}, serial "
                     f"{_printable(p['device_serial'] or '-')}{ids}; written {_time(p['written'])}){which(p)}")
        if p.get("device_description"):
            lines.append(f"  name:          {_printable(p['device_description'])}")
        for field, label in (("first_installed", "first installed"), ("last_arrival", "last arrival"),
                             ("last_removal", "last removal")):
            if p.get(field) is not None:
                lines.append(f"  {label + ':':<16} {_time(p[field])}")
    for p in finding["mount_points"]:
        target = p["volume_guid"] or p["share"] or p["key"].rsplit("\\", 1)[-1]
        letter = f" ({_printable(p['drive_letter'])})" if p["drive_letter"] else ""
        lines.append(f"mounted by:      {_printable(p['user'])}: {_printable(target)}{letter}, key written "
                     f"{_time(p['written'])}" + (f", device {_printable(p['device_serial'])}" if p.get("device_serial")
                                                 else ""))
        if p.get("volume_guid_is"):
            lines.append(f"  the GUID is:   {_printable(p['volume_guid_is'])}")
    if finding.get("setupapi"):
        lines.append(f"setupapi:        {_printable(finding['setupapi'])}")
    if finding.get("software_error"):
        lines.append(f"note:            SOFTWARE hive: {_printable(finding['software_error'])}")
    lines += [f"note:            {_printable(n)}" for n in finding["notes"]]
    return lines + _replay_line(finding)


def _pair_seconds() -> int:
    from . import usb

    return usb.PAIR_SECONDS


def cmd_usb(args):
    """The USB storage devices each Windows installation on a volume saw (see usb.py)."""
    from . import winsys

    _registry_view(args, winsys.find_usb, usb_lines, "SYSTEM hive (.../System32/config/SYSTEM)", mac_hint=MAC_USB)


def cmd_mail(args):
    """Outlook mail stores (see ops.run_mail)."""
    from . import ops

    session = Session(args)
    result = ops.run_mail(session, args, log)
    _emit(result, args.format, args.output)
    for item in (result.summary.get("store_numbers") or [])[:50]:    # the numbers, one a line, for a reader here
        log(f"store {item['number']} = {_printable(item['store'])}")
    session.close()


def cmd_doc_meta(args):
    from .docmeta import MAX_PREVIEW

    if getattr(args, "preview", None) is not None and not 1 <= args.preview <= MAX_PREVIEW:
        raise SystemExit(f"--preview: characters of text, 1 to {MAX_PREVIEW}")
    return _cmd_doc_meta(args)


def _cmd_doc_meta(args):
    """Document metadata (see ops.run_doc_meta)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_doc_meta(session, args, log), args.format, args.output)
    session.close()


def cmd_hashset(args):
    """A volume's files looked up in hash sets (see ops.run_hashset). Those in a known-bad set are marked for the GUI."""
    from . import knownbad, ops

    args.set_files = [("known-good", p) for p in args.known_good or []] + \
        [("known-bad", p) for p in args.known_bad or []]
    try:
        source = knownbad.evidence(args.disk)           # before the disk is read: its name can be given to another one meanwhile
    except knownbad.Unread:
        source = None
    session = Session(args)
    result, found = ops.run_hashset(session, args, log), knownbad.Found()
    result.rows = found.seen(result.rows)
    try:
        _emit(result, args.format, args.output)
    finally:            # also where the output ended early (`| head`, a full disk): the files are hashed by now, and the rest is read at once
        try:
            for _ in result.rows:
                pass
        finally:
            _mark_known_bad(args.disk, session.volume.label, result.summary, found, source)
    session.close()


def _mark_known_bad(name: str, label: str, summary: dict, found, source: str | None) -> None:
    """Keep what a hash-set run found for the GUI. `source`: what the disk's name stood for when the run began."""
    from . import knownbad

    compared = summary.get("known_bad_compared", "no")
    if compared != "no" and not found.whole:
        compared = "part"
    if source is None or not found.files and compared == "no":
        return
    try:
        knownbad.keep(name, label, knownbad.Marks(summary.get("index_build"), compared, found.files, found.contents), source)
    except (OSError, knownbad.Unread) as exc:
        log(f"the known-bad files are not marked for the GUI: {getattr(exc, 'strerror', None) or exc}")
        return
    if found.files:
        log(f"{len(found.files)} known-bad file(s) are marked for the GUI, which asks before it shows or downloads one")


def _bookmark_item(args) -> dict:
    """What a bookmark records of one entry: where it is and what it was when bookmarked (cdexp case bookmark)."""
    from . import case

    if case.current(CONFIG) is None:      # before the disk is opened: a bookmark needs somewhere to go
        raise SystemExit("no case is open (cdexp case open DIR)")
    session = Session(args)
    row = session.entry(args.path)
    sha256, doubt = None, ""
    if args.hash:
        if row["kind"] != "file":
            raise SystemExit(f"{args.path} is a {row['kind']}: only a file's contents are hashed")
        from . import files, neverread

        try:
            sha256 = neverread.hash_of(session.volume, session.disk, row)
        except files.NeverRead as exc:
            raise SystemExit(f"{_printable(args.path)}: {exc}") from None
        doubt = files.recovery_said(files.deleted_clusters(session.volume, row), "SHA-256") or \
            "; ".join(filter(None, (files.encrypted_said(session.volume, row), files.damage_passed_said(session.volume, row))))
    return case.bookmark_item(args.disk, session.volume.label, session.volume.fs_type, row, sha256, doubt)


def _seal_passphrase(args, twice: bool = False) -> str:
    """The seal key's passphrase: standard input with --passphrase-stdin, else a prompt; never an argument."""
    if getattr(args, "passphrase_stdin", False):
        line = sys.stdin.readline().rstrip("\r\n")
    elif not sys.stdin.isatty():
        raise SystemExit("give the seal key's passphrase with --passphrase-stdin, or run this in a terminal")
    else:
        import getpass

        line = getpass.getpass("seal key passphrase: ")
        if twice and getpass.getpass("again: ") != line:
            raise SystemExit("the two passphrases differ")
    if not line:
        raise SystemExit("no passphrase given")
    return line


def cmd_seal(args):
    from . import seal

    try:
        if args.seal_command == "key":
            made = seal.make_key(CONFIG, _seal_passphrase(args, twice=True))
            print(f"seal key made: {made['path']}")
            for f in made["fingerprints"]:
                print(f)
            log("give both fingerprints to whoever will verify your seals, by a route other than the seals")
        elif args.seal_command == "fingerprints":
            for f in seal.read_public(CONFIG)["fingerprints"]:
                print(f)
        elif args.seal_command == "file":
            print(seal.seal(CONFIG, Path(args.path), _seal_passphrase(args), timestamp=args.timestamp))
        elif args.seal_command == "tsa":
            if args.clear:
                seal.set_timestamp_service(CONFIG, None)
            elif args.url:
                seal.set_timestamp_service(CONFIG, args.url)
            print(seal.timestamp_service(CONFIG) or "no timestamp service is named (none by default)")
        else:
            trusted = [t.strip() for t in args.trust.split(",") if t.strip()]
            roots = None
            if args.tsa_roots:
                from cryptography import x509

                roots = x509.load_pem_x509_certificates(Path(args.tsa_roots).expanduser().read_bytes())
            result = seal.verify(Path(args.path), trusted, roots)
            if args.json:
                print(json.dumps({"ok": result["ok"], "checks": [{"check": w, "held": h, "detail": d}
                                                                  for w, h, d in result["checks"]],
                                  "statement": result.get("statement"), "timestamp": result.get("timestamp"),
                                  **({"not_whole": result["not_whole"]} if "not_whole" in result else {})},
                                 indent=1))
            else:
                for what, held, detail in result["checks"]:
                    mark = "ok " if held else "-- " if held is None else "NOT"
                    print(f"{mark} {what}" + (f": {_printable(detail)}" if detail else ""))
                if result.get("not_whole"):
                    print(f"note: {result['not_whole']} of the manifest's copies are not the whole files they were copied "
                          f"from (each one's row says why): the seal is of the manifest, and says nothing against that")
                stamp = result["timestamp"]                   # the verifier's own findings, never the statement's
                if stamp["present"] and stamp["established"]:
                    print(f"timestamp {_printable(stamp['time'] or '?')} by {_printable(stamp['authority'] or '?')}")
                elif stamp["present"]:
                    print(f"timestamp NOT established: {_printable(stamp['time'] or '?')} is only claimed by "
                          f"{_printable(stamp['authority'] or '?')} (its chain to a trusted root not checked: "
                          f"--tsa-roots, or a check failed)")
                print("the seal holds" if result["ok"] else "the seal does NOT hold")
            if not result["ok"]:
                raise SystemExit(1)
    except seal.SealError as exc:
        raise SystemExit(f"seal: {_printable(str(exc))}")


def cmd_case(args):
    """The examination record (cdexp/case.py): open, show, set the authority, close and verify a case."""
    from . import case

    what = args.case_command
    if what == "open":
        state = case.open_case(CONFIG, Path(args.dir), args.name, args.authority)
        log(f"case {state['name']!r} open: each cdexp command is recorded in "
            f"{Path(state['dir']) / case.RECORD} until `cdexp case close`")
        return
    if what == "authority":
        state = case.set_authority(CONFIG, args.text)
        log(f"case {state['name']!r}: authority now {state['authority']!r}")
        return
    if what == "close":
        passphrase = _seal_begin(args)
        state = case.current(CONFIG)
        check = case.close_case(CONFIG)
        log(f"case closed: {check['lines']} lines; last hash {check['last_hash']}; the record's SHA-384 "
            f"{check['record_sha384']} (put both in your notes: a later rewrite of the record cannot match them)")
        if check["problems"]:
            raise SystemExit(f"the record does not verify: {check['problems'][0]}")
        _seal_end(args, passphrase, Path(state["dir"]) / case.RECORD)
        return
    if what == "report":
        from . import casereport

        state = case.current(CONFIG)
        directory = Path(args.dir) if args.dir else Path(state["dir"]) if state else None
        if directory is None:
            raise SystemExit("no case is open: name its folder (cdexp case report DIR)")
        data = casereport.draft(directory)
        body = json.dumps(data, indent=1) if args.format == "json" else casereport.markdown(data)
        if args.output:
            if args.output.exists():
                raise SystemExit(f"{args.output} exists: a draft is never written over (name another file)")
            with open(args.output, "x", encoding="utf-8") as fh:      # never over an earlier draft
                fh.write(body + "\n")
            log(f"draft written to {args.output}" + ("" if data["record"]["verifies"] else
                                                       "; the record does NOT verify (see the draft)")
                + "".join(f"; {said}" for said in casereport.warnings(data)))
        else:
            print(body)
        return
    if what == "note":
        written = case.add_note(CONFIG, sys.stdin.read() if args.text == "-" else args.text)
        log(f"note recorded (line {written['seq']} of case {case.current(CONFIG)['name']!r})")
        return
    if what == "bookmark":
        written = case.add_bookmark(CONFIG, _bookmark_item(args), args.note)
        log(f"bookmark recorded: {_printable(written['item']['path'])} (line {written['seq']} of case "
            f"{case.current(CONFIG)['name']!r})")
        return
    if what == "notes":
        state = case.current(CONFIG)
        directory = Path(args.dir) if args.dir else Path(state["dir"]) if state else None
        if directory is None:
            raise SystemExit("no case is open: name its folder (cdexp case notes DIR)")
        if not (directory / case.RECORD).is_file():
            raise SystemExit(f"no {case.RECORD} in {directory}")
        found = case.noted(directory)
        if args.json:
            print(json.dumps(found, indent=1))
            return
        for entry in found:
            shown = lambda key, within=entry: _printable(str(within.get(key)))   # a record is a file anyone can edit
            head = f"{shown('at')}  line {shown('seq')}  {shown('examiner')}"
            item = entry.get("item")
            if isinstance(item, dict):
                head += f"  bookmark {shown('disk', item)} -v {shown('volume', item)} {shown('path', item)}"
                if item.get("sha256"):
                    head += f"  sha256 {shown('sha256', item)}"
                if item.get("sha256_note"):
                    head += f" ({shown('sha256_note', item)})"
            if entry.get("written_by"):
                head += f"  written by {shown('written_by')}"
            print(head)
            if entry.get("text"):
                for line in str(entry["text"]).splitlines() or [""]:
                    print("    " + _printable(line))
        if not found:
            print("no notes or bookmarks in this record")
        return
    if what == "verify":
        state = case.current(CONFIG)
        directory = Path(args.dir) if args.dir else Path(state["dir"]) if state else None
        if directory is None:
            raise SystemExit("no case is open: name its folder (cdexp case verify DIR)")
        if not (directory / case.RECORD).is_file():
            raise SystemExit(f"no {case.RECORD} in {directory}")
        check = case.verify(directory)
        if args.json:
            print(json.dumps(check, indent=1))
        else:
            print(f"{check['record']}: {check['lines']} lines, last hash {check['last_hash']}, "
                  f"record SHA-384 {check['record_sha384']}")
            for problem in check["problems"]:
                print(_printable(problem))
        if check["problems"]:
            raise SystemExit(1)
        return
    state = case.current(CONFIG)          # show
    if state is None:
        print("no case is open: nothing is recorded (cdexp case open DIR)")
        return
    print(json.dumps(state, indent=1) if args.json else
          f"case {state['name']!r}, recorded in {Path(state['dir']) / case.RECORD}; authority: "
          f"{state.get('authority') or '(none given)'}")


def cmd_hashsets(args):
    """Register, list and remove named hash sets (hashset.py)."""
    from . import hashset

    try:
        if args.hashsets_command == "add":
            kind = "known-bad" if args.known_bad else "known-good"
            found = hashset.register(CONFIG, args.name, kind, args.path)
            print(f"registered {found.describe()}")
            for note in found.notes:
                log(note)
        elif args.hashsets_command == "import":
            from . import hashset_pg

            kind = "known-bad" if args.known_bad else "known-good"
            hashset_pg.parse(args.url)                      # a password or bad table refused before any copy
            copied = hashset_pg.import_set(args.source, args.url, replace=args.replace, log=log)
            found = hashset.register(CONFIG, args.name, kind, args.url)
            print(f"imported {copied} rows; registered {found.describe()}")
        elif args.hashsets_command == "remove":
            hashset.unregister(CONFIG, args.name)
            print(f"removed hash set {args.name} (its file is untouched)")
        else:
            sets = hashset.registry(CONFIG)
            if not sets:
                print("no hash sets registered; add one with `cdexp hashsets add NAME PATH --known-good|--known-bad`")
            for name, info in sorted(sets.items()):
                print(f"{name}\t{info['kind']}\t{_printable(info['path'])}")
    except hashset.HashSetError as exc:
        raise SystemExit(str(exc))


def cmd_forte_agent(args):
    """Forté Agent's news: its account, subscribed groups and kept articles (see ops.run_forte_agent)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_forte_agent(session, args, log), args.format, args.output)
    session.close()


def cmd_launched(args):
    """Every program Windows recorded as run, one row each, across Prefetch, the registry and jump lists (see
    ops.run_launched)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_launched(session, args, log), args.format, args.output)
    session.close()


def cmd_burns(args):
    """Disc burns that left staging files, with the cdrom driver's events (see ops.run_burns)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_burns(session, args, log), args.format, args.output)
    session.close()


def cmd_clock_changes(args):
    """Changes of the system clock Windows logged (see ops.run_clock_changes)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_clock_changes(session, args, log), args.format, args.output)
    session.close()


def cmd_zfs_history(args):
    """A ZFS pool's history (see ops.run_zfs_history)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_zfs_history(session, args, log), args.format, args.output)
    session.close()


def cmd_crypto_inventory(args):
    """The cryptography a volume holds or uses (see ops.run_crypto_inventory)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_crypto_inventory(session, args, log), args.format, args.output)
    session.close()


def cmd_containers(args):
    """Containers, images and volumes (see ops.run_containers)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_containers(session, args, log), args.format, args.output)
    session.close()


def cmd_ai_agents(args):
    """AI agents and AI apps, and whose they are (see ops.run_ai_agents)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ai_agents(session, args, log), args.format, args.output)
    session.close()


def cmd_browser_profiles(args):
    """Browsers and their profiles, and whose they are (see ops.run_browser_profiles)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_browser_profiles(session, args, log), args.format, args.output)
    session.close()


def cmd_ai_settings(args):
    """What the settings of AI agents start, allow and trust (see ops.run_ai_settings)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ai_settings(session, args, log), args.format, args.output)
    session.close()


def cmd_webapps(args):
    """Web applications and their versions (see ops.run_webapps)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_webapps(session, args, log), args.format, args.output)
    session.close()


def cmd_packages(args):
    """Linux packages (see ops.run_packages)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_packages(session, args, log), args.format, args.output)
    session.close()


def cmd_sqlite(args):
    """Any SQLite database's records (see ops.run_sqlite)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_sqlite(session, args, log), args.format, args.output)
    session.close()


def cmd_nonzero_map(args):
    """A map of a volume's non-zero ranges (see ops.run_nonzero_map)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_nonzero_map(session, args, log), args.format, args.output)
    session.close()


def cmd_mft_search(args):
    """The FILE records of an NTFS volume whose $MFT is lost (see ops.run_mft_search)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_mft_search(session, args, log), args.format, args.output)
    session.close()


def cmd_free_search(args):
    """A keyword search of a volume's free space (see ops.run_free_search)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_free_search(session, args, log), args.format, args.output)
    session.close()


def cmd_google_drive(args):
    """Google Drive's desktop client (see ops.run_google_drive)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_google_drive(session, args, log), args.format, args.output)
    session.close()


def cmd_sticky_notes(args):
    """Sticky Notes (see ops.run_sticky_notes)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_sticky_notes(session, args, log), args.format, args.output)
    session.close()


def cmd_explorer(args):
    """Explorer's most-recently-used lists (see ops.run_explorer)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_explorer(session, args, log), args.format, args.output)
    session.close()


def cmd_search_index(args):
    """Windows Search's index (see ops.run_search_index)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_search_index(session, args, log), args.format, args.output)
    session.close()


def cmd_unified_log(args):
    """macOS unified logs (see ops.run_unified_log)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_unified_log(session, args, log), args.format, args.output)
    session.close()


def cmd_xfs_deleted(args):
    """XFS deleted files (see ops.run_xfs_deleted)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_xfs_deleted(session, args, log), args.format, args.output)
    session.close()


def cmd_xfs_log(args):
    """The XFS log (see ops.run_xfs_log)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_xfs_log(session, args, log), args.format, args.output)
    session.close()


def cmd_yara(args):
    """YARA rules over the volume's files (see ops.run_yara)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_yara(session, args, log), args.format, args.output)
    session.close()


def cmd_grep(args):
    """A content search of the volume's files (see ops.run_grep)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_grep(session, args, log), args.format, args.output)
    session.close()


def cmd_spotlight(args):
    """macOS Spotlight store (see ops.run_spotlight)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_spotlight(session, args, log), args.format, args.output)
    session.close()


def cmd_ds_store(args):
    """macOS .DS_Store files (see ops.run_ds_store)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ds_store(session, args, log), args.format, args.output)
    session.close()


def cmd_recent(args):
    """macOS recent items (see ops.run_recent)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_recent(session, args, log), args.format, args.output)
    session.close()


def cmd_doctor(args):
    """What this machine's cdexp has and lacks (doctor.py); exit 1 when a required library is missing."""
    from . import doctor

    findings = doctor.run(CACHE, CONFIG)
    if args.format == "json":
        print(json.dumps({"findings": findings, "cannot_work": doctor.failed(findings)}, indent=1))
    else:
        print(doctor.as_text(findings))
    return 1 if doctor.failed(findings) else 0


def cmd_cache(args):
    """The cache's folders of local images, and those of no more use deleted when asked (cachefolders.py)."""
    rows = cachefolders.survey(CACHE)
    counts = {state: [row for row in rows if row["state"] == state] for state in cachefolders.STATES}
    chosen = [row for row in rows if row["state"] in (args.clear or ())]
    if args.yes and not args.clear:
        raise SystemExit("--yes is for --clear: name the state whose folders are to be deleted")
    gone, left = cachefolders.clear(CACHE, chosen) if args.yes else ([], [])
    half = cachefolders.leftovers(CACHE)
    if args.format == "json":
        print(json.dumps({"cache": str(CACHE), "folders": rows, "deleted": [row["folder"] for row in gone],
                          "left": [row["folder"] for row in left], "leftovers": half}, indent=1))
        return 1 if left or half and args.yes else 0
    _out(f"{len(rows)} folders of local images in {CACHE}, {_size(sum(row['bytes'] for row in rows))}")
    for state, held in counts.items():
        if held:
            _out(f"  {state:8} {len(held):>7} {_size(sum(row['bytes'] for row in held)):>9}  {cachefolders.STATES[state]}")
    shown = chosen if args.clear else rows if args.all else []
    for row in shown:
        when = (bounded.utc_text(int(row["written"])) if row["written"] else None) or "-"
        of = ", ".join(row["files"][:3]) or row["source"] or "-"
        _out(f"{row['folder']}  {row['state']:8} {_size(row['bytes']):>9}  {when}  {_printable(of)}")
    if args.yes:
        log(f"deleted {len(gone)} folder{'s' * (len(gone) != 1)}, {_size(sum(row['bytes'] for row in gone))}"
            + (f"; {len(left)} left: written to within the last hour, changed since they were listed, or in use" if left else ""))
        if half:
            log(f"not removed, in {CACHE}: {', '.join(_printable(name) for name in half[:5])}{', ...' * (len(half) > 5)}: named like "
                "a folder that is being deleted, but it could not be removed whole, or it is no folder")
        return 1 if left or half else 0
    if args.clear:
        log(f"nothing was deleted: add --yes to delete {len(chosen)} folder{'s' * (len(chosen) != 1)}")
    if half:
        log(f"{len(half)} named like a folder that is being deleted, by a cdexp that did not end it or is at it now: --clear NAME --yes deletes the folders "
            "among them too")
    return 0


def cmd_installs(args):
    """macOS install history (see ops.run_installs)."""
    from . import ops

    if args.check and not args.files:
        raise SystemExit("--check needs --files")
    session = Session(args)
    _emit(ops.run_installs(session, args, log), args.format, args.output)
    session.close()


def cmd_persistence(args):
    """What starts by itself (see ops.run_persistence)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_persistence(session, args, log), args.format, args.output)
    session.close()


def cmd_fsevents(args):
    """macOS FSEvents (see ops.run_fsevents)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_fsevents(session, args, log), args.format, args.output)
    session.close()


def cmd_quarantine(args):
    """macOS quarantine (see ops.run_quarantine)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_quarantine(session, args, log), args.format, args.output)
    session.close()


def cmd_biome(args):
    """macOS Biome streams (see ops.run_biome)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_biome(session, args, log), args.format, args.output)
    session.close()


def cmd_tcc(args):
    """macOS privacy grants (see ops.run_tcc)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_tcc(session, args, log), args.format, args.output)
    session.close()


def cmd_tasks(args):
    """Scheduled tasks (see ops.run_tasks)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_tasks(session, args, log), args.format, args.output)
    session.close()


def cmd_srum(args):
    """SRUM, the System Resource Usage Monitor (see ops.run_srum)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_srum(session, args, log), args.format, args.output)
    session.close()


def cmd_text_logs(args):
    """Linux text logs (see ops.run_text_logs)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_text_logs(session, args, log), args.format, args.output)
    session.close()


def cmd_linuxaudit(args):
    """The Linux audit log (see ops.run_linuxaudit)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_linuxaudit(session, args, log), args.format, args.output)
    session.close()


def cmd_systemd_journal(args):
    """systemd's journal files (see ops.run_systemd_journal)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_systemd_journal(session, args, log), args.format, args.output)
    session.close()


def cmd_reg(args):
    """A registry key in a hive file on the volume: its last-write time, subkeys and values."""
    from . import registry

    session = Session(args)
    row = session.entry(args.hive)
    if row["kind"] != "file":
        raise SystemExit(f"{_printable(args.hive)} is a {row['kind']}, not a hive file")
    if row["size"] > 2 << 30:
        raise SystemExit(f"{_printable(args.hive)} is too large to be a registry hive")
    primary = b"".join(files.stream(session.volume, session.disk, row))
    # Its logs from entries in the same state as it (a deleted hive's deleted ones, a live hive's live ones), one each:
    # by path, the live logs were taken for a deleted hive named @REF, and an old-format log's pages are applied
    # with no sequence check, so another hive's pages could patch it (the engineering review's D-711). The logs used
    # are named in the output.
    # capped as the hive is (2 GiB): a crafted log's size, read whole, could exhaust memory (our commit security review)
    log_rows, log_notes = registry.log_entries(session.index, row, session.case_insensitive, 2 << 30)
    if getattr(args, "without_logs", False):
        log_rows, log_notes = [], [*registry.left_out(log_rows), *log_notes]
    logs = [b"".join(files.stream(session.volume, session.disk, r)) for r in log_rows]
    used = [{"path": r["path"], "ref": r["ref"], "deleted": bool(r["deleted"])} for r in log_rows]
    try:
        hive, replayed = registry.open_hive(primary, logs, bool(getattr(args, "apply_unordered_logs", False)))
        with ansi.reading(lambda: session.code_pages()):
            key = registry.key_json(hive, args.key or "", segments=getattr(args, "segments", None))
    except registry.HiveError as exc:
        raise SystemExit(f"{_printable(args.hive)}: {exc}")
    except KeyError:
        parts = getattr(args, "segments", None) or registry.path_parts(args.key or "")
        lost = registry.lost_beside(hive, parts)
        raise SystemExit(f"{_printable(args.hive)}: no key {_printable(chr(92).join(parts))}"
                         + (f" ({_printable(lost)})" if lost else ""))
    replayed.notes[:0] = log_notes
    if used:
        replayed.notes.append("logs read: " + "; ".join(f"{_printable(u['path'])} (ref {u['ref']}"
                                                        f"{', deleted' if u['deleted'] else ''})" for u in used))
    key["replay"] = {"dirty": replayed.dirty, "format": replayed.format, "applied": replayed.applied,
                     "out_of_sequence": replayed.out_of_sequence, "notes": replayed.notes, "logs": used}
    clock_notes: dict = {}

    def clock(item) -> str:
        """What --clock-corrected says of a key, in short: its corrected time, or the number of its note below."""
        if not item.get("clock_note"):
            return ""
        number = clock_notes.setdefault(item["clock_note"], len(clock_notes) + 1) if item["written_corrected"] is None else 0
        if item["written_estimated"]:
            return f"  (estimated {item['written_estimated']}, not corrected: clock note {number})"
        if item["written_corrected"] is not None:
            return f"  (corrected {_time_full(item['written_corrected'])}: {item['clock_note'].removeprefix('written ')})"
        return f"  (clock note {number})"

    if getattr(args, "clock_corrected", False):          # refuses a volume that is not NTFS itself
        _reg_clock(session, key)
    if args.json:
        print(json.dumps(key, indent=2, default=str))
    else:
        print(f"key {_printable(key['path'] or '(root)')}  written {_time(key['written'])}{clock(key)}")
        for sub in key["subkeys"]:
            print(f"  {_time(sub['written'])}  {_printable(sub['name'])}\\{clock(sub)}"
                  + (f"  (Java name: {_printable(sub['java_name'])})" if "java_name" in sub else "")
                  + ("  (case duplicate)" if sub.get("case_duplicate") else ""))
        for value in key["values"]:
            data = value.get("data", value.get("error"))
            shown = _printable(json.dumps(data, ensure_ascii=False) if not isinstance(data, str) else data)
            named = not value.get("default") and value["name"].lower() == "(default)"
            print(f"  {value['type']:<14} {_printable(value['name'])} = {shown[:400]}"
                  + (f" ... ({len(shown)} characters; --json has all)" if len(shown) > 400 else "")
                  + ("  (a value of that name, not the key's default)" if named else "")
                  + (f"  ({'; '.join(filter(None, (_printable(value.get('note') or ''), 'data_hex' in value and '--json has the bytes')))})"
                     if "note" in value or "data_hex" in value else "")
                  + (f"  (Java name: {_printable(value['java_name'])})" if "java_name" in value else "")
                  + (f"  (Java value: {_printable(value['java_data'])[:400]})" if "java_data" in value else "")
                  + ("  (case duplicate)" if value.get("case_duplicate") else ""))
        for note in [*key["notes"], *replayed.notes]:
            log(f"note: {_printable(note)}")
        for note, number in clock_notes.items():
            log(f"clock note {number}: {_printable(note)}")
    session.close()


def _reg_clock(session, key: dict) -> None:
    """reg --clock-corrected: the key and its subkeys get written_corrected (ns, as written) and clock_note
    (ops.clock_key)."""
    from . import ops

    notes: list = []
    ops.clock_key(ops.clock_known(session, log, notes=notes), key)
    for note in [*notes, f"--clock-corrected: {ops.said_of(key['clock_corrected'])}",
                 f"--clock-corrected: {ops.REGISTRY_ELSEWHERE}"]:
        log(f"note: {_printable(note)}")


def cmd_cat(args):
    session = Session(args)
    entry, ads, attr_type = session.entry_and_stream(args.path)
    if args.ea is not None:
        if (args.record_slack or args.slack or args.raw or args.before_recall or ads or attr_type is not None
                or any(getattr(args, k, None) is not None for k in ("offset", "length", "tail"))):
            raise SystemExit("--ea reads one extended attribute of a file, on its own")
        from . import xattrs

        ref = xattrs.inode_of(session.volume, entry)
        if session.volume.fs_type not in ("ntfs", *xattrs.READ_ON) or ref is None:
            raise SystemExit("--ea reads the extended attributes of NTFS, ext, XFS, Btrfs, F2FS and EROFS (macOS's are streams: cat PATH:NAME)")
        if session.volume.fs_type != "ntfs":
            try:
                value, n = xattrs.value_of(session.volume, ref, args.ea)
            except xattrs.NoAttribute as exc:
                raise SystemExit(f"{_printable(args.path)} has no extended attribute {_printable(args.ea)!r} (it has: "
                                 f"{_printable(str(exc))})")
            except ValueError as exc:
                raise SystemExit(f"{_printable(args.path)}: {_printable(args.ea)}: {_printable(str(exc))}")
            sys.stdout.buffer.write(value)
            sys.stdout.buffer.flush()
            log(f"extended attribute {_printable(args.ea)}: {len(value)} bytes, SHA-256 {hashlib.sha256(value).hexdigest()}"
                + (f"; the file has {n} of this name, which Linux never writes: this is the first" if n > 1 else "")
                + ("; the inode is read as it is now: a deleted entry's may hold another file" if entry["deleted"] else ""))
            session.close()
            return
        from .ntfsmeta import read_eas

        eas, problem, _ = read_eas(session.volume.fs, entry["ref"]) if '"ea"' in (entry["ntfs"] or "") else ([], None, b"")
        found = [ea for ea in eas if ea["name"] == args.ea] or [ea for ea in eas if ea["name"].upper() == args.ea.upper()]
        if not found:
            names = ", ".join(_printable(ea["name"]) for ea in eas) or "none"
            raise SystemExit(f"{_printable(args.path)} has no extended attribute {_printable(args.ea)!r} "
                             f"(it has: {names}{'; ' + problem if problem else ''})")
        value = found[0]["value"]
        sys.stdout.buffer.write(value)
        sys.stdout.buffer.flush()
        log(f"extended attribute {_printable(found[0]['name'])}: {len(value)} bytes, SHA-256 "
            f"{hashlib.sha256(value).hexdigest()}")
        session.close()
        return
    if args.record_slack:
        if session.volume.fs_type != "ntfs" or entry["ref"] is None:
            raise SystemExit("--record-slack reads NTFS MFT records only")
        from .ntfsmeta import record_slack

        data = record_slack(session.volume.fs, entry["ref"])
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        log(f"{len(data)} bytes of MFT record slack ({sum(1 for b in data if b)} not zero)")
        session.close()
        return
    if args.slack:
        if attr_type is not None:
            raise SystemExit("--slack reads a file or PATH:STREAM, not another attribute")
        try:
            data = files.slack(session.volume, entry, ads)
        except ValueError as exc:
            raise SystemExit(f"{_printable(args.path)}: {exc}")
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        log(slack_said(files.slack_layout(session.volume, entry, data, ads)))
        _log_recovery(session, entry, ads)
        session.close()
        return
    if entry["kind"] in ("dir", "junction") and not ads and attr_type is None:
        # the suffix as the path resolves it, in any case ('/dir::$data' found the stream, then was called a directory)
        if args.path.upper().endswith("::$DATA") and "dir_data" in _ntfs_extra(entry):
            attr_type = files.DATA_ATTRIBUTE  # the directory's own unnamed $DATA: hidden data
        else:
            hint = (f"; it has an unnamed $DATA attribute, read it with `cat {_printable(args.path)}::$DATA`"
                    if "dir_data" in _ntfs_extra(entry) else "")
            raise SystemExit(f"{_printable(args.path)} is a directory{hint}")
    size = json.loads(entry["streams"])[ads] if ads and attr_type is None else None
    out = sys.stdout.buffer
    if args.before_recall and (ads or attr_type is not None or args.raw):
        raise SystemExit("--before-recall reads a file's main contents, without --raw")
    whole = size if size is not None else entry["size"] or 0
    if attr_type is not None and getattr(args, "tail", None) is not None:
        # --tail of another attribute ($EA, $I30, a directory's own $DATA) from that attribute's size: the entry's
        # (0 for a directory, the main stream's for a file) gave its first bytes as its last (the engineering review's
        # D-708)
        attribute, _, _ = files.open_entry(session.volume, entry, ads, attr_type=attr_type, raw=args.raw)
        whole = attribute.seek(0, 2)
        getattr(attribute, "close", lambda: None)()
    start, length = _cat_range(args, whole)
    from . import neverread, onlyzeros

    zeros = onlyzeros.of_entry(session.volume, entry, ads) if (start, length) == (0, None) and attr_type is None and \
        not args.raw and not args.before_recall else None
    look = neverread.Look(session.volume, session.disk, entry, ads, size, attr_type, start, length, args.raw,
                          args.before_recall)
    try:
        chunks = files.stream(session.volume, session.disk, entry, size=size, ads=ads, attr_type=attr_type, raw=args.raw,
                              before_recall=args.before_recall, start=start, length=length)
        for data in onlyzeros.passing(look.over(chunks), zeros):
            out.write(data)
    except Exception as exc:
        if isinstance(exc, OSError) and _reader_gone(exc):
            raise BrokenPipeError from None     # Windows' form of it: ended quietly by main, with no note
        note = None if isinstance(exc, BrokenPipeError) else reused_note(session, entry)
        if note:
            raise SystemExit(f"cdexp cat: error: {type(exc).__name__}: {exc}; {note}") from None
        raise
    out.flush()
    _log_recovery(session, entry, ads, "before-recall" if args.before_recall else "" if attr_type is None else "attribute",
                  zeros)
    if look.gap:
        log(f"warning: {_printable(args.path)}: {look.gap.said()}")
    for said in filter(None, (files.encrypted_said(session.volume, entry, ads) if attr_type is None else "", files.damage_passed_said(session.volume, entry))):
        log(f"  note: {_printable(entry['path'])}: {said}")
    log(str(session.disk.stats))
    session.close()


def _log_recovery(session, entry, ads: str, variant: str = "", zeros=None) -> None:
    """cat's line on stderr when what it wrote of a deleted file may be a later file's (files.deleted_clusters)."""
    said = files.recovery_said(files.deleted_clusters(session.volume, entry, ads, variant), "output", zeros)
    if said:
        log(f"  note: {_printable(entry['path'])}: {said}")


def slack_said(at: dict) -> str:
    """cat --slack's account of what it wrote: from where to where, and what is not zero."""
    said = (f"{at['slack_bytes']} bytes of file slack ({at['nonzero_count']} not zero), from the file's end at byte "
            f"{at['file_end']} to its last cluster's end at {at['cluster_end']}: {at['ram_slack_bytes']} to its last "
            f"sector's end at {at['sector_end']} ({at['sector_size']}-byte sectors; RAM slack, "
            f"{at['ram_slack_nonzero']} not zero), then {at['slack_bytes'] - at['ram_slack_bytes']} of the cluster "
            f"({at['nonzero_count'] - at['ram_slack_nonzero']} not zero)")
    return said + ("" if at["read_whole"] else f"; only the first {at['slack_bytes']} bytes are read")


def _cat_range(args, size: int) -> tuple[int, int | None]:
    """cat's --offset/--length or --tail as (start, length); (0, None) for the whole file."""
    from . import rawread

    offset, length, tail = getattr(args, "offset", None), getattr(args, "length", None), getattr(args, "tail", None)
    if tail is not None and (offset is not None or length is not None):
        raise SystemExit("--tail cannot be used with --offset or --length")
    if (offset is not None or length is not None or tail is not None) and (args.slack or args.record_slack):
        raise SystemExit("--offset, --length and --tail read a file's contents, not its slack")
    try:
        if tail is not None:
            count = rawread.parse_number(tail, "--tail")
            return max(0, size - count), count
        start = rawread.parse_number(offset, "--offset") if offset is not None else 0
        return start, rawread.parse_number(length, "--length") if length is not None else None
    except ValueError as exc:
        raise SystemExit(str(exc))


def cmd_read(args):
    """Raw bytes at a byte offset of the disk, or of one volume (-v), read-only."""
    from . import rawread

    try:
        offset = rawread.parse_number(args.offset, "the offset")
        length = rawread.parse_number(args.length, "the length")
    except ValueError as exc:
        raise SystemExit(str(exc))
    session = Session(args, need_volume=args.volume is not None)
    if session.volume is not None:
        fh, size, what = session.volume.fh, session.volume.size, f"volume {session.volume.label}"
    else:
        fh, size, what = session.disk, session.disk.size, "the disk"
    if offset >= size and length:
        raise SystemExit(f"{_printable(what)} has {size} bytes; offset {offset} is past its end")
    read = 0
    if getattr(args, "fat_entries", False):
        _read_fat_entries(args, fh, size, offset, length, what, nameencoding.of_raw(session.disk, args.volume and session.volume.label))
        session.close()
        return

    def counted():
        nonlocal read
        for data in rawread.chunks(fh, size, offset, length):
            read += len(data)
            yield data

    # A terminal gets the hex dump: raw bytes from the evidence could drive it (escape sequences).
    if args.hex or sys.stdout.isatty():
        for line in rawread.stream_hex(counted(), offset):
            print(line)
        sys.stdout.flush()
    else:
        out = sys.stdout.buffer
        for data in counted():
            out.write(data)
        out.flush()
    if read < length:
        log(f"{read} of {length} bytes: {_printable(what)} ends at byte {size}")
    session.close()


def _read_fat_entries(args, fh, size, offset, length, what, encoding) -> None:
    """read --fat-entries: the bytes decoded as FAT directory entries (cdexp/fatdirent.py), as text or JSON lines."""
    from . import fatdirent, rawread

    if length > fatdirent.MAX_BYTES:
        raise SystemExit(f"--fat-entries decodes at most {fatdirent.MAX_BYTES} bytes at a time (65536 entries, FAT's "
                         f"limit for one directory); read the range in pieces")
    data = b"".join(rawread.chunks(fh, size, offset, length))
    rows = fatdirent.decode(data, offset, encoding)
    if args.json:
        for row in rows:      # every non-ASCII character escaped: a carved name can hold C1 controls (U+009B, CSI)
            print(json.dumps(row))
    else:
        print(f"{'offset':>14}  {'state':<7} {'attrs'}  {'cluster':>10}  {'size':>10}  {'modified':<19}  "
              f"{'created':<22}  8.3 name  long name")
        for line in fatdirent.as_text(rows):
            print(_printable(line))
    if len(data) < length:
        log(f"{len(data)} of {length} bytes: {_printable(what)} ends at byte {size}")
    log("note: times are the writer's wall clock (FAT keeps no zone); offsets are of the "
        + ("volume" if args.volume is not None else "disk"))


def _with_streams(rows, streams: bool = True, fs_type: str = "ntfs") -> list:
    """(entry, stream) export targets: each file's contents, then every row's alternate data streams."""
    targets = []
    for row in rows:
        if files.exported_as_file(row):
            targets.append((row, ""))
        if streams:
            targets.extend((row, name) for name in files.exportable_streams(row, fs_type))
            targets.extend((row, name) for name in files.exportable_extras(row))
    return targets


def _seal_begin(args) -> str | None:
    """With --seal: the seal key's passphrase, asked for and checked before the work starts (a mistyped one must not
    cost a long export); None without it. With --timestamp too, a timestamp service must be named before then (the
    owner's decision of 2026-12-12: the same rules as `seal file --timestamp`)."""
    timestamp = getattr(args, "seal_timestamp", False)
    if not getattr(args, "seal", False):
        if timestamp:
            raise SystemExit("--timestamp is for a seal's trusted timestamp: give it with --seal")
        return None
    from . import seal

    if timestamp and seal.timestamp_service(CONFIG) is None:
        raise SystemExit("seal: --timestamp, but no timestamp service is named: `cdexp seal tsa URL` names one "
                         "(none by default)")
    passphrase = _seal_passphrase(args)
    try:
        seal.check_passphrase(CONFIG, passphrase)
    except seal.SealError as exc:
        raise SystemExit(f"seal: {_printable(str(exc))}")
    return passphrase


def _seal_end(args, passphrase: str | None, path: Path) -> None:
    """With --seal: the file the command wrote, sealed beside it (with --timestamp, after the named service gave a
    timestamp: if none comes back no seal is written, and the work done is kept, said unsealed)."""
    if passphrase is None:
        return
    from . import seal

    try:
        _out(f"sealed    {seal.seal(CONFIG, Path(path), passphrase, timestamp=getattr(args, 'seal_timestamp', False))}")
    except seal.SealError as exc:
        raise SystemExit(f"seal: {_printable(str(exc))}; {_printable(str(path))} is written but NOT sealed: "
                         f"`cdexp seal file` seals it later")


def cmd_cp(args):
    passphrase = _seal_begin(args)
    session = Session(args)
    targets = []
    named = set()       # the entries named, each looked up once: its notes ("N entries share this path") said once
    left = files.LeftOut()
    for path in args.paths:
        entry, stream, attr_type = session.entry_and_stream(path)
        named.add(entry["id"])
        if attr_type is not None:
            raise SystemExit("cp copies files and data streams; use cat for other NTFS attributes")
        if entry["kind"] in ("dir", "junction") and not stream:
            if not args.recursive:
                raise SystemExit(f"{path} is a directory (use -r)")
            # Directories are not files, but their alternate data streams are (C:\Windows\Tracing:x.dll).
            rows = [entry, *session.index.walk(entry["path"])]
            _short_index(session, entry["path"])
            targets.extend(_with_streams(rows, streams=not args.no_streams, fs_type=session.volume.fs_type))
            for row in rows[1:]:
                if args.deleted or not row["deleted"]:
                    left.look(row, session.volume.fs_type)
        elif stream:
            targets.append((entry, stream))
        else:
            targets.extend(_with_streams([entry], streams=not args.no_streams, fs_type=session.volume.fs_type))
            left.look(entry, session.volume.fs_type, named=True)
    if not args.deleted:
        # Deleted entries are skipped in recursive copies unless --deleted, but an entry named
        # explicitly (a path or @N) is always copied. (Looked up again here, each named path's notes were logged
        # twice: the engineering review's D-709.)
        targets = [(e, st) for e, st in targets if not e["deleted"] or e["id"] in named]
    targets = files.reading_order(session.volume, targets, lambda target: target[0])
    status = _export(session, targets, Path(args.output), note="cp", left=left)
    session.close()
    _seal_end(args, passphrase, Path(args.output) / "cdexp-manifest.csv")   # a manifest that lists failures is sealed too
    if status:
        sys.exit(status)


def _export(session, targets, out_dir: Path, note: str, left: files.LeftOut | None = None) -> int:
    """Copy (entry, stream) pairs under out_dir with hashes, appending to cdexp-manifest.csv.

    Returns the command's exit status: 0; account.EXIT_STATUS when files were not copied for want of an answer from the
    disk's source, and for no other reason; else 1. Once the source is gone the files left are not tried: each has its
    row all the same."""
    from .unread import unanswered

    private.make_dirs(out_dir)
    if private.keeps_access_lists(files.io_path(out_dir)) is False:
        log(f"warning: {_printable(str(out_dir))} is on a volume without access lists (FAT or exFAT?): the exported "
            "files are readable by every user of this computer")
    _say_problems(session)
    manifest_path = out_dir / "cdexp-manifest.csv"
    manifest, write_row = files.open_manifest(manifest_path, problems=session.index.problems())

    source = _describe(session.source)      # every URL in it without its query, a composite's too
    total = 0
    start = time.perf_counter()
    taken = files.Taken()        # each output path: the path in the evidence it holds
    placed: dict = {}       # each file's evidence path: (its output path, whether it was renamed), for its streams
    entries = [entry for entry, stream in targets if not stream]
    if len(entries) > 1:
        log(f"prefetching {len(entries)} files")
        from .blob import FAILED_REQUESTS

        try:
            with FAILED_REQUESTS.apart(once=True):      # (counted below, if the source still does not give it)
                files.prefetch_entries(session.volume, session.disk, entries)
        except Exception as exc:        # only an optimisation: each file is still read below, and says so if it fails
            log(f"prefetching failed: {_printable(str(exc))}; each file is read on its own")
    copied = partial = other = 0            # other: files not copied for a reason that is not the source's
    run = account.Account(stops=True, outer=account.current())
    fs_type, zone = session.volume.fs_type, session.zone()     # FAT's times are its writer's wall clock

    def not_exported(entry, shown, reason):
        """A row for a file that was not copied: the manifest alone must show the export is incomplete."""
        try:
            times = manifest_times(entry, fs_type, zone)
        except Exception:
            times = ["", "", "", ""]
        write_row([source, session.volume.label, shown, "", "", "", "", entry["deleted"], *times,
                   datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "", entry["ref"], note,
                   f"NOT EXPORTED: {reason}"])

    for entry, why in left.named if left else ():
        log(f"  ! {_printable(str(entry['path']))}: {why}")
        not_exported(entry, entry["path"], why)
        other += 1
    for n, (entry, stream) in enumerate(targets, 1):
        shown = files.target_shown(entry["path"], stream)
        if run.stopped:
            not_exported(entry, shown, run.not_tried())
            continue
        try:
            renamed: list[str] = []
            target = dict(entry)
            if stream:
                # Streams (and $EA, a directory's $DATA) are written next to their file as "name[stream]".
                target = files.sidecar_target(out_dir, entry, files.target_suffix(stream), placed, renamed)
            destination = files.safe_destination(out_dir, target, taken, why=renamed)
            if not stream:
                placed[str(entry["path"])] = (destination, bool(renamed))
            private.make_dirs(destination.parent)
            size = (json.loads(entry["streams"])[stream]
                    if stream and stream not in files.EXTRA_TARGETS else None)
            out = private.create(files.io_path(destination))  # never overwrite; the umask's 0600, on Windows too
        except Exception as exc:
            log(f"  ! {_printable(shown)}: {_printable(str(exc))}")
            not_exported(entry, shown, str(exc))
            other += 1
            continue
        try:
            with out, account.use(run):
                result = files.extract(session.volume, session.disk, entry, out, size=size, ads=stream)
        except BaseException as exc:
            if isinstance(exc, account.Stopped):        # raised for the read that got no answer: this file's
                exc = exc.__cause__
            # A copy that failed (or was interrupted) part way must not stay at the clean name: nothing in the
            # manifest describes it, and the next export would put the full copy beside it as "name (ref N)".
            files.io_path(destination).unlink(missing_ok=True)
            if not isinstance(exc, Exception):
                raise
            log(f"  ! {_printable(shown)}: {_printable(str(exc))} (the partial copy was removed)")
            not_exported(entry, shown, f"{exc} (the partial copy was removed)")
            other += unanswered(exc) is None
            continue
        copied += 1
        total += result["size"]
        times = manifest_times(entry, fs_type, zone)
        why = write_row([source, session.volume.label, shown, result["size"], result["md5"], result["sha1"],
                         result["sha256"], entry["deleted"], *times,
                         datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(destination), entry["ref"],
                         note, "; ".join(filter(None, [*renamed, result.get("notes", "")]))],
                         sha384=result.get("sha384"), recovery=files.deleted_clusters(session.volume, entry, stream),
                         zeros=result.get("zeros"), not_whole=result.get("not_whole", ""))
        if result.get("notes"):
            log(f"  note: {_printable(shown)}: {_printable(result['notes'])}")
        if why:
            partial += 1
            if not result.get("not_whole"):         # (else its note, above, has said it)
                log(f"  note: {_printable(shown)}: {_printable(why)}")
        try:
            written = str(destination.relative_to(out_dir.resolve()))     # a renamed folder shows too (_CON\a.txt)
        except ValueError:
            written = destination.name
        for k, reason in enumerate(renamed, 1):   # k: n is the file's number (the engineering review's D-706)
            # the output name only after the last reason: it comes from all of them, and after each it read as that
            # one rule's doing ("trailing dots dropped, written as trailing_ (ref 80)": the suffix was the clash's;
            # the Windows ARM64 session, 2026-12-03)
            log(f"  note: {_printable(shown)}: {_printable(reason)}"
                + (f", written as {_printable(written)}" if k == len(renamed) else ""))
        if not stream:
            try:
                with account.use(run):
                    efs = files.export_efs_metadata(session.volume, entry, out_dir, taken)
            except (Exception, account.Stopped) as exc:
                log(f"  ! {_printable(shown)}:$EFS: {_printable(str(exc))}")
                efs = None
            if efs:
                efs_path, efs_size, hashes = efs
                write_row([source, session.volume.label, f"{entry['path']}:$EFS:$LOGGED_UTILITY_STREAM", efs_size,
                           hashes["md5"], hashes["sha1"], hashes["sha256"], entry["deleted"], *times,
                           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), str(efs_path), entry["ref"],
                           note, "EFS metadata: the file's encrypted key blobs (DDF/DRF)"], sha384=hashes["sha384"])
        log(f"  [{n}/{len(targets)}] {_printable(shown)} ({_size(result['size'])}) sha256={result['sha256'][:16]}…")
    manifest.close()
    seconds = time.perf_counter() - start
    log(f"copied {copied} of {len(targets)} file(s), {_size(total)} in {seconds:.1f}s; manifest: {manifest_path}")
    if partial:
        log(f"warning: {partial} of them not the whole file(s) copied from: see the notes above (each one's manifest row "
            "says why)")
    if copied < len(targets):
        log(f"warning: {len(targets) - copied} file(s) failed; see the messages above (the manifest lists each as "
            "NOT EXPORTED)")
    if left and left.named:
        log(f"warning: {len(left.named)} of the paths given have no contents that can be copied; see the messages above (the manifest lists "
            "each as NOT EXPORTED)")
    if left and left.said():
        log(f"note: {left.said()}")
    if run.stopped:
        log(f"warning: {_printable(run.stopped)}")
    log(str(session.disk.stats))
    return 1 if other else 0 if copied == len(targets) else account.EXIT_STATUS

def _password_text(raw: bytes, where: str) -> str:
    """Password bytes as text, as Windows shells write them too: a UTF-8 or UTF-16 byte order mark honoured, else
    UTF-8. Read as text, a file was strict UTF-8 (PowerShell 5.1's Out-File writes UTF-16 with a BOM: a traceback; with
    -Encoding utf8 a BOM, so a recovery password began with U+FEFF and failed), and standard input took the ANSI code
    page, so a non-ASCII passphrase was garbled (the Windows x64 session's checks of D-310, 2026-12-16)."""
    import codecs

    for bom, codec in ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"),
                       (codecs.BOM_UTF16_BE, "utf-16-be")):
        if raw.startswith(bom):
            raw, encoding = raw[len(bom):], codec
            break
    else:
        encoding = "utf-8"
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError:
        raise SystemExit(f"{where}: not readable as {encoding.upper()}; save it as UTF-8 (in Windows PowerShell 5.1, "
                         f"Out-File -Encoding utf8, or pipe with $OutputEncoding = [Text.UTF8Encoding]::new($false))")


def _read_password(args, what: str = "archive") -> list[str]:
    """Archive or image passwords: from a file or standard input (one per line, tried in order: members of one
    archive can have different passwords), or one typed at a prompt. Never taken as a command-line argument, which
    other users and shell histories can see."""
    if args.password_file:
        lines = _password_text(Path(args.password_file).expanduser().read_bytes(), "--password-file").splitlines()
    elif args.password_stdin:
        stream = getattr(sys.stdin, "buffer", None)     # the bytes; a stream with none (a test's) as text
        text = _password_text(stream.read(), "--password-stdin") if stream is not None else sys.stdin.read()
        lines = text.lstrip("\ufeff").splitlines()
    elif not sys.stdin.isatty():
        raise SystemExit(f"give the {what} password with --password-file FILE or --password-stdin")
    else:
        import getpass

        lines = [getpass.getpass(f"{what} password: ")]
    passwords = [line for line in lines if line]
    if not passwords:
        raise SystemExit("no password given")
    return passwords


def _unlock_archive(args, disk, vol) -> None:
    from .archive import ArchiveError, check_password, open_archive

    passwords = _read_password(args)
    try:
        fs = open_archive(vol.fh, vol.tree[len("archive:"):], password=passwords)
        checked = check_password(fs)
    except ArchiveError as exc:
        raise SystemExit(f"the password does not unlock this archive: {exc}")
    key = {"password": passwords[0]} if len(passwords) == 1 else {"password": passwords[0], "passwords": passwords}
    path = save_key(args.disk, args.volume, key)
    log(f"password checked: {checked}")
    log(f"password saved to {path} ({private.SAID})")
    disk.close()


def _unlock_apfs(args, disk, vol) -> None:
    """Check and save the password (or recovery key) of an encrypted APFS volume."""
    from .apple import AppleError, ApfsFS, ApfsWrongPassword

    passwords = [args.passphrase] if args.passphrase else _read_password(args, "APFS volume")
    for password in passwords:
        try:
            fs = ApfsFS(vol.fh, int(vol.tree[5:]), password=password)
        except ApfsWrongPassword:
            continue
        except AppleError as exc:   # the volume's own reason (no key in the container, too much key derivation)
            raise SystemExit(f"volume {args.volume}: {exc}")
        path = save_key(args.disk, args.volume, {"password": password})
        log(f"unlocked: {fs.describe()}")
        log(f"password saved to {path} ({private.SAID})")
        disk.close()
        return
    raise SystemExit(f"volume {args.volume}: the password does not unlock this APFS volume")


def _unlock_zfs(args, disk, vol) -> None:
    """Check and save the passphrase of a ZFS dataset with native encryption."""
    from .zfs.volume import ZfsError, ZfsFS, ZfsWrongPassword

    if getattr(args, "keyfile", None):          # keyformat=raw or hex: the key file's bytes
        passwords = [Path(args.keyfile).expanduser().read_bytes()]
    else:
        passwords = [args.passphrase] if args.passphrase else _read_password(args, "ZFS dataset")
    said = "the passphrase does not open this ZFS dataset"
    for password in passwords:
        try:
            fs = ZfsFS(vol.fh, int(vol.tree[4:]), password=password)
        except ZfsWrongPassword as exc:
            said = str(exc).replace("this dataset's key", "this ZFS dataset")
            continue
        except ZfsError as exc:     # the dataset's own reason (a key format not read yet); never the passphrase
            raise SystemExit(f"volume {args.volume}: {exc}") from None
        path = save_key(args.disk, args.volume, {"keyfile": password} if isinstance(password, bytes)
                        else {"password": password})
        log(f"unlocked: {fs.describe()}")
        log(f"passphrase saved to {path} ({private.SAID})")
        disk.close()
        return
    raise SystemExit(f"volume {args.volume}: {said}")


def _unlock_image(args, source: str) -> None:
    """Check and save the password of an encrypted Apple disk image (DMG, sparse image, sparse bundle), of a
    LUKS-encrypted qcow2 image, of an encrypted AFF4 container, or of an encrypted AD1."""
    from . import ad1, aff4, qcow
    from .applecrypt import IMAGE_LABEL, AppleCipher, AppleCryptError, ImageLocked

    locked_qcow = locked_aff4 = locked_ad1 = False
    if not source.startswith(("snapshot:", "inner:", "chain:", "parts:", "parents:", "md:", "zpool:", "ldm:", "vg:", "spaces:", "optical:")) and not (
            "://" not in source and os.path.isdir(source)):     # a sparse bundle or other folder: not a qcow2
        try:
            raw = open_source(source, cache_dir=CACHE)
        except (OSError, SystemExit, RemoteError):
            raw = None                  # whatever it is, the Apple image path below says
        if raw is not None:
            try:
                locked_qcow = qcow.is_qcow(raw) and qcow.is_encrypted(raw)
                locked_aff4 = not locked_qcow and aff4.is_encrypted(raw)
                locked_ad1 = ad1.kind_of(raw) == "adcrypt"
            finally:
                raw.close()
    keyfile = Path(args.keyfile).expanduser().read_bytes() if getattr(args, "keyfile", None) else None
    if keyfile is not None and locked_qcow:
        raise SystemExit("--keyfile with -v image is for an image encrypted to a certificate (an encrypted AFF4 "
                         "container, an AD1 encrypted to a certificate, or an Apple disk image made with hdiutil -certificate): a "
                         "encrypted qcow2 takes its password")
    def unlock_with_keys(what: str) -> None:
        """The password (or private key) loop for qcow2, AFF4 and AD1: each tried in turn, the first that opens the
        image saved."""
        problem = None
        if keyfile is not None:
            tries = [{"keyfile": keyfile}]
        else:
            tries = [{"password": password} for password in _read_password(args, "image")]
        for key in tries:
            try:
                disk = open_any(source, {IMAGE_LABEL: key})
            except (qcow.QcowLocked, aff4.Aff4Locked, ad1.Ad1Locked) as exc:  # a wrong password among them
                problem = exc
                continue
            try:
                labels = [v.label for v in volumes(disk, detect=False)]
                log(f"unlocked: {disk.describe()}; volumes {', '.join(map(_printable, labels)) or 'none found'}")
                if getattr(disk, "aes_key", None) is not None and not any(v.fs_type for v in volumes(disk)):
                    log("no file system found: qcow's old AES does not refuse a wrong password, it reads as noise; "
                        "check the password (it is saved all the same)")
            finally:
                disk.close()
            saved = "private key" if "keyfile" in key else "password"
            log(f"{saved} saved to {save_key(args.disk, IMAGE_LABEL, key)} ({private.SAID})")
            return
        raise SystemExit(f"{what}: {problem}")

    if locked_qcow or locked_aff4 or locked_ad1:
        return unlock_with_keys("encrypted qcow2 image" if locked_qcow else "encrypted AFF4 container" if locked_aff4
                                else "AD-encrypted image (FTK Imager)")
    try:
        disk = open_any(source)   # without keys: an encrypted image is refused, with its header
    except ImageLocked as exc:
        header = exc.header
    except (qcow.QcowLocked, aff4.Aff4Locked, ad1.Ad1Locked) as exc:
        # a composite source (inner:, parts:, ...) is not sniffed above, so its qcow2, AFF4 or AD1 is found locked
        # here: the same loop, not an exit before any password is read (the engineering review's D-707)
        if keyfile is not None and isinstance(exc, qcow.QcowLocked):
            raise SystemExit("--keyfile with -v image is for an image encrypted to a certificate: an encrypted qcow2 "
                             "takes its password") from None
        return unlock_with_keys("encrypted qcow2 image" if isinstance(exc, qcow.QcowLocked) else
                                "encrypted AFF4 container" if isinstance(exc, aff4.Aff4Locked) else
                                "AD-encrypted image (FTK Imager)")
    else:
        disk.close()
        if keyfile is not None:
            raise SystemExit("--keyfile with -v image is for an image encrypted to a certificate (an encrypted AFF4 "
                             "container, or an Apple disk image made with hdiutil -certificate); this is not one")
        raise SystemExit(f"{_describe(args.disk)} is not an encrypted Apple disk image; -v {IMAGE_LABEL} is for those")
    problem = None
    tries = [(None, keyfile)] if keyfile is not None else [(p, None) for p in _read_password(args, "image")]
    for password, private_key in tries:
        try:
            AppleCipher(header, password, private_key)
        except AppleCryptError as exc:
            problem = exc
            continue
        key = {"keyfile": private_key} if private_key is not None else {"password": password}
        disk = open_any(source, {IMAGE_LABEL: key})
        try:
            labels = [v.label for v in volumes(disk, detect=False)]
            log(f"unlocked: {disk.describe()}; volumes {', '.join(map(_printable, labels)) or 'none found'}")
        finally:
            disk.close()
        saved = "private key" if "keyfile" in key else "password"
        log(f"{saved} saved to {save_key(args.disk, IMAGE_LABEL, key)} ({private.SAID})")
        return
    raise SystemExit(f"encrypted Apple disk image: {problem}")


def cmd_unlock(args):
    """Verify and save a key for an encrypted volume (BitLocker or LUKS), the password of an archive, or the password
    of an encrypted Apple disk image (`-v image`)."""
    from .applecrypt import IMAGE_LABEL, ImageLocked

    source = resolve_source(args.disk)
    if args.volume == IMAGE_LABEL:
        return _unlock_image(args, source)
    try:
        disk = open_any(source, load_keys(args.disk))
    except ImageLocked:
        shown = _describe(args.disk)   # never a SAS token
        raise SystemExit(f"{shown} is an encrypted Apple disk image; unlock it first with "
                         f"`cdexp unlock {shown} -v {IMAGE_LABEL}`")
    args.volume = merged_data_label(args.volume) or args.volume     # a merged Mac volume opens with its Data volume's
    vols = {v.label: v for v in volumes(disk, detect=False)}
    vol = vols.get(args.volume)
    if vol is None and args.volume.startswith("at:"):     # an encrypted volume found at an offset (at:OFFSET[:SIZE])
        try:
            found = volumes_for(disk, args.volume)
        except KeyError as exc:
            raise SystemExit(exc.args[0])
        vols.update((v.label, v) for v in found)
        vol = vols.get(args.volume)
        if vol is None:
            raise SystemExit(_printable(no_volume_at(args.volume, found)))
    if vol is None:
        raise SystemExit(f"no volume {args.volume!r}; available: {', '.join(map(_printable, vols))}")
    if (vol.tree or "").startswith("archive:"):
        return _unlock_archive(args, disk, vol)
    if (vol.tree or "").startswith("apfs:"):
        detect_filesystem(vol.fh, vol.tree)
        if getattr(vol.fh, "cdexp_encrypted", None) != "apfs":
            raise SystemExit(f"volume {args.volume} is an APFS volume that is not encrypted")
        return _unlock_apfs(args, disk, vol)
    if (vol.tree or "").startswith("zfs:"):
        detect_filesystem(vol.fh, vol.tree)
        if getattr(vol.fh, "cdexp_encrypted", None) != "zfs":
            raise SystemExit(f"volume {args.volume} is a ZFS dataset without native encryption")
        return _unlock_zfs(args, disk, vol)
    vol.encryption = detect_encryption(vol.fh)
    header_ref = None
    if vol.encryption == "bitlocker":
        if args.header:
            raise SystemExit("--header applies to LUKS; this volume is BitLocker")
    elif args.header:
        header_ref, vol.encryption = args.header, "luks"
    elif not vol.encryption:
        # Azure Disk Encryption on Linux OS disks: LUKS with a detached header on the boot partition.
        vol.encryption, extra = encryption_of(vol, list(vols.values()))
        header_ref = extra.get("detached_header")
        if header_ref:
            log(f"volume {args.volume} has no LUKS header of its own; using the detached header {header_ref}")
    if not vol.encryption:
        raise SystemExit(f"volume {args.volume} is not BitLocker or LUKS encrypted" + _printable(holds_note(vol)))

    # The recovery password or passphrase from a file, standard input or a hidden prompt too: on the command line
    # it is in the process list, which other users of the machine can read (the engineering review's D-310)
    if args.recovery_password or args.passphrase:
        log("warning: a secret given on the command line can be read by other users of this machine (ps) and stays "
            "in the shell's history; --password-file FILE or --password-stdin keeps it out of both")
    if args.password_file or args.password_stdin:
        what = "BitLocker recovery" if vol.encryption == "bitlocker" else "LUKS"
        secret = _read_password(args, what)[0]
        if vol.encryption == "bitlocker":
            args.recovery_password = secret
        else:
            args.passphrase = secret
    if args.bek:
        key = {"bek": Path(args.bek).read_bytes()}
    elif args.recovery_password:
        key = {"recovery_password": args.recovery_password}
    elif args.passphrase:
        key = {"passphrase": args.passphrase}
    elif args.keyfile:
        key = {"keyfile": Path(args.keyfile).read_bytes()}
    elif args.vault or args.keyvault:
        key = None
        if args.keyvault and not args.vault:
            try:
                key = keyvault_key(args.disk, vol.encryption, args.snapshot)
            except KeyVaultError as exc:
                if exc.code != "no_ade":
                    raise SystemExit(str(exc))
                snapshot = args.snapshot or _azure_state().get(args.disk, {}).get("snapshot")
                args.vault = infer_vault(snapshot) if snapshot else None
                if not args.vault:
                    raise SystemExit(f"{exc}; pass --vault NAME to try every ADE key in a vault")
                log(f"this snapshot has no ADE settings (a data disk added after encryption); "
                    f"trying the keys in vault {args.vault}")
        if key is None:
            for secret, tags, candidate in vault_candidates(args.vault, vol.encryption):
                trial = next(v for v in volumes_for(disk, args.volume) if v.label == args.volume)
                trial.encryption = vol.encryption
                try:
                    unlock(trial, resolve_key(list(vols.values()), {**candidate, **({"detached_header": header_ref} if header_ref else {})}))
                except UnlockError:
                    continue
                log(f"key found: secret {secret}" + (f" (volume {tags.get('VolumeLetter')} on {tags.get('MachineName')})"
                                                     if tags.get("VolumeLetter") else ""))
                key = candidate
                break
            else:
                raise SystemExit(f"no ADE key in vault {args.vault} unlocks volume {args.volume}")
    else:
        raise SystemExit("give one of --bek, --recovery-password, --passphrase, --keyfile, --keyvault or --vault")

    if header_ref:
        key["detached_header"] = header_ref  # saved as a reference; the header is read from the disk
    try:
        unlock(vol, resolve_key(list(vols.values()), key))
    except UnlockError as exc:
        raise SystemExit(str(exc))

    fs_type, _ = detect_filesystem(vol.fh, vol.tree)
    path = save_key(args.disk, args.volume, key)
    layout = disk.cache_path / "volumes.json" if disk.cache_path else None
    if layout is not None:
        known = json.loads(layout.read_text(encoding="utf-8")) if layout.exists() else {}
        known[args.volume] = f"{vol.encryption}:{fs_type}"
        layout.write_text(json.dumps(known), encoding="utf-8")
    log(f"unlocked {vol.encryption} volume {args.volume}: {fs_type or 'no recognized filesystem'} inside")
    if vol.header_note:
        log(f"note: {vol.header_note}")
    for line in _lvm_inside(args.disk, vol) if not fs_type else ():
        log(line)
    log(f"key saved to {path} ({private.SAID})")
    disk.close()


def _keyvault_key(args, encryption: str) -> dict:
    """Fetch the Azure Disk Encryption key for this disk's snapshot from Key Vault."""
    try:
        return keyvault_key(args.disk, encryption, args.snapshot)
    except KeyVaultError as exc:
        raise SystemExit(str(exc))


class KeyVaultError(Exception):
    """Fetching an Azure Disk Encryption key failed. `code` says why, for callers other than the CLI."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.code = code


def keyvault_key(disk: str, encryption: str, snapshot: str | None = None) -> dict:
    """The Azure Disk Encryption key for a saved disk, as an unlock key (see disk.unlock).

    `snapshot` is a snapshot name or ID; by default, the one recorded by `cdexp azure open`.
    Raises KeyVaultError with code "no_snapshot", "no_ade", "kek_unsupported" or "azure".
    """
    from . import azure

    snapshot = snapshot or _azure_state().get(disk, {}).get("snapshot")
    if not snapshot:
        raise KeyVaultError("--keyvault needs the snapshot: open the disk with `cdexp azure open`, or pass --snapshot",
                            "no_snapshot")
    try:
        target = azure.find(snapshot, None)
        settings = azure.az("snapshot", "show", "--ids", target["id"], "--query", "encryptionSettingsCollection")
        secret_urls = [s["diskEncryptionKey"]["secretUrl"] for s in (settings or {}).get("encryptionSettings") or []
                       if s.get("diskEncryptionKey")]
        if not secret_urls:
            raise KeyVaultError("this snapshot has no Azure Disk Encryption settings", "no_ade")
        if any(s.get("keyEncryptionKey") for s in settings["encryptionSettings"]):
            raise KeyVaultError("this disk uses a key-encryption key (KEK); unwrapping it isn't supported yet",
                                "kek_unsupported")
        value = azure.az("keyvault", "secret", "show", "--id", secret_urls[0], "--query", "value")
    except azure.AzureError as exc:
        raise KeyVaultError(f"azure: {exc}", "azure") from None
    raw = base64.b64decode(value)
    # ADE stores the BitLocker external key (.BEK) for Windows and the LUKS passphrase for Linux.
    return {"bek": raw} if encryption == "bitlocker" else {"passphrase": raw}


def infer_vault(snapshot: str) -> str | None:
    """Find the Key Vault holding ADE keys for a snapshot whose own metadata has none.

    Azure records ADE settings only on the disks present when encryption was enabled. Data disks
    added later still get BitLocker (each volume with its own key in the vault) but no settings,
    so follow snapshot -> source disk -> VM -> the VM's OS disk settings to find the vault.
    """
    from . import azure

    try:
        snap = azure.find(snapshot, None)
        source = azure.az("snapshot", "show", "--ids", snap["id"], "--query", "creationData.sourceResourceId")
        vm = azure.az("disk", "show", "--ids", source, "--query", "managedBy") if source else None
        if not vm:
            return None
        os_disk = azure.az("vm", "show", "--ids", vm, "--query", "storageProfile.osDisk.managedDisk.id")
        settings = azure.az("disk", "show", "--ids", os_disk, "--query", "encryptionSettingsCollection")
        for item in (settings or {}).get("encryptionSettings") or []:
            vault_id = item.get("diskEncryptionKey", {}).get("sourceVault", {}).get("id")
            if vault_id:
                return vault_id.rsplit("/", 1)[-1]
    except azure.AzureError:
        return None
    return None


def vault_candidates(vault: str, encryption: str):
    """Yield (secret name, tags, unlock key) for every Azure Disk Encryption secret in a vault."""
    from . import azure

    try:
        secrets = azure.az("keyvault", "secret", "list", "--vault-name", vault,
                           "--query", "[?tags.DiskEncryptionKeyFileName].{id:id, tags:tags}") or []
        for secret in secrets:
            value = azure.az("keyvault", "secret", "show", "--id", secret["id"], "--query", "value")
            raw = base64.b64decode(value)
            key = {"bek": raw} if encryption == "bitlocker" else {"passphrase": raw}
            yield secret["id"].rsplit("/", 1)[-1], secret.get("tags") or {}, key
    except azure.AzureError as exc:
        raise KeyVaultError(f"azure: {exc}", "azure") from None


def cmd_collect(args):
    """Collect a built-in artifact set (see `cdexp collect --list`)."""
    from . import targets

    if args.list:
        for name, target in targets.TARGETS.items():
            print(f"{name:<15} {target['description']}")
            if args.verbose:
                for pattern in target["patterns"]:
                    print(f"    {pattern}")
        if args.verbose:
            for group, places in targets.GROUPS.items():
                print(f"{group:<15} stands for {', '.join(p or 'no folder' for p in places)}")
        return
    if not args.disk or not (args.output or args.dry_run):
        raise SystemExit("usage: cdexp collect DISK -o OUTPUT [-t TARGET ...] (or --dry-run)")
    from . import ops

    # the seal's passphrase and timestamp check only for a collection that writes a manifest to seal: --list and
    # --dry-run with --seal asked for both and used neither (the engineering review's D-702). Before the disk is
    # opened, as before, so a wrong passphrase stops the run before any reading.
    passphrase = None if args.dry_run else _seal_begin(args)
    session = Session(args)
    if args.dry_run:
        _emit(ops.run_collect_dry(session, args), "txt")
        session.close()
        return
    names, selected, total, warning = ops.select_collect(session, args)
    _short_index(session)
    if warning:
        log(f"warning: {warning}")
    log(f"targets {', '.join(names)}: {len(selected)} files, {_size(total)}")
    if none := ops.collect_unmatched(session, names, selected):
        log(none)
    status = _export(session, selected, Path(args.output), note=f"collect {','.join(names)}")
    session.close()
    _seal_end(args, passphrase, Path(args.output) / "cdexp-manifest.csv")
    if status:
        sys.exit(status)


def cmd_mail_diff(args):
    """Two volumes' mail compared message by message (see ops.run_mail_diff)."""
    import argparse as _argparse

    from . import ops

    a = Session(_argparse.Namespace(disk=args.disk_a, volume=args.volume_a, rebuild=False))
    b = Session(_argparse.Namespace(disk=args.disk_b, volume=args.volume_b, rebuild=False))
    _emit(ops.run_mail_diff(a, b, args, log), args.format, args.output)
    a.close()
    b.close()


def cmd_diff(args):
    """Compare two volumes' indexes: files added, removed and modified (live entries only)."""
    import argparse as _argparse

    from . import fetchlimit, ops

    if args.fetch_limit is not None and args.fetch_limit < 0:
        raise SystemExit("--fetch-limit is a number of bytes, 0 or more")
    opened = []
    try:
        with fetchlimit.held(args.fetch_limit):
            for disk, volume in ((args.disk_a, args.volume_a), (args.disk_b, args.volume_b)):
                opened.append(Session(_argparse.Namespace(disk=disk, volume=volume, rebuild=False)))
            _emit(ops.run_diff(*opened, args), "json" if args.json else args.format, args.output)
    except fetchlimit.Reached as ended:
        raise SystemExit(f"{ended} (--fetch-limit): the comparison is not whole, so what it does not list may have "
                         f"changed all the same") from None
    finally:
        for session in opened:
            session.close()


def _when(text: str | None) -> int | None:
    """An ISO 8601 time (UTC unless it says otherwise) as ns since 1970."""
    if text is None:
        return None
    import re

    # Python 3.10's fromisoformat takes neither "Z" nor more than 6 fractional digits (NTFS gives 7).
    normal = re.sub(r"[zZ]$", "+00:00", text.strip())
    finer = re.search(r"\.\d{6}(\d{1,3})", normal)          # the digits past microseconds, which datetime does not hold
    normal = re.sub(r"(\.\d{6})\d+", r"\1", normal)
    try:
        moment = datetime.fromisoformat(normal)
    except ValueError:
        raise SystemExit(f"not an ISO 8601 time: {text!r} (for example 2026-10-12T21:19:43Z)")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    delta = moment - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000 + (
        int(finer[1].ljust(3, "0")) if finer else 0)


def provenance_of(path: Path, analysis: str, fmt: str, failures: dict | None = None) -> dict:
    """What OUTPUT.provenance.json says of an output file: the analysis and format, the disks and volumes it was
    read from (`read_from`: each Session this command opened), when it was written, its size and SHA-256 (so a later change to the file shows), and the build that wrote it (build.stamp: version with
    commit, whether the tree had changes, parser library versions). `failures`: what the disk's source did not give
    (account.Account.summary), said only where there is any."""
    from . import build

    digest = bulkhash.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return {"output": path.name, "analysis": analysis, "format": fmt,
            **({"source_failures": failures} if failures else {}),
            **({"source_reads": asked} if (asked := sourcereads.of_command()) else {}),
            "read_from": [dict(s) for s in {json.dumps(o, sort_keys=True): o for o in OPENED}.values()],
            # sources with no strong version marker, as opened: the output cannot be tied to one version of them
            "sources_not_strongly_versioned": __import__("cdexp.blob", fromlist=["x"]).not_pinned_lines(),
            "written_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "size": path.stat().st_size, "sha256": digest.hexdigest(), "build": build.stamp()}


def write_provenance(path: Path, analysis: str, fmt: str, failures: dict | None = None) -> Path | None:
    """Write OUTPUT.provenance.json beside an output file (replacing an earlier run's, as the output was).
    Not for a device or pipe given as --output (/dev/stdout): there is no file to describe. Returns its path."""
    if not path.is_file():
        return None
    side = path.with_name(path.name + ".provenance.json")
    side.write_text(json.dumps(provenance_of(path, analysis, fmt, failures), indent=1) + "\n", encoding="utf-8")
    return side


@__import__("contextlib").contextmanager
def _written_whole(output, encoding: str):
    """--output OUTPUT written whole or not at all: into OUTPUT.partial beside it, put in its place when the command
    ends, removed when it fails. It was opened (and truncated) before the command ran, so a command that failed left
    an earlier OUTPUT empty (the engineering review's D-704). A path that exists and is not a regular file (a pipe,
    /dev/stdout) is written as it is: there is nothing to put in its place."""
    target = Path(output)
    if target.exists() and not target.is_file():
        with open(target, "w", newline="", encoding=encoding) as out:
            yield out
        return
    part = target.with_name(target.name + ".partial")
    out = open(part, "w", newline="", encoding=encoding)
    try:
        yield out
    except BaseException:
        out.close()
        part.unlink(missing_ok=True)
        raise
    out.close()
    os.replace(part, target)


def _listing_to_file(command, analysis: str):
    """`command` (ls, tree, find), writing to --output when given: UTF-8 with LF line ends as cdexp wrote it, and
    OUTPUT.provenance.json beside it, as _emit's outputs have. The shell is not trusted with it: on Windows, PowerShell
    5.1's `>`, and any pipe into a cmdlet in 7.x, decode cdexp's UTF-8 with the console's code page and corrupt every
    name outside ASCII (measured on Windows 11 x64, 2026-12-14; the owner's choice to add -o)."""
    import contextlib

    def run(args):
        output = getattr(args, "output", None)
        if not output:
            return command(args)
        with _written_whole(output, "utf-8") as out, contextlib.redirect_stdout(out):
            command(args)
        write_provenance(Path(output), analysis, "txt")

    run.__name__, run.__doc__ = command.__name__, command.__doc__
    return run


def _emit(result, fmt: str, output: str | None = None) -> None:
    """Write an ops.Result in one of its formats to stdout or a file, then log its notes.

    Files and pipes get the renderer's text unchanged (CSV and JSON keep names exactly as stored). A terminal
    gets it through _terminal, so a name in a CSV row cannot send escape sequences to it. A file written with
    --output gets OUTPUT.provenance.json beside it: the exact build and parser versions that wrote it, and its
    SHA-256 (provenance_of), so the CSV or JSON itself keeps its format.

    A CSV written to a file starts with a UTF-8 byte-order mark: Excel, opening one with a double click, reads UTF-8
    without it as the ANSI code page, and every name outside ASCII comes out wrong (cafe with an accent as cafÃ©; the
    Windows x64 session's check, 2026-12-14; the owner's choice). Stdout and pipes get no mark, and nor does the export
    manifest (files.open_manifest), the evidence record that the seal and the case report read."""
    encoding = "utf-8-sig" if fmt == "csv" else "utf-8"
    if output:
        with _written_whole(output, encoding) as out:
            for chunk in result.render(fmt):
                out.write(chunk)
    else:
        tty = getattr(sys.stdout, "isatty", lambda: False)()
        for chunk in result.render(fmt):
            sys.stdout.write(_terminal(chunk) if tty else chunk)
    run, missing = getattr(result, "account", None), None
    if run is not None and run.short:       # a format that needs no rows did not read them to their end
        run.tell(result)
        missing = run.summary()
    if output:
        write_provenance(Path(output), result.analysis, fmt, missing)
    for note in result.notes:
        log(note)


def cmd_journal(args):
    """List the NTFS change journal ($UsnJrnl:$J) with reasons and reconstructed paths (see cdexp/journal.py)."""
    from . import ops

    if getattr(args, "lifecycle_reason", None):
        if not args.lifecycles:
            raise SystemExit("--lifecycle-reason keeps whole lifecycles: give --lifecycles")
        try:
            ops.lifecycle_reasons(args.lifecycle_reason)
        except ValueError as exc:
            raise SystemExit(f"--lifecycle-reason: {exc}")
    if args.clock_corrected and args.format == "bodyfile":
        raise SystemExit("a bodyfile has the recorded times only: --clock-corrected takes --format csv or json")
    session = Session(args)
    result = ops.run_journal(session, args, log)
    fmt = ("json" if args.format == "json" else "txt") if args.summary else args.format
    _emit(result, fmt, args.output)
    session.close()


def cmd_mlog(args):
    """ReFS: the metadata log as a timeline of name operations, see cdexp/refs/mlog.py."""
    from . import ops

    session = Session(args)
    _emit(ops.run_mlog(session, args, log), args.format, args.output)
    session.close()


def cmd_udf_history(args):
    """UDF: files and folders earlier directory versions name that the current tree no longer reaches."""
    from . import ops

    session = Session(args)
    _emit(ops.run_udf_history(session, args, log), args.format, args.output)
    session.close()


def cmd_reiserfs_deleted(args):
    """ReiserFS: deleted files from the journal's copies of leaves (see ops.run_reiserfs_deleted)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_reiserfs_deleted(session, args, log), args.format, args.output)
    session.close()


def cmd_f2fs_deleted(args):
    """F2FS: deleted files from older inode copies in the log (see ops.run_f2fs_deleted)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_f2fs_deleted(session, args, log), args.format, args.output)
    session.close()


def cmd_ext_deleted(args):
    """ext: deleted inodes, with the names and earlier extents the journal still holds (see ops.run_ext_deleted)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ext_deleted(session, args, log), args.format, args.output)
    session.close()


def cmd_ext_journal(args):
    """ext: the jbd2 journal's transactions and the blocks each logged (see ops.run_ext_journal)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ext_journal(session, args, log), args.format, args.output)
    session.close()


def cmd_fat_orphans(args):
    """FAT: deleted directories no directory names any more, found in free clusters (see ops.run_fat_orphans)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_fat_orphans(session, args, log), args.format, args.output)
    session.close()


def cmd_recycle_bin(args):
    """The Recycle Bin's records of deleted items (see ops.run_recycle_bin)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_recycle_bin(session, args, log), args.format, args.output)
    session.close()


def cmd_evtx(args):
    """Windows event log records (see ops.run_evtx)."""
    from . import ops

    if args.ranges and (args.ids or args.providers or args.events or args.after or args.before or args.free
                        or args.sort != "record"):
        raise SystemExit("--ranges gives one row per log, from its headers: it takes no --id, --provider, --event, "
                         "--after, --before, --sort or --free")
    try:
        ops.evtx_pairs(args.events)
    except ValueError as exc:
        raise SystemExit(f"--event: {exc}")
    session = Session(args)
    _emit(ops.run_evtx(session, args, log), args.format, args.output)
    session.close()


def cmd_browser_history(args):
    """Browser history: visits, searches and downloads (see ops.run_browser_history)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_browser_history(session, args, log), args.format, args.output)
def cmd_lnk(args):
    """Shortcut (.lnk) files (see ops.run_lnk)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_lnk(session, args, log), args.format, args.output)
    session.close()


def cmd_ps_history(args):
    """PowerShell's command history (see ops.run_ps_history)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_ps_history(session, args, log), args.format, args.output)
    session.close()


def cmd_jumplists(args):
    """Jump lists (see ops.run_jumplists)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_jumplists(session, args, log), args.format, args.output)
    session.close()


def cmd_shellbags(args):
    """Shellbags (see ops.run_shellbags)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_shellbags(session, args, log), args.format, args.output)
def cmd_exif(args):
    """EXIF and GPS from photos (see ops.run_exif)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_exif(session, args, log), args.format, args.output)
def cmd_carve(args):
    """Pictures carved with PhotoRec from the disk, or a volume, into a folder, with a manifest (carve.py)."""
    from . import carve

    session = Session(args, need_volume=args.volume is not None)
    try:
        result = carve.run(session, args, log, Path(args.out))
    except carve.CarveError as exc:
        raise SystemExit(f"carve: {exc}") from None
    finally:
        session.close()
    _emit(result, args.format, args.output)


def cmd_zipscan(args):
    """ZIP records found by signature in a file, or in bytes of the disk (see ops.run_zipscan)."""
    from . import ops

    session = Session(args, need_volume=bool(args.path))
    _emit(ops.run_zipscan(session, args, log), args.format, args.output)
    session.close()


def cmd_logins(args):
    """Linux login records: utmp, wtmp, btmp, lastlog, lastlog2 (see ops.run_logins)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_logins(session, args, log), args.format, args.output)
def cmd_pcap(args):
    """Packet captures: conversations and the names in them (see ops.run_pcap)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_pcap(session, args, log), args.format, args.output)
    session.close()


def cmd_prefetch(args):
    """Windows Prefetch files (see ops.run_prefetch)."""
    from . import ops

    if args.run_counts and not args.list_only:
        raise SystemExit("--run-counts adds run counts to --list; without --list every row has them")
    session = Session(args)
    _emit(ops.run_prefetch(session, args, log), args.format, args.output)
    session.close()


def cmd_execution(args):
    """Program execution evidence in the registry (see ops.run_execution)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_execution(session, args, log), args.format, args.output)
    session.close()


def cmd_owner(args):
    """Which file's data is at a byte offset (see ops.run_owner)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_owner(session, args, log), args.format, args.output)
    session.close()


def cmd_logfile(args):
    """NTFS: the $LogFile's records as operations on MFT records and indexes, see cdexp/logfile.py."""
    from . import ops

    session = Session(args)
    _emit(ops.run_logfile(session, args, log), args.format, args.output)
    session.close()


def cmd_dedup(args):
    """NTFS Data Deduplication: the chunk stores' streams, and the ones no file names (see ops.run_dedup)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_dedup(session, args, log), args.format, args.output)
    session.close()


def cmd_index_slack(args):
    """Recover entries from the slack of directory indexes ($I30), see cdexp/indexslack.py."""
    from . import ops

    session = Session(args)
    _emit(ops.run_index_slack(session, args, log), args.format, args.output)
    session.close()


def cmd_check_disk(args):
    """Space outside every partition (see cdexp/diskcheck.py)."""
    from . import ops

    session = Session(args, need_volume=False)
    _emit(ops.run_check_disk(session.disk, args, log, session.indexed_volumes()), "json" if args.json else "txt")
    session.close()


def cmd_check_volume(args):
    """Structural checks. NTFS: $MFTMirr, the boot sector backup, $BadClus, $Extend indexes (see cdexp/ops.py).
    ReFS: boot record, superblock and checkpoint copies, table copies, every metadata page (cdexp/refs/check.py).
    FAT: the FAT copies, boot sector backup, FSInfo, dirty flags, cluster chains, lost chains (cdexp/fatcheck.py).
    XFS: the checksums of its own structures (cdexp/xfscheck.py).
    Btrfs: every copy of its tree blocks, and of its data (cdexp/btrfscheck.py)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_check_volume(session, args, log), "json" if args.json else "txt")
    session.close()


def _share_argument(text: str) -> str:
    from .imagesample import parse_share

    try:
        return parse_share(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _seed_argument(text: str) -> int:
    from .imagesample import MAX_SEED

    if not text.isascii() or not text.isdigit() or len(text) > 19 or int(text) >= MAX_SEED:
        raise argparse.ArgumentTypeError(f"a whole number from 0 to {MAX_SEED - 1}")
    return int(text)


def cmd_check_image(args):
    """Check an EnCase (E01) image whole: every chunk's checksum, and its MD5 and SHA-1 against the stored ones."""
    from . import ops

    session = Session(args, need_volume=False)
    if args.sample is not None:
        from . import imagesample

        args.progress = imagesample.progress_path(CACHE, session.source)
    result = ops.run_check_image(session.disk, args, log, session.indexed_volumes())
    _emit(result, "json" if args.json else "txt")
    session.close()
    if args.sample is not None:
        if result.summary["damage found"]:
            raise SystemExit("check-image: the sample found damage (see above)")
    elif not result.summary["verified"]:
        raise SystemExit("check-image: the image did not verify (see above)")


def cmd_check_archive(args):
    """Read every member of an archive and check it against its stored CRC-32 or checksums (cdexp/archive/check.py)."""
    from . import ops

    session = Session(args)
    fmt = "json" if args.json else "csv" if args.csv else "txt"
    result = ops.run_check_archive(session, args, log)
    _emit(result, fmt)
    session.close()
    counts = result.summary["counts"]
    if counts.get("bad"):
        raise SystemExit(f"check-archive: {counts['bad']} member(s) failed their check")


def cmd_check_times(args):
    """Cross-check NTFS timestamps against $I30, $UsnJrnl and $LogFile (see cdexp/timecheck.py)."""
    from . import ops

    session = Session(args)
    _emit(ops.run_check_times(session, args, log), "json" if args.json else "txt")
    session.close()


def cmd_timeline(args):
    """Write a Sleuth Kit bodyfile (mactime-compatible) of every indexed entry."""
    from . import ops

    session = Session(args)
    _emit(ops.run_timeline(session, args, log), "bodyfile", args.output)
    session.close()


def cmd_pageranges(args):
    from . import ops

    session = Session(args, need_volume=False)
    _emit(ops.run_pageranges(session.disk), "txt")
    session.close()


# -- azure -----------------------------------------------------------------------------------

def _azure_state_file() -> Path:
    return CONFIG / "azure.json"


def _azure_state() -> dict:
    return private.load(_azure_state_file())


def _parse_duration(text: str) -> int:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    try:
        seconds = (int(float(text[:-1]) * units[text[-1].lower()]) if text[-1:].lower() in units else int(text))
    except ValueError:
        raise SystemExit(f"not a duration: {text!r} (for example 30m, 4h or 1d)") from None
    if seconds <= 0:
        raise SystemExit("the duration must be more than 0")
    return seconds


def _azure(func):
    def wrapper(args):
        from .azure import AzureError

        try:
            func(args)
        except AzureError as exc:
            raise SystemExit(f"azure: {exc}")
    return wrapper


_AZURE_LOCK = __import__("threading").RLock()


def _azure_locked(func):
    """One Azure or AWS open, renew or close at a time in this process (the GUI runs them on several threads). Google
    Cloud's hold gcp.readers_held, which other processes see too."""
    import functools

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        with _AZURE_LOCK:
            return func(*args, **kwargs)
    return wrapper


def azure_resources(subscription_id: str) -> list[dict]:
    """Managed disks and snapshots in a subscription, as `azure disks` lists them (also for the GUI)."""
    from . import azure

    found = []
    for kind in ("disk", "snapshot"):
        for r in azure.list_resources(kind, subscription_id):
            found.append({"kind": kind, "id": r.get("id"), "name": r["name"], "resourceGroup": r["resourceGroup"],
                          "location": r["location"], "osType": r.get("osType"), "sizeGb": r.get("sizeGb"),
                          "state": r.get("state"),
                          "vm": r["managedBy"].rsplit("/", 1)[-1] if r.get("managedBy") else None,
                          "source": r["source"].rsplit("/", 1)[-1] if kind == "snapshot" and r.get("source") else None,
                          "warning": azure.readability_warning(r)})
    return found


@_azure
def cmd_azure_tenants(args):
    from . import azure, placement

    found = azure.tenants()
    placement.remember_accounts(azure.accounts())
    for tenant in found:
        _out(f"tenant {tenant['name'] or '-'} ({tenant['id']}) {tenant['domain'] or ''}".rstrip())
        for sub in tenant["subscriptions"]:
            _out(f"  subscription {sub['name']} ({sub['id']}){'  [default]' if sub['isDefault'] else ''}")


@_azure
def cmd_azure_blobs(args):
    from . import azure

    subscription = args.subscription
    parts = args.path.split("/", 1) if args.path else []
    if parts and subscription is None:
        found = azure.find_storage_account(parts[0])
        if found is None:
            raise SystemExit(f"no storage account {parts[0]!r} in the subscriptions you can see")
        subscription = found["subscription"]
    if not parts:
        subs = [subscription] if subscription else [s["id"] for s in azure.accounts() if s.get("isDefault")]
        for sub in subs:
            for account in azure.storage_accounts(sub):
                _out(f"{account['name']:<26} {account['resourceGroup']:<24} {account['kind']}")
    key = storage_key(subscription, parts[0], args.secondary_key, args.secondary_key_file) if parts else None
    if len(parts) == 1:
        for container in azure.containers(subscription, parts[0], key):
            _out(container)
    elif parts:
        found = azure.blobs(subscription, parts[0], parts[1], key)
        if not found:
            log(f"no disk images (page blobs, or {'/'.join(azure.DISK_IMAGE_SUFFIXES)}) in {parts[0]}/{parts[1]}")
        for blob in found:
            _out(f"{blob['type'] or '-':<10} {blob['size'] or 0:>14}  {blob['name']}")


@_azure
def cmd_azure_disks(args):
    from . import azure

    subs = [{"id": args.subscription, "name": args.subscription}] if args.subscription else azure.subscriptions()
    if not args.all_subscriptions and not args.subscription:
        subs = [s for s in subs if s.get("isDefault")] or subs[:1]
    for sub in subs:
        _out(f"# subscription {sub['name']} ({sub['id']})")
        for r in azure_resources(sub["id"]):
            extra = f"vm={r['vm']}" if r["vm"] else ""
            if r["kind"] == "snapshot" and r["source"]:
                extra = f"from={r['source']}"
            _out(f"{r['kind']:8} {r['name']:<55} {r['resourceGroup']:<16} {r['location']:<14} "
                  f"{(r['osType'] or '-'):<8} {r['sizeGb'] or '?':>5}G {r['state'] or '-':<11} {extra}")
            if r["warning"]:
                _out(f"         ! {r['warning']}")


@_azure
def cmd_azure_open(args):
    azure_open(args.target, args.name, args.snapshot, args.duration, args.subscription, log,
               fetch_key=args.secondary_key, key_file=args.secondary_key_file)


@_azure_locked
def azure_open(target_name: str, name: str, snapshot: bool, duration: str, subscription: str | None, log,
               key: str | None = None, fetch_key: bool = False, key_file: str | None = None) -> dict:
    """Grant a read-only SAS on a snapshot (snapshotting a disk first if asked) and save it under `name`."""
    check_disk_name(name)
    from . import azure

    from . import placement

    if name in _load_sources():
        raise SystemExit(f"{name!r} is already a saved name; choose another, or `azure renew` / `remove` it first")
    if not target_name.startswith("/") and target_name.count("/") >= 2:
        return _azure_open_blob(target_name, name, duration, subscription, log, key, fetch_key, key_file)
    if key or fetch_key or key_file:
        raise SystemExit("a storage account key applies to ACCOUNT/CONTAINER/BLOB targets only")
    target = azure.find(target_name, subscription)
    warning = azure.readability_warning(target) if "ade" in target else None
    if warning:
        log(f"warning: {warning}")
    created = False
    if target["kind"] == "disk":
        if not snapshot:
            raise SystemExit(
                f"{target['name']} is a disk. Cloud Disk Explorer reads snapshots so the disk itself is never touched.\n"
                f"Re-run with --snapshot to create an incremental snapshot of it (this writes to your subscription)."
            )
        log(f"creating incremental snapshot of {target['name']}")
        snapshot_id = azure.create_snapshot(target["id"])
        created = True
        log(f"created {snapshot_id}")
    else:
        snapshot_id = target["id"]

    seconds = _parse_duration(duration)
    log(f"granting read-only access for {duration}")
    url = azure.grant_read(snapshot_id, seconds)
    sas_file = CONFIG / "sas" / name
    azure.write_secret(sas_file, url)

    with private.changing(_sources_file()) as sources:
        sources[name] = f"@{sas_file}"
    with private.changing(_azure_state_file()) as state:
        previous = state.get(name, {})
        state[name] = {
            "snapshot": snapshot_id,
            "created_by_cdexp": created or (_created_by_us(previous) and previous.get("snapshot") == snapshot_id),
            "expires": int(time.time()) + seconds,
        }
    try:  # where it lives, for the Explorer tree; never a reason to fail the open
        placement.remember_accounts(azure.accounts())
        placement.record(name, placement.describe_resource(snapshot_id))
    except azure.AzureError:
        try:
            placement.record(name, placement.from_resource_id(snapshot_id))
        except azure.AzureError:
            log("note: could not record where this snapshot lives; `cdexp place` can")
    log(f"saved as {name!r}; try: cdexp info {name}")
    return state[name]


def storage_key(subscription: str, account: str, fetch: bool = False, key_file: str | None = None) -> str | None:
    """The account's secondary key, for `--secondary-key` (fetched: key2 only) or `--secondary-key-file`
    (read from a file or stdin, then confirmed to be key2). None when neither is asked for."""
    from . import azure

    if fetch:
        return azure.secondary_key(subscription, account)
    if key_file is None:
        return None
    key = (sys.stdin.readline() if key_file == "-" else Path(key_file).expanduser().read_text(encoding="utf-8")).strip()
    if not key:
        raise SystemExit("the key file is empty")
    azure.verify_secondary_key(subscription, account, key)
    return key


def _storage_subscription(account: str, subscription: str | None) -> tuple[str, dict]:
    from . import azure

    found = azure.find_storage_account(account) if subscription is None else None
    subscription = subscription or (found or {}).get("subscription")
    if subscription is None:
        raise SystemExit(f"no storage account {account!r} in the subscriptions you can see")
    return subscription, found or {}


def _azure_open_blob(path: str, name: str, duration: str, subscription: str | None, log,
                     key: str | None = None, fetch_key: bool = False, key_file: str | None = None) -> dict:
    """`azure open ACCOUNT/CONTAINER/BLOB`: a read-only SAS on a VHD in a storage account (user delegation,
    or signed with the account's secondary key)."""
    check_disk_name(name)
    from . import azure, placement

    account, container, blob = path.split("/", 2)
    subscription, found = _storage_subscription(account, subscription)
    key = key or storage_key(subscription, account, fetch_key, key_file)
    seconds = _parse_duration(duration)
    log(f"granting read-only access to {account}/{container}/{blob} for {duration} "
        + ("(SAS signed with the account's secondary key)" if key else "(user delegation SAS)"))
    url = azure.blob_read_url(subscription, account, container, blob, seconds, key)
    sas_file = CONFIG / "sas" / name
    azure.write_secret(sas_file, url)
    with private.changing(_sources_file()) as sources:
        sources[name] = f"@{sas_file}"
    with private.changing(_azure_state_file()) as state:
        state[name] = {"blob": {"subscription": subscription, "account": account, "container": container, "blob": blob},
                       "signed_with": "secondary key" if key else "user delegation",
                       "created_by_cdexp": False, "expires": int(time.time()) + seconds}
    if not found:
        found = next((a for a in azure.storage_accounts(subscription) if a["name"].lower() == account.lower()), {})
    placement.remember_accounts(azure.accounts())
    placement.record(name, placement.from_blob(account, container, blob, subscription, found.get("resourceGroup")))
    log(f"saved as {name!r}; try: cdexp info {name}")
    return state[name]


@_azure
def cmd_azure_renew(args):
    azure_renew(args.name, args.duration, log, fetch_key=args.secondary_key, key_file=args.secondary_key_file)


@_azure_locked
def azure_renew(name: str, duration: str, log, key: str | None = None, fetch_key: bool = False,
                key_file: str | None = None) -> dict:
    from . import azure

    entry = _azure_state().get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp azure open`")
    seconds = _parse_duration(duration)
    if "blob" in entry:
        b = entry["blob"]
        if entry.get("signed_with") == "secondary key":
            key = key or storage_key(b["subscription"], b["account"], fetch_key, key_file) \
                or storage_key(b["subscription"], b["account"], fetch=True)
        else:
            key = storage_key(b["subscription"], b["account"], fetch_key, key_file)  # only if asked for
        url = azure.blob_read_url(b["subscription"], b["account"], b["container"], b["blob"], seconds, key)
        entry["signed_with"] = "secondary key" if key else "user delegation"
    else:
        url = azure.grant_read(entry["snapshot"], seconds)
    azure.write_secret(CONFIG / "sas" / name, url)
    entry["expires"] = int(time.time()) + seconds
    with private.changing(_azure_state_file()) as state:
        state[name] = entry         # closed by another process meanwhile: listed again, as access was just granted
    log(f"renewed {name} for {duration}")
    return entry


@_azure
def cmd_azure_preserve(args):
    passphrase = _seal_begin(args)
    record = azure_preserve(args.name, args.to, log, subscription=args.subscription,
                            create_container=args.create_container, resume=args.resume, sha256=args.sha256,
                            compare_full=args.compare, legal_hold=args.legal_hold, retention_days=args.retention_days,
                            custody_dir=Path(args.custody_dir).expanduser() if args.custody_dir else None)
    v = record["verification"]
    _out(f"preserved {args.name} as {record['destination']['account']}/{record['destination']['container']}/"
          f"{record['destination']['blob']}: {'verified' if v['ok'] else 'NOT verified'}")
    if v.get("sha256"):
        _out(f"sha256    {v['sha256']}")
    _out(f"custody   {record['custody_file']}")
    _seal_end(args, passphrase, Path(record["custody_file"]))


def azure_preserve(name: str, to: str, log, subscription: str | None = None, create_container: bool = False,
                   resume: bool = False, sha256: bool = False, compare_full: bool = False,
                   legal_hold: str | None = None, retention_days: int | None = None,
                   custody_dir: Path | None = None) -> dict:
    """`azure preserve`: a server-side copy of a saved disk into ACCOUNT/CONTAINER[/BLOB], verified and recorded
    (see preserve.py)."""
    from . import azure, build, preserve

    source = resolve_source(name)
    if not source.startswith("https://"):
        raise SystemExit("preserve copies a disk Azure can read: a snapshot or blob opened with `azure open`, or a "
                         "saved HTTPS SAS URL")
    parts = to.split("/", 2)
    if len(parts) < 2 or not all(parts[:2]):
        raise SystemExit("--to ACCOUNT/CONTAINER[/BLOB]")
    account, container = parts[0], parts[1]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    blob = parts[2] if len(parts) == 3 and parts[2] else f"{name}-{stamp}.vhd"
    if retention_days is not None and not 1 <= retention_days <= 146000:
        raise SystemExit("--retention-days is 1 to 146000")
    subscription, _ = _storage_subscription(account, subscription)
    entry = _azure_state().get(name, {})
    # The snapshot or blob `azure open` recorded is the source only while NAME still reads the SAS file it wrote.
    own = _load_sources().get(name) == f"@{CONFIG / 'sas' / name}"
    info = {k: entry[k] for k in ("snapshot", "blob") if k in entry} if own else {}
    command = f"cdexp azure preserve {name} --to {to}" + (" --sha256" if sha256 else "") + \
        (" --compare" if compare_full else "") + (f" --legal-hold {legal_hold}" if legal_hold else "") + \
        (f" --retention-days {retention_days}" if retention_days else "")
    try:
        return preserve.preserve(
            name, source, info, account, container, blob, log=log, create_container=create_container, resume=resume,
            sha256=sha256, compare_full=compare_full, legal_hold=legal_hold, retention_days=retention_days,
            subscription=subscription, custody_dir=custody_dir or CONFIG / "custody",
            read_url=lambda a, c, b: azure.blob_read_url(subscription, a, c, b, 3600), tool_version=build.version(),
            command=command)
    except preserve.PreserveError as exc:
        raise SystemExit(f"preserve: {exc}")


@_azure
def cmd_azure_close(args):
    azure_close(args.name, args.delete_snapshot, log)


@_azure_locked
def azure_close(name: str, delete_snapshot: bool, log) -> None:
    from . import azure

    state = _azure_state()
    entry = state.get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp azure open`")
    if delete_snapshot and not _created_by_us(entry):
        raise SystemExit("refusing to delete a snapshot Cloud Disk Explorer did not create (nothing was changed)")
    if "blob" in entry:
        # A user delegation SAS cannot be revoked on its own (only every delegation key of the account at
        # once); it is forgotten here and stops working when it expires.
        log(f"forgot the read-only SAS for {entry['blob']['account']}/{entry['blob']['container']}/"
            f"{entry['blob']['blob']}; it stays valid until {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(entry['expires']))}"
            + ("; rotating the account's secondary key revokes it at once" if entry.get("signed_with") == "secondary key"
               else ""))
    else:
        azure.revoke(entry["snapshot"])
        log(f"revoked access to {entry['snapshot'].rsplit('/', 1)[-1]}")
    if delete_snapshot:
        azure.delete_snapshot(entry["snapshot"])
        log("deleted snapshot")
    (CONFIG / "sas" / name).unlink(missing_ok=True)
    with private.changing(_sources_file()) as sources:
        sources.pop(name, None)
    with private.changing(_azure_state_file()) as state:
        state.pop(name, None)
    from . import placement

    placement.forget(name)
    log("the local cache is kept; delete it with `rm -r` on the path from `cdexp info` if no longer needed")


# -- aws -------------------------------------------------------------------------------------

def _aws_state_file() -> Path:
    return CONFIG / "aws.json"


def _aws_state() -> dict:
    return private.load(_aws_state_file())


def _aws(func):
    def wrapper(args):
        from .aws import AwsError
        from .blob import RemoteError

        try:
            func(args)
        except (AwsError, RemoteError) as exc:
            raise SystemExit(f"aws: {exc}")
    return wrapper


@_aws
def cmd_aws_accounts(args):
    from . import aws

    me = aws.identity(args.profile, args.region)
    _out(f"account {me['account']}  region {me['region'] or '-'}  profile {me['profile'] or '(default chain)'}")
    _out(f"signed in as {me['arn']}")


@_aws
def cmd_aws_disks(args):
    from . import aws

    region = aws.session_region(args.region, args.profile)
    _out(f"# region {region}")
    found = aws.resources(region, args.profile)
    for r in found:
        where = f"instance={r['instance']}" + (f" ({r['instance_name']})" if r["instance_name"] else "") \
            if r["instance"] else ""
        if r["kind"] == "snapshot" and r["volume"]:
            where = f"from={r['volume']} " + where
        if r.get("shared"):
            where = f"shared-by={r.get('owner') or '?'} " + where
        _out(f"{r['kind']:8} {r['id']:<24} {(r['name'] or '-'):<28} {r['sizeGb']:>5}G {r['state']:<10} "
              f"{'encrypted ' if r['encrypted'] else ''}{where}".rstrip())
        if r["encrypted"] and r.get("shared"):
            _out(f"         ! {aws.SHARED_KEY}")
    if any(r["encrypted"] for r in found):      # once: with encryption by default on, every row is encrypted
        _out(f"# encrypted: at rest, with a KMS key. {aws.AT_REST}.")
        _out(f"# {aws.IN_GUEST}.")


@_aws
def cmd_aws_open(args):
    aws_open(args.target, args.name, args.snapshot, args.region, args.profile, log)


@_azure_locked
def aws_open(target_name: str, name: str, snapshot: bool, region: str | None, profile: str | None, log) -> dict:
    """Save an EBS snapshot under `name` (snapshotting a volume first if asked); read with the EBS direct APIs."""
    from . import aws, ebs, placement

    check_disk_name(name)
    if name in _load_sources():
        raise SystemExit(f"{name!r} is already a saved name; choose another, or `remove` it first")
    region = aws.session_region(region, profile)
    if not region:
        raise SystemExit("no AWS region: pass --region, or set one for the profile")
    target = aws.find(target_name, region, profile)
    warning = aws.readability_warning(target)
    if warning:
        log(f"note: {target['id']} is {warning}")
    created = False
    if target["kind"] == "volume":
        if not snapshot:
            raise SystemExit(
                f"{target['id']} is a volume. Cloud Disk Explorer reads snapshots so the volume itself is never "
                f"touched.\nRe-run with --snapshot to create a snapshot of it (this writes to your AWS account).")
        log(f"creating a snapshot of {target['id']}")
        snapshot_id = aws.create_snapshot(target["id"], region, profile, log)
        created = True
    else:
        if target["state"] != "completed":
            raise SystemExit(f"{target['id']} is {target['state']}; the EBS direct APIs read completed snapshots only")
        snapshot_id = target["id"]
    aws.wait_readable(snapshot_id, region, profile, log)
    with private.changing(_sources_file()) as sources:
        sources[name] = ebs.make_source(snapshot_id, region, profile)
    with private.changing(_aws_state_file()) as state:
        state[name] = {"snapshot": snapshot_id, "region": region, "profile": profile, "created_by_cdexp": created}
    try:
        account = aws.identity(profile, region)["account"]
    except aws.AwsError:
        account = None
    where = placement.from_aws(account, region, snapshot_id, target["name"] if not created else None,
                               target.get("instance"), target.get("instance_name"),
                               target["id"] if created else target.get("volume"))
    if target.get("shared"):            # read through this account; its owner is another (D-604)
        where.update(shared=True, owner=target.get("owner"))
        log(f"{snapshot_id} was shared with this account by {target.get('owner') or 'an unknown account'}")
    placement.record(name, where)
    log(f"saved as {name!r}; try: cdexp info {name}")
    return state[name]


@_aws
def cmd_aws_close(args):
    aws_close(args.name, args.delete_snapshot, log)


@_azure_locked
def aws_close(name: str, delete_snapshot: bool, log) -> None:
    from . import aws, placement

    state = _aws_state()
    entry = state.get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp aws open`")
    if delete_snapshot:
        if not entry.get("created_by_cdexp"):
            raise SystemExit("refusing to delete a snapshot Cloud Disk Explorer did not create (nothing was changed)")
        aws.delete_snapshot(entry["snapshot"], entry["region"], entry.get("profile"))
        log(f"deleted snapshot {entry['snapshot']}")
    with private.changing(_sources_file()) as sources:
        sources.pop(name, None)
    with private.changing(_aws_state_file()) as state:
        state.pop(name, None)
    placement.forget(name)
    log("the local cache is kept; delete it with `rm -r` on the path from `cdexp info` if no longer needed")


@_aws
def cmd_aws_preserve(args):
    passphrase = _seal_begin(args)
    record = aws_preserve(args.name, log, to_region=args.to_region, kms_key=args.kms_key, lock_days=args.lock_days,
                          sha256=args.sha256, compare_full=args.compare, resume=args.resume,
                          custody_dir=Path(args.custody_dir).expanduser() if args.custody_dir else None)
    v = record["verification"]
    d = record["destination"]
    _out(f"preserved {args.name} as {d['snapshot']} ({d['region']}): {'verified' if v['ok'] else 'NOT verified'}")
    if v.get("sha256"):
        _out(f"sha256    {v['sha256']}")
    _out(f"custody   {record['custody_file']}")
    _seal_end(args, passphrase, Path(record["custody_file"]))


def _preserve_command(cloud: str, name: str, options: dict) -> str:
    """The command line a preserve record names (what was asked, without secrets)."""
    text = f"cdexp {cloud} preserve {name}"
    for flag, value in options.items():
        if value is True:
            text += f" --{flag}"
        elif value not in (None, False):
            text += f" --{flag} {value}"
    return text


def aws_preserve(name: str, log, to_region: str | None = None, kms_key: str | None = None,
                 lock_days: int | None = None, sha256: bool = False, compare_full: bool = False, resume: bool = False,
                 custody_dir: Path | None = None) -> dict:
    """`aws preserve`: copy a saved EBS snapshot (CopySnapshot, in the same account; the same or another region),
    verify the copy through the EBS direct APIs, optionally lock it in governance mode, and record it."""
    import socket

    from . import aws, build, ebs, preserve

    entry = _aws_state().get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp aws open`")
    if lock_days is not None and not 1 <= lock_days <= 36500:
        raise SystemExit("--lock-days is 1 to 36500")
    source_id, source_region, profile = entry["snapshot"], entry["region"], entry.get("profile")
    region = to_region or source_region
    command = _preserve_command("aws", name, {"to-region": to_region, "kms-key": kms_key, "lock-days": lock_days,
                                              "sha256": sha256, "compare": compare_full, "resume": resume})
    try:
        me = aws.identity(profile, source_region)
        record: dict = {"tool": "Cloud Disk Explorer", "version": build.version(), "libraries": build.libraries(), "command": command,
                        "examiner": me["arn"], "host": socket.gethostname(), "started": preserve._now(),
                        "source": {"name": name, "cloud": "aws", "account": me["account"], "region": source_region,
                                   **aws.describe_snapshot(source_id, source_region, profile)}}
        record["source"].pop("tags", None)
        earlier = aws.find_copies(source_id, region, profile)
        if earlier and not resume:
            raise SystemExit(f"{source_id} already has a preserved copy in {region} ({earlier[-1]['id']}, "
                             f"{earlier[-1]['state']}); --resume --compare waits for and verifies it")
        if earlier and not compare_full:
            # The tag that finds it can be set by anyone allowed to tag snapshots, and AWS records no source on a
            # copy: only reading both sides in full shows the copy is the source's.
            raise SystemExit(f"{earlier[-1]['id']} was started by an earlier run, and nothing but its tag says it is a "
                             f"copy of {source_id}: resume with --compare, which hashes both and compares them")
        if earlier:
            copy_id = earlier[-1]["id"]
            log(f"waiting for the copy started earlier ({copy_id})")
            resumed = "the copy was started by an earlier run; this run waited for it and verified"
        else:
            tags = {aws.TAG_KEY: aws.PRESERVED, "cdexp-copy-of": source_id, "cdexp-source": name[:255],
                    "cdexp-preserved": record["started"], "Name": f"cdexp preserve of {source_id}"}
            log(f"copying {source_id} ({source_region}) to {region}" + (" with your KMS key" if kms_key else ""))
            copy_id = aws.copy_snapshot(source_id, source_region, region, profile,
                                        f"Cloud Disk Explorer preserved copy of {source_id} ({name})", tags, kms_key)
            resumed = None
        copied = aws.wait_copied(copy_id, region, profile, log)
        record["destination"] = {"cloud": "aws", "account": me["account"], "region": region, "snapshot": copy_id,
                                 "state": copied["state"], "encrypted": copied["encrypted"],
                                 "kms_key": copied["kms_key"], "started": copied["started"]}
        if resumed:
            record["destination"]["resumed"] = resumed
        aws.wait_readable(copy_id, region, profile, log)
        log("copy finished; verifying through the EBS direct APIs")
        source = ebs.EbsSnapshotDisk(ebs.make_source(source_id, source_region, profile))
        copy = ebs.EbsSnapshotDisk(ebs.make_source(copy_id, region, profile))
        verification = preserve.verify(source, copy, log, sha256, compare_full, hash_with=preserve.digests_by_reading)
        record["verification"] = verification
        if verification.get("sha256"):
            aws.tag(copy_id, region, profile, {"cdexp-sha256": verification["sha256"]})
        if verification["ok"] and lock_days:
            log(f"locking {copy_id} in governance mode for {lock_days} days")
            record["protection"] = {"lock": aws.lock_governance(copy_id, region, profile, lock_days)}
        elif lock_days:
            record["protection"] = {"skipped": "the copy did not verify"}
    except preserve.PreserveError as exc:
        raise SystemExit(f"preserve: {exc}")
    record["finished"] = preserve._now()
    local = preserve.save_custody(record, custody_dir or CONFIG / "custody", f"aws_{region}_{copy_id}.custody.json")
    record["custody_file"] = str(local)
    log(f"chain-of-custody record: {local} (the copy carries the cdexp-* tags)")
    if not verification["ok"]:
        raise SystemExit(f"preserve: the copy does not verify (see {local})")
    return record


# -- gcp -------------------------------------------------------------------------------------

def _gcp_state_file() -> Path:
    return CONFIG / "gcp.json"


def _gcp_state() -> dict:
    return private.load(_gcp_state_file())


def _gcp(func):
    def wrapper(args):
        from .blob import RemoteError
        from .gcp import GcpError

        try:
            func(args)
        except (GcpError, RemoteError) as exc:
            raise SystemExit(f"gcp: {exc}")
    return wrapper


def _gcp_project(project: str | None) -> str:
    from . import gcp

    project = project or gcp.default_project()
    if not project:
        raise SystemExit("no Google Cloud project: pass --project, or `gcloud config set project ID`")
    return project


@_gcp
def cmd_gcp_projects(args):
    from . import gcp

    for p in gcp.projects():
        _out(f"{p['id']:<32} {p['name'] or '-':<28} {p['number']}")


@_gcp
def cmd_gcp_disks(args):
    from . import gcp

    project = _gcp_project(args.project)
    _out(f"# project {project}")
    for r in gcp.resources(project):
        where = f"instance={r['instance']}" if r["instance"] else ""
        if r["kind"] == "snapshot" and r["source"]:
            where = f"from={r['source']} " + where
        _out(f"{r['kind']:8} {r['name']:<44} {(r['zone'] or '-'):<16} {r['sizeGb']:>5}G {(r['state'] or '-'):<9} "
              f"{where}".rstrip())
        if r["warning"]:
            _out(f"         ! {r['warning']}")


@_gcp
def cmd_gcp_open(args):
    gcp_open(args.target, args.name, args.snapshot, args.project, args.zone, log, hours=args.hours, spot=args.spot,
             new_reader=args.new_reader)


def _reusable_reader(project: str, zone: str, spot: bool, log=lambda *_: None) -> dict | None:
    """A reader this machine started that is still running in the zone (the newest), to attach another disk to. It has just
    shown that it is the one made here."""
    from . import gcp, gcpmade, gcptls

    entries = _gcp_state().values()
    closing = {e["vm"] for e in entries if e.get("closing")}    # its close was cut short: it may be on its way out
    candidates = sorted((e for e in entries
                         if e["project"] == project and e["zone"] == zone and bool(e.get("spot")) == spot
                         and e["vm"] not in closing
                         and e.get("expires", 0) > time.time() + 600),
                        key=lambda e: e.get("started", 0), reverse=True)
    for entry in candidates:
        try:        # one of an earlier version has no TLS; the record must be of the VM made here, by its number
            keys = gcptls.load(project, zone, entry["vm"])
            if keys.number != gcpmade.number("instances", entry["vm"], project, zone):
                continue
        except (gcp.GcpError, ValueError, OSError):
            continue
        if gcp.reader_running(entry["vm"], zone, project):
            why = gcp.not_the_reader(keys, entry.get("device", "evidence"))
            if why is None:
                return entry
            log(f"warning: reader {entry['vm']} runs, and does not show that it is the one made here: {why}. It is not given "
                f"another disk. `cdexp gcp close` each name that it serves")
    return None


def gcp_open(target_name: str, name: str, snapshot: bool, project: str | None, zone: str | None, log,
             hours: float | None = None, spot: bool = False, new_reader: bool = False) -> dict:
    """Serve a snapshot through a reader VM (snapshotting a disk first if asked) and save it under `name`.

    A reader this machine started in the same zone is reused (another disk attached to it) unless
    `new_reader`; otherwise a new reader VM is created, which Google deletes after `hours`.
    """
    check_disk_name(name)
    import secrets as _secrets

    from . import gcp, gcptls, placement

    if name in _load_sources():
        raise SystemExit(f"{name!r} is already a saved name; choose another, or `remove` it first")
    hours = gcp.DEFAULT_HOURS if hours is None else hours
    if not 0.17 <= hours <= 168:
        raise SystemExit("--hours must be between 0.17 (10 minutes) and 168 (7 days)")
    project = _gcp_project(project)
    target = gcp.find(target_name, project)
    warning = gcp.readability_warning(target)
    if target.get("customer_key") == "supplied":    # before anything is made: a disk from it needs the key
        raise SystemExit(f"{target['name']} is {warning}. Nothing was created. Someone who has the key can make a disk "
                         f"from it, and a snapshot of that disk under Google's keys or a Cloud KMS key, to open instead")
    if warning:
        log(f"warning: {target['name']}: {warning}")
    created = False
    if target["kind"] == "disk":
        if not snapshot:
            raise SystemExit(
                f"{target['name']} is a disk. Cloud Disk Explorer reads snapshots so the disk itself is never touched.\n"
                f"Re-run with --snapshot to create a snapshot of it (this writes to your project).")
        if not target["zone"]:
            raise SystemExit(f"{target['name']} is a regional disk; snapshot it yourself, then open the snapshot")
        snapshot_name = gcp.create_snapshot(target["name"], target["zone"], project, log)
        created = True
        zone = zone or target["zone"]
        source_disk, instance = target["name"], target["instance"]
        snap_id = gcp.number_of_new_snapshot(snapshot_name, target["name"], target.get("id"), project)
    else:
        if target["state"] != "READY":
            raise SystemExit(f"snapshot {target['name']} is {target['state']}, not READY")
        snapshot_name = target["name"]
        zone = zone or target.get("sourceZone") or target["zone"]
        source_disk, instance = target["source"], target["instance"]
        snap_id = target.get("id")
    if not zone:
        raise SystemExit("cannot tell which zone to read the snapshot in; pass --zone (for example us-central1-a)")

    with gcp.readers_held(project, log):    # until gcp.json says who uses the reader: a close decides from it
        if name in _load_sources():         # saved while this one snapshotted or waited
            raise SystemExit(f"{name!r} was saved by another cdexp command meanwhile; choose another name"
                             + (f" (the snapshot {snapshot_name} was made: open that)" if created else ""))
        reuse = None if new_reader else _reusable_reader(project, zone, spot, log)
        if reuse is not None:
            vm = reuse["vm"]
            keys = gcptls.load(project, zone, vm)
            used = {e.get("device", "evidence") for e in _gcp_state().values() if e["vm"] == vm}
            device = next(f"evidence-{n}" for n in range(2, 1000) if f"evidence-{n}" not in used)
            disk = gcp.attach_to_reader(vm, snapshot_name, zone, project, device, log, number=snap_id)
            expires, spot = reuse["expires"], bool(reuse.get("spot"))
        else:
            token = _secrets.token_urlsafe(32)
            _warn_leftovers(project, log)
            reader = gcp.start_reader(snapshot_name, zone, project, token, log, hours=hours, spot=spot,
                                      number=snap_id)
            vm, disk, device, expires = reader["vm"], reader["disk"], reader["device"], reader["expires"]
            keys = gcptls.Reader(project, zone, vm, reader["id"], token, reader["certificate"], reader["client"])
            gcptls.save(keys)
        source = gcp.make_source(project, zone, vm, device, snap_id)
        with private.changing(_sources_file()) as sources:
            sources[name] = source
        with private.changing(_gcp_state_file()) as state:
            state[name] = {"project": project, "zone": zone, "snapshot": snapshot_name, "vm": vm, "disk": disk,
                           "device": device, "created_by_cdexp": created, "started": int(time.time()),
                           "expires": expires, "spot": spot}
    placement.record(name, placement.from_gcp(project, zone, snapshot_name, instance, source_disk))
    try:
        tunnel = gcp.Tunnel(vm, zone, project, log=log)
        try:
            size = gcp.wait_until_serving(tunnel, keys, log=log, device=device)
        finally:
            tunnel.close()
    except gcp.GcpError as exc:
        raise gcp.GcpError(f"{exc}. Saved as {name!r} all the same, with disk {disk} on reader {vm}: `cdexp gcp close "
                           f"{name}` deletes what was made for it") from None
    log(f"the reader serves {size} bytes; saved as {name!r}; try: cdexp info {name}")
    log(f"it costs while it runs: `cdexp gcp close {name}` when done. Google deletes the reader VM at "
        f"{time.strftime('%Y-%m-%d %H:%M %Z', time.localtime(expires))}; its disk then stays until "
        f"`cdexp gcp close {name}` or `cdexp gcp cleanup`")
    return state[name]


def _warn_leftovers(project: str, log) -> None:
    from . import gcp

    try:
        left = gcp.leftover_disks(project)
    except gcp.GcpError:
        return
    if left:
        others = sum(1 for d in left if not d["made_here"])
        log(f"note: {len(left)} reader disk(s) in {project} are no longer attached to a reader "
            f"({sum(d['sizeGb'] for d in left)} GB, still billed): `cdexp gcp cleanup --project {project}`"
            + (f" ({others} of them not shown to be made by this computer: never deleted by it)" if others else ""))


@_gcp
def cmd_gcp_cleanup(args):
    from . import gcp

    project = _gcp_project(args.project)
    left = gcp.leftover_disks(project)
    if not left:
        _out("no leftover reader disks")
        if args.yes:
            with gcp.readers_held(project, log):
                gcp.drop_firewall_if_unused(project, log)
        return
    ours, others = [d for d in left if d["made_here"]], [d for d in left if not d["made_here"]]
    for title, some in ((None, ours), ("not deleted by `gcp cleanup`: not shown to be made by this computer", others)):
        if some and title:
            _out(f"# {title}")
        for d in some:
            _out(f"{d['name']:<52} {d['zone'] or '-':<16} {d['sizeGb']:>5}G  created {d['created']}")
            if d["why"]:
                _out(f"         ! {d['why']}")
    if args.yes:
        gcp_cleanup(project, log)
    elif ours:
        _out(f"re-run with --yes to delete {'the first ' + str(len(ours)) if others else 'these disks'} (they are "
             f"copies made from snapshots; the snapshots stay)")


def gcp_cleanup(project: str, log, wait: float | None = None) -> list[str]:
    """Delete reader disks whose reader is gone, and forget the names that read them (`gcp cleanup --yes`)."""
    from . import gcp

    with gcp.readers_held(project, log, wait):
        gone = set(gcp.delete_leftovers(project, log))
        for name in [n for n, e in _gcp_state().items() if e["project"] == project and e["disk"] in gone]:
            log(f"{name}: its reader and disk are gone; forgetting it")
            _forget_gcp(name)
    return sorted(gone)


def _forget_gcp(name: str) -> None:
    from . import gcptls, placement

    with private.changing(_gcp_state_file()) as state:
        entry = state.pop(name, None)
        if entry is not None and not any(e["vm"] == entry["vm"] for e in state.values()):
            gcptls.forget(entry["vm"])
    with private.changing(_sources_file()) as sources:
        sources.pop(name, None)
    placement.forget(name)


@_gcp
def cmd_gcp_close(args):
    gcp_close(args.name, args.delete_snapshot, log)


def gcp_close(name: str, delete_snapshot: bool, log) -> None:
    from . import gcp

    entry = _gcp_state().get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp gcp open`")
    if delete_snapshot and not entry.get("created_by_cdexp"):
        raise SystemExit("refusing to delete a snapshot Cloud Disk Explorer did not create (nothing was changed)")
    with gcp.readers_held(entry["project"], log):       # from deciding who uses the reader until it is gone
        state = _gcp_state()
        now = state.get(name)
        if now is None:
            raise SystemExit(f"{name!r} was closed by another cdexp command meanwhile")
        if any(now[key] != entry[key] for key in ("project", "zone", "vm", "disk", "snapshot")):
            raise SystemExit(f"{name!r} was closed and opened again by another cdexp command meanwhile: nothing was "
                             f"closed; run this again to close it as it is now")
        _gcp_close_held(name, now, state, delete_snapshot, log)
    log("the local cache is kept; delete it with `rm -r` on the path from `cdexp info` if no longer needed")


def _gcp_close_held(name: str, entry: dict, state: dict, delete_snapshot: bool, log) -> None:
    """The work of `gcp close`, with gcp.readers_held."""
    from . import gcp, gcptls, placement

    sharing = [n for n, e in state.items() if n != name and e["vm"] == entry["vm"]]
    if sharing:
        gcp.release_disk(entry["vm"], entry["disk"], entry["zone"], entry["project"], log)
        log(f"the reader {entry['vm']} keeps serving {', '.join(sharing)}")
    else:
        with private.changing(_gcp_state_file()) as saved:      # cut short from here on, no open shares this reader
            saved[name]["closing"] = True
        gcp.stop_reader(entry["vm"], entry["disk"], entry["zone"], entry["project"], log)
        gcptls.forget(entry["vm"])
    if delete_snapshot:
        gcp.delete_snapshot(entry["snapshot"], entry["project"])
        log(f"deleted snapshot {entry['snapshot']}")
    with private.changing(_sources_file()) as sources:
        sources.pop(name, None)
    with private.changing(_gcp_state_file()) as state:
        state.pop(name, None)
    placement.forget(name)


@_gcp
def cmd_gcp_preserve(args):
    passphrase = _seal_begin(args)
    record = gcp_preserve(args.name, args.to_project, log, snapshot_name=args.snapshot_name,
                          storage_location=args.storage_location, sha256=args.sha256, compare_full=args.compare,
                          resume=args.resume, custody_dir=Path(args.custody_dir).expanduser() if args.custody_dir else None)
    v = record["verification"]
    d = record["destination"]
    _out(f"preserved {args.name} as {d['project']}/{d['snapshot']}: {'verified' if v['ok'] else 'NOT verified'}"
          + ("" if v.get("content_checked") else " (provenance and size only; --sha256 or --compare reads it)"))
    if v.get("sha256"):
        _out(f"sha256    {v['sha256']}")
    _out(f"custody   {record['custody_file']}")
    _seal_end(args, passphrase, Path(record["custody_file"]))


def gcp_preserve(name: str, to_project: str, log, snapshot_name: str | None = None,
                 storage_location: str | None = None, sha256: bool = False, compare_full: bool = False,
                 resume: bool = False, custody_dir: Path | None = None) -> dict:
    """`gcp preserve`: a snapshot of a saved Google Cloud snapshot made in an evidence project (a temporary disk
    from it, snapshotted, then deleted), checked and recorded. With --sha256 the copy is read through a reader VM
    and hashed; with --compare the source is read too (through the reader that `gcp open` started for NAME)."""
    import socket

    from . import build, gcp, preserve

    entry = _gcp_state().get(name)
    if entry is None:
        raise SystemExit(f"{name!r} was not opened with `cdexp gcp open`")
    if not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", to_project or ""):
        raise SystemExit("--to-project: a Google Cloud project ID")
    source_project, zone, snapshot = entry["project"], entry["zone"], entry["snapshot"]
    stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    copy_name = snapshot_name or f"cdexp-preserved-{gcp._safe(snapshot)[:30]}-{stamp}"
    if not re.fullmatch(r"[a-z]([-a-z0-9]{0,61}[a-z0-9])?", copy_name):
        raise SystemExit("--snapshot-name: lowercase letters, digits and hyphens, starting with a letter, at most 63")
    command = _preserve_command("gcp", name, {"to-project": to_project, "snapshot-name": snapshot_name,
                                              "storage-location": storage_location, "sha256": sha256,
                                              "compare": compare_full, "resume": resume})
    try:
        account = gcp.gcloud("config", "get-value", "account", json_out=False).strip() or "unknown"
    except gcp.GcpError:
        account = "unknown"
    source_info = gcp.describe("snapshots", snapshot, source_project)
    record: dict = {"tool": "Cloud Disk Explorer", "version": build.version(), "libraries": build.libraries(), "command": command, "examiner": account,
                    "host": socket.gethostname(), "started": preserve._now(),
                    "source": {"name": name, "cloud": "gcp", "project": source_project, "snapshot": snapshot,
                               "id": source_info.get("id"), "created": source_info.get("creationTimestamp"),
                               "disk_size_gb": source_info.get("diskSizeGb"),
                               "source_disk": source_info.get("sourceDisk"), "zone": zone}}
    existing = gcloud_or_none(lambda: gcp.describe("snapshots", copy_name, to_project))
    if existing and not resume:
        raise SystemExit(f"snapshot {copy_name} already exists in {to_project}; choose another --snapshot-name, or "
                         f"--resume --compare to verify it")
    if existing and not compare_full:
        # Labels can be set by anyone allowed to write them, and the earlier run's temporary disk (Google's record
        # of where the copy came from) is gone: only reading both sides shows the copy is the source's.
        raise SystemExit(f"{to_project}/{copy_name} was made by an earlier run, and its provenance can no longer be "
                         f"checked: resume with --compare, which reads the copy and the source and compares them")
    if existing:
        labels = existing.get("labels") or {}
        if labels.get("cdexp-copy-of") != gcp.label_value(snapshot):
            raise SystemExit(f"{to_project}/{copy_name} is not a preserved copy of {snapshot}")
        log(f"verifying {to_project}/{copy_name}, made by an earlier run")
        made = {"snapshot": {"name": copy_name, "id": existing.get("id"), "status": existing.get("status"),
                             "created": existing.get("creationTimestamp"), "disk_size_gb": existing.get("diskSizeGb"),
                             "storage_bytes": existing.get("storageBytes"),
                             "storage_locations": existing.get("storageLocations"),
                             "source_disk_id": existing.get("sourceDiskId"), "labels": labels},
                "resumed": "the copy was made by an earlier run; this run verified it"}
    else:
        labels = {gcp.LABEL_KEY: gcp.PRESERVED_LABEL.split("=")[1], "cdexp-copy-of": gcp.label_value(snapshot),
                  "cdexp-source": gcp.label_value(name), "cdexp-preserved": stamp}
        made = gcp.copy_snapshot(source_project, snapshot, to_project, zone, copy_name, labels, storage_location, log)
    record["destination"] = {"cloud": "gcp", "project": to_project, "snapshot": copy_name, "copy": made["snapshot"],
                             **{k: v for k, v in made.items() if k != "snapshot"}}
    temp = made.get("temporary_disk") or {}
    copy = made["snapshot"]
    verification: dict = {
        "status_ready": copy.get("status") == "READY",
        "size_matches": str(copy.get("disk_size_gb")) == str(source_info.get("diskSizeGb")),
    }
    if temp:   # Google's own record of where the copy came from
        verification["provenance"] = {
            "temporary_disk_from_source": str(temp.get("source_snapshot_id")) == str(source_info.get("id")),
            "copy_from_temporary_disk": str(copy.get("source_disk_id")) == str(temp.get("id")),
        }
    provenance = verification.get("provenance") or {}
    verification["ok"] = verification["status_ready"] and verification["size_matches"] and \
        ((bool(provenance) and all(provenance.values())) or compare_full)   # --compare checks the content itself
    verification["content_checked"] = bool(sha256 or compare_full)
    if verification["ok"] and (sha256 or compare_full):
        reader_name = f"{name}-preserve-check-{stamp}"
        log("opening the copy through a reader VM to read it (this costs VM time; it is closed afterwards)")
        gcp_open(copy_name, reader_name, False, to_project, zone, log, hours=4)
        try:
            copy_disk = gcp.open_reader(resolve_source(reader_name))
            if compare_full:
                if not gcp.reader_running(entry["vm"], zone, source_project):
                    raise SystemExit(f"--compare reads the source through {name}'s reader, which is no longer "
                                     f"running: `gcp close {name}`, `gcp open` it again, then --resume --compare")
                source = resolve_source(name)
                if not source.startswith(gcp.SCHEME) or gcp.parse(source)[2] != entry["vm"]:
                    raise SystemExit(f"{name!r} no longer reads through the reader `gcp open` started for it")
                source_disk = gcp.open_reader(source)
                content = preserve.verify(source_disk, copy_disk, log, sha256, compare_full,
                                          hash_with=preserve.digests_by_reading)
            else:
                log("hashing the copy")
                content = dict(preserve.digests_by_reading(copy_disk, log, "copy"), ok=True)
        finally:
            try:
                gcp_close(reader_name, False, log)
            except gcp.ReadersBusy as exc:      # the copy and what was read of it stand: the record is still written
                log(f"{reader_name}'s reader still runs, and costs until `cdexp gcp close {reader_name}`: {exc}")
        verification.update({k: v for k, v in content.items() if k != "ok"})
        verification["ok"] = verification["ok"] and content["ok"]
    record["verification"] = verification
    if verification.get("sha256"):
        h = verification["sha256"]
        gcp.add_labels("snapshots", copy_name, to_project, {"cdexp-sha256-1": h[:32], "cdexp-sha256-2": h[32:]})
    record["finished"] = preserve._now()
    local = preserve.save_custody(record, custody_dir or CONFIG / "custody",
                                  f"gcp_{to_project}_{copy_name}.custody.json")
    record["custody_file"] = str(local)
    log(f"chain-of-custody record: {local} (the copy carries the cdexp-* labels)")
    if not verification["ok"]:
        raise SystemExit(f"preserve: the copy does not verify (see {local})")
    return record


def gcloud_or_none(call):
    from .gcp import GcpError

    try:
        return call()
    except GcpError as exc:
        if "not found" in str(exc).lower() or "was not found" in str(exc).lower():
            return None
        raise


# -- argument parsing ------------------------------------------------------------------------

def fsevents_flags() -> list[str]:
    from .fsevents import FLAG_NAMES

    return FLAG_NAMES


class _Parser(argparse.ArgumentParser):
    """cdexp's parser: values written after options are its positionals' on every Python
    (take_left_over_positionals)."""

    def parse_args(self, args=None, namespace=None):
        # Each optional positional (nargs="?") defaults to a stand-in while parsing, so one the examiner wrote is told
        # from one left at its default even when the two are equal: an explicit "/" (ls's default) was given a
        # leftover value in its place (the engineering review's D-704)
        changed = [(action, action.default) for p in _all_parsers(self) for action in p._actions
                   if not action.option_strings and action.nargs == "?"]
        for action, default in changed:
            action.default = _NotGiven(action, default)
        try:
            parsed, extras = self.parse_known_args(args, namespace)
        finally:
            for action, default in changed:
                action.default = default
        unset = set()
        for key, value in list(vars(parsed).items()):
            if isinstance(value, _NotGiven):
                default = value.default
                setattr(parsed, key, self._get_value(value.action, default) if isinstance(default, str) else default)
                unset.add(key)
        if extras and not take_left_over_positionals(self, parsed, extras, unset):
            self.error(f"unrecognized arguments: {' '.join(extras)}")
        return parsed


class _NotGiven:
    """An optional positional's default while parsing (_Parser.parse_args): not given on the command line."""

    def __init__(self, action, default):
        self.action, self.default = action, default


def _all_parsers(parser) -> list:
    """`parser` and every subcommand's parser below it."""
    found, todo = [], [parser]
    while todo:
        current = todo.pop()
        found.append(current)
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                todo.extend(p for p in action.choices.values() if p not in found and p not in todo)
    return found


CLOCK_COLUMNS_HELP = ("NTFS: beside each time Windows wrote on a wrong clock that a large clock change later set right, the "
                      "corrected time (time_corrected) and by how much (clock_note), or an estimate, marked as one "
                      "(time_estimated), as evtx --clock-corrected does")
CLOCK_TIMES_HELP = ("NTFS: also judge each time against the clock changes this Windows logged (clock_times): corrected, "
                    "estimated, or not known and why, as clock-changes --check-time does")


def build_parser(prog: str = "cdexp") -> argparse.ArgumentParser:
    parser = _Parser(
        prog=prog,
        description="Cloud Disk Explorer: browse and extract files from Azure and AWS VM disk snapshots, without downloading the disk.",
    )
    class _Version(argparse.Action):
        """--version: the exact build (cdexp/build.py), worked out only when asked (it runs git status)."""

        def __call__(self, parser, namespace, values, option_string=None):
            from . import build

            print(f"Cloud Disk Explorer {build.version()}")
            parser.exit()

    parser.add_argument("--version", action=_Version, nargs=0, help="show the exact build and exit")
    parser.add_argument("--strict-source", action="store_true",
                        help="refuse a web source that gives no strong version marker (a strong ETag), whose bytes "
                             "cannot be tied to one version; the same as CDEXP_STRICT_SOURCE=1 (before the command: "
                             "cdexp --strict-source info DISK)")
    parser.add_argument("--reuse-unversioned", action="store_true",
                        help="for a web source that gives no strong version marker, give bytes already read in this "
                             "run again without asking the source: fast, but a change to the source after the first "
                             "read is not seen. Without it every read asks the source. The same as "
                             "CDEXP_REUSE_UNVERSIONED=1, and as the GUI's setting (CDEXP_REUSE_UNVERSIONED=0 turns "
                             "the setting off for one command)")
    sub = parser.add_subparsers(dest="command", required=True)

    def disk_command(name, func, help, volume=True, needed=True):
        p = sub.add_parser(name, help=help)
        p.add_argument("disk", nargs=None if needed else "?", help="saved name; '-' for $CDEXP_URL; a URL (Azure SAS or any HTTPS server with range requests); ebs://SNAPSHOT or gcp:// (from `aws open`/`gcp open`); optical:DATA+CUE|MDS|CCD; spaces:A+B#SPACE; md:A+B (Linux MD RAID, SNIA DDF); ldm:A+B[#VOLUME] (Windows dynamic disks); chain:CHILD+PARENT (a differencing VHD or VHDX whose parent is not beside it); parents:DIR[+DIR]#CHILD (look for its parents in these folders too); snapshot:ID#IMAGE (a qcow2 image at one of its internal snapshots); inner:SOURCE#[VOLUME:]PATH (a file inside another source, such as a VHD in a zip); parts:FIRST+SECOND+... (a split archive or image; found by itself from its first part: X.001, X.z01/X.zip, X.part1.rar, X.rar+X.r00); or a local image or archive (raw, VHD, VHDX, VMDK, E01, ISO, DMG, BIN, MDF, NRG, zip, tar, tar.gz, 7z, cab, rar, ...)")
        if volume:
            p.add_argument("-v", "--volume", default="auto", help="volume label from `info` (default: largest)")
        p.set_defaults(func=func)
        return p

    p = sub.add_parser("about", help="what Cloud Disk Explorer is: version, license, and its independence from "
                                     "Microsoft, Amazon and Google")
    p.set_defaults(func=lambda args: print(__import__("cdexp.about", fromlist=["text"]).text()))

    p = sub.add_parser("limits", help="the limitations register of this build: each known limit, how it is reported "
                                      "when met and the test that shows it; with --caps, every reader's bounds")
    p.add_argument("--caps", action="store_true", help="also list every MAX_* bound the readers enforce")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_limits)

    p = sub.add_parser("validation", help="each function's requirements with the tests that check them; with --run "
                                          "(a source checkout with pytest), run them and write validation reports")
    p.add_argument("--run", action="store_true", help="run the cited tests and write one report per function")
    p.add_argument("--function", action="append", metavar="ID", help="only this function (repeatable)")
    p.add_argument("--output-dir", type=Path, help="where --run writes the reports (required with --run)")
    p.add_argument("--temp", type=Path, help="the folder the tests' temporary files go under (default: the system's)")
    p.add_argument("--compare", nargs="+", type=Path, metavar="RUN",
                   help="compare two or more --run output folders: repeatability (same build and platform) or "
                        "reproducibility; exit status 1 when they differ")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_validation)

    p = sub.add_parser("doctor", help="what this machine's cdexp has and lacks: the Python build (its version and "
                                      "hashing speed), libraries and extras, helper programs (bsdtar, 7-Zip, unrar, "
                                      "PhotoRec, git, cloud CLIs) and the cache and configuration folders; it changes "
                                      "nothing")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("cache", help="the cache's folders of local images: how many are of an image that is gone or changed, or were made "
                                     "by an earlier cdexp; --clear STATE --yes deletes those")
    p.add_argument("--all", action="store_true", help="list each folder, with its image's path")
    p.add_argument("--clear", action="append", choices=list(cachefolders.CLEARED), metavar="STATE",
                   help="list the folders of this state (missing, changed, old), which --yes deletes (repeatable)")
    p.add_argument("--yes", action="store_true", help="delete the folders that --clear names: their indexes, never an image")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_cache)

    p = sub.add_parser("reproduce", help="run fixed commands on the test images and hash every output (a source "
                                         "checkout); --compare runs from other machines and name each difference")
    p.add_argument("--output", type=Path, help="where to write this run's hashes (JSON)")
    p.add_argument("--compare", nargs="+", type=Path, metavar="RUN", help="two or more runs' JSON to compare")
    p.add_argument("--probe", action="append", metavar="ID", help="only this probe (repeatable)")
    p.add_argument("--fixtures", type=Path, help="a copy of the checkout's tests/fixtures (for an installed cdexp)")
    p.add_argument("--temp", type=Path, help="the folder the work folder goes under (default: the system's)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_reproduce)

    p = sub.add_parser("remove", help="forget a saved name (cached data and saved keys are kept)")
    p.add_argument("name")
    p.set_defaults(func=cmd_remove)

    p = sub.add_parser("add", help="save a disk source (URL, ebs://, optical:, spaces:, or image path) under a short "
                                   "name (stored readable only by you: mode 0600, or on Windows an access list for you, SYSTEM and Administrators)")
    p.add_argument("name")
    p.add_argument("url", help="a URL, ebs://SNAPSHOT?region=R&profile=P, optical:DATA+DESCRIPTOR[#TRACK], "
                                "spaces:A+B#SPACE, or a local image path; '-' reads it from stdin, @FILE from a file")
    p.set_defaults(func=cmd_add)

    p = sub.add_parser("sources", help="list saved disks")
    p.add_argument("--tree", action="store_true",
                   help="group them as the GUI's Explorer tree does: tenant, subscription, resource group, ...")
    p.set_defaults(func=cmd_sources)

    p = sub.add_parser("locate", help="find where a saved blob SAS URL (or opened snapshot) lives in Azure")
    p.add_argument("name")
    p.set_defaults(func=_azure(cmd_locate))

    p = sub.add_parser("place", help="say which Azure disk or snapshot a saved SAS URL is (for the tree)")
    p.add_argument("name")
    p.add_argument("resource_id", help="/subscriptions/.../resourceGroups/.../providers/Microsoft.Compute/snapshots/NAME")
    p.set_defaults(func=_azure(cmd_place))

    p = disk_command("info", cmd_info, "show disk layout, volumes and filesystems", volume=False)
    p.add_argument("-v", "--volume", dest="at", action="append", metavar="at:OFFSET[:SIZE]", type=_place_at,
                   help="also list the file system at this byte offset, which the partition table does not list, with "
                        "the volumes of an APFS container or ZFS pool there (repeatable)")
    disk_command("index", cmd_index, "(re)build the file index for a volume")
    disk_command("pageranges", cmd_pageranges, "list the ranges of the disk that were ever written", volume=False)

    output_help = ("write here instead of stdout (UTF-8, LF line ends, OUTPUT.provenance.json beside it): on Windows, "
                   "use it rather than PowerShell's > or a pipe into a cmdlet, which corrupt names outside ASCII")
    p = disk_command("ls", _listing_to_file(cmd_ls, "ls"), "list a directory")
    p.add_argument("path", nargs="?", default="/")
    p.add_argument("-o", "--output", metavar="FILE", help=output_help)
    p.add_argument("-l", "--long", action="store_true", help="show size, modified and created times")
    p.add_argument("--times", choices=["utc", "local", "both"], default="utc",
                   help="with -l: UTC (the default), the local time of the volume's zone of record (see `zone`), or "
                        "both; a FAT time with no zone of record is shown as its wall clock, without a Z")
    p.add_argument("--no-deleted", action="store_true", help="hide deleted entries")

    p = disk_command("tree", _listing_to_file(cmd_tree, "tree"), "show a directory tree")
    p.add_argument("path", nargs="?", default="/")
    p.add_argument("-o", "--output", metavar="FILE", help=output_help)
    p.add_argument("-d", "--depth", type=int)
    p.add_argument("--no-deleted", action="store_true")

    p = disk_command("find", _listing_to_file(cmd_find, "find"), "find entries by name (wildcards * and ?)")
    p.add_argument("pattern")
    p.add_argument("-o", "--output", metavar="FILE", help=output_help)
    which = p.add_mutually_exclusive_group()
    which.add_argument("--no-deleted", action="store_true", help="leave out deleted entries")
    which.add_argument("--deleted-only", action="store_true", help="only deleted entries")
    p.add_argument("--under", metavar="PATH", help="only entries inside this folder")
    p.add_argument("--kind", action="append", choices=FIND_KINDS, help="only entries of this kind (repeatable)")
    p.add_argument("--exclude", action="append", metavar="PATTERN",
                   help="leave out entries whose whole path matches (* and ?; repeatable), e.g. '/.Spotlight-V100*'")
    p.add_argument("--with", dest="with_", action="append", choices=WITH_NAMES,
                   help="only entries that have this (repeatable; all must match; refused where cdexp does not look for it). NTFS: extended attributes, "
                        "a TxF marker, an object ID, an 8.3 short name, or one not derived from the long name; "
                        "truncated-times: created, modified and accessed at whole seconds or milliseconds, but "
                        "changed not (what SetFileTime-based forgery tools leave, and package extractors too); "
                        "exFAT: mixed-utc-offsets, times recorded at different UTC offsets (or some without one); "
                        "ext, XFS, Btrfs, F2FS and EROFS: ea, user-ea (a user. attribute), acl and metacopy (overlayfs's mark of a "
                        "file whose contents are in a lower layer), read from the inodes of what the other filters leave")
    p.add_argument("--type-mismatch", action="store_true",
                   help="only files whose contents are not what their extension says (an Office document named .jpg, "
                        "a picture named .txt); reads the first bytes of each candidate")
    p.add_argument("--type", action="append", metavar="WHAT",
                   help="only files whose contents are of this type, whatever their extension (repeatable, commas "
                        "between several): image, audio, video, archive, zip-based, ole, office, document, executable, "
                        "database, capture, text, jpeg, png, pdf, zip, word, excel ..., or a type as cdexp names it; "
                        "reads the first bytes of each file the other filters leave, and says how many")
    p.add_argument("--mode", metavar="BITS",
                   help="Unix file systems (ext, XFS, Btrfs, HFS+, APFS and the others that keep a POSIX mode): only "
                        "entries with every one of these mode bits, by word (setuid, setgid, sticky, world-writable) "
                        "or in octal (4000, 2000, 0002)")
    p.add_argument("--utc-offset", metavar="OFFSET",
                   help="exFAT: only entries with a time recorded at this UTC offset (+04:00, -0430, UTC-5), or "
                        "'none' for times recorded without one")
    p.add_argument("--allocated", action="store_true",
                   help="show each file's on-disk bytes (its data runs: a sparse file's holes take none, a "
                        "compressed file's are the compressed ones); reads each file's runs")
    p.add_argument("--shared", action="store_true",
                   help="show what of each file's extents other live files hold too (clones, hard links, "
                        "cross-links); builds the volume's extent table first if it is not built (once per index)")
    for word in FIND_TIMES:
        for side, what in (("after", "at or after"), ("before", "before")):
            p.add_argument(f"--{word}-{side}", metavar="TIME",
                           help=f"only entries {word} {what} this ISO 8601 time (UTC unless it gives an offset)")

    p = disk_command("cat", cmd_cat, "write a file (or NTFS PATH:STREAM) to stdout")
    p.add_argument("path")
    p.add_argument("--ea", metavar="NAME",
                   help="NTFS, ext, XFS, Btrfs, F2FS, EROFS: the value of this one extended attribute (NTFS: names are matched "
                        "ignoring case; elsewhere the whole name, as user.note); `stat` lists them")
    p.add_argument("--record-slack", action="store_true",
                   help="NTFS: the bytes after the end of the file's MFT record (often earlier file names)")
    p.add_argument("--slack", action="store_true",
                   help="NTFS: only the file slack, from the end of the file to the end of its last cluster")
    p.add_argument("--raw", action="store_true",
                   help="NTFS: read past the valid data length as stored on disk (Windows reads zeros there)")
    p.add_argument("--offset", metavar="N", help="start at this byte of the file (decimal, or hex with 0x)")
    p.add_argument("--length", metavar="N", help="at most this many bytes (default: to the end)")
    p.add_argument("--tail", metavar="N", help="the last N bytes of the file")
    p.add_argument("--before-recall", action="store_true",
                   help="NTFS Data Deduplication: a file written to since it was optimized, as the chunk store "
                        "holds it (the ranges written since as they were before)")

    p = disk_command("read", cmd_read, "raw bytes at a byte offset of the disk, or of a volume with -v (decrypted "
                                       "when unlocked), read-only; a hex dump on a terminal or with --hex",
                     volume=False)
    p.add_argument("-v", "--volume", default=None,
                   help="read this volume from its first byte (a label from `info`, or at:OFFSET[:SIZE]); without "
                        "it, the disk")
    p.add_argument("offset", help="byte offset, decimal or hex with 0x")
    p.add_argument("length", nargs="?", default="512", help="bytes to read (default 512); decimal or 0x hex")
    shown = p.add_mutually_exclusive_group()
    shown.add_argument("--hex", action="store_true", help="a hexdump -C style dump instead of the bytes")
    shown.add_argument("--fat-entries", action="store_true",
                       help="decode the bytes as FAT directory entries, 32 bytes each, live, deleted or unused, with "
                            "their long names (carving: no file system needed); at most 2 MiB")
    p.add_argument("--json", action="store_true", help="with --fat-entries: one JSON object per line")

    p = disk_command("volinfo", cmd_volinfo, "what a volume records about itself: label, serial number, identifiers, "
                                             "the software that formatted or last wrote it, and when (FAT, exFAT, "
                                             "NTFS, ext, XFS, UDF, ISO 9660, HFS+, APFS)")
    p.add_argument("--json", action="store_true", help="print the fields and notes as JSON")

    p = disk_command("zone", cmd_zone, "a volume's zone of record, for the local time beside each UTC time (and the "
                                       "UTC of FAT's local times): show it and its source, or set the examiner's")
    p.add_argument("zone", nargs="?", help="set this zone: a tz database name (America/Chicago) or a UTC offset "
                                           "(UTC-05:00); without -v, for every volume of the disk")
    p.add_argument("--clear", action="store_true", help="forget the zone the examiner set")
    p.add_argument("--all-volumes", action="store_true", help="set or clear it for every volume of the disk")

    p = disk_command("encoding", cmd_encoding, "the character set of old names that say none (FAT's short names and labels, zip, CAB and RAR archives, discs "
                                               "without Joliet): show it, or set the examiner's", needed=False)
    p.add_argument("encoding", nargs="?", metavar="NAME", help="read them in this one: shift_jis, cp866, gbk...; without -v, for every volume of the disk")
    p.add_argument("--clear", action="store_true", help="forget the one the examiner set")
    p.add_argument("--all-volumes", action="store_true", help="set or clear it for every volume of the disk")
    p.add_argument("--list", action="store_true", help="list those that are usual")

    p = disk_command("timezone", cmd_timezone, "the time zone the system on a volume was set to (Windows registry, "
                                               "/etc/localtime, /etc/timezone, iOS, Android, exFAT's offsets), and "
                                               "where that was read")
    p.add_argument("--json", action="store_true", help="print the findings as JSON")

    p = disk_command("accounts", cmd_accounts, "Windows local accounts and groups from the SAM hive: names, SIDs, "
                                               "logon times and counts, flags; and Linux accounts from /etc/passwd, "
                                               "shadow, group and sudoers: uid, groups, shell, sudo rules, the "
                                               "password's algorithm and ageing (never password hashes)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_TIMES_HELP)
    p.add_argument("--json", action="store_true", help="print the findings as JSON")

    p = disk_command("network", cmd_network, "Windows computer name, network adapters (addresses, DHCP leases, "
                                             "DNS) and remembered networks, from the SYSTEM and SOFTWARE hives")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_TIMES_HELP)
    p.add_argument("--json", action="store_true", help="print the findings as JSON")

    p = disk_command("mail", cmd_mail, "mail stores: Outlook's .pst and .ost (libpff, in a separate process), "
                                       "Outlook Express's .dbx folders, mbox files (Thunderbird's, Eudora's), Maildir folders, and .eml and .emlx files: one row per "
                                       "message, with its folder, subject, sender, From/To/Cc, recipients, times "
                                       "and attachments, and the deleted messages each format still holds")
    p.add_argument("path", nargs="*", metavar="PATH", help="a .pst, .ost, .dbx, .eml or .emlx file, an mbox file, a Maildir, or a folder "
                                                           "for every one under it (default: every .pst, .ost and "
                                                           ".dbx the index has, every mbox beside a "
                                                           "Thunderbird .msf, every NAME.mbox and "
                                                           "/var/mail file and every .mbx that begins as one, every Maildir, and every .eml and .emlx)")
    p.add_argument("--bodies", action="store_true", help="give each message's whole text in a `body` column (from "
                                                         "its plain, HTML or RTF body; up to 1 MiB of text each)")
    p.add_argument("--message", action="append", metavar="IDENTIFIER",
                   help="only the message with this identifier (a row's `identifier`), with its whole body; "
                        "repeatable; an identifier is its store's own, so name it STORE#IDENTIFIER or N#IDENTIFIER "
                        "(N the store's number in the summary's per_store), or give the store as PATH; the `file_ref` of a message in a file of its own does for its identifier")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("usb", cmd_usb, "USB storage devices: vendor, product, serial, USB IDs and install times "
                                     "(USBSTOR), drive letters and volumes (MountedDevices), volume labels and "
                                     "serials (EMDMgmt), which users mounted them (MountPoints2), setupapi.dev.log")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_TIMES_HELP)
    p.add_argument("--json", action="store_true", help="print the findings as JSON")

    p = disk_command("system", cmd_system, "Windows product, version, build, service pack, registered owner, install "
                                           "date, last shutdown and installed programs, from the SOFTWARE and SYSTEM "
                                           "hives")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_TIMES_HELP)
    p.add_argument("--json", action="store_true", help="print the findings as JSON")
    p.add_argument("--against", metavar="LABEL", help="also compare the installed programs with another volume of "
                                                     "this disk, such as a shadow copy (1@vss1): added, removed, changed")

    p = disk_command("reg", cmd_reg, "read a key of a registry hive file on the volume (transaction logs replayed)")
    p.add_argument("hive", help="the hive file, e.g. /Windows/System32/config/SYSTEM")
    p.add_argument("key", nargs="?", default="", help=r"key path, e.g. 'Select' or 'ControlSet001\Control' (default: "
                                                      "the root key)")
    p.add_argument("--json", action="store_true", help="print the key as JSON")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each key time Windows wrote on a wrong clock that a large clock change later set "
                        "right, the corrected time and by how much, as timeline --clock-corrected does")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--without-logs", action="store_true",
                       help="show the hive file alone, with none of its transaction logs applied, to compare the two")
    which.add_argument("--apply-unordered-logs", action="store_true",
                   help="apply the transaction log entries that are left out otherwise, as they do not follow the hive's sequence number or "
                        "are not shown to be newer than it (Windows may have rewritten the hive since): shown flagged as unverified, as they "
                        "can be older than the hive; nothing is written to the evidence")
    p.add_argument("--segment", dest="segments", action="append", metavar="NAME",
                   help="instead of KEY, each key's name from the root, as it is (repeat it); for a name that holds "
                        "/ or \\, such as Java preferences' /I/P/Scan")

    p = disk_command("stat", cmd_stat, "show all metadata for one entry")
    p.add_argument("path")

    p = disk_command("cp", cmd_cp, "extract files with hashes and a CSV manifest")
    p.add_argument("paths", nargs="+")
    p.add_argument("-o", "--output", required=True, help="output directory")
    p.add_argument("-r", "--recursive", action="store_true")
    p.add_argument("--deleted", action="store_true", help="also extract deleted files (best effort)")
    p.add_argument("--no-streams", action="store_true",
                   help="skip alternate data streams (NTFS, ReFS), named streams (UDF) and extended attributes (HFS+, "
                        "APFS), exported by default as NAME[STREAM]")
    p.add_argument("--seal", action="store_true", help="seal the manifest when done (cdexp seal; asks for the passphrase first)")
    p.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    p.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")

    p = sub.add_parser("unlock", help="verify and save a key for a BitLocker or LUKS volume, an archive's password, "
                                      "or an encrypted Apple disk image's password (-v image)")
    p.add_argument("disk", help="saved name; '-' for $CDEXP_URL; a URL (Azure SAS or any HTTPS server with range requests); ebs://SNAPSHOT or gcp:// (from `aws open`/`gcp open`); optical:DATA+CUE|MDS|CCD; spaces:A+B#SPACE; md:A+B (Linux MD RAID, SNIA DDF); ldm:A+B[#VOLUME] (Windows dynamic disks); chain:CHILD+PARENT (a differencing VHD or VHDX whose parent is not beside it); parents:DIR[+DIR]#CHILD (look for its parents in these folders too); snapshot:ID#IMAGE (a qcow2 image at one of its internal snapshots); inner:SOURCE#[VOLUME:]PATH (a file inside another source, such as a VHD in a zip); parts:FIRST+SECOND+... (a split archive or image; found by itself from its first part: X.001, X.z01/X.zip, X.part1.rar, X.rar+X.r00); or a local image or archive (raw, VHD, VHDX, VMDK, E01, ISO, DMG, BIN, MDF, NRG, zip, tar, tar.gz, 7z, cab, rar, ...)")
    p.add_argument("-v", "--volume", required=True,
                   help="volume label from `info`; `image` for an encrypted DMG, sparse image or sparse bundle")
    p.add_argument("--bek", help="BitLocker external key file (.BEK)")
    p.add_argument("--recovery-password", help="BitLocker 48-digit recovery password")
    p.add_argument("--passphrase", help="LUKS passphrase, or an encrypted APFS volume's password or recovery key")
    p.add_argument("--password-file", metavar="FILE",
                   help="archives (zip, 7z, RAR), encrypted Apple disk images (-v image) and encrypted APFS volumes: a file holding the "
                        "password, or several, one per line (without these two options, one password is asked for at "
                        "a prompt); a BitLocker volume's recovery password or a LUKS passphrase, its first line, kept "
                        "out of the process list that --recovery-password and --passphrase are in")
    p.add_argument("--password-stdin", action="store_true",
                   help="archives, encrypted Apple disk images and encrypted APFS volumes: read the password (or several, one per line) "
                        "from standard input; a BitLocker recovery password or a LUKS passphrase, its first line")
    p.add_argument("--keyfile", help="LUKS key file; with -v image, the certificate's private key of an image "
                                     "encrypted to a certificate (an encrypted AFF4 container, or an Apple disk image "
                                     "made with hdiutil -certificate; PEM or DER, not itself encrypted)")
    p.add_argument("--keyvault", action="store_true", help="fetch the Azure Disk Encryption key from Key Vault")
    p.add_argument("--snapshot", help="with --keyvault: snapshot name or ID (default: from `azure open`)")
    p.add_argument("--vault", help="try every Azure Disk Encryption key in this Key Vault")
    p.add_argument("--header", metavar="LABEL:PATH",
                   help="detached LUKS header in a file on another volume (found automatically for Azure Disk Encryption)")
    p.set_defaults(func=cmd_unlock)

    p = sub.add_parser("collect", help="collect a built-in artifact set (Windows/Linux triage, Azure agent)")
    p.add_argument("disk", nargs="?", help="saved name; '-' for $CDEXP_URL; a URL (Azure SAS or any HTTPS server with range requests); ebs://SNAPSHOT or gcp:// (from `aws open`/`gcp open`); optical:DATA+CUE|MDS|CCD; spaces:A+B#SPACE; md:A+B (Linux MD RAID, SNIA DDF); ldm:A+B[#VOLUME] (Windows dynamic disks); chain:CHILD+PARENT (a differencing VHD or VHDX whose parent is not beside it); parents:DIR[+DIR]#CHILD (look for its parents in these folders too); snapshot:ID#IMAGE (a qcow2 image at one of its internal snapshots); inner:SOURCE#[VOLUME:]PATH (a file inside another source, such as a VHD in a zip); parts:FIRST+SECOND+... (a split archive or image; found by itself from its first part: X.001, X.z01/X.zip, X.part1.rar, X.rar+X.r00); or a local image or archive (raw, VHD, VHDX, VMDK, E01, ISO, DMG, BIN, MDF, NRG, zip, tar, tar.gz, 7z, cab, rar, ...)")
    p.add_argument("-v", "--volume", default="auto", help="volume label from `info` (default: largest)")
    p.add_argument("-o", "--output", help="output directory")
    p.add_argument("-t", "--target", action="append", help="target name (repeatable; default by filesystem)")
    p.add_argument("--list", action="store_true", help="list targets")
    p.add_argument("--verbose", action="store_true", help="with --list, show patterns")
    p.add_argument("--dry-run", action="store_true", help="list matching files without copying")
    p.add_argument("--deleted", action="store_true", help="include deleted files")
    p.add_argument("--no-streams", action="store_true",
                   help="skip alternate data streams and extended attributes of collected files")
    p.add_argument("--max-size", type=int, default=16 << 30, metavar="BYTES",
                   help="skip (and list) files larger than this; 0 for no limit (default: 16 GiB)")
    p.add_argument("--seal", action="store_true", help="seal the manifest when done (cdexp seal; asks for the passphrase first)")
    p.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    p.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("mail-diff", help="compare two volumes' mail message by message (by Message-ID, else subject, "
                                         "sender and time): added, removed, moved, deleted. For the same mailbox "
                                         "at two times: two images of one drive or computer, or a volume and its "
                                         "shadow copy")
    p.add_argument("disk_a")
    p.add_argument("disk_b", help="may be the same disk as disk_a, with another volume (a shadow copy)")
    p.add_argument("--volume-a", "-a", default="auto", help="volume of disk_a (e.g. 1@vss1)")
    p.add_argument("--volume-b", "-b", default="auto")
    p.add_argument("path", nargs="*", help="mail stores, or folders of them, on both sides (default: every one)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p.set_defaults(func=cmd_mail_diff)

    p = sub.add_parser("diff", help="compare two volumes (e.g. a shadow copy and the live volume, or two snapshots)")
    p.add_argument("disk_a")
    p.add_argument("disk_b", help="may be the same disk as disk_a, with another volume")
    p.add_argument("--volume-a", "-a", default="auto", help="volume of disk_a (e.g. 1@vss1)")
    p.add_argument("--volume-b", "-b", default="auto")
    p.add_argument("--root-a", metavar="FOLDER",
                   help="compare from this folder of volume a (a Time Machine backup's own dated folder is found "
                        "by itself; e.g. /2026-10-20-165427.backup/Data against a Mac's live Data volume)")
    p.add_argument("--root-b", metavar="FOLDER", help="compare from this folder of volume b")
    p.add_argument("--only", action="append", choices=["added", "removed", "modified", "moved", "deleted", "undetermined"])
    p.add_argument("--under", metavar="PATH", help="only entries inside this folder (relative to the folders compared)")
    p.add_argument("--exclude", action="append", metavar="PATTERN",
                   help="leave out entries whose whole path matches (* and ?; repeatable), as find's --exclude")
    p.add_argument("--deleted", action="store_true",
                   help="include deleted entries: a file live in A and deleted in B is 'deleted', and a deleted "
                        "entry in B that A does not have was made and deleted between them")
    p.add_argument("--hash", action="store_true",
                   help="compare contents (SHA-256) where size and times are the same, and match moves by contents "
                        "(reads those files on both sides)")
    p.add_argument("--hash-changed", action="store_true",
                   help="compare contents (SHA-256) only of the files whose entries differ already (their time, record or "
                        "streams, with the same size) and of moved ones, inside images too with --into-images: far less to "
                        "read than --hash, but a file whose contents alone changed is not found")
    p.add_argument("--hash-max-size", type=int, metavar="BYTES",
                   help="with --hash or --hash-changed, do not read files larger than this; their hash column says so")
    p.add_argument("--hash-estimate", action="store_true",
                   help="read no file's contents and compare nothing: print how many files and bytes --hash (or --hash-changed, if given) would read "
                        "under each maximum size, on each side and (with --into-images) inside each image, and for a "
                        "remote source how many bytes would be fetched")
    p.add_argument("--fetch-limit", type=int, metavar="BYTES",
                   help="stop, with an error, before the disks' remote sources are asked for more than this many bytes "
                        "(everything the command reads of them counts, a request made again too; 0: only what the cache has)")
    p.add_argument("--atime", action="store_true",
                   help="list a file whose only change is its accessed time as modified (counted in the summary's "
                        "accessed_only either way: reading a file sets it, so they are many)")
    p.add_argument("--into-images", action="store_true",
                   help="for a disk image that changed (VHD, VMDK, E01, ...), compare what is inside it too (its "
                        "largest file system on each side, one level deep, up to 8 images): rows IMAGE#PATH")
    p.add_argument("--folder-depth", type=int, default=3, metavar="N",
                   help="the by-folder summary groups changes N folder levels below the root compared (default 3)")
    p.add_argument("--noise", choices=["include", "exclude", "only"], default="include",
                   help="changes the system makes on its own (Spotlight, fseventsd, ._ files, browser caches, "
                        "the search index, paging files): marked (include), left out, or alone")
    p.add_argument("--older-first", action="store_true",
                   help="swap the sides when B is the earlier (a shadow copy of A, or acquired before it), so "
                        "'added' is what appeared and 'removed' what went")
    p.add_argument("--older-first-likely", dest="older_first", action="store_const", const="likely",
                   help="as --older-first, and also when only the sides' own file times say B is likely the earlier "
                        "(sides_order's likely_older: an inference, said so in the output)")
    p.add_argument("--label-a", metavar="NAME", help="what to call A in the output (e.g. 'shadow copy 2026-10-01')")
    p.add_argument("--label-b", metavar="NAME", help="what to call B in the output")
    p.add_argument("--format", choices=["txt", "csv", "json"], default="txt")
    p.add_argument("--json", action="store_true", help="as --format json")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p.set_defaults(func=cmd_diff)

    p = disk_command("reiserfs-deleted", cmd_reiserfs_deleted, "ReiserFS: deleted files and folders the journal's "
                                                               "copies of leaves still hold, with their names, "
                                                               "folders, times and data")
    p.add_argument("--no-hash", action="store_true", help="do not read the files' data for SHA-256")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("f2fs-deleted", cmd_f2fs_deleted, "F2FS: deleted files whose inodes' older copies are left in "
                                                       "the log, with their own names, folders, times and data "
                                                       "(reads the node segments)")
    p.add_argument("--earlier", action="store_true", help="also earlier versions of live files")
    p.add_argument("--no-hash", action="store_true", help="do not read the files' data for SHA-256")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("udf-history", cmd_udf_history, "UDF: files and folders that earlier versions of the directories "
                                                     "still name (write-once and VAT discs keep them), with their "
                                                     "names over time and where their data is (reads the whole volume)")
    p.add_argument("--extract", metavar="FOLDER", help="write the files whose data is recorded here, with a manifest "
                                                       "of SHA-256 hashes")
    p.add_argument("--no-hash", action="store_true", help="do not read the files' data for SHA-256 (the type is still "
                                                          "read from their first bytes)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("fat-orphans", cmd_fat_orphans, "FAT: deleted directories that no directory names any more, "
                                                     "found by their \".\" entry at the start of a free cluster, and "
                                                     "what each still lists (reads every free cluster's first bytes)")
    p.add_argument("--no-hash", action="store_true", help="do not read the recovered files' data for SHA-256")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("ext-deleted", cmd_ext_deleted, "ext2/3/4: deleted inodes from every inode table (owner, "
                                                     "times, deletion time, inline data), with the names and earlier "
                                                     "extents the journal still holds, and whether those blocks are "
                                                     "free now")
    p.add_argument("--no-hash", action="store_true", help="do not read the recoverable files' data for SHA-256")
    p.add_argument("--after", metavar="TIME", help="deleted at or after this time (ISO 8601, UTC unless it says)")
    p.add_argument("--before", metavar="TIME", help="deleted before this time")
    p.add_argument("--name", dest="names", action="append", metavar="GLOB",
                   help="only inodes one of whose names matches, any case: likely_name, a name the journal heard or "
                        "one in a live directory's slack (repeatable)")
    p.add_argument("--journal-volume", metavar="LABEL", help="an external journal: the volume of this disk that holds "
                                                             "it (mke2fs -O journal_dev), checked by its UUID")
    p.add_argument("--exclude", action="append", metavar="GLOB",
                   help="leave out an inode whose folder or likely path matches (any case), with its earlier "
                        "files; before any of its data is read (e.g. '/var/lib/postgresql/*')")
    p.add_argument("--no-earlier-files", action="store_true",
                   help="leave out the earlier-file rows; each inode's row counts its own in earlier_files_count")
    p.add_argument("--uid", dest="uids", action="append", type=int, metavar="N",
                   help="only inodes whose owner (uid) is N (repeatable), before any of their data is read")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("ext-journal", cmd_ext_journal, "ext3/4: the jbd2 journal's transactions (sequence, commit "
                                                     "time) and the blocks each logged, classified, with inode "
                                                     "changes against the volume now and directory entries, deleted "
                                                     "ones included")
    p.add_argument("--journal-volume", metavar="LABEL", help="an external journal: the volume of this disk that holds "
                                                             "it (mke2fs -O journal_dev), checked by its UUID")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("recycle-bin", cmd_recycle_bin, "the Recycle Bin's records (INFO2 to Windows XP, $I from Vista): "
                                                     "each deleted item's original path, when it was deleted, its "
                                                     "size, and whether the item is still beside it")
    p.add_argument("path", nargs="*", metavar="PATH",
                   help="a record file anywhere ($I or INFO2, or one renamed: read as $I, then INFO2), or a folder "
                        "for every INFO2 and $I file under it (default: every one in the volume's Recycle Bin "
                        "folders, and those only in its shadow copies)")
    p.add_argument("--contents-info", action="store_true",
                   help="read each item's contents, on the volume or else in a shadow copy, for its file type (and "
                        "whether the original name's extension fits it) and SHA-256")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("pcap", cmd_pcap, "packet captures (pcap, pcapng): one row per conversation (protocol, the two "
                                       "ends, first and last packet, packets, bytes), then the names in them: DNS "
                                       "questions and answers, HTTP requests' Host and path, TLS server names (SNI)")
    p.add_argument("path", nargs="*", metavar="PATH",
                   help="a capture, or a folder for every .pcap, .pcapng, .cap and .dmp under it (default: every one "
                        "on the volume; .cap and .dmp files that are not captures are skipped)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output")

    p = disk_command("logins", cmd_logins, "Linux login records: utmp, wtmp and btmp (logins, logouts, boots, "
                                           "failed logins: user, terminal, host, IPv4 or IPv6 address, UTC time) "
                                           "and lastlog and lastlog2 (each account's last login)")
    p.add_argument("--remote", action="store_true",
                   help="only records from another machine (a remote host or address): no local lines, boots or run "
                        "levels")
    p.add_argument("path", nargs="*", metavar="PATH", help="a login record file, or a folder for those in it "
                                                           "(default /var/log/wtmp*, btmp*, /var/run/utmp, "
                                                           "/run/utmp, /var/log/lastlog, "
                                                           "/var/lib/lastlog/lastlog2.db)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("doc-meta", cmd_doc_meta, "document metadata: author, last saved by, created, last saved and "
                                               "printed, editing time, revision, application and company, from Office "
                                               "97-2003 files (OLE property sets), .docx, .xlsx, .pptx (docProps) "
                                               "and PDFs (Info dictionary, XMP, earlier revisions)")
    p.add_argument("path", nargs="*", metavar="PATH", help="a document, or a folder for every one under it (default: "
                                                           "every Office document the index has, live and deleted)")
    p.add_argument("--by-content", action="store_true",
                   help="under the folders named, also read files whose names are not a document's but whose first "
                        "bytes are an OLE file's, an OOXML package's or a PDF's (a document renamed .txt or .avi); reads the "
                        "first bytes of every file there")
    p.add_argument("--recovered", action="store_true",
                   help="also read the documents the volume's recovery finds from their data runs: fat-orphans on "
                        "FAT, udf-history on UDF, ext-deleted on ext (a PATH keeps those under it)")
    p.add_argument("--preview", type=int, metavar="N",
                   help="characters of each document's text in text_preview (default 300, at most 65536)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("explorer", cmd_explorer, "Explorer's most-recently-used lists in each user's NTUSER.DAT: "
                                               "searches (WordWheelQuery), typed paths and URLs, the Run dialog, "
                                               "recent documents, files and folders of Open and Save dialogs, and "
                                               "the disc burning setting, each list's most recent dated")
    p.add_argument("path", nargs="*", metavar="PATH", help="an NTUSER.DAT, or a folder for every one under it "
                                                           "(default every user's)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("clock-changes", cmd_clock_changes, "each change of the system clock Windows logged (System's "
                                                         "Kernel-General 1, Security's 4616): old and new time, the "
                                                         "jump, the reason or process; large jumps flagged")
    p.add_argument("--check-time", dest="check_times", action="append", metavar="TIME",
                   help="say whether this time (ISO 8601, UTC unless it says otherwise) was written on a wrong clock, by "
                        "the rules --clock-corrected follows (repeatable, at most 200)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("hashset", cmd_hashset, "the volume's files hashed (MD5, SHA-1, SHA-256) and looked up in hash "
                                             "sets: known-good ones (such as the NSRL) set aside, known-bad ones flagged")
    p.add_argument("path", nargs="*", help="files or folders to hash (default: every file of the volume)")
    p.add_argument("--set", dest="sets", action="append", metavar="NAME",
                   help="a registered hash set (`cdexp hashsets list`); repeatable")
    p.add_argument("--known-good", action="append", metavar="PATH",
                   help="a hash set file whose files are known-good, used without registering it; repeatable")
    p.add_argument("--known-bad", action="append", metavar="PATH",
                   help="a hash set file whose files are known-bad, used without registering it; repeatable")
    p.add_argument("--show", choices=["matches", "known-bad", "not-known-good", "all"], default="matches",
                   help="which files to list: in any set (default), known-bad, all but the known-good, or all")
    p.add_argument("--deleted", action="store_true",
                   help="hash deleted files too (best effort: their clusters may have been reused)")
    p.add_argument("--max-size", type=int, metavar="BYTES", help="do not hash files larger than this")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = sub.add_parser("case", help="the examination record: while a case is open, each cdexp command is logged to "
                                    "its folder, each line chained to the one before by its SHA-256")
    case_sub = p.add_subparsers(dest="case_command", required=True)
    q = case_sub.add_parser("open", help="open a case: record each command in DIR/examination-record.jsonl")
    q.add_argument("dir", help="the case folder (created if needed); an existing record in it is verified, then "
                               "added to")
    q.add_argument("--name", help="the case's name (default: the folder's)")
    q.add_argument("--authority", help="what the work is done under: a warrant and its scope, consent, a policy")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("authority", help="set the authority recorded with each command from now on")
    q.add_argument("text", help="for example 'Warrant 26-SW-0112: email 2024-2025' ('' to clear it)")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("show", help="the open case, or that none is (nothing is recorded then)")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("close", help="close the case, printing the record's last hash for your notes")
    q.add_argument("--seal", action="store_true", help="seal the record at its close (cdexp seal; asks for the passphrase first)")
    q.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    q.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("report", help="draft report sections from a record: tools and limits, FRE 902(13)/(14) "
                                           "certification drafts, the tool's part of an expert disclosure")
    q.add_argument("dir", nargs="?", help="the case folder (default: the open case's)")
    q.add_argument("--format", choices=["markdown", "json"], default="markdown")
    q.add_argument("-o", "--output", type=Path, help="write the draft here (it is not overwritten)")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("note", help="add your own note to the open case's record, chained like every line")
    q.add_argument("text", help="the note ('-' reads it from stdin)")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("bookmark", help="bookmark one entry of the evidence in the open case's record: where "
                                             "it is and what it was (size, times; its SHA-256 with --hash)")
    q.add_argument("disk", help="saved name or source, as for `stat`")
    q.add_argument("path", help="the entry's path, or @N (its reference), as for `stat`")
    q.add_argument("-v", "--volume", default="auto", help="volume label from `info` (default: largest)")
    q.add_argument("--note", help="your note on it")
    q.add_argument("--hash", action="store_true", help="read the file and record its SHA-256")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("notes", help="list a record's notes and bookmarks, in its order")
    q.add_argument("dir", nargs="?", help="the case folder (default: the open case's)")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_case)
    q = case_sub.add_parser("verify", help="check a record's chain: a line changed, removed or added shows")
    q.add_argument("dir", nargs="?", help="the case folder (default: the open case's)")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_case)

    p = sub.add_parser("seal", help="evidence seals: an export manifest, custody record or the case record signed by "
                                    "your key (ML-DSA-87 and Ed25519), and seals verified offline")
    seal_sub = p.add_subparsers(dest="seal_command", required=True)
    q = seal_sub.add_parser("key", help="make your seal key (once): saved encrypted under a passphrase in the "
                                        "configuration folder; prints its two fingerprints to give whoever verifies")
    q.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from standard input")
    q.set_defaults(func=cmd_seal)
    q = seal_sub.add_parser("fingerprints", help="your seal key's two fingerprints (no passphrase needed)")
    q.set_defaults(func=cmd_seal)
    q = seal_sub.add_parser("file", help="seal FILE: writes FILE.seal.json beside it (asks for the passphrase)")
    q.add_argument("path", help="an export manifest (cdexp-manifest.csv), a custody record, or the case record")
    q.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from standard input")
    q.add_argument("--timestamp", action="store_true", help="ask the timestamp service named by `seal tsa` for an "
                                                            "RFC 3161 timestamp of the seal (only its digest is sent)")
    q.set_defaults(func=cmd_seal)
    q = seal_sub.add_parser("tsa", help="name the RFC 3161 timestamp service --timestamp asks (none by default), "
                                        "or show it")
    q.add_argument("url", nargs="?", help="the service's URL (https://...)")
    q.add_argument("--clear", action="store_true", help="forget it: no timestamp is asked for")
    q.set_defaults(func=cmd_seal)
    q = seal_sub.add_parser("verify", help="check a seal offline: its signatures by trusted keys, and its file")
    q.add_argument("--tsa-roots", help="a PEM file of timestamp authorities' root certificates: a seal's timestamp "
                                       "is checked to chain to one (without it, its chain is not checked)")
    q.add_argument("path", help="the seal (NAME.seal.json)")
    q.add_argument("--trust", required=True, help="the signer's fingerprints, comma-separated, obtained apart from "
                                                  "the seal (from `cdexp seal fingerprints` on the signer's machine)")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_seal)

    p = sub.add_parser("hashsets", help="register, list and remove named hash sets (NSRL RDS v3 SQLite, NSRL RDS 2.x "
                                        "or hashdeep CSV, md5sum-style lists) for `hashset` and the API")
    hs_sub = p.add_subparsers(dest="hashsets_command", required=True)
    q = hs_sub.add_parser("add", help="register a hash set file under a name")
    q.add_argument("name", help="letters, digits, '.', '_' and '-'")
    q.add_argument("path", help="the hash set file, or a Postgres table: postgresql://USER@HOST:PORT/DATABASE#TABLE "
                                "(no password in it: ~/.pgpass or PGPASSWORD)")
    kind = q.add_mutually_exclusive_group(required=True)
    kind.add_argument("--known-good", action="store_true", help="its files are known-good (set aside)")
    kind.add_argument("--known-bad", action="store_true", help="its files are known-bad (flagged)")
    q.set_defaults(func=cmd_hashsets)
    q = hs_sub.add_parser("import", help="copy a hash set file into a Postgres table (indexed), and register it: one "
                                         "set several machines or agents share")
    q.add_argument("name", help="letters, digits, '.', '_' and '-'")
    q.add_argument("source", help="the hash set file (NSRL RDS v3 SQLite, a CSV, a list)")
    q.add_argument("url", help="postgresql://USER@HOST:PORT/DATABASE#TABLE (no password in it: ~/.pgpass or "
                               "PGPASSWORD)")
    kind = q.add_mutually_exclusive_group(required=True)
    kind.add_argument("--known-good", action="store_true", help="its files are known-good (set aside)")
    kind.add_argument("--known-bad", action="store_true", help="its files are known-bad (flagged)")
    q.add_argument("--replace", action="store_true", help="drop the table first, if it is there")
    q.set_defaults(func=cmd_hashsets)
    q = hs_sub.add_parser("list", help="the registered hash sets")
    q.set_defaults(func=cmd_hashsets)
    q = hs_sub.add_parser("remove", help="forget a hash set (its file is untouched)")
    q.add_argument("name")
    q.set_defaults(func=cmd_hashsets)

    p = disk_command("burns", cmd_burns, "disc burns that left staging files (DAT, FIL and POST#####.tmp, written "
                                         "and deleted), from the change journal, grouped into burns, with the cdrom "
                                         "driver's events (133, 113); the burn type is not inferred")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("forte-agent", cmd_forte_agent, "Forté Agent (the Windows newsreader): its account and servers, the "
                                                     "newsgroups subscribed to, and the articles it kept")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("launched", cmd_launched, "every program Windows recorded as run, one row each: Prefetch's run "
                                               "counts, UserAssist, BAM, the Shimcache and Amcache (seen, not run) "
                                               "and jump lists, joined by file name")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("packages", cmd_packages, "Linux packages: what is installed (dpkg's status, rpmdb.sqlite) and "
                                               "when each was installed, upgraded or removed (dpkg.log, apt's "
                                               "history, with the command and who asked)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("zfs-history", cmd_zfs_history, "a ZFS pool's history, as zpool history -il shows it: every zpool "
                                                     "and zfs command run on it with its time, host and uid, and "
                                                     "ZFS's own events (give a dataset's volume, PART:zfsID)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("crypto-inventory", cmd_crypto_inventory,
                     "the cryptography a volume holds or uses: certificates, private keys (their type only), SSH keys "
                     "and SSH algorithm settings, each classed by what breaks it (broken now, quantum-vulnerable, "
                     "post-quantum hybrid, post-quantum, symmetric)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("containers", cmd_containers, "the containers, pods, images and volumes of Docker, Podman and containerd, with "
                                                   "their state, times, mounts, ports and privileges as the engine recorded "
                                                   "them, and layers and volumes that nothing names any more")
    p.add_argument("--root", action="append", metavar="ENGINE:PATH", help="a store that nothing on this volume names, such as "
                   "docker:/ on a volume that was mounted at /var/lib/docker (docker, podman or containerd; repeatable)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("ai-agents", cmd_ai_agents, "AI agents and AI apps that the volume has or had (Claude Code, Codex, Cursor, Copilot and others), for which "
                                                 "account, and where their sessions, settings and logs are: by names and times, and from Windows' "
                                                 "lists of installed programs. No session, settings file or key is opened")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("browser-profiles", cmd_browser_profiles, "the browsers that the volume has or had and the profiles of each: for which account, in which version, when made and "
                                                               "last used, what each holds, and which of them a tool of an AI agent made")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("ai-settings", cmd_ai_settings, "what the settings of AI agents start, allow and trust: hooks, MCP servers, permission checks that are turned "
                                                     "off, what is allowed without a question, trusted folders, and addresses that requests are sent to")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("webapps", cmd_webapps, "web applications a Linux server serves: each document root and alias its "
                                             "Apache or nginx configuration names, and under them Drupal, WordPress, "
                                             "Joomla, phpMyAdmin, OpenDocMan and the like with the version their own "
                                             "files give")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("sqlite", cmd_sqlite, "any SQLite database's records without SQLite: live, older copies in its "
                                           "-wal, and deleted ones carved from free space (the file read live or "
                                           "deleted)")
    p.add_argument("path", nargs="+", metavar="PATH", help="the database file (its -wal beside it is read too)")
    p.add_argument("--table", action="append", metavar="NAME", help="only this table (repeatable)")
    p.add_argument("--state", action="append", choices=["live", "older copy", "deleted"],
                   help="only records in this state (repeatable)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("xfs-deleted", cmd_xfs_deleted, "XFS: deleted files from the free inodes that still hold their "
                                                     "extents, named from the entries left in directory blocks: "
                                                     "times, old extents, whether their blocks are still free")
    p.add_argument("--no-hash", action="store_true", help="do not read free blocks for their type and SHA-256")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("xfs-log", cmd_xfs_log, "XFS: the log's inode copies, directory entries and freed extents, "
                                             "oldest first, the records the volume no longer needs too: files "
                                             "made and deleted before their inodes were written in place")
    p.add_argument("--no-hash", action="store_true", help="do not read the free blocks of files no longer there")
    p.add_argument("--log-volume", metavar="LABEL", help="an external log (mkfs.xfs -l logdev=): the volume of this "
                                                         "disk that holds it, checked by the UUID in its records")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("grep", cmd_grep, "search the contents of the volume's files (by name, folder and deleted "
                                       "state) for text (UTF-8 and UTF-16LE), bytes or regular expressions")
    p.add_argument("--text", action="append", metavar="TEXT", help="text to find, as UTF-8 and UTF-16LE (repeatable)")
    p.add_argument("--hex", action="append", metavar="HEX", help="bytes to find, in hex (repeatable)")
    p.add_argument("--regex", action="append", metavar="REGEX",
                   help="a Python regular expression over each file's bytes as UTF-8 (repeatable)")
    p.add_argument("-i", "--ignore-case", action="store_true", help="letters in any case (in a --regex: ASCII letters)")
    p.add_argument("--encoding", action="append", metavar="NAME", help="search for --text in this character set too, such as cp1251 (repeatable; default: "
                                                                       "those of the disk's own system, for letters outside ASCII)")
    p.add_argument("--name", metavar="GLOB", help="only files whose name matches (* and ?, any case; default *)")
    p.add_argument("--under", metavar="FOLDER", help="only files under this folder")
    p.add_argument("--exclude", action="append", metavar="GLOB",
                   help="leave out files whose whole path matches (* crosses /; repeatable)")
    p.add_argument("--deleted", choices=["include", "exclude", "only"], default="include",
                   help="deleted files: searched where their contents can be read (default), left out, or only them")
    p.add_argument("--max-size", type=int, metavar="BYTES", help=f"skip files larger than this (default "
                                                                  f"{256 << 20})")
    p.add_argument("--max-bytes", type=int, metavar="BYTES", help="search at most this many bytes in all")
    p.add_argument("--max-file-hits", type=int, metavar="N", help="matches listed per file (default 100)")
    p.add_argument("--max-hits", type=int, metavar="N", help="matches listed in all (default 10000)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("yara", cmd_yara, "scan the volume's files (by name, folder and deleted state) with YARA rules "
                                       "(YARA-X): one row per rule that matched a file")
    p.add_argument("--rules", action="append", metavar="PATH", required=True,
                   help="a rule file, or a folder of .yar/.yara/.rule/.rules files (repeatable)")
    p.add_argument("--name", metavar="GLOB", help="only files whose name matches (* and ?, any case; default *)")
    p.add_argument("--under", metavar="FOLDER", help="only files under this folder")
    p.add_argument("--exclude", action="append", metavar="GLOB",
                   help="leave out files whose whole path matches (* crosses /; repeatable)")
    p.add_argument("--deleted", choices=["include", "exclude", "only"], default="include",
                   help="deleted files: scanned where their contents can be read (default), left out, or only them")
    p.add_argument("--max-size", type=int, metavar="BYTES", help=f"skip files larger than this (default {256 << 20})")
    p.add_argument("--max-bytes", type=int, metavar="BYTES", help="scan at most this many bytes in all")
    p.add_argument("--timeout", type=int, metavar="SECONDS", help="per file (default 60)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("nonzero-map", cmd_nonzero_map, "a map of a volume's non-zero ranges: where anything is written "
                                                     "at all, on a volume with no file system, a wiped one, or "
                                                     "space no file system accounts for (reads the whole volume)")
    p.add_argument("--start", metavar="N", help="scan from this byte of the volume (a multiple of the granularity; "
                                                "where an earlier scan stopped)")
    p.add_argument("--min-run", metavar="N", help="list runs of at least N bytes, joined across zero gaps shorter "
                                                  "than N (default 1 MiB)")
    p.add_argument("--granularity", metavar="N", help="block size: a block is non-zero when any byte is (a power "
                                                      "of two, default 4096)")
    p.add_argument("--max-runs", metavar="N", help="stop after N runs, and say where to go on (default 1000)")
    p.add_argument("--live", action="store_true", help="also say how much of each run is in live files' extents "
                                                       "(needs the volume's index)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("mft-search", cmd_mft_search, "NTFS: the MFT records (FILE) that lie anywhere on a volume, with the "
                                                   "names, paths, times and data runs they give: for a volume whose "
                                                   "$MFT is lost, and for what is left of one from before a format "
                                                   "(reads the whole volume)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("free-search", cmd_free_search, "search a volume's free space only (ext, NTFS, FAT, exFAT: what "
                                                     "the file system marks unallocated, where deleted files' data "
                                                     "stays) for text (UTF-8 and UTF-16LE) or bytes")
    p.add_argument("--text", action="append", metavar="TEXT", help="text to find, as UTF-8 and UTF-16LE (repeatable)")
    p.add_argument("--hex", action="append", metavar="HEX", help="bytes to find, in hex (repeatable)")
    p.add_argument("-i", "--ignore-case", action="store_true", help="letters in any case")
    p.add_argument("--encoding", action="append", metavar="NAME", help="search for --text in this character set too, such as cp1251 (repeatable; default: "
                                                                       "those of the disk's own system, for letters outside ASCII)")
    p.add_argument("--max-bytes", type=int, metavar="N", help="search at most N bytes of free space")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("google-drive", cmd_google_drive, "Google Drive's desktop client (before Drive for desktop): "
                                                         "its sync log's events, and its databases' rows, live and "
                                                         "deleted (signing out deletes them)")
    p.add_argument("path", nargs="*", metavar="PATH", help="a sync_log.log or database, or a folder for every one "
                                                           "under it (default every user's)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("sticky-notes", cmd_sticky_notes, "Sticky Notes' notes, with their times, and deleted notes' "
                                                         "traces (the Metafile, free space)")
    p.add_argument("path", nargs="*", metavar="PATH", help="a StickyNotes.snt, or a folder for every one under it "
                                                           "(default every user's)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("unified-log", cmd_unified_log, "macOS unified logs (.tracev3): every event as log show prints "
                                                     "it, its time, process, subsystem and message, filtered as read")
    p.add_argument("--path", metavar="FOLDER", help="the diagnostics folder (default /private/var/db/diagnostics, "
                                                    "with /private/var/db/uuidtext) or a .logarchive folder")
    p.add_argument("--after", metavar="TIME", help="only events at or after this ISO 8601 time (UTC unless it says)")
    p.add_argument("--before", metavar="TIME", help="only events before this ISO 8601 time")
    p.add_argument("--fast", action="store_true",
                   help="with --after/--before: skip the parts of the logs their catalogs date outside the window "
                        "without reading them (much faster; trusts those dates, which can be edited: the skipped "
                        "parts are counted in the notes)")
    p.add_argument("--grep", metavar="REGEX", help="only messages matching this (any case)")
    p.add_argument("--process", metavar="TEXT", help="only processes whose path holds this (any case)")
    p.add_argument("--subsystem", metavar="NAME", help="only subsystems beginning with this, such as com.apple.TCC")
    p.add_argument("--kind", dest="kinds", action="append",
                   choices=["log", "activity", "signpost", "statedump", "simpledump", "loss"], help="only these kinds "
                                                                                                 "(repeatable)")
    p.add_argument("--level", dest="levels", action="append", choices=["Default", "Info", "Debug", "Error", "Fault"],
                   help="only log events of these levels (repeatable)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("spotlight", cmd_spotlight, "macOS Spotlight store: the metadata Spotlight kept of each file "
                                                 "(kind, dates, last use, use count, download source), deleted files' "
                                                 "too, with their paths")
    p.add_argument("--deleted-only", action="store_true",
                   help="only items whose inode is no longer on the volume (or has another name)")
    p.add_argument("--grep", metavar="TEXT", help="only items whose path holds this (any case)")
    p.add_argument("--attributes", action="store_true", help="every value Spotlight kept, as JSON, in a column")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("ds-store", cmd_ds_store, "macOS .DS_Store files: the items the Finder recorded in each "
                                               "folder (often since deleted or moved), their recorded times, sizes, "
                                               "comments and Trash put-back places, and earlier records left in the "
                                               "file")
    p.add_argument("--under", metavar="FOLDER", help="only .DS_Store files under this folder")
    p.add_argument("--records", action="store_true", help="one row per record, with its code and value")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("recent", cmd_recent, "macOS recent items: each user's recent apps, documents, servers and "
                                           "folders, each app's Open Recent, the Finder sidebar and tags, with "
                                           "where each item was (its bookmark, read without resolving it)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("installs", cmd_installs, "macOS install history: each install (InstallHistory.plist: "
                                               "macOS updates, packages, App Store apps, security data) and each "
                                               "package receipt, by time; with --files, the files a "
                                               "package's bill of materials lists, compared with the volume")
    p.add_argument("--files", nargs="+", metavar="PACKAGE",
                   help="list these packages' files (identifiers, or patterns such as 'com.apple.pkg.*' or '*') "
                        "from their bills of materials (.bom), each compared with the volume: same, differs or "
                        "missing")
    p.add_argument("--check", action="store_true",
                   help="with --files, also read each file and compare its checksum with the bill of materials'")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("persistence", cmd_persistence, "what starts by itself. On Windows: Run keys, services and drivers, Winlogon, "
                                                       "Startup folders, PowerShell profiles and more, for the machine and each "
                                                       "account. On a Linux root: cron jobs, systemd "
                                                       "units, init scripts, rc.local, ld.so.preload and SSH "
                                                       "authorized keys. macOS persistence: launchd jobs (daemons and agents), what "
                                                       "launchd and Background Task Management recorded of each "
                                                       "(disabled, allowed, last run), login items, removed jobs' "
                                                       "records, and login hooks")
    p.add_argument("--all", action="store_true", help="Apple's own jobs in /System/Library too (Linux: the "
                                                      "packages' systemd units in /lib/systemd/system too; Windows: "
                                                      "services that start only on request or are disabled too)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("fsevents", cmd_fsevents, "macOS FSEvents (/.fseventsd): the volume's file-system change "
                                                 "history, each path's creations, removals, renames and changes "
                                                 "(deleted files' names too), dated by its page files")
    p.add_argument("--path", metavar="FOLDER", help="the FSEvents folder (default /.fseventsd)")
    p.add_argument("--grep", metavar="TEXT", help="only paths holding this (any case)")
    p.add_argument("--flag", dest="flags", action="append", choices=fsevents_flags(),
                   help="only records with this flag (repeatable: any of them)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("quarantine", cmd_quarantine, "macOS quarantine: where downloaded files came from (their "
                                                   "quarantine and where-from attributes, joined to the user's "
                                                   "quarantine events), and events whose file is gone")
    p.add_argument("--all", action="store_true",
                   help="every file macOS marked, not only downloads (sandboxed apps' files are marked too)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("biome", cmd_biome, "macOS Biome streams (macOS 14 and later): what was used and when, the "
                                         "machine's and each user's: apps in focus, web usage, Safari visits, menu "
                                         "items, and every other stream's records decoded")
    p.add_argument("--stream", dest="streams", action="append", metavar="NAME",
                   help="only this stream (repeatable), such as App.InFocus or App.WebUsage")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("tcc", cmd_tcc, "macOS privacy grants (TCC.db): which apps the system or a user allowed or "
                                     "denied Full Disk Access, the camera, the microphone, the screen, control of "
                                     "other apps and so on, when, and the code requirement each grant names")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")
    p = disk_command("tasks", cmd_tasks, "scheduled tasks: each task's XML file and the Task Scheduler's registry copy, "
                                         "with last run and result, and where they disagree (hidden tasks, removed "
                                         "ones, files changed after registration)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("srum", cmd_srum, "SRUM (SRUDB.dat, Windows 8 on): per program and user, about hourly, the bytes "
                                       "sent and received on each network interface, CPU cycles and bytes read and "
                                       "written, and the network connections")
    p.add_argument("path", nargs="*", metavar="PATH", help="an SRUDB.dat, or a folder for every one under it (default "
                                                           "/Windows/System32/sru/SRUDB.dat)")
    p.add_argument("--table", dest="tables", action="append", choices=["network", "app", "connectivity"],
                   help="only this table: network (bytes per app), app (CPU and disk per app), connectivity "
                        "(repeatable; default all three)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("search-index", cmd_search_index, "Windows Search's index (Windows.edb, Vista to 10): every item it "
                                                       "indexed, files, Outlook messages and attachments, IE history, "
                                                       "Sticky Notes, with their properties and indexed text, deleted "
                                                       "ones too")
    p.add_argument("path", nargs="*", metavar="PATH", help="a Windows.edb, or a folder for every one under it (default "
                                                           "/ProgramData/Microsoft/Search/Data/Applications/Windows/"
                                                           "Windows.edb)")
    p.add_argument("--store", dest="stores", action="append", metavar="NAME",
                   help="only items from this store: file, mapi15 (Outlook), iehistory, StickyNotes, csc (repeatable)")
    p.add_argument("--grep", metavar="REGEX", help="only items whose path, URL, subject or text matches, any case")
    p.add_argument("--text", action="store_true", help="each item's whole indexed text in a text column")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("text-logs", cmd_text_logs, "Linux text logs (auth.log, syslog, messages, Apache's access and "
                                                 "error logs, rotated and .gz too) and mIRC's chat logs: one row "
                                                 "per line, its time in UTC (a syslog line's year from wtmp's boots, "
                                                 "its zone the volume's; mIRC's by the zone of record)")
    p.add_argument("path", nargs="*", metavar="PATH", help="a log file, or a folder for the logs in it (default the "
                                                           "usual ones in /var/log and its apache2, httpd and nginx "
                                                           "folders)")
    p.add_argument("--grep", metavar="REGEX", help="only lines matching this (any case)")
    p.add_argument("--after", metavar="TIME", help="only lines at or after this ISO 8601 time (UTC unless it says)")
    p.add_argument("--before", metavar="TIME", help="only lines before this ISO 8601 time")
    p.add_argument("--collapse", action="store_true",
                   help="one row for a run of lines with the same host, program and message, one after another: "
                        "collapsed counts the lines folded in, last_time is the last one's time")
    p.add_argument("--group", action="store_true",
                   help="one row for the lines of a file alike in host, program and message (a port aside) wherever "
                        "they are, in order of first appearance; the note counts the processes that wrote them")
    p.add_argument("--address", metavar="ADDRESS",
                   help="every line and login record (wtmp, btmp, lastlog) naming this IP address or host, from all the "
                        "logs, in time order, with a count for each file")
    p.add_argument("--no-kernel", action="store_true",
                   help="leave out the kernel's own lines (syslog's \"kernel:\"), counted in the summary as "
                        "kernel_left_out")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("linuxaudit", cmd_linuxaudit,
                     "the Linux audit log (/var/log/audit/audit.log and its old files, .gz, .xz and .zst too): one row per event "
                     "(sign-in, command, account change, refusal, service), with who signed in and who it ran as, its time in UTC, "
                     "and the serial numbers that are not in the log")
    p.add_argument("path", nargs="*", metavar="PATH", help="an audit log, or a folder for those in it (default /var/log/audit)")
    p.add_argument("--kind", dest="kinds", action="append", metavar="NAME", help="only events of this kind, such as command, login, denied or "
                   "\"lost records\" (repeatable)")
    p.add_argument("--all", action="store_true", help="the kinds file and other too, which are left out, and counted, otherwise")
    p.add_argument("--records", action="store_true", help="one row per record of the log in place of one per event")
    p.add_argument("--grep", metavar="REGEX", help="only events whose row matches this (any case)")
    p.add_argument("--after", metavar="TIME", help="only events at or after this ISO 8601 time (UTC unless it says)")
    p.add_argument("--before", metavar="TIME", help="only events before this ISO 8601 time")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("systemd-journal", cmd_systemd_journal,
                     "systemd's journal files (/var/log/journal, /run/log/journal; .journal and .journal~): one row per "
                     "entry, its time in UTC, monotonic time and boot, unit, sender and message, with the entries no "
                     "list in the file leads to")
    p.add_argument("path", nargs="*", metavar="PATH", help="a journal file, or a folder for every one under it (default "
                                                           "/var/log/journal and /run/log/journal)")
    p.add_argument("--unit", dest="units", action="append", metavar="NAME",
                   help="only entries from or about this systemd unit, * and ? as wildcards; a name with no type is a "
                        ".service (repeatable)")
    p.add_argument("--grep", metavar="REGEX", help="only entries whose message matches this (any case)")
    p.add_argument("--after", metavar="TIME", help="only entries at or after this ISO 8601 time (UTC unless it says)")
    p.add_argument("--before", metavar="TIME", help="only entries before this ISO 8601 time")
    p.add_argument("--limit", type=int, metavar="N", help="stop after N entries")
    p.add_argument("--fields", action="store_true", help="every field of each entry too, as JSON in a fields column")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("evtx", cmd_evtx, "Windows event logs (.evtx, and Windows NT to XP's .evt): one row per record "
                                       "(time created, event ID, level, provider, channel, computer, user SID, event "
                                       "data as JSON), filtered as read; reports damaged chunks and records the file "
                                       "header does not account for (a log not closed cleanly)")
    p.add_argument("path", nargs="*", metavar="PATH",
                   help="an .evtx or .evt file, or a folder for every one under it (default "
                        "/Windows/System32/winevt/Logs and /Windows/System32/config)")
    p.add_argument("--id", dest="ids", type=int, action="append", metavar="N", help="only this event ID (repeatable)")
    p.add_argument("--provider", dest="providers", action="append", metavar="NAME",
                   help="only this provider (source), any case (repeatable)")
    p.add_argument("--event", dest="events", action="append", metavar="PROVIDER:ID",
                   help="only this provider's event ID, the pair matched whole (repeatable): e.g. "
                        "'Microsoft-Windows-Windows Defender:1116'")
    p.add_argument("--after", metavar="TIME", help="only records created at or after this ISO 8601 time (UTC unless "
                                                   "it says otherwise)")
    p.add_argument("--before", metavar="TIME", help="only records created before this ISO 8601 time")
    p.add_argument("--sort", choices=["record", "time"], default="record",
                   help="record: each file in record order (the default); time: all rows by time_created")
    p.add_argument("--free", action="store_true",
                   help="also carve event log chunks from the volume's free space (NTFS, ext): reads all of it")
    p.add_argument("--ranges", action="store_true",
                   help="one row per log instead: its oldest and newest record's number and written time, read "
                        "from the log's headers with no record decoded (an .evt is read whole)")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each record Windows wrote on a wrong clock that a large clock change later set "
                        "right, the corrected time (time_corrected) and by how much (clock_note), as timeline "
                        "--clock-corrected does")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("browser-history", cmd_browser_history,
                     "browser history: one row per visit, search and download in Chrome, Edge and other Chromium "
                     "History files, Firefox places.sqlite and Safari History.db (with each write-ahead log applied "
                     "in memory), and Internet Explorer's WebCacheV01.dat (visits and downloads); every profile "
                     "under every user folder unless paths are given")
    p.add_argument("path", nargs="*", metavar="PATH", help="a history database, or a folder for every History, "
                                                           "places.sqlite, History.db and WebCacheV01.dat under it "
                                                           "(default: every profile the index has)")
    p.add_argument("--kind", dest="kinds", action="append", choices=["visit", "search", "download", "host", "use", "tab"],
                   help="only this kind of event (repeatable)")
    p.add_argument("--after", metavar="TIME", help="only events at or after this ISO 8601 time (UTC unless it says "
                                                   "otherwise)")
    p.add_argument("--before", metavar="TIME", help="only events before this ISO 8601 time")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--search-urls", action="store_true",
                       help="one search row per visit of a search's URL (address bar, results page, further pages, "
                            "reloads), instead of one per search made: the same terms, engine and browser profile, each "
                            "visit within 30 minutes of the one before")
    group.add_argument("--search-once", action="store_true",
                       help="one search row per terms in each database, however far apart, at the first time, with "
                            "times_seen and last_time")
    p.add_argument("--visits-once", action="store_true",
                   help="each visit once: the copies (same_as) that Internet Explorer's daily and weekly MSHist files or containers keep of a "
                        "visit listed first, and that an older copy of a history has of a newer one, are left out, and counted in a note")
    p.add_argument("--no-ad-hosts", action="store_true",
                   help="leave out visits to a short list of advertising and visit-measuring hosts (doubleclick.net and "
                        "the like), counted by domain in a note; searches and downloads are always given")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each time Windows wrote on a wrong clock that a large clock change later set "
                        "right, the corrected time (time_corrected) and by how much (clock_note), as timeline "
                        "--clock-corrected does")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("lnk", cmd_lnk, "shortcut (.lnk) files: the target's path, arguments, working folder, times and "
                                     "size, the volume (type, serial, label) or network share, and the machine it "
                                     "was on (NetBIOS name, MAC from its tracking ID), with the .lnk file's own times")
    p.add_argument("path", nargs="*", metavar="PATH", help="a .lnk file, or a folder for every .lnk under it (default "
                                                           "every user's Recent and Office\\Recent, XP's too)")
    p.add_argument("--all", action="store_true", help="every .lnk on the volume, live and deleted (Desktop, Start "
                                                      "Menu, NetHood, ...), instead of the Recent folders")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each time Windows wrote on a wrong clock that a large clock change later set "
                        "right, the corrected time (time_corrected) and by how much (clock_note), as timeline "
                        "--clock-corrected does: lnk_modified, with a note on lnk_created and lnk_accessed too")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("jumplists", cmd_jumplists, "jump lists (automaticDestinations-ms, customDestinations-ms): one "
                                                 "row per entry, with its DestList record (entry number, MRU position, "
                                                 "last access, pinned, access count) and its shortcut's target")
    p.add_argument("path", nargs="*", metavar="PATH", help="a jump list file, or a folder for every one under it "
                                                           "(default every user's Recent folder)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("ps-history", cmd_ps_history, "PowerShell's command history (PSReadLine): one row per command, "
                                                   "with the program it would start and that program's Prefetch "
                                                   "run times as candidates (the history records no times)")
    p.add_argument("path", nargs="*", metavar="PATH", help="a history file, or a folder for every *_history.txt "
                                                           "under it (default every user's PSReadLine folder)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("shellbags", cmd_shellbags, "shellbags: the folders Explorer kept view settings for (BagMRU in "
                                                 "NTUSER.DAT and UsrClass.dat, transaction logs replayed): path, shell "
                                                 "item type, MRU position, the keys' last-written times and the times "
                                                 "in the shell item")
    p.add_argument("path", nargs="*", metavar="PATH", help="an NTUSER.DAT or UsrClass.dat, or a folder for every one "
                                                           "under it (default every user's)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("exif", cmd_exif, "EXIF and GPS from photos: one row per file (camera make and model, software, "
                                       "when it was taken, digitized and changed, GPS latitude and longitude in "
                                       "decimal degrees, altitude, GPS time in UTC, map datum, orientation, size); "
                                       "times without an offset are the writer's local clock (the camera's or the "
                                       "software's)")
    p.add_argument("path", nargs="*", metavar="PATH", help="an image file, or a folder for every image under it (by "
                                                           "extension, or by its first bytes), deleted ones too "
                                                           "(default: every file the index has named as an image)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("carve", cmd_carve, "pictures carved from the disk, or a volume, by PhotoRec (CGSecurity's carver, "
                                         "which a public tool-testing program has tested; installed apart): each carved file written to "
                                         "--out with a row in cdexp-manifest.csv and its byte runs on the disk",
                     volume=False)
    p.add_argument("-v", "--volume", default=None, help="carve this volume (a label from `info`); default: the whole "
                                                        "disk")
    p.add_argument("--out", required=True, metavar="DIR", help="the folder the carved files and the manifest go in")
    p.add_argument("--types", default=None, metavar="LIST",
                   help="PhotoRec's file type names, comma-separated (default: jpg,png,gif,bmp,tif)")
    p.add_argument("--photorec", metavar="PATH", help="the photorec program (default: $CDEXP_PHOTOREC, or photorec "
                                                      "on the PATH)")
    p.add_argument("--free-only", action="store_true",
                   help="with -v, carve only the volume's free space (ext, NTFS, FAT, exFAT): the "
                        "allocated space is given to PhotoRec as zeros, at the same offsets")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write the rows here instead of stdout")

    p = disk_command("zipscan", cmd_zipscan, "ZIP records found by their PK signatures, for carved or damaged "
                                             "archives and ZIPs inside files (OOXML, JAR, APK, a ZIP in a disk "
                                             "image): local headers, data descriptors, central entries and the "
                                             "EOCD, each central entry paired with its local header and any "
                                             "disagreement flagged; no EOCD needed")
    p.add_argument("path", nargs="?", metavar="PATH", help="a file of the volume (default: with --disk-offset, the "
                                                           "disk's bytes)")
    p.add_argument("--offset", metavar="N", help="start this many bytes into PATH, or without PATH into the volume "
                                                 "(decimal, or hex with 0x)")
    p.add_argument("--length", metavar="N", help="scan this many bytes (default to the end; at most "
                                                 "256 MiB are scanned)")
    p.add_argument("--disk-offset", metavar="N", help="without PATH: scan the disk's bytes from this offset (or "
                                                     "give --offset without PATH: the volume's bytes from there)")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("prefetch", cmd_prefetch, "Windows Prefetch files (.pf, XP to 11, compressed or not): one row "
                                               "per file: the executable, its run count, up to eight last run "
                                               "times, the volumes and the files it loaded")
    p.add_argument("path", nargs="*", metavar="PATH", help="a .pf file, or a folder for every .pf under it "
                                                           "(default /Windows/Prefetch)")
    p.add_argument("--files", action="store_true",
                   help="list the files each run loaded in a files column (by default only files_total counts them)")
    p.add_argument("--name", dest="names", action="append", metavar="GLOB",
                   help="only executables whose name matches, any case (repeatable): NAME.EXE-HASH.pf files are "
                        "picked by their names before any is read (e.g. --name 'eraser*' --name ccleaner64.exe)")
    p.add_argument("--files-matching", dest="files_matching", action="append", metavar="GLOB",
                   help="only prefetch files that loaded a file whose path matches, any case (repeatable): the "
                        "matching ones go in files_matching; paths begin with a device (\\VOLUME{...}, \\DEVICE\\HARDDISKVOLUMEn on XP), not a drive letter (e.g. --files-matching '*.docx' --files-matching '*\\TEMP\\*')")
    p.add_argument("--list", dest="list_only", action="store_true",
                   help="only list the prefetch files by their names and times, reading none: which programs have "
                        "one, to choose --name patterns from")
    p.add_argument("--run-counts", action="store_true",
                   help="with --list: also read each file for its run count and last run (rows stay a list's)")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each run time Windows wrote on a wrong clock that a large clock change later "
                        "set right, the corrected last run (time_corrected) and each run time's correction "
                        "(clock_note), as timeline --clock-corrected does")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("execution", cmd_execution, "program execution evidence in the registry: UserAssist (each "
                                                 "NTUSER.DAT), the Shimcache (SYSTEM, in its order), Amcache.hve, BAM/DAM "
                                                 "(SYSTEM: each program's last run per user) and Windows 7's "
                                                 "RecentFileCache.bcf")
    p.add_argument("--source", dest="sources", action="append",
                   choices=["userassist", "shimcache", "amcache", "bam", "recentfilecache"],
                   help="only this source (repeatable; default all five)")
    p.add_argument("--clock-corrected", action="store_true", help=CLOCK_COLUMNS_HELP)
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("owner", cmd_owner, "which file's data is at a byte offset of the volume (or with --disk-offset, "
                                         "of the disk): the entry, the stream and the offset within it; deleted "
                                         "entries too; reads every file's location once and keeps it beside the index")
    p.add_argument("offsets", nargs="+", metavar="OFFSET", help="byte offset: decimal, or hex with 0x")
    p.add_argument("--disk-offset", action="store_true", help="the offsets are the disk's, not the volume's")
    p.add_argument("--cluster", action="store_true", help="FAT and exFAT: the numbers are cluster numbers (as "
                                                          "fat-orphans and exfat-deleted give them), not offsets")
    p.add_argument("--format", choices=["csv", "json"], default="csv")
    p.add_argument("-o", "--output", metavar="FILE", help="write here instead of stdout")

    p = disk_command("mlog", cmd_mlog,
                     "ReFS: the metadata log (MLog) as a timeline of creates, renames, moves, hard links and deletes")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one entry per line) or bodyfile (the records' own times, for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p = disk_command("dedup", cmd_dedup,
                     "NTFS Data Deduplication: every stream in the chunk store and the files that name it; streams "
                     "no file names (deleted or rewritten files, until garbage collection) are rebuilt")
    p.add_argument("--extract", metavar="DIR", help="write the streams no file names to DIR, with a manifest")
    p.add_argument("--max-size", type=int, default=16 << 30, metavar="BYTES",
                   help="rebuild streams no file names only up to this size (default 16 GiB; 0: no limit): a stream "
                        "map can name one chunk many times")
    p.add_argument("--format", choices=["csv", "json"], default="csv", help="csv (default) or json (one per line)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")

    p = disk_command("logfile", cmd_logfile,
                     "NTFS: list the $LogFile: each logged operation, the MFT record it acts on, and the names "
                     "and times it writes")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one record per line) or bodyfile (the logged times, for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("--record", type=lambda s: int(s, 0), metavar="SEGMENT",
                   help="only operations on this MFT record (or index entries for it); decimal or 0x hex")
    p = disk_command("index-slack", cmd_index_slack,
                     "NTFS: recover deleted, renamed and moved entries from the slack of directory indexes ($I30)")
    p.add_argument("path", nargs="?", default="/", help="directory to scan, with all below it (default: /)")
    p.add_argument("--all", action="store_true", help="also list stale copies of entries the directory still has")
    p.add_argument("--old-pages", action="store_true",
                   help="ReFS: also read old copies of directory tables anywhere on the volume (recovers deleted files' "
                        "data and deleted directories' contents; reads the whole volume)")
    p.add_argument("--extract", metavar="DIR", help="ReFS: write the recovered deleted files to DIR, with a manifest")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one entry per line) or bodyfile ($FILE_NAME times, for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")

    p = disk_command("journal", cmd_journal,
                     "NTFS: list the change journal ($UsnJrnl:$J): every change with its reasons and a path "
                     "reconstructed from the journal")
    p.add_argument("--format", choices=["csv", "json", "bodyfile"], default="csv",
                   help="csv (default), json (one record per line) or bodyfile (for mactime)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")
    p.add_argument("--reason", action="append", metavar="NAME[,NAME]",
                   help="only records with any of these reasons (FILE_CREATE, FILE_DELETE, RENAME_NEW_NAME, "
                        "BASIC_INFO_CHANGE, ...); repeatable")
    p.add_argument("--since", metavar="TIME", help="only records at or after this ISO 8601 time (UTC by default)")
    p.add_argument("--until", metavar="TIME", help="only records at or before this time")
    p.add_argument("--name", metavar="GLOB", action="append",
                   help="only records whose name matches (wildcards * and ?; any case); repeatable: any of them")
    p.add_argument("--under", metavar="PATH", help="only records whose reconstructed path is inside this folder (any "
                                                   "case)")
    p.add_argument("--ref", metavar="SEGMENT[-SEQUENCE]",
                   help="only records of this MFT segment or its children (NTFS), any reuse of it; SEGMENT-SEQUENCE "
                        "(as the file column shows it, 223154-6) for that one file; on ReFS, of this directory object "
                        "ID (for example 0x706), its files and its children; decimal or 0x hex")
    p.add_argument("--exclude", action="append", metavar="PATTERN",
                   help="leave out records whose reconstructed path matches (* and ?, any case; repeatable)")
    p.add_argument("--keep-unresolved", action="store_true",
                   help="with --under: also keep records whose folder the journal and the volume no longer place "
                        "(their path starts with <parent N-S>): they may be inside it")
    p.add_argument("--lifecycles", action="store_true",
                   help="one row per file (its names in order, created, deleted, records, reasons), with a file that "
                        "took a name another gave up within 60 s marked (a replacement)")
    p.add_argument("--lifecycle-reason", action="append", metavar="NAME[,NAME]",
                   help="with --lifecycles: only the files one of whose records has one of these reasons, each with "
                        "all its records (--reason would keep only those records); repeatable")
    p.add_argument("--closes-only", action="store_true",
                   help="one row per change: only the CLOSE record that ends it, which holds all its reasons")
    p.add_argument("--rules", metavar="FILE|default",
                   help="only records that match a rule; ntfstool usn.analyze format, or 'default' for the "
                        "built-in set (credential theft, log deletion, web shells, staging)")
    p.add_argument("--summary", action="store_true",
                   help="totals instead of records: changes by reason, deletions and renames by directory, "
                        "the busiest minutes for deletion, rule matches")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: beside each time Windows wrote on a wrong clock that a large clock change later set "
                        "right, the corrected time (time_corrected) and by how much (clock_note), as timeline "
                        "--clock-corrected does; not with --summary, --lifecycles or bodyfile")

    p = disk_command("check-archive", cmd_check_archive,
                     "archives: read every member and check it against its stored CRC-32 (zip, 7z, RAR), the "
                     "checksums of its data blocks (cab) or the stream's own checks (gzip, bzip2, xz); zip local "
                     "headers are compared with the central directory. Exits 1 if any member fails")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--csv", action="store_true", help="print one CSV row per member")
    p.add_argument("--all", action="store_true", help="list members that check out too (by default only the others): "
                                                      "with it, every member, with its recorded time")
    p.add_argument("--path", help="an archive file inside the volume (-v) to check, read where it lies, instead of "
                                  "an archive opened as the disk; or a folder, for every archive under it")

    p = disk_command("check-volume", cmd_check_volume,
                     "check the volume's structures. NTFS: $MFTMirr against $MFT, the boot sector against its "
                     "backup, clusters $BadClus marks bad, and $Extend/$Reparse and $ObjId against the files. ReFS: "
                     "its copies and checksums. FAT: the FAT copies, the boot sector backup, FSInfo, the dirty "
                     "flags, every live file's cluster chain, and lost chains. UDF: the anchors, the main and "
                     "reserve descriptor sequences and the integrity descriptor. XFS version 5: the checksum of "
                     "every block of the volume's own structures. Btrfs: every copy of the superblock and of each tree "
                     "block")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--extract-bad", metavar="DIR", help="write the clusters marked bad to DIR, with hashes")
    p.add_argument("--extract-slack", metavar="DIR",
                   help="write the file system slack and volume slack to DIR, with hashes")
    p.add_argument("--extract-unowned", metavar="DIR",
                   help="write the clusters $Bitmap marks used that no file owns to DIR, with hashes")
    p.add_argument("--integrity", action="store_true",
                   help="ReFS: also read every integrity stream and check each cluster's checksum; Btrfs: also check "
                        "every copy of all data that has a checksum (reads file data)")
    p.add_argument("--ram-slack", action="store_true",
                   help="also check every file's RAM slack (end of file to end of sector, which Windows zeroes); "
                        "reads one sector per file: 2-3 minutes on a Windows system volume over the network")

    p = disk_command("check-disk", cmd_check_disk,
                     "list what was written outside every partition, explain the known structures, and report the "
                     "rest (a hiding place no file system tool looks at)", volume=False)
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--extract", metavar="DIR", help="write the unexplained regions to DIR, with hashes")
    p.add_argument("--extract-all", action="store_true", help="with --extract: every region with data, not only "
                                                               "the unexplained ones")

    p = disk_command("check-image", cmd_check_image,
                     "EnCase (E01), AFF and AFF4 images, and DMGs: read every chunk, check its checksum (a DMG has "
                     "one for each partition), and compare the media's MD5 and "
                     "SHA-1 with the ones stored when the image was made (reads the whole image; --sample reads a "
                     "share of the chunks and verifies nothing as a whole)", volume=False)
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--sample", metavar="PERCENT", type=_share_argument,
                   help="check only the checksums of this share of the chunks, spread over the image (E01, Ex01, and AFF4 "
                        "with block hashes); no whole-image hash is computed, and the image is not verified")
    p.add_argument("--seed", type=_seed_argument, help="with --sample: choose the same chunks as an earlier run that "
                                                        "reported this seed")
    p.add_argument("--resume", action="store_true",
                   help="with --sample: continue an interrupted run of the same share on the same, unchanged image")

    p = disk_command("check-times", cmd_check_times,
                     "NTFS: cross-check timestamps against $I30, $UsnJrnl and $LogFile (finds direct MFT writes "
                     "such as SetMace; reads about as much as indexing)")
    p.add_argument("path", nargs="?", default="/", help="check this directory and everything under it (default /)")
    p.add_argument("--only", action="append", choices=["mftmirr", "i30", "records", "usn", "logfile", "history"],
                   help="run only these checks")
    p.add_argument("--json", action="store_true", help="print the report as JSON")
    p.add_argument("--history", action="store_true",
                   help="also use older copies of the volume: its shadow copies and --also sources. Their "
                        "change journals and logs are stitched to the live ones, and each file's created time is "
                        "compared with every older copy's (reads each copy's MFT, journal and log too)")
    p.add_argument("--also", action="append", default=[], metavar="SOURCE[:VOLUME]",
                   help="with --history: an older snapshot of the same disk (saved name, URL or image), "
                        "its volume label defaulting to this one's; repeatable")

    p = disk_command("timeline", cmd_timeline, "write a bodyfile timeline (for mactime, Timesketch, etc.)")
    p.add_argument("-o", "--output")
    p.add_argument("--no-deleted", action="store_true")
    p.add_argument("--fractions", action="store_true",
                   help="write fractions of a second (1234567890.1234567) where a time has them; the bodyfile's "
                        "own form, as the Sleuth Kit's fls writes it, is whole seconds")
    p.add_argument("--clock-corrected", action="store_true",
                   help="NTFS: correct the times Windows wrote on a wrong clock that a large clock change later set "
                        "right (clock-changes' wrong_since to old_time); a corrected entry's name says by how much")

    azure = sub.add_parser("azure", help="list Azure disks/snapshots and open them (uses your `az login`)")
    azure_sub = azure.add_subparsers(dest="azure_command", required=True)
    def secondary_key_options(p):
        group = p.add_mutually_exclusive_group()
        group.add_argument("--secondary-key", action="store_true",
                           help="use the storage account's secondary access key (key2), fetched with your sign-in "
                                "(the primary key is never used)")
        group.add_argument("--secondary-key-file", metavar="FILE",
                           help="the account's secondary key in FILE ('-' for stdin); used only once confirmed to be "
                                "key2")

    p = azure_sub.add_parser("tenants", help="list tenants and subscriptions you can see (`az account list`)")
    p.set_defaults(func=cmd_azure_tenants)
    p = azure_sub.add_parser("blobs", help="list storage accounts, containers of ACCOUNT, or disk images in ACCOUNT/CONTAINER")
    p.add_argument("path", nargs="?", metavar="ACCOUNT[/CONTAINER]")
    p.add_argument("--subscription")
    secondary_key_options(p)
    p.set_defaults(func=cmd_azure_blobs)
    p = azure_sub.add_parser("disks", help="list managed disks and snapshots")
    p.add_argument("--subscription")
    p.add_argument("--all-subscriptions", action="store_true")
    p.set_defaults(func=cmd_azure_disks)
    p = azure_sub.add_parser("open", help="grant read-only SAS on a snapshot (or a VHD blob) and save it under a name")
    p.add_argument("target", help="snapshot or disk name, full resource ID, or ACCOUNT/CONTAINER/BLOB for a VHD in a "
                                   "storage account (user delegation SAS, at most 7 days)")
    p.add_argument("--name", required=True, help="short name to use with other cdexp commands")
    p.add_argument("--snapshot", action="store_true", help="target is a disk: snapshot it first (writes to Azure)")
    p.add_argument("--duration", default="4h", help="SAS lifetime, e.g. 30m, 4h, 1d (default 4h)")
    p.add_argument("--subscription")
    secondary_key_options(p)
    p.set_defaults(func=cmd_azure_open)
    p = azure_sub.add_parser("renew", help="renew the SAS for a disk opened with `azure open`")
    p.add_argument("name")
    p.add_argument("--duration", default="4h")
    secondary_key_options(p)
    p.set_defaults(func=cmd_azure_renew)
    p = azure_sub.add_parser("preserve", help="copy a saved disk server-side into a storage container you control, "
                                              "verify the copy and write a chain-of-custody record")
    p.add_argument("name", help="a disk opened with `azure open` (snapshot or blob), or a saved HTTPS SAS URL")
    p.add_argument("--to", required=True, metavar="ACCOUNT/CONTAINER[/BLOB]",
                   help="the destination (BLOB defaults to NAME-<UTC time>.vhd); your sign-in needs Storage Blob "
                        "Data Contributor there")
    p.add_argument("--subscription", help="the destination account's subscription (default: found by name)")
    p.add_argument("--create-container", action="store_true", help="create the container if it does not exist")
    p.add_argument("--sha256", action="store_true",
                   help="also hash the whole copy (downloads its written data; unwritten ranges are hashed as zeros)")
    p.add_argument("--compare", action="store_true", help="hash the source too and require the two to match")
    p.add_argument("--legal-hold", metavar="TAG", help="put the container under a legal hold with this tag")
    p.add_argument("--retention-days", type=int, metavar="N",
                   help="add an unlocked time-based retention policy of N days to the container")
    p.add_argument("--resume", action="store_true", help="wait for and verify a copy started earlier to the same BLOB "
                                                         "(needs --compare: anyone who can write there could have put it there)")
    p.add_argument("--custody-dir", metavar="DIR", help="where to save the chain-of-custody record "
                                                        "(default: the config folder's custody/)")
    p.add_argument("--seal", action="store_true", help="seal the custody record when done (cdexp seal; asks for the passphrase first)")
    p.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    p.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")
    p.set_defaults(func=cmd_azure_preserve)

    p = azure_sub.add_parser("close", help="revoke the SAS (and optionally delete a snapshot cdexp created)")
    p.add_argument("name", help="a name saved by `azure open`")
    p.add_argument("--delete-snapshot", action="store_true",
                   help="also delete the snapshot (only one Cloud Disk Explorer created)")
    p.set_defaults(func=cmd_azure_close)
    aws = sub.add_parser("aws", help="list EBS volumes/snapshots and open them (uses your AWS CLI sign-in)")
    aws_sub = aws.add_subparsers(dest="aws_command", required=True)

    def aws_options(p):
        p.add_argument("--profile", default=os.environ.get("AWS_PROFILE"),
                       help="AWS CLI profile (default: $AWS_PROFILE, else the default chain)")
        p.add_argument("--region", help="AWS region (default: the profile's)")

    p = aws_sub.add_parser("accounts", help="show the account and identity you are signed in as")
    aws_options(p)
    p.set_defaults(func=cmd_aws_accounts)
    p = aws_sub.add_parser("disks", help="list EBS volumes and your snapshots in a region")
    aws_options(p)
    p.set_defaults(func=cmd_aws_disks)
    p = aws_sub.add_parser("open", help="save an EBS snapshot under a name (read with the EBS direct APIs)")
    p.add_argument("target", help="snapshot or volume ID, or its Name tag")
    p.add_argument("--name", required=True, help="short name to use with other cdexp commands")
    p.add_argument("--snapshot", action="store_true", help="target is a volume: snapshot it first (writes to AWS)")
    aws_options(p)
    p.set_defaults(func=cmd_aws_open)
    p = aws_sub.add_parser("close", help="forget a snapshot opened with `aws open` (optionally delete one cdexp created)")
    p.add_argument("name", help="a name saved by `aws open`")
    p.add_argument("--delete-snapshot", action="store_true",
                   help="also delete the snapshot (only one Cloud Disk Explorer created, tagged CreatedBy=CloudDiskExplorer)")
    p.set_defaults(func=cmd_aws_close)
    p = aws_sub.add_parser("preserve", help="copy a saved EBS snapshot (in your account), verify the copy and write a "
                                            "chain-of-custody record")
    p.add_argument("name", help="a name saved by `aws open`")
    p.add_argument("--to-region", metavar="REGION", help="make the copy in this region (default: the snapshot's own)")
    p.add_argument("--kms-key", metavar="KEY", help="encrypt the copy with this KMS key (ID, ARN or alias)")
    p.add_argument("--lock-days", type=int, metavar="N",
                   help="lock the copy in governance mode for N days once it verifies (users with the IAM "
                        "permission can still remove the lock; compliance mode is never set)")
    p.add_argument("--sha256", action="store_true",
                   help="also hash the whole copy (reads its written blocks; blocks the snapshot does not list are "
                        "hashed as zeros)")
    p.add_argument("--compare", action="store_true", help="hash the source too and require the two to match")
    p.add_argument("--resume", action="store_true", help="wait for and verify a copy an earlier run started (needs --compare: only its tag says what it is)")
    p.add_argument("--custody-dir", metavar="DIR", help="where to save the chain-of-custody record "
                                                        "(default: the config folder's custody/)")
    p.add_argument("--seal", action="store_true", help="seal the custody record when done (cdexp seal; asks for the passphrase first)")
    p.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    p.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")
    p.set_defaults(func=cmd_aws_preserve)
    gcp = sub.add_parser("gcp", help="list Google Cloud disks/snapshots and open them through a reader VM "
                                      "(uses your gcloud sign-in)")
    gcp_sub = gcp.add_subparsers(dest="gcp_command", required=True)
    p = gcp_sub.add_parser("projects", help="list the projects you can see")
    p.set_defaults(func=cmd_gcp_projects)
    p = gcp_sub.add_parser("disks", help="list disks and snapshots in a project")
    p.add_argument("--project", help="project ID (default: gcloud's)")
    p.set_defaults(func=cmd_gcp_disks)
    p = gcp_sub.add_parser("open", help="start a reader VM for a snapshot and save it under a name (writes to the "
                                        "project: a disk and a small VM, until `gcp close`)")
    p.add_argument("target", help="snapshot or disk name")
    p.add_argument("--name", required=True, help="short name to use with other cdexp commands")
    p.add_argument("--snapshot", action="store_true", help="target is a disk: snapshot it first (writes to the project)")
    p.add_argument("--project", help="project ID (default: gcloud's)")
    p.add_argument("--zone", help="zone for the reader VM (default: the source disk's)")
    p.add_argument("--hours", type=float, default=None,
                   help="Google deletes a new reader VM after this many hours (default 8; 0.17-168); the disk "
                        "made from the snapshot then stays until `gcp close` or `gcp cleanup --yes`")
    p.add_argument("--spot", action="store_true",
                   help="use a Spot VM: 60-91%% cheaper, but Google may reclaim (delete) it at any time")
    p.add_argument("--new-reader", action="store_true",
                   help="start a new reader VM even if one this machine started is running in the zone")
    p.set_defaults(func=cmd_gcp_open)
    p = gcp_sub.add_parser("cleanup", help="list (and with --yes delete) reader disks left after Google deleted "
                                           "their reader at its time limit")
    p.add_argument("--project", help="project ID (default: gcloud's)")
    p.add_argument("--yes", action="store_true", help="delete them")
    p.set_defaults(func=cmd_gcp_cleanup)
    p = gcp_sub.add_parser("close", help="delete the reader VM and its disk (optionally a snapshot cdexp created)")
    p.add_argument("name", help="a name saved by `gcp open`")
    p.add_argument("--delete-snapshot", action="store_true",
                   help="also delete the snapshot (only one Cloud Disk Explorer took, labelled created-by=clouddiskexplorer)")
    p.set_defaults(func=cmd_gcp_close)
    p = gcp_sub.add_parser("preserve", help="make a snapshot of a saved snapshot in an evidence project, check it and "
                                            "write a chain-of-custody record")
    p.add_argument("name", help="a name saved by `gcp open`")
    p.add_argument("--to-project", required=True, metavar="PROJECT",
                   help="the evidence project to make the copy in (your sign-in needs to create disks and snapshots "
                        "there, and to use the source snapshot)")
    p.add_argument("--snapshot-name", metavar="NAME", help="the copy's name (default: cdexp-preserved-SNAPSHOT-TIME)")
    p.add_argument("--storage-location", metavar="LOCATION",
                   help="where Google stores the copy (a region or multi-region; default: Google's choice)")
    p.add_argument("--sha256", action="store_true",
                   help="also read the copy through a reader VM and hash it (costs VM time; closed afterwards)")
    p.add_argument("--compare", action="store_true",
                   help="read the source too (through NAME's reader) and require sampled ranges, volumes and the "
                        "two hashes to match")
    p.add_argument("--resume", action="store_true", help="verify a copy an earlier run made (same --snapshot-name; needs --compare: its provenance is gone)")
    p.add_argument("--custody-dir", metavar="DIR", help="where to save the chain-of-custody record "
                                                        "(default: the config folder's custody/)")
    p.add_argument("--seal", action="store_true", help="seal the custody record when done (cdexp seal; asks for the passphrase first)")
    p.add_argument("--timestamp", dest="seal_timestamp", action="store_true",
                   help="with --seal: a trusted timestamp (RFC 3161) from the service `seal tsa` named, in the seal")
    p.add_argument("--passphrase-stdin", action="store_true", help="with --seal: read the seal passphrase from standard input")
    p.set_defaults(func=cmd_gcp_preserve)
    from . import gui; gui.register(sub)  # noqa: E702
    return parser


def _slash_hint(path: str) -> str:
    """For a path typed the Windows way: image paths use '/'. Backslash is a legal name character on ext, XFS and
    others (and in names ntfs-3g made), so it is not translated, only pointed out."""
    if "\\" in path and "/" not in path:
        return f"; image paths use '/': try {_printable(path.replace(chr(92), '/'))}"
    return ""


def _utf8_redirected_output():
    """A redirected or piped stdout/stderr is written in the locale's character set, strict: on Windows the ANSI code page (cp1252), elsewhere that of
    LANG. It cannot encode most file names, so `cdexp ls x > list.txt` failed mid-listing. Write UTF-8 there, with LF line ends, as `-o` files are
    (`timeline > f` and `timeline -o f` give the same bytes). A Windows console is left alone: Python writes it with WriteConsoleW, which takes any
    name. A terminal elsewhere, and a stream whose character set PYTHONIOENCODING names, keep it; what it has no letter for is shown as \\uNNNN."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream is None or sys.platform == "win32" and stream.isatty():
                continue
            if sys.platform != "win32" and (stream.isatty() or os.environ.get("PYTHONIOENCODING")):
                stream.reconfigure(errors="backslashreplace")
                continue
            stream.reconfigure(encoding="utf-8", errors="backslashreplace", newline="\n")
        except (AttributeError, ValueError, OSError):
            pass   # not a TextIOWrapper (a test's capture, an embedding host's stream): leave it


def _reader_gone(exc: OSError) -> bool:
    """On Windows a write to a pipe whose reader has quit (`| more`, `| Select-Object -First 3`, `| head`) is not a
    BrokenPipeError: the C runtime gives EINVAL, which other faults give too. Only when stdout is a pipe that refuses
    even an empty write (ERROR_BROKEN_PIPE, ERROR_NO_DATA) is it that; stdout is then pointed at NUL, so what is
    still buffered does not fail again as Python exits. A failed write names no file and carries the C runtime's own
    words: an open that failed (`-o`), or an EINVAL cdexp raised itself, is never taken for it."""
    if (sys.platform != "win32" or exc.errno != errno.EINVAL or exc.filename is not None
            or exc.strerror != os.strerror(errno.EINVAL)):
        return False
    import ctypes
    import msvcrt
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    kernel32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                   ctypes.c_void_p]
    try:
        fd = sys.stdout.fileno()
        handle = msvcrt.get_osfhandle(fd)
    except (AttributeError, OSError, ValueError):
        return False
    written = wintypes.DWORD()
    if (kernel32.GetFileType(handle) != 3           # FILE_TYPE_PIPE
            or kernel32.WriteFile(handle, b"", 0, ctypes.byref(written), None)
            or ctypes.get_last_error() not in (109, 232)):
        return False
    _stdout_to_null()
    return True


def _stdout_to_null() -> None:
    """Point stdout at the null device, for what is still buffered for a reader that has gone."""
    null = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null, sys.stdout.fileno())
    os.close(null)


def _flush_stdout() -> bool:
    """Write out what is buffered while a failure can still be said and recorded. Left to Python's exit, a reader that
    had gone made status 120 and "Exception ignored", and a full disk under `> file` came after the examination record
    had said 0. A reader that has gone is no error here, and the command's own status stands: True, for the record to say it."""
    if sys.stdout is None or sys.stdout.closed:
        return False
    try:
        sys.stdout.flush()
    except BrokenPipeError:
        _stdout_to_null()
        return True
    except OSError as exc:
        if not _reader_gone(exc):
            raise
        return True
    return False


def _warn_not_pinned(prog: str) -> None:
    """A source with no strong version marker: said last, where it is seen, whatever the command printed."""
    from .blob import not_pinned_lines

    for line in not_pinned_lines():
        print(f"{prog}: warning: the source {_printable(line)}", file=sys.stderr)


def _warn_second_tables(prog: str, before: int) -> None:
    """Parts of a VMDK's map that were damaged, and read from the copy that the image keeps."""
    from .vmdk import MAX_MENDED, SECOND

    if count := SECOND.count - before:
        print(f"{prog}: warning: {count}{' or more' if count >= MAX_MENDED else ''} damaged sector(s) of a VMDK's grain directory or tables were read from the image's "
              "second copy: other programs can show other contents there. check-disk compares the two copies", file=sys.stderr)


def _warn_failed_reads(prog: str, before: int, run: account.Account, no_output: bool = False) -> None:
    """A read that failed after every retry (a server error, a lost connection) leaves out what it held; the command
    names that in its own messages, among others, so say it last, where it is seen."""
    from .blob import FAILED_REQUESTS

    failed = FAILED_REQUESTS.count - before
    if said := run.note(failed=no_output):
        print(f"{prog}: warning: {said}", file=sys.stderr)
    elif failed:            # a request that was no read of the disk (is there another part of the set?)
        print(f"{prog}: warning: {failed} read(s) from the disk's source failed after every retry: "
              "what they held is missing from this output (the messages above name it); run it again",
              file=sys.stderr)


def _command_parser(parser, args):
    """The (sub)parser that parsed this command: `case open` is `case`'s own `open`."""
    while True:
        subs = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
        if not subs or getattr(args, subs[0].dest, None) not in subs[0].choices:
            return parser
        parser = subs[0].choices[getattr(args, subs[0].dest)]


def take_left_over_positionals(parser, args, extras: list[str], unset: set | None = None) -> bool:
    """Before Python 3.12, argparse fills a command's optional positionals (`nargs="?"` or `"*"`: the PATH of `ls`, the
    PATHs of `evtx`, the zone of `zone`) as soon as it has the DISK before them, with nothing, so values written after
    options (`cdexp ls web01 -v 1 /Windows`, `cdexp evtx web01 --id 1 /a.evtx /b.evtx`) are left over. Give them, in
    order, to those still at their defaults; none may be an option. True if every one was taken (Python 3.12 and later
    parse these themselves, and leave nothing over)."""
    if any(extra.startswith("-") for extra in extras):
        return False
    left = list(extras)
    taking = []
    for action in _command_parser(parser, args)._actions:
        if action.option_strings or action.nargs not in ("?", "*") or not left:
            continue
        value = getattr(args, action.dest, None)
        if action.nargs == "*" and value in ([], action.default):
            taking.append((action.dest, left))
            left = []
        elif action.nargs == "?" and (action.dest in unset if unset is not None else value == action.default):
            # (unset: those not written, told apart by _Parser.parse_args even where a written value is the default)
            taking.append((action.dest, left.pop(0)))
    if left:
        return False
    for dest, value in taking:
        setattr(args, dest, value)
    return True


def main(argv=None, prog: str = "cdexp"):
    _utf8_redirected_output()
    # Caches, indexes, audit logs, keys and extracted evidence are private to this user (on Windows: the folders'
    # access lists, which their files inherit, and each exported file's own; see cdexp/private.py).
    os.umask(0o077)
    migrate_legacy_dirs()   # before the folders are made below: it moves the old ones only where none is yet
    if sys.platform == "win32":
        for folder in (CACHE, CONFIG):
            if not private.keep_private(folder):
                log(f"warning: {folder} cannot be made private to this user (a volume without access lists, such as "
                    "FAT or exFAT?): nothing private (saved disks, keys, records) is saved there; keep it on NTFS")
    _route_library_output()
    parser = build_parser(prog)
    args = parser.parse_args(argv)
    from . import blob
    from .blob import FAILED_REQUESTS

    failed_before = FAILED_REQUESTS.count
    from .vmdk import SECOND

    second_before = SECOND.count
    run = account.Account()                 # of what the disk's source does not give this command
    run.log = log
    blob.NOT_PINNED.clear()
    if getattr(args, "strict_source", False):
        os.environ["CDEXP_STRICT_SOURCE"] = "1"
    if getattr(args, "reuse_unversioned", False):
        os.environ["CDEXP_REUSE_UNVERSIONED"] = "1"
    from . import case

    files.EXPORTED.clear()
    files.NOT_WHOLE.clear()
    OPENED.clear()
    open_before = {id(thing) for thing in LEFT_OPEN}   # a caller's own, opened before: not this command's
    cut = False                            # the program its output went to closed it before the end (`| head`)
    no_output = False                      # it failed, with an error of its own to say why
    status, start_seq = 2, None            # the examination record's (case.py): changed below as it ends
    if args.command != "case":            # `case` commands write their own lines
        started, start_seq = case.record_start(CONFIG, args, log)
    else:
        started = case._now()
    try:
        with account.use(run), account.asked_by(account.Asker(log=log)), \
                contextlib.nullcontext() if args.command == "gui" else awake.held():        # the GUI's jobs hold it, one by one
            returned = args.func(args)
        # a command's own exit status where it gives one: doctor's 1 when a required library is missing was dropped
        # here, so a script checking `cdexp doctor` always saw 0 (the engineering review's D-701)
        returned = returned if isinstance(returned, int) and not isinstance(returned, bool) else 0
        cut = _flush_stdout()   # before the status is set: output that cannot be written is not a command's success
        status = returned or (account.EXIT_STATUS if run.short else 0)
    except KeyboardInterrupt:
        status = 130
        sys.exit(130)
    except BrokenPipeError:
        status, cut = 0, True
        try:
            _flush_stdout()     # what print() had buffered would fail again as Python exits
        except OSError:
            pass                # not stdout's pipe that broke, and stdout fails in another way: as before
        sys.exit(0)
    except SystemExit as exc:
        status = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        # Error messages quote the evidence (names, volume labels, header strings in a library's error) and
        # can quote a URL with its SAS or reader token (a differencing VHD's parent): Python would print
        # them raw. Escape and scrub them like the generic handler below.
        if isinstance(exc.code, str):
            no_output = True
            raise SystemExit(_printable(scrub(exc.code))) from None
        raise
    except Exception as exc:
        if isinstance(exc, OSError) and _reader_gone(exc):
            status, cut = 0, True
            sys.exit(0)
        no_output = True
        # Never print a raw traceback by default: exception text can carry SAS URLs or evidence data.
        if os.environ.get("CDEXP_DEBUG"):
            import traceback

            print(_terminal(scrub("".join(traceback.format_exc()))), file=sys.stderr)
        source = getattr(exc, "source", None) if isinstance(exc, RemoteError) else None   # host and file name only
        print(f"{prog}: error: {_printable(scrub(f'{type(exc).__name__}: {exc}'))}"
              + (f" ({_printable(scrub(source))})" if source else ""), file=sys.stderr)
        print("(set CDEXP_DEBUG=1 for details)", file=sys.stderr)
        sys.exit(2)
    finally:
        # A command that stops on an error (SystemExit) leaves its Session and disks to the process's exit; called
        # in-process (the tests, a script), the disk and index files stayed open until garbage collection, and on
        # Windows an open file cannot be deleted.
        for thing in [t for t in LEFT_OPEN if id(t) not in open_before]:
            LEFT_OPEN.discard(thing)
            try:
                thing.close()
            except Exception as exc:        # said, not passed over
                log(f"warning: closing a {type(thing).__name__} the command opened: {type(exc).__name__}: {exc}")
        _warn_not_pinned(prog)
        _warn_second_tables(prog, second_before)
        asked = run.asked.summary(run)
        if asked and asked["changed"]:
            print(f"{prog}: warning: {sourcereads.CHANGED}", file=sys.stderr)
        _warn_failed_reads(prog, failed_before, run, no_output)     # last: what is missing from this output is said last of all
        if args.command != "case":            # `case` commands write their own lines
            exports = [case.manifest_summary(Path(p), n, files.NOT_WHOLE.get(p, 0)) for p, n in files.EXPORTED.items()]
            case.record_command(CONFIG, args, started, status, exports, log, start_seq=start_seq, output_cut=cut,
                                source_reads=asked)
    if status:
        sys.exit(status)


def launcher():
    """`CloudDiskExplorer`: the full-name command. With no arguments it opens the GUI; otherwise it is `cdexp`."""
    main(sys.argv[1:] or ["gui"], prog="CloudDiskExplorer")


if __name__ == "__main__":
    main()
