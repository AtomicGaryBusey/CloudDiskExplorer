"""Picture carving with PhotoRec (CGSecurity, GPL), an established carver a public tool-testing program has tested on its
graphic file carving images (the owner's decision, 2026-11-25: use a trusted carver rather than one of cdexp's own, so its
forensic efficacy rests on that record).

cdexp's part: it gives PhotoRec a disk's or a volume's bytes, read as cdexp reads them (any image format, a cloud
disk, a volume of a partitioned disk), runs it with no prompts for the types asked, then maps each carved file's
byte runs from PhotoRec's report.xml (DFXML) back to the disk's and the volume's offsets, hashes each file, and
writes the rows of cdexp-manifest.csv, so a carved file is an export like any other (case report certifies it).
What PhotoRec carves, and how well, is PhotoRec's: its version and command are in each row's notes and in the
provenance. A plain local raw image read whole is given to PhotoRec as it is; anything else is first written to a
temporary raw file in the output folder (sparse: blocks the image never stored are not written), deleted after."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import account, bulkhash, private
from .winpath import remove_tree

TYPES = ("jpg", "png", "gif", "bmp", "tif")      # PhotoRec's names for the picture types asked by default
NAME = re.compile(r"[ft]\d{7,}(?:_[A-Za-z0-9]+)*\.[A-Za-z0-9]{1,8}")   # PhotoRec's own output names
COLUMNS = ["file", "type", "size", "sha256", "md5", "sha1", "disk_runs", "volume_runs", "thumbnail", "output"]
PIECE = 4 << 20


class CarveError(Exception):
    pass


class NotInstalled(CarveError):
    """No PhotoRec is found."""


INSTALL = {"darwin": "On macOS: `brew install testdisk`.", "linux": "On Linux: install the package `testdisk`.",
           "win32": "On Windows: download it from https://www.cgsecurity.org/wiki/PhotoRec, and add its folder to the PATH."}


@dataclass
class Carved:
    name: str
    size: int
    runs: list[tuple[int, int]]             # (offset in PhotoRec's input, length)
    path: Path
    hashes: dict = field(default_factory=dict)


def photorec(path: str | None = None) -> str:
    from .winpath import program

    """The PhotoRec program: `path`, else CDEXP_PHOTOREC, else `photorec` on the PATH (TestDisk's Windows build names
    it `photorec_win.exe`)."""
    found = path or os.environ.get("CDEXP_PHOTOREC") or program("photorec") or program("photorec_win")
    if found:
        # The program itself, not a link to it: winget's install puts a symbolic link on the PATH
        # (WinGet\Links\photorec_win.exe), and started through it PhotoRec finds none of its DLLs, which Windows
        # looks for beside the link (STATUS_DLL_NOT_FOUND, no output; Windows 11 ARM64, 2026-12-04)
        found = os.path.realpath(found)
    if not found or not Path(found).is_file():
        raise NotInstalled("PhotoRec is not installed (it comes with TestDisk: https://www.cgsecurity.org/; on macOS "
                         "`brew install testdisk`), or give its path with --photorec")
    return found


def _environment() -> dict:
    """PhotoRec's environment. TestDisk's Windows build asks for administrator in its manifest, so a normal process
    could not start it (WinError 740); reading an image file needs no such right, and `RunAsInvoker` runs it as the
    examiner (seen on Windows 11 ARM64 with PhotoRec 7.3-WIP, 2026-12-02)."""
    if sys.platform != "win32":
        return dict(os.environ)
    return {**os.environ, "__COMPAT_LAYER": "RunAsInvoker"}


def version(program: str) -> str:
    """PhotoRec's version line, as `photorec /version` prints it."""
    done = subprocess.run([program, "/version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, check=False,
                          stdin=subprocess.DEVNULL, env=_environment())
    found = re.search(r"^Version:\s*(\S+)", done.stdout, re.MULTILINE)
    if not found:
        raise CarveError(f"{program} /version said no version: is it PhotoRec?")
    return found.group(1)


def command(program: str, image: Path, out: Path, types) -> list[str]:
    """PhotoRec with no prompts (/cmd): the whole input as one partition-less space, only `types` searched."""
    for t in types:
        if not re.fullmatch(r"[a-z0-9]{1,12}", t):
            raise CarveError(f"not a PhotoRec file type name: {t!r}")
    options = ["partition_none", "fileopt", "everything", "disable"]
    for t in types:
        options += [t, "enable"]
    return [program, "/log", "/d", str(out / "carved"), "/cmd", str(image), ",".join(options + ["search"])]


OUTPUT_KEPT = 64 << 10     # the end of PhotoRec's output kept, for a failure's message
POLL_SECONDS = 0.5
WATCH_SECONDS = 5           # how often the space left is looked at while PhotoRec runs: a monitored reserve, not a hard
                            # quota (a fast or concurrent writer can cross the floor between looks; Codex's staging
                            # review, 2026-12-16)


def run_photorec(argv: list[str], cwd: Path, stop, log, watch=None) -> tuple[int, str]:
    """PhotoRec run to its end, or stopped: (its exit status, the last OUTPUT_KEPT characters it printed). `stop` (a
    threading.Event, the GUI job's cancel request) is polled while it runs; when it is set, PhotoRec is terminated,
    then killed if it does not end, and reaped, and `log` is called, which ends the job as cancelled (Codex's carve
    review, C2: a blocking run could not be cancelled, and a cancelled job could finish as done)."""
    import collections
    import threading
    import time

    proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=_environment())
    kept: collections.deque = collections.deque()
    size = [0]

    def drain():            # its output read as it comes, only the end kept: never an unbounded buffer
        for chunk in iter(lambda: proc.stdout.read(4096), b""):
            kept.append(chunk)
            size[0] += len(chunk)
            while size[0] > OUTPUT_KEPT and len(kept) > 1:
                size[0] -= len(kept.popleft())
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    halted = None           # what `watch` said stopped it (the space left), if it did
    checked = 0.0
    try:
        while proc.poll() is None:
            if stop is not None and stop.is_set():
                break
            if watch is not None and time.monotonic() - checked >= WATCH_SECONDS:
                checked = time.monotonic()
                halted = watch()
                if halted:
                    break
            try:
                proc.wait(timeout=POLL_SECONDS)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        reader.join(timeout=10)
        proc.stdout.close()
    if stop is not None and stop.is_set():
        log("PhotoRec stopped: the carve was cancelled")     # the GUI's log ends a cancelled job here
        raise CarveError("cancelled while PhotoRec ran")
    if halted:
        raise CarveError(f"PhotoRec {halted}: the carve is incomplete, and nothing of it was copied out")
    # line ends as one: PhotoRec's output on Windows (and a stand-in's through a text-mode stdout) is CRLF, read here
    # as raw bytes (the Windows x64 session's run of the carve tests, 2026-12-16)
    return proc.returncode, b"".join(kept).decode("utf-8", "replace").replace("\r\n", "\n")


def report(folder: Path) -> list[Carved]:
    """The files PhotoRec carved into `folder`, from its report.xml (DFXML): each one's name, size and byte runs in
    PhotoRec's input. Names are PhotoRec's own (f0000001.jpg); a name of another form is refused, not used."""
    from defusedxml import (  # as cdexp parses all XML (no DTD, no entity)
        DefusedXmlException,
    )
    from defusedxml import ElementTree as ET

    path = folder / "report.xml"
    try:
        root = ET.fromstring(path.read_bytes())
    except (DefusedXmlException, ET.ParseError) as exc:
        raise CarveError(f"{path}: PhotoRec's report could not be read: {exc}") from None
    out = []
    for obj in root.iter():
        if obj.tag.rsplit("}", 1)[-1] != "fileobject":
            continue
        fields = {child.tag.rsplit("}", 1)[-1]: child for child in obj}
        name = (fields.get("filename").text or "").strip() if fields.get("filename") is not None else ""
        name = name.rsplit("/", 1)[-1]
        if not NAME.fullmatch(name):
            raise CarveError(f"{path}: a carved file named {name!r}, not as PhotoRec names them")
        size = int(fields["filesize"].text) if fields.get("filesize") is not None else 0
        runs, left = [], size
        for run in obj.iter():
            if run.tag.rsplit("}", 1)[-1] == "byte_run" and left > 0:
                n = min(int(run.get("len")), left)      # PhotoRec gives whole sectors: the file's own bytes only
                runs.append((int(run.get("img_offset")), n))
                left -= n
        out.append(Carved(name, size, runs, folder / name))
    named = {c.name for c in out}
    # A thumbnail PhotoRec found inside a carved JPEG (t0000001.jpg in f0000001.jpg) is written beside it but is
    # not in report.xml: listed with no runs of its own, as its parent's
    for path in sorted(folder.iterdir()):
        if path.name not in named and path.name.startswith("t") and NAME.fullmatch(path.name):
            out.append(Carved(path.name, path.stat().st_size, [], path))
    return out


def hash_file(path: Path) -> dict:
    md5, sha1, sha256, sha384 = bulkhash.md5(usedforsecurity=False), bulkhash.sha1(usedforsecurity=False), bulkhash.sha256(), bulkhash.sha384()
    with open(path, "rb") as fh:
        while block := fh.read(PIECE):
            for digest in (md5, sha1, sha256, sha384):
                digest.update(block)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(),
            "sha384": sha384.hexdigest()}


def write_raw(fh, size: int, target: Path, log, keep: list[tuple[int, int]] | None = None) -> None:
    """`size` bytes of `fh` into `target`, a new sparse file: a piece the image never stored, or all zeros, is
    skipped (a hole), so a large, mostly empty disk does not fill the output volume. With `keep` (sorted, disjoint
    (offset, length) ranges), only those bytes are copied and the rest left as holes, reading as zeros, at the same
    offsets: what is carved maps back as it is. Stops, deleting the file, before it would leave less than
    files.FREE_RESERVE free."""
    from . import files, private, sparse

    zero = bytes(PIECE)
    written = 0
    with os.fdopen(private.open_new(target, os.O_WRONLY | os.O_EXCL), "wb") as out:
        sparse.mark_sparse(out)
        try:
            for at, n in (_kept(keep, size) if keep is not None else
                          ((a, min(PIECE, size - a)) for a in range(0, size, PIECE))):
                out.seek(at)
                if not sparse.data_ranges(fh, at, n):
                    continue
                fh.seek(at)
                data = fh.read(n)
                if len(data) < n:
                    raise CarveError(f"short read at byte {at + len(data)} of {size}: the image ends early")
                if data == zero[:n]:
                    continue
                out.write(data)
                written += n
                if written % (256 << 20) < n:
                    free = files._free_space(out)
                    if free is not None and free < files.FREE_RESERVE:
                        raise CarveError(f"stopped after {written} bytes: only {free} bytes free where the copy "
                                         f"is written")
                    log(f"  copied {at + n >> 20} of {size >> 20} MiB for PhotoRec")
            sparse.set_size(out, size)
        except BaseException:
            out.close()
            target.unlink(missing_ok=True)
            raise


def _kept(keep, size):
    """(offset, length) pieces of at most PIECE bytes covering `keep`, within `size`."""
    for start, length in keep:
        end = min(start + length, size)
        while start < end:
            n = min(PIECE, end - start)
            yield start, n
            start += n


def free_ranges(session, notes: list) -> list[tuple[int, int]]:
    """The volume's free space as sorted (byte offset, length) ranges (freesearch.free_space, which free-search uses).
    A file system it does not read: CarveError."""
    from . import freesearch

    try:
        return freesearch.free_space(session.volume, notes)[0]
    except ValueError as exc:
        raise CarveError(f"--free-only: {exc}") from None


def given_as_it_is(disk, volume):
    """(the disk, whether PhotoRec is given its file itself). A plain local raw image read whole is; anything else is copied
    first. The GUI's reads go through a view of the disk, which says so: asked of its class, as a reader of a VHD, say, passes
    on what it does not know to its file, whose bytes are others."""
    from . import blob

    disk = disk.same_bytes_as if hasattr(type(disk), "same_bytes_as") else disk
    return disk, volume is None and isinstance(disk, blob.LocalDisk)


def staging_root(opts=None) -> Path:
    from . import cli

    return Path(getattr(opts, "staging", None) or Path(cli.CACHE) / "carve-staging")


def plan(disk, volume) -> dict:
    """What a carve of the disk, or of the volume, takes, told before it is started (the GUI's dialog; feature carve-plan):
    whether PhotoRec is found, how many bytes are copied to this computer first (a cloud disk's are downloaded), and the
    room for them. Nothing of the evidence is read and nothing is written. `free` is None where it cannot be read."""
    from . import files

    told: dict = {"photorec": None, "problem": None}
    try:
        told["photorec"] = version(photorec())
    except NotInstalled:        # without --photorec: a page has none
        told["problem"] = ("PhotoRec is not installed. It is a separate program, and comes with TestDisk "
                           f"(https://www.cgsecurity.org/). {INSTALL.get(sys.platform, '')} Then start cdexp again.").replace("  ", " ")
    except (CarveError, OSError, subprocess.SubprocessError) as exc:
        told["problem"] = str(exc) if isinstance(exc, CarveError) else f"PhotoRec is there, but does not run: {exc}"
    size = disk.size if volume is None else volume.size
    _, direct = given_as_it_is(disk, volume)
    folder = staging_root()
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    try:
        free = shutil.disk_usage(folder).free
    except OSError:
        free = None
    copied = 0 if direct else size
    return {**told, "size": size, "copied": copied, "needed": copied + files.FREE_RESERVE, "free": free, "types": list(TYPES)}


@account.analysis
def run(session, opts, log, out_dir: Path):
    """Carve the disk, or the volume given, with PhotoRec into out_dir; the rows of an ops.Result, and the
    carved files' rows appended to out_dir/cdexp-manifest.csv."""
    import datetime as dt
    import time

    from . import blob, cli, files, ops

    program = photorec(getattr(opts, "photorec", None))
    tool = f"PhotoRec {version(program)}"
    types = [t.strip().lower() for t in (getattr(opts, "types", None) or ",".join(TYPES)).split(",") if t.strip()]
    volume = session.volume if getattr(opts, "volume", None) is not None else None
    if volume is not None:
        fh, size, base = volume.fh, volume.size, volume.offset
        where = f"volume {volume.label}"
    else:
        fh, size, base = session.disk, session.disk.size, 0
        where = "the disk"
    free_only = bool(getattr(opts, "free_only", False))
    keep, free_notes = None, []
    if free_only:
        if volume is None:
            raise CarveError("--free-only needs a volume (-v): free space is a file system's")
        keep = free_ranges(session, free_notes)
        where += ", its free space only"
        log(f"{sum(n for _, n in keep) >> 20} MiB of free space in {len(keep)} runs, of {size >> 20} MiB")
    # With `anchor` (outdir.OutputDir: the folder a caller checked, held open; feature carve-output-identity) the
    # folder must be there already, the carved files are created and the manifest appended through it, and its path
    # must still name it before the copying out; should it not after, the files are in the held folder and that is said
    anchor = getattr(opts, "anchor", None)

    def recorded(target: Path) -> str:
        """What a row gives as `output`, as an export's does (gui/export.py): in a held folder the names below it, as
        the path may name something else by the time it is read."""
        return str(target) if anchor is None else target.relative_to(out_dir).as_posix()

    held = "" if anchor is None else (f"; {files.HELD_OUTPUT}, device {anchor.identity[0]} inode "
                                      f"{anchor.identity[1]}")

    def still_there():
        if anchor is None:
            return
        from . import outdir
        try:
            outdir.OutputDir(out_dir, anchor.identity).close()
        except outdir.Changed as exc:
            raise CarveError(f"the output folder changed: {exc}") from None
    # PhotoRec, its input copy and its output in a private staging folder cdexp makes and alone uses, never in the
    # output folder: a program given a path writes by path, so it is kept where no one else's path leads. Each carved
    # file is then hashed there and copied into the output folder, through the held folder where there is one, and
    # the copy checked against that hash; the staging folder, cdexp's own, is removed at the end (Codex's carve
    # review, C1: the owner chose this custody, 2026-12-15)
    disk, direct = given_as_it_is(session.disk, volume)
    root = staging_root(opts)
    private.make_dirs(root)
    # The folder and this job's own, each verified private before anything is put in them, else no carve: an existing
    # staging folder was used as it was (Codex's staging review, 2026-12-16, gap 1; fail closed). Its real path, from
    # the file system's root down, is checked too: no other account may replace or redirect any folder on the way, as
    # one owning (or allowed to delete-child in) a parent could swap the staging folder after it was checked (the
    # second-candidate review, 2026-12-17, gap 1). The resolved path is the one used from here on.
    from . import privateroot

    def private_or_refused(folder: Path, below: list[str]) -> None:
        problem = private.private_folder_problem(folder.joinpath(*below))
        if problem is None:
            try:
                privateroot.check(folder, below)
            except privateroot.NotPrivate as exc:
                problem = str(exc)
        if problem:
            raise CarveError(f"the staging folder is not private, so the carve is not made: {problem}. The staging folder is where cdexp keeps the copy "
                             "that it carves, in its cache: set CDEXP_CACHE to a folder that only your account can change, and start cdexp again")

    # the folders above it by their real path (macOS's /var is a link to /private/var), the staging folder itself as
    # it is, so one that is a link is refused, not followed
    root = root.parent.resolve() / root.name
    private_or_refused(root, [])
    staging = Path(tempfile.mkdtemp(prefix="cdexp-carve-", dir=root))
    try:
        private_or_refused(root, [staging.name])
        # the output folder made only once the carve may go ahead: a refused one left it there, empty (the Windows x64
        # session, 2026-12-17)
        if anchor is None:
            private.make_dirs(out_dir)
        still_there()
    except CarveError:
        remove_tree(staging)
        raise
    leftovers: list[str] = []
    failure: Exception | None = None
    started = time.perf_counter()
    try:
        # Free space known and enough for the copy before any of it is written, else no carve (C4: fail closed)
        needed = (0 if direct else size) + files.FREE_RESERVE
        try:
            free = shutil.disk_usage(staging).free
        except OSError as exc:
            raise CarveError(f"the free space where the carve is staged ({staging}) cannot be read: {exc}") from None
        if free < needed:
            raise CarveError(f"{free} bytes free where the carve is staged ({root}), {needed} needed: the copy of "
                             f"{where} and 1 GiB to spare (set the staging folder elsewhere with CDEXP_CACHE)")
        image = Path(disk.name) if direct else staging / "input.raw"
        if not direct:
            log(f"copying {where} ({size} bytes) to a private staging copy for PhotoRec")
            write_raw(fh, size, image, log, keep)

        def watch():            # PhotoRec's output bounded by the space left: stopped under 1 GiB free (C4)
            try:
                left = shutil.disk_usage(staging).free
            except OSError:
                left = None
            if left is None or left < files.FREE_RESERVE:
                return f"stopped: {'free space unknown' if left is None else f'only {left} bytes free'} where " \
                       f"PhotoRec writes"
            return None
        argv = command(program, image, staging, types)
        log(f"running {tool}: {' '.join(cli._printable(a) for a in argv)}")
        returncode, tail = run_photorec(argv, staging, getattr(opts, "stop", None), log, watch)
        if returncode != 0:
            raise CarveError(f"PhotoRec exited with status {returncode}: {cli._printable(tail[-500:])}")
        if not direct:
            image.unlink(missing_ok=True)       # before the files are copied out: its room is theirs
        made = sorted((p for p in staging.glob("carved.*") if p.is_dir()),
                      key=lambda p: int(p.name.split(".")[1]) if p.name.split(".")[1].isdigit() else 0)
        carved = [c for folder in made if (folder / "report.xml").is_file() for c in report(folder)]
        total = sum(c.path.stat().st_size for c in carved if c.path.is_file())
        try:
            room = shutil.disk_usage(out_dir).free
        except OSError as exc:
            raise CarveError(f"the free space in the output folder cannot be read: {exc}") from None
        if room < total + files.FREE_RESERVE:
            raise CarveError(f"{total} bytes carved, {room} free in the output folder: not copied (1 GiB kept free)")
        still_there()
        from .cli import _describe

        source = _describe(session.source)      # every URL in it without its query, a composite's too
        manifest, write_row = files.open_manifest(out_dir / "cdexp-manifest.csv", anchor=anchor,
                                                  sources=getattr(opts, "sources", None))
        rows = []
        try:
            for c in carved:
                if not c.path.is_file():
                    continue
                c.hashes = hash_file(c.path)
                parts = (c.path.parent.name, c.path.name)      # carved.N/NAME, as PhotoRec named them
                target = out_dir.joinpath(*parts)
                copy = bulkhash.sha256()
                writing = False
                if anchor is not None:
                    out = anchor.create(parts)
                else:
                    private.make_dirs(target.parent)
                    out = private.create(target)
                try:
                    with out, open(c.path, "rb") as src:
                        while chunk := src.read(PIECE):
                            copy.update(chunk)
                            out.write(chunk)
                    if copy.hexdigest() != c.hashes["sha256"]:
                        raise CarveError(f"{c.name} changed while it was copied from the staging folder")
                    disk_runs = ";".join(f"{base + o}+{n}" for o, n in c.runs) if base is not None and c.runs else None
                    volume_runs = ";".join(f"{o}+{n}" for o, n in c.runs) if volume is not None and c.runs else None
                    thumbnail = c.name.startswith("t")
                    note = (f"carved by {tool} from {where}" + (f", disk bytes {disk_runs}" if disk_runs else "")
                            + ("; a thumbnail embedded in the carved file f" + c.name[1:].split(".")[0]
                               if thumbnail else ""))
                    size_on_disk = c.path.stat().st_size
                    writing = True
                    write_row([source, volume.label if volume is not None else "", f"carved:{c.name}", size_on_disk,
                               c.hashes["md5"], c.hashes["sha1"], c.hashes["sha256"], "", "", "", "", "",
                               dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), recorded(target), "",
                               "carve", note + held], sha384=c.hashes["sha384"])
                    opts.rows_written = getattr(opts, "rows_written", 0) + 1     # for the examination record
                    writing = False
                except BaseException as exc:
                    # the copy made, and not to be left in the output folder without its manifest row: removed
                    # through the held folder where there is one (Codex's staging review, 2026-12-16, gap 2), its
                    # size and its row written inside this too (the second-candidate review, 2026-12-17, gap 2)
                    if anchor is not None:
                        anchor.remove(parts)
                    else:
                        target.unlink(missing_ok=True)
                    if writing and isinstance(exc, Exception):
                        raise CarveError(f"the manifest's row for {c.name} could not be written ({exc}): its copy is "
                                         f"removed, and the manifest's last line may be that row cut short; the rows "
                                         f"before it, and their files, are whole") from None
                    raise
                rows.append({"file": c.name, "type": c.name.rsplit(".", 1)[-1].lower(), "size": size_on_disk,
                             "sha256": c.hashes["sha256"], "md5": c.hashes["md5"], "sha1": c.hashes["sha1"],
                             "disk_runs": disk_runs, "volume_runs": volume_runs, "thumbnail": thumbnail,
                             "output": recorded(target)})
        finally:
            manifest.close()
    except Exception as exc:
        failure = exc
        raise
    finally:
        # cdexp's own folder, made above: nothing else is in it. What will not go is said, not dropped: a raw copy of
        # the input may be among it (Codex's staging review, 2026-12-16, gap 3)
        left = remove_tree(staging)
        if left:
            # the alert first, fixed and short, then the paths, which can run to hundreds of characters: a case record
            # keeps a job message's first 500 (Codex's review of a9fd9430)
            said = (f"a copy of the input may be left: the staging folder was not wholly removed (delete it by hand): "
                    f"{staging} ({len(left)} left, among them {left[0]})")
            log(f"warning: {said}")
            leftovers.extend(left)
            if failure is not None:
                # the carve failing too: its error carries the warning, which a GUI job's final message (its error)
                # replaced, so the job ended saying nothing of the copy left behind (Codex's third-candidate
                # review, 2026-12-17)
                # the warning first: a case record keeps the first 500 characters of a job's message, and PhotoRec's own
                # output in the error could push it past them (Codex's review of 3e9b87e6)
                error = CarveError(f"{said}; and the carve failed: {failure}")
                error.cdexp_whole = True        # said as it is, whatever failed
                raise error from None
    result = ops.Result("carve", [(c, c.replace("_", " ")) for c in COLUMNS], [], {},
                        {"carved": len(rows), "thumbnails": sum(r["thumbnail"] for r in rows), "tool": tool,
                         "command": argv, "input": where, "bytes": size,
                         **({"free_bytes": sum(n for _, n in keep), "free_runs": len(keep)} if keep is not None
                            else {}),
                         "seconds": round(time.perf_counter() - started, 1)})
    result.rows = iter(rows)

    def as_csv(rows, _summary):
        yield ops._csv_line(COLUMNS)
        for r in rows:
            yield ops._csv_line([r[c] if r[c] is not None else "" for c in COLUMNS])

    result.renderers = {"csv": as_csv, "json": ops._jsonl}
    result.notes.append(f"{len(rows)} file(s) carved by {tool} from {where} into {out_dir} (manifest: "
                        f"cdexp-manifest.csv); the carving is PhotoRec's: a file it finds is what its signatures and "
                        f"rules make of the bytes, as a public tool-testing program has measured on graphic carving images. Files "
                        f"not starting on a sector boundary are not found, and fragments out of order are joined "
                        f"wrongly or not at all (docs: carve)")
    if rows:
        result.notes.append("a carved file has no name, folder or times of its own: its name here is PhotoRec's, made from where it was "
                            "found")
    if keep is not None:
        result.notes.append(f"--free-only: PhotoRec read the volume with only its {len(keep)} free run(s) "
                            f"({sum(n for _, n in keep)} bytes) copied and the allocated space as zeros, at the same "
                            f"offsets: a carved file's runs are the volume's; one that ran on into allocated space "
                            f"has zeros there, not the allocated file's bytes")
        result.notes.extend(free_notes)
    if anchor is not None:
        result.notes.append(f"the output names are below the output folder held open (device {anchor.identity[0]}, "
                            f"inode {anchor.identity[1]})")
        if not anchor.names_it():
            result.notes.insert(0, f"THE PATH {out_dir} NO LONGER NAMES THE OUTPUT FOLDER: the carved files are in the "
                                   f"folder that was checked (device {anchor.identity[0]}, inode {anchor.identity[1]}), "
                                   f"and where it is now is not known to cdexp")
    if leftovers:
        result.notes.append(f"the staging folder {staging} was not wholly removed: {len(leftovers)} path(s) left "
                            f"(among them {leftovers[0]}), which may hold a copy of the input: delete it by hand")
    return result
