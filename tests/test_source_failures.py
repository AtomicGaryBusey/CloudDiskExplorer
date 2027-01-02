"""Analyses over a disk whose source does not answer for one read: what rests on that read is the source's error or said
to be missing, never "there is none", a sound disk or a difference that is not there. Each command is run with one of
its reads failing, in turn (all of them, or as many as given, spread over the run)."""

import csv
import errno
import gzip
import hashlib
import importlib
import io
import lzma
import plistlib
import random
import shutil
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path

import fixturecopy
import pytest

from cdexp import blob, cli, unread

FIX = Path(__file__).parent / "fixtures"
GONE = "Stale file handle"


class Reads:
    """The reads of local images: counted, and the `fail`th gets no answer from its share (which is there still); with
    `stays`, no later read of that place gets one either."""

    def __init__(self, monkeypatch):
        self.count, self.fail, self.stays, self.place = 0, None, False, None
        real, reads = blob.LocalDisk._given, self

        def given(disk, read, *args):
            reads.count += 1
            at = disk.tell()
            if reads.count == reads.fail and reads.stays:
                reads.place = disk.name, at
            size = args[0] if args and isinstance(args[0], int) else len(args[0]) if args else -1
            again = reads.place is not None and disk.name == reads.place[0] and \
                at <= reads.place[1] and (size < 0 or reads.place[1] < at + size)
            if reads.count != reads.fail and not again:
                return real(disk, read, *args)

            def failing(*_args):
                raise OSError(errno.ESTALE, GONE)
            return real(disk, failing, *args)
        monkeypatch.setattr(blob.LocalDisk, "_given", given)
        monkeypatch.setattr(blob.LocalDisk, "answers", lambda disk: True)

    def run(self, capsys, *args, fail=None, stays=False):
        """(status, stdout, stderr) of a command."""
        self.count, self.fail, self.stays, self.place, status = 0, fail, stays, None, 0
        capsys.readouterr()
        try:
            cli.main([str(a) for a in args])
        except SystemExit as exc:
            status = exc.code if isinstance(exc.code, int) or exc.code is None else 1
        said = capsys.readouterr()
        return status or 0, said.out, said.err

    def each(self, capsys, *args, most=60):
        """(the failing read, its outcome) for reads spread over the command, after a run in which all are answered."""
        self.run(capsys, *args)                 # builds the index
        status, out, err = self.run(capsys, *args)
        assert status == 0 and "INCOMPLETE" not in err
        self.whole, total = out, self.count
        assert total
        for n in sorted({1 + i * (total - 1) // max(1, min(most, total) - 1) for i in range(min(most, total))}):
            yield n, self.run(capsys, *args, fail=n)


@pytest.fixture
def reads(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return Reads(monkeypatch)


@pytest.fixture(scope="module")
def image(tmp_path_factory):
    """image(NAME): the fixture unpacked, once."""
    folder, made = tmp_path_factory.mktemp("images"), {}

    def unpack(name):
        if name not in made:
            made[name] = folder / name.rsplit(".", 1)[0]
            with (gzip if name.endswith(".gz") else lzma).open(FIX / name) as src, open(made[name], "wb") as dst:
                fixturecopy.copyfileobj(src, dst)
        return made[name]
    yield unpack
    fixturecopy.remove(folder, "images")


def ends_with_the_sources_error(reads, capsys, *args, most=60):
    """Every one of the command's reads is needed for its answer: without one there is no answer."""
    wrong = []
    for n, (status, out, err) in reads.each(capsys, *args, most=most):
        if status != 2 or GONE not in err or out:
            wrong.append((n, status, out[:200], err[-300:]))
    assert not wrong, f"{len(wrong)} of the failing reads: {wrong[:3]}"


# -- "there is none" -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", ["check-times", "check-volume"])
def test_a_check_with_a_read_in_vain_gives_no_verdict(reads, image, capsys, command):
    ends_with_the_sources_error(reads, capsys, command, image("timecheck.vhd.gz"))


def test_older_copies_that_were_not_read_are_not_left_out(reads, image, capsys):
    """A shadow copy that could not be opened, or whose journal could not be read, was passed over: one copy fewer."""
    ends_with_the_sources_error(reads, capsys, "check-times", image("history.vhd.gz"), "--history", most=40)


def test_the_metadata_log_is_whole_or_not_given(reads, image, capsys):
    """It ended at the first page that could not be read, as it does where an image is cut short."""
    ends_with_the_sources_error(reads, capsys, "mlog", image("refs-2019.vhd.xz"), most=12)


def rows_are_sound(reads, out, same):
    """Every row is one of the whole run's, or one whose first `same` cells are and which names the failure."""
    whole = reads.whole.splitlines()
    starts = {tuple(row.split(",")[:same]) for row in whole}
    return all(row in whole or GONE in row and tuple(row.split(",")[:same]) in starts for row in out.splitlines())


def test_chunk_stores_are_whole_or_not_given(reads, image, capsys):
    """A file left out of the count of who uses a stream makes that stream an orphan. What an orphan holds is another
    matter: its row says that it could not be read, and the others stand."""
    seen = set()
    for n, (status, out, err) in reads.each(capsys, "dedup", image("dedup-orphans-2022.vhd.xz"), most=40):
        assert status in (2, 3) and GONE in err + out, (n, status, err[-300:])
        assert rows_are_sound(reads, out, same=7), (n, out)
        seen.add(status)
    assert seen == {2, 3}


@pytest.mark.parametrize("name", ["timecheck.vhd.gz", "refs-2019.vhd.xz"])
def test_a_journal_not_read_is_not_no_journal(reads, image, capsys, name):
    for n, (status, out, err) in reads.each(capsys, "journal", image(name), "--format", "csv", most=25):
        assert status in (2, 3) and (GONE in err or "INCOMPLETE" in err), (n, status, err[-300:])
        assert "no change journal" not in err and "has no" not in err, (n, err[-300:])


def test_a_journals_folder_whose_record_was_not_read_is_said_to_be_so(reads, image, capsys):
    """ "<parent N-S>" says that the volume no longer places the folder, and an empty file_now that nothing is known."""
    said = set()
    for n, (status, out, err) in reads.each(capsys, "journal", image("timecheck.vhd.gz"), "--format", "csv", most=200):
        assert status in (2, 3)
        whole = {row["usn"]: row for row in csv.DictReader(io.StringIO(reads.whole))}
        for row in csv.DictReader(io.StringIO(out)) if status == 3 else ():
            for key, value in row.items():
                if value != whole[row["usn"]][key]:
                    assert "not read" in value or key == "path_now" and "not read" in row["file_now"], (n, key, row)
                    said.add(key)
    assert said >= {"path", "file_now"}


def test_index_slack_calls_nothing_deleted_whose_record_was_not_read(reads, image, capsys):
    seen = set()
    for n, (status, out, err) in reads.each(capsys, "index-slack", image("ntfs-slack.img.gz"), "--format", "csv"):
        assert status in (2, 3), n
        if status == 2:
            continue
        whole = {tuple(row[k] for k in ("path", "vcn", "offset")): row for row in csv.DictReader(io.StringIO(reads.whole))}
        rows = list(csv.DictReader(io.StringIO(out)))
        for row in rows:
            was = whole[tuple(row[k] for k in ("path", "vcn", "offset"))]
            if row != was:
                assert row == dict(was, status="not known (the file's record was not read)", now=""), (n, row)
                seen.add("record")
        if len(rows) < len(whole):
            assert "not scanned, as the disk's source did not answer: /" in err, (n, err)
            seen.add("directory")
    assert seen == {"record", "directory"}


def test_diff_does_not_call_a_file_unreadable_that_was_not_given(reads, capsys, tmp_path):
    for side in "ab":
        with tarfile.open(tmp_path / f"{side}.tar", "w") as tar:
            for name in ("one", "two"):
                info = tarfile.TarInfo(name)
                info.size = 100_000
                tar.addfile(info, io.BytesIO(bytes(100_000)))
    reads.run(capsys, "ls", tmp_path / "b.tar")
    seen = set()
    # every read in turn: few are of the files, and a sample of 60 missed one side's once opening an archive took more
    for n, (status, out, err) in reads.each(capsys, "diff", tmp_path / "a.tar", tmp_path / "b.tar", "--hash", most=10_000):
        assert status in (2, 3) and "unreadable" not in out and "not readable" not in out, (n, out)
        if status == 3:
            sides = [s for s in ("on side A", "on side B") if s in out]
            assert "contents not compared: not read: the disk's source did not answer on side" in out and len(sides) == 1
            seen.update(sides)
    assert len(seen) == 2


def test_a_file_that_may_be_an_archive_is_not_passed_over(reads, capsys, tmp_path):
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as made:
        made.writestr("one.txt", b"1" * 3000)
    with tarfile.open(tmp_path / "x.tar", "w") as tar:
        for name in ("d/a.zip", "d/b.zip"):
            info = tarfile.TarInfo(name)
            info.size = len(inner.getvalue())
            tar.addfile(info, io.BytesIO(inner.getvalue()))
    seen = set()
    for n, (status, out, err) in reads.each(capsys, "check-archive", tmp_path / "x.tar", "--path", "/d"):
        assert status in (2, 3), (n, status, out, err)
        assert "[bad]" not in out and (status == 2 or "[not read]" in out or "[unchecked]" in out), (n, out, err)
        seen.add(status)
    assert 2 in seen


@pytest.mark.parametrize("name", ["x.zip", "x.tar.gz", "x.tar.xz", "x.tar.bz2", "x.gz"])
def test_what_was_not_read_is_not_a_failed_checksum(reads, capsys, tmp_path, name):
    """ "bad" and exit status 1 say that the archive is damaged."""
    path, data = tmp_path / name, random.Random(1).randbytes(300_000)
    if name == "x.zip":
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as made:
            for n in range(3):
                made.writestr(f"{n}.bin", data)
    elif name == "x.gz":
        path.write_bytes(gzip.compress(data))
    else:
        with tarfile.open(path, "w:" + name.rsplit(".", 1)[1]) as tar:
            for n in range(3):
                info = tarfile.TarInfo(f"{n}.bin")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    goes_on = set()
    for n, (status, out, err) in reads.each(capsys, "check-archive", path, "--all", most=50):
        assert status in (2, 3) and "[bad]" not in out, (n, status, out, err)
        if status == 3:         # that member is not read; what is said of the others is what the whole run says
            missing = [line for line in out.splitlines()
                       if line not in reads.whole and not line.startswith("INCOMPLETE: ")][1:]     # (the counts first)
            assert len(missing) == 1 and missing[0].startswith("[not read]") and "1 not read" in out, (n, out, err)
            goes_on.add(len(out.splitlines()) - 1)
    assert name != "x.zip" or goes_on == {5}


QUESTIONS = ["ewf.is_ewf", "aff.is_aff", "aff4.is_aff4", "ad1.kind_of", "vhdset.is_vhd_set", "qcow.is_qcow", "vdi.is_vdi",
             "vhdx.is_vhdx", "vhd.sparse_type", "vmdk.is_sparse", "vmdk.snapshot_extent", "applesparse.is_sparse_image",
             "udif.is_udif", "floppy.open_container", "archive.recognize"]


@pytest.mark.parametrize("question", QUESTIONS)
@pytest.mark.parametrize("error", [OSError(errno.ESTALE, GONE), blob.RemoteError("HTTP 503")])
def test_what_an_image_is_is_not_no_without_an_answer(question, error):
    """An image whose first bytes were not given was opened as the raw disk it is not. Damage is no answer to wait for."""
    module, _, name = question.partition(".")
    ask = getattr(importlib.import_module(f"cdexp.{module}"), name)

    class Fails(io.BytesIO):
        size = 1 << 20

        def read(self, n=-1):
            unread.met(self.error)      # as every reader of a source does
            raise self.error
    fh = Fails(bytes(1 << 20))
    fh.error = OSError(errno.EIO, "Input/output error")
    assert not ask(fh)
    fh.error = error
    with pytest.raises(type(error)) as raised:
        ask(fh)
    assert raised.value is error


def test_an_archives_folders_are_counted_or_the_source_is_named(reads, capsys, tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "a.txt").write_bytes(b"a" * 5000)
    path = tmp_path / "x.tar"
    with tarfile.open(path, "w") as tar:
        tar.add(tmp_path / "in", "in")
    wrong = [(n, status, out, err) for n, (status, out, err) in reads.each(capsys, "check-archive", path)
             if not (status == 2 and GONE in err and not out or status == 3 and "[not read] /in/a.txt: the disk's" in out
                     and "INCOMPLETE: 1 file was not read because the source did not answer: /in/a.txt" in err)]
    assert not wrong, wrong[:3]


# -- what is looked up for a row -------------------------------------------------------------------------------------

def tree(path, contents):
    """A tar of {path: bytes}, which the commands read as a volume."""
    with tarfile.open(path, "w") as tar:
        for name, data in contents.items():
            info = tarfile.TarInfo(name.lstrip("/"))
            info.size, info.mtime = len(data), 1_460_000_000
            tar.addfile(info, io.BytesIO(data))
    return path


def differing(reads, capsys, *args, most=200):
    """(rows not in the whole run's, rows of it that are missing, stderr) of each failing read the command went on after.
    Every other one must have ended with the source's error."""
    for n, (status, out, err) in reads.each(capsys, *args, "--format", "csv", most=most):
        whole, rows = (list(csv.DictReader(io.StringIO(text))) for text in (reads.whole, out))
        assert status == 2 and GONE in err and all(row in whole for row in rows) or \
            status == 3 and "INCOMPLETE" in err, (n, status, out, err)
        if status == 3:
            yield [row for row in rows if row not in whole], [row for row in whole if row not in rows], err


UNREAD = "not read: the disk's source did not answer"


def test_a_grants_user_is_not_unknown_when_not_read(reads, capsys, tmp_path):
    from test_tcc import T, _database, tcc

    container = tcc.CONTAINERS + "ABEEC9EE-C04E-44C5-9578-89BF5A59D34E"
    path = tree(tmp_path / "mac.tar", {
        container + "/Data" + tcc.SUFFIX: _database(
            [("kTCCServiceCamera", "us.zoom.xos", 0, 2, 6, None, None, "UNUSED", T, T)]),
        container + "/.com.apple.containermanagerd.metadata.plist": plistlib.dumps({"MCMMetadataOwnership": {"uid": 501}}),
        "/private/var/db/dslocal/nodes/Default/users/carol.plist": plistlib.dumps({"name": ["carol"], "uid": ["501"]})})
    users = {row["user"] for rows, _, _ in differing(reads, capsys, "tcc", path) for row in rows}
    assert users == {UNREAD, f"uid 501 (its name {UNREAD})"}


def test_a_receipt_that_was_not_read_is_not_missing(reads, capsys, tmp_path):
    from test_installs import HISTORY, PARALLELS, _receipt, installs

    path = tree(tmp_path / "mac.tar", {installs.HISTORY: HISTORY, **{
        f"/private/var/db/receipts/{name}.plist": _receipt(name, "1", datetime(2026, 10, 20, 18, 26, 29), "x.pkg")
        for name in PARALLELS}})
    seen = set()
    for rows, _, err in differing(reads, capsys, "installs", path):
        for row in rows:
            if row["kind"] == "install":
                name = next(name for name in PARALLELS if f"/{name}.plist: {UNREAD}" in err)
                assert row["note"] == ("no receipt on this volume for com.example.removed (removed, forgotten with pkgutil "
                                       f"--forget, or on another volume); the receipt of {name} is there and was not read")
                seen.add(name)
    assert seen == set(PARALLELS)


def test_a_package_is_not_removed_because_dpkgs_status_was_not_read(reads, capsys, tmp_path):
    from test_packages import DPKG_LOG, STATUS, ZONE

    path = tree(tmp_path / "linux.tar", {"/var/lib/dpkg/status": STATUS, "/var/log/dpkg.log": DPKG_LOG,
                                         "/etc/timezone": ZONE})
    seen = set()
    for rows, missing, err in differing(reads, capsys, "packages", path):
        if f"/var/lib/dpkg/status: {UNREAD}" in err:
            assert rows and all(row["installed_now"] == "" for row in rows), rows
            seen.add("status")
        elif f"the volume's zone ({UNREAD}" in err:
            assert all(row["time"] == "" and row["time_local"] for row in rows)
            seen.add("zone")
        else:
            assert not rows, (rows, err)
    assert seen == {"status", "zone"}


def test_a_syslog_lines_year_says_what_it_rests_on_without_wtmp(reads, capsys, tmp_path):
    from test_textlogs import _wtmp_boot

    path = tree(tmp_path / "linux.tar", {
        "/var/log/syslog": b"Oct  5 11:05:47 web kernel: one\nOct  6 11:05:47 web kernel: two\n",
        "/var/log/wtmp": _wtmp_boot(1_444_043_000), "/etc/timezone": b"Europe/Berlin\n"})
    seen = set()
    for rows, _, err in differing(reads, capsys, "text-logs", path):
        for what in (f"/var/log/wtmp: {UNREAD}", f"in the volume's zone, {UNREAD}"):
            if what in err:
                seen.add(what)
        assert not rows or f"{UNREAD}" in err, (rows, err)
        assert "damaged" not in err
    assert len(seen) == 2


def test_a_file_that_may_be_a_document_or_an_image_is_named(reads, capsys, tmp_path):
    path = tree(tmp_path / "x.tar", {"/d/one": b"%PDF-1.4\n" + bytes(3000), "/d/two": b"\xff\xd8\xff\xe0" + bytes(3000)})
    for command, may_be in (("doc-meta", "documents"), ("exif", "images")):
        args = ["--by-content"] if command == "doc-meta" else []
        named = set()
        for _, _, err in differing(reads, capsys, command, path, "/d", *args):
            named |= {name for name in ("one", "two") if f"may be {may_be}: their first bytes were {UNREAD}: /d/{name}" in err}
        assert named == {"one", "two"}, command


def test_a_file_not_read_is_named_among_those_in_no_hash_set(reads, capsys, tmp_path):
    path = tree(tmp_path / "x.tar", {"/one": b"1" * 3000, "/two": b"2" * 3000})
    (tmp_path / "bad.txt").write_text(hashlib.md5(b"1" * 3000).hexdigest() + "\n", encoding="utf-8")
    named = {name for _, _, err in differing(reads, capsys, "hashset", path, "--known-bad", tmp_path / "bad.txt")
             for name in ("one", "two") if f"though counted among those in no set: /{name}" in err}
    assert named == {"one", "two"}


def test_the_disks_encryption_is_not_none_when_its_volumes_were_not_given(reads, image, capsys):
    said = 0
    for rows, missing, err in differing(reads, capsys, "crypto-inventory", image("ntfs-tricks.img.gz"), most=30):
        assert not rows and (UNREAD in err or "not read" in err), err
        said += f"whose encryption would be listed here: {UNREAD}" in err
    assert said


@pytest.mark.parametrize("command, name", [("xfs-log", "xfs-log-clean.img.xz"), ("xfs-deleted", "xfs-deleted.img.xz")])
def test_a_deleted_xfs_files_blocks_are_not_reused_because_the_free_space_was_not_given(reads, image, capsys, command, name):
    """Nor is the inode another file's now, or a folder's number another folder's: both are compared with the volume."""
    seen = set()
    # of xfs-deleted's 1,018 reads only 8, one after another, are of the free space: one in ten, tried, could miss them all
    for rows, _, err in differing(reads, capsys, command, image(name), most=200):
        for row in rows:
            unread_ones = {key for key, value in row.items() if UNREAD in (value or "")}
            assert unread_ones or "its blocks not read ([" in err or f"{UNREAD}, so the deleted names" in err or \
                row["note"].endswith("holds no extents, or was not read (the notes say of which allocation groups)"), (row, err)
            seen |= unread_ones
    assert "blocks_state" in seen and (command == "xfs-deleted" or "inode_now" in seen)


def test_a_messages_text_that_was_not_read_is_not_missing_from_the_volume(reads, capsys, tmp_path):
    from test_unifiedlog import _catalog, _chunkset, _firehose, _header, _uuidtext

    log = _header() + _catalog() + _chunkset(_firehose([(4, 0x10, 0x2, 0x100, 7, 24, bytes(4) + b"\0\1\0\4*\0\0\0")]))
    path = tree(tmp_path / "mac.tar", {
        "/private/var/db/diagnostics/Persist/0000000000000001.tracev3": log,
        "/private/var/db/uuidtext/D3/39377B2AD63AED8AF72A437F8C71FE": _uuidtext([(0x100, b"hello %d\0")])})
    notes = [err for rows, _, err in differing(reads, capsys, "unified-log", path) if rows]
    assert notes and "hello 42" in reads.whole
    for err in notes:
        assert f"1 uuidtext or dsc file(s) {UNREAD}: those messages have no text here" in err and "not on the volume" not in err


def test_a_captures_side_is_not_unknown_when_the_registry_was_not_read(reads, capsys, tmp_path, monkeypatch):
    from cdexp import winsys

    def gone(*_args):
        raise blob.RemoteError("HTTP 503")
    path = tree(tmp_path / "x.tar", {"/lo.pcap": (FIX / "pcap-loopback.pcap").read_bytes()})
    monkeypatch.setattr(winsys, "find_network", gone)
    _, out, _ = reads.run(capsys, "pcap", path, "--format", "csv")
    said = {(row["local_side"], row["local_from"]) for row in csv.DictReader(io.StringIO(out)) if row["kind"] == "flow"}
    assert said == {("", f"what this volume's Windows recorded of its own addresses: {UNREAD}")}


class Fails(io.BytesIO):
    """A file whose bytes from `start` on the source does not give, with `error`."""

    def __init__(self, data, start=0, error=None):
        super().__init__(data)
        self.start, self.error = start, error or blob.RemoteError("HTTP 503")

    def read(self, n=-1):
        if self.tell() + (n if n >= 0 else len(self.getvalue())) > self.start:
            raise self.error
        return super().read(n)

    def at(self, offset, length):
        self.seek(offset)
        return self.read(length)


def test_a_type_or_an_end_that_was_not_read_is_said(capsys):
    from cdexp import filetype, winsearch

    data = b"\x89PNG\r\n\x1a\n" + bytes(200_000)
    assert filetype.describe("a.jpg", Fails(data).at, len(data)) == {"file_type": UNREAD, "type_mismatch": None}
    assert filetype.end_check(Fails(data, start=100_000).at, len(data)) == f"not checked: its end {UNREAD}"
    damaged = OSError(errno.EIO, "Input/output error")
    assert filetype.describe("a.jpg", Fails(data, error=damaged).at, len(data))["file_type"] is None
    with pytest.raises(blob.RemoteError):
        winsearch.database_state(Fails(bytes(100)))
    assert winsearch.database_state(Fails(bytes(100), error=damaged)) is None


def test_free_space_that_was_not_read_is_not_called_free_or_used():
    from types import SimpleNamespace

    from cdexp import owner

    fs = SimpleNamespace(heap=0, cluster_size=512, is_free=lambda cluster: Fails(b"1").read(1))
    volume = SimpleNamespace(fs_type="exfat", fs=fs)
    assert owner._free_space(volume, 5000) == f"no indexed file's data is here; whether it is free space: {UNREAD}"


def test_a_links_target_that_was_not_read_is_said():
    from cdexp import archive

    made = io.BytesIO()
    with zipfile.ZipFile(made, "w") as out:
        link = zipfile.ZipInfo("link")
        link.create_system, link.external_attr = 3, 0o120777 << 16
        out.writestr(link, "to/there")
    found = archive.open_archive(io.BytesIO(made.getvalue()), "zip")
    (member,) = found.members()
    assert member.link == "to/there" and "note" not in member.info
    fh = Fails(made.getvalue(), start=1 << 30)
    found = archive.open_archive(fh, "zip")
    opened = found._open
    found._open = lambda *args, **kwargs: (setattr(fh, "start", 0), opened(*args, **kwargs))[1]
    (member,) = found.members()
    assert member.link is None and member.info["note"] == f"symlink target {UNREAD}; opening the member reads it"


# -- file systems whose readers made another error of it ----------------------------------------------------------------

TREES = [("squashfs-gzip.img.gz", "SquashFS"), ("hfs-finder.img.gz", "HFS+")]


@pytest.mark.parametrize("name", [name for name, _ in TREES])
def test_a_files_contents_are_the_sources_error_not_the_readers(reads, image, capsysbinary, monkeypatch, name):
    """libfshfs and the SquashFS reader made errors of their own of it, and a file was then "not in the tree"."""
    from cdexp import index

    monkeypatch.setattr(index, "DIR_RETRY_WAITS", ())
    path, tried = image(name), 0
    reads.run(capsysbinary, "index", path)
    listed = reads.run(capsysbinary, "find", path, "*", "--kind", "file")[1].decode().splitlines()
    for file in [line[line.index("/"):] for line in listed if "/" in line]:
        status, whole, _ = reads.run(capsysbinary, "cat", path, file)
        if status or not whole:
            continue
        tried += 1
        for n in range(1, reads.count + 1):
            status, out, err = reads.run(capsysbinary, "cat", path, file, fail=n)
            assert status == 2 and GONE.encode() in err and whole.startswith(out) or \
                not status and out == whole and b"INCOMPLETE" not in err, (file, n, status, err)
        if tried == 4:
            break
    assert tried


@pytest.mark.parametrize("name", [name for name, _ in TREES])
def test_a_listing_names_the_folder_the_source_did_not_give(reads, image, capsys, monkeypatch, name):
    """Never an entry of another kind, or one fewer without a word."""
    from cdexp import index

    monkeypatch.setattr(index, "DIR_RETRY_WAITS", ())
    path, short = image(name), 0
    reads.run(capsys, "index", path)
    total = reads.count
    whole = reads.run(capsys, "find", path, "*")[1].splitlines()
    for n in range(1, total + 1, max(1, total // 100)):
        # one read: what it was for is asked for again at the end of the build, and nothing is missing
        shutil.rmtree(cli.CACHE, ignore_errors=True)
        status, _, err = reads.run(capsys, "index", path, fail=n)
        assert status == 2 and GONE in err or \
            not status and reads.run(capsys, "find", path, "*")[1].splitlines() == whole, (n, status, err)
        shutil.rmtree(cli.CACHE, ignore_errors=True)        # or the whole index stays, and not the shorter one
        status, _, err = reads.run(capsys, "index", path, fail=n, stays=True)
        if status == 2:
            assert GONE in err, (n, err)
            continue
        ended, out, said = reads.run(capsys, "find", path, "*")
        rows = out.splitlines()
        assert not [row for row in rows if row not in whole], (n, rows)
        if len(rows) < len(whole):
            assert "could not be read" in said or "unreadable" in said, (n, said)
            assert ended == 3 and "Build the index again: cdexp index " in said, (n, said)     # and not damaged
            short += 1
    assert short


@pytest.mark.parametrize("name", [name for name, _ in TREES])
def test_a_walk_over_a_source_that_is_gone_waits_for_the_first_reads_only(image, monkeypatch, name):
    """It waited 25 s for every entry: the 69 of this HFS+ volume were half an hour."""
    from cdexp import apple, index, squashfs

    waits, count, real = [], [0], blob.LocalDisk._given
    monkeypatch.setattr(index.time, "sleep", waits.append)

    def walk(start):
        """The walk with the source gone from its `start`th read on: (how many were asked for, the folders it names)."""
        def given(disk, read, *args):
            count[0] += 1
            if count[0] < start:
                return real(disk, read, *args)
            exc = OSError(errno.ESTALE, GONE)
            unread.met(exc)
            raise exc
        monkeypatch.setattr(blob.LocalDisk, "_given", real)
        with blob.LocalDisk(str(image(name))) as fh:
            fs = (apple.HfsFS if name.startswith("hfs") else squashfs.SquashFsFS)(fh)
            count[0], waits[:] = 0, []
            monkeypatch.setattr(blob.LocalDisk, "_given", given)
            fs.entries()
            return count[0], fs.unreadable
    total, named = walk(1 << 30)
    assert total and not named
    for start in range(1, total + 1):
        asked, named = walk(start)
        # (twice: what libfshfs still has in memory is an answer, and the count begins again)
        assert named and len(waits) <= 2 * index.Retried.MAX_VAIN * len(index.DIR_RETRY_WAITS), (start, asked)


def test_reads_of_a_walk_are_tried_again_until_several_in_a_row_were_in_vain(monkeypatch):
    from cdexp import index

    monkeypatch.setattr(index.time, "sleep", lambda seconds: None)
    tried, asked = index.Retried(), []

    def read(answers):
        def once():
            asked.append(1)
            if not answers:
                exc = blob.RemoteError("HTTP 503")
                exc.retry = True
                raise exc
        asked.clear()
        try:
            tried(once)
        except blob.RemoteError:
            pass
        return len(asked)
    most = 1 + len(index.DIR_RETRY_WAITS)
    assert [read(answers) for answers in (0, 0, 1, 0, 0, 0, 0, 0, 1, 0)] == [most, most, 1, most, most, most, 1, 1, 1, most]


@pytest.mark.parametrize("kind", ["gz", "bz2", "xz"])
def test_a_seek_index_kept_from_a_run_with_a_read_in_vain_is_sound(reads, capsysbinary, monkeypatch, tmp_path, kind):
    """What is saved to make the next run faster is made as the file is read: never of what was not given."""
    from cdexp import index
    from cdexp.archive import stream

    monkeypatch.setattr(index, "DIR_RETRY_WAITS", ())
    for name in ("GZIP_INDEX_MIN", "BZIP2_INDEX_MIN", "XZ_INDEX_MIN"):
        monkeypatch.setattr(stream, name, 0)
    path = tmp_path / f"x.tar.{kind}"
    with tarfile.open(path, "w:" + kind) as tar:
        for n in range(3):
            data = random.Random(n).randbytes(400_000)
            info = tarfile.TarInfo(f"{n}.bin")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    _, whole, _ = reads.run(capsysbinary, "cat", path, "/2.bin")
    fresh = [reads.count]
    assert whole == random.Random(2).randbytes(400_000)
    for n in range(1, fresh[0] + 1, max(1, fresh[0] // 25)):
        shutil.rmtree(cli.CACHE)
        status, out, err = reads.run(capsysbinary, "cat", path, "/2.bin", fail=n)
        assert status and GONE.encode() in err or out == whole, (n, status, err)
        assert reads.run(capsysbinary, "cat", path, "/2.bin")[1] == whole, n        # with what that run kept
