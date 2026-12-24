"""Analyses over a disk whose source does not answer for one read: what rests on that read is the source's error or said
to be missing, never "there is none", a sound disk or a difference that is not there. Each command is run with one of
its reads failing, in turn (all of them, or as many as given, spread over the run)."""

import csv
import errno
import gzip
import importlib
import io
import lzma
import random
import tarfile
import zipfile
from pathlib import Path

import fixturecopy
import pytest

from cdexp import blob, cli, unread

FIX = Path(__file__).parent / "fixtures"
GONE = "Stale file handle"


class Reads:
    """The reads of local images: counted, and the `fail`th gets no answer from its share (which is there still)."""

    def __init__(self, monkeypatch):
        self.count, self.fail = 0, None
        real, reads = blob.LocalDisk._given, self

        def given(disk, read, *args):
            reads.count += 1
            if reads.count != reads.fail:
                return real(disk, read, *args)

            def failing(*_args):
                raise OSError(errno.ESTALE, GONE)
            return real(disk, failing, *args)
        monkeypatch.setattr(blob.LocalDisk, "_given", given)
        monkeypatch.setattr(blob.LocalDisk, "answers", lambda disk: True)

    def run(self, capsys, *args, fail=None):
        """(status, stdout, stderr) of a command."""
        self.count, self.fail, status = 0, fail, 0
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
    for n, (status, out, err) in reads.each(capsys, "diff", tmp_path / "a.tar", tmp_path / "b.tar", "--hash"):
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
            missing = [line for line in out.splitlines()[2:] if line not in reads.whole]
            assert len(missing) == 1 and missing[0].startswith("[not read]") and "1 not read" in out, (n, out, err)
            goes_on.add(len(out.splitlines()))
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
