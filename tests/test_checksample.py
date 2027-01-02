"""check-image --sample and --resume (cdexp/imagesample.py): a share of the chunks' own checksums, never a
verification, and an interrupted run continued only on the same image. Damaged images are changed copies of the
fixtures of test_ewf.py, test_ex01.py and test_aff4.py."""

import hashlib
import json
import os
import shutil
import tarfile
import types
import zipfile
from pathlib import Path

import pytest

from cdexp import aff4, cli, imagesample, ops

from test_gui import env, server  # noqa: F401 (fixtures)
from test_ewf import ALL, EWF, _copy, _open, _patch

FIXTURES = Path(__file__).parent / "fixtures"
NOT_VERIFIED = "A SAMPLE, NOT A VERIFICATION"


def _picks(share, seed, eligible=45):
    count = imagesample.count_for(share, eligible)
    return [imagesample.pick(seed, j, count, eligible) for j in range(count)]


def _cli(capsys, *args):
    capsys.readouterr()
    cli.main(["check-image", *args, "--json"])
    return json.loads(capsys.readouterr().out)


def test_shares_and_choice():
    assert imagesample.parse_share("5%") == "5" and imagesample.parse_share(0.50) == "0.5"
    assert imagesample.parse_share("100.0") == "100" and imagesample.parse_share("1e1") == "10"
    for bad in ("0", "-1", "100.1", "nan", "inf", "", "all", True):
        with pytest.raises(ValueError):
            imagesample.parse_share(bad)
    assert imagesample.count_for("1", 45) == 1 and imagesample.count_for("20", 45) == 9
    assert imagesample.count_for("7", 100) == 7          # not 8, as binary 7 / 100 * 100 rounds up
    for eligible, count in ((45, 9), (45, 45), (1_000_003, 1000), (7, 1)):
        picks = [imagesample.pick(3, j, count, eligible) for j in range(count)]
        assert len(set(picks)) == count and picks == sorted(picks)                   # never twice
        assert all(j * eligible // count <= p < (j + 1) * eligible // count for j, p in enumerate(picks))  # spread
    # fixed for good: a run is repeated from its seed on any machine
    assert [imagesample.pick(7, j, 4, 1000) for j in range(4)] == _expected_picks()
    assert _picks("20", 7) != _picks("20", 8)


def _expected_picks():
    return [j * 250 + int.from_bytes(hashlib.sha256(f"7:{j}".encode()).digest()[:16], "big") % 250 for j in range(4)]


def test_a_sample_is_never_said_to_verify(env, capsys):
    for share, checked in (("20", 9), ("100", 45)):
        out = _cli(capsys, "--sample", share, str(EWF / "encase6-best.E01"))
        assert out["result"].startswith(NOT_VERIFIED) and "NOT verified" in out["result"]
        assert out["verified"] is False and out["chunks checked"] == checked and out["chunks in the image"] == 45
        assert f"{45 - checked} not checked" in out["result"]
        assert "md5" not in out and "md5 check" not in out and "sha1 check" not in out
        assert out["whole-image hash"].startswith("NOT verified (MD5 and SHA1)") and out["findings"] == []
    assert not list((cli.CACHE / "check-image").glob("*"))         # done: nothing left to resume


def test_the_seed_repeats_a_run(env, capsys, monkeypatch):
    read = []
    from cdexp.ewf import EwfDisk

    real = EwfDisk.chunk_data
    monkeypatch.setattr(EwfDisk, "chunk_data", lambda self, i: read.append(i) or real(self, i))
    image = cli.open_any(str(EWF / "encase6-best.E01"))
    try:
        opts = types.SimpleNamespace(sample="20", seed=None, resume=False, progress=None)
        read.clear()
        first = ops.run_check_image(image, opts, lambda m: None).summary
        taken = list(read)
        assert taken == _picks("20", first["seed"])
        read.clear()
        opts.seed = first["seed"]
        ops.run_check_image(image, opts, lambda m: None)
        assert read == taken
    finally:
        image.close()


def test_a_damaged_chunk_in_and_outside_the_sample(env, tmp_path, capsys):
    seed = 7
    picks = _picks("20", seed)
    inside, outside = picks[2], next(i for i in range(45) if i not in picks)
    for name, chunk in (("in", inside), ("out", outside)):
        folder = tmp_path / name
        folder.mkdir()
        _copy(folder, ALL["ftk-split"])
        disk = _open(ALL["ftk-split"], folder)
        c = disk.chunks[chunk]
        disk.close()
        _patch(folder / ALL["ftk-split"][c.segment], c.offset + 100, b"\xff\xfe")
    args = ["--sample", "20", "--seed", str(seed)]
    out = _cli(capsys, *args, str(tmp_path / "out" / "ftk-split.E01"))     # no error: the sample did not read it
    assert out["damage found"] is False and out["verified"] is False and out["findings"] == []
    assert "36 not checked" in out["result"]
    with pytest.raises(SystemExit, match="the sample found damage"):
        cli.main(["check-image", *args, "--json", str(tmp_path / "in" / "ftk-split.E01")])
    out = json.loads(capsys.readouterr().out)
    (found,) = out["findings"]
    assert found["offset"] == inside * 32768 and found["what"].startswith("damaged chunk:")
    assert out["damaged chunks"] == 1 and out["damage found"] is True and out["verified"] is False


def _interrupt_after(monkeypatch, checks):
    """A sample stopped, as by Ctrl-C, after `checks` chunks; the chunks it checked."""
    real, seen = imagesample.EwfChunks.check, []

    def check(self, chunk):
        if len(seen) == checks:
            raise KeyboardInterrupt
        seen.append(chunk)
        return real(self, chunk)
    monkeypatch.setattr(imagesample.EwfChunks, "check", check)
    return seen, real


def _progress():
    (path,) = (cli.CACHE / "check-image").glob("*.json")
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_an_interrupted_run_continues(env, tmp_path, capsys, monkeypatch):
    folder = _copy(tmp_path, ALL["ftk-split"])
    image = str(folder / "ftk-split.E01")
    picks = _picks("50", 11)
    disk = _open(ALL["ftk-split"], folder)
    c = disk.chunks[picks[1]]
    disk.close()
    _patch(folder / ALL["ftk-split"][c.segment], c.offset + 100, b"\xff\xfe")     # damaged before the interruption
    seen, real = _interrupt_after(monkeypatch, 5)
    with pytest.raises((KeyboardInterrupt, SystemExit)):
        cli.main(["check-image", "--sample", "50", "--seed", "11", image])
    path, state = _progress()
    assert state["next"] == 5 and state["checked"] == 5 and state["damaged"] == 1 and seen == picks[:5]
    rest = []
    monkeypatch.setattr(imagesample.EwfChunks, "check", lambda self, i: rest.append(i) or real(self, i))
    capsys.readouterr()
    with pytest.raises(SystemExit, match="the sample found damage"):       # found in the run that was stopped
        cli.main(["check-image", "--sample", "50", "--resume", "--json", image])
    out = json.loads(capsys.readouterr().out)
    assert rest == picks[5:]                                              # only what was not read yet
    assert out["seed"] == 11 and out["chunks checked"] == len(picks) == 23 and out["damaged chunks"] == 1
    assert out["findings"][0]["offset"] == picks[1] * 32768
    assert out["checked in an earlier run"].startswith("5 of the sample") and out["verified"] is False
    assert not path.exists()


def test_a_changed_image_is_not_continued(env, tmp_path, capsys, monkeypatch):
    folder = _copy(tmp_path, ALL["ftk-split"])
    image = str(folder / "ftk-split.E01")
    _, real = _interrupt_after(monkeypatch, 3)
    with pytest.raises((KeyboardInterrupt, SystemExit)):
        cli.main(["check-image", "--sample", "50", image])
    monkeypatch.setattr(imagesample.EwfChunks, "check", real)
    path, state = _progress()
    with pytest.raises(SystemExit, match="of --sample 50"):
        cli.main(["check-image", "--sample", "40", "--resume", image])
    with pytest.raises(SystemExit, match="of --sample 50"):
        cli.main(["check-image", "--sample", "50", "--seed", str(state["seed"] + 1), "--resume", image])
    second = folder / "ftk-split.E02"                                  # the same size; its time moves
    _patch(second, second.stat().st_size - 100, b"\x5a")
    stat = second.stat()
    os.utime(second, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    with pytest.raises(SystemExit, match="not the one the progress was kept for.*files differ"):
        cli.main(["check-image", "--sample", "50", "--resume", image])
    assert json.loads(path.read_text(encoding="utf-8")) == state                        # kept, not overwritten by the refusal
    capsys.readouterr()


def test_another_image_at_the_same_name_is_not_continued(env, tmp_path, monkeypatch):
    image = tmp_path / "case.E01"
    shutil.copy(EWF / "encase6-best.E01", image)
    _, real = _interrupt_after(monkeypatch, 3)
    with pytest.raises((KeyboardInterrupt, SystemExit)):
        cli.main(["check-image", "--sample", "50", str(image)])
    monkeypatch.setattr(imagesample.EwfChunks, "check", real)
    shutil.copy(EWF / "linen6-4k.E01", image)
    with pytest.raises(SystemExit, match="not the one the progress was kept for"):
        cli.main(["check-image", "--sample", "50", "--resume", str(image)])


def test_an_unreadable_progress_file_and_the_options_without_sample(env, capsys):
    image = str(EWF / "encase6-best.E01")
    path = imagesample.progress_path(cli.CACHE, image)
    path.parent.mkdir(parents=True)
    for bad in ("{", "[]", '{"cdexp": 1}', '{"cdexp": 1, "image": {}, "share": "5", "seed": -1}'):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(SystemExit, match="progress file .* cannot be read"):
            cli.main(["check-image", "--sample", "5", "--resume", image])
    cli.main(["check-image", "--sample", "5", image])                   # without --resume: started again
    assert not path.exists()
    capsys.readouterr()
    cli.main(["check-image", "--sample", "5", "--resume", "--json", image])
    assert json.loads(capsys.readouterr().out)["notes"].startswith("no progress was kept")
    for args in (["--resume"], ["--seed", "3"]):
        with pytest.raises(SystemExit, match="go with --sample"):
            cli.main(["check-image", *args, image])


def test_a_renewed_url_finds_the_same_progress(tmp_path):
    one = imagesample.progress_path(tmp_path, "https://host/e/case.E01?sv=2024&se=1&sig=abc")
    assert one == imagesample.progress_path(tmp_path, "https://host/e/case.E01?sv=2025&se=2&sig=def")
    assert one != imagesample.progress_path(tmp_path, "https://host/e/case.E01?id=2&sig=abc")


def test_a_source_that_cannot_show_a_change_is_not_resumed(env):
    image = cli.open_any(str(EWF / "encase6-best.E01"))
    try:
        image.segments[0].version = "unversioned"      # as a remote source with no ETag
        opts = types.SimpleNamespace(sample="5", seed=None, resume=True, progress=cli.CACHE / "p.json")
        with pytest.raises(SystemExit, match="nothing shows whether this source has changed"):
            ops.run_check_image(image, opts, lambda m: None)
        opts.resume = False
        assert ops.run_check_image(image, opts, lambda m: None).summary["chunks checked"] == 3
        assert not opts.progress.exists()
    finally:
        image.close()


def test_ex01(env, tmp_path, capsys):
    with tarfile.open(FIXTURES / "ex01-sets.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    for name in ("deflate", "stored"):
        disk = cli.open_any(str(tmp_path / f"{name}.Ex01"))
        with_checksum = sum(1 for c in disk.chunks if c.pattern is None and (c.compressed or c.checksummed))
        total = len(disk.chunks)
        disk.close()
        out = _cli(capsys, "--sample", "100", str(tmp_path / f"{name}.Ex01"))
        assert out["chunks with a checksum of their own"] == with_checksum == out["chunks checked"] > 0
        assert out["chunks in the image"] == total and out["verified"] is False


def test_an_ex01_chunk_without_a_checksum_is_not_counted():
    class Chunk:
        def __init__(self, compressed, checksummed, pattern=None):
            self.compressed, self.checksummed, self.pattern = compressed, checksummed, pattern

    evidence = types.SimpleNamespace(md5="0" * 32, sha1=None)
    image = types.SimpleNamespace(evidence=evidence, chunks=[Chunk(True, False), Chunk(False, True), Chunk(False, False),
                                                             Chunk(False, False, b"x" * 8)])
    units = imagesample.EwfChunks(image)
    assert list(units.eligible) == [0, 1] and units.total == 4


def test_aff_and_an_aff4_without_block_hashes_are_refused(env, tmp_path):
    with tarfile.open(FIXTURES / "aff4-sets.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    with pytest.raises(SystemExit, match="stores no hash for each chunk"):
        cli.main(["check-image", "--sample", "5", str(tmp_path / "zlib.aff4")])
    with pytest.raises(SystemExit, match="AFF image only whole"):
        imagesample.chunks_of(types.SimpleNamespace(aff_evidence={}))


def test_aff4_block_hashes_are_sampled(env, tmp_path, capsys):
    with tarfile.open(FIXTURES / "aff4-sets.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    src = zipfile.ZipFile(tmp_path / "zlib.aff4")
    disk = aff4.Aff4Disk(open(tmp_path / "zlib.aff4", "rb"), "zlib")
    stream = next(s for s in disk._all_streams() if isinstance(s, aff4._ImageStream))
    total = -(-stream.size // stream.chunk)
    digests = [hashlib.md5(stream.chunk_data(n)).digest() for n in range(total)]
    disk.close()
    wrong = total // 2
    digests[wrong] = bytes(16)
    quoted = stream.urn.replace(":", "%3A").replace("/", "%2F")
    path = tmp_path / "hashed.aff4"
    with zipfile.ZipFile(path, "w") as out:
        for info in src.infolist():
            out.writestr(info.filename, src.read(info), compress_type=info.compress_type)
        for bevy in range(-(-total // stream.per_bevy)):
            out.writestr(f"{quoted}/{bevy:08d}.blockHash.md5",
                         b"".join(digests[bevy * stream.per_bevy:(bevy + 1) * stream.per_bevy]))
        out.comment = src.comment
    src.close()
    with pytest.raises(SystemExit, match="the sample found damage"):
        cli.main(["check-image", "--sample", "100", "--json", str(path)])
    out = json.loads(capsys.readouterr().out)
    assert out["chunks checked"] == total and out["damaged chunks"] == 1 and out["verified"] is False
    (found,) = out["findings"]
    assert found["what"].startswith(f"chunk {wrong} of stream") and found["offset"] is None


def test_the_gui_takes_the_same_options(server):
    server.json("POST", "/api/disks", {"name": "ev", "url": str(EWF / "ftk-split.E01")}, expect=201)
    for bad in ({"sample": "0"}, {"sample": True}, {"sample": "5", "seed": -1}, {"sample": "5", "resume": "yes"},
                {"resume": True}, {"seed": 3}):
        response, raw = server.request("POST", "/api/disks/ev/analysis/check-image", bad)
        assert response.status == 400, (bad, raw)
    job = server.json("POST", "/api/disks/ev/analysis/check-image", {"sample": 20, "seed": 7}, expect=202)["job"]
    job = server.wait_job(job["id"], timeout=60)
    assert job["status"] == "done", job["message"]
    summary = server.json("GET", f"/api/jobs/{job['id']}/result?offset=0&limit=10")["summary"]
    assert summary["result"].startswith(NOT_VERIFIED) and summary["verified"] is False and summary["seed"] == 7
    assert summary["chunks checked"] == 9
    ticket = server.json("POST", f"/api/jobs/{job['id']}/result-ticket", {"format": "txt"}, expect=201)["ticket"]
    _, raw = server.request("GET", f"/api/jobs/{job['id']}/result/download?ticket={ticket}", token=False)
    assert NOT_VERIFIED.encode() in raw and b"md5 check" not in raw


def test_progress_is_saved_as_it_goes_and_findings_are_bounded(env, tmp_path, capsys, monkeypatch):
    folder = _copy(tmp_path, ALL["ftk-split"])
    disk = _open(ALL["ftk-split"], folder)
    chunks = [disk.chunks[i] for i in (3, 4, 9)]
    disk.close()
    for c in chunks:
        _patch(folder / ALL["ftk-split"][c.segment], c.offset + 100, b"\xff\xfe")
    monkeypatch.setattr(imagesample, "SAVE_SECONDS", 0)          # a killed run loses no more than the last stretch
    monkeypatch.setattr(imagesample, "MAX_FINDINGS", 1)
    real, saved = imagesample.EwfChunks.check, []

    def check(self, chunk):
        saved.append(_progress()[1]["next"])
        return real(self, chunk)
    monkeypatch.setattr(imagesample.EwfChunks, "check", check)
    with pytest.raises(SystemExit, match="the sample found damage"):
        cli.main(["check-image", "--sample", "100", "--json", str(folder / "ftk-split.E01")])
    assert saved == list(range(45))
    out = json.loads(capsys.readouterr().out)
    assert out["damaged chunks"] == 3 and len(out["findings"]) == 2          # and no damaged chunk goes unsaid
    assert any(f["what"].startswith("2 more damaged chunk(s), not listed") for f in out["findings"])
