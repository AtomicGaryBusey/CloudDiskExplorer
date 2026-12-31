"""cdexp/reproduce.py: the same build and images, the same output (standards item 8, ISO/IEC 27042 3.17, 3.18)."""

import copy
import json
import time

import pytest

from cdexp import cli, reproduce

FAST = ["ntfs-info", "ntfs-ls-default", "ntfs-timeline", "ntfs-cp", "fat-stat"]


def test_every_probe_reads_an_image_the_run_makes():
    ids = [p.id for p in reproduce.PROBES]
    assert len(ids) == len(set(ids))
    for probe in reproduce.PROBES:
        assert [a for a in probe.args if a in reproduce.IMAGES], probe.id
        for i, arg in enumerate(probe.args):
            if arg in ("-o", "--output"):
                assert probe.args[i + 1].startswith("out/"), probe.id       # outputs are collected from out/


@pytest.fixture(scope="module")
def two_runs(tmp_path_factory):
    """Two runs of the fast probes, the second in another time zone: what the examining machine's zone is must not
    change any output (FAT's local times included)."""
    temp = tmp_path_factory.mktemp("repro")
    first = reproduce.run(temp, FAST, log=lambda *_: None)
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("TZ", "Asia/Tokyo")
        second = reproduce.run(temp, FAST, log=lambda *_: None)
    assert not [p for p in temp.iterdir() if p.name.startswith("cdexp-reproduce-")]    # the work folder is removed
    return first, second


def test_two_runs_differ_only_in_when_they_ran(two_runs):
    first, second = two_runs
    assert second["platform"]["tz_env"] == "Asia/Tokyo" != first["platform"]["tz_env"]    # the probes' zone
    assert all(p["exit"] == 0 for p in first["probes"]) and first["images"] == second["images"]
    result = reproduce.compare([first, second], ["a", "b"])
    assert result["unexpected"] == 0 and result["same_build"] and not result["libraries_differ"]
    parts = {(d["probe"], d["part"]) for d in result["differences"] if d["part"] != "stderr"}   # stderr: elapsed times
    assert parts <= {("ntfs-timeline", "ntfs.body.provenance.json"), ("ntfs-cp", "ntfs-export/cdexp-manifest.csv")}
    assert all(d["expected"].startswith("only in ") for d in result["differences"])
    cp = next(p for p in first["probes"] if p["id"] == "ntfs-cp")
    # the work folder named WORK; the output column is in the machine's own form (compare masks its separators)
    assert "WORK/out/ntfs-export" in cp["file_text"]["ntfs-export/cdexp-manifest.csv"].replace("\\", "/")


def test_a_difference_in_the_evidence_is_not_expected(two_runs, tmp_path, capsys):
    first, _ = two_runs
    changed = copy.deepcopy(first)
    stat = next(p for p in changed["probes"] if p["id"] == "fat-stat")
    stat["stdout"] = stat["stdout"].replace("contiguous", "fragmented")
    stat["stdout_sha256"] = "0" * 64
    cp = next(p for p in changed["probes"] if p["id"] == "ntfs-cp")
    name = "ntfs-export/cdexp-manifest.csv"
    lines = cp["file_text"][name].splitlines()
    lines[1] = lines[1].replace(",0,", ",1,", 1)             # the deleted column of one row
    cp["file_text"][name] = "\n".join(lines) + "\n"
    cp["files"][name] = "f" * 64
    result = reproduce.compare([first, changed], ["a", "b"])
    unexpected = {(d["probe"], d["part"]) for d in result["differences"] if d["expected"] is None}
    assert unexpected == {("fat-stat", "stdout"), ("ntfs-cp", name)} and result["unexpected"] == 2
    assert any("fragmented" in line for d in result["differences"] for line in d["detail"])
    (tmp_path / "a.json").write_text(json.dumps(first), encoding="utf-8")
    (tmp_path / "b.json").write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(SystemExit, match="2 difference"):
        cli.main(["reproduce", "--compare", str(tmp_path / "a.json"), str(tmp_path / "b.json")])
    assert "NOT EXPECTED" in capsys.readouterr().out


def test_masks_cover_only_the_runs_own_fields():
    header = "source,volume,path,size,sha256,extracted_at,output\n"
    mac = header + "d,0,/a,1,aa,2026-01-01T00:00:00Z,WORK/out/x/a\n"
    win = header + "d,0,/a,1,aa,2026-01-02T00:00:00Z,WORK\\out\\x\\a\n"
    assert reproduce._masked("cdexp-manifest.csv", mac) == reproduce._masked("x/cdexp-manifest.csv", win)
    other = header + "d,0,/a,2,aa,2026-01-01T00:00:00Z,WORK/out/x/a\n"
    assert reproduce._masked("cdexp-manifest.csv", mac) != reproduce._masked("cdexp-manifest.csv", other)
    prov = {"output": "t.body", "written_at": "T1", "sha256": "aa", "build": {"version": "v", "libraries": {"x": "1"}}}
    later = dict(prov, written_at="T2", build={"version": "v", "libraries": {"x": "2"}})
    assert reproduce._masked("t.body.provenance.json", json.dumps(prov)) == \
        reproduce._masked("t.body.provenance.json", json.dumps(later))
    assert reproduce._masked("t.body.provenance.json", json.dumps(dict(prov, sha256="bb"))) != \
        reproduce._masked("t.body.provenance.json", json.dumps(prov))
    assert reproduce._masked("t.body", "anything") is None
    assert reproduce._masked_stream("copied 301 of 301 file(s), 2.5K in 0.1s; manifest") == \
        reproduce._masked_stream("copied 301 of 301 file(s), 2.5K in 0.0s; manifest")
    assert reproduce._masked_stream("copied 301 of 301") != reproduce._masked_stream("copied 300 of 301")
    assert reproduce._masked_stream("2.5K in 0.0s; manifest: out\\ext-export\\cdexp-manifest.csv") == \
        reproduce._masked_stream("2.5K in 0.1s; manifest: out/ext-export/cdexp-manifest.csv")    # Windows, macOS
    assert reproduce._masked_stream("found C:\\x") != reproduce._masked_stream("found C:/x")  # only that path


def test_the_command_refuses_what_does_not_fit(tmp_path):
    with pytest.raises(SystemExit, match="--output FILE"):
        cli.main(["reproduce"])
    with pytest.raises(SystemExit, match="two or more"):
        cli.main(["reproduce", "--compare", str(tmp_path / "a.json")])
    with pytest.raises(SystemExit, match="only the runs"):
        cli.main(["reproduce", "--compare", "a", "b", "--output", "c"])
    with pytest.raises(SystemExit, match="unknown probe"):
        cli.main(["reproduce", "--output", str(tmp_path / "x.json"), "--probe", "nope"])


def test_an_installed_cdexp_takes_the_images_from_a_folder_given(tmp_path):
    with pytest.raises(SystemExit, match="lacks"):
        cli.main(["reproduce", "--output", str(tmp_path / "x.json"), "--fixtures", str(tmp_path)])
    assert not (tmp_path / "x.json").exists()


def test_a_difference_past_the_cut_of_multibyte_output_is_not_expected():
    """The engineering review's D-213 (2026-12-15): a stream is kept to TEXT_CAP bytes, but a cut was judged by the
    kept text's characters, fewer than that in multi-byte output; two runs differing only past the cut had equal
    kept texts and the difference was taken as expected. Each run now records whether it cut a stream, by bytes."""
    def run(tail: bytes) -> dict:
        data = "€".encode() * 90_000 + tail              # 270,000 bytes, over the 256 KiB kept
        probe = {"id": "p", "args": [], "note": "", "exit": 0, "stdout_sha256": __import__("hashlib").sha256(
            data).hexdigest(), "stderr_sha256": "0" * 64, "stdout": reproduce._text(data), "stderr": "",
                 "stdout_cut": len(data) > reproduce.TEXT_CAP, "stderr_cut": False, "files": {}, "file_text": {}}
        return {"build": {"version": "x", "commit": "c", "libraries": {}}, "platform": {"system": "s", "python": "3",
                                                                                      "zone": "UTC"},
                "images": {}, "probes": [probe]}
    a, b = run(b"same"), run(b"DIFFERENT")
    assert a["probes"][0]["stdout"] == b["probes"][0]["stdout"]                   # the kept text is the same
    assert len(a["probes"][0]["stdout"]) < reproduce.TEXT_CAP                     # fewer characters than the cap
    result = reproduce.compare([a, b], ["a", "b"])
    assert result["unexpected"] == 1 and result["differences"][0]["part"] == "stdout"
    for r in (a, b):                    # a run saved before the field: judged possibly cut by its length
        del r["probes"][0]["stdout_cut"]
    assert reproduce.compare([a, b], ["a", "b"])["unexpected"] == 1


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="this platform cannot change a process's zone")
def test_the_offset_recorded_is_the_one_in_force(monkeypatch):
    """A run in December on a Mac in California recorded -7 hours: summer time's offset, all year round."""
    try:
        with monkeypatch.context() as m:
            m.setenv("TZ", "PST8PDT,M3.2.0,M11.1.0")
            time.tzset()
            january, july = 1767960000, 1783598400
            assert reproduce._utc_offset(january) == -8 * 3600
            assert reproduce._utc_offset(july) == -7 * 3600
            m.setattr(reproduce, "_utc_offset", lambda: 1234)
            assert reproduce._platform()["utc_offset_seconds"] == 1234
    finally:
        time.tzset()
