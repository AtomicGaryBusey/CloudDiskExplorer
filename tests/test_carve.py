"""cdexp carve (cdexp/carve.py): pictures carved by PhotoRec, an established carver NIST CFTT has tested (the owner's
decision, 2026-11-25). PhotoRec is installed apart: these tests skip without it. What is cdexp's own is checked
here: the input PhotoRec is given, each carved file's byte runs mapped back to the disk and the volume, the hashes
and the manifest rows. How well PhotoRec carves is checked against CFReDS' graphic carving images, when
CDEXP_CARVING_IMAGES names the folder holding them (test_published_graphic_carving_images)."""

import csv
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import types
from pathlib import Path

import pictures
import pytest

from cdexp import carve, cli, validation, winpath

# as cdexp finds it (carve.photorec): CDEXP_PHOTOREC, `photorec`, or `photorec_win` (TestDisk's Windows build; with
# only `photorec` looked for here, every PhotoRec test skipped on Windows with it installed, 2026-12-03)
PHOTOREC = os.environ.get("CDEXP_PHOTOREC") or shutil.which("photorec") or shutil.which("photorec_win")
needs_photorec = pytest.mark.skipif(not PHOTOREC, reason="PhotoRec is not installed (TestDisk: brew install testdisk, "
                                                         "apt install testdisk, winget install CGSecurity.TestDisk)")
SECTOR = 512


def _pictures() -> dict[str, bytes]:
    """Three small pictures: a PNG, a JPEG and a BMP, of noise so no two compress alike."""
    noise = [bytes((i * 37 + n * 101) % 251 for i in range(64 * 48 * 3)) for n in (0, 2)]
    return {"a.png": pictures.png(64, 48, noise[0]), "b.jpg": pictures.jpeg(), "c.bmp": pictures.bmp(64, 48, noise[1])}


def _laid_out(pictures: dict[str, bytes], gap: int = 3) -> tuple[bytearray, dict[str, int]]:
    """The pictures one after another, each from a sector boundary, `gap` sectors of other bytes between them."""
    data, at = bytearray(), {}
    for name, raw in pictures.items():
        data += b"\xa5" * (gap * SECTOR)
        at[name] = len(data)
        data += raw + bytes(-len(raw) % SECTOR)
    data += b"\xa5" * (gap * SECTOR)
    return data, at


def _rows(capsys):
    return list(csv.DictReader(io.StringIO(capsys.readouterr().out)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    return tmp_path


@needs_photorec
def test_a_raw_disk_is_carved_and_each_files_runs_are_its_bytes_on_the_disk(env, capsys):
    pictures = _pictures()
    data, at = _laid_out(pictures)
    image = env / "raw.img"
    image.write_bytes(bytes(data))
    cli.main(["carve", str(image), "--out", str(env / "out")])
    rows = _rows(capsys)
    by_hash = {hashlib.sha256(raw).hexdigest(): name for name, raw in pictures.items()}
    found = {by_hash[r["sha256"]]: r for r in rows if r["sha256"] in by_hash}
    assert set(found) == set(pictures), rows                          # each picture, byte for byte
    for name, row in found.items():
        runs = [tuple(map(int, x.split("+"))) for x in row["disk_runs"].split(";")]
        assert b"".join(data[o:o + n] for o, n in runs) == pictures[name] and runs[0][0] == at[name]
        assert Path(row["output"]).read_bytes() == pictures[name] and row["volume_runs"] == ""
    with open(env / "out" / "cdexp-manifest.csv", encoding="utf-8") as written:
        manifest = list(csv.DictReader(written))
    assert {m["sha256"] for m in manifest} == {r["sha256"] for r in rows}
    assert all(m["command"] == "carve" and m["path"].startswith("carved:") and "PhotoRec" in m["notes"]
               for m in manifest)
    assert not (env / "out" / ".cdexp-carve-input.raw").exists()       # a raw image is given to PhotoRec as it is


@needs_photorec
def test_the_manifest_of_a_carve_has_no_signature_of_a_source_made_of_several_urls(env, capsys, range_server):
    """The commit security review: only a source that began with http had its queries taken out, so parts:https://...?sig=
    wrote its signature into each row."""
    data, _ = _laid_out(_pictures())
    half, urls = len(data) // 1024 * 512, []
    for n, content in enumerate((data[:half], data[half:])):
        (env / f"{n}.raw").write_bytes(bytes(content))
        urls.append(range_server(env / f"{n}.raw"))
    cli.main(["carve", "parts:" + "+".join(urls), "--out", str(env / "out")])
    assert _rows(capsys)
    manifest = (env / "out" / "cdexp-manifest.csv").read_text(encoding="utf-8")
    assert "parts:http://127.0.0.1" in manifest and "SECRET" not in manifest


@needs_photorec
def test_a_volume_is_copied_for_photorec_and_its_runs_are_given_on_the_disk_too(env, capsys):
    """A volume (here an MBR partition from sector 2048) is first written to a temporary raw file, deleted after;
    the runs are the volume's, and the disk's are the volume's plus where it starts."""
    pictures = _pictures()
    inner, at = _laid_out(pictures)
    start = 2048 * SECTOR
    size = len(inner) + (-len(inner) % (1 << 20))
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x83, b"\0\0\0", start // SECTOR, size // SECTOR)
    mbr[510:] = b"\x55\xaa"
    disk = bytes(mbr) + bytes(start - SECTOR) + bytes(inner) + bytes(size - len(inner))
    image = env / "disk.img"
    image.write_bytes(disk)
    label = cli.volumes(cli.open_any(str(image)))[0].label if hasattr(cli, "volumes") else "0"
    cli.main(["carve", str(image), "-v", label, "--out", str(env / "out")])
    rows = _rows(capsys)
    by_hash = {hashlib.sha256(raw).hexdigest(): name for name, raw in pictures.items()}
    found = {by_hash[r["sha256"]]: r for r in rows if r["sha256"] in by_hash}
    assert set(found) == set(pictures), rows
    for name, row in found.items():
        volume_runs = [tuple(map(int, x.split("+"))) for x in row["volume_runs"].split(";")]
        disk_runs = [tuple(map(int, x.split("+"))) for x in row["disk_runs"].split(";")]
        assert volume_runs[0][0] == at[name] and disk_runs[0][0] == start + at[name]
        assert b"".join(disk[o:o + n] for o, n in disk_runs) == pictures[name]
    assert not (env / "out" / ".cdexp-carve-input.raw").exists()


def test_photorecs_report_is_read_with_its_runs_trimmed_and_odd_names_refused(tmp_path):
    folder = tmp_path / "carved.1"
    folder.mkdir()
    (folder / "f0000001.jpg").write_bytes(b"x" * 1000)
    (folder / "t0000001.jpg").write_bytes(b"thumb")
    (folder / "report.xml").write_text(
        "<?xml version='1.0'?><dfxml><fileobject><filename>f0000001.jpg</filename><filesize>1000</filesize>"
        "<byte_runs><byte_run offset='0' img_offset='512' len='512'/><byte_run offset='512' img_offset='4096' "
        "len='1024'/></byte_runs></fileobject></dfxml>", encoding="utf-8")
    found = {c.name: c for c in carve.report(folder)}
    assert found["f0000001.jpg"].runs == [(512, 512), (4096, 488)]       # the file's 1000 bytes, not two sectors
    assert found["t0000001.jpg"].runs == []                               # a thumbnail: its parent's runs
    (folder / "report.xml").write_text("<dfxml><fileobject><filename>../../etc/passwd</filename><filesize>1"
                                       "</filesize></fileobject></dfxml>", encoding="utf-8")
    with pytest.raises(carve.CarveError, match="not as PhotoRec names them"):
        carve.report(folder)
    (folder / "report.xml").write_text("<?xml version='1.0'?><!DOCTYPE d [<!ENTITY e 'x'>]><dfxml>&e;</dfxml>",
                                       encoding="utf-8")
    with pytest.raises(carve.CarveError, match="could not be read"):
        carve.report(folder)


def test_without_photorec_it_says_how_to_get_it(env, monkeypatch):
    monkeypatch.delenv("CDEXP_PHOTOREC", raising=False)
    monkeypatch.setattr(winpath, "program", lambda name: None)
    with pytest.raises(carve.CarveError, match="TestDisk"):
        carve.photorec()
    with pytest.raises(carve.CarveError, match="not a PhotoRec file type"):
        carve.command("photorec", Path("x"), env, ["jpg;rm"])


@pytest.mark.parametrize("platform, how", [("darwin", "brew install testdisk"), ("linux", "package `testdisk`"),
                                           ("win32", "add its folder to the PATH"), ("other", "Then start cdexp again")])
def test_the_plan_says_that_photorec_is_missing_and_how_to_get_it_here(env, monkeypatch, platform, how):
    """The GUI's dialog says it before the carve starts, and names no option of the command line."""
    monkeypatch.delenv("CDEXP_PHOTOREC", raising=False)
    monkeypatch.setattr(winpath, "program", lambda name: None)
    monkeypatch.setattr(carve.sys, "platform", platform)
    told = carve.plan(None, types.SimpleNamespace(size=5))
    assert told["photorec"] is None and how in told["problem"] and "--photorec" not in told["problem"]
    assert "  " not in told["problem"]


def test_the_plan_says_what_is_copied_and_the_room_that_the_carve_itself_asks_for(env, monkeypatch):
    from cdexp import files
    from cdexp.blob import LocalDisk
    from cdexp.gui.state import DiskView

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    asked = []
    monkeypatch.setattr(carve.shutil, "disk_usage", lambda path: asked.append(path) or types.SimpleNamespace(free=77))
    path = env / "raw.img"
    path.write_bytes(b"r" * 4096)
    with LocalDisk(str(path)) as local:
        whole = carve.plan(DiskView(local), None)
        volume = carve.plan(DiskView(local), types.SimpleNamespace(size=1024))
        decoded = carve.plan(_Decoded(local), None)
    assert (whole["photorec"], whole["problem"], whole["free"]) == ("7.2", None, 77)
    assert (whole["size"], whole["copied"], whole["needed"]) == (4096, 0, files.FREE_RESERVE)
    assert (volume["size"], volume["copied"], volume["needed"]) == (1024, 1024, 1024 + files.FREE_RESERVE)
    assert decoded["copied"] == 4096
    assert all(folder.exists() for folder in asked) and not (env / "cache").exists()      # nothing is made for a question

    def unknown(path):
        raise OSError("no")
    monkeypatch.setattr(carve.shutil, "disk_usage", unknown)
    assert carve.plan(None, types.SimpleNamespace(size=1024))["free"] is None

    def fails(program):
        raise OSError("Exec format error")
    monkeypatch.setattr(carve, "version", fails)
    told = carve.plan(None, types.SimpleNamespace(size=1024))
    assert told["photorec"] is None and "does not run: Exec format error" in told["problem"]


# -- CFReDS' graphic file carving images, against NIST CFTT's published PhotoRec results ---------------------------

CFREDS = os.environ.get("CDEXP_CARVING_IMAGES")
# What NIST publishes, with the size and SHA-256 of each member the test reads (tests/fixtures/cfreds-carving.json)
PUBLISHED = json.loads((Path(__file__).parent / "fixtures" / "cfreds-carving.json").read_text(encoding="utf-8"))
# NIST CFTT, "Test Results for Graphic File Carving Tool: PhotoRec 7.0-WIP" (July 2014), tables 1-7: files carved,
# viewable-complete and viewable-incomplete per image (the 7 thumbnails counted as files)
NIST_PHOTOREC_7_0 = {"nofill": (47, 47, 0), "basic": (47, 47, 0), "simple-frag": (27, 22, 5),
                     "partials": (21, 16, 5), "disorder": (15, 6, 9), "braid": (17, 13, 4), "shifted": (0, 0, 0)}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _fetch(folder: Path, url: str, wanted: dict, args: list[str]) -> None:
    """The members `wanted` ({path in the archive: {"size", "sha256"}}) of NIST's archive at `url`, read with cdexp
    itself (`cdexp cp URL ...`, one pass through the bzip2 stream) into `folder`, each checked against the SHA-256
    on record. A member already there and right is not read again; one that is wrong is removed and read again."""
    import subprocess

    missing = []
    for path, known in wanted.items():
        have = folder / path.lstrip("/")
        if have.is_file() and have.stat().st_size == known["size"] and _sha256(have) == known["sha256"]:
            continue
        have.unlink(missing_ok=True)
        missing.append(path)
    if not missing:
        return
    state = folder / "cdexp-state"
    env = {**os.environ, "CDEXP_CACHE": str(state / "cache"), "CDEXP_CONFIG": str(state / "config"),
           "PYTHONIOENCODING": "utf-8"}
    try:
        done = subprocess.run([sys.executable, "-m", "cdexp", "cp", url, *(args or missing), "-o", str(folder)],
                              env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert done.returncode == 0, done.stderr[-3000:]
    finally:
        shutil.rmtree(state, ignore_errors=True)       # the archive's pages (1.5 GB): not kept
    for path, known in wanted.items():
        have = folder / path.lstrip("/")
        assert have.is_file() and _sha256(have) == known["sha256"], f"{path}: not the file NIST published"


@pytest.fixture(scope="session")
def cfreds_images():
    """The folder holding CFReDS' graphic carving images (`images/`) and their source pictures (`graphic-src/`):
    CDEXP_CARVING_IMAGES when it names one; else, with CDEXP_NETWORK_TESTS=1, the members read from NIST's server
    by cdexp (2.2 GB kept in CDEXP_CARVING_CACHE, or cdexp-cfreds-carving in the temporary folder, so they are
    read once per machine), each checked by its SHA-256. The owner's point, 2026-12-03: a product that reads disks
    where they are should not need its validation data downloaded by hand."""
    if CFREDS:
        return Path(CFREDS)
    if os.environ.get("CDEXP_NETWORK_TESTS") != "1":
        pytest.skip("CFReDS' graphic carving images: set CDEXP_NETWORK_TESTS=1 to read them from NIST's server "
                    "(1.8 GB), or CDEXP_CARVING_IMAGES to a folder holding images/ and graphic-src/")
    import tempfile

    folder = Path(os.environ.get("CDEXP_CARVING_CACHE") or Path(tempfile.gettempdir()) / "cdexp-cfreds-carving")
    folder.mkdir(parents=True, exist_ok=True)
    images = {}
    for case in PUBLISHED["images"].values():
        images[case["path"]] = case
        images[case["log"]["path"]] = case["log"]
    _fetch(folder, PUBLISHED["images_archive"]["url"], images, [])
    _fetch(folder, PUBLISHED["sources_archive"]["url"], PUBLISHED["sources"], ["/graphic-src", "-r"])
    return folder


@needs_photorec
@pytest.mark.parametrize("case", sorted(NIST_PHOTOREC_7_0))
def test_published_graphic_carving_images(case, env, capsys, record_property, cfreds_images):
    """Each carved file graded by its bytes against the 50 source pictures: complete (the source, or the source then
    extra bytes, NIST's "minor alteration"), a thumbnail, incomplete (a prefix of a source), or none of them (a false
    positive). Contiguous files, with filler or none, all come back complete; files not on a sector boundary are
    not found; no false positive in any image. The image carved is the one NIST published: its SHA-256 is checked."""
    root = cfreds_images
    image = next((root / "images").glob(f"graphic-{case}_*.dd"))
    assert image.name == Path(PUBLISHED["images"][case]["path"]).name
    assert _sha256(image) == PUBLISHED["images"][case]["sha256"]
    sources = {p.name: p.read_bytes() for p in (root / "graphic-src").iterdir()
               if p.suffix.lower() in (".jpg", ".png", ".gif", ".bmp", ".tiff", ".tif")}
    cli.main(["carve", str(image), "--out", str(env / case)])
    rows = _rows(capsys)
    grade = {"complete": 0, "thumbnail": 0, "incomplete": 0, "other": 0}
    for row in rows:
        data = Path(row["output"]).read_bytes()
        if row["thumbnail"] == "True":
            grade["thumbnail"] += 1
        elif any(data.startswith(s) for s in sources.values()):
            grade["complete"] += 1
        elif len(data) >= SECTOR and any(s.startswith(data[:4096]) for s in sources.values()):
            grade["incomplete"] += 1
        else:
            grade["other"] += 1
    carved, complete, incomplete = NIST_PHOTOREC_7_0[case]
    record_property("cfreds_grade", json.dumps({"case": case, **grade, "nist_7_0": NIST_PHOTOREC_7_0[case]}))
    if case in ("nofill", "basic"):         # one group of files laid out whole: its log's "Files:" line lists them
        log = next((root / "images").glob(f"graphic-{case}_*-log.txt")).read_text(errors="replace", encoding="utf-8")
        placed = set(log.split("Files:", 1)[1].split("=", 1)[0].split())
        found_complete = {n for n, s in sources.items() for row in rows if row["thumbnail"] != "True"
                          and Path(row["output"]).read_bytes().startswith(s)}
        validation.record(record_property, f"{case}: pictures placed, carved complete", placed, found_complete)
    assert grade["other"] == 0, grade                                      # no false positive
    if case in ("nofill", "basic", "shifted"):
        assert (grade["complete"] + grade["thumbnail"], grade["incomplete"]) == (complete, incomplete), grade


def test_photorec_runs_as_the_examiner_on_windows_and_is_found_by_its_windows_name(tmp_path, monkeypatch):
    """TestDisk's Windows build asks for administrator in its manifest: started plainly it failed with WinError 740
    (Windows 11 ARM64, 2026-12-02). It runs as the invoker there, with no stdin, and photorec_win.exe on the PATH
    is found."""
    monkeypatch.setattr(sys, "platform", "win32")
    assert carve._environment()["__COMPAT_LAYER"] == "RunAsInvoker"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert "__COMPAT_LAYER" not in carve._environment() or os.environ.get("__COMPAT_LAYER")
    program = tmp_path / "photorec_win"
    program.write_text("", encoding="utf-8")
    monkeypatch.delenv("CDEXP_PHOTOREC", raising=False)
    monkeypatch.setattr(winpath, "program", lambda name: str(program) if name == "photorec_win" else None)
    assert carve.photorec() == str(program)


def test_photorec_through_a_link_runs_the_program_itself(tmp_path, monkeypatch):
    """RTX (Windows 11 ARM64, 2026-12-04): winget puts a symbolic link to photorec_win.exe on the PATH, and started
    through it PhotoRec finds none of its DLLs (Windows looks beside the link): the link's target is run."""
    import os

    package, links = tmp_path / "package", tmp_path / "links"
    package.mkdir()
    links.mkdir()
    real = package / "photorec"
    real.write_bytes(b"")
    try:
        (links / "photorec").symlink_to(real)
    except OSError:
        pytest.skip("this machine cannot make a symbolic link to a file")
    monkeypatch.delenv("CDEXP_PHOTOREC", raising=False)
    assert carve.photorec(str(links / "photorec")) == os.path.realpath(real)


@needs_photorec
def test_free_only_carves_the_free_space_and_maps_back_as_it_is(env, capsys, monkeypatch):
    """TODO's self-serve item 18: carving a volume's free space only. PhotoRec is given the volume with only its free
    runs copied and the allocated space as zeros, at the same offsets: a picture in free space is carved with its
    runs the volume's, one in allocated space is not."""
    pictures = _pictures()
    inner, at = _laid_out(pictures)
    start = 2048 * SECTOR
    size = len(inner) + (-len(inner) % (1 << 20))
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x83, b"\0\0\0", start // SECTOR, size // SECTOR)
    mbr[510:] = b"\x55\xaa"
    disk = bytes(mbr) + bytes(start - SECTOR) + bytes(inner) + bytes(size - len(inner))
    image = env / "disk.img"
    image.write_bytes(disk)
    names = list(pictures)
    free, taken = names[0], names[1:]
    keep = [(at[free] - SECTOR, len(pictures[free]) + 2 * SECTOR)]           # the first picture's bytes only
    monkeypatch.setattr(carve, "free_ranges", lambda session, notes: notes.append("a test's free runs") or keep)
    label = cli.volumes(cli.open_any(str(image)))[0].label if hasattr(cli, "volumes") else "0"
    cli.main(["carve", str(image), "-v", label, "--out", str(env / "out"), "--free-only", "--format", "json"])
    out = capsys.readouterr().out
    rows = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    by_hash = {hashlib.sha256(raw).hexdigest(): name for name, raw in pictures.items()}
    found = {by_hash[r["sha256"]]: r for r in rows if r.get("sha256") in by_hash}
    assert set(found) == {free}, rows                                         # none of the allocated ones
    volume_runs = [tuple(map(int, x.split("+"))) for x in found[free]["volume_runs"].split(";")]
    assert volume_runs[0][0] == at[free]
    assert not (env / "out" / ".cdexp-carve-input.raw").exists()


def test_free_only_needs_a_file_system_whose_free_space_is_read_and_gives_bytes(tmp_path, monkeypatch):
    import types

    from cdexp import freesearch

    with pytest.raises(carve.CarveError, match="ext, NTFS, FAT and exFAT volumes; this volume is refs"):
        carve.free_ranges(types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="refs", fs=None)), [])
    monkeypatch.setattr(freesearch, "ntfs_free_runs", lambda volume, notes: ([(2, 3), (10, 1)], 4096))
    ntfs = types.SimpleNamespace(volume=types.SimpleNamespace(fs_type="ntfs", fs=None))
    assert carve.free_ranges(ntfs, []) == [(8192, 12288), (40960, 4096)]
    # only the kept bytes are written; the rest is a hole that reads as zeros, at the same offsets
    data = bytes(range(256)) * 64                     # 16 KiB, no zeros run
    import io as _io
    target = tmp_path / "raw"
    carve.write_raw(_io.BytesIO(data), len(data), target, lambda m: None, keep=[(1024, 512), (8192, 100)])
    written = target.read_bytes()
    assert len(written) == len(data) and written[1024:1536] == data[1024:1536]
    assert written[8192:8292] == data[8192:8292] and written[:1024] == bytes(1024)
    assert written[1536:8192] == bytes(6656) and written[8292:] == bytes(len(data) - 8292)


def test_photorec_is_stopped_on_a_cancel_and_its_output_is_capped(tmp_path):
    """Codex's carve review (C2, 2026-12-15): PhotoRec ran in a blocking subprocess.run, so cancelling a carve did not
    stop it and the job could finish as done, and its whole output was held. It is polled now: on a cancel it is
    terminated and reaped, the log is told (the GUI's ends the job as cancelled), and only the end of its output is
    kept. A stand-in that sleeps, and one that prints far more than is kept."""
    import sys
    import threading
    import time

    sleeper = tmp_path / "sleeper.py"
    sleeper.write_text("import time\nprint('started', flush=True)\ntime.sleep(600)\n", encoding="utf-8")
    stop, told = threading.Event(), []
    threading.Timer(1.0, stop.set).start()
    # a clock: a real child process is killed. It takes a second or two; left alone it runs ten minutes
    started = time.monotonic()
    with pytest.raises(carve.CarveError, match="cancelled"):
        carve.run_photorec([sys.executable, str(sleeper)], tmp_path, stop, told.append)
    assert time.monotonic() - started < 30 and told == ["PhotoRec stopped: the carve was cancelled"]
    loud = tmp_path / "loud.py"
    loud.write_text("import sys\nfor _ in range(4000): sys.stdout.write('x' * 1023 + '\\n')\nsys.exit(3)\n",
                    encoding="utf-8")
    code, tail = carve.run_photorec([sys.executable, str(loud)], tmp_path, None, told.append)
    assert code == 3 and 0 < len(tail) <= carve.OUTPUT_KEPT + 4096 and tail.endswith("x\n")


def test_a_disk_level_free_only_carve_is_refused_before_its_folder_is_opened(monkeypatch, tmp_path):
    """Codex's carve review (C3): the disk-level free_only refusal came after the output folder was opened, which
    was then never closed. The refusal now comes first; the folder is opened only for a job that will start."""
    from cdexp.gui import analysis
    from cdexp.gui.state import ApiError

    opened = []
    app = types.SimpleNamespace(_output_anchor=lambda path, body: opened.append(path),
                                disk_info=lambda name: {"volumes": []},
                                library=types.SimpleNamespace(disk=lambda name: types.SimpleNamespace(disk=None,
                                                                                                      source="x")))
    analyses = analysis.Analyses.__new__(analysis.Analyses)
    analyses.app = app
    with pytest.raises(ApiError, match="ask it of a volume"):
        analyses.start("d", None, "carve", {"out": str(tmp_path), "free_only": True, "output_identity": {}})
    assert opened == []


@needs_photorec
def test_photorec_works_in_a_private_staging_folder_and_its_files_are_copied_out(env, capsys, monkeypatch):
    """Codex's carve review (C1; the owner chose this custody, 2026-12-15): PhotoRec wrote into the output folder by
    path, its log and the input copy beside the carved files. It works in a private staging folder now; each carved
    file is hashed there and copied into the output folder, checked against that hash, and the staging folder goes."""
    staging = env / "staging"
    monkeypatch.setattr(cli, "CACHE", staging)
    pictures = _pictures()
    data, _ = _laid_out(pictures)
    image = env / "raw.img"
    image.write_bytes(bytes(data))
    cli.main(["carve", str(image), "--out", str(env / "out")])
    rows = _rows(capsys)
    by_hash = {hashlib.sha256(raw).hexdigest() for raw in pictures.values()}
    assert by_hash <= {r["sha256"] for r in rows}
    for r in rows:
        assert Path(r["output"]).parent.parent == env / "out" and Path(r["output"]).is_file()
    top = {p.name for p in (env / "out").iterdir()}
    assert "cdexp-manifest.csv" in top and all(n.startswith("carved.") or n == "cdexp-manifest.csv" for n in top)
    assert not any((env / "out").rglob("photorec.*")) and not any((env / "out").rglob("*.raw"))
    assert list((staging / "carve-staging").iterdir()) == []                  # the staging folder removed


class _Decoded(io.RawIOBase):
    """A reader over a file, or over a view of one, with other bytes than the file's: it passes on what it does not know."""

    def __init__(self, below):
        self.below, self.size = below, 4096

    def __getattr__(self, name):
        return getattr(self.__dict__["below"], name)

    def seek(self, *_):
        return 0

    def read(self, n=-1):
        return b"d" * max(0, n)


@pytest.mark.parametrize("kind, copied", [("file", False), ("view", False), ("decoded", True), ("decoded view", True),
                                          ("view of decoded", True)])
def test_a_local_raw_image_is_not_copied_first_through_the_gui_either(env, monkeypatch, kind, copied):
    """The MCP server's session, 2026-12-28: over the API a whole raw image was copied into the cache, and needed the room,
    as the disk was a view of it there."""
    from cdexp.blob import LocalDisk
    from cdexp.gui.state import DiskView

    path = env / "raw.img"
    path.write_bytes(b"r" * 4096)
    given = []

    def photorec(argv, *_):
        # what it is given: the image itself, or a copy (read now, as the copy goes with the staging folder)
        given.append(next(Path(a) for a in argv if a.endswith((".img", ".raw"))))
        given.append(given[0].read_bytes())
        return 0, ""

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    monkeypatch.setattr(carve, "run_photorec", photorec)
    with LocalDisk(str(path)) as local:
        disk = {"file": local, "view": DiskView(local), "decoded": _Decoded(local),
                "decoded view": _Decoded(DiskView(local)), "view of decoded": DiskView(_Decoded(local))}[kind]
        session = types.SimpleNamespace(disk=disk, volume=None, source=str(path))
        opts = types.SimpleNamespace(types=None, volume=None, free_only=False, staging=str(env / "st"))
        carve.run(session, opts, lambda m: None, env / "out")
    assert (given[0] != path) == copied and given[1] == (b"d" if copied else b"r") * 4096


def test_a_carve_is_refused_where_free_space_is_unknown_or_short_and_photorec_stopped_when_it_runs_low(
        env, monkeypatch):
    """Codex's carve review (C4): the reserve was checked during the copy only, and PhotoRec's own output had no
    bound. Free space must be known, and enough for the copy and 1 GiB, before anything is written; while PhotoRec
    runs the space left is watched, and under 1 GiB it is stopped and the carve said incomplete."""
    import shutil as _shutil
    import sys

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    disk = types.SimpleNamespace(size=10 << 20, name="x", read=lambda n: b"", seek=lambda *a: 0)
    session = types.SimpleNamespace(disk=disk, volume=None, source="x")
    opts = types.SimpleNamespace(types=None, volume=None, free_only=False, staging=str(env / "st"))
    real = _shutil.disk_usage

    def unknown(path):
        raise OSError("no such device")
    monkeypatch.setattr(carve.shutil, "disk_usage", unknown)
    with pytest.raises(carve.CarveError, match="cannot be read"):
        carve.run(session, opts, lambda m: None, env / "out")
    monkeypatch.setattr(carve.shutil, "disk_usage", lambda path: real(path)._replace(free=1 << 20))
    with pytest.raises(carve.CarveError, match="needed"):
        carve.run(session, opts, lambda m: None, env / "out")
    assert not list((env / "st").iterdir())                                  # nothing left behind
    monkeypatch.setattr(carve, "WATCH_SECONDS", 0)
    sleeper = env / "sleeper.py"
    sleeper.write_text("import time\ntime.sleep(600)\n", encoding="utf-8")
    import time

    # a clock: a real child process is killed. It takes a second or two; left alone it runs ten minutes
    started = time.monotonic()
    with pytest.raises(carve.CarveError, match="incomplete"):
        carve.run_photorec([sys.executable, str(sleeper)], env, None, lambda m: None,
                           lambda: "stopped: only 5 bytes free where PhotoRec writes")
    assert time.monotonic() - started < 30           # stopped at once, not run to its end


def test_photorecs_crlf_output_is_kept_with_plain_line_ends(tmp_path):
    """The Windows x64 session's run (2026-12-16): output read as raw bytes kept Windows' CRLF, so its end, shown in a
    failure's message, ended "\\r\\n". Line ends are made one."""
    import sys

    crlf = tmp_path / "crlf.py"
    crlf.write_text("import sys\nsys.stdout.buffer.write(b'line one\\r\\nline two\\r\\n')\n", encoding="utf-8")
    code, tail = carve.run_photorec([sys.executable, str(crlf)], tmp_path, None, lambda m: None)
    assert code == 0 and tail == "line one\nline two\n"


@needs_photorec
@pytest.mark.parametrize("fails_at", [1, 2])
def test_a_copy_that_fails_leaves_no_file_without_its_manifest_row(env, capsys, monkeypatch, fails_at):
    """Codex's staging review (2026-12-16), gap 2: a carved file's copy was created in the output folder before it was
    checked, and a failed check left it there with no manifest row. It is removed; every file left has its row.
    Here the first carved file's copy fails, then the second's (after one good copy and its row)."""
    monkeypatch.setattr(cli, "CACHE", env / "staging")
    data, _ = _laid_out(_pictures())
    image = env / "raw.img"
    image.write_bytes(bytes(data))
    real, calls = carve.hash_file, []

    def hash_file(path):
        found = real(path)
        calls.append(path)
        return {**found, "sha256": "0" * 64} if len(calls) == fails_at else found

    monkeypatch.setattr(carve, "hash_file", hash_file)
    with pytest.raises(SystemExit):
        cli.main(["carve", str(image), "--out", str(env / "out")])
    capsys.readouterr()
    copied = {p.name for p in (env / "out").rglob("*") if p.is_file() and p.name != "cdexp-manifest.csv"}
    manifest = env / "out" / "cdexp-manifest.csv"
    listed = {Path(r["output"]).name for r in csv.DictReader(io.StringIO(manifest.read_text(encoding="utf-8-sig")))} \
        if manifest.exists() else set()
    assert copied == listed and len(copied) == fails_at - 1, (copied, listed)


@needs_photorec
def test_a_staging_folder_that_cannot_be_wholly_removed_is_said(env, capsys, monkeypatch):
    """Gap 3: remove_tree's list of what it could not delete was dropped, so a carve could end leaving a raw copy of
    its input in the cache, unsaid. It is said, in the log and the result's notes."""
    monkeypatch.setattr(cli, "CACHE", env / "staging")
    data, _ = _laid_out(_pictures())
    image = env / "raw.img"
    image.write_bytes(bytes(data))
    real = carve.remove_tree
    monkeypatch.setattr(carve, "remove_tree", lambda path: real(path) or [f"{path}/input.raw: in use"])
    cli.main(["carve", str(image), "--out", str(env / "out")])
    err = capsys.readouterr().err
    assert "not wholly removed" in err and "input.raw: in use" in err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and owners; Windows' access lists run on Windows")
def test_the_staging_folder_is_verified_private_or_the_carve_is_refused(env, capsys, monkeypatch):
    """Codex's staging review (2026-12-16), gap 1: an existing CDEXP_CACHE/carve-staging was used as it was, so on a
    permissive cache another account could reach the input's copy and the recovered files. The folder and the job's
    own are checked private first: one of this user's that is too open is closed (0700); one owned by another
    account, or a link, refuses the carve before anything is written."""
    from cdexp import private

    folder = env / "open"
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    assert private.private_folder_problem(folder) is None and (folder.stat().st_mode & 0o777) == 0o700
    me = os.getuid()
    monkeypatch.setattr(private.os, "getuid", lambda: me + 1)
    assert "owned by another account" in private.private_folder_problem(folder)
    monkeypatch.undo()

    cache = env / "cache"
    cache.mkdir()
    elsewhere = env / "elsewhere"
    elsewhere.mkdir()
    (cache / "carve-staging").symlink_to(elsewhere)
    monkeypatch.setattr(cli, "CACHE", cache)
    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    image = env / "raw.img"
    image.write_bytes(bytes(1 << 20))
    with pytest.raises(SystemExit) as refused:
        cli.main(["carve", str(image), "--out", str(env / "out")])
    said = str(refused.value) + capsys.readouterr().err
    assert "is not private" in said and "a link" in said, said
    assert "in its cache: set CDEXP_CACHE to a folder that only your account can change" in said      # the GUI showed no more than the first words
    assert list(elsewhere.iterdir()) == []                          # nothing written through the link
    assert not (env / "out").exists()                               # nor the output folder made (Windows x64, 12-17)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX ACLs; Windows' owner and access list run on Windows")
def test_a_staging_folder_with_an_access_control_list_is_refused(env):
    """Our commit security review of 9bf68e02: mode 0700 is not the whole of who may read a folder. A macOS extended
    ACL, or a Linux POSIX ACL, can give other accounts access whatever the mode says, so such a folder is refused."""
    import shutil
    import subprocess

    from cdexp import private

    folder = env / "with-acl"
    folder.mkdir(mode=0o700)
    if sys.platform == "darwin":
        subprocess.run(["chmod", "+a", "everyone allow list,search", str(folder)], check=True)
    elif shutil.which("setfacl"):
        subprocess.run(["setfacl", "-m", "o:rx", "-m", "d:o:rx", str(folder)], check=True)
    else:
        pytest.skip("no setfacl here to give the folder an ACL")
    try:
        assert "access control list" in (private.private_folder_problem(folder) or "")
    finally:
        subprocess.run(["chmod", "-N", str(folder)] if sys.platform == "darwin" else ["setfacl", "-b", str(folder)])
    assert private.private_folder_problem(folder) is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and owners; Windows' walk runs on Windows")
def test_a_staging_folder_under_a_parent_another_account_controls_is_refused(env, capsys, monkeypatch):
    """Codex's second-candidate review (2026-12-17), gap 1: the staging folder's own owner and mode do not bind its
    path: an account owning, or allowed to write in, a folder above it could replace it after the check. The real
    path is walked from the file system's root down (privateroot, as the MCP server's export roots are): a parent
    writable by others and not sticky, or one owned by another account, refuses the carve before anything is written."""
    from cdexp import privateroot

    monkeypatch.setattr(carve, "photorec", lambda path=None: "photorec")
    monkeypatch.setattr(carve, "version", lambda program: "7.2")
    image = env / "raw.img"
    image.write_bytes(bytes(1 << 20))

    def refused(cache) -> str:
        monkeypatch.setattr(cli, "CACHE", cache)
        with pytest.raises(SystemExit) as stopped:
            cli.main(["carve", str(image), "--out", str(env / "out")])
        return str(stopped.value) + capsys.readouterr().err

    shared = env / "shared"
    shared.mkdir()
    shared.chmod(0o777)                                  # anyone may rename what is in it: not sticky
    try:
        said = refused(shared / "cache")
        assert "is not private" in said and "writable by its group or by others, and not sticky" in said, said
    finally:
        shared.chmod(0o700)
    me = os.geteuid()
    monkeypatch.setattr(privateroot.os, "geteuid", lambda: me + 1)     # every folder of ours now another's
    said = refused(env / "mine")
    assert "is not private" in said and "owned by another account" in said, said


@needs_photorec
@pytest.mark.parametrize("fails_at", [1, 2])
def test_a_manifest_row_that_cannot_be_written_leaves_no_file_without_it(env, capsys, monkeypatch, fails_at):
    """Codex's second-candidate review (2026-12-17), gap 2: the carved file's size and its manifest row were written
    after the copy's cleanup ended, so a failure there left the file in the output folder without a complete row.
    They are inside it now: the file is removed, and the error says the manifest's last line may be that row cut
    short. Here the first file's row fails, then the second's (after one whole row)."""
    from cdexp import files

    monkeypatch.setattr(cli, "CACHE", env / "staging")
    data, _ = _laid_out(_pictures())
    image = env / "raw.img"
    image.write_bytes(bytes(data))
    real, calls = files.open_manifest, []

    def open_manifest(path, **kwargs):
        handle, write_row = real(path, **kwargs)

        def failing(row, **kwargs):
            calls.append(row)
            if len(calls) == fails_at:
                raise OSError(28, "No space left on device")
            return write_row(row, **kwargs)

        return handle, failing

    monkeypatch.setattr(files, "open_manifest", open_manifest)
    with pytest.raises(SystemExit) as stopped:
        cli.main(["carve", str(image), "--out", str(env / "out")])
    said = str(stopped.value) + capsys.readouterr().err
    assert "could not be written" in said and "cut short" in said, said
    copied = {p.name for p in (env / "out").rglob("*") if p.is_file() and p.name != "cdexp-manifest.csv"}
    manifest = env / "out" / "cdexp-manifest.csv"
    listed = {Path(r["output"]).name for r in csv.DictReader(io.StringIO(manifest.read_text(encoding="utf-8-sig")))}
    assert copied == listed and len(copied) == fails_at - 1, (copied, listed)


def test_a_staging_folder_on_a_volume_without_access_lists_is_said_so_not_owned_by_another(tmp_path, monkeypatch):
    """The Windows x64 session's run of 1933e45d (2026-12-17): on exFAT every file's owner reads as Everyone
    (S-1-1-0), so the owner check refused the staging folder as "owned by another account", a misleading reason. A
    volume keeping no access lists is said first. Windows stood in for here; the real one ran on Windows x64."""
    from cdexp import private

    folder = tmp_path / "stage"
    folder.mkdir()
    monkeypatch.setattr(private.sys, "platform", "win32")
    monkeypatch.setattr(private, "_long", lambda p: p)
    monkeypatch.setattr(private, "keeps_access_lists", lambda p: False)
    monkeypatch.setattr(private, "owner_of", lambda p: "S-1-1-0")
    said = private.private_folder_problem(folder)
    assert "cannot be made private here" in said and "owned by another" not in said, said



def test_tests_move_their_temp_folder_where_carve_may_stage(tmp_path):
    """The owner's choice of 2026-12-17: an AppContainer capability entry on AppData counts as another principal, so
    on such a machine pytest's own temp folder is refused for staging, and the suite moves (conftest's
    private_basetemp). Codex's review of 7c520892: pytest empties the folder it is given, so it is a new folder of a
    random name under a private parent, never a fixed path; a folder of the old fixed name is left as it was; an
    unexpected error from the check stops the run."""
    from privatetemp import private_basetemp

    from cdexp import privateroot

    def refused(folder):
        if folder == Path("/t"):
            raise privateroot.NotPrivate(f"{folder}: an ACL entry lets another principal change it")

    old = tmp_path / ".cache" / "cdexp-pytest-basetemp"
    old.mkdir(parents=True)
    (old / "someone's file").write_text("kept", encoding="utf-8")
    first = private_basetemp(Path("/t"), tmp_path, refused, privateroot.NotPrivate)
    second = private_basetemp(Path("/t"), tmp_path, refused, privateroot.NotPrivate)
    assert first != second and first.parent == second.parent == tmp_path / ".cache" / "cdexp-pytest"
    assert first.is_dir() and list(first.iterdir()) == [] and (old / "someone's file").read_text(encoding="utf-8") == "kept"
    assert private_basetemp(Path("/t"), tmp_path, lambda folder: None, privateroot.NotPrivate) is None

    def broken(folder):
        raise OSError("the check itself failed")
    with pytest.raises(OSError, match="itself failed"):
        private_basetemp(Path("/t"), tmp_path, broken, privateroot.NotPrivate)

