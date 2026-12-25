"""desktop.ini's folder CLSIDs (cdexp/desktopini.py): the reader, `cdexp stat` and the GUI API's single entry."""

import io
from types import SimpleNamespace

import pytest

from cdexp import cli, desktopini, files
from test_gui import env, server  # noqa: F401 (fixtures)

BIN = "645ff040-5081-101b-9f08-00aa002f954e"
OTHER = "01234567-89ab-cdef-0123-456789abcdef"
RECYCLE = f"[.ShellClassInfo]\r\nCLSID={{{BIN.upper()}}}\r\nLocalizedResourceName=@%SystemRoot%\\x.dll,-1\r\n".encode()


@pytest.mark.parametrize("data", [RECYCLE, b"\xef\xbb\xbf" + RECYCLE, RECYCLE.decode().encode("utf-16"),
                                  RECYCLE.replace(b"CLSID=", b" clsid = "), RECYCLE.replace(b".ShellClassInfo", b".shellclassinfo")])
def test_the_recycle_bins_own_is_named(data):
    assert desktopini.folder_classes(data) == [{"key": "CLSID", "clsid": BIN, "name": "Recycle Bin"}]


def test_only_its_section_and_each_keys_first_value_count():
    text = (f"CLSID={{{OTHER}}}\n[Other]\nCLSID={{{OTHER}}}\n[.ShellClassInfo]\n;CLSID={{{OTHER}}}\nUICLSID={{{OTHER}}}\n"
            f"CLSID={{{BIN}}}\nCLSID={{{OTHER}}}\n[ViewState]\nCLSID2={{{OTHER}}}\n")
    assert desktopini.folder_classes(text.encode()) == [{"key": "CLSID", "clsid": BIN, "name": "Recycle Bin"},
                                                        {"key": "UICLSID", "clsid": OTHER, "name": None}]
    assert desktopini.folder_classes(b"[.ShellClassInfo]\nCLSID=not one\nIconIndex=1\n") == []
    assert desktopini.folder_classes(b"\xff\xfe\x00") == [] == desktopini.folder_classes(b"")


def test_only_a_desktop_ini_is_read_and_not_past_the_cap(monkeypatch):
    asked = []

    class Contents(io.BytesIO):
        def read(self, size=-1):
            asked.append(size)
            return super().read(size)

    monkeypatch.setattr(files, "open_entry", lambda *a, **k: (Contents(RECYCLE), [], 1))
    row = {"kind": "file", "name": "Desktop.INI", "size": 1 << 40}
    assert desktopini.of_entry(None, row)[0]["name"] == "Recycle Bin" and asked == [desktopini.MAX_READ]
    for other in ({"name": "desktop.ini.txt"}, {"kind": "dir"}, {"size": 0}):
        assert desktopini.of_entry(None, {**row, **other}) == []
    assert len(asked) == 1


def test_stat_says_it(tmp_path, monkeypatch, capsys):
    from test_filetype import _index

    index = _index(tmp_path, {"/desktop.ini": RECYCLE, "/notes.txt": RECYCLE})
    monkeypatch.setattr(files, "open_entry", lambda *a, **k: (io.BytesIO(RECYCLE), [], 1))
    session = SimpleNamespace(volume=SimpleNamespace(fs_type="ntfs", label="0", fs=None), disk=None, index=index, disk_name="x",
                              case_insensitive=True, close=lambda: None, zone=lambda: None,
                              entry=lambda path: index.lookup(path))
    monkeypatch.setattr(cli, "Session", lambda args, **_: session)
    cli.main(["stat", "x", "/desktop.ini"])
    said = [line for line in capsys.readouterr().out.splitlines() if line.startswith("shows its folder as")]
    assert len(said) == 1 and said[0].endswith(f"  Recycle Bin (CLSID {{{BIN}}})")
    cli.main(["stat", "x", "/notes.txt"])
    assert "shows its folder as" not in capsys.readouterr().out


def test_the_api_says_it(server, fat_image, monkeypatch):
    from test_gui import vol_url

    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = server.json("GET", "/api/disks/t")["volumes"][0]["label"]
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    hello = next(r for r in server.json("GET", vol_url("t", label, "find", pattern="*")) if r["name"].lower() == "hello.txt")
    assert server.json("GET", vol_url("t", label, "entry", path=hello["path"]))["folder_classes"] == []
    big = next(r for r in server.json("GET", vol_url("t", label, "find", pattern="*")) if r["name"].lower() == "big.bin")
    monkeypatch.setattr(desktopini, "NAME", "big.bin")
    monkeypatch.setattr(files, "open_entry", lambda *a, **k: (io.BytesIO(RECYCLE), [], 1))
    assert server.json("GET", vol_url("t", label, "entry", path=big["path"]))["folder_classes"] == \
        [{"key": "CLSID", "clsid": BIN, "name": "Recycle Bin"}]
    assert "folder-classes" in server.json("GET", "/api/info")["features"]
