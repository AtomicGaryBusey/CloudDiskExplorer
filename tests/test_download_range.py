"""A range of a file, read from where it starts (`cat --offset/--length/--tail`; the download route's offset, length
and tail), rather than from the file's beginning (the MCP server's round 13)."""

import pytest

from cdexp import cli, files
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


def _cat(capsysbinary, image, *args) -> bytes:
    cli.main(["cat", str(image), "/big.bin", *args])
    return capsysbinary.readouterr().out


def test_cat_ranges(env, fat_image, capsysbinary, monkeypatch):
    whole = _cat(capsysbinary, fat_image)
    assert len(whole) == 3 * 1024 * 1024 + 123
    assert _cat(capsysbinary, fat_image, "--offset", "1000000", "--length", "5000") == whole[1_000_000:1_005_000]
    assert _cat(capsysbinary, fat_image, "--offset", "0x10") == whole[16:]
    assert _cat(capsysbinary, fat_image, "--tail", "777") == whole[-777:]
    assert _cat(capsysbinary, fat_image, "--offset", str(len(whole) + 5)) == b""
    # Read from the offset: the bytes before it are never asked for
    reads = []
    real = files._stream_range

    def counting(volume, disk, fh, runs, unit, size, start, length):
        original = fh.read

        def read(n=-1):
            reads.append((fh.tell(), n))
            return original(n)
        fh.read = read
        return real(volume, disk, fh, runs, unit, size, start, length)
    monkeypatch.setattr(files, "_stream_range", counting)
    assert _cat(capsysbinary, fat_image, "--offset", "3000000", "--length", "10") == whole[3_000_000:3_000_010]
    assert reads and reads[0][0] == 3_000_000
    with pytest.raises(SystemExit, match="--tail cannot"):
        cli.main(["cat", str(fat_image), "/big.bin", "--tail", "5", "--offset", "1"])
    with pytest.raises(SystemExit, match="must be a number"):
        cli.main(["cat", str(fat_image), "/big.bin", "--length", "lots"])


def test_download_route_ranges(server, fat_image):
    server.json("POST", "/api/disks", {"name": "r", "url": str(fat_image)}, expect=201)
    label = server.json("GET", "/api/disks/r")["volumes"][0]["label"]
    job = server.json("POST", vol_url("r", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"

    def get(**query):
        response, raw = server.request("GET", vol_url("r", label, "download", path="/big.bin", **query))
        return response.status, raw
    status, whole = get()
    assert status == 200 and len(whole) == 3 * 1024 * 1024 + 123
    assert get(offset="1000000", length="5000") == (200, whole[1_000_000:1_005_000])
    assert get(tail="100") == (200, whole[-100:])
    assert get(tail="5", offset="1")[0] == 400 and get(offset="-1")[0] == 400
    assert get(offset="10", variant="slack")[0] == 400
    assert "download-range" in server.json("GET", "/api/info")["features"]


def test_the_features_of_2026_10_23_are_declared(server):
    """The cdexp MCP server gates its options on these: an older cdexp ignores fractions (whole seconds then look like
    the answer) and answers a name list with "name must be text"."""
    assert {"journal-names", "timeline-fractions", "check-times-records", "slack-layout", "ea-values", "evtx-decoded",
            "evtx-evt", "pcap", "timezone-history", "clock-changes-windows", "evtx-free", "check-volume-fat", "check-volume-udf", "open-inner-nested", "separator-safe-lists", "pcap-macs-agents", "journal-lifecycles", "pcap-http"} <= set(
        server.json("GET", "/api/info")["features"])


def test_a_range_ends_where_the_whole_read_ends():
    """A handle that gives more bytes than the recorded size: the ranges joined are the whole read (the MCP server's
    question of 2026-11-12: a resumed hash covered other bytes than an uncut one); one that ends early is a short
    read in both."""
    import io

    data = bytes(range(256)) * 40                       # 10,240 bytes read, 10,000 recorded
    def ranged(start, length, size=10_000, body=data):
        return b"".join(files._stream_range(None, None, io.BytesIO(body), [], 512, size, start, length))
    assert ranged(0, None) == data and ranged(9_000, None) == data[9_000:]
    assert ranged(9_990, 100) == data[9_990:10_090]     # across the recorded size
    assert ranged(10_100, 1_000) == data[10_100:] and ranged(10_240, 5) == b"" and ranged(99_999, None) == b""
    assert b"".join(ranged(at, 4_096) for at in range(0, 12_288, 4_096)) == data
    assert ranged(5, 0) == b""
    for start, length in ((0, None), (9_000, 2_000), (9_000, None)):
        with pytest.raises(files.ShortRead):
            ranged(start, length, body=data[:9_500])
    assert ranged(0, 9_000, body=data[:9_500]) == data[:9_000]      # the range itself was all there


def test_a_download_says_what_the_entry_is(server, fat_image, tmp_path):
    """Asked by the MCP server (2026-11-12): a symbolic link's download is its target's text, and nothing in the
    answer told it from a file's contents."""
    import json
    import lzma
    from pathlib import Path
    from urllib.parse import unquote

    image = tmp_path / "cramfs.img"
    image.write_bytes(lzma.open(Path(__file__).parent / "fixtures" / "cramfs.img.xz").read())
    links = {p: e["link"] for p, e in json.loads((Path(__file__).parent / "fixtures" / "flashfs.json").read_text(
        encoding="utf-8")).items() if e["kind"] == "symlink"}
    path, target = next(iter(links.items()))
    server.json("POST", "/api/disks", {"name": "c", "url": str(image)}, expect=201)
    label = server.json("GET", "/api/disks/c")["volumes"][0]["label"]
    job = server.json("POST", vol_url("c", label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    response, raw = server.request("GET", vol_url("c", label, "download", path=path))
    assert response.status == 200 and response.getheader("X-Cdexp-Kind") == "symlink"
    assert unquote(response.getheader("X-Cdexp-Link")) == target
    assert response.getheader("X-Cdexp-Link-Cut") == "0"
    plain = next(p for p, e in json.loads((Path(__file__).parent / "fixtures" / "flashfs.json").read_text(
        encoding="utf-8")).items() if e["kind"] == "file")
    response, _ = server.request("GET", vol_url("c", label, "download", path=plain))
    assert response.getheader("X-Cdexp-Kind") == "file" and response.getheader("X-Cdexp-Link") is None
    assert "download-kind-header" in server.json("GET", "/api/info")["features"]


@pytest.mark.parametrize("length", [None, 11, 100])
def test_no_more_of_a_compressed_file_is_fetched_ahead_than_its_contents_can_take(length):
    """The security review of 1ce2b3de: a crafted file of 10 bytes with 1 GiB of compressed ones was fetched whole."""
    import io
    from types import SimpleNamespace

    def fetched(size, stored):
        fh, asked = io.BytesIO(b"x" * size), []
        fh.prefetch_size = stored
        disk = SimpleNamespace(prefetch_ranges=lambda ranges: asked.extend(ranges))
        read = files._stream_open(SimpleNamespace(offset=0, fs_type="ntfs"), disk, {"size": size}, fh,
                                  [(0, stored // 4096)], 4096, None, None, 0, length)
        assert b"".join(read) == b"x" * min(size, length or size)
        return sum(count for _, count in asked)
    assert 0 < fetched(10, 1 << 30) <= 80 << 10
    if length is None:
        assert fetched(4 << 20, 4 << 20) == 4 << 20         # chunks that did not compress: all of them
