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
