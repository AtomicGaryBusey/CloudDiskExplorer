"""A real outage of a disk's source, end to end: a GUI job reads a disk over HTTP from a web server that is a
process of its own, which is stopped while the job reads and started again. Until 2026-11-12 the outage waits had
been tested with stand-ins only (a thread holding a lock, a callback called by hand)."""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from cdexp import blob, nonzero
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


def test_a_job_waits_out_a_web_server_that_is_stopped_and_started_again(server, fat_image, monkeypatch):  # noqa: F811
    monkeypatch.setattr(blob, "PATIENT_WAITS", (4, 4, 4, 4))        # the waits, shortened; the rest as it is
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    def start():
        web = subprocess.Popen([sys.executable, str(Path(__file__).parent / "range_server.py"), str(fat_image),
                                str(port), "0.8"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:       # until it answers
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    return web
            time.sleep(0.05)
        raise AssertionError("the web server did not start")

    web = start()
    try:
        server.json("POST", "/api/disks", {"name": "o", "url": f"http://127.0.0.1:{port}/disk.img"}, expect=201)
        disk = server.json("GET", "/api/disks/o")
        label = disk["volumes"][0]["label"]
        job = server.json("POST", vol_url("o", label, "analysis/nonzero-map"), {"min_run": 65536}, expect=202)["job"]
        time.sleep(2)                           # it is reading (about 0.8 s a request, ten of them)
        web.kill()
        web.wait()
        said = disk_said = None
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = next(j for j in server.json("GET", "/api/jobs") if j["id"] == job["id"])
            assert status["status"] == "running", status
            if status.get("source_waiting"):
                said = status["source_waiting"]
                disk_said = server.json("GET", "/api/disks/o")
                break
            time.sleep(0.2)
        assert said and "refused the connection" in said and "127.0.0.1" not in said     # never the host
        assert disk_said["source_waiting"] and 1 <= disk_said["retry_after"] <= 4 and "volumes" in disk_said
        web = start()                           # the source is back
        done = server.wait_job(job["id"], timeout=120)
        assert done["status"] == "done" and done["reads_recovered"] >= 1 and "read_failures" not in done
        assert done["outage_waited_seconds"] >= 3 and "source_waiting" not in done
        assert "source_waiting" not in server.json("GET", "/api/disks/o")
        response, raw = server.request("GET", f"/api/jobs/{job['id']}/result?limit=100")
        result = json.loads(raw)
        # the reference: the same scan of the volume's bytes, read from the file itself
        import io

        volume = disk["volumes"][0]
        with open(fat_image, "rb") as local:
            local.seek(volume["offset"])
            held = io.BytesIO(local.read(volume["size"]))
        want = list(nonzero.scan(held, volume["size"], 0, 65536, 4096, 1000))
        assert [(r["offset"], r["length"]) for r in result["rows"]] == want[:-1] and want[:-1]
        assert result["summary"]["run_bytes"] == want[-1]["run_bytes"] and not result["summary"]["read_ended_early"]
        assert result["summary"]["bytes_read"] == volume["size"]
    finally:
        web.kill()
        web.wait()


def test_a_job_waits_out_a_web_server_that_answers_503_and_then_recovers(server, fat_image, monkeypatch, tmp_path):  # noqa: F811
    """The other kind of outage, where the first test's server refused connections: one that is up and answers
    every request with HTTP 503 for a while. The job waits, says what failed without the host, and its result equals
    a scan of the same bytes read locally."""
    import io

    monkeypatch.setattr(blob, "PATIENT_WAITS", (3, 3, 3, 3))
    monkeypatch.setattr(blob, "STATUS_WAITS", (0.2, 0.2, 0.2, 0.2))
    mode = tmp_path / "mode"
    mode.write_text("ok", encoding="utf-8")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    web = subprocess.Popen([sys.executable, str(Path(__file__).parent / "range_server.py"), str(fat_image),
                            str(port), "0.5", str(mode)])
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        server.json("POST", "/api/disks", {"name": "e", "url": f"http://127.0.0.1:{port}/disk.img"}, expect=201)
        disk = server.json("GET", "/api/disks/e")
        label = disk["volumes"][0]["label"]
        job = server.json("POST", vol_url("e", label, "analysis/nonzero-map"), {"min_run": 65536}, expect=202)["job"]
        time.sleep(1.5)
        mode.write_text("503", encoding="utf-8")            # the server is up, and fails every request
        said = None
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = next(j for j in server.json("GET", "/api/jobs") if j["id"] == job["id"])
            assert status["status"] == "running", status
            if status.get("source_waiting"):
                said = status["source_waiting"]
                assert "busy_seconds" in status and status["busy_seconds"] <= time.time() - status["started"] + 0.1
                break
            time.sleep(0.2)
        assert said and "503" in said and "127.0.0.1" not in said
        mode.write_text("ok", encoding="utf-8")             # it answers again
        done = server.wait_job(job["id"], timeout=120)
        assert done["status"] == "done" and done["reads_recovered"] >= 1 and "read_failures" not in done
        assert done["outage_waited_seconds"] >= 2
        took = done["finished"] - done["started"]      # busy_seconds: its time less the waits, while it ran too
        assert abs(done["busy_seconds"] - (took - done["outage_waited_seconds"])) < 0.3 and done["busy_seconds"] > 0
        response, raw = server.request("GET", f"/api/jobs/{job['id']}/result?limit=100")
        result = json.loads(raw)
        volume = disk["volumes"][0]
        with open(fat_image, "rb") as local:
            local.seek(volume["offset"])
            held = io.BytesIO(local.read(volume["size"]))
        want = list(nonzero.scan(held, volume["size"], 0, 65536, 4096, 1000))
        assert [(r["offset"], r["length"]) for r in result["rows"]] == want[:-1] and want[:-1]
        assert result["summary"]["bytes_read"] == volume["size"] and not result["summary"]["read_ended_early"]
    finally:
        web.kill()
        web.wait()


def test_a_job_waits_out_a_web_server_that_takes_requests_and_never_answers(server, fat_image, monkeypatch, tmp_path):  # noqa: F811
    """The third kind (TODO, 2026-11-12): a server that takes each connection and request and then says nothing, a
    stall, where the first test's server refused connections and the second's answered 503. Each attempt ends at the
    read timeout (shortened here to 1 s from 30); the job waits, says so without the host, and recovers."""
    import io

    monkeypatch.setattr(blob, "PATIENT_WAITS", (3, 3, 3, 3))
    monkeypatch.setattr(blob, "TIMEOUT", (1, 1))
    mode = tmp_path / "mode"
    mode.write_text("ok", encoding="utf-8")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    web = subprocess.Popen([sys.executable, str(Path(__file__).parent / "range_server.py"), str(fat_image),
                            str(port), "0.5", str(mode)])
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        server.json("POST", "/api/disks", {"name": "s", "url": f"http://127.0.0.1:{port}/disk.img"}, expect=201)
        disk = server.json("GET", "/api/disks/s")
        label = disk["volumes"][0]["label"]
        job = server.json("POST", vol_url("s", label, "analysis/nonzero-map"), {"min_run": 65536}, expect=202)["job"]
        time.sleep(1.5)
        mode.write_text("stall", encoding="utf-8")          # it takes each request and never answers
        said = None
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            status = next(j for j in server.json("GET", "/api/jobs") if j["id"] == job["id"])
            assert status["status"] == "running", status
            if status.get("source_waiting"):
                said = status["source_waiting"]
                assert "busy_seconds" in status and status["busy_seconds"] <= time.time() - status["started"] + 0.1
                break
            time.sleep(0.2)
        assert said and "did not answer in time" in said and "127.0.0.1" not in said, said
        mode.write_text("ok", encoding="utf-8")             # it answers again
        done = server.wait_job(job["id"], timeout=120)
        assert done["status"] == "done" and done["reads_recovered"] >= 1 and "read_failures" not in done
        assert done["outage_waited_seconds"] >= 2
        took = done["finished"] - done["started"]      # busy_seconds: its time less the waits, while it ran too
        assert abs(done["busy_seconds"] - (took - done["outage_waited_seconds"])) < 0.3 and done["busy_seconds"] > 0
        response, raw = server.request("GET", f"/api/jobs/{job['id']}/result?limit=100")
        result = json.loads(raw)
        volume = disk["volumes"][0]
        with open(fat_image, "rb") as local:
            local.seek(volume["offset"])
            held = io.BytesIO(local.read(volume["size"]))
        want = list(nonzero.scan(held, volume["size"], 0, 65536, 4096, 1000))
        assert [(r["offset"], r["length"]) for r in result["rows"]] == want[:-1] and want[:-1]
        assert result["summary"]["bytes_read"] == volume["size"] and not result["summary"]["read_ended_early"]
    finally:
        mode.write_text("ok", encoding="utf-8")
        web.kill()
        web.wait()
