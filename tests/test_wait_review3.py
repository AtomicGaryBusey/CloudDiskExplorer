"""The third adversarial review (2026-11-12) of the outage waits: each case was proved by a script before the fix."""

import io
import json
import threading
import time

from cdexp import files
from cdexp.gui import state as gui_state
from cdexp.gui.state import Waits, waiting_on
from test_gui import env, server, vol_url  # noqa: F401 (fixtures)


def _indexed(server, fat_image, name):
    server.json("POST", "/api/disks", {"name": name, "url": str(fat_image)}, expect=201)
    label = next(v for v in server.json("GET", f"/api/disks/{name}")["volumes"] if v["fs_type"] == "fat")["label"]
    job = server.json("POST", vol_url(name, label, "index"), {}, expect=202)["job"]
    assert job is None or server.wait_job(job["id"])["status"] == "done"
    return label, server.app.volume(name, label)


class _Held:
    """A read holding a volume's lock while it waits out an outage, for the block."""

    def __init__(self, name, state, seconds=60):
        self.name, self.state, self.seconds = name, state, seconds
        self.release, self.holding = threading.Event(), threading.Event()

    def __enter__(self):
        def waiter():
            with self.state.fs_lock, waiting_on(self.name) as waiting:
                waiting.ends_in(self.seconds)
                waiting("the disk's source did not answer (HTTP 503); waiting 60 s before trying again (2 of 4)")
                self.holding.set()
                self.release.wait(30)
        self.thread = threading.Thread(target=waiter, daemon=True)
        self.thread.start()
        assert self.holding.wait(5)

    def __exit__(self, *exc):
        self.release.set()
        self.thread.join(5)


def test_every_volume_route_answers_503_and_none_drops_details(server, fat_image):
    """ls, entry, find and zone queued on a volume whose zone was not resolved yet, an @N path queued at any time,
    and entry answered 200 with its details silently missing."""
    label, state = _indexed(server, fat_image, "a")         # no route called yet: the zone is not resolved
    whole = None
    with _Held("a", state):
        for route, query in (("ls", {"path": "/"}), ("entry", {"path": "/big.bin"}), ("find", {"pattern": "big.bin"}),
                             ("zone", {}), ("metadata", {})):
            began = time.monotonic()      # a clock: the route must not queue behind the holder, which is a real wait
            response, raw = server.request("GET", vol_url("a", label, route, **query))
            assert response.status == 503 and json.loads(raw)["code"] == "source_waiting", route
            assert time.monotonic() - began < 5, route
    whole = server.json("GET", vol_url("a", label, "entry", path="/big.bin"))       # the zone is resolved now
    ref = whole["ref"]
    with _Held("a", state):
        for route, query in (("entry", {"path": "/big.bin"}), ("entry", {"path": f"@{ref}"}),
                             ("download", {"path": f"@{ref}"}), ("download", {"path": "/big.bin", "length": "16"})):
            response, raw = server.request("GET", vol_url("a", label, route, **query))
            assert response.status == 503, (route, query)
        # a path the index has no entry at needs no read of the volume: still answered
        assert server.request("GET", vol_url("a", label, "entry", path="/no/such"))[0].status == 404
    assert server.json("GET", vol_url("a", label, "entry", path="/big.bin")) == whole


def test_a_raw_download_under_way_is_not_cut_by_another_reads_wait(server, fat_image):
    label, state = _indexed(server, fat_image, "k")
    size = state.open_volume().size
    pieces, _ = server.app.raw_chunks("k", label, 0, size)
    got = len(next(pieces))                 # under way: the first piece is out
    held = _Held("k", state)
    held.__enter__()
    threading.Timer(2.5, held.release.set).start()      # the wait ends: the download goes on, never refused
    for piece in pieces:
        got += len(piece)
    held.__exit__()
    assert got == size


def test_retry_after_is_the_soonest_wait_and_notifications_keep_their_order():
    waits, ready = Waits(), threading.Barrier(3)

    def wait(seconds):
        waits.ends_in(seconds)
        waits(f"waiting {seconds} s")
        ready.wait(5)
        time.sleep(0.3)
        waits(None)
    threads = [threading.Thread(target=wait, args=(s,)) for s in (15, 120)]
    [t.start() for t in threads]
    ready.wait(5)
    assert 13 <= waits.left() <= 15                     # not the last announced (120)
    [t.join() for t in threads]
    assert waits.left() is None
    waits.ends_in(0.05)
    waits("waiting")
    time.sleep(0.2)
    assert waits.left() == 5                            # over, its read trying again: not 1 (a client's busy loop)
    waits(None)
    # each notification carries the text as it is when it is delivered, one at a time
    shown = []
    told = Waits(shown.append)
    told("a")
    told(None)
    assert shown == ["a", None] and told.telling.acquire(blocking=False)


def test_a_range_from_an_offset_no_handle_can_hold_is_empty():
    for start in (10_240, 1 << 62, 1 << 63, 10 ** 30):
        assert b"".join(files._stream_range(None, None, io.BytesIO(bytes(10_240)), [], 512, 10_000, start, 5)) == b""


def test_a_busy_volume_during_a_wait_says_in_use_not_who_holds_it(server, fat_image):
    label, state = _indexed(server, fat_image, "h")
    with _Held("h", state):
        refused = json.loads(server.request("GET", vol_url("h", label, "metadata"))[1])
    assert refused["error"].startswith(f"volume {label} of h is in use and a read of the disk is waiting out")
    assert gui_state.source_waiting("h") is None
