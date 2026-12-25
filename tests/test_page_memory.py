"""The memory that remote files' pages are kept in (blob.Pages): one limit for all of them together. Until 2026-12-24 each
file had its own, and a set of N parts held N times as much."""

import gc
import random
import threading

import pytest

from cdexp import blob
from cdexp.parts import ConcatDisk
from test_account import Source as Server

PAGE = blob.PAGE


@pytest.fixture
def memory(monkeypatch):
    shared = blob.Pages(8 * PAGE)
    monkeypatch.setattr(blob, "MEMORY", shared)
    return shared


@pytest.fixture
def serve():
    """serve(data): a web server of it, ended with the test."""
    made = []
    yield lambda data: made.append(Server(data)) or made[-1]
    for server in made:
        server.httpd.shutdown()
        server.httpd.server_close()


def test_the_parts_of_a_set_share_one_limit(memory, serve, tmp_path):
    data = [random.Random(n).randbytes(6 * PAGE) for n in range(5)]
    sources = [serve(d) for d in data]
    disks = [blob.RemoteDisk(s.url, cache_dir=tmp_path / str(n)) for n, s in enumerate(sources)]
    whole = ConcatDisk(disks, [s.url for s in sources])
    held = []
    for at in range(0, whole.size, PAGE):
        whole.seek(at)
        assert whole.read(PAGE) == b"".join(data)[at:at + PAGE]
        held.append(sum(map(len, memory.pages.values())))
        assert held[-1] == memory.bytes
    assert max(held) == 8 * PAGE            # full, and never more
    asked = sum(len(s.asked) for s in sources)
    whole.seek(0)
    assert whole.read() == b"".join(data)   # what was dropped comes from the disk cache, not from the source again
    assert sum(len(s.asked) for s in sources) == asked


def test_a_page_is_its_own_files(memory, serve):
    one, two = serve(b"1" * PAGE), serve(b"2" * PAGE)
    a, b = blob.RemoteDisk(one.url), blob.RemoteDisk(two.url)
    assert (a.read(PAGE), b.read(PAGE)) == (b"1" * PAGE, b"2" * PAGE)
    a._memory.clear()
    assert len(a._memory) == 0 and len(b._memory) == 1 and memory.bytes == PAGE


@pytest.mark.parametrize("closed", [True, False])
def test_a_file_that_is_done_with_gives_its_memory_back(memory, serve, closed):
    source = serve(bytes(3 * PAGE))
    disk = blob.RemoteDisk(source.url)
    disk.read(3 * PAGE)
    assert memory.bytes == 3 * PAGE
    if closed:
        disk.close()
    else:
        del disk
        gc.collect()
    assert memory.bytes == 0 and not memory.pages


def test_the_longest_unused_goes_first_and_the_count_stays_right():
    pages = blob.Pages(3)
    for key in "abc":
        pages.put(key, b"x")
    pages.get("a")
    pages.put("d", b"x")
    assert list(pages.pages) == ["c", "a", "d"]
    pages.put("a", b"xx")                   # another size under the same key
    assert list(pages.pages) == ["d", "a"] and pages.bytes == 3

    def work(seed):
        rng = random.Random(seed)
        for _ in range(3000):
            pages.put(rng.randrange(9), bytes(rng.randrange(3)))
            pages.drop([rng.randrange(9)])

    threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert pages.bytes == sum(map(len, pages.pages.values())) <= 3
