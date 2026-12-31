"""dissect.cstruct's expression evaluator shared its working lists between threads (cdexp/cstructfix.py): two jobs
decoding at once lost event-log records (the cdexp MCP server's eval round r1112)."""

import sys
import threading
from pathlib import Path

from cdexp import cstructfix, evtx

FIXTURES = Path(__file__).parent / "fixtures"


def _threads(work, count=8):
    failures = []

    def run():
        try:
            work()
        except Exception as exc:        # noqa: BLE001 (the failure is the finding)
            failures.append(repr(exc))
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        threads = [threading.Thread(target=run) for _ in range(count)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    finally:
        sys.setswitchinterval(old)
    return failures


def test_a_size_expression_is_evaluated_right_in_many_threads_at_once():
    from dissect.cstruct import cstruct

    cstructfix.patch()
    types = cstruct().load("struct item { uint16 size; char data[(size - 2) * 2 + 1]; };")
    blobs = {n: n.to_bytes(2, "little") + bytes((n - 2) * 2 + 1) + b"tail" for n in range(2, 40)}

    def work():
        for _ in range(60):
            for n, blob in blobs.items():
                assert len(types.item(blob).data) == (n - 2) * 2 + 1
    assert _threads(work) == []


def test_event_logs_decode_alike_in_many_threads():
    logs = [(FIXTURES / name).read_bytes() for name in ("evtx-windows.evtx", "evtx-dissect-testlogx.evtx")]

    def decode(data):
        told = []
        return len(list(evtx.read(data, told))), told
    alone = [decode(data) for data in logs]
    assert [found for found, _ in alone] == [20, 5]

    def work():
        for _ in range(6):
            for data, expect in zip(logs, alone):
                assert decode(data) == expect
    assert _threads(work) == []


def test_the_api_says_the_fix_is_in_place():
    from cdexp.gui import server

    assert cstructfix._patched and "parse-thread-safe" in server.FEATURES


def test_the_api_names_the_commit_it_runs_from(tmp_path):
    """Asked by the MCP server (r1113): a note such as "cdexp 52aa865+" could not be checked against a server."""
    import subprocess
    from pathlib import Path

    from cdexp import about
    from cdexp.gui import server

    repo = Path(about.__file__).resolve().parent.parent
    assert "info-commit" in server.FEATURES
    assert isinstance(server.FEATURES, tuple)           # gui-api.md promises that it does not change: the MCP server asks once
    if not (repo / ".git").exists():
        assert about.commit() is None
        return
    want = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    assert about.commit() == want and len(want) == 40
