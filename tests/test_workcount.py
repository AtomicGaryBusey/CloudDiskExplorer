"""The counts tests use in place of clocks (workcount.py): that they see the work, stop it, and never pass blind."""

import sys
import threading
import types

import pytest
from workcount import Bytes, TooMuchWork, at_most

SOURCE = '''
def loop(n):
    for _ in range(n):
        pass

def listed(n):
    return [x for x in range(n)]

def summed(n):
    return sum(x for x in range(n))

def swallowed(n):
    try:
        loop(n)
    except:
        pass

def renamed(n):
    try:
        loop(n)
    except BaseException as exc:
        raise ValueError("damaged") from exc
'''


@pytest.fixture
def module(tmp_path):
    path = tmp_path / "worked.py"
    path.write_text(SOURCE, encoding="utf-8")
    made = types.ModuleType("worked")
    made.__file__ = str(path)
    exec(compile(SOURCE, str(path), "exec"), made.__dict__)
    return made


@pytest.mark.parametrize("name", ["loop", "listed", "summed"])
def test_each_pass_of_a_loop_is_counted_on_every_python(module, name):
    """A comprehension on one line too: Python 3.12 runs it in the function's own frame, 3.11 in one of its own."""
    with at_most(10_000, module) as done:
        getattr(module, name)(1000)
    assert 1000 <= done[0] <= 4100
    with pytest.raises(TooMuchWork):
        with at_most(10_000, module):
            getattr(module, name)(10**12)           # stopped where it is: this would run for hours


def test_a_stop_that_is_swallowed_or_renamed_still_fails(module):
    with pytest.raises(TooMuchWork):
        with at_most(100, module):
            module.swallowed(1000)
    with pytest.raises(TooMuchWork):
        with at_most(100, module):
            module.renamed(1000)
    with pytest.raises(TooMuchWork):
        with at_most(100, module):
            with pytest.raises(ValueError):         # the error the test expects, for the wrong reason
                module.renamed(1000)
    with pytest.raises(KeyError):                   # another error within the count is left as it is
        with at_most(100, module):
            module.loop(1)
            raise KeyError("x")


def test_a_count_that_sees_nothing_is_an_error(module):
    with pytest.raises(AssertionError, match="blind"):
        with at_most(100, module):
            pass
    with pytest.raises(AssertionError, match="blind"):
        with at_most(100, module):
            thread = threading.Thread(target=module.loop, args=(10,))      # work in another thread is not seen
            thread.start()
            thread.join()


def test_another_tracer_is_put_back(module):
    def other(frame, event, arg):
        return None

    before = sys.gettrace()
    try:
        sys.settrace(other)
        with at_most(100, module):
            module.loop(1)
        assert sys.gettrace() is other
        with pytest.raises(TooMuchWork):
            with at_most(1, module):
                module.loop(10)
        assert sys.gettrace() is other
    finally:
        sys.settrace(before)


def test_bytes_searched_and_copied_are_counted():
    data = Bytes(b"a" * 90 + b"b" + b"c" * 9, times=3)
    assert data.find(b"b") == bytes(data).find(b"b") == 90 and data.gone_over == 90
    assert data.find(b"x", 50) == -1 and data.gone_over == 140
    assert data.find(b"b", -20, -5) == 90 and data.gone_over == 150       # as bytes.find takes them
    assert data.rfind(b"c", 0, None) == 99 and data.gone_over == 151
    assert data[:] is data and data[0] == 97 and data.gone_over == 151
    rest = data[10:]
    assert rest == b"a" * 80 + b"b" + b"c" * 9 and data.gone_over == 241
    with pytest.raises(TooMuchWork):
        rest[1:]                                    # a slice's own slices count with the file
