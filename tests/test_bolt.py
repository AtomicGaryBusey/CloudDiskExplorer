"""bolt databases (cdexp/bolt.py), on files made here byte by byte: whole ones, and ones damaged in each way the reader checks."""

import io
import struct

import pytest

from cdexp import bolt

SIZE = 4096
LEAF, BRANCH, FREELIST = bolt.LEAF, bolt.BRANCH, bolt.FREELIST


def leaf(number, items, over=0):
    """A leaf page: items are (key, value) or (key, value, True) for a bucket."""
    head, body, table = [], b"", 16 + 16 * len(items)
    for i, (key, value, *bucket) in enumerate(items):
        head.append(struct.pack("<IIII", int(bool(bucket)), table + len(body) - (16 + 16 * i), len(key), len(value)))
        body += key + value
    return struct.pack("<QHHI", number, LEAF, len(items), over) + b"".join(head) + body


def branch(number, children):
    head, body, table = [], b"", 16 + 16 * len(children)
    for i, (key, child) in enumerate(children):
        head.append(struct.pack("<IIQ", table + len(body) - (16 + 16 * i), len(key), child))
        body += key
    return struct.pack("<QHHI", number, BRANCH, len(children), 0) + b"".join(head) + body


def sub(root):
    return struct.pack("<QQ", root, 0)


def inline(items):
    return struct.pack("<QQ", 0, 0) + leaf(0, items)


def meta(number, txid, root, pages, freelist=2, size=SIZE, version=2):
    body = struct.pack("<IIIIQQQQQ", bolt.MAGIC, version, size, 0, root, 0, freelist, pages, txid)
    return struct.pack("<QHHI", number, bolt.META, 0, 0) + body + struct.pack("<Q", bolt._fnv64a(body))


def free(number, freed=()):
    return struct.pack("<QHHI", number, FREELIST, len(freed), 0) + b"".join(struct.pack("<Q", n) for n in freed)


def make(pages: dict, metas=None, count=None, size=SIZE) -> bytes:
    count = count or max(pages) + 1
    metas = metas or (meta(0, 6, 3, count, size=size), meta(1, 5, 3, count, size=size))
    out = bytearray(count * size)
    for number, raw in {0: metas[0], 1: metas[1], 2: free(2), **pages}.items():
        out[number * size:number * size + len(raw)] = raw
    return bytes(out)


def opened(data):
    return bolt.Bolt(io.BytesIO(data), len(data))


def tree(bucket):
    return {k: tree(v) if isinstance(v, bolt.Bucket) else v for k, v in bucket.items()}


GOOD = {3: leaf(3, [(b"big", sub(4), True), (b"key", b"value"), (b"small", inline([(b"a", b"1"), (b"b", b"")]), True)]),
        4: branch(4, [(b"a", 5), (b"m", 6)]), 5: leaf(5, [(b"a", b"x"), (b"b", b"y")]), 6: leaf(6, [(b"m", b"z")])}


def test_buckets_branches_and_the_page_inside_a_value():
    db = opened(make({**GOOD, 2: free(2, [7, 8])}, count=9))
    assert tree(db.root) == {b"big": {b"a": b"x", b"b": b"y", b"m": b"z"}, b"key": b"value",
                             b"small": {b"a": b"1", b"b": b""}}
    assert db.whole and db.said == [] and db.freed == 2 and db.meta.txid == 6
    assert tree(db.root) and db.whole              # read again: nothing is taken for a page named twice
    assert db.root.values() == {b"key": b"value"}
    assert db.root.bucket(b"big").values()[b"m"] == b"z" and db.root.bucket(b"key") is None
    assert db.root.bucket(b"none", b"a") is None


def test_a_page_that_runs_over_into_the_next():
    long = b"v" * 6000
    db = opened(make({3: leaf(3, [(b"k", long)], over=1)}, count=5))
    assert tree(db.root) == {b"k": long} and db.whole


def test_the_meta_page_with_the_later_transaction_is_used():
    pages = {3: leaf(3, [(b"state", b"old")]), 4: leaf(4, [(b"state", b"new")])}
    for first, second in (((6, 4), (5, 3)), ((4, 3), (5, 4))):
        db = opened(make(pages, (meta(0, *first, 5), meta(1, *second, 5))))
        assert tree(db.root) == {b"state": b"new"} and db.said == []


@pytest.mark.parametrize("size", [512, 4096, 16384, 65536])
def test_one_damaged_meta_page_is_said_and_the_other_used(size):
    pages = {3: leaf(3, [(b"state", b"old")]), 4: leaf(4, [(b"state", b"new")])}
    metas = [meta(0, 6, 4, 5, size=size), meta(1, 5, 3, 5, size=size)]
    for damaged, state in ((0, b"old"), (1, b"new")):
        both = list(metas)
        both[damaged] = both[damaged][:40] + b"\xff" + both[damaged][41:]
        db = opened(make(pages, both, size=size))
        assert tree(db.root) == {b"state": state}
        assert len(db.said) == 1 and f"meta page {damaged} cannot be used (its checksum is wrong)" in db.said[0]
        assert "one transaction older" in db.said[0]


@pytest.mark.parametrize("data,why", [
    (b"", "ends before"), (b"SQLite format 3\0" * 1000, "no bolt magic"),
    (make(GOOD, (meta(0, 6, 3, 7)[:-1] + b"\0", meta(1, 5, 3, 7)[:-1] + b"\0")), "checksum"),
    (make(GOOD, (meta(0, 6, 3, 7, version=3), meta(1, 5, 3, 7, version=3))), "version 3"),
    (make(GOOD, (meta(0, 6, 9, 7), meta(1, 5, 0, 7))), "root page 9"),
    (make(GOOD, (meta(0, 6, 3, 7, size=5000), meta(1, 5, 3, 7, size=5000))), "a page size of 5000")])
def test_both_meta_pages_bad_is_refused_with_the_reason(data, why):
    with pytest.raises(bolt.NotBolt, match=why):
        opened(data)


def _swap(pages, number, raw):
    return {**pages, number: raw}


@pytest.mark.parametrize("pages,left,why", [
    # a page that points to itself, and two that point to each other
    (_swap(GOOD, 4, branch(4, [(b"a", 4), (b"m", 6)])), {b"m": b"z"}, "page 4 is named twice"),
    (_swap(GOOD, 6, branch(6, [(b"m", 4)])), {b"a": b"x", b"b": b"y"}, "page 4 is named twice"),
    # one page below it twice
    (_swap(GOOD, 4, branch(4, [(b"a", 5), (b"m", 5)])), {b"a": b"x", b"b": b"y"}, "page 5 is named twice"),
    # outside those in use, a meta page, another page's number, another kind
    (_swap(GOOD, 4, branch(4, [(b"a", 5), (b"m", 700)])), {b"a": b"x", b"b": b"y"}, "page 700 is not one of the 7"),
    (_swap(GOOD, 4, branch(4, [(b"a", 5), (b"m", 1)])), {b"a": b"x", b"b": b"y"}, "page 1 is not one of the 7"),
    (_swap(GOOD, 6, leaf(8, [(b"m", b"z")])), {b"a": b"x", b"b": b"y"}, "page 6 says it is page 8"),
    (_swap(GOOD, 6, free(6)), {b"a": b"x", b"b": b"y"}, "page 6 is of the kind 0x10"),
    # counts past the page
    (_swap(GOOD, 6, leaf(6, [])[:10] + b"\xff\xff" + leaf(6, [])[12:]), {b"a": b"x", b"b": b"y"}, "counts 65535 keys"),
    (_swap(GOOD, 4, branch(4, [])[:10] + b"\xff\xff" + branch(4, [])[12:]), {}, "counts 65535 pages"),
    # runs over past the end
    (_swap(GOOD, 6, leaf(6, [(b"m", b"z")], over=9)), {b"a": b"x", b"b": b"y"}, "page 6 runs over 9 more")])
def test_a_damaged_page_is_left_out_and_said(pages, left, why):
    db = opened(make(pages))
    found = tree(db.root)
    assert found[b"big"] == left and found[b"key"] == b"value"      # the rest is still read
    assert not db.whole and any(why in p and "big" in p for p in db.problems), db.problems


@pytest.mark.parametrize("field,value", [(4, 60000), (4, 0), (8, 0xFFFFFFFF), (12, 0xFFFFFFFF)])
def test_a_key_outside_its_page_is_left_out_and_said(field, value):
    raw = bytearray(GOOD[5])
    struct.pack_into("<I", raw, 16 + field, value)
    db = opened(make(_swap(GOOD, 5, bytes(raw))))
    assert tree(db.root)[b"big"] == {b"b": b"y", b"m": b"z"}
    assert [p for p in db.problems if "key 0 of page 5 lies outside it" in p]


def test_a_bucket_that_names_a_page_of_another_ends_there():
    # a bucket in itself: with no owner of each page this went on without end
    pages = {3: leaf(3, [(b"a", sub(4), True), (b"b", sub(4), True)]), 4: leaf(4, [(b"in", sub(3), True), (b"k", b"v")])}
    db = opened(make(pages))
    assert tree(db.root) == {b"a": {b"in": {}, b"k": b"v"}, b"b": {}}
    assert sum("another bucket's too" in p for p in db.problems) == 2


def test_a_file_cut_short_says_so():
    db = opened(make(GOOD)[:6 * SIZE])
    assert tree(db.root)[b"big"] == {b"a": b"x", b"b": b"y"}
    assert "page 6 is past the end of the file" in db.problems[0]


def test_a_bucket_value_cut_short_and_a_wrong_page_inside_one():
    db = opened(make({3: leaf(3, [(b"a", b"\1\2", True), (b"b", struct.pack("<QQ", 0, 0) + b"\0" * 4, True),
                                  (b"c", struct.pack("<QQ", 0, 0) + branch(0, []), True), (b"k", b"v")])}))
    assert tree(db.root) == {b"b": {}, b"c": {}, b"k": b"v"} and len(db.problems) == 3


def test_the_limits_are_said(monkeypatch):
    monkeypatch.setattr(bolt, "MAX_BOLT_KEYS", 3)
    db = opened(make(GOOD))
    tree(db.root)
    assert db.problems == ["more than 3 keys, or 536870912 bytes of them and their values: the rest are not read"]
    monkeypatch.setattr(bolt, "MAX_BOLT_DEPTH", 1)
    db = opened(make(GOOD))
    assert db.root.bucket(b"big").values() == {} and "more than 1 pages deep" in db.problems[0]
    monkeypatch.setattr(bolt, "MAX_BOLT_PAGE", 100)
    db = opened(make(GOOD))
    assert tree(db.root) == {} and "over the 100 read of one" in db.problems[0]
    monkeypatch.setattr(bolt, "MAX_BOLT", 100)
    with pytest.raises(bolt.NotBolt, match="over the 100 read"):
        opened(make(GOOD))


def test_a_read_that_fails_is_a_problem_and_a_source_that_does_not_answer_is_raised():
    class Bad(io.BytesIO):
        error = OSError(5, "Input/output error")

        def read(self, n=-1):
            if self.tell() == 6 * SIZE:
                raise self.error
            return super().read(n)
    data = make(GOOD)
    db = bolt.Bolt(Bad(data), len(data))
    assert tree(db.root)[b"big"] == {b"a": b"x", b"b": b"y"} and "page 6 could not be read" in db.problems[0]
    from cdexp.blob import RemoteError

    Bad.error = RemoteError("gone")
    db = bolt.Bolt(Bad(data), len(data))
    with pytest.raises(RemoteError):
        tree(db.root)


def test_times_and_numbers_as_go_writes_them():
    at = 1_700_000_000
    raw = b"\1" + struct.pack(">qIh", at + 62135596800, 5, -1)
    assert bolt.go_time(raw) == at * 10**9 + 5
    assert bolt.go_time(b"\1" + struct.pack(">qIh", at + 62135596800, 5, 120)) == at * 10**9 + 5     # an offset of 2 h
    assert bolt.go_time(b"\2" + struct.pack(">qIhb", at + 62135596800, 0, 1, 7)) == at * 10**9
    assert bolt.go_time(b"\1" + struct.pack(">qIh", 0, 0, -1)) is None and bolt.go_time(None) is None
    for bad in (b"\1abc", b"\3" + raw[1:], raw[:9] + b"\xff" * 4 + raw[13:]):
        with pytest.raises(ValueError):
            bolt.go_time(bad)
    assert bolt.uvarint(b"\xac\x02") == 300 and bolt.varint(b"\xd8\x04") == 300 and bolt.varint(b"\x03") == -2
    with pytest.raises(ValueError):
        bolt.uvarint(b"\xff" * 3)


def _over_one_another(count, pages):
    """A leaf over `pages` pages whose values all run to its end (the cdexp lead's file, 2026-12-30)."""
    table, total = 16 + 16 * count, pages * SIZE
    head = b"".join(struct.pack("<IIII", 0, table + i - (16 + 16 * i), 1, total - table - i - 1) for i in range(count))
    return (struct.pack("<QHHI", 3, LEAF, count, pages - 1) + head).ljust(total, b"v")


def test_values_over_the_same_bytes_are_given_once():
    data = make({3: _over_one_another(200, 512)}, count=3 + 512)
    db = opened(data)
    assert sum(map(len, db.root.values().values())) < len(data) and not db.whole
    assert "key 1 of page 3 lies over one before it" in db.problems[0]


def test_pages_that_run_over_into_the_same_ones_are_read_once(monkeypatch):
    children, over = 200, 511
    pages = {3: branch(3, [(b"%03d" % i, 4 + i) for i in range(children)])}
    pages.update({4 + i: leaf(4 + i, [(b"%03d" % i, b"v")], over=over) for i in range(children)})
    data, read = make(pages, count=4 + children + over), []
    db = opened(data)
    exact = db._exact
    monkeypatch.setattr(db, "_exact", lambda at, length, number: read.append(length) or exact(at, length, number))
    assert db.root.values() == {b"000": b"v"} and "named twice" in db.problems[0]
    assert sum(read) < 2 * len(data)


def test_a_page_run_over_into_is_no_other_buckets_nor_a_free_list():
    db = opened(make({3: leaf(3, [(b"a", sub(4), True), (b"b", sub(5), True)]), 4: leaf(4, [(b"k", b"v")], over=1), 5: leaf(5, [(b"x", b"y")])}, count=7))
    assert tree(db.root) == {b"a": {b"k": b"v"}, b"b": {}} and "page 5 is another bucket's too" in db.problems[0]
    db = opened(make({3: leaf(3, [(b"a", sub(4), True)]), 4: leaf(4, [])}, (meta(0, 6, 3, 5, freelist=4), meta(1, 5, 3, 5, freelist=4))))
    assert db.whole is True and db.said                          # (page 4 is no list of free pages: said, and it is still the bucket's)
    assert tree(db.root) == {b"a": {}}


def test_a_bucket_of_one_name_is_read_once_and_a_damaged_key_hides_none_after_it():
    """The page was the bucket's by its name, so as many of one name as fit read the same long page as often."""
    db = opened(make({3: leaf(3, [(b"same", sub(4), True)] * 50 + [(b"\xff", b"damaged"), (b"last", b"x")]), 4: leaf(4, [(b"a", b"1")])}))
    assert len(list(db.root.buckets())) == 1 and db.root.values() == {b"\xff": b"damaged", b"last": b"x"}
    assert not db.whole and "named twice" in db.problems[0]


def test_a_page_of_damaged_keys_in_a_bucket_with_a_long_name_ends_soon(monkeypatch):
    """The name, of 60 MiB in the worst case, was decoded for each damaged key (the commit security review of 7633af85)."""
    class Name(bytes):
        def decode(self, *how):
            raise AssertionError("the whole name was decoded")
    assert bolt._shown((Name(b"n" * 1000),)) == "n" * 80
    page = bytearray(leaf(3, [(b"k%d" % n, b"v") for n in range(20)]))
    for n in range(20):
        struct.pack_into("<I", page, 16 + 16 * n + 4, 60000)
    monkeypatch.setattr(bolt, "MAX_BOLT_KEYS", 5)
    db = opened(make({3: bytes(page)}))
    assert db.root.values() == {} and len(db.problems) == 7 and "more than 5 keys" in db.problems[-1]


def test_the_bytes_given_have_a_limit(monkeypatch):
    data = make({3: leaf(3, [(b"%d" % i, b"v" * 100) for i in range(9)])})
    monkeypatch.setattr(bolt, "MAX_BOLT_GIVEN", 350)
    db = opened(data)
    assert len(db.root.values()) == 3 and len(db.problems) == 1 and "350 bytes" in db.problems[0]
    assert db.root.values() == {} and len(db.problems) == 1
