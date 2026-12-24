"""bulkhash: the hashes of much data, computed by Windows (CNG) on Windows ARM64 and by hashlib everywhere else. The whole
point is that no digest changes, and that a hash Windows cannot finish gives no digest at all."""

import array
import gc
import hashlib
import mmap
import os
import random
import sys
import threading
import time

import pytest

from cdexp import bulkhash, doctor

NAMES = list(bulkhash.ALGORITHMS)
windows = pytest.mark.skipif(sys.platform != "win32", reason="CNG is Windows' own")

# FIPS 180-4's examples (NIST's "abc", two-block and empty messages) and RFC 1321's for MD5
TWO_BLOCKS = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
LONG_BLOCKS = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
               b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
VECTORS = [
    ("md5", b"", "d41d8cd98f00b204e9800998ecf8427e"),
    ("md5", b"abc", "900150983cd24fb0d6963f7d28e17f72"),
    ("md5", b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    ("sha1", b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("sha1", b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
    ("sha1", TWO_BLOCKS, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    ("sha256", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("sha256", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("sha256", TWO_BLOCKS, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    ("sha384", b"abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    ("sha384", LONG_BLOCKS, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712"
                            "fcc7c71a557e2db966c3e9fa91746039"),
    ("sha512", b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    ("sha512", LONG_BLOCKS, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
]


def expected(name, data=b""):
    return hashlib.new(name, data, usedforsecurity=False)


@pytest.fixture
def fresh(monkeypatch):
    """Nothing chosen yet, and no CDEXP_HASHLIB of this machine's."""
    monkeypatch.setattr(bulkhash, "_chosen", {})
    monkeypatch.delenv("CDEXP_HASHLIB", raising=False)


@pytest.fixture
def cng(fresh, monkeypatch):
    """Every algorithm by CNG, on any Windows (x64 too), however fast this Python is."""
    monkeypatch.setattr(bulkhash, "offered", lambda: True)
    monkeypatch.setattr(bulkhash, "FASTER", 0)


# -- the digests --------------------------------------------------------------------------------------------------

@windows
@pytest.mark.parametrize("name, data, digest", VECTORS)
def test_the_published_vectors(name, data, digest):
    assert bulkhash.CngHash(name, data).hexdigest() == digest


@windows
@pytest.mark.parametrize("name", NAMES)
def test_random_data_in_random_pieces_is_hashlibs_digest(name, monkeypatch):
    seed = random.randrange(1 << 32)
    rng = random.Random(seed)
    monkeypatch.setattr(bulkhash, "PIECE", 1000)        # one update takes several calls too
    for size in (1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 999, 1000, 1001, 70_000, 300_000):
        data = rng.randbytes(size)
        ours, at = bulkhash.CngHash(name), 0
        while at < size:
            n = rng.choice((0, 1, 63, 64, 65, 1000, 4096, 100_000))
            ours.update(data[at:at + n])
            at += n
        assert ours.digest() == expected(name, data).digest(), (seed, size)


@windows
@pytest.mark.parametrize("name", NAMES)
def test_it_describes_itself_as_hashlib_does(name):
    ours, theirs = bulkhash.CngHash(name), expected(name)
    assert (ours.name, ours.digest_size, ours.block_size) == (theirs.name, theirs.digest_size, theirs.block_size)
    assert ours.digest() == theirs.digest() and ours.hexdigest() == theirs.hexdigest()


@windows
def test_a_digest_and_a_copy_in_the_middle_leave_the_hash_as_it_was():
    ours = bulkhash.CngHash("sha256", b"one")
    assert ours.hexdigest() == ours.hexdigest() == expected("sha256", b"one").hexdigest()
    other = ours.copy()
    ours.update(b"two")
    other.update(b"three")
    assert ours.hexdigest() == expected("sha256", b"onetwo").hexdigest()
    assert other.hexdigest() == expected("sha256", b"onethree").hexdigest()
    assert (other.name, other.digest_size, other.block_size) == ("sha256", 32, 64)


@windows
def test_what_hashlib_takes_is_taken_and_what_it_refuses_is_refused(tmp_path):
    data = random.randbytes(40_000)
    path = tmp_path / "f"
    path.write_bytes(data)
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        for given in (data, bytearray(data), memoryview(data), memoryview(bytearray(data)), memoryview(data)[17:30_001],
                      memoryview(data).cast("I"), array.array("H", data), mapped):
            assert bulkhash.CngHash("sha256", given).digest() == expected("sha256", given).digest(), type(given)
    ours = bulkhash.CngHash("sha256", b"abc")
    for wrong in ("abc", None, 3, memoryview(data)[::2]):
        with pytest.raises((TypeError, BufferError)) as theirs:
            hashlib.sha256().update(wrong)
        with pytest.raises(theirs.type):
            ours.update(wrong)
    assert ours.hexdigest() == VECTORS[7][2]        # a refused argument is not a failed hash
    held = bytearray(data)
    ours.update(held)
    held.clear()                                    # and the buffer is given back


@windows
@pytest.mark.skipif(os.environ.get("CDEXP_TEST_LARGE_HASH") != "1", reason="over 4 GiB: only with CDEXP_TEST_LARGE_HASH=1")
def test_more_than_4_gib_in_one_update_and_in_one_hash(tmp_path):
    size = (4 << 30) + 4097
    path = tmp_path / "large"
    from cdexp import sparse

    with open(path, "wb") as fh:
        sparse.mark_sparse(fh)
        for at in (0, (1 << 30) - 3, (4 << 30) - 5, size - 9):
            fh.seek(at)
            fh.write(b"evidence!")
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
        assert len(mapped) == size
        assert bulkhash.CngHash("sha256", mapped).digest() == expected("sha256", mapped).digest()


# -- threads and handles ------------------------------------------------------------------------------------------

@windows
def test_several_threads_hash_at_once_and_one_hash_takes_updates_from_several():
    data = [random.randbytes(1 << 20) for _ in range(8)]
    found, shared = [None] * 8, bulkhash.CngHash("sha256")
    block = random.randbytes(4096)

    def work(i):
        ours = bulkhash.CngHash("sha512")
        for at in range(0, 1 << 20, 10_007):
            ours.update(data[i][at:at + 10_007])
        found[i] = ours.digest()
        for _ in range(200):
            shared.update(block)            # the same bytes from each: any order gives one digest
            shared.digest()
    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert found == [expected("sha512", d).digest() for d in data]
    assert shared.digest() == expected("sha256", block * 1600).digest()


@windows
def test_an_update_waits_for_the_one_before_it_on_the_same_hash(monkeypatch):
    ours, inside, most = bulkhash.CngHash("sha256"), [0], [0]

    class Slow(_Api):
        def BCryptHashData(self, *args):
            inside[0] += 1
            most[0] = max(most[0], inside[0])
            time.sleep(0.02)
            inside[0] -= 1
            return super().BCryptHashData(*args)
    ours._api = Slow()
    threads = [threading.Thread(target=ours.update, args=(b"x",)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert most == [1] and ours.digest() == expected("sha256", b"xxxx").digest()


@windows
def test_other_threads_run_while_windows_hashes():
    data = bytes(256 << 20)
    ours = bulkhash.CngHash("md5")              # the slowest: about half a second
    worker = threading.Thread(target=ours.update, args=(data,))
    turns = 0
    worker.start()
    while worker.is_alive():
        time.sleep(0.001)
        turns += 1
    assert turns >= 10                          # with the GIL held, this thread gets one or two


@windows
def test_every_handle_is_closed_when_its_object_goes():
    api = _Api()
    open_handles = set()

    class Counting(_Api):
        def BCryptDuplicateHash(self, handle, new, *rest):
            status = super().BCryptDuplicateHash(handle, new, *rest)
            open_handles.add(new._obj.value)
            return status

        def BCryptDestroyHash(self, handle):
            open_handles.discard(handle.value)
            return super().BCryptDestroyHash(handle)
    ours = bulkhash.CngHash("sha256", b"abc")
    ours._api = Counting()
    copies = [ours.copy() for _ in range(5)]
    assert len(open_handles) == 5
    assert copies[0].hexdigest() == VECTORS[7][2] and len(open_handles) == 5    # a digest's own copy is closed
    open_handles.add(ours._handle.value)
    del copies, ours
    gc.collect()
    assert not open_handles and api


class _Api:
    """bcrypt.dll's functions, for a test to stand in front of one."""

    def __getattr__(self, name):
        return getattr(bulkhash._bcrypt(), name)

    def BCryptHashData(self, *args):
        return bulkhash._bcrypt().BCryptHashData(*args)

    def BCryptDuplicateHash(self, *args):
        return bulkhash._bcrypt().BCryptDuplicateHash(*args)

    def BCryptDestroyHash(self, *args):
        return bulkhash._bcrypt().BCryptDestroyHash(*args)


# -- errors -------------------------------------------------------------------------------------------------------

NO_MEMORY = -0x3FFFFFE9         # STATUS_NO_MEMORY, 0xC0000017


@windows
def test_an_error_in_the_middle_is_raised_and_no_digest_comes_after_it(cng, monkeypatch):
    class Failing(_Api):
        calls = 0

        def BCryptHashData(self, *args):
            self.calls += 1
            return NO_MEMORY if self.calls == 2 else super().BCryptHashData(*args)
    ours = bulkhash.new("sha256")
    ours._api = Failing()
    ours.update(b"one")
    with pytest.raises(bulkhash.BulkHashError, match="go on with a sha256 hash.*0xC0000017"):
        ours.update(b"two")
    for more in (ours.digest, ours.hexdigest, ours.copy, lambda: ours.update(b"three")):
        with pytest.raises(bulkhash.BulkHashError, match="no digest"):
            more()
    assert not issubclass(bulkhash.BulkHashError, OSError)      # not to be read as evidence that could not be read
    assert bulkhash.choice("sha256").cng                        # and nothing changed over to hashlib


@windows
def test_an_error_in_the_copy_or_at_the_end_gives_no_digest(monkeypatch):
    for name, what in (("BCryptDuplicateHash", "copy"), ("BCryptFinishHash", "finish")):
        ours = bulkhash.CngHash("sha256", b"abc")
        api = _Api()
        monkeypatch.setattr(api, name, lambda *args: NO_MEMORY, raising=False)
        ours._api = api
        with pytest.raises(bulkhash.BulkHashError, match=f"{what} a sha256 hash"):
            ours.digest()


@windows
def test_an_error_at_the_start_leaves_it_to_hashlib_from_then_on(cng, monkeypatch):
    assert isinstance(bulkhash.sha256(), bulkhash.CngHash)
    api = _Api()
    monkeypatch.setattr(api, "BCryptCreateHash", lambda *args: NO_MEMORY, raising=False)
    monkeypatch.setattr(bulkhash, "_bcrypt", lambda: api)
    ours = bulkhash.sha256(b"abc")
    assert type(ours) is type(hashlib.sha256()) and ours.hexdigest() == VECTORS[7][2]
    chosen = bulkhash.choice("sha256")
    assert not chosen.cng and chosen.failed and "0xC0000017" in chosen.why
    assert not bulkhash.choice("sha512").cng and bulkhash.choice("sha512").failed       # one not tried before too


@pytest.mark.parametrize("error", [OSError("no such dll"), AttributeError("function not found")])
def test_a_windows_without_it_leaves_it_to_hashlib(cng, monkeypatch, error):
    def load():
        raise error
    monkeypatch.setattr(bulkhash, "_dll", None)
    monkeypatch.setattr(bulkhash, "_load", load)
    assert bulkhash.sha256(b"abc").hexdigest() == VECTORS[7][2]
    assert bulkhash.choice("sha256") == (False, str(error), True)


def test_another_digest_than_hashlibs_leaves_it_to_hashlib(cng, monkeypatch):
    class Wrong:
        def __init__(self, name):
            pass

        def update(self, data):
            pass

        def digest(self):
            return b"wrong"
    monkeypatch.setattr(bulkhash, "CngHash", Wrong)
    assert bulkhash.sha256(b"abc").hexdigest() == VECTORS[7][2]
    assert bulkhash.choice("sha256").failed and "differs" in bulkhash.choice("sha256").why


# -- which one ----------------------------------------------------------------------------------------------------

def test_only_where_it_is_clearly_faster(fresh, monkeypatch):
    monkeypatch.setattr(bulkhash, "offered", lambda: True)
    speeds = {"theirs": 1.0, "ours": 0.5}

    def seconds(make, data):
        made = make()
        return speeds["ours" if made == "ours" else "theirs"], b"same"
    monkeypatch.setattr(bulkhash, "_seconds", seconds)
    monkeypatch.setattr(bulkhash, "CngHash", lambda name: "ours")
    assert bulkhash.choice("sha256").cng
    speeds["ours"] = 0.9
    assert bulkhash.choice("sha256").cng            # compared once: one process does not change its mind
    slower = bulkhash.choice("md5")
    assert not slower.cng and not slower.failed and "1.1 times" in slower.why


def test_everywhere_else_it_is_hashlib_itself(fresh, monkeypatch):
    monkeypatch.setattr(bulkhash, "_load", lambda: pytest.fail("bcrypt.dll was loaded"))
    monkeypatch.setattr(bulkhash, "_dll", None)
    for platform, built in (("linux", "linux-aarch64"), ("darwin", "macosx-11.0-arm64"), ("win32", "win-amd64")):
        monkeypatch.setattr(sys, "platform", platform)
        monkeypatch.setattr(bulkhash.sysconfig, "get_platform", lambda built=built: built)
        for name in NAMES:
            assert type(bulkhash.new(name, usedforsecurity=False)) is type(expected(name))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(bulkhash.sysconfig, "get_platform", lambda: "win-arm64")
    assert bulkhash.offered()


@windows
def test_cdexp_hashlib_uses_hashlib_for_everything(cng, monkeypatch):
    data = random.randbytes(100_000)
    both = []
    for value in ("", "0", "1"):
        monkeypatch.setenv("CDEXP_HASHLIB", value)
        made = [bulkhash.md5(data, usedforsecurity=False), bulkhash.sha1(data, usedforsecurity=False),
                bulkhash.sha256(data), bulkhash.sha384(data), bulkhash.sha512(data)]
        assert {isinstance(m, bulkhash.CngHash) for m in made} == {value != "1"}
        both.append([m.hexdigest() for m in made])
    assert both[0] == both[1] == both[2] == [expected(n, data).hexdigest() for n in ("md5", "sha1", "sha256", "sha384", "sha512")]


def test_an_algorithm_it_does_not_have_is_hashlibs():
    assert bulkhash.new("blake2b", b"abc").digest() == hashlib.blake2b(b"abc").digest()
    with pytest.raises(ValueError):
        bulkhash.new("no such hash")


# -- doctor -------------------------------------------------------------------------------------------------------

def _doctor(monkeypatch, choices):
    monkeypatch.setattr(bulkhash, "offered", lambda: True)
    monkeypatch.setattr(bulkhash, "choice", lambda name: choices.get(name, bulkhash.Choice(False, "1.0 times")))
    monkeypatch.setattr(bulkhash, "sha256", hashlib.sha256)
    return {f["item"]: f for f in doctor.python_findings(speed=122)}


def test_doctor_says_which_one_is_used(fresh, monkeypatch):
    found = _doctor(monkeypatch, {"sha256": bulkhash.Choice(True, "15 times")})
    line = found["hashes of disks and files"]
    assert line["status"] == doctor.OK and line["means"] is None
    assert line["found"].startswith("SHA-256 by Windows (CNG); MD5, SHA-1, SHA-384, SHA-512 by this Python; SHA-256 ")
    assert "but not the SHA-256 of disks" in found["SHA-256 speed"]["means"]


def test_doctor_warns_when_windows_failed_and_names_the_setting(fresh, monkeypatch):
    found = _doctor(monkeypatch, {"sha256": bulkhash.Choice(False, "status 0xC0000017", failed=True)})
    line = found["hashes of disks and files"]
    assert line["status"] == doctor.WARNING and "SHA-256: status 0xC0000017" in line["means"]
    assert "but not" not in found["SHA-256 speed"]["means"]
    monkeypatch.setenv("CDEXP_HASHLIB", "1")
    assert "(CDEXP_HASHLIB is set)" in _doctor(monkeypatch, {})["hashes of disks and files"]["found"]


def test_doctor_has_no_such_line_where_there_is_no_choice(monkeypatch):
    monkeypatch.setattr(bulkhash, "offered", lambda: False)
    assert "hashes of disks and files" not in {f["item"] for f in doctor.python_findings(speed=2000)}
