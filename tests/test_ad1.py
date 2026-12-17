"""AD1, FTK Imager's logical image (cdexp/ad1.py, cdexp/archive/ad1fs.py).

Real images: tests/fixtures/ad1-sets.tar.xz, made by the owner with FTK Imager 8.3.0.27 in the Windows 11 VM from a
folder of known files (tests/fixtures/make-ad1-source.ps1; the files' SHA-256s in ad1-sets.json): plain, uncompressed,
encrypted with a password, and encrypted to a test certificate (its private key, made for these images only, in
ad1-sets.json). Larger split sets (four segments) are tested when CDEXP_AD1_LOCAL names the folder holding them.
The damage tests build images by hand, laid out as FTK Imager's are."""

import base64
import hashlib
import io
import json
import os
import struct
import tarfile
import zlib
from pathlib import Path

import pytest

from cdexp import ad1, cli
from cdexp.archive import ArchiveError
from cdexp.archive.ad1fs import Ad1FS
from test_gui import env  # noqa: F401 (fixture)

FIXTURES = Path(__file__).parent / "fixtures"
SETS = FIXTURES / "ad1-sets.tar.xz"
EXPECTED = json.loads((FIXTURES / "ad1-sets.json").read_text(encoding="utf-8")) if SETS.exists() else {}


def _files(path: str, keys=None) -> dict:
    """{path: sha256} of every file `cdexp` reads from the image, through the archive volume."""
    disk = cli.open_any(path, keys)
    try:
        fs = Ad1FS(disk)
        out = {}
        for member in fs.entries():
            if member.kind == "file":
                with fs.open(member) as fh:
                    out[member.path.split("/ad1src/", 1)[1]] = hashlib.sha256(fh.read()).hexdigest()
        return out
    finally:
        disk.close()


@pytest.fixture(scope="module")
def sets(tmp_path_factory):
    if not SETS.exists():
        pytest.skip("tests/fixtures/ad1-sets.tar.xz not made yet")
    folder = tmp_path_factory.mktemp("ad1")
    with tarfile.open(SETS) as tar:
        tar.extractall(folder, filter="data")
    return folder


@pytest.mark.parametrize("name", ["small", "small-nocomp", "v311", "v422"])
def test_plain_images_read_as_the_source(sets, name):
    assert _files(str(sets / f"{name}.ad1")) == EXPECTED["source"]


def test_ftk_imager_3_writes_version_3_and_encrypts_it_the_same_way(sets):
    disk = cli.open_any(str(sets / "v311-pw.ad1"), {"image": {"password": "cdexp-test-only"}})
    try:
        assert Ad1FS(disk).image.version == 3
    finally:
        disk.close()
    assert _files(str(sets / "v311-pw.ad1"), {"image": {"password": "cdexp-test-only"}}) == EXPECTED["source"]


def test_encrypted_with_a_password(sets, env, capsysbinary):  # noqa: F811
    path = str(sets / "small-pw.ad1")
    with pytest.raises(ad1.Ad1Locked, match="password .*is needed"):
        cli.open_any(path)
    with pytest.raises(ad1.Ad1Locked, match="the password does not unlock"):
        cli.open_any(path, {"image": {"password": "wrong"}})
    assert _files(path, {"image": {"password": "cdexp-test-only"}}) == EXPECTED["source"]


def test_encrypted_to_a_certificate(sets, tmp_path):
    path = str(sets / "small-cert.ad1")
    key = base64.b64decode(EXPECTED["test_private_key_der_base64"])
    assert _files(path, {"image": {"keyfile": key}}) == EXPECTED["source"]
    with pytest.raises(ad1.Ad1Locked, match="password .*is needed"):
        cli.open_any(path)
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with pytest.raises(ad1.Ad1Locked, match="private key does not unlock"):
        cli.open_any(path, {"image": {"keyfile": other}})


def test_check_archive_verifies_the_recorded_hashes(sets):
    disk = cli.open_any(str(sets / "small.ad1"))
    try:
        fs = Ad1FS(disk)
        members = [m for m in fs.entries() if m.kind == "file"]
        results = [fs.verify(m) for m in members]
        assert results and all(ok is True and "MD5 and SHA-1" in why for ok, why in results)
        # SHA-256 and SHA-384 from the same read (AD1 records only MD5 and SHA-1; the owner's go-ahead, 2026-12-11)
        import hashlib

        data = fs.open(members[0]).read()
        why = results[0][1]
        assert f"SHA-256 {hashlib.sha256(data).hexdigest()}, SHA-384 {hashlib.sha384(data).hexdigest()}" in why
    finally:
        disk.close()


@pytest.mark.skipif(not os.environ.get("CDEXP_AD1_LOCAL"), reason="CDEXP_AD1_LOCAL names the folder of the split sets")
@pytest.mark.parametrize("name,password", [("ad1src3", None), ("ad1src2", "cdexp-test-only")])
def test_split_sets_of_four_segments(name, password):
    folder = Path(os.environ["CDEXP_AD1_LOCAL"])
    want = {}
    for line in (folder / "source-sha256.txt").read_text(encoding="utf-8-sig").splitlines():
        digest, _, file = line.partition("  ")
        want[file.replace("\\", "/")] = digest.lower()
    keys = {"image": {"password": password}} if password else None
    assert _files(str(folder / f"{name}.ad1"), keys) == want


# -- built by hand: what a damaged or hostile image must not do ------------------------------------------------

def _image(entries: list[dict], chunk_size: int = 65536) -> bytes:
    """A logical image (offset 0 its header): entries as dicts with name, data or kind, laid out as FTK Imager's,
    their offsets patched in by index (next, child)."""
    out = bytearray(LOGICAL_HEADER(chunk_size, b"X:\\src"))
    at = []
    for e in entries:
        at.append(len(out))
        name = e["name"].encode()
        size = e.get("size", len(e.get("data", b"")))
        out += struct.pack("<QQQQQII", 0, 0, 0, 0, size, e.get("kind", 0), len(name)) + name
        out += struct.pack("<Q", 0)
        chunks_at = 0
        if e.get("data") or e.get("pieces"):
            chunks_at = len(out)
            pieces = e.get("pieces") or [zlib.compress(e["data"][i:i + chunk_size])
                                         for i in range(0, len(e["data"]), chunk_size)]
            first = chunks_at + 8 + 8 * (len(pieces) + 1)
            offsets = [first]
            for piece in pieces:
                offsets.append(offsets[-1] + len(piece))
            out += struct.pack(f"<Q{len(offsets)}Q", len(pieces), *offsets) + b"".join(pieces)
        meta_at = len(out)
        out += struct.pack("<QIII", 0, 3, 3, len(str(len(e.get("data", b""))))) + str(len(e.get("data", b""))).encode()
        struct.pack_into("<QQ", out, at[-1] + 16, meta_at, chunks_at)
    for i, e in enumerate(entries):
        if "next" in e:
            struct.pack_into("<Q", out, at[i], at[e["next"]])
        if "child" in e:
            struct.pack_into("<Q", out, at[i] + 8, at[e["child"]])
    struct.pack_into("<Q", out, 36, at[0] if at else 0)
    return bytes(out)


def LOGICAL_HEADER(chunk_size: int, name: bytes) -> bytes:
    head = ad1.LOGICAL + struct.pack("<IIIQQI", 4, 1, chunk_size, 0, 0, len(name)) + b"AD\0\0" + bytes(40)
    return head + name


def test_a_hand_built_image_reads():
    data = _image([{"name": "a.txt", "data": b"hello", "next": 1}, {"name": "d", "kind": 5, "child": 2},
                   {"name": "b.bin", "data": bytes(range(256)) * 600}])
    image = ad1.Ad1Image(io.BytesIO(data))
    assert [("/".join(e.path + [e.name]), e.kind) for e in image.entries] == [
        ("a.txt", "file"), ("d", "dir"), ("d/b.bin", "file")]
    assert ad1.Ad1File(image, image.entries[2]).read() == bytes(range(256)) * 600


def test_loops_and_damage_are_errors():
    looped = _image([{"name": "a", "kind": 5, "child": 1}, {"name": "b", "kind": 5, "child": 0}])
    with pytest.raises(ad1.Ad1Error, match="reached twice"):
        ad1.Ad1Image(io.BytesIO(looped))
    sibling_loop = _image([{"name": "a", "next": 1}, {"name": "b", "next": 0}])
    with pytest.raises(ad1.Ad1Error, match="reached twice"):
        ad1.Ad1Image(io.BytesIO(sibling_loop))
    data = bytearray(_image([{"name": "a", "data": b"x" * 70000}]))
    image = ad1.Ad1Image(io.BytesIO(bytes(data)))
    struct.pack_into("<Q", data, image.entries[0].chunks, 7)           # 7 chunks named for 2 chunks' worth
    with pytest.raises(ad1.Ad1Error, match="7 chunks for 70000 bytes"):
        ad1.Ad1File(ad1.Ad1Image(io.BytesIO(bytes(data))), image.entries[0])
    meta_loop = bytearray(_image([{"name": "a", "data": b"x"}]))
    entry = ad1.Ad1Image(io.BytesIO(bytes(meta_loop))).entries[0]
    meta_at = struct.unpack_from("<Q", meta_loop, entry.offset + 16)[0]
    struct.pack_into("<Q", meta_loop, meta_at, meta_at)                 # an item whose next is itself
    with pytest.raises(ad1.Ad1Error, match="reached twice: a loop, or shared"):
        ad1.Ad1Image(io.BytesIO(bytes(meta_loop)))


def test_a_chunk_that_inflates_past_its_size_is_refused():
    """A 10-byte file whose one chunk inflates to 50 MiB: only its 10 bytes are inflated, and the rest refused."""
    bomb = zlib.compress(bytes(50 << 20))                               # 50 MiB of zeros in a few KiB
    image = ad1.Ad1Image(io.BytesIO(_image([{"name": "a", "size": 10, "pieces": [bomb]}])))
    with pytest.raises(ad1.Ad1Error, match="decompresses to 10 or more bytes, not 10"):
        ad1.Ad1File(image, image.entries[0]).read()


def test_chunk_offsets_out_of_order_are_refused():
    data = bytearray(_image([{"name": "a", "data": b"y" * 100}]))
    image = ad1.Ad1Image(io.BytesIO(bytes(data)))
    struct.pack_into("<Q", data, image.entries[0].chunks + 16, 3)       # the end before the start
    with pytest.raises(ad1.Ad1Error, match="out of order"):
        ad1.Ad1File(ad1.Ad1Image(io.BytesIO(bytes(data))), image.entries[0])


def test_kind_of_and_names():
    assert ad1.kind_of(io.BytesIO(ad1.SEGMENT + bytes(100))) == "ad1"
    assert ad1.kind_of(io.BytesIO(ad1.ADCRYPT + bytes(100))) == "adcrypt"
    assert ad1.kind_of(io.BytesIO(bytes(100))) is None
    assert ad1.segment_names("/x/Case.AD1", 3) == ["/x/Case.AD1", "/x/Case.AD2", "/x/Case.AD3"]
    with pytest.raises(ad1.Ad1Error, match="named X.ad1"):
        ad1.segment_names("/x/case.ad2", 3)
    with pytest.raises(ArchiveError):
        Ad1FS(io.BytesIO(b"not an image" * 10))



# -- automated security review: what a small image could make cdexp read or hold -------------------------------

def test_a_compressed_chunk_longer_than_zlib_makes_is_refused():
    """A chunk table whose one chunk spans far more than zlib makes of a chunk was read whole into memory."""
    image = ad1.Ad1Image(io.BytesIO(_image([{"name": "a", "size": 10, "pieces": [bytes(200_000)]}], chunk_size=1024)))
    with pytest.raises(ad1.Ad1Error, match="a compressed chunk longer than"):
        ad1.Ad1File(image, image.entries[0])


def test_metadata_unused_is_not_kept_and_a_shared_chain_is_refused():
    data = bytearray(_image([{"name": "a", "data": b"x", "next": 1}, {"name": "b", "data": b"y"}]))
    image = ad1.Ad1Image(io.BytesIO(bytes(data)))
    first, second = image.entries
    shared = struct.unpack_from("<Q", data, first.offset + 16)[0]
    struct.pack_into("<Q", data, second.offset + 16, shared)            # b's metadata is a's chain
    with pytest.raises(ad1.Ad1Error, match="reached twice: a loop, or shared by two entries"):
        ad1.Ad1Image(io.BytesIO(bytes(data)))
    big = bytearray(_image([{"name": "a", "data": b"x"}]))
    meta_at = struct.unpack_from("<Q", big, ad1.Ad1Image(io.BytesIO(bytes(big))).entries[0].offset + 16)[0]
    item = struct.pack("<QIII", 0, 9, 0x7777, 500_000) + bytes(500_000)   # a type nothing uses, half a MiB
    struct.pack_into("<Q", big, meta_at, len(big))
    big += item
    entry = ad1.Ad1Image(io.BytesIO(bytes(big))).entries[0]
    assert 0x7777 not in entry.meta and entry.meta[3] == "1"


def test_paths_past_their_cap_are_refused():
    """Folders nested deep with long names made paths of megabytes, joined for every entry."""
    entries = [{"name": "n" * 3000 + str(i), "kind": 5, "child": i + 1} for i in range(12)] + [{"name": "f"}]
    with pytest.raises(ad1.Ad1Error, match="paths longer than 32768 characters"):
        ad1.Ad1Image(io.BytesIO(_image(entries)))


def test_a_chunk_without_its_adler32_is_refused():
    """The zlib truncation audit (2026-10-24): a chunk whose zlib stream lacks its Adler-32 trailer gave all its bytes
    with nothing checked them."""
    data = b"hello, AD1" * 100
    image = ad1.Ad1Image(io.BytesIO(_image([{"name": "a", "size": len(data), "pieces": [zlib.compress(data)[:-4]]}])))
    with pytest.raises(ad1.Ad1Error, match="chunk 0 is cut short"):
        ad1.Ad1File(image, image.entries[0]).read()


def test_a_remote_set_names_its_segments_without_the_query_and_keeps_it(monkeypatch):
    """The engineering review's D-521 (2026-12-15): a set opened by URL was named from "case.ad1?sig=..." (refused as
    not X.ad1), and its other segments got URLs without the query (an Azure SAS signature). The name comes from the
    URL's path, and each segment's URL keeps the query."""
    import struct

    from cdexp import cli

    header = (ad1.SEGMENT.ljust(24, b"\0") + struct.pack("<IIQ", 1, 3, 1 << 20)).ljust(512, b"\0")
    asked = []

    def opened(path, cache_dir=None):
        asked.append(path)
        raise OSError("stop here")
    monkeypatch.setattr(cli, "open_source", opened)
    with pytest.raises(SystemExit, match="stop here"):
        cli._open_ad1("https://acct.blob.core.windows.net/c/case.ad1?sv=1&sig=abc", io.BytesIO(header + bytes(512)))
    assert asked == ["https://acct.blob.core.windows.net/c/case.ad2?sv=1&sig=abc"]
