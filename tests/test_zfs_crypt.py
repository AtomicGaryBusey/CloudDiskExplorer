"""ZFS native encryption (cdexp/zfs/crypt.py): tank2/enc, AES-256-GCM with a passphrase, made by OpenZFS 2.2.2
(tests/fixtures/zfs/make-pools.sh, whose passphrase is the fixture's own, `cdexp-zfs-test`)."""

import hashlib
import io
import lzma
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from cdexp import cli  # noqa: E402
from cdexp.disk import get_volume, volumes  # noqa: E402
from cdexp.zfs import blkptr, crypt, dmu, dsl, label  # noqa: E402
from cdexp.zfs.volume import ZfsFS, ZfsLocked, ZfsWrongPassword  # noqa: E402
from test_gui import env, server  # noqa: E402,F401 (fixtures)

FIXTURES = Path(__file__).parent / "fixtures" / "zfs"
PASSPHRASE = "cdexp-zfs-test"
ENC = "0:zfs68"


def _want() -> dict:
    out = {}
    for line in (FIXTURES / "tank2.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split(None, 1)
        if path.startswith("./enc/"):
            out[path[len("./enc/"):]] = digest
    return out


@pytest.fixture(scope="module")
def tank2(tmp_path_factory):
    path = tmp_path_factory.mktemp("zfsenc") / "tank2.img"
    path.write_bytes(lzma.decompress((FIXTURES / "tank2.img.xz").read_bytes()))
    yield path
    path.unlink()


def _mos(path):
    data = path.read_bytes()
    entries, = struct.unpack_from("<Q", data, 512 + 72)
    first, last = struct.unpack_from("<QQ", data, entries * 512 + 32)
    part = data[first * 512:(last + 1) * 512]

    def read_at(offset, length):
        return part[offset:offset + length]
    ub = label.read(read_at, len(part)).active
    return read_at, dmu.ObjectSet(read_at, blkptr.parse(ub.rootbp, ub.byteorder))


def _key_entries(path):
    read_at, mos = _mos(path)
    enc = next(d for d in dsl.datasets(mos, "tank2") if d.name == "tank2/enc")
    key_obj = mos.zap(mos.dnode(enc.dir_obj))["com.datto:crypto_key_obj"]
    return read_at, mos, enc, dict(mos.zap(mos.dnode(key_obj)))


def test_the_passphrase_unwraps_the_key_and_a_wrong_one_is_said(tank2):
    """PBKDF2-HMAC-SHA1 over the key object's salt gives the wrapping key, and AES-GCM with the GUID, suite and
    version as authenticated data gives a 32-byte master key and a 64-byte HMAC key. A wrong passphrase fails the
    tag and says so; a key format, suite or cost this does not read is refused by name, not tried."""
    _read_at, _mos_, _enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    assert len(key.master) == 32 and len(key.hmac) == 64 and key.suite == 8
    with pytest.raises(crypt.KeyError_, match="the passphrase does not open"):
        crypt.unwrap(entries, b"cdexp-zfs-tesT")
    for change, words in [({"keyformat": 1}, "a raw key is 32 bytes"), ({"keyformat": 9}, "key format 9"),
                          ({"DSL_CRYPTO_SUITE": 5}, "does not open"),     # a CCM suite: the GCM-wrapped key fails
                          ({"DSL_CRYPTO_SUITE": 99}, "suite 99"), ({"pbkdf2iters": 0}, "0 PBKDF2 iterations"),
                          ({"pbkdf2iters": 10**9}, "more than this runs"),
                          ({"DSL_CRYPTO_MASTER_KEY_1": b"short"}, "not the sizes")]:
        with pytest.raises(crypt.KeyError_, match=words):
            crypt.unwrap({**entries, **change}, PASSPHRASE.encode())


def test_an_encrypted_dataset_is_locked_then_read_with_its_passphrase(tank2):
    """Listed and locked without its passphrase (cdexp_encrypted "zfs"); a wrong one is said; with the right one every
    file reads to the hash the VM recorded, its attributes from the encrypted system attributes."""
    from cdexp import disk

    d = disk.open_source(str(tank2))
    vol = next(v for v in volumes(d) if v.label == ENC)
    assert vol.fs is None and vol.fh.cdexp_encrypted == "zfs"
    with pytest.raises(ZfsLocked):
        ZfsFS(vol.fh, 68)
    with pytest.raises(ZfsWrongPassword):
        ZfsFS(vol.fh, 68, password="wrong")
    fs = ZfsFS(vol.fh, 68, password=["wrong", PASSPHRASE])          # several, tried in turn
    got, modes = {}, set()
    for e in fs.entries():
        if e.kind == "file":
            got[e.path[1:]] = hashlib.sha256(fs.open(e).read()).hexdigest()
            modes.add(e.attributes)
    assert got == _want() and modes == {0o100644} and fs.problems == []
    d.close()


def test_a_block_whose_tag_does_not_hold_is_refused(tank2):
    """A real encrypted block decrypts with its own tag; the same block with one bit of its stored tag changed (the
    checksum, over the ciphertext, still holds) is refused, never given as data."""
    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    bp = next(b for obj in range(1, 200) for b in (os_.dnode(obj).blkptrs if os_.dnode(obj).type == 19 else [])
              if b.ciphertext and not b.hole)
    stored = read_at(blkptr.VDEV_DATA_START + bp.dvas[0].offset, bp.psize)
    assert blkptr.verify(bp, stored)
    crypt.decrypt(key, bp.raw, bp.little, bp.type, stored)
    bent = bytearray(bp.raw)
    bent[127] ^= 1
    with pytest.raises(blkptr.BlockError, match="tag does not hold"):
        crypt.decrypt(key, bytes(bent), bp.little, bp.type, stored)
    with pytest.raises(blkptr.BlockError, match="its dataset's key is not given"):
        blkptr.read(read_at, bp)


def test_the_cli_unlocks_an_encrypted_dataset(tank2, env, monkeypatch, capsys):  # noqa: F811
    cli.main(["add", "pool", str(tank2)])
    with pytest.raises(SystemExit, match=rf"zfs-encrypted; unlock it first with `cdexp unlock pool -v {ENC}"):
        cli.main(["ls", "pool", "-v", ENC, "/"])
    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    with pytest.raises(SystemExit, match="the passphrase does not open this ZFS dataset"):
        cli.main(["unlock", "pool", "-v", ENC, "--password-stdin"])
    monkeypatch.setattr("sys.stdin", io.StringIO(f"wrong\n{PASSPHRASE}\n"))       # tried in order
    cli.main(["unlock", "pool", "-v", ENC, "--password-stdin"])
    with pytest.raises(SystemExit, match="is a ZFS dataset without native encryption"):
        cli.main(["unlock", "pool", "-v", "0:zfs54", "--passphrase", "x"])
    disk = cli.open_any(str(tank2))
    unlocked = get_volume(disk, ENC, keys=cli.load_keys("pool"))
    assert (unlocked.encryption, unlocked.unlocked, unlocked.fs_type) == ("zfs", True, "zfs")
    capsys.readouterr()
    cli.main(["info", "pool"])
    assert "zfs (key saved)" in capsys.readouterr().out
    disk.close()


def test_the_gui_unlocks_an_encrypted_dataset(tank2, env, server):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "gui-pool", "url": str(tank2)}, expect=201)
    vols = {v["label"]: v for v in server.json("GET", "/api/disks/gui-pool")["volumes"]}
    assert vols[ENC]["encryption"] == "zfs" and vols[ENC]["locked"]
    base = f"/api/disks/gui-pool/volumes/{ENC}"
    assert server.json("GET", f"{base}/ls?path=/", expect=423)["code"] == "locked"
    assert server.json("POST", f"{base}/unlock", {"passphrase": "wrong-guess"}, expect=422)["code"] == "bad_key"
    assert server.json("POST", f"{base}/unlock", {"passphrase": PASSPHRASE})["encryption"] == "zfs"
    vols = {v["label"]: v for v in server.json("GET", "/api/disks/gui-pool")["volumes"]}
    assert vols[ENC]["fs_type"] == "zfs" and not vols[ENC]["locked"]
    assert "unlocked with the saved passphrase" in vols[ENC]["description"]
    job = server.json("POST", f"{base}/index", {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    names = {e["name"] for e in server.json("GET", f"{base}/ls?path=/")}
    assert names >= {"hello.txt", "text.txt"}
    bodies = b"".join(server.bodies)
    assert PASSPHRASE.encode() not in bodies and b"wrong-guess" not in bodies
    server.json("POST", "/api/disks/gui-pool/volumes/0:zfs54/unlock", {"password": "x"}, expect=409)


def test_a_dnode_block_is_authenticated_whole(tank2):
    """The commit review of d1a48120: a dnode block's encrypted bonus areas (each file's attributes) were decrypted
    without their tag. Now the tag is checked over them and over the authenticated rest, rebuilt as OpenZFS builds
    it: a real dnode block passes, and one changed bit in an encrypted bonus, in a dnode's core or in a block
    pointer's properties is refused."""
    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    meta = os_.meta
    bp = meta.blkptrs[0]
    for _level in range(meta.nlevels - 1):              # down to the first level-0 dnode block
        child = blkptr.read(read_at, bp, None, key)
        bp = blkptr.parse(child[:128])
    assert bp.type == crypt.DNODE_TYPE and bp.level == 0 and bp.ciphertext
    stored = read_at(blkptr.VDEV_DATA_START + bp.dvas[0].offset, bp.psize)
    from cdexp.zfs.blkptr import decompress

    plain = decompress(bp, crypt.decrypt(key, bp.raw, bp.little, bp.type, stored))
    assert plain[:1] != b"\0" or any(plain[512 * i] for i in range(len(plain) // 512))
    if bp.compression not in (0, 2):
        pytest.skip("the dnode block is compressed: its stored bytes are not dnodes to bend in place")
    sa_dnode = next(i for i in range(len(stored) // 512) if stored[512 * i] and stored[512 * i + 4] == 44)
    at = 512 * sa_dnode
    for where in (at + 64 + 128 + 5, at + 10, at + 64 + 48):    # encrypted bonus, bonuslen, a pointer's blk_prop
        bent = bytearray(stored)
        bent[where] ^= 1
        with pytest.raises(blkptr.BlockError, match="tag does not hold"):
            crypt.decrypt(key, bp.raw, bp.little, bp.type, bytes(bent))


def test_plaintext_in_place_of_an_encrypted_block_is_refused(tank2):
    """The commit review of 2d0155af: a file block whose crypt bit is cleared (or made embedded) was read as plaintext
    in an encrypted dataset. With the dataset's key in use it is refused."""
    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    bp = next(b for obj in range(1, 200) for b in (os_.dnode(obj).blkptrs if os_.dnode(obj).type == 19 else [])
              if b.ciphertext and not b.hole)
    for bit in (61, 39):                                # the crypt bit cleared; the embedded bit set
        raw = bytearray(bp.raw)
        prop = int.from_bytes(raw[48:56], "little") ^ (1 << bit)
        raw[48:56] = prop.to_bytes(8, "little")
        bent = blkptr.parse(bytes(raw))
        with pytest.raises(blkptr.BlockError, match="an encrypted type that is not encrypted"):
            blkptr.read(read_at, bent, None, key)
    from cdexp import disk

    d = disk.open_source(str(tank2))
    try:
        vol = next(v for v in volumes(d) if v.label == ENC)
        fs = ZfsFS(vol.fh, 68, password=PASSPHRASE)
        assert fs.problems == []            # the whole tree authenticated (Z-6b): nothing left unchecked to say
    finally:
        d.close()


def test_an_unwrapped_key_is_kept_and_a_costly_one_not_tried(tank2, monkeypatch):
    """A listing opens an encrypted dataset again and again: its key is unwrapped once per key object and passphrase.
    A key object asking for more PBKDF2 iterations than this runs is refused before any are run."""

    _read_at, _mos_, _enc, entries = _key_entries(tank2)
    crypt._UNWRAPPED.clear()
    derived: list = []                 # PBKDF2 runs asked for: counted, not timed
    pbkdf2 = hashlib.pbkdf2_hmac
    monkeypatch.setattr(crypt.hashlib, "pbkdf2_hmac",
                        lambda name, word, salt, count, length: derived.append(count) or pbkdf2(name, word, salt, min(count, 10**6), length))
    first = crypt.unwrap(entries, PASSPHRASE.encode())
    again = crypt.unwrap(entries, PASSPHRASE.encode())
    assert again is first and len(derived) == 1
    with pytest.raises(crypt.KeyError_, match="does not open"):
        crypt.unwrap(entries, b"another")                       # a different passphrase is not the kept one
    derived.clear()
    with pytest.raises(crypt.KeyError_, match="not tried"):
        crypt.unwrap({**entries, "pbkdf2iters": crypt.WRAPPING_ITERATIONS_MAX + 1}, PASSPHRASE.encode())
    assert derived == []


def test_a_pointer_claiming_another_type_or_level_is_refused(tank2):
    """The commit review of 69386a6a: the refusal of plaintext judged the pointer's own type, so one claiming a type
    that is not encrypted passed. Now a pointer must carry its object's type and its place's level, and with a key a
    level-0 block of an encrypted object must be ciphertext, judged by the dnode."""
    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    obj = next(o for o in range(1, 200) if os_.dnode(o).type == 19 and os_.dnode(o).maxblkid == 0)
    node = os_.dnode(obj)
    for kind, crypt_bit in ((25, False), (19, False)):          # claims "other uint8[]"; or keeps 19, crypt cleared
        raw = bytearray(node.blkptrs[0].raw)
        prop = int.from_bytes(raw[48:56], "little")
        prop = (prop & ~(0xFF << 48)) | (kind << 48)
        prop = prop & ~(1 << 61) if not crypt_bit else prop
        raw[48:56] = prop.to_bytes(8, "little")
        node.blkptrs[0] = blkptr.parse(bytes(raw))
        with pytest.raises(dmu.DmuError, match="refused"):
            os_.block(node, 0)


def test_the_tree_of_pointers_is_authenticated_from_the_key_down(tank2, monkeypatch):
    """Z-6b: the object set's portable and local MACs (HMAC-SHA512 with the dataset's HMAC key), every indirect
    block's MAC of the blocks below it (SHA-512 over their authenticated forms) and each authenticated block's HMAC
    are checked, so no pointer is followed that the key does not vouch for. Each is bent in turn and refused; a key
    of version 0 is refused by name."""
    import hmac

    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    good = blkptr.read(read_at, enc.bp)
    assert crypt.objset_macs_hold(key, good)
    for at in (704, 712 + 7, 720, 752, 64 + 48, 3):        # type, flags, either MAC, a meta pointer's prop, nblkptr
        bent = bytearray(good)
        bent[at] ^= 1
        assert not crypt.objset_macs_hold(key, bytes(bent)), at
    real = blkptr.read

    def bend_objset(read_at_, bp, problems=None, key_=None, salt=None):
        data = real(read_at_, bp, problems, key_)
        return data[:720] + bytes([data[720] ^ 1]) + data[721:] if bp.type == 11 else data
    monkeypatch.setattr(blkptr, "read", bend_objset)
    with pytest.raises(dmu.DmuError, match="object set's MACs do not hold"):
        dmu.ObjectSet(read_at, enc.bp, key=key)
    monkeypatch.setattr(blkptr, "read", real)

    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    top = os_.meta.blkptrs[0]
    indirect = blkptr.read(read_at, top, None, key)
    assert hmac.compare_digest(crypt.indirect_mac(indirect), top.raw[112:128])

    def bend_indirect(read_at_, bp, problems=None, key_=None, salt=None):
        data = real(read_at_, bp, problems, key_)
        return data[:48] + bytes([data[48] ^ 1]) + data[49:] if bp.level > 0 else data   # a child's blk_prop
    monkeypatch.setattr(blkptr, "read", bend_indirect)
    os_._cache.clear()
    with pytest.raises(dmu.DmuError, match="indirect block's MAC of the blocks below it does not hold"):
        os_.dnode(1)
    monkeypatch.setattr(blkptr, "read", real)

    master = os_.dnode(1).blkptrs[0]                        # the ZPL master node: authenticated, not encrypted
    assert master.encrypted and not master.ciphertext
    stored = read_at(blkptr.VDEV_DATA_START + master.dvas[0].offset, master.psize)
    assert hmac.compare_digest(crypt.block_hmac(key, stored), master.raw[112:128])
    with pytest.raises(blkptr.BlockError, match="authenticated block's MAC does not hold"):
        blkptr._plain(master, stored[:-1] + bytes([stored[-1] ^ 1]), key)
    with pytest.raises(crypt.KeyError_, match="version 0"):
        crypt.unwrap({**entries, "DSL_CRYPTO_VERSION": 0}, PASSPHRASE.encode())


def test_a_hole_is_one_thing_to_the_mac_tree_and_to_the_reader(tank2, monkeypatch):
    """The commit review of e2d015f8: the MAC tree took a pointer whose DVA 0 is zero for a hole (as OpenZFS does)
    while the reader still read its other DVAs. Now a hole is that everywhere, no copy of it is read, and a real
    pointer turned into one (DVA 0 zeroed, DVA 1 kept) changes its authenticated form, so its parent's MAC fails."""
    raw = bytearray(128)
    raw[16:32] = (1).to_bytes(8, "little") + (8).to_bytes(8, "little")        # DVA 1 set, DVA 0 zero
    raw[48:56] = ((1 << 63) | (2 << 32)).to_bytes(8, "little")
    bp = blkptr.parse(bytes(raw))
    assert bp.hole and bp.dvas == []
    assert blkptr.read(lambda o, n: pytest.fail("a hole's copy was read"), bp) == bytes(bp.lsize)
    assert crypt._bp_auth(bytes(raw), True) == bytes(32)
    # DVA 0 with an offset but no size: no hole to OpenZFS or to the MAC tree, so none to the reader either (it was
    # read as zeros, a hole by its sizes); it has no copy to read, and is refused
    odd = bytearray(128)
    odd[8:16] = (8).to_bytes(8, "little")
    odd[48:56] = ((1 << 63) | (2 << 32)).to_bytes(8, "little")
    odd_bp = blkptr.parse(bytes(odd))
    assert not odd_bp.hole and crypt._bp_auth(bytes(odd), True) != bytes(32)
    with pytest.raises(blkptr.BlockError, match="no copy of the block"):
        blkptr.read(lambda o, n: bytes(n), odd_bp)

    read_at, _mos_, enc, entries = _key_entries(tank2)
    key = crypt.unwrap(entries, PASSPHRASE.encode())
    os_ = dmu.ObjectSet(read_at, enc.bp, key=key)
    real = blkptr.read

    def hollow(read_at_, bp_, problems=None, key_=None, salt=None):
        data = real(read_at_, bp_, problems, key_)
        if bp_.level == 1:                          # the first child's DVA 0 zeroed: a hole to the reader now too
            data = bytes(16) + data[16:]
        return data
    monkeypatch.setattr(blkptr, "read", hollow)
    os_._cache.clear()
    with pytest.raises(dmu.DmuError, match="indirect block's MAC of the blocks below it does not hold"):
        for obj in range(0, 64):
            os_.dnode(obj)


@pytest.fixture(scope="module")
def tank9(tmp_path_factory):
    path = tmp_path_factory.mktemp("zfsenc9") / "tank9.img"
    path.write_bytes(lzma.decompress((FIXTURES / "tank9-sdb.img.xz").read_bytes()))
    yield path
    path.unlink()


def _tank9_want(name: str) -> dict:
    out = {}
    for line in (FIXTURES / "tank9.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split(None, 1)
        if path.startswith(f"./{name}/"):
            out[path[len(f"./{name}/"):]] = digest
    return out


def test_ccm_and_raw_and_hex_keys_open_their_datasets(tank9):
    """tank9 (make-pools-2.sh extras): AES-256-CCM with a passphrase, and AES-256-GCM with keyformat=raw and
    keyformat=hex key files. Each opens with its own secret, every file the VM's and the tree authenticated; a wrong
    one is said in the dataset's own terms (passphrase, or key); a key file of the wrong shape is said so."""
    from cdexp import disk

    secrets = {"ccm": PASSPHRASE, "raw": (FIXTURES / "tank9-raw.key").read_bytes(),
               "hex": (FIXTURES / "tank9-hex.key").read_bytes()}
    d = disk.open_source(str(tank9))
    try:
        vols = {v.description.split("'")[1].split("/")[-1]: v for v in volumes(d) if ":zfs" in v.label}
        for name, secret in secrets.items():
            vol = vols[name]
            obj = int(vol.label.split("zfs")[1])
            assert vol.fs is None and vol.fh.cdexp_encrypted == "zfs"
            fs = ZfsFS(vol.fh, obj, password=secret)
            got = {e.path[1:]: hashlib.sha256(fs.open(e).read()).hexdigest() for e in fs.entries() if e.kind == "file"}
            assert got == _tank9_want(name) and fs.problems == [], name
            wrong = {"ccm": "wrong", "raw": bytes(32), "hex": b"00" * 32}[name]
            words = "the passphrase does not open" if name == "ccm" else "the key does not open"
            with pytest.raises(ZfsWrongPassword, match=words):
                ZfsFS(vol.fh, obj, password=wrong)
        with pytest.raises(ZfsWrongPassword, match="a raw key is 32 bytes: not this dataset's raw key file"):
            ZfsFS(vols["raw"].fh, int(vols["raw"].label.split("zfs")[1]), password=b"short")
        with pytest.raises(ZfsWrongPassword, match="a hex key is 64 hexadecimal characters"):
            ZfsFS(vols["hex"].fh, int(vols["hex"].label.split("zfs")[1]), password=b"zz" * 32)
    finally:
        d.close()


def test_the_cli_and_gui_open_a_dataset_with_its_key_file(tank9, env, server, capsys, tmp_path):  # noqa: F811
    """`cdexp unlock --keyfile` and the GUI's keyfile_base64 open a keyformat=raw dataset and save the key as a key
    file (base64 in the private keys file), as LUKS key files are; a CCM dataset opens with its passphrase."""
    import base64

    from cdexp import disk

    d = disk.open_source(str(tank9))
    labels = {v.description.split("'")[1].split("/")[-1]: v.label for v in volumes(d) if ":zfs" in v.label}
    d.close()
    cli.main(["add", "nine", str(tank9)])
    with pytest.raises(SystemExit, match="a raw key is 32 bytes: not this dataset's raw key file"):
        cli.main(["unlock", "nine", "-v", labels["raw"], "--keyfile", str(FIXTURES / "tank9-hex.key")])
    wrong_hex = tmp_path / "wrong-hex.key"
    wrong_hex.write_text("00" * 32 + "\n", encoding="utf-8")               # the right shape, not this dataset's key
    with pytest.raises(SystemExit, match="the key does not open this ZFS dataset"):
        cli.main(["unlock", "nine", "-v", labels["hex"], "--keyfile", str(wrong_hex)])
    cli.main(["unlock", "nine", "-v", labels["raw"], "--keyfile", str(FIXTURES / "tank9-raw.key")])
    cli.main(["unlock", "nine", "-v", labels["ccm"], "--passphrase", PASSPHRASE])
    keys = cli.load_keys("nine")
    assert keys[labels["raw"]] == {"keyfile": (FIXTURES / "tank9-raw.key").read_bytes()}
    reopened = cli.open_any(str(tank9))                  # the saved key file opens the dataset again
    try:
        vol = get_volume(reopened, labels["raw"], keys=keys)
        assert (vol.encryption, vol.unlocked, vol.fs_type) == ("zfs", True, "zfs")
    finally:
        reopened.close()
    capsys.readouterr()
    cli.main(["info", "nine"])
    out = capsys.readouterr().out
    assert out.count("zfs (key saved)") == 2

    server.json("POST", "/api/disks", {"name": "gui-nine", "url": str(tank9)}, expect=201)
    base = f"/api/disks/gui-nine/volumes/{labels['hex']}"
    hexkey = base64.b64encode((FIXTURES / "tank9-hex.key").read_bytes()).decode()
    wrong = base64.b64encode(b"00" * 32).decode()
    assert server.json("POST", f"{base}/unlock", {"keyfile_base64": wrong}, expect=422)["code"] == "bad_key"
    assert server.json("POST", f"{base}/unlock", {"keyfile_base64": hexkey})["encryption"] == "zfs"
    vols = {v["label"]: v for v in server.json("GET", "/api/disks/gui-nine")["volumes"]}
    assert not vols[labels["hex"]]["locked"] and vols[labels["hex"]]["fs_type"] == "zfs"
    assert server.json("POST", f"{base}/unlock", {"keyfile_base64": "%%%"}, expect=400)["code"] == "bad_request"


def test_a_dnodes_bonus_room_is_openzfs_dn_max_bonus_len():
    """The engineering review's D-204 (2026-12-15): with a spill block pointer the room left out every block pointer
    but one, so a dnode with a spill pointer and two or three block pointers had 128 or 256 bytes too many, the AEAD
    input was wrong and the block failed. OpenZFS: from DN_BONUS (after nblkptr block pointers) to DN_SPILL_BLKPTR
    (the slots' last 128 bytes) with the spill flag, else to the slots' end."""
    from cdexp.zfs.crypt import bonus_room

    for slots in (1, 2, 4):
        for nblkptr in (1, 2, 3):
            if 64 + nblkptr * 128 > slots * 512 - 128:
                continue                       # no room left: not a dnode OpenZFS writes
            end = slots * 512
            assert bonus_room(slots, nblkptr, 0) == end - (64 + nblkptr * 128)
            assert bonus_room(slots, nblkptr, 4) == (end - 128) - (64 + nblkptr * 128)
    assert bonus_room(1, 1, 0) == 320 and bonus_room(1, 1, 4) == 192 and bonus_room(1, 2, 4) == 64
