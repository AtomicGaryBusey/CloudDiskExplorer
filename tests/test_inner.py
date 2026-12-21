

def test_a_renamed_archive_or_image_is_known_by_its_first_bytes():
    """TODO (the owner's GUI requests of 2026-12-18): Open inside was offered by file name only, so a renamed archive
    needed the command line. inner.openable_as reads what the first bytes say, for the viewer to offer it."""
    import gzip
    import io
    import struct
    import zipfile

    from cdexp.inner import openable_as

    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as z:
        z.writestr("notes.txt", "x")
    assert openable_as(packed.getvalue()) == "ZIP archive"
    assert openable_as(gzip.compress(b"x" * 100)) == "gzip data"
    assert openable_as(b"EVF\x09\x0d\x0a\xff\x00" + bytes(100)) == "EWF image (E01)"
    assert openable_as(b"vhdxfile" + bytes(100)) == "VHDX image"
    assert openable_as(bytes(0x8001) + b"CD001" + bytes(10)) == "ISO 9660 image"
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0x80, b"\0\0\0", 0x07, b"\0\0\0", 2048, 100000)
    mbr[510:512] = b"\x55\xaa"
    assert openable_as(bytes(mbr)) == "disk image (MBR)"
    code = bytearray(mbr)
    code[446] = 0x33                                     # boot code where a table is: not a partition table
    assert openable_as(bytes(code)) is None
    assert openable_as(b"%PDF-1.7\n" + bytes(100)) is None and openable_as(b"plain text, no archive") is None
    assert openable_as(b"\xff\xd8\xff\xe0" + bytes(100)) is None     # a JPEG is viewed, not opened inside
