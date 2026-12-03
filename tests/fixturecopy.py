"""Copy test images sparsely: the fixtures are mostly zeros (a 2 GiB VHD holds a few MB), and written densely
they cost several GB of disk per suite run. Same bytes either way; zero blocks just become holes."""

from cdexp.sparse import mark_sparse, punch_hole

from cdexp.winpath import tree_path     # folders removed by their long-path form on Windows

BLOCK = 1 << 20
_ZERO = bytes(BLOCK)


def copyfileobj(src, dst, piece: int = 4096) -> None:
    """Like shutil.copyfileobj, but zero pieces (`piece` bytes: a 1 MiB block of an image often holds a few KiB of
    data) are skipped with a seek and left as holes (the gap APFS fills behind the next write is punched out again)."""
    mark_sparse(dst)   # NTFS fills a skipped gap with allocated zeros unless marked
    pending = 0
    while block := src.read(BLOCK):
        for at in range(0, len(block), piece):
            part = block[at:at + piece]
            if part == _ZERO[:len(part)]:
                dst.seek(len(part), 1)
                pending += len(part)
            else:
                dst.write(part)
                if pending:
                    punch_hole(dst, dst.tell() - len(part) - pending, pending)
                    pending = 0
    dst.truncate()
    if pending:
        punch_hole(dst, dst.tell() - pending, pending)


def copy(source, destination):
    """Like shutil.copy for an image file, written sparsely."""
    with open(source, "rb") as src, open(destination, "wb") as dst:
        copyfileobj(src, dst)
    return destination


def gunzip(name: str, destination):
    """tests/fixtures/NAME (gzip) decompressed, sparsely, to `destination`."""
    import gzip
    from pathlib import Path

    with gzip.open(Path(__file__).parent / "fixtures" / name) as src, open(destination, "wb") as dst:
        copyfileobj(src, dst)
    return destination


def unpack(source, destination):
    """A .gz or .xz fixture decompressed, streamed and sparse, to `destination` (decompressed whole in memory, a
    480 MB image took about 1 GB, charged in full on Windows)."""
    import gzip
    import lzma

    opener = lzma.open if str(source).endswith(".xz") else gzip.open
    with opener(source) as src, open(destination, "wb") as dst:
        copyfileobj(src, dst)
    return destination


def remove(folder, what: str) -> None:
    """Delete an unpacked fixture folder, with a warning for each folder that stays: on Windows an open file cannot
    be removed, and module-scoped tmp_path_factory folders are not removed by tmp_path_retention_policy "failed"
    (test_dedup left 44 GB and test_refs_reader 12 GB in the Windows run of a18774b3)."""
    import gc
    import shutil
    import sys
    import warnings

    gc.collect()                # file objects of disks the tests dropped, closed before their files are deleted
    failed = []
    if sys.version_info >= (3, 12):
        shutil.rmtree(tree_path(folder), onexc=lambda _f, path, exc: failed.append(f"{path}: {exc}"))
    else:                       # 3.10 and 3.11: onerror, with the exception as exc_info
        shutil.rmtree(tree_path(folder), onerror=lambda _f, path, info: failed.append(f"{path}: {info[1]}"))
    if failed:
        warnings.warn(f"{what} not deleted ({len(failed)} paths): {failed[0]}", stacklevel=2)
