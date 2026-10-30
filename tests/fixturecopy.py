"""Copy test images sparsely: the fixtures are mostly zeros (a 2 GiB VHD holds a few MB), and written densely
they cost several GB of disk per suite run. Same bytes either way; zero blocks just become holes."""

from cdexp.sparse import mark_sparse

BLOCK = 1 << 20
_ZERO = bytes(BLOCK)


def copyfileobj(src, dst) -> None:
    """Like shutil.copyfileobj, but zero blocks are skipped with a seek (the file system leaves a hole)."""
    mark_sparse(dst)   # NTFS fills a skipped gap with allocated zeros unless marked
    while block := src.read(BLOCK):
        if block == _ZERO[:len(block)]:
            dst.seek(len(block), 1)
        else:
            dst.write(block)
    dst.truncate()


def copy(source, destination):
    """Like shutil.copy for an image file, written sparsely."""
    with open(source, "rb") as src, open(destination, "wb") as dst:
        copyfileobj(src, dst)
    return destination
