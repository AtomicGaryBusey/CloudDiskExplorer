"""dissect.database's SQLite reader, held to what a database can be: a page belongs to one place.

SQLite gives each page of a file one use: a page of one table's tree, or one that a single long value runs over into. dissect's
reader takes the numbers as they come. A value's last page that named itself was followed for ever, with the memory growing (the
commit security review of 0f65f69a; every command that reads such a database, browser-history among them, did not end); a tree page
with the same page below it twice, forty levels of them, is as good as endless; and a thousand rows could share one long
value of the whole file. Here each page is taken once in a pass over a table, and the cells of a page hold no more than the page. A
database that says otherwise is damaged or made so, and the reading of that table ends there with an error, which its callers tell."""

from __future__ import annotations


class _Pages:
    """The numbers of the pages used in one pass, as bits: a real Windows.db has millions."""

    def __init__(self):
        self.held: dict[int, bytearray] = {}

    def take(self, number: int) -> bool:
        """Whether the page was free, and is now taken."""
        bits = self.held.setdefault(number >> 12, bytearray(512))
        at, bit = (number & 4095) >> 3, 1 << (number & 7)
        if bits[at] & bit:
            return False
        bits[at] |= bit
        return True


def _local(cell) -> int:
    """How many bytes of a cell's payload are in its own page (SQLite's file format, 1.6)."""
    if cell.size is None or cell.size <= cell.max_payload_size:
        return cell.size or 0
    surplus = cell.min_payload_size + (cell.size - cell.min_payload_size) % (cell.page.sqlite.usable_page_size - 4)
    return surplus if surplus <= cell.max_payload_size else cell.min_payload_size


def _below(page, leaf: bool):
    """The cells of a leaf, or the numbers of the pages below an inner one, in the table's order."""
    if not leaf:
        for cell in page.cells():
            yield cell.left_page
        yield page.right_page
        return
    held = 0
    for cell in page.cells():
        held += _local(cell)
        if held > page.sqlite.page_size:
            raise ValueError(f"page {page.num}: its cells hold more than the page does")
        yield cell


def walk_tree(sqlite, page):
    """Each cell of the leaves under `page` (dissect's walk_tree), no page taken twice."""
    from dissect.database.sqlite3 import sqlite3 as module

    leaves = (module.c_sqlite3.PAGE_TYPE_LEAF_TABLE, module.c_sqlite3.PAGE_TYPE_LEAF_INDEX)
    used = _Pages()
    used.take(page.num)
    leaf = page.header.flags in leaves
    levels = [(_below(page, leaf), leaf)]
    while levels:
        below, leaf = levels[-1]
        found = next(below, None)
        if found is None:
            levels.pop()
        elif leaf:
            found.pages_used = used
            yield found
        else:
            if not used.take(found):
                raise RecursionError(f"page {found} is in the tree twice")
            under = sqlite.page(found)
            leaf = under.header.flags in leaves
            levels.append((_below(under, leaf), leaf))


def _data(cell) -> bytes:
    """A cell's payload (dissect's Cell.data): from its page, and the pages it runs over into until it is whole."""
    from dissect.database.sqlite3 import sqlite3 as module

    if cell.size is None:
        raise module.NoCellData("Cell has no data")
    if not cell._data:
        sqlite, at = cell.page.sqlite, cell._offset + cell._record_offset
        local = _local(cell)
        if cell.size <= cell.max_payload_size:
            cell._data = cell.page.data[at:at + max(cell.size, 4)]
            return cell._data
        used = getattr(cell, "pages_used", None) or _Pages()
        parts, left = [cell.page.data[at:at + local]], cell.size - local
        number = int.from_bytes(cell.page.data[at + local:at + local + 4], "big")
        while number and left > 0:
            if not used.take(number):
                raise ValueError(f"page {number}, which a value runs over into, is used twice")
            page = sqlite.raw_page(number)[:min(left + 4, sqlite.usable_page_size)]
            if len(page) < 5:
                break
            parts.append(page[4:])
            left -= len(page) - 4
            number = int.from_bytes(page[:4], "big")
        cell._data = b"".join(parts)
    return cell._data


def opened(fh, wal=None):
    """The database, read under the rules above; `wal`, a write-ahead log, is this database's own from then on."""
    from dissect.database.sqlite3 import SQLite3
    from dissect.database.sqlite3 import sqlite3 as module

    if module.walk_tree is not walk_tree:
        module.Cell.data = property(_data)
        module.walk_tree = walk_tree
    db = SQLite3(fh, wal=wal) if wal is not None else SQLite3(fh)
    # a page size of 65,536 is written as 1, and that many bytes of each page were read: such a database gave no row
    db.header.page_size = db.page_size
    if db.wal is not None:
        # The newest committed copy of each page, found once: for each page read, every commit was asked for it, and a log can be
        # hundreds of thousands of commits
        latest: dict = {}
        for commit in db.wal.commits:
            latest.update((number, frame) for number, frame in commit.page_map.items() if frame.valid)
        db.wal.commits = [latest]
    return db
