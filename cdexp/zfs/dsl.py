"""ZFS datasets: from the MOS's object directory down the DSL to each dataset, its children and its snapshots.

The object directory's `root_dataset` names the root DSL directory. A DSL directory's bonus (dsl_dir_phys_t) gives
its head dataset (dd_head_dataset_obj, at byte 8) and the ZAP of its child directories (dd_child_dir_zapobj, at 32).
A dataset's bonus (dsl_dataset_phys_t) gives its snapshot-names ZAP (ds_snapnames_zapobj, at 32), its creation time
and txg (48, 56), its GUID (112), its flags (120) and its root block pointer (ds_bp, at 128), which is the dataset's
own object set. A head dataset's snapshots are datasets of their own, named DATASET@SNAPSHOT.

The pool's own bookkeeping directories, exactly $MOS, $FREE and $ORIGIN, are not listed as datasets; any other
name beginning with "$" is listed and flagged (a name in a ZAP is the image's to write: the commit review of 6f5012a6).
A name part holding "/", "@", a backslash or any character str.isprintable() refuses (controls, NUL, format
characters such as bidi and zero-width ones, line and paragraph separators), none of which a ZFS tool lets a
dataset be named, is shown with those escaped (\\xNN, \\uNNNN) and said; an empty part is shown as \\(empty).
The escape is reversible, so one name cannot pass for another; a full name met twice is said too. At most
MAX_DATASETS datasets and snapshots, and MAX_DEPTH levels of children, are walked.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from . import blkptr, dmu

MAX_DATASETS = 100_000
MAX_DEPTH = 64
BOOKKEEPING = frozenset({"$MOS", "$FREE", "$ORIGIN"})


def _odd(c: str) -> bool:
    return c in "/@\\" or not c.isprintable()


def _escape(c: str) -> str:
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def _part(text: str, problems: list, where: str) -> str:
    """A dataset or snapshot name part as shown: separators, backslash and unprintable characters escaped (so the
    shown form is reversible), and said."""
    if text and not any(_odd(c) for c in text):
        return text
    shown = "".join(_escape(c) if _odd(c) else c for c in text) or "\\(empty)"
    problems.append(f"{where}: a name part {shown!r} that no ZFS tool writes (a separator, backslash, unprintable "
                    f"character, or empty): shown escaped")
    return shown


@dataclass
class Dataset:
    name: str
    obj: int                # its dataset object in the MOS (zdb's "ID")
    snapshot: bool
    creation_txg: int
    creation_time: int      # seconds since 1970, UTC
    guid: int
    bp: blkptr.BlockPointer
    referenced: int
    origin: str | None = None     # a clone's: the snapshot it was made from (its name, or its object when not listed)
    dir_obj: int = 0              # its DSL directory (whose ZAP names an encrypted dataset's key object)


def _u64(bonus: bytes, at: int, order: str) -> int:
    if len(bonus) < at + 8:
        raise dmu.DmuError(f"a bonus of {len(bonus)} bytes has no field at {at}")
    return struct.unpack_from("<Q" if order == "little" else ">Q", bonus, at)[0]


def _dataset(mos: dmu.ObjectSet, obj: int, name: str, snapshot: bool) -> Dataset:
    bonus = mos.dnode(obj).bonus
    if len(bonus) < 256:
        raise dmu.DmuError(f"dataset {obj}: its bonus is {len(bonus)} bytes, not a dsl_dataset_phys")
    o = mos.order
    return Dataset(name, obj, snapshot, _u64(bonus, 56, o), _u64(bonus, 48, o), _u64(bonus, 112, o),
                   blkptr.parse(bonus[128:256], o), _u64(bonus, 72, o))


def _origin_snapshots(mos: dmu.ObjectSet, origin_dir: int) -> set:
    """The objects of $ORIGIN's snapshots ($ORIGIN@$ORIGIN), which a dataset that is no clone names as its origin."""
    try:
        head = _u64(mos.dnode(origin_dir).bonus, 8, mos.order)
        snapnames = _u64(mos.dnode(head).bonus, 32, mos.order) if head else 0
        found = mos.zap(mos.dnode(snapnames)) if snapnames else {}
    except (dmu.DmuError, blkptr.BlockError):
        return set()
    return {obj for obj in found.values() if isinstance(obj, int)}


def datasets(mos: dmu.ObjectSet, pool_name: str, problems: list | None = None) -> list[Dataset]:
    """Every dataset and snapshot of the pool, the root first, then each directory's children by name."""
    problems = problems if problems is not None else []
    directory = mos.zap(mos.dnode(1))
    root = directory.get("root_dataset")
    if not isinstance(root, int):
        raise dmu.DmuError("the object directory has no root_dataset")
    out: list[Dataset] = []
    stack = [(root, pool_name, 0)]
    seen: set = set()
    origins: dict = {}          # head dataset object -> its directory's dd_origin_obj
    ordinary: set = set()       # $ORIGIN's snapshots: every dataset not cloned points at one (dsl_dataset_create_sync)
    while stack:
        dir_obj, name, depth = stack.pop()
        if dir_obj in seen or depth > MAX_DEPTH or len(out) > MAX_DATASETS:
            problems.append(f"{name}: not read (a directory reached twice, or too deep, or too many datasets)")
            continue
        seen.add(dir_obj)
        try:
            bonus = mos.dnode(dir_obj).bonus
            head, children_zap = _u64(bonus, 8, mos.order), _u64(bonus, 32, mos.order)
            if head:
                ds = _dataset(mos, head, name, False)
                ds.dir_obj = dir_obj
                out.append(ds)
                origins[head] = _u64(bonus, 24, mos.order)
                snapnames = _u64(mos.dnode(head).bonus, 32, mos.order)
                if snapnames:
                    for snap, obj in sorted(mos.zap(mos.dnode(snapnames)).items()):
                        if len(out) >= MAX_DATASETS:
                            problems.append(f"{name}: more than {MAX_DATASETS} datasets and snapshots: the rest are "
                                            f"not read")
                            break
                        if isinstance(obj, int):
                            snapshot = _dataset(mos, obj, f"{name}@{_part(snap, problems, name)}", True)
                            snapshot.dir_obj = dir_obj
                            out.append(snapshot)
            children = mos.zap(mos.dnode(children_zap)) if children_zap else {}
        except (dmu.DmuError, blkptr.BlockError) as exc:
            problems.append(f"{name}: not read: {exc}")
            continue
        if depth == 0 and isinstance(children.get("$ORIGIN"), int):
            ordinary |= _origin_snapshots(mos, children["$ORIGIN"])
        for child, obj in sorted(children.items(), reverse=True):
            if not isinstance(obj, int) or (depth == 0 and child in BOOKKEEPING):
                continue        # $MOS, $FREE, $ORIGIN under the root: the pool's own bookkeeping
            shown = _part(child, problems, name)
            if child.startswith("$"):
                problems.append(f"{name}/{shown}: a dataset name beginning with $, which ZFS keeps for its own "
                                f"bookkeeping: listed")
            stack.append((obj, f"{name}/{shown}", depth + 1))
    by_obj = {ds.obj: ds.name for ds in out}
    for ds in out:
        origin = origins.get(ds.obj, 0)
        if origin and origin not in ordinary:
            ds.origin = by_obj.get(origin, f"dataset object {origin} (not listed)")
    names: dict = {}
    for ds in out:
        names[ds.name] = names.get(ds.name, 0) + 1
    problems.extend(f"{n}: named by {c} datasets" for n, c in names.items() if c > 1)
    return out
