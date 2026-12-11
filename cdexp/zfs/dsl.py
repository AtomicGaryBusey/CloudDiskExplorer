"""ZFS datasets: from the MOS's object directory down the DSL to each dataset, its children and its snapshots.

The object directory's `root_dataset` names the root DSL directory. A DSL directory's bonus (dsl_dir_phys_t) gives
its head dataset (dd_head_dataset_obj, at byte 8) and the ZAP of its child directories (dd_child_dir_zapobj, at 32).
A dataset's bonus (dsl_dataset_phys_t) gives its snapshot-names ZAP (ds_snapnames_zapobj, at 32), its creation time
and txg (48, 56), its GUID (112), its flags (120) and its root block pointer (ds_bp, at 128), which is the dataset's
own object set. A head dataset's snapshots are datasets of their own, named DATASET@SNAPSHOT.

Directories whose names begin with "$" ($MOS, $FREE, $ORIGIN) are the pool's own bookkeeping (structural: ZFS
creates them by those names, and a user cannot name a dataset so), and are not listed as datasets. At most
MAX_DATASETS datasets and snapshots, and MAX_DEPTH levels of children, are walked.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from . import blkptr, dmu

MAX_DATASETS = 100_000
MAX_DEPTH = 64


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
                out.append(ds)
                snapnames = _u64(mos.dnode(head).bonus, 32, mos.order)
                if snapnames:
                    for snap, obj in sorted(mos.zap(mos.dnode(snapnames)).items()):
                        if isinstance(obj, int):
                            out.append(_dataset(mos, obj, f"{name}@{snap}", True))
            children = mos.zap(mos.dnode(children_zap)) if children_zap else {}
        except (dmu.DmuError, blkptr.BlockError) as exc:
            problems.append(f"{name}: not read: {exc}")
            continue
        for child, obj in sorted(children.items(), reverse=True):
            if child.startswith("$") or not isinstance(obj, int):
                continue        # $MOS, $FREE, $ORIGIN: the pool's own bookkeeping
            stack.append((obj, f"{name}/{child}", depth + 1))
    return out
