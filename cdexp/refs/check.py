"""Structural checks of a ReFS volume (`cdexp check-volume` on ReFS).

What a clean volume looks like comes from the four test volumes (Windows Server 2019, 2022 and 2025; ReFS
3.4, 3.7 and 3.14): every check below passed on each of them.

- **Boot record.** Its 16-bit checksum, and the backup in the volume's last sector (forefst, vbr.md): a copy
  that differs means one of them was changed after formatting.
- **Superblock.** Three copies, at cluster 30 and clusters N-2 and N-3. All must be readable and name the same
  two checkpoints; the newest clock is the one Windows uses.
- **Checkpoints.** Both must be readable and pass their self-checksum.
- **Table copies.** The container table and the object table each have two copies (roots 7/8 and 0/5); they
  must list the same containers and the same objects.
- **Metadata pages.** Every page of every object's tree (and the object, container and schema tables) is read
  and its checksum recomputed: a page whose checksum fails was damaged or edited after Windows wrote it.
- **Integrity streams** (opt-in, it reads file data): every cluster of every file with per-cluster checksums.
"""

from __future__ import annotations

import struct

from .fs import RefsFS
from .minstore import SUPERBLOCK_LCN, RefsError, boot_checksum


def run(fs: RefsFS, integrity: bool = False, log=lambda *_: None) -> tuple[dict, list[dict]]:
    if getattr(fs, "v1", False):
        return run_v1(fs, integrity, log)
    store = fs.store
    coverage: dict[str, str] = {}
    findings: list[dict] = []

    def finding(check, detail, severity="inconsistent"):
        findings.append({"check": check, "severity": severity, "detail": detail})

    # Boot record and its backup in the last sector.
    boot = store.read(0, 512)
    stored, = struct.unpack_from("<H", boot, 0x16)
    if boot_checksum(boot) != stored:
        finding("boot", "the boot record's checksum does not match: it was changed after formatting")
    backup_at = (store.boot.sectors - 1) * store.boot.bytes_per_sector
    try:
        backup = store.read(backup_at, 512)
    except RefsError:
        backup = b""
    if backup[3:7] != b"ReFS":
        coverage["boot"] = f"checksum {'ok' if boot_checksum(boot) == stored else 'bad'}; no backup in the last sector"
        finding("boot", "no backup boot record in the volume's last sector", "note")
    else:
        same = backup == boot
        coverage["boot"] = f"checksum {'ok' if boot_checksum(boot) == stored else 'bad'}; backup {'identical' if same else 'differs'}"
        if not same:
            diff = [hex(i) for i in range(512) if boot[i] != backup[i]]
            finding("boot", f"the backup boot record (last sector) differs from the boot record at byte(s) "
                            f"{', '.join(diff[:12])}{' ...' if len(diff) > 12 else ''}")

    # Superblock copies.
    clusters = store.boot.clusters
    copies = []
    for lcn in (SUPERBLOCK_LCN, clusters - 2, clusters - 3):
        try:
            page = store.read_clusters(lcn)
        except RefsError:
            page = b""
        if page[:4] != b"SUPB":
            finding("superblock", f"no superblock at cluster {lcn}")
            continue
        clock, = struct.unpack_from("<Q", page, 0x68)
        offset, count = struct.unpack_from("<II", page, 0x70)
        copies.append((lcn, clock, struct.unpack_from(f"<{count}Q", page, offset) if count <= 4 else ()))
    if len({c[2] for c in copies}) > 1:
        finding("superblock", "the superblock copies name different checkpoints: "
                + "; ".join(f"cluster {lcn}: {', '.join(map(str, cps))}" for lcn, _, cps in copies))
    coverage["superblock"] = f"{len(copies)} of 3 copies readable, clocks {', '.join(str(c[1]) for c in copies)}"

    # Checkpoints.
    states = []
    for lcn in store.checkpoint_lcns:
        try:
            c = store._read_checkpoint(lcn)
            states.append(f"cluster {lcn}: clock {c.clock}, self-checksum "
                          f"{'ok' if c.checksum_ok else 'not checked' if c.checksum_ok is None else 'BAD'}")
            if c.checksum_ok is False:
                finding("checkpoint", f"the checkpoint at cluster {lcn} fails its self-checksum")
        except RefsError as exc:
            states.append(f"cluster {lcn}: unreadable")
            finding("checkpoint", f"the checkpoint at cluster {lcn} is unreadable: {exc}")
    coverage["checkpoints"] = "; ".join(states)

    # The two copies of the container table and of the object table.
    roots = store.checkpoint.roots

    def keys(index, physical):
        try:
            return {bytes(k) for k, _ in store.walk(roots[index], physical=physical)}
        except RefsError as exc:
            finding("tables", f"root {index} unreadable: {exc}")
            return None
    for name, a, b, physical in (("container table", 7, 8, True), ("object table", 0, 5, False)):
        ka, kb = keys(a, physical), keys(b, physical)
        if ka is not None and kb is not None and ka != kb:
            finding("tables", f"the two copies of the {name} differ: {len(ka - kb)} key(s) only in root {a}, "
                              f"{len(kb - ka)} only in root {b}")
        coverage[name] = f"{len(ka or ())} and {len(kb or ())} rows in its two copies"

    # Every metadata page of every object's tree.
    before = store.stats.pages
    ok_before, bad_before, unchecked_before = (store.stats.checksums_ok, len(store.stats.checksums_bad),
                                               store.stats.checksums_unchecked)
    objects = store.objects()
    unreadable = 0
    for oid, obj in sorted(objects.items()):
        try:
            for _ in store.walk(obj.root):
                pass
        except RefsError as exc:
            unreadable += 1
            finding("pages", f"the table of object {oid:#x} is unreadable: {exc}")
    for table_id, lcn in store.stats.checksums_bad[bad_before:]:
        finding("pages", f"a metadata page of table {table_id:#x} (cluster {lcn:#x}) fails its checksum: damaged, "
                         f"or edited after Windows wrote it")
    coverage["metadata pages"] = (f"{len(objects)} objects, {store.stats.pages - before} pages read; checksums "
                                  f"{store.stats.checksums_ok - ok_before} ok, "
                                  f"{len(store.stats.checksums_bad) - bad_before} bad, "
                                  f"{store.stats.checksums_unchecked - unchecked_before} without one; "
                                  f"{unreadable} unreadable tables")

    # Integrity streams (opt-in: reads the data of every file that has per-cluster checksums).
    if integrity:
        files = 0

        def walk(oid, path):
            nonlocal files
            for e in fs.list(oid):
                p = f"{path}/{e.name}"
                if e.is_dir:
                    walk(e.file_id[0], p)
                    continue
                for s in fs.streams(e):
                    if any(x.digests for x in s.extents):
                        files += 1
                        bad_before = len(fs.data_checksums_bad)
                        fs.read(s)
                        if len(fs.data_checksums_bad) > bad_before:
                            finding("integrity", f"{p}{':' + s.name if s.name else ''}: "
                                                 f"{len(fs.data_checksums_bad) - bad_before} cluster(s) fail their "
                                                 f"checksum")
        log("reading every integrity stream")
        walk(0x600, "")
        coverage["integrity streams"] = (f"{files} stream(s), {fs.data_checksums_ok} clusters ok, "
                                         f"{len(fs.data_checksums_bad)} bad")
    else:
        coverage["integrity streams"] = "not checked (--integrity)"
    _allocation(fs, coverage, findings, log)
    return coverage, findings


def run_v1(fs, integrity: bool = False, log=lambda *_: None) -> tuple[dict, list[dict]]:
    """ReFS 1.x (measured on Windows Server 2012 R2, ReFS 1.2): the same boot record and checksum, its backup in the
    last sector, three superblock copies (16 KiB blocks 30, N-2 and N-3), two self-checked checkpoints, one object
    table (no second copy to compare), and every metadata block's CRC-64."""
    from .v1 import BLOCK, SUPERBLOCK, Ref1

    store = fs.store
    coverage: dict[str, str] = {}
    findings: list[dict] = []

    def finding(check, detail, severity="inconsistent"):
        findings.append({"check": check, "severity": severity, "detail": detail})

    boot = store.read(0, 512)
    stored, = struct.unpack_from("<H", boot, 0x16)
    sectors, bytes_per_sector = struct.unpack_from("<QI", boot, 0x18)
    if boot_checksum(boot) != stored:
        finding("boot", "the boot record's checksum does not match: it was changed after formatting")
    try:
        backup = store.read((sectors - 1) * bytes_per_sector, 512)
    except RefsError:
        backup = b""
    if backup[3:7] != b"ReFS":
        coverage["boot"] = f"checksum {'ok' if boot_checksum(boot) == stored else 'bad'}; no backup in the last sector"
        finding("boot", "no backup boot record in the volume's last sector", "note")
    else:
        same = backup == boot
        coverage["boot"] = f"checksum {'ok' if boot_checksum(boot) == stored else 'bad'}; backup {'identical' if same else 'differs'}"
        if not same:
            diff = [hex(i) for i in range(512) if boot[i] != backup[i]]
            finding("boot", f"the backup boot record (last sector) differs from the boot record at byte(s) "
                            f"{', '.join(diff[:12])}{' ...' if len(diff) > 12 else ''}")

    blocks = store.size // BLOCK
    copies = []
    for block in (SUPERBLOCK, blocks - 2, blocks - 3):
        try:
            page, ok = store._self_checked(block, 0x58)
        except (RefsError, struct.error):
            page, ok = b"", False
        if len(page) < 0x60 or struct.unpack_from("<Q", page, 0)[0] != block:
            finding("superblock", f"no superblock at block {block}")
            continue
        if not ok:
            finding("superblock", f"the superblock at block {block} fails its self-checksum")
        sequence, = struct.unpack_from("<Q", page, 0x48)
        offset, count = struct.unpack_from("<II", page, 0x50)
        copies.append((block, sequence, struct.unpack_from(f"<{count}Q", page, offset) if count <= 4 else ()))
    if len({c[2] for c in copies}) > 1:
        finding("superblock", "the superblock copies name different checkpoints: "
                + "; ".join(f"block {b}: {', '.join(map(str, cps))}" for b, _, cps in copies))
    coverage["superblock"] = (f"{len(copies)} of 3 copies readable (blocks {', '.join(str(c[0]) for c in copies)}), "
                              f"sequences {', '.join(str(c[1]) for c in copies)}")

    states = []
    for block in (copies[0][2] if copies else ()):
        try:
            page, ok = store._self_checked(block, 0x38)
            sequence, = struct.unpack_from("<Q", page, 0x40)
            states.append(f"block {block}: sequence {sequence}, self-checksum {'ok' if ok else 'BAD'}")
            if not ok:
                finding("checkpoint", f"the checkpoint at block {block} fails its self-checksum")
        except (RefsError, struct.error) as exc:
            states.append(f"block {block}: unreadable")
            finding("checkpoint", f"the checkpoint at block {block} is unreadable: {exc}")
    coverage["checkpoints"] = "; ".join(states)
    coverage["table copies"] = "ReFS 1.x keeps one object table (nothing to compare)"

    before, ok_before, bad_before = store.stats.pages, store.stats.checksums_ok, len(store.stats.checksums_bad)
    unreadable = 0
    for index, root in enumerate(store.checkpoint.roots):
        try:
            for _ in store.walk(root):
                pass
        except RefsError as exc:
            unreadable += 1
            finding("pages", f"checkpoint tree {index} is unreadable: {exc}")
    objects = store.objects()
    for oid, obj in sorted(objects.items()):
        try:
            for _ in store.walk(obj.root):
                pass
        except RefsError as exc:
            unreadable += 1
            finding("pages", f"the table of object {oid:#x} is unreadable: {exc}")
    records = 0

    def walk(oid, path, depth=0):
        nonlocal records, unreadable
        if depth > 64:
            return
        try:
            entries = fs.list(oid)
        except RefsError:
            return
        for e in entries:
            if e.is_dir:
                if not e.attributes & 0x400:
                    walk(e.file_id[0], f"{path}/{e.name}", depth + 1)
                continue
            records += 1
            try:
                fs.streams(e)                 # reads the record's attribute and run blocks
            except RefsError as exc:
                unreadable += 1
                finding("pages", f"{path}/{e.name}: its record's blocks are unreadable: {exc}")
    walk(0x600, "")
    bad_blocks = sorted({block for _table, block in store.stats.checksums_bad[bad_before:]})
    for block in bad_blocks:
        finding("pages", f"metadata block {block} fails its checksum: damaged, or edited after Windows wrote it")
    coverage["metadata pages"] = (f"{len(objects)} objects, {len(store.checkpoint.roots)} checkpoint trees, "
                                  f"{records} file records; {store.stats.pages - before} blocks read; checksums "
                                  f"{store.stats.checksums_ok - ok_before} ok, {len(bad_blocks)} bad block(s); "
                                  f"{unreadable} unreadable")
    if integrity:
        log("reading every integrity stream")
        files = _integrity(fs, finding)
        coverage["integrity streams"] = (f"{files} stream(s), {fs.data_checksums_ok} 16 KiB units ok, "
                                         f"{len(fs.data_checksums_bad)} bad (CRC-64 per 16 KiB)")
    else:
        coverage["integrity streams"] = "not checked (--integrity)"
    _allocation(fs, coverage, findings, log)
    return coverage, findings


def _integrity(fs, finding) -> int:
    """Read every stream that has per-cluster checksums; a cluster that fails is a finding. Returns the count."""
    files = 0

    def walk(oid, path, depth=0):
        nonlocal files
        if depth > 64:
            return
        for e in fs.list(oid):
            p = f"{path}/{e.name}"
            if e.is_dir:
                if not e.attributes & 0x400:
                    walk(e.file_id[0], p, depth + 1)
                continue
            for s in fs.streams(e):
                if any(x.digests for x in s.extents):
                    files += 1
                    bad_before = len(fs.data_checksums_bad)
                    fs.read(s)
                    if len(fs.data_checksums_bad) > bad_before:
                        finding("integrity", f"{p}{':' + s.name if s.name else ''}: "
                                             f"{len(fs.data_checksums_bad) - bad_before} cluster(s) fail their checksum")
    walk(0x600, "")
    return files


def _allocation(fs, coverage, findings, log) -> None:
    """Allocated against referenced clusters (allocation.py): it reads the metadata, and only the few clusters
    that are allocated with nothing pointing at them."""
    from .allocation import check

    log("comparing the allocators with what is referenced")
    try:
        more, found = check(fs, log)
    except Exception as exc:   # an allocator layout this does not know: say so, never fail the whole check
        coverage["allocation"] = f"not checked: {type(exc).__name__}: {exc}"
        return
    coverage.update(more)
    findings.extend(found)
