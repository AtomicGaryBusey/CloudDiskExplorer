"""Windows registry hives: keys and values, with the hive's transaction logs replayed in memory.

A hive file ("regf") is a 4 KiB base block followed by hive bins. Windows writes changes to a transaction log first
and to the hive later, so the newest data can be only in the log:

- Windows XP to 8 (the old format, a "DIRT" dirty vector in SYSTEM.LOG / .LOG1): the log holds every 512-byte page
  that a write in progress changed. It is needed only when that write did not finish, which the hive shows by
  different primary and secondary sequence numbers in its base block.
- Windows 8.1 and later (the new format, "HvLE" log entries in .LOG1 and .LOG2): the hive is written lazily, so
  even a hive whose sequence numbers match can lag behind its logs. Each entry carries a sequence number, the dirty
  pages it wrote, and two Marvin32 hashes. Entries are applied in sequence order from the hive's secondary sequence
  number, each only if both hashes check, stopping at the first entry that does not follow or does not check.
  Entries that do not follow the hive's sequence number at all are applied where they are shown to be newer than the
  hive (`_newer`). Else they are not (Windows may have rewritten the hive since), unless asked (`out_of_sequence`): then
  from the first of them on, flagged as unverified, since they can show keys older than the hive's own.

Nothing is written to the evidence: the replay works on a copy in memory. Hives are parsed by dissect.regf, and their
names and values decoded as Windows does by hivecells.py. The
rules above follow Maxim Suhanov's "Windows registry file format specification"; regipy's recovery code (MIT) was
read for comparison, and regipy is the independent reader the tests check this module against.
"""

from __future__ import annotations

import collections
import datetime
import struct
from dataclasses import dataclass, field

from .bounded import Capped
from .names import decode_utf16, escape_lone_surrogates

BASE_BLOCK = 4096
LOG_HEADER = 512                     # a log file starts with a copy of the base block's first 512 bytes
MAX_HIVE = 1 << 31                   # the format's own limit (offsets are 32-bit, hive bins data below 2 GiB)
HVLE_HEADER = 40
MARVIN_SEED = 0x82EF4D887A4E55C5     # the seed Windows uses for HvLE log entries

TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN",
         6: "REG_LINK", 7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST", 9: "REG_FULL_RESOURCE_DESCRIPTOR",
         10: "REG_RESOURCE_REQUIREMENTS_LIST", 11: "REG_QWORD"}


class HiveError(Exception):
    """A hive or transaction log that cannot be read."""


@dataclass
class Replay:
    """What replaying the transaction logs did."""
    dirty: bool                              # the hive's sequence numbers differ (a write did not finish)
    format: str | None = None                # "old" (DIRT), "new" (HvLE) or None (no usable log)
    applied: int = 0                         # entries (new format) or pages (old format) applied
    sequence: tuple[int, int] = (0, 0)       # the hive's sequence numbers after replay
    notes: list[str] = field(default_factory=list)
    out_of_sequence: bool = False            # entries applied that did not follow the hive's sequence (on request)
    held: tuple[int, int] | None = None      # first and last of the entries that do not follow, when the hive has all they hold
    older: tuple[int, int, int, int | None, int, int] | None = None       # first and last of the entries left out as older than the hive, the
    #                                          first and last of those that were tried (no last where they do not follow its number), how many
    #                                          keys' times these would set back, and how many keys only they have
    warnings: list[str] = field(default_factory=list)    # the notes on what is lost or taken on trust: also in `notes`

    def warn(self, text: str) -> None:
        self.notes.append(text)
        self.warnings.append(text)


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def marvin32(data: bytes, seed: int = MARVIN_SEED) -> int:
    """Marvin32, as Windows computes it for HvLE log entries: a 64-bit value, (state 1 << 32) | state 0."""
    p0, p1 = seed & 0xFFFFFFFF, seed >> 32

    def block(p0, p1):
        p1 ^= p0
        p0 = (_rotl(p0, 20) + p1) & 0xFFFFFFFF
        p1 = _rotl(p1, 9) ^ p0
        p0 = (_rotl(p0, 27) + p1) & 0xFFFFFFFF
        p1 = _rotl(p1, 19)
        return p0, p1

    whole = len(data) // 4 * 4
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        p0 = (p0 + word) & 0xFFFFFFFF
        p0, p1 = block(p0, p1)
    rest = data[whole:]
    final = 0x80 << (8 * len(rest)) | int.from_bytes(rest, "little")
    p0 = (p0 + final) & 0xFFFFFFFF
    p0, p1 = block(p0, p1)
    p0, p1 = block(p0, p1)
    return p1 << 32 | p0


def _base_block_ok(block: bytes) -> bool:
    """A base block's signature and XOR checksum (of its first 508 bytes, as 127 32-bit words)."""
    if len(block) < 512 or block[:4] != b"regf":
        return False
    checksum = 0
    for (word,) in struct.iter_unpack("<I", block[:508]):
        checksum ^= word
    checksum = {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum)
    return checksum == struct.unpack_from("<I", block, 508)[0]


def _sequences(block: bytes) -> tuple[int, int]:
    return struct.unpack_from("<II", block, 4)


def _base_from_logs(logs: list[bytes]) -> bytes | None:
    """The log whose copy of the base block stands in for a hive's own: of those whose copy checks and belongs to the
    log's first entry, the one its entries and the other logs' lead furthest from, the oldest if several do. Windows
    11 recovers so whichever file holds the older entries, and from the newer log where entries between are missing."""
    starts, sequences = {}, set()
    for log in logs:
        at, first = LOG_HEADER, None
        while at + HVLE_HEADER <= len(log) and log[at:at + 4] == b"HvLE":
            size, _flags, sequence = struct.unpack_from("<III", log, at + 4)
            if size < HVLE_HEADER or size % 512:
                break
            first = sequence if first is None else first
            sequences.add(sequence)
            at += size
        if first is not None and _base_block_ok(log) and _sequences(log)[1] == first:
            starts.setdefault(first, log)

    def end(sequence: int) -> int:
        while sequence in sequences:
            sequence += 1
        return sequence

    best = max(starts, key=lambda first: (end(first), -first), default=None)
    return None if best is None else starts[best]


def replay(primary: bytes, logs: list[bytes], out_of_sequence: bool = False) -> tuple[bytes | bytearray, Replay]:
    """The hive with its transaction logs applied (`logs`: the contents of .LOG, .LOG1 and .LOG2, in any order;
    empty ones are ignored), and what was done. `out_of_sequence`: new-format entries that do not follow the hive's
    secondary sequence number are applied too, from the first of them, and the report says so. Where some follow it, a gap comes, and
    others after it, this gives the ones of the two that are left out without it."""
    logs = [log for log in logs if len(log) > LOG_HEADER and log[:4] == b"regf"]
    rebuilt = None
    if BASE_BLOCK < len(primary) <= MAX_HIVE and primary[:4] != b"regf" and primary[BASE_BLOCK:BASE_BLOCK + 4] == b"hbin":
        rebuilt = _base_from_logs(logs)
    if rebuilt is not None:
        primary = rebuilt[:LOG_HEADER].ljust(BASE_BLOCK, b"\0") + primary[BASE_BLOCK:]
    if len(primary) < BASE_BLOCK or len(primary) > MAX_HIVE or primary[:4] != b"regf":
        raise HiveError("not a registry hive (no regf base block)")
    seq1, seq2 = _sequences(primary)
    report = Replay(dirty=seq1 != seq2, sequence=(seq1, seq2))
    if rebuilt is not None:
        report.dirty = True
        named = decode_utf16(rebuilt[48:112]).split("\0")[0]
        report.warn(f"the hive's base block is damaged: the copy in its transaction log is used in its place, as "
                    f"Windows does (sequence number {seq2}, for a hive named {named!r}); the hive itself no longer "
                    f"says whether that log is its own")
        older = [first for log in logs if log[LOG_HEADER:LOG_HEADER + 4] == b"HvLE" and len(log) >= LOG_HEADER + 16
                 and (first := struct.unpack_from("<I", log, LOG_HEADER + 12)[0]) < seq2]
        if older:
            report.warn(f"the logs also hold entries from {min(older)} on that do not lead up to {seq2}: not applied, so "
                        f"their changes are missing here if the hive file never got them")
    base_ok = _base_block_ok(primary)
    if not base_ok:
        report.notes.append("the hive's base block checksum does not match")
    new = [log for log in logs if log[LOG_HEADER:LOG_HEADER + 4] == b"HvLE"]
    old = [log for log in logs if log[LOG_HEADER:LOG_HEADER + 4] == b"DIRT"]
    # A hive grows in a replay only by pages its logs carry: never allocate more than the hive and its logs hold,
    # however large a (crafted) log says the hive bins area is.
    limit = min(MAX_HIVE, len(primary) + sum(len(log) for log in logs))
    data: bytes | bytearray = primary
    if new:
        data, report = _replay_new(primary, new, report, limit, out_of_sequence)
        if report.applied and not report.dirty and base_ok and not report.out_of_sequence:
            # a copy whose hive was read before its logs, or a hive Windows had not marked yet
            report.notes.append(f"the hive's sequence numbers match, so Windows would load it without its logs, but "
                                f"their {report.applied} entries follow on from it and are applied: what is shown is "
                                f"newer than the hive file alone")
    elif old and report.dirty:
        data, report = _replay_old(primary, old, report, limit)
    elif old:
        report.format = "old"
        report.notes.append("the hive's last write finished; its log was not needed")
    if report.dirty and not report.applied and report.held:
        first, last = report.held
        report.warn(f"the hive's last write did not finish (sequence numbers {seq1} and {seq2}), but the hive already has all that "
                    f"its logs' entries {first} to {last} hold. The logs do not have "
                    + (f"entry {seq2}" if first == seq2 + 1 else f"entries {seq2} to {first - 1}") +
                    ": whether those changes are in the hive is not known")
    elif report.older:
        first, last, since, follow, back, only = report.older
        report.warn(f"the hive's last write did not finish (sequence numbers {seq1} and {seq2}). None of its logs' {_span(first, last)} "
                    f"is applied: some are missing, and {_span(since, follow or last)}, which "
                    + ("follow the hive's number" if follow else "do not follow the hive's number (Windows 11 applied such entries in a test, and "
                       "showed the older contents)") + f", would set the time of {back} "
                    f"key(s) back and of none forward, so they are taken as older than the hive. "
                    + (f"They also have {only} key(s) that the hive does not have, deleted since by the same rule. " if only else "") + f"This is told from the keys' times, which "
                    f"can be set by hand: `reg --apply-unordered-logs`, or the API's out_of_sequence, applies them. Whether changes newer "
                    f"than the hive are missing is not known")
    elif report.dirty and not report.applied:
        report.warn(f"the hive's last write did not finish (sequence numbers {seq1} and {seq2}), and no log "
                    f"applied here completes it: its newest changes are missing, and it can be inconsistent")
    return data, report


def _replay_new(primary: bytes, logs: list[bytes], report: Replay, limit: int,
                out_of_sequence: bool = False) -> tuple[bytes, Replay]:
    report.format, sequence = "new", report.sequence
    entries = {}
    for log in logs:
        for entry in _hvle_entries(log, len(primary), report):
            entries.setdefault(entry[0], entry)
    expected = report.sequence[1]
    ahead = sorted(seq for seq in entries if seq > expected)
    if out_of_sequence and expected not in entries and ahead:
        # Asked for: entries the hive's sequence number does not lead to, from the first of them. Windows may have
        # rewritten the hive since they were logged, so what they show is unverified and can be older than the hive.
        report.notes.append(f"applied out of sequence, as asked: the hive's secondary sequence number is "
                            f"{report.sequence[1]} and the logs' entries start at {ahead[0]}, so entries "
                            f"{report.sequence[1]} to {ahead[0] - 1} are not in them; Windows may have rewritten the "
                            f"hive since, so the keys shown are unverified and can be older than the hive's own "
                            f"(nothing is written to the evidence)")
        report.out_of_sequence = True
        expected = ahead[0]
    first = expected
    hive, report.applied = _apply(primary, entries, expected, limit, report)
    expected += report.applied
    later = sorted(seq for seq in entries if seq > expected)
    left_out = ""                       # what is said of later entries that are newer than what is shown
    if later and report.applied and report.dirty and not report.out_of_sequence:
        # After a log was started again, entries that the hive has long had can be left in the other one: those that its number
        # leads to, and then a gap. Applied, they would put back what they changed as it was, and the newest would be left out. Told from
        # the keys that they change, each against itself: another key's time, which anyone can set, does not count.
        shown = _key_times(hive)
        moved, only = _moves(_key_times(primary), shown)
        older = max(moved, default=1) <= 0
        if older and out_of_sequence:
            report.out_of_sequence = True
            report.warn(f"applied as asked: the changes of {_span(first, expected - 1)} follow the hive's secondary sequence number ({sequence[1]}), but set the "
                        f"time of no key forward and of {sum(change < 0 for change in moved)} back, so they are taken as older than the hive: "
                        f"without the option they are left out. What is shown can be older than the hive")
        elif older:
            followed, report.applied, report.sequence = (report.applied, report.sequence), 0, sequence
            if (newer := _newer(primary, entries, later, limit, report, (first, expected - 1))) is not None:
                return newer, report
            if back := sum(change < 0 for change in moved):
                report.older = (first, later[-1], first, expected - 1, back, len(only))
                return primary, report
            report.applied, report.sequence = followed
        elif (run := _last_run(primary, entries, later, limit, sequence)) is not None and max(_moves(shown, _key_times(run[0]))[0], default=0) > 0:
            # Windows 11 (26200) uses the last run without a gap alone, and not the entries that follow the hive's number. Both are real
            # changes, and the two are not put together: what came between is not known.
            newest, trial, since = run
            if out_of_sequence:
                report.applied, report.sequence, report.out_of_sequence = trial.applied, trial.sequence, True
                report.warn(f"applied as asked: the newer changes of {_span(since, later[-1])}, which do not follow the hive's secondary sequence number "
                            f"({sequence[1]}), in place of the changes of {_span(first, expected - 1)}, which follow it and are not shown. "
                            f"Windows 11 did so in a test")
                return newest, report
            left_out = (f". Changes newer than what is shown here are in {_span(since, later[-1])}: in a test Windows 11 showed those, and not the "
                        f"changes of {_span(first, expected - 1)}. `reg --apply-unordered-logs`, or the API's out_of_sequence, shows the hive so")
    if later and not report.applied and report.dirty and _adds_nothing(primary, entries, later):
        report.held = (later[0], later[-1])
    elif later and not report.applied and report.dirty and (newer := _newer(primary, entries, later, limit, report)) is not None:
        return newer, report
    elif later and not report.applied:
        if report.dirty and (run := _last_run(primary, entries, later, limit, sequence)) is not None:
            moved, only = _moves(_key_times(primary), _key_times(run[0]))
            if max(moved, default=1) <= 0 and (back := sum(change < 0 for change in moved)):       # the hive is the newer one
                report.older = (later[0], later[-1], run[2], None, back, len(only))
        report.notes.append(f"the logs hold entries {later[0]} to {later[-1]}, which do not follow the hive's "
                            f"secondary sequence number ({report.sequence[1]}), so none was applied; Windows may have "
                            f"rewritten the hive since (applying them anyway can roll it back; `reg "
                            f"--apply-unordered-logs`, or the API's out_of_sequence, does, flagged as unverified)"
                            + ("; Windows itself does apply such entries when it loads a hive whose last write did "
                               "not finish, as this one's" if report.dirty else ""))
    elif later:
        (report.warn if left_out else report.notes.append)(
            f"log entries {later[0]} to {later[-1]} were not applied: entry {expected} is missing or damaged{left_out}")
    return hive, report


def _apply(primary: bytes, entries: dict, first: int, limit: int, report: Replay) -> tuple[bytearray, int]:
    """(a copy of the hive with the entries applied from `first` on, as far as each follows the last; how many those are)."""
    hive, expected, bins_size = bytearray(primary), first, None
    while expected in entries:
        _seq, bins_size, pages = entries[expected]
        end = BASE_BLOCK + bins_size
        if end > limit:
            report.notes.append(f"log entry {expected} gives an impossible hive size; replay stopped there")
            break
        if len(hive) < end:
            hive.extend(bytes(end - len(hive)))   # the hive grew: its new bins are only in the log
        if any(BASE_BLOCK + offset + len(data) > end for offset, data in pages):
            report.notes.append(f"log entry {expected} writes past the hive's end; replay stopped there")
            break
        for offset, data in pages:
            hive[BASE_BLOCK + offset:BASE_BLOCK + offset + len(data)] = data
        expected += 1
    if expected > first:
        struct.pack_into("<II", hive, 4, expected - 1, expected - 1)
        struct.pack_into("<I", hive, 40, entries[expected - 1][1])
        report.sequence = (expected - 1, expected - 1)
        del hive[BASE_BLOCK + entries[expected - 1][1]:]
    return hive, expected - first


def _span(first: int, last: int) -> str:
    return f"entry {first}" if first == last else f"entries {first} to {last}"


def _moves(before: dict | None, after: dict | None) -> tuple[list[int], dict]:
    """(by how much the time of each key is another in the second of two hives, the keys that only the second has). A key that only
    it has is a deleted one put back, or a new one: new, and with the others, if it was written after the key it is in. [1] where the
    keys of one are not known."""
    if not before or not after:
        return [1], {}
    only = {at: key for at, key in after.items() if at not in before}
    return ([after[at][0] - time for at, (time, _) in before.items() if at in after]
            + [time - before[parent][0] for time, parent in only.values() if parent in before and time > before[parent][0]]), only


def _last_run(primary: bytes, entries: dict, order: list[int], limit: int, sequence: tuple[int, int]) -> tuple[bytearray, Replay, int] | None:
    """(the hive with the last of these entries that have no gap between them applied, what was done, the first of them). A log that was
    started again can still have older entries after its new ones: only the last run is used. None where not all of it can be applied."""
    first = last = order[-1]
    while first - 1 in entries and first - 1 >= order[0]:
        first -= 1
    trial = Replay(dirty=True, sequence=sequence)
    hive, trial.applied = _apply(primary, entries, first, limit, trial)
    return (hive, trial, first) if trial.applied == last - first + 1 else None


def _newer(primary: bytes, entries: dict, order: list[int], limit: int, report: Replay,
           passed: tuple[int, int] | None = None) -> bytearray | None:
    """The hive with the entries applied that do not follow it, where they are shown to be newer than all of it; else None.

    Windows 11 writes a hive's pages into its file on its own and leaves the sequence numbers as they were. The next change
    starts the other log again, over entries that the hive already has: from then on no entry follows the hive's number, and
    the newest changes are only in the logs (measured 2026-12-31, and Windows shows them). Files can also be the other way
    round, with a hive newer than its logs, which would roll it back. A change to a key sets that key's time and logs its
    page. So the logs are the newer ones where they bring a key that was written after every key of the hive. That the newest
    key is as new as before is not enough: it can be on a page that no log has, and is then still there after a roll back.

    `passed`: the first and last of the entries that do follow the hive and bring nothing newer, which are left out."""
    last, report_from = order[-1], report.sequence[1]
    if (run := _last_run(primary, entries, order, limit, report.sequence)) is None:
        return None
    hive, trial, first = run
    alone, logged = _newest_key(primary), _newest_key(hive)
    if alone is None or logged is None or logged <= alone:
        return None
    report.applied, report.sequence, report.out_of_sequence = trial.applied, trial.sequence, True
    lost = passed[1] + 1 if passed else report_from, first - 1
    report.warn(f"the hive's last write did not finish, and its logs' entries {first} to {last} do not follow the hive's secondary "
                f"sequence number ({report_from}). They are applied, because they are newer than the hive: their newest key was written "
                f"{_filetime_text(logged)}, and the newest key of the hive alone {_filetime_text(alone)}. "
                + (f"Entries {passed[0]} to {passed[1]} follow the number, but bring nothing newer than the hive: they are not applied, as "
                   f"they can put back older contents. This is told from the keys' times, which can be set by hand: `reg --apply-unordered-logs`, "
                   f"or the API's out_of_sequence, applies those instead. " if passed else "") + f"Windows applies such entries too. The logs do not have {_span(*lost)}"
                + ": Windows writes them to the hive before it uses a log again, but the files do not show that it did")
    return hive


def _filetime_text(value: int) -> str:
    try:
        return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=value // 10)).isoformat(" ", "seconds") + " UTC"
    except OverflowError:
        return f"at a time out of range ({value})"


def _newest_key(data: bytes | bytearray) -> int | None:
    """When the newest of the keys was written (see _key_times)."""
    times = _key_times(data)
    return max(time for time, _ in times.values()) if times else None


def _key_times(data: bytes | bytearray) -> dict[int, tuple[int, int]] | None:
    """When each of the keys that the root leads to was written (a FILETIME), and the place of the key it is in, by the place of its cell. None where not every key is
    found that the keys count, as with a damaged list: the newest can be a lost one. Each cell is looked at once, and no more list entries than
    the hive has room for."""
    size, room = len(data) - BASE_BLOCK, len(data) // 4
    cells, seen, times, counted = [struct.unpack_from("<I", data, 36)[0]], set(), {}, 1
    while cells:
        at = cells.pop()
        if at in seen or at % 8 or at + 8 > size:
            continue
        seen.add(at)
        start = BASE_BLOCK + at + 4
        kind = bytes(data[start:start + 2])
        if kind == b"nk" and at + 36 <= size:
            times[at] = struct.unpack_from("<Q4xI", data, start + 4)
            if subkeys := struct.unpack_from("<I", data, start + 20)[0]:
                counted += subkeys
                cells.append(struct.unpack_from("<I", data, start + 28)[0])
        elif kind in (b"li", b"ri", b"lf", b"lh"):
            step = 4 if kind in (b"li", b"ri") else 8
            count = min(struct.unpack_from("<H", data, start + 2)[0], (size - at - 8) // step, room)
            room -= count
            cells.extend(entry[0] for entry in struct.iter_unpack("<I4x" if step == 8 else "<I", data[start + 4:start + 4 + step * count]))
    return times if len(times) == counted else None


def _adds_nothing(primary: bytes, entries: dict, order: list[int]) -> bool:
    """Whether these entries, all there from the first to the last, applied in turn would leave the hive's bins as they are.
    Bytes after the bins are nothing of the hive's: a hive that shrank keeps its old ones there."""
    bins_size = entries[order[-1]][1]
    if order[-1] - order[0] != len(order) - 1 or struct.unpack_from("<I", primary, 40)[0] != bins_size or len(primary) < BASE_BLOCK + bins_size:
        return False
    bins = bytearray(primary[BASE_BLOCK:BASE_BLOCK + bins_size])
    for sequence in order:
        _seq, size, pages = entries[sequence]
        for offset, data in pages:
            if offset + len(data) > size:
                return False
            data = data[:max(bins_size - offset, 0)]
            bins[offset:offset + len(data)] = data
    return bins == memoryview(primary)[BASE_BLOCK:BASE_BLOCK + bins_size]


def _hvle_entries(log: bytes, hive_size: int, report: Replay):
    """(sequence, hive bins data size, [(offset in hive bins data, bytes)]) for each log entry whose hashes check."""
    position = LOG_HEADER
    while position + HVLE_HEADER <= len(log) and log[position:position + 4] == b"HvLE":
        size, _flags, sequence, bins_size, count, hash1, hash2 = struct.unpack_from("<IIIIIQQ", log, position + 4)
        if size < HVLE_HEADER or size % 512 or position + size > len(log):
            report.notes.append(f"log entry {sequence}: bad size {size}; the rest of that log was not read")
            return
        body = log[position:position + size]
        if marvin32(body[:32]) != hash2 or marvin32(body[HVLE_HEADER:]) != hash1:
            report.notes.append(f"log entry {sequence}: its hash does not match; it and the entries after it in that "
                                f"log were not used")
            return
        refs, data_at = [], HVLE_HEADER + 8 * count
        for i in range(count):
            offset, length = struct.unpack_from("<II", body, HVLE_HEADER + 8 * i)
            if data_at + length > size:
                report.notes.append(f"log entry {sequence}: its pages run past the entry; not used")
                return
            refs.append((offset, body[data_at:data_at + length]))
            data_at += length
        yield sequence, bins_size, refs
        position += size


def _replay_old(primary: bytes, logs: list[bytes], report: Replay, limit: int) -> tuple[bytes, Replay]:
    report.format = "old"
    log = max(logs, key=lambda log: _sequences(log)[1])   # the log of the newest write
    if not _base_block_ok(log[:LOG_HEADER]):
        report.notes.append("the log's base block checksum does not match; it was not used")
        return primary, report
    bins_size = struct.unpack_from("<I", log, 40)[0]
    if bins_size % 4096 or BASE_BLOCK + bins_size > limit:
        report.notes.append("the log gives an impossible hive size; it was not used")
        return primary, report
    vector = log[LOG_HEADER + 4:LOG_HEADER + 4 + bins_size // 4096]
    pages_at = -(-(LOG_HEADER + 4 + len(vector)) // 512) * 512
    hive = bytearray(primary[:BASE_BLOCK + bins_size].ljust(BASE_BLOCK + bins_size, b"\0"))
    page = 0
    for bit in range(len(vector) * 8):
        if vector[bit // 8] >> (bit % 8) & 1:
            data = log[pages_at + 512 * page:pages_at + 512 * (page + 1)]
            if len(data) < 512:
                report.notes.append("the log ends before its last dirty page; the replay is incomplete")
                break
            hive[BASE_BLOCK + 512 * bit:BASE_BLOCK + 512 * (bit + 1)] = data
            page += 1
    report.applied = page
    seq = _sequences(log)[1]
    struct.pack_into("<II", hive, 4, seq, seq)
    struct.pack_into("<I", hive, 40, bins_size)
    report.sequence = (seq, seq)
    return hive, report


def open_hive(primary: bytes, logs: list[bytes] = (), out_of_sequence: bool = False):
    """(dissect.regf RegistryHive, Replay) for a hive's contents and its logs' contents (`out_of_sequence`: see
    replay)."""
    from . import hivecells

    data, report = replay(primary, list(logs), out_of_sequence)
    for text in hivecells.bin_problems(data):
        report.warn(text)
    try:
        return hivecells.Hive(data), report
    except Exception as exc:
        raise HiveError(f"the hive cannot be parsed: {type(exc).__name__}: {exc}") from None


def filetime_ns(timestamp) -> int | None:
    """A dissect.regf key timestamp (a datetime) as nanoseconds since 1970."""
    if timestamp is None:
        return None
    return int(timestamp.timestamp()) * 1_000_000_000 + timestamp.microsecond * 1000


FILETIME_EPOCH = 116_444_736_000_000_000


def key_written_ns(key) -> int | None:
    """A key's last-write time as nanoseconds since 1970, exact to its 100 ns: from the FILETIME the key's record
    holds. dissect.regf's `timestamp` goes through a float (dissect.util's wintimestamp) and loses about a
    microsecond at present-day times (2024-05-06T07:08:09.1234567Z came out .123455); found by the black-box tests
    (tests/blackbox, finding 1)."""
    try:
        raw = int(key.cell.LastWriteTime)
    except (AttributeError, TypeError, ValueError):
        return filetime_ns(getattr(key, "timestamp", None))
    return (raw - FILETIME_EPOCH) * 100        # 0 stays 1601-01-01, as the datetime gave it


def value_json(value) -> dict:
    """A value as {name, type, data}: strings and numbers as they are, binary data as hex. The key's default value,
    which has no name, is named "(Default)" with `default` true. Where `data` does not hold everything the value's
    bytes do (bytes after a string's end, half a surrogate pair), or they are, or may be, 8-bit text or numbers
    (hivecells.eight_bit), `data_hex` gives them all and `note` says why; a value that cannot be read as its type has
    `error`, with `data_hex` when its bytes can be."""
    from .hivecells import decode

    out = {"name": value.name, "type": TYPES.get(value.type, str(value.type))}
    if value.default:
        out.update(name="(Default)", default=True)
    raw = None
    try:
        raw = bytes(value.data)
        data, left_out = decode(value.type, raw, value.default)
    except Exception as exc:
        out["error"] = str(exc)
        if raw is not None:
            out["data_hex"] = raw.hex()
            if value.problem:
                out["note"] = value.problem
        return out
    out["data"] = data.hex() if isinstance(data, bytes) else data
    if left_out:
        out["data_hex"] = raw.hex()
    if left_out or value.problem:
        out["note"] = "; ".join(filter(None, (left_out, value.problem)))
    return out


MAX_SEGMENTS = 512
MAX_SIBLINGS = 100_000       # subkeys of one key indexed to open them by name (each kept while the hive is)
MAX_LOOKUP_NOTES = 1000      # notes kept on a hive (lookup_notes)
MAX_INDEXED = 1_000_000      # subkeys indexed and kept per hive, all keys together (least recently used go)


# Windows' upper-case table, as runs FIRST:LAST:STEP:DELTA (hexadecimal, UTF-16 units). Python's has 244 characters
# more or other: it takes U+0131 (dotless i) for I and U+017F (long s) for S, which Windows keeps apart, so a hive can
# hold both names. Read from RtlUpcaseUnicodeChar on Windows 11 (build 28000), whose kernel took each of the 1190
# pairs either table joins as one name or two just as this one does (docs/research-log.md).
_UPCASE_RUNS = (
    "61:7a:1:-20 e0:f6:1:-20 f8:fe:1:-20 ff:ff:1:+79 101:12f:2:-1 133:137:2:-1 13a:148:2:-1 14b:177:2:-1 "
    "17a:17e:2:-1 180:180:1:+c3 183:185:2:-1 188:188:1:-1 18c:18c:1:-1 192:192:1:-1 195:195:1:+61 199:199:1:-1 "
    "19a:19a:1:+a3 19e:19e:1:+82 1a1:1a5:2:-1 1a8:1a8:1:-1 1ad:1ad:1:-1 1b0:1b0:1:-1 1b4:1b6:2:-1 1b9:1b9:1:-1 "
    "1bd:1bd:1:-1 1bf:1bf:1:+38 1c6:1c6:1:-2 1c9:1c9:1:-2 1cc:1cc:1:-2 1ce:1dc:2:-1 1dd:1dd:1:-4f 1df:1ef:2:-1 "
    "1f3:1f3:1:-2 1f5:1f5:1:-1 1f9:21f:2:-1 223:233:2:-1 23c:23c:1:-1 242:242:1:-1 247:24f:2:-1 250:250:1:+2a1f "
    "251:251:1:+2a1c 253:253:1:-d2 254:254:1:-ce 256:257:1:-cd 259:259:1:-ca 25b:25b:1:-cb 260:260:1:-cd "
    "263:263:1:-cf 268:268:1:-d1 269:269:1:-d3 26b:26b:1:+29f7 26f:26f:1:-d3 271:271:1:+29fd 272:272:1:-d5 "
    "275:275:1:-d6 27d:27d:1:+29e7 280:280:1:-da 283:283:1:-da 288:288:1:-da 289:289:1:-45 28a:28b:1:-d9 "
    "28c:28c:1:-47 292:292:1:-db 371:373:2:-1 377:377:1:-1 37b:37d:1:+82 3ac:3ac:1:-26 3ad:3af:1:-25 3b1:3c1:1:-20 "
    "3c3:3cb:1:-20 3cc:3cc:1:-40 3cd:3ce:1:-3f 3d7:3d7:1:-8 3d9:3ef:2:-1 3f2:3f2:1:+7 3f8:3f8:1:-1 3fb:3fb:1:-1 "
    "430:44f:1:-20 450:45f:1:-50 461:481:2:-1 48b:4bf:2:-1 4c2:4ce:2:-1 4cf:4cf:1:-f 4d1:523:2:-1 561:586:1:-30 "
    "1d79:1d79:1:+8a04 1d7d:1d7d:1:+ee6 1e01:1e95:2:-1 1ea1:1eff:2:-1 1f00:1f07:1:+8 1f10:1f15:1:+8 1f20:1f27:1:+8 "
    "1f30:1f37:1:+8 1f40:1f45:1:+8 1f51:1f57:2:+8 1f60:1f67:1:+8 1f70:1f71:1:+4a 1f72:1f75:1:+56 1f76:1f77:1:+64 "
    "1f78:1f79:1:+80 1f7a:1f7b:1:+70 1f7c:1f7d:1:+7e 1f80:1f87:1:+8 1f90:1f97:1:+8 1fa0:1fa7:1:+8 1fb0:1fb1:1:+8 "
    "1fb3:1fb3:1:+9 1fc3:1fc3:1:+9 1fd0:1fd1:1:+8 1fe0:1fe1:1:+8 1fe5:1fe5:1:+7 1ff3:1ff3:1:+9 214e:214e:1:-1c "
    "2170:217f:1:-10 2184:2184:1:-1 24d0:24e9:1:-1a 2c30:2c5e:1:-30 2c61:2c61:1:-1 2c65:2c65:1:-2a2b "
    "2c66:2c66:1:-2a28 2c68:2c6c:2:-1 2c73:2c73:1:-1 2c76:2c76:1:-1 2c81:2ce3:2:-1 2d00:2d25:1:-1c60 a641:a65f:2:-1 "
    "a663:a66d:2:-1 a681:a697:2:-1 a723:a72f:2:-1 a733:a76f:2:-1 a77a:a77c:2:-1 a77f:a787:2:-1 a78c:a78c:1:-1 "
    "ff41:ff5a:1:-20")
_UPCASE = list(range(0x10000))      # a list: str.translate takes ten times as long over a dict that lacks most characters
for _first, _last, _step, _delta in (_run.split(":") for _run in _UPCASE_RUNS.split()):
    for _c in range(int(_first, 16), int(_last, 16) + 1, int(_step)):
        _UPCASE[_c] = _c + int(_delta, 16)


def fold(name: str) -> str:
    """A key or value name as Windows compares them: each UTF-16 unit upper-cased on its own by Windows' own table (no
    "ß" to "SS", and nothing past U+FFFF)."""
    return name.upper() if name.isascii() else name.translate(_UPCASE)        # ASCII is the same in either


def _names(key) -> tuple[dict, dict, bool]:
    """({name: [subkeys]}, {folded name: [subkeys]}, whether some were left out) of `key`. Made once per key and kept
    in its hive's cache, so a loop opening many subkeys of one key reads its subkey list once, not once a name (the
    commit security review of 1f32e0b). The cache holds at most MAX_INDEXED subkeys for the whole hive, as each
    key's list can name the same cells again and again (that of 2264a9c): the least recently used indexes go first,
    never the one in use, so a loop over one wide key still reads it once (that of 0a6fe08)."""
    hive = getattr(key, "hive", None)
    cache = getattr(hive, "_cdexp_index_cache", None)
    if cache is None and hive is not None:
        cache = collections.OrderedDict()
        try:
            hive._cdexp_index_cache = cache
            hive._cdexp_indexed = 0
        except AttributeError:
            cache = None
    if cache is not None and id(key) in cache:
        cache.move_to_end(id(key))
        return cache[id(key)][1]
    exact: dict = {}
    folded: dict = {}
    capped = False
    for i, sub in enumerate(key.subkeys()):
        if i >= MAX_SIBLINGS:
            capped = True
            break
        exact.setdefault(sub.name, []).append(sub)
        folded.setdefault(fold(sub.name), []).append(sub)
    index = (exact, folded, capped)
    if cache is not None:
        count = 1 + sum(len(v) for v in exact.values())     # the entry itself too: a key with none costs 1
        cache[id(key)] = (key, index, count)          # the key held too, so its id is not reused while cached
        hive._cdexp_indexed += count
        while hive._cdexp_indexed > MAX_INDEXED and len(cache) > 1:
            _, (_, _, dropped) = cache.popitem(last=False)
            hive._cdexp_indexed -= dropped
            if not getattr(hive, "_cdexp_budget_noted", False):
                hive._cdexp_budget_noted = True
                _note(key, None, f"more than {MAX_INDEXED} subkeys looked up in this hive: the least recently "
                                 f"used keys' indexes were let go, and are read again if wanted")
    return index


def _note(key, notes: list | None, text: str) -> None:
    """A lookup note to `notes`, and to the hive's own list (lookup_notes), so a caller that keeps no list loses none."""
    if notes is not None:
        notes.append(text)
    hive = getattr(key, "hive", None)
    if hive is None:
        return
    kept = getattr(hive, "_cdexp_lookup_notes", None)
    if kept is None:
        kept = {}
        try:
            hive._cdexp_lookup_notes = kept
        except AttributeError:
            return
    if len(kept) < MAX_LOOKUP_NOTES:
        kept[text] = None
    elif text not in kept:
        kept[f"more than {MAX_LOOKUP_NOTES} notes on this hive: the rest are not given (reg gives a key's own)"] = None


def lookup_notes(*hives) -> list[str]:
    """Every note opening keys of these hives gave (a name several subkeys have, a key with too many subkeys)."""
    out: dict = {}
    for hive in hives:
        out.update(getattr(hive, "_cdexp_lookup_notes", None) or {})
    return list(out)


def add_lookup_notes(notes: list, *hives) -> list:
    """`notes` with the hives' lookup notes it lacks added."""
    notes.extend(n for n in lookup_notes(*hives) if n not in notes)
    return notes


def _child(key, name: str, shown: str, notes: list | None, exact_first: bool = False):
    """The subkey `name` of `key`, from the subkeys themselves. dissect.regf's subkey() goes by the list's hash or
    name hint and caches by the lower-cased name, so a crafted hive holding both Run and RUN showed the first one's
    values under both names, and a key whose hint or hash is wrong was listed but could not be opened.

    Of several whose names differ only in case (Windows writes none; a crafted hive can), the analyses take the
    first in the key's list, as Windows does: on Windows 11 (build 26200) a hive with Run then RUN opened Run for
    `reg query` of Run, RUN and run alike, and listed no RUN (docs/research-log.md). `exact_first` (`reg`, where
    the examiner names the key) takes the one named exactly instead. Either way a note names them all."""
    by_name, by_fold, capped = _names(key)
    name = escape_lone_surrogates(name)         # as names are given (hivecells): half a surrogate pair as \\uD83D
    matches = by_fold.get(fold(name), [])
    if capped:
        _note(key, notes, f"{shown}: more than {MAX_SIBLINGS} subkeys beside it, the rest not looked through")
    if not matches:
        raise KeyError(name)
    exact = by_name.get(name, [])
    chosen = exact[0] if exact_first and exact else matches[0]
    if len(matches) > 1:
        listed = ", ".join(repr(k.name) for k in matches[:8])
        if chosen is not matches[0]:
            how = (f"this is the one named exactly {name!r}; Windows opens the first, {matches[0].name!r}, by any "
                   f"of these names, and lists only it")
        elif exact_first and not exact:
            how = f"this is the first, {chosen.name!r}, as Windows opens it: give the name exactly to choose"
        else:
            how = f"this is the first, {chosen.name!r}, as Windows opens it by any of these names, listing only it"
        _note(key, notes, f"{shown}: {len(matches)} subkeys have this name in some case ({listed}); {how}")
    return chosen


def open_key(hive, parts: list[str], exact_first: bool = False):
    """(the key at `parts` from the root, notes on any name more than one subkey has)."""
    key, notes, path = hive.root(), [], []
    for name in parts:
        path.append(name)
        key = _child(key, name, "\\".join(path), notes, exact_first)
    return key, notes


def open_path(hive, path: str, notes: list | None = None):
    """The key at `path` (backslashes) as `reg` opens it, in place of dissect.regf's hive.open(): KeyError when
    there is none. A note on a name several subkeys have goes to `notes`."""
    key, found = open_key(hive, [p for p in path.split("\\") if p])
    if notes is not None:
        notes.extend(found)
    return key


def open_whole(hive, path: str, notes: list | None = None) -> tuple:
    """(the key at `path` or None, whether that is certain): not where a key on the way, or the key itself, has damage on record
    (a list of subkeys that cannot be read gives none and raises nothing), or more subkeys than are looked through."""
    key, whole, above = hive.root(), True, []
    for name in (p for p in path.split("\\") if p):
        above.append(name)
        try:
            sub = _child(key, name, "\\".join(above), notes)
        except KeyError:
            sub = None
        whole &= not _names(key)[2] and not key.problems.values
        if sub is None:
            return None, whole
        key = sub
    for _ in key.subkeys():         # its own list is read now, so that its damage is known
        pass
    return key, whole and not key.problems.values


def child(key, name: str, notes: list | None = None):
    """The subkey `name` of `key`, in place of dissect.regf's key.subkey() (see _child)."""
    found: list = []
    sub = _child(key, name, name, found)
    if notes is not None:
        notes.extend(found)
    return sub


MAX_VALUES = 100_000         # values of one key read by values()
HELD_EACH = 64               # bytes of memory counted for one value or string, whatever is in it
BIG_SEGMENT = 16344          # bytes of one segment of big data (CM_KEY_VALUE_BIG)
MAX_QUOTED = 255             # characters of a name quoted in a note under max_bytes (a key's longest, for Windows)
REG_MULTI_SZ = 7


class Values(dict):
    """A key's values by their own names, looked up by Windows' case rule (XP writes Hostname, Windows 10
    HostName): `get`, `[]` and `in` take any case; iterating gives the names as the hive has them."""

    def __init__(self):
        super().__init__()
        self._by_fold: dict = {}
        self.held = 0                # what they hold in memory, counted only under values()' max_bytes
        self.whole = True            # False: one or more of them were not read

    def _key(self, name):
        return self._by_fold.get(fold(name), name) if isinstance(name, str) else name

    def _put(self, name: str, data) -> None:
        dict.__setitem__(self, name, data)
        self._by_fold[fold(name)] = name

    def get(self, name, default=None):
        return super().get(self._key(name), default)

    def __getitem__(self, name):
        return super().__getitem__(self._key(name))

    def __contains__(self, name):
        return super().__contains__(self._key(name))


def held_bytes(data) -> int:
    """About how much memory a value holds: its data (text as UTF-16), and HELD_EACH for the value itself and for each
    string of a REG_MULTI_SZ, as a million empty or one-letter ones are not nothing."""
    if isinstance(data, (list, tuple)):
        return HELD_EACH + sum(held_bytes(item) for item in data)
    return HELD_EACH + (2 * len(data) if isinstance(data, str) else len(data)
                        if isinstance(data, (bytes, bytearray)) else 0)


def _most_held(value) -> int:
    """The most a value can hold, from what it declares, before its data is read: big data (over 16 KiB) is read in
    segments, whose number is its own and can be more than the size needs; a REG_MULTI_SZ is at worst a string for
    every 4 bytes."""
    size = value.size
    if value.is_big_value:
        segments = getattr(value.hive.cell(value.cell.Data).cell, "Count", 0)
        size = max(size, segments * BIG_SEGMENT)
    return HELD_EACH + size + (size // 4 * HELD_EACH if value.type == REG_MULTI_SZ else 0)


def _short_repr(name: str) -> str:
    return repr(name) if len(name) <= MAX_QUOTED else f"{name[:MAX_QUOTED]!r}... ({len(name)} characters)"


def values(key, notes: list | None = None, unreadable: list | None = None, limit: int = MAX_VALUES,
           max_bytes: int | None = None, only: frozenset | None = None) -> Values:
    """{name: data} of a key's values, as Windows reads them by name: of several whose names differ only in case
    (Windows writes none; a crafted hive can), the first in the key's value list, as Windows' search goes, with a
    note naming the others. Before, readers here took the first or the last, depending on the reader. A value that
    cannot be read is left out (its name to `unreadable`), and still hides any later one of its name.

    With `max_bytes` a value that could hold more than is left of it is not read, and a note says so: values can share
    one cell, so their sum is not bounded by the hive's size. `held` of what is returned is then what they hold.

    `only`: the names (folded) to read, so that no other value takes their room. `whole` of what is returned is False where a
    value was not read."""
    found, first, others = Values(), {}, {}
    quoted = repr if max_bytes is None else _short_repr
    skipped, skipped_bytes = Capped(8), 0
    given, problems = 0, getattr(key, "problems", ())
    known = len(problems)
    for i, value in enumerate(key.values()):
        given += 1
        if i >= limit:
            _note(key, notes, f"key {quoted(key.name)}: more than {limit} values, the rest not read")
            found.whole = False
            break
        name = value.name or ""
        folded = fold(name)
        if only is not None and folded not in only:
            continue
        if folded in first:
            others.setdefault(folded, []).append(name)
            continue
        first[folded] = name
        try:
            if max_bytes is not None:
                most = _most_held(value) + 2 * len(name)
                if found.held + most > max_bytes:
                    skipped.add(_short_repr(name))
                    skipped_bytes += value.size
                    continue
            data = value.value
            if max_bytes is not None:
                holds = held_bytes(data) + 2 * len(name)
                if found.held + holds > max_bytes:      # text can grow as it is decoded: 8-bit text, half surrogate pairs
                    skipped.add(_short_repr(name))
                    skipped_bytes += value.size
                    continue
                found.held += holds
            found._put(name, data)
        except Exception:
            found.whole = False
            if unreadable is not None:
                unreadable.append(name)
        for text in getattr(value, "notes", ()):         # also on the hive already (hivecells.KeyValue.value)
            _note(key, notes, text)
    counted = getattr(getattr(getattr(key, "cell", None), "ValueList", None), "Count", given)
    # what the hive reader could not read is not among them: it raises nothing, and puts it in the key's problems
    if given < counted or len(problems) > known:
        found.whole = False
    for folded, names in others.items():
        _note(key, notes, f"key {quoted(key.name)}: {len(names) + 1} values whose names differ only in case "
                          f"({', '.join(quoted(n) for n in [first[folded], *names][:8])}); the first, "
                          f"{quoted(first[folded])}, is read, as Windows reads it")
    if skipped.items:
        found.whole = False
        _note(key, notes, f"key {_short_repr(key.name)}: {len(skipped) + skipped.dropped} value(s) not read, "
                          f"{skipped_bytes} bytes as declared, more than the {max_bytes - found.held} left to this "
                          f"analysis: {skipped.said()}")
    return found


def value(key, name: str, notes: list | None = None):
    """The data of the value `name` as Windows reads it (values()); KeyError when there is none or it cannot be
    read."""
    hive = getattr(key, "hive", None)
    last = getattr(hive, "_cdexp_last_values", None)
    if notes is None and last is not None and last[0] is key:
        found = last[1]       # the same key again: a loop asking it for name after name reads it once
    else:
        found = values(key, notes)
        try:
            hive._cdexp_last_values = (key, found)
        except AttributeError:
            pass
    if name not in found:
        raise KeyError(name)
    return found[name]


def lost_beside(hive, parts: list[str]) -> str:
    """For a key that was not found: what could not be read of the last key above it that was, as one text (the key
    may be among it), or ""."""
    key = hive.root()
    try:
        for name in parts:
            key = _child(key, name, name, None, exact_first=True)
    except Exception:
        pass
    return "; ".join(f"key {key.name!r}: {text}" for text in key.problems)


def _case_duplicates(items: list[dict]) -> None:
    seen: dict = {}
    for item in items:
        seen.setdefault("" if item.get("default") else fold(item["name"] or ""), []).append(item)
    for group in seen.values():
        if len(group) > 1:
            for item in group:
                item["case_duplicate"] = True


def path_parts(path: str) -> list[str]:
    """The key names of a path as typed, with backslashes or slashes."""
    return [p for p in path.replace("/", "\\").split("\\") if p]


def key_json(hive, path: str, limit: int = 10000, segments: list[str] | None = None) -> dict:
    """A key's last-write time, values and subkeys. `path` uses backslashes or slashes; "" is the root. `segments`,
    in its place, names each key from the root as it is, so a name holding "/" or "\\" (Java's preferences write an
    upper-case letter as "/" and the letter: "/I/P/Scan") can be reached. Subkeys or values whose names are the same
    in Windows' case rule (one hive cannot hold them; a crafted one can) carry `case_duplicate`, and `notes` says
    which one a path that more than one matches opened."""
    if segments is not None:
        if len(segments) > MAX_SEGMENTS:
            raise KeyError("/".join(segments[:3]))
        parts = [str(s) for s in segments]
    else:
        parts = path_parts(path)
    try:
        key, notes = open_key(hive, parts, exact_first=True)
    except Exception:
        raise KeyError(parts if segments is not None else path) from None
    subkeys, values = [], []
    for sub in key.subkeys():
        if len(subkeys) >= limit:
            notes.append(f"only the first {limit} subkeys are listed: the key's record counts "
                         f"{key.cell.SubKeyCounts[0]}")
            break
        subkeys.append({"name": sub.name, "written": key_written_ns(sub)})
    for value in key.values():
        if len(values) >= limit:
            notes.append(f"only the first {limit} values are listed: the key's record counts "
                         f"{key.cell.ValueList.Count}")
            break
        values.append(value_json(value))
    notes.extend(key.problems)
    _case_duplicates(subkeys)
    _case_duplicates(values)
    for kind, items in (("subkeys", subkeys), ("values", values)):
        if any(item.get("case_duplicate") for item in items):
            notes.append(f"{kind} whose names differ only in case (case_duplicate): Windows would not have written "
                         f"them; a crafted or damaged hive")
    from . import javaprefs

    if javaprefs.is_prefs_path("\\".join(parts)):
        # a Java program's preferences: each name, and each text value, also as the program gave it (java_name,
        # java_data), beside what the hive stores (the MCP server's eval round r1205, item 10)
        undecoded = 0
        for item in subkeys + values:
            decoded = item["name"] if item.get("default") else javaprefs.decode(item["name"])
            undecoded += decoded is None
            if decoded is not None and decoded != item["name"]:
                item["java_name"] = decoded
        for item in values:
            if isinstance(item.get("data"), str):
                decoded = javaprefs.decode(item["data"], value=True)
                if decoded != item["data"]:
                    item["java_data"] = decoded
        notes.append("a Java program's preferences: java_name and java_data give a name and a text value as the "
                     "program gave them (the hive stores an upper-case letter as \"/\" and the letter); name and "
                     "data are as stored" + (f"; {undecoded} name(s) in Java's second encoding (\"/!...\") are not "
                                             f"decoded" if undecoded else ""))
    found = {"path": "\\".join(parts), "written": key_written_ns(key), "subkeys": subkeys, "values": values,
             "notes": notes}
    if segments is not None:
        found["segments"] = parts
    return found


def left_out(log_rows) -> list[str]:
    """What is said of a hive that is read without its logs because the examiner asked for that."""
    return ["read without its transaction logs, as asked: changes that are only in them are not shown. Left out: "
            + "; ".join(f"{r['path']} (ref {r['ref']}{', deleted' if r['deleted'] else ''})" for r in log_rows)] if log_rows else []


def log_entries(index, row, case_insensitive: bool = True, max_size: int | None = None) -> tuple[list, list[str]]:
    """The index entries of a hive's transaction logs (.LOG, .LOG1, .LOG2), each taken only in the hive's own state
    (a deleted hive's deleted ones, a live hive's live ones), and notes. By path, the live logs were taken for a deleted
    hive, and an old-format log's pages are applied with no sequence check, so another hive's pages could patch it (the
    engineering review's D-711). Two candidates for one suffix: none taken, said."""
    found_rows, notes = [], []
    for suffix in (".LOG", ".LOG1", ".LOG2"):
        found = [r for r in index.lookup_all(row["path"] + suffix, case_insensitive=case_insensitive)
                 if r["kind"] == "file" and bool(r["deleted"]) == bool(row["deleted"]) and r["size"]]
        large = [r for r in found if max_size is not None and r["size"] > max_size]
        if large:       # said, never left out in silence (our commit security review of 328976f7)
            notes.append(f"{suffix} ({large[0]['size']} bytes) not replayed: larger than the {max_size} bytes a log "
                         f"is read to")
            found = [r for r in found if r not in large]
        if len(found) > 1:
            notes.append(f"{len(found)} {'deleted ' if row['deleted'] else ''}{suffix} files share this hive's path: "
                         f"none replayed, as which belongs to it cannot be told (refs "
                         f"{', '.join(str(r['ref']) for r in found)})")
        elif found:
            found_rows.append(found[0])
    return found_rows, notes
