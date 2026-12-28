"""LZMS decompression: the solid Windows images (.esd) and those that DISM exports with /Compress:recovery.

A chunk is two streams in one: from its start, 16-bit words of a range coder (which kind of item comes next); from its end
backwards, a bit stream (Huffman codes whose tables are made again as symbols are counted, and extra bits). The items are
literals, matches (LZ), and matches of differences (delta). What they give then goes through a filter that turns the targets
of x86 jumps and loads back from absolute to relative.

A chunk of a solid image is up to 64 MiB, and a file in it needs what comes before it: `Decoder.upto` decompresses only as far
as is asked, and goes on from there the next time.

Written after wimlib's description of the format (lzms_decompress.c, lzms_common.c); checked on files that DISM made, by the
SHA-1 that a WIM has of each file.
"""

from __future__ import annotations

import re

MAX_CHUNK = 64 << 20            # as DISM makes them; what is kept is twice this
STEP = 1 << 16                  # bytes decompressed at a time
LONGEST = 15                    # bits of a Huffman code
FAST = 10                       # bits looked up at once
ALL = (1 << 64) - 1
WINDOW, REACH = 65535, 1023     # of the x86 filter
_LEAD = re.compile(rb"[\x48\x4C\xE8\xE9\xF0\xFF]")


def _slots(runs: tuple[int, ...], last: int) -> tuple[list[int], list[int]]:
    """(base, extra bits) of each slot: `runs[n]` slots are 2**n after the one before."""
    bases, base = [], 0
    for order, count in enumerate(runs):
        for _ in range(count):
            base += 1 << order
            bases.append(base)
    ends = [*bases[1:], last]
    return bases, [(end - start).bit_length() - 1 for start, end in zip(bases, ends)]


OFFSETS, OFFSET_BITS = _slots((9, 0, 9, 7, 10, 15, 15, 20, 20, 30, 33, 40, 42, 45, 60, 73, 80, 85, 95, 105, 6), 0x7FFFFFFF)
LENGTHS, LENGTH_BITS = _slots((27, 4, 6, 4, 5, 2, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1), 0x400108AB)


class _Code:
    """An adaptive Huffman code: made again from the counts of its symbols each `every` symbols."""

    def __init__(self, count: int, every: int):
        self.counts, self.every = [1] * count, every
        self._make()

    def again(self) -> None:
        self._make()
        self.counts = [(n >> 1) + 1 for n in self.counts]

    def _make(self) -> None:
        self.left = self.every
        counts, n = self.counts, len(self.counts)
        order = sorted(range(n), key=counts.__getitem__)        # by count, then by symbol
        if n < 2:
            self.fast, self.long = [order[0] << 4 | 1] * (1 << FAST), []
            return
        # the tree: of a leaf and a node with equal counts, the leaf first
        nodes, parent, leaf, node = [], [0] * (n - 1), 0, 0
        for made in range(n - 1):
            total = 0
            for _ in range(2):
                if leaf < n and (node == made or counts[order[leaf]] <= nodes[node]):
                    total += counts[order[leaf]]
                    leaf += 1
                else:
                    total += nodes[node]
                    parent[node] = made
                    node += 1
            nodes.append(total)
        # how many codes have each length, none longer than LONGEST
        depth, lengths = [0] * (n - 1), [0] * (LONGEST + 2)
        lengths[1] = 2
        for at in range(n - 3, -1, -1):
            deep = depth[at] = depth[parent[at]] + 1
            if deep >= LONGEST:
                deep = LONGEST - 1
                while not lengths[deep]:
                    deep -= 1
            lengths[deep] -= 1
            lengths[deep + 1] += 2
        fast, long, end, code = [], [], n, 0
        for length in range(1, LONGEST + 1):    # the most frequent symbols have the shortest codes
            some = sorted(order[end - lengths[length]:end])
            end -= len(some)
            code <<= 1
            if length <= FAST:
                for symbol in some:
                    fast += [symbol << 4 | length] * (1 << FAST - length)
            elif some:
                long.append((length, code, some))
            code += len(some)
        self.fast, self.long = fast + [0] * ((1 << FAST) - len(fast)), long


class Decoder:
    """One chunk, decompressed from its start as far as it is asked for."""

    def __init__(self, data: bytes, size: int):
        if len(data) < 4 or len(data) % 2:
            raise ValueError("LZMS data of a size that cannot be")
        if not 0 < size <= MAX_CHUNK:
            raise ValueError(f"an LZMS chunk of {size} bytes")
        self.size = size
        self.raw = bytearray()          # before the filter: what matches copy from
        self.out = bytearray()          # after it
        self.damage = ""
        self.made = 0                   # bytes decompressed: what it cost so far
        self._items = self._decode(data)
        self._at, self._code_at, self._targets = 1, -REACH - 1, [-WINDOW - 1] * 65536

    def upto(self, end: int) -> bytearray:
        """What the chunk holds, at least its first `end` bytes. ValueError where it is damaged before that."""
        end = min(end, self.size)
        while len(self.out) < end:
            if self.damage:
                raise ValueError(self.damage)
            try:
                next(self._items)
            except (ValueError, IndexError) as exc:     # what comes before the damage is given all the same
                self.damage = f"{exc} (after {len(self.raw)} of {self.size} bytes)"
            self.made = len(self.raw)
            self._filter()
        if len(self.out) == self.size:
            self.raw, self._targets = bytearray(), []           # done: not needed any more
        return self.out

    def _filter(self) -> None:
        raw, out, size, targets = self.raw, self.out, self.size, self._targets
        done, out_from = len(raw) == size, len(out)
        out += raw[out_from:]
        if size <= 17:
            return
        at, stop, find = self._at, len(raw) - 16, _LEAD.search
        while at < stop:
            found = find(raw, at, stop)
            if found is None:
                at = stop
                break
            at = found.start()
            lead, second, third = raw[at], raw[at + 1], raw[at + 2]
            reach, skip = REACH, 0
            if lead == 0xE8:            # a call: the most common of what is not code
                skip, reach = 1, REACH // 2
            elif lead == 0xE9:
                at += 5
                continue
            elif lead == 0x48:
                if second == 0x8B and third in (0x05, 0x0D) or second == 0x8D and third & 7 == 5:
                    skip = 3
            elif lead == 0x4C:
                if second == 0x8D and third & 7 == 5:
                    skip = 3
            elif lead == 0xF0:
                if second == 0x83 and third == 0x05:
                    skip = 3
            elif second == 0x15:        # 0xFF
                skip = 2
            if not skip:
                at += 1
                continue
            field = at + skip
            value = int.from_bytes(raw[field:field + 4], "little")
            if at - self._code_at <= reach:
                value = value - at & 0xFFFFFFFF
                out[field:field + 4] = value.to_bytes(4, "little")
            target, end = at + value & 0xFFFF, field + 3
            if end - targets[target] <= WINDOW:
                self._code_at = end
            targets[target] = end
            at = field + 4
        self._at = at
        if not done:                    # what the filter has not come to is not given yet
            del out[max(out_from, min(at, len(raw))):]

    def _decode(self, data: bytes):
        """A generator: each step decompresses about STEP bytes more."""
        size, out = self.size, self.raw
        slots = 0
        while slots < len(OFFSETS) and OFFSETS[slots] <= size - 1:
            slots += 1
        literals, lengths = _Code(256, 1024), _Code(len(LENGTHS), 512)
        far, apart, powers = _Code(max(slots, 1), 1024), _Code(max(slots, 1), 1024), _Code(8, 512)

        # the range coder, forwards
        rng, code, word = 0xFFFFFFFF, int.from_bytes(data[:2], "little") << 16 | int.from_bytes(data[2:4], "little"), 4

        def model(states: int) -> list:
            return [0, states - 1, [48] * states, [0x55555555] * states]

        def bit(which: list) -> int:
            nonlocal rng, code, word
            state, mask, zeros, recent = which
            if rng < 65536:
                rng <<= 16
                code = (code << 16 | int.from_bytes(data[word:word + 2], "little")) & 0xFFFFFFFF
                word += 2
            chance = zeros[state]
            bound = (rng >> 6) * (1 if chance < 1 else 63 if chance > 63 else chance)
            last = recent[state]
            if code < bound:
                rng = bound
                zeros[state] = chance + (last >> 63)
                recent[state] = last << 1 & ALL
                which[0] = state << 1 & mask
                return 0
            rng -= bound
            code -= bound
            zeros[state] = chance + (last >> 63) - 1
            recent[state] = (last << 1 | 1) & ALL
            which[0] = (state << 1 | 1) & mask
            return 1

        # the bits, backwards: the bytes the other way round are a stream with its highest bit first
        turned, taken, held, left = data[::-1], 0, 0, 0

        def symbol(table: _Code) -> int:
            nonlocal taken, held, left
            if left < 48:
                held = (held & (1 << left) - 1) << 48 | int.from_bytes(turned[taken:taken + 6].ljust(6, b"\0"), "big")
                taken += 6
                left += 48
            entry = table.fast[held >> left - FAST & (1 << FAST) - 1]
            if entry:
                left -= entry & 15
                found = entry >> 4
            else:
                for length, first, some in table.long:
                    place = (held >> left - length & (1 << length) - 1) - first
                    if place < len(some):
                        left -= length
                        found = some[place]
                        break
                else:
                    raise ValueError("a code that is none")
            table.counts[found] += 1
            table.left -= 1
            if not table.left:
                table.again()
            return found

        def extra(count: int) -> int:
            nonlocal left           # `symbol` left at least 48 - 15 bits
            left -= count
            return held >> left & (1 << count) - 1

        main, match, again, delta, delta_again = model(16), model(32), model(64), model(64), model(64)
        which, delta_which = [model(64), model(64)], [model(64), model(64)]
        near, pairs = [1, 2, 3, 4], [(0, 1), (0, 2), (0, 3), (0, 4)]
        before, goal = 0, min(STEP, size)       # `before`: the last item was a match (1), one of differences (2)

        def pieces(length: int):
            """A match in parts of STEP bytes, a step ending after each: one match can be as long as the chunk."""
            nonlocal goal
            while length > STEP:
                yield STEP
                length -= STEP
                goal = min(len(out) + STEP, size)
            yield length

        def repeated(queue: list, chances: list, late: int):
            """One of the last three, brought to the front. One used just before (`late`) does not count yet."""
            place = 0 if not bit(chances[0]) else 1 if not bit(chances[1]) else 2
            value = queue.pop(place + late)
            queue.insert(0, value)
            return value

        while True:
            while len(out) < goal:
                if not bit(main):
                    out.append(symbol(literals))
                    before = 0
                    continue
                if not bit(match):
                    if not bit(again):
                        slot = symbol(far)
                        offset = OFFSETS[slot] + extra(OFFSET_BITS[slot])
                        near.insert(0, offset)
                        near.pop()
                    else:
                        offset = repeated(near, which, before & 1)
                    before = 1
                    slot = symbol(lengths)
                    length = LENGTHS[slot] + extra(LENGTH_BITS[slot])
                    at = len(out)
                    if offset > at or length > size - at:
                        raise ValueError("a match from outside of the data")
                    for part in pieces(length):
                        at = len(out)
                        if offset >= part:
                            out += out[at - offset:at - offset + part]
                        else:
                            piece = out[at - offset:]
                            out += (piece * (part // offset + 1))[:part]
                        if part < length and len(out) >= goal:
                            yield
                    continue
                if not bit(delta):
                    power = symbol(powers)
                    slot = symbol(apart)
                    pair = power, OFFSETS[slot] + extra(OFFSET_BITS[slot])
                    pairs.insert(0, pair)
                    pairs.pop()
                else:
                    pair = repeated(pairs, delta_which, before >> 1)
                before = 2
                slot = symbol(lengths)
                length = LENGTHS[slot] + extra(LENGTH_BITS[slot])
                span = 1 << pair[0]
                offset, at = pair[1] << pair[0], len(out)
                if offset + span > at or length > size - at:
                    raise ValueError("a match from outside of the data")
                for part in pieces(length):
                    at = len(out)
                    for at in range(at, at + part):
                        out.append(out[at - offset] + out[at - span] - out[at - offset - span] & 0xFF)
                    if part < length and len(out) >= goal:
                        yield
            goal = min(len(out) + STEP, size)
            yield


def decompress(data: bytes, size: int) -> bytes:
    """A whole chunk."""
    return bytes(Decoder(data, size).upto(size))
