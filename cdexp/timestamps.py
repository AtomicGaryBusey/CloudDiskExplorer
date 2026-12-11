"""NTFS timestamp analysis: the eight MACB times, their precision, and their pattern.

The notation follows Galhuber and Luh, "Time for Truth: Forensic Analysis of NTFS Timestamps"
(ARES 2021, https://doi.org/10.1145/3465481.3470016): the four $STANDARD_INFORMATION times ($SI) and
the four $FILE_NAME times ($FN), each Modified, Accessed, Changed (MFT entry) or Born, sorted
into a pattern such as "$FN.A = $FN.B = $FN.C = $FN.M = $SI.B < $SI.M = $SI.C < $SI.A". The paper's
Table 3 lists the patterns that normal Windows 10 operations leave; the pattern is shown so that an
analyst can compare against it. Like the paper, times less than 2 ms apart count as about equal (≅).

Nothing here decides that a file was tampered with. On clean Windows Server volumes, whole-second
times, $SI earlier than $FN, and identical times across files are all common (see
docs/findings/ntfs-timestamps-on-real-systems.md).
"""

from __future__ import annotations

NEAR_NS = 2_000_000  # the paper's 2 ms tolerance for "about equal"


def precision(ns: int | None) -> str | None:
    """'whole second' or 'whole millisecond' when every digit below that is zero.

    Timestamp forgery tools that go through SetFileTime often write whole seconds or milliseconds,
    but so do extractors of ZIP, CAB and MSI packages, which store coarser times.

    Judged on the nanoseconds themselves: NTFS's times are whole 100 ns ticks, so nothing changes there, but ext4,
    XFS, Btrfs, APFS and ZFS keep nanoseconds, and a time 16 ns past a millisecond was called a whole millisecond
    while the 100 ns ticks were counted (to 2026-12-10).
    """
    if ns is None:
        return None
    within = ns % 1_000_000_000
    if within == 0:
        return "whole second"
    if within % 1_000_000 == 0:
        return "whole millisecond"
    return None


def pattern(si: tuple, fn: tuple) -> str | None:
    """The MACB pattern of `si` and `fn`, each (B, M, C, A) in ns; None when no time is present."""
    labeled = [(value, f"$SI.{name}") for name, value in zip("BMCA", si) if value is not None]
    labeled += [(value, f"$FN.{name}") for name, value in zip("BMCA", fn) if value is not None]
    if not labeled:
        return None
    labeled.sort(key=lambda item: (item[0], item[1]))
    parts = [labeled[0][1]]
    for (previous, _), (value, label) in zip(labeled, labeled[1:]):
        parts.append("=" if value == previous else "≅" if value - previous < NEAR_NS else "<")
        parts.append(label)
    return " ".join(parts)


def truncated_si(si: tuple) -> bool:
    """$SI B, M and A all at whole seconds or whole milliseconds, while C is not.

    That is what SetFileTime-based forgery tools leave (they cannot set C), and also what package
    extractors leave: 200 to 700 files on a clean Windows Server volume. A triage filter, not a verdict.
    """
    b, m, c, a = si
    if None in (b, m, c, a):
        return False
    return all(precision(t) for t in (b, m, a)) and precision(c) is None
