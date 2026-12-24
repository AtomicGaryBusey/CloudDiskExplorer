"""A deleted file whose blocks are read as nothing but zeros. An SSD that is told a file's blocks are free (TRIM: Windows
does it by default, Linux by fstrim's weekly run or the discard option) gives zeros for them, whatever they held: the
hash is then of zeros, not of the file. Which of the causes ONLY_ZEROS names it was, the disk does not say.

Looked at as the bytes go by for a hash or a copy, never by a second read, and only for deleted files: a live file of
zeros is what it is."""

from __future__ import annotations

ONLY_ZEROS = "only zeros: its blocks were discarded (TRIM) or never written, or the file held zeros"


class Zeros:
    """Takes a file's bytes in order: `only`, whether all were zeros (False before any), and `blank`, how many of its
    clusters (of `cluster` bytes, when given) held only zeros. Bytes from `limit` on are not looked at."""

    def __init__(self, cluster: int | None = None, limit: int | None = None):
        self.cluster, self.limit = cluster, limit
        self.total = self.seen = 0          # bytes taken, and of those, looked at
        self.blank = 0
        self._all = True
        self._here = True                   # the cluster being read holds only zeros so far

    def take(self, data) -> None:
        self.total += len(data)
        if self.limit is not None:
            data = data[:max(0, self.limit - self.seen)]
        if not self.cluster:
            self._all = self._all and _zeros(data)
            self.seen += len(data)
            return
        at = 0
        while at < len(data):
            part = data[at:at + self.cluster - self.seen % self.cluster]
            if self.seen and not self.seen % self.cluster:      # the cluster before this one is over
                self.blank += self._here
                self._here = True
            if self._here and not _zeros(part):
                self._here = self._all = False
            at += len(part)
            self.seen += len(part)

    @property
    def only(self) -> bool:
        return self._all and self.seen > 0

    def said(self, clusters: int | None = None) -> str:
        """ONLY_ZEROS, or how many of the file's clusters hold only zeros (no verdict: a file has its own), or "". The
        count only where the bytes were the clusters' own, one after another: `clusters`, how many the file has."""
        if self.only:
            return ONLY_ZEROS
        whole = self.cluster and self.seen == self.total and clusters == -(-self.total // self.cluster)
        blank = self.blank + self._here if whole else 0
        return f"{blank} of its {clusters} clusters hold only zeros" if blank else ""


def _zeros(data) -> bool:
    return bytes(data).count(0) == len(data)


def passing(chunks, zeros: Zeros | None):
    """`chunks`, each shown to `zeros` as it goes by."""
    for chunk in chunks:
        if zeros is not None:
            zeros.take(chunk)
        yield chunk


def of_entry(volume, entry, stream: str = "", variant: str = "") -> Zeros | None:
    """What to give a deleted file's bytes to as they are read; None for a live file, and for what is not the contents of a
    file or stream (slack, a raw or an extended attribute). files.deleted_clusters says whether the bytes came from
    clusters at all (`said_of`). A file's bytes past its valid data length are zeros by themselves: not looked at."""
    from . import files

    if volume is None or not entry["deleted"] or entry["kind"] != "file" and not stream or variant or \
            stream in files.EXTRA_TARGETS or volume.fs_type == "jffs2":     # (its nodes each have a CRC)
        return None
    limit = None
    if volume.fs_type in ("ntfs", "refs", "exfat"):
        try:
            valid = files.open_entry(volume, entry, stream)[0]
            limit = valid.valid if isinstance(getattr(valid, "valid", None), int) else None
        except Exception:       # said by the read itself
            limit = None
    cluster = getattr(volume.fs, "cluster_size", None) or getattr(volume.fs, "block", None)
    return Zeros(cluster if isinstance(cluster, int) and cluster > 0 else None, limit)


def said_of(zeros: Zeros | None, recovery) -> str:
    """What `zeros` saw of a deleted file, given files.deleted_clusters' answer: nothing where the bytes were in no
    cluster (None: in its record, or empty), as they are the file's own."""
    if zeros is None or recovery is None:
        return ""
    return zeros.said(None if isinstance(recovery, str) else recovery[0])
