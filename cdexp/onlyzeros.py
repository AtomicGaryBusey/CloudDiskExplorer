"""A deleted file whose clusters are read as nothing but zeros. Their hash is of so many zeros, and says nothing of the
file. ONLY_ZEROS names what can have caused it; which it was, the disk does not say, and none of them is taken as the
likely one: on Windows 11 no deleted cluster was found zeroed by TRIM, and those that read as zeros had been allocated
again (docs/findings/trim-2026-12-23).

Looked at as the bytes go by for a hash or a copy, never by a second read, and only for deleted files: a live file of
zeros is what it is."""

from __future__ import annotations

ONLY_ZEROS = ("only zeros: its blocks were discarded (TRIM), never written, zero-filled when used again, or the file held "
              "zeros")
# Where the volume's bitmap has all its clusters in use now: no need to guess at the rest
ZEROS_IN_USE = "only zeros: what its clusters hold now, allocated again"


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


def all_zeros(zeros: Zeros | None, recovery) -> bool:
    """Whether what was read of a deleted file's clusters was only zeros, given files.deleted_clusters' answer. Not where
    the bytes were in no cluster (None: in its record, or empty): they are the file's own."""
    return zeros is not None and recovery is not None and zeros.only


def said_of(zeros: Zeros | None, recovery) -> str:
    """What `zeros` saw of a deleted file, in words, given files.deleted_clusters' answer; "" where there is nothing to say."""
    if zeros is None or recovery is None:
        return ""
    if isinstance(recovery, str):
        return zeros.said()
    clusters, in_use = recovery
    return ZEROS_IN_USE if zeros.only and in_use and in_use >= clusters else zeros.said(clusters)
