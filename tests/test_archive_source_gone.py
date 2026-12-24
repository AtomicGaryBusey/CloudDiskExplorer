"""A compressed archive on a source that does not answer one read: that read fails, and the next ones are right."""

import bz2
import io

from cdexp.archive import stream
from cdexp.blob import RemoteError


def test_a_compressed_archive_reads_on_after_its_source_did_not_answer():
    """The read after one with no answer took the rest for corrupt: the decompressor was past what it had given."""
    class Source(io.BytesIO):
        fail = False

        def read(self, n=-1):
            if self.fail:
                self.fail = False
                raise RemoteError("example.org did not answer in time")
            return super().read(n)

    data = bytes(range(256)) * 4096
    packed = bz2.compress(data)
    failed = 0
    for at in range(8):         # its n-th read of the source fails
        source, reads = Source(packed + bytes(100)), []       # what follows the stream is asked for at its end
        inner = source.read
        source.read = lambda n=-1: (reads.append(n), setattr(source, "fail", len(reads) == at + 1), inner(n))[-1]
        opened = stream.Decompressed(source, 0, None, stream.bzip2, multi="bzip2")
        for _ in range(3):
            try:
                opened.seek(0)
                assert opened.read() == data
            except RemoteError:
                failed += 1
    assert failed >= 2          # the read of the data, and of what follows its end
