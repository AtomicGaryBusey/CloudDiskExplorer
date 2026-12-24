"""Analyses over a disk whose source does not answer for one read: what rests on that read is the source's error or said
to be missing, never "there is none", a sound disk or a difference that is not there."""

import errno
import importlib
import io

import pytest

from cdexp import blob, unread

GONE = "Stale file handle"

QUESTIONS = ["ewf.is_ewf", "aff.is_aff", "aff4.is_aff4", "ad1.kind_of", "vhdset.is_vhd_set", "qcow.is_qcow", "vdi.is_vdi",
             "vhdx.is_vhdx", "vhd.sparse_type", "vmdk.is_sparse", "vmdk.snapshot_extent", "applesparse.is_sparse_image",
             "udif.is_udif", "floppy.open_container"]


@pytest.mark.parametrize("question", QUESTIONS)
@pytest.mark.parametrize("error", [OSError(errno.ESTALE, GONE), blob.RemoteError("HTTP 503")])
def test_what_an_image_is_is_not_no_without_an_answer(question, error):
    """An image whose first bytes were not given was opened as the raw disk it is not. Damage is no answer to wait for."""
    module, _, name = question.partition(".")
    ask = getattr(importlib.import_module(f"cdexp.{module}"), name)

    class Fails(io.BytesIO):
        size = 1 << 20

        def read(self, n=-1):
            unread.met(self.error)      # as every reader of a source does
            raise self.error
    fh = Fails(bytes(1 << 20))
    fh.error = OSError(errno.EIO, "Input/output error")
    assert not ask(fh)
    fh.error = error
    with pytest.raises(type(error)) as raised:
        ask(fh)
    assert raised.value is error
