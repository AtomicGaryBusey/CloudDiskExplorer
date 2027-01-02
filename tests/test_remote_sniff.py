"""A remote read that fails while an image's format is being recognised is an error, not a "no": the cdexp MCP
server's round 14 had two archive.org E01s opened as raw disks after timeouts (ewf.kind_of read the RemoteError as
"not EWF"), and `refresh` did not reopen them."""

import io
import json

import pytest

from cdexp import applesparse, cli, disk as disk_mod, ewf, udif, vhd, vhdset, vhdx, vmdk
from cdexp.blob import RemoteError
from test_gui import env, server  # noqa: F401 (fixtures)

SNIFFERS = [ewf.kind_of, applesparse.is_sparse_image, udif.is_udif, udif.segment_count, vhdx.is_vhdx,
            vmdk.is_sparse, vhd.sparse_type, vhdset.is_vhd_set, cli._unsupported_format]


class Failing(io.RawIOBase):
    """A source whose every read fails with `error`."""

    def __init__(self, error):
        self.error, self.pos = error, 0

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else 1 << 20
        return self.pos

    def tell(self):
        return self.pos

    def read(self, n=-1):
        raise self.error


@pytest.mark.parametrize("sniff", SNIFFERS, ids=lambda f: f"{f.__module__}.{f.__name__}")
def test_a_remote_error_is_not_a_no(sniff):
    with pytest.raises(RemoteError):
        sniff(Failing(RemoteError("request to the image failed: timed out")))
    sniff(Failing(OSError("a bad sector")))         # any other read error is still "not this format"


class FailsOnce(io.BytesIO):
    """Zeros whose first read fails, as a source that timed out once and then answered (round 14)."""

    def __init__(self, error):
        super().__init__(bytes(1 << 20))
        self.error = error

    def read(self, n=-1):
        if self.error is not None:
            error, self.error = self.error, None
            raise error
        return super().read(n)


def test_the_file_system_probe_passes_a_remote_error_on():
    with pytest.raises(RemoteError):     # was swallowed by the NTFS probe; the later probes then read zeros
        disk_mod.detect_filesystem(FailsOnce(RemoteError("timed out")))
    assert disk_mod.detect_filesystem(FailsOnce(OSError("a bad sector"))) == (None, None)


def test_auto_probes_a_volume_saved_as_having_no_file_system(fat_image, tmp_path):
    disk = cli.open_any(str(fat_image))
    disk.cache_path = tmp_path
    label = next(v.label for v in disk_mod.volumes(disk) if v.fs_type == "fat")
    (tmp_path / "volumes.json").write_text(json.dumps({v.label: None for v in disk_mod.volumes(disk, detect=False)}), encoding="utf-8")
    assert disk_mod.get_volume(disk, "auto").label == label     # was: "no volume with a recognized filesystem"
    assert json.loads((tmp_path / "volumes.json").read_text(encoding="utf-8"))[label] == "fat"
    disk.close()


def test_refresh_reopens_a_disk_opened_raw(server, fat_image):  # noqa: F811
    server.json("POST", "/api/disks", {"name": "raw", "url": str(fat_image)}, expect=201)
    assert server.json("GET", "/api/disks/raw")["image"] is None
    first = server.app.library.disk("raw")
    server.json("GET", "/api/disks/raw")
    assert server.app.library.disk("raw") is first                  # without refresh, kept
    server.json("GET", "/api/disks/raw?refresh=1")
    assert server.app.library.disk("raw") is not first              # was: kept, as the source had not changed
