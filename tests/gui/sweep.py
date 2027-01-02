#!/usr/bin/env python3
"""A sweep of every GUI screen in a headless browser (Playwright), at one or more window sizes.

    .venv/bin/python tests/gui/sweep.py [--out DIR] [--sizes 1400x900,1100x750] [--steps a,b] [--clouds] [--keep]

It builds its own test disks from tests/fixtures, starts `cdexp gui --no-browser` on throwaway config and cache
folders (no saved disk or key of yours is touched), adds and indexes the disks through the API, then works each
screen the way a person would: a screenshot at every step into DIR/shots, contact sheets of four into DIR/sheets, and
DIR/report.json with each step's result and each check. Checks compare with an independent reference where there is
one: a download or an export against `cdexp cat`, the image unlock against the fixture's password. Look at the
sheets: tests catch wrong data, the screenshots catch what tests cannot (a cut-off button, an alarming message).

--clouds adds the Azure, AWS and Google Cloud views: read-only (lists and expands; never Open, Snapshot or Preserve).
They use the machine's own az, aws and gcloud sign-ins. The session token is read from the GUI's output and never
printed; test passwords come from the fixtures. The exit status is 1 when a step or a check failed.

Needs the dev extras (playwright, pillow) and once per machine: .venv/bin/python -m playwright install chromium.
CDEXP_SWEEP_CHANNEL=msedge (or chrome) uses an installed browser instead: on Windows, Edge is the one most people
open the GUI in, and Playwright's own Chromium download may not finish.
"""

from __future__ import annotations

import argparse
import base64
import csv
import glob
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))      # tests/, for pictures

import pictures  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures"


def _exfat_offsets(image: Path, name: str, offsets: bytes) -> None:
    """Set a root file's three exFAT UtcOffset bytes (created, modified, accessed), its entry set's checksum fixed."""
    import struct

    from cdexp import exfat
    from cdexp.blob import LocalDisk
    from cdexp.disk import get_volume

    vol = get_volume(LocalDisk(str(image)), "0")
    ref = next(e.offset for e in vol.fs.directory(None) if e.name == name)
    data = bytearray(image.read_bytes())
    count = data[ref + 1]
    data[ref + 22:ref + 25] = offsets
    sets = [bytes(data[ref + 32 * i:ref + 32 * (i + 1)]) for i in range(count + 1)]
    struct.pack_into("<H", data, ref + 2, exfat.set_checksum(sets[0], sets[1:]))
    image.write_bytes(bytes(data))
# the cdexp entry point beside the interpreter running this: .venv/bin/cdexp, or .venv\Scripts\cdexp.exe on Windows
CDEXP = Path(sys.executable).parent / ("cdexp.exe" if os.name == "nt" else "cdexp")
# run as a module from this checkout (cwd REPO, PYTHONPATH REPO): the console script above imports whatever checkout
# the environment's editable install names, which need not be this one
CDEXP_CMD = [sys.executable, "-m", "cdexp"]
LUKS_PASSPHRASE = "azvhd-test-passphrase"     # tests/fixtures/make-luks.sh: the fixture's test-only passphrase
ARCHIVE_PASSWORD = "infected"                 # tests/fixtures/archives: encrypted-names.7z's test password


MAC_MERGED = os.environ.get("CDEXP_SWEEP_MAC_VOLUME", "1:apfs0+apfs4")


def dated_now(folder: Path) -> None:
    """Every file below `folder` as if used now. What comes out of an archive keeps its old dates, and macOS removes files of its
    temporary folder that were not used for three days, each day at 03:35: on 2027-01-02 two test disks went in the middle of a sweep."""
    for path in folder.rglob("*"):
        if path.is_file() and not path.is_symlink():
            os.utime(path)


def gone(files: list[Path]) -> list[str]:
    """Those of the sweep's own test disks that something took away: what fails after that is no fault of cdexp."""
    return [path.name for path in files if not path.exists()]


class Sweep:
    def __init__(self, out: Path, work: Path, clouds: bool):
        self.out, self.work, self.clouds = out, work, clouds
        self.shots = out / "shots"
        self.shots.mkdir(parents=True, exist_ok=True)
        # this checkout's cdexp, never another one an editable install points at (2026-12-21: the console script
        # loaded the main checkout's, so a worktree's GUI change was swept against the main checkout's old bundle)
        nobody = work / "no-cloud-account"      # the GUI asks az, aws and gcloud who is signed in: never this machine's
        self.env = {**os.environ, "CDEXP_CONFIG": str(work / "config"), "CDEXP_CACHE": str(work / "cache"),
                    "AZURE_CONFIG_DIR": str(nobody / "az"), "CLOUDSDK_CONFIG": str(nobody / "gcloud"),
                    "AWS_CONFIG_FILE": str(nobody / "aws"), "AWS_SHARED_CREDENTIALS_FILE": str(nobody / "aws-keys"),
                    "PYTHONPATH": os.pathsep.join(filter(None, [str(REPO), os.environ.get("PYTHONPATH")]))}
        self.results: list[dict] = []
        self.gui = None
        self.url = self.base = self.token = ""
        self.tag, self.width, self.height, self.n = "", 0, 0, 0

    # -- the test disks and the GUI --------------------------------------------------------------------------

    def prepare(self) -> dict[str, str]:
        img = self.work / "img"
        img.mkdir(parents=True)
        for name in ("ntfs-meta.img", "history.vhd", "emoji.img", "luks2.img"):
            with gzip.open(FIXTURES / f"{name}.gz") as src, open(img / name, "wb") as dst:
                shutil.copyfileobj(src, dst)
        shutil.copy(FIXTURES / "archives" / "encrypted-names.7z", img)
        with zipfile.ZipFile(img / "evidence.zip", "w", zipfile.ZIP_DEFLATED) as z:   # for inner:
            z.write(img / "ntfs-meta.img", "ntfs-meta.img")
        enc = img / "encrypted"
        with lzma.open(FIXTURES / "dmg-encrypted.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(enc, filter="data")
        with lzma.open(FIXTURES / "apfs-encrypted.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(img, filter="data")
        self.apfs_password = json.loads((FIXTURES / "apfs-encrypted.json").read_text(encoding="utf-8"))["password"]
        with lzma.open(FIXTURES / "mac-xattrs.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(img, filter="data")
        with lzma.open(FIXTURES / "apfs-snapshots.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(img, filter="data")
        self.snapshots = json.loads((FIXTURES / "apfs-snapshots.json").read_text(encoding="utf-8"))
        with lzma.open(FIXTURES / "apfs-times.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(img, filter="data")
        with lzma.open(FIXTURES / "parallels-bundle.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(img, filter="data")
        chain = img / "chain"
        with lzma.open(FIXTURES / "avhdx-win11.tar.xz") as src, tarfile.open(fileobj=src) as tar:
            tar.extractall(chain / "vms", filter="data")
        steps = json.loads((FIXTURES / "avhdx-win11.json").read_text(encoding="utf-8-sig"))["steps"]
        (chain / "child").mkdir()
        newest = steps["second"]["disk"]["file"]
        shutil.move(chain / "vms" / newest, chain / "child" / newest)
        with gzip.open(FIXTURES / "exfat.img.gz") as src, open(img / "exfat.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        _exfat_offsets(img / "exfat.img", "known.txt", bytes([0x80 | 0x70, 0x00, 0x80 | 0x10]))
        with gzip.open(FIXTURES / "exfat-windows.vhd.gz") as src, open(img / "exfat-win.vhd", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with tarfile.open(FIXTURES / "fat-deleted-windows.tar.xz") as tar:
            tar.extractall(img / "fatdel", filter="data")
        with gzip.open(FIXTURES / "udf-history-rm3.img.gz") as src, open(img / "udf-rm3.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "xfs-log-clean.img.xz") as src, open(img / "xfs-log.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "btrfs-check.img.xz") as src, open(img / "btrfs-check.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "kernel-xfs-cut.img.xz") as src, open(img / "xfs-cut.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "kernel-ext4-cut.img.xz") as src, open(img / "ext4-cut.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "ext4-fast-unwritten-noext.img.xz") as src, open(img / "ext4-fast.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "xattrs-xfs5.img.xz") as src, open(img / "xattrs-xfs5.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with lzma.open(FIXTURES / "jffs2-xattr.img.xz") as src, open(img / "jffs2-xattr.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with gzip.open(FIXTURES / "ext4-external-journal.img.gz") as src, open(img / "ext-xjournal.img", "wb") as dst:
            shutil.copyfileobj(src, dst)
        with gzip.open(FIXTURES / "qcow-luks.qcow2.gz") as src, open(img / "luks.qcow2", "wb") as dst:
            shutil.copyfileobj(src, dst)
        self.qcow_password = json.loads((FIXTURES / "qcow-luks.json").read_text(encoding="utf-8"))["password"]
        with lzma.open(FIXTURES / "zfs" / "tank9-sdb.img.xz") as src, open(img / "zfs-enc.img", "wb") as dst:
            shutil.copyfileobj(src, dst)       # tank9: datasets with ZFS native encryption (passphrase, raw, hex key)
        with tarfile.open(FIXTURES / "aff4-sets.tar.gz") as tar:
            tar.extract("zlib.aff4", img, filter="data")
        # a systemd journal (synthetic: journalmaker.py) in an archive, which reads as a volume
        import journalmaker

        maker = journalmaker.Maker()
        for n, (unit, text) in enumerate((("ssh.service", "Accepted publickey"), ("ssh.service", "session opened"),
                                          ("cron.service", "session opened"), ("ssh.service", "session closed"))):
            maker.add([("MESSAGE", text), ("_SYSTEMD_UNIT", unit)], 1_790_000_000_000_000 + n * 1_000_000, 5_000 + n)
        with zipfile.ZipFile(img / "journal.zip", "w") as z:
            z.writestr("var/log/journal/0123/system.journal", maker.bytes())
        shutil.copy(FIXTURES / "ewf" / "encase6-best.E01", img)
        # deleted FAT files that claim the same clusters, written byte by byte (test_fat_claims.py)
        import test_fat_claims

        (img / "claims").mkdir()
        test_fat_claims._written_over(img / "claims")
        import test_never_read
        import test_ntfs_shared_clusters

        shutil.copyfile(img / "ntfs-meta.img", img / "ntfs-claims.img")
        test_ntfs_shared_clusters.two_deleted(img / "ntfs-claims.img")
        test_never_read.with_errors(img / "encase6-best.E01", img / "lost.E01",    # NOTES.TXT's second sector
                                    [(test_never_read.FLOPPY.index(b"line 00000 of the notes") // 512 + 1, 1)])
        import test_floppy_containers
        import test_mftsearch

        (img / "mft-lost.img").write_bytes(test_mftsearch._wiped(test_mftsearch._fixture("ntfs-traps.img.gz")))
        test_floppy_containers.with_a_data_error(img / "worn.imd")
        (img / "url.txt").write_text("https://example.invalid/disk.vhd\n", encoding="utf-8")
        # the file viewer's files (the owner's request of 2026-12-18): text with non-ASCII, a 2x2 PNG, binary bytes
        png = pictures.png(2, 2, bytes((200, 30, 30)) * 4)
        with zipfile.ZipFile(img / "viewer.zip", "w") as z:
            z.writestr("notes.txt", "Meeting at 10:00, café on the corner.\nSecond line.\n".encode("utf-8"))
            z.writestr("korean.txt", "안녕하세요, 보고서입니다.\n".encode("utf-16-le"))         # no byte order mark, and no sign of it
            z.writestr("dot.png", png)
            z.writestr("blob.bin", bytes(range(256)) * 4)
            nested = io.BytesIO()                       # an archive inside it, for Open inside
            with zipfile.ZipFile(nested, "w") as inner:
                inner.writestr("inside/hello.txt", "found inside the inner zip\n")
            z.writestr("inner.zip", nested.getvalue())
            z.writestr("records.dat", nested.getvalue())    # the same archive renamed: offered by its content
        # a deleted file whose clusters are in use again (its record freed, $Bitmap left as it was)
        import struct

        import test_allocation

        import test_fat_damage

        damaged = test_fat_damage._fat32()          # /BIG/F61's chain needs a sector of the first FAT that is zeros
        damaged[test_fat_damage.FAT1 + 512:test_fat_damage.FAT1 + 1024] = bytes(512)
        (img / "fat-damaged.img").write_bytes(damaged)
        (img / "encrypted.img").write_bytes(lzma.decompress((FIXTURES / "fscrypt-ext4.img.xz").read_bytes()))
        (img / "audit.img").write_bytes(lzma.decompress((FIXTURES / "linuxaudit.img.xz").read_bytes()))
        shutil.copyfile(img / "ntfs-meta.img", img / "reused.img")
        test_allocation.patch_record(img / "reused.img", test_allocation.FILE, lambda raw: struct.pack_into(
            "<H", raw, 0x16, struct.unpack_from("<H", raw, 0x16)[0] & ~1))
        self.image_password = json.loads((FIXTURES / "dmg-encrypted.json").read_text(encoding="utf-8"))["password"]
        self.chain = (chain / "child" / newest, chain / "vms")
        return {"meta": str(img / "ntfs-meta.img"), "history": str(img / "history.vhd"), "emoji": str(img / "emoji.img"),
                "luks": str(img / "luks2.img"), "sealed-7z": str(img / "encrypted-names.7z"),
                "locked-dmg": str(enc / "e256-udzo.dmg"), "bundle": str(enc / "e256-hfs.sparsebundle"),
                "split-chain": f"parents:{chain / 'vms'}#{chain / 'child' / newest}",
                "mac": str(img / "apfs-encrypted.sparseimage"), "mac-xattrs": str(img / "hfs.dmg"), "linux-xattrs": str(img / "xattrs-xfs5.img"),
                "mac-snaps": str(img / "apfs-snapshots.dmg"), "mac-times": str(img / "apfs-times.dmg"),
                "parallels": str(img / "prl-fixture.hdd"), "exfat": str(img / "exfat.img"),
                "viewer": str(img / "viewer.zip"), "journal": str(img / "journal.zip"), "audit": str(img / "audit.img"), "claims": str(img / "claims" / "over.img"), "ntfs-claims": str(img / "ntfs-claims.img"), "lost": str(img / "lost.E01"), "worn": str(img / "worn.imd"), "mft-lost": str(img / "mft-lost.img"), "e01": str(img / "encase6-best.E01"), "reused": str(img / "reused.img"),
                "fat-damaged": str(img / "fat-damaged.img"), "encrypted": str(img / "encrypted.img"),
                "win-exfat": str(img / "exfat-win.vhd"),
                "fat-win": str(img / "fatdel" / "windel-FAT32.vhd"), "fat-orphan": str(img / "fatdel" / "winorph.vhd"),
                "udf-rm3": str(img / "udf-rm3.img"), "xfs-log": str(img / "xfs-log.img"), "xfs-cut": str(img / "xfs-cut.img"), "btrfs-check": str(img / "btrfs-check.img"), "replay-made": str(img / "ext4-cut.img"), "replay-none": str(img / "ext4-fast.img"), "jffs2": str(img / "jffs2-xattr.img"), "ext-xjournal": str(img / "ext-xjournal.img"), "aff4": str(img / "zlib.aff4"), "mac-dmg": str(FIXTURES / "dmg-hfs-zlib.dmg"), "luks-qcow": str(img / "luks.qcow2"), "zfs-enc": str(img / "zfs-enc.img"),
                # A real macOS system disk (not committed: none can be made here), when one is named
                **({"mac-real": os.environ["CDEXP_SWEEP_MAC"]} if os.environ.get("CDEXP_SWEEP_MAC") else {})}

    def start_gui(self):
        # cdexp writes redirected output in UTF-8 on every platform (cli._utf8_redirected_output)
        self.gui = subprocess.Popen([*CDEXP_CMD, "gui", "--no-browser"], env=self.env, cwd=REPO, text=True,
                                    encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        while time.time() < deadline:
            line = self.gui.stdout.readline()
            found = re.search(r"http://127\.0\.0\.1:\d+/#token=\S+", line)
            if found:
                self.url = found[0]
                self.base, self.token = self.url.split("/#token=")
                # Keep reading what the server writes: an unread pipe fills (about 4 KB on Windows, 64 KB on
                # macOS) and the server then blocks in its next print.
                self.gui_output = []
                threading.Thread(target=lambda: self.gui_output.extend(self.gui.stdout), daemon=True).start()
                return
        raise SystemExit("the GUI did not print its URL within 60 s")

    def stop_gui(self):
        if self.gui and self.gui.poll() is None:
            self.gui.terminate()
            try:
                self.gui.wait(10)
            except subprocess.TimeoutExpired:
                self.gui.kill()

    def api(self, method: str, path: str, body=None):
        request = urllib.request.Request(self.base + path, method=method,
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"X-Cdexp-Token": self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"null")

    def wait_jobs(self, kind: str | None = None, timeout: float = 120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            jobs = self.api("GET", "/api/jobs")[1]
            if all(j["status"] != "running" for j in jobs if kind is None or j.get("kind") == kind):
                return jobs
            time.sleep(0.5)
        return self.api("GET", "/api/jobs")[1]

    def setup_disks(self, disks: dict[str, str]):
        for name, source in disks.items():
            status, _ = self.api("POST", "/api/disks", {"name": name, "url": source})
            self.record("setup", f"add {name}", status == 201, f"HTTP {status}")
        for disk, volume in (("meta", "0"), ("viewer", "0"), ("journal", "0"), ("audit", "0"), ("claims", "0"), ("ntfs-claims", "0"), ("lost", "0"), ("worn", "0"), ("reused", "0"), ("fat-damaged", "0"), ("encrypted", "0"), ("history", "0"), ("history", "0@vss1"), ("emoji", "2"), ("mac-xattrs", "0"), ("linux-xattrs", "0"),
                             ("mac-snaps", "0:apfs0"), ("mac-snaps", "0:apfs0@snap1"), ("mac-snaps", "0:apfs0@snap2"),
                             ("mac-times", "0:apfs0"), ("parallels", "0"), ("exfat", "0"), ("fat-win", "0"),
                             ("fat-orphan", "0"), ("udf-rm3", "0"), ("win-exfat", "0"), ("xfs-log", "0"), ("xfs-cut", "0"), ("btrfs-check", "0"), ("jffs2", "0"), ("ext-xjournal", "0"),
                             *([("mac-real", MAC_MERGED)] if os.environ.get("CDEXP_SWEEP_MAC") else [])):
            self.api("POST", f"/api/disks/{disk}/volumes/{volume}/index", {})
        jobs = self.wait_jobs("index")
        bad = [j["title"] for j in jobs if j.get("kind") == "index" and j["status"] != "done"]
        self.record("setup", "indexes built", not bad, ", ".join(bad))

    # -- recording -------------------------------------------------------------------------------------------

    def record(self, step: str, check: str, ok: bool, detail: str = ""):
        self.results.append({"size": self.tag, "step": step, "check": check, "ok": bool(ok), "detail": detail})
        print(f"  {'ok  ' if ok else 'FAIL'} {self.tag:>9} {step}: {check}" + (f" ({detail})" if detail and not ok else ""))

    def shot(self, page, name: str):
        self.n += 1
        page.mouse.move(self.width - 5, self.height - 5)   # no hover tooltip over what is being looked at
        page.wait_for_timeout(250)
        self.listed(page)
        page.screenshot(path=str(self.shots / f"{self.tag}-{self.n:02d}-{name}.png"))

    @staticmethod
    def listed(page):
        """Wait for a folder that is still being listed, however busy the machine: what is not in it yet looks absent. One
        that never comes leaves its check to fail."""
        try:
            page.wait_for_function("() => ![...document.querySelectorAll('.fui-Spinner')].some("
                                   "s => s.offsetParent && /^Loading/.test(s.textContent))", timeout=30000)
        except Exception as exc:
            if "Timeout" not in type(exc).__name__:
                raise

    def cli(self, *args) -> bytes:
        return subprocess.run([*CDEXP_CMD, *args], env=self.env, cwd=REPO, capture_output=True, check=True).stdout

    # -- navigation helpers ------------------------------------------------------------------------------------

    def open_disk(self, page, disk: str):
        page.get_by_role("treeitem", name=disk, exact=True).first.click()   # exact: "fat-win" is in "exfat-win"
        page.wait_for_timeout(1200)

    def open_volume(self, page, disk: str, nth: int = 0):
        self.open_disk(page, disk)
        page.get_by_role("button", name="Open", exact=True).nth(nth).click()
        page.wait_for_timeout(1500)

    @staticmethod
    def menu_items(page) -> list[str]:
        return [m.inner_text().strip() for m in page.get_by_role("menuitem").all() if m.is_visible()]

    # -- the steps ---------------------------------------------------------------------------------------------

    def step_viewer(self, page):
        """The file viewer (the owner's request of 2026-12-18): View on a file's menu shows text with its encoding, an
        image drawn, and a hex dump of anything else; nothing in the file runs."""
        def view(name):
            page.get_by_text(name, exact=True).first.click(button="right")
            page.wait_for_timeout(300)
            page.get_by_role("menuitem", name="View").first.click()
            page.wait_for_timeout(1200)
            return page.get_by_role("dialog", name=f"View {name}")

        # a deleted file whose clusters are in use again is said to be a later file's data; a live file is not
        self.open_volume(page, "reused")
        dialog = view("slack.bin")
        warned = dialog.get_by_test_id("viewer-recovery")
        self.record("viewer", "a deleted file's clusters in use again are said",
                    warned.count() == 1 and "2 of its 2 clusters are in use again" in warned.inner_text())
        self.record("viewer", "that warning has an icon named Warning, not its colour alone",
                    warned.get_by_role("img", name="Warning", exact=True).count() == 1)
        self.shot(page, "viewer-reused")
        dialog.get_by_role("button", name="Close").click()
        page.get_by_text("slack.bin", exact=True).first.click()
        page.wait_for_timeout(1200)
        self.record("viewer", "Properties says it too",
                    page.get_by_text("2 of 2 clusters in use again").count() == 1)
        warnings = page.locator(".prop .warn")
        self.record("viewer", "every warning in Properties has an icon named Warning",
                    0 < warnings.count() == warnings.get_by_role("img", name="Warning", exact=True).count())
        self.shot(page, "properties-reused")
        dialog = view("invoice.pdf")
        self.record("viewer", "a live file has no such warning",
                    dialog.get_by_test_id("viewer-status").count() == 1
                    and dialog.get_by_test_id("viewer-recovery").count() == 0)
        dialog.get_by_role("button", name="Close").click()
        # an encrypted file, and one that is not
        self.open_volume(page, "encrypted")
        page.get_by_text("secret", exact=True).first.dblclick()
        page.wait_for_timeout(1000)
        names = json.loads((FIXTURES / "fscrypt-ext4.json").read_text(encoding="utf-8"))["without_key"]
        dialog = view(next(path for path, was in names.items() if path.startswith("secret/") and was["size"] == 4800).partition("/")[2])
        told = dialog.get_by_test_id("viewer-encrypted")
        self.record("viewer", "encrypted bytes are said to be that",
                    told.count() == 1 and "encrypted (fscrypt)" in told.inner_text()
                    and told.get_by_role("img", name="Warning", exact=True).count() == 1)
        self.shot(page, "viewer-encrypted")
        dialog.get_by_role("button", name="Close").click()
        # a file whose cluster chain was read from the second FAT, and one that needs none
        self.open_volume(page, "fat-damaged")
        page.get_by_text("BIG", exact=True).first.dblclick()
        page.wait_for_timeout(1000)
        page.get_by_role("columnheader", name="Name").first.click()     # last name first: only rows in view are drawn
        page.wait_for_timeout(500)
        dialog = view("F61")
        told = dialog.get_by_test_id("viewer-second-fat")
        self.record("viewer", "a chain read from the second FAT is said",
                    told.count() == 1 and "damaged at 1 of the 1 links" in told.inner_text()
                    and told.get_by_role("img", name="Warning", exact=True).count() == 1)
        self.shot(page, "viewer-second-fat")
        dialog.get_by_role("button", name="Close").click()
        page.get_by_text("F61", exact=True).first.click()
        page.wait_for_timeout(1200)
        self.record("viewer", "Properties says that too",
                    page.get_by_text("read from the second FAT").count() == 1)
        self.shot(page, "properties-second-fat")
        dialog = view("F60")
        self.record("viewer", "a file that needs no FAT entry has no such note",
                    dialog.get_by_test_id("viewer-status").count() == 1 and told.count() == 0)
        dialog.get_by_role("button", name="Close").click()
        self.open_volume(page, "viewer")

        dialog = view("notes.txt")
        text = dialog.get_by_test_id("viewer-text")
        self.record("viewer", "a text file is shown as text, its encoding said",
                    text.count() == 1 and "café on the corner" in text.inner_text()
                    and "Read as UTF-8" in dialog.get_by_test_id("viewer-status").inner_text())
        self.shot(page, "viewer-text")
        dialog.get_by_role("button", name="Close").click()
        dialog = view("korean.txt")
        before = dialog.get_by_test_id("viewer-text").inner_text()
        dialog.get_by_role("combobox", name="Encoding").click()
        page.get_by_role("option", name="UTF-16 LE").click()
        page.wait_for_timeout(300)
        self.record("viewer", "the reader chooses the encoding of a text that does not tell it",
                    "보고서" not in before and "보고서" in dialog.get_by_test_id("viewer-text").inner_text()
                    and "UTF-16 LE, as chosen." in dialog.get_by_test_id("viewer-status").inner_text())
        self.shot(page, "viewer-encoding")
        dialog.get_by_role("button", name="Close").click()
        dialog = view("dot.png")
        image = dialog.get_by_test_id("viewer-image")
        self.record("viewer", "an image is drawn", image.count() == 1
                    and image.evaluate("img => img.complete && img.naturalWidth === 2"))
        self.shot(page, "viewer-image")
        dialog.get_by_role("button", name="Close").click()
        dialog = view("blob.bin")
        hexed = dialog.get_by_test_id("viewer-hex")
        self.record("viewer", "another file is shown as hex and ASCII",
                    hexed.count() == 1 and hexed.inner_text().startswith("00000000  00 01 02 03"))
        self.shot(page, "viewer-hex")
        plain_offer = dialog.get_by_test_id("viewer-open-inside").count()
        dialog.get_by_role("button", name="Close").click()
        # a renamed archive: not offered by its name, offered by its first bytes in the viewer (TODO, the owner's GUI
        # requests of 2026-12-18)
        page.get_by_text("records.dat", exact=True).first.click(button="right")
        page.wait_for_timeout(300)
        by_name = page.get_by_role("menuitem", name="Open inside").count()
        page.keyboard.press("Escape")
        dialog = view("records.dat")
        offer = dialog.get_by_test_id("viewer-open-inside")
        deadline = time.time() + 10
        while time.time() < deadline and not offer.count():
            page.wait_for_timeout(200)
        self.record("viewer", "a renamed archive is offered Open inside by its content in the viewer, not by its name",
                    by_name == 0 and offer.count() == 1 and "(ZIP archive)" in offer.inner_text()
                    and plain_offer == 0)
        self.shot(page, "viewer-open-inside-by-content")
        dialog.get_by_role("button", name="Close").click()
        # Open inside (the owner's request of 2026-12-18): an archive in the folder opened as a disk of its own, its
        # tab opened, the tree naming it by the file and where it was
        page.get_by_text("inner.zip", exact=True).first.click(button="right")
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Open inside").first.click()
        # waited for, not timed: on a cold Windows VM (Defender scanning) the inner disk's index had not even started
        # within fixed waits of 2.5 s and 3 s (Windows x64's Azure VM run of 02975175)
        build = page.get_by_role("button", name="Build index")
        inside = page.get_by_text("inside", exact=True)
        deadline = time.time() + 30
        while time.time() < deadline and not build.count() and not inside.count():
            page.wait_for_timeout(250)
        if build.count() and not inside.count():
            build.first.click()
        deadline = time.time() + 60
        while time.time() < deadline and not inside.count():
            page.wait_for_timeout(250)
        self.shot(page, "open-inside")
        self.record("viewer", "Open inside opens an archive in the folder as a disk, its files listed",
                    inside.count() > 0)
        # its jobs named by its file and where it was, as the tree names it, never by its hash (the saved name)
        self.record("viewer", "the inner disk's index job is titled by its file, not its hash",
                    page.get_by_text(re.compile(r"^Index inner\.zip \(inside ")).count() > 0
                    and page.get_by_text(re.compile(r"^Index inner-[0-9a-f]+ /")).count() == 0)
        other = page.get_by_role("treeitem", name=re.compile("^Other disks"))
        if other.count() and other.first.get_attribute("aria-expanded") == "false":
            other.first.locator("> div").first.click()
            page.wait_for_timeout(500)
        self.record("viewer", "the tree, tab and path name it by the file and where it was",
                    page.get_by_role("treeitem", name=re.compile(r"inner\.zip \(inside viewer\)")).count() > 0
                    and page.get_by_role("tab", name=re.compile(r"^inner\.zip \(inside viewer\) : 0")).count() > 0
                    and page.get_by_text("inner.zip (inside viewer) / ", exact=False).count() > 0)
        self.shot(page, "open-inside-tree")

    def step_folder(self, page):
        self.open_volume(page, "meta")
        self.shot(page, "folder")
        hidden = page.get_by_role("toolbar", name="Folder commands").evaluate("e => e.scrollWidth > e.clientWidth + 1")
        self.record("folder", "the folder toolbar shows all its buttons", not hidden)
        for name in ("Show deleted", "Properties"):
            box = page.get_by_role("button", name=name).first.bounding_box()
            self.record("folder", f"{name} is on screen", box is not None and 0 <= box["x"] <= self.width - box["width"])
        page.get_by_text("ea.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        self.shot(page, "properties-file")
        # Alt+Left and Alt+Right move through the active tab's history and are kept from the browser, where Alt+Left is
        # Back and would leave the app (the engineering review's D-820): a cancelable keydown the app handles comes
        # back defaultPrevented
        kept = page.evaluate("""() => ["ArrowLeft", "ArrowRight"].map((key) => {
            const event = new KeyboardEvent("keydown", {key, altKey: true, cancelable: true, bubbles: true});
            window.dispatchEvent(event);
            return event.defaultPrevented;
        })""")
        self.record("folder", "Alt+Left and Alt+Right stay in the app (the browser's Back and Forward kept out)",
                    kept == [True, True], str(kept))

    def step_search(self, page):
        self.open_volume(page, "meta")
        box = page.get_by_placeholder("Filter; Enter searches")
        box.fill("txt")
        box.press("Enter")
        page.wait_for_timeout(1500)
        self.shot(page, "search")
        self.record("search", "searching finds the .txt files", page.get_by_text("Search results for").count() > 0)

    def step_export_dialog(self, page):
        self.open_volume(page, "meta")
        page.get_by_text("ea.txt", exact=True).first.click()
        page.get_by_role("button", name="Export").click()
        page.wait_for_timeout(800)
        self.shot(page, "export-dialog")
        self.record("export-dialog", "the export dialog opens", page.get_by_role("dialog").count() > 0)
        font = "el => getComputedStyle(el).fontFamily"
        mono = page.evaluate("getComputedStyle(document.querySelector('.mono')).fontFamily")
        path = page.get_by_role("dialog").locator("b", has_text="ea.txt").first
        self.record("export-dialog", "one file: its path is in the monospace font", path.evaluate(font) == mono)
        self.record("export-dialog", "the suggested folder is home, cdexp-export, the disk and a UTC stamp",
                    *self.stamped(self.suggested(page), "meta"))
        page.keyboard.press("Escape")
        page.get_by_text("slack.bin", exact=True).first.click(modifiers=["Meta" if sys.platform == "darwin" else "Control"])
        page.get_by_role("button", name="Export").click()
        page.wait_for_timeout(600)
        self.shot(page, "export-dialog-two")
        count = page.get_by_role("dialog").locator("b", has_text="2 items").first
        self.record("export-dialog", "two files: \"2 items\" is not in the monospace font",
                    count.count() > 0 and count.evaluate(font) != mono, count.evaluate(font) if count.count() else "missing")
        page.keyboard.press("Escape")
        # an analysis that exports: Check volume's folder, once a box that exports is ticked
        self.open_volume(page, "history")
        self.open_analyze(page)
        page.get_by_role("menuitem", name=re.compile("^Check volume")).first.click()
        page.wait_for_timeout(500)
        page.get_by_role("dialog").get_by_text(re.compile("^Export the clusters marked bad")).first.click()
        page.wait_for_timeout(300)
        self.shot(page, "analysis-folder")
        self.record("export-dialog", "an analysis's suggested folder is home, cdexp-export, the disk, the kind and a "
                    "UTC stamp", *self.stamped(self.suggested(page), "history", "badclus"))
        page.keyboard.press("Escape")

    @staticmethod
    def suggested(page) -> str:
        """The open dialog's suggested folder: its input that holds cdexp-export."""
        values = page.get_by_role("dialog").locator("input").evaluate_all("els => els.map(e => e.value)")
        return next((v for v in values if "cdexp-export" in v), "")

    @staticmethod
    def stamped(value: str, disk: str, what: str | None = None) -> tuple[bool, str]:
        """Whether a folder is stampedFolder's (format.ts): HOME, cdexp-export, then DISK[-WHAT]-YYYY-MM-DDTHH-MM-SSZ,
        with the home's own separator (backslashes on Windows) and a UTC time within two minutes of now."""
        from datetime import datetime, timezone

        home = str(Path.home())
        sep = "\\" if "\\" in home and "/" not in home else "/"
        name = "-".join(x for x in (re.sub(r"[^\w.-]+", "_", disk), what) if x)
        pattern = (re.escape(home.rstrip("/\\")) + re.escape(sep) + "cdexp-export" + re.escape(sep) + re.escape(name)
                   + r"-(\d{4}-\d\d-\d\dT\d\d)-(\d\d)-(\d\d)Z")
        match = re.fullmatch(pattern, value)
        if not match:
            return False, f"{value!r} is not {pattern}"
        when = datetime.strptime("{}:{}:{}".format(*match.groups()), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        off = abs((datetime.now(timezone.utc) - when).total_seconds())
        return off < 120, f"{value} ({off:.0f} s from now, UTC)"

    def step_analyses(self, page):
        self.open_volume(page, "history")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(500)
        self.shot(page, "analyze-menu")
        groups = ("Windows artifacts", "macOS", "Linux", "Any volume")      # submenus
        names = [(None, m.inner_text().strip()) for m in page.get_by_role("menuitem").all()
                 if m.is_enabled() and m.inner_text().strip() not in groups]
        page.keyboard.press("Escape")
        for group in groups:
            self.open_analyze(page)
            self.submenu(page, group)
            inner = page.get_by_role("menu").last
            names += [(group, m.inner_text().strip()) for m in inner.get_by_role("menuitem").all() if m.is_enabled()]
            page.keyboard.press("Escape")
            page.keyboard.press("Escape")
        for group, name in names:
            self.open_analyze(page)
            if group:
                self.submenu(page, group)
            page.get_by_role("menuitem", name=name).first.click()
            page.wait_for_timeout(700)
            self.shot(page, "dialog-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"))
            opened = page.get_by_role("dialog").count() > 0
            self.record("analyses", f"{name} opens its dialog", opened)
            if name.startswith("Event logs"):
                self.record("analyses", "Event logs offers carving chunks from free space (--free)",
                            page.get_by_text(re.compile(r"\(--free: reads all of it\)")).count() == 1)
            if name.startswith("Persistence"):
                self.record("analyses", "Persistence offers Apple's own jobs too (--all)",
                            page.get_by_text(re.compile(r"\(--all; hundreds")).count() == 1)
            if name.startswith("FSEvents"):
                self.record("analyses", "FSEvents offers each flag to filter by (--flag)",
                            all(page.get_by_role("checkbox", name=f).count() == 1 for f in (
                                "created", "removed", "renamed", "modified", "inode-metadata", "mode-or-owner",
                                "xattr-modified", "xattr-removed", "finder-info", "cloned", "mount-or-unmount")))
            if name.startswith("Check timestamps"):
                self.record("analyses", "Check timestamps offers the records check, which needs no log",
                            page.get_by_role("checkbox", name="records").count() == 1)
            if name.startswith("Compare mail"):
                self.record("analyses", "Compare mail asks for disk and volume B, and has none of diff's folder options",
                            # within the dialog, and the labels exactly: get_by_text matches any case anywhere
                            # on the page, so a tree item or an activity's line holding "disk b" or "volume b"
                            # at that moment made this fail now and then (2026-11-09, 2026-11-12)
                            page.get_by_role("dialog").get_by_text("Disk B", exact=True).count() == 1
                            and page.get_by_role("dialog").get_by_text("Volume B", exact=True).count() == 1
                            and page.get_by_label("Folder in A (--root-a)").count() == 0
                            and page.get_by_role("dialog").get_by_text(re.compile("matched by Message-ID")).count() == 1)
            elif name.startswith("Compare"):
                self.record("analyses", "Compare offers a folder on each side (--root-a, --root-b)",
                            page.get_by_label("Folder in A (--root-a)").count() == 1
                            and page.get_by_label("Folder in B (--root-b)").count() == 1)
                self.record("analyses", "Compare offers under, exclude, labels, deleted entries and contents",
                            page.get_by_label("Under (--under)").count() == 1
                            and page.get_by_label("Exclude (--exclude), one per line").count() == 1
                            and page.get_by_label("Name for A (--label-a)").count() == 1
                            and page.get_by_text(re.compile(r"\(--deleted\)")).count() == 1
                            and page.get_by_text(re.compile(r"\(--hash: reads those files\)")).count() == 1)
                # Its last options can be below the fold on a small window: scrolled to, they must be reachable.
                page.get_by_text(re.compile(r"\(--hash: reads those files\)")).first.scroll_into_view_if_needed()
                page.wait_for_timeout(300)
                self.shot(page, "dialog-compare-with-scrolled")
                self.record("analyses", "the Compare dialog's last options are reachable (scrolled into view)",
                            page.get_by_text(re.compile(r"\(--hash: reads those files\)")).first.is_visible()
                            and page.get_by_role("checkbox", name="moved").first.is_visible())
                self.record("analyses", "Compare offers leaving out the system's own changes (--noise exclude)",
                            page.get_by_text(re.compile(r"\(--noise exclude; counted in the summary\)")).count() == 1)
            cancel = page.get_by_role("button", name="Cancel")
            (cancel.first.click() if cancel.count() else page.keyboard.press("Escape"))
            page.wait_for_timeout(300)

    def step_results(self, page):
        self.open_volume(page, "history")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Timeline…").first.click()
        page.wait_for_timeout(500)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(6000)
        self.shot(page, "results")
        self.record("results", "the timeline's results open", page.get_by_text(re.compile(r"row\(s\)")).count() > 0)
        # Save as: the results and NAME.provenance.json beside them, whose SHA-256 and size are the results' own
        saved = []

        def keep(download):                 # a function: Playwright cannot hold a builtin method as a listener
            saved.append(download)

        page.on("download", keep)
        page.get_by_role("button", name=re.compile("^Save as ")).first.click()      # the timeline: bodyfile
        deadline = time.time() + 20
        while len(saved) < 2 and time.time() < deadline:
            page.wait_for_timeout(200)
        page.remove_listener("download", keep)
        files = {}
        for download in saved:
            path = self.out / "downloads" / f"{self.tag}-results-{download.suggested_filename}"
            path.parent.mkdir(exist_ok=True)
            download.save_as(path)
            files[download.suggested_filename] = path
        names = sorted(files)
        data = next((files[n] for n in names if not n.endswith(".provenance.json")), None)
        side = next((files[n] for n in names if n.endswith(".provenance.json")), None)
        found = json.loads(side.read_text(encoding="utf-8")) if side else {}
        self.record("results", "Save as saves the results and their provenance file", data is not None and
                    side is not None and side.name.endswith(data.name.split("-results-", 1)[1] + ".provenance.json")
                    and found.get("sha256") == hashlib.sha256(data.read_bytes()).hexdigest()
                    and found.get("size") == data.stat().st_size, f"{names}; {found.get('sha256')}")
        # A CSV saved with the button starts with UTF-8's BOM, for Excel, and its provenance hashes those bytes (the
        # engineering review's D-1001, the owner's choice); the Recycle Bin's results are CSV
        page.get_by_role("tab", name=re.compile(r"^history : 0")).first.click()     # the folder tab, not the results
        page.wait_for_timeout(500)
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Recycle Bin…").first.click()
        page.wait_for_timeout(500)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        save_csv = page.get_by_role("button", name="Save as CSV")
        deadline = time.time() + 60
        while time.time() < deadline and not save_csv.count():
            page.wait_for_timeout(250)
        csv_saved = []

        def keep_csv(download):
            csv_saved.append(download)

        page.on("download", keep_csv)
        if save_csv.count():
            save_csv.first.click()
        deadline = time.time() + 20
        while len(csv_saved) < 2 and time.time() < deadline:
            page.wait_for_timeout(200)
        page.remove_listener("download", keep_csv)
        csv_files = {}
        for download in csv_saved:
            path = self.out / "downloads" / f"{self.tag}-csv-{download.suggested_filename}"
            path.parent.mkdir(exist_ok=True)
            download.save_as(path)
            csv_files[download.suggested_filename] = path
        rows = next((p for n, p in csv_files.items() if not n.endswith(".provenance.json")), None)
        told = next((p for n, p in csv_files.items() if n.endswith(".provenance.json")), None)
        told = json.loads(told.read_text(encoding="utf-8")) if told else {}
        raw = rows.read_bytes() if rows else b""
        self.record("results", "a CSV saved with the button starts with a BOM, and its provenance hashes those bytes",
                    raw.startswith(b"\xef\xbb\xbf") and told.get("sha256") == hashlib.sha256(raw).hexdigest(),
                    f"{sorted(csv_files)}; starts {raw[:3]!r}")

    def step_unlocks(self, page):
        self.open_disk(page, "luks")
        unlock = page.get_by_role("button", name="Unlock…")
        if unlock.count():
            unlock.first.click()
            page.wait_for_timeout(700)
            self.shot(page, "unlock-luks")
            self.record("unlocks", "a local LUKS volume's dialog starts at its passphrase",
                        page.get_by_role("radio", name="Passphrase").is_checked())
            page.get_by_role("dialog").locator("input[type=password]").first.fill(LUKS_PASSPHRASE)
            page.get_by_role("dialog").get_by_role("button", name="Unlock", exact=True).click()
            page.wait_for_timeout(3000)
        self.record("unlocks", "LUKS unlocks", page.get_by_text(re.compile("LUKS \\(unlocked")).count() > 0)
        page.goto(self.url)
        page.wait_for_timeout(1500)
        self.open_disk(page, "sealed-7z")
        unlock = page.get_by_role("button", name="Unlock…")
        if unlock.count():
            unlock.first.click()
            page.wait_for_timeout(700)
            self.shot(page, "archive-password")
            page.get_by_role("dialog").get_by_role("textbox").first.fill(ARCHIVE_PASSWORD)
            page.get_by_role("dialog").get_by_role("button", name="Unlock", exact=True).click()
            page.wait_for_timeout(2500)
        self.record("unlocks", "the archive opens with its password", page.get_by_text("opened with the saved password").count() > 0)
        page.goto(self.url)
        page.wait_for_timeout(1500)
        self.open_disk(page, "locked-dmg")
        field = page.get_by_label("Image password")
        if field.count():
            self.shot(page, "image-locked")
            # a key file can be given too: an encrypted AFF4 container's certificate private key (D-823)
            self.record("unlocks", "a locked image offers a key file as well as a password",
                        page.get_by_role("button", name="Unlock with key file").count() > 0
                        and page.get_by_label("Key file").count() > 0)
            field.fill("wrong-guess")
            page.get_by_role("button", name="Unlock", exact=True).click()
            page.wait_for_timeout(1500)
            self.record("unlocks", "a wrong image password is refused", page.get_by_text("does not unlock this image").count() > 0)
            field.fill(self.image_password)
            page.get_by_role("button", name="Unlock", exact=True).click()
            page.wait_for_timeout(3000)
        self.shot(page, "image-unlocked")
        self.record("unlocks", "the encrypted DMG unlocks", page.get_by_text("encrypted (AES-256)").count() > 0)
        # A LUKS-encrypted qcow2 asks for the same image password, in the same place
        self.open_disk(page, "luks-qcow")
        field = page.get_by_label("Image password")
        # asked at the first size; the password it saved opens it at the next (the server and its keys are shared)
        self.record("unlocks", "a LUKS qcow2 asks for its image password (or opens with the one saved earlier in this "
                               "sweep)", (field.count() > 0 and page.get_by_text(re.compile("encrypted qcow2 image")).count() > 0)
                    or (self.size_index > 0 and page.get_by_text(re.compile("LUKS-encrypted")).count() > 0))
        if field.count():
            self.shot(page, "qcow-locked")
            field.fill(self.qcow_password)
            page.get_by_role("button", name="Unlock", exact=True).click()
            try:            # the LUKS key derivation takes seconds, by design
                page.get_by_text(re.compile("LUKS-encrypted")).first.wait_for(timeout=60000)
            except Exception:
                pass
        self.shot(page, "qcow-unlocked")
        self.record("unlocks", "the LUKS qcow2 unlocks", page.get_by_text(re.compile("LUKS-encrypted")).count() > 0)

    def step_zfs_unlock(self, page):
        """A dataset with ZFS native encryption: the Unlock dialog names it ZFS (it said LUKS: the docs read-through of
        2026-12-12) and offers no Azure Key Vault, which is Azure Disk Encryption's, never ZFS's."""
        self.open_disk(page, "zfs-enc")
        self.record("zfs-unlock", "the locked datasets are listed as ZFS, locked, none as LUKS",
                    page.get_by_text("ZFS, locked").count() > 0 and page.get_by_text("LUKS, locked").count() == 0)
        unlock = page.get_by_role("button", name="Unlock…")
        if not unlock.count():
            self.record("zfs-unlock", "a locked ZFS dataset offers Unlock…", False)
            return
        unlock.first.click()
        page.wait_for_timeout(700)
        self.shot(page, "unlock-zfs")
        dialog = page.get_by_role("dialog")
        self.record("zfs-unlock", "the Unlock dialog names ZFS, not LUKS",
                    dialog.get_by_text("Unlock ZFS volume").count() > 0 and dialog.get_by_text("LUKS").count() == 0)
        self.record("zfs-unlock", "it offers a passphrase and a key file, and no Azure Key Vault",
                    dialog.get_by_role("radio", name="Passphrase").is_checked()
                    and dialog.get_by_role("radio", name="Key file").count() == 1
                    and dialog.get_by_role("radio", name=re.compile("Key Vault")).count() == 0)
        dialog.get_by_role("button", name="Cancel").click()
        page.wait_for_timeout(500)

    def step_zfs_history(self, page):
        """Any volume > ZFS pool history opens on a ZFS dataset (the menu item added 2026-12-12; on the NTFS volume the
        analyses step uses it is disabled, as the server refuses it there)."""
        self.open_disk(page, "zfs-enc")
        build = page.get_by_role("button", name="Build index")
        if build.count():                       # the dataset tank9 (0:zfs54), the pool partition's Open being disabled
            build.first.click()
            page.wait_for_timeout(4000)
        page.get_by_role("button", name="Open", exact=True).nth(1).click()
        page.wait_for_timeout(1500)
        self.shot(page, "zfs-dataset")
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        item = page.get_by_role("menuitem", name="ZFS pool history…")
        enabled = item.count() > 0 and item.first.is_enabled()
        self.record("zfs-history", "ZFS pool history is offered on a ZFS dataset", enabled)
        if enabled:
            item.first.click()
            page.wait_for_timeout(700)
            self.shot(page, "dialog-zfs-pool-history")
            self.record("zfs-history", "ZFS pool history opens its dialog", page.get_by_role("dialog").count() > 0)
            page.keyboard.press("Escape")
        else:
            page.keyboard.press("Escape")
            page.keyboard.press("Escape")

    def step_mft_search(self, page):
        """MFT records on a volume that does not open: the tree's Analyze menu offers it there, and only what needs no
        index and no file system (the menu was disabled as a whole until 2026-12-24)."""
        self.open_disk(page, "mft-lost")
        disk = page.get_by_role("treeitem", name="mft-lost", exact=True).first
        disk.focus()
        page.keyboard.press("ArrowRight")
        volume = page.get_by_role("treeitem", name=re.compile("^Volume 0"))
        volume.first.wait_for(timeout=8000)
        volume.first.click(button="right")
        page.wait_for_timeout(400)
        page.get_by_role("menuitem", name="Analyze").first.click()
        page.wait_for_timeout(500)
        journal = page.get_by_role("menuitem", name="Change journal…").first
        self.submenu(page, "Any volume")
        item = page.get_by_role("menuitem", name="MFT records…").first
        self.shot(page, "mft-search-menu")
        self.record("mft_search", "a volume that does not open offers MFT records, and no analysis that needs an index",
                    item.is_enabled() and not journal.is_enabled()
                    and not page.get_by_role("menuitem", name="SQLite records…").first.is_enabled())
        item.click()
        dialog = page.get_by_role("dialog")
        dialog.first.wait_for(timeout=8000)
        self.shot(page, "mft-search-dialog")
        self.record("mft_search", "its dialog says that the whole volume is read", "reads the whole volume" in dialog.first.inner_text(),
                    dialog.first.inner_text()[:300])
        dialog.first.get_by_role("button", name=re.compile("^(Run|Start|Analyze)")).first.click()
        note = page.get_by_text(re.compile("reach the root folder"))
        note.first.wait_for(timeout=30000)
        self.shot(page, "mft-search-results")
        self.record("mft_search", "the records found are listed, with how many paths reach the root", note.count() > 0)

    def step_apfs_unlock(self, page):
        self.open_disk(page, "mac")
        if page.get_by_text("unlocked with the saved password").count():   # by an earlier window size's run
            self.shot(page, "apfs-already-unlocked")
            self.record("apfs-unlock", "the volume stays unlocked with the saved password", True)
            return
        self.shot(page, "apfs-locked")
        self.record("apfs-unlock", "the encrypted APFS volume shows as locked, with its hint",
                    page.get_by_text("FileVault, locked").count() > 0 and page.get_by_text("test hint").count() > 0)
        page.get_by_role("button", name="Unlock…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "apfs-dialog")
        dialog = page.get_by_role("dialog")
        self.record("apfs-unlock", "its dialog asks for a password or recovery key, nothing else",
                    dialog.get_by_text("Unlock APFS volume").count() > 0 and dialog.get_by_role("radio").count() == 0)
        dialog.locator("input[type=password]").first.fill("wrong-guess")
        dialog.get_by_role("button", name="Unlock", exact=True).click()
        page.wait_for_timeout(1500)
        self.record("apfs-unlock", "a wrong password is refused", dialog.get_by_text("does not unlock").count() > 0)
        dialog.locator("input[type=password]").first.fill(self.apfs_password)
        dialog.get_by_role("button", name="Unlock", exact=True).click()
        page.wait_for_timeout(2500)
        self.shot(page, "apfs-unlocked")
        self.record("apfs-unlock", "the volume unlocks and opens", page.get_by_text("unlocked with the saved password").count() > 0)
        # The saved password outlives the page: checked here, in each sweep (it was checked only when a second
        # window size's run found the first one's state; each size is a sweep of its own since ci.py runs them at once)
        page.goto(self.url)
        page.wait_for_timeout(1500)
        self.open_disk(page, "mac")
        self.shot(page, "apfs-still-unlocked")
        self.record("apfs-unlock", "the volume stays unlocked with the saved password",
                    page.get_by_text("unlocked with the saved password").count() > 0)

    def step_linux_xattrs(self, page):
        """A program's capability, an ACL in words, and a file with more attributes than Properties lists."""
        self.open_volume(page, "linux-xattrs")
        at = ""
        for folder, name, said in (("bin", "tool", "cap_setuid,cap_net_raw=ep"), ("etc", "acl.txt", "user:1000:rw-"),
                                   ("etc", "long.txt", "301 (the first 50 here")):
            if folder != at:
                if at:
                    page.keyboard.press("Backspace")
                    page.wait_for_timeout(1000)
                page.get_by_text(folder, exact=True).first.dblclick()
                page.wait_for_timeout(1200)
                at = folder
            page.get_by_text(name, exact=True).first.click()
            page.wait_for_timeout(1000)
            page.get_by_text("Extended attributes", exact=True).first.scroll_into_view_if_needed()
            page.wait_for_timeout(300)
            self.shot(page, f"linux-xattrs-{name.partition('.')[0]}")
            self.record("linux-xattrs", f"Properties of {name} says {said}", page.get_by_text(said).count() > 0)
        page.get_by_role("combobox", name="Search filter").first.click()
        page.get_by_role("option", name="acl", exact=True).click()
        page.wait_for_timeout(1500)
        self.shot(page, "linux-xattrs-search")
        self.record("linux-xattrs", "a search says what it looked at", page.get_by_text("entries looked at, 2 with").count() > 0)

    def step_mac_xattrs(self, page):
        self.open_volume(page, "mac-xattrs")
        self.shot(page, "mac-folder")
        self.record("mac-xattrs", "the root's own attributes are named as extended attributes",
                    page.get_by_text("This folder itself has 2 extended attributes").count() > 0)
        page.get_by_text("dl.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        self.shot(page, "mac-properties")
        self.record("mac-xattrs", "Properties shows the POSIX mode, not Windows attributes",
                    page.get_by_text("-rw-r--r-- (0644)").count() > 0 and page.get_by_text("system, archive").count() == 0)
        page.get_by_text("Extended attributes", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "mac-properties-xattrs")
        self.record("mac-xattrs", "Properties lists a download's extended attributes",
                    page.get_by_text("Extended attributes", exact=True).count() > 0
                    and page.get_by_text(":com.apple.quarantine").count() > 0
                    and page.get_by_text(":com.apple.metadata:kMDItemWhereFroms").count() > 0)
        box = page.get_by_placeholder("Filter; Enter searches")
        box.fill("*quarantine*")
        box.press("Enter")
        page.wait_for_timeout(1500)
        self.shot(page, "mac-search")
        self.record("mac-xattrs", "a search finds the attribute by its name",
                    page.get_by_text("Search results for").count() > 0 and page.get_by_text("com.apple.quarantine").count() > 0)

    def step_mac_times(self, page):
        self.open_disk(page, "mac-times")
        page.locator("tr", has_text="0:apfs0").get_by_role("button", name="Open").click()   # not the container's
        page.wait_for_timeout(1500)
        page.get_by_text("t-fakebirth", exact=True).first.click()
        page.wait_for_timeout(800)
        page.get_by_text("Added to folder", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "apfs-times-properties")
        self.record("mac-times", "Properties shows when a file was added to its folder",
                    page.get_by_text("Added to folder", exact=True).count() > 0)
        self.record("mac-times", "a forged creation time is flagged against it",
                    page.get_by_text(re.compile("well before the file was added to this folder")).count() > 0)
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check timestamps…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "apfs-check-times-dialog")
        self.record("mac-times", "Check timestamps on APFS explains itself, without NTFS's options",
                    page.get_by_text(re.compile("when it was added to its folder")).count() > 0
                    and page.get_by_text("Checks (--only)").count() == 0)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "apfs-check-times-results")
        self.record("mac-times", "Check timestamps finds the three forged files",
                    page.get_by_text(re.compile(r"\b3 row\(s\)")).count() > 0
                    and all(page.get_by_text(n, exact=False).count() > 0 for n in ("t-fakeall", "t-fakebirth", "t-touch")))

    def step_unread_dirs(self, page):
        """A directory the index could not read (a remote read that kept failing) says so instead of looking empty.
        Staged in the sweep's own copy of the exFAT index: a directory of it recorded as unreadable, then removed."""
        import sqlite3

        _, root = self.api("GET", "/api/disks/exfat/volumes/0/ls?path=/")
        folder = next((r for r in root if r["kind"] == "dir" and not r["deleted"]), None)
        if folder is None:
            self.record("unread-dirs", "the exFAT fixture has a folder", False)
            return
        databases = [p for p in Path(self.env["CDEXP_CACHE"]).rglob("index-*.sqlite")
                     if sqlite3.connect(p).execute("SELECT value FROM meta WHERE key = 'fs_type'").fetchone() == ("exfat",)]
        gap = json.dumps({folder["path"]: "RemoteError: example.invalid did not answer in time"})
        for path in databases:
            with sqlite3.connect(path) as db:
                db.execute("INSERT OR REPLACE INTO meta VALUES ('unreadable_paths', ?)", (gap,))
        try:
            self.open_volume(page, "exfat")
            page.get_by_text(folder["name"], exact=True).first.dblclick()
            page.wait_for_timeout(1200)
            self.shot(page, "unread-directory")
            self.record("unread-dirs", "a folder the index could not read warns that its contents are missing, not "
                        "absent", page.get_by_text(re.compile("could not be read when the index was built")).count() > 0
                        and page.get_by_text(re.compile("missing from the index, not absent")).count() > 0)
        finally:
            for path in databases:
                with sqlite3.connect(path) as db:
                    db.execute("DELETE FROM meta WHERE key = 'unreadable_paths'")

    def step_source_changed(self, page):
        """An image that changes while it is open is told of beside its folders and on its overview, and one that did not is not."""
        image = self.work / "img" / "changing.img"
        shutil.copy(self.work / "img" / "ntfs-meta.img", image)
        said = page.get_by_text(re.compile("The source of this disk changed after it was opened"))
        self.api("POST", "/api/disks", {"name": "changing", "url": str(image)})
        try:
            self.api("POST", "/api/disks/changing/volumes/0/index", {})
            self.wait_jobs("index")
            page.reload()
            self.open_volume(page, "changing")
            page.wait_for_timeout(2000)
            self.record("source-changed", "an image that did not change has no warning", said.count() == 0)
            with open(image, "ab") as f:
                f.write(bytes(512))
            page.get_by_text("ea.txt", exact=True).first.click()
            page.wait_for_timeout(2500)
            self.shot(page, "source-changed")
            self.record("source-changed", "a folder says that the image changed", said.count() == 1 and said.first.is_visible())
            self.open_disk(page, "changing")
            page.wait_for_timeout(2000)
            self.record("source-changed", "so does the disk's overview", said.count() == 1 and said.first.is_visible())
            self.open_volume(page, "meta")
            page.wait_for_timeout(2000)
            self.record("source-changed", "another disk has no such warning", said.count() == 0)
        finally:
            self.api("DELETE", "/api/disks/changing")

    def step_exfat_times(self, page):
        self.open_volume(page, "exfat")
        page.get_by_text("known.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        page.get_by_text("Accessed", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "exfat-utc-offsets")
        self.record("exfat-times", "Properties names the file's type from its contents",
                    page.get_by_text("File type", exact=True).count() > 0 and page.get_by_text("text", exact=True).count() > 0)
        self.record("exfat-times", "Properties shows each exFAT time's local time at the offset it was written at",
                    page.get_by_text(re.compile(r"Local .*-04:00 \(recorded by the volume\)")).count() > 0
                    and page.get_by_text(re.compile(r"Local .*\+04:00 \(recorded by the volume\)")).count() > 0)
        self.record("exfat-times", "a time recorded without an offset has no UTC without a zone, and says so",
                    page.get_by_text(re.compile("UTC unknown")).count() > 0)
        self.record("exfat-times", "the reference is named as the directory entry's offset, not an inode",
                    page.get_by_text("Directory entry (byte offset)", exact=True).count() > 0)
        flags = page.locator(".prop .time-flag")        # its accessed time, by the offsets, is before its created one
        self.record("exfat-times", "a time before the created one is flagged with an icon named Warning",
                    0 < flags.count() == flags.get_by_role("img", name="Warning", exact=True).count())
        note = page.get_by_text(re.compile(r"\(recorded by the volume\)")).first
        self.record("exfat-times", "the offset note fits the pane (wrapped, not cut off)",
                    note.evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
        page.get_by_role("combobox", name="Search filter (find --with)").click()
        page.get_by_role("option", name="mixed-utc-offsets").click()
        page.wait_for_timeout(1500)
        self.shot(page, "exfat-mixed-offsets")
        self.record("exfat-times", "with mixed-utc-offsets finds the entry written by two devices",
                    page.get_by_text("Search results for").count() > 0
                    and page.get_by_role("row", name=re.compile("known.txt")).count() > 0
                    and page.get_by_role("row", name=re.compile("frag-a.bin")).count() == 0)

    def step_zone_control(self, page):
        """Properties' Set zone…: known.txt has a time recorded with no offset, so its UTC is unknown until a zone is
        set; setting one for this session gives it, and clearing it takes it away again."""
        self.open_volume(page, "fat-win")       # FAT: the writer's local times, never headed UTC with no zone known
        heads = [h.inner_text().strip() for h in page.get_by_role("columnheader").all()]
        self.record("zone-control", "a FAT listing's times are headed local while no zone is known",
                    "Modified (local)" in heads and "Created (local)" in heads and not any("UTC" in h for h in heads))
        self.shot(page, "zone-control-fat-list")
        self.open_volume(page, "exfat")
        page.get_by_text("known.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        head = page.get_by_role("columnheader", name=re.compile("^(Modified|Created)"))
        mixed_before = sum("(UTC or local)" in h.inner_text() for h in head.all())
        self.record("zone-control", "an exFAT listing with a time recorded without an offset says so in its heading",
                    mixed_before > 0 and page.get_by_role("row", name=re.compile(r"known\.txt.* local")).count() > 0)
        unknown_before = page.get_by_text(re.compile("UTC unknown")).count()
        page.get_by_role("button", name="Set zone…").click()
        page.wait_for_timeout(300)
        page.get_by_label("Zone (cdexp zone ZONE)").fill("America/New_York")
        page.get_by_text("Remember it (otherwise this session only)").click()      # this session only
        self.shot(page, "zone-control-editor")
        page.get_by_role("button", name="Set", exact=True).click()
        page.wait_for_timeout(1500)
        self.shot(page, "zone-control-set")
        self.record("zone-control", "Set zone… sets the zone of record from Properties, and the Zone line names it",
                    page.get_by_text(re.compile(r"America/New_York \(")).count() > 0)
        self.record("zone-control", "the listing's times are all UTC once a zone is set",
                    all("(UTC)" in h.inner_text() for h in head.all()))
        self.record("zone-control", "a time with no recorded offset gets its UTC once a zone is set",
                    unknown_before > 0 and page.get_by_text(re.compile("UTC unknown")).count() < unknown_before)
        page.get_by_role("button", name="Set zone…").click()
        page.wait_for_timeout(300)
        page.get_by_role("button", name="Clear the examiner's zone").click()
        page.wait_for_timeout(1500)
        self.record("zone-control", "and the listing's heading back",
                    sum("(UTC or local)" in h.inner_text() for h in head.all()) == mixed_before)
        self.record("zone-control", "clearing the examiner's zone puts the times back",
                    page.get_by_text(re.compile("UTC unknown")).count() == unknown_before
                    and page.get_by_text(re.compile(r"America/New_York \(")).count() == 0)

    def step_accessibility(self, page):
        """What the accessibility audit of 2026-12-22 found and fixed (ACCESSIBILITY.md): without a mouse, zoomed in,
        in a contrast theme, and what a screen reader is told of the file list."""
        self.open_volume(page, "fat-win")               # it holds deleted entries
        faint = """() => { const lum = c => { const v = c.match(/[\\d.]+/g).slice(0, 3).map(n => n / 255)
              .map(n => n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4);
              return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
            const back = lum(getComputedStyle(document.querySelector(".editor")).backgroundColor);
            const all = [...document.querySelectorAll(".grid-row.deleted .name-text")].map(e => lum(getComputedStyle(e).color));
            return all.length ? Math.min(...all.map(l => (Math.max(l, back) + 0.05) / (Math.min(l, back) + 0.05))) : 0; }"""
        for scheme in ("light", "dark"):
            page.emulate_media(color_scheme=scheme)
            page.wait_for_timeout(200)
            ratio = page.evaluate(faint)
            self.record("accessibility", f"a deleted entry's name is readable ({scheme})", ratio >= 4.5, f"{ratio:.2f}:1")
        page.emulate_media(color_scheme="light")
        self.open_volume(page, "meta")
        grid = page.get_by_role("grid").first
        grid.focus()
        spoken = """g => { const row = document.getElementById(g.getAttribute("aria-activedescendant"));
            return row && g.contains(row) && row.classList.contains("focused") ? row.getAttribute("aria-rowindex") : null; }"""
        rows = []
        for _ in range(3):
            page.keyboard.press("ArrowDown")
            rows.append(grid.evaluate(spoken))
        self.record("accessibility", "the arrow keys name each row they reach to a screen reader",
                    None not in rows and len(set(rows)) == 3, str(rows))
        head = page.get_by_role("columnheader").first
        before, tabs = head.get_attribute("aria-sort"), page.get_by_role("tab").count()
        head.get_by_role("button").focus()
        page.keyboard.press("Enter")
        page.wait_for_timeout(300)
        self.record("accessibility", "Enter on a column's heading sorts, and opens nothing",
                    head.get_attribute("aria-sort") != before and page.get_by_role("tab").count() == tabs
                    and not page.get_by_role("dialog").count(), str(head.get_attribute("aria-sort")))
        both = """g => { const f = g.querySelector(".focused"), s = [...g.querySelectorAll(".selected")];
            return [f ? f.querySelector(".name-text").textContent : null, s.map(e => e.querySelector(".name-text").textContent)]; }"""
        now, chosen = grid.evaluate(both)
        self.record("accessibility", "after sorting, the current row is still the selected file", [now] == chosen, f"{now} {chosen}")
        grid.focus()
        away = "ArrowUp" if int(grid.evaluate(spoken)) > 5 else "ArrowDown"
        for key in (f"Control+{away}", f"Control+{away}", "Space"):
            page.keyboard.press(key)
        now, two = grid.evaluate(both)
        self.record("accessibility", "Ctrl with the arrows, then Space, adds a separate file to the selection",
                    len(two) == 2 and now in two and chosen[0] in two and now != chosen[0], f"{now} {two}")
        page.keyboard.press("Space")
        self.record("accessibility", "Space again takes it out", grid.evaluate(both)[1] == chosen)
        head.get_by_role("button").focus()
        width = head.bounding_box()["width"]
        page.keyboard.press("Shift+ArrowRight")
        self.record("accessibility", "Shift+Right widens a column", head.bounding_box()["width"] > width)
        divider = page.get_by_role("separator", name="Explorer width")
        value = int(divider.get_attribute("aria-valuenow"))
        divider.focus()
        page.keyboard.press("ArrowLeft")
        self.record("accessibility", "the arrow keys move a pane's divider", int(divider.get_attribute("aria-valuenow")) < value)
        page.emulate_media(forced_colors="active")
        page.wait_for_timeout(200)
        marked = page.evaluate("""() => { const at = q => getComputedStyle(document.querySelector(q));
            return at(".grid-row.focused").outlineStyle !== "none"
                && at(".grid-row.selected").backgroundColor !== at(".grid-row:not(.selected)").backgroundColor; }""")
        self.record("accessibility", "a contrast theme shows the selected and the current row", marked)
        self.shot(page, "accessibility-contrast-theme")
        page.emulate_media(forced_colors="none")
        shown = """() => { const e = document.activeElement, l = document.querySelector("[role=tablist]");
            const owned = l.getAttribute("aria-owns").split(" "), all = [...document.querySelectorAll("[role=tab]")];
            const panels = [...document.querySelectorAll("[role=tabpanel]:not([hidden])")];
            return {tab: e.getAttribute("role") === "tab" && e.getAttribute("aria-selected") === "true" ? e.id : null,
                    listed: owned.join() === all.map(t => t.id).join() && !l.children.length,
                    stops: all.filter(t => t.tabIndex === 0).length, count: all.length,
                    panel: panels.length === 1 && panels[0].getAttribute("aria-labelledby") === e.id}; }"""
        page.locator("[role=tab][aria-selected=true]").focus()
        first = page.evaluate(shown)
        page.keyboard.press("ArrowLeft")
        page.wait_for_timeout(200)
        left = page.evaluate(shown)
        self.record("accessibility", "the tab list holds the tabs alone, and one is a Tab stop",
                    first["listed"] and first["stops"] == 1 and first["count"] > 1 and first["panel"], str(first))
        self.record("accessibility", "the arrow keys switch tabs", left["tab"] not in (None, first["tab"]) and left["panel"], str(left))
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(200)
        page.keyboard.press("Delete")
        page.wait_for_timeout(200)
        closed = page.evaluate(shown)
        self.record("accessibility", "Delete closes a tab, and the focus goes to the one shown",
                    closed["count"] == first["count"] - 1 and closed["tab"] not in (None, first["tab"]), str(closed))
        self.open_volume(page, "meta")
        grid = page.locator("[role=tabpanel]:not([hidden]) [role=grid]")
        page.set_viewport_size({"width": self.width // 2, "height": self.height // 2})      # as a page zoomed to 200%
        page.wait_for_timeout(400)
        grid.scroll_into_view_if_needed()
        box = grid.bounding_box()
        self.record("accessibility", "at 200% zoom the file list is there and can be scrolled to",
                    box["width"] >= 150 and box["height"] >= 100 and box["y"] < self.height // 2, str(box))
        self.shot(page, "accessibility-zoom")
        page.set_viewport_size({"width": self.width, "height": self.height})
        page.wait_for_timeout(400)
        self._contrast_theme(page)

    def _contrast_theme(self, page):
        """What a contrast theme must still show, by the pixels that change between two pictures of the same place: a
        mark or a focus that is there, but in a colour too like the one under it, counts as missing."""
        # how many pixels differ by 3:1 or more (WCAG 1.4.11) between the two
        differ = """async shots => { const [a, b] = await Promise.all(shots.map(async s => {
                const png = new Blob([Uint8Array.from(atob(s), c => c.charCodeAt(0))], {type: "image/png"});
                const image = await createImageBitmap(png);
                const c = new OffscreenCanvas(image.width, image.height).getContext("2d");
                c.drawImage(image, 0, 0);
                return c.getImageData(0, 0, image.width, image.height).data; }));
            const lum = (d, i) => { const v = [d[i], d[i + 1], d[i + 2]].map(n => n / 255)
                  .map(n => n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4);
                return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
            let n = 0;
            for (let i = 0; i < a.length; i += 4) {
                const x = lum(a, i), y = lum(b, i);
                if ((Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05) >= 3) n++; }
            return n; }"""

        def changed(target, before, after) -> tuple[int, float, float]:
            """The pixels that change over `target`, and its width and height as far as its scrolled pane shows it."""
            x, y, w, h = target.evaluate("""e => { const r = e.getBoundingClientRect(), pane = e.closest(".grid, .tree-scroll");
                const p = pane ? pane.getBoundingClientRect() : {left: 0, right: innerWidth};
                const x = Math.max(r.left, p.left), right = Math.min(r.right, p.right);
                return [x, r.top, right - x, r.height]; }""")
            clip = {"x": max(0, x - 3), "y": max(0, y - 3), "width": w + 6, "height": h + 6}    # a ring outside it too
            shots = []
            for act in (before, after):
                act()
                page.wait_for_timeout(450)          # the colours fade in and out
                shots.append(base64.b64encode(page.screenshot(clip=clip)).decode())
            return page.evaluate(differ, shots), w, h

        def without(target, change: str, restore: str):
            """What of `target` shows by a mark that `change` takes off and `restore` puts back."""
            target = target.element_handle()        # the element itself: its locator may name it by that mark
            return changed(target, lambda: target.evaluate(change), lambda: target.evaluate(restore))

        def away():
            page.mouse.move(self.width - 5, self.height - 5)

        def focus_shows(target) -> tuple[bool, str]:
            def focus():                            # as the keyboard does it, or no ring is drawn
                target.focus()
                page.keyboard.press("Tab")
                page.keyboard.press("Shift+Tab")
            focus()                                 # which can scroll it into view: before it is measured
            n, w, h = changed(target, lambda: page.evaluate("document.activeElement.blur()"), focus)
            there = target.evaluate("e => e === document.activeElement")
            return there and n >= 2 * (w + h), f"{n} pixels of {w:.0f}x{h:.0f}, focused {there}"

        def mark_shows(target, change: str, restore: str) -> tuple[bool, str]:
            away()
            page.evaluate("document.activeElement.blur()")
            n, w, h = without(target, change, restore)
            return n >= 2 * min(w, h), f"{n} pixels of {w:.0f}x{h:.0f}"

        unclass, reclass = "e => e.classList.remove('active')", "e => e.classList.add('active')"
        shown = page.locator("[role=tabpanel]:not([hidden])")
        for scheme in ("dark", "light"):
            page.emulate_media(color_scheme=scheme, forced_colors="active")
            theme = f"a {scheme} contrast theme"
            faint = []
            for name in ("Show deleted", "Properties"):
                button = shown.get_by_role("button", name=name, exact=True)
                was = button.get_attribute("aria-pressed")
                if was != "true":
                    button.click()
                icon = button.locator(".fui-Button__icon")
                for how, put in (("", away), (" under the pointer", button.hover)):
                    put()
                    n, _, _ = without(icon, "e => { e.style.visibility = 'hidden'; }", "e => { e.style.visibility = ''; }")
                    if n < 30:
                        faint.append(f"{name}{how}: {n} pixels")
                if was != "true":
                    button.click()
            away()
            self.record("accessibility", f"{theme} shows the icon of a pressed button", not faint, str(faint))
            view = page.locator(".activitybar .active")
            self.record("accessibility", f"{theme} shows the focus on the open view's button", *focus_shows(view))
            self.record("accessibility", f"{theme} marks the open view's button", *mark_shows(view, unclass, reclass))
            tab = page.locator(".tab.active")
            self.record("accessibility", f"{theme} shows the focus on the open tab",
                        *focus_shows(tab.locator(".tab-button")))
            self.record("accessibility", f"{theme} marks the open tab", *mark_shows(tab, unclass, reclass))
            page.get_by_role("tab", name="meta", exact=True).first.click()      # its overview: the open item is the disk
            page.wait_for_timeout(500)
            self.record("accessibility", f"{theme} marks the open disk in the tree",
                        *mark_shows(page.locator(".tree-active > .fui-TreeItemLayout"),
                                    "e => e.parentElement.classList.remove('tree-active')",
                                    "e => e.parentElement.classList.add('tree-active')"))
            page.get_by_role("tab", name="meta : 0", exact=True).last.click()
            page.wait_for_timeout(500)
            rows = shown.locator(".grid-row:not(.selected):not(.focused)")
            away()
            n, w, _ = changed(rows.nth(2), away, rows.nth(2).hover)
            self.record("accessibility", f"{theme} shows the row under the pointer", n >= w, f"{n} pixels of {w:.0f} wide")
            shown.locator(".grid-row").nth(1).click()
            shown.locator(".grid-row").nth(2).click(modifiers=["Shift"])
            away()
            n, w, _ = without(shown.locator(".grid-row.selected.focused"), "e => e.classList.remove('focused')",
                              "e => e.classList.add('focused')")
            self.record("accessibility", f"{theme} shows the current row among selected ones", n >= 2 * w,
                        f"{n} pixels of {w:.0f} wide")
            self.shot(page, f"accessibility-contrast-{scheme}")

        def half_done(route):                       # a running job, 40% done: none here runs long enough to look at
            reply = route.fetch()
            jobs = reply.json()
            route.fulfill(response=reply, json=[{**jobs[0], "id": "sweep", "title": "Half done", "status": "running",
                                                 "progress": 0.4, "message": "", "result": None, "output": None,
                                                 "finished": None}, *jobs])

        page.route(re.compile(r"/api/jobs$"), half_done)
        track = page.locator(".activities").get_by_role("progressbar", name="Half done progress")
        track.wait_for(timeout=10_000)
        track.scroll_into_view_if_needed()
        for scheme in ("dark", "light"):
            page.emulate_media(color_scheme=scheme, forced_colors="active")
            bar = track.locator(".fui-ProgressBar__bar")
            bar.evaluate("e => { e.style.transition = 'none'; }")
            n, w, _ = changed(track, lambda: bar.evaluate("e => { e.style.width = '0%'; }"),
                              lambda: bar.evaluate("e => { e.style.width = '100%'; }"))
            bar.evaluate("e => { e.style.width = '40%'; }")
            self.record("accessibility", f"a {scheme} contrast theme shows how far a job is", n >= 2 * w,
                        f"{n} pixels of {w:.0f} wide")
            self.shot(page, f"accessibility-contrast-job-{scheme}")
        page.unroute_all(behavior="wait")       # an answer on its way when its route goes is an error

        page.set_viewport_size({"width": 700, "height": 700})           # one pane at a time, with buttons for them
        page.wait_for_timeout(400)
        panes = page.get_by_role("navigation", name="Panes")
        panes.get_by_role("button", name="Explorer").click()
        for scheme in ("dark", "light"):
            page.emulate_media(color_scheme=scheme, forced_colors="active")
            theme = f"a {scheme} contrast theme, narrow,"
            current = panes.locator("[aria-current]")
            self.record("accessibility", f"{theme} shows the focus on the current pane's button", *focus_shows(current))
            self.record("accessibility", f"{theme} marks the current pane's button",
                        *mark_shows(current, "e => e.removeAttribute('aria-current')",
                                    "e => e.setAttribute('aria-current', 'true')"))
            self.record("accessibility", f"{theme} shows the focus on the open view's button", *focus_shows(view))
            self.record("accessibility", f"{theme} marks the open view's button", *mark_shows(view, unclass, reclass))
            self.shot(page, f"accessibility-contrast-narrow-{scheme}")
        page.emulate_media(color_scheme="light", forced_colors="none")

    def step_text_spacing(self, page):
        """Wider text spacing (WCAG 1.4.12) cuts off no heading and no value of the file list but a name or a path."""
        cut = """g => { const wide = e => { const r = document.createRange(); r.selectNodeContents(e);
              const s = getComputedStyle(e);
              return r.getBoundingClientRect().width - (e.clientWidth - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight)); };
            const heads = [...g.querySelectorAll(".grid-hcell")];
            return heads.flatMap((h, i) => i === 0 ? [] : [h, ...[...g.querySelectorAll(".grid-row")].map(r => r.children[i])]
                .filter(e => wide(e) > 0.5).map(e => h.textContent + ": " + e.textContent)).slice(0, 6); }"""
        spacing = ("* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }"
                   " p { margin-bottom: 2em !important; }")
        # UTC with symbolic links, deleted entries in the writer's local time, and both clocks in one column
        for disk in ("xfs-log", "fat-win", "exfat"):
            self.open_volume(page, disk)
            style = page.add_style_tag(content=spacing)
            page.wait_for_timeout(300)
            grid = page.locator("[role=tabpanel]:not([hidden]) [role=grid]")
            found = grid.evaluate(cut)
            grid.evaluate("g => { g.scrollLeft = 340; }")       # past the names, to look at the dates
            self.record("text_spacing", f"{disk}: dates, sizes and kinds are whole under wider spacing", not found, str(found))
            self.shot(page, f"text-spacing-{disk}")
            style.evaluate("e => e.remove()")

    def step_reflow(self, page):
        """One pane at a time in a narrow window (WCAG 1.4.10): 320 pixels wide, as a 1280-pixel window zoomed to 400%.
        Only the file list and tables may scroll sideways."""
        page.set_viewport_size({"width": 320, "height": 640})
        page.wait_for_timeout(400)
        panes = page.get_by_role("navigation", name="Panes")
        # what is shown of each pane, and every control that reaches past the window outside a list or a table
        seen = """() => ({shown: [".sidebar", ".editor", ".properties", ".activities"]
                          .filter(q => [...document.querySelectorAll(q)].some(e => e.getClientRects().length)),
            current: [...document.querySelectorAll(".panebar [aria-current]")].map(b => b.textContent),
            wide: document.documentElement.scrollWidth, inner: innerWidth,
            cut: [...document.querySelectorAll("button, input, [role=tab], [role=combobox], h2, dd, .prop .value")]
                .filter(e => !e.closest(".grid, table"))
                .filter(e => { const r = e.getBoundingClientRect(); return r.width && (r.right > innerWidth + 1 || r.left < -1); })
                .map(e => (e.getAttribute("aria-label") || e.textContent).slice(0, 30)),
            focus: (e => e.getClientRects().length && e !== document.body
                ? e.closest(".sidebar, .editor, .properties, .activities, .panebar")?.className.split(" ")[0] : null)
                (document.activeElement)})"""

        def pane(what: str, shown: str, current: str, shot: str):
            page.wait_for_timeout(500)
            now = page.evaluate(seen)
            self.record("reflow", f"{what}: one pane, and the focus in it",
                        now["shown"] == [shown] and now["current"] == [current] and now["focus"] == shown[1:], str(now))
            self.record("reflow", f"{what}: nothing outside a list or a table is off the side",
                        now["wide"] <= now["inner"] and not now["cut"], f"{now['wide']} {now['cut']}")
            self.shot(page, f"reflow-{shot}")

        page.get_by_role("treeitem", name="meta", exact=True).first.locator(".fui-TreeItemLayout__expandIcon").first.click()
        page.wait_for_timeout(800)
        self.record("reflow", "a disk's chevron opens it in the tree, which stays shown",
                    page.evaluate(seen)["shown"] == [".sidebar"])
        page.get_by_role("treeitem", name="meta", exact=True).first.click(position={"x": 90, "y": 10})
        pane("a disk picked in the tree", ".editor", "Files", "disk")
        page.get_by_role("button", name="Open", exact=True).first.click()
        pane("a volume opened", ".editor", "Files", "folder")
        page.get_by_text("invoice.pdf", exact=True).first.click()
        for name, shown in (("Properties", ".properties"), ("Activities", ".activities"), ("Explorer", ".sidebar"),
                            ("Files", ".editor")):
            panes.get_by_role("button", name=name).click()
            pane(f"the {name} button", shown, name, name.lower())
        grid = page.locator("[role=tabpanel]:not([hidden]) [role=grid]")
        self.record("reflow", "the file list takes the focus, and keeps its current row",
                    grid.evaluate("g => g === document.activeElement && !!g.querySelector('.focused.selected')"))
        page.keyboard.press("Shift+F10")
        page.wait_for_timeout(400)
        page.get_by_role("menuitem", name="Properties").click()
        pane("Properties from the file's menu", ".properties", "Properties", "menu-properties")
        page.get_by_role("button", name="Close properties").click()
        pane("Properties closed", ".editor", "Files", "closed-properties")
        page.set_viewport_size({"width": self.width, "height": self.height})
        page.wait_for_timeout(500)
        wide = page.evaluate(seen)
        self.record("reflow", "widened again, the panes are side by side",
                    not page.get_by_role("navigation", name="Panes").count() and len(wide["shown"]) == 4, str(wide))
        divider = page.get_by_role("separator", name="Explorer width")
        divider.focus()
        page.set_viewport_size({"width": 640, "height": 400})
        pane("narrowed with the focus on a divider", ".editor", "Files", "640")

    def step_fat_check(self, page):
        """Check volume on a FAT volume Windows made: the dialog says what it checks, and the volume is clean."""
        self.open_volume(page, "fat-win")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check volume…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "fat-check-volume-dialog")
        self.record("fat-check", "Check volume on FAT says what it checks, without NTFS's options",
                    page.get_by_role("dialog").get_by_text(re.compile("Compares the FAT copies")).count() > 0
                    and page.get_by_role("dialog").get_by_text(re.compile(r"\$MFTMirr")).count() == 0)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "fat-check-volume-results")
        self.record("fat-check", "Windows' own FAT32 volume checks clean",
                    page.get_by_text(re.compile(r"\b0 row\(s\)")).count() > 0)
        self.open_volume(page, "win-exfat")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check volume…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "exfat-check-volume-dialog")
        self.record("fat-check", "Check volume on exFAT says what it checks, without NTFS's options",
                    page.get_by_role("dialog").get_by_text(re.compile("Checks the boot region.s checksums")).count() > 0
                    and page.get_by_role("dialog").get_by_text(re.compile(r"\$MFTMirr")).count() == 0)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "exfat-check-volume-results")
        self.record("fat-check", "Windows' own exFAT volume checks clean",
                    page.get_by_text(re.compile(r"\b0 row\(s\)")).count() > 0)
        self.open_volume(page, "udf-rm3")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check volume…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "udf-check-volume-dialog")
        self.record("fat-check", "Check volume on UDF says what it checks",
                    page.get_by_text(re.compile("Checks the anchors at sectors 256, N-256 and N")).count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "udf-check-volume-results")
        self.record("fat-check", "an unfinalized write-once disc gets its one-anchor note",
                    page.get_by_text(re.compile(r"\b1 row\(s\)")).count() > 0
                    and page.get_by_text(re.compile("only 1 anchor volume descriptor pointer")).count() > 0)
        self.open_volume(page, "xfs-log")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check volume…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "xfs-check-volume-dialog")
        self.record("fat-check", "Check volume on XFS says what it checks, without NTFS's options",
                    page.get_by_role("dialog").get_by_text(re.compile("Checks the checksum that Linux wrote")).count() > 0
                    and page.get_by_role("dialog").get_by_text(re.compile(r"\$MFTMirr")).count() == 0)
        clean = page.get_by_text(re.compile(r"\b0 row\(s\)")).count()
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "xfs-check-volume-results")
        self.record("fat-check", "an XFS volume Linux wrote checks clean",
                    page.get_by_text(re.compile(r"\b0 row\(s\)")).count() >= max(clean, 1))
        self.open_volume(page, "btrfs-check")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check volume…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("checkbox", name=re.compile("every copy of all data")).check()
        self.shot(page, "btrfs-check-volume-dialog")
        self.record("fat-check", "Check volume on Btrfs says what it checks, with its data where asked for",
                    dialog.get_by_text(re.compile("every copy of every block of the volume.s trees")).count() > 0
                    and dialog.get_by_text(re.compile(r"\$MFTMirr")).count() == 0)
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "btrfs-check-volume-results")
        self.record("fat-check", "a Btrfs volume Linux wrote checks clean, its data too",
                    page.get_by_text(re.compile(r"124 sector\(s\) of 4096 bytes checked")).count() > 0)

    def step_aff4_check(self, page):
        """Check image on an AFF4 container pyaff4 wrote: the disk's menu offers it, the dialog says what it reads,
        and the results name the range the map marks unreadable (pyaff4 stores no hash, so nothing verifies)."""
        page.goto(self.url)
        page.wait_for_timeout(1500)
        self.open_disk(page, "aff4")                # the menu offers it once the disk is read (its evidence)
        self.shot(page, "aff4-disk")
        page.get_by_role("treeitem", name="aff4").first.locator("> div").first.click(button="right")
        page.wait_for_timeout(400)
        offered = page.get_by_role("menuitem", name="Check image…").count() > 0
        self.record("aff4-check", "an AFF4 disk's menu offers Check image", offered)
        if not offered:
            self.shot(page, "aff4-menu")
            return
        page.get_by_role("menuitem", name="Check image…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "aff4-check-image-dialog")
        self.record("aff4-check", "the dialog says it reads the AFF4 image's streams",
                    page.get_by_text(re.compile("every chunk of the AFF4 image's streams")).count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "aff4-check-image-results")
        self.record("aff4-check", "the map's unreadable range is named",
                    page.get_by_text(re.compile("not read at acquisition")).count() > 0)

    def step_dmg_check(self, page):
        """Check image on a DMG: offered on its overview, and its partitions' checksums match."""
        page.goto(self.url)
        page.wait_for_timeout(1500)
        self.open_disk(page, "mac-dmg")
        self.shot(page, "dmg-disk")
        button = page.get_by_role("button", name="Check image…")
        self.record("dmg-check", "a DMG's overview says what it keeps and offers Check image",
                    button.count() > 0 and page.get_by_text(re.compile("of 8 of its 8 partitions")).count() > 0)
        if not button.count():
            return
        button.first.click()
        page.wait_for_timeout(700)
        self.shot(page, "dmg-check-image-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(4000)
        self.shot(page, "dmg-check-image-results")
        self.record("dmg-check", "its checksums match", page.get_by_text(re.compile("8 of 8 match")).count() > 0)

    def step_fast_job(self, page):
        """A job done before its start reply is written: the server starts the job's thread first, so a job of a
        second or less can already say "done" there (the Linux ARM64 sweep at 58fb1445: an aff4 check of 0 s whose
        results tab never opened). The reply's status is made "done" here, every time, and the tab must still open."""
        import json as _json

        def done_already(route):
            reply = route.fetch()
            body = reply.json()
            if isinstance(body.get("job"), dict):
                body["job"]["status"] = "done"
            route.fulfill(response=reply, body=_json.dumps(body))

        page.goto(self.url)
        page.wait_for_timeout(1500)
        page.route("**/analysis/check-image", done_already)
        self.open_disk(page, "aff4")
        page.get_by_role("treeitem", name="aff4").first.locator("> div").first.click(button="right")
        page.wait_for_timeout(400)
        page.get_by_role("menuitem", name="Check image…").first.click()
        page.wait_for_timeout(700)
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(6000)
        page.unroute("**/analysis/check-image")
        self.shot(page, "fast-job-results")
        self.record("fast-job", "a job already done in its start reply still opens its results",
                    page.get_by_role("tab", name=re.compile("^Check image")).count() > 0
                    and page.get_by_text(re.compile("not read at acquisition")).count() > 0)

    def step_fat_deleted(self, page):
        self.open_volume(page, "fat-win")
        page.get_by_text("A long deleted name.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        page.get_by_text("First cluster", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "fat-deleted-properties")
        # one candidate is blank (never written on this new disk), so its first cluster is inferred (4f196a5)
        self.record("fat-deleted", "a deleted FAT32 file shows its 8.3 name, name source and inferred first cluster",
                    page.get_by_text("ALONGD~1.TXT", exact=True).count() > 0
                    and page.get_by_text(re.compile("81927, inferred \\(of 16391, 81927\\)")).count() > 0
                    and page.get_by_text(re.compile("Read as one contiguous run")).count() > 0)
        note = page.get_by_text(re.compile("as Windows leaves them when it deletes on FAT32; inferred")).first
        self.record("fat-deleted", "the high-bits note fits the pane (wrapped, not cut off)",
                    note.count() > 0 and note.evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
        page.get_by_text("Gone dir", exact=True).first.dblclick()
        page.wait_for_timeout(1200)
        page.get_by_text("inner file.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        self.shot(page, "fat-deleted-in-a-deleted-directory")
        self.record("fat-deleted", "a file inside a deleted directory is listed and readable",
                    page.get_by_text(re.compile("Read as one contiguous run")).count() > 0)
        page.get_by_text("Modified", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "fat-local-times")
        note = page.get_by_text(re.compile("FAT records the writer's local time with no zone")).first
        self.record("fat-deleted", "FAT times say they are the writer's local time, and the note fits the pane",
                    note.count() > 0 and note.evaluate("e => e.scrollWidth <= e.clientWidth + 1"))
        self.open_volume(page, "fat-orphan")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Orphaned directories…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "fat-orphans-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(4000)
        self.shot(page, "fat-orphans-results")
        self.record("fat-deleted", "Orphaned directories finds the child folder Windows left without a parent",
                    page.get_by_text("secret notes.txt").count() > 0 and page.get_by_text(re.compile(r"\b2 row\(s\)")).count() > 0)

    def step_owner(self, page):
        self.open_volume(page, "fat-win")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Owner of offsets…").first.click()
        page.wait_for_timeout(700)
        page.get_by_role("dialog").locator("textarea").first.fill("0 0x10")
        self.shot(page, "owner-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(4000)
        self.shot(page, "owner-results")
        self.record("owner", "Owner of offsets says what each offset is (the boot sector region of a FAT volume)",
                    page.get_by_text(re.compile("before the data area")).count() > 0
                    and page.get_by_text(re.compile(r"\b2 row\(s\)")).count() > 0)

    def step_recycle_bin(self, page):
        self.open_volume(page, "fat-win")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Recycle Bin…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "recycle-bin-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(3000)
        self.shot(page, "recycle-bin-results")
        self.record("recycle-bin", "Recycle Bin runs from the Analyze menu and says what it read (none here)",
                    page.get_by_text(re.compile(r"\b0 row\(s\)")).count() > 0)

    def step_udf_history(self, page):
        self.open_volume(page, "udf-rm3")
        self.shot(page, "udf-rm3-deleted-folders")
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Earlier directory versions…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "udf-history-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "udf-history-results")
        self.record("udf-history", "Earlier directory versions finds the deleted folders' 22 entries",
                    page.get_by_text(re.compile(r"\b22 row\(s\)")).count() > 0
                    and page.get_by_text("/de/winter_storm.amr").count() > 0)

    def step_xfs_log(self, page):
        """XFS log on the clean fixture: a file made and deleted within one mount comes back from the log alone."""
        self.open_volume(page, "xfs-log")
        self.open_analyze(page)
        self.submenu(page, "Linux")
        self.shot(page, "linux-submenu-xfs")
        page.get_by_role("menuitem", name="XFS log…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        self.shot(page, "xfs-log-dialog")
        has_hash = dialog.get_by_role("checkbox", name=re.compile("SHA-256")).count() > 0
        self.record("xfs-log", "XFS log offers a log on another volume (--log-volume)",
                    dialog.get_by_text("Log on another volume (--log-volume)").count() > 0)
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "xfs-log-results")
        self.record("xfs-log", "XFS log has the --no-hash choice, and lists /fresh/f1.txt, made and deleted within "
                    "one mount, from the log", has_hash and page.get_by_text("/fresh/f1.txt").count() > 0)

    def step_jffs2_xattrs(self, page):
        """JFFS2 extended attributes Linux set: a file's attributes in effect, and one since removed."""
        self.open_volume(page, "jffs2")
        page.get_by_text("etc", exact=True).first.dblclick()
        page.wait_for_timeout(1200)
        page.get_by_text("removed.txt", exact=True).first.click()
        page.wait_for_timeout(800)
        page.get_by_text("Earlier attribute", exact=True).first.scroll_into_view_if_needed()
        page.wait_for_timeout(300)
        self.shot(page, "jffs2-properties")
        self.record("jffs2-xattrs", "Properties lists the extended attribute in effect and the one since removed",
                    page.get_by_text("Extended attributes", exact=True).count() > 0
                    and page.get_by_text(":user.stays").count() > 0
                    and page.get_by_text("user.gone=was-here (removed)").count() > 0)

    def step_ext_journal(self, page):
        """ext journal on a volume whose journal is on another (an external journal): the form names that volume,
        and the transaction the journal device holds is listed."""
        self.open_volume(page, "ext-xjournal")
        self.open_analyze(page)
        self.submenu(page, "Linux")
        page.get_by_role("menuitem", name="ext journal…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        field = dialog.get_by_role("textbox", name=re.compile("Journal on another volume"))
        has_field = field.count() > 0
        if has_field:
            field.first.fill("1")
        self.shot(page, "ext-journal-dialog")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "ext-journal-results")
        self.record("ext-journal", "ext journal takes the volume an external journal is on, and lists its "
                    "transaction (the root directory's block)", has_field and page.get_by_text("a.txt -> 12").count() > 0)

    def step_yara(self, page):
        """YARA scan: the form wants rules, says why rules that do not compile are refused, and a rule over the FAT
        fixture's files gives rows."""
        self.open_volume(page, "fat-win")
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        page.get_by_role("menuitem", name="YARA scan…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(300)
        empty = page.get_by_text("Enter YARA rules, or load a rules file.").count() > 0
        rules = dialog.get_by_role("textbox").first
        rules.fill("rule broken { condition: no_such_thing }")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(1500)
        self.shot(page, "yara-bad-rules")
        refused = page.get_by_text(re.compile("do not compile")).count() > 0
        rules.fill('rule any_file : sweep { meta: why = "every file" condition: filesize > 0 }')
        self.shot(page, "yara-dialog")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(5000)
        self.shot(page, "yara-results")
        self.record("yara", "YARA scan asks for rules, refuses ones that do not compile and says why, and lists the "
                    "files a rule matched", empty and refused and page.get_by_text("any_file").count() > 0)

    @staticmethod
    def open_analyze(page):
        """The Analyze menu, opened fresh (an earlier menu closed first: clicking Analyze while one is open closes it)."""
        for _ in range(4):
            if not page.get_by_role("menu").count():
                break
            page.keyboard.press("Escape")
            page.wait_for_timeout(150)
        page.get_by_role("button", name="Analyze").click()
        page.wait_for_timeout(300)

    @staticmethod
    def submenu(page, group: str):
        """Open an Analyze submenu from the keyboard and put the mouse on it: moving the mouse diagonally from the
        group to an item crosses the next group, which opens that one instead."""
        page.get_by_role("menuitem", name=group).first.focus()
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(400)
        box = page.get_by_role("menu").last.bounding_box()
        if box:
            page.mouse.move(box["x"] + 10, box["y"] + 10)

    def browser_clock_box(self, page, disk: str, ntfs: bool):
        """Browser history's clock correction is offered on NTFS only (--clock-corrected refuses other volumes)."""
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Browser history…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, f"browser-history-dialog-{disk}")
        shown = page.get_by_role("dialog").get_by_text(re.compile("^Beside each time written on a fast clock")).count() > 0
        self.record("artifact-forms", f"Browser history offers --clock-corrected on {disk} only if NTFS",
                    shown == ntfs, f"shown={shown}")
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)

    def log_address(self, page):
        """Text logs' form sends the address typed in it: the results' first message is about that address."""
        self.open_volume(page, "history")
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Text logs (mIRC)…").first.click()
        page.wait_for_timeout(700)
        field = page.get_by_role("dialog").get_by_label("Address (--address)")
        if field.count() == 0:
            self.record("artifact-forms", "Text logs has a field for one address", False, "no field")
            page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
            return
        field.fill(" 192.0.2.7 ")
        self.shot(page, "text-logs-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        found = page.locator(".results-message", has_text="--address 192.0.2.7: ")
        try:
            found.first.wait_for(timeout=60000)
        except Exception:
            pass                                             # recorded as the failure below
        self.shot(page, "text-logs-results")
        self.record("artifact-forms", "Text logs reads the logs for the address typed in its form", found.count() > 0)

    def clock_times(self, page):
        """Clock changes checks the times typed in its dialog, one per line, and its results answer each."""
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Clock changes…").first.click()
        page.wait_for_timeout(700)
        field = page.get_by_role("dialog").get_by_label("Times to check (--check-time)")
        if field.count() == 0:
            self.record("artifact-forms", "Clock changes has a field for the times to check", False, "no field")
            page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
            return
        field.fill("2012-07-02T19:30:00Z\n\n 2012-07-03 08:00 ")
        self.shot(page, "clock-changes-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        try:
            page.locator(".results-message", has_text="checked: ").first.wait_for(timeout=60000)
        except Exception:
            pass                                             # recorded as the failure below
        self.shot(page, "clock-changes-results")
        found = page.locator(".results-message", has_text="checked: ")      # not an earlier results tab, still there
        text = found.first.inner_text() if found.count() else ""
        self.record("artifact-forms", "Clock changes answers each time typed in its dialog",
                    all(f"checked: {t}: " in text for t in ("2012-07-02T19:30:00Z", "2012-07-03 08:00")), text[:300])

    def container_roots(self, page):
        """Containers sends the stores typed in its dialog, and the server says which of them it does not know."""
        self.open_analyze(page)
        self.submenu(page, "Linux")
        page.get_by_role("menuitem", name="Containers…").first.click()
        page.wait_for_timeout(700)
        field = page.get_by_role("dialog").get_by_label("Other stores (--root)")
        if field.count() == 0:
            self.record("artifact-forms", "Containers has a field for other stores", False, "no field")
            page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
            return
        field.fill("lxc:/nowhere")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        said = page.get_by_text("each is ENGINE:PATH", exact=False)
        try:
            said.first.wait_for(timeout=60000)
        except Exception:
            pass                                             # recorded as the failure below
        self.shot(page, "containers-refused")
        self.record("artifact-forms", "Containers sends the stores typed in its form, and an unknown engine is said",
                    said.count() > 0)
        cancel = page.get_by_role("dialog").get_by_role("button", name="Cancel")
        if cancel.count():
            cancel.first.click()
            page.wait_for_timeout(300)

    def step_artifact_forms(self, page):
        """The analyses added to the Analyze menu in groups (Windows artifacts, Linux, Any volume), their forms, and
        Document metadata with --recovered run on the burned-CD fixture."""
        self.open_volume(page, "fat-win")
        self.open_analyze(page)
        self.shot(page, "analyze-menu-groups")
        menu = page.locator(".fui-MenuPopover").first.bounding_box()      # the popover: the list scrolls in it
        self.record("artifact-forms", "the Analyze menu has a submenu each for Windows artifacts, Linux and Any volume, "
                    "and fits in the window",
                    all(page.get_by_role("menuitem", name=g).count() > 0 for g in ("Windows artifacts", "Linux", "Any volume"))
                    and menu is not None and menu["y"] + menu["height"] <= page.viewport_size["height"],
                    f"menu {menu}")
        self.submenu(page, "Windows artifacts")
        self.shot(page, "analyze-submenu")
        page.get_by_role("menuitem", name="Event logs…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        dialog.get_by_label("Event IDs (--id)").fill("4624 x")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(500)
        self.shot(page, "evtx-dialog-bad-id")
        self.record("artifact-forms", "Event logs refuses an event ID that is not a number, and says so",
                    page.get_by_text("Event IDs are whole numbers").count() > 0)
        dialog.get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.browser_clock_box(page, "fat-win", False)
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Prefetch…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "prefetch-dialog")
        self.record("artifact-forms", "the Prefetch form has its executable filter",
                    page.get_by_text("Executables (--name)").count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Explorer history…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "explorer-dialog")
        self.record("artifact-forms", "the Explorer history form takes NTUSER.DAT paths, every user's when empty",
                    page.get_by_role("dialog").get_by_text(re.compile("every user's NTUSER.DAT")).count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Sticky Notes…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "sticky-notes-dialog")
        self.record("artifact-forms", "the Sticky Notes form takes file paths, every user's when empty",
                    page.get_by_role("dialog").get_by_text(re.compile("every user's Sticky Notes file")).count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "macOS")
        page.get_by_role("menuitem", name="Install history…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        check = dialog.get_by_role("checkbox", name=re.compile("compare its checksum"))
        before = check.is_disabled()
        dialog.get_by_label("Files of these packages (--files)").fill("com.apple.pkg.*")
        page.wait_for_timeout(200)
        self.shot(page, "installs-dialog")
        self.record("artifact-forms", "the Install history form takes packages for --files, and --check only with them",
                    before and not check.is_disabled())
        dialog.get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        self.record("artifact-forms", "the Windows artifacts submenu has Clock changes",
                    page.get_by_role("menuitem", name="Clock changes…").count() > 0)
        self.record("artifact-forms", "the Windows artifacts submenu has Text logs for mIRC's logs (the owner, "
                    "2026-12-06: in both menus)", page.get_by_role("menuitem", name="Text logs (mIRC)…").count() > 0)
        page.get_by_role("menuitem", name="Google Drive…").first.click()
        page.wait_for_timeout(700)
        self.shot(page, "google-drive-dialog")
        self.record("artifact-forms", "the Google Drive form takes paths, every user's folders when empty",
                    page.get_by_role("dialog").get_by_text(re.compile("every user's Google Drive folders")).count() > 0)
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Linux")
        self.shot(page, "linux-submenu")
        self.record("artifact-forms", "the Linux submenu has Packages, and Search free space no longer (any volume's)",
                    page.get_by_role("menuitem", name="Packages…").count() > 0
                    and page.get_by_role("menuitem", name="Search free space…").count() == 0)
        self.record("artifact-forms", "the Linux submenu has Web applications",
                    page.get_by_role("menuitem", name="Web applications…").count() > 0)
        self.record("artifact-forms", "the Linux submenu has Deleted F2FS files and Deleted ReiserFS files (each "
                    "enabled on its own file system only)",
                    page.get_by_role("menuitem", name="Deleted F2FS files…").count() > 0
                    and page.get_by_role("menuitem", name="Deleted ReiserFS files…").count() > 0)
        page.keyboard.press("Escape")
        page.keyboard.press("Escape")
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        free = page.get_by_role("menuitem", name="Search free space…")
        self.record("artifact-forms", "the Any volume submenu has Search free space, enabled on this NTFS volume",
                    free.count() > 0 and free.first.get_attribute("aria-disabled") != "true")
        page.get_by_role("menuitem", name="SQLite records…").first.click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(400)
        self.shot(page, "sqlite-dialog")
        self.record("artifact-forms", "the SQLite records form asks for the database file, and has tables and states",
                    page.get_by_text("Enter the database file to read.").count() > 0
                    and dialog.get_by_text("Tables (--table)").count() > 0
                    and dialog.get_by_role("checkbox", name="older copy").count() > 0)
        dialog.get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        page.get_by_role("menuitem", name="Hash sets…").first.click()
        page.wait_for_timeout(900)
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("button", name="Run").first.click()
        page.wait_for_timeout(400)
        self.shot(page, "hashset-dialog")
        self.record("artifact-forms", "the Hash sets form says how to register a set when none is, has its list "
                    "choices, and will not run without a set",
                    dialog.get_by_text("No hash sets are registered").count() > 0
                    and dialog.get_by_role("radio", name="Every file no known-good set holds").count() > 0
                    and page.get_by_text("Choose a hash set.").count() > 0)
        dialog.get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.carve_dialog(page)
        self.open_volume(page, "udf-rm3")
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        page.get_by_role("menuitem", name="Document metadata…").first.click()
        page.wait_for_timeout(700)
        page.get_by_role("dialog").get_by_text(re.compile("this volume's recovery finds")).click()
        self.shot(page, "doc-meta-recovered-dialog")
        page.get_by_role("dialog").get_by_role("button", name="Run").first.click()
        # the job takes about 3 s, and took 11 on a busy machine (2026-12-04): a fixed 6 s then failed this check,
        # and its results tab, opening late, made the next step's click time out. Wait for the result itself.
        try:
            page.get_by_text(re.compile(r"recovered by udf-history")).first.wait_for(timeout=60000)
        except Exception:
            pass                                             # recorded as the failure below
        page.wait_for_timeout(500)
        self.shot(page, "doc-meta-recovered-results")
        self.record("artifact-forms", "Document metadata with recovered ticked reads the burned CD's deleted documents",
                    page.get_by_text(re.compile(r"recovered by udf-history")).count() > 0)

        self.open_volume(page, "meta")
        self.browser_clock_box(page, "meta", True)
        self.container_roots(page)      # before the next, which leaves a results tab in front, with no Analyze menu
        self.clock_times(page)
        self.log_address(page)
        self.journal_filters(page)

    def journal_filters(self, page):
        """Change journal's form sends every filter that the server takes: one row for each file, in a folder, with its reasons."""
        self.open_volume(page, "ntfs-claims")        # not opened in this step yet: the middle of an open disk's row is a volume's
        self.open_analyze(page)
        page.get_by_role("menuitem", name="Change journal…").first.click()
        dialog = page.get_by_role("dialog")
        dialog.get_by_label("In this folder (--under)").fill("/")
        dialog.get_by_role("checkbox", name="--keep-unresolved").check()
        dialog.get_by_label("Leave out (--exclude)").fill("*.tmp\n\n*.log")
        dialog.get_by_label("MFT segment (--ref)").fill("40-1")
        dialog.get_by_role("radio", name="--lifecycles").check()
        dialog.get_by_role("checkbox", name="--closes-only").check()
        dialog.get_by_role("combobox", name="--lifecycle-reason").click()
        page.get_by_role("menuitemcheckbox", name="FILE_CREATE").click()      # Fluent's role in a list of several choices
        page.keyboard.press("Escape")
        page.wait_for_timeout(300)
        self.shot(page, "journal-filters-dialog")
        self.record("artifact-forms", "one row for each file has no time of each record to correct",
                    dialog.get_by_role("checkbox", name="--clock-corrected").is_disabled())
        with page.expect_request(re.compile("/analysis/journal$")) as sent:
            dialog.get_by_role("button", name="Run").first.click()
        body, status = sent.value.post_data_json, sent.value.response().status
        self.record("artifact-forms", "Change journal sends its filters, and the server takes them", status == 202 and body == {
            "ref": "40-1", "under": "/", "keep_unresolved": True, "exclude": ["*.tmp", "*.log"], "closes_only": True,
            "lifecycles": True, "lifecycle_reason": ["FILE_CREATE"]}, f"{status}: {body}")
        page.wait_for_timeout(1500)
        self.shot(page, "journal-filters-results")

    def carve_dialog(self, page):
        """Carve pictures says what it costs, or that PhotoRec is not installed, before it starts; then it runs."""
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        page.get_by_role("menuitem", name="Carve pictures…").first.click()
        dialog = page.get_by_role("dialog")
        told = dialog.get_by_text(re.compile(r"is first copied to this computer|PhotoRec is not installed"))
        try:
            told.first.wait_for(timeout=60000)
        except Exception:
            pass                                             # recorded as the failure below
        self.shot(page, "carve-dialog")
        self.record("artifact-forms", "Carve pictures says what is copied and the room for it, or how to get PhotoRec, and "
                    "offers this volume's free space alone",
                    told.count() > 0 and dialog.get_by_role("checkbox", name="marks free").count() > 0)
        run = dialog.get_by_role("button", name="Run").first
        if dialog.get_by_text("PhotoRec is not installed").count():
            self.record("artifact-forms", "without PhotoRec the carve cannot be started", run.is_disabled())
            dialog.get_by_role("button", name="Cancel").first.click()
            return
        with tempfile.TemporaryDirectory(prefix="cdexp-sweep-carve-") as folder:
            dialog.get_by_role("textbox", name="Folder on this computer").fill(os.path.join(folder, "out"))
            dialog.get_by_role("checkbox", name="marks free").check()
            png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC")

            def rows(route):        # this volume's free space holds no picture: one is put in the answer
                answer = route.fetch()
                told = {**answer.json(), "total": 1, "rows": [{"file": "f0000001.png", "type": "png", "size": len(png)}]}
                route.fulfill(response=answer, json=told)
            page.route(re.compile(r"/api/jobs/\d+/result\?"), rows)
            asked = []

            def carved(route):      # the picture's contents matched a known-bad set: given once that is confirmed
                asked.append(route.request.url)
                if not route.request.url.endswith("&confirm_known_bad=1"):
                    return route.fulfill(status=409, json={"error": "it matched", "code": "known_bad", "sets": "badset"})
                route.fulfill(body=png, headers={"X-Cdexp-Size": str(len(png)), "X-Cdexp-View-Cap": "1048576", "X-Cdexp-View-Cut": "0"})
            page.route(re.compile(r"/api/jobs/\d+/carved\?"), carved)
            self.record("artifact-forms", "with free space only, Carve pictures does not say that the whole volume is copied",
                        dialog.get_by_text("The free space of the volume (at most").count() > 0
                        and dialog.get_by_text("The whole volume").count() == 0)
            run.click()
            done = page.get_by_text(re.compile(r"file\(s\) carved by PhotoRec"))
            refused = page.get_by_text(re.compile(r"^\s*carve: "))      # the job's own error, such as a staging folder that is not private
            try:
                done.or_(refused).first.wait_for(timeout=120000)
            except Exception:
                pass                                         # recorded as the failure below
            self.shot(page, "carve-results")
            self.record("artifact-forms", "a carve of the free space runs from its dialog to its results", done.count() > 0,
                        "" if done.count() else refused.first.inner_text()[:400] if refused.count() else "no result and no error in two minutes")
            if not done.count():                             # no row to look at: what follows needs one
                page.unroute(re.compile(r"/api/jobs/\d+/result\?"), rows)
                page.unroute(re.compile(r"/api/jobs/\d+/carved\?"), carved)
                return
            page.get_by_role("button", name="View f0000001.png").first.click()
            question = page.get_by_role("alertdialog")
            try:
                question.first.wait_for(timeout=10000)
                self.shot(page, "carve-known-bad")
                self.record("artifact-forms", "a carved picture that matched a known-bad set is asked about first, naming the set",
                            "badset" in question.first.inner_text() and "f0000001.png" in question.first.inner_text())
                question.get_by_role("button", name="Show").click()
            except Exception as exc:
                self.record("artifact-forms", "a carved picture that matched a known-bad set is asked about first, naming the set", False, str(exc))
            image = page.get_by_test_id("viewer-image")
            try:
                image.first.wait_for(timeout=10000)
            except Exception:
                pass                                         # recorded as the failure below
            self.shot(page, "carve-picture")
            viewer = page.get_by_role("dialog", name="View f0000001.png")
            self.record("artifact-forms", "a carved picture is drawn from its row, with no path asked for and no Download",
                        image.count() > 0 and len(asked) > 0 and asked[-1].endswith("carved?row=0&confirm_known_bad=1")
                        and image.first.evaluate("(i) => i.complete && i.naturalWidth === 1")
                        and viewer.get_by_role("button", name="Download").count() == 0, str(asked))
            viewer.get_by_role("button", name="Close").first.click()
            page.unroute(re.compile(r"/api/jobs/\d+/result\?"))
            page.unroute(re.compile(r"/api/jobs/\d+/carved\?"))

    def step_mac_real(self, page):
        """CDEXP_SWEEP_MAC=<a macOS system disk>: the Mac as it boots, and inode numbers past 2^53 (a browser rounded
        them, and Properties and exports of system files then failed with "not found")."""
        if not os.environ.get("CDEXP_SWEEP_MAC"):
            return
        self.open_disk(page, "mac-real")
        page.locator("tr", has_text=MAC_MERGED).get_by_role("button", name="Open").click()
        page.wait_for_timeout(3000)
        self.shot(page, "mac-real-root")
        self.record("mac-real", "the Mac as it boots shows Users and System side by side",
                    page.get_by_text("Users", exact=True).count() > 0 and page.get_by_text("System", exact=True).count() > 0)
        page.get_by_text("bin", exact=True).first.dblclick()
        page.wait_for_timeout(2000)
        page.get_by_text("ls", exact=True).first.click()
        page.wait_for_timeout(2000)
        self.shot(page, "mac-real-properties")
        label = urllib.parse.quote(MAC_MERGED, safe="")
        _, entry = self.api("GET", f"/api/disks/mac-real/volumes/{label}/entry?path=/bin/ls")
        inode = str(entry["ref"])   # exact: the server sends it as text, so Python's json reads every digit
        self.record("mac-real", f"Properties of /bin/ls loads, with its exact inode number ({inode})",
                    page.get_by_text(inode, exact=True).count() > 0
                    and page.get_by_text(re.compile(r"^system volume 'Macintosh HD', inode ")).count() > 0
                    and page.get_by_text(re.compile("not found")).count() == 0
                    and page.get_by_text("Mode", exact=True).count() > 0)

    def step_parallels(self, page):
        self.open_disk(page, "parallels")
        self.shot(page, "parallels-disk")
        self.record("parallels", "a Parallels .hdd bundle opens as its disk, its snapshots listed",
                    page.get_by_text(re.compile(r"Parallels disk \(expanding, 2 snapshots, current state\)")).count() > 0
                    and page.get_by_text(re.compile("the base, open as SOURCE#")).count() > 0)
        page.locator("tr", has_text="hfs").get_by_role("button", name="Open").first.click()
        page.wait_for_timeout(1500)
        self.shot(page, "parallels-folder")
        self.record("parallels", "its HFS+ volume lists the files", page.get_by_text("random.bin", exact=True).count() > 0)

    def step_mac_snapshots(self, page):
        self.open_disk(page, "mac-snaps")
        self.shot(page, "snapshots-listed")
        first, second = (snap["name"] for snap in self.snapshots["snapshots"])
        self.record("mac-snapshots", "the volume's two Time Machine snapshots are listed, oldest first",
                    page.get_by_text(f"APFS snapshot '{first}' of volume 0:apfs0").count() > 0
                    and page.get_by_text(f"APFS snapshot '{second}' of volume 0:apfs0").count() > 0)
        page.locator("tr", has_text="0:apfs0@snap1").get_by_role("button", name="Open").click()
        page.wait_for_timeout(1500)
        self.shot(page, "snapshot-1-folder")
        self.record("mac-snapshots", "snapshot 1 shows the files of its moment (gone.txt, no new.txt)",
                    page.get_by_text("gone.txt", exact=True).count() > 0 and page.get_by_text("new.txt", exact=True).count() == 0,
                    page.locator("main").first.inner_text()[:300] if page.locator("main").count() else "")
        request = urllib.request.Request(self.base + "/api/disks/mac-snaps/volumes/0:apfs0@snap1/download?path=/a.txt",
                                         headers={"X-Cdexp-Token": self.token})
        with urllib.request.urlopen(request, timeout=60) as response:
            body = response.read()
        self.record("mac-snapshots", "a download from snapshot 1 is the file as macOS read it",
                    hashlib.sha256(body).hexdigest() == self.snapshots["snapshots"][0]["files"]["/a.txt"])

    def step_disks(self, page):
        for disk in ("emoji", "history", "bundle", "split-chain"):
            page.goto(self.url)
            page.wait_for_timeout(1500)
            self.open_disk(page, disk)
            if disk == "bundle" and page.get_by_label("Image password").count():
                page.get_by_label("Image password").fill(self.image_password)
                page.get_by_role("button", name="Unlock", exact=True).click()
                page.wait_for_timeout(3000)
            self.shot(page, f"disk-{disk}")
            shown = page.locator(".volumes-table:visible")      # not the first one: the tabs of the disks before are still there, hidden
            self.record("disks", f"{disk}: the disk opens, with its volumes", shown.count() == 1)
            clipped = shown.first.evaluate(
                "t => { const r = t.closest('.disk-overview').getBoundingClientRect();"
                " return [...t.querySelectorAll('button')].some(b => b.getBoundingClientRect().right > r.right + 1) }"
            ) if shown.count() else True
            self.record("disks", f"{disk}: every volume button is within the pane", not clipped)

    def step_problems(self, page):
        """What the index noted is read at once, in a row as wide as the table (in a column it was a few words wide)."""
        self.open_disk(page, "xfs-cut")
        note = page.locator("details.volume-problems")
        self.shot(page, "volume-problems")
        self.record("problems", "A log that was not replayed is said under its volume without a click",
                    note.count() == 1 and note.locator("li").first.is_visible()
                    and "the log was not replayed" in note.inner_text())
        wide = note.count() == 1 and note.evaluate(
            "d => d.getBoundingClientRect().width >= 0.95 * d.closest('table').getBoundingClientRect().width")
        self.record("problems", "it has the table's whole width", bool(wide))
        self.record("problems", "an XFS volume that was cut off has its replayed view beside it",
                    page.locator(".volumes-table:visible").get_by_text("0@replayed", exact=True).count() == 1)
        self.open_disk(page, "replay-made")
        self.shot(page, "volume-replayed")
        self.record("problems", "an ext4 volume that was cut off has its replayed view beside it",
                    page.locator(".volumes-table:visible").get_by_text("0@replayed", exact=True).count() == 1)
        self.open_disk(page, "replay-none")
        self.shot(page, "volume-not-replayed")
        said = page.locator(".volume-not-replayed")
        self.record("problems", "where there is no such view, the volume says why before it is indexed",
                    said.count() == 1 and "which has no extents" in said.inner_text())

    def step_downloads(self, page):
        self.open_volume(page, "meta")
        page.get_by_text("slack.bin", exact=True).first.click()
        page.wait_for_timeout(600)
        downloads = self.out / "downloads"
        downloads.mkdir(exist_ok=True)
        for what, button, args in (("file", "Download", ["cat", "meta", "/slack.bin"]),
                                   ("file slack", "Download file slack", ["cat", "--slack", "meta", "/slack.bin"]),
                                   ("MFT record slack", "Download MFT record slack",
                                    ["cat", "--record-slack", "meta", "/slack.bin"])):
            with page.expect_download(timeout=20000) as info:
                page.get_by_role("button", name=button).first.click()
            path = downloads / f"{self.tag}-{info.value.suggested_filename}"
            info.value.save_as(path)
            self.record("downloads", f"the {what} download equals `cdexp {' '.join(args)}`",
                        path.read_bytes() == self.cli(*args))
        self.shot(page, "downloads")

    def step_export(self, page):
        target = self.out / f"export-{self.tag}"
        shutil.rmtree(target, ignore_errors=True)
        self.open_volume(page, "meta")
        page.get_by_text("ea.txt", exact=True).first.click()
        page.get_by_text("slack.bin", exact=True).first.click(modifiers=["Meta" if sys.platform == "darwin" else "Control"])
        page.get_by_role("button", name="Export").click()
        page.wait_for_timeout(600)
        page.get_by_role("dialog").get_by_role("textbox").first.fill(str(target))
        page.get_by_role("dialog").get_by_role("button", name="Export").click()
        self.wait_jobs("export")
        page.wait_for_timeout(800)
        self.shot(page, "export-done")
        manifest = glob.glob(f"{target}/**/cdexp-manifest.csv", recursive=True)
        rows = list(csv.DictReader(open(manifest[0], encoding="utf-8"))) if manifest else []
        self.record("export", "the export wrote a manifest of 3 rows (2 files and an $EA stream)", len(rows) == 3, f"{len(rows)}")
        for row in rows:
            name = row["path"].rsplit("/", 1)[1]
            name = name.replace("::", "[", 1) + "]" if "::" in name else name   # a stream is exported as NAME[STREAM]
            local = [f for f in glob.glob(f"{target}/**/*", recursive=True) if os.path.basename(f) == name]
            data = open(local[0], "rb").read() if local else b""
            self.record("export", f"{row['path']}: the manifest's SHA-256, the file and `cdexp cat` agree",
                        row["sha256"] == hashlib.sha256(data).hexdigest() == hashlib.sha256(self.cli("cat", "meta", row["path"])).hexdigest())

    def _member_disks(self) -> tuple[list[str], list[str]]:
        """A Windows dynamic mirror's two disks (libldm's) and a Linux RAID1's two members, as files of their own."""
        import tarfile

        folder = self.work / "img" / "joined"
        folder.mkdir(parents=True, exist_ok=True)
        ldm = [folder / f"ldm-2008r2-mirrored-{n}.img" for n in (1, 2)]
        if not all(p.exists() for p in ldm):
            with tarfile.open(FIXTURES / "ldm" / "ldm-data.tar.xz") as tar:
                for p in ldm:
                    p.write_bytes(tar.extractfile(p.name).read())
        md = [folder / f"fs-raid1-{n}.img" for n in (0, 1)]
        for p in md:
            if not p.exists():
                p.write_bytes(gzip.open(FIXTURES / "md" / f"{p.name}.gz").read())
        return [str(p) for p in ldm], [str(p) for p in md]

    def step_add_forms(self, page):
        split = FIXTURES / "archives" / "split"
        child, vms = self.chain
        ldm, md = self._member_disks()
        forms = [("chain", f"chain:{child}+{vms}/{os.path.basename(sorted(glob.glob(f'{vms}/*.avhdx'))[0])}+{vms}/base.vhdx", True),
                 ("parts", "parts:" + "+".join(str(split / f"set.7z.00{i}") for i in range(1, 5)), True),
                 ("inner", f"inner:{self.work / 'img' / 'evidence.zip'}#/ntfs-meta.img", True),
                 ("url-file", f"@{self.work / 'img' / 'url.txt'}", True),
                 ("bad-ebs", "ebs://not-a-snapshot", False), ("gcp", "gcp://whatever", False),
                 ("ldm", "ldm:" + "+".join(ldm), True), ("md", "md:" + "+".join(md), True),
                 ("bad-spaces", "spaces:", False), ("bad-ldm", "ldm:", False),
                 ("missing-path", str(self.work / "img" / "no-such-file.vhd"), False)]
        for name, source, accepted in forms:
            page.get_by_role("button", name="Add disk").first.click()
            page.wait_for_timeout(400)
            boxes = page.get_by_role("dialog").get_by_role("textbox").all()
            boxes[0].fill(f"form-{name}")
            boxes[1].fill(source)
            page.get_by_role("dialog").get_by_role("button", name="Add", exact=True).click()
            page.wait_for_timeout(1500)
            refused = page.get_by_role("dialog").count() > 0
            self.shot(page, f"add-{name}")
            self.record("add-forms", f"{name} is {'accepted' if accepted else 'refused'}", refused != accepted)
            if refused:
                page.get_by_role("dialog").get_by_role("button", name="Cancel").click()
        page.get_by_role("button", name="Add disk").first.click()
        page.wait_for_timeout(400)
        field = page.get_by_role("dialog").locator("input").nth(1)
        security = "el => getComputedStyle(el).webkitTextSecurity"
        masked = field.evaluate(security) == "disc"
        # not a login form to the browser or a password manager: no password field after the name's text field
        # (they offered to save "credentials" on every disk added), and each field says it is no part of a login
        dialog = page.get_by_role("dialog")
        self.record("add-forms", "the Add disk box has no password field and marks its fields as not a login",
                    dialog.locator("input[type=password]").count() == 0 and
                    all(box.get_attribute("data-1p-ignore") == "true" and box.get_attribute("data-lpignore") == "true"
                        and box.get_attribute("autocomplete") == "off" for box in dialog.locator("input").all()[:2]))
        page.get_by_role("button", name="Show the URL or path").click()
        self.record("add-forms", "the source field is masked, and shown on request",
                    masked and field.evaluate(security) == "none", f"masked {masked}, then {field.evaluate(security)}")
        page.keyboard.press("Escape")

    def step_menus(self, page):
        self.open_disk(page, "meta")
        page.get_by_role("treeitem", name="meta").first.locator("> div").first.click(button="right")
        page.wait_for_timeout(400)
        self.record("menus", "a disk's right-click menu", "Open overview" in self.menu_items(page))
        page.keyboard.press("Escape")
        page.get_by_role("treeitem", name=re.compile(r"^Volume 0")).first.locator("> div").first.click(button="right")
        page.wait_for_timeout(400)
        self.record("menus", "a volume's right-click menu", "Open in new tab" in self.menu_items(page))
        page.keyboard.press("Escape")
        self.open_volume(page, "meta")
        page.get_by_text("slack.bin", exact=True).first.click(button="right")
        page.wait_for_timeout(400)
        self.shot(page, "menu-file")
        self.record("menus", "a file's right-click menu", self.menu_items(page)[:5] ==
                    ["View", "Open inside", "Download", "Download file slack", "Download MFT record slack"])
        with page.expect_download() as info:
            page.get_by_role("menuitem", name="Download file slack").click()
        path = self.out / "downloads" / f"{self.tag}-menu-{info.value.suggested_filename}"
        path.parent.mkdir(exist_ok=True)
        info.value.save_as(path)
        self.record("menus", "the file slack picked from the menu equals `cdexp cat --slack`",
                    path.read_bytes() == self.cli("cat", "--slack", "meta", "/slack.bin"))
        for key in ("Shift+F10", "ContextMenu"):
            page.get_by_text("ea.txt", exact=True).first.click()
            if os.environ.get("CDEXP_SWEEP_FOCUS_LOG"):
                print(f"FOCUSBEFORE {self.tag} {key}:", page.evaluate(
                    "(() => { const e = document.activeElement; return e ? e.tagName + '.' + e.className : 'null'; })()"))
            page.keyboard.press(key)
            page.wait_for_timeout(400)
            opened = bool(self.menu_items(page))
            if os.environ.get("CDEXP_SWEEP_FOCUS_LOG"):
                print(f"FOCUSOPEN {self.tag} {key}:", page.evaluate(
                    "(() => { const e = document.activeElement; return e ? e.tagName + '[' + (e.getAttribute('role') || '') + '] ' + (e.textContent || '').slice(0, 30) : 'null'; })()"))
            if os.environ.get("CDEXP_SWEEP_FOCUS_LOG"):     # where the focus goes after Escape, frame by frame
                page.evaluate("""(() => { window.__focusLog = []; const t0 = performance.now();
                    const d = e => e ? e.tagName + (e.className && typeof e.className === 'string' ? '.' + e.className.split(' ')[0] : '')
                        + (e.getAttribute && e.getAttribute('role') ? '[' + e.getAttribute('role') + ']' : '') : 'null';
                    const tick = () => { const n = d(document.activeElement); const L = window.__focusLog;
                        if (!L.length || L[L.length - 1][1] !== n) L.push([Math.round(performance.now() - t0), n]);
                        if (performance.now() - t0 < 1200) requestAnimationFrame(tick); };
                    requestAnimationFrame(tick); })()""")
            page.keyboard.press("Escape")
            # until the focus has left the menu (a fixed 300 ms was too short under a whole run's load: Linux ARM64,
            # 2026-12-03), then the check below says where it went
            try:
                page.wait_for_function("!(document.activeElement && document.activeElement.closest('[role=menu]'))",
                                       timeout=3000)
            except Exception:
                pass
            if os.environ.get("CDEXP_SWEEP_FOCUS_LOG"):
                page.wait_for_timeout(1000)
                print(f"FOCUSLOG {self.tag} {key}:", page.evaluate("window.__focusLog"))
            focus = page.evaluate("document.activeElement.className")
            where = page.evaluate("(() => { const e = document.activeElement; return e ? e.tagName + "
                                  "(e.getAttribute('role') ? '[' + e.getAttribute('role') + ']' : '') : 'none'; })()")
            self.record("menus", f"{key} opens the menu, Escape returns the focus to the grid", opened and focus == "grid",
                        f"menu opened: {opened}; focus after Escape: {where} class {focus!r}; ea.txt elements: "
                        + page.evaluate("""(() => [...document.querySelectorAll('*')].filter(e => e.childElementCount === 0
                            && e.textContent === 'ea.txt').map(e => { const g = e.closest('.grid, [role=tree], [role=tabpanel]');
                            return (g ? g.className.split(' ')[0] || g.getAttribute('role') : 'outside') + ':' +
                            (e.offsetParent ? 'visible' : 'hidden'); }).join(', '))()"""))
        page.locator(".activity").first.click(button="right")
        page.wait_for_timeout(400)
        self.record("menus", "a job's right-click menu", "Copy message" in self.menu_items(page))
        page.keyboard.press("Escape")

    def step_tree(self, page):
        """The Explorer tree: Enter does what a click on the row does (a disk's or a volume's tab opens), the arrow keys
        only expand and collapse, and a menu entry does its own thing without the row's click as well."""
        tabs = page.locator(".tab-button")
        disk = page.get_by_role("treeitem", name="meta", exact=True).first
        row = "> .fui-TreeItemLayout"
        disk.wait_for()

        def press(item, key: str):
            item.focus()
            page.keyboard.press(key)
            page.wait_for_timeout(700)
            return tabs.count(), item.get_attribute("aria-expanded")

        before = tabs.count()
        count, expanded = press(disk, "ArrowRight")
        page.wait_for_timeout(800)
        self.record("tree", "the right arrow expands a disk and opens no tab", count == before and expanded == "true",
                    f"{before} -> {count} tabs, expanded {expanded}")
        count, expanded = press(disk, "Enter")
        self.record("tree", "Enter on a disk opens its tab, and toggles it as a click does",
                    count == before + 1 and expanded == "false", f"{before} -> {count} tabs, expanded {expanded}")
        press(disk, "ArrowRight")
        volume = page.get_by_role("treeitem", name=re.compile(r"^Volume 0")).first
        before = tabs.count()
        was = volume.get_attribute("aria-expanded")
        count, expanded = press(volume, "Enter")
        self.shot(page, "tree-enter")
        self.record("tree", "Enter on a volume opens its tab, and toggles it as a click does",
                    count == before + 1 and expanded != was, f"{before} -> {count} tabs, expanded {was} -> {expanded}")
        was, before = expanded, count
        count, expanded = press(volume, "ArrowRight" if was == "false" else "ArrowLeft")
        self.record("tree", "the arrow keys expand and collapse a volume and open no tab",
                    count == before and expanded != was, f"{before} -> {count} tabs, expanded {was} -> {expanded}")

        def entry(item, name: str, how: str):
            before, was = tabs.count(), item.get_attribute("aria-expanded")
            if how == "button":
                item.locator(row).first.hover()
                item.get_by_role("button", name="More actions").first.click()
            else:
                item.locator(row).first.click(button="right")
            page.wait_for_timeout(300)
            choice = page.get_by_role("menuitem", name=name, exact=True)
            if how == "keyboard":
                choice.focus()
                page.keyboard.press("Enter")
            else:
                choice.click()
            page.wait_for_timeout(900)
            return before, tabs.count(), was, item.get_attribute("aria-expanded")

        for how in ("button", "right-click", "keyboard"):
            before, count, was, expanded = entry(volume, "Open in new tab", how)
            self.record("tree", f"a volume's Open in new tab ({how}) opens one tab and leaves the tree as it was",
                        count == before + 1 and expanded == was, f"{before} -> {count} tabs, expanded {was} -> {expanded}")
        press(volume, "ArrowRight")
        folder = volume.get_by_role("treeitem").first
        before, count, was, expanded = entry(folder, "Open in new tab", "button")
        self.record("tree", "a folder's Open in new tab opens one tab and leaves the tree as it was",
                    count == before + 1 and expanded == was, f"{before} -> {count} tabs, expanded {was} -> {expanded}")
        # a disk menu entry that opens no tab of its own must not open the disk's, as the row's click would
        for _ in range(tabs.count()):
            page.locator(".tab-close").first.click()
        before, count, was, expanded = entry(disk, "Refresh", "button")
        self.record("tree", "a disk menu's Refresh does not also open its overview tab",
                    count == before and expanded == was, f"{before} -> {count} tabs, expanded {was} -> {expanded}")

    def step_systemd_journal(self, page):
        """Analyze > Linux > systemd journal: its options go to the job as the command takes them."""
        self.open_volume(page, "journal")
        self.open_analyze(page)
        self.submenu(page, "Linux")
        item = page.get_by_role("menuitem", name="systemd journal…")
        self.record("systemd_journal", "the Linux analyses offer the systemd journal", item.count() == 1)
        if not item.count():
            return
        item.click()
        dialog = page.get_by_role("dialog")

        def box(label: str):
            return dialog.get_by_role("textbox", name=label)

        box("Units (--unit)").fill("ssh")
        box("Messages matching (--grep)").fill("session|accepted")
        box("After (--after)").fill("2026-01-01")
        box("Before (--before)").fill("2027-01-01")
        box("Stop after (--limit)").fill("none")
        dialog.get_by_role("checkbox", name=re.compile(r"\(--fields\)")).check()
        dialog.get_by_role("button", name="Run").click()
        page.wait_for_timeout(500)
        self.record("systemd_journal", "a limit that is no number is said in the dialog",
                    dialog.get_by_text("The limit is a whole number of entries").count() == 1)
        box("Stop after (--limit)").fill("2")
        self.shot(page, "systemd-journal-dialog")
        with page.expect_request(lambda r: r.method == "POST" and "systemd-journal" in r.url) as sent:
            dialog.get_by_role("button", name="Run").click()
        body = sent.value.post_data_json
        want = {"unit": ["ssh"], "grep": "session|accepted", "after": "2026-01-01", "before": "2027-01-01", "limit": 2,
                "fields": True}
        self.record("systemd_journal", "every option goes to the job", all(body.get(k) == v for k, v in want.items()),
                    json.dumps(body))
        self.wait_jobs("systemd-journal")
        page.wait_for_timeout(2000)
        self.shot(page, "systemd-journal-results")
        self.record("systemd_journal", "the job's rows are the entries asked for",
                    page.get_by_text("Accepted publickey").count() > 0 and page.get_by_text(re.compile(r"\b2 row\(s\)")).count() > 0)

    def step_linux_audit(self, page):
        """Analyze > Linux > Audit log: its options go to the job as the command takes them, and its rows come."""
        self.open_volume(page, "audit")
        self.open_analyze(page)
        self.submenu(page, "Linux")
        item = page.get_by_role("menuitem", name="Audit log…")
        self.record("linux_audit", "the Linux analyses offer the audit log", item.count() == 1)
        if not item.count():
            return
        item.click()
        dialog = page.get_by_role("dialog")
        dialog.get_by_role("combobox", name=re.compile(r"\(--kind\)")).click()
        for kind in ("command", "login"):
            page.get_by_role("menuitemcheckbox", name=kind, exact=True).click()
        page.keyboard.press("Escape")
        dialog.get_by_role("textbox", name="Events matching (--grep)").fill("shadow")
        dialog.get_by_role("textbox", name="After (--after)").fill("2026-01-01")
        dialog.get_by_role("checkbox", name=re.compile(r"\(--all\)")).check()
        self.shot(page, "linux-audit-dialog")
        with page.expect_request(lambda r: r.method == "POST" and "linuxaudit" in r.url) as sent:
            dialog.get_by_role("button", name="Run").click()
        body = sent.value.post_data_json
        want = {"kind": ["command", "login"], "grep": "shadow", "after": "2026-01-01", "all": True}
        self.record("linux_audit", "every option goes to the job", all(body.get(k) == v for k, v in want.items()) and "records" not in body,
                    json.dumps(body))
        self.wait_jobs("linuxaudit")
        page.wait_for_timeout(2000)
        self.shot(page, "linux-audit-results")
        self.record("linux_audit", "the job's rows are the events asked for, with the command that ran",
                    page.get_by_text("cat /etc/shadow").count() > 0 and page.get_by_text(re.compile(r"\b2 row\(s\)")).count() > 0)

    def step_check_sample(self, page):
        """Check image: a sample of the chunks, with its seed, offered beside the whole check."""
        self.open_disk(page, "e01")
        page.get_by_role("button", name="Check image…").click()      # the overview's, there at every width
        dialog = page.get_by_role("dialog")
        box = dialog.get_by_role("checkbox", name=re.compile(r"\(--sample\)"))
        self.record("check_sample", "Check image offers a sample of the chunks", box.count() == 1)
        if not box.count():
            return
        box.focus()
        page.keyboard.press("Space")
        percent = dialog.get_by_role("textbox", name="Percent of the chunks (--sample)")
        percent.fill("200")
        dialog.get_by_role("button", name="Run").click()
        page.wait_for_timeout(300)
        self.record("check_sample", "a share above 100 is said in the dialog",
                    dialog.get_by_text("a percentage above 0, up to 100").count() == 1)
        percent.fill("50")
        dialog.get_by_role("textbox", name="Seed (--seed)").fill("7")
        self.shot(page, "check-sample-dialog")
        with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/check-image")) as sent:
            dialog.get_by_role("button", name="Run").click()
        self.record("check_sample", "the sample and its seed go to the job",
                    sent.value.post_data_json == {"sample": "50", "seed": "7"}, sent.value.post_data or "")
        self.wait_jobs("analysis")
        page.wait_for_timeout(2000)
        self.shot(page, "check-sample-results")
        self.record("check_sample", "the results say a sample is not a verification",
                    page.get_by_text(re.compile("A SAMPLE, NOT A VERIFICATION")).count() > 0)

    def step_diff_estimate(self, page):
        """Compare with: what hashing would read, shown in the dialog before it is run."""
        self.open_volume(page, "history")
        self.open_analyze(page)
        self.submenu(page, "Any volume")
        page.get_by_role("menuitem", name="Compare with…").click()
        dialog = page.get_by_role("dialog")
        button = dialog.get_by_role("button", name=re.compile(r"\(--hash-estimate\)"))
        self.record("diff_estimate", "the diff offers an estimate of what hashing would read", button.count() == 1)
        if not button.count():
            return
        dialog.get_by_role("combobox", name="Disk B").click()
        page.get_by_role("option", name="history", exact=True).click()
        page.wait_for_timeout(1500)
        dialog.get_by_role("combobox", name="Volume B").click()
        page.get_by_role("option", name=re.compile(r"^0@vss1")).click()
        cap = dialog.get_by_role("textbox", name=re.compile(r"\(--hash-max-size\)"))
        status = dialog.locator(".diff-estimate [role=status]")
        cap.fill("x")
        button.click()
        page.wait_for_timeout(300)
        self.record("diff_estimate", "a size that is no number is said", "whole number of MiB" in status.inner_text(),
                    status.inner_text())
        cap.fill("1")
        button.focus()
        with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/diff")) as sent:
            page.keyboard.press("Enter")
        body = sent.value.post_data_json
        self.record("diff_estimate", "Enter on the button asks for an estimate only, with the size limit",
                    body.get("hash_estimate") is True and body.get("hash_max_size") == 1048576 and "hash" not in body
                    and "fetch_limit" not in body,
                    json.dumps(body))
        self.wait_jobs("analysis")
        page.wait_for_timeout(1500)
        said = status.inner_text()
        table = dialog.get_by_role("table")
        table.scroll_into_view_if_needed()
        self.shot(page, "diff-estimate")
        self.record("diff_estimate", "the dialog says what would be read, with a row for each size",
                    "would read" in said and table.locator("tbody tr").count() >= 1, said)
        whole, changed = (dialog.get_by_role("checkbox", name=re.compile(rf"\({option}:")) for option in ("--hash", "--hash-changed"))
        whole.check()
        changed.check()
        only_changed = changed.is_checked() and not whole.is_checked()
        whole.check()
        self.record("diff_estimate", "comparing all contents and only the changed files' are one choice",
                    only_changed and whole.is_checked() and not changed.is_checked())
        dialog.get_by_role("textbox", name=re.compile(r"\(--fetch-limit\)")).fill("50")
        page.wait_for_timeout(300)
        self.record("diff_estimate", "an estimate of other options is not left standing",
                    "options have changed" in status.inner_text() and not dialog.get_by_role("table").count())
        with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/diff")) as sent:
            dialog.get_by_role("button", name="Run").click()
        body = sent.value.post_data_json
        self.record("diff_estimate", "the run takes the size limit and the most to download",
                    body.get("hash") is True and body.get("fetch_limit") == 50 * 1048576 and body.get("hash_max_size") == 1048576 and "hash_estimate" not in body,
                    json.dumps(body))
        self.wait_jobs("analysis")

    def step_clock_corrected(self, page):
        """An analysis's times corrected by the logged clock changes, in columns beside the recorded ones."""
        self.open_volume(page, "history")
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="SRUM…").click()
        box = page.get_by_role("dialog").get_by_role("checkbox", name=re.compile(r"\(--clock-corrected\)"))
        self.record("clock_corrected", "SRUM offers correcting times by the clock changes", box.count() == 1 and not box.is_checked())
        self.shot(page, "clock-corrected-srum")
        page.get_by_role("dialog").get_by_role("button", name="Cancel").first.click()
        page.wait_for_timeout(400)
        self.open_analyze(page)
        self.submenu(page, "Windows artifacts")
        page.get_by_role("menuitem", name="Event logs…").click()
        dialog = page.get_by_role("dialog")
        box = dialog.get_by_role("checkbox", name=re.compile(r"\(--clock-corrected\)"))
        self.record("clock_corrected", "Event logs offers correcting times by the clock changes", box.count() == 1)
        if not box.count():
            return
        box.focus()
        page.keyboard.press("Space")
        box.scroll_into_view_if_needed()
        self.shot(page, "clock-corrected-dialog")
        with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/evtx")) as sent:
            dialog.get_by_role("button", name="Run").click()
        self.record("clock_corrected", "it goes to the job",
                    sent.value.post_data_json.get("clock_corrected") is True, sent.value.post_data or "")
        job = sent.value.response().json()["job"]["id"]
        self.wait_jobs("analysis")
        columns = [c["key"] for c in self.api("GET", f"/api/jobs/{job}/result")[1].get("columns", [])]
        self.record("clock_corrected", "the corrected time is a column of its own, beside the recorded one",
                    {"time_created", "time_corrected", "clock_note"} <= set(columns), ", ".join(columns))

    def step_recovery_props(self, page):
        """Properties says what a listing says of a deleted exFAT or FAT file, and of who else claims its clusters; and an
        ext file's owner."""
        value = lambda key: page.locator(".prop", has=page.locator(".key", has_text=re.compile(f"^{re.escape(key)}$")))

        def show(name: str):
            page.get_by_text(name, exact=True).first.click()
            page.wait_for_timeout(900)

        def said(key: str) -> str:
            return value(key).first.inner_text() if value(key).count() else ""

        self.open_volume(page, "exfat")
        page.get_by_text("trash", exact=True).first.dblclick()
        page.wait_for_timeout(1200)
        show("deleted.bin")
        self.shot(page, "exfat-recovery")
        self.record("recovery_props", "a deleted exFAT file shows its first cluster and how its contents are read",
                    "882" in said("First cluster") and "one contiguous run" in said("Contents"),
                    f"{said('First cluster')!r} {said('Contents')!r}")
        self.open_volume(page, "claims")
        show("?IRST.TXT")
        claimed = "Clusters also claimed by"
        if value(claimed).count():
            value(claimed).first.scroll_into_view_if_needed()
        self.shot(page, "fat-shared-clusters")
        self.record("recovery_props", "a deleted FAT file names the other deleted entry that claims its clusters",
                    "/?ECOND.TXT" in said(claimed) and "one was written over the other" in said(claimed), said(claimed))
        show("?EFORE.TXT")
        self.record("recovery_props", "and says when the two may be one file under two names",
                    "/?FTER.TXT" in said(claimed) and "an earlier name of this file" in said(claimed), said(claimed))
        self.open_volume(page, "ntfs-claims")
        show("slack.bin")
        if value(claimed).count():
            value(claimed).first.scroll_into_view_if_needed()
        self.shot(page, "ntfs-shared-clusters")
        self.record("recovery_props", "a deleted NTFS file names the other deleted file that names its clusters",
                    "/ea.txt" in said(claimed) and "one was written over the other" in said(claimed)
                    and "another deleted file" in said("Contents"), f"{said(claimed)!r} {said('Contents')!r}")
        self.open_volume(page, "lost")
        page.get_by_text("DOCS", exact=True).first.dblclick()
        page.wait_for_timeout(1200)
        show("NOTES.TXT")
        if value("Never read").count():
            value("Never read").first.scroll_into_view_if_needed()
        self.shot(page, "never-read")
        self.record("recovery_props", "a file on a sector the acquisition could not read says how much of it and where",
                    "512 bytes" in said("Never read") and "could not read" in said("Never read"), said("Never read"))
        page.get_by_text("NOTES.TXT", exact=True).first.click(button="right")
        page.get_by_role("menuitem", name="View").first.click()
        told = page.get_by_test_id("viewer-never-read")
        told.wait_for(timeout=8000)
        self.shot(page, "never-read-viewer")
        self.record("recovery_props", "and the viewer says it of what it shows", "file bytes 512-1023" in told.inner_text(),
                    told.inner_text())
        page.keyboard.press("Escape")
        self.open_volume(page, "worn")
        show("README.TXT")
        if value("Note").count():
            value("Note").first.scroll_into_view_if_needed()
        self.shot(page, "floppy-data-error")
        self.record("recovery_props", "a file on a floppy's sector read with a data error says so",
                    "21 of its 21 bytes" in said("Note") and "data error" in said("Note"), said("Note"))
        page.get_by_text("README.TXT", exact=True).first.click(button="right")
        page.get_by_role("menuitem", name="View").first.click()
        told = page.get_by_test_id("viewer-data-errors")
        told.wait_for(timeout=8000)
        self.shot(page, "floppy-data-error-viewer")
        self.record("recovery_props", "and the viewer says so beside what it shows", "data error" in told.inner_text(),
                    told.inner_text())
        page.keyboard.press("Escape")
        self.open_volume(page, "ext-xjournal")
        show("a.txt")
        self.record("recovery_props", "an ext file shows its owner and permissions",
                    "uid " in said("Owner") and "(0" in said("Permissions"), f"{said('Owner')!r} {said('Permissions')!r}")

    def step_case(self, page):
        """The title bar's case badge (GET /api/case): none open, then one opened in a terminal, seen on focus."""
        badge = page.locator(".titlebar .case-status")
        self.record("case", "the title bar says no case is open", badge.count() == 1 and
                    badge.inner_text() == "No case open", badge.inner_text() if badge.count() else "no badge")
        folder = self.work / f"sweep-case-{self.tag}"     # one per window size: each size's checks start empty
        self.cli("case", "open", str(folder), "--name", "sweep-case", "--authority", "test authority")
        try:
            page.evaluate("window.dispatchEvent(new Event('focus'))")
            page.wait_for_timeout(800)
            self.shot(page, "case-open")
            text = badge.inner_text()
            self.record("case", "a case opened in a terminal shows on focus", text == "Case: sweep-case · recording", text)
            self.case_notes(page, folder)
        finally:
            self.cli("case", "close")
        page.evaluate("window.dispatchEvent(new Event('focus'))")
        page.wait_for_timeout(800)
        self.record("case", "and its close", badge.inner_text() == "No case open", badge.inner_text())
        self.record("case", "and Notes leaves the title bar with it",
                    page.locator(".titlebar").get_by_role("button", name="Notes").count() == 0)
        self.case_manage(page)

    def case_manage(self, page):
        """Feature case-manage: the badge is a menu. A case started in the GUI (its folder chosen in the folder
        list), its authority set, its record checked, and closed, with the last hash shown; the record's own lines."""
        badge = page.locator(".titlebar .case-status")
        parent = self.work / f"gui-cases-{self.tag}"
        (parent / "picked").mkdir(parents=True)
        badge.click()
        page.wait_for_timeout(300)
        items = self.menu_items(page)
        self.record("case", "with no case open the badge offers to open one, or to look at a closed one",
                    items == ["Open or start a case…", "Check or report on a closed case…"], str(items))
        page.get_by_role("menuitem", name="Open or start a case…").click()
        page.wait_for_timeout(400)
        dialog = page.get_by_role("dialog", name="Open or start a case")
        page.get_by_label("Case folder").fill(str(parent))
        dialog.get_by_role("button", name="Browse…").click()
        page.wait_for_timeout(700)
        dialog.get_by_role("button", name="picked").click()
        page.wait_for_timeout(700)
        chosen = page.get_by_label("Case folder").input_value()
        self.record("case", "a folder chosen in the list fills the field", Path(chosen) == (parent / "picked").resolve(), chosen)
        (parent / ".dotted").mkdir(exist_ok=True)
        dialog.get_by_role("button", name="Up").click()        # the list stays open after a pick
        page.wait_for_timeout(500)
        before = dialog.get_by_role("button", name=".dotted").count()
        dialog.get_by_label("Show hidden folders").check()
        page.wait_for_timeout(600)
        self.shot(page, "case-folders-hidden")
        self.record("case", "Show hidden folders lists a folder whose name begins with a dot",
                    before == 0 and dialog.get_by_role("button", name=".dotted").count() == 1)
        dialog.get_by_role("button", name="New folder").click()
        page.wait_for_timeout(300)
        dialog.get_by_label("New folder's name").fill("made here")
        dialog.get_by_role("button", name="Make it").click()
        page.wait_for_timeout(800)
        self.record("case", "New folder makes one where the list is and puts it in the field",
                    (parent / "made here").is_dir()
                    and page.get_by_label("Case folder").input_value() == str((parent / "made here").resolve()),
                    page.get_by_label("Case folder").input_value())
        # its box still ticked, the list after making one keeps the dot-folders (the engineering review's D-815)
        self.record("case", "after New folder, Show hidden folders still lists the dot-folders",
                    dialog.get_by_role("button", name=".dotted").count() == 1)
        dialog.get_by_role("button", name="Hide").click()
        page.get_by_label("Case folder").fill(chosen)
        page.get_by_label("Case name").fill("gui-case")
        self.shot(page, "case-open-dialog")
        dialog.get_by_role("button", name="Open case").click()
        page.wait_for_timeout(900)
        self.record("case", "a case opened in the GUI shows in the badge", badge.inner_text() == "Case: gui-case · recording",
                    badge.inner_text())
        badge.click()
        page.wait_for_timeout(300)
        items = self.menu_items(page)
        self.record("case", "an open case's menu", items == ["Notes and bookmarks…", "Set the authority…", "Check the record…",
                    "Draft report (Markdown)", "Draft report (JSON)", "Close the case…"], str(items))
        page.get_by_role("menuitem", name="Set the authority…").click()
        page.wait_for_timeout(400)
        authority = page.get_by_role("dialog", name="Authority")      # (the dialog and its one field share the name)
        authority.get_by_role("textbox").fill("sweep warrant")
        authority.get_by_role("button", name="Record").click()
        page.wait_for_timeout(800)
        badge.click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check the record…").click()
        page.wait_for_timeout(800)
        check = page.get_by_role("dialog", name="Check the record")
        self.shot(page, "case-verify")
        self.record("case", "the record's check says it verifies", check.count() == 1 and
                    "The record verifies: 3 lines" in check.inner_text(), check.inner_text()[:200] if check.count() else "")
        check.get_by_role("button", name="Close").click()
        page.wait_for_timeout(300)
        badge.click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Close the case…").click()
        page.wait_for_timeout(400)
        closing = page.get_by_role("dialog")
        closing.get_by_role("button", name="Close the case").click()
        page.wait_for_timeout(900)
        record = (parent / "picked").resolve() / "examination-record.jsonl"
        lines = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()] if record.is_file() else []
        shown = page.get_by_label("Last hash").input_value() if page.get_by_label("Last hash").count() else ""
        self.shot(page, "case-closed")
        last = hashlib.sha256(record.read_bytes().splitlines()[-1]).hexdigest() if lines else None
        self.record("case", "closing shows the record's last hash", bool(shown) and shown == last, f"{shown} / {last}")
        self.record("case", "the record has the GUI's four lines, marked as the GUI's",
                    [line.get("event") for line in lines] == ["libraries", "case opened", "authority", "case closed"]
                    and all(line.get("via") == "gui" for line in lines[1:]) and lines[2].get("authority") == "sweep warrant",
                    str([(line.get("event"), line.get("via")) for line in lines]))
        page.get_by_role("dialog").get_by_role("button", name="Done").click()
        page.wait_for_timeout(500)
        self.record("case", "and the badge says no case is open again", badge.inner_text() == "No case open", badge.inner_text())
        # the Open case dialog now lists the case just closed (the owner's decision of 2026-12-06), and a pick fills
        # the field; removing it takes it off the list and leaves the folder
        badge.click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Open or start a case…").click()
        page.wait_for_timeout(700)
        dialog = page.get_by_role("dialog", name="Open or start a case")
        listed = dialog.get_by_role("list", name="Recently opened cases")
        picked = str((parent / "picked").resolve())
        self.shot(page, "case-open-recent")
        shows = listed.count() == 1 and picked in listed.inner_text()
        if shows:
            listed.get_by_role("listitem").first.get_by_role("button").first.click()
            page.wait_for_timeout(300)
        self.record("case", "the Open case dialog lists the case just closed, and a pick fills the field",
                    shows and page.get_by_label("Case folder").input_value() == picked,
                    listed.inner_text()[:200] if listed.count() else "no list")
        if shows:
            listed.get_by_role("listitem").first.get_by_role("button").nth(1).click()
            page.wait_for_timeout(600)
        self.record("case", "and removing it takes it off the list, the folder kept",
                    dialog.get_by_role("list", name="Recently opened cases").count() == 0 and (parent / "picked").is_dir())
        dialog.get_by_role("button", name="Cancel").click()
        page.wait_for_timeout(300)
        # the closed case, by its folder, with none open: its check, and nothing added to the record by looking
        before = record.read_bytes()
        badge.click()
        page.wait_for_timeout(300)
        page.get_by_role("menuitem", name="Check or report on a closed case…").click()
        page.wait_for_timeout(400)
        closed = page.get_by_role("dialog", name="A closed case")
        page.get_by_label("Case folder").fill(str(parent))                 # a folder with no record: said
        closed.get_by_role("button", name="Check", exact=True).click()
        page.wait_for_timeout(700)
        refused = "no examination-record.jsonl in" in closed.inner_text()
        page.get_by_label("Case folder").fill(str(parent / "picked"))
        closed.get_by_role("button", name="Check", exact=True).click()
        page.wait_for_timeout(800)
        self.shot(page, "case-closed-check")
        self.record("case", "a closed case is checked by its folder, and a folder without a record is said",
                    refused and "The record verifies: 4 lines" in closed.inner_text() and record.read_bytes() == before,
                    closed.inner_text()[:300])
        with page.expect_download() as got:
            closed.get_by_role("button", name="Report (.md)").click()
        saved = Path(got.value.path()).read_text(encoding="utf-8")
        self.record("case", "and its draft report is saved by the browser", got.value.suggested_filename == "case-report.md"
                    and "gui-case" in saved and record.read_bytes() == before, got.value.suggested_filename)
        closed.get_by_role("button", name="Close").click()
        page.wait_for_timeout(300)

    def case_notes(self, page, folder: Path):
        """Feature case-notes, with the case open: a note added in the Notes dialog, and a file bookmarked from its
        right-click menu with its SHA-256, both lines in the record (`cdexp case notes --json`)."""
        notes = page.locator(".titlebar").get_by_role("button", name="Notes")
        self.record("case", "the title bar offers Notes while a case is open", notes.count() == 1)
        if notes.count():
            notes.click()
            page.wait_for_timeout(600)
            dialog = page.get_by_role("dialog", name="Case notes")
            empty = "No notes or bookmarks" in dialog.inner_text() if dialog.count() else False
            page.get_by_label("New note").fill("Sweep note: first look.\nSecond line.")
            dialog.get_by_role("button", name="Add note").click()
            page.wait_for_timeout(800)
            items = dialog.get_by_role("listitem")
            listed = items.count() == 1 and "Second line." in items.first.inner_text()
            self.shot(page, "case-notes")
            self.record("case", "a note added in the Notes dialog is listed", empty and listed,
                        dialog.inner_text()[:300] if dialog.count() else "no dialog")
            dialog.get_by_role("button", name="Close").click()
            page.wait_for_timeout(300)
        self.open_volume(page, "meta")
        page.get_by_text("slack.bin", exact=True).first.click(button="right")
        page.wait_for_timeout(400)
        offered = "Bookmark…" in self.menu_items(page)
        if offered:
            page.get_by_role("menuitem", name="Bookmark…").click()
            page.wait_for_timeout(500)
            page.get_by_label("Bookmark note").fill("Sweep bookmark")
            self.shot(page, "bookmark")
            button = page.get_by_role("button", name="Bookmark", exact=True)
            button.click()
            page.wait_for_timeout(1500)
        else:
            page.keyboard.press("Escape")
        lines = json.loads(self.cli("case", "notes", str(folder), "--json"))
        marks = [line for line in lines if line["event"] == "bookmark"]
        self.record("case", "a file's menu bookmarks it, with its SHA-256, in the record",
                    offered and len(marks) == 1 and marks[0]["item"]["path"].endswith("/slack.bin")
                    and len(marks[0]["item"].get("sha256", "")) == 64 and marks[0]["text"] == "Sweep bookmark",
                    f"offered: {offered}; lines: {[(line['event'], line.get('text')) for line in lines]}")
        # A dialog opened from a right-click menu is one assistive technology can see: Fluent's menu hides all
        # else (aria-hidden) while it is open, and a dialog mounted then kept it (found with Bookmark…).
        page.get_by_text("slack.bin", exact=True).first.click(button="right")
        page.wait_for_timeout(400)
        page.get_by_role("menuitem", name="Export…").click()
        page.wait_for_timeout(800)
        hidden = page.evaluate("[...document.querySelectorAll('[role=dialog]')].map(d => d.getAttribute('aria-hidden'))")
        self.record("menus", "Export… from a file's menu opens a dialog not hidden from assistive technology",
                    page.get_by_role("dialog").count() == 1, f"dialogs' aria-hidden: {hidden}")
        page.keyboard.press("Escape")
        page.wait_for_timeout(300)

    def step_about(self, page):
        page.get_by_role("button", name="About").click()
        page.wait_for_timeout(500)
        self.shot(page, "about")
        self.record("about", "the About dialog opens", page.get_by_role("dialog").count() > 0)
        # the exact build, commit and .dirty included, as `cdexp about` prints it (self-serve item 10)
        _, info = self.api("GET", "/api/info")
        want = (info or {}).get("build", {}).get("version", "")
        text = page.get_by_role("dialog").inner_text() if page.get_by_role("dialog").count() else ""
        self.record("about", "the About dialog names the exact build", bool(want) and f"Cloud Disk Explorer {want}" in text,
                    f"wanted {want!r}")
        # the header names the same exact build (the owner read the bare version there and could not tell builds apart)
        header = page.locator(".subtitle").first.inner_text() if page.locator(".subtitle").count() else ""
        self.record("about", "the header names the exact build", bool(want) and f"v{want}" in header,
                    f"wanted v{want!r} in {header!r}")

    def step_known_bad(self, page):
        """Self-serve item 15: a file a hash-set job matched to a known-bad set is marked in the folder view, and its
        download asks first (Cancel: no download; Download: it downloads); with the setting off it downloads with no
        question. Its file is one no other step downloads (the match stays for the server's run), and its set is
        removed again, since the steps before it run again at the next window size."""

        for _ in range(3):
            page.keyboard.press("Escape")       # the About dialog the step before left open
            page.wait_for_timeout(150)
        bad = self.out / "sweep-bad.sha256"
        bad.write_text(hashlib.sha256(self.cli("cat", "meta", "/objid.txt")).hexdigest() + "  objid.txt\n", encoding="utf-8")
        self.cli("hashsets", "add", "sweep-bad", str(bad), "--known-bad")
        label = self.api("GET", "/api/disks/meta")[1]["volumes"][0]["label"]
        status, started = self.api("POST", f"/api/disks/meta/volumes/{label}/analysis/hashset", {"sets": ["sweep-bad"]})
        self.wait_jobs("analysis")
        self.open_volume(page, "meta")
        flag = page.locator(".known-bad-flag")
        self.shot(page, "known-bad-marked")
        self.record("known_bad", "the matched file is marked known-bad in the folder view",
                    status == 202 and flag.count() == 1, f"HTTP {status}, {flag.count()} marked")
        page.get_by_text("objid.txt", exact=True).first.click()
        page.wait_for_timeout(600)
        downloads = []
        page.on("download", lambda d: downloads.append(d))
        page.get_by_role("button", name="Download", exact=True).first.click()
        page.wait_for_timeout(800)
        asked = page.get_by_role("alertdialog").filter(has_text="known-bad hash set")
        self.shot(page, "known-bad-question")
        self.record("known_bad", "its download asks first, naming the set", asked.count() == 1
                    and "sweep-bad" in (asked.inner_text() if asked.count() else ""))
        if asked.count():
            asked.get_by_role("button", name="Cancel").click()
            page.wait_for_timeout(1200)
        self.record("known_bad", "Cancel downloads nothing", not downloads and not page.get_by_role("alertdialog").count())
        with page.expect_download(timeout=20000) as info:
            page.get_by_role("button", name="Download", exact=True).first.click()
            page.wait_for_timeout(600)
            page.get_by_role("alertdialog").get_by_role("button", name="Download").click()
        self.record("known_bad", "Download after the question downloads the file",
                    info.value.suggested_filename == "objid.txt")
        page.get_by_role("button", name="Settings").click()
        page.wait_for_timeout(600)
        switch = page.get_by_role("switch", name="Ask before downloading")
        on_by_default = switch.is_checked()
        switch.click()
        page.wait_for_timeout(600)
        reuse = page.get_by_role("switch", name="Reuse bytes already read")
        self.record("known_bad", "Settings offers reuse of an unversioned web source's bytes, off, with its warning",
                    not reuse.is_checked() and page.get_by_role("dialog").get_by_text(
                        "Warning: on or off, such a source cannot be tied to one version").count() == 1)
        self.shot(page, "settings")
        # the cache's folders: one of an image that is gone, last written to long ago, and those of the disks open here
        gone = Path(self.env["CDEXP_CACHE"]) / "local-0123456789abcdef01234567"
        gone.mkdir()
        (gone / "image.json").write_text(json.dumps({"source": "/gone.img", "files": [["/gone.img", 1, 1]]}), encoding="utf-8")
        os.utime(gone / "image.json", (1, 1))
        os.utime(gone, (1, 1))
        stays = gone.with_name("deleting-local-file")
        stays.write_text("no folder: it is not removed", encoding="utf-8")
        page.get_by_role("button", name="Look at the cache").click()
        held = page.get_by_test_id("cache-folders")
        held.get_by_text("missing").first.wait_for(timeout=20000)
        self.record("known_bad", "Settings tells the cache's folders by their state, and offers no deletion of those in use",
                    held.get_by_text("present").count() == 1
                    # (another step's image that changed while it was open has a folder too, which can be deleted)
                    and {b.get_attribute("aria-label").rpartition(" ")[2] for b in held.get_by_role("button").all()}
                    == {"missing"} | {s for s in ("changed", "old") if held.get_by_text(s, exact=True).count()})
        held.get_by_role("button", name="Delete the folders that are missing").click()
        question = page.get_by_role("alertdialog")
        warned = question.get_by_text("a drive that is not connected now").count() == 1
        self.shot(page, "settings-cache-delete")
        question.get_by_role("button", name="Cancel").click()
        page.wait_for_timeout(400)
        kept = gone.exists()
        held.get_by_role("button", name="Delete the folders that are missing").click()
        page.get_by_role("alertdialog").get_by_role("button", name="Delete").click()
        page.get_by_role("alertdialog").wait_for(state="detached", timeout=20000)
        self.record("known_bad", "a deletion is asked about first, with its warning, and is done only then",
                    warned and kept and not gone.exists() and held.get_by_text("missing").count() == 0)
        self.record("known_bad", "what could not be removed from the cache is said",
                    page.get_by_text("what begins with deleting-local- could not be removed: 1").count() >= 1 and stays.exists())
        stays.unlink()
        self.shot(page, "settings-cache")
        page.get_by_role("dialog").get_by_role("button", name="Close").click()
        page.wait_for_timeout(400)
        with page.expect_download(timeout=20000) as info:
            page.get_by_role("button", name="Download", exact=True).first.click()
        self.record("known_bad", "the setting is on by default, and off the file downloads with no question",
                    on_by_default and info.value.suggested_filename == "objid.txt"
                    and not page.get_by_role("alertdialog").count())
        self.api("POST", "/api/settings", {"confirm_known_bad": True})
        self.cli("hashsets", "remove", "sweep-bad")

    def step_clouds(self, page):
        if page.get_by_role("treeitem", name=re.compile("^Azure")).count():
            tenants = [t for t in page.get_by_role("treeitem").all() if t.get_attribute("aria-level") == "2"
                       and t.get_attribute("data-fui-tree-item-value", ) and t.get_attribute("aria-expanded") == "false"
                       and "Local" not in t.inner_text()]
            if tenants:
                tenants[0].locator("> div").first.click()
                page.wait_for_timeout(8000)
                self.shot(page, "azure-tree")
        with page.expect_response(lambda r: "/api/azure/resources" in r.url, timeout=120000) as listed:
            page.get_by_role("button", name="Azure", exact=True).first.click()
        page.wait_for_timeout(1000)
        self.shot(page, "azure-panel")
        self.record("clouds", "the Azure view lists its subscription", listed.value.status == 200, f"HTTP {listed.value.status}")
        for panel in ("AWS", "Google Cloud"):
            page.get_by_role("button", name=panel, exact=True).first.click()
            page.wait_for_timeout(6000)
            self.shot(page, "panel-" + panel.lower().replace(" ", "-"))
        gcp = page.locator("nav.gcp-panel")
        page.wait_for_function("() => !document.querySelector('nav.gcp-panel .fui-Spinner')", timeout=120000)
        chosen = gcp.get_by_role("combobox").first.inner_text() if gcp.get_by_role("combobox").count() else ""
        bars = [b.inner_text() for b in gcp.locator(".fui-MessageBar").all()]
        self.record("clouds", "the Google Cloud view opens on a project it can list (not one without Compute Engine)",
                    not any("Compute Engine" in b and "next project" not in b for b in bars), f"{chosen}; {bars}")

    def step_cloud_search(self, page):
        """The search above each cloud panel's list (ResourceSearch.tsx), on lists the browser is handed (no sign-in, no
        cloud call): a part of one name, in another case, leaves only that one; a search nothing holds says "No
        results found"; clearing it shows all again. AWS is searched by a volume's ID too, as its list shows it."""
        def answer(body):     # Playwright gives a handler of two arguments the request too: one taking the route only
            return lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

        aws = [{"kind": k, "id": i, "name": n, "sizeGb": 8, "state": "completed" if k == "snapshot" else "available",
                "encrypted": False, "instance": None, "instance_name": None}
               for k, i, n in (("snapshot", "snap-0aaa1111", "web-server-backup"), ("volume", "vol-0bbb2222", "db-data"),
                               ("snapshot", "snap-0ccc3333", None))]
        azure = [{"kind": k, "id": f"/subscriptions/s/{n}", "name": n, "resourceGroup": "rg", "location": "westus2",
                  "osType": None, "sizeGb": 30, "state": "Unattached", "vm": None, "source": None}
                 for k, n in (("disk", "Finance-OS-disk"), ("snapshot", "finance-snap-0412"), ("disk", "hr-data"))]
        gcp = [{"kind": k, "name": n, "zone": "us-central1-a", "sizeGb": 10, "state": "READY", "instance": None,
                "source": None, "encrypted": False}
               for k, n in (("disk", "build-agent-1"), ("snapshot", "build-agent-1-snap"), ("disk", "mail-store"))]
        for pattern, body in (("**/api/aws/profiles", {"profiles": ["test"], "default": "test"}),
                              ("**/api/aws/identity?*", {"account": "000000000000", "arn": "arn:aws:iam::0:user/t",
                                                         "profile": "test", "region": "us-east-2"}),
                              ("**/api/aws/resources?*", {"region": "us-east-2", "resources": aws}),
                              ("**/api/aws/opened", {}), ("**/api/azure/opened", {}), ("**/api/gcp/opened", {}),
                              ("**/api/azure/subscriptions", [{"id": "s", "name": "Test subscription", "isDefault": True}]),
                              ("**/api/azure/resources?*", azure),
                              ("**/api/gcp/projects", {"projects": [{"id": "test-project", "name": None, "number": None}],
                                                       "default": "test-project"}),
                              ("**/api/gcp/resources?*", {"project": "test-project", "resources": gcp}),
                              ("**/api/gcp/leftovers?*", [
                                  {"name": "cdexp-made-here", "zone": "us-central1-a", "sizeGb": 10, "created": None,
                                   "made_here": True, "why": None},
                                  {"name": "labelled-by-others", "zone": "us-central1-a", "sizeGb": 20, "created": None,
                                   "made_here": False, "why": "this computer has no record of making it"}])):
            page.route(pattern, answer(body))
        # what a listing says about a key: the kind named, and the warning shown in its row and described on Open
        aws[0].update(encrypted=True, warning="encrypted at rest with KMS key test-key: EBS decrypts it as it is read")
        gcp[0].update(encrypted=True, customer_key="supplied", warning="encrypted with a customer-supplied key (CSEK)")
        gcp[1].update(encrypted=True, customer_key="managed", warning="encrypted with the customer's Cloud KMS key k")
        gcp[2].update(encrypted=True, customer_key="unknown", warning=None)
        for panel, rows in (("AWS", aws[:1]), ("Google Cloud", gcp)):
            page.get_by_role("button", name=panel, exact=True).first.click()
            nav = page.get_by_role("navigation", name=panel, exact=True)
            nav.get_by_role("searchbox").wait_for(timeout=20000)
            for r in rows:
                row = nav.locator(".azure-row").filter(has=page.get_by_text(re.compile(rf"^{r['name']}(\s|$)")))
                meta = row.locator(".meta").inner_text()
                if panel == "Google Cloud":
                    kind = {"managed": "customer-managed key", "supplied": "customer-supplied key",
                            "unknown": "customer's key, kind not known"}[r["customer_key"]]
                    self.record("cloud_search", f"{panel}: {r['name']}'s key is named {kind!r}", kind in meta, meta)
                said = row.get_by_role("button", name="Open…").evaluate(
                    "b => (b.getAttribute('aria-describedby') && document.getElementById(b.getAttribute('aria-describedby'))"
                    "?.textContent) || ''")
                want = f"⚠ {r['warning']}" if r["warning"] else ""
                shown = row.locator(".warn").all_inner_texts()
                self.record("cloud_search", f"{panel}: {r['name']}'s warning is in its row and described on Open",
                            said == want and shown == ([want] if want else []), f"{said!r} {shown}")
            if panel == "Google Cloud":     # a disk only labelled as cdexp's is named, and said not to be deleted
                said = nav.inner_text()
                self.record("cloud_search", "Google Cloud: a leftover disk this computer did not make says it is not deleted",
                            "labelled-by-others · us-central1-a · 20 GB · not deleted here: this computer has no record "
                            "of making it" in said and "cdexp-made-here · us-central1-a · 10 GB\n" in said, said[:600])
            self.shot(page, f"cloud-keys-{panel.lower().replace(' ', '-')}")
        for panel, typed, left, total in (("AWS", "SERVER", ["web-server-backup (snap-0aaa1111)"], 3),
                                          ("AWS", "0bbb", ["db-data (vol-0bbb2222)"], 3),
                                          ("Azure", "FINANCE", ["Finance-OS-disk", "finance-snap-0412"], 3),
                                          ("Google Cloud", "agent-1-S", ["build-agent-1-snap"], 3)):
            page.get_by_role("button", name=panel, exact=True).first.click()
            nav = page.get_by_role("navigation", name=panel, exact=True)
            box = nav.get_by_role("searchbox")
            box.wait_for(timeout=20000)
            box.fill(typed)
            page.wait_for_timeout(300)
            self.shot(page, f"cloud-search-{panel.lower().replace(' ', '-')}-found")
            names = [n.inner_text() for n in nav.locator(".azure-row .name").all()]
            self.record("cloud_search", f"{panel}: searching {typed!r} leaves only the names holding it", names == left,
                        f"{names}")
            self.record("cloud_search", f"{panel}: it says how many of the {total} match",
                        nav.get_by_text(f"{len(left)} of {total} match").count() == 1)
            box.fill("no-such-thing")
            page.wait_for_timeout(300)
            self.shot(page, f"cloud-search-{panel.lower().replace(' ', '-')}-none")
            self.record("cloud_search", f"{panel}: a search nothing holds says no results found",
                        nav.locator(".azure-row .name").count() == 0
                        and nav.get_by_text(re.compile("^No results found")).count() == 1)
            box.fill("")
            page.wait_for_timeout(300)
            self.record("cloud_search", f"{panel}: cleared, all {total} are listed again",
                        nav.locator(".azure-row .name").count() == total)

    STEPS = ["folder", "problems", "viewer", "search", "cloud_search", "export_dialog", "analyses", "results", "unlocks", "zfs_unlock", "zfs_history", "mft_search", "apfs_unlock", "mac_xattrs", "linux_xattrs", "mac_times", "exfat_times", "zone_control", "accessibility", "text_spacing", "reflow", "tree", "systemd_journal", "linux_audit", "check_sample", "diff_estimate", "clock_corrected", "recovery_props", "fat_check", "aff4_check", "dmg_check", "fast_job", "unread_dirs", "source_changed", "fat_deleted", "owner", "recycle_bin", "udf_history", "xfs_log", "jffs2_xattrs", "ext_journal", "yara", "artifact_forms", "parallels", "mac_real", "mac_snapshots", "disks", "downloads", "export",
             "add_forms", "menus", "case", "about", "known_bad"]

    def run(self, sizes: list[tuple[int, int]], only: set[str] | None):
        from playwright.sync_api import sync_playwright

        steps = self.STEPS + (["clouds"] if self.clouds else [])
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=os.environ.get("CDEXP_SWEEP_CHANNEL"))   # msedge: Windows' own
            for self.size_index, (width, height) in enumerate(sizes):
                self.tag, self.width, self.height, self.n = f"{width}x{height}", width, height, 0
                for name in steps:
                    if only and name not in only:
                        continue
                    context = browser.new_context(viewport={"width": width, "height": height}, accept_downloads=True)
                    page = context.new_page()
                    errors: list[str] = []
                    page.on("pageerror", lambda e: errors.append(str(e)))
                    page.goto(self.url)
                    page.wait_for_timeout(1500)
                    try:
                        getattr(self, f"step_{name}")(page)
                        self.record(name, "the step ran", True)
                    except Exception as exc:  # noqa: BLE001 (a failed step is recorded; the sweep goes on)
                        self.record(name, "the step ran", False, f"{type(exc).__name__}: {str(exc).splitlines()[0][:200]}")
                        try:
                            self.shot(page, f"{name}-failed")
                        except Exception:  # noqa: BLE001
                            pass
                    if errors:
                        self.record(name, "no script errors on the page", False, "; ".join(errors[:3]))
                    context.close()
            browser.close()

    def sheets(self):
        """Four screenshots to a sheet, each under its name, at most 2000 pixels a side: laid out by the same browser."""
        from html import escape

        from playwright.sync_api import sync_playwright

        out = self.out / "sheets"
        out.mkdir(exist_ok=True)
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=os.environ.get("CDEXP_SWEEP_CHANNEL"))
            page = browser.new_page()
            layout = out / "layout.html"            # a file, so that it may show the files beside it
            for size in sorted({r["size"] for r in self.results if r["size"]}):
                files = sorted(self.shots.glob(f"{size}-*.png"))
                width, height = map(int, size.split("x"))
                for i in range(0, len(files), 4):
                    four = files[i:i + 4]
                    across, down = 1 if len(four) == 1 else 2, 1 if len(four) <= 2 else 2
                    scale = min(1, 2000 / (across * width), (2000 - 30 * down) / (down * height))
                    w, h = int(width * scale), int(height * scale)
                    cells = "".join(f'<div style="float:left;width:{w}px"><p style="height:30px;margin:0;font:14px/30px '
                                    f'sans-serif;color:red">{escape(f.name)}</p><img src="{f.as_uri()}" '
                                    f'style="display:block;width:{w}px;height:{h}px;object-fit:contain;'
                                    f'object-position:top left"></div>' for f in four)
                    layout.write_text(f'<!doctype html><meta charset="utf-8"><body style="margin:0">{cells}',
                                      encoding="utf-8")
                    page.set_viewport_size({"width": across * w, "height": down * (h + 30)})
                    page.goto(layout.as_uri())
                    page.screenshot(path=out / f"{size}-{i // 4 + 1:02d}.png")
            browser.close()
            layout.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", type=Path, default=REPO / ".cache" / "gui-sweep" / time.strftime("%Y%m%d-%H%M%S"),
                        help="where the screenshots, sheets and report go (default: .cache/gui-sweep/<time>, ignored by git)")
    parser.add_argument("--sizes", default="1400x900,1100x750", help="window sizes, WIDTHxHEIGHT, comma-separated")
    parser.add_argument("--steps", help=f"only these steps (comma-separated): {', '.join(Sweep.STEPS + ['clouds'])}")
    parser.add_argument("--clouds", action="store_true", help="also the Azure, AWS and Google Cloud views (read-only)")
    parser.add_argument("--keep", action="store_true", help="keep the test disks and the GUI's config and cache")
    args = parser.parse_args()
    # Made before it is resolved: tools/ci.py starts two sweeps at once in one new folder, and on Windows resolve() of a
    # path whose parent the other sweep makes meanwhile keeps the \\?\ prefix, whose file: URL Chromium refuses
    args.out.mkdir(parents=True, exist_ok=True)
    args.out = args.out.resolve()   # the GUI refuses a relative export folder, rightly
    sizes = [tuple(int(n) for n in s.split("x")) for s in args.sizes.split(",")]
    work = Path(tempfile.mkdtemp(prefix="cdexp-gui-sweep-"))
    sweep = Sweep(args.out, work, args.clouds)
    print(f"sweep: {args.out}")
    try:
        disks = sweep.prepare()
        dated_now(work)
        files = [path for path in (work / "img").rglob("*") if path.is_file()]
        sweep.start_gui()
        sweep.setup_disks(disks)
        sweep.run(sizes, set(args.steps.replace("-", "_").split(",")) if args.steps else None)
        lost = gone(files)
        sweep.tag = ""
        sweep.record("setup", "the test disks are still there at the end", not lost, ", ".join(lost[:10]))
    finally:
        sweep.stop_gui()
        if not args.keep:
            # Windows (Defender, the indexer) can hold a file the GUI has just closed for a moment: try again for a
            # few seconds, and say so if the folder (up to 2 GB of images) is left behind
            for _ in range(10):
                shutil.rmtree(work, ignore_errors=True)
                if not work.exists():
                    break
                time.sleep(1)
            else:
                print(f"sweep: could not remove {work}; delete it by hand", file=sys.stderr)
    sweep.sheets()
    (args.out / "report.json").write_text(json.dumps(sweep.results, indent=2), encoding="utf-8")
    failed = [r for r in sweep.results if not r["ok"]]
    print(f"\n{len(sweep.results) - len(failed)} of {len(sweep.results)} checks passed; sheets in {args.out / 'sheets'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
