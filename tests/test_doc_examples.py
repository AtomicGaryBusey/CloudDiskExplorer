"""The docs' command examples, run. test_docs_audit parses them; this runs each one that can run offline.

Every `cdexp` line in a code block of a tracked Markdown file (but CHANGELOG, TODO) is run through cli.main, as a
POSIX shell would pass it (its redirections done here), in a folder of its own holding files with the names the docs
use: small fixtures and images made by the tests' own helpers. Disk names such as web01 are saved in the test's own
configuration. Where a fixture lacks a path, volume or password an example names, ADAPT gives what stands in for it.

An example that is not run is in SKIP with the reason. A new one is run as written, so it fails here until it works or
is given a stand-in or a reason. Nothing may reach the network or start a program, and nothing may be written outside
the test's temporary folders: both are blocked while the examples run.

SHOWN holds what the docs show of the output (labels, columns, notes, messages): each string must still be in that
document and be printed by the command.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import gzip
import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import fixturecopy
import pytest
from test_docs_audit import doc_examples

from cdexp import cli

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"

# -- what is not run ----------------------------------------------------------------------------------------------

# (a pattern searched in the command, why it is not run)
SKIP = [
    (r"^cdexp azure ", "needs an Azure subscription"),
    (r"^cdexp aws ", "needs an AWS account"),
    (r"^cdexp gcp ", "needs a Google Cloud project"),
    (r"--keyvault", "needs Azure Key Vault"),
    (r'^cdexp add \S+ "ebs://', "saves an EBS source, which reads the AWS profile"),
    (r"^cdexp gui", "starts the GUI server and runs until stopped"),
    (r"^(?:\.venv[/\\]\w+[/\\])?cdexp doctor$", "starts the helper programs it checks"),
    (r"--bek |--recovery-password ", "no BitLocker volume among the fixtures"),
    (r"^cdexp check-image ipod_nano_virgin\.aff", "reads every page of the AFF fixture, 15 s of this test's minute "
                                                   "(test_aff.py checks it)"),
    (r"^v/bin/cdexp validation ", "runs test suites, for many minutes"),
    (r"postgresql://|--set nsrl ", "needs a PostgreSQL database (test_hashset_pg.py covers it)"),
    (r"^cdexp carve ", "needs PhotoRec"),
    (r"^cdexp unified-log ", "no unified logs among the fixtures"),
    (r"^cdexp zfs-history ", "no saved ZFS disk among the fixtures"),
    (r"^cdexp sqlite ", "the example databases are not among the fixtures"),
    (r"^cdexp reg web01 ", "the fixture web01 has no registry hive"),
    (r"^cdexp hashsets add nsrl ", "needs NIST's set, a database of many gigabytes"),
    (r"^cdexp hashset web01 -v 1 --set nsrl ", "needs the registered set nsrl"),
    (r"^cdexp mail-diff ", "needs a disk with a shadow copy and mail"),
    (r"^cdexp dedup ", "no Data Deduplication volume among the fixtures"),
    (r"^cdexp (reiserfs-deleted|f2fs-deleted) ", "no saved ReiserFS or F2FS disk among the fixtures"),
    (r"^cdexp udf-history ", "no saved UDF disc among the fixtures"),
    (r"^cdexp (xfs-deleted|xfs-log|mlog) ", "no saved XFS or ReFS disk among the fixtures"),
    (r"^cdexp pageranges web01$", "needs an Azure page blob: a local image has no written ranges"),
]


def reason_to_skip(command: str) -> str | None:
    return next((why for pattern, why in SKIP if re.search(pattern, command)), None)


# -- stand-ins ----------------------------------------------------------------------------------------------------

# (a pattern searched in the command, {a word of it: the word run instead}). Every rule that matches is applied.
ADAPT = [
    # web01 is an NTFS disk with shadow copies and a change journal (history.vhd). Where an example names Windows
    # folders and files, which that fixture lacks, a zip with those paths stands in ("tree").
    (r"^cdexp find web01 .*--with (user-ea|acl)", {"web01": "linux"}),
    (r"^cdexp find web01 .*--with compressed-end", {"web01": "meta", "1": "0"}),
    (r"^cdexp (ls|find|tree|cat|cp) web01 (?!.*(@|:Zone))", {"web01": "tree", "1": "0"}),
    (r"^cdexp stat web01 ", {"web01": "meta", "/Users/alice/Downloads/invoice.pdf": "/invoice.pdf", "1": "0",
                             "@115912": "/invoice.pdf"}),
    (r":Zone\.Identifier\"", {"web01": "traps", "1": "0",
                             "/Users/alice/Downloads/invoice.pdf:Zone.Identifier": "/names/a:b:realstream",
                             "/Users/alice/Downloads/invoice.pdf": "/names/a:b"}),
    (r"@115912", {"web01": "meta", "1": "0", "@115912": "/invoice.pdf"}),
    (r"^cdexp (index|collect|timeline|volinfo) .*web01", {"1": "0"}),
    (r"^cdexp cat --slack web01 ", {"web01": "meta", "/Users/alice/report.docx": "/$UpCase"}),
    (r"web01 /Users/alice$", {"web01": "meta", "/Users/alice": "/$Extend"}),
    (r" secret\.7z", {"secret.7z": "tests/fixtures/archives/encrypted-names.7z"}),
    (r"^cdexp read web01", {"1": "0", "at:32256": "at:65536"}),
    (r"^cdexp diff web01 ", {"3@vss1": "0@vss1", "3": "0"}),
    (r"^cdexp index-slack web01 /Users", {"/Users": "/"}),
    (r"inner:web01#1:", {"inner:web01#1:/Users/bob/Downloads/loot.7z": "inner:tree#0:/Users/bob/Downloads/loot.7z"}),
    (r"inner:vm-disk#1:", {"inner:vm-disk#1:/Users/bob/Downloads/loot.7z": "inner:tree#0:/Users/bob/Downloads/loot.7z"}),
    # FAT volumes
    (r"usb01", {"1": "0", "at:32256": "at:512", "/report.doc": "/config/NOTES.txt"}),
    # Linux images
    (r"-t (aws|gcp|azure)-linux", {"app01": "linux", "db01": "linux"}),
    (r"^cdexp cp test-linux", {"/evidence-test": "/home/alice"}),
    (r"^cdexp yara webserver", {"/var/www": "/var/log", "~/rules/": "~/rules/"}),
    (r"lvm:VulnOSv2-vg/root", {"lvm:VulnOSv2-vg/root": "0"}),
    # db01: the LUKS volume is the whole fixture disk; the one with a detached header is another fixture (FAT holding
    # the header at volume 0, the data at volume 1)
    (r"^cdexp unlock db01 .*--header", {"db01": "detached", "0": "1", "1:/luks/osluksheader": "0:/luks/header.img",
                                        "...": "azvhd-test-passphrase"}),
    (r"^cdexp unlock db01  ?-v 1 ", {"1": "0", "...": "azvhd-test-passphrase"}),
    # macOS
    (r"^cdexp cat mac .*setup\.pkg", {"mac": "xattrs",
                                      "/Users/alice/Downloads/setup.pkg:com.apple.quarantine":
                                      "/dl.txt:com.apple.quarantine",
                                      "/Users/alice/Downloads/setup.pkg:com.apple.metadata:kMDItemWhereFroms":
                                      "/dl.txt:com.apple.metadata:kMDItemWhereFroms"}),
    (r"^cdexp collect mac ", {"1:apfs4": "0:apfs0"}),
    (r"^cdexp diff mac tm ", {"tm": "mac", "1:apfs4": "0:apfs0", "1:apfs0@snap3": "0:apfs0@snap1",
                              "/2026-10-20-165427.backup/Data": "/"}),
    (r"^cdexp (diff mac|collect mac)", {"mac": "snaps"}),
    # files the fixtures name differently, or hold less than the example names
    (r"loot\.7z /docs/plan\.xlsx", {"/docs/plan.xlsx": "/docs/notes.txt"}),
    (r"^cdexp ls case\.E01", {"1": "0", "/Users": "/"}),
    (r"^cdexp stat phone\.L01", {"/Raw Data/.../com.apple.PowerManagement.plist/com.apple.PowerManagement.plist":
                                 "/Docs/hello.txt"}),
    (r"^cdexp unlock evidence\.ad1 .*--password-stdin", {"evidence.ad1": "evidence-pw.ad1"}),
    (r"^cdexp unlock evidence\.ad1 .*--keyfile", {"evidence.ad1": "evidence-cert.ad1"}),
    (r"spaces:data1\+data2#SqlData", {"spaces:data1+data2#SqlData": "spaces:data1+data2#Mirror1"}),
    (r"#SqlData,copy=1", {"spaces:data1+data2+data3+data4#SqlData,copy=1":
                          "spaces:data1+data2+data3+data4#Mirror1,copy=1"}),
    (r"Laptop\.sparsebundle", {"/cases/42/Laptop.sparsebundle": "Laptop.dmg"}),
    (r"^cdexp unlock evidence -v image", {"case42.pw": "dmg.pw"}),
    (r"^cdexp doc-meta .* pc ", {"pc": "web01", "1@vss1": "0@vss1", "/$Recycle.Bin": "/"}),
    (r"^cdexp mail laptop", {"laptop.E01": "mail.zip"}),
    (r"^cdexp (info|cp) test-win", {"test-win": "tree"}),
]


def adapt(command: str, argv: list[str]) -> list[str]:
    for pattern, words in ADAPT:
        if re.search(pattern, command):
            argv = [words.get(word, word) for word in argv]
    return argv


# -- what the docs show of the output -----------------------------------------------------------------------------

# (document, the command as the doc has it, strings both the document and the command's output hold)
CLI = "docs/user-guide/cli.md"
FIRST = "docs/user-guide/first-steps.md"
SHOWN = [
    (FIRST, "cdexp info practice", ["volumes:", "  [0]     1.4M fat    whole disk @0"]),
    (FIRST, "cdexp check-image practice", ["verified: True"]),
    (CLI, "cdexp info web01", ["source:", "size:", "vhd:      fixed VHD,", "volumes:", "  [0]", "ntfs", " @"]),
    (CLI, "cdexp info case.E01", ["image:    EnCase image (EWF-E01, 2 segment files; fixed disk; case number 'case42'; "
                                  "evidence number '7'; examiner 'Contoso IR'; acquired ",
                                  "description:      app01", "case number:      case42", "evidence number:  7",
                                  "examiner:         Contoso IR", "notes:", "acquired:", "media:            ",
                                  "segment files:    2", "set GUID:", "stored MD5:       ", "stored SHA-1:     "]),
    (CLI, "cdexp check-image case.E01", ["segments: 2", "media: ", " chunks of ", "case number: case42",
                                         "chunks checked: ", "damaged chunks: 0", "md5 check: matches",
                                         "sha1 check: matches", "verified: True"]),
    (CLI, "cdexp stat web01 -v 1 /Users/alice/Downloads/invoice.pdf",
     ["path                ", "kind                file", "size                ", "ref                 ",
      "deleted             False", "created              ", "modified             ", "changed (metadata)   ",
      "accessed             ", "$FILE_NAME created   ", "$FILE_NAME modified  ", "$FILE_NAME changed   ",
      "$FILE_NAME accessed  ", "time pattern         ", "zone                 none: local times are not shown; set one with `cdexp zone ",
      "file type            ", "attributes           0x20 (archive)"]),
    (CLI, "cdexp check-archive tampered-basic.zip", ["zip archive", "6 checked: 5 ok, 0 bad, 1 warning, 0 unchecked",
                                                     "[warning] /readme.txt: the local header differs from the central "
                                                     "directory: name 'README.TXT'"]),
    (CLI, "cdexp unlock -v 0 --password-file case42.pw secret.7z",
     ["password checked: /readme.txt decrypts and matches its CRC-32", "password saved to "]),     # then how it is private: by platform
    (CLI, "cdexp zone usb01 America/Chicago", ["volume 0: America/Chicago (set by the examiner for the whole disk)"]),
    (CLI, "cdexp stat usb01 /report.doc", ["modified", " local ",
                                           "(set by the examiner for the whole disk)"]),
    (CLI, "cdexp diff history.vhd history.vhd -a 0@vss1 -b 0 --deleted --label-a \"shadow copy 1\" --label-b live",
     ["D /$Orphan/g1.txt   (not in A: made and deleted between them)", "M /$MFT   (size 262144 -> 2621440)",
      "+ /late.txt", "+ /mid.txt"]),
    (CLI, "cdexp info mac", ["[0:apfs1]", "apfs (locked) APFS volume 'ENC', encrypted (FileVault), password hint '"]),
    (CLI, "cdexp mail laptop.E01", ["store,store_index,user,deleted,folder,orphan,orphan_basis,kind,newsgroups,subject,sender,from,",
                                                     ",False,,mail,,"]),
    (CLI, "cdexp check-volume web01", ["mftmirr: 4 records compared", "boot: match (",
                                       "badclus: 0 bad cluster(s)", "dirdata: ", " directories with an unnamed $DATA "
                                       "attribute", "allocation: ", "used cluster(s) no file owns", "$Boot 8192 bytes; "
                                       "cluster size 4096 (default)", "ram slack: not checked (--ram-slack)",
                                       "slack: file system slack ", "; volume slack ", "reparse: ",
                                       " files with reparse points", "objid: ", " files with object IDs",
                                       "finding(s)"]),
    (CLI, "cdexp check-disk web01", ["partitions: ", "gpt: ", "written ranges from: ", "unexplained: "]),
    (CLI, "cdexp check-times web01", ["mftmirr: records compared 4", "i30: directories ", "entries checked ",
                                      "unreadable directories ", "usn: journal records ",
                                      "files created in the journal window ", "logfile: log records ",
                                      "files whose creation the log still holds ", "finding(s)"]),
]

# -- the files ----------------------------------------------------------------------------------------------------

EXAMPLES = {}
for _doc, _line, _command in doc_examples():
    EXAMPLES.setdefault(_doc.replace("\\", "/"), []).append((_line, _command.strip()))


def _tar(name: str, folder: Path, only: tuple[str, ...] = ()) -> Path:
    """The files of an archive fixture, unpacked flat; with `only`, those, and no further than the last of them."""
    out = folder / name.split(".")[0]
    with tarfile.open(FIXTURES / name) as tar:
        for member in tar:
            if member.isfile() and (not only or Path(member.name).name in only):
                target = out / Path(member.name).name          # flat, and never outside `out`
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, open(target, "wb") as dst:
                    fixturecopy.copyfileobj(src, dst, piece=1 << 16)     # pool disks are GBs of zeros
                if only and all((out / n).exists() for n in only):
                    break
    return out


def _member(folder: Path, pattern: str) -> Path:
    """The first file of an unpacked archive matching `pattern`, macOS's "._" companions aside."""
    return next(p for p in sorted(folder.rglob(pattern)) if not p.name.startswith("._"))


def _password(name: str) -> str:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))["password"]


@pytest.fixture(scope="module")
def desk(tmp_path_factory):
    """One folder with every file the examples name, under the names they use. Removed with the module: pytest keeps
    a session's factory folders, and these are a few hundred MB."""
    import test_l01

    work = tmp_path_factory.mktemp("unpacked")
    desk = tmp_path_factory.mktemp("desk")

    def put(source, name):
        (desk / name).parent.mkdir(parents=True, exist_ok=True)
        os.link(source, desk / name) if Path(source).is_relative_to(work) else fixturecopy.copy(source, desk / name)

    def unpack(source, name):
        fixturecopy.unpack(FIXTURES / source, desk / name)

    # the two that are gigabytes of mostly zeros, each in a thread of its own beside the rest (zlib and lzma release
    # the lock): 6 s less
    threads = ThreadPoolExecutor(2)

    def history():
        with gzip.open(FIXTURES / "history.vhd.gz") as src, open(desk / "history.vhd", "wb") as dst:
            fixturecopy.copyfileobj(src, dst, piece=1 << 16)      # larger pieces, seconds less

    big = threads.submit(history)
    # Two of the four members: every slab of the mirror spaces has a copy on them, and no example opens the other two
    spaces = threads.submit(_tar, "spaces-mirror.tar.xz", work, only=("m1.vhdx", "m2.vhdx"))
    # NTFS, FAT, ext, LUKS
    unpack("ntfs-meta.img.gz", "meta.img")
    unpack("ntfs-traps.img.gz", "traps.img")
    unpack("fat32-names.img.gz", "usb.img")
    unpack("linux-ext4.img.gz", "linux.img")
    unpack("luks2.img.gz", "luks.img")
    unpack("luks-detached.img.gz", "detached.img")
    unpack("optical-udf.img.gz", "winsrv.img")
    unpack("optical-xorriso.iso.gz", "ubuntu.iso")
    # most Linux install media are hybrids, with a partition table in the ISO's system area: info then names the
    # trees "iso", "iso:joliet", as the examples do
    with open(desk / "ubuntu.iso", "r+b") as fh:
        fh.seek(446)
        fh.write(bytes([0, 0, 2, 0, 0x83, 0, 3, 0]) + (64).to_bytes(4, "little") + (64).to_bytes(4, "little"))
        fh.seek(510)
        fh.write(b"\x55\xaa")
    unpack("retro/test.d64.gz", "game-disk.d64")
    put(FIXTURES / "floppies" / "f720.td0", "old-backup.td0")
    put(FIXTURES / "ntfs1-gen0.aff", "ipod_nano_virgin.aff")
    # Apple
    dmg = _tar("dmg-encrypted.tar.xz", work)
    put(_member(dmg, "*-udzo.dmg"), "Laptop.dmg")
    (desk / "dmg.pw").write_text(_password("dmg-encrypted.json") + "\n", encoding="utf-8")
    put(_member(_tar("apfs-encrypted.tar.xz", work), "*.sparseimage"), "mac.sparseimage")
    (desk / "mac.pw").write_text(_password("apfs-encrypted.json") + "\n", encoding="utf-8")
    put(_member(_tar("apfs-snapshots.tar.xz", work), "*.dmg"), "snaps.dmg")
    put(_tar("mac-xattrs.tar.xz", work) / "hfs.dmg", "xattrs.dmg")
    # Storage Spaces
    pool = spaces.result()
    for i in (1, 2):
        put(pool / f"m{i}.vhdx", f"data{i}.vhdx")
    # virtual disks
    vhdx = _tar("avhdx-win11.tar.xz", work)
    put(vhdx / "base.vhdx", "vm.vhdx")
    put(sorted(vhdx.glob("base_*.avhdx"))[0], "checkpoint.avhdx")
    sets = _tar("vhds-win11.tar.xz", work)
    for f in sets.glob("*.avhdx"):
        put(f, f.name)
    put(sets / "set.vhds", "shared.vhds")
    # EnCase, AFF4, AD1, L01
    put(FIXTURES / "ewf" / "encase6-split.E01", "case.E01")
    put(FIXTURES / "ewf" / "encase6-split.E02", "case.E02")
    for part in ("encase6-split.E01", "encase6-split.E02"):          # the first-steps page opens it where it is
        put(FIXTURES / "ewf" / part, f"tests/fixtures/ewf/{part}")
    aff4 = _tar("aff4-sets.tar.gz", work)
    put(aff4 / "zlib.aff4", "Base-Linear.aff4")
    put(aff4 / "snappy.aff4", "Base-Linear_2.aff4")
    ad1 = _tar("ad1-sets.tar.xz", work)
    put(ad1 / "small.ad1", "evidence.ad1")
    put(ad1 / "small-pw.ad1", "evidence-pw.ad1")
    put(ad1 / "small-cert.ad1", "evidence-cert.ad1")
    key = json.loads((FIXTURES / "ad1-sets.json").read_text(encoding="utf-8"))["test_private_key_der_base64"]
    (desk / "cert-key.pem").write_bytes(base64.b64decode(key))
    (desk / "pw.txt").write_text("cdexp-test-only\n", encoding="utf-8")
    (desk / "known-files.txt").write_text("d41d8cd98f00b204e9800998ecf8427e  empty\n", encoding="utf-8")
    data, entries = test_l01.sample()
    test_l01.write_l01(desk / "phone.L01", data, entries)
    # raw CD images
    session2 = work / "session2.iso"
    fixturecopy.unpack(FIXTURES / "optical-session2.iso.gz", session2)
    cd = work / "rawcd"
    cd.mkdir()
    subprocess.run([sys.executable, str(FIXTURES / "make-rawcd.py"), str(desk / "ubuntu.iso"), str(cd),
                    str(session2), "11700"], check=True, capture_output=True)
    for source, name in (("mixed.bin", "game.bin"), ("sub.mdf", "disc.mdf"), ("sub.mds", "disc.mds"),
                         ("clone.img", "disc.img"), ("clone.ccd", "disc.ccd")):
        put(cd / source, name)
    (desk / "game.cue").write_text((cd / "mixed.cue").read_text(encoding="utf-8").replace("mixed.bin", "game.bin"),
                                   encoding="utf-8")
    # archives, under the names the docs give them
    archives = FIXTURES / "archives"
    for source, name in (("basic.zip", "triage.zip"), ("solid.7z", "loot.7z"), ("mszip.cab", "update.cab"),
                         ("solid.7z", "tests/fixtures/archives/solid.7z"),
                         ("encrypted-names.7z", "tests/fixtures/archives/encrypted-names.7z")):
        put(archives / source, name)
    (desk / "case42.pw").write_text("infected\n", encoding="utf-8")
    tampered = (archives / "basic.zip").read_bytes().replace(b"readme.txt", b"README.TXT", 1)
    (desk / "tampered-basic.zip").write_bytes(tampered)
    log = work / "auth.log"
    log.write_bytes(b"Jan  1 00:00:00 host sshd[1]: Accepted publickey for alice\n")
    with tarfile.open(desk / "logs.tar.gz", "w:gz") as tar:
        tar.add(log, "var/log/auth.log")
    with zipfile.ZipFile(desk / "tree.zip", "w") as z:
        for name in ("Windows/System32/config/SYSTEM", "Windows/System32/config/SOFTWARE",
                     "Windows/System32/winevt/Logs/System.evtx",
                     "Users/alice/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
                     "Users/alice/Downloads/invoice.pdf", "Users/alice/dropper.ps1",
                     "ProgramData/Microsoft/Windows/Start Menu/Programs/a.lnk", "EvidenceTest/a.txt"):
            z.writestr(name, "x\n")
        z.writestr("Windows/System32/drivers/etc/hosts", "127.0.0.1 localhost\n")
        z.write(archives / "solid.7z", "Users/bob/Downloads/loot.7z")
    (work / "web01.vhdx").write_bytes((desk / "vm.vhdx").read_bytes())
    with zipfile.ZipFile(desk / "evidence.zip", "w", zipfile.ZIP_DEFLATED) as z:
        z.write(work / "web01.vhdx", "images/web01.vhdx")
    with zipfile.ZipFile(desk / "mail.zip", "w") as z:
        z.writestr("Users/alice/AppData/Roaming/Thunderbird/Profiles/a.default/Mail/Local Folders/Inbox.msf", "")
        z.writestr("Users/alice/AppData/Roaming/Thunderbird/Profiles/a.default/Mail/Local Folders/Inbox", "From a@example.com Mon Jan  1 00:00:00 2024\n"
                   "From: a@example.com\nTo: b@example.com\nSubject: hello\n\nbody\n\n")
    (desk / "home" / "rules").mkdir(parents=True)
    (desk / "home" / "rules" / "a.yar").write_text('rule r { strings: $a = "plain" condition: $a }\n',
                                                   encoding="utf-8")
    for name in ("web01.sas", "disk.sas"):
        (desk / name).write_text("history.vhd\n", encoding="utf-8")
    big.result()
    threads.shutdown()
    for name in ("data1", "data2"):
        (desk / f"{name}.sas").write_text(f"{name}.vhdx\n", encoding="utf-8")
    (desk / "images").mkdir()
    put(desk / "meta.img", "images/lab.vhd")
    for name in ("before.vhd", "after.vhd"):         # diff --hash-estimate's pair
        put(desk / "history.vhd", name)
    yield desk
    fixturecopy.remove(desk, "the docs' example files")
    fixturecopy.remove(work, "the fixtures unpacked for the docs' examples")


# The disks the examples take as saved already.
SAVED = {"practice": "case.E01", "web01": "history.vhd", "web01-march": "history.vhd", "meta": "meta.img", "traps": "traps.img",
         "usb01": "usb.img", "usb": "usb.img", "tree": "tree.zip", "webserver": "linux.img", "linux": "linux.img",
         "app01": "linux.img", "db01": "luks.img", "test-linux": "linux.img", "winsrv": "winsrv.img",
         "ubuntu": "ubuntu.iso", "mac": "mac.sparseimage", "snaps": "snaps.dmg", "xattrs": "xattrs.dmg",
         "detached": "detached.img", "data1": "data1.vhdx", "data2": "data2.vhdx"}


# -- nothing leaves the test --------------------------------------------------------------------------------------

_allowed: list[str] = []      # while not empty: the folders that may be written to


def _audit(event, args):
    if not _allowed:
        return
    if event == "open":
        path, mode, flags = args
        writes = isinstance(mode, str) and set(mode) & set("wax+") \
            or mode is None and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
        paths = [path] if writes else []
    elif event in ("os.mkdir", "os.remove", "os.rmdir"):
        paths = [args[0]]
    elif event == "os.rename":
        paths = [args[0], args[1]]
    elif event == "sqlite3.connect":
        paths = [args[0]]
    else:
        return
    for path in paths:
        if isinstance(path, int):
            continue
        text = os.path.normcase(os.path.abspath(os.fsdecode(path).removeprefix("\\\\?\\")))
        if (text == os.path.normcase(os.path.abspath(os.devnull)) or "__pycache__" in text or ":memory:" in text
                or text.startswith(tuple(_allowed))):
            continue
        raise AssertionError(f"wrote outside the test's folders: {event} {path!r}")


sys.addaudithook(_audit)


# Where the Azure, AWS and Google Cloud tools and libraries look for who is signed in: empty places for every example, so
# one that asks cannot find the account of whoever runs the tests
SIGNED_IN = ("AZURE_CONFIG_DIR", "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "CLOUDSDK_CONFIG")


@pytest.fixture
def offline(monkeypatch, tmp_path):
    for name in [n for n in os.environ if n.startswith(("AWS_", "AZURE_", "CLOUDSDK_", "GOOGLE_", "GCLOUD_"))]:
        monkeypatch.delenv(name)
    nobody = tmp_path / "nobody-signed-in"
    nobody.mkdir()
    for name in SIGNED_IN:
        monkeypatch.setenv(name, str(nobody / name.lower()))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    # the examiner's own cdexp settings; set first, so that what cli.main sets for an option is undone too
    for name in ("CDEXP_DEBUG", "CDEXP_STRICT_SOURCE", "CDEXP_URL"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    monkeypatch.setenv("COLUMNS", "80")     # help text as on any machine, and argparse does not ask the console
    monkeypatch.setenv("LINES", "24")

    def refused(*args, **kwargs):
        raise AssertionError(f"reached for the network or a program: {args[:2]}")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, refused)
    monkeypatch.setattr(socket, "getaddrinfo", refused)
    real = subprocess.Popen

    class Popen(real):                  # git alone runs: cdexp asks it which commit a checkout is
        def __init__(self, args, *rest, **kwargs):
            if isinstance(args, str) or os.path.basename(args[0]).lower() not in ("git", "git.exe"):
                refused(args)
            super().__init__(args, *rest, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", Popen)


# -- the run ------------------------------------------------------------------------------------------------------

def split(command: str) -> tuple[list[str], str | None, str | None, bool]:
    """(argv, the file stdin comes from, the file stdout goes to, appended) as a POSIX shell reads `command`. What
    follows a pipe or && is another program's."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=True)
    lex.whitespace_split, lex.commenters = True, ""
    words, argv, stdin, stdout, append = list(lex), [], None, None, False
    at = 0
    while at < len(words):
        word = words[at]
        if word in ("|", "&&", "||", ";"):
            break
        if word in (">", ">>"):
            stdout, append, at = words[at + 1], word == ">>", at + 2
        elif word == "<":
            stdin, at = words[at + 1], at + 2
        else:
            argv.append(word)
            at += 1
    return argv[1:], stdin, stdout, append


def raw_line(doc: str, line: int) -> str:
    """The example's whole line(s), redirections included."""
    lines = (ROOT / doc).read_text(encoding="utf-8").splitlines()

    def code(at: int) -> str:
        return re.sub(r"\s#.*$", "", lines[at - 1].strip())       # without its comment, as doc_examples reads it

    text = code(line)
    while text.endswith(("\\", "`", "^")):
        line += 1
        text = text[:-1].rstrip() + " " + code(line)
    return re.sub(r"^(?:\$ |PS> |> )", "", text)


class _Out(io.TextIOWrapper):
    def __init__(self):
        super().__init__(io.BytesIO(), encoding="utf-8", newline="\n", write_through=True)

    def text(self) -> str:
        return self.buffer.getvalue().decode("utf-8", "replace")


def names_in(argv: list[str]) -> set[str]:
    """The saved disks a command line names: a word, or a part of one (inner:NAME#..., spaces:NAME+NAME#...)."""
    return {part for word in argv for part in re.split(r"[:#=,+]", word) if part in SAVED}


def run(argv: list[str], stdin: str | None) -> tuple[object, str, str]:
    """(exit status, stdout, stderr) of cli.main."""
    out, err = _Out(), _Out()
    held = sys.stdin
    sys.stdin = io.TextIOWrapper(io.BytesIO(Path(stdin).read_bytes() if stdin else b""), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                status = cli.main(argv)
            except SystemExit as exc:
                status = exc.code
            except Exception as exc:        # said as a failure of this example, not the end of the test
                status = f"{type(exc).__name__}: {exc}"
    finally:
        sys.stdin = held
    return status, out.text(), err.text()


# An exit status that is right for the stand-in: the AFF4 fixtures store no hash, so there is nothing to verify against
STATUS = {"cdexp check-image Base-Linear.aff4": "check-image: the image did not verify (see above)"}

# Commands an example needs run before it
BEFORE = {"cdexp seal fingerprints": [["seal", "key", "--passphrase-stdin"]]}


@pytest.mark.parametrize("doc", sorted(EXAMPLES))
def test_the_examples_run(doc, desk, offline, tmp_path, monkeypatch):
    here = tmp_path / "desk"
    shutil.copytree(desk, here, copy_function=os.link)
    monkeypatch.chdir(here)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(here / "home"))
    # one parser for every command here: building it anew for each took a fifth of this test's time
    monkeypatch.setattr(cli, "build_parser", functools.cache(cli.build_parser))
    lines = []
    for line, command in EXAMPLES[doc]:
        if not reason_to_skip(command):
            full = raw_line(doc, line)
            argv, stdin, stdout, append = split(full[full.index("cdexp"):] if "| cdexp" in full else full)
            lines.append((line, command, full, adapt(command, argv), stdin, stdout, append))
    # only the disks this document's examples name: saving all of them for every document took 30 s
    for name in sorted(set().union(*(names_in(argv) for _, _, _, argv, *_ in lines))):
        status, _, err = run(["add", name, SAVED[name]], None)
        assert not status, f"saving {name}: {err}"
    wrong, outputs = [], {}
    home = os.path.dirname(str(cli.CONFIG))
    _allowed[:] = [os.path.normcase(os.path.abspath(p)) + os.sep for p in (str(tmp_path), home)]
    try:
        for line, command, full, argv, stdin, stdout, append in lines:
            if "| cdexp" in full:           # the pipe into cdexp: a local image's path for the access URL
                stdin = here / "piped"
                stdin.write_text("history.vhd\n", encoding="utf-8")
            if argv[:1] == ["yara"] and importlib.util.find_spec("yara_x") is None:
                continue        # the yara extra is not installed: that example alone is left out
            for first in BEFORE.get(command, []):
                run(first, str(here / "pw.txt"))
            status, out, err = run(argv, stdin)
            if stdout:
                with open(stdout, "a" if append else "w", encoding="utf-8") as fh:
                    fh.write(out)
            outputs[command] = out + err
            if (status or 0) != STATUS.get(command, 0):   # status None is success
                last = "\n    ".join(err.strip().splitlines()[-3:])  # the message is not always the last line
                wrong.append(f"{doc}:{line}: {command}\n    ran {argv}\n    status {status!r}: {last}")
    finally:
        _allowed.clear()
    assert not wrong, "examples that fail:\n" + "\n".join(wrong)

    # spacing aside: a column is as wide as the longest label of the file at hand
    def flat(text: str) -> str:
        return re.sub(r"[ \t]+", " ", text)

    document, unmatched = flat((ROOT / doc).read_text(encoding="utf-8")), []
    for name, command, strings in SHOWN:
        if name != doc:
            continue
        assert command in outputs, f"{doc}: SHOWN names a command that was not run: {command}"
        stale = [s for s in strings if flat(s) not in document]
        missing = [s for s in strings if flat(s) not in flat(outputs[command])]
        if stale:
            unmatched.append(f"{command}: {doc} no longer shows {stale}: update SHOWN")
        if missing:
            unmatched.append(f"{command}: shown {missing}, not printed:\n{outputs[command][:3000]}")
    assert not unmatched, "\n".join(unmatched)


def test_every_skip_and_stand_in_is_used():
    commands = [command for found in EXAMPLES.values() for _line, command in found]
    assert len(commands) > 190, "the examples are no longer found: the extractor needs a look"
    stale = [p for p, _ in SKIP + ADAPT if not any(re.search(p, c) for c in commands)]
    assert not stale, f"SKIP or ADAPT patterns no example matches: {stale}"


def test_the_guards_refuse(offline, tmp_path):
    _allowed[:] = [os.path.normcase(str(tmp_path)) + os.sep]
    try:
        (tmp_path / "inside").write_text("x", encoding="utf-8")
        with pytest.raises(AssertionError, match="outside"):
            open(ROOT / "never-made", "w", encoding="utf-8")
        with pytest.raises(AssertionError, match="network"):
            socket.create_connection(("example.com", 80), timeout=1)
        with pytest.raises(AssertionError, match="program"):
            subprocess.run([sys.executable, "-c", ""])
        for name in SIGNED_IN:          # nobody is signed in there
            assert Path(os.environ[name]).is_relative_to(tmp_path) and not Path(os.environ[name]).exists()
    finally:
        _allowed.clear()
    assert not (ROOT / "never-made").exists()


def test_a_shell_line_is_split():
    assert split("cdexp cat a '/x y' > out.bin") == (["cat", "a", "/x y"], None, "out.bin", False)
    assert split("cdexp ls a >> t") == (["ls", "a"], None, "t", True)
    assert split("cdexp unlock a --password-stdin < pw.txt") == (["unlock", "a", "--password-stdin"], "pw.txt", None,
                                                               False)
    assert split("cdexp collect a --dry-run | less") == (["collect", "a", "--dry-run"], None, None, False)
    assert split("cdexp ls 'inner:web01#1:/a' /") == (["ls", "inner:web01#1:/a", "/"], None, None, False)
