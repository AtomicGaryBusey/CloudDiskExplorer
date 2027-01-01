"""Maildir (cdexp/maildir.py, in `cdexp mail`). The folders are written by Python's own mailbox module, which keeps to the
format's description; names as Dovecot writes them are made here."""

import bz2
import gzip
import mailbox
import os
import types

import pytest

from cdexp import files, maildir, mbox, ops
from cdexp.gui.server import FEATURES
from cdexp.index import Index

TEXT = b"From: Ann <ann@x.example>\nTo: bob@x.example\nSubject: %s\nDate: Tue, 19 Jun 2012 14:39:34 -0700\nMessage-ID: <%s@x>\n\nThe keys are under the mat.\n"
PARTED = (b"From: Ann <ann@x.example>\nSubject: parts\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"b1\"\n\n--b1\n"
          b"Content-Type: text/plain\n\nSee it.\n--b1\nContent-Type: application/zip; name=\"a.zip\"\nContent-Disposition: attachment; "
          b"filename=\"a.zip\"\nContent-Transfer-Encoding: base64\n\nAAECAw==\n--b1--\n")
BOX = "/home/ann/Maildir"

try:
    from compression.zstd import compress as zstd_of            # Python 3.14
except ImportError:
    try:
        import zstandard

        def zstd_of(data: bytes) -> bytes:
            return zstandard.ZstdCompressor().compress(data)
    except ImportError:
        zstd_of = None
ZSTD_HERE = zstd_of is not None


def text(subject: str) -> bytes:
    return TEXT % (subject.encode(), subject.encode())


def session_of(tmp_path, monkeypatch, contents: dict, deleted=()):
    """An index with these files; one whose contents are an exception cannot be read, and a folder is a name that ends in /."""
    rows, folders = [("/", None, "", "dir", 0, 5, 0)], set()
    for path, data in contents.items():
        parts = path.strip("/").split("/")
        for n in range(1, len(parts) + path.endswith("/")):
            folder = "/" + "/".join(parts[:n])
            if folder not in folders:
                folders.add(folder)
                rows.append((folder, folder.rsplit("/", 1)[0] or "/", parts[n - 1], "dir", 0, 10 + len(rows), 0))
        if not path.endswith("/"):
            rows.append((path, path.rsplit("/", 1)[0] or "/", parts[-1], "file", len(data) if isinstance(data, bytes) else 9, 5000 + len(rows),
                         int(path in deleted)))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})

    def stream(_volume, _disk, row, *args, **kwargs):
        data = contents[row["path"]]
        if isinstance(data, Exception):
            raise data
        yield from (data[at:at + 1000] for at in range(0, len(data), 1000))
    monkeypatch.setattr(files, "stream", stream)
    return types.SimpleNamespace(index=ix, case_insensitive=False, disk=None, volume=None)


def mail(session, path=None, **more):
    result = ops.run_mail(session, types.SimpleNamespace(path=path, **more), lambda m: None)
    return list(result.rows), result


@pytest.mark.parametrize("colon", ["!", pytest.param(":", marks=pytest.mark.skipif(os.name == "nt", reason="no file name on Windows has a colon"))])
def test_what_pythons_mailbox_writes_is_read(colon, tmp_path, monkeypatch):
    box = mailbox.Maildir(tmp_path / "Maildir")
    box.colon = colon               # what stands before the flags: Python's own setting, for Windows
    for subject, flags, where in (("read", "S", "cur"), ("answered", "RS", "cur"), ("thrown away", "ST", "cur"), ("just in", "", "new")):
        message = mailbox.MaildirMessage(text(subject))
        message.set_subdir(where)
        message.set_flags(flags)
        box.add(message)
    sent = mailbox.MaildirMessage(text("sent"))
    box.add_folder("Work.Sent").add(sent)
    contents = {f"{BOX}/{p.relative_to(tmp_path / 'Maildir').as_posix()}" + "/" * p.is_dir(): b"" if p.is_dir() else p.read_bytes()
                for p in (tmp_path / "Maildir").rglob("*")}
    rows, result = mail(session_of(tmp_path, monkeypatch, contents))
    assert {(r["subject"], r["folder"], r["orphan"]) for r in rows} == {
        ("read", "INBOX", False), ("answered", "INBOX", False), ("thrown away", "INBOX", True), ("just in", "INBOX", False),
        ("sent", "Work/Sent", False)}
    row = {r["subject"]: r for r in rows}
    assert row["read"]["note"].startswith("read (its file name: 2,S)") and row["answered"]["note"].startswith("answered, read (its file name: 2,RS)")
    assert row["thrown away"]["orphan_basis"] == "marked deleted (the T of its file name), not yet removed"
    assert row["just in"]["note"].startswith("in new: its folder has not been opened since it was put there")
    assert {(r["store"], r["user"], r["from"], r["date"]) for r in rows} == {(BOX, "ann", "Ann <ann@x.example>", "2012-06-19T21:39:34Z")}
    import time
    year = time.gmtime().tm_year
    assert all(r["delivered"][:4] in (str(year), str(year - 1), str(year + 1)) for r in rows)
    # one store for the inbox and the folders below it: whose mail it is, its Sent folder says
    (store,) = result.summary["per_store"]
    assert (store["store"], store["messages"], store["folders"], store["owner"]) == (BOX, 5, 2, "ann@x.example")
    assert result.summary["clients_not_read"] == {} and "mail-maildir" in FEATURES


def test_the_name_says_when_and_how_long():
    at = 1340141974 * 10**9
    for name, said in (("1340141974.M20046P2137.mx,S=2123,W=2160:2,RS", (at + 20046000, 2123, "RS")),
                       ("1340141974.2137_1.mx", (at, None, None)), ("1340141974.V801I4M7.mx:2,", (at + 7000, None, "")),
                       ("1340141974.M5P1.mx,S=9;2,S", (at + 5000, 9, "S")), ("1340141974.M5P1.mx\uf0222,Fab", (at + 5000, None, "Fab")),
                       ("letter", (None, None, None)), ("1.a:2,S", (None, None, "S"))):
        found = maildir.said_by_name(name)
        assert (found["at"], found["size"], found["flags"]) == said, name


def test_a_cut_a_packed_and_a_strange_file(tmp_path, monkeypatch):
    whole = text("whole")
    session = session_of(tmp_path, monkeypatch, {
        f"{BOX}/new/": b"", f"{BOX}/tmp/1340141974.a": text("in tmp"),
        f"{BOX}/cur/1340141974.a,S={len(whole)}:2,S": whole,
        f"{BOX}/cur/1340141974.b,S={len(PARTED)}:2,": PARTED[:-20],
        f"{BOX}/cur/1340141974.c,S=5:2,": text("longer"),
        f"{BOX}/cur/1340141974.d,S={len(text('gz'))}:2,": gzip.compress(text("gz")),
        f"{BOX}/cur/1340141974.e:2,": bz2.compress(text("bz")),
        f"{BOX}/cur/1340141974.f:2,": gzip.compress(PARTED)[:-60],
        f"{BOX}/cur/1340141974.g:2,": b"Dovecot-LZ4\r*\x9b\xc5", f"{BOX}/cur/1340141974.h:2,": b"CRYPTED\x03\x07\x02",
        f"{BOX}/cur/notes": b"buy milk\n", f"{BOX}/cur/none": b"", f"{BOX}/cur/lost": OSError("a lost sector"),
        f"{BOX}/cur/gone": text("gone")}, deleted=(f"{BOX}/cur/gone",))
    rows, result = mail(session)
    row = {r["identifier"].split("/")[1].split(",")[0].split(":")[0]: r for r in rows if r["identifier"].startswith("cur/")}
    assert set(row) == {*(f"1340141974.{c}" for c in "abcdef"), "gone"}
    assert row["1340141974.a"]["cut_short"] is None and row["1340141974.a"]["delivered"].startswith("2012-06-19T21:39:34")
    assert row["1340141974.b"]["cut_short"].startswith(f"the message: cut short: {len(PARTED) - 20} bytes are here, and its file name says {len(PARTED)}")
    assert row["1340141974.c"]["cut_short"] is None and "and its file name says 5: changed since" in row["1340141974.c"]["note"]
    assert [row[f"1340141974.{c}"]["subject"] for c in "de"] == ["gz", "bz"] and row["1340141974.d"]["cut_short"] is None
    assert row["1340141974.f"]["subject"] == "parts" and "its compressed data ends early" in row["1340141974.f"]["cut_short"]
    assert row["gone"]["deleted"] is True and row["1340141974.a"]["deleted"] is False
    (tmp,) = [r for r in rows if r["identifier"].startswith("tmp/")]
    assert tmp["note"].startswith("in tmp: it was being written")
    for said in ("1 message(s) not read: cur/lost: ", "(compressed with LZ4): cur/1340141974.g", "(encrypted by Dovecot (mail_crypt)): cur/1340141974.h",
                 "(does not begin as a message): cur/notes", "(empty): cur/none"):
        assert any(said in note for note in result.notes), (said, result.notes)


def test_what_is_asked_for_is_what_is_read(tmp_path, monkeypatch):
    contents = {f"{BOX}/{name}": text(name) for name in ("cur/1:2,S", "cur/2:2,S", "new/3", ".Old/cur/4:2,", ".Old/new/5")}
    session = session_of(tmp_path, monkeypatch, {**contents, "/mail/bob/cur/6:2,": text("bob"), "/mail/bob/new/": b"", "/src/cur/7": text("no Maildir")})

    def subjects(*path, **more):
        return sorted(r["subject"] for r in mail(session, list(path) or None, **more)[0])
    assert subjects() == [".Old/cur/4:2,", ".Old/new/5", "bob", "cur/1:2,S", "cur/2:2,S", "new/3"]
    assert subjects(BOX) == [".Old/cur/4:2,", ".Old/new/5", "cur/1:2,S", "cur/2:2,S", "new/3"]
    assert subjects(f"{BOX}/.Old") == [".Old/cur/4:2,", ".Old/new/5"] and subjects(f"{BOX}/new") == ["new/3"]
    assert subjects(f"{BOX}/cur/2:2,S") == ["cur/2:2,S"]
    assert subjects(f"{BOX}/new", f"{BOX}/cur/2:2,S") == ["cur/2:2,S", "new/3"]           # a folder of the store, and one file of another
    assert subjects(f"{BOX}/cur", f"{BOX}/cur/2:2,S") == ["cur/1:2,S", "cur/2:2,S"]
    rows, _ = mail(session, message=[f"{BOX}#cur/1:2,S"])
    assert [r["body"] for r in rows] == ["The keys are under the mat."]


def test_a_message_can_be_asked_for_by_its_name_which_is_long():
    from cdexp.gui.analysis import _message_ok

    name = f".{'w' * 200}/cur/1340141974.M20046P2137V000000000000FD00I0000000000A1B2C3_0.mail.x.example,S=2123,W=2160:2,RS"
    assert _message_ok(name) and _message_ok(f"{BOX}#{name}") and not _message_ok("x" * 801)


def test_whose_a_store_is():
    from cdexp.analyses.mail import _user_of

    assert [_user_of(p) for p in ("/home/ann", "/home/ann/Maildir", "/var/mail/bob", "/var/spool/mail/bob", "/spool/mail/bob", "/root/Maildir",
                                  "/Users/cy/Old.mbox/mbox", "/srv/home/ann", "/rooted/x")] == ["ann", "ann", "bob", "bob", "bob", "root", "cy", None, None]


def test_a_store_of_which_nothing_can_be_read_is_not_an_empty_one(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", f"{BOX}/cur/1": OSError("a lost sector"), "/mail/bob/cur/": b"", "/mail/bob/new/": b""})
    rows, result = mail(session)
    assert rows == [] and result.summary["stores_not_read"] == 1 and result.summary["empty_stores"] == 1
    assert any(n.startswith("1 of 2 mail store(s) not read") for n in result.notes)


@pytest.mark.parametrize("pack", [gzip.compress, bz2.compress])
def test_files_made_to_be_large_fill_no_memory_and_hide_no_other(tmp_path, monkeypatch, pack):
    """What is read of a store in all is bounded, and past that the start of every message still is."""
    monkeypatch.setattr(maildir, "MAX_BYTES", 100_000)
    monkeypatch.setattr(maildir, "HEADERS", 2_000)
    monkeypatch.setattr(maildir.mbox, "MAX_MESSAGE", 50_000)
    bomb = pack(text("bomb") + b"\0" * 5_000_000)
    contents = {f"{BOX}/new/": b"", **{f"{BOX}/cur/{n}": bomb for n in range(4)}, f"{BOX}/cur/5": text("large") + b"y" * 60_000, f"{BOX}/cur/6": text("last")}
    read = []
    real = maildir.mbox.message
    monkeypatch.setattr(maildir.mbox, "message", lambda raw, *a, **k: read.append(len(raw)) or real(raw, *a, **k))
    rows, _ = mail(session_of(tmp_path, monkeypatch, contents))
    assert [r["subject"] for r in rows] == ["bomb"] * 4 + ["large", "last"]
    assert max(read) <= 50_000 and sum(read) <= 100_000 + 50_000 + 5 * 2_000
    assert all("of its" in r["cut_short"] for r in rows[:5]) and rows[5]["cut_short"] is None
    assert "only the first 2000 of its" in rows[4]["cut_short"]


def test_one_message_too_large_says_how_large_it_is(tmp_path, monkeypatch):
    monkeypatch.setattr(maildir.mbox, "MAX_MESSAGE", 5_000)
    data = text("large") + b"y" * 60_000
    ((row,), _) = mail(session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", f"{BOX}/cur/5": data}))
    assert f"{len(data)} bytes: only the first 5000 parsed" in row["note"] and "From line" not in row["note"]
    assert "only the first 5000 of its" in row["cut_short"]


def test_a_store_that_lies_in_a_maildirs_folder_is_read_as_the_store_it_is(tmp_path, monkeypatch):
    """A folder's name is anyone's to choose: `cur` and `new` made beside an mbox must not hide what is in it."""
    both = b"".join(b"From x Tue Jun 19 21:39:00 2012\n" + text(s) + b"\n" for s in ("first", "second"))
    session = session_of(tmp_path, monkeypatch, {"/m/new/": b"", "/m/cur/archive": both, "/m/cur/1": text("a message"), "/m/cur/old.pst": b"!BDN no more of it"})
    assert sorted(r["subject"] for r in mail(session, ["/m/cur/archive"])[0]) == ["first", "second"]
    rows, result = mail(session)
    assert sorted(r["subject"] for r in rows) == ["a message", "first"]
    assert any((r["note"] or "").startswith("the file holds more than this message: it is an mbox") for r in rows)
    for path in (None, ["/m"], ["/m/cur/old.pst"]):
        assert "/m/cur/old.pst" in str(mail(session, path)[1].summary["store_numbers"]) + str(mail(session, path)[1].summary["per_store"]), path


def test_a_maildir_of_a_shadow_copy_that_cannot_be_read_ends_no_run(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", f"{BOX}/cur/1": OSError("a lost sector"), "/a.mbox": b"From x\n" + text("other")})
    session.label = "1@vss1"
    session.volume = types.SimpleNamespace(label="1@vss1", fs_type="ntfs")
    rows, result = mail(session)
    assert [r["subject"] for r in rows] == ["other"] and result.summary["stores_not_read"] == 1


def test_files_that_fail_after_much_was_read_count_too(tmp_path, monkeypatch):
    monkeypatch.setattr(maildir, "MAX_BYTES", 100_000)
    monkeypatch.setattr(maildir, "HEADERS", 2_000)
    read = [0]

    def stream(_volume, _disk, row, *args, **kwargs):
        for _ in range(60):
            read[0] += 1000
            yield b"Subject: x\n\n".ljust(1000)
        raise OSError("a lost sector")
    session = session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", **{f"{BOX}/cur/{n}": b"" for n in range(50)}})
    monkeypatch.setattr(files, "stream", stream)
    _, result = mail(session)
    assert read[0] <= 100_000 + 60_000 + 50 * 3_000


def test_a_message_is_asked_for_by_a_name_with_a_number_sign_or_a_space_and_by_its_files_number(tmp_path, monkeypatch):
    """The MCP server's question on STORE#IDENTIFIER: a file name can hold a "#" anywhere, and end in a space."""
    from cdexp.gui.analysis import _message_ok

    names = {f"{BOX}/cur/a#b": "one", f"{BOX}/cur/c#": "two", f"{BOX}/cur/d ": "three", f"{BOX}/cur/e": "four"}
    session = session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", **{path: text(s) for path, s in names.items()}})
    rows = {r["subject"]: r for r in mail(session)[0]}
    for path, subject in names.items():
        inside, ref = path[len(BOX) + 1:], rows[subject]["file_ref"]
        assert ref[0] == "@" and ref[1:].isdigit()
        for asked in (inside, f"{BOX}#{inside}", f"1#{inside}", ref, f"1#{ref}", f"{BOX}#{ref}"):
            got, result = mail(session, message=[asked])
            assert _message_ok(asked) and [r["subject"] for r in got] == [subject], asked
            assert not any("not found" in n for n in result.notes), asked
    assert mail(session, message=["2#" + rows["one"]["file_ref"]])[0] == []
    assert not _message_ok("#7") and not _message_ok(f"{BOX}#") and not _message_ok("7#") and not _message_ok("#")


def test_a_maildir_that_dovecot_wrote_is_read_as_doveadm_says(tmp_path, monkeypatch):
    """make-maildir-dovecot.sh: Dovecot 2.3.21's own folders and file names, and what `doveadm fetch` says of each message."""
    import json
    import lzma
    from datetime import datetime, timezone
    from pathlib import Path

    from cdexp import cli

    fixtures = Path(__file__).parent / "fixtures"
    monkeypatch.setattr(cli, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "config")
    image, out = tmp_path / "mail.img", tmp_path / "mail.json"
    image.write_bytes(lzma.decompress((fixtures / "maildir-dovecot.img.xz").read_bytes()))
    cli.main(["mail", str(image), "--format", "json", "-o", str(out)])
    listed = {row["subject"]: row for row in map(json.loads, out.read_text(encoding="utf-8").splitlines())}
    said = {m["hdr.subject"]: m for m in json.loads((fixtures / "maildir-dovecot.json").read_text(encoding="utf-8"))["messages"]}
    assert len(said) == 14
    assert set(said) - set(listed) <= (set() if ZSTD_HERE else {"Packed with zstd"}) and set(listed) <= set(said)
    words = {"\\Seen": "read", "\\Answered": "answered", "\\Flagged": "flagged", "\\Draft": "a draft", "\\Deleted": "marked deleted"}
    seconds = lambda text: int(datetime.fromisoformat(text[:19]).replace(tzinfo=timezone.utc).timestamp())  # noqa: E731
    for subject, row in listed.items():
        dovecot, note = said[subject], row["note"] or ""
        assert row["folder"] == dovecot["mailbox"]
        assert seconds(row["modified"]) == int(dovecot["date.received.unixtime"])
        assert seconds(row["delivered"]) == int(dovecot["guid"].split(".")[0])      # the time in the file's name
        flags = set(dovecot["flags"].split())
        assert row["orphan"] == ("\\Deleted" in flags)
        assert ("$Forwarded" in flags) == ("keywords: $Forwarded" in note) and ("in new: " in note) == ("\\Recent" in flags and "#" not in subject)
        given = set(note.split("(its file name")[0].split("; ")[-1].strip().split(", ")) if "its file name: 2," in note else set()
        assert given - {"not read"} == {words[f] for f in flags if f in words}
        assert "its file name says" not in note                                     # the size there is the message's own
    assert "keywords: $Forwarded, Invoice" in listed["Flagged, with a keyword"]["note"]
    assert listed["Packed with gzip"]["body_length"] and not listed["Packed with gzip"]["cut_short"]


def test_keywords_that_cannot_be_named_are_given_as_letters(tmp_path, monkeypatch):
    session = session_of(tmp_path, monkeypatch, {
        f"{BOX}/new/": b"", f"{BOX}/cur/1:2,Sab": text("inbox"), f"{BOX}/dovecot-keywords": b"0 Mine\n99 Far\nx\n1 \n" + b"2 " + b"y" * 99_999,
        f"{BOX}/.Sent/new/": b"", f"{BOX}/.Sent/cur/2:2,Sa": text("sent"), f"{BOX}/.Sent/dovecot-keywords": OSError("lost")})
    held = {r["subject"]: r["note"] for r in mail(session)[0]}
    assert "keywords: Mine, b (its name is not known)" in held["inbox"] and "keywords: a (its name is not known)" in held["sent"]


PACKERS = [gzip.compress, bz2.compress] + [zstd_of] * ZSTD_HERE


@pytest.mark.parametrize("pack", PACKERS)
def test_a_packed_file_of_several_pieces_is_read_whole_and_a_bomb_or_damage_harms_nothing(tmp_path, monkeypatch, pack):
    """Programs read such a file as one: what a second piece held was left out without a word."""
    import os

    monkeypatch.setattr(mbox, "MAX_MESSAGE", 400_000)
    noise = os.urandom(150_000).hex().encode()
    session = session_of(tmp_path, monkeypatch, {
        f"{BOX}/new/": b"", f"{BOX}/cur/1": pack(text("a bomb") + b"\0" * 20_000_000), f"{BOX}/cur/2": pack(text("cut") + noise)[:-9],
        f"{BOX}/cur/3": pack(text("two")) + pack(b"the second piece"), f"{BOX}/cur/4": pack(text("then plain")) + b"plain" * 5,
        f"{BOX}/cur/5": pack(text("many")) + pack(b"") * 300, f"{BOX}/cur/6": pack(text("cut in two")) + pack(noise)[:-9]})
    monkeypatch.setattr(maildir.zstdframe, "MAX_FRAMES", 100)
    held = {r["subject"]: r for r in mail(session, bodies=True)[0]}
    assert set(held) == {"a bomb", "cut", "two", "then plain", "many", "cut in two"}
    assert held["two"]["body"].endswith("the second piece") and held["two"]["cut_short"] is None
    for subject, why in (("a bomb", "only the first 400000"), ("cut", "ends early"), ("then plain", ""), ("many", "more than 100 compressed pieces"),
                         ("cut in two", "ends early")):
        assert held[subject]["cut_short"] and why in held[subject]["cut_short"], subject


@pytest.mark.skipif(not ZSTD_HERE, reason="no zstd decoder")
def test_work_on_damaged_zstd_counts_toward_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(maildir, "MAX_BYTES", 300_000)
    monkeypatch.setattr(maildir, "HEADERS", 1000)
    bad = {f"{BOX}/cur/{n}": b"(\xb5\x2f\xfd\xff\xff\xff\xff" for n in range(10)}
    session = session_of(tmp_path, monkeypatch, {f"{BOX}/new/": b"", **bad, f"{BOX}/cur/z": text("last") + b"x" * 5000})
    (row,) = mail(session)[0]
    assert "only the first 1000 of its" in row["cut_short"]
