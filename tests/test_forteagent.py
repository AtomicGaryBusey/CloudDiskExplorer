"""Forté Agent's news (cdexp/forteagent.py, `cdexp forte-agent`; the MCP server's round r1204, ask 3). The layout is
the CFReDS Hacking Case's Agent 1.93 (2004), made up here: GROUPS.IDX's 16-byte records (the name's offset and its
flags, the order, the group's ID and the name's length), GROUPS.DAT's names, and a group's store named for its ID."""

import types

from cdexp import files, forteagent, ops
from cdexp.index import Index

INI = """[Profile]
FullName="Mr Evil"
EMailAddress="whoknowsme@example.net"
UserName="whoknowsme@example.net"
SavePassword=1
Password="84106D94696F"

[Servers]
NewsServer="news.example.net"
MailServer="smtp.example.net"
POPServer=""
NNTPPort=119
"""

ARTICLE = (b"Path: news.example.net!not-for-mail\r\nFrom: \"Culbert Thomas\" <ct@example.com>\r\n"
           b"Newsgroups: alt.2600.programz\r\nSubject: Lost fosi link\r\nLines: 3\r\n"
           b"X-Newsreader: Microsoft Outlook Express 6.00.2800.1437\r\nMessage-ID: <_JAPc.28@fed1read04>\r\n"
           b"Date: Mon, 2 Aug 2004 17:10:37 -0700\r\nX-Agent-Group: alt.2600.programz\r\n\r\n"
           b"Can someone post the fosi links please.\r\n\r\n\x00\x00\x13multipart/single\x00\x00")
MINE = (b"From: Mr Evil <whoknowsme@example.net>\r\nNewsgroups: alt.2600.programz\r\nSubject: test\r\n"
        b"Message-ID: <1@example.net>\r\nDate: Wed, 25 Aug 2004 10:00:00 -0500\r\n\r\nhello\r\n\x00")


def _groups(entries):
    """GROUPS.IDX and GROUPS.DAT for (name, flags, id) entries."""
    dat, idx = b"", b""
    for order, (name, flags, gid) in enumerate(entries):
        raw = name.encode()
        idx += (len(dat).to_bytes(3, "little") + bytes([flags]) + order.to_bytes(4, "little")
                + gid.to_bytes(3, "little") + bytes([len(raw)]) + b"\x00\x00\x20\x57")
        dat += raw + b"\r\n"
    return idx, dat


ENTRIES = [("24hoursupport.helpdesk", 0x11, 1), ("alt.2600.programz", 0x95, 0x158), ("alt.hack", 0x95, 0x168F),
           ("free.pouting", 0x51, 0x8AE4), ("Trash", 0x19, 1)]


def test_the_account_groups_and_articles():
    who = forteagent.account(INI)
    assert (who["name"], who["address"], who["news_server"], who["news_port"]) == (
        "Mr Evil", "whoknowsme@example.net", "news.example.net", "119")
    assert who["passwords_saved"] == "Password" and "84106D94696F" not in str(who)     # said saved, never given
    idx, dat = _groups(ENTRIES)
    listed = forteagent.groups(idx, dat)
    assert [(g["name"], g["subscribed"], g["folder"], g["store"]) for g in listed] == [
        ("24hoursupport.helpdesk", False, False, "00000001"), ("alt.2600.programz", True, False, "00000158"),
        ("alt.hack", True, False, "0000168F"), ("free.pouting", False, False, "00008AE4"),
        ("Trash", False, True, "00000001")]
    found = forteagent.articles(b"\x00" * 512 + ARTICLE + MINE)
    assert [(a["from"], a["subject"], a["message_id"], a["group"]) for a in found] == [
        ('"Culbert Thomas" <ct@example.com>', "Lost fosi link", "<_JAPc.28@fed1read04>", "alt.2600.programz"),
        ("Mr Evil <whoknowsme@example.net>", "test", "<1@example.net>", None)]
    assert found[0]["body"] == "Can someone post the fosi links please." and found[1]["body"] == "hello"
    assert forteagent.articles(b"\x00\x01FREE BRODBAND\x00<a@b>\x00" * 20) == []        # overview records: not read
    assert forteagent.groups(b"\xff" * 16, b"short") == []                               # an offset past the names


def _command(tmp_path, monkeypatch, contents, **session):
    folder = "/Program Files/Agent/Data"
    rows = [("/", None, "", "dir", 0, 1, 0), ("/Program Files", "/", "Program Files", "dir", 0, 2, 0),
            ("/Program Files/Agent", "/Program Files", "Agent", "dir", 0, 3, 0), (folder, "/Program Files/Agent",
                                                                                  "Data", "dir", 0, 4, 0)]
    for n, (name, blob) in enumerate(contents.items()):
        rows.append((f"{folder}/{name}", folder, name, "file", len(blob), 10 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: iter([contents[row["name"]]]))
    result = ops.run_forte_agent(types.SimpleNamespace(index=ix, volume=None, disk=None, **session), types.SimpleNamespace(), lambda m: None)
    return list(result.rows), result


def test_the_command_in_another_character_set(tmp_path, monkeypatch):
    idx, dat = _groups(ENTRIES)
    near = MINE.replace(b"Mr Evil <whoknowsme@example.net>", b'"whoknowsme@example.net" <other@example.org>').replace(b"<1@", b"<2@")
    found, result = _command(tmp_path, monkeypatch, {"AGENT.INI": INI.replace("Mr Evil", "Иван").encode("cp1251"), "GROUPS.IDX": idx, "GROUPS.DAT": dat,
                                                     "00000158.DAT": MINE.replace(b"hello", b"h\xe9llo") + near},
                             code_pages=lambda: {"ansi": 1251, "source": "/SYSTEM", "basis": "system"})
    assert next(r["name"] for r in found if r["kind"] == "account") == "Иван" and result.summary["old_texts"]["encoding"] == "cp1251"
    first, second = (r for r in found if r["kind"] == "article")
    assert first["body"] == "héllo" and "which is a guess" in first["note"] and second["note"] is None
    assert (first["text_encoding"], first["text_encoding_basis"]) == ("cp1252", "guessed") and "text_encoding" not in second
    assert first["from_this_account"] and not second["from_this_account"]           # the address is another's, whatever the name says


def test_the_command(tmp_path, monkeypatch):
    idx, dat = _groups(ENTRIES)
    found, result = _command(tmp_path, monkeypatch, {
        "AGENT.INI": INI.encode(), "GROUPS.IDX": idx, "GROUPS.DAT": dat,
        "00000158.DAT": b"\x00" * 64 + ARTICLE + MINE, "0000168F.DAT": b"\x00\x01overview\x00" * 30})
    account = next(r for r in found if r["kind"] == "account")
    assert account["server"] == "news news.example.net, port 119, mail smtp.example.net"
    assert account["note"].startswith("saved: Password") and "84106D94696F" not in str(found)
    groups = {r["group"]: r for r in found if r["kind"] == "group"}
    assert set(groups) == {"alt.2600.programz", "alt.hack"}                     # subscribed only, not all listed
    assert groups["alt.2600.programz"]["articles"] == 2 and groups["alt.2600.programz"]["store"] == "00000158.DAT"
    assert "overview records only, which are not read" in groups["alt.hack"]["note"]
    assert [r["group"] for r in found if r["kind"] == "folder"] == ["Trash"] and \
        next(r for r in found if r["kind"] == "folder")["note"] == "no article store"
    mine = [r for r in found if r["kind"] == "article" and r["from_this_account"]]
    assert [r["subject"] for r in mine] == ["test"]
    details = result.summary.pop("account_details")
    assert result.summary == {"folders": 1, "accounts": 1, "groups_listed": 5, "subscribed": 2, "agent_folders": 1,
                              "articles": 2, "from_this_account": 1}
    # the account in the summary and a note, not only a row among the articles (the MCP server's round r1220)
    assert [(d["address"], d["news_server"], d["mail_server"]) for d in details] == [
        (account["address"], "news.example.net", "smtp.example.net")]
    assert any(n.startswith("account in ") and f"<{account['address']}>, news server news.example.net, mail server "
               "smtp.example.net" in n for n in result.notes)
    assert any("subscribed is GROUPS.IDX's flag 0x80, an inference" in n for n in result.notes)


def test_the_commit_security_reviews_cases(tmp_path, monkeypatch):
    """A body of empty lines is bounded by lines, not only characters, and a folded header by its cap; a store many
    GROUPS.IDX records name is read and parsed once."""
    blank = ARTICLE.split(b"\r\n\r\n")[0] + b"\r\n\r\n" + b"\r\n" * 1_000_000 + b"x"

    class Counting:          # each body line looked at is searched once for a binary byte: count them
        def __init__(self, pattern):
            self.pattern, self.searched = pattern, 0

        def search(self, chunk):
            self.searched += 1
            return self.pattern.search(chunk)

        def finditer(self, line):
            return self.pattern.finditer(line)

    counting = Counting(forteagent.BINARY)
    monkeypatch.setattr(forteagent, "BINARY", counting)
    (only,) = forteagent.articles(blank)
    # A count, not a time: the 2-second bound this was (until 2026-12-14) could not fail on a missing cap (0.42 s
    # without it, 0.39 s with it, on the Mac) and failed under load on Windows ARM64 (2.02 s)
    assert counting.searched <= forteagent.MAX_BODY_LINES + 1 and only["body"] is None
    monkeypatch.setattr(forteagent, "BINARY", counting.pattern)
    short = ARTICLE.split(b"\r\n\r\n")[0] + b"\r\n\r\n" + b"a\r\n" * 300 + b"\x00"
    assert forteagent.articles(short)[0]["body"].count("a") == forteagent.MAX_BODY_LINES     # cut by lines
    folded = ARTICLE.replace(b"Subject: Lost fosi link\r\n", b"Subject: s\r\n" + (b" " + b"m" * 100 + b"\r\n") * 100)
    assert len(forteagent.articles(folded)[0]["subject"]) <= forteagent.MAX_HEADER
    folder = "/Program Files/Agent/Data"
    idx, dat = _groups([("alt.2600.programz", 0x95, 0x158)] * 50)
    contents = {"AGENT.INI": INI.encode(), "GROUPS.IDX": idx, "GROUPS.DAT": dat, "00000158.DAT": ARTICLE}
    rows = [("/", None, "", "dir", 0, 1, 0), (folder, "/", "Data", "dir", 0, 4, 0)]
    for n, (name, blob) in enumerate(contents.items()):
        rows.append((f"{folder}/{name}", folder, name, "file", len(blob), 10 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    reads = []
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: reads.append(row["name"]) or
                        iter([contents[row["name"]]]))
    list(ops.run_forte_agent(types.SimpleNamespace(index=ix, volume=None, disk=None), types.SimpleNamespace(),
                             lambda m: None).rows)
    assert reads.count("00000158.DAT") == 1


def test_a_store_named_again_and_the_folder_cap(tmp_path, monkeypatch):
    """The commit security review of e4ca3056: no cache of parsed lists. A store named again points to the group that
    gave its articles; past the folder's article cap no store is read, and the cut is said once."""
    folder = "/Program Files/Agent/Data"
    idx, dat = _groups([("alt.a", 0x95, 0x158), ("alt.b", 0x95, 0x158), ("alt.c", 0x95, 0x159),
                        ("alt.d", 0x95, 0x15A)])
    contents = {"AGENT.INI": INI.encode(), "GROUPS.IDX": idx, "GROUPS.DAT": dat, "00000158.DAT": ARTICLE,
                "00000159.DAT": ARTICLE, "0000015A.DAT": ARTICLE}
    rows = [("/", None, "", "dir", 0, 1, 0), (folder, "/", "Data", "dir", 0, 4, 0)]
    for n, (name, blob) in enumerate(contents.items()):
        rows.append((f"{folder}/{name}", folder, name, "file", len(blob), 10 + n, 0))
    ix = Index(tmp_path / "i")
    ix._reset()
    ix._insert(rows)
    ix._finish({})
    reads = []
    monkeypatch.setattr(files, "stream", lambda volume, disk, row, **_: reads.append(row["name"]) or
                        iter([contents[row["name"]]]))
    monkeypatch.setattr(ops, "MAX_FORTE_ARTICLES", 1)
    result = ops.run_forte_agent(types.SimpleNamespace(index=ix, volume=None, disk=None), types.SimpleNamespace(),
                                 lambda m: None)
    groups = {r["group"]: r for r in result.rows if r["kind"] == "group"}
    assert groups["alt.b"]["note"] == "the same store as alt.a: its 1 article(s) are given there"
    assert groups["alt.c"]["note"] == groups["alt.d"]["note"] == \
        "its store not read: the folder's article cap was reached"
    assert "00000159.DAT" not in reads and "0000015A.DAT" not in reads
    assert sum("later groups' stores not read" in n for n in result.notes) == 1


def test_a_stray_header_line_does_not_cost_the_next_article_its_author():
    """The engineering review's D-443 (2026-12-15): a false header block (a stray Subject: line) that ended on a line
    HEADER_LINE does not match skipped that line; it can be the next article's first header behind a record's
    binary bytes, which only the outer loop strips, so the real article lost its From:."""
    from cdexp import forteagent

    data = (b"Subject: a stray line\n"
            b"\x01\x02From: spy@example.org\n"
            b"Subject: the drop\nMessage-ID: <9@x>\nNewsgroups: alt.test\n\nmeet at noon\n")
    (article,) = forteagent.articles(data)
    assert (article["from"], article["message_id"], article["body"]) == ("spy@example.org", "<9@x>", "meet at noon")


def _article(headers: bytes, body: bytes):
    found, = forteagent.articles(b"From: " + headers + b"\r\nMessage-ID: <1@x>\r\nDate: Wed, 25 Aug 2004 10:00:00 -0500\r\n\r\n" + body + b"\r\n\x00\x01" + b"more")
    return found


def test_an_article_in_its_own_character_set():
    russian, japanese = "Привет, мир", "議事録です"
    plain = b"Content-Type: text/plain; charset="
    found = _article("Иван <i@example.net>\r\nSubject: =?koi8-r?B?8NLJ18XU?=\r\n".encode("koi8-r") + plain + b'"koi8-r"', russian.encode("koi8-r"))
    assert (found["from"], found["subject"], found["body"], found["note"]) == ("Иван <i@example.net>", "Привет", russian, None)
    assert _article(b"a <a@x>\r\n" + plain + b"iso-2022-jp", japanese.encode("iso2022_jp"))["body"] == japanese
    assert _article(b"a <a@x>\r\n" + plain + b"utf-8\r\nContent-Transfer-Encoding: quoted-printable", b"caf=C3=A9 =\r\nnoir")["body"] == "café noir"
    assert _article(b"a <a@x>\r\n" + plain + b"utf-8\r\nContent-Transfer-Encoding: base64", b"0J/RgNC40LLQtdGC")["body"] == "Привет"
    guess = _article(b"a <a@x>\r\nSubject: s", "été".encode("cp1252"))
    assert guess["body"] == "été" and "which is a guess" in guess["note"]
    assert _article(b"a <a@x>\r\nSubject: s", "été".encode())["body"] == "été"
    assert _article(b"a <a@x>\r\nSubject: s", b"one\x1bcut")["body"] == "one"               # ESC alone is of a record, not of text
    assert forteagent.groups(*_groups([("fido7.русский", 0x95, 1)]))[0]["name"] == "fido7.русский"


def test_the_account_s_own_address_is_the_sender_s_not_a_word_of_the_name():
    assert _article(b'"me@example.net" <other@example.org>\r\nSubject: s', b"x")["address"] == "other@example.org"
    assert _article(b"=?utf-8?Q?me=40example.net?= <other@example.org>\r\nSubject: s", b"x")["address"] == "other@example.org"
    assert _article(b"me@example.net (Me)\r\nSubject: s", b"x")["address"] == "me@example.net"


def test_a_guessed_header_of_an_article_says_so():
    found = _article(b"a@b.c\r\nSubject: caf\xe9", b"Hello")
    assert found["subject"] == "caf\u00e9" and found["text_encoding_basis"] == "guessed" and "1 of its headers" in found["note"]
    for headers in (b"a@b.c\r\nSubject: cafe\r\nX-Other: caf\xe9", b"a@b.c\r\nSubject: caf\xe9\r\nContent-Type: text/plain; charset=iso-8859-1"):      # a header that no row shows; a named set
        found = _article(headers, b"Hello")
        assert "text_encoding" not in found and found["note"] is None
