"""PowerShell's PSReadLine history (pshistory.py)."""

from cdexp import pshistory


def test_commands_join_continued_lines_and_keep_their_first_line_number():
    text = "whoami\r\nGet-ChildItem `\r\n  -Recurse `\r\n  C:\\x\r\n\r\nping 10.0.2.2\nunfinished `\n"
    found, more = pshistory.commands(text)
    assert found == [(1, "whoami"), (2, "Get-ChildItem \n  -Recurse \n  C:\\x"), (6, "ping 10.0.2.2"), (7, "unfinished ")]
    assert more == 0 and pshistory.commands("") == ([], 0) and pshistory.commands("\n \n") == ([], 0)


def test_commands_past_the_bound_are_counted(monkeypatch):
    monkeypatch.setattr(pshistory, "MAX_COMMANDS", 3)
    found, more = pshistory.commands("a\nb\nc\nd\ne `\nf\n")
    assert [c for _, c in found] == ["a", "b", "c"] and more == 2


def test_the_program_a_command_would_start():
    cases = {
        "bettercap -eval \"caplets.update; q\"": ("bettercap", "program"),
        ".\\Tools\\nmap.exe -sS 10.0.2.0/24": ("nmap.exe", "program"),
        "& 'C:\\Program Files\\7-Zip\\7z.exe' a x.7z": ("7z.exe", "program"),
        "C:/Windows/System32/PING.EXE dfir.science | Out-File p.txt": ("ping.exe", "program"),
        "ipconfig /flushdns; arp -a": ("ipconfig", "program"),
        ". .\\profile.ps1": ("profile.ps1", "script"),
        "python script.py": ("python", "program"),
        "Get-ChildItem -Recurse": (None, "cmdlet"),
        "cd C:\\Users": (None, "built-in"),
        "if ($x) { ping a }": (None, "built-in"),
        "$x = 1": (None, "expression"),
        "[System.IO.File]::ReadAllText('a')": (None, "expression"),
        "'just a string'": (None, "expression"),
        "42": (None, "expression"),
        "   ": (None, "empty"),
        "&": (None, "empty"),
    }
    for command, expected in cases.items():
        assert pshistory.program(command) == expected, command


def test_only_psreadline_history_files_match():
    base = "/Users/x/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/"
    assert pshistory.HISTORY.match(base + "ConsoleHost_history.txt")
    assert pshistory.HISTORY.match(base.upper() + "Visual Studio Code Host_history.txt")
    assert not pshistory.HISTORY.match(base + "notes.txt")
    assert not pshistory.HISTORY.match(base + "sub/ConsoleHost_history.txt")


def test_the_history_of_every_profile_is_read_and_says_whose_it_is(tmp_path, monkeypatch):
    """Our audit of 2027-01-01: with SYSTEM's history on the volume (a shell started as SYSTEM) the answer was "none found"."""
    import types

    from cdexp import ops
    from test_shortcuts import _session

    end = "/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    of = {"/Users/ann": "ann", "/Windows/System32/config/systemprofile": "SYSTEM", "/Windows/SysWOW64/config/systemprofile": "SYSTEM",
          "/Windows/ServiceProfiles/NetworkService": "NetworkService", "/Windows.old/Users/bob": "bob",
          "/Users/bob/Documents/Users/ann": None, "/Users/ann/AppData/Local/Temp/x": None, "/Windows/ServiceProfiles/a/b": None,
          "/Windows/System32/config/systemprofile/x": None, "/Profiles/kim": None}            # a copy, or a profile on another path: whose is not known
    session = _session(tmp_path, monkeypatch, {folder + end: f"whoami {n}\n".encode() for n, folder in enumerate(of)})
    result = ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None)
    rows = list(result.rows)
    assert {r["history"].removesuffix(end): r["user"] for r in rows} == of and len(rows) == len(of)


def test_the_analysis_sets_a_programs_run_times_beside_its_lines(tmp_path, monkeypatch):
    """The MCP server's eval round r1205: PSReadLine's history has no times, and an agent lined its lines up with
    Prefetch by hand. Each command gets the program it would start and that program's Prefetch runs: candidates,
    said to be the program's and not the line's."""
    import types

    from cdexp import ops
    from test_shortcuts import _session

    base = "/Users/x/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
    history = ("bettercap -version\r\nGet-Date\r\n& 'C:\\Tools\\A Very Long Program Name Indeed Here.exe' go\r\n"
               "ping 10.0.2.2 `\r\n  -n 1\r\nnever-ran-anything.exe\r\n" + "x" * 20000 + "\r\n")
    contents = {f"{base}/ConsoleHost_history.txt": history.encode("utf-8-sig"),
                f"{base}/notes.txt": b"not a history",
                "/Users/y/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": b"whoami\n"}
    session = _session(tmp_path, monkeypatch, contents)
    prefetch = [
        {"executable": "BETTERCAP.EXE", "run_count": 5, "run_times": ["2021-04-28T17:24:05Z", "2021-04-28T17:17:44Z"]},
        {"executable": "BETTERCAP.EXE", "run_count": 2, "run_times": ["2021-04-28T17:20:00Z"]},      # another path
        {"executable": "PING.EXE", "run_count": 3, "run_times": ["2021-04-30T01:07:08Z"]},
        {"executable": "A VERY LONG PROGRAM NAME INDE", "run_count": 1, "run_times": ["2021-04-29T00:00:00Z"]},
    ]
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    result = ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None)
    rows = list(result.rows)
    mine = [r for r in rows if r["user"] == "x"]
    assert [r["line"] for r in mine] == [1, 2, 3, 4, 6, 7]
    by = {r["line"]: r for r in mine}
    assert (by[1]["program"], by[1]["first_word"]) == ("bettercap", "program")
    assert by[1]["prefetch_executables"] == ["BETTERCAP.EXE"] and by[1]["prefetch_run_count"] == 7
    assert by[1]["prefetch_run_times"] == ["2021-04-28T17:24:05Z", "2021-04-28T17:20:00Z", "2021-04-28T17:17:44Z"]
    assert (by[2]["first_word"], by[2]["program"], by[2]["prefetch_run_times"]) == ("cmdlet", None, None)
    assert by[3]["prefetch_executables"] == ["A VERY LONG PROGRAM NAME INDE"]         # Prefetch's 29 characters
    assert by[4]["command"] == "ping 10.0.2.2 \n  -n 1" and by[4]["prefetch_run_count"] == 3
    assert by[6]["program"] == "never-ran-anything.exe" and by[6]["prefetch_run_times"] is None
    assert len(by[7]["command"]) == 16384 and "20000 characters" in by[7]["note"]
    assert [r["command"] for r in rows if r["user"] == "y"] == ["whoami"]
    assert result.summary == {"files": 2, "commands": 7, "programs": 6, "with_run_times": 3, "problems": 0}
    assert any("records NO times" in n for n in result.notes)
    assert any("candidates for when a line ran, never the line's own time" in n for n in result.notes)
    named = ops.run_ps_history(session, types.SimpleNamespace(path=[base, "/nope"]), lambda m: None)
    assert {r["user"] for r in named.rows} == {"x"} and "not found: /nope" in named.notes



def test_a_line_is_paired_with_a_run_only_where_the_counts_agree(tmp_path, monkeypatch):
    """The MCP server's round r1218 (W10 r1 item 9): each line listed every run of its program, and which went with
    which was guessed. Where one history alone runs a program, as many times as Prefetch counts runs with each time
    kept, its k-th line is given its k-th run as likely_run, an inference said; elsewhere none."""
    import types

    from cdexp import ops
    from test_shortcuts import _session

    base = "/Users/x/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    other = "/Users/y/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    session = _session(tmp_path, monkeypatch, {base: b"nmap -sn 10.0.2.0/24\nnmap -A 10.0.2.2\nping a\nwhoami\n",
                                               other: b"whoami\n"})
    prefetch = [{"executable": "NMAP.EXE", "run_count": 2, "run_times": ["2021-04-28T17:30:00Z", "2021-04-28T17:10:00Z"]},
                {"executable": "PING.EXE", "run_count": 9, "run_times": ["2021-04-30T01:07:08Z"]},     # counts differ
                {"executable": "WHOAMI.EXE", "run_count": 2, "run_times": ["2021-04-29T00:00:00Z",
                                                                           "2021-04-28T00:00:00Z"]}]     # two users
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    rows = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    likely = {(r["user"], r["line"]): r["likely_run"] for r in rows}
    assert likely[("x", 1)].startswith("2021-04-28T17:10:00Z: an inference, as this is its 1 of 2 lines")
    assert likely[("x", 2)].startswith("2021-04-28T17:30:00Z: an inference, as this is its 2 of 2 lines")
    assert likely[("x", 3)] is None and likely[("x", 4)] is None and likely[("y", 1)] is None
    # each line left unpaired says why, in the counts' terms (the MCP server's round r1221: the 4th nmap line, none)
    why = {(r["user"], r["line"]): r["why_no_likely_run"] for r in rows}
    assert why[("x", 1)] is None and why[("x", 2)] is None
    assert why[("x", 3)].startswith("1 lines run it, Prefetch counts 9 runs: more runs than lines")
    assert why[("x", 4)] == why[("y", 1)] == "2 histories run it: which line was which run is not known"
    # our commit security review of 83a8f8a4: "nmap" and "nmap.exe" are one program (three lines against two runs:
    # none paired), and a history not read whole turns every pairing off
    (tmp_path / "b").mkdir()
    session = _session(tmp_path / "b", monkeypatch, {base: b"nmap -sn a\nnmap.exe -A b\nnmap c\n"})
    rows = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert all(r["likely_run"] is None for r in rows)
    assert all(r["why_no_likely_run"].startswith("3 lines run it, Prefetch counts 2 runs: more lines than runs")
               for r in rows)
    # x's history runs whoami once, and Prefetch counts one run; y's history is cut short before its own whoami: the
    # pairing would rest on x's being the only one, which the part not read could deny
    (tmp_path / "c").mkdir()
    session = _session(tmp_path / "c", monkeypatch, {base: b"whoami\n", other: b"Get-Date\nwhoami\n"})
    one_run = [{"executable": "WHOAMI.EXE", "run_count": 1, "run_times": ["2021-04-29T00:00:00Z"]}]
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=one_run))
    whole = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert all(r["likely_run"] is None for r in whole)              # two histories run it: none paired
    from cdexp import pshistory

    monkeypatch.setattr(pshistory, "MAX_COMMANDS", 1)                # y's second line is not read
    cut = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert [r["command"] for r in cut if r["user"] == "x"] == ["whoami"]
    assert all(r["likely_run"] is None for r in cut)
    assert {r["why_no_likely_run"] for r in cut if r["program"]} == {
        "a history was not read whole, so no line is paired with a run"}
    # our commit security review of 5306a5a3: "nmap" resolving to NMAP.EXE and NMAP.COM, "nmap.exe" to NMAP.EXE
    # alone, are keys that share an entry: the lines of one are runs the other's count leaves out, so none is paired
    monkeypatch.setattr(pshistory, "MAX_COMMANDS", 10000)
    (tmp_path / "d").mkdir()
    session = _session(tmp_path / "d", monkeypatch, {base: b"nmap -sn a\nnmap.exe -A b\n"})
    both = [{"executable": "NMAP.EXE", "run_count": 1, "run_times": ["2021-04-28T17:10:00Z"]},
            {"executable": "NMAP.COM", "run_count": 1, "run_times": ["2021-04-28T17:30:00Z"]}]
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=both))
    rows = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert all(r["likely_run"] is None for r in rows)
    assert all(r["why_no_likely_run"].startswith("its Prefetch entries share a name") for r in rows)

def test_prefetch_that_cannot_be_read_is_said_and_the_lines_still_come(tmp_path, monkeypatch):
    import types

    from cdexp import ops
    from test_shortcuts import _session

    path = "/Users/x/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    session = _session(tmp_path, monkeypatch, {path: b"ping a\n"})

    def broken(s, o, l):
        raise SystemExit("no Prefetch folder")

    monkeypatch.setattr(ops, "run_prefetch", broken)
    result = ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None)
    assert [r["command"] for r in result.rows] == ["ping a"]
    assert any(n.startswith("Prefetch not read, so no run times are given: no Prefetch folder") for n in result.notes)


from test_gui import env, server, vol_url  # noqa: E402,F401 (fixtures)


def test_the_gui_offers_it_and_runs_it(server, fat_image, monkeypatch):  # noqa: F811
    import types

    from cdexp import ops
    from cdexp.gui import analysis
    from cdexp.gui import server as gui_server

    assert analysis.KINDS["ps-history"][0] is None and "ps-history" in gui_server.FEATURES
    server.json("POST", "/api/disks", {"name": "t", "url": str(fat_image)}, expect=201)
    label = next(v["label"] for v in server.json("GET", "/api/disks/t")["volumes"] if v["fs_type"] == "fat")
    job = server.json("POST", vol_url("t", label, "index"), {}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    asked = []
    real = ops.run_ps_history

    def watched(session, opts, log):
        asked.append(opts.path)
        return real(session, opts, log)

    monkeypatch.setattr(ops, "run_ps_history", watched)
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=[]))
    job = server.json("POST", vol_url("t", label, "analysis/ps-history"), {}, expect=202)["job"]
    done = server.wait_job(job["id"])
    assert done["status"] == "done" and done["kind"] == "analysis", done        # no history on this image: no rows
    job = server.json("POST", vol_url("t", label, "analysis/ps-history"), {"path": ["/Windows"]}, expect=202)["job"]
    assert server.wait_job(job["id"])["status"] == "done"
    assert asked == [None, ["/Windows"]]


def test_pairing_scales_with_many_programs(tmp_path, monkeypatch):
    """Our commit security review of 7a0359fa: the overlap check scanned every program per line, quadratic in a
    crafted history's lines (200,000 allowed). 20,000 lines of 20,000 programs, each with one run, are read in seconds
    (the scan took minutes), each line paired."""
    import types

    from cdexp import ops
    from cdexp.analyses import winruns
    from test_shortcuts import _session
    from workcount import at_most

    base = "/Users/x/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
    names = [f"tool{n}" for n in range(20000)]
    session = _session(tmp_path, monkeypatch, {base: "".join(f"{n} go\n" for n in names).encode()})
    prefetch = [{"executable": f"{n.upper()}.EXE", "run_count": 1, "run_times": ["2021-04-28T17:10:00Z"]} for n in names]
    monkeypatch.setattr(ops, "run_prefetch", lambda s, o, l: types.SimpleNamespace(rows=prefetch))
    with at_most(7_000_000, winruns):    # a count, not a time: every program scanned for every line is 400 million
        rows = list(ops.run_ps_history(session, types.SimpleNamespace(path=None), lambda m: None).rows)
    assert len(rows) == 20000 and all(r["likely_run"] for r in rows)


def test_a_name_that_ends_in_a_line_break_is_another_file():
    folder = "/Users/ann/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/"
    assert pshistory.HISTORY.match(folder + "ConsoleHost_history.txt") and not pshistory.HISTORY.match(folder + "ConsoleHost_history.txt\n")
    assert not pshistory.CMDLET.match("Get-Item\n")
