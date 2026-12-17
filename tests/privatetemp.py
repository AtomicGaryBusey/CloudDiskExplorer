"""pytest's temporary folders on a machine whose own temp folder carve refuses (tests/conftest.py uses it). In a
module of its own name: a test importing it from "conftest" got tests/blackbox/conftest.py when the blackbox tests
were collected first (the RTX session's per-commit run at d37aca3b)."""

from pathlib import Path

def private_basetemp(temp: Path, home: Path, check, not_private=Exception) -> Path | None:
    """A fresh folder for pytest's temporary folders on a machine whose own temp folder carve refuses to stage in, or
    None to leave pytest's. On some Windows profiles AppData carries an AppContainer capability entry (S-1-15-3-...,
    full control) that privateroot counts as another principal, as the owner chose on 2026-12-17: every carve test
    under the default basetemp (AppData\\Local\\Temp) was refused (the Windows x64 session's carve recheck at
    8ef6d753).

    pytest empties the folder --basetemp names before a run, whatever it holds. So never a fixed path, which could hold
    someone's files (Codex's review of 7c520892): a new folder of a random name, made by mkdtemp under
    ~/.cache/cdexp-pytest, which is checked private first. Only `not_private` (privateroot.NotPrivate) means "move";
    any other error from the check stops the run."""
    import tempfile

    try:
        check(temp)
        return None
    except not_private:
        pass
    from cdexp import private

    parent = private.make_dirs(home / ".cache" / "cdexp-pytest")
    check(parent)               # raises when the parent is not private: the run stops, nothing is emptied
    return Path(tempfile.mkdtemp(prefix="run-", dir=parent))

