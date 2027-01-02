"""tools/dependency_snapshot.py: the hashed Python locks, as GitHub's dependency-submission API takes them."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import dependency_snapshot as snap  # noqa: E402
from cdexp.release import lock_entries  # noqa: E402


def test_every_pinned_package_is_given_with_its_version_and_scope():
    """Each package of each lock, at each version it is pinned to (under any marker), as pkg:pypi/NAME@VERSION:
    direct when pyproject.toml names it, else indirect; runtime from requirements.lock, development from the test
    lock. A lock line the parser does not understand fails the build of the snapshot, never silently drops."""
    body = snap.snapshot("a" * 40, "refs/heads/main", "1")
    assert set(body["manifests"]) == {"requirements.lock", "requirements-test.lock"}
    direct = snap.direct_names(ROOT / "pyproject.toml")
    for lock, scope in snap.LOCKS.items():
        resolved = body["manifests"][lock]["resolved"]
        want = {f"{name}@{e['version']}" for name, entries in
                lock_entries((ROOT / lock).read_text(encoding="utf-8")).items() for e in entries.values()}
        assert set(resolved) == want
        for key, entry in resolved.items():
            name, version = key.split("@")
            assert entry["package_url"] == f"pkg:pypi/{name}@{version}" and entry["scope"] == scope
            assert entry["relationship"] == ("direct" if name in direct else "indirect")
    assert {"dissect-ntfs", "boto3"} <= direct and "pytest" in direct           # runtime and an optional group


def test_a_lock_it_cannot_read_fails_and_printing_sends_nothing(tmp_path, monkeypatch, capsys):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["a>=1"]\n', encoding="utf-8")
    (tmp_path / "requirements.lock").write_text("this is not a lock line\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not understood"):
        snap.manifests(tmp_path)
    monkeypatch.setattr(snap, "submit", lambda *a: pytest.fail("printing must not submit"))
    assert snap.main([]) == 0 and '"pkg:pypi/' in capsys.readouterr().out
    for name in ("GITHUB_TOKEN", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_REF", "GITHUB_RUN_ID"):
        monkeypatch.delenv(name, raising=False)
    assert snap.main(["--submit"]) == 2
