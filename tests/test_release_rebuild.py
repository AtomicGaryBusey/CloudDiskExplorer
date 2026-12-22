"""tools/release.py rebuild and .github/workflows/attest-release.yml: GitHub attests a release only when a second build
from its signed commit gave the same bytes, and only a job that runs none of the project's code can attest."""

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = (ROOT / ".github" / "workflows" / "attest-release.yml").read_text(encoding="utf-8")
WHEEL, SDIST = "clouddiskexplorer-1.0.0-py3-none-any.whl", "clouddiskexplorer-1.0.0.tar.gz"


@pytest.fixture
def tool(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("release_tool", ROOT / "tools" / "release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    folder = tmp_path / "release"
    (folder / "dist").mkdir(parents=True)
    (folder / "dist" / WHEEL).write_bytes(b"wheel")
    (folder / "dist" / SDIST).write_bytes(b"sdist")
    (folder / "release.json").write_text(json.dumps({"commit": "c" * 40}), encoding="utf-8")
    module.folder, module.calls, module.makes = folder, [], {"--wheel": (WHEEL, b"wheel"), "--sdist": (SDIST, b"sdist")}
    monkeypatch.setattr(module, "verify", lambda folder, signers: 0)

    def run(*args, cwd=None, **kwargs):
        module.calls.append([str(a) for a in args])
        if args[0] == "uv":
            name, data = module.makes[args[3]]
            Path(args[5]).mkdir(exist_ok=True)
            (Path(args[5]) / name).write_bytes(data)
        return ""
    monkeypatch.setattr(module, "run", run)
    return module


def test_the_same_bytes_are_kept(tool, tmp_path):
    out = tmp_path / "out"
    assert tool.rebuild(tool.folder, out, tmp_path / "signers") == 0
    assert {p.name: p.read_bytes() for p in out.iterdir()} == {WHEEL: b"wheel", SDIST: b"sdist"}
    assert ["git", "worktree", "add", "--quiet", "--detach"] == tool.calls[0][:5] and tool.calls[0][6] == "c" * 40
    assert all("--require-hashes" in c and "--build-constraints" in c for c in tool.calls if c[0] == "uv")
    assert tool.calls[-1][:3] == ["git", "worktree", "remove"]


@pytest.mark.parametrize("made, said", [((WHEEL, b"Wheel"), "not the same bytes"), (("other.whl", b"wheel"), "the release has")])
def test_any_difference_keeps_nothing(tool, tmp_path, made, said):
    tool.makes["--wheel"] = made
    with pytest.raises(SystemExit, match=said):
        tool.rebuild(tool.folder, tmp_path / "out", tmp_path / "signers")
    assert not (tmp_path / "out").exists()


def test_a_release_that_does_not_verify_is_not_built(tool, tmp_path, monkeypatch):
    monkeypatch.setattr(tool, "verify", lambda folder, signers: 1)
    with pytest.raises(SystemExit, match="does not verify"):
        tool.rebuild(tool.folder, tmp_path / "out", tmp_path / "signers")
    assert tool.calls == []


def test_the_job_that_can_attest_runs_no_project_code():
    rebuild, attest = WORKFLOW.split("\n  attest:\n")
    assert "\npermissions: {}\n" in rebuild and "id-token" not in rebuild and "attestations: write" not in rebuild
    assert "id-token: write" in attest and "run:" not in attest and "checkout" not in attest and "needs: rebuild" in attest
    assert "startsWith(github.ref, 'refs/tags/v')" in rebuild and "inputs" not in WORKFLOW
    # a ref's name reaches the shell as a variable, never pasted into a command
    for block in re.findall(r"run: (?:\|\n(?:          .*\n)+|.*\n)", WORKFLOW):
        assert "${{" not in block, block


def test_every_action_is_pinned_to_a_commit():
    used = re.findall(r"uses: (\S+)", WORKFLOW)
    assert len(used) == 5 and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", u) for u in used), used
