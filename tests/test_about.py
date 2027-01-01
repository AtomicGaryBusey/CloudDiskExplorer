"""The independence statement: one text, in `cdexp about`, the GUI's About box (/api/info) and the README."""

import io
from contextlib import redirect_stdout
from pathlib import Path

from cdexp import about, cli
from test_gui import env, server  # noqa: F401 (fixtures)


def test_cli_and_gui_say_the_same(server):
    out = io.StringIO()
    with redirect_stdout(out):
        cli.main(["about"])
    printed = " ".join(out.getvalue().split())
    sent = server.json("GET", "/api/info")["about"]
    for key in ("independence", "also_independent", "trademarks"):
        assert sent[key] in printed
    for company in ("Microsoft", "Amazon", "Google"):
        assert company in sent["independence"] and company in sent["trademarks"]
    assert "not affiliated with" in sent["independence"]


def test_the_about_box_names_the_exact_build(server, monkeypatch):
    """Self-serve item 10: the GUI's About box gave the bare package version; it gives the build `cdexp about` and
    `--version` give, its commit and `.dirty` included."""
    from cdexp import build

    out = io.StringIO()
    with redirect_stdout(out):
        cli.main(["about"])
    sent = server.json("GET", "/api/info")["about"]
    assert sent["version"] == build.version() and f"Cloud Disk Explorer {sent['version']}:" in out.getvalue()
    monkeypatch.setattr(build, "version", lambda: "0.1.1.dev0+gabc12345.dirty")
    assert about.as_json()["version"] == "0.1.1.dev0+gabc12345.dirty"


def test_the_readme_carries_the_statement():
    """On the repository's landing page, not in a file it links to (the owner, 2027-01-01)."""
    readme = " ".join((Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8").split())
    plain = readme.replace("**", "")
    assert " ".join(about.INDEPENDENCE.split()) in plain
    assert " ".join(about.TRADEMARKS.split()) in plain


def test_the_notices_link_opens(server):
    response, body = server.request("GET", "/THIRD_PARTY_NOTICES.txt", token=False)
    assert response.status == 200 and b"react" in body.lower()
