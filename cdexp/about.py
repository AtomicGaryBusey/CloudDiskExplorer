"""What Cloud Disk Explorer is, and is not: shown by `cdexp about` and the GUI's About box (one text for both)."""


NAME = "Cloud Disk Explorer"
LICENSE = "AGPL-3.0-or-later"

INDEPENDENCE = (
    "Cloud Disk Explorer is an independent open-source project. It is not affiliated with, endorsed by, "
    "sponsored by or supported by Microsoft, Amazon or Google. It uses their public APIs, SDKs, command-line "
    "tools and documentation only as any of their customers may, to read disks in cloud accounts that its user "
    "is authorized to access: the Azure CLI and Azure Storage REST API, the AWS SDK for Python (Boto3), the "
    "Amazon EBS direct APIs and AWS CLI sign-in, and the Google Cloud CLI and Compute Engine."
)

ALSO_INDEPENDENT = (
    "It is likewise independent of Fox-IT, whose dissect libraries it runs on, and of every other project it "
    "credits."
)

TRADEMARKS = (
    "Microsoft, Azure, Windows, BitLocker and Fluent are trademarks of the Microsoft group of companies. Amazon "
    "Web Services, AWS and Amazon EBS are trademarks of Amazon.com, Inc. or its affiliates. Google Cloud and "
    "Compute Engine are trademarks of Google LLC. Other names belong to their owners."
)


def text(width: int = 100) -> str:
    import textwrap

    from .build import version

    return "\n\n".join(textwrap.fill(paragraph, width, break_on_hyphens=False) for paragraph in [
        f"{NAME} {version()}: read-only disk image browser for cloud VM disks. License: {LICENSE}.",
        INDEPENDENCE, ALSO_INDEPENDENT, TRADEMARKS,
        "Credits for the code, formats and research it builds on are in README.md; the GUI's bundled "
        "components and their licenses are in cdexp/gui/static/THIRD_PARTY_NOTICES.txt.",
    ])


def commit() -> str | None:
    """The git commit this code runs from, when it runs from a checkout (the hash HEAD names when the server
    started: 40 hex digits), else None: an installed package has no repository beside it. Read from the .git
    folder's own files, with no program run. Not whether the working tree has changes on top of it."""
    import re
    from pathlib import Path

    try:
        git = Path(__file__).resolve().parent.parent / ".git"
        if git.is_file():       # a worktree: "gitdir: PATH"
            git = (git.parent / git.read_text(encoding="utf-8").split(":", 1)[1].strip()).resolve()
        head = (git / "HEAD").read_text(encoding="utf-8").strip()
        if head.startswith("ref:"):
            name = head.split(":", 1)[1].strip()
            common = git
            if (git / "commondir").is_file():       # a worktree keeps its branches in the main repository
                common = (git / (git / "commondir").read_text(encoding="utf-8").strip()).resolve()
            ref = common / name
            if ref.is_file():
                head = ref.read_text(encoding="utf-8").strip()
            else:
                packed = (common / "packed-refs").read_text(encoding="utf-8")
                head = next((line.split()[0] for line in packed.splitlines() if line.endswith(" " + name)), "")
        return head if re.fullmatch(r"[0-9a-f]{40}", head) else None
    except (OSError, IndexError, ValueError):
        return None


COMMIT = commit()       # once, when the code is loaded: what is running, not what the checkout has moved to since


def as_json() -> dict:
    """What the GUI's About box shows (GET /api/info's `about`): the exact build, as `cdexp about` prints it, with
    its commit, and `.dirty` when the code had changes on top of that commit (the bare package version had
    neither)."""
    from .build import version

    return {"name": NAME, "version": version(), "license": LICENSE, "independence": INDEPENDENCE,
            "also_independent": ALSO_INDEPENDENT, "trademarks": TRADEMARKS}
