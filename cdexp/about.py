"""What Cloud Disk Explorer is, and is not: shown by `cdexp about` and the GUI's About box (one text for both)."""

from . import __version__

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

    return "\n\n".join(textwrap.fill(paragraph, width, break_on_hyphens=False) for paragraph in [
        f"{NAME} {__version__}: read-only disk image browser for cloud VM disks. License: {LICENSE}.",
        INDEPENDENCE, ALSO_INDEPENDENT, TRADEMARKS,
        "Credits for the code, formats and research it builds on are in README.md; the GUI's bundled "
        "components and their licenses are in cdexp/gui/static/THIRD_PARTY_NOTICES.txt.",
    ])


def as_json() -> dict:
    return {"name": NAME, "version": __version__, "license": LICENSE, "independence": INDEPENDENCE,
            "also_independent": ALSO_INDEPENDENT, "trademarks": TRADEMARKS}
