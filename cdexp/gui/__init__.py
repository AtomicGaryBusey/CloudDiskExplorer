"""`cdexp gui`: a local web app for browsing disks, in the style of a storage explorer.

Only argument parsing lives here so that importing this package (which the CLI does on every run)
stays cheap; the server is imported when the command runs.
"""


def register(subparsers) -> None:
    p = subparsers.add_parser("gui", help="open the graphical browser (a local web app)")
    p.add_argument("--port", type=int, default=0, help="port on 127.0.0.1 (default: a random free port)")
    p.add_argument("--no-browser", action="store_true", help="print the URL instead of opening a browser")
    p.add_argument("--exit-on-stdin-eof", action="store_true",
                   help="stop when standard input reaches end of file: for a parent program that runs cdexp gui "
                        "with a pipe as its stdin, so cdexp gui stops when the parent closes it or dies")
    p.set_defaults(func=_run)


def _run(args) -> None:
    from .server import run

    run(args)
