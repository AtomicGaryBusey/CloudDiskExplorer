"""What a disk's source stands for now, so that a program that runs for long can see that a saved name was given to
another image (found by the MCP server, 2027-01-02: the GUI's server went on reading the image that it had opened,
under the name and the address of the new one).

A source can name saved disks inside it (chain:A+B, inner:NAME#/disk.vhd), so each name is followed to what it stands
for. Only the signature of a URL is left out: a renewed link is the same disk."""
from __future__ import annotations

import hashlib
import json
from urllib.parse import parse_qsl, urlsplit

MAX_NAMES, MAX_DEPTH = 1000, 50      # names followed in one source: one that names itself would have no end

# What a link's query has for the right to read, and nothing of what is read: Azure's SAS, S3's and Google's signed
# URLs. Any other parameter (snapshot, versionId, generation, or one not known here) is part of what the URL names.
ACCESS = frozenset("sv ss srt sp st se spr sip sig si sr sdd saoid suoid scid skoid sktid skt ske sks skv "
                   "awsaccesskeyid signature expires googleaccessid".split())
ACCESS_BEGINS = ("x-amz-", "x-goog-")


class NotKnown(Exception):
    """What the source stands for cannot be told now (a link kept in a file that is not there)."""


def _url(url: str) -> str:
    parts = urlsplit(url)
    named = sorted((key, value) for key, value in parse_qsl(parts.query, keep_blank_values=True)
                   if key.lower() not in ACCESS and not key.lower().startswith(ACCESS_BEGINS))
    return json.dumps([parts.scheme, parts.netloc.rpartition("@")[2].lower(), parts.path, named])


def of(source: str) -> str:
    """A digest of what `source` (a saved name, a URL, a path, or sources joined) stands for now. NotKnown where that
    cannot be told, which is no sign of a change."""
    from . import cli, private

    try:
        saved = cli._load_sources()
        azure = cli._azure_state() if cli._azure_state_file().exists() else {}
    except (OSError, ValueError) as exc:
        raise NotKnown(str(exc)) from None
    left = [MAX_NAMES]

    def told(part: str, depth: int) -> list:
        left[0] -= 1
        if left[0] < 0 or depth > MAX_DEPTH:
            raise NotKnown("the source names too many others")
        if part in saved:
            entry = azure.get(part)
            if entry:           # its URL changes when it is renewed: the snapshot or the blob is what it is
                return ["azure", entry.get("snapshot") or json.dumps(entry.get("blob"), sort_keys=True)]
            value = saved[part]
            if value.startswith("@"):
                try:
                    value = private.read_text(value[1:]).strip()
                except (OSError, ValueError) as exc:
                    raise NotKnown(str(exc)) from None
            return direct(value, depth)
        return direct(part, depth)

    def direct(value: str, depth: int) -> list:
        if value.startswith(("http://", "https://")):
            return ["url", _url(value)]
        if value.startswith("inner:"):
            from .inner import split_outer

            outer, selector = split_outer(value)
            return ["inner", told(outer, depth + 1), selector]
        kind, _, body = value.partition(":")
        if kind == "raw":
            return ["raw", told(body, depth + 1)]
        if kind == "snapshot":
            which, _, child = body.partition("#")
            return ["snapshot", which, told(child, depth + 1)]
        if kind == "parents":
            folders, _, child = body.partition("#")
            return ["parents", folders, told(child, depth + 1)]
        if kind == "gcp":
            from . import gcp

            try:
                project, _, _, device, snapshot = gcp.parse_full(value)
                if snapshot:            # the reader VM is another one each time it is opened
                    return ["gcp-snapshot", project, snapshot, device]
            except gcp.GcpError:
                pass
        joined = cli.joined_members(value)
        if joined:
            return [kind, [told(part, depth + 1) for part in joined[0]], joined[1]]
        return ["as it is", value]

    return hashlib.sha256(json.dumps(told(source, 0)).encode("utf-8", "surrogatepass")).hexdigest()
