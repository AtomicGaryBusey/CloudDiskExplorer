"""A path inside a volume resolved as the kernel resolves it, from the volume's own index.

A link is followed where it stands, component by component, and a ".." after a linked folder climbs from where that
link leads, not from its name: /a/link/../x is x beside the link's target. Joining a relative link to its folder and
normalising the text (posixpath.normpath) treats ".." lexically and can name another file than the system reads
(our commit security review of 91f5ef73: macsched, and the same shortcut in timezone and linuxsys).
"""

from __future__ import annotations

from collections import deque


def resolve(lookup, path: str, max_hops: int) -> tuple[str | None, str]:
    """(the path `path` names once every link on the way is followed, "") or (None, why): `lookup(path)` gives the
    index row at an absolute path, or None; a row whose kind is "symlink" and that has a "link" is followed. At most
    `max_hops` links in all. A component that is not there, with others after it, is taken as it is (the rest is
    looked up by the caller, which says it is not on the volume)."""
    parts = deque(part for part in path.split("/") if part)
    done: list[str] = []
    hops = 0
    while parts:
        part = parts.popleft()
        if part == ".":
            continue
        if part == "..":
            if done:
                done.pop()
            continue
        here = "/" + "/".join([*done, part])
        row = lookup(here)
        if row is not None and row["kind"] == "symlink" and row["link"]:
            hops += 1
            if hops > max_hops:
                return None, f"more than {max_hops} links"
            target = row["link"]
            if target.startswith("/"):
                done = []
            parts.extendleft(reversed([p for p in target.split("/") if p]))
            continue
        done.append(part)
    return "/" + "/".join(done), ""
