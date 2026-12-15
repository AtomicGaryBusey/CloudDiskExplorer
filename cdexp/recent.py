"""macOS recent items: the lists of recently used apps, documents, servers and folders each user's Mac keeps.

- ~/Library/Application Support/com.apple.sharedfilelist: shared file lists (.sfl2, .sfl3, and on macOS 27 .sfl4),
  keyed archives of {items, properties}. Each item has a Name, a uuid, a visibility and a Bookmark (bookmark.py: the
  target's path, its creation date and volume as they were when it was added, or a URL for one that is not a file).
  com.apple.LSSharedFileList.RecentApplications, RecentDocuments, RecentServers and RecentHosts are the Apple menu's
  Recent Items; ApplicationRecentDocuments/BUNDLE-ID.sfl4 each app's File > Open Recent; FavoriteVolumes and
  FavoriteItems the Finder sidebar; ProjectsItems the Finder's tags. Items are in order, most recently used first:
  on a macOS 27 VM, RecentApplications ran in the order of Biome's last app focus times (biome.py) but for
  Calculator, a login item, first (most likely opened at login without being brought to the front). Items carry no
  time of their own; the list file's modification time is when it last changed.
- ~/Library/Preferences/com.apple.finder.plist: FXRecentFolders (the Go menu's Recent Folders: name and
  file-bookmark), and the Go to Folder field's GoToField and GoToFieldHistory (not used on the VM).
"""

from __future__ import annotations

from . import bookmark, plists
from .persistence import unarchive

FOLDER = "Library/Application Support/com.apple.sharedfilelist"
FINDER = "Library/Preferences/com.apple.finder.plist"
EXTENSIONS = (".sfl", ".sfl2", ".sfl3", ".sfl4")
MAX_LIST = 64 << 20
PREFIX = "com.apple.LSSharedFileList."


def list_name(relative: str) -> str:
    """A list's name from its path under com.apple.sharedfilelist: RecentApplications, FavoriteVolumes, or for an
    app's Open Recent "ApplicationRecentDocuments: BUNDLE-ID"."""
    folder, _, name = relative.rpartition("/")
    stem = name.rsplit(".", 1)[0]
    if not stem.removeprefix(PREFIX):
        return relative         # a file named only its extension: named by its path, never "" (the review's D-424)
    if folder.endswith(PREFIX + "ApplicationRecentDocuments"):
        return f"ApplicationRecentDocuments: {stem}"
    return stem.removeprefix(PREFIX)


def _target(raw) -> dict:
    out = {"target": None, "url": None, "target_created": None, "volume_name": None, "volume_uuid": None,
           "volume_path": None, "file_id": None, "bookmark_note": None}
    if not isinstance(raw, bytes):
        return out
    try:
        b = bookmark.parse(raw)
    except Exception as exc:
        out["bookmark_note"] = f"bookmark not read: {str(exc)[:200]}"
        return out
    ids = b.get("file_ids")
    out.update(target=bookmark.path(b), url=b.get("url") if isinstance(b.get("url"), str) else None,
               target_created=b.get("created") if isinstance(b.get("created"), int) else None,
               volume_name=b.get("volume_name") if isinstance(b.get("volume_name"), str) else None,
               volume_uuid=b.get("volume_uuid") if isinstance(b.get("volume_uuid"), str) else None,
               volume_path=b.get("volume_path") if isinstance(b.get("volume_path"), str) else None,
               file_id=ids[-1] if isinstance(ids, list) and ids and isinstance(ids[-1], int) else None)
    return out


def shared_list(raw: bytes) -> list[dict]:
    """A shared file list's items in order: {position, name, hidden, pinned, ...target}."""
    root = unarchive(raw)
    if not isinstance(root, dict) or not isinstance(root.get("items"), list):
        raise ValueError("not a shared file list (no items)")
    out = []
    for n, item in enumerate(root["items"]):
        if not isinstance(item, dict):
            continue
        props = item.get("CustomItemProperties") if isinstance(item.get("CustomItemProperties"), dict) else {}
        hidden = props.get("com.apple.LSSharedFileList.ItemIsHidden")
        pinned = props.get("kLSSharedTagFileListItemPinned")
        out.append({"position": n, "name": item.get("Name") if isinstance(item.get("Name"), str) else None,
                    "hidden": hidden if isinstance(hidden, bool) else None,
                    "pinned": pinned if isinstance(pinned, bool) else None, **_target(item.get("Bookmark"))})
    return out


def finder(raw: bytes) -> list[dict]:
    """The Finder's recent folders and Go to Folder entries: {list, position, name, ...target}."""
    p = plists.loads(raw)
    if not isinstance(p, dict):
        return []
    out = []
    folders = p.get("FXRecentFolders")
    for n, f in enumerate(folders if isinstance(folders, list) else []):
        if isinstance(f, dict):
            out.append({"list": "Finder: Recent Folders", "position": n,
                        "name": f.get("name") if isinstance(f.get("name"), str) else None, "hidden": None,
                        "pinned": None, **_target(f.get("file-bookmark"))})
    typed = p.get("GoToFieldHistory")
    entries = ([p["GoToField"]] if isinstance(p.get("GoToField"), str) else []) + \
        [t for t in (typed if isinstance(typed, list) else []) if isinstance(t, str)]
    for n, text in enumerate(dict.fromkeys(entries)):
        out.append({"list": "Finder: Go to Folder", "position": n, "name": text, "hidden": None, "pinned": None,
                    **_target(None)})
    return out
