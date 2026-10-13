#!/usr/bin/env python3
"""Read the make-rawcd.py images with CDEmu's libmirage, as an independent check of the test inputs:
track layout, the data at the ISO 9660 descriptor, and the sectors' EDC/ECC (libmirage verifies them).
Run on openSUSE (libmirage-3_3, typelib-1_0-libmirage-3_2, python3-gobject):
    python3 rawcd-libmirage.py DIR"""
import sys

import gi

gi.require_version("Mirage", "3.2")
from gi.repository import Mirage  # noqa: E402

Mirage.initialize()
d = sys.argv[1]
for name, files in (("single", ["single.cue"]), ("mixed", ["mixed.cue"]), ("xa", ["xa.cue"]),
                    ("sub", ["sub.mds"]), ("dvd", ["dvd.mds"])):
    ctx = Mirage.Context()
    try:
        disc = ctx.load_image([f"{d}/{f}" for f in files])
    except Exception as exc:
        print(f"{name}: libmirage could not load it: {exc}")
        continue
    tracks = []
    for i in range(disc.get_number_of_tracks()):
        t = disc.get_track_by_index(i)
        tracks.append((t.layout_get_track_number(), t.get_sector_type().value_nick if hasattr(t.get_sector_type(), "value_nick") else int(t.get_sector_type()),
                       t.layout_get_start_sector(), t.layout_get_length(), t.get_track_start()))
    first = disc.get_track_by_index(0)
    start = first.layout_get_start_sector() + first.get_track_start()
    sector = disc.get_sector(start + 16)
    ok, data = sector.get_data()[:2] if isinstance(sector.get_data(), tuple) else (True, sector.get_data())
    data = bytes(data)
    verified = []
    for lba in (start, start + 16, start + 20):
        s = disc.get_sector(lba)
        try:
            verified.append(bool(s.verify_lec()))
        except Exception as exc:
            verified.append(f"n/a ({type(exc).__name__})")
    print(f"{name}: tracks (number, type, start, length, index1) {tracks}; sector 16 data {data[1:6]!r}; "
          f"EDC/ECC verified {verified}")
