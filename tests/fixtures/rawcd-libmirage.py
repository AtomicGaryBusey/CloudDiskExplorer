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
                    ("sub", ["sub.mds"]), ("dvd", ["dvd.mds"]), ("raw.nrg", ["raw.nrg"]), ("old.nrg", ["old.nrg"]),
                    ("clone", ["clone.ccd"]), ("extra.ccd", ["extra.ccd"]), ("extra.mds", ["extra.mds"]),
                    ("extra.nrg", ["extra.nrg"]), ("extra.cue", ["extra.cue"])):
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
    found = None
    data_tracks = [disc.get_track_by_index(i) for i in range(disc.get_number_of_tracks())
                   if disc.get_track_by_index(i).get_sector_type() != 1]  # not audio
    first = data_tracks[0] if data_tracks else first
    for base in (first.layout_get_start_sector() + first.get_track_start(), first.layout_get_start_sector(), 0):
        try:
            sector = disc.get_sector(base + 16)
        except Exception:
            continue
        got = sector.get_data()
        data = bytes(got[1] if isinstance(got, tuple) else got)
        if data[1:6] in (b"CD001", b"BEA01"):
            found = base
            break
    verified = []
    if found is not None:
        for lba in (found, found + 16, found + 20):
            try:
                verified.append(bool(disc.get_sector(lba).verify_lec()))
            except Exception as exc:
                verified.append(f"n/a ({type(exc).__name__})")
    print(f"{name}: tracks (number, type, start, length, index1) {tracks}; ISO descriptor at sector "
          f"{None if found is None else found + 16}; EDC/ECC verified {verified}")
