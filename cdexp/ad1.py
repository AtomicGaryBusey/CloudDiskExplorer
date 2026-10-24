"""AD1, the AccessData logical image FTK Imager writes ("custom content image": chosen files and folders), recognized
and refused by name: not read yet (no real AD1 to check a reader against; FTK Imager's download sits behind a
registration form).

A segment file (.ad1, .ad2, ...) starts with a 512-byte header: "ADSEGMENTEDFILE\\0", then two words (1 and 2), the
segment number (from 1), the segment count, the segment size and the offset of the logical image header
("ADLOGICALIMAGE\\0", its version and the image's name) in the first segment. An image FTK Imager encrypted starts
with "ADCRYPT\\0" instead. Layouts from dissect.evidence's ad1 and adcrypt modules (reverse engineered; several fields
unknown), which cdexp has not taken: see docs/forensics/parser-sources.md, "AD1"."""

import struct

SEGMENT = b"ADSEGMENTEDFILE\x00"
LOGICAL = b"ADLOGICALIMAGE\x00\x00"
ADCRYPT = b"ADCRYPT\x00"
MAX_NAME = 1024                  # the image name shown from the header


def kind_of(fh) -> str | None:
    """"ad1" for an AD1 segment file, "adcrypt" for an encrypted one, else None."""
    try:
        fh.seek(0)
        head = fh.read(16)
    except OSError:
        return None
    if head == SEGMENT:
        return "ad1"
    if head[:8] == ADCRYPT:
        return "adcrypt"
    return None


def refusal(fh) -> str | None:
    """Why the image is refused, with what its header says, or None when it is not an AD1."""
    kind = kind_of(fh)
    if kind == "adcrypt":
        return ("an AD1 logical image encrypted by FTK Imager (ADCRYPT): it holds files, not a disk; "
                "not supported yet")
    if kind != "ad1":
        return None
    said = []
    try:
        fh.seek(0)
        head = fh.read(512)
        number, count = struct.unpack_from("<II", head, 24)
        logical_at = struct.unpack_from("<I", head, 40)[0]
        said.append(f"segment {number} of {count}")
        if number != 1:
            said.append("the logical image header is in segment 1 (.ad1)")
        elif 512 <= logical_at:
            fh.seek(logical_at)
            image = fh.read(48 + 4 + 40 + MAX_NAME)
            if image[:16] == LOGICAL:
                version, name_len = struct.unpack_from("<I", image, 16)[0], struct.unpack_from("<I", image, 44)[0]
                at = 92 if version >= 4 else 48
                name = image[at:at + min(name_len, MAX_NAME)].decode("utf-8", "replace")
                said.append(f"version {version}")
                if name and name.isprintable():
                    said.append(f"of {name!r}")
    except (OSError, struct.error):
        pass
    return ("an AD1 logical image, as FTK Imager writes (" + ", ".join(said) + "): it holds files, not a disk; "
            "not supported yet" if said else
            "an AD1 logical image, as FTK Imager writes: it holds files, not a disk; not supported yet")
