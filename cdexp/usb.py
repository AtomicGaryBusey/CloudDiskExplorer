"""USB storage devices a Windows installation saw, from its registry and SetupAPI log.

- Devices: SYSTEM's `Enum\\USBSTOR\\<class>\\<instance>` (vendor, product and revision from the class key, the
  serial from the instance: one whose second character is `&` is Windows' own, not the device's), FriendlyName,
  and the device property times under `Properties\\{83da6326-97a6-4088-9453-a1923f573b29}`: 0064 installed, 0065
  first installed, 0066 last arrival, 0067 last removal (Windows 8 and later keep 0066 and 0067). The vendor and
  product IDs from `Enum\\USB\\VID_xxxx&PID_yyyy\\<serial>`.
- Drive letters and volumes: SYSTEM's MountedDevices, each value decoded: a device path (`\\??\\USBSTOR#...`), an
  MBR disk signature and the partition's byte offset (12 bytes), or a GPT partition GUID (`DMIO:ID:`).
- Volume names: SOFTWARE's `EMDMgmt` subkeys (ReadyBoost's list), named `PREFIX_LABEL_SERIAL` with the volume
  serial in decimal: the label and the serial as `dir` shows it. The prefix is a device path, or on the Windows 7
  seen a 6-character code ending in `__`.
- Per user: NTUSER.DAT's `MountPoints2` subkeys, each a volume GUID (or a share) the user's Explorer mounted, with
  the key's last-written time.
- setupapi.dev.log: the first `Device Install` section of each USBSTOR instance, its start time in the machine's
  local time (no zone).
- setupapi.log (Windows XP, read where there is no setupapi.dev.log): written from the format Microsoft documents
  (learn.microsoft.com/windows-hardware/drivers/install/interpreting-a-sample-setupapi-log-file, whose XP sample has
  the header and a `#I121` line) and checked on one real XP log (NIST CFReDS's Hacking Case: 190 sections, 91
  finished installs, none of USB storage, so a real `USBSTOR` line is still unseen). A section opens
  `[2004/08/19 22:35:04 672.4 Driver Install]` (local time, process and instance; the words are not always there)
  and holds `#`-prefixed lines. A
  section's time is given to a device only when a line in it names the instance:
  `#I121 Device install of "USBSTOR\\..." finished successfully.` (a finished install: the first is
  `setupapi_first_install_local`), or `Doing full install of "..."` / `Doing copy-only install of "..."` with no such
  line in the section (not shown to have finished: `setupapi_unfinished_local`, given when it comes before the first
  finished one). Hardware IDs (`#-019`) name a model, not a device, and are not matched; nor are messages in another
  language. XP can cap or trim the log, so "first" is the first this log still holds. ANSI (read as Latin-1: what
  is matched is ASCII) or UTF-16.
- Portable devices: SOFTWARE's `Windows Portable Devices\\Devices` subkeys, each a volume or device Windows showed
  in Explorer under a name: the key names the device (`..._??_USBSTOR#DISK&VEN_...#SERIAL&0#{...}` for a volume,
  `USB#VID_xxxx&PID_yyyy#SERIAL` for a phone or camera over MTP, which has no USBSTOR key) and FriendlyName is the
  volume's label or the device's name ("HACKPLANET", "LG Q7" on the Africa DFIR 2021 Windows 10 desktop). The Windows 7
  seen (the Data Leakage PC) has none.

Each EMDMgmt volume is paired with a device where the registry allows, and `paired_by` says how: the key names the
device (EMDMgmt's device-path prefix: recorded); or, likely but not proven, one device's portable-device entry has
the volume's label (labels are not unique, can be changed, and a device whose entry is gone is not counted); or, not
proven, the volume was written within PAIR_SECONDS of one device's install or arrival. A MountPoints2 key written
within PAIR_SECONDS of the volume gives, not proven (`mount_paired_by` says so), its volume GUID, and MountedDevices
that GUID's drive letter and disk (an MBR disk's signature and partition offset): a device whose own first sector has
that signature is very likely the one (a 4-byte signature can repeat).

Each MountedDevices value is tied to a device in its turn (`tie_mounted`), with `tied_by`: recorded (the value names the
USBSTOR device, or Windows XP's ParentIdPrefix), or by time or by its volume's pairing, not proven; every value with the
same disk signature is the same disk. A value that is the examined disk's own (its MBR signature or a partition's GUID,
and the volumes' serials, read from the disk itself) is said to be that, so no USB device is looked for.

The layout is the one documented in practitioners' references and dissect.target's `regf/usb.py`; it was checked
on NIST CFReDS's Data Leakage PC (Windows 7). Every value names its key, for `cdexp reg`.
"""

from __future__ import annotations

import bisect
import datetime
import io
import re
import struct

from . import registry, winsys
from .bounded import Capped, Distinct

PROPERTIES = "{83da6326-97a6-4088-9453-a1923f573b29}"
DEVICE_TIMES = {0x64: "installed", 0x65: "first_installed", 0x66: "last_arrival", 0x67: "last_removal"}
MAX_DEVICES = 10_000
MAX_VALUES = 10_000
MAX_PARTITIONS = 256             # partitions of the examined disk compared with MountedDevices
MAX_NEAR = 64                    # device events looked at around one mount: more is several devices whatever they are
MAX_CANDIDATES = 8               # devices, or USB IDs, one record names as those it may be: the rest are counted
PAIR_SECONDS = 5                 # a volume's EMDMgmt write this close to a device's install, arrival or a mount
MAX_SETUPAPI = 64 << 20          # bytes of setupapi.dev.log or setupapi.log read
MAX_SETUPAPI_LINE = 4096         # a section header longer than this is not one
FILETIME_EPOCH = 116_444_736_000_000_000
# One line each (a crafted log cannot make them search across lines): a Device Install header, then its start
SETUPAPI_HEADER = re.compile(r">>>[ \t]+\[Device Install[^\]\r\n]*-[ \t]*(USBSTOR\\[^\]\r\n]+)\]", re.IGNORECASE)
SETUPAPI_START = re.compile(r">>>[ \t]+Section start (\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d+)?)")
# Windows XP's setupapi.log, one line each again. No pattern repeats a repetition, and no long line is matched.
XP_HEADER = re.compile(r"\[(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d) \d{1,10}\.\d{1,10}(?: [^\]\r\n]*)?\]",
                       re.ASCII)
XP_STARTED = re.compile(r'#[-A-Z]\d{3}[ \t]+Doing (?:full|copy-only) install of "(USBSTOR\\[^"]+)"',
                        re.IGNORECASE | re.ASCII)
XP_FINISHED = re.compile(r'#I121[ \t]+Device install of "(USBSTOR\\[^"]+)" finished successfully\.',
                         re.IGNORECASE | re.ASCII)
XP_ERROR = re.compile(r"#E\d{3}[ \t]", re.ASCII)
XP_NOTE = ("setupapi.log is Windows XP's: its format was checked on a real XP log that has no USB storage device "
           "in it; its times are the machine's local time, with no zone; XP can cap or trim the log, so a first "
           "install is the first this log still holds. A device with no time here may still have been installed: "
           "only a section that names its instance is used")
USBSTOR_PATH = re.compile(r"USBSTOR#([^#]+)#([^#]+)#", re.IGNORECASE)
DRIVE_LETTER = re.compile(r"^[A-Za-z]:$")


def _filetime(data) -> int | None:
    """An 8-byte FILETIME as ns since 1970 (UTC), or None."""
    if isinstance(data, int):
        value = data
    elif isinstance(data, (bytes, bytearray)) and len(data) >= 8:
        value = struct.unpack_from("<Q", data, 0)[0]
    else:
        return None
    if value < FILETIME_EPOCH // 2 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return (value - FILETIME_EPOCH) * 100


def _class_fields(name: str) -> dict:
    """Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01: its type, vendor, product and revision."""
    fields = {"type": None, "vendor": None, "product": None, "revision": None}
    for part in name.split("&"):
        lower = part.lower()
        if lower.startswith("ven_"):
            fields["vendor"] = part[4:].replace("_", " ").strip() or None
        elif lower.startswith("prod_"):
            fields["product"] = part[5:].replace("_", " ").strip() or None
        elif lower.startswith("rev_"):
            fields["revision"] = part[4:] or None
        elif fields["type"] is None:
            fields["type"] = part
    return fields


def _serial(instance: str) -> tuple[str, bool]:
    """(serial, whether it is the device's own): `4C53...&0` is; `7&2a4b4b2&0` (& second) is one Windows made."""
    unique = len(instance) < 2 or instance[1] != "&"
    return (instance.rsplit("&", 1)[0] if unique and "&" in instance else instance), unique


def _usbstor(text: str) -> tuple[str | None, str | None]:
    """(class\\instance, serial) of the USB storage device a device path names (...USBSTOR#Disk&Ven_X...#SERIAL&0#...)."""
    match = USBSTOR_PATH.search(text)
    return (f"{match.group(1)}\\{match.group(2)}", _serial(match.group(2))[0]) if match else (None, None)


def _few(values, more: int = 0) -> tuple[list, int]:
    """(the first MAX_CANDIDATES of `values`, sorted, how many more there are): a crafted hive can give each of many records
    many devices."""
    ordered = sorted(set(values))
    return ordered[:MAX_CANDIDATES], len(ordered[MAX_CANDIDATES:]) + more


class Named:
    """The listed devices, found by what a record names. Cheap devices share serial numbers, so a serial alone is a
    device's only where one device has it; the class beside it (vendor, product, revision) tells the others apart."""

    def __init__(self, devices: list[dict]):
        self.by_path: dict = {}
        self.by_serial: dict = {}
        for d in devices:
            self.by_path[registry.fold("\\".join(d["key"].rsplit("\\", 2)[-2:]))] = d["key"]
            self.by_serial.setdefault(registry.fold(d["serial"]), Capped(MAX_CANDIDATES)).add(d["key"])

    def find(self, usbstor: str | None, serial: str | None) -> tuple[str | None, list[str], int]:
        """(the device's key, [], 0) or (None, the keys of the first devices it may be: those with its serial, how many
        more)."""
        if usbstor and registry.fold(usbstor) in self.by_path:
            return self.by_path[registry.fold(usbstor)], [], 0
        keys = self.by_serial.get(registry.fold(serial)) if serial else None
        if keys is None:
            return None, [], 0
        return (keys.items[0], [], 0) if len(keys) == 1 and not usbstor else (None, keys.items, keys.dropped)

    def name(self, record: dict) -> None:
        """`record` with device_key, device_candidates and device_candidates_more, from its usbstor and device_serial."""
        record["device_key"], record["device_candidates"], record["device_candidates_more"] = self.find(
            record.get("usbstor"), record.get("device_serial"))


class _UsbIds:
    """The (VID, PID) of the Enum\\USB keys by their serial, and by their serial and ContainerID, which Windows (7 and
    later) gives to every key of one device: a few of each, as many devices can share a serial in a crafted hive."""

    def __init__(self):
        self.found: dict = {}

    def add(self, serial: str, pair: tuple[str, str], container) -> None:
        serial = registry.fold(serial)
        for key in (serial, (serial, container.lower())) if isinstance(container, str) else (serial,):
            self.found.setdefault(key, Distinct(MAX_CANDIDATES)).add(":".join(pair))

    def of(self, serial: str, container) -> dict:
        """vid and pid, or where several fit usb_candidates, the "VID:PID" of a few, and usb_candidates_more."""
        serial = registry.fold(serial)
        pairs = self.found.get(serial, ())
        if len(pairs) > 1 and isinstance(container, str):
            own = self.found.get((serial, container.lower()), ())
            pairs = own if len(own) == 1 else pairs
        one = next(iter(pairs)).split(":") if len(pairs) == 1 else (None, None)
        return {"vid": one[0], "pid": one[1], "usb_candidates": sorted(pairs) if len(pairs) > 1 else [],
                "usb_candidates_more": pairs.dropped if len(pairs) > 1 else 0}


def _device_times(instance_key) -> dict:
    """The device property times under Properties\\{83da6326-...}: as `0064\\(default)` (Windows 8 and later) or
    `00000064\\00000000` with a `Data` value (Windows 7)."""
    found = {name: None for name in DEVICE_TIMES.values()}
    try:
        props = registry.child(registry.child(instance_key, "Properties"), PROPERTIES)
    except Exception:
        return found
    for sub in props.subkeys():
        try:
            number = int(sub.name, 16)
        except ValueError:
            continue
        if number not in DEVICE_TIMES:
            continue
        data = None
        values = winsys._values(sub)
        data = values.get("") if "" in values else values.get("(default)")
        if data is None:
            for inner in sub.subkeys():
                data = winsys._values(inner).get("Data")
                if data is not None:
                    break
        found[DEVICE_TIMES[number]] = _filetime(data)
    return found


def devices(system, control_set: str) -> tuple[list[dict], list[str]]:
    """The USB storage devices in SYSTEM's Enum\\USBSTOR, with their USB IDs from Enum\\USB."""
    notes = []
    ids = _UsbIds()
    usb = winsys._open(system, f"{control_set}\\Enum\\USB", notes)
    for vidpid in usb.subkeys() if usb is not None else ():
        match = re.match(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", vidpid.name)
        if not match:
            continue
        for instance in vidpid.subkeys():
            ids.add(instance.name, (match.group(1).upper(), match.group(2).upper()),
                    winsys._values(instance).get("ContainerID"))
    found = []
    base = f"{control_set}\\Enum\\USBSTOR"
    stor = winsys._open(system, base, notes)
    for device_class in stor.subkeys() if stor is not None else ():
        fields = _class_fields(device_class.name)
        for instance in device_class.subkeys():
            if len(found) >= MAX_DEVICES:
                notes.append(f"more than {MAX_DEVICES} devices: the rest are not listed")
                return found, notes
            serial, unique = _serial(instance.name)
            values = winsys._values(instance)
            found.append({"key": f"{base}\\{device_class.name}\\{instance.name}", "class": device_class.name, **fields,
                          "serial": serial, "serial_from_device": unique,
                          "friendly_name": values.get("FriendlyName") if isinstance(values.get("FriendlyName"), str)
                          else None,
                          "parent_id_prefix": values.get("ParentIdPrefix") if isinstance(values.get("ParentIdPrefix"),
                                                                                           str) else None,
                          **ids.of(serial, values.get("ContainerID")),
                          "key_written": registry.key_written_ns(instance),
                          **_device_times(instance), "setupapi_first_install_local": None})
    return found, notes


def mounted_value(data) -> dict:
    """What one MountedDevices value says: a device path, an MBR disk signature and partition offset, or a GPT
    partition GUID."""
    if not isinstance(data, (bytes, bytearray)):
        return {"kind": "unknown"}
    if len(data) == 12:
        signature, offset = struct.unpack_from("<IQ", data, 0)
        return {"kind": "mbr", "disk_signature": f"{signature:08x}", "partition_offset": offset}
    if data.startswith(b"DMIO:ID:") and len(data) >= 24:
        import uuid

        return {"kind": "gpt", "partition_guid": str(uuid.UUID(bytes_le=bytes(data[8:24])))}
    try:
        text = bytes(data).decode("utf-16-le").rstrip("\0")
    except UnicodeDecodeError:
        return {"kind": "unknown"}
    if text.startswith(("\\??\\", "_??_")):
        found = {"kind": "device", "device": text}
        usbstor, serial = _usbstor(text)
        if serial:
            found.update(serial=serial, usbstor=usbstor)
        return found
    return {"kind": "unknown"}


def mounted_devices(system) -> list[dict]:
    key = winsys._open(system, "MountedDevices")
    found = []
    for value in key.values() if key is not None else ():
        if len(found) >= MAX_VALUES:
            break
        try:
            data = value.value
        except Exception:
            continue
        name = value.name
        letter = name[len("\\DosDevices\\"):] if name.startswith("\\DosDevices\\") else None
        if letter is not None and not DRIVE_LETTER.match(letter):
            letter = None       # not a drive letter (the value name is kept as it is in `name`)
        guid = re.search(r"\{[0-9a-fA-F-]{36}\}", name) if letter is None else None
        found.append({"name": name, "drive_letter": letter, "volume_guid": guid.group(0).lower() if guid else None,
                      **mounted_value(data)})
    return found


def guid_volume(guid: str) -> dict | None:
    """What a MountPoints2 volume GUID says by itself: Windows 10 names a volume of an MBR disk by the disk's signature
    and the partition's byte offset, {b41f7a44-0000-0000-0000-300300000000} (the Africa DFIR 2021 desktop's C:,
    signature b41f7a44, offset 0x3300000), where MountedDevices has no value of that GUID. No other GUID looks so: one
    Windows makes has its version, never 0, where this has zeros."""
    match = re.fullmatch(r"\{([0-9a-f]{8})-0000-0000-([0-9a-f]{4})-([0-9a-f]{12})\}", guid.lower())
    if not match or match.group(1) == "00000000":
        return None
    return {"kind": "mbr", "disk_signature": match.group(1),
            "partition_offset": int.from_bytes(bytes.fromhex(match.group(2) + match.group(3)), "little")}


def examined_disk(disk) -> dict:
    """What the disk being read says of itself, to know its own entries by: its MBR signature, and each partition's
    index, byte offset, GPT GUID and volume serial (NTFS, FAT and exFAT boot sectors)."""
    from dissect.volume.disk import Disk

    from . import partfix
    from .disk import sector_size

    partfix.patch()
    disk.seek(0)
    first = disk.read(512)
    signature = struct.unpack_from("<I", first, 440)[0] if len(first) == 512 and first[510:] == b"\x55\xaa" else 0
    size = sector_size(disk)
    disk.seek(0)
    kept = Capped(MAX_PARTITIONS)
    for number, part in enumerate(Disk(disk, sector_size=size).partitions):
        kept.add((number, part))
    partitions = []
    for number, part in kept:
        disk.seek(part.offset)
        guid = getattr(part, "guid", None)
        partitions.append({"volume": str(number), "offset": part.offset, "guid": str(guid) if guid else None,
                           "serial": boot_serial(disk.read(512))})
    return {"disk_signature": f"{signature:08x}" if signature else None, "partitions": partitions,
            "not_compared": kept.dropped}


def boot_serial(boot: bytes) -> str | None:
    """The volume serial number in a Windows file system's boot sector, as `dir` shows it."""
    if len(boot) < 512:
        return None
    if boot[3:11] == b"NTFS    ":
        at = 72
    elif boot[3:11] == b"EXFAT   ":
        at = 100
    elif boot[82:87] == b"FAT32" and boot[66] in (0x28, 0x29):
        at = 67
    elif boot[54:57] == b"FAT" and boot[38] in (0x28, 0x29):
        at = 39
    else:
        return None
    serial, = struct.unpack_from("<I", boot, at)
    return f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"


def mark_examined_disk(mounted: list[dict], names: list[dict], own: dict) -> None:
    """Which MountedDevices values and EMDMgmt volumes are the examined disk's own (`this_disk_volume`)."""
    by_offset = {p["offset"]: p["volume"] for p in own["partitions"]}
    by_guid = {p["guid"]: p["volume"] for p in own["partitions"] if p["guid"]}
    by_serial = {p["serial"]: p["volume"] for p in own["partitions"] if p["serial"]}
    for m in mounted:
        if m["kind"] == "mbr" and m["disk_signature"] == own["disk_signature"]:
            m["this_disk_volume"] = by_offset.get(m["partition_offset"])
            m["tied_by"] = "the disk examined has this signature" + (
                f", and its volume {m['this_disk_volume']} begins there" if m["this_disk_volume"] is not None
                else ", but no partition there now")
        elif m["kind"] == "gpt" and m["partition_guid"] in by_guid:
            m["this_disk_volume"] = by_guid[m["partition_guid"]]
            m["tied_by"] = f"volume {m['this_disk_volume']} of the disk examined has this partition GUID"
    for v in names:
        v["this_disk_volume"] = by_serial.get(v["volume_serial"])


def tie_mounted(mounted: list[dict], names: list[dict], devices: list[dict], points: list[dict]) -> None:
    """Give each MountedDevices value the USB storage device it is (device_serial) and `tied_by`, how that is known; where
    only elimination is left, `candidates` and `tied_by`, no device_serial. A signature stands for one disk, so what ties
    one of its values ties them all; a GPT value names only its own partition."""
    window = PAIR_SECONDS * 1_000_000_000
    look = Named(devices)
    # not the SetupAPI logs' times: they are the machine's local clock with no zone, and these are UTC
    serial_of = {d["key"]: d["serial"] for d in devices}

    def disk_of(m):
        return ("mbr", m["disk_signature"]) if m["kind"] == "mbr" else ("gpt", m["partition_guid"]) \
            if m["kind"] == "gpt" else None

    prefixes: dict = {}
    for d in devices:
        if d["parent_id_prefix"]:
            prefixes.setdefault(f"{d['parent_id_prefix']}&RM".upper(), set()).add(d["key"])
    disks: dict = {}
    for m in mounted:
        for field in ("device_serial", "device_key", "tied_by", "this_disk_volume"):
            m.setdefault(field, None)
        m.update(candidates=[], candidates_more=0, device_candidates=[], device_candidates_more=0)
        if m.get("serial"):
            m.update(device_serial=m["serial"], tied_by="recorded: the value names the device")
            look.name(m)
        elif m["kind"] == "device":
            # Windows XP: \??\STORAGE#RemovableMedia#7&326659cd&0&RM#{...}, the device's ParentIdPrefix and "&RM"
            parts = m["device"].split("#")
            named = prefixes.get(parts[2].upper(), ()) if len(parts) > 2 else ()
            if len(named) == 1:
                key, = named
                m.update(device_serial=serial_of[key], device_key=key,
                         tied_by="recorded: the value holds the device's ParentIdPrefix")
        elif disk_of(m) and not m["tied_by"]:
            disks.setdefault(disk_of(m), []).append(m)
    # The events of each device a mount can follow: its key's last write (at a later connection too), and its times
    events = sorted((d[field], d["key"], what) for d in devices for field, what in (
        ("key_written", "last USBSTOR key write"), ("first_installed", "first install"), ("installed", "install"),
        ("last_arrival", "last arrival")) if d.get(field) is not None)
    times = [e[0] for e in events]
    mounts: dict = {}
    for p in points:
        if p.get("volume_guid") and p["written"] is not None:
            mounts.setdefault(p["volume_guid"], []).append(p)
    paired: dict = {}
    for v in names:
        if v.get("device_serial") and v.get("volume_guid"):
            paired.setdefault(v["volume_guid"], []).append(v)
    ties: dict = {}
    for disk, values in disks.items():
        crowded = False
        # a device's key, or its serial where it is not listed -> (ns from the mount to its event, how it is said)
        nearest: dict = {}
        maybe: dict = {}                # the same, of those a volume's record only may mean: never made the device
        more, unclear = 0, None
        for guid in {m["volume_guid"] for m in values if m["volume_guid"]}:
            for v in paired.get(guid, ()):
                if not v.get("device_key") and v.get("device_candidates"):
                    maybe.update(dict.fromkeys(v["device_candidates"]))
                    more = max(more, v.get("device_candidates_more") or 0)
                    unclear = (f"not proven: its volume {v['volume_serial']} is paired with a device of serial "
                               f"{v['device_serial']} ({v['paired_by']}), and which listed device that is is not known")
                    continue
                key = v.get("device_key") or ("unlisted", registry.fold(v["device_serial"]))
                serial_of.setdefault(key, v["device_serial"])
                nearest[key] = (0, f"not proven: its volume {v['volume_serial']} is paired with the device "
                                   f"({v['paired_by']}), and with this mount by time")
            for p in mounts.get(guid, ()):
                first = bisect.bisect_left(times, p["written"] - window)
                last = bisect.bisect_right(times, p["written"] + window)
                crowded |= last - first > MAX_NEAR
                for when, key, what in events[first:min(last, first + MAX_NEAR)]:
                    gap = abs(when - p["written"])
                    if key not in nearest or gap < nearest[key][0]:
                        nearest[key] = (gap, f"time, not proven: {p['user']}'s MountPoints2 key for it was written "
                                                f"{gap / 1e9:.1f} s from the device's {what}")
        if len(nearest) == 1 and not crowded and not maybe:
            (key, (_, how)), = nearest.items()
            ties[disk] = key
            for m in values:
                m.update(device_serial=serial_of[key], device_key=key if isinstance(key, str) else None, tied_by=how)
        elif nearest or maybe:
            either = {**nearest, **maybe}
            serials, serials_more = _few(serial_of[key] for key in either if key in serial_of)
            keys, keys_more = _few((key for key in either if isinstance(key, str)), more)
            for m in values:
                m.update(candidates=serials, candidates_more=serials_more, device_candidates=keys,
                         device_candidates_more=keys_more, tied_by=unclear or
                         f"time: several devices have an event within {PAIR_SECONDS} s of its mount")
    left = [disk for disk, values in disks.items() if disk not in ties and not values[0]["candidates"]]
    known = {m["device_key"] for m in mounted if m["device_key"]}
    free = [d for d in devices if d["key"] not in known]
    if len(left) == 1 and len(free) == 1 and ties:
        for m in disks[left[0]]:
            m.update(candidates=[free[0]["serial"]], device_candidates=[free[0]["key"]],
                     tied_by="elimination, not proven: every other USB storage device listed is tied to another disk, if "
                             "this was a USB storage device whose key is still there")


def _use_ties(names: list[dict], mounted: list[dict]) -> None:
    """A volume left without its device takes the one its mount's disk is tied to, or is told the one elimination leaves."""
    by_disk = {(m["disk_signature"], m["partition_offset"]): m for m in mounted if m["kind"] == "mbr"}
    for v in names:
        entry = by_disk.get((v["disk_signature"], v["partition_offset"]))
        if v["device_serial"] or entry is None:
            continue
        if entry["device_serial"]:
            v.update(device_serial=entry["device_serial"], device_key=entry["device_key"],
                     device_candidates=entry["device_candidates"],
                     device_candidates_more=entry["device_candidates_more"], unpaired=None, would_decide=None,
                     paired_by=f"signature, not proven: mounted (MountPoints2, by time) from the disk of signature "
                               f"{v['disk_signature']}, which is tied to the device ({entry['tied_by']})")
        elif entry["candidates"]:
            for field in ("candidates", "device_candidates"):
                v[field], v[f"{field}_more"] = _few([*(v.get(field) or ()), *entry[field]], max(
                    v.get(f"{field}_more") or 0, entry[f"{field}_more"]))
            v["would_decide"] = (f"its disk signature {v['disk_signature']} points to device(s) "
                                 f"{', '.join(entry['candidates'])} ({entry['tied_by']}): a device's own first sector "
                                 f"holds its signature (bytes 440 to 443), which would prove it")


def _name_points(points: list[dict], mounted: list[dict]) -> None:
    """Each user's mount with the drive letter, disk and device MountedDevices ties to its volume GUID, and what the GUID
    itself is where MountedDevices has no value of it (`volume_guid_is`)."""
    by_guid = {m["volume_guid"]: m for m in mounted if m["volume_guid"]}
    by_place: dict = {}
    for m in mounted:       # the value with a letter, where the volume has one
        place = m.get("disk_signature"), m.get("partition_offset")
        if m["kind"] == "mbr" and (m["drive_letter"] or place not in by_place):
            by_place[place] = m
        elif m["kind"] == "gpt" and (m["drive_letter"] or m["partition_guid"] not in by_place):
            by_place[m["partition_guid"]] = m
    for p in points:
        p.update(volume_guid_is=None, device_serial=None, device_key=None, device_candidates=[],
                 device_candidates_more=0, tied_by=None)
        guid = p["volume_guid"]
        entry = by_guid.get(guid) if guid else None
        if guid and entry is None:
            named = guid_volume(guid)
            if named:
                p.update(volume_guid_is=f"MBR disk signature {named['disk_signature']}, partition at byte "
                                        f"{named['partition_offset']}")
                entry = by_place.get((named["disk_signature"], named["partition_offset"]))
            elif guid.strip("{}") in by_place:
                p["volume_guid_is"] = "the GPT partition's own GUID"
                entry = by_place[guid.strip("{}")]
            if entry:
                p["drive_letter"] = entry["drive_letter"]
        if entry:
            p.update({f: entry[f] for f in ("device_serial", "device_key", "device_candidates",
                                           "device_candidates_more", "tied_by")})


def volume_names(software) -> list[dict]:
    """EMDMgmt's subkeys: each volume's label and serial (named ..._LABEL_SERIAL, the serial in decimal)."""
    key = winsys._open(software, "Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt") if software is not None else None
    found = []
    for sub in key.subkeys() if key is not None else ():
        if len(found) >= MAX_VALUES:
            break
        match = re.match(r"^(.*)_(\d+)$", sub.name)
        label, serial = None, None
        if match:
            head, number = match.group(1), int(match.group(2))
            if number <= 0xFFFFFFFF:
                serial = f"{number >> 16:04X}-{number & 0xFFFF:04X}"
            if "#" in head:      # a device path: the label follows its interface GUID
                label = head.rsplit("}", 1)[1] if "}" in head else None
            elif len(head) >= 6 and head[4:6] == "__":
                # A 6-character code, then the label (seen on Windows 7: "JOJ___Authorized USB_1551191358",
                # "TO_B__IAMAN $_@_2657770370"); a label may hold "_" itself, so it is not split on it
                label = head[6:]
            else:
                label = head
        usbstor, device_serial = _usbstor(sub.name)
        found.append({"key": f"Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt\\{sub.name}", "label": label or None,
                      "volume_serial": serial, "device_serial": device_serial, "usbstor": usbstor,
                      "written": registry.key_written_ns(sub)})
    return found


def portable_devices(software, system=None, control_set: str | None = None) -> list[dict]:
    """SOFTWARE's Windows Portable Devices entries: the name Windows showed for each volume or MTP device, and which
    device it is; an MTP device's times from SYSTEM's Enum\\USB."""
    key = winsys._open(software, "Microsoft\\Windows Portable Devices\\Devices") if software is not None else None
    found = []
    for sub in key.subkeys() if key is not None else ():
        if len(found) >= MAX_VALUES:
            break
        name = winsys._values(sub).get("FriendlyName")
        entry = {"key": f"Microsoft\\Windows Portable Devices\\Devices\\{sub.name}",
                 "friendly_name": name if isinstance(name, str) else None, "kind": "unknown", "device_serial": None,
                 "vid": None, "pid": None, "written": registry.key_written_ns(sub)}
        usbstor, device_serial = _usbstor(sub.name)
        mtp = re.match(r"^USB#VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})#([^#]+)$", sub.name, re.IGNORECASE)
        if usbstor:
            entry.update(kind="volume", device_serial=device_serial, usbstor=usbstor)
        elif mtp:
            entry.update(kind="device (MTP)", device_serial=mtp.group(3), vid=mtp.group(1).upper(),
                         pid=mtp.group(2).upper())
            usb = winsys._open(system, f"{control_set}\\Enum\\USB\\VID_{mtp.group(1)}&PID_{mtp.group(2)}\\"
                                       f"{mtp.group(3)}") if system is not None and control_set else None
            if usb is not None:
                values = winsys._values(usb)
                entry["usb_key"] = f"{control_set}\\Enum\\USB\\VID_{mtp.group(1)}&PID_{mtp.group(2)}\\{mtp.group(3)}"
                entry["device_description"] = next((v for v in (values.get("FriendlyName"), values.get("DeviceDesc"))
                                                    if isinstance(v, str)), None)
                entry.update(_device_times(usb))
        found.append(entry)
    return found


def mark_shared_labels(names: list[dict], notes: list) -> None:
    """A label more than one volume serial number has (the cdexp MCP server's round 32): two volumes, or one formatted
    again with its label. Each volume's label_shared_with lists the other serial numbers; a note names them."""
    serials: dict = {}
    for v in names:
        if v["label"]:
            serials.setdefault(v["label"], set()).add(v["volume_serial"] or "?")
    for v in names:
        others = sorted(serials.get(v["label"], set()) - {v["volume_serial"] or "?"}) if v["label"] else []
        v["label_shared_with"] = others or None
    shared = {label: found for label, found in serials.items() if len(found) > 1}
    if shared:
        notes.append("a volume label more than one volume serial number has (EMDMgmt): two volumes, or one formatted "
                     "again with the same label (a new serial number): " + "; ".join(
                         f"{label!r}: {', '.join(sorted(found))}" for label, found in sorted(shared.items())))


def pair_volumes(names: list[dict], devices: list[dict], portable: list[dict], points: list[dict],
                 mounted: list[dict]) -> None:
    """Give each EMDMgmt volume its device (device_serial, paired_by, candidates) and its mount (volume_guid,
    drive_letter, disk_signature, partition_offset, mounted_by), as far as the registry shows them."""
    window = PAIR_SECONDS * 1_000_000_000
    look = Named(devices)
    by_guid = {m["volume_guid"]: m for m in mounted if m["volume_guid"]}
    for point in points:
        if point.get("volume_guid") and point["volume_guid"] not in by_guid:
            named = guid_volume(point["volume_guid"])
            if named:
                by_guid[point["volume_guid"]] = named
    for v in names:
        v.update(paired_by=None, candidates=[], candidates_more=0, volume_guid=None, drive_letter=None, disk_signature=None,
                 partition_offset=None, mounted_by=None, mount_paired_by=None, unpaired=None)
        look.name(v)
        why: list[str] = []          # the cdexp MCP server's round 30: say why a volume is left without its device
        if v.get("this_disk_volume") is not None and not v["device_serial"]:
            # ReadyBoost lists fixed volumes too: a device installed as Windows first saw its own would be taken for it
            v["unpaired"] = (f"volume {v['this_disk_volume']} of the disk examined has this serial: most likely this is "
                             f"that volume's own entry, no USB device's")
            continue
        if v["device_serial"]:
            v["paired_by"] = "EMDMgmt's key names the device"
        elif v["label"]:
            labelled = {registry.fold(p.get("usbstor") or p["device_serial"]): p for p in portable
                        if p["kind"] == "volume" and p["device_serial"] and p["friendly_name"] == v["label"]}
            if len(labelled) == 1:
                named, = labelled.values()
                v["device_serial"] = named["device_serial"]
                v["device_key"], v["device_candidates"], v["device_candidates_more"] = look.find(
                    named.get("usbstor"), named["device_serial"])
                v["paired_by"] = ("label, likely, not proven: the one device whose Windows Portable Devices entry "
                                  "has this volume label")
            elif labelled:
                v["candidates"], v["candidates_more"] = _few(p["device_serial"] for p in labelled.values())
                each = [look.find(p.get("usbstor"), p["device_serial"]) for p in labelled.values()]
                v["device_candidates"], v["device_candidates_more"] = _few(
                    (key for one, keys, _ in each for key in ([one] if one else keys)), max(more for _, _, more in each))
                why.append(f"label: {len(labelled)} devices' Windows Portable Devices entries have this label")
            else:
                why.append("label: no Windows Portable Devices entry has this label")
        elif not v["device_serial"]:
            why.append("label: EMDMgmt gives none")
        if v["device_serial"] is None and v["written"] is not None:
            near = []
            for d in devices:
                for field in ("first_installed", "installed", "last_arrival"):
                    if d.get(field) is not None and abs(v["written"] - d[field]) <= window:
                        near.append((abs(v["written"] - d[field]), d["key"], d["serial"], field))
            keys = sorted({key for _, key, _, _ in near})
            if not keys:
                gaps = [abs(v["written"] - d[f]) for d in devices for f in ("first_installed", "installed",
                                                                              "last_arrival") if d.get(f) is not None]
                why.append(f"time: no device was installed or arrived within {PAIR_SECONDS} s of its EMDMgmt write"
                           + (f" (the nearest {min(gaps) / 1e9:.0f} s away)" if gaps else " (no device times)"))
            elif len(keys) > 1:
                why.append(f"time: {len(keys)} devices were installed or arrived within {PAIR_SECONDS} s")
            if len(keys) == 1:
                gap, key, serial, field = min(near)
                v.update(device_serial=serial, device_key=key, device_candidates=[], device_candidates_more=0)
                event = {"first_installed": "first install", "installed": "install"}.get(field, "last arrival")
                v["paired_by"] = f"time, not proven: EMDMgmt written {gap / 1e9:.1f} s from the device's {event}"
            elif keys:
                v["candidates"], v["candidates_more"] = _few(
                    [*v["candidates"], *(serial for _, _, serial, _ in near)], v["candidates_more"])
                v["device_candidates"], v["device_candidates_more"] = _few([*v["device_candidates"], *keys],
                                                                           v["device_candidates_more"])
        if v["written"] is None:
            if v["device_serial"] is None:
                why.append("time: EMDMgmt's key has no write time")
                v["unpaired"] = "; ".join(why)
            continue
        guids = {(p["volume_guid"], p["user"]) for p in points
                 if p.get("volume_guid") and p["written"] is not None and abs(v["written"] - p["written"]) <= window}
        if not guids:
            why.append(f"mount: no user's MountPoints2 key was written within {PAIR_SECONDS} s")
        elif len({g for g, _ in guids}) > 1:
            why.append(f"mount: {len({g for g, _ in guids})} volumes' MountPoints2 keys were written within "
                       f"{PAIR_SECONDS} s")
        if len({g for g, _ in guids}) == 1:
            guid = next(iter(guids))[0]
            gap = min(abs(v["written"] - p["written"]) for p in points
                      if p.get("volume_guid") == guid and p["written"] is not None)
            v.update(volume_guid=guid, mounted_by=", ".join(sorted(u for _, u in guids)),
                     mount_paired_by=f"time, not proven: MountPoints2 written {gap / 1e9:.1f} s from EMDMgmt's key")
            entry = by_guid.get(guid)
            if entry is not None:
                v.update(disk_signature=entry.get("disk_signature"), partition_offset=entry.get("partition_offset"))
                # the same volume under a letter: every identifying field the same, partition_guid included (a GPT
                # volume has no signature or offset), and at least one of them known: two volumes that name nothing
                # are not the same one (the engineering review's D-403: a GPT USB volume took the system disk's C:)
                fields = ("disk_signature", "partition_offset", "partition_guid", "device")
                letter = next((m["drive_letter"] for m in mounted if m["drive_letter"] and m is not entry
                               and any(entry.get(f) is not None for f in fields)
                               and all(m.get(f) == entry.get(f) for f in fields)), None)
                v["drive_letter"] = letter
                if v["device_serial"] is None and entry.get("serial"):
                    v["device_serial"] = entry["serial"]
                    v["device_key"], v["device_candidates"], v["device_candidates_more"] = look.find(
                        entry.get("usbstor"), entry["serial"])
                    v["paired_by"] = ("time, not proven: mounted (MountPoints2) within the window, and MountedDevices "
                                      "names that volume's device")
                elif v["device_serial"] is None:
                    why.append("mount: MountedDevices names no device for the volume mounted then")
            elif v["device_serial"] is None:
                why.append("mount: MountedDevices has no entry for the volume mounted then")
        if v["device_serial"] is None:
            v["unpaired"] = "; ".join(why) or None
    _what_would_decide(names)


def _what_would_decide(names: list[dict]) -> None:
    """For each volume left without its device, what the registry still says about which it was (the MCP server's
    round r1218, the Data Leakage PC: a third "IAMAN $_@" volume, B4D8-5399, left with "formatted again?" and nothing
    to settle it): its disk signature against the paired volumes'. A quick or full format keeps the MBR's disk
    signature, so the same signature as a paired volume points to that device formatted again; a different one to
    another device, or the same one partitioned again. An inference, said as one."""
    for v in names:
        v["would_decide"] = None
        if v.get("device_serial") or v.get("this_disk_volume") is not None:
            continue
        signature = v.get("disk_signature")
        if signature is None:
            v["would_decide"] = ("no disk signature known for it (no mount paired): only the device's own record "
                                 "(its serial in EMDMgmt, or a MountedDevices entry naming it) would decide which it was")
            continue
        same = sorted({o["device_serial"] for o in names
                       if o is not v and o.get("device_serial") and o.get("disk_signature") == signature})
        if same:
            v["would_decide"] = (f"its disk signature {signature} is that of the volume of device(s) "
                                 + ", ".join(same)
                                 + ": most likely that device, formatted again (a format keeps the MBR's signature), "
                                   "an inference from MountedDevices")
        else:
            paired = [o for o in names if o is not v and o.get("device_serial")]
            others = sorted({o["disk_signature"] for o in paired if o.get("disk_signature")})
            unknown = sorted({o["device_serial"] for o in paired if not o.get("disk_signature")})
            first_sector = (f"each device's own first sector holds its signature (bytes 440 to 443): the one that "
                            f"reads {signature} was it")
            if not others:
                # nothing known to compare with: "another device" would be a guess (on the Data Leakage PC the
                # paired 9E6A-5B82's mount was not paired, so its signature is not known)
                v["would_decide"] = (f"its disk signature is {signature}, and no paired volume's is known"
                                     + (f" (device(s) {', '.join(unknown)})" if unknown else "")
                                     + f", so the registry cannot tell which it was: {first_sector}")
            else:
                v["would_decide"] = (f"its disk signature {signature} is not that of any paired volume whose "
                                     f"signature is known ({', '.join(others)}): another device, or one of those "
                                     f"partitioned again (which writes a new signature; a format alone keeps it)"
                                     + (f"; device(s) {', '.join(unknown)} have none known, so it may be theirs"
                                        if unknown else "")
                                     + f". {first_sector}")


def mount_points(hive) -> list[dict]:
    """One user's MountPoints2 subkeys: the volumes (by GUID) and shares their Explorer mounted."""
    base = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2"
    key = winsys._open(hive, base)
    found = []
    for sub in key.subkeys() if key is not None else ():
        if len(found) >= MAX_VALUES:
            break
        name = sub.name
        share = name.replace("#", "\\") if name.startswith("##") else None
        found.append({"key": f"{base}\\{name}", "volume_guid": name.lower() if name.startswith("{") else None,
                      "share": share, "written": registry.key_written_ns(sub)})
    return found


def setupapi_first(text: str) -> dict[str, str]:
    """{instance path (upper case): the start of its first Device Install section} from setupapi.dev.log."""
    found = {}
    pending = None
    for line in text.splitlines():
        if pending is not None:
            start = SETUPAPI_START.match(line)
            if start:
                found.setdefault(pending, start.group(1).replace("/", "-"))
            pending = None
        # A header is a short line: a long one is skipped, so no line can make the pattern work hard
        header = SETUPAPI_HEADER.match(line) if line.startswith(">>>") and len(line) <= MAX_SETUPAPI_LINE else None
        if header:
            pending = header.group(1).upper()
    return found


def setupapi_xp_text(data: bytes) -> str:
    """Windows XP's setupapi.log as text: UTF-16 by its byte order mark, or by every other byte of its start being 0;
    else ANSI in a code page not known here, read as Latin-1 (every byte decodes, and what is matched is ASCII)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    head = data[:64]
    if len(head) >= 4 and not any(head[1::2]) and all(head[0::2]):
        return data.decode("utf-16-le", "replace")
    return data.decode("latin-1")


def setupapi_xp(text: str, wanted: set[str]) -> dict[str, dict]:
    """{instance path (upper case): {"finished": time or None, "unfinished": time or None, "outcome": str or None}}
    from Windows XP's setupapi.log, for the instance paths in `wanted`. `finished`: the start of the first section
    that says its install finished. `unfinished`: of the first section before that one that names an install of it
    and does not say it finished, with `outcome` "error line" (the section has an `#E` line) or "no success line".
    "First" is by the log's order, as for setupapi.dev.log."""
    found: dict[str, dict] = {}
    began = None                      # the open section's time; None outside a section with a readable header
    named: dict[str, bool] = {}       # the wanted instances the open section names: whether it says they finished
    errors = False

    def close():
        for path, finished in named.items():
            entry = found.setdefault(path, {"finished": None, "unfinished": None, "outcome": None})
            if entry["finished"] is not None:
                continue
            if finished:
                entry["finished"] = began
            elif entry["unfinished"] is None:
                entry["unfinished"] = began
                entry["outcome"] = "error line" if errors else "no success line"

    for line in io.StringIO(text, newline="\n"):
        if line.startswith("["):      # any such line ends a section, so a damaged header lends its lines no time
            close()
            began, errors = None, False
            named.clear()
            header = XP_HEADER.match(line) if len(line) <= MAX_SETUPAPI_LINE else None
            if header:
                try:
                    began = str(datetime.datetime(*map(int, header.groups())))
                except ValueError:    # no such date or time
                    pass
            continue
        if began is None or not line.startswith("#") or len(line) > MAX_SETUPAPI_LINE:
            continue
        errors = errors or XP_ERROR.match(line) is not None
        finished = XP_FINISHED.match(line)
        match = finished or XP_STARTED.match(line)
        if match:
            path = match.group(1).upper()
            if path in wanted:
                named[path] = named.get(path, False) or finished is not None
    close()
    return found


def summary(system, software, users, setupapi: str | None, setupapi_log: str = "setupapi.dev.log",
            own: dict | None = None) -> dict:
    """Everything above for one installation; `users`: [(user, NTUSER hive)]; `setupapi`: the text of the SetupAPI
    log `setupapi_log` names ("setupapi.log" is Windows XP's), or None; `own`: examined_disk's, or None where the disk
    was not read."""
    try:
        current = int(winsys._values(registry.open_path(system, "Select"))["Current"])
    except Exception:
        raise winsys.WinsysError("no Select\\Current value: not a SYSTEM hive, or damaged") from None
    control_set = f"ControlSet{current:03}"
    found_devices, notes = devices(system, control_set)
    if setupapi is not None:
        paths = [("USBSTOR\\" + d["key"].split("\\USBSTOR\\", 1)[1]).upper() for d in found_devices]
        if setupapi_log == "setupapi.log":
            xp = setupapi_xp(setupapi, set(paths))
            for device, path in zip(found_devices, paths):
                entry = xp.get(path, {})
                device["setupapi_first_install_local"] = entry.get("finished")
                device["setupapi_log"] = setupapi_log
                device["setupapi_unfinished_local"] = entry.get("unfinished")
                device["setupapi_unfinished"] = entry.get("outcome")
            notes.append(XP_NOTE)
        else:
            first = setupapi_first(setupapi)
            for device, path in zip(found_devices, paths):
                device["setupapi_first_install_local"] = first.get(path)
    look, shared = Named(found_devices), Capped(8)
    serial_of = {d["key"]: d["serial"] for d in found_devices}
    for keys in look.by_serial.values():
        if len(keys) > 1:
            shared.add(f"{len(keys) + keys.dropped} devices have the serial number {serial_of[keys.items[0]]} "
                       f"({keys.said()})")
    if shared.items:
        notes.append(f"{shared.said()}: a serial number alone does not say which of them a record means; device_key is "
                     f"given where the record or a time does, else device_candidates names each")
    mounted = mounted_devices(system)
    letters = {m["volume_guid"]: None for m in mounted if m["volume_guid"]}
    by_data = {}
    for m in mounted:     # a drive letter and a volume GUID with the same data are the same volume
        sig = (m.get("disk_signature"), m.get("partition_offset"), m.get("partition_guid"), m.get("device"))
        if any(field is not None for field in sig):     # two values that say nothing are not one volume
            by_data.setdefault(sig, []).append(m)
    for group in by_data.values():
        letter = next((m["drive_letter"] for m in group if m["drive_letter"]), None)
        for m in group:
            if m["volume_guid"]:
                letters[m["volume_guid"]] = letter
    mounts = []
    for user, hive in users:
        for point in mount_points(hive):
            point["user"] = user
            point["drive_letter"] = letters.get(point["volume_guid"]) if point["volume_guid"] else None
            mounts.append(point)
    if any(d["last_arrival"] is None for d in found_devices):
        notes.append("Windows 7 and earlier keep no last arrival or removal times with the device (0066, 0067); "
                     f"the USBSTOR key's last write, the MountPoints2 keys and {setupapi_log} bound them")
    if any(m["kind"] == "mbr" for m in mounted):
        notes.append("a volume Windows records by MBR disk signature and partition offset is matched to its device "
                     "by the signature in the device's own first sector (bytes 440 to 443)")
    if own is None:
        notes.append("the examined disk's own partitions were not read: its volumes are not told apart from a USB "
                     "device's")
    elif own["not_compared"]:
        notes.append(f"{own['not_compared']} partitions past the first {MAX_PARTITIONS} of the disk examined were not "
                     f"compared with MountedDevices")
    portable = portable_devices(software, system, control_set)
    for p in portable:
        look.name(p)
    names = volume_names(software)
    mark_examined_disk(mounted, names, own or {"disk_signature": None, "partitions": []})
    pair_volumes(names, found_devices, portable, mounts, mounted)
    tie_mounted(mounted, names, found_devices, mounts)
    _use_ties(names, mounted)
    _name_points(mounts, mounted)
    mark_shared_labels(names, notes)
    if any(v["paired_by"] and v["paired_by"].startswith("time") for v in names):
        notes.append(f"a volume paired by time was written within {PAIR_SECONDS} s of the device's install or arrival, "
                     f"or of a mount: likely, not proven; the device's own first sector (its disk signature) or the "
                     f"volume's boot sector (its serial) confirms it, given the device")
    return {"control_set": current, "devices": found_devices, "mounted": mounted,
            "volume_names": names, "portable_devices": portable, "mount_points": mounts, "notes": notes,
            "setupapi_read": setupapi is not None}
