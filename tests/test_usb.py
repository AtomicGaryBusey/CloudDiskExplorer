"""USB storage devices from the registry and setupapi.dev.log (cdexp/usb.py; `cdexp usb`), on hives built here in
the layouts NIST CFReDS's Data Leakage PC (Windows 7) and Windows 8 and later write."""

import io
import struct
import uuid

import hivewriter as hw
from cdexp import cli, registry, usb

FT = 130716114713560000            # 2015-03-23T18:31:11.356Z as a FILETIME
GUID = "{a2f2048e-d228-11e4-b630-000c29ff2429}"
OTHER = "{662626a6-d181-11e4-9591-000c29ff2429}"
INTERFACE = "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"


def _hives():
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, 1)
    enum = system.key("ControlSet001").key("Enum")
    cruzer = enum.key("USBSTOR").key("Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01")
    win7 = cruzer.key("4C530012550531106501&0").value("FriendlyName", hw.REG_SZ, "SanDisk Cruzer Fit USB Device")
    props = win7.key("Properties").key(usb.PROPERTIES)
    props.key("00000064").key("00000000").value("Type", hw.REG_BINARY, b"\x10\0\0\0") \
        .value("Data", hw.REG_BINARY, struct.pack("<Q", FT))
    props.key("00000065").key("00000000").value("Data", hw.REG_BINARY, struct.pack("<Q", FT))
    win8 = cruzer.key("7&2a4b4b2&0")             # no serial of its own: Windows made this one
    times = win8.key("Properties").key(usb.PROPERTIES)
    for number, delta in ((0x64, 0), (0x66, 3600), (0x67, 7200)):
        times.key(f"{number:04X}").value("", 0x10, struct.pack("<Q", FT + delta * 10_000_000))
    enum.key("USB").key("VID_0781&PID_5571").key("4C530012550531106501")
    mounted = system.key("MountedDevices")
    mbr = struct.pack("<IQ", 0xE221034C, 65536)
    mounted.value("\\DosDevices\\E:", hw.REG_BINARY, mbr).value(f"\\??\\Volume{GUID}", hw.REG_BINARY, mbr)
    device = f"\\??\\USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01#4C530012550531106501&0#{INTERFACE}"
    mounted.value("\\DosDevices\\F:", hw.REG_BINARY, device.encode("utf-16-le"))
    gpt = b"DMIO:ID:" + uuid.UUID("12345678-1234-5678-1234-567812345678").bytes_le
    mounted.value("\\DosDevices\\G:", hw.REG_BINARY, gpt)
    mounted.value("\\DosDevices\\H:", hw.REG_BINARY, b"\xff\xfe junk")
    software = hw.Key("SOFTWARE")
    emd = software.key("Microsoft").key("Windows NT").key("CurrentVersion").key("EMDMgmt")
    emd.key("TO_B__IAMAN $_@_2657770370")
    emd.key(f"_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01#4C530012550531106501&0#{INTERFACE}"
            f"Authorized USB_1551191358")
    ntuser = hw.Key("NTUSER")
    points = ntuser.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer") \
        .key("MountPoints2")
    points.key(GUID)
    points.key(OTHER)
    points.key("##10.11.11.128#secured_drive")
    return [registry.open_hive(hw.hive(h))[0] for h in (system, software, ntuser)]


SETUPAPI = (">>>  [Device Install (Hardware initiated) - "
            "USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01\\4C530012550531106501&0]\r\n"
            ">>>  Section start 2015/03/24 09:58:32.859\r\n     dvi: ...\r\n"
            ">>>  [Device Install (Hardware initiated) - "
            "USBSTOR\\Disk&Ven_SanDisk&Prod_Cruzer_Fit&Rev_2.01\\4C530012550531106501&0]\r\n"
            ">>>  Section start 2015/03/25 08:00:00.000\r\n")


def test_devices_volumes_and_who_mounted_them():
    system, software, ntuser = _hives()
    found = usb.summary(system, software, [("informant", ntuser)], SETUPAPI)
    win7, win8 = found["devices"]
    ns = (FT - usb.FILETIME_EPOCH) * 100
    assert (win7["vendor"], win7["product"], win7["revision"], win7["serial"]) == (
        "SanDisk", "Cruzer Fit", "2.01", "4C530012550531106501")
    assert win7["serial_from_device"] and (win7["vid"], win7["pid"]) == ("0781", "5571")
    assert win7["installed"] == win7["first_installed"] == ns and win7["last_arrival"] is None
    assert win7["setupapi_first_install_local"] == "2015-03-24 09:58:32.859"      # the first section, not the later
    assert not win8["serial_from_device"] and win8["last_arrival"] == ns + 3600 * 10**9
    assert win8["last_removal"] == ns + 7200 * 10**9 and win8["first_installed"] is None
    mounted = {m["name"]: m for m in found["mounted"]}
    assert (mounted["\\DosDevices\\E:"]["disk_signature"], mounted["\\DosDevices\\E:"]["partition_offset"]) == (
        "e221034c", 65536)
    assert mounted["\\DosDevices\\F:"]["serial"] == "4C530012550531106501"
    assert mounted["\\DosDevices\\F:"]["device_key"] == win7["key"]
    assert mounted["\\DosDevices\\G:"]["partition_guid"] == "12345678-1234-5678-1234-567812345678"
    assert mounted["\\DosDevices\\H:"]["kind"] == "unknown"
    names = {v["label"]: v for v in found["volume_names"]}
    assert names["IAMAN $_@"]["volume_serial"] == "9E6A-5B82"           # a label holding "_" is kept whole
    assert names["Authorized USB"]["volume_serial"] == "5C75-4D3E"
    assert names["Authorized USB"]["device_serial"] == "4C530012550531106501"
    points = {p["volume_guid"] or p["share"]: p for p in found["mount_points"]}
    assert points[GUID.lower()]["drive_letter"] == "E:" and points[GUID.lower()]["user"] == "informant"
    assert points[OTHER.lower()]["drive_letter"] is None and points["\\\\10.11.11.128\\secured_drive"]
    assert any("Windows 7 and earlier" in n for n in found["notes"])
    text = "\n".join(cli.usb_lines({"artifact": "/Windows/System32/config/SYSTEM", "logs": [],
                                    "replay": {"dirty": False, "format": "new", "applied": 0, "notes": []},
                                    **found}))
    assert "SanDisk Cruzer Fit 2.01  serial 4C530012550531106501, USB 0781:5571" in text
    assert "(made by Windows: the device has none)" in text and "mounted by:      informant:" in text


def test_damaged_and_missing_parts_do_not_raise():
    system, _, _ = _hives()
    found = usb.summary(system, None, [], None)
    assert found["volume_names"] == [] and found["mount_points"] == [] and not found["setupapi_read"]
    assert usb.mounted_value(b"DMIO:ID:short") == {"kind": "unknown"}          # too short for a GUID
    assert usb.mounted_value(b"\x00" * 7) == {"kind": "unknown"} and usb.mounted_value(42) == {"kind": "unknown"}
    assert usb._filetime(b"\x01") is None and usb._filetime(struct.pack("<Q", 2**64 - 1)) is None
    assert usb.setupapi_first(">>>  [Device Install - USBSTOR\\x]\n no section line") == {}


def test_hostile_setupapi_and_letters():
    """A crafted setupapi.dev.log is scanned a line at a time, so no pattern can search across lines; a value name
    that is not a drive letter gives none, and printed text is escaped (security review)."""
    import time

    hostile = (">>>  [Device Install " + "x" * 200_000 + "\n" + ">>> " * 20_000 + "\n"
               + ">>>  [Device Install " + "- USBSTOR\\" * 20_000 + "\n")
    # a clock: backtracking is inside one search. Read a line at a time this takes well under 0.1 s; the pattern once
    # searched over the whole text takes about 25 s (over ten times as much, as this had, hours)
    began = time.monotonic()
    assert usb.setupapi_first(hostile) == {}
    assert time.monotonic() - began < 5
    two = ">>>  [Device Install (x) - USBSTOR\\A\\1&0]\n>>>  Section start 2015/03/24 09:58:32.859\n"
    assert usb.setupapi_first(two) == {"USBSTOR\\A\\1&0": "2015-03-24 09:58:32.859"}
    system, _, _ = _hives()
    assert all(m["drive_letter"] in (None, "E:", "F:", "G:", "H:") for m in usb.mounted_devices(system))
    lines = cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                                                         "applied": 0, "notes": []},
                           "control_set": 1, "devices": [], "mounted": [], "volume_names": [], "notes": [],
                           "mount_points": [{"user": "u", "key": "k", "volume_guid": "{g}", "share": None,
                                             "drive_letter": "\x1b[31mE:", "written": None}]})
    assert "\x1b" not in "\n".join(lines)


def test_portable_devices_name_volumes_and_mtp_phones():
    """Windows Portable Devices: a volume's label by its USBSTOR serial, and an MTP phone, which has no USBSTOR key,
    with its times from Enum\\USB (the layout the Africa DFIR 2021 Windows 10 desktop has)."""
    system, software = hw.Key("SYSTEM"), hw.Key("SOFTWARE")
    system.key("Select").value("Current", hw.REG_DWORD, 1)
    phone = system.key("ControlSet001").key("Enum").key("USB").key("VID_1004&PID_633E").key("LMQ725K2C1B72A")
    phone.value("FriendlyName", hw.REG_SZ, "LG Q7")
    phone.key("Properties").key(usb.PROPERTIES).key("0065").value("", 0x10, struct.pack("<Q", FT))
    devices = software.key("Microsoft").key("Windows Portable Devices").key("Devices")
    devices.key(f"SWD#WPDBUSENUM#_??_USBSTOR#DISK&VEN_LGE&PROD_USB_DRIVE&REV_1100#AA00000000000873&0#{INTERFACE}") \
        .value("FriendlyName", hw.REG_SZ, "HACKPLANET")
    devices.key("USB#VID_1004&PID_633E#LMQ725K2C1B72A").value("FriendlyName", hw.REG_SZ, "LG Q7")
    system, software = (registry.open_hive(hw.hive(h))[0] for h in (system, software))
    found = {p["friendly_name"]: p for p in usb.summary(system, software, [], None)["portable_devices"]}
    assert (found["HACKPLANET"]["kind"], found["HACKPLANET"]["device_serial"]) == ("volume", "AA00000000000873")
    q7 = found["LG Q7"]
    assert (q7["kind"], q7["device_serial"], q7["vid"], q7["pid"]) == ("device (MTP)", "LMQ725K2C1B72A", "1004", "633E")
    assert q7["first_installed"] == (FT - usb.FILETIME_EPOCH) * 100 and q7["device_description"] == "LG Q7"


S = 1_000_000_000


def _volume(label, written, serial=None):
    return {"key": "EMDMgmt\\x", "label": label, "volume_serial": "B4D8-5399", "device_serial": serial,
            "written": written}


def test_volumes_pair_with_devices_by_name_label_or_time_and_say_which():
    devices = [{"serial": "A1", "key": "k1", "first_installed": 1000 * S, "installed": None, "last_arrival": None},
               {"serial": "B2", "key": "k2", "first_installed": 5000 * S, "installed": None, "last_arrival": None}]
    portable = [{"kind": "volume", "device_serial": "C3", "friendly_name": "STICK"},
                {"kind": "volume", "device_serial": "D4", "friendly_name": "TWICE"},
                {"kind": "volume", "device_serial": "E5", "friendly_name": "TWICE"}]
    mounted = [{"name": "\\??\\Volume{g}", "volume_guid": "{g}", "drive_letter": None, "kind": "mbr",
                "disk_signature": "e221034c", "partition_offset": 65536},
               {"name": "\\DosDevices\\E:", "volume_guid": None, "drive_letter": "E:", "kind": "mbr",
                "disk_signature": "e221034c", "partition_offset": 65536}]
    points = [{"volume_guid": "{g}", "user": "informant", "written": 9000 * S - S // 2}]
    names = [_volume("X", 1, serial="Z9"), _volume("STICK", 1), _volume("TWICE", 1), _volume("A", 1000 * S + S),
             _volume("IAMAN", 9000 * S), _volume("FAR", 3000 * S)]
    usb.pair_volumes(names, devices, portable, points, mounted)
    named, label, twice, timed, mount, far = names
    assert named["paired_by"] == "EMDMgmt's key names the device" and named["device_serial"] == "Z9"
    assert label["device_serial"] == "C3" and label["paired_by"].startswith("label, likely, not proven")
    assert twice["device_serial"] is None and twice["candidates"] == ["D4", "E5"]     # a label two devices share
    assert timed["device_serial"] == "A1" and timed["paired_by"].startswith("time, not proven")
    assert (mount["volume_guid"], mount["drive_letter"], mount["disk_signature"], mount["partition_offset"],
            mount["mounted_by"]) == ("{g}", "E:", "e221034c", 65536, "informant")
    assert mount["mount_paired_by"] == "time, not proven: MountPoints2 written 0.5 s from EMDMgmt's key"
    assert mount["device_serial"] is None                                             # an MBR disk names no device
    assert far["device_serial"] is None and far["volume_guid"] is None and far["candidates"] == []
    # The cdexp MCP server's round 30: why a volume is left without its device
    assert named["unpaired"] is None and timed["unpaired"] is None
    assert "label: 2 devices' Windows Portable Devices entries have this label" in twice["unpaired"]
    assert far["unpaired"] == ("label: no Windows Portable Devices entry has this label; time: no device was installed "
                               "or arrived within 5 s of its EMDMgmt write (the nearest 2000 s away); mount: no "
                               "user's MountPoints2 key was written within 5 s")
    assert mount["unpaired"].endswith("mount: MountedDevices names no device for the volume mounted then")


def test_a_label_two_volume_serials_share_is_flagged():
    """The cdexp MCP server's round 32: on the Data Leakage PC, "IAMAN $_@" is two serial numbers (9E6A-5B82, then
    B4D8-5399): two volumes, or one formatted again with its label."""
    names = [{"label": "IAMAN $_@", "volume_serial": "9E6A-5B82"}, {"label": "IAMAN $_@", "volume_serial": "B4D8-5399"},
             {"label": "Authorized USB", "volume_serial": "5C75-4D3E"}, {"label": None, "volume_serial": "CA0C-7A48"}]
    notes = []
    usb.mark_shared_labels(names, notes)
    assert [v["label_shared_with"] for v in names] == [["B4D8-5399"], ["9E6A-5B82"], None, None]
    assert notes == ["a volume label more than one volume serial number has (EMDMgmt): two volumes, or one formatted "
                     "again with the same label (a new serial number): 'IAMAN $_@': 9E6A-5B82, B4D8-5399"]


def test_a_gpt_volume_takes_its_own_letter_never_another_gpt_volumes():
    """The engineering review's D-403 (2026-12-15): the letter was matched on disk signature, partition offset and
    device, which a GPT volume's MountedDevices entry (DMIO:ID:) leaves all None, so a GPT USB volume took the first
    other GPT entry's letter: the system disk's C:. partition_guid is compared too, and an entry naming nothing
    matches nothing."""
    def mount(letter, guid, part):
        return {"name": f"\\\\DosDevices\\\\{letter}" if letter else f"\\\\??\\\\Volume{{{guid}}}", "volume_guid":
                None if letter else guid, "drive_letter": letter, "kind": "gpt", "partition_guid": part}

    for mounted, letter in (([mount("C:", None, "p-system"), mount(None, "{usb}", "p-usb")], None),
                            ([mount("C:", None, "p-system"), mount(None, "{usb}", "p-usb"), mount("F:", None, "p-usb")],
                             "F:"),
                            # entries naming nothing (MountedDevices data cdexp could not read): no letter, not C:'s
                            ([mount("C:", None, None), mount(None, "{usb}", None)], None)):
        names = [_volume("STICK", 9000 * S)]
        points = [{"volume_guid": "{usb}", "user": "u", "written": 9000 * S}]
        usb.pair_volumes(names, [], [], points, mounted)
        assert names[0]["volume_guid"] == "{usb}" and names[0]["drive_letter"] == letter


def test_an_unpaired_volume_says_what_would_decide_which_it_was():
    """The MCP server's round r1218 (the Data Leakage PC, 3 of 3 runs): a third "IAMAN $_@" volume, B4D8-5399, was
    left with "formatted again?" and nothing to settle it. Its disk signature against the paired volumes': the same
    as one's points to that device formatted again (a format keeps the MBR's signature), another to a different device
    or a new partitioning; with none known, that only the device's own record would decide."""
    paired = {"device_serial": "AA106501", "disk_signature": "e221034c"}
    same = {"device_serial": None, "disk_signature": "e221034c"}
    other = {"device_serial": None, "disk_signature": "0badf00d"}
    unknown = {"device_serial": None, "disk_signature": None}
    usb._what_would_decide([paired, same, other, unknown])
    assert paired["would_decide"] is None
    assert same["would_decide"].startswith("its disk signature e221034c is that of the volume of device(s) AA106501: "
                                           "most likely that device, formatted again")
    assert other["would_decide"].startswith("its disk signature 0badf00d is not that of any paired volume whose "
                                            "signature is known (e221034c): another device")
    assert unknown["would_decide"].startswith("no disk signature known for it")
    # the Data Leakage PC: the paired volume's own signature not known, so nothing to compare: said, not guessed
    alone = {"device_serial": None, "disk_signature": "e221034c"}
    usb._what_would_decide([{"device_serial": "4C530012550531106501", "disk_signature": None}, alone])
    assert alone["would_decide"].startswith("its disk signature is e221034c, and no paired volume's is known (device(s) "
                                            "4C530012550531106501), so the registry cannot tell which it was") and \
        "bytes 440 to 443" in alone["would_decide"]


def test_a_null_setupapi_says_why():
    """The MCP server's round r1219 (the Hacking Case, XP): setupapi was null with no reason."""
    from cdexp import winsys

    there = {"path": "/Windows/INF/setupapi.dev.log", "kind": "file"}
    xp = {"path": "/WINDOWS/setupapi.log", "kind": "file"}
    assert winsys.setupapi_note("/Windows", there, None) == "/Windows/INF/setupapi.dev.log could not be read"
    assert winsys.setupapi_note("/WINDOWS", None, xp) == "/WINDOWS/setupapi.log could not be read"
    assert winsys.setupapi_note("/Windows", None, None) == (
        "no setupapi.dev.log found at /Windows/inf/setupapi.dev.log, nor Windows XP's /Windows/setupapi.log")


# Windows XP's setupapi.log, made up here from its documented format, and from the shapes of a real one (NIST CFReDS's
# Hacking Case, which has no USB storage device).
WIN7 = "USBSTOR\\DISK&VEN_SANDISK&PROD_CRUZER_FIT&REV_2.01\\4C530012550531106501&0"
WIN8 = "USBSTOR\\DISK&VEN_SANDISK&PROD_CRUZER_FIT&REV_2.01\\7&2A4B4B2&0"


def _section(when, *lines):
    return "\r\n".join([f"[{when} 672.4 Driver Install]", *lines, ""])


def _finished(path):
    return f'#I121 Device install of "{path}" finished successfully.'


XP = "[SetupAPI Log]\r\nOS Version = 5.1.2600 Service Pack 2\r\n" + "".join((
    _section("2004/08/19 22:35:04", "#-019 Searching for hardware ID(s): usbstor\\disksandisk_cruzer_fit___2.01",
             "#-198 Command line processed: C:\\WINDOWS\\system32\\services.exe"),       # names no instance
    _section("2004/08/20 10:00:00", f'#-124 Doing copy-only install of "{WIN7}".'),
    _section("2004/08/20 10:00:05", f'#I123 Doing full install of "{WIN7}".', _finished(WIN7)),
    _section("2004/08/21 11:00:00", _finished(WIN7)),
    _section("2004/08/22 12:00:00", f'#-123 Doing full install of "{WIN8}".', "#E122 Device install failed. Error 2"),
))


def _xp(text):
    return usb.setupapi_xp(text, {WIN7, WIN8})


def test_xp_setupapi_log_times_only_sections_naming_the_device():
    assert _xp(XP) == {WIN7: {"finished": "2004-08-20 10:00:05", "unfinished": "2004-08-20 10:00:00",
                              "outcome": "no success line"},
                       WIN8: {"finished": None, "unfinished": "2004-08-22 12:00:00", "outcome": "error line"}}
    system, software, _ = _hives()
    summed = usb.summary(system, software, [], XP, "setupapi.log")
    win7, win8 = summed["devices"]
    assert (win7["setupapi_first_install_local"], win7["setupapi_unfinished_local"], win7["setupapi_log"]) == (
        "2004-08-20 10:00:05", "2004-08-20 10:00:00", "setupapi.log")
    assert win8["setupapi_first_install_local"] is None and win8["setupapi_unfinished"] == "error line"
    assert usb.XP_NOTE in summed["notes"] and any("and setupapi.log bound them" in n for n in summed["notes"])
    text = "\n".join(cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                                                               "applied": 0, "notes": []}, **summed}))
    assert "2004-08-20 10:00:05 (local time, first finished install setupapi.log still holds)" in text
    assert "not shown to have finished: error line)" in text
    # Vista-on output has none of XP's fields
    vista = usb.summary(system, software, [], SETUPAPI)
    assert "setupapi_log" not in vista["devices"][0] and usb.XP_NOTE not in vista["notes"]


def test_an_xp_section_header_with_no_words_after_its_numbers():
    """78 of the 190 sections of the real log open so, three of them with an install that finished."""
    text = ("[2004/08/19 17:25:30 280.1747]\r\n"
            '#-199 Executing "C:\\WINDOWS\\system32\\setup.exe" with command line: setup -newsetup\r\n'
            f'#-124 Doing copy-only install of "{WIN7}".\r\n#I121 Device install of "{WIN7}" finished successfully.\r\n')
    assert _xp(text) == {WIN7: {"finished": "2004-08-19 17:25:30", "unfinished": None, "outcome": None}}


def test_xp_setupapi_log_encodings():
    for data in (XP.encode("cp1252"), XP.encode("utf-16"), XP.encode("utf-16-le"), b"\xef\xbb\xbf" + XP.encode()):
        assert _xp(usb.setupapi_xp_text(data))[WIN7]["finished"] == "2004-08-20 10:00:05"
    # a code page's byte that str.splitlines would take as a line end (0x85) does not split a line
    odd = _section("2004/01/01 00:00:00", "#-198 Command line processed: \x85" + _finished(WIN7))
    assert _xp(usb.setupapi_xp_text(odd.encode("latin-1"))) == {}


def test_malformed_xp_setupapi_log():
    good = _finished(WIN7)
    for text in ("", good, "[", "\0" * 4096, _section("2004/13/40 25:00:00", good),
                 "[2004/08/19 22:35:04 Driver Install]\n" + good, "[2004/08/19 22:35:04 672.4 Driver Install\n" + good,
                 _section("2004/08/19 22:35:04", good[:-3]), _section("2004/08/19 22:35:04", good.replace('"', "")),
                 _section("2004/08/19 22:35:04", good.replace("successfully.", "with errors.")),
                 _section("2004/08/19 22:35:04", good + "x" * usb.MAX_SETUPAPI_LINE),
                 # a damaged header ends the section before it: its lines get no one's time
                 _section("2004/08/19 22:35:04") + "[2005/01/01 ??\r\n" + good,
                 _section("2004/08/19 22:35:04", _finished("USBSTOR\\OTHER\\1"))):
        assert _xp(text) == {}, text[:200]
    assert _xp(usb.setupapi_xp_text(b"\xff\xfe[\x00\x00")) == {}
    # cut off part way (a capped log): lines before the first header left are not used
    cut = XP[XP.index("#-124"):]
    assert _xp(cut)[WIN7] == {"finished": "2004-08-20 10:00:05", "unfinished": None, "outcome": None}


class _Counted:
    def __init__(self, pattern):
        self.pattern, self.lengths = pattern, []

    def match(self, line):
        self.lengths.append(len(line))
        return self.pattern.match(line)


def test_hostile_xp_setupapi_log_is_bounded(monkeypatch):
    """No pattern sees a long line."""
    names = ("XP_HEADER", "XP_STARTED", "XP_FINISHED", "XP_ERROR")
    counted = [_Counted(getattr(usb, n)) for n in names]
    for name, pattern in zip(names, counted):
        monkeypatch.setattr(usb, name, pattern)
    hostile = ("[" * 100_000 + "\n"
               + _section("2004/08/19 22:35:04", '#I121 Device install of "' + "USBSTOR\\" * 100_000,
                          "#I022 Found a driver.", *(_finished(f"USBSTOR\\X\\{n}") for n in range(2000))))
    assert _xp(hostile) == {}       # and only the devices asked about are kept, however many a log names
    assert all(c.lengths and max(c.lengths) <= usb.MAX_SETUPAPI_LINE for c in counted)


def test_each_installation_has_its_own_users():
    """Two installations on a volume: every user of the disk was listed under each, so a mount one Windows' user made
    was given as the other's."""
    from cdexp import winsys

    folders = ["/Windows", "/Windows.old/Windows", "/WINDOWS.OLD/WINDOWS2"]
    users = [("a", 1, "/Users/a/NTUSER.DAT"), ("b", 2, "/windows.old/Users/b/NTUSER.DAT")]
    assert winsys._users_of("/Windows", folders[:2], users) == ([("a", 1)], None)
    assert winsys._users_of("/Windows.old/Windows", folders[:2], users) == ([("b", 2)], None)
    kept, why = winsys._users_of("/Windows.old/Windows", folders, users)       # one folder, two Windows: not told apart
    assert kept == [("b", 2)] and "can be the other's" in why
    for folder in ("/old/Windows", "/new/Windows"):                           # a profile in neither: with both, said
        kept, why = winsys._users_of(folder, ["/old/Windows", "/new/Windows"], [users[0]])
        assert kept == [("a", 1)] and why.startswith("1 user hive(s) outside every installation's folder")


def test_find_usb_gives_each_installation_its_users(monkeypatch):
    from cdexp import execution, registry, timezone, usb, winsys

    system, software, _ = _hives()
    rows = [({"path": f"{top}/System32/config/SYSTEM", "kind": "file"}, "system") for top in
            ("/Windows", "/Windows.old/Windows")]
    hives = [{"path": "/Users/a/NTUSER.DAT"}, {"path": "/Windows.old/Users/b/NTUSER.DAT"}]
    monkeypatch.setattr(execution, "user_hives", lambda index: (hives, False))
    monkeypatch.setattr(timezone, "load_hive", lambda *args: (system, None, []))
    monkeypatch.setattr(timezone, "replay_json", lambda replayed: {})
    monkeypatch.setattr(timezone, "_lookup", lambda index, path: None)
    monkeypatch.setattr(registry, "add_lookup_notes", lambda *args: None)
    monkeypatch.setattr(usb, "summary", lambda system, software, users, text, log, own=None: {
        "users": [name for name, _ in users], "notes": []})
    for found in (rows, rows[:1]):
        monkeypatch.setattr(winsys, "_each_installation", lambda index, name: (found, False))
        said = [f["users"] for f in winsys.find_usb(None, None, None)]
        assert said == ([["a"], ["b"]] if len(found) == 2 else [["a", "b"]])    # one Windows: every user, as before


def test_find_usb_reads_xp_log_only_without_the_vista_one(monkeypatch):
    from cdexp import execution, registry, timezone, winsys

    system, software, _ = _hives()
    row = {"path": "/WINDOWS/system32/config/SYSTEM", "kind": "file"}
    files = {"/WINDOWS/setupapi.log": {"path": "/WINDOWS/setupapi.log", "kind": "file"}}
    data = {"/WINDOWS/setupapi.log": XP.encode("utf-16"), "/WINDOWS/inf/setupapi.dev.log": SETUPAPI.encode()}
    monkeypatch.setattr(execution, "user_hives", lambda index: ([], False))
    monkeypatch.setattr(winsys, "_each_installation", lambda index, name: ([(row, "system")], False))
    monkeypatch.setattr(timezone, "load_hive", lambda *args: (system, None, []))
    monkeypatch.setattr(timezone, "replay_json", lambda replayed: {})
    monkeypatch.setattr(timezone, "_lookup", lambda index, path: files.get(path))
    monkeypatch.setattr(timezone, "_read", lambda volume, disk, row, limit: data[row["path"]])
    monkeypatch.setattr(registry, "add_lookup_notes", lambda *args: None)
    found = winsys.find_usb(None, None, None)[0]
    assert found["setupapi"] == "/WINDOWS/setupapi.log" and "setupapi_note" not in found
    assert found["devices"][0]["setupapi_first_install_local"] == "2004-08-20 10:00:05"
    files["/WINDOWS/inf/setupapi.dev.log"] = {"path": "/WINDOWS/inf/setupapi.dev.log", "kind": "file"}
    found = winsys.find_usb(None, None, None)[0]
    assert found["setupapi"] == "/WINDOWS/inf/setupapi.dev.log" and "setupapi_log" not in found["devices"][0]
    assert found["devices"][0]["setupapi_first_install_local"] == "2015-03-24 09:58:32.859"


def _device(serial, **times):
    return {"serial": serial, "key": f"k-{serial}", "parent_id_prefix": None, "key_written": None, "first_installed": None,
            "installed": None, "last_arrival": None} | times


def _mbr(signature, offset, letter=None, guid=None):
    return {"name": letter or guid, "drive_letter": letter, "volume_guid": guid, "kind": "mbr",
            "disk_signature": signature, "partition_offset": offset}


def _tie(mounted, devices=(), points=(), names=()):
    points = [{"volume_guid": g, "user": "u", "written": w} for g, w in points]
    usb.tie_mounted(mounted, list(names), list(devices), points)
    return [(m["device_serial"], m["candidates"]) for m in mounted]


def test_a_disk_signature_is_tied_to_a_device_by_its_mounts_and_says_how():
    """The MCP server's round r1224, on the Data Leakage PC: two sticks, two signatures. One's mount was written 0.16 s
    from the last write of one stick's USBSTOR key; the other is left to the other stick by elimination, as the stick's
    own first sector confirms, but that is only a candidate."""
    mounted = [_mbr("e22103d8", 16384, guid="{a}"), _mbr("e22103d8", 1 << 30, letter="F:"),
               _mbr("e221034c", 65536, letter="E:"), _mbr("e221034c", 65536, guid="{b}")]
    devices = [_device("93", key_written=1000 * S), _device("01", first_installed=5000 * S)]
    assert _tie(mounted, devices, [("{a}", 1000 * S + 160_000_000), ("{b}", 9000 * S)]) == [
        ("93", []), ("93", []), (None, ["01"]), (None, ["01"])]          # F: is the same disk's other partition
    assert mounted[0]["tied_by"] == ("time, not proven: u's MountPoints2 key for it was written 0.2 s from the "
                                     "device's last USBSTOR key write")
    assert mounted[2]["tied_by"].startswith("elimination, not proven")
    # a volume mounted from a tied disk takes the device; from one left by elimination, only the candidate
    names = [_volume("X", 1) | {"disk_signature": "e22103d8", "partition_offset": 16384, "candidates": [],
                                "unpaired": "why", "would_decide": "?"},
             _volume("Y", 1) | {"disk_signature": "e221034c", "partition_offset": 65536, "candidates": [],
                                "unpaired": "why", "would_decide": "?"}]
    usb._use_ties(names, mounted)
    assert names[0]["device_serial"] == "93" and names[0]["paired_by"].startswith("signature, not proven")
    assert names[1]["device_serial"] is None and names[1]["candidates"] == ["01"]
    assert "elimination" in names[1]["would_decide"]


def test_a_volume_paired_with_a_device_ties_its_mounts_disk():
    mounted = [_mbr("0badf00d", 1, guid="{a}")]
    paired = _volume("X", 1, serial="77") | {"volume_guid": "{a}", "paired_by": "label, likely, not proven"}
    assert _tie(mounted, [_device("77")], names=[paired]) == [("77", [])]
    assert "its volume B4D8-5399 is paired with the device (label, likely, not proven)" in mounted[0]["tied_by"]


def test_what_ties_nothing_is_left_untied():
    two = [_device("A", key_written=1000 * S), _device("B", last_arrival=1002 * S)]
    mounted = [_mbr("0badf00d", 1, guid="{a}")]
    assert _tie(mounted, two, [("{a}", 1001 * S)]) == [(None, ["A", "B"])]           # two devices near it: neither
    assert mounted[0]["tied_by"].startswith("time: several devices")
    assert _tie([_mbr("0badf00d", 1, guid="{a}")], two, [("{a}", 2000 * S)]) == [(None, [])]
    # one disk and one device, but nothing else tied: no elimination, only two things that need not be one
    assert _tie([_mbr("0badf00d", 1, guid="{a}")], [_device("A")]) == [(None, [])]
    # two disks left for one device
    assert _tie([_mbr("1", 1, guid="{a}"), _mbr("2", 1), _mbr("3", 1)], two[:1] + [_device("C")],
                [("{a}", 1000 * S)])[1:] == [(None, []), (None, [])]
    # so many events that not all are looked at is never "one device"
    many = [_device("A", key_written=1000 * S)] * (usb.MAX_NEAR + 1) + [_device("Z", key_written=1003 * S)]
    assert _tie([_mbr("0badf00d", 1, guid="{a}")], many, [("{a}", 1000 * S)])[0][0] is None


def test_windows_xps_parent_id_prefix_names_the_device():
    value = {"name": "E:", "drive_letter": "E:", "volume_guid": None, "kind": "device",
             "device": "\\??\\STORAGE#RemovableMedia#7&326659cd&0&RM#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"}
    stick = _device("0123") | {"parent_id_prefix": "7&326659CD&0"}
    other = _device("X") | {"parent_id_prefix": "7&326659cd&01"}
    first = dict(value)
    assert _tie([first], [stick, other]) == [("0123", [])] and first["tied_by"].startswith("recorded")
    assert _tie([dict(value)], [stick, dict(stick, serial="other", key="k2")])[0][0] is None


def _boot(kind, serial):
    raw = bytearray(512)
    if kind == "ntfs":
        raw[3:11] = b"NTFS    "
        struct.pack_into("<I", raw, 72, serial)
    elif kind == "exfat":
        raw[3:11] = b"EXFAT   "
        struct.pack_into("<I", raw, 100, serial)
    else:
        kind_at, sign_at = (82, 66) if kind == "fat32" else (54, 38)
        raw[kind_at:kind_at + 5] = b"FAT32" if kind == "fat32" else b"FAT16"
        raw[sign_at] = 0x29
        struct.pack_into("<I", raw, sign_at + 1, serial)
    return bytes(raw)


def _mbr_disk() -> io.BytesIO:
    """Signature f0265720; partitions at 1 MiB (NTFS), 2 MiB (FAT32), 3 MiB (exFAT) and 4 MiB (FAT16)."""
    data = bytearray(5 << 20)
    struct.pack_into("<I", data, 440, 0xF0265720)
    data[510:512] = b"\x55\xaa"
    for n, kind in enumerate(("ntfs", "fat32", "exfat", "fat16")):
        struct.pack_into("<B3xB3xII", data, 446 + 16 * n, 0, 7, 2048 * (n + 1), 2048)
        data[(n + 1) << 20:((n + 1) << 20) + 512] = _boot(kind, 0xCA0C7A00 + n)
    return io.BytesIO(data)


def test_the_examined_disks_own_entries_are_told_apart():
    """The Data Leakage PC's "System Reserved" and unlabelled EMDMgmt volumes were left "not paired" with reasons, though
    they are the examined disk's own two; and a device installed as Windows first saw them would have taken them."""
    own = usb.examined_disk(_mbr_disk())
    assert own["disk_signature"] == "f0265720" and own["not_compared"] == 0
    assert [(p["volume"], p["offset"], p["serial"]) for p in own["partitions"]] == [
        (str(n), (n + 1) << 20, f"CA0C-7A0{n}") for n in range(4)]
    mounted = [_mbr("f0265720", 1 << 20, letter="C:"), _mbr("f0265720", 7 << 20, guid="{gone}"), _mbr("e221034c", 1 << 20),
               {"name": "G:", "drive_letter": "G:", "volume_guid": None, "kind": "gpt", "partition_guid": "p"}]
    own["partitions"].append({"volume": "4", "offset": 9, "guid": "p", "serial": None})
    names = [_volume(None, 1000 * S) | {"volume_serial": "CA0C-7A00"}, _volume("STICK", 1000 * S)]
    usb.mark_examined_disk(mounted, names, own)
    devices = [_device("A", first_installed=1000 * S)]
    usb.pair_volumes(names, devices, [], [], mounted)
    assert names[0]["device_serial"] is None and names[0]["unpaired"].startswith("volume 0 of the disk examined")
    assert names[1]["device_serial"] == "A"
    usb.tie_mounted(mounted, names, devices, [])
    assert [m["this_disk_volume"] for m in mounted] == ["0", None, None, "4"]
    assert "but no partition there now" in mounted[1]["tied_by"] and mounted[2]["tied_by"] is None
    assert usb.boot_serial(b"\0" * 512) is None and usb.boot_serial(b"") is None


def test_the_examined_disk_unread_is_said():
    system, software, ntuser = _hives()
    found = usb.summary(system, software, [("informant", ntuser)], None)
    assert any("examined disk's own partitions were not read" in n for n in found["notes"])
    point = next(p for p in found["mount_points"] if p["volume_guid"] == GUID.lower())
    assert point["device_serial"] is None and point["drive_letter"] == "E:"
    own = {"disk_signature": "e221034c", "partitions": [], "not_compared": 3}
    found = usb.summary(system, software, [("informant", ntuser)], None, own=own)
    point = next(p for p in found["mount_points"] if p["volume_guid"] == GUID.lower())
    assert point["tied_by"].startswith("the disk examined has this signature")
    assert any(n.startswith("3 partitions past the first") for n in found["notes"])
    text = "\n".join(cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                                                               "applied": 0, "notes": []}, **found}))
    assert "  device:        4C530012550531106501 (recorded: the value names the device)" in text


def test_a_volume_guid_made_of_the_signature_and_offset_is_read():
    """Windows 10 names an MBR disk's volume so in MountPoints2, with no MountedDevices value of that GUID (the Africa
    DFIR 2021 desktop's C:): it was listed with no drive letter."""
    guid = "{b41f7a44-0000-0000-0000-300300000000}"
    assert usb.guid_volume(guid) == {"kind": "mbr", "disk_signature": "b41f7a44", "partition_offset": 53477376}
    assert usb.guid_volume(GUID) is None and usb.guid_volume("{00000000-0000-0000-0000-300300000000}") is None
    part = "12345678-1234-5678-1234-567812345678"
    mounted = [_mbr("b41f7a44", 53477376, guid="{x}"), _mbr("b41f7a44", 53477376, letter="C:"),
               {"name": "G:", "drive_letter": "G:", "volume_guid": None, "kind": "gpt", "partition_guid": part}]
    usb.tie_mounted(mounted, [], [], [])
    points = [{"volume_guid": g, "drive_letter": None} for g in (guid, f"{{{part}}}", None, GUID)]
    usb._name_points(points, mounted)
    assert [(p["drive_letter"], p["volume_guid_is"]) for p in points] == [
        ("C:", "MBR disk signature b41f7a44, partition at byte 53477376"), ("G:", "the GPT partition's own GUID"),
        (None, None), (None, None)]
    names = [_volume("HDD", 9000 * S)]                       # and an EMDMgmt volume mounted under such a GUID
    usb.pair_volumes(names, [], [], [{"volume_guid": guid, "user": "u", "written": 9000 * S}], mounted)
    assert (names[0]["disk_signature"], names[0]["partition_offset"]) == ("b41f7a44", 53477376)


def _two_with_one_serial(containers=False):
    """The MCP server's round of 2026-12-23: two sticks with one serial number, as cheap ones have, and E: the second's."""
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, 1)
    enum = system.key("ControlSet001").key("Enum")
    storage, nodes = enum.key("USBSTOR"), enum.key("USB")
    for n, (name, ids) in enumerate((("Ven_Kingston&Prod_DT&Rev_1", "VID_0951&PID_1666"),
                                     ("Ven_Generic&Prod_Flash&Rev_1", "VID_058F&PID_6387"))):
        stor = storage.key(f"Disk&{name}").key("0123456789&0").value("FriendlyName", hw.REG_SZ, name)
        node = nodes.key(ids).key("0123456789")
        if containers:
            for key in (stor, node):
                key.value("ContainerID", hw.REG_SZ, f"{{0000000{n}-3dcc-5a21-a9bc-b9311fd83c43}}")
    path = f"USBSTOR#Disk&Ven_Generic&Prod_Flash&Rev_1#0123456789&0#{INTERFACE}"
    system.key("MountedDevices").value("\\DosDevices\\E:", hw.REG_BINARY, f"\\??\\{path}".encode("utf-16-le")) \
        .value(f"\\??\\Volume{GUID}", hw.REG_BINARY, f"\\??\\{path}".encode("utf-16-le"))
    software = hw.Key("SOFTWARE")
    devices = software.key("Microsoft").key("Windows Portable Devices").key("Devices")
    devices.key(f"SWD#WPDBUSENUM#_??_{path.upper()}").value("FriendlyName", hw.REG_SZ, "STICK")
    software.key("Microsoft").key("Windows NT").key("CurrentVersion").key("EMDMgmt") \
        .key(f"_??_{path}STICK_1551191358")
    ntuser = hw.Key("NTUSER")
    ntuser.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("MountPoints2") \
        .key(GUID)
    hives = [registry.open_hive(hw.hive(h))[0] for h in (system, software, ntuser)]
    return usb.summary(hives[0], hives[1], [("u", hives[2])], None)


def test_two_devices_with_one_serial_are_told_apart():
    """Both took the first one's USB IDs, and E:, which names the second, took the first's device_key, with no note."""
    found = _two_with_one_serial()
    first, second = found["devices"]
    generic = next(d["key"] for d in (first, second) if "Generic" in d["key"])
    for record in (*found["mounted"], *found["portable_devices"], *found["volume_names"], *found["mount_points"]):
        assert (record["device_key"], record["device_candidates"]) == (generic, []), record
    for d in (first, second):                         # nothing here says which IDs are whose: both are named
        assert (d["vid"], d["pid"], d["usb_candidates"]) == (None, None, ["058F:6387", "0951:1666"])
    assert any("2 devices have the serial number 0123456789" in n for n in found["notes"])
    text = "\n".join(cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                                                               "applied": 0, "notes": []}, **found}))
    assert "serial 0123456789, USB one of 058F:6387, 0951:1666" in text
    assert "which it was" not in text
    found["portable_devices"][0].update(device_key=None, device_candidates=["a", "b"])
    assert any("STICK" in line and "[2 listed device(s) have this serial: which it was is not known]" in line
               for line in cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                             "applied": 0, "notes": []}, **found}))
    # Windows gives a device's USB key and its USBSTOR key one ContainerID (all four devices of two real images)
    assert {(d["vendor"], d["vid"], d["pid"]) for d in _two_with_one_serial(True)["devices"]} == {
        ("Kingston", "0951", "1666"), ("Generic", "058F", "6387")}


def test_a_record_that_names_no_device_there_names_the_candidates():
    system, software, ntuser = _hives()
    found = usb.summary(system, software, [], None)
    keys = [d["key"] for d in found["devices"]]
    look = usb.Named(found["devices"])
    assert look.find("disk&ven_sandisk&prod_cruzer_fit&rev_2.01\\4c530012550531106501&0", "4C530012550531106501") == (
        keys[0], [], 0)
    assert look.find("Disk&Ven_Other\\4C530012550531106501&0", "4C530012550531106501") == (None, [keys[0]], 0)
    assert look.find(None, "4C530012550531106501") == (keys[0], [], 0) and look.find(None, None) == (None, [], 0)
    twice = usb.Named(found["devices"] + [dict(found["devices"][0], key="other", **{"class": "c"})])
    assert twice.find(None, "4C530012550531106501") == (None, [keys[0], "other"], 0)


def test_ties_keep_devices_with_one_serial_apart():
    a, b = _device("S", key_written=1000 * S) | {"key": "a"}, _device("S", key_written=1001 * S) | {"key": "b"}
    c = _device("C", last_arrival=9000 * S)
    one = [_mbr("1", 1, guid="{a}")]
    assert _tie(one, [a, b], [("{a}", 1000 * S)]) == [(None, ["S"])]                      # near both: neither
    assert (one[0]["device_key"], one[0]["device_candidates"]) == (None, ["a", "b"])
    one = [_mbr("1", 1, guid="{a}"), _mbr("2", 1)]
    b["key_written"] = 5000 * S
    assert _tie(one, [a, b, c], [("{a}", 1000 * S)]) == [("S", []), (None, [])]           # b is still free: two left
    assert one[0]["device_key"] == "a"
    names = [_volume("X", 1000 * S)]
    usb.pair_volumes(names, [a, dict(b, first_installed=1000 * S), dict(a, key="d", first_installed=1000 * S)], [], [], [])
    assert (names[0]["device_serial"], names[0]["candidates"], names[0]["device_candidates"]) == (None, ["S"], ["b", "d"])
    assert "2 devices" in names[0]["unpaired"]


def test_values_that_say_nothing_are_not_one_volume():
    """Two MountedDevices values cdexp cannot decode had one signature of nothing: a user's mount of the one took the
    other's drive letter."""
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, 1)
    system.key("MountedDevices").value("\\DosDevices\\T:", hw.REG_BINARY, b"TrueCryptVolumeT") \
        .value(f"\\??\\Volume{GUID}", hw.REG_BINARY, b"VeraCryptVolumeX")
    ntuser = hw.Key("NTUSER")
    ntuser.key("Software").key("Microsoft").key("Windows").key("CurrentVersion").key("Explorer").key("MountPoints2") \
        .key(GUID)
    system, ntuser = (registry.open_hive(hw.hive(h))[0] for h in (system, ntuser))
    found = usb.summary(system, None, [("u", ntuser)], None)
    assert [m["kind"] for m in found["mounted"]] == ["unknown", "unknown"]
    assert found["mount_points"][0]["drive_letter"] is None


def test_a_device_not_listed_keeps_its_own_identity():
    """The commit reviews of the pairing: volumes of two devices whose keys are gone shared one identity, None, and a disk
    both were mounted from was tied to the first."""
    paired = [_volume("X", 1, serial=s) | {"volume_guid": "{a}", "paired_by": "label"} for s in ("GONE1", "GONE2")]
    mounted = [_mbr("0badf00d", 1, guid="{a}")]
    assert _tie(mounted, names=paired) == [(None, ["GONE1", "GONE2"])]
    mounted = [_mbr("0badf00d", 1, guid="{a}")]
    assert _tie(mounted, names=paired[:1]) == [("GONE1", [])] and mounted[0]["device_key"] is None


def test_a_candidate_is_never_made_the_device():
    """A volume whose record gives a serial, but another name than the one device listed with it: that device stays a
    candidate, and ties nothing by elimination either."""
    paired = _volume("X", 1, serial="S") | {"volume_guid": "{a}", "paired_by": "label", "device_key": None,
                                            "device_candidates": ["k-S"]}
    mounted = [_mbr("0badf00d", 1, guid="{a}"), _mbr("2", 1)]
    assert _tie(mounted, [_device("S"), _device("C")], names=[paired]) == [(None, ["S"]), (None, [])]
    assert (mounted[0]["device_key"], mounted[0]["device_candidates"]) == (None, ["k-S"])


def test_candidates_are_a_few_and_a_count():
    many = [_device("S", key_written=1000 * S) | {"key": f"USBSTOR\\c{n:03}\\S&0"} for n in range(60)]
    look = usb.Named(many)
    record = {"device_serial": "S"}
    look.name(record)
    assert record["device_key"] is None and len(record["device_candidates"]) == usb.MAX_CANDIDATES
    assert record["device_candidates_more"] == 60 - usb.MAX_CANDIDATES
    one = [_mbr("0badf00d", 1, guid="{a}")]
    _tie(one, many, [("{a}", 1000 * S)])
    assert (len(one[0]["device_candidates"]), one[0]["device_candidates_more"]) == (usb.MAX_CANDIDATES,
                                                                                    60 - usb.MAX_CANDIDATES)
    names = [_volume("X", 1000 * S)]
    usb.pair_volumes(names, [dict(d, serial=f"S{n}", first_installed=1000 * S) for n, d in enumerate(many)], [], [], [])
    assert len(names[0]["candidates"]) == len(names[0]["device_candidates"]) == usb.MAX_CANDIDATES
    assert names[0]["candidates_more"] == names[0]["device_candidates_more"] == 60 - usb.MAX_CANDIDATES
    system = hw.Key("SYSTEM")
    system.key("Select").value("Current", hw.REG_DWORD, 1)
    enum = system.key("ControlSet001").key("Enum")
    storage, nodes = enum.key("USBSTOR"), enum.key("USB")
    for n in range(30):
        storage.key(f"Disk&Ven_A{n}").key("0123456789&0")
        nodes.key(f"VID_{n:04X}&PID_0001").key("0123456789")
    found = usb.summary(registry.open_hive(hw.hive(system))[0], None, [], None)
    for d in found["devices"]:
        assert (len(d["usb_candidates"]), d["usb_candidates_more"]) == (usb.MAX_CANDIDATES, 30 - usb.MAX_CANDIDATES)
    text = "\n".join(cli.usb_lines({"artifact": "SYSTEM", "logs": [], "replay": {"dirty": False, "format": "new",
                                                                               "applied": 0, "notes": []}, **found}))
    assert ":0001 and 22 more" in text


def test_a_setupapi_time_is_no_event_a_mount_is_tied_by():
    """Its clock is the machine's own with no zone: read as UTC, it could tie a disk to the wrong device."""
    local = _device("A", setupapi_first_install_local="1970-01-01 00:16:40", setupapi_unfinished_local="1970-01-01 00:16:40")
    assert _tie([_mbr("1", 1, guid="{a}")], [local, _device("B")], [("{a}", 1000 * S)]) == [(None, [])]
