"""USB storage devices from the registry and setupapi.dev.log (cdexp/usb.py; `cdexp usb`), on hives built here in
the layouts NIST CFReDS's Data Leakage PC (Windows 7) and Windows 8 and later write."""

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

    hostile = (">>>  [Device Install " + "x" * 2_000_000 + "\n" + ">>> " * 200_000 + "\n"
               + ">>>  [Device Install " + "- USBSTOR\\" * 200_000 + "\n")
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
    monkeypatch.setattr(usb, "summary", lambda system, software, users, text, log: {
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
