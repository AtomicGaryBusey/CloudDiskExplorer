"""Shell items (ITEMIDLIST): the binary path elements Windows keeps in shortcuts (LinkTargetIDList), jump lists and
shellbags (BagMRU values), decoded to names, types and the times they carry.

Lifted from dissect.target (Fox-IT, Copyright (c) Fox-IT, AGPL-3.0-or-later; this project is AGPL-3.0 too):
dissect/target/plugins/os/windows/regf/shellbags.py at commit b983c57245d9e5c09822a59ebe29f0311827205d
(https://github.com/fox-it/dissect.target/blob/b983c57245d9e5c09822a59ebe29f0311827205d/dissect/target/plugins/os/
windows/regf/shellbags.py): the cstruct definitions, the item classes and parse_shell_item_list. Changes here:

- the Target, record and logging wiring is gone; a GUID is named from a short table (SHELL_FOLDERS) instead of
  dissect.target's helpers.shell_folder_ids;
- times are nanoseconds since 1970 (UTC), not datetimes; the BEEF0004 extension block's creation and last-access
  times are given (upstream reads them but its records leave them empty), with its MFT reference (version 7 and on);
- a damaged item is kept as an UNKNOWN item with the reason (upstream lets the exception end the list), and a list
  stops after MAX_ITEMS items;
- a delegate item is found by its delegate identifier (the 16 bytes before the last 16): upstream compares 32 bytes
  with the 16-byte identifier, which never matches; FILE_ENTRY's pre-XP secondary name and the never-matching
  "S.W.N.1" test are dropped, and MTP and property-view structs are cut to the fields used.

The FAT date and time in shell items is UTC (libfwsi, "Windows Shell Item format": "Contains a FAT date and time in
UTC"), to 2 seconds. Read from bytes; nothing here writes.
"""

from __future__ import annotations

import io
import re
import uuid

from dissect.cstruct import cstruct

from .names import decode_utf16, escape_lone_surrogates

MAX_ITEMS = 512        # shell items in one list (a path deeper than this is not a real one)
CODE_PAGE = "cp1252"   # the system code page an ANSI name was written in is not recorded; read as Windows-1252

bag_def = """
enum ROOTFOLDER_ID : uint8 {
    INTERNET_EXPLORER   = 0x00,
    LIBRARIES           = 0x42,
    USERS               = 0x44,
    MY_DOCUMENTS        = 0x48,
    MY_COMPUTER         = 0x50,
    NETWORK             = 0x58,
    RECYCLE_BIN         = 0x60,
    INTERNET_EXPLORER   = 0x68,
    UNKNOWN             = 0x70,
    MY_GAMES            = 0x80
};

struct SHITEM_UNKNOWN0 {
    uint16  size;
    uint8   type;
};

struct SHITEM_UNKNOWN1 {
    uint16  size;
    uint8   type;
};

struct SHITEM_ROOT_FOLDER {
    uint16          size;
    uint8           type;
    ROOTFOLDER_ID   folder_id;
    char            guid[16];
};

struct SHITEM_VOLUME {
    uint16  size;
    uint8   type;
};

struct SHITEM_FILE_ENTRY {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint32  file_size;
    uint32  modification_time;
    uint16  file_attribute_flags;
};

struct SHITEM_NETWORK {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint8   flags;
    char    location[];
};

struct SHITEM_COMPRESSED_FOLDER {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint16  unk1;
};

struct SHITEM_URI {
    uint16  size;
    uint8   type;
    uint8   flags;
    uint16  data_size;
};

struct SHITEM_CONTROL_PANEL {
    uint16  size;
    uint8   type;
    uint8   unk0;
    char    unk1[10];
    char    guid[16];
};

struct SHITEM_CONTROL_PANEL_CATEGORY {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint32  signature;
    uint32  category;
};

struct SHITEM_CDBURN {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint32  signature;
    uint32  unk1;
    uint32  unk2;
};

struct SHITEM_GAME_FOLDER {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint32  signature;
    char    identifier[16];
    uint64  unk1;
};

struct SHITEM_CONTROL_PANEL_CPL_FILE {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint32  signature;
    uint32  unk1;
    uint32  unk2;
    uint32  unk3;
    uint16  name_offset;
    uint16  comments_offset;
    wchar   cpl_path[];
    wchar   name[];
    wchar   comments[];
};

struct SHITEM_MTP_FILE_ENTRY {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint16  data_size;
    uint32  data_signature;
    uint32  unk1;
    uint16  unk2;
    uint16  unk3;
    uint16  unk4;
    uint16  unk5;
    uint32  unk6;
    uint64  modification_time;
    uint64  creation_time;
};

struct SHITEM_USERS_PROPERTY_VIEW {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint16  data_size;
    uint32  data_signature;
    uint16  property_store_size;
    uint16  identifier_size;
    char    identifier[identifier_size];
};

struct SHITEM_UNKNOWN_0x74 {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint16  data_size;
    uint32  data_signature;
    uint16  subitem_size;
};

struct SHITEM_UNKNOWN_0x74_SUBITEM {
    uint8   type;
    uint8   unk1;
    uint32  file_size;
    uint32  modification_time;
    uint16  file_attribute_flags;
    char    primary_name[];
};

struct SHITEM_DELEGATE {
    uint16  size;
    uint8   type;
    uint8   unk0;
    uint16  data_size;
    char    data[data_size - 2];
    char    delegate_identifier[16];
    char    shell_identifier[16];
};

struct EXTENSION_BLOCK_HEADER {
    uint16  size;
    uint16  version;
    uint32  signature;
};
"""
c_bag = cstruct().load(bag_def)

DELEGATE_ITEM_IDENTIFIER = b"\x74\x1a\x59\x5e\x96\xdf\xd3\x48\x8d\x67\x17\x33\xbc\xee\x28\xba"

# Common shell folder GUIDs (Microsoft's KNOWNFOLDERID and CLSID documentation); others are shown as {GUID}.
SHELL_FOLDERS = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "My Network Places",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users Files",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel",
    "871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer",
    "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick access",
    "088e3905-0323-4b02-9826-5d99428e115f": "Downloads",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "24ad3ad4-a569-4530-98e1-ab02f9417aa8": "Pictures",
    "3dfdf296-dbec-4fb4-81d1-6a3438bcf4de": "Music",
    "d3162b92-9365-467a-956b-92703aca08af": "Documents",
    "f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a": "Videos",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
    "0db7e03f-fc29-4dc6-9020-ff41b59e513a": "3D Objects",
    # Windows 7's libraries (KNOWNFOLDERID, learn.microsoft.com/windows/win32/shell/knownfolderid)
    "1b3ea5dc-b587-4786-b4ef-bd1dc332aeae": "Libraries",
    "a302545d-deff-464b-abe8-61c8648d939b": "Libraries",
    "7b0db17d-9cd2-4a93-9733-46cc89022e7c": "Documents library",
    "2112ab0a-c86a-4ffe-a368-0de96e47012e": "Music library",
    "a990ae9f-a03b-4e80-94bc-9912d7504104": "Pictures library",
    "491e922f-5643-4af4-a7eb-4e7a138d8174": "Videos library",
    # Read from a Windows 11 registry (build 28000, 2026-12-05): HKCR\CLSID\{GUID}'s own name, or for the four
    # This PC folders, which have none, Explorer's MyComputer\NameSpace name for them. Only names that registry gave
    # are here, a few shortened ("Microsoft Windows Font Folder" to Fonts, "Recent Places Folder", "Common Places FS
    # Folder", "Control Panel command object for Start menu and desktop"): an earlier Windows may have called some
    # of these otherwise (the name is Windows 11's). "Linux" is there when the Windows Subsystem for Linux is.
    "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents",
    "a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos",
    "1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
    "3add1653-eb32-4cb0-bbd7-dfa0abb5acca": "Pictures",
    "018d5c66-4533-4307-9b53-224de2ed1fe6": "OneDrive",
    "7007acc7-3202-11d1-aad2-00805fc1270e": "Network Connections",
    "992cffa0-f557-101a-88ec-00dd010ccc48": "Network Connections",
    "2227a280-3aea-1069-a2de-08002b30309d": "Printers",
    "a8a91a66-3a7d-4424-8d24-04e180695c7a": "Devices and Printers",     # Windows 11's own name (was "Device Center")
    "d20ea4e1-3957-11d2-a40b-0c5020524153": "Windows Tools",
    "7b81be6a-ce2b-4676-a29e-eb907a5126c5": "Programs and Features",
    "4336a54d-038b-4685-ab02-99bb52d3fb8b": "Public Folder",
    "9343812e-1c37-4a49-a12e-4b2d810d956b": "Search Home",
    "04731b67-d933-450a-90e6-4acd2e9408fe": "Search Folder",
    "5399e694-6ce5-4d6c-8fce-1d8870fdcba0": "Control Panel (Start menu entry)",    # not the folder: 26ee0668, 21ec2020
    "f8278c54-a712-415b-b593-b77a2be0dda9": "This Device",
    "5b934b42-522b-4c34-bbfe-37a3ef7b9c90": "This Device Folder",
    "8e908fc9-becc-40f6-915b-f4ca0e70d03d": "Network and Sharing Center",
    "bb06c0e4-d293-4f75-8a90-cb05b6477eee": "System",
    "60632754-c523-4b62-b45c-4172da012619": "User Accounts",
    "025a5937-a6be-4686-a844-36fe4bec8b6d": "Power Options",
    "4026492f-2f69-46b8-b9bf-5654fc07e423": "Windows Defender Firewall",
    "bd84b380-8ca2-1069-ab1d-08000948f534": "Fonts",
    "22877a6d-37a1-461a-91b0-dbda5aaebc99": "Recent Places",
    "4234d49b-0245-4df3-b780-3893943456e1": "Applications",
    "3080f90d-d7ad-11d9-bd98-0000947b0257": "Show Desktop",
    "3080f90e-d7ad-11d9-bd98-0000947b0257": "Window Switcher",
    "2559a1f3-21d7-11d4-bdaf-00c04f60b9f0": "Run...",
    "323ca680-c24d-4099-b94d-446dd2d7249e": "Favorites",
    "d34a6ca6-62c2-4c34-8a7c-14709c1ad938": "Common Places",
    "1f3427c8-5c10-4210-aa03-2ee45287d668": "User Pinned",
    "bd7a2e7b-21cb-41b2-a086-b309680c6b7e": "CSC Folder",
    "b2b4a4d1-2754-4140-a2eb-9a76d9d7cdc6": "Linux",
    "b155bdf8-02f0-451e-9a26-ae317cfd7779": "delegate folder that appears in Computer",
    "dffacdc5-679f-4156-8947-c5c76bc0b67f": "delegate folder that appears in Users Files Folder",

    # Control Panel items, as Windows names them: each CLSID under Explorer\ControlPanel\NameSpace with its
    # LocalizedString resolved (Mail's default value), read from Windows 11 build 28000 (ARM64) by the RTX session,
    # 2026-12-12 (TODO's unnamed Control Panel shell items)
    "0df44eaa-ff21-4412-828e-260a8728e7f1": "Taskbar and Navigation",
    "1206f5f1-0569-412c-8fec-3204630dfb70": "Credential Manager",
    "17cd9488-1228-4b2f-88ce-4298e93e0966": "Default Programs",
    "241d7c96-f8bf-4f85-b01f-e2b043341a4b": "RemoteApp and Desktop Connections",
    "40419485-c444-4567-851a-2dd7bfa1684d": "Phone and Modem",
    "5ea4f148-308c-46d7-98a9-49041b1dd468": "Windows Mobility Center",
    "62d8ed13-c9d0-4ce8-a914-47dd628fb1b0": "Region",
    "6c8eec18-8d75-41b2-a177-8831d59d2d50": "Mouse",
    "6dfd7c5c-2451-11d3-a299-00c04f8ef6af": "File Explorer Options",
    "725be8f7-668e-4c7b-8f90-46bdb0936430": "Keyboard",
    "74246bfc-4c96-11d0-abef-0020af6b0b7a": "Device Manager",
    "80f3f1d5-feca-45f3-bc32-752c152e456e": "Tablet PC Settings",
    "87d66a43-7b11-4a28-9811-c86ee395acf7": "Indexing Options",
    "9c60de1e-e5fc-40f4-a487-460851a8d915": "AutoPlay",
    "9c73f5e5-7ae7-4e32-a8e8-8d23b85255bf": "Sync Center",
    "9fe63afd-59cf-4419-9775-abcc3849f861": "Recovery",
    "a0d4cd32-5d5d-4f72-baaa-767a7ad6bac5": "Mail",
    "a3dd4f92-658a-410f-84fd-6fbbbef2fffe": "Internet Options",
    "b2c761c6-29bc-4f19-9251-e6195265baf1": "Color Management",
    "b98a2bea-7d42-4558-8bd1-832f41bac6fd": "Backup and Restore (Windows 7)",
    "bb64f8a7-bee7-4e1a-ab8d-7d8273f7fdb6": "Security and Maintenance",
    "c58c4893-3be0-4b45-abb5-a63e4b8c8651": "Troubleshooting",
    "d17d1d6d-cc3f-4815-8fe3-607e7d5d10b3": "Text to Speech",
    "d555645e-d4f8-4c29-a827-d93c859c4f2a": "Ease of Access Center",
    "d9ef8727-cac2-4e60-809e-86f80a666c91": "BitLocker Drive Encryption",
    "e2e7934b-dce5-43c4-9576-7fe4f75e7480": "Date and Time",
    "ecdb0924-4208-451e-8ee0-373c0956de16": "Work Folders",
    "ed834ed6-4b5a-4bfe-8f11-a626dcb6a921": "Personalization",
    "f2ddfc82-8f12-4cdd-b7dc-d4fe1425aa4d": "Sound",
    "f82df8f7-8b9f-442e-a48c-818ea735ff9b": "Pen and Touch",
    "f942c606-0914-47ab-be56-1321b8035096": "Storage Spaces",
}
FMTID_STORAGE = uuid.UUID("b725f130-47ef-101a-a5f1-02608c9eebac").bytes_le
# A saved search's results view (signature 0x23A3DFD5): its caption follows this GUID, twelve 0xFF bytes, a zero and
# a one, as a character count and UTF-16 ("Search Results in Authorized USB (E:)" on the CFReDS Data Leakage PC)
SEARCH_CAPTION = uuid.UUID("7fde1a1e-8b31-49a5-93b8-6be14cfa4943").bytes_le + b"\xff" * 12 + \
    (0).to_bytes(4, "little") + (1).to_bytes(4, "little")
# An installed app's item ("APPS", under the Applications folder): its AppUserModelID, which is how the Shell names it
# (Microsoft.WindowsCalculator_8wekyb3d8bbwe!App); the title shown comes from the app's own files, not the item
APPS_SIGNATURE = 0x53505041
FMTID_APP_USER_MODEL = uuid.UUID("9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3").bytes_le
PID_APP_USER_MODEL_ID = 5
PID_STG_NAME = 10                   # System.ItemNameDisplay: the name Explorer shows
VT_LPWSTR = 0x1F
MAX_STORES = 64


def property_string(buf: bytes, fmtid: bytes, pid: int) -> str | None:
    """A VT_LPWSTR property from the serialized property stores ("1SPS") in a shell item: each storage is (size,
    "1SPS", FMTID, then values of size, id, a reserved byte, type and padding, a character count and UTF-16)."""
    at, seen = 0, 0
    while seen < MAX_STORES:
        at = buf.find(b"1SPS", at)
        if at < 4:
            if at < 0:
                return None
            at += 4
            continue
        seen += 1
        size = int.from_bytes(buf[at - 4:at], "little")
        start, end = at - 4, min(at - 4 + size, len(buf))
        if size >= 24 and buf[at + 4:at + 20] == fmtid:
            pos = at + 20
            while pos + 17 <= end:
                vsize = int.from_bytes(buf[pos:pos + 4], "little")
                if vsize < 13 or pos + vsize > end:
                    break
                if int.from_bytes(buf[pos + 4:pos + 8], "little") == pid and \
                        int.from_bytes(buf[pos + 9:pos + 11], "little") == VT_LPWSTR:
                    chars = int.from_bytes(buf[pos + 13:pos + 17], "little")
                    raw = buf[pos + 17:min(pos + 17 + 2 * chars, pos + vsize)]
                    return decode_utf16(raw[:len(raw) & ~1]).split("\x00", 1)[0] or None
                pos += vsize
        at += 4 if size < 8 or start + size <= at else size - 4
    return None


def dos_ns(value: int) -> int | None:
    """A shell item's FAT date and time (date in the low 16 bits, time in the high 16) as ns since 1970, UTC; None
    for 0 or an impossible date."""
    import calendar

    if not value:
        return None
    date, time = value & 0xFFFF, value >> 16
    year, month, day = 1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F
    hour, minute, second = time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2
    if not (1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1] and hour < 24 and minute < 60
            and second < 60):
        return None
    return calendar.timegm((year, month, day, hour, minute, second)) * 1_000_000_000


def ansi(raw: bytes) -> str:
    """An ANSI string in CODE_PAGE, the five bytes it does not define (0x81, 0x8D, 0x8F, 0x90, 0x9D) as the control
    characters of the same numbers, as Windows reads them: every byte can be told from the text, so a name written in
    another code page can be read again in that one."""
    try:
        return raw.decode(CODE_PAGE)
    except UnicodeDecodeError:
        return "".join(bytes([b]).decode(CODE_PAGE, "ignore") or chr(b) for b in raw)


def _wide(fh) -> str:
    """A UTF-16LE string up to its NUL, lone surrogates escaped as the index escapes them (names.py). Raises EOFError
    where it has no NUL."""
    rest = fh.read()
    end = next((at for at in range(0, len(rest) - 1, 2) if rest[at:at + 2] == b"\0\0"), None)
    if end is None:
        raise EOFError("a string with no end")
    fh.seek(end + 2 - len(rest), io.SEEK_CUR)
    return decode_utf16(rest[:end])


def _guid_name(guid) -> str:
    return SHELL_FOLDERS.get(str(guid)) or f"{{{guid}}}"


class SHITEM:
    STRUCT = None

    def __init__(self, buf):
        self.buf = buf
        self.fh = io.BytesIO(bytes(buf))
        self.item = self.STRUCT(self.fh) if self.STRUCT is not None else None
        self.size = self.item.size if self.item else len(self.buf)
        self.type = self.item.type if self.item else (buf[2] if len(buf) > 2 else None)
        self.extensions = []
        self.problem = None

    @property
    def name(self) -> str:
        return f"<SHITEM 0x{self.size:x}>"

    @property
    def kind(self) -> str:
        return self.__class__.__name__

    @property
    def creation_time(self) -> int | None:
        ext = self.extension(EXTENSION_BLOCK_BEEF0004)
        return dos_ns(ext.creation_time) if ext else None

    @property
    def modification_time(self) -> int | None:
        return None

    @property
    def access_time(self) -> int | None:
        ext = self.extension(EXTENSION_BLOCK_BEEF0004)
        return dos_ns(ext.last_accessed) if ext else None

    @property
    def file_reference(self) -> int | None:
        ext = self.extension(EXTENSION_BLOCK_BEEF0004)
        return ext.file_reference if ext else None

    def extension(self, cls):
        for ext in self.extensions:
            if isinstance(ext, cls):
                return ext
        return None


class UNKNOWN(SHITEM):
    @property
    def name(self) -> str:
        type_number = hex(self.type) if self.type else self.type
        return f"<UNKNOWN size=0x{self.size:04x} type={type_number}>"


class UNKNOWN0(SHITEM):
    STRUCT = c_bag.SHITEM_UNKNOWN0

    def __init__(self, buf):
        super().__init__(buf)
        self.guid = None
        if self.item.size == 0x20:
            self.guid = uuid.UUID(bytes_le=self.fh.read(16))

    @property
    def name(self) -> str:
        if self.guid:
            return SHELL_FOLDERS.get(str(self.guid)) or f"<UNKNOWN0: {{{self.guid}}}>"
        return f"<UNKNOWN0 0x{self.size:x}>"


class UNKNOWN1(SHITEM):
    STRUCT = c_bag.SHITEM_UNKNOWN1

    @property
    def name(self) -> str:
        return f"<UNKNOWN1 0x{self.size:x}>"


class ROOT_FOLDER(SHITEM):
    STRUCT = c_bag.SHITEM_ROOT_FOLDER

    def __init__(self, buf):
        super().__init__(buf)
        self.guid = uuid.UUID(bytes_le=self.item.guid)

    @property
    def name(self) -> str:
        return SHELL_FOLDERS.get(str(self.guid)) or f"{{{self.item.folder_id.name}: {self.guid}}}"


class VOLUME(SHITEM):
    STRUCT = c_bag.SHITEM_VOLUME

    def __init__(self, buf):
        super().__init__(buf)
        self.volume_name = None
        self.identifier = None
        if self.type == 0x2E:
            self.identifier = uuid.UUID(bytes_le=bytes(buf[4:20]))
        else:
            self.volume_name = ansi(self.fh.read(20).split(b"\x00", 1)[0])
            if self.size >= 41:
                self.identifier = uuid.UUID(bytes_le=bytes(buf[25:41]))

    @property
    def name(self) -> str:
        if self.volume_name:
            return self.volume_name
        if self.identifier:
            return _guid_name(self.identifier)
        return f"<VOLUME 0x{self.type:02x}>"


class FILE_ENTRY(SHITEM):
    STRUCT = c_bag.SHITEM_FILE_ENTRY

    def __init__(self, buf):
        super().__init__(buf)
        if self.type & 0x4:  # FILE_ENTRY_FLAG_IS_UNICODE
            self.primary_name = _wide(self.fh)
            self.is_unicode = True
        else:
            self.primary_name = ansi(c_bag.char[None](self.fh))
            self.is_unicode = False

    @property
    def name(self) -> str:
        ext = self.extension(EXTENSION_BLOCK_BEEF0004)
        if ext and ext.long_name:
            return ext.long_name
        return self.primary_name

    @property
    def kind(self) -> str:
        return "FILE_ENTRY (folder)" if self.type & 0x1 else "FILE_ENTRY (file)" if self.type & 0x2 else "FILE_ENTRY"

    @property
    def modification_time(self) -> int | None:
        return dos_ns(self.item.modification_time)

    @property
    def file_size(self) -> int:
        return self.item.file_size


class NETWORK(SHITEM):
    STRUCT = c_bag.SHITEM_NETWORK

    @property
    def name(self) -> str:
        return ansi(self.item.location)


class COMPRESSED_FOLDER(SHITEM):
    STRUCT = c_bag.SHITEM_COMPRESSED_FOLDER

    @property
    def name(self) -> str:
        return "<COMPRESSED_FOLDER>"


class URI(SHITEM):
    STRUCT = c_bag.SHITEM_URI

    def __init__(self, buf):
        super().__init__(buf)
        self.uri = None
        if self.item.data_size < self.size - 6:
            if self.item.data_size > 2:
                self.fh.read(self.item.data_size - 2)
            else:
                self.fh.seek(8)  # No data, URI string starts at offset 0x8
            if self.item.flags & 0x80:
                self.uri = _wide(self.fh)
            else:
                self.uri = ansi(c_bag.char[None](self.fh))

    @property
    def name(self) -> str:
        return self.uri or "<URI>"


class APPLICATION(SHITEM):
    @property
    def name(self) -> str:
        return property_string(bytes(self.buf), FMTID_APP_USER_MODEL, PID_APP_USER_MODEL_ID) or "<APPLICATION>"


class CONTROL_PANEL(SHITEM):
    STRUCT = c_bag.SHITEM_CONTROL_PANEL

    def __init__(self, buf):
        super().__init__(buf)
        self.guid = uuid.UUID(bytes_le=self.item.guid)

    @property
    def name(self) -> str:
        return SHELL_FOLDERS.get(str(self.guid)) or f"<CONTROL_PANEL {self.guid}>"


class CONTROL_PANEL_CATEGORY(SHITEM):
    STRUCT = c_bag.SHITEM_CONTROL_PANEL_CATEGORY
    CATEGORIES = {0: "All Control Panel Items", 1: "Appearance and Personalization", 2: "Hardware and Sound",
                  3: "Network and Internet", 4: "Sounds, Speech, and Audio Devices", 5: "System and Security",
                  6: "Clock, Language, and Region", 7: "Ease of Access", 8: "Programs", 9: "User Accounts",
                  10: "Security Center", 11: "Mobile PC"}

    @property
    def name(self) -> str:
        return self.CATEGORIES.get(self.item.category) or f"<CONTROL_PANEL_CATEGORY 0x{self.item.category:08x}>"


class CDBURN(SHITEM):
    """Windows' CD burning staging area (FOLDERID_CDBurning: AppData\\Local\\Microsoft\\Windows\\Burn\\Burn, where
    files wait to be written to a disc): the item carries no name of its own, only its signature (the TODO's unnamed
    shell items, 2026-12-12)."""
    STRUCT = c_bag.SHITEM_CDBURN

    @property
    def name(self) -> str:
        return "CD Burning (files waiting to be written to a disc)"


class GAME_FOLDER(SHITEM):
    STRUCT = c_bag.SHITEM_GAME_FOLDER

    @property
    def name(self) -> str:
        return f"<GAME_FOLDER {{{uuid.UUID(bytes_le=self.item.identifier)}}}>"


class CONTROL_PANEL_CPL_FILE(SHITEM):
    STRUCT = c_bag.SHITEM_CONTROL_PANEL_CPL_FILE

    @property
    def name(self) -> str:
        return escape_lone_surrogates(f"<CONTROL_PANEL_CPL_FILE path={self.item.cpl_path} name={self.item.name} "
                                      f"comments={self.item.comments}>")


def _counted_strings(buf: bytes, counts_at: int, number: int, strings: int | None = None) -> list[str] | None:
    """UTF-16 strings whose character counts (each with its NUL) are `number` 32-bit values from `counts_at`, the
    strings following them (the first `strings` of them); None when they do not fit the item."""
    counts = [int.from_bytes(buf[counts_at + 4 * i:counts_at + 4 * i + 4], "little") for i in range(number)]
    at, out = counts_at + 4 * number, []
    for count in counts[:strings or number]:
        if not 1 <= count <= 1024 or at + 2 * count > len(buf):
            return None
        out.append(decode_utf16(buf[at:at + 2 * count - 2]))
        at += 2 * count
    return out


class MTP_FILE_ENTRY(SHITEM):
    """A folder or file on a phone or camera (MTP). Laid out as on the Africa DFIR CTF 2021 Windows 10 image: three
    character counts from 0x3E, then the name, the name shown, and the object's ID in UTF-16 from 0x4A. Two FILETIMEs
    at 0x1A and 0x22: the struct (as dissect.target has it) calls the first the modification time, but on that image
    the first is always the earlier (2020, or unset) and the second near the image's own date (April 2021), so they
    are read as created and modified. Times before 1980 are an unset field (the phone sent none), not a time."""
    STRUCT = c_bag.SHITEM_MTP_FILE_ENTRY

    @property
    def name(self) -> str:
        found = _counted_strings(bytes(self.buf), 0x3E, 3)
        return (found[1] or found[0]) if found and (found[1] or found[0]) else "<MTP_FILE_ENTRY>"

    @staticmethod
    def _time(value: int) -> int | None:
        from .shortcuts import filetime_ns

        ns = filetime_ns(value)
        return ns if ns is not None and ns >= 315_532_800 * 10 ** 9 else None      # 1980-01-01

    @property
    def creation_time(self) -> int | None:
        return self._time(self.item.modification_time)

    @property
    def modification_time(self) -> int | None:
        return self._time(self.item.creation_time)


class MTP_VOLUME(SHITEM):
    """A phone's or camera's storage (MTP): four character counts from 0x26, then its name ("Internal storage"),
    storage ID and file system type in UTF-16 from 0x36."""
    STRUCT = c_bag.SHITEM_MTP_FILE_ENTRY

    @property
    def name(self) -> str:
        found = _counted_strings(bytes(self.buf), 0x26, 4, strings=3)
        return found[0] if found and found[0] else "<MTP_VOLUME>"


class USERS_PROPERTY_VIEW(SHITEM):
    STRUCT = c_bag.SHITEM_USERS_PROPERTY_VIEW

    @property
    def name(self) -> str:
        # As upstream: an identifier of 16 bytes is a GUID, else the data signature stands for it
        view = uuid.UUID(bytes_le=self.item.identifier) if self.item.identifier_size == 16 else self.item.data_signature
        # A folder inside a library has no GUID: the name Explorer showed is in its property store.
        return SHELL_FOLDERS.get(str(view)) or property_string(bytes(self.buf), FMTID_STORAGE, PID_STG_NAME) \
            or self._search_caption() or f"<USERS_PROPERTY_VIEW {{{view}}}>"

    def _search_caption(self) -> str | None:
        buf = bytes(self.buf)
        at = buf.find(SEARCH_CAPTION)
        if at < 0 or at + len(SEARCH_CAPTION) + 2 > len(buf):
            return None
        at += len(SEARCH_CAPTION)
        chars = int.from_bytes(buf[at:at + 2], "little")
        text = buf[at + 2:at + 2 + 2 * chars].decode("utf-16-le", "replace")
        return f"<{text}>" if chars and len(text) == chars and text.isprintable() else None


class ZIP_CONTENT(SHITEM):
    """A folder or file inside a zip file, as Explorer's compressed-folder view records it. Its third byte is not a
    class type (0x34, 0x00 and 0x1a in one Windows 7 list; left-over bytes, so it can be any other item's too). Laid
    out as on the CFReDS Data Leakage PC, and as Windows 11 makes them (28000, 2026-12-23): from 0x24 the entry's own
    time as text ("05/06/2019  07:08:10", in no zone; "N/A" for a folder); at 0x50 a folder's 0xFFFF, a file's number
    in the zip; at 0x54 and 0x58 the character counts of the name and of the path inside the zip; the two UTF-16
    strings, each ended by a NUL, from 0x5C."""
    FILE_TIME = re.compile(rb"(?:[0-9]\0){2}/\0(?:[0-9]\0){2}/\0(?:[0-9]\0){4}(?: \0){1,2}(?:[0-9]\0){2}:\0")

    @staticmethod
    def matches(buf, size: int) -> bool:
        if size < 0x62:
            return False
        name, parent = int.from_bytes(buf[0x54:0x58], "little"), int.from_bytes(buf[0x58:0x5C], "little")
        if not (1 <= name <= 512 and parent <= 2048 and 0x5C + 2 * (name + 1) + 2 * (parent + 1) <= size):
            return False
        if bytes(buf[0x50:0x54]) == b"\xff\xff\x00\x00":
            return True
        # a file: its number says nothing, so its time's text and the strings' ends must be there
        end = 0x5C + 2 * name
        return bool(ZIP_CONTENT.FILE_TIME.match(bytes(buf[0x24:0x4C]))) and bytes(buf[end:end + 2]) == b"\0\0" \
            and bytes(buf[end + 2 + 2 * parent:end + 4 + 2 * parent]) == b"\0\0"

    def _strings(self) -> tuple[str, str]:
        buf = bytes(self.buf)
        name = int.from_bytes(buf[0x54:0x58], "little")
        parent = int.from_bytes(buf[0x58:0x5C], "little")
        first = decode_utf16(buf[0x5C:0x5C + 2 * name])
        at = 0x5C + 2 * (name + 1)
        return first, decode_utf16(buf[at:at + 2 * parent])

    @property
    def name(self) -> str:
        return self._strings()[0]

    @property
    def kind(self) -> str:
        return "ZIP_CONTENT"

    @property
    def inner_path(self) -> str:
        """Where it is inside the zip ("ppt/slides")."""
        name, parent = self._strings()
        return parent + name


class UNKNOWN_0x74(SHITEM):
    """A folder or file in the user's profile folder ("Users Files"; signature CFSF): a file entry inside a delegate
    item, with the short name in the entry and the long one in the BEEF0004 block, as a file entry has them."""
    STRUCT = c_bag.SHITEM_UNKNOWN_0x74

    def __init__(self, buf):
        super().__init__(buf)
        self.subitem = None
        if self.item.subitem_size >= 16:
            self.subitem = c_bag.SHITEM_UNKNOWN_0x74_SUBITEM(self.fh)

    @property
    def name(self) -> str:
        ext = self.extension(EXTENSION_BLOCK_BEEF0004)
        return ext and ext.long_name or self._entry_name()

    def _entry_name(self) -> str:
        if self.subitem and self.subitem.type & 0x4:            # UTF-16, where there is no short name
            raw = bytes(self.buf[0x18:0x0C + self.item.subitem_size])      # the file entry's own bytes, no further
            return _wide(io.BytesIO(raw[:len(raw) & ~1] + b"\0\0"))
        return ansi(self.subitem.primary_name) if self.subitem else "<UNKNOWN_0x74>"

    @property
    def modification_time(self) -> int | None:
        return dos_ns(self.subitem.modification_time) if self.subitem else None


WPD_PATH = re.compile(r"^\\\\\?\\usb#vid_([0-9a-f]{4})&pid_([0-9a-f]{4})#([^#]+)#", re.IGNORECASE)
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){2,}")


class DELEGATE(SHITEM):
    """An item a delegate folder made: its data, then the delegate identifier and the shell identifier, the item's
    last 32 bytes (where _item_class finds them; the struct's data_size can put them 2 bytes off). A phone or camera
    in Explorer (Windows Portable Devices) is one: its data holds the name Explorer showed ("LG Q7") and the
    device's interface path (usb#vid_1004&pid_633e#SERIAL#{...} after its long-path prefix), as on the Africa DFIR
    CTF 2021 Windows 10 image."""
    STRUCT = c_bag.SHITEM_DELEGATE

    def __init__(self, buf):
        super().__init__(buf)
        size = int.from_bytes(bytes(buf[:2]), "little")
        self.shell_identifier = uuid.UUID(bytes_le=bytes(buf[size - 16:size])) if 32 <= size <= len(buf) \
            else uuid.UUID(bytes_le=self.item.shell_identifier)
        self.device_name = self.device_path = None
        # On that image two character counts from 0x1E (each with its NUL), 2 bytes, then the name and the path.
        head = bytes(buf[:max(0, size - 32)])
        name, path = (int.from_bytes(head[at:at + 4], "little") for at in (0x1E, 0x22))
        at = 0x28 + 2 * name
        if 1 <= name <= 1024 and 1 <= path <= 1024 and at + 2 * path <= len(head):
            shown = decode_utf16(head[at:at + 2 * path - 2])
            if WPD_PATH.match(shown):
                self.device_name, self.device_path = decode_utf16(head[0x28:at - 2]) or None, shown
                return
        # Laid out otherwise: the ASCII text before the path, which cannot show a name in another script whole
        runs = [m.group().decode("utf-16-le") for m in _UTF16_RUN.finditer(head)]
        for i, text in enumerate(runs):
            if WPD_PATH.match(text):
                self.device_path = text
                self.device_name = runs[i - 1] if i > 0 else None
                break

    @property
    def name(self) -> str:
        return self.device_name or _guid_name(self.shell_identifier)

    @property
    def device(self) -> str | None:
        """USB VID_xxxx&PID_xxxx and the serial, joined by backslashes as Windows' USB enumeration key names the
        device (its Portable Devices key names it the same way)."""
        found = WPD_PATH.match(self.device_path or "")
        return f"USB\\VID_{found[1].upper()}&PID_{found[2].upper()}\\{found[3].upper()}" if found else None


class EXTENSION_BLOCK:
    def __init__(self, buf):
        self.buf = buf
        self.fh = io.BytesIO(bytes(buf))
        self.header = c_bag.EXTENSION_BLOCK_HEADER(self.fh)

    @property
    def size(self) -> int:
        return self.header.size

    @property
    def version(self) -> int:
        return self.header.version

    @property
    def signature(self) -> int:
        return self.header.signature


class EXTENSION_BLOCK_BEEF0004(EXTENSION_BLOCK):
    def __init__(self, buf):
        super().__init__(buf)
        fh = self.fh
        version = self.version
        self.creation_time = c_bag.uint32(fh)
        self.last_accessed = c_bag.uint32(fh)
        self.identifier = c_bag.uint16(fh)
        self.file_reference = None
        self.long_name = None
        self.localized_name = None
        self.problem = None
        try:
            self._names(fh, version)
        except EOFError:            # its times, before the names, are kept
            self.problem = "its BEEF0004 extension block ends in its reference or names"

    def _names(self, fh, version: int) -> None:
        localized_name_offset = 0
        # The c_bag.uintXX() reads advance the file position, so the order of these is the format's.
        if version >= 7:
            c_bag.uint16(fh)
            self.file_reference = c_bag.uint64(fh)
            c_bag.uint64(fh)
        if version >= 3:
            localized_name_offset = c_bag.uint16(fh)
        if version >= 9:
            c_bag.uint32(fh)
        if version >= 8:
            c_bag.uint32(fh)
        if version >= 3:
            self.long_name = _wide(fh)
        if 3 <= version < 7 and localized_name_offset > 0:
            self.localized_name = c_bag.char[None](fh)
        if version >= 7 and localized_name_offset > 0:
            self.localized_name = _wide(fh)


def _item_class(item_buf, size: int):
    """The class for one shell item, by its signatures and class type (as upstream's parse_shell_item_list)."""
    if size >= 8:
        signature = c_bag.uint32(bytes(item_buf[4:8]))
        found = {0x39DE2184: CONTROL_PANEL_CATEGORY, 0x4D677541: CDBURN, 0x49534647: GAME_FOLDER,
                 0xFFFFFF38: CONTROL_PANEL_CPL_FILE}.get(signature)
        if found:
            return found
    if size >= 10:
        signature = c_bag.uint32(bytes(item_buf[6:10]))
        if signature == 0x07192006:
            return MTP_FILE_ENTRY
        if signature == 0x10312005:
            return MTP_VOLUME
        if signature in (0x10141981, 0x23A3DFD5, 0x23FEBBEE, 0x3B93AFBB, 0xBEEBEE00):
            return USERS_PROPERTY_VIEW
        if signature == APPS_SIGNATURE:
            return APPLICATION
        if signature == 0x46534643:
            return UNKNOWN_0x74
    if size >= 38 and bytes(item_buf[size - 32:size - 16]) == DELEGATE_ITEM_IDENTIFIER:
        return DELEGATE
    if ZIP_CONTENT.matches(item_buf, size):
        return ZIP_CONTENT
    if size >= 3:
        class_type = item_buf[2]
        mask_type = class_type & 0x70
        if mask_type == 0x00:
            return {0x00: UNKNOWN0, 0x01: UNKNOWN1}.get(class_type, UNKNOWN)
        if mask_type == 0x10 and class_type == 0x1F:
            return ROOT_FOLDER
        if mask_type == 0x20 and class_type in (0x23, 0x25, 0x29, 0x2A, 0x2E, 0x2F):
            return VOLUME
        # 0x1 a folder, 0x2 a file, 0x4 its name in UTF-16, 0x80 with a CLSID
        if mask_type == 0x30 and class_type & 0x7F in (0x30, 0x31, 0x32, 0x35, 0x36):
            return FILE_ENTRY
        if mask_type == 0x40 and class_type in (0x41, 0x42, 0x46, 0x47, 0x4C, 0xC3):
            return NETWORK
        if mask_type == 0x50 and class_type == 0x52:
            return COMPRESSED_FOLDER
        if mask_type == 0x60 and class_type == 0x61:
            return URI
        if mask_type == 0x70 and class_type == 0x71:
            return CONTROL_PANEL
    return UNKNOWN


def parse_shell_item_list(buf: bytes):
    """The shell items of an ITEMIDLIST (a list of [uint16 size][data], ended by a size of 0). Never raises: an item
    that cannot be decoded is an UNKNOWN item whose `problem` says why."""
    offset, end = 0, len(buf)
    list_buf = memoryview(bytes(buf))
    count = 0
    while offset + 2 <= end and count < MAX_ITEMS:
        size = int.from_bytes(list_buf[offset:offset + 2], "little")
        if size == 0:
            break
        if size < 3 or offset + size > end:
            entry = UNKNOWN(list_buf[offset:end])
            entry.problem = f"item at offset {offset}: its size ({size}) runs past the list ({end} bytes)" \
                if size >= 3 else f"item at offset {offset}: size {size} is too small"
            yield entry
            return
        item_buf = list_buf[offset:offset + size]
        cls = _item_class(item_buf, size)
        try:
            entry = cls(item_buf)
        except Exception as exc:   # a damaged item: kept, with the reason
            entry = UNKNOWN(item_buf)
            entry.problem = f"{cls.__name__} item at offset {offset} could not be decoded ({type(exc).__name__})"
        _extensions(entry, item_buf, size)
        count += 1
        offset += size
        if count == MAX_ITEMS and int.from_bytes(list_buf[offset:offset + 2], "little"):
            entry.problem = "; ".join(filter(None, [entry.problem, f"more than {MAX_ITEMS} shell items; the rest were "
                                                    f"not read"]))
        yield entry


def _extensions(entry: SHITEM, item_buf, size: int) -> None:
    """The extension blocks at the end of an item (the last uint16 is the offset of the first)."""
    first = int.from_bytes(item_buf[size - 2:size], "little")
    if not 4 <= first < size - 2:
        return
    offset = first
    while offset + 8 <= size - 2:
        ext_size = int.from_bytes(item_buf[offset:offset + 2], "little")
        if ext_size < 8 or ext_size > size - offset:
            # said only where a signature shows it is a block: not every item's last two bytes are an offset
            if bytes(item_buf[offset + 6:offset + 8]) == b"\xef\xbe":
                entry.problem = "; ".join(filter(None, [entry.problem, f"its extension block's size ({ext_size}) does "
                                                        f"not fit the item: its long name, created and accessed times "
                                                        f"and MFT reference may be missing"]))
            break
        ext_buf = item_buf[offset:offset + ext_size]
        signature = int.from_bytes(ext_buf[4:8], "little")
        # not 0xBEEF0003 too: that is a folder's CLSID, whose bytes were read as a created and an accessed time
        cls = EXTENSION_BLOCK_BEEF0004 if signature == 0xBEEF0004 else EXTENSION_BLOCK
        try:
            entry.extensions.append(cls(ext_buf))
            problem = getattr(entry.extensions[-1], "problem", None)
        except EOFError:
            entry.extensions.append(EXTENSION_BLOCK(ext_buf))
            problem = "its BEEF0004 extension block is too short for its times"
        if problem:
            entry.problem = "; ".join(filter(None, [entry.problem, problem]))
        offset += ext_size


def path_of(items) -> str:
    """The items' names as a Windows path. A network share's item is named by its UNC path (\\\\server\\share),
    a path of its own: it starts the path again, rather than joining the shell's Network\\server above it."""
    names = [item.name for item in items]
    path = ""
    for name in names:
        if not path or (isinstance(name, str) and name.startswith("\\\\")):
            path = name
        elif path.endswith("\\"):
            path += name
        else:
            path += "\\" + name
    return path
