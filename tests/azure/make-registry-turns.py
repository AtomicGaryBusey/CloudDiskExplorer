"""Makes dirty registry hives with logs that were started again, from a hive that Windows wrote, and asks Windows what each shows.

Usage: python make-registry-turns.py EMPTY_FOLDER. Run as SYSTEM or an elevated administrator on a TEST machine only: it loads
hives under HKEY_LOCAL_MACHINE. Needs cdexp on PYTHONPATH. All names and contents are made up.

The hive has four keys, K0 to K3, each on a page of its own. Change n sets the value N of key K(n % 4) to n. Windows makes the
changes, and the hive is copied after each one. A case is the hive as it was after some change, with 10 as the next number of its
logs, and two logs whose entries are the pages that changes changed. So a log entry's number is also the number of its change.

Windows refuses (error 1009) a log whose entries have 512-byte pages: here each page is 4,096 bytes, as in Windows' own logs."""
import ctypes as C
import io
import json
import struct
import sys
import tarfile
import time
import winreg as R
from pathlib import Path

from cdexp.registry import marvin32

PAGE, NAME = 4096, "CDEXPTURNS"
CASES = {"c1": (14, (10, 12), (15, 16)), "c2": (12, (10, 12), (15, 16)), "c3": (9, (10, 12), (15, 16)), "c4": (16, (10, 12), (15, 16)),
         "c5": (18, (10, 12), (15, 16)), "c6": (9, (10, 12), (13, 16)), "c7": (18, (11, 11), (12, 12))}
advapi, kernel = C.WinDLL("advapi32"), C.WinDLL("kernel32")
HKLM = C.c_void_p(0x80000002)


def privilege(name: str) -> None:
    token, luid = C.c_void_p(), C.c_longlong()
    kernel.GetCurrentProcess.restype = C.c_void_p
    advapi.OpenProcessToken(C.c_void_p(kernel.GetCurrentProcess()), 0x28, C.byref(token))
    advapi.LookupPrivilegeValueW(None, name, C.byref(luid))
    advapi.AdjustTokenPrivileges(token, False, struct.pack("<IqI", 1, luid.value, 2), 0, None, None)


def load(path: Path) -> int:
    return advapi.RegLoadKeyW(HKLM, NAME, str(path))


def unload() -> None:
    error = advapi.RegUnLoadKeyW(HKLM, NAME)
    assert error == 0, error


def turns(folder: Path, padding: int) -> list[bytes] | None:
    """The hive after each of the changes 0 to 18, or None where two of the keys share a page."""
    hives = []
    path = folder / f"base{padding}"
    for n in range(19):
        error = load(path)
        assert error == 0, error
        with R.OpenKey(R.HKEY_LOCAL_MACHINE, NAME, 0, R.KEY_ALL_ACCESS) as root:
            for i in range(padding if n == 0 else 0):
                R.SetValueEx(root, f"r{i}", 0, R.REG_BINARY, bytes(300))
            for k in range(4) if n == 0 else [n % 4]:
                with R.CreateKey(root, f"K{k}") as key:
                    R.SetValueEx(key, "N", 0, R.REG_DWORD, n)
                    for i in range(14 if n == 0 else 0):
                        R.SetValueEx(key, f"p{i}", 0, R.REG_BINARY, bytes([k + 1]) * 300)
            R.FlushKey(root)
        unload()
        hives.append(path.read_bytes())
        time.sleep(1.1)                     # so that the keys' times differ by a second or more
    pages = [{at for n in range(1, 19) if n % 4 == k for at, _ in changed(hives, n)} for k in range(4)]
    apart = all(not pages[a] & pages[b] for a in range(4) for b in range(a))
    return hives if apart and len({len(h) for h in hives}) == 1 else None


def changed(hives: list[bytes], n: int) -> list[tuple[int, bytes]]:
    old, new = hives[n - 1], hives[n]
    return [(at - PAGE, new[at:at + PAGE]) for at in range(PAGE, len(new), PAGE) if old[at:at + PAGE] != new[at:at + PAGE]]


def numbered(hive: bytes, first: int, second: int, log: bool = False) -> bytes:
    """The hive with these sequence numbers, a made-up file name and made-up GUIDs (Windows' hold the machine's network address)."""
    out = bytearray(hive)
    struct.pack_into("<II", out, 4, first, second)
    struct.pack_into("<I", out, 28, 6 if log else 0)
    out[48:112] = "turns".encode("utf-16-le").ljust(64, b"\0")
    for at in 112, 128, 148:
        out[at:at + 16] = b"\x11" * 16
    checksum = 0
    for (word,) in struct.iter_unpack("<I", bytes(out[:508])):
        checksum ^= word
    struct.pack_into("<I", out, 508, {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum))
    return bytes(out)


def log(hives: list[bytes], hive: bytes, first: int, last: int) -> bytes:
    bins, = struct.unpack_from("<I", hive, 40)
    out = numbered(hive, first, first, True)[:512]
    for n in range(first, last + 1):
        pages = changed(hives, n)
        body = b"".join(struct.pack("<II", at, len(data)) for at, data in pages) + b"".join(data for _, data in pages)
        size = -(-(len(out) + 40 + len(body)) // PAGE) * PAGE - len(out)        # each entry ends where a page of the file does
        body = body.ljust(size - 40, b"\0")
        head = struct.pack("<4sIIIII", b"HvLE", size, 0, n, bins, len(pages))
        body_hash = marvin32(body)
        out += head + struct.pack("<QQ", body_hash, marvin32(head + struct.pack("<Q", body_hash))) + body
    return out


def shown(folder: Path, name: str, hive: bytes, logs: list[bytes]) -> list[int] | str:
    """N of K0 to K3 as Windows shows them, or the error number that it gives."""
    path = folder / name
    for end, data in zip(("", ".LOG1", ".LOG2"), [hive, *logs]):
        Path(str(path) + end).write_bytes(data)
    if error := load(path):
        return f"error {error}"
    try:
        out = []
        for k in range(4):
            with R.OpenKey(R.HKEY_LOCAL_MACHINE, f"{NAME}\\K{k}") as key:
                out.append(R.QueryValueEx(key, "N")[0])
        return out
    finally:
        unload()


def main() -> None:
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    assert not any(folder.iterdir()), "the folder must be empty"
    privilege("SeBackupPrivilege")
    privilege("SeRestorePrivilege")
    hives = next(found for padding in range(1, 14) if (found := turns(folder, padding)))
    # the hive alone, and a log that follows it: Windows must take both, or the cases say nothing
    alone = {n: shown(folder, f"alone{n}", hives[n], []) for n in sorted({case[0] for case in CASES.values()})}
    assert alone[14] == [12, 13, 14, 11], alone
    hive = numbered(hives[9], 11, 10)
    assert shown(folder, "follows", hive, [log(hives, hive, 10, 12), b""]) == [12, 9, 10, 11]
    files, cases = {}, {}
    for name, (flushed, *runs) in CASES.items():
        hive = numbered(hives[flushed], 11, 10)
        logs = [log(hives, hive, *run) for run in runs]
        for order, given in ("12", logs), ("21", logs[::-1]):
            case = f"{name}-{order}"
            files.update({f"{case}/HIVE": hive, f"{case}/HIVE.LOG1": given[0], f"{case}/HIVE.LOG2": given[1]})
            cases[case] = {"hive_has_changes_to": flushed, "log1_entries": runs[int(order[0]) - 1], "log2_entries": runs[int(order[1]) - 1],
                           "hive_alone": alone[flushed], "windows": shown(folder, case, hive, given)}
            print(case, cases[case], flush=True)
    with R.OpenKey(R.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        version, build, update = (R.QueryValueEx(key, n)[0] for n in ("DisplayVersion", "CurrentBuild", "UBR"))
    about = {"windows": f"Windows 11 {version} build {build}.{update}", "values": "N of K0, K1, K2 and K3", "sequence_numbers": [11, 10],
             "changed_by_hand": "the sequence numbers, the file name and the GUIDs in the base blocks, with the checksums set again; the logs "
                                "are made by this script from pages that Windows wrote", "cases": cases}
    files["windows.json"] = json.dumps(about, indent=1).encode()
    with tarfile.open(folder / "registry-turns-win11.tar.xz", "w:xz", preset=9) as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    print("DONE", (folder / "registry-turns-win11.tar.xz").stat().st_size)


if __name__ == "__main__":
    main()
