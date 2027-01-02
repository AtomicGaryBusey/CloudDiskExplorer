# Platform differences: macOS, Linux and Windows

Cloud Disk Explorer is one Python code base. Where an operating system behaves differently, the code handles it
in one place, listed here. This page is also the checklist for building a release per platform: each row says what
the build or the installer must provide or preserve. Keep it current: a fix for a platform difference adds or
changes a row in the same commit.

The code that asks which operating system it runs on lives only in the files `tests/test_platform_layer.py` lists,
each with its reason (the owner's choice, 2026-12-04): a check in any other file fails that test, so the platform
layer cannot spread. A new difference goes in one of those files, or adds its file there and a row here.

**Where cdexp is tested:** macOS 27 on Apple silicon (ARM64), Windows 11 on x64 and ARM64, and Ubuntu 24.04 on
ARM64: the fleet's machines, which run the whole suite for every stable build (docs/stable-builds.md). Ubuntu 24.04 on
x64 runs on a cloud machine with the server image and no screen, for each release and for named builds when it is started. A run of f63f9ac7, a build
shortly before release 0.1.1 (2026-12-30), had 10,262 tests passed and none failed, with the GUI sweep and the installs. docs/stable-builds.md has the
later runs. **Untested:** other Linux
distributions and Windows 10. Nothing known stops them, but no run of the whole suite
shows they work (the owner's choice, 2026-12-14, after the claims audit). The Linux archives
(docs/strategy/packaged-builds.md) passed the black-box tests in Debian 12 containers on ARM64 and, emulated, on x64
(161 each, 2026-12-21).

**Intel (x64) Macs: partly, and not from the lock file.** `cryptography`, which cdexp needs, has published no build
for them since 48.0.1 (June 2026), and `requirements.lock` pins a later one, so the README's locked install fails there.
An install without the lock file takes 48.0.1, which gets no more fixes. Installed so, the black-box tests passed (161,
2026-12-21, Intel code under Rosetta on an Apple silicon Mac; not on an Intel Mac, and not the whole suite). There will
be no packaged build for Intel Macs while that is so.

Status words: **handled** (in the code, with a test that runs on that platform), **handled, untested on
Windows** (written for Windows, checked on the Mac by imitating Windows; waiting for a run on Windows), **open**
(known, not done).

## How cdexp handles each difference

| Area | macOS | Linux | Windows | Where | Status |
|---|---|---|---|---|---|
| **Private files and folders**: saved sources and keys, SAS files, tokens, the GUI's launch page and results, custody records, the cache, exported files | `umask 077`; files created 0600, folders 0700 | as macOS | the mode means nothing (always 0666). Each private file and folder gets a protected access list: full control for this user (by SID, not "owner", which a folder made by someone else would hand to them), SYSTEM and Administrators, nothing inherited. Files are created with it (`CreateFileW` with the security descriptor), so no other list ever applies. The cache and configuration folders get it once (what is made inside inherits it). Exported files get it one by one, never the folder exported into. Where it cannot be set (FAT, exFAT): a secret or record is **not written** (PermissionError); an exported file is written as on macOS, where such a volume ignores the mode too, and `cp` and the GUI's Export say the folder is on a volume without access lists (GetVolumeInformationW's FILE_PERSISTENT_ACLS; asked for in the Windows 11 ARM64 test, 2026-12-02, which confirmed the refusal of configuration and cache folders on exFAT and FAT32); `main` warns about a cache or configuration folder there | `cdexp/private.py` (`open_new`, `create`, `keep_private`, `is_private`), `cli.main` | handled: tests/test_windows_platform.py's access-list tests pass on real Windows (the whole suite passed on Windows 11 ARM64 (a3a2981a) and x64 (8db8aaef), 2026-12-03); a configuration or cache folder on exFAT and FAT32 was refused by hand on ARM64; an export onto exFAT and onto FAT32 there (92f0ae20) gave the warning that every user can read the files, and wrote the same names and SHA-256s as onto NTFS (1,139 files); on Windows 11 x64 (48aca71d) a real removable exFAT drive: `keeps_access_lists` False there and True on NTFS, the warning given on exFAT only |
| **A file its user may read, but the program may not** (an image on the Desktop, in Documents or Downloads, or on a removable or network volume) | macOS's privacy settings refuse it with "Operation not permitted" (EPERM). cdexp's message names them, and says to allow the app that cdexp runs in. A split set whose folder cannot be listed is still checked for missing parts, by name. Tested with macOS's sandbox, which gives the same errors, not with the privacy settings themselves | no such settings: only "Permission denied" (EACCES), given as it is | as Linux | `macprivacy`, `blob.LocalDisk`, `parts.missing` | handled |
| **The computer going to sleep during a long command or GUI job** | `caffeinate -i` runs beside work of over a minute, and ends with it or with cdexp's process, however that ends | left alone: servers do not sleep, and a desktop's session manager would have to be asked | `SetThreadExecutionState` from a thread that lives as long as the work | `awake` | handled; untested on Windows |
| **Holes in written files** (exports, the page cache, test fixtures) | APFS allocates a gap of up to about 16 MiB behind each write (measured after fsync on macOS 27): it is punched out again with `F_PUNCHHOLE` | ext4 and XFS keep a seek's gap as a hole | NTFS fills the gap with allocated zeros unless the file is marked sparse first (`FSCTL_SET_SPARSE`); Python's `truncate` writes them even then, so a file gets its size from a write of its last byte (`sparse.set_size`) | `cdexp/sparse.py`, `files.extract`, `blob.PageStore` | handled |
| **The exact build** (`--version`, `tool_version`, provenance files) from a checkout | `git status` on the PATH (part of the Xcode command line tools) says whether tracked files changed: `.dirty` or nothing | as macOS (git is usually installed) | git is often not installed: the commit is still read from `.git`, but the version ends `.unknown-tree` (not known whether the code had changes). An installed wheel names its build either way | `build.checkout_dirty` | handled: `.unknown-tree` with git off the PATH on Windows 11 ARM64 (c91f75dd, 2026-12-02) |
| **Which bytes a sparse local image file stores** (whole-volume scans skip what an image never stored: `mlog`, `nonzero-map`, `free-search`) | SEEK_DATA and SEEK_HOLE: holes are left unread | the same | Python has no SEEK_DATA: asked of NTFS instead (`FSCTL_QUERY_ALLOCATED_RANGES`, a page of 512 ranges at a time); a file not marked sparse is allocated throughout, and a volume that will not answer gives the whole range (read whole, the same result). A VHD, VHDX, qcow2 or VMDK image's own block map works alike everywhere | `sparse.file_data_ranges`, `LocalDisk.data_ranges` | handled: on Windows 11 ARM64 (add3511a, 2026-12-02) the ranges matched `fsutil sparse queryrange` exactly, and test_refs_efs took 63 s (363 s on x64 before any skipping); on Linux ARM64 (ext4, 14dd905b, 2026-12-11) the ranges matched `SEEK_DATA`/`SEEK_HOLE` and `filefrag` exactly, and test_data_ranges with test_refs_efs took 23 s |
| **A file left open** (a disk or an index the code is done with) | can be deleted while open; the space comes back when it is closed | as macOS | cannot be deleted while open, and an index file stays locked: so what is opened is closed when done, not left to garbage collection. A `spaces:`, `md:` or `vg:` source that does not open closes the member disks it opened, an index build that fails or a file that is not an index closes its connection, a Session whose volume does not open closes its disk, a command that stops on an error closes what it opened, the zone of record closes the other volumes' indexes it read, and an archive member's temporary file (RAR, or an external tool's output) is closed once read (the Windows runs of fa88220d and 7bdb6e12; the Mac's whole-suite run of 2026-11-25) | `spaces.open_space`, `mdraid.open_array`, `lvmvg.open_vg`, `index.build_index`, `index.Index`, `cli.Session`, `cli.main`, `zoneofrecord.resolve`, `files.stream` | handled: passed on Windows (c1978cc6 run, no ResourceWarning in test_spaces; a18774b3 run, no unclosed disk or index file in test_dedup, test_refs_reader, test_gui or test_zone_of_record); the archive members' temporary files (2026-11-25) run on Windows in every full suite since (x64 and ARM64, 0 ResourceWarnings, as at stable-20261212); under the rule that a file or connection left open fails its test (3a08951f), the whole suite had no such failure on Windows 11 ARM64 (e992a158: 3,911 passed, the 1 failure a record race fixed in 2ae2b83d) or x64 (488b2004: 3,921 passed, the 1 failure a test's timing, fixed after), 2026-12-03: Windows has no leak that macOS does not |
| **Whether a session's cache is still in use** (a killed session's pages removed by a later process) | `flock` on `session.lock`, which the system releases when the process ends | as macOS | `msvcrt.locking` on one byte far past the file's end, as the examination record's | `proclock.py` | handled; tested with the lock held by another, live process (`tests/test_session_sweep.py`) on macOS and on Windows 11 ARM64 (3 passed, 2026-12-05) |
| **The examination record's lock** (`cdexp case`: several processes appending at once) | `flock` on the record file | as macOS | `msvcrt.locking` on one byte at 2 GiB - 1, past the record's end, tried every 10 ms for up to a minute (`LK_NBLCK`: `LK_LOCK` waits a second between tries, which put GUI lines out of order). A drive or share that refuses locks is said at once. A Windows lock is mandatory, and on byte 0 it stopped anyone reading the record during an append (the Windows run of 0.1.0). On every platform, appends in one process also take turns on a thread lock | `case._lock`, `case.append` | appending at once: passed on Windows (4 processes, 0.1.0 run); reading during an append: passed on Windows (5b5ea5f7 run); GUI line order: passed on Windows 5 of 5 (491d53f3 run) |
| One page cache, several cdexp processes | a lock (`flock`) on the page map around each write; before 2026-12-22 one process's hole punching could blank another's pages | as macOS; no hole punching, but before 2026-12-22 a rare race between two writes could blank pages | a byte-range lock past the map's end; the race on Linux was seen there too. Opened as bytes (`O_BINARY`): before 2026-12-22 a last byte of 0x1A was cut off at each open | `blob.PageStore`, `proclock.hold` | handled |
| A page of a remote disk past the largest file of the cache's volume | APFS: no such page | ext4 with 4 KiB blocks: from 16 TiB on, read each time and not kept; the audit log says so | NTFS with 4 KiB clusters: as Linux | `blob.PageStore.put_run` | handled |
| Pages of zeros in the page cache | not written (holes) | as macOS | as macOS | `blob.PageStore.put_run` | handled |
| **Positional reads** (`os.pread`) | yes | yes | no `os.pread`: a lock around seek and read instead (the GUI's disk views, the GCP reader) | `gui/state.py DiskView.read`, `gcp_reader.py` | handled |
| **Paths given by the examiner** (a differencing disk's parent beside it, a compressed file's name) | `/` | `/` | `\` and drive letters: local paths go through `os.path`, URLs through `posixpath` | `vhd.relative_candidate`, `archive.source_name` | handled |
| Folders the GUI suggests (an export's, an analysis's) | `/` | `/` | the home folder's own `\` (C:\Users\x\cdexp-export\...); the time in the name is UTC, marked Z | `format.stampedFolder` (frontend) | handled: the GUI sweep's export and analysis dialog checks pass in Chromium on Windows 11 ARM64 and x64 (437 of 437 each, 2026-12-03) |
| Paths inside an image | always `/` | as macOS | as macOS; a `\` path gets a hint, not a translation | `cli._slash_hint` | handled |
| A bare `/` argument from **Git Bash** (MSYS) | — | — | Git Bash rewrites an argument that looks like a POSIX path into a Windows one (`/` becomes `C:/Program Files/Git/`, so `cdexp ls DISK /` says "not found"): run cdexp from PowerShell or cmd, or set `MSYS_NO_PATHCONV=1` | (the shell, not cdexp) | known |
| **Symbolic-link guard** when opening a bundle's files (Parallels `.hdd`, sparse bundles) | `O_NOFOLLOW` plus a check that the real path stays in the bundle | as macOS | no `O_NOFOLLOW`: the real-path check alone | `parallels.local_opener`, `applesparse` | handled: on Windows 11 ARM64 (45eaaf39, 2026-12-03) the guards refused a linked folder made as a symbolic link (Developer Mode is on there) and, with symbolic links refused as on a machine without it, as a junction; the tests that link a file ran and passed with Developer Mode on, and skip where Windows refuses such a link |
| **The tops of the file tree, for a folder list** (the GUI's list for choosing a case folder) | `/` | as macOS | each drive letter that is there now: a drive's top has no parent folder, so the list offers the other drives by name | `winpath.roots` | handled; its three forms are tested on every platform. The GUI's folder list has run in a browser on macOS and on Linux ARM64 (the whole sweep, 516 of 516, 2026-12-05), and through its API on Windows 11 ARM64 against real drives |
| **Writing an export relative to its checked output folder** (the `output_identity` option; the security review's H2/H3) | the folder opened once with `O_DIRECTORY` and `O_NOFOLLOW`, its device and inode compared with the caller's; every folder and file made with `dir_fd`, one name at a time, `O_NOFOLLOW` | as macOS | Python has no `dir_fd` there: `NtCreateFile` relative to the held handle, each component opened as itself and refused if it is a reparse point (a junction, a symbolic link); the identity is the volume serial and 128-bit file ID read from the handle, which are `os.lstat`'s `st_dev` and `st_ino`; what is made gets the private access list. Ported from the MCP server's `winfs.py` | `outdir.py`, `winat.py` | POSIX handled (tests on macOS, and on Linux ARM64 on ext4, 2026-12-04); Windows handled on Windows 11 ARM64 (NTFS; `tests/test_winat.py`, 7 passed, 2026-12-04: the identity read from the handle is `os.lstat`'s, and with the folder held Windows refused to rename it, its parent, the root and a child folder) and on Windows 11 x64 without the link privilege (6 passed, the symbolic-link test skipped; the API's export into a checked folder passed there, 2026-12-04). On Windows, NTFS only so far. **exFAT and FAT32 on macOS** (tried by hand, 2026-12-05, on two small volumes made with `hdiutil`): the option works; macOS gives their folders inode numbers that told two folders apart, a folder put at the checked one's name was refused, and the numbers were the same after the volume was detached and attached again. Not a test in the suite (it needs a mounted volume), and one trial of each: those numbers are made by the driver, not stored in the file system, so what they do after the volume is written by another system is not known. **On Windows the option is refused on exFAT and FAT32** (found on Windows 11 ARM64, 2026-12-05, on two volumes Windows formatted): asked for a folder's reparse tag or its file ID there, Windows answers "the parameter is incorrect" (error 87), so the folder cannot be held as itself. Until 2026-12-05 that reached the examiner as a bare WinError 87; it is now said as not supported, naming the folder and NTFS. `os.lstat` still gives two numbers for such a folder (from another call), so a caller's check passes and the export then refuses: closed, and said. The refusal's wording is tested on every platform with the error stood in; the real volumes were tried by hand |
| Text files cdexp seeks in | `\n` | `\n` | text mode writes `\r\n`: a file whose byte offsets cdexp keeps (the GUI's stored results) is written with `newline="\n"` and read back in binary | `gui/analysis.StoredResult` | handled |
| A file written in text mode and hashed from the string (validation reports, `SHA256SUMS`) | `\n` | `\n` | `\r\n`: the hash recorded no longer matched the file (every report in a Windows `index.json`, the 0.1.0 run) | `validation.run`, `release.write_sums` write the bytes they hash | fixed 2026-11-24, waiting for a Windows run |
| Files opened with `os.open` | binary | binary | text mode unless `O_BINARY` is given: added where cdexp reads or writes through a descriptor | `private.open_new`, `gcp_reader`, bundle openers | handled: the whole suite passed on Windows 11 ARM64 (a3a2981a) and x64 (8db8aaef), 2026-12-03 (the GCP reader's, the private files' and the bundle openers' tests among them) |
| **libarchive's bsdtar** (members in methods cdexp does not decode) | part of macOS | a package (`libarchive-tools`) | Windows 10 and later ship it as `System32\tar.exe`: taken by its full path, never a `tar.exe` from the PATH (Git's is GNU tar), and only when `--version` says bsdtar | `archive/external.bsdtar` | partly: `System32\tar.exe` unpacked the archive tests' members on Windows 11 ARM64 and x64 (2026-12-03; with it forced off, NanaZip alone passed them too), but not PPMd: on a stock Windows 11 with no 7-Zip (Windows x64's Azure VM, 2026-12-20; tar.exe 3.8.9) it skips a PPMd 7z member whose name it cannot convert ("empty or unreadable filename") and does not read a PPMd zip member from a pipe. Such a member needs 7-Zip there: the error says so when none is installed, and the two tests skip without it |
| PhotoRec (`carve`) | `brew install testdisk` | the `testdisk` package | TestDisk's Windows build, `photorec_win.exe` (found on the PATH by that name, or given with `--photorec` or CDEXP_PHOTOREC). Its manifest asks for administrator, so a normal process could not start it (`WinError 740`); cdexp runs it with `__COMPAT_LAYER=RunAsInvoker`, as the examiner (reading an image file needs no more). The build is x64 only: on Windows on Arm it runs emulated. winget's install puts a symbolic link to it on the PATH (`WinGet\Links`), and started through the link PhotoRec finds none of its DLLs (Windows looks beside the link: STATUS_DLL_NOT_FOUND, no output), so cdexp runs the link's target (found by the Windows ARM64 session's `cdexp doctor`, 2026-12-04) | `carve.photorec` | handled on macOS (PhotoRec 7.2), Windows 11 ARM64 (PhotoRec 7.3-WIP, emulated x64), Windows 11 x64 (TestDisk 7.2's
`photorec_win.exe`, Authenticode-signed by Christophe Grenier; `test_carve` 7 passed, the 3 that run PhotoRec among them,
2026-12-14; started outside cdexp it stops with "The requested operation requires elevation", so RunAsInvoker is what
runs it) and Linux ARM64 (Ubuntu's `testdisk` 7.1; `test_carve` 8 passed 2026-12-14, the NIST images earlier at
14dd905b). On Windows the seven NIST carving images were read from NIST's server over HTTPS and carved (1abbf1b9, 2026-12-03: 12 passed; the fetch 538 s on a home connection, then 3 to 9 s a case): complete pictures and thumbnails the same as 7.2 on macOS in every image (47, 47, 16, 15, 3, 13, 0), no false positive; 7.3-WIP carves fewer incomplete fragments (simple-frag 7 against 12, partials 4 against 8, disorder 6 against 10, braid 2 against 4). On Linux ARM64, Ubuntu 24.04's PhotoRec 7.1 (14dd905b, 2026-12-11): the same complete pictures and thumbnails in every image, 40 of 40 in basic and nofill, no false positive, and the same incomplete counts as 7.3-WIP; the NIST fetch 476 s, then 0.3 to 4.6 s a case |
| 7-Zip (the fallback for the same members) | `7zz` (Homebrew) | `7z`/`7zz` | `7z` on the PATH: **NanaZip** (`winget install M2Team.NanaZip`, or the Microsoft Store; a 7-Zip fork with a native ARM64 build) puts it there by itself, and is the 7-Zip to install on Windows (the owner's instruction, 2026-12-03). Stock 7-Zip installs to `C:\Program Files\7-Zip` and adds nothing to the PATH, so it is not found. With bsdtar forced off, NanaZip 7.0 alone passed test_archives on Windows 11 ARM64 (129 passed, 5 skipped) | `archive/external` | handled (Windows 11 ARM64, 314e1140) |
| RARLAB's unrar (RAR 7 and RAR 1.5-2.6 compression, which the two above refuse) | `unrar` on the PATH | `unrar` on the PATH | `unrar.exe` on the PATH | `archive/external._extract_unrar` | handled: UnRAR 7.30 (x64; emulated on ARM64) unpacked the RAR 7 fixture's 4.4 GB member on Windows 11 ARM64 (32 s) and x64 (47 s), 2026-12-03; Ubuntu 24.04's `unrar` (UNRAR 7.00, arm64, non-free) on Linux ARM64 at 14dd905b (the RAR 7 case 16 s) |
| The machine's memory, to bound what a tool may take for a RAR 7 dictionary | `os.sysconf` | `os.sysconf` | `GlobalMemoryStatusEx` (ctypes), its total physical memory | `archive/external.physical_memory` | handled: 63.98 GiB on a 64 GB Windows 11 ARM64 machine (add3511a, 2026-12-02) |
| A local path in cdexp's own messages (`cp`'s "manifest: ...") | `/` | `/` | `\`: the path as the examiner gave it, in the machine's form; never a path inside an image | `cli` messages | known (`cdexp reproduce` masks it) |
| Console output | redirected output is UTF-8; a terminal keeps the locale's encoding, and a character that it lacks is shown as `\uNNNN` | as on macOS | redirected output is set to UTF-8 with LF; a console is left alone | `cli._utf8_redirected_output` | handled |
| Connection errors in words | `Connection refused` | as macOS | `WinError 10061` | `blob._plain_failure` | handled |
| A file held open | can be deleted | can be deleted | cannot be deleted while open (`WinError 32`) | (tests) | handled in the tests: conftest.py closes what a test opened before pytest removes its tmp_path, which ignores a failed removal (the Windows run of 554de98a kept 15 GB so); module images are removed by `fixturecopy.remove`, with a warning for each folder that stays; passed on Windows at a20fac09 (test_dedup, test_refs_reader and test_refs_efs leave 0 GB) |
| A request body left unread when the server closes the connection | the client reads the reply | as macOS | the connection is reset, and the client can lose the reply (`WinError 10053/10054` instead of a 401): the GUI server reads a body of up to 1 MiB before an early error reply (half a second at most) | `gui/server._drain` | handled |
| A download cut short after its headers (the GUI resets the connection) | the client gets the status line and the bytes sent, then the reset | as macOS | the reset also drops what the client had not read yet, the status line included: `getresponse()` raises `WinError 10054`. The download fails either way, which is the point | `gui/server._abort`; `test_download_error_after_headers_fails_the_download` | handled in the test (Windows 11 ARM64, 2026-12-02) |
| A venv's `python` | a link to the interpreter: Popen's pid is the interpreter's | as macOS | `Scripts\python.exe` is a launcher that runs the base interpreter as a child process, so Popen's pid is the launcher's, and killing it does not kill that child | `test_a_command_killed_before_it_ends_leaves_its_start_line` (the child prints its own pid, and that pid is killed) | handled in the test (Windows 11 ARM64, 2026-12-02) |
| A child process and the GUI's `--exit-on-stdin-eof` pipe | a child reading the inherited pipe does not wait on the watcher's read | as macOS | a child probing an inherited pipe handle blocked while the watcher's read on it was pending (`git status` hung GET /api/info) | `gui/server._detach_stdin`: fd 0 is the null device, the watcher reads its own copy | handled (9e298b74) |
| **Long paths when exporting** (a copy's full path of 260 characters or more) | one call takes a path of up to 1024 bytes (PATH_MAX): longer is refused (`ENAMETOOLONG`); not handled, not seen in an export yet | 4096 bytes (PATH_MAX), likewise | Win32 calls refuse a path of 260 or more characters (folders 248) unless LongPathsEnabled is set, and it is off by default: `cp` into a deep case folder failed (`WinError 3`, `206`), seen on the Dedup ChunkStore tree under test_dedup. Copies, their folders and the manifest at 240 characters or more are opened through extended-length paths (`\\?\`, `\\?\UNC\`); the manifest's `output` keeps the ordinary path Windows counts the limit in UTF-16 units (an emoji is two) and on the absolute path: counted in code points, or before a relative path was made absolute, a 280-unit path with emoji was not extended (test_emoji's export, Windows 11 ARM64). SQLite's Windows VFS has the same limit ("unable to open database file" for an index under a deep cache): every `sqlite3.connect` goes through `winpath.sqlite_path` or `sqlite_uri` A cache or configuration folder (`CDEXP_CACHE`, `CDEXP_CONFIG`) 120 units deep or more is taken in its extended form from the start (`winpath.root`), so everything made below it is too: fixed call by call, the per-disk cache folder's `mkdir` was missed under a 223-character cache. cdexp's messages then show such a folder with its `\\?\` prefix | `winpath.io_path`, `sqlite_path`, `sqlite_uri`; `cli._export`, `gui/export.export`, `private.create`, the index, owner, hash sets and the GUI's state | handled: on Windows 11 ARM64 with LongPathsEnabled 0 (c2212623, 2026-12-02), `cp` into 240- and 275-character folders wrote 6 of 6 (paths up to 297 characters), and test_dedup's six ChunkStore cases passed under a 115-character basetemp, which all failed before |
| **A name's length on the examiner's disk** (an exported file's or folder's name) | APFS: 255 bytes of UTF-8 | ext4 and most others: 255 bytes | NTFS: 255 UTF-16 units. So 255 Cyrillic letters from an NTFS image (510 UTF-8 bytes) were refused on a Mac and Linux, and on Windows a 255-character name that gains a `_` (a trailing dot) or a ` (ref N)` went over. A longer name is shortened to fit, its extension kept, with `~` and 8 hex digits of its SHA-256, and the manifest's notes say so | `files._fit`, `files.safe_destination` | handled: macOS (a real write; test_ntfs_longnames shortens the 510-byte name) and Windows 11 ARM64 (540c9533, 2026-12-02: the fixture's Cyrillic 255-unit name kept, dot_, space_, _CON, under a deep basetemp with LongPathsEnabled 0) |
| **Text read from a tool or a file with no encoding named** | the locale's encoding is UTF-8 | usually UTF-8 | the locale's is cp1252: non-ASCII names in a tool's output turn into other letters, and a byte cp1252 does not define raises. Fifteen subprocess calls read their output so (git, pytest, PhotoRec, gcloud, tar, ssh-keygen); all name UTF-8 now, and a test reads cdexp's and tools' source for any text read or write that names no encoding | `tests/test_windows_platform.py::test_no_text_is_read_or_written_in_the_locales_encoding` | handled 2026-12-03 (found from a ResourceWarning in the first Windows CI run that showed a file opened as cp1252) |
| **Removing a folder that holds read-only files** (a clean-up of temporary folders) | a read-only file is removed like any other | as macOS | a file marked read-only cannot be deleted, and git writes its objects so: `rmtree` with `ignore_errors` left the `.git` folders of test repositories behind | `winpath.remove_tree` (makes the file writable and tries again; by the long-path form; returns what stayed), used by `validation`, `reproduce`, `gcp`, `tools/ci.py`, `tools/release.py` | handled: on Windows 11 x64 (488b2004 and cc219307, 2026-12-03) the test passed and a suite run left no temporary folder behind |
| **The hashes of disks, files and exports** | Python's `hashlib` | Python's `hashlib` | ARM64: Windows' own (CNG, `bcrypt.dll`), for each algorithm it computes at least 1.5 times as fast as the Python in use; `CDEXP_HASHLIB=1` keeps `hashlib`. x64: `hashlib` | `bulkhash.py`; listed in tests/test_platform_layer.py | handled (2026-12-24); `cdexp doctor` says which is used |
| **A private folder's path, from the root** (`carve`'s staging folder) | each folder from the root down: its owner (this user or root) and mode (no write for group or others unless sticky), and the staging folder itself 0700 with no access list granting others | as macOS (POSIX ACLs read too) | each folder from the drive down: its owner (this user, SYSTEM or Administrators) and its access list (no change right for another principal) | `privateroot.check` (ported from the MCP server); listed in tests/test_platform_layer.py | handled: carve's four-host checks at 8ef6d753 (Codex's review, 2026-12-17) |
| **An app capability entry on AppData** (`carve`'s staging folder) | not applicable | not applicable | On some profiles `C:\Users\NAME\AppData` carries an AppContainer capability entry (a SID `S-1-15-3-...`) with full control, inherited by `AppData\Local\Temp`; seen on both Windows laptops, from a program not identified. Any app holding that capability could change the folder, so carve counts it as another principal (the owner's choice, 2026-12-17) and refuses to stage there: a `CDEXP_CACHE` or `--staging` under AppData is refused with "an ACL entry lets another principal change it". The default cache (`~\.cache\clouddiskexplorer`) is not under AppData. The test suite then gives pytest a new folder of a random name under `~\.cache\cdexp-pytest` (checked private first, removed after the run; never a fixed path, as pytest empties the folder it is given) when pytest's own temp folder fails the check and no `--basetemp` is given | `privateroot.check`, `carve`; `tests/conftest.py` (`private_basetemp`) | refused by design; on Windows 11 x64 at 8ef6d753, 9 carve tests failed under the default basetemp and all passed under one outside AppData |
| **A process with no home folder** | `Path.home()` falls back to the password database when `HOME` is unset | as macOS | `Path.home()` raises when `USERPROFILE` (and `HOMEDRIVE` with `HOMEPATH`) is unset: a service, a scheduled task or a launcher that passes a minimal environment starts a process so. cdexp starts when `CDEXP_CONFIG` and `CDEXP_CACHE` name its folders (the old folders' one-time move is passed over, and the GUI's `home` is null); without them it says which to set | `cli.home_dir`, `cli._app_dir`, `cli.migrate_legacy_dirs` | handled: on Windows 11 x64 (cc219307, 2026-12-03), with only `CDEXP_CONFIG`, `CDEXP_CACHE` and `PATH` in the environment, `--version`, `info` and `ls` of a local image ran and made the folders where named; with neither folder named it stopped with the message, no traceback |
| **What counts as a link on the examiner's disk** | a symbolic link: `lstat`'s mode says so | as macOS | a junction too, and `lstat`'s mode calls a junction a plain folder: on Windows 11 (CPython 3.13.17, NTFS) a junction has `st_file_attributes` 0x410 and reparse tag 0xA0000003, `S_ISLNK` false and `os.path.islink` false (`os.path.isjunction` true); a folder's symbolic link has 0x410 and tag 0xA000000C with `S_ISLNK` true; a file's 0x420. So a check by mode or `is_symlink()` alone lets a junction through. cdexp's host-path link checks: the release folder's (any reparse point is a link); the bundle and export guards go by the resolved real path, which follows junctions and symbolic links alike | `release._is_link`; `parallels.local_opener`, `applesparse`, `files.safe_destination` (real path) | handled: on Windows 11 ARM64 (a1dcd146, 2026-12-03) the release check refused a real junction and a real symbolic link, and the bundle and export guards refused a linked folder made either way. Every other link test in cdexp reads an image's own metadata, not the examiner's disk (audited the same day). `cdexp cp` did not write through a link planted in the export folder, a symbolic link or a junction (the black-box test, 4cea3092, Windows 11 ARM64) |
| A sparse bundle named by its `Info.plist` | `/` | `/` | `\`: separators are normalised before the check | `applesparse.is_sparse_bundle` | handled |
| **Where a helper program is found** (git, bsdtar, 7-Zip, unrar, PhotoRec, az, gcloud) | the PATH | the PATH | the PATH, never the current folder: Windows looks there first (shutil.which and CreateProcess alike), so a planted `git.exe` or `7z.exe` in the folder cdexp started from (an export of evidence) would run. A program is taken only from an absolute PATH entry, and run by that full path. A batch file (`.bat`, `.cmd`) is never run: given arguments, cmd.exe reads them as commands (a `&` in one starts another). The Azure CLI and the Google Cloud CLI are `az.cmd` and `gcloud.cmd` on Windows: cdexp runs neither batch file, but each CLI's own Python entry point beside it, as the batch file runs it (the Azure CLI's `..\python.exe -IBm azure.cli`, the Cloud SDK's `..\lib\gcloud.py` with `-S` on the Python `gcloud.cmd` would choose: `CLOUDSDK_PYTHON` given as an absolute path, else its bundled `..\platform\bundledpython\python.exe`, else the first `python` on the PATH that is not the Store's WindowsApps stub, since the ARM64 SDK bundles none), taken only when the batch file names that entry point; otherwise the `azure` and `gcp` commands say so and stop. `doctor` says which it will run, without running it | `winpath.program`, `winpath.cli_command`; `build`, `carve`, `azure`, `gcp`, `archive/external`, `doctor` | handled (the commit security review of doctor, 2026-12-04; the entry points 2026-12-11), run on Windows 11 x64 at dcd1a62b with the Azure CLI 2.94.1 and the Cloud SDK 595.0.0 as their installers lay them out: `doctor` names each entry point, and `az version` and `gcloud version` run through them (no account touched); on Windows 11 x64 against live accounts too, read-only, at d6a6b10d (2026-12-12, the owner signing in): Azure tenants, disks, a snapshot opened for 30 minutes, its files listed and read, and the SAS revoked; Google Cloud's projects and disks; no SAS signature in any output; on Windows 11 ARM64 the SDK (594.0.1) bundles no Python, and at f8c1cf4b `doctor` names the PATH's Python 3.12 ARM64 with `-S` and `gcloud version` runs through it (2026-12-11, no account touched); there too the Azure CLI 2.94.1 (Microsoft publishes only an x64 build, run under emulation; the same `wbin` layout) runs as `CLI2\python.exe -IBm azure.cli`, and `az version` through it, at 14dd905b |
| **The process that matches a request's regular expression, when cdexp is killed during a match** (`matchchild.py`) | ends by an alarm of its own, up to 10 seconds after the pattern's limit | the same | ends at once with cdexp: a job object holds it (`winjob.py`); a Windows that refuses the job refuses the search |
| **What this machine's cdexp has and lacks** (`cdexp doctor`) | the Python build, its hashing speed, extras, helper programs, folders | as macOS | as macOS; on ARM64 the four extras with no build are said to be "not on this platform", and a slow-hashing Python is told to use python.org's ARM64 build | `doctor.py` | handled; run on Linux ARM64 at 14dd905b (22 ok, 2 missing: aws, gcloud) and on Windows 11 x64 and ARM64 (2026-12-11, with the cloud CLIs) |
| Calls into Windows' own libraries (`ctypes`) | — | — | every function declares `argtypes` and `restype`: a handle or pointer left to ctypes' default `int` conversion overflows on 64-bit Windows (9c3c2f0 stopped every command this way; the Mac cannot catch it, since the code loads only on Windows) | `private._api`, `sparse.mark_sparse`, `tests/portable.allocated` | handled |
| Memory | committed lazily | lazily (overcommit) | committed up front: a large reservation counts in full even if never touched (one test's LZMA encoder took 16 GB this way; `io.BufferedReader.read(n)` allocates n first, so a parser asking for a crafted count took 4.1 GB reading one photo's EXIF: reads are capped at the window now; and a read up to a cap allocated the cap: the mail store worker 2 GB per store, a compressed log 512 MB, so such reads go in 1 MiB pieces) | `exif._Buffered`, `seeking.read_at_most`; tests | handled |

## Windows 11 on ARM64

A tested platform since 2026-12-02: the owner's Windows 11 Pro ARM64 laptop (build 28000, 64 GB), where a second
agent session installs each build, runs the suite, the GUI sweep and the MCP server, and reports. What is particular
to it, gathered from the rows here:

- python.org's ARM64 Python, not uv's managed CPython (OpenSSL about 3.8 times slower: "Python and its libraries").
  Measured 2026-12-03 on suite part 1 (same files and temp folder): uv's 1,813 s, python.org's 1,032 s, and
  python.org's with Defender folder exclusions (the repository, pytest's temp folder) 1,053 s: the exclusions gave
  nothing measurable there; the gain is the Python build's.
- No `win_arm64` wheel for `awscrt`, `lzfse`, `indexed-gzip` and `psycopg-binary`: skipped by marker in the locks.
  LZFSE is decoded in Python there (slower), so LZFSE DMGs and the `images` validation report still work.
- x64-only helpers that run emulated: PhotoRec and TestDisk (7.3-WIP), RARLAB's unrar (7.30), Playwright's
  Chromium (1255). NanaZip is native ARM64.
- First full suite, at 767d07f4: 3,760 passed, 22 failed, 48 skipped in 52.5 minutes; every failure since fixed or
  explained (CHANGELOG, 2026-12-02 and 12-03). First GUI sweep, at 540c9533: 416 of 421 checks.
- First whole `tools/ci.py run`, at f483ef64 (78 minutes): the suite 3,881 passed, 1 failed (a stale assertion,
  fixed in cec885f8), 45 skipped, 19 ResourceWarnings; 15 validation reports, 13 met and 2 partly; the GUI sweep
  437 of 437, the same as macOS. `cdexp reproduce`'s 29 probes give the same standard output as macOS (5778dac8).
- **A whole `tools/ci.py run` passed, at a3a2981a (2026-12-03, 81 minutes):** the suite 3,909 passed, 0 failed, 38
  skipped; 15 validation reports, 14 met (carving among them, its NIST images read over HTTPS) and listing partly
  (listing-2, the NTFS walk-builder comparison, skipped on every platform); the GUI sweep 437 of 437. With
  PhotoRec, unrar and NanaZip installed and `CDEXP_NETWORK_TESTS=1`, every count that can be compared is the same
  as macOS's.
- A second whole run, at e992a158 under the rule that a file left open fails its test: no such failure; the suite
  3,911 passed and 1 failed (a GUI request's line missing from the examination record, fixed in 2ae2b83d); the
  validation reports the same as the run before (159 outcomes compared, the same in every run); the sweep 437 of
  437. At 305f1fc0, under load: the record tests three times (138 passed each), the bzip2 index tests, the stall
  test six times, and a NIST image carved by URL (the index rebuilt once, 50.6 s, then reused, 22.7 s; the 47
  files' SHA-256s the same as before the index checked each stream's CRC).
- **A whole run passed on the head, at f3f46170 (2026-12-03, 82 minutes):** the suite 3,922 passed, 0 failed, 36
  skipped, no file left open; the validation reports the same as the run before; the sweep 437 of 437. It has
  the record written before the reply, the bzip2 index's stream CRC, the junction tests and the start with no
  home folder.
- **Again at 84accda3 (85 minutes):** the suite 4,109 passed, 0 failed, 27 skipped, 0 ResourceWarnings; validation's
  15 reports all met (listing now fully, the planner case no longer skipped); the sweep 457 of 457. After it,
  the real configuration and cache held only what they had before: the test isolation holds on Windows.

## Windows 11 on x64

Validated from 2026-12-03 by a third agent session on an x64 machine (Windows 11 Pro build 26300, AMD Ryzen 9
7940HS, 32 GB, python.org CPython 3.13.14, LongPathsEnabled on: the ARM64 laptop has it off, so the two cover both).

- Install from the lock, wheels only, with hashes: clean at b45f7f52; every extra has an x64 wheel (`awscrt`,
  `lzfse`, `indexed_gzip` and `psycopg-binary` included, which Windows on Arm lacks). NanaZip 7.0 (x64) gives `7z`.
- **A whole `tools/ci.py run` passed, at 8db8aaef (2026-12-03, 69 minutes):** the suite 3,920 passed, 0 failed,
  37 skipped; 15 validation reports, 14 met (carving among them, NIST's images read over HTTPS, PhotoRec 7.3-WIP
  native) and listing partly, as on macOS and ARM64; the GUI sweep 437 of 437. Free memory never under 13 GB of 32
  (the largest process UnRAR at 4 GB, for the RAR 7 fixture's dictionary); the Storage Spaces tests needed no
  splitting. The quick set also passed with a 111-character temporary folder and 240-character cache and
  configuration folders (LongPathsEnabled on).
- A second whole run, at 1faca689 (2026-12-03, 67 minutes), with the xz and Zstandard readers: the suite 3,953
  passed, 0 failed, 34 skipped, no file left open; validation the same as the first run's; the sweep 437 of 437.
  Folder links ran as junctions (no Developer Mode), so only the four tests that link a file skipped for it.
- A third, at e7d2068a (2026-12-03, 69 minutes, with CDEXP_NETWORK_TESTS=1): the suite 3,989 passed, 0 failed,
  26 skipped (the AFF4 reference images now fetched and run), no file left open, and the real sources.json left
  as it was (each test's own folders); validation as before; the sweep 437 of 437.
- A fourth, at 1c66b4ad (71.5 minutes; network tests, unrar and a throwaway Postgres set): the suite 4,004 passed,
  0 failed, 31 skipped, 0 ResourceWarnings, `test_hashset_pg.py` run; the sweep 447 of 447 (the case notes and
  bookmark checks included); validation as before but carving partly met, its PhotoRec not set for that run;
  `tests/test_carve.py` at the same commit with it set: 12 passed, 0 skipped.
- A fifth, at 68a8e69f (65 minutes; PhotoRec, unrar, network tests and Postgres set): the suite 4,025 passed,
  0 failed, 21 skipped, 0 ResourceWarnings; validation met but listing-2 (its NTFS case skipped; made to run in
  84808106); the sweep 447 of 447.
- A sixth, at a3decf3c (66 minutes, the same tools set): the suite 4,087 passed, 0 failed, 21 skipped, 0
  ResourceWarnings (the MD RAID rebuilds and DDF included); validation's 15 reports all met, the first x64 run so;
  the sweep 447 of 447.
- A seventh, at 61982027 (65.8 minutes, the same tools set): the suite 4,104 passed, 0 failed, 21 skipped, 0
  ResourceWarnings; validation's 15 reports all met again; the sweep 447 of 447 (before the Add Disk ldm/md checks).
- An eighth, at 32f53c5c (66.0 minutes): the suite 4,110 passed, 0 failed, 21 skipped, 0 ResourceWarnings;
  validation's 15 reports all met; the sweep 453 of 453, the Add Disk ldm/md checks included.
- At 3474e3ea: 4,120 passed, 1 failed (test_macsys, fixed in 518236f6, the same on every platform); validation 15 of
  15 met; sweep 457 of 457. At 84accda3 (71.6 minutes): 4,126 passed, 0 failed, 17 skipped, 0 ResourceWarnings;
  validation's 15 reports all met; the sweep 457 of 457, fast-job included.
- At c008732d (81.5 minutes, the parts dealt differently, the Defender exclusions set during it): 4,131 passed, 1
  failed (test_no_case_names: forte-agent's note named its case, fixed in b0086446); validation 15 of 15 met; sweep
  457 of 457.
- `cdexp reproduce` (488b2004): two runs compared, 29 probes, the 6 expected differences (times of writing and
  path separators) and none unexpected; all 29 output hashes match macOS's. Under the rule that a file left open
  fails its test: no such failure (3,921 passed). Timings, idle: PBKDF2-SHA256 with a million rounds 0.29 s (ARM64
  python.org 0.34 s); tests/test_qcow.py 59 s, its three LUKS tests 16 s each.
- Found by its first runs and fixed: an external tool's time went with the archive's size alone (unrar stopped at
  30 s on a 4.4 GB member that takes it 47 s there); the carving tests did not look for `photorec_win`; git's
  read-only object files kept `rmtree` from removing two temporary folders (`winpath.remove_tree`).

## Linux on ARM64

Tested from 2026-12-03 by a fifth agent session on the ZGX (Ubuntu 24.04.5, aarch64, 20 cores), with Python 3.14.6
from uv: every extra installs from aarch64 wheels, and 3.14 brings the standard library's `compression.zstd`, which
cdexp prefers to the `zstandard` package (a path the Mac's 3.13 does not run).

- The whole `tools/ci.py run` at bdcce92e (2026-12-03, Python 3.14.6): suite 3,990 passed, 0 failed, 42 skipped,
  0 ResourceWarnings; validation's 15 reports met or partly met (EWF's three 3.14 failures of 3200b643 now pass);
  GUI sweep 437 of 437 in headless Chromium. Its skips: Postgres (no server), the AFF4 and L01 network checks (they
  pass with CDEXP_NETWORK_TESTS=1), bsdtar (not installed), Windows-only, the zstandard package's 4 KiB boundary
  (3.14 decodes with compression.zstd), an AWS snapshot.
- The suite's parts at once (9c19dfce, 2026-12-04; six suite-only runs, alternately `--jobs 1` and `--jobs 5`, all
  dealt by the run before's test times): 353 s against 1,499 s on average (4.2 times shorter), the same 4,123
  passed, 0 failed and 38 skipped in all six, no test failing in one arm only. The four main parts took 334 to
  363 s each either way (20 cores: no contention), and free disk fell no lower with five at once. `--jobs 5` is the
  ZGX's setting; a whole run there is about 17 minutes, from about 47.
- At 7d783f58 (2026-12-03, Python 3.14.6): suite 4,118 passed, 0 failed, 38 skipped, 0 ResourceWarnings (parts 655,
  190, 190, 321 and 95 s, one after the other, dealt by name); validation's 159 outcomes as at 2cfa5609; the GUI
  sweep's two sizes at once, 488 of 488 (542 s against 1,050 one after the other), no flaky check.
- Again at 8e5943f5 (the UFS planner, case notes and bookmarks, Btrfs compression and subvolumes): suite 4,004
  passed, 0 failed, the same 42 skips; validation the same; sweep 447 of 447, the case-notes checks included.
  `tests/test_btrfs.py` 35 passed with Btrfs Zstandard decoded through 3.14's compression.zstd.
- Again at 68a8e69f (case notes' `written_by`): suite 4,008 passed, 0 failed, 39 skipped (bsdtar installed), 0
  ResourceWarnings; validation the same in all 159 outcomes; sweep 447 of 447.
- Again at a33c6b41 (MD RAID fixes and rebuilds, DDF, the LDM reader, Btrfs path budgets): suite 4,069 passed,
  0 failed, 38 skipped (the NTFS planner case runs now); validation's listing-2 met; sweep 447 of 447.
- Again at 6592134b (LDM lone volumes and mirror sides, GUI Add Disk's joined sources, the first r1203 asks):
  suite 4,080 passed, 0 failed, 38 skipped; validation the same in all 159 outcomes; sweep 447 of 447.
- Again at 8a053f17 (DDF, Btrfs subvolumes, more r1203 asks): suite 4,087 passed, 0 failed, 38 skipped, no
  ResourceWarnings; validation the same in all 159 outcomes; sweep 453 of 453 (the three new Add Disk checks, ldm and md
  accepted and a bad ldm source refused, at both window sizes).
- Again at 58fb1445: suite 4,093 passed, 0 failed, 38 skipped; validation the same in all 159 outcomes; sweep 452
  of 453. The one failure, aff4-check at 1100x750, was a GUI race: a job of 0 s was already "done" in its start reply,
  so the client never saw it finish and its results tab did not open (passed in three reruns). Fixed in the client,
  with a sweep check (fast-job) that makes every start reply say "done".
- Again at 1e04b1d5: suite 4,102 passed, 0 failed, 38 skipped; validation the same in all 159 outcomes; sweep 453 of
  453 (the race did not show; d9ed1081 is its fix).
- Again at d5e4b5e4: suite 4,103 passed, 1 failed (test_macsys: cmd_system read args.disk, fixed in 518236f6, the
  same on macOS and x64), 38 skipped; validation the same in all 159 outcomes; sweep 457 of 457 (fast-job, the race's
  check, passes at both sizes).
- Again at acffd181 (518236f6's fix in): suite 4,104 passed, 0 failed, 38 skipped; validation the same in all 159
  outcomes; sweep 457 of 457.
- Again at a7611598: suite 4,109 passed, 1 failed (test_no_case_names: forte-agent's note named its case, fixed in
  b0086446, on every platform), 38 skipped; validation the same in all 159 outcomes; sweep 457 of 457.
- Again at 2cfa5609: suite 4,114 passed, 0 failed, 38 skipped; validation the same in all 159 outcomes; sweep 457 of
  457.
- At 9f61b4e6 (stable-20261204's tier-1 run, `--jobs 5`): 4,163 passed, 0 failed, 17 skipped; validation 15 of 15;
  sweep 488 of 488; 29.9 minutes whole (the suite's five parts at once 15.7, dealt by the run before's times and
  within 10% of each other; lowest free RAM 11.95 GB). At ce0b4128, parts one after another: 4,139 passed, sweep 488
  of 488 in 9.6 minutes with both sizes at once (18.0 before), 68.3 minutes whole.
- At 2cfa5609 (71.7 minutes, the first whole run with Defender folder exclusions for the checkouts and run folders):
  4,135 passed, 0 failed, 17 skipped, 0 ResourceWarnings; validation 15 of 15 met; sweep 457 of 457. The four
  suite parts at once (a measurement at the same commit): 28.9 minutes against 49.5, the same results, part 1 alone
  setting the time (25.0 minutes, its Dedup and Spaces parity tests slowed 25 to 40% by the others). The suite took
  49.5 minutes against c008732d's 59.0 (parts 2 to 5 16 to 25% shorter, part 1 8%: compute-bound by Dedup and Spaces
  parity); the commits differ slightly, so this indicates rather than proves the exclusions' gain. On ARM64 the same
  exclusions gave none (above).
- bsdtar (Ubuntu 24.04's libarchive-tools: bsdtar and libarchive 3.7.2), installed by the owner: the three tests it
  gates, in `tests/test_secreview_archives.py`, pass (36 passed, 0 skipped, at 8e5943f5); whole runs skip 39, not 42.
- Carving (`tests/test_carve.py`, CDEXP_NETWORK_TESTS=1, at 3200b643): 12 passed, all seven of NIST's graphic carving
  images read over HTTPS and graded as on macOS and Windows, with Ubuntu 24.04's PhotoRec 7.1 (`apt install
  testdisk`), older than macOS's 7.2 and Windows' 7.3-WIP.
- `cdexp reproduce` at 3200b643: two runs compared clean (29 probes, the 8 expected differences: elapsed times,
  times of writing, library versions), and every probe's output the same as macOS's (Python 3.13).

## Python and its libraries

Python 3.14 on macOS: the whole suite passed under Homebrew's CPython 3.14.9 at 8e563fe4 (2026-12-03, `tools/ci.py run
--skip sweep` in a 3.14 venv: 3,993 passed, 0 failed, 0 ResourceWarnings; validation's 15 reports as under 3.13), so
3.14 is covered on macOS and on Linux ARM64 alike.

| What | Why it matters | Status |
|---|---|---|
| Python 3.11's f-strings | 3.12 lets an f-string's expression hold a backslash or reuse its quote (PEP 701); 3.11 does not, so two such f-strings (`evtx.py`, `vmdk.py`) made every command opening an image fail on 3.11. Found on a work Mac on 2026-12-03 (bdcce92e; still in `stable-20261214`). `ast.parse(feature_version=(3, 11))` run on a newer Python does not catch them | handled: rewritten; `test_cli`'s guard parses every tracked file with the minimum Python when one is installed (python3.11 on the PATH, or uv's) |
| Python 3.11's argparse and values after options | before 3.12, an optional positional (a PATH, several PATHs, `zone`'s zone) is filled with nothing as soon as the DISK is read, so `cdexp evtx IMG --id 1 /a.evtx` left `/a.evtx` over as "unrecognized arguments" (only a single PATH was taken before) | handled: cdexp's parser (`cli._Parser`) gives the left-over values to those positionals, in order; a value with nowhere to go is still refused, as on 3.12 and later |
| Python 3.15 | not yet supported (`requires-python <3.15`): dissect.cstruct 4.7's parser builds an `re.Scanner` with capturing groups, which 3.15 refuses, so every structure it reads fails (fox-it/dissect.cstruct#149, fixed in its main branch by #146 in July 2026 but not released; #186 tracks 3.15); and `libfshfs-python` 20260922 and `zstandard` 0.25.0 have no 3.15 wheel (`--no-binary libfshfs-python,zstandard` builds them from their locked sources, hashes kept). Seen on macOS with Homebrew's 3.15.1 and 3.15.2 | open: recheck when dissect.cstruct releases the fix (TODO) |
| Python's `tarfile` from 3.13.6 and 3.12.12 | a header with a negative size ends the listing silently instead of looping; cdexp names it either way | handled (`archive/tar.py`) |
| Python 3.14's `io.DEFAULT_BUFFER_SIZE` (128 KiB, 8 KiB before) | dissect.util reads in blocks of it: one damaged EWF chunk then hid every file in its 128 KiB window, and dissect.evidence read past an image's last segment | handled: cdexp sets `DISSECT_STREAM_BUFFER_SIZE` to 8192 before dissect is imported, unless set (found on Linux ARM64, 3.14.6; the 7 failures pass there at ed477067, with the variable unset) |
| Btrfs Zstandard extents before Python 3.14 | dissect.btrfs decodes them only with 3.14's `compression.zstd` or `backports.zstd`, so on 3.13 such a file was not read | handled: cdexp decodes them through `zstdframe` (3.14's module, else `zstandard`), on every Python |
| ZFS dRAID's permutation maps | cdexp ships none (OpenZFS's, CDDL): they are read from the installed OpenZFS, so a dRAID pool reads only where one is (Linux: `libzpool.so*` or `zfs.ko`, its `.zst`, `.xz`, `.gz` read through; FreeBSD's `zfs.ko`; OpenZFS on OS X's `libzpool*.dylib` or kext). Windows has none as a rule: there a copy is named with `CDEXP_ZFS_DRAID_MAPS`, else a dRAID pool is refused by name | handled (`zfs/draid.py`, 2026-12-12): Ubuntu 24.04's OpenZFS 2.2.2 (ARM64) maps found in its stripped `libzpool.so.5` and in `zfs.ko`, all 254 regenerating to their checksums; on the ZGX (Linux ARM64, 219810ca) found unaided in the kernel's own `zfs.ko.zst`, OpenZFS 2.4.1, with no libzpool or zfsutils installed: the same 254 checking out, and the dRAID pool tests 8 passed against it. On Windows 11 ARM64 (f37c6103) with a copy named: Ubuntu's libzpool5linux 2.2.2 fetched from Ubuntu's archive, its SHA-256 matching the index and the Mac's copy, the dRAID tests 16 passed, 0 skipped, and doctor found the 254 maps. OpenZFS on OS X, FreeBSD and x64 builds not yet tried |
| Python 3.14's `compression.zstd` | its `ZstdError` derives from `Exception` alone, so a corrupt `.zst` escaped as it | handled: caught as a corrupt archive (found on Linux ARM64, 3.14.6; both failures pass there at ed477067) |
| `time.tzset` | not on Windows; zone-dependent behaviour is tested in a child process with `TZ` set (POSIX form, which Windows' C runtime also reads) | handled in tests |
| The `[apple]` extra (`lzfse`, `libfshfs-python`, `dissect.apfs`) | native wheels: check that each exists for every platform a release targets | open: check per release |
| `[zstd]`, `[gzip]` (`indexed_gzip`) | native wheels, as above | open: check per release |
| `cryptography` (a core dependency, Rust) | Windows on Arm wheels (`win_arm64`) start at 51.0.0; 50.0.2 had Windows x64 only, so installing from a lock that pinned it built from source there (Rust and OpenSSL) and failed. Found 2026-12-02 by the owner's Windows 11 ARM64 laptop installing 5097f99c; the locks pin 51.0.0 since | handled; check per release that every pinned native wheel has a `win_arm64` build |
| Windows on Arm and the extras | four locked packages have no `win_arm64` wheel (PyPI, 2026-12-02): `awscrt` 0.38.0 (`[aws]`, through `boto3[crt]`), `lzfse` 0.4.2.post1 (`[apple]`), `indexed-gzip` 1.10.3 (`[gzip]`) and `psycopg-binary` 3.3.9 (`[postgres]`). pip built them from source there, and `lzfse`'s build failed (setuptools found no ARM64 compiler, Visual Studio Build Tools 2026 installed), so `pip install --require-hashes -r requirements.lock` failed. Their requirements carry the marker `sys_platform != 'win32' or platform_machine != 'ARM64'`, so the locks skip them there, and `[aws]` and `[postgres]` install plain `boto3` and `psycopg` instead. What that leaves out there: credentials from `aws login` (the AWS CRT; profiles, SSO and the environment still work), LZFSE at the library's speed (DMGs and APFS files compressed with it are decoded in Python since 2026-12-03, `cdexp/lzfsepy.py`, about 200 times slower: 56 ms for 800 KB; before, such a DMG was refused), saved gzip seek points (a reopened large `.gz` is decompressed again), and a bundled libpq (Postgres hash sets need PostgreSQL's own libpq on the PATH: tried 2026-12-12 with an ARM64 libpq, passed, as the Postgres row below says). Checked by `uv pip install --dry-run --only-binary :all: --require-hashes --no-deps -r requirements.lock --python-platform aarch64-pc-windows-msvc`: the locks of 2026-12-02 install from wheels alone, the earlier one stopped at `awscrt`. Found by the owner's Windows 11 ARM64 laptop | handled; rerun that dry run per release, for `aarch64-pc-windows-msvc` and `x86_64-pc-windows-msvc` |
| uv's managed CPython on Windows on Arm (python-build-standalone) | its OpenSSL hashes about 3.8 times slower than python.org's ARM64 build (PBKDF2-SHA256, 1M iterations: 1.30 s against 0.34 s; SHA-256 1M times: 1.64 s against 0.59 s; CPython 3.13.18 with OpenSSL 3.5.10 against 3.13.17 with 3.5.9, measured on the owner's Windows 11 ARM64 laptop, 2026-12-02), seemingly built without the ARMv8 SHA instructions. Every LUKS and BitLocker unlock and every hash cdexp takes is that much slower: a LUKS1 qcow2's unlock took 35 s. Use python.org's ARM64 installer there (`uv venv --python C:\path\to\python.exe`) | open upstream; README says so |
| The `[postgres]` extra on Windows on Arm | `psycopg-binary` has no wheel there, so plain `psycopg` is installed, which needs PostgreSQL's libpq on the PATH. **Nobody ships an ARM64 libpq for Windows** (winget, Chocolatey and EDB have none, checked 2026-12-04), and an x64 one cannot load into ARM64 Python: it is built, with vcpkg (`vcpkg install libpq:arm64-windows-release` with a release triplet of dynamic libraries: libpq 18.4 and OpenSSL 3.5 from source, about 4 minutes). That needs Visual Studio Build Tools' ARM64 compiler component (`Microsoft.VisualStudio.Component.VC.Tools.ARM64`), whose installation is the one step that needs an administrator. `libpq.dll` and the two OpenSSL DLLs then go in one folder on the user's PATH; a program started before the PATH changed (Claude Code and so the MCP server) must be started again **from a new terminal**: one started again from a terminal that was open before keeps the old PATH. Without libpq, a hash set in Postgres says "need psycopg and libpq" rather than failing with an ImportError, and a URL holding a password is refused first | handled (`hashset_pg._connect`). With the built libpq, on the Windows ARM64 laptop (2026-12-04): `cdexp doctor` reports `ok postgres`, `tests/test_hashset_pg.py` 6 passed, a connection plain and over TLS 1.3, and NIST's NSRL modern set imported and used (the user guide, `hashset`) |
| Postgres hash sets on Windows x64 | the same as elsewhere: `test_hashset_pg.py` 6 passed, 0 skipped at 8e563fe4 (psycopg 3.3.9's binary wheel, CPython 3.13.14, PostgreSQL 16.16 from EDB's portable binaries; how in docs/testing.md), by the Windows x86 session | handled (no difference); on Windows 11 ARM64 too, with an ARM64 libpq on the PATH: `test_hashset_pg.py` 10 passed, 0 skipped at a7f8e7d0 (2026-12-12, the RTX session, its own test database) |
| Python's `tarfile` from 3.13.6 and 3.12.12 reading a GNU long name or pax header | `_safe_read` reads the record in pieces and joins them, so cdexp's cap on one read no longer met an oversized record (an 80 MiB long name took 168 MB on 3.13.18, on Windows and so likely everywhere). Such a record is refused at its header block, before its data, whatever the version | handled (`archive/tar._refuse_long_record`) |
| The `[yara]` extra (`yara-x`, Rust) | wheels for 1.21.0 (2026-09): macOS 14 and later (ARM64, x64), Windows x64, Linux glibc 2.28 and later (x64, ARM64); none for musl (Alpine) or older macOS, where pip would need a Rust toolchain to build it. Windows on Arm has wheels for 1.24.0, the locked version, and 1.25.0 (PyPI, 2026-12-02; the lock installed from wheels alone on Windows 11 ARM64 the same day), as do `[mail]`'s libpff-python 20261030 and `[zstd]`'s zstandard 0.25.0. Without it `cdexp yara` says what to install; the tests skip | open: check per release |

## External programs

| Program | Used for | Platforms |
|---|---|---|
| `az`, `aws`, `gcloud` | the cloud commands | the user installs and signs in. Used by cdexp's cloud commands on macOS ARM64 (the project's own Azure, AWS and GCP runs) and run on Windows 11 x64 and ARM64 (az and gcloud through their own Python, above). Linux ARM64 (Ubuntu 24.04, 2026-12-14): all three installed from their vendors' arm64 builds (`az` 2.94.1 from Microsoft's apt repository, `aws` 2.44.0, `gcloud` 595.0.0), `doctor` finding each; with no sign-in, `aws accounts` and `gcp projects` ran the real CLIs and ended in cdexp's own sign-in messages, and `azure tenants` listed tenants and subscriptions read-only through an existing `az login`. No snapshot read there. Elsewhere untested |
| bsdtar, 7-Zip | members in methods cdexp does not decode | see above |
| `hdiutil` | rebuilding test fixtures (the FAT images, `make-fat-images.sh`; the Apple images) | macOS only; the images are committed, so the tests that read them run everywhere |

## For per-platform releases

What a build for each platform must keep, from the rows above:

- **Windows**
  - Python 3.11 to 3.14, with a patched `tarfile` (3.13.6+ or 3.12.12+) preferred.
  - The `ctypes` calls to `advapi32`, `kernel32`, `bcrypt` and `DeviceIoControl` (`private.py`, `sparse.py`, `bulkhash.py`) must work in
    the packaged interpreter.
  - `%SystemRoot%\System32\tar.exe` is found by its full path, not the PATH.
  - On Windows on Arm, `cryptography` has wheels from 51.0.0 (the locks pin it since 2026-12-02); `awscrt`, `lzfse`,
    `indexed-gzip` and `psycopg-binary` have none, and the locks skip them there by marker (see above).
  - Run the Windows suite on the build before release: code under `sys.platform == "win32"` is never exercised on
    macOS or Linux.
  - A Start menu shortcut can run `CloudDiskExplorer` with no arguments, which opens the GUI.
- **macOS**
  - `F_PUNCHHOLE` (`fcntl` 99) on APFS.
  - The `[apple]` extra's wheels for both ARM64 and x64 if both are targeted.
- **All platforms:** the cache and configuration folders (`CDEXP_CACHE`, `CDEXP_CONFIG`) hold evidence and keys.
  Put them on a volume that can hold holes and access lists (APFS, ext4, XFS, NTFS), not FAT or exFAT.

## Reproducibility

`cdexp reproduce` (see [the CLI guide](user-guide/cli.md#reproduce)) hashes the output of fixed commands on the
test images, so runs on different machines can be compared. Measured on 2026-11-22 with build 5e736b3d:

| Runs compared | Result |
|---|---|
| macOS 27.2 (arm64, Python 3.13.2), run twice | identical except for the run's own fields: when each file was written or copied, and elapsed times |
| macOS, machine zone America/Los_Angeles against Asia/Tokyo (`TZ`) | the same: the examining machine's zone changes no output, FAT's local times included |
| macOS against Linux (Ubuntu 24.04 in Docker, aarch64, Python 3.12.3; a checkout with git, the Mac's library versions) | the same |
| macOS against Windows 11 (ARM64 VM, Python 3.13.2; the wheel built from that commit, `--fixtures`) | the same, plus one: `cp` prints the manifest's local path with `\` |
| macOS (arm64, Python 3.13.2) against Windows 11 ARM64 on real hardware (Python 3.13.17, python.org), build 5778dac8, 29 probes (2026-12-03) | every probe's standard output identical, the ten analysis and metadata probes included |

All 19 probes (listings, `stat`, `cat`, timelines, `grep`, FAT recovery, `fat-orphans`, `check-image`, and every
exported file with its name, size and hashes) gave byte-identical output on all three. The libraries differed
only in optional readers the probes do not use, and in `cryptography` on Windows (46.0.3, the newest with a
Windows ARM64 wheel, against 50.0.2), which the probes do not use either.

`tests/test_reproduce.py` repeats the two-zone comparison on every run of the suite, on whichever platform runs it.

## Tests

The suite runs on macOS and Windows; see [testing.md](testing.md#platform-notes) for what is skipped where.
`tests/portable.py` holds what the tests need to run the same checks everywhere:
- `symlink`: skips only where Windows refuses a link (no Developer Mode).
- `allocated`: `GetCompressedFileSizeW` on Windows, which has no `st_blocks`.
- `assert_private`: the mode, or the Windows access list.

A security or privacy check is not skipped on Windows when it can be written to run there.
