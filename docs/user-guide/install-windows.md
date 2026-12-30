# Install on Windows

cdexp supports Windows 11, x64 and ARM64. The test suite, the GUI and the Model Context Protocol (MCP) server run there.
[docs/platforms.md](../platforms.md) shows the differences, and what cdexp does about each one.

- **Install [NanaZip](https://github.com/M2Team/NanaZip) first:** use `winget install M2Team.NanaZip`, or the Microsoft
  Store. NanaZip is the 7-Zip to install on Windows. It puts `7z` on the PATH by itself, and it has a native ARM64 build.
  cdexp uses `7z` for the archive members that it cannot decode itself. The usual 7-Zip installs to
  `C:\Program Files\7-Zip` and does not add itself to the PATH. Thus, cdexp does not find it there.
- **Get the tools:** use `winget install --id Git.Git` and `winget install --id astral-sh.uv`. `uv` has a native ARM64
  build. As an alternative, use `python -m venv` and `pip` from Python. Then `uv` is not necessary.
- **Type the full path of the commands:** they are in `.venv\Scripts` (`.venv\Scripts\cdexp.exe`). On many computers, the
  default execution policy of PowerShell does not let `.venv\Scripts\Activate.ps1` run. You can change that policy with
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. That is your decision.
- **Developer Mode is not necessary.** Without it, Windows does not let cdexp make symbolic links. The test suite then uses
  a junction as the linked folder, and does not do the tests for which a linked file is necessary. The number of these
  tests is different for each version of the suite, and each one shows the cause.
- **Run cdexp from PowerShell or cmd:** Git Bash changes some arguments, for example `/`, into a Windows path. Thus,
  `cdexp ls DISK /` shows "not found" there. If you must use Git Bash, set `MSYS_NO_PATHCONV=1`, or write the path with `//`
  at its start.
- **Long paths** are possible with the LongPathsEnabled setting of Windows off (the default) or on. We did tests with the
  two. cdexp opens paths of 240 UTF-16 units or more in their extended form (an emoji is two units). For a cache or configuration
  folder, it does this from 120 units.
- **Keep the cache, the configuration and case folders on NTFS.** FAT and exFAT keep no access lists. Thus, cdexp does
  not save private data there, and all users of the computer can read an export there.
- **Optional, for `cdexp carve`:** `winget install CGSecurity.TestDisk` puts `photorec_win` on the PATH, where cdexp finds
  it. As an alternative, give its path with `--photorec`.
- **Optional, for RAR 7 compression:** get "UnRAR for Windows" from RARLAB (`unrarw64.exe` from rarlab.com, a
  file that unpacks itself). Unpack it to a folder on the PATH. There is no winget package. The installer of WinRAR is not
  necessary.
- **The MCP server** (CloudDiskExplorer-MCP, a different repository) runs on Windows, x64 and ARM64.
  Its README tells you which version of cdexp is necessary.

## Windows 11 on ARM64

These points are applicable only to this platform:

- **Do not use `uv venv` without `--python`:** it gives you the CPython that `uv` supplies, which is slower here (see the next point).
- **Python:** use the ARM64 build from python.org, and not the CPython of `uv`.
  `winget install --id Python.Python.3.13 --architecture arm64` installs it to
  `%LOCALAPPDATA%\Programs\Python\Python313-arm64\python.exe`. Then use `uv venv --python` with that path, or run that
  program with `-m venv .venv`.
  The build of `uv` calculates hashes about 3.4 to 3.8 times slower. Thus, each hash is slower, and it is slower to unlock a
  volume.
- **Extras:** four optional packages have no Windows ARM64 wheel. Because of the lock files and the markers of
  the extras, `uv pip install -e ".[aws,apple]"` installs only the other packages, and does not compile one:
  - `awscrt` gives credentials from `aws login`. Without it, you can use profiles, single sign-on (SSO) and the environment.
  - `lzfse` decodes LZFSE. Without it, LZFSE-compressed DMGs and APFS files are decoded in Python, about 200 times slower.
  - `indexed-gzip` gives saved gzip seek points.
  - `psycopg-binary` supplies a libpq. Without it, a libpq on the PATH is necessary for Postgres hash sets.
- **Programs that have x64 builds only:** PhotoRec and TestDisk, and unrar from RARLAB. They run with the x64 emulation of Windows.
- **NanaZip** is native ARM64.

## Windows 11 on x64

Each extra has an x64
wheel. Thus, you can use the commands above without a change. PhotoRec and TestDisk and unrar run without emulation.

- **Python:** here the CPython of `uv` is the better build, the opposite of ARM64. The x64 3.13 from python.org has
  OpenSSL 3.0. It reads a file of certificate authorities (CA) more slowly, and it
  calculates hashes about 25% slower.
