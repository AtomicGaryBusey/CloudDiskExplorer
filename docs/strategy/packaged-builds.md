# Packaged builds: a plan

A plan of 2026-12-04, being built since 2026-12-21; the owner's decisions are listed at the end.

**Built so far:** the unsigned macOS package (`tools/package.py macos --out DIR`, for the Mac's own processor; made on
arm64), the Linux archives (`tools/package.py linux --out DIR`, run on Linux; made for aarch64 and x86_64), and the
Windows package (`tools/package.py windows --out DIR`; "The Windows package", below), made on ARM64 and on x64;
only the ARM64 one was installed, in a virtual machine (2026-12-29). The macOS signing and notarization is written and has not been run. No package is published.
 It follows the platform-complexity analysis, whose Track 1 it fills in. Prices were looked up on 2026-12-04
from the sources listed; check them again before buying.

## What a packaged build is

One download per platform, made from a named stable build (docs/stable-builds.md), that installs cdexp with its own
Python and its own locked libraries. The user needs no Python, no venv, no pip and no reading about OpenSSL.

| Platform | Python inside | Package | Signed with |
|---|---|---|---|
| macOS (arm64; not x86_64: `cryptography` has no build for it since June 2026, docs/platforms.md) | python-build-standalone | a `.pkg` installing an app folder, with `cdexp` on the PATH | the owner's Apple Developer ID (Installer and Application), notarized and stapled |
| Windows x64 | python-build-standalone (its OpenSSL is the faster one on x64) | an MSI (WiX) or MSIX | see "Windows signing", below |
| Windows ARM64 | python-build-standalone, from the same release as the others (its OpenSSL is the slow one on ARM64: SHA-256 125 MB/s against 423 for python.org's, whose embeddable package for 3.13.18 was not there to download on 2026-12-23) | as x64 | as x64 |
| Linux (x86_64, aarch64) | python-build-standalone | a `.tar.gz` to unpack anywhere; a distribution package later if asked for | the release's SSH signature, as today |

Inside each: the interpreter; the wheels `requirements.lock` pins, installed from wheels only with their hashes
checked (`--only-binary :all: --require-hashes`), as the README's lock-file install does now; and the cdexp wheel of
the named build. The four extras with no Windows ARM64 build stay out of that package, and `cdexp doctor` says so.

**Not inside:** 7-Zip, unrar and PhotoRec. They come later, through the install wizard, from their publishers with the
user's consent (Track 1, step 4). Bundling them would make us responsible for patching programs that read hostile
archives.

## How it is built

1. A named stable build exists (tier 1 passed).
2. `tools/package.py PLATFORM` (a tool of its own, not a step of `tools/release.py` as first planned):
   - unpacks the pinned interpreter, whose SHA-256 is pinned in the repository like a lock file;
   - installs the locked wheels into it, then the release's cdexp wheel;
   - runs `cdexp doctor` and the black-box tests against the installed copy;
   - signs it and wraps it in the platform's package.
3. Each platform's package is built on that platform: the Mac for macOS, the Windows sessions for Windows (ARM64 on
   RTX, x64 on the x64 laptop), the ZGX for Linux. Each is a tier-1 or tier-2 machine already.
4. The packages go into the release folder, so `SHA256SUMS` and its signature cover them, and onto the release pages.

## Windows signing

Without a signature, SmartScreen warns about every download, and some organizations block unsigned programs. The
options, as of 2026-12-04:

| Option | Price | Notes |
|---|---|---|
| **Azure Artifact Signing** (formerly Trusted Signing), Basic | about $9.99 a month, 5,000 signatures included | Individual developers: USA and Canada only, with identity checked against a government ID; needs a pay-as-you-go Azure subscription (not free or trial). The key lives in Azure, so no hardware token. Builds SmartScreen reputation like any certificate ([Microsoft Learn](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options); [itwriting.com](https://www.itwriting.com/blog/12462-getting-started-with-azure-artifact-signing.html); [licenseseat.com](https://licenseseat.com/azure-trusted-signing)) |
| An OV code-signing certificate | about $129 to $530 a year, plus a hardware token or a cloud signing fee | Since June 2023 the key must be on hardware or in a cloud service. Reputation builds with downloads ([shattered.io](https://shattered.io/code-signing-certificate-azure-artifact-signing-vs-ssl-com-digicert-sectigo-2026/); [dawloom.com](https://dawloom.com/blog/code-signing-certificate-cost/)) |
| An EV certificate | about $349 a year and up, often with a token | It no longer skips SmartScreen's reputation check (Microsoft's 2024 change, per [shattered.io](https://shattered.io/code-signing-certificate-azure-artifact-signing-vs-ssl-com-digicert-sectigo-2026/)); vendor pages still claim it does, so this is disputed |

**Recommendation:** Azure Artifact Signing. It's the cheapest, needs no token, the owner already works in Azure, and
signing can run from each Windows machine with its own credentials.

**Set up since 2026-12-22**, by the owner, with a Public Trust certificate profile. The Windows ARM64 session signed
one small x64 test program, with the owner's approval: `signtool verify /pa /all /tw` passes, Windows calls the
signature valid, and it carries a timestamp. For the signing step in `tools/package.py`, which is written, has not
been run, and is off unless the owner gives its options:

- The certificates last three days, so every signature needs a timestamp (`/tr http://timestamp.acs.microsoft.com
  /td SHA256`), and a check must not pin a certificate's hash.
- The tools are SignTool (x64, 10.0.26100.0) and Microsoft's Artifact Signing Client Tools (1.0.0). Its plugin is x64
  only; it ran under emulation on ARM64, with the x64 .NET 9 runtime.
- Signing uses the owner's own Azure sign-in (`az login`). As on macOS, an agent signs only while the owner is present
  and has said so for that run.
- Not tried yet: signing an MSI or MSIX, signing ARM64 programs, and SmartScreen on a downloaded file.

## Attestation on GitHub

The owner asked for GitHub releases to carry an attestation or validation there. What GitHub offers, as of
2026-12-04 ([actions/attest](https://github.com/actions/attest);
[GitHub Docs](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds)):

- **GitHub artifact attestations** are made by a GitHub Actions workflow: the workflow's OIDC identity gets a
  short-lived Sigstore certificate. The docs describe no other way to make one.
- They are free on public repositories. **On a private repository they need GitHub Enterprise Cloud.** This
  repository was private when this was written (2026-12-04) and is public since 2026-12-21, so they are free here.
- A workflow can attest a file by its digest alone, but such an attestation shows only that the workflow vouched for
  that digest, not that it built the file.
- Users verify with `gh attestation verify FILE -R AtomicGaryBusey/CloudDiskExplorer`, offline too, from a downloaded
  bundle and trusted root.

So there are three routes, from cheapest:

1. **What already works, made visible on GitHub (no cost):** releases already carry `SHA256SUMS` signed with the
   release SSH key, and a signed tag. If that key's public half is added to the owner's GitHub account as a signing
   key, GitHub shows the tag as **Verified**. A user can check the files with `ssh-keygen -Y verify` (docs/releasing.md,
   "Checking a release yourself"). This is a validation on GitHub, but not an attestation.
2. **Attestations by rebuilding (needs a public repository, or GitHub Enterprise Cloud if it stays private):** a
   release-only workflow, started by hand like `ci.yml`. It rebuilds the wheel and sdist from the signed tag with
   the pinned build backend and compares them, byte for byte, with the signed release; our build is already
   reproducible (`release.py build` checks a wheel rebuilt from the sdist). Only if they match does it attest them.
   That gives real build provenance plus an independent reproduction. The platform packages (signed by Apple and
   Microsoft) would be attested by digest only: weaker, and said so.
3. **Sigstore signing from the Mac (cosign, keyless):** possible without GitHub Actions, but each signature is
   logged publicly in Sigstore's transparency log with the signer's identity (an email address). Not recommended
   while the repository is private.

**Recommendation:** route 1 now, at no cost. Route 2 when the repository becomes public, or if Enterprise Cloud is
wanted anyway. **It became public on 2026-12-21, so route 2 is open now**, and built the same
day: `.github/workflows/attest-release.yml`, to be run on each release's tag from 0.1.1. A rehearsal gave the same wheel
and sdist, byte for byte, on macOS (arm64, uv 0.13.5) and on Linux in containers (arm64 and x86_64,
Python 3.13). The workflow itself has not run yet: it needs a release tag that holds it.

## macOS signing: what exists on the Mac (looked at 2026-12-04)

| Needed | State |
|---|---|
| A paid Apple Developer account | The owner has one |
| A Developer ID Application identity, which signs the programs inside the package | In the login keychain (`security find-identity -v` lists it) |
| A Developer ID Installer identity, which signs the `.pkg` itself | **There since 2026-12-22**, in the owner's login keychain (expires 2028-01-21). Made on the developer site: Xcode refused it to the Account Holder of an individual membership, whom it showed as Admin |
| A stored notarization credential | A `notarytool` keychain profile exists from the owner's other project. Its name is not written here; the release step takes it as an option |
| The hardened runtime and a secure timestamp on every Mach-O file | In `tools/package.py`, not run yet: `codesign --options runtime --timestamp`, with no exceptions to the runtime (cdexp loads only the package's libraries and the system's) |

The owner runs a signed build in a terminal, with the two certificates' hashes from `security find-identity -v`:

```sh
python tools/package.py macos --out DIR --release FOLDER --sign HASH --sign-installer HASH --notary-profile NAME
```

The folder is a signed release's: it is verified in full (as `tools/release.py verify` does), the checkout must be its
commit with nothing changed, and its wheel is the one packaged, so nothing built on the spot gets the owner's name. The
command shows that commit, the wheel's SHA-256 and the certificates' names, and asks for the version to be typed before it signs anything; with no terminal to ask
on (a script, an agent's shell, a scheduled job) it stops. Then, stopping at the first failure:

1. Build the app folder from the pinned Python and the locked wheels, and check it, as for an unsigned package.
2. Sign every Mach-O file inside it, innermost first, with the Application identity, and run every check again on the signed programs.
3. Build the `.pkg` (`pkgbuild`, `productbuild`) and sign it with the Installer identity.
4. Submit it to Apple's notary service, wait for the answer, and staple the ticket. If Apple refuses it, its
   log is shown and no package is left behind.
5. Check it as a user's Mac will: `spctl --assess --type install` and `pkgutil --check-signature`.

Step 1 and an unsigned `.pkg` for testing can be built before the certificate exists, and `tools/package.py` does it:

- **What it installs:** `/opt/clouddiskexplorer` (the Python, the libraries, cdexp, two launchers) and one line in
  `/etc/paths.d/clouddiskexplorer`, which puts the launchers on the PATH of new terminal windows. Not `/usr/local`,
  whose folders Homebrew owns on Intel Macs. The package runs no script. On arm64 it is 75 MB, 193 MB installed.
- **What is pinned:** the Python by SHA-256 (`release/interpreters.json`; its build is attested by its publisher), the
  libraries by `requirements.lock`'s hashes, wheels only. pip and Tk are taken out.
- **Licence texts:** cdexp's is `LICENSE`, each library's is beside it, and `licenses` holds those of the parts that bring
  none: yara-x, and on Windows uv, whose launchers the package uses. `release/licences.json` lists them with their source
  and SHA-256. The build stops where the locked yara-x, or the uv that builds a Windows package, is another version than the
  text's: take the text from the new version's tag then, and bring the list up to date.
- **Line ends:** `.gitattributes` has every file checked out as it is stored, as Git for Windows' own settings turn LF into
  CRLF. The build stops where a file has other line ends than in the commit, as in a checkout made before 2026-12-30.
- **What it runs with:** Python's isolated mode (`-I`), so a user's own Python settings and packages don't load into
  it.
- **What the tool checks before it wraps the folder:** cdexp's version and commit, that cdexp loads from the package
  even beside another copy, `cdexp doctor`, the black-box tests against the packaged program, that no file holds a path
  of the build machine, that no link leads out, and that running cdexp changed none of its files.
- **The oldest macOS:** 14.0, which one library (yara-x) needs; the tool reads every program and library in the
  package and stops if one needs a later version.
- **Installed on clean Macs** (2026-12-21, commit fa16e769; GitHub's macOS 15 and 26 machines, Apple silicon;
  `.github/workflows/packages.yml`, started by hand): over an older version, whose extra file was removed; found and run
  by a new terminal; its files root's and closed to others; system folders' owners and modes unchanged; removed by the
  steps below. The same run built and unpacked the Linux archives on Ubuntu, x86_64 and ARM64.
- **Not checked yet:** macOS 14 (GitHub offers no such machine any more; the tool's check of each file is all that
  supports it), and a download opened in Finder, which needs the signed and notarized package.

To remove an installed copy: `sudo rm -r /opt/clouddiskexplorer /etc/paths.d/clouddiskexplorer` and `sudo pkgutil
--forget com.clouddiskexplorer.cdexp`. A user's saved disks and cache stay in their own folders.

## OpenSSL's configuration

OpenSSL, in Python and in the cryptography library, loads providers and engines (code) that a configuration file names.
In every packaged build the launchers take out `OPENSSL_CONF`, `OPENSSL_CONF_INCLUDE`, `OPENSSL_MODULES` and
`OPENSSL_ENGINES`, for cdexp and for the programs it starts (az, aws, gcloud). `CDEXP_KEEP_OPENSSL_CONF=1` leaves them, for a
place whose proxy or FIPS rules need them; cdexp then runs that code too. `SSL_CERT_FILE` and `SSL_CERT_DIR` load no code
and always work. The computer's own `openssl.cnf`, in the folder OpenSSL was built to look in, is still read.

A provider or engine named there without a path is looked for in a folder built into OpenSSL. In the Windows package's Python that
folder has no drive letter (`\arm64\lib\ossl-modules`), so it would be on the current drive, where another user or the
evidence may have put one. cdexp's own processes there look in the package's `python\DLLs` instead, unless
`OPENSSL_MODULES` or `OPENSSL_ENGINES` is set and kept; the programs cdexp starts are not told of it. The cryptography
library's folder is under `C:\Program Files`, and it takes no engines. One limit: `python.exe` started by hand without cdexp looks on the current drive. A copy
installed with pip or run from the source changes none of this.

## The Linux archive

`tools/package.py linux --out DIR`, on Linux, makes `clouddiskexplorer-VERSION-linux-ARCH.tar.gz`: one folder that
runs from wherever it is unpacked (`tar xzf FILE`, then `FOLDER/bin/cdexp`). It holds the same things as the macOS
package, checked in the same ways, and the same folder always makes the same bytes. It holds no note of where or when
it was built. The files that the macOS package installs hold none either, and two builds install the same bytes, but its
wrapper, which Apple's tools make, holds the time of the build and the account name of who built it. On aarch64 it is 84 MB, 242 MB unpacked.

- **The oldest system:** glibc 2.28 (Ubuntu 18.10, Debian 10, RHEL and AlmaLinux 8). The libraries are asked for by
  that baseline (`manylinux_2_28`): left to itself, the installer took the builds for the machine that made the
  archive (Debian 12), and that archive failed on Ubuntu 20.04, Debian 11 and AlmaLinux 8. The one built with the
  baseline ran on all three and on Fedora 45 (2026-12-21, containers on aarch64: `--version`, `doctor`, listing a zip);
  the x86_64 one, 89 MB, built and run under emulation, ran on Ubuntu 20.04 and AlmaLinux 8.
- **Not for musl** (Alpine): the interpreter is built for glibc.
- **Its signature** is the release's: `SHA256SUMS` lists it, and the release key signs that list.

## The Windows package

`tools/package.py windows --out DIR`, on Windows and for the processor its own Python is built for, makes
`CloudDiskExplorer-VERSION-windows-ARCH-unsigned.msi`.

**Why an MSI and not an MSIX** (compared 2026-12-23):

| | MSI | MSIX |
|---|---|---|
| Unsigned, for testing | installs | only with a special publisher name and an administrator's PowerShell |
| Needed to build | nothing but Windows (msi.dll, makecab.exe): `tools/msi.py`; WiX would do it too, and is one more tool to pin | makeappx, from the Windows SDK |
| Administrator | none for one user | none, once its signature is trusted |
| cdexp's configuration and cache | the user's own folders, shared with any other cdexp | writes to AppData can be redirected to the package's private copy, which goes with the package when it is removed: saved disks and keys with it |
| PATH | the package's folder, added and taken out by Windows Installer | an "app execution alias" for each command |
| Upgrade | a new version replaces the old one in one transaction | the same, and only from the same publisher name |
| A certificate that changes every three days | no matter: a package is not tied to the certificate of the one before | no matter while the certificate's subject stays the same: it must equal the publisher name in the package, and a change makes it another program |

- **What it installs:** `%LOCALAPPDATA%\Programs\CloudDiskExplorer` (the Python, the libraries, cdexp, two launchers),
  and its `bin` folder at the end of that user's PATH, for new terminal windows. For one user, with no administrator.
  It runs no script or program, and adds no service, shortcut or registry value besides Windows Installer's own
  records. An unsigned package is listed in Settings > Apps as an unsigned test build, whatever its file is named.
- **What its folder does not promise:** any program its user runs can change it with no question asked, unlike the macOS
  package's, which is root's. The signature speaks for the `.msi` and for each program when it was signed, not for the
  Python files in an installed copy; cdexp does not check them. For work that must show which code ran, keep the `.msi`
  and its SHA-256, and install it anew from that.
- **Which cdexp runs:** the folder comes last on the PATH, so another cdexp (pip's, say) that is on it already is found
  first. `where cdexp` lists them in order.
- **Upgrades:** a new version removes the old one first and puts it back if it fails. An older version is refused
  over a newer one: remove that first. Windows Installer compares three numbers only, so 0.1.1.dev0 and 0.1.1 replace each other, an
  unsigned build a signed one too, without a question. **Close
  cdexp before upgrading or removing it:** Windows Installer is told never to stop a running one, and replaces the files that are
  not held open (its Python code) under it at once, so a running cdexp may fail or mix two versions; the programs and
  libraries it holds open are replaced at the next restart of the computer.
- **Its commands are programs, not batch files:** cmd.exe expands a `%NAME%` inside a batch file's arguments, and so
  would change an evidence path that holds one. They are the launchers uv makes for any installed command, pointed at
  the package's Python by its place beside them.
- **What it runs with:** a `python313._pth` file, Python's own list of the only folders it loads from: no folder a
  Python variable, the registry or the user's own packages name, nor the current one. Python still reads its other
  variables (`PYTHONPYCACHEPREFIX` would make it run compiled files from elsewhere), so the launchers start cdexp again
  without any `PYTHON*` variable when one is set. Python's own library is one zip, compiled: Python loads some of it before the launcher's own
  code runs, and never takes a zip's modules from elsewhere. One limit: `python.exe` started by hand has no such guard.
- **What the tool checks:** what it checks on macOS and Linux, and that every library a running cdexp has loaded is
  the package's or Windows'. cdexp and the black-box tests run with another compiled file planted, where
  `PYTHONPYCACHEPREFIX` leads, for every module of the package that is a file. Also that every program is built for the package's processor, and that the finished package
  unpacks to the folder it was made from.
- **The same bytes each time:** the same wheel, interpreter, lock, uv and Windows make the same `.msi`.
- **Installing it:** `tools/package_install_check_windows.py FILE.msi` says what an install changes; with
  `--install "Cloud Disk Explorer"`, the name typed in full, it installs a made-up older version, the package over
  it, uses it, removes it, and looks for anything left.
- **Slow hashing on ARM64:** its Python hashes SHA-256 at about 125 MB/s, a third of python.org's, and
  `cdexp doctor` warns of it. The hashes of disks, files and exports are Windows' own instead (below, Hashing on Windows ARM64).
- **What a signed one vouches for:** the pinned Python's files come unsigned, so they and the libraries would carry the
  owner's signature too: 93 programs and libraries of 94 on ARM64.
- **For x64:** built on Windows 11 x64 (2026-12-30, twice, with the same bytes; 160 tests of the package passed), and installed there by a silent install (below).
- **The same bytes from two builders:** not yet. The length of the build folder's path shows in the two launchers, as a run of zeros
  (`tools/package.py`, `set_launcher`), so that two computers give the same package only where those paths are of one length. Found 2026-12-30: 2 of 6,220 files.
- **Not done yet:** the signing, and SmartScreen on a downloaded file.

To remove an installed copy: Settings > Apps > Installed apps > Cloud Disk Explorer > Uninstall. A user's saved disks
and cache stay in their own folders.

## Hashing on Windows ARM64

Decided by the owner on 2026-12-24: way A below, Windows' own, and built (`cdexp/bulkhash.py`). The pinned Python's OpenSSL was
compiled without optimization (its own build line has no `/O2`), so everything cdexp does with `hashlib` is slow in the ARM64 package. Measured on one ARM64 laptop, 2026-12-23: MB/s (10^6 bytes), the best of three
runs over 300 MiB in memory, one thread. "-" was not measured.

| | SHA-256 | SHA-1 | MD5 | SHA-512 |
|---|---|---|---|---|
| The package's Python, `hashlib` (what cdexp uses) | 122 | 216 | 153 | 259 |
| The same Python's built-in modules (`_sha2`, `_sha1`, `_md5`) | 402 | 400 | 529 | - |
| python.org's 3.13.17, `hashlib` | 413 | 599 | 522 | 687 |
| The cryptography library (in the package) | 395 | 589 | 595 | 709 |
| pycryptodome (in the package, for another library) | 1,761 | 568 | - | - |
| Windows' own (CNG, `bcrypt.dll`) | 1,838 | 585 | 516 | 691 |

SHA-256 of 1 TB, calculated from these: 2.3 hours with the package's Python, 40 minutes with python.org's, 9 minutes with
Windows' own; reading the disk comes on top.

Unlocking a volume by its password (PBKDF2) is slow for the same reason. PBKDF2-SHA256 with 300,000 rounds, the same machine and day, two runs
each: 0.6 s with the package's Python, 0.15 s with python.org's and with the cryptography library, 0.07 s with Windows' own,
0.03 s with pycryptodome. All gave the same key.

**What was built:**

- **Where:** the hashes of whole disks, files, exports, manifests and image chunks. Hashes of small data in memory stay with
  `hashlib`: under about 4 KiB the call into Windows costs more than it saves.
- **When:** on a native Windows ARM64 Python only, for each algorithm that Windows computes at least 1.5 times as fast as that
  Python. The two are compared once per algorithm and process, on the same 256 KiB, and must agree. With uv's Python that is all five
  algorithms, with python.org's SHA-256 alone.
- **On an error:** before a hash begins, `hashlib` takes over and `cdexp doctor` warns. In the middle, the error is raised and that
  hash gives no digest.
- **Both ways:** `CDEXP_HASHLIB=1` uses `hashlib` throughout.

Measured on the same laptop, 2026-12-24, MB/s (10^6 bytes), the best of three over 64 MiB of random data:

| | SHA-256 | SHA-1 | MD5 | SHA-384 | SHA-512 |
|---|---|---|---|---|---|
| uv's Python 3.13.18 (the package's kind), `hashlib` | 120 | 208 | 154 | 255 | 259 |
| python.org's 3.13.17, `hashlib` | 426 | 630 | 534 | 698 | 704 |
| Windows' own, through `cdexp/bulkhash.py` | 1,885 | 608 | 507 | 724 | 744 |

Through a real command, `cdexp cp` of a 300 MiB file out of a local tar (MD5, SHA-1, SHA-256 and SHA-384 of it, starting included; the
middle of three runs): 9.3 s with uv's `hashlib` and 3.4 s with Windows' own; 3.9 s and 3.4 s on python.org's Python. The other three hashes are
now most of the time: SHA-256 alone gains far more than a command that takes all four.

The ways that were weighed:

- **A. Windows' own (CNG)** for the hashes of whole disks and files, through `ctypes`: the fastest, nothing added to the
  package. A piece of code of cdexp's own, for Windows alone, to be checked against `hashlib`. The one recommended.
- **B. pycryptodome** for SHA-256: nearly as fast. It is in the package only because another library needs it, so
  cdexp would have to name it as its own dependency.
- **C. Python's built-in modules:** three times as fast as now, nothing added. They are private to Python and may change.
- **D. Another Python:** python.org's own ARM64 build, in a form it offers for the pinned version. As fast as an ordinary install.
- **E. Ask python-build-standalone to compile it with `/O2`:** the cause removed, for all its users; when is up to them.

## Trying the install on a throwaway machine

**Done on ARM64 on 2026-12-29,** with the owner's agreement: a Windows 11 virtual machine (Parallels on a Mac), an ordinary session of its user with no
administrator's rights, the unsigned package of c7799f06, built there. `tools/package_install_check_windows.py` installed a made-up older version
and the package over it, ran cdexp from a new terminal's PATH, was refused the older version, removed the package, and found nothing left. One thing
differs after a removal: Windows Installer leaves out a `;` that ended the user's PATH, which names no folder. Not tried: a
signed one, SmartScreen on a downloaded file, and the last point of this list.

**Done on x64 on 2026-12-30:** a Windows 11 Enterprise 25H2 virtual machine in Azure, an ordinary interactive session with no administrator's rights, the
unsigned package of bca62ed9, built there. The same script passed. A second install, with `msiexec /qn`, gave 6,220 files; cdexp ran from a new terminal,
a file exported from a test image had the right SHA-256, the GUI started, and after the removal nothing of cdexp was left in the files or the
registry. Windows Installer does not start for a session that is signed on as a batch job (error 1601): use an interactive one. Defender found nothing, with
signatures of 2025-09-17, which says little. Not tried: a double-click, the page in Settings, and SmartScreen's window, which a silent install never shows.

What a throwaway machine needs, from Microsoft's documentation (read 2026-12-23):

- **Which Windows:** Windows 11 on ARM64 for the ARM64 package. It runs as a virtual machine only on an ARM64
  computer: Hyper-V on x64 cannot run it. The x64 package needs an x64 machine or virtual machine of its own.
- **Windows Sandbox, the smallest:** Windows 11 22H2 or later on the computer itself, Pro, Enterprise or Education; 4 GB of
  memory (8 recommended), two cores, 1 GB of free disk. It uses the computer's own Windows files, so no Windows is downloaded.
  Closing it throws everything away. An administrator turns it on, once, with a restart. Its network is on unless its
  configuration file turns it off, and the test needs none. It has one user, who is an administrator: it does not show an
  install by an ordinary user.
- **A Hyper-V virtual machine, the fuller test:** a host with Windows Pro or Enterprise; for the guest generation 2, 4 GB of memory, two
  processors, a disk of 64 GB or more, Secure Boot and a virtual TPM. Its download is the Windows 11 Arm64 ISO from Microsoft's
  own page, of a size the documentation does not give (read it there first). It can have an ordinary user, be
  restarted and be set back to a checkpoint.
- **Nested virtualization:** needed only if either of these runs inside another virtual machine.
- **The laptop these builds were made on** (Windows 11 Pro, ARM64, 40 GB of memory, 156 GB free): Hyper-V is on already; Windows Sandbox is off.
- **What goes into it:** the `.msi` (46 MB) and a checkout's `tools` and `tests/fixtures`. The check is run by a Python that is not
  the package's: the pinned ARM64 archive (21 MB, already on this laptop) unpacked, or python.org's.
- **What to try besides the script:** a user with no PATH of their own, a very long PATH, one with `%NAME%` entries (each must come
  back unchanged after the removal), and an upgrade while cdexp runs.

## Order and effort

1. Route 1 (GitHub "Verified" tags): minutes, once the owner adds the key.
2. The macOS package: signing exists; the work is the build step and notarization. The first, since the Mac is
   where it can be built and checked end to end.
3. The Windows packages. Built and installed, unsigned (above): next is the signing.
4. The Linux archive.
5. The install wizard for third-party tools (Track 1, step 4), on top of the packages and `cdexp doctor`.

## The owner's decisions (2026-12-04)

- **Windows signing:** Azure Artifact Signing. Set up since 2026-12-22 (see "Windows signing").
- **Attestation:** route 1 now, verified tags with the release key; real attestations are revisited if the repository
  becomes public. The owner adds `release/release-key.pub` to their GitHub account as a *signing* key (Settings >
  SSH and GPG keys > New SSH key > Key type "Signing Key"; fingerprint
  `SHA256:Wdw9PQcnFniw/nfIN73US0pE2BzCv8lWhr6ef0jxqtU`), as docs/releasing.md describes.
- **macOS:** a `.pkg` installer, signed and notarized with the owner's Developer ID.
  - **The Installer certificate:** a Developer ID Installer certificate (the answer of 2026-12-04), which a
    `.pkg` is signed with. It is in the owner's login keychain since 2026-12-22.
  - **Who runs the signing:** the owner, with the agent watching. An agent runs `codesign`, `productsign` or
    `notarytool` only while the owner is present and has said so for that run: never on its own, and never from a
    scheduled check-in.
- **Linux:** a `.tar.gz`.
