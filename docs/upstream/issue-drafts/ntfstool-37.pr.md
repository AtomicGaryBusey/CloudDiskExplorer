Fixes #37.

`usn.analyze` compiled each `filename` rule with `RE2(pattern)`, which is case-sensitive, and matched it with `RE2::FullMatch` on the file name. NTFS names are case-insensitive, and Windows writes a program's Prefetch file in upper case, so the default rule `mimikatz\.exe(-([A-F0-9]{8}).pf)?` could not match `MIMIKATZ.EXE-1A2B3C4D.pf`.

`USNRule` now compiles `filename` rules with `RE2::Options` and `set_case_sensitive(false)`. A rule that needs case can turn it back on with RE2's `(?-i)`. The README's rules section says so.

**Tested:**
- The 15 `filename` patterns in `Rules/default.json` were compiled both ways with RE2 (Homebrew's 2025-11-05 build, the same `RE2::Options` API) and matched against names in the case Windows writes.
  - Case-sensitively, the mimikatz, procdump, lsass and ccleaner rules missed `MIMIKATZ.EXE-1A2B3C4D.pf`, `PROCDUMP.EXE-0F1E2D3C.pf`, `LSASS.DMP` and `CCLEANER.EXE-AB12CD34.pf`. The executable rule `(.*)\.(exe|dll|sys|vb?|ps1|bat|scr|com)` missed `MIMIKATZ.EXE`.
  - Case-insensitively, all of them match.
  - `(?-i)mimikatz\.exe` with the new options matches `mimikatz.exe` and not `MIMIKATZ.EXE`.
- On a Windows 11 machine (build 26200), 550 of the 551 files in `C:\Windows\Prefetch` are named in upper case before a lower-case `.pf` (for example `NOTEPAD.EXE-03E7F1A2.pf`); the other starts with `Op-`. So the default rules, written in lower case, could not match those names before.
- I could not build ntfstool itself here (macOS); the change is three lines around the `RE2` constructor, and this pull request's Windows CI build covers it.
