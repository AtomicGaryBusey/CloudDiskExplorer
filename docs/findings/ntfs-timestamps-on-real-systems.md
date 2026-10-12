# Finding: NTFS timestamp forgery signals on real Windows Server volumes

**Status:** Cloud Disk Explorer shows all eight NTFS times at full precision, their pattern and
their precision, and offers `find --with truncated-times` as a triage filter. None of these signals
is a verdict: on clean volumes each one fires hundreds or thousands of times.

**Source:** Michael Galhuber and Robert Luh, *Time for Truth: Forensic Analysis of NTFS
Timestamps*, ARES 2021, <https://doi.org/10.1145/3465481.3470016>, and its supplementary tables
and scripts.

## What the paper establishes

NTFS keeps four times in `$STANDARD_INFORMATION` (`$SI`) and four in each `$FILE_NAME` (`$FN`):
Modified, Accessed, Changed (MFT entry) and Born. The paper ran every common file operation on
Windows 10 2004 (create, open, modify, rename, copy, move, delete, through PowerShell, Explorer,
Notepad, Office, Paint and the PDF printer) and recorded the resulting pattern of the eight times,
for example `$FN.A = $FN.B = $FN.C = $FN.M = $SI.B < $SI.M = $SI.C < $SI.A`. Its Table 3 lists the
patterns that normal operations leave. Points that matter for an examiner:

- **A copy keeps the source's `$SI` modified and changed times**, and sets `$SI.B` and all `$FN`
  times to the copy time. So "modified before created" is normal for a copied file. (SANS' reference
  says `$SI.C` is set to the copy time; the paper could not confirm that on Windows 10.)
- **A move to another volume** sets all `$FN` times and `$SI.A` to the move time and keeps the other
  `$SI` times, so `$SI` earlier than `$FN` is normal there too. A move within a volume sets `$SI.C`
  to the move time and copies the `$SI` times into `$FN`.
- **A rename** copies the `$SI` times into `$FN`, except that `$FN.A` gets the old `$SI.C`.
- **Applications leave their own patterns**: Office, Paint and the PDF printer each create files
  through temporary files and renames, so the pattern can even hint at the application.
- **Last access** is not reliable: `NtfsDisableLastAccessUpdate` is on by default, yet several
  applications still change `$SI.A`.
- **Forgery tools**: tools built on `SetFileTime` (NewFileTime, SKTimeStamp, BulkFileChanger, XTST)
  can change only `$SI` B, M and A, and usually write whole seconds or whole milliseconds. Tools on
  `NtSetInformationFile` (nTimestomp) also set `$SI.C` with full precision. Only SetMace, which
  writes the MFT directly, changes `$FN`; it needs a driver or an unmounted volume. The paper
  estimates the chance that a genuine time is a whole second at 0.00001%, and a whole millisecond
  at 0.01%.

## What clean Azure Windows Server volumes show

We measured the paper's signals on the system volumes of three clean Azure VMs (marketplace images,
lightly used): Windows Server 2016, 2019 and 2022. Counts are of in-use MFT records.

| Signal | Server 2016 | Server 2019 | Server 2022 |
|---|---|---|---|
| Records | 114,754 | 123,777 | 116,987 |
| `$SI.M` at a whole second | 4,709 (4.1%) | 7,671 (6.2%) | 8,401 (7.2%) |
| `$SI.B` at a whole second | 676 (0.59%) | 212 (0.17%) | 879 (0.75%) |
| `$SI.B` earlier than `$FN.B` | 96.8% | 94.8% | 93.5% |
| `$SI.M` earlier than `$SI.B` (modified before created) | 42.8% | 23.4% | 27.8% |
| `$SI` (B, M) identical to another record's, to 100 ns | 66.1% | 73.3% | 75.5% |
| The 8.3 name's `$FN` times differ from the long name's | 4,078 (3.6%) | 570 (0.46%) | 1,231 (1.1%) |
| `find --with truncated-times` | 212 | 216 | 134 |
| Of those, under `/WindowsAzure` | 198 | 197 | 125 |

So on real systems:

- **Whole-second times are common.** Package formats store coarse times (ZIP and CAB, which MSI
  packages use, keep DOS times with 2-second precision), and the extractors set them with `SetFileTime`, the
  same call the forgery tools use. The paper's false-positive estimate assumes times are random; they
  are not. The Azure guest agent's packages alone account for most whole-second files.
- **`$SI` earlier than `$FN` is the norm** (copies, moves, installers), not a sign of tampering.
- **Identical times across files are the norm** for installed software (servicing stamps many files
  at once), so "cloned" timestamps are only suspicious for a file that should be unique.
- **The paper says all `$FN` attributes of a record hold the same times; on real volumes they
  often don't.** The 8.3 name's `$FN` copy keeps older times than the long name's in 0.5-3.6% of
  records (directories such as `Program Files` among them). A mismatch is therefore not evidence of
  a raw-disk tool like SetMace.
- `truncated-times` (`$SI` B, M and A at whole seconds or milliseconds, `$SI.C` not: what
  `SetFileTime`-based tools leave) is a useful filter once `/WindowsAzure` is excluded: what is left
  on a clean volume is a handful of WinSxS and package files.

## What Cloud Disk Explorer shows

- `stat` and the GUI Properties pane show all eight times to 100 ns, mark whole seconds and whole
  milliseconds, and print the pattern in the paper's notation (`≅` for less than 2 ms apart), so it
  can be compared with Table 3. When the 8.3 name's `$FN` times differ, they are shown too.
- `timeline` writes a second bodyfile line per NTFS entry with all four `$FN` times.
- `find '*' --with truncated-times` lists the `SetFileTime`-shaped entries.
- The GUI's timestomping warning (a whole-second `$SI` time more than a second earlier than its `$FN`
  twin) fires on about 200-700 entries of a clean volume, mostly the same package files; it says
  "check", not "forged".

`tests/fixtures/make-ntfs-meta.sh` plants `/stomped.txt` the way `SetFileTime` tools leave a file
(created, modified and accessed at a whole second in 2010; changed is set by the system). Note
that ntfs-3g, unlike the Windows API, also rewrites the `$FN` times; `tests/test_ntfs_meta.py`
checks the pattern, the precision marks, the filter and the timeline.

## Not covered

- Comparing `$FN` times with the copies in the parent directory's `$I30` index entries, and with
  `$LogFile` and `$UsnJrnl` records (the cross-checks that expose direct MFT writes such as SetMace)
  is not automated. `collect` exports `$LogFile`, `$UsnJrnl:$J` and the `$I30` attributes
  (`cat 'DIR:$I30:$INDEX_ALLOCATION'`) for other tools.
- Classifying a pattern as a specific operation or application is left to the examiner.
