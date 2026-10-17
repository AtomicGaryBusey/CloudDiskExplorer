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

## Catching direct MFT writes: `cdexp check-times`

A forger who writes the MFT directly (SetMace) can set all eight times to anything, so the pattern
looks clean. But NTFS keeps three other records in step with the MFT, and a direct write updates none
of them. We measured how closely each follows the MFT on the clean Server 2016, 2019 and 2022 volumes:

- **`$I30` index entries** hold a copy of each file's times, and NTFS mirrors **`$SI`** (not `$FN`)
  into them, including after `SetFileTime`. The entry's created time equalled `$SI.B` for all 250,135
  entries of the Server 2019 volume except 8 NTFS system files; the modified time equalled `$SI.M` for
  99.94%, and the rest were 1 to 33 seconds behind (NTFS writes `$SI` a moment later). A `$I30` created
  time that differs from `$SI.B` is therefore a direct MFT write. 80 MiB of index buffers; 57 s to fetch
  from outside Azure, 14 s to compare.
- **`$UsnJrnl:$J` change journal**: a file's `FILE_CREATE` record carries its real creation time.
  `$SI.B` was never later than it. It was earlier for 13-16% of the files created within the journal's
  window, and every one of those was explained by a `BASIC_INFO_CHANGE` record (the creation time was
  set through the API, as installers and copy tools do) or by **file-name tunneling**: when a file takes
  a name that left the same directory less than 15 seconds before, NTFS gives it the old file's creation
  time, unlogged (Windows Update and ESE logs, settings files rewritten in place). On the Windows-made
  test volume, tunneling restored the deleted file's original creation time, not the time an API call
  had set on it since. The journal record can also be written a second or two after the creation
  (Server 2016), so "earlier" needs a margin; one minute is used.
- **`$LogFile`**: every MFT record header holds the LSN of the last logged change to it. NTFS logs a
  new record's full image (InitializeFileRecordSegment), so for files created within the log's window
  the logged `$SI.B` can be compared with the record. NTFS does not log every time change, though: the
  modified, changed and accessed times are often updated without a log record, and so are created
  times set through the API by some installers and the ones tunneling restores. Comparing only the
  created time, and excusing the files the journal shows changing through the API or by tunneling, left
  0 differences among 75 to 1,614 checkable files per volume (Server 2016: 75, 2019: 1,614, 2022: 1,513;
  measured again on 2026-10-16). The first measurement found 25 to 520: its reader skipped every log page
  that begins with the end of the record before it, and read about a third of each log (26,966 of
  94,133 records on Server 2016, 63,759 of 209,298 on 2019, 138,999 of 427,716 on 2022). Both readers
  found no difference. Our `$LogFile` reader (`cdexp/logfile.py`: LFS 1.1 and 2.0, update sequence
  arrays, records spanning pages, the copies of log pages before the circular area) is shared with
  `cdexp logfile`; dissect has none.

`check-times` runs all three (optional: it reads 110-185 MiB). The Windows-made fixture
(`tests/azure/seed-timecheck.ps1`) is tampered the way SetMace does it in `tests/test_timecheck.py`:
`$I30` catches every forged file, the journal catches those created in its window, and the log those
whose creation it still holds: on the 24 MiB test volume, both forged files whose times were not also
changed through the API. (With the first reader, the log seemed to have wrapped past the first file
created; it had not.)

## Older copies: `check-times --history`

Shadow copies preserve `$LogFile` and `$UsnJrnl:$J` as they were. On the traps volume, which has one
shadow copy, the copy's log ends at LSN 27,133,427 and the live log at 50,353,103: log pages written
after the copy were preserved in their old state, so the copy really is an older log, and stitching
the two recovered 117 records the live log had already overwritten. `--history` stitches journals by
journal ID and USN and logs by LSN, uses them only where they are continuous up to now, and compares
each file's created time across the copies' MFTs (100,116 files on that volume, no differences).
Older Azure snapshots of the same disk (`--also`) work the same way; they are the usual source of
history in a cloud investigation, where servers rarely have shadow copies.

The end-to-end test volume (`tests/azure/seed-history.ps1`: a 1 MiB journal, two shadow copies 18 s
apart, file churn in between and after) shows what history adds. Three files created before or between
the shadow copies were then forged as SetMace does. Without `--history`, only `$I30` caught them: the
live journal and log had forgotten their creation. With it, the stitched journal (continuous from the
volume's first record, across three copies) and the older MFTs caught all three too, and the API time
change made between the copies was excused. The first shadow copy's `$LogFile` (747 records, from
shortly after Windows had reset it) still held the creation of the two files made before it, so the log
caught those two as well; the first reader found 309 of its records and neither creation. Logs are
short-lived; journals are the history worth stitching.

The first run of that seed had more churn after the second shadow copy, and the live journal no longer
overlapped the copy's: `--history` reported the gap and did not rely on the older records. Windows also
preallocates shadow-copy storage without zeroing it (64 MiB here, 11 MiB of it used), which is why the
fixture's sanitizer zeroes the unused blocks.

## Not covered

- `$FN` times are not compared with anything: NTFS mirrors `$SI`, not `$FN`, into `$I30`.
- Files changed before the journal's and the log's windows are checked by `$I30` alone; a forger who
  also rewrites the `$I30` entry (and its index buffer's update sequence array) is not caught by it.
- Classifying a pattern as a specific operation or application is left to the examiner.
