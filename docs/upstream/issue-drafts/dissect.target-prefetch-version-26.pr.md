Windows 8 and 8.1 write Prefetch version 26, which was missing from `prefetch_version_structs`, so every such file raised `NotImplementedError`. Its layout is `FILE_INFORMATION_26`, already used for versions 30 and 31, with the version 23 metrics entries; this adds the table entry.

The test file is `CALC.EXE-77FDF17F.pf` from Eric Zimmerman's Prefetch test files ([EricZimmerman/Prefetch](https://github.com/EricZimmerman/Prefetch), `Prefetch.Test/TestFiles/Win8x`, MIT license, Copyright (c) 2016 Eric), added under `tests/_data/plugins/os/windows/prefetch/` (Git LFS); the test names its source and licence the way `test_amcache.py` does. If you would rather not carry a third-party file, the test can be dropped and the table test kept.

This is separate from the version 17 and 30 offsets fixed for #1944; both touch `prefetch_version_structs` on neighbouring lines.

**Testing:**
- `test_prefetch_version_26` reads the file and checks the values Eric Zimmerman's parser tests for it (`TestVersion26.cs`): run count 2, last run time 2016-01-16 21:10:26.058342 UTC (0.0583417 s, rounded to microseconds), 37 file names, the fourth `\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\KERNELBASE.DLL`. On `main` it raises `NotImplementedError`.
- `test_prefetch_valid_versions` includes 26.
- Two more Windows 8 files from the same set (`CMD.EXE-4A81B364.pf`, `NOTEPAD.EXE-D8414F97.pf`; his tests have no values for these two) read with run count 2 and one earlier run each, the same as a separate parser written from libscca's offsets gives, run time by run time and name by name.
- `tox -e lint` passes. `tox -e py3` (Python 3.14.9, macOS): 3,399 pass; 6 fail that fail the same on `main` here: the 5 in `tests/loaders/test_remote.py` (this Python's `ssl` has no `PROTOCOL_TLSv1_2`), and `test_lfs_tracking`, which reads `.gitattributes` from pytest's rootdir and passes when that is the repository (the run here was in a git worktree).

Fixes #ISSUE
