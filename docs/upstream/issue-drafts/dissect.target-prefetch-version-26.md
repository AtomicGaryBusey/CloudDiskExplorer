# prefetch: version 26 files (Windows 8 and 8.1) raise NotImplementedError

**dissect.target `main`** (b983c572)

`Prefetch.identify` accepts only the versions in `prefetch_version_structs`: 17, 23, 30 and 31. Windows 8 and 8.1
(and Server 2012 and 2012 R2) write version 26, so every Prefetch file from those systems raises
`NotImplementedError` and the `prefetch` plugin yields nothing for it.

The layout is already there: `FILE_INFORMATION_26`, which versions 30 and 31 use, is version 26's (last run time at
0x80, seven earlier run times, run count at 0xD0). Only the table entry is missing.

## Reproduction

With `CALC.EXE-77FDF17F.pf` from Eric Zimmerman's Prefetch test files
(`Prefetch.Test/TestFiles/Win8x` in [EricZimmerman/Prefetch](https://github.com/EricZimmerman/Prefetch), MIT
license), a Windows 8 file:

```python
from dissect.target.plugins.os.windows.prefetch import Prefetch

Prefetch(open("CALC.EXE-77FDF17F.pf", "rb"))  # NotImplementedError
```

## Suggested fix

Add `26: (c_prefetch.FILE_INFORMATION_26, c_prefetch.FILE_METRICS_ARRAY_ENTRY_23)`. With it the file reads with the
run count (2), last run time (2016-01-16 21:10:26.0583417 UTC) and 37 file names that his parser's tests
(`TestVersion26.cs`) give. A fix is staged; I can open a pull request if that is welcome.
