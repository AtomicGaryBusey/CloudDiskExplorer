# Wording audit: inferences stated as facts

The UK Forensic Science Regulator's FSR-C-118 (15.2) and ISO/IEC 27042 (8.2) ask that a tool's output not state an
inference as a fact. The usual case is a label that names a person's act, such as "executed by the user" or
"deleted by", where the artefact records only a field that suggests one. This page records what was checked, how,
and what was found. It is not a review of every sentence cdexp writes; the scope is given below.

## 2026-12-03

**Method.**

1. Every analysis's column set (`*_COLUMNS` in `cdexp/ops.py`, 63 sets) was listed, and each column whose name
   matched a pattern for an act was picked out: executed, run, launched, opened, visited, typed, downloaded, copied,
   deleted, used, logged, accessed, installed, connected, sent, received, attached, shared, searched. That gave 78
   columns in 39 sets; some match only by the pattern and name no act (`runs_complete`, `run_level`, `in_copy`,
   `search_terms`).
2. Each was sorted by its name into the groups below. The ones whose value could be cdexp's own inference
   (`run_count`, `last_used`, `downloaded`, `shared`, `opened`, and the `deleted` times of XFS and ext) were traced
   in the code to the field they are read from and to their analysis's note; the rest were judged by name and not
   each traced.
3. The string literals of `cdexp/*.py` and `cdexp/gui/*.py` were searched for phrases that state a person's act or
   a conclusion: "the user opened, ran, deleted, visited, copied, installed, executed or accessed", "was executed",
   "proves", "evidence of", "the attacker", "tampered", "wiped by", "deleted by the user", "opened by the user" and
   "run by the user".

**Findings.** No label states an inference as a fact. Every act-naming column falls into one of four groups:

| Group | What the column holds | Columns |
|---|---|---|
| The artefact's own field, under its own name | A field the artefact stores under that name, not cdexp's conclusion | Prefetch's `run_count` and `run_times`; Chrome's and Firefox's `visit_count` and `typed`; Spotlight's `last_used`, `used_dates` and `downloaded` (`kMDItemLastUsedDate`, `kMDItemDownloadedDate`); quarantine's `downloaded` (the LaunchServices event's time); SRUM's `bytes_sent`, `bytes_received` and `connected_since`; Office's File MRU `opened`; jump lists' `access_count` and `last_access`; TCC's `access` |
| A file system time, named after the time | The file system's own time, not an act | `accessed`, `lnk_accessed`, `target_accessed` and `item_accessed` are access times. Where a "deleted" time is not recorded by the file system, the analysis note says so: XFS keeps no deletion time, and its `deleted` is "the inode's change time … the last change it recorded" |
| A state, not an act | Whether the file is gone from the volume, not who removed it | `deleted` in doc-meta, EXIF, grep, hash-set, YARA, LNK, mail, owner and Recycle Bin rows; the journal's `deleted_as` |
| A time the file system records as a deletion | ext's `dtime` | ext-deleted's `deleted` |

The free-text hits were already qualified. The change journal's lifecycle note says: "The journal does not record
who or what deleted a file: "deleted" is not "deleted by the user"". The partial-download note says such a file was
"not necessarily deleted by the user". `gcp_reader`'s "proves" is about a cryptographic token, not evidence.

**Not covered.** This pass did not cover:

- every sentence of every analysis note and CLI message;
- the user guide's descriptions of each analysis;
- false positive and false negative rates per function, the other half of the C-118 item.

New analyses should follow the four groups above. When a column holds something other than the artefact's own
field, its note says so.
