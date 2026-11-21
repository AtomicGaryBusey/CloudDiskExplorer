# Plan: evaluating Cloud Disk Explorer against forensic software standards and US evidence law

Status: **plan, not yet carried out** (written 2026-11-21). It says what to test, against which standard, and what
records the work must leave, so that a practitioner who uses Cloud Disk Explorer can show a court that its results
are reliable. It is not legal advice: a practitioner's own counsel decides what a given case needs.

The research behind it was done on 2026-11-21 from the primary sources listed at the end. Where a source could not
be read (ISO and ANAB pages refuse automated reading), the plan says so; [Open items](#open-items) lists what still
needs checking before the plan is relied on.

## 1. What the evaluation must prove, and to whom

A court admits a forensic result when the party offering it shows, more likely than not, that the method is
reliable and was reliably applied (FRE 702, amended 2023), that the output is what it is claimed to be (FRE 901,
and 902(13)/(14) by certification), and that a copy accurately reproduces its original (FRE 1001-1003). The
Daubert factors (testing, peer review, known or potential error rate, standards controlling operation, general
acceptance) are how judges weigh the method; *Kumho Tire* applies them to technical tools.

Courts weigh the work actually done, not the label on a tool. In *United States v. Gissantaner* (6th Cir. 2021)
published validation studies, error-rate data, standards and a laboratory's own validation carried a contested
program past Daubert; in *United States v. Chiaradio* (1st Cir. 2012) a closed tool survived because the examiner
could re-create its result by hand. Cloud Disk Explorer is open source (AGPL), which gives an opposing expert the
means to check it, but open source is not peer review: the evaluation has to produce the records.

So the deliverables of this plan are records a practitioner can hand over:

| Legal need | What the practitioner must show | Record this plan produces |
|---|---|---|
| FRE 702(c), Daubert "tested" | The method was tested and works | Validation reports, one per function (section 4) |
| FRE 702(d), "reliable application" | This run used a tested build, as tested | Build identity in every output; reproducible runs (section 3) |
| Daubert "error rate" | Known or potential error, and its limits | Error mitigation analysis per function; limitations register (section 5) |
| Daubert "standards controlling operation" | The tool is run to written procedures | Operating procedures; the standards mapping in this document |
| Daubert "peer review", "general acceptance" | Others have checked it | Source availability; third-party and NIST Federated Testing results; publication (section 7) |
| FRE 901(b)(9) | The process produces an accurate result | The validation reports, with the process described |
| FRE 902(13)/(14) | Certification that output came from an accurate process / data copied matches by hash | A certification template filled from the manifest and audit log (section 6) |
| FRE 1001(d)/(e), 1006, 107 | Exports and summaries accurately reflect the data; underlying records available | Hash manifests; exports of what a timeline or listing summarises |
| Fed. R. Crim. P. 16(a)(1)(G), Fed. R. Civ. P. 26(a)(2)(B) | An expert's bases and reasons, facts and data considered | A per-examination record of commands, settings, versions and data read |
| Fed. R. Civ. P. 37(e) | Reasonable steps to preserve ESI | Snapshot preservation records (existing: `azure/aws/gcp preserve`) |
| Fourth Amendment scope; Fed. R. Crim. P. 41(e)(2)(B) | Review stayed within the warrant | A log of what was searched, opened and exported |
| 18 U.S.C. 3509(m) | Contraband stays in government custody; defense access without copies | Review without export; a viewing log |

## 2. The standards evaluated against

Versions as seen on 2026-11-21. Several NIST specifications are old drafts; cite them as such.

**Testing method (the core of the evaluation)**

- **SWGDE 18-Q-001 v2.1**, *Minimum Requirements for Testing Tools Used in Digital and Multimedia Forensics*
  (2024-03-07; on the OSAC Registry, which lists v1.0). It sets what each kind of tool must be tested with (§5)
  and what a test record must contain (§6: purpose and scope, tester, date, procedure, datasets with expected
  results, results and anomalies, limitations). Testing "is not necessarily pass/fail": a fault can limit how a
  tool is used without ruling it out. This plan's reports follow its §6.
- **NIST CFTT** test specifications and assertions, used as test content where one exists for a function:
  deleted file recovery (Active File Identification & Deleted File Recovery, Draft 1 of v1.1, 2009), file carving
  (Forensic File Carving spec and test plan v1.0), string search (spec v1 draft 1; test assertions v1.0 public
  draft 1, 2018), Windows registry (spec and test plan, Draft 2 of v1.0, 2018), SQLite data recovery (2021), disk
  imaging and image hashing (Digital Data Acquisition spec draft 1 of v4.0, 2004; test plan draft 1 of v1.0, 2005),
  cloud data extraction (v1.1). NIST tests against specifications and does not endorse tools; there is no
  certification to obtain. Its **Federated Testing** suites (SQLite, string search, disk imaging) let a user run the
  tests and keep a standard report.
- **NIST CFReDS** reference datasets (documented ground truth) and **NIST NSRL RDS** (RDSv3, release 2026.09.1)
  for hash-set matching.

**Error and confidence**

- **ASTM E3016-18**, *Standard Guide for Establishing Confidence in Digital and Multimedia Evidence Forensic Results
  by Error Mitigation Analysis* (on the OSAC Registry), and **SWGDE 12-Q-001 v2.0** (2018) on the same subject:
  per task, list the sources of error, the mitigations (tool testing, performance checks, a second method,
  awareness of known problems, peer review) and the limits that remain; give error rates where they can be
  calculated (hashing, imaging).
- **NIST IR 8354** (2022), *Digital Investigation Techniques: A NIST Scientific Foundation Review*: the techniques
  are reliable when applied appropriately, with three named limits (incomplete discovery, extraneous material in
  recovered deleted files, changes in what artifacts mean across software versions). Each is a line in the
  limitations register.

**Practice and quality systems (for the practitioner's laboratory)**

- **SWGDE 18-F-001 v2.0** (Best Practices for Computer Forensic Examinations, 2025), **17-F-002 v2.1**
  (Acquisitions, 2025), **23-F-004 v1.1** (Cloud Service Providers), **18-Q-002** (Report Writing, 2018),
  **19-Q-001 v2.0** (Quality Management System under ISO/IEC 17025 or 17020, 2021).
- **ISO/IEC 27037:2012** (identification, collection, acquisition, preservation), **27041:2015** (assuring the
  method is suitable and adequate: the validation evidence), **27042:2015** (analysis and interpretation:
  repeatable, documented, limits stated), **27043:2015** (process), **27050-1:2019** (e-discovery).
- **ISO/IEC 17025:2017** with **ANAB AR 3125** (forensic accreditation requirements): a laboratory needs a
  validation record for each method and a check before use. Clause-level requirements are to be confirmed from
  the standards themselves.
- **ASTM E2916-26** (terminology, active; replaces E2916-19e2, which the OSAC Registry still lists): use its terms
  in reports. **ASTM E2763** (Standard Practice for Computer Forensics)
  was withdrawn in 2019: do not cite it.

**International context only** (no weight in US courts): ENFSI BPM-FOT-01 (2015); UK Forensic Science Regulator
FSR-G-218 *Method validation in digital forensics* (Issue 2, 2024).

**Other US obligations a deployment may carry**: FBI CJIS Security Policy v6.1 (2026-06-25; encryption, audit logging, access
control on analysis workstations and cloud storage); 18 U.S.C. 3509(m); the Stored Communications Act (18 U.S.C.
2703: snapshot preservation by the tool does not replace legal process for provider-held data); Sedona Conference
*Commentary on ESI Evidence & Admissibility*, 2nd ed. (2020) on hash comparison and 902(13)/(14).

## 3. Workstream A: build identity and reproducibility

A result is only as defensible as the ability to say which build made it, and to make it again.

Where it stands: every build reports `0.1.0.dev0`; `cdexp-manifest.csv` has no tool-version column; analysis
outputs (CSV/JSON) carry no version; `preserve` records do carry the version (but the same `dev0` string). The
index can be rebuilt from the page cache, and the cache holds the bytes read (good for reproduction).

1. **Version every build exactly.** The version string carries the commit (for example `0.1.0.dev0+g120da3fc`) and
   whether the tree had uncommitted changes. `cdexp --version`, `cdexp about` and the GUI show it.
2. **Stamp every output.** Add `tool_version` (with commit) to the export manifest, to each analysis's summary and
   CSV/JSON header, to `audit.jsonl`'s first line per session, and to the index metadata. Record the versions of the
   libraries that parsed the data (dissect.* and others), since a parser is part of the method.
3. **Releases.** Numbered releases with release notes that list behavior changes in parsers (NIST IR 8354's
   "changes across versions" limit applies to the tool too), a lock file of dependency versions, published hashes
   of release artifacts, and signed tags. A practitioner validates a release, not a commit.
4. **Reproduce a run.** A documented procedure, and a test, showing that the same release on the same image gives
   byte-identical analysis output (or states what legitimately differs: run times, temporary paths).
5. **Examination record.** A per-case log the tool writes as it works: each command or GUI action, its options,
   the image and volume, the build, start and end times, and what was exported. It supports Rule 16 and Rule 26
   disclosures ("facts or data considered") and FRE 705 cross-examination. It is not the examiner's
   contemporaneous notes, which remain the examiner's own.

Acceptance: an output file alone identifies the exact build and parser versions that produced it, and a second
run of that release reproduces it.

## 4. Workstream B: validation testing per function

One validation report per function, in SWGDE 18-Q-001 §6 form, built from tests the project already runs where
they fit. The existing work is substantial and already of the right kind: readers checked against images Linux,
Windows and macOS wrote, against reference tools (`xfs_logprint`, `xfs_bmap`, `getfattr`, the kernel's own
listings), and against CFReDS and Digital Corpora images. What is missing is collecting it per function, stating
expected results, and recording anomalies and limits in one place.

| Function | SWGDE 18-Q-001 | NIST CFTT content | Datasets (expected results known) |
|---|---|---|---|
| Image formats and image verification (E01/EWF, AFF/AFF4, VHD/VHDX, VMDK, qcow2, DMG; `check-image`) | §5.1.2.1 (verify by hash or bit compare) | Digital Data Acquisition spec and test plan (image file assertions) | CFReDS images with published hashes; Digital Corpora; images converted between formats and compared byte for byte |
| Hashing (MD5, SHA-1, SHA-256) and hash-set matching (NSRL, `hashset`) | §5.1.3 (binary and text files; on each major version) | — (hashing is covered inside the imaging spec) | NIST test vectors; files hashed by an independent tool; a known RDS sample with expected matches and non-matches |
| File system listing and metadata (each file system) | §5.3.3 / known dataset | — (no CFTT spec) | The project's Linux/Windows/macOS-made fixtures with recorded manifests; CFReDS file system images |
| Deleted file recovery (NTFS, FAT, exFAT, ext, XFS, ReiserFS, F2FS, UDF, JFFS2, QNX, ReFS) | §5.3.2: a contiguous, a fragmented and a partially overwritten deleted file per file system | Deleted File Recovery spec v1.1 draft and its CFReDS test images | CFReDS DFR images; the project's deletion fixtures (e.g. JFFS2 `jffs2-deleted`, `jffs2-gc`), extended to the three §5.3.2 cases where missing |
| Carving (`free-search`, carved regions) | §5.3.2: contiguous and fragmented files in unallocated space | Forensic File Carving spec and test plan v1.0 | CFReDS carving images |
| Keyword, regex and YARA search (`grep`, `free-search`, `yara`) | §5.3.1: by file system, and where it looks (metadata, slack, compressed files) | String Search spec and test assertions | CFReDS string search images; seeded fixtures; NIST Federated Testing string search suite |
| Windows registry (`reg`, artifact readers) | §5.3.3 | Windows Registry spec and test plan | CFReDS registry sets; hives checked against a second parser |
| SQLite records, including freed records (`sqlite`) | §5.3.2 / §5.3.3 | SQLite Data Recovery spec and test cases (2021) | CFTT SQLite test cases; NIST Federated Testing SQLite suite |
| Timelines and summaries (`timeline`, analyses) | §5.3.3: known dataset, comparison, or manual check of a subset | — | Bodyfile output compared with Sleuth Kit `mactime` on the same images |
| Cloud snapshot access and preservation (Azure, EBS, GCP) | §5.1 (acquisition-like: verify by hash) | Cloud Data Extraction spec v1.1 (closest; it targets account data, not snapshots: note the difference) | Seeded test VMs; the project's cloud integration procedures in `docs/testing.md` |
| Export (`cp`, `collect`, GUI export) and its manifest | §5.1.3 (hash comparison) | — | Exports re-hashed independently; deleted and stream cases |

For each report: the build tested, the platform, the procedure (a script in the repository, so anyone can rerun
it), the datasets with their source and expected results, the results, every anomaly, and the limits found.
Tests run on each release; a parser change re-runs that function's tests (18-Q-001: "after major update").

Acceptance: every function a practitioner may testify about has a current report, and the reports' scripts run in
CI on each release.

## 5. Workstream C: error mitigation analysis and the limitations register

Following ASTM E3016-18 and SWGDE 12-Q-001, one table per function: the sources of error (parser
misinterpretation, unsupported structures, damaged or hostile input, version differences, environment), what
mitigates each (the validation tests, cross-checks against a second tool, the reader's own consistency checks and
problem notes, refusal on malformed input), and what remains.

- **Error rates** where they can be computed: hash and image verification (exact by construction, tested);
  listing and recovery counts against ground truth on each dataset (files found, missed, misattributed). Elsewhere
  the honest statement is a qualitative one, with the tests that bound it; do not invent a rate.
- **One limitations register**, drawn from what is already recorded in `TODO.md`, `docs/platforms.md`, the user
  guide and module docstrings (for example: JFFS2 out-of-band bytes not read; XFS quota items not read; deleted
  data that may mix fragments of several files, as NIST IR 8354 and 18-Q-001 §5.3.2 warn), each with the version it
  applies to. A practitioner cites the register for the build used.
- **Problem reporting in outputs.** The readers already report what they could not read (index problems, notes
  in analyses, `recovery_note`). Check that every limit in the register surfaces this way when it occurs, so an
  examiner is told at the time, not only in documentation.

Acceptance: every function report links its error analysis, and every registered limit has a test that shows
the tool reports it.

## 6. Workstream D: practitioner support

Material for the practitioner, written for their use, not as assurance by the project:

1. **FRE 902(13)/(14) certification template**: what the certifier attests (the process, the build, the hash
   algorithm, the source and copy hashes), filled from the manifest, `source.json` and the examination record;
   with the rule's notice requirement stated.
2. **Expert-disclosure section**: the tool's description, version, validation report references and limits, in a
   form a Rule 16 or Rule 26 disclosure can use.
3. **Scope and contraband handling**: document how to keep a review within a warrant's scope (filters, `--under`,
   search scoping) and how to review without exporting (18 U.S.C. 3509(m)); add a viewing log (what was opened in
   the GUI or `cat`) if the examination record does not already capture it.
4. **Deployment notes for CJIS and similar environments**: where data and caches are stored, encryption at rest
   (the cache is plaintext today), access control, and the audit logs the tool writes; what the deploying agency
   must add.
5. **Operating procedures** (SOP) for common examinations, so "standards controlling operation" has a document
   to point to.
6. Extend `docs/forensics/evidence-handling.md` with the above, and keep its existing sections (what touches the
   evidence, audit trail, manifest, hostile evidence, reproducibility).

## 7. Workstream E: outside review

1. **NIST Federated Testing**: run the SQLite and string search suites (and disk imaging tests where they apply to
   image reading) and publish the reports; offer them to CFTT.
2. **CFTT/DHS**: ask whether CFTT would test the tool under an existing specification (deleted file recovery,
   carving, string search). This is NIST's choice, not the project's.
3. **Independent validation**: invite a laboratory or academic group to validate against their own data; publish
   the method and results (peer review is a Daubert factor, and *Gissantaner* weighed published work heavily).
4. **Reference against other tools**: for each function, compare with a widely used tool on the same datasets and
   publish where they differ and why.

## 8. Phasing

| Phase | Work | Depends on |
|---|---|---|
| 1 | Build identity and stamped outputs (A1-A2); limitations register skeleton (C) | Nothing |
| 2 | Validation reports for hashing, image verification, export, and the main file systems' listing (B), from existing tests | Phase 1 |
| 3 | Deleted file recovery and carving reports against CFReDS, with the §5.3.2 cases added to fixtures | CFReDS downloads (owner's OK) |
| 4 | Search, registry, SQLite, timeline reports; NIST Federated Testing suites | Federated Testing downloads (owner's OK) |
| 5 | Releases with signed artifacts and release notes (A3-A4); examination record (A5) | Owner's release decision |
| 6 | Practitioner materials (D); outside review (E) | Phases 2-4; owner's decisions on outreach |

## 9. Decisions for the owner

- Whether to start numbered, signed releases (the unit a practitioner validates).
- Downloads: CFReDS images beyond those already kept, NIST Federated Testing suites, NSRL RDS sample.
- Outreach: NIST CFTT, a validating laboratory, publication.
- Whether to encrypt the local cache and index at rest (CJIS-type deployments).
- Legal review: this plan maps rules to records; counsel should review the practitioner materials before they
  are published.

## Open items

To check before relying on this plan:

- Clause-level requirements of ISO/IEC 27041, 27042 and 17025:2017, and ANAB AR 3125's current text (the pages
  refused automated reading).
- Dates and versions, as checked on 2026-11-21 (most from official file names and search listings, not the pages
  opened in full; confirm before citing): FRE 702 amendment effective 2023-12-01 (N.D. Ga. notice of the
  amendments); FRE 107 and amended 1006 effective 2024-12-01 (uscourts.gov, *Federal Rules of Evidence, December 1,
  2024*); Fed. R. Crim. P. 16 expert disclosures effective 2022-12-01 (uscourts.gov rules book; a Tenth Circuit
  opinion says so); CJIS Security Policy v6.1 dated 2026-06-25 (FBI file `cjis_security_policy_v6-1_20260625.pdf`;
  some states still audit against v5.9.5); ASTM E3016-18 active (store.astm.org); ASTM E2916-26 active; SWGDE's
  current list shows 18-Q-001 v2.1 as the newest; the DOJ CCIPS search and seizure manual's newest listed edition
  is 2009.
- The OSAC Registry lists SWGDE 18-Q-001 v1.0; SWGDE's current version is 2.1.
- Holdings of *United States v. Wilson* (9th Cir. 2021), *Ganias* (2d Cir. 2016, en banc) and *Warshak* (6th Cir.
  2010) were read from summaries only; read the opinions before citing them.
- No federal case was found on an open-source forensic examiner's reliability, or on cloud-snapshot evidence.
- Current Frye jurisdictions (sources disagree); CJIS Security Policy text.

## Sources

Standards and testing
- NIST CFTT: https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt
- CFTT test reports (DHS S&T): https://www.dhs.gov/science-and-technology/nist-cftt-reports
- NIST Federated Testing: https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt/federated-testing
- CFTT deleted file recovery specification: https://www.nist.gov/document/cftt-dfr-active-file-identification-deleted-file-recovery-tool-specification-draft-1
- CFTT file carving specification: https://www.nist.gov/document/cftt-ffc-forensic-file-carving-tool-specification-version-10
- CFTT string search test assertions: https://www.nist.gov/document/cftt-doc-forensic-string-searching-tool-test-assertions-and-test-plan-public-draft-1
- CFTT Windows registry specification: https://www.nist.gov/document/windows-registry-forensic-tool-specification-draft-2-version-10
- CFTT SQLite data recovery: https://www.nist.gov/document/cftt-document-sqlite-data-recovery-specification-test-assertions-and-test-cases-april-2021
- CFTT digital data acquisition specification: https://www.nist.gov/document/cftt-di-digital-data-acquisition-tool-specification-draft-1-version-40-october-4-2004
- CFReDS: https://cfreds.nist.gov/
- NSRL RDS: https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl
- NIST IR 8354: https://www.nist.gov/publications/digital-investigation-techniques-nist-scientific-foundation-review
- NIST SP 800-86: https://csrc.nist.gov/pubs/sp/800/86/final
- OSAC Registry: https://www.nist.gov/osac/registry
- ASTM E3016-18: https://store.astm.org/e3016-18.html
- ASTM E2763 (withdrawn): https://store.astm.org/e2763-10.html
- SWGDE 18-Q-001 v2.1: https://www.swgde.org/wp-content/uploads/2024/04/2024-03-07-SWGDE-Minimum-Requirements-for-Testing-Tools-Used-in-Digital-and-Multimedia-Forensics-18-Q-001-2.1.pdf
- SWGDE 12-Q-001: https://www.swgde.org/12-q-001
- SWGDE document lists: https://www.swgde.org/documents/published-by-committee/quality-standards/
- ISO/IEC 27037: https://www.iso.org/standard/44381.html ; 27041: https://www.iso.org/standard/44405.html ;
  27042: https://www.iso.org/standard/44406.html ; 27043: https://www.iso.org/standard/44407.html ;
  27050-1: https://www.iso.org/standard/78647.html ; 17025: https://www.iso.org/standard/66912.html
- ANAB AR 3125: https://anab.ansi.org/standard/ar-3125
- UK FSR-G-218: https://www.gov.uk/government/publications/method-validation-in-digital-forensics

Law
- FRE 702: https://www.law.cornell.edu/rules/fre/rule_702 ; 901: https://www.law.cornell.edu/rules/fre/rule_901 ;
  902: https://www.law.cornell.edu/rules/fre/rule_902 ; 1001: https://www.law.cornell.edu/rules/fre/rule_1001 ;
  1006: https://www.law.cornell.edu/rules/fre/rule_1006 ; 107: https://www.law.cornell.edu/rules/fre/rule_107
- Daubert v. Merrell Dow, 509 U.S. 579 (1993): https://www.law.cornell.edu/supct/html/92-102.ZO.html
- Kumho Tire v. Carmichael, 526 U.S. 137 (1999): https://law.cornell.edu/supremecourt/text/97-1709
- United States v. Gissantaner, 990 F.3d 457 (6th Cir. 2021): https://www.opn.ca6.uscourts.gov/opinions.pdf/21a0057p-06.pdf
- United States v. Chiaradio, 684 F.3d 265 (1st Cir. 2012): https://www.ca1.uscourts.gov/sites/ca1/files/opnfiles/11-1290P-01A.pdf
- United States v. Reddick, 900 F.3d 636 (5th Cir. 2018): https://www.ca5.uscourts.gov/Opinions/pub/17/17-41116-CR0.pdf
- United States v. Ackerman, 831 F.3d 1292 (10th Cir. 2016): https://www.ca10.uscourts.gov/sites/ca10/files/opinions/01019668150.pdf
- Fed. R. Crim. P. 16: https://www.law.cornell.edu/rules/frcrmp/rule_16 ; 41: https://www.law.cornell.edu/rules/frcrmp/rule_41
- Fed. R. Civ. P. 26: https://www.law.cornell.edu/rules/frcp/rule_26 ; 34: https://www.law.cornell.edu/rules/frcp/rule_34 ;
  37: https://www.law.cornell.edu/rules/frcp/rule_37
- 18 U.S.C. 3509: https://www.law.cornell.edu/uscode/text/18/3509 ; 2703: https://www.law.cornell.edu/uscode/text/18/2703
- Sedona Conference, Commentary on ESI Evidence & Admissibility, 2nd ed.: https://thesedonaconference.org/sites/default/files/publications/ESI%20Evidence%20and%20Admissibility%20October%202020.pdf
- DOJ CCIPS documents: https://www.justice.gov/criminal/criminal-ccips/ccips-documents-and-reports
