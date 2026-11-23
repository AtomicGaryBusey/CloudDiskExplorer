# Plan: evaluating Cloud Disk Explorer against forensic software standards and US evidence law

Status: **plan, partly carried out** (written 2026-11-21). Done by 2026-11-22: the build on every output (A1, A2),
the examination record (A5, D3), the limitations register (C, `cdexp limits`) and the first validation reports
(B, `cdexp validation`: ten functions), the reproducibility check (`cdexp reproduce`: macOS, Linux and Windows),
a black-box test set written from the requirements (`tests/blackbox`, independent in process only), and report
sections drafted from the record (D1, D2, `cdexp case report`; legal review is the owner's); TODO.md's standards
backlog
keeps what is left. It says what to test, against which standard, and what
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

State courts apply their own tests. Most follow Daubert or a rule modeled on FRE 702. A minority keep Frye's
"general acceptance" test, or a variant of it. Candidates, not verified from each state's primary text
(research of 2026-11-21, mostly from secondary sources):
- Frye: New York, Illinois (Ill. R. Evid. 702), Pennsylvania (Pa.R.E. 702(c)) and Washington.
- Frye combined with a reliability test: California (*Kelly* with *Sargon*) and Minnesota (Frye-Mack).
- A test of the state's own: several states, among them Massachusetts, Oregon, Tennessee, Utah and Virginia.
- Recent moves to Daubert: Florida (2019), Maryland (*Rochkind*, 2020), DC (*Motorola v. Murray*, 2016) and New
  Jersey in criminal cases (*Olenowski*, 2023).
- The December 2023 FRE 702 wording: several states have adopted it since 2024.

The same records serve each test. Under Frye, "general acceptance" is shown by published testing, standards
conformance and use in the field (Workstreams B and E), the same evidence Daubert weighs. A practitioner should
confirm their own state's test before relying on this list.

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

  **ISO/IEC 27041:2015**, read in full on 2026-11-22 from a licensed copy the owner bought, is paraphrased below
  and cited by clause; the licence is for one user, so the text stays out of the repository. ISO reviewed and
  confirmed this edition in 2021; the US adoption is INCITS/ISO/IEC 27041:2015 (R2022). It describes how a
  method is developed and assured:
  - the stages run from requirements, design and implementation to verification (optional), validation,
    confirmation, deployment, and review (5.3, 5.4);
  - the records to keep are listed in clause 7, and Annex A has worked templates.

  What it asks of a tool and its maker:

  | 27041 clause | What it says, paraphrased | What it means for cdexp |
  |---|---|---|
  | 5.5.1 | Requirements state each capability, and also the limits of operation: largest file, most and fewest inputs | Each function's report states the limits the readers enforce, the caps and bounds already in the code, so an examiner knows where a reader stops |
  | 5.5.1, example | Build processes from small single-purpose steps validated once; the case then validates only its own inputs. A keyword search is validated once; whether the examiner chose the right terms is their own question | Validate each function once per release; the practitioner material says what remains the examiner's (search terms, filters, scope) |
  | 5.6.3 | Every tool has some error; errors add up along a chain of steps; overlapping, independent steps strengthen the result | The error analysis covers chains (index then search then export), and recommends a second tool for key findings |
  | 5.7.2 | Keep a risk register per tool; a tool with no entry is itself a risk | The limitations register is that entry for cdexp; a function with no tests is listed as unassessed, not left blank |
  | 5.8.3 | A maker's own testing is partial evidence of validation only if it comes with full detail, including the requirements it was tested against | Publish each function's requirements beside its tests and results, not results alone; otherwise a lab cannot map them onto its own needs |
  | 5.9.1 | Validation is black-box testing against requirements, planned independently of design and implementation, and finds boundary conditions and error rates where possible | Validation tests run cdexp as a user would (commands, outputs) against requirements written first; separate from unit tests that know the code |
  | 5.9.2, 5.9.3 | Comprehensive validation (all conditions) is rarely needed. Sufficient validation covers the inputs actually met. | Reports say which formats, versions and platforms were covered, so a lab can judge sufficiency for its case |
  | 5.10, 6.3, 6.4 | A process validated before, or validated elsewhere, can be confirmed for a new case once its evidence is checked against that case's requirements | The project's reports are the external evidence a lab confirms against (mixed assurance when the lab adds its own tests) |
  | 5.11, 5.11.1 | Record every deviation from expected behaviour; record which tool was chosen and why | The examination record captures the tool, build and options; problem notes record deviations at the time |
  | 5.12, 7.4 | Review after forced upgrades; validation evidence has a review date, and a process whose evidence is out of date counts as unvalidated | Each report names the release and a review date; a new release re-runs the reports |
  | 7.2 | The validation set should be prepared by someone not involved in design and implementation; failing that, documented so an independent party can review its impartiality | cdexp's tests are written by its developers (with AI assistance). Say so, publish the tests and data so they can be reviewed, and seek independent validation (Workstream E) |
  | 7.3 | Record each test's pass or fail, the problems met, and the validation set used | The report format of Workstream B |
  | 7.5 | An examination is validated when all its processes are; steps that transform one process's output for another need their own validation | Exports and format conversions that feed other tools (CSV, bodyfile, JSON) are functions with their own reports |
  | 7.6 | An investigation is fit for purpose when the examinations giving factual information are validated; interpretation rests on the examiner's competence | cdexp's validation covers its factual outputs; interpretation stays the examiner's (the wording guide in Workstream D) |

  **ISO/IEC 27042:2015**, *Guidelines for the analysis and interpretation of digital evidence*, was read in full on
  2026-11-22 from a licensed copy the owner bought (the EPUB edition; two PDF downloads were truncated). It is
  paraphrased and cited by clause, and the text stays out of the repository. ISO confirmed this edition in 2021;
  the US adoption is INCITS/ISO/IEC 27042:2015 (R2023). It assumes 27037 for collection and 27041 for validation,
  and covers continuity, repeatability and reproducibility, analysis, interpretation, reporting, competence and
  proficiency. What bears on a tool and its user:

  | 27042 clause | What it says, paraphrased | What it means for cdexp |
  |---|---|---|
  | 5.1, 6.1 | Every item of digital evidence can be traced back to the source it came from; analysis uses validated processes and is documented well enough to show provenance | Every output row and export names its source: disk, volume, path, entry reference, offset. The export manifest and `source.json` already do this for exports; check the analyses' CSV and JSON outputs do too |
  | 3.17, 3.18, 5.3 | Repeatability is the same result in the same environment; reproducibility is the same result on a different computer, disk or operator; methods without both are open to challenge | Workstream A's reproduce-a-run test covers repeatability; running the validation suite on Linux, macOS and Windows covers reproducibility (`docs/platforms.md` records where results legitimately differ) |
  | 5.2, 6.4 | Continuity rests on complete records of every process applied, best made at the time, detailed enough for another competent person to repeat them, with decisions and their reasons | The examination record: what was run, on what, with which options and build. Decisions and reasons stay in the examiner's own notes |
  | 6.2 | Processes do not change the evidence; any damage is explained and reported | cdexp reads images and snapshots without writing to them. Where an operation does write (cloud preservation creates snapshots; a technique such as flushing a live registry would touch a live system), the documentation warns of it, as it does today |
  | 6.2 | Evidence of another incident is reported to the investigative lead before going on; exceeding the mandate can taint every result. Evidence against the premise is reported too | Practitioner material on scope (with *Wilson* and *Ganias*), and on reporting what disproves the premise as well as what supports it |
  | 6.2 | An independent investigator following the same documented steps should reach the same results | The examination record plus a numbered release lets an opposing expert rerun the work |
  | 6.3, note | A tool is chosen for the agreed requirements and validated processes. A tool known to be flawed may still be used if the process it serves is shown fit for its use | The limitations register and per-function reports let a lab show fitness despite known limits, rather than claiming none |
  | 7.1 | Static analysis works on a copy, by inspection only; code from the evidence is not run | cdexp is a static analysis tool: it parses and displays, and runs nothing it reads. Keep it so, and say so in the documentation |
  | 8.2 | Separate what was found from what is inferred; state the reasoning of any inference so it can be repeated. The standard's example: a file being present is a fact; that it arrived by email, or that the user chose to save it, is inference | The same line as FSR-C-118. cdexp reports facts (the entry, its times, where it was found); labels must not state inferences, such as "user opened" for a time that only shows an access |
  | 8.3 | Account for the quality of the evidence: completeness, source, possible obfuscation. Where facts allow more than one explanation, report the plausible ones, with their likelihoods where possible | The readers' notes on incomplete or damaged structures, and flags on attacker-editable metadata, feed this; no output is suppressed on such metadata |
  | 9.2 | A report lists the processes and tools used, the limits of any analysis (incomplete data, time limits), and damage observed, and keeps facts and opinions apart | cdexp could produce the tools-and-processes section, and the limits it met, from the examination record, for the examiner to put in a report |
  | 10, 11 | Competence is shown and kept current; proficiency is shown by equal results to another team on the same samples, ideally in a third-party scheme (ISO/IEC 17043) | Not the tool's. Images with known answers from the validation work can serve a lab's internal comparisons |
- **ISO/IEC 17025:2017** with **ANAB AR 3125** (*Accreditation Requirements for Forensic Testing and Calibration*,
  2023 edition, effective 2023-02-01; read in full on 2026-11-21 from a copy the owner supplied). AR 3125 adds
  forensic requirements to 17025. The clauses that fall on a tool, paraphrased (cite the document, not this
  summary):

  | AR 3125 clause | What it asks of the laboratory | What cdexp supplies |
  |---|---|---|
  | 7.2.2.1.1 | Method validation follows a validation plan, includes data analysis and interpretation, sets acceptance criteria for reporting, and identifies the method's limits | Workstream B's validation reports (plan, expected results, acceptance criteria) and Workstream C's limitations register |
  | 7.2.2.2, note | A change to data analysis or interpretation is a change to a validated method | Numbered releases with parser-change notes (Workstream A): each new build is a method change the lab must assess |
  | 7.11.2.1 | A validation plan, and retained records, for software the lab itself develops | For a lab that builds cdexp from source or changes it: the project's test suite and reports as the starting point of that plan |
  | 7.11.6, 7.11.6.1 | Checks of calculations and data transfers are recorded, by someone else where possible; not needed where the transfer is secure and not subject to human error | Hash-verified exports and the export manifest, which make a transfer checkable without manual re-checking |
  | 7.5.1.3 | Technical records let another qualified reviewer evaluate what was done and interpret the data | The examination record and stamped outputs (Workstream A), so a reviewer can see the build, options and inputs |
  | 7.5.1.4, 7.5.1.5 | Records are permanent; a rejected observation or result is recorded with the reason, who and when | `audit.jsonl`, appended to (today only for reads of cloud disks; the examination record in Workstream A would cover the rest); outputs that keep what a reader could not read, rather than dropping it |
  | 7.8.1.2.2 a), c) | Reports say what was done for every item, including partial work, and give the reasons for an inconclusive result | The readers' problem notes (what was not read, and why), carried into outputs |
  | 7.3.2.b).1, 7.8.5.d).1 | Statistical sampling at a stated confidence when a whole population is inferred from a sample | Guidance only: cdexp's searches are exhaustive unless the examiner limits them; say so in its documentation |
  | 7.4.1.1 c), d) | Chain of custody for every item received and every item created and preserved (who, what, when, in order) | `preserve` records and the export manifest as inputs to the lab's own chain-of-custody record |
  | 7.6.3.1, note | Measurement uncertainty for quantitative results; a descriptor that contains a number is not a result | Largely not applicable: offsets, sizes and hashes are descriptors. Time values carry their own basis (the zone of record, clock source) instead |
  | 7.7.2.1, 7.7.4 | Proficiency testing for the lab yearly per discipline, and for each examiner | Not the tool's: CFReDS-style images with known answers can serve as internal comparisons |
  | 6.2.2.2, 6.2.3.1 | Training and competency tests that cover the tasks before casework | Practitioner material (Workstream D) can supply exercises on images with known answers |
  | Annex A | "Digital and Video/Imaging Technology and Analysis" personnel meet the competence-based education requirement of 17025 6.2.2 (no fixed degree) | Not applicable to the tool |

  The 17025:2017 base clauses (6.4 equipment, 7.2 methods, 7.7 validity of results, 7.11 data) are referenced
  by number only: their text is a paid ISO standard and was not read.
- **ILAC G19:06/2022** (*Modules in a Forensic Science Process*; free from ilac.org; read in full on 2026-11-21).
  This is ILAC's guidance on applying 17025 and 17020 to forensic work, and AR 3125 lists it among its references.
  What it adds for a tool, paraphrased:
  - **Validation done elsewhere counts** (3.10). The scientific community can validate a method, or a lab can
    validate it in house. A lab that adopts a method validated elsewhere reviews those records for fitness for
    purpose, and then only verifies that it can perform the method itself. So published, complete validation
    records (Workstream B) let a lab verify cdexp instead of validating it from scratch.
  - **Characteristics to establish** (3.10). These include:
    - scope and limitations;
    - accuracy and precision;
    - specificity and selectivity;
    - limit of detection;
    - repeatability, reproducibility and robustness;
    - for interpretation, the limits of what a conclusion can say.
    Annex D adds the potential for false positives and false negatives. Workstream B's reports state each one
    that applies.
  - **Software is equipment** (3.12.2, 3.12.3). Software that influences a result is shown fit for purpose,
    either by a check of its function or as part of validating the process it serves. Its records cover each
    piece of software, which in practice means its version (Workstream A).
  - **Records** (3.5). The guidance covers what the lab's case file must do:
    - electronic records are protected from unauthorised access and loss, and their integrity is kept;
    - changes are kept, so the original can still be read;
    - a rejected result is recorded with the reason, who rejected it, and when;
    - another competent person could evaluate the work and repeat it;
    - a manual data transfer outside a validated electronic process is checked by a second person;
    - additions to or losses from the case record are detectable.

    The examination record and hash-verified exports support these; detectable additions and losses suggest the
    examination record should be tamper-evident (each entry chained to the last by hash).
- **ASTM E2916-26** (terminology, active; replaces E2916-19e2, which the OSAC Registry still lists): use its terms
  in reports. **ASTM E2763** (Standard Practice for Computer Forensics)
  was withdrawn in 2019: do not cite it.

**UK and European guidance.** It binds no US court, but it is the most detailed free guidance on validating
digital methods and on wording findings, and a defence expert may cite it. All six documents below were read in
full on 2026-11-21, with clause numbers checked against the text. They are paraphrased here:

- UK Forensic Science Regulator (FSR), *Method Validation in Digital Forensics*, FSR-G-218 Issue 2 (2020; an
  accessibility rewrite of Issue 1).
- FSR, statutory *Code of Practice*, Version 2 (May 2025; in force in England and Wales from 2025-10-02;
  replaces Version 1 of 2023).
- FSR, *Development of Evaluative Opinions*, FSR-C-118 Issue 1 (2021).
- ENFSI, *Guidelines for the single laboratory Validation of Instrumental and Human Based Methods in Forensic
  Science*, QCC-VAL-002 Issue 001 (2014-11-10).
- ENFSI, *Guideline for evaluative reporting in forensic science*, approved version 3.0 (2015).
- ENFSI, *Best Practice Manual for the Forensic Examination of Digital Technology*, ENFSI-BPM-FIT-01 version 01
  (November 2015; earlier cited here as BPM-FOT-01).

They cover the same ground as ISO/IEC 27041 and 27042 (both read, above): validation, and analysis and
interpretation, in more detail. What they add:

- **The user owns validation; the developer's records help.** A developer or vendor may supply test data, but
  the organisation using the tool carries the obligation. It must:
  - review those records for relevance and robustness (FSR-G-218 1.1.10, 6.3.2-6.3.4);
  - still show the method works in its own hands (6.3.9);
  - treat the method as novel if the data are missing (6.3.3).
  
  NIST CFTT results help but do not replace this (6.3.8). The Code requires validation of off-the-shelf software
  within the method, or verification of existing validation (97.3.3, 28.1.2). So the project's validation reports
  are the input a lab verifies against, not a substitute for its own work. Workstream D says so plainly.
- **Validate the features used, as part of a method** (FSR-G-218 3.1.1, 4.1.5). ENFSI-BPM-FIT-01 says the same
  (1.1, 6.1, 6.6): tool functions are verified within a validated process. Functions such as acquisition and
  hashing are trusted implicitly, so they come first in verification. One report per function (Workstream B)
  fits this.
- **Every change is a risk.** Methods are validated to a specific configuration: any change to hardware,
  firmware, script or operating system may invalidate the validation (Code 97.4.10). Even a patch can give a
  plausible but wrong date stamp (97.4.11). So:
  - a change gets a risk assessment and targeted testing, or full revalidation when results may change (Code
    24.9.18-24.9.19; FSR-G-218 6.1.3, 6.4.3);
  - the implementation plan covers configuration management, dependencies, bug handling and patch control (Code
    97.4.12).
  
  This is Workstream A's case for numbered releases and per-function change notes, put more strongly than any US
  source puts it.
- **Incompleteness is the main risk.** FSR-G-218 calls it the commonest digital risk, one that can hide
  exculpatory data (5.1.4, 5.1.8). It also says:
  - no acceptance criterion of 100% except on a dataset built for the test (7.3.3);
  - a precise timestamp is not thereby accurate (7.3.2);
  - uncertainty that is not mitigated is reported with the results (7.3.4).
  
  The Code's risk examples (97.4.1-97.4.5) are altering evidence, missing or wrong data, and wrongly judging
  media unreadable, and it advises a formal method such as failure mode and effects analysis (FMEA). These feed
  Workstream C.
- **Error rates for found or not-found results.** Most cdexp functions are qualitative: a file is listed or not,
  a record is recovered or not. QCC-VAL-002 (3.3) measures such methods by:
  - the false positive rate, FP/(TN+FP);
  - the false negative rate, FN/(TP+FN);
  - a threshold below which results turn inconclusive (for example, the smallest fragment recovered);
  - within-lab reproducibility.
  
  Its Appendix 1 is a template for the validation plan and report.
- **Fact versus opinion.** "Tool X found no files containing Y" is a fact; "the disk holds no such files" is an
  opinion, because it rests on how effective the tool is (FSR-C-118 15.2.2-15.2.3). Investigative and technical
  reporting state what the tool did and found (C-118 3.1.8, 9.1.44). An evaluative opinion weighs a pair of
  mutually exclusive propositions, normally with a likelihood ratio and a verbal scale (C-118 8.2-8.5; ENFSI
  evaluative guideline 3.13-3.14; Code 31.4.8-31.4.9). C-118 names digital forensics as in scope (3.1.7). cdexp's
  outputs are observations: their labels and wording must not carry inferences (Workstream D).
- **Records.** The Code keeps a validation report for 30 years after the method was last used (24.10.1), and
  wants independent evaluation and sign-off (24.11). FSR-G-218 asks for a short completion statement as well as
  the report (8.2.1). The statement gives approved uses, limits, and the circumstances where use is not advisable
  (Code 24.13.3).

**Other US obligations a deployment may carry**: FBI CJIS Security Policy v6.1 (2026-06-25; encryption, audit logging, access
control on analysis workstations and cloud storage); 18 U.S.C. 3509(m); the Stored Communications Act (18 U.S.C.
2703: snapshot preservation by the tool does not replace legal process for provider-held data); Sedona Conference
*Commentary on ESI Evidence & Admissibility*, 2nd ed. (2020) on hash comparison and 902(13)/(14).

## 3. Workstream A: build identity and reproducibility

A result is only as defensible as the ability to say which build made it, and to make it again.

Where it stands (2026-11-21): items 1 and 2 are done (`cdexp/build.py`). `cdexp --version` gives the version with
the commit and `.dirty`; it is stamped on the manifest's `tool_version`, an `OUTPUT.provenance.json` beside each
`--output` file (with the parser libraries' versions and the file's SHA-256), the index's metadata, a session line
in `audit.jsonl` and `preserve` records. Not stamped yet: the GUI's analysis downloads, and output to stdout. The
index can be rebuilt from the page cache, and the cache holds the bytes read (good for reproduction).

1. **Version every build exactly.** The version string carries the commit (for example `0.1.0.dev0+g120da3fc`) and
   whether the tree had uncommitted changes. `cdexp --version`, `cdexp about` and the GUI show it.
2. **Stamp every output.** Add `tool_version` (with commit) to the export manifest, to each analysis's summary and
   CSV/JSON header, to `audit.jsonl`'s first line per session, and to the index metadata. Record the versions of the
   libraries that parsed the data (dissect.* and others), since a parser is part of the method.
3. **Releases.** Numbered releases with release notes that list behavior changes in parsers (NIST IR 8354's
   "changes across versions" limit applies to the tool too), a lock file of dependency versions, published hashes
   of release artifacts, and signed tags. A practitioner validates a release, not a commit. For an accredited lab
   this is a requirement, not a convenience: under ANAB AR 3125 (7.2.2.2, note) a change to data analysis is a
   change to the validated method, so the lab must be able to tell, from the release notes, which functions a new
   release changed.
   Done on 2026-11-23, on the owner's decision (`tools/release.py`, `cdexp/release.py`, docs/releasing.md): signed
   tags and a signed SHA256SUMS by an SSH key held in 1Password; the lock files; the notes' changed functions
   found from the code each function's tests ran, against the last tag.
4. **Reproduce a run.** A documented procedure, and a test, showing that the same release on the same image gives
   byte-identical analysis output (or states what legitimately differs: run times, temporary paths).
5. **Examination record.** A per-case log the tool writes as it works: each command or GUI action, its options,
   the image and volume, the build, start and end times, and what was exported. It supports Rule 16 and Rule 26
   disclosures ("facts or data considered") and FRE 705 cross-examination. It is not the examiner's
   contemporaneous notes, which remain the examiner's own. Make it tamper-evident: each entry carries the hash of
   the one before, so an added, changed or missing entry shows (ILAC G19 3.5). Done on 2026-11-21 (`cdexp case`,
   `cdexp/case.py`), for the CLI and the GUI's requests that read or export evidence (the viewing log).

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
Each report also covers what FSR-G-218 asks of one (7.2.1, 8.1.1):
- the requirement tested;
- what is and is not validated;
- whether each output is a fact, a technical interpretation or an opinion;
- stress data: unusual character sets, formats, volumes, and corrupt input (ENFSI-BPM-FIT-01 4.3);
- each test's expected and actual result;
- the limits of the test data;
- a verdict: fully approved, partially accepted, or not recommended.

ENFSI-BPM-FIT-01's Appendix F lists the questions to ask of a tool, such as whether it shows deleted data and puts
deleted files under the right parent. Use it as a checklist per function.
Each report also states the validation characteristics ILAC G19 (3.10) lists, where they apply: the scope and
limits; accuracy (does it read what the reference tool reads); repeatability and reproducibility (same result on
reruns and on each platform); robustness (damaged and hostile input); the limit of detection (for example, the
smallest fragment a carver or a deleted-file reader recovers); and the false positives and false negatives seen.

Acceptance: every function a practitioner may testify about has a current report, and the reports' scripts run in
CI on each release.

## 5. Workstream C: error mitigation analysis and the limitations register

Following ASTM E3016-18 and SWGDE 12-Q-001, one table per function: the sources of error (parser
misinterpretation, unsupported structures, damaged or hostile input, version differences, environment), what
mitigates each (the validation tests, cross-checks against a second tool, the reader's own consistency checks and
problem notes, refusal on malformed input), and what remains.

- **Error rates** where they can be computed: hash and image verification (exact by construction, tested);
  listing and recovery counts against ground truth on each dataset (files found, missed, misattributed), stated
  as false positive and false negative rates (QCC-VAL-002 3.3). Elsewhere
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
   the GUI or `cat`) if the examination record does not already capture it. Three opinions (read in full on
   2026-11-21) shape this material:
   - *United States v. Wilson*, 13 F.4th 961 (9th Cir. 2021): an officer's warrantless opening of files that a
     provider had reported on an automated hash match, unseen by any person, was not excused by the private search
     doctrine. A hash match supports applying for a warrant; it is not authority to open the file. The circuits are
     split (*Reddick*, 5th Cir. 2018, and the Sixth Circuit's *Miller* went the other way). For the tool: a hash
     hit (a known-bad set registered with `cdexp hashsets`) should be reported as a hit without opening or
     previewing the file, so the examiner decides whether they have authority to view it, and the viewing log
     records when they do. Checked 2026-11-21: the GUI previews nothing. It has no content view, thumbnail or
     preview; opening a file downloads it, and the Hash sets results offer no open action. With a case open each
     download is recorded (`evidence-handling.md`, "Hash-set hits and viewing").
   - *United States v. Ganias*, 824 F.3d 199 (2d Cir. 2016, en banc): the court decided on good faith and expressly
     left open whether keeping mirrored drives beyond a warrant's scope, and searching them later under a second
     warrant, violates the Fourth Amendment. The panel's contrary holding (755 F.3d 125, 2014) has no
     precedential force. For the tool: an image may be kept and searched again later, so each search's scope and
     authority should be recorded per search (the examination record), not once per image.
   - *United States v. Warshak*, 631 F.3d 266 (6th Cir. 2010): a subscriber has a reasonable expectation of privacy
     in email contents held by a provider, so compelling them needs a warrant; the evidence came in on good-faith
     reliance on the Stored Communications Act. For the tool: snapshot preservation and reading of cloud disks do
     not replace the legal process for provider-held content; the documentation says so.
4. **Deployment notes for CJIS and similar environments**: where data and caches are stored, encryption at rest
   (the cache is plaintext today), access control, and the audit logs the tool writes; what the deploying agency
   must add.
5. **Operating procedures** (SOP) for common examinations, so "standards controlling operation" has a document
   to point to.
6. **Wording of findings**: a short guide drawn from FSR-C-118 and the ENFSI evaluative guideline.
   - What cdexp shows is observation ("the tool listed 12 deleted entries under X").
   - Conclusions about what happened are opinion. They need propositions and a statement of the tool's limits,
     not the tool's word.
   - Check cdexp's own labels and messages for wording that states an inference as fact.
7. **What a lab must still do**: the project's validation reports are records to review and verify against
   (FSR-G-218 6.3, ILAC G19 3.10). They do not replace the lab's own validation or verification.
8. Extend `docs/forensics/evidence-handling.md` with the above, and keep its existing sections (what touches the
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

- ~~Whether to start numbered, signed releases~~ (decided 2026-11-23: yes; signed tags, published as tags only for
  now).
- Downloads: CFReDS images beyond those already kept, NIST Federated Testing suites, NSRL RDS sample.
- Outreach: NIST CFTT, a validating laboratory, publication.
- Whether to encrypt the local cache and index at rest (CJIS-type deployments).
- Legal review: this plan maps rules to records; counsel should review the practitioner materials before they
  are published.

## Open items

To check before relying on this plan:

- Clause-level requirements of ISO/IEC 17025:2017 (a paid standard, not bought; AR 3125 and ILAC G19 give its
  forensic application). ISO/IEC 27041 and 27042 were read in full on 2026-11-22. ANAB AR 3125 (2023) was read in full on 2026-11-21; check ANAB for a newer edition before citing it.
- Dates and versions, as checked on 2026-11-21 (most from official file names and search listings, not the pages
  opened in full; confirm before citing): FRE 702 amendment effective 2023-12-01 (N.D. Ga. notice of the
  amendments); FRE 107 and amended 1006 effective 2024-12-01 (uscourts.gov, *Federal Rules of Evidence, December 1,
  2024*); Fed. R. Crim. P. 16 expert disclosures effective 2022-12-01 (uscourts.gov rules book; a Tenth Circuit
  opinion says so); CJIS Security Policy v6.1 dated 2026-06-25 (FBI file `cjis_security_policy_v6-1_20260625.pdf`;
  some states still audit against v5.9.5); ASTM E3016-18 active (store.astm.org); ASTM E2916-26 active; SWGDE's
  current list shows 18-Q-001 v2.1 as the newest; the DOJ CCIPS search and seizure manual's newest listed edition
  is 2009.
- The OSAC Registry lists SWGDE 18-Q-001 v1.0; SWGDE's current version is 2.1.
- *Wilson*, *Ganias* and *Warshak* were read in full on 2026-11-21 (slip opinions from the Ninth Circuit and
  govinfo.gov); their later history (certiorari, later circuit decisions) was not confirmed from a primary source.
- No federal case was found on an open-source forensic examiner's reliability, or on cloud-snapshot evidence.
- The state-test list in section 1 is from secondary sources, apart from Florida's statute. Confirm each state's
  rule text and leading case before citing it. Most uncertain: Missouri (civil versus criminal), Minnesota
  (whether its rule now states Frye-Mack), Maryland's 2024 decision on the amended rule, and which states adopted
  the 2023 FRE 702 wording.
- CJIS Security Policy text.
- FSR-C-118 set full compliance for October 2026; check the Regulator's current notices for whether that date
  held. The ENFSI validation and evaluative guidelines are from 2014 and 2015; check enfsi.eu for newer editions.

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
- ANAB AR 3125, *Accreditation Requirements for Forensic Testing and Calibration* (2023, effective 2023-02-01):
  https://anab.ansi.org/standard/ar-3125
- UK FSR-G-218, Issue 2 (2020): https://www.gov.uk/government/publications/method-validation-in-digital-forensics
- UK FSR Code of Practice, Version 2 (in force 2025-10-02): https://www.gov.uk/government/publications/forensic-science-activities-statutory-code-of-practice-version-2
- UK FSR-C-118, Development of Evaluative Opinions (2021): https://www.gov.uk/government/publications/development-of-evaluative-opinions
- ENFSI QCC-VAL-002 (2014): https://enfsi.eu/wp-content/uploads/2017/06/Guidance-QCC-VAL-002.pdf
- ENFSI Guideline for Evaluative Reporting, v3.0 (2015): https://enfsi.eu/wp-content/uploads/2016/09/m1_guideline.pdf
- ENFSI-BPM-FIT-01 (2015): https://enfsi.eu/wp-content/uploads/2016/09/1._forensic_examination_of_digital_technology_0.pdf
- ILAC G19:06/2022, *Modules in a Forensic Science Process*: https://ilac.org/publications-and-resources/ilac-guidance-series/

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
- United States v. Wilson, 13 F.4th 961 (9th Cir. 2021): https://cdn.ca9.uscourts.gov/datastore/opinions/2021/09/21/18-50440.pdf
- United States v. Ganias, 824 F.3d 199 (2d Cir. 2016) (en banc): https://www.govinfo.gov/content/pkg/USCOURTS-ca2-12-00240/pdf/USCOURTS-ca2-12-00240-1.pdf ;
  panel, 755 F.3d 125 (2014): https://www.govinfo.gov/content/pkg/USCOURTS-ca2-12-00240/pdf/USCOURTS-ca2-12-00240-0.pdf
- United States v. Warshak, 631 F.3d 266 (6th Cir. 2010): https://www.govinfo.gov/content/pkg/USCOURTS-ca6-08-03997/pdf/USCOURTS-ca6-08-03997-0.pdf
- Fed. R. Crim. P. 16: https://www.law.cornell.edu/rules/frcrmp/rule_16 ; 41: https://www.law.cornell.edu/rules/frcrmp/rule_41
- Fed. R. Civ. P. 26: https://www.law.cornell.edu/rules/frcp/rule_26 ; 34: https://www.law.cornell.edu/rules/frcp/rule_34 ;
  37: https://www.law.cornell.edu/rules/frcp/rule_37
- 18 U.S.C. 3509: https://www.law.cornell.edu/uscode/text/18/3509 ; 2703: https://www.law.cornell.edu/uscode/text/18/2703
- Sedona Conference, Commentary on ESI Evidence & Admissibility, 2nd ed.: https://thesedonaconference.org/sites/default/files/publications/ESI%20Evidence%20and%20Admissibility%20October%202020.pdf
- DOJ CCIPS documents: https://www.justice.gov/criminal/criminal-ccips/ccips-documents-and-reports
