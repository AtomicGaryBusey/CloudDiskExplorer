"""Validation reports per function, generated from the test suite (standards item 7, plan workstream B).

ISO/IEC 27041 5.8.3 asks that each function's requirements be published with the tests that show them met; ENFSI
QCC-VAL-002 3.3 asks for false positive and false negative rates where they can be computed; ILAC G19 3.10 lists the
characteristics a validation states (scope, accuracy, repeatability, reproducibility, robustness, limit of detection)
and asks for a procedure a lab can rerun to verify. FSR-G-218 7.2.1 asks each report to say what is and is not
validated and whether an output is a fact or an interpretation.

FUNCTIONS is the published part: each function's requirements, the expected result of each, and the tests (nodes of
tests/) that check it. `cdexp validation` prints it from any install. `cdexp validation --run` needs a source checkout
with pytest: it runs the cited tests, with this module loaded as a pytest plugin to collect each test's outcome and
the ground-truth counts some tests record, and writes one report per function (JSON and Markdown) with the build, the
platform, each requirement's expected and actual result, the anomalies, the error rates measured and a verdict.

The tests are the developers' own (27041 7.2): the reports say so, and a lab reruns them to verify, it does not take
them as its own validation. NOT_COVERED lists the functions with no report yet (27041 5.7.2).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import build

PACKAGE = Path(__file__).resolve().parent
RESULTS_ENV = "CDEXP_VALIDATION_RESULTS"     # where the plugin writes each test's outcome
CODE_ENV = "CDEXP_VALIDATION_CODE"           # where the plugin writes the code each test ran (releases)
GROUND_TRUTH = "ground_truth"                # the user property a test records its counts under


@dataclass(frozen=True)
class Requirement:
    id: str
    requirement: str        # what the function must do
    expected: str           # the result the tests expect
    tests: tuple[str, ...]  # tests/FILE.py::NAME (every parameter of a parametrized test)
    output: str = "fact"    # what the output is (FSR-G-218): "fact" (read from the evidence) or "interpretation"


@dataclass(frozen=True)
class Function:
    id: str
    name: str
    commands: str
    scope: str              # what is validated
    not_validated: str      # what is not
    datasets: str           # the test data and where its expected results come from
    requirements: tuple[Requirement, ...]
    characteristics: dict = field(default_factory=dict)    # ILAC G19 3.10, in words: which tests bear on each
    limits: tuple[str, ...] = ()                            # ids in cdexp.limits.KNOWN


CHARACTERISTICS = ("accuracy", "repeatability", "reproducibility", "robustness", "limit_of_detection")
_NOT_ASSESSED = "not assessed"
_REPEAT = ("not assessed by one run: run the reports again and compare the two runs (cdexp validation --compare "
           "RUN RUN; the tests use fixed data, no clock or random input unless seeded)")
_REPRODUCE = ("not assessed: the same tests on Linux, macOS and Windows are standards item 8 (the per-platform "
              "differences known are in docs/platforms.md)")

FUNCTIONS: list[Function] = [
    Function(
        "ewf", "E01 (EWF) images: reading and verification", "info, check-image, and every command on an .E01",
        "the bytes of the disk an EnCase, FTK or linen EWF image holds; the MD5 and SHA-1 it stores, compared",
        "Ex01 and Lx01 (their own tests, no report yet); images over the fixtures' size; encrypted Ex01",
        "tests/fixtures/ewf: images EnCase 6, FTK Imager and linen 6 made, single and split; dissect.evidence's "
        "reader as the independent reference for their bytes",
        (
            Requirement("ewf-1", "Read the same bytes as an independent EWF reader",
                        "every fixture reads byte for byte as dissect.evidence reads it, at the size it gives",
                        ("tests/test_ewf_crosscheck.py::test_both_readers_give_the_same_bytes",)),
            Requirement("ewf-2", "Verify an image against the hashes it stores",
                        "check-image prints \"md5 check: matches\", \"sha1 check: matches\" and \"verified: True\"",
                        ("tests/test_ewf.py::test_check_image_verifies_and_reports",)),
            Requirement("ewf-3", "Refuse a damaged chunk rather than return other bytes",
                        "reading a chunk that fails its Adler-32 raises an error naming it; other chunks still read; "
                        "check-image fails; dissect.evidence, by contrast, returns the changed byte",
                        ("tests/test_ewf.py::test_a_damaged_chunk_is_an_error_and_check_image_fails",
                         "tests/test_ewf_crosscheck.py::"
                         "test_a_damaged_stored_chunk_is_refused_by_ours_and_read_as_other_bytes_by_theirs")),
            Requirement("ewf-4", "Refuse a set with a segment missing or from another image",
                        "\"segment 2 is missing\", \"is segment 1 of its set, not 2\", \"belongs to another image\"",
                        ("tests/test_ewf.py::test_a_missing_or_foreign_segment_is_refused",
                         "tests/test_ewf.py::test_a_segment_of_another_image_is_refused")),
            Requirement("ewf-5", "Name the files in a damaged range",
                        "check-image names the files whose data lies in a chunk that fails",
                        ("tests/test_ewf.py::test_check_image_names_the_files_in_a_damaged_range",)),
        ),
        {"accuracy": "ewf-1 (against dissect.evidence) and ewf-2 (against the hashes the imager stored)",
         "robustness": "ewf-3, ewf-4: damaged chunks and wrong segments are refused; tests/fuzz covers more",
         "limit_of_detection": "ewf-3: a two-byte change in one stored chunk is found"},
    ),
    Function(
        "vhdx", "VHD and VHDX images, differencing chains and Hyper-V checkpoints", "every command on a .vhd/.vhdx",
        "the bytes of the virtual disk, through dynamic, fixed and differencing files, log replay and VHD Sets",
        "VHDX files over the fixtures' size; a log with more than the entries the fixtures hold",
        "qemu-made VHD and VHDX files holding a known raw disk (tests/fixtures/make-vhdx.sh); chains and checkpoints "
        "Windows made, with the SHA-256 of each file Windows saw in each layer",
        (
            Requirement("vhdx-1", "Read the virtual disk byte for byte",
                        "no byte differs from the raw disk the file was made from",
                        ("tests/test_vhdx.py::test_reads_the_disk_inside_byte_for_byte",
                         "tests/test_vhdx.py::test_dynamic_vhd_reads_the_disk_inside")),
            Requirement("vhdx-2", "Replay an unreplayed log in memory, without writing to the file",
                        "the 64 KiB the log holds read as written; the file's bytes unchanged",
                        ("tests/test_vhdx.py::test_replays_the_log_in_memory",)),
            Requirement("vhdx-3", "Refuse what the specification says to refuse",
                        "no signature, no valid header: refused with the reason",
                        ("tests/test_vhdx.py::test_refuses_what_the_specification_says_to_refuse",)),
            Requirement("vhdx-4", "Read each layer of a chain as Windows saw it",
                        "every file's SHA-256 in every layer is the one Windows recorded",
                        ("tests/test_vhdx.py::test_every_windows_layer_reads_as_windows_saw_it",
                         "tests/test_vhdx.py::test_hyperv_checkpoints_read_as_windows_saw_each_step")),
            Requirement("vhdx-5", "Refuse a child whose parent changed",
                        "a checkpoint whose parent no longer matches is refused",
                        ("tests/test_vhdx.py::test_hyperv_checkpoint_refused_when_its_parent_changed",)),
        ),
        {"accuracy": "vhdx-1 (against the raw disk) and vhdx-4 (against Windows' own file hashes)",
         "robustness": "vhdx-3, vhdx-5"},
    ),
    Function(
        "hashset", "Hash-set matching (known good and known bad)", "hashset, hashsets",
        "a match of each file's MD5, SHA-1 or SHA-256 against md5sum lists, hashdeep CSV and NSRL RDS v3 databases",
        "the PostgreSQL store (its own tests need a server); sets larger than the fixtures; NSRL's own data",
        "tests/fixtures/ntfs-meta.img.gz: three of its files placed in three sets, the rest in none (ground truth)",
        (
            Requirement("hashset-1", "Match each file against each set form, and only the files in a set",
                        "exactly the three files placed in sets are matched, each with the right verdict, set and "
                        "hash kind; no other file is matched",
                        ("tests/test_hashset.py::test_three_forms_three_verdicts",)),
            Requirement("hashset-2", "A file in both kinds of set is known bad",
                        "verdict known-bad; files over --max-size are not hashed and say so",
                        ("tests/test_hashset.py::"
                         "test_a_file_in_both_kinds_is_known_bad_and_big_files_can_be_skipped",)),
            Requirement("hashset-3", "Look NSRL RDS v3 up by its SHA-256 index, and not match on an unindexed hash "
                        "alone", "only the SHA-256 match is returned; the MD5 of another row is not a match",
                        ("tests/test_hashset.py::test_nist_rds_v3_is_looked_up_through_its_sha256_index",)),
            Requirement("hashset-4", "Refuse a set it cannot read rather than match nothing silently",
                        "each malformed set is refused with its reason",
                        ("tests/test_hashset.py::test_set_forms_and_refusals",)),
        ),
        {"accuracy": "hashset-1 records its ground truth: files matched against files placed in sets",
         "limit_of_detection": "not applicable: a hash matches or it does not"},
    ),
    Function(
        "grep", "Keyword, regular expression and byte search", "grep",
        "text (UTF-8 and UTF-16LE), regular expressions and hex patterns in a file or a volume's bytes, across the "
        "boundaries the reads are split at",
        "search inside compressed or encoded files; free-search and yara (no report yet); slack (not searched here)",
        "synthetic buffers with patterns at known offsets",
        (
            Requirement("grep-1", "Find every match once, wherever the reads are split",
                        "the same offsets for every split size from 1 to 40 bytes",
                        ("tests/test_grep.py::test_matches_across_every_split_are_found_once",)),
            Requirement("grep-2", "Regular expressions, hex patterns and case folding",
                        "the expected offsets; a 3,002-byte match across three reads; a bad expression refused",
                        ("tests/test_grep.py::test_regex_hex_and_case",)),
            Requirement("grep-3", "Stop at the hit limit and say so",
                        "the last hit kept is marked \"more\"; context shown around the hit",
                        ("tests/test_grep.py::test_hit_limit_and_context",)),
            Requirement("grep-4", "The command searches a disk's files",
                        "the grep command finds the seeded text in the files that hold it",
                        ("tests/test_grep.py::test_the_grep_command",)),
        ),
        {"accuracy": "grep-1, grep-2 (offsets known by construction)",
         "limit_of_detection": "grep-1: a match split at any byte is found"},
    ),
    Function(
        "fat-deleted", "Deleted files and folders on FAT", "ls --deleted, cat, stat, fat-orphans",
        "deleted entries Windows left on FAT12/16/32, their names, first characters and contents, and orphaned "
        "directories",
        "fragmented deleted files (their contents are not read: contiguity is assumed and said); exFAT (its own "
        "tests, no report yet)",
        "tests/fixtures/fat-deleted-windows.tar.xz: volumes Windows wrote and deleted from, with the names and "
        "contents it deleted (ground truth), and a copy of one taken before the deletion",
        (
            Requirement("fat-1", "List and read the files and folders Windows deleted",
                        "the six deleted names, the lost first character shown as ?, and their contents",
                        ("tests/test_fatdeleted.py::test_windows_fat16_deletions",)),
            Requirement("fat-2", "Find a FAT32 file whose high cluster bits Windows cleared, and say it is inferred",
                        "the contents read from the one non-blank candidate, and stat says \"inferred\"",
                        ("tests/test_fatdeleted.py::test_windows_clears_fat32s_high_cluster_bits",),
                        "interpretation"),
            Requirement("fat-3", "Recover an orphaned directory's entries",
                        "fat-orphans lists the orphan's files with their hashes; the bytes match the cluster read raw",
                        ("tests/test_fatdeleted.py::test_orphaned_directory",)),
            Requirement("fat-4", "Tie a long name to its entry only when its checksum matches",
                        "a matching checksum gives the name and first character; another entry's name is flagged",
                        ("tests/test_fatdeleted.py::test_long_name_recovery_rules",), "interpretation"),
            Requirement("fat-5", "Name an overwritten FAT and search for what it held",
                        "the overwritten table is named and the search counted",
                        ("tests/test_fatdeleted.py::test_an_overwritten_fat_is_named_and_searched",)),
        ),
        {"accuracy": "fat-1 records its ground truth: deleted names found against the names Windows deleted",
         "limit_of_detection": "fat-2: a file whose first cluster lost its high 16 bits is still found when only "
                               "one candidate holds data"},
        ("fat-recovery-assumed-contiguous",),
    ),
    Function(
        "listing", "File system listing and extraction (ext4, XFS, NTFS)", "index, ls, find, cat, cp",
        "every file's path and contents on ext4, XFS and NTFS volumes Linux made, read over HTTP range requests as "
        "from a cloud disk",
        "other file systems (their own tests, no report yet); file systems over the fixture's size",
        "tests/fixtures/multi-fs.img.gz with tests/fixtures/manifest.json: the SHA-256 of every file written "
        "(ground truth), made by tests/fixtures/make-images.sh",
        (
            Requirement("listing-1", "List every file and extract its contents",
                        "every manifest path is in the index and its extracted SHA-256 is the manifest's",
                        ("tests/test_filesystems.py::test_index_and_extract_every_file",)),
            Requirement("listing-2", "The prefetching index is the plain walk's",
                        "the same index with and without the prefetch planners",
                        ("tests/test_filesystems.py::test_planner_index_matches_plain_walk",)),
            Requirement("listing-3", "A deleted NTFS entry is listed as deleted, and a stream is read",
                        "the deleted file is flagged deleted; Zone.Identifier reads as written",
                        ("tests/test_filesystems.py::test_ntfs_deleted_entry_and_stream",)),
        ),
        {"accuracy": "listing-1 records its ground truth: files found and matching against the manifest"},
    ),
    Function(
        "export", "Export and its manifest", "cp, collect, the GUI's export",
        "the exported bytes, their size and hash in cdexp-manifest.csv, safe names on Windows, deleted entries only "
        "when named",
        "exports over the fixtures' size; the GUI's downloads through the browser (no manifest: standards item 1)",
        "small FAT and multi-file system fixtures with known contents",
        (
            Requirement("export-1", "The manifest's hash is the exported file's",
                        "the SHA-256 in the manifest is that of the bytes written, at the file's size",
                        ("tests/test_cli.py::test_fat_end_to_end",)),
            Requirement("export-2", "The GUI's manifest has the CLI's columns",
                        "the same header", ("tests/test_gui.py::test_cp_manifest_header_matches_gui",)),
            Requirement("export-3", "A deleted entry is exported only when named",
                        "named: exported; a recursive copy without the flag leaves it out",
                        ("tests/test_regressions.py::test_cp_copies_explicitly_named_deleted_entry",
                         "tests/test_regressions.py::test_cp_recursive_skips_deleted_without_flag")),
            Requirement("export-4", "Names Windows cannot hold are made valid and distinct, and the manifest says why",
                        "valid, distinct names; the renamed row gives the reason",
                        ("tests/test_ntfs_tricks.py::test_windows_export_names_are_valid_and_distinct",
                         "tests/test_regressions.py::test_a_renamed_export_says_why_in_the_manifest")),
            Requirement("export-5", "Stop before the destination disk fills",
                        "the export stops and says so", ("tests/test_archives.py::test_an_export_stops_before_it_fills_the_disk",)),
            Requirement("export-6", "A file that could not be copied has a manifest row saying so",
                        "its notes begin NOT EXPORTED with the reason; no size, hashes or output; the others' rows "
                        "are whole",
                        ("tests/test_cli.py::test_a_file_that_fails_to_export_has_a_manifest_row_saying_so",)),
        ),
        {"accuracy": "export-1 (the hash is recomputed by the test from the bytes written)"},
        ("efs-ciphertext", "cloud-placeholder"),
    ),
    Function(
        "registry", "Windows registry hives", "reg, timezone, and the analyses that read hives",
        "keys, values and their written times; transaction logs replayed in sequence with their hashes checked",
        "hives from every Windows version (the fixtures are written by tests/hivewriter.py, checked against regipy); "
        "deleted keys and values",
        "hives tests/hivewriter.py writes, read by regipy as an independent check; Marvin32's published test vectors",
        (
            Requirement("reg-1", "The test hives are hives an independent parser reads",
                        "regipy reads the value written", ("tests/test_registry.py::test_the_writer_makes_hives_regipy_reads",)),
            Requirement("reg-2", "Read values, types and written times",
                        "each value's type and data and the key's written time as written",
                        ("tests/test_registry.py::test_key_json_reads_values_and_times",)),
            Requirement("reg-3", "Replay new-format logs in sequence, each entry only if its hashes check",
                        "a damaged entry or a gap is not applied, and the notes say why",
                        ("tests/test_registry.py::test_new_format_logs_are_replayed_in_sequence_with_hashes_checked",
                         "tests/test_registry.py::test_marvin32_matches_published_vectors")),
            Requirement("reg-4", "Use an old-format log only when a write did not finish",
                        "a clean hive ignores its log; a dirty one applies it",
                        ("tests/test_registry.py::test_old_format_log_is_used_only_when_a_write_did_not_finish",
                         "tests/test_registry.py::test_old_format_pages_follow_the_dirty_vector_padded_to_512_bytes")),
            Requirement("reg-5", "Refuse what is not a hive", "an error, not an empty hive",
                        ("tests/test_registry.py::test_not_a_hive",)),
        ),
        {"accuracy": "reg-1 (regipy), reg-3 (Marvin32's published vectors)", "robustness": "reg-3, reg-5"},
    ),
    Function(
        "sqlite", "SQLite records, live and deleted", "sqlite, and the analyses that read SQLite",
        "live rows, deleted rows left in pages and on the freelist, and rows in the -wal, on databases SQLite writes",
        "databases with secure_delete on (nothing is left to recover); every schema form; published SQLite recovery "
        "test cases (a download that needs the owner)",
        "databases SQLite writes in each test, with the rows inserted and deleted known (ground truth)",
        (
            Requirement("sqlite-1", "Read live rows and a deleted row", "the live rows as live, the deleted one as "
                        "deleted with its values", ("tests/test_sqlitecarve.py::test_live_and_deleted_rows_of_a_database_file",)),
            Requirement("sqlite-2", "Read rows from the -wal, and an older copy of a page",
                        "the rows only the -wal holds; the older copy marked \"older copy\"",
                        ("tests/test_sqlitecarve.py::test_a_database_written_over_is_read_from_its_wal",
                         "tests/test_sqlitecarve.py::test_an_older_copy_of_a_page_in_the_wal")),
            Requirement("sqlite-3", "Recover a dropped table's rows from the freelist",
                        "at least 30 of the 40 rows, every one marked deleted",
                        ("tests/test_sqlitecarve.py::test_a_dropped_tables_rows_on_the_freelist",)),
            Requirement("sqlite-4", "No false rows from bytes that only look like numbers",
                        "no row of the integer table from a page of patterned bytes",
                        ("tests/test_sqlitecarve.py::test_no_false_rows_from_numbers_alone",)),
            Requirement("sqlite-5", "Damaged databases do not raise", "no exception on randomly damaged pages",
                        ("tests/test_sqlitecarve.py::test_damaged_databases_do_not_raise",)),
        ),
        {"accuracy": "sqlite-3 records its ground truth: dropped rows recovered against rows inserted",
         "robustness": "sqlite-5 (seeded random damage)",
         "limit_of_detection": "sqlite-3: rows of a dropped table are recovered while their pages are on the "
                               "freelist; a reused page loses them"},
    ),
    Function(
        "timeline", "Timelines (bodyfile)", "timeline",
        "a bodyfile Sleuth Kit's mactime reads, with every $FILE_NAME time on NTFS",
        "times on file systems other than NTFS and the zip used here; the order of events (mactime's job)",
        "an NTFS fixture with a time-stomped file; a zip with hostile names; mactime, where installed",
        (
            Requirement("timeline-1", "Every $FILE_NAME time is in the timeline",
                        "the stomped file's $FILE_NAME line has its own times",
                        ("tests/test_ntfs_meta.py::test_timeline_has_all_file_name_times",)),
            Requirement("timeline-2", "Names do not break mactime's fields",
                        "11 fields per line; mactime prints the names unchanged",
                        ("tests/test_secreview_terminal.py::test_bodyfile_names_survive_mactime",)),
        ),
        {"accuracy": "timeline-2 runs Sleuth Kit's mactime on the output where it is installed"},
    ),
    Function(
        "deleted", "Deleted files on exFAT, XFS and UDF", "find --deleted-only, ls and cat on exFAT; xfs-deleted; "
        "udf-history",
        "deleted entries listed and their data read where the file system still holds it: exFAT's deleted directory "
        "entries and trees, XFS's freed inodes with their extents, UDF's earlier directory versions on a disc",
        "FAT (its own function, above), NTFS, ext, ReiserFS, F2FS, JFFS2, QNX and ReFS (their own tests, no report "
        "yet); SWGDE's fragmented and partly overwritten cases are not each present; disks larger than the fixtures",
        "an exFAT image macOS wrote and then deleted a tree on (tests/fixtures/exfat-deleted-dirs.img.gz); an XFS "
        "volume Linux wrote and deleted files on, with each file's inode, extents and SHA-256 taken before the "
        "delete (xfs-deleted.json); a UDF disc with folders deleted and renamed between sessions",
        (
            Requirement("deleted-1", "List an exFAT volume's deleted tree and read its files",
                        "the five deleted names, and each deleted file's bytes as written",
                        ("tests/test_exfat_deleted.py::test_a_deleted_tree_is_entered_and_read",)),
            Requirement("deleted-2", "Do not read a deleted exFAT file whose clusters are in use again",
                        "its contents are refused, and why is said",
                        ("tests/test_exfat_deleted.py::"
                         "test_a_deleted_file_whose_clusters_are_in_use_again_is_not_read",)),
            Requirement("deleted-3", "Find XFS's deleted files with their extents and data",
                        "every file deleted is found with the extents and SHA-256 it had before the delete; a file "
                        "made and deleted within one mount is not invented",
                        ("tests/test_xfs_deleted.py::test_the_deleted_files_and_their_data",)),
            Requirement("deleted-4", "Recover a UDF disc's deleted and renamed folders",
                        "the five folders of earlier sessions, 17 files, the earlier names, and a file's data runs "
                        "and SHA-256", ("tests/test_udf_history.py::test_deleted_and_renamed_folders_come_back",),
                        output="interpretation"),
        ),
        {"accuracy": "deleted-1 and deleted-3 record their ground truth: names and files found against those deleted",
         "robustness": "deleted-2: a file whose clusters were reused is refused, not read as other data",
         "limit_of_detection": "deleted-3: a file made and deleted within one mount leaves nothing on XFS and is not "
                               "found"},
    ),
    Function(
        "images", "Other image formats: AFF, AFF4, VMDK, qcow2, DMG and Ex01", "every command on such an image",
        "the bytes of the disk each format holds, against an independent reader or the hashes the image stores",
        "AFF4 Canonical Reference Images (their tests need the images' folder: CDEXP_AFF4_REFERENCE); encrypted "
        "AFF and Ex01; DMG's encrypted forms; images over the fixtures' size",
        "AFF: an image aimage (afflib 3.2.4) made of a USB drive, and its stored MD5, SHA-1 and SHA-256; AFF4: "
        "containers pyaff4 0.34 wrote; VMDK and qcow2: images qemu-img made, against qemu-img's reading; DMG: "
        "images hdiutil made from known files; Ex01: sets libewf's ewfacquire wrote, against the SHA-256 of what "
        "was acquired",
        (
            Requirement("images-1", "AFF: read the disk and verify its stored hashes",
                        "check-image's MD5, SHA-1 and SHA-256 checks match; an NTFS volume is found",
                        ("tests/test_aff.py::test_digital_corpora_ntfs1_gen0",)),
            Requirement("images-2", "AFF: a page that does not decompress is an error, not other bytes",
                        "an error naming the page",
                        ("tests/test_aff.py::test_a_page_that_does_not_decompress_is_an_error_not_other_bytes",)),
            Requirement("images-3", "AFF4: read the disk pyaff4 wrote",
                        "the SHA-256 and size pyaff4 was given, symbolic streams and zero runs included",
                        ("tests/test_aff4.py::test_containers_pyaff4_wrote",)),
            Requirement("images-4", "AFF4: a damaged chunk is an error and a check-image finding",
                        "an error, and check-image names it",
                        ("tests/test_aff4.py::test_a_damaged_chunk_is_an_error_and_a_check_image_finding",)),
            Requirement("images-5", "VMDK: read descriptors, extents and snapshot chains as qemu-img reads them",
                        "each disk's SHA-256 and size as qemu-img gives them",
                        ("tests/test_vmdk.py::test_descriptors_extents_and_snapshot_chains_read_as_qemu_reads_them",)),
            Requirement("images-6", "VMDK: a damaged extent is an error, not wrong data",
                        "errors, never other bytes",
                        ("tests/test_vmdk.py::test_damaged_extents_are_errors_not_wrong_data",)),
            Requirement("images-7", "qcow2: read images as qemu-img reads them",
                        "each image's SHA-256 and size as qemu-img gives them",
                        ("tests/test_qcow.py::test_images_read_as_qemu_reads_them",
                         "tests/test_qcow_snapshots.py::test_each_snapshot_reads_as_qemu_reads_it",
                         "tests/test_qcow_subclusters.py::test_images_with_subclusters_read_as_qemu_reads_them",
                         "tests/test_qcow_datafile.py::test_images_with_a_data_file_read_as_qemu_reads_them")),
            Requirement("images-8", "qcow2: a missing backing file is refused, not read as zeros",
                        "refused with the file's name",
                        ("tests/test_qcow.py::test_a_missing_backing_file_is_refused_not_zeros",)),
            Requirement("images-9", "DMG: every file reads back from each compression kind",
                        "each known file's bytes, from every kind of chunk",
                        ("tests/test_dmg.py::test_every_file_reads_back",)),
            Requirement("images-10", "Ex01: read each set as it was acquired",
                        "each disk's SHA-256 and size as acquired, and the MD5 and SHA-1 the set stores",
                        ("tests/test_ex01.py::test_each_set_reads_as_it_was_made",)),
            Requirement("images-11", "Ex01: damage is an error, never other bytes",
                        "errors", ("tests/test_ex01.py::test_damage_is_an_error_never_other_bytes",)),
        ),
        {"accuracy": "images-3, -5, -7 and -10 against an independent writer's or reader's hashes; images-1 against "
                     "the hashes the image stores",
         "robustness": "images-2, -4, -6, -8 and -11: damage and missing parts are errors, never other bytes"},
    ),
    Function(
        "search", "Content search: YARA rules and free-space search", "yara, free-search",
        "YARA rules over the volume's files (yara-x), with each match's offsets; a text or byte search of a "
        "volume's free space only (ext, NTFS, FAT, exFAT), in UTF-8 and UTF-16LE",
        "YARA's own rule engine (yara-x's); free-search's hits on NTFS, FAT and exFAT (its own tests cover them); volumes larger than the "
        "fixtures",
        "files written with known contents and rules matching some of them; an ext volume with a phrase planted in "
        "free blocks (one across a block edge, one in UTF-16LE) and in a live file's block",
        (
            Requirement("search-1", "Report each file each rule matches, with the match's offset",
                        "the five (file, rule) pairs, with offsets, tags and meta; unreadable files counted",
                        ("tests/test_yara.py::test_the_yara_command",)),
            Requirement("search-2", "Rules that do not compile or are missing are refused",
                        "an error naming the rule file",
                        ("tests/test_yara.py::test_rules_that_do_not_compile_or_are_missing",)),
            Requirement("search-3", "Find a phrase in free blocks only, in both encodings and across a block edge",
                        "the three planted copies in free blocks; not the one in a live file's block",
                        ("tests/test_freesearch.py::test_free_blocks_only_in_both_encodings",)),
            Requirement("search-4", "A match across the edge of two read windows is found once",
                        "one hit", ("tests/test_freesearch.py::"
                                    "test_windows_split_a_long_run_and_still_find_a_match_across",)),
            Requirement("search-5", "Skipping blocks an image never stored changes no hit",
                        "the same hits and context as a whole read, on data with unstored gaps and the patterns "
                        "planted across their edges; a pattern of zeros reads everything",
                        ("tests/test_freesearch.py::test_skipping_what_an_image_never_stored_finds_the_same_hits",
                         "tests/test_freesearch.py::test_a_pattern_that_matches_zeros_reads_everything")),
        ),
        {"accuracy": "search-3 records its ground truth: hits against the copies planted in free blocks",
         "limit_of_detection": "search-3: a phrase that crosses a block edge is found"},
    ),
    Function(
        "carving", "Picture carving with PhotoRec", "carve",
        "pictures (JPEG, PNG, GIF, BMP, TIFF) carved from a disk or a volume by PhotoRec, CGSecurity's carver, which "
        "a public tool-testing program has tested on these images; cdexp's own part: the bytes PhotoRec is given, each carved file's "
        "byte runs mapped back to the disk and the volume, its hashes and its manifest row",
        "PhotoRec's carving itself beyond the cases below (that program's published reports on PhotoRec are its validation); file "
        "types other than the five; carving free space only (the whole disk or volume is carved); images over the "
        "fixtures' size",
        "pictures Pillow writes, laid out on a raw disk and in an MBR partition at known offsets; a public tool-testing "
        "program's graphic file carving images (eight raw images of 50 pictures, contiguous, with filler, fragmented in order "
        "and out of it, braided, partial and shifted off sector boundaries), when CDEXP_CARVING_IMAGES names their "
        "folder, against that program's published results for PhotoRec 7.0-WIP (July 2014)",
        (
            Requirement("carve-1", "Each carved file's runs are its bytes on the disk",
                        "each picture carved byte for byte; its disk runs read back give its bytes; manifest rows "
                        "with command carve and the PhotoRec version",
                        ("tests/test_carve.py::test_a_raw_disk_is_carved_and_each_files_runs_are_its_bytes_on_the_disk",)),
            Requirement("carve-2", "A volume's runs are given in the volume and on the disk",
                        "volume runs from the volume's start, disk runs from the disk's; the temporary copy deleted",
                        ("tests/test_carve.py::test_a_volume_is_copied_for_photorec_and_its_runs_are_given_on_the_disk_too",)),
            Requirement("carve-3", "PhotoRec's report is read safely, a file's runs trimmed to its size",
                        "runs of the file's own bytes; a thumbnail listed with its parent; a name not PhotoRec's, and "
                        "a document type or entity, refused",
                        ("tests/test_carve.py::test_photorecs_report_is_read_with_its_runs_trimmed_and_odd_names_refused",
                         "tests/test_carve.py::test_without_photorec_it_says_how_to_get_it")),
            Requirement("carve-4", "On published graphic carving test images, PhotoRec's published results are met",
                        "contiguous pictures, with filler or none, all carved complete (47 of 47 with thumbnails, as "
                        "the published report); none found off sector boundaries (as there); no false positive in any image",
                        ("tests/test_carve.py::test_published_graphic_carving_images",), output="interpretation"),
        ),
        {"accuracy": "carve-1 and carve-2 against pictures at known offsets; carve-4 against the published results "
                     "and the images' own logs (ground truth recorded for the contiguous images)",
         "limit_of_detection": "carve-4: a file not starting on a sector boundary is not found; fragments out of "
                               "order are joined wrongly or not at all (the disorder and braid images)",
         "robustness": "carve-3: an odd report is refused, not followed"},
    ),
    Function(
        "deleted-ntfs-ext", "Deleted files on NTFS and ext", "index-slack, find --deleted-only on NTFS; ext-deleted",
        "NTFS: deleted names left in a directory index's slack ($I30), and a deleted file's MFT record indexed as "
        "deleted; ext: deleted inodes with their times, and a deleted file's name and data from the jbd2 journal's "
        "earlier copies, refused where its blocks or inode slot were used again",
        "NTFS volumes Windows wrote (the fixtures are ntfs-3g's), $LogFile and the change journal (their own "
        "tests), and carving; ext without a journal copy beyond listing the inode; ReiserFS, F2FS, JFFS2, QNX and "
        "ReFS; SWGDE's fragmented and partly overwritten cases are not each present; disks larger than the fixtures",
        "an NTFS volume ntfs-3g wrote whose /big held 300 files, 40 then deleted, 10 renamed and 5 moved "
        "(make-ntfs-slack.sh, with the list of each); an NTFS volume ntfs-3g wrote with a deleted file; an ext4 "
        "volume mke2fs made, its file deleted by the test as ext4 deletes one (dtime set, links, size and extents "
        "zeroed, blocks and inode freed, the directory entry dropped), with and without an earlier journal "
        "transaction holding the inode's block: Linux did not make that deletion",
        (
            Requirement("dne-1", "Recover deleted, renamed and moved names from NTFS directory index slack",
                        "each renamed and moved file named with where it is now; 25 of the 40 deleted names (ntfs-3g "
                        "overwrote the other 15 when it shifted the index); no name the directory still holds",
                        ("tests/test_indexslack.py::test_renamed_moved_and_deleted_entries_are_recovered",)),
            Requirement("dne-2", "Index a deleted NTFS file as deleted",
                        "the deleted file's entry with deleted = 1; a live file's alternate stream read",
                        ("tests/test_filesystems.py::test_ntfs_deleted_entry_and_stream",)),
            Requirement("dne-3", "List a deleted ext inode with its times, and say its data is lost without a copy",
                        "the one deleted inode, its dtime, owner and mode; not recoverable with no journal copy",
                        ("tests/test_ext_journal.py::test_scan_finds_the_deleted_inode_with_its_times",
                         "tests/test_ext_journal.py::test_without_the_journal_the_data_is_lost_but_the_inode_is_listed")),
            Requirement("dne-4", "Recover a deleted ext file's name and data from the journal",
                        "its name, its earlier extents and its contents' SHA-256, from the journal's copy",
                        ("tests/test_ext_journal.py::test_the_journal_gives_back_the_name_and_the_blocks",)),
            Requirement("dne-5", "Do not read blocks or a slot used again as the deleted file's",
                        "reallocated blocks said to be in use; another file's copy in the inode slot not used",
                        ("tests/test_ext_journal.py::test_reallocated_blocks_are_said_to_be_in_use",
                         "tests/test_ext_journal.py::test_a_copy_of_another_file_in_the_slot_is_not_used"),
                        output="interpretation"),
        ),
        {"accuracy": "dne-1 records its ground truth: deleted names found against the 40 deleted",
         "robustness": "dne-5: reused blocks and a reused inode slot are refused, not read as the deleted file",
         "limit_of_detection": "dne-1: an index entry the file system overwrote is gone (15 of the 40 here)"},
    ),
]

NOT_COVERED: list[tuple[str, str]] = [
    ("Deleted file recovery on ReiserFS, F2FS, JFFS2, QNX and ReFS (exFAT, XFS and UDF: `deleted`; NTFS and "
     "ext: `deleted-ntfs-ext`)",
     "tests exist per file system; no report collects them, and SWGDE's contiguous, fragmented and partly "
     "overwritten cases are not each present"),
    ("Carving other than pictures (carved regions, sqlite and pst carving beyond sqlite-3; pictures: `carving`)",
     "no report"),
    ("Image formats not in `images`: Lx01, L01, AD1, sparse bundles, Parallels, VDI", "tests exist; no report"),
    ("Cloud snapshot access (Azure, EBS, GCP)", "integration procedures in docs/testing.md; no report"),
    ("The artifact analyses (usb, browser-history, mail, tasks and the rest)", "tests exist; no report"),
]


BLACKBOX = PACKAGE.parent / "tests" / "blackbox"


def independent() -> dict[str, list[str]]:
    """{requirement id: the black-box tests that name it}: tests/blackbox, written from the published requirements
    and the user documentation by an agent told not to read cdexp's code or the developers' tests (its README says
    how, and what that independence is not). Each test names the requirements it checks in its docstring. Empty
    where the tests are not installed (any install but a checkout)."""
    import ast

    ids = sorted((r.id for f in FUNCTIONS for r in f.requirements), key=len, reverse=True)
    pattern = re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, ids)) + r")(?![\w-])")
    found: dict[str, list[str]] = {}
    for path in sorted(BLACKBOX.glob("test_bb_*.py")) if BLACKBOX.is_dir() else []:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                for rid in sorted(set(pattern.findall(ast.get_docstring(node) or ""))):
                    found.setdefault(rid, []).append(f"tests/blackbox/{path.name}::{node.name}")
    return found


def published() -> dict:
    """The requirements and their tests, for any install (27041 5.8.3)."""
    extra = independent()
    functions = []
    for f in FUNCTIONS:
        item = asdict(f)
        for r in item["requirements"]:
            r["independent_tests"] = extra.get(r["id"], [])
        functions.append(item)
    return {"build": build.stamp(), "functions": functions,
            "not_covered": [{"function": name, "why": why} for name, why in NOT_COVERED]}


def text(only: set[str] | None = None) -> str:
    lines = [f"Cloud Disk Explorer {build.version()}: requirements and their tests", ""]
    extra = independent()
    for f in FUNCTIONS:
        if only is not None and f.id not in only:
            continue
        lines.append(f"{f.id}: {f.name}  ({f.commands})")
        for r in f.requirements:
            lines.append(f"  {r.id}  {r.requirement}" + ("  [interpretation]" if r.output != "fact" else ""))
            lines.append(f"      expected: {r.expected}")
            for t in r.tests:
                lines.append(f"      test:     {t}")
            for t in extra.get(r.id, []):
                lines.append(f"      independent test: {t}")
        lines.append("")
    lines.append("No report yet (ISO/IEC 27041 5.7.2):")
    lines += [f"  {name}: {why}" for name, why in NOT_COVERED]
    lines.append("")
    lines.append("`cdexp validation --run --output-dir DIR` runs the tests from a source checkout and writes the reports")
    return "\n".join(lines)


# -- the pytest plugin (loaded with -p cdexp.validation by run()) -----------------------------------------------

_COLLECTED: list[dict] = []


class _CodeTracer:
    """The code each test runs: every Python code object (a function, method, class body or module) started while
    a test runs, its setup and teardown included. Used by releases to tell which validated functions a change
    touches (cdexp/release.py). With sys.monitoring (Python 3.12 and later) each code object is reported once per
    test and then switched off until the next test, so the cost is small; before 3.12 a profile hook sees every
    call. Code run in a subprocess a test starts is not seen."""

    def __init__(self):
        self.current: str | None = None
        self.ran: dict[str, set] = {}
        self.monitoring = getattr(sys, "monitoring", None)
        self.tool = None

    def start(self) -> None:
        mon = self.monitoring
        if mon is not None:
            for tool in (4, 3, 5):                  # ids 0-2 are the debugger's, coverage's and the profiler's
                try:
                    mon.use_tool_id(tool, "cdexp-validation")
                except ValueError:
                    continue
                self.tool = tool
                mon.register_callback(tool, mon.events.PY_START, self._started)
                mon.set_events(tool, mon.events.PY_START)
                return
        import threading

        threading.setprofile(self._profile)
        sys.setprofile(self._profile)

    def stop(self) -> None:
        if self.tool is not None:
            self.monitoring.set_events(self.tool, 0)
            self.monitoring.register_callback(self.tool, self.monitoring.events.PY_START, None)
            self.monitoring.free_tool_id(self.tool)
            self.tool = None
        else:
            import threading

            sys.setprofile(None)
            threading.setprofile(None)

    def _note(self, code) -> None:
        if self.current is not None:
            self.ran[self.current].add((code.co_filename, code.co_firstlineno,
                                        getattr(code, "co_qualname", code.co_name)))

    def _started(self, code, _offset):
        self._note(code)
        return self.monitoring.DISABLE

    def _profile(self, frame, event, _arg):
        if event == "call":
            self._note(frame.f_code)

    def begin(self, node: str) -> None:
        self.current = node
        self.ran.setdefault(node, set())
        if self.tool is not None:
            self.monitoring.restart_events()

    def end(self) -> None:
        self.current = None

    def summary(self) -> dict:
        """{"tests": {node: {"code": [[file, first line, name]], "libraries": [distribution]}},
        "versions": {distribution: version}}: a file inside the cdexp package is given relative to the source
        root (cdexp/x.py); a file of an installed distribution by that distribution's name only."""
        from importlib.metadata import distributions

        root = PACKAGE.parent.resolve()
        owner: dict[str, tuple[str, str]] = {}
        for dist in distributions():
            name = dist.metadata["Name"]
            for f in dist.files or ():
                if str(f).endswith(".py"):
                    try:
                        owner[str(Path(dist.locate_file(f)).resolve())] = (name, dist.version)
                    except Exception:
                        continue
        resolved: dict[str, str] = {}
        tests, versions = {}, {}
        for node, ran in self.ran.items():
            code, libraries = set(), set()
            for filename, line, name in ran:
                if filename not in resolved:
                    try:
                        resolved[filename] = str(Path(filename).resolve())
                    except Exception:
                        resolved[filename] = filename
                path = resolved[filename]
                if path.startswith(str(PACKAGE.resolve()) + os.sep):
                    if path != str(Path(__file__).resolve()):      # this plugin's own code is not the method's
                        code.add((Path(path).relative_to(root).as_posix(), line, name))
                elif path in owner:
                    dist, version = owner[path]
                    if dist not in _TEST_FRAMEWORK:
                        libraries.add(dist)
                        versions[dist] = version
            tests[node] = {"code": sorted(code), "libraries": sorted(libraries)}
        return {"tests": tests, "versions": versions}


_TRACER: _CodeTracer | None = None
_TEST_FRAMEWORK = {"CloudDiskExplorer", "pytest", "pluggy", "iniconfig", "packaging"}   # not the method


def pytest_sessionstart(session):
    global _TRACER
    if os.environ.get(CODE_ENV):
        _TRACER = _CodeTracer()
        _TRACER.start()


def pytest_runtest_logstart(nodeid, location):
    if _TRACER is not None:
        _TRACER.begin(nodeid)


def pytest_runtest_logfinish(nodeid, location):
    if _TRACER is not None:
        _TRACER.end()


def _message(report) -> str:
    if report.skipped and isinstance(report.longrepr, tuple):
        return str(report.longrepr[2])
    crash = getattr(report.longrepr, "reprcrash", None)
    if crash is not None:
        return str(crash.message)
    return str(report.longrepr or "")[-2000:]


def pytest_runtest_logreport(report):
    if report.when == "call" or report.outcome != "passed":
        properties = {}
        for key, value in report.user_properties:
            properties[key] = value
        _COLLECTED.append({"node": report.nodeid, "when": report.when, "outcome": report.outcome,
                           "duration": round(report.duration, 3),
                           "message": _message(report) if report.outcome != "passed" else "",
                           "properties": properties})


def pytest_sessionfinish(session, exitstatus):
    target = os.environ.get(RESULTS_ENV)
    if target:
        Path(target).write_text(json.dumps(_COLLECTED, default=str), encoding="utf-8")
    code = os.environ.get(CODE_ENV)
    if code and _TRACER is not None:
        _TRACER.stop()
        Path(code).write_text(json.dumps(_TRACER.summary()), encoding="utf-8")


# -- running and reporting ---------------------------------------------------------------------------------------

def source_root() -> Path:
    root = PACKAGE.parent
    if not (root / "tests" / "conftest.py").is_file() or not (root / "pyproject.toml").is_file():
        raise SystemExit("validation --run needs a source checkout: the tests are not installed with the package")
    return root


def _base(node: str) -> str:
    return node.split("[", 1)[0]


def _test_status(node: str, results: list[dict]) -> dict:
    mine = [r for r in results if _base(r["node"]) == node]
    failed = [r for r in mine if r["outcome"] == "failed"]
    passed = [r for r in mine if r["outcome"] == "passed" and r["when"] == "call"]
    skipped = [r for r in mine if r["outcome"] == "skipped"]
    if failed:
        status = "failed"
    elif passed and skipped:
        status = "partly skipped"
    elif passed:
        status = "passed"
    elif skipped:
        status = "skipped"
    else:
        status = "not run"
    return {"test": node, "status": status, "cases": len(passed) + len(failed) + len(skipped), "passed": len(passed),
            "failed": len(failed), "skipped": len(skipped),
            "messages": [f"{r['node']}: {r['outcome']} ({r['when']}): {r['message']}" for r in failed + skipped],
            "ground_truth": [dict(r["properties"][GROUND_TRUTH], case=r["node"]) for r in mine
                             if GROUND_TRUTH in r["properties"]]}


def _requirement_status(tests: list[dict]) -> str:
    states = {t["status"] for t in tests}
    if states & {"failed", "not run"}:
        return "failed"
    if states == {"passed"}:
        return "passed"
    if states & {"passed", "partly skipped"}:
        return "partly tested"
    return "not tested"


def _rates(measure: dict) -> dict:
    expected, found = measure.get("expected"), measure.get("found")
    fp, fn = measure.get("false_positives"), measure.get("false_negatives")
    out = dict(measure)
    out["false_positive_rate"] = round(fp / found, 4) if found and fp is not None else (0.0 if fp == 0 else None)
    out["false_negative_rate"] = round(fn / expected, 4) if expected and fn is not None else None
    return out


def _verdict(requirements: list[dict]) -> str:
    failed = [r["id"] for r in requirements if r["status"] == "failed"]
    untested = [r["id"] for r in requirements if r["status"] in ("not tested", "partly tested")]
    if failed:
        return f"not met: {', '.join(failed)} failed"
    if untested:
        return (f"partly met: {', '.join(untested)} not (fully) tested on this platform: tests or cases of them "
                f"were skipped (the anomalies say why)")
    return "met: every requirement's tests passed on this build and platform"


DEVELOPERS_OWN = ("The tests under \"Tests\" are the developers' own (ISO/IEC 27041 7.2). The independent tests "
                  "(tests/blackbox) were written from the published requirements and the user documentation alone, "
                  "by an AI agent told not to read the code or the developers' tests: independent in how they were "
                  "written, not in who wrote them (an AI model of the family the developers use; the rule was an "
                  "instruction, not enforced). A laboratory verifies this report by rerunning it on its own platform "
                  "(ILAC G19 3.10); the report is not the laboratory's validation, and the verdict is on the "
                  "requirements listed, not an acceptance of the method for casework, which is the laboratory's "
                  "decision.")


def _report(function: Function, results: list[dict], context: dict) -> dict:
    from . import limits

    requirements = []
    measures = []
    extra = independent()
    for r in function.requirements:
        tests = [_test_status(t, results) for t in r.tests]
        others = [_test_status(t, results) for t in extra.get(r.id, [])]
        for t in tests + others:
            measures += [dict(_rates(m), requirement=r.id) for m in t["ground_truth"]]
        own = "; ".join(f"{t['test'].split('::')[-1]}: {t['status']} ({t['passed']} of {t['cases']} case(s) passed)"
                        for t in tests)
        if others:
            passed = sum(1 for t in others if t["status"] == "passed")
            own += f"; independent tests: {passed} of {len(others)} passed"
        requirements.append({**asdict(r), "tests": tests, "independent_tests": others,
                             "status": _requirement_status(tests + others), "actual": own})
    known = {item.id: item for item in limits.KNOWN}
    characteristics = {key: function.characteristics.get(key, _NOT_ASSESSED) for key in CHARACTERISTICS}
    characteristics["repeatability"] = function.characteristics.get("repeatability", _REPEAT)
    characteristics["reproducibility"] = function.characteristics.get("reproducibility", _REPRODUCE)
    anomalies = [m for r in requirements for t in r["tests"] + r["independent_tests"] for m in t["messages"]]
    return {
        "function": function.id, "name": function.name, "commands": function.commands,
        **context,
        "scope": function.scope, "not_validated": function.not_validated, "datasets": function.datasets,
        "requirements": requirements,
        "anomalies": anomalies,
        "error_rates": measures or "not measured: no test of this function records ground-truth counts",
        "characteristics": characteristics,
        "limits": [asdict(known[i]) if i in known else {"id": i, "limit": "not in this build's register"}
                   for i in function.limits],
        "verdict": _verdict(requirements),
        "statement": DEVELOPERS_OWN,
    }


def _md(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def markdown(report: dict) -> str:
    b = report["build"]
    lines = [f"# Validation report: {report['name']}", "",
             f"- Function: `{report['function']}` ({report['commands']})",
             f"- Build: {b['version']} (commit {b['commit']}" + (", uncommitted changes" if b["dirty"] else "") + ")",
             f"- Platform: {report['platform']['system']}, Python {report['platform']['python']}, "
             f"pytest {report['platform']['pytest']}",
             f"- Run: {report['started']} to {report['finished']} (UTC)",
             f"- Procedure: `{report['procedure']['rerun']}` in a source checkout, which runs "
             f"`{report['procedure']['pytest']}` (pytest exit status {report['procedure']['pytest_exit_status']})", "",
             f"**Verdict:** {report['verdict']}", "", report["statement"], "",
             "## Scope", "", f"Validated: {report['scope']}.", "", f"Not validated: {report['not_validated']}.", "",
             "## Test data", "", report["datasets"][:1].upper() + report["datasets"][1:] + ".", "",
             "## Requirements", "",
             "| Id | Requirement | Output | Expected | Actual | Result |", "|---|---|---|---|---|---|"]
    for r in report["requirements"]:
        lines.append(f"| {r['id']} | {_md(r['requirement'])} | {r['output']} | {_md(r['expected'])} | "
                     f"{_md(r['actual'])} | {r['status']} |")
    lines += ["", "Tests:", ""]
    for r in report["requirements"]:
        lines += [f"- {r['id']}: `{t['test']}`" for t in r["tests"]]
    lines += ["", "Independent tests:", ""]
    lines += [f"- {r['id']}: `{t['test']}`" for r in report["requirements"] for t in r["independent_tests"]] or [
        "None names this function's requirements."]
    lines += ["", "## Anomalies", ""]
    lines += [f"- {_md(a)}" for a in report["anomalies"]] or ["None: every cited test passed."]
    lines += ["", "## Error rates", ""]
    if isinstance(report["error_rates"], str):
        lines.append(report["error_rates"].capitalize() + ".")
    else:
        lines += ["| Requirement | What | Expected | Found | False positives | False negatives | FP rate | FN rate |",
                  "|---|---|---|---|---|---|---|---|"]
        for m in report["error_rates"]:
            lines.append(f"| {m['requirement']} | {_md(m.get('what', ''))} | {m.get('expected')} | {m.get('found')} | "
                         f"{m.get('false_positives')} | {m.get('false_negatives')} | {m['false_positive_rate']} | "
                         f"{m['false_negative_rate']} |")
        lines += ["", "Rates on the test data only: they bound nothing beyond it."]
    lines += ["", "## Validation characteristics (ILAC G19 3.10)", ""]
    lines += [f"- {key.replace('_', ' ').capitalize()}: {value}" for key, value in report["characteristics"].items()]
    lines += ["", "## Known limits (cdexp limits)", ""]
    lines += [f"- `{item['id']}`: {item['limit']}" for item in report["limits"]] or [
        "None registered for this function."]
    lines.append("")
    return "\n".join(lines)


def _platform() -> dict:
    try:
        from importlib.metadata import version as dist_version
        pytest_version = dist_version("pytest")
    except Exception:
        pytest_version = None
    return {"system": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
            "implementation": platform.python_implementation(), "pytest": pytest_version}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def select(ids: list[str] | None) -> list[Function]:
    if not ids:
        return list(FUNCTIONS)
    by_id = {f.id: f for f in FUNCTIONS}
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        raise SystemExit(f"unknown function(s) {', '.join(unknown)}; known: {', '.join(by_id)}")
    return [by_id[i] for i in ids]


def _outcomes(folder: Path) -> tuple[dict, dict]:
    """A run's reports, as compared: {(function, requirement, test): what it gave}, and the run's build and platform."""
    found, where = {}, {}
    for path in sorted(Path(folder).glob("validation-*.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        where[report["function"]] = {"build": report.get("build"), "platform": report.get("platform")}
        for requirement in report["requirements"]:
            found[(report["function"], requirement["id"], None)] = {"status": requirement["status"]}
            for test in requirement["tests"]:
                found[(report["function"], requirement["id"], test["test"])] = {
                    k: test[k] for k in ("status", "cases", "passed", "failed", "skipped")} | {
                    "ground_truth": sorted((g["what"], g["case"], g["expected"], g["found"], g["false_positives"],
                                            g["false_negatives"]) for g in test.get("ground_truth", []))}
    return found, where


def compare(runs: list[Path]) -> dict:
    """Two or more runs' reports (cdexp validation --run) compared: each requirement's status, each test's outcome
    and cases, and each ground-truth count. The same build on the same platform is a repeatability check (ILAC G19
    3.10); other builds or platforms make it a reproducibility one, and the answer says which."""
    first, first_where = _outcomes(runs[0])
    if not first:
        raise ValueError(f"{runs[0]}: no validation-*.json reports")
    differences, kinds = [], set()
    for other in runs[1:]:
        found, where = _outcomes(other)
        if not found:
            raise ValueError(f"{other}: no validation-*.json reports")
        for function in sorted(set(first_where) | set(where)):
            a, b = first_where.get(function), where.get(function)
            if a is None or b is None:
                differences.append({"run": str(other), "function": function,
                                    "difference": f"only in {runs[0] if b is None else other}"})
                continue
            kinds.add("repeatability" if a == b else "reproducibility")
        for key in sorted(set(first) | set(found), key=lambda k: tuple("" if x is None else x for x in k)):
            if key[0] in first_where and key[0] in where and first.get(key) != found.get(key):
                differences.append({"run": str(other), "function": key[0], "requirement": key[1], "test": key[2],
                                    "first": first.get(key), "this": found.get(key)})
    return {"runs": [str(r) for r in runs], "kind": sorted(kinds), "compared": len(first),
            "same": not differences, "differences": differences}


MAX_RECOLLECT = 8       # runs tried again after taking out tests pytest could not collect


def _uncollectable(output: str, nodes: list[str]) -> dict[str, str]:
    """{node: pytest's line} for the tests named on the command line that pytest could not collect ("ERROR: found
    no collectors for PATH::NAME", "ERROR: not found: PATH::NAME"): matched by the node's end, since pytest prints
    the path as the platform writes it."""
    found = {}
    for line in output.splitlines():
        if not line.startswith("ERROR:") or ("no collectors" not in line and "not found" not in line):
            continue
        shown = line.replace("\\", "/")
        for node in nodes:
            # the node whole, at the end of the path pytest shows: a plain "in" took test_x for test_x_2 (the
            # engineering review's D-214)
            if node not in found and re.search(r"(?:^|[\s/])" + re.escape(node) + r"(?=$|\s|\()", shown):
                found[node] = " ".join(line.split())[:300]
    return found


def run(ids: list[str] | None, output_dir: Path, temp: Path | None = None, log=print,
        code_map: Path | None = None) -> dict:
    """Run the cited tests and write one report per function into output_dir; returns the index.

    code_map: also record the code each function's tests ran, into that file (a release's functions-code.json;
    see code_by_function)."""
    root = source_root()
    chosen = select(ids)
    extra = independent()
    nodes = sorted({t for f in chosen for r in f.requirements for t in (*r.tests, *extra.get(r.id, []))})
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if temp is not None:
        Path(temp).mkdir(parents=True, exist_ok=True)       # a --temp not made yet was a bare FileNotFoundError
    work = Path(tempfile.mkdtemp(prefix="cdexp-validation-", dir=temp))
    results_file = work / "results.json"
    code_file = work / "code.json"
    # the tests' output is read as UTF-8 whatever the locale (cp1252 on Windows turned names into other letters)
    env = {**os.environ, RESULTS_ENV: str(results_file), "PYTHONIOENCODING": "utf-8"}
    if code_map is not None:
        env[CODE_ENV] = str(code_file)
    command = [sys.executable, "-m", "pytest", "-q", "-p", "cdexp.validation", "-p", "no:cacheprovider",
               "--basetemp", str(work / "t"), *nodes]
    rerun = "cdexp validation --run --output-dir DIR" + "".join(f" --function {f.id}" for f in chosen) \
        if ids else "cdexp validation --run --output-dir DIR"
    started = _now()
    log(f"running {len(nodes)} test(s) for {len(chosen)} function(s)")
    uncollected: dict[str, str] = {}
    try:
        done = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace")
        # pytest runs nothing (exit status 4) when one test named on its command line cannot be collected: a test
        # file skipped as a whole where an optional reader has no package (test_dmg.py did, for lzfse on Windows
        # on Arm, and every function's report was lost with it). Such tests are taken out, with pytest's own line
        # as the reason, and the rest run: one missing reader costs its own requirement, not the run.
        for _ in range(MAX_RECOLLECT):
            if done.returncode != 4:
                break
            gone = _uncollectable(done.stdout + done.stderr, nodes)
            if not gone:
                break
            uncollected.update(gone)
            nodes = [n for n in nodes if n not in gone]
            command = command[:command.index(str(work / "t")) + 1] + nodes
            if not nodes:
                break
            log(f"{len(gone)} test(s) could not be collected on this platform: run without them")
            done = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace")
        results = json.loads(results_file.read_text(encoding="utf-8")) if results_file.is_file() else []
        results += [{"node": node, "outcome": "skipped", "when": "collect", "properties": {},
                     "message": f"not collected on this platform: {why}"} for node, why in uncollected.items()]
        traced = json.loads(code_file.read_text(encoding="utf-8")) if code_file.is_file() else None
    finally:
        from .winpath import remove_tree

        # by its long-path form: a plain rmtree left the paths over 260 characters behind, silently (ignore_errors)
        remove_tree(work)
    finished = _now()
    (output_dir / "pytest.log").write_text(done.stdout + done.stderr, encoding="utf-8")
    context = {"build": build.stamp(), "platform": _platform(), "started": started, "finished": finished,
               "procedure": {"rerun": rerun, "pytest": " ".join(["python", *command[1:9], "TEMP", "TESTS..."]),
                             "tests": nodes, "not_collected": uncollected,
                             "pytest_exit_status": done.returncode, "source": str(root)}}
    index = {"build": context["build"], "platform": context["platform"], "started": started, "finished": finished,
             "pytest_exit_status": done.returncode, "reports": [],
             "not_covered": [{"function": n, "why": w} for n, w in NOT_COVERED]}
    if not results:
        raise SystemExit(f"pytest ran no test (exit status {done.returncode}); see {output_dir / 'pytest.log'}")
    for function in chosen:
        report = _report(function, results, context)
        for suffix, body in ((".json", json.dumps(report, indent=2)), (".md", markdown(report))):
            path = output_dir / f"validation-{function.id}{suffix}"
            path.write_bytes(body.encode("utf-8"))    # the bytes hashed below: text mode writes \r\n on Windows
            index["reports"].append({"function": function.id, "file": path.name,
                                     "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                                     "verdict": report["verdict"]})
        log(f"{function.id}: {report['verdict']}")
    (output_dir / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    if code_map is not None:
        if traced is None:
            raise SystemExit("the tests' code was not recorded: see pytest.log")
        mapped = {"build": context["build"], "platform": context["platform"],
                  "functions": code_by_function(chosen, extra, traced)}
        Path(code_map).write_text(json.dumps(mapped, indent=1), encoding="utf-8")
    return index


def code_by_function(chosen: list[Function], extra: dict, traced: dict) -> dict:
    """{function id: {"code": {file: [[first line, name]]}, "libraries": {distribution: version}, "test_files":
    [file]}}: what the tests of each function's test files ran, and those files (a release marks a function
    changed when one of them changes). A test file, not a test: a module-scoped fixture runs inside the first test
    that asks for it, and that may be another function's, so a function is given everything its test files' cited
    tests ran (more, never less)."""
    out = {}
    for function in chosen:
        files = {node.split("::", 1)[0] for r in function.requirements for node in (*r.tests, *extra.get(r.id, []))}
        code: dict[str, set] = {}
        libraries: set[str] = set()
        for node, ran in traced["tests"].items():
            if node.split("::", 1)[0] not in files:
                continue
            for file, line, name in ran["code"]:
                code.setdefault(file, set()).add((line, name))
            libraries.update(ran["libraries"])
        out[function.id] = {"code": {f: sorted(v) for f, v in sorted(code.items())},
                            "libraries": {d: traced["versions"].get(d) for d in sorted(libraries)},
                            "test_files": sorted(files)}
    return out


def record(record_property, what: str, expected: set, found: set, false_positives: bool = True) -> None:
    """For a test: record ground-truth counts (expected and found as sets of names) for its report's error rates.

    false_positives False: found is drawn from expected by the test itself, so a false positive cannot be counted
    (recorded as None, not as 0)."""
    record_property(GROUND_TRUTH, {"what": what, "expected": len(expected), "found": len(found),
                                   "false_positives": len(found - expected) if false_positives else None,
                                   "false_negatives": len(expected - found)})

