# Changelog

## Unreleased (0.1.1.dev0)

<!-- commits since cb483b753804a9e2128217c1accd47c9fad03d1f -->
<!-- end of commits -->

### Why a search of files found nothing (2026-12-26)

- **Fixed, can affect results:** on XFS, what an entry is came from the folder that names it, not from its inode. The two can differ on
  a volume that was not unmounted, or where an inode was used again: a folder was then listed as a file, without what is in it, and a symbolic
  link without its target. The inode decides now, as in Linux and as on ext, and `stat` says where the two differ. Indexes are built again.
- **New:** the GUI warns above a folder, and on the disk's page, that the source of the disk changed after it was opened. Only the results of a
  job said it there.
- **Fixed, can affect results:** `xfs-deleted` gave a hash and a file type of free blocks that a file deleted later names too: they can be of that
  file. `blocks_state` now begins `not known to be the file's blocks`, and names the other inode. In older results, look for rows whose
  `extents` overlap. `reiserfs-deleted` gives no hash where there were too many blocks to compare a file with the others.
- **Fixed, can affect results:** `ext-deleted` gave a hash of blocks that two deleted files name where nothing tells which one had them last, and
  called both recoverable. `recovery` now begins `not known to be the file's blocks`, and no hash is given.
- **Fixed, can affect results:** `ext-deleted` gave some deleted files as recoverable, with a hash, though another file had had their blocks since.
  It now compares the block bitmaps in the journal too. `recovery` says `overwritten` and no hash is given. Where another file got the blocks and
  lost them within one transaction, nothing on the volume shows it, and the row has only the standing words.
- **Fixed, can affect results:** in the GUI and its API, a job on a local image file that had changed after it was opened (its size or time, as the
  disk of a running virtual machine does) could search an empty index: no rows, "no file has the name, folder and state asked for", and no word
  of the change. It uses the index that is in use now. The command line did not have this fault. Search such an image again if a job gave no rows.
- **New:** the GUI's API says of an open disk whether its source was seen to change (`source_changed`), for clients that list or read without a job.
- **New:** each output's `OUTPUT.provenance.json`, each job of the GUI and an open case's record say how the reads of the disk's source went
  (`source_reads`): the requests answered and when, the tries that failed, what came from the cache, and how far the source is tied to one version.
- **New:** a warning when a local image file has another size or time after a command or a job than when it was opened (the disk of a running
  virtual machine, for example): what was read can then be of two versions of it. Nothing said so before. The job's results say it too,
  also those that a cancelled job left.
- **Fixed, can affect results:** on ext2, ext3 and ext4, what an entry is came from the folder that names it, not from its inode. The two
  can differ on a volume that was not unmounted, or where an inode was used again: a symbolic link was then listed without its target, and
  a folder without its files. The inode decides now, as in Linux, and `stat` says where the two differ. Indexes are built again.
- **New:** `LABEL@replayed` has ext4's fast commits (an option of ext4, off by default) too. Until now the view was without them, and said so,
  or there was no view when nothing else was pending.
- **New:** `LABEL@replayed` is made of XFS version 4 volumes too, as RHEL 7 and older made them by default: the volume as Linux would show
  it after it replayed the log, computed in memory. Until now only version 5 had one.
- **Fixed:** on XFS, a view was made where the log's copy of an inode has a kind, size, flags and extents that do not go together. Linux
  refuses to mount such a volume, so there is no view now, and the reason is given.
- **Fixed, can affect results:** on Btrfs, UDF, ISO 9660, in archives, and on SquashFS, cramfs and EROFS, `diff` gave a file that did not change as `modified`
  (`record 6 -> 8`) where one was added or removed before it: the number there is only its place in the list. A created time that differs is
  given in its place (`created A -> B`).
- **New:** for Btrfs, `LABEL@replayed` is the volume as Linux would show it after it replayed the log tree, computed in memory. A disk imaged or
  snapshotted while in use has there the files that programs made sure of last (`fsync`). Until now their names were given and their contents could not be
  read. Compared with Linux 6.8 on 200 random volumes copied while mounted.
- **Fixed, can affect results:** on JFFS2, a file with a damaged or lost node was given with its own older bytes, or zeros, and nothing said so. The file's
  note, the manifest's `not_whole` and a download's `X-Cdexp-Damage-Passed` say it now, with the bytes. Where a node is lost whole, nothing tells whose it was: the volume then says how
  many places hold neither a node nor erased flash, and that names can be missing. A file with no node left is refused, and not given as empty.
  JFFS2 volumes are indexed again.
- **Fixed, can affect results:** on F2FS, where the first superblock had lost the sector with its feature bits (all zeros), compressed files were given as they are
  stored, and nothing said so. The second superblock is read then, where the two are the same in all else. The volume says so of any two that are not the same.
- **Fixed, can affect results:** on F2FS, a file or folder whose inode was overwritten with zeros was listed as an entry of 0 bytes, of an unknown type,
  and nothing said so. It has a note now, and its contents are refused, as on ext, UFS, QNX and EROFS. F2FS volumes are indexed again.
- **Fixed, can affect results:** on FAT, a long name whose 8.3 entry was lost with the next sector (zeros in its place) was listed as a file of 0 bytes, changed on
  1980-01-01, and nothing said so. It has no times and a note now, its contents are refused, and the folder says that names are missing. FAT volumes are
  indexed again.
- **Fixed, can affect results:** on FAT and exFAT, where the last sector of a folder was overwritten with zeros, the folder looks as one that ends there, and
  the names of that sector were missing with nothing said but by `check-volume`. The index now has a problem that says so where clusters are in use that
  nothing listed names, with the folders that end so. A deleted file's name that is lost so is still not told of. On a volume of more than 16,777,216
  clusters they are not compared, and the index says that. FAT and exFAT volumes are indexed again.
- **New:** an ext2, ext3 or ext4 volume whose superblock is lost opens by the copy in block group 1 or 3, where nothing else is recognised. The volume and its
  index say so. `volinfo` leaves out the last mount, the state and the free counts, which Linux does not keep current in a copy.
- **Fixed, can affect results:** an ext2, ext3 or ext4 volume whose first group descriptors were lost (one damaged sector) listed no files, and said that `/`
  could not be read. They are read from their copies in other block groups, and the index says for which groups.
- **New:** an XFS volume whose superblock is lost opens by the copy in its second or third allocation group, where nothing else is recognised. The volume,
  its index and `check-volume` say so.
- **Fixed, can affect results:** on XFS, one lost sector at the start of an allocation group (its copy of the superblock, or its inode header) kept every file
  of that group from being read: with the root folder's group, all files of the volume. The index said that folders could not be read. Neither sector
  is needed, and the files are read now. A volume whose first group has lost its inode header did not open, with no reason given: it opens, and says so.
- **Fixed:** `cp` and the GUI's export said of a file of which only the name is left that it is "a device, pipe, socket or entry of unknown type" with no
  contents of its own. They give the reason now, and count such entries apart, as their contents can still be on the disk.
- **Fixed:** the GUI and its API give the note of an entry on every file system. They left it out on FAT, and a second note took the place of the first.
- **Fixed, can affect results:** on F2FS, names lost with a sector of their folder were missing from it, and nothing said so. The folder now says that it was read in
  part, and why. A name overwritten with zeros has a note, with the name that its inode has.
- **Fixed:** `cp` and the GUI's export said "0 of 0 files" and no more where a path given is a symlink, a device or another entry with no contents to
  copy. Such a path is an error now, with its row in the manifest, and `cp` ends with status 1. Those below a folder are counted. In the GUI's
  API: `left_out` (feature `export-left-out`).
- **Fixed, can affect results:** `check-times` said that a time was changed without NTFS recording it, or outside NTFS, where the change journal's
  record of an ordinary change was on sectors the image's acquisition could not read. Such a finding is a note now, and says that the record can be
  in the lost part. With `--history` and `--also` the notes name the other copies' journals and logs that nobody read whole.
- **Fixed, can affect results:** the `logfile` check of `check-times` said that an MFT record was written outside NTFS where the volume has no change
  journal, or one that does not reach back to the file's creation. NTFS does not log every change of a time through Windows' API, and only that
  journal shows the others: the finding is a note then, and says both.
- **Fixed, can affect results:** an ext3, ext4 or XFS journal that lies partly on sectors the image's acquisition could not read was taken to end
  there. cdexp could then say that all of it is in place and the files read as Linux would show them, or make a `LABEL@replayed` view without the
  transactions after that place. It says now that this is not known, and which disk bytes were lost. Index such an image again.
  `journal`, `logfile`, `ext-journal`, `ext-deleted`, `xfs-log`, `check-times`, `recycle-bin` and `burns` say it of the journal they read.
  `recycle-bin` no longer answers yes or no in `folder_was_empty` from a change journal or $LogFile that nobody read whole.
- **Added:** an index says when folders, inodes, maps or the MFT, from which the list of files is made, lie on sectors that the image's acquisition
  could not read (`problems`, `never_read_bytes`). Such a folder reads as zeros and could look like an empty one. `info`
  says of an older index that it cannot tell. In the GUI's API: `volumes[].never_read_bytes` (feature `index-never-read`).
- **Fixed, can affect results:** on ext2, ext3 and ext4 a file whose inode holds only zeros, as where a bad sector was copied, was listed as
  something of no type and 0 bytes with nothing said. `cat` and a download gave it as empty, and `cp` left it out with no word. Where the descriptor of its group of
  inodes was lost, the file had other bytes of the volume as its contents. Such a file or folder is listed now by its name and type, with a
  note and among the index's `problems`, and its contents are refused, as they are now on UFS, EROFS and QNX. ext volumes are indexed again. Its owner is unknown too, and not root (0).
- **Fixed, can affect results:** on HFS+, where one part of the volume's attributes file is damaged, every file with an extended attribute was
  listed, copied and hashed as an empty one. macOS gives most files such an attribute. Their sizes and contents are read from the catalog now, with a
  note that the attributes could not be read. A compressed file needs the lost attribute: it is refused, and not given as empty. HFS+ and APFS volumes are
  indexed again.
- **Fixed:** a Btrfs file whose first copy is on sectors the acquisition could not read is hashed, and not said to have lost bytes, where cdexp reads
  a second copy that agrees with its checksum. The same for the volume's own tree blocks, in which small files lie.
- **Added:** `check-volume` on ReFS says without `--integrity` how many bytes have a checksum, as on Btrfs: what the check would read.
  A file or folder whose metadata is damaged in a way cdexp does not know no longer ends the check of integrity streams.
- **Added:** `volinfo`, `info` and the GUI say when a Btrfs volume has a log tree that was not replayed, as they do for ext4's and XFS's journals:
  how many files it holds, the first names that are not listed, and those Linux would remove. These are the files programs synced last before the
  power went, and nothing said that they are missing. Btrfs volumes are indexed again.
- **Added:** `check-volume` on Btrfs, as Linux's `btrfs scrub` does it: every copy of the superblock and of each tree block, and with
  `--integrity` every copy of all data that has a checksum, with the file a sector that fails is in. Damage in a second copy, and in what no file is
  read through, was not seen before. In the GUI and its API too (feature `check-volume-btrfs`).
- **Added:** `stat`, the details in the GUI and its API (`entry_note`), and the notes of an export say when Btrfs keeps no checksums of a file
  (`nodatacow`, usual for journals and virtual machines' disks). A change in such a file does not show, and nothing said so.
- **Fixed:** `carve` of a whole local raw image from the GUI or its API gives PhotoRec the image itself, as the command line does. It was copied
  into the cache first, which took time and as much room as the image.
- **Fixed:** the GUI API's list of the largest files under a diff's root gave a rounded `ref` for a file whose number is past 2^63 (a crafted ReFS
  volume has them), by which it could not be opened.
- **Added:** `evtx` says beside a Security log what Windows was set to audit, by the registry, and when that was last set. An empty
  log looked the same whether auditing was off or somebody cleared it. `summary.audit_policy` has the settings.
- **Fixed:** `mail` lists the text of a message deleted from an Outlook Express folder (`.dbx`) where its index record is overwritten too, or its first
  block is. It was passed over with no word.
- **Fixed:** a Linux MD array whose members are LVM logical volumes is read: a RAID1 is listed as `lvm:VG/LV:md`, and `md:DISK` (or `md:DISK#NAME`)
  opens any level. The volumes were described as members before, and `md:` said that the disk had none.
- **Changed:** `udf-history` says how many bytes of a file are read past the end of its extents, from the rest of the block they end in; they are not
  counted among those with a recorded extent.
- **Fixed:** on Windows, the description of a split image (`split into 2 parts (…)`), and errors about a part of an E01 or AD1 set, gave the whole path
  of the part on the examiner's computer, not its name.
- **Added:** the GUI API's `find` gives all matches, not the first 5000 only: `limit` (up to 20000), `offset`, and `index_build`, with which a list
  taken in pages is of one build of the index or refused (feature `find-pages`).
- **Fixed, can affect results:** `check-archive --path` of the first part of a split set on a volume (or of its folder) reads the parts
  beside it: members whose data is in another part were not checked, or the set was passed over as no archive.
- **Added:** Windows images compressed with LZMS are read: the solid `.esd` files that Windows Update and DISM's `/Compress:recovery`
  make. A file costs the decompression of what lies before it in its 64 MiB chunk: up to about 20 seconds, once for the files of a chunk that are read in
  the order they lie in. `check-archive`, `grep`, `yara`, `hashset`, `find --type`, `exif`, `doc-meta`, `cp -r` and the GUI's export read so, for a
  solid 7z too: `grep`, `yara`, `exif` and `doc-meta` then give their rows in that order, with a note.
- **Fixed, can affect results:** a split set inside another image (`X.001`, `X.zip` with `X.z01`, RAR volumes, cabinets, `X.swm`) is
  opened with the parts beside it there, as one on this computer is. Only its first part was read.
- **Added:** a split Windows image (`X.swm`, `X2.swm`, ...) is read as one from its first part. Files whose data is in a later
  part were listed and not read.
- **Added:** `stat` and the GUI's properties show the owner, the group and the access list of a file in a Windows image (WIM),
  and what of it is audited.
- **Added:** a file in an ISO image's Rock Ridge tree has the POSIX mode and the owner and group ids that its image records,
  in `stat`, in the GUI's properties (feature `rock-ridge-owner`) and for `find --mode`.
- **Fixed:** a file on a crafted Btrfs or ZFS volume whose mode has more than 16 bits stopped `stat` of it and, in the GUI,
  the list of its folder.
- **Fixed, can affect results:** on a damaged disc, Rock Ridge's times were not used: only the time in the ISO 9660 record
  was given.
- **Added:** a file in an ISO image's Rock Ridge tree has the access, change and creation times that its image records, and
  not only the time it was modified.
- **Fixed, can affect results:** on UDF volumes written by Linux, the end of a file that had grown inside its last block
  (a line added to a log, for example) was given as zeros, with nothing said: its contents, hashes and searches were wrong.
  Linux leaves the recorded lengths short, and reads the rest from that block. So does cdexp now, and `stat` says which
  files are so. UDF times are exact too: they were up to 128 ns off.
- **Fixed, can affect results:** on HFS+ volumes, a hard link made by Linux, or by macOS before 10.5, was listed as an
  empty file with nothing said. Every name is now the file it is a name of: its size, contents, times and attributes. The
  other names of a folder (Time Machine makes them on HFS+) were listed as empty files too, and are now links to where the
  volume keeps the folder, and say so. A link whose file is not found says that what it holds is not known.
- **Fixed, can affect results:** the last part of some NTFS-compressed files was given as it lies on the disk, still compressed, with nothing
  said: files whose last 64 KiB part takes as many bytes on the disk as the file has left in it (a compressed file of exactly 4,096 bytes is
  the usual one). Their contents, hashes and searches were wrong. `find --with compressed-end` lists the files this was true of: hash them again. A damaged
  compressed part is now an error, not made-up bytes. Found by comparing with Linux; checked against Windows 11
  ([finding](docs/findings/dissect-ntfs-compressed-end.md)).
- **Fixed, can affect results:** extended attributes on an EROFS volume made with `--xattr-prefix` have their whole names. A number stood for the
  first part, so `find --with user-ea` missed them.
- **Fixed, can affect results:** `check-times` with a damaged or unreadable `$LogFile`, or an unreadable change journal, said so in its coverage
  only; now a note says it too. The summaries of `check-times`, `logfile` and `recycle-bin` give the log's damage as numbers (`log_damage`).
- **Added:** `find --with ea`, `--with user-ea` and `--with acl`, and the programs with file capabilities of `persistence`, on Btrfs, F2FS
  and EROFS too.
- **Fixed:** an HFS+ or NTFS volume opened by the copy of its header or boot sector could be said to miss terabytes: the size was
  taken from the damaged one. It is now the copy's (Codex's review of stable-20261228).
- **Changed:** `fat-orphans` says in a directory's own rows that the earlier boot sectors were tried on it and none fits, and gives this
  volume's own data start beside theirs (`volume_geometry`).
- **Added:** `accounts` lists the sudo rules that name none of a Linux volume's accounts (`sudo_unmatched`); they were only counted.
- **Added:** `journal --lifecycles` has a column `overwritten_before_delete`: a file written over in place and deleted by its next record, as
  SDelete leaves one where it does not rename it. The note on `wipe_renames` says what time the records cover.
- **Added:** `stat`, Properties and `cat --ea` give the extended attributes of files on Btrfs, F2FS and
  EROFS.
- **Added:** `find --with ea`, `--with user-ea` and `--with acl` find the files of an ext or XFS volume that have extended attributes, one a program or person added, or an ACL. In the GUI, a search now shows what it did not read.
- **Fixed, can affect results:** `find --with` is refused for what cdexp does not look for on that file system, in the GUI and the API too. It listed nothing, as if no file had it: `--with short-name` on FAT, for example. (`--with ea` on ext and XFS did the same.)
- **Added:** `cat --ea NAME`, and the API's download with `variant` `ea`, give the whole value of an extended attribute on ext and XFS.
- **Added:** `persistence` lists programs with file capabilities on ext and XFS: part of root's rights with no setuid bit, a known way to
  keep root that cdexp did not show.
- **Added:** `stat`, Properties and the API's `entry` show the extended attributes of files on ext2, ext3, ext4 and XFS, with a program's
  capabilities and a file's ACL in words. A program with `cap_setuid` had nothing in cdexp that said so.
- **Added:** `check-volume` on XFS checks the quota records of users, groups and projects: each one's checksum, volume, owner and kind of quota.
- **Fixed:** one sector of `$LogFile` that cannot be read cost `logfile` and `check-times` the whole log. It costs the records of its log page now, and
  both say so, also of a log page that was written in part, wiped or emptied, and of a restart page that names a later record than any found. Where a
  later change to a file can have been in the damaged part, `check-times` gives a note, not `inconsistent`. `recycle-bin` reads a damaged log too.
- **Changed:** `logfile` and `check-times` read `$LogFile` in pieces, so a volume that states an absurd size for it no longer takes that much memory.
  Of a log larger than 256 MiB, they read the part up to its newest records and say that older ones were not read.
- **Fixed:** `check-volume` on FAT and exFAT ended a folder at a sector of zeros that has entries after it, where `ls` goes on: the files after it were
  said to be lost clusters. It goes on too, and says it (`folder`). When clusters are lost, it also names the folders that can have named them: those whose
  entries end where a whole sector of zeros begins.
- **Changed:** an index that is finished while another cdexp reads the earlier one, for longer than the 60 seconds it waits, is no longer lost: it
  is kept, and the next `cdexp index` of the volume puts it in place without reading the disk again. Also after a cancel of that wait.
- **Fixed:** a qcow image that does not say what its backing file is (qcow version 1, and qcow2 images that older QEMUs made) opens over a raw one:
  a file of that name beside it that is no qcow, VHD, VHDX, VMDK or VDI is read as raw, as QEMU does, and `info` says so. It was refused as "not a VHD or VHDX".
- **Added:** Windows images (WIM: `winre.wim`, `install.wim`, what DISM captured) open as an archive does, with XPRESS and LZX data, every image of the file,
  named streams, links and times, and `check-archive` against the SHA-1 of each file. Data that is still in the file after an image was deleted from it is
  listed too. Each image's list of files is there as a file too. LZMS (`.esd`) is refused by name. Such a file was "no volume with a recognized filesystem".
- **Fixed:** what cdexp keeps of a disk that reads several files, one of them at a URL (an image over a parent, a qcow2 with a data file, a set), is kept
  under the versions of all of them. It was kept under the first file's: after a change of another one, the earlier list of volumes was used, and where that
  one has no strong ETag the earlier index too. Such a disk is indexed again once.
- **Added:** qcow2 images that keep their data in an external file (`data_file=`) are read: the file is looked for by its name only, beside the image or in
  a `parents:` folder, and the image is refused without it. They were refused.
- **Added:** qcow2 images with extended L2 entries (`extended_l2=on`: subclusters) are read. They were refused.
- **Added:** a qcow2 image is read as it was at one of its internal snapshots: `snapshot:ID#IMAGE`, as any disk (feature `qcow2-snapshots`; in the GUI too).
  `info` lists the snapshots with their times, and says when some could not be listed.
- **Security:** the GUI keeps each URL of a disk opened for the session out of its messages when the source has several (`chain:`, `parents:`, `parts:`,
  `optical:`, `spaces:`, `md:`, ...), not only when it is one URL. An error could quote such a URL, with its access token.
- **Fixed, can affect results:** where a part of a sparse VMDK's grain directory or tables was damaged to zeros, what it maps was read as zeros (in a
  snapshot, as the parent's data), with no word. It is now read from the second copy that the image keeps, and a warning says so. `check-disk`
  compares the two copies (`grain tables`).
- **Added:** `check-image` checks a DMG against the CRC-32s that it keeps of its own contents, as `hdiutil verify` does, on any system: each partition's,
  the trailer's of those, and the data fork's. It names damaged chunks and the files in them (feature `check-image-dmg`; in the GUI too).
- **Fixed, can affect results:** an image of a file system with no partition table that was cut short was listed as a whole volume, with no word.
  The size that the file system records is now compared with what is there, and `info`, `check-disk` and the GUI's volume list say how much is missing
  (ext, XFS, Btrfs, NTFS, FAT, exFAT, HFS+, F2FS, ReiserFS, UFS, QNX6, EROFS, SquashFS, cramfs, ISO 9660, UDF). `check-disk` has an `incomplete:` line for it.
  A QNX6 volume whose image lacks its end is opened by its first superblock, which can be the older one, and says so: it was not opened, as the second lies there. A split set without its last parts is said so by this too.
- **Fixed, can affect results:** a DMG that was cut short (a copy that stopped) was opened as an empty raw disk, or as the xz or bzip2 data of its first chunk,
  with no word. It is now said to be cut short, most likely, and that its disk cannot be read.
- **Fixed, can affect results:** a split image (`X.001`, `X.002`, ...) without its last parts passed for a whole, shorter disk. Where a partition goes on past
  the last part that is here, `info` and `check-disk` now say that parts are most likely missing, and name the next one.
- **Added:** an index job that finished with gaps gives the reason for each directory it names (`unreadable_why` in the GUI's API).
- **Security:** `gcp open` attaches the evidence only once its reader VM has started from its own disk and published its certificate. Evidence
  made from the same public image as the reader has the same partition IDs, and the VM could start the evidence's system in place of its own.
  The reader's private key is now in the VM's memory only, and Google does not restart the VM: one that starts again cannot pass for the
  reader. Close it and open it again.
- **Security:** `gcp open` gives another disk only to a running reader that shows once more, just before, that it is the one made here. One that
  does not is left alone, with a warning, and a new reader is started. Readers started by earlier versions are refused: close them and open again.
- **Added:** `diff --hash-changed` (API `hash_changed`, feature `diff-hash-changed`; in the GUI too) compares the contents of only the files whose
  entries differ already, inside disk images too. It reads far less than `--hash`, and does not find a file whose contents alone changed.
- **Added:** `fat-orphans` tries the boot sectors of earlier FAT file systems outside the partitions on the directories that do not fit the volume, and
  names the volume (`at:OFFSET:SIZE`) that opens one that fits (`summary.unplaced_boot_sectors`).
- **Added:** `clock-changes` says what each row rests on (`basis`), so that a step back in a log's records is not counted as a change of its own, and
  names the logged change that explains one (`explained_by`, `explained_record`, `explained_log`). `summary.stretches` gives each stretch on a
  wrong clock in fields, with a verdict of a few words (feature `clock-changes-basis`).
- **Added:** `srum --clock-corrected` (API `clock_corrected`, feature `srum-clock-corrected`; in the GUI too): beside each time that Windows wrote on a
  wrong clock, the corrected time or an estimate, and why, as `tasks` and the other analyses do.
- **Added:** `udf-history` says when a file or folder got another name (`renamed`, `renamed_json`; feature `udf-renamed`), from the versions of its
  folder. `last_named` said only when a name was last seen.
- **Fixed:** the note of a folder that was not read whole gives the reason in words, without a Python name before it ("ValueError: ..."), for indexes built
  from now on.
- **Changed:** where more than 2 GiB are written outside the partitions, `fat-orphans` looks at the first 256 MiB of them for an earlier boot sector and
  says how much it did not look at (`bytes_not_looked_at`). It did not look at all.
- **Security, can affect results:** one damaged or changed byte in an ISO 9660 image could keep its files from being listed: the whole disc was
  refused, or, worse, some of its files were missing and nothing said so. cdexp now also reads the folders itself. It passes over only what is
  damaged, finds folders that only the disc's path table still names, and says what it found and what is lost.
- **Added:** where the start of a disk is damaged or wiped, a Windows dynamic disk is read by the copies of its private header at its end, also
  with no partition table left, and a ZFS pool by its last two labels. With `ldm:`, the group's database is taken from the first given disk
  whose copy can be read. What was read instead is said, also that it can be left from an earlier use.
- **Fixed, can affect results:** on UFS, QNX and F2FS volumes, a folder's block that was overwritten had the folder listed as empty, or without
  the names after the damage, and nothing said so. The folder is now said to be read in part, and on UFS the names after the
  damage are listed. A UFS or QNX4 file whose inode was overwritten was listed as an empty file, and now has a note. A
  QNX6 volume whose second superblock is damaged can show an earlier state, and says so; a superblock that fails its
  checksum gives way to one that does not. UFS also lists both of two files of one name, and names that deleted files left.
  Volumes of these kinds are indexed again.
- **Fixed, can affect results:** on a ReiserFS volume with a damaged tree, files that no folder names any more were not listed, and nothing counted
  them. They are listed now as `(object D-N)` at the root, with their contents, and with the folder they were made in where
  that is known. A file whose contents the tree has lost reads as zeros: its note now says for how many bytes. A folder that
  can lack names is said to be read in part. One unreadable sector in the tree no longer stops the volume from being opened.
  A file deleted while a program had it open is listed too. `reiserfs-deleted` says how many blocks of the journal and of
  free space it could not read. ReiserFS volumes are indexed again.
- **Fixed, can affect results:** on a QNX6 volume, a file whose long name was damaged was left out of its folder, though the file itself was whole.
  It is now listed as `(inode N)`, with its contents and a note. An entry that names an inode past the inode table is listed
  too. A long name that does not fit the checksum its entry keeps of it has a note. On QNX4, a link to a place that holds no
  inode was left out with no word, and one lost long name hid the whole folder. On both, one unreadable block no longer hides
  the rest of a folder. QNX volumes are indexed again.
- **Fixed, can affect results:** an EROFS file or folder whose inode was overwritten was listed as something empty, and now has a note. EROFS volumes are
  indexed again.
- **Fixed, can affect results:** where part of the catalog of an HFS+ volume was overwritten, the names in it were left out, and nothing said so.
  How many records are damaged is said now, and that names can be missing. HFS+ and APFS volumes are indexed again.
- **Security:** on JFFS2, one node's header that gave a false size could have the whole nodes after it passed by, and their files left out. What
  only such nodes give is listed, each with a note; they never take the place of what the other nodes give. JFFS2 volumes are indexed again.
- **Fixed:** one damaged number in a UFS volume's superblock kept every volume of the disk from being listed, with an error. A volume whose
  reader fails on what it holds now says so, and the disk's other volumes are listed.
- **Added:** an APFS container whose first block is damaged is opened by the superblock of one of its checkpoints, and that is said. None of its
  volumes was listed.
- **Added:** an HFS+, UFS or QNX6 volume whose superblock (HFS+: volume header) is damaged is opened by the copy that the volume keeps, and that
  is said, as for FAT32, exFAT and NTFS. F2FS is read by its second superblock where the first has numbers that cannot be right.
- **Added:** the same where an HFS+, UFS or QNX6 superblock still has its signature, but no volume opens by its numbers, or a UFS volume opens
  without its root folder. Marks of something else on the volume do not prevent that, and are said.
- **Fixed, can affect results:** on an F2FS volume, a damaged address could have a folder listed with the names of another folder, or of another part
  of itself, with no word. Such a name now has a note, and the folder says that names of its own can be missing.
- **Fixed (Windows):** a case folder on a drive or share that gives no locks made each command wait 60 seconds before its error. It ends at once, and
  says so.
- **Fixed:** a JFFS2 volume whose first node is damaged, or with one changed byte where the flash is erased, was not recognised at all. It is read from
  its first sound node on, which is said.
- **Security:** a UFS file named `.` or `..` was left out of the listing. It is listed, with its dots shown as `\x2E`. The listing of a crafted UFS
  volume keeps to the limits that the other readers have.
- **Fixed:** one damaged sector of a UDF disc's anchor, of its volume descriptors or of its metadata file's file entry had the whole disc
  refused. It is now read by the copy that the disc keeps of each, and a note says so.
- **Fixed, can affect results:** `journal` said "this volume has no change journal" for almost any error in looking it up, such as a damaged
  file record of the journal or of the folder `$Extend`. It says so now only where that folder was read, does not list the journal, and no
  file record in use is a change journal's. Otherwise it says that the journal could not be looked up, and why (the MCP server's list). Every stable build up to
  `stable-20261226d` has this fault. The API's feature `journal-absence-known` tells a program that the first message can be relied on.
- **Added:** where the folder `$Extend` is damaged, `journal`, `check-times`, `recycle-bin` and `burns` read the change journal by its own
  file record, if the volume's index has it. A note says so. The index's warning that the volume was opened without its journal names this way.
- **Fixed, can affect results:** two files of one name in one folder of an ISO 9660 disc were listed as one file, of both contents; and of two
  files that start at the same place, the second got the first one's size. Each is now listed as the disc has it.
- **Fixed, can affect results:** a raw CD image (2,352-byte sectors) whose first sectors are damaged was not recognized, so nothing of it was
  listed. It is now recognized by the sectors of its volume descriptors.
- **Fixed, can affect results:** an ISO image made by macOS's `hdiutil` without UDF opened on a tree that has only the ISO 9660 names: accents were
  lost and letters were in upper case ("RSUM FINAL.DOCX" for "résumé final.docx"), so a search by name could miss a file. Volume `0` is now
  the Joliet tree there, and the other tree is `0:rockridge`. Volume `0:joliet` no longer exists on such an image: use `0`.
- **Fixed, can affect results:** the manifest of a carve started in the GUI (or through the MCP server) names only the
  carved disk's own source where that has no strong version marker. It named every such source open in the program. The
  files, hashes and offsets in it were right.
- **Fixed:** the GUI's **Most to download from remote disks** starts empty for each comparison: it kept the amount given for the one before.
- **Fixed, can affect results:** `unified-log --after` and `--before` say how many events have no time, as no timesync record of their boot was
  read: they were left out with no word, though they may be in the window (`without_time` in the summary).
- **Fixed:** `diff --fetch-limit` counts each request to AWS that Amazon's library makes again by itself after a failure, before it goes out:
  only the first was counted, so an EBS snapshot could be asked for more than the limit. The command closes both disks when the limit ends it.
- **Security:** `diff --fetch-limit` ends the run where an AWS client does not tell of each request that it sends, as the limit could not be kept. cdexp's
  own client does. (API: `error_code` `fetch_limit_not_kept`.)
- **Added:** `grep`, `yara` and `exif` say why when they give no row, in the first note and the summary's `no_rows`: files that could not be read, files left out by
  `--max-size` or `--max-bytes`, no file of the name asked for, or files read whole with no match in them.
- **Added:** `doc-meta`, `text-logs` and `systemd-journal` say why too: logs that were read and whose lines a filter left out are told from logs that were not read.
- **Added:** `packages`, `persistence`, `webapps`, `crypto-inventory` and `unified-log` say why as well, so every analysis that finds its files
  by the index does. `unified-log --grep` that finds nothing says when messages had no text to look in, as a file of their texts is missing.
- **Fixed:** `doc-meta --by-content` and `exif` name the files whose first bytes could not be read because of damage: such a file may be a
  document or a photo, and was left out with no word. `text-logs`, and the account changes read from logs, say when a log has more lines, or
  longer ones, than are read.

### A limit on what a diff downloads (2026-12-26)

- **Added:** `cdexp diff --fetch-limit BYTES` (API `fetch_limit`, feature `diff-fetch-limit`; **Most to download from remote disks** in the GUI): the comparison
  stops, with an error, before it asks remote disks for more than that. An estimate cannot promise this: a page that the cache could not keep is fetched
  again, and so is a request that failed. Asked for after a review of the MCP server's cost gate.

### Why there are no login records or no Recycle Bin items (2026-12-26)

- **Added:** `logins` and `recycle-bin` say why when they give no row, as most analyses do: what was looked for, how much of it was found, and `not read`, `left out`,
  `not found` or `empty` in the summary's `no_rows`.
- **Fixed, can affect results:** `recycle-bin` passed over a shadow copy that did not open, with no word. It is named now, as records can be in it alone.

### A hash estimate says whether pages are kept (2026-12-26)

- **Added:** the summary of a `diff`'s `hash_estimate` has `fetch_pages_kept`: false where a page that several files share is fetched again for each, so that a run
  can fetch more than the estimate (feature `diff-estimate-kept`). A full cache disk now has a note too, not only a source without a strong version marker.

### A hashed diff of held indexes keeps to their sizes (2026-12-26)

- **Security:** a client of the API that starts a hashed `diff` for given index builds (`expect_builds`) reckons from the sizes in those indexes what it will read. A
  damaged or crafted entry can hold more than its size there. Such a file is no longer read past that size; the row says so (feature `diff-held-sizes`).

### A Google Cloud reader makes its own key (2026-12-26)

- **Security:** a reader VM's private key was in the VM's metadata, so whoever could read that in the project could pass for the reader where they could
  also take the tunnel's place. Now each reader makes its key itself, and it never leaves the VM. Its certificate comes to this computer through Google's API, with
  your own sign-in. Readers of earlier versions are refused: `gcp close` them, then `gcp open` again. `gcp open` now needs the permission
  `compute.instances.getGuestAttributes`, and cannot open a reader where an organization policy turns guest attributes off. Not tried on a real VM yet.
- **Fixed:** on Windows, a reader VM's startup script was sent with Windows line ends, which `bash` on the VM refuses.

### Remote disks past 16 TiB, and holes on Windows (2026-12-25)

- **Fixed:** with the cache on ext4 or NTFS, a read past 16 TiB of a remote disk failed, because the cache's own file cannot be that long. It is read now, and
  asked for again each time. The same for a cache whose disk is full. The audit log says so (`pages not kept`).
- **Fixed:** on Windows, a page of zeros far into a remote disk, or a file exported with zeros at its end, was written out as real zeros: 2 GiB on the
  disk for one page at 2 GiB. It is a hole now.
- **Fixed:** a cache disk that became full in the middle of a page could leave it half written and counted as whole, its rest read as zeros.

### A Google Cloud reader answers the computer that made it (2026-12-25)

- **Security:** whoever could read a reader VM's metadata in the project had what it takes to read the disk that it served. A reader now requires a
  certificate whose key never leaves the computer that made the reader. Readers of earlier versions are refused: `gcp close` them, then `gcp open` again.
  Such a person can still pass for the reader where they can also take the tunnel's place. Not tried on a real VM yet.

- **Faster:** each read from a reader could wait 40 ms for the network's delayed acknowledgement (measured on Linux ARM64, on one computer: 42 ms before,
  1 ms now).

### Memory for deleted files that name the same clusters (2026-12-25)

- **Security:** to tell which deleted files name each other's clusters, cdexp kept the path of every deleted FAT and exFAT entry, with no limit: 1.25 MiB of
  crafted folders took 472 MiB. An entry takes about 100 bytes now, whatever its path, and at most 2,000,000 are compared, as on NTFS, where each takes a
  third of what it did (71 bytes, not 210). Past that, `stat` and the GUI say that it is not known whether another file's bytes are read (`shared_unchecked`).

### Connections to a Google Cloud reader (2026-12-25)

- **Security:** the server on a reader VM kept every connection, and a thread for it, for as long as the other side liked, before any proof of the token. A
  connection has 20 seconds for that now, at most 256 wait at a time (the oldest gives way), and one with the token is closed after 15 idle minutes. A
  reader made by an earlier version keeps the old server until it is closed. Not tried on a real VM yet.

### Two sessions and their cache folders (2026-12-25)

- One cdexp could empty the cache folder that another had made in the same instant, taking it for one of an ended session: the reads after it failed. Making
  a folder and looking for ended ones are under one lock now.

### What a claimed disk size costs (2026-12-25)

- **Security:** the page cache of a disk took memory and time for the size that its server claimed (389 MiB and 3.7 s at 64 TiB) before anything was read.
  Its map takes nothing now until pages are kept. The pages of a source over 256 TiB are not kept, which `audit.jsonl` says; it is read all the same.

### Encrypted RAR archives and an outside tool (2026-12-25)

- **Security:** where bsdtar, 7-Zip or unrar has to unpack a member of an encrypted RAR archive, only that member is decrypted for it (in a solid archive,
  those that it is unpacked from too), a piece at a time, and the copy is removed at once. It was a copy of the whole archive for each password, kept until
  the archive was closed, with each member whole in memory. Without such a tool nothing is decrypted.
- A RAR member, or one that a tool unpacks, is refused when it would leave less than 1 GiB free where temporary files are.

### Where a redirect may lead (2026-12-25)

- **Security:** a disk's server can send a request on only to an address that is no nearer to this computer than its own, never from https to http, and at
  most 10 times. One on the internet could have cdexp ask a server of the examiner's own network, or a cloud's metadata service. No password or `.netrc`
  entry goes to another server. If a disk's address leads to an internal server, name that server's address yourself.
- `audit.jsonl` says where a request was sent on to (`redirected_to`). A timestamp service that sends the request on is refused.

### A comparison of the indexes that were looked at (2026-12-25)

- **Security:** a `diff` asked for in the GUI's API takes `expect_builds`, the index build of each side. When a volume was indexed again since, the job ends
  with `index_changed` and has read nothing of the volumes. A client that had worked out what a hashed diff would read, and was allowed that much, had no
  way to keep it from reading more.

### Google Cloud: a new snapshot that is not shown to be ours is not read (2026-12-25)

- **Security:** `gcp open DISK --snapshot` stops when Google has no record of which snapshot it made. It went on with a warning when the snapshot was of the
  right disk, but another of the same disk can be of another moment. The snapshot stays; `gcp open SNAPSHOT` opens it once you have looked at it.
  Google's reference leaves open whether it ever gives that record for a snapshot; this has been tested with a stand-in only.

### A server's answer is bounded (2026-12-25)

- **Security:** an answer from a disk's source is read no further than the bytes that were asked for. The whole body was read into memory before its
  status or length was looked at, so a server decided how much memory a small read took. An answer of another byte range, or one that does not say
  its range, is now refused: its bytes were taken for those asked for. One that comes slower than 64 KiB in 30 seconds is given up and tried again; its headers count too, and a redirect's body is not read.
- A blob whose own `Content-Encoding` is `gzip` is read as it is stored; it was unpacked, or failed.

### A time limit for a request's pattern (2026-12-25)

- **Security:** a regular expression given to the GUI's API (`grep`, `text-logs`, `systemd-journal`, `search-index`, `unified-log`) is matched in a process of
  its own, and stopped after 10 seconds on one text or 60 on one piece of a file. The process ends with cdexp, also when that is killed. One that took without end held the whole server and
  could not be cancelled; the check of patterns turned away only those it knows. The job then ends with the error code
  `pattern_timeout`, keeps the rows it had found, and says that the search did not end (feature `pattern-timeout`). The command line is as it was.

### Google Cloud readers speak TLS (2026-12-25)

- **Security:** what a Google Cloud reader sends is encrypted up to this computer. It was authenticated but in plain HTTP inside `gcloud`'s
  tunnel, so another user's program that had taken the tunnel's local port could pass it on and read the evidence. Each reader
  now has a certificate made for it alone, the only one trusted, and nothing is sent without it. Somebody who may read the VM's metadata in the
  project can still have its key.
- **Changed:** a reader started by an earlier version is refused: `cdexp gcp close` it and `gcp open` it again. `gcp/VM.json` replaces
  `gcp/VM.token`.

### Which build of an index an answer is from (2026-12-25)

- **Added:** each build of an index has a random ID. The GUI's API gives it as a volume's `index_build`, and `diff`'s summary gives those of
  both sides as `index_builds`, so a client can tell that a volume was indexed again, by the command line too (feature `index-build`).

### A case report's manifests (2026-12-25)

- **Security:** `case report` hashed each manifest by its path and opened it again to read its rows, so a folder put there in between had its
  own rows and copies certified by the first one's hash. The folder is held open and the manifest opened once; what is read as rows
  is hashed itself, and where that is not what was recorded nothing of it is certified. Copies below the folder are read through
  it, and not through a link.
- **Security:** the statement to be signed said that each copy was hashed again also when some were missing or could not be read. It gives
  how many were hashed, and a warning at the top says that the others are not certified. Copies of several exports into one folder are
  counted once.
- **Changed:** a copy that is there but cannot be read (another program holds it, or it is a link) is `unreadable`, counted in the new
  `copies_unreadable`; it was counted as missing.

### A damaged place that many folders name (2026-12-25)

- **Security:** on FAT, exFAT, NTFS and XFS a sector that cannot be read was asked for again by everything that named it, so a crafted volume
  on a failing disk could cost far more reads than the limit on failed reads. Each is now asked for once in a run, what lies beside it is
  still read, and past twice the limit nothing more is read; `check-volume` says so.

### Patterns that take without end (2026-12-25)

- **Security:** the GUI's API checks every regular expression it is given, before the job starts: `grep` of `text-logs`, `systemd-journal` and
  `search-index` had no check, and `unified-log` and `grep` passed repeats that take the same characters one after another
  (`a*a*a*a*b`). A pattern refused gives 400 with the reason. The command line runs any pattern: there it can be stopped.

### Small files that took minutes (2026-12-25)

- **Security:** an E01 or Ex01 with one long list of unread ranges and many short ones sorted all of them after each, so a file of 5 MiB took
  minutes to open. They are sorted once; a set that lists more than 16,777,216 in all is refused, as one section with more was.
- **Security:** `mft-search` compared each name of a record that continues a file with every name before it: 4 MiB of made-up records took
  minutes. Names are looked up.
- **Security:** a run over very many files that the source did not give searched a list of them for each, and kept every path twice. It keeps
  100 names and tells up to 1,000,000 files apart; past that `source_failures` has `files_at_least: true`, and the last line says "at least".

### A journal of very many files (2026-12-25)

- **Security:** `journal --lifecycles` gathers 1,000,000 files. Where files past those were renamed, the summary's `wipe_renames` said 0 and a
  note said that no file was renamed as a wiping tool does. It is null then, or a count said to be the least there are, and a note says
  what was not looked at. Renames past the most held for `recycled` are counted in a note too.

### What a volume is, when an older mark is left on it (2026-12-25)

- **Security:** a whole second LUKS2 header left on a Storage Spaces member, or under a file system that is only named (ReiserFS, Reiser4,
  UBI, UBIFS), made it read as a locked LUKS volume. It reads as what it is, with a word on the header left there.
- **Security:** `vg:` on a disk with two physical volumes of one id, one at its start and one in a RAID1 array that begins further on, read
  the array's and said nothing of the other. It refuses and names both; each opens by its own volume label.
- **Fixed:** the partition table of a disk that is a member of an array with metadata 1.1 or 1.2 was called the array's. The array begins
  further on there: the table is the disk's own, and the listing gives the byte.

### Deleted XFS files: a block's header no longer takes the hash away (2026-12-25)

- **Security:** `xfs-deleted` and `xfs-log` gave no file type and no hash for a deleted file when one of its blocks began with a header of
  XFS's own that named another inode, and said the blocks were used again since. Whoever wrote the file could have put those 64 bytes in
  it. The type and the hash of what is there are always given now, and `blocks_state` says what the headers claim, as a claim.
- **Fixed:** an XFS index of a remote disk was refused whole when one read of the volume's log got no answer; nothing listed rests on it
  (in no stable build).
- **Fixed:** blocks past the end of the volume (an image cut short) were hashed as zeros without a word: the row says `not whole`.

### A recovered file that is cut short says so (2026-12-25)

- **Fixed:** `udf-history` gave a file whose extents end early, or lie past the end of the disc, as `recorded`, with `runs_complete` true
  and its full size in the manifest, while it hashed and wrote only the bytes there were. The row says how many of its bytes could be read,
  the manifest gives the size written and a new `note` column, and a note counts such files. `fat-orphans` and `ext-deleted` say it too.
- **Changed:** a file with an extent that was never recorded reads `not recorded in part: N of its SIZE bytes have a recorded extent`.

### Google Cloud: what was made is known by the operation that made it (2026-12-25)

- **Security:** the number kept of a snapshot, disk, reader VM or firewall rule was that of what had its name after it was made, so another
  put there in those seconds was taken for ours, and could be deleted. It is taken from Google's record of the operation that made it. With
  no such record, or two, nothing is kept and cdexp does not delete it: a warning gives the command.
- **Security:** `gcp open` reads nothing until Google says that the reader and its disk are the ones made here, that the disk is from
  the snapshot asked for, read-only, and that no other VM has or had it. A new snapshot must be of the disk asked for. All were known by
  their names only.
- **Changed:** the reader's disk is made by a call of its own, before the VM. The account must be allowed to list Compute Engine operations.
  Tested with a stand-in for Google Cloud only.

### Google Cloud: only what this computer made is deleted (2026-12-25)

- **Security:** `gcp cleanup --yes` (and the GUI) deleted any unattached disk with the reader's labels, and `gcp close` and the clean-up
  of the firewall rule went by labels and a description. Anyone who may edit the project can write those. cdexp now keeps Google's own number
  of each resource it makes (`gcp-made.json`) and compares it just before a deletion. Without a match nothing is deleted, and it says why.
- **Changed:** disks, readers and rules made by an earlier version or another computer have no such record: `gcp cleanup` lists them apart, and
  `gcp close` refuses with the `gcloud` command to delete them by hand. Close open readers before you update.

### An export's manifest is hashed through the held folder (2026-12-25)

- **Security:** a carve or an export into a folder held open (`output_identity`) wrote its files there safely, but hashed its manifest by the
  folder's path as it ended. A folder put at that path in the moment between had its own manifest recorded in the case as this export's. The
  manifest is read through the held folder now, and the record keeps the folder's identity and whether the path still named it.
- **Security:** `case report` said of any manifest that had changed that a later export may have added rows, and then checked the copies
  against it. It checks now that the manifest still begins with what was recorded, and certifies nothing from one that does not. Rows that no recorded export added are
  counted and said, and not checked.
- **Fixed:** a carve into a held folder names its files below that folder, as an export does; one that stopped part way is in the case record
  with the rows it wrote.

### `sqlite`: a write-ahead log whose header is damaged is read (2026-12-25)

- **Fixed:** nothing of a `-wal` was read when its 32-byte header was damaged, with a note. Its frames are found by their checksums now, and
  their rows given as older ones, never as live: SQLite itself uses nothing of such a log. A note says that they can be newer.

### Event logs: a damaged chunk header no longer loses the chunk's records (2026-12-25)

- **Fixed:** an `.evtx` is made of 64 KiB chunks, and one whose header was damaged (one bad sector does it) was not read at all, with a
  note. Its records, about a hundred, each have a header of their own and are read by that now. The note says how many were found.

### `fat-orphans`: the geometry of an earlier format, from its directories (2026-12-25)

- **New:** directories left by an earlier format with another cluster size or data start each record their own cluster's number. Where two or
  more agree, `fat-orphans` gives the cluster size and the start of the data area they were written with (`unplaced_geometries`).
- **Fixed:** such a directory was said to fit "no known FAT geometry". Only this volume's was tried, and the words say that now.

### `clock-changes`: a session whose end reads earlier than its boot says so (2026-12-25)

- **New:** the sessions are in the order of the log's records, so the next boot (`until`) can read earlier than the session's own. Such a row
  has `until_earlier_seconds` now, and the table in the notes says it in words. (Asked by the MCP server.)

### No rows where a folder could not be read (2026-12-25)

- **Fixed, can affect results:** `crypto-inventory`, `doc-meta`, `exif`, `grep`, `logins`, `packages`, `persistence`, `recycle-bin`,
  `systemd-journal`, `text-logs`, `unified-log`, `webapps` and `yara` gave 0 rows with no word on folders that could not be read when
  the volume was indexed, so what they look for may be in one. They say so now, first in the notes, and `no_rows` is `not read`.

### The examination record says when a command's output was cut (2026-12-25)

- **New:** where the program that reads cdexp's output stops before its end (`cdexp ls ... | head`), the command's line in an open case's
  record has `output_cut`. It had status 0 and no word of it. The exit status is still 0.

### XFS: damage is said of the file or folder it is in (2026-12-25)

- **Fixed, can affect results:** on XFS version 5, only `check-volume` looked at the checksums of the volume's own blocks. A file whose
  inode was damaged or edited was listed with what the inode said, and a folder with a damaged block could lack entries, with nothing said.
  Now the index checks each inode and folder block as it reads it: such a folder is among the unreadable ones (also "in part"), and `info`
  counts the files. `stat`, `cat`, a hash, an export and the GUI say it of the file, also of its list of extents.
- **Changed:** indexes of XFS volumes are built again once.

### `fsevents` where the folder of page files was deleted (2026-12-25)

- **Fixed:** with no page files to read, `fsevents` said that there is no `/.fseventsd` folder, also where the volume lists it as deleted. It
  says so now, and how many deleted page files are listed in it. (Asked by the MCP server.)

### A FAT or exFAT root folder that was overwritten with zeros (2026-12-25)

- **Fixed:** the index said that such a folder is damaged on the disk, and `volinfo` that it reads as zeros. The index's messages say now that
  it reads as zeros and was overwritten or wiped. `volinfo` no longer says that no file system is left, as a FAT volume that was
  just formatted with no label has such a root too. (Asked by the MCP server.)

### Deleted files that share blocks through a list of blocks, on ext2 (2026-12-25)

- **Fixed, can affect results:** `ext-deleted` compared only the blocks that a deleted inode names itself (the first 12) with those of other
  deleted files. A file whose blocks a larger file had later was called recoverable, with a hash. The blocks named through indirect
  blocks and extent tree nodes are compared now too, where such a list is free and names blocks of the volume only.
- **Fixed, can affect results:** a deleted file whose own list of blocks is in use again, or is named by another deleted file, got a hash of
  whatever that list gives now. It has none, and `recovery` begins `not known to be the file's blocks`.

### The checksums of Btrfs files' contents (2026-12-25)

- **Fixed, can affect results:** a sector of a Btrfs file that was damaged, or changed outside the file system, was given with nothing
  said. Each sector is now checked as it is read, and read from another copy where the first is wrong and that one is sound. Where
  none is, the bytes are given, and `cat`, `hash`, an export's notes, the header `X-Cdexp-Damage-Passed` and the case report say so (feature `btrfs-contents-checked`).
- With checksums of the kind xxhash64, reading is slow (about 10 MB/s), as they are worked out in Python.

### Folders read in part are not said to be unread (2026-12-25)

- **Fixed:** a folder read in part (a damaged block of its own on ext or exFAT, or Btrfs tree blocks damaged in every copy) was counted
  with those that could not be read, and what it holds was said to be missing, though it is listed. The index's messages, `find`, `ls`
  and the GUI now keep the two apart, and an index job has `partial_dirs` (feature `partial-dirs`). (Asked by the MCP server.)

### What a file was read past, beside its bytes (2026-12-25)

- **Added:** the GUI's viewer and the API's `download` and `view` say when a file was read past a damaged MFT record (NTFS) or tree
  blocks damaged in every copy (Btrfs): the header `X-Cdexp-Damage-Passed` (feature `damage-passed`). Only the entry said it, so a hash
  made of the bytes came with no warning. (Asked by the MCP server.)

### Two deleted files with the same blocks on ext2 (2026-12-25)

- **Fixed, can affect results:** where deleted inodes keep their block lists (ext2 volumes written by older Linux), two of them can name
  the same blocks. `ext-deleted` called both files recoverable, with a hash each. The one deleted first is now said to be overwritten, by
  which inode, and has no hash. Where the times do not tell which was last, both rows say so.
- **Fixed, can affect results:** nor is a hash given of a deleted file whose blocks are in use now, but for a file deleted while open
  of whose blocks no live file has any, nor of one whose blocks could not all be compared (`recovery` says so).

### Damaged tree blocks on Btrfs (2026-12-25)

- **Fixed, can affect results:** Btrfs' tree blocks (its folders, names, times and the places of its files) were read from their first
  copy with no check, so a damaged one was listed as it was. Each is now checked as Linux checks it, with all four kinds of checksum,
  and the other copy is read where the first is damaged. The index's `problems` and `volinfo` say so.
- **Added:** where every copy is damaged, the folders read through the block are listed as unreadable in part, and `cat`, `stat`,
  `hash` and an export say it of the files it describes. A superblock whose checksum is wrong is said too.
- A Btrfs volume's index is built again once.

### The checksums of an XFS volume's own structures (2026-12-25)

- **Added:** `check-volume` on XFS version 5 checks the checksum that Linux wrote into every block of the volume's structures (allocation
  group headers, B+trees, inodes, folders, extended attributes, links), and that each is where it says it belongs. A damaged or edited
  inode or folder block was read with nothing said (feature `check-volume-xfs`).

### Errors nobody expected, in content searches (2026-12-25)

- **Changed:** where a file ended with an error that cdexp did not expect, `grep` and `yara` give the error's name and say that it is damage
  cdexp does not know or a fault of its own, and count such files (`errors_unexpected`). They looked like files that cannot be read.
- **Changed:** both say how many files they could not read past the 50 they name.
- **Changed:** the other analyses give such an error's name, and the same words, where they say why a file or a record was not read.

### Files on a floppy's sectors that were read with an error (2026-12-25)

- **Added, can affect results:** a file on sectors that an ImageDisk or Teledisk image holds as read with a data error says so, with how
  many bytes and where, in `stat`, `cat`, exports, hash sets, bookmarks and the GUI. Its bytes may be right, so it is still hashed. Only the
  disk's description counted such sectors.

### Volumes cut off while they were written (2026-12-25)

- **Fixed:** a folder with two names, as a move that was cut off half way leaves it, was called a directory loop. The index now
  says that it has two names, which, and under which its files are listed (`folders_twice`).
- **Fixed:** a symbolic link on ext or XFS whose target is only zeros had a row of NULs as its target. It now has none, and its note
  says that its block holds only zeros.
- An index built before this keeps the old words and the old target until it is built again (`cdexp index`).

### What a deleted file's blocks hold now (2026-12-25)

- **Fixed:** `xfs-log` and `xfs-deleted` gave a SHA-256 of blocks that say themselves that they are another inode's: an extended
  attribute's value, a link's target, a folder's or a list of extents. `blocks_state` now says how many of the blocks are, and whose,
  and the row has no hash.
- **Changed:** `blocks_state` in `xfs-log` and `xfs-deleted`, and `recovery` in `ext-deleted`, say that the file may have been changed
  after the copy they are from: `free now (they may still have been overwritten while free, and the file may have been changed after
  this copy)`. Where the freed inode has a later time than the copy, the row says that it was modified again, and when.
- **Added:** a note in the three analyses on what a hash of a deleted file's blocks shows, and what it does not.

### Digits taken out of the GUI's answers (2026-12-24)

- **Fixed, can affect results:** where a saved disk's URL had a short query (`disk.tar?2`), the GUI's server took that text out of all
  its answers, numbers too, as if it were a secret: sizes and times were cut, or the answer could not be read. A query under 4
  characters is no secret now, and no number is ever changed.

### A disk's source that does not answer (2026-12-24)

- **Fixed:** a cancel is heard while a disk's source does not answer: between tries, in the waits, before the source is asked
  whether it is still there, and while a request is out. The job ends as cancelled, with its rows and failed reads. It took up to
  498 seconds, and the job then ended as done.
- **Added:** after the first failed try the job and the command line say what failed, that it is tried again and the longest it can
  take (`source_trying`); `cancel_requested` says that a cancel was asked for.
- **Changed:** what is fetched ahead is asked for once, so a source that is gone is found out sooner.
- **Fixed:** "1 directory could not be read", not "1 directories".

### Answers that were empty with no reason (2026-12-24)

- **Added:** `diff --format csv` and `-o FILE`; the GUI's Save as has CSV for it too (feature `diff-csv`).
- **Changed:** `browser-history` says "in daylight saving time" beside an offset that is not the named zone's standard one.
- **Changed:** `journal --lifecycles` always says whether renames of a wiping tool were looked for: `summary.wipe_renames` is 0 where
  none was found, and null, with a note, where the records listed have no renames.
- **Changed:** the warning for MFT records that could not be parsed says how many are among 12 to 23, which hold no files.

### Files on sectors that a floppy image lacks (2026-12-24)

- **Fixed, can affect results:** a file on sectors that an ImageDisk, Teledisk or MSA image does not hold says so, and gets no hash, as
  with E01 images. It was zeros there with no word of it at the file. That is so too of sectors Teledisk left out because DOS called
  them free, which a deleted file can be on.

### An NTFS file whose own record is damaged (2026-12-24)

- **Added:** a file whose MFT record is damaged after its first sector (a bad sector, a torn write) is read where the sound part
  holds its contents or tells where they are. `stat`, `cat`, an export's `notes`, a bookmark's hash and the GUI's properties say so.
- **Changed:** where it does not, `cat`, `cp` and the GUI say which MFT record is damaged. They said "Fixup mismatch" only.

### Memory for remote disks (2026-12-24)

- **Fixed:** all the remote files open in one cdexp share 256 MiB of memory for the pages they read. Before, each had 256 MiB of its
  own, so a scan of a whole image split into 8 parts held 2.7 GB, and one of many parts could take all of the computer's memory.

### NTFS file records of a lost or older MFT (2026-12-24)

- **Added:** `cdexp mft-search` (analysis and feature `mft-search`): the MFT records that lie anywhere on a volume, for an NTFS volume
  whose `$MFT` is lost and for what is left of one from before a format. It reads the whole volume and needs no index. A path is given
  only as far as the records prove it, and what is likely but not proved says so.
- **Changed:** the description of an NTFS volume that does not open names `cdexp mft-search`.
- **Changed:** the GUI's Analyze menu opens on a volume with no index or no file system, for the analyses that need neither.

### Files on sectors that nobody read (2026-12-24)

- **Added:** an acquisition that meets a bad sector puts something in its place, mostly zeros, and E01, Ex01, AFF and AFF4 images
  record where. A file on such sectors now says so, with how many bytes and where: in an export's `notes` and `not_whole`, `stat`,
  `cat`, the GUI's properties, viewer and downloads (feature `never-read`).
- **Changed:** `hashset` and a bookmark give such a file no hash, as it would not be the file's. `diff --hash` calls a pair of files
  that differ in nothing else `undetermined`, a new change that is always in the `counts`.
- **Added:** on RAID, LVM, storage spaces, shadow copies, images inside images and compressed files, it is told by what is read for
  the file, as "up to N bytes". A file beside such a sector may then be marked too.
- **Fixed:** of an E01 set with error tables in several segments, only the last table was used.

### The sessions of a Windows volume whose clock was wrong (2026-12-24)

- **Fixed:** `clock-changes` listed the sessions by their boots' times. A boot on a wrong clock has a time before or after its
  neighbours', so a session could have another's end, and `--check-time` named a different session than the list. The sessions
  are now in the order in which the logs wrote them. `until` is the next boot's time by its own clock, and can be earlier than `boot`.
- **Fixed:** two boots less than five minutes apart were one session, which hid that the first had no correction logged.
- **Fixed:** `--check-time` and the clock notes named, for a time after a wrong clock was corrected, the session of that clock where the
  records of another ran past that time.
- **Added:** `last_logged`, the last time a session's records show, for every session where it is known (feature
  `clock-sessions-log-order`).

### Deleted NTFS files that name the same clusters (2026-12-24)

- **Added:** a deleted NTFS file says when another deleted file's MFT record names some of its clusters too. One was written over
  the other, so its contents may be that one's. `stat`, the GUI's properties and `doc-meta` give the other's path
  (`clusters_shared_with`, feature `ntfs-clusters-shared`). `cat`, `cp`, `hashset` and downloads say that the bytes may be another
  file's: they gave 207 of the 887 deleted files of a public Windows 7 image with no such word.
- **Added:** `stat` says of a deleted NTFS file whether its clusters are in use again, as the GUI does.
- **Changed:** the index of an NTFS volume that has deleted files is built again at its next use.
- **Fixed:** the volume list, `ls`, `find`, `diff` and `index` said to index a volume again for folders that are damaged on the disk, where
  the index job said not to. All now say it only of folders that the disk's source did not give.

### An index build whose source does not answer, and indexes that are in use (2026-12-24)

- **Changed:** an index build whose source is gone (a block it gave earlier is not given again) stops at that read and makes no index,
  where it waited up to 150 seconds and often left a short one. The index made before stays as it was: a new one is built beside it
  and takes its place only when it is finished.
- **Changed:** a folder that the source did not give is asked for once more when all the others are listed. If it is not given then
  either, the index is kept and names it (`unanswered_dirs`, `unanswered_paths`), and `cdexp index` ends with status 3.
- **Added:** an index that lacks more of what the source did not give does not take the place of one of the same version of the source
  that lacks less. The GUI's index job says so in `kept_before` (feature `index-kept-before`). Its `incomplete`,
  `unreadable_dirs`, `unreadable_paths` and `unanswered_dirs` are then of the index that stayed.
- **Added:** an index records which version of the disk's source it was made of (`source_version`), and is not used for another one.
  Every file the disk is made of counts: segments, parts, members, parents, extents, a CUE sheet, a bundle's images and bands.
- **Fixed:** UFS, VMFS, cramfs, APFS and ReFS volumes name the entry or the folder that the source did not give. UFS and VMFS called it
  a problem of the volume, and ReFS and cramfs made no index.
- **Fixed:** a compressed archive (`.tar.gz`, `.tar.bz2`, `.tar.xz`) reads on after a read that got no answer, and such a read of a
  bzip2 archive, or of one that bsdtar reads, is no longer taken for a damaged archive.
- **Fixed:** an index build could wait without end, and without a word, for a program that read the index it was to replace, and
  could not be cancelled there. It says that it waits, for up to 60 seconds, and then ends with an error and keeps the earlier index.
- **Fixed:** two builds of one volume at the same time shared one unfinished file, so rows of both could end in one index. The second
  waits for the first now, says so, can be cancelled, and uses the index that the first made.
- **Fixed:** on Windows, a file system or share without file locks was taken for one where another cdexp holds the lock.
- **Fixed:** an array (`md:`) with a member that is a differencing disk (a qcow2 snapshot, a VHDX with a parent) could not be opened.

### What the disk's source did not give is said by every analysis (2026-12-24)

- **Added, exit status 3:** a command that finished, but could not read something because the disk's source did not answer (a server
  error, a lost connection, a share that went away) after every retry, ends with status 3, where it ended with 0. Its first note
  and its last line begin with `INCOMPLETE:` and name the files. `cp` and `collect` end with 3, not 1, when that is the only reason
  that files were not copied.
- **Added:** `source_failures` in a GUI job, in a result's summary and in `FILE.provenance.json` (feature `source-failures`).
- **Changed:** a run whose source is gone ends at once and keeps the rows it found, where every read after that waited out its
  retries. It also ends after 25 files in a row that could not be read. What it would have counted is left out, never given as 0.
- **Fixed:** an analysis that could not read what its answer rests on said that there is none. It ends with the source's error now,
  and a column or note that could not be looked up says `not read: the disk's source did not answer`. When something else ended the
  analysis after that, such as damage of the disk, the command's last line and `later_error` say that too.
- **Added:** a volume whose index misses folders that the source did not give when it was built says so in every run that rests on
  them, with the command that builds the index again. Damage of the disk itself is said as before, and changes no status.
- **Fixed (Windows):** a failed read of a local image or share could be given the Windows error number of an earlier call, so
  that a source that did not answer was taken for "file not found". The number is cleared before each read now.
- **Added:** the GUI's index job gives `unanswered_dirs` beside `unreadable_dirs` (feature `index-unanswered-dirs`): how many of the
  directories it could not read may come back when the volume is indexed again. When it is none, the job's message says so.

### `check-volume` on a damaged FAT or exFAT volume (2026-12-24)

- **Fixed:** the check ended with an error at the first FAT, folder or allocation bitmap that could not be read. It says what could
  not be read now (`unread`: how many bytes, from where), checks the rest, and takes a damaged FAT's entries from the other FAT.
- **Added:** where a folder or a chain could not be read to its end, clusters and folders that nothing reaches are given as a
  `note`, not as lost: they may belong to what was not read. The coverage says `not known` with the reason, not a number.

### A file read through the second FAT says so everywhere (2026-12-24)

- **Added:** `stat`, `hashset`'s `note`, a bookmark's hash, and the GUI's details and viewer say that a file's cluster chain was read
  from the second FAT, as `cat` and an export's `notes` did. `stat` and the details say it of a folder too (feature
  `second-fat-entry-note`).

### CSV output that ended with an error (2026-12-24)

- **Fixed:** `pcap --format csv` ended with an error at the first name or HTTP row, and `persistence --format csv` at the first
  launchd job of a Mac, each after the rows before it. JSON was whole. Since 2026-12-20 and 2026-12-17.
- **Added:** `persistence` gives `changed` (the inode's change time) for launchd jobs and login hooks, as it does on Linux.

### Scheduled tasks: a crafted registry cannot keep `tasks` busy (2026-12-24)

- **Fixed:** a key under TaskCache\Tree that lists itself was walked again and again, up to 32 deep, so a few such keys could keep
  `tasks` busy without end. It is not followed again now, the keys and their values are counted, and what is left out is said.
- **Fixed:** of two Tree keys with one path the last was read, so a second one could cover a hidden task. The first is read now, as
  Windows does, and the row's note names both.
- **Fixed:** a task key filled with other values, or with one that Windows would not write, cannot keep itself or another task
  out of the list: each key has its own share of what is read, and a key that is not wholly read is named, with a row in Tree.
- **Fixed:** registry keys that share a list of 65,535 empty lists of subkeys could keep every command that walks a hive busy.
  Such lists are counted for the whole hive, and what is left out is said.
- **Changed:** `hidden` is empty, not false, for a task whose Tree entry was not read while part of the Tree could not be. A row's
  note now also says when a registered task has no Tree entry, when its values could not all be read, and when its Tree entry
  names a Tasks key with no path or with another one. A Windows 10 registry gives the same rows as before.

### A FAT file that was read through the second FAT says so (2026-12-24)

- **Added:** where the first FAT is damaged, cdexp follows a file's cluster chain in the second. Only the index build said so, and
  only as a count. Now `cat` says it of the file on its error output, an export says it in the manifest's `notes`, and a download
  from the GUI's API has the header `X-Cdexp-Second-Fat` (feature `second-fat-said`), each with how many of the chain's links it was.

### Windows ARM64: the hashes of disks and files are Windows' own where that is faster (2026-12-24)

- **Changed, no digest changes:** on Windows ARM64 the hashes of whole disks, files, exports and manifests are computed by
  Windows (CNG) where that is at least 1.5 times as fast as the Python cdexp runs on: SHA-256 with python.org's Python (1,891 MB/s
  against 426), all five with uv's, which the package carries. `cp` of a 300 MiB file, which takes four hashes of it: 9.3 s
  before and 3.4 s now with uv's Python, 3.9 s and 3.4 s with python.org's.
- **If Windows gives an error:** before a hash begins, Python's is used, and `cdexp doctor` says so. In the middle of one, the
  command says it, and no hash is given.
- **New:** `CDEXP_HASHLIB=1` uses Python's own for all of them, to repeat a result both ways. `cdexp doctor` says which is used.
- Every other platform hashes as before.

### mail: a deleted Outlook Express message that never was (2026-12-24)

- **Fixed, can affect results:** in an Outlook Express folder (.dbx), a freed block of message text could be taken for a deleted
  message's index record. `mail` then listed one more deleted message, with a number and "no message text" and nothing else. On the
  NIST Hacking Case image nothing changes (2,035 rows).

### VHDX: a crafted log cannot keep a reader busy (2026-12-24)

- **Fixed:** opening a VHDX with a crafted log to replay could take hours: each of its entries could claim the whole log, and each
  was checksummed again from every start. Each is read once now. A log over 64 MiB, or one whose entries claim over 8 times its
  length, is refused with the reason (Windows writes logs of 1 MiB).

### LVM after moves, reshapes and disks that disagree (2026-12-24)

The new LVM reader, reviewed a second time and compared with Linux 6.8 on 538 sets of disks: nothing wrong without a word.

- **Fixed, can affect results:** wrong with no warning in the new reader until then: a volume when another has the name LVM gives a
  physical volume (`pv0`, `pv1`), one caught in a `pvmove` after its first segment, a RAID volume after `lvconvert --stripes`,
  `--stripesize` or a layout change, and a mirror whose first disk had been away.
- **Fixed, can affect results:** two disks whose LVM metadata disagree under the same number are refused and named; their order decided.
- **Now said:** a thin pool at another transaction than its group, an integrity journal that is not read, metadata that Linux
  refuses, a disk whose group's metadata is on other disks.
- **Fixed, can hide evidence:** these were refused and open now: a volume with a lost (`error`) segment, a cache never used, the
  origin of a merge gone invalid, LVM on one member of a RAID1 with metadata 0.90 or 1.0.
- **Fixed:** damaged LVM metadata can no longer take very much memory or time. A Storage Spaces member that ends early during a
  rebuild gives a normal read error.

### LVM and md RAID volumes that were read wrong with no warning (2026-12-23)

LVM, md RAID and LUKS were compared with Linux 6.8 on some 400 sets of small disks made by Linux's own tools. Several
kinds of volume gave wrong bytes and nothing said so. **If you reported files from one of the volumes below, read them
again.** Most of the faults were in the library that read them, dissect.volume (3.18 was tried, no other release),
and the RAID6 rebuild's were cdexp's own. cdexp still takes the RAID layouts from the library,
so it now asks for dissect.volume 3.18 or later, and for LUKS dissect.fve 4.6 or later.
Where an older one is installed all the same, `md:`, `vg:` and LUKS refuse and `cdexp doctor` says why.

- **Fixed, can affect results: LVM.** Wrong in every version that opens them, v0.1.0 and stable-20261223b included:
  - a snapshot (`lvcreate -s`) gave its raw store, and an origin being merged with its snapshot gave the old data:
    since the first version (2026-10-12);
  - a striped volume, opened with `vg:`, had its stripes in the wrong order, and a volume whose disk had been away from
    its group could be read by that disk's old metadata: since `vg:` was added (2026-10-29);
  - a thin volume lost data next to blocks never written, so what followed was missing or moved, and one over an
    external origin gave zeros for the origin's data: since thin volumes are listed (2026-10-29).
- **Fixed, can affect results: md RAID opened with `md:`.** Wrong since `md:` was added (2026-10-29), stable-20261223b
  included:
  - a member that had failed or been unplugged was read as current (RAID1, 4, 5, 6 and 10), and so was one whose
    rebuild had not ended (RAID1, 5 and 10) and a write journal (RAID5);
  - an array imaged while a member was being added, or a RAID10's chunk size changed, was read by one layout only;
  - RAID1, 4, 5, 6 and 10 with metadata 0.90 ended at half their size. A RAID1 with metadata 1.0, or of disks of
    different sizes, and a RAID10 with three near copies on four or five disks, went on past their end.
- **Fixed, can affect results: a DDF array that is not the first on its disks** (since DDF arrays open, 2026-12-03;
  stable-20261204 to stable-20261223b) was read from the wrong place altogether.
- **Fixed, can affect results: damaged volumes.** Linux was asked, in a virtual machine, what it does with each:
  - md superblocks, DDF headers, the metadata of thin pools and caches, LVM's labels and both copies of a LUKS2 header
    have checksums that were not looked at. An md member whose superblock does not match is left out, as Linux does,
    where the array can be read without it; a block of thin metadata that does not match gives an error for what it
    maps, as Linux does. Where Linux does not start the volume at all, cdexp still reads it if it can, and says so;
  - a read of a volume whose disk image is cut short, or whose own metadata is damaged, gave less than was asked for, and
    what followed moved up. It is an error now, for LVM, md RAID, Windows' dynamic volumes and Storage Spaces;
  - an array not shut down cleanly with a member missing, a mirror's halves used apart, a member with a list of bad
    blocks, an LVM RAID with no superblock left, integrity checksums that are not checked, and a second LUKS2 header
    that cannot be read are now named;
  - a LUKS1 volume is opened by its first header, as cryptsetup does.
- **Fixed, can hide evidence:** one damaged LVM volume no longer ends the listing of the others, and a volume that cannot
  be opened is listed with the reason. A member disk that does not respond is no longer "not a RAID member".
- **Fixed, can affect results: a RAID6 rebuilt from parity** (since that was added, 2026-12-03; stable-20261204 to
  stable-20261223b). With two members missing it was wrong in the left- and right-asymmetric layouts, the three DDF
  ones, left-symmetric-6 and right-symmetric-6; in right-asymmetric-6 with one missing too.
- A RAID1 listed from one member (`LABEL:md`, since 2026-12-03) has the same size faults. Read from one member that is
  not current, it gave old data with no word; it still gives it, and now says that the other members may be newer.
- **Versions before 2026-12-03, v0.1.0 among them,** read RAID4, 5, 6 and 10 wrong altogether, as the entry of that day
  says.
- **What to do.** Open such a volume with this version and compare the hashes of the files you reported. Read its
  description first: members left out, and copies that may be old, are now named. Volumes are indexed again
  when next opened.
- **What was not wrong.** The old version was run on the same disks and agreed with Linux on:
  - LVM: linear volumes, in several pieces or over several disks too, old-style mirrors, and the origins of snapshots
    that are not being merged;
  - md RAID since 2026-12-03, with metadata 1.1 and 1.2 and all members present and current: RAID0 of equal disks,
    RAID1, RAID4, every RAID5 and RAID6 layout, and RAID10 near, far and offset, but for the end of the RAID1 and
    RAID10 named above. RAID4 and 5 with one member missing, and left- and right-symmetric RAID6 with two (mdadm's
    default is left-symmetric);
  - LUKS1 and LUKS2: every volume that opened. Those that did not were refused, not read wrong.
  Not tried with the old version: an array or group with a disk image that is cut short.
- **Telling from an old result.** Mostly it cannot be told: the old descriptions do not name striped or thin volumes,
  stale members or the RAID6 layout. These do show it: a count such as "4 of 3 members present", and "rebuilt from P and
  Q parity" (check the layout with `mdadm --examine`). A snapshot read wrong begins with `SnAp` and has no file system.
  This version names stale and missing members when it opens a volume, but not whether an LVM volume is striped, thin or
  a snapshot: `lvs -o +segtype` on a copy does. An export's manifest names the build that wrote it (`tool_version`).
- **Fixed, can hide evidence:** one LVM RAID volume no longer hides its whole group. LVM RAID, snapshot, dm-cache and
  dm-writecache volumes are read, and what is inside a RAID1 is listed from one member.
- **Fixed:** RAID10 with a member missing in every layout, RAID0 of disks of different sizes, a second array on the same
  disks, and metadata 1.0 on a disk of any size open. A damaged or cut-short member is named, and what is missing is an
  error.
- **Fixed:** LUKS volumes that refused the right passphrase open (another cipher in the key slots, 192-bit CBC keys,
  more hashes, an unbound key slot). Of the two LUKS2 headers, the one cryptsetup would use is used, and a volume that
  has lost one of them is recognized and opens.
- **Fixed, can hide evidence:** LVM on a whole disk with no partition table, or directly on an array opened with `md:`,
  is listed. `info` and `unlock` name the LVM volumes inside a LUKS volume whose key is saved, and how each opens.
- **Fixed:** partitions listed on a disk that is itself a RAID member (metadata 0.90 or 1.0) are said to be the array's.
- **Fixed:** when a remote disk's server does not answer while a key is tried, that is what is said, not a wrong key.

### Deleted names' inodes, and LUKS2's second header (2026-12-24)

- **Fixed, can hide evidence:** a LUKS2 volume whose first header is written over or cleared was listed as empty. It is known and
  opened by its second header now, where no file system is found on the volume, and its description says so.
- **Fixed:** a LUKS2 volume with one of its two headers damaged could not be unlocked. The whole one is used now, and this is said.
- **Fixed, can affect results:** `ls` on ext and XFS: a deleted name found in a folder's blocks no longer shows its inode's size,
  link target or times as its own. They are in `inode_fields`, as the last file to hold that inode number left them, which can be
  another file (6 of 133 names on test XFS volumes).
- **Fixed, can affect results:** `ext-deleted`: a long symlink's target is given only where its block still holds nothing else; a
  modification time that is only the 2038 limit is "not known"; the notes say that a size from the journal is as of the copy named.
- **Fixed:** `cp -r` and `collect` no longer end before the first file when the disk's source does not give one place of what they
  fetch ahead: the files that can be read are copied, and the others have their `NOT EXPORTED` rows.
- **Fixed:** `crypto-inventory` checks a LUKS header's sizes before it reads by them: a crafted one read the whole volume to memory.
- **Fixed:** `unlock` refuses a LUKS key slot with a key of more than 1 KiB. A crafted header with a very long one kept it busy: each
  piece of the key costs all of the slot's iterations again.
  `unlock` also checks the second header's size where the first is there.
- **Fixed, can hide evidence:** what the index build warns of (damaged NTFS file records and the folders they cost, folders that could
  not be read, the second FAT used) was in the build's own output only. It is kept with the index now: `info`, `ls`, `find`, the
  GUI, the API and an export's manifest have it. NTFS volumes with damaged records are indexed again; other volumes get it when
  they are next indexed.
- **Fixed:** `volinfo` of a replayed view or a shadow copy opened by its place (`at:OFFSET@replayed`) ended with an error.
- **Changed:** a volume opened by the copy of its boot sector keeps that note in its index, so `ls`, `find`, `cp`, `collect`,
  `info` and exports mention it. An index built before gets it when it is built again.

### An XFS volume with its log replayed (2026-12-24)

- **Added:** `LABEL@replayed` for XFS version 5: the volume as Linux would show it after its replay of the log, computed in memory.
  It gave the same as Linux 6.8 on 321 random volumes that were cut off while mounted. Nothing is written.
- **Fixed:** `xfs-log` said that a transaction without its commit would be replayed on the next mount. Linux does not replay it.

### Two ZIPs on one disk (2026-12-24)

- **Fixed, could hide evidence:** a disk without a partition table whose first bytes are a ZIP's, with another ZIP (any Office
  document) in its last 64 KiB, was listed as one ZIP archive, and its file system was not named. Now the file system is volume 0,
  the first ZIP `0:zip` and the last one `0:zip-end`. Where cdexp finds no file system, volume 0 says that there is another ZIP.

### An ext volume with its journal replayed (2026-12-23)

- **Added:** `LABEL@replayed`: an ext3 or ext4 volume as Linux would show it after it replayed the journal, computed in memory.
  Nothing is written, and a remote disk is read where needed only. `info` and the GUI list it where it differs from the volume
  as it lies, which stays the default. Fast commits are left out, and their number is said first. There is no view where Linux
  would refuse the mount, and the reason is given. An export says which of the journal's copies a file rests on.
- **Fixed, can affect results:** `diff` could give a deleted file as moved to a renamed file's new name when both were made in the
  same clock tick.

### What an earlier use left on a disk, and copies that are not whole (2026-12-23)

- **Fixed, can hide evidence:** on a disk with no partition table, what an earlier use left in the first bytes (a tar, a CD image's
  descriptors, an Amiga table, a raw CD image) no longer hides the volume there. Both are listed: the volume as `0`, the other
  beside it. `-v` opens them, and commands never pick them by themselves. A volume that opens only by its boot sector's copy is
  `0` too, with a note that it can be from before the disk's last use.
- **Fixed, can hide evidence:** a disk that starts with a disk image's first bytes (VHDX, E01, qcow2 and others) is read as the
  disk it is when that image does not open or holds nothing known.
- **Fixed, can affect results:** the draft report a person signs said only that a copy that is not whole matches its manifest row.
  It says so now at its top, in the statements and at each row. The GUI's exports are listed and checked in the draft too.
- **Fixed, can affect results:** `xfs-log` gave a file's path by where its folder is now. It gives the path as it was when the file
  last had that name, as far as the log shows, and says where that is not known.
- **Fixed, can affect results:** `reiserfs-deleted` could give a deleted file another folder's path.
- **Fixed:** `cdexp gui --exit-on-stdin-eof` also stops when nobody reads its error output any more.
- **Added:** the export manifest's last column, `not_whole`, says why a copy is not the whole file (its archive is cut short, its
  clusters are in use again, or JFFS2 bytes are gone). `cp`, `collect`, the GUI's export, `case report` and `seal verify` give
  the count.
- **Added:** an archive or a CD image over the start of a partitioned disk: the description names the GPT left at the end.

### Deleted files that read as zeros, and Linux file systems (2026-12-23)

- **Fixed, can affect results:** `hashset` called the hash of a deleted file whose clusters read as zeros "most likely the file's
  hash", and matched it with a set that held the hash of so many zeros. The row stays, says "only zeros" and what can have
  caused it, and matches no set.
- **Fixed, can affect results:** a live compressed F2FS file with a zeroed or cut cluster read as zeros without a word. It is an
  error now, as in Linux.
- **Fixed, can hide evidence:** a ReiserFS file of more than 1,000,000 data items read as zeros past them, unsaid.
- **Fixed, can affect results:** times before 1970 on F2FS and EROFS. F2FS and ReiserFS volumes say when changes are only in the log.
- **Added:** the export manifest, `cat`, downloads, `fat-orphans`, `udf-history`, `xfs-deleted` and `xfs-log` say when a deleted
  file reads as only zeros. The manifest, `cat`, `hashset` and `fat-orphans` also say how many of its clusters do.
- **Changed:** F2FS, ReiserFS, EROFS and JFFS2 volumes are indexed again when they are next opened.

### Journals that were not replayed (2026-12-23)

- **Fixed, can hide evidence:** cdexp said nothing when an XFS volume's log was not replayed. After a crash or a pulled plug most
  files can be missing from the listing (on 65 of 100 test volumes at least 9 in 10). `volinfo` and the index now say so, with
  figures. ext4's note has figures too.
- **What to do** for XFS version 4, and wherever `info` gives a reason for no such view, until cdexp can show those replayed: keep the image as it is, mount a second copy of it in Linux, which
  replays the journal, and examine both. Each can list files the other does not.
- **Added:** the volume list says in a field of its own (`journal_not_replayed`) whether a journal holds such changes.
- **Added:** problems noted while indexing are shown by `info` and the GUI's volume list, counted by `ls`, `find`, `cp` and
  `collect`, and written in the export manifest.
- **Fixed, can hide evidence:** `xfs-log` lost the record that goes round the log's end, and did not know freed blocks as cancelled.
- **Changed:** ext and XFS volumes are indexed again when they are next opened.

### Crafted input that takes long, and packages (2026-12-23)

- **Fixed:** `clock-changes` and browser history no longer take quadratic time on crafted input. Their results are the same.
- **Added:** a Windows package for one user (.msi, ARM64), built by `tools/package.py`. It is unsigned, has not been tried in a
  real install, and is not published.
- **Changed:** packaged builds ignore `OPENSSL_CONF` and the other variables that make OpenSSL load code.
  `CDEXP_KEEP_OPENSSL_CONF=1` keeps them.

### SQLite databases against SQLite itself (2026-12-23)

Compared with SQLite on 130 databases of real computers: 1,788 tables and 1.26 million rows. All are the same but one table,
which is past the limit of 1,000,000 records (said in a note).

- **Fixed, can hide evidence:** `sqlite` left out rows in use that were like another in all but the rowid, and rows whose
  column types go on on an overflow page. Neither was said.
- **Fixed, can hide evidence:** an edited header, list of tables or first byte of a page could hide rows with no word of it.
  The bytes a header keeps at pages' ends are searched. Pages in two tables' trees, or marked as holding no rows, are told
  and their rows given.
- **Fixed, can affect results:** records of SQLite's own list of tables were given as live rows of a table with five columns.
- **Fixed, can affect results:** a deleted record of SQLite's own list of tables says so also when it is cut or partly written
  over. It came as a deleted row of a table with five columns, with no word of it.
- **Added:** rows in use that cannot be read are counted, by table and rowid.

### Partition tables with odd or damaged entries (2026-12-23)

- **Fixed, can hide evidence:** one partition entry that cannot be followed no longer hides the others. What was not listed
  before is numbered after the volumes that were, so saved indexes and volume numbers keep their meaning.
- **Fixed, can affect results:** BSD partitions are placed where they are on the disk. They were placed as if their slice began
  at byte 0. The slice itself is listed too.
- **Added:** a second extended partition's partitions, unused MBR entries that still name a place, and GPT entries at LBA 0
  are listed and marked.
- **Added:** descriptions say when a partition overlaps another, runs past the disk's end or ends before it starts, and when a
  table counts in 4096-byte sectors.

### Indexes made by an earlier version (2026-12-23)

- **Fixed:** in the development version since commit 68bb7822 of this day, a volume indexed by an earlier version did not
  open ("no such column: exact"). It is indexed again, as intended. No stable build had this fault.

### Linux volumes against Linux itself (2026-12-23)

ext, XFS and Btrfs were compared with Linux 6.8 on hundreds of random volumes. No difference in live files is left on any
volume tried. These volumes are indexed again when next opened.

- **Fixed, can hide evidence:** one unreadable inode kept a whole ext or XFS volume from being indexed. Folder entries of ext
  were left out, most with a note and some without one. ext4 volumes with bigalloc did not open.
- **Fixed, can affect results:** times before 1970 (ext, XFS, Btrfs) and past 2038 (ext4) were wrong. Small ext4 files kept in
  their inode were cut at 60 bytes. Some Btrfs files read short or with another extent's data.
- **Fixed, can affect results:** `ext-deleted` gave the deletion's time as `modified` on most rows, and some names of an
  earlier file. `modified_from` says where the time is from. Blocks that held other data since, and older states, are said.
- **Fixed, can affect results:** `xfs-deleted` checks its names and blocks against the log. Some rows had other files' data.

### Damaged file systems list what is left (2026-12-23)

- **Fixed, can hide evidence:** on UDF, JFFS2, ReiserFS and EROFS, one damaged folder entry no longer hides other names, and
  what was lost is said. JFFS2 names whose folder cannot be reached are listed under `/(inode N)`.
- **Fixed, can hide evidence:** files named `.` or `..`, and second entries of one name, are listed with a note on UDF, JFFS2,
  ReiserFS, EROFS, F2FS and QNX.
- **Fixed:** these readers bound repeated blocks, long paths and shared runs, and say when a limit is reached.
- **Fixed:** on QNX and JFFS2, a folder still in use is no longer listed as deleted because a deleted folder names it too.

### Wrong clocks (2026-12-23)

- **Fixed, can affect results:** `clock-changes` offered an estimated offset even where the order of the log's records rules it
  out. Such a session now gets the most its clock can have been fast. Run a report again if it says "about N s fast" for a
  session with no logged correction.
- **Added:** `--clock-corrected` for `execution`, `explorer`, `jumplists`, `launched`, `shellbags`, `tasks`, `usb`, `accounts`,
  `network` and `system`. `timeline` names a time that has only an estimate. Its prefix is now `(clock-corrected: ...)`.
- **Added:** the verdict `after_correction` for a time written after the clock was set right.
- **Fixed:** the GUI kept "no zone of record" until it was restarted, and an analysis ignored a zone set for the session only.

### Windows artifacts and hashed comparisons (2026-12-23)

- **Added:** `usb` ties each MountedDevices value to its device and says how. Devices that share a serial number are told
  apart. With two Windows installations on a volume, each lists its own users.
- **Added:** `explorer` estimates when each RecentDocs entry was last used, with bounds. It is never given as a recorded time.
- **Added:** `browser-history --no-ad-hosts`, and a Tor Browser that was never used is said. `network` says when FileZilla's queue
  is empty. `exif` tells photos and videos copied from a phone.
- **Added:** `diff --hash-estimate` says how many files and bytes `--hash` would read, and what a remote source would send.
- **Added:** `launched` says why a first run is later than the last. `fsevents` and `sqlite` say why they gave no rows.

### NTFS volumes with a damaged file table (2026-12-23)

- **Fixed, can hide evidence:** a sector of `$MFT` that cannot be read costs the records in it. It kept the whole volume from being
  indexed. A record damaged after its first sector keeps its name.
- **Fixed, can affect results:** the files of a folder whose own record is lost were listed among those of deleted folders. They
  are together under `/$Orphan/(MFT record N, sequence S)`, with a warning, and the root's files stay in place.
- **Fixed, can hide evidence:** lost records are counted and said (`unread_records`, `lost_records`, `lost_folders`), also those
  that hold only zeros. The first four records are read from `$MFTMirr` when the table's own are damaged.
- **Fixed:** a volume whose `$Secure` or change journal cannot be found opens without it, and says so.
- Volumes whose index counted damaged records are indexed again. **An index made earlier of a volume with records of zeros can
  lack this warning:** delete the index and build it again.

### SQLite's write-ahead log, and why there are no rows (2026-12-23)

- **Fixed, can affect results:** `sqlite` gave rows as `live` that SQLite itself does not use: those of a transaction that was
  rolled back, and those after a frame whose checksum does not hold. They are older rows now, and a note says that they were
  perhaps never in the database.
- **Added:** `sqlite` reads what a `-wal` file keeps from before it was last started again, as older rows with a note. It says
  when a `-wal` was read only in part.
- **Changed:** 26 more analyses say why they give no row: not read, left out by what you asked for, not found, or empty. The
  word "empty" is used only when everything was read. `execution` names the hives it lacks also when it has rows.

### Web searches, the Recycle Bin and ReFS file sizes (2026-12-23)

- **Added:** `lnk` and `jumplists` say in `note` when a shortcut's description, relative path, working folder or icon string is
  longer than the 260 characters the format allows, with its length. The whole string is shown, as before.
- **Changed:** `browser-history` gives one row per web search: the same words, search engine and profile, with visits within 30
  minutes of each other. `search_url_count` says how many addresses it stands for, and `--search-urls` lists each one as before.
- **Fixed, can affect results:** `recycle-bin` no longer says that an item was restored or moved out when Windows 10 or later had
  deleted it from the bin for good.
- **Added:** `recycle-bin` says whether a recycled folder was empty when it was deleted (`folder_was_empty`: no, yes or cannot be
  told), and what that rests on.
- **Added:** `journal` says when a rename is a move into the Recycle Bin. For a file deleted from the bin, it says where the
  file was before and when it was recycled. `path_now` is given for junctions too.
- **Fixed, can affect results:** `mlog` gives each ReFS file the size logged in its own life. The first of two files with one name
  had the later one's size, and a hard link or a moved file had none.
- **Added:** Properties in the browser shows a deleted exFAT file's first cluster and the state of its contents, and which other
  entry claims a deleted FAT or exFAT file's clusters. It shows an ext file's owner and permissions, too.

### Windows event logs against Windows' own reader (2026-12-23)

Compared with `wevtutil` on 141 logs of a Windows 11 computer: 256,400 records, none of their values wrong. Logs of Windows 7
to 10 and Server, and logs of a running computer, were not compared.

- **Fixed, can affect results:** a time that an event keeps in its own data as a SYSTEMTIME was moved by the examining computer's
  time zone, in every version since 2026-10-22, v0.1.0 included. On a computer set to UTC it was right. **If you reported such
  a time, look at it again.** Few events have one: LsaSrv 45058, Eventlog 108, LSA 200, Windows Filtering Platform
  connections 2000 and 2001, BitLocker 805, 806 and 843, and VolumeSnapshot-Driver 106 among them. The time an event was
  logged, and `clock-changes`, were not affected.
- **Fixed, can affect results:** a GUID in an event's data had its first three parts in the wrong byte order.
- **Fixed, can affect results:** SIDs with a large authority, ANSI strings and arrays of BOOL are read as Windows reads them.
  Values an event holds twice, or lacks, are no longer mixed with another record's, and an event's own `Version` or `Level`
  keeps its name (it was `Version_1`).
- **Fixed, can hide evidence:** a damaged record header no longer ends its chunk, and lost records and chunks are counted.
- **Fixed:** copies that an earlier use of a chunk left in it are counted, not listed as further records.

### Disk images with a damaged area, and sources that do not answer (2026-12-23)

- **Fixed, can hide evidence:** a disk image damaged in one place lists what the rest of it holds. A place that cannot be read is
  named, with the reason, and a volume whose start is lost says that what it holds is not known.
- **Fixed, can affect results:** a volume is no longer listed as "recognised but not read", or left out, when the disk's source
  did not answer. The command stops with the source's error, and trying again opens the volume.
- **Fixed, can hide evidence:** `check-disk` ended at the first part of an image that cannot be read. That part is a row of its
  own now, the rest is checked, and the report says how many bytes were not read.
- **Fixed, can affect results:** an ext or XFS symbolic link whose target could not be read says so. It was shown with no target.
- **Added:** `check-disk`'s `fill_pattern` is in the browser's table.

### Files cut short inside an archive (2026-12-23)

- **Fixed, can affect results:** a file whose archive ends inside it is said to be cut short. `hashset` names it in a note, and
  `diff` says `cut short on side A` or `B`, also without `--hash`. The export's log and job message count such copies, and the
  case record no longer marks a view of one as complete.
- **Fixed:** a range past what is there of a cut `.gz` ends with an error.
- **Fixed, can affect results:** on Python 3.13.17 and 3.14.10, a tar file whose recorded size is not a number (a damaged or
  crafted archive) had its contents read as headers. Files inside an inner tar could be listed as if they were in the outer one.

### Deleted ext files by file, account changes in the logs, and finding files by content (2026-12-23)

- **Fixed, can affect results:** `ext-deleted` could take a journal copy of another file that had the same inode number for the
  file's own. Each row is one file now: `file_key`, `file_key_note` and `file_copies` tell them apart, and the summary counts
  rows, files and inode numbers.
- **Added:** `accounts` on Linux links each account, removed account and changed group to the lines of `auth.log` and `secure`
  that record it (file, line, time, and why it is linked). Names that only the logs hold are listed, and it says how far back the
  logs go. No line is quoted, so no password or hash is shown.
- **Added:** `find --type image` (or `pdf`, `archive`, `document`, ...) finds files by their contents, whatever they are named.
- **Added:** `zipscan` gives each offset from the start of the volume too, and says what every offset counts from.

### Registry names and values as Windows gives them (2026-12-23)

Run again the reports that read the registry: `reg`, `usb`, `network`, `accounts`, `system`, `execution`, `tasks`, `shellbags`.

- **Fixed, can hide evidence:** registry text that begins with a Russian, Chinese, Japanese, Arabic or other letter past U+00FF was
  garbled and cut short. It is read as Windows reads it.
- **Fixed, can hide evidence:** a list of strings (REG_MULTI_SZ) ended at its first empty string, which hid pending file deletions.
- **Fixed, can affect results:** a number with no data was shown as 0. It is an error now.
- **Changed:** 16 or more bytes that are all printable ASCII are read as 8-bit text (from 8 bytes if their number is odd), and a
  note gives the other reading.
- **Added:** what a damaged hive has lost is said in every analysis that reads it, and by the key asked for. A hive whose first
  block is damaged is opened with the copy in its transaction log, as Windows does. Crafted lists no longer hang.
- **Fixed, can affect results:** `shellbags` showed a phone or camera whose name is not all ASCII with its name cut, or as a GUID.

### Analyses whose source stops answering (2026-12-23)

- **Fixed, can affect results:** on Windows, a damaged sector of a disk or image that is read directly is said to be damage, and
  what is around it is read. It was taken for a source that went away, or for an error of no kind.
- **Fixed, can affect results:** `owner`, and what uses its table (`find --shared`, `nonzero-map --live`, the files `check-image`
  names), kept a table built while the disk's source did not answer: files were missing from it, and their bytes said to be in no
  file, in every later run too. The build stops with an error now, nothing is kept, and tables kept before are built again.
- **Fixed, can affect results:** in the browser and the API, an analysis that ended with "there is none" after reads had failed gave
  no sign of them. The job has `read_failures` however it ends, and its error says that the answer may be for want of those reads.

### Damaged volumes: the boot sector, FAT and exFAT folders (2026-12-23)

- **Added:** an NTFS, FAT32 or exFAT volume whose boot sector is damaged opens by the copy of it that these keep, where nothing
  else is recognised there. The volume's description says so: if it was formatted again, this is what it held before.
- **Fixed, can hide evidence:** a damaged sector in a FAT or exFAT folder costs what lies in it, not the rest of the folder, and
  what is lost is said. The second FAT is read where the first is damaged. These volumes are indexed again.
- **Fixed, can affect results:** where the FAT or the bitmap cannot be read, a deleted file's clusters are "not known", no longer
  "in use". exFAT entries whose checksum is wrong are counted.
- **Fixed:** `check-volume` and `check-times` go on past NTFS file records that cannot be read, and count them.
- **Changed:** an NTFS boot sector with no file record behind it is said to be that, and no volume opens by it.

### Packages (2026-12-23)

- **Fixed:** the macOS and Linux packages no longer hold the path or time of their build.

### Mail and documents that are not whole (2026-12-23)

- **Fixed, can hide evidence:** `mail` cut the end off an Outlook Express message longer than about 16 KB. It is read whole.
- **Fixed, can hide evidence:** `doc-meta --recovered` passed over ext files whose deleted inode has size 0 without a word. They are
  read at the size the journal gives. On exFAT it no longer stops with an error.
- **Added:** `mail` has a `cut_short` column: a message or attachment that is not whole in its store says so and why, and its size
  and SHA-256 are marked as of what is there. An Outlook data file shorter than its own header says is named in a note.
- **Added:** `doc-meta` has a `recovery` column: what stat, or the analysis that recovered the document, says of its contents.
- **Added:** `mail` compares Outlook's messages with Windows 11's search index too, and its notes name the index looked at.

### ReFS files deleted within the metadata log (2026-12-23)

- **Fixed, can hide evidence:** files and folders deleted within ReFS's metadata log, with no copy left in the volume's tables, are
  listed under `/$LogOnly` as deleted, with the times and size the log gives. ReFS volumes are indexed again.
- **Fixed, can affect results:** an entry that ReFS's metadata log deletes, renames or moves after the last checkpoint stays
  listed, with a note of what the log has and at which LSN: Windows would have applied it.

### LVM and Linux RAID (2026-12-23)

- **Known fault, can affect results:** LVM snapshots, striped volumes and thin volumes can be read wrong, with no warning. So can
  Linux RAID arrays with a missing or out-of-date member. This version and all earlier ones have this fault. Until it is fixed,
  check what you read from such volumes with another tool.
- **Fixed, can hide evidence:** when LVM's own records cannot be followed, the partition says that its volumes are not all
  listed, and why. They were missing with no word.

### Btrfs volumes with a damaged tree (2026-12-23)

- **Fixed, can hide evidence:** one damaged sector could keep a Btrfs volume from ever being listed: `cdexp info` did not end. The
  released versions have this fault. A damaged tree is reported with the place of the damage.
- **Fixed, can hide evidence:** when a cloud disk's source stopped answering, a Btrfs volume could list fewer files or be called
  unreadable. The source's error is given instead.

### FAT, exFAT, HFS+, APFS and ISO against the systems that write them (2026-12-23)

- **Fixed, can hide evidence:** on FAT, a folder still in use was left out with all it held when a deleted entry named the same
  first cluster. Every earlier version has this fault, v0.1.0 included. FAT volumes are indexed again when next opened.
- **Fixed, can affect results:** an ISO 9660 image cut short listed a file past its end with the size left of it, and hashed it
  with no warning. The file keeps its recorded size, and reading it is an error.
- **Fixed, can affect results:** `owner` no longer names blocks as belonging to a short ext symbolic link or an inline file.
- **Fixed:** APFS times before 1970 were shown as after 2262.
- **Fixed:** some files of an HFS+ volume's root folder were listed but could not be read.
- **Fixed:** an ISO image written by macOS opens when a name in it has an odd version number.
- **Added:** a deleted FAT or exFAT file says when another deleted entry claims the same clusters, as its contents may be that
  file's. Not every such file can be told: one written over by a file whose own entry is gone carries the general caution only.
- **Added:** HFS+ files list their Finder information and the date they were added to their folder. A hard link in a tar or
  RAR archive says when its member is stored after it.

### Reused MFT records, and numbers past 64 bits (2026-12-23)

- **Fixed, can affect results:** `logfile` no longer gives a row from before an MFT record's reuse the folder that has the
  record now. Its path begins with `@RECORD`, as the earlier folder is not known.
- **Fixed, can affect results:** `check-times` compares times outside 1677 to 2262 as recorded. A file dated 9999-12-31 was said
  to have been changed outside NTFS.
- **Fixed, can affect results:** on ReFS, `mlog` lists a file whose delete had to wait (open in a program, most likely) as
  deleted. It was "name removed", after a second "create" that never happened.
- **Fixed:** a ReFS folder ID past 2^63 (a crafted one) no longer ends `mlog`, and `journal` gives the paths below it.

### The Explorer tree and the systemd journal in the browser (2026-12-23)

- **Fixed:** in contrast themes, pressed buttons, the keyboard focus, the open disk or folder, a job's progress and the current
  row show.
- **Fixed:** a warning in Properties or the file viewer has an icon that a screen reader reads as "Warning". Only its color said
  so.
- **Added:** Compare shows what hashing would read before it is run, and takes a largest file size. Check image can check a
  sample of the chunks.
- **Added:** ten more analyses offer correcting times by the logged clock changes, among them the change journal, event logs,
  shortcuts and Prefetch.
- **Added:** the systemd journal is in the Analyze menu, under Linux, with the command's options.
- **Fixed:** Enter on a disk or a volume in the Explorer tree opens its tab, as a click does.
- **Fixed:** a menu entry in the Explorer tree no longer also clicks its row: "Open in new tab" on a volume opened two tabs.

### Command output and the documentation's examples (2026-12-23)

- **Fixed:** on Windows, piping cdexp into a program that stops reading early (`| head`, `| Select-Object -First`) ends quietly.
  On every platform, a reader that has gone no longer gives status 120 and "Exception ignored".
- **Fixed:** output that cannot be written as a command ends is an error, and the examination record says so.
- **Changed:** the documentation's command examples work in PowerShell and cmd where they can, and the tests run them.

### Archives and Linux images against the tools that make them (2026-12-23)

- **Fixed, can hide evidence:** a tar's listing goes on after a damaged header, and lists members stored after the
  archive's end mark, each with a caution. Members of GNU tar's own types, and hard links that hold their file's
  contents, are read.
- **Added:** `check-archive` names zip members that the central directory does not list (some tools show them, others do
  not), and bytes after the end of a zip, 7z or compressed tar.
- **Fixed:** a hard link in an archive stands for the member an extraction would link it to. Zip times after January 2038,
  Zip64 archives written to a pipe, UTF-8 comments and gzip names, and padded xz files are read correctly.
- **Fixed:** data that needs a dictionary, a very large window or a password is refused with that reason, not called damaged.
- **Fixed:** SquashFS images with 4 KiB blocks open with LZ4 and Zstandard, and a damaged inode no longer stops the disk
  from opening. Damaged LZO data in a Btrfs or SquashFS volume is an error of that file, and the other files still read.

### Times far in the past or future (2026-12-23)

- **Fixed, can affect results:** a time before 1677 or after 2262 is read back exactly. NTFS can hold 1601 to 30828, and
  tools that fake times set such dates: `stat` gave 9999-12-31T23:59:59 as 23:59:58.999986176. Two ReFS files whose
  identifiers are past 2^63 are no longer taken for one. Volumes are indexed again when next opened (schema 22).

### Shortcuts, jump lists and shellbags from current Windows 11 (2026-12-23)

- **Fixed, can hide evidence:** `jumplists` reads the whole `DestList` that current Windows 11 writes (version 6). Its
  property stores were read as entries, so later entries were wrong or missing.
- **Fixed:** `lnk`, `jumplists`, `shellbags` and `explorer` give the long name of a folder in the user's profile, and
  name files inside a zip and installed apps.
- **Fixed:** what a damaged shortcut, shell item or jump list loses is said, and a crafted item no longer ends the
  command. ANSI names keep every byte; they are read as Windows-1252, and the output says so.
- **Added:** `lnk` reads the target in a shortcut's environment variable block, and says when it names another target
  than the shell items do.

### Deleted FAT folders and fills outside the partitions (2026-12-23)

- **Added:** `fat-orphans` lists folders left by an earlier format whose geometry is not known (`unplaced@BYTE`), with
  their names, sizes and times; nothing is read by the cluster numbers they hold. Feature `fat-orphans-unplaced`.
- **Added:** `fat-orphans` says whether a recovered JPEG, PNG, GIF, PDF or ZIP ends as its type does (`end_check`).
  Feature `fat-orphans-end-check`.
- **Added:** `check-disk` counts a fill's patterns sector by sector and gives their runs, and says where a region lies
  in a FAT or exFAT file system that the partition table does not list (`placed`). Feature `check-disk-placed`.
- **Changed:** `owner` gives a note shared by several rows whole in the first of them, and says when a byte is in the
  data of more than one live file.

### Damaged disk images, partition tables and logs (2026-12-23)

Disk images were compared with qemu, hdiutil and mmls, and parsers were given crafted files.

- **Fixed, can hide evidence:** a disk with a hybrid MBR lists its GPT partitions again. A GPT whose first copy is
  damaged or wiped is read from its backup, and `info` says so; one entry at an impossible place no longer stops the
  disk from being listed. Feature `gpt-backup`.
- **Fixed, can affect results:** damaged VHD, VHDX, qcow2, VDI and DMG images give an error where parts of the disk
  read as zeros or as older data. A dynamic VHD cut at its end still opens, and a split set with a middle part missing
  says so.
- **Added:** `check-disk` reports data in unused GPT entries and after the GPT header, and entries of a damaged copy
  that differ. `raw:PATH` opens a local image file's own bytes. Feature `raw-source`.
- **Fixed, can hide evidence:** a cut or damaged macOS unified log gives every event that can still be read (it could
  give none), and says where the damage is. An event log record that cannot be decoded no longer takes the rest of its
  64 KiB chunk with it, only the records that need its template or names.
- **Fixed:** deleted text in an Outlook Express `.dbx` is found however many blocks come before it. Crafted `.dbx`,
  `.pst`, unified log and XFS log files no longer take minutes, hours or gigabytes of memory.

### A ZIP near the end of a disk no longer hides its file system (2026-12-23)

- **Fixed, can hide evidence:** when a disk or volume image without a partition table (a USB stick's, a single
  volume's) had a ZIP or an Office document in its last 64 KiB, every earlier build showed only that archive and not
  the file system. Both are listed now: the volume as it is, and the ZIP as `0:zip`. **Open such images again if one
  showed only "zip archive".** An index built from the ZIP is not reused. Feature `zip-beside-volume`.
- **Fixed:** a disk whose last file is a DMG or a VHD opens as the disk it is: it was refused, or read at the VHD's size.
  Amiga and Commodore disk images with a ZIP near their end open as what they are.
- **Changed:** a damaged NTFS, FAT, ext, XFS or HFS+ volume beside such a ZIP is named, though it cannot be read.

### systemd's journal (2026-12-23)

- **Added:** `cdexp systemd-journal` lists the entries of `/var/log/journal` and `/run/log/journal`: UTC time, monotonic
  time and boot, host, unit, sender, priority and message, by unit, text and time range. Files not closed properly or
  cut short are read as far as they go, and entries no list in the file leads to are marked (`listed` false). Compared
  with `journalctl` on 100 files (3.9 million entries, 97 million fields): all the same. Feature `systemd-journal`.
- **Changed:** `system`'s note on a journald-only Linux root names `systemd-journal`.

### The GUI in narrow windows (2026-12-23)

- **Changed:** in a window under 1000 CSS pixels wide, one pane shows at a time, so 400% zoom is usable (WCAG 2.2,
  1.4.10). Feature `narrow-panes`.
- **Fixed:** dates, kinds and the Deleted flag are no longer cut off under wider text spacing (WCAG 2.2, 1.4.12).
- **Added:** the Google Cloud view names whose key encrypts a disk, and it and the AWS view show what reading an
  encrypted disk or snapshot takes. Feature `gui-cloud-key-warnings`.

### NTFS and ReFS, checked against Windows itself (2026-12-23)

Eight images Windows 11 made (NTFS on VHD and VHDX, a differencing disk, a ReFS Dev Drive), compared with Windows' own
view of each: every stream of every live NTFS file has the same content, and every USN record Windows lists is in
`journal`. Two faults found:

- **Fixed, can affect results:** ReFS files created after the last checkpoint (listed under `/$LogOnly`) have the size
  and the latest times the volume's log gives. A file whose data is not kept in its record showed 0 bytes, and times
  could be those of its creation.
- **Fixed, can affect results:** `logfile` keeps a folder's long name in the paths below it on volumes with 8.3 names:
  it showed `/COMPRE~1/...` for `/compressed/...`. The row that adds the 8.3 name still shows it.

### APFS and ZFS at an offset, encrypted ones too (2026-12-23)

- **Added:** an APFS container or a ZFS pool the partition table does not list opens with its volumes:
  `at:OFFSET[:SIZE]:apfsN` and `at:OFFSET[:SIZE]:zfsID` (`@snapN` and `@txgN` too), unlocked as a listed one's are.
  `cdexp info DISK -v at:OFFSET` lists them, and so does the API's volume `metadata` (`volumes`). Feature
  `volume-at-containers`.
- **Changed:** an APFS container whose volumes cannot be listed (a failed checksum), or that is longer than its
  partition, says so.
- **Fixed, API:** a locked volume at an offset answers 423 `locked` (was 404 `no_volume`); a listed ZFS dataset's
  `LABEL@txgN` opens (was 404); a merged Mac volume (`apfsN+apfsM`) is unlocked by its own label.

### logins and packages, checked against Linux's own tools (2026-12-23)

- **Fixed, can affect results:** `logins`, `system` and `text-logs` read the login records of 64-bit ARM Linux (400-byte
  `utmp`, 296-byte `lastlog`). Every earlier build misread them without a warning: on one real `wtmp` of 703 records,
  607 came out empty. **Read `wtmp`, `btmp` and `lastlog` of ARM64 systems again.** RISC-V and LoongArch are taken to
  use the same records; that has not been checked. Feature `logins-arm64`.
- **Fixed, can affect results:** `packages` keeps each architecture's own state (removing `libc6:i386` made
  `libc6:amd64` read as not installed) and counts packages with pending triggers as installed. A form feed inside a
  field of dpkg's status can no longer forge another field. Feature `packages-per-arch`.
- **Added:** `packages` reads what an interrupted dpkg left in `/var/lib/dpkg/updates` (feature
  `packages-dpkg-updates`), lists packages that disappeared, notes apt runs that ended with an error, reads apt history
  lines up to 4 MiB, and counts lines it cannot read.

### Google Cloud: commands take turns (2026-12-23)

- **Fixed:** `gcp open`, `gcp close` and `gcp cleanup --yes` take turns in a project, in terminals and the GUI, so a
  reader, its disk or the firewall rule is no longer deleted under another command that is opening a disk. A second
  command says that it is waiting. Two computers in one project are not covered. Tested with a stand-in for Google
  Cloud. Feature `gcp-readers-lock`.
- **Fixed:** a reader whose `gcp close` was cut short is not shared by the next `gcp open`.

### QNX and CramFS: deleted names, and more images read (2026-12-23)

- **Fixed, can affect results:** a deleted QNX6 file's note said that its blocks are free when the bitmap did not cover
  them; it now says that this is not known.
- **Added:** a deleted QNX4 file says how many of its blocks are in use again, from `/.bitmap`. A name left in a cleared
  QNX6 directory slot is listed as deleted, by name alone (feature `qnx-deleted-names`).
- **Added:** CramFS images with direct block pointers, and blocks that are XZ streams, are read. Tried only on images the
  tests make.

### check-image: a sample, and resuming it (2026-12-23)

- **Added:** `check-image --sample PERCENT [--seed N]` checks the chunk checksums of a chosen share of an E01, Ex01 or
  block-hashed AFF4 image. It is a sample, never a verification: no whole-image hash is computed and `verified` is
  false. `--resume` continues an interrupted sample, and refuses a changed image. The GUI's API takes `sample`, `seed`
  and `resume`. Feature `check-image-sample`.

### AWS and Google Cloud: what an encrypted disk needs to be read (2026-12-23)

- **Added:** `aws disks` and `gcp disks` say what an encrypted disk or snapshot needs before it can be read. `aws open`
  names a snapshot's KMS key and, when the key is refused, the way on. `gcp open` refuses a disk or snapshot under a
  customer-supplied key before creating anything, and warns for a Cloud KMS key. Tested on made-up answers only, not on
  a live cloud. Feature `cloud-key-notes`.
- **Fixed:** `aws open` no longer waits five minutes for a key that is not found.

### usb: Windows XP's `setupapi.log` (2026-12-23)

- **Added:** where there is no `setupapi.dev.log`, `usb` reads Windows XP's `setupapi.log`:
  `setupapi_first_install_local` from the first section that names the device and says its install finished, and
  `setupapi_log`, `setupapi_unfinished_local` and `setupapi_unfinished`. The format was checked on one real XP log,
  which has no USB storage device. Feature `usb-xp-setupapi`.

### sqlite: deleted rows of `WITHOUT ROWID` tables (2026-12-23)

- **Added:** the deleted rows of `WITHOUT ROWID` tables, on their own pages and on pages nothing uses now, dropped tables
  included. Where SQLite wrote over a row's first types, the note says so, and gives what a value may be when more than
  one reading fits. Compared with SQLite on databases made at random (four in five deleted rows found or more where
  nothing was written since); no row changed on 20 databases of two real images, none of which has such a table.

### mail: a message's parts (2026-12-23)

- **Added:** `mime_parts` (mbox and `.dbx`): the types of the parts each message has, so a sent copy that never had an
  attachment is told from one whose parts were taken out. Feature `mail-mime-parts`. Asked by the MCP server.
- **Fixed:** the note of a `multipart/alternative` message with no attachment said it had no part one could have been
  in; some programs attach files to such a message.

### diff: categories for what Windows writes itself (2026-12-23)

- **Added:** `category` can be `Windows upkeep`, `event logs`, `registry`, `browser history` or `NTFS metadata` (feature
  `diff-categories-windows`). None is noise: `--noise exclude` keeps them. On a Windows 7 virtual machine compared with its shadow
  copy, 177 of 1,500 rows have no category now, of 604 before. Asked by the MCP server.
- **Changed:** Windows XP's Internet Explorer cache is noise and `browser cache`, as later Windows' is.

### Deleted files on UDF, QNX6 and JFFS2: blocks in use again (2026-12-23)

- **Added:** how many of a deleted file's blocks are in use again (`X-Cdexp-Recovery`, `clusters` and `clusters_in_use`,
  the notes of `cat` and the viewer) is given on UDF, from its space bitmap, and on QNX6. It was always `unknown`.
- **Changed:** a deleted JFFS2 file read whole is no longer said to be perhaps a later file's: each piece read names its
  file. One with bytes the flash has lost still is `unknown`.

### journal: `--exclude` finds a deleted file's folder (2026-12-23)

- **Fixed:** `--exclude` leaves out the records of a file Windows 10 or later deleted from the excluded folder (their
  path is in `/$Extend/$Deleted`, the folder in `path_before_delete`), as `--under` finds them there; a note counts
  them. Leaving out `*/AppData/*` listed 981 such rows of 994. Found by the MCP server's replay of past cases.

### Deleted files: clusters in use again, said beside the bytes (2026-12-23)

- **Added:** a download (and the viewer's) of a deleted file carries `X-Cdexp-Recovery`: how many clusters it was read
  from and how many are in use again now, or `unknown`. Only the entry route said so, for NTFS. Asked by the MCP server.
- **Added:** `cdexp-manifest.csv` has `clusters` and `clusters_in_use` as its last columns (`cp`, `collect` and Export),
  and a deleted file's `notes` say when its copy may hold a later file's bytes. A manifest begun by an older build keeps
  its own columns and gets the note.
- **Added:** `cdexp cat`, the GUI's viewer and Properties (NTFS) say when a deleted file's clusters are in use again.
- **Added:** `hashset` rows of deleted files have `clusters` and `clusters_in_use`, and their note says what they mean.
- **Fixed:** the entry's `ntfs_recovery` counted clusters it could not look up as free. It says so now.

### sqlite: deleted rows from before a column was added (2026-12-23)

- **Fixed: deleted rows were not found** where they were written before a column was added to their table (an app's
  update, mostly): they hold fewer values than the table has columns. In a test of 16,813 such and other deleted rows,
  1,268 were found before and nearly all are now. Each says which columns it lacks, and, on a page no table has now,
  that its table is a guess.
- **Fixed:** a cut piece of a deleted row was listed as another table's.

### sqlite: `WITHOUT ROWID` tables, and every way to declare a table (2026-12-23)

- **Added:** the rows of `WITHOUT ROWID` tables, in use and in older copies in the `-wal`. Deleted ones are not looked
  for, which a note says.
- **Added:** the rows in use of SQLite's own tables. `sqlite_sequence` gives the highest rowid each `AUTOINCREMENT` table
  has had, so it can show that rows are gone. No name keeps a table's rows out.
- **Fixed: columns of a table with a computed (`GENERATED ... VIRTUAL`) column.** Between b63cdeb0 and this change its
  values were given under the wrong columns; before that its rows were not listed. No stable build has the wrong columns.
- **Fixed:** the key's value was null where it is declared `INTEGER NOT NULL PRIMARY KEY`, by a named constraint, or in
  another case; the rows of a table with `INTEGER PRIMARY KEY DESC` were not listed.
- **Fixed:** a table whose `CREATE TABLE` is too long for its page was not known. A new UTF-16 database whose encoding is
  still only in its `-wal` was read as UTF-8, so none of its text was.
- Checked against SQLite itself: 2,520 databases made at random, and the real ones below.

### sqlite: rows given to the right table, and none in use lost (2026-12-23)

- **Fixed: rows of one table were listed as another's.** A row in use was given to the first table whose columns it
  fitted, so with two tables of the same columns (messages sent and received, say) all came back under one name. The
  page's own table is used now. **Results of `cdexp sqlite` from earlier builds: check the `table` of any row relied on
  where the database has tables with the same columns.** `google-drive` and `packages` use the same reader.
- **Fixed: rows in use that were not listed:** those written before a column was added to their table, and those with a
  value of a type the column does not declare.
- **Added:** a deleted row on no table's page says when its table is a guess, and names the others it may be of.
- Checked against SQLite itself on databases of two real images: 152 tables, 2,460 rows in use. The row count of 12
  tables was wrong before; none is now.
- **Fixed:** `google-drive` lists a row whose value has another type than the client writes, and says so. An error in one
  database no longer loses the log's events.

### sqlite: tables not read are said, and no schema text among the deleted rows (r1225, 2026-12-23)

- **Fixed:** a `WITHOUT ROWID` table was listed among the tables read, with none of its rows and no word of it. It is
  named as not read now, as are virtual tables and ones whose `CREATE TABLE` is not parsed.
- **Fixed:** a piece of a `CREATE TABLE` statement could come back as a deleted row of a table with a text column. A
  whole record in use is no longer searched for deleted ones (a note counts those of no table read): on 25 databases of two real images, 6 of 2,813 rows went,
  each such a piece, and no other row changed. `google-drive` uses the same reader.
- **Added:** notes say why there are no rows: no such table, a table with no record, or records left out by a filter.
  `--table` ignores case.

### browser-history: web sites told from files, mail and program pages (r1225, 2026-12-23)

- **Added:** `url_kind` on each row (web, ftp, file, file share, mail, program, host record, other), counted in
  `summary.url_kinds` and a note. `host` names the computer of a Firefox share URL too (`file://///SERVER/...`).
  Feature `browser-url-kind`.
- **Fixed:** `host` of a browser's own page, `res://C:\WINDOWS\...`, was the drive's letter, `c`; it is empty.

### --clock-corrected: the estimated time as a field (r1225, 2026-12-23)

- **Added:** `time_estimated` beside `time_corrected` and `clock_note` (browser-history, evtx, prefetch, lnk, journal;
  `written_estimated` in `reg --json`): the time less the offset estimated or measured for its session, where nothing
  is corrected. It was only words in the note. `clock-changes`' `summary.sessions` has the number, `estimate_seconds`
  (positive: the clock was fast). Feature `clock-time-estimated`.

### Linux: web scripts by newest change, ext-deleted's generation (r1225, 2026-12-23)

- **Added:** `ext-deleted`: a `generation` column, which with `inode` tells the files that held one inode number apart.
  It was only in the text of `earlier_file`, and not given for an inode's last file.
- **Changed:** `persistence` gives the web scripts of all web roots newest change first. They were ordered within each
  root, so a script changed last came after 25 untouched ones of a root earlier by path.

### A path given to an analysis that is a symbolic link (2026-12-23)

- **Fixed:** the analyses that take PATHs (`lnk`, `jumplists`, `shellbags`, `mail`, `ps-history`, `doc-meta`, `exif`,
  `recycle-bin`, `sticky-notes`, `google-drive`, `explorer`, `evtx`, `pcap`, `browser-history`, `prefetch`, `srum`,
  `search-index`, `text-logs`, `logins`) passed by one that is itself a symbolic link, a device or a socket with no word.
  A note names it now, with where the link leads; it is still not followed. `text-logs` says so of a deleted file too.
  `hashset` ends with that message, as it does for a path not found.

### reg: key times written on a wrong clock (r1225, 2026-12-23)

- **Added:** `reg --clock-corrected`: beside each key's time, the corrected one or a numbered note on why there is none;
  `written_corrected` and `clock_note` in `--json`. Command line only: over the API, `clock-changes`' `check_times`.
- **Fixed:** a corrected time lost its seventh decimal (up to 0.9 microseconds), as did a time given to `--since` and
  the like with more than six.

### lnk and journal: times written on a wrong clock (r1225, 2026-12-23)

- **Added:** `lnk` and `journal` take `--clock-corrected` (API `clock_corrected`), as `evtx`, `prefetch`,
  `browser-history` and `timeline` do: `time_corrected` beside the recorded time, and `clock_note` with the correction or
  why there is none. NTFS only. Feature `clock-corrected-journal-lnk`.
- **Fixed:** `--clock-corrected` on `evtx`, `prefetch` and `browser-history` ended with "not an ISO 8601 time" where the
  evidence held one time outside the years 1 to 9999. Such a row is listed now, its `clock_note` saying that its time
  was not checked, and `summary.clock_corrected` counts it (`not checked`). `browser-history` printed such a time with
  its end cut off.
- **Fixed:** with `--clock-corrected`, a row whose second time had a note (one of Prefetch's `run_times`, a download's
  end) lacked the warning on its first time, that the clock is not known there or was estimated to be off: 56 of 232
  Prefetch rows on a Windows 10 image.

### The page cache of a remote disk, shared by cdexp processes (2026-12-22)

- **Fixed, can affect results:** two cdexp processes (or two opens in one, such as the GUI's) reading one remote
  disk through one cache at the same time could blank each other's cached pages: a page then read as zeros, still
  counted as held, in later runs too. On macOS since 2026-10-30, easily: a write gave back the gap behind it, by one
  process's own list of pages. On Linux, in a narrow race seen in a stress test (about 1 process in 70 left a page or
  two so). On Windows, the same: one process of
  160 left two pages so. Local images were not
  affected. One cdexp was enough where it read a remote disk and, at the same time, an image inside that disk.
  This happened in practice: 11 of our own saved caches held 267 blanked pages. Every file hash made from them (63)
  was right all the same; not every other result was compared.
  Pages are now written under a lock and one map is shared, and a cached page of zeros is believed only if it was
  stored as zeros: older caches are adopted, and theirs are read again, which repairs a blanked page.
  **What to do:** restart every running cdexp (GUI, MCP server) after updating. An index or a result made while two
  processes read the disk may rest on blanked pages: index the volume again and repeat the analysis.
- **Fixed, Windows, can affect results, one process too:** the cache file was opened as text, so Windows took a last
  byte of 0x1A off it at each open. When the last page of the cache ended in that byte and a later run cached a page
  further on, the page kept zeros for its last bytes (one per open), and was given out so. Since 2026-10-12, remote disks only. Pages
  of an older cache on Windows that end in a zero byte are read again. An index or a result made from an older cache on
  Windows may rest on such a page: index the volume again and repeat the analysis where it matters.
- **Fixed, all platforms:** two processes that opened a disk at the same instant could fail on one temporary file's
  name. While looking for an E01's next segment, that read as "segment 9 is missing"; a failure of this computer's
  cache (a full disk, too) is now said to be one.

### diff: a hashed diff that ended with an error (2026-12-22)

- **Fixed:** `diff --deleted --hash` ended with "'NoneType' object is not iterable" where a file made after A and moved
  before B had an unreadable old entry, if another file had only its accessed time changed or `--under` was given. No
  rows were given.
- **Fixed:** where files had only their accessed time changed, `diff` (with or without `--under`) added a false note,
  "nothing at or inside that path on either side", after those files' own names. The rows were right; the note was not.

### Windows: a disk and its volume taken for one path (2026-12-23)

- **Fixed:** on Windows 11 24H2 and later, `check-times --also IMAGE:VOLUME` could take the whole text for the disk's
  path and fail to open it: Windows can answer that IMAGE has a stream named VOLUME when it has none. A disk name
  given anywhere with such a colon is checked a second way now.

### Windows: a list of settings read while another cdexp saves it (2026-12-23)

- **Fixed:** on Windows, a cdexp that read one of its lists at the moment another process saved it could end with
  "Permission denied" (`cdexp add`, for one). Where the list was the examiner's time zones, the disks' placements, the
  open case or the GUI's settings, it went on as if none were set, without a word. The read is tried again now, as the
  save was already.

### journal: where a deleted file was, and where a file is now (2026-12-22)

- **Fixed:** `journal --under FOLDER` left out the delete records of files that Windows 10 and later deleted from it:
  they are renamed into `/$Extend/$Deleted` first, and only that path was compared (on the DFIR CTF 2021 Windows 10
  image, 981 of the 16,371 under one user's folder). (`--lifecycles --under` followed
  most of them already.) A lifecycle's `deleted_as` now goes by the path before that rename too, so such a browser
  download or file in a Recycle Bin is not a plain `deleted`, and a file deleted from the bin that way is not said to
  have been moved out of it (restored).
- **Added:** columns `path_before_delete` and `path_now`, on records and lifecycles. API features
  `journal-path-before-delete` and `journal-path-now`.

### launched and packages: the CSV ended with an error (2026-12-22)

- **Fixed:** `launched` printed as CSV, the default, ended with `KeyError: 'per_path'` and no rows where a jump list's
  program was not joined to an executable, as on most Windows 7 and later disks (since 2026-12-18). JSON, and so the
  API and the MCP server, was not affected.
- **Fixed:** `packages` as CSV ended the same way (`KeyError: 'by_hand'`) at the first package that the logs show and
  dpkg's status no longer has as installed, after the rows before it (since 2026-12-19).

### launched: why a first run can be later than the last (2026-12-22)

- **Added:** a note where `prefetch_first` is later than `last_run`: Windows writes a prefetch file some seconds after
  the program starts. It says how many rows, by how much, and which of them that delay does not explain.

### journal: files a wiping tool renamed (2026-12-22)

- **Added:** `journal --lifecycles` has a column `wipe_renames`: a file renamed five times or more in quick succession,
  each time to a new name of the same length, as SDelete and Eraser do before they delete a file. API
  feature `journal-wipe-renames`.

### Development packages with security advisories (2026-12-22)

- **Changed:** neither is part of an installed cdexp. Pillow, used by the tests only, is dropped (GHSA-rr9w-vmjp-9cg9, no
  fixed release). The documentation site's build uses domutils 4.1.2 instead of 3.2.2 and 2.8.0 (GHSA-42h4-gpjh-8xhf and
  four more), and needs Node 20.19 or later. The built site is the same.

### Two cdexp processes that ask which file holds a byte (2026-12-22)

- **Fixed:** `cdexp owner`, and the analyses that name the file at an offset, read every file's location into a table the
  first time a volume is asked about. Two cdexp processes that did so for one volume at once took each other's table
  away, and on macOS both ended with an SQLite error ("attempt to write a readonly database"). No wrong answer was seen.
  The second now says that it waits, and uses the table the first one made.

### Two cdexp processes changing a list of settings at once (2026-12-22)

- **Fixed, can affect results:** the saved disks, their placements, the time zones an examiner set (`cdexp zone`), the
  saved unlock keys and the lists of disks opened from Azure, AWS and Google Cloud are each one file. Two cdexp
  processes (a terminal beside the GUI, or an MCP server's) that changed one at the same moment each saved a whole list,
  and the first one's change was gone, without a word. For a cloud disk that meant an access grant, or a reader that
  costs money, that `cdexp CLOUD close` no longer knew of. Changes are now made one after another, under a lock.
  **To check:** `cdexp sources` lists the disks, and `cdexp timezone DISK` says whether the examiner's zone is in use.
- **Fixed:** the examiner's zones were not saved in one step: a command that read the file at that moment found no zone.
  A settings file that is damaged now stops a change with a message, instead of being replaced by a nearly empty one
  (zones, placements).

### Two cdexp processes saving a setting at once (2026-12-22)

- **Fixed:** the disk list, a saved SAS address, the open case and the time-stamp service were each written through one
  fixed temporary name, so two cdexp processes saving at the same moment could fail with "No such file or directory".
  Each save now has a temporary file of its own, removed if the save fails.

### ext-deleted: the paths deleted more than once (2026-12-22)

- **Added:** `summary.deleted_again` and a note (feature `ext-deleted-again`): each path that had more than one deleted file,
  such as an `/etc/passwd` replaced time after time, with each file's inode and times.

### text-logs: the nicks an mIRC user spoke as (2026-12-22)

- **Added:** `summary.chat_identities` gives `nicks_in_logs` (feature `text-logs-chat-nicks`): the nicks in an mIRC's logs that
  are likely its user's, each with its lines, its logs and why, beside the nick mirc.ini sets.

### browser-history: the accounts URLs name (2026-12-22)

- **Added:** a `url_accounts` column and summary (feature `browser-url-accounts`): login names and email addresses in a
  URL's parameters, such as Yahoo's `.id=mrevil2000`, with each one's host, rows and times.

### launched: an Uninstall entry found by its uninstaller's folder (2026-12-22)

- **Fixed:** a program whose Uninstall entry gives no InstallLocation (most on Windows XP) was matched by name only, so many
  were listed as ran with no Uninstall key. The folder its UninstallString or DisplayIcon names is used now, said as an inference.
- **Added:** `system`'s programs give `uninstall_command` and `display_icon` (feature `system-uninstall-command`).

### text-logs --address: one address across every Linux log (2026-12-22)

- **Added:** `text-logs --address ADDRESS` (GUI API `address`, feature `text-logs-address`, and a field in the GUI's form) lists
  every text log line and login record (wtmp, btmp, lastlog) naming one address, in time order, with counts for each file.
- An Apache error line's `address` is the client Apache names in it (it was empty).

### The GUI's Clock changes form checks given times (2026-12-22)

- Analyze ▸ Windows artifacts ▸ Clock changes… has a field for `--check-time`'s times, one per line; the results say for each
  whether it was written on a wrong clock.

### clock-changes --check-time: was this time written on a wrong clock? (2026-12-22)
- **Added:** `--check-time TIME` (GUI API `check_times`, feature `clock-changes-check-times`) judges up to 200 times from
  any source by the rules `--clock-corrected` follows, each with a fixed verdict.

### clock-changes: steps back that are no clock change (2026-12-22)
- **Fixed:** at a boot, the event log service writes the session before's last records after its own start. That order was
  read as the clock set back with no change logged, and the session before as run fast. Such steps are now listed as
  records written late, counted in `summary.steps_written_late`, and no longer mark other commands' times.
- **Fixed:** `timeline --clock-corrected`'s note gave each inferred stretch the times of all of them.
- `dissect.cstruct` is held below version 5, which cdexp does not work with yet.
- `clock-changes` of a virtual disk inside another image gives `system`'s guest clock offset in `summary.guest_clock`, with
  the times it stands for or why it stands for none.
- **Fixed:** a log whose file header is behind its records (a machine imaged while it ran) is no longer called not read
  whole, which refused a virtual machine's measured last session.
- `--clock-corrected` notes a step back at a log's first boot and a System or Security log that is not there or was not
  read whole: what a clock change there would say is not known.
- **Fixed:** at a boot whose clock came up slow and was set forward, the slow stretch is flagged, as slow; the
  session before is said to be not known, most likely right, rather than fast.
- **Fixed:** the records of the image Windows was installed from, before a log's first boot, no longer make every later
  time read as one on a clock years fast.
- **Fixed:** a set-back logged after quiet minutes was not matched to its own step, which read as one no change logged.

### --clock-corrected: a virtual machine's measured last session is offered (2026-12-22)
- **Fixed:** for a virtual disk inside another image, the offset measured at the guest's last shutdown was never offered
  beside the last session's times, though documented: it was looked for before it was worked out. It is offered now, and
  only from the last time the clock was set in that session, as before that it ran on another clock.
- **Added:** `clock-changes`' `summary.last_session`: the last boot by the log's own order, and that last setting.

### mail: whether a message without its attachment ever had one (r1224, 2026-12-22)
- **Changed:** a message in an mbox (Thunderbird) whose text speaks of an attachment and that has none says, from its
  own MIME structure, when most likely none was attached, and where Thunderbird's index lists attachment names.

### journal --lifecycles --under: files are followed out of the folder (r1224, 2026-12-22)
- **Fixed:** a file moved out of the folder and then deleted, or deleted by Windows through `/$Extend/$Deleted`, had a
  lifecycle that stopped at the folder's edge, with its deletion missing. It is followed from the folder on, and the
  files of a recycled folder into the bin.
- **Added:** `deleted_as` `recycled with its folder`, for a file with no record of its own since its folder was recycled.

### clock-changes: a logon with two records is one event (2026-12-22)
- **Fixed:** `events_in_window` and `summary.events_in_windows` counted both 4624 records of a logon with two sessions.
  The second is listed as `logon, second record` and counted apart. Two records are one logon only where their numbers
  follow, their account, type and process agree, and each names the other (or, before Windows 10, the times are equal).

### evtx: the two records of one logon name each other (r1224, 2026-12-22)
- **Added:** a `linked_logon` column. Windows can give one logon two sessions, as it does an administrator's, and logs a
  4624 event for each; each row names the other, and a note says to count the pair once. A row
  that names a session no record beside it matches is counted apart (`linked_logons_unmatched`).

### ls: an empty exFAT folder is said to be empty (r1224, 2026-12-22)
- **Added:** `ls` of a live exFAT folder that lists nothing says whether it is empty, from its own first entries, and
  whether anything is left after the end marker. It said only which clusters were read.
- **Fixed (API):** a page past the end of a folder's entries had the note of a folder that lists nothing.

### journal --lifecycles: a recycled file's other names have a column (r1224, 2026-12-22)
- **Changed:** a file one hard link of which was recycled listed its other names inside `deleted_as`'s sentence. They
  are in `names_outside_bin` now, a JSON list with when each was last seen; `deleted_as` gives their count.

### diff: files whose accessed time alone changed are named (r1224, 2026-12-22)
- **Added:** the note names the first 5, and `summary.accessed_only_files` the first 20 by path, with both times.
- **Fixed:** with `--hash`, a file with the same size and modified time but other contents was also counted in
  `accessed_only`, as if nothing else had changed. It was listed as modified, and still is.

### udf-history: a file that went with its folder says so (r1224, 2026-12-22)
- **Changed:** `removed` and `removal` said only that no later version of its folder was found. They name the folder
  that was removed, and when, marked as inferred: the 17 files of the Data Leakage disc's five folders.

### ext-deleted: whose the blocks are now, and where inline data is (r1224, 2026-12-22)
- **Added:** `held_now_by`, the live file holding the first of a deleted file's blocks in use now, until now only in
  `recovery`'s words; and `data_runs` for data held in an inode or the journal's copy of one, which had a `sha256` only.

### free-search and carve --free-only on NTFS, FAT and exFAT (2026-12-22)
- **Added:** both read ext alone, and ext and NTFS. An exFAT volume whose allocation bitmap cannot be read is refused,
  and a FAT cluster whose table entry was overwritten is searched, with a note.

### Times past the year 3000, and forged ones, on every platform (2026-12-22)
- **Fixed:** a forged time in a ZFS label or an EnCase Ex01 header stopped the whole image from opening; the number is
  shown as it is now. On Windows, zfs-history, optical burns and PDF dates stopped on a time past January 3001, and
  other readers left out times before 1970 or past 3001: all count from the epoch now, as on macOS and Linux.
- **Fixed (packaging):** an archive's members are in one order, and paths in it have forward slashes, wherever it is made.

### Wildcard patterns with many stars no longer hang (2026-12-22)
- **Fixed:** find's and journal's `--exclude`, and find's search of NTFS stream names, took about ten times longer for
  each further `*` on a path that did not match: `*?*?*?*?*?*?*q` took 5 s for one path. The patterns match what they did.

### index: file names looked up through an index of their own (2026-12-19)
- **Changed:** the index database has an index on `name` (case-insensitive, as find's LIKE is), made once when an
  older index is opened (0.2 s on the Windows 10 image). An exact name took 353 ms there, a prefix 96 ms; both are
  now under 1 ms. A suffix or middle match (`*.pf`) is still a scan.

### Development: bounded helpers for work over evidence, and a ratchet (2026-12-19)
- **Added:** `cdexp/bounded.py` (`Capped`, `Distinct`, `local_time`), and `tests/test_bounded.py`, which holds the
  raw forms they replace at their count, so new code uses them. text-logs' file times use `local_time`.

### text-logs: a year counted back past the file's making marked low confidence (r1221, 2026-12-19)
- **Added:** where a file was made in an earlier year than its lines were counted back to, their `year_from` says
  `low confidence` with the years that fit, and names the year of making for a line on the day the file was made.
  The MCP server's round r1221: the webserver's mail.err, made 2016-04-16, read its first `Apr 16` lines as 2019.

### text-logs: --group bounded per file, its ports counted (commit review, 2026-12-19)
- **Fixed:** `--group` held every row of every file to the end; it groups each file on its own now, given out at
  its end, holding at most 100,000 rows of one file (the rest given as it comes, counted in
  `summary.grouped_past_cap`). Its ports are capped by distinct count, the rest said as `and N more`.

### text-logs: --group folds alike lines wherever they are in a file (r1221, 2026-12-19)
- **Added:** `--group` (API `group: true`, feature `text-logs-group`): one row per message of a file alike in kind,
  host, program and message (a port aside), wherever the lines are, with how many processes wrote them. The MCP
  server's round r1221: sshd's refused connections, a block of lines each with its own pid and port, were never
  one after another, so `--collapse` folded none; the webserver's 210 such lines are now one row.

### launched: progress by each source's share of the time (r1221, 2026-12-19)
- **Changed:** launched's progress lines are `read N of 100 (source K of 4)`, N by each source's measured share
  (the registry 58%, Prefetch 15%, Uninstall keys 13%, jump lists 14%, on the Windows 10 image), not equal
  quarters. The MCP server's round r1221: an estimate taken from quarters grew from 431 s to 1,323 s.

### clock-changes: one verdict per session, as a table first (r1221, 2026-12-19)
- **Added:** each session's `verdict` (set forward/back at boot, fast/slow until corrected, estimated, unknown) and
  a first note giving them as a table, a line a session. A first correction within two minutes of the boot is said
  as the clock set at boot. The MCP server's round r1221: 8 runs found the verdicts long or self-contradicting; W10's
  18,002 s forward set at boot read as a clock that slow.

### fat-orphans: its verdict and counts as fields, the long note split (r1220, 2026-12-19)
- **Added:** `consistent_with_quick_format`, `live_entries`, `deleted_entries`, `clusters_in_use`,
  `clusters_total`, `orphans_with_own_row` and `orphans_named_by_another` in the summary; the orphaned
  directories' note split into its counts and how an orphan is read. The MCP server's round r1220: one
  1,500-character paragraph mixed the counts, the caveats and how to read on.

### zipscan: an offset into the volume, without a PATH (r1220, 2026-12-19)
- **Added:** `--offset` without PATH (API `offset` alone) scans the volume's bytes from there, translated by the
  volume's start; the rows stay disk offsets and a note gives the start. The MCP server's round r1220: the volume's
  offsets were turned into the disk's by hand (+65,536).

### mail: a headline of how many messages the owner sent (r1220, 2026-12-19)
- **Added:** the first note says how many messages the stores' own account sent, of those in stores whose account
  is known (from others, with no sender to tell, and in stores whose account is not, apart), and
  `summary.sent_by_owner`. The MCP server's round r1220: 2,035 rows, mostly news headers, to see whether the
  user posted anything; on the Hacking Case, 0 of 2,035.

### forte-agent: the account in the summary and a note (r1220, 2026-12-19)
- **Added:** `summary.account_details` and a note per account (name, address, news and mail servers), besides
  its row. The MCP server's round r1220: the default page mixed 38 article rows with the account row.

### text-logs: the mIRC nicks seen speaking, by log and across logs (r1220, 2026-12-19)
- **Added:** `summary.mirc_nicks_by_log` and `summary.mirc_nicks_across_logs`, with a note naming the nicks
  speaking in more than one log (the user's own most likely, an inference). The MCP server's round r1220: the
  summary gave `mirc.ini`'s nick `Mr` while the logs show `mrevilrulez` and `mrevil` speaking.

### burns: a file back in the Burn folder followed, and the cap said (commit review, 2026-12-19)
- **Fixed:** a file that left the Burn folder and came back before a burn was missed from `in_folder_at_start`:
  each stay is kept now. Only arrivals before the last burn began are followed, and any past the cap are counted
  (`summary.in_folder_dropped`) and said.

### burns: what the Burn folder held as each burn began (r1220, 2026-12-19)
- **Added:** an `in_folder_at_start` column: the items the Burn folder held as the burn began (made there or
  moved in, renames followed), each with when and how it left (deleted, recycled, moved out). The MCP server's
  round r1220: burn 1 on the Data Leakage PC listed no queued files, its five staged folders recycled two minutes
  after it, never "deleted during the burn".

### launched: the rows that join programs from different folders, said (r1220, 2026-12-19)
- **Added:** a `folders` column, and a note and `summary.joined_folders` naming each row that joins programs of
  one name from more than one folder (its counts their sum; `per_path` splits them). The MCP server's round
  r1220: whois.exe from D:\ and C:\ read as one program, its per-path counts in a column not asked for.

### journal: --ref's counts taken before any filter (commit review, 2026-12-19)
- **Fixed:** the `--ref` note said every record was listed without checking `--under` and other filters, and
  counted renames by RENAME_NEW_NAME, which NTFS carries onto the file's later records until it closes. It now
  counts the file's records in the journal and its renames (RENAME_OLD_NAME) before any filter, and says all are
  listed only when the listed count matches (`ref_records.own_in_journal`).

### journal: --ref counts the file's renames, and says none are folded (r1220, 2026-12-19)
- **Added:** the `--ref` note and `ref_records.renames` count the file's renames, once each, and say every record
  is listed, so a rename not there is not in the journal (with other filters, that they can leave renames out).
  The MCP server's round r1220: SDelete's renames, not shown, read as perhaps collapsed; on the Windows 10 image
  SDelete overwrote `accountNum.zip` and deleted it with no rename.

### sqlite: a UTF-16 database is read in its own encoding (r1220, 2026-12-19)
- **Fixed:** every SQLite reader (`sqlite`, `google-drive`, the RPM database) decoded text as UTF-8, so a UTF-16
  database's schema was rejected and it read as "no schema at all". The header's encoding (UTF-8, UTF-16LE,
  UTF-16BE) is used now, and said. The MCP server's round r1220: FileZilla's `queue.sqlite3` on the Windows 10
  image is UTF-16LE; it now reads as its four tables, empty.

### journal: --ref counts the file's own records and its children's apart (r1220, 2026-12-19)
- **Added:** with `--ref`, a note and the summary's `ref_records` count the records of the file itself and of the
  files in it (records whose parent it is); a folder with none says no file was made, renamed or deleted in it.
  The MCP server's round r1220: a folder's ref gave its own 3 records and nothing to tell an empty folder from a
  filter that does not take children.

### diff: a file made and moved between the two sides is added, not moved (r1220, r1221; 2026-12-19)
- **Changed:** a file not in A, made and moved before B (a deleted entry in B at its old path), is an `added` row
  keeping `from` and the move's detail, counted in the summary's `added_then_moved`, not `moved`, which read as a
  file A had. The MCP server's rounds r1220 and r1221 (the USB case's four PDFs).

### API: the diff-atime feature (2026-12-19)
- **Added:** `diff-atime` in `features`, so a client can tell a cdexp that applies diff's `atime` from an older one
  that ignores it. Asked by the MCP server.

### diff: a change to the accessed time alone, counted and listed with --atime (r1220, 2026-12-19)
- **Added:** the summary's `accessed_only` counts files whose accessed time alone changed, with a note; `--atime`
  (API `atime: true`) lists them as modified. The MCP server's round r1220: `$I8FAFWF.doc` read 07-03 -> 07-05 was
  found only by comparing find by hand.

### diff: each row's times, and side A's modified time (r1220, r1221; 2026-12-19)
- **Added:** `created`, `modified` and `modified_a` columns: the row's own times (B's; A's for a removed file) and
  A's modified time where A had the file. The MCP server's rounds r1220 (added files inside an image undated) and
  r1221 (`mtime_a` / `mtime_b`).

### persistence: web roots, the fourth commit review (2026-12-19)
- **Fixed:** a link to a folder that holds a web root is listed as a row, with where it leads, not dropped; a
  root whose window of links filled is named; 8,000 links looked at in all; the containment checks go up a path's
  parents in a set, not across every root.

### persistence: web roots, the third commit review (2026-12-19)
- **Fixed:** a named path takes a place under the cap of 128 only once checked as a new folder, those past it
  named; each root has its own budget of 200 followed links (2,000 looked at); a link to a folder that holds a
  root (`/var`) is not followed, so it cannot fold a configured root into one listing.

### persistence: web roots, the second commit review (2026-12-19)
- **Fixed:** a `sites-enabled` that is itself a link was read as empty; a link under a web root to a folder
  elsewhere is now searched; roots with no scripts take no place under the cap, and those past it are all named;
  the configuration's named roots are bounded (128) and the outermost found in sorted order.

### persistence: web roots through links, double extensions, .htaccess (commit review, 2026-12-19)
- **Fixed:** a `DocumentRoot` in a linked config (Debian's `sites-enabled`) was not read, nor a linked root; a
  script extension now counts anywhere in the name (`shell.php.jpg`), with `.pht`, `.phps`, `.shtml` and `.cfm`;
  `.htaccess` and `.user.ini` are listed; roots are checked before the cap, those past it named; 25 per root.

### persistence: scripts under a Linux root's web roots (r1220, 2026-12-19)
- **Added:** a `web script` kind: script files under the usual web roots and each Apache `DocumentRoot` or nginx
  `root`, the 25 most recently changed (by the inode's change time), the note counting them all. The MCP server's
  round r1220: a root-owned PHP web shell under the DocumentRoot was not flagged; on the webserver image it is now
  the first row of 431 scripts.

### accounts: each sudoers file's times beside its rules (r1220, 2026-12-19)
- **Added:** `sudoers_times` on Linux accounts findings, and a line per file in the CLI: each sudoers file read,
  with its modified and changed times. The MCP server's round r1220: whether /etc/sudoers had been changed was
  checked apart, with find.

### ext: a slack name points to its inode's earlier files (r1220, 2026-12-19)
- **Added:** where a deleted name in a folder's directory blocks gives a deleted inode, `ls` and the API's
  `ext_recovery` carry `earlier_files`: ext-deleted lists that inode, with a row for each earlier file the journal
  kept, and this name may be one of them. The MCP server's round r1220: an earlier file of a slack name's inode
  surfaced only in ext-deleted.

### udf-history: the removal in plain words (r1220, 2026-12-19)
- **Added:** a `removal` column: under which name its folder last listed the entry, and when the folder was
  written without it, in one sentence. The MCP server's round r1220: `last_named` and `removed` were two times and
  offsets, read only with the column notes.
- **Fixed:** `last_named` and `removed` gave "- (@offset)" where the folder version recorded no time; now "not
  recorded (@offset)", as was intended.

### FAT, exFAT: a deleted entry's clusters held by this file moved, said (r1220, 2026-12-19)
- **Changed:** where a deleted entry's clusters are held now by a live file of the same name and size (over its
  first cluster), the note says it is likely this file moved there; by a Recycle Bin `$R` file of the same size
  and extension, moved to the Recycle Bin. exFAT's read error no longer says the clusters belong "to another
  file". On the USB case, five files moved into /NGDC things and one binned. The MCP server's round r1220.

### exFAT: one line per entry saying which writer set which time (r1219, 2026-12-19)
- **Added:** `writers` beside `writer_offsets` on exFAT entries in the API: which times have their offset as
  recorded (Windows or Linux), which macOS set (it wrote the entry, or inferred from the volume), which have none,
  an inference by the offsets' signs. The MCP server's round r1219: btime and mtime at -240 beside atime at +240,
  read only by each time's basis.

### doc-meta: a .doc's text outside its main text, and a picture-only document said (r1219, 2026-12-19)
- **Added:** where a .doc's main text is empty, text_preview gives the text of its headers and footers, text
  boxes and notes, each marked by its part. Where the main text is only pictures, text_note says so, naming an
  INCLUDEPICTURE field's source. The MCP server's round r1219: NGDC_blank.doc's 7 words were taken to be in a
  header or text box; its main text is one INCLUDEPICTURE field (Image_0) and no part holds text.
- **Security:** each part is read on its own: one that cannot be read (or lies past the document's text) is
  named in text_note, and the others are still given (the commit security review of the change).

### network: FileZilla's servers and last tabs (r1219, 2026-12-19)
- **Added:** each FileZilla profile is a `network` finding (`system` `file-transfer`): the servers it connected to
  and saved (host, port, protocol, user, logon type, whether a password is stored; never its value) and its tabs
  when it last closed (host, connected, remote and local folders). Read with defusedxml. On the Windows 10 image,
  192.168.1.20:21 as kali, last in /home/kali/Documents. The MCP server's round r1219.

### launched: the programs that ran with no Uninstall key, listed (r1219, 2026-12-19)
- **Added:** `summary.ran_not_installed`, the programs that ran with no Uninstall key matching them (up to 200),
  and a note with the reasons that can be (copied in or unpacked, portable, part of Windows or another program,
  removed after). On the Windows 10 image 122, bettercap, Burp Suite and SDelete among them. The MCP server's
  round r1219: worked out by hand.

### recycle-bin: why a Burn folder's item had another name (r1219, 2026-12-19)
- **Added:** the hard-link note of an item binned from a Burn folder says why it likely had another name: Windows
  stages a file added to a disc from the same volume as a hard link of it, so the other name is likely the file
  added (an inference). On the Data Leakage PC, nine Burn\\Burn pictures with Desktop\\temp names. The MCP
  server's round r1219: not explained.

### mail-diff: its help says when it applies (r1219, 2026-12-19)
- **Changed:** the help names the case: the same mailbox at two times (two images of one drive or computer, or a
  volume and its shadow copy). The MCP server's round r1219: the agent could not tell, and compared by hand.

### evtx: Dhcp 1007's card offered its adapter by the nearest Tcpip 4201 (r1219, 2026-12-19)
- **Added:** a Dhcp 1007's decoded text offers the adapter a Tcpip 4201 in the same log connected in the five
  minutes before (its \\DEVICE\\TCPIP_{GUID}), as an inference by time; with two such adapters, neither. On the
  Hacking Case two of its three 1007s follow the one adapter's 4201 by 1 to 3 minutes. The MCP server's round r1219.

### usb: why setupapi is null (r1219, 2026-12-19)
- **Added:** `setupapi_note` where no setupapi.dev.log was read: on Windows XP, that it keeps
  WINDOWS/setupapi.log, whose format is not read (first installs from the registry alone); else that the log is
  missing, or could not be read. The MCP server's round r1219: `setupapi: null` with no reason on the Hacking Case.

### evtx: a logon's account, type and address as columns (r1219, 2026-12-19)
- **Added:** `account`, `logon_type` and `logon_address` columns, filled for the Security log's 4624, 4625, 4634,
  4647 and 4648 from their fields, empty for any other event. The MCP server's round r1219: a filter on decoded's
  text (not SYSTEM) took out every 4624, as each names SYSTEM somewhere.

### browser-history: an IE host record's host is the site it names (r1219, 2026-12-19)
- **Fixed:** Internet Explorer's `:Host:` records had a null `host`; it is now the site they name (lower case;
  "My Computer" kept as written). On the Hacking Case all 34 have one. The MCP server's round r1219: they made
  most of the rows with a null host.

### ext-deleted: whose a reallocated block is now (r1219, 2026-12-19)
- **Added:** a recovery that says blocks are in use now names whose the first one is, by owner's extent table
  (a live file or folder, or none the index has), for up to 500 rows. On the webserver, aux-cache's first
  reallocated block is /var/log/boot.log's now. The MCP server's round r1219.

### ls, stat: why a slack name has no ext-deleted row (r1219, 2026-12-19)
- **Changed:** an ext slack name whose inode is not a deleted one now says, from the inode bitmap, whether it is
  in use or free (it said "which is not checked"), and that ext-deleted, which lists deleted inodes, has no row
  for the name. stat's "not found" for such a name gives the same, and no longer calls a deleted inode another
  file's. On the webserver: .update.php.swp's inode is in use now. The MCP server's round r1219.

### ext-deleted: the inodes with most earlier files named, and how to see one row each (r1219, 2026-12-19)
- **Added:** a note names the three inodes with the most earlier-file rows (their likely name where known) and
  says `--no-earlier-files` gives one row per inode, the newest, with `earlier_files_count`, and that `--exclude`
  and `--uid` narrow by path and owner. The MCP server's round r1219: 15,835 rows on the webserver, one inode 16
  times, and those options, there since r1212, were not found.

### text-logs: a last-write year on a day wtmp boots in another year only, flagged (r1219, 2026-12-19)
- **Added:** a syslog line whose year came from the file's last write, on a day wtmp records boots in other years
  only, gets a note naming them ("it may be 2016"); the year is not changed (wtmp is rotated). On the webserver,
  mail.log's Apr 16 lines (2019 by a last write of 2019-10-05; wtmp's 04-16 boots are 2016). The MCP server's
  round r1219 also reported 2019 dates for auth.log, kern.log and syslog: those are right (wtmp records a
  2019-10-05 boot, Apache's own timestamps say so too), and stay.

### --clock-corrected: a session's estimate offered where none was logged (r1219, 2026-12-19)
- **Added:** prefetch, evtx, timeline and browser-history `--clock-corrected` offer clock-changes'
  `summary.sessions` estimate for a time in a session that logged no correction, where the other sessions agree,
  labelled as one and never applied (`summary.clock_corrected` counts them as `estimated session`). On W10, 22
  Prefetch rows said "not known" before. The MCP server's round r1219.

### clock-changes: a boot's step back read as the next session's slow start, where a correction says so (r1219)
- **Fixed:** a step back at a boot was read as "the session before ran fast". When a large forward correction
  logged within a day fits it (at least the step, no more than a day over), the row now says the session the boot
  starts began slow, names the correction and how long the machine was off. On W10 the 04-30 boot's 17,554 s step
  is that session's slow start (set forward 18,002 s at 00:58:42, off about 448 s), so its two verdicts no longer
  contradict. Otherwise the row says either is possible. The MCP server's rounds r1219 and r1220.
- **Security:** only a correction in the step's own log, after the boot and before that log's next boot, fits
  it; and the row says "consistent with" a slow start, the records it rests on alterable (the commit security
  review of the change).

### diff: a changed disk image's note gives the call ready to use (r1218, 2026-12-19)
- **Changed:** the note on a modified disk image names `--into-images` (API `into_images`) first, and gives the
  `cdexp diff` call with both `inner:` sources filled in (disk names, volumes, quoted), not `DISK_A`/`DISK_B` to
  fill in. The MCP server's round r1218: the agent opened, indexed and diffed both images by hand.
- **Security:** the call names a disk only by its saved name: one given as a path or URL (a SAS token in it) is
  shown as `DISK_A`/`DISK_B`; and with a `#` in any part (a path from the evidence could split the selector) only
  `--into-images` is given (the commit security review of the change).

### doc-meta: the preview's length and how to ask for more, said (r1218, 2026-12-19)
- **Added:** doc-meta's note says text_preview holds at most N characters (300 by default), cut at a word and
  ended with … where the text goes on, and that `preview` asks for up to 65,536. The MCP server's round r1218: a
  PDF's whole text was taken to be out of reach. On the USB case, `--preview 2000` gives securityrotation.pdf's
  whole 983 characters.

### Output names no evaluation round (r1220, 2026-12-18)
- **Fixed:** fat-orphans' note named an evaluation round ("the MCP server's round r1218: ... worked out by
  hand"), internal text the examined agent read in every Data Leakage run. Removed, and a test now refuses any
  string in cdexp, or in the GUI's bundle, that names a round or the MCP server, as it refuses test-case names.

### diff: each row's category, and the certificate cache as noise (r1218, 2026-12-18)
- **Added:** a `category` column (cookies, certificate cache, Office copies, browser cache, search index, macOS
  metadata, swap) and `summary.categories`, to filter by. Cookies are not made noise: they name the sites visited.
  Windows' certificate revocation cache (CryptnetUrlCache) is now noise, as caches are. The MCP server's round
  r1218: `--noise exclude` still left about 60 IE cookie rows, paged through by hand.

### recycle-bin: a record with no SID folder says where the account may be (r1218, 2026-12-18)
- **Added:** a record in the Recycle Bin folder itself (a removable drive's, or XP's on FAT) says in its note that
  which account deleted it is not recorded on the volume, and that it is on the computer that did, whose drive
  letter `original_path` gives. The MCP server's round r1218: user null with nowhere to look.

### diff: a moved file made after A is compared with its old deleted entry in B (r1218, 2026-12-18)
- **Added:** with `--hash`, a file made after side A and moved before B (no copy on side A) is compared with the
  deleted entry B keeps at its old place: `the same as its old deleted entry in B`, `differs` (its clusters may
  have been used again since) or `unreadable`. The MCP server's round r1218: two moved PDFs said only "not on
  side A".

### text-logs: one summary per mIRC session (r1218, 2026-12-18)
- **Added:** `summary.mirc_sessions` (feature `text-logs-mirc-sessions`): each session's file, start and close,
  ident (channel or query), lines with their first and last times, and its speakers with the most frequent ten.
  On the Hacking Case: 12 sessions, #CyberCafe the longest. The MCP server's round r1218.

### evtx: Dhcp 1007's card named by its vendor (r1218, 2026-12-18)
- **Added:** the decoded text of a Dhcp 1007 event gives the MAC address's vendor from an OUI list, as a BSSID's
  is, or why none is named. On the Hacking Case the card is Xircom's. The MCP server's round r1218.

### prefetch: no path for a program names candidates, and claims no other volume (r1218, 2026-12-18)
- **Fixed:** a prefetch file with no path for its own program said it was "likely started from another volume".
  On the Hacking Case's XP volume WHOIS.EXE, LSASS.EXE and SVCHOST.EXE are on that volume and missing from their
  own lists too. The note now says where it ran from is not known from the file, and `executable_candidates_here`
  lists up to 5 files of its name on the volume (WHOIS.EXE: /Program Files/Whois/whois.exe). The MCP server's
  round r1218.

### execution: an XP Shimcache entry whose first character is zero keeps its name (r1218, 2026-12-18)
- **Fixed:** an XP AppCompatCache slot whose first UTF-16 character is zero read as an empty path. Its name is
  now read after that character, and the note says so (and when no time or size is recorded). On the Hacking
  Case the two empty rows were WinPcap's npf_mgm.exe and daemon_mgm.exe. The MCP server's round r1218.

### execution: an XP UserAssist count says how it was read (r1218, 2026-12-18)
- **Changed:** a version 3 (XP, 2003) UserAssist value's note gives the stored count and that 5 was taken off.
  A stored count under 5 no longer gives a run count: on the Hacking Case's XP hive 70 of 122 are, mostly 2, and
  what they count is not established. The value stays in the note. The MCP server's round r1218.

### prefetch: files_matching, a filter on the files each run loaded (r1218, 2026-12-18)
- **Added:** `--files-matching GLOB` (repeatable; API `files_matching`, feature `prefetch-files-matching`) keeps
  only prefetch files that loaded a file whose path matches, any case, with those files in a `files_matching`
  column and the rest counted in `without_a_match`. On the Hacking Case `'*\MIRC*'` shows NOTEPAD.EXE opening
  mIRC's CHANNELS.TXT. The MCP server's round r1218: the files lists could only be taken whole.

### burns: a name staged again after a copy of it was binned (r1218, 2026-12-18)
- **Added:** each `queued_detail` item gives `staged`, when its file was created in the Burn folder, and
  `earlier_copy_binned` (`at`, `file`) when a same-named file had been moved from the Burn folder to the Recycle
  Bin before it was staged. On the DL PC burn 4's folders (deleted 20:43:20) were second copies staged at
  20:40:55; the Recycle Bin's 19:51:47 for those names is the first copies' (de: file 23461-21, then 74756-8).
  The MCP server's round r1218 left that unexplained.

### owner: a clause many rows share is said once (r1218, 2026-12-18)
- **Changed:** a long clause (40 characters or more) that at least three rows' notes share is replaced in each
  row by `[N]` and said once in the notes as `[N] in K rows' notes: TEXT`; each row keeps what is its own. On
  rm#3, 16 offsets gave 16 near-identical notes. The MCP server's round r1218.

### nonzero-map: what each run begins with (r1218, 2026-12-18)
- **Added:** `first_bytes_type`, what a run's first bytes match among the formats file-types knows, and with
  `--live` `not_live_first_bytes`, the same for each of a run's first 16 not-live ranges. Leading zero sectors
  are skipped and the match says where (`PNG image (at +3584)`). It says what begins there, not what the run is.
  The MCP server's round r1218: the runs in no live file were untyped.

### udf-history: when each entry left the tree (r1218, 2026-12-18)
- **Added:** `last_named` and `removed` columns: the modified time (and offset) of the parent folder's latest
  version that still names an entry, and of the next one, the first that does not. Writing that version is the
  removal. A rename keeps the entry named. On DL rm#3 the five renamed folders were removed in one root version at
  20:58:06Z. The note on a deleted name in `ls` says so, and says a renamed then deleted folder is listed there
  once per name. The MCP server's round r1218.

### volinfo: a UDF disc's recorded counts and its live ones (r1218, 2026-12-18)
- **Fixed:** `files` and `directories` on a UDF volume are what the last writer stored in its integrity
  descriptor, and were read as a count: DL rm#3 says 0 files with 3 live. `counts_from` now says where they come
  from, `live_files` and `live_directories` give the tree's own count (the root counted), and a note says when
  they differ. The MCP server's round r1218.

### AWS: snapshots shared with the account are listed (D-604, 2026-12-18)
- **Added:** `aws disks` and the GUI's AWS view list snapshots another account shared with this one
  (`RestorableByUserIds=self`) after the account's own, marked shared with the owner's account ID
  (`shared-by=ACCOUNT`). A shared snapshot carrying cdexp's tag is not taken as made here. Public snapshots are
  still not listed. The owner's choice for D-604's AWS part.
- **Security:** a shared snapshot opens by its ID only: `aws open` never takes one by a Name tag (its owner's
  choice), and its saved placement records `shared` and the `owner` account beside the account it is read
  through (the commit security review of the listing).

### GUI: a file viewer, and Open inside for archives and images (2026-12-18)
- **Added:** **View** on a file's menu shows it in the GUI: text (UTF-8, UTF-16 by its byte order mark, else
  Windows-1252, the encoding said), images (jpg, png, gif, bmp, webp, ico; never SVG) drawn from the bytes, and a
  hex dump of anything else. At most the viewer's cap is read (Settings, 1 to 100 MiB, 8 MiB by default); a longer
  file is shown in part and says so, and a file over 100 MiB is downloaded instead. Nothing in a file runs. Each
  view is recorded in an open case. The page policy allows `blob:` for images only.
- **Added:** **Open inside** on an archive's or disk image's menu opens it as a disk of its own (the API's
  `open-inner`, the CLI's `inner:`), in a tab, and the tree, tab and path line name it by its file and where it
  was ("inner.zip (inside viewer)"), not its saved name. The owner's two requests of 2026-12-18.

### GUI API: a file viewer's route, and its size setting (2026-12-18)
- **Added:** `GET .../view` gives a file's first bytes up to the viewer's cap, with `X-Cdexp-Size`,
  `X-Cdexp-View-Cap` and `X-Cdexp-View-Cut`, and is recorded in an open case as "GET view". A file over
  100 MiB is refused (`too_large_to_view`), to be downloaded instead. The cap is a setting, `viewer_max_bytes`:
  8 MiB by default, from 1 to 100 MiB; a value outside that is refused. Feature `file-viewer`. The owner's
  request; the GUI's viewer follows.

### check-disk: the rest outside partitions said (2026-12-18)
- **Added:** the summary's "outside partitions, the rest": how many bytes outside the partitions are in no region
  found, so read as zeros (or were never written). On the Data Leakage case's rm#2, the 2.9 GB beside a 1 MiB fill
  pattern was confirmed as zeros by a search of its own. The MCP server's round r1218.

### fat-orphans: the count split as the rows give it (2026-12-18)
- **Changed:** the note's count of orphaned directories says how many have a row of their own and how many are named
  by one of those, given in that orphan's entry row. On the Data Leakage case's rm#2, "7 orphaned directories"
  beside 2 header rows was reconciled by hand. The MCP server's round r1218.

### lnk and jumplists: a USB volume paired by its label where EMDMgmt has none (2026-12-18)
- **Added:** where ReadyBoost's EMDMgmt has no record of a shortcut's volume serial (Windows 10 on an SSD keeps
  none), `usb_volume` names the device whose Windows Portable Devices volume has the shortcut's label, if exactly
  one does, said as paired by label only. On the 2021 DFIR CTF desktop the HACKPLANET volume (658A-AEFC) was matched
  to its LGE USB Drive by hand. The MCP server's round r1218.

### ps-history: the overlap check found once (2026-12-18)
- **Fixed (commit security review of 7a0359fa):** the check for programs sharing a Prefetch entry scanned every
  program for every line, quadratic in a crafted history's lines. The programs that share one are found once,
  by an index of entries: 20,000 programs in a fraction of a second.

### ps-history: no likely_run where programs share a Prefetch entry (2026-12-18)
- **Fixed (commit security review of 5306a5a3):** a bare `nmap` can be `NMAP.EXE` or `NMAP.COM`, and `nmap.exe` is
  `NMAP.EXE` alone. Their lines were counted apart, so one could be paired with a run the other's lines share. No
  line is paired where another set of entries shares one with its own.

### ps-history: likely_run counted by Prefetch's entries, and only over whole histories (2026-12-18)
- **Fixed (commit security review of 83a8f8a4):** a program's lines were counted by its name as written, so
  `nmap` and `nmap.exe` were two programs, and a run could be paired with the wrong line. A live and a deleted
  copy of one history were one source, and a history not read whole was taken as complete. Lines are now counted
  by the Prefetch entries they resolve to, each source by its path and whether it is deleted, and no line is paired
  where any history was skipped or cut short.

### ps-history: a line's likely run, where the counts agree (2026-12-18)
- **Added:** `likely_run`, where one history alone runs a program as many times as Prefetch counts its runs, each
  run's time kept: its k-th line is given its k-th run, said as an inference. Elsewhere none is given, as the
  history keeps no times. Each line listed every run of its program, and which went with which was guessed. The MCP
  server's round r1218.

### GUI API: whether a deleted NTFS file's clusters are its own still (2026-12-18)
- **Added:** the entry of a deleted NTFS file gives `ntfs_recovery`: how many of the clusters its record names are
  in use again now (`$Bitmap`), and what that says of the contents read from them. On the 2021 DFIR CTF desktop a
  deleted `QuickCrypto.ini` read as 200 bytes, with nothing to say whether they were its own. The MCP server's round
  r1218.

### launched: its progress, source by source (2026-12-18)
- **Added:** `launched` says each of its four sources as "read K of 4 sources", which a GUI job and the MCP server
  take a job's progress from. It ran 315 s on the 2021 DFIR CTF desktop with no progress figure. The MCP server's
  round r1218.

### launched: each folder's counts for one program's name (2026-12-18)
- **Added:** `per_path`, where a program's name was seen in two or more folders: each path as its source wrote it,
  what saw it, and its runs where counted. The row stays one, as Prefetch names a program by its file name. On the
  Hacking Case, `whois.exe` from `D:\Drivers\Whois` and `C:\Program Files\Whois` had their counts added
  together. The MCP server's round r1218.

### ls on ext: a deleted name's inode times as the inode's only (2026-12-18)
- **Changed:** a deleted name found in a folder's directory blocks gives its inode's times, owner and mode only as
  `inode_fields`, not as its own. They are the last file to hold that number, which may be a later one: on the
  OSDFCon web server `/tmp`'s `apparmor.config.NRku6G` was shown with `ofs-lib.c`'s times. A name alone on its
  inode keeps its size and `@N`; `ext-deleted` says which name was the inode's last file. The MCP server's round
  r1218.

### ext-deleted: an earlier file's folder (2026-12-18)
- **Fixed:** an earlier file's row (another file the inode held before) gave no `parent_dir`. On the OSDFCon web
  server, `37292.c`'s row had none, and its `/tmp` was inferred from the inode's other row and the shell history. It
  gives the folder whose directory block named it. The MCP server's round r1218.

### ext-journal: a directory block's changed entries in a column of their own (2026-12-18)
- **Added:** `entries_changed`, a directory row's entries that differ from the volume now (gone since, or in
  slack). `entries` holds the whole block, `/etc`'s for one, and a search for a name in it matched every name
  holding it ("php" in `php5`). The MCP server's round r1218.

### logins: --remote (2026-12-18)
- **Added:** `--remote` keeps only the records from another machine (a remote host or address), without the local
  lines, boots and run levels. On the OSDFCon web server, 2016's tty records buried 2019's SSH sessions. The
  summaries still count every record. In the API: `remote` (feature `logins-remote`). The MCP server's round r1218.

### packages: whether each package is installed now (2026-12-18)
- **Added:** `installed_now` on every row, the logs' too: by the live dpkg status (true for an installed package,
  false otherwise), true for an rpm database's rows, null where neither was read. The logs' rows had to be matched to
  the status by hand. The MCP server's round r1218.

### ext: inode_fields' deletion time read (2026-12-18)
- **Added:** a name sharing its inode with others gives that inode's `dtime` as a time too (`deleted`), beside the
  raw seconds, or as `orphan_next_inode` on an unlinked inode whose value is below any real deletion time (1990). A raw
  epoch among ISO times was left to the reader. The MCP server's round r1218.

### exFAT: every time's writer offset, normalised (2026-12-18)
- **Added:** the API's ls, find and entry rows on exFAT give `writer_offsets`: each time's offset with macOS's inverted
  sign put right where it is identified, the recorded offset otherwise, each with its basis. The Mac's +240 beside
  Windows' -240 for one zone was left to the reader. The MCP server's round r1218.

### mail: each row's store number; one owner line for stores that share it (2026-12-18)
- **Added:** `store_index`, the store's number as `summary.per_store`'s `index` and a message's N#IDENTIFIER give it,
  so a row is matched to its store without its whole path.
- **Changed:** the from_owner note gives stores of one owner and basis in one line, by their numbers ("stores 1-13:
  ..."). On the Hacking Case each Outlook Express folder's line repeated the basis's whole path, 13 times. The MCP
  server's round r1218.

### usb: what would decide which device an unpaired volume was (2026-12-18)
- **Added:** a volume left without its device has `would_decide` ("which it was" in the text), with its MBR disk
  signature compared with the paired volumes'. The same signature points to that device formatted again, since a
  format keeps it. Another signature points to another device, or one partitioned again. Where no paired volume's
  signature is known, it says the registry cannot tell, and that each device's own first sector (bytes 440 to 443)
  decides it. On the Data Leakage PC, the third "IAMAN $_@" volume (B4D8-5399, signature e221034c) was left with
  "formatted again?" and nothing more, in 3 of 3 runs. The MCP server's round r1218.

### clock-changes: one row per session (2026-12-18)
- **Added:** `summary.sessions`, one row per session from a boot to the next: its boot, the corrections logged in it
  and the offset at its boot, or "not known" where none was logged. A session with none logged has an `estimate`,
  labelled as not measured, where the other corrected sessions agree to within a minute. A note leads with it, and the
  verdicts give each stretch's detail. The runs asked for this after 18 verdict lines, some read as contradicting each
  other, hid a guest's plain pattern: about 3 hours fast at every boot. The MCP server's round r1218.

### browser-history: Internet Explorer's local times by the zone in force when written (2026-12-18)
- **Fixed:** a WebCache MSHist entry's local `modified` time, and a weekly MSHist file's local-only visit, were put on
  UTC with today's zone of record. On the 2021 DFIR CTF Windows 10 desktop, set to UTC since, entries written under
  Pacific time came out 7 hours off and against the row's own time. They are now converted by the zone the System
  log's daily uptime events (event 6013) name for then. That zone's daylight-saving rules come from the
  installation's own definition, since the events give only its standard bias. Where the log names no zone for that
  time, the zone of record is used and the row says it may not be the one in force. The MCP server's round r1218 (3
  of 3 runs).

### yara and grep: --under a folder written without its leading slash (2026-12-18)
- **Fixed (engineering review D-716):** `--under Users` selected no file ("searching 0 file(s)"): stored paths start with
  "/". A folder written without its slash is now the root's, as `/Users`.

### diff --into-images: an image inside compared in the outer order (2026-12-18)
- **Fixed (engineering review D-720):** with `--older-first`, the disk images inside the two sides were ordered again by
  their own times, so an inner image whose times ran the other way (an EnCase header, or "likely" from its contents)
  had its added and removed read backwards against the outer comparison. They are compared in the order the outer
  sides already have.

### collect: the seal asked for only when a collection is made (2026-12-18)
- **Fixed (engineering review D-702):** `collect --list --seal` and `collect --dry-run --seal` asked for the seal key's
  passphrase (and checked the timestamp service) though they write nothing to seal. Only a collection does, still
  before the disk is read.

### cp: a named entry's notes said once (2026-12-18)
- **Fixed (engineering review D-709):** `cp` looked each path it was given up twice, so the notes of that lookup ("N
  entries share this path", a directory entry the index lacks) were logged twice.

### A written path equal to its default is kept (2026-12-18)
- **Fixed (engineering review D-704, its other part):** on Python before 3.12, a value written after the options went to
  any optional positional still equal to its default, so `cdexp ls DISK / -l extra` listed `extra` in place of the
  `/` written. The parser now tells a written value from its default, and such a command is refused as having an
  argument too many.

### -o OUTPUT written whole, or an earlier file kept (2026-12-18)
- **Fixed (engineering review D-704, its -o part):** `-o OUTPUT` was opened, and emptied, before the command ran, so a
  command that failed left an earlier OUTPUT empty. Output is now written to OUTPUT.partial beside it and put in its
  place when the command ends, or removed when it fails. A pipe or `/dev/stdout` is written as before.

### Azure and Google Cloud: the CLIs run with no input and a time limit (2026-12-18)
- **Fixed (engineering review D-604, its Azure part; Google Cloud's the same):** `az` and `gcloud` ran with the
  terminal's input and no time limit, so one waiting on a prompt or a stalled network hung the command, or a GUI
  request, with no end. Each now runs with no input (a prompt fails at once) and is stopped after 30 minutes, saying
  so. The review's AWS part (snapshots shared with the account are not listed) is a choice of scope, left open.

### info: a disk of no bytes (2026-12-18)
- **Fixed (engineering review D-710):** `info` on a 0-byte sparse or page-blob disk stopped with "error:
  ZeroDivisionError". The written share is left out where the disk has no size.

### check-volume and check-disk: a boot sector with no size, a disk under a sector (2026-12-18)
- **Fixed (engineering review D-606):** `check-volume` on an NTFS boot sector giving 0 total sectors (or 0 bytes a
  sector) compared the boot sector with itself and found its backup "matching". It now says the boot sector gives no
  size, so its backup cannot be placed, as an inconsistency. `check-disk` on a disk smaller than a sector no longer
  seeks before its start.

### GUI: a symlink's zone of record in Properties (2026-12-18)
- **Fixed (engineering review D-822):** the Properties pane said the zone was "None set or found" for a symlink, a
  device and other entries that are neither files nor folders, though their times were read with the zone of record:
  it asks the entry route about files and folders only, and a listing's rows had no zone. The API's `ls` and `find`
  rows give `zone` as the entry route does.

### GUI: the folder picker keeps hidden folders after New folder (2026-12-18)
- **Fixed (engineering review D-815):** with "Show hidden folders" ticked, making a folder in the case folder picker
  listed the folder without its dot-folders until the examiner moved elsewhere. `POST /api/folders` takes `hidden`,
  and the picker sends its box's state.

### GUI: a renewed Azure SAS used at once (2026-12-18)
- **Fixed (engineering review D-811):** renewing an opened Azure disk's SAS in the GUI saved the new one, but the open
  disk kept reading with the old one, which may have expired, until the page refreshed the disk. The renew refreshes
  it; a disk a running job reads is left to that job, as a refresh does.

### GUI: a transient or inner disk kept open across a refresh (2026-12-18)
- **Fixed (engineering review D-816):** a disk opened for browsing only (a transient URL, or a disk inside another) is
  in no saved sources, so a refresh read its source as unknown, never its own, and closed it: every request for the
  disk reopened it. A refresh compares it with the source it was opened from.

### xfs-log: an external log on an LVM, MD or LDM volume (2026-12-18)
- **Fixed (engineering review D-715):** `--log-volume` was refused as "that is this volume" when both volumes had no
  single place on the disk (LVM, MD and LDM volumes, shadow copies), as their offsets compared equal. The same volume
  is now the same label, or the same offset where there is one.

### GUI: settings saved by two requests at once (2026-12-18)
- **Fixed (engineering review D-810):** two settings or recent-case saves at once could fail with an internal error,
  as both used one temporary file name, and one could drop the other's change. They are written one at a time.

### GUI: a download no longer holds the volume while it is sent (2026-12-18)
- **Fixed (engineering review D-814):** a download held the volume's lock while every chunk was written to the client,
  so a slow or stalled client held up every other request on that volume (listings, entries, the registry) for up to
  ten minutes. Each chunk is read with the lock held and sent with it released.

### GUI API: find's mode with the volume not open (2026-12-18)
- **Fixed (engineering review D-805):** `find?mode=` read the file system's type from the open volume, which is not
  open until a request needs it (after a refresh, or on a server started over an existing index), and failed with an
  internal error. It reads the type from the index, as find's other filters do.

### GUI: a carved entry exported and bookmarked (2026-12-18)
- **Fixed (engineering review D-813):** a file fat-orphans or udf-history recovered, given as `@OFFSET`, could be shown
  and downloaded in the GUI and over the API, but export and bookmark said "not found": they looked in the index only.
  Both now find the directory entry at that offset, as the entry and download routes do. A carved folder is refused
  for export, saying its files are exported by their own entries.

### check-disk: a mirror's or parity's differences not counted outside partitions (2026-12-18)
- **Fixed (engineering review D-722):** the summary's "written outside partitions" added the rows for mirror copies
  that differ and stripes that do not match their parity, which are ranges inside the space's volumes. It counts the
  regions outside partitions only.

### fat-orphans: a FAT12/16 folder's reserved word (2026-12-18)
- **Fixed (engineering review D-713):** on FAT12 and FAT16, a live folder whose reserved bytes 20-21 (OS/2's EA index)
  were not zero was read at a wrong cluster, so an orphan naming it as its parent said "no directory found there".
  Those bytes are the cluster's high word on FAT32 only, and are read only there.

### cp: progress numbers after a renamed file (2026-12-18)
- **Fixed (engineering review D-706):** after a file renamed for two reasons, its progress line gave the count of
  reasons (`[2/3]`) instead of its own place (`[3/3]`). Only the log line was wrong; the manifest was right.

### doctor's exit status (2026-12-18)
- **Fixed (engineering review D-701):** `cdexp doctor` exited 0 even when a required library was missing: the command
  returned 1, and the entry point dropped it. It now exits 1 then, as its help says.

### browser-history: Chrome's searches kept in the URL's fragment (2026-12-18)
- **Fixed:** a search run on Google's own page in Chrome (`https://www.google.com/#q=...`, Google Instant) had no
  search row: Chrome keeps only address-bar searches in `keyword_search_terms`, and cdexp derived no search from
  Chrome's visits. Such a search is now derived from its visit (`search_from` says "decoded from the visit's URL"),
  unless a keyword row gives the same URL and terms. The MCP server's round r1217 (the Data Leakage PC).

### UDF: a deleted name listed alone says why, and where its times are (2026-12-18)
- **Changed:** a deleted UDF name whose file entry is gone (its address cleared, or the entry reused) is listed with a
  note: why it has no times, and that `udf-history` reads the disc's earlier directory versions for its times, its
  other names and its contents (`stat`'s "recovered", the API's `recovery_note`). On the Data Leakage case's rm#3
  disc, five folders renamed then deleted were listed under both names with nothing to link them; `udf-history`
  links them. UDF volumes are indexed again once. The MCP server's round r1217.

### mail: attachments removed from a copy, in a column (2026-12-18)
- **Added:** `attachments_removed` (mbox and `.dbx`): how many attachments Thunderbird marks as deleted or detached in
  that copy, which only the note said. 0 on a Sent copy with no attachment says Thunderbird's own commands did not
  strip it. The MCP server's round r1217 (the hacking case's Sent message to Perry).

### mail: why a message is an orphan (2026-12-18)
- **Added:** `orphan_basis`, beside `orphan`: each store's reason in words (Thunderbird's deleted mark, an Outlook
  orphan item, a `.dbx` message no index record points to, a `.pst`'s unused space). A Thunderbird Drafts copy with
  `orphan` true and a note saying "deleted (X-Mozilla-Status 0x0008)" read as two states. The MCP server's round
  r1217.

### tools/ci.py: its runs folder private (2026-12-18)
- **Fixed:** `ci.py` made its runs folder with the shell's umask: under Ubuntu's 0002 it was group-writable, the
  suite's temp sits under it, and carve refused to stage there, so 12 carve tests failed Linux ARM64's tier 2 of
  `stable-20261217`. The folder is now made 0700 (an existing one of this user's set to 0700), each run's folder
  0700, and a run under a folder others can write is refused before it starts, saying why. The product's check is
  unchanged.

### ext-deleted: --uid (2026-12-18)
- **Added:** `--uid N` (repeatable) keeps only deleted inodes whose owner is N, before any of their data is read; a
  note and `summary.other_owner` count the rest. In the API, `uid` (one or a list; feature `ext-deleted-uid`). On
  the OSDFCon web server, 17 generations of PostgreSQL's stats inodes buried the web server user's files; `--exclude`
  already filtered by folder. The MCP server's round r1217.

### system on Linux: wtmp's boots within the kernel logs' limits (2026-12-17)
- **Fixed (commit security review of 8923f8fd):** wtmp files were read without a limit on their number or on the
  bytes in all, and a file repeating one boot record named itself in `also_in` once a record. They now keep the
  kernel logs' limits (64 files, 512 MiB in all, the rest named in a note), and each path is in `also_in` once.

### system on Linux: a log's time out of range (2026-12-17)
- **Fixed (commit security review of ab8ce8bf):** a crafted log file's modified time out of range, or before 1970
  on Windows, stopped the whole Linux system summary when a boot's year was worked out from it. The year is then not
  known, and the summary goes on.

### system on Linux: wtmp's boots (2026-12-17)
- **Added:** wtmp's boot records (what `last` shows as "reboot") are listed with the kernel logs' boots, in UTC with
  their year, the kernel from the record. A boot the kernel logs no longer hold was missing: the OSDFCon web server's
  of 2019. One in wtmp and wtmp.1 is one row. A boot in both a kernel log and wtmp is listed from each, as syslog's
  local time cannot be matched to UTC with certainty. The MCP server's round r1217.

### system on Linux: each boot's year; one boot in two logs, one row (2026-12-17)
- **Added:** each boot has `year` and `year_from`: rsyslog's ISO lines carry their year; syslog's ("May  4 17:40:01")
  have none, so it is the year of the log file's last write, or the year before where the line's day falls after
  that write. dmesg's lines have no time, and no year. The CLI prints the year after the time.
- **Fixed:** a boot written to kern.log and to syslog alike was listed twice: it is one row, with the other logs in
  `also_in`, and `boots_count` counts it once. The MCP server's round r1217.

### ext-deleted: the orphan list's link in its own column (2026-12-17)
- **Changed:** `deleted` holds a time or nothing. An inode on the orphan list (a file deleted while still open) gave
  text there ("on the orphan list (deleted while open): next orphan inode 13"); its `deleted` is now empty and the
  new `orphan_next_inode` column has the inode number, on its row and on an earlier file's. The MCP server's round
  r1217.

### UDF: the root folder's own times (2026-12-17)
- **Fixed:** on a UDF disc, `stat /` gave every time empty: the root folder's file entry holds its times as any
  folder's does, and they were not read. They are, and the index keeps them (a volume indexed before keeps its empty
  root row until it is indexed again). The MCP server's round r1217.

### persistence on Linux: each file's change time; a pointer to accounts (2026-12-17)
- **Added:** a `changed` column, the inode's change time, beside `created` and `modified`: a copy or `touch` sets the
  modified time as it pleases, not this one. On macOS rows it is empty.
- **Changed:** the Linux note says persistence through accounts (a user added, a shell changed from nologin, a
  sudoers or group grant) is not listed here and that `accounts` reads it. The MCP server's round r1217.

### logins: successful logins summarised per user and where from (2026-12-17)
- **Added:** `logins` gives `summary.logins_from`: wtmp's sessions counted per user and where they came from (an
  address or host, or a local line), with the first and last of each, as btmp's failed logins already were. utmp,
  which holds the open sessions again, is not counted. The MCP server's round r1217.

### mail: the folder a run's stores share given once (2026-12-17)
- **Changed:** Outlook Express keeps each folder of an identity as a store of its own under one long path, and the
  "stores by number" note gave that path in full for each (27 times on the Hacking Case). The shared folder is now
  given once (`summary.per_store_folder`), each store named from it in the note; `per_store` and the rows keep the
  whole paths. The MCP server's round r1217.

### diff: a change in /.fseventsd says a Mac mounted the volume (2026-12-17)
- **Changed:** `/.fseventsd` stays among diff's noise as files, but a change there means macOS wrote its file-system
  event log, so a Mac mounted the volume between the two sides: a note now says so and points to `fsevents`. The
  MCP server's round r1217.

### diff on FAT and exFAT: the added files most likely moved are counted (2026-12-17)
- **Changed:** without `--deleted`, a file moved on FAT or exFAT reads as added, and the note pointing to `--deleted`
  counted every added file. It now also says how many have a deleted entry in B of the same size and created time,
  the ones most likely moved there after A. The MCP server's round r1217.

### diff: --under naming a file compares that file; a path on neither side is said (2026-12-17)
- **Fixed:** `diff --under PATH` kept only what is inside a folder, so naming a file compared nothing and gave 0
  rows with no word. The named entry is compared too (`--exclude` still applies to it), and a path found on neither
  side says so. The MCP server's round r1217.

### --clock-corrected: a virtual disk's measured last session offered beside its times (2026-12-17)
- **Added:** for a virtual disk inside another source (an `inner:` image), `--clock-corrected` now finds its last
  session (its last logged boot to the guest's ShutdownTime) and the offset `system`'s guest_clock measures for it
  (the shutdown against the host file's last write). Each time in that session says so in clock_note, with the time
  that offset would give if it held the whole session: offered, never applied (`time_corrected` stays for logged
  corrections). summary.clock_corrected counts them as "measured session". The owner's choice; the MCP server's round
  r1217.

### --clock-corrected: a time outside every known wrong-clock stretch says the clock there is not known (2026-12-17)
- **Changed:** with `--clock-corrected` (browser-history, timeline, evtx, prefetch), a time outside every stretch the
  volume's logs show on a wrong clock came with no note, though the same volume shows the clock off elsewhere: on a
  VM on a USB drive, sessions measured three hours fast beside sessions with no note at all. Where the volume shows a
  wrong clock somewhere, such a time now says its clock is not known, with the largest error shown elsewhere; it is
  never corrected (the owner's choice: not "probably fast like the others"). Nothing changes on a volume whose logs
  show no wrong clock. The MCP server's round r1217.

### clock-changes: a step at a boot beside a logged change says what it most likely is (2026-12-17)
- **Changed:** a step back in a log's records with no change logged is read as "the session before may have run
  fast". Where one end of the step is moments (two minutes at most) before a logged change, its verdict now says
  so: its high side just before a logged set-back (that fast clock, the boot's records written out of order), or
  its low side just before a logged set-forward (a clock that came up slow at the boot, the session before right).
  On a Windows 10 VirtualBox guest, the "17,554 s fast" beside the logged "+18,002 s" now reads as the slow boot
  clock. The step stays listed, counted and with its verdict: one end near a change is a reading, not proof. The MCP
  server's round r1217.

### clock-changes: one verdict for a change both logs recorded (2026-12-17)
- **Fixed:** a clock change logged in both the System log (Kernel-General 1) and the Security log (4616) gave two
  verdicts for one stretch, the same seconds fast. It is one verdict now, naming the other record, and the other
  log's start of the wrong clock where its boot gives another. On the Data Leakage PC, 9 verdicts (10 before). The
  MCP server's round r1217; its other clock asks (steps at a boot read as ordering artefacts, rows in inferred
  windows marked) are still open.
- **Fixed** (the same day, from its commit security reviews): the pair is held by its records' places, not by
  the text naming the other record, which two records can share; and a pair is large if either record is, so a
  twin whose jump alone passes the 60 s mark is not skipped with its partner.

### browser-history: a Chrome search titled with another search's results says so (2026-12-17)
- **Changed:** Chromium keeps one title per URL row, the page's last, so a search typed again in the same results
  page (Google Instant) leaves the earlier search titled with the later one's results ("intellectual property theft"
  titled "how to leak a secret - Google Search", on the Data Leakage PC). Such a row's state now says its title is a
  results page for other terms. The MCP server's round r1217.

### browser-history: IE searches marked as copies like their visits; weekly MSHist copies matched (2026-12-17)
- **Fixed:** a search decoded from an Internet Explorer visit's URL never had `same_as`, though the visit it came
  from was a copy (in a daily MSHist container, or IE's Medium History copy of a Low one): each search was listed
  once per copy, unmarked. It is marked as its visit is.
- **Fixed:** a weekly MSHist container's copy of a visit was not matched: its access time is when the week was
  rolled up, a day or more later. Its ModifiedTime, the visit on the machine's clock, is put on UTC by the zone of
  record and matched with History's; with no zone of record it is not matched on a guess. The MCP server's round
  r1217. A ModifiedTime can be changed on disk, so only the copies IE itself makes are matched on it (the commit
  security review, the same day): History's Low and Medium containers when their access times are within an hour,
  and History with an MSHist container whose name's days hold the copy's own time; two MSHist containers never. On
  the Data Leakage PC 152 of 618 events are now marked copies (126 before).

### browser-history: an IE visit kept in both the Low and Medium History containers is one visit (2026-12-17)
- **Fixed:** Internet Explorer in Protected Mode keeps two History containers in one WebCacheV01.dat, Low integrity
  (`History\Low\History.IE5`, partition L) and Medium (partition M), and copies a visit from one to the other. Both
  are named History, so the copies were never matched, and their access times are when the copy was made, seconds
  apart: each such visit was listed twice. The Medium copy now names the Low one in `same_as` when their ModifiedTime,
  the visit, agrees to within a second (`--visits-once` leaves it out). Same URL, different ModifiedTime: two visits,
  both kept. On the Data Leakage PC (CFReDS) 53 more copies were found (126 of 618 events); on dissect.target's
  Windows 10 WebCache 15. The MCP server's round r1217.

### Index: @N lookups by an index of their own; the owner table built without holding every row (2026-12-17)
- **Changed:** a path given as `@N` (an MFT record or inode) looked through every row of a volume's index; an index
  on that number makes it immediate. Indexes made by earlier builds get it the first time they are opened, so no
  volume is indexed again.
- **Fixed:** building the table `owner` and the GUI's byte-owner lookups use read every file and folder of the index
  into memory first; they are read one at a time. A build that fails closes and removes its half-built table (on
  Windows the open file stayed locked). The engineering review's D-601 (a low).

### GUI: search the AWS, Azure and Google Cloud lists by name (2026-12-17)
- **Added:** a search box above each cloud view's list of volumes, disks and snapshots. What is typed is found
  anywhere in a name, in any case (on AWS, in the Name tag or the volume or snapshot ID, as the list shows them);
  the list narrows to those, says how many of all match, and says "No results found" when none does. Clearing it
  shows them all. Checked in a browser on fixed lists (the GUI sweep's new `cloud_search` step, both window sizes)
  and live on a Google Cloud project.

### carve on Windows: an app capability entry on AppData stays refused; the tests move their temp folder (2026-12-17)
- **Changed (tests):** on a Windows profile whose AppData carries an AppContainer capability entry with full
  control, carve refuses to stage there, which the owner chose to keep. pytest's own temporary folder is under
  AppData, so the suite now moves it to `~\.cache\cdexp-pytest-basetemp` when it fails carve's check and no
  `--basetemp` is given. `docs/platforms.md` says a cache under such an AppData is refused.
- **Fixed (tests, the same day, from Codex's review):** that folder was a fixed path, and pytest empties the folder
  it is given before a run, so one already there of that name would have lost what it held. It is now a new folder
  of a random name under `~\.cache\cdexp-pytest` (checked private first), removed when the run ends; an unexpected
  error from the check stops the run. The helper is in `tests/privatetemp.py`: imported as "conftest", it was the
  blackbox tests' conftest when those were collected first.

### check-archive: an empty password is a password; a .tar.gz's size not set from a read past its end (2026-12-17)
- **Fixed:** an archive encrypted with an empty password, unlocked with it, still had every encrypted member
  reported "unchecked" by `check-archive`. They are checked.
- **Fixed:** in a large .tar.gz, a read that started past the end of the data and found nothing recorded the stream's
  size as that position, too large. Only a read that reaches the end sets it. The engineering review's D-525 (a low).

### Cabinets: a header name without its end is refused (2026-12-17)
- **Fixed:** a cabinet (.cab) whose header named its previous or next cabinet without the closing NUL had its folder
  table read from the start of the header: folders made of the header's own bytes. It is refused as damaged. The
  engineering review's D-523 (a low; its infinite-loop part does not hold, as the verdict found).

### MD RAID and LVM: member disks closed with the array; a degraded RAID10 read from its near copy (2026-12-17)
- **Fixed:** closing an MD RAID array or an LVM logical volume left its member disks open (their files locked, on
  Windows) until they were collected. They close with it, as a Windows dynamic disk's do.
- **Fixed:** reading a RAID10 array with a member missing failed with a raw KeyError. The member's near copy on the
  next member is read; with no copy present, the error says which member is missing. The engineering review's
  D-522 (a low).

### DMG chunks and remote AD1 sets: damage said as such; a set's segments keep the URL's signature (2026-12-17)
- **Fixed:** a damaged ADC or LZFSE chunk in a DMG, and an error from the native LZFSE decoder, came out as raw
  Python errors; they are DMG errors now, as other damaged chunks are.
- **Fixed:** an AD1 set of several segments opened by URL with a query (an Azure SAS signature) was refused as "not
  X.ad1", and its other segments would have been asked for without the signature. Its name is taken from the URL's
  path, and each segment keeps the query. The engineering review's D-521 (a low).

### VHDX: a size of 0 and a log of no length refused (2026-12-17)
- **Fixed:** a VHDX whose virtual size was 0 made cdexp read from its block table to the end of the file (a whole
  cloud blob, for a remote one) before failing; one whose header named a log to replay of no length failed with a
  division by zero. Both are refused as damaged. Part of the engineering review's D-520 (a low); its parent-leak part
  was measured to change nothing (a refused parent is closed when the failed disk is freed) and is not changed.

### Archives inside a split disk image: the image's parts are not taken for the archive's (2026-12-17)
- **Fixed:** a zip or cabinet inside a partition of a disk image given as several parts was read as if those parts
  were its own split volumes, measured from inside the image: a zip's disks were shifted and a cabinet opened at a
  negative offset. An archive inside the image is now read as one. The engineering review's D-519 (a low).

### ReiserFS: a deleted file's small pieces keep their own places (2026-12-17)
- **Fixed:** `reiserfs-deleted` placed each small piece of a deleted file (a direct item) at the first bytes like it
  in its block, so of two pieces holding the same bytes, one was given the other's place. Each keeps its own. The
  last part of the engineering review's D-516 (a low).

### check-volume on NTFS: a system record's reparse point compared as it is (2026-12-17)
- **Fixed:** `check-volume`'s `$Extend/$Reparse` check left NTFS's system records (below 24) out of the files it
  read reparse points from, but not out of the index it compared. An index entry for a system record was reported
  as "changed outside NTFS" whatever the record held. Another part of the engineering review's D-516 (a low).

### LZX: a match past its block's end is refused (2026-12-17)
- **Fixed:** in an LZX-compressed chunk (Windows `compact /exe:lzx` files, WIM), a match running past the end of
  its block was copied, and every later block began that much late. It is refused, as wimlib refuses it. Another part
  of the engineering review's D-516 (a low).

### LZBITMAP: a stream cut short is an error, not its end (2026-12-17)
- **Fixed:** an Apple LZBITMAP stream (APFS compressed files, unified logs) cut short after a chunk was taken as
  ended, and what it had decoded was returned as the whole; a stored chunk read short was kept as it came. Both are
  errors now. Another part of the engineering review's D-516 (a low).

### Btrfs: a Zstandard extent with no decoder, and a chunk of no stripes, are read errors (2026-12-17)
- **Fixed:** reading a Btrfs file compressed with Zstandard on a Python without a Zstandard decoder, or one whose
  chunk claims 0 stripes, raised a raw Python error instead of the reader's own "contents unavailable". Another part
  of the engineering review's D-516 (a low).

### ext2/ext3: a deleted file's blocks placed past a hole in its block map (2026-12-17)
- **Fixed:** in an ext2/ext3 block map, a zero pointer is a hole (a sparse file). cdexp skipped it, so in a recovered
  deleted file every block after a hole was placed too early. Each block is now placed at its logical position, and
  an indirect block not read whole is said, not guessed past. Part of the engineering review's D-516 (a low): its
  qnxfs, apfsfix, xpress and wof parts need no change; its btrfs, lzbitmapfix, lzx, extendcheck and reiserfs parts
  have not been checked yet (TODO).

### NTFS fast index: $MFT's own extension records merged; an attribute shorter than its header is damage (2026-12-17)
- **Fixed:** an extension record of `$MFT` itself (base segment 0) was listed as a record of its own instead of
  merged into `$MFT`. An attribute shorter than its own header had fields read from the next attribute's bytes; it
  is now reported as damage. The engineering review's D-515 (a low).
- **Fixed** (the same day, from its commit security review): a record whose base reference named a base it does
  not belong to, or a deleted record with a base reference set, was dropped from the index with its names. Both are
  on-disk values, so a file could be hidden by one field. Such a record holding a name is now listed by itself,
  flagged (`unmerged_extension` in its NTFS details) and counted as damage.

### ZFS: two damaged values refused as such (2026-12-17)
- **Fixed:** a ZFS dnode with an indirect block shift of 1 to 6 (which holds no block pointer) raised a Python
  error deep in the block walk, and an extended attribute whose object could not be read raised a TypeError. Both
  are now refused as damaged ZFS structures. The engineering review's D-513 (a low).

### check-volume on FAT32: chains read from the active FAT; the root capped (2026-12-17)
- **Fixed:** with FAT32 mirroring turned off, only the FAT the boot sector names as active is kept current, but
  `check-volume` read every file's chain from FAT 1, so its chain findings came from a stale table. It reads the
  active one, as cdexp's reader does, and says which.
- **Fixed:** the FAT32 root directory is capped at the size FAT allows one directory, as the others are, and a
  longer chain is reported. The engineering review's D-512 (a low).

### UDF: the next-unique-ID check compares real IDs; a recovered version reads past a gap (2026-12-17)
- **Fixed:** `check-volume` on UDF compared the integrity descriptor's next unique ID with the number of entries,
  not the files' own unique IDs, so its "inconsistent" finding almost never appeared. It compares the IDs now.
- **Fixed:** `udf-history` stopped a recovered file version at its first extent with no recorded data. That extent
  reads as zeros, as UDF does, and the rest follows. The engineering review's D-511 (a low).

### APFS: an extended attribute whose name is not UTF-8 no longer ends a folder's listing (2026-12-17)
- **Fixed:** on an APFS volume, a folder holding an extended attribute whose name was not valid UTF-8 stopped the
  listing (the firmlink check read every attribute's name outside the per-entry error handling). The name's odd
  bytes are kept and shown escaped. The engineering review's D-507 (a low).
- **Fixed** (the same day, from its commit security review): such a name escaped to the same text as an attribute
  named with that escape (`\uDCFF`), and one of the two was not listed. A backslash is escaped first, so they differ.

### CramFS: a size short of the superblock's offset is wrong, not read to the end (2026-12-17)
- **Fixed:** a CramFS superblock 512 bytes in whose image size was less than 512 made the checksum read the whole
  rest of the volume before saying "wrong". It says so with nothing read. The engineering review's D-506 (a low).

### FAT: the long name of a file whose short name starts with byte 0xE5 is kept (2026-12-17)
- **Fixed:** a FAT short name whose first character is byte 0xE5 (σ in code page 437, common in Greek names) is
  stored as 0x05. Its long name was checked against the shown 0xE5, not the stored bytes as Windows and Linux do, so
  inside a deleted folder such a file lost its long name. The engineering review's D-505 (a low); exFAT's
  end-of-chain value is unchanged, as the review agreed.

### BitLocker (used-space-only encryption): damaged values refused as such (2026-12-17)
- **Fixed:** cdexp's correction to dissect.fve's encrypt-on-write reader took a sector before the first bitmap's
  region as in the last bitmap, divided by zero on 0 sectors per chunk, and failed with an IndexError on a bitmap
  shorter than it said. Each is now an error naming a damaged volume. The patch is also applied under a lock. The
  engineering review's D-503 (a low).

### Shadow copies: a removed file found past a sequence-number wrap (2026-12-17)
- **Fixed:** the note that Windows removed a file from a shadow copy as it made it compared the two MFT sequence
  numbers as N and N+1, missing NTFS's wrap from 65535 to 1. The volume it is a copy of is also opened once a
  session, not once a note. The engineering review's D-445 (a low).

### Photo GPS time: a fraction just short of a second no longer gives a second early (2026-12-17)
- **Fixed:** a photo's GPS time with seconds such as 59.9999 was given as 59.000, a second early. The seconds are
  rounded to milliseconds as a whole (31.000 for 30.9996); at the end of a minute they stay in it (59.999), as
  carrying on could change the hour and the date. The engineering review's D-442 (a low).

### webapps: a web root of / finds its applications (2026-12-17)
- **Fixed:** a web server configured with its document root at `/` (unusual, but valid) had none of its
  applications found by `webapps`. The engineering review's D-441 (a low).

### Video metadata: a QuickTime meta box that lists its items first is read (2026-12-17)
- **Fixed:** a QuickTime video whose metadata box began with its item list (not the handler box, as the format
  asks) was read 4 bytes off, its make, model and other items lost. The engineering review's D-439 (a low).

### PowerPoint text: a slide after a damaged master is not called the master's (2026-12-17)
- **Fixed:** in an old PowerPoint file (`.ppt`), a record inside a slide master that claimed to be larger than the
  master made every later slide's text be given as master placeholder text. A record now ends with the master that
  holds it at the latest. The engineering review's D-438 (a low).

### winsearch: a Windows.db whose first record has no WorkId is read (2026-12-17)
- **Fixed:** a Windows 11 search index (`Windows.db`) whose first property record had no WorkId (damaged or crafted)
  stopped `winsearch` reading the whole file. That record is listed as an item with no document id, and the rest
  are read. The engineering review's D-437 (a low).

### browser-history: a WebCache container's local time given in UTC (2026-12-17)
- **Fixed:** Internet Explorer and Edge Legacy history from `WebCacheV01.dat` keeps each daily and weekly
  container's modified time on the machine's local clock. `browser-history` was meant to add its UTC by the zone of
  record (or say none is known), but never did for that file. It does now. The engineering review's D-435 (a low).

### OLE compound files: part of a large stream read from where it is (2026-12-17)
- **Fixed:** reading only the start of a stream of 4,096 bytes or more from an OLE compound file (old Office
  documents, Sticky Notes) looked for it in the mini stream, and a partial read of any regular stream was refused as
  "a broken sector chain". Every caller today reads such streams whole, so no output changes. The engineering
  review's D-434 (a low).

### ds-store --under ignores case where the volume does; a Mac lease's router named by its maker (2026-12-17)
- **Fixed:** `ds-store --under /users` found nothing under `/Users` on a Mac volume, which compares names without
  case. It compares as the volume does now.
- **Fixed:** a macOS DHCP lease's router address was not described by its maker, as other MAC addresses are. The
  last two parts of the engineering review's D-433 (a low).

### packages: an apt history line too long to read is said (2026-12-17)
- **Fixed:** an apt history line longer than 64 KiB (an install of very many packages at once) was skipped without a
  word, the packages it named missing from `packages`. It is a row of its own now ("not read"), with its command line
  and why. A third part of the engineering review's D-433 (a low).

### packages: a deleted dpkg status is not taken for what is installed now; the summary past the row limit (2026-12-17)
- **Fixed:** where only a deleted `/var/lib/dpkg/status` was on the volume, `packages` read it and listed its
  packages as "installed now". A live one is preferred; a deleted one alone is read as what it is ("installed when
  this deleted status was written", with a note) and not used to say what is installed now.
- **Fixed:** a listing that reached its row limit gave no summary (file and row counts). It does now. Two parts of
  the engineering review's D-433 (a low).

### spotlight: a used date given as one value does not stop it (2026-12-17)
- **Fixed:** `spotlight` stopped with an error on a store whose "used dates" were given as one date, not a list (a
  store can mark the property either way). One date or a list is read now, as the download date already was. The
  engineering review's D-432 (a low).

### carve in the GUI: a failed or cancelled carve still says a staging copy was left (2026-12-17)
- **Fixed:** when a carve run from the GUI failed or was cancelled and its staging folder (which may hold a copy of
  the input) could not be wholly removed, the warning was replaced by the job's final error, so the job ended saying
  nothing of the copy left. The error now carries the warning, and a cancelled job's message keeps it. Codex's carve
  staging review of 2026-12-17.

### check-times --history: a journal with no times in it does not stop it (2026-12-17)
- **Fixed:** an NTFS change journal whose every record had a zero time (wiped, or crafted) stopped
  `check-times --history` with an error. Its copy has no time then, and the journal's line says its records have
  none. The engineering review's D-431 (a low).

### carve on Windows: a staging folder on FAT or exFAT is said so; a refused carve leaves no output folder (2026-12-17)
- **Fixed (Windows):** a staging folder on an exFAT or FAT volume was refused as "owned by another account", as such
  a volume reports every file's owner as Everyone. It is refused as a volume without access lists, which is why.
- **Fixed:** a carve refused for its staging folder still made its (empty) output folder. The output folder is made
  only once the carve can go ahead. Both from the Windows x64 session's run, 2026-12-17.

### persistence (macOS): a cron or at file linked with ../ is followed (2026-12-17)
- **Fixed:** on a Mac image, a `cron.allow`, `cron.deny`, `at.allow` or `at.deny` that is a relative link climbing
  folders (`../../etc/cron.allow`) was said to lead off the volume, and its users were not read. The link is now
  followed, a folder at a time as macOS itself follows it (so a linked folder on the way is taken where it
  leads, and a missing folder on the way ends it), as are `/etc/localtime` and Linux release files that are links;
  a deleted entry is not followed. The engineering review's D-430 (a low).

### carve: a manifest row that cannot be written leaves no file without it (2026-12-17)
- **Fixed:** a carved file's manifest row was written after the copy's clean-up ended, so if writing it failed (a
  full disk, say), the file stayed in the output folder without a whole row. It is removed now, and the error says
  the manifest's last line may be that row cut short, and that the rows before it, and their files, are whole.
  Codex's carve staging review of 2026-12-17, gap 2.

### carve: the staging folder's whole path is checked, not only the folder (2026-12-17)
- **Fixed:** the staging folder was checked private, but another account controlling a folder above it (owning it,
  or allowed to rename or delete in it) could replace it after the check. Its real path is now checked from the file
  system's root down, without following links, as the MCP server checks its export folders: every folder above must
  be yours or the system's and closed to others' changes (a shared, sticky folder such as /tmp aside), and the carve
  is refused otherwise. Codex's carve staging review of 2026-12-17, gap 1.

### Linux system: a release file that is a link is followed (2026-12-17)
- **Fixed:** `system` on a Fedora, CentOS or Rocky image gave no Red Hat release line, as `/etc/redhat-release` is a
  link there (to `fedora-release` and the like); and `/etc/os-release` as a link was taken to mean
  `/usr/lib/os-release` whatever it named. Links are now followed within the image. The engineering review's D-429
  (a low).

### carve: the staging folder is checked private before anything is put in it (2026-12-16)
- **Fixed:** `carve` keeps a copy of its input and the files it recovers in a staging folder under the cache. An
  existing staging folder was used as it was, so on a cache other accounts can read, they could reach both. The
  folder and each job's own are now checked private first (on macOS and Linux owned by you with no access for
  others, set so where it is yours, and no access control list beyond the mode; on Windows owned by you or
  Administrators, with the private access list, and no link or junction), and the carve is refused where they cannot
  be. Codex's staging review of 2026-12-16, gap 1.

### carve: a failed copy leaves nothing behind; a staging folder left behind is said (2026-12-16)
- **Fixed:** a carved file whose copy into the output folder failed its hash check was left there with no row in the
  manifest. It is removed now, so every file in the output folder has its row.
- **Fixed:** when the private staging folder (which holds a copy of the carve's input) could not be wholly removed
  at the end, nothing said so. It is said now, with what was left. Codex's staging review of 2026-12-16, gaps 2 and 3.

### Linux network: older NetworkManager files give their MAC address and Wi-Fi name (2026-12-16)
- **Fixed:** a NetworkManager connection file written by an older version, with sections named `[802-3-ethernet]`
  or `[802-11-wireless]`, gave no MAC address and no Wi-Fi network name in `network`. Those section names are read
  as the newer ones. A Wi-Fi key is still never shown. The engineering review's D-428 (a low).

### persistence: setuid files are looked for only where modes are POSIX ones (2026-12-16)
- **Fixed:** `persistence` on a Windows (NTFS) volume holding a Linux tree at its root listed compressed and
  reparse-point files as setuid or setgid programs, reading Windows attributes as Unix modes. It looks for them only
  on file systems that keep Unix modes, and says when it does not. The engineering review's D-426 (a low).

### google-drive: a folder named with --path is read; a crafted name does not stop it (2026-12-16)
- **Fixed:** `google-drive --path FOLDER` read only files laid out as in a user's AppData, so an account folder
  copied elsewhere and named with `--path` was skipped without a word. Its own folder is taken as the account folder
  now. The engineering review's D-425 (a low).

### macOS accounts: an impossible policy time no longer blanks the account list (2026-12-16)
- **Fixed:** a macOS account record whose password-policy time was infinite (`accountPolicyData`) made the whole
  account listing (`system`, `accounts` on a Mac image) come out as one error row. Such a time is now no time, and
  the accounts are listed. The engineering review's D-422 (a low).

### srum: a damaged table no longer ends the others (2026-12-16)
- **Fixed:** in `srum`, a SRUDB.dat table whose rows could not be read past some point stopped the whole command,
  and every table after it went unread. That table's rows now stop there, said in the notes, and the next table is
  read. The engineering review's D-416 (a low).

### Sticky Notes: a deleted note is not dropped for sharing a live note's header (2026-12-16)
- **Fixed:** `sticky-notes` left out a deleted note found in free space when its first 256 bytes matched a live
  note's. Its formatting header (fonts and colours) can run that far before any text, so a different deleted note
  could be dropped. Only an exact copy of a live note is left out now. The engineering review's D-410 (a low).

### Linux logins: a link-local IPv6 address is not shown as a reserved IPv4 one (2026-12-16)
- **Fixed:** in Linux login records (`logins`: wtmp, btmp, utmp), an IPv6 address whose last 12 bytes are zero, such
  as `fe80::`, was shown as an IPv4 address (`254.128.0.0`), as the record's layout keeps IPv4 the same way. One in
  the reserved IPv4 range (240.0.0.0 and up), which no host has, is shown as IPv6 now. The engineering review's D-408
  (a low); an IPv6 address below that range with zero low bits stays ambiguous, as in `last` itself.

### Biome (iOS/macOS usage records): text with a line break is shown as text (2026-12-16)
- **Fixed:** a text field holding a tab or a line break in an Apple Biome record was shown as hex. Such text is read
  as text now; a nested record is still read as one. The engineering review's D-407 (a low).

### AWS: every error AWS answers is said as one, not a traceback (2026-12-16)
- **Fixed:** an AWS error of a specific kind (access denied on an EBS snapshot, an expired session token, a snapshot
  not found) stopped the command with a Python traceback, where the general kind was already said plainly. Every
  error from AWS's library is now said as an AWS error. The engineering review's D-316 (a low).

### Azure page blobs: overlapping written ranges cannot hide written pages (2026-12-16)
- **Fixed:** cdexp skips fetching the parts of an Azure page blob that were never written, going by the blob's list
  of written ranges. That list was only sorted, so a range inside another (which Azure does not send, but another
  server could) made written pages after it read as zeros. Overlapping ranges are joined first. The engineering
  review's D-315 (a low).

### collect: the NTFS change journal is held to --max-size and counted (2026-12-16)
- **Fixed:** `collect` took the NTFS change journal (`$UsnJrnl:$J`) and other system files' streams for 0 bytes, as
  the index does not list their sizes: `--max-size` never skipped them, and the total collected left them out. Their
  size is now read from the volume. The engineering review's D-314 (a low).

### Placement: a malformed saved EBS source no longer breaks the disk list (2026-12-16)
- **Fixed:** one saved `ebs://` source that is not an EBS snapshot stopped every command listing all disks (the GUI's
  list, `cdexp list`) with an error. It is shown as unplaced, as a malformed Google Cloud one already was. And
  `cdexp place --locate` on an AWS or Google Cloud disk now says that locating is for Azure disks, where it failed
  with an internal error. The engineering review's D-313 (a low).

### Export: a long folder renamed beside a file still fits; a dangling link takes another name (2026-12-16)
- **Fixed:** a folder written as `NAME (dir)` because a file already had its name was not cut to the longest name a
  file system takes, so with a long name its files failed to export. It is cut as every other output name is.
- **Fixed:** a broken link where an exported file would go was taken for a free name, and the copy then failed
  instead of taking the next name. The engineering review's D-312 (a low).

### Secrets and the disk list: a planted link in a temporary file is not followed (2026-12-16)
- **Fixed:** saving a SAS URL (`azure open`) or the saved-disk list wrote through a temporary file that was opened
  even when a link had been put in its place, writing the secret to wherever the link pointed. The temporary file is
  now made fresh: anything there is removed and the file created exclusively, never through a link. Planting such a
  link needed write access to cdexp's private configuration folder. The engineering review's D-309 (a low).

### Timestamps: a service's answer is read no further than its limit (2026-12-16)
- **Fixed:** asking a timestamp service (`seal --timestamp`) read its whole answer before checking it against the
  64 KiB a timestamp can be, so a service could send any amount. The answer is read no further than that. The
  engineering review's D-307 (a low); its proxy and redirect points are the HTTP library's defaults for the examiner's
  own settings, left as they are.

### Google Cloud reader: a refused request ends its connection (2026-12-16)
- **Fixed:** the reader VM's server refused a write request (POST, PUT, ...) without reading its body, and the body
  was then read as the next request on the same connection. Every request still had to be signed, fresh and from
  Google's proxy range, so nothing was gained; the connection now closes after a refusal. The engineering review's
  D-306 (a low).

### GUI API: the change-journal analysis takes its built-in rules only (2026-12-16)
- **Fixed:** the GUI's API let a caller give the change-journal analysis a rules file by its path on the examiner's
  computer, which cdexp then opened. The API takes the built-in rules ("default") only, as it already does for hash
  sets and YARA; `cdexp journal --rules FILE` is unchanged. The engineering review's D-305 (a low).

### yara: a rule file named twice is loaded once (2026-12-16)
- **Fixed:** `cdexp yara` given a folder and a rule file in it (`rules rules/a.yar`) loaded that file twice, and
  YARA-X refused its rules as duplicates. Each file is loaded once, and a rule file's size is checked before it is
  read. The engineering review's D-215 (a low).

### validate: a test pytest cannot find is not mistaken for another of a longer name (2026-12-16)
- **Fixed:** `cdexp validate` matched the tests pytest reported it could not find by part of their name, so
  `test_x_2` missing also marked `test_x` as not run. Names are matched whole. The engineering review's D-214 (a low).

### Case record: a line's number and link are read exactly as cdexp writes them (2026-12-16)
- **Fixed:** `case verify` (and the next line written) took a line numbered `true`, `1.0` or `"1"` for line 1, and did
  not check that a line's link to the one before is a SHA-256 hash. The chain itself was always checked, so no line
  could be changed unseen; such a line is now said not to be a record line. The engineering review's D-212 (a low).

### Case report on Windows: a manifest on a long path is read, not only hashed (2026-12-16)
- **Fixed (Windows):** checking a case's exports, an export manifest whose path is longer than 260 characters was
  hashed and then failed to read, so its copies were not checked. It is read the same way it is hashed. The
  engineering review's D-211 (a low).

### Release checks: a post-quantum signers file listing another signer first is read right (2026-12-16)
- **Fixed:** a `pq-signers.json` that listed another principal's ML-DSA-87 key before the release key paired each
  key with the wrong fingerprint, and a good file was refused. It never let a bad one through. The engineering
  review's D-209 (a low).

### Case report on Windows: an export row naming a drive or stream is not taken for its copy (2026-12-16)
- **Fixed (Windows):** checking a case's exports, a manifest row whose name held a colon past its first two
  characters (`C:evil.txt`, `sub/C:evil.txt`) was looked up as a drive-relative path or a stream outside the export
  folder. Such a row is now said to have no copy there, as exports refuse to write one. The engineering review's
  D-210 (a low).

### ZFS zstd blocks on Python 3.14 without the zstandard package (2026-12-16)
- **Fixed:** a ZFS block compressed with zstd needed the `zstandard` package even on Python 3.14, whose own
  `compression.zstd` every other zstd reader in cdexp already uses, and `cdexp doctor` says the package is not needed
  there. Without it the read stopped with an internal error. Python 3.14's decoder now reads OpenZFS's frames; before
  3.14, a missing package is said plainly. A missing boto3 for AWS is also said as the rest of AWS support says it.
  The engineering review's D-703.

### Export on Windows: the free-space guard works for every export (2026-12-16)
- **Fixed (Windows):** a copy out of an image stops before it would leave the destination nearly full, so a file
  that expands far past its size (a decompression bomb) cannot fill the disk. On Windows that check was silently off
  for every export through the GUI, the MCP server and carving: their files are opened in a way that gave no path to
  ask about. The path is now asked of the open file itself. The engineering review's D-603.

### diff: thousands of removed and added files compared in seconds (2026-12-16)
- **Fixed:** looking for moved files, `diff` compared every removed file with every added file, so a diff of many
  changes (8,000 each way) all but hung. Added files are grouped by size first. The engineering review's D-602.

### Disks: a SMART set's segments found; HFS+ prefetch bounded; an APFS snapshot unlocks as its volume (2026-12-16)
- **Fixed:** a multi-segment SMART image (`X.s01`, `X.s02`, ...) opened from its first segment did not find the
  others.
- **Fixed:** opening an HFS+ volume on a cloud disk prefetched every extent its header names, with no limit, so a
  crafted header could make cdexp fetch terabytes. It stops at 256 MiB, as the APFS and UFS prefetches do; the rest
  is read as needed.
- **Fixed:** an APFS snapshot (`LABEL@snapN`) of an encrypted volume unlocked with one of several passwords tried did
  not open, while the volume itself did. The engineering review's D-526.

### RAR: a crafted archive is said damaged, not an internal error (2026-12-16)
- **Fixed:** a RAR 4 member whose RGB filter claimed a stride under 3, and any compressed data that made cdexp's own
  decoder read past its end, stopped the extraction with an internal error. The stride is refused as unrar refuses
  it, and such data is said to be damaged ("cannot decompress: damaged compressed data"), after which bsdtar and
  7-Zip are tried as for any other. The engineering review's D-524.

### Archives through bsdtar, 7-Zip and unrar: fed whole; a 7z on Windows; a name they cannot be given said (2026-12-16)
- **Fixed:** while cdexp fed an archive to bsdtar, it checked the archive's size on the same open file every quarter
  second, which could make the feed stop early: bsdtar got a cut-short archive and the member failed to extract.
  The size is taken once, before feeding.
- **Fixed (Windows):** a member of a 7z archive was handed to bsdtar through a temporary copy still held open, which
  Windows refuses; the copy is closed first and removed after.
- **Fixed:** a member whose name holds `*`, `?` or `@`, or starts with `-`, was refused by 7-Zip and unrar as "not
  installed", ending in advice to install a tool that is there. It now says why. The engineering review's D-517.

### ReFS history: live folder pages are no longer reported as old copies (2026-12-16)
- **Fixed:** `index-slack --old-pages` (and the GUI's ReFS history) treated only the first page of each folder's
  table as current, so in a folder large enough for more than one page every current page was scanned as an old
  copy, and its current names were reported as "stale copy" hits from old pages: about 70% of the old pages on the
  test volumes. Every page of a current table is now recognised. The engineering review's D-510.

### check-disk (ReFS): unused page slots are not counted; a crafted 1.x allocator row is skipped (2026-12-16)
- **Fixed:** the ReFS 3.x allocation check counted every page reference's four cluster slots as in use, where a page
  is read from only as many as its size needs. On a volume of 64 KiB clusters the unused ones (0 or all ones) were
  counted as referenced, or ended the check with an error. A ReFS 1.x allocator row claiming a bitmap larger than its
  own size had another part of the row read as its bitmap; it is skipped now. The engineering review's D-509.

### Index: a crafted file number or size no longer stops the index; each folder walked once (2026-12-16)
- **Fixed:** an entry whose file number or size was 2^63 or more (a crafted ReFS volume can hold such a file number)
  stopped the whole index build with an error. A file number that large is kept exactly; a size that large, which no
  file has, is kept as the largest size the index holds, so every size limit refuses it, and the build warns how many
  there were.
- **Fixed:** a folder present twice at one path, once live and once deleted, had every file in it listed twice by
  the commands that walk the index. A path holding an unpaired surrogate is answered "not found" by every lookup.
  The engineering review's D-502.

### Storage Spaces and dynamic disks: a damaged configuration is said, not an error (2026-12-16)
- **Fixed:** a Storage Spaces pool disk whose configuration copy was cut short, or held a record whose parts disagreed
  about their count, and a Windows dynamic disk (LDM) whose database record's pieces disagreed the same way, stopped
  `disk-info` and the opening of the disk with an internal error. The cut-short copy is now said damaged, and a record
  whose pieces disagree is left out as one with a piece missing already was. The engineering review's D-501.

### Export: a copy of many folders no longer runs out of open files; long output paths on Windows (2026-12-16)
- **Fixed:** an export kept every folder it wrote into open until it ended, so a copy of more folders than the
  system's open-file limit (256 by default on macOS) failed part way. At most 64 are held open now; one closed is
  opened again the same safe way, from the output folder down, never through a link.
- **Fixed (Windows):** an output folder whose path is longer than 260 characters could not be opened for an export.
  The engineering review's D-311.

### Time zone: a relative /etc/localtime link read; a time past any clock no longer ends an analysis (2026-12-16)
- **Fixed:** systemd writes `/etc/localtime` as a relative link (`../usr/share/zoneinfo/Europe/Paris`), and its zone
  rule was never read: the report said the link's target was not on the volume. The link is resolved first now. The
  zone's name was right before too.
- **Fixed:** a crafted time near the end of year 9999, read on a clock west of UTC, made `browser-history` and the
  other analyses that convert wall-clock times stop with an error. Its UTC is now said unknown. The engineering
  review's D-207.

### A Windows path typed in another case finds names with accents (2026-12-16)
- **Fixed:** on NTFS and FAT, a path typed in another case than the volume holds was found for plain English
  letters only: `/CAFÉ.TXT` answered "not found" for `Café.txt`. Names are now compared upper-cased one letter to
  one, as NTFS itself does (so `ß` is not taken for `SS`). The engineering review's D-1005.

### Hash sets and timeline: BLOB hashes matched, a comment before a header, pre-1970 fractions (2026-12-16)
- **Fixed:** a SQLite hash set that keeps its hashes as BLOBs loaded without error and then matched nothing, so a
  known-bad set of that kind silently flagged no file; `hashsets import` of it into Postgres dropped every hash. Both
  now read them.
- **Fixed:** a comment or blank line before a CSV hash set's header made the header read as data, and the set failed
  to load.
- **Fixed:** `timeline --fractions` wrote a time half a second before 1970 as `-1.5` instead of `-0.5`: every
  pre-1970 time with a fraction was a second off. The engineering review's D-1002.

### GUI: a cloud open never takes the name of a disk open without saving (2026-12-16)
- **Fixed:** the Azure, AWS and Google Cloud opens refused only a saved disk's name. A disk open without saving
  (transient) under the same name is read first, so the snapshot just opened was never read: every view of that name
  showed the other image, under the name the examiner chose for the snapshot. It is refused now, as adding a disk
  refuses it; and while a cloud open is saving a name, neither a disk open without saving nor another cloud open can
  take it. The engineering review's D-809.

### GUI and MCP: an encrypted image opened inside another or held in memory can be unlocked (2026-12-16)
- **Fixed:** an encrypted image (an Apple disk image, qcow2, AFF4 or AD1) opened from inside a saved disk
  (open-inner, as the MCP server does) or added as a disk held in memory was closed as soon as it answered "locked",
  so its unlock answered "no such disk": it could never be opened. It now stays open, locked, under the name the
  answer gives, until it is unlocked or removed. The engineering review's D-808.

### GUI: a registry key read from a disk re-pointed at another image comes from the new image (2026-12-16)
- **Fixed:** the GUI kept the last few registry hives it parsed, keyed by disk name, volume, path and file id. A disk
  name re-pointed at another image (removed and added again, a saved URL replaced, a transient name reused) whose
  hive sat at the same path and id got the old image's registry data: wrong evidence. A cached hive is now used only
  for the same opened disk it was read from. Its cache is also guarded against two volumes reading at once, which
  could answer an error. The engineering review's D-807.

### GUI: an opened Azure page blob no longer blanks the app (2026-12-16)
- **Fixed:** a page blob opened with `azure open` is saved with no snapshot, and the Azure panel read its snapshot's
  name for every opened disk: the error unmounted the whole GUI, leaving a blank page. The row now names the snapshot
  or the blob (`ACCOUNT/CONTAINER/BLOB`). The Azure, AWS and Google Cloud panels each now sit in an error boundary,
  so a fault in one shows in its place rather than taking the app down. The engineering review's D-804.

### check-image (AFF4): each image-level block-map hash in its own algorithm (2026-12-16)
- **Fixed:** an AFF4 image's block-map hashes were checked whatever their algorithm: one cdexp does not compute ended
  the whole check with an error, and a second one in another algorithm was compared with a hash made in the first's,
  giving a false "DIFFERS" that marked a good image unverified. Each is now made in its own algorithm, with a verdict
  of its own, and one cdexp does not compute is said not checked. SHA-384 is now computed too. The engineering
  review's D-721.

### check-times: --also SOURCE[:VOLUME] split where the source ends (2026-12-16)
- **Fixed:** an `--also` item was split at its last colon, so a Windows path (`C:\img.vhd`), a saved name with a colon
  in it, or a volume label with one (`apfs:0`) was cut in the wrong place and refused. The longest part that names a
  source (a saved name or a path that exists) is now the disk, and the rest its volume. The engineering review's
  D-718.

### ext-deleted: an earlier file's orphan-list link is not a deletion time (2026-12-16)
- **Fixed:** for an earlier file of an inode number, found in the journal's copies, an inode on the orphan list (whose
  deletion-time field holds the next orphan's number) was read as deleted a few seconds after 1970, and its likely
  name was lost. As for the inode's last file, such a value is now no time. The engineering review's D-717.

### xfs-deleted: a sparse deleted file's blocks hashed at their own offsets (2026-12-16)
- **Fixed:** `blocks_sha256` and `file_type` read a deleted file's extents joined end to end, over the count of its
  blocks, so in a sparse file, or one whose extents start past block 0, an extent was cut off or moved and the hash
  was of other bytes than the file's. The bytes are read by file offset now, holes and unwritten extents as zeros,
  up to the file's last block, which `size_up_to` now gives. The engineering review's D-714.

### grep: -i is the regexes' alone; a match's context is whole across pieces (2026-12-16)
- **Fixed:** with `-i`, the whole combined pattern ignored case, so a `--hex` pattern matched bytes in either case
  (`41` found `61`); case is now ignored within each regex only. A match near the end of a piece of a file had its
  after-context, or its before-context, cut short; both are now whole however the file is read. The engineering
  review's D-712.

### reg: a hive's transaction logs are its own (2026-12-16)
- **Fixed:** `reg` found a hive's `.LOG`, `.LOG1` and `.LOG2` by path, preferring the live files, so a deleted hive
  named by `@REF` that shares a path with a live one had the live hive's logs replayed onto it, and an old-format log's
  pages are applied with no sequence check. Logs are now taken only in the hive's own state (deleted or live); where
  two match, none is replayed and a note says so; and the logs read are named in the output (`replay.logs`). The GUI's
  registry view and the time zone reader take logs the same way, and a log over the size read is named, not dropped
  silently. The engineering review's D-711.

### cat: --tail of an NTFS attribute is its own end (2026-12-16)
- **Fixed:** `cat --tail N` on an NTFS attribute (a directory's `::$DATA`, `$EA`, `$I30`, ...) counted back from the
  file's size rather than the attribute's, so for a directory it gave the attribute's first bytes as its last.
  `/dir::$data`, in lower case, was also answered as a directory. The engineering review's D-708.

### unlock: an encrypted qcow2, AFF4 or AD1 inside another source (2026-12-16)
- **Fixed:** `unlock -v image` could not save the password of an encrypted qcow2, AFF4 or AD1 reached through another
  source (an `inner:` image in an archive, say): it stopped with the image's "locked" error before asking for any
  password. The same password prompt now runs for them. The engineering review's D-707.

### carve: PhotoRec's output read with plain line ends on Windows (2026-12-16)
- **Fixed:** the end of PhotoRec's output, shown when it fails, kept Windows' CRLF line ends. They are made plain.
  Found by the Windows x64 session's run of the carve tests.

### carve: PhotoRec in a private staging folder; free space known and watched (2026-12-16)
- **Changed:** PhotoRec now works in a private staging folder cdexp makes in its cache, never in the output folder:
  the input copy, PhotoRec's log and what it carves stay there, each carved file is hashed and then copied into the
  output folder (through the held folder when one is held) and checked against that hash, and the staging folder is
  removed. A carve needs its free space known and room for the copy and 1 GiB before anything is written, and
  PhotoRec is stopped (the carve said incomplete, nothing copied out) if less than 1 GiB is left while it runs. From
  Codex's review of carving (C1, C4): the custody the owner chose.

### Windows: folders made for exported and extracted files are private (2026-12-16)
- **Changed:** the folders cdexp makes under an output folder (export, collect, check-volume, check-disk, carve,
  udf-history, dedup, ReFS index slack and the cluster extractions), named after the evidence's own paths, inherited
  the output folder's access list on Windows, so under a folder other users could list, those users could read the
  evidence's file and folder names, though not the files. Each folder cdexp makes is now private (mode 0700, and on
  Windows the private access list); a folder there already is left as it is. A new `cdexp-manifest.csv` is made private
  too, not by the folder's list. The owner's choice, after the Windows
  x64 session's check of D-301.

### unlock: password files and standard input as Windows shells write them (2026-12-16)
- **Fixed:** `--password-file` was read as strict UTF-8, so a file Windows PowerShell 5.1's `Out-File` wrote (UTF-16)
  failed with a traceback and one written with `-Encoding utf8` put an invisible byte order mark before the password;
  `--password-stdin` was decoded with the Windows ANSI code page, so a non-ASCII passphrase was garbled. Both are now
  read as bytes: a UTF-8 or UTF-16 byte order mark is honoured, UTF-8 is taken otherwise, and anything else is a plain
  message saying how to save it. This covers archives, encrypted images and APFS too. Found by the Windows x64
  session's checks of D-310.

### carve: a cancel stops PhotoRec; its output capped; refusals before the folder is held (2026-12-16)
- **Fixed:** a carve could not be cancelled while PhotoRec ran, and a cancelled job could finish as done. PhotoRec is
  now polled, and stopped and reaped on a cancel; only the last 64 KiB of its output is kept. Through the GUI API a
  disk-level `free_only` carve is refused before its output folder is opened, and the folder is closed if the job
  does not start. From Codex's review of carving (C2, C3).

### Windows: dedup's and ReFS index slack's folders and removals by the long path form (2026-12-15)
- **Fixed:** the folders `dedup` and ReFS `index-slack` make for their extractions, and the partial files they remove,
  were still named by plain paths, so they failed past 260 characters on Windows; they go through the long form now,
  as their files already did. Found by the engineering review's verification of D-301.

### crypto-inventory: an empty quoted TLS value is skipped (2026-12-15)
- **Fixed:** `ssl_conf_command "";` (or Apache's `SSLOpenSSLConfCmd ""`) stopped the file's read with an error since
  the D-216 change. An empty value is now skipped, and the lines after it are read. Found by the engineering review's
  verification of D-216.

### unlock: a BitLocker recovery password or a LUKS passphrase from a file or standard input (2026-12-15)
- **Changed:** `unlock` took a BitLocker recovery password and a LUKS passphrase only as `--recovery-password` and
  `--passphrase`, on the command line, where other users of the machine can read them in the process list, and
  refused `--password-file` and `--password-stdin` for them. Both are taken now (the first line); the argument forms
  still work, with a warning. The engineering review's D-310.

### Windows: extracted files private; the GUI's collect holds its folder (2026-12-15)
- **Fixed:** the files `check-volume --extract-bad/--extract-slack`, the unowned-cluster extraction, `udf-history`,
  `dedup` and ReFS `index-slack` extract (and their manifests) were opened as plain files, so on Windows they were
  made without cdexp's private access list or the long path form; they go through cdexp's private file creation now,
  their folders made by the long form too (macOS and Linux were already private by the umask). The GUI's `collect`,
  an export too, now takes `output_identity` as the export route does: its folder is held open and written relative
  to. The engineering review's D-301.

### crypto-inventory: each TLS cipher directive read by its own syntax (2026-12-15)
- **Fixed:** the first word of a cipher list was dropped wherever the value held a space, so a quoted, spaced list
  (`ssl_ciphers "RC4-SHA DES-CBC3-SHA";`) lost its first suite, often the broken one; Apache's `SSLOpenSSLConfCmd
  CipherString` was not read; and any nginx `ssl_conf_command` but `Groups` was read as suites. `SSLCipherSuite` now
  drops only a protocol word (`SSL`, `TLSv1.3`), the conf commands are read for `CipherString` and `Ciphersuites`,
  and `ssl_ciphers` is read whole. The engineering review's D-216.

### reproduce: a difference past the kept part of multi-byte output is not expected (2026-12-15)
- **Fixed:** `reproduce --compare` keeps 256 KiB of each command's output but judged whether it had cut it by the
  kept text's characters, fewer than that in multi-byte output, so two runs differing only after the cut compared
  equal and the difference was counted as expected. Each run now records whether it cut a stream, and a cut stream's
  difference is never taken as expected. The engineering review's D-213.

### mail: stores numbered; N#IDENTIFIER; mail, news and owner counts (2026-12-15)
- **Changed:** each store read gets a number (per_store's `index`, in a sorted order), and `--message` takes
  `N#IDENTIFIER` beside `STORE#IDENTIFIER` (feature `mail-message-store-index`), so naming one message needs no long store path. The per-store notes name
  "store N", with the numbers and paths given once in a note, rather than repeating each store's whole path (the
  path made up most of a job's message). `summary.kinds` counts mail and news messages and `summary.from_owner` the
  messages from the store's own account (yes, no, unknown). From the MCP server's evaluation round r1216.

### GUI API: carve into a held folder (2026-12-15)
- **Added:** carve takes `output_identity` as export does (feature `carve-output-identity`): the folder must already
  exist and be the object named, checked before any work and again after PhotoRec ends (`409 output_changed`), with
  the manifest appended through the held folder. PhotoRec, an outside program given a path, writes its own files and
  the input copy by path, so the hold is weaker than export's. `types` names are held to PhotoRec's 12 characters.

### GUI API: carve (2026-12-15)
- **Added:** `carve` as an analysis of the disk or of a volume (feature `carve`): PhotoRec over it, the carved files and
  `cdexp-manifest.csv` written to the absolute folder `out` names, with `types` and `free_only` as the CLI's. PhotoRec
  is `CDEXP_PHOTOREC` or the one on the PATH, never named in the request, and `types` takes file type names only.
  fat-orphans and check-disk point at carving, which the API did not offer. From the MCP server's evaluation round
  r1216.

### system: guest_clock says it measures the last session only (2026-12-15)
- **Changed:** `guest_clock` compares a virtual machine's last shutdown with the host's last write of its disk, so a
  small offset there was read as the guest's clock having been right throughout. Its note now says it measures the
  last session only, and points to clock-changes for earlier ones. From the MCP server's evaluation round r1216.

### clock-changes: a verdict per stretch (2026-12-15)
- **Added:** `summary.verdicts`, one line per stretch written on a wrong clock, in a report's words: "times between X
  and Y were written on a clock N s fast (set back by ...): each reads that much later than the real time", with the
  part the clock ran twice; a slow clock's the same way; and a step back no change logged as an inference whose start
  is not known. From the MCP server's evaluation rounds r1215 and r1216.

### --clock-corrected: stretches with no change logged are flagged (2026-12-15)
- **Changed:** `--clock-corrected` (browser-history, timeline, evtx, Prefetch) used only the clock changes Windows
  logged, so a session whose clock was set back with nothing logged (a step back clock-changes infers from a log's
  record order) left its rows with no flag. The stretch such a clock ran twice is now a window of its own: its times
  get a clock_note saying they may be on a clock N s fast, with the time if so, and are never corrected, as when the
  wrong clock began is not known. From the MCP server's evaluation round r1216.

### browser-history: --visits-once (2026-12-15)
- **Added:** `--visits-once` (GUI API `visits_once`, feature `browser-visits-once`) lists each Internet Explorer
  visit once: the copies its daily and weekly MSHist files or containers keep of a visit listed first (`same_as`)
  are left out, and a note says how many. Without it every copy is listed, marked. From the MCP server's evaluation
  round r1216.

### browser-history: a WebCache's copies and host records marked (2026-12-15)
- **Fixed:** a WebCache (Internet Explorer 10 and 11) keeps a visit in its History container and again in its daily
  and weekly MSHist containers, in one file, and each copy was listed as another visit with nothing to say so; and
  its `:Host:` records were counted as visits. The copies now carry `same_as`, naming the History container, as an
  index.dat's copies do, and `:Host:` records are kind `host`. From the MCP server's evaluation round r1216.

### recycle-bin: empty content hashes say why (2026-12-15)
- **Changed:** an item's `contents_type` and `contents_sha256` are worked out only with `--contents-info`, which reads
  each item whole, and without it they were empty with no word why, so they read as unreadable contents. A note now
  counts the items whose contents are on the volume and says how to have them typed and hashed. From the MCP
  server's evaluation round r1216.

### browser-history: a WebCache not shut down cleanly names the logs it was read without (2026-12-15)
- **Changed:** a WebCache database copied while it was open is read without its transaction logs, and the note said
  only that its newest changes may be missing. It now names the `V01*.log` files beside it, their size, and when the
  newest was last written, which is how far the missing changes may reach, and any deleted logs there; or says
  that none are in the index.
  From the MCP server's evaluation round r1216.

### zone of record: a Windows zone says both its offsets (2026-12-15)
- **Changed:** Windows names a zone by its standard time, so "Central Standard Time" is also the name in the months
  it is on daylight time, and readers took it for UTC-06:00 where UTC-05:00 was applied. Wherever cdexp names the
  zone it converted a time with (`zone`, `stat`, text-logs' mIRC note, browser and event times), a Windows zone now
  reads "Central Standard Time (Windows' name for the zone: UTC-06:00, UTC-05:00 in daylight saving time; each time
  takes the offset of its date)". From the MCP server's evaluation round r1216.

### text-logs: a boot from another year no longer dates a log (2026-12-15)
- **Fixed:** the year of a syslog line is anchored on a boot that `wtmp` records, matched by date and time of day.
  On a machine with boots on the same date in two years, the older boot could date a log last written years later
  (mail.log last written in 2019 came out as 2016). The last anchor must now fit the file's last-write time; if it
  does not, the year is counted back from that time and a note says so. From the MCP server's evaluation round
  r1216.

### text-logs: a line with no time of its own is given none (2026-12-15)
- **Changed:** a continuation line (the rest of an entry, or output written while it ran) showed the line before's
  time in its `time` column, which misdated it. Its `time` and `time_local` are now empty, a new `time_after` column
  gives the time it was written after (beside `time_before`), and `time_from` says "none of its own". A time window
  still finds it. From the MCP server's evaluation round r1216.

### APFS: compressed files over 64 KiB kept in their attribute read right everywhere (2026-12-15)
- **Fixed:** the earlier fix for compressed files stored whole in their attribute (a read past the first 64 KiB gave
  the first bytes again) did not apply where Apple's lzfse library is missing, such as Windows on Arm, nor to zlib,
  plain or LZBITMAP files. It now applies on every platform and to every algorithm. Found by the engineering
  review's verification of D-514.

### doc-meta (PDF): each inline font decodes its own text (2026-12-15)
- **Fixed:** a font written inline in a page's or form's resources was cached by Python's id of the dictionary
  holding it. Once that dictionary is freed the id can be reused, and a later page or form would then decode its
  text with the earlier font's character map. Inline fonts are now cached by their content. The engineering
  review's D-405 (not seen to happen in our runs, so the test forces the id reuse).

### doc-meta (PDF): an update that packs a newer Info or catalog wins (2026-12-15)
- **Fixed:** a PDF updated in place, whose update put a newer Info dictionary (or catalog, and so XMP) in an object
  stream, was reported with the older plain values, and the newer ones were not listed at all. Plain and packed
  copies are now taken together in file order: the last is current and the earlier ones are reported as earlier
  revisions. The engineering review's D-404.

### unified-log: one bad record loses only itself; hexadecimal floats as macOS prints them (2026-12-15)
- **Fixed:** a log record with a cut-short UUID ended the rest of its tracev3 file; it is now skipped and noted like
  other damaged records. A truncated shared-cache (dsc) or uuidtext file is read once and remembered as missing,
  rather than re-read for every record that needs it. `%a` and `%A` now print C's hexadecimal float (`0x1.8p+0`, as
  macOS's printf does) rather than Python's ascii() or a decode error. The engineering review's D-427.

### recent (macOS): a nameless list is read; a user's lists are only theirs (2026-12-15)
- **Fixed:** a recent-items list file named only `.sfl4` ended the whole `recent` analysis; it is now read and named
  by its path. A user whose name holds `_` (such as `a_b`) was also given the lists of a user it matched as a
  wildcard (`a1b`); folders are now matched exactly. The engineering review's D-424.

### macOS: biome, quarantine and tcc list a merged view's files once (2026-12-15)
- **Fixed:** a merged macOS view shows the Data volume at its firmlinked folders and again under
  `/System/Volumes/Data`, so `biome`, `quarantine` and `tcc` listed each file twice (each TCC grant, each quarantined
  file, each Biome segment, whose second copy was also given the wrong owner). A copy under `/System/Volumes/Data` is
  now left out when it is provably the same entry as its firmlinked twin (the same inode, with the merged
  view's two tags); two different files at those paths are both kept. The engineering review's D-420.

### forte-agent: a stray header line no longer costs the next newsgroup post its author (2026-12-15)
- **Fixed:** a stray header-like line (such as `Subject:`) just before an article made the reader skip the article's
  first header line, so the post lost its `From:` (or its Message-ID). The line is now read again. The engineering
  review's D-443.

### mail: a deleted Outlook Express message shows only its own text (2026-12-15)
- **Fixed:** in a .dbx folder, a deleted message whose record pointed at a small freed object of another kind was
  shown with the unrelated bytes after it as its recovered text; and a freed copy of its record with no text pointer
  could hide a later copy that had one, losing the body. Only a freed text block is read now, and a copy that points
  at the text wins. The engineering review's D-440.

### quarantine and tcc (macOS): an infinite time no longer loses the data (2026-12-15)
- **Fixed:** an infinite timestamp in a QuarantineEventsV2 database lost every event in it, and one in a TCC database
  ended the whole `tcc` analysis. Such a time is now no time, and the rest is read. The engineering review's D-423.

### persistence (macOS): an app with a space is not reported gone; odd stores are read (2026-12-15)
- **Fixed:** Background Task Management stores percent-encode their file URLs, so `/Applications/My%20App.app` was
  looked up as written and the app reported gone; URLs are now unquoted. A store whose file name holds a non-hex UUID
  ended the whole analysis, and an infinite or NaN date lost its store; both are now read. The engineering review's
  D-421.

### mail: carved PST/OST messages with no times are neither hidden nor merged (2026-12-15)
- **Fixed:** carved messages with the same subject and no times were merged into one row; one with no creation time
  was hidden by any live message of its subject with none either; and a sender address of another property kind
  stopped the conversion. A time now matches only when it is there, timeless messages are kept apart by where they
  were found, and only text addresses are used. The engineering review's D-415.

### Export: a name too long to check no longer stops it on Python 3.11-3.13 (2026-12-15)
- **Fixed:** on Python 3.11-3.13, checking whether a long output name was already taken raised "File name too long"
  where 3.14 answers no; it is now taken as not there (the copy is still created exclusively, never over a file).
  Found by the Linux session's tier 2 of stable-20261215, in the `pythons` step.

### GUI API: a regex that could run without end is refused (2026-12-15)
- **Fixed (security):** `grep`'s `regex` and `unified-log`'s `grep` ran any pattern, and a GUI job cannot be
  cancelled inside one match, so `(a+)+b` could hold a worker. The API now refuses nested repetition, an alternation
  inside a repeat and back-references (the MCP server's check). The CLI still runs the examiner's own pattern, and a
  back-reference there gets a clear error (it never worked: the patterns are joined into one search). The engineering
  review's D-308.

### accounts (Linux): a sudo rule excluding an account is not listed as its (2026-12-15)
- **Fixed:** `ALL, !alice ALL=...` was listed among alice's sudo rules as a plain grant: exclusions were dropped. A
  rule's list is now read as sudo reads it, in order, the last item naming the account deciding, and a rule that
  excludes the account stays in its list marked `excluded` (and "not sure" where an alias decides), never hidden. A uid with a non-ASCII digit no longer
  ends the read of `/etc/passwd`, and `#include ./x` or `../x` is found. The engineering review's D-409.

### clock-changes: wrong_since is a boot before the change in the log's record order (2026-12-15)
- **Fixed:** for a clock set back, `wrong_since` took the last boot (or earlier change) whose time was before the old
  time, wherever it was in the log, so a reboot logged just after the change could be taken for the boot that set the
  clock wrong. Where the change's own log has boots or changes, only those before it in record order count. The
  engineering review's D-402.

### journal: a short record no longer ends the read, and a fragmented $J loses no record (2026-12-15)
- **Fixed:** a version 3 USN record that said it was 60-75 bytes long raised an error that ended the analysis; it is
  skipped. With clusters under 4 KiB and a fragmented `$J`, a record across two cluster runs was lost; adjacent runs
  are now read as one stretch, from its page boundary, in whole 4 KiB pages. The engineering review's D-411.

### pcap: a DNS answer cut short no longer loses the whole capture (2026-12-15)
- **Fixed:** an A or AAAA answer whose address was cut short (a capture's snap length, or damage) raised an error and
  the whole capture file was reported not read. The answers before it are kept. The engineering review's D-406.

### browser-history: a time before 1970 no longer loses an index.dat on Windows (2026-12-15)
- **Fixed:** on Windows, an Internet Explorer `index.dat` with any time between 1601 and 1970 lost all its events:
  Windows refuses such times in `fromtimestamp`, and the None that followed was sliced. Times are now made from the
  epoch by arithmetic on every platform. The engineering review's D-412.

### mail (PST/OST): a Date with no zone no longer takes the examiner's zone (2026-12-15)
- **Fixed:** a transport header's `Date:` with no offset (or `-0000`) was converted to UTC in the examining
  machine's own time zone, so `date_utc` depended on where cdexp ran. It is now left without `date_utc`, the Date as
  written kept, as the mbox reader already did. The engineering review's D-413.

### mail (mbox): a forwarded message is an attachment, never the body (2026-12-15)
- **Fixed:** a message attached as `message/rfc822` (a forwarded `.eml`) was not listed as an attachment, and where
  the outer message had only HTML its inner text became the body. It is now one attachment, its bytes hashed, and the
  body is the outer message's. A message with no `From:` had the sender "None"; it now has none. The engineering
  review's D-414.

### tasks: a path registered twice, and a Tree entry naming another task, are both shown (2026-12-15)
- **Fixed:** a second TaskCache\Tasks key for the same path replaced the first, a Tree entry whose Id named another
  task's GUID was not flagged, and the Tree note hid the "registered but no XML" and "XML not registered" notes: the
  registry tricks (Tarrask) the command exists to show. Each Tasks key now has a row, the mismatch is said, and each
  note stands on its own. The engineering review's D-418.

### APFS/HFS+: an inline-compressed file over 64 KiB reads right past its first block (2026-12-15)
- **Fixed:** a compressed file whose data is inline in its decmpfs attribute read its first bytes again for every
  64 KiB block after the first, and a read of two blocks gave double the length. It is decompressed once and read from
  the offset asked. The engineering review's D-514.

### A composite source's URLs are redacted whole: no signature in manifests or messages (2026-12-15)
- **Fixed (security):** a disk source such as `inner:https://...?sig=...` or `chain:URL+URL` could show part or all
  of its SAS signature: the GUI's export wrote it unredacted into every manifest row (only a source starting with
  `http` was redacted), and the CLI split such sources on `+` before redacting, though a signature holds `+`. Every
  URL in a source now loses its user:password@ and its whole query (to the end of the source or an inner `#`; the
  parts after a signed URL go with it) before any split; error-message scrubbing also takes
  out AWS's and Google's signatures, `access_token`, and a password holding `#`. The engineering review's D-304.

### The case report finds an exported file whose name starts with - = + @ (2026-12-15)
- **Fixed:** the export manifest's formula guard writes such a name with a `'` before it, and the case report looked
  for that name, reporting the intact copy as missing. It now takes the guard's quote off (`ops.uncell`). The
  engineering review's D-205 (cdexp's part; the MCP server's export check has the same, its own to fix).

### seal verify: a crafted seal fails to hold, never crashes (2026-12-15)
- **Fixed:** a seal file shaped otherwise (a list where an object belongs, a subject with no name, a timestamp token
  cut short) raised a traceback; it now fails to hold, naming the failed check. The engineering review's D-203.

### ZFS: encrypted dnode blocks with a spill pointer and several block pointers decrypt (2026-12-15)
- **Fixed:** a dnode's bonus area was 128 or 256 bytes too long when it had a spill block pointer and two or three
  block pointers, so the block's authenticated data was wrong and the block failed its tag. It is now OpenZFS's
  DN_MAX_BONUS_LEN. The engineering review's D-204.

### text-logs --collapse folds real "message repeated" lines (2026-12-15)
- **Fixed:** the folding of "message repeated N times" lines added on 2026-12-14 never fired on real logs: it
  matched the bare forms, while the parser keeps rsyslog's whole `message repeated N times: [MSG]` and adds the line
  before to sysklogd's. Both now fold, checked through the parser. The engineering review's D-436.

### spotlight: a merged Mac view's Data volume items are found (2026-12-15)
- **Fixed:** in a merged macOS view, `spotlight` reported nearly every item of the Data volume's store as `missing`,
  since the view tags Data volume inodes and the store names them bare. Items are now matched by volume and bare
  inode. The engineering review's D-419.

### usb: a GPT USB volume no longer takes another volume's drive letter (2026-12-15)
- **Fixed:** a USB volume on a GPT disk could be given the system disk's `C:`: its letter was matched on disk
  signature, partition offset and device, all unset for GPT volumes. The partition GUID is now compared too, and an
  entry that names none of them matches nothing. The engineering review's D-403.

### SQLite carving keeps a live row whose value runs onto an overflow page (2026-12-15)
- **Fixed:** a live row with a value too long for its page (a long URL) was dropped whole, with no note. The value is
  now cut where the page's part ends, the columns after it are None and named in the record's note, and the row is
  kept. The engineering review's D-401.

### A name that is not UTF-8 no longer fails a whole index build (2026-12-15)
- **Fixed:** on squashfs, QNX and UFS volumes (and any other reader the optical/archive build path lists), one file
  name with a byte that is not UTF-8 made SQLite refuse the row and the whole volume's index build failed. Every
  path, name and link is now escaped where the index stores it (`\uDCFF`), as NTFS and the other walked readers
  already were. The engineering review's D-1004.

### Local CI: the free-space floor is the run's disk's (2026-12-14)
- **Changed:** `tools/ci.py` keeps 30 GiB free on the disk a run writes to (`--runs`), not the checkout's; when they
  differ, the checkout's disk keeps 10 GiB. A run on an external drive could not start while the Mac's own disk was
  under 30 GiB.

### evtx and prefetch take --clock-corrected (2026-12-14)
- **Added:** `--clock-corrected` on `evtx` and `prefetch` (and `clock_corrected` in the API, feature
  `clock-corrected-evtx-prefetch`), as `browser-history` and `timeline` have it: beside a time Windows wrote on a wrong
  clock that a large change later set right, `time_corrected` and `clock_note`; the recorded time is kept, and a
  stretch the clock ran twice is not corrected. The MCP server's round r1215: agents wrote each window's caveat by hand.

### text-logs --collapse folds "message repeated N times" lines (2026-12-14)
- **Changed:** a syslog "message repeated N times" line (rsyslog's, or sysklogd's "last message repeated N times")
  joins the row it repeats under `--collapse`: N is added to `repeated`, and the row's note says how many events it
  stands for. Before, each stayed on a row of its own (the MCP server's round r1215: 216 rows for 1,064 events).
  Feature `text-logs-collapse-repeated`.

### The GUI takes a mail `message` as STORE#IDENTIFIER with a long store path (2026-12-14)
- **Fixed:** the API refused any `message` over 64 characters, so a `STORE#IDENTIFIER` naming its store by a full
  path was refused (the MCP server's round r1215). The identifier keeps its 64-character cap; the store may be a path
  of up to 4,096. Feature `mail-message-store-path`.

### grep says how far it is, and stops on cancel (2026-12-14)
- **Fixed:** `grep` said nothing after its first line and, as a GUI job, ran on after it was cancelled (the MCP
  server's round r1215: about 14 minutes on a Windows 10 volume). It now logs `checked N of M files, B bytes searched`
  at least every 5 seconds, between a large file's pieces too, which is the job's progress and where a cancel stops it.

### forte-agent's note names no answer key (2026-12-14)
- **Fixed:** forte-agent's summary note said its subscribed-group inference agreed "with a published answer for that
  machine", text every agent saw in the Hacking Case (the MCP server's round r1215). Removed; a test keeps output
  strings from naming a dataset's answer.

### CSV files written with `-o` open correctly in Excel (2026-12-14)
- **Changed:** a CSV written to a file with `-o` starts with a UTF-8 byte-order mark: Excel, opening it with a double
  click, read names outside ASCII as the ANSI code page (Windows x64's check). Stdout, pipes, JSON and the export
  manifest (the evidence record) are unchanged; the CLI guide says how to open the manifest in Excel. The owner's
  choice. Also: the guide said the manifest had no formula guard; it has had one since 2026-10-15.

### Tests: names in every script (2026-12-14)
- **Added:** `tests/test_i18n.py`: 36 names (Windows x64's set: accents, right-to-left scripts, CJK with Ext-B,
  Korean and "cafe" in NFC and NFD, combining marks, a bidi override and invisible characters, emoji of every
  construction, names Windows refuses) and a nested emoji folder, in a zip built at test time. Each is listed and found
  as cdexp shows it (controls escaped), reads back its own contents, and exports with them on every platform. The
  owner's goal: forensic work meets every script.

### Archives: a leading letter and colon is a drive only before a separator (2026-12-14)
- **Fixed:** a zip member a Unix tool stored as `a:b.txt` was listed as `/b.txt`, its `a:` taken for a drive letter and
  kept only as a note. A drive is now a letter, a colon and a separator (`C:/x`, or `C:\x` written on Windows); other
  names are listed as stored. Found by Windows x64's Unicode check; the owner's choice.

### `ls`, `tree` and `find` write a file with `-o` (2026-12-14)
- **Added:** `-o FILE` on `ls`, `tree` and `find`, as `timeline` has: the bytes cdexp prints, UTF-8 with LF line
  ends, and `FILE.provenance.json` beside them. On Windows, PowerShell 5.1's `>` and any pipe into a cmdlet in 7.x
  corrupt names outside ASCII (measured by the Windows x64 session), so the CLI guide now says to use `-o` in every
  shell. The owner's choice.

### README leads with the locked install; ci checks what doctor says and tries the unpinned install (2026-12-14)
- **Changed:** README's install gives the locked install first (what every stable build is tested with); the unpinned
  `pip install -e .` follows, said to take untested newest versions.
- **Added:** `tools/ci.py`'s `install` step reads `doctor --format json` (cdexp unable to work, or a required library
  not ok, fails it; missing extras are listed), and also does the unpinned install with the same checks, reported as
  a warning only. From the claims audit (the owner's choices).

### Docs: where cdexp is tested, and the cloud tools' platforms as recorded (2026-12-14)
- **Changed:** README and docs/platforms.md say where cdexp is tested (macOS 27 on Apple silicon, Windows 11 x64 and
  ARM64, Ubuntu 24.04 ARM64) and that Intel Macs, Linux on x86-64, other distributions and Windows 10 are untested.
- **Changed:** `az`, `aws` and `gcloud` were said to work on "all" platforms; the row now says where each has run
  (macOS, Windows 11) and what is only installed or untested (Linux ARM64). From the claims audit.

### Docs: every command example is parsed (2026-12-14)
- **Fixed:** the CLI guide's AFF4 section showed `cdexp volumes`, a command cdexp never had: it is `cdexp info`.
- **Added:** a test parses all 178 runnable command examples in README and the user guide with cdexp's own parser
  (syntax summaries left out); a renamed command or option fails it. Found by the claims audit.

### Install hints name the checkout's extras, not a package index (2026-12-14)
- **Fixed:** 13 error messages, the docs site's optional-readers page and 4 lines of the CLI guide and GUI API told
  users to `pip install "CloudDiskExplorer[EXTRA]"` (or `"cdexp[EXTRA]"`), though cdexp is not published to PyPI:
  the command failed, and would have installed whatever someone later published under that name. They now say
  `pip install -e ".[EXTRA]"` in the checkout. A test keeps any such hint out. Found by the claims audit.

### Local CI: every allowed Python, and the README's install (2026-12-14)
- **Added:** `tools/ci.py run` has two more steps. `pythons` makes a fresh venv from the locks on each Python
  `requires-python` allows (3.11 to 3.14) and runs the black-box tests and `test_cli` there. `install` follows the
  README's locked install with `requirements.lock` alone, then runs `--version`, `doctor` and an image read. A stable
  build needs both on the Mac (docs/stable-builds.md).
- **Changed:** the GitHub workflow's matrix is pyproject's range (3.11 to 3.14, not 3.10, 3.12 and 3.13) and it
  installs from the locks; a test keeps the two the same.

### Python 3.11 works again; 3.15 not yet (2026-12-14)
- **Fixed:** on Python 3.11, which cdexp supports, every command opening an image failed with a `SyntaxError`: two
  f-strings (in `evtx.py` and `vmdk.py`) used a form only 3.12 and later accept. Found by a deploy to a work Mac on
  2026-12-03 and present in every build since, `stable-20261214` included. A test now parses every file with the
  minimum Python, when one is installed.
- **Fixed:** on Python 3.11, values written after options (`cdexp evtx IMG --id 1 /a.evtx /b.evtx`, `cdexp zone IMG
  -v 0 UTC`) were refused as "unrecognized arguments"; only a single PATH was taken. They are now the command's
  positionals on every Python, as on 3.12 and later.
- **Changed:** Python 3.15 is refused at install (`requires-python >=3.11,<3.15`) until dissect.cstruct releases its
  fix for 3.15's `re.Scanner` ([docs/platforms.md](docs/platforms.md#python-and-its-libraries)).

### GUI: multi-disk sources whose paths have spaces (2026-12-14)
- **Fixed:** the GUI refused a `spaces:`, `ldm:`, `md:`, `vg:`, `zpool:`, `chain:`, `parents:` or `optical:` source
  whose member paths had a space (a folder such as `C:\Users\Jo Smith` or a drive named "Agent Backup"), though the
  CLI opened it. A plain space inside a path is allowed; a tab, a line break, or a path beginning or ending with a
  space is still refused. Found when the suite ran from such a drive.

### ls on ext: deleted names sharing an inode no longer read its last holder's file (2026-12-14)
- A deleted name of a folder's directory blocks that shares its inode number with other such names has no `ref`:
  opened by it, every such name read the inode's last holder's file. The number stays in `inode`. Asked in the MCP
  server's round r1214 (the web server's /tmp, inode 1177364).

### mail: PST high encryption (2026-12-14)
- A version 23 PST with Outlook's high encryption ([MS-PST] 5.2, `bCryptMethod` 2) has its unused space searched:
  each data block decoded with its BID as the key, from the block map. Checked on test-built PSTs only.

### mail: `--message STORE#IDENTIFIER` (2026-12-14)
- An identifier is its store's own (an mbox message's number restarts in each store); `--message` also takes
  `STORE#IDENTIFIER`, naming that store's message alone. Identifiers are unchanged. Asked in the MCP server's round
  r1214.

### clock-changes: set-backs no change logged (2026-12-14)
- A step back in a log's own record order that no logged change explains is a row of its own; at a boot, the
  session before it most likely ran fast (a VM's time sync sets the clock right silently). Asked in the MCP server's
  rounds r1212 and r1214.

### text-logs: --collapse folds lines that differ only in a connection's port (2026-12-14)
- Lines that differ only in the port after "port " (sshd's) fold into one row, whose note lists every port folded;
  no other number is set aside. Asked in the MCP server's round r1214; narrowed the same day by its commit security
  review.

### mail: `--message` no longer turns other messages into index-only rows (2026-12-14)
- With `--message`, Windows Search's index was compared with the messages asked for alone, so every other message it
  holds was listed as "only in Windows Search's index" (13 extra rows on the Data Leakage PC). Every message of the
  stores is compared now. Found in the MCP server's eval round r1214.

### Docs site: its build tools' advisories (2026-12-14)
- The docs website's lockfile pins the packages Docusaurus 3.10.2 (its latest) pulls in at their fixed versions, by
  npm `overrides` (`websocket-driver`, `tinypool`, `serialize-javascript`, `css-what`, `uuid`, `katex`): `npm audit`
  finds 0 of its 41. The site builds as before (147 pages, no broken link); none of its pages uses KaTeX or a
  Mermaid diagram, where the two major-version overrides would show. cdexp's package does not include the website.

### Python 3.11 or later (2026-12-14)
- **Python 3.10 is no longer supported** (the owner's decision): Pillow, which the tests and the GUI sweep use, is
  fixed for 43 advisories only in 13.0, which needs Python 3.11, and the test lock kept 12.3.0 for 3.10. The locks
  are compiled for 3.11; only the 3.10-only entries left them (`exceptiongroup`, `tomli`, Pillow 12.3.0, pycparser
  3.11).

### tools/ci.py: a hung sweep is stopped (2026-12-13)
- A GUI sweep whose log gains no line for 20 minutes is stopped as hung, with every process it started, and the
  verdict says so; a Mac run had waited seven hours on idle browsers.

### mail: PST version 23's node B-tree (2026-12-13)
- A version 23 PST's node B-tree is read by its own layout (512-byte pages, 16-byte block trailers checked by their
  `wSig`), so a message block found in its unused space reaches its recipients, attachments, body and folder through
  its subnodes, as in Outlook 2013's OST.

### mail: Outlook PST and OST messages were dropped; PST version 23's unused space (2026-12-13)
- **Fixed: `mail` listed no live message of a PST or OST** read by libpff from f7d61f42 (2026-11-11) on: every
  message carries a `note` field, and the reader took each one for a note of its own and dropped it (the 16 messages
  of a real PST read as 16 `None` notes). Every named build has it, `stable-20261204` to `stable-20261213`. Found on a real PST
  Outlook made on Windows 11.
- A PST's unused space is searched when its blocks have compressible encryption (`bCryptMethod` 1, a PST's usual):
  each block decoded where it is found. High encryption is still not searched.

### GUI: Forté Agent in the Analyze menu (2026-12-13)
- Windows artifacts ▸ Forté Agent news… runs `forte-agent`, which the GUI's API served with no menu item (found by
  the docs audit).

### diff-root: the images into_images would open, with their logical sizes (2026-12-13)
- `GET .../diff-root?images=1` lists the disk images under the root, each with its file and logical size (read from
  its headers), so a client can size a hashed `into_images` diff. Asked by the MCP server (round r1212).

### carve: the free space only (2026-12-13)
- `--free-only` with `-v` carves only an ext or NTFS volume's free space: the allocated space is given to PhotoRec as
  zeros, at the same offsets, so the carved files map back as they are. A self-serve item left from 2026-11-25.

### search-index: Windows 11's Windows.db (2026-12-13)
- Windows 11's SQLite index, `Windows.db`, is read as the older `Windows.edb` is, streamed from the image, with its
  `-wal` applied. Checked on a real 14 GB index (2026-12-14): 1,345,759 items read, with no note.

### text-logs: the identity mIRC was set up with (2026-12-13)
- With mIRC's logs, each `mirc.ini` gives the nick, alternate nick, full name, email and server it was set up with
  (`summary.chat_identities`). Asked in the MCP server's eval round r1212.

### mail: Outlook Express messages from the user's own accounts (2026-12-13)
- `from_owner` on an Outlook Express store takes the user's mail and news accounts from their NTUSER.DAT (Internet
  Account Manager), so a news post is known as the user's own. Asked in the MCP server's eval round r1212.

### webapps: packaged applications, removed ones, and the server's and PHP's versions (2026-12-13)
- Packaged applications' folders are read whether configured or not; one removed is a row saying so, with dpkg's
  version; the web server's and PHP's packages are rows with their versions; Apache 2.2's conf.d is read. Asked in
  the MCP server's eval round r1212.

### system on Linux (2026-12-13)
- `cdexp system` summarises a Linux root: distribution, host name, zone, the kernels installed, each boot the kernel
  logged with the kernel it ran, and dated clues to the install. Asked in the MCP server's eval round r1212.

### persistence on Linux: enabled package units read, and what was checked (2026-12-13)
- An enabled unit whose file is a package's, in `/lib/systemd/system`, is read where it lies without `--all`; a note
  says what was checked (`ld.so.preload` present or absent, authorized keys for how many homes). Asked in the MCP
  server's eval round r1212.

### packages: each package not installed now, and its last record (2026-12-13)
- A package the logs show that dpkg's status does not list as installed gets a `state now` row: removed with its
  configuration kept, purged, or gone from the status, with the logs' last record of it. Asked in the MCP server's
  eval round r1212 (phpMyAdmin in apt's history, absent from the status).

### clock-changes: one row per change, and the windows each touched (2026-12-12)
- A clock change logged by both the System and the Security log has each row name the other (`also_in`), counted
  once in `summary.changes_distinct`; `summary.affected_windows`
  gives each large change's window and how far it moved the clock. Asked in the MCP server's eval round r1212.

### ext-deleted: leave out a folder, or the earlier files (2026-12-12)
- `--exclude GLOB` leaves out deleted inodes whose folder or likely path matches (a service's churn), before reading
  their data; `--no-earlier-files` leaves out the earlier-file rows, each inode's row counting them in
  `earlier_files_count`. Asked in the MCP server's eval round r1212 (15,835 rows on the OSDFCon web server).

### ext deleted names in `ls` no longer wear a later file's fields (2026-12-12)
- A deleted name from an ext folder's slack whose inode now holds another type of file (a later directory) is given
  that inode's fields only apart (`inode_fields`), and nothing is read through it; for names sharing an inode the
  owner, mode and deletion time are set apart with the times. Asked in the MCP server's eval round r1212.

### Compressed RTF bodies of carved mail (2026-12-12)
- `mail`: a message recovered from a PST or OST's unused space whose body is only compressed RTF has it decompressed
  ([MS-OXRTFCP], CRC checked) and turned into text; before, the note said it was kept and not read.

### Recycled files with another name outside the bin (2026-12-12)
- `recycle-bin`: `other_names` (and a note) for an item whose file the change journal shows had another name outside
  the bin while it lay there, a hard link, with each name's last-seen time. On the Data Leakage PC, 9 items also stood
  in Desktop\temp, renamed there by a wiper before the bin was emptied. Asked in the MCP server's eval round r1205.

### Programs installed and removed since a shadow copy (2026-12-12)
- `cdexp system --against LABEL`: the installed programs against another volume of the disk (a shadow copy such as
  `1@vss1`): added, removed and changed, matched by Uninstall key. Asked in the MCP server's eval round r1205.

### ZFS dRAID (2026-12-12)
- dRAID pools read, with up to their parity count of children missing, where an OpenZFS is installed: the layout's
  permutation maps are OpenZFS's (CDDL), so cdexp ships none and reads them from the installed `libzpool` or
  `zfs.ko` (or the file `CDEXP_ZFS_DRAID_MAPS` names), each map used only when it regenerates to its checksum.
  Without an OpenZFS, a dRAID pool is named and refused.

### SHA-384 in PostgreSQL hash sets (2026-12-12)
- `hashsets import` into PostgreSQL keeps a set's SHA-384 (from a column that names it) beside MD5, SHA-1 and
  SHA-256, matched whole as the others. A table imported by an earlier build has no SHA-384 and is read as before.

### Trusted timestamps when sealing as you go (2026-12-12)
- `--timestamp` beside `--seal` on `cp`, `collect`, `azure preserve`, `aws preserve`, `gcp preserve` and
  `case close`: the seal carries an RFC 3161 timestamp from the service `seal tsa` named. The command stops before
  any work when none is named; when no timestamp comes back, the work is kept and said NOT sealed.

### Azure and Google Cloud commands on Windows (2026-12-11)
- On Windows `az` and `gcloud` are batch files, which cdexp never runs with arguments (cmd.exe would read them as
  commands), so the `azure` and `gcp` commands stopped there. cdexp now runs each CLI's own Python entry point beside
  its batch file, as that file runs it: the Azure CLI's `python.exe -IBm azure.cli`, the Cloud SDK's bundled Python
  with `lib\gcloud.py`, taken only when the batch file names it. `doctor` says which it will run.
- On Windows ARM64 the Cloud SDK bundles no Python: gcloud then runs on the Python `gcloud.cmd` would choose
  (`CLOUDSDK_PYTHON`, else the first `python` on the PATH that is not the Store's stub), with `-S` as it passes.

### ZFS: deduplicated datasets checked (2026-12-11)
- A dataset with `dedup=on` reads as any other (ZFS deduplicates as it writes; each block pointer still names a real
  copy, its dedup bit set): checked on tank13, a pool made with the same files written three times and a file of
  repeated pieces (9 entries in its dedup table): every file reads to the VM's hashes. No change was needed.

### ZFS: RAID-Z3, up to three disks missing (2026-12-11)
- A RAID-Z3 pool now reads with up to three of its disks not given: the lost columns are solved together from the
  parity columns there (P, Q and R, OpenZFS's R weighting column j by 4^(n-1-j)), by one small system over GF(2^8)
  inverted per block. The same rebuild serves RAID-Z1 and RAID-Z2. Checked on tank12, RAID-Z3 over six disks: every
  file reads to the VM's hashes with any three missing.

### Releases signed with ML-DSA-87 too (2026-12-11)
- From 0.1.1 a release carries `SHA256SUMS.mldsa`, an ML-DSA-87 (post-quantum) signature over `SHA256SUMS` beside the
  Ed25519 one, and `release.py verify` requires it, checked against `release/pq-signers.json` before anything else
  in the folder. The key was made 2026-12-11 and its private half kept in 1Password (`cdexp-release-mldsa`); its
  fingerprint is `ml-dsa-87:SHA256:mIgShOyvZubl6MAMr49tGZSiZP3Nfo7J+OyLj32LVtE`. 0.1.0 still checks on Ed25519 alone,
  and says so. The owner's decisions of 2026-12-11; stable tags stay Ed25519.

### crypto-inventory (2026-12-11)
- `crypto-inventory` lists the certificates, private keys (their type only), SSH keys and SSH algorithm settings of a
  Linux, macOS or Windows root, each classed by a fixed, dated table as broken now, quantum-vulnerable, post-quantum
  hybrid, post-quantum or symmetric (the owner's decisions of 2026-12-11; feature `crypto-inventory`). Windows'
  certificate stores are read too: the machine's, each user's hive and each user's store files. Each volume's disk encryption is read from its header (LUKS with its key slots'
  derivation, BitLocker, FileVault, ZFS). nginx's and Apache's TLS settings are read too: old protocols,
  each cipher suite and each key-exchange group, or the OpenSSL defaults where none is named.

### ZFS: Edon-R block checksums checked; every ZFS checksum now is (2026-12-11)
- A dataset with `checksum=edonr` is now checked: Edon-R-512 over ZFS's salt block and the data, its first 256 bits,
  written in Python (`cdexp/zfs/edonr.py`) and matching all 362 of tank11's real Edon-R blocks. With SHA-512, BLAKE3
  and Skein before it, every block checksum ZFS 2.2 offers is checked (feature `zfs-edonr`).

### ZFS: Skein block checksums checked (2026-12-11)
- A dataset with `checksum=skein` is now checked: Skein-512 with 256 bits out, keyed by the pool's checksum salt,
  written in Python (`cdexp/zfs/skein.py`) and matching all of tank11's real Skein blocks. Skein and BLAKE3 share a
  budget of 32 MiB hashed per pool (they are slow here); past it, blocks are read unverified and said. Edon-R
  remains (feature `zfs-skein`).

### Seal timestamps (RFC 3161) (2026-12-11)
- `seal tsa URL` names a timestamp service (none by default); `seal file --timestamp` asks it for a timestamp of the
  seal's two signatures (only their SHA-384 is sent) and keeps the token in the seal; `seal verify` checks the
  token: its digest and nonce, the authority's signature by a timestamping-only certificate valid at its time, and
  with `--tsa-roots` its chain. The token reader (`cdexp/tsp.py`) is checked against OpenSSL's own timestamp
  authority: cdexp's request is byte for byte OpenSSL's, and both of OpenSSL's tokens (RSA, ECDSA P-384) verify.

### --seal on the commands that write evidence records (2026-12-11)
- `cp`, `collect`, `azure|aws|gcp preserve` and `case close` take `--seal`: the passphrase is asked for and checked
  first, and the manifest, custody record or record is sealed when written. A later seal of the same file gets a
  time-stamped name, never replacing the first.

### Evidence seals (2026-12-11)
- `cdexp seal`: a seal key of ML-DSA-87 (post-quantum) and Ed25519, encrypted under a passphrase asked for at each
  use; `seal file` signs a canonical statement about an export manifest, a custody record or the case record
  (name, size, SHA-256, SHA-384, counts, build, unattested time) into `NAME.seal.json`; `seal verify` checks both
  signatures against fingerprints given apart from the seal, offline, and the file beside it. The owner's decisions
  of 2026-12-11 (docs/design/evidence-seal-*.md); a trusted timestamp and `--seal` on the export commands follow.

### ZFS: BLAKE3 block checksums checked (2026-12-11)
- A dataset with `checksum=blake3` had its blocks read unverified, and said so; they are now checked. ZFS keys BLAKE3
  with the pool's checksum salt (`org.illumos:checksum_salt`), read from the pool's object directory. BLAKE3 is
  written in Python (`cdexp/zfs/blake3.py`, the owner's choice of no new dependency), checked against BLAKE3's
  published values and tank11's real blocks. Skein and Edon-R remain (feature `zfs-blake3`).

### MD5 and SHA-1 marked as identifiers, not security (2026-12-11)
- Every MD5 and SHA-1 cdexp computes to identify data (export rows, hash sets, check-image, check-archive, carving,
  Git blob ids) is made with `usedforsecurity=False`: a FIPS-enforcing Python computes them, and the code says they
  are not relied on for security. A format's own key derivation (WinZip, PKWARE, Apple disk images, AD1) is left as
  is; a test lists those few. From the post-quantum evidence review.

### persistence: SSH certificates, certificate authorities and unlisted key types (2026-12-11)
- An `authorized_keys` line with an OpenSSH certificate, or with a key type this reader does not list (a newer or
  post-quantum one) whose key body names that same type, was `not in a known form`; it is now read with its
  fingerprint and said for what it is. A `cert-authority` line is said to let in every certificate that authority
  signed for the account (feature `persistence-ssh-certs`).

### pcap: TLS hellos read whole, post-quantum key exchange said (2026-12-11)
- A ClientHello's row now gives the TLS versions, cipher suite count, key shares and groups it offered, and whether
  any is post-quantum (X25519MLKEM768 and the other ML-KEM hybrids, or ML-KEM alone); a new `tls server hello` row
  gives the version and key exchange the server chose, and whether that session was protected against later
  decryption by a quantum computer. Checked on real OpenSSL 3.5 handshakes (tests/fixtures/make-tls-hellos.py) and,
  for the loopback capture, against tshark (feature `pcap-tls-hellos`).

### ZFS: SHA-512 block checksums checked (2026-12-11)
- A dataset with `checksum=sha512` (SHA-512/256 in ZFS) had its blocks read unverified, and said so; they are now
  checked like SHA-256 ones, a copy that fails passed over for the next. Checked on tank11, a new fixture with a
  dataset per checksum. Skein, Edon-R and BLAKE3 are still read unverified and said (feature `zfs-sha512`).

### check-archive on L01 and AD1: each file's SHA-256 and SHA-384 (2026-12-11)
- L01 and AD1 record only MD5 and SHA-1 for each file. `check-archive` now reads each file once for all four, and its
  detail gives the SHA-256 and SHA-384 computed then, so legacy logical evidence gains modern hashes when first
  checked (feature `archive-check-sha384`).

### Hash sets by SHA-384 (2026-12-11)
- `hashset` hashes each file by SHA-384 too (a new `sha384` column) and reads a set's SHA-384s from a column named for
  it (a CSV header or SQLite column, as in a cdexp export manifest), never by length: SHA3-384 is as long. A row's
  SHA-384 counts in matching it whole: equal sets a file aside like SHA-256, different makes a conflict (feature
  `hashset-sha384`).

### The case record's SHA-384 (2026-12-11)
- `case close`, `case verify` (`record_sha384` in `--json`) and `case report` give the whole record file's SHA-384
  beside the last line's SHA-256, from the same read: a second anchor for your notes. The chain stays SHA-256; no
  recorded line is rewritten (feature `case-record-sha384`).

### check-image: the media's SHA-256 and SHA-384 (2026-12-11)
- `check-image` on an E01 now gives the media's SHA-256 and SHA-384 beside its MD5 and SHA-1, from the same read, and
  on an AFF image its SHA-384: E01 stores only MD5 and SHA-1, so a legacy image gains modern hashes the first time it
  is checked (feature `check-image-sha384`).

### SHA-384 beside SHA-256 in preservation custody records (2026-12-11)
- `azure`, `aws` and `gcp preserve` with `--sha256` or `--compare` compute each whole disk's SHA-384 in the same read
  as its SHA-256; the custody record holds both (`sha384`, `source_sha384`), and `--compare` needs both to match. The
  cloud tags and labels keep the SHA-256 (a GCP label holds at most 63 characters). Feature `custody-sha384`.

### SHA-384 beside SHA-256 in export manifests (2026-12-11)
- Each exported or carved file's SHA-384 is computed in the same pass as its MD5, SHA-1 and SHA-256 and written in a
  new last manifest column, `sha384` (feature `manifest-sha384`); `case report` re-hashes a copy by both where its
  row has one. SHA-256 stays: SHA-384 is added beside it, keeping 128-bit collision resistance even against quantum
  collision search. A manifest an older build began keeps its columns. From the post-quantum evidence review.

### EBS: a written block read only whole and checked (2026-12-11)
- A `GetSnapshotBlock` reply with no checksum, or another algorithm, was cached unchecked, and a short or long one
  padded with zeros or cut, silently. Now a block must come with AWS's SHA-256, equal, its declared length the bytes
  received and a whole block; otherwise the read fails and nothing is cached. Found by the post-quantum evidence
  review.

### Case report: every manifest row checked; the certification sentence from the counts (2026-12-11)
- The certification draft re-hashed the first 100,000 rows of an export's manifest and silently not the rest, while
  saying each copy was hashed again. Every row is now checked and counted (past 100,000 counted, not listed). The
  sentence that each copy was hashed again is written only when every manifest was read in full; otherwise the
  exports not checked are named and their copies not certified. SHA-256 is justified by second-preimage resistance
  of the kept hash, not by the absence of published collisions. Found by the post-quantum evidence review.

### Preservation samples: drawn from inside the written bytes (2026-12-11)
- `azure preserve`, `aws preserve` and `gcp preserve` sampled the first MiB of each written range: a disk written in
  one long range was sampled at its first and last MiB whatever the seed, so a change in between was never seen.
  Now 16 windows start at bytes drawn evenly from all the written bytes; the custody record adds the sampling frame
  (drawn from what, its bytes, the window) and says samples are not a whole-disk claim. Found by the post-quantum
  evidence review.

### Hash sets: rows matched whole (2026-12-11)
- A file was set aside as known-good when any of its hashes was in a known-good set, even where that set's row paired
  the MD5 with a SHA-256 the file does not have: a planted MD5 collision would have been hidden. Now each row is
  matched whole: known-good needs every hash of the row to agree and the row to have a SHA-256 or SHA-1. A row whose
  weak hash agrees while another differs is verdict `conflict`, shown; an MD5-only row (an md5sum list) is `md5-only`,
  a lead, never set aside (the owner's rule). Text, SQLite and Postgres sets alike (feature `hashset-rows`). Found by
  the post-quantum evidence review.

### ZFS extended attributes (2026-12-11)
- A ZFS file's or folder's extended attributes are its streams (`ls -l`'s `[+N streams]`, `cat PATH:NAME`, feature
  `zfs-xattrs`), from both places ZFS keeps them: the packed list in its system attributes (`xattr=sa`) and the
  hidden attribute directory (`xattr=dir`, and any too large for the system attributes). A name in both gives the
  system attribute's value, as ZFS's own lookup does, and is said. Checked on tank10 (both settings): every value
  identical to what the VM recorded.

### zfs-history: a ZFS pool's history (2026-12-11)
- `cdexp zfs-history DISK -v PART:zfsID` (API analysis `zfs-history`): every `zpool` and `zfs` command run on the
  pool, with its time (UTC), host and uid, and ZFS's own events, as `zpool history -il` shows them, read from the
  pool's history object (its native-encoded records parsed here, the ring that follows the creation records read in
  order). Checked on the fixture pools: the commands that made them, in order, with the VM's host name.

### GitHub's dependency graph gets the pinned Python tree (2026-12-11)
- A workflow (`.github/workflows/dependency-submission.yml`, run when a lock or `pyproject.toml` changes on main, and
  by hand) submits `requirements.lock` and `requirements-test.lock` to GitHub's dependency graph through its
  dependency-submission API (`tools/dependency_snapshot.py`): every pinned package with its version, direct or
  indirect, runtime or development. GitHub reads neither lock itself, and its own pip submission gives names without
  versions, so Dependabot could not match Python packages to advisories. The owner's choice.

### ZFS: datasets as they stood at earlier pool states (deleted files back) (2026-12-10)
- A ZFS pool's labels keep the uberblocks of recent transaction groups, and ZFS writes new blocks elsewhere, so the
  pool as it stood then often still reads. The pool's partition names the txgs kept, and `LABEL@txgN` opens a
  dataset as it stood at one, with every command (`cdexp ls DISK -v 0:zfs274@txg22 /`; the GUI too, feature
  `zfs-txg`). Checked on tank1: at the txg of its snapshot the dataset is the snapshot exactly, the file deleted the
  next txg read to the hash the VM recorded before its deletion.

### ZFS encryption: AES-CCM, and raw and hex key files (2026-12-10)
- A ZFS dataset encrypted with AES-CCM opens as an AES-GCM one does, and a dataset whose key is a raw or hex key file
  (keyformat=raw, hex) opens with that file: `cdexp unlock DISK -v PART:zfsID --keyfile FILE`, or `keyfile_base64` in
  the GUI's Unlock; the file is saved as a LUKS key file is. A wrong key is said as a key, a wrong passphrase as a
  passphrase, and a file of the wrong shape as such. Checked on tank9 (AES-256-CCM with a passphrase, AES-256-GCM with
  raw and hex key files, made by OpenZFS 2.2.2): every file identical, the tree authenticated.

### ZFS gang blocks read (2026-12-10)
- A gang block (a block ZFS split into pieces when free space was fragmented) is read through its header and its
  pieces, nested gangs included, and checked by its own checksum over the joined pieces. The header's own embedded
  checksum is not verified yet: the verifier OpenZFS documents does not reproduce it, and the volume says so.
  Checked on tank9, written with every block over 32 KiB forced to gang: every file identical.

### ZFS encryption: the tree of pointers authenticated from the key down (2026-12-10)
- In a dataset with native encryption, the object set's two HMACs, every indirect block's MAC of the blocks below it
  and each authenticated block's HMAC are now checked as OpenZFS checks them, each before any pointer it vouches for
  is followed; before, the tree of pointers rested on checksums (and each encrypted dataset said so). Every rule
  checked on tank2/enc; a bent MAC, flag, type or pointer is refused.

### ZFS native encryption: a dataset opened with its passphrase (2026-12-10)
- A ZFS dataset with native encryption is listed locked (`encryption` `zfs`) until its passphrase is given:
  `cdexp unlock DISK -v PART:zfsID --password-file FILE`, or Unlock… in the GUI (`password` or `passphrase`). The key
  is unwrapped as OpenZFS does, each block decrypted with its own derived key and its GCM tag checked, and the
  passphrase saved as an APFS password is (0600). A wrong passphrase is said as such. Checked on an AES-256-GCM
  dataset OpenZFS 2.2.2 made: every file identical. CCM suites and key files are refused by name. Feature
  `zfs-encryption`. Also: a checksum on a block with the crypt bit is checked as OpenZFS stores it (two words, a
  fletcher one with its last two folded in).

### ZFS: RAID-Z2, stripes and clones (2026-12-10)
- RAID-Z2 (and RAID-Z3) with two disks missing: the lost columns rebuilt from P and Q (OpenZFS's Reed-Solomon Q
  over GF(2^8)), checked on a RAID-Z2 of five files with every pair left out, and one of three disks from any one.
- A pool of several top-level vdevs (`zpool:A+B`): each block read from the vdev its pointer names. With one not
  given, the tree still lists (metadata's copies are on different vdevs) and each file that needs the missing vdev
  fails saying so. Checked on a two-disk stripe whole and by halves.
- A clone's volume says whose clone it is (`a clone of 'tank7@before'`); its files are its own.

### ZFS RAID-Z: a pool's disks read together (2026-12-10)
- `zpool:DISK1+DISK2+DISK3` names a RAID-Z pool's disks as one source (any order: each disk's place comes from its
  label's GUID; a disk of another pool is not taken). Blocks are laid over the disks as OpenZFS lays them
  (`cdexp/zfs/raidz.py`), and one disk left out is rebuilt from parity, the partition saying which. Checked on a
  RAID-Z1 pool of three disks OpenZFS 2.2.2 made, whole and with each disk left out in turn: every file identical.
  Feature `zpool-source`.

### ZFS: one side of a mirror read alone (2026-12-10)
- A disk of a ZFS mirror lists and reads the pool by itself (each side holds every block at the same offsets), its
  partition saying which side of how many it is. Checked on both sides of a two-way mirror OpenZFS 2.2.2 made, and a
  RAID-Z1 pool's three disks each name the pool and say they are not read alone (`tests/fixtures/zfs`,
  `make-pools-2.sh`).

### ZFS: each dataset and snapshot of a pool, read (2026-12-10)
- A ZFS pool on a partition or a whole disk lists each dataset and snapshot as a volume `PART:zfsID`; the partition
  names the pool, its last txg and write time, and its last host. Read by cdexp's own reader (labels, block pointers
  with checksums and ditto copies, LZ4/zstd/gzip/LZJB/ZLE, dnodes, ZAPs, the DSL, the ZPL's system attributes),
  checked on two pools OpenZFS 2.2.2 made: every file identical. Native encryption and pools of several disks are
  listed and said, not read yet. Feature `zfs`. The owner's choice (2026-12-06).

### "Whole millisecond" judged on nanoseconds (2026-12-10)
- `stat`'s note that a time is a whole second or millisecond (as SetFileTime forgeries often are) counted NTFS's
  100 ns ticks, so on ext4, XFS, Btrfs, APFS and ZFS, which keep nanoseconds, a time a few nanoseconds past a
  millisecond was called a whole one. It is now judged on the nanoseconds; NTFS's times judge as before.

### GPT partitions read to their last sector (2026-12-10)
- Every partition on a GPT disk was one sector short: dissect.volume takes the entry's last LBA as exclusive, where
  the UEFI specification makes it inclusive (fox-it/dissect.volume#79, open, not ours). The last sector of each
  partition could not be read: an NTFS boot sector's backup, ZFS's last two labels (found by the ZFS reader: label 2
  failed its checksum on a pool OpenZFS made). Each GPT partition is now sized from its own entry, as `cdexp
  parttable` always gave it.

### RAR 1.5-2.6 archives: read through unrar, and said so (2026-12-06)
- A RAR member in RAR 1.5 to 2.6 compression, which bsdtar and 7-Zip refuse, is read through RARLAB's `unrar`
  when installed (as RAR 7's is), and without it the refusal names the format and says to install `unrar`. Checked on
  RAR 2.50 for DOS's own archive, made under DOSBox-X (`tests/fixtures/archives/rar20`). The owner's choice.

### webapps: a Linux server's web applications and their versions (2026-12-06)
- `cdexp webapps` (API analysis `webapps`, GUI **Analyze > Linux > Web applications…**): the roots and aliases Apache
  and nginx serve, and under them Drupal, WordPress, Joomla, phpMyAdmin, phpPgAdmin, OpenDocMan, Moodle, Nextcloud,
  MediaWiki, Roundcube and Webmin with the version their own files give; every folder holding none is listed to read.
  On the OSDFCon web server: Drupal 7.26 and OpenDocMan 1.2.7. Asked for in the MCP server's eval round r1204.

### persistence lists setuid and setgid files on Linux (2026-12-06)
- Every live setuid or setgid file, with its mode and the owner it runs as; one outside the system program folders
  is flagged. On the OSDFCon 2019 web server: 38, all in the system folders.

### ext and XFS modes and owners in the index; find --mode (2026-12-06)
- The index keeps an ext or XFS entry's POSIX mode (as the other Unix file systems' already was) and its owner and
  group ids; ext and XFS indexes are built again once. `find --mode BITS` (setuid, setgid, sticky, world-writable,
  or octal) on every file system that keeps a mode; `stat` shows XFS's mode and owner; the API's `unix_owner`
  (feature `unix-owner`). The owner's choice, 2026-12-06.
- The API's `find` takes `mode` as well (feature `find-mode`).

### GUI: recently opened cases (2026-12-06)
- The Open case dialog lists the last ten case folders the GUI opened; a click fills the field, × takes one off the
  list. Paths only, in `gui/recent-cases.json` (API `GET`/`DELETE /api/case/recent`, feature `case-recent`). The
  owner's choice, 2026-12-06.
- The Open case dialog's folder list has **Show hidden folders** (API `hidden=1`, feature `folders-hidden`).
- And **New folder**: one folder made where the list is, private to the examiner (API `POST /api/folders`, feature
  `folders-new`).

### text-logs reads mIRC's logs (2026-12-06)
- `text-logs` reads mIRC's chat logs (kind `mirc`): the date from each session's start line, the time of day from
  the line, the channel in `host` and the nick in `user`, on UTC by the volume's zone of record. With no PATH, every
  `mIRC/logs/*.log`. On the Hacking Case: twelve logs of 20 August 2004. Asked for in the MCP server's eval round r1203.
- The GUI offers it under Analyze > Windows artifacts too, as **Text logs (mIRC)…** (the owner's choice, 2026-12-06).

### mail --message: one message's whole body (2026-12-06)
- `mail --message IDENTIFIER` (API `message`, feature `mail-message`) gives only the rows with that identifier, each
  with its whole body, and no other message's text. Asked for in the MCP server's eval round r1203.

### fat-orphans says when recovery by directory is unlikely (2026-12-06)
- With no orphaned directories found and a root that names nothing, a note says why recovery by directory is
  unlikely and points to `carve`; `summary.recovery_unlikely`. Asked for in the MCP server's eval round r1205.

### exFAT: the writer's real offset beside the recorded one (2026-12-06)
- API entries (`ls`, `stat`, `find`) on an exFAT volume macOS wrote on give `writer_utc_offsets` where macOS's
  inverted sign is identified, with its basis (feature `writer-utc-offsets`). Asked for in the MCP server's eval round
  r1205.

### udf-history: every version's time (2026-12-06)
- `version_times` lists each File Entry found for an entry (its offset, size and modified time), the row's own
  marked. Asked for in the MCP server's eval round r1205.

### owner on UDF: the descriptors beside an unowned block (2026-12-05)
- Where `owner` finds a UDF block that no entry owns and that holds no descriptor, it names the nearest descriptors
  before and after it, within 16 sectors; a block the space bitmap marks in use that holds a descriptor names it.
  Asked for in the MCP server's eval round r1205.

### file types: MP4 and QuickTime with leading boxes (2026-12-05)
- An MP4 or QuickTime file whose first box is `skip`, `free`, `wide`, `pnot` or `uuid` is named (it had no type),
  as is an old QuickTime movie with no `ftyp` box. Asked for in the MCP server's eval round r1205.

### fat-orphans: an orphan's own times and entry count (2026-12-05)
- An orphan folder whose name is lost has its times from its own `.` entry (they were empty), and every orphan
  folder's `contents` gives how many entries it has. Asked for in the MCP server's eval round r1205.

### explorer reads Windows XP's LastVisitedMRU folder (2026-12-05)
- Windows XP's `LastVisitedMRU` keeps each program's folder as text; it was read as shell items, so its `target`
  was `<UNKNOWN size=0x0043 type=0x3a>`, the 0x3A being the colon of `C:`. On the Hacking Case both rows now give
  `C:\Documents and Settings\Mr. Evil\Desktop`.

### lnk ties shortcuts to USB devices (2026-12-05)
- `lnk` has a `usb_volume` column: where a shortcut's volume serial is one ReadyBoost's EMDMgmt recorded, that
  volume's label and the USB device `usb` pairs it with, and how sure the pairing is. Asked for in the MCP server's eval
  round r1203. `jumplists` has the column too.

### browser-history --clock-corrected (2026-12-05)
- `browser-history --clock-corrected` (API `clock_corrected`, feature `browser-clock-corrected`), NTFS: beside each
  time Windows wrote on a wrong clock that a large clock change later set right, `time_corrected` and `clock_note`;
  `time` keeps what the browser recorded. Asked for in the MCP server's eval round r1204.
- The GUI's Browser history dialog offers it as a checkbox, on NTFS volumes only.

### xfs-log names a reused inode's live holder (2026-12-05)
- Where a logged inode's number now belongs to another file, `inode_now` names that live file's path, from the
  volume's index.

### lnk reads the Desktops and NetHood by default (2026-12-03)
- `lnk` with no PATH reads each user's Desktop and network shortcuts (NetHood) as well as the Recent folders: the
  MCP server's eval round r1203 found agents asking for them after the default in 8 runs. The summary gives
  `elsewhere_by_folder`, the 20 folders with the most of the shortcuts still left out, as data (it was a note).
- `diff --older-first-likely` (API `older_first: "likely"`): also swaps the sides when only `likely_older`, an
  inference from the sides' own file times, says B is the earlier (two inner disks, both images' acquisitions known);
  the summary's `swapped_on` and a note say so. `--older-first` still swaps on certainty only.
- `text-logs`: a continuation line (no time of its own) gives `time_before`, the next timed line's time, so the
  interval it was written in is known; after an Apache error line its note says such a line may be a CGI script's
  own output, written when it ran (the MCP server's round r1203: an exploit's output dated 80 minutes early).
- `fsevents` on a volume with no page files says so as it starts (its first progress message, an API job's
  message) and first among its notes.
- `prefetch`: `executable_volume`, `executable_volume_serial` and `executable_relative` split the device
  (`\VOLUME{...}`, `\DEVICE\HARDDISKVOLUMEn`) from the program's path and give its serial, to match a volume;
  `executable_path` stays as recorded.
- The API's disk answer gives `partition_table`: the MBR's entries (the extended container and each EBR down its
  chain included) or the GPT's, as written, beside the volumes found (feature `partition-table`).
- `recycle-bin`: a recycled folder's row lists its files on the volume, `members` (path within it and size, at
  most 100) and `members_total`.
- `evtx --event PROVIDER:ID` (API `events`): a provider and an event ID matched as a pair, so Defender's 20001 is
  kept without other providers' 20001s.
- `burns`: `queued_files`, the files deleted from a user's Burn folder ("Files Ready to Be Written to the Disc")
  during each burn, which Windows removes once written: likely what it wrote, said as an inference by time.
- `doc-meta --preview N` (API `preview`, feature `doc-meta-preview`): how many characters of each document's text
  `text_preview` gives (default 300, at most 65,536).
- `text-logs --collapse` (API `collapse`): a run of one message from one host and program as one row, with
  `collapsed` (lines folded in) and `last_time`; access-log and "message repeated" lines never folded.
- `evtx`'s `decoded`: Windows Defender's 1116, 1117, 1118, 1119 (threat, severity, category, path, user,
  process, action, error) and 5007 (configuration before and after), from Microsoft's documented field names.
- `prefetch --list --run-counts` (API `run_counts`): each listed file's `run_count` and `last_run`, the rows
  staying a list's.
- `carve` on Windows: PhotoRec installed by winget (a link on the PATH) runs; it found none of its DLLs through the
  link. `doctor` says a program that is found but does not run, and psycopg without libpq.
- The GUI's server closes a connection whose request headers do not arrive within 10 seconds, and serves at most
  64 connections at once.
- A web source that gives no strong ETag is marked weakly versioned or unversioned wherever its bytes go (`info`,
  warnings, manifests, provenance, the GUI); every read asks the source again, with nothing kept, unless the
  examiner chooses reuse within a session (the GUI's Settings, `--reuse-unversioned`, `CDEXP_REUSE_UNVERSIONED=1`);
  a weak ETag or modified time that changes stops the read; `--strict-source` (or `CDEXP_STRICT_SOURCE=1`) refuses
  such a source.
- `persistence`: a background items store's fields are shown within bounds (65,536 characters a field, 8 MiB a
  store); a field cut short says so and a note names the file. Every record is still given, with at least 256
  characters of each text field, and the stores after it are still read.
- `tools/release.py stable TAG COMMIT --key ...`: a stable build's tag, signed with the release key and checked;
  `--verify TAG` checks one. docs/stable-builds.md, "Deploying a named build": the cdexp half of how every machine
  installs and updates cdexp and the MCP server.
- GUI: cases are managed from the title bar: the case button is a menu to open or start a case (with a folder
  list to choose its folder), set the authority, check the record, draft the report and close the case, showing
  the record's last hash. Until now the button only said to use a terminal. API feature `case-manage`; the case's
  own lines made in the GUI carry `"via": "gui"`.
- GUI: the Explorer always shows AWS and Google Cloud beside Azure; with nothing added, each says so and where to
  browse from. They were hidden until a snapshot was added.
- Docs: a documentation site, built locally from the repository's own pages (`website/`, `tools/docs_site.py`;
  `npm run build` there): one page per command, a command-syntax page generated from the parser, an optional-readers page from cdexp's own table of them, `llms.txt` and
  `llms-full.txt`, local search, light and dark themes. `tools/ci.py run` builds it (its `docs` step), as does a
  hand-started `docs` workflow. It works from any static file server, offline. Not hosted or published.
- `persistence` on Linux reads shell start files (`/etc/profile`, `/etc/profile.d`, `~/.bashrc` and the rest): each
  file as a row, and each line that starts something a start file seldom needs to (a download run, a decoded
  payload, `eval` of something other than the distributions' own, `LD_PRELOAD`, `PROMPT_COMMAND`, a common command
  aliased away or filtered) as a row; and PAM lines that run a program, load a module from an odd path, or let any
  password through. On the OSDFCon web server its stock files flag nothing.
- GUI: an export's manifest names, in its notes, only the exported disk's sources that have no strong version
  marker, not every such source the GUI had opened.
- GUI server: a flood of idle connections can no longer keep more than twice the connection cap of threads alive
  (1,000 connections opened at once had kept 1,000); a real request after the flood is still answered.
- GUI server: a request's headers are read no further than their 256 KiB limit; the last read could pass it by up
  to 64 KiB, and headers ending in those bytes were parsed.
- `mail`: `summary.per_store`, one line per store read: messages, folders, deleted rows, news, first and last
  time, owner.
- `mail`: a column `attachment_mentioned`: true for a message with no attachment whose text speaks of one (a Sent
  copy whose attachment is gone, or was never added), false when it has none and does not, empty otherwise. It was
  only in the note.
- `mail`: an Outlook Express news article whose text was never downloaded has its date, from Outlook Express's index
  (where, for each of the 18 articles checked in the CFReDS Hacking Case, it equals the article's own Date), and a
  note saying where the date came from. It was empty.
- `network`: each MAC address (an adapter's, a gateway's, an access point's) says whether it is locally
  administered (a random or software-set address: no vendor) and otherwise its vendor, from an OUI list another tool
  installed (the IEEE's, Wireshark's or nmap's) or the one `CDEXP_OUI` names. cdexp ships no list.
- `journal --lifecycles`: a file gone with no delete record whose last name was in a Recycle Bin says so, and when
  it lay inside a recycled folder, that it most likely went with that folder (an inference from where it lay).
- A session that was killed leaves its cache pages of a source that is not strongly versioned no longer: the next
  cdexp process to open a disk with that cache removes them, keeping the record of what was asked. A live
  session's are never touched (each holds a lock on its folder for as long as it runs).
- GUI: the folder list for a case folder leaves out Windows' hidden system folders (`$Recycle.Bin`, `System Volume
  Information`) and junctions.
- `shellbags`, `lnk`, `jumplists` and the other shell-item readers name 35 more shell folders (OneDrive, This PC's
  Documents, Music, Pictures and Videos, Control Panel pages, Network Connections and others) where they showed a
  bare `{GUID}`. Each name is the one a Windows 11 registry gives the GUID (a few shortened), none taken from memory.
- An export tied to a checked folder (`output_identity`) on a FAT or exFAT volume under Windows is refused as not
  supported, naming the folder and what to use, where it failed with a bare "WinError 87" (found on Windows ARM64).
- GUI: with no case open, the case menu also checks a closed case's record or drafts its report, by its folder,
  without opening it.
- GUI: the Add disk box is no longer taken for a login form by browsers and password managers, which offered to
  save "credentials" on every disk added: its source field is a text field masked in CSS (shown on request, as
  before), not a password field after a text field, and both fields say they are no part of a login.
- GUI: the header names the exact build (`v0.1.1.dev0+g<commit>`, as About and `cdexp about` do), not the bare version,
  which every build between releases shares.
- Docs: Postgres hash sets on Windows ARM64 (an ARM64 libpq has to be built: docs/platforms.md), NIST's NSRL Modern
  Minimal set as one shared table with measured sizes and times (the user guide, `hashset`), and NIST's NSRL credited
  in the README.
- `ps-history`: PowerShell's command history (PSReadLine), one row per command, with the program it would start
  and that program's Prefetch run times beside it as candidates (the history records no times).
- The GUI API's `export` takes `output_identity` (feature `export-output-identity`): the output folder must exist
  and be the object the caller names, is opened once, and everything is written relative to it; anything else is
  `409 output_changed` with nothing written. Without the field an export is by path, as before.
- `jumplists`: entries of one file that are the same in every column are one row, with `times` (how many the file
  holds).
- `lnk`: a `.lnk` file that is not a shortcut says what its bytes are instead (empty, zeros, a known type, or how
  they begin), and a deleted one that they may not be its own.
- `reg` under a `JavaSoft\Prefs` key: `java_name` and `java_data`, a Java program's preference names and text values
  as it gave them (the hive stores an upper-case letter as `/` and the letter).
- Named stable builds (docs/stable-builds.md): a build both tier-1 platforms (macOS, Windows x64) passed whole, and
  the only one released, deployed or pinned for an evaluation.
- Security: on Windows, a batch file (`az.cmd`, `gcloud.cmd`) is never run with arguments, which cmd.exe would read
  as commands; the `azure` and `gcp` commands say so there.
- Security: on Windows, a helper program (git, bsdtar, 7-Zip, unrar, PhotoRec, az, gcloud) is never taken from the
  current folder, and is run by its full path: a planted copy in the folder cdexp started from no longer runs.
- `cdexp doctor`: what this machine's cdexp has and lacks (the Python build and its hashing speed, libraries,
  extras, helper programs, folders), and what each missing piece costs.
- `exif`: a GPS altitude with no latitude and longitude (cameras write 0 without a fix) is kept and its note says it
  is likely not a measurement.
- `pcap`: `summary.rows_by_kind` and a note give the rows by kind, so the names counted can be found among them.
- `info` on an EnCase or FTK image: a `media flags` line (a physical device or a logical one; a FastBloc or Tableau
  write blocker recorded), and an unnamed media type says removable or fixed is not recorded and the model and serial
  number name the device.
- `diff --hash-max-size BYTES`: with `--hash`, larger files are not read, and their hash column says so.
- `tools/ci.py run --jobs N`: the suite's parts N at a time (default 1), and the parts dealt by the latest earlier
  run's test times, so they take about as long as each other.
- `doc-meta`: an OOXML document whose body is past the 8 MiB read for a preview gives its preview from its start
  (its text parts read as a stream), where it had none (a 35 MB document).
- `tools/ci.py`: the GUI sweep's two window sizes run as two whole sweeps at the same time (Mac: 536 s, from 1,043);
  488 checks (each sweep's own setup, and the unlock flows and saved-password check at both sizes).
- `tools/ci.py`: each suite part keeps every test's time (`suite-N.xml`, JUnit) and lists its 30 slowest of a
  second or more in its log, so where a part's time goes is seen on every platform.
- `stat` on ReFS: `data` says why a file reads as zeros (every extent sparse or unwritten, or a valid data length
  short of its size); found on a Windows 11 Dev Drive volume detached before a flush.
- `launched`: `uninstall_entry` and `uninstall_match`, the installed program each run one belongs to, or none (on the
  DL PC, CCleaner64.exe ran and has no Uninstall entry).
- `lnk`: the default reads the Desktops' subfolders too (the Hacking Case's Desktop/Tools: 12 shortcuts passed over).
- `browser-history`: Internet Explorer's `:Host:` records are kind `host`, not `visit` (given by default; `--kind
  host` alone): on the Hacking Case 34 such rows were counted as visits.
- EWF: a media type the format's documentation does not name (the DL case's rm#2: 0x11) is said to be one, not
  shown as a bare number.
- `partition_table`: where sector 0 is also a file system's boot sector (exFAT, NTFS, FAT) and every MBR entry starts
  at 0 or runs past the disk's end, the entries are flagged `likely_boot_code` (a whole-disk exFAT USB drive read as
  four partitions of type 0xF4); entries are always listed.
- `logins`: `event`, what a record is in words; every btmp record is a `failed login`, though sshd types it
  `LOGIN_PROCESS`.
- `ls` on ext: deleted names of a folder that share one inode no longer each show that inode's size and times as
  their own; those are given as `ext_recovery.inode_fields`.
- `ext-deleted`: `earlier_name`, `earlier_name_seen` and `earlier_name_basis`, the name of the inode's earlier
  file where every name heard is older than this file (the webserver's ofs-lib.c and ofs-lib.so under gcc's
  temporaries).
- API: `GET .../diff-root` gives `largest`, the 5 largest live files under the root (feature `diff-root-largest`),
  so a client can offer a diff that leaves them out.
- API: a deleted ext inode read by `@N` (`/(inode N)`) downloads by its ticket; redeeming the ticket found nothing
  (the MCP server's reads of `@1177370` on the OSDFCon webserver gave `not_found`).
- `journal --lifecycle-reason`: `summary.deleted_as` counts the lifecycles kept, not every one gathered.
- `cdexp forte-agent` (API analysis `forte-agent`): Forté Agent's account, subscribed newsgroups and kept
  articles, from its undocumented files as worked out on the CFReDS Hacking Case; `mail`'s note points to it.
- `google-drive`: a deleted local entry whose ino (its rowid) is lost gets the ino and doc ID of the one file with
  its name, checksum and size, said as matched (the DL PC's happy_holiday.jpg on 1@vss1).
- `burns`: `queued_detail`, each queued file's deletion time, file (segment and sequence) and whether a folder: a
  name used again by another file is told apart (on the DL PC, burn 4's folders, not their namesakes of 19:46).
- `evtx`'s Defender decoding checked on a real log (the Africa DFIR CTF 2021 Windows 10 image): it now says what
  found the threat, and gives an error only where the code is not 0.
- `cdexp launched` (API analysis `launched`): every program Windows recorded as run, one row each, across
  Prefetch, UserAssist, BAM, the Shimcache, Amcache and jump lists; `ran` tells a run (`yes`) from a file Windows only saw (`no run recorded`; was `not shown`, which read as hidden).
- `journal --lifecycles`: a recycled file that kept another name outside the bin (a hard link) says so in
  `deleted_as` (`but one name only`), naming it; only that one name was recycled.
- GUI: a job finished before its start reply was written (a second or less) now opens its results; it was
  recorded as done from the start, never seen to finish (found by the Linux ARM64 sweep).
- `system` on an inner image: `guest_clock`, the guest's last shutdown against the virtual disk file's last write
  on the host, as an offset in seconds (an anchor for a guest clock with no logged correction).
- `journal --lifecycles --lifecycle-reason NAME` (API `lifecycle_reason`): only the lifecycles holding one of
  these reasons, each with all its records, where `--reason` would keep only the matching records.
- `doc-meta`: a PDF's `text_preview`, from its pages' text and the form XObjects they draw, through each font's
  ToUnicode map (`cdexp/pdftext.py`); why there is none in `text_note` (a two-byte font with no map, another
  filter, encryption).
- `ext-deleted --name GLOB` (API `name`): names searchable. `likely_name` is now given from a live directory's
  slack (`likely_basis` `only-name-in-slack-now`) where the journal heard no name and the slack holds one.

### Windows dynamic disks (LDM) (2026-12-03)
- New `ldm:DISK1+DISK2[#VOLUME]` source: cdexp reads a dynamic disk group's LDM database and assembles its simple,
  spanned, striped, mirrored and RAID-5 volumes, on MBR and GPT dynamic disks. A mirror reads from either disk
  alone; a RAID-5 one disk short is rebuilt from parity. With no `#VOLUME`, the one volume the disks given hold is
  opened, or the volumes are listed. A member disk named alone is described in `info` with its group's volumes and
  the disks each needs. Checked on disks Windows Server 2003 R2 and 2008 R2 made (libldm's test data).
- A dynamic disk named alone lists the volumes readable from it alone (simple, spanned or striped wholly on it,
  one side of a mirror) as volumes of its own, `LABEL:ldmN`, read and indexed like any other. A file system found
  where its partition begins is still listed, flagged as possibly only the first part of a spanned, striped or
  RAID-5 volume: the type byte and private header are the image's to write, so nothing is hidden on them.
- A mirror's sides can disagree: with both disks given, the description says which side is read, and
  `ldm:...#VOLUME:N` reads side N.
- `check-disk` compares a dynamic mirror's sides in 64 KiB units, as it compares a Storage Spaces mirror's copies,
  and lists each range where they differ with the files there and how to read each side.
- The GUI's Add Disk takes `md:`, `vg:` and `ldm:` sources, as the CLI does: it took `spaces:` but refused those
  ("not a URL, an existing image file...").

### MD RAID: arrays holding a file system read right (2026-12-03)
- New fixtures made by Linux's own md driver (RAID5, RAID1, RAID0, each holding ext4) found three faults, now
  fixed: a RAID4/5/6/10 array was sized as one member (a RAID5 of 3 read as half, the rest of its file system past
  the end); every read crossing a chunk of a RAID4/5/6/10 gave back too much, from the wrong places (a 700,000-byte
  file came out 3,649,120 bytes); and `info` and `cat` stopped on any array. Every file now reads as Linux reads it.
  The first two are dissect.volume's, worked around in cdexp.
- A RAID4/5/6 array with one member missing (a seized or failed disk) is read: the missing member's chunks are
  rebuilt from parity, and `info` says so. Before, it stopped on a KeyError, or listed folders as unreadable.
- A RAID6 with two members missing is read too: their data is rebuilt from P and Q as Linux does (GF(2^8)),
  checked with every pair of a 4-member array missing.
- SNIA DDF arrays (the on-disk format of hardware RAID controllers) are assembled from their members named in
  `md:`; checked on a RAID5 mdadm made with `--metadata=ddf`, a member missing too.

### Btrfs: files inside subvolumes listed (2026-12-03)
- The listing stopped at every subvolume: each numbers its own inodes from 256, and cdexp took a subvolume's root
  for a folder it had already walked ("a cycle in the image"), so nothing inside it was listed. On a disk laid out
  as Fedora's, with `root` and `home` subvolumes, almost nothing showed. Folders are now told apart by subvolume and
  inode, and every subvolume linked from a folder is listed, read-only ones (as snapshots are) included.
- Subvolumes no folder leads to are listed too, under `/(subvolume ID)`: the top level when another subvolume is
  the default, as openSUSE's snapper sets it (its snapshots, earlier states of the system, were not reached at all),
  and a subvolume deleted and not yet cleaned up, under `/(deleted subvolume ID)`, its entries marked deleted.
  `info` counts the other subvolumes, the read-only and the deleted ones.
- `volinfo` reads Btrfs: the superblock's label, UUID, generation, sizes and checksum type, and each subvolume
  with its path, whether it is read-only (a snapshot), deleted or the default.

### Btrfs: Zstandard-compressed files read on Python 3.13; compressed extents bounded (2026-12-03)
- A Btrfs file compressed with Zstandard was not read on Python 3.13 (dissect.btrfs needs `backports.zstd`
  there): cdexp now decodes it with the Zstandard decoder it already uses. zlib and Zstandard extents are decoded
  to at most 128 KiB, the most Btrfs stores in one; a larger one is a crafted or damaged extent and is refused
  instead of being inflated whole. LZO extents too, segment by segment (from the commit's security review). New fixtures with zlib, LZO and Zstandard compression, every file read back.

### Case notes and bookmarks (2026-12-03)
- `cdexp case note TEXT` adds the examiner's own note to the open case's examination record, and
  `cdexp case bookmark DISK PATH [--note TEXT] [--hash]` a bookmark of one entry: where it is (disk, volume, path,
  reference) and what it was (kind, size, deleted, its times, and with `--hash` its SHA-256). Both are chained like
  every line, so a note changed later shows in `case verify`; `cdexp case notes` lists them. The same through the
  API (feature `case-notes`): `POST /api/case/note`, `POST .../bookmark`, `GET /api/case/notes`. In the GUI,
  **Notes** in the title bar while a case is open, and **Bookmark…** on a file's or folder's right-click menu.
  `case report` lists the bookmarked entries and counts the notes, without copying their text.
  A note or bookmark written through the API by someone other than the examiner (an agent through the MCP
  server) carries `written_by` (feature `case-written-by`), shown by `case notes`, the GUI and `case report`.

### UFS: inodes and folders prefetched before the walk (2026-12-03)
- A UFS1/UFS2 volume on a remote disk now fetches its inodes in use and its folders' blocks in four parallel
  batches before listing it (`planners.ufs_metadata`), from the cylinder group summary and each group's inode
  bitmap. Indexing a 128 MiB image of 4,800 files with 50 ms per request: 4.1 s and 60.2 MiB before, 0.2 s and
  7.6 MiB now. Bounded against a crafted superblock (groups, inodes, folder sizes, 256 MiB in all).

### Python 3.14: dissect's read size pinned, and Zstandard's own errors caught (2026-12-03)
- Python 3.14 raised `io.DEFAULT_BUFFER_SIZE` from 8 KiB to 128 KiB, and dissect.util reads in blocks of it: on
  3.14 one damaged 32 KiB EWF chunk hid every file in its 128 KiB window (a floppy's whole folder), and the
  reference reader dissect.evidence read past an image's last segment. cdexp pins 8 KiB
  (`DISSECT_STREAM_BUFFER_SIZE`, unless set), so damaged evidence reads the same on every Python.
- 3.14's `compression.zstd.ZstdError` derives from `Exception` alone: a corrupt `.zst` escaped as it instead of a
  corrupt-archive error. Both found by the Linux ARM64 session, the first run on Python 3.14.

### A failed read while volumes are probed is said, not "no volume with a recognized filesystem" (2026-12-03)
- When a remote source's reads failed while cdexp looked for its volumes (an archive's detection catches the
  error), it said "no volume with a recognized filesystem", which reads as a verdict on the format. It says how many
  reads failed and that this tells nothing of what the volumes hold. Found by the Linux ARM64 session on NIST's
  carving archive.

### F2FS, ReiserFS and EROFS files' allocated bytes count whole blocks (2026-12-03)
- `find --allocated` and the API's `allocated` counted F2FS and ReiserFS runs in 2 KiB units (a disc's), so a partly
  filled last block counted short (174,000 bytes allocated as 174,080, not 176,128). Their runs are in whole blocks
  now, as ext's are. EROFS's too, and a file's tail EROFS packs beside its inode (in a block it shares) is counted by
  its bytes: a 162,000-byte file counted 159,744 before, its tail in no run.

### FAT32 with mirroring off is read from the FAT kept current (2026-12-03)
- A FAT32 volume can turn mirroring off and keep only one FAT current (BPB_ExtFlags). cdexp read the first FAT
  whatever it said, so with the second current a file's chain could come from a stale copy: the file cut short or
  wrong, a deleted file's clusters judged free when they were not. The FAT named current is read now, by the file
  reader and by the deleted-file checks; volume metadata says which.

### A RAID1 member disk lists its array beside it (2026-12-03)
- A disk that is a Linux MD RAID1 member is listed with the array read from it alone as volume `LABEL:md`, so a
  mirror's file system is browsed without naming the array; before, the listing only said how to open it with
  `md:DISK`. Other RAID levels need their other members and keep the hint.

### A VM's disk in a VMFS datastore opens by its descriptor (2026-12-03)
- `inner:DATASTORE#/vm.vmdk` opened the descriptor but not its extents ("this source has no folder of files beside
  it"), so a datastore's VMs could only be read through their -flat files. The extents are now found beside the
  descriptor in the same folder of the same volume, as an E01's segments are. An RDM is still refused by name.
- A snapshot or differencing disk inside another source (an ESXi snapshot in its datastore, a VMDK snapshot or a
  differencing VHDX in an archive) opens over its parent, found by the file name it gives beside it in the same
  source; it was refused ("its parent is needed"). Never looked for on this computer.

### SquashFS compressed with Zstandard is read (2026-12-03)
- dissect.squashfs looks for Python 3.14's `compression.zstd` or `backports.zstd`; on 3.13 every Zstandard
  SquashFS volume (common in recent distributions' images and snaps) was recognised and not read. cdexp gives it
  its own Zstandard decoder there. LZ4 and LZO were already read; fixtures now cover all five compressors.

### A disk whose first read fails is closed when the command ends (2026-12-03)
- A remote source that failed as cdexp probed its format (a server error on the first read) left the opened disk's
  audit log and page store open until garbage collection; on Windows its cache folder could not be removed
  meanwhile. Found by the Windows x86 session.

### VMDK: ESXi's snapshot extents, COWD (-delta) and SEsparse (-sesparse) (2026-12-03)
- A snapshot's descriptor naming a VMFSSPARSE or SESPARSE extent is read over its parent chain, as a SPARSE one
  was. COWD: 32-bit grain directories and tables of 4,096 entries. SEsparse (ESXi 6.5+, every snapshot on VMFS 6):
  4 KiB grains, 64-bit entries, zeroed and unmapped grains, cluster numbers stored swizzled. Neither is published:
  written from qemu's reader and checked against qemu-img on disks made by hand. An SEsparse snapshot whose journal
  is to be replayed is refused, as qemu refuses it.
- A -delta or -sesparse file opened by itself, without its descriptor, is read as the file it is, with a warning
  naming the descriptor when its whole header parses as such an extent; before, nothing was said. (A first version
  refused it; a commit security review: a header anyone can write must never hide a file's bytes.)

### Export: a rename's output name is said once, after all its reasons (2026-12-03)
- An export's progress said "written as NAME" after each reason a file was renamed, so the first reason read as if
  its rule alone made the name (on Windows: trailing dots dropped, "written as trailing_ (ref 80)", where the suffix
  came from the name clash). The name now follows the last reason only. The manifest's notes are unchanged.

### Tests: the AFF4 reference images fetched where none is copied (2026-12-03)
- With `CDEXP_NETWORK_TESTS=1`, `tests/test_aff4.py` fetches the AFF4 Canonical Reference Images from their GitHub
  repository at a pinned commit, each checked by its SHA-256, so its 9 reference tests run without a hand-made
  copy (owner's choice). One of them left two files open, unseen while it skipped; it closes them now.
- The same for Digital Corpora's two L01s: fetched and checked by SHA-256, then every file and folder compared with
  libewf's export of them through a digest kept in `tests/fixtures/l01-ngdc.json` (9,219 and 13,867 files).

### HTTPS: the CA bundle is loaded once per process (2026-12-03)
- Every new HTTPS connection had urllib3 read requests' CA bundle again: about 0.3 s of CPU a connection with
  python.org's Windows x64 build (OpenSSL 3.0), 90% of a new connection's cost, and remote reads open up to 16 at a
  time. Sessions now share one SSL context holding the same bundle, so verification is unchanged; a bundle named
  with `REQUESTS_CA_BUNDLE` is still used as before. Measured and reported by the Windows x86 session.

### Zstandard files of several frames read by their frames (2026-12-03)
- A `.zst` of several frames (pzstd's, the seekable format's, concatenated files) of 8 MiB and more is read by its
  frames: each is found by walking its block headers, and a read decodes only its own. Skippable frames are passed
  over, as zstd passes over them (the one-pass reader stopped at the first one and called the rest trailing data,
  so a frame after one was not read). A file of one frame, what `zstd` writes, is read in one pass as before.
- A commit security review of both: a block or frame whose index or header gives no data was left out unread, so
  what it held was hidden; and a read that stopped at a frame's size could leave its checksum unread (where the
  checksum started on a 4 KiB boundary of the input). Such a block or frame is decoded once and must hold nothing,
  and a read reaching a frame's end reads on to it, so the checksum is checked.
- Skippable frames are passed over everywhere now, found by the Windows ARM64 session: a .zst that starts with one
  (pzstd writes one before every frame) was not taken for Zstandard at all, and under 8 MiB the one-pass reader
  still stopped at one between frames.

### xz read by its blocks (2026-12-03)
- A member late in a large `.tar.xz` (8 MiB and more) was reached by decompressing everything before it, every
  time. xz streams end with an index of their blocks; cdexp now reads it from the file's end and decodes only the
  block a read is in. Each block is held to its own check and to the sizes the index gives, so an index that lies
  is an error, never misplaced data. xz 5.4 and later write blocks by default (24 MiB of data each at the default
  level), as does `xz -T`; a file of one block gains nothing. A file whose indexes cannot be read this way is read
  in one pass, as before.

### Windows: cdexp starts in a process with no home folder (2026-12-03)
- Started without `USERPROFILE` (a service, a scheduled task, a launcher with a minimal environment), cdexp stopped
  with a traceback before reading its arguments, even with `CDEXP_CONFIG` and `CDEXP_CACHE` set. It now starts
  when both are set, and otherwise says to set them. `GET /api/info`'s `home` is null in such a process.

### Archives: a running tool is looked at four times a second (2026-12-03)
- An external tool's time was checked once a second, so a tool under a second past its time could end unseen. A
  test's tool did, about one run in six on Windows 11 x64; the test's tool now writes long past its time as well.
- The suite under the rule that a file left open fails its test: no such failure on Windows 11 ARM64 or x64.

### bzip2 by its blocks: the stream's CRC is checked too (2026-12-03)
- The block index checked each block's CRC and not the stream's, which says the blocks are these, in this order. A
  file with a whole block taken out, repeated or moved read as sound through the index, where bzip2 refuses it.
  The index's build now compares each stream's CRC with its blocks'; a file that fails goes to the one-pass
  reader, which reports it as corrupt. NIST's 233 MB carving archive (399 blocks) indexes as before.

### Examination record: a GUI request's line is written before its reply (2026-12-03)
- The GUI wrote a request's line in the case's examination record after it had sent the reply. A client that had
  its answer and at once closed the case, or read the record, could find the request missing: the line went
  nowhere, or after the close. Seen once on a loaded Windows 11 ARM64 machine (a test's line was lost). The line
  is now written before the reply's body; a download's, with its SHA-256 and size, after its last byte and before
  the chunk that ends the body. A reply cut short is recorded when the request ends, as before.

### Releases: a junction in a release folder is a link (2026-12-03)
- `check_sums` (a release folder against its signed SHA256SUMS) refused symbolic links but took a Windows junction
  for a folder, so a listed file could be read through one from outside the release. Any reparse point is a link
  now. Found when the tests first made junctions: where Windows refuses a symbolic link to a folder, the tests
  make a junction (so the linked-folder guards run on every Windows machine; they hold with both, Windows 11
  ARM64), and the release's symlink test runs on Windows wherever links are allowed.

### Windows x64: a whole CI run passed; folders are removed past read-only files (2026-12-03)
- `tools/ci.py run` passed whole on Windows 11 x64 at 8db8aaef (suite 3,920 passed and 0 failed, 14 of 15
  validation reports met, the GUI sweep 437 of 437), as it had on Windows 11 ARM64 at a3a2981a (docs/platforms.md).
- `winpath.remove_tree` removes a folder past files marked read-only, which Windows will not delete and git's
  objects are: `rmtree` with `ignore_errors` left test repositories' `.git` folders in each run's temporary folder.
  `validation`, `reproduce`, `gcp` and the CI and release tools use it. `tools/ci.py` runs pytest with `-rs`, so
  its logs say why each test was skipped.

### Ex01: chunks of zeros are left out of scans (2026-12-03)
- An EnCase Ex01 keeps an all-zero chunk as a pattern, with no data in the file: whole-volume scans leave those
  out. With this every image format that records what it did not store says so; an E01 stores every chunk.

### Tests: a file or connection left open fails the test that left it (2026-12-03)
- `ResourceWarning` is an error in the suite, and garbage is collected as each test ends so the failure is that
  test's own (docs/testing.md, "Files left open"). A whole-suite run that collected after every test pinned the 21
  leaks that were left to 15 places: 14 in tests (connections opened with sqlite3's `with`, AFF4 containers and
  zip files, two module fixtures) and one in cdexp: the listing of an archive read a symlink's target and left
  the member open, a temporary file where an external tool had unpacked it. All closed. Self-serve item 6, done.
- `tools/ci.py` no longer passes `-W default`, which would have turned the errors back into warnings.
- The first whole run under the rule (3,919 passed, 4 failed) found four more, each a file opened inside an
  expression and dropped during the test, which a collection at the test's end cannot see: closed.
- `tools/ci.py`, `tools/release.py` and the tests' fixture helper remove their folders by the long-path form on
  Windows (`winpath.tree_path`), as `validation` and `reproduce` do: a plain `rmtree` with `ignore_errors` leaves
  what lies past 260 characters, and says nothing.

### Windows: no text is read in the locale's encoding (2026-12-03)
- Fifteen subprocess calls in cdexp and its tools read their output in the locale's encoding (git, pytest,
  PhotoRec, gcloud, tar, ssh-keygen): cp1252 on Windows, which turns non-ASCII names into other letters and fails
  on bytes it does not define. All name UTF-8 now; `validation --run` also asks pytest for UTF-8 output. A test
  reads cdexp's and tools' source for any text read or write with no encoding. Two more tests close what they
  open (a SQLite connection left by `with connect(...)`, which commits and does not close; a manifest read).
- docs/platforms.md and TODO.md record the first whole `tools/ci.py run` on Windows 11 ARM64.

### Images whose own file is sparse (2026-12-03)
- A VHD, VHDX, VDI, qcow2 or VMDK asks its own file what it stores for each stored run, so a fixed or
  preallocated image written with holes is not scanned where the file never wrote: its map calls every block
  stored. A fixed VDI copied sparsely gave its whole range before. Through a file that cannot say, nothing changes.

### Archives: an external tool's time goes with the member's size (2026-12-03)
- The time bsdtar, 7-Zip or unrar is given went with the archive's size alone, so a small archive holding a large
  member stopped a correct tool: the 594 kB RAR 7 fixture's 4.4 GB member takes unrar 47 s on Windows 11 x64, and
  it was stopped at 30 ("unrar did not finish in time"). A tool that keeps writing now goes on, for the time the
  member's size allows on top of the archive's; one that writes nothing for the archive's time is stopped, as
  before. Its output was already held to the member's size. Found by the first x64 run of the Windows x86 session.
  The extra time is earned by the bytes the tool has written, not promised by the size the archive's header
  declares, and never passes six hours: a crafted size cannot buy time, nor a trickle of output keep a tool
  alive (the commit security review of the first version).
- tests/test_carve.py looks for `photorec_win` as cdexp does: with TestDisk installed on Windows every PhotoRec
  test skipped.

### reproduce: ten probes of analyses and volume metadata (2026-12-03)
- `cdexp reproduce` also runs `volinfo`, `check-volume`, `check-times`, `nonzero-map`, `ext-deleted`, `ext-journal`,
  `xfs-deleted` and `xfs-log` on the test images (29 probes, were 19: listings, exports and image checks only).
  Three runs on macOS, one in another time zone: no unexpected difference. The platform comparisons in
  docs/platforms.md were made with the 19; the new ones are to be compared on Windows and Linux.

### Apple disk images, sparse images and bundles, Parallels disks: say what the image stored (2026-12-03)
- Whole-volume scans (`mlog`, `nonzero-map`, `free-search`) leave out what these images never stored: a DMG's zero
  and ignored chunks (hdiutil writes a volume's free space as one), a sparse image's or sparse bundle's bands never
  written, and an expanding Parallels disk's clusters no image of its chain holds. Before, they gave their whole
  range and its zeros were read. On the fixtures every byte left out is read and is zero. Asking a bundle which
  bands it stores neither counts them as bands read as missing nor keeps a later read from counting them.
- A DMG whose chunk tables overlap (not something hdiutil writes) is read by one rule, the chunk that starts later
  from where it starts, whatever position a read begins at: before, the same sectors read as zeros or as data
  depending on where the read began. A scan is told all of such an image may hold data. Both from the commit
  security review of the first version, which would have let a zero chunk laid over a stored one hide it from a
  scan.

### API: feature `xfs-log-volume`; tests close what they open (2026-12-03)
- `GET /api/info` declares `xfs-log-volume` for `xfs-log`'s `log_volume` (the option is older and declared no
  feature, so a client could only infer it; asked for by the MCP server).
- Seven of the suite's 17 ResourceWarnings: the secreview RAR, archive and terminal tests close the members and
  the manifest they open. Those three files pass with `-W error::ResourceWarning`.

### Validation: a test that cannot be collected costs its requirement, not the run (2026-12-03)
- `cdexp validation --run` reran without the tests pytest could not collect (a test file skipped as a whole where
  an optional package is missing), where before pytest ran nothing and no report was written. The requirement is
  then "not tested", with pytest's line among the report's anomalies and under `procedure.not_collected`.

### bzip2 archives are read by their blocks (2026-12-03)
- A `.bz2` or `.tar.bz2` of 8 MiB or more is read through an index of its blocks (each block's bit offset and
  decoded size, found in one pass on several threads and saved in the cache), so a member costs its own blocks,
  not everything before it, and reopening the archive decompresses nothing again. On NIST's carving archives: 40
  pictures out of 233 MB in 17 s (259 s before), one 137 MB image out of 1.5 GB in 32 s (216 s), and
  `cdexp carve 'inner:ARCHIVE#/images/X.dd'` in 5 s (over ten minutes). Each block's CRC is checked by libbz2 as
  before; a stream's combined CRC is not. A place where the block magic occurs inside a block's data is passed
  over; a file cut short or damaged is an error, as before.
- The index's build is bounded and can be stopped: a block is tried at no more than 16 ends within the span a
  block can have, the failed tries of a file are limited, and the caller's progress hook is called between batches,
  so a cancelled index job stops there. A file that cannot be indexed is read in one pass as before, under that
  reader's checks (the commit security review found the first version's retries unbounded and its build deaf to
  cancelling; fixed the same night). Decodes thrown away when a batch loses its place count against the same
  budget, the hook is called on decodes done as well as on output, and a span larger than a block can have is
  not decoded at all (the review's second pass).

### Validation: NIST's carving images are read from NIST's server (2026-12-03)
- The carving validation (carve-4) no longer needs CFReDS' images downloaded by hand: with `CDEXP_NETWORK_TESTS=1`
  cdexp itself reads the seven images, their logs and the source pictures out of NIST's archives by URL, checks
  each against the SHA-256 in `tests/fixtures/cfreds-carving.json`, and keeps them for the next run. The image
  carved is checked against that SHA-256 in every case, a local folder's too. The owner's instruction: a product
  that reads disks where they are should not need its validation data fetched by hand (docs/testing.md).
  First run over HTTPS, on Windows 11 ARM64 with PhotoRec 7.3-WIP: all seven cases passed; complete pictures
  and thumbnails the same as PhotoRec 7.2 on macOS in every image, no false positive; 7.3-WIP carves fewer
  incomplete fragments (docs/platforms.md).

### Validation: export-6, and the black-box export test follows the manifest's new rows (2026-12-03)
- The full local CI at 314e1140 (3,896 passed, 1 failed; validation all met or partly met; the GUI sweep 437 of
  437) found one test behind the change of 2026-12-02: the black-box set asserted that a file which failed to
  copy has no manifest row. It now asserts the `NOT EXPORTED` row, listed under "Amendments" in
  tests/blackbox/README.md (a developers' change to the independent set). Requirement export-6 says it, and
  cli.md's `cp` errors paragraph.

### Local CI runs on Windows; README additions from the Windows proofread (2026-12-03)
- `tools/ci.py` runs every step under the interpreter that runs it, instead of `ROOT/.venv/bin/python`, which a
  Windows venv does not have: its first Windows run died in its first step and left an empty run folder. A step
  that cannot start is now in the record (`did_not_run`), the other steps still run, and the run does not pass.
- README, Windows: the winget commands for python.org's ARM64 Python and TestDisk, where RARLAB's UnRAR comes
  from, long paths counted in UTF-16 units, and the MCP server. Each checked on the Windows 11 ARM64 laptop.

### GUI: a refresh right after an image unlock does not derive the key again (2026-12-03)
- The page asks for a refresh right after a successful unlock, and `refresh` took a disk whose layout was not read
  yet for a raw image that may have been misread, and reopened it: an encrypted image's key derivation ran a
  second time (37 s after the 37 s unlock on Windows 11 ARM64, past the GUI sweep's wait, which is how it was
  found; a few seconds on any machine). A disk is reopened for that reason only when its layout was read and
  says raw. test_qcow's check makes the page's requests in the page's order.
- Folders are walked and removed by their extended form on Windows however short they are (`winpath.tree_path`):
  `io_path` extends only a path that is long itself, so `rmtree` below a 171-character folder still left long
  children behind.
- tests/test_lzfsepy.py tests the Python LZFSE decoder with results written down from Apple's library
  (lzfse-vectors.json), so it runs where the package is missing: the bounds were tested only in a file that skips
  there. The GUI sweep keeps reading its server's output (an unread pipe fills at about 4 KB on Windows).

### LZFSE without Apple's library; Windows prerequisites and the ARM64 section (2026-12-03)
- LZFSE-compressed DMGs are read without the `lzfse` package, which has no wheel for Windows on Arm: decoded in
  Python (`cdexp/lzfsepy.py`), the same bytes about 200 times slower, where before the image was refused. It uses
  dissect.util's tables with one output buffer through the stream: dissect.util 3.24's own decoder refuses a match
  that reaches into an earlier block (one chunk in six of an hdiutil DMG). APFS files compressed with LZFSE get the
  same decoder where the library is missing. tests/test_dmg.py no longer needs the package, so
  `cdexp validation --run` runs on Windows on Arm (its module-level skip ended the whole run with exit status 4).
- The Python decoder holds every block to the size its header declares and to its caller's limit while it
  decodes (64 MiB where the caller names none), refuses counts LZFSE does not allow, and an LZVN block larger than
  LZFSE writes: its first version checked the limit only between blocks, so one crafted block could fill memory
  (found by the commit security review, fixed the same night, before any release).
- README: a Windows section (NanaZip as the 7-Zip to install, the owner's instruction; paths, shells, long
  paths) and a "Windows 11 on ARM64" section; docs/platforms.md has the same, with the first full run's numbers.
- `validation` and `reproduce` remove their work folders through long paths (28 items stayed on Windows, silently).
- Tests: the encrypted-zip maker takes `7z` as well as `7zz`, and makes the ZipCrypto archive with 7-Zip where
  Info-ZIP's `zip` is missing (Windows); the quoted-URI test uses no `?` in a folder name on Windows.

### Windows: deep cache and configuration folders; an unlocked image is not opened twice (2026-12-03)
- A `CDEXP_CACHE` or `CDEXP_CONFIG` folder 120 characters deep or more is taken in its extended form on Windows,
  so every path below it takes long paths: under a 223-character cache, `ls` failed making the disk's cache folder
  (WinError 206). A test runs add, ls, cp and the GUI's start under folders that deep.
- The GUI keeps the disk it opened to check an image's password (LUKS qcow2, AFF4, AD1): the next request opened it
  again and ran its key derivation again, seconds of dead time after the right password (35 s where the
  interpreter's OpenSSL is slow). The encrypted-qcow2 GUI test takes 9 s, was 16 s.
- test_emoji reads its exported copies through `io_path` (120 UTF-16 units of emoji are a long path on Windows).

### VDI: say which blocks the image stored (2026-12-03)
- A VirtualBox VDI's free and zero blocks are left out of whole-volume scans (`mlog`, `nonzero-map`,
  `free-search`), from its block map, with a snapshot's parent's stored ranges where it leaves a block to it.
  Before, a VDI gave its whole range and its zeros were read.

### Record: a GUI job that outlives its case still ends in its record (2026-12-03)
- A case closed from a terminal while a GUI job of it ran left that job with no end line, and `case report` listed
  it as not ended. Its end is now written into that case's record, marked `after_case_closed`, the chain unbroken;
  a case opened since is not written to.

### Windows: long paths counted as Windows counts them, SQLite included; four more from the full run (2026-12-03)
From the first full suite run on Windows 11 ARM64 (3,760 passed, 22 failed at 767d07f4; 15 still failing after the
fixes above, all handled here):
- Long paths are measured in UTF-16 units on the absolute path: a path of emoji under a short-looking relative
  folder was not extended (test_emoji's export failed). Every SQLite database (the index, the GUI's state, owner
  tables, hash sets) is opened through the same rule: an index under a deep cache folder could not be opened.
  The GUI's read-only check of an index quotes its path in the `file:` URI: a `?` or `#` in a folder's name broke
  it, on any platform.
- A tar GNU long-name or pax record that declares more than cdexp reads is refused at its header. Python 3.13.6 and
  3.12.12's tarfile reads such a record in pieces, so the cap no longer held: 168 MB for an 80 MiB name.
- A Postgres hash set's URL is checked before the driver loads, and a missing psycopg or libpq is said plainly
  (Windows on Arm gets psycopg without libpq).
- Tests: the release tests write locks as bytes (CRLF on Windows broke six); the encrypted-qcow2 GUI test waits for
  a slow PBKDF2. README: use python.org's Python on Windows on Arm, whose OpenSSL is much faster than uv's.

### Exports: a name too long for the examiner's disk is shortened (2026-12-02)
- A name longer than the examiner's file system takes (255 UTF-16 units on NTFS, 255 UTF-8 bytes on APFS and
  ext4) is shortened, its extension kept, with `~` and 8 hex digits of its SHA-256 so names that share a beginning
  stay apart; the manifest's notes say so. Before, a 255-letter Cyrillic name from an NTFS image could not be
  exported on a Mac or Linux (510 bytes), and on Windows a full-length name that gained a `_` or ` (ref N)` failed.
- A fixture of such names, `ntfs-longnames.vhd.xz`, made on Windows (`make-ntfs-longnames.ps1`): every file exports
  whole on macOS and Windows, renamed as each needs. The console's rename note names the path below the export
  folder (`_CON\inside.txt`), not the file's name alone.
- On Windows every private file (exports, manifests, keys, records) is made through the extended path form when
  long (`private.create`, `private.open_new`), so no caller can miss it: a 255-unit name under any folder passes 260
  characters (found by the Windows 11 ARM64 run of the test above).

### Windows: an export onto FAT or exFAT says its files are readable by every user (2026-12-02)
- Exported files are private to the examiner through their access lists; a FAT or exFAT stick keeps none. `cp`
  and the GUI's Export now say so once (GetVolumeInformationW) rather than writing there silently. The export is
  not refused: copying evidence onto a stick can be the point.

### `carve` on Windows: PhotoRec runs as the examiner (2026-12-02)
- TestDisk's Windows build asks for administrator, so `cdexp carve` failed with WinError 740 from a normal
  process. cdexp now starts it with `__COMPAT_LAYER=RunAsInvoker` and no stdin, and finds `photorec_win.exe` on
  the PATH by that name. A configuration or cache folder on FAT or exFAT now warns that nothing private (saved
  disks, keys, records) is saved there, not only keys. Both from the Windows 11 ARM64 install test.

### Exports: every file has a manifest row, and deep case folders work on Windows (2026-12-02)
- A file `cp`, `collect` or the GUI's Export could not copy now has a manifest row, its `notes` beginning
  `NOT EXPORTED:` with the reason, and no size, hashes or output. Before, it was named on the console only, so the
  manifest of an incomplete export looked complete. `cdexp case report` counts such rows apart. On every platform.
- On Windows, copies, their folders and the manifest whose paths reach 240 characters are made through
  extended-length paths (`\\?\`), so a deep case folder works with LongPathsEnabled off (the default). Before,
  exporting a Dedup ChunkStore tree into an ordinary case folder failed for 7 of 54 files (Windows 11 ARM64).
- docs/user-guide/cli.md's manifest table was split by a blank line, so its `tool_version` row did not show.

### Windows: the machine's memory and a sparse file's holes (2026-12-02)
- RAR 7 members with a dictionary over 4 GiB are tried on Windows too: the machine's memory comes from
  `GlobalMemoryStatusEx` (there is no sysconf), where before it was unknown and every such member was refused.
- A sparse local image's holes are skipped on Windows too (`mlog`, `nonzero-map`, `free-search`): asked of NTFS
  with `FSCTL_QUERY_ALLOCATED_RANGES`, a page at a time; a file not marked sparse, or a volume that does not
  answer, is read whole as before. The paging is tested with a stand-in on any platform; the call itself on Windows.
  Part of making Windows 11 a first-class platform (TODO.md).

### README: how to install (2026-12-02)
- An Install section: not on PyPI, so from a checkout; the Python versions; a venv; the extras; where the commands
  are on Windows; that the GUI comes built; PowerShell or cmd rather than Git Bash. The extras' install lines
  name the checkout (`uv pip install -e ".[aws]"`) instead of a PyPI package that does not exist. The package
  description names Google Cloud and disk images. From the Windows 11 ARM64 install test's notes.

### Tests: two Windows differences (2026-12-02)
- `test_a_command_killed_before_it_ends_leaves_its_start_line`: the child prints its own pid, which the record
  must name and which is killed. On Windows a venv's `python.exe` runs the interpreter as a child of its own, so
  Popen's pid was the launcher's (3360 against 27144 on Windows 11 ARM64).
- `test_download_error_after_headers_fails_the_download`: on Windows the reset can drop the status line too
  (`WinError 10054` from `getresponse()`); the test accepts that there only (docs/platforms.md).

### `gui --exit-on-stdin-eof`: children no longer get the parent's pipe (2026-12-02)
- With `--exit-on-stdin-eof`, the watcher keeps its own copy of the stdin pipe and file descriptor 0 becomes the
  null device, so no process cdexp starts (git, bsdtar, PhotoRec, az, ...) inherits the pipe. On Windows a child
  probing that pipe blocked while the watcher's read was pending: `git status`, run for the build stamp, kept
  GET /api/info from answering until the pipe closed, so the MCP server, which passes the flag, could not start
  cdexp. `checkout_dirty` also gives git the null device itself. A test checks a child's stdin before and after
  (it fails without the change, on macOS too). Found on Windows 11 ARM64.

### Windows on Arm: the locks install from wheels alone (2026-12-02)
- `awscrt` (`[aws]`), `lzfse` (`[apple]`), `indexed-gzip` (`[gzip]`) and `psycopg-binary` (`[postgres]`) have no
  Windows ARM64 wheel, and `pip install --require-hashes -r requirements.lock` failed there building them. Their
  requirements now skip Windows on Arm, where `[aws]` installs plain `boto3` and `[postgres]` plain `psycopg`. Left
  out there: `aws login` credentials, LZFSE-compressed DMGs, saved gzip seek points and a bundled libpq
  (docs/platforms.md). A binary-only dry run of both locks for Windows ARM64 and x64 succeeds; the earlier lock
  stopped at `awscrt`. No other pin changed.

### Installs on Windows on Arm: `cryptography` 51.0.0 (2026-12-02)
- `requirements.lock` and `requirements-test.lock` pin `cryptography` 51.0.0, was 50.0.2. 50.0.2 has no Windows
  ARM64 wheel, so installing from the locks there built it from source and failed; 51.0.0 has one. Nothing else in
  the locks changed. The tests of what uses it pass on 51.0.0 (AD1, AFF4, qcow2, archives, LUKS, APFS, encrypted DMGs and
  BitLocker's FVE fix): 424 passed, 13 skipped (fixtures and network only). Reported by the Windows 11 ARM64
  install test on the owner's new laptop (docs/platforms.md).

### `carve`: pictures carved by PhotoRec (2026-11-25)
- **`cdexp carve DISK [-v LABEL] --out DIR`** carves JPEG, PNG, GIF, BMP and TIFF pictures with PhotoRec, CGSecurity's
  carver, run with no prompts (the owner's decision: an established, independently tested carver rather than one of
  cdexp's own). cdexp gives it the disk's or the volume's bytes as cdexp reads them (a raw image as it is; anything
  else through a temporary sparse copy), maps each carved file's runs from PhotoRec's `report.xml` back to the disk
  and the volume (trimmed to the file's own bytes), hashes it, and writes its row in `cdexp-manifest.csv`, with the
  PhotoRec version and the disk bytes in the notes. Embedded JPEG thumbnails are listed too. The report is read with
  defusedxml, and a name PhotoRec would not give is refused.
- **A `carving` validation report**: on pictures at known offsets, every file's runs read back give its bytes; on
  NIST CFTT's eight graphic carving images (CFReDS), PhotoRec 7.2 matches NIST's published PhotoRec 7.0-WIP results on
  the contiguous (47 of 47 complete), braided and shifted (nothing found) images, with no false positive in any.
  Two new limits in the register: `carve-sector-aligned` and `carve-fragments`. Each check removed (the runs'
  trimming, the volume's start, the thumbnails) fails a test.

### Local CI (2026-11-25)
- **`tools/ci.py run`**: the suite in four parts with the disk guard and unclosed files counted, every validation
  report compared with the last run's, and the GUI sweep, with a dated record of each run in
  `~/.local/share/cdexp-ci` (the owner's decision: local CI, not GitHub's). docs/testing.md, "Local CI".

### Release pages (2026-11-25)
- **`tools/release.py publish`** makes a built, verified and pushed tag's release page on GitHub and Forgejo (the
  owner's decision): the notes up to their Changes section as its text, and the wheel, the sdist, `SHA256SUMS`,
  its signature, the whole notes and the release folder as an archive as its files. v0.1.0's page is published on
  GitHub; Forgejo's needs an API token in 1Password.

### The GUI asks before downloading a file matched to a known-bad hash set (2026-11-25)
- **Once a Hash sets analysis matched a file to a known-bad set, the folder view marks it known-bad and downloading
  it asks first**, naming the set: Cancel downloads nothing (the owner's decision). **Settings** in the title bar
  turns the question off; it is on in a fresh install, kept in the configuration folder (`gui/settings.json`; a
  missing or damaged file gives the default), and a change is recorded with a case open. The API refuses such a
  download with `409 known_bad` until the request confirms (`confirm_known_bad`), ticketed or not; `ls` and `find`
  rows carry `known_bad` (feature `known-bad-confirm`). Tested through the API and in the GUI sweep; either check
  removed fails its test.

### dedup: `in delete log`, not `deleted` (2026-11-25)
- **`dedup`'s `status` value `deleted` is now `in delete log`**: what the chunk store records, not an inference.
  Windows' delete log lists a stream whose file was deleted or rewritten (its new data in another stream), so
  `deleted` said more than is known (the fact-versus-inference audit, C-118 15.2). The summary's count key and the
  note follow. A client matching on `deleted` must match `in delete log` (feature `dedup-in-delete-log`).

### Archive members' temporary files are closed when read (2026-11-25)
- **A RAR member is decompressed into a temporary file, and so is an external tool's output (bsdtar, 7-Zip,
  unrar); `cat`, `cp` and the GUI's downloads left it open until the garbage collector closed it**, and on
  Windows an open temporary file stays on disk until then. Reading a member through `files.stream` now closes its
  handle (an archive member's handle is its own), and the RAR decoder closes the file on every error, not only a
  decoder's own (a read that failed part way, a size that differs, a cancel); an external tool that does not start
  closes its two. Found by tracing where each unclosed file was allocated (tracemalloc): 33 such files in the
  archive tests, now 0 that cdexp leaves. Two tests fail with either close removed.
- The tests close their HTTP servers' sockets (`server_close`, 29 places) and the archive files they open: the
  ResourceWarnings of the 40 test files that had them fell from 216 to 82. `check-archive` closes each member it
  checks too (a RAR member's temporary file was left to the collector there). A second round (module fixtures'
  disks and indexes, test files read with `open()`, SQLite connections a `with` committed but did not close), and
  a third: RAR 5's check of a checksum stored as a MAC (`check-archive`, `stat`) and the archive password probe
  read the member without closing it (a test fails with the MAC check's close removed). A whole-suite run: 3,859
  passed, and 21 ResourceWarnings where 216 were.

### Validation: deleted files on NTFS and ext; free-search's skip (2026-11-25)
- **A `deleted-ntfs-ext` report** (`cdexp validation`): deleted, renamed and moved names from NTFS directory index
  slack, a deleted NTFS file indexed as deleted, deleted ext inodes with their times, a deleted ext file's name and
  data from the journal, and reused blocks or inode slots refused. Its datasets are ntfs-3g volumes and an ext4
  deletion the tests make as ext4 makes one: the report says Windows and Linux made neither. The index-slack test
  records its ground truth (25 of the 40 deleted names; ntfs-3g overwrote the other 15 when it shifted the index).
- **`search` gains search-5**: skipping blocks an image never stored changes no hit. Both reports met, and two
  runs compared the same (23 outcomes).

### The GUI's About box names the exact build (2026-11-25)
- The About box showed the bare package version (`0.1.1.dev0`); it now shows the build `cdexp about` and
  `--version` give, with its commit and `.dirty` when the code had changes on top of it (`GET /api/info`'s
  `about.version`). The GUI sweep checks the dialog against `/api/info`'s build.

### The limits register: every reported limit has a test (2026-11-25)
- The four limits whose report no test showed now each have one (tests/test_limits_reported.py), named in the
  register: a cloud files placeholder is refused, not read as zeros (a hydrated one reads as usual); rpm's
  Berkeley DB is a problem in `packages`' notes; a qcow2 naming an external data file or extended L2 entries is
  refused by name; and a deleted ReiserFS or F2FS file's runs that a live file holds are flagged (`live_overlap`).
  Removing the rpm or qcow2 report fails its test.

### Releases: a module imported inside a function that ran is attributed (2026-11-25)
- **A constants-only change to a module imported inside a function counts against the functions whose tests ran
  that function** (`release.function_imports`): the code map names each code object a function's tests ran by
  file and first line, so the imports in exactly those bodies are followed, with what the imported files import at
  module level. Its module-level code runs at the first such import in the process, which may be under another
  function's test or before the tracer, so it had been listed as no function's. An import in a function no test
  ran is still not followed. A test fails if every function's imports are followed, or none.

### qcow2 and VMDK images say which blocks they stored (2026-11-25)
- **qcow2's L1 and L2 tables and a sparse VMDK's grain tables now answer `sparse.data_ranges`**, a piece at a
  time as VHDX does, so `mlog`, `nonzero-map` and `free-search` skip their unwritten clusters and grains: stored
  and compressed clusters count, zero clusters and unallocated ones with no backing file do not, and a backing
  file's or snapshot parent's stored ranges count where a cluster or grain is left to it. A composite VMDK answers
  extent by extent (a ZERO extent none, a flat one what its file stores). Tables that cannot be read give the whole
  piece, so the read says why. On each qcow2 and VMDK fixture every byte left out reads as zero, and less than half
  of each disk is left in; a raw backing file that cannot say counts whole. Treating a backing file's or parent's
  clusters as zeros fails those tests. Not covered by a fixture: a composite VMDK snapshot.

### free-search skips what an image never stored (2026-11-25)
- **`free-search` reads only the stored parts of each piece of free space**, with the zeros on each side that a
  match and its 48 bytes of context could reach, when the image says the rest was never stored (a VHD or VHDX
  block never written, a hole of a sparse local file): those zeros match no text pattern, and a UTF-16 match
  running into them is still found whole. A `--hex` pattern that matches zeros alone reads everything, as before.
  The hits and their context are the same: compared on random data with unstored gaps and patterns planted across
  their edges, UTF-16 ones at odd offsets (a test fails if either margin is dropped). On a 300 MB sparse ext image
  the search took 0.25 s, was 8.5 s. A note says how much was left out. `evtx --free` searches the same way.

### The examination record: GUI requests and jobs that never ended (2026-11-25)
- **A recorded GUI request writes a `gui started` line before it is handled** (a ticketed download once its ticket
  is redeemed), and its line names it (`start_seq`). **A job a request started writes `gui job ended`** when it
  ends (done, error or cancelled), naming the same start line, with the job's id, kind and status: only the
  request that started a job was recorded, not whether the job finished. A job that ends before its request's
  handler has attached the record is written then, once.
- **`case report` lists the GUI requests and jobs with no end line**: the GUI stopped during a download or a job,
  or the case was closed while a job ran.

### `case report` lists the GUI's downloads, each with the hash of what was sent (2026-11-25)
- **Every download the GUI streams is hashed as it is sent**: a file's, a byte range's and a saved result's line in
  the examination record has `sent`, the `sha256` and `size` of the bytes sent and `complete` (false when the client
  went away or the read failed after the headers). Only a saved result's had them (feature `download-hashes`).
  They were first written into the line's `query` (3b3ace33), where a client could have put values of its own,
  and `case report` read them from there (the commit review's finding): they are kept apart now, and only `sent`
  is read.
- **`case report` lists them** after the exports, under the certification drafts: when, which disk, volume and
  file, the size and SHA-256 sent, and whether the response ended, a partial one marked. They have no manifest and
  the program does not know where the browser saved them, so the draft says to hash each saved copy and compare.

### Tests: what each test opened is closed before its folder is removed (2026-11-25)
- **A passed test's temporary folder was removed while its disks were still open.** Fixtures end in the reverse of
  their setup, and the fixture that closes what a test opened (conftest.py) is autouse, so it was set up first and
  ended last, after pytest had removed the test's tmp_path. macOS deletes an open file; Windows refuses, and pytest
  ignores the error, so the Windows run of 554de98a kept 9.0 GB of test_dedup's `damaged.vhd` copies and 6.0 GB of
  test_refs_reader's cache files. It is now set up after tmp_path, so it closes first. Counted on the Mac, the files
  still open in a folder as pytest removes it: 5 folders in test_dedup and 3 in test_refs_reader before, none after.
- **Module images are removed when their module ends** in the nine files that kept the most to the end of a run
  (test_vmfs, test_vhdx, test_refs_efs, test_refs1x, test_secreview_refs, test_xfs_btree_dirs, test_xfs_log,
  test_refs_truncated_delete, test_ext_metabg: 0.3 to 5.5 GB each, apparent size), and test_vmfs and
  test_refs_truncated_delete write theirs sparsely (test_vmfs wrote 4.1 GB of zeros). Each now leaves nothing. A
  whole-suite run on the Mac left 5.0 GB under its `--basetemp`, the smaller session and module images.
- `RangeHandler` moved from conftest.py to tests/rangehttp.py: test_vhdx imported it from `conftest` by name, which
  in a whole-suite run is tests/blackbox's conftest.py, and failed there.

### Releases: the sdist rebuilds the wheel; constants are attributed (2026-11-25)
- **`tools/release.py build` checks that the sdist builds the wheel it ships**: it unpacks the sdist, builds a wheel
  there with the same pinned backend, and stops unless every member matches, the build stamp apart (a build from
  the sdist has no `.git` to stamp from). An offline build of this tree's sdist gave the same wheel.
- **A change to a file's constants counts against the functions whose tests import it.** Module-level code runs as
  the tests are imported, before the tracer, so a constants-only change to a file none of whose code a test ran
  was listed as no function's. The release now works out, from the commit, which files each test file imports at
  module level (through the files it imports, the tests' own helpers included; not imports inside a function),
  and attributes such a change to those functions.

### Fact and inference: the rest of the analyses and the GUI (2026-11-25)
- **A second audit** (ISO/IEC 27042 8.2, FSR-C-118 15.2) of the analyses the first left out, and of the GUI's own
  text, found inferences worded as facts. Now hedged as the evidence allows: `packages`' installs "typed by hand"
  (a script writes the same line: "run outside the installer, by hand or by a script"; the summary key stays
  `installs_by_hand`); `exif`'s "changed after it was taken" ("likely saved again") and the camera's clock (the
  writer's: the camera's or the software that saved it); `sqlite`'s and `google-drive`'s deleted rows (an update
  leaves old cells too); `spotlight`'s deleted files (or moved off the volume); Windows Search's dirty database
  (likely running, or stopped without closing it); `sticky-notes`' Metafile and free-space traces; a directory's
  unnamed `$DATA` (most likely written by editing the MFT); `fat-orphans`' cause (or left by a reformat) and an
  overwritten FAT (or damage); `persistence`'s `last_used`; `doc-meta`'s `editing_time`; `installs`' bill of
  materials; Google Drive's "shared" (the client logged a share); and the GUI's hints for SetFileShortName and
  TxF. The derived columns are added to evidence-handling.md's "Recorded and derived". `dedup`'s `deleted` status
  is left as it is: its note says it means deleted or rewritten.

### Validation: three more functions, ground truth, and repeatability (2026-11-25)
- **Three more validation reports** (`cdexp validation`): deleted files on exFAT, XFS and UDF (`deleted`); AFF,
  AFF4, VMDK, qcow2, DMG and Ex01 images against an independent writer's or reader's hashes, or the image's own
  (`images`); and YARA rules and free-space search (`search`). 19 requirements; all met on macOS.
- **More ground truth:** the exFAT and XFS deletion tests and the free-space search test record expected and found
  counts, so their reports give false positive and negative counts.
- **`cdexp validation --compare RUN RUN`** compares two or more runs' reports: each requirement's status, each test's
  outcome and each ground-truth count, said to be a repeatability check (same build and platform) or a
  reproducibility one; it exits 1 when they differ. Two runs of the three new reports gave the same 38 outcomes.
- `--run --temp DIR` makes the folder when it does not exist (it failed with a bare FileNotFoundError).
- **The GUI sweep checks the suggested folders** of the export dialog and of an analysis that exports (Check volume):
  the home folder with its own separators, `cdexp-export`, the disk and the kind, and a UTC time with its `Z`,
  within two minutes of now. It had only opened the dialogs.

### Results saved from the GUI carry their provenance (2026-11-25)
- **Save as** saves `NAME.provenance.json` beside the results, as the CLI writes `OUTPUT.provenance.json` beside an
  `--output` file: the analysis, each volume it read, the job's times, the exact build, and the results' SHA-256
  and size (`GET /api/jobs/{id}/result/provenance`, feature `result-provenance`). With a case open, the download's
  record line has the SHA-256 and size of the bytes sent, and whether the download finished, so the record and
  the saved file can be matched.

### The examination record: a line as each command starts; the GUI shows the case (2026-11-25)
- **A command writes a line as it starts**, `command started`, with its command, options and start time; the line
  written as it ends names it (`start_seq`). A command that is killed (SIGKILL, a power cut, a crash) leaves the
  first line, where before it left nothing. `case report` lists each command that started and has no line saying it
  ended, with its process.
- **The GUI shows whether a case is open**: `Case: NAME · recording` in its title bar, with the record's file and
  the authority in its tooltip, or `No case open` (nothing is recorded then). A case opened or closed in a terminal
  shows within 30 seconds, or when the window gets the focus. `GET /api/case` (feature `case-status`).

### Whole-volume scans skip what an image never stored (2026-11-25)
- **`mlog` and `nonzero-map` no longer read the zeros of blocks an image never wrote.** A new `data_ranges` query
  (cdexp/sparse.py) asks each layer what of a range it stored: a VHD's or VHDX's block map (a differencing disk's
  parent for what it does not hold), a volume's window onto its disk, and a local file's holes (SEEK_DATA, on
  macOS and Linux). A layer that cannot say gives the whole range, and bytes past an image's end count as
  stored, so a file cut short still says the read ended early. A 4 MiB piece holding nothing stored is not read:
  the empty 50 GiB Dev Drive fixture stores 303 MiB, and test_refs_efs took 21 s on the Mac where it took 116 s.
  `nonzero-map`'s summary has `bytes_not_stored` (feature `nonzero-not-stored`), with a note.
- **The query is asked a piece at a time** (the commit security review of 23fae7ee): a VHDX whose blocks are partly
  present, with a sector bitmap that alternates, gave one range per 512-byte sector, and the scans built a whole
  volume's answer at once (about 100 million for 50 GiB, from metadata the image controls). Each scan now asks
  for one 4 MiB piece, the layers join touching ranges as they give them, and the VHDX reader gives neighbouring
  sectors with the same owner as one run, as the VHD reader does.

### Closing what is opened, across the whole suite (2026-11-25)
- **A command that stops on an error closes what it opened.** Commands closed their Session when they finished, but
  one that stopped on an error (a path not on the volume, a bad option) left its disk and index open until the
  process ended. Run in-process (the tests, a script), they stayed open, and on Windows an open file cannot be
  deleted. `cli.main` now closes, when it ends, the disks and Sessions its command opened; a disk its caller opened
  before is left to the caller.
- **What does not open is closed again** in four more places: a `Session` whose volume does not open (missing,
  locked or encrypted), an `md:` array or `vg:` volume group that does not assemble (the member disks it had
  opened), and an index file that is not a database (`index.Index`, and the GUI's `SharedIndex`).
- **An empty Android settings.db no longer stops the time zone finding.** SQLite raises MemoryError for an empty
  database, which the reader did not catch, and its connection was left open: now it is a note ("could not be
  read") and the zone from the property files is kept.
- **Every test closes what it opens** (`close_opened`, conftest.py, now for every test), and the black-box tests
  close the files they read. Over the rest of the suite the tests left 401 disks and 559 SQLite connections to
  garbage collection on the Mac; 48 are left, opened by fixtures shared across a file.

### Fixes from the Windows rerun at 5b5ea5f7 (2026-11-24)
- **GUI lines in the examination record could be out of order on Windows.** The GUI writes each request's line from
  its own thread. When two contended for the record's lock, msvcrt's `LK_LOCK` made the loser wait a whole second,
  and later requests' lines went in first, so the record's order disagreed with its times. Appends in one process
  now take turns on an in-process lock, the Windows file lock is polled every 10 ms (still up to a minute), and a
  line's time is taken under the lock, so the record's order is the order of its times.
- **The ReFS metadata-log scan read the volume 4 KiB at a time**: 13 million reads for a 50 GiB volume, on every
  `index` and `mlog` of a ReFS 3.x volume. It now reads 4 MiB at a time and finds the same pages (checked against the
  old scan on six ReFS images): 21.6 s to 17.4 s for the empty 50 GiB Dev Drive fixture on the Mac, and 12,800
  requests instead of 13 million on a cloud disk. Most of what is left is reading the zeros of the image's unwritten
  blocks (see TODO). The GUI test of that volume allows 300 s per job (81 s on the Windows laptop).
- **test_spaces left tens of GB behind on Windows** (35 GB after a passing run). Its cleanup deleted only the first
  instance of a parametrized pool (dual7/lrc11, dual8/9/10: up to 4.9 GB each unpacked), and it deleted while disks
  the tests had dropped were still open as uncollected garbage: on Windows an open file cannot be deleted, and the
  failure was ignored. It now keys each pool by fixture and param, collects garbage first, and warns about a folder
  it cannot delete. On the Mac: 0.94 GB left and 17.4 GB of deleted files held open before, nothing of either now.
- **What does not open is closed again.** A `spaces:` source that failed to open (a member with no pool partition,
  a member missing, an unknown space, a copy not there) left the member disks it had opened open, and an index
  build that failed or was cancelled (in the GUI, a job inside the long-lived server) left its SQLite connection
  open. On Windows both kept the files locked until garbage collection. Both are now closed on the way out.
- **Finding the zone of record left other volumes' indexes open.** To read another volume's system time zone, a
  CLI session (and each GUI analysis, which uses one) opened that volume's index and never closed it, and an index
  still being built was opened and dropped. Each is now closed once read.
- The tests close what they open: the GUI test servers close their disk library as `cdexp gui` does, and
  test_spaces closes the disks and member files each test opened (a `close_opened` fixture in conftest.py, for
  the disks, CLI sessions and indexes a test makes; test_dedup and test_refs_reader use it too). These files now
  end with no unclosed disk or index file. test_spaces ends with no ResourceWarning
  (Windows counted 42 unclosed disks, 7 member files and 182 SQLite connections).
- The tests delete the images they unpack: test_dedup and test_refs_reader kept theirs to the end of the run, in
  module-scoped temporary folders that pytest's "failed" retention does not remove (44 GB and 12 GB left on Windows
  at a18774b3). A folder that cannot be deleted is a warning (`fixturecopy.remove`, which test_spaces uses too).
  test_zone_of_record closes its in-memory indexes, and test_gui closes the GUI child's pipes and reads them as
  UTF-8, not the locale's code page (cp1252 on Windows).

### Fixes from the first Windows run of 0.1.0 (2026-11-24)
The Windows session ran 209 of the 212 test files on 0.1.0: 3,603 tests, 6 failed.
- **Validation reports had the wrong hashes on Windows.** `index.json` hashed each report's text with `\n` line
  endings, but text mode wrote `\r\n`. Reports (and `SHA256SUMS`) are now written as the exact bytes hashed.
- **The examination record could not be read during an append on Windows.** A Windows byte-range lock is
  mandatory, and the lock covered byte 0, so `cdexp case verify`, the case report or a viewer failed with "permission
  denied" while a command or the GUI was writing the record. The lock now covers a byte past the record's end.
- An archive member in RAR 7 compression gives the same advice ("install RARLAB's unrar to read it") whether or not
  bsdtar was there to try, as it is on Windows. A tool's error output is put into the message as one line.
- Two tests that could not run as written on Windows: one now skips there (a folder holding an open file cannot be
  removed), and one accepts the manifest's native path separators, which `reproduce --compare` already masks.

### Releases: the folder is bound to its tag, and "changed" is checked on both sides (2026-11-24)
From an independent review of the 0.1.0 release process (Codex), checked against the code; docs/releasing.md has
the details.
- `verify` checks the signature over `SHA256SUMS` before it reads anything else. It then checks that the signed tag
  is on the commit the folder names, and that the tag's message names this folder's `SHA256SUMS` digest
  (`Release-SHA256SUMS`). Before, two signed objects on different commits passed. It also checks:
  - that the wheel and sdist hold that commit's own `cdexp/` files, byte for byte, and that the wheel is stamped
    with that commit, clean;
  - that the locks are the commit's;
  - that every file a release must hold is there;
  - the validation reports.
- `verify` refuses symbolic links, special files, paths listed twice and paths that are not plain relative ones.
  It takes `--signers FILE` and prints each key's fingerprint, and the docs say how to trust the key the first time,
  and how to rotate it.
- A new `release.json` manifest names the version, the commit, the previous release and the build environment.
  0.1.0, which has no manifest, still checks under legacy rules.
- `build` stops unless pytest exited 0 and every function has exactly one "met" or "partly met" report with traced
  code. Before, only "not met" stopped it.
- `build` builds with a hash-pinned backend (the new `requirements-build.lock`), and installs and runs the built
  wheel.
- `build` signs and checks before it tags, and checks the tag before it keeps it. It works in a private folder
  moved to `--out` only at the end, so a failed build leaves no tag and no folder behind.
- An unsigned build is an "unsigned candidate", and its notes no longer claim a tag or a signature.
- The functions a release changed are also found from the previous release's code map (`--previous DIR`, checked
  in full first). So deleted code still counts, and so does code a function's tests reach before and not now. A
  function is also changed when its own test files change, and is "new" when it has no previous report. With no
  previous map, every function is "unknown", never "no". Changed files the tracer cannot see are listed.
- Lock entries are compared whole, under their markers, hashes included. 0.1.0's locks name `pillow` and
  `pycparser` twice, once for Python 3.10 and once for later versions, and only the later one was compared.
- Traced code is matched by its first line, not its name: Python 3.10 has no qualified names, so a changed method
  run under 3.10 was not matched.
- The wheel may hold only `cdexp/` and its `dist-info` (no `.pth`, `.data` or other names). Its entry points must be
  pyproject's and `RECORD` must give every member's hash. The sdist must be the commit's tracked files exactly. A
  tag's signature must be one SSH signature good for `cdexp-release`: git checks an OpenPGP block against the
  examiner's own GPG keyring. (From the commit security review.) A second review found both checks still parsed
  loosely. Now the tag is split the way git splits it, and its signature is checked by `ssh-keygen` itself, which
  enforces the name `cdexp-release`. A carriage return or a second signature block refuses it. `entry_points.txt`
  must equal, byte for byte, the text built from pyproject. A third review found `METADATA` unchecked beyond its
  version. Now its dependencies, extras and Python range must be pyproject's, with no direct URL and no unknown
  header, and `WHEEL` must be hatchling's.
- `prepare` sets the version in `cdexp/__init__.py` as well as `pyproject.toml`. 0.1.0's package reports
  `0.1.0.dev0+gda696402`, which names the right commit but not the release. The new wheel test in `build` found it
  on the first end-to-end run, and `verify` gives it as a note on 0.1.0.

## 0.1.0 (2026-11-24)

First development version. See [docs/research-log.md](docs/research-log.md) for how each piece was
measured and validated.

### `evtx` no longer calls an exported log's records unaccounted for (2026-11-24)
A log exported with `wevtutil epl` numbers its record headers from 1. It keeps the live log's `EventRecordID` in each
event, which Windows had counted from earlier records. cdexp compared that `EventRecordID` with the file header's
next record number, which counts the headers. So in an export of a log whose IDs did not start at 1, each record
was marked `recovered`, as written after the header's last flush, and a problem was reported. Now the record header's
own number is compared. Found when the Windows 11 fixture was made again on a VM renamed CDEXP-TEST. The committed
log names that computer, not the owner's own.

### `persistence` reads what Apple's cron and at write beside a Mac's jobs (2026-11-23)
These come from Apple's own cron and at source (research log 103):
- Each user's crontab is a `crontab` row, with the file it was installed from and when. The time is the Mac's local
  clock, from the comment lines crontab writes at the tab's top. The row also says when no local account has the
  tab's name.
- A tab that was not finished installing, left in `/usr/lib/cron/tmp`, is a row.
- Each at job gives the login that queued it, which is the person who typed `sudo at`.
- On APFS and HFS+, an at job says when atrun has started it.
- Batch queues are shown as batch.
- at's counter (`.SEQ`) is an `at counter` row, and job output in `spool` is an `at output` row.
- A note says that on newer macOS, Background Task Management's cron switch decides whether these jobs run.

The cron collector (`tools/mac-cron-collector`) is rebuilt to check these on a real Mac:
- It becomes root through `sudo` with its own password dialog, as the Wi-Fi collector does.
- It copies `.SEQ`, `spool`, `tmp`, the allow and deny files, and Background Task Management's store, with
  `sfltool dumpbtm`.
- It seeds a batch job too.
- Its checker compares the tab header's time with the file's.

Its run on a Mac with macOS 27.2.1 found no problems: the header, the `# mail` login, the batch queue and `.SEQ`
matched Apple's tools. A second run, with the app's Full Disk Access switched on, copied BTM's stores and found the
cron switch: `BTMSubsystemCron` in uid −2's store, `true` there. `persistence` reads it. A note gives its value, and
when it is off, every cron and at job says so. Both values were checked on that Mac, with Legacy Background Tasks
(the switch's name in Login Items & Extensions) on and off (research log 103).

The collector apps are now kept for later macOS releases. A rebuild moves the old build aside and stamps the commit.

### `network` reads the Wi-Fi counts' network names as macOS 27 writes them (2026-11-23)
In `com.apple.wifi.message-tracer.plist`, macOS 27.2.1 writes each network's name as `{length = N, bytes = 0x...}`,
not as the `<...>` form documented for older macOS. cdexp showed those keys as they were, so no name was right; now
it reads both. For a name over 24 bytes, macOS keeps only the first 16 and the last 8 bytes: such a name is shown as
its start ` ... ` its end, marked `shortened by macOS`, with its length. A second run of the Wi-Fi collector on a real
Mac checked the names against `networksetup` (research log 102). It also found that the file keeps counts for
networks the Mac has forgotten.

### `network` gives everything a Mac's Wi-Fi records hold (2026-11-23)
Each remembered network now also shows its roaming profile, `JoinedBySystemAtWeek`, backhaul state, network ID, the
configuration profile that installed it, and the other networks at the same place. It also shows the networks it is
seamless with and `UserPreferredNetworkNames`. Each access point shows its DHCP server and network signatures.
Every other key that Apple's CoreWiFi framework names for a network record is listed by its own name, with the
value found. These include the device a network was shared from (`ReceivedFromDeviceName`), when it was removed
(`RemovedAt`), home and work state, and total use. A dictionary such as an enterprise EAP configuration is given by
its key names only. The older list's settings are shown, with its private address keys by size only. The counts
of joins, roams and failed joins in `com.apple.wifi.message-tracer.plist` are shown by network (limit
`macos-wifi-counts-unchecked`). Where the key names came from is credited in the README: osquery, MARS,
exhume_artefacts, WiFiCheck and osxripper, and Apple's CoreWiFi key names (research log 102).

### `network` reads the Wi-Fi keys a real Mac writes (2026-11-23)
On a real Mac running macOS 27.2.1, cdexp read every remembered network that `networksetup` lists, byte for byte.
The check found that macOS writes some keys differently from mac_apt's documentation: it uses `Hidden` and a
top-level `CaptiveProfile`, so cdexp never showed the "hidden" and "captive portal" marks. Both forms are read now.
New fields are read as well: the private MAC address the Mac used on each network and since when, when it last
disconnected and why, when a captive portal's login page was last completed, auto-join off, public, moving, managed
by MDM, and each access point's channel. A Passpoint (Hotspot 2.0) profile, which has no SSID, is named by its
display name and domain, with its realms, instead of "(no name)". The note and limit `macos-wifi-unchecked` now say
what is still unchecked: the times, access points, places and private addresses, which no Apple tool shows (research
log 102).

### `network` reads the earlier versions of a Mac's older Wi-Fi list (2026-11-23)
The older Wi-Fi list (`com.apple.airport.preferences.plist`) keeps earlier versions of itself in its
`UpdateHistory`, each archived when macOS upgraded the file's format. `network` now lists their networks too, each
marked as from an earlier version, with that version's number and when it was archived. A network that is gone from
the list can still be there. The earlier versions share the file's caps, so a list that repeats one earlier version
many times costs no more than the list itself could. This follows mac_apt's reading. The virtual Mac's list has no
`UpdateHistory`, so it is checked against made-up lists only.

### `persistence` lists a Mac's cron jobs, at jobs and periodic scripts (2026-11-23)
On a Mac, `persistence` now also lists what cron, at and periodic run, after the launchd rows:
- **cron job:** each line of `/etc/crontab` and of each user's crontab in `/usr/lib/cron/tabs`.
- **at job:** each queued job, with when it runs and for whom. Each row also says whether atrun, which runs the
  jobs, is enabled. It is disabled unless a launchd override enables it.
- **cron allow**, **cron deny**, **at allow** and **at deny:** each user those files name, and a note on who may use
  cron and at, by the rules of the man pages on a macOS 27 Mac. macOS ships `cron.deny` naming `Guest` and an empty
  `at.deny`. After the commit security review of 248a5907, an allow or deny file that is a link is followed, any
  other one that is not a file is a row (present, not read, and the note says so), each file lists at most 500 names
  one by one, and these rows are read after the jobs, so they cannot use up the rows of what runs.
- **periodic script** and **periodic setting:** on older macOS, the daily, weekly and monthly scripts, those of the
  `local_periodic` folders, and the settings that change periodic's defaults.

The places come from macOS's own `cron`, `at` and `atrun` on a macOS 27 virtual Mac. The reading was then checked
on a real Mac running macOS 27.2.1, against Apple's own `crontab -l`, `atq` and `at -c`, with a test crontab and two
at jobs made and removed by `tools/mac-cron-collector`. periodic is not checked, since macOS 27 has none, and a note
says so (research log 101). After the commit security review of 9b3f375f, an at job named
with a time past year 9999 is listed with its minute count instead of stopping the at jobs from being read, a
file that fails is a note while the rest of its folder is read, and `local_periodic` is read without a pattern
that backtracked on a long line (20,000 spaces took 4.9 s). After the review of f549afbe, its words are split as
sh splits them (a `#` inside a word is not a comment), the whole line is read, and a value that cannot be read
or that uses shell expansion is a note.

### Numbered, signed releases (2026-11-23)
`tools/release.py` makes a release: a number, a signed tag, and a folder with the wheel and sdist, lock files of
every dependency with its hashes, each function's validation report, notes, and `SHA256SUMS` signed by the release
key. The validation runs on the release commit, in a new environment made from the lock alone. The notes list which
validated functions changed since the previous release, found from the code each function's tests ran, compared
with the last tag; changed code that no validated function's tests ran is listed too. That is what ANAB AR 3125
7.2.2.2 asks of a lab before it uses a new build. The key is an SSH key held in 1Password; it signs from an
ssh-agent of the tool's own and never touches disk. Anyone can check a release with `ssh-keygen`, `git` and
`shasum` (docs/releasing.md).

### A one-purpose app to check the Wi-Fi lists on a real Mac (2026-11-23)
`tools/mac-wifi-collector` builds a small macOS app, like the cron collector, that copies a Mac's remembered Wi-Fi
network files and saves the list `networksetup -listpreferredwirelessnetworks` gives. `check.py` then reads the
copies with `network`'s own code and compares the names, printing counts only. It needs Full Disk Access for the
run, and root for the copy. It asks for the password in its own dialog and gives it to `sudo` once, because
AppleScript's administrator prompt runs the copy without the app's Full Disk Access. It does not read the keychain,
so it copies no Wi-Fi password.

### A one-purpose app to check cron and at on a real Mac (2026-11-23)
`tools/mac-cron-collector` builds a small macOS app for research and validation. It can make a test crontab and
two at jobs, copy a Mac's cron and at files with what Apple's own tools say about them, and remove the test entries
again. `check.py` then compares cdexp's reading of the copies with Apple's tools. It needs root for the copy, and
not Full Disk Access: on macOS 27.2.1, root alone read those files. Everything it runs is compiled into it, so its code signature covers what runs as root.

### The first file read on a Mac volume no longer lists the whole volume (2026-11-23)
Reading a file on an APFS volume, or on a Mac's merged volume (`LABEL:apfsS+apfsD`), first listed every file on
the volume: on a merged volume, both of them. That took about 30 s for each volume of a macOS 27 virtual Mac, so
`accounts`, `system`, `network` and `installs` there each took 27 s, nearly all of it that listing. A file is now
opened by the inode number its index row holds, and on a merged volume the row's reference also says which volume
holds it. Each of those commands now takes 0.4 s, with the same output, and four files read through each kind of
reference have the same bytes as before. A reference no real volume gives (an inode number of 60 bits or more, or
both of the merged view's tags) is still looked up in the full listing. Extended attributes are opened the same
way: `quarantine`, which reads each file's `com.apple.quarantine` attribute, went from 31 s to 1.2 s on the virtual
Mac, and 16 attributes of every kind of reference (system, Data at a firmlink, Data under `/System/Volumes/Data`;
files, folders and links) read the same bytes as before.

### Every plist is read through one loader (2026-11-22)
plistlib's XML parser keeps everything it parsed in memory until Python's cycle collector next runs, and a plist of
strings does not prompt it. Thirty 4 MiB XML plists held 274 MiB after they were parsed. The macOS `system`,
`accounts` and `network` readers already freed that memory. Now every reader does, through one loader
(`cdexp/plists.py`): persistence, installs, recent items, quarantine, TCC, time zones, unified logs, DMG and sparse
bundle images. The memory is freed after an XML plist over 256 KiB, whether it parsed or failed part way. A test
fails if any reader goes back to plistlib directly.

### `network` reads a Mac's remembered Wi-Fi networks (2026-11-22)
`network` on a Mac volume now lists its remembered Wi-Fi networks, from both of macOS's lists:
- **`com.apple.wifi.known-networks.plist`** (macOS 11 and later): each network's name, security, and when it was
  added, updated, and last joined by the user and by the system. Its access points too, each with when it was last
  joined and, where macOS recorded it, where the Mac was.
- **The older airport preferences and their `.backup` copy:** each network's place in the preferred order, when it
  was last connected, and its access points.

A name that is not UTF-8 is shown with its bytes in hex, and a key the reader does not know is named. Lists are
cut at their caps before they are read, so a binary plist that shares one huge list among many networks costs no
more than the caps (the commit security review of e71c43d8: 8.7 s for five such networks before, none after). The key names
come from mac_apt's documentation of the files. The reading is not yet checked against a real Mac's own list, since
macOS's privacy protection keeps both files from any program without Full Disk Access. A note says so on every
finding that lists networks. The virtual Mac, which has no Wi-Fi, reads as 0 networks (research log 100).

### `system`, `accounts` and `network` read macOS (2026-11-22)
On a Mac volume these three found nothing before, since they read only Windows' hives and a Linux root's /etc.
They now read macOS's own files (`cdexp/macsys.py`):
- **`system`:** the product, version and build; the computer and host names, and the model; when Setup Assistant
  finished; the macOS installs; and the last user at the login window.
- **`accounts`:** the local directory. For each account: its IDs and names, home and shell; its creation time, last
  password change and failed logins; and the kinds of password hash it holds, never the hash itself. Its groups are
  worked out as `id` gives them, nested and built-in groups included. Deleted record files are named.
- **`network`:** each network service in the order macOS tries them, with its addresses and DNS servers; each
  interface's MAC address; and the DHCP leases.
- **`usb`:** on a Mac, it says that macOS keeps no registry of USB devices, and to look in the unified logs.

Checked on a macOS 27.0.1 virtual Mac against `sw_vers`, `scutil`, `dscl`, `id`, `networksetup` and `ipconfig`.
Every value matched, and so did the same 16 groups `id` gave (research log 99). Remembered Wi-Fi networks followed
the same day (above).

### The examination record names the libraries used (2026-11-22)
Each line of a case's record now names the versions of the libraries its build read data with, as a digest. The
versions themselves are written once per set, in a chained `libraries` line, so a library upgraded in the middle of
a case shows. Before, `cdexp case report` could only list the libraries of the build drafting the report. It now
lists each build's sets as the record names them. Actions recorded before this change get the drafting build's
libraries, and the report says so.

### Every known limit says so when it is met (2026-11-22)
Eight limits in `cdexp limits` had only their documentation to say they applied. Each is now reported at the time
it is met, and the register cites a test for each report:
- **`optical:` with a DiscJuggler CDI image** is refused by its trailer. Before, its raw sectors could pass for a
  BIN file's first track.
- **`xfs-log`** counts the quota items, and the quota and realtime blocks, that it does not read.
- **`google-drive`** names any Drive for desktop (DriveFS) folder on the volume.
- **`check-disk` on a Google Cloud disk** says why it scans for non-zero sectors: Google Cloud gives no list of
  written ranges.
- **`ext-deleted`** names each inode whose journal copies or names went past their caps
  (`summary.inodes_cut_short`).
- **`search-index`** names a drive letter it had to decide after 1,000 rows waited.
- **Indexing a ReFS 3.9 or later volume** notes once that compression is not decoded: which files are compressed
  cannot be told. On a ReFS 1.x volume, it notes that block reference counts are not read.

### Event log, Btrfs, UFS and UDF times exact (2026-11-22)
After black-box finding 1, every time cdexp takes from a dissect datetime was checked for the same float loss.
- **Event logs:** `time_created` and the other FILETIMEs in a record were 1 µs early for 10 of the two test logs' 25
  events, and lost their 100 ns digit. They come through dissect.eventlog, which converts them through a float.
  They are now read exactly, and `time_created` is checked against each record header's own FILETIME.
- **Btrfs and UFS2:** cdexp now reads dissect's exact `*_ns` values, not its datetimes, which dropped the
  nanoseconds: .123456789 came out .123457024.
- **UDF:** times with microseconds were converted through a float, and 44,747 of 100,000 random ones came out
  1 µs early. They are now converted exactly.
- Checked and already exact: the NTFS, ext, XFS, APFS and FFS index, the registry, SRUM, Windows Search, the USN
  journal, LNK and evtx header times. VMFS, squashfs and ISO 9660 times are whole seconds, which the float keeps.

### Report sections drafted from the examination record (2026-11-22)
Standards backlog item 10 (ISO/IEC 27042 9.2; plan D1, D2). `cdexp case report [DIR]` reads a case's record and
drafts three sections, each marked as a draft for the examiner and counsel:
- **Tools and limits:** the builds used, flagged when uncommitted or not the drafting build; the libraries; the
  validation report that covers each action; and the limits the tool does not report at the time.
- **FRE 902(14) and 902(13) certification drafts:** each export's manifest is checked against its recorded
  SHA-256, and each copy is hashed again against its row. The certifier's own statements are left as placeholders,
  and Rule 902(11)'s notice requirement is stated.
- **The tool's part of an expert disclosure.**

The report also says whether the record verifies. `-o` never writes over an earlier draft
(`cdexp/casereport.py`).

### Black-box tests, and the six defects they found (2026-11-22)
Standards backlog item 9 (ISO/IEC 27041 5.9.1, 7.2). `tests/blackbox` holds 161 tests written from the published
requirements and the user documentation only. They were written by an AI agent told not to read the code or the
developers' tests: independent in how they were written, not in who wrote them, as its README says. They drive cdexp
only as a program. `cdexp validation` cites them beside the developers' tests, by the requirement ids in their
docstrings (40 of the 43 requirements), and the reports run them.

They found six defects, all fixed:
- `reg` and every analysis that gives a registry key's time were about a microsecond off. dissect.util converts
  FILETIMEs through a float; key times are now read exactly, to 100 ns.
- cli.md gave the index schema as 9. It was 20, and is now 21; a test holds the number to the code.
- `sqlite` lost every deleted row except the last one written into its page, because SQLite writes a freeblock
  header over each deleted cell. Such rows are now read from what follows, with the rowid reported lost.
- An E01 set took a second segment that carried no set GUID, from another acquisition, and `check-image` said
  the set verified. That segment is now refused.
- `check-archive` exited with status 2 (an unexpected error) on a damaged `.gz`. It now gives a `bad` row and
  status 1.
- A damaged NTFS MFT record (torn, or with attributes cut short) disappeared from the index without being
  counted. Both kinds are now counted in `corrupt_records` and warned of, and a damaged record keeps what it held
  before the damage. Index schema 21, so NTFS indexes are rebuilt once.

### Reproducibility check (2026-11-22)
Standards backlog item 8 (ISO/IEC 27042 3.17, 3.18). `cdexp reproduce --output FILE` runs 19 fixed commands on the
committed test images (NTFS, ext4, XFS, FAT, E01). Each runs in a fresh process, and the run records the SHA-256 of
each command's output, errors, exit status and written files, with the build, the libraries and the platform.
`cdexp reproduce --compare` names each difference between runs. A difference only in a field that records the run
itself (when a file was written or copied, or a local path's separators) is reported as expected; any other
difference fails the comparison (`cdexp/reproduce.py`).

`--fixtures DIR` lets an installed wheel run it. Build 5e736b3d gave byte-identical evidence output for all 19
probes on macOS, on Linux (Docker, aarch64) and on Windows 11 ARM64, and also on macOS with the machine's zone set
to Asia/Tokyo; a test now checks the zone case. The only other difference: on Windows, `cp` prints its manifest's
local path with `\`. Two notes for Windows on Arm, in docs/platforms.md: `cryptography`'s newest wheel there is
46.0.3, and that path separator.

### Validation reports from the suite (2026-11-22)
Standards backlog item 7 (ISO/IEC 27041 5.8.3, ENFSI QCC-VAL-002 3.3, ILAC G19 3.10). `cdexp validation` (and
`GET /api/validation`, feature `validation`) publishes the requirements of ten functions, 43 in all, each with its
expected result and the tests that check it. The functions are E01, VHD/VHDX, hash sets, grep, FAT deleted files,
ext4/XFS/NTFS listing, export, registry, SQLite and timeline; the functions with no report yet are listed too.
`cdexp validation --run --output-dir DIR`, in a source checkout, runs those tests in a separate pytest with
`cdexp/validation.py` as its plugin. It writes one report per function in JSON and Markdown: the build, the
platform, expected and actual results, the anomalies, ILAC G19's characteristics, the function's registered limits
and a verdict (`met`, `partly met` or `not met`). Each report states that the tests are the developers' own.
Four tests now record ground truth, so their reports give false positive and negative counts:
- the hash-set match of three planted files;
- Windows' six FAT deletions;
- 40 dropped SQLite rows;
- 304 manifest files on each of ext4, XFS and NTFS.

On this Mac every function is met except `listing`, which is partly met: its NTFS planner case is skipped by
design.

### The limitations register (2026-11-22)
Standards backlog item 6 (ISO/IEC 27041 5.5.1, 5.7.2). `cdexp limits` (and `GET /api/limits`, feature `limits`)
lists 29 known limits, each with how the tool reports it when met and the test that shows the report appears (17
with such a test; 8 that the tool does not report at the time, such as ReFS compressed data and DriveFS, are listed
as "NOT REPORTED"), and with `--caps` every `MAX_*` bound in the readers (533), read from the build's own source.
Two caps that had cut `recycle-bin` short silently now say so: more shadow copies than are searched, and more bin
names in the change journal than are followed (`cdexp/limits.py`).

### Fact and inference kept apart (2026-11-21)
Standards backlog item 5 (ISO/IEC 27042 8.2). An audit of the analyses' columns and notes found inferences worded as
facts, now marked: `usb`'s label pairing was "proven" (labels are not unique: now "likely, not proven"), and its
mount fields had no basis (new `mount_paired_by`, feature `usb-mount-paired-by`); `burns` counts "likely burns";
the Explorer disc-writer row is a setting, not a burn; `pcap`'s `source` and `local_side` say what they rest on;
`timeline --clock-corrected` marks a corrected time "clock-corrected estimate" and the docs warn that times copied
from another machine are shifted too; `tasks`' `stored` is an inference, and when no task's file matches its stored
hash a note says this Windows may hash another way (checked on Windows 11 only) rather than that all were edited;
Explorer's and shellbags' `key_written` "probably" dates position 0; a download placeholder is not said to be
untouched by the user; a rename out of the Recycle Bin is "restored, or moved out"; `owner`'s deleted and live
extent no longer says the clusters were reallocated; XFS's `deleted` is its last change time (XFS records no
deletion time); `check-disk`'s stale GPT header, resized VHD and Azure identifier are "most likely" (the
identifier is matched by shape only). evidence-handling.md lists the derived columns.

### Analysis outputs name their source (2026-11-21)
Standards backlog item 4 (ISO/IEC 27042 5.1, traceability to the source). Nearly every analysis's rows already
name the file each came from (`file`, `path`, `source`, `hive`, `database` ...); those of disk structures name an
offset, inode or journal block. What no row named was the disk and volume: `OUTPUT.provenance.json` now has
`read_from`, each disk and volume the command read, with its file system.

### The examination record (2026-11-21)
`cdexp case open DIR` opens a case: until `cdexp case close`, each cdexp command adds a line to
`DIR/examination-record.jsonl` with its options (secret values not recorded, SAS tokens dropped), times, exit
status, exact build, examiner and host, the authority set with `cdexp case authority` (a warrant and its scope,
consent), and the manifests it wrote to with the rows added and their SHA-256. Each line carries the SHA-256 of the
one before; `cdexp case verify` finds a line changed, removed or added, and `case close` prints the last hash for
the examiner's notes (`cdexp/case.py`; standards backlog item 2, ILAC G19 3.5). A `cdexp gui` running while a
case is open records each request that reads or exports evidence or changes state (downloads and file views, raw
reads, the registry and system views, exports, analyses, unlocks with their bodies not recorded); browsing is not.
URLs in the record are their scheme and host, and a file name only when the last segment is one; one with
credentials in it is not recorded, and a source with an @ anywhere after its first :// is left out whole; a source with a URL in it (chain:, parents:, inner:) keeps only its kind and
its URLs, since a + or # in a URL's password, path or query cannot be told from the source's own separators. A ticketed download is recorded only once its ticket is redeemed, with what the ticket
names (the commit security reviews of 2026-11-21).

### The exact build on every output (2026-11-21)
The standards plan's first item (ANAB AR 3125 7.2.2.2: a change to data analysis is a change of method, so a
result must name the build that made it). `cdexp --version` and `cdexp about` give the version with the commit,
`0.1.0.dev0+g9c8f1be0`, with `.dirty` when tracked files had changes on top of it (`cdexp/build.py`). It is
stamped on the export manifest (a `tool_version` column; older manifests keep their columns), on
`OUTPUT.provenance.json` beside each file written with `--output` (the analysis, the file's SHA-256 and size, the
build and the installed parser libraries' versions), on each index's metadata, on a first line per session in
the cloud disks' `audit.jsonl` and on `preserve` custody records; the GUI's `GET /api/info` has `build`
(feature `info-build`). A wheel records the commit it was built from (`hatch_build.py`).

### An adversarial review of the r1110 work (2026-11-12)
Three independent reviewers attacked the round's commits, each defect proved by a script. Fixed:
- **Linux `network`:** a Wi-Fi or link key still reached the finding's `options` four ways (a key on a continuation
  line, `wireless-enc`, a hook naming a key as `enc`, a keyfile's `[macsec] mka-cak`): settings are now shown by a
  list of the ones known to hold no key, any other named with its value not shown. dhclient's `epoch` lease times,
  which have a comment after each, lost their rebind and expiry; a superscript digit in a lease time lost the whole
  finding; NetworkManager's own lease files gave nothing; a folder of more than 64 files was cut with no note; a
  hook given twice kept only the last; an `ifcfg` with no `ONBOOT` was said not to come up at boot; and a `#` inside
  a value (an SSID) cut it.
- **Linux `persistence`:** a deleted folder named like a macOS one (`/System/Library`) switched every Linux row
  off; an authorized key was read from inside a quoted option (`command="... ssh-ed25519 ..."`), giving another
  key's fingerprint; a `cron.d` file with a dot in its name was said not to run and was not read (true of Debian's
  cron only); a script put straight into `rcN.d`, a unit's drop-ins, a continued `ExecStart`, `ExecStop`, a service
  account's authorized keys and an upstart `pre-start exec` were not listed; with `--all` a package's unit enabled
  from `/etc` was said not to be; a line of six words was a "cron job". One place's failure is now a note, and the
  other places are still read. An empty `ifcfg` value (`GATEWAY=`) lost the whole Linux `network` finding.
  A further commit review: a comment after a continued unit line swallowed the next setting, only six `Exec`
  settings were shown (every one is now), and a crontab line in a form not known was left out (it is a row now).
- **ext deleted entries:** a renamed file's old name, left in its folder's block, was said to be another file's
  inode: it now says the inode is live in that folder under its new name. `@N` on one of the file system's own
  inodes (the journal, the resize inode) was shown as a deleted or orphaned file: it is refused. A slack note no
  longer replaces another note on the listing.
- **Linux `accounts`:** a name on two lines of `/etc/passwd` made a false "line moved" and compared the last
  line's fields: the first line is the one the system uses, the others say they are duplicates, and a note names
  them.
- **Journal:** a file restored from the Recycle Bin read "recycled", and one deleted after its restore "deleted
  from the bin": a move out of the bin ends it, and a delete counts only when it is in a bin.
- **`clock-changes`:** records left by a fast clock that a logged change set back were taken for a slow clock; the
  boot named could come before the records it was inferred from; a record with no record number aborted the
  analysis (and `timeline --clock-corrected` with it); and each change read its whole log (8,000 changes: 4 s, now
  0.06 s).
- **`diff`:** an inner disk that is a container (a VMDK in an E01) found no acquisition, as the walk followed the
  container's differencing parent; and an inner disk's time, a bound, was compared as exact: it orders the sides
  only when its image was acquired before the other side's exact time (`images_older` otherwise).
- **Remote reads:** `source_waiting` stayed set after a read was given up, for the rest of the job; a cancel during
  a wait was followed by one more round of attempts.
- **GUI jobs:** a log line that quotes an evidence file's name could set a job's progress (to 950): it is read
  from the line's start only, and never past 1.
- **`browser-history`:** many keyword rows of one search, each on another search's URL row, each gave every visit
  of the search's own rows: 4 million events and 2 GB of memory from a 236 KiB History file. The visits are given
  once.
- **`zipscan`:** the real end record of an archive whose start is not in the bytes scanned (a tail, a split
  archive's last part) was called "not an end record": a central directory entry before it confirms it, and
  without one it is "not confirmed". A record lying across the 256 MiB cap was in neither scan: `next_offset` is
  back by a record's most.
- **`mail`:** attachments a message records that could not be opened were said to be "no attachment in this copy";
  an mbox attachment cut by the parse limit, or with damaged base64, was given a size and a SHA-256 as if whole; an
  empty attachment got the hash of nothing.
- **`sqlite`:** a comma or parenthesis in a comment or a quoted text split a table's columns (`-- the row id,
  unique` gave columns named `--`), misaligning every carved row of the table (older than the round); the "no
  table found" note could be megabytes long.
- **`doc-meta`:** a workbook whose stream is named `WORKBOOK` was "not an Excel document"; the no-text note claimed
  no text was typed into the cells, which is not checked; a control character in a cell came back as written.
- **`nonzero-map`:** `nonzero_blocks` counted the run the limit stopped at, so a resumed scan counted it twice; a
  read that ended early was not said; the note named the limit asked for, not the one applied.

A fourth reviewer then attacked the repairs: every one of the 38 held, and 14 defects in the repairs themselves were
fixed. Two were regressions: a unit's command, and an `interfaces` hook, continued with a backslash to the file's
end was dropped, and a comment ending in a backslash swallowed the next line. Also: an `S` link to a script in
another folder named `init.d`, a drop-in that is a link, and the authorized keys of an account whose home is `/`
were not listed; a long option cut the key after it; Exec lines past a cap were dropped unsaid; a crontab's
`SHELL=` or `LD_PRELOAD=` setting, and a system line with no user, were passed by (`cron setting` rows now); the
renamed-file note stated a rename as fact (the inode number can also be a deleted file's, given again); a chance
EOCD was confirmed by any central entry anywhere when its directory size was huge; two inner disks of one image
read "the same moment"; an empty quoted column name shifted a table's columns; base64 without padding lost its
hash as damaged; the keyfile lists showed any key under `connection`, `ipv4` and `proxy`; and the hook word list
hid a command writing `authorized_keys`.

After that: a hook naming a secret by a longer word (`api_key=`, `--auth-token`, `user:password`) was shown again
by the narrowed word list; and withholding a hook's whole command let a planted one hide by naming a key: the
program a hook runs is always shown, only its arguments withheld.

- **Fixed (the commit security review of 120da3fc):** choosing a JFFS2 NAND layout stripped the whole image once
  for each layout (several copies of up to 1 GiB), and a crafted image whose nodes were whole as it was could be read
  as NAND, its nodes then dropped unsaid. The layout is now chosen from 4,096 pages from the first node on, taken
  only when the image as it is has a node there whose CRC fails, the dump stripped once into a buffer made for it,
  and the choice is a problem of the volume's, with how many nodes the dump as it is held. Then (the review
  of 39200dd3) the whole image is checked before it is stripped: a directory entry or inode with every CRC holding
  across one of the layout's out-of-band areas, which a NAND dump cannot have, keeps it read as it is, and says so;
  that check (the review of 29761f3e) counts extended attribute nodes too, is bounded (a node counted is stepped
  past, at most twice the image's bytes put through a CRC), and when it cannot finish keeps the image as it is.
- **Added:** JFFS2 NAND dumps with each page's out-of-band bytes after it (`nanddump --oob`, a chip-off read): found
  (their first MiB holds only cleanmarkers in the out-of-band areas) and read without those bytes, which cut every
  node across a page. The layout is the one whose data holds the most nodes with CRCs that hold; `volinfo`'s
  description says it. JFFS2 indexes are built again (also for the note below). Checked on JFFS2 Linux wrote on
  nandsim as a 128 MiB chip of 2 KiB pages and 64 bytes out of band (`tests/fixtures/jffs2-nand.img.xz`,
  `make-jffs2-nand.sh`; Ubuntu 24.04's kernel, as Alpine's has no NAND): every file as the kernel listed it, the
  deleted one as it was, no node's CRC wrong.
- **Added:** a deleted JFFS2 file whose nodes garbage collection partly erased says, in its note (`stat`'s
  `recovered`, the API's `recovery_note`), which bytes no node left covers: they read as zeros, which before was
  not said. Checked on a 60-page file Linux deleted and then erased 50 of 64 nodes of
  (`tests/fixtures/jffs2-gc.img.xz`, `make-jffs2-gc.sh`): every page a node left covers as the kernel had it.
- **Added:** `xfs-log --log-volume LABEL` (API `log_volume`, the dialog's "Log on another volume"): an XFS log
  on a device of its own (`mkfs.xfs -l logdev=`), read from the volume of the same disk that holds it; each record
  is checked to name this file system's UUID. Attribute forks whose extents are a B+tree are read too. Checked on a
  version 4 volume (`mkfs.xfs -m crc=0`) and an external log, made by Linux with xfsprogs 6.1
  (`tests/fixtures/make-xfs-log-older.sh`): every item and inode core as `xfs_logprint` gives it, deleted files'
  SHA-256 and attributes as the kernel had them, 400 attributes from an attribute fork B+tree.
- **Fixed:** a remote attribute value's block was checked for its owner at the wrong offset (16, where its header
  has the volume's UUID; the owner is at 32), so on a real volume no remote value was read, only named.
- **Added:** JFFS2 extended attributes (attribute nodes and the references tying them to inodes, as
  `fs/jffs2/xattr.c` writes them): listed as each file's streams, read with `cat PATH:NAME` (API feature
  `jffs2-xattr`), a deleted file's too (the kernel leaves its references as they were). A changed value's earlier
  one and a removed attribute stay on the flash: `stat`'s `earlier attribute`, the API's `attribute_history`, the
  GUI's Properties. JFFS2 indexes are built again. Checked on attributes Linux 6.6 set
  (`tests/fixtures/jffs2-xattr.img.xz`, `make-jffs2-xattr.sh`): every one as getfattr gave it.
- **Added:** `xfs-log` reads a file's extents when they are a B+tree (a file of many extents), and extended
  attributes, in the inode or in attribute blocks: new columns `extents_from`, `attributes`, `attributes_json` and
  `attributes_from` (API feature `xfs-log-forks`). The B+tree's blocks below its root are read from the log's
  copies as they were by that inode copy's transaction, and from the volume only where the log holds none, and
  only a block with the B+tree magic, its level and (v5) the inode as its owner: on the new test image a deleted
  two-level tree's node block was never written in place, and a deleted file's leaf block held a later file's tree.
  Before, such a copy said "(a B+tree of extents: not read)" and gave no blocks, hash or reuse. Checked on
  `tests/fixtures/xfs-log-forks.img.xz` (`make-xfs-log-forks.sh`): every fork read as the kind `xfs_logprint`
  labels it, 230 and 11,990 extents as `xfs_bmap` gave them, the deleted files' SHA-256 as before, and every
  attribute as `getfattr` gave it.
- **Fixed:** `xfs-log`'s check of whether a later file used a deleted file's blocks again looked through every claim
  within the longest extent's length of each block, so one long extent made each lookup read thousands of short
  ones; a file of 11,991 extents used up the whole budget and set "too many long extents in the log" with free
  blocks unchecked. Lookups now pass over the claims that end before the blocks looked up (a segment tree).
- **Added:** deleted JFFS2 files whose nodes are still on the flash are listed with their size, times, mode and
  contents (before, a deleted name was listed alone, and inodes no name reached were only counted). Each name keeps
  the inodes its older entries named, so a deleted name is read from the inode it named, a name given to another
  file lists the earlier file too, a deleted folder's names are listed under it, and an inode no entry names any
  more is listed at the root as `(inode N)`. `stat` shows `recovered`, and the API's `recovery_note` (feature
  `jffs2-deleted`), what each was read from: the inode, its nodes, the deleting entry's version and time. JFFS2
  indexes are built again. Checked on deletions Linux 6.6 made (`tests/fixtures/jffs2-deleted.img.xz`, built by
  `make-jffs2-deleted.sh`): all 7 deleted files read with the SHA-256 the kernel gave just before each was deleted.
- **Fixed:** a JFFS2 whose first node lies more than 1 MiB into the flash did not open ("no JFFS2 node at the start
  of the volume"). Linux's first mount of an erased flash begins writing at a pseudo-random erase block, so it can
  leave most of the flash erased before its first node (1.9 MiB of 4 MiB on the new test image). Any erased (0xFF)
  start is now skipped, and the first node looked for in the 1 MiB after it.
- **Fixed:** a JFFS2 name deleted while its file lives on (one name of a hard-linked file, a renamed file's old
  name) was listed as "the name only" with no word of the file; its note now names the live file's path.
- **Fixed (the commit security review of 47250202):** on a crafted QNX6 volume, deleted-file listing read the block
  bitmap at whatever size the superblock gave (now only as far as the volume's blocks need), read the inode table
  whole (now 1 MiB at a time), added deleted entries past the 10,000,000-entry limit (live and deleted now count
  together), and checked deleted files' blocks against the bitmap one by one with no total limit (now by range, and
  at most 2^26 blocks in all, then said).
- **Added:** deleted QNX files. QNX6 (Power-Safe) keeps the tree one snapshot back under its other superblock: when
  that superblock's checksum holds (crc32_be, as Linux checks it) and its serial is lower, its tree is read too, and
  what it holds that the current one does not is listed as deleted, with its contents, where its inode is now when
  it was moved, and how many of its blocks the current snapshot's bitmap uses again (the bitmap's bit order and the
  checksum checked on the test images: the zero bits are `sb_free_blocks`). An inode marked `QNX6_FILE_DELETED`
  that no name reaches is listed at the root as `(inode N)`. QNX4: an entry not in use that still holds its name and
  extents is listed as deleted, with its folder's names; a BUSY entry is not (dinit leaves `/lost+found` BUSY with
  no mode on the test image, which a first try listed as deleted). `stat`'s `recovered`, the API's `recovery_note`
  (feature `qnx-deleted`); QNX indexes are built again. The test images hold no deleted file (their earlier
  snapshot is the volume as formatted), so this is tested on edited copies; what QNX's own `rm` leaves is not seen.
 deleted JFFS2 folders nested in deleted folders were walked
  to any depth, each path longer than the last; they now stop at the same 256 levels as the live tree, and say so.
- **Fixed:** on ReiserFS, F2FS, EROFS, SquashFS, Btrfs, VMFS, UFS, QNX, CramFS and JFFS2, `stat` and the GUI read a
  file's POSIX mode as Windows attributes: a `0644` file showed as "system, archive, temporary". It is shown as a
  mode (`-rw-r--r-- (0644)`), as on HFS+ and APFS (feature `posix-mode`).
- **Added:** Btrfs, UFS and VMFS files' places on the volume, so `allocated`, `owner` and `nonzero-map --live`
  cover them (none before). Btrfs: each file extent mapped through the chunk tree as dissect.btrfs reads it (a
  compressed extent is its whole extent on disk; inline files have none). UFS: the file's fragments, cut to its size.
  VMFS: each file block resolved as dissect.vmfs reads it, a to-be-zeroed block a hole, mapped through the LVM's
  extents (none for a file kept in its descriptor, on another LVM device, or of more than 65,536 blocks). Checked on
  the test images: every file's runs, read from the volume, are its bytes (1 Btrfs, 8 UFS, 18 VMFS files), and
  `owner` names the file at a byte of its runs.
- **Fixed (the commit security review of 6b8ee84):** a crafted QNX6 block tree whose leaves never came (indirect
  blocks naming one another, five levels) was read with no end, as only leaf blocks were counted; and a directory's
  tree was walked for its whole stated size, not the 64 MiB read of it. Now no indirect block is read twice nor
  more of them than the size needs, the first unused pointer ends the tree, and pointers past the volume are refused.
- **Tested:** the full suite with QNX in (on 46694c44 and this change): 192 files, 3,337 passed, 27 skipped, none
  failed; no warning of cdexp's own (regipy's DeprecationWarning only).
- **Added:** QNX4 and QNX6 (Power-Safe) volumes, the file systems of QNX devices (car head units and instrument
  clusters, industrial and medical controllers): files and folders, times, owner, mode, symlinks, long names, both
  QNX6 byte orders, with `allocated`, `owner` and `nonzero-map --live`. cdexp uses `dissect.qnxfs`'s structures and
  walks extent chains, block trees and directories itself, with limits, as dissect.qnxfs 1.2 reads no QNX4 file of
  more than one extent, ends a QNX6 listing at a cleared slot (Linux reads on), and walks a crafted block tree to
  any depth (in TODO's upstream table, not filed). Tested on Fox-IT's dissect.qnxfs test images, with the owner's
  approval to download them: every name, file and link as its own test gives them, and crafted copies (two
  extents, a cleared slot, loops, 99 levels, damaged bytes).
- **Tested:** the full suite on 150531d0, all 191 files in four parts: 3,301 passed, 27 skipped, none failed (macOS,
  23 minutes; temp at most 7.1 GB, free never under 78 GiB).
- **Fixed:** `VmdkComposite` and `VdiDisk` raised from `close()` when Python closed one whose opening had failed
  before its files were set (two warnings in that run); `close()` now closes only what was opened. Checked with
  those warnings made errors.
- **Fixed (the commit security review of efbfd4d):** a Btrfs file's runs were capped only after each extent, so a
  chunk with a crafted tiny stripe length split one extent into as many pieces as it had bytes first. Each piece
  now counts against the cap, and a stripe shorter than a sector is refused (no runs; the file still reads).
- **Fixed:** a UFS inode whose size runs past its last allocated block (a hole at its end) read the volume's first
  block there: dissect.ffs gives such a hole as fragment 0. It reads zeros now. FreeBSD and NetBSD never write such
  a file (`ffs_truncate` allocates the block holding a grown file's last byte), so only a crafted or damaged inode
  has one; reproduced through dissect.ffs 3.12 on the makefs test image with an inode's size grown.
- **Fixed:** `allocated` (`find`, `ls`, `diff-root`) was null for every FAT file: a FAT file's clusters are its
  stream's runlist, not volume runs. It is now the bytes of its FAT chain, checked against dissect.fat's walk on
  three FAT images. Found by checking `allocated` against each file's bytes on every file system with a test image:
  NTFS, ext, XFS, exFAT, ISO 9660, UDF, HFS+, APFS, ReFS, F2FS, EROFS and ReiserFS hold (no file's runs disagree
  with its bytes); Btrfs, UFS and VMFS give no runs (null); on F2FS, EROFS and ReiserFS a run is rounded to 2 KiB,
  not the block, so a partly filled last block counts short (documented).
- **Checked:** `nonzero-map --live` on HFS+ files, which had not been tried: on three images macOS made (488
  files, most of `hfs-fragmented.dmg`'s in several extents) each file's runs hold its bytes, and `live_bytes` is
  exactly the non-zero blocks of the files' runs. A file macOS compressed into its resource fork gives its
  compressed bytes on disk; one whose data is inside its decmpfs attribute has no runs, and the run says so.
- **Fixed (suspected by the 2026-11-12 review of the repairs, reproduced 2026-11-20):** `clock-changes`'
  `logged_again` was left empty past a budget of 5 million records looked at, about 25 set-backs on a
  200,000-record log, so `timeline --clock-corrected` corrected nothing for the later ones. It is now counted
  exactly for every set-back, each log read once from its end (N log N). A fast clock set back with the change
  logged in Security only (System's record of it rolled over) left System's fast-clock records past a later
  forward jump's old time, read as a slow clock set right: a false `slow_since` and `stamped_early`. Such a row
  now names that set-back in `past_old_by` and infers nothing (feature `clock-changes-past-old-by`). The timing
  test of 20,000 jumps, which could pass on quadratic code on a fast machine, now checks the growth from 5,000 to
  20,000 jumps (about 4 times; quadratic code gave 12.7 times, and fails it).
- **Added:** a running job's `source_waiting_left` (feature `job-source-waiting-left`): the seconds until the
  soonest of its waiting reads tries the source again, as a `503 source_waiting`'s `retry_after` gives it. Asked
  by the MCP server on 2026-11-12: the job's `source_waiting` text named the wait's length, not what was left.
- **Added:** `allocated=1` on `GET .../diff-root` (feature `diff-root-allocated`): the bytes the live files under
  the root take on the volume, each file's runs read, for at most `allocated_limit` files (default 10,000), with
  whether that was all of them and how many files' runs are not known. Asked by the MCP server on 2026-11-12, after
  `diff-root-bytes`: a hashed diff reads what files take on disk, which logical sizes overstate for sparse and
  compressed files.
- **Fixed (the commit security review of b28f61c):** a download ticket kept its entry's path and ref but not
  whether it was deleted, so a ticket for a deleted entry with no ref was redeemed by its path alone, which a live
  file can share. The ticket keeps the flag.
- **Fixed (suspected by the 2026-11-12 review, reproduced 2026-11-20):** in the GUI, a deleted name from an ext or
  XFS folder's directory blocks, which has no ref, was downloaded, exported and shown by its path alone; when a
  live file of that folder had the same name, its bytes and details were given as the deleted name's. The GUI now
  says its row is a deleted one (`deleted` on `download-ticket`, `download`, `entry` and `export`), and the server
  then gives only a deleted entry at that path, or the slack-name `404`. The row names the live file's inode,
  `live_namesake` in `ext_recovery` and `xfs_recovery`, and `carved` says the path opens that file (feature
  `slack-live-namesake`). A client that sends a path with neither a ref nor `deleted` still gets the live file at
  that path, which is what the path names. Tested on an ext4 image with a live `notes.txt` hard-linked into the
  folder after the deleted one (the test fails on the old code), and on the XFS test image with a live entry
  added to its listing.
- **Changed:** a raw download of a volume (`GET .../raw` with `volume`) held that volume's lock from its first
  byte to its last, so every other call on the volume waited behind it, for minutes when the download was waiting
  out an outage. The lock is taken for each piece read; and a volume's `bytes` or `raw` that finds it held by a read
  waiting out an outage answers `503 source_waiting` at once (feature `raw-lock-per-chunk`).
- **Changed:** the volume routes (`ls`, `entry`, `find`, `metadata`, `download`, the registry and Windows views)
  no longer queue behind a read that is waiting out an outage of the disk's source: where they would wait for the
  volume's parser lock that read holds, or for a layout not read yet, they answer `503 source_waiting` within about
  a second, with what that read waits for (feature `volume-source-waiting`).
- **Fixed (a third adversarial review, 2026-11-12, each proved by a script):** `evtx --ranges` skipped a last chunk
  the file is cut inside, with no note, so a log one byte short read as empty; it chose the newest record by the
  chunk headers' numbers, so one forged chunk header hid every later record, and a forged number with no record
  behind it was given as the newest and repeated in the stale-header note. Each chunk's last record header is now
  read and decides (560 bytes a chunk, not 536); a cut file, a header that counts more chunks than the file holds,
  and a chunk header naming a record that is not there are each said. A dirty `.evt`'s stale `next_record` is said,
  as the reference promised. The API's `ranges` given as `"true"` or `1` ran the whole read in silence: 400 now. An
  `ls` `offset` too large for the index was a 500: 400 now. Not fixed, documented: record headers are not checked
  against the records' data, so a tampered log can give other numbers than a full read.
- **Tested:** the full suite but `tests/test_spaces.py`, each file on its own (the disk had 31 to 33 GiB free):
  3,212 passed, 27 skipped, none failed. 156 files ran on ff679557; the other 34 were stopped for disk room and
  passed on c65466a5, which changed only the ext slack-name text and its test. `tests/test_spaces.py` then ran on
  ae009f9f once the disk had 47 GiB free: 69 passed, temp peak 7.0 GB. The GUI sweep was not rerun: nothing in the GUI changed since f24224f's.
- **Added:** `find --allocated` and `find --shared` in the CLI, as the API's `allocated=1` and `shared=1`
  (`--shared` builds the volume's extent table first when it is not built). On the APFS clone image macOS made,
  against the files' own extents. The CLI's `stat`, `cat` and other file commands, and the registry's `hive` route
  (feature `slack-name-404-hive`), say a deleted slack name's path is one, as the other routes do. On ext, where
  the name's inode is another file's now or free, it says so and that `@N` does not open the name; it had pointed
  at `xfs-deleted` (asked by the cdexp MCP server).
- **Added:** XFS's deleted slack names reach the API with `carved` and `xfs_recovery` (`inode`, `inode_low32`,
  `offset_in_directory`), as ext's have `ext_recovery` (feature `xfs-slack-recovery`); the inode number had stayed
  in the index row's JSON. A `404` for the path of such a name, on ext or XFS, says it is a slack name and not an
  absence, with `slack_name: true` and `inode` (feature `slack-name-404`), from `entry`, `ls` and the downloads.
  Both asked by the cdexp MCP server.
- **Fixed:** on an exFAT volume with no allocation bitmap cdexp could read, a deleted contiguous file was read with
  no free check while its `contents` said `clusters in use again`; one whose bitmap was there but unreadable was
  refused for the same wrong reason. Both are read now, and say `read with no free check` (its clusters may be
  another file's now); deleted folders and fragmented files there say `not read: no allocation bitmap` (feature
  `exfat-no-bitmap`). Volume metadata gives exFAT's `allocation_bitmap` and FAT32's `fat_mirroring` and
  `active_fat`, with a note when the current FAT is not the first: cdexp's readers read FAT 1 only (feature
  `fat-active-copy`). Found from a question of the cdexp MCP server: it was right that such a file is read unchecked.
- **Added:** `shared_cut` beside `shared_bytes` (feature `find-shared-cut`): true when the file had more than 100,000
  overlapping extents to look at and the rest were not, so its shared figures can be short. It had stopped there
  and said nothing (asked by the cdexp MCP server).
- **Added:** `ls` and the GUI's tree list, on XFS as on ext, the deleted names left in a live folder's directory
  blocks (their free regions), after the indexed entries, marked deleted, each with the inode number it named and,
  while that inode is free and keeps its extents, its times (feature `xfs-slack-names`). Checked on the XFS test
  image Linux made: the four names it deleted from a block and a leaf folder come back with the inode numbers
  recorded before the deletion. A short-form folder keeps no deleted name. From the audit of 2026-10-27.
- **Tested:** the full suite on f24224f but `tests/test_spaces.py`: 3,207 passed, 27 skipped, none failed (macOS;
  the fourth part file by file, the disk being short of room for it whole, and the Storage Spaces tests, which need
  about 7 GB, left for when there is room); the GUI sweep on the same commit: 402 of 402 checks.
- **Added:** `GET .../unread` takes `ranges`, up to 256 ranges in one request (feature `unread-many`), and the
  summaries of `fat-orphans`, `ext-deleted`, `f2fs-deleted` and `reiserfs-deleted` have `rows_with_unread_bytes`,
  as `udf-history`'s has (feature `recovery-unread-rows`). Both asked by the cdexp MCP server. The count is tested
  on a FAT image inside an AFF file with a page left out; the route on a stand-in record.
- **Added:** `shared=1` on the API's `find` and `ls` (feature `find-shared`): each file's `shared_bytes`,
  `shared_with` and `shared_with_more`, what of its extents other live entries hold too: APFS clones, a file's
  other hard links, cross-linked files. Read from the volume's extent table (`409 extents_not_built` until the
  `owner` analysis has run). Checked on the APFS clone test image macOS made, against the files' own extents.
  Asked by the cdexp MCP server, so what a diff reads counts a clone's bytes once. The owner table is built again
  once (version 7, an index by entry).
- **Added:** features `apfs-extents` and `fat-folders-live`, for the two changes below that a client could not
  tell from `/api/info` (asked by the cdexp MCP server).
- **Added:** an analysis job's `busy_seconds` (feature `job-busy-seconds`), running or finished: its time less the
  time a read of it was waiting out an outage; `outage_waited_seconds` is given while the job runs too.
- **Checked:** the outage waits against the third kind of real outage: a web server that takes each request and
  never answers. Each attempt ends at the read timeout, the job says "did not answer in time" without the host,
  waits, recovers, and gives the same result as a local scan (`tests/test_outage_real.py`, its timeouts shortened
  through `blob.TIMEOUT`, the (10, 30) seconds they were).
- **Fixed:** `nonzero-map --live` and `owner` on FAT and exFAT: a live folder's own clusters had no owner, so they
  counted as in no live file (FAT12 and FAT16's root directory region too). Checked on three FAT images against
  dissect.fat's own walk and on four exFAT images against the exFAT reader's listing: the live bytes now equal the
  non-zero bytes of every live file's and folder's clusters; the code before gave less on every image (2,560 where
  13,824 on one). The owner table is built again once (version 6).
- **Fixed:** `allocated` was null for every file on a UDF volume with blocks under 2 KiB (Windows formats UDF on a
  hard disk with 512-byte blocks): its runs were kept in 2 KiB units and left out unless on a 2 KiB boundary. They
  are in the volume's own blocks now, a named stream's too, which prefetching also uses. Checked on Windows 11's UDF
  2.01 and 2.50 test images: the runs, read from the volume, are the data exactly. A file kept inside its own entry
  still has no runs and `allocated` null, as documented.
- **Added:** APFS files' places on the volume, from their file extent records (a compressed file's from its resource
  fork; a sparse file's holes kept as holes): `allocated` on `find` and `ls` (it was null for every APFS file),
  `owner` (an offset on an APFS volume now names the file there), `nonzero-map --live` (it was withheld on APFS),
  and prefetching by a file's runs. Checked on three test images that macOS made: every file's extents, read from
  the volume, give exactly its bytes (clones, sparse files and resource forks included). On an encrypted volume
  they are the places of the encrypted bytes. The owner table is built again once (version 5).
- **Tested:** the full suite on 4e9c049: 3,263 passed, 27 skipped, none failed (macOS, four parts); the GUI sweep on
  the same commit: 402 of 402 checks, with a sample of its sheets looked at (no front-end file changed since the
  sweep of 259157f).
- **Changed:** `udf-history`'s reading line gives the bytes there are to read, "B of T bytes", when it hashes or
  extracts, as `fat-orphans` does (asked by the cdexp MCP server, which estimates the time left from it).
- **Changed:** `journal --lifecycles`: a file deleted where it lay inside a Recycle Bin, with no rename of its own
  into the bin among the records, reads `deleted_as` "recycled: deleted from inside a Recycle Bin ..." and says
  whether it lay inside a folder there (a recycled folder's files are not renamed, so they had read as a plain
  "deleted"). An inference from its path, said as one; tested on built lifecycles only (the review's open list).
- **Added:** Linux `network` reads systemd-networkd's `.network` files (in `/etc`, `/usr/lib`, `/lib` and `/run`
  `systemd/network`): the interface matched, DHCP or its addresses, gateway and DNS, with any setting not known to
  hold no key named and its value not shown. They were named in a note only (the review's open list). `.netdev`
  files, which can hold a WireGuard or MACsec key, and netplan's YAML are still named and not read. Checked on
  hand-written files only: no test image here has a networkd configuration.
- **Checked:** the outage waits against a second kind of real outage: a web server that stays up and answers every
  request with HTTP 503 for a while, then recovers. The job waits, names the failure without the host, recovers and
  gives the same result as a local scan (`tests/test_outage_real.py`). A source that accepts the connection and
  never answers (a stall) is still not covered: its timeouts are 10 and 30 seconds a request, too long for a test.
- **Checked:** `unread_bytes` end to end on a real image format, where it had rested on a stand-in: the optical test
  image laid in an AFF file with one 1 MiB page left out. Each recovered file's count equals the bytes of its own
  data runs inside that page (four files have some; one lies wholly in it, and its sha256 is that of the zeros
  the image has there, with `runs_complete` true). EWF's error2 and AFF4's record are read by the same helper and
  were not exercised this way.
- **Changed:** `diff` says in a note which side is likely the earlier, or whose image was acquired first, when the
  order is not certain: the command line prints notes and has no summary, so that reached only the API (the MCP
  server).
- **Added:** `GET /api/disks/{disk}/unread`: the parts of any range of a disk or volume that the image says its
  acquisition could not read, from the image's own record, with nothing read (feature `unread-route`). And
  `unread_bytes` on the rows of `fat-orphans`, `ext-deleted`, `f2fs-deleted` and `reiserfs-deleted`, as on
  `udf-history`'s (feature `recovery-unread-bytes`). Both asked by the MCP server; checked with a stand-in
  record, as no test image here has one.
- **Tested:** the full suite on 259157f: 3,257 passed, 27 skipped, none failed (macOS, four parts); the GUI sweep on
  the same commit: 402 of 402 checks at both window sizes.
- **Changed:** `fat-orphans`' progress lines while it reads the entries found give the bytes there are to hash, known
  before the reading starts ("read 3 of 40 entries of the directories found, 1048576 of 15728640 bytes"): the
  entries are uneven, and a pace by entries misleads an estimate (the MCP server).
- **Fixed:** `nonzero-map --live` on APFS gave every run 0 live bytes, because that reader gives no file's place on
  the volume: `live_bytes` is now not given there, and a note and the summary (`live_not_available`) say why. On
  XFS a folder's own blocks now count as live (on the B+tree-directory test image, 6,920,192 live bytes where it
  gave 11,264, equal to a count of the live entries' non-zero blocks). Run on three exFAT test images too: the
  figures add up; folders' clusters are still not counted there, nor on FAT or HFS+.
- **Added:** `prefetch --list` (API `list`): which programs have a prefetch file, from the files' names and times in
  the index, with no file read. A whole read of Windows 10's Prefetch folder was refused for its cost in the MCP
  server's evaluations, and the runs guessed `--name` patterns (feature `prefetch-list`).
- **Added:** `diff`'s `sides_order` gives `likely_older` when the order of two inner disks cannot be certain: the
  side whose image was acquired later holds entries dated after the other side's image was acquired, so it was
  written to after that. An inference from file times, said as one; `older` stays null (the MCP server's rounds
  to r1113: two VMDKs in two USB images, ordered by hand in every run).
- **Fixed:** a PowerPoint 97-2003 preview could still begin with master prompts ("Click to edit Master text
  styles"): the notes master (a notes container whose first record names no slide) and the handout master are
  masters too, and their text now comes last, marked, as the main master's does. Found and checked on a real deck,
  the Data Leakage case's winter_storm.amr, read from pages the MCP session had cached (its round r1113): the
  first check of this reader on a file PowerPoint wrote. The preview starts with the title slide.
- **Added:** `udf-history`'s `unread_bytes`: how many bytes of a recovered file's runs lie in sectors the disk image
  says its acquisition could not read (EWF's error2, AFF, AFF4). Such bytes are zeros in the image, so the row's
  contents and sha256 have them, whatever `runs_complete` says; nothing had said so (the MCP server's round r1113).
  Empty on an image that keeps no such record, and a note says which. Checked with a stand-in image only: no test
  image here has both a UDF volume and recorded unread sectors. Other recovery analyses do not have it yet.
- **Changed:** `evtx`: Dhcp 1007's decoded text says the event names no adapter, only the card's MAC address (the
  MCP server's round r1113: runs matched it to an adapter by time).
- **Changed:** `browser-history`: an Internet Explorer row whose `state` gives a local time (WebCache's daily and
  weekly containers) now gives its UTC with it, by the zone of record, or says there is none. Beside rows in UTC
  it had read as two events (the MCP server's round r1113).
- **The MCP server's round r1113:** `doc-meta` gave an editing time of "4294942816 min": a negative total that
  Office stores wrapped in 32 bits is now shown as the negative number it is, and said. A Word document whose main
  text is empty beside `words` and `characters` says those are the counts Word last stored, and names where its
  text is when its own counts give some (footnotes, headers and footers, comments, endnotes, text boxes); checked on
  the USB image's NGDC_blank.doc. `GET /api/info` gives `commit`, the git commit the server runs from (feature
  `info-commit`). `ext-deleted`'s rows for an earlier file of an inode show no size, not 0, when the journal's copy
  of the inode was cleared; checked on the OSDFCon web server (37292.c).
- **Changed:** `recycle-bin --contents-info` says how far it is while it hashes an item over 256 MiB. It still
  hashes the whole item, whatever its size: a hash of part of a file is not the file's (looked at from the
  review's open list, with mail's attachment hashing, which is bounded already).
- **Fixed:** a raw download's read could run a whole round of attempts past its 240 s budget (up to five timeouts
  and four back-off or Retry-After sleeps of up to 60 s). No attempt after the first begins past the budget, and no
  sleep goes past it (from the review's open list). The budget is each read's, not the whole body's.
- **Fixed:** a `diff` that looks inside changed disk images set the job's progress back to 0 for each image (the
  inner comparison's own progress lines moved it). `allocated` of a deleted file is documented as what its entry
  still points at, which another file may hold now. Both from the review's open list.
- **Tested:** the full suite on 754258e: 3,248 passed, 27 skipped, none failed (macOS, four parts). Named to the
  MCP server as the commit for its final evaluation round.
- **Fixed:** `doc-meta`: an Office 97-2003 document whose text stream is there and cannot be read (a broken
  chain) was reported as "not a Word, Excel or PowerPoint document". It now says the stream is damaged or cut
  short (from the review's open list).
- **Added:** `text-logs` reads sysklogd's and BSD syslogd's "last message repeated N times": such a row has
  `repeated` and the program, address and user of the line before it, of the same host (rsyslog's form was read).
  Checked again from the review's open list: `allocated` on ISO 9660, HFS+ and UDF 2.50 test images gives every
  file at least its size (1,837 files; no undercount); it is null on APFS, which is logged.
- **Checked:** the outage waits against a real outage, where they had been tested with stand-ins: a job reads a
  disk over HTTP from a web server of its own process, which is stopped mid-read and started again
  (`tests/test_outage_real.py`). The job says it is waiting (never the host), the disk route gives `source_waiting`
  and `retry_after`, the job recovers when the server is back, reports `reads_recovered` and
  `outage_waited_seconds`, and its result equals a scan of the same bytes read locally. Not covered by it: a 503
  from a volume route during a real outage (this job holds no volume lock), and a server that answers with errors
  or stalls where this one refuses connections.
- **Fixed:** `nonzero-map --live` counted an ext folder's own directory blocks as in no live file, and its notes
  said folders count as live: on the ext4 test image it gave 4,096 live bytes where the library's own walk gives
  22,528. The extent table now has a live ext folder's blocks (so `owner` names the folder for a byte in one), and
  the map agrees with that walk. The notes now say what counts: files everywhere, folders' own blocks on NTFS, UDF
  and ext only, a file's blocks whole (its slack included). Also run on the NTFS and FAT test images (the figures
  add up; no independent count made there). APFS, XFS and exFAT were not tried.
- **Fixed:** closing a disk whose cache folder had been removed while it was open raised `FileNotFoundError`
  from the cache's page bitmap (seen as warnings in the full suite). The GUI sweep's "Compare mail" check failed now
  and then because it matched text anywhere on the page, not in the dialog: scoped to the dialog. Full suite on
  4a01e1a: 3,240 passed, 27 skipped, 3 failed (fixed in abb8b4b); GUI sweep 401 of 402, the one being that check.
- **Changed:** `mail-diff` says which kind of deleted a copy is: the message marked deleted in its folder (the mail
  rows' `orphan`) or the store file itself deleted (their `deleted`). "(deleted)" alone read as disagreeing
  with the mail rows (the MCP server's round r1112).
- **Changed:** `check-archive`'s JSON summary gives `folders`, the members that are folders and have no row: an
  archive said to have 9 members beside 6 rows read as rows missing (the MCP server's round r1112).
- **Changed:** a volume's description gives an MBR partition's type byte in hex with its usual meaning
  (`type=0x83 (MBR: Linux)`, where it said `type=131`), in `info` and the API (the MCP server's round r1112). The
  meaning is the table's word, not what was found: `fs_type` says that.
- **Changed:** `doc-meta`: a PowerPoint 97-2003 preview no longer begins with the slide master's placeholder text
  ("Click to edit Master title style"): the main master's text and the master's text list come after the slides'
  text, marked, and are never left out (the commit security review: a file could call its slides a master). By the
  specification and hand-built streams only; not yet checked on a file PowerPoint wrote. An OOXML document whose
  body is larger than the 8 MiB read for a preview says so, where it said it had no text (both from the MCP
  server's round r1112).
- **Changed:** `prefetch`: when the executable's own path is not among the files it loaded, the note says the
  program was likely started from another volume than those the file names, and where else to look. On the
  Hacking Case the two installers run from the CD record no CD path at all, so there is none to give (the MCP
  server's round r1112 asked for it from the loaded files).
- **Added:** `nonzero-map --live` also says where: `not_live`, each run's parts in no live file as OFFSET+LENGTH,
  and `not_live_ranges`, their count (feature `nonzero-not-live-ranges`). The download route's `X-Cdexp-Link-Cut`
  says whether a link target was cut at 4,000 characters (feature `download-link-cut`). Both asked by the MCP
  server.
- **Changed:** ext: a deleted file whose inode has size 0 and no blocks left is shown with no size, not 0, in
  `ext-deleted`, `ls` and `entry`, and the row says the size is not known: ext3 and ext4 clear it with the block
  map at deletion, and 0 read as an empty file (the MCP server's round r1112). A file that was empty reads the same.
- **Changed:** ext: deleted names of one folder that give the same inode number were each shown with that inode's
  size, times and owner, as if each were the file. The fields are the last holder's, so at most one name's: each
  such row says so, and `ext_recovery.inode_names` counts the names (the MCP server's round r1112).
- **Changed:** a `browser-history` search row whose URL keeps the search in its fragment (Google Instant:
  `search?q=EARLIER...#q=THIS`) says so in `state`: the URL begins with the earlier search's terms, and a client
  that showed it cut read the row as a wrong pairing (the MCP server's round r1112; the pairing was right).
- **Added:** `nonzero-map --live` (API `live`): each run's `live_bytes`, how much of it lies in live files' extents,
  and the totals, so what no live file accounts for can be told (feature `nonzero-live`; asked by the MCP server).
  Checked on the FAT test image only.
- **Added:** the API's `download` says what the entry is: `X-Cdexp-Kind`, and `X-Cdexp-Link` (the target,
  percent-encoded) for a symbolic link, whose bytes are the target's text (feature `download-kind-header`; asked by
  the MCP server).
- **Fixed: records lost when two jobs parsed at once.** dissect.cstruct evaluates a field's size expression with
  working lists kept on an object every thread shares, so structures read from two threads at the same moment
  failed, or got a wrong size with no error. In the GUI and its API, where analyses run in threads, event-log
  records were lost that way: of three runs of the MCP server's round r1112 on the same images, one lost most of
  two chunks of a Security log, their checksums good. Here, eight threads decoding two small logs lost records in
  77 of 96 decodes, and in none with the fix (`cdexp/cstructfix.py`, a lock per expression, applied when cdexp is
  imported). Every dissect parser shares the fault, so other analyses run at the same time can have been affected
  in the same way (measured since: eight threads walking an ext volume raised in 14 of 24 walks without the fix,
  and an NTFS volume's records came out different in 22 of 24; none with it), and so can a route's read or an index
  build that ran beside a job; the command line, which parses in one thread, was not. An analysis that reported "a record
  could not be decoded" on a log whose checksums were good should be run again. Not reported upstream yet.
  `GET /api/info` has the feature `parse-thread-safe` when the fix is in place, so a client can tell.
- **Changed:** `clock-changes` names the log each of the event-log reader's notes is about, and the note for a
  record that cannot be decoded says the rest of that one chunk is not read, and the log's other chunks are.
- **The MCP server's round r1112:** Linux `persistence`'s summary gives `kinds`, each kind as the rows spell it
  ("cron job") with its count: its own keys are names (`cron_job`), and a filter of rows by one matched none.
  `mail`'s note on a message that speaks of an attachment and has none also takes "Here are those documents..."
  (here is or are, then a document, file, photo, report and the like within a few words).
- **Fixed:** an encrypted RAR 5 file that continues into another volume was read wrong, or refused as "wrong
  password, or damaged": each volume's piece was decrypted from its own header, and RAR writes one cipher stream
  over the pieces, which end where the volumes do. With `-p` (names not encrypted) a file in three volumes or more
  was also checked against a middle piece's checksum. Found and fixed with sets made by RARLAB's RAR 7.23, each
  checked against the files packed and `unrar` (research log 98). RAR 3/4 encrypted sets were not seen.
- **Added:** RAR 7 compression (a dictionary over 4 GiB) is read through RARLAB's `unrar` when it is installed:
  bsdtar 3.7.7 and 7-Zip 26.05 both refuse it. The memory the tool may take is held to half the machine's, and a
  member's method now says "RAR 7 compression, a N MiB dictionary" (it said "RAR 1 format"). When several tools
  fail, each one's reason is given, not only the first's.
- **Changed:** a one-column simple or mirror Storage Space is opened whatever it holds. It was refused ("could not
  verify the layout of this space") unless it held NTFS or BitLocker on a GPT, which kept out a space holding ReFS,
  a raw volume or an MBR table, though one column maps the same for every stripe size. `info` says when no volume
  inside confirmed the layout (the owner's decision). Spaces of several columns still need a volume that confirms
  the stripe size.
- **Checked:** macOS's exFAT times. Created, modified and set access times are stored the same way on macOS 27.2.1
  and in 2012 (NGDC's usb-0716, against its Spotlight store's UTC dates), so cdexp's UTC for them is right. Access
  times that macOS wrote alone on usb-0716 are not settled (they fall at night, three before the files' creation):
  the guide says so, and nothing in cdexp changed.
- **Fixed (the same review), reads during an outage:** `entry` answered 200 with its details (`ntfs`, `file_type`,
  `owner`, ...) silently missing while a waiting read held the volume: it answers `503 source_waiting` now. `ls`,
  `entry`, `find` and `zone` still queued on a volume whose zone was not resolved, and an `@N` path queued always:
  they answer 503 within about a second. A `raw` download under way was cut with a reset connection about a second
  after another read began to wait: only the first piece is refused now, later ones queue. `retry_after` gave the
  last wait announced, not the soonest, and 1 for the whole of a retry round: the soonest, and 5 then. A job's
  `source_waiting` could stay set after its last read recovered (two notifications out of order). A file range
  from an offset of 2^63 or more was a 502: empty, as any offset past the end. The 503's text no longer says the
  read that holds the volume is the one that waits, which it need not be (feature `source-waiting-all-routes`).
- **Fixed (the same review), unread folders, each a false absence before:** a path in another case than the
  volume's (`/WINDOWS/SYSTEM32/drivers` under an unread `/Windows/System32`, a hive path in XP's case, `/STRASSE`
  for `/Straße`) was said to be read: unread folders are matched with case folded everywhere (feature
  `unread-any-case`). On a volume with more unread folders than the index names (1,000), a folder that lists
  nothing and a `404` said nothing: they are flagged now, as the folder may be one of the unnamed (feature
  `unread-unnamed`). `diff-root`'s totals under an unread folder were short with nothing said: `unread_dirs` and
  `unread_dirs_unnamed` (feature `diff-root-unread`). `export`'s 404 and a path under a folder named `@...` had no
  `unread`. Also: `diff-root` was a 500 when sizes summed past 2^63; a `find` note naming long unread folders made
  a header line Python's client refuses (over 65,536 bytes), losing the rows: names in it are cut at 200
  characters and any note at 4,000.
- **Fixed (the same review), Linux `network` hooks:** a key reached the finding as a setting's name when a hook's
  line was broken at a form feed, vertical tab, U+2028 or lone CR (only a newline ends a line now), or continued
  past the line cap; past a cut made before the check; and by spellings the shell reads as a key's (`k''ey`,
  `set_pmk`, `-pPASSWORD`, `-u user,pw`, `user%pw`, `--cookie=`, `aead`, a URL with an empty user). A planted
  program was not shown when it came after a harmless first command (`/bin/true && /tmp/x --key k`, `exec`,
  `sh -c`), and hooks were dropped by the 64-setting cap and cut by length with nothing said. Every command's
  program and the plain paths among its arguments are shown now, hooks are kept past the settings cap, and each
  cut is marked.
- **Fixed:** `diff`'s note said row paths are relative to each side's folder: only `under`, `exclude` and the
  matching are; a row's path is the whole path on its volume (found by the MCP server's review).
- **Documented:** Linux `persistence` shows commands whole, so a password on a cron line, an `ExecStart` or an
  authorized key's `command=` is in its output in clear, on purpose (the owner's decision): the guide now says so.
- **Added:** `nonzero-map`'s summary gives `bytes_read`, what the scan read: when the run limit ends a map,
  `scanned_to` is where to go on from, not how far it read (feature `nonzero-bytes-read`). A finished analysis
  whose reads waited out an outage gives `outage_waited_seconds`, in its summary and its job: the seconds by the
  clock in which a read of it was waiting, so a pace can be taken from such a job (feature
  `outage-waited-seconds`; both asked by the MCP server). The wait time was tested with a stand-in wait, not on a
  real outage.
- **Fixed:** a range of a file (`cat --offset/--length`, the download route's `offset` and `length`) stopped at the
  file's recorded size, and the whole read goes on to the end of the data as read: for a file that gives more bytes
  than its recorded size, the ranges joined were not the whole file, and a hash resumed from a cut covered other
  bytes than an uncut one. A range now ends where the whole read ends; a file whose data ends before its recorded
  size is still a short read in both (feature `download-range-to-eof`; asked by the MCP server). Proved on a
  stand-in handle; no such file was looked for on a real image.
- **Changed:** the API's `find` flags (`X-Cdexp-Unread: 1`, with a note naming them) the folders the index build
  could not read that lie below `under`, or anywhere on the volume with no `under`: a search that matched nothing
  there is not an absence. It had flagged only an `under` at or below such a folder (feature
  `find-unread-anywhere`; asked by the MCP server, whose offers were decided by such finds).
- **Added:** `diff-root`'s `deleted_files` and `deleted_bytes`, for a diff that includes deleted entries (feature
  `diff-root-deleted`).
- **Added:** `diff-root` also gives `files` and `bytes`: the live files under the root in the index and the sum of
  their logical sizes, for sizing a side before a job (feature `diff-root-bytes`; asked by the MCP server, whose
  sizing by `find` stopped at find's limit). Not the bytes on disk: the index does not hold those.
- **Changed:** a `404 not_found` for a path under a folder the index build could not read says why and has `unread:
  true` from `entry`, `download-ticket`, `download`, `open-inner` and the registry's `hive` too; only `ls` had said
  it, so a stat or a read of a file there looked absent from the volume (asked by the MCP server). And a listing
  with both the unread note and another keeps both in `X-Cdexp-Note`, where the other had taken its place.
- **Added:** `GET /api/disks/{disk}/volumes/{label}/diff-root` says where `diff` would compare a volume from (the
  folder given, a Time Machine backup's own folder, or `/`), from the index alone and by diff's own rule (feature
  `diff-root-route`); and the feature `diff-summary-roots` declares the summary's `roots`, so a client can tell an
  older server from a diff with no roots (both asked by the MCP server). Tested on built indexes, not a real backup.
- **Added:** flags for what a client had to read out of a note's words (asked by the MCP server, whose security
  review found that a folder's name, which is evidence, could make a match on those words miss the warning). `ls`
  and `find` carry `X-Cdexp-Unread`: `1` when the folder, or one above it, could not be read when the index was
  built; a `404` under such a folder has `unread: true` (feature `unread-flag`). An ext folder's `ls` carries
  `X-Cdexp-Indexed`, `X-Cdexp-Slack-Names` and `X-Cdexp-Slack-State` (`read`, `capped`, `not-read`) (feature
  `ls-slack-counts`).
- **Fixed (tests), from a full run of the suite on 2026-11-12** (3,212 passed, 26 skipped, in four parts; part 4
  rerun file by file after its disk watcher stopped it):
  - `test_registry.py`'s route test failed since a9865a5 for the same reason as the two below; `fs_locked` now asks
    for the disk's name only when it has to wait, so a stand-in volume without one works.
  - `test_exfat_deleted.py`'s reused-cluster test had failed since 2c948f4 (2026-11-07), which moved cat's error
    into the exit message; the test read stderr. The behaviour was right; the test is updated.
  - the Storage Spaces tests left 28 GB of unpacked pools on disk at once (five fixtures of 9 November unpack to 4
    to 5 GB each, kept to the end of the file). Each pool is deleted once no later test asks for it: 7 GB at most.
    A passed test's `tmp_path` is also removed when the test ends (`tmp_path_retention_policy`).
- **Fixed (tests):** two download tests in `test_secreview_gui.py` had failed since the volume routes took their lock
  through `fs_locked` (a9865a5): their stand-in volume had no disk name. They were not run with that change.
- **Changed:** the API's `nonzero-map` refuses a bad `granularity`, a `min_run` below it and a `start` not a multiple
  of it with `400` at once; it had started a job that then failed (asked by the MCP server). A `start` past the
  volume's end is still the job's error: it needs the volume open.
- **Added:** a `503 source_waiting`, and a disk's description while a read of it waits, carry `retry_after`: the
  whole seconds until the waiting read tries the disk's source again, so a client can say "try again in about N s"
  (feature `source-waiting-retry-after`; asked by the MCP server). It is when the answer can next change, not when
  the source is back: that read may fail again and wait longer. A running job's own status does not carry it.
  Tested with made-up waits, not a real outage.
- **Added:** `evtx --ranges` (API `ranges`: true, feature `evtx-ranges`): one row per event log with its oldest and
  newest record's number and written time, read from the log's headers with no record decoded (536 bytes a 64 KiB
  chunk; an `.evt` is read whole). For telling whether a live log still holds a shadow copy's oldest record without
  reading both (asked by the MCP server). The same as a full read on the two `.evtx` test logs and the Hacking
  Case's three `.evt` logs, and, checked by the MCP server, on seven multi-chunk logs of the Data Leakage PC and of
  its shadow copy. From that check: the row's note says when `next_record` is the stale header's (a log not closed
  cleanly) and when the oldest record was written after the newest (the clock set back: the two times do not bound
  the log's); `header_chunks` is given beside `chunks`. Not checked on a real log that wrapped.
- **Fixed:** the API's `ls` of an ext folder gave every deleted name from the folder's directory blocks on any page
  with no indexed entries after it, whatever its `offset` and `limit`: a client paging by `offset` plus the entries
  returned got them again on each later page, and a page could hold more than `limit`. The names take the offsets
  after the indexed entries, in the blocks' order, and `X-Cdexp-Truncated` says when more of them follow (feature
  `ls-slack-paged`; asked by the MCP server). Tested with made-up names on the ext test image, not on a real folder
  with slack names.

### The MCP server's round r1110
- **Changed:** the API's `bytes` and `raw` answer an offset at or past the end of the disk or volume with `400
  past_end` and the `size`, where the code had been the general `bad_request` (the message is the same). A client
  that resumes a download cut at the very end tells "nothing more to read" by the code (feature `raw-past-end`).
- **Added:** `doc-meta`'s `text_preview` for Excel 97-2003 `.xls` files (the shared string table: the text typed
  into cells, a string that crosses into a CONTINUE record included) and PowerPoint 97-2003 `.ppt` files (its text
  atoms, in the stream's order). An encrypted or Excel 95 workbook says so. Read from [MS-XLS] and [MS-PPT] and
  checked on hand-built streams only: Excel and PowerPoint on the test machine could not be driven to save files
  (feature `doc-meta-xls-ppt-text`).
- **Added:** `nonzero-map`: a map of a volume's non-zero ranges, for a volume with no file system, a wiped one, or
  space no file system accounts for. Runs of at least `--min-run` bytes (1 MiB), joined across shorter zero gaps, in
  blocks of `--granularity` (4 KiB), as offsets into the volume and the disk; shorter runs counted; at most
  `--max-runs`, with where to go on from. It needs no index (the MCP server's r1109 ask; feature `nonzero-map`).
- **Added:** the API's `allocated=1` on `find` and `ls` gives each file's `allocated`: the bytes its contents take
  on the volume, from its data runs (a sparse file's holes take none), where the logical `size` alone had been given;
  null where not known, as for contents kept in the file's own record (feature `find-allocated`).
- **Fixed:** `ls` of a FAT volume's root said nothing of its volume label entry, which is not a file and is not
  listed, so a label showed only in `volinfo`. A note on the root's listing (the API's `X-Cdexp-Note`) names the
  label entry, when it was written, and any deleted label entries.
- **Added:** `diff`'s summary says where each side was compared from (`roots`: `a`, `b`, and `a_chosen`, `b_chosen`
  when diff picked a Time Machine backup's folder by itself), as `--under` and `--exclude` are relative to
  those folders: an absolute-path exclude does not match such a side. (A row's path is the whole path on its
  volume: the note first said row paths were relative too, which the MCP server's review found wrong.)
- **Fixed:** `doc-meta` gave an empty `text_preview` with no reason (two blank `.doc` files on the USB images,
  words 0), so an empty document and one not read looked alike. A row with no preview now always says why in its
  note: the main text is empty, the body has no text, an Excel or PowerPoint 97-2003 file whose text is not read, a
  part or stream that could not be read, or a format whose text is not read here.
- **Added:** `persistence` on a Linux root (it was macOS only, and listed nothing there): cron jobs, anacron jobs,
  cron scripts, systemd units with whether each is enabled or masked, init scripts with their runlevels, upstart
  jobs, `rc.local` commands, `ld.so.preload` libraries, and SSH authorized keys with their fingerprints and options,
  each with its file's created and modified times. On the OSDFCon 2019 web server: 161 rows, none written on the day
  of the attack (feature `persistence-linux`).
- **Fixed:** the Linux `network` finding kept a key or password in three more places the commit security reviews
  found: Debian `interfaces` options and Red Hat `ifcfg` values named for one, a NetworkManager keyfile's
  `-secrets` sections, and a hook command that names one.
- **Added:** `network` reads a Linux root too (it read only Windows' hives, and said nothing on a Linux volume):
  the host name, the interfaces as configured (Debian's `interfaces`, Red Hat's `ifcfg-*`, NetworkManager's
  keyfiles, never a key), udev's names by MAC, resolvers, `/etc/hosts`, and dhclient's DHCP leases, which say what
  addresses the machine had and when. On the OSDFCon 2019 web server: `VulnOSv2`, `eth0` on DHCP, and nine leases of
  192.168.210.135 on the day of the attack (feature `network-linux`).
- **Fixed:** a journal lifecycle listed with a filter (`--reason FILE_DELETE`) called a replaced file "deleted":
  the other file's rename onto its name was not among the records listed, so the lifecycle did not see it. On the
  Windows 10 desktop, Chrome's placeholders for `download.jpg`, `QCSetup.exe` and `SDelete.zip` read so. Lifecycles
  now use what the journal's pass over every record found, before the filters: `name_taken_by`, `took_name_of`, and
  `deleted_as` "replaced".
- **Added:** Linux `accounts` says when an account's `/etc/passwd` line was moved since the backup copy
  (`/etc/passwd-`): `line moved (line N in the backup, line M now)` in `since_backup`, and `line_moved`. The tools
  append new accounts and keep the file's order, so a moved line was moved by hand. On the OSDFCon 2019 web server,
  `php` went from line 29 up to line 12, among the system accounts, and nothing had said so (feature
  `accounts-line-moved`).
- **Fixed:** `fat-orphans` and `udf-history` showed their scan's last line ("1 file entries") for minutes while the
  files found were typed and hashed. That second phase now says every 2 s how many of the entries found it has read
  and how many bytes, as a GUI job's progress, and a cancel is taken there, inside a large file too.
- **Fixed:** a journal lifecycle whose file is gone from the volume (`file_now`) with no `FILE_DELETE` among the
  records listed had an empty `deleted` and nothing to say why (a wiped file on the Data Leakage PC). `deleted_as` is
  now `no delete record: ...`, naming the file's last record, which the deletion came after, and why the record can
  be missing.
- **Added:** `text-logs`' `repeated` column: N on rsyslog's "message repeated N times: [...]" lines, each of which
  stands for N more of the message inside, written once; a note and the summary's `repeated_lines` and
  `repeated_events` count them. On the OSDFCon 2019 web server's auth.log, 453 Failed password lines are 1,301
  failures counted that way, against btmp's 1,298, where the lines alone had given about 450.
- **Fixed:** `sqlite`'s "tables none found" said nothing more, so an empty database and one the reader did not parse
  read alike (a 28 KB FileZilla `queue.sqlite3`). A note now gives the file's size, its page size and count by the
  header and in the file, how many pages are all zeros, the schema records found by type, and a `CREATE TABLE` it
  did not read. And a table constraint written without a space (`UNIQUE(x)`, `CHECK(n>0)`) is no longer read as a
  column, which had given that table's records one column too many to match.
- **Fixed:** `diff` of two inner disks (VMDKs in E01s with acquisition dates) gave `sides_order` "not known". An
  inner disk now takes the acquisition of the image it is a file in, labelled as that image's in `basis`, and the
  summary's `acquired_from` says whose each side's time is.
- **Fixed:** a GUI `diff` job had no progress and could not be cancelled: the job's log was never passed to it, and
  the log is where a job's progress is set and its cancel taken. A hashed diff of two 8 GB images in remote E01s said
  nothing for 23 minutes and ran on after its cancel. It now says how many paths of the total it has compared and how
  many bytes it has hashed, every 2 s, inside a large file too, and a cancel stops it there.
- **Added:** on ext, deleted files where they are. `ls` of a live folder lists the deleted names its own directory
  blocks still hold (ext keeps them only there), marked deleted, with their inode's size, times and a fast symlink's
  target while that inode is a deleted one; `@N` reads a deleted inode the index has no entry for (`/(inode N)`),
  where it had been a bare not found; and the API's `owner=1` gives `ls` and `find` rows on ext their owner, which
  only `entry` had. On the OSDFCon 2019 web server, `/tmp` now lists 33 deleted names, and `@1177370` is
  `man-db.config.WSxDEf`'s root-owned symlink to `(overlay-whiteout)`, deleted at 11:05:47Z, beside the overlayfs
  exploit's `ofs-lib.so` (feature `ext-deleted-entries`).
- **Added:** `mail`'s `attachment_sha256`, each attachment's SHA-256 (PST, OST and mbox), so a saved file can be tied
  to the message it came in by hash, not by size. A message with no attachment whose text speaks of one gets a note
  saying so, and in Thunderbird's folders an attachment deleted (`text/x-moz-deleted`) or detached to a file
  (`X-Mozilla-External-Attachment-URL`) is said: a Sent copy with `attachment_count` 0 whose text said documents were
  attached had nothing to explain it (feature `mail-attachment-hashes`).
- **Added:** `recycle-bin --contents-info` (`contents_info: true`) types and hashes each item's contents, a live file
  on the volume or else the first shadow copy that holds them: `contents_type`, `contents_type_mismatch` (the
  original name's extension against the bytes), `contents_sha256` and `contents_read_from`. The Data Leakage PC's
  items only in 1@vss1 had been named but typed and hashed by hand (feature `recycle-bin-contents-info`).
- **Added:** `clock-changes` explains a forward jump over times the log had already written (on the Windows 10
  desktop, 19:58 to 00:58 after records of 00:17 and 00:46): `already_past_old` counts those records, and when there
  are any, the clock had been set back with no change logged, most often at boot from a hardware clock kept in
  another zone. `slow_since` is the boot before the change, in the log's order, and `stamped_early` the records
  written from it to the change, each about `jump_seconds` early. `timeline --clock-corrected` leaves these alone
  (feature `clock-changes-slow`).
- **Fixed:** the journal's lifecycles gave a file moved to the Recycle Bin no `deleted_as`, and with the bin excluded
  (`--exclude '/$Recycle.Bin/*'`) its deletion was lost: only the rename away from its folder was left. `deleted_as`
  is now `recycled: ...`, naming its path in the bin (`$Recycle.Bin`, `RECYCLER` or `RECYCLED`), when it was moved
  there, and when it was deleted from it, if it was; those records are seen before the exclude (feature
  `journal-recycled`).
- **Fixed:** `jumplists` named AppID `28c8b86deab549a1` "Internet Explorer 8 / 9", and so named Internet Explorer 11
  on the Data Leakage PC. That AppID is the CRC-64 of IE's AppUserModelID, `Microsoft.InternetExplorer.Default`, which
  IE 8 to 11 all set: it is now "Internet Explorer 8 to 11", the version not being in it. IE's own path in Program
  Files, 64-bit or 32-bit, is now named too (computed from the path, any version).
- **Fixed:** a Chromium search whose `keyword_search_terms` row names a URL row now holding another search (its id
  reused) was given that other search's times: on the Data Leakage PC, "how to leak a secret" and "cloud storage"
  were both timed by a results page for "information leakage cases". It now takes its URL, title and times from the
  URL rows whose own query is its terms, or has no time, and `state` says which.
- **Added:** `browser-history --search-once` (`search_once: true`): one search row per terms in each database, the
  first, with `times_seen` and `last_time`, in place of one per page load of the results, which came as
  near-duplicate pairs from the address bar and the results page (feature `browser-search-once`).
- **Added:** `prefetch`'s `executable_path`, the program's full path from the files it loaded (the header holds only
  its name, cut at 29 characters), and `loaded_only_here`, up to 20 files a run loaded that no other prefetch file of
  the same executable name did. Windows keeps one prefetch file per command line for programs that host others, so
  the Hacking Case's 15 RUNDLL32.EXE rows, all of one path, could not be told apart; now they read as DESK.CPL,
  NCPA.CPL, NEWDEV.DLL, Windows Media Player, and APPWIZ.CPL with 123WASP.EXE and ANONYMIZER WEBSITE.LNK (feature
  `prefetch-only-here`).
- **Fixed:** `zipscan` marked nothing in the end records random bytes hold by chance: a Zip64 locator of disk 7 of 0
  disks, or one whose EOCD offset puts the archive's start before the disk's byte 0, read like a real one. The new
  `implausible` column says why such a record cannot be what its signature says, and the summary counts them
  (`end_records_implausible`); a locator a Zip64 EOCD ends at is taken as real. The 256 MiB a scan reads at most is
  now said by the job's first progress line, before the read, and `next_offset` gives where to scan from next. The
  GUI's `400` with neither `path` nor `disk_offset` given no longer reads like a "not both" error (feature
  `zipscan-implausible`).
- **Fixed:** `volinfo` (`GET .../metadata`, the MCP server's volume_info) read ext's `last_mounted_on` and `label`,
  and XFS's `label`, to the field's end, past the NUL that ends them: a mount point of `/` written over `/target`
  read `/\u0000arget`. They now end at the NUL, and what follows it, the earlier value's tail, is kept as
  `last_mounted_on_residue` or `label_residue` (feature `volume-metadata-residue`).
- **Fixed:** a long GUI or API analysis lost what it was reading when the disk's source was out for more than the
  request's own retries (about 8 s for a lost connection, 40 s for a server's errors): fat-orphans and udf-history
  after 13 minutes, evtx 4 logs, prefetch 5 files. A read in an analysis job now waits out an outage, 15, 30, 60
  and 120 s with the retries again after each, before it is given up. While it waits, the job's `source_waiting`
  says so; a cancel ends the wait at once; a read that then succeeds is counted in `reads_recovered`, with a note
  (feature `job-outage-wait`). Probes, and reads outside a job (a listing, the CLI), fail as soon as before.
- **Fixed:** the GUI's raw download (`GET .../raw`, the MCP server's search_bytes) was cut off by a passing outage of
  a remote source. It now waits the outage out too, within 240 s of the read's first attempt, under a client's 600 s
  read timeout (feature `raw-outage-wait`).
- **Added:** `GET /api/disks/{disk}` gives `source_waiting` while a read of the disk waits out an outage, and answers
  it without reading the disk or queueing behind the waiting read (feature `disk-source-waiting`).
- **Added:** `lnk --all` (`all: true`) reads every `.lnk` on the volume, live and deleted. With the default, which reads
  only the users' Recent folders, the summary's `covered` says so and `elsewhere` counts the other `.lnk` files, and a
  note names their folders with the most first (feature `lnk-coverage`). On the CFReDS Hacking Case the default read
  8 and now says 153 others were left out (12 in Mr. Evil's Desktop\\Tools, the rest mostly in the Start Menus); `--all` reads
  all 161.

### The MCP server's round r1109: remote reads, failures and years
- **Added:** `doc-meta`'s `text_preview` for Word 97-2003 `.doc` files, read through the piece table as [MS-DOC]
  gives it (one-byte and UTF-16 pieces in character order, a fast save's included; fields as their results; table
  cells as lines). An encrypted `.doc`, or one of Word 6 or 95, has none, and the row's note says why (feature
  `doc-meta-doc-text`). Checked on a `.doc` macOS's textutil wrote; the Data Leakage removable media's are next.
- **Added:** `explorer` lists Office's File MRU and Place MRU per application and version (per signed-in account from
  Office 2013 on), `Item 1` the most recent, with a new `opened` column: when each was last opened, from the value's
  `[T...]` FILETIME, which had been left for the reader to decode (feature `explorer-office-mru`).
- **Fixed:** `read --fat-entries` showed a FAT volume label as an 8.3 name, a dot inside it (`IAMAN $_.@`, where
  `volume_info` and Windows show `IAMAN $_@`). A label is 11 characters with no extension.
- **Fixed:** `diff` called two entries of one record number a move, though another file or folder had taken up the
  freed record (on the Data Leakage PC, live against its shadow copy, a Recycle Bin folder and Eraser's Logs folder,
  made after the copy). A move by record now needs the same created time too, which a move keeps; the rest are
  counted (`records_reused`). The details say `same record and created time`, or that no created time was there to
  check by (feature `diff-record-reuse`).
- **Added:** `diff`'s summary says which side is the earlier (`sides_order`: a shadow copy of the other side, or the
  shadow copies' and images' times), a note says so when it is B, and `--older-first` (`older_first`) swaps the
  sides then, so changes read forward in time (feature `diff-sides-order`).
- **Fixed:** on a shadow copy, a mail store or Windows Search database that Windows removed from the copy as it made
  it (FilesNotToSnapshot's `OutlookOST`; Windows Search's own files) was reported as a file the reader could not open
  ("not a PST/OST/PAB file libpff can open", "no SystemIndex_0A table: not a Windows Search index"). `mail` and
  `search-index` now say Windows removed it, with the two MFT records' sequence numbers that show it, and to read it
  on the volume (research log 97; the CFReDS Data Leakage PC's 1@vss1).
- **Fixed:** an entry whose inode a remote read missed (a timeout) became kind `other`, was never walked, and left no
  gap in the index (`/etc` on the Linux web server read remotely, listing nothing). Its inode is read again as a
  directory listing is, and one still unread is recorded among the unreadable directories, so `ls` and the build say
  what is missing. `find` under an unreadable directory now carries the same note as `ls` (feature `find-unread-note`).
- **Fixed:** reads of a remote E01 or Ex01 sent together took turns: one lock was held across every segment file's
  read, and the GUI's view of the image held another. One slow request held up every other read (the cdexp MCP
  server's round r1109: five to seven hive reads sent together all hit its 600 s limit, and took seconds one at a
  time). A remote segment is now read at an offset with no lock, a local one under its own segment's lock, and the
  GUI reads the image by offset.
- **Fixed:** a read that needed one page of a running job's prefetch (an index build's, check-image's) waited until
  the job's whole batch was in. Each run's pages are now free as soon as that run is.
- **Fixed:** check-image's cancel took no effect while a batch of 1,024 chunks was fetched from a remote image (a
  cancel at 1% on the MCP server's round r1109). The batch's progress now gives the job a place to stop, at least
  every 5 s, after the requests already sent.
- **Fixed:** a remote set whose next segment or part got no answer (a timeout, a server error each time) was cut
  short there and called broken ("segment 2 is missing"). That probe now fails with "whether X.E02 exists could not be
  checked … try again"; a 4xx answer is still a file that is not there. The GUI API answers a disk open that failed
  this way, or any open whose source did not answer, `503 source_unreachable` with `retry: true`, where it had been
  `no_disk` or `open_failed` by the path taken (feature `source-unreachable`).
- **Changed:** an analysis's `read_failures` counts that job's own failed requests (its thread's and its prefetch
  threads'), where it was the server process's; `failed_reads` gives each one's byte range and a digest telling the set's files apart (never the host or file name), and the
  note no longer promises notes naming what was left out (feature `read-failures-per-job`).
- **Fixed:** `text-logs` with no time zone known gave syslog lines (auth.log, syslog) a null `time_local`: their year
  came only from boots or the last-write time in local time. The year now rests on the last-write time in UTC,
  `year_from` and a note saying so; `time` stays null without a zone (feature `text-logs-utc-year`).

### Storage Spaces: a mirror imaged during a repair
- **Fixed:** a mirror space imaged while Windows brought a returning member up to date read that member's stale
  copy, without a word (262,144 blocks of older data or zeros on the Windows 11 fixture), and was called a three-way
  mirror. Windows marks the old copy stale and builds a new one (being regenerated); cdexp now reads the copy not
  marked, and the one being regenerated before a stale one when nothing else is given. It says which slabs have
  marked copies, and counts the copy being built as none of the space's. `copy=N` reads a repair's copy N where a
  slab has one (research log 96, backlog SS-5).
- **Changed:** the write-back cache's copies are read in the same order, and the description says when a repair of
  the cache was under way.

### Storage Spaces: a pool stopped during a repair, and the parity journal
- **Fixed:** a parity space imaged while Windows was repairing it onto a new disk was refused ("two extents for
  column 1"). Windows marks the lost disk's copy stale and the new copy as being regenerated, and reads neither: it
  rebuilds the column from parity. cdexp now does the same, and names the copies it left out; `copy=N` in the
  source reads copy N instead (research log 95, backlog SS-5).
- **Added:** the parity journal is read (an `SPVDT` object on newer pools, the write-back cache's second log on
  Server 2022): Windows marks a row there before writing it on the members. Where a column is rebuilt from parity,
  the description says how many rows the journal marks, the only ones where the rebuild can be wrong (backlog SS-1).
- **Added:** a pool stopped while Windows brought a returning member up to date carries no mark on its extents, and
  read with every member, that member's column returns older data. The journal's newest slot is then of a kind not
  read (kind 3); cdexp warns of it and points to `check-disk`.

### Storage Spaces: the write-back cache log's index
- **Changed:** Windows Server 2022's SPACELOG log holds index records (descriptor kind 0x105) every 2,033 writes or
  so. cdexp counted one as a record of a shape not seen and warned that data might be missing. They are now read
  and checked against the writes they name; a disagreement is said (research log 94, backlog SS-2).

### qcow2 and qcow: the old AES encryption
- **Added:** images in qcow's old AES encryption (qcow2 and qcow version 1, `encrypt.format=aes`) are read with their
  password (`cdexp unlock DISK -v image`, or the GUI's Image password), as qemu-img decrypts them (research log 93).
  They were refused by name. The format cannot check a password, so a wrong one reads as noise: the description
  says so, and `unlock` says when it finds no file system.

### Storage Spaces: pools of 4 KiB-sector disks
- **Fixed:** a simple or mirror space on a pool of 4 KiB-sector disks was refused ("could not verify the layout"):
  the volume check looked for the GPT header at byte 512 only. It now takes the space's sector size from where the
  header is (research log 92).
- The write-back cache checked on such a pool: entries counted in 4 KiB sectors, and chunks destaged and then cached
  again in part, read part from the cache and part from the members, as Windows wrote them (`spaces-spcache-4k`,
  research backlog SS-3).

### Storage Spaces: write-back caches of simple and mirror spaces
- **Fixed:** Windows 11 build 26300 gives simple and mirror spaces an SPCACHE write-back cache, and cdexp read one
  for parity spaces only. A thin mirror or simple space whose newest writes were still in it was refused, or read
  older data or zeros. The cache is now read for every kind of space (research log 91).
- **Fixed:** a fixed simple space could be described as thin: the provisioning byte is now read field by field.
- Mirror and simple spaces in several extent runs, fixed and thin, checked against Windows' hashes
  (`spaces-runs-mirror`, research backlog SS-6).

### check-archive: members recorded as FIFOs
- **Fixed:** a zip member recorded as a FIFO or device that holds data was left out of `check-archive` without a
  word (`0 checked`). Info-ZIP's `zip out.zip -` writes one: it records the mode of the pipe it read. Such members
  are now checked, with a note of what they were recorded as. Found checking zips over 4 GiB from Info-ZIP,
  `ditto`, 7-Zip, .NET and Windows' `tar.exe`, which all read right (research log 90).

### reg: keys whose names differ only in case
- **Changed:** checked on Windows 11 (research log 89): Windows opens the first of subkeys whose names differ
  only in case by any of the names, listing only it, and reads the first of such values. The analyses now take the
  first as Windows does (they had taken the one named exactly), and every reader of values does too (the time zone
  had taken the last, schedtasks compared names exactly); `reg` still opens the one named exactly, saying what
  Windows opens. A note names the others. Explorer's MRU lists read each key's values once, not once a slot (the commit
  security review of a0143b3).
- **Fixed:** `reg` (and the API's registry key) opened keys through dissect.regf's `subkey()`, which caches by the
  lower-cased name, so a crafted hive with both `Run` and `RUN` showed `Run`'s values under `RUN`; and an `lf` or
  `lh` list's wrong name hint or hash left a listed key that could not be opened. Keys are now found by looking
  through the subkeys: an exact name first, else Windows' case rule, the first of several with a note. Such
  subkeys and values carry `case_duplicate` (the cdexp MCP server's round 12 adversarial review).
- **Fixed:** the analyses that read keys by path (`timezone`, `accounts`, `network`, `system`, `usb`,
  `execution`, `tasks`, `shellbags`, Explorer's MRU lists) open them the same way. A crafted SYSTEM hive whose
  `TimeZoneInformation` had a wrong `lf` name hint, beside a decoy `TIMEZONEINFORMATION`, gave the decoy's zone;
  the exact name is now opened, and the decoy named in the finding's notes (and in `accounts`', `network`'s,
  `system`'s, `usb`'s, `execution`'s, `tasks`', `shellbags`' and the MRU lists' notes: a lookup note is kept on
  the hive, so none is lost where a reader keeps no list). Each key's subkeys are indexed once by name, so a loop
  opening many subkeys of one key no longer reads the whole list each time, and every shellbag value, empty or
  unreadable too, counts toward the shellbags limit (the commit security review of 1f32e0b). The kept indexes
  stay within a million subkeys per hive, the least recently used let go first (never the one in use), with a
  note when any is.

### Android Binary XML checked on a real phone's files
- **Tested:** `abx.py` reads Android 14's `settings_global.xml`, `settings_secure.xml`, `settings_system.xml` and
  `packages.xml` from Josh Hickman's Pixel 7a image (Digital Corpora) whole, every tag closed; its
  `settings_global.xml` is now a test fixture, and the time zone's `auto_time` and `auto_time_zone` are read from it.

### on_volume: one set of words in search-index, spotlight and installs
- **Changed:** `on_volume` is `live` (there) and `missing` (nothing there) in all three, where search-index said
  `yes`/`no`, spotlight `yes`/`no` and installs `not found`; search-index's `no` (nothing at the path) and
  spotlight's (no live file with the inode) had read alike. `deleted` and `renamed` keep their meanings. The summary
  keys follow (`on_volume_live`, `on_volume_missing`, installs' `missing`); feature `on-volume-words` (the cdexp MCP
  server's eval round r1104).

### udf-history: its files open as @at:ENTRY_OFFSET
- **Added:** `@at:OFFSET`, the entry recorded at that byte of the volume. On UDF it is the File Entry there, decoded
  where it is, so the files udf-history recovers open in `cat`, `stat`, `cp` and the API's `entry`, `ls`,
  `download-ticket` and `download` (the MCP server's `read_file` and `hash_files`) by its new `entry_offset`
  column; on FAT and exFAT it is `@N`. UDF's `@N` keeps its meaning (the cdexp MCP server's eval round 7).

### udf-history: each run's place in the file
- **Added:** `udf-history`'s `data_map` (`FILEOFF@VOLOFF+LEN`) and `runs_complete`, as `f2fs-deleted` has: `data_runs`
  leave out unrecorded extents, so summing their lengths placed a later byte too early. `doc-meta --recovered`
  reads by `data_map`, stopping at a hole instead of joining the next run on (the cdexp MCP server's round 12
  adversarial review).

### FAT: any directory entry by its offset
- **Added:** on FAT, `@N` for an offset the index has no entry at is the 8.3 directory entry at byte N, decoded where
  it is (long name from the slots before it, contents as a deleted entry's): fat-orphans' files by `entry_offset`, or
  carved entries, in `cat`, `stat` and the API's `entry`, `ls` and `download`. Its path is `/(directory entry at N)/NAME`
  and it carries a note (`carved`). The cdexp MCP server's eval round 7. Feature `fat-carved-ref`.

### Reads of deleted FAT and exFAT files whose clusters are in use again
- **Changed:** `cat` and the download route (which the MCP server's `hash_files` and `read_file` use) fail as before
  for such a file, and their error now names the live files that hold the clusters now (`its clusters are held now
  by /extended.bin`), as `stat` and `doc-meta` already did. The cdexp MCP server's round 12.

### recycle-bin: record files anywhere
- **Added:** `recycle-bin PATH`: `$I` and `INFO2` files outside a Recycle Bin folder (copied out of one, or carved and
  saved), or every one under a folder; a file named directly is read by its name, or, renamed, as `$I` and then as
  `INFO2`. Such a record has no `user`, and its note says it is loose. The cdexp MCP server's round 12 (zip headers
  and LNK files had their decoders already: `zipscan`, `lnk PATH`). Feature `recycle-bin-paths`.

### read --fat-entries: FAT directory entries from raw bytes
- **Added:** `read --fat-entries` decodes every 32-byte slot of a range as a FAT directory entry, with no file system
  needed (carving): live, deleted and unused entries, long names tied by their checksum (a deleted entry's first
  character recovered from it), orphan long-name runs, clusters, sizes and wall-clock times. A slot that breaks FAT's
  rules is still shown, marked implausible with the reasons. At most 2 MiB at a time. Also `GET /bytes?decode=fat`
  (feature `fat-entries`). On the Windows-written FAT fixtures every directory decodes to the names the index lists.
- **Fixed:** with `--json`, a carved long name holding a C1 control (U+009B) was printed raw; non-ASCII is escaped.

### check-disk: Storage Spaces ranges name their files
- **Added:** a space's mirror copies that differ and stripes that do not match their parity now get `files`, the
  files in those ranges, in the CLI and the GUI (the MCP server's eval round 7). On the stale parity pool the 17
  stripes name exactly the three files that read wrong with the stale member given.

### ls on exFAT: what an empty directory was read from
- **Added:** the index keeps each live exFAT directory's first cluster, cluster count, volume offset and how many of
  its clusters the bitmap marks free (`exfat_dir`; exFAT indexes are rebuilt once). `ls` and the API's
  `X-Cdexp-Note` say what was read when a directory lists nothing, and flag a live directory with free clusters (the
  MCP server's eval round 7). A directory over the 256 MiB limit is recorded as refused, its clusters not followed.

### HTTP sources: a User-Agent of cdexp's own
- **Changed:** HTTP sources and `preserve` send `cdexp/VERSION` as their User-Agent, or `CDEXP_USER_AGENT`, where
  they sent python-requests' (a server answered 406). A value with a control character is refused before any request.

### system: each profile's last logon and logoff
- **Added:** `system`'s `profiles`: each ProfileList profile's LocalProfileLoadTime (a logon) and
  LocalProfileUnloadTime (a logoff), from Windows 7 on, with its SID, folder, key time and the SAM account of that
  SID; service profiles are in the JSON only, a `.bak` copy is marked (feature `system-profiles`).

### accounts: Linux accounts against passwd-, shadow- and group-
- **Added:** each Linux account gets `since_backup` (added, or the fields changed; a password only as "password",
  never output) from the backups `useradd`, `passwd`, `vipw` and the like write before a change; the finding gets
  `backup`: when both were written, accounts removed, group memberships joined and left, groups added and removed.
  On the OSDFCon webserver: the system account mail given a password and /bin/bash and put in sudo between 11:06 and
  11:14 UTC on 2019-10-05 (feature `accounts-backup`).
- **Fixed** before release (commit reviews): group members are compared by set, and group and group- are read up to
  4 MiB each with no cap on the groups compared, so a padded group file cannot hide a later sudo change.

### timeline --clock-corrected: times written on a fast clock
- **Added:** `clock-changes` gains `wrong_since` (for a clock set back, the last boot or large change logged before
  it, an inference) and `logged_again` (records the same log wrote after the change with times in that stretch). A
  clock set forward gets neither. `timeline --clock-corrected` (NTFS; API `clock_corrected`, a GUI checkbox)
  subtracts the error from times in such a stretch, saying so in the entry's name; where the log shows the clock ran
  the stretch again, the time is left as written. Checked on a Windows 11 VM's own System and Security logs: 898
  large changes, 882 forward, 16 set back, none run again.
- **Fixed** before release: `logged_again` is counted over every record, and only a count of 0 lets a stretch be
  corrected.

### check-times on FAT and exFAT: accessed before created
- **Added:** `check-times` on FAT and exFAT lists every entry, deleted ones too, whose access time is earlier than
  its creation, from the index alone (checks `fat-order` and `exfat-order`), compared at the access time's
  resolution and on one clock only. API and GUI too (feature `check-times-fat`). On Windows' exFAT fixture: 50
  checked, 0 found.

### mail-diff: two volumes' mail compared by Message-ID
- **Added:** `mail-diff` (API kind `mail-diff` with `other_disk` and `other_volume`, GUI Compare mail with…) runs
  `mail` on each side and matches messages by Message-ID (Outlook's PR_INTERNET_MESSAGE_ID is now read), else by
  subject, sender and time, said in `matched_by`. Each changed message is a row: added, removed, moved or deleted,
  with `in_a` and `in_b`. Mail rows gain `message_id` (feature `mail-diff`).

### diff --into-images: inside a disk image that changed
- **Added:** `diff --into-images` (API `into_images`, a GUI checkbox) opens a changed VHD, VMDK, E01 or other image
  file on each side, indexes its largest file system and compares the two, one level deep, up to 8 images: rows
  `IMAGE#PATH`, and a note and `summary.inside_images` per image. Tested on two zips holding an ext4 image (feature
  `diff-into-images`). An image path that would parse to another source is refused, and errors are scrubbed of SAS
  tokens.

### Hash sets: PostgreSQL, and NIST's RDS v3 through its index
- **Added:** `hashsets import NAME SOURCE postgresql://USER@HOST:PORT/DATABASE#TABLE` copies an RDS v3 SQLite, a CSV
  or a list into a PostgreSQL table and registers it, so several machines share one set; `hashsets add` takes such
  a URL too. A URL holding a password is refused (use `~/.pgpass` or `PGPASSWORD`). Hashes are stored as bytes, an
  RDS set's rows once per SHA-256. psycopg is the `[postgres]` extra. Checked against a local PostgreSQL 17: a
  million NIST RDS 2026.03.1 rows import in 3.5 s, a lookup takes 6 ms.
- **Fixed:** a lookup in NIST's RDS v3 scanned the whole FILE table, 91 s on the 35.5 GiB 2026.03.1 iOS minimal set;
  it now goes through the index NIST made, 1 ms. Where every row has a SHA-256, MD5 and SHA-1 are not looked up
  when SHA-256 is, and a note says so.

### ext-deleted and ext-journal: meta_bg and external journals
- **Fixed:** on an ext volume with meta_bg (made by resize2fs past its reserved descriptor blocks), every group past
  the first metadata group took another group's descriptor, and its files read as zeros or other files' blocks.
  Each metadata group's own descriptors are now read (fixture `make-ext4-metabg.sh`: 700 files, all right).
  Descriptor sizes ext4 does not allow are refused with a note.
- **Added:** `--journal-volume LABEL` (API `journal_volume`, a GUI field) reads a journal kept on another device
  (`mke2fs -O journal_dev`), checked by its UUID; without it, a note gives the UUID (feature
  `ext-external-journal`).

### ext-deleted: earlier files of an inode, names in live directories
- **Added:** the journal's copies of earlier files that held a deleted inode's number are rows of their own
  (`earlier_file`, 16 at most, the rest counted); `names_now` lists deleted names left in the slack of the live
  directories' blocks (features `ext-earlier-files`, `ext-names-now`). On the OSDFCon webserver: 284 earlier files,
  104 named.
- **Changed:** `names` always holds `likely_name`; with none, `likely_from` starts `none:` with the reasons;
  `likely_basis` gives the rule, `likely_seen` the name's first and last commits; a name live only before the
  inode's file was made is no longer its likely name (58 inodes on the OSDFCon webserver changed).

### doc-meta: an OOXML document's text
- **Added:** `text_preview`: a Word document's paragraphs, a workbook's shared strings or a presentation's slides,
  the first 300 characters, cut at a word, read in one pass within 8 MiB for all parts (feature `doc-meta-text`).

### diff: changes by folder, moves on FAT, Office's caches
- **Added:** `summary.by_folder` and a note count the changes by folder, cut at `--folder-depth` (default 3; API
  `folder_depth`) (feature `diff-by-folder`).
- **Changed:** a move on FAT or exFAT says when it moved is not recorded. As noise, INetCache now means Internet
  Explorer's own cache only: Content.Outlook, Content.Word and Content.MSO hold evidence and are no longer left out.

### stat and the API: @SEGMENT-SEQUENCE on NTFS
- **Added:** `@N-S` names the file of MFT segment N with sequence S while its record holds it (in use with S, or
  free with S or S+1, said as deleted); otherwise it is refused, saying what the record holds and pointing at
  `journal --ref N-S`. The API's `ls` and `entry` take it (feature `ref-sequence`).

### pcap: which end is the capturing machine
- **Added:** `local_side` and `local_from`, only from records: a pcapng interface block's own addresses, the
  addresses this volume's Windows recorded for its adapters, and the address W32Time 35 in the System log records
  as the machine's own. Never guessed from the busiest address; a capture with none recorded gets a note (feature
  `pcap-local`). On the Hacking Case laptop the System log's address is in no conversation, and the note says so.

### check-archive --path: an archive in a volume, or a folder of them
- **Added:** `check-archive --path` (API `path`) checks an archive file inside a volume where it lies. A folder may
  be named: every file under it is tried by its first bytes, up to 10,000 files and 200 archives, and rows gain an
  `archive` column (features `check-archive-path`, `check-archive-folder`).

### browser-history: host, search_from, one visit's copies
- **Added:** `host`, and `search_from` naming where `search_terms` came from. On XP, a later copy of a visit in the
  daily and weekly MSHist files (same user, kind and URL, within a second) names the first in `same_as` and is not
  dropped (feature `browser-host-same-as`); 70 marked on the Hacking Case.

### journal: deleted_as and name_times
- **Added:** a deleted file's lifecycle says `deleted_as`: "download placeholder" (a browser's partial-download
  name), "replaced" (another file took its name within 60 s, in either order of their records) or "deleted"; the
  note says the journal records no actor (feature `journal-deleted-as`). `name_times` gives when each name was first
  seen (feature `journal-name-times`). The either-order match is checked on synthetic records only.

### evtx: logons, XP's events, drivers' empty packets
- **Added:** `decoded` for Security 4624, 4625, 4634, 4647 and 4648 (from Microsoft's documented fields; the tests
  use no real Security.evtx, and the MCP server checked them on the Data Leakage PC), XP's W32Time 35, Workstation
  3260 and EventLog 6011, and Tcpip 4201 (features `evtx-decoded-logons`, `evtx-driver-packets`).
- **Fixed:** a driver's event packet holding nothing past its code was decoded as an I/O error (IRP_MJ_CREATE, status
  0): it is left undecoded. A binary dump is shown as hex unless it is plain ASCII.

### mail: stores not read, the owner's messages, previews
- **Added:** `stores_not_read` and `missing_readers` (an .ost with no libpff installed had ended done with 0 rows);
  the first note says how to install it. `GET /api/info` lists the optional readers. `from_owner` marks messages sent
  by the store's own account (inferred); `empty_stores`; and other programs' mail on the volume (.eml, .emlx, Outlook
  for Mac, Lotus Notes, Eudora, Forté Agent) is counted as not read (feature `mail-owner`).
- **Changed:** `body_preview` is up to 300 characters, cut at a word, ending with … where the text goes on.

### exif: phone videos
- **Added:** MP4 and QuickTime videos' metadata boxes: times, duration, size, and the camera's entries in each
  layout phones write; rows gain `media` and `duration`. AVI, Matroska, WMV, MPEG and the like are named and counted
  (`summary.videos_not_read`). Checked against ffprobe on FFmpeg's samples (feature `exif-video`).

### free-search: progress, and a cancel keeps the rows
- **Added:** each 64 MiB step logs the speed and the time left. A cancelled GUI analysis keeps the rows stored
  before the cancel (`partial_rows`, `cancelled: true`, a first note saying so) (feature `analysis-partial`).

### recycle-bin: when an item left the bin
- **Added:** on NTFS, `removed` and `removed_how` from the change journal: the contents' delete (purged) or their
  rename out of the bin (restored or moved, and where to). A $I item found restored has `purged` false (feature
  `recycle-bin-removed`).

### Remote reads: longer back-off, failures counted
- **Changed:** after a 408, 429 or 5xx, retries wait 0.5, 2, 8 and 30 s. Requests that fail after every retry are
  counted: a GUI analysis that read past one leads its notes with it and has `read_failures` (feature
  `read-failures`); the CLI ends with a warning.
- **Fixed:** the 404 or 410 for the part after a split set's or E01's last was counted as a failed read.
- **Changed:** remote read errors say "the disk's source", not its host and file name, as row data goes into
  reports; the CLI's own error line still names it.

### GUI API: two small fixes for the MCP session
- **Fixed:** a kind on the wrong file system (xfs-log, ext-deleted, check-volume on exFAT and others) answered 500,
  not 400 "works on ... volumes only".
- **Added:** feature `diff-roots`, so a client can tell a server that honours `diff`'s `root_a` and `root_b`.

### xfs-log: the XFS log
- **Added:** `cdexp xfs-log` (GUI Analyze > Linux > XFS log, feature `xfs-log`) reads every record of the log's ring
  and lists inode copies, directory entries and extent free intents, oldest first. A file no longer on the volume
  gets whether its blocks are free and its data's SHA-256; names are tied to the generation of the file they named.
  Checked against `xfs_logprint` on logs Linux wrote and on a RHEL 9 VM's six XFS volumes (956 records, 72,170
  items, 442 files only in the logs).
- **Fixed:** a folder's path, and a freed entry's name, could go to another generation of the same inode number. A
  freed entry whose file type differs from the inode copy's is listed, flagged, not dropped.

### JFFS2 and CramFS
- **Added:** JFFS2 and CramFS volumes are read, in either byte order: files, folders, links, modes, owners and
  contents. Own readers (dissect.jffs and dissect.cramfs fell short on test images): JFFS2's newest node of each name
  and range, CRCs checked, deleted names listed as deleted; CramFS's CRC and whole-block zlib. UBI and UBIFS are
  named, not read. Checked on images mkfs.jffs2 and mkfs.cramfs made, and on a JFFS2 the Linux 6.6 kernel wrote and
  garbage-collected: all 16 entries as the kernel lists them.

### yara: YARA rules over a volume's files
- **Added:** `cdexp yara` scans the files the index selects with YARA rules (YARA-X 1.21.0, the optional `[yara]`
  extra): one row per rule matched, with tags, metadata, the first matches and the SHA-256 of the bytes scanned.
  Rule files at the command line; rule text in the GUI and over REST, where `include` is refused. Checked against
  YARA 4.2.3 on an ext4 image of 941 files: the same 1,356 matches. `--max-size` holds while a file is read.

### L01: EnCase logical evidence files
- **Added:** an L01 opens as a volume of its files, from its ltree section; `check-archive` compares the recorded
  hashes. Checked on Digital Corpora's two NGDC iPhone L01s (EnCase 7.2.4.2): 9,219 and 13,867 files identical to
  libewf's ewfexport, every MD5 matching. Lx01 stays refused by name.

### REST parity with the CLI
- **Added:** `find`'s `exclude` repeatable (feature `find-excludes`); `unlock`'s `passwords`, a list (feature
  `unlock-passwords`); `azure preserve`'s `subscription` and `custody_dir` (`preserve-custody-dir`);
  `download-ticket`'s variant `ea`, one extended attribute's whole value (`download-ea`). A password list held in
  memory only is redacted from responses whole.

### xfs-deleted: deleted XFS files
- **Added:** `cdexp xfs-deleted` (GUI Linux > XFS deleted files) lists free inodes whose data fork still holds its
  last extents, with their times, whether the blocks are still free, and for free ones the data's type and SHA-256;
  names from freed directory entries. A file made and deleted within one mount leaves none. On the fixture every
  deleted file is found with the extents `xfs_bmap` gave before deletion. No file is extracted.

### grep: content search
- **Added:** `cdexp grep` (GUI Any volume > Search file contents) searches the files the index selects for text
  (UTF-8 and UTF-16LE), hex bytes or regular expressions: one row per match, matches across 4 MiB pieces found once.
  Checked on a macOS VM: the same 749 matches as counting the copied files' bytes. A cloud disk is read over the
  network.

### macOS: Spotlight and .DS_Store
- **Added:** `cdexp spotlight` reads every Spotlight store.db (and .store.db): one row per item with its path, whether
  its inode is still there, dates, use count and where it came from; `--deleted-only`, `--attributes`. Written from
  Yogesh Khatri's spotlight_parser (no code copied). On a macOS 27.0.1 VM's Data volume: 3,709 items, 78 deleted
  files with their paths. LZFSE-compressed blocks are noted, not read.
- **Added:** `cdexp ds-store`: each item the Finder recorded, whether it is still in the folder, and earlier records
  left in unused space. Checked on 225 files of a macOS 27 Mac by record counts only; no independent reader was run.

### macOS: recent items, install history, persistence
- **Added:** `cdexp recent`: shared file lists (.sfl2/3/4), the Finder's recent folders and Go to Folder history,
  with what each bookmark stored, read without resolving (all 34 of a VM's bookmarks as Foundation reads them).
- **Added:** `cdexp installs`: InstallHistory.plist and package receipts by time (checked against `pkgutil` for 182
  packages); `--files PACKAGE` lists what a package installed from its .bom, compared with the volume, `--check`
  with checksums (feature `installs-files`; checked against `lsbom` on 192 BOMs).
- **Added:** `cdexp persistence`: launchd jobs joined to their overrides and Background Task Management's records,
  BTM records with no plist, and login and logout hooks (checked against `sfltool dumpbtm` on a VM). Cron is not read.

### macOS: FSEvents
- **Added:** `cdexp fsevents` reads every record of `/.fseventsd` in event ID order: path, flags named, kind, inode,
  and the page files' write times that bound when the changes happened. The on-disk flag bits were worked out
  against FSEventStreamCreate on a macOS 27.0.1 VM: 63,674 events agree but one. The times are approximate.

### macOS: unified logs
- **Added:** `cdexp unified-log` (GUI macOS > Unified logs) reads every event of `/private/var/db/diagnostics`, or a
  .logarchive, with an own tracev3 reader: time, kind, level, process, subsystem, category, message and the rest,
  filtered as it reads. macOS 27's LZBITMAP version 12 chunksets are decoded. Checked against `log show` on minutes
  of a macOS 27.0.1 VM's archive: every compared field of every event the same.
- **Changed** before release: by default every event is read and filtered by its own time; `--fast` skips the
  chunksets a catalog dates outside the window, and counts them, as an edited catalog could hide events.

### macOS: privacy grants, Biome, quarantine
- **Added:** `cdexp tcc`: every TCC.db grant (macOS 27's tccd containers included) with the code requirement as
  `csreq -t` prints it; all 66 grants of a VM's three databases as sqlite3 lists them.
- **Added:** `cdexp biome`: Biome streams' SEGB records, app focus, web usage and Safari visits named, cleared records
  reported; the WebUsage states are inferred, and SEGB version 1 has no real sample.
- **Added:** `cdexp quarantine`: each download's quarantine attribute, where-froms and QuarantineEventsV2 event
  joined by UUID; events no file carries get rows of their own.

### FAT32: a deleted file's first cluster inferred
- **Added:** Windows clears the high 16 bits of a deleted FAT32 file's first cluster. When exactly one candidate has
  its whole run free and a first cluster that is not blank, the file is read from there; `stat` and the GUI say it
  was inferred, of how many, and list the others (at most 64 narrowed). FAT indexes are rebuilt once.

### SRUM
- **Added:** `cdexp srum` (GUI Windows artifacts > SRUM) reads SRUDB.dat: per program and user, bytes sent and
  received, CPU and disk use, and network connectivity, times in UTC. Checked on a Windows 11 VM against `powercfg
  /srumutil`: 7,208 of 7,358 rows the same.
- **Fixed:** times printed float residue (`.000000512Z`); they are rounded to the microsecond (found on Windows).

### Storage Spaces: write-back caches
- **Added:** a parity space's write-back cache is read, where recent writes stay and the members' parity is not
  updated: Server 2022's SPACELOG and the SPCACHE of Windows 11 24H2, Server 2025 and later. Without it that data
  read as zeros or older data, silently. Checked against what Windows wrote on Server 2022, Windows 11 build 26300
  and Server 2025 pools. A crafted cache's reads are capped.
- **Fixed:** a SPACELOG log that wrapped was not read, and writes past a space's first extent run read 8 GiB too
  low. A cache striped over two columns was refused, and one whose header was not on the first slab found went
  unread.

### Storage Spaces: a member that missed writes
- **Added:** `check-disk` checks every stripe against its parity and lists those that do not match; on dual parity
  and LRC it names the member out of date and gives the source to read the space without it. Checked on Server 2025
  spaces with a member detached during writes. The plain dual-parity weights for 6 to 8 data units are checked on
  Server 2025 spaces of 8 to 10 columns.

### Storage Spaces: several extent runs, repaired pools
- **Fixed:** a thin parity space, or one split around another space, was refused or read zeros. A pool repaired onto
  a new disk read by an old database copy, and lost its cache; the newest copy is used, and a member with an older
  one is named. Checked on Windows 11 build 26300 pools against Windows' hashes.

### Storage Spaces: missing members rebuilt from parity
- **Added:** one missing member of a single-parity, dual-parity or LRC space, and two of a dual-parity or LRC space,
  are rebuilt from parity. The description marks the column reconstructed: correct only where the parity was up to
  date. Checked on Server 2022 spaces with each member missing, and on Server 2025 spaces with every pair missing.

### Storage Spaces: parity spaces
- **Added:** single-parity, dual-parity and LRC (11 or more columns) spaces are read, the layout worked out from real
  images (`docs/forensics/storage-spaces-parity.md`) and cross-checked with woffko's description (no code used).
  Crafted metadata (columns, sizes, group counts) is refused.

### Scheduled tasks
- **Added:** `cdexp tasks` (GUI Windows artifacts > Scheduled tasks) compares each task's XML file with the
  TaskCache: hidden tasks (a deleted SD value), removed ones, files changed after registration. Checked on a Windows
  11 VM against Get-ScheduledTask: all 276 tasks.

### execution: BAM and DAM
- **Added:** `execution --source bam`: each program's last run per user from the BAM and DAM keys. Checked on a
  Windows 11 VM: the same 61 entries as Windows' registry API. DAM was not seen.
- **Fixed:** over REST, a lone `passphrase` on an APFS volume is taken as its password (it answered 409).

### Windows: output, private files, paths
- **Fixed:** found by the Windows session on Windows 11: redirected or piped output was written in the ANSI code page
  and stopped at the first character it lacked (it is UTF-8 now); named zones failed with no system tz database
  (cdexp depends on `tzdata`); a stale `owner` table was deleted while open; a liveness probe sent Ctrl+C to the
  console; the GUI read raw images with `os.pread`, which Windows lacks; a snapshot's parent beside a Windows-path
  child was looked for in the current folder; GUI result pages after the first failed; early error replies could be
  lost.
- **Fixed:** private files (keys, saved sources, custody records, exports) are created with an access list for this
  user, SYSTEM and Administrators only, where the POSIX mode meant nothing. Every Windows call declares its argument
  types: 9c3c2f0 had stopped every command there.
- **Fixed:** the remote page cache and exports are sparse files on NTFS (a 1 TiB cloud disk's `info` allocated
  1 TiB). Windows' own bsdtar (`System32\tar.exe`) is used, by its full path.
- **Fixed:** export manifests wrote a FAT time as UTC with a Z; they take times from the zone of record as `ls -l`
  does, NTFS's fractions kept.
- **Added:** an export's manifest says why a file was renamed, and a stream goes beside its renamed file.

### macOS: holes left in exports and the page cache
- **Fixed:** APFS fills a gap behind a write; exports and the page cache now punch it out (`F_PUNCHHOLE`), and pages
  of zeros are no longer written to the page cache on any platform.

### LVM: every volume shown, thin pools, volume groups across disks
- **Fixed:** a thin pool's error dropped every LV on its PV. Every LV is now listed with a note of what it is (pool
  backing, verified against the pool's own name, or hidden); none is hidden on the editable VISIBLE flag.
- **Added:** `vg:DISK1+DISK2[#vg/lv]` assembles a volume group spanning several PVs. Checked on dissect.volume's
  test images.

### MD RAID
- **Added:** `md:DISK1+DISK2+...` assembles mdadm linear, RAID 0, 1, 4, 5, 6 and 10 arrays; a RAID 1 mirror opens
  from one member, and a member disk is described. Checked on dissect.volume's test images, which hold a raw
  pattern, not a file system.

### SquashFS, Btrfs, VMFS and UFS
- **Added:** SquashFS (gzip and XZ), Btrfs (the default subvolume), VMFS 5 and 6 (single-device datastores) and UFS1
  and UFS2 are read, through dissect, with cycle and depth guards and capped link targets. Btrfs's compressed
  extents are untested here; LZO, LZ4 and Zstandard SquashFS are named, not read.

### Fixes from reviewing upstream fixes
- **Fixed:** APFS LZBITMAP-compressed files (decmpfs types 13 and 14) read wrong in 53 of 300 test streams; a damaged
  chunk is an error. An APFS keybag at or before block 0 is refused. A cut-off non-resident NTFS attribute header is
  not read as zeros (index schema 20). FAT's 8.3 case bits lower only A-Z, as Windows does (index schema 19).

### Damaged compressed streams refused
- **Fixed:** a zlib, bzip2 or LZMA stream cut short decompressed to what it had with no error. In DMG chunks, VMDK
  grains, AD1 chunks, AFF pages, AFF4 chunks and EWF header sections it is now refused; a cut PST block is not
  recovered; a cut PDF object stream drops its last object; a pcap HTTP body says how far it was `decoded`.

### AD1, SMART and FTK Imager's times
- **Added:** FTK Imager's AD1 logical images (versions 3 and 4, split, encrypted by password or certificate) open as
  a volume of their files; `check-archive` checks their recorded MD5 and SHA-1. SMART images and AD-encrypted E01
  and SMART images are read. Checked on images FTK Imager 3.1.1, 4.2.2.0 and 8.3.0.27 made.
- **Changed:** E01 header times from FTK Imager are shown as UTC, its AFF times as local, as measured on those three
  versions; other versions say they are not checked.

### VDI snapshots
- **Added:** differencing VDIs read through their parents, found by UUID (`chain:` or beside the child); checked
  against VirtualBox 7.2.22's `clonemedium`.

### hashset: known-good and known-bad hash sets
- **Added:** `cdexp hashset` looks a volume's files up in registered hash sets (NSRL RDS v3 and 2.x, hashdeep CSVs,
  md5sum lists): known-good set aside, known-bad flagged. Over REST, sets by name only; `GET /api/hashsets`; a GUI
  dialog.

### Images: AFF4, EWF2, encrypted Apple images
- **Added:** AFF4 written before the standard (Evimetry 2.x) is read, identical to pyaff4 on the reference set's
  pre-standard images. AFF4 logical images (AFF4-L) open as a volume of their files, identical to pyaff4's reading of
  the fixtures; an Evimetry AFF4-L was not tried. Encrypted AFF4 opens with its password or a certificate's private
  key (`unlock -v image`, `--keyfile`). `check-image` checks AFF4's block hashes, map hashes and block-map hash: all
  match on the seven reference images.
- **Added:** EnCase 7's EWF2 (Ex01) images are read, from Joachim Metz's documentation, every chunk kind; checked on
  sets libewf wrote. No EnCase-written Ex01 has been tried. Encrypted Ex01, BZip2 and Lx01 are refused by name.
- **Added:** encrypted Apple disk images made with `hdiutil create -certificate` open with the certificate's private
  key (`--keyfile`, or the GUI's `keyfile_base64`).
- **Fixed:** `cdexp info` on a locked image exited 0 and said nothing; it now fails with its message.

### check-volume on exFAT
- **Added:** `check-volume` on exFAT (feature `check-volume-exfat`), written from Microsoft's specification and
  reading the bytes itself: boot checksums, entry set checksums and name hashes, FAT chains and contiguous runs
  against the bitmap, cross-links, lost clusters, TexFAT's second FAT. It reports, never repairs. Clean on volumes
  Linux, macOS and Windows 11 made; damage planted in a copy is found.

### ReFS: names only in the metadata log
- **Added:** the names a ReFS volume's metadata log alone holds (a volume taken in use) are listed under `/$LogOnly`
  at the paths the log gives, with its times; opening one says the log holds no data (index schema 18). A volume's
  own `/$LogOnly` folder keeps its name.

### Small additions of 2026-10-24
- **Added:** `unlock -v at:OFFSET[:SIZE]` (and the API's volume unlock) unlocks a BitLocker or LUKS volume no
  partition table names.
- **Added:** `timezone` reads Android 12 and later's settings_global.xml, written as Android Binary XML; tested then
  on files written to AOSP's definition only. Invalid UTF-8 is replaced, not raised.
- **Added:** `reg --apply-unordered-logs` (API `out_of_sequence`) applies transaction log entries that do not follow
  the hive's sequence, in memory only, with `out_of_sequence: true` and a note that the keys are unverified.
- **Added:** `burns` (GUI Disc burns, feature `burns`): disc burns that left IMAPI's staging files in the change
  journal, with the cdrom driver's events. The burn type is not inferred. On the Data Leakage PC: the four burns NIST
  gives.
- **Added:** `owner` names a range the acquisition could not read, and on UDF a descriptor by its tag, earlier
  sessions' VATs included. Volume metadata gives ext's free blocks, reserved blocks and free inodes, and each UDF and
  ISO 9660 time in the writer's own clock (`KEY_local`).
- **Tested:** `volinfo`'s serials on a VHD Windows 11 formatted NTFS, FAT32 and exFAT match `vol` and `fsutil`.
- **Fixed:** the GUI's context menu keeps the keyboard's focus while it is open (Escape had left the menu open).
- **Fixed:** `stat` failed on an extended attribute with no SHA-256. Optical images: Rock Ridge directories moved
  past eight levels are followed to their real place, as xorriso reads them, only where the relocation holds.

### The MCP server's rounds 29 to 37
- **Added:** `evtx`: `summary.events` gives the commonest (provider, event ID) pairs, and log clearings (104 or 1102
  from Eventlog) are counted apart, over every record whatever the filters; the same IDs from other providers are
  named as not clearings. Dhcp 1007 is decoded: the card's MAC and the APIPA address it gave itself.
- **Added:** `system` names the last user to log on (LogonUI, or XP's Winlogon with its SID from ProfileList), set
  against the SAM's last logon.
- **Added:** `usb`: an unpaired volume says why, and `label_shared_with` names other serials with its label.
- **Added:** `journal`: `took_name_of` and `name_taken_by` on the records too; a name filter keeps every record of a
  matched file's lifecycle; lifecycles gain `file_now` and `hard_links`.
- **Added:** `pcap`: `request` and `status` columns, a request listed once on its exchange row, and a note naming
  the requests that carry a body. Crafted numbers in HTTP headers no longer end the run.
- **Added:** `text-logs`: a line with no time takes the previous line's, said in `time_from` and a note.
- **Added:** `browser-history` says the UTC offset applied to weekly MSHist times, and reads Google Instant's search
  from the URL's fragment first. `diff` names one time offset most matching files share (`time_offset_minutes`).
- **Added:** `exif`'s `latitude_dms` and `longitude_dms`; `ext-deleted`'s `link_target`; `search-index`'s
  `on_volume`; zip members say where their times come from (Info-ZIP's Unix field now read); `recycle-bin`'s
  `purged` for $I records, inferred; `logins` counts btmp's failed logins per user and host; `doc-meta` flags a
  document created after its last save; `mail` counts the index's Outlook items of other kinds; `shellbags` says
  what `folder_written` dates.
- **Added:** `f2fs-deleted` names a deleted encrypted file as Linux did; `reiserfs-deleted` reads stale leaves in free
  space beside the journal's copies (all 1,200 objects back on the test volume).
- **Fixed:** an EROFS packed inode with a fragment of its own read itself without end; F2FS keeps one decompressed
  cluster at a time.

### AFF4 images
- **Added:** AFF4 containers (Standard v1.0, as Evimetry and pyaff4 write them) are read as the disk inside: maps,
  image streams (snappy, LZ4, zlib, DEFLATE, stored), symbolic streams, gaps, and striped sets from any of their files.
  `info` and the GUI show the device, the acquisition and the streams' stored hashes; `check-image` verifies them and
  names the ranges the acquisition could not read. Identical to pyaff4 on the AFF4 Canonical Reference Images, every
  stored hash matching; the tests use containers pyaff4 wrote. LZ4 is unchecked on a real container: pyaff4
  writes LZ4 chunks with a size prefix it cannot read back itself.

### qcow version 1
- **Added:** QEMU's first qcow format (version 1) is read, compressed clusters and backing files included, where it was
  refused by name: four images qemu-img 7.2 wrote read identically to qemu-img (`tests/fixtures/make-qcow1.sh`). Its
  own AES encryption is refused by name.

### qcow2: LUKS-encrypted images
- **Added:** qcow2 images qemu encrypted with LUKS (aes-xts-plain64) are read with their password: `cdexp unlock DISK
  -v image` checks and saves it, and the GUI asks for it as for an encrypted Apple image. Identical to qemu-img's own
  decryption on an image it made; a missing or wrong password is refused by name, never ciphertext read as the disk.

### qcow2: zstd-compressed clusters
- **Added:** qcow2 images with zstd-compressed clusters (compression type 1) are read, identical to `qemu-img convert`
  on the test image qemu-img 7.2 made; they were refused by name. Zstandard is now read the same way everywhere
  (`cdexp/zstdframe.py`: Python 3.14's `compression.zstd`, else the `zstandard` package): never past the cluster's
  size, and a frame cut short is an error, where the `zstandard` reader alone gave its first bytes without a word.

### EROFS: Zstandard
- **Added:** EROFS files compressed with Zstandard are read (with the `zstandard` module), each extent read no further
  than its size. Checked on two images erofs-utils 1.8 built and Linux 6.12 read back
  (`tests/fixtures/make-erofs-zstd.sh`): 410 of 410 files identical in each.

### F2FS: encrypted names as Linux shows them without the key
- **Changed:** names in an fscrypt-encrypted F2FS folder (Android's file-based encryption), and encrypted symlinks'
  targets, are shown as Linux's no-key names instead of escaped ciphertext bytes, so they match what a live system
  without the key lists. Checked on an image Linux 6.1 wrote (`tests/fixtures/make-f2fs-encrypted.sh`): 9 of 9 names.

### F2FS: compressed files read decompressed
- **Added:** F2FS's compressed files (LZO, LZO-RLE, LZ4, Zstandard) are read decompressed, cluster by cluster, with
  their cluster checksums checked. Before, their stored (compressed) bytes were given as the file's. Checked on four
  images Linux 6.1 wrote (`tests/fixtures/make-f2fs-compressed.sh`), 28 of 28 files identical.

### check-image: progress that moves, cancel that takes, chunks fetched ahead
- **Changed:** progress at least every 5 s (and so a GUI job's cancel), and chunks fetched 1,024 at a time ahead of
  checking them, in parallel on a remote image (the cdexp MCP server's round 30: no progress for 9.6 min).

### pcap: HTTP exchanges with their bodies
- **Added:** `http exchange` rows: each HTTP/1.x request and response reassembled from TCP, with each body's size,
  SHA-256, type and a text preview (feature `pcap-http`). The Hacking Case's Hotmail compose POST gives the message.

### journal --lifecycles
- **Added:** one row per file (names in order, created, deleted, records, reasons), with a file that took a name
  another gave up in the same folder within 60 s marked on both rows (a browser's download replacing its
  placeholder). API `lifecycles`, feature `journal-lifecycles`.

### packages: installs typed by hand
- **Added:** rows installed by a command typed by hand are marked, and a note lists those commands, oldest first, with
  how long after the installer each ran (the webserver's eggdrop and ngircd, 31 days later).

### EROFS: mkfs.erofs 1.8's images
- **Added:** LZMA and DEFLATE compression, big physical clusters (mkfs.erofs 1.8's default), ztailpacking, fragments
  and interlaced clusters, checked against Linux 6.12 on six images. **Fixed:** images with fragments had files read
  wrong without a word; now they read as Linux reads them.

### FAT: deleted directories past their first cluster
- **Added:** a deleted or orphaned directory whose first cluster is full is read on into the free clusters that look
  like its middle, past short gaps of other data, as Windows lays a growing directory out; each entry read so says it
  rests on that assumption. A Windows 11 folder of 21 files is read whole (3 were listed).

### pcap: Ethernet addresses, user agents, captures with no extension
- **Added:** `source_mac`, `destination_mac` and `user_agents` columns; with no path, files with no extension are
  checked for a capture's signature too (the Hacking Case's `interception` is found by default). Feature
  `pcap-macs-agents` (the cdexp MCP server's round 28).

### fat-orphans: a quick format said where it fits
- **Changed:** orphaned directories with a live file system all but empty and no deleted entries in it get a note
  that this is what a quick format leaves (consistent, not proof). The Data Leakage USB stick gets it.

### timezone: history runs out of time order
- **Changed:** a zone history run logged later than the next one's first record is marked out of time order (the
  clock was set back between them): the Data Leakage PC's Pacific record is the earliest zone, not a brief change.

### mail: messages only Windows Search's index holds, listed
- **Changed:** `mail` lists the Outlook messages only Windows Search's index holds as rows (store: the index; note:
  "only in Windows Search's index"), not just their count (the cdexp MCP server's round 28). On the Data Leakage PC:
  "RE: Last request", 2015-03-24 13:33:45 UTC.

### A secret source's host is not shown
- **Changed:** a disk opened for the session from a URL, and any image open-inner opens on it, is described as `URL
  (its host and path are not shown)`: a host can name a storage account or bucket (the cdexp MCP server's review).

### Separator-safe name lists
- **Added:** `names_json` (`ext-deleted`), `changes_json` and `entries_json` (`ext-journal`) and `earlier_names_json`
  (`udf-history`): JSON lists beside the ` | `-joined columns, which a file name holding ` | ` could imitate (the cdexp
  MCP server's review). Feature `separator-safe-lists`.

### check-volume on FAT: lost directories
- **Added:** a lost chain that starts with a directory's `.` entry is named as a lost directory with its files, as
  chkdsk recovers it into FOUND.000; its files are not listed again as lost chains.

### open-inner on an image it opened
- **Added:** the GUI's API opens an image inside an image it opened (a zip inside an opened VMDK), up to four levels
  of `inner:`, nothing saved; feature `open-inner-nested`. The CLI's nested `inner:` sources already worked.

### check-volume on UDF
- **Added:** `check-volume` on UDF: the three anchors, every descriptor's CRC, the main volume descriptor sequence
  against its reserve copy, and the logical volume integrity descriptor (open or closed; free blocks, counts and next
  unique ID against the volume's). Feature `check-volume-udf`.

### check-volume on FAT
- **Added:** `check-volume` on FAT12, FAT16 and FAT32 (CLI and GUI): the FAT copies, FAT32's backup boot sector,
  FSInfo, the dirty flags, every live file's cluster chain (loops, bad links, short and long chains), cross-links,
  and lost chains with their first bytes. Nothing is repaired.

### GUI: set the zone of record from Properties
- **Added:** Properties' **Set zone…** sets the examiner's zone for a volume or the whole disk, remembered or for the
  session only, and clears it, as `cdexp zone` does; the times are read again on the new clock.

### evtx --free: chunks carved from free space
- **Added:** `evtx --free` (and `free` in the GUI's API; feature `evtx-free`) also reads event log chunks left in
  NTFS and ext free space, those whose header passes its checksum. 507 records on the Data Leakage PC.

### pcap: packet captures
- **Added:** `pcap` reads pcap and pcapng captures (every one on the volume by default): one row per conversation,
  then the DNS questions and answers, HTTP requests' hosts and TLS server names in them. Checked against tshark on
  a capture of real traffic.

### evtx: Windows XP's .evt logs
- **Added:** `evtx` reads Windows NT to XP and Server 2003's `.evt` logs too (by default from
  `/Windows/System32/config`), into the same columns, round the circular buffer, and recovers whole records outside
  the live range. Checked against dissect.eventlog on the CFReDS Hacking Case's logs.

### NTFS extended attributes: one value by name
- **Added:** `cat --ea NAME` writes one extended attribute's value; `stat` gives each one's SHA-256, and the GUI's API
  its value as hex up to 4 KiB (the cdexp MCP server's 2026-10-21 list).

### cat --slack: where the slack lies
- **Changed:** `cat --slack` says where the file ends, where its last sector and cluster end, and how many bytes in
  each part are not zero; the GUI's API gives the same in an `X-Cdexp-Slack` header. `check-volume`'s RAM slack
  coverage says which files it looks at (resident ones have no slack) (the cdexp MCP server's 2026-10-21 list).

### check-times: the records alone, and a note when no log is left
- **Added:** a `records` check, which needs no log: files whose eight `$SI` and `$FILE_NAME` times are all at whole
  seconds (SetMace-style writes; none on a real Windows 7 volume). With no journal records and no logged creation to
  compare with, the result says so and points at `find --with truncated-times` (the cdexp MCP server's 2026-10-21
  list).

### timeline: fractions of a second
- **Added:** `timeline --fractions` (and `fractions` in the GUI's API) writes the sub-second part of each time; whole
  seconds stay the default, as the Sleuth Kit writes them (the cdexp MCP server's 2026-10-21 list).

### logfile: the second restart page, and why there is none
- **Changed:** a $LogFile whose first restart page is gone is read from the second (NTFS keeps two); with neither,
  the error says what is there instead (all zeros: wiped or never initialised; all 0xFF: an empty log without its
  restart pages; BAAD; record pages but no restart page: damaged) (the cdexp MCP server's 2026-10-21 list).

### evtx: drivers' packets decoded
- **Added:** a `decoded` column: a driver's binary data, when it is its I/O error log packet, in words (the request,
  the control code, the status, the dump data). CD-ROM 133 names the caller that took exclusive access to the drive
  (the cdexp MCP server's round 27).

### timezone: the zone's history from the System log
- **Added:** `timezone` lists the zones the System log's daily uptime events (6013) name, in record order, and dates
  an `earlier` zone's change between the last event naming it and the first naming another (the cdexp MCP server's
  round 27). On the Data Leakage PC: Pacific, then Eastern.

### clock-changes: events inside a jump's window
- **Added:** `events_in_window` lists the logons, logoffs, startups and shutdowns logged with times between a large
  jump's old and new time (the cdexp MCP server's round 27; 182 on the Data Leakage PC's setup).

### journal: several names in one call
- **Added:** `--name` is repeatable (any of the globs), and the API's `name` takes a list (the cdexp MCP server's
  round 27).

### mail: messages only Windows Search's index holds
- **Added:** where the volume holds Outlook stores and Windows Search's index, a note counts the indexed Outlook
  messages that match none listed (`summary.indexed_only`), pointing to `search-index` (the cdexp MCP server's
  round 27; one on the Data Leakage PC).

### Local times: Windows' per-year daylight-saving rules (Dynamic DST)
- **Fixed:** a Windows zone was applied with its current rules in every year; Windows applies each year's own from
  `Time Zones\<zone>\Dynamic DST`. US Eastern times in late March and late October 2006 (before the 2007 change) were
  an hour off; they now agree with the tz database. Indexes cached without the rules find them again.

### Sparse bundles: a rewritten band makes a new index
- **Fixed:** a local sparse bundle's index was keyed on its folder's size and time, which a band rewritten in place
  does not change, so an index built before could be reused after the image changed. Every band's name, size and
  time (one stat each, no band opened) is part of the identity now.

### E01 sets inside other sources
- **Added:** `inner:ARCHIVE#/folder/X.E01` reads a set of several segments: X.E02, ... in the same folder there
  (only a one-segment set could be read inside another source before).

### mlog: logged file sizes (ReFS 3.14)
- **Added:** `mlog` gives each file's latest logged size on ReFS 3.14 and later (checked against 2,006 of 2,008 live
  files on the 2025 test volume); for a file only in the log, its only size. The log does not hold such a file's
  data, which the notes now say.

### f2fs-deleted, reiserfs-deleted: each run's place in the file
- **Added:** `data_map` (each run as `FILEOFF@VOLOFF+LEN`) and `runs_complete`, so a hole or a part no record names
  never shifts later runs; adjacent blocks are merged in `data_runs` (reiserfs-deleted listed one per block) (the
  cdexp MCP server's review).

### ReFS 3.x: files truncated before their delete are read
- **Fixed:** ReFS 3.14 (a Windows 11 Dev Drive) truncates a file before deleting it, as 1.x does: the deleted
  record's data stream says 0 bytes but keeps its extents. `cat` read nothing ("short read"); such a file is now read
  with its extents and the directory entry's size, and `stat` says it was rebuilt. `index-slack` names the source
  (`rebuilt from the record's extents`).

### Live response: a hive flush helper (writes to the live system)
- **Added:** `tools/live/cdexp-flush-hives.ps1` flushes a running Windows system's loaded hives (`RegFlushKey`)
  before imaging and logs each hive's logs before and after, with a spoliation warning in the tool and its page
  (docs/user-guide/live-response.md). Checked on Windows 11: all 10 hives flushed. cdexp itself still never writes
  to evidence.

### AFF: AFD folders
- **Added:** an AFD folder (`file_000.aff`, `file_001.aff`, ...) opens as one image, locally or at a URL;
  affconvert's AFD reads identically to its source.

### check-disk: written ranges from VMDK, qcow2 and VDI allocation tables
- **Added:** in a VMDK, qcow2 or VDI image, `check-disk` takes the written ranges from the image's own tables
  (and its parents' through snapshot chains) instead of scanning; every fixture's non-zero bytes lie inside them.

### VirtualBox VDI images
- **Added:** VDI images (dynamic and fixed) open as the disk inside, read as qemu-img reads them; differencing
  images are refused by name.

### qcow2 images
- **Added:** QEMU qcow2 images (versions 2 and 3) open as the disk inside: stored, zero and zlib-compressed
  clusters, backing chains over qcow2 or raw files (a missing backing file is refused), internal snapshots listed.
  Nine qemu-img-made images, each read as qemu-img reads it; encryption, zstd, external data files and subclusters
  are refused by name.

### VMDK: descriptors with separate extents, and snapshot chains
- **Added:** a VMDK descriptor file opens the disk its extents assemble (FLAT, SPARSE, ZERO; monolithicFlat,
  twoGbMaxExtentSparse/Flat), extents found by file name beside it; snapshot (delta) disks read over their parent
  chain, each parent checked by CID (a missing or different parent is refused, never zeros). Checked against
  qemu-img on disks it made.
- **Fixed:** an AFF inside an archive (`inner:`) was refused by name before the AFF reader saw it.

### EROFS: read
- **Added:** EROFS volumes (Android 10 and later system partitions) are read: flat, inline-tail, chunk-based and
  LZ4-compressed files (compact and full indexes), through the index and every command. Checked on four images
  mkfs.erofs built that Linux 6.1 read back (`tests/fixtures/make-erofs.sh`), all 410 files identical.

### ext-deleted: names by the inode's creation time, and why none
- **Changed:** when no name was live before the deletion, the one name first seen after the inode's file was made is
  its own (names seen earlier are earlier files' of the same inode number); when every name is older, `likely_from`
  says so. On the OSDFCon webserver: 9 more named, and the exploit's `ofs-lib.c` and `ofs-lib.so` explained as
  earlier occupants of inodes gcc's temporaries reused (the cdexp MCP server's rounds 23 and 26).

### reiserfs-deleted: deleted files from ReiserFS's journal
- **Added:** `reiserfs-deleted` (CLI and GUI) reads the journal's committed transactions and lists files and folders
  whose stat data a logged leaf holds and the live tree does not, with their names, folders, times and data. The
  Linux-written fixture's deleted `/gone.txt` comes back whole.

### AFF images
- **Added:** AFF images (`.aff`, afflib and aimage) open as the disk inside, page by page (stored, zlib, LZMA or all
  zeros); `info` shows the acquisition and stored hashes, and `check-image` verifies MD5, SHA-1 and SHA-256.
  Digital Corpora's NPS AFF images read identically to their E01 copies. Encrypted AFF is refused by name.

### f2fs-deleted: deleted files from F2FS's log
- **Added:** `f2fs-deleted` (CLI and GUI) reads the segment summary area and every node segment, and lists files
  whose inode copies are no longer live: deleted ones (node ID free, or another file's now) with their own names,
  folders, times and the data the copy still names (inline, its own addresses, nodes still its own), and whether a
  live file holds those blocks now; `--earlier` adds earlier versions of live files. The fixtures' deleted
  `/gone.txt` comes back whole.

### F2FS: read
- **Added:** F2FS volumes (Android's userdata on many phones) are read: files, folders, times (creation times with
  extra attributes), owners and contents, through the index and every command. Checked on two images Linux 6.1
  wrote (`tests/fixtures/make-f2fs.sh`): mkfs.f2fs's defaults and Android's features, all 306 files identical.
  Deleted files, compression and fscrypt encryption are not read yet. On the CFReDS Moto E chip-off's userdata,
  `timezone` now reads America/New_York (written 2015-08-19), which was blank before.

### ReiserFS: checked on an image Linux wrote
- **Changed:** the ReiserFS reader is checked on a 3.6 image Linux 6.1 wrote (`tests/fixtures/reiserfs-3.6.img.gz`,
  made by `tests/fixtures/make-reiserfs.sh` with Docker and QEMU): all 305 files and links read as Linux read them,
  so the docs no longer call it provisional. 3.5 is still checked only on mkreiserfs's empty volume.

### udf-history: a folder's row points to what is under it
- **Added:** `inside` on folder rows: the files (with data recorded) and folders found under it, and their rows' path
  prefix (the cdexp MCP server's round 20).

### ext-deleted: when each name was seen
- **Added:** each name in `names` gives the commit times of the journal copies holding it (the first and last), not
  only their sequences (the cdexp MCP server's round 20).

### clock-changes: each change of the system clock Windows logged
- **Added:** `clock-changes` reads Kernel-General 1 (System) and 4616 (Security): old and new time, the jump, the
  reason, the process and account, with jumps over 60 s flagged (the cdexp MCP server's round 26).

### mail: mail or news
- **Added:** `kind` (`mail` or `news`) and `newsgroups` on every `mail` row: a post's Newsgroups header, or the groups
  an Outlook Express record's Xref names (the cdexp MCP server's round 26: the Hacking Case's stores mix them).

### mail: a recovered message's lost fields filled from the index
- **Added:** where a recovered message lost its To line, attachment table or body, the matched Windows Search item
  fills `to`, `cc`, `attachments` and `body_preview`, and the note names what was filled from the index (the cdexp
  MCP server's round 26: "RE: Good job, buddy." now has spy.conspirator@nist.gov and space_and_earth.mp4 in its row).

### google-drive: deleted databases point to the shadow copies
- **Added:** when the databases are deleted on an NTFS volume, the note names its shadow copies with their dates
  (`1@vss1`, made before the sign-out on the Data Leakage PC, where they are live) (the cdexp MCP server's round 26).

### diff: a moved file's side A is the copy A had
- **Fixed:** with `--hash --deleted`, a file moved and left deleted in B was hashed from B's deleted entry, often
  unreadable, and reported `unreadable on side A` though A's copy was live; A's live entry is read now, and a file
  made after A says `not on side A: made after A` (the cdexp MCP server's round 26, the USB case).

### packages: a Linux system's packages and when they came
- **Added:** `cdexp packages` (and the GUI's Linux menu): dpkg's status, dpkg.log and apt's history (with the command
  and who asked; rotated and gzipped copies too) and rpmdb.sqlite's headers, local times converted with the volume's
  zone (the cdexp MCP server's round 19).

### find: --changed-after/--changed-before
- **Added:** `find` filters on the change time (the inode change time, the MFT entry's modified time: what a
  timestamp forger who sets the other times often leaves), in the CLI and the API (`changed_after`,
  `changed_before`; feature `find-changed`) (the cdexp MCP server's round 21).

### exif: signs that a GPS position was edited
- **Added:** `gps_edit_signs` in `exif` (and `GPS edit sign` in `stat`): a position in whole degrees, no GPS time, a
  file changed more than a minute after it was taken and by what software. The Africa DFIR 2021 Windows 10 image's two
  GPS photos show all three (the cdexp MCP server's round 23).

### ReiserFS 3.5 and 3.6 read (spike)
- **Added:** `reiserfs.py`, ReiserFS's tree walked from its root (internal nodes and leaves, 3.5 and 3.6 keys), stat
  data, directories, files in direct and indirect items (holes, tails), symlinks; through the index, `ls`, `cat`, `cp`
  and the GUI. Bounded in nodes, items and depth; a damaged node is skipped with a note. Checked only on images the
  tests write so far: images Linux made are the next step. Not read yet: the journal and deleted items.

### ReiserFS and Reiser4 volumes named
- **Added:** a ReiserFS 3.5 or 3.6 volume (superblock magic at 64 KiB + 52, or 8 KiB + 52 in 3.5's original layout)
  and a Reiser4 volume are named, "recognised by its superblock", instead of shown blank; the first step of the
  ReiserFS reader (the owner's backlog).

### shellbags: a phone named, and tied to its USB device
- **Fixed:** a phone's or camera's delegate shell item read its shell identifier 2 bytes off, so the phone showed as
  an unknown GUID ({6d3cba28-...}); the identifier is now the item's last 16 bytes. **Added:** the item is named as
  Explorer showed it ("LG Q7"), and it and every folder on it carry `device` (`USB\VID_1004&PID_633E\LMQ725K2C1B72A`),
  the serial `usb` gives its portable device (the cdexp MCP server's round 23).

### sqlite: any SQLite database's records, live and deleted
- **Added:** `cdexp sqlite DISK PATH` (and the GUI's Any volume menu) lists a database's records through
  sqlitecarve.py, with its `-wal`: live, older copies and deleted ones, by `--table` and `--state` (the cdexp MCP
  server's round 23: a generic SQLite row reader).

### timezone: an earlier Windows zone, from what is left in the value's cell
- **Added:** a Windows finding's `earlier`: a zone name's data cell that still ends in an earlier, longer name
  (Windows rewrites a value in place when the new one fits), with the installation's own zones (SOFTWARE's `Time
  Zones`) of that exact length and ending, and their offsets. On the Africa DFIR 2021 Windows 10 image, set to UTC,
  "fic Standard Time" is left: Pacific Standard Time, UTC-7 in daylight time, which the cdexp MCP server's agent
  could only infer from logs (its round 25).

### doc-meta: who holds a deleted document's clusters now
- **Added:** a deleted FAT or exFAT document whose clusters are in use again says which live files hold them now,
  as `stat` does (the owner table built once a run; the cdexp MCP server's round 25).

### diff: the system's own changes marked, counted apart and filterable
- **Added:** each `diff` row says whether it is noise (Spotlight, fseventsd, `._` and `.DS_Store` files, the search
  index's data, browser caches, paging files; not the Trash, Recycle Bin, Prefetch or event logs); the summary counts
  noise per kind of change; `--noise exclude|only` (CLI, API, and a checkbox in the GUI's Compare); feature
  `diff-noise` (the cdexp MCP server's round 23: 32 of a USB stick's 45 modified rows were macOS's).

### diff: --hash compares moved files' contents
- **Fixed:** with `--hash`, a file moved by its record or by its created time and size had no hash; its two copies
  are now compared (`same`, `differs` with "contents differ" in the detail, or `unreadable on ...`). Features
  `diff-move-hash`, `ext-deleted-times` and `ext-likely-from` declared in `/api/info` (the cdexp MCP server's rounds
  18, 23 and 25).

### ext-deleted: names of files made and removed between commits; time filters
- **Added:** `likely_name` for an inode whose only name ever heard is in deleted directory entries, all in copies
  committed after its deletion (dpkg's `.dpkg-tmp` files, PHP session files: 90 more on the OSDFCon webserver,
  1,889 of 1,913), with `likely_from` saying what gave the name; `--after`/`--before` (CLI, API and GUI) keep inodes
  by deletion time before reading their data (the cdexp MCP server's round 25).

### free-search: search an ext volume's free space only
- **Added:** `cdexp free-search` (and the GUI's Linux menu, on ext volumes) searches the blocks ext's block
  bitmaps mark free for text (UTF-8 and UTF-16LE, any case on request) or hex bytes, in 64 MiB windows fetched in
  parallel, a match across adjacent free blocks found; each hit with its volume and disk offsets, block and
  context. On the OSDFCon 2019 webserver over archive.org, all 28.9 GB of free space in 13 minutes (the cdexp MCP
  server's round 24: a Linux agent read the whole volume at 0.93 MB/s).

### google-drive: Google Drive's desktop client, and SQLite rows without SQLite
- **Added:** `cdexp google-drive` (and the GUI's Windows artifacts menu) reads each account folder of Google Drive
  1.x and Backup and Sync: the sync log's events (sign-in, the file system's creates and deletes, each upload,
  download and sharing change, shares from the context menu, sign-out), snapshot.db's cloud and local entries
  (Drive IDs, MD5s, sizes, file IDs with their MFT records and whether they hold the file now) and sync_config.db's
  settings (credentials never shown), live or deleted.
- **Added:** `sqlitecarve.py` reads SQLite records from a database's pages and its -wal's frames without SQLite:
  live rows, older copies, and deleted rows carved from free space and from pages no table reaches, with the schema
  from sqlite_master (or its text when its record lost its header). Bounded in pages, tables and bytes carved.
- On the Data Leakage PC, both databases were deleted at sign-out and written over; their -wal files still hold the
  uploaded files' rows (the cdexp MCP server's round 24).

### text-logs: the remote address and user of login lines
- **Fixed:** `address` was filled only for web access logs, empty on sshd lines that name the IP (the cdexp MCP
  server's round 24). sshd's login and disconnect lines, PAM's `rhost=`/`user=`, "session opened for user" and sudo's
  lines now give `address` and `user`, each from an exact form; "Server listening on" (the machine's own address)
  and unknown forms stay empty. On the OSDFCon 2019 webserver's auth.log: 1,178 lines with an address.

### mail: recovered messages cross-referenced with Windows Search's index
- **Added:** a message `mail` recovers from an OST's unused space is matched with the Outlook message Windows
  Search indexed with the same subject and sent (or received) time, within 1 s; its note names the item and what the
  index holds of it: folder when indexed, sender, recipients, attachments with sizes, and the text where the
  recovered body is gone. On the Data Leakage PC, "RE: Good job, buddy." now names spy.conspirator@nist.gov and
  space_and_earth.mp4 (the cdexp MCP server's round 24).
- **Fixed:** a recovered message whose attachment table was lost said `attachment_count` 0; it is now empty
  (unknown).

### index: a directory that could not be read is tried again, then said so
- **Fixed:** a directory whose listing failed on a remote read was left out of the index, which still ended
  "done", and listed as empty, so a diff would have called its files deleted (the cdexp MCP server's round 24, on
  usb-0716, read remotely). Such a listing is tried again after 5 s and 20 s; one that still fails, or fails from
  damage, is recorded in the index (`unreadable_paths`). The build and every command opening the index warn; `ls`
  and the GUI's folder view say what is missing and why; a path under it that is not found says so; the GUI's index
  job carries `incomplete`, `unreadable_dirs` and `unreadable_paths`; `diff` leaves the entries under it out and
  says so. FAT, ext, XFS, exFAT, ReFS, HFS+ and APFS builds, and the merged Mac volume (HFS+ and APFS were added
  after the MCP session's reviewer found them still only logging an unreadable directory; NTFS reads its MFT, an
  unreadable live UDF directory fails the build, and pycdlib reads an ISO 9660 tree whole).

### sticky-notes: Sticky Notes, live and deleted
- **Added:** `cdexp sticky-notes` (and the GUI's Windows artifacts menu) lists each note of each user's
  StickyNotes.snt with its text and times (its storage's, and its ID's own), and a deleted note's traces: an ID the
  Metafile still names, and RTF in the file's free space. `cfb.Compound` reads compound files' nested storages,
  entry times and free space; `docmeta.cfb_streams` now uses it (the cdexp MCP server's round 23).

### explorer: Explorer's most-recently-used lists
- **Added:** `cdexp explorer` (and the GUI's Windows artifacts menu) lists each user's Explorer searches
  (WordWheelQuery), typed paths and Internet Explorer URLs, the Run dialog, recent documents, files and folders of
  Open and Save dialogs, and the disc burning setting, each list in order with its most recent entry dated (the
  cdexp MCP server's round 23).

### mail: recovered messages' bodies, recipients, attachments and folders
- **Added:** a message `mail` recovers from an OST's unused space (version 36) gets its recipients (with SMTP
  addresses), attachment names and sizes, and its body (plain, or HTML as text) from its subnode blocks, and the
  folder it was in. Every block is found by its footer, and the message's node entry in an older copy of a node
  B-tree page that still remains; the note says what could not be recovered. Bounded in all bytes read. On the
  Data Leakage PC's OST three of the four recovered messages come back whole (the cdexp MCP server's round 23).

### search-index: Windows Search's index
- **Added:** `cdexp search-index` and the `search-index` analysis (feature `search-index`, GUI Windows artifacts ▸
  Search index…): every item Windows.edb holds (files, Outlook messages and attachments, IE history, Sticky Notes,
  offline files) with its properties and indexed text, deleted items too; `--store`, `--grep`, `--text`. Windows 7's
  `SystemIndex_0A` (big-endian dates, the text scrambled and compressed, decoded as libesedb does) and Windows 10's
  `SystemIndex_PropertyStore` (little-endian, plain text). On the Data Leakage PC it gives spy's "No problem"
  message, which NIST's answers place only in this database (the cdexp MCP server's round 23), and the text of
  every message the OST no longer holds.

### Remote errors name a source by host and file only
- **Fixed:** an error reading a remote disk quoted its URL's whole path, and free error text kept a URL's
  `user:password@` (only the query, where a SAS token lives, was removed). A share link can carry its credential in
  the path. Errors now name the source as scheme, host and file name (`https://host/…/disk.E01`), a library's
  quoted path is cut to the file name, and `scrub()` (CLI and GUI) drops `user:password@` from any URL. A connection
  reset is described in words. The cdexp MCP server's round 23 found a reset error quoting a source URL.

### GUI: the artifact analyses in the Analyze menu
- **Added:** forms for the analyses the API had and the GUI did not: event logs, Prefetch, execution evidence,
  shortcuts, jump lists, shellbags, browser history and mail (Windows artifacts), login records, text logs, deleted
  ext inodes and the ext journal (Linux), document metadata, photo EXIF and ZIP records (Any volume), each with its
  command's options. They are in three submenus, and the menu is sized to the space below it and scrolls, so it
  fits a small window (a long one ran off a 750-pixel one).
- **Fixed:** the menu's "only on" tooltip called every file system but NTFS "ReFS" (a FAT-only analysis said "ReFS
  volumes only").
- **Changed:** doc-meta's summary note counts "document(s) the index has", apart from recovered ones.
- The GUI sweep (`tests/gui/sweep.py`) opens every form in the submenus, checks that the menu fits the window, that
  an event ID that is not a number is refused, and runs Document metadata with recovered ticked on the burned-CD
  fixture: 267 of 267 checks.

### fat-orphans: each folder once
- **Fixed:** an orphaned folder another orphan's listing still names appeared twice under one path: as that entry
  (with its name and times) and as its own `orphan@N` row (without them). It is now the entry's row alone, whose
  `contents` names the orphan@N its entries are under (rm#2: 25 rows, not 30; the cdexp MCP server's round 22
  miscounted).

### doc-meta: PDFs
- **Added:** `doc-meta` reads PDFs (`cdexp/pdfmeta.py`, feature `doc-meta-pdf`, column `producer`): the document
  information dictionary (through the last trailer, in compressed object streams too), the catalog's XMP packet,
  the page count, and what earlier revisions' Info dictionaries said where it differs (a PDF changed by incremental
  update keeps them). Bounded (one pass for object ends, inflation budget, string lengths). Checked against
  poppler's `pdfinfo` on five PDFs. The cdexp MCP server's rounds 19 and 22.

### doc-meta: documents that exist only as recovered data
- **Added:** `doc-meta --recovered` (API `recovered`, feature `doc-meta-recovered`): runs the volume's recovery
  (fat-orphans on FAT and exFAT, udf-history on UDF, ext-deleted on ext) and reads each recovered document from its
  data runs. The Data Leakage case's burned CD (rm#3) and reformatted USB stick (rm#2) hold 17 deleted Office
  documents each; doc-meta read none of them before and reads all 17 now (the cdexp MCP server's rounds 18, 21,
  22).

### journal: which of two files with one path is still there
- **Added:** `journal`'s `file_now` (NTFS): whether the record's own file (its MFT segment and sequence) is on the
  volume now, or deleted with its MFT record free or holding another file. A record's path is the journal's, so
  two files can share one: on the Windows 10 desktop a placeholder `SDelete.zip` was made and deleted as Chrome's
  download started, and the download renamed to that name; the cdexp MCP server's round 22 agent read the
  placeholder's FILE_DELETE as the live file's. One MFT record read per file, cached: 0.8 s on 326,026 records.
- **Changed:** `prefetch` logs each file read, as `read N of M prefetch files` (the GUI's progress form, which the old
  message every 25 files did not match), so a cancel takes effect between files.

### Quick fixes from the MCP server's round 17
- **Added:** `ext-deleted`'s `parent_dir`: the folder a deleted file's name was in, from the journal's copy of the
  directory block (its `.` entry) or the live directory holding the block, a deleted directory's path rebuilt from
  the journal's `..` entries and names. On the OSDFCon 2019 webserver 1,374 of 1,799 likely names get one.
- **Added:** `prefetch --name GLOB` (API `name`, feature `prefetch-names`): only matching executables, picked by the
  files' names before any is read.
- **Changed:** `exif` takes no path for every file named as an image; logs progress while it searches folders and
  reads images, which is where a GUI job's cancel takes effect (a cancel had not stopped a long run); names the
  files it found by their contents (feature `exif-default-path`).
- **Changed:** `logins` gives a lastlog row's user, from /etc/passwd by its uid.
- **Changed:** `execution` says when a volume has no Amcache.hve (usual on Windows 7), and names Windows 7's
  RecentFileCache.bcf when it is there.
- **Fixed:** a network share's shellbag path was `Network\server\\\server\share\...`: the share's UNC name now
  starts the path (`\\server\share\...`).

### mail: messages recovered from a PST or OST's unused space
- **Added:** `mail` searches a PST or OST's bytes for the property blocks of messages no folder points to
  (`cdexp/pstcarve.py`): zlib-compressed blocks (Outlook 2013's OST, version 36) and blocks as stored, each decoded
  as [MS-PST]'s heap-on-node and property context. A message no live one accounts for is listed in the folder
  `(unused space)`, with its subject, sender (its Exchange DN resolved to SMTP as for live mail), To and Cc lines,
  times, and its text when the block holds it; the note names the offset and what is kept elsewhere. Bounded
  (inflation budget, views not copies); encrypted stores are not searched. On the Data Leakage PC's OST: four
  messages libpff does not list, among them "It's me" (the cdexp MCP server's round 18) and "Watch out!" with its
  text.

### mail: sent and deleted messages' From and To, SMTP in place of Exchange DNs
- **Fixed:** sent and deleted Outlook messages had no `from` or `to`: they come from the transport headers, which sent
  mail has none of. They now fall back to the message's own sender and recipient rows (or Outlook's To and Cc
  lines). A recipient's address is its SMTP address where the store keeps one: the Exchange DN had been taken when
  it came first in the row. A sent message's sender, kept only as an Exchange DN, gets the SMTP address the same
  store pairs with that DN elsewhere. On the Data Leakage PC's OST every message now has both (the cdexp MCP
  server's round 17).
- **Changed:** `mail --help` names the .dbx and mbox stores it reads too.

### usb: portable devices, and which device each volume was on
- **Added:** `usb`'s `portable_devices` (feature `usb-pairing`): SOFTWARE's Windows Portable Devices names, a
  volume's label by its device's serial and a phone or camera over MTP, which has no USBSTOR key, with its USB IDs
  and times. On the Africa DFIR 2021 Windows 10 desktop: "HACKPLANET" (the LGE USB Drive), "USB STICK" and the phone
  "LG Q7" (the cdexp MCP server's rounds 17 and 19 read them by hand).
- **Added:** each EMDMgmt volume paired with a device and `paired_by` saying how: named by the key or by a label only
  one device has (proven), or written within 5 s of one device's install or arrival (not proven, and said so); and
  its mount from a MountPoints2 key written within 5 s: volume GUID, user, drive letter and MBR disk signature. On the
  Data Leakage PC the volume B4D8-5399 gets E: and disk signature e221034c at 64 KiB, which is rm#2's own first
  sector: the second Cruzer Fit, reformatted (rounds 14 and 17 left it unexplained).
- **Changed:** `evtx` gives one note for every file whose header is marked dirty (a running system's logs all are:
  141 notes on one Windows 10 image), and the summary counts them as `dirty`.
- **Fixed:** `lnk`'s note named a test case's volume label, which the cdexp MCP server's agents saw as outside
  knowledge (round 21). A test now checks that no string in cdexp but docstrings and comments names a test case.

### Output that misled the MCP server's round 19
- **Changed:** `browser-history`: a weekly MSHist file's visits, which record only the machine's local time, get a
  UTC `time` from the zone of record, and `state` names the zone; with none, `time` stays empty and a note says why.
  The Hacking Case's 43 timeless rows now have times (Central Standard Time; the daily files' own pairs of times
  agree on UTC-5).
- **Changed:** `recycle-bin`: an item only in a shadow copy is named with its path there
  (`in shadow copy 1@vss1:/$Recycle.Bin/.../$R55Z163 (a folder)`); the agent had searched the live volume for it.
- **Changed:** `info` and the API's `evidence`: an optical disc image's `model`, `serial number` and `device label` are
  the drive it was read in, and are named `reading drive's ...` (the Data Leakage case's CD-R, RM#3: an HL-DT-ST
  DVD+-RW GT80N, which the agent took for the evidence).
- **Changed:** notes: `journal` says a change is two records (the change, then its CLOSE, with different USNs; the
  agent read each rename as a duplicate) and that `--exclude` matches a rename's new path, so a file moved out of an
  excluded folder is kept; `lnk` says `drive_type` is the shortcut's own record (the Data Leakage PC's four
  shortcuts to "Authorized USB" record DRIVE_FIXED; one was checked by hand in its bytes).

### doc-meta: renamed documents, and OLE files with no mini FAT
- **Fixed:** an OLE compound file with no mini FAT (every stream at least 4096 bytes, which Office writes) was "not
  read: DIF ENDOFCHAIN reached before table found": dissect.ole 3.x follows a chain from sector ENDOFCHAIN there.
  Such files are now read by cdexp's own [MS-CFB] reader (`docmeta.cfb_streams`), which on files dissect.ole opens
  returns the same streams. Six of the seven OLE documents in the Data Leakage PC's shadow-copy Recycle Bin were such
  files (the cdexp MCP server's round 18).
- **Added:** `doc-meta --by-content` (API `by_content`, feature `doc-meta-by-content`): under the folders named, also
  documents whose names are not a document's, found by their first bytes; without it a note counts the files a
  folder's names kept out. A zip that is not an OOXML package (no `[Content_Types].xml`) is no longer reported as
  one. On the Data Leakage PC all 17 renamed documents in the shadow copy's Recycle Bin are read (none were by name).

### doc-meta: who wrote a document and when, as the document says
- **Added:** `cdexp doc-meta` and the `doc-meta` analysis (feature `doc-meta`): Office 97-2003 files' SummaryInformation
  and DocumentSummaryInformation property sets ([MS-OLEPS], decoded by cdexp; the compound file read by dissect.ole)
  and .docx, .xlsx and .pptx files' docProps (defusedxml): author, last saved by, created, last saved and printed,
  editing time, revision, application, company and more (the cdexp MCP server's round 16: its agents decoded
  SummaryInformation by hand). On the Data Leakage PC, informant's resignation letter: "Iaman Informant", created
  2015-03-24 18:32 UTC, last saved 18:59, 27 minutes of editing, comment "It'll be all right!!!". On usb-0716, the
  .doc deleted to its Recycle Bin was made by Aspose.Words for Java, not Word.

### text-logs: Linux text logs, each line's time in UTC
- **Added:** `cdexp text-logs` and the `text-logs` analysis (feature `text-logs`): auth.log, syslog, messages,
  secure, kern.log, mail.log and Apache's access and error logs (rotated and `.gz` too), one row per line with its
  time in UTC, program, pid and message, and an access log's address, request, status and agent. A syslog line has no
  year and no zone: the zone is the volume's, and the year comes from the boots wtmp records (an rsyslog start line,
  or in auth.log a line beside a boot, matched to one), else from the file's last-write time; `year_from` says which.
  On the OSDFCon 2019 webserver, whose auth.log and syslog were never rotated and run from April 2016 to October 2019:
  syslog's 19,866 lines are placed 18,329 in 2016 and 1,537 in 2019, and auth.log's 711 and 1,642 (the cdexp MCP
  server's rounds 15 and 16: its agents converted raw lines by hand).

### reg: keys whose names hold a slash
- **Added:** `reg --segment NAME` (repeated) and the API's `segments` (a JSON list) name a key from the root one name
  at a time, as it is, so a name holding `/` or `\` can be read: Java preferences write an upper-case letter as `/`
  and the letter (`/I/P/Scan`), and the path form split them (the cdexp MCP server's round 16). Feature
  `registry-segments`.

### system, prefetch: small things from the cdexp MCP server's round 16
- **Added:** `system`'s `programs_unnamed` counts the Uninstall subkeys with no DisplayName (they were in `notes`
  only). `prefetch` logs its progress every 25 files, and its note says an executable's name stops at 29 characters
  because the format keeps no more.

### logins: a wtmp login's uid from /etc/passwd
- **Changed:** utmp, wtmp and btmp records hold no uid; their rows now take it from the volume's /etc/passwd by
  user name (the cdexp MCP server's round 16: uid was null on wtmp USER_PROCESS rows). The summary counts them. On
  the OSDFCon 2019 webserver, its 64 USER_PROCESS rows: vulnosadmin (1000) 36, root (0) 16, webmin (1001) 4, mail (8)
  4, and 4 `UNKNOWN` with no uid. (The commit that added this said all 60 were vulnosadmin's; they are not.)

### recycle-bin: records only in a shadow copy
- **Added:** on NTFS, the `$I` and `INFO2` records the volume no longer has but a shadow copy does are listed after
  the volume's, `record_file` as `LABEL@vssN:/path` (a folder's and a file's 8.3 names are not read twice). On the
  Data Leakage PC: `$IT12FO0` (a folder, `Burn\de`) and `$IC64EA4.ini`, in 1@vss1 only (the cdexp MCP server's
  round 16: its agent found them only by running the analysis on the shadow copy). Feature
  `recycle-bin-shadow-records`.

### shellbags: folders on the Desktop rooted at Desktop
- **Changed:** a folder at BagMRU's top level is on the Desktop, and its path now starts `Desktop\`. On the Data
  Leakage PC, `Desktop\S data\Secret Project Data\...` (the cdexp MCP server's round 16: without the root, its
  agent could not place the folder).

### lnk, jumplists, shellbags: phones' and cameras' folders (MTP) named
- **Changed:** MTP shell items were `<MTP_VOLUME>\<MTP_FILE_ENTRY>`; they now give the storage's name and each
  folder's, with its two times (the cdexp MCP server's round 16: its agent decoded DCIM\Camera by hand). On the Africa
  DFIR CTF 2021 Windows 10 image: `Internal storage\DCIM\Camera`, `Pictures` and `Download`. The two FILETIMEs are
  read as created then modified (research log 62); one before 1980 is a time the phone did not send. Feature
  `shellitems-mtp`.

### mail: Outlook Express .dbx folders
- **Added:** `mail` reads Outlook Express 5 and 6 `.dbx` folders with cdexp's own reader (`cdexp/dbx.py`), the
  layout read off the CFReDS Hacking Case's files: messages and newsgroup headers from their index records, with
  their text when the file holds it; messages deleted or moved from a folder, from freed records whose Message-ID no
  live record has (text rebuilt from freed blocks, 4 bytes lost per 512); and message text no record points to. On
  the Hacking Case: 2,035 messages in Mr. Evil's 27 folders (Inbox, Deleted Items and 25 alt.2600, alt.hacking and
  related newsgroups), 694 deleted or moved, 34 with text (the cdexp MCP server's round 14). Feature `mail-dbx`.

### mail: mbox files (Thunderbird)
- **Added:** `mail` reads mbox files: every one beside a Thunderbird index (`.msf`), and any file named that starts
  with a `From ` line, parsed by Python's email package into the same columns as Outlook's messages. A message
  Thunderbird marked deleted (X-Mozilla-Status 0x0008) but has not compacted away is listed with `orphan` true. On
  usb-0716's VM (2012 NGDC): Coral's Inbox, Sent and Drafts, 29 messages, four of them earlier versions of her drafts
  to Perry Patsum that Thunderbird had marked deleted (the cdexp MCP server's round 14). Feature `mail-mbox`.

### jumplists: AppIDs computed from programs' paths
- **Changed:** an AppID not in the table is looked up among those computed from programs' usual paths and
  AppUserModelIDs: every Office program from 2003 on (32- and 64-bit, Click-to-Run), Sticky Notes, Getting Started,
  XPS Viewer and CCleaner. The CRC-64 (Hexacorn's polynomial, all-ones start, no final XOR, the path upper-cased in
  UTF-16LE, its folder as a KNOWNFOLDERID) reproduces three published AppIDs. A jump list's file name drops leading
  zeros; both sides are now compared as 16 digits. On the Data Leakage PC every jump list is named: 47bb2136fda3f1ed is
  Word 2013 (64-bit), 069bacc0499d41c4 Excel 2013 (64-bit), 6d2bac8f1edf6668 Outlook 2013 (the cdexp MCP server's
  round 14). Feature `jumplist-appids`.

### prefetch: the loaded files counted, listed with --files
- **Changed:** `prefetch` rows give `files_total` and leave `files` empty unless `--files` (the API's `files: true`)
  is given: the lists made rows long (14 Hacking Case rows came to about 40 KB; the cdexp MCP server's round 14).
  Feature `prefetch-files`.

### lnk, jumplists, shellbags: items inside zip files, libraries and search views named
- **Changed:** shell items that were shown as `<UNKNOWN size=... type=0x34>` and `<USERS_PROPERTY_VIEW {...}>` are
  named (the cdexp MCP server's round 15, a repeat):
  - a folder or file inside a zip file: its name and its path in the zip, from a layout read off the Data Leakage
    PC's bytes (the item's third byte is no class type there);
  - Windows 7's libraries, by their KNOWNFOLDERIDs (`Documents library`, ...), and a folder inside one, by the
    display name in its property store (`Sample Videos`);
  - a saved search's results view, by its caption (`<Search Results in Authorized USB (E:)>`).
  On the Data Leakage PC, every shellbag and shortcut path but the control panel and CD-burning items is now named
  (research log 59). Feature `shellitems-named`.

### recycle-bin: items gone from the volume, found in its shadow copies
- **Changed:** on NTFS, an item whose `$R` (or INFO2 file) is not on the volume is looked for in the volume's
  shadow copies, and `contents_kind` names those holding it and what it is there. On the Data Leakage PC, the four
  folders informant deleted from `Burn\Burn` (`prop`, `pd`, `tr`, `prog`) are "not on the volume; in shadow copy
  1@vss1 (a folder)" (the cdexp MCP server's round 15). Feature `recycle-bin-shadows`.

### evtx: --sort time
- **Added:** `evtx --sort time` (the API's `sort: "time"`): every file's rows together by `time_created`, instead of
  each file in record order (the cdexp MCP server's round 15 saw 25 March before 22 March in a System log). Up to a
  million rows or 512 MiB of them; past that, record order with a note. Feature `evtx-sort`.

### ext-deleted: names in journal order, and the likely one at deletion
- **Changed:** an inode's `names` are in journal order, and the name live in the last directory copy committed before
  the inode's deletion time is marked `[likely its name when deleted]` and given in a new `likely_name` column. One
  inode number can name several files over time, and the list read as one file's names (the cdexp MCP server's
  round 15). On the OSDFCon webserver, 1,799 deleted inodes get a likely name, among them `.passwd.swp` and
  `37292.c`. Files made and removed between two commits (the exploit's `ofs-lib.c`) get none: a rule picking the
  name first seen near the deletion was tried and chose wrongly among gcc temporaries. Feature `ext-likely-name`.

### journal: --closes-only, one row per change
- **Added:** `journal --closes-only` (the API's `closes_only`): only the CLOSE record that ends each change, which
  holds all its reasons, so a new file is one row rather than 3 to 5 (the cdexp MCP server's round 15). Feature
  `journal-closes`.

### journal: a name filter follows a rename to the new name
- **Changed:** `journal --name` (the API's `name`) also keeps a RENAME_NEW_NAME row whose `renamed_from` ends in a
  matching name, so `--name "*secret*"` gives the files' new names too, not only their RENAME_OLD_NAME rows (the cdexp
  MCP server's round 15). Feature `journal-renames`.

### mail: the text of HTML and RTF bodies, and --bodies
- **Fixed:** `mail` read only the plain-text body, so a message Outlook kept as HTML or RTF showed `body_length` 0:
  11 of the 14 messages in the Data Leakage PC's OST (the cdexp MCP server's round 15). The body now comes from the
  first form the message has, plain, HTML or (decompressed) RTF, turned into text; a `body_format` column says
  which. All 14 now have text: "I confirmed it. But, I need a more data. Do your best." ("Important request").
- **Added:** `--bodies` (the API's `bodies`) gives each message's whole text, up to 1 MiB, in a `body` column.
  Feature `mail-bodies`.

### browser-history: Internet Explorer 4 to 9's index.dat, and searches from search engines' URLs
- **Added:** `browser-history` reads the `index.dat` files of `History.IE5` and its daily and weekly `MSHist01`
  folders (Windows XP's Internet Explorer): a visit per URL record, with its user, title, hit count, and the freed
  records the file's bitmap marks free. A weekly file's records give the visit in local time only (their UTC time is
  when the file was written), so `time` is empty for those. The cache and cookie `index.dat` files are counted in a
  note, instead of "0 history database(s)". Feature `browser-index-dat`.
- **Added:** search rows for Internet Explorer (WebCache and index.dat), Firefox and Safari, decoded from visits to
  search engines' results pages (Bing, Google, Yahoo, DuckDuckGo, MSN and Live Search, Ask, Baidu, Yandex). On the
  CFReDS Hacking Case: "hacking" and "download rencode buddy" (MSN Search), "who am i" and "what is my ip" (Google).
  Asked for by the cdexp MCP server's round 14.

### ext-deleted and ext-journal: deleted ext files, and what the jbd2 journal holds
- **Added:** `cdexp ext-deleted` and `ext-journal`, with analyses and features of the same names (ext2/3/4).
  - `ext-deleted` scans every inode table for deleted inodes: owner, mode, UTC times with nanoseconds, the deletion
    time or orphan-list link, and inline data. It adds the names and earlier extents the jbd2 journal still holds,
    checks those blocks against the block bitmap, and gives `data_runs` and `sha256` when they are free.
  - `ext-journal` lists the journal's transactions (sequence, commit time, intact, in the log or checkpointed) and
    the blocks each one logged, classified. Inode-table copies are compared with the inodes now, extents included.
    Directory blocks are decoded, with deleted entries in rec_len slack. Revoke records are parsed.
  - Work is bounded per inode and over the whole scan (hashing 4 GiB, bitmap checks 2**26); journal header blocks
    are read again when parsed rather than held in memory.
  - On the OSDFCon 2019 webserver: 15,551 deleted inodes; the journal gives the data of 1,763. The attack's
    deleted names come back: `37292.c`, `ofs-lib.so`, `.passwd.swp`, `.flag.txt.swx` (research log 56).

### mail: Outlook PST and OST messages
- **Added:** `cdexp mail` and the `mail` analysis (feature `mail`): one row per message in each `.pst` and `.ost`
  (folder, subject, sender, header From/To/Cc/Date, recipients, four times, attachments, a 120-character preview),
  and libpff's orphan items (deleted). libpff (LGPL-3.0, optional `[mail]`) runs in a separate process with a time
  limit. On CFReDS's Data Leakage PC, informant's OST gives 14 messages, 4 in Deleted Items, between informant and
  spy.conspirator@nist.gov, 23 to 24 March 2015.

### zipscan: ZIP records from raw bytes
- **Added:** `cdexp zipscan` and the `zipscan` analysis (feature `zipscan`): ZIP records decoded from raw bytes,
  found by their PK signatures, for carved or damaged archives and ZIPs inside files or on the disk (`--disk-offset`):
  local headers (Zip64 sizes, NTFS and Unix times from the extra field), data descriptors (the end found by the next
  signature), central entries, and the EOCD and Zip64 end records, with no EOCD needed. Each central entry is paired
  with its local header, and disagreements in name, method, CRC, sizes, DOS time or the encrypted flag are flagged.
  Every count and length is bounded; the signatures are found once per scan (the MCP server's round 12).

### A range of a file, read from where it starts
- **Added:** `cat --offset N --length N` and `--tail N`, and the same as `offset`, `length` and `tail` on the download
  route (feature `download-range`): the range is read from where it starts, so over the network only it is fetched,
  not the file before it (the MCP server's round 13).

### journal: one file by its sequence, renames paired, excludes
- **Added:** `--ref SEGMENT-SEQUENCE` (`223154-6`) picks one file rather than every file that reused the segment;
  `renamed_from` gives a RENAME_NEW_NAME record the path its RENAME_OLD_NAME record had; `--exclude PATTERN`
  (repeatable) drops paths such as Office's temporary files; `--keep-unresolved` keeps, with `--under`, records whose
  folder can no longer be placed. API: the same options, feature `journal-filters` (the MCP server's round 13).
- **Fixed:** `--under`'s note named unplaced paths as starting with `?`; they start with `<parent N-S>`.

### Internet Explorer history (WebCacheV01)
- **Added:** `browser-history` reads Internet Explorer 10/11 and Edge-legacy `WebCacheV01.dat` with dissect.database's
  ESE reader, in memory: visits from the History and daily/weekly MSHist containers (URL, user, page title, access
  count; modified, expiry and sync times, MSHist's modified time marked local) and downloads from `iedownload` (URL,
  saved path, referrer, MIME type). ESE transaction logs are not replayed; a note says when the database was not shut
  down cleanly. Bounded on crafted databases: each container is read once and entries are capped in total. On the
  CFReDS Data Leakage PC: informant's 400 IE visits, the "anti-forensic tools", "eraser" and "ccleaner" searches and
  the Eraser and CCleaner downloads of 2015-03-25.

### USB device summary
- **Added:** `cdexp usb` and `GET .../usb` (feature `usb`): each USB storage device from USBSTOR (vendor, product,
  revision, serial, USB IDs, installed and first installed, and on Windows 8 and later last arrival and removal),
  MountedDevices decoded (device paths, MBR signatures with partition offsets, GPT GUIDs), EMDMgmt's volume labels and
  serials, every user's MountPoints2 with drive letters, and setupapi.dev.log's first install. On the CFReDS Data
  Leakage PC: the two Cruzer Fit sticks, "Authorized USB" and "IAMAN $_@", and drive E: tied to rm#2 by its MBR
  signature (the MCP server's round 13).

### Descriptions never show a URL's credentials
- **Security:** a disk's description drops any `user:password@` from its URL (so do logs and manifests, through
  `redact`), and a transient disk's URL is described by its host alone, since a path can carry a token too (a
  Dropbox `/s/` or SharePoint "anyone" link). Found by the MCP server's security scan.

### Windows program execution: prefetch, UserAssist, Shimcache, Amcache
- **Added:** `cdexp prefetch` (analysis and feature `prefetch`): Windows Prefetch files from XP to 11, MAM-compressed
  or not, one row per file with the executable, prefetch hash, version, run count, up to eight last run times,
  volumes (serial, creation time, device path) and the files it loaded. Ported from dissect.target and corrected
  against libscca's documentation: version 17's run count and run time, version 26 (Windows 8/8.1) added, and
  Windows 10's 212-byte header layout. `cdexp execution` (analysis and feature `execution`): UserAssist from every
  NTUSER.DAT, the Shimcache in its order (XP to 11, including formats upstream lacks), and Amcache.hve's files with
  SHA-1, with transaction logs replayed; `--source` chooses. On the Hacking Case: Cain, Ethereal, NetStumbler,
  Look@LAN and mIRC with run counts agreeing between prefetch and UserAssist; on the Africa DFIR Windows 10 image,
  232 compressed prefetch files including the Tor Browser installer (the MCP server's round 13).

### Linux: logins, accounts, ext owner and mode
- **Added:** `cdexp logins` (analysis and feature `logins`): utmp, wtmp and btmp records (logins, logouts, boots,
  failed logins: user, terminal, host, IPv4 or IPv6 address, UTC time) and each account's last login from lastlog
  and lastlog2; records cut short are reported, not raised. `cdexp accounts` also reads a Linux root's passwd,
  shadow, group and sudoers (with includes): uid, groups, shell, sudo rules with NOPASSWD, and from shadow only the
  hash algorithm, the locked and empty markers and the ageing dates, never the hash (feature `linux-accounts`).
  `stat` and the entry API give an ext inode's owner and group with names, mode, links and dtime (feature
  `ext-owner`). Bounded on hostile files: group and sudo matching in linear time with work caps, and an oversized
  alias never hides a rule's own names (it is marked `membership_incomplete`). On the OSDFCon 2019 web server: the
  brute force against root, the logins as `mail`, and `mail` and `php` in the sudo group (the MCP server's round 13).

### Photos: EXIF and GPS
- **Added:** `cdexp exif DISK PATH...` and the `exif` analysis (feature `exif`): one row per photo, with the camera's
  make, model and software; DateTimeOriginal, DateTimeDigitized and DateTime (with their OffsetTime*, or marked as
  the camera's local clock, without Z); GPS latitude and longitude as signed decimal degrees, altitude, GPS time
  (UTC) and map datum; orientation and size. A folder is searched by extension and, for other files, by their first
  bytes. `stat` on a photo shows where and when it was taken. Read with ExifRead; damaged EXIF becomes a note. On the
  Africa DFIR 2021 Windows 10 image, two photos re-saved with GIMP carry -16.0, 23.0 (western Zambia) and 10.0, 11.0
  (the MCP server's round 13).

### Shortcuts, jump lists and shellbags
- **Added:** `cdexp lnk`, `cdexp jumplists` and `cdexp shellbags` (analyses and features of the same names):
  shortcut targets with their times, size, volume (type, serial, label) or share and machine (NetBIOS name, droid
  MAC); jump list entries with their DestList record (entry number, MRU position, last access, pin, access count;
  versions 1 to 4); shellbags from NTUSER.DAT and UsrClass.dat with their logs replayed (path, item type, MRU
  position, the keys' written times, the times and MFT reference inside each item). On the Hacking Case: 8
  shortcuts, 38 shellbags; on the Data Leakage PC, jump lists naming "Authorized USB", "IAMAN $_@", "IAMAN CD" and
  `\\10.11.11.128\secured_drive` (the MCP server's round 13). Bounded on hostile input: customDestinations
  markers all count against the cap, and the streams of a jump list together read at most four times its size.

### Browser history
- **Added:** `cdexp browser-history` and the `browser-history` analysis (feature `browser-history`): one row per
  visit, search and download in Chrome, Edge and other Chromium `History` files, Firefox `places.sqlite` and Safari
  `History.db`, each read in memory by dissect.database with its write-ahead log applied; every profile under every
  user folder unless paths are given; filters by kind and time; damaged databases and tables are noted, not raised.
  On the CFReDS Data Leakage PC: two Chrome profiles, 179 events, the icloudsetup.exe and googledrivesync.exe
  downloads (the MCP server's round 13). Not yet: IE's WebCacheV01, deleted records, Firefox form history.

### stat flags NTFS times before NTFS existed
- **Added:** on NTFS a time before Windows NT 3.1 (1993-07-27) is flagged (`! before NTFS existed ...`): cleared or
  forged, never written by Windows (an fn_ctime of 1601-01-01 on usb-0716's guest; the MCP server's round 12).

### Windows event logs (EVTX)
- **Added:** `cdexp evtx` and the `evtx` analysis (feature `evtx`): Windows event log records (one .evtx, or every one
  under a folder, `/Windows/System32/winevt/Logs` by default), one row per record: time created (UTC), event ID,
  level, provider, channel, computer, user SID and the event data as compact JSON, filtered by `--id`, `--provider`,
  `--after` and `--before` as they are read. Each chunk's checksums are checked; records the file header does not
  account for (a log not closed cleanly) are listed and marked `recovered`; damaged chunks and records and a cut-short
  file are named in the notes, never raised. Records are decoded by dissect.eventlog (Fox-IT, AGPL-3.0), a new
  dependency (the MCP server's queue).

### check-disk names fills
- **Added:** sectors of one short byte pattern repeated are named as a fill (`unexplained: each sector one short byte
  pattern repeated ...`, or FF bytes): rm#2's 1 MiB of alternating `cc 33` and `c3` sectors is one region (the MCP
  server's round 12). They stay unexplained findings, flagged and extracted: a pattern of up to 16 bytes a sector can
  still carry data, so the name only describes the region's shape.

### volinfo: when the FAT label entry was written
- **Added:** `label_written_local`, the root directory's label entry's time (local, no zone): on rm#2 the only trace
  of when the stick was formatted, 2015-03-24 17:02:36 (the MCP server's round 12).

### File types: packet captures
- **Added:** pcap (either byte order, micro- or nanosecond) and pcapng. The Hacking Case's `interception` is now
  `pcap capture`, with "no extension" as its mismatch (the MCP server's rounds 8 and 12).

### check-image says how long is left
- **Added:** its progress lines give a rough time left (rm#3: `checking chunk 369 of 821 (44%, about 13 s left)`).

### journal --under
- **Added:** `journal --under PATH` (the analysis's `under`): only records whose reconstructed path is inside a folder.

### find: created and modified time ranges
- **Added:** `--created-after`, `--created-before`, `--modified-after`, `--modified-before` (the API's
  `created_after`, ...; feature `find-times`), applied as the index is read, before any limit (asked in the MCP
  server's round on rm#2, rm#3 and usb-0716).

### info: where an E01's unread sectors are
- **Added:** `not read at`, each range the acquisition could not read, with its disk bytes (the first 20), in
  `info` and the API's evidence fields (the MCP server's round 5: rm#3's 16 sectors).

### ls: a deleted UDF folder with nothing listed points to udf-history
- **Added:** `ls` (a note) and the API (`X-Cdexp-Note`) say why a deleted UDF directory whose file entry is gone
  lists nothing, and point to `udf-history` (rm#3's `de`, `pd`, ...; the MCP server's round 6).

### Windows system summary and installed programs
- **Added:** `cdexp system` and `GET /api/disks/{disk}/volumes/{label}/system` (feature `system`): for each Windows
  installation, the product, version, build, service pack, edition, registered owner and organization, install date
  (`InstallDate`, and `InstallTime` on Windows 10 and later) and system root from SOFTWARE's `Microsoft\Windows
  NT\CurrentVersion`, the last shutdown (`ShutdownTime` in the current control set) from SYSTEM, and the installed
  programs from the Uninstall keys (`WOW6432Node` included): name, version, publisher, install date as written,
  location, key written and key path. Verified on the Hacking Case against CFReDS's answers (the MCP server's round 5).

### diff: A acquired after B
- **Added:** when both images are E01s and A's header says it was acquired after B's, a note says so (the changes
  read backwards); the summary gives both times (the MCP server's round 5).

### volinfo: UDF partitions, and one past the end of the image
- **Added:** UDF's `partitions` (number, first block, blocks), and a note when one runs past the end of the image:
  blank media on a write-once disc (a VAT), as on rm#3's CD-R; otherwise the image is short or the disc still open
  (asked after the MCP server's round on rm#3).

### volinfo: FAT labels in hex
- **Added:** `boot_sector_label_hex` and `label_hex`, the labels' 11 bytes as stored (the MCP server's round 7).

### stat: exFAT clusters, and who holds a deleted file's clusters now
- **Added:** `stat` on a live exFAT entry gives its first cluster (and volume byte), whether its clusters are
  contiguous (NoFatChain) or follow the FAT, and a valid data length shorter than its size; on a deleted FAT or exFAT
  file whose clusters are in use again, `held now by` names the live files there (on usb-0716, the deleted
  `/securityrotation.pdf`: `/NGDC things/securityrotation.pdf`; the MCP server's rounds 5, 6 and 8).

### exFAT: macOS's inverted offsets read from the volume's own evidence
- **Changed:** on an exFAT volume macOS wrote to, where other entries recorded the mirror offset (`-04:00` beside
  macOS's `+04:00`), a `+04:00` entry's local time is read as macOS's `-04:00`, the basis saying it is inferred from
  the volume; the `-04:00` entries lose the "if macOS wrote this one" note. On usb-0716 every entry now shows its
  writer's clock at UTC-04:00 (the MCP server's round 11).

### check-image says what it checked when a damaged range holds no file
- **Changed:** "no indexed file's data" now says, on UDF, that the files earlier directory versions name
  (udf-history) were checked too, and how many; on FAT, that files in orphaned directories were not. On rm#3 an
  examiner rechecked the 17 recovered files by hand because the line did not say (the MCP server's round 11).

### check-disk: which came first, an unlisted file system or the partition over it
- **Added:** for each partition an unlisted file system overlaps, `earlier than partition N` when the partition
  starts inside one of its structures and its first sector does not read as that structure (the partition was
  written over it), else `likely earlier` (only the partition table speaks for the partition); JSON: `later`. On
  rm#2 the FAT32 at 16384 is earlier than partition 0, which starts inside its FATs (the MCP server's round 11).

### fat-orphans: an overwritten FAT named, and FSInfo's count explained
- **Added:** FAT entries holding values no FAT writes (overwritten by other data) are counted, their clusters
  searched too, and a note sets the free count against FSInfo's and says when the two FATs differ (summary:
  `impossible_fat_entries`, `fsinfo_free_clusters`, `fat_copies_differ`). On rm#2's earlier FAT32, partition 0's boot
  sector overwrote the first FAT from cluster 9472: 296 of the 313 clusters FSInfo counts free and the FAT does not
  (the MCP server's round 11).

### Cluster numbers to offsets on FAT and exFAT
- **Added:** `volinfo` (and the metadata route) gives where the FAT, the root directory and the data area start on
  FAT (`fat_offset`, `root_directory_offset`, `data_area_offset`), and the FAT and the cluster heap on exFAT
  (`fat_offset`, `fat_length_bytes`, `cluster_heap_offset`), in bytes; usb-0716's heap is at 3,145,728.
- **Added:** `owner --cluster` (the API's `"cluster": true`) takes FAT and exFAT cluster numbers, as `fat-orphans` and
  `exfat-deleted` give them; rows have a `cluster` column. The API declares it as the feature `owner-cluster`,
  since an older server ignores `cluster` and reads the numbers as byte offsets. On usb-0716, cluster 264318 names
  `/NGDC things/securityrotation.pdf` and the deleted `/securityrotation.pdf` (the MCP server's round 11).

### diff: files made and moved between the two, and disk images inside
- **Added:** with `--deleted`, a deleted entry in B that A does not have can be the old place of a move: a file made
  after A and moved before B is `moved` (`... not in A: made and moved between them`), not `added` plus `deleted`.
  On NGDC usb-0703 against usb-0716 the four PDFs moved into `NGDC things` are now moves (the MCP server's rounds 7
  and 11).
- **Added:** a modified file named as a disk image says how to diff what is inside it (`inner:DISK_A#PATH
  inner:DISK_B#PATH`; round 11).
- **Fixed:** with `--hash`, a file left as a deleted entry in B was hashed by reading volume A; it is read from B.

### Windows XP's wireless networks
- **Added:** `network` (and the API's `network` route) reads Windows XP's preferred wireless networks from Wireless
  Zero Configuration (`WZCSVC\Parameters\Interfaces\{GUID}\Static#NNNN`, `ActiveSettings`) as `profiles` with
  `"source": "WZC"`: SSID, BSSID, mode, the adapter, and which was last in use; never the key. On the Hacking Case:
  SpeedStream, 00:c0:02:b9:00:78, on the Compaq WL110 card (the MCP server's rounds 8 and 10).

### The Recycle Bin's records
- **Added:** `cdexp recycle-bin` and the `recycle-bin` analysis (feature `recycle-bin`): every INFO2 (Windows 95 to XP)
  and $I file (version 1, Vista to 8.1; version 2, Windows 10 on) the index has, live or deleted, as one row per item:
  original path, deletion time (UTC), size, the user's SID folder, INFO2's record number, drive and purged mark, and
  where the item itself is (`Dc1.exe`, `$R...`) and whether it is still there. Verified on the Hacking Case's INFO2,
  NGDC usb-0716's $I files and $I files Windows 11 wrote (the MCP server's round 10).

### fat-orphans: nested orphans named, every row a path, the search counted
- **Added:** an orphaned directory another orphan still lists takes its name from that listing (`name_from` "its entry
  in orphan@N"), and every row has a `path` built through them: rm#2's `winter_storm.amr` is
  `/(orphan@3: name lost)/design/winter_storm.amr`, not only orphan@4. The summary and notes say how many free clusters
  were read and how many began a directory, so an empty result says it searched (the MCP server's round 10).

### diff --hash says what it did with each file
- **Added:** with `--hash`, each changed file pair's row gives `hash`: `same`, `differs`, `not hashed: sizes differ`,
  or `unreadable on side A/B/both sides` (text: `[hash: ...]`), and the summary counts them. A row such as /VM.vmdk's,
  reported by size and time, now says it was not hashed because the sizes already differ (the MCP server's rounds 8
  and 9).

### Notes that point at the data name every route
- **Changed:** udf-history's and fat-orphans' notes, and the "read those places" of an ambiguous deleted FAT32 file,
  name the GUI API's raw read (`GET /api/disks/DISK/bytes`) beside `cdexp read`, and the recovery notes the sha256 in
  each row and `--extract`: any client can act on them, not only the command line (the MCP server's round 9).

### A time before the created time, flagged
- **Added:** an accessed or metadata-changed time earlier than the entry's created time gets a `flag` (API `times`,
  `stat`, the Properties pane): a copy sets those times, so one earlier was carried over, set, or written under a wrong
  clock. Modified-before-created (the mark of an ordinary copy) is not flagged. Compared at the access time's
  resolution: without that, every entry macOS wrote to exFAT was flagged (its access time is kept to 2 s, its created
  time to 10 ms). On the fixtures: none flagged. The MCP server's rounds 6 and 9.

### check-image names the files in damaged ranges
- **Added:** each damaged chunk and each sector range the acquisition could not read gives `files`: per volume it
  falls in, the files whose data overlaps it (owner.py's table), deleted ones marked, and on UDF the files only earlier
  directory versions name (udf-history); an unindexed volume says so. The MCP server's round 9: an agent placed rm#3's
  unreadable sectors by hand.

### fat-orphans: an orphan's lost name said so
- **Changed:** an orphaned directory's own row gives `name_from` "unrecoverable: no entry in its parent names it any
  more" (it was empty), and the notes say `parent` is where it was and `orphan@CLUSTER` only a label: agents read a
  root parent as the folder's known location and name (the MCP server's round 9).

### diff: a moved directory's old path as stored
- **Fixed:** on a volume whose names are compared without case (NTFS, FAT, exFAT, APFS by default), `diff` gave a
  moved directory's old path (`from`) in lowercase, the key paths are compared by, not as the volume stores it
  (found by the MCP server's agents on usb-0716's inner VM: "/users/coral/appdata/..."). Moved files were not
  affected.

### Earlier file systems outside the partitions
- **Added:** `check-disk` names boot sectors of file systems the partition table does not list (FAT12/16/32, exFAT,
  NTFS), with the `-v at:OFFSET:SIZE` label that opens each and the partitions it overlaps (in a note too, and as
  `file systems not listed` in the summary), and names what their fields place there: FSInfo, boot code and backup
  boot sectors, the FATs and root directory, exFAT's regions, NTFS's backup. A backup whose boot sector is gone is
  linked to where its hidden-sectors field puts it. A part is named only where it reads as one (FAT entries that are
  clusters or markers, FSInfo's signatures, a backup that parses), so a crafted boot sector cannot hide data under
  that name; more than 32 such file systems are named, not followed. On CFReDS's rm#2 the three regions the MCP server's agent found
  (16384, 19456, 27648) are now one earlier FAT32's boot sectors, backup and FATs.

### Which file owns a byte offset
- **Added:** `cdexp owner DISK OFFSET...` and the `owner` analysis (feature `owner`): for each byte offset of the
  volume (or of the disk, `--disk-offset`), the file whose data is there, its stream and the offset within it; a byte
  of the `$MFT` names its record and the entry that record holds; deleted entries too, beside the live file that now
  has their clusters (a deleted FAT/exFAT file placed by its first cluster and size); where no file is, FAT and exFAT
  say whether the cluster is free or before the data area. The table of every file's location is built once and kept
  beside the index.
- **Added:** `owner` on UDF names each entry's own structures (its file entry, stream directory, extended attribute file,
  named streams and their file entries) and says what the rest is from the volume's layout and the partition's space
  bitmap (system area, recognition sequence, anchor, descriptor sequences, file set descriptor, system stream
  directory, the bitmap, UDF 2.50's metadata files, the VAT; free or in use), as FAT clusters are told. Every in-use
  block of the UDF fixtures (an mkudffs image, Windows 11's UDF 2.01 and 2.50, rm#3's write-once disc) is accounted
  for; on rm#3 the blocks no current entry has are the earlier versions udf-history lists. A stream directory or
  extended attribute file several entries name is placed once, under the first, so a crafted volume cannot multiply it.
- **Fixed:** `owner` and `check-image` missed a UDF file's data on discs with blocks smaller than 2 KiB (Windows'
  512-byte UDF): its runs were read in 2 KiB units, which drop runs that don't start on one. The table is built again
  (version 2).

### macOS's inverted exFAT offsets in the local clock
- **Fixed:** an exFAT entry macOS evidently wrote (`._` AppleDouble files, `.DS_Store`, `.Spotlight-V100`,
  `.fseventsd`, …) showed its local time at the offset as recorded, which macOS writes with its sign inverted: a Mac
  at UTC-07:00 records `+07:00`, 14 hours from its real clock. Its local time is now corrected, and its `basis` says
  so; other entries on such a volume keep the recorded offset with a note giving the other reading. UTC was and is
  right. Verified on a volume this project's Mac wrote at UTC-07:00 (the exfat-deleted-dirs fixture), and
  independently by the MCP server's session on an image it made with `hdiutil`.

### File types and extension mismatches; hashes of recovered files
- **Added:** what a file is, from its first bytes (`cdexp/filetype.py`): signatures as each format's specification
  gives them, one level into containers (a ZIP's first members: Office Open XML, OpenDocument, JAR, APK; an OLE2 file's
  directory, through its FAT and DIFAT: Word, Excel, PowerPoint, Outlook, Visio of Office 97-2003), and text. An
  extension that does not fit is reported. `stat` shows both, `find --type-mismatch` finds them, the GUI API gives
  `file_type` and `type_mismatch` on `entry` (and on `ls` and `find` with `types=1`; `find` with `type_mismatch=1`).
  Feature `file-types`. On CFReDS Data Leakage rm#2 all 17 recovered documents are named so under their false
  extensions.
- **Added:** `fat-orphans` and `udf-history` rows carry `file_type`, `type_mismatch` and `sha256` (read-only, without
  `--extract`; `--no-hash` skips it); `fat-orphans` rows `data_runs` too, as `udf-history`'s; the `fat-orphans` job
  reports its progress (both asked for by the MCP server's agents in every round).

### Every time on two clocks: UTC and local
- **Added:** each time is shown in UTC and in the local time of the machine or medium it belongs to, with its offset:
  `stat` (both, and the zone with its source), `ls -l --times utc|local|both`, the GUI's properties, and `times` on
  every entry in the API. The zone of record is the examiner's (`cdexp zone`, `POST /api/disks/{disk}/zone`), else the
  one the volume's system was set to (Windows registry rules applied as Windows applies them, or a tz database zone),
  else another indexed volume's of the same disk. FAT's wall-clock times get their UTC from it; without one, UTC is
  shown as unknown, never assumed. Hours a daylight-saving change repeats or skips are flagged. `timeline` puts FAT
  times on UTC with it. In the GUI API a zone can be held for the session only (`"save": false`), never written.
  Feature `times-local`.
- **Fixed:** times went through a float on their way to nanoseconds (0.57 s became 0.569999872); FAT indexes rebuilt.

### FAT times no longer depend on the examining machine's time zone
- **Fixed:** FAT's local times (dissect.fat gives them without a zone) were converted through the time zone of the
  machine running Cloud Disk Explorer, so the same image indexed on two machines showed times hours apart. They are
  kept as the writer's wall clock, as exFAT's times without an offset already were; FAT indexes are rebuilt once.
- **Added:** `stat` says FAT times are local, the GUI API marks FAT entries `local_times` (and Properties says so), and
  `fat-orphans` prints its times without the `Z` (asked by the MCP server's agents: a timeline read them as UTC).

### Earlier UDF directory versions
- **Added:** `cdexp udf-history` and the `udf-history` analysis (GUI: Analyze > Earlier directory versions…): on
  write-once and VAT discs every directory version stays on the disc; the volume is read for File Entries (tag and
  descriptor CRC checked), grouped by Unique ID, and the files and folders earlier versions name that the current tree
  does not reach are listed with their latest names, earlier names, times and data extents, and with `--extract`
  written out with SHA-256 hashes. On CFReDS Data Leakage rm#3 it recovers the five deleted (and renamed) folders and
  their 17 files, identical to the same files on rm#2. Feature `udf-history`; fixture: rm#3 reduced to its UDF
  descriptors.

### Deleted exFAT directories
- **Fixed:** on Digital Corpora's tracy-external 2012-07-16 image, `ls @3245600` on the deleted directory
  `NGDC letterhead` answered with a bare not_found in the GUI (`ls` did not take `@N` there) and an empty listing on
  the command line. Its first cluster belongs to `/$RECYCLE.BIN/$RIJCV9H` now: it was moved to the Recycle Bin.
  `stat`, `ls` (a note; `X-Cdexp-Note` in the GUI API) and `exfat_recovery` say so.
- **Added:** deleted exFAT directories are entered while their clusters are free in the allocation bitmap, and what
  they hold is listed as deleted; deleted files are read only while their clusters are free (a reused cluster was
  read as if it were theirs). exFAT indexes are rebuilt once.
- **Fixed:** a deleted directory could claim the first cluster a live one now has, and the live one was then skipped
  as a directory loop.

### diff: moves, deleted entries, contents, filters and labels
- **Added:** `diff` lists moves (`R FROM -> TO`): by record number where a file keeps it (NTFS, ReFS, ext, XFS, APFS,
  HFS+; a moved directory once, its contents compared at the new place), by creation time and size elsewhere (FAT,
  exFAT), and with `--hash` by contents; one-to-one matches only, with how each was matched.
- **Added:** `--deleted` (a file deleted in B, and one made and deleted between the two), `--hash` (SHA-256 where size
  and times agree: a rewrite behind a forged timestamp shows up), `--under` and `--exclude` (paths relative to the
  folders compared), `--label-a`/`--label-b`; the same in the GUI's Compare dialog and the API body. The summary's
  `counts` has `moved` and `deleted` too.

### Deleted FAT entries and orphaned FAT directories
- **Added:** FAT indexes list deleted entries (0xE5) and the contents of deleted directories whose first cluster is
  still free. Long names are rebuilt from their deleted long-name entries and checked against the 8.3 entry's
  checksum with the first character the long name gives, which also restores the 8.3 name's lost first character.
  Contents are read as one contiguous run from the first cluster while all of it is free. Each entry says how far to
  trust it (`stat`; `fat_recovery` in the GUI API): where its name came from, the checksum result, the first cluster
  and the state of its contents. FAT indexes are rebuilt once (FAT volumes only).
- **Found:** Windows 11 clears the high 16 bits of a FAT32 entry's first cluster when it deletes the file (an entry
  at cluster 81927 kept 16391). On volumes over 65535 clusters such files list their candidate clusters and are not
  read; deleted directories are resolved by their own `.` entry.
- **Added:** `cdexp fat-orphans` and the `fat-orphans` analysis (GUI: Analyze > Orphaned directories…): deleted
  directories that no directory names any more, found by the `.` entry at the start of a free cluster, with what
  each still lists. Features `fat-deleted` and `fat-orphans`. Checked on volumes Windows 11 made and deleted from
  (`tests/fixtures/fat-deleted-windows.tar.xz`).
- **Fixed:** a deleted UDF file identifier whose address Windows had cleared (0, 0, 0), or whose file entry belongs to
  another file now (the unique IDs differ), was given the times of whatever entry its address named: on CFReDS's Data
  Leakage rm#3 disc, ten deleted folders all showed the root directory's. They are listed by name alone; UDF indexes
  are rebuilt once.
- **Added:** `volinfo` notes on FAT: a volume FSInfo says is all but empty (formatted again: try `fat-orphans`), and a
  root directory that reads as zeros (no file system left there, whatever its boot sector says).
- Checked on CFReDS's Data Leakage rm#2 stick: `fat-orphans` finds the reformatted volume's orphaned tree (seven
  directories and 17 files, the tree an agent had found by reading raw bytes), each file contiguous and free.

### Volume metadata
- **Added:** `cdexp volinfo` and `GET /api/disks/{disk}/volumes/{label}/metadata` (feature `volume-metadata`): what a
  volume records about itself, read from its boot sector, superblock or volume descriptors. FAT (subtype by cluster
  count, serial, both labels, FSInfo, backup boot sector), exFAT (serial, label, flags, boot checksum), NTFS (serial,
  `$Volume` label, version and flags, backup boot sector), ext (UUID, label, last mount point, times, errors), XFS,
  UDF (identifiers, the writing implementation and last writer, times with their recorded UTC offsets, integrity),
  ISO 9660 (identifiers and dates with offsets), HFS+ (the Volume UUID macOS shows, last mounter, dates) and APFS
  (UUID, role, `formatted_by` and `modified_by`). Notes for what disagrees: hidden sectors that are not the volume's
  place, a differing backup boot sector, a bad exFAT checksum, a FAT root label that is not the boot sector's,
  deleted label entries, dirty or open volumes. Checked against volumes made by each formatter with known values
  (`tests/fixtures/make-volmeta.sh`).

### Raw reads at an offset, and file systems the partition table does not list
- **Added:** `cdexp read DISK OFFSET [LENGTH]` writes raw bytes of the disk, or of a volume with `-v` (decrypted when
  unlocked), read-only; on a terminal or with `--hex` it prints a `hexdump -C` style dump, so no byte from the evidence
  reaches the terminal raw. GUI API: `GET /api/disks/{disk}/bytes` (at most 64 KiB, as base64 and hex lines),
  `POST .../raw-ticket` and `GET .../raw` (single-use ticket, or the token). Features `raw-read` and `volume-at`.
- **Added:** volume labels `at:OFFSET` and `at:OFFSET:SIZE` open a file system at a byte offset the partition table
  does not list (a deleted partition, a damaged table), in every command that takes `-v` and every GUI volume route;
  one decimal spelling per place, so one place gets one index. Encrypted volumes found this way cannot be unlocked
  yet.

### Phone and tablet time zones, and three partition-table readings fixed
- **Added:** `timezone` reads iOS (the `/private/var/db/timezone/localtime` link and the Settings app's plist) and
  Android (`persist.sys.timezone`, in its own file or Android 9's `persistent_properties`, with `auto_time_zone` and
  `auto_time` from the settings provider). A named zone also shows its standard and daylight offsets for the year it
  was written, and the offset in effect then; a write time before 2008 is called out as a clock not yet set.
- **Added:** SQLite write-ahead logs applied in memory (`cdexp/sqlitewal.py`): Android's `settings.db` is read with
  its `-wal`, as SQLite would read it (checked against SQLite itself on two devices' databases).
- **Fixed:** an MBR's extended chain ended by a link of length 0 (HTC phones) was called a loop, and the partitions
  after it, an HTC One Mini's 11.4 GB userdata among them, were not listed. Entries of no sectors are now skipped,
  as Linux skips them.
- **Fixed:** a GPT whose protective MBR entry starts at LBA 0 (a ZTE Z970) showed no partitions: the header is now
  also looked for at LBA 1, where the specification puts it.
- **Fixed:** an MBR that also carries a FAT-looking boot header, on a disk of 4096-byte sectors (an iPod classic
  formatted by Windows), was read as an empty whole-disk FAT volume; the FAT32 volume at sector 63 is now found.
- **Added:** F2FS (Android userdata on many phones), EROFS, SquashFS and Btrfs volumes are named as such instead of
  showing no file system; they are not read yet.
- **Fixed:** an index records its volume's offset and is built again if the partition table now puts the volume
  elsewhere (indexes from before this version are not checked).

### Memory-only secrets (GUI API)
- **Added:** `POST /api/disks` with `"transient": true` holds a disk's URL in memory only (never in `sources.json`
  or `sas/`), and unlocks with `"save": false` (volumes and Apple disk images) hold the key in memory only, so a
  password manager stays the only store. Features `transient-disks` and `unlock-unsaved`; unlock results say
  `"saved"`. Every scrubbed message now also removes the secrets held this way, wherever they appear in the text
  (a transient URL's path included).

### exFAT: each time's UTC offset
- **Added:** exFAT entries keep the UTC offset recorded with each time (created, modified, accessed) in the index:
  `stat` and the GUI's Properties show it beside each time, `find --utc-offset +04:00` (or `none`) finds entries
  by it, and `find --with mixed-utc-offsets` finds entries whose times came from differently set writers. In the
  API: `utc_offsets` on exFAT entries and `find`'s `utc_offset` (feature `utc-offsets`). exFAT indexes made
  before are built again once; others are not.
- **Fixed:** `stat` no longer calls FAT, exFAT and HFS+ times "whole second" or "whole millisecond" (their
  resolution is coarser), and the GUI names a FAT or exFAT entry's reference as its directory entry's byte offset,
  not an inode.

### Windows accounts and network settings
- **Added:** `cdexp accounts` and `GET .../accounts`: each Windows installation's local accounts from its SAM hive
  (name, RID, SID, last logon, logon and bad-password counts, password set, expiry, flags, full name, profile path,
  Microsoft account, password hint) and the local groups each belongs to. Password hashes are never read.
- **Added:** `cdexp network` and `GET .../network`: the computer name, each adapter's addresses, DHCP lease, gateways
  and DNS servers with its connection name and description, Windows 10's earlier networks per adapter, and the
  networks Windows remembered (NetworkList, with the gateway MAC addresses; their dates are local time).
- Checked on NIST's Hacking Case (Windows XP), the NPS 2011 Drug Traffic image (Windows 7) and the Magnet Virtual
  Summit 2023 image (Windows 10); regipy's SAM parser reads the tests' hives the same way.

### Exports never fill the disk
- **Fixed:** `cp`, `collect` and GUI exports check the free space where they write every 64 MiB written, and stop a
  file with "no space" (deleting its partial copy) before less than 1 GiB would be left. A member that expands to
  far more than it seemed, such as a decompression bomb inside an archive, could otherwise fill the disk. Zero runs
  written as holes don't count, so sparse files are not refused.
- **Changed:** GUI index jobs can be cancelled, and learning the size of a `.gz`, `.bz2` or `.xz` file of unknown
  size reports progress every GiB, so a decompression bomb costs a click, not a job that never ends.

### VMware VMDK
- **New:** VMDK sparse extents are read: monolithicSparse (VMware Workstation and Fusion) and streamOptimized (OVA
  and OVF exports, deflate-compressed grains). NGDC 2012 Tracy's 12 GiB `VM.vmdk`, inside an E01 over HTTPS, opens to
  its Windows volumes and a shadow copy, and reads byte for byte as libvmdk reads it (203 sampled MiB); its time zone
  is Pacific, though the scenario is set in Washington DC. Snapshot (delta) disks are refused, never read as zeros;
  descriptor-plus-extent VMDKs are refused by name.

### Formats not read yet, named
- **Changed:** a VMware VMDK (sparse extent or descriptor), an AFF image, a QCOW image or a VirtualBox VDI is refused
  with its format's name ("not supported yet") instead of being opened as a raw disk with no file system. The cdexp
  MCP server opened NGDC 2012 Tracy's `VM.vmdk` that way and could only report an empty disk.

### Images inside saved disks, opened without saving them
- **New:** the GUI API's `POST .../open-inner` opens a disk image stored on a saved disk's volume (a VM's `.vmdk`,
  a `.vhd`, an `.E01` in a folder) for browsing, without adding it to `sources.json`; it lasts until the server stops
  or it is removed. For the cdexp MCP server, whose agents may browse but not save sources (NGDC 2012 Tracy's drive
  is mostly a `VM.vmdk`).

### Time zones and the registry
- **New:** `cdexp timezone`: the time zone the system on a volume was set to, with the artifact it came from. Windows:
  the SYSTEM hive's `TimeZoneInformation` in the control set in use (zone, standard and daylight offsets, the
  daylight-saving rules, and the offset in effect when the key was last written). Linux and macOS: `/etc/localtime`
  and `/etc/timezone`. exFAT: the UTC offset recorded with each timestamp, counted. Every volume is searched, so a
  SYSTEM hive in an archive or a collection (KAPE's `C/Windows/...`) is found, and each hive (`Windows.old` too) is
  reported. Checked against NIST's Hacking
  Case (Central), the NPS 2011 Drug Traffic laptop (Pacific) and Magnet Virtual Summit 2023 (Eastern).
- **New:** `cdexp reg DISK HIVE [KEY]`: a registry key's last-write time, subkeys and values (dissect.regf), and the
  GUI API's `GET .../timezone` and `GET .../registry`. `GET /api/info` lists `features`.
- Registry transaction logs are replayed in memory: the old format only when a write did not finish, the new format
  entry by entry from the hive's own sequence number with both Marvin32 hashes checked. Log entries that do not
  continue the hive are reported, not applied: on the Magnet image they would have rolled the hive back 14 minutes.
- macOS writes exFAT UTC offsets with the sign inverted (and the local time to match, so UTC times are right); the
  time zone report says so.

### Narrower searches
- **New:** `find --deleted-only`, `--under PATH`, `--kind KIND` and `--exclude PATTERN`, and the same as the GUI API's
  `deleted=only`, `under`, `kind` and `exclude`. They are applied as the index is read, so the GUI's 5,000-result
  limit now counts only real matches: before, a search filtered afterwards on a real volume (NIST's Hacking Case) came
  back cut short, and a count of deleted entries read "at least 0".

### Shadow copies read as libvshadow reads them
- **Fixed:** three bugs in dissect.volume's Volume Shadow Copy reader, each giving a shadow copy wrong contents with no
  error. Found on NIST CFReDS's NPS 2011 Drug Traffic image (18 shadow copies), where the five newest could not be
  opened (their boot sector read as zeros):
  - a store's block list stopped at its first empty entry, but block lists have gaps; everything after the gap was
    dropped, so those blocks showed today's volume instead of the preserved copy (one store used 1,617 of its 199,196
    descriptors);
  - the newest store's bitmap was read inverted: blocks in use when the snapshot was taken read as zeros, and free ones
    were read from the volume; older snapshots whose reads reached the newest store were zero-filled too;
  - a block that a forwarder pointed at was filed under the wrong block.

  Blocks sampled from all 18 shadow copies (2,280, most of them forwarded or overlaid) now match libvshadow 20260714
  byte for byte. Indexes of shadow copies built before this fix are built again on first use.

### For programs that drive cdexp
- **Fixed:** a GUI job that failed unexpectedly printed a raw Python traceback on stderr, unscrubbed: it could quote a
  SAS URL, or a file name holding terminal escapes. It now prints one scrubbed, escaped line, as a failed request does.
- **Changed:** a disk name can no longer be `.`, `..`, or contain a slash, backslash or control character, in `add`,
  `azure open`, `aws open` and `gcp open` as in the GUI (`azure open` uses the name as a file name). Saved names are
  kept.
- **Changed:** in the GUI, check-times' `also` takes saved disks only (`NAME` or `NAME:VOLUME`), as diff's other disk
  does, never a URL or a path to open.
- **New:** `cdexp gui --exit-on-stdin-eof` stops when its stdin closes: a program that runs it with a pipe as stdin
  (an MCP server, for example) stops it by closing the pipe, or by dying, even by `SIGKILL`.

### Apple partition maps in other block sizes
- **Fixed:** an Apple partition map whose driver descriptor gives a block size other than 512 (an iPod's: 4096) was
  read in 512-byte blocks, so its volumes were not found: NIST CFReDS's NPS 2009 iPod160 E01 now opens to its 149 GiB
  HFS+ volume (11,013 entries, over HTTPS). A map's entry count is bounded too (at most 256 read).

### A file with "#" in its name, inside an archive
- **Fixed:** `inner:` could not name a file with "#" in its name (NIST CFReDS's Data Leakage case ships
  `cfreds_2015_data_leakage_rm#2.dd` in a 7z): it split at the last "#". It now splits at the last "#" that a path
  follows (`/...` or `VOLUME:/...`); every source that worked splits as before.

### Faster compressed files on APFS
- APFS files compressed with LZVN or LZFSE (all of a macOS system volume's compressed files) are decoded by Apple's
  lzfse library when the `lzfse` package is installed (the `apple` extra): about 60x dissect.util's pure Python, and
  reading such files end to end 11x faster (9.5 to 101 MB/s on a macOS 27 system volume). Every one of that volume's
  360,621 LZVN chunks decoded the same way; a chunk the library cannot take is decoded as before.
- APFS volumes are walked and read faster: dissect.apfs's B-tree nodes are kept instead of rebuilt for every lookup,
  and its records read with struct instead of cstruct. Indexing a macOS 27 system volume (514,409 entries) went from
  73 to 26 s; every entry and every file checked read the same.
- **Fixed:** a crafted LZFSE stream (a block header of size 0 with nothing in it) made cdexp loop forever while
  checking its declared size, in an LZFSE DMG and in an LZFSE-compressed APFS file. Such a block is now refused.

### The Mac as it boots
- **New:** each macOS install (10.15 and later) is also listed as one volume, `LABEL:apfsS+apfsD` ("macOS as it
  boots"): the system volume as it boots (its com.apple.os.update snapshot), each firmlinked folder (`/Users`,
  `/Applications`, `/private`, `/usr/local`, ...) showing the Data volume's, and the whole Data volume under
  `/System/Volumes/Data`. Files read through the volume that holds them; `stat` and Properties name it, with the inode
  there. The system and Data volumes are paired by their volume group; firmlinks come from the folders' own
  `com.apple.fs.firmlink` attribute. A firmlinked folder with entries of its own on the system volume is reported.
- **Fixed:** in the GUI, Properties and exports of files on a macOS system volume failed ("not found"): its inode
  numbers (near 2^60) passed through the browser as rounded numbers. Numbers a browser cannot hold exactly are now
  sent as text.

### Parallels Desktop disks
- **New:** a Parallels `.hdd` bundle folder (or its `DiskDescriptor.xml`) opens as the disk inside: plain and
  expanding images, split disks, bundles made from a DMG, and the snapshot tree, the current state by default and any
  snapshot as `BUNDLE#{GUID}` (`info` lists them, and the GUI's add-disk form takes the folder). Each layout was read
  byte for byte as the disk Parallels Desktop 27 was given. A DMG-based bundle names its DMG by an absolute path:
  cdexp looks for it beside the bundle instead, and image files that are links or outside the folder are refused.

### macOS triage, APFS timestamps, and what deleting does on a modern Mac
- **New:** `collect` on APFS and HFS+ takes a macOS set by default: unified logs, FSEvents, accounts, launchd jobs
  and login items, TCC (also macOS 27's protected containers), KnowledgeC and Biome, notifications, quarantine events
  and, from every download, its `com.apple.quarantine` and `kMDItemWhereFroms` attributes (Safari leaves the event's
  URL empty), Safari, Chrome and Firefox history, shell history. Each path was checked on a macOS 27 Data volume
  after a session of use (2,429 files, 651 MB, 11 s). A pattern's attribute name may contain a colon.
- **New:** APFS times are indexed to the nanosecond (they went through a float before, a few hundred ns off), and
  each name's date added to its folder is shown (`stat`, Properties): no API sets it, so a forged creation date stays
  earlier. `check-times` runs on APFS: impossible orderings, and whole-second creation times well before the date
  added (leads; baselines from a macOS 27 Data volume in the research log). Properties flags the same.
- Measured on macOS 27 (research log 34): 11 s after `rm`, no checkpoint that still opened and no tree node on
  the disk held a deleted file's records, and its blocks are trimmed as soon as the deletion is committed; a deletion not yet committed when the
  power goes is undone. So `cdexp` does not try to recover deleted APFS files.

### Time Machine backups; APFS clones and sparse files
- **New:** a Time Machine backup disk reads like any APFS volume, each backup a snapshot (`@snapN`) with its time.
  `diff` between two backups compares from inside their own dated folders (it called every file removed and added),
  and `--root-a`/`--root-b` (Folder in A/B in the GUI's Compare) compare from a folder on either side, such as a
  backup's `/<time>.backup/Data` against the Mac's Data volume. With a backup on either side, what Time Machine changes
  in every copy is left out: its ACL and xattrs, and times within 2 microseconds. Checked on a backup disk macOS 27
  wrote: every test file in each backup as macOS read it.
- **Fixed:** APFS clones (`cp -c`, Finder's Duplicate, many files apps save) failed to open ("Could not find file
  extent"), files with a DIR_STATS_KEY field were left out of the index, and holes in sparse files read as the
  container's superblock instead of zeros: dissect.apfs 1.1 bugs, the first two fixed upstream but not released. On a
  macOS 27 Data volume, 933 files were affected; all that macOS itself may read match its hashes. APFS indexes are
  rebuilt (schema 16).
- A Mac that lost power mid-write reads as macOS reads it when it starts again (checked on a virtual Mac).

### APFS snapshots, and a Mac system disk
- **New:** APFS snapshots (Time Machine's local snapshots, a sealed system volume's) are listed under their volume in
  `info` and the GUI, with name and creation time, and open as `LABEL@snapN`, oldest first, as the volume was then:
  `ls`, `cat`, `cp`, `diff` between two, the GUI. A FileVault volume's snapshots open with its saved password; while
  it is locked they are listed locked, and Unlock… on one unlocks the volume. Checked on a macOS 27 virtual Mac
  (Time Machine snapshots of its Data volume) and on `apfs-snapshots.tar.xz`, an image with two snapshots macOS took:
  every file as macOS read it.
- **Fixed:** a read crossing from one APFS extent into the next skipped data (a dissect.apfs 1.1 bug, fixed upstream
  but not released): large or fragmented files read wrong, and compressed ones failed ("Invalid match distance"), such
  as `/usr/lib/dyld` on macOS 27. With the fix, all 310,676 files of a macOS 27 system volume that cdexp and macOS
  both read match. An empty B-tree node no longer ends a read with an internal error.
- FileVault on a Mac with Apple silicon or a T2 chip (a virtual Mac's too) cannot be unlocked from the disk: the keys
  are tied to its Secure Enclave. Such a volume is now said to be so, rather than "the password does not unlock".
- GUI: a long volume label (`0:apfs0@snap1`) wraps before its `@` instead of pushing the buttons out of a narrow pane;
  "1 extended attribute, which is not listed below".

### A bare APFS container
- **Fixed:** an APFS container with no partition map around it (a `dd` of a Mac's container disk, `/dev/diskN`, or one of
  Apple's cryptex images) was listed as a whole disk with no file system; its volumes are now listed and read. Checked
  on two of Apple's cryptex images from this Mac (sealed volumes, 15 and 359 files): every file matches macOS's reading
  of the attached image.

### Remote reads: more retries
- HTTP 408, 502 and 504 are retried like 429, 500 and 503 (Azure's own SDKs retry them; a gateway's 502 used to end
  the read at once), and a `Retry-After` in seconds is waited for (at most 60 s) instead of the usual back-off.
- Checked how `cp` behaves when a remote source fails part way (after an export from an Azure snapshot appeared to
  skip a file: its error and exit status had been cut off by `| tail -1`): a failed file is named, removed and left
  out of the manifest, and `cp` exits 1; a body cut short and transient errors are retried. Tests for all of it.

### VHD Sets with checkpoints; dedup far writes on Server 2022 and 2025
- **Fixed:** a Hyper-V VHD Set with checkpoints could not be opened ("the set header names its current file with 0
  bytes at 0"). The set header holds a table of slots, reused out of order; the current file's name was read from the
  first. Now the slot that names it is found, and `info` lists the set's snapshots (ID, time, and the `.avhdx` that
  holds each: open it to read the disk as it was then). Checked on sets Windows Server 2022 and 2025 made with two
  checkpoints (Azure; Hyper-V takes them of a VM sharing the set only as recovery checkpoints of a VM group): every
  step and both snapshots read as Windows saw them. A damaged snapshot record is reported, not followed.
- Data Deduplication: writes past the first recall bitmap page and in a later stream, on Server 2022 and 2025, read
  unchanged and match Windows (the same 0x0103 records as 2019).

### An HFS+ catalog past its eight extents
- Checked on a volume macOS filled, fragmented and filled with names (`tests/fixtures/make-hfs-catalog-overflow.sh`,
  233 KB): its catalog continues in the extents overflow file (317 of 1,159 blocks in the header). Every name and every
  file's contents match what macOS listed and read, through libfshfs and through cdexp's own catalog walk.
- The HFS+ prefetch also fetches the catalog's and attributes file's extents held in the extents overflow file, not only
  the header's eight (5 requests instead of 10 to index that volume over HTTP).

### A failed download in other browsers
- `tests/gui/download_failure.py`: a GUI download that fails part way is reported as failed with nothing kept in
  Chromium 156 and WebKit 27.2 (Safari's engine), and a complete one is saved whole. Firefox is not checked:
  Playwright's Firefox 157 does not start on macOS 27.0.1.

### Extended attributes on HFS+ and APFS
- Extended attributes (files, directories, symlinks, the root) and resource forks are listed, searched, read
  (`cat PATH:NAME`, Properties) and exported (`NAME[STREAM]`) as streams, under the names macOS's `xattr` shows,
  hiding what macOS hides (a compressed file's decmpfs and resource fork, APFS's symlink target). Checked name, size and
  SHA-256 against macOS on both (`tests/fixtures/make-mac-xattrs.sh`, 82 KB). Index schema 15.
- **Fixed:** an HFS+ file compressed by macOS (`ditto --hfsCompression`; common in system and application folders)
  was left out of the listing, as libfshfs reports no data extents for it; it is listed and reads decompressed.
- **Fixed:** the GUI and `stat` read the attributes column as Windows attributes everywhere; on HFS+ and APFS it is the
  POSIX mode (a plain file showed as "system, archive, temporary"), on ISO 9660 and UDF their own flags. The EFS
  checks (bit 0x4000) now apply to NTFS only.
- GUI: streams are named by file system (alternate data streams, named streams, extended attributes). The sweep has
  a Mac attributes step.
- Security review of the above: two names that escaped alike (`a/b` and a literal `a\x2fb`) hid one attribute (APFS)
  or read the other's bytes (HFS+), now kept apart (`\` escaped as `\x5c`; HFS+ reads by position and checks the size);
  a decmpfs attribute alone hid itself and the resource fork, now only with the file's `UF_COMPRESSED` flag (HFS+: from
  the catalog), and such a file reads as its data fork (on HFS+ from its catalog record when libfshfs refuses it, where
  it was left out of the listing); APFS reads at most 4,096 attribute records per file (one with 100,000 took 1.6 s and
  220 MB to list, now 0.1 s and 68 MB), for its size and a symlink's target too.
- HFS+ forks in more than eight pieces: a file libfshfs refuses is read through the catalog and the extents overflow
  file, both forks (and the catalog itself, should it continue there). **Fixed:** a resource fork past its eighth extent
  read wrongly from there on, the data fork's bytes in its place (a libfshfs bug, kept in TODO's upstream list with a
  canary test); such forks are read from the catalog. Checked on files macOS fragmented over 38 (data) and 26 (resource fork) extents
  (`hfs-fragmented.dmg`, 104 KB fixture in all).
  The catalog's extents come from the evidence (up to 65,536): each node read finds its first extent by bisection, not
  a scan (an automated review's finding).

### Encrypted APFS volumes
- An encrypted APFS volume (FileVault) is listed with its password hint as `apfs (locked)`, and opens once
  `cdexp unlock DISK -v LABEL` (or Unlock… in the GUI) has checked and saved its password or recovery key (0600). The
  keybags' sizes are checked before they are read (a crafted size made listing the volumes read and decrypt it whole:
  10 s for 100 MB, found in review), and their PBKDF2 work (record count, each count at least 1, the total) before a
  password is tried; a damaged keybag is an error with its reason, not a crash; decryption uses native AES-XTS. Checked against a volume
  macOS encrypted (`tests/fixtures/make-apfs-encrypted.sh`, 200 KB). The GUI sweep has an APFS unlock step.

### GUI, checked in a browser
- `tests/gui/sweep.py`: the browser sweep as one command (its own test disks, the GUI on throwaway folders, both
  window sizes, 150 checks (156 with `--clouds`), contact sheets and a JSON report; `--clouds` for the read-only cloud views).
- **Fixed:** the Google Cloud view opened on gcloud's default project even when Compute Engine was not enabled there,
  starting on a long error; it now opens on the project last chosen, else the default, passing over projects without
  Compute Engine and saying so. That error is one short line now (`gcp` commands too). The Export dialog no longer
  shows a count ("2 items") or "(with everything under it)" in the monospace font meant for paths.
- **Fixed:** Copy message and Copy output folder path on a job copied the text unescaped; they now copy what is
  shown, escaped as Copy path does (a name from the evidence can hold control characters).
- Right-click menus (the owner's request): on a file or folder in the grid and in search results (Open or Download,
  the two NTFS slack downloads, Export…, Copy path, Show in folder, Properties; Export N items… and Copy paths for a
  selection), on every Explorer tree item that has a ... menu (the same items), and on a job in Activities (Open
  results, Save as, Cancel, Copy output folder path, Copy message). Shift+F10 and the Menu key open them under the
  focused item; Escape returns the focus where it was. Checked with Playwright, the file slack picked from the menu
  byte-identical to `cdexp cat --slack`.
- A sweep of every screen at 1400 x 900 and 1100 x 750 (Playwright) found and fixed: the folder toolbar hid **Show
  deleted** and **Properties** whenever its pane was narrow (the toolbar clipped its buttons, and focusing one shifted
  back/forward/up out of sight); the command bar now wraps instead. The volume table drops its Description in a
  narrow pane (the properties pane lists it) and shows its buttons as icons in a very narrow one. The unlock dialog
  opened on Azure Key Vault for any disk; it now does so only for a disk in Azure, and starts at the password or
  passphrase otherwise. Long messages (a cloud CLI's error with URLs) wrap inside their bar.
- The sweep extended (downloads, export, Azure browsing, every Add disk source form): a file, its file slack and its
  MFT record slack download byte-identical to `cdexp cat`; an export's files, an `$EA` stream among them, match its
  manifest and `cdexp cat`. Fixed: a host that does not resolve, or refuses, was reported as urllib3's exception
  chain (now "cannot resolve host example.invalid (check the URL, the network or DNS)", "... refused the
  connection", "... did not answer in time"); the Add disk field was labelled "SAS URL" and always masked, so a
  typed path could not be read back (now "SAS URL or path", masked by default with a show/hide toggle).
- The image unlock, a sparse bundle added by its folder and a `parents:` source were driven end to end in headless
  Chromium (Playwright). Fixed on the way: a locked image showed in the tree as "Can't open" (now "Locked", with a
  lock icon); the inline error began in lower case; the volume table's last button (**Build index**) was cut off
  when the disk's pane was narrower than 640 px (the table now fits the pane and its description column wraps).

### Differencing disks: parents found by file name, and in named folders
- When the relative locator misses, the file name each locator gives (the relative path, `absolute_win32_path`,
  `volume_path`, a VHD's parent name) is tried beside the child, so a chain copied flat into one folder opens as it
  is. `parents:DIR[+DIR...]#CHILD` names folders (paths or URLs; a saved name works for the child) to look in too,
  for the parent and every grandparent. Only file names are taken from absolute paths. Before, a child whose relative
  path did not fit had to be given with every parent in `chain:`.
- **Fixed:** a local index is keyed on the child and on every parent actually opened (found beside it, in a
  `parents:` folder or through a VHD Set), so it is not reused once a parent is replaced. Before, a `parents:`
  source was keyed on its text and a chain on its child alone. Local differencing chains index once more.

### Hyper-V VHD Sets
- A `.vhds` file opens as the disk in the `.avhdx` it names, beside it (locally or at the same URL), with that file's
  parents when it is a differencing disk (`cdexp/vhdset.py`). Before, it was taken for a raw disk with nothing on it.
  The format is undocumented: two `shdr` headers (CRC-32C, the newer valid one used) point at the current file's name;
  the name must be a plain `.avhdx`/`.vhdx` file name. Checked on a set Windows 11 made (`vhds-win11.tar.xz`, every
  file matching Windows' hashes). Sets with checkpoints could not be made there (Hyper-V shares a set's disk only on
  cluster storage) and are read through the chain without a Windows check.

### Encrypted DMGs, sparse images and sparse bundles
- Images made with `hdiutil create -encryption` (AES-128 and AES-256) are read (`cdexp/applecrypt.py`): `cdexp unlock
  DISK -v image` checks the password against the image's passphrase key entries and saves it (0600), and every command
  then decrypts the image as it reads it, about 140 MiB/s. Before, they were refused. Checked byte for byte against
  macOS's attached reading on a compressed, a read-write and a sparse image and a sparse bundle with a deleted and a
  shortened band (`dmg-encrypted.tar.xz`). The header's numbers (iterations, per entry and for all entries together,
  sizes, ciphers) are checked before any work; 3DES-wrapped keys and certificate-only images are refused (none seen).
- The GUI shows an encrypted image as locked, with an **Image password** field on the disk's page
  (`POST /api/disks/{disk}/unlock-image`: checked, rate-limited like volume unlocks, saved as `cdexp unlock -v image`
  saves it). A sparse bundle can be added in the GUI by its folder (before, only by its `Info.plist`).
- **Fixed:** reading a file from an HFS+ volume in a sparse bundle failed (`'SparseBundleDisk' object has no attribute
  'prefetch_ranges'`); the bundle fixture of 2eac356 was APFS, which does not take that path.

### Apple sparse images, sparse bundles and segmented DMGs
- `.sparseimage` and `.sparsebundle` are read (`cdexp/applesparse.py`): a sparse image's band table over its
  headers, the first and the continuation ones (whose different layout was found on hdiutil's images), and a sparse
  bundle's `Info.plist` and `bands/`, from its folder or from its `Info.plist`'s path or URL (bands fetched beside
  it; one never written reads as zeros). Segmented DMGs (`hdiutil segment`) open from `X.dmg` with their
  `X.NNN.dmgpart` files beside it, every part's trailer checked (number, count, segment ID); a chunk straddling
  two parts is read across them. Before, all three were refused. Each disk is byte-identical to the attached
  image as macOS reads it (`dmg-sparse.tar.xz`). Encrypted sparse bundles were refused (read since; above).
- Found: `hdiutil convert -format UDTO` writes stale bytes into a UDZO image's "ignored" ranges, where macOS's
  attached disk (and Cloud Disk Explorer) read zeros; the new checks compare with the attached disk
  ([docs/findings/hdiutil-convert-ignored-chunks.md](docs/findings/hdiutil-convert-ignored-chunks.md)).

### VHDX: Hyper-V checkpoints
- Checked on `.avhdx` files Hyper-V's own Checkpoint-VM made (two checkpoints of a VM's disk, each written to
  through Mount-VHD; Windows 11 ARM64 in Parallels with Hyper-V enabled): every disk of the chain reads as Windows
  saw it at that step, its parents found from the relative locators. **Fixed:** a child's parent linkage that is
  the zero GUID (Hyper-V writes `parent_linkage2` so) counted as a match, so a parent whose DataWriteGuid was zero
  would have been accepted as any child's parent.

### Windows Data Deduplication
- Deduplicated files are read: rebuilt from the volume's chunk store (`System Volume Information\Dedup`), every
  structure checked (CRC-32s, CRC-64s, sequence numbers) and every chunk against its digest, the first 32 bytes of its
  SHA-512 (`cdexp/dedup.py`). Files written to after they were optimized are part in the chunk store and part recalled
  into the file; the recall bitmaps (in the reparse data on Server 2019+, in a `COW` file on 2016) say which 4 KiB units
  come from where. Checked on volumes Windows Server 2012 R2, 2016, 2019, 2022 and 2025 deduplicated: every file matches
  Windows' SHA-256 (`tests/test_dedup.py`; [findings](docs/findings/data-deduplication.md)).
- Reparse format 0x0201, which Windows Server 2012 R2 writes, is read: a fixed layout with a 32-byte stream digest,
  and a recall bitmap in 512-byte units over two levels, as on 2016. Layouts other than the two seen are refused.
- Writes far into a deduplicated file and large files (checked on Server 2012 R2 and 2016 with `seed-dedup-recall.ps1`):
  a recall bitmap in the chunk store's `COW` file is read page by page, from the slot the reparse data names (two
  header copies, then two slots per page; the old reading took page 0 from "the valid one of slots 1 and 2", which
  holds only when the second header copy fails its CRC-32). A file over several stream references (2016 gives 3 GiB
  three) and a stream map that continues in further segments (2012 R2 chains three, each pointing back at the one
  before) are read, and `cdexp dedup` lists a chain as one stream. Before, these files were refused. Every file
  matches Windows' hash, and the earlier version of a file written to at 20 MiB and 200 MiB its hash from before.
- Writes past 128 MiB on Server 2019 (`dedup-recall-2019`): the 0x0103 reparse data then names a recall bitmap in a
  `COW` file, as on 2016 (its header gives the sequence number before the stream ID), and a large file has several
  stream references in its `DdRp` record. Both were refused before; every file now matches Windows' hash, including
  a write at 2.5 GiB of a 3 GiB file and the earlier versions of the files written to.
- **Fixed: deduplicated files were exported as all zeros.** Windows stores their reparse point non-resident, and
  the index read reparse tags from resident attributes only, so these files looked like ordinary sparse files and
  their contents were read as zeros, with no error (the documented "clear error" never happened). The index now
  reads non-resident reparse points (indexes are rebuilt once, schema 12), and reading a file checks its MFT record
  for a reparse point the index does not know.
- A deduplicated file written to since it was optimized can be read as it was before: the chunk store keeps the
  ranges written as they were. `cat --before-recall`, the GUI's **Download before recall**, and `cp`, `collect`
  and GUI exports write it next to the file as `NAME[before-recall]`. `stat` and the Properties pane show the chunk
  store and the ranges written; `find --with recalled` and an `ls -l` marker find such files (indexes are rebuilt
  once, schema 13). On both test volumes it matches Windows' hash from before the write.
- `cdexp dedup` (and **Deduplication…** in the GUI's Analyze menu) lists every stream in the chunk store and the files
  that name it, and rebuilds the streams no file names: files deleted, or rewritten and optimized again, since the last
  garbage collection. Windows' delete log in the store marks them `deleted`; `--extract` writes them out with a
  manifest. On test volumes from Server 2012 R2, 2016, 2019, 2022 and 2025 with garbage collection off
  (`tests/azure/seed-dedup-orphans.ps1`), three deleted files and a rewritten one were rebuilt, each matching the hash
  Windows gave it before.
- `tests/fixtures/zero-free-clusters.py` keeps a GPT disk's partition table (it zeroed everything before the
  partition, which only suited MBR disks).

### NTFS `$LogFile` listing
- `cdexp logfile` (and **$LogFile…** in the GUI's Analyze menu) lists NTFS's transaction log: each logged
  operation by NTFS's names, the MFT record it acts on, and what the logged bytes write: index entries added and
  deleted, new records, attributes created and deleted, and `$STANDARD_INFORMATION` times and file attributes
  (`cdexp/logfile.py`). Paths come from the log itself, with the record's current path beside them; `--record`
  keeps one MFT record. CSV, JSON and bodyfile. Test volume: `tests/azure/make-ntfs-logfile.ps1`, eleven timed
  file operations, each found in order with the times Windows wrote.
- `check-times` shares the new reader. The one it had stopped at a log page that begins with the end of the
  record before it (185 of 536 records on the test volume), so the `$LogFile` check now covers more files: on the
  test volumes, creations the log still held and the check had missed, each at the file's real creation time.
  Crafted logs are bounded: a page continues one record at most, the newest record has a contested page, and
  the records that lose one are reported.
- LFS 2.0 (Windows 8 and later, while a volume is mounted) keeps 32 "fast" copies of log pages before the
  circular area, and they can be newer than the pages they copy. Every version of a page is read: in the test
  VHDX copied while attached, the last three files written before the copy are only in the fast pages
  (`in_copy = yes`). Before, a live disk's newest changes were missing from the listing and from `check-times`.

### Azure's boot prefetch list and the identifier at 64 KiB (research)
- The "VhdePref" list that marketplace images carry is used by the Azure host: VMs from an Ubuntu 24.04 gallery
  image with the list zeroed booted in 74.1 s on average, against 60.6-62.6 s with it intact (30 VMs, ranges not
  overlapping), and Microsoft's patent US 10,303,486 describes the mechanism. The list survives capture into an
  Azure Compute Gallery image; capture does not add one, but Azure VM Image Builder's documented "VM boot
  optimization" (`optimize.vmBoot`) does: an AlmaLinux 9 image built with it gained a list (2026-10-17).
- The identifier at 64 KiB is one value for a group of images, not per OS family as first written: the SQL Server
  image on Windows Server 2022 has its own, and Debian 12, AlmaLinux 9 and Azure Linux 3 have none. `check-disk`
  says so. A second survey (2026-10-17) narrows it to a random GUID per image build line, copied into images built
  on top of another (Microsoft's Ubuntu HPC image carries Canonical's); what reads it is not known. Details:
  [docs/findings/azure-undocumented-disk-structures.md](docs/findings/azure-undocumented-disk-structures.md).

### XFS directories with large directory blocks
- XFS can use directory blocks larger than its file system blocks (`mkfs.xfs -n size=16384`); Amazon Linux 2023's
  root file system does. dissect.xfs reads directories in file system blocks, so such a one-block directory listed
  as empty and a larger one lost about three quarters of its names, silently: on a real Amazon Linux 2023 root
  disk, `/etc` was empty and the index held 22,042 of its entries. `cdexp/xfsfix.py` now reads whole directory
  blocks and tells a one-block directory from a data block by its magic: the same disk indexes 50,977 entries,
  every inode in use but the two realtime metadata inodes. Test image: `tests/fixtures/make-xfs-dirblocks.sh`.
  Indexes are rebuilt once (schema 11).
- The XFS prefetch planner covers directories in B+tree format (very large or fragmented directories, whose extent
  lists are B+trees rooted in the inode): the trees of all of them are fetched one level per batch, instead of
  block by block for each directory. Test image: `tests/fixtures/make-xfs-btree-dirs.sh` (one- and two-level
  trees). With 200 ms per request its two such directories planned in 14.1 s instead of 14.9-15.9 s; the saving
  grows with the number of such directories, since without the batches each costs a round trip per tree block.
- APFS prefetch planner (`cdexp/planners.py`): the volume's object map, then its file system tree, one B-tree level
  per batch, before dissect.apfs walks the tree a node at a time. A 40,869-entry APFS DMG with 200 ms per request
  indexed in 7.9-8.2 s instead of 13.0-13.1 s, downloading 10.6 MiB instead of 20.1 MiB; calibre's 1.2 GB DMG over
  HTTPS built its index in 1.8-2.2 s instead of 3.1-4.3 s (`docs/benchmarks.md`). The indexes are identical.

### AWS and Google Cloud artifact sets checked on real guests
- On 2026-10-16, Amazon Linux 2023 and Windows Server 2022 on EC2 (after user data and a Run Command), and Debian 12
  and Windows Server 2022 on Compute Engine (after a startup script), were snapshotted and read with cdexp. The
  sets found the Run Command scripts and their output, the user data as run with its output, EC2Launch's
  configuration, the account the Google guest agent made, the startup script's output in the journal and the
  Application event log, and the metadata server's mTLS key. Added from what was there: SSM's `runtimeconfig` and
  update records and AWS's image-build logs (Windows), the journal and every `sshd_config.d` file (Linux), and
  `C:\Windows\SystemTemp\metadata-scripts*`, where Google's runner puts scripts on Server 2022. Details in
  [docs/forensics/aws-gcp-artifacts.md](docs/forensics/aws-gcp-artifacts.md#checked-on-real-guests).

### FAT short names in lower case
- A FAT name such as `agent.log` or `config` that fits 8.3 gets no long name: Windows stores it in capitals and
  marks it lower case with two bits of the entry's reserved byte (DIR_NTRes 0x08 for the name, 0x10 for the
  extension). dissect.fat ignores the bits, so these names showed as `AGENT.LOG` and `CONFIG`; they now show as
  Windows and Linux show them (`cdexp/fatfix.py`; the bits are named `CASE_LOWER_BASE` and `CASE_LOWER_EXT` in
  Linux's `msdos_fs.h`). Lookups were and stay case-insensitive. Indexes are rebuilt once (schema 10).

### AWS and Google Cloud artifact sets; signed URLs
- `collect` has four new targets: `aws-windows` and `aws-linux` (SSM Agent logs, Run Command scripts with their
  output, Session Manager transcripts, EC2Launch v2 and v1, EC2Config, user data, cloud-init, EC2 Instance
  Connect, CloudWatch agent, AWS CLI credentials), and `gcp-windows` and `gcp-linux` (guest agent configuration and
  state, accounts made from `ssh-keys`, OS Login, startup scripts and their output, OS Config, Ops Agent, gcloud
  credentials). Every path is cited to the vendor's documentation or agent source in
  [docs/forensics/aws-gcp-artifacts.md](docs/forensics/aws-gcp-artifacts.md); the few that are inferred say so.
- The default targets now include every cloud's set, since a disk image does not always say where it came from.
  ReFS volumes get the Windows defaults, and `collect` matches ReFS paths case-insensitively, as it does on NTFS.
- A URL signed for `GET` only (a presigned Amazon S3 URL) refuses `HEAD`, which Cloud Disk Explorer used to learn
  the size: such URLs could not be opened. When `HEAD` is refused (403, 405 or 501), the size now comes from a
  one-byte ranged `GET`. Checked with a local server that refuses `HEAD` the same way, in the CLI and the GUI, and
  live on 2026-10-16: S3 refused `HEAD` on a presigned URL (403); the previous code failed to open it, and this one
  read a file through it that matched its SHA-256. A signed Google Cloud Storage URL also opened and matched; Cloud
  Storage answers `HEAD` on a URL signed for `GET`.

### EnCase images
- EnCase images (EWF-E01) open like any disk image, locally or from a URL (`cdexp/ewf.py`, written from Joachim
  Metz's EWF documentation in libewf). The other segment files (`.E02`, ...) are found beside the first, locally
  or at the same URL with the same query; the requests that look for them are in the audit log. Each segment's
  number and the set's GUID are checked, and the last segment must end the set.
- Every section descriptor, chunk table, media record and stored chunk is checked against its Adler-32;
  compressed chunks are zlib streams with their own check. A damaged chunk is an error for reads of it, never
  different bytes. A damaged chunk table is read from its `table2` copy, and the image says so. Sectors the
  acquisition could not read (`error2`, zeros in the image) are reported.
- `info` and the GUI's disk overview show what the image records: case and evidence number, examiner, notes,
  acquisition time, media, segment files, set GUID, the stored MD5 and SHA-1, sectors not read.
- `check-image` (and **Check image…** in the GUI) reads every chunk, checks it, and compares the media's MD5 and
  SHA-1 with the stored ones; it exits with status 1 when the image does not verify.
- An E01 of one segment file opens inside another source too (`inner:evidence.zip#/case.E01`).
- Logical evidence files (L01) and EWF2 (`.Ex01`, `.Lx01`) are refused by name.
- Checked on Nordvik et al.'s four published E01 images (Mendeley Data, CC BY 4.0; 20 GiB in all): each read with
  its MD5 and SHA-1 matching the stored ones. Test images made with libewf's `ewfacquire` and checked with
  `ewfverify` are in `tests/fixtures/ewf/` (`tests/test_ewf.py`).

### Security review fixes
A review of how hostile evidence, other local users and cloud accounts could attack Cloud Disk Explorer. See
[SECURITY.md](SECURITY.md) for the limits in full. Changes you will notice:

- Indexes are rebuilt once: the index schema is now 9 (names with `/` or NUL are escaped, FAT entries have a ref),
  and index files of volumes whose labels are not plain letters, digits, `.` and `-` (LVM, APFS) are renamed with a
  hash of the label.
- Google Cloud readers started by earlier versions must be closed (`gcp close`) and opened again: the token is no
  longer sent as `?token=`.
- Page-range lists cached before are fetched again (`pageranges-v2.json`).
- Absolute VHD and VHDX parent locators are no longer followed: give the chain as `chain:CHILD+PARENT`. A
  differencing VHDX whose locator has no `parent_linkage` is refused.
- `add` and `remove` refuse names made by `azure open`, `aws open` or `gcp open`: use the cloud's `close`.
- `collect` skips (and lists) files larger than 16 GiB unless `--max-size` says otherwise (`0`: no limit).
- A copy that fails part way (`cp`, `collect`, GUI export) is removed instead of left at its name.
- CSV output of `journal`, `mlog`, `index-slack` and `check-archive --csv` puts a `'` before a text cell that
  starts with `=`, `+`, `-`, `@`, a tab, a carriage return or `'`.
- Bodyfile names write `%` and `|` as `%25` and `%7C` (which `mactime` decodes), no longer `|` as `\|`.
- The GUI lists a folder 10,000 entries at a time, with **Load more**.

#### Containers and disk images
- Differencing VHD and VHDX chains: a parent must be a regular file found through a relative locator, a chain
  stops at 64 disks and at a disk already in it, and a block table must lie inside its file.
- VHDX log replay keeps zeroed ranges as ranges and ignores an entry longer than the log; sector bitmaps are read
  through the replayed log.
- Negative seeks are refused on every seekable stream (`cdexp/seeking.py`): images, partitions, remote disks
  (blob, Google Cloud, `inner:`), archive members, optical and floppy images, and file contents. A test fails
  if a new one skips the check.
- LUKS: header sizes, key slots, key material and key-derivation costs are checked before a key is tried (PBKDF2
  at most 2^27 iterations per key slot or digest; Argon2 at most 4 GiB, 4 GiB x 32 passes of work and 16 threads;
  all slots together at most 2^28 PBKDF2 iterations and 2 x (4 GiB x 32) of Argon2). A detached header over
  256 MiB is refused.
- Partition tables dissect cannot read whole (an EBR loop, a stray `0xEE` or BSD entry, an impossible GPT entry
  array) no longer hide the partitions: the MBR's own entries are listed, with the reason (`cdexp/partfix.py`).
- A Volume Shadow Copy block chain that loops no longer hangs `info` and the GUI.
- Storage Spaces entries claiming more than 64 records, and a space's GPT with an unusual entry size, are
  ignored.
- DMG stored chunks are capped at 64 MiB like compressed ones; zero chunks are served without being built.
- Floppy containers count each sector padded to its track's largest sector against the 64 MiB limit.
- Split sets are cached by each part's absolute path, size, modification time and inode; cabinet sets stop at a
  repeated or foreign cabinet; requests that look for further parts of a remote set are in the audit log.

#### File systems
- Names that hold `/` or NUL are shown as `\x2f` and `\x00` on every file system, so they cannot pose as entries
  of another directory.
- Paths longer than 32,767 characters go under `/$Orphan` (left out on ISO 9660, UDF, HFS+, APFS and archives).
- dissect's ext, XFS and FAT readers are patched against looping or fanning-out extent trees, B+trees and
  cluster chains (`cdexp/extfix.py`, `cdexp/xfsfix.py`, `cdexp/fatfix.py`); the ext and XFS prefetch planners
  check their counts.
- FAT files are read from their own directory entry, so a second entry of the same name shows its own data.
- A read that ends before a file's size is an error, never a short file reported (and hashed) as complete.
- Exports leave runs of zeros (64 KiB or more) as holes, so a sparse file is not written out in full.
- A directory's `$DATA` and `$EA` are copied in chunks, `$EFS` is read up to 1 MiB, and `check-volume` and
  `check-disk` read regions in chunks. `check-disk` names only the sectors a marker starts (a GRUB core.img, a
  VhdePref list), not the rest of the run.
- NTFS: stream names that differ only in case each open their own data; an extension record is merged into its
  base only if the base lists it; the `$MFT` prefetch is cut to `$MFT`'s own size and to the volume, so a
  crafted record cannot make it download runs worth the whole disk; an Interix link needs the SYSTEM attribute, and a real one is exported as its stored bytes (the target is never
  followed); a stream name with a lone surrogate
  can be exported.
- UDF: loops are detected by byte position, directory data is read up to 256 MiB, the VAT up to 4 bytes per
  block, a symbolic link up to 1 MiB.
- WOF: the chunk table is read in windows, and a chunk larger than the chunk size is refused. The LZX decoder
  rejects over-subscribed Huffman codes.
- HFS+ and APFS walks skip an unreadable directory or entry instead of stopping.
- Exports name a directory `NAME (dir)` when a file already holds its name (case-insensitive examiner disks).

#### ReFS
- B+ tree and extent walks refuse a page reached twice; `check-volume` reads each directory once and integrity
  streams 16 MiB at a time; the allocation check sizes the volume by the image, not the boot record.
- The index no longer reads deleted files' data; `index-slack` recovers large files in chunks and lists, without
  recovering, a deleted file larger than the volume.
- File contents are found by path and file ID, so two names that differ only in case each open their own data.
- `index-slack --old-pages` skips pages inside live files' data (and counts them); `--extract` never overwrites a
  recovered file or an earlier manifest (`cdexp-recovered-2.csv`, ...).

#### Archives
- RAR: decoding keeps no more history than the declared dictionary and member size (at most 4 GiB), at most 8192
  filters wait, RAR 3/4 table and PPMd restarts are limited by their output, encrypted members are decrypted
  1 MiB at a time, and RAR 5 key derivation is limited to 2^28 PBKDF2 rounds per password per archive.
- 7z: headers up to 1 GiB, files up to 65,536 plus one per byte of archive, coder loops refused, two folder
  decompressors kept. tar: header records up to 64 MiB, negative sizes refused (CVE-2025-8194). zip: the central
  directory read in pieces, a bounded end-record search. Cabinets: MSZIP blocks stop at their size, and decoder
  states are saved so reading out of order does not decode a folder again and again.
- Members passed to `bsdtar` or 7-Zip: a zip member alone, from its central directory entry; no terminal; output
  stopped past the member's size and checked against its CRC-32.
- `check-archive`: xz streams without a check, Zstandard frames without a checksum, and cabinet members only
  partly covered by block checksums are "unchecked", not "ok".
- Amiga files that name a data block twice are refused; hard links follow the block they name.

#### Cloud
- Google Cloud readers: the token is never sent; requests and answers are authenticated with HMACs, so a program
  that takes the tunnel's local port learns nothing and cannot serve its own bytes. The reader serves only IAP's
  address range. The firewall rule is reused only if it is exactly Cloud Disk Explorer's, and deleted only if its
  description says so.
- Remote disks: Get Page Ranges continuations are followed; every range read sends the first ETag as `If-Match`;
  prefetch ranges are cut to the disk; the cache identity keeps query parameters that are not credentials; reader
  tokens are scrubbed from errors.
- `azure preserve --resume` needs `--compare`, records whether Azure's copy source matches, and refuses a blob
  that is not a copy. Custody records are never overwritten; a resumed run's goes beside the first
  (`BLOB.custody.TIME.json`).
- Saved keys apply only while the name stands for the same evidence.
- The sampled comparison of `azure`, `aws` and `gcp preserve` picks its ranges with a random seed drawn for each
  run (before, the picks followed from the disk's size, so anyone could work them out). The seed and the offsets
  are in the result and the custody record, so the same check can be repeated.

#### Output and the GUI
- Everything on stderr, the cloud listings, `info`, `stat`, `sources`, `unlock` and analysis output to a
  terminal are escaped.
- The libraries' own log messages and Python warnings (dissect logs what it cannot parse, often with a name from
  the evidence) go through the same escaping and scrubbing as every other stderr line; before, Python printed
  them raw.
- The GUI's Explorer tree lists every subfolder of a folder, up to 50,000 (reading each page of the listing), then
  a line that points to the folder view; before, it showed only the subfolders on the first page.
- `diff` reports every live entry when several share a path ("N entries share this path").
- GUI: names, link targets, stream names, owners and labels are escaped by the CLI's rule (Python's
  `str.isprintable()`); copy buttons copy the escaped text, with a separate **raw** button; a download that fails
  part way is reported as failed; only the two download routes accept a ticket without the token; searches stop
  reading at their limit; an index file built for another volume is not used.
- Export manifests (`cdexp-manifest.csv`) put a `'` before a text cell a spreadsheet would run as a formula, as
  the analysis CSVs do.
- GUI Collect has the size limit of `collect --max-size`, and names the files it skips in the activity's
  message (before, only on the server's stderr).
- The same LVM volume name on a second partition gets its own label (`lvm:VG/LV@pN`) and its own index.
- 7z AES keys are derived once per salt, not once per folder, and one password may cost at most 2^25 rounds per
  archive.

### Name
- The project is now **Cloud Disk Explorer**. The commands are `CloudDiskExplorer` (with no arguments it opens the GUI) and the short alias `cdexp`; the Python package is `cdexp` (distribution `CloudDiskExplorer`). It was called `azvhd` before.
- Saved settings and caches move from `~/.config/azvhd` and `~/.cache/azvhd` to `~/.config/clouddiskexplorer` and `~/.cache/clouddiskexplorer` on first run, and saved names that point at SAS files are updated. `AZVHD_CONFIG` and `AZVHD_CACHE` are still read. Snapshots recorded by `azvhd azure open` can still be deleted with `close --delete-snapshot`.
- Export manifests are now named `cdexp-manifest.csv`, and new snapshots are named `cdexp-<disk>-<time>` and tagged `created-by=CloudDiskExplorer`.

### Disk images
- VHDX (fixed, dynamic and differencing, 512-byte and 4 KiB sectors) and dynamic and differencing VHDs, local or in blob storage, read through their block tables (`cdexp/vhdx.py`, `cdexp/vhd.py`, written from Microsoft's specifications). Differencing disks find their parent beside them (or take `chain:CHILD+PARENT`) and refuse a parent whose ID does not match. A VHDX with an unreplayed log (copied while attached) is replayed in memory. `info` and the GUI show the image format. Tested on images Windows Server 2022 made (diskpart and the VirtDisk API) and on qemu-img's.
- Disks with 4 KiB logical sectors: the partition table is read with the right sector size.
- The GUI's Add disk accepts `spaces:` sources, as the CLI does.
- Storage Spaces mirror spaces (two-way, one or more columns) are read, also with a member disk missing; `check-disk` (CLI and GUI) compares a mirror's copies and marks where they differ, and `spaces:...#NAME,copy=N` reads one copy. Parity spaces are recognized and refused by name. A space's side objects (a mirror's 256 MiB area, a parity journal) are no longer mixed with its data slabs. Member disks can be VHD or VHDX files. Verified on pools Windows Server 2022 made (`tests/azure/seed-spaces-mirror.ps1`) against Windows' file hashes and `Get-PhysicalExtent`.
- Local `spaces:` sources get an index path keyed on every member file (before, the whole source string was passed to `os.stat`, so indexing a space of local files failed).

### ReFS
- ReFS 1.1 (Windows 8, Server 2012) reads with the 1.x reader: checked on Willi Ballenthin's 2012 sample images
  (every block's checksum, and a 74.5 MB file against kernel.org's SHA-256).
- `check-volume`'s volume information, corrected after a survey of the published ReFS 1.x work
  (`docs/findings/refs-1x-2x-prior-work.md`): it gives the creation time and the time of the last mount, and the
  versions at creation and at the last mount (Nordvik et al. 2019, Prade et al. 2019), not two times around the
  format; on 1.x it reads the live record (row 0x520), not its backup (row 0x540), and compares the two.
- ReFS upgrades are reported as such: watched on a volume formatted on Windows Server 2019 (3.4), remounted, then
  mounted by Server 2025 (3.14), kept as `tests/fixtures/refs-upgrade/`. The last-mount time follows each mount;
  the upgrade leaves the backup boot record and the backup of the volume information at the old version, which
  `check-volume` now reports as one note ("upgraded in place to ReFS 3.14 from 3.4") instead of a damaged backup
  boot record.
- ReFS node slack is read past each node's data-area end too, where deleting the last rows leaves them: deleted
  entries that needed `--old-pages` before now show up in plain node slack (found on Nordvik et al.'s 1.2 image).
- ReFS 1.x deleted files whose data attribute Windows truncated before the delete are rebuilt: the runs from the
  attribute's slack, the size from the directory entry, only when the runs are whole. `index-slack` has a new
  `data_runs` column (`record` or `rebuilt from slack`), and `stat` and the GUI's Properties pane say when the
  data was rebuilt. This brings back `DeletedFile.txt` on both of Nordvik et al.'s 1.2 images (the paper
  recovered one by hand) and the test volume's deleted files from node slack alone, each matching its known
  contents.
- ReFS 3.2 reads with the 3.x reader (checked on Nordvik et al.'s image: every checksum, and a 34 MB file against
  its publisher's SHA-256).
- `azure open --snapshot` makes the snapshot in the disk's region; it failed for a disk outside its resource
  group's region. `az` errors now show Azure's message rather than its last detail line.
- ReFS 2.0 and the other preview versions (7.2-22.2) are refused with a note that they are 2014-2015 Windows
  preview formats.
- ReFS 1.2 (Windows Server 2012 R2, Windows 8.1) is browsable: our own 1.x reader (`cdexp/refs/v1.py`) checks every metadata block's CRC-64 and reads files, folders, named streams, symbolic links and junctions, sparse files, the four times and the file IDs; on a volume Server 2012 R2 made every one of 2,040 entries and every file and stream hash matches Windows' manifest. Deleted entries (node slack in the index, `index-slack --old-pages` recovering every deleted file byte for byte), the change journal (1.x puts the directory in the low half of its 128-bit IDs, the reverse of 3.x) and `check-volume` (boot record, three superblock copies, checkpoints, every block's CRC-64) work on 1.x too. ReFS 1.x has no metadata log: every block of the Server 2012 R2 fixture was accounted for without one (ReFS plan, phase 6), so `mlog` on 1.x says so and points to `journal` (CLI and GUI). A metadata block whose checksum fails is now recorded and reported on 1.x, as on 3.x, instead of making its directory unreadable. ReFS file IDs are labelled directory:file in `stat` and the GUI (no longer "as Windows reports it": Windows' order differs between 1.x and 3.x). The fixture was made by installing Server 2012 R2 in a nested Hyper-V guest in Azure (`tests/azure/refs1x/`), since no cloud offers the image any more.
- ReFS 1.x integrity streams: each run's checksum descriptor holds one CRC-64 per 16 KiB unit; reads check them as on 3.x, and `check-volume --integrity` reads every integrity stream on 1.x.
- ReFS `check-volume` compares what the allocators mark in use with every cluster the volume references (1.x and 3.x; layouts in `cdexp/refs/allocation.py`): allocated clusters nothing points at are a note, referenced clusters marked free are inconsistent. It also reports when the volume was formatted (from the volume information, whose copies are checked against each other) and notes an in-place version upgrade. Row counts and sizes from the volume are cut to the volume's size.
- EFS on ReFS: encrypted files are exported as ciphertext in whole 512-byte blocks with their `$EFS` key blobs (`NAME[$EFS]`), as on NTFS; ReFS keeps the blobs in an attribute of type 0x100 named `$EFS`. Checked against Windows' raw EFS backup (OpenEncryptedFileRaw) on Windows Server 2025.
- `mlog` has an `in_checkpoint` column and a note: transactions logged after the checkpoint the volume is read from (the checkpoint's log LSN, at +0x70) are changes the browsed tree does not show, which Windows would replay on mount.
- Compression (LZ4/ZSTD) is not read yet: no Windows volume with compressed data could be made (see `docs/design/refs-plan.md`).
- `cdexp mlog` (and Analyze → Metadata log… in the GUI): ReFS's metadata log as a timeline of creates, hard links, renames, moves and deletes, with LSNs and the logged records' times. On the test volumes it matches every action Windows made and every create in the change journal, and also shows creations from before the journal was on.
- Shared clusters: `stat` and the GUI's properties show how many of a ReFS file's clusters other files also point at (block clone, deduplication), from the block reference-count table.
- `journal` reads ReFS's change journal (IDs as `0xDIRECTORY:0xFILE`, `--ref` takes hex), in the CLI and the GUI.
- Deleted ReFS files and folders: the index lists those still in directory node slack (struck through; `cat` reads them when their record still holds the data), and `index-slack` lists deleted, renamed and moved entries, with `--old-pages` (reads the whole volume) recovering deleted files from old copy-on-write copies of directory tables and `--extract DIR` writing them out with their hashes. On the test volumes every deleted file came back byte for byte. GUI: Analyze → Index slack… on ReFS, with both options.
- ReFS volumes are browsable: `info`, `ls`, `tree`, `find`, `stat` (with the Windows file ID), `cat`, `cp`, `collect` and the GUI work on ReFS 3.4-3.14 through the index, including named streams (`file:stream`, exported as `file[stream]`), and symbolic links and junctions with their targets (never followed). The index schema is now 8, so older indexes rebuild themselves. Integrity streams' per-cluster checksums are verified as files are read. Remote ReFS volumes are indexed with a batched prefetch of every directory table, level by level. `check-volume` checks ReFS too: boot record and backup, superblock and checkpoint copies, both copies of the container and object tables, every metadata page's checksum, and with `--integrity` every integrity stream. A ReFS volume whose metadata cannot be read says why instead of "not browsable yet".
- The ReFS 3.x reader (`cdexp/refs/minstore.py`, `cdexp/refs/fs.py`) reads ReFS 3.4, 3.7 and 3.14 volumes made by Windows Server 2019, 2022 and 2025 exactly as Windows reports them (every entry, ID, time, attribute, file and named stream), and checks every metadata page checksum. Test volumes and manifests from `tests/azure/seed-refs.ps1`.

### Floppy images
- Raw floppy dumps (`.img`, `.ima`, `.vfd`, `.flp`) of FAT12 floppies are tested: 1.44 MB and 720 KB images open as a whole-disk FAT volume, with long names (`tests/test_floppy.py`, fixtures from `make-floppy.sh`).
- Floppy containers (`cdexp/floppy.py`): ImageDisk (`.imd`, every record type), Teledisk (`.td0`: raw, pattern and run-length sectors; 2.x advanced compression (LZHUF) and 1.x compression (LZW), checked on files Teledisk 1.05 and 2.15 made), and DOS 1.x floppies without a BIOS parameter block. `info` reports sectors the imaging found missing, deleted, damaged or duplicated. Images and decompressed output stop at 64 MiB; header text is shown escaped. Fixtures from libdsk (`make-floppy-containers.py`).
- Atari ST disks (`.st`, and `.msa` containers checked against Hatari's hmsa), Amiga disks and hard-disk files (`.adf`, `.hdf`: OFS and FFS, Rigid Disk Block partitions as volumes) and Commodore 1541/1571/1581 disks (`.d64`, `.d71`, `.d81`; scratched files listed as deleted) as file trees (`cdexp/archive/retro.py`). Fixtures from amitools, VICE's c1541, mkfs.fat with mtools and hmsa (`make-retro-disks.py`).

### Archives
- Archives as volumes (`cdexp/archive/`), local, in blob storage or over HTTPS: zip (Zip64, self-extracting), tar (plain, gzip, bzip2, xz, Zstandard), single `.gz`/`.bz2`/`.xz`/`.zst` files, 7z, cab and RAR, listed from the archive's own index and opened by every command and the GUI. Stored members are read from their bytes; compressed ones through seekable decompressors. Member names are kept as stored (`..` never followed; repeated paths as `NAME;1`, ...).
- `inner:SOURCE#[VOLUME:]PATH` opens a file inside another source (a VHDX in a zip, an archive on a disk) as an image or archive.
- Split sets: `X.001`, split zips (`X.z01`...`X.zip`), RAR volumes (`X.part1.rar`, `X.rar`+`X.r00`) and cabinet sets, found from the first part or given as `parts:A+B+...`. Self-extracting 7z and RAR are found inside the program.
- `cdexp check-archive` (and Check archive… in the GUI): every member against its stored CRC-32, a cabinet's block checksums or the compressed stream's own checks; zip local headers against the central directory.
- Archive passwords with `cdexp unlock ARCHIVE -v 0 --password-file FILE` (or `--password-stdin`, or the GUI's Archive password dialog), checked and saved 0600: zip ZipCrypto and WinZip AES, 7z AES-256, RAR 3/4 and RAR 5, PKWARE strong encryption (SecureZIP) with AES, encrypted file lists included. PKWARE's other ciphers and certificates are listed, not decrypted.
- RAR decompression of our own (`cdexp/archive/rardec.py`): a Python port of libarchive's RAR 5 and RAR 2.9-4.x decoders and of PPMd variant H, solid and encrypted archives included; RAR 7 and RAR 1.5-2.6 compression go to `bsdtar` or 7-Zip when installed. 7z BCJ2 and PPMd also go to them.
- Cabinet LZX (checked on a real 643 MB Microsoft cabinet) and Quantum, our own decoders. Quantum carries a caution in `stat` and the GUI: it is checked on one small sample only, and a cabinet keeps no checksum of decompressed data.
- Optional extras: `[zstd]` (Zstandard before Python 3.14) and `[gzip]` (indexed_gzip: a .tar.gz or .gz of 32 MiB or more keeps its seek points in the cache, so reopening it does not decompress it again).

### Explorer tree
- Plain web URLs (for example a distribution's ISO on its download server) are grouped under **Web URLs** in the GUI and `sources --tree`, no longer under **Unplaced SAS URLs**, which now holds only Azure SAS URLs that name no snapshot. `locate` says a web URL has nothing to locate instead of asking Azure.

### Reading remote disks
- Read-only random access to Azure page blobs and managed-disk snapshots over a SAS URL (HTTP range requests).
- 64 KiB page cache on disk, with adjacent pages coalesced into requests of up to 4 MiB.
- Get Page Ranges, so never-written regions are not downloaded.
- An audit log of every request.
- Fixed and raw VHDs; MBR and GPT; LVM2 (linear LVs keep absolute offsets).
- Encrypted volumes: BitLocker and LUKS, including Azure Disk Encryption keys fetched from Key Vault.
- Linux Azure Disk Encryption OS disks: LUKS with a detached header (`/luks/osluksheader` on the boot partition) is found automatically by `info`, `unlock` and the GUI; `unlock --header LABEL:PATH` names one explicitly. Saved keys keep a reference to the header, not a copy.
- LUKS volumes keep an absolute disk offset (shifted by the data segment offset), so the prefetch planners work on them.
- A workaround for dissect.fve Encrypt-On-Write bugs ([fox-it/dissect.fve#30](https://github.com/fox-it/dissect.fve/issues/30)).
- Workarounds for further dissect bugs, all reported upstream: XFS unwritten extents ([fox-it/dissect.xfs#55](https://github.com/fox-it/dissect.xfs/issues/55)), NTFS attributes near the end of an MFT record ([fox-it/dissect.ntfs#60](https://github.com/fox-it/dissect.ntfs/issues/60)), NTFS valid data length (evidence added to [fox-it/dissect.ntfs#59](https://github.com/fox-it/dissect.ntfs/issues/59)), VSS stores without a previous bitmap ([fox-it/dissect.volume#67](https://github.com/fox-it/dissect.volume/issues/67)) and XPRESS Huffman's lost final symbols ([fox-it/dissect.util#144](https://github.com/fox-it/dissect.util/issues/144)).

### AWS
- Amazon EBS snapshots, read through the EBS direct APIs: only the 512 KiB blocks `ListSnapshotBlocks` lists are fetched (`GetSnapshotBlock`, SHA-256 checked, block tokens renewed before they expire and never logged), into the same page cache, prefetch and audit log as Azure. Sources are `ebs://SNAPSHOT?region=R&profile=P`.
- `cdexp aws accounts`, `aws disks`, `aws open` (`--snapshot` for a volume: a snapshot tagged `CreatedBy=CloudDiskExplorer`) and `aws close` (`--delete-snapshot` only for those), using the AWS CLI's sign-in; the optional `[aws]` extra installs boto3. The GUI has an **AWS** view with the same functions, and the Explorer tree an AWS branch: account → region → instance → snapshot.
- `tests/aws/make-snapshot.py` makes an EBS snapshot from a local image with the EBS direct write APIs (no instance), for tests.

### Google Cloud
- Google Cloud has no snapshot read API, so `cdexp gcp open` starts a **reader VM**: a disk made from the snapshot, attached read-only to an e2-small VM (no external IP, no service account) that serves the raw disk by range reads behind a token (`cdexp/gcp_reader.py`, run as a throwaway systemd user), reached through an IAP TCP tunnel. `gcp projects`, `gcp disks`, `gcp open` (`--snapshot` for a disk) and `gcp close` (deletes the reader VM and disk; `--delete-snapshot` only for snapshots cdexp took). Everything is labelled `created-by=clouddiskexplorer`. The GUI has a **Google Cloud** view and a Google Cloud branch in the Explorer tree.
- Measured: a reader serves about a minute after `gcp open`; the IAP tunnel carries about 7 MiB/s (the home link's speed; a direct connection was no faster).
- Readers are made in one call (58 s), share a running reader for further snapshots (29 s), are deleted by Google after `--hours` (default 8), can be Spot VMs (`--spot`), and keep one local cache per snapshot. `gcp cleanup` deletes reader disks left when Google deleted their reader (read-only disks cannot auto-delete).

### Optical disc images
- ISO 9660 with Joliet and Rock Ridge (pycdlib) and UDF (our own reader, `cdexp/udf.py`): each directory tree is its own volume (`0`, `0:joliet`, `0:iso9660`; `iso`, ... next to the partitions of a hybrid ISO). UDF 1.02-2.60: File and Extended File Entries, short/long/extended/embedded allocation descriptors with continuations, unrecorded and sparse extents, deleted identifiers, metadata partitions, virtual partitions (VAT) of burned discs. Volumes that cannot be read say why. Tested on fixtures from macOS, xorriso, the Linux UDF driver and mkudffs, and on the Ubuntu 24.04.5 and Windows Server 2025 ISOs over HTTP.

- Raw CD images (step 2): BIN/CUE and MDF/MDS (`cdexp/rawcd.py`): 2352/2448/2368-byte sectors, mode 1 and mode 2 form 1, presented as 2048-byte data sectors to the ISO/UDF readers. A single data track is recognized from its sync patterns alone; `optical:DATA+CUE|MDS[#TRACK]` reads multi-track discs (an audio track is refused with a reason). Test images are generated per ECMA-130 and were read by CDEmu's libmirage as an independent check (layout, data, EDC/ECC).

- DMG chunks are decompressed only up to their declared size (zlib, bzip2, LZMA), and LZFSE streams that declare more are refused before decompressing, so a hostile DMG cannot expand a small chunk into gigabytes (a decompression bomb).
- DMG (step 3): Apple disk images (`cdexp/udif.py`) decompress only the chunks a read touches (raw, zero, ADC, zlib, bzip2, LZFSE, LZMA) and batch chunk fetches through the remote cache; HFS+ (libfshfs) and APFS (dissect.apfs, each container volume listed) inside (`cdexp/apple.py`, optional `[apple]` extra). Encrypted DMGs and APFS volumes are refused with a reason. Twelve hdiutil images (six chunk formats x HFS+/APFS) decompressed byte-identical to hdiutil's raw conversion; one file from a 201 MiB DMG over HTTP cost 3.1 MiB.

- NRG and CloneCD (step 4, part 1): Nero images (v1 NERO/DAOI/CUES and v2 NER5/DAOX/CUEX, track-at-once ETNF/ETN2 too) open on their own, from the chunk list at their end; CloneCD `.img` opens alone or as `optical:IMG+CCD` for multi-track discs. Checked against libmirage, which twice corrected the test-image generator (Nero stores track 1's pregap and needs cue chunks; Alcohol records a 150-sector pregap).

- Multi-session CDs (step 4, part 2): a data track in a later session (CD-Extra) is presented as the whole disc's address space, so its ISO 9660 addresses, counted from the start of the disc, resolve. Its start sector comes from the MDS or CCD; CloneCD offsets now follow the per-session layout libmirage uses (gaps between sessions are not stored). Verified with CD-Extra images (a session-2 file system mastered by xorriso for sector 11700) in MDS and CloneCD form: libmirage finds the descriptor at sector 11716, and every file reads back.
- UDF: the root directory's own named streams are read (`cat /:STREAM`), and Macintosh resource forks as macOS's
  hdiutil writes them to UDF (a "*UDF Mac ResourceFork" extended attribute) are listed as a stream `rsrc` and read
  in place. **Fixed:** `cp -r`, `collect` and GUI exports skipped the streams of entries numbered below 24 on every
  file system, a rule meant for NTFS system files; on UDF, where entries are numbered in walk order, that dropped
  the first files' named streams. It now applies to NTFS only.
- UDF named streams are read: Windows keeps alternate data streams on UDF 2.01+ as named streams, and they are now
  listed and read as NTFS ones are (`cat PATH:STREAM`, `find`, `cp` as `NAME[STREAM]`, the GUI), on files and
  directories. A UDF volume in a hard disk partition (Windows' `format /FS:UDF`) is now found; before, only optical
  images were tried. Checked on UDF 2.01 and 2.50 volumes Windows 11 formatted (2.50 with its metadata partition):
  every stream matches Windows' SHA-256. A stream removed in Windows leaves a deleted identifier, which the reader
  keeps apart. Indexes are rebuilt once (schema 14).
- UDF sparable partitions (rewritable CD-RW and DVD-RW discs) are read: the sparing table's moved packets are read
  from the spare area, and a file's extent that crosses one is split there. The copy of the table whose CRC holds
  and whose sequence number is highest is used; an entry that is not a whole packet is refused. Checked against the
  Linux UDF driver on a CD-RW image from mkudffs with two packets moved (`optical-sparable.img.gz`). They were
  refused before.
- Multi-session NRG and CUE: a Nero image's later-session data track gets its sector on the disc from the cue points (CUEX, or CUES in v1 images), also when the image is opened on its own; a cue sheet with `REM SESSION` lines and a FILE per session or per track (redump's layout) places each session after the 11,250 sectors of lead-out and lead-in (6,750 after later sessions) and a 150-sector pregap not in the file, reading the earlier files' sizes from next to the data file. libmirage reads the new CD-Extra test images (Nero with a CUEX and DAOX chunk per session, and the cue sheet) with the descriptor at sector 11716, as it does the MDS and CloneCD ones. Where the file holds the pregap itself (INDEX 00) libmirage adds the 150 sectors again and Cloud Disk Explorer does not; a cue sheet with two sessions in one FILE is refused (libmirage reads each track as the whole file there).

### Names
- Emoji and other characters past U+FFFF tested on all five file systems (ext4, XFS, NTFS, exFAT, FAT32) through the index, `cat`, `find`, export, the timeline and the GUI (`tests/test_emoji.py`, fixture `emoji.img.gz` from `make-emoji.sh`). Fixed on the way: exFAT names with emoji were padded with NULs (the name length counts UTF-16 units; it was applied after decoding); one NTFS name with a lone UTF-16 surrogate stopped the whole index build and made its file unreadable (now shown and stored as `\uD83D`; dissect.cstruct's strict UTF-16 decoding patched); the FAT volume label was listed as a file; names stored as escape text (`\uD83D`, `\xff`) could not be opened by typing them; a zero-width joiner inside an emoji sequence was escaped, which split a family emoji into its people (it is now kept between two emoji, in the CLI and the GUI alike).

### About
- An **About** box in the GUI and `cdexp about`, with one text (`cdexp/about.py`), also in the README: Cloud Disk Explorer is independent of and not affiliated with, endorsed, sponsored or supported by Microsoft, Amazon or Google; it uses their public APIs, SDKs and tools only as any customer may. Trademark notices for all three, and independence from Fox-IT and other credited projects. `tests/test_about.py` keeps the three in step.

### GUI
- 1:1 parity with the command line. The GUI runs the CLI's own code (`cdexp/ops.py`) for every analysis and saves results byte for byte as the CLI prints them: an **Analyze** menu (Check volume, Check timestamps with `--history` and `--also`, Change journal with every filter, rules and summary, Index slack, Timeline, Collect, Compare with), Page ranges, a results tab with paging and **Save as** in each CLI format, `find --with` filters on search, file slack, MFT record slack and raw downloads, the `--no-streams` export option, a detached LUKS header field in Unlock, and an **Azure** view (`azure disks`, `open`, `renew`, `close`). `tests/test_gui_parity.py` compares every format with the CLI's output; a headless-Chrome run does the same through the UI.
- The Explorer tree is a hierarchy like Azure Storage Explorer's: Azure → tenant → subscription → resource group → Virtual machines → VM (or Disks and snapshots, or Storage accounts → account → container → blob) → disk → volumes → folders, plus Local images and Unplaced SAS URLs. It shows both the disks you added and, optionally, everything your `az login` can see, from which a snapshot or blob can be opened, or a disk snapshotted and opened, in place. Names are merged case-insensitively. CLI equivalents: `sources --tree`, `locate`, `place`, `azure tenants`, `azure blobs`, and `azure open ACCOUNT/CONTAINER/BLOB` (a read-only user delegation SAS, no account key).
- A storage account's **secondary** access key (never the primary) can replace a missing blob data role: fetched as key2 alone, or typed in and accepted only once confirmed to be key2; never stored, logged or put on a command line. CLI `--secondary-key` / `--secondary-key-file` on `azure blobs`, `azure open` and `azure renew`; in the GUI, a click on the role message or the account's menu.
- New CLI command `cdexp remove NAME`, the GUI's Remove from list. `collect --dry-run` no longer needs `-o`.

### Windows and NTFS edge cases
- ReFS volumes are recognized (version, cluster size, serial number) in `info` and the GUI instead of showing no file system; they are browsed by our own reader (see ReFS above).
- Investigated the two undocumented structures `check-disk` found on Azure disks (docs/findings/azure-undocumented-disk-structures.md): a 16-byte identifier at 64 KiB that is one constant per OS family, and a boot prefetch list ("VhdePref") that comes with marketplace images, lists the blocks a new VM reads first, is never touched by the guest, and is copied to the new end of the disk on every resize. `check-disk` now bounds the list by its own header, names its trailer, and finds the stale footers resizes leave.
- `check-volume` checks allocation from one pass over every attribute's clusters: clusters `$Bitmap` marks used that no file owns (`--extract-unowned`), streams allocated whole clusters beyond their size (notes), a `$Boot` larger than 8 KiB, a non-default cluster size (note), and, opt-in, every file's RAM slack (`--ram-slack`). Clean baselines on four Windows volumes: 0 unowned clusters, 0-3 preallocating logs, 0 of 165,000 files with RAM slack data.
- `cdexp check-disk` (and Check disk… in the GUI): what was written outside every partition, from Get Page Ranges or a scan, with the known structures named (partition tables, backup boot sectors, stale VHD footers and GPTs left when Azure resized a disk, an identifier Azure writes at 64 KiB, Azure's undocumented VhdePref data) and the rest reported and exportable. `check-volume` also checks file system slack and volume slack (`--extract-slack`).
- A directory's unnamed `$DATA` attribute, a hiding place NTFS never creates and Windows never shows, was invisible; now `stat` and the GUI show it, `find --with dir-data` finds it, `check-volume` reports it, `cat 'DIR::$DATA'` reads it, and exports copy it as `DIR[$DATA]`. The index schema is now 7 (indexes rebuild once).
- `cdexp index-slack`: recovers entries of deleted, renamed and moved files from the slack of directory indexes (`$I30`), carving keys by their parent reference so entries whose header NTFS overwrote are still found, and says what each file's MFT record holds now. Stale copies of live entries are hidden unless `--all`. On a clean Windows Server 2019 volume, all 41 long names that the change journal could check were confirmed by it.
- `cdexp journal`: the change journal as CSV, JSON lines or a bodyfile, with reason names and paths reconstructed from the journal itself (including folders deleted long ago: every one of 551,956 records on three Windows volumes got a full path), filters by reason, time, name and record, a `--summary` (changes by reason, deletions and renames by directory, the busiest minutes for deletion), and rules in ntfstool's `usn.analyze` format with a built-in set.
- `cdexp check-volume` also compares `$Extend/$Reparse` and `$Extend/$ObjId` with the files' reparse points and object IDs, both ways, which catches direct MFT writes that plant or retarget a junction, remove a file without NTFS or change an object ID (0 findings on four Windows volumes).
- `cdexp check-volume`: compares `$MFTMirr` with `$MFT` and the boot sector with its backup (found in the volume's last sector, past the partition on extended volumes, and decrypted on BitLocker volumes), and reports and exports clusters `$BadClus` marks bad.
- `stat` and the GUI show the MFT record's sequence number (and whether a deleted entry's record is free or reused) and the record's slack with the names in it; `cat --record-slack` writes it.
- `$MFTMirr`: compared with `$MFT` at every index build and by `check-times` (which record differs, which copy is intact); a volume whose `$MFT` record 0 is broken is opened through the mirror's copy, as Windows does; `collect -t windows` includes `$MFTMirr`.
- `cdexp check-times --history` (optional): stitches the change journals and logs of the volume's shadow copies (and `--also` older snapshots of the same disk) to the live ones, reports gaps and recreated journals, and compares each file's created time with every older copy.
- `cdexp check-times` (optional): cross-checks `$SI` times against the parent directory's `$I30` entries, the `$UsnJrnl` `FILE_CREATE` records and the `$LogFile` (with Cloud Disk Explorer's own LFS parser), catching direct MFT writes such as SetMace. API time changes and file-name tunneling, which explain differences on clean systems, are recognized from the journal: 0 findings on three clean Windows Server volumes. Tested on a Windows-made volume tampered as SetMace does.
- NTFS timestamps, after Galhuber and Luh, "Time for Truth" (ARES 2021): `stat` shows all eight times to 100 ns (it showed whole seconds) with whole-second and whole-millisecond marks and the time pattern; the `$FILE_NAME` changed and accessed times are indexed (schema 6) and written to the timeline; the 8.3 name's `$FILE_NAME` times are shown when they differ; `find --with truncated-times` finds `SetFileTime`-style timestomping. Measured baselines on clean Windows Server volumes are in `docs/findings/ntfs-timestamps-on-real-systems.md`: several of the paper's assumptions (rare whole-second times, identical `$FN` copies) don't hold on real systems.
- NTFS metadata set through the native NT API is shown, searchable and exported (`docs/forensics/ntfs-edge-cases.md#native-nt-api-metadata`, `tests/fixtures/make-ntfs-meta.sh`):
  - Extended attributes (`NtSetEaFile`) are decoded in `stat` and the GUI, exported as `NAME[$EA]`, and found with `find --with ea` or `unusual-ea` (EAs Windows doesn't write itself: 0 on clean Windows Server volumes). Before, EAs were invisible.
  - Object IDs with birth volume, object and domain IDs (from `$Extend/$ObjId`), including the time and MAC address of version 1 UUIDs.
  - 8.3 short names, flagged when not derived from the long name (`SetFileShortName`); owners and groups from `$Secure`; a TxF marker.
  - `cat --slack` reads file slack. The index schema is now version 5 (older indexes are rebuilt).
- SEC Consult's NTFS tricks collection is covered and tested (`tests/fixtures/make-ntfs-tricks.sh`, `docs/forensics/ntfs-edge-cases.md`). Fixed along the way:
  - `cp`, `collect` and GUI exports now include NTFS alternate data streams, on files and on directories (`NAME[STREAM]`); before, only the main contents were exported, so a payload in `C:\Windows\Tracing:x.dll` or an upload saved as `uploads:foo.ps1` was silently left out. `--no-streams` turns this off. NTFS system files' streams are only exported when named.
  - `find` and the GUI search match stream names (`*.dll` finds `/Windows/Tracing:test.dll`).
  - The root directory's streams (`echo x > C:\:hidden.txt`) were dropped from the index; `ls` and the GUI now also point out a folder's own streams.
  - Names with a leading space or a trailing dot or space (`...`, `. .`, `.. `, `file. .`) are shown quoted in the CLI and the GUI, so they can't pass for `.`, `..` or another file.
  - The GUI's folder tree showed entry names without escaping control characters; it now escapes them as the grid does.
- WOF-compressed files (XPRESS 4K/8K/16K, LZX) are decompressed instead of read as zeros.
- Reparse points: symlinks, junctions, WSL and Interix links; dedup and cloud placeholders are reported.
- Windows stream syntax (`::$DATA`, `:stream:$DATA`, raw `$I30:$INDEX_ALLOCATION`).
- Volume Shadow Copies as `LABEL@vssN` volumes, in the CLI and the GUI.
- exFAT browsing with Cloud Disk Explorer's own reader: deleted entry sets, FAT chains with loop checks, valid data length, `@N` by entry offset.
- Preallocated space reads as zeros, as on Windows and Linux: NTFS data past the valid data length, and XFS unwritten extents (a dissect.xfs bug). Previously a deleted file's data could be returned as file contents. `cat --raw` reads past the NTFS valid data length on purpose.
- EFS files: exported as whole 512-byte ciphertext blocks (verified against Windows' raw EFS export) plus the `$EFS` attribute.
- `cdexp diff`: files added, removed and changed between two volumes (a shadow copy and the live volume, or two snapshots).
- `cdexp --version`; the manifest has a `notes` column (older manifests keep their columns).
- Windows Storage Spaces (simple layout) reassembled from member disks (`spaces:` sources).
- ADE data disks without ADE metadata: the vault is found through the VM; `--vault` tries all keys.
- Workarounds for dissect.ntfs (attributes dropped at the end of full MFT records) and dissect.volume (unreadable oldest shadow copy) bugs.
- Timestamps beyond 64-bit nanoseconds stored exactly; Windows-safe export names on Windows.

### Indexing
- Batched metadata prefetch planners: NTFS (`$MFT`), ext2/3/4 (inode tables, then directories), and XFS (inode B+trees level by level, then inode chunks and directory blocks). The ext and XFS planners fall back to a plain directory walk if they fail; the ext planner handles ext2/ext3 group descriptors.
- Prefetch planners for ISO 9660/Joliet (every directory from the path tables, in two batches) and HFS+ (catalog, extents overflow and attributes files in one batch; in a DMG, the chunks behind them), after measuring: a large DMG indexed in 7.2 s instead of 16.3 s, the Ubuntu server ISO in 2.4 s instead of 4.9 s (`docs/benchmarks.md`).
- A fast MFT parser, validated with zero mismatches against dissect on 238,734 records.
- The SQLite index includes deleted records, orphans, `$FILE_NAME` times and alternate data streams.

### CLI
- `info`, `index`, `ls`, `tree`, `find`, `stat`, `cat`, `cp`, `collect`, `timeline` (bodyfile), `pageranges`, `unlock`.
- `azure disks|open|renew|close`.
- `azure preserve NAME --to ACCOUNT/CONTAINER[/BLOB]`: a server-side copy of a snapshot or blob into a container you control, checked against the source (written ranges, sampled hashes, the same volumes; `--sha256`, `--compare`), with a chain-of-custody record saved 0600 and uploaded beside it as `BLOB.custody.json`. Optionally a legal hold or an unlocked retention policy; cdexp never locks one. Also Preserve… in the GUI's Azure view.
- `aws preserve NAME`: a copy of an EBS snapshot in the same account (CopySnapshot, to the same region or `--to-region`, optionally with `--kms-key`), tagged `CreatedBy=CloudDiskExplorer-preserve` (so `aws close --delete-snapshot` never deletes it) and `cdexp-*`, checked through the EBS direct APIs (size, written blocks, sampled ranges, volumes; `--sha256`, `--compare`), optionally locked in governance mode once it verifies (`--lock-days`; never compliance mode), with a chain-of-custody record saved 0600 on this computer. `--resume` finds a copy an earlier run started by its tag. Copying to another account is not supported yet. Also Preserve… in the GUI's AWS view. Tested live on 2026-10-16 in the owner's test account (us-east-2): a 1 GiB snapshot copied and verified with `--compare` (copy and source SHA-256 equal, and equal to the test image's) and locked for one day; AWS refused to delete the locked copy, which was then unlocked and deleted.
- `gcp preserve NAME --to-project PROJECT`: a snapshot of a saved snapshot made in an evidence project (a temporary disk from it, snapshotted, then deleted; Google has no snapshot copy), labelled `created-by=clouddiskexplorer-preserve` and `cdexp-*`, checked by status, size and Google's provenance (the temporary disk made from the source snapshot's ID, the copy from the temporary disk's ID). `--sha256` reads the copy through a reader VM and hashes it; `--compare` also reads the source through NAME's reader and requires samples, volumes and both hashes to match. Google has no snapshot lock; the chain-of-custody record stays on this computer. Also Preserve… in the GUI's Google Cloud view. Tested on Google Cloud on 2026-10-16: a 1 GiB snapshot preserved with `--compare` in the owner's test project; the SHA-256 of the copy and the source were equal, and equal to the test image's.
- `tests/test_preserve_clouds.py` runs both commands, and their GUI jobs, against a stub EBS service, a fake EC2 and a fake gcloud.
- `cp` and `collect` write MD5, SHA-1 and SHA-256 to a CSV manifest, never overwrite files, and sanitize output paths.
- Evidence-derived strings are printed with control characters escaped.

### Fixed
- HTTP and connection errors are reported as one line (`cdexp: error: ...`, exit status 2) with SAS tokens removed, instead of a traceback that could include the token. `CDEXP_DEBUG=1` prints a scrubbed traceback.
- HTTP 4xx errors (except 429) fail at once instead of being retried; a 403 says the SAS may have expired or been revoked.
- A failed first `HEAD` is now recorded, in `unopened-requests.jsonl` in the cache root.
- Saved keys: byte values round-trip (stored as `{"base64": ...}`), and the key file never stores a raw SAS URL.
- An unknown volume label or `collect` target gives a one-line message instead of a traceback.
- `unlock` records the filesystem inside the volume in `volumes.json`.
- `\xNN`, `\uNNNN` and `\UNNNNNNNN` escapes round-trip, and are accepted in paths as well as stream names.
- Path lookups are case-insensitive on NTFS, FAT and exFAT.
- The directory walk skips directory loops instead of running forever (`directory_loops` in the index metadata).
- `btime` on ext and XFS is the creation time only, never the change time; on FAT it is the FAT creation time.
- `cp` and `collect` exit 1 when any file fails. `cp` copies a deleted entry named explicitly (a path or `@N`) without `--deleted`; recursive copies still skip deleted entries unless `--deleted`.
- All files Cloud Disk Explorer creates (caches, indexes, audit logs, keys, extracted files) are private to the user (umask 077).

### GUI
- `cdexp gui`: a local web app in the style of Azure Storage Explorer (Fluent UI). Token-protected, localhost only.
- Unlock BitLocker and LUKS volumes in the GUI (Key Vault, BEK or key file, recovery password or passphrase), with the same verification and key storage as `cdexp unlock`, and a per-volume limit on failed attempts (`POST .../unlock`). Locked volumes show a lock icon and **Unlock…**.
- API fixes: a `HEAD` with a download ticket no longer uses it up; a bad `Content-Length` gives 400; volume endpoints report an unreadable layout as 502 `read_failed`; locked volumes give 423.
- **Refresh** re-reads the disk's source URL and volume list, so a renewed SAS or a CLI unlock is picked up without restarting.
