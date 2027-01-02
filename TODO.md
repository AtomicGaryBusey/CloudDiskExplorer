# TODO

The project backlog: work considered and not done yet. Each item says where it came from. Filing anything upstream needs the
maintainer's (the project owner's) decision first.

Research items (Storage Spaces, ZFS, VM disk formats, archives) are planned in
[docs/design/research-backlog.md](docs/design/research-backlog.md): each with its value, needs, check and blocker,
and an order.

## Accessibility of the GUI (first audit 2026-12-22; ACCESSIBILITY.md says what is known)

- [ ] A person's test with a screen reader: VoiceOver on macOS, NVDA on Windows. No tool replaces it.
- [x] Select several separate files with the keyboard (Ctrl or Cmd with the arrows to move, Space to add or remove).
  Done 2026-12-22.
- [x] The current row follows the selected file when the list is sorted: Enter opened another file. Done 2026-12-22.
- [x] The Close buttons out of the tab list's ARIA role, the arrow keys between tabs, and Delete to close one.
  Done 2026-12-22.
- [x] (done 2026-12-23) Reflow: one pane at a time in a narrow window, so 400% zoom is usable.
- [x] (done 2026-12-23) Date columns wide enough for wider text spacing.
- [x] (done 2026-12-23) Explorer tree: Enter on a disk or a volume expands it but opens no tab (keyboard users need its menu).
- [x] (done 2026-12-23) Explorer tree: a volume's "Open in new tab" opens two tabs.
- [ ] Jump lists: the property stores of `DestList` version 6 and its `DestListPropertyStore` stream are counted, not
  decoded. Shortcuts: the property store, Darwin and Vista ID list blocks are not decoded.
- [ ] From the image comparison (2026-12-23): (done 2026-12-27) `check-image` for a DMG; (done 2026-12-27) a VMDK's second grain directory; (done 2026-12-27) a WIM is read. (done 2026-12-28) LZMS
  (`.esd`): (done 2026-12-28) many files of one are searched, hashed and copied in the order of its solid blocks (`files.reading_order`),
  `find --type`, `exif` and `doc-meta` too; left: a full-size `install.esd`, untried. (done 2026-12-28) A split set (`.swm`) read as one. (done 2026-12-28) The owner and access of each file.
  (done 2026-12-27) A split set whose last parts are gone says so where a partition goes on past them.
- [ ] From the same comparison: (done 2026-12-23: said, with the places to try) a disk of 4096-byte sectors with only an MBR; (done 2026-12-27) a qcow version 1
  image over a raw backing file; (done 2026-12-27) qcow2
  internal snapshots, extended L2 entries and external data files.
- [x] (done 2026-12-27: kept as `NAME.new` and put in place by the next build, where the source's version is known) An index that
  waited 60 seconds for a program reading the earlier one is lost (2026-12-24).
- [x] An event log record whose size is damaged ended its chunk, and how many records are lost was not said (done 2026-12-23). A chunk
  whose header is lost has its records read (done 2026-12-25).
- [x] (done 2026-12-23; tried again 2026-12-27 with eight kinds of archive over ext4 and Btrfs: both are listed) The start of a disk hides a file system as the ZIP at its end did: a tar, gzip or zstd header in ext4's unused
  first bytes, or leftover ISO descriptors at 32 KiB, and nothing is said of the ext4 or Btrfs there (2026-12-23).
- [ ] (done 2026-12-23) `systemd-journal` in the GUI's Analyze menu; a journal of an older systemd (regular layout) from a real system.
- [ ] An accessibility checker in the GUI sweep (axe-core, as a development dependency); audit the documentation site
  when it is published; Firefox, Safari and Windows' contrast themes.

## Volume layers against Linux: what still differs (2026-12-23)

From comparing with Linux 6.8 (`tests/linuxvm/volumes.py`, 408 cases). Ten comparisons still give other bytes than
Linux, each with a warning, and one volume is not listed:

- [ ] Warned (2): a RAID5 with a write journal in write-back mode (`md-journal-writeback`): the journal is not replayed,
  so what was only in it is missing.
- [ ] Warned (6): a RAID1 read from one member that is stale or half rebuilt. That member alone cannot tell; Linux's
  current array has newer data. To say more, the other members are needed.
- [ ] Warned (2): the same for an LVM raid1 volume, listed from the disk of its stale image (`lvm-raid1-stale-leg`,
  `lvm-small-raid1-stale`). `vg:` with both disks reads it right.
- [x] (done 2026-12-28) Not listed (1): an md array whose members are logical volumes (`stack-md-on-lvm`).

## The engineering review's lows (Antigravity review of 2026-12-15; filed 2026-12-16)

Every high and medium cdexp finding of that review is fixed (batches 1 to 10 in the review repo, the last at 53a04c36).
These are its low ones, as the validation run found them: confirmed, or partly (only the confirmed part is stated).
Each keeps the review's ID, so the reviewer can follow it here. The validation's evidence for each, in full, is in
the review repo's verdicts. Two lows were disputed (D-201: a forged timestamp cannot make one look established, only
the JSON lacks its state; D-206: the $LogFile created-time check already reads only redo 7 on a resident attribute) and
are not listed. Fix one at a time like the mediums: a test a mutant fails.

### Cryptography, chain of custody, integrity and signatures

- [x] **D-202** (partly; fixed 2026-12-20: leaf not a CA, unprocessed critical extensions refused, intermediate EKU, ESS signing-certificate bound; revocation said not checked): cdexp/tsp.py:_chains/_may_issue/for_timestamping do not check unknown critical extensions, intermediate EKU, NameConstraints, the leaf's BasicConstraints(ca) or revocation. The token's ESSCertID/ESSCertIDv2 signing-certificate attribute is also not bound. Two parts are overstated. A subjectKeyIdentifier [0] sid gives cert=None, so verify_token fails closed; that is a refusal, not a bypass.
  Fix: Build the chain with cryptography.x509.verification (PolicyBuilder, with a timeStamping EKU policy), or add checks for critical extensions and leaf ca=False. Check the ESSCertIDv2 hash against the signer's certificate.
- [x] **D-208** (partly; fixed 2026-12-20: metadata percent-encoded, a failed metadata PUT recorded, not fatal): Disputed parts: in cdexp/preserve.py:compare, a missing 'allocated' leaves the written-range check out, and a volumes error is 'a note, not a failed preservation' by the comment there. Size and sampled hashes are still checked, and --sha256/--compare decide. case.WINDOWS_LOCK_AT is documented as 'far over any record's size'; a record of 2 GiB is not realistic.
  Fix: Percent-encode or ASCII-escape the metadata values, and save the custody record before the metadata PUT. Optionally, write a '\n' first in case.append when the file does not end with one.
- [x] **D-209** (confirmed; fixed, see CHANGELOG 2026-12-16): cdexp/release.py:pq_signers filters 'keys' by algorithm and principal == PRINCIPAL, but zips them against signers filtered by algorithm only. A non-PRINCIPAL ml-dsa-87 signer listed first moves the pairing, and a valid file is refused with 'a signer's fingerprint is not its key's'. The failure is closed: the returned fingerprints are recomputed from the keys, so this is no bypass.
  Fix: Filter once into a list of signers, then decode and check each one's key from that same list.
- [x] **D-210** (confirmed; fixed, see CHANGELOG 2026-12-16): The held branch of cdexp/casereport.py:_copy_path refuses only a two-character first part with a colon. 'C:evil.txt' or 'sub/C:evil.txt' passes, and on Windows folder.joinpath gives 'C:evil.txt' when the export folder is on a different drive. The case report then reads and hashes a file outside the export folder. It writes nothing, and the manifest must be edited first, which changes its hash.
  Fix: Refuse any part that contains ':' (or has PureWindowsPath(part).drive). Also check that the resolved path is relative to the folder.
- [x] **D-211** (confirmed; fixed, see CHANGELOG 2026-12-16): cdexp/casereport.py:_check_export hashes the manifest through _sha256, which uses files.io_path, but reads its rows with a bare open(manifest, ...). On Windows without long-path support, a manifest path of 260 characters or more hashes but does not read. The export is then reported incomplete (complete=False, with a problem), so the failure is loud and no wrong result is given.
  Fix: open(io_path(manifest), encoding='utf-8', newline='').
- [x] **D-212** (confirmed; fixed, see CHANGELOG 2026-12-16): cdexp/case.py:verify (and append) use int(entry['seq']), which accepts False/True, floats and numeric strings. The hash chain (prev) still covers every line, so this does not let anyone insert or change lines undetected; it is a strictness gap only.
  Fix: Require type(seq) is int (not bool), and that prev is a 64-character hex string.
- [x] **D-214** (confirmed; fixed, see CHANGELOG 2026-12-16): cdexp/validation.py:_uncollectable matches with 'node in shown', a plain substring test. When pytest reports test_x_2 as not found, test_x is also marked uncollectable.
  Fix: Match the node at the end of the line, or at a word boundary (shown.endswith(node), or a regex with a non-identifier character after it).
- [x] **D-215** (partly; fixed, see CHANGELOG 2026-12-16): The include point cannot be reached: ops.run_yara gets paths only from the CLI, and gui/analysis.py passes text only (rules=None). No caller passes both. Overlapping paths ('dir' and 'dir/a.yar') give the same namespace twice; yara-x refuses the duplicate rule, and that becomes a clean RulesError.
  Fix: Optional: remove duplicate rule_files() results by resolved path, and check st_size before read_bytes.

### Security boundaries, network clients, secrets and ReDoS

- [x] **D-305** (partly; fixed, see CHANGELOG 2026-12-16): gui/analysis passes rules=text('rules') for journal unchecked, and journal.load_rules opens any path. This contradicts the GUI's own rule for hashset ('an API caller never names a file on this computer') and for yara (text only). The MCP refuses anything other than default. The GUI API needs the launch token, and the file is only parsed as JSON rules, so little content leaks beyond parse or KeyError text.
  Fix: In the GUI API, accept only 'default' (or rules text) for journal rules, as for hashset and yara.
- [x] **D-306** (partly; fixed, see CHANGELOG 2026-12-16): gcp_reader.Handler is HTTP/1.1 and _refuse (POST and the other methods) does not drain the request body, so the body bytes are parsed as the next request on that connection. Every such request still needs a valid HMAC and a fresh nonce, and Server.verify_request admits only the IAP range, so smuggling gains nothing.
  Fix: Set close_connection=True (or drain Content-Length) in _refuse, and set a socket timeout on the handler. Optionally bind a time window into request_mac.
- [x] **D-307** (partly; fixed, see CHANGELOG 2026-12-16): blob.http_session does leave trust_env and redirects at the requests defaults, and tsp.ask reads reply.content whole before checking MAX_TOKEN. The forwarded X-Cdexp-Auth is a single-use HMAC bound to nonce, method, path and range (gcp.ReaderAuth.sign). It is useless elsewhere, and the reader never redirects, so only a port hijacker, who already sees the header, could redirect.
  Fix: Stream the TSA reply with a byte cap. Optionally set allow_redirects=False on the reader and page-blob requests.
- [x] **D-309** (partly; fixed, see CHANGELOG 2026-12-16): azure.write_secret and cli._save_sources call private.open_new(tmp, O_WRONLY/O_TRUNC) without O_EXCL or O_NOFOLLOW (Windows CREATE_ALWAYS follows a reparse point). The tmp file sits in a folder made by private.mkdir (0700, or the private ACL), so planting a link needs write access to the user's private config folder.
  Fix: Open the temp file with O_EXCL/O_NOFOLLOW under a random name (mkstemp-style), and FILE_FLAG_OPEN_REPARSE_POINT on Windows.
- [x] **D-312** (confirmed; fixed, see CHANGELOG 2026-12-16): files._directory_parts appends ' (dir)' or ' (dir N)' without _fit, so a 250+ character folder name that collides with a file becomes longer than 255 and its files fail to export. safe_destination.there() uses io_path(candidate).exists(), which is False for a dangling symlink. O_EXCL then fails and the file is reported as an error, not renamed, so it fails closed.
  Fix: _fit the renamed folder component. Use lexists or is_symlink in there(). Pass unescape_lone_surrogates(ads) to valid_data_length.
- [x] **D-313** (confirmed; fixed, see CHANGELOG 2026-12-16): placement.of calls ebs.parse(source) without catching RemoteError, so one saved malformed ebs:// source breaks callers that list every disk (gui/server.py ~489, cli ~2357). For a valid ebs:// source, of() returns resource_id='snap-...'. locate() then calls azure.accounts() and describe_resource, where azure.parse_id raises AzureError and not SystemExit.
  Fix: Catch RemoteError in of() and return unplaced. In locate(), refuse a cloud other than Azure before touching az.
- [x] **D-314** (confirmed; fixed, see CHANGELOG 2026-12-16): targets.split_oversized looks up a stream's size in json.loads(entry['streams']).get(stream, 0). targets.select's own docstring says NTFS leaves system-file streams such as $UsnJrnl:$J out of streams (listed_streams=False on NTFS), so $J counts as size 0 and is never skipped by --max-size. The result is only that a size limit is exceeded; no evidence is lost.
  Fix: For a stream missing from the index, read its size from the MFT record, or treat it as unknown and over the limit.
- [x] **D-315** (partly; fixed, see CHANGELOG 2026-12-16): The algorithm defect is real: RemoteDisk._is_unwritten binary-searches self.allocated assuming disjoint ranges, and _load_page_ranges only sorts. With [(0,200000),(70000,80000)], page 2 reads as unwritten (zeros). Azure Get Page Ranges returns disjoint ranges, so overlap needs a non-conforming or hostile server, which could serve wrong bytes anyway.
  Fix: Merge overlapping ranges after sorting in _load_page_ranges. Set store, audit and cache_path to None before the first fallible step, or give RemoteDisk class-level defaults.
- [x] **D-316** (partly; fixed, see CHANGELOG 2026-12-16): Confirmed: aws._call matches exception class names, so botocore modeled subclasses of ClientError (EBS AccessDeniedException, ValidationException, or ResourceNotFoundException past the deadline in wait_readable; STS ExpiredTokenException) are re-raised raw, not as AwsError.
  Fix: Check isinstance against botocore.exceptions.ClientError and BotoCoreError instead of class names. Send the tunnel's stderr to a file or DEVNULL after startup.

### Artifact parsers and cross-volume correlation

- [x] **D-407** (partly; fixed, see CHANGELOG 2026-12-16): biome._bytes takes any wire-type-2 payload that is printable UTF-8 as a string, before trying a nested decode. A string with \n, \r or \t fails isprintable and comes out as hex (or as a bogus submessage). That part holds. Misreading a real submessage as a string needs every byte to be printable, including the first tag byte.
  Fix: Allow \t\r\n in the text test (and other whitespace). Where a known stream's schema expects a submessage, try the nested decode first.
- [x] **D-408** (partly; fixed, see CHANGELOG 2026-12-16): linuxlogs._address does return IPv4 whenever bytes 4-15 are zero, so fe80:: gives 254.128.0.0. But this is the format's own ambiguity: glibc's ut_addr_v6 puts IPv4 in word 0 with the rest zero, and util-linux last uses the same test. Only an IPv6 address whose low 96 bits are all zero is affected, which is rare for a real host address.
  Fix: Optionally note the ambiguity, or treat known IPv6 prefixes (fe80::/10, 2000::/3 with a non-routable IPv4 reading) as IPv6. Low priority.
- [x] **D-410** (partly; fixed, see CHANGELOG 2026-12-16): stickynotes._carve skips any free-space RTF whose first 256 bytes match a live note's (live_rtf holds rtf[:256]). A deleted note whose header (font and colour tables) runs past 256 bytes before its text is dropped whenever a live note shares that header. Typical Sticky Notes headers are about 170-250 bytes, so the effect depends on the header.
  Fix: Deduplicate on the whole RTF body, or a hash of it, not the first 256 bytes. Optionally restart the scan at an inner '{\rtf' when the outer group never closes.
- [x] **D-416** (partly; fixed, see CHANGELOG 2026-12-16): srum.ole_date does raise struct.error for raw >= 2^63, but dissect.database.ese parses DateTime as int64 (util.py: c_ese.int64), so real reads never pass such a value. Any error there is also caught per row ('a row that cannot be read'). The second part holds: the 'for record in table.records()' iteration in srum.read is unguarded.
  Fix: Catch exceptions around the records() iteration per table, note it, and go on to the next table. Optionally use '<Q' with a sign fold in ole_date.
- [x] **D-422** (confirmed; fixed, see CHANGELOG 2026-12-16): macsys._ns accepts any float > 0, so inf reaches round(inf*1e6) and raises OverflowError. _policy (accountPolicyData) calls it unguarded, and winsys._macos's catch-all turns the whole find_accounts result into one error row. The catch-all's comment accepts one error finding for a crafted plist, but _ns already tries to return None for unusable values, so inf getting through is an oversight.
  Fix: Add math.isfinite(value) (and a sane upper bound) to _ns. Optionally catch errors per account in find_accounts so one record cannot blank the rest.
- [x] **D-425** (partly; fixed, see CHANGELOG 2026-12-16): Confirmed: run_google_drive keeps only paths that match GDRIVE_FILES. Files found through opts.path outside /Users/<u>/AppData/Local/Google/Drive/<acct>/ are dropped silently, with no note, despite the docstring 'or under each folder named'. Partly: in gdrive.database_rows.local_path, a non-str filename makes `'\\' in p` raise TypeError.
  Fix: Key folders by the file's parent folder when opts.path is given (or note the files skipped). Coerce local_entry filename to str in local_path.
- [x] **D-426** (partly; fixed, see CHANGELOG 2026-12-16): linuxpersist._setuid filters on `(attributes & 3072) != 0` with no fs_type check against cli.POSIX_MODE_FS. run_persistence takes the Linux path on any volume with /etc/passwd, /etc/fstab etc. and no mac root. On an NTFS volume set up that way (crafted, or a Linux tree at the root), compressed (0x800) and reparse (0x400) files are listed as setuid/setgid. That is false-positive noise, not lost evidence.
  Fix: Skip _setuid (or say so) when session fs_type is not in POSIX_MODE_FS. Optionally follow link chains in _systemd with the same hop cap macsched uses.
- [x] **D-428** (confirmed; fixed, see CHANGELOG 2026-12-16): linuxnet.parse_keyfile reads only 'ethernet.mac-address', 'wifi.mac-address' and 'wifi.ssid'. NetworkManager's keyfile reader also accepts the canonical section names [802-3-ethernet] and [802-11-wireless], which older NM versions wrote. For such files mac and ssid come out None.
  Fix: Map the section aliases 802-3-ethernet to ethernet, 802-11-wireless to wifi and 802-11-wireless-security to wifi-security when parsing.
- [x] **D-429** (confirmed; fixed, see CHANGELOG 2026-12-17): linuxsys._text returns None for any row whose kind is not 'file'. On Fedora, CentOS and Rocky, /etc/redhat-release is a symlink (to fedora-release etc.), so redhat_release is None. When /etc/os-release is a symlink, find_system substitutes a hardcoded /usr/lib/os-release and does not follow the link. os-release usually still gives name and version, so the impact is small.
  Fix: Resolve symlinks within the volume (normpath of the dirname plus the target, with a hop cap) before reading.
- [x] **D-430** (confirmed; fixed, see CHANGELOG 2026-12-17): macsched._resolve builds `path.rsplit('/',1)[0] + '/' + target` and passes it to reader.live, then index.lookup_all, which does exact path matching with no normalisation. A relative link such as ../../etc/cron.allow is not found, and the result wrongly says 'not on this volume'.
  Fix: Apply posixpath.normpath to the joined path, as linuxpersist._systemd already does.
- [x] **D-431** (confirmed; fixed, see CHANGELOG 2026-12-17): history.read_journals: for the live copy (Copy time None), `copy.time = max(r[2] for r in records if r[2] is not None)` raises ValueError when every USN record has a zero timestamp (filetime_ns(0) is None). This runs outside the try that surrounds read_usn. _windows also calls min(times)/max(times) on an empty list. check-times --history then crashes on a crafted or wiped journal.
  Fix: Use max(..., default=None) and guard _windows when times is empty.
- [x] **D-432** (partly; fixed, see CHANGELOG 2026-12-17): Confirmed: run_spotlight pass 2 (outside the per-store try) does `for d in v.get('kMDItemUsedDates') or []`. spotlight.items gives a scalar cocoa_ns int when the property lacks the 'many' flag, so a crafted store raises TypeError and aborts the run. kMDItemDownloadedDate is guarded with isinstance(list), but this field is not.
  Fix: Treat kMDItemUsedDates as `x if isinstance(x, list) else [x]`.
- [x] **D-433** (partly; fixed in parts, see CHANGELOG 2026-12-17): A grab-bag of claims. True: run_ds_store --under compares with case-sensitive startswith. packages: index.lookup returns a deleted dpkg status or rpmdb when no live one exists, and the code never checks row['deleted'], so a deleted status is reported as 'installed now'. The MAX_ROWS `return` skips summary and notes. apt_history silently skips lines over 64 KiB.
  Fix: Prefer live rows and note deleted ones in run_packages. Fill summary before an early return. Note lines over the cap. Add router_mac to macaddr.KEYS. Compare --under case-insensitively on case-insensitive volumes.
- [x] **D-434** (partly; fixed, see CHANGELOG 2026-12-17): cfb.Compound.read does decide mini or regular FAT by `min(item.size, limit) < cutoff`, not by item.size. That is wrong per MS-CFB. However, every caller (docmeta.cfb_streams with MAX_STREAM 1 MiB or MAX_WORD_STREAM 32 MiB, and stickynotes with 1 MiB) passes a limit far above the 4096 cutoff, so no current path can reach it. It is a latent API defect.
  Fix: Branch on item.size < self.cutoff and truncate to limit afterwards.
- [x] **D-435** (confirmed; fixed, see CHANGELOG 2026-12-17): ops.run_browser_history calls localised(), and through it _state_in_utc, only when some event has time_ns None and local_ns set. WebCache daily and weekly (MSHist) visits from browsers._webcache always carry time_ns (AccessedTime) and set only state_local_ns. A WebCacheV01.dat therefore never gets the '= ... in UTC, by the zone of record' annotation.
  Fix: Also call localised (or _state_in_utc) when any event has state_local_ns set.
- [x] **D-437** (confirmed; fixed, see CHANGELOG 2026-12-17): winsearch.read_sqlite: when the first record has WorkId NULL, `work_id != current` (None != None) is False, so row_out stays None. `row_out[name] = ...` then raises TypeError in both the try and the except branch, ending the read of the whole Windows.db. This needs a crafted DB.
  Fix: Use a sentinel for current (e.g. object()) or skip records whose WorkId is None, with a note.
- [x] **D-438** (confirmed; fixed, see CHANGELOG 2026-12-17): officetext.ppt_text: inside a master, any child container is pushed onto masters with its own end, min(len, at+8+size), and that end is not clamped to the parent's end. A child with an inflated size keeps masters[-1] at EOF, so every later slide's text goes into 'held' and is printed after MASTER_MARK as master text.
  Fix: Clamp a nested container's end to min(its end, masters[-1]).
- [x] **D-439** (partly; fixed, see CHANGELOG 2026-12-17): mp4meta._meta assumes a full box (+4) unless the first child is hdlr or keys. A QuickTime meta whose first child is ilst would be shifted 4 bytes. The QuickTime spec, though, requires hdlr first in meta, so only non-conformant writers are affected. Conformant QuickTime and MP4 files parse correctly.
  Fix: Decide by whether bytes 0-3 are zero (version and flags) or by whether bytes 4-8 name a known box type.
- [x] **D-441** (confirmed; fixed, see CHANGELOG 2026-12-17): webapps.find: when a web root resolves to '/', base + '/' is '//', and `substr(path,1,2) = '//'` matches no index path. The depth arithmetic would also be off. A DocumentRoot of / is unusual but valid configuration, and in that case its applications are not found.
  Fix: Use prefix = base.rstrip('/') + '/' (so '/' for root) when matching and computing depth.
- [x] **D-442** (confirmed; fixed, see CHANGELOG 2026-12-17): exif._gps: with seconds 59.9999, whole is 59 and f'{0.9999:.3f}' is '1.000', so [1:] gives '.000' and the result is 59.000. The time is about 1 s early instead of rolling over to the next minute. The same truncation happens whenever the fraction rounds to 1.000.
  Fix: Round the total seconds to milliseconds first, then split them into whole and fraction (carrying into minutes and hours, or leave at 59.999).
- [x] **D-445** (partly; fixed, see CHANGELOG 2026-12-17): Technically true but negligible. vssexclude.removed_from_snapshot calls get_volume for the base volume on each call. It runs only in except branches for a database that failed to read (search index, SRUM, mail stores), which means a handful of calls per run, not one per row of evidence. The check snapshot.Seq == today.Seq + 1 misses a wrap from 0xFFFF to 1, which needs a record freed 65,535 times.
  Fix: Optionally cache the base volume on the session and accept the wrap case (today == 0xFFFF and snapshot == 1).

### Storage stack, file systems, containers and archives

- [x] **D-503** (partly; fixed, see CHANGELOG 2026-12-17): fvefix.py:_iter_run_state: if sector < _eow_bitmap_lookup[0], bitmap_idx-1 == -1 selects the last bitmap and chunk goes negative, and bitmap_runs then indexes bitmap from its end. spc == 0 raises ZeroDivisionError. bitmap_runs trusts bitmap_size against len(bitmap) (IndexError).
  Fix: In fvefix, treat a sector before the first bitmap region, spc==0 or a bitmap shorter than bitmap_size as a damaged-volume error. Guard each patch() with a module lock.
- [x] **D-505** (partly; fixed, see CHANGELOG 2026-12-17): exfatcheck.py EOC=0xFFFFFFFF is correct: the exFAT spec defines only FFFFFFFF as end of chain, and F8-FE are invalid there, so the strict checker is right and the lenient reader (exfat.py END_OF_CHAIN=0xFFFFFFF8) is a deliberate split. fatdeleted.py:recover_name converts 0x05 to 0xE5 before short_checksum.
  Fix: Compute short_checksum over the stored 11 bytes (0x05 kept) and convert to 0xE5 only for display. No change to exFAT EOC.
- [x] **D-506** (partly; fixed, see CHANGELOG 2026-12-17): cramfs.py:checksum reads fh.read(self.size - self.base) with no check that size >= base. A crafted superblock with base=512 and size<512 gives read(-N), which reads to EOF (the whole underlying volume) before reporting 'wrong'. The f2fs/erofs part of the claim names no concrete defect.
  Fix: Return 'wrong (size smaller than the superblock offset)' when size <= base.
- [x] **D-507** (partly; fixed, see CHANGELOG 2026-12-17): apple.py ApfsFS walk: the firmlink lookup `next((x for x in xattrs if x.name == FIRMLINK), None)` sits outside the per-entry try. dissect's XAttr.name does a strict self.key.name.decode(), so a non-UTF-8 xattr name on any directory would raise out of entries(). I did not check the udif overlapping-chunk size or the lzfsepy._lmd short-read sub-claims. _lmd bounds output growth but trusts the decoders.
  Fix: Move the firmlink lookup inside the try, or compare raw key bytes instead of x.name.
- [x] **D-511** (confirmed; fixed, see CHANGELOG 2026-12-17): udf.py UdfFS.entries sets e.ref = i + 1 (sequential), and udfcheck.py takes used = max(e.ref) and compares it with the LVID next unique ID. That compares an entry count with a unique-ID counter, so the 'inconsistent' check almost never fires and means nothing. udfhistory.py:chunks returns at the first (None, n) sparse run, so a recovered version stops at its first unrecorded extent.
  Fix: Compare the files' real UDF unique IDs (_unique_id of each FE) with next_id. In chunks, yield zeros for sparse runs and continue.
- [x] **D-512** (partly; fixed, see CHANGELOG 2026-12-17): fatcheck.py: first = fat.table(0) is used for all chain checks even when FAT32 mirroring is off (ext_flags & 0x80) and the active FAT (bits 0-3) is another one. fatfix.py handles this for the reader, fatcheck does not, so chain findings come from a stale FAT. The FAT32 root is read whole with only the cluster limit, not MAX_DIRECTORY (directories under it are capped).
  Fix: Use the active FAT (ext_flags & 0x0F when bit 7 is set) as the reference table, and cap the FAT32 root at MAX_DIRECTORY.
- [x] **D-513** (partly; fixed, see CHANGELOG 2026-12-17): zfs/dmu.py:parse_dnode accepts indshift 1..6, and ObjectSet.block then computes per=(1<<indshift)//128=0, so per.bit_length()-1 = -1 and the shift raises ValueError (not DmuError) when nlevels>1. zpl.xattr passes size=None (an unread inode) to read(), so min(None, ...) raises TypeError.
  Fix: Reject 0 < indshift < 7 in parse_dnode with DmuError. Raise DmuError in xattr when size is None.
- [x] **D-515** (partly; fixed, see CHANGELOG 2026-12-17): mftfast.py:parse_mft uses `if record.base:` to classify extension records, so an extension of segment 0 ($MFT, base segment 0) becomes a stand-alone pending record and is never merged. This rarely matters, since $MFT's extensions hold data runs rather than names. Attribute length is only checked for >= 16, so non-resident/resident field reads at +16/+40 can read the next attribute's bytes.
  Fix: Classify an extension by a non-zero base reference (segment or sequence). Check length against each header's minimum (24 resident, 64 non-resident) before reading fields.
- [x] **D-516** (partly; extdeleted, btrfs, lzbitmapfix, lzx, extendcheck and reiserfs fixed, qnxfs/apfsfix/xpress/wof need no change; see CHANGELOG 2026-12-17): Spot-checked. apfsfix.py: read_length // align cannot truncate, because APFS extents are whole blocks and the reads are aligned (disputed). xpress.py:u16 returning 0 past EOF is required lookahead for valid streams, and output length is fixed by size (largely by design). wof.py's 'raw if len==expected' follows the WOF convention for uncompressed chunks.
  Fix: Review the unverified qnxfs/extdeleted items individually. No change for apfsfix/xpress/wof.
- [x] **D-519** (partly; fixed, see CHANGELOG 2026-12-17): parts.py:boundaries_of returns (start - offset) for a SubFile window over a ConcatDisk, so the parts before the window are negative. For ZipFS this shifts disk_starts (zip64 locator z64 += disk_starts[n]), and CabFS opens _Cabinet at negative bases (EINVAL).
  Fix: Have boundaries_of drop parts that end at or before the window and clip the first one to 0 (or return None when the window does not start at a part boundary).
- [x] **D-520** (partly; the size and log parts fixed, the parent leak measured as none, vmdk already in its try; see CHANGELOG 2026-12-17): vhdx.py: _metadata accepts size 0. blocks=0 then gives entries=-1 and length=-8, the BAT check passes, and overlay.read_at(bat_offset,-8) calls fh.read(-8), which reads to EOF (the whole file, or a remote blob) and then fails the array build. _replay_log with log_guid set and log_length 0: _entry returns None and `tail = (tail+4096) % size` raises ZeroDivisionError.
  Fix: Reject size==0 (or skip the BAT) and log_length==0 with VhdxError. Close the parent before raising mismatch errors, and move the vmdk check inside the try.
- [x] **D-521** (partly; fixed, see CHANGELOG 2026-12-17): udif.py:adc_decompress indexes data[i+1]/data[i+2] unguarded, raising IndexError rather than UdifError on a truncated ADC chunk. _lzfse_raw_size checks only pos+8 before reading bvxn/bvx1/bvx2 fields at up to pos+32 (struct.error). The native lzfse.decompress is unwrapped.
  Fix: Bounds-check ADC and LZFSE header reads and wrap native lzfse errors as UdifError. Split the ?query off the AD1 source before naming segments and pass the full source to sibling.
- [x] **D-522** (partly; fixed, see CHANGELOG 2026-12-17): lvmvg.py:LvmDisk and mdraid.py:MdDisk store _kept member disks but define no close(), unlike ldm.LdmDisk.close, which closes _kept. So member handles stay open until GC (Windows file locks). mdraid._raid10_read indexes self.disk_map[dev] with no handling for a missing member (KeyError on degraded arrays).
  Fix: Add close() to LvmDisk/MdDisk that closes _kept as LdmDisk does. Raise MdError for a missing RAID10 member.
- [x] **D-523** (partly; fixed, see CHANGELOG 2026-12-17): archive/cab.py:_cstring returns end+1 == 0 when no NUL is found, so the folder table is then parsed from offset 0 (garbage folders on a crafted header). _Bits.ensure feeding zeros past the data is documented as deliberate (feed(): zeros stand in for bytes not yet given). Decoding is bounded by `unpacked` and every LZX symbol emits at least one byte, so the infinite-loop claim does not hold.
  Fix: Raise ArchiveError in _cstring when no NUL is found.
- [x] **D-525** (partly; fixed, see CHANGELOG 2026-12-17): archive/stream.py:IndexedGzip.read sets _size = self.pos after a short read even when pos was seeked past the true end, so a seek past EOF then a read records a size that is too large (unless indexed_gzip raises on that seek, which I did not test). archive/check.py tests `fs.password and ...`, so an empty-string password leaves encrypted members 'unchecked'.
  Fix: Set _size only when the read started at or before the known data end (or from the decoder's reported length). Use `fs.password is not None`.

### Architecture, performance, leaks and test blind spots

- [x] **D-601** (partly; fixed, see CHANGELOG 2026-12-17): index.py SCHEMA indexes only parent_path, path and path NOCASE. Index.lookup_ref (@N paths) does a full table scan on every call. owner.py:build fetchall()s every file/dir row of the index into memory and has no try/finally around db.close() (on an exception the .partial file stays open, which locks it on Windows). CREATE TABLE sorted + DROP is a transient copy, not a lasting doubling.
  Fix: Add CREATE INDEX entries_ref ON entries(ref) (with a schema bump). Iterate the owner query cursor instead of fetchall, and close db in finally.
- [x] **D-604** (partly; the AWS part done in be5b88e5, 2026-12-18, the owner's choice; ticked 2026-12-20; az and gcloud fixed 2026-12-18, see CHANGELOG; the AWS part, listing snapshots shared with the account (RestorableByUserIds=['self']), is an owner choice of scope): azure.py:az runs subprocess.run with no timeout and stdin inherited, so an az waiting on a prompt or a network can hang the call indefinitely. aws.py snapshots uses OwnerIds=['self'], which hides snapshots shared with the account. Without an owner filter, describe_snapshots returns every public snapshot, so a filter is needed, and this is a scope choice (adding RestorableByUserIds=['self'] would show shared ones).
  Fix: Pass stdin=DEVNULL and a generous timeout to az. Optionally list shared snapshots via RestorableByUserIds, and take the storage suffix from `az cloud show`.
- [x] **D-606** (partly; fixed, see CHANGELOG 2026-12-18): volcheck.py:check_boot: with total sectors 0 (or bytes/sector 0) on a crafted NTFS boot sector, the 'volume's last sector' candidate is offset 0, which compares the boot sector to itself and reports 'match'. diskcheck.py:survey seeks size-512 with no size>=512 check (negative seek on a tiny disk).
  Fix: Skip the candidate when total*sector == 0. Guard the size<512 case in survey. Convert missing or invalid byte_run attributes to CarveError.

### Command line, ops.py and cross-platform

- [x] **D-701** (confirmed; fixed, see CHANGELOG 2026-12-18): cli.py:cmd_doctor returns 1 when doctor.failed(findings) (its docstring says 'exit 1 when a required library is missing'), but cli.py:main calls args.func(args) and then sets status = 0, ignoring the return value. main() itself returns None, so the console script exits 0. The examination record also logs status 0.
  Fix: In main, use the handler's return value: rc = args.func(args); status = rc or 0; and sys.exit(rc) when rc is a nonzero int.
- [x] **D-702** (partly; fixed, see CHANGELOG 2026-12-18): cli.py:cmd_collect calls _seal_begin(args) before the args.list and args.dry_run branches. _seal_begin does nothing unless --seal (or --timestamp) is given, so the passphrase prompt and the TSA check happen only when the examiner adds --seal to --list or --dry-run. The claim reads as if every dry run prompts; it does not.
  Fix: Move passphrase = _seal_begin(args) below the --list return and the --dry-run branch.
- [x] **D-704** (partly; both parts fixed 2026-12-18, see CHANGELOG): cli.py:take_left_over_positionals gives a leftover value to any nargs='?' positional whose value equals its default. So an explicit '/' that matches the default is silently replaced. _listing_to_file opens -o OUTPUT for writing (truncating it) before the command runs, so a failing command leaves the file empty. The missing winpath.io_path is the same in _emit, so it is a general -o limit, not specific to listings.
  Fix: Track which positionals argparse actually consumed (for example, a sentinel default) instead of comparing against the default value. Write -o through a temp file that replaces OUTPUT only on success.
- [x] **D-705** (partly; fixed 2026-12-20: removed in finalize): hatch_build.py:CustomBuildHook.initialize writes _build.json into tempfile.mkdtemp() and never removes it. This leaves one tiny temp folder per wheel build and is cosmetic. The Windows ARM64 lack of lzfse/awscrt/indexed_gzip is deliberate and documented in pyproject.toml ('Windows on Arm ... have no wheel for it ... docs/platforms.md'), with Python fallbacks such as lzfsepy, so that part is disputed.
  Fix: Clean up the temp folder in the hook's finalize(), or write the record under the build directory.
- [x] **D-706** (confirmed; fixed, see CHANGELOG 2026-12-18): cli.py:_export rebinds the outer loop's n in `for n, reason in enumerate(renamed, 1)`. When a file was renamed, the later log line `[{n}/{len(targets)}]` prints the rename count instead of the file's index. Only the progress line is affected: the outer for reassigns n on its next iteration, and the manifest is unaffected.
  Fix: Rename the inner loop variable (for example, i).
- [x] **D-709** (partly; fixed, see CHANGELOG 2026-12-18): cli.py:cmd_cp calls session.entry_and_stream(path) a second time for each named path to build `named`, so notes from Session.entry ('N entries share this path', carved-entry notes) are logged twice. The None id of carved entries in `named` is harmless: index rows from walk() have real ids, so only the named carved entry is kept, which is the intent.
  Fix: Collect the ids in the first loop instead of resolving each path again.
- [x] **D-710** (partly; fixed, see CHANGELOG 2026-12-18): cli.py:cmd_info computes 100 * used / disk.size whenever disk.allocated is not None, so a 0-byte sparse or page-blob disk raises ZeroDivisionError. main reports it as 'error: ZeroDivisionError' and exits 2. The VSS part is overstated: disk.shadow_copies wraps vss.VSS(fh).catalog.stores in `except Exception: return []`, so crafted VSS data does not escape, and get_volume errors for volumes already listed are unlikely.
  Fix: Guard the percentage with disk.size > 0.
- [x] **D-713** (confirmed; fixed, see CHANGELOG 2026-12-18): ops.py:run_fat_orphans builds `known` from bytes 20-21 (DIR_FstClusHI) << 16 / bytes 26-27 on every FAT type. On FAT12/16, bytes 20-21 are reserved (the OS/2 EA index), so a nonzero value gives a wrong cluster for a live directory, and an orphan whose parent is that directory is shown as 'cluster N (no directory found there)'.
  Fix: Use the high word only when fs.fat.bits_per_entry >= 28, in ops and in fatdeleted.
- [x] **D-715** (confirmed; fixed, see CHANGELOG 2026-12-18): ops.py:run_xfs_log refuses --log-volume when other.offset == volume.offset. disk.py gives offset None to non-contiguous LVM LVs (_lvm_volumes), MD members (':md'), LDM volumes and shadow copies. So an XFS volume on such a device, with its external log on another such device, gets the false error 'that is this volume'.
  Fix: Compare labels (other.label == volume.label), or compare offsets only when both are not None.
- [x] **D-716** (partly; fixed, see CHANGELOG 2026-12-18): ops.py:_selected_files matches `--under Users` against path = 'Users' / LIKE 'Users/%'. Stored paths start with '/', so 0 files are selected, but the log says 'searching 0 file(s)', so this is not silent. The case mismatch between = and ASCII-case-insensitive LIKE over-includes on case-sensitive volumes and does not lose files.
  Fix: Normalize --under to a leading '/' and match by the volume's case rule; use `is None` checks for the limits; increment 'searched' only after a file is read through.
- [x] **D-719** (partly; fixed 2026-12-20: the root by the volume's case rule, given back as stored): ops.py:_diff_root looks up the given root with an exact `path = ?`, so on NTFS, FAT or APFS a wrong-case --root-a /users fails with 'not a folder' (a loud refusal, no wrong output). The rest of run_diff keys rows by case when both sides are case-insensitive (key_of, find_filter).
  Fix: In _diff_root, look up the root case-insensitively when session.case_insensitive, and return the stored spelling.
- [x] **D-720** (partly; fixed, see CHANGELOG 2026-12-18): ops.py:_diff_into_images passes opts (older_first included) to a nested run_diff. If the inner images' own times order them the other way (an EnCase header inside, or 'likely' inference from contents), the nested call swaps its sides and reports added/removed by the inner time order.
  Fix: Set older_first=False in the nested namespace so inner diffs follow the outer side order, or carry the nested swap into the row detail and the volume labels.
- [x] **D-722** (confirmed; fixed, see CHANGELOG 2026-12-18): ops.py:run_check_disk appends the mirror-differs and parity-mismatch rows, which are ranges inside the space's volumes (its own comment says so: `inside = rows[len(report['regions']):]`), to rows. It then sets summary 'written outside partitions' = sum of every row's length except 'written, all zeros', so those in-volume ranges are counted as written outside partitions.
  Fix: Sum only report['regions'] (the rows before the mirror and parity rows) for 'written outside partitions'.

### GUI server and frontend

- [x] **D-801** (partly; fixed 2026-12-20: cleared under the lock, its own id only; a missing id as finished): server.py:App.start_index calls jobs.start() and only then sets state.index_job = job.id, while work()'s finally sets index_job = None. If the worker ends before that assignment (for example an immediate no_filesystem error), index_job keeps pointing at a finished job.
  Fix: Set state.index_job before the thread starts: create the job, assign it under self.lock, then start it. In start_index, treat a missing job id like a finished one (catch ApiError). Remove the unused StoredResult.lock.
- [x] **D-802** (partly; fixed 2026-12-20: the NUL path's 400, HEAD's 503 body, the shell's cache header, and a ref past 2^63-1 not found): Confirmed: Handler._static runs outside _dispatch's try. (STATIC/'\x00').resolve() raises ValueError 'embedded null character', so GET /%00 drops the connection with a socketserver traceback; the server survives. _static's 503 branch writes its body even on HEAD. The single-page-app fallback computes Cache-Control from the requested path, so a missing /assets/x.js gets index.html marked 'immutable, max-age=31536000'.
  Fix: Wrap _static in a try that returns 400 for ValueError. Skip the body on HEAD in the 503 branch. Set the immutable header only when the asset file itself was served. Range-check @N against 2^63-1 and answer 404.
- [x] **D-803** (confirmed; fixed 2026-12-20: sizes summed and compared as exact integers, exactSize): server.py:_js_exact sends any int beyond ±(2^53-1) as a string, but api.ts types Entry.size as number. FolderView.tsx's selection total `s + (e.size ?? 0)` then concatenates strings. PropertiesPane.tsx's `entry.valid_data_length < entry.size` then compares strings lexically. This needs a size above 9 PiB, which only crafted metadata gives (NTFS and ext can record one).
  Fix: Type these fields as number / string, and use BigInt (or a helper) for sums and comparisons of sizes.
- [x] **D-805** (confirmed; fixed, see CHANGELOG 2026-12-18): server.py:App.find calls cli.mode_filter(query['mode'], state.volume.fs_type). VolumeState.volume is None until open_volume() runs, and DiskState.invalidate sets it back to None. App.volume does not open it. _zone_of returns without opening it when a session or examiner zone exists. So find?mode=... on an indexed volume whose parser is not open raises AttributeError, answered as a 500.
  Fix: Use index.meta()['fs_type'] (under index_lock), or open the volume under fs_locked before calling mode_filter.
- [x] **D-806** (partly; fixed 2026-12-20: a 400): analysis.py:Analyses._options for unified-log calls cli._when(opts[key]) without catching SystemExit; the ext-deleted branch does catch it. Handler._dispatch catches Exception only, so the SystemExit leaves the handler thread. socketserver then closes the socket and BoundedServer's finally still decrements _open. The client gets a dropped connection instead of a 400.
  Fix: Wrap the call in try/except SystemExit and raise ApiError 400, as the ext-deleted branch does.
- [x] **D-810** (confirmed; fixed, see CHANGELOG 2026-12-18): settings.py:save and _write_recent each unlink a fixed '.json.new', open it with O_EXCL, then os.replace it, all without a lock. Two concurrent POSTs can collide: one gets FileExistsError, or os.replace raises FileNotFoundError after the other thread unlinked its temp. Neither is a ValueError, so the result is a 500. Both also do load-modify-write, so one change can be lost.
  Fix: Take a module-level threading.Lock around load+write, or use a unique temp name (mkstemp) per write.
- [x] **D-811** (confirmed; fixed, see CHANGELOG 2026-12-18): The ('POST','azure','opened',name,'renew') route calls cli.azure_renew but never app.library.forget(name). The open DiskState keeps reading with the old, possibly expired SAS until the user refreshes the disk; the RenewDialog's onDone only reloads the opened list. The azure, aws and gcp close routes call library.forget(name) but leave transient 'inner:' images opened from that disk.
  Fix: Call app.library.forget(name) after a successful renew, and close transient inner images based on the name in each cloud close route, as remove_disk does.
- [x] **D-812** (partly; fixed 2026-12-20: a held file kept for close, forget goes on): The DELETE /api/jobs handler calls clear_finished and then analyses.forget, so StoredResult.delete runs path.unlink(missing_ok=True), which suppresses only FileNotFoundError. On Windows, if a results page is being read at that moment (StoredResult.rows holds the file open), unlink raises PermissionError (WinError 32).
  Fix: In StoredResult.delete, catch OSError per file (log it and retry at close), so one locked file neither aborts forget nor returns a 500.
- [x] **D-813** (confirmed; fixed, see CHANGELOG 2026-12-18): App.bookmark and export.py:collect_targets resolve through resolve_entry only. App.downloadable, App.entry and the route at server.py:964 fall back to state.carved_entry when the index has no row, and the CLI's cli.ref_entry falls back to carved_fat_entry and carved_ext_entry.
  Fix: After resolve_entry returns None, call state.carved_entry(path, ref) in bookmark and collect_targets, with index_lock released as carved_entry requires.
- [x] **D-814** (confirmed; fixed, see CHANGELOG 2026-12-18): Handler._download keeps `with fs_locked(state):` open around self._stream(...), so the volume's RLock is held while every chunk is written to the client. A slow or stalled download client (REQUEST_SECONDS = 600) blocks every other request that needs that volume's parser lock (entry, registry, zone, downloads) for that long.
  Fix: Take fs_lock per chunk (read under the lock, write outside it), as the raw route does ('raw-lock-per-chunk').
- [x] **D-815** (confirmed; fixed, see CHANGELOG 2026-12-18): App.new_folder returns self.folders({'path': str(parent)}) with no 'hidden', and CaseManage.tsx's FolderPicker calls setList(made) while its 'Show hidden folders' box stays checked. Dot-folders vanish from the list until the user navigates again. Cosmetic only.
  Fix: Accept 'hidden' in the new_folder body and pass it through, or have the picker reload with its hidden flag.
- [x] **D-816** (confirmed; fixed, see CHANGELOG 2026-12-18): state.py:Library.refresh compares cli.resolve_source(name) with state.source. For a transient or inner disk the name is not in the saved sources, so resolve_source raises SystemExit, source becomes None, the two differ, and refresh calls forget(name) every time (unless busy). Each GET /api/disks/NAME?refresh=1 therefore closes and reopens the transient disk.
  Fix: Resolve through self._source(name) (which consults transient) in refresh, catching ApiError.
- [x] **D-817** (partly; 2026-12-20: said in the CLI and GUI that at:OFFSET unlocks BitLocker and LUKS only; the CLI has the same limit, so APFS and ZFS at an offset are queued below as a feature): App.unlock takes `info` from the partition layout, which has no entry for an at:OFFSET label. So {'passphrase'} for APFS or ZFS, and {'keyfile_base64'} for ZFS, skip the archive branches and reach DiskState.unlock_volume, which raises 409 not_encrypted for anything that is not BitLocker or LUKS. The MCP server documents 'passphrase' as the APFS method, so its unlock of an at:OFFSET APFS volume fails.
  Fix: When info is None and the label is at:..., detect the encryption from the volume itself (or try unlock_archive) before falling through to the BitLocker/LUKS path.
- [x] **D-818** (confirmed; fixed 2026-12-20: open accounts and containers load when browsing turns on; grouping saved disks per blob not done, a presentation change): ExplorerTree.tsx's onOpenChange loads containers and blobs only when a node is opened while `browsing` is true, and the effect that runs when browsing turns on loads only 'S' (subscription) nodes. An account or container node already open with browseAll off keeps containers or blobs undefined when browsing turns on, and loadState shows 'Loading…' forever.
  Fix: In the browsing effect, also load open AC and CT nodes whose data is undefined. Group saved disks per blob as a list and render each one.
- [x] **D-819** (confirmed; fixed 2026-12-20: leftovers and listedRegion cleared at each load, the disk list reloaded after a cleanup): GcpPanel's loadResources clears resources but not leftovers, so after a failed listing the previous project's leftover disks stay on screen beside the new project. AwsPanel's load keeps the stale listedRegion on error. The gcpCleanup click calls loadOpened and loadResources but not the app's loadDisks, although cli.gcp_cleanup calls _forget_gcp, which removes saved sources.
  Fix: Clear leftovers and listedRegion at the start of each load or on error, and trigger the app's loadDisks after cleanup.
- [x] **D-820** (partly; fixed 2026-12-20: removeDisk's active tab, Alt+Arrow's preventDefault, a cancelled job's partial results offered): Confirmed: App.tsx's removeDisk filters tabs but never resets activeId, which can then point at a removed tab, unlike closeTab. The Alt+Arrow handler does not call preventDefault, so in browsers where Alt+Left means Back it can also navigate away from the single-page app. ActivitiesPane and ResultsView offer results only for status 'done';
  Fix: Reset activeId in removeDisk as closeTab does, and call e.preventDefault() in the Alt+Arrow handler. Allow 'Open results' for cancelled jobs that have partial_rows.
- [x] **D-821** (partly; fixed 2026-12-20: FolderView reloads on App's reloadKey; fsType in FileGrid's memo): FolderView reloads after an index job only when its error was not_indexed. App's reloadKey goes only to ExplorerTree, so after a rebuild, or an unlock of a volume whose listing failed with 423 'locked', the open folder view stays stale until the user navigates.
  Fix: Pass reloadKey (or the unlock event) to FolderView to trigger load(), and add fsType to FileGrid's memo dependencies.
- [x] **D-822** (confirmed; fixed, see CHANGELOG 2026-12-18): PropertiesPane.tsx's EntryProperties calls api.entry only for kind 'file' or 'dir'. The ls listing's entry_json includes `times` but no `zone` key; only App.entry adds result['zone']. For a symlink, device or other entry, the Zone row therefore shows 'None set or found' even when a zone of record is set and the times were converted with it. That misstates the timestamp basis for those entries.
  Fix: Fetch api.entry for every kind (details stay optional), or include the zone in ls responses.
- [x] **D-823** (partly; fixed 2026-12-21: ImageUnlock offers a key file, sent as keyfile_base64): Confirmed: DiskOverview's ImageUnlock offers only a password, although App.unlock_image accepts keyfile_base64 (the certificate key of an AFF4 or AD1). Such images cannot be opened from the GUI. CaseManage's FolderPicker shows only a warning when the first listing fails (`error && !list`), with no Up or Home button, which is a dead end. saveReport calls URL.revokeObjectURL right after link.click().
  Fix: Add a key-file input to ImageUnlock for AFF4 and AD1. Render the picker's navigation bar even when the first load fails. Defer revokeObjectURL (setTimeout).
- [x] **D-824** (partly; fixed 2026-12-21: the 22 reset; a source guard test holds every setter to the reset): Confirmed: the AnalysisDialogs reset effect (deps [request, home]) leaves exactly 22 setters unreset (AllRegions, CarveFree, DiffQuiet, DiskOffset, ExtractDeleted, FreeCase, FreeHex, FreeLimit, FreeTexts, Integrity, JournalVolume, MaxSizeGiB, Offsets, OldPages, RamSlack, SlackToo, SqliteStates, SqliteTables, SrumTables, UnownedToo, YaraFile, YaraRules).
  Fix: Reset the 22 fields in the request effect, or remount the dialog per request with a key.

### CSV, Excel, encoding and display

- [x] **D-1001** (partly; fixed 2026-12-20, the owner's choice: the GUI's Download button asks for a BOM, API and MCP downloads stay plain): cdexp/cli.py:_emit writes utf-8-sig for -o CSV only. Its docstring, commit 73eaecd5 and docs/user-guide/cli.md record this as the owner's choice. Stdout and pipes get no BOM on purpose. The export manifest (files.open_manifest) also stays BOM-less on purpose, because seal, casereport and reproduce read it. Those readers fail only if a BOM is added, and nothing adds one, so that part is hypothetical.
  Fix: Prefix '﻿' to CSV result downloads in gui/server.py:_result_download, as _emit does for -o, or document that GUI CSVs carry no BOM. Leave the manifest as it is.

### Left with the lows from the mediums

- [x] **D-501** (4Kn; fixed 2026-12-20: GPT header found at 4096, blocks counted in 4096-byte sectors): parttable.py's display table assumes 512-byte sectors, so a 4Kn GPT disk is not shown as GPT there (display only).
- [x] **D-510** (fixed 2026-12-20: bounded by the checksummed clusters): minstore._checkpoint_checksum compares self_offset+ref_size with len(page), not len(body): False where None is meant.
- [x] **D-526** (fixed 2026-12-20: an empty range holds nothing; kept, as tests use it): sparse.holds_data says an empty [start, end) holds data when a range covers start. It has no caller outside its own test: fix it when one is added, or remove it.
- [x] **D-807** (fixed 2026-12-20: read and changed under the app's lock): the GUI's storage_keys is iterated in _json while it may change: a rare RuntimeError.

## From the engineering review of 2027-01-02

All done on 2027-01-02: a header or a name of an attachment that is read as Windows-1252 by a guess says so, and `filename*` keeps the set that it names where a
raw byte stands in it; the note for a `From` header with two authors, the page's own filters for `ß` and `σ`, and a note in `ai-settings` for bytes that
are not UTF-8.

Done too, from its second review of that day: the values of a session's JSON are counted before it is parsed (`bounded.too_many_values`), an empty setting of a
locale takes back the one before it, and the words that mark rows (`ansi.Page`) have a limit in letters. Left:
- The same count is in `aisettings.py` and `containers.py`, and Firefox's `downloads/metaData` has a limit: done 2027-01-02.
- RTF whose `\ansicpg` is not a known code page is read as Windows-1252, and the row says that this is a guess: done 2027-01-02. (One without it is read so by the format's own rule.)

## A saved name given to another image

Done 2027-01-02: the server of the GUI compares what a name stands for with what it has open (`standsfor.py`). Left:

- Saved keys and known-bad marks are tied to the address without its query (`cli._key_binding`). So a blob's two
  snapshots (`?snapshot=`) are one disk for them, and a source made of other saved disks does not change with these.
  Use `standsfor.of`, and keep the files that were saved before readable.
- The time zone and the character set that the examiner set for a name stay when the name is given to another image.
- In the window, a tab that was open on the earlier image keeps its paths after a refresh, and then reads the new one.

## From the engineering review of 2027-01-01

Fixed the same day: typed text in `linuxaudit`, an address held in memory only in `check-disk`, `cache --clear` on a folder in use again, on one with
only a new empty folder in it, and on one that could not be removed whole (it was called deleted).

- [ ] Registry logs (`registry._moves`): followed entries that put one key back are still applied when they also add a deleted key that is newer than the
  key it is in. It needs a clock that was set back in between, or a hive made for it. The warning that newer entries exist is given.
- [ ] Registry notes: "entry 13, which do not follow"; two notes that say nearly the same of one hive; and "older than the hive" is said of all entries, where
  only the last run of them was compared. Tell the MCP server's session before these words change.
- [ ] `ai-settings`: values of an unexpected kind that no note names yet: a list of objects under a command or its arguments, an object in `trustedFolders`, `mcpServers` that is no
  object; and the count of permission answers is of the inner loop only.
- [ ] Known-bad marks that another process writes during an export are seen at the next request only.
- [ ] An address that is held in memory only (`blob.never_written`) is known again by its host, port and path. The same address written in another way (`:0443`,
  a dot at the host's end, `%6d` for `m`, `x/../`) is not known again, so its host and path are recorded. Nothing in cdexp is known to write it so.

## Wrong and silent answers, first after 0.1.2 (2027-01-01)

From the reviews of other tools and the MCP server. Each is run on a made-up file before it is changed.

- [x] (2027-01-01) `evtx`: a record whose time cannot be read is left out under `--after` and `--before`, and nothing counts it (`records.py`): a count in
  the summary, `left_out_no_time`, where it is above 0. The other analyses with these options too: `browser-history`, `text-logs`, `journal`
  (`unified-log` and `ext-deleted` said it already; `linuxaudit` and `systemd-journal` have a time in every row).
- [x] (2027-01-01) `evtx`: the fields of a `ComplexData` element are given under its own name and not the one in its `Name` attribute.
- [x] (2027-01-01) `evtx`: logon type 0 and some failure codes have no meaning beside them; a record's header time that is not its `TimeCreated` gets
  no note. Not known here: which time the header of a forwarded event has (no such log to hand).
- [x] (2027-01-01) ext4: a file that is encrypted (fscrypt, Android) is exported and hashed as it lies on the disk, with no word of it. It is said
  now, on F2FS for each file too, and ext4's names are the ones Linux shows without the key (141 of 141, against Linux 6.8).
- [ ] fscrypt, what is left: `ext-deleted` and the journal's folder copies give the encrypted names as raw bytes; (done 2027-01-01: the viewer, a download's
  header, `cat`, and the hashes of a hash set and a bookmark say it of fscrypt and EFS); an export ends at the file's size, and the last block's encrypted
  bytes past it are needed to decrypt the end.
- [x] (2027-01-01) `browser-history` says "none found" of Chrome and Samsung Internet on Android, `tcc` of an iOS volume; `biome` passes by the
  streams of other devices (`remote`) and does not count them. Tested with made-up files at the real places: no phone image is to hand here.
- [x] (2027-01-01) What is said of a system in a folder (a collection's zip) by the commands beside `persistence`.

From the engineering review of the commits of January 1. The first two were run here on made-up data; the others are as reported, not yet run:

- [x] `evtx`: a record past the end of a chunk's records is said to follow on from them by its number alone, also where other bytes lie between. It
  can then be an earlier use's. The place has to be right too (`chunk_records`, `follows`). 0.1.1 passes such a record by with no word.
- [x] `crypto-inventory`: a planted `/etc/passwd` that spells a Windows home in another case (`/users/alice`) gives that account's SSH key a second
  row, with the wrong user. 0.1.1 gives no row, or the wrong user alone.
- [x] (2027-01-01) `launched`: `..` in an install folder or a program's path is not resolved before it is compared with the account's own folders; a folder two levels
  below `AppData\Local` that programs share is taken as a program's own.
- [x] (2027-01-01) `persistence`: a file named `config`, or a folder named `passwd`, is taken for a sign of a system in a folder; nothing is said of a Windows or Linux
  system in a folder of a Mac's volume.
- [x] (2027-01-01) `tasks`: deleted `.job` files are counted with no word that they are deleted. `cache --format json` lists no leftovers unless it clears.
- [x] (2027-01-01) `linuxaudit`: `node=` takes control characters, and the names after 0x1D are not checked for typed text (`DATA=`) in records of other types (both run
  here, on made-up lines); decoded control characters in `comm` reach the API. `vssfix.read_block` with a first place past 2^63.
- [x] (2027-01-01) Small: a junction in `cachefolders`, `$` for `\Z` in `pshistory`, records of the same 100 ns in `Left.newer`, `+00:00` in forwarded times.

## Guide pages: export with cdexp, then use another tool (the owner's request, 2027-01-01)

Two pages in docs/user-guide. Both tools are separate programs that the examiner installs: cdexp contains no part of them and starts neither.
Every command on a page is run first, with cdexp and with the tool, and the page names the versions.

- [ ] **Windows event logs with Hayabusa** (Yamato Security; RPL-1.5): collect the logs with the `windows` target, then judge them with Hayabusa's
  Sigma rules. The page says what each tool gives: Hayabusa does not read a disk image, and cdexp has no detection rules. It says also that
  the records that only cdexp recovers are not in the `.evtx` files that it exports, so Hayabusa does not see them.
  Test: logs with known events, exported from an image, give the same hits as the original files.
- [ ] **Phones with ALEAPP (Android) and iLEAPP (iOS)** (MIT): export the files, then run the tool on the folder. What the page needs first:
  - collection targets `android` and `ios`, chosen by what is on the volume. Today `collect` takes the macOS set for an iPhone and the Linux set for
    an Android ext4 volume, and the result looks complete;
  - the warning for encrypted ext4 files (above), as such files are of no use to the tool;
  - words on what an export must keep (the folders, and the `-wal` and `-shm` files), on names that Windows does not allow, on iTunes
    backups, which iLEAPP reads and cdexp does not resolve, and on running the tool in a virtual machine with no network.
  Test: the tool's results from an export are the same as from the original archive, for a public Android and a public iOS image.

A new page needs its row in docs/README.md, its place in tools/docs_site.py, and a credit in CREDITS.md. Tell the Docs session.

## Windows: one account, the whole machine, and older installations (audit, 2027-01-01)

The owner: an app can be installed for all users or for one, and coverage of both is "a broader pattern we need to fix for Windows
coverage in general". The audit looked at each analysis for the places of one account, the machine, 32-bit programs, SYSTEM and the
service accounts, Windows XP, and Windows.old. Its four untrue answers are fixed (`persistence`, `tasks`, `ps-history`,
`crypto-inventory`), and `system` and `launched` list the programs of one account. Left, after 0.1.2; the owner chooses the order:

- [ ] One table of places (`cdexp/winplaces.py`): per account, machine, 32-bit, XP, Store apps. The analyses and the collection sets
  take their places from it. A test plants a marked file in each place, and another looks for places written out elsewhere.
- [x] (2027-01-01) `collect`, set `windows`: XP's user hives, `.Evt` and RECYCLER, Windows.old, SYSTEM's PowerShell history and the SSH keys are
  not taken, and it does not say which of its patterns matched nothing. Browsers: the packaged Firefox, Chrome Beta, Brave, Opera,
  Vivaldi, and the `-wal` files. Also the Remote Desktop client's cache and `Default.rdp`.
- [x] (2027-01-01: said, and not read) `shellbags`, `explorer`, `jumplists`, `sticky-notes` and `google-drive` read profiles at the root only:
  not Windows.old's, nor those elsewhere, and do not say so.
- [x] (2027-01-01: said, and not read) `evtx`, `prefetch`, `srum` and `search-index` read one Windows folder, while the hives of an older
  installation are read: say what was left out, or read it.
- [x] (2027-01-01) The same for `clock-changes`, and for the rows of `execution` and `launched`.
- [x] (2027-01-01: read, and a Desktop moved to any other place is named as not read) `lnk` and the Desktop that OneDrive moved (`OneDrive/Desktop`).
- [x] (2027-01-01) Windows Search's index of each account (`SID.edb`, `SID.db`).
- [x] (2027-01-01) SYSTEM's own hive (`System32/config/DEFAULT`) in `system`, `usb`, `execution` and the certificate stores; the policy stores of
  an account and the stores of a service.
- [x] (2027-01-01: read, by the folders of a Chromium profile; one at any other place is named) `browser-history`: Chromium databases of makers that are not known are passed by without a word.
- [x] (2027-01-01: those, a service's, and a Remote Desktop session's numbered folder) The journal rule `script-in-temp`: `Windows/SystemTemp`, SYSTEM's own Temp, XP's.
- [x] (2027-01-01: said) `launched` and `execution` add the runs of two installations together, with no word of which.
- [x] (2027-01-01: `persistence`, `cdexp/winpersist.py`) What starts by itself on Windows, for one account and for all: Run keys, services and
  drivers, Startup folders, Winlogon, Image File Execution Options, AppInit, Active Setup, LSA packages, PowerShell profiles and more.
- [x] (2027-01-01: `persistence`, `cdexp/wmirepo.py`) WMI event subscriptions, deleted ones too. Left: the namespace of each (`INDEX.BTR`), and
  the properties of a consumer that is not one of Windows' five classes (from its class definition).
- [x] (2027-01-01: `persistence`) COM classes of an account (`UsrClass.dat` against SOFTWARE), and the commands that open programs.
- [ ] What starts by itself on Windows, what is left: Office add-ins, browser extensions, Winsock and credential
  providers, Explorer's extensions. Deleted files in Startup folders. The signature of a program is not checked.
  Small ones of Group Policy scripts and of what opens programs: a command without an extension (`0CmdLine=evil`, which Windows finds as `evil.cmd`)
  is "not there"; a `scripts.ini` that is a link is passed over; a COM class with an `AppID` alone gives no row.
- [x] (2027-01-01: `system_component`; the other two values are given, with no claim on what Windows does with them) `system`, `launched`: say which installed programs Windows leaves out of its own list (`SystemComponent` = 1), as a field of the row. They stay
  listed: a program can set the value to hide. On one Windows 11 laptop it was so for 148 of 283. Check `ParentKeyName`, `ReleaseType` and Microsoft's page.
- [x] (2027-01-01: `store_packages` of `system`) Microsoft Store packages as installed programs of an account (the laptop had 161, and most AI apps
  are such packages).
- [ ] Store packages, what is left: (done 2027-01-01: `launched` ties a run from `WindowsApps` to its package, `store_package`) `system --against` compares them; SOFTWARE's own list of
  each account's packages (`AppxAllUserStore`), which the account cannot write to, beside the one in its UsrClass.dat.
- [ ] `.job` files: read them, not only name them.
- [ ] Small: the user of SYSTEM's browser history; Outlook Express accounts of Windows.old; XP's store files; browsers in `diff`.

Found at the same time by reading public sample files beside another reader's numbers: shell items shown as `<UNKNOWN>` with no note
(folders on an FTP server, folders in a ZIP on Windows XP, class 0x39, some items of the Control Panel).

## Found by comparing with The Sleuth Kit on published test images (2027-01-01)

- [x] NTFS: a file deleted together with its folder was listed as orphaned at the top.
- [ ] Two file systems that are both valid in one partition (NTFS with ext2 or UFS behind it: DFTT 10): cdexp opens the first and says
  nothing of the other. Say it in `info` and `check-disk`, then open it as a volume of its own.
- [ ] FAT: an entry with the volume-label attribute that holds data, or is not in the root, is not listed, live or deleted
  (`index._children`, `fatdeleted`, `fatcheck`, `fatdirent`). The attribute is a bit that anybody can set: list the file, and say so
  (DFTT 9).
- [ ] `timeline`: the streams of NTFS files, deleted names of ext, the real mode and owner.
- [ ] The DFTT images with their published answers as tests: fetched, not committed (GPL). Compare `fls` and `icat` with our readers where
  The Sleuth Kit is installed, as `mactime` is now.

## Test files written to the internal disk (2027-01-01)

One whole run writes about 141 GB, a quarter of it by tests/test_spaces.py. On this Mac the lanes now put their temporary files on an
external disk. In the code, each with a measurement before and after:

- [ ] tests/test_spaces.py unpacks the spaces-2025-regen pool a second time, in a test that the module's fixture covers (about 4 GB).
- [ ] fixturecopy.copy: APFS clones (clonefile) for the copies of images, as in tests/test_dedup.py.

## The owner's GUI requests of 2026-12-18: a file viewer, and expansion into archives and images

Done the same day, before the rest of r1218 (the owner's order): **View** (text, images, hex; the cap a setting of
1 to 100 MiB, 8 by default; views recorded in a case) and **Open inside** (the GUI's use of `open-inner`). The
command line (`inner:`), the API (`open-inner`) and the MCP server (`cdexp_open_inner`, and `cdexp_read_file` for
text) had these already. Left:
- [x] (done 2026-12-23: the `exact` column) A time before 1677-09-21 or after 2262-04-11 loses digits in the index.
- [x] (done by 2026-12-28: each asks for the exact value; the last was the `ref` of `diff-root`'s largest files. APFS times cannot
  pass 64 bits) (found 2026-12-23) Queries that name time or ref columns still get the rounded value: `refs-mlog`'s folder map stops
  at a crafted folder ID past 2^63, `journal` on ReFS misses such a folder's paths, and `check-times` misses a difference
  under about 16 microseconds between two times out of range.
- [x] (done 2026-12-23: at:OFFSET:apfsN and at:OFFSET:zfsID) An encrypted APFS or ZFS volume found at an offset
  (at:OFFSET), opened and unlocked as one (from D-817, 2026-12-20).
- [x] (done 2026-12-21: titled by its file and where it was, inner_title) Job titles in Activities still use an inner disk's saved name (`inner-1a2b...`), as the server writes them.
- [x] (done 2026-12-21: the viewer offers it by the first bytes, inner.openable_as) Open inside is offered by file name only (archive and image extensions); a renamed archive needs the
  command line's `inner:`. A content check (file-types) could offer it for any file.
- [x] Tests (tests/test_archives.py and others) cover chosen pairs, not every pair of file system and format: since
  2026-12-23 tests/test_inner_pairs.py covers every way a file system or an archive hands over bytes (but UFS2 with a ZIP).

## Carving in the GUI (the owner's feature request, 2026-12-30)

The owner: "I do want carving available in the GUI."

- [x] (done 2026-12-31) **A Carve dialog**, from the Analyze menu of a disk and of a volume: the output folder, chosen as Export's is; the file types (JPEG, PNG,
  GIF, BMP, TIFF); "free space only", offered for a volume of ext, NTFS, FAT or exFAT and not for a disk.
- [x] (done 2026-12-31: `GET .../carve-plan`) **PhotoRec missing, said before the carve starts**, with how to install it on this platform. It is a separate program that cdexp does not
  bring, and the API takes no path to it (only `CDEXP_PHOTOREC` or the PATH), which stays so. The API needs a way to say whether it was found.
- [x] (done 2026-12-31) **Before the start, what it costs**: a disk that is not a plain local raw image is copied whole to this computer first, so a cloud disk is
  downloaded in full. The dialog says the size of the copy and the room it needs.
- [x] (done 2026-12-31) **The job**: its progress and Cancel in the jobs panel; the refusals (no room, folder changed, no PhotoRec) in words.
- [x] (done 2026-12-31: `GET /api/jobs/{id}/carved`) **The results**: a row for each carved file with its size, hashes and place on the disk; saved as CSV or JSON; the picture opened in the
  file viewer if that can be done without the GUI reading a path that the page names. A carved file has no name, path or times of its own: the
  page says so.
- [ ] (all but the real run on each platform done 2026-12-31) `docs/user-guide/gui.md`, ACCESSIBILITY.md's keyboard check, the sweep's step for it (`tests/gui/sweep.py`), tests with a stand-in PhotoRec, and
  one real run on each platform (Windows x64 done 2026-12-31: three deleted pictures of a FAT16 volume, hashes equal to the originals).
- [ ] **Windows: a carve is refused when cdexp is started from inside the Claude desktop app.** Programs that this app's shell starts see another `AppData` folder
  than the account's own, with an access entry that gives the app's package full control (`S-1-15-3-...`). The staging folder is under it, so the carve is
  refused as "not private". Seen on one Windows 11 laptop (2026-12-31); the same account outside the app is not refused, as its real `AppData` has no such
  entry. Other packaged apps can have the same effect (not tested). The message says to set `CDEXP_CACHE`, which helps. To decide: whether an entry for an
  app's package makes the folder less private, or whether the staging folder gets its own closed access list.
- [ ] The carve's results page: at 1200 x 850 the explanation and the summary fill the visible part, and the carved files' rows are below it. Rows first, or the
  summary folded (seen on Windows, 2026-12-31). Look at the other analyses' pages for the same.

## Journal filters missing from the GUI's dialog (documentation review, 2026-12-30)

- [x] (done 2026-12-31) The Change journal dialog has no `--under`, `--exclude`, `--keep-unresolved`, `--closes-only`, `--lifecycles` and `--lifecycle-reason`. The API
  takes them all, so only the dialog is missing.

## EROFS, found by the comparison with Linux (2026-12-30)

- [x] Two files of 52 MB, which Linux reads, are refused as "more than LZ4 can give" (read since 070655e3: they share their blocks with other
  files, which the inode's own count leaves out. Since 2026-12-31 that count refuses no file on any volume: Linux does not look at it).
- [x] Two images in which files are refused over fragment offsets past the packed inode, or a packed inode that has a fragment itself. (Closed
  2026-12-31, no fault here: both images are damaged, as fsck.erofs says too. Linux gives only zeros for the nine files, and cdexp says why it does not.)
- [ ] Six random images on which the comparison ran out of time, three of them also alone in a VM. Not known why.

## macOS: what only a Mac can show (2026-12-30)

- [x] A file that macOS's privacy settings refuse is explained (`macprivacy`), and a split set whose folder cannot be listed still says what it
  lacks. Tested with macOS's sandbox, which gives the same errors.
- [ ] The same with the privacy settings themselves, in a test VM: an image on the Desktop, in Documents and on an external volume, and a
  permission that is taken away while the disk is open.
- [x] A long command or GUI job holds off idle sleep (`awake`). On Windows 11 (build 26200), `powercfg /requests` showed
  the request while a command ran for more than a minute, and none after it ended (2026-12-30). Not looked at there: a GUI job, `CDEXP_ALLOW_SLEEP=1`, and a
  command that is ended from outside.
- [x] A repeatable comparison with macOS of random APFS and HFS+ volumes (`tests/macos/compare.py`, 2026-12-30). It found an unlisted resource
  fork, an HFS+ date of 0 given as 1904, and APFS links of size 0.
- [x] The same for FAT12, FAT16, FAT32 and exFAT (2026-12-30): contents, names and times agree. It led to `appledouble.py`: the attributes that macOS
  keeps in `._` files, links kept as files (`XSym`), and the characters that macOS writes for those that these file systems refuse.
- [x] A FAT entry's attributes (hidden, system, read-only) were not in the index: `stat` and the API did not give them (2026-12-30).
- [ ] A FAT folder's own `.` entry has times too. macOS changes only those when the folder's contents change, and shows them. cdexp shows the ones
  in the parent folder.
- [ ] The resource fork and attributes in a `._` file as streams that can be read and exported.
- [ ] The same for snapshots, and for the unified log, Spotlight and `fsck_apfs` on a test VM's disk, with made-up data only.
- [x] A Mac file's flags (`chflags`: hidden, locked; dataless) in `stat`, the API and the GUI, and `find --with mac-hidden` and `mac-dataless`.
- [x] The owner and group of a file on APFS and HFS+ (`stat`, the API, the GUI).
- [ ] A dataless file as macOS really writes one: tested only with the mark set on a file with holes. A dataless folder is listed as empty or
  in part, with the flag as the only word of it.
- [x] UTF-16 text with no byte order mark (any platform): the GUI's file viewer showed it wrongly. Since 2026-12-31 it tells Latin text by its zero
  bytes, and the reader can choose the encoding of any text.
- [x] `file type` said "not recognized" of such a text. Since 2026-12-31 Latin text is told by its zero bytes (of 275,317 system files of a Mac, none
  was called text wrongly). Text in other scripts has no such sign.
- [ ] The `macos` set of `collect` leaves out Apple Mail and Messages and Spotlight's stores: large, and the first two very private. A set of its own that
  is taken only when it is named could hold them. (Edge, Brave, Vivaldi, Opera and the `.DS_Store` files: in the set since 2026-12-30.)
- [ ] The Mac package beside the MCP server: the server finds and starts the packaged cdexp. The macOS 14 minimum is not tested.
- [ ] The GUI by keyboard alone, and what its page tells VoiceOver.
- [x] The page cache keeps a folder for each local image it ever opened, also when the image is long gone: one Mac had 29,671 of them, nearly
  all from one night's damage tests on small made-up images. Since 2026-12-31 `cdexp cache` says how many are of files that are not there, and
  clears those when asked; a folder made before that is told only by its indexes' version.
- [x] The same in the GUI (Settings) and the API (2026-12-31).

## The product's new icon (the owner's, 2026-12-30)

- [x] In the browser's tab and the GUI's title bar; in the window of the macOS installer; in the Windows package, for the row in Settings > Apps.
- [ ] The look of the two installers, by eye, and Settings > Apps after an installation on Windows.
- [ ] The two programs in the Windows package (`cdexp.exe`, `CloudDiskExplorer.exe`) have uv's icon, not the product's.
- The macOS and Linux packages install command-line programs and no app in a folder of apps, so there is no other place for one.

## Mail that is not read, and not said (2026-12-30)

- [x] mbox files with no Thunderbird index beside them, by name or in `/var/mail`: read since 2026-12-30.
- [x] (done 2026-12-31) `mail` reads Maildir (Dovecot, Postfix, KMail). Checked on folders that Python's `mailbox` writes, and on Dovecot 2.3.21's own against `doveadm`.
- [ ] Maildir messages that Dovecot compressed with LZ4 or encrypted (a note counts them).
- [x] (done 2026-12-31) `mail` reads `.eml` and Apple Mail's `.emlx`. Checked on made-up files only: none of the research images has one.
- [ ] Check `.emlx` against files that Mail itself wrote (a test Mac, made-up mail): the flags, the dates, and where a partial message's attachments are. Then hash those.
- [x] (done 2026-12-31) `mail` reads Eudora's `.mbx`, by the rules in Eudora's own source. Checked on made-up files only.
- [ ] Eudora's index (`.toc`: each message's status, time and place, and what was deleted and not compacted), its mailboxes on classic
  Mac OS (lines that end in a CR alone, no `.mbx` in the name), and the hash of an attachment that it saved apart.
- [ ] `mail --message @N`: read only the store that holds it (right today, but as slow as the whole).

## Containers: what is not read (2026-12-31)

- [x] The `imports` of containerd's config.toml, and `/etc/containerd/conf.d/*.toml`: other files in which `root` can be set. Read since 2026-12-31, by the rules
  in containerd's own source (1.7.27, 2.1.4 and main).
- [ ] Kubernetes' own records, LXC, and images kept in an archive.

## SQLite: what dissect.database does and cdexp works around (2026-12-31)

cdexp/sqlitefix.py holds the workarounds; a new version of dissect.database is to be compared with them (tests/test_sqlitefix.py).

- [ ] Overflow pages that name each other are followed without end; a page size of 65,536 is read as 1; a WAL of many commits takes the square of
  their number; one table definition that cannot be read ends the list of tables; brackets that never close in a definition take the square of theirs.

## The question before a known-bad file (2026-12-30)

- [x] The GUI asks before a view or a download of a file that a hash-set job matched to a known-bad set. An export does not ask. Since 2026-12-30 it
  names them in its message and in the manifest.
- [x] After a restart of the GUI the marks are gone, and an export had no word of it (the MCP server's wish of 2026-12-30). Each export job now says how
  much of the volume was looked up in a known-bad set since the server started (`known_bad_compared`).
- [x] Keep the marks over a restart of the GUI (2026-12-31, for saved disks: cdexp/knownbad.py).
- [x] `cdexp hashset` on the command line leaves the marks for the GUI too (2026-12-31).

## Platform test coverage

- [x] tests/test_secreview_cloud.py's planted-link test skips on every win32 (`skipif sys.platform == "win32"`), not
  only where a symlink cannot be made: on RTX (Developer Mode on) it should run. Probe for a symlink, as the
  security tests' file-link cases do (RTX, 2026-12-19).


## Lifecycle (the owner's choice, 2026-12-19): faster development, simpler testing, lower cost

- [x] Daily stable rhythm: one candidate a day at a fixed time; RTX's per-commit set on the day's head, not every
  commit (started 2026-12-19).
- [x] (done 2026-12-19: cdexp/bounded.py, tests/test_bounded.py's ratchet at 177 caps, 26 fromtimestamp) Shared helpers for bounded work (a capped collection that counts and says what it drops, a bounded per-key
  accumulator, a guarded conversion of an evidence time) and a test that flags raw `len(x) < MAX` caps and unguarded
  `fromtimestamp`: 15 of 78 commits on 2026-12-19 were security-review follow-ups of those patterns. Next.
- [ ] Split cdexp/ops.py (15,004 lines) and cli.py (8,921) into a module per analysis, a group at a time, no
  behaviour change.
  Started 2026-12-21: cdexp/analyses/ (linuxsoftware: webapps, packages; macos: seven; winexec: prefetch, execution; winshell: lnk, jumplists, shellbags, recent; linuxfs: six; mail: mail, mail-diff; winapps: six; linuxsys: text-logs, logins, installs, persistence; records: evtx, pcap, browser-history; recovery: recycle-bin, fat-orphans, udf-history, burns; content: exif, zipscan, doc-meta, yara, grep; checks: the five check-* analyses; ntfs: journal, mlog, logfile, index-slack, dedup; volumes: zfs-history, nonzero-map, free-search, pageranges; casework: diff, timeline, collect-dry, hashset; winruns: launched, ps-history, clock-changes; inventory: crypto-inventory, sqlite, explorer, owner). ops.py's
  analyses all moved the same day (15,259 lines to about 1,600: its shared helpers and column lists stay); cli.py next, ops
  re-exporting the names; tools/split_ops.py moves a group.
- [x] A test that each analysis's columns stay as listed (found 2026-12-21: emptying logfile's column list
  survived its tests; the CSV header and the MCP server's field names rest on them). Done 2026-12-21: tests/test_columns.py.
- [x] `zfs-history` and `pageranges` have no test of their own (found 2026-12-21 moving them; only the GUI
  parity list names them). Done 2026-12-22: tests/test_volume_reports.py. They
  found `zfs-history` losing the time, uid and host of every `ioctl` record (its lists inside lists): fixed.
- [x] An index on file names (done 2026-12-19: exact 353 ms -> under 1 ms, prefix 96 -> under 1 on W10's 268,816
  entries; suffix and middle matches still scan).
- [x] CHANGELOG generated from commit messages, not edited by hand (done 2026-12-19: tools/changelog.py; the
  block is written at release).
- [x] (items 1-8 done 2026-12-19/20; 9 low, 10 needs none) A summary field behind every important note (agreed with
  the MCP session 2026-12-19). Its list, the notes it
  still matches by their words, most fragile first:
  1. mail's "stores by number (...): 1 = A; ..." in the status: a count field, the list out of the message.
  2. packages: rows typed outside the installer ("by a command run outside the installer"): a row field (by_hand).
  3. fat-orphans and udf-history progress ("checked N of M ...", "read N of M entries ... B of T bytes"): a
     progress_phase {name, done, total, bytes_done, bytes_total} on the job.
  4. google-drive: databases_state, and shadows [{label, made}] for the shadow hint's "LABEL@vssN (made TIME)".
  5. journal: summary.listed and summary.journal_records ("N of M records listed").
  6. evtx ranges rows' doubt notes (cut short, no last record header, checksum failed, no file header): a doubt enum.
  7. "a record could not be decoded" (any kind): summary.chunks_not_decoded.
  8. ext volumes not unmounted cleanly (free bytes lagging): volmeta clean_unmount.
  9. exFAT's macOS-wrote basis words: low, writers covers most.
  10. mail's "PATH: None": a guard only, no field needed.

## Dependencies with advisories (2026-12-22)

- [x] `domutils` (Dependabot alerts 65 to 69, one high): the documentation site's build has 4.1.2 only, through a small
  wrapper (`website/shims/domutils`), as the packages that use it are written for 2 and 3.
- [x] Pillow (alert 63, no fixed release): dropped; the tests make their three pictures themselves.
- [ ] Delete the wrapper once `cheerio`, `cheerio-select` and css-select's users take domutils 4.1.

## Port to dissect.cstruct 5 (found 2026-12-22)

- [ ] Every dissect library is moving to cstruct 5 (pre-releases only so far; dissect.apfs #16, dissect.xfs #63 and
  dissect.evidence #68 on their main branches). `pyproject.toml` holds cstruct below 5 until this is done. Tried on the
  pre-releases, about half of the reader tests: `dissect.fat.exceptions` is `dissect.fat.exception` now (`fatfix.py`,
  `index.py`); `dissect.eventlog.bxml` is a package, so `TYPE_READERS` moved (`evtx.py`); cstruct's `Wchar` readers take
  `endian` and already decode with surrogatepass, so `names.patch_wchar` can go; and, with no error given, a browser's
  write-ahead log is not applied and shell items give short names for long ones. More fail behind these: 41 of 259 in
  the FAT, APFS, XFS, EWF, AD1 and DMG tests after the first three.

## cdexp processes at the same time (2026-12-22)

- [x] **The disk list, a change lost:** done 2026-12-22 (private.changing), with the placements, the examiner's zones,
  the unlock keys and the lists of disks opened from a cloud.
- [x] **Google Cloud, one reader and two processes** (done 2026-12-23: gcp.readers_held; two computers in one project are
  not covered): `gcp close` decides from the list whether another disk still uses
  the reader, then stops it, which takes a while: a `gcp open` in another process that attaches a disk to the same
  reader meanwhile loses its reader. Both would have to hold a lock for the whole command.
- [x] **The extent table (`cdexp owner`), built twice at once:** done 2026-12-22: built under a lock; the second waits and
  uses the first's.

## The MCP server's round r1225 (2026-12-22: 25.5 of 26, 0 invented)

- [x] A hashed diff ended with an error: fixed, see CHANGELOG 2026-12-22.
- [x] Clock: an estimated corrected time for each row of browser-history (done 2026-12-23: `time_estimated`) and
  timeline (not done: a bodyfile has no field for it, and its rows' four times can differ in it) (clock
  correction for lnk, journal and registry times: done 2026-12-23, `--clock-corrected`).
- [x] A path given to lnk, jumplists and the like that is itself a symbolic link was passed by with no note (read in the
  code by the MCP server's session): done 2026-12-23, in 20 analyses.
- [x] Linux: (done 2026-12-23: `generation`) ext-deleted by generation, not only by inode; (done 2026-12-23) persistence's web scripts by newest change.
- [x] The NTFS journal: (done 2026-12-22: `path_now`, `path_before_delete`) a file's current path; the path before a
  POSIX delete; (done 2026-12-22: a note) why prefetch_first can be later than last_run.
- [x] Browser and shell lists: one row for each search by default (not done: a search made again would be hidden from an
  examiner who did not ask; `--search-once` does it); (done 2026-12-23: `url_kind`) file: and outlook: hosts apart from
  web sites.
- [x] sqlite gave 0 rows with no reason: done 2026-12-23 (notes; `WITHOUT ROWID` tables named as not read).
- [x] sqlite: rows in use given to the first table they fitted, and those written before `ADD COLUMN` lost: done
  2026-12-23.
- [x] sqlite: a deleted row written before `ADD COLUMN` (fewer values than its table has columns): done 2026-12-23.
- [x] sqlite: read `WITHOUT ROWID` tables: done 2026-12-23, their rows in use and older copies.
- [x] sqlite: deleted rows of `WITHOUT ROWID` tables, in free space and on pages no table reaches now: done 2026-12-23.
- [x] Downloads and `hashset` rows of a deleted file say how many of its clusters are in use again: done 2026-12-23
  (`X-Cdexp-Recovery`).
- [x] The same in the export manifest: done 2026-12-23.
- [x] The same in `cdexp cat`, the GUI's viewer and Properties: done 2026-12-23.
- [x] The same numbers on other file systems: UDF, QNX6 and JFFS2 done 2026-12-23. ext and XFS list no deleted file in
  the tree (`ext-deleted` has `held_now_by`). `unknown` left: QNX4.
- [x] USB: categories for Internet Explorer's cache and Windows' own upkeep: done 2026-12-23 (not noise).
- [x] Mail: whether a sent message had MIME parts removed or never had any: done 2026-12-23 (`mime_parts`).
- [x] (done 2026-12-23, `fat-orphans` only: `udf-history` has no end check) FAT and UDF: fat-orphans lists directory-shaped clusters that fit no known geometry; an end-of-file check for each
  recovered file.
- [x] check-image: sampled, or resumable (`--sample`, `--seed`, `--resume`, 2026-12-23; in the GUI's
  dialog too since that day).

## Left by the swarm's work of 2026-12-23

- [x] (done 2026-12-27) A case folder on a Windows share that refuses every lock: said at once, not after 60 seconds as if another cdexp
  held it.
- [x] (done 2026-12-29: `source_reads`, sourcereads.py) A record of the source's reliability in every output's provenance, job and line of the examination
  record. Left: an export's manifest has no such record of its own (its job, or its command's line in the case record, has it); a local image's reads
  are not counted; a disk image inside another image is not looked at again; the GUI's own pages do not show `source_changed` of
  the disk while somebody browses it (the API has it).
- [x] (done 2026-12-25) `xfs-log`: 180 contents on 51 of the random volumes were not the file's last state, with no flag. On volumes made again,
  98 of 114 were another file's bytes, written while the blocks were free, and 16 an earlier state. A block that names another inode is
  said now, with no hash; 90 of 4,342 are left with only the standing words, as nothing on the disk tells of them.
- [x] (done 2026-12-25) tests/linuxvm: no ext2 volume that was cut off was compared, as Linux refuses `noload` for ext2. The deletion time
  that was off by 419,874 s (ext2:124) was the comparison's own fault.
- [x] (done 2026-12-29) `ext-deleted`: 107 recovered contents on 572 random volumes were another file's, with only the standing words. The
  journal's block bitmaps are compared now. On 320 new volumes with a mark in every sector, 1 of 601 hashes is of another file's data (2 before), and
  no right row changed. The one left: the other file got the blocks and lost them within one transaction, which nothing on the volume shows. The 572
  volumes are on the Linux ARM64 machine: compare them again there.
- [x] (measured 2026-12-29: nothing to repair seen) `ext-deleted`: a block that the journal has with contents of no known kind (a list of blocks, or
  file data with data=journal) is said to be used "as metadata" since, where the block bitmaps show no other use, and the file gets its hash. On 160
  new volumes with data=journal and a mark in every sector no row was such a one, and none of 208 hashes was of another file's data.
- [x] (done 2026-12-29) `LABEL@replayed` for ext4's fast commits (ext3, ext4 without them, XFS and Btrfs: done before; XFS version 4 2026-12-29).
- [x] (done 2026-12-29) `LABEL@replayed`: XFS block map updates that the log had begun and not finished are finished. Before, 44 of 1,965 files on 40
  random volumes had other contents than Linux gives them.
- [ ] `LABEL@replayed`: XFS block map updates that need a new block of the file's B+tree, and attribute updates (on volumes read here Linux logs them with a debug option
  only). ext4 fast commits that change a folder
  whose names are in its inode (`inline_data`), or that give blocks to a file that has no extents.
- [x] (done 2026-12-25) `check-volume` on XFS version 5: the checksum of every block of the volume's own structures.
- [x] (done 2026-12-25) XFS: the same said by `ls`, `stat` and the index of the inode or folder they read.
- [x] (done 2026-12-27) XFS: `check-volume` checks quota records.
- [x] (done 2026-12-27) ext and XFS: `stat` and Properties show a file's extended attributes, capabilities and ACLs in words.
- [x] (done 2026-12-27) `persistence` lists the programs with file capabilities on ext and XFS.
- [x] (done 2026-12-28) `find --with ea` and `persistence` look at the extended attributes of Btrfs, F2FS and EROFS files too.
- [x] (done 2026-12-28) EROFS's table of long prefixes of attribute names (`mkfs.erofs --xattr-prefix`) is read. One in a
  metabox (a newer form) is not: no image of that form was seen.
- [ ] XFS: `check-volume` does not look for quota records in a metadata folder (Linux 6.13 on).
- [x] (done 2026-12-28) FAT, exFAT and NTFS volumes written by Linux compared with Linux's own listing (`tests/linuxvm/windowsfs.py`).
- [x] File systems written by Linux compared with Linux's own listing: ISO, UDF, HFS+ (done 2026-12-28).
- [x] Btrfs: check node checksums, and read the second copy where the first is damaged. (Done 2026-12-25.)
- [x] Btrfs: check the checksums of the files' contents (the checksum tree), and read their second copy where there is one. (Done 2026-12-25.)
- [x] (done 2026-12-28) Btrfs: `check-volume` checks every copy of each tree block, and of every sector of the files, as `btrfs scrub` does.
- [x] (done 2026-12-28) Btrfs: say when there is a log tree that was not replayed, and what it holds.
- [x] (done 2026-12-29) Btrfs: a view of the volume with its log tree replayed (`LABEL@replayed`).
- [x] (done 2026-12-29) `diff` on Btrfs, UDF, ISO 9660 and in archives gave an unchanged file as modified ("record 6 -> 8").
- [ ] Btrfs: a faster XXH64 (about 10 MB/s now).
- [x] (done 2026-12-28) Btrfs: a sector the acquisition could not read, where the second copy is sound, is no longer said to be "never read".
- [x] (Done 2026-12-26) Raw CD sectors where the first is damaged; a ZFS pool by its last two labels, and a dynamic disk by the copies of its
  private header and table of contents; its database itself is once on each disk of the group.
- [ ] Windows: make the git time limit hold with Git for Windows' `cmd\git.exe`, which starts a second git.
- [x] (done 2026-12-24) Damaged FAT: `cat`, export, the API, `stat`, `hashset`, a bookmark's hash and the GUI's viewer say when a
  file was read through the second FAT; `stat` and the GUI's details say it of a folder too.
- [x] (done 2026-12-24) fatcheck and exfatcheck go on past a FAT, folder or bitmap that cannot be read.
- [x] (done 2026-12-27) FAT and exFAT: a folder's sector of zeros where it could also end. check-volume names such folders beside
  the lost clusters, and it goes on after a sector of zeros that entries follow, as `ls` does.
- [x] (done 2026-12-26) UFS, QNX, F2FS and EROFS: an overwritten folder block, inode or QNX6 superblock is said. JFFS2: read after a damaged start. HFS+: damaged catalog
  records are counted and said.
- [x] (done 2026-12-26: `cdexp/bootcopy.py`) UFS, QNX6, F2FS and HFS+: read by the second copy of the superblock where the first
  is damaged, or has its signature and numbers that no volume opens by. Left: a UFS copy past the first MiB.
- [ ] Damaged areas in the other readers. (F2FS, a folder's block that is another folder's: done 2026-12-27.) A
  survey still to be made of larger volumes than so far (ZFS and APFS: made 2026-12-27; what is missing is said). (ISO and
  UDF: done 2026-12-26, every sector they are opened by damaged in turn. Of UDF is left what a disc keeps once: the file set
  descriptor, the root's file entry, a write-once disc's last allocation table; and the anchor of a disc that is not closed.)
  (Made 2026-12-29: each sector that a listing is made from as zeros, one at a time, on 38 images of 14 file systems. JFFS2, F2FS, FAT and
  exFAT were silent somewhere, and are repaired. Left: entries of deleted files and folders, of which nothing else tells.)
- [x] (done 2026-12-29) XFS: a volume whose first allocation group has lost its inode header (AGI) does not open at all, and the reason is not
  said. The same sector, or the superblock's copy, lost in another group hid all of that group's files.
- [x] (done 2026-12-29) XFS: a volume whose superblock (sector 0) is lost opens by the copy in the next allocation group. A volume of one group keeps none.
- [x] (done 2026-12-29) ext2, ext3 and ext4: a volume that lost its superblock did not open, and one that lost the first block of its group descriptors
  listed nothing. Both are read by their copies.
- [x] (done 2026-12-31) ext4 with bigalloc: the superblock's copy is looked for.
- [ ] ext with groups of another length than mke2fs's own (`-g`): only where it is a power of two that another volume has too. A volume of one block group has none.
- [ ] Windows: a real CRC error read through an iSCSI target, all the way to "damage" (the classification is tested).
- [ ] Registry: compare the older transaction logs (DIRT) with an older Windows, in a VM.
- [x] (done 2026-12-31: `reg --without-logs`, API `without_logs`) Registry: `reg` cannot show a hive without its logs, to compare the two: an option for it.
- [x] (done 2026-12-31, on made-up hives: it was so, and the old entries also rolled the hive back) Registry: where the entry that follows the hive is an old one, left after a log was started again, and newer ones are in the other log, only the old one is applied. Seen in no test yet: try to make it.
- [x] (done 2026-12-31 on Windows 11 x64, build 26200: five of six cases were equal; the sixth, newer entries after a gap, is now warned about and can be shown) Registry: compare that case with what Windows 11 shows of the same files (`_turns` in tests/test_registry.py makes them).
- [x] (done 2026-12-31) Registry: Windows' own answers for those cases as fixtures, with logs of 4,096-byte pages.
- [ ] Shortcuts: Windows 11 (one build) rewrote each shortcut that it opened whose target came from an environment block, and added the computer's name and the account's SID. Say so to the
  examiner once a second build shows it: such a file can name who opened it, not only who made it.
- [x] (done 2026-12-28) mail (.dbx): text in freed blocks is given only where an index record still names it. A deleted message whose record is
  overwritten too is not listed, and nothing says that such text is there.
- [x] (done 2026-12-27) logfile, check-times and its history: `$LogFile` is read in pieces, and of one larger than 256 MiB the part
  up to its newest records, which is said. A crafted size took that much memory. A bad sector costs its log page, not the log.
- [x] (done 2026-12-28) From the MCP server: `check-volume` on ReFS says how many bytes have checksums, as on Btrfs.
- [ ] Read errors: try a real or simulated bad sector on Windows, where Python may give EINVAL (cdexp/unread.py takes it neither
  for damage nor for a lost source).
- [ ] evtx: compare with wevtutil on logs of Windows 7, 10 and Server, and on a live log not closed cleanly.
- [x] (done 2026-12-26: `cdexp/isowalk.py`) ISO 9660: pycdlib refuses a whole disc for one bad field (a repeated folder name, a folder loop, two byte orders that
  differ), and an image cut just after its first file shows no volume. Needs a tolerant directory walk of our own.
- [x] (done 2026-12-26: Joliet is volume 0 there) ISO images made by macOS's `hdiutil` open on their "Rock Ridge" tree, which holds no Rock Ridge names; Joliet has them.
- [x] (done 2026-12-23) The GUI shows `exfat_recovery` and its `shared_with` in the properties pane.
- [x] (done 2026-12-24) NTFS says when two deleted files claim the same clusters, as FAT and exFAT do.
- [x] Never read (cdexp/neverread.py): an empty `never_read` is "all of it was read" and "this image keeps no such record" alike. (Nothing to
  add: `GET /api/disks/{disk}/unread` has had `known` for this since 2026-11-12.)
- [x] (done 2026-12-24) The same: two objects held themselves until Python's garbage collector ran, and an image dropped without
  `close()` with them.
- [x] (done 2026-12-24) An NTFS file whose MFT record has a bad second sector was refused, as its update sequence does not match. (So a small
  file in its record was never zeros with no word.) It is read where the first sector holds it or tells where it lies.
- [x] (done 2026-12-24) Never read: the sectors that a floppy image (ImageDisk, Teledisk, MSA) does not hold.
- [x] (done 2026-12-25) A floppy image's sectors recorded with a data error (their data is there, its checksum was wrong) are said of a
  file on them, in words of their own, as the bytes may be right.
- [x] (done 2026-12-29) A file whose own record was lost, copied as zeros (measured 2026-12-28 by zeroing, one at a time, each sector read for a file; ext done):
  HFS+ done too: there a lost node of the attributes file made every file with an attribute an empty one. JFFS2 gave a file with
  a lost node other bytes with no word (its own older ones, or zeros): the file says it now, or the volume where it cannot be told whose
  the node was (1,755 sectors of five volumes zeroed one at a time: no file changed with nothing said).
- [ ] Never read: a file's own record (inode, FAT chain), a small file kept in an inode, and a volume's map that is read once are not
  told of the file (since 2026-12-28 the index says it of the whole list). Nor for sure is a file that an archive's decoder reads on from where it is (a solid 7z, a cab), or one found through nodes that
  APFS's reader has kept.
- [x] From the MCP server's evaluation of 2026-12-24: `clock-changes`' `check_times` places two times in a session that the session
  list ends earlier or gives to another. (done 2026-12-24: the list was by time, and is now in the logs' record order.)
- [ ] From the same: `affected_windows` gives a figure for days that `sessions` calls unknown. (Its note now says that the figure is
  how far the change moved the clock.) Left: a session with no correction gets the bound `most_fast_seconds` only where the other
  sessions agree on an offset; and the output is very long.
- [x] (done 2026-12-24) From the same: the change journal's `wipe_renames` is null with no word on whether the renames were looked for.
- [x] From the same: (done 2026-12-24: what MFT segments 12 to 23 are for)
  (done 2026-12-28: `evtx` says it beside each Security log) an event log of 0 records does not say what the audit policy in the registry was.
- [x] From the same: `fat-orphans` counts 23 entries in a directory with no place and gives 22 rows: a miscount in the report, the
  kept output has 23 (the MCP server, 2026-12-25). Which geometries were tried: said. That stick has one such directory, so
  `unplaced_geometries` is empty there; by arithmetic it does not fit the earlier FAT32 that `check-disk` names either.
- [x] (done: the note of each such name says it) From the same: on UDF, `ls` and `find` list a folder renamed and then deleted under each name; only `udf-history` says they are one.
- [x] (done 2026-12-24) From the same: `browser-history` gives "Pacific Standard Time (UTC-07:00)", the standard name with the daylight offset.
- [x] (done 2026-12-24) From the same: `diff` has no CSV, so its whole list cannot be saved as a table.
- [ ] From the MCP server's evaluation of stable-20261224d (no fault found; wishes):
  - [ ] `diff`: clock-corrected times. (The size limit for hashes holds inside images: tested 2026-12-26.)
  - [ ] `fat-orphans`: read the files of a directory with no place by a given geometry, or the one its directories agree on
    (told since 2026-12-25: `unplaced_geometries`).
  - [x] (done 2026-12-26: `renamed`) `udf-history`: when a folder was renamed, as `last_named` says only when the old name was last seen.
  - [x] (done 2026-12-24: "damaged or overwritten") A file system that a newer format wrote over is said to be "damaged on the disk" when indexed: say overwritten, where that is known.
  - [x] (done 2026-12-25) `clock-changes`: its sessions are in the order of the records, so `until` can come before `boot`: the row says so.
- [ ] From the MCP server's evaluation of stable-20261225 (no fault found; asked again there: the geometries `fat-orphans` tried and why
  those `check-disk` found do not fit, and the order and length of `clock-changes`):
  - [x] (done 2026-12-25) `fsevents` says "there is no such folder on this volume" where `/.fseventsd` is there as a deleted entry: say so.
  - [x] (done 2026-12-25) A volume whose root is all zeros: the index says "damaged on the disk", `volinfo` "reads as zeros". Say the same in both.
  - [x] (done 2026-12-26: `--hash-changed` reads only the files that already show a change) `diff` inside images: hashes for one folder of the
    image, where the whole costs too much.
- [ ] From the MCP server's round r1230 (stable-20261226c, no fault found): `clock-changes --check-time` leaves a time ambiguous between two
  sessions where the records allow both. An outside anchor could tell them apart, such as the time a mail server wrote in a received mail
  (its `Received` header, not the sender's `Date`): it is another computer's clock, so to be given as evidence with its source, not as proof.
- [ ] From the MCP server's evaluation of stable-20261226b (no fault found; wishes): (done 2026-12-26: `fat-orphans` tries the boot sectors of
  earlier FAT file systems; `clock-changes` has `basis`, `explained_by` and `summary.stretches`)
  - [ ] The messages of `check-disk`, `fat-orphans` and `udf-history` name routes of the command line and of the GUI's API, which the MCP server's
    callers have to pass over: the server maps them.
  - [x] (done 2026-12-26, for indexes built from then on) The note of a folder read in part gives the examiner a Python exception's name ("ValueError: it reads as zeros, though ..."): the reason
    alone is clear (cli.py's text, with the reason that index.py kept).
- [x] (done 2026-12-25) A fault of cdexp's own inside a read (a TypeError, say) was taken by `grep` for a file that cannot be read, and by the
  other analyses that go on past one.
- [ ] A source that does not answer: a cancel is not heard while a job waits for another's hold on the volume, while a disk is opened, inside
  Amazon's own tries (EBS), on a network share that is gone, or while an answer trickles in. The GUI has the new state in `message` only.
- [x] (done 2026-12-25) `ext-deleted` says that two deleted inodes name the same blocks.
- [x] (done 2026-12-25) The same for blocks named through an indirect block or an extent tree's node. (`@N` of a deleted ext inode says already that
  it may hold a later file's bytes.)
- [x] (done 2026-12-31, measured 2027-01-01) **`cdexp gui` keeps connections open** (HTTP/1.1 keep-alive). In a whole run of the MCP server's tests on Windows ARM64,
  at most 1,384 local ports of cdexp's server waited after a closed connection; it was 3,580 before.
- [ ] Two versions of cdexp on one computer each rebuild the other's index (a different schema is taken for out of date).
- [ ] Clocks: (done 2026-12-26) `srum` has no `--clock-corrected`; (done 2026-12-23) the GUI has no switch for it; `explorer`'s `used_estimate` is not judged
  against the clock.
- [x] (done 2026-12-23) `diff --hash-estimate` in the GUI's dialog.
- [x] (done 2026-12-25) 0 rows where a folder could not be read when the volume was indexed: said by every analysis that finds its files there.
- [x] (done 2026-12-26) 0 rows: each of those says what it looked for and how much of it was found, as the others do.
- [x] (done 2026-12-23) `sqlite`: read a `-wal`'s frames left from before its last checkpoint (they can hold older rows), and say when
  a `-wal` was read in part though there are rows. One whose header is lost has its frames read (done 2026-12-25).
- [x] (done 2026-12-27) An index job gives why beside its `unreadable_paths` (the MCP server's idea, 2026-12-27: it asks `ls` for each today).
- [x] (done 2026-12-27) ReiserFS: the objects no name reaches are listed, and what a damaged tree lost is said of the file and folder.
- [x] (done 2026-12-27) QNX6: an entry whose inode is past the table, one whose long name is lost, and a cleared slot whose name
  holds a slash are listed. QNX4: the same for a link.
- [ ] `ext-deleted`: a hash can still be of another file's data where nothing on the volume shows the reuse, as when the other file got the blocks and lost
  them within one transaction. Measured on 2026-12-29, after the journal's block bitmaps were compared: 1 of 601 hashes on 320 random volumes
  (it was 1 to 2% of the rows before). The row has only the standing words. Left also: `xfs-log`: blocks used and freed again since, and a freed entry's name.
- [x] (done 2026-12-25) The examination record says that the output was cut where its reader closed the pipe (the status stays 0).

## The MCP server's round r1224 (scored 2026-12-21: asked 26/26, 0 leaks, 0 invented; its score's section 4b)

- [ ] clock-changes: (done 2026-12-22: `--check-time`, with a field in the GUI's form) which given times a wrong clock
  wrote; (done 2026-12-22: most were records written late) boot-time unlogged steps; (answered 2026-12-22: summary.sessions
  gives a verdict per boot session) a line per activity window; (answered 2026-12-22: offered, never applied, as it was not
  measured in that session) an opt-in apply of the estimated offset where no correction is logged; (done 2026-12-22: summary.guest_clock) system's guest_clock reconciled with it.
- [ ] ext/Linux: (done 2026-12-22: held_now_by) a deleted inode's blocks now held by a live file, flagged; (done
  2026-12-22: data_runs of inline data) an inode with sha256 and no data_runs; (answered 2026-12-22: a symlink's target, both
  readings right; shown better on the MCP side) inline data against read_file's overlay whiteout; (done 2026-12-22: summary.deleted_again) a per-name generations summary; (done 2026-12-22: --address) text-logs
  per address across access.log, auth.log, btmp and wtmp; (done 2026-12-21: --no-kernel) kernel boot lines left out by an option.
- [ ] Windows: (done 2026-12-22: `wipe_renames`) SDelete renames in lifecycles (repeat); (answered 2026-12-22: launched's summary.ran_not_installed, which system's note names) programs that ran with no Uninstall key; (done 2026-12-22:
  names_outside_bin) a hard_links column for deleted_as's long text; (done 2026-12-22) lifecycles under `under` following a
  parent folder's delete; (done 2026-12-22: linked_logon) duplicate 4624
  rows said;
  (done 2026-12-23) RecentDocs per-entry estimated times; USB pairing by MountedDevices signatures; Tor profile unused,
  FileZilla queue empty, MP4 location atoms, exif's MTP copies; an ad and tracker host filter for browser-history.
- [ ] exFAT/USB: (done 2026-12-22) diff's accessed_only files named; (answered 2026-12-22: `writer_offsets` and `writers` are it) a writer_zone field beside utc_offsets; (done 2026-12-22) ls of an empty
  $R folder; (done 2026-12-22) a sent mail's attachments not stored,
  detached or not parsed.
- [x] FAT/UDF: (done 2026-12-23) check-disk's fill pattern per sector, its region placed in the earlier FAT32; (done 2026-12-22) udf-history saying a
  file went with its folder; (done 2026-12-23) owner's shared-clause references readable, and (done 2026-12-21: a row per bad offset) an error per
  offset when one is past the end; (done 2026-12-21: stat's `shows its folder as`) desktop.ini CLSIDs named; (done 2026-12-21: label_written_basis) label_written_local's meaning. Media type 0x11 (repeat): left
  unnamed on purpose, as no documentation names it (r1204, r1205); answer, not change.
- [ ] XP: (done 2026-12-21: summary.per_file) evtx per-file record counts; launched per-folder detail (per_path has it since r1218) and (done 2026-12-22: by the uninstaller's folder) uninstall_entry; (done 2026-12-21) mail news and mail counted
  apart in the headline; (done 2026-12-22: nicks_in_logs) chat_identities listing nicks; (done 2026-12-22: url_accounts) browser-history account IDs from query strings.

## Asked by the MCP server, queued (r1222 scored: open now)

- [x] Search over a volume's free space only (r1220 DL r3 item 10; asked 2026-12-19). Done 2026-12-22: free-search and
  `carve --free-only` read NTFS, FAT and exFAT too. The free ranges as a route are not needed (the MCP server's answer
  that day); a regular expression over free space is not covered, and nobody has needed it.

## The MCP server's round r1221 (scored 2026-12-19, on the deployed 20261219 pair; after r1220's rest)

Asked 98.7%, 25 of 26 rows 3/3, 0 leaks, 0 invented facts, 1 hash slip. Section 4b of
~/CloudDiskExplorer-evaldata/scores/r1221/score-r1221.md names each run, case and call (10 groups).
- [x] 1. (done 2026-12-19: verdict, table note) clock-changes: a short per-session verdict table before the prose (boot, until, right / off by N s /
  estimated / unknown); a forward set at boot worded as one (8 runs: still long or self-contradicting after r1219/r1220).
- [x] 2. launched: 551-700 s on W10 (151-171 in r1220) is not a regression (2026-12-19): the same work in both builds
  by profile (79.9 M calls; the analysis 16-20 s, the rest the EWF's Azure Blob reads), and the MCP server's job
  records show each slow run beside 8-12 other jobs, three runs' servers reading one blob at once. Left: progress per
  source, and a steadier estimate (431 -> 1,323 s): done 2026-12-19, progress in hundredths by each source's measured
  share.
- [x] 3. text-logs: (collapse masking pid and port done 2026-12-19: --group, the lines were never consecutive); continuation rows' time (cdexp gives time_before since fd2d0e39; the run's rows lacked the key: asked the MCP session 2026-12-20 to check its columns); a low-confidence year before a gap (done 2026-12-19: by the file's making).
- [x] 4. ext: slack names joined to ext-deleted's times; `deleted` precision; since_backup's old value; a service
  account's software installed or not. (done 2026-12-19/20: earlier_files, the times note, backup_values,
  packages_by_name)
- [x] 5. diff: added-then-moved label; a moved file's old entry; atime-only; mtime_a/mtime_b; inner disks' order.
  (done 2026-12-20: the old entry's shared cluster, inside_images' sides_order; into_images up front is the MCP's)
- [x] 6. (done 2026-12-20: the flag names both writers) exFAT: "accessed before created" with the writer named (the flag compares UTC, which macOS keeps right: told
  the MCP session 2026-12-19 that recorded signs differing is not two clocks); a writer column.
- [x] 7. (done 2026-12-20: doc-meta's left-out files named, the orphan's pointer, fill_pattern, volinfo's
  partitions over at:, owner's references; the two names measured and queued, the MCP pairs them) UDF/FAT media: ls's folder under two names; fat-orphans geometry, child count, UTC; CLI words in notes;
  doc-meta's "looked at" count; check-disk's wipe pattern.
- [x] 8. (done 2026-12-20: SDelete's renames were in journal --ref's counts, 697d40ec/09ddcada, after the
  run's build and in stable-20261220; ps-history's why_no_likely_run; exif names non-images; usb_pairing) Windows: SDelete renames; ps-history lines with no later Prefetch run; exif's non-image file; lnk/usb pairing
  confidence; (search_files regex over UTF-16 is the MCP server's).
- [x] 9. (pcap's mac_known_as done 2026-12-20) XP: pcap's station and the WZC BSSID; service_pack null with a reason; check-archive members, times, speed.
  (done 2026-12-20: service_pack's reason; members' times and --all said; phases and timed progress. Left:
  measure the 85 s itself, a 6-member zip in an inner VM disk read at the same time as another job on it; pcap.)
- [x] 10. (done 2026-12-20: shellbag item times' basis, recycle-bin's count and newest, system's pointer and
  against= on the API, RecentFileCache.bcf, mail's filled_from_index; on_volume's filter is the MCP server's) DL PC: search-index on_volume; system's pointer to execution evidence and compare_with's difference;
  shellbag FAT times' basis; recycle-bin name counts; recovered mail's per-field source; RecentFileCache.bcf.

## The MCP server's round r1220 (scored 2026-12-18, on the 20261218b pair; after r1219, the owner's order)

Asked 98.7% (r1219 99.4%), 25 of 26 rows 3/3, 0 leaks, 0 invented facts, 2 hash slips. Section 4b of
~/CloudDiskExplorer-evaldata/scores/r1220/score-r1220.md (from line 286) names each run, case and call.
- [x] fat-orphans' note named an evaluation round: removed, and a test refuses any (fe9d3b4c).
- [x] One clock verdict per session (W10's 04-29 19:58 to 04-30 00:46 still two that contradict; r1219's too).
- [x] clock_corrected using the sessions' estimate (r1219's too). Done 2026-12-19.
- [x] exFAT Mac-written atimes (writers, 9b873697); a moved file's old entry (done 2026-12-19).
- [x] diff: added-then-moved (done 2026-12-19: added, with from; atime-only changes done 2026-12-19: accessed_only, --atime; btime inside images done 2026-12-19: created, modified,
  modified_a; r1221 item 5's mtime_a/mtime_b with it).
- [x] UDF removed / last_named in plain words (removal column, 2026-12-19; ls tying a folder's two names still open).
- [x] ext slack names pointing to ext-deleted's earlier files (earlier_files, 2026-12-19).
- [x] Linux: persistence's web-root scripts (web script, 2026-12-19); sudoers times (d3a9561b). - [x] Windows: (journal ref done 2026-12-19: ref_records; sqlite's "no schema" was UTF-16 read as UTF-8, fixed; SDelete's renames: none in the journal, said, 2026-12-19; launched's joined folders said, 2026-12-19; burns' in_folder_at_start, 2026-12-19). Windows items done.
  SDelete, launched, burns.
- [x] XP and mail items (text-logs nicks: mirc_nicks_by_log; forte-agent account_details; mail's sent_by_owner
  headline; the Dhcp card's vendor was d30c4f6f, after r1220's build; done 2026-12-19). - [x] Media items (zipscan by volume offset; fat-orphans' fields and split note; done 2026-12-19. search_bytes'
  per-pattern limit and doc-meta's whole column in one call are the MCP server's tools').

## The MCP server's round r1219 (scored 2026-12-18; order against r1218's rest is the owner's call)

Asked 99.4% (r1218 95.5%), 25 of 26 rows 3/3. Section 4b of
~/CloudDiskExplorer-evaldata/scores/r1219/score-r1219.md (from line 273) names each run, case and call.
- [x] One clock verdict per session, boot gaps labelled as gaps (W10's 04-29 stretch reads both slow and fast):
  done 2026-12-19, a boot's step read as the next session's slow start where a correction fits it.
- [x] prefetch's and browser-history's clock_corrected to use sessions and affected_windows. Done 2026-12-19.
- [x] Linux log years placed before the file's creation: done 2026-12-19. The 2019 dates are right (wtmp has a
  2019-10-05 boot); mail.log's mtime-dated Apr 16 lines are flagged "may be 2016". system's kernel-log boots not checked yet.
- [x] ext-deleted: newest generation per inode (done 2026-12-19: --no-earlier-files said in a note, with the
  churning inodes), reused-block data runs (done 2026-12-19: the holder named), why a slack name has no row (done 2026-12-19: in use or free, said).
- [x] UDF / Data Leakage items (done in r1218's: counts, removal times; EWF 0x11 declined).
- [x] nonzero-map items: cdexp's part done (first_bytes_type); not_recovered's cap, entropy and
  per-file counts are the MCP server's (it agreed 2026-12-19).
- [ ] Windows: launched merging same-named programs (done in r1218's: per_path), logon rows (done 2026-12-19: columns), IE :Host: rows
  (done 2026-12-19: host named), FileZilla (done 2026-12-19: network's file-transfer finding), recycle-bin hard-link notes (done 2026-12-19: the Burn folder's reason), programs in no
  Uninstall list (done 2026-12-19: launched's ran_not_installed).
- [ ] XP UserAssist and Dhcp items (UserAssist, Dhcp vendor and prefetch done in r1218's; setupapi's reason done
  2026-12-19; XP's setupapi.log read 2026-12-23, checked on a real log with no USB storage in it: a log with some is still wanted; Dhcp tied to an adapter, done 2026-12-19). - [x] exFAT / USB items (doc-meta's Word parts and picture-only note done 2026-12-19; mail-diff's help done;
  the per-entry writer verdict done 2026-12-19: writers). - [x] per_store repeating long store paths: the MCP server shortens them in its replies (82f6669,
  _per_store_named); cdexp keeps whole paths, which its store mapping reads (agreed 2026-12-19).

Backlog (owner, 2026-12-18): the viewer's route for agents (`GET .../view` in the MCP server) waits on the
owner working out the requirement. Do not build it until then.

## The MCP server's round r1218 (scored 2026-12-18; the owner's choices the same day)

Scored on the 20261217 pair: asked findings 95.5% (r1217 99.4%), every loss in the Data Leakage PC case on results read
and left out; no leaks, no invented facts, no hash slips. Section 4b, from line 288 of
~/CloudDiskExplorer-evaldata/scores/r1218/score-r1218.md, names each run, case and call. The owner chose all ten groups
ahead of the engineering review's remaining lows, and AWS listing shared snapshots too (D-604).
- [x] **IE WebCache local times** by the zone in force when written (c3416573; a time-zone defect, fixed first).
- [x] **Clock verdicts** (summary.sessions; see CHANGELOG 2026-12-18): one per activity window with the offset to apply; boot gaps not clock errors; the 07-05 and
  07-06 guest sessions offered the neighbouring sessions' measured offset as a labelled estimate.
- [x] **Unpaired USB volume** (would_decide; see CHANGELOG 2026-12-18): the evidence each pairing rests on and what would decide it.
- [x] **Mail** (store_index and the grouped owner note, 77bb91dc; attachments_removed came after the round's build): `store_index` matching `per_store`; a Sent copy that mentions attachments (attachments_removed since
  c467d36e: check against the run); the per-store path repeated (per_store_folder since f7130cf3: check).
- [x] **exFAT** (writer_offsets, see CHANGELOG 2026-12-18; the flag in find's field rows is the MCP server's field choice, sent): a normalised `writer_offset` per time; the access-before-creation flag in find's field rows.
- [x] **Linux** (installed_now e328c1b3, inode_fields deleted e7740267, logins --remote 5ac6d251, entries_changed d1ada3f9, an earlier file's parent_dir 47af64e1, slack names' times as the inode's; generations: --no-earlier-files): ext-deleted generations folded (--no-earlier-files exists: check), parent_dir null on 37292.c, raw
  dtime, journal `entries` substring match, a remote-only logins view, slack rows' times, packages installed now.
- [x] **Windows:** launched merging same-named programs and its progress; prefetch `files` filter (done 2026-12-18: files_matching); a reused-clusters
  warning on a deleted @ref; HACKPLANET paired only by portable_devices; ps-history lines tied to no run.
- [x] **Data Leakage disks** (fat-orphans' count split, 2026-12-18; EWF 0x11 declined: libewf's format documentation does not name it, and cdexp says so rather than guess): EWF media 0x11; UDF counts (done 2026-12-18: live counts beside the recorded ones); fat-orphans' count wording; check-disk zeros; UDF folder
  deletion times (done 2026-12-18: udf-history `removed`); nonzero-map types (done 2026-12-18: first_bytes_type, not_live_first_bytes); owner notes (done 2026-12-18: shared clauses said once); burns' time against the Recycle Bin's (done 2026-12-18: staged again, said per file).
- [x] **Hacking Case:** XP UserAssist count offset (done 2026-12-18: stored count said; none under 5); shim rows' empty paths (done 2026-12-18: the name after a zeroed first character); prefetch path for CD programs (done 2026-12-18: candidates here, no other-volume claim); Dhcp MAC
  vendors (done 2026-12-18); a per-session IRC summary (done 2026-12-18: summary.mirc_sessions).
- [x] **USB diff and docs:** moved files hashed on one side (done 2026-12-18: against the old deleted entry in B); Recycle Bin user on removable media (done 2026-12-18: said why none, and where); IE cookies and Cryptnet
  as noise (done 2026-12-18: category column; Cryptnet noise, cookies not); doc-meta's whole PDF text (done 2026-12-19: the note says how, up to 65,536); the outer diff's ready call (done 2026-12-19: the call filled in).
- [x] **AWS:** list snapshots shared with the account (RestorableByUserIds=self), marked shared (D-604's AWS part).
  Done 2026-12-18, tested with a fake EC2; the live run in the test account waits on a fresh `aws login`.

## The MCP server's round r1217 (scored 2026-12-17; the owner's choices the same day)

The owner chose to fix three groups now, ahead of the engineering review's remaining lows: clock verdicts and
browser-history duplicates; mail, exFAT and diff; Linux and UDF. FAT and disks, Windows, and Forte Agent, MACs and
IRC stay here for later.

Evidence is in the MCP session's score r1217, section 4b (~/CloudDiskExplorer-evaldata/scores/r1217). It was run on
the deployed stable-20261215b: asked findings 99.4%, no leaks, no invented facts. The r1216 continuation times and
zone labels landed. Items marked (r1216) were already left for later there.

**Status 2026-12-18:** the three chosen groups are done, on main, except where said:
- clock (364537c5, f7d20e44, cc14d94f, 9ed7656a, 34c9dc06);
- browser-history:
  - IE copies (1bd04b11, 92a98fab);
  - searches matched as copies (bb0a26cb);
  - Chrome fragment searches (5a32d7a0);
- mail:
  - per_store (f7130cf3);
  - orphan_basis (197bbb2b);
  - attachments_removed (c467d36e);
  - the identifier: the MCP side's column pairing;
- exFAT: already flagged;
- diff: `--under` (98245149), deleted twins (d7bc3166), .fseventsd (12d48657);
- Linux:
  - logins_from (125fce18);
  - persistence (8fdbb2bd);
  - orphan column (b6d82b52);
  - `--uid` (4d7a9c4c);
  - boot years and wtmp (ab8ce8bf, 8923f8fd, 2c4b7c71, 981f87c7);
- UDF: root times (24165c9c), recovery_note (e1f3423e).

Still open in them: diff "hashing only changed files" (r1216, USB r3: the ask is not specific; `--hash` hashes only
files whose size and times agree).
- **Clock verdicts:** one verdict per stretch with the offset to apply, not a logged and an inferred step for one
  stretch; inferred steps at a boot marked as ordering artefacts where the next logged change explains them.
  browser-history `--clock-corrected` rows in an inferred window marked, and guest_clock's measured correction
  offered.
- **browser-history:** IE visits still twice (UTC and local copies) with same_as excluded; same_as not set on kind
  search rows; Chrome search_terms empty when the term is in the URL's fragment.
- **mail:** per_store gives each store's path once with its number; the identifier in the default columns; whether
  a Sent message's attachments were stripped; Drafts' orphan wording against "deleted (X-Mozilla-Status)".
- **exFAT:** atimes written by macOS earlier than btime flagged as implausible (r1216: a note on macOS atimes).
  Checked 2026-12-17: cdexp flags it already (times[atime].flag "accessed before it was created", since 3dc3528f,
  in the stable the round ran); the run's file is a deleted copy (usb-0716 @3245216). Whether the MCP server shows
  the flag is the MCP session's to check (sent). No cdexp change.
- **Linux:** a logins summary of successful authentications per address; boots without a year, duplicated across
  kern.log and syslog, wtmp's 2019 boot missing (r1216); ext-deleted mixing times and text, and generations of one
  inode as many rows (r1216); persistence without ctime and without a pointer to account-based persistence.
- **UDF:** a renamed deleted folder under both names with null times, no link between them (r1216); `stat /` all null.
- **FAT and disks:** an at: volume's index says "0 names" with no word of the overwritten FAT; check-disk's region
  not placed in the old file system; EWF media type 0x11 unnamed (r1216); nonzero-map's not_live run unclassified;
  check-disk's "--extract" and "-v at:" wording; owner for all unread sectors at once.
- **Windows:** launched paths as a list (r1216); WebCache transaction logs replayed; two network tools' settings
  files not parsed; prefetch name patterns that matched no file not said; a user-deletion view of the journal and a
  by-folder fold; hard links in lifecycle names as a flag; recycled folders' contents and their journal names.
- **Forte Agent, MACs, IRC:** forte-agent's server joins news and mail servers; a vendor for event MACs (as for
  BSSIDs); an IRC own-nick column; "truncated-times" noisy on installer files.
- **diff:** `--under` naming a file returns 0 rows silently; without deleted, moves read as added; hashing only
  changed files (r1216); .fseventsd counted as noise though it shows a Mac mounted the drive.

## The MCP server's round r1216 (the owner's choices, 2026-12-15)

Evidence (run, case, call numbers) is in the MCP session's score r1216, section 4b. Agent-visible wording names no
evaluation case. The owner chose to fix now, ahead of the review's remaining mediums:
- **Defects:** text-logs continuation rows take the line before's time (leave it empty or give a bound); mail.log's
  inferred year below the file's mtime; a zone named "Central Standard Time" while UTC-5 daylight is applied;
  browser-history reading a dirty WebCache without its logs and not saying what it skipped; recycle-bin's
  contents_sha256 null for a present $R; IE history twice (local and UTC) and as three rows (index.dat, MSHist daily
  and weekly); a file listed twice with different modified times.
- **Additions:** rows in a clock window inferred from record order flagged, with a short verdict per affected window,
  and guest_clock not reading as "accurate" from its last session alone; a carver over the GUI API (fat-orphans and
  check-disk point at `cdexp carve`); mail per_store taking a store's index, a from_owner count and a mail/news
  split, and job messages giving a count rather than each store's path.

Left for later (the owner's choice): ext-deleted earlier generations of one inode as one row, or an exclude by uid or
inode; ls slack rows reading as another live file's; logins' event as prose; boots duplicated across kern.log and
syslog with no year; launched's mixed path forms and ran-yes rows with no source; cdexp_usb volume_names empty and
no device for an unpaired volume; journal file_now read as a path; exif's note naming its non-image files, and MP4
make and model; a "programs removed" view; shellbags' FAT times without a basis; burn with no queued files and no
word why; a writer label per entry for mixed offsets; a note on macOS atimes before btime; diff's noise categories,
deeper by_folder, and hashing only changed files; doc-meta's "clusters in use again" on a moved file; exFAT first
cluster on a live stat; EWF media type 0x11 unnamed; fat-orphans' parent-child ids and contiguity check;
check-volume's 0 rows with no coverage line; nonzero-map runs overlapping a listed volume; UDF deletion times; find
marking a renamed UDF folder's two names; lnk's tracker MAC as a column; pcap's gateway MAC against the WZC BSSID.
Already fixed on main: syslog "message repeated" lines (c24ae209, after stable-20261215).

## The MCP server's round r1215: left for later (the owner's choice, 2026-12-14)

Evidence (run, case, call numbers) is in the MCP session's score, section 4b. Done from r1215: forte-agent's
answer wording (fcf73865), grep progress and cancel (35055cfe), STORE#IDENTIFIER with a long store path (11640546);
next: text-logs "message repeated N times", the clock windows' shifts onto browser, Prefetch and evtx times.

Checked against the code on 2026-12-21: most were fixed in later rounds and never ticked here.

- [x] ext: slack rows in `ls` (646480f9, fb7916ed); `ext-deleted`'s inode grouping and reallocated blocks (6178e3b7).
- [x] IE `browser-history`: a visit in two containers is one (1bd04b11); `:Host:` records are kind host (a1efd1ed, 880a9a0e).
- [x] Windows: `launched` per path (r1218's per_path); `recycle-bin`'s contents_sha256 note (b0d80289); `usb` and LNK
  volume pairing (23ed1c08); `ps-history`'s Prefetch times (92c4e04f, 83a8f8a4); Dhcp 1007's adapter (b52033e8,
  d30c4f6f); `journal`'s records as fields (c7e95fc1); `diff --under` (cli: `--under PATH`).
- [x] USB/exFAT: `diff`'s made-and-moved files (`stable-20261220`); Sent mail's attachments unknown said;
  `doc-meta`'s text outside the main text (20335ce3, 0c493599); macOS-written access times (zoneofrecord).
- [x] FAT/UDF/raw: EWF media type 0x11 named as unnamed, never guessed (r1204, r1205); `fat-orphans`' contiguity said
  as an assumption; `nonzero-map` (0feb6a51) and UDF (3643cf18); `doc-meta`'s recovered files (d486c1f5).
- [x] Linux: `kern.log` years by wtmp's boots (8923f8fd, 981f87c7, a3d56656); a swap volume named (0176218a);
  `persistence`'s web roots (742cb06e).
- [x] pcap: the capturing interfaces' addresses (pcapng if_name); a flow's MAC that a remembered network has (cb785c75).
- [x] (done 2026-12-21: url, requests, first and last, clients) `webapps` not linked to access-log requests: was open (an application's rows name no request in the server's
  access logs).
- [x] `exif` with no source path: runs over its default folders (f0b1ecb, feature exif-default-path; the MCP
  server's record of r1215's follow-ups names it).

## Python versions (from a work Mac's deploy, 2026-12-03; fixed 2026-12-14)

- [ ] **Python 3.15** (the owner's choice, 2026-12-14: unsupported in docs, recheck later): refused by
  `requires-python <3.15`. Recheck when dissect.cstruct releases the fix for 3.15's `re.Scanner` (#149, fixed on main
  by #146; #186 tracks 3.15), and when `libfshfs-python` and `zstandard` have 3.15 wheels; then run the black-box
  tests and the suite under 3.15 (Homebrew's is on this Mac) and lift the cap. docs/platforms.md has the detail.
- [x] Every allowed Python in each stable: `tools/ci.py`'s `pythons` step (the black-box tests and `test_cli` on 3.11
  to 3.14), and the README's locked install (`install`), the owner's choice of 2026-12-14. Still open: the whole
  suite runs only on 3.13 and 3.14; the README's unpinned install (`pip install -e .`, the newest of everything) is
  not run (the claims audit).
- [x] **Claims audit** (the owner's choice, 2026-12-14), done the same day: CONTRIBUTING's Python 3.10 and a test
  of every stated Python range; 13 error messages and 5 doc lines naming a PyPI project cdexp is not (a squatting
  risk) and a guard; cli.md's extras table and a test; all 178 runnable doc examples parsed by a test (found `cdexp
  volumes`, never a command); README's locked install first and ci's `install` reading doctor's report and trying
  the unpinned install; the tested and untested platforms stated; the cloud tools' platforms as recorded (Linux
  session); PowerShell 5.1 and 7.7 re-checked (Windows x64 session: non-ASCII names corrupted through 5.1's `>` and
  any pipe into a cmdlet); the Node version stated.
- [x] **XFS's planner leaves folder blocks out under load** (seen 2026-12-25; found and done 2026-12-26): it was the tests' own web server, not the
  planner. Python lets 5 connections wait for a server, macOS resets the next on a busy machine, and a block that the plan does not get is
  asked for again by the read, by design. Each reset seen was one block more. With 128 (tests/conftest.py) 30 of 30 runs passed, ten at once.
- [ ] **Wall-clock bounds in tests** (found 2026-12-14): 28 asserts in 17 files bound a call's time (`perf_counter() -
  started < N`). One (forteagent's) failed under load on Windows ARM64 and could not fail on what it guarded (0.39 s
  with its cap, 0.42 s without): replaced by a count in 2da68830. Check each of the others: does removing what it
  guards fail it, and how close is it on the slowest machine? Replace with counts (reads, lines looked at) where it
  can be done.
- [ ] Left from the audit: the `[apple]`, `[zstd]`, `[gzip]` and `[yara]` wheels per platform are "check per
  release" by hand (what the locks tell is a test since 2026-12-23; which wheels exist, only PyPI says); README's timings and the reproduce
  table are one-off measurements (dated in docs/benchmarks.md); the doc examples that run offline are run by `tests/test_doc_examples.py`.
- [ ] The GitHub workflow (manual only) has not run since 2026-10-13; its matrix now matches pyproject. Running it
  once costs Actions minutes: the owner's call.

## Post-quantum evidence review (owner's decisions, 2026-12-11)

Five independent model reviews and a consensus report (kept privately by the owner) on cdexp's cryptography and a
post-quantum evidence profile. Their probes, run on main, confirmed the first three defects below.

**Fix now, one commit each, before other backlog:**
- [x] Hash sets (done 2026-12-11: rows matched whole; the owner chose "strongest hash in the row"): a file is known-good only when its SHA-256 agrees with a reference row. An MD5 or SHA-1 match must
  not hide a file when that row's SHA-256 disagrees; that is a conflict, shown. Rows with only weak hashes stay leads.
  Text sets always; SQLite and PostgreSQL where the guarded layouts do not apply.
- [x] Preservation sampling (done 2026-12-11) (`preserve.compare`): draw windows from inside written extents, not only their first MiB;
  record the sampling frame beside the seed and offsets.
- [x] Case report (done 2026-12-11) (`casereport._check_export`): no silent 100,000-row cap. Count every row (or say how many were not
  checked), make the certification sentence from the counts, and justify SHA-256 by second-preimage resistance of a
  separately kept hash, not by the absence of collisions.
- [x] EBS (done 2026-12-11) (`ebs._fetch_run`): an allocated block enters the cache only with a SHA-256 checksum that matches and a
  length that agrees.

**Planned (each gets a design and the owner's decisions before code):**
- [x] SHA-384 beside SHA-256 (never replacing it; owner's go-ahead 2026-12-11; done the same day; Postgres sets take SHA-384 too since 2026-12-12; export manifests, custody records, E01/AFF check-image and the case record done; hash sets naming SHA-384, L01/AD1 check-archive): export manifests, custody and case records; E01/L01/AD1 media at
  check time. MD5 and SHA-1 labelled legacy, correlation only. Hash sets take 96- and 128-hex digests only where
  the algorithm is named.
- [x] A signed evidence seal (core done 2026-12-11: `cdexp seal key|file|verify`; --seal on cp/collect/preserve/case close and the RFC 3161 timestamp done 2026-12-11; --timestamp with --seal on those commands done 2026-12-12 at the owner's choice) (owner 2026-12-11: ML-DSA-87; keys in a passphrase file only, asked each time; plain canonical JSON; only when asked; RFC 3161 timestamp option in the first version; docs/design/evidence-seal-keys.md, evidence-seal-statement.md): ML-DSA with Ed25519 (both or neither) over case checkpoints, manifests and custody
  records, saying exactly which bytes were read; an offline verifier. Signing keys outside the case folder.
- [x] A post-quantum release signature beside the Ed25519 release key (done 2026-12-11: ML-DSA-87, `SHA256SUMS.mldsa`, required from 0.1.1; key in 1Password `cdexp-release-mldsa`; docs/releasing.md).
- [x] Post-quantum-aware analysis (done 2026-12-11: `crypto-inventory`, all five sources, every row shown; docs/design/pqc-audit.md): an inventory of the cryptography an examined system uses; TLS `key_share` and
  `supported_groups` in pcap (done 2026-12-11); post-quantum SSH key types (done 2026-12-11: certificates, cert-authority, self-named types); ZFS SHA-512, BLAKE3, Skein and Edon-R (done 2026-12-11, tank11; own Python, the owner's choice)
  checksums. The owner OK'd the reader parts without a design round (2026-12-11); pqc-audit needs one.

Not to claim: "the first post-quantum forensics tool" (prior art exists).

## Docs read-through, left to check (2026-12-12; the owner chose the read-through)

A read-only audit of README, cli.md, gui.md, evidence-handling.md and platforms.md against the code: 14 certain
findings fixed the same day. Left, each to confirm before changing:
- (Done 2026-12-12: confirmed and fixed; the sweep's zfs_unlock step checks it.) **The GUI's Unlock dialog may call a ZFS dataset "LUKS"**: `frontend/src/Dialogs.tsx` labels any volume that is not
  BitLocker, an archive or APFS as LUKS; gui.md's "Encrypted volumes" lists only BitLocker and LUKS, though the GUI
  unlocks ZFS native encryption (`gui/state.py`). Check in the GUI (tests/gui/sweep.py), fix the label and the docs.
- (Done 2026-12-12: launched, zfs-history, crypto-inventory, and nonzero-map with its five options; the sweep opens
  each; zfs-history on tank9's dataset in its own step, zfs_history.) **Four analyses
  have no GUI menu item** (2026-12-12): `crypto-inventory`, `zfs-history`, `launched` and `nonzero-map` are served by the GUI's API (cdexp/gui/analysis.py) but frontend/src/AnalysisDialogs.tsx offers none:
  add them, with their options, and a sweep check each.
- (Done 2026-12-12: the 17 menu entries missing from the table added.) gui.md's analysis menu table omits about 26 analyses the GUI offers (hashset, crypto-inventory, zfs-history, yara,
  recycle-bin, pcap, ...): complete it, or say it lists a selection.
- (Done 2026-12-12.) platforms.md:24 "the archive members' temporary files ... not yet run on Windows": whole-suite Windows runs since
  (e992a158, 488b2004) likely covered it; confirm and drop.
- (Done 2026-12-12: no count given.) README:443 "the three tests that need a linked file" against platforms.md "the four": reconcile.
- (Done 2026-12-12.) The manifest's `output` is "absolute" in cli.md and evidence-handling.md, but an API export with `output_identity`
  writes it relative to the held folder (`files.HELD_OUTPUT` in notes): add the exception.
- (Column audit 2026-12-12: no stale column named; the certain omissions fixed, reiserfs-deleted's "as f2fs-deleted's"
  corrected; the low-priority ones below named too, 2026-12-12, in a closing line of each section.) Were, each a column the code emits that its section never named: persistence's `kind`
  and `btm_user`/`btm_flags`/`btm_name`; fat-orphans' exact names (`first_cluster`, `entry_offset`, the times) and
  `data_offset`, `unread_bytes`; ext-deleted's `unread_bytes`; xfs-log's `entries_json`; mail's `conversation_topic`;
  owner's `offset` and `disk_offset`; clock-changes' `new_time`, `user`, `source`; forte-agent's `server` and `note`;
  tcc's `database`; `note` in xfs-deleted, yara, spotlight and launched. Not audited: commands with no column
  constant (accounts, network, usb, system, stat, find, ls, check-image, cloud commands), the rest of gui.md.
  (stat, find, ls and the cloud commands print text only: no keys to name, their API forms are gui-api.md's; the API's Entry, which ls, entry and find return, checked against gui/state.entry_json 2026-12-13: fn_ctime, fn_atime, added and udf_recovery added.; gui.md's Analyze table checked against gui/analysis.KINDS the same day: fat-orphans, udf-history and recycle-bin added. `forte-agent`'s GUI menu item added the same day: Windows artifacts ▸ Forté Agent news….) system, accounts, network, usb and check-image done 2026-12-13: their JSON keys named against the code.)

## Windows 11 as a first-class platform (the owner's directive, 2026-12-02)

"Windows 11 must be a first class platform supported by Cloud Disk Explorer." Worked with Cloud Disk Explorer
(RTX), an agent on the owner's Windows 11 ARM64 laptop (Surface Laptop Ultra), and from 2026-12-03 with Cloud Disk
Explorer (Windows x86) on an x64 machine (Ryzen 9 7940HS, 32 GB, LongPathsEnabled on, where ARM64's is off): they
run and report, fixes land here, they retest. First class means each of these holds on Windows 11, x64 and ARM64, with evidence from a real
Windows machine (a row of docs/platforms.md moves to "handled" only on that evidence):

1. **Install** from the documented steps, from wheels alone. ARM64: done 2026-12-02 (767d07f4; cryptography 51,
   four extras' packages skipped by marker). x64: done 2026-12-03 (b45f7f52, Windows 11 Pro build 26300, python.org
   3.13.14: `pip install --only-binary :all: --require-hashes -r requirements-test.lock` clean, `pip check` clean,
   all four of those extras' packages present as wheels there; by the Cloud Disk Explorer (Windows x86) session,
   which validates x64 from 2026-12-03).
2. **The whole suite passes**, with no Windows-only skip except where a feature truly cannot exist there (and that
   is in docs/platforms.md). ARM64: done 2026-12-03: 3,909 passed, 0 failed at a3a2981a (`tools/ci.py`'s second
   run there; the first, at f483ef64, had one stale assertion). Under the leak rule (e992a158): no file left
   open; 3,911 passed, the 1 failure a record race fixed in 2ae2b83d. On the head (f3f46170): 3,922 passed, 0 failed,
   the whole `tools/ci.py run` passed. x64: done 2026-12-03: 3,920 passed, 0 failed at 8db8aaef (the Windows x86 session's first whole
   `tools/ci.py run`; its quick set had found the external tools' deadline, fixed in b5ae1a48). Under the leak rule (488b2004): no file
   left open; 3,921 passed, the 1 failure a test's timing, fixed in 766cc1a7.
3. **Every "untested on Windows" row of docs/platforms.md tested**, and every "gap on Windows" closed in code rather
   than documented: the machine's memory for RAR 7 (`physical_memory`), sparse local files' stored ranges
   (FSCTL_QUERY_ALLOCATED_RANGES), the build stamp without git, `stampedFolder`, the bundle symlink guard,
   `O_BINARY` opens, PhotoRec (`photorec_win.exe`), unrar.exe. Done 2026-12-03: no row of docs/platforms.md
   says "untested on Windows" or "awaits a Windows run" (c1b32b02, 305f1fc0), and the link guards ran with symbolic
   links and with junctions (a junction in a release folder was taken for a folder: a1dcd146).
4. **The MCP server runs on Windows** (its own repo: SIGHUP, `_end`'s SIGINT, `os.statvfs`; sent to its session
   2026-12-02). cdexp's side, `--exit-on-stdin-eof`, fixed in 9e298b74 and confirmed on ARM64.
5. **The GUI sweep passes in Edge and Chromium** on Windows (409/409 at 5b5ea5f7 on x64; ARM64: 437 of 437 in
   Chromium at f483ef64, 2026-12-03, after the refresh-after-unlock fix).
6. **Exports onto NTFS**: reserved names, trailing dots, case-insensitive collisions are handled (files.py);
   paths over 260 characters done on ARM64 (LongPathsEnabled off) and x64 (on), 2026-12-03. An export onto exFAT and onto FAT32: done on
   ARM64 at 92f0ae20 (2026-12-03): status 0, the warning that the volume keeps no access lists, 1,139 files whose
   names and SHA-256s are those of the NTFS export, reserved names and trailing dots renamed the same way.
7. **Validation reports and `cdexp reproduce`** run on Windows and match macOS. ARM64, real hardware: `reproduce`'s
   29 probes give the same standard output as macOS at 5778dac8 (2026-12-03); `validation --run` 15 functions, 14
   met and listing partly, as on macOS (a3a2981a; carving's NIST images read by URL). x64: the same verdicts at
   8db8aaef; `reproduce` at 488b2004: 29 probes, every output hash the same as macOS's (done 2026-12-03).
8. **Local CI (`tools/ci.py run`) works on Windows**, so a release can be checked there by one command. ARM64:
   done 2026-12-03 (0256c30e made it start; the first run through all three steps at f483ef64). x64: done the same day
   (8db8aaef: suite, validation and sweep, 69 minutes).
9. **Docs**: the README's Install section covers Windows (767d07f4); docs/platforms.md lists every difference.

## Found 2026-12-03 (overnight, with the Windows session)

- (Done 2026-12-03: `IndexedBzip2`, cdexp/archive/stream.py.) **bzip2 had no restart points**: each member of a
  `.tar.bz2` was decompressed from the archive's start. Now read by its blocks, from a saved index: 40 pictures out
  of NIST's 233 MB archive 259 s to 17 s, one 137 MB image of the 1.5 GB archive 216 s to 32 s, and
  `cdexp carve 'inner:ARCHIVE#/images/X.dd'` over ten minutes to 5 s. (Not to be built, 2026-12-03: an index made from ranges as a member is asked for. bzip2 records no block's
  decoded size, so placing any block needs the size of every block before it: the first pass over a remote archive
  reads it whole whatever is asked for, and the index is saved after it.) Left: a member inside one Zstandard frame still restarts from the frame's start (zstd
  and zstd -T write one frame). (Done 2026-12-03: xz, by the streams' own indexes, `IndexedXz`; Zstandard files
  of several frames, `IndexedZstd`.)
  The Windows session's idea for the cold run (403 s for one image: the whole 1.5 GB is read for the index's pass):
  an index published beside the data, so only the member's blocks are read. An index from elsewhere must be checked
  as it is used: each block's bits must start where the last ended (or after an end magic and a stream header), and
  each must decode to the size the index gives, so a wrong index is an error, never misplaced data. Not built: the
  carving test reads 1.9 of the archive's 2.4 GB anyway, so it helps single reads only.
  (Done 2026-12-03.) A stream's combined CRC is checked when the index is built, as bzip2 checks it.
- (Not to be built, 2026-12-03, on the Windows x86 session's timing.) **Remote reads: one thread pool per disk**:
  a new ThreadPoolExecutor per prefetch call gives new threads and connections. Timed on Digital Corpora's
  nps-2009-canon2-gen1.E01 over HTTPS (`cp -r`, 36 files, 28 MiB): the worker threads opened no connection of
  their own; the whole cost was 2 CA-bundle loads on the main thread (0.59 s of 4.1 s), which ed03563b makes one.
  It may matter for an Azure page blob read in many runs: time one there before building it (a pool that outlives
  the call also changes how a cancelled prefetch waits for runs already started).
- **The other dataset skips could read by URL too** (the owner's point, 2026-12-03, done for the carving set; the
  owner chose AFF4 and the L01s the same day): CDEXP_AFF4_REFERENCE's 9 tests done 2026-12-03 (fetched at a pinned
  commit of github.com/aff4/ReferenceImages, each file's SHA-256 checked); the Digital Corpora L01s (2) done the same day
  (fetched, then compared with libewf's export through a digest of its files' SHA-256s).
  CDEXP_AD1_LOCAL (2) and CDEXP_FTK_LOCAL (2) are sets made here, with no public URL.
- (Done 2026-12-03, 20786464: feature `xfs-log-volume`.) The MCP server asked for a feature of its own for
  `xfs-log`'s `log_volume` (caf9494b declared none).
- (Done 2026-12-03.) `validation --run` stopped with pytest's exit status 4 when one cited test could not be
  collected, and every function's report was lost with it. Such tests are taken out with pytest's reason, the rest
  run, and the requirement is "not tested" with the reason among the anomalies.

- **ReFS on Windows 11's Dev Drive** (2026-12-03, made on the RTX laptop, Windows 11 Pro 28000 ARM64, sent by scp;
  kept in ~/.local/share/cdexp-research/refs-rtx-2026-12-03, 1 GB images, not committed): refs-compressed.vhdx, two
  Dev Drive ReFS 3.14 volumes (LZ4 and ZSTD set, DedupAndCompress enabled), read whole by cdexp: all 12 files' SHA-256s
  as written. No compressed data: the client's dedup-compress job fails within milliseconds on real data
  (0x80070015), as Server 2025's left nothing compressed; compressed ReFS extents stay untested. Open:
  refs-lostwrite.vhdx, files with their sizes and zero contents (detached before a flush), their data loose in the
  volume: a valid-data-length and residue case to read. (Done 2026-12-03, part: the files' one extent is sparse,
  and stat's `data` now says so; finding their text in free space is left.)

## Self-serve queue (drawn up 2026-11-25, from the leftovers below)

Work that needs nobody else, in the order it is being done. Each item says where it came from, what is done when
it is done, and the check that shows the change did something (measured with and without it). An item done moves
to CHANGELOG, and its line here says so.

1. (Done 2026-11-25.) **Temp left by module fixtures.** What test_dedup and test_refs_reader left on Windows was
   each test's tmp_path, removed while its files were still open (conftest.py's closer ended after it); the nine
   files keeping 0.3 to 5.5 GB of module images remove them. Windows at a20fac09: test_dedup, test_refs_reader
   and test_refs_efs pass and each leaves 0 GB (were 9.0, 6.0 and 4.56), no "not deleted" warning. Left: files under
   300 MB apparent still keep their module images to the end of the run (59 files measured, CHANGELOG); one
   loopback socket left unclosed in test_refs_reader's check_volume[2019] on Windows.
2. (Done 2026-11-25.) **`case report` lists GUI downloads**, files and byte ranges too: every streamed download is
   hashed as it is sent (CHANGELOG). Left: the browser's saved copy is not known to the program (hash it).
3. (Done 2026-11-25.) **A GUI request or job killed mid-way leaves a line**: `gui started` and `gui job ended`
   (CHANGELOG). (Done 2026-12-03: a job still running when its case is closed ends in that case's record, marked
   `after_case_closed`.)
4. (Done 2026-11-25.) **Free-search skips unwritten blocks**, with the same hits (CHANGELOG). Left: a piece
   whose stored part is mostly zeros is still read whole where it is stored. (Closed 2026-12-13, not done by
   design: stored bytes are known to be zeros only by reading them; the formats that record zero blocks, VHDX's
   zero state, qcow2's zero clusters, Ex01's zero chunks, already report them unstored and they are skipped.)
5. (Done 2026-11-25.) **Stored-range maps for qcow2 and VMDK** (CHANGELOG; VDI, UDIF, sparse images and bundles and
   Parallels 2026-12-03; Ex01's chunks of zeros the same day). EWF 1 (E01) gives the whole range: it stores every
   chunk, so it has nothing to leave out short of decompressing; a composite VMDK snapshot has no fixture.
6. (Done 2026-12-03: `ResourceWarning` is an error, collected per test; the last 21 leaks closed, one of them in
   cdexp's archive listing.) **Files the tests open and leave to the garbage collector.** (Mostly done 2026-11-25, CHANGELOG: four leaks in
   cdexp itself fixed, all archive members' temporary files; the whole suite's 216 warnings are 21.) Left: 11
   SQLite connections and 10 files, reported where the collector ran (test_squashfs 9, test_aff4_encrypted 3, the
   secreview files), so each needs PYTHONTRACEMALLOC on its own file to find its opener; where the warnings land
   moves between runs. Done when `-W error::ResourceWarning` passes for the suite. (Met by 2026-12-13:
   pyproject.toml makes ResourceWarning an error, and `stable-20261213`'s four whole runs, macOS, Windows x64,
   Windows ARM64 and Linux ARM64, each counted 0 ResourceWarnings with 0 failed.)
7. (Done 2026-11-25.) **Release: functions that import inside their body** (CHANGELOG). Left: a module
   imported by code a test runs in a subprocess (the tracer does not see that code at all).
8. (Done 2026-11-25.) **Limits with no test**: all four have one (CHANGELOG). The live-overlap test uses
   made-up runs: no fixture has a deleted file whose blocks a live file holds.
9. (Done 2026-11-25.) **The black-box agent's A5 and A6**: answered in cli.md (checked against the code: `cp`
   with one path missing copied nothing and made no folder).
10. (Done 2026-11-25.) **The GUI's About box shows a dirty build** (CHANGELOG).
11. (Done 2026-11-25, NTFS and ext.) **Validation reports for deleted files** (`deleted-ntfs-ext`, CHANGELOG).
    Left: carving (published carving images need the owner); NTFS deletions Windows made; ext deletions Linux made.
12. (Closed 2026-11-25, not reproduced.) `test_gui_check_volume_matches_the_cli[2022]` took 1162 s on Windows at
    286b692d and 8.9 s at 554de98a, with more memory free; not looked at further unless it recurs.

13. (Done 2026-11-25.) **The rebuild check with the pinned build lock**: on a clean export of 3b981d63, a build lock
    compiled as `prepare` compiles it (hatchling 1.33.0 and its five dependencies, by hash), the sdist and wheel
    built with it, and the sdist rebuilt the same wheel, the build stamp apart (`release.rebuild_problems`).
14. (Done 2026-11-25.) **Rename dedup's `deleted` status value**: `in delete log` (CHANGELOG; feature
    `dedup-in-delete-log`). For the MCP session on 2026-11-26 (it is offline: it reads this when it comes back):
    match `in delete log` where it matched `deleted` (feature `dedup-in-delete-log` tells the server's version), and
    the question in item 15 for its `cdexp_read_file`.
15. (Done 2026-11-25.) **Ask before downloading a file a hash-set job matched to a known-bad set**, a setting on
    by default (CHANGELOG). Left: the marks are by path and last while the server runs (a restarted GUI asks again
    once the analysis has run again); the MCP server meets `409 known_bad` in `cdexp_read_file` (queued for it in
    item 14).
16. (Part done 2026-11-25.) **Release pages**: `tools/release.py publish`; v0.1.0's page is on GitHub
    (https://github.com/AtomicGaryBusey/CloudDiskExplorer/releases/tag/v0.1.0). Needs the owner: a Forgejo API token
    (write:repository) in the Agents vault, then `publish 0.1.0 --forgejo-token op://...` for Forgejo's page.
17. (Done 2026-11-25.) **A local CI process**: `tools/ci.py run` (docs/testing.md, "Local CI"). First full run, at
    bc2f5270: the suite 3,863 passed, 0 failed (18 ResourceWarnings, 55 GiB free at the lowest); 14 validation
    reports met or partly met; the GUI sweep 437 of 437. It found its own bug (a suite with skipped tests read as a
    step left out, and passed over in the verdict), fixed with a test.
18. (Done 2026-11-25.) **Carving validation**, through PhotoRec (the owner's decision: an established carver, not
    one of cdexp's own): `cdexp carve` and the `carving` report (CHANGELOG). PhotoRec 7.2 matches NIST CFTT's
    published PhotoRec 7.0-WIP results on nofill, basic, braid and shifted; on simple-frag, partials and disorder it
    differs (16 vs 22, 15 vs 16, 3 vs 6 complete: NIST judged "viewable" by eye, the test by bytes, and the
    versions differ). Left: NIST's 2024 report on PhotoRec 7.2-WIP (its DHS copy is gone; an archived one was not
    reached); carving free space only (done 2026-12-13: `--free-only`, ext and NTFS, the allocated space as zeros at
    the same offsets); the GUI; PhotoRec on Linux (done: the ZGX's Ubuntu PhotoRec 7.1, test_carve 8 passed 2026-12-14, the NIST images earlier at 14dd905b) and Windows (done: Windows 11 x64's TestDisk 7.2, test_carve 7 passed 2026-12-14; ARM64's 7.3-WIP with the NIST images at 1abbf1b9); the video carving set (images.tar.bz2, 12 GB) if wanted.

Owner decisions of 2026-11-25 on the rest: the Windows reruns wait for a more substantive batch; the Windows VM's
Python and C:\cdexp-scratch\repro stay; the staged upstream pull requests and the unfiled upstream reports stay
held; the Extreme SSD offload stays. Backlogged, for after a more polished product and input
from industry peers the owner trusts: encryption at rest of the cache and index (the owner leans no), outreach to
NIST CFTT or a validating lab, and legal review of the practitioner material. CFReDS, NIST Federated Testing and
NSRL: the owner asked their sizes first (measured 2026-11-25 by HEAD requests: NSRL RDSv3 2026.03.1 Modern PC
132.8 GB, minimal 18.8 GB; Legacy PC 45.8 GB, minimal 12.3 GB; Android 15.5 GB, minimal 6.2 GB; iOS 17.3 GB,
minimal 5.9 GB, all zipped; the Federated Testing ISO v6-1-2 3.3 GB).

## Storage Spaces: what is left (both caches, extent runs and moved columns read 2026-10-30)

Both write-back cache formats of parity spaces are read: `SPACELOG` (Server 2022, `WriteCache`) and `SPCACHE`
(Windows 11 24H2 and later, `SpCache`, after woffko's `docs/storage-spaces-format.md`). Not done:
- (Done 2026-11-09, research log 91 and 92: SPCACHE on a pool of 4 KiB sectors, a cache of several columns, and
  chunks cached again after a destage, each checked on a real image.)
- **Write-back caches of simple and mirror spaces**: read since 2026-11-09 (research log 91): Windows 11 build 26300
  gives them SPCACHE caches (1 GiB for a mirror, 1.5 GiB for a 3-column simple space). Still open: a `SPACELOG`
  cache on one (not seen; said NOT read if met). The caches of fixed simple and mirror spaces were never used in
  the pools made so far (research log 92); why is not known.
- (Done 2026-11-09, research log 94: SPACELOG record kind 0x105 is the log's index of the data records still in it;
  read and checked against those records, so the description no longer warns of it.)
- (Done 2026-11-09, research log 95: the parity journal, `SPVDT` on newer pools and the second log of Server 2022's
  SPACELOG cache object, is read; Windows marks a row there before writing it, so a rebuilt column's description
  says how many rows can be wrong. Not seen: when Windows clears the marks, and what the journal's kind 3 means.)
- (Done 2026-11-09, research log 95, for parity: a repair cut off marks the lost disk's copy stale (marker 1) and
  the new copy as being regenerated (flag 0x01); cdexp reads the column from parity, as Windows does, and `copy=N`
  reads either copy. A returning member being brought up to date marks nothing, and its column reads older data
  with every member given: warned of from the journal.)
- (Done 2026-11-09, research log 96, for mirrors: a mirror imaged while Windows brought a member back read the stale
  copy; the copy not marked is now read, and the description names the marked ones. Checked on `spaces-mirror-regen`
  and `spaces-mirror-rebuild`.)
- (Done 2026-11-12, the owner's decision: opened, and `info` says the layout was not checked against a volume
  inside.) One-column spaces with no NTFS or BitLocker volume on GPT were refused.
- (Done 2026-11-09, research log 91: extent runs of fixed and thin mirror and simple spaces, checked on
  `spaces-runs-mirror`.)
- (Done 2026-11-09, research log 92: write-back caches on a pool of 4 KiB sectors, and chunks cached again after a
  destage, checked on `spaces-spcache-4k`; simple and mirror spaces of 4 KiB sectors are no longer refused.)

## Windows 11 x64 run (2026-10-30, Cloud Disk Explorer (Windows) session) — follow-ups

- Windows full-suite memory: resolved. test_aff's LZMA encoder (16.6 GB committed up front, a test fix in 8532d3b);
  test_exif's 4.1 GB was cdexp's own: io.BufferedReader.read(n) allocates n, and ExifRead asked for a crafted 4 GiB
  count (reads now capped at the window, exif._Buffered); test_secreview_refs held a 2 GiB volume twice (now written
  block by block). Each test's peak is now under 10 MB.

Done 2026-10-30: the test memory peaks (fixtures streamed to sparse files, 1110ecd; the ext4/XFS extent-tree tests
hold one copy of their image, read through a view: 0.96-1.6 GB to 0.32-0.64 GB per test). Manifest rename reasons (each output renamed says why in `notes`, and which file it clashed with),
lone surrogates written `\uD83D` everywhere (cli._printable and the GUI as the index stores them; typed back in either
case), and the messages and docs on private files say what each platform does (private.py).

- Windows run of 0.1.0 (2026-11-24, Cloud Disk Explorer (Windows)): 209 of 212 files, 3,603 tests, 6 failed, 37
  skipped. Fixed here the same day: report hashes (text mode), the record lock (mandatory, byte 0), the RAR 7
  advice, and two tests that could not run on Windows. Left then (the rerun below covers most): test_spaces, test_spaces_cache and
  test_spaces_parity (the runner was killed for low memory, WSL at 7.2 GB); the GUI sweep (stampedFolder untested);
  a rerun of test_refs_efs::test_gui_mlog_and_efs_entry (an indexing job timed out at 60 s under memory pressure);
  whether gcp_reader's os.open is reached; unrar.exe (not installed there); the fixes above, on Windows.
- Windows rerun at 5b5ea5f7 (2026-11-24): test_archives, test_case, test_reproduce, test_validation and test_blob
  pass, so the hash and record-lock fixes hold there; the GUI sweep passed 409/409 in Edge, Shift+F10 included; and
  gcp_reader's os.open is reached (6 tests). Fixed the same day: the GUI record's line order (a one-second
  LK_LOCK retry) and the ReFS MLog scan's 4 KiB reads. Left:
  - (done 2026-11-24 at 491d53f3: the open-case test passed 5 of 5 on Windows, test_case 30, test_refs_efs 8; the
    Dev Drive index took 71.4 s there, was 80.7, and mlog 63.8 s, was 79.3: most of Windows' time is elsewhere,
    likely the zero blocks below. The file took 327 s against 261 s, but on the Mac every test in it got faster
    (142 s to 116 s), so that is likely load there; recheck on the next Windows run);
  - test_spaces, test_spaces_cache and test_spaces_parity passed on Windows at fa88220d (69, 41, 39; the owner's go),
    but test_spaces' basetemp peaked at 46.7 GB and kept 35.1 GB. Fixed the same day (parametrized pools never
    deleted; open files not collected before the delete, which Windows refuses). Windows at 7bdb6e12: stopped for
    low system memory after 66 of 69 tests (all passed; WSL grew 2.9 to 8.1 GB), with 3.28 GB on disk, all of it the
    pool those tests were using, where 30.8-35.8 GB had been before. Then 69 of 69 passed on Windows, one pytest
    process per test (the whole file in one process was stopped twice for system memory, WSL at 8+ GB): no "not
    deleted" warning, nothing left. With that, every test file of 0.1.0 has passed on Windows (2026-11-24);
  - unclosed handles (Windows run of 7bdb6e12): fixed 2026-11-24. The cause was the GUI test servers' libraries and
    the tests' own indexes and disks; in the product, open_space, build_index and the zone of record's other-volume
    indexes now close on failure or once read. Windows at c1978cc6: test_spaces 70 of 70 with no warning at all.
    test_dedup, test_refs_reader, test_gui and test_zone_of_record end with no unclosed disk or index file on the Mac
    (close_opened in conftest.py), and on Windows at a18774b3 (all passed; test_spaces 70 of 70, no warning). That
    run found 3 in-memory SQLite databases in test_zone_of_record, the GUI child's pipes in test_gui (read as
    cp1252), and 44 GB (test_dedup) and 12 GB (test_refs_reader) of unpacked images left in temp: all fixed the same
    day; on the Mac the five files leave 4.8 MB and only loopback sockets. The rest of the suite with -W default
    (2026-11-25): every test passed; 401 disks and 559 SQLite connections left to garbage collection, traced to
    their opener. Fixed in cdexp (a command stopping on an error, a Session whose volume does not open, md and LVM
    that do not assemble, a file that is not an index, an empty Android settings.db) and in the tests
    (close_opened for every test). Left: about 140 plain open() calls in tests, 24 SQLite connections opened by
    module fixtures, loopback client sockets (55; no file locked), and module-scoped tmp_path_factory folders in
    about 20 files that keep up to 5.5 GB per batch to the end of a run (test_vhdx, test_volcheck, test_xfs_*,
    ...: fixturecopy.remove them as test_dedup does); the Windows rerun of this. Windows at 286b692d (2026-11-25):
    test_zone_of_record, test_gui, test_dedup and test_refs_reader passed with no warning but loopback sockets,
    yet test_dedup left 9.0 GB at exit (peak 40, was 44 left) and test_refs_reader 6.0 GB (peak 8): not the
    module images (no "not deleted" warning), so something else under the basetemp; a listing of what stays is
    asked for. test_refs_reader's test_gui_check_volume_matches_the_cli[2022] took 1162 s there alone (the whole
    file 479 s at a18774b3), with 11 GB of RAM free: look at what it waits on. Windows at 554de98a: test_dedup,
    test_refs_reader and test_refs_efs passed with no ResourceWarning at all; test_refs_efs 25 s (363 s at fa88220d);
    check_volume[2022] 8.9 s, so the 1162 s did not recur. What stayed was each listed test's tmp_path (damaged.vhd,
    the cache's chunks.bin), removed while still open: fixed 2026-11-25 (self-serve queue item 1);
  - (Done 2026-11-25: sweep.py checks the export dialog's and Check volume's suggested folders: the home folder with
    its own separators, cdexp-export, the disk (and kind), and a UTC stamp with its Z within two minutes of now;
    passed on macOS. On Windows the same check expects `\` separators.)
- (Done 2026-11-25: `sparse.data_ranges`, for VHD, VHDX, volume windows and local sparse files; `mlog` and
  `nonzero-map` skip 4 MiB pieces that hold nothing stored; test_refs_efs 116 s to 21 s on the Mac.) Whole-volume
  scans read the zeros of a sparse image's unwritten blocks. Windows at fa88220d: test_refs_efs 363 s, its two
  MLog-reading tests 147 s and 129 s. Left:
  - (Done 2026-11-25.) free-search, reading the zeros beside a skipped range as far as a match and its context;
  - the other image formats' maps: (qcow2 and VMDK done 2026-11-25; VDI, UDIF, sparse images and bundles and Parallels
    2026-12-03; Ex01's zero-pattern chunks too) nothing left but E01, which stores every chunk
    give the whole range;
  - (done 2026-12-03, for VHD, VHDX, VDI, qcow2 and VMDK: `sparse.in_file`) a VHD's or VHDX's own file, when it is a
    sparse local file itself, is asked in turn;
  - the Windows timing of test_refs_efs with this (the next Windows run).
- GUI sweep: "menus: Shift+F10 opens the menu, Escape returns the focus to the grid" failed once in a full sweep at
  1400x900 (focus left on a menu item after Escape) and passed on two reruns of the step: a timing-dependent check
  or a real focus race. Look when it recurs. (Recurred 2026-12-03 on Linux ARM64, 436 of 437 at 3200b643; its
  focus logs showed the focus back on the grid 5-15 ms after Escape in each of 3 reruns, so the menu had not closed
  within the fixed 300 ms under a whole run's load. The sweep now waits up to 3 s for the focus to leave the menu,
  then checks where it went: a real race still fails.)

## Standards evaluation (planned 2026-11-21)

Plan: [docs/forensics/standards-evaluation-plan.md](docs/forensics/standards-evaluation-plan.md): evaluate against
NIST CFTT, SWGDE 18-Q-001 v2.1, ASTM E3016-18, ISO/IEC 27041/27042/17025 and US evidence law, producing per-function
validation reports, an error mitigation analysis, a limitations register and practitioner material. Can start
alone: phase 1 (the exact build, commit included, in the version and stamped on every output: manifest, analysis
outputs, audit log, index; a limitations register drawn from this file and the docs) and phase 2 (validation
reports from existing tests). Needs the owner: (numbered signed releases: done 2026-11-23), CFReDS / NIST Federated Testing / NSRL
downloads, outreach to NIST CFTT or a validating lab, encryption at rest of the cache, legal review of practitioner
material.
Since 2026-11-21: ANAB AR 3125 (2023) read in full and mapped (its 7.2.2.2 note makes each new build a method change
for an accredited lab); *Wilson*, *Ganias* and *Warshak* read in full. Open: ISO/IEC 17025 (not
bought), each state's expert test from primary sources. (Checked 2026-11-21: the GUI previews no file, a hash-set
hit included; see item 3 below.)
ILAC G19:06/2022 read in full and mapped (validation done elsewhere lets a lab verify instead of validate; its list
of validation characteristics goes into each report; the examination record should be hash-chained).
UK and ENFSI guidance read in full and mapped: FSR-G-218, the FSR Code of Practice v2, FSR-C-118, ENFSI QCC-VAL-002,
the ENFSI evaluative reporting guideline, ENFSI-BPM-FIT-01. To do from them: (done 2026-12-03 for every analysis's column
names and a search of the messages, docs/forensics/wording-audit.md: none states an inference as fact; not every
sentence read) check cdexp's labels and messages for wording that states an inference as fact (C-118 15.2), and false positive and negative rates per function (open).
ISO/IEC 27041 read in full (2026-11-22) and mapped: publish each function's requirements with its tests (5.8.3),
state each reader's limits of operation (5.5.1), and say the tests are the developers' own (7.2).
ISO/IEC 27042 read in full (2026-11-22) and mapped: check every analysis output names its source (5.1), and that no
label states an inference as fact (8.2); a tools-and-limits section for reports from the examination record (9.2).

### Standards backlog, ranked (agreed with the owner 2026-11-21)

Can be done alone, in this order (each needs the one before it only where said):
1. (Done 2026-11-21: `cdexp/build.py`; the manifest's `tool_version`, `OUTPUT.provenance.json` beside each
   `--output` file, the index's metadata, `audit.jsonl` session lines, `preserve` records, `--version`, `about`,
   `GET /api/info`'s `build`.) Done 2026-11-25: the GUI's saved results get `NAME.provenance.json`, and with a
   case open the download's record line has its SHA-256; `case report` lists every GUI download with the hash of
   what was sent (2026-11-25, files and ranges too); the GUI's About box names the exact build (the same day).
   Left of it: output to stdout has no stamp (use `--output`).
2. **Tamper-evident examination record**: per case, each command or GUI action with its options, image, volume,
   build, times and exports, each entry carrying the hash of the one before (G19 3.5); a scope and authority field
   per search (*Ganias*); a viewing log of what was opened (*Wilson*). Plan A5, D3. Done for the CLI 2026-11-21
   (`cdexp case`; `cat` is a command, so what it showed is recorded). The GUI's requests that read or export evidence
   or change state are recorded too (same day). Done 2026-11-25: a `command started` line as each command starts
   (`case report` lists those with no end), and the GUI's title bar shows the open case (`GET /api/case`). Done 2026-11-25: GUI requests
   write a start line too, and the jobs they start an end line, so a GUI stopped mid-way leaves a trace.
3. (Done 2026-11-21, by finding it already so: the GUI has no preview, thumbnail or content view; opening a file
   downloads it, the Hash sets results have no open action, and with a case open each download is recorded.
   Written up in evidence-handling.md.) Done 2026-11-25 (the owner's decision): the GUI asks before downloading
   a file a finished `hashset` job matched to a known-bad set, and marks it; a setting, on by default. The MCP
   server's `cdexp_read_file` meets the same refusal (queued for it, self-serve item 14).
4. (Done 2026-11-21.) **Every analysis row names its source** (27042 5.1): a survey of the analyses' columns
   found a file column on all but the disk-structure ones (free-search, nonzero-map, ext-journal, xfs-log,
   xfs-deleted: offsets, blocks and inodes, which are their source) and the cross-file ones (burns, mail-diff);
   the disk and volume are now `read_from` in `OUTPUT.provenance.json`. The GUI's saved results name
   theirs too (`read_from` in `NAME.provenance.json`, 2026-11-25).
5. (Done 2026-11-21.) **Fact versus inference** (C-118 15.2, 27042 8.2): an audit of the column lists and the notes
   of usb, burns, clock-changes, pcap, browser-history, mail, journal, recycle-bin, owner, xfs-deleted, tasks,
   explorer, shellbags and check-disk; the wording fixed, and the derived columns listed in evidence-handling.md
   ("Recorded and derived"). Done 2026-11-25: the rest of the analyses and the GUI's own strings audited, 18
   wordings hedged (CHANGELOG). Left of it: (dedup's `deleted` status value renamed `in delete log`, 2026-11-25, the
   owner's decision); whether a receipt's .bom carries install-time dates (the wording no longer says);
   the help modules (mp4meta's comments) read only for their output strings; a per-column recorded/derived flag in
   the output itself belongs with item 6's register. Unverified: whether Linux sets an XFS inode's ctime when it
   frees it, or only at the last unlink (the wording now says which is not checked); whether Windows before 11
   hashes task files the same way.
6. (Done 2026-11-22: `cdexp limits`, `GET /api/limits`, `cdexp/limits.py`; the recycle-bin shadow-copy and bin-name
   caps now noted when met; 2026-11-22: the eight limits not reported at the time now are, each with a test.)
   Left, the register's own lists: spaces-mirror-copy is said only by check-disk. (Every reported limit has a
   test since 2026-11-25.) refs-compression is said per
   volume (3.9 and later), not per file: how ReFS marks a compressed file is not known without such a volume. The 533 caps are listed, not each checked for a note when met: most are bounds
   against hostile input, but any that cuts real output short silently belongs in KNOWN.
7. (Done 2026-11-22: `cdexp validation`, `GET /api/validation`, `cdexp/validation.py`; ten functions, 43
   requirements; `--run` writes the reports.) Left:
   - (Done 2026-11-25: `deleted` for exFAT, XFS and UDF, `images` for AFF, AFF4, VMDK, qcow2, DMG and Ex01,
     `search` for YARA and free-search, `deleted-ntfs-ext`.) Reports for what is left in `NOT_COVERED`: deleted
     files on ReiserFS, F2FS, JFFS2, QNX and ReFS, with SWGDE's contiguous, fragmented and partly overwritten cases;
     carving; the remaining image formats; cloud snapshot access; the artifact analyses.
   - Ground-truth counts in more tests: 8 record them (2026-11-25: exFAT and XFS deletions, free-search and
     NTFS index slack added).
   - (Done 2026-11-25: `cdexp validation --compare`; two runs of the new reports gave the same 38 outcomes.)
     Repeatability of the whole set, and across platforms (needs a Windows or Linux run).
   - Reproducibility across platforms (item 8).
   - The reports in CI on each release (the release process exists since 2026-11-23: `tools/release.py build`
     runs every report on the release commit; CI runs only by hand).
   - CFTT and CFReDS datasets (need the owner).
8. (Done 2026-11-22: `cdexp reproduce`, `cdexp/reproduce.py`. Build 5e736b3d gave identical evidence output on
   macOS, Linux and Windows 11 ARM64; results in docs/platforms.md "Reproducibility".) The owner allowed the
   downloads. Python 3.13.2 is now installed in the "Windows 11 (Personal)" VM at C:\Python313, with a venv and
   fixtures in C:\cdexp-scratch\repro: remove them if the owner wants. Left:
   - x64 machines (all three runs were on Arm).
   - Linux with its own newest libraries rather than the Mac's versions. An earlier run with dissect.util 3.25.dev23
     gave the same evidence output.
   - More probes: (ten analysis and metadata probes added 2026-12-03: 29 in all) the GUI's API, the artifact
     analyses (they need images with Windows or macOS artifacts in them).
   - A run per release, recorded with its notes.
9. (Done 2026-11-22: `tests/blackbox`, 161 tests. They were written by one AI agent from the requirements and the user
   docs, told not to read the code or the developers' tests, and they are cited in the validation reports by the
   requirement ids in their docstrings.) It found six defects, all fixed the same day:
   - registry key times about 1 µs off, through dissect.util's float;
   - cli.md's index schema number out of date;
   - SQLite rows in freeblocks not recovered;
   - an E02 with no GUID taken into a set that records one;
   - `check-archive` exiting 2 on a damaged `.gz`;
   - damaged MFT records dropped without a count.

   Left:
   - The set is independent in process only. An independent organisation's set, or NIST CFTT's, would be
     stronger: the owner's outreach.
   - Requirements with no independent test: export-2 (the GUI's manifest), export-5 (a full destination disk) and
     listing-2 (the prefetch planners, which cannot be switched off from the command line). ewf-1 is compared
     with the raw floppy rather than another reader, and reg-3 has no published Marvin32 vectors.
   - The agent's documentation ambiguities A1-A4 in tests/blackbox/README.md (A5 and A6 answered 2026-11-25). A3
     asks whether log entries older than the hive should be reported.
   - (Done 2026-11-22.) The audit of cdexp's other dissect datetimes for the same float loss fixed event log,
     Btrfs, UFS and UDF times (CHANGELOG).
10. (Done 2026-11-22: `cdexp case report`, `cdexp/casereport.py`.) It drafts a tools-and-limits section, FRE
    902(13)/(14) certification drafts and the tool's part of an expert disclosure from the record, each export
    re-hashed against its manifest. Left:
    - Legal review of the wording, which the owner's list already holds. The rules are paraphrased from their text:
      902(11)'s notice, 902(13) and 902(14).
    - (Done 2026-11-22.) The record names each line's libraries, and the report lists the ones each build used.
    - (Done 2026-11-25.) GUI downloads have no manifest, so `case report` lists them apart from the exports, with
      the SHA-256 and size of what was sent and whether it ended.
    - The plan's D3 to D8: contraband handling, CJIS deployment notes, SOPs, a guide to the wording of findings,
      and what a lab must still do.

(Done 2026-11-23, the owner's decision: numbered signed releases whose notes list the functions changed,
`tools/release.py`, docs/releasing.md. The release key is on GitHub and Forgejo as a signing key; GitHub shows v0.1.0
Verified. Done 2026-11-24: an independent review (Codex, CDE-01 to CDE-12) checked against the code, and nine of its
findings fixed: the folder is bound to its tag, validation and inventory checks fail closed, the backend is pinned,
signing happens before tagging, locks are compared whole, both sides of the diff are attributed, and matching is by
line (CHANGELOG 0.1.1.dev0). An unsigned end-to-end build of a throwaway 0.1.1 against the 0.1.0 folder passed
(validation, pinned backend, installed wheel, promotion); its reach comparison marked no function, so the traces
were stable between the two runs. Done 2026-11-25: `build` checks that the sdist rebuilds the same wheel (an
offline build of the tree did, and one with the pinned build lock); a constants-only change is attributed to the functions whose tests import its file
at module level (static, from the commit). A module imported inside a function that ran is attributed too (2026-11-25). Left: the rebuild is not repeated by `verify` or on another machine; release pages (2026-11-25: `publish`, v0.1.0 on GitHub); the reports in CI per release.)
Need the owner: encryption at rest of the cache
and index; CFReDS, NIST Federated Testing and NSRL downloads; outreach to NIST CFTT or a lab; legal review of the
practitioner material.

## Upstream reports to consider

The reports that are filed, with the state of each, are in [UPSTREAM_ISSUES.md](UPSTREAM_ISSUES.md). This section has the bugs not
filed yet, and the longer notes.

- **dissect.volume, MD RAID: an array's size and reads across chunks** (found 2026-12-03 with arrays Linux made,
  checked on the locked dissect.volume): `MDVirtualDisk` takes the superblock's `size` as the array's for
  RAID1/4/5/6/10, but in metadata 1.x it is each member's used size (md_p.h), so a RAID5 of 3 reads as half; and
  `RAID456Stream._read` and `RAID10Stream._read` read `length` where they mean `read_length`, so a read crossing
  a chunk returns too much (3 MiB asked of a RAID5 gave 77 MiB). cdexp works around both (cdexp/mdraid.py; draft:
  docs/upstream/issue-drafts/dissect.volume-md-array-size-and-chunk-reads.md). Not
  filed: upstream filing waits for the owner.

- **dissect.util, the native `lzo.decompress`: `buflen` does not bound the output** (found 2026-12-03, checked on
  the locked dissect.util): a real Btrfs LZO segment of 300 bytes asked for with `buflen=100` gave all 4,096 bytes;
  the docstring says `buflen` is a buffer that "will fit the output". dissect.btrfs relies on it per segment. cdexp
  works around it (refuses a segment longer than a sector's worst case before decoding, cdexp/btrfs.py; draft:
  docs/upstream/issue-drafts/dissect.util-lzo-buflen-not-a-bound.md). Filed as [#172](https://github.com/fox-it/dissect.util/issues/172) (2027-01-01).

- **dissect.util 3.24, `compression/lzfse.py`: a match reaching into an earlier block of a stream is refused**
  ("Invalid match distance"). `_decode_lmd` gives each compressed block an output buffer of its own; Apple's decoder
  matches against the whole stream's output, and hdiutil's LZFSE streams use that (one chunk in six of
  tests/fixtures/dmg-apfs-lzfse.dmg). Found 2026-12-03 when Windows on Arm, which has no `lzfse` wheel, needed the
  Python decoder; cdexp/lzfsepy.py keeps one buffer and reads all six. Not checked on dissect.util's main, nor
  whether the "bvxn" (LZVN) block has the same limit. A report, or a pull request with the fixture's chunk as its
  test, is the owner's decision (upstream filing is on hold).
  **Fixed on dissect.util's main (#161), checked 2027-01-01:** all six chunks and our five streams decode there. Not in 3.24, so our
  decoder stays until a release has it.

Cross-checked 2026-11-22 against each repository's main before filing anything not yet filed. dissect.util's
timestamp bug (#160) and dissect.cstruct's expression thread safety (#190) were already fixed there, unreleased.
Nothing else not yet filed has changed upstream: no matching issue or pull request was found, and the code is
unchanged. dissect.util's `lzbitmap.py` is the same as in 3.24. dissect.cramfs, jffs, extfs, fat, ffs and qnxfs
have had no commit since March 2026, and extfs's and ffs's main files are the same as the releases we tested.
dissect.apfs's fixes 7195ff5 and a562676 are still not in a release (1.1 is the latest).
Of the 32 issues filed, 3 are fixed upstream, all by Fox-IT's own changes and none released yet: dissect.cstruct
#173 and #174 (#178) and dissect.util #144 (#154), each checked on main 2026-11-22. None of our 4 pull requests is
merged. The other 29 are open; no commit since they were filed is linked to them or names their bug in its title
(the code was not re-run against main for these).

**Read again 2027-01-01** (the pull requests of others were read, not run). Of our issues, five are closed: dissect.cstruct #173 and #174, dissect.util #144, and regipy
#355 and #356 (#356 for older logs only; the maintainer did not take the other half). Our four pull requests have no answer. Others have opened pull requests for these, none merged yet:

| Ours | Their pull request |
|---|---|
| dissect.volume MD sizes and reads across chunks (not filed) | dissect.volume #82, #83, #102, #103 |
| dissect.volume #73; #68, #69, #70 | #91; #99, #100, #98 |
| dissect.cramfs, endless listing, names, big-endian (not filed) | dissect.cramfs #8, #10, #9 |
| dissect.jffs, node order, deletion entries, LZO (not filed) | dissect.jffs #25, #29, #28 |
| dissect.extfs meta_bg (not filed); #55 | dissect.extfs #60; #58 |
| dissect.fat #44; dissect.regf #42; dissect.evidence #62 | #50; #49; #70 |
| dissect.xfs #55; dissect.ntfs #59; dissect.fve #30 | #60; #70; #34 |
| dissect.target #1950 | #2015 |

dissect.fat's reader was written anew (#37, merged 2026-12-02). Checked against its main (1b9144c, 2027-01-01): a cluster chain that loops is still followed forever (#45, #46: exFAT uses the same code now); an exFAT folder that points back at the root no longer stops the volume from opening (#47).
The rewrite also counts a FAT12 table's entries as two bytes each, so clusters in the last quarter of the table are refused ("Cluster exceeds FAT entry count"). The released 3.13 that cdexp uses does not do this. Check it before taking the next dissect.fat. A fix is ready and the owner has approved it (2027-01-01); it is offered after [PR #53](https://github.com/fox-it/dissect.fat/pull/53), because both change the same test file.
dissect.util's LZBITMAP decoder on main no longer fails at the end of a chunk or gives too much (#161): 6,249 streams that Apple's encoder wrote all decode right (2027-01-01). It still refuses version 12, and a damaged chunk is still read forever.
Filed as [#78](https://github.com/fox-it/dissect.ntfs/issues/78) (2027-01-01): dissect.ntfs gives the last part of some compressed files still compressed (docs/findings/dissect-ntfs-compressed-end.md).

| Project | What | Evidence | Status |
|---|---|---|---|
| [dissect.util](https://github.com/fox-it/dissect.util) | `ts.wintimestamp` converts a FILETIME through a float (`float(ts) * 1e-7 - 11644473600`) and loses about a microsecond at present-day times: 133594529291234567 (2024-05-06T07:08:09.1234567Z) gives .123455, not .123456; integer arithmetic would be exact | Black-box finding 1 (`tests/blackbox/test_bb_registry.py::test_reg_json_written_time_is_exact`); cdexp now reads regf key times from the raw FILETIME (`registry.key_written_ns`). The same float reaches dissect.eventlog's BXML FILETIME values (1 µs early for 10 of 25 events in two test logs; `cdexp/evtx.py::_exact_filetime` replaces it), dissect.ntfs's and dissect.ole's datetimes, and `from_unix_ns` behind the datetimes of dissect.btrfs, dissect.ffs, dissect.xfs, dissect.extfs and dissect.apfs (their `*_ns` values are exact) | Not to file: already fixed upstream by [#160](https://github.com/fox-it/dissect.util/pull/160) ("Make timestamp conversions exact", merged 2026-11-21, after 3.24; not released yet). Checked 2026-11-22 against upstream main: no error in 50,000 random values each for wintimestamp, from_unix_ns, from_unix_us, webkittimestamp and xfstimestamp (3.24: 46,927, 31,761, 0, 39,378 and 25,142), and the registry and evtx values above come out exact. cdexp's own exact readers stay: a datetime holds microseconds, and they keep the 100 ns and ns digits |
| [dissect.util](https://github.com/fox-it/dissect.util) | LZBITMAP version 12 (`ZBM\x0c`, which macOS 27's logd writes in unified log chunksets) is refused as "Not a valid LZBITMAP stream": its nibble 0xF is a 16th token of the map, not a repeat count | `cdexp/lzbitmapfix.py` reads both; every chunkset of a macOS 27.0.1 VM's logs decodes the same as libcompression (`tests/test_unifiedlog.py` builds one) | Filed as [#170](https://github.com/fox-it/dissect.util/issues/170) (2027-01-01) |
| [ntfstool](https://github.com/thewhiteninja/ntfstool) | `usn.analyze` rules match file names case-sensitively (`RE2::FullMatch` on the UTF-8 name), but NTFS names are case-insensitive. Its own default rule `mimikatz\.exe(-([A-F0-9]{8}).pf)?` cannot match the Prefetch file Windows writes, `MIMIKATZ.EXE-1A2B3C4D.pf` (upper-case name, upper-case hash) | `Sources/Utils/usn_rules.cpp`, `USNRule::match`; `Rules/default.json`. `journal --rules` matches ignoring case (`tests/test_journal.py::test_default_rules_load`) | [Filed as #37](https://github.com/thewhiteninja/ntfstool/issues/37) (2026-10-24) |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | `Wchar._read_array` and `_read_0` decode UTF-16 strictly, so an NTFS `$FILE_NAME` holding a lone surrogate (which NTFS allows) raises `UnicodeDecodeError`, and the whole MFT record, the file's data included, cannot be read through dissect.ntfs. `surrogatepass` (or a configurable error handler) would keep such names | `tests/fixtures/make-emoji.sh` builds one; workaround `cdexp/names.py::patch_wchar` | [Filed as #173](https://github.com/fox-it/dissect.cstruct/issues/173) (2026-10-24; reproduced on main, 5.0.dev); **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main reads the name, checked 2026-11-22; `names.patch_wchar` stays until a release has it |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | A fixed `wchar[N]` holding a character outside the BMP (a surrogate pair) is written back one UTF-16 unit too long, so a rebuilt structure grows and its later fields move | Not used by cdexp (it does not write structures) | Issue [#174](https://github.com/fox-it/dissect.cstruct/issues/174) filed; fix staged and reviewed, PR not opened; **Fixed upstream** by [#178](https://github.com/fox-it/dissect.cstruct/pull/178) (merged 2026-11-04; not released after 4.7): main writes a `wchar[4]` holding a surrogate pair back in 8 bytes, checked 2026-11-22; our staged fix is not needed |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | `INode.iterdir` reads extent- and B+tree-format directories in file system blocks and ignores `sb_dirblklog`. With 16 KiB directory blocks on 4 KiB blocks (Amazon Linux 2023's root file system), a one-block directory lists as empty and a larger one loses about three quarters of its names, with no error. It also takes one extent to mean a one-block directory | `tests/fixtures/make-xfs-dirblocks.sh` (dissect alone: 0 of 150 and 800 of 3000 names); an Amazon Linux 2023 root disk indexed 22,042 entries, 50,977 with `cdexp/xfsfix.py` (49,651 of 49,653 inodes in use) | [Filed as #56](https://github.com/fox-it/dissect.xfs/issues/56) (2026-10-24; reproduced on main abac18b: 0 of 150, 819 of 3,000); fix offered as [PR #57](https://github.com/fox-it/dissect.xfs/pull/57) (2026-10-24; security review in docs/upstream/security-reviews/) |
| [libfshfs](https://github.com/libyal/libfshfs) | A resource fork past its eighth extent is read from the data fork's extents overflow records (the fork type in the key is not matched): the fork's bytes from there on are the data fork's, with no error, and the fork reports the data fork's extent count. libfshfs 20260922 | `tests/fixtures/make-mac-xattrs.sh` (`hfs-fragmented.dmg`, `plain.bin`: its fork turns into its data at 64 KiB); canary `tests/test_dmg.py::test_libfshfs_still_misreads_an_overflowing_resource_fork`; workaround: `HfsFS` reads such forks from the catalog itself | [Filed as #16](https://github.com/libyal/libfshfs/issues/16) (2026-10-24; reproduced on 20260922, the latest release) |
| [libfshfs](https://github.com/libyal/libfshfs) | Decompresses any file with a `com.apple.decmpfs` attribute, ignoring the `UF_COMPRESSED` flag macOS goes by, and refuses one with data in its data fork; the flag is not exposed either | `make-mac-xattrs.sh` (`fake.txt`, `refused.txt`, `refused.bin`); workaround: `apple.hfs_catalog_facts` | [Filed as #17](https://github.com/libyal/libfshfs/issues/17) (2026-10-24) |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `INode.size` takes the size from any `com.apple.decmpfs` attribute, compressed or not (`open()` checks the flag, so the two disagree), and reads all of an inode's attributes to do so | `make-mac-xattrs.sh` (`fake.txt` on APFS: size 5, reads 0 bytes); workaround: `ApfsFS._size` | [Filed as #10](https://github.com/fox-it/dissect.apfs/issues/10) (2026-10-24); the unbounded keybag and attribute reads as [#11](https://github.com/fox-it/dissect.apfs/issues/11) |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `INode.size` also takes the inode's `uncompressed_size` (`INODE_HAS_UNCOMPRESSED_SIZE`) for a file not marked compressed, and prefers it to the decmpfs header `open()` reads; macOS clears the flag on decompression, so only damaged or crafted volumes | `make-mac-xattrs.sh` volume read by `INode.size` and `open()` | Comment for #10 drafted (`docs/upstream/issue-drafts/dissect.apfs-10-comment.md`); fix folded into #10's staged branch and reviewed; PR text `dissect.apfs-10.pr.md`; not posted |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `FileStream._read` advances by the whole read, not by what the extent gave, so a read that starts inside one extent and runs into the next skips the start of the next: wrong data, or a compressed file that fails to decompress (`/usr/lib/dyld` on macOS 27: "Invalid match distance"). dissect.apfs 1.1 | `tests/test_apfsfix.py`; workaround `cdexp/apfsfix.py` | Fixed upstream in 7195ff5bab ("Fix reading large extents (#7)"), not yet released; drop the workaround after the release |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `BTree._node_search` on a node with no keys raises `UnboundLocalError` (its result is never set); an empty tree's root has none. Seen on a disk read while macOS wrote to it | `tests/test_apfsfix.py`; workaround `cdexp/apfsfix.py` (finds nothing) | [Filed as #12](https://github.com/fox-it/dissect.apfs/issues/12) (2026-10-24); fix offered as [PR #13](https://github.com/fox-it/dissect.apfs/pull/13) (2026-10-24; security review in docs/upstream/security-reviews/) |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `INode.open` looks a file's extents up by its inode number instead of its `private_id`, so a clone (`cp -c`, many files apps save) fails to open ("Could not find file extent"): 600 of 18,196 files on a macOS 27 Data volume. dissect.apfs 1.1 | `apfs-clones.tar.xz` (`tests/test_apfsfix.py`); workaround `cdexp/apfsfix.py` | Fixed upstream in a562676392 ("Small bug fixes (#8)"), not yet released; drop the workaround after the release |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | The DIR_STATS_KEY extended field is parsed as the 32-byte `j_dir_stats_val`; it holds an 8-byte key, so an inode with it cannot be read (EOFError): 92 Spotlight files on a macOS 27 Data volume. dissect.apfs 1.1 | `tests/test_apfsfix.py`; workaround `cdexp/apfsfix.py` | Fixed upstream in a562676392, not yet released |
| [dissect.apfs](https://github.com/fox-it/dissect.apfs) | `FileStream._read` reads a hole (an extent at physical block 0) from block 0, so a sparse file's holes read as the container superblock instead of zeros. dissect.apfs 1.1 and main | `apfs-clones.tar.xz` (`tests/test_apfsfix.py`); workaround `cdexp/apfsfix.py` | [Filed as #9](https://github.com/fox-it/dissect.apfs/issues/9) (2026-10-24; reproduced on main a562676: the hole begins NXSB); fix offered as [PR #14](https://github.com/fox-it/dissect.apfs/pull/14) (2026-10-24; security review in docs/upstream/security-reviews/) |
| [dissect.util](https://github.com/fox-it/dissect.util) | The LZBITMAP decoder raises a bare `StopIteration` when a chunk's last token stands alone, and outputs a repeated token past a chunk's end (data too long); a chunk declaring 0 bytes is read forever; a match distance under 8 (which Apple's encoder never writes) was decoded as if valid. Checked against macOS's libcompression: of 3,000 streams its encoder wrote, 223 raise and 133 decode wrong | `tests/test_lzbitmapfix.py` (against Apple's library on macOS); workaround `cdexp/lzbitmapfix.py` | Filed as [#171](https://github.com/fox-it/dissect.util/issues/171) (2027-01-01) |
| [dissect.cstruct](https://github.com/fox-it/dissect.cstruct) | `Expression.evaluate` keeps its stack and queue on the object, which the type shares: structures with an expression-sized field read from two threads at once raise, or get a wrong size with no error. With dissect.eventlog, concurrent jobs lost event-log records (the MCP server's eval round r1112: one run of three). dissect.cstruct 4.7 | `tests/test_cstructfix.py`; workaround `cdexp/cstructfix.py` | Not to file: fixed upstream by [#190](https://github.com/fox-it/dissect.cstruct/pull/190) ("Unify errors and parse expressions when they are created", merged 2026-11-19, after 4.7; not released yet), which parses each expression once and evaluates it with a local stack. The draft's reproduction (8 threads, 10 runs) fails in 10 of 10 runs on 4.7 and 0 of 10 on main 28196b5 (2026-11-22) |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | An Apple partition map is read in 512-byte blocks whatever its driver descriptor gives: on 4096-byte blocks (an iPod) the HFS+ volume is lost | `cdexp/partfix.py` (NPS 2009 iPod160) | Issue [#73](https://github.com/fox-it/dissect.volume/issues/73) filed; fix staged and reviewed, PR not opened |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | An extended partition chain that loops recurses until `RecursionError`; an empty link (HTC phones) does the same, losing the disk | `cdexp/partfix.py`; `tests/test_secreview_containers.py` | Issue [#75](https://github.com/fox-it/dissect.volume/issues/75) filed; fix offered as [PR #105](https://github.com/fox-it/dissect.volume/pull/105) (2027-01-01) |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | GPT entry count and size used as given: size 0 with a count of 2^32-1 reads one entry four billion times | `cdexp/partfix.py` | Issue [#74](https://github.com/fox-it/dissect.volume/issues/74) filed; fix offered as [PR #104](https://github.com/fox-it/dissect.volume/pull/104) (2027-01-01) |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | A VSS block chain whose `next_offset` loops is read forever | `cdexp/vssfix.py` | Issue [#76](https://github.com/fox-it/dissect.volume/issues/76) filed; fix offered as [PR #106](https://github.com/fox-it/dissect.volume/pull/106) (2027-01-01) |
| [dissect.volume](https://github.com/fox-it/dissect.volume) | VSS range lists: a full 16 KiB block raises `EOFError` and every entry after the first block is read 8 bytes out of step (the blocks are joined, but 677 entries leave 8 bytes over); reading stops at the first empty entry | Not used by cdexp (nothing reads `Store.range_list`) | Issue [#77](https://github.com/fox-it/dissect.volume/issues/77) filed; fix offered as [PR #107](https://github.com/fox-it/dissect.volume/pull/107) (2027-01-01) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | A cluster chain that loops is followed forever | `cdexp/fatfix.py` | Issue [#45](https://github.com/fox-it/dissect.fat/issues/45) filed; fix offered as [PR #53](https://github.com/fox-it/dissect.fat/pull/53) (2027-01-01) |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | ext4 extent trees walked with no depth, entry count or loop checks (157 M extents from three blocks) | `cdexp/extfix.py` | Issue [#54](https://github.com/fox-it/dissect.extfs/issues/54) filed; fix offered as [PR #62](https://github.com/fox-it/dissect.extfs/pull/62) (2027-01-01) |
| [dissect.xfs](https://github.com/fox-it/dissect.xfs) | B+tree walkers follow pointers with no level, record count or loop checks | `cdexp/xfsfix.py` | Issue [#58](https://github.com/fox-it/dissect.xfs/issues/58) filed; fix offered as [PR #65](https://github.com/fox-it/dissect.xfs/pull/65) (2027-01-01) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | exFAT: a cluster chain that loops is followed forever; free and bad entries followed as clusters (directory recursion still has no cycle guard: not drafted) | cdexp reads exFAT with its own reader (`cdexp/exfat.py`) | Issue [#46](https://github.com/fox-it/dissect.fat/issues/46) filed; fix offered as [PR #53](https://github.com/fox-it/dissect.fat/pull/53) (2027-01-01) |
| [dissect.cramfs](https://github.com/fox-it/dissect.cramfs) | `INode.iterdir` finds each next entry where the shared file handle stands after the last entry's header was read: `list(root.iterdir())` never ends (nothing reads the headers), and a walk that reads a subfolder before the parent's next entry reads that entry from the wrong place. `INode.name` decodes names as strict UTF-8, so a Latin-1 name raises. Big-endian images (MIPS, PowerPC firmware) are not read | `tests/fixtures/make-flashfs.sh` (1.1: the walk hung on `cramfs.img`; `café.txt` in Latin-1 raised UnicodeDecodeError); research log 88 | Not filed; owner decides. cdexp reads CramFS with its own reader, so nothing here depends on it |
| [dissect.jffs](https://github.com/fox-it/dissect.jffs) | `DataStream` lays data nodes end to end in version order instead of each overwriting its range, and ignores truncation (a file written, overwritten, cut to 5 bytes and written at 8 reads `\0\0\0\0\0\0the`, not `hello\0\0\0X`); a deletion entry stored before the entry it deletes raises KeyError in `_scan`, so the volume does not open; a ZERO-compressed node reads the flash bytes after it, not zeros; CRCs not checked; LZO data is decompressed with `dissect.util`'s `lzo.decompress(buf)`, whose `header` defaults to True, while JFFS2's LZO has none ("Invalid header value") | Images written node by node with correct CRCs (`tests/test_flashfs.py`'s writer), against the kernel's rules as `fs/jffs2/readinode.c` and `scan.c` give them; and since 2026-11-03 a JFFS2 Linux 6.6 wrote and used (`tests/fixtures/jffs2-kernel.img.xz`): 5 of its 13 files read wrong or raise: LZO (2 files, the kernel's preferred compressor), a ZERO hole (wrong data), nodes garbage collection copied with their versions (wrong data), truncation nodes with a partial node GC rewrote (negative seek). The kernel never wrote the `hello\0\0\0X` sequence itself (it writes whole pages: one 9-byte node), so that example is the writer's, not the kernel's; research log 88 | Not filed; owner decides. cdexp reads JFFS2 with its own reader |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | meta_bg not supported: `_read_group_desc` reads every group descriptor from the table after the superblock, so on a volume with meta_bg (resize2fs makes one of a volume grown past its reserved descriptor blocks) every group past the first metadata group gets another group's descriptor and its files read wrong (zeros, or another file's blocks) | `cdexp/extfix.py` `group_desc_offset`; `tests/test_ext_metabg.py` (make-ext4-metabg.sh: 700 files, f700.txt in the second metadata group) | Not filed: the owner's decision |
| [dissect.extfs](https://github.com/fox-it/dissect.extfs) | ext2/3 block maps: a file ending in a hole reads its last blocks from block 0 of the volume (the superblock on 4 KiB blocks); one list item per block of the declared size | `cdexp/extfix.py` (reads them right); a Linux-made image | Issue [#55](https://github.com/fox-it/dissect.extfs/issues/55) filed; fix staged and reviewed, PR not opened |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | exFAT: a directory entry pointing back at the root or an ancestor (or at cluster 0, read from before the cluster heap) recurses until `RecursionError`, and the volume cannot be opened | `cdexp/index.py` `_build_exfat` (the `seen` set), `exfatcheck` | Issue [#47](https://github.com/fox-it/dissect.fat/issues/47) filed; their main no longer stops there, so no fix is offered ([said on the issue](https://github.com/fox-it/dissect.fat/issues/47#issuecomment-8278790959), 2027-01-01) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | Ignores the DIR_NTRes case bits (0x08, 0x10), so a lower-case 8.3 name such as `agent.log` shows as `AGENT.LOG` | `tests/test_fat_names.py`; workaround `cdexp/fatfix.py` | [Filed as #44](https://github.com/fox-it/dissect.fat/issues/44) (2026-10-24) |
| [dissect.fat](https://github.com/fox-it/dissect.fat) | `iterdir()` of the root yields the volume label entry; callers must check `is_volume_id()` | `tests/test_emoji.py` (`EMOJIFAT` was listed as a file) | Possibly by design; not filed |
| [dissect.target](https://github.com/fox-it/dissect.target) | The prefetch plugin reads the run count (and on version 17 a 4-byte last run time) from the wrong offsets: every Windows XP prefetch file gets a last run in 1601 and a wrong run count (81 of 81 on the Hacking Case), and Windows 10's 212-byte file-information layout gets the run count from 208 instead of 200. Version 26 is not mapped | Checked with dissect.target 3.25.1 on the Hacking Case and the Africa DFIR 2021 Windows 10 image, against libscca's documentation; self-contained reproduction in the issue; `cdexp/prefetch.py` reads them correctly | [Filed as #1944](https://github.com/fox-it/dissect.target/issues/1944) (2026-10-22) |
| [dissect.target](https://github.com/fox-it/dissect.target) | Prefetch version 26 (Windows 8 and 8.1) raises `NotImplementedError`: the version is missing from `prefetch_version_structs` though its layout is there | `cdexp/prefetch.py` reads version 26 | Issue [#1950](https://github.com/fox-it/dissect.target/issues/1950) filed; fix staged and reviewed, PR not opened |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | EWF: a stored chunk's Adler-32 is cut off unread, so a damaged stored chunk is returned as other bytes with no error; chunks inflate with no limit. Reproduced on main (435ad94, after the EWF rewrite) | `tests/test_ewf_crosscheck.py`; `ewf.py` checks both | [Filed as #63](https://github.com/fox-it/dissect.evidence/issues/63) (2026-10-24); fix offered as [PR #64](https://github.com/fox-it/dissect.evidence/pull/64) (2026-10-24; security review in docs/upstream/security-reviews/) |
| [dissect.evidence](https://github.com/fox-it/dissect.evidence) | AD1: an empty file cannot be read ("total struct size too long"): no chunk table, its offset 0 parsed as one | FTK Imager 3.1.1.8, 4.2.2.0, 8.3.0.27 images; `cdexp/ad1.py` reads them | [Filed as #62](https://github.com/fox-it/dissect.evidence/issues/62) (2026-10-24) |
| [dissect.ntfs](https://github.com/fox-it/dissect.ntfs), [dissect.volume](https://github.com/fox-it/dissect.volume), [dissect.xfs](https://github.com/fox-it/dissect.xfs), [dissect.util](https://github.com/fox-it/dissect.util) | Pull requests for the issues already filed (#60, #67, #55; evidence on dissect.ntfs#59; util #144 is fixed upstream by #154) | Our workarounds in `cdexp/*fix.py` | Issues filed; pull requests need Fox-IT's CLA |
| [dissect.ffs](https://github.com/fox-it/dissect.ffs) | `INode.dataruns` gives a hole at a file's end as fragment 0 (a hole is `None` only when data follows it), so an inode whose size runs past its last block reads the volume's first block there instead of zeros. FreeBSD and NetBSD never write one (`ffs_truncate` allocates the block of a grown file's last byte): crafted or damaged inodes only, so low value | `tests/test_ufs.py::test_a_file_ending_in_a_hole_reads_zeros_there`; workaround `cdexp/ufs.py` (`UfsFS._placed`) | Not filed: the owner's decision. Found 2026-11-20; reproduced through dissect.ffs 3.12 on the makefs image (an inode's size grown); main 37bfbdec's `ffs.py` is the same as 3.12's (checked 2026-11-22) |
| [dissect.qnxfs](https://github.com/fox-it/dissect.qnxfs) | QNX4: no file of more than one extent can be read: `INode4._iter_chain` reads the extent block's signature as `xblk.signature`, which `c_qnx4.qnx4_xblk` names `xblk_signature` (AttributeError), and past that `num_extents` is counted down for the first extent only, so the chain would be walked with no end | `tests/test_qnxfs.py::test_a_qnx4_file_of_two_extents_is_read` (canary); cdexp walks the chain itself (`cdexp/qnxfs.py`) | Filed as [#9](https://github.com/fox-it/dissect.qnxfs/issues/9) (2027-01-01) |
| [dissect.qnxfs](https://github.com/fox-it/dissect.qnxfs) | QNX6: `INode6.iterdir` ends a listing at the first entry whose inode or name length is 0; Linux's qnx6 driver passes such an entry by and reads on, so the live names after a cleared slot are lost with no error (big-endian test image: five of six) | `tests/test_qnxfs.py::test_a_cleared_qnx6_directory_entry_does_not_end_the_listing` (canary). Unverified: that QNX clears a deleted file's slot this way (Linux's `qnx6_readdir` skips such entries with `continue`, checked in its source) | Filed as [#11](https://github.com/fox-it/dissect.qnxfs/issues/11) (2027-01-01) |
| [dissect.qnxfs](https://github.com/fox-it/dissect.qnxfs) | QNX6: `_generate_dataruns` takes a block tree's levels as given (no limit at `QNX6_PTR_MAX_LEVELS`) and does not share what is left of the size between indirect blocks, so a crafted inode or superblock is walked at length (the superblock's on opening the volume; corrected 2026-11-21: an earlier "a large file's run list overcounts" holds only for crafted pointers, as a volume QNX wrote ends each leaf at an unused pointer). Shown on main: one indirect block naming itself, at 3 levels the 8-block inode table gives 524,288 runs; at 4 (within `QNX6_PTR_MAX_LEVELS`) `QNX6(fh)` has not returned after 1,000,000 reads; `dissect.target` opens a volume as qnxfs on its magic alone | `tests/test_qnxfs.py::test_a_crafted_superblock_tree_is_named_not_walked`; cdexp's `_qnx6_runs` | Filed as [#10](https://github.com/fox-it/dissect.qnxfs/issues/10) (2027-01-01) |
| [dissect.regf](https://github.com/fox-it/dissect.regf) | Subkeys listed but not openable by name: `hashname` with `str.upper()` (`ß` to `SS`) misses `Straße` in an `lh` list; a wrong `lf` hint or `lh` hash hides a key Windows opens; `li` lists compare case-sensitively, and with the lower-cased cache the key returned depends on lookup order | Windows 11 (build 26200), 2026-11-08: a key added to a copy of the Default NTUSER.DAT (hash 0x60b1bf06 stored, dissect computes 0xf9adb17d) and a saved hive with `Run`'s hint changed (`reg query` still opens it); `docs/upstream/issue-drafts/dissect.regf-subkey-lookup.md` | [Filed as #42](https://github.com/fox-it/dissect.regf/issues/42) (2026-11-08; reproduced on main 420d593); the hash fix staged on `fix/hashname-per-character` (tox lint and py3 pass), PR not opened: its security review comes before it is |

## Feature candidates

- [ ] **AI agents and AI apps: what an image shows of them** (owner's request, 2027-01-01; for the GUI, the command line and the MCP server). Design: docs/design/ai-agents.md. Attacks are made with
  these tools and against them, and an examiner, or the examiner's own agent, needs to see what one did. Today cdexp knows none of them.
  1. **Research, and a page of documentation:** for each app and system (Windows, macOS, Linux): where it is installed, where its data lies, in what format, what
     each file shows, what is deleted and when. Each place is checked on a real installation, with the app's version and the date; a place known from a document
     alone says so. First: Claude Code and Claude Desktop, ChatGPT and Codex, Antigravity (command line and desktop), Gemini CLI, Cursor and Grok Build, Kimi and
     Kimi Code, Mistral Vibe, Muse Code, DeepSeek's and Z.ai's desktop apps (DeepSeek, ZCode), Qwen Code and Qwen's desktop app,
     Bionic (by the makers of LM Studio), GitHub Copilot and Microsoft Copilot (the next item is the first part of this). Then those that KAPE has and local
     models: Cline, Roo Code, Windsurf, OpenCode, OpenClaw, Aider, Zed, Amp, Kiro, Goose, Continue, Amazon Q, Trae, LM Studio, Ollama, Open WebUI.
  2. (The first step is there since 2027-01-01: `ai-agents` lists the places by names and times, `cdexp/aiagents.py`, `cdexp/aiplaces.py`, and the entries in Windows' lists of
     installed programs, `cdexp/aiinstalled.py`. Left: services of packages, the PATH of an account, WinGet's folder, `User.dat` of a
     package, and everything else that needs a file to be read.) **`ai-agents`, an analysis:** which are installed or were, in which version, for one account or for all (on Windows many offer both: the places of both
     are looked for, design page), for which account, first and last use, sessions and the folders that they worked
     in, commands that they ran, files that they wrote or changed (with the copies from before the change that some keep), sites and servers that they reached.
  3. (Hooks, MCP servers, permissions, trusted folders and addresses are there since 2027-01-01: `ai-settings`, `cdexp/aisettings.py`. Left: names in other letters than an app's own for what is not a command (`URL` is read, `MCPServers` too; `Env`, `Disabled` are not), YAML settings, databases, policies,
     options at the start. Rule files, skills, commands, subagents and memory are listed (`cdexp/airules.py`), with hidden characters flagged; left: instructions hidden in other files that an agent read.) **What can be used against the owner of the disk, flagged:** hooks, MCP servers, plugins, skills and rule files (each can start a program or steer an agent at
     every session: a place of persistence), permission checks turned off, instructions hidden in files that an agent read.
  4. **Readers for the formats that cdexp cannot read yet:** LevelDB with Local Storage and IndexedDB (most desktop apps are Chromium inside), session files
     in JSON Lines shown as a conversation, protobuf files with no published description, VS Code's `state.vscdb`. SQLite is read already.
  5. (The collection sets are there since 2027-01-01: `collect -t ai-agents` and, for the keys, `ai-agents-keys`, `cdexp/aitargets.py`. The part of `triage` is the MCP server's.)
     **Triage and collection:** an `ai-agents` part of `triage`, and a collection set for each system.
  - **Rules:** everything in a conversation is evidence and never an instruction: these files hold text that was written to steer an agent, and the MCP server hands
    it to one. Each such text is marked as untrusted. Keys and tokens lie in many of these files: the analysis says that one is there, where and of what kind, and
    does not give it (reading the file itself does, as of any file). Conversations are private: counts and times first, their text only when asked for. Test data is made up, never a real person's.
  - **KAPE** (MIT; read at commit 2fe5d966): its `AICodingAgents` target names 20 others. Nothing in it has Grok, Kimi, Mistral Vibe, Muse, DeepSeek or ZCode in its name. Where a
    path is wrong, old or missing, a fix for KapeFiles is prepared; the owner reads it before it is sent. Each changed file is first run with KAPE
    itself, on made-up files only (the owner's wish, 2027-01-01).
- [ ] **Web browsers: all that they leave, used by a person or by an AI agent** (owner's request, 2027-01-02; for collection, the MCP server's `triage` and previews in the
  GUI). Edge, Chrome, Safari, Firefox, Internet Explorer, Opera, Brave, Vivaldi and others, and the browsers that agents drive: Playwright, Puppeteer, Selenium, those inside
  AI apps. Today `browser-history` reads visits, searches and downloads, and nothing else of a profile.
  1. **Research** (begun): the four kinds of machine, structure only. No address, title, cookie or form entry of a real person is written down, and nothing is decrypted.
  2. **Which browsers and profiles there are**, for which account, in which version, and which of them an agent's tool made.
     Done 2027-01-02: older copies of Edge, the profiles of agents' browsers that have a folder of their own, and `visit_source` (Chromium: synced, extension, import, its own agent; Safari: synced). Also the copy of a person's history that Cursor can leave in
     the temporary folder, and the time on a page with the keys pressed (Firefox's `moz_places_metadata`; Chromium's times), and the tabs of Firefox's and Chromium's session files (`cdexp/tabs.py`). Safari's tabs too. Next: the pages before and after
     the one that a tab of Safari showed (`SessionState`); the pages of a chat in Codex. Session files have a collection set of their own, `browser-tabs`, and the set `linux` takes the histories of browsers.
     `browser-profiles` (`cdexp/browserprofiles.py`, 2027-01-02) lists the browsers and the profiles of each; left there: the names of Safari's profiles, Firefox's `Profile Groups`, installed browsers that no account has started.
  3. **Readers:** open and recent tabs, bookmarks, form entries, cookies and saved sign-ins (the site and the times, never the value), extensions with their permissions,
     site permissions, downloads that `History` no longer has, cache, local storage and IndexedDB (the same LevelDB reader that the AI apps need), text of pages that a browser
     keeps for its own AI features.
  4. **What can be used against the owner of the disk, flagged:** extensions that were installed by force or from a folder, policies, proxies, native messaging hosts.
  5. **A person or an agent:** only what the disk shows. Where visits of both in one profile cannot be told apart, the result says so.
  6. **Collection sets** for Windows, macOS and Linux (history: done on each; not yet `Favicons`, `Web Data`, bookmarks, preferences). Files with cookies and sign-ins are in a set of their own, as the keys of AI apps are.
- [ ] **Unicode and character sets in all parts of cdexp and of the MCP server** (owner's request, 2027-01-02). Names in every script work since 2026-12-14. What does not:
  about 50 places read old text as Western (cp1252, cp437, Latin-1), which gives wrong letters without a word for evidence from a Japanese, Russian, Greek or Arabic system.
  Done: the names of character sets (`codepages.py`), mail in mbox, `.dbx`, `.eml`, Maildir, and `find`, `grep`, `free-search` and given paths in capitals of every script and in both forms of an accent (`textform.py`) (2027-01-02).
  Done too: rows with a word from text in the code page of a Windows, or of a Linux locale, have `text_encoding` and `text_encoding_basis`, and the summary counts them (`ansi.Page.marked`, 2027-01-02). Mail, documents, news articles, `zipscan` and
  `check-archive` have them too; `grep` has `encoding`; a registry value is as Windows reads it. Left (asked for by the MCP server): the mark in CSV (the GUI's table has it), whose columns are fixed before the first row; a route that gives the names of encodings.
  1. **Audit** of each place that decodes text: done 2027-01-02. In this order (names in zip, CAB and RAR 4 archives: done for Japanese, and no false folders, `tests/test_archivenames.py`;
     the examiner chooses the character set with `cdexp encoding`, `tests/test_nameencoding.py`; text in RTF and carved messages
     of ANSI Outlook stores: done, `tests/test_rtftext.py`; properties of OLE documents and PDFs: done, `tests/test_docmeta.py`, `tests/test_pdfmeta.py`): live messages of ANSI Outlook stores (libpff has `set_ascii_codepage`; a real store in another language is needed); Done too: lines of Linux logs and `/etc/passwd` that are not UTF-8 (`unixtext.py`, `tests/test_unixtext.py`); text in the ANSI code page
     of the disk's Windows (`ansi.py`, `tests/test_ansi.py`: shortcuts, INFO2, Outlook Express, index.dat, Windows Search, event logs, EXIF, `scripts.ini`, 8-bit text in the registry), Usenet articles; `grep` and `free-search` look for a word in the character sets of the disk's own system, or in those named with `--encoding` (`searchcodes.py`, `tests/test_searchcodes.py`). Output in a locale that is not UTF-8 no longer stops (`tests/test_windows_platform.py`).
     Done too: names and comments in `zipscan`, the next cabinet's name, `file_type` of a text in an old character set, a test that each fixed Western character set in the code has its reason (`tests/test_fixed_codecs.py`), and a zip's password in the code page of the system that made it (`codepages.password_forms`). Not done: the two forms of an accent in passwords of LUKS, FileVault, DMG, qcow2, AFF4, and RAR 5.
  2. **One place that knows the code pages of a system** (Windows: `Nls\CodePage` in SYSTEM; Linux: the locale; old Macs: the script), and one list of encodings with their other names.
  3. **Each decoded text says its encoding and how it is known:** by the format, by the system, chosen by the examiner, or guessed. A guess is never given as a fact.
  4. **Search** finds a word in old encodings, in composed and decomposed form, and in capitals of every script, or says what it did not look for.
  5. **Viewer and output:** choice of the encoding, text from right to left, no cut inside a character, names of exported files. Done in the viewer: 32 encodings with those of DOS, UTF-16 without a mark in more scripts, the character set of the disk's own system,
     right-to-left lines and paths (`tests/test_viewer_text.py`).
  6. **Tests** with text in many encodings, and with files made on a Windows that is set to other code pages.
- [ ] **Microsoft Copilot and GitHub Copilot: what an image shows of them** (owner's idea, 2027-01-01, through the Windows ARM64 session; no priority set yet).
  On Windows, macOS and Linux: what is installed (apps, packages, services, tasks, editor extensions, command-line tools), which policies are set (a policy
  that is not set is "not set", never "enabled"), blocks in the hosts file, and later the use itself (the app's Chromium profile, VS Code's chat stores,
  `~/.copilot`), and Recall when a machine with it is at hand. Installed is not used. Chats are private: their text only when asked for. Each name has to be
  checked against the vendor's documents before it goes into the documentation. Steps: 1. (the app's profile folder is read as a
  browser, and the collection sets have it, since 2027-01-01) and `browser-history` names the AI service of an address; 2. a `copilot` analysis of installs, policies and blocks; 3. use and conversations, with made-up chats as test
  data (cdexp has no LevelDB reader yet); 4. Recall.

- **The Mac's GUI sweep hung for seven hours** (2026-12-13, `tools/ci.py run` at 04bf731d): after the `recycle_bin`
  step at both sizes, the browsers idle and Playwright waiting, its timeouts never firing; run again alone it passed
  560 of 560. Not understood. Next time, sample the process and keep Playwright's trace before stopping it. Since then `tools/ci.py` stops a sweep whose log is silent for 20 minutes, so a recurrence ends the run as failed instead of holding it.
- **tests/test_gui.py::test_browse_download_export[False] failed once with a KeyError ('/bi...')** (2026-10-21, in a
  run of test_gui.py with test_secreview_gui.py and others), then passed in five runs of the same files: not
  understood yet; the traceback was not kept. Next time, keep it (`-x --tb=long`).
- **Full runs on the Mac: part 1 fails when the disk fills** (2026-10-21, five times). Shown on the fifth: `OSError:
  [Errno 28] No space left on device`, with 13 GiB free before the run; each failing part passed when rerun, and
  split in two. Free more space before full runs, or split part 1 (the runner now keeps each part's whole log).
- (Fixed 2026-10-24.) **GUI sweep: the Shift+F10 menu check failed now and then** (from 2026-10-20). Found with the
  sweep's focus log (`CDEXP_SWEEP_FOCUS_LOG=1`): the menu opened with the focus on its first item, and then the
  items were rendered again under it (an item's state changing as the chosen file's details arrived), so the
  focused element left the page and the focus fell to the body, with the menu still open: out of the keyboard's
  reach, Escape included. The menu now keeps the focus while it is open (a focus found on the body goes to its first
  item), and gives it back to where it was opened from when it closes. 8 of 8 runs of `--steps add_forms,menus`
  pass at both sizes, which failed one run in three and, the day the cause was looked for, 7 of 8.

- **Requested through the cdexp MCP server** (its agents' runs, and on 2026-10-21 a list it relayed from the owner).
  Each an on-demand route listed in `/api/info` `features`, never run at index time. Done: find filters, time zone,
  registry keys, open-inner, accounts (SAM) and network, per-entry exFAT offsets and a find filter, raw read-only
  reads at a disk or volume offset (`read`, `bytes`, `raw-ticket`) and a file system at an offset (`at:OFFSET`)
  (2026-10-21; unlocking an encrypted volume found at an offset done 2026-10-24: `unlock -v at:OFFSET`, CLI and API;
  the GUI's own unlock dialog is offered only for the partitions it lists), volume metadata (`volinfo`, nine
  file systems; serials checked against Windows' own `vol` and `fsutil` on NTFS, FAT32 and exFAT 2026-10-24, all identical).
  Deleted FAT entries, orphaned FAT directories (`fat-orphans`) and UDF deleted FIDs (already listed) done
  2026-10-21; lost directories in allocated clusters (chkdsk's FOUND.000) done 2026-10-24 (`check-volume`'s `lost-directory`); directories past their first cluster done 2026-10-24 (the free directory-like clusters after a full first
  one, past short gaps; an assumption, said per entry). Diff's moves, deleted entries, hashes, under/exclude and labels done 2026-10-21. The small items are done (2026-10-23: `$LogFile`'s plain
  reason and second restart page, `cat --ea` and EA hashes, the slack account, `timeline --fractions`, check-times'
  `records` check and no-log note; check-image ETA 2026-10-22; the index-slack legend dropped, its ask lost). Then artifact parsers: (Recycle Bin `$I` and INFO2 done: `recycle-bin`), (EVTX done 2026-10-22:
  `evtx`; the Windows 11 fixture from make-evtx-windows.ps1 made 2026-10-24 (19 tests pass with it; each event's time checked against the clock the script read, evtx-windows.json) committed by mistake on 2026-10-30 (1110ecdf) with the VM's real computer name in its events; the owner chose (2026-11-23) to regenerate it under a neutral computer name and to fix the tip only, leaving the old name in the private history (revisit before the repository is ever made public); ~~regenerate it~~ (done 2026-11-24 on the VM renamed CDEXP-TEST: its events name CDEXP-TEST, a test checks it; making it again found that `wevtutil epl` numbers record headers from 1 and keeps the live log's EventRecordID, which `evtx` had compared with the file header's next record and so marked every record recovered: fixed); carving chunks from free space done 2026-10-23: `evtx --free`), prefetch (MAM-compressed too), LNK and jump lists, shellbags, UserAssist,
  RecentDocs, RunMRU, browser history (Chrome/Edge, Firefox, Safari; freelist and WAL), (`.evt` done 2026-10-23: read by `evtx`), (pcap done 2026-10-23: `pcap`, conversations and DNS, HTTP and TLS names; no reassembly, no file carving from streams). Then an
  unallocated-space view, keyword search (UTF-8, UTF-16LE) as a job, and signature carving as a job (offsets only,
  read through the raw route; kept backlogged by the owner on 2026-10-21 when the MCP server relayed it; see the carving item below).
  (Done 2026-10-24: hash-set lookup, `hashset` and `hashsets add|list|remove`, CLI, API and GUI: NSRL RDS v3 SQLite
  looked up in place, RDS 2.x and hashdeep CSVs, md5sum-style lists; known-good and known-bad. Run on a real RDS v3 download done 2026-11-05
  (7f501f8): NIST's 2026.03.1 iOS minimal set; its layout matched, but the SHA-256 lookup scanned the 35 GB table (91 s); now through
  the index, 1 ms. Still: a shared database backend: done 2026-11-05 (Postgres, `hashsets import` then lookups; the owner chose that cdexp imports and reads; psycopg the [postgres] extra; checked on a million NIST rows).) Case notes and bookmarks kept per case: CLI done 2026-12-03 (`case note`, `case bookmark`, `case notes`, the owner's pick that day); API routes done the same day (feature `case-notes`); the GUI's **Notes** and **Bookmark…** the same day; `case report` lists the bookmarks and counts the notes (their text not copied), the same day.
- **Independent security review (2026-12-04), in progress.** Two reviewers examined cdexp and the MCP server; their
  reports and the exchange with them are in the review's private repository, not here. Three findings in cdexp have
  candidate fixes on the branch `security-fixes` (not merged to main): a bound on a macOS background-items store's
  text and work, a version class for web sources with no strong ETag, and a header deadline and connection cap in
  the GUI's server. Each is validated on macOS, Windows x64 and Linux ARM64 (Windows ARM64 pending) and waits for
  the reviewers' own verification; merge after it. The MCP server's findings are its principal's. `stable-20261204`
  predates the fixes and its record says so; the next named build carries them.
- **The security review's verdicts (2026-12-04) and what they leave.** All three of cdexp's findings are verified
  fixed by the reviewers, each for its focused path, and the branch is merged (2026-12-04). The web-source fix took
  three rounds: every read asks the source unless the examiner chooses reuse (the owner's decision), and the way of
  reading is each opened disk's own. The next build is named: `stable-20261204b` (39843d71), after the whole run found and a
  commit repaired a break of the AWS reader that the merge brought (docs/stable-builds.md). `stable-20261204b` is deployed on
  macOS and Windows x64 with its MCP pair; `stable-20261204c` followed the same day. The reviewers keep separate: the whole suite, a running GUI with two disks of one source, a real remote
  server, and release gates. Hardening they noted, not blocking:
  - an output names how the session's disks were read, not only its own: the GUI's export manifest done
    2026-12-05 (it names only the exported disk's sources; the GUI holds many disks). A command's provenance file
    and manifest still name every source the command opened, which are the disks it was given;
  - the GUI server's request head could pass its 256 KiB bound by the last receive: done 2026-12-05 (each read
    stops at the bound and an ending's four bytes);
  - live handler threads exceeding the connection cap: measured 2026-12-05, not brief: 1,000 idle connections
    in 0.08 s kept 1,000 threads. Done: a hard ceiling of twice the cap, the rest closed;
  - a session's pages left by a killed process: done 2026-12-05 (each session holds `session.lock`; the next
    process removes the pages of folders whose lock nobody holds). Not done: folders left by builds before it,
    which have no lock (an age rule would risk a live old build's session). Passed on Windows ARM64.
- **An export tied to the folder a caller checked (2026-12-04; the review's H2/H3).** In `stable-20261204c`
  (17a5eb9a): `outdir.py` (POSIX), `winat.py` (Windows, ported from the MCP server), the GUI API's `output_identity`,
  the manifest's place-in-the-folder `output`, the case report reading it. Run on macOS (APFS), Linux ARM64 (ext4)
  and both Windows machines (NTFS). Open:
  - the reviewers verified the record-of-location change for its focused path; they have not judged the option as
    a whole, nor the MCP server's use of it (its pair is not named yet);
  - other file systems. exFAT and FAT32 on macOS: tried by hand 2026-12-05, the option works there (the driver's
    inode numbers told folders apart and survived a detach and attach; docs/platforms.md), so it does not refuse,
    and need not. On Windows (ARM64, 2026-12-05) it is refused there: Windows gives no reparse tag or file ID for
    a FAT or exFAT folder (error 87), now said as not supported instead of a bare error. (Done 2026-12-12: `identity_of` on Windows reads the
    folder's handle as the export does and refuses FAT and exFAT with its words; on Windows 11 ARM64 at 19034388 an
    NTFS folder gave lstat's own numbers and an exFAT root (lstat: inode 0) was refused; FAT32 not tried.) Was: `identity_of` still
    answers for such a folder on Windows (lstat's numbers), so the check and the export disagree; making the check
    refuse too needs the volume's file system name (GetVolumeInformationByHandleW). Whether to support them
    instead, by the volume serial and 64-bit file index (os.lstat's numbers there), is not decided. Windows 11
    ARM64, 2026-12-05, eight folders on exFAT and FAT32: the index differed between folders, held across new files
    inside, a rename away and back, and a full dismount and reattach (one elevated step, the owner's OK), and
    changed on a swap and on remove-and-make. Untested: a move to another folder, chkdsk or defrag, the volume
    written by another system, very full directories; FAT's index comes from the directory entry's position, so
    anything that rewrites the directory could change it. The refusal stays until that is decided. ReFS and SMB shares: untested anywhere;
  - only the API's `export` has it: `cp`, the GUI's own exports, analysis outputs and `export_range` write by path;
  - the cross-account test of a private export root (the MCP server's runner, at its commit b78901f with cdexp
    `stable-20261204c`): run by the owner on macOS and on Linux ARM64, 2026-12-04, both PASS at both pauses and
    reviewed; Windows x64 cleared and under way, Windows ARM64 after it. The findings stay open until the reviewers
    close them.
- **The documentation site (2026-12-05; docs/design/docs-site-plan.md, the owner's spec beside it).** The owner's
  decisions: built locally only for now, user-facing pages only, built in the local runs and a hand-started
  workflow, no Python or REST reference. Phases 1 and 2 done 2026-12-05 (the local site; generated syntax and
  optional-readers pages, llms.txt, the build in tools/ci.py and a hand-started workflow, offline checked).
  Next: phases 3 (hosting) and 4 (releases), each on the owner's word. Hosting (Azure Static Web Apps) and release integration wait for the owner's word.
- [x] (done 2026-12-29) macOS package: its table of contents named the building account. It is packed again without owners and times before it is
  signed, and a build whose package has them stops, the signed one too. The time of the packing itself stays: `xar` always writes it.
- [x] (done 2026-12-29) macOS package: Installer installs one that was packed again: installed over an older version, run and removed on clean macOS 15 and 26
  (packages.yml at c7799f06). Half of its payload's entries are named `._`: they hold only the mark `com.apple.provenance`, and become no files.
- [ ] macOS package: no signed one was made.
- [ ] **`ext-deleted`, from ZGX's comparison of 2026-12-29:** the earlier files of an inode number that is in use again have no rows, and are not compared
  with the others as holders of the same blocks, though a copy of the inode in the journal can name their blocks (its case ext4:1012, inode 1283).
- [ ] **`ext-deleted`: the words "held other data since" say more than is known** where only the journal's block bitmaps show it: the block was in use
  again, and its bytes can still be the file's (ZGX's case ext4:1007, inode 543). Tell the MCP session first: it reads these words.
- [ ] **After 0.1.1's release commit (the MCP server's request, 2026-12-30):** `xfs-deleted` gives its `extents` as FILE_BLOCK+COUNT@VOLUME_BYTE and nowhere
  the size of a block. Give the rows `data_runs` as `ext-deleted` has, and the block size in the summary, so that a search match can be placed in a
  deleted XFS file. A flag in `features`; tell the MCP server the names first.
- [ ] **Left of the engineering review (lows, found missing from this list 2026-12-30), after 0.1.1's release commit:**
  - **D-902**, cdexp's part (`cdexp/filetype.py`): a Mac program (Mach-O) or a registry hive without an extension is reported as an extension that does not fit; any file that
    begins `FF FE` or `FE FF` is called text, and need not decode as UTF-16; an SVG without an XML header is only text.
  - **D-1003**, done 2026-12-30: characters that show as nothing or as a blank but count as printable are escaped (names.shows_nothing), in the CLI, the GUI, the
    drafted report and the MCP server.
  - **D-303**, cdexp's part: `private.py`'s helpers do not take a path of 260 characters and more on Windows (config and cache folders).
- [ ] A folder that two names lead to is listed under the first only. The volume's problems say so with up to 3 examples; the second name's own row
  should say where its files are, too (ZGX's cases xfs-log:1003 and xfs-log:1020).
- [ ] tests/linuxvm: `compare.py` compares ACLs in their stored form with Linux's converted one, and reports them as different.
- [ ] tests/linuxvm: in ext4:35 and ext4:1025 a replayed time differs from Linux's by 3 s and 61 s. Not looked into.
- [ ] **Windows package, before it is offered (from RTX, 2026-12-23).** (Install, upgrade and removal tried on ARM64, 2026-12-29: they work.) (Built for x64, 2026-12-30;
  the licence texts of uv's launchers and yara-x are in, 2026-12-30.) (The x64 one installed, used and removed, 2026-12-30.) Left: a PATH that is very long, empty, or has `%NAME%` in it.
- [ ] **The Windows package's bytes depend on the length of the build folder's path** (Windows x64 session, 2026-12-30). `set_launcher` in tools/package.py writes zeros over
  uv's old resource values, as many as the old value was long, and Windows leaves them in the file. Since 2026-12-30 the build folder's path has one length
  (`level_folder`), tested on a Mac only. Left: two Windows builds whose TEMP folders have paths of different length, and one SHA-256.
  The cause is proven: from a path of the same length, two Windows machines (11 Pro and 11 Enterprise) made the same package, byte for byte.
- [x] **How the Windows ARM64 package hashes (the owner's decision).** Done 2026-12-24: Windows' own (CNG), `cdexp/bulkhash.py`.
- [ ] Windows ARM64: where `diff --hash` and mail attachments take any error as contents not read, an error of Windows' hashing
  (`BulkHashError`) is said in the same words. Name it as a fault of the computer, not of the evidence.
- [ ] **PBKDF2 through Windows' CNG on ARM64.** Tried 2026-12-24 and left out, for the little it saves: 300,000 rounds of SHA-256 in 0.42 s
  with uv's Python and 0.06 s through CNG (python.org's 0.11 s); with SHA-1 and SHA-512 1.7 times as fast. Worth it if a volume with
  many millions of rounds, or many passwords to try, turns up.
- **The platform plan (2026-12-04; docs/strategy/packaged-builds.md).** Done: `cdexp doctor`, the platform-layer
  guard test, named stable builds (signed tags, tiers, the deployment procedure with the MCP repository's), TEAM.md.
  Done 2026-12-21: the unsigned macOS `.pkg` (tools/package.py, arm64; Intel Macs decided against, platforms.md), the
  Linux archives (ARM64, x64), and GitHub attestations by rebuilding
  (attest-release.yml; first run at 0.1.1). Installed, upgraded and removed on clean macOS 15 and 26
  (packages.yml, 2026-12-21). Next: the signing and notarization step (the owner's Developer ID Installer certificate is there since 2026-12-22; signing only while
  the owner watches), then the Windows packages (Azure Artifact Signing, the owner's to set up), and the
  install wizard for third-party tools.
- (Done 2026-12-11, `winpath.cli_command`: run on Windows 11 x64 with the Azure CLI 2.94.1 and the Cloud SDK 595.0.0; on ARM64 with SDK 594.0.1, which bundles no Python, at f8c1cf4b; az on ARM64 (Azure CLI 2.94.1, an x64 build under emulation) at 14dd905b. Read-only against live accounts on Windows x64 passed at d6a6b10d, 2026-12-12; preserve not run on Windows.) **Azure and Google Cloud commands on Windows (2026-12-04):** `az` and `gcloud` are batch files there (`az.cmd`,
  `gcloud.cmd`), which cdexp does not run with arguments (cmd.exe reads them as commands; 81cce82f). To support
  them, run each CLI's own Python entry point (the Azure CLI's `..\python.exe -IBm azure.cli`, the Cloud SDK's
  bundled Python with `lib\gcloud.py`), found from the batch file's folder; needs a Windows machine with each CLI.
- **The MCP server's eval round r1214 (2026-12-14, on stable-20261213b; the Outlook fix confirmed on the Data Leakage
  PC's OST: 14 live messages in their folders, 4 recovered, 1 index-only).** 1. (done: 5360b1aa) mail's `message` and the
  index cross-check; 2. (done: 4b189472, narrowed in 6c491bb5) text-logs `collapse` and a connection's port; 3. (done: ls's shared-inode slack names have no ref, 2026-12-14) ext
  slack rows on ls showing another file's inode fields; 4. (done: 80553f2e, `message` as STORE#ID, identifiers unchanged) mbox
  identifiers per store; 5. (done: 1f082e16, then
  3927c8b6, ace078ff and 016d8cbc after four commit security reviews) clock set-backs no change logged.
- **The MCP server's eval round r1212 (2026-12-12, the deployed pair stable-20261212 + mcp-stable-20261212, 3 runs of
  the 6 cases, opus-5-5; asked coverage 26/26 in all 3, unasked 2.17, no leaks, no invented facts, no hash slips; 30.8
  min a set from 48.8, the W10 index 44-48 s from 141-147 s; evidence in the server's private eval data,
  scores/r1212/score-r1212.md section 4b).** cdexp-side friction: 1. (done 2026-12-12: a type differing between entry and
  inode, and shared inodes' owner too, given apart as inode_fields) ext slack names in `ls` carry a later file's
  size, times and owner (Linux 3/3; the server flags those rows itself); 2. (done 2026-12-12: --exclude, --no-earlier-files, earlier_files_count) ext-deleted noise across an inode's
  generations; 3. text-logs continuation lines taking the previous line's time (decided 2026-11-04 to keep, with
  time_from/time_before, unless the owner reopens it); 4. Linux coverage: persistence units in /lib (done 2026-12-13: enabled units read, checked: note), packaged
  phpMyAdmin and phpPgAdmin (done 2026-12-13: webapps packaged, removed, server versions), a Linux system summary (done 2026-12-13: linuxsys.py), packages' removed state (done 2026-12-13: state now rows); 5. (done 2026-12-12: also_in, summary.affected_windows; the USB runs' unlogged sessions, which need outside anchors, left) clock jumps: which artifact times a
  jump affects; 6. (from_owner done 2026-12-13: OE accounts from NTUSER.DAT) mail: from_owner null for Outlook Express, and a chat-log parser (done 2026-12-13: mirc.ini identities in text-logs; mIRC lines were parsed already); 7. (done 2026-12-12: summary.user_agents) pcap: user agents repeated on
  every flow; 8. (done 2026-12-12, cdexp's wording; the server maps "carve" to a byte search and a range export) fat-orphans and
  check-disk messages suggest `carve`, which is no API kind (DL r1, r3); 9. (done 2026-12-12: a note, on FAT and exFAT, that --deleted pairs them) exFAT diff
  moves paired without `deleted`; 10. Windows: prefetch \VOLUME{} paths (done 2026-12-12: executable_on_this_volume, executable_path_here), the
  FileZilla volume (done 2026-12-12: an undated volume's note), others. 11. (done 2026-12-12: `unused@OFFSET`) recovered messages had
  no identifier, so `mail --message` could not read one alone (the DL PC's, 3 of 3 runs).
- **The MCP server's eval round r1205 (2026-12-03, MCP f21cfa9 on cdexp 7b1601b0; asked coverage 26 of 26 in every
  run, the first full score; no leaks, no invented facts; evidence in the server's private eval data,
  scores/r1205/score-r1205.md section 4b).** Seen working: google-drive's lost-ino match (row 9 whole 3/3),
  forte-agent (3/3), diff-root's largest (USB diffs of a minute). Asks: 1. diff --hash with a size cap (hash only
  files up to N bytes) (done 2026-12-03: --hash-max-size BYTES). 2. inner disks inherit their parents' order in diff's sides_order (answered 2026-12-03: it is already
  given, as images_older with its note, in every run's result; older stays null by design, since an inner disk's
  contents can be older than its image, and likely_older adds the contents' evidence: nothing to build). 3. exFAT offsets macOS
  wrote: the offset with its real sign beside utc_offsets in find rows (done 2026-12-06: writer_utc_offsets). 4. doc-meta's 8 MiB text cap: an option to
  raise it (a 35 MB document had no preview) (done 2026-12-03: the parts read as a stream, so a preview comes from the start; no option needed). 5. fat-orphans: the orphan directory's own "." times, a per-directory
  entry count (both done 2026-12-05), a warning when a zeroed root and an overwritten FAT make recovery unlikely (done 2026-12-06: recovery_unlikely). 6. owner on unread UDF
  sectors: the descriptor tags near them (done 2026-12-05: nearest descriptors within 16 sectors each way). 7. EWF media type 0x11 still unhelpful after 584dea08 (done 2026-12-03: media flags decoded; rm#2 reads "a physical
  device; Tableau write blocker used", its model Cruzer Fit; the byte itself is 0x11, read again over HTTP). 8. Linux:
  persistence for shell start files, PAM (done 2026-12-05; seven commit-review rounds on its patterns, each
  finding new ways to phrase shell past them: from here on further variations are taken as the known limit the
  guide states, unless one is a common real-world form) and setuid files and a find filter by mode (done 2026-12-06, the owner's choice: modes and owners in the index, find --mode, persistence's setuid and setgid rows); a reused inode's live owner
  named (done 2026-12-05 for xfs-log's inode_now; ext-deleted has no inode_now field); text-logs continuation time (decided). 9. mail and IRC: newsgroup rows' date and preview null (date done 2026-12-05: from Outlook Express's index, checked against 18 articles; the preview stays empty, as the text is not in the file); a
  per-store summary (done 2026-12-05: summary.per_store); a mIRC parser (done 2026-12-06: text-logs kind mirc); a Sent copy's missing attachment in a column (done 2026-12-05: attachment_mentioned). 10. Windows: Java Prefs'
  escaped names decoded (done 2026-12-04: java_name and java_data, by OpenJDK's WindowsPreferences); PSReadLine lines tied to run times (done 2026-12-04: the command `ps-history` and the GUI's analysis of that name); exif altitude 0 as no GPS (done 2026-12-03: kept, as the file has it, with a note that it has no position); usb volume names, LNK
  serials paired. 11. DL PC: recycle-bin against the journal's hard links (done 2026-12-12: other_names); a recycled folder's children read
  "no delete record" (done 2026-12-05: the note says their last name was in the bin, and in a recycled folder); lnk "not a shortcut" with no type (done 2026-12-04: the note says what the bytes are, and for a deleted file that they may not be its own); jump list duplicates (done 2026-12-04: one row, with `times`); programs installed and removed
  between the shadow copy and the image (done 2026-12-12: `system --against LABEL`). 12. well-known shell CLSIDs (done 2026-12-05: 35 more names, each read from a Windows 11 registry by the Windows ARM64 session; three I had from memory were not there and were left out) and a MAC vendor lookup (done 2026-12-05: macaddr.py, from an OUI list another tool installed or CDEXP_OUI; locally administered addresses said). 13. pcap: the
  names the summary counts as rows (done 2026-12-03: they were rows already; summary.rows_by_kind and a note say which).
- **The MCP server's eval round r1204 (2026-12-03, 18 runs, MCP 85bae39 on cdexp d5e4b5e4; asked 98.1%, 0 leaks, 0
  invented facts; evidence in the server's private eval data, scores/r1204/score-r1204.md section 4b).** `launched` was
  used in 4 runs and `lifecycle_reason` in every Windows 10 run; no NetHood friction. Asks, by runs: 1. (done 2026-12-03: matched by name, checksum and size; the record's header is local_entry's
  five columns, not cloud_entry's) google-drive:
  on the DL PC's 1@vss1, happy_holiday.jpg's deleted cloud_entry record has its first bytes overwritten and is given
  only as a deleted local entry with no doc ID: read a record as cloud_entry where its payload fits that table.
  2. (done 2026-12-03: queued_detail; burn 4's folders were new files 74756-8 and others, renamed in at 20:41 and
  deleted at 20:43:20; the ones of 19:46 were namesakes) burns queued_files: burn 4 lists folders the journal shows were recycled 50 minutes earlier: give each queued
  file its deletion time and source. 3. (done 2026-12-03: forte-agent; posted articles: none kept on that laptop) Forte Agent's stores (the Hacking Case): subscribed groups and posted
  articles. The rest of section 4b: 4. (likely_name done 2026-12-03: earlier_name, the earlier file's name; likely_name stays null as it is not this
  file's) ext-deleted: likely_name null where ls and the journal name the file; slack
  rows show the inode's later owner's metadata (done 2026-12-03: inode_fields on shared rows); `@inode` of an inode with inline symlink data gives not_found (done 2026-12-03: the download ticket's `/(inode N)` was not recognised when redeemed).
  5. browser-history has no clock_corrected (done 2026-12-05: --clock-corrected, time_corrected and clock_note). 6. IE double rows: mark the MSHist twin and the local-time "modified"
  twin (done 2026-12-03: the twins had same_as already, 70 on the Hacking Case; the uncounted 34 were
  :Host: records, now kind host). 7. text-logs continuation lines' inherited time (raised again: time null with bounds, and time filters matching
  such lines by the inherited time; r1104 item 6 decided to keep the time with time_from and time_before, as a
  null breaks sorting: left as decided unless the owner reopens it); logins' btmp rows typed LOGIN_PROCESS (done 2026-12-03: event). 8. USB volume to
  device pairing (link LNK volume serials to devices) (done 2026-12-05: lnk's and jumplists' usb_volume). 9. installed then removed programs (CCleaner left no Uninstall
  key) (done 2026-12-03: launched's uninstall_entry). 5's browser-history clock_corrected: the
  correction needs a Windows volume's logged clock changes; the USB runs that asked have none. 10. mail: a per-row body read (done 2026-12-06: --message IDENTIFIER). 11. explorer LastVisitedMRU shell item type 0x3a (done 2026-12-05: no shell item at all: XP keeps the folder as text, whose colon read as type 0x3a); exif GPS edited by an editor (closed 2026-12-06: met by gps_edit_signs since 650f6a3c; the run had left the column out of its columns, which the MCP server now adds with latitude or longitude);
  PowerShell history with neighbouring run times. 12. (done 2026-12-03: Desktop subfolders in the default) lnk's default and Desktop subfolders; launched's "not shown"
  wording (done 2026-12-03: `no run recorded`); journal deleted_as counts counting rows `under` filtered out (done 2026-12-03: it was lifecycle_reason's filter,
  counted before it). 13. FAT/UDF recovery: fat-orphans missing a
  directory of an earlier geometry, earlier FAT32 chains, UDF per-version times (done 2026-12-06: version_times); file_types for ASF and MP4 with a
  `skip` box (done 2026-12-05: MP4 and QuickTime with leading boxes; ASF was already named). 14. layout notes: a whole-disk exFAT read as four 0xf4 MBR slots (done 2026-12-03: a boot sector is no table); media type 0x11 (done 2026-12-03: said as a value the format does not name). 15. Linux
  persistence and web-application inventory (done 2026-12-06: persistence, and `webapps`).
- **The MCP server's eval round r1203 (2026-12-03, 18 runs, MCP 87ab9d9 on cdexp 4264b3aa; asked coverage 99.4%, no
  leaks, no invented facts; evidence in the server's private eval data, scores/r1203/score-r1203.md section 4b).**
  Ranked by runs affected: 1. (done 2026-12-03: the Desktops and NetHood read by default, elsewhere_by_folder in the
  summary) lnk's default scope (8 friction logs): read NetHood and the Desktop by default too, or
  count shortcuts by folder in the summary. 2. (done 2026-12-03: --older-first-likely / older_first "likely") inner disks' `sides_order` null when both acquisition times are known
  (so `older_first` cannot use `likely_older`). 3. (done 2026-12-03: system's guest_clock) a guest clock with no logged correction: anchor an inner image's
  last shutdown to the outer file's modified time, and report the offset. 4. (continuation interval done 2026-12-03: time_before) text-logs: collapse repeated messages (done 2026-12-03: --collapse);
  continuation lines inherit an earlier line's time (error.log lines 196-197 dated 09:41:58 hold the 11:01 exploit's
  notices). 5. (done 2026-12-03: --name, only-name-in-slack-now) ext-deleted: names searchable; `likely_name` null where ls shows the name. 6. (done 2026-12-03: cdexp launched) an "ever launched"
  summary across prefetch, UserAssist, BAM, Shimcache and jump lists; (done 2026-12-03: executable_volume, _serial, _relative) prefetch `executable_path` with \VOLUME{...}
  prefixes; prefetch list with run counts (done 2026-12-03: --list --run-counts). 7. journal lifecycles keyed by segment and sequence (Desktop\temp rows
  "recycled ... as $R...jpg" with created and deleted null while a shadow copy shows the file live later); a reason
  filter keeping whole lifecycles. (Reason filter done 2026-12-03: --lifecycle-reason. The Desktop\temp rows done 2026-12-03: hard links, one recycled and one wiped; deleted_as now says so. The other half was the since cut.) 8. (done 2026-12-03: members, members_total) recycle-bin: a recycled folder's members inline. 9. (done 2026-12-03: queued_files, from the Burn folders' deletions) burns: the staged files
  named per burn. 10. (PDF text done 2026-12-03: pdftext.py) doc-meta: PDF text, and a per-file preview cap (done 2026-12-03: --preview N). 11. evtx: Defender's decoded fields (done 2026-12-03: 1116-1119, 5007; checked on the Africa DFIR 2021 W10 image); (done 2026-12-03: --event PROVIDER:ID) a
  provider-and-ID pair filter (20001/20003 floods under ids). 12. (done 2026-12-03) fsevents: say before the run that the volume has no 13. (done 2026-12-03: partition_table) disk_info: the partition table's own entries, the extended container included. None urgent.
- **The MCP server's eval round r1113 (2026-11-12, 18 runs, cdexp 754258e; scores/r1113/score-r1113.md section 5
  in its private eval data).** Done 2026-11-12: 2 (editing time), 3 (words beside an empty main text), 4 (an IE
  row's local time with its UTC), 5 (`unread_bytes` on udf-history rows, and on every recovery analysis's rows from 5032cd39
  the same day; no test image has a UDF volume with recorded unread sectors), 6
  (Dhcp 1007), 7 (`commit` in /api/info), 8 (an earlier file's cleared size). 1 (the notes master and the handout master are masters: checked on the real winter_storm.amr, read
  from the MCP session's cached pages with no network). None open.
- **The MCP server's eval round r1112 (2026-11-12, 18 runs, cdexp cadfccb; details in the server's private eval
  data, scores/r1112/score-r1112.md section 5).** Done 2026-11-12: 1 (51afd86: dissect.cstruct's expression
  evaluator is not thread-safe, so jobs decoding at once lost records; `parse-thread-safe`), 2 (042e5a5), 3
  (13cc012: the pairing was right, the fragment held the search; said in `state`), 4 (042e5a5: summary `kinds`), 5
  (45a14df: `inode_names`, and a cleared size is null). Also its three later asks: used bytes (diff-root with
  root=/ already gives them), `X-Cdexp-Kind` and `X-Cdexp-Link` on download (3570b56), `nonzero-map --live`
  (167368b; FAT, and NTFS and ext4 checked by content 2026-12-03; APFS gives no file's place, so
  --live says so there). All done (TODO caught up 2026-11-20): 6. XP prefetch
  executable_path null for programs run from the CD (680fa33: no CD path is recorded, so the note says the program
  was likely started from another volume; checked 2026-11-20 on the Hacking Case, CAIN25B45.EXE and CUTE3032.EXE).
  7. .ppt previews start with the slide master's placeholder text (2ff1dda, 38da9a0, b184dd8); a 35 MB .docx gives
  no preview and no reason (2ff1dda: the body left unread is said). 8. partition types in decimal (38da9a0: MBR
  types in hex with their meaning); check-archive says "9 members" and lists 6 (233c123: the three are folders);
  mail-diff and mail disagree on the Drafts copy (4a01e1a: which kind of deleted); a symlink's target text served
  as the file's content (`X-Cdexp-Kind` and `X-Cdexp-Link`).
- **The MCP server's eval round r1110 (2026-11-10, 18 runs, cdexp 6c9aca6; transcripts in the server's private eval
  data, read in place).** Open, most useful first: 1. (done 2026-11-10, `lnk-coverage`: `--all`, and the default's
  `covered`, `elsewhere` and a note naming the folders left out; 153 on the Hacking Case) `lnk` reads only Recent (the Hacking Case's Desktop\Tools, Start
  Menu and NetHood shortcuts left out, and nothing says which folders were covered). 2. (done 2026-11-10, `job-outage-wait`: an
  analysis's read waits out about 4 minutes of outage before it fails; checked against real outages since 2026-11-12: a server stopped, one answering 503, and since 2026-11-19 one taking requests and never answering) long jobs lost to a passing
  network error (fat-orphans and udf-history after 13 min, udf-history at 55%, evtx losing 4 logs and saying done,
  prefetch's 5 read failures): retry each failed item, or rerun only those. 3. (answered 2026-11-10: the MCP server's own tool; cdexp's raw
  download, on a failed source read, resets the connection (RST, which can drop bytes still unsent), so what a client
  received is a prefix of the range: offset plus the bytes received, less the longest pattern's length less one, is a safe resume point, and the raw route takes any offset; and since then the raw
  route waits out an outage within 240 s, `raw-outage-wait`, the MCP server's read timeout being 600 s)
  search_bytes over a whole disk cut off ("ReadError", read_failed) with no resume point. 4. (done 2026-11-10, `volume-metadata-residue`: ext's label and last mount point, and XFS's label, end at the NUL; the rest is `KEY_residue`) volume_info's `last_mounted_on` read to the field's end, not its
  NUL ("/\u0000arget"). 5. (done 2026-11-11, `zipscan-implausible`) zipscan: the "not both" error when neither path nor disk_offset is given; its 256 MiB cap
  said only afterwards; zip64 locator rows with absurd EOCD offsets in random data, unmarked. 6. (done 2026-11-11, `prefetch-only-here`: they had `file` and `prefetch_hash`, not asked for; now `executable_path` and `loaded_only_here`) prefetch rows with no
  .pf name or hash (12 to 15 RUNDLL32.EXE rows not told apart). 7. (done 2026-11-11, `browser-search-once`) browser-history: Chrome rows sharing one cut URL
  with different search_terms; omnibox and results-page near-duplicate pairs. 8. (done 2026-11-11: the AppID is IE's AppUserModelID's, IE 8 to 11 alike) jumplists name IE 11 "Internet
  Explorer 8 / 9" by its AppID. 9. (done 2026-11-11, `journal-recycled`) journal: a rename into $Recycle.Bin has no deleted_as "recycled". 10. (done 2026-11-11, `clock-changes-slow`)
  clock-changes: a forward jump after records already stamped past it, unexplained (a note on a jump made at boot).
  Carried over: (done 2026-11-11, `recycle-bin --contents-info`) recycle-bin rows found only in a shadow copy neither typed nor hashed; (done 2026-11-11, `mail-attachment-hashes`) mail attachments unhashed, and
  attachment_count 0 where the body says files are attached; (done 2026-11-11, `ext-deleted-entries`) on ext, `ls /tmp` shows no deleted entries ext-deleted
  lists, and find's owner is null; `@INODE` of a deleted inode a bare not_found.
  r1110b (2026-11-10, 18 runs, cdexp 68df846; r1110's fixes held, and its open asks came up again unchanged), new:
  1. (done 2026-11-11: the GUI never passed diff its job's log; progress every 2 s, inside a file too) diff with hash and into_images (two 8 GB VMDKs in remote E01s) gives no progress for 23 minutes, and its cancel
  does not stop it: bytes or files hashed of a total, and a size before hashing starts. 2. (done 2026-11-11: inner disks take their outer image's acquisition, labelled) inner disks' sides_order
  "not known" though the outer E01s give acquisition dates: inherit them, labelled the parent's. 3. (done 2026-11-11: the pages, zeros and schema records said; UNIQUE(x) no longer a column) sqlite's "tables
  none found" with no reason: page count, a valid header, a schema found. 4. (done 2026-11-11: `repeated`; auth.log 1,301 against btmp's 1,298) text-logs: syslog's "message repeated N
  times" not counted (auth.log's 450 Failed password lines against btmp's 1,298): a `repeated` column. 5. (done 2026-11-11: deleted_as "no delete record") journal
  lifecycles: `deleted` null for a wiped file whose file_now says deleted: a note on why. 6. (done 2026-11-11: the files found are read with progress) fat-orphans and
  udf-history: progress stuck at "1 file entries" for minutes: a figure that moves (clusters or bytes of the total).
  r1110c (2026-11-10, 18 runs, cdexp dfb932c; 0 leaks, 0 hallucinations, lnk-coverage's note in 10 runs), new:
  1. (done 2026-11-11, `accounts-line-moved`) accounts `since_backup` misses a moved passwd line (the Linux web server's php at line 12, at line 29 in
  /etc/passwd-; moving an account up is a hiding step): a `line_moved` with both lines. 2. (done 2026-11-11: the listing was filtered to FILE_DELETE; lifecycles use the unfiltered pass's pairs) journal lifecycles call a
  replaced Chrome placeholder "deleted" (download.jpg, QCSetup.exe, SDelete.zip: a zero-length file deleted, the live
  file of the same path created within a second): deleted_as "replaced", or a note; c908395 covered only the
  .crdownload rename. 3. (done 2026-11-11, `network-linux` and `persistence-linux`; netplan and systemd-networkd files named, not parsed; shell start files, PAM and udev not read) `network` reads only Windows hives (empty `found` on Linux, no note) and `persistence` is
  macOS-only: Linux interfaces, DHCP leases and startup locations (cron, systemd, init.d, rc.local, ld.so.preload,
  authorized_keys), or at least a note naming the platform read. 4. (done 2026-11-11: a row with no preview always says why) doc-meta's text_preview null with no reason on
  the USB images' $R8FAFWF.doc and NGDC_blank.doc (words 0): a reason. 5. (done 2026-11-11: a note on the root's listing names the label entry) (low) a FAT root's `ls` leaves out the
  volume-label entry: list it, or say so.
  Asked 2026-11-11 (the MCP server's review of its 30f9016, low): (done 2026-11-12, `find-allocated`) find rows' allocated (on-disk) bytes beside the
  logical size, feature-declared, for its hashed-diff cost estimate (a sparse or compressed file's size is more than
  it takes); and (done 2026-11-11: summary `roots`) the diff summary to say which root each side was compared from (a Time Machine side picks its
  backup folder by itself), so an absolute-path exclude is known not to match.
  Asked 2026-11-12 (the MCP server, after adopting e326a19): (done 2026-11-12, `ls-slack-paged`) `ls` repeated an ext
  folder's slack names on every page at or past its indexed count; they are paged by offset and limit.
  Asked 2026-11-12: (done 2026-11-12, `ls-slack-counts`, `unread-flag`) headers for the slack counts and for a folder
  the index build could not read, so its client matches no note text (a folder's name could fool the match).
  Asked 2026-11-12: (done 2026-11-12, `diff-summary-roots`, `diff-root-route`) a feature flag for the diff summary's
  roots, and the root diff would choose, before a job.
  Asked 2026-11-12: (done 2026-11-12) `unread: true` on the other routes' 404s, and both notes kept on a listing.
  Asked 2026-11-12: (done 2026-11-12, `diff-root-bytes`) a byte total under a diff root; (done 2026-11-20,
  `diff-root-allocated`) the on-disk (allocated) total, each file's runs read, up to `allocated_limit` files.
  Asked 2026-11-12: (done 2026-11-12, `find-unread-anywhere`, `diff-root-deleted`) find's unread flag with no `under`;
  deleted totals on diff-root.
  Asked 2026-11-12: (done 2026-11-12) nonzero-map's option errors as a 400 at once, not a failed job.
  Asked 2026-11-12: (done 2026-11-12, `source-waiting-retry-after`) a time on `503 source_waiting`; (done
  2026-11-20, `job-source-waiting-left`) the same on a running job's status, `source_waiting_left`.
  Asked 2026-11-12 (its scorer leftovers, 3b9525c): (done 2026-11-12, `evtx-ranges`) each log's oldest and newest record
  number and written time from the headers alone, to hold back a shadow copy's clock-changes, burns and evtx offer
  where the live log still holds the copy's oldest record. Checked by the MCP session on the Data Leakage PC (7 logs on each of
  volume 1 and 1@vss1: no mismatch); its three wording points done. Unverified: a real log that wrapped.
- **An adversarial review of the r1110 work (2026-11-12).** Three reviewers, 38 defects each proved by a script, all
  fixed the same day (CHANGELOG). Suspected by them and not reproduced; looked at again 2026-11-12:
  - Settled: `allocated=1` on ISO 9660, HFS+ and UDF 2.50 test images gives every file at least its size (no
    undercount seen; 1,837 files); sysklogd's "last message repeated N times" is read now; a Chromium URL with
    other terms in its query than its fragment is the fragment's search, and the row says so; a .ppt master's
    text comes last and marked; a document stream that is there and cannot be read is said to be damaged; a nested `diff --into-images`
    no longer sets the job's progress back for each image; `allocated` of a deleted file is documented as what
    its entry still points at; a raw download's read stays inside its 240 s budget (each read's, by design); recycle-bin
    `--contents-info` hashes a file of any size on purpose (a part's hash is not the file's) and now reports how
    far it is; mail's attachment hashing is bounded by 256 MiB an attachment and by the store's own size.
  - Still open and unverified: clock-changes on an ordinary sleep and resume, whose records may carry new-time stamps with lower
    record numbers than the change (a false slow_since: needs a real System.evtx); text of
    a .ppt's earlier edits appears in previews (needs a real .ppt); netplan is still not parsed (no YAML
    reader here), nor systemd-networkd's .netdev and .link files (its .network files are read since 2026-11-12,
    on hand-written files only).
  - From the MCP server's r1113 score, recurring: inner disks' `sides_order` (done 2026-11-12:
    `likely_older`, an inference from the later side's file dates; `older` stays null). (Settled 2026-11-20: the
    fat-orphans time estimate, 390 s against about 2 minutes, was the MCP server's own `estimated_seconds_left` from
    the scan phase's progress alone, by its own notes; it estimates by phase since, using 259157f's byte totals.) (Done 2026-11-12: `prefetch --list`.) (Done 2026-11-12: `unread_bytes` on the other recovery
    analyses' rows, and `GET .../unread`.)
  - Asked by the MCP server 2026-11-19 (after d289cae). (Done 2026-11-19: XFS slack rows' `carved` and
    `xfs_recovery`, and a `404` for a slack name's path with `slack_name` and `inode`, on ext too; exFAT with no
    readable bitmap labelled `read with no free check`, and `allocation_bitmap`, FAT32 `fat_mirroring` and
    `active_fat` in volume metadata.) Left: a FAT volume's differing FAT copies and cross-linked chains need the
    whole FAT read or walked (check-volume), so no cheap flag is offered; (Done 2026-12-03: FAT32 with mirroring off is read
    from the FAT its ExtFlags name current: dissect.fat, the free check and the census.) exFAT TexFAT (`active_fat`
    1) is still read from its first FAT. (Done 2026-11-19: the CLI's `stat` and `cat` of a slack name's path, and the
    registry `hive` route's `404`, say it is one.)
  - (Done 2026-11-19: `shared=1` on find and ls, feature `find-shared`; `busy_seconds`, feature
    `job-busy-seconds`.) Asked by the MCP server 2026-11-12, very low: a `find` field naming shared extents (APFS
    clones, reflinks), so a diff can take an excluded clone off once; a job's busy time with no read waiting. Left:
    (done 2026-11-19: the CLI's `find --allocated` and `--shared`); reflinks on XFS and Btrfs not tried (no test image).
    Checked on every file system 2026-11-20 (FAT's null fixed). (Done 2026-11-20: Btrfs, UFS and VMFS files'
    runs.) (Done 2026-12-03: F2FS, ReiserFS and EROFS runs in whole blocks, and EROFS's
    tail packed beside its inode counted by its bytes.) Btrfs runs not tried on a compressed or multi-device image (none to hand); VMFS files over 65,536 blocks
    have none.
  - `nonzero-map --live`: folders' own blocks are live on NTFS, UDF, ext, XFS, FAT and exFAT (FAT and exFAT
    since 2026-11-19, checked against dissect.fat's walk and the exFAT reader's listing on seven images); APFS
    gives file extents since 2026-11-19; APFS and HFS+ folders have no blocks of their own. HFS+ files: checked 2026-11-20 on three images
    macOS made (488 files: live_bytes exact; a compressed file's runs are its compressed bytes). From the review of the repairs (each reproduced and done 2026-11-20 unless said): clock-changes'
  `logged_again` budget (5 million records in all) leaves it empty after about 25 set-backs on a 200,000-record
  log, so `--clock-corrected` then corrects nothing (counted exactly now); a set-back logged only in Security, with
  System rolled over, could still give a false slow_since in System (`past_old_by`); the 20,000-jump timing test may
  pass on the old code on a fast machine (it checks the growth now); (done 2026-11-20, `slack-live-namesake`: reproduced in the GUI, on XFS too) an ext slack row with no ref whose
  path is a live file's is opened by path and gives the live file's bytes; (done before 2026-11-20, found then: `tests/test_linuxnet.py` checks `curl -u admin:...` is hidden) the hook word
  list still shows `curl -u user:password`.
- **The MCP server's eval round r1109 (2026-11-09, 18 runs, cdexp 6c9aca6).** Done 2026-11-10: 1 (check-image's
  cancel takes effect while a batch is fetched), 2 (reads of a remote E01 no longer take turns: per-segment locks, none
  for a remote segment, and the GUI reads the image by offset; a read needing a page of a job's prefetch waits for that
  run only, not the batch), 3 (`text-logs-utc-year`), 4 (`read-failures-per-job`: per job, `failed_reads` with source
  and range; the udf-history note's promise dropped), 5 (`source-unreachable`; a probe with no answer no longer ends a
  set). Not checked against a real remote E01 at the MCP server's scale; their next round is the test. 6 (done 2026-11-10,
  `find-unread-note`: /usr/php was recorded, and ls's X-Cdexp-Note said so, but find under it had no note; /etc was a
  failed inode read the walk took for kind "other", now retried and recorded). 7 (done 2026-11-10: not caught mid-write: Windows removed the .ost and its Search files from the copy as it made it;
  mail and search-index say so, research log 97). 8 (done 2026-11-10: `diff-sides-order`, `--older-first`; `diff-record-reuse`: the Eraser Logs
  move was a record used again, as the eval said). 9, carried over (2026-11-10): done: Office File MRU in explorer (`explorer-office-mru`, with `opened`); fat's
  label with no 8.3 dot. Not cdexp's: evtx rows in time order (`sort: "time"`, feature `evtx-sort`, is there; the
  MCP tool passed none); the "duplicate" CustomDestinations rows were asked for without `arguments` and
  `description`, which tell a jump list's tasks apart (unverified: the image was not read again). doc-meta previews for Word 97-2003 .doc files done 2026-11-10
  (`doc-meta-doc-text`, cdexp/wordtext.py; checked on textutil's .doc only: Word itself could not be driven, a
  dialog; .xls and .ppt text done 2026-11-12, `doc-meta-xls-ppt-text`, on hand-built streams only: not checked against a file Excel or PowerPoint wrote). Open: (done 2026-11-12, `nonzero-map`) a map of a volume's non-zero ranges
  (the MCP server's shape, 2026-11-10: runs of at least `min_run` bytes, default 1 MiB, as offset and length, merged
  across zero gaps under `min_run`; `granularity`, default 4 KiB, a block non-zero if any byte is; `max_runs`, default
  1000, with `truncated` and the offset to resume from; per volume, offsets relative to it, with
  `volume_disk_offset`; lower priority than the OLE previews); (looked at 2026-11-12 with the owner's OK, on the image read by range from Digital Corpora into
  ~/.local/share/cdexp-research/usb-0716, and on a fresh exFAT image on macOS 27.2.1) exFAT on a Mac, an access time
  before the created time: macOS's created and modified times read right as UTC in 2012 and now (the volume's
  Spotlight store agrees to the second on `VM.vmdk`); access times macOS wrote alone on usb-0716 fall at night and,
  for three PDFs, before their creation, and read 8 hours later would fit, but nothing confirms it: left as stored,
  flagged, and said in the guide. Open: a second source for those access times (the Mac's own system image of the
  same scenario, if its logs show when the drive was mounted).
- **The MCP server's eval round r1104 (2026-11-04, 18 runs, cdexp c0ee7e2).** 1 (done 2026-11-04: remote read errors say "the disk's source"; RemoteError.source holds the host and file name for the CLI's own line) row notes quoted the source's host and segment file. Done 2026-11-04: 2 (374b942, Forté Agent named), 3 (774b75a, a driver's empty event packet left undecoded, Tcpip 4201 read, binary dumps as hex; checked on the Hacking Case read from NIST), 4 (a2a0575, a delete record written after the name was taken), 8 (0ce7899, @SEGMENT-SEQUENCE), 9's MSHist part (407d06d, 2cae40d: copies within a second; 70 marked on the Hacking Case, not 52). 6: decided against: time stays the line's or the line before's, time_from says which, and a null would break sorting. Also found there: remote split sets and E01s warned of a failed read on every open (66fe59c, 98886d3). Also queued after cff9188 and done (76bb27c): pcap's third record of this machine, the System log's W32Time 35; on the Hacking Case it shows interception holds other machines' traffic. Done 2026-11-04 too: 5 (fcdfbfd: a name live before the inode's file was made is an earlier file's; likely_seen; checked on the OSDFCon webserver read from archive.org, 58 inodes changed; 1834903's .passwd.swp was right). Open: 7. (done 2026-11-08: `live` and `missing` in search-index, spotlight and installs alike, feature `on-volume-words`) search-index on_volume wording differed from other jobs'. 9. Chrome's double search rows (need the rows: one row per visit of the search's URL may be what they are). Carried over: diff into nested images (done 2026-11-05, be15488: --into-images), mail diff by Message-ID (done 2026-11-05: `mail-diff`), exFAT atime-before-btime flags (done 2026-11-05: `check-times` on FAT and exFAT), clock-corrected times (done 2026-11-05: `timeline --clock-corrected`; clock-changes' wrong_since and logged_again), accounts against passwd- (done 2026-11-05: since_backup and backup; the webserver's mail account given a shell, password and sudo).
- **The MCP server's eval runs of 2026-11-04 (18 runs, cdexp bb1fbde).** 1 (done 2026-11-04: `mail`'s `stores_not_read` and `missing_readers`, its first note, and `/api/info`'s `optional_readers`) a mail job over an .ost with no libpff ended done with 0 rows. 2 withdrawn by the MCP server (cdexp already flags them; its agents' columns left the flags out). 3 to 11 done 2026-11-04 (4b84a02, b4b950b, 46de0c3, fdebf4a, 47c0832, 21acf2e, 2f07dd5, 979739e, 5fbcffc). 12. (done: cff9188, `local_side` and `local_from`) pcap: which addresses are the capturing host's. 13. (done: 1438bb0, `--path` a folder) check-archive: accept a folder.
- **From the MCP server's eval round on CFReDS Data Leakage rm#2/rm#3 and NGDC usb-0716 (2026-10-21).**
  UDF's older directory versions: done (`udf-history`, 2026-10-21; old VATs are not read: a file whose only File
  Entry an older VAT points at is found by the scan, but the scan does not use those VATs). volinfo: flag a
  UDF partition longer than the image (done 2026-10-22). The usb-0716 exFAT `@ref` bug is fixed (2026-10-21). Also asked: journal
  `under` (done 2026-10-22); find time ranges (done 2026-10-22); (done 2026-10-23: open-inner on an image it opened, 4 levels at most) open-inner on an inner disk (a
  zip inside an opened VMDK); check-volume for FAT chains (done 2026-10-23: FAT copies, boot backup, FSInfo, dirty flags, chains, cross-links, lost chains) and UDF integrity (done 2026-10-23: anchors, both descriptor sequences, the integrity descriptor), and exFAT (asked by the owner
  2026-10-24; done the same day: boot checksums and backup, flags, entry-set checksums and name hashes, chains against
  the allocation bitmap, cross-links, lost clusters; clean on Linux-, macOS- and Windows-made volumes). (Diff's moves, deleted entries and
  filters were already queued.)
- **The MCP server's eval round 5 (2026-10-21), most useful first** (1, FAT times read as UTC, is fixed; 2-5, 7 and 8
  are done too, found 2026-10-23 in commits a21ac27, 1c76709, b0a7a5b, 31f0179, 7c35fa8 and the `network` command):
  2. a file-type (signature) column for fat-orphans and udf-history rows, and for find/ls, with an
  extension-versus-signature mismatch flag; 3. diff on exFAT: match moves by first cluster (four PDFs on usb-0716 came
  out as added plus deleted), and `stat` to show live exFAT entries' first cluster; 4. "cluster in use again" to name
  the file that has the cluster now; 5. diff --hash to say which files it hashed and why not ("sizes differ") and how
  many; 6. (done: info's `not read at`); 7. an
  "owner of this offset" lookup (live, deleted, orphan or udf-history entry), like TSK's ifind/blkstat; 8. network:
  MAC addresses and fixed IPs from the adapters' class keys and NetworkCards, or a plain "not stored" (Hacking Case);
  9. (done: `cdexp system`); 10. (done: diff warns when A was acquired after B).
  The owner chose instead (2026-10-21): every time on two clocks, UTC and local, with the zone of record (done).
  Done 2026-10-23: Windows' Dynamic DST (per-year rules in SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\
  <zone>\Dynamic DST), applied per year as Windows does. (done 2026-10-23: Properties' Set zone…) a GUI control to set the zone (the API and CLI
  have it).
- **Parser sources for round 13:** see [docs/forensics/parser-sources.md](docs/forensics/parser-sources.md) (what to
  take, what to build, in what order; researched, not yet tried).
- **The MCP server's real-world round 32 (2026-10-24; 6 of 6 succeeded, no hallucinations in twelve rounds, no leaks;
  14 ready-made calls offered, 9 taken, 0 false positives).** Ranked: 1. (done 2026-10-24: the request row left out
  where its exchange row covers it) pcap: each POST listed twice. 2. (done 2026-10-24: 0x5855 read; each member's basis in stat, DOS-only counted) zip member times: DOS local shown as UTC; read
  the UX (0x5855) and extended timestamp (0x5455) extra fields, else say local. 3. (done 2026-10-24: not stale: Google Instant's fragment holds the search, now read first; a really foreign
  URL row is flagged) browser-history: Chrome keyword rows
  with a stale URL. 4. (done 2026-10-24: usb's label_shared_with and a note; DL PC IAMAN $_@) a volume label two volumes share. 5. (done 2026-10-24: last_logon.sam and a note; DL PC 6,012 s apart) system: LogonUI's last logon against the SAM's. 6. (done 2026-10-24: inferred from $R for $I records)
  recycle-bin `purged` null though the contents are gone. 7. (done 2026-10-24: summary.failed_logins and a note; webserver root x1298) logins: btmp's failed logins per user and host. 8. (done 2026-10-24: descriptors by tag, earlier VATs; doc-meta's created_after_last_save) owner
  on UDF: name UDF's structures; doc-meta: created after the last save.
- **The MCP server's real-world round 33 (2026-10-24; 6 of 6 succeeded, no invented facts, no leaks; every round-32
  answer it used read correctly).** Round 37 (96% of asked findings, 0 invented): 1. (done 2026-10-24: a `note` column)
  text-logs continuations say "time of the previous line" in words; 2. (done 2026-10-24: every record of a file that
  had a matching name; feature journal-name-lifecycles) journal: a name filter to keep every record of a matched file's
  lifecycle; 3. (done 2026-10-24: hard_links) lifecycles: mark hard links; 4. (done 2026-10-24: from its strings; the binary data is
  a zero status) evtx: decode XP's Dhcp 1007 binary data (the MAC).
  Round 33: 1. (done 2026-10-24: EWF, AFF and AFF4 unread ranges; RM#3's) owner: an offset in a
  range not read says "in a range not read (read error)". 2. (checked 2026-10-24: the rule holds on all 24 downloads of
  the DFIR CTF 2021 Windows 10 image; a plain rename takes no other file's name, so null is right; tests and docs say
  so) journal: took_name_of null on a Windows 10 Chrome .crdownload rename pair; check the 60 s / same-folder rule. 3. (done 2026-10-24: a time_from column) text-logs: continuation rows
  take the previous line's time; mark it (time_from: "previous line"). Also asked: ext volume metadata's free block count and
  block size; and whether an IMAPI2 Live File System write leaves DAT/FIL/POST#####.tmp in Temp (needs a recorder).
- **The MCP server's real-world round 31 (2026-10-24; 6 of 6 succeeded, no hallucinations, no leaks; 11 ready-made
  calls offered, 8 taken, 0 false positives; the HC agent found the Hotmail message through the POST note).** Ranked:
  1. (done 2026-10-24: `request` and `status` columns) pcap: METHOD path in a column of its own. 2. (done 2026-10-24: other Outlook kinds counted, not compared; none on the DL PC; and search-index's on_volume, DL PC 29 gone) mail: the search
  index's items not in the store, of every kind. 3. (done 2026-10-24: it did; now said) evtx with a provider filter: say whether the clearing check saw
  every record. 4. (done 2026-10-24: kind continuation) text-logs: continuation lines take the previous line's time. 5. (done 2026-10-24: in state, the note and summary.local_offsets; HC: UTC-05:00 for 43) browser-history MSHist: the offset
  applied to local-only times. 6. (done 2026-10-24: on the records, found in the first pass; file_now on lifecycles) journal: name_taken_by outside lifecycles; file_now by default. 7. (done 2026-10-24: latitude_dms, longitude_dms) exif: degrees,
  minutes and seconds beside decimal GPS. 8. (done 2026-10-24: link_target, fast and slow; webserver 2,165 of 2,739) ext-deleted: inline (fast) symlink targets. 9. (done 2026-10-24: SID from ProfileList; HC RID 1003) XP last_logon: SAM user and
  SID. 10. (done 2026-10-24: `..._local` beside the UTC and the offset; the MCP's example was the metadata route) UDF: a "Z" beside an offset in one time string.
- **The MCP server's real-world round 30 (2026-10-24; 6 of 6 succeeded, no hallucinations in rounds 21-30, no
  leaks; check-image ran for the first time; misses now from agents not running offered analyses or hiding
  columns).** Ranked: 1. (done 2026-10-24: progress every 5 s and batch prefetch) check-image on a remote E01 stuck at
  chunk 0 for 9.6 min, cancel late. 2. (done 2026-10-24: a note) pcap summary: name the POSTs that carry form bodies. 3. (done 2026-10-24: unpaired) usb: why a volume is left
  unpaired. 4. (done 2026-10-24: summary.events and a clearing note) evtx summaries: event IDs with their providers (104 is log cleared only for Eventlog). 5. (done 2026-10-24: system's last logon) the last user
  to log on (LogonUI, SAM). 6. (done 2026-10-24: a note) diff: a constant time offset between two sides' matching files (FAT local, UDF UTC).
- **The MCP server's real-world round 29 (2026-10-24; 6 of 6 succeeded, no hallucinations, no leaks; 7 of 9
  ready-made calls taken, 0 false positives; "No problem" reported for the first time, from mail's index-only rows; the
  burns' caller kept an inference; the quick format quoted with its hedge; pcap's Windows CE user agent used).** Ranked:
  1. (done 2026-10-24: the row's note and the result note say what it dates) shellbags: a ZIP_CONTENT item's
  folder_written was read as the zip's open time. 2. (done 2026-10-24: rows marked and a note listing the typed commands, with days after the installer) packages: flag late or manual installs (apt history's Requested-By
  and Commandline long after the base install; eggdrop missed twice). 3. (done 2026-10-24: http exchange rows, bodies reassembled; checked against tshark) pcap: HTTP bodies of short exchanges
  (reassembly). 4. (done 2026-10-24: --lifecycles, took_name_of and name_taken_by) journal: one row per file lifecycle (create to close), with same-name replacements marked (Chrome's
  download placeholder and rename). 5. match_hashes: say when the two sides' times have different bases (FAT local,
  UDF UTC).
- **The MCP server's real-world round 28 (2026-10-24; 6 of 6 succeeded, no hallucinations, no leaks; 6 of 8 ready-made
  calls taken; doc-meta's recovered titles 17 of 17; sticky-notes found the note; W10 16.3 min, slowed by a 302 s
  search_bytes and slow remote reads).** Ranked: 1. (done 2026-10-24: rows) mail: list the indexed-only messages, not
  just their count. 2. (done 2026-10-24: out_of_order) timezone history: flag records out of time order (the DL PC's single Pacific record, stamped
  by the pre-setup clock). 3. (done 2026-10-24, as an inference: the caller name is the program's own choice and Explorer's is undocumented) cdrom 133 decoded: say "Windows' own disc burning" for the caller "Windows", if that holds.
  4. (done 2026-10-24: source_mac, destination_mac, user_agents; files with no extension checked by signature) pcap: MAC addresses and HTTP user agents per conversation; find extensionless captures by default (cost). 5.
  (done 2026-10-24, by the root, not the entries: Windows 11 left a deleted folder's entry unmarked) fat-orphans: "reformatted (quick format)" when orphans are intact, if that inference holds.
- **The MCP server's real-world round 27 (2026-10-23; 6 of 6 succeeded, no hallucinations, no leaks; 1,833 s in all,
  the fastest yet; the Windows.edb fill answered DL PC Q59 unprompted; the diff move fix confirmed on the USB case;
  clock-changes measured the guest's -10,798 s corrections).** Ranked: 1. (done 2026-10-23: a note and summary.indexed_only; one on the DL PC) mail: say how many
  Outlook items only Windows Search's index holds, so agents run search-index (Q42-46 unreached). 2. (done 2026-10-23: events_in_window) clock-changes:
  flag logons and shutdowns within a large jump's window. 3. (the MCP server's own cell cut: its agent saw only an earlier occupant's name; likely_from and the later
  names were cut; nothing here) ext-deleted likely_name still wrong in some cases. 4. (done 2026-10-23: the 6013 zone history, and a `changed` line) timezone `earlier`: bound when the change happened (the key's write time, events 6013
  or Kernel-General 1). 5. (done 2026-10-23: evtx `decoded`; the caller "Windows" took the drive alone; a burn is still an inference) decode cdrom event 133's data. Also: (done 2026-10-23) journal `--name` to take several names.
- **The MCP server's real-world round 26 (2026-10-23; 6 of 6 succeeded, no hallucinations, no leaks; DL PC in 216 s;
  agents took 1 of 6 ready-made next calls, the cdrom evtx one; google-drive run unprompted; timezone's `earlier`
  gave W10 Pacific).** Ranked: 1. (done 2026-10-23, e14c879: a move's side A is A's live copy; "not on side A: made
  after A"). 2. (done 2026-10-23: filled and named in the note) recovered mail's own
  to/attachments empty where the matched Windows.edb item has them. 3. (done 2026-10-23: `clock-changes`, Kernel-General 1 and Security 4616, CLI and GUI) guest clock-set events. 4. (done 2026-10-23, b085890: google-drive names the shadow copies when its databases are deleted).
  5. (done 2026-10-23: kind and newsgroups) mail: a mail-or-news column. 6. smaller: (done 2026-10-23: the creation-time rule) ext-deleted likely_name gaps,
  signature-search ergonomics (ctime filter done 3bb37a7).
- **The MCP server's real-world round 25 (2026-10-23; through 74b94c0; 6 of 6 succeeded, no hallucinations, no
  leaks, 2,178 s against round 24's 3,986; `explorer` answered the DL PC's "secret" search and the Live File System
  burn setting; the agent ran neither sticky-notes nor search-index, nor found the cdrom burns of rounds 21-24).**
  Ranked: 1. (answered 2026-10-23: search-index on the DL PC gives "No problem" as item 388, Inbox, spy, sent
  2015-03-24 13:33:45 UTC; mail has it nowhere, live or recovered). 2. (done 2026-10-23, b79b1d0: filled from the index and named in the note)
  recovered "RE: Good job, buddy." has null
  body and attachments in its own columns (the note carries Windows.edb's). 3. (done 2026-10-23: the earlier zone's tail left
  in TimeZoneKeyName's cell; Pacific on the Africa DFIR image) timezone: an earlier zone (W10's change from UTC-7)
  only inferred without evtx. 4. (done 2026-10-23: likely_name from an
  inode's only name, heard after its deletion, with likely_from; --after/--before) ext-deleted: likely_name null on
  obvious names; no time filters.
  5. (done 2026-10-23: moved files' contents compared
  with --hash) diff: hash null for moved files (round 23's item). 6. (done 2026-10-23: held now by, as stat) doc-meta:
  "in use again" could name the record's owner.
- **The MCP server's real-world round 24 (2026-10-23; search-index and the OST recovery in; 6 of 6 succeeded, no
  hallucinations, no leaks; 3 of 4 recovered OST messages with recipients and bodies).** Ranked: 1. (done 2026-10-23: a directory
  whose listing fails on a remote read is tried again after 5 s and 20 s, then recorded; the index job carries
  incomplete/unreadable_dirs/unreadable_paths, ls and the folder view say what is missing, diff leaves it out). 2. (done 2026-10-23: a
  recovered message's note names the Windows.edb item with its subject and sent time: "RE: Good job, buddy." is
  item 393, to spy.conspirator@nist.gov with space_and_earth.mp4; attachment_count empty when unknown). 3. (done 92f3e86: `explorer`). 4. (done 2026-10-23: `free-search`, ext's free blocks
  only, the webserver's 28.9 GB in 798 s) raw search of free space only, for ext4 (32.8 GB at 0.93 MB/s). 5. (done 2026-10-23: `google-drive`, the sync log,
  snapshot.db and sync_config.db live or deleted, through sqlitecarve.py. Not done: Drive for desktop's DriveFS;
  index pages, where sync_config.db's account row also survives). 6. (done 2026-10-23: sshd, PAM and sudo
  lines give address and user; 1,178 on the webserver's auth.log) text-logs: `address` empty on sshd
  lines that name the IP.
- **The MCP server's real-world round 23 (2026-10-23; commits to 4aa141e in; 6 of 6 succeeded, no hallucinations in
  about 250 claims. doc-meta --recovered: 17 of 17 on rm#2 and rm#3, titles matching the key; mail: 18 messages, 4
  from the OST's unused space, sent mail with from/to, 15 of the key's 16 (the 16th, "No problem", is only in
  Windows.edb); prefetch 330 s with progress, was about 8 minutes).** Ranked: 1. (done 2026-10-23: bodies, recipients, attachments and
  folders through stale node B-tree pages; 3 of 4 whole, the 4th's subnode block written over. PST version 23's encoded blocks done 2026-12-13 (compressible encryption decoded, a real PST made in Outlook); its node B-tree done the same day (512-byte pages, wSig-checked trailers); high encryption done 2026-12-14 (test-built PSTs only). Not done before: PST
  version 23, whose 512-byte pages and 16-byte block trailers differ; compressed RTF bodies done 2026-12-12: rtfcomp). 2. (done 2026-10-23: `search-index`, Windows.edb on Windows 7
  and 10; the "No problem" message. Windows 11's SQLite Windows.db done 2026-12-13, checked on a real 14 GB index 2026-12-14 (1,345,759 items). Not done: the ESE database's transaction logs). 3. (done 2026-10-23: `explorer`, WordWheelQuery, TypedPaths
  and TypedURLs, RunMRU, RecentDocs, the Open and Save dialogs' lists, CD Burning). 4. (done 2026-10-23: `sticky-notes`, StickyNotes.snt with the
  Metafile's IDs and free-space RTF. Not done: Windows 10's plum.sqlite, for want of a real one to check). 5. (done 2026-10-23: `cdexp sqlite`) a generic SQLite
  row reader. 6. (done 2026-10-23: 5903f87 moved rows hashed;
  noise marked, counted and filterable) diff: hashes on moved rows, and noise counted apart. 7. ext-deleted
  (done 2026-10-23: their inodes' times are later files' (gcc's temporaries); likely_from says so,
  and 9 more are named by the creation time) likely_name null for the webserver's ofs-lib files. 8. (done 2026-10-23: gps_edit_signs) flag EXIF GPS that
  looks edited. 9. (done 2026-10-23: shellbags'
  `device`, and the phone named) tie an MTP shellbag entry to its usb portable_devices row. Also (done d6b5cf2): remote errors quoted a source URL's path; they name
  host and file only, and scrub() drops user:password@.
- **The MCP server's real-world round 22 (2026-10-23; the first fully blind round: no case text anywhere; before
  678a23d, 1282a71 and f0b1ecb; 6 of 6 succeeded, no hallucinations in about 190 claims. DL PC: all four burns found
  blind from cdrom event 133, 17 of 17 renamed documents typed through the shadow copy; Hacking Case: IP and MAC;
  rm#3's 16 unread sectors match the key's read-error list; Win10: the LG Q7 and its serial from 959f94f).** Ranked:
  1. (done 2026-10-23: `doc-meta --recovered`). 2. prefetch: (done 2026-10-23: each file logged, in the GUI's
  progress form) and perhaps a filter beyond name globs; exif ran 8+
  min on /Users/John Doe before f0b1ecb, and usb took 103 s while both ran. 3. journal: (done 2026-10-23: not a reused record; the path is
  the journal's own, and two files had it at once: `file_now` tells them apart). 4. (done 2026-10-23: commit times in `names`) ext-deleted times per
  earlier name. 5. (done 2026-10-23: `clock-changes` lists each jump, large ones flagged) a guest clock-jump warning. 6. (done 2026-10-23: fat-orphans lists each folder once). 7. (done 2026-10-23: `inside`) udf-history: a per-row pointer
  for a UDF deleted folder's contents. 8. (done 2026-10-23: doc-meta for PDFs).
- **The MCP server's real-world round 21 (2026-10-23; 6 of 6 succeeded, no hallucinations; it caught an eval
  leak).** 1. (done: `lnk`'s note named a case's volume label; no string outside docstrings and comments names a
  case now, and a test keeps it so; the MCP server stripped its own). 2. (done 2026-10-23: doc-meta --recovered; rm#3's 17 read). 3. (done
  2026-10-23: --changed-after/--changed-before) a ctime filter on `find` (inode change / MFT entry modified:
  `changed_after`). 4. (done 2026-10-23: `clock-changes`) a warning when a guest's clock jumps
  at boot (the usb-drive-diff agent found the VM's clock about 3 h fast by itself). 5. (done: MTP/WPD devices in
  `usb`). 6. udf-history detail per file version. Also (done): evtx's dirty-header note once, not per file.
- **The MCP server's real-world round 19 (2026-10-23; six of six succeeded, nothing invented, checked against the
  transcripts. DL PC: the burns rebuilt from the journal and LNKs against the key's timeline (practice 15:40, the
  16:40 to 16:45 burn and verify, the type-1 disc 16:53 to 17:01), every time conversion right, 9 of 12 mails, 10 of
  13 Bing terms; usb-drive-diff: Coral's Thunderbird through `mail`, 29 rows, the orphaned draft).** New, most
  useful first: 1. to 5. done 2026-10-23: journal's "duplicates" are each change's two records (distinct USNs; a
  note says so and points at --closes-only), and exclude keeps matching the new path only, on purpose (a file moved out
  of an excluded folder is kept; the note says so); recycle-bin names the path inside the shadow copy; lnk's
  drive_type is the LNK's own VolumeID value (DRIVE_FIXED for all four "Authorized USB" shortcuts, one checked by hand in its
  bytes; a note says so); browser-history's 43 rows were a weekly MSHist file's, `database` already named it, and they now get UTC
  times from the zone of record; an optical disc's E01 drive fields are labelled the reading drive's. Also seen: RM#2's
  E01 media type is 0x11, which MEDIA_TYPES does not name (shown "media type 0x11"; libewf's list to check). 6. (done 2026-10-24: check-archive --path, API `path`) check-archive takes no path, and zips inside an inner disk can't be listed (a member listing by path,
  without inflating, would do; see open-inner on an inner disk); 7. small: (done 2026-10-23: `packages`) a Linux installed-package
  list (dpkg status, rpm database), doc-meta for PDFs (done 2026-10-23), stat's UDF extents.
- **The MCP server's real-world round 18 (2026-10-23; the first with full transcripts, every claim checked against
  the tool output; all six cases succeeded, no inventions. Hacking Case: mail read 27 .dbx stores and 2,035
  messages; data-leakage: doc-meta reported all 17 documents; burns not answered).** New, most useful
  first: 1. doc-meta: (done 2026-10-23: OLE files with no mini FAT, which dissect.ole 3.x cannot open, read by
  `docmeta.cfb_streams`; `--by-content` under a folder; all 17 renamed documents in the shadow copy's Recycle Bin
  read; upstream dissect.ole not yet told). (done too: `--recovered` reads fat-orphans, udf-history and ext-deleted recoveries); 2. mail: (done 2026-10-23: the unused-space scan, `pstcarve`, finds
  "It's me" and three more; recipients' SMTP addresses. Not done: an encrypted PST's unused space, and a recovered
  message's recipient rows, attachments and subnode body, which need the store's block index); 3. (done 2026-10-23: exif logs as it goes, where a cancel takes
  effect); 4. (done in 5903f87: moved files' contents compared, with a reason when not) diff `hash: true` leaves moved rows' hash null; 5. ext-deleted:
  reused names still noisy beyond likely_name. Already listed: burns (round 17 item 4), mail from/to (17.1), exif
  and prefetch speed (17.5, 17.6), last_mounted_on "/\u0000arget", open-inner on an inner disk.
- **The MCP server's real-world round 17 (2026-10-22; all six cases succeeded, no hallucinations; the Data Leakage
  PC got the full mail text, 12 of 13 Bing terms, the Eraser wipe and 20 of 24 renames from the journal, all 16
  Recycle Bin records).** Most useful first: 1. mail: (done 2026-10-23: from/to from the message's own sender and
  recipients; SMTP in place of Exchange DNs; `mail --help`); 2. usb:
  (done 2026-10-23: `portable_devices` from Windows Portable Devices, MTP phones included; EMDMgmt volumes paired
  with devices, proven or by time, and with their mounts; B4D8-5399 is E:, disk signature e221034c, rm#2. Not done:
  Windows 10's Partition/Diagnostic event log, whose volume boot records would prove a volume serial's device); 3. logins: (done 2026-10-23: lastlog's user from /etc/passwd); 4. (done 2026-10-24: `burns`; the four burns found, event 133;
  the staging files are in the user's Temp on Windows 7, not Burn\Burn) a `burns` view: mastered burns from System
  event 113 (cdrom) and the DAT#####/FIL#####/POST#####.tmp staging files under Burn\Burn in the journal (NIST's
  answers Q32 and Q33: four mastered burns on 2015-03-24, event-log entries at 15:47:47, 15:56:11, 16:24:46 and
  16:41:21 local time, with their DAT/FIL/POST names; then the switch to "like a USB flash drive" at 16:53:16; the
  correction in c8e6391 was wrong and is undone). The key says event 113, but the image's System.evtx holds the four
  as cdrom event **133** (records 1412, 1416, 1425, 1428, at 19:47:47, 19:56:11, 20:24:46 and 20:41:21 UTC; the
  driver's own packet in the record's binary data carries 0x40040085, code 133), so a filter on 113 finds none: the
  view should take 133 and say the key's 113 does not match the image; 5. to 8. (done 2026-10-23:
  `prefetch --name`; exif's default path, progress, cancel and the files found by contents named; execution's
  no-Amcache note; shellbags' UNC paths); 9. (done 2026-10-24: `reg --apply-unordered-logs`,
  API `out_of_sequence`, flagged) reg: a way to apply transaction logs whose sequence does not follow (flagged, as it can roll a hive back: spoliation-free but
  unverified); 10. (done 2026-10-23: ext-deleted's parent_dir).
- **The MCP server's real-world round 16 (2026-10-22; all six cases succeeded, no hallucinations).** Done: 1. MTP
  items named (shellitems-mtp); 2. `text-logs` (Linux text logs, a syslog line's year from wtmp's boots); 3. Recycle
  Bin records only in a shadow copy; 4. BagMRU's top-level folders rooted at Desktop; 5. `reg --segment` / API
  `segments` for keys whose names hold "/"; 6. logins' uid from /etc/passwd, prefetch progress and its 29-character
  note, system's `programs_unnamed`, and `doc-meta` (OLE property sets and OOXML docProps). (Done 2026-12-12: the CD
  burning staging area named, and 31 more Control Panel items, from Windows 11's ControlPanel\NameSpace.) Was: control
  panel and CD-burning shell items unnamed.
- **The MCP server's real-world round 15 (2026-10-22; linux-webserver and Data Leakage PC, both better: ext-deleted
  put the attack's cleanup on the timeline, mail found spy.conspirator@nist.gov).** Done: 1. mail bodies from HTML
  and RTF, `--bodies`; 2. a journal name filter keeps renamed files' new names; 3. journal `--closes-only`; 4.
  ext-deleted names in journal order with `likely_name` (files made and removed between commits get none: a
  "first seen near the deletion" rule chose wrongly); 5. evtx `--sort time`; 6. shell items inside zip files,
  library items and saved search views named (control panel and CD-burning items still not); 7. recycle-bin looks
  for items gone from the volume in its shadow copies. 8. (kept, 2026-11-08: every analysis's note names both through `rawread.how_to_read()`, and the MCP server's
  instructions map `read` to cdexp_read_bytes) ext-deleted's summary names API routes and `cdexp read`.
- **The MCP server's real-world round 14 (2026-10-22).** 1. (done, b4ad0fd: a timed-out read while recognising an
  image or file system was taken as "not this format", so two archive.org E01s opened as raw disks; `refresh` now
  reopens a raw disk). 2. and 3. done: IE5 `index.dat` history, the skipped index.dat files counted, and search
  rows from search engines' URLs. 4. done: Thunderbird mbox and Outlook Express .dbx in `mail`. 5. done: Office and
  other AppIDs computed from their paths; `<USERS_PROPERTY_VIEW>` and zip items named in round 15. 7. done: prefetch
  `--files`. 6. (usb pairing) done since (the usb-pairing feature). 8. small, all done 2026-11-04: diff's move rows say a FAT or exFAT move keeps no time (02c6a32); owner names the image's unread sectors (done earlier, 4fb7e91); text from OOXML (doc-meta's text_preview, 822d6ef, 63f62cf). From the ext journal work, all done 2026-11-04: the journal's copies of other files of an inode number as rows (8aeb570, ce3c83d); names from the slack of the live directories' blocks (names_now, ce3c83d); meta_bg (ab738a3, d512134, 131c728, f1e45cd: dissect.extfs did not read it at all, every command affected) and external journals (dc90676, --journal-volume; the GUI field 25a54f8); the GUI menu entries for ext-deleted and ext-journal were there already.
- **The MCP server's real-world round 13 (2026-10-22; Africa DFIR CTF 2021 Win10, OSDFCon 2019 Linux, CFReDS Data
  Leakage PC).** No hallucinations; misses were for want of parsers. Most useful first: 1. EXIF/GPS (the Win10 photo's
  location; to be cdexp's, beside file types); 2. browser history SQLite with visits and keyword_search_terms (WebKit
  times), and IE's ESE WebCacheV01; 3. prefetch run counts and last 8 run times (also UserAssist, Shimcache); 4. LNK,
  jump lists, shellbags; 5. Linux: uid/gid/mode on ext entries, utmp/wtmp/btmp/lastlog, accounts from
  passwd/shadow/group, deleted ext4 inodes and jbd2, journal for ext; 6. USN filters: `ref` with a sequence number
  (Filter.match compares the segment only), `under` keeping unresolved "?" paths on request, RENAME old/new pairing,
  an exclude list; 7. a byte range on the file download route (and a tail); 8. (done 2026-10-22, fe31f69: `mail` reads PST and OST through libpff; their unused space since round 23, `pstcarve`) OST/PST; 9. a USB device summary
  (USBSTOR, EMDMgmt, MountedDevices, MountPoints2, setupapi.dev.log, DEVPKEY 0064-0067 times); 10. small: volinfo
  ext last_mounted_on cut at the NUL with the rest as residue, find exclude as a list, recycle-bin to say why an item
  is "not on the volume", timezone's earlier zones.
- **The MCP server's real-world round 12 (2026-10-22).** Done: pcap types, NTFS times before NTFS, the FAT label's
  time, fills named in check-disk (still unexplained: a pattern can carry data). Open: 4. (done 2026-11-07: the download route's 502 and `cat`'s error name the live files, `its clusters are held now by ...`) hash_files on a deleted
  exFAT entry whose clusters are in use again to name the live owner; 8. (done: the last user, 2644023; profiles' last logon and logoff from ProfileList, 2026-11-05, `system`'s
  `profiles`) accounts: a "last user" summary (Winlogon DefaultUserName and profiles' last logon); 9. (done 2026-11-07: zip headers were `zipscan`, LNK files `lnk PATH`; loose $I files now `recycle-bin PATH`, a renamed one read by its content) decoders for zip headers, LNK and loose $I files. Also from its
  scouting: (done 2026-11-06: `CDEXP_USER_AGENT`, default `cdexp/VERSION`) a configurable User-Agent for HTTP sources (dfirmadness.com answers 406 to python-requests').
  From its adversarial review (low priority): (done 2026-11-08: `data_map` and `runs_complete`, and doc-meta --recovered reads by them) udf-history's data_runs leave out unrecorded (sparse, allocated
  but not recorded) extents, so summing run lengths to place a byte in the file comes out low: mark the gaps or give
  each run its file offset; and (done 2026-11-08: keys found from the subkeys themselves, `case_duplicate` and `notes`; the analyses that read keys by path open them the same way since 2026-11-08 too; their notes reach every analysis's output through the hive's own list; values too since 2026-11-08, the first as Windows reads it, checked on Windows 11: research log 89) `reg` reads a key through dissect.regf's case-insensitive `subkey()`, so a crafted
  hive with both `Run` and `RUN` shows the first one's values under both names: flag case-duplicate siblings in the
  key's JSON.
- **The MCP server's real-world round 11 (2026-10-22).** 1. (done: diff pairs a file made and moved between them,
  usb-0716's PDFs); 2. (done: volinfo's layout offsets and `owner --cluster`); 3. (done: check-disk says which came first, with the proof or "likely"); 4. (done: fat-orphans names overwritten FAT entries and sets its count against FSInfo's); 5. (done: check-image says what it checked); 6. (done: exFAT's mirrored offsets read as macOS's from the volume's evidence); 7. (done: diff
  says a modified disk image can be diffed inside).
- **The MCP server's eval round 10 (2026-10-21).** 1. (done: owner on UDF names the volume's structures and tells free
  space by the space bitmap); 2-3. (done: fat-orphans' path and name from a listing
  orphan, and its coverage); 4. (done: check-disk names unlisted file systems' boot sectors, their
  backups and FATs, with the at: label); 5. (done: the "where else to look" note is
  the MCP server's; `network` reads XP's WZC preferred networks as `profiles`); 6. (done: `recycle-bin` reads INFO2 and $I).
- **The MCP server's eval round 9 (2026-10-21).** 1. (done: diff's lowercase `from` of a moved directory); 2. (done: fat-orphans says an orphan's name is
  unrecoverable); 3. (done: check-image names the files in its damaged
  ranges); 4. (done: the notes name the API route,
  the hash and extract); 5. (done: access/change times before the created time are
  flagged).
- **The MCP server's eval round 8 (2026-10-21).** 1. (done: XP's wireless profiles from WZCSVC, with a note that XP keeps no gateway MAC);
  2. (done: diff --hash's per-row status); 3. (done: stat on live
  exFAT entries: first cluster and NoFatChain); 4. (done: macOS's inverted exFAT offsets, verified and corrected in `times`); 5. (done: stat's `held now by`); 6. open-inner from a byte range (a carved ZIP or VM disk); 7. check-disk to name
  boot-sector-like regions (FAT32 boot sector, serial), as volinfo at:OFFSET does; 8. flag a VM guest's latest times
  against its container file's mtime on the host (clock skew).
- **The MCP server's eval round 7 (2026-10-21).** Done: the file-type column with an extension-mismatch flag, sha256
  and data_runs on fat-orphans and udf-history rows, and fat-orphans' progress. New and open: 1. (FAT done 2026-11-07: `@ENTRY_OFFSET` is the entry at that byte, decoded there, in cat, stat and the API's entry, ls and download; UDF done 2026-11-08: `@at:ENTRY_OFFSET`, udf-history's `entry_offset`, the File Entry decoded there) recovered files as
  entries the file routes take (@N-style refs for fat-orphans/udf-history rows); 3. (done in round 11: diff pairs a "made and deleted
  between them" row with an added one as a move); 4. (done 2026-11-06: `ls`'s notes on a live exFAT directory, `exfat_dir` in the index) a coverage note when a
  directory lists empty or its first cluster is free (exFAT $RIJCV9H); 5. (done: check-image's `files` in round 9; check-disk's Storage Spaces mirror and parity ranges 2026-11-06, the rest of its ranges lie outside every partition) place check-image/check-disk ranges in the
  file system (the owner-of-offset lookup is done: `cdexp owner`; check-disk and check-image could call it); 6. (done 2026-11-06: `read --fat-entries`, the API's `decode=fat`) decode FAT directory entries at an offset (carving); 7. (done: labels'
  raw bytes in hex in volinfo).
- **The MCP server's eval round 6 (2026-10-21)** (2, the udf-history message, is fixed): 1. udf-history and fat-orphans
  to compute sha256 over each file's data without --extract (read-only); 3. (done: ls on deleted UDF folders points to
  udf-history); 4. exFAT: name the live entry that shares a deleted entry's first cluster, and its
  data length (round 5's 4, from the diff side); 5. find --exclude as a list (as diff's); 6. a note when an atime is
  earlier than the btime (macOS .DS_Store on usb-0716); 7. times later than the containing image's acquisition (guest
  clock drift in a VM). It repeats round 5's order: file type, owner of an offset, unreadable ranges, system summary.
- **F2FS (requested by the CFReDS pass, 2026-10-21).** Moto-E's userdata (NIST CFReDS chip-off) is F2FS, and many
  Android phones use it. Read since 2026-10-23 (`f2fs.py`: checkpoint, NAT and its journal, inodes, inline data and
  folders, node trees; two Linux-written fixtures identical). Moto-E's userdata read 2026-10-23 (America/New_York, 2015-08-19). NEXT:
  (done 2026-10-23: `f2fs-deleted`) deleted and earlier files from older node blocks; --extract for
  them; (done 2026-10-24: LZO, LZO-RLE, LZ4, Zstandard; 4 Linux-written images, 28/28) compressed
  clusters; (done 2026-10-24: Linux's no-key names, 9/9 against Linux 6.1) name fscrypt-encrypted folders
  plainly. (Done 2026-10-24: f2fs-deleted gives an encrypted inode's name as its no-key form, F2FS's TEA dentry hash
  checked against 645 dentries.) Also EROFS (Android 10+ system partitions): read since 2026-10-23
  (`erofs.py`, LZ4; LZMA, DEFLATE, big pclusters, ztailpacking, fragments and interlaced clusters done 2026-10-24, checked against Linux 6.12; Zstandard done 2026-10-24 with the zstandard module, 410/410 on two images Linux 6.12 read; Python 3.14's
  compression.zstd could replace the module later).
- **ReiserFS (requested by the owner, 2026-10-22).** ReiserFS 3.x was a common Linux root file system in the
  2000s (Gentoo, SUSE), so old Linux disks and their images hold it; it has since been dropped from the Linux
  kernel. First step (done 2026-10-23): name it like F2FS (superblock magic `ReIsErFs`, `ReIsEr2Fs` or `ReIsEr3Fs`
  at 64 KiB + 52), so a volume is not shown as blank. Then a reader (spike done 2026-10-23, 7519c5d: `reiserfs.py`,
  the tree, stat data, directories, direct and indirect items; checked 2026-10-23 on a 3.6 image Linux 6.1 wrote, 305 files
  identical (tests/fixtures/make-reiserfs.sh: Docker, QEMU, Debian 12's kernel); a 3.5 image Linux wrote needs an
  older kernel (6.1 refuses mkreiserfs's 3.5 format); deleted items from the journal's leaf copies done
  2026-10-23, `reiserfs-deleted`; (done 2026-10-24: stale leaves in free blocks, checked on a busier Linux-written
  volume, make-reiserfs-busy.sh: free space alone 1,200 objects, 1,127 names, contents identical)): the S+tree (internal and leaf nodes, item heads, stat data,
  directory items, indirect and direct items, tails packed into leaves), and its journal. No permissively or
  AGPL-compatibly licensed Python reader is known yet; check dissect and libyal before writing one, and use
  reiserfsprogs (GPL-2) as reference only. Test images need a Linux VM with an older kernel (or a reiserfsprogs
  mkfs plus files written by a userspace tool).
- **Android 12+ settings_global.xml** is Android Binary XML (ABX). (Done 2026-10-24: `cdexp/abx.py`, read as AOSP's
  BinaryXmlSerializer defines it; auto_time_zone and auto_time shown.) (Done 2026-11-08: checked against a real
  phone's files, Josh Hickman's Android 14 Pixel 7a image: its three settings files and packages.xml read whole.)
  Still: read other ABX files (packages.xml) where an analysis needs them.
- **iPod classic (non-iOS) settings**: /iPod_Control/Device/Preferences and clock are undocumented binary files; the
  NPS 2008 iPod0 images hold the same bytes in both (virgin and reboot2), so there is nothing to decode against.
- **VMware VMDK, the rest.** Sparse extents (monolithicSparse, streamOptimized) are read (2026-10-21). Still to do:
  (done 2026-10-23: descriptor files with separate extents, and snapshot chains checked by CID; checked against
  qemu-img; ESXi's -delta (COWD) and -sesparse snapshot extents done 2026-12-03, checked against qemu-img on disks
  made by hand: no real ESXi snapshot has been read yet), and (done 2026-10-23, also qcow2 and VDI)
  allocated ranges from the grain tables, so `check-disk` skips unwritten space. qcow2 read since 2026-10-23 (`qcow.py`; zstd clusters done 2026-10-24, qemu-img's image identical; LUKS encryption done 2026-10-24, qemu-img's decryption
identical; the old AES encryption done 2026-11-09, qemu-img's decryption identical, research log 93); VDI read since 2026-10-23
  (dynamic, fixed; (done 2026-10-24: differencing images read through their parents, found by UUID and checked;
  VirtualBox 7.2.22's flattening of a base, child and grandchild identical)); (done 2026-10-24: qcow version 1, qemu-img's four images identical) qcow version 1 is refused by name (AFF is read since 2026-10-23).
- **AFF (Advanced Forensic Format).** AFF1-3 read since 2026-10-23 (`aff.py`; Digital Corpora's NPS AFFs identical
  to their E01s), AFD folders too. Correction 2026-10-23: CFReDS's bucket (cftt.cfreds.nist.gov, listed in full, about
  30,000 keys) holds no AFF image, only PDF font metrics named .afm; the NPS iPod and Seed 1 AFFs are Digital
  Corpora's (eight files, all checked). NEXT: encrypted AFF (seed1.aff: AES-256, afflib's affkey segment) and AFM:
  afflib-tools 3.7.20 (Debian 12) could not make a readable encrypted test file (affcat refused it with the
  passphrase) nor an AFM, so there is no reference to check against yet; (done 2026-10-24: AFF4 Standard v1.0,
  identical to pyaff4 on the canonical reference images) AFF4. Still: AFF4 LZ4 on a real container; (done 2026-10-24: pre-standard AFF4, the reference .af4 images) pre-standard AFF4
  (Evimetry 2.x); (done 2026-10-24: pyaff4's plain and hash-based containers, identical; check-archive checks recorded
  hashes and SHA-512-named blocks) AFF4-L logical images. Still: an Evimetry AFF4-L, a logical image striped over
  several containers; (done 2026-10-24: pyaff4's, by password; one past pyaff4's own first bevy) encrypted AFF4.
  (done 2026-10-24: unlock -v image --keyfile, GUI keyfile_base64) a certificate key bag. (done 2026-10-24: check-image, all seven reference images
  match, the striped set's image hash too) the block-map hash.

- **Live response: flush registry hives before imaging (requested 2026-10-21; done 2026-10-23:
  `tools/live/cdexp-flush-hives.ps1`, docs/user-guide/live-response.md; all 10 hives flushed on Windows 11).** On a running Windows 8.1 or later
  system, the newest registry data is often only in the hives' transaction logs, and part of it can still be in
  memory. `RegFlushKey` (`RegistryKey.Flush()` in .NET) on each loaded hive writes it to the logs on disk, so an
  image taken afterwards holds it (cdexp replays the logs). **Spoliation warning, to go in the feature's
  documentation:** this writes to the system under examination. It changes the hives' .LOG1/.LOG2 files and their
  timestamps, adds NTFS $LogFile and $UsnJrnl records, and can trigger Windows to write the hive files themselves;
  run it only as a deliberate, recorded live-response step, never on a system you must preserve as found, and
  never as part of reading an image (cdexp itself never writes to evidence). Shape: a separate helper (a PowerShell
  script or `cdexp-live` command for the live machine) that lists what it will flush, asks, flushes, and writes a log
  of what it did for the case notes. Found while making a dirty-hive test fixture on a scratch VHD in a test VM.

From the [coverage reviews](docs/forensics/coverage-reviews.md):

| Candidate | Source |
|---|---|
| EFS decryption from the volume's own key material, given the user's password (DPAPI master keys, private keys). **Backlogged** by the owner on 2026-10-16: not now | ntfstool `efs.*` |
| TrueCrypt and VeraCrypt volumes, given the password: a container file (or a partition) opened as a volume, as BitLocker and LUKS are. The header has no signature until decrypted (512 bytes; PBKDF2 with RIPEMD-160, SHA-512 or Whirlpool for TrueCrypt, plus SHA-256 and Streebog and more iterations for VeraCrypt; AES, Serpent, Twofish and their cascades in XTS; "TRUE"/"VERA" once decrypted), so each guess tries every combination. Python's `cryptography` has AES-XTS but not Serpent or Twofish. Later: hidden volumes, keyfiles, system encryption. Test volumes: made with VeraCrypt on the Mac (it opens TrueCrypt volumes too). Seen on a CFReDS image: NPS 2009 iPod160's `/TrueCrypt Volume`, 20 GiB, 2009 (password unknown here). **Backlogged** by the owner on 2026-10-21: after the CFReDS test pass | CFReDS test pass |
| File carving: to explore, may not be practical. The easy path first: export a volume's free space (unallocated clusters from $Bitmap, the FAT, ext/XFS bitmaps) as one raw file plus a map from its offsets back to the volume's and the disk's, then run an established carver on it (PhotoRec, bulk_extractor, scalpel) and translate what it finds back; `check-volume` already exports clusters used but owned by no file, and slack. A cheaper first step for FAT (and exFAT): scan the data area for orphaned directory clusters (a `.`/`..` pair, then 32-byte entries) and list the names, sizes and first clusters they hold: on CFReDS's Data Leakage USB drive (quick-formatted, an empty file system) that found 8 old folders naming the leaked DESIGN, PRICING, PROPOSAL and TECHNICAL files, diaries and pictures (2026-10-21). Only if that falls short: header/footer carving of a few types inside cdexp (JPEG, PNG, PDF, ZIP/Office, SQLite). Over the network it costs the free space downloaded (often most of a disk), so local images first, or a carver run where the disk is (Azure/AWS). Wanted after the CFReDS Data Leakage USB image showed no files, live or deleted (likely reformatted). **Backlogged** by the owner on 2026-10-21 | Owner, 2026-10-21 |
| ZFS (OpenZFS) volumes, read-only and without importing the pool, so a disk image or cloud snapshot is read without modification (no `zpool import`, no ZIL replay). **Start:** a single-disk pool, the common shape for a Linux cloud VM's root or data disk (Ubuntu offers ZFS root; Azure and AWS data disks). Parse the four vdev labels (L0/L1 at the start of the device, L2/L3 at the end: an nvlist config plus a 128-entry uberblock array), pick the active uberblock (the highest `txg` whose checksum verifies), then walk the Meta Object Set to the DSL layer, to the dataset's objset, to the master node's ZAP directories, to each file's dnode and its block tree. Block pointers carry a DVA (vdev id + offset), a checksum to verify as our other own-readers do (fletcher4 by default, or SHA-256), compression (LZ4 by default; also zstd, gzip, lzjb, zle) and up to three ditto copies. Reference: the OpenZFS on-disk format and `zdb`; there is no dissect ZFS and no mature Python on-disk reader (the kernel/`libzpool` is the usual reader), so this is an own reader from scratch, comparable in size to ReFS. **Test fixture:** on a Linux VM (an Azure Ubuntu VM, or a Parallels Linux VM on the Mac), `truncate -s 1G pool.img && sudo zpool create testpool $PWD/pool.img`, make a dataset with known files and a snapshot, `zpool export`, then read `pool.img`; ZFS is a kernel module, so building the fixture needs a real Linux kernel, not a plain Docker container. **Then branch:** Mac ZFS (OpenZFS on OS X, the same on-disk format, so mostly finding the pool in a Mac/GPT disk layout); then multi-vdev pools (the vdev tree from the label config, striping by DVA), mirrors (read any copy), RAID-Z (parity, variable-width stripes, reconstruction when a device is missing), gang blocks, snapshots and clones (DSL), native encryption (per-dataset wrapped keys, AES-GCM/CCM, given the passphrase, as BitLocker and LUKS are) and dedup (the DDT). **Backlogged** by the owner on 2026-10-27: start with the single-disk ZFS-on-Linux cloud-VM case, branch to Mac ZFS and the rest later | Owner, 2026-10-27 |

Done 2026-10-16: the `$LogFile` listing (`cdexp logfile`, `cdexp/logfile.py`), in the GUI's Analyze menu too,
for LFS 1.1 and 2.0 (fast pages included); `check-times`' baseline measured again with it (no findings, three
times the coverage).

Done 2026-10-17: the XFS planner fetches B+tree-format directories' extent trees level by level
(`docs/design/metadata-prefetch.md`).

Done 2026-10-17: Windows Data Deduplication (`cdexp/dedup.py`; [findings](docs/findings/data-deduplication.md)), checked
on Server 2012 R2, 2016, 2019, 2022 and 2025 (2012 R2 writes reparse format 0x0201, read since 2026-10-17), with the fix
for deduplicated files exported as zeros. Writes past a recall bitmap's first page, and files over several streams or a
chained stream map, read since 2026-10-17 (checked on 2012 R2, 2016 and 2019; on 2019 a write past 128 MiB moves the
bitmap into a `COW` file as on 2016; 2022 and 2025 checked 2026-10-20, the same as 2019). Still open there: Server 2012 (not offered by Azure; skipped by the owner on 2026-10-17); chunks that no stream map names.
Earlier versions of recalled ranges are read (`cat --before-recall`), and streams no file names are listed and rebuilt
(`cdexp dedup`), since 2026-10-17.

Dropped 2026-10-16: `$bitlocker$` hashes of BitLocker protectors (ntfstool `bitlocker.info`); not to be built.

## Filesystems to add

A tiered roadmap of filesystems not yet read. **dissect ✓** means Fox-IT ships a reader, so it is integration
work (the XFS/ext/APFS pattern: add the dependency and a planner); otherwise it is an own reader from scratch (like
ReFS and UDF). ZFS is tracked above under Feature candidates (its own detailed entry). Added by the owner on
2026-10-27.

### Near-future

- **Btrfs** — **default subvolume done 2026-10-29** (`cdexp/btrfs.py`, through `dissect.btrfs`;
  `tests/test_btrfs.py`, `tests/fixtures/make-btrfs.sh`). Adapts dissect.btrfs's default subvolume (FS_TREE) to the
  `_build_optical` reader interface, with the same crafted-image hardening as the SquashFS reader (reader-assigned
  refs, a directory-cycle guard, a depth cap). Still open, the forensically valuable parts:
  - **Other subvolumes and snapshots.** (Done 2026-12-03: files inside subvolumes are listed. The walk had taken
    each subvolume's root, inode 256 like the top level's, for a directory already walked, and listed nothing in it,
    calling it a cycle; a disk laid out as Fedora's showed almost nothing. Fixture `btrfs-subvols.img.gz` from
    `mkfs.btrfs --subvol`, a read-write and a read-only one.) (Done the same day: every subvolume no folder leads to,
    from the root tree's root items, under `/(subvolume ID)`: the top level when another is the default, as snapper
    sets it (fixture `btrfs-snapper.img.gz`: its read-only snapshot's earlier /etc/hostname now listed), and one
    with no references, deleted and not cleaned up, under `/(deleted subvolume ID)`, its entries deleted. Not built
    offline, so tested by its refs alone.) (Done the same day: `volinfo` lists each subvolume with its
    path, read-only, deleted and default.) Still open: a deleted subvolume on a real disk.
  - (Done 2026-12-03.) **Compressed extents** (zlib, LZO, Zstandard): fixtures from `mkfs.btrfs --rootdir --compress`
    (btrfs-progs 6.14, Debian 13: no mount needed), every file read back. Zstandard was not read at all on Python
    3.13 (dissect.btrfs needs backports.zstd there), and zlib and Zstandard extents were decoded with no bound: cdexp
    decodes both itself, to at most 128 KiB (BTRFS_MAX_UNCOMPRESSED), and LZO's segments to the same bound in all. Subvolumes: `mkfs.btrfs --subvol` makes them
    offline too (rw and ro), so listing every subvolume can be tested without a btrfs kernel; snapshots proper still
    need one.
  - No prefetch planner yet (per-block reads over a ranged remote disk); and deleted-file recovery (old CoW trees) is
    a separate effort.
- **SquashFS** — **done 2026-10-29** (`cdexp/squashfs.py`, through `dissect.squashfs`; `tests/test_squashfs.py`,
  `tests/fixtures/make-squashfs.sh`). Adapts dissect.squashfs to the `_build_optical` reader interface; gzip and XZ
  read with Python's built-in `zlib`/`lzma`. (Done 2026-12-03: LZO and LZ4 read through dissect.util; Zstandard
  through cdexp's own decoder where dissect.squashfs finds neither 3.14's module nor backports.zstd; fixtures of
  all five compressors.) (Not to be built, measured 2026-12-03: a prefetch planner. Indexing a 47 MB image of
  4,800 files over HTTP took 4 requests and 2.2 MB with a one-batch prefetch of the metadata and without it: the
  metadata is contiguous at the image's end, and the remote disk's read-ahead already fetches it in MiB pieces.)
- **VMFS** — **VMFS5 and VMFS6 done 2026-10-29** (`cdexp/vmfs.py`, through `dissect.vmfs`; `tests/test_vmfs.py`).
  Opens VMware's LVM then the datastore, lists its files (VMDKs included) and reads their bytes, with the same
  crafted-image hardening as the other readers. The fixtures are Fox-IT's own dissect.vmfs test images (VMFS has no
  open mkfs; owner OK'd the reuse, credited in the README) — a first-party fixture from a real ESXi datastore is a
  follow-up. Still open:
  - (Done 2026-12-03.) A VMDK inside a datastore opens as a disk by its descriptor: `inner:DATASTORE#/vm.vmdk`
    finds the extents beside it in the same folder of the same volume. A snapshot chain inside a datastore
    (or an archive) opens too, from the same day: the parent named by its hint is looked for by file name beside
    the child in the same source. Not yet checked on a real ESXi datastore holding snapshots.
  - **Single-device datastores only.** A datastore spanned across several devices/extents (`LVM(fhs)` with more than
    one) needs cdexp to gather the spanning members; deferred.
  - No prefetch planner (per-block reads over a ranged remote disk).
- **UFS/FFS (UFS1/UFS2)** — **done 2026-10-29** (`cdexp/ufs.py`, through `dissect.ffs`; `tests/test_ufs.py`,
  `tests/fixtures/make-ufs.sh`). Reads UFS1 and UFS2 (files, folders, symlinks, times incl. the UFS2 birth time,
  ownership), with the same crafted-image hardening as the other readers. Fixtures are built offline from a
  directory tree by NetBSD's `makefs` (which Debian packages) — no mount, no FreeBSD VM needed. Prefetch planner
  done 2026-12-03 (`planners.ufs_metadata`; see the planners section).
- **Volume-layer verification pass** — **done 2026-10-29**: the handled-vs-not matrix is
  [docs/forensics/volume-layer-coverage.md](docs/forensics/volume-layer-coverage.md). cdexp assembles MBR/GPT/APM/BSD
  partitions, single-PV LVM (linear, striped, mirrored), Storage Spaces simple/mirror, and VSS; it does **not**
  assemble the gaps below. Fixed in the pass: a thin-pool LV used to abort all LVM expansion for its PV (the
  `RuntimeError` from `lv.open()` hit the caller's blanket `except`); `_lvm_volumes` now skips an unopenable LV and
  keeps the rest (`tests/test_lvm_volume.py`, on dissect.volume's reused LVM images). The gaps it found, each a
  "wire an existing `dissect.volume` parser" job (fixtures in dissect.volume's suite, or QEMU/Windows-VM built):
  - **Linux MD RAID — done 2026-10-29** (`cdexp/mdraid.py`, through `dissect.volume.md`; `tests/test_mdraid.py`):
    `md:DISK1+DISK2+...` assembles linear/RAID0/1/4/5/6/10 from named members (a RAID1 from a single member), and a
    member disk is detected and described in the listing. (Done 2026-12-03: a RAID1 member's array is listed beside it as
    `LABEL:md`, read from that member alone.) (Done 2026-12-03: first-party fixtures, RAID5 of 3, RAID1 of 2
    and RAID0 of 2 made by Linux 6.1's md driver under QEMU, each holding ext4 (make-mdraid.sh); every file reads
    as Linux reads it. They found three faults: a RAID4/5/6/10 array sized as one member (dissect.volume), every
    read crossing a chunk of a RAID4/5/6/10 giving back too much from the wrong places (dissect.volume), and
    `info` and `cat` stopping on any array (MdDisk lacked stats, allocated and prefetch_ranges): all fixed in
    cdexp.) (Done the same day: a RAID4/5/6 with one member missing is read, its chunks rebuilt from parity as
    the XOR of the others'; with any of the RAID5's members missing, every file reads as Linux read it. Two missing
    are refused when opened. RAID6 of 4 and RAID10 of 4 added to the fixtures, both read as Linux reads them, and
    a RAID6 one member short rebuilt from P. Then a RAID6 two members short, rebuilt from P and Q as
    lib/raid6/recov.c does: every pair of the 4 checked.) Prefetch planner for arrays (MdDisk.prefetch_ranges is a no-op):
    measured 2026-12-03, not built: indexing the 14 MiB RAID5 fixture over HTTP at 50 ms a request took 14 requests
    in 1.2 s, the remote disks' 1 MiB read-ahead already holding the metadata. Look again with a large array.
    (Done 2026-12-03, the owner's pick: SNIA DDF arrays assembled from `md:` members, dissect.volume.ddf; a RAID5
    mdadm made with --metadata=ddf under QEMU reads every file as Linux does, a member missing too.)
  - (Done 2026-12-03, the owner's pick: cdexp/ldm.py reads the LDM database and assembles simple, spanned,
    striped, mirrored and RAID-5 volumes from `ldm:` members, MBR and GPT; checked on libldm's Windows Server 2003 R2
    and 2008 R2 disks, the partial sets too. (Done the same day: volumes readable from a dynamic disk named alone listed
    as LABEL:ldmN.) (Done the same day: which side of a mirror is read is said, and #VOLUME:N reads side N.) (And check-disk compares a
    mirror's sides block by block, as for Storage Spaces.) Still open: Windows 7 and later databases
    (no image here; Windows 11 client builds make none).)
  - **LVM thin pools — done 2026-10-29** (`cdexp/disk.py` `_lvm_volumes`; `tests/test_lvm_volume.py`): the thin
    volumes are read — dissect's `ThinSegment.open` already maps them through the pool, so the earlier pool-skip fix
    had already made them readable; this pass verified a thin volume's data reads. It was not the `open_pool()`
    wiring the backlog assumed. After three rounds of background security review of the spot, `_lvm_volumes` drops
    NOTHING: every LV is surfaced and labelled (user volume unflagged; a pool's `_tdata`/`_tmeta` labelled from the
    pool segment; other non-visible LVs flagged "hidden"; the un-openable pool container listed with its reason).
    Nothing is hidden on the editable `VISIBLE` flag — a forensic tool must not inherit suppression from
    attacker-editable metadata. Still open: recovering deleted thin LVs from the pool's `_tdata` backing (carving).
  - **LVM spanning multiple PVs — done 2026-10-29** (`cdexp/lvmvg.py`, the `vg:` source; `tests/test_lvmvg.py`):
    `vg:DISK1+DISK2#vg/lv` gathers every PV across the named disks/partitions, groups by VG, assembles the chosen
    one with `LVM2`, and returns the selected LV's stream (mirrors `md:`; `vg:` avoids the existing `lvm:vg/lv`
    label namespace). A per-partition listing now points an unreadable spanning LV at the `vg:` source. Verified on
    dissect's two-PV `lvm-mirror` images. Optional follow-up: a first-party linear-LV-spanning-two-PVs fixture.
  - **Storage Spaces single parity — done 2026-10-29** (`cdexp/spaces.py` `_locate_parity`;
    `tests/test_spaces_parity.py`): RAID-5 left-symmetric, reverse-engineered from first-party Windows Server 2022
    images (the Windows 11 *client* never destages parity to disk — it keeps raw writes as mirror-journal copies —
    so Server is required), validated by reading a position pattern back. All member disks required (no
    reconstruction from a missing disk). See docs/forensics/storage-spaces-parity.md.
  - **Storage Spaces dual parity, 7–10 columns — done 2026-10-29** (`cdexp/spaces.py` `_locate_parity`;
    `tests/test_spaces_parity.py`): it follows the SAME round-robin law as single parity (data unit u on column
    `u mod C`, physical row `u // (C-2)`) — plain rotating Reed-Solomon, not LRC at this scale. Decoded from real
    Server 2022 images (overflow the ~1 GiB write-back cache with a ~2 GiB write to force a destage, then a position
    pattern; column=`u mod 7` confirmed on 48 units), then found to be algebraically identical to the formula the
    woffko/ms-storage-spaces-linux-project RE project documents and consistent with Microsoft's docs
    (docs/forensics/storage-spaces-parity.md cites all sources). All members required.
  - **Storage Spaces dual parity with LRC, 11+ columns — done 2026-10-30** (`cdexp/spaces.py` `_init_parity`;
    `tests/test_spaces_parity.py`). LRC (NumberOfGroups g > 1) changes only the parity-unit count — g local XOR
    parities + 1 global per row, so `columns - g - 1` data units — and the read law stays `column = u mod C`,
    `row = u // data_columns`. `NumberOfGroups` is the third metadata tail integer and is read, not assumed.
    Confirmed on a real 12-column Server 2022 space: throttled writes (256 MiB, 40 s pause, members marked SSD for a
    1 GiB write-back cache) let it destage; `u mod 12` held on 48 units and row `u // 9` matched 667/667 while
    `u // 10` matched 9. A 1 MiB real SPACEDB fixture tests the group-count parse. One missing member of a
    SINGLE-parity space is now rebuilt from parity (XOR of the row's other cells, `_ParityRebuild`, done
    2026-10-30; tested by dropping each member of the real single-parity fixture) and the space is labelled
    RECONSTRUCTED, because stale parity (writes left in the write-back cache) would give wrong bytes there. Since
    done (2026-10-30): one missing member of dual parity / LRC, the 17-column (3-group) space on a real image, both
    write-back cache formats, and two missing members of dual parity / LRC (Reed-Solomon over GF(16), every pair of
    real 7- and 11-column Server 2025 spaces). Telling stale-parity rows apart: done 2026-11-09 (the parity
    journal, research log 95).

### Medium-future

- **bcachefs** — no dissect package (from scratch). Mainlined in Linux 6.7 (2024), CoW with snapshots, but still
  rare in the wild; revisit as adoption grows. *Fixture:* `mkfs.bcachefs` on a loop file once its tooling settles.
- ~~**JFFS2**~~ (done 2026-11-01: cdexp's own reader, `cdexp/jffs2.py`; research log 88. dissect.jffs was tried
  first and set aside: see Upstream reports to consider. Checked 2026-11-03 on a JFFS2 that Linux wrote and used
  (Alpine's linux-lts 6.6 in QEMU on block2mtd: LZO, a ZERO hole, truncation, garbage collection; every entry as
  the kernel lists it; `make-jffs2-kernel.sh`; Debian's kernel has no block2mtd, mtdram or phram). (Done 2026-11-21:
  deleted files whose inode nodes are still on the flash, listed with their contents, a deleted folder's names under
  it, an inode no entry names at the root as `(inode N)`; `stat`'s `recovered`, the API's `recovery_note`.) (Done
  2026-11-21, the owner's OK for the downloads: checked on deletions Linux made, `jffs2-deleted.img.xz` from
  `make-jffs2-deleted.sh`, 4 MiB with no garbage collection: all 7 deleted files read with the SHA-256 the kernel
  gave just before each `rm` (several nodes, a folder's files, rewritten, truncated, a reused name's earlier file).
  It found two things the hand-made nodes could not: the volume did not open at all, as Linux's first mount begins
  at a pseudo-random erase block and left 1.9 MiB erased before its first node, past the 1 MiB looked into (now any
  erased run is skipped); and a hard link's removed name and a renamed file's old name said "the name only" with no
  word that the file lives on (now they name its path).) (Done 2026-11-21: extended attributes, checked on ones Linux 6.6 set, `make-jffs2-xattr.sh`: every attribute as getfattr gave it, a deleted file's too, and a changed value's earlier one and a removed one kept as `attribute_history`.) (Done 2026-11-21: a deleted file garbage collection partly erased, `make-jffs2-gc.sh`: the pages its nodes left cover as the kernel had them, and the note now gives the bytes no node covers, which read as zeros.) (Done 2026-11-21: NAND dumps with their out-of-band areas interleaved, as nanddump --oob or a chip-off read gives them, found and read without them; checked on a JFFS2 Linux wrote on nandsim, `make-jffs2-nand.sh`, Ubuntu 24.04's kernel as Alpine's has no NAND. Not read: the out-of-band bytes themselves, cleanmarkers, ECC and bad block marks.))
- **YAFFS2 / UBIFS** — corrected 2026-11-01: `dissect.yaffs` and `dissect.ubifs` are empty placeholders on PyPI
  (0.0, 2022, "Placeholder for future Dissect project"), not readers: both would be from scratch. UBI and UBIFS
  are now named ("recognised"), not read. Embedded/IoT flash, off the cloud-disk mission — add if casework turns
  toward device/firmware images. *Fixture:* `mkfs.ubifs` + `ubinize` (mtd-utils); YAFFS2 via `mkyaffs2image`.
- **QNX4 / QNX6 (Power-Safe)** — **done 2026-11-20** (`cdexp/qnxfs.py`, with `dissect.qnxfs` 1.2's structures;
  `tests/test_qnxfs.py` on Fox-IT's three test images, `tests/fixtures/qnx-SOURCE.txt`). cdexp walks the extent
  chains, block trees and directories itself (three dissect.qnxfs bugs, in the upstream table). (Done 2026-11-21:
  deleted files: QNX6's earlier snapshot, read under its other superblock when its checksum holds, and inodes marked
  `QNX6_FILE_DELETED` that no name reaches; QNX4's entries not in use that keep their names, BUSY ones left out as
  dinit's /lost+found showed. Tested on edited copies: the images hold no deleted file. Done 2026-12-23:
  names left in cleared QNX6 slots, by name alone, and QNX4's bitmap check of a deleted file's blocks.)
  To check on a volume QNX wrote: what its rm leaves (a QNX4 slot's status and name, a QNX6 inode's status), from a
  QNX SDK or device image. Left: the Audi
  MMI 3G superblock layout (`qnx6_mmi_super_block`, mounted by Linux with `mmi_fs`) is not tried; a fixture from a
  real QNX device or SDK (the three images are small and made by QNX, but hold no fragmented file: the two-extent
  QNX4 file and the cleared QNX6 slot of the tests are made by editing them).

### Stretch goals (only if bored, with time + tokens to spare)

Mostly from-scratch and near-zero cloud/forensic hit rate; one-liners, no fixtures until picked up.

- ~~**CramFS**~~ (done 2026-11-01: cdexp's own reader, `cdexp/cramfs.py`, both byte orders and padded images, its
  CRC checked; research log 88. dissect.cramfs was tried first and set aside: see Upstream reports to consider.
  Direct block pointers and XZ blocks: done 2026-12-23, on made-up images. Left: LZO and LZ4 blocks of patched kernels.)
- **JFS** — IBM; old AIX and Linux. From scratch.
- **VxFS (Veritas)** — proprietary, enterprise Unix (HP-UX/Solaris/AIX); format only partly public. From scratch.
- **GPFS / IBM Spectrum Scale** — HPC cluster filesystem, proprietary and complex; likely impractical.
- **OCFS2** — Oracle cluster filesystem. From scratch.
- **HPFS** — OS/2; historic. From scratch.
- **BeFS** — BeOS/Haiku; historic/hobbyist. From scratch.
- **Amiga AFFS (OFS/FFS)** — Amiga; historic. From scratch.
- **Minix FS (v1/v2/v3)** — teaching and very old Linux; small, simple format. From scratch.
- **Novell NSS / NWFS** — NetWare; proprietary, enterprise-legacy. From scratch.
- **Classic HFS / MFS** — pre-2000 Mac media. `libfshfs` (already a dependency) covers HFS+/HFSX; classic HFS
  would need checking or an own reader, and MFS is museum-grade.

## Coverage and parity gaps (audit 2026-10-27)

Found by a cross-surface audit (OS artifacts, intake formats, search, interfaces) against
docs/strategy/market-study.md and the code. Items the market study marks missing but that are in fact **done** were
excluded after checking the code, and the matrix is stale on these cells: USB history (`cdexp/usb.py`), execution
evidence — UserAssist, Shimcache, Amcache (`cdexp/execution.py`), Ex01/EWF2 intake (`cdexp/ewf2.py`), hash sets
(`run_hashset`), and IE / legacy-Edge browser history — WebCacheV01 and index.dat (`cdexp/browsers.py`). Added by
the owner on 2026-10-27.

### Near the core (triage of a cloud or VM disk)

- **macOS artifact parsing.** cdexp can *collect* macOS artifacts (the `collect` "macOS triage" target set in
  `cdexp/targets.py`: unified logs, FSEvents, TCC, KnowledgeC/Biome, quarantine, launchd/login items) but parses or
  interprets almost none of them (TCC.db is read since 2026-10-31: `cdexp tcc`) — unlike Windows (registry, EVTX, prefetch, execution, USB, LNK, jump lists, shellbags,
  recycle bin) and Linux (logins, packages, text logs, journal). The biggest OS-coverage asymmetry: we read the Mac
  filesystems and decrypt FileVault, then stop at the files. Add analyzers, roughly in value order: ~~TCC.db (privacy
  grants)~~ (done 2026-10-31, checked on the macOS 27.0.1 VM: a user's TCC.db is in a tccd container there), ~~KnowledgeC.db + Biome (app/usage activity)~~ (Biome done 2026-10-31: `cdexp biome`, checked on the macOS 27.0.1 VM, where knowledgeC.db held only 34 rows; KnowledgeC itself not read: worth it for macOS 13 and earlier images), ~~quarantine (`LSQuarantine` / the `com.apple.quarantine` xattr —
  downloads and their source URLs)~~ (done 2026-10-31: `cdexp quarantine`, checked on the macOS 27.0.1 VM), ~~unified logs (`.tracev3`)~~ (done 2026-10-31: `cdexp unified-log`), ~~FSEvents (`/.fseventsd`)~~ (done 2026-10-31: `cdexp fsevents`, flags checked against Apple's FSEvents API on the macOS 27.0.1 VM; 2SLD pages and an external drive's history not seen; the page header's second field not read), ~~Spotlight store (`store.db`)~~ (done 2026-10-31: `cdexp spotlight`, checked against the VM's own inodes; the older in-store table layout, LZFSE and zlib blocks and version 1 stores not seen),
  ~~launchd/login-items persistence~~ (done 2026-10-31: `cdexp persistence`, launchd jobs, overrides, Background Task
  Management and login hooks, checked against `sfltool dumpbtm` on the macOS 27.0.1 VM; ~~cron and periodic~~ (done
  2026-11-23: cron, at and periodic, `cdexp/macsched.py`, from the VM's own cron, at and atrun, research log 101; checked
  the same day on a real Mac, macOS 27.2.1, with `tools/mac-cron-collector` (a test crontab and two at jobs, against `crontab -l`, `atq` and `at -c`; the VM refused writing them); not checked: `/etc/crontab` on a real Mac;
  periodic is not on macOS 27, so read by periodic(8)'s layout; ~~cron.allow and cron.deny, at.allow and at.deny~~
  (done 2026-11-23, by crontab(1) and at(1) on the VM); ~~what Apple's cron and at write beside the jobs~~ (done 2026-11-23 from Apple's cron-52 and system_cmds-1042 source, research log 103: the tab header's install time and source, unfinished tabs, at's `# mail` login, a started job's execute bit, batch queues, `.SEQ`, `spool`; checked on a real Mac the same day with the rebuilt `tools/mac-cron-collector`, research log 103: the header, `# mail`, batch queue, `.SEQ`, a queued job's execute bit; not seen there: a started job's cleared bit, `spool`, `tmp`); ~~where Background Task Management keeps its cron switch~~ (done 2026-11-23: `BTMSubsystemCron` in uid −2's BackgroundItems-v18 store's userSettings, true on macOS 27.2.1, read by `persistence`; false checked with Login Items & Extensions > Legacy Background Tasks off, the same day; not watched: a job not running while it is off), atrun's check that a job's header uid is the file's owner (the owner is not in the index); emond not read; KnockKnock's other macOS categories not read: `/etc/rc.common` and other startup scripts, `launchd.conf`, authorization plugins, directory services plugins); not yet: configuration profiles, macOS 12 and earlier's
  `backgrounditems.btm`, and whether a removed job's record survives a restart), ~~plist recent items~~ (done 2026-10-31: `cdexp recent`, shared file lists and the Finder's recent folders,
  bookmarks checked against Foundation on the macOS 27.0.1 VM; the pre-10.13 `com.apple.recentitems.plist` not
  read) and ~~install history~~ (done 2026-10-31: `cdexp installs`, checked against `pkgutil`; each package's
  `.bom` file list too, `installs --files [--check]`, checked against `lsbom` on 192 BOMs: research log 85; the hard
  link and `VIndex` trees and fat binaries' per-architecture records not read), ~~`.DS_Store` (folder listings, including
  deleted names)~~ (done 2026-10-31: `cdexp ds-store`; checked on a macOS 27 Mac's 225 files by their own record
  counts, not against an independent reader; the comment and put-back codes not seen on the VM), ~~`system`, `accounts`
  and `network` on a Mac~~ (done 2026-11-22: `cdexp/macsys.py`, checked against `sw_vers`, `dscl`, `id`, `networksetup`
  and `ipconfig` on the macOS 27.0.1 VM, research log 99; remembered Wi-Fi networks
  done the same day from mac_apt's key names, research log 100. ~~Not yet checked against a real Mac's list~~ (done 2026-11-23 with `tools/mac-wifi-collector` on the owner's
  macOS 27.2.1 MacBook: every name `networksetup` lists, 38 of 38, and a Passpoint profile it does not; `Hidden` and a
  top-level `CaptiveProfile` were not read and are now, with the private MAC address, last disconnect, channel and
  more, research log 102. Every key the real file had is read, and every other key Apple's CoreWiFi names is given under `more`
  as the type found (2026-11-23, sources in the README). Left: the order `networksetup` gives is in neither file and
  not known; the meaning of `LastDisconnectReason`'s numbers and of `JoinedBySystemAtWeek` (a week number from what
  date?) is not known; the `more` keys did not occur on the real Mac, so their types are not checked; the message tracer's
  names are checked (second run, 2026-11-23: macOS 27 writes `{length = N, bytes = 0x...}` keys and shortens names over
  24 bytes, now read), its counts and its roam and failed-join maps are not; Wi-Fi events in the unified log are not read). ~~The older list's UpdateHistory, earlier versions of it, is not read~~ (done 2026-11-23: each earlier version's networks, marked `from_update_history`, by mac_apt's reading; none on the VM to check against)). dissect.target ships macOS plugins to port from (not installed here; check which).
  ~~Speed, found 2026-11-22: the first file read on a merged volume (`1:apfs0+apfs4`) builds the whole merged listing
  (`apple.MergedMacFS.entries`, 30 s for each of the VM's two volumes), so `accounts` there took 27-67 s for 295
  plists, nearly all of it that walk~~ (done 2026-11-23: a file is opened by its index row's inode number,
  `open_ref`, on a single APFS volume and a merged one; `accounts`, `system`, `network` and `installs` on the VM
  27 s to 0.4 s each, the same output; extended attributes too, `open_stream_ref`, the same day: `quarantine` 31 s to
  1.2 s. Still through the listing: `owner`, and HFS+ volumes).
  ~~Memory, found 2026-11-22: plistlib's XML parser holds every value it parsed until a cycle collection~~ (done
  2026-11-22: one loader, `cdexp/plists.py`, for every plist read; ten parses of a 4.5 MiB XML plist held 91 MiB
  with plistlib alone and under 8 MiB through it; a test fails if any reader parses with plistlib directly). *Fixture:* pull
  the files from the existing `cdexp-macOS` VM, or a fresh macOS VM.
- **Windows usage/execution artifacts beyond the four done.** Have: Prefetch, UserAssist, Shimcache, Amcache.
  Missing and high-value: ~~SRUM~~ (done 2026-10-30: `cdexp srum`, network, app and connectivity tables, checked on a
  Windows 11 VM against `powercfg /srumutil`; energy and timeline tables not read) (`SRUDB.dat` — per-app network bytes and resource use, often the only on-disk
  record of how much data left a host; an ESE database, and `dissect.database` already reads ESE), ~~BAM/DAM~~
  (done 2026-10-30: `execution --source bam`, checked against a Windows 11 VM), **ActivitiesCache.db** (Windows Timeline; on a Windows 11 build 26200 VM, 2026-10-30, the three databases held only
  settings-sync, credential-vault and key records, types 11, 12 and 15, no activity history: worth it for Windows 10
  1803 to 21H2 images, to be checked against one), ~~RecentDocs / RunMRU / typed paths~~
  (NTUSER; already read by `explorer`), and ~~Scheduled Tasks~~ (done 2026-10-31: `cdexp tasks`, files and TaskCache
  compared, checked on a Windows 11 VM). *Fixture:* the
  existing Windows 11 (Personal) VM.
- **L01 / Lx01 logical-evidence intake.** (L01 done 2026-10-31: `cdexp/l01.py`, `archive/l01fs.py`; checked on
  Digital Corpora's NGDC iPhone L01s, EnCase 7.2.4.2, against libewf's ewfexport: docs/research-log.md 84.) Left:
  Lx01 (EWF2 logical: still refused by name; no public sample found, none in CFReDS), an EnCase 5/6 L01, a
  multi-segment L01, an L01 with times recorded (the phone's have none, so cr/ac/wr/mo/dl are read as documented,
  unchecked), and decoding EnCase's record properties kept as a folder's own data (`[folder data]`). *Fixture:*
  an L01 and Lx01 EnCase writes of a folder of known files, with times.
- **macOS unified logs (.tracev3): done 2026-10-31** (`cdexp unified-log`, `cdexp/unifiedlog.py`; an own reader,
  chosen by the owner over Mandiant's Rust tool as an external program). Checked against `log show` on the archive
  macOS collected from the cdexp-macOS VM: every event of two minutes on different days and boots. Left: Apple's
  decoders beyond those seen (a value with none is shown as its number), location's custom state dumps, merging
  events across files by time, and speed (6 minutes for the VM's 450 MB; `--fast` skips by the catalogs' dates,
  which can be edited, so it is opt-in). Reference: `log
  show` on that archive in narrow windows only (the whole VM exports to 40 GB of ndjson).
- ~~**Content/keyword search as a job.**~~ (done 2026-10-31: `cdexp grep`, and the GUI/REST `grep` analysis, a
  batched text, hex and regex pass over the files the index selects, in one job where cdexp runs; checked on the
  cdexp-macOS VM against counting the copied files' bytes. Left: running it next to a cloud disk (the reader VMs
  serve blocks only: from the examiner's computer each file searched is read over the network), an indexed full-text search, which would answer
  repeated searches without reading every file again; the MCP server's `cdexp_search_files` could start this job
  instead of reading each file over REST.) Today: name search, on-demand byte search (`cdexp_search_bytes`) and a
  free-space byte scan.

### Suite features (valuable, but what makes a "suite" — recorded, low urgency)

- ~~**YARA scanning** over files~~ (done 2026-11-01: `cdexp yara`, YARA-X, checked against classic YARA (research
  log 87); CLI, GUI and API. Left: free space and carved output; registered rule sets for the API, as hash sets
  are, for sets over 1 MiB): the standard malware-triage layer; every
  suite except dissect.target-as-a-library has it.
- **Case management:** cases, bookmarks, tags, bundled/narrative reports, multi-examiner review. cdexp exports
  CSV/JSON per analysis but has no case layer. The biggest "not a suite yet" gap; may be deliberately out of scope —
  flagged, not committed.

### Filesystem feature parity

- ~~**XFS deleted-file recovery.**~~ (done 2026-10-31: `cdexp xfs-deleted`: free inodes that keep their extent
  records, named from freed block/leaf/node directory entries, checked on images a Linux container made. The log
  done 2026-10-31: `cdexp xfs-log`, every record of the ring (before the tail too): inode copies, directory entries
  and freed extents, so files made and deleted before their inodes were written in place come back with their names,
  sizes and data; checked against `xfs_logprint` (research log 86). Left: ~~deleted entries in the GUI's tree~~ (done 2026-11-19: `ls` and the GUI's tree list the names a
  folder's blocks hold, as on ext); v4
  (non-CRC) volumes, an external log device and attribute forks in B+tree form ~~not read~~ done 2026-11-21
  (`make-xfs-log-older.sh`; a remote attribute value's owner was read at the wrong offset, found on it); v1 logs
  not tested. Possible upstream report for the owner: `xfs_logprint` 6.1 prints some version 2 inode cores with
  64-bit extent counters (nextents 2^48 for a directory; `tests/fixtures/xfs-log-v4.logprint.txt.xz`), seemingly
  by reading di_flags2 past the 96-byte core; not checked against its source yet.
  (~~B+tree-format extent lists and attribute forks~~ done 2026-11-21: `make-xfs-log-forks.sh`, checked against
  `xfs_logprint`, `xfs_bmap` and `getfattr`; the B+tree's blocks from the log's copies as of the inode copy's
  transaction). Read on the RHEL 9 test VM's six volumes 2026-10-31 (research log 86); its logs were clean
  and unwrapped, so a real wrapped or dirty log is still to be seen.)

### Verification passes (find the gaps, do not assume them)

- **Interface parity (CLI ↔ REST/GUI ↔ MCP).** Audited 2026-10-30 (read-only, code at a1552d2): all 46 analyses
  reach REST. Found:
  - ~~MCP's APFS/FileVault unlock~~: `cdexp_unlock` sent `passphrase`, which REST answered 409 not_encrypted on APFS
    (reproduced). Fixed 2026-10-30 in REST: a lone `passphrase` on an APFS volume is taken as its password.
  - ~~CLI options REST drops~~ (done 2026-10-31): `find`'s `exclude` repeatable, `azure preserve`'s `subscription`
    and every preserve's `custody_dir`, `unlock`'s `passwords` list, the `ea` download variant (`cat --ea`).
    `hashsets add/remove` stay CLI-only by design (an API client never names a file on this computer for cdexp to
    open: commit 5c385bd); `check-archive`'s `all` defaulting to true over REST is kept (it lists members, not
    what is checked) and documented.
  - MCP lacks: `GET /api/collect-targets`, `DELETE /api/jobs`, export `streams:false`, diff `root_a/root_b`,
    check-archive `all`, collect `max_size`, unlock `header` (detached LUKS header). Still so on 2026-11-03
    (CloudDiskExplorer-MCP at 9bda840), and its `AnalysisKind` has none of the 15 analyses REST added since:
    `srum`, `tasks`, `tcc`, `biome`, `quarantine`, `fsevents`, `persistence`, `installs`, `recent`, `ds-store`,
    `spotlight`, `unified-log`, `xfs-deleted`, `xfs-log`, `yara` (options in cdexp/gui/analysis.py and
    docs/reference/gui-api.md). CramFS and JFFS2 volumes need nothing there: they open as any volume does. To send to
    the MCP session when it is running (it was not, 2026-11-03); sent 2026-11-03 once it was.
  - ~~docs/reference/gui-api.md~~ (done 2026-10-31): the parity table has read, volinfo, zone, timezone, accounts,
    network, usb, system, reg and hashsets; the analyses table every kind (12 added); the APFS `password` was
    already documented.


## ReFS

See [docs/design/refs-plan.md](docs/design/refs-plan.md) and [findings](docs/findings/refs-1x-2x-prior-work.md).

Done: phases 0-5 (ReFS 3.x, 2026-10-13); phase 6, ReFS 1.2 browsing (2026-10-14), then node slack, `--old-pages`,
the journal, `check-volume` (allocators against every reference, 1.x and 3.x) and integrity-stream data checksums
(CRC-64 per 16 KiB). The 1.x metadata log turned out not to exist (every block of a 1.2 volume is accounted for
without one). ReFS 1.1 checked on Willi Ballenthin's 2012 images; Nordvik et al.'s 1.2 and 3.2 images read cleanly;
the last-mount time and an in-place upgrade (3.4 to 3.14) watched on Azure (`tests/fixtures/refs-upgrade/`). Deleted
1.x files that Windows truncated before the delete are rebuilt from the runs left in their data attribute's slack
(2026-10-16). Still open:

- LZ4 and ZSTD compression: waits for a real volume with compressed data (no Windows Server 2025 setup tried
  would compress anything).
- ReFS 3.0 to 3.3: needs volumes made by those Windows versions; the owner has the installation media. Planned:
  install them in Parallels VMs on the Mac (2026-10-20), as the Windows 11 VM made the .avhdx and VHD Set fixtures.
- ReFS 2.0: refused; a reader would need a volume made by a 2015 preview build.
- (Answered 2026-10-23.) Whether ReFS 3.x truncates a file before deleting it, as 1.x does: it does (3.14, a Windows
  11 Dev Drive): the deleted record's stream says 0 bytes and keeps its extents; such files are read with them and
  the entry's size (`rebuilt`), tests/fixtures/refs-3.14-truncated-delete.vhdx.xz. Our earlier 3.x volumes
  recovered deleted files without this because their records were copies from before the truncation.
- Replaying changes that are only in the metadata log (`mlog` lists them, and since 2026-10-23 their sizes on 3.14).
  Measured on the Dev Drive fixture: a log-only file's data is not in the log (its bytes are in no logged entry nor
  in any cluster the entries name), so replay can restore names, times and sizes but not contents. (Done 2026-10-24:
  log-only entries in the index under /$LogOnly, with the logged times and size; opening one says the log holds no
  data.) Still open: the "update data with root" layout.

## EnCase images (E01)

Done 2026-10-15 (`cdexp/ewf.py`). Still open:

- (Done 2026-10-23.) A set of several segment files inside `inner:` (the others found in the same folder there).
- Logical evidence files (`.L01`: read since 2026-10-31, above) and EWF2 (`.Ex01`, `.Lx01`): refused by name. No reference to build against yet
  (2026-10-23): Debian 12's ewf-tools (libewf 20140813) cannot write L01, and its `ewfacquire -f encase7-v2` silently
  writes an EnCase 6 E01 (magic EVF, ewfinfo "EnCase 6"), not EWF2. Needs real L01/Ex01 files, or a newer libewf
  built from source (the owner's OK first: it is downloaded and built code). Owner approved 2026-10-24: libewf
  experimental 20260924 (github.com/libyal/libewf, its tarball's SHA-256 as GitHub lists it, signature good from
  Joachim Metz's key 0ED9020DA90D3F6E70BD3945D9625E5D7AD0177E), built in Docker only (image cdexp-libewf, nothing
  installed on the host). Its `ewfacquire -f encase7-v2` writes real EWF2 (magic EVF2, segment file version 2.1,
  ewfverify passes): (done 2026-10-24: cdexp/ewf2.py, three sets identical) an Ex01 reader against it. Still: an
  EnCase-written Ex01, encrypted Ex01, BZip2 Ex01. No libewf tool writes L01 or Lx01 (ewfexport `-f files` only
  reads them), and FTK Imager writes logical images as AD1, not L01, so logical evidence files still need real ones
  from EnCase.
- AD1 (AccessData/Exterro "custom content image": FTK Imager's logical image of chosen files and folders; requested by
  the owner 2026-10-24). (Done 2026-10-24: recognized and refused by name, encrypted and later segments too,
  `cdexp/ad1.py`; dissect.evidence's reader judged in docs/forensics/parser-sources.md, "AD1": hashes unchecked, no
  cycle guards, times assumed UTC.) Not read yet. Test files being made by the owner with FTK Imager in the Windows
  11 VM (2026-10-24). FTK Imager's own warning when imaging a folder: the logical image holds only logical files, no
  file system metadata, deleted files or unallocated space, and cannot be converted to a sector image (E01); FTK
  Imager 2.x and newer read AD1, FTK 1.x only from 1.62.1. So AD1 is versioned by its writer: record the FTK Imager
  version with each fixture, and say in cdexp's output which AD1 version a file is (dissect.evidence reads v3 and v4
  headers). First real files 2026-10-24 (FTK Imager 8.3.0.27; kept in .cache/vm/ad1-out, not committed: their .txt
  reports name the VM's computer): an empty folder's AD1, and an encrypted (password cdexp-test-only) set split in
  four. dissect.evidence reads the encrypted set (every file's SHA-256 the source's) except the empty file (a bug to
  report upstream); times are UTC in this FTK version (docs/forensics/parser-sources.md, "AD1"). Done 2026-10-24: our own
  reader (`cdexp/ad1.py`, `archive/ad1fs.py`): compression 6 and 0, split, encrypted by password and by
  certificate (owner asked for both; FTK's options: password, or a certificate .pfx/.p12/.pem), all checked on FTK
  Imager 8.3's own files (tests/fixtures/ad1-sets.tar.xz), unlock -v image and the GUI; check-archive checks the
  recorded MD5 and SHA-1. Still: an "AD1 version 3" image (older FTK Imager), a "Custom Content Image([Multi])" of
  several sources, deleted entries (type 2) seen in a real image, and the empty-file bug reported to dissect.
  FTK Imager 3.1.1 is command-line only (no AD1). Its images (2026-10-24): SMART read (its tables have no footer: it
  was refused), E01 and SMART with AD encryption decrypted (password, certificate, split sets), and its E01 header
  times found to be UTC (EnCase's are local): labelled so for av ADI3. 4.2.2.0 (2026-10-24): AD1 version 4, plain and
  encrypted, read; its E01 header times UTC too, its AFF's acquisition time local (both now labelled so). (Done 2026-10-24: FTK
  Imager 8.3.0.27 the same, E01 header UTC, AFF local.) The AFF time basis of afflib's own aimage: not measurable
  now (2026-10-24): current afflib (Debian's 3.7.20) has no aimage, and its affconvert and affcopy refuse a raw input
  ("Invalid argument", arm64 and amd64 alike); such AFFs say "no zone recorded", which stands. The dissect empty-file
  bug: reported 2026-10-24 with the owner's OK, fox-it/dissect.evidence#62. (Done 2026-10-24: AD1 version 3, from FTK Imager 3.1.1.8's GUI, plain and encrypted, read; its
  times UTC too.) Running old FTK Imager on Windows 11: its AccessData signing certificate (2012) is revoked, so
  Windows blocks its elevation prompt ("An administrator has blocked you from running this app"); started from an
  elevated terminal it runs (no prompt to block). A note for the user guide, as examiners meet it too. Common because FTK Imager is free and widely used for file
  collections. A logical format like AFF4-L: open it as one volume of its files, folders and recorded times, and check
  the hashes it records. Needs: a reader or a format description. dissect.evidence (AGPL-3.0, a dev dependency since 2026-10-24) has
  one, `dissect.evidence.ad1`, and AD1 decryption, `dissect.evidence.adcrypt`: judge them as its EWF reader was
  (docs/forensics/parser-sources.md, "EWF": checksums, bounds, real files) before taking them; and test files: FTK Imager runs on
  Windows (the "Windows 11 (Personal)" VM is cleared for Windows tasks), but its download from Exterro sits behind a
  registration form the owner must fill in. Also to cover: AD1 split into segments (.ad1, .ad2, ...) and AD1's own
  encryption ("Decrypt AD1 Image" in FTK Imager), at least refused by name.

## GUI

### The owner's first-hand feedback, 2026-12-04 (using the GUI on the Windows ARM64 laptop)

Done, in ffa4fd32 and 64526a6e, not yet in a named stable build (the owner still sees `stable-20261204b`):

- the header named only the bare version, so builds could not be told apart: it names the exact build now;
- the case button said to use a terminal: it is a menu for the whole case (open or start, authority, check,
  report, close);
- the Explorer showed Azure only until an AWS or Google Cloud snapshot was added: all three always show;
- Edge and a password manager took **Add disk** for a login form: its source field is no longer a password field.
  **Not confirmed in Edge with the owner's password manager**: ask after the next deployment there.

Left from it, none asked for by the owner in these words (the owner wants cases "full-featured"):

- recently used case folders in the open dialog (done 2026-12-06, the owner's choice: the last 10, each
  removable, paths only, in gui/recent-cases.json);
- the other masked fields (unlock passwords, storage keys) are still password fields: a manager may offer to save
  those. Change them the same way only if the owner says they pester;
- the folder list hides names that begin with a dot (done 2026-12-06: Show hidden folders) and cannot make a new
  folder itself (done 2026-12-06: New folder);
- the GUI sweep's case and Add disk checks have run on macOS only; on Windows they run in a whole `tools/ci.py`.

- What Firefox and the Safari app do with a download that fails part-way: not checked. Chromium and WebKit report it
  as failed and keep nothing (`tests/gui/download_failure.py`, 2026-10-18). Playwright's Firefox 157 does not start
  on macOS 27.0.1 ("Could not find profile folder"); rerun `--browsers firefox` after a Playwright update. The Safari
  app needs `safaridriver --enable` and Allow Remote Automation, the owner's settings.

## AWS support

Done on 2026-10-12 (see [docs/design/aws.md](docs/design/aws.md)). Still open:

- Several regions and AWS Organizations accounts in one listing.
- Snapshots shared from another account (KMS key sharing).
- `aws preserve` into another account: not supported yet; it needs a second account to build and test against.
- Browse S3 buckets for disk images, like `azure blobs`. A presigned S3 URL opens as an HTTPS source (checked live
  2026-10-16).
- (The listing-time note done 2026-12-23, on made-up answers only; still open: `warning` shown in the GUI's cloud panels,
  whose Google one calls every customer's key "customer-managed", and a check on a live cloud.)
- **Encryption readability and key access**, the counterpart to Azure's `readability_warning` + `unlock --keyvault` (which pulls the ADE BEK/passphrase from Key Vault and unlocks end to end). AWS has no equivalent today: add a listing-time note that separates at-rest KMS encryption (read transparently once the snapshot is shared and `kms:Decrypt` is granted) from in-guest LUKS/BitLocker (download, then `cdexp unlock`); and, for a snapshot under a CMK this account cannot use, surface the existing `copy_snapshot(kms_key=...)` re-encrypt-to-a-usable-key path from the `aws open` flow rather than only as a helper. AWS has no Key-Vault-style escrow of in-guest keys, so there is no symmetric auto-fetch; a later nicety is reading a key the examiner placed in AWS Secrets Manager when pointed at it. No dissect work — cloud glue over the existing BitLocker/LUKS unlock.

## Google Cloud support

Done on 2026-10-12 through a reader VM ([docs/design/gcp.md](docs/design/gcp.md)); the local cache is kept per
snapshot (`gcp-snapshot:PROJECT/ID`), so opening the same snapshot again reuses it. Still open:

- Measure IAP's own ceiling from a faster link (from home both IAP and a direct connection ran at the
  home link's 6-7 MiB/s, so no direct mode is planned).
- Export to Cloud Storage (`--via export`) for a stable copy.
- Test `gcp preserve` into a separate evidence project. A second project is visible; the owner must approve
  its use first.
- Browse Cloud Storage buckets for disk images, like `azure blobs`. A signed Cloud Storage URL opens as an HTTPS
  source (checked live 2026-10-16).
- **Customer encryption keys (CSEK and CMEK)** — already flagged untested in [docs/design/gcp.md](docs/design/gcp.md). A CSEK-encrypted snapshot or disk needs the raw key supplied when the reader disk is created (`rawKey` or `rsaEncryptedKey`); a CMEK disk needs decrypt permission on the Cloud KMS key, which the reader VM (created with no service account) does not have, so CMEK needs a scoped service account or a different attach path. Add `--csek` key material and a listing-time readability note like Azure's. Until then a customer-key-encrypted GCP disk cannot be opened at all — where Azure ADE is decrypted end to end via Key Vault. (In-guest LUKS/BitLocker on a GCP disk already works through `cdexp unlock` once the disk is attached.)
- Test resources: none kept. The disk `cdexp-test-multifs` and snapshot `cdexp-test-multifs-snap` were deleted
  on 2026-10-18 (the owner wants no recurring spend); make them again from the multi-filesystem fixture to test live.

## Optical disc images and Apple disk images

Wanted by the owner (2026-10-13): ISO, MDF/MDS, CDI and other optical images, and DMGs, read from blob
storage like VHDs. The transport already works; the formats need parsers. Researched and prototyped over
range reads ([docs/design/optical-and-apple-images.md](docs/design/optical-and-apple-images.md)): pycdlib
(ISO 9660/Joliet/Rock Ridge/UDF), libmodi (UDIF DMG), dissect.apfs and libfsapfs (APFS), libfshfs (HFS+)
all read test images, emoji names included; a 201 MiB DMG gave up one small file for 4.1 MiB downloaded.
Plan: ISO/UDF first, then BIN/CUE and MDF/MDS (own parsers), DMG (own UDIF reader or libmodi), then NRG,
CCD, CDI.
Step 1 done (2026-10-13): ISO 9660/Joliet/Rock Ridge and UDF; sparable partitions (CD-RW/DVD-RW) on 2026-10-17,
checked against the Linux driver on a mkudffs image with two packets moved; named streams and UDF in a hard disk
partition on 2026-10-17, checked on UDF 2.01 and 2.50 volumes Windows 11 formatted (2.50 with a metadata partition,
so that is checked on Windows' own output too); the root directory's own streams, and Macintosh resource forks as
hdiutil writes them (a "*UDF Mac ResourceFork" extended attribute, listed as stream `rsrc`), on 2026-10-18. Not
read: the system stream directory (none on Windows' volumes) and Finder information. Still open there: a sparable image from
a real drive, a VAT image with files (burned by Windows), (done 2026-10-24: followed through CL, RE hidden, as xorriso) Rock Ridge relocated deep directories,
and real UDF 2.50 metadata-partition media (Blu-ray).
Step 2 done (2026-10-13): BIN/CUE and MDF/MDS. Still open there: real Alcohol-written MDS files,
multi-FILE cue sheets from real rips. (CD-Extra second-session data: done in step 4 for MDS and CCD.)
Step 3 done (2026-10-13): DMG with HFS+ and APFS; sparse images, sparse bundles and segmented DMGs on 2026-10-18
(each disk checked whole against macOS's own reading of the attached image); encrypted DMGs, sparse images and sparse
bundles on 2026-10-18 (`cdexp unlock DISK -v image`, and the GUI's Image password; checked the same way). Still open
there: keys wrapped with 3DES (no sample; done 2026-10-24: opening by certificate, hdiutil -certificate images made
here, `unlock --keyfile`). Extended attributes and
resource forks on HFS+ and APFS done 2026-10-18 (with compressed HFS+ files, which were left out of the listing).
Encrypted APFS volumes (FileVault) done 2026-10-18. An HFS+ catalog continuing in the extents overflow file: checked
2026-10-19 on a volume macOS wrote (`make-hfs-catalog-overflow.sh`). A bare APFS container (no partition map) read since
2026-10-20. **2026-10-20, a Mac system disk** (macOS 27.0.1 in a Parallels virtual Mac on Apple silicon, deleted
after): every file of the sealed system volume's snapshot that both sides read, 310,676, matches macOS's own hashes
inside the VM, after fixing a dissect.apfs read across extents (`cdexp/apfsfix.py`). **APFS snapshots** are read
(`LABEL@snapN`, oldest first): Time Machine local snapshots of the Data volume checked against macOS's mounted
reading, and `apfs-snapshots.tar.xz`, a 40 MB image with two snapshots macOS took (`make-apfs-snapshots.sh`: Time
Machine snapshots a disk image's volume once its exclusion is removed; `fs_snapshot_create` itself needs an
Apple-private entitlement even as root). **FileVault on that Mac cannot be read from its disk, by design**: the
unlock records are wrapped with a key of its (virtual) Secure Enclave, so neither the password nor the recovery key
`fdesetup` wrote unlocks them, and cdexp says so. **2026-10-20, a Time Machine backup disk** the same Mac wrote:
each backup read as macOS read it, `diff` between backups and against the Mac (`--root-a/-b`), and three dissect.apfs
bugs fixed (clones, DIR_STATS_KEY, holes in sparse files); a Mac powered off mid-write read as macOS read it after
(research log 33). **2026-10-20, the Mac in use** (research log 34): a macOS triage set for `collect`, APFS times to
the nanosecond with each name's date added, `check-times` on APFS for forged times; deleted files measured gone
within seconds (records recycled, blocks trimmed), so APFS deleted-file recovery is not planned. **2026-10-20, the Mac as it boots** (research log 36): the system and
Data volumes merged at their firmlinks (`LABEL:apfsS+apfsD`), checked on the macOS 27 virtual Mac. Still open: (done 2026-10-23: a local sparse bundle's bands' names, sizes and times, one stat each, are
part of its index-cache identity, as Parallels bundles' image files are); a recovery key for a volume encrypted in software (a
startup volume of an Intel Mac without a T2 chip: no sample here), keys wrapped with 3DES (opening by certificate done 2026-10-24)
(no sample). LZVN and LZFSE are decoded by Apple's lzfse library since 2026-10-20 (cdexp/applecompress.py,
research log 37): 15.2 GiB of a system volume's LZVN in 24 s, 61x dissect.util's pure Python; reading compressed
files end to end went from 9.5 to 101 MB/s. Its LZVN path had refused a raw chunk in a `bvxn` block because macOS's
chunks can carry bytes after the end-of-stream opcode. dissect.apfs's B-tree lookups were sped up the same day
(cdexp/apfsfast.py, research log 38): indexing the macOS 27 system volume (514,409 entries) went from 73 to 26 s.
Step 4: NRG and CCD done (2026-10-13), and later-session data tracks (CD-Extra) for MDS and CCD, then NRG and
CUE (2026-10-17; a cue sheet's sessions need a FILE per session, as in redump's dumps). Still to do: a real
multi-session NRG or cue sheet from Nero, ImgBurn or redump to check against (the test images are our own, read the
same way by libmirage). CDI: the owner decided (2026-10-13) to wait for a real sample (a file made
with DiscJuggler, or a freely licensed homebrew disc) and build it then, tested against real output; the
format is only partly reverse-engineered (libmirage's notes), so it is not built from those alone.
**Daemon Tools Ultra on the owner's Mac** (noted 2026-10-25, for later): it writes CD, DVD, DVD DL and BD data images
as MDX, MDS and ISO (optional compression and encryption), audio CD images as MDX and MDS, and converts images to MDX,
MDS, ISO and DMG. Useful as an independent writer: real third-party MDS files (still open above), DMGs not made by
`hdiutil`, and MDX, its own format, which cdexp does not read yet (compressed and encrypted variants included).
Probed read-only: version 8.6 has no command line for making images. The app bundle holds only the GUI, a
`DiskWriter` burning helper (options such as `--source`, `--target`, `--erase`) and a privileged helper, so images
would be made through its GUI, by the owner or by driving it on screen. Not started.

- **A deleted UDF folder listed under each of its names, linked** (the MCP server's round r1221, rm#3): `find`
  lists `/de` and `/design` (and four more pairs) as ten names alone, with no times, and only udf-history shows
  they are five folders. Measured 2026-12-20 on the rm#3 fixture: Windows zeroes a deleted identifier's whole ICB,
  its unique ID (implementation use) included, so all ten read 0 and the current root alone cannot link them. Only
  the disc's earlier directory versions do (each name with unique ID 16, 19, 24, ...), which udf-history finds by
  reading every block. Doing that at index time costs a full read of the disc (seconds for a local CD, much more
  for a DVD or BD over blob storage). Options: run it at index time only below a size, or have `find` and `stat`
  add udf-history's link when a finished udf-history job is at hand. Not started: a cost choice. The MCP
  server covers it for its agents (2026-12-20): with udf-history done on the volume, its ls, find and stat carry
  `udf_folder_names`, read from that job's renamed folders; this item is for the CLI and GUI.

## Requested 2026-10-13: floppy images, archives over range reads, VHDX

Each row says what is done; the rest was not researched or tested yet.

| Item | To explore |
|---|---|
| **Floppy disk images** | Raw sector dumps of FAT12 floppies work (2026-10-13). **2026-10-14:** ImageDisk (`.imd`) and Teledisk (`.td0`, Teledisk 2.x advanced compression included) containers, and DOS 1.x floppies without a BIOS parameter block (160/180/320/360 KB, geometry from the media byte). 2026-10-14: Teledisk 1.x compression (LZW), checked on Teledisk 1.05's own files; Amiga `.adf` and Commodore `.d64`, then Atari `.st`/`.msa`, Commodore `.d71`/`.d81` and Amiga `.hdf` (bare and RDB). Still open: 2.88 MB and DMF (1.68 MB) geometries from real disks; a real dump from old media; flux-level captures (KryoFlux, SuperCard Pro `.scp`, HxC `.hfe`), which need decoding to sectors first: probably out of scope |
| **Inside archives without downloading them** (zip, rar, cab, 7z; tar and tar.gz added by the owner) | **Done 2026-10-14** ([design/archives.md](docs/design/archives.md)): zip/Zip64, tar (plain, gzip, bzip2, xz), single .gz/.bz2/.xz files, 7z, cab (MSZIP, LZX), RAR 4/5 (stored members here; compressed through bsdtar or 7-Zip), and `inner:SOURCE#[VOLUME:]PATH` for a disk image inside an archive or an archive inside a file system. Then (2026-10-14): `check-archive` (every member against its CRC-32 or checksums, zip local headers), Zstandard (`.tar.zst`, `.zst`, zip and 7z members), self-extracting 7z and RAR. Then: split sets (`.001`, split zip, RAR volumes; found from the first part or given as `parts:`) and passwords (zip ZipCrypto and WinZip AES, 7z AES with encrypted file lists) through `cdexp unlock`. Then: cabinet sets, RAR decryption (RAR 3/4 and 5, headers too; compressed members through a decrypted copy for bsdtar), LZX checked on Microsoft's 643 MB wsusscn2.cab (two decoder faults fixed). Then (2026-10-14): RAR decompression of our own (`rardec.py`, a port of libarchive's decoders and PPMd var.H): RAR 5, RAR 2.9-4.x with PPMd and the standard filters, solid archives in any order, encrypted members of volume sets decrypted per volume. Then (2026-10-14): Quantum decoded (checked only on libmspack's 59-byte test member); PPMd about 1.75x faster; PKWARE strong encryption with AES decrypted, file lists too, checked on SecureZIP archives; a reopened tar.gz is no longer decompressed again when indexed_gzip is installed. Still open: an encrypted RAR volume set to check that path on (none in the test archives); RAR 7 compression (algorithm version 1); RAR 1.5-2.6 compression; a Quantum cabinet from Microsoft's tools to check the Quantum decoder on; PKWARE 3DES, RC2 and RC4 and certificates (no samples). Then (2026-11-09): zips over 4 GiB from Info-ZIP, `ditto`, 7-Zip, .NET and Windows' `tar.exe` checked (research log 90); a member Info-ZIP recorded as a FIFO (zipped from a pipe) is now checked |
| **VHDX** (in Azure or AWS blobs, and local files) | **Done 2026-10-13** (our own reader from [MS-VHDX], not dissect.hypervisor): fixed, dynamic and differencing VHDX with 512-byte and 4 KiB sectors, dynamic and differencing VHD, parents found beside the child or given as `chain:`, log replay in memory. A Dev Drive in a VHDX (made with `Format-Volume -DevDrive`, `refs-devdrive.vhdx.xz`) is tested. **2026-10-18:** `.avhdx` checkpoints made by Hyper-V itself (Checkpoint-VM, Windows 11 ARM64 in Parallels with nested virtualization; `avhdx-win11.tar.xz`) read unchanged, each step matching Windows' hashes; a parent linkage of the zero GUID (Hyper-V's `parent_linkage2`) no longer matches a parent. **2026-10-18:** Hyper-V VHD Sets (`.vhds`) open as the `.avhdx` they name, checked on a set Windows 11 made (`vhds-win11.tar.xz`). **2026-10-18:** parents looked for by the file name their locators give beside the child, and in folders named with `parents:DIR#CHILD` (for locators that only give `volume_path`/`absolute_win32_path`). **2026-10-20:** VHD Sets with checkpoints, made by Windows Server 2022 and 2025 (Azure; Failover-Clustering's svhdxflt filter attached to the volume, recovery checkpoints of a VM group), read as Windows saw every step: the current file is named by a slot of the header's table, not always the first (sets with checkpoints were refused before); `info` lists the snapshots with the `.avhdx` that holds each. |
| **Parallels .hdd bundles** | **Done 2026-10-20** (cdexp/parallels.py, from QEMU's docs/interop/parallels.rst and bundles Parallels Desktop 27 made itself): the bundle folder (or its DiskDescriptor.xml) opens as the disk: plain and expanding images, split disks, bundles made from a DMG (the DMG looked for beside the bundle, never at the absolute path the descriptor names), and the snapshot tree (`BUNDLE#{GUID}` reads the disk as it was then; `info` lists them). Each layout read byte for byte as the disk Parallels was given; `parallels-bundle.tar.xz`. The image files are part of the cache's identity (a VM writing into its .hds changes neither the folder's size nor its time). Not done: encrypted Parallels disks (undocumented key derivation); snapshot deltas holding a guest's writes were tested only with deltas built in the tests (Parallels makes them only for a running guest). The same gap for sparse bundles was closed on 2026-10-23 (their bands join the identity). |

## Batched prefetch planners for optical and Apple file systems

Requested by the owner (2026-10-13). **Measured and done for ISO 9660/Joliet and HFS+ (2026-10-14)**: cold indexing
of large public images over HTTPS was mostly round trips; planners cut LibreOffice's DMG from 16.3 s to 7.2 s and
Ubuntu's server ISO from 4.9 s to 2.4 s ([benchmarks](docs/benchmarks.md#optical-and-apple-images-over-https-prefetch-planners-2026-10-14)).
Not needed for UDF (a 6 GB Windows ISO indexes in 7 requests). APFS done 2026-10-17 (object map and file system
tree, a level per batch; [benchmarks](docs/benchmarks.md#apfs-prefetch-planner-2026-10-17)). Rock Ridge continuation
areas (CE): measured 2026-10-17 and not needed, since xorriso and genisoimage both put them right after the
directories, where the read-ahead already has them ([benchmarks](docs/benchmarks.md#rock-ridge-continuation-areas-2026-10-17)).
UFS1/UFS2 done 2026-12-03 (the owner's pick that day): indexing a 128 MiB UFS2 image of 4,800 files over HTTP with
50 ms per request took 4.1 s and 60.2 MiB (76 requests) without it, 0.2 s and 7.6 MiB (71, mostly in parallel) with
it: inodes and directory blocks lie among the files' data in each cylinder group, so each read fetched 1 MiB of file
data around it. SquashFS measured the same day and not built (its metadata is contiguous). VMFS: still open, with
no image to measure on (no tool here builds a VMFS datastore).

## Research

| Question | What it would take | Source |
|---|---|---|
| What reads the 16-byte identifier at 64 KiB? Narrowed on 2026-10-16/17: a random GUID per image build line (Windows Server and client share one; SQL Developer across versions shares one, SQL Standard has another), copied into images built on top of another (Microsoft's Ubuntu HPC image has Canonical's); not a VHD footer ID; not added by any customer-facing Azure tool; no public code mentions it | Only Microsoft can say what writes and reads it; ask | [Azure's undocumented disk structures](docs/findings/azure-undocumented-disk-structures.md) |
| Does the prefetch list speed up Windows images too? Answered for Ubuntu 24.04 on 2026-10-16: the host uses it, gallery images included (74.1 s with the list zeroed against 60.6-62.6 s with it, 30 VMs) | Time a Windows Server image the same way (its list is 8,000-19,000 extents); a Windows boot is longer and specialize adds variation, so more runs | Same |
