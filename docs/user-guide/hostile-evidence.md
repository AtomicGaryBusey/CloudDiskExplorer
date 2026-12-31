# Hostile evidence

A disk image, a snapshot or an archive can contain an attack on the program that reads it. Think of each one as hostile.
Cloud Disk Explorer reads evidence with its own code and with libraries, and an attacker can make an image that uses a
fault in this code.

## What you must do

- **Run cdexp in an isolated analysis environment.** Use a VM or a computer that you use only for analysis. Give it no
  access to your production network, and only the credentials that are necessary. cdexp does not change the evidence, but
  an image can still use a fault in a parser.
- **Use cloud credentials with the minimum permissions.** The cloud commands must read snapshots. Some of them also make
  disks or VMs in your account. Use a role that can do only that.
- **Be careful with an AI assistant.** Text in a file, a log or a file name can give instructions to the assistant that
  reads it (prompt injection). The MCP server of cdexp marks all that it returns as evidence, and not as instructions.
  Examine each action that an assistant proposes before you do it. Do not let an assistant do an action for an examiner
  without this check.
- **Report a security problem privately.** Do not use a public issue. [SECURITY.md](../../SECURITY.md) tells you how.

## What cdexp does

| Risk | What cdexp does |
|---|---|
| A file name that contains control characters for your terminal | It shows control characters as `\xNN` |
| A path that points to a place outside the output folder | `cp` cleans each part of a path, and never writes outside the output folder |
| Two files with the same output name | `cp` never overwrites a file. For a deleted file, it adds ` (deleted, ref N)` to the name. For other files, it adds ` (ref N)`. If that name is also in use, it adds a number. The manifest gives the original path of each output file |
| Damaged MFT records | It counts them and does not use them. The index continues |
| Data that has faults on purpose | We do fuzz tests of the parsers for ext, XFS, NTFS, GPT, WOF and Storage Spaces ([Testing](../testing.md#fuzzing)) |

## Files that cdexp cannot read correctly

- If cdexp finds that it cannot read the contents of a file correctly, it reports an error. It does not give you zeros in
  their place. Examples are a cloud placeholder, damaged WOF data, and a damaged chunk store.
- If cdexp has a fault that it does not find, it cannot show a message. Thus, compare important files with a second tool.
- Space that a file reserved but did not write reads as zeros, as the operating system shows it. cdexp never shows the old
  data of a deleted file there. This is applicable to the valid data length of NTFS and to unwritten extents of XFS.
- For a file with EFS encryption, cdexp exports the full encrypted blocks and the `$EFS` key data. The manifest marks the
  file.
