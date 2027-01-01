# Shortcuts with a string over 260 characters

Made-up `.lnk` files for the reading that Windows really makes of a shortcut whose NAME_STRING, RELATIVE_PATH, WORKING_DIR or
ICON_LOCATION is longer than the 260 characters of [MS-SHLLINK] 2.4. Windows takes 260 characters and reads the next string's
count right after them, so the strings it uses differ from those stored by the counts. Public description: HarfangLab,
"SadFuture: Mapping XDSpy latest evolution", 2025-06-16.

- `over260-control.lnk`: nothing over the limit.
- `over260-name.lnk`, `-relative-path.lnk`, `-working-folder.lnk`: one string over the limit, with a working folder, arguments
  and icon laid out inside it after character 260.
- `over260-icon.lnk`: the icon location over the limit. It is the last string, so only the icon is cut.
- `over260-nested.lnk`: the description over the limit, and inside it a working folder that is over the limit again.

`expected.json` holds, for each file, the strings by the counts, what `IShellLinkW` returned after `IPersistFile::Load`, and what
ran when the file was opened with `ShellExecuteEx`, measured on the Windows build it names. What the Properties window shows was
not looked at.

The target is `C:\Windows\System32\cmd.exe`. Its command writes one word (WRITTEN, HIDDEN or HIDDEN-2) and its working folder to
`C:\Users\Public\lnk-fx\ran.txt`. The files hold no LinkInfo and no extra data blocks, so no volume serial, computer name,
network card address or account.

## Which program runs (`over260-target-*.lnk`, `over260-ansi-name.lnk`, `expected-target.json`)

An EnvironmentVariableDataBlock inside the overlong icon, from character 260 on, names `C:\Windows\SysWOW64\cmd.exe`; the block
stored after the strings, or the ID list, names `C:\Windows\System32\cmd.exe`. The program that ran was asked of Windows by its
process handle. The three `target-control-*` files have nothing over the limit.

Windows rewrites a shortcut when it opens it and the target came from an environment block (`windows_rewrote_the_file`), and then
adds a tracker block with this computer's name and a property store with the account's SID. The files here are the ones as made.
Never commit a file after opening it on Windows.
