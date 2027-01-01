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

`maker/` has the script that made them (`python make_fixtures.py C:\Users\Public\lnk-fx`, Windows only; it opens each file once).
