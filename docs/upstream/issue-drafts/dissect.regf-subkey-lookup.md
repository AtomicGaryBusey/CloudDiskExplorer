# Some subkeys are listed but cannot be opened by name

**dissect.regf `main`** (420d593)

`KeyNode.subkeys()` lists every subkey, but `KeyNode.subkey(name)` (and so `RegistryHive.open`) looks a name up
through the subkey list's own index fields, and three of those lookups miss keys that Windows opens:

1. **`hashname` upper-cases the whole string with `str.upper()`**, which can change its length: `"ß".upper()` is
   `"SS"`. Windows upper-cases each character on its own, so a key named `Straße` in a hash leaf (`lh`) list gets a
   different hash and `subkey("Straße")` raises `RegistryKeyNotFoundError` in any case.
2. **A fast leaf's name hint or a hash leaf's hash that does not match the name** (a damaged or edited hive) makes
   the key impossible to open, though `subkeys()` lists it.
3. **`IndexLeaf.subkey` compares names exactly** (`sk.name == name`), where `HashLeaf` and `FastLeaf` ignore case.
   With `KeyNode`'s cache, which is keyed by the lower-cased name, the key returned then depends on the order of
   earlier lookups when two subkeys differ only in case.

## How this was checked

On Windows 11 Pro (build 26200), in a copy of `C:\Users\Default\NTUSER.DAT` loaded with `reg load`:

- A key `CdexpTest\Straße` was added with PowerShell's `New-Item`. Windows opens it as `Straße` and `STRAßE`, not as
  `STRASSE`. After `reg unload`, the hive's `CdexpTest` key holds an `lh` list whose entry for `Straße` has hash
  `0x60b1bf06`: the hash of `STRAßE`, character by character. `hashname("Straße")` returns `0xf9adb17d` (the hash of
  `STRASSE`), so on `main`:

  ```python
  hive.open("CdexpTest\\Straße")   # RegistryKeyNotFoundError, as for "STRAßE" and "straße"
  [k.name for k in hive.open("CdexpTest").subkeys()]   # ['Other', 'Run', 'Straße', 'Zeta']
  ```

- A key saved with `reg save` has an `lf` list (`Othe`, `Run\0`). With `Run`'s name hint changed to `XXXX`, `reg load`
  takes the hive and `reg query` opens `Run` (and `run`) as before, and lists it. On `main`, `hive.open("Run")` raises
  `RegistryKeyNotFoundError`, while `subkeys()` lists `Run`. A changed `lh` hash was not tried on Windows.

The third point comes from reading the code; no `li` list was seen in hives Windows 11 wrote here.

## Suggested fix

- `hashname`: upper-case each character on its own (`c.upper()` where that is one character, else `c`), as the
  specification's "let N be an uppercase name of a key" is computed per character.
- `IndexLeaf.subkey`: compare the names ignoring case, as the other two list types do.
- `KeyNode.subkey`: when the list's lookup finds nothing, compare the name with every subkey's (the first match in the
  list), so a key with a wrong hint or hash is still found, as Windows finds it.

A fix for the first point is staged, with a test; I can open a pull request for it, and for the others if that
direction is welcome.
