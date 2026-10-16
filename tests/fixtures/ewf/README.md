# EnCase (EWF-E01) test images

Made on 2026-10-15 with `ewfacquire` from libewf 20140817 (Homebrew), from `../floppy-1440.img.gz`
(gunzipped: 1,474,560 bytes, MD5 2977cd96072cf82fe994b925482c9bac). The case details are fictional.

```sh
COMMON='-u -q -C case42 -D "app01 floppy (test fixture)" -e "Contoso IR" -E 7 -N "made with ewfacquire for cdexp tests" -d sha1'
ewfacquire $COMMON -f encase6 -c deflate:best          -t encase6-best  floppy-1440.img
ewfacquire $COMMON -f ftk     -c none -S 1048576       -t ftk-split     floppy-1440.img
ewfacquire $COMMON -f encase6 -c none -S 1048576       -t encase6-split floppy-1440.img
ewfacquire $COMMON -f linen6  -c deflate:fast -b 64 -P 4096 -t linen6-4k floppy-1440.img
```

| Files | Format | What it covers |
|---|---|---|
| `encase6-best.E01` | EnCase 6 | compressed chunks; header2, digest (MD5 and SHA-1) and hash sections |
| `ftk-split.E01`, `.E02` | FTK Imager | two segment files, stored chunks with their Adler-32; no set GUID, no digest section |
| `encase6-split.E01`, `.E02` | EnCase 6 | two segment files that carry the set's GUID |
| `linen6-4k.E01` | linen 6 | 4096-byte sectors, 256 KiB chunks |

`ewfverify` passes on all four. `tests/test_ewf.py` makes its damaged and hostile variants from copies of them.
