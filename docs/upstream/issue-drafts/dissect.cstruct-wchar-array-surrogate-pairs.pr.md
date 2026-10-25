`WcharArray._write` padded a fixed `wchar[N]` to `N` Python characters, but `N` counts UTF-16 code units, and a character outside the Basic Multilingual Plane takes two of them (a surrogate pair). A pair read from `wchar[2]` was therefore written back as three units, and the structure's `dumps()` grew by 2 bytes, moving every field after it. `wchar[1]` accepted the pair and wrote 4 bytes.

`_write` now encodes first and compares the code units (`len(encoded) // 2`) with `N`: it pads with NUL units or raises `ArraySizeError`, as before. Strings within the BMP are written exactly as before. Null-terminated and dynamic arrays are not padded, as before.

This touches the same `encode` line as the lone surrogate fix (#173's pull request, `errors="surrogatepass"`); whichever is merged second keeps both.

**Testing:**
- `test_wchar_array_surrogate_pair` (compiled and interpreted): U+1F600 read from `wchar[2]` dumps back to its 4 bytes; in `wchar[3]` it is padded with one NUL unit; in `wchar[1]` it raises `ArraySizeError`; in a structure, `dumps()` returns the 6 bytes read and the field after it is in place. On `main`, the round trip and the structure fail (6 and 8 bytes).
- `test_wchar_be_array_surrogate_pair`: the same padding big-endian.
- `tox -e lint` and `tox -e py3` pass.

Fixes #ISSUE
