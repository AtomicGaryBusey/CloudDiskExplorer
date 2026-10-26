# A fixed `wchar[N]` holding a surrogate pair is written back one unit too long

**dissect.cstruct `main`** (46b850f)

`WcharArray._write` pads a fixed `wchar[N]` to `N` characters with `len(data)`, but `N` counts UTF-16 code
units. A character outside the Basic Multilingual Plane (an emoji, many CJK extension characters) is one Python
character and two code units, a surrogate pair. So a value read correctly from `wchar[2]` is written back as three
units, 6 bytes for a 4-byte field: the structure's `dumps()` grows by 2 bytes, and every field after it is written
2 bytes late.

```python
from dissect.cstruct import cstruct

cs = cstruct().load("""
struct test {
    wchar name[2];
    uint16 x;
};
""")
obj = cs.test(b"\x3d\xd8\x00\xde\x07\x00")  # U+1F600, then x = 7
assert obj.name == "\U0001f600" and obj.x == 7
obj.dumps()  # b"=\xd8\x00\xde\x00\x00\x07\x00": 8 bytes, len(cs.test) is 6
```

Likewise `wchar[1]` accepts the pair (one character) and writes 4 bytes, where `ArraySizeError` is right.

## Suggested fix

Encode first and count code units (`len(encoded) // 2`), padding with `b"\x00\x00"`. A fix is staged; I can open a pull request if that is welcome.
