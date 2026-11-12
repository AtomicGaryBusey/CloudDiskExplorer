# Expression.evaluate keeps its working state on the object: structures read from two threads get wrong sizes

**dissect.cstruct 4.7**

A field whose size is an expression (`char data[size - 2]`) has one `Expression` object, made when the definition
is parsed and kept on the type. `Expression.evaluate` uses the object's own lists:

```python
def evaluate(self, cs, context=None):
    self.stack = []
    self.queue = []
    ...
```

So two threads that read structures of the same type at the same time share `self.stack` and `self.queue`. One
of them raises (`ExpressionParserError('Invalid expression')`, `'Invalid expression: not enough operands'`,
`IndexError('pop from empty list')`), or takes the other's operands and returns a wrong size without an error.

The types are module globals in every dissect parser, so this reaches any program that parses in threads, also
when each thread has its own file and its own parser objects. With dissect.eventlog 3.11, eight threads that each
decode their own copy of a small `.evtx` lose records in most runs: `ElfChnk.read` turns the error into
`MalformedElfChnkException` and the chunk's remaining records are dropped.

It is not only event logs. Eight threads that each walk their own copy of a small volume, compared with one
thread's walk (a 10 µs switch interval, to make it frequent):

| Reader | Raised | Different, no exception reached the caller | Right |
|---|---|---|---|
| dissect.extfs 3.x, every directory | 14 of 24 | 0 | 10 |
| dissect.ntfs, every MFT record (per-record errors caught) | 7 of 24 | 15 | 2 |

The expression is evaluated at read time in `ext4_inode._read`, in NTFS's `_FILE_NAME._read`, and in the event
log's records.

## Reproduction

```python
import sys
import threading

from dissect.cstruct import cstruct

types = cstruct().load("struct item { uint16 size; char data[(size - 2) * 2 + 1]; };")
blobs = {n: n.to_bytes(2, "little") + bytes((n - 2) * 2 + 1) for n in range(2, 40)}
failures = []


def work():
    try:
        for _ in range(60):
            for n, blob in blobs.items():
                assert len(types.item(blob).data) == (n - 2) * 2 + 1, "a wrong size"
    except Exception as exc:
        failures.append(repr(exc))


sys.setswitchinterval(1e-5)     # makes it quick to see; it happens at the default too
threads = [threading.Thread(target=work) for _ in range(8)]
[t.start() for t in threads]
[t.join() for t in threads]
print(failures)
```

## Suggested fix

Keep the stack and the queue in local variables of `evaluate` (and pass them to `evaluate_exp`), so an
`Expression` holds only its tokens. The in-place change of `-` to `u` in `self.tokens` gives the same result each
time and can stay, or move to `__init__`.
