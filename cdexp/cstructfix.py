"""dissect.cstruct's expression evaluator is not safe to call from two threads at once.

A structure field whose size is an expression (`char data[size - 4]`) keeps one `Expression` object on the type, made
when the definition is parsed. `Expression.evaluate` works on the object's own `self.stack` and `self.queue`, which
it empties at its start: two threads reading structures of that type at the same moment share those lists. One then
raises (`ExpressionParserError('Invalid expression')`, `IndexError('pop from empty list')`), or takes the other's
operands and returns a wrong size, with nothing said. dissect.cstruct 4.7.

cdexp's GUI runs analyses in threads, and each volume's parser lock covers that volume only, while the structure
types belong to the modules, for every volume and every job. Seen in the cdexp MCP server's eval round r1112: of three
runs of one build on the same images, one lost the records of two chunks of a Security log to "a record could not be
decoded (MalformedElfChnkException)", the chunks' checksums good. Eight threads decoding two small logs here lost
records in 81 of 96 decodes, one of them with no note at all.

It is not only event logs: the evaluator runs for every ext inode read and every NTFS $FILE_NAME. Without the fix,
eight threads walking a small ext volume raised in 14 of 24 walks, and walking an NTFS volume's MFT records came out
different from one thread's walk in 22 of 24 (7 raised); with it, all 48 are right. So on a cdexp without the fix a
route's read, or an index build, that parsed while a job parsed can have failed or read a wrong value too.

`patch()` gives each Expression object a lock for its evaluation. Reported upstream when the owner decides
(docs/upstream/issue-drafts/dissect.cstruct-expression-not-thread-safe.md).
"""

from __future__ import annotations

import threading

_patched = False


def patch() -> None:
    global _patched
    if _patched:
        return
    from dissect.cstruct.expression import Expression

    evaluate = Expression.evaluate

    def locked(self, *args, **kwargs):
        lock = self.__dict__.get("_cdexp_lock")
        if lock is None:    # (setdefault is one step under the interpreter lock: two threads get the same lock)
            lock = self.__dict__.setdefault("_cdexp_lock", threading.RLock())
        with lock:
            return evaluate(self, *args, **kwargs)

    Expression.evaluate = locked
    _patched = True
