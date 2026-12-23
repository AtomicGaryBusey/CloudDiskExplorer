"""LZO1X data decompressed by dissect.util's decoder, with one kind of error: damaged LZO data is an error of that file
(ValueError), which every reader already catches.

dissect.util's native decoder reports some damaged data with ValueError and some with an exception that is no
`Exception` (PyO3's PanicException). Where the package has no native part its Python decoder is used, which raises
IndexError at the end of the data. The size asked for is checked here, before and after.

For some damaged data the native decoder also writes a few lines to standard error itself; they stay."""

from __future__ import annotations


def worst(size: int) -> int:
    """The most bytes LZO makes of `size` bytes (lzo1x_worst_compress, include/linux/lzo.h)."""
    return size + size // 16 + 64 + 3


def _is_panic(exc: BaseException) -> bool:
    """PyO3's PanicException. Each native module makes its own class, with no module to import it from."""
    return type(exc).__name__ == "PanicException" and type(exc).__module__ == "pyo3_runtime"


def decompress(data: bytes, limit: int) -> bytes:
    """`data` (one LZO1X stream, no header) decompressed: at most `limit` bytes. ValueError where it is damaged, or
    longer than that many bytes compress to, or gives more."""
    from dissect.util.compression import lzo

    if len(data) > worst(limit):
        raise ValueError(f"{len(data)} bytes of LZO data, more than {limit} bytes compress to ({worst(limit)})")
    try:
        out = lzo.decompress(data, False, limit)
    except (ValueError, IndexError) as exc:
        raise ValueError(f"damaged LZO data ({exc})") from None
    except BaseException as exc:          # KeyboardInterrupt, SystemExit, GeneratorExit, MemoryError: raised on
        if not _is_panic(exc):
            raise
        raise ValueError(f"damaged LZO data ({exc})") from None
    if len(out) > limit:
        raise ValueError(f"damaged LZO data: it gives {len(out)} bytes, more than {limit}")
    return out
