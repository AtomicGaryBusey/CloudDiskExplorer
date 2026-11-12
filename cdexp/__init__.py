"""Cloud Disk Explorer: browse and extract files from Azure, AWS and Google Cloud VM disk snapshots."""

__version__ = "0.1.0.dev0"


def _patch_cstruct() -> None:
    # Before any structure is read, in any thread (cstructfix.py: dissect.cstruct's expression evaluator shares its
    # working lists between threads, which lost event-log records when two jobs decoded at once)
    try:
        from . import cstructfix

        cstructfix.patch()
    except ImportError:     # dissect.cstruct laid out otherwise: nothing to patch
        pass


_patch_cstruct()
