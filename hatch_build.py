"""Wheel build hook: records the commit the wheel is built from, and whether the tree had changes, as
cdexp/_build.json, so an installed cdexp names its exact build (cdexp/build.py) with no repository beside it.
Built from an sdist (no .git), nothing is recorded and the version stays plain."""

import json
import sys
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        if self.target_name != "wheel":
            return
        root = Path(self.root)
        sys.path.insert(0, str(root))
        try:
            from cdexp.about import commit
            from cdexp.build import checkout_dirty
        finally:
            sys.path.pop(0)
        found = commit()
        if found is None:
            return
        # its folder remembered and removed once the wheel is written (finalize): one was left per build before
        # (the engineering review's D-705)
        self._record_dir = Path(tempfile.mkdtemp())
        record = self._record_dir / "_build.json"
        record.write_text(json.dumps({"commit": found, "dirty": checkout_dirty(root)}), encoding="utf-8")
        build_data["force_include"][str(record)] = "cdexp/_build.json"

    def finalize(self, version, build_data, artifact_path):
        import shutil

        folder = getattr(self, "_record_dir", None)
        if folder is not None:
            shutil.rmtree(folder, ignore_errors=True)
            self._record_dir = None
